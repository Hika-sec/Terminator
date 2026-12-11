#!/usr/bin/env node
/*
 * drvre.js — fast kernel-driver recon / reverse-checker for the Terminator pipeline.
 * One run over a .sys yields everything the reverse & pwn sub-agents need 100%:
 *   PE sections, imports/delay-imports/exports, device/port strings (+RVA),
 *   kill-primitive scoring, string xrefs (lea rip-rel), IOCTL candidates,
 *   packer detection, minifilter detection, verdict + JSON spec.
 *
 * Usage:
 *   node drvre.js <file.sys> [--json out.json]
 *   node drvre.js <dir> --batch [--jsondir <dir>]
 *
 * Node >= 14, no npm deps. Uses C:\gcc\bin\objdump.exe for disasm.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const crypto = require('crypto');

const OBJDUMP = process.env.OBJDUMP || 'C:\\gcc\\bin\\objdump.exe';
const cp = (s) => String(s || '').trim();

function isPrintable(b) { return b >= 0x20 && b < 0x7f; }
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
function md5(buf) { return crypto.createHash('md5').update(buf).digest('hex'); }

// ---------------- PE parsing ----------------
function findMZ(buf) {
  for (let i = 0; i + 1 < buf.length; i++) {
    if (buf[i] === 0x4d && buf[i + 1] === 0x5a) {
      // validate: e_lfanew within file and PE sig present
      if (i + 0x40 < buf.length) {
        const lfa = buf.readUInt32LE(i + 0x3c);
        if (lfa + 4 <= buf.length &&
            buf[lfa + i] === 0x50 && buf[lfa + i + 1] === 0x45 &&
            buf[lfa + i + 2] === 0x00 && buf[lfa + i + 3] === 0x00)
          return i;
      }
    }
  }
  return -1;
}

function hasUfffd(buf) {
  // U+FFFD (ef bf bd) => binary mangled by a UTF-8 text round-trip
  for (let i = 0; i + 2 < buf.length; i++)
    if (buf[i] === 0xef && buf[i + 1] === 0xbf && buf[i + 2] === 0xbd) return true;
  return false;
}

function parsePE(buf) {
  const off = findMZ(buf);
  if (off < 0) {
    const e = new Error(hasUfffd(buf)
      ? 'corrupted: no valid PE header (U+FFFD byte damage — re-download the sample)'
      : 'no valid PE header found');
    e.corrupted = true;
    throw e;
  }
  const o = off;
  const lfa = buf.readUInt32LE(o + 0x3c);
  const pe = lfa;
  const machine = buf.readUInt16LE(pe + 4);
  const nsec = buf.readUInt16LE(pe + 6);
  const timestamp = buf.readUInt32LE(pe + 8);
  const sizeOpt = buf.readUInt16LE(pe + 20);
  const chars = buf.readUInt16LE(pe + 22);
  const opt = pe + 24;
  const magic = buf.readUInt16LE(opt);
  const is64 = magic === 0x20b;
  const is32 = magic === 0x10b;
  const sections = [];
  let addrEntryPoint, imageBase, secAlign, fileAlign, sizeOfImage;
  let dataDir; // array of {rva,size}

  if (is64) {
    addrEntryPoint = buf.readUInt32LE(opt + 16);
    imageBase = Number(buf.readBigUInt64LE(opt + 24));
    secAlign = buf.readUInt32LE(opt + 32);
    fileAlign = buf.readUInt32LE(opt + 36);
    sizeOfImage = buf.readUInt32LE(opt + 56);
    const nRva = buf.readUInt16LE(opt + 108);
    dataDir = readDataDir(buf, opt + 112, nRva);
  } else if (is32) {
    addrEntryPoint = buf.readUInt32LE(opt + 16);
    imageBase = buf.readUInt32LE(opt + 28);
    secAlign = buf.readUInt32LE(opt + 32);
    fileAlign = buf.readUInt32LE(opt + 36);
    sizeOfImage = buf.readUInt32LE(opt + 56);
    const nRva = buf.readUInt16LE(opt + 92);
    dataDir = readDataDir(buf, opt + 96, nRva);
  } else {
    throw new Error('bad optional header magic 0x' + magic.toString(16));
  }

  const secOff = opt + sizeOpt;
  for (let i = 0; i < nsec; i++) {
    const s = secOff + i * 40;
    if (s + 40 > buf.length) break;
    const name = buf.toString('ascii', s, s + 8).replace(/\0.*$/, '').replace(/[^\x20-\x7e].*$/, '');
    const vsize = buf.readUInt32LE(s + 8);
    const vaddr = buf.readUInt32LE(s + 12);
    const rawSize = buf.readUInt32LE(s + 16);
    const rawPtr = buf.readUInt32LE(s + 20);
    const charsS = buf.readUInt32LE(s + 36);
    sections.push({
      name: name || ('.s' + i),
      vaddr, vsize, rawPtr, rawSize,
      isCode: !!(charsS & 0x20), isInitData: !!(charsS & 0x40),
      isUninit: !!(charsS & 0x80), isExec: !!(charsS & 0x20000000),
      isRead: !!(charsS & 0x40000000), isWrite: !!(charsS & 0x80000000),
    });
  }

  const vaToOff = (rva) => {
    for (const s of sections) {
      if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) {
        const d = rva - s.vaddr;
        return s.rawPtr + d;
      }
    }
    return -1;
  };
  const offToVa = (off) => {
    for (const s of sections) {
      if (off >= s.rawPtr && off < s.rawPtr + s.rawSize) return s.vaddr + (off - s.rawPtr);
    }
    return -1;
  };

  return { off, machine, is64, timestamp, chars, imageBase, secAlign, fileAlign,
           sizeOfImage, addrEntryPoint, dataDir, sections, vaToOff, offToVa, buf };
}

function readDataDir(buf, base, n) {
  const out = [];
  for (let i = 0; i < n; i++) out.push({ rva: buf.readUInt32LE(base + i * 8), size: buf.readUInt32LE(base + i * 8 + 4) });
  return out;
}

// directory indices
const DD_EXPORT = 0, DD_IMPORT = 1, DD_DELAY = 13;

function parseImports(pe) {
  const { buf, vaToOff } = pe;
  const dir = pe.dataDir[DD_IMPORT];
  const out = {};
  if (!dir || !dir.rva) return out;
  const base = vaToOff(dir.rva);
  if (base < 0) return out;
  for (let i = 0; i < 96; i++) {
    const e = base + i * 20;
    if (e + 20 > buf.length) break;
    const olt = buf.readUInt32LE(e);
    const nameRva = buf.readUInt32LE(e + 12);
    const ft = buf.readUInt32LE(e + 16);
    if (olt === 0 && nameRva === 0 && ft === 0) break;
    const dn = vaToOff(nameRva);
    const dll = dn >= 0 ? readCStr(buf, dn) : '?';
    if (!out[dll]) out[dll] = [];
    const tbl = vaToOff(ft || olt);
    if (tbl >= 0) {
      for (let j = 0; j < 4096; j++) {
        const te = tbl + j * 4;
        if (te + 4 > buf.length) break;
        const v = buf.readUInt32LE(te);
        if (v === 0) break;
        if (v & 0x80000000) {
          // by ordinal
          out[dll].push('ord:' + (v & 0xffff));
        } else {
          const hr = vaToOff(v);
          const fn = hr >= 0 ? readCStr(buf, hr + 2) : '?';
          out[dll].push(fn);
        }
      }
    }
  }
  return out;
}

// Map IAT slot VA (the address in `call qword ptr [0xADDR]`) -> {dll,func}.
function importIatMap(pe) {
  const { buf, vaToOff, imageBase } = pe;
  const dir = pe.dataDir[DD_IMPORT];
  const map = new Map();
  if (!dir || !dir.rva) return map;
  const base = vaToOff(dir.rva);
  if (base < 0) return map;
  for (let i = 0; i < 96; i++) {
    const e = base + i * 20;
    if (e + 20 > buf.length) break;
    const olt = buf.readUInt32LE(e);
    const nameRva = buf.readUInt32LE(e + 12);
    const ft = buf.readUInt32LE(e + 16);
    if (olt === 0 && nameRva === 0 && ft === 0) break;
    const dn = vaToOff(nameRva);
    const dll = dn >= 0 ? readCStr(buf, dn) : '?';
    const iatRva = ft || olt;
    const tbl = vaToOff(iatRva);
    if (tbl >= 0) {
      for (let j = 0; j < 4096; j++) {
        const te = tbl + j * 4;
        if (te + 4 > buf.length) break;
        const v = buf.readUInt32LE(te);
        if (v === 0) break;
        let fn;
        if (v & 0x80000000) fn = 'ord:' + (v & 0xffff);
        else { const hr = vaToOff(v); fn = hr >= 0 ? readCStr(buf, hr + 2) : '?'; }
        const slotVa = imageBase + iatRva + j * 8;
        map.set('0x' + slotVa.toString(16), { dll, func: fn });
      }
    }
  }
  return map;
}

function parseDelayImports(pe) {
  const { buf, vaToOff } = pe;
  const dir = pe.dataDir[DD_DELAY];
  const out = {};
  if (!dir || !dir.rva) return out;
  const base = vaToOff(dir.rva);
  if (base < 0) return out;
  for (let i = 0; i < 64; i++) {
    const e = base + i * 32;
    if (e + 32 > buf.length) break;
    const nameRva = buf.readUInt32LE(e + 4);
    if (nameRva === 0) break;
    const dn = vaToOff(nameRva);
    const dll = dn >= 0 ? readCStr(buf, dn) : '?';
    const rTableRva = buf.readUInt32LE(e + 12);
    if (!out[dll]) out[dll] = [];
    const rt = vaToOff(rTableRva);
    if (rt >= 0) {
      for (let j = 0; j < 4096; j++) {
        const te = rt + j * 8;
        if (te + 8 > buf.length) break;
        const a = buf.readUInt32LE(te);
        if (a === 0) break;
        const hr = vaToOff(a);
        out[dll].push(hr >= 0 ? readCStr(buf, hr + 2) : '?');
      }
    }
  }
  return out;
}

function parseExports(pe) {
  const { buf, vaToOff } = pe;
  const dir = pe.dataDir[DD_EXPORT];
  if (!dir || !dir.rva) return [];
  const base = vaToOff(dir.rva);
  if (base < 0) return [];
  const nFunc = buf.readUInt32LE(base + 20);
  const nName = buf.readUInt32LE(base + 24);
  const addrNames = buf.readUInt32LE(base + 32);
  const out = [];
  const an = vaToOff(addrNames);
  if (an >= 0) for (let i = 0; i < nName; i++) {
    const nr = buf.readUInt32LE(an + i * 4);
    const dn = vaToOff(nr);
    if (dn >= 0) out.push(readCStr(buf, dn));
  }
  return out;
}

function readCStr(buf, off) {
  let e = off;
  while (e < buf.length && buf[e] !== 0) e++;
  return buf.toString('ascii', off, e);
}

// ---------------- strings ----------------
function extractStrings(buf) {
  const ascii = [];
  const utf16 = [];
  // ascii
  let run = [];
  for (let i = 0; i < buf.length; i++) {
    if (isPrintable(buf[i])) run.push(i);
    else {
      if (run.length >= 4) ascii.push({ off: run[0], s: buf.toString('ascii', run[0], i) });
      run = [];
    }
  }
  if (run.length >= 4) ascii.push({ off: run[0], s: buf.toString('ascii', run[0], buf.length) });
  // utf16le
  run = [];
  for (let i = 0; i + 1 < buf.length; i += 2) {
    const c = buf.readUInt16LE(i);
    if (c >= 0x20 && c < 0x7f) run.push(i);
    else {
      if (run.length >= 4) utf16.push({ off: run[0], s: readU16(buf, run[0], i) });
      run = [];
    }
  }
  if (run.length >= 4) utf16.push({ off: run[0], s: readU16(buf, run[0], buf.length & ~1) });
  return { ascii, utf16 };
}
function readU16(buf, off, end) {
  let out = '';
  for (let i = off; i + 1 < end; i += 2) out += String.fromCharCode(buf.readUInt16LE(i));
  return out;
}

const DEV_RE = /(\\Device\\|\\DosDevices\\|\\\\\.\\|\\\\?\\?\\)/i;
const PORT_RE = /Port|PORT|port|Comm|COMM|Alpc|ALPC|Filter|Wfp|WFP/;
const GUID_RE = /\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}/;

function categorizeStrings(strs, pe) {
  const devices = [], ports = [], guids = [], all = [];
  const seen = new Set();
  for (const grp of [strs.ascii, strs.utf16]) {
    for (const st of grp) {
      const rva = pe.offToVa(st.off);
      const rec = { s: st.s, off: st.off, rva: rva >= 0 ? '0x' + rva.toString(16) : null, enc: grp === strs.utf16 ? 'u16' : 'a' };
      all.push(rec);
      const key = st.s;
      if (seen.has(key)) continue;
      seen.add(key);
      if (DEV_RE.test(st.s)) devices.push(rec);
      if (PORT_RE.test(st.s)) ports.push(rec);
      if (GUID_RE.test(st.s)) guids.push(rec);
    }
  }
  return { devices, ports, guids, all };
}

// ---------------- kill primitive scoring ----------------
const KILL_RULES = [
  { re: /ZwTerminateProcess|NtTerminateProcess/, w: 3, note: 'direct Zw/NtTerminateProcess' },
  { re: /PsLookupProcessByProcessId|PsLookupProcessByProcessIdEx/, w: 3, note: 'PsLookupProcessByProcessId' },
  { re: /ObOpenObjectByPointer|ObReferenceObjectByHandle/, w: 2, note: 'Ob* handle/pointer' },
  { re: /ExTerminateThreadByTeb/, w: 2, note: 'ExTerminateThreadByTeb' },
  { re: /KeInitializeApc|KeInsertQueueApc/, w: 1, note: 'APC primitive' },
  { re: /IoCreateDevice|IoCreateSymbolicLink/, w: 2, note: 'IoCreate* (device creator)' },
  { re: /FltRegisterFilter|FltCreateCommunicationPort/, w: 2, note: 'minifilter + comm port' },
  { re: /WfpRegisterCallerDriver|WfpRegisterMemoryProvider/, w: 1, note: 'WFP caller' },
  { re: /PsSetCreateProcessNotifyRoutine|PsGetProcessId/, w: 1, note: 'process notify/ps' },
  { re: /MmGetSystemRoutineAddress|GetSystemRoutineAddress/, w: 1, note: 'system routine lookup' },
];

function scoreKill(imports, delayImports, stringsAll) {
  const allFuncs = [];
  for (const dll in imports) for (const f of imports[dll]) allFuncs.push(f);
  for (const dll in delayImports) for (const f of delayImports[dll]) allFuncs.push(f);
  const allStr = stringsAll.map(s => s.s).join(' ');
  let score = 0; const hits = [];
  for (const r of KILL_RULES) {
    let matched = null;
    for (const f of allFuncs) if (r.re.test(f)) { matched = f; break; }
    if (!matched && r.re.test(allStr)) matched = '(string)';
    if (matched) { score += r.w; hits.push({ rule: r.note, matched, w: r.w }); }
  }
  const verdict = score >= 6 ? 'KILL-LIKELY' : (score >= 3 ? 'PARTIAL' : 'NONE');
  return { score, verdict, hits };
}

// ---------------- string xrefs (lea rip-rel) ----------------
function xrefsStrings(pe, keyStrings) {
  const out = {};
  const codeSecs = pe.sections.filter(s => s.isCode);
  for (const ks of keyStrings) {
    if (!ks.rva) continue;
    const target = parseInt(ks.rva, 16);
    out[ks.s] = xrefFor(pe, codeSecs, target);
  }
  return out;
}
function xrefFor(pe, codeSecs, targetRva) {
  const { buf, offToVa } = pe;
  const found = [];
  for (const s of codeSecs) {
    const start = s.rawPtr, end = Math.min(buf.length, s.rawPtr + s.rawSize);
    for (let i = start; i + 7 <= end; i++) {
      const b = buf[i];
      const isRex = (b === 0x48 || b === 0x49 || b === 0x4C || b === 0x41);
      if (buf[i + 1] === 0x8d && (buf[i + 2] & 0xc7) === 0x05) {
        const len = (b === 0x41 || b === 0x4c || b === 0xc5) ? 8 : 7;
        const instRva = offToVa(i);
        const disp = buf.readInt32LE(i + 3);
        const nextRva = instRva + len;
        if (nextRva >= 0 && nextRva + disp === targetRva) {
          found.push('0x' + instRva.toString(16));
          if (found.length >= 12) return found;
        }
      }
    }
  }
  return found;
}

// ---------------- disasm + IOCTL candidates + pwn correlation ----------------
function disasm(file) {
  try {
    // -M intel: GNU objdump defaults to AT&T syntax which breaks all xref/IOCTL/call parsing
    return execFileSync(OBJDUMP, ['-d', '-M', 'intel', file], { maxBuffer: 256 * 1024 * 1024, encoding: 'latin1', stdio: ['ignore', 'pipe', 'ignore'] });
  } catch (e) { return ''; }
}
function parseDisasm(dis) {
  const out = [];
  for (const ln of dis.split(/\r?\n/)) {
    // objdump prints the address as a bare hex label "11020:" (no 0x prefix)
    const m = ln.match(/^\s*(?:0x)?([0-9a-f]+):\s+(.*)$/);
    if (!m) continue;
    const addr = parseInt(m[1], 16);
    let body = m[2].replace(/^[0-9a-f]{2}(?:\s+[0-9a-f]{2}){1,15}\s+/, '');
    out.push({ addr, inst: body });
  }
  return out;
}

const KILL_IMPORT_RE = /ZwTerminateProcess|NtTerminateProcess|PsLookupProcessByProcessId|ObOpenObjectByHandle|ObReferenceObjectByHandle|ExTerminateThreadByTeb|KeInitializeApc|KeInsertQueueApc|ObDereferenceObject|MiSystemCacheSpace/i;

function ioctlCandidates(pe, dis) {
  const counts = new Map();
  // objdump Intel renders "mov eax,0x2205c0" (no space after comma)
  const ex = /(?:mov|test|cmp|add|sub|xor)\s+\S+,\s*(0x[0-9a-f]+)$/i;
  for (const line of dis.split(/\r?\n/)) {
    const m = line.match(/:\s+(.*)$/);
    if (!m) continue;
    const t = m[1];
    const em = t.match(ex);
    if (!em) continue;
    const v = parseInt(em[1], 16) >>> 0;
    if (v < 0x10000) continue;
    const method = v & 3;
    const access = (v >> 14) & 3;
    const type = (v >> 16) & 0xffff;
    // reject 4-char ASCII string tags loaded as immediates (e.g. 0x41534456 = "VDAS")
    const b0 = v & 0xff, b1 = (v >> 8) & 0xff, b2 = (v >> 16) & 0xff, b3 = (v >> 24) & 0xff;
    const allPrint = [b0, b1, b2, b3].every(b => b >= 0x20 && b < 0x7f);
    if (allPrint) continue;
    if (access > 3) continue;
    // keep a plausible resource type (drop huge ones that are addresses/flags)
    if (type >= 0xf000) continue;
    counts.set(em[1], (counts.get(em[1]) || 0) + 1);
  }
  const arr = [...counts.entries()].map(([imm, c]) => ({
    imm, code: (parseInt(imm, 16) >> 16) & 0xffff,
    access: (parseInt(imm, 16) >> 14) & 3, method: parseInt(imm, 16) & 3, freq: c,
  }));
  arr.sort((a, b) => b.freq - a.freq);
  return arr.slice(0, 40);
}

/*
 * Resolve the driver's full dispatch tables (exact code -> handler map).
 * Chain model (standard MSVC/MinGW dispatch pattern):
 *   sub  reg, 0xBASE        ; BASE = code namespace (method/access bits zero)
 *   je   H0                 ; code == BASE
 *   sub  reg, 0xD1          ; reg now holds code - BASE - D1
 *   je   H1                 ; code == BASE+D1
 *   mov  eax, 0x4
 *   sub  reg, eax           ; register accumulator cascade
 *   je   H2                 ; code == BASE+D1+4
 *   ...
 *   cmp  reg, 0xN           ; code == BASE + acc + N
 *   jne  DEFAULT
 *   <fallthrough = handler of the last code>
 * Every mapped code is a real IOCTL of the driver; a candidate IOCTL must be
 * one of them, and its handler window is scanned for kill sinks.
 */
function resolveDispatchTables(dis) {
  const lines = parseDisasm(dis);
  const tables = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].inst.match(/^sub\s+(\w+),\s*0x([0-9a-f]+)$/i);
    if (!m) continue;
    const base = parseInt(m[2], 16) >>> 0;
    if (!((base & 3) === 0 && (base >> 16) !== 0 && base < 0x80000000 && base >= 0x10000)) continue;
    const reg = m[1];
    const subImm = new RegExp('^sub\\s+' + reg + ',\\s*0x([0-9a-f]+)$', 'i');
    const subReg = new RegExp('^sub\\s+' + reg + ',\\s*([a-z]\\w+)$', 'i');
    const cmpImm = new RegExp('^cmp\\s+' + reg + ',\\s*0x([0-9a-f]+)$', 'i');
    const cmpReg = new RegExp('^cmp\\s+' + reg + ',\\s*([a-z]\\w+)$', 'i');
    const movImm = /^mov\s+([a-z]\w*),\s*0x([0-9a-f]+)$/i;
    let acc = 0, lastCmp = null, def = null;
    const regval = {};
    const entries = [];
    for (let j = i + 1; j < lines.length && j < i + 90; j++) {
      const t = lines[j].inst;
      let mm;
      if ((mm = t.match(subImm))) { acc = (acc + parseInt(mm[1], 16)) >>> 0; continue; }
      if ((mm = t.match(subReg))) {
        const v2 = regval[mm[1].toLowerCase()];
        if (v2 === undefined) break; // unknown accumulator -> stop, keep what we have
        acc = (acc + v2) >>> 0;
        continue;
      }
      if ((mm = t.match(movImm))) {
        const v2 = parseInt(mm[2], 16) >>> 0;
        if (v2 <= 0xffff) regval[mm[1].toLowerCase()] = v2;
        continue;
      }
      if ((mm = t.match(cmpImm))) { lastCmp = (acc + parseInt(mm[1], 16)) >>> 0; continue; }
      if ((mm = t.match(cmpReg))) {
        const v2 = regval[mm[1].toLowerCase()];
        lastCmp = v2 === undefined ? null : (acc + v2) >>> 0;
        continue;
      }
      if ((mm = t.match(/^(?:je|jz)\s+(0x[0-9a-f]+)$/i))) {
        entries.push({ code: '0x' + (base + acc).toString(16), handler: '0x' + parseInt(mm[1], 16).toString(16) });
        continue;
      }
      if ((mm = t.match(/^(?:jne|jnz|jb|jae|jbe|ja|jg|jle|jl|jge)\s+(0x[0-9a-f]+)$/i))) {
        if (lastCmp !== null && lines[j + 1])
          entries.push({ code: '0x' + (base + lastCmp).toString(16), handler: '0x' + lines[j + 1].addr.toString(16) });
        def = mm[1];
        break;
      }
      break; // anything else ends the chain
    }
    if (entries.length)
      tables.push({ base: '0x' + base.toString(16), at: '0x' + lines[i].addr.toString(16), entries, default: def });
  }
  return tables;
}

/*
 * Correlate candidate IOCTLs with the kill primitive.
 * Sinks = IAT slots of kill imports + runtime-resolved globals. The primitive
 * may be resolved at runtime: string "ZwTerminateProcess" -> lea rcx,[rip+str]
 * -> MmGetSystemRoutineAddress -> mov [global],rax -> `call qword ptr [global]`.
 * Handler windows come from resolveDispatchTables (exact code->handler map);
 * the legacy `cmp reg, imm; branch` walker is kept as a fallback.
 */
function pwnCorrelate(pe, dis, allStr) {
  const iat = importIatMap(pe);
  const sinks = new Map(); // mem VA (hex, lower) -> primitive name
  for (const [slot, info] of iat) if (KILL_IMPORT_RE.test(info.func)) sinks.set(slot, info.func);
  const killImports = [...new Set([...sinks.values()])];

  const lines = parseDisasm(dis);
  const idxByAddr = new Map(lines.map((l, i) => [l.addr, i]));

  // runtime-resolved primitives: string lea -> resolver -> store into global
  const killStrings = [];
  const nameVas = new Map(); // name -> Set(va hex)
  for (const s of allStr) {
    if (!s.rva) continue;
    if (KILL_IMPORT_RE.test(s.s)) {
      const va = '0x' + parseInt(s.rva, 16).toString(16);
      if (!nameVas.has(s.s)) nameVas.set(s.s, new Set());
      nameVas.get(s.s).add(va);
    }
  }
  for (let li = 0; li < lines.length; li++) {
    const m = lines[li].inst.match(/lea\s+\w+,\s*\[rip\+0x[0-9a-f]+\]\s*#\s*(0x[0-9a-f]+)/i);
    if (!m) continue;
    const va = m[1].toLowerCase();
    let name = null;
    for (const [n, vas] of nameVas) if (vas.has(va)) { name = n; break; }
    if (!name) continue;
    let global = null;
    for (let j = li + 1; j < lines.length && j < li + 60; j++) {
      const sm = lines[j].inst.match(/mov\s+qword ptr \[rip\+0x[0-9a-f]+\]\s*#\s*(0x[0-9a-f]+),\s*rax/i);
      if (sm) { global = sm[1].toLowerCase(); break; }
    }
    killStrings.push({ name, ref: '0x' + lines[li].addr.toString(16), global: global || null });
    if (global && !sinks.has(global)) sinks.set(global, name + ' (runtime)');
  }

  // a `call qword ptr [rip+disp]  # 0xADDR` (or absolute [0xADDR]) hits a sink
  // whenever any hex in the line is a known sink VA (IAT slot or runtime global)
  const callSink = (inst) => {
    if (!/^call\s+qword ptr \[/i.test(inst)) return null;
    for (const m of inst.matchAll(/0x[0-9a-f]+/gi)) {
      const a = m[0].toLowerCase();
      if (sinks.has(a)) return sinks.get(a);
    }
    return null;
  };

  const killCallSites = [];
  for (const l of lines) {
    const f = callSink(l.inst);
    if (f) killCallSites.push({ addr: '0x' + l.addr.toString(16), func: f });
  }

  const tables = resolveDispatchTables(dis);
  const handlerAddrs = new Set(tables.flatMap(t => t.entries.map(e => parseInt(e.handler, 16))));

  // scan a handler window for sink calls; also collect direct calls to local
  // helper functions (kill often sits one call deeper)
  const scanWindow = (startIdx, maxLen) => {
    const direct = [];
    const locals = new Set();
    for (let j = startIdx; j < lines.length && j < startIdx + maxLen; j++) {
      const l = lines[j];
      const f = callSink(l.inst);
      if (f) direct.push(f);
      const cm = l.inst.match(/^call\s+(0x[0-9a-f]+)$/i);
      if (cm) { const t = parseInt(cm[1], 16); if (idxByAddr.has(t)) locals.add(idxByAddr.get(t)); }
      if (direct.length >= 4) break;
      if (j > startIdx) {
        if (handlerAddrs.has(l.addr)) break;   // next case's handler begins
        if (/^ret\b/.test(l.inst)) break;
        if (l.inst.match(/^(?:cmp|test)\s+\S+,\s*0x[0-9a-f]{5,}$/i)) break;
      }
    }
    return { direct, locals };
  };

  const results = new Map(); // code -> {ioctl, handlerStart, killCalls, confidence, via}
  const add = (code, startIdx, calls, via) => {
    if (!calls.length) return;
    const rec = results.get(code) || { ioctl: code, handlerStart: '0x' + lines[startIdx].addr.toString(16), killCalls: [], confidence: 'medium' };
    rec.killCalls.push(...calls);
    rec.confidence = rec.killCalls.length >= 2 ? 'high' : 'medium';
    if (via) rec.via = via;
    results.set(code, rec);
  };

  // primary: exact dispatch tables
  for (const tb of tables) {
    for (const e of tb.entries) {
      const si = idxByAddr.get(parseInt(e.handler, 16));
      if (si === undefined) continue;
      const w = scanWindow(si, 120);
      add(e.code, si, w.direct, 'dispatch');
      const viaLocal = [];
      for (const li of [...w.locals].slice(0, 8)) {
        for (let j = li; j < lines.length && j < li + 250; j++) {
          const f = callSink(lines[j].inst);
          if (f) viaLocal.push(f);
        }
      }
      add(e.code, si, viaLocal, 'dispatch+local');
    }
  }

  // fallback: legacy `cmp/test reg, imm; branch` walker (no sub-base dispatch)
  const NOT_EQ = new Set(['jne', 'jnz']);
  let lastCmp = null;
  for (let i = 0; i < lines.length; i++) {
    const cur = lines[i];
    const cm = cur.inst.match(/^(?:cmp|test)\s+\S+,\s*(0x[0-9a-f]+)$/i);
    if (cm) { lastCmp = parseInt(cm[1], 16); continue; }
    const bm = cur.inst.match(/^(je|jz|jne|jnz)\s+(0x[0-9a-f]+)$/i);
    if (!bm || lastCmp === null) continue;
    const cond = bm[1].toLowerCase();
    const imm = lastCmp; lastCmp = null;
    let startAddr;
    if (NOT_EQ.has(cond)) { const nx = lines[i + 1]; if (!nx) continue; startAddr = nx.addr; }
    else startAddr = parseInt(bm[2], 16);
    const startIdx = idxByAddr.get(startAddr);
    if (startIdx === undefined) continue;
    const w = scanWindow(startIdx, 120);
    add('0x' + imm.toString(16), startIdx, w.direct, 'cmp-fallback');
  }

  const candidateIoctls = [...results.values()].sort((a, b) =>
    (b.confidence === 'high') - (a.confidence === 'high'));
  return {
    available: sinks.size > 0,
    reason: sinks.size > 0 ? undefined : 'no kill-primitive import (primitive may be built via MmGetSystemRoutineAddress / APC)',
    killImports,
    killStrings: killStrings.slice(0, 20),
    killCallSites: killCallSites.slice(0, 40),
    candidateIoctls: candidateIoctls.slice(0, 30),
  };
}

/*
 * Detect IOCTL "base normalization": many drivers dispatch by
 *   sub  reg, 0xTYPE0000     ; strip the resource-type field, switch on the rest
 * The 0xTYPE0000 (lower 16 bits zero, upper non-zero) is the driver's IOCTL
 * namespace base. Every real IOCTL is base + small offset. This is the
 * mathematically-stable signature that survives even when the full IOCTL
 * constant (e.g. 0x22201C) is not present as a single immediate.
 */
function detectIoctlBase(dis) {
  const out = [];
  for (const l of parseDisasm(dis)) {
    const m = l.inst.match(/^sub\s+\w+,\s*0x([0-9a-f]+)$/i);
    if (!m) continue;
    const v = parseInt(m[1], 16) >>> 0;
    // a dispatch base: METHOD+ACCESS bits zero, a resource-type field present,
    // and not a full 32-bit constant (those are usually >= 0x80000000 or odd)
    if ((v & 3) === 0 && (v >> 16) !== 0 && v < 0x80000000 && v >= 0x10000)
      out.push({ base: '0x' + v.toString(16), type: (v >> 16) & 0xffff, at: '0x' + l.addr.toString(16) });
  }
  // de-dup by base
  const seen = new Set(); const res = [];
  for (const b of out) { const k = b.base; if (!seen.has(k)) { seen.add(k); res.push(b); } }
  return res.slice(0, 10);
}

// ---------------- packer detection ----------------
function entropy(buf, off, len) {
  if (len <= 0) return 0;
  const freq = new Array(256).fill(0);
  for (let i = off; i < off + len; i++) freq[buf[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) if (freq[i]) { const p = freq[i] / len; e -= p * Math.log2(p); }
  return e;
}
function detectPacker(pe) {
  const flags = [];
  const secNames = pe.sections.map(s => s.name).join(',').toLowerCase();
  if (/\bvmp\b|vmprotect/.test(secNames)) flags.push('VMProtect section');
  if (/upx/.test(secNames)) flags.push('UPX section');
  if (/themida|tinfo/.test(secNames)) flags.push('Themida section');
  if (/aspack/.test(secNames)) flags.push('ASPack section');
  if (/\blzma\b|\bmpress/.test(secNames)) flags.push('LZMA/MPRESS section');
  // per-section entropy
  const ent = {};
  for (const s of pe.sections) {
    const len = Math.min(s.rawSize, pe.buf.length - s.rawPtr);
    ent[s.name] = +entropy(pe.buf, s.rawPtr, len).toFixed(3);
  }
  // big compressed section
  for (const s of pe.sections) if (ent[s.name] > 7.5 && s.rawSize > 0x2000) flags.push(`high entropy ${s.name} (${ent[s.name]})`);
  return { flags, sectionEntropy: ent };
}

// ---------------- main per-file analysis ----------------
function analyze(file) {
  let raw = fs.readFileSync(file);
  const r = {
    name: path.basename(file),
    md5: md5(raw), sha256: sha256(raw), size: raw.length,
    sections: [], imports: {}, delayImports: {}, exports: [],
    strings: { devices: [], ports: [], guids: [] },
    killScore: 0, killVerdict: 'NONE', killHits: [],
    xrefs: {}, ioctls: [], packer: { flags: [], sectionEntropy: {} },
    minifilter: false, deviceGuess: null, portGuess: null, verdict: 'NO-DEVICE',
  };
  const pe = parsePE(raw);
  r.machine = pe.is64 ? 'x64' : (pe.machine === 0x14c ? 'x86' : '0x' + pe.machine.toString(16));
  r.timestamp = '0x' + pe.timestamp.toString(16);
  r.sections = pe.sections.map(s => ({
    name: s.name, vaddr: '0x' + s.vaddr.toString(16), vsize: s.vsize,
    rawSize: s.rawSize, code: s.isCode, exec: s.isExec,
  }));
  r.imports = parseImports(pe);
  r.delayImports = parseDelayImports(pe);
  r.exports = parseExports(pe);

  const strs = extractStrings(raw);
  const cat = categorizeStrings(strs, pe);
  r.strings = cat;
  // keep only interesting device/port strings, capped
  r.strings.devices = cat.devices.slice(0, 60);
  r.strings.ports = cat.ports.slice(0, 60);
  r.strings.guids = cat.guids.slice(0, 30);

  const allStr = [...strs.ascii, ...strs.utf16].map(x => ({ s: x.s, rva: pe.offToVa(x.off) >= 0 ? '0x' + pe.offToVa(x.off).toString(16) : null }));
  const kill = scoreKill(r.imports, r.delayImports, allStr);
  r.killScore = kill.score; r.killVerdict = kill.verdict; r.killHits = kill.hits;

  // xrefs for device strings
  const devStrs = cat.devices.map(d => ({ s: d.s, rva: d.rva })).filter(d => d.rva);
  r.xrefs = xrefsStrings(pe, devStrs);

  const flat = Object.values(r.imports).flat().concat(Object.values(r.delayImports).flat()).concat(allStr.map(s => s.s));
  const hasFlt = flat.some(f => /FltRegisterFilter|FltCreateCommunicationPort/.test(f));
  const hasRaw = flat.some(f => /IoCreateDevice|IoCreateSymbolicLink/.test(f));
  r.minifilter = hasFlt;

  const dis = disasm(file);
  r.ioctls = ioctlCandidates(pe, dis);
  r.ioctlBase = detectIoctlBase(dis);
  r.dispatch = resolveDispatchTables(dis);
  r.pwn = pwnCorrelate(pe, dis, allStr);
  r.packer = detectPacker(pe);

  // verdict
  const devs = cat.devices.map(d => d.s);
  if (hasFlt && hasRaw) r.verdict = 'HYBRID (minifilter+raw device)';
  else if (hasFlt) r.verdict = 'MINIFILTER';
  else if (hasRaw || devs.length) r.verdict = 'RAW-DEVICE';
  else r.verdict = 'NO-DEVICE';
  // device guess: prefer a DosDevices entry whose tail is non-empty (skip bare prefixes)
  let guess = null;
  const tail = (d, marker) => {
    const p = d.indexOf(marker);
    if (p < 0) return '';
    return d.slice(p + marker.length).replace(/[*%\\].*$/, '').trim();
  };
  const dd = devs.find(d => tail(d, 'DosDevices\\').length > 0);
  if (dd) guess = '\\\\.\\' + tail(dd, 'DosDevices\\');
  else {
    const dev = devs.find(d => tail(d, 'Device\\').length > 0 && !/HarddiskVolume|SystemRoot/i.test(d));
    if (dev) guess = '\\\\.\\' + tail(dev, 'Device\\');
  }
  if (!guess) {
    const any = devs.find(d => /\\Device\\|\\DosDevices\\/i.test(d));
    guess = any ? any : null; // null => name is indirect/built, needs devprobe
  }
  r.deviceGuess = guess;

  // port guess (minifilter comm port) — prefer %d/%ws templated names
  let pg = null;
  const portCand = cat.ports.map(p => p.s);
  pg = portCand.find(s => /\\(Kv|.*)(Port|port)/.test(s) && !/\\.*\\[0-9]/.test(s))
      || portCand.find(s => /[Pp]ort%[dsuw]/.test(s))
      || portCand.find(s => /[Pp]ort/.test(s) && s.startsWith('\\'));
  r.portGuess = pg || null;
  return r;
}

function printReport(r) {
  const L = [];
  L.push('================================================================');
  L.push(`DRVRE :: ${r.name}  [${r.machine}]  ${r.size} B`);
  L.push(`md5=${r.md5}`);
  L.push('----------------------------------------------------------------');
  L.push('VERDICT: ' + r.verdict + (r.deviceGuess ? `   deviceGuess=${r.deviceGuess}` : '') + (r.portGuess ? `   portGuess=${r.portGuess}` : ''));
  L.push('KILL: ' + r.killVerdict + ` (score ${r.killScore})` + (r.minifilter ? '   [minifilter]' : ''));
  if (r.packer.flags.length) L.push('PACKER: ' + r.packer.flags.join(', '));
  L.push('sections: ' + r.sections.map(s => `${s.name}${s.code ? 'C' : ''}/${'0x' + s.vaddr}/${s.rawSize}`).join('  '));
  L.push('--- imports ---');
  for (const dll in r.imports) L.push(`  ${dll}: ${r.imports[dll].join(', ')}`);
  for (const dll in r.delayImports) L.push(`  [delay] ${dll}: ${r.delayImports[dll].join(', ')}`);
  L.push('--- devices ---');
  for (const d of r.strings.devices.slice(0, 25)) L.push(`  ${d.s}   ${d.rva || ''}`);
  L.push('--- ports/guids ---');
  for (const d of r.strings.ports.slice(0, 15)) L.push(`  ${d.s}   ${d.rva || ''}`);
  for (const g of r.strings.guids.slice(0, 8)) L.push(`  GUID ${g.s}`);
  L.push('--- kill hits ---');
  for (const h of r.killHits) L.push(`  +${h.w} ${h.rule}  <- ${h.matched}`);
  L.push('--- xrefs (device -> code) ---');
  for (const s in r.xrefs) L.push(`  ${s}: ${r.xrefs[s].length ? r.xrefs[s].join(', ') : 'none (indirect/VMProtect?)'}`);
  L.push('--- ioctls (top) ---');
  for (const o of r.ioctls.slice(0, 12)) L.push(`  ${o.imm}  type=${o.code} access=${o.access} method=${o.method} x${o.freq}`);
  L.push('--- dispatch tables (exact code -> handler) ---');
  if (r.dispatch && r.dispatch.length) {
    for (const t of r.dispatch)
      L.push(`  base ${t.base} @${t.at}: ${t.entries.map(e => `${e.code}->${e.handler}`).join('  ')}${t.default ? `  [default ${t.default}]` : ''}`);
  } else L.push('  (none found)');
  L.push('--- PWN: vulnerable(c) = openable(DACL) ^ dispatched(c) ^ reachesSink(c) ---');
  if (r.ioctlBase && r.ioctlBase.length)
    L.push('  dispatch base: ' + r.ioctlBase.map(b => `${b.base} (type 0x${b.type.toString(16)}) @${b.at}`).join(', ') + '   => kill IOCTL = base + offset');
  const p = r.pwn;
  if (p && p.available) {
    L.push(`  kill imports: ${p.killImports.join(', ') || '-'}`);
    if ((p.killStrings || []).length) {
      L.push(`  runtime-resolved primitives: ${[...new Set(p.killStrings.map(k => k.name))].join(', ')}`);
      for (const k of p.killStrings.slice(0, 8))
        L.push(`    "${k.name}"  lea@${k.ref} -> global ${k.global || '? (store not found)'}`);
    }
    for (const c of (p.candidateIoctls || []).slice(0, 12))
      L.push(`  ${c.ioctl}  [${c.confidence}${c.via ? '/' + c.via : ''}]  handler@${c.handlerStart}  -> ${[...new Set(c.killCalls)].join(', ')}`);
    if (!(p.candidateIoctls || []).length) L.push('  (no dispatch branch resolved to a kill call — primitive may be via a helper function or jump table)');
    L.push(`  kill call sites: ${p.killCallSites.map(k => `${k.addr}:${k.func}`).slice(0, 12).join('  ') || '-'}`);
  } else {
    L.push(`  ${p && p.reason || 'n/a'}`);
  }
  L.push('================================================================');
  return L.join('\n');
}

function main(argv) {
  const args = argv.slice(2);
  const jsonArg = (i) => { const a = args.indexOf(i); return a >= 0 ? args[a + 1] : null; };
  const outJson = jsonArg('--json');
  const jsonDir = jsonArg('--jsondir');
  const batch = args.includes('--batch');

  let files = [];
  const rest = args.filter((a, i) => a !== '--batch' && a !== '--json' && a !== '--jsondir' &&
    args[i - 1] !== '--json' && args[i - 1] !== '--jsondir');
  if (rest.length === 1) {
    const p = rest[0];
    if (fs.statSync(p).isDirectory()) {
      files = fs.readdirSync(p).filter(f => /\.(sys|bin|dll)$/i.test(f)).map(f => path.join(p, f));
    } else files = [p];
  } else {
    console.error('usage: node drvre.js <file|dir> [--json out.json] | <dir> --batch [--jsondir dir]');
    process.exit(2);
  }

  const results = [];
  for (const f of files) {
    let r;
    try { r = analyze(f); } catch (e) { r = { name: path.basename(f), error: String(e && e.message || e) }; }
    results.push(r);
    if (!batch) { console.log(printReport(r)); if (outJson) fs.writeFileSync(outJson, JSON.stringify(r, null, 2)); }
    if (jsonDir) {
      fs.mkdirSync(jsonDir, { recursive: true });
      const nm = path.basename(f).replace(/\.[^.]+$/, '');
      fs.writeFileSync(path.join(jsonDir, `drvre_${nm}.json`), JSON.stringify(r, null, 2));
    }
  }
  if (batch) {
    const summary = results.map(r => ({
      name: r.name, verdict: r.verdict, kill: r.killVerdict, score: r.killScore,
      device: r.deviceGuess, minifilter: r.minifilter, err: r.error,
    }));
    console.log('name\tverdict\tkill(score)\tdevice');
    for (const s of summary) console.log([s.name, s.verdict || '?', `${s.kill}(${s.score ?? 0})`, s.device || '-', s.err || ''].join('\t'));
  }
}
main(process.argv);
