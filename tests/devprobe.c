// devprobe.c - discover which DOS device a driver actually creates.
// 100%-working primitive only: CreateFileW (same call the 6 PASS killers use).
//
// Usage:
//   devprobe.exe -probe <drvPath> <svcName> [-wait <sec>]
//     extracts candidate device names from the .sys (utf16+ascii strings),
//     probes them with CreateFileW, loads the driver via sc.exe, probes again,
//     reports candidates that NEWLY open (= device the driver created).
//   devprobe.exe -check <name> [name2 ...]
//     just probe given DOS names (\\.<name>) now.
#include <Windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

static int TryOpen(const char* dosName) {
    wchar_t w[512];
    MultiByteToWideChar(CP_UTF8, 0, dosName, -1, w, 512);
    HANDLE h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return (int)GetLastError();
    CloseHandle(h);
    return 0;
}

typedef struct { char name[256]; int openedBefore; } Cand;

static int HasCI(const char* s, const char* sub) {
    size_t sl = strlen(s), pl = strlen(sub);
    if (pl > sl) return 0;
    for (size_t i = 0; i + pl <= sl; i++)
        if (strncasecmp(s + i, sub, pl) == 0) return 1;
    return 0;
}

static void AddCand(Cand* arr, int* n, int cap, const char* nm) {
    if (!nm || !nm[0]) return;
    size_t len = strlen(nm);
    if (len < 2 || len > 250) return;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)nm[i];
        if (!isalnum(c) && c != '\\' && c != '.' && c != '_' && c != '-' && c != '$') return;
    }
    for (int i = 0; i < *n; i++) if (_stricmp(arr[i].name, nm) == 0) return;
    if (*n < cap) { strncpy(arr[*n].name, nm, 255); arr[*n].name[255] = 0; arr[*n].openedBefore = 0; (*n)++; }
}

// from a raw string, if it looks like a device path, produce a DOS name
static void ExtractFromStr(Cand* arr, int* n, int cap, const char* s) {
    const char* p = s;
    if (strncasecmp(p, "\\\\", 2) == 0) p += 2;
    else if (*p == '\\') p += 1;
    // skip "Device\" / "DosDevices\" / "?" "\" prefixes
    for (;;) {
        if (strncasecmp(p, "Device\\", 7) == 0) { p += 7; break; }
        if (strncasecmp(p, "DosDevices\\", 11) == 0) { p += 11; break; }
        if (*p == '?' && p[1] == '\\') { p += 2; continue; }
        break;
    }
    // take up to next backslash
    const char* end = p;
    while (*end && *end != '\\' && end - p < 250) end++;
    if (end == p) return;
    char tmp[256];
    int len = (int)(end - p);
    memcpy(tmp, p, len); tmp[len] = 0;
    AddCand(arr, n, cap, tmp);
}

// scan buffer for ascii & utf16 strings, feed device-ish ones to ExtractFromStr
static void ScanStrings(const unsigned char* b, size_t len, Cand* arr, int* n, int cap) {
    // ascii
    for (size_t i = 0; i < len; i++) {
        if (isprint(b[i])) {
            size_t j = i;
            while (j < len && isprint(b[j]) && j - i < 200) j++;
            if (j - i >= 6) {
                char s[208];
                memcpy(s, b + i, j - i); s[j - i] = 0;
                if (HasCI(s, "device") || HasCI(s, "\\"))
                    ExtractFromStr(arr, n, cap, s);
                i = j - 1;
            }
        }
    }
    // utf16le
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (b[i + 1] == 0 && isprint(b[i])) {
            size_t j = i;
            while (j + 1 < len && b[j + 1] == 0 && isprint(b[j]) && (j - i) / 2 < 200) j += 2;
            if ((j - i) / 2 >= 6) {
                char s[208];
                for (size_t k = i, k2 = 0; k < j; k += 2, k2++) s[k2] = (char)b[k];
                s[(j - i) / 2] = 0;
                if (HasCI(s, "device") || HasCI(s, "\\"))
                    ExtractFromStr(arr, n, cap, s);
            }
        }
    }
}

int main(int argc, char** argv) {
    if (argc >= 2 && strcmp(argv[1], "-check") == 0) {
        for (int i = 2; i < argc; i++) {
            char full[300];
            snprintf(full, sizeof(full), "\\\\.\\%s", argv[i]);
            int err = TryOpen(full);
            printf("%-40s %s (err %d)\n", full, err == 0 ? "OPENED" : "fail", err);
        }
        return 0;
    }

    if (argc >= 4 && strcmp(argv[1], "-probe") == 0) {
        const char* drv = argv[2];
        const char* svc = argv[3];
        int waitsec = 3;
        if (argc >= 6 && strcmp(argv[4], "-wait") == 0) waitsec = atoi(argv[5]);

        FILE* f = fopen(drv, "rb");
        if (!f) { printf("[-] cannot open %s\n", drv); return 1; }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        unsigned char* buf = (unsigned char*)malloc(sz);
        if (fread(buf, 1, sz, f) != (size_t)sz) { printf("[-] read error\n"); return 1; }
        fclose(f);

        // strip metadata line (up to first CRLF) - our driver files have it
        size_t off = 0;
        if (sz > 4 && buf[0] != 'M') {
            for (size_t i = 0; i + 1 < sz; i++) {
                if (buf[i] == '\r' && buf[i + 1] == '\n') { off = i + 2; break; }
            }
        }
        // sanity: after strip must be MZ
        if (buf[off] != 'M' || buf[off + 1] != 'Z') {
            printf("[!] no MZ at stripped offset 0x%lx, scanning whole file\n", (unsigned long)off);
            off = 0;
        }

        Cand arr[4096];
        int n = 0;
        ScanStrings(buf + off, sz - off, arr, &n, 4096);
        // also base name of the driver file as candidate
        const char* base = strrchr(drv, '\\');
        if (base) base++; else base = drv;
        char baseNoExt[256];
        strncpy(baseNoExt, base, 255);
        char* dot = strrchr(baseNoExt, '.');
        if (dot) *dot = 0;
        AddCand(arr, &n, 4096, baseNoExt);

        printf("[*] %d candidates from strings\n", n);

        // before: which candidates are already openable
        for (int i = 0; i < n; i++) {
            char full[300];
            snprintf(full, sizeof(full), "\\\\.\\%s", arr[i].name);
            arr[i].openedBefore = (TryOpen(full) == 0);
        }

        char cmd[2048];
        snprintf(cmd, sizeof(cmd),
                 "sc.exe delete \"%s\" >nul 2>&1 & sc.exe create \"%s\" type= kernel start= demand binPath= \"%s\" >nul 2>&1 & sc.exe start \"%s\" >nul 2>&1",
                 svc, svc, drv, svc);
        system(cmd);
        Sleep(waitsec * 1000);

        int fresh = 0;
        printf("=== NEWLY OPENABLE (driver device) ===\n");
        for (int i = 0; i < n; i++) {
            char full[300];
            snprintf(full, sizeof(full), "\\\\.\\%s", arr[i].name);
            int err = TryOpen(full);
            if (err == 0 && !arr[i].openedBefore) {
                printf("+ OPENED: %s\n", full);
                fresh++;
            }
        }
        if (fresh == 0) {
            printf("(none of the candidates newly opened)\n");
            printf("--- candidates for manual check ---\n");
            for (int i = 0; i < n && i < 60; i++)
                printf("  \\\\.\\%s\n", arr[i].name);
        }

        snprintf(cmd, sizeof(cmd), "sc.exe stop \"%s\" >nul 2>&1 & sc.exe delete \"%s\" >nul 2>&1", svc, svc);
        system(cmd);
        printf("[*] driver stopped/deleted\n");
        free(buf);
        return 0;
    }

    printf("Usage: devprobe.exe -probe <drvPath> <svc> [-wait <sec>] | -check <name> [...]\n");
    return 1;
}
