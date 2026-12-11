# tools/ — devtools для пайплайна Terminator

## drvre.js — RE-чекер kernel-драйверов

Один прогон по `.sys` = все данные, которые ревёрс/pwn-суб-агентам нужны 100%.
Node >= 14, без npm. Для дисассембли использует `C:\gcc\bin\objdump.exe` (`-d -M intel`).

### Запуск
```bat
node tools\drvre.js <file.sys>                 :: полный репорт в stdout
node tools\drvre.js <file.sys> --json out.json :: + JSON-спец
node tools\drvre.js <dir> --batch              :: таблица по каталогу
node tools\drvre.js <dir> --batch --jsondir S  :: + specs\drvre_<name>.json на каждый
```

### Что выдаёт (репорт + JSON)
| Поле | Что это | Зачем |
|---|---|---|
| `verdict` | `RAW-DEVICE` / `MINIFILTER` / `HYBRID (minifilter+raw device)` / `NO-DEVICE` | как киллить (DeviceIoControl vs FilterSendMessage) |
| `deviceGuess` / `portGuess` | `\\.<name>` / `\KvPort%d` | куда подключаться |
| `strings.devices/ports/guids` | device/comm/GUID-строки **с RVA** | xref-точки |
| `xrefs` | кодовые оффсеты `lea rip-rel` на device-строки; `none` = строка строится динамически (VMP/indirect) | где в коде живёт имя |
| `killScore` / `killVerdict` | `KILL-LIKELY` / `PARTIAL` / `NONE` по импортам+строкам (ZwTerminateProcess, PsLookupProcess, APC, IoCreate*, Flt*) | стоит ли лезть |
| `ioctls` | кандидаты IOCTL (immediate), **отфильтрованы ASCII-теги** (`0x41534456`="VDAS" исключается) | список кодов |
| `ioctlBase` | **dispatch-base**: `sub reg, 0xTYPE0000` — namespace IOCTL (`kill IOCTL = base + offset`) | математическая сигнатура диспетчера |
| `pwn.killImports` | kill-импорты (IAT) | есть ли примитив по имени |
| `pwn.killCallSites` | все `call [__imp_ZwTerminateProcess]` с адресами | где именно килл |
| `pwn.candidateIoctls` | correlation: `cmp reg,0xIOCTL; jne` → блок → kill-call | **уязвимый IOCTL** (если диспетчер честный) |
| `packer` | VMP/UPX/Themida/ASPack + энтропия секций | не лезть вслепую |
| `minifilter` | `true` если FltRegisterFilter | комм-порт путь |
| `error` | `corrupted (U+FFFD)` = битый сэмпл, пере-скачать | не тратить время |

### Как находим уязвимый IOCTL (метод)
Три независимых детерминированных предиката, пересечение = 100% ответ:
1. **ACL-гейт** — можно ли открыть device. Статически: импорты `RtlCreateWellKnownSid`/`RtlAddAccessAllowedAce`/`IoCreateDevice`/`FltCreateCommunicationPort` (у AV-драйверов часто строится в рантайме → не видно). **Эмпирически: `devprobe.exe -check <name>` — если CreateFileW открыл, device доступен.**
2. **Namespace IOCTL** — `ioctlBase` (нормализация `sub reg,0xTYPE0000`) или литералы `ioctls`. Даёт множество кодов.
3. **Kill-sink reachability** — `killCallSites` + `candidateIoctls`: какой код/обработчик ведёт на `ZwTerminateProcess`/APC.

`vulnerable_ioctl(D) = { c ∈ codes(D) | reachable(handler(c)) ∩ KillSinks ≠ ∅ }`, при `openable(D)`.

### Честные ограничения
- **Runtime-resolved примитивы**: AV/anti-cheat резолвят `ZwTerminateProcess` через `MmGetSystemRoutineAddress` — IAT-корреляция не сработает (`pwn.available:false`), но `killCallSites` всё равно найдёт точку по xref на вызов.
- **Jump-table / type-dispatch**: если диспетчер `switch(code>>16)` или `sub code, base; jmp [table]` — `candidateIoctls` пуст, но `ioctlBase` + `ioctls` дают namespace, а `killCallSites` — точку килла; суб-агент добирает offset вручную.
- **Битые сэмплы** (U+FFFD): `ilbwasys.sys`, `MonProcessControl.sys`, `ProcessMonitorDriver.sys` — пере-скачать из LOLDrivers.

### Подтверждено на референсах
- `kvcore.sys` → `MINIFILTER`, `portGuess=\KvPort%d`, `KILL-LIKELY` ✅
- `Alinubx.sys` → `deviceGuess=\\.\Alinubx` ✅ (device строится динамически, xref=none)
- `CcProtect.sys` → `deviceGuess=\\.\CcProtect` ✅
- `wsftprm.sys` → `ioctlBase=0x222000` → kill IOCTL `0x22201C = base+0x1C` ✅ (совпадает с эксплойтом)
