#include <Windows.h>
#include <TlHelp32.h>

#include "terminator.hpp"
#include <vector>
#include <string>
#include <algorithm>
#include <unordered_set>
#include <cctype>
#include <cstdio>

namespace {
    constexpr DWORD IOCTL_KILL_PROCESS = 0x222040;
    constexpr const wchar_t* DRIVER_PATH = L"\\\\.\\HtAntiCheatDriver";
    constexpr DWORD REQUEST_MAGIC = 0xFA123456;

    struct KillRequest {
        DWORD magic;
        DWORD pid;
    };

    // Caller auth: the driver requires the calling process to have loaded
    // DLLs named QmGUI4.dll, QmGUI.dll and gameuirender.dll (any PE works).
    const wchar_t* AUTH_DLLS[] = { L"QmGUI4.dll", L"QmGUI.dll", L"gameuirender.dll" };

    std::string ToLower(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
            [](unsigned char c) { return std::tolower(c); });
        return s;
    }

    void LoadAuthDlls() {
        wchar_t exePath[MAX_PATH];
        if (!GetModuleFileNameW(NULL, exePath, MAX_PATH)) return;
        for (const wchar_t* dll : AUTH_DLLS) {
            wchar_t dst[MAX_PATH];
            wcsncpy_s(dst, exePath, MAX_PATH);
            wchar_t* dot = wcsrchr(dst, L'.');
            if (dot) *dot = L'\0';
            wcscat_s(dst, MAX_PATH, dll);
            if (GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES) {
                if (!CopyFileW(exePath, dst, FALSE)) continue;
            }
            HMODULE h = LoadLibraryW(dst);
            if (h) {
                printf("[+] Auth module loaded: %s\n", dll);
            } else {
                printf("[-] Failed to load auth module %s. Error: %lu\n", dll, GetLastError());
            }
        }
    }
}

std::vector<DWORD> Terminator::GetProcessPids(const std::vector<std::string>& names) {
    std::vector<DWORD> result;
    if (names.empty()) return result;

    std::unordered_set<std::string> nameSet;
    for (const auto& n : names) {
        nameSet.insert(ToLower(n));
    }

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return result;
    }

    PROCESSENTRY32 pe32{};
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hSnapshot, &pe32)) {
        do {
            std::string exeName;
#ifdef UNICODE
            int sizeNeeded = WideCharToMultiByte(CP_UTF8, 0, pe32.szExeFile, -1, nullptr, 0, nullptr, nullptr);
            if (sizeNeeded > 0) {
                exeName.resize(sizeNeeded - 1);
                WideCharToMultiByte(CP_UTF8, 0, pe32.szExeFile, -1, &exeName[0], sizeNeeded, nullptr, nullptr);
            }
#else
            exeName = pe32.szExeFile;
#endif
            if (nameSet.find(ToLower(exeName)) != nameSet.end()) {
                result.push_back(pe32.th32ProcessID);
            }
        } while (Process32Next(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);
    return result;
}

void Terminator::ProcessKill(const std::vector<std::string>& processNames) {
    if (processNames.empty()) return;

    LoadAuthDlls();

    HANDLE hDevice = CreateFileW(DRIVER_PATH, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hDevice == INVALID_HANDLE_VALUE) {
        printf("[-] Failed to open driver handle. Error: %lu\n", GetLastError());
        return;
    }
    printf("[+] Connected to driver. Monitoring for processes...\n");

    DWORD bytesReturned;

    while (true) {
        bytesReturned = 0;
        const std::vector<DWORD> pids = GetProcessPids(processNames);
        for (DWORD pid : pids) {
            printf("[*] Sending IOCTL 0x222040 to terminate PID %lu...\n", pid);

            KillRequest req{};
            req.magic = REQUEST_MAGIC;
            req.pid = pid;
            BOOL success = DeviceIoControl(hDevice, IOCTL_KILL_PROCESS,
                                           &req, sizeof(req),
                                           nullptr, 0,
                                           &bytesReturned, nullptr);

            if (!success) {
                printf("[-] DeviceIoControl failed for PID %lu. Error: %lu\n", pid, GetLastError());
            } else {
                printf("[+] Success! IOCTL sent for PID %lu.\n", pid);
            }
        }
        Sleep(300);
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        printf("Usage: %s -proc <process_name1> [process_name2] ...\n", argv[0]);
        return 1;
    }

    if (std::string(argv[1]) != "-proc") {
        printf("Unknown command: %s\n", argv[1]);
        return 1;
    }

    std::vector<std::string> processNames;
    for (int i = 2; i < argc; ++i) {
        processNames.emplace_back(argv[i]);
    }

    Terminator terminator;
    terminator.ProcessKill(processNames);
    return 0;
}
