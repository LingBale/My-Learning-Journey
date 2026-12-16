// ============================================================================
//  第 17 课：裸 Syscall 封装与测试 —— 无 IAT 版（MSVC x64）
// ----------------------------------------------------------------------------
//  构建：
//      ml64 /nologo /c 第16课.ntwrite_msvc.asm
//      cl /nologo /std:c++17 /O2 /EHsc /I..\..\include ^
//         /Fe:l16_noiat_msvc.exe "第16课.代码示例（无IAT版·MSVC）.cpp" ^
//         第16课.ntwrite_msvc.obj /link advapi32.lib
//  说明： MSVC x64 无 __asm，存根在 .asm；C 侧 extern "C" 声明。
// ============================================================================

#include <windows.h>
#include <winternl.h>
#include <iostream>
#include <iomanip>
#include <cstring>

#include "EnableDebugPrivilege.h"
#include "IsDebugging.h"
#include "Hash.h"
#include "GetProcAddress.h"

typedef LONG NTSTATUS;

// ---- 与 .asm 对齐的存根声明 ------------------------------------------------
extern "C" NTSTATUS NtWriteVirtualMemorySys(HANDLE ProcessHandle,
                                            PVOID  BaseAddress,
                                            const void* Buffer,
                                            SIZE_T NumberOfBytesToWrite,
                                            PSIZE_T NumberOfBytesWritten,
                                            DWORD  Ssn);

static DWORD ExtractSSN(const BYTE* fn) {
    if (!fn) return 0;
    if (fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8) {
        DWORD ssn = 0; memcpy(&ssn, fn + 4, sizeof(ssn));
        return ssn;
    }
    for (int i = 0; i + 7 < 32; ++i) {
        if (fn[i] == 0xB8 && fn[i + 5] == 0x0F && fn[i + 6] == 0x05) {
            DWORD ssn = 0; memcpy(&ssn, fn + i + 1, sizeof(ssn));
            return ssn;
        }
    }
    return 0;
}

typedef BOOL   (WINAPI *pCreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                                          LPSECURITY_ATTRIBUTES, BOOL, DWORD,
                                          LPVOID, LPCSTR, LPSTARTUPINFOA,
                                          LPPROCESS_INFORMATION);
typedef LPVOID (WINAPI *pVirtualAllocEx)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL   (WINAPI *pReadProcessMemory)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
typedef BOOL   (WINAPI *pVirtualFreeEx)(HANDLE, LPVOID, SIZE_T, DWORD);
typedef BOOL   (WINAPI *pTerminateProcess)(HANDLE, UINT);
typedef BOOL   (WINAPI *pCloseHandle)(HANDLE);

struct ApiFuncs {
    pCreateProcessA     CreateProcessA;
    pVirtualAllocEx     VirtualAllocEx;
    pReadProcessMemory  ReadProcessMemory;
    pVirtualFreeEx      VirtualFreeEx;
    pTerminateProcess   TerminateProcess;
    pCloseHandle        CloseHandle;
    PBYTE               NtWriteVirtualMemory;
    bool                valid;
};

__declspec(noinline) ApiFuncs InitApiFuncs() {
    ApiFuncs f{};
    const DWORD hKernel32 = NHash32::hash("kernel32.dll");
    const DWORD hNtdll    = NHash32::hash("ntdll.dll");

    f.CreateProcessA     = (pCreateProcessA)     GetProcAddressEx(hKernel32, NHash32::hash("CreateProcessA"));
    f.VirtualAllocEx     = (pVirtualAllocEx)     GetProcAddressEx(hKernel32, NHash32::hash("VirtualAllocEx"));
    f.ReadProcessMemory  = (pReadProcessMemory)  GetProcAddressEx(hKernel32, NHash32::hash("ReadProcessMemory"));
    f.VirtualFreeEx      = (pVirtualFreeEx)      GetProcAddressEx(hKernel32, NHash32::hash("VirtualFreeEx"));
    f.TerminateProcess   = (pTerminateProcess)   GetProcAddressEx(hKernel32, NHash32::hash("TerminateProcess"));
    f.CloseHandle        = (pCloseHandle)        GetProcAddressEx(hKernel32, NHash32::hash("CloseHandle"));
    f.NtWriteVirtualMemory = (PBYTE)             GetProcAddressEx(hNtdll,    NHash32::hash("NtWriteVirtualMemory"));

    f.valid = f.CreateProcessA && f.VirtualAllocEx && f.ReadProcessMemory &&
              f.VirtualFreeEx && f.TerminateProcess && f.CloseHandle &&
              f.NtWriteVirtualMemory;
    return f;
}

static void HexDump(const char* tag, const unsigned char* p, SIZE_T n) {
    std::cout << tag;
    for (SIZE_T i = 0; i < n; ++i)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)p[i] << " ";
    std::cout << std::dec << std::endl;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);   // 中文输出不乱码
    std::cout << "============ 第16课 裸Syscall 无IAT版 (MSVC) ============" << std::endl;

    EnableDebugPrivilege();
    if (IsDebuggingA()) { std::cerr << "[-] 检测到调试器" << std::endl; return 0; }

    ApiFuncs f = InitApiFuncs();
    if (!f.valid) { std::cerr << "[-] 函数解析失败" << std::endl; return 1; }
    std::cout << "[+] 全部函数已通过哈希解析" << std::endl;

    DWORD ssn = ExtractSSN(f.NtWriteVirtualMemory);
    if (ssn == 0) { std::cerr << "[-] SSN 提取失败（可能被 Hook）" << std::endl; return 1; }
    std::cout << "[+] SSN(NtWriteVirtualMemory) = 0x" << std::hex << ssn
              << std::dec << " (" << ssn << ")" << std::endl;

    STARTUPINFOA si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!f.CreateProcessA(nullptr, (LPSTR)"C:\\Windows\\System32\\cmd.exe",
                          nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::cerr << "[-] CreateProcessA 失败: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] 靶子进程 PID = " << pi.dwProcessId << std::endl;

    const unsigned char payload[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    const SIZE_T payloadSize = sizeof(payload);

    LPVOID remote = f.VirtualAllocEx(pi.hProcess, nullptr, payloadSize,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::cerr << "[-] VirtualAllocEx 失败" << std::endl;
        f.TerminateProcess(pi.hProcess, 0);
        f.CloseHandle(pi.hThread); f.CloseHandle(pi.hProcess);
        return 1;
    }
    std::cout << "[+] 远程缓冲区 = 0x" << std::hex << (uintptr_t)remote
              << std::dec << std::endl;

    SIZE_T written = 0;
    NTSTATUS st = NtWriteVirtualMemorySys(pi.hProcess, remote, payload,
                                          payloadSize, &written, ssn);
    std::cout << "[*] 裸 syscall: status=0x" << std::hex << (unsigned)st << std::dec
              << "  written=" << written << std::endl;

    unsigned char back[sizeof(payload)] = { 0 };
    SIZE_T got = 0;
    BOOL ok = f.ReadProcessMemory(pi.hProcess, remote, back, payloadSize, &got);
    bool matched = (st == 0 && ok && got == payloadSize &&
                    memcmp(back, payload, payloadSize) == 0);
    HexDump("[+] 期望: ", payload, payloadSize);
    HexDump("[+] 实际: ", back, payloadSize);
    std::cout << (matched ? "[PASS] " : "[FAIL] ")
              << "无 IAT + 裸 syscall 写入校验" << std::endl;

    f.VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
    f.TerminateProcess(pi.hProcess, 0);
    f.CloseHandle(pi.hThread);
    f.CloseHandle(pi.hProcess);
    return matched ? 0 : 1;
}


