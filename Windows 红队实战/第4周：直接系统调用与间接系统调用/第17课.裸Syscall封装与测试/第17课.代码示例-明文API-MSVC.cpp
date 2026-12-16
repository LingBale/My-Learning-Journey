// ============================================================================
//  第 17 课：裸 Syscall 封装与测试 —— 明文 API 版（MSVC x64）
// ----------------------------------------------------------------------------
//  构建（Developer Command Prompt）：
//      ml64 /nologo /c 第16课.ntwrite_msvc.asm
//      cl /nologo /std:c++17 /O2 /EHsc /Fe:l16_api_msvc.exe ^
//         "第16课.代码示例（明文API版·MSVC）.cpp" 第16课.ntwrite_msvc.obj
//  关键：MSVC x64 不支持 __asm 内联汇编，存根必须写在 .asm 里，由 ml64 汇编。
//        C 侧必须 extern "C" 声明，否则 C++ 名字修饰会让链接器找不到符号。
// ============================================================================

#include <windows.h>
#include <winternl.h>
#include <iostream>
#include <iomanip>
#include <cstring>

typedef LONG NTSTATUS;

// ---- 与 .asm 中对齐的存根声明（MSVC 侧必须 extern "C"） --------------------
extern "C" NTSTATUS NtWriteVirtualMemorySys(HANDLE ProcessHandle,
                                            PVOID  BaseAddress,
                                            const void* Buffer,
                                            SIZE_T NumberOfBytesToWrite,
                                            PSIZE_T NumberOfBytesWritten,
                                            DWORD  Ssn);

static const char* kTargetExe = "C:\\Windows\\System32\\cmd.exe";
static const unsigned char kPayload[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
static const SIZE_T kPayloadSize = sizeof(kPayload);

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

static void HexDump(const char* tag, const unsigned char* p, SIZE_T n) {
    std::cout << tag;
    for (SIZE_T i = 0; i < n; ++i)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)p[i] << " ";
    std::cout << std::dec << std::endl;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);   // 中文输出不乱码
    std::cout << "============ 第16课 裸Syscall 明文API版 (MSVC) ============" << std::endl;

    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) { std::cerr << "[-] GetModuleHandleA(ntdll) 失败" << std::endl; return 1; }

    BYTE* pNtWrite = (BYTE*)GetProcAddress(hNtdll, "NtWriteVirtualMemory");
    if (!pNtWrite) { std::cerr << "[-] 解析 NtWriteVirtualMemory 失败" << std::endl; return 1; }

    std::cout << "[*] ntdll!NtWriteVirtualMemory = 0x" << std::hex
              << (uintptr_t)pNtWrite << std::dec << std::endl;
    HexDump("[*] 前 8 字节 = ", pNtWrite, 8);

    DWORD ssnWrite = ExtractSSN(pNtWrite);
    if (ssnWrite == 0) {
        std::cerr << "[-] SSN 提取失败：存根被 Hook 或版本存根格式不同" << std::endl;
        return 1;
    }
    std::cout << "[+] SSN(NtWriteVirtualMemory) = 0x" << std::hex << ssnWrite
              << std::dec << " (" << ssnWrite << ")" << std::endl;

    STARTUPINFOA si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, (LPSTR)kTargetExe, nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi)) {
        std::cerr << "[-] CreateProcessA 失败: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] 靶子进程 PID = " << pi.dwProcessId << std::endl;

    LPVOID remote = VirtualAllocEx(pi.hProcess, nullptr, kPayloadSize,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        std::cerr << "[-] VirtualAllocEx 失败: " << GetLastError() << std::endl;
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return 1;
    }
    std::cout << "[+] 远程缓冲区 = 0x" << std::hex << (uintptr_t)remote
              << std::dec << std::endl;

    SIZE_T written = 0;
    NTSTATUS st = NtWriteVirtualMemorySys(pi.hProcess, remote, kPayload,
                                          kPayloadSize, &written, ssnWrite);
    std::cout << "[*] 裸 syscall: status=0x" << std::hex << (unsigned)st << std::dec
              << (st == 0 ? " (STATUS_SUCCESS)" : " (FAILED)")
              << "  written=" << written << std::endl;
    if (st != 0) {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return 1;
    }

    unsigned char back[kPayloadSize] = { 0 };
    SIZE_T got = 0;
    BOOL ok = ReadProcessMemory(pi.hProcess, remote, back, kPayloadSize, &got);
    bool matched = (ok && got == kPayloadSize &&
                    memcmp(back, kPayload, kPayloadSize) == 0);
    std::cout << "[*] ReadProcessMemory ok=" << ok << " got=" << got << std::endl;
    HexDump("[+] 期望: ", kPayload, kPayloadSize);
    HexDump("[+] 实际: ", back, kPayloadSize);

    SIZE_T written2 = 0;
    BOOL kb = WriteProcessMemory(pi.hProcess, remote, kPayload, kPayloadSize, &written2);
    std::cout << "[*] 对照 kernel32!WriteProcessMemory: ok=" << kb
              << " written=" << written2 << std::endl;

    std::cout << (matched ? "[PASS] " : "[FAIL] ")
              << "SSN 动态提取 -> 裸 syscall 写入 -> 回读校验" << std::endl;

    VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return matched ? 0 : 1;
}


