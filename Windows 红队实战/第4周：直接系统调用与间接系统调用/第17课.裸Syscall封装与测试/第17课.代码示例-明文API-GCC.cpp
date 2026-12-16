// ============================================================================
//  第 17 课：裸 Syscall 封装与测试 —— 明文 API 版（GCC / MinGW-w64 x86_64）
// ----------------------------------------------------------------------------
//  构建： g++ -std=c++17 -O2 -o l16_api_gcc.exe "第16课.代码示例（明文API版·GCC）.cpp"
//  说明： 全部用明文 API 名解析地址，目的是"看懂原理"；无 IAT 版见同目录另一份。
//  本机实测（Windows 11 / GCC 16.1.0）：SSN=0x3A、status=0x00000000、
//         written=6、ReadProcessMemory 比对一致。
// ============================================================================

#include <windows.h>
#include <winternl.h>
#include <iostream>
#include <iomanip>
#include <cstring>

typedef LONG NTSTATUS;

// ----------------------------------------------------------------------------
// 目标进程：cmd.exe（实验时改成你自己启动的测试进程更好）
// 注意：Win10/11 的 C:\Windows\System32\calc.exe 只是 UWP 转发器，启动后立刻退出、
//       把界面交给 CalculatorApp.exe，对它注入必然失败。要注计算器请改注入
//       CalculatorApp.exe（先手动启动它）。
// ----------------------------------------------------------------------------
static const char* kTargetExe = "C:\\Windows\\System32\\cmd.exe";

// 只写入、不执行的验证载荷：mov eax, 42; ret
static const unsigned char kPayload[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
static const SIZE_T kPayloadSize = sizeof(kPayload);

// ----------------------------------------------------------------------------
// 裸 syscall 存根（GCC 原生写法）
// 前 5 个是 NtWriteVirtualMemory 的真实参数，第 6 个是 SSN：
// [rsp+0x28] = 第 5 参数，[rsp+0x30] = SSN。存根内绝不 sub rsp。
// ----------------------------------------------------------------------------
__attribute__((naked))
NTSTATUS NtWriteVirtualMemorySys(HANDLE ProcessHandle,
                                 PVOID  BaseAddress,
                                 const void* Buffer,
                                 SIZE_T NumberOfBytesToWrite,
                                 PSIZE_T NumberOfBytesWritten,
                                 DWORD  Ssn) {
    __asm__ volatile(
        "movq %rcx, %r10\n\t"        // 第 1 参数从 RCX 搬到 R10
        "movl 0x30(%rsp), %eax\n\t"  // EAX = SSN（第 6 个参数）
        "syscall\n\t"
        "ret\n\t");
}

// ----------------------------------------------------------------------------
// SSN 提取：4C 8B D1 (mov r10,rcx) / B8 imm32 (mov eax,SSN) / 0F 05 (syscall) / C3
// 被 Hook 后开头变 E9/E8，严格匹配失败则走兜底扫描。
// ----------------------------------------------------------------------------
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
    std::cout << "============ 第17课 裸Syscall 明文API版 (GCC) ============" << std::endl;

    // ① 解析 ntdll!NtWriteVirtualMemory，提取 SSN
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) { std::cerr << "[-] GetModuleHandleA(ntdll) 失败" << std::endl; return 1; }

    BYTE* pNtWrite = (BYTE*)GetProcAddress(hNtdll, "NtWriteVirtualMemory");
    if (!pNtWrite) { std::cerr << "[-] 解析 NtWriteVirtualMemory 失败" << std::endl; return 1; }

    std::cout << "[*] ntdll!NtWriteVirtualMemory = 0x" << std::hex
              << (uintptr_t)pNtWrite << std::dec << std::endl;
    HexDump("[*] 前 8 字节 = ", pNtWrite, 8);

    DWORD ssnWrite = ExtractSSN(pNtWrite);
    if (ssnWrite == 0) {
        std::cerr << "[-] SSN 提取失败：存根被 Hook（开头不是 4C 8B D1 B8）"
                     "或该版本存根格式不同" << std::endl;
        return 1;
    }
    std::cout << "[+] SSN(NtWriteVirtualMemory) = 0x" << std::hex << ssnWrite
              << std::dec << " (" << ssnWrite << ")" << std::endl;

    // ② 起靶子进程
    STARTUPINFOA si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, (LPSTR)kTargetExe, nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi)) {
        std::cerr << "[-] CreateProcessA 失败: " << GetLastError() << std::endl;
        return 1;
    }
    std::cout << "[+] 靶子进程 PID = " << pi.dwProcessId << std::endl;

    // ③ 申请远程 RW 内存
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

    // ④ 裸 syscall 写入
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

    // ⑤ 回读验证
    unsigned char back[kPayloadSize] = { 0 };
    SIZE_T got = 0;
    BOOL ok = ReadProcessMemory(pi.hProcess, remote, back, kPayloadSize, &got);
    bool matched = (ok && got == kPayloadSize &&
                    memcmp(back, kPayload, kPayloadSize) == 0);
    std::cout << "[*] ReadProcessMemory ok=" << ok << " got=" << got << std::endl;
    HexDump("[+] 期望: ", kPayload, kPayloadSize);
    HexDump("[+] 实际: ", back, kPayloadSize);

    // ⑥ 对照：kernel32!WriteProcessMemory（内部走 ntdll 标准存根）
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


