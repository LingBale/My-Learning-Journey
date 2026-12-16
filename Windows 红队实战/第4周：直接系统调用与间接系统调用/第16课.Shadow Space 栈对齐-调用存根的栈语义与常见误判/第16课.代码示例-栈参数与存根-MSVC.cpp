// 第16课.代码示例-栈参数与存根-MSVC.cpp
// 说明：与 GCC 版逻辑一致，存根改由 MASM 提供（MSVC x64 无 __asm）
// 环境：MSVC 2022 x64（Windows 10/11）
// 构建：ml64 /nologo /c "第15课.代码示例-存根-MASM.asm"
//       cl /nologo /std:c++17 /O2 /EHsc /Fe:l15_msvc.exe ^
//          "第15课.代码示例-栈参数与存根-MSVC.cpp" "第15课.代码示例-存根-MASM.obj"
#include <windows.h>
#include <winternl.h>
#include <cstdio>
#include <cstring>
typedef LONG NTSTATUS;

extern "C" {
NTSTATUS NtAllocateVirtualMemorySys(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG, DWORD);
NTSTATUS NtFreeVirtualMemorySys(HANDLE, PVOID*, PSIZE_T, ULONG, DWORD);
NTSTATUS NtAllocateVirtualMemoryBad(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG, DWORD);
unsigned long long GetRsp();
}

static DWORD ExtractSSN(const BYTE* f) {
    if (!f) return 0;
    if (f[0] == 0x4C && f[1] == 0x8B && f[2] == 0xD1 && f[3] == 0xB8) {
        DWORD s; memcpy(&s, f + 4, 4); return s;
    }
    for (int i = 0; i + 8 < 32; ++i) {
        if (f[i] != 0xB8) continue;
        for (int j = i + 5; j + 1 < 32 && j < i + 29; ++j)
            if (f[j] == 0x0F && f[j + 1] == 0x05) { DWORD s; memcpy(&s, f + i + 1, 4); return s; }
    }
    return 0;
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);   // 中文输出不乱码
    bool bad = (argc > 1 && strcmp(argv[1], "bad") == 0);

    BYTE* nt = (BYTE*)GetModuleHandleA("ntdll.dll");
    BYTE* pA = (BYTE*)GetProcAddress((HMODULE)nt, "NtAllocateVirtualMemory");
    BYTE* pF = (BYTE*)GetProcAddress((HMODULE)nt, "NtFreeVirtualMemory");
    if (!pA || !pF) { puts("[-] 解析 ntdll 失败"); return 1; }

    DWORD sA = ExtractSSN(pA), sF = ExtractSSN(pF);
    printf("[+] SSN(NtAllocateVirtualMemory) = 0x%X\n", sA);
    printf("[+] SSN(NtFreeVirtualMemory)     = 0x%X\n", sF);
    if (!sA || !sF) { puts("[-] SSN 提取失败"); return 1; }

    PVOID base = nullptr;
    SIZE_T size = 0x1000;
    unsigned long long r0 = GetRsp();
    NTSTATUS st;
    if (bad) {
        puts("[!] 使用错误存根（存根内 sub rsp,0x28）");
        st = NtAllocateVirtualMemoryBad(GetCurrentProcess(), &base, 0, &size,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, sA);
    } else {
        st = NtAllocateVirtualMemorySys(GetCurrentProcess(), &base, 0, &size,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, sA);
    }
    unsigned long long r1 = GetRsp();
    printf("[*] NtAllocateVirtualMemory: status=0x%08X base=%p RSP: %llx -> %llx (%s)\n",
           (unsigned)st, base, r0, r1, (r0 == r1) ? "未改变" : "已改变");

    if (st == 0 && base) {
        *(volatile char*)base = 'A';
        printf("[+] 写入并回读: 0x%02X\n", *(volatile unsigned char*)base);
        unsigned long long r2 = GetRsp();
        NTSTATUS st2 = NtFreeVirtualMemorySys(GetCurrentProcess(), &base, &size,
                                              MEM_RELEASE, sF);
        printf("[*] NtFreeVirtualMemory:   status=0x%08X  RSP 前后差=%lld\n",
               (unsigned)st2, (long long)(GetRsp() - r2));
    } else {
        puts("[!] 分配失败 → 存根移动了 RSP，内核把返回地址当成参数");
    }
    return 0;
}

