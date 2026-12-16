// 第17课.代码示例-间接调用栈伪造-MSVC.cpp
// 说明：jmp [rip] 进 ntdll 执行 syscall（方案A），以及 RtlRestoreContext 切换伪造栈（方案B）
// 环境：MSVC 2022 x64（Windows 10/11）
// 构建：ml64 /nologo /c "第17课.代码示例-存根-MASM.asm"
//       cl /nologo /std:c++17 /O2 /EHsc /Fe:l17_msvc.exe ^
//          "第17课.代码示例-间接调用栈伪造-MSVC.cpp" "第17课.代码示例-存根-MASM.obj"
#include <windows.h>
#include <winternl.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
typedef LONG NTSTATUS;

extern "C" {
NTSYSAPI VOID RtlCaptureContext(PCONTEXT);
NTSYSAPI VOID __cdecl RtlRestoreContext(PCONTEXT, PEXCEPTION_RECORD);
extern void* g_gadget;
extern LONG  g_statusB;
NTSTATUS NtWriteVirtualMemorySpoof(HANDLE, PVOID, const void*, SIZE_T, PSIZE_T, DWORD);
void AfterSpoofReturn();
}

alignas(16) static unsigned char g_fakeStack[0x1000];
alignas(16) static CONTEXT g_realCtx;
static volatile LONG g_stage = 0;
extern "C" SIZE_T g_writtenB = 0;   /* .asm 按 C 符号引用 */
static HANDLE g_hProc; static PVOID g_dst; static const void* g_src;
static SIZE_T g_len; static DWORD g_ssn;

extern "C" void AfterReal() { RtlRestoreContext(&g_realCtx, nullptr); }

static DWORD ExtractSSN(const BYTE* f) {
    if (f[0] == 0x4C && f[1] == 0x8B && f[2] == 0xD1 && f[3] == 0xB8) {
        DWORD s; memcpy(&s, f + 4, 4); return s;
    }
    return 0;
}

static void RunSchemeB() {
    RtlCaptureContext(&g_realCtx);
    if (g_stage++ != 0) return;

    uintptr_t top = (uintptr_t)g_fakeStack + sizeof(g_fakeStack);
    top &= ~(uintptr_t)0xF;
    uintptr_t rsp = top - 0x38;
    *(uintptr_t*)(rsp + 0x00) = (uintptr_t)&AfterSpoofReturn;
    *(uintptr_t*)(rsp + 0x28) = (uintptr_t)&g_writtenB;
    *(uintptr_t*)(rsp + 0x30) = (uintptr_t)g_ssn;

    CONTEXT ctx = g_realCtx;
    ctx.Rsp = (DWORD64)rsp;
    ctx.Rip = (DWORD64)&NtWriteVirtualMemorySpoof;
    ctx.Rcx = (DWORD64)g_hProc;
    ctx.Rdx = (DWORD64)g_dst;
    ctx.R8  = (DWORD64)g_src;
    ctx.R9  = (DWORD64)g_len;
    RtlRestoreContext(&ctx, nullptr);
}

int main() {
    SetConsoleOutputCP(CP_UTF8);   // 中文输出不乱码
    BYTE* nt = (BYTE*)GetModuleHandleA("ntdll.dll");
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)nt;
    IMAGE_NT_HEADERS* nth = (IMAGE_NT_HEADERS*)(nt + dos->e_lfanew);
    DWORD imgSize = nth->OptionalHeader.SizeOfImage;

    void* gadget = nullptr;
    for (DWORD i = 0; i + 2 < imgSize; ++i)
        if (nt[i] == 0x0F && nt[i+1] == 0x05 && nt[i+2] == 0xC3) { gadget = nt + i; break; }
    if (!gadget) { puts("[-] gadget not found"); return 1; }
    g_gadget = gadget;
    printf("[*] ntdll=%p size=0x%X gadget=%p offset=+0x%llX in-ntdll=%d\n",
           (void*)nt, imgSize, gadget,
           (unsigned long long)((BYTE*)gadget - nt),
           (gadget >= (void*)nt && gadget < (void*)(nt + imgSize)));

    DWORD ssn = ExtractSSN((BYTE*)GetProcAddress((HMODULE)nt, "NtWriteVirtualMemory"));
    printf("[+] SSN=0x%X\n", ssn);
    if (!ssn) return 1;

    BYTE* dst = (BYTE*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!dst) return 1;
    const char pl[] = "L17-SPOOFED-CALL";
    SIZE_T written = 0;

    NTSTATUS st = NtWriteVirtualMemorySpoof(GetCurrentProcess(), dst, pl, sizeof(pl), &written, ssn);
    printf("[A] jmp[rip]:           status=0x%08X written=%llu match=%d\n",
           (unsigned)st, (unsigned long long)written, memcmp(dst, pl, sizeof(pl)) == 0);

    memset(dst, 0, 0x40);
    g_hProc = GetCurrentProcess(); g_dst = dst; g_src = pl; g_len = sizeof(pl); g_ssn = ssn;
    RunSchemeB();
    printf("[B] RtlRestoreContext:  status=0x%08X written=%llu match=%d\n",
           (unsigned)g_statusB, (unsigned long long)g_writtenB, memcmp(dst, pl, sizeof(pl)) == 0);

    VirtualFree(dst, 0, MEM_RELEASE);
    return 0;
}


