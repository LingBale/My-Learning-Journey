// 第17课 明文API版 · GCC —— 本地编译自测用
#include <windows.h>
#include <winternl.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
typedef LONG NTSTATUS;

extern "C" {
NTSYSAPI VOID RtlCaptureContext(PCONTEXT ContextRecord);
NTSYSAPI VOID __cdecl RtlRestoreContext(PCONTEXT ContextRecord, PEXCEPTION_RECORD ExceptionRecord);
}

/* 方案A：jmp [rip] 跳进 ntdll 的 syscall;ret
   注意：asm 里按符号名引用，所以这两个全局变量不能是 static */
void* g_gadget = nullptr;

__attribute__((naked))
NTSTATUS NtWriteVirtualMemorySpoof(HANDLE h, PVOID base, const void* buf,
                                   SIZE_T n, PSIZE_T done, DWORD ssn) {
    __asm__ volatile("movq %rcx,%r10\n\t movl 0x30(%rsp),%eax\n\t jmp *g_gadget(%rip)\n\t");
}

static DWORD ExtractSSN(const BYTE* f) {
    if (!f) return 0;
    if (f[0]==0x4C && f[1]==0x8B && f[2]==0xD1 && f[3]==0xB8) { DWORD s; memcpy(&s,f+4,4); return s; }
    for (int i=0;i+8<32;i++) {
        if (f[i]!=0xB8) continue;
        for (int j=i+5;j+1<32 && j<i+29;j++)
            if (f[j]==0x0F && f[j+1]==0x05) { DWORD s; memcpy(&s,f+i+1,4); return s; }
    }
    return 0;
}

/* 方案B：RtlCaptureContext + RtlRestoreContext */
alignas(16) static unsigned char g_fakeStack[0x1000];
alignas(16) static CONTEXT g_realCtx;
static volatile LONG g_stage = 0;
volatile LONG g_statusB = 0x7FFFFFFF;     /* asm 按符号名写，不能 static */
volatile SIZE_T g_writtenB = 0;
static HANDLE g_hProc; static PVOID g_dst; static const void* g_src;
static SIZE_T g_len; static DWORD g_ssn;

extern "C" void AfterReal();
extern "C" void AfterSpoofReturn();

/* 伪造栈的 ret 落点：先存下 syscall 的返回值（RAX），再回真实上下文 */
__attribute__((naked)) void AfterSpoofReturn() {
    __asm__ volatile("movl %eax, g_statusB(%rip)\n\t jmp AfterReal\n\t");
}
void AfterReal() {
    RtlRestoreContext(&g_realCtx, NULL);
}

static void RunSchemeB() {
    RtlCaptureContext(&g_realCtx);
    if (g_stage++ != 0) return;

    uintptr_t top = (uintptr_t)g_fakeStack + sizeof(g_fakeStack);
    top &= ~(uintptr_t)0xF;
    uintptr_t rsp = top - 0x38;   /* [rsp]=返回地址 | +0x28=参数5 | +0x30=SSN */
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
    RtlRestoreContext(&ctx, NULL);
}

int main() {
    SetConsoleOutputCP(CP_UTF8);   // 中文输出不乱码
    BYTE* nt = (BYTE*)GetModuleHandleA("ntdll.dll");
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)nt;
    IMAGE_NT_HEADERS* nth = (IMAGE_NT_HEADERS*)(nt + dos->e_lfanew);
    DWORD imgSize = nth->OptionalHeader.SizeOfImage;

    void* gadget = nullptr;
    for (DWORD i = 0; i + 2 < imgSize; ++i)
        if (nt[i]==0x0F && nt[i+1]==0x05 && nt[i+2]==0xC3) { gadget = nt + i; break; }
    if (!gadget) { puts("[-] gadget not found"); return 1; }
    g_gadget = gadget;
    printf("[*] ntdll=%p size=0x%X gadget=%p offset=+0x%llX in-ntdll=%d\n",
           (void*)nt, imgSize, gadget,
           (unsigned long long)((BYTE*)gadget - nt),
           (gadget >= (void*)nt && gadget < (void*)(nt + imgSize)));

    BYTE* pNt = (BYTE*)GetProcAddress((HMODULE)nt, "NtWriteVirtualMemory");
    DWORD ssn = ExtractSSN(pNt);
    printf("[+] SSN=0x%X\n", ssn);
    if (!ssn) return 1;

    BYTE* dst = (BYTE*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!dst) return 1;
    const char pl[] = "L17-SPOOFED-CALL";
    SIZE_T written = 0;

    NTSTATUS st = NtWriteVirtualMemorySpoof(GetCurrentProcess(), dst, pl, sizeof(pl), &written, ssn);
    printf("[A] jmp[rip]:           status=0x%08X written=%llu match=%d\n",
           (unsigned)st, (unsigned long long)written, memcmp(dst, pl, sizeof(pl))==0);

    memset(dst, 0, 0x40);
    g_hProc = GetCurrentProcess(); g_dst = dst; g_src = pl; g_len = sizeof(pl); g_ssn = ssn;
    RunSchemeB();
    printf("[B] RtlRestoreContext:  status=0x%08X written=%llu match=%d\n",
           (unsigned)g_statusB, (unsigned long long)g_writtenB, memcmp(dst, pl, sizeof(pl))==0);

    VirtualFree(dst, 0, MEM_RELEASE);
    return 0;
}

