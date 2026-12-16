; 第16课.代码示例-存根-MASM.asm
; 说明：5/6 参数系统调用的裸存根，SSN 作为额外参数按"真实参数个数+1"落槽
; 环境：MASM x64（ml64.exe，MSVC 2022 工具链）
; 汇编：ml64 /nologo /c "第15课.代码示例-存根-MASM.asm"
;
; 栈布局（存根被 CALL 进入，RSP 指向返回地址）：
;   [rsp+0x00] 返回地址 | [rsp+0x08..0x27] 32 字节 home space
;   [rsp+0x28] 第 5 参数 | [rsp+0x30] 第 6 参数 | [rsp+0x38] 第 7 参数
; 纪律：不 sub / 不 add / 不 push / 不 pop
.code

; NTSTATUS NtAllocateVirtualMemorySys(HANDLE, PVOID*, ULONG_PTR, PSIZE_T,
;                                     ULONG Type, ULONG Protect, DWORD Ssn)
;   RCX=Handle RDX=Base R8=ZeroBits R9=Size | [0x28]=Type [0x30]=Protect [0x38]=Ssn
NtAllocateVirtualMemorySys PROC
    mov     r10, rcx
    mov     eax, dword ptr [rsp+38h]
    syscall
    ret
NtAllocateVirtualMemorySys ENDP

; NTSTATUS NtFreeVirtualMemorySys(HANDLE, PVOID*, PSIZE_T, ULONG FreeType, DWORD Ssn)
;   RCX=Handle RDX=Base R8=Size R9=FreeType | [0x28]=Ssn
NtFreeVirtualMemorySys PROC
    mov     r10, rcx
    mov     eax, dword ptr [rsp+28h]
    syscall
    ret
NtFreeVirtualMemorySys ENDP

; 错误示范：存根内 sub rsp,0x28，读参基准被移动（仅供对照实验）
NtAllocateVirtualMemoryBad PROC
    sub     rsp, 28h
    mov     r10, rcx
    mov     eax, dword ptr [rsp+60h]
    syscall
    add     rsp, 28h
    ret
NtAllocateVirtualMemoryBad ENDP

; unsigned long long GetRsp(void)
GetRsp PROC
    mov     rax, rsp
    ret
GetRsp ENDP

END
