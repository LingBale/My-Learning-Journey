; ============================================================================
;  第 17 课：裸 Syscall 存根 —— MASM x64 版（MSVC 工具链）
; ----------------------------------------------------------------------------
;  汇编： ml64 /nologo /c 第16课.ntwrite_msvc.asm
;  链接： 与 .obj 一起交给 link.exe（VS 项目里直接加 .asm 文件即可，
;         项目属性 → 生成依赖项 → MASM 会自动调用 ml64）
;
;  C 侧声明（必须 extern "C"，否则 C++ 名字修饰会让链接找不到符号）：
;      extern "C" NTSTATUS NtWriteVirtualMemorySys(
;          HANDLE, PVOID, const void*, SIZE_T, PSIZE_T, DWORD);
;
;  栈布局（存根被 CALL 进来时，RSP 指向返回地址）：
;      [rsp+0x00] 返回地址
;      [rsp+0x08] ~ [rsp+0x27]  Shadow Space（32 字节）
;      [rsp+0x28] 第 5 个参数  NumberOfBytesWritten
;      [rsp+0x30] 第 6 个参数  SSN
;
;  核心纪律：不 sub rsp、不 add rsp、不 push/pop —— syscall 不改 RSP，
;            内核读 [rsp+0x28] 拿第 5 参数，动 RSP 就把参数基准挪走了。
; ============================================================================

.code

; ---------------------------------------------------------------------------
; NTSTATUS NtWriteVirtualMemorySys(HANDLE  ProcessHandle,      ; RCX
;                                  PVOID   BaseAddress,        ; RDX
;                                  PVOID   Buffer,             ; R8
;                                  SIZE_T  NumberOfBytes,      ; R9
;                                  PSIZE_T NumberOfBytesWritten, ; [rsp+0x28]
;                                  DWORD   Ssn)                ; [rsp+0x30]
; ---------------------------------------------------------------------------
NtWriteVirtualMemorySys PROC
    mov     r10, rcx                    ; syscall ABI：第 1 参数走 R10（RCX 要被返回地址占用）
    mov     eax, dword ptr [rsp+30h]    ; EAX = SSN
    syscall                             ; 进内核 KiSystemCall64，按 EAX 查 SSDT
    ret                                 ; RAX = NTSTATUS
NtWriteVirtualMemorySys ENDP

END
