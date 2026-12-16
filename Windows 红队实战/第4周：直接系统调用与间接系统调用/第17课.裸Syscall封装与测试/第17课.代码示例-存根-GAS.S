# ============================================================================
#  第 17 课：裸 Syscall 存根 —— GAS 汇编版（GCC / MinGW-w64 x86_64）
# ----------------------------------------------------------------------------
#  汇编： gcc -c 第16课.ntwrite_gcc.S -o ntwrite_gcc.o
#  链接： g++ ... 第16课.代码示例（无IAT版·GCC）.cpp ntwrite_gcc.o
#
#  用途： 与 .cpp 里的 __attribute__((naked)) 内联版等价。
#         需要把存根抽成独立目标文件、或换 Clang / 强制无内联时用这份。
#
#  C 侧必须用 extern "C" 声明（否则 C++ 名字修饰会让链接找不到符号）：
#      extern "C" NTSTATUS NtWriteVirtualMemorySys(
#          HANDLE, PVOID, const void*, SIZE_T, PSIZE_T, DWORD);
#
#  栈布局（被 CALL 进来时 RSP 指向返回地址）：
#      [rsp+0x00] 返回地址
#      [rsp+0x08] ~ [rsp+0x27]  Shadow Space（32 字节）
#      [rsp+0x28] 第 5 参数 NumberOfBytesWritten
#      [rsp+0x30] 第 6 参数 SSN
# ============================================================================

    .text
    .globl  NtWriteVirtualMemorySys
    .def    NtWriteVirtualMemorySys; .scl 2; .type 32; .endef
NtWriteVirtualMemorySys:
    movq    %rcx, %r10              # syscall ABI：第 1 参数走 R10
    movl    0x30(%rsp), %eax        # EAX = SSN（第 6 个参数）
    syscall                         # 进内核，按 EAX 查 SSDT
    ret                             # RAX = NTSTATUS
