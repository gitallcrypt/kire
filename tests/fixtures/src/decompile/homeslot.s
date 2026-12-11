# MSVC 19.37 x64 /O2 /GS- of
#   __declspec(noinline) int fill(void *p, unsigned *n) {
#       if (!p) *n = 3; else ((int *)p)[0] = (int)*n;
#       return 0;
#   }
#   __declspec(noinline) int count(int a, int b) {
#       unsigned n = 0;
#       if (fill(0, &n) != 0) return -1;
#       if (n == 0) return a;
#       return (int)n * 2 + b;
#   }
# as its listing (/FAs) gives it: `n` kept in the caller's home space
# ([rsp+64] after `push rdi; sub rsp, 32`: arg_18), its address passed to
# `fill`, which writes it. rsobjdump's tests/fixtures/decompile/homeslot.exe
# (clang -c for x86_64-pc-windows-msvc, lld-link).
        .intel_syntax noprefix
        .text
        .globl  count
count:
        mov     QWORD PTR [rsp+8], rbx
        push    rdi
        sub     rsp, 32
        mov     edi, edx
        mov     DWORD PTR [rsp+64], 0
        mov     ebx, ecx
        lea     rdx, [rsp+64]
        xor     ecx, ecx
        call    fill
        test    eax, eax
        je      .LN2
        mov     eax, -1
        mov     rbx, QWORD PTR [rsp+48]
        add     rsp, 32
        pop     rdi
        ret
.LN2:
        mov     eax, DWORD PTR [rsp+64]
        test    eax, eax
        jne     .LN3
        mov     eax, ebx
        mov     rbx, QWORD PTR [rsp+48]
        add     rsp, 32
        pop     rdi
        ret
.LN3:
        mov     rbx, QWORD PTR [rsp+48]
        lea     eax, [rdi+rax*2]
        add     rsp, 32
        pop     rdi
        ret
        .p2align 4
        .globl  fill
fill:
        test    rcx, rcx
        jne     .LF2
        mov     DWORD PTR [rdx], 3
        xor     eax, eax
        ret
.LF2:
        mov     eax, DWORD PTR [rdx]
        mov     DWORD PTR [rcx], eax
        xor     eax, eax
        ret
        .p2align 4
        .globl  entry
entry:
        mov     edx, 2
        jmp     count
