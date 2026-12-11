# Code the compiler shares between paths, as gcc -O2 lays it out
# (BusyBox's skip_whitespace and bzip2's BZ2_blockSort, by hand from
# their machine code): a loop entered from a test after it, and a call
# block jumped to from two places with the code after it reached from a
# third. rsobjdump's tests/fixtures/decompile/shared (gcc -nostdlib -static).
        .intel_syntax noprefix
        .text
        .globl  skip_ws
        .type   skip_ws, @function
skip_ws:
        movzx   edx, BYTE PTR [rdi]
        mov     rax, rdi
        lea     ecx, [rdx-9]
        cmp     cl, 4
        ja      .Lspace
.Lnext:
        movzx   edx, BYTE PTR [rax+1]
        add     rax, 1
        lea     ecx, [rdx-9]
        cmp     cl, 4
        jbe     .Lnext
.Lspace:
        cmp     dl, 32
        je      .Lnext
        ret
        .size   skip_ws, .-skip_ws

        .globl  fallback
        .type   fallback, @function
fallback:
        add     DWORD PTR [rdi+8], 1
        ret
        .size   fallback, .-fallback

        .globl  mainsort
        .type   mainsort, @function
mainsort:
        sub     DWORD PTR [rdi+4], 3
        ret
        .size   mainsort, .-mainsort

        .globl  blocksort
        .type   blocksort, @function
blocksort:
        push    rbp
        push    rbx
        mov     rbx, rdi
        sub     rsp, 8
        mov     eax, DWORD PTR [rdi]
        cmp     eax, 9999
        jg      .Lbig
.Lfall:
        mov     rdi, rbx
        call    fallback
.Lafter:
        mov     eax, DWORD PTR [rbx]
        test    eax, eax
        je      .Lnone
        mov     rcx, QWORD PTR [rbx+16]
        mov     edx, eax
        xor     eax, eax
.Lscan:
        mov     esi, DWORD PTR [rcx+rax*4]
        test    esi, esi
        jne     .Lstep
        mov     ebp, eax
.Lnone:
        add     rsp, 8
        mov     eax, ebp
        pop     rbx
        pop     rbp
        ret
.Lstep:
        add     rax, 1
        cmp     rdx, rax
        jne     .Lscan
        add     rsp, 8
        mov     eax, ebp
        pop     rbx
        pop     rbp
        ret
.Lbig:
        lea     edx, [rax+34]
        mov     DWORD PTR [rdi+8], edx
        lea     eax, [rax+rax*8]
        mov     DWORD PTR [rdi+4], eax
        call    mainsort
        mov     edi, DWORD PTR [rbx+4]
        test    edi, edi
        js      .Lfall
        jmp     .Lafter
        .size   blocksort, .-blocksort

# A switch in a loop whose cases meet at code that the test before the
# switch also goes to, while one case returns (curl's getparameter):
# that code after the switch, not in its first case with the rest
# jumping to it.
        .globl  options
        .type   options, @function
options:
        xor     eax, eax
        test    edx, edx
        jle     .Lodone
        mov     r8d, edx
        xor     ecx, ecx
.Lotop:
        mov     r9, QWORD PTR [rsi+rcx*8]
        movzx   edx, BYTE PTR [r9]
        cmp     dl, 43
        je      .Lplus
        sub     edx, 97
        cmp     edx, 3
        ja      .Lbad
        lea     r10, .Lotable[rip]
        movsx   rdx, DWORD PTR [r10+rdx*4]
        add     rdx, r10
        jmp     rdx
.Lca:
        mov     DWORD PTR [rdi], 1
        xor     eax, eax
        jmp     .Ltail
.Lcb:
        movzx   eax, BYTE PTR [r9+1]
        test    al, al
        je      .Lfive
        mov     DWORD PTR [rdi+4], eax
        xor     eax, eax
        jmp     .Ltail
.Lcc:
        add     DWORD PTR [rdi+8], 1
        xor     eax, eax
        jmp     .Ltail
.Lcd:
        mov     eax, DWORD PTR [rdi+12]
        and     eax, 1
        jmp     .Ltail
.Lplus:
        movzx   eax, BYTE PTR [r9+1]
        cmp     al, 120
        sete    al
        movzx   eax, al
.Ltail:
        test    eax, eax
        jne     .Lout
        cmp     BYTE PTR [r9+1], 33
        je      .Lout
        add     rcx, 1
        cmp     rcx, r8
        jne     .Lotop
.Lodone:
        ret
.Lout:
        ret
.Lfive:
        mov     eax, 5
        ret
.Lbad:
        mov     eax, 2
        ret
        .size   options, .-options
        .section .rodata
        .align 4
.Lotable:
        .long   .Lca-.Lotable
        .long   .Lcb-.Lotable
        .long   .Lcc-.Lotable
        .long   .Lcd-.Lotable
        .text

# A jump table's address worked out into the register its index was in,
# a register nothing else splits (curl's cf_socket_query): the switch on
# the index, not on a variable of the same name holding the address.
        .globl  query
        .type   query, @function
query:
        lea     r9d, [rdx-2]
        cmp     r9d, 3
        ja      .Lqother
        lea     r10, .Lqtable[rip]
        movsxd  r9, DWORD PTR [r10+r9*4]
        add     r9, r10
        jmp     r9
.Lq0:
        mov     eax, 10
        ret
.Lq1:
        mov     eax, 11
        ret
.Lq2:
        mov     eax, 12
        ret
.Lqother:
        mov     eax, r9d
        ret
        .size   query, .-query
        .section .rodata
        .align 4
.Lqtable:
        .long   .Lq0-.Lqtable
        .long   .Lq1-.Lqtable
        .long   .Lq2-.Lqtable
        .long   .Lqother-.Lqtable
        .text

        .globl  _start
        .type   _start, @function
_start:
        xor     edi, edi
        mov     eax, 60
        syscall
        .size   _start, .-_start
