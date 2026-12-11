# A switch whose bound check is more than twelve instructions before its
# jump: gcc -O2 saves registers between them (Lua's luaK_dischargevars).
# The table has 11 entries; what follows it in .rodata is other data, which
# must not be read as more entries. rsobjdump's
# tests/fixtures/decompile/jumpfar (gcc -nostdlib -static).
        .intel_syntax noprefix
        .text
        .globl  discharge
        .type   discharge, @function
discharge:
        endbr64
        mov     eax, DWORD PTR [rsi]
        sub     eax, 9
        cmp     eax, 10
        ja      .Ldefault
        push    r13
        lea     rdx, .Ltable[rip]
        push    r12
        push    rbp
        mov     rbp, rdi
        push    rbx
        mov     rbx, rsi
        sub     rsp, 8
        movsxd  rax, DWORD PTR [rdx+rax*4]
        add     rax, rdx
        jmp     rax
.Lc0:   mov     DWORD PTR [rbx], 8
        jmp     .Lout
.Lc1:   mov     DWORD PTR [rbx+4], 1
        jmp     .Lout
.Lc2:   mov     DWORD PTR [rbx+4], 2
        jmp     .Lout
.Lc3:   mov     DWORD PTR [rbx+4], 3
        jmp     .Lout
.Lc4:   mov     DWORD PTR [rbx+4], 4
        jmp     .Lout
.Lc5:   mov     DWORD PTR [rbx+4], 5
.Lout:  add     rsp, 8
        pop     rbx
        pop     rbp
        pop     r12
        pop     r13
.Ldefault:
        xor     eax, eax
        ret
        .size   discharge, .-discharge

# The bound as a branch into the table's code from elsewhere (`cmp sil,
# 0x1e; jbe L` with `L: lea rdx, [table]; ...; jmp rax`), after another
# compare whose register indexes memory and a `ret` (BusyBox's
# arith_apply): 31 cases, on the byte as unsigned.
        .globl  pick
        .type   pick, @function
pick:
        mov     eax, edi
        cmp     al, 9
        ja      .Lp1
        mov     rax, QWORD PTR [rdx+rax*8]
        ret
.Lp1:   sub     esi, 0x21
        cmp     sil, 0x1e
        jbe     .Lptab
        xor     eax, eax
        ret
.Lptab: lea     rdx, .Lptable[rip]
        movzx   esi, sil
        movsxd  rax, DWORD PTR [rdx+rsi*4]
        add     rax, rdx
        jmp     rax
.Lq0:   mov     eax, 10
        ret
.Lq1:   mov     eax, 11
        ret
.Lq2:   mov     eax, 12
        ret
.Lq3:   mov     eax, 13
        ret
        .size   pick, .-pick

# No range check at all (the caller keeps the index in range): read until
# an entry leads outside the function, three here; `db switch` can say.
        .globl  guess
        .type   guess, @function
guess:
        mov     eax, edi
        lea     rdx, .Lgtab[rip]
        movsxd  rax, DWORD PTR [rdx+rax*4]
        add     rax, rdx
        jmp     rax
.Lg0:   mov     eax, 1
        ret
.Lg1:   mov     eax, 2
        ret
.Lg2:   mov     eax, 3
        ret
        .size   guess, .-guess

        .globl  _start
_start: xor     edi, edi
        mov     eax, 60
        syscall

        .section .rodata
        .p2align 2
.Ltable:
        .long   .Lc0-.Ltable, .Lc1-.Ltable, .Lc2-.Ltable, .Lc3-.Ltable
        .long   .Lc4-.Ltable, .Lc5-.Ltable, .Lout-.Ltable, .Lout-.Ltable
        .long   .Lc1-.Ltable, .Lc2-.Ltable, .Lc3-.Ltable
        # Not the table: offsets that land inside instructions.
        .long   .Lc0-.Ltable+1, .Lc1-.Ltable+2, .Lc2-.Ltable+3, .Lc3-.Ltable+1
        .long   .Lc4-.Ltable+2, .Lc5-.Ltable+1, .Lout-.Ltable+1, .Lc0-.Ltable+2
        .p2align 2
.Lptable:
        .long   .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable, .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable
        .long   .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable, .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable
        .long   .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable, .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable
        .long   .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable, .Lq3-.Lptable, .Lq0-.Lptable, .Lq1-.Lptable, .Lq2-.Lptable
        # Not the table.
        .long   .Lq0-.Lptable+1, .Lq1-.Lptable+3, .Lq2-.Lptable+2, .Lq3-.Lptable+1
        .p2align 2
.Lgtab:
        .long   .Lg0-.Lgtab, .Lg1-.Lgtab, .Lg2-.Lgtab
        # Not the table: far outside the function.
        .long   0x7fff0000, 0x7fff0000
