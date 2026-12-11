# Two gaps seen in a generated container program (NEXT 4, seed 7103), gcc
# -O2 code cut down: `pick` ends by restoring its registers and jumping to
# `show`, which nothing calls and which starts by saving registers of its
# own (a tail call, not a piece of `pick`); `show` compares a byte, copies
# with `rep movsb` and branches on the compare's sign flag, which the copy
# leaves alone. rsobjdump's tests/fixtures/decompile/tailpush (gcc
# -nostdlib -static -s: no names, `show` known from its unwind entry).
        .intel_syntax noprefix
        .text
        .globl  _start
_start:
        mov     edi, 3
        xor     esi, esi
        call    pick
        mov     edi, eax
        mov     eax, 60
        syscall

        .type   pick, @function
pick:
        .cfi_startproc
        push    rbp
        .cfi_def_cfa_offset 16
        push    rbx
        .cfi_def_cfa_offset 24
        sub     rsp, 8
        .cfi_def_cfa_offset 32
        mov     ebx, edi
        mov     rbp, rsi
        cmp     ebx, 3
        jne     .Lusage
        mov     rdi, rbp
        mov     esi, ebx
        mov     edx, 16
        add     rsp, 8
        .cfi_remember_state
        .cfi_def_cfa_offset 24
        pop     rbx
        .cfi_def_cfa_offset 16
        pop     rbp
        .cfi_def_cfa_offset 8
        jmp     show
.Lusage:
        .cfi_restore_state
        mov     eax, 2
        add     rsp, 8
        .cfi_def_cfa_offset 24
        pop     rbx
        .cfi_def_cfa_offset 16
        pop     rbp
        .cfi_def_cfa_offset 8
        ret
        .cfi_endproc
        .size   pick, .-pick

        .type   show, @function
show:
        .cfi_startproc
        push    r15
        .cfi_def_cfa_offset 16
        push    rbx
        .cfi_def_cfa_offset 24
        sub     rsp, 0x118
        .cfi_def_cfa_offset 0x130
        mov     rbx, rdi
        mov     BYTE PTR [rsp+8], sil
        mov     rcx, rdx
        mov     rsi, rbx
        lea     rdi, [rsp+0x10]
        cmp     BYTE PTR [rsp+8], 0
        rep movsb
        jns     .Lplain
        movzx   eax, BYTE PTR [rsp+0x10]
        jmp     .Ldone
.Lplain:
        mov     eax, -1
.Ldone:
        add     rsp, 0x118
        .cfi_def_cfa_offset 24
        pop     rbx
        .cfi_def_cfa_offset 16
        pop     r15
        .cfi_def_cfa_offset 8
        ret
        .cfi_endproc
        .size   show, .-show
