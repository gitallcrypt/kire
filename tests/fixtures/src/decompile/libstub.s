# libstub: an AROS program's library stub, by hand (32-bit): fopen jumps
# through arosc.library's base to the library's function at -0x14 (its
# fifth vector), the epilogue after the jump never run; open_log calls it.
        .intel_syntax noprefix
        .data
        .globl aroscbase
aroscbase:
        .long 0
        .text
        .globl fopen
        .type fopen, @function
fopen:
        mov eax, DWORD PTR aroscbase
        jmp DWORD PTR [eax-0x14]
        pop ebp
        ret
        .size fopen, .-fopen
        .globl open_log
        .type open_log, @function
open_log:
        push 0
        push 0
        call fopen
        add esp, 8
        test eax, eax
        setne al
        movzx eax, al
        ret
        .size open_log, .-open_log
        .globl _start
_start:
        call open_log
        hlt
