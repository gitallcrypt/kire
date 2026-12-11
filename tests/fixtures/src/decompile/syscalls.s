# syscalls: a static program making Linux system calls itself: write to
# standard output, read standard input, exit_group with a code.
        .intel_syntax noprefix
        .data
msg:    .ascii "hello\n"
buf:    .zero 16
        .text
        .globl say
say:
        mov eax, 1
        mov edi, 1
        lea rsi, [rip+msg]
        mov edx, 6
        syscall
        ret
        .globl echo
echo:
        xor eax, eax
        xor edi, edi
        lea rsi, [rip+buf]
        mov edx, 16
        syscall
        mov edx, eax
        mov eax, 1
        mov edi, 1
        lea rsi, [rip+buf]
        syscall
        ret
        .globl _start
_start:
        call say
        mov eax, 231
        mov edi, 7
        syscall
        hlt
