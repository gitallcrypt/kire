# A function that walks a list whose length it reads through a field
# again after each call (SDL3's `VULKAN_BindComputePipeline`, MSVC),
# called only through a pointer:
# the pointer to the list is left in rax, read through, at the return.
# Void (change 706). `refs_up` reads through the pointer it loaded on
# the way to the return, and gives it: a value, as before. `make`
# returns what it loads. (gcc -nostdlib -static-pie, stripped.)
        .text
        .globl _start
_start:
        lea     obj(%rip), %rdi
        call    *ops(%rip)
        lea     cell(%rip), %rdi
        call    refs_up
        mov     (%rax), %rdi
        mov     $60, %eax
        syscall

make:
        mov     (%rdi), %rax
        ret

fill:
        push    %rbx
        push    %rbp
        mov     %rdi, %rbp
        mov     0x28(%rdi), %rax
        xor     %ebx, %ebx
        cmp     %ebx, 0x34(%rax)
        jbe     2f
1:      cmpq    $0, 0x40(%rbp,%rbx,8)
        jne     3f
        mov     %rbp, %rdi
        call    make
        mov     %rax, 0x40(%rbp,%rbx,8)
3:      mov     0x28(%rbp), %rax
        inc     %ebx
        cmp     0x34(%rax), %ebx
        jb      1b
2:      movl    $0x1010101, 0x24(%rbp)
        pop     %rbp
        pop     %rbx
        ret

refs_up:
1:      mov     8(%rdi), %rax
        movq    $0, 0x30(%rax)
        mov     8(%rdi), %rax
        cmpq    $0, (%rax)
        je      1b
        addq    $1, 0x38(%rax)
        ret

        .data
list:   .quad   1, 0, 0, 0, 0, 0
        .long   0, 2
obj:    .quad   0, 0, 0, 0, 0, list
        .quad   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
ops:    .quad   fill
cell:   .quad   0, list, 0, 0, 0, 0, 0, 0
