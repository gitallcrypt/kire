@ 32-bit ARM (Thumb), as GCC writes it: a floating-point compare whose flags
@ are read after an instruction that sets others; a `double` stored by its
@ halves from the literal pool; the high half of a 64-bit result of a function
@ whose own code doesn't say it gives one. Change 1046.
@
@   clang -target arm-linux-gnueabihf -march=armv7-a -mfpu=neon -c flags32.s -o flags32.o
@   ld.lld -e 0 flags32.o -o flags32
        .syntax unified
        .thumb
        .text

        @ int positive(double *out, double x)
        .globl  positive
        .type   positive, %function
        .thumb_func
positive:
        vmov    r2, r3, d0
        vcmpe.f64 d0, #0
        movs    r1, #0
        vmrs    APSR_nzcv, fpscr
        it      mi
        eormi   r3, r3, #0x80000000
        strd    r2, r3, [r0]
        mov     r0, r1
        bx      lr
        .size   positive, .-positive

        @ void costs(double *cost): 2147483647.0
        .globl  costs
        .type   costs, %function
        .thumb_func
costs:
        adr     r3, 1f
        ldmia   r3, {r2, r3}
        strd    r2, r3, [r0]
        bx      lr
        .align  3
1:      .word   0xffc00000, 0x41dfffff
        .size   costs, .-costs

        @ long long divided(long long a, long long b), through a pointer
        .globl  divided
        .type   divided, %function
        .thumb_func
divided:
        push    {r4, r5, r6, lr}
        movw    r12, #:lower16:divide
        movt    r12, #:upper16:divide
        ldr.w   r12, [r12]
        blx     r12
        pop     {r4, r5, r6, pc}
        .size   divided, .-divided

        @ int most(int *out, int n, int by): the quotient, at most 1000000000
        .globl  most
        .type   most, %function
        .thumb_func
most:
        push    {r4, lr}
        mov     r4, r0
        mov     r0, r1
        asrs    r1, r1, #31
        asrs    r3, r2, #31
        bl      divided
        movw    r3, #0xca00
        movt    r3, #0x3b9a
        movs    r2, #0
        cmp     r3, r0
        sbcs    r2, r1
        it      lt
        movlt   r0, r3
        str     r0, [r4]
        pop     {r4, pc}
        .size   most, .-most

        .data
        .globl  divide
        .align  2
divide: .word   0
