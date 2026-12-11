@ A Thumb jump table of offsets from its own start, its cases before it
@ (gcc's form when tbb/tbh can't reach back: SQLite's exprImpliesNotNull):
@ `adr r2, table; ldr.w ip, [r2, ip, lsl #2]; add r2, ip; bx r2`, read as
@ a switch on the index, which the load overwrites (`ip` both, the
@ loaded entry read by a case: 712 switched on it), not a call through
@ the table
@ (changes 712, 713; arm-linux-gnueabihf-gcc -nostdlib -static -s).
        .syntax unified
        .thumb
        .text
        .globl _start
        .thumb_func
_start:
        adr     r0, ops
        bl      pick
        movs    r7, #1
        svc     #0

        .thumb_func
pick:
        push    {r4, lr}
        mov     r4, r0
        b       disp
c0:
        adds    r4, #1
        b       disp
c1:
        str     ip, [r4, #4]
        movs    r0, #20
        pop     {r4, pc}
c2:
        movs    r0, #30
        pop     {r4, pc}
disp:
        ldrb    ip, [r4]
        cmp     ip, #18
        bls     dflt
        sub     ip, ip, #19
        cmp     ip, #3
        bhi     dflt
        adr     r2, table
        ldr.w   ip, [r2, ip, lsl #2]
        add     r2, ip
        bx      r2
        nop
        .align  2
table:
        .word   c0 - table + 1
        .word   c1 - table + 1
        .word   c2 - table + 1
        .word   c1 - table + 1
dflt:
        movs    r0, #0
        pop     {r4, pc}
        .align  2
ops:
        .byte   19, 19, 20, 0, 0, 0, 0, 0
