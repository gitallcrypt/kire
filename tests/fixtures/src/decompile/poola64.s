// Constants kept after a function's code, as MSVC does for ARM64
// (item 7, change 954): `ldr d1, 1f` reads 57.29577951308232 from the
// literal pool inside the function's symbol. Run in the emulator, never
// natively.
    .text
    .globl  degrees
    .type   degrees,%function
    .p2align 2
degrees:
    ldr     d1, 1f
    fmul    d0, d0, d1
    ret
    .p2align 3
1:  .double 57.29577951308232
    .size   degrees, .-degrees

    .globl  tenth
    .type   tenth,%function
    .p2align 2
tenth:
    ldr     x8, 2f
    umulh   x8, x0, x8
    lsr     x0, x8, #3
    ret
    .p2align 3
2:  .quad   0xcccccccccccccccd
    .size   tenth, .-tenth

    .globl  main
    .type   main,%function
main:
    mov     w0, #0
    ret
    .size   main, .-main
