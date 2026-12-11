// AArch64 operand formatting (GNU objdump style); built by:
//   aarch64-linux-gnu-as src/a64fmt.s -o a64fmt.o
	.text
	.globl	fmt
	.type	fmt, %function
fmt:
	bti	c
	paciasp
	stp	x29, x30, [sp, #-32]!
	ldp	x29, x30, [sp], #32
	ldr	x17, [x16, #4000]
	str	q0, [sp, #48]
	ldrb	w1, [x1, w22, sxtw]
	ldrb	w1, [x1, w22, sxtw #0]
	ldr	w1, [x13, w1, sxtw #2]
	mov	w2, #3
	mov	w1, #-5
	mov	x2, #0x700000000
	mov	x6, #0xfffffffe
	movk	x0, #0x1234, lsl #16
	lsl	w4, w0, #3
	lsr	x2, x1, #63
	asr	x1, x1, #1
	ubfx	x0, x1, #3, #5
	sbfiz	x0, x1, #2, #30
	add	x0, x0, #0x10, lsl #12
	add	x0, x8, x0, lsl #3
	add	x27, x21, w27, uxtw #3
	sub	x8, x4, w1, uxtw
	cmp	x2, w7, uxtw
	add	sp, sp, x1
	add	x0, sp, w1, uxtw #2
	csel	w0, w1, w0, ge
	csel	w4, w4, w7, cs
	cneg	w0, w0, lt
	csetm	w0, ne
	ccmp	w0, #3, #4, ne
	tbnz	w0, #0, 1f
	b.eq	1f
	b.cs	1f
	b.lo	1f
	b.gt	1f
1:	fmov	d1, #2.5
	fmov	s0, #1.0
	fmov	d3, #0.5
	scvtf	s2, w8, #2
	ushr	d1, d0, #32
	ushr	v0.4s, v0.4s, #31
	sxtl	v0.2d, v0.2s
	uxtl2	v0.4s, v1.8h
	dup	v0.2d, v0.d[0]
	mov	d0, v1.d[1]
	movi	v0.4s, #0x1, lsl #8
	ld1	{v1.16b-v2.16b}, [x1]
	ld1	{v0.4s}, [x0], #16
	st1	{v4.2d-v7.2d}, [x0]
	mrs	x1, fpcr
	msr	fpsr, x23
	msr	tpidr_el0, xzr
	mrs	x0, tpidr_el0
	dc	zva, x3
	ic	ivau, x0
	udf	#0
	bl	ext
	bl	glob
	adrp	x0, var
	ldr	x0, [x0, #:lo12:var]
	autiasp
	ret
	.size	fmt, .-fmt

	.globl	glob
	.type	glob, %function
glob:
	ret
	.size	glob, .-glob

	.data
	.globl	var
var:	.quad	0
