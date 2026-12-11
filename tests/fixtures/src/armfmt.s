@ ARM (A32) operand formats for the disassembler's comparison with GNU objdump.
	.syntax unified
	.arch armv7ve
	.fpu vfpv4-d16
	.arm
	.text
	.global	armfmt
	.type	armfmt, %function
armfmt:
	push	{r4, r5, r6, r7, lr}
	push	{lr}
	add	r0, r1, r2
	adds	r0, r1, #255
	sub	r0, r1, r2, lsl #3
	rsb	r3, r4, r5, lsr #31
	and	r0, r0, r1, asr #32
	orr	r0, r0, r1, ror #7
	eor	r0, r0, r1, rrx
	bic	r0, r0, r1, lsl r2
	adc	r0, r0, #0x3fc
	sbcs	r0, r0, #0xff000000
	add	ip, pc, #0, 12
	cmp	r0, #-1
	cmn	r0, #1
	tst	r0, #0x80000000
	teq	r1, r2
	mov	r0, r1
	mov	r0, r1, lsl #2
	lsr	r0, r1, #31
	asr	r0, r1, r2
	ror	r0, r1, #8
	rrx	r0, r1
	mvn	r0, #0
	movw	r0, #0x1234
	movt	r0, #0xbeef
	movs	r0, #64
	moveq	r0, #1
	movne	r0, #2
	ldr	r0, [r1]
	ldr	r0, [r1, #4]
	ldr	r0, [r1, #-40]
	ldr	r0, [r1, #100]!
	ldr	r0, [r1], #-4
	ldr	r0, [r1, r2]
	ldr	r0, [r1, -r2, lsl #2]
	ldr	r0, [r1], r2
	ldrb	r0, [r1, #33]
	ldrh	r0, [r1, #-2]
	ldrsh	r0, [r1, r2]
	ldrsb	r0, [r1], #1
	strd	r4, r5, [sp, #-16]!
	ldrd	r4, r5, [r0, #8]
	str	r0, [sp, #-4]!
	ldr	r0, [sp], #4
	ldm	r0, {r1, r2}
	ldm	r0!, {r1, r2}
	stm	r0, {r1, r2}
	stmia	r0!, {r1, r2}
	stmib	r0, {r1, r2}
	ldmda	r0, {r1, r2}
	stmdb	r0!, {r1, r2}
	ldr	r0, .Lpool
	ldr	r1, .Lpool+4
	mul	r0, r1, r2
	mla	r0, r1, r2, r3
	mls	r0, r1, r2, r3
	umull	r0, r1, r2, r3
	smlal	r0, r1, r2, r3
	clz	r0, r1
	ubfx	r0, r1, #3, #5
	sbfx	r0, r1, #0, #1
	bfi	r0, r1, #8, #8
	bfc	r0, #4, #12
	uxtb	r0, r1
	uxth	r0, r1, ror #16
	sxtb	r0, r1
	sxth	r0, r1
	uxtab	r0, r1, r2
	sxtah	r0, r1, r2, ror #8
	rev	r0, r1
	rev16	r0, r1
	revsh	r0, r1
	rbit	r0, r1
	sdiv	r0, r1, r2
	udiv	r0, r1, r2
	nop
	yield
	wfi
	svc	#0
	bkpt	#1
	udf	#0
	bl	armfmt
	blx	thumbfn
	blx	r3
	bx	lr
	bgt	armfmt
	b	.Lpool
	vldr	d0, [r0]
	vldr	d1, [r0, #-8]
	vstr	s0, [sp, #64]
	vldr	d2, .Ldbl
	vpush	{d8-d11}
	vpush	{d8}
	vpop	{d8-d11}
	vldmia	r0!, {s0-s3}
	vstmdb	r1!, {d0-d1}
	vmov	s0, r0
	vmov	r0, s1
	vmov	d0, r0, r1
	vmov	r0, r1, d1
	vmov.f64	d0, d1
	vmov.f32	s0, #1.0
	vmov.f64	d1, #-0.5
	vmov.f64	d2, #10.0
	vmov.32	d0[1], r2
	vadd.f64	d0, d1, d2
	vsub.f32	s0, s1, s2
	vmul.f64	d0, d1, d2
	vdiv.f64	d0, d1, d2
	vnmul.f64	d0, d1, d2
	vmla.f64	d0, d1, d2
	vmls.f64	d0, d1, d2
	vfma.f64	d0, d1, d2
	vneg.f64	d0, d1
	vabs.f32	s0, s1
	vsqrt.f64	d0, d1
	vcmp.f64	d0, d1
	vcmpe.f64	d0, #0
	vmrs	APSR_nzcv, fpscr
	vmrs	r0, fpscr
	vmsr	fpscr, r0
	vcvt.f64.s32	d0, s0
	vcvt.f32.u32	s0, s1
	vcvt.s32.f64	s0, d0
	vcvtr.u32.f32	s0, s1
	vcvt.f64.f32	d0, s0
	vcvt.f32.f64	s0, d0
	vcvt.f64.s32	d0, d0, #10
	vcvt.u32.f64	d1, d1, #16
	vaddeq.f64	d0, d0, d1
	pop	{r4, r5, r6, r7, pc}
	pop	{pc}
	.align	3
.Lpool:
	.word	0x12345678
	.word	armfmt
.Ldbl:
	.double	1.5
	.short	0x1234
	.byte	1, 2
	.size	armfmt, .-armfmt

	.thumb
	.type	thumbfn, %function
thumbfn:
	bx	lr
	.size	thumbfn, .-thumbfn
