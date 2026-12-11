@ Thumb (T32) operand formats for the disassembler's comparison with GNU objdump.
	.syntax unified
	.arch armv7ve
	.fpu vfpv4-d16
	.thumb
	.text
	.global	thumbfmt
	.type	thumbfmt, %function
thumbfmt:
	push	{r4, r5, r6, r7, lr}
	push.w	{r4, r5, r6, r7, r8, lr}
	sub	sp, #16
	add	sp, #40
	movs	r0, #1
	movs	r1, #200
	cmp	r0, #7
	adds	r0, #3
	subs	r1, #100
	adds	r0, r1, r2
	subs	r0, r1, #3
	lsls	r0, r1, #2
	lsrs	r0, r1, #32
	asrs	r0, r1, #1
	movs	r0, r1
	mov	r8, r9
	mov	r8, r8
	add	r0, r8
	add	r2, pc
	cmp	r0, r10
	ands	r0, r1
	eors	r0, r1
	lsls	r0, r1
	rsbs	r0, r1, #0
	muls	r0, r1, r0
	mvns	r0, r1
	tst	r0, r1
	cmn	r0, r1
	ldr	r0, [r1]
	ldr	r0, [r1, #124]
	ldrb	r0, [r1, #31]
	ldrh	r0, [r1, #62]
	str	r0, [sp, #1020]
	ldr	r0, [sp, #8]
	ldr	r0, [r1, r2]
	ldrsb	r0, [r1, r2]
	ldr	r3, .Lpool
	adr	r4, .Lpool
	add	r0, sp, #36
	stmia	r0!, {r1, r2}
	ldmia	r0, {r0, r1}
	ldmia	r0!, {r1, r2}
	sxth	r0, r1
	uxtb	r0, r1
	rev	r0, r1
	cbz	r0, 1f
	cbnz	r1, 1f
	it	eq
	moveq	r0, #1
	ite	ne
	addne	r0, r1
	subeq	r0, r0, #1
	itttt	gt
	movgt	r0, r1
	ldrgt	r0, [r1]
	addgt.w	r0, r1, #0x10000
	lslgt	r0, r1, #3
1:	nop
	yield
	svc	#3
	bkpt	#0x12
	udf	#255
	beq	1b
	b	1b
	add.w	r0, r1, #0xff00ff00
	adds.w	r0, r1, r2, lsl #4
	and.w	r0, r0, #15
	orr	r0, r1, r2, lsr #3
	orn	r0, r1, #255
	eor.w	r0, r1, r2, ror #1
	bic.w	r0, r1, r2, rrx
	rsb	r0, r1, #8
	sub.w	r0, r1, #-1
	adc.w	r0, r1, #4294967295
	sbc.w	r0, r1, r2
	cmp.w	r0, #-1
	cmn.w	r0, r2
	tst.w	r0, #0x80000000
	teq	r0, r2
	mov.w	r0, #0xff
	mov.w	r0, r1, lsl #4
	mov.w	r8, r1, asr #2
	mvn.w	r0, #0
	addw	r0, r1, #1234
	subw	sp, sp, #1068
	movw	r0, #0xbeef
	movt	r0, #0x1234
	lsl.w	r0, r1, r2
	asrs.w	r0, r1, r2
	mul.w	r0, r1, r2
	mla	r0, r1, r2, r3
	mls	r0, r1, r2, r3
	umull	r0, r1, r2, r3
	sdiv	r0, r1, r2
	clz	r0, r1
	rbit	r0, r1
	rev.w	r0, r9
	sxth.w	r0, r9
	uxtab	r0, r1, r2
	ubfx	r0, r1, #3, #5
	sbfx	r0, r1, #0, #1
	bfi	r0, r1, #8, #8
	bfc	r0, #4, #12
	ldr.w	r0, [r1, #4]
	ldr.w	r0, [r1, #-24]
	ldr	r0, [r1, #100]!
	ldr	r0, [r1], #-4
	ldr.w	r0, [r1, r2, lsl #2]
	ldrb.w	r0, [r1, #4000]
	ldrsh.w	r0, [r1, #-2]
	str.w	r0, [sp, #-4]!
	ldr.w	r4, [sp], #4
	ldr.w	r0, .Lpool
	ldrd	r0, r1, [r2, #40]
	ldrd	r0, r1, [r2, #-48]
	strd	r0, r1, [r2, #-32]!
	ldmia.w	r0!, {r1, r2, r8}
	stmia.w	r0, {r1, r2, r8}
	stmdb	r0!, {r1, r2, r8}
	ldmdb	r0, {r1, r2, r8}
	tbb	[pc, r0]
	tbh	[pc, r0, lsl #1]
	beq.w	thumbfmt
	b.w	thumbfmt
	bl	thumbfmt
	blx	armfn
	nop.w
	vldr	d0, [r0, #8]
	vldr	d1, .Ldbl
	vstr	s0, [sp]
	vmov	s0, r0
	vmov.f64	d0, #2.0
	vadd.f64	d0, d1, d2
	vcmpe.f64	d0, d1
	vmrs	APSR_nzcv, fpscr
	it	mi
	vnegmi.f64	d0, d0
	vcvt.s32.f64	s0, d0
	vpush	{d8-d9}
	vpop	{d8-d9}
	pop.w	{r4, r5, r6, r7, r8, pc}
	pop	{r4, r5, r6, r7, pc}
	.align	3
.Lpool:
	.word	0x12345678
.Ldbl:
	.double	-3.0
	.size	thumbfmt, .-thumbfmt

	.arm
	.type	armfn, %function
armfn:
	bx	lr
	.size	armfn, .-armfn
