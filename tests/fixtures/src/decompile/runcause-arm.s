@ Change 976: 32-bit ARM's causes, as gcc writes them.
	.syntax unified
	.arch armv7-a
	.fpu vfpv3-d16
	.arm
	.text
@ An address put together by two instructions under one condition.
	.global	checkpoint
	.type	checkpoint, %function
checkpoint:
	cmp	r1, #0
	movle	r1, #0
	movle	r3, r1
	ldrgt	r3, .L1
.LPIC0:	addgt	r3, pc, r3
	str	r1, [r0, #16]
	str	r3, [r0, #12]
	mov	r0, #0
	bx	lr
.L1:	.word	hook-(.LPIC0+8)
	.size	checkpoint, .-checkpoint
	.global	hook
	.type	hook, %function
hook:
	add	r0, r0, r1
	bx	lr
	.size	hook, .-hook
@ Two arrays' elements from one address above both.
	.global	pairs
	.type	pairs, %function
pairs:
	push	{r4, r5, r6, lr}
	sub	sp, sp, #80
	mov	r4, r1
	mov	r5, r0
	mov	r6, #0
.L2:	add	r3, sp, #80
	add	r3, r3, r6, lsl #2
	str	r4, [r3, #-40]
	str	r5, [r3, #-80]
	add	r4, r4, #3
	add	r6, r6, #1
	cmp	r6, #10
	bne	.L2
	mov	r0, sp
	add	r1, sp, #40
	bl	take
	add	sp, sp, #80
	pop	{r4, r5, r6, pc}
	.size	pairs, .-pairs
	.global	take
	.type	take, %function
take:
	ldr	r0, [r0]
	ldr	r1, [r1]
	add	r0, r0, r1
	bx	lr
	.size	take, .-take
	.global	_start
	.type	_start, %function
_start:
	bl	checkpoint
	bl	pairs
	bx	lr
	.size	_start, .-_start
