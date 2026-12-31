@ As flagsfrom.s, 32-bit ARM.
	.syntax unified
	.arm
	.text
	.globl order
	.type order, %function
order:
	cmp	r0, r1
	bne	2f
	adds	r2, r2, #1
	b	3f
2:	blo	4f
	mov	r0, #1
	bx	lr
3:	mov	r0, r2
	bx	lr
4:	mov	r0, #2
	bx	lr
	.size order, .-order
