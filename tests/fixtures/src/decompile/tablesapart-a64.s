// A jump table's block after a way out, reached by a branch only, its
// address set before that branch, as GCC lays out Redis's
// moduleCreateArgvFromUserFormat; and a number stored through a float
// register, its sha256_final (change 1040).
	.text
	.globl	pick
	.type	pick, %function
pick:
	adrp	x5, .Ltable
	add	x5, x5, :lo12:.Ltable
	cmp	w1, #3
	b.ls	.Lin
	mov	x3, x2
	add	x5, x2, w1, sxtw #3
	str	x3, [x5]
	mov	x0, #0
	ret
.Lin:
	ldrb	w1, [x5, w1, uxtw]
	adr	x3, .L0
	add	x1, x3, w1, sxtb #2
	br	x1
.L0:	mov	x0, #10
	ret
.L1:	add	x0, x0, #1
	ret
.L2:	lsl	x0, x0, #1
	ret
.L3:	ldr	x0, [x0]
	ret
	.size	pick, .-pick
	.globl	put_length
	.type	put_length, %function
put_length:
	ldr	x1, [x0, #80]
	add	x1, x1, w2, uxtw #3
	str	x1, [x0, #80]
	rev	x1, x1
	fmov	d0, x1
	str	d0, [x0, #56]
	ret
	.size	put_length, .-put_length
	.section .rodata
.Ltable:
	.byte	(.L0-.L0)/4, (.L1-.L0)/4, (.L2-.L0)/4, (.L3-.L0)/4
