// Change 976: a string's page kept across a call that never returns, the
// compiler not knowing it, and so jumping back after it.
	.text
	.global	closef
	.type	closef, %function
closef:
	stp	x29, x30, [sp, #-32]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	mov	x19, x0
	cbz	w1, .L2
	adrp	x20, .LC0
	add	x1, x20, :lo12:.LC0
	bl	check
	cbz	x0, .L3
.L1:	mov	x0, x19
	add	x1, x20, :lo12:.LC0
	bl	check
	ldp	x19, x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
.L2:	bl	other
	mov	x0, x19
	adrp	x20, .LC0
	add	x1, x20, :lo12:.LC0
	bl	check
	cbnz	x0, .L1
.L3:	mov	x0, x19
	bl	fail
	b	.L1
	.size	closef, .-closef
	.type	check, %function
check:
	ldrb	w0, [x1]
	ret
	.size	check, .-check
	.type	other, %function
other:
	mov	w0, #0
	ret
	.size	other, .-other
	.type	fail, %function
fail:
	mov	x8, #93
	svc	#0
	brk	#1
	.size	fail, .-fail
	.global	_start
	.type	_start, %function
_start:
	mov	w1, #1
	bl	closef
	mov	x8, #93
	svc	#0
	brk	#1
	.size	_start, .-_start
	.section .rodata
	.align	12
	.asciz	"signal"
	.space	2049
.LC0:	.asciz	"FILE*"
