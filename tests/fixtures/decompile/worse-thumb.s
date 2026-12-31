@ A bit of a byte tested by shifting it into the sign (gcc's `lsls; bpl`):
@ SQLite's getSafetyLevel on 32-bit ARM, `kinds[*z] & 4 ? parse(z) : full +
@ 1`. arm-linux-gnueabihf-gcc -c worse-thumb.s -o worse-thumb.o; change 1068.
	.syntax unified
	.arch armv7-a
	.thumb
	.text
	.global	level
	.type	level, %function
	.thumb_func
level:
	ldrb	r2, [r0]
	movw	r3, #:lower16:kinds
	movt	r3, #:upper16:kinds
	add	r3, r3, r2
	ldrb	r3, [r3, #64]
	lsls	r3, r3, #29
	bpl	1f
	b	parse
1:
	adds	r0, r1, #1
	bx	lr
	.size	level, .-level
	.type	parse, %function
	.thumb_func
parse:
	ldrb	r0, [r0]
	bx	lr
	.size	parse, .-parse
	.section .rodata
	.type	kinds, %object
kinds:
	.space	320
	.size	kinds, 320
