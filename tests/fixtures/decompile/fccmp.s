// Microsoft's chains of float compares on ARM64, whose flags for "didn't
// compare" set N and C both (`#0xa`, `#0xe`), and a constant after the
// function that decodes as an instruction (change 1058).
// aarch64-linux-gnu-gcc -nostdlib -static fccmp.s -o fccmp
	.text
	.macro	fn name
	.globl	\name
	.type	\name, %function
\name:
	scvtf	s0, w0
	scvtf	s1, w1
	scvtf	s2, w2
	scvtf	s3, w3
	.endm
	.globl	_start
	.type	_start, %function
_start:	mov	x0, #0
	mov	x8, #93
	svc	#0
	.size	_start, .-_start
	fn	both_le			// a <= b && c <= d
	fcmpe	s0, s1
	fccmpe	s2, s3, #0xa, ls
	cset	w0, ls
	ret
	.size	both_le, .-both_le
	fn	both_lt			// a < b && c < d
	fcmpe	s0, s1
	fccmpe	s2, s3, #0xe, lo
	cset	w0, lo
	ret
	.size	both_lt, .-both_lt
	fn	between			// a >= b && a <= c && d >= a
	fcmpe	s0, s1
	fccmpe	s0, s2, #0xa, ge
	fccmpe	s3, s0, #0x0, ls
	cset	w0, hs
	ret
	.size	between, .-between
	.globl	around
	.type	around, %function
around:	ldr	d1, 1f			// r * 2 * pi
	fmul	d0, d0, d1
	fadd	d0, d0, d0
	ret
	.p2align 3
1:	.xword	0x400921fb54442d18
	.size	around, .-around
