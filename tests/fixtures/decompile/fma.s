// AArch64's fused multiply-adds, rounded once: a * a - c with a = 1 +
// 2^-27 and c = 1 + 2^-26 is 2^-54, and 0 rounded twice (change 1064).
// aarch64-linux-gnu-gcc -nostdlib -static fma.s -o fma
	.text
	.globl	_start
	.type	_start, %function
_start:	mov	x0, #0
	mov	x8, #93
	svc	#0
	.size	_start, .-_start
	.macro	three name, ins
	.globl	\name
	.type	\name, %function
\name:	fmov	d0, x0
	fmov	d1, x1
	fmov	d2, x2
	\ins	d0, d0, d1, d2
	fmov	x0, d0
	ret
	.size	\name, .-\name
	.endm
	three	madd, fmadd		// a * b + c
	three	msub, fmsub		// c - a * b
	three	nmadd, fnmadd		// -(a * b) - c
	three	nmsub, fnmsub		// a * b - c
	.globl	twice
	.type	twice, %function
twice:	fmov	d0, x0			// a * b + c, by the source two roundings
	fmov	d1, x1
	fmov	d2, x2
	fmul	d0, d0, d1
	fadd	d0, d0, d2
	fmov	x0, d0
	ret
	.size	twice, .-twice
