// One lane of several registers, as Microsoft's `memcpy` for ARM64 copies
// the last few bytes (change 1059).
// aarch64-linux-gnu-gcc -nostdlib -static lanes.s -o lanes
	.text
	.globl	_start
	.type	_start, %function
_start:	mov	x0, #0
	mov	x8, #93
	svc	#0
	.size	_start, .-_start
	.globl	copy7
	.type	copy7, %function
copy7:	ld4	{v0.b, v1.b, v2.b, v3.b}[0], [x1], #4
	st4	{v0.b, v1.b, v2.b, v3.b}[0], [x0], #4
	ld3	{v4.b, v5.b, v6.b}[0], [x1]
	st3	{v4.b, v5.b, v6.b}[0], [x0]
	ret
	.size	copy7, .-copy7
	.globl	swap
	.type	swap, %function
swap:	sub	sp, sp, #32		// the halves of x0 the other way round
	stp	x0, xzr, [sp]
	ld2	{v0.s, v1.s}[1], [sp]
	mov	v2.16b, v0.16b
	mov	v3.16b, v1.16b
	add	x9, sp, #16
	st1	{v3.s}[1], [x9], #4
	st1	{v2.s}[1], [x9]
	ldr	x0, [sp, #16]
	add	sp, sp, #32
	ret
	.size	swap, .-swap
	.globl	seven
	.type	seven, %function
seven:	sub	sp, sp, #48		// x0 copied by copy7, without its top byte
	str	x30, [sp, #32]
	str	x0, [sp]
	str	xzr, [sp, #16]
	mov	x1, sp
	add	x0, sp, #16
	bl	copy7
	ldr	x0, [sp, #16]
	ldr	x30, [sp, #32]
	add	sp, sp, #48
	ret
	.size	seven, .-seven
