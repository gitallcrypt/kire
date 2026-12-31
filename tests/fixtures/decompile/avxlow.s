# AVX's low lanes and the rounding cvtpd2dq, as in Microsoft's maths
# library (change 1060).
# gcc -nostdlib -static avxlow.s -o avxlow
	.intel_syntax noprefix
	.text
	.macro	fn name
	.globl	\name
	.type	\name, @function
\name:
	.endm
	fn	_start
	mov	eax, 60
	xor	edi, edi
	syscall
	.size	_start, .-_start
	fn	low_of			# the low half of y, the high half of x
	vmovq	xmm0, rdi
	vmovq	xmm1, rsi
	vmovss	xmm1, xmm0, xmm1
	vmovq	rax, xmm1
	ret
	.size	low_of, .-low_of
	fn	less			# x < y ? -1 : 0
	vxorps	xmm0, xmm0, xmm0
	vcvtsi2sd xmm1, xmm0, rdi
	vcvtsi2sd xmm2, xmm0, rsi
	vcmpltsd xmm3, xmm1, xmm2
	vmovq	rax, xmm3
	ret
	.size	less, .-less
	fn	half			# x / 2, to nearest even
	cvtsi2sd xmm0, edi
	mulsd	xmm0, [rip + .Lhalf]
	cvtpd2dq xmm1, xmm0
	movd	eax, xmm1
	ret
	.size	half, .-half
	.section .rodata
	.p2align 3
.Lhalf:	.double	0.5
	.section .note.GNU-stack,"",@progbits
