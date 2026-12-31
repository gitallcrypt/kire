// What Microsoft's ARM64 compiler puts after a function's last jump or a
// call that doesn't return: a trap nothing reaches (change 1057).
// aarch64-linux-gnu-gcc -c endtrap.s
	.text
	.globl	f
	.type	f, %function
f:	cbz	w0, 1f
	mov	w1, #3
2:	mul	w0, w0, w1
	ret
1:	mov	w1, #5
	add	w0, w0, #7
	b	2b
	svc	#3
	.size	f, .-f
	.globl	g
	.type	g, %function
g:	svc	#3		// one that is reached stays
	ret
	.size	g, .-g
