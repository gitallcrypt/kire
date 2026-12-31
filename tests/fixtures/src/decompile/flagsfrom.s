// Code only a branch leads to, after code that sets the flags another way
// (change 1037): the `b.lo` at 2 reads the compare's carry.
	.text
	.globl order
	.type order, %function
order:
	cmp	w0, w1
	b.ne	2f
	adds	w2, w2, #1
	b	3f
2:	b.lo	4f
	mov	w0, #1
	ret
3:	mov	w0, w2
	ret
4:	mov	w0, #2
	ret
	.size order, .-order
