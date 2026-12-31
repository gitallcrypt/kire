# A byte passed and returned as Microsoft's compiler does it: only `dl`
# and `al` written, the rest left as it was (changes 1061 and 1062).
# gcc -nostdlib -static bytes64.s -o bytes64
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
	fn	flag			# int flag(const int* p, bool other)
	test	rdi, rdi
	je	1f
	mov	eax, [rdi]
	ret
1:	test	sil, sil
	setne	cl
	movzx	eax, cl
	add	eax, 40
	ret
	.size	flag, .-flag
	fn	ask			# int ask(const int* p) { return flag(p, true) + 1; }
	sub	rsp, 8
	mov	sil, 1
	call	flag
	inc	eax
	add	rsp, 8
	ret
	.size	ask, .-ask
	fn	start			# bool start(struct ops* o), nobody seen calling it
	mov	rax, [rdi]
	test	rax, rax
	je	1f
	mov	rax, [rax + 8]		# (o->next->ok, eight bytes read)
	ret
1:	mov	al, 1
	ret
	.size	start, .-start
	fn	check			# bool check(const int* p, bool b)
	test	sil, sil
	je	1f			# { return b && flag(p, b) > 3; }
	sub	rsp, 8
	call	flag
	add	rsp, 8
	cmp	eax, 3
	jle	1f
	mov	al, 1
	ret
1:	xor	al, al
	ret
	.size	check, .-check
	.section .note.GNU-stack,"",@progbits
