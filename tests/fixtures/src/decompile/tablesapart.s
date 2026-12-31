# A jump table's index left holding an address by the path before, as clang
# lays out Redis's setProtocolError (change 1040).
	.text
	.globl	pick
	.type	pick, @function
pick:
	mov	%esi, %edx
	cmp	$100, %rdi
	ja	.Lfar
	lea	text(%rip), %rdx
	mov	%rdx, %rdi
	call	keep
	jmp	.Lend
.Lfar:
	cmp	$3, %edx
	ja	.Lnone
	mov	%edx, %edx
	lea	.Ltable(%rip), %rcx
	movslq	(%rcx,%rdx,4), %rdx
	add	%rcx, %rdx
	jmp	*%rdx
.L0:	mov	$10, %eax
	jmp	.Lend
.L1:	lea	1(%rdi), %rax
	jmp	.Lend
.L2:	lea	(%rdi,%rdi), %rax
	jmp	.Lend
.L3:	mov	(%rdi), %rax
	jmp	.Lend
.Lnone:
	xor	%eax, %eax
.Lend:
	ret
	.size	pick, .-pick
	.type	keep, @function
keep:
	mov	%rdi, %rax
	ret
	.size	keep, .-keep
	.section .rodata
	.align 4
.Ltable:
	.long	.L0-.Ltable, .L1-.Ltable, .L2-.Ltable, .L3-.Ltable
text:	.string "near"
	.section .note.GNU-stack,"",@progbits
