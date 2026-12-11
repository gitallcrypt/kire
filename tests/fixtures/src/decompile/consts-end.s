# A loop over an array of pairs whose end is where AES's inverse S-box
# starts (BusyBox's `enslave` walks `ifra` up to `rsbox`, as gcc built
# it): the end pointer is compared with, not read through. `inv_sub`
# reads the S-box. x86-64, position-independent.
	.text
	.globl _start
_start:
	call walk
	movzbl %al, %edi
	call inv_sub
	mov %eax, %edi
	mov $60, %eax
	syscall

walk:
	push %r15
	push %rbx
	xor %ebx, %ebx
	lea pairs(%rip), %r15
1:	movzwl (%r15), %eax
	add %eax, %ebx
	movzwl 2(%r15), %eax
	add %eax, %ebx
	add $4, %r15
	lea inv_sbox(%rip), %rax
	cmp %r15, %rax
	jne 1b
	mov %ebx, %eax
	pop %rbx
	pop %r15
	ret

inv_sub:
	movzbl %dil, %edi
	lea inv_sbox(%rip), %rax
	movzbl (%rax,%rdi), %eax
	ret

	.section .rodata
	.p2align 4
pairs:
	.short 0x8911, 0x8912, 0x8913, 0x8914, 0x8915, 0x8916, 0x8917, 0x8918
inv_sbox:
	.byte 0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb
	.zero 240
