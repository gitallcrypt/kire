# A 32-bit function taking its first arguments in ecx and edx (Office 97's
# convention, as MSACCESS's RegisterWindowClass does) that fills a struct
# on the stack field by field, edx's value in its second field, and passes
# the struct's address on: edx is an argument though only a field other
# than the first, read through the address, uses it.
	.text
	.globl _start
_start:
	push $3
	mov $handler, %edx
	mov $7, %ecx
	call fill
	add $4, %esp
	ret

handler:
	xor %eax, %eax
	ret

use:	# use(struct *s): s->proc's value
	mov 4(%esp), %eax
	mov 4(%eax), %eax
	ret

fill:	# fill(ecx = n, edx = proc, stack: extra)
	push %ebp
	mov %esp, %ebp
	sub $0x20, %esp
	push %edi
	mov %edx, %edi
	lea 1(%ecx), %eax
	mov %eax, -0x18(%ebp)
	mov %edi, -0x14(%ebp)
	mov 8(%ebp), %eax
	mov %eax, -0x10(%ebp)
	lea -0x18(%ebp), %eax
	push %eax
	call use
	add $4, %esp
	pop %edi
	leave
	ret
