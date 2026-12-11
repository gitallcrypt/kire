# pops32: a 32-bit call whose arguments the caller pops into registers it
# doesn't need, as GCC 4 does (`pop ecx; pop ebx`): both are arguments.
	.text
	.globl	_start
_start:
	pushl	$3
	call	caller
	hlt
	.globl	add2
add2:
	movl	4(%esp), %eax
	addl	8(%esp), %eax
	ret
	.globl	caller
caller:
	pushl	%ebx
	subl	$8, %esp
	movl	16(%esp), %eax
	pushl	%eax
	pushl	$5
	call	add2
	popl	%ecx
	popl	%ebx
	addl	$8, %esp
	popl	%ebx
	ret
