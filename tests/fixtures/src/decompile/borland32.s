# Borland's 32-bit start-up and a main built as Borland C++ for OS/2
# builds RAR 2.50's self-extractor (rar250p.exe): the entry point pushes
# its module table (initialisers' and finalisers' bounds, two words, then
# main) and calls the library's start-up; main makes its frame with
# `enter`, reads a 2048-byte buffer with a counter just after it, and
# looks for 'R' in it by index.
	.text
	.globl _start
_start:
	mov 4(%esp), %eax
	mov %eax, modhandle
	pop %eax
	push $modtable
	push %eax
	call startup
	jmp startup_end
startup:
	mov modtable+24, %eax
	push $argv0
	push $1
	call *%eax
	add $8, %esp
	ret
startup_end:
	xor %eax, %eax
	ret

readf:	# readf(fd, buf, n): fills buf, returns n
	mov 12(%esp), %eax
	ret

main:
	enter $0x814, $0
	movl $0xffff, -0x4(%ebp)	# where 'R' is
	movl $0, -0x8(%ebp)		# the counter, at buf + 2048
1:	cmpl $50000, -0x8(%ebp)
	jae 4f
	cmpl $0xffff, -0x4(%ebp)
	jne 4f
	push $2048
	lea -0x808(%ebp), %eax
	push %eax
	push 8(%ebp)
	call readf
	add $12, %esp
	mov %eax, -0x80c(%ebp)
	movl $0, -0x810(%ebp)
2:	mov -0x810(%ebp), %edx
	cmp -0x80c(%ebp), %edx
	jge 3f
	cmpb $'R', -0x808(%ebp,%edx,1)
	je 5f
	incl -0x810(%ebp)
	jmp 2b
5:	add -0x8(%ebp), %edx
	mov %edx, -0x4(%ebp)
3:	addl $2000, -0x8(%ebp)
	jmp 1b
4:	mov 12(%ebp), %eax
	mov (%eax), %eax
	movsbl (%eax), %eax
	add -0x4(%ebp), %eax
	leave
	ret

	.data
modhandle: .long 0
inits:	.long 0, 0
modtable:
	.long inits, inits+8, inits+8, inits+8, 0, 0, main
argv0:	.long 0
