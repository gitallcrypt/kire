# A function's result tested by a chain of subtractions (MSVC's sparse
# `switch`), with a copy kept and the value tested before the chain, as
# MSACCESS's AppInit does with _setjmp3's error code: `result = eax; if
# (eax <= 2013) ...; eax -= 2052; je; eax -= 2; je; ...`.
	.text
	.globl _start
_start:
	call dispatch
	ret

get:	# the code to dispatch on
	mov $2054, %eax
	ret

report:	# report(code)
	mov 4(%esp), %eax
	ret

dispatch:
	push %esi
	call get
	mov %eax, %esi
	test %eax, %eax
	je 9f
	cmp $2013, %eax
	jg 1f
	je 5f
	cmp $2001, %eax
	je 6f
	jmp 8f
1:	sub $2052, %eax
	je 7f
	sub $2, %eax
	je 5f
	sub $5805, %eax
	je 6f
	jmp 8f
5:	push %esi
	call report
	add $4, %esp
	jmp 9f
6:	push $2005
	call report
	add $4, %esp
	jmp 9f
7:	push $7
	call report
	add $4, %esp
	jmp 9f
8:	push $2042
	call report
	add $4, %esp
9:	mov %esi, %eax
	pop %esi
	ret
