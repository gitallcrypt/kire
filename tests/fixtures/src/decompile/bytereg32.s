# A 32-bit function taking a character in dl (Office 97's convention, as
# MSACCESS's sub_301c4704 does: a string in ecx, the character to stop at
# in dl), called with `mov dl, 0x20`: the argument is the byte, 32, not
# what else edx held (`edx & -256 | 32`).
	.text
	.globl _start
_start:
	mov $0x12345678, %edx
	mov $text, %ecx
	mov $0x20, %dl
	call count_to
	ret

count_to:	# count_to(ecx = s, dl = stop): characters before stop
	push %ebp
	mov %esp, %ebp
	push %ecx
	mov %dl, -1(%ebp)
	xor %eax, %eax
1:	mov (%ecx), %dl
	test %dl, %dl
	je 2f
	cmp -1(%ebp), %dl
	je 2f
	inc %eax
	inc %ecx
	jmp 1b
2:	leave
	ret

	.data
text:	.asciz "hello world"
