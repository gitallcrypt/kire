# A window procedure that copies msg to edi and then lends msg's stack slot
# to a filter for its result (`&msg` passed, `return msg` read back), as
# MSACCESS's MainFrameWndProc does with its message filter hook: the copy
# in edi is the message from then on. Built by build.sh with regwrap.c.
	.intel_syntax noprefix
	.text
	.globl	"_hook_proc@16"
"_hook_proc@16":
	push	ebp
	mov	ebp, esp
	push	edi
	push	esi
	mov	edi, dword ptr [ebp + 12]	# msg
	mov	esi, dword ptr [ebp + 20]	# lparam
	lea	eax, [ebp + 12]			# &msg: the filter's result goes there
	push	eax
	push	esi
	push	edi
	push	dword ptr [ebp + 8]
	call	_filter
	add	esp, 16
	test	eax, eax
	je	1f
	mov	eax, dword ptr [ebp + 12]	# the filter's result
	jmp	3f
1:
	cmp	edi, 2				# WM_DESTROY
	jne	2f
	push	0
	call	dword ptr [__imp__PostQuitMessage@4]
	xor	eax, eax
	jmp	3f
2:
	push	esi
	push	dword ptr [ebp + 16]
	push	edi
	push	dword ptr [ebp + 8]
	call	dword ptr [__imp__DefWindowProcA@16]
3:
	pop	esi
	pop	edi
	pop	ebp
	ret	16
