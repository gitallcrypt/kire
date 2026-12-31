# Where functions start in MSVC's 32-bit code built for size, one after
# another without padding (change 1054; 7-Zip's CInFileStream and
# CCrcHasher). Stripped, with relocations, as MSVC's linker leaves them:
#   clang --target=i686-pc-windows-msvc -c starts32.s
#   lld-link /entry:start /subsystem:console /nodefaultlib /safeseh:no /out:starts32.exe starts32.o
.intel_syntax noprefix
.text
.globl _start
_start:
    .byte 0x68
    .long _worker         # its address taken, no padding before it
    call _make
    mov ecx, [eax]
    push eax
    call [ecx+4]
    ret
_worker:
    mov eax, [esp+4]
    inc dword ptr [eax]
    ret 4
_make:
    mov ecx, offset _object
    .byte 0xe9                  # a jump on to the next function, as the
    .long _construct-.-4        # linker filled it in
_construct:
    mov dword ptr [ecx], offset _table
    mov dword ptr [ecx+4], offset _table2
    mov eax, ecx
    ret
_query:
    call _fail                  # never returns: nothing ends here
_addref:
    mov eax, [esp+4]
    inc dword ptr [eax+8]
    mov eax, [eax+8]
    ret 4
_release:
    mov eax, [esp+4]
    dec dword ptr [eax+8]
    mov eax, [eax+8]
    ret 4
_addref_4:
    sub dword ptr [esp+4], 4
    .byte 0xe9
    .long _addref-.-4
_release_4:
    sub dword ptr [esp+4], 4
    .byte 0xe9
    .long _release-.-4
_read:                          # after a jump, and its frame set by a helper
    mov eax, offset _handler
    call _prolog
    mov eax, [ebp+8]
    mov [ebp-16], eax
    leave
    ret 4
_prolog:
    push -1
    push eax
    lea ebp, [esp+12]
    ret
_handler:
    xor eax, eax
    ret
_fail:
    int3
    jmp _fail
.section .rdata,"dr"
    .long 1                     # (numbers around the tables)
_table:
    .long _query, _addref, _release, _read
    .long 2
_table2:
    .long _query, _addref_4, _release_4
    .long 3
.data
_object:
    .long 0, 0, 0
