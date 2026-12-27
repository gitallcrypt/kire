# 32-bit C++ as MSVC builds it for size (/O1), written by hand after its
# listing: the frame set up by a shared `__EH_prolog` (`mov eax, HANDLER;
# call`), and the other order of the usual prologue (`mov eax, fs:[0]` right
# after the frame pointer).
#
#   int guarded(const char *s) {
#       int r = 0;
#       try { r = length(s); } catch (int n) { r = -n; } catch (...) { r = 100; }
#       return r;
#   }
#   int held(const char *s) { Text t(s); return length(s) + 1; }
        .intel_syntax noprefix
        .text
        .globl _entry, _length, _release
_length:                                # throws nothing here
        mov     ecx, [esp+4]
        xor     eax, eax
1:      cmp     byte ptr [ecx+eax], 0
        je      2f
        inc     eax
        jmp     1b
2:      ret
        .p2align 4
_release:
        mov     dword ptr [ecx], 0
        ret
        .p2align 4
__EH_prolog:
        push    -1
        push    eax
        mov     eax, dword ptr fs:[0]
        push    eax
        mov     eax, [esp+12]
        mov     dword ptr fs:[0], esp
        mov     [esp+12], ebp
        lea     ebp, [esp+12]
        push    eax
        ret
        .p2align 4
_guarded:
        mov     eax, offset guarded_handler
        call    __EH_prolog
        sub     esp, 12
        and     dword ptr [ebp-4], 0
        push    ebx
        push    esi
        push    edi
        mov     [ebp-16], esp
        push    [ebp+8]
        call    _length
        mov     [ebp-20], eax
        pop     ecx
guarded_on:
        mov     eax, [ebp-20]
guarded_out:
        mov     ecx, [ebp-12]
        pop     edi
        pop     esi
        mov     dword ptr fs:[0], ecx
        pop     ebx
        leave
        ret
guarded_int:                            # catch (int n)
        mov     eax, [ebp-24]
        neg     eax
        mov     [ebp-20], eax
        mov     eax, offset guarded_back
        ret
guarded_back:
        or      dword ptr [ebp-4], -1
        jmp     guarded_on
guarded_any:                            # catch (...)
        mov     dword ptr [ebp-20], 100
        mov     eax, offset guarded_back
        ret
        .p2align 4
_held:
        push    ebp
        .byte   0x8b, 0xec              # mov ebp, esp, as cl encodes it
        mov     eax, dword ptr fs:[0]
        push    -1
        .byte   0x68                    # push offset held_handler
        .long   held_handler
        push    eax
        mov     dword ptr fs:[0], esp
        sub     esp, 8
        mov     eax, [ebp+8]
        mov     [ebp-20], eax
        mov     dword ptr [ebp-4], 0
        push    eax
        call    _length
        inc     eax
        add     esp, 4
        push    eax
        lea     ecx, [ebp-20]
        call    _release
        pop     eax
        mov     ecx, [ebp-12]
        mov     dword ptr fs:[0], ecx
        leave
        ret
held_unwind:
        lea     ecx, [ebp-20]
        jmp     _release
        .p2align 4
_entry:
        push    esi
        .byte   0x68                    # push offset text
        .long   text
        call    _guarded
        mov     esi, eax
        .byte   0x68                    # push offset text
        .long   text
        call    _held
        add     esp, 8
        add     eax, esi
        pop     esi
        ret
guarded_handler:
        mov     eax, offset guarded_info
        .byte   0xe9                    # jmp ___CxxFrameHandler3
        .long   ___CxxFrameHandler3 - . - 4
held_handler:
        mov     eax, offset held_info
        .byte   0xe9                    # jmp ___CxxFrameHandler3
        .long   ___CxxFrameHandler3 - . - 4
___CxxFrameHandler3:
        jmp     dword ptr [__imp____CxxFrameHandler3]

        .section .rdata, "dr"
text:   .asciz  "abc"
        .p2align 2
guarded_info:
        .long   0x19930522, 2, guarded_states, 1, guarded_tries, 0, 0, 0, 1
guarded_states:
        .long   -1, 0, -1, 0
guarded_tries:
        .long   0, 0, 1, 2, guarded_catches
guarded_catches:
        .long   0, int_type, -24, guarded_int
        .long   64, 0, 0, guarded_any
held_info:
        .long   0x19930522, 1, held_states, 0, 0, 0, 0, 0, 1
held_states:
        .long   -1, held_unwind
        .data
int_type:
        .long   0, 0
        .asciz  ".H"
