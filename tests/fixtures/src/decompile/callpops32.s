# Calls on 32-bit Windows whose arguments the caller pops later (one
# `add esp` for several), and a save past an early return (tests/db.rs:
# msvc_deferred_cleanup). Nothing
# in it is anyone's: written here, assembled with clang, linked with
# lld-link (an import library for Sleep made with llvm-dlltool).
    .intel_syntax noprefix
    .text
    .globl _start
_start:
    lea eax, [table]
    push eax
    call later
    add esp, 4
    lea eax, [table]
    push eax
    call late_save
    add esp, 4
    lea eax, [table]
    push eax
    call deferred
    add esp, 4
    push 1
    lea eax, [table]
    push eax
    call shared
    add esp, 8
    push 1
    call hotpatch
    add esp, 4
    lea eax, [table]
    push eax
    call byval
    add esp, 4
    lea eax, [table]
    push eax
    call twoptr
    add esp, 4
    ret

# cdecl: takes one, the caller pops it.
one:
    mov eax, [esp+4]
    ret

# (Both meet a path that skips it.) The caller's `add esp` comes after an instruction that leaves the
# stack alone; a call through a pointer with nothing pushed for it takes
# nothing of what the call before left. a1: a table of two cdecl
# functions.
later:
    push ebp
    mov ebp, esp
    push ebx
    mov ebx, [ebp+8]
    test ebx, ebx
    je 2f
    push 1
    call one
    call dword ptr [ebx]
    push 2
    call dword ptr [ebx+4]
    mov ecx, eax
    add esp, 8
    mov ebx, ecx
2:
    mov eax, ebx
    pop ebx
    pop ebp
    ret

# `push esi` after an early return (and after a call on it): a save, not
# an argument of the stdcall function the pointer at [a1+8] calls with 2.
late_save:
    push ebp
    mov ebp, esp
    cmp dword ptr [ebp+8], 0
    jne 1f
    push 3
    call one
    add esp, 4
    xor eax, eax
    jmp 3f
1:
    push esi
    mov esi, [ebp+8]
    push 4
    push 5
    call dword ptr [esi+8]
    mov eax, esi
    pop esi
3:
    pop ebp
    ret

# A cdecl call through a pointer whose argument the caller pops later,
# with the next call's: one `add esp, 8` for both.
deferred:
    push ebp
    mov ebp, esp
    push esi
    mov esi, [ebp+8]
    test esi, esi
    je 4f
    push esi
    call dword ptr [esi+4]
    push 6
    call one
    add esp, 8
4:
    mov eax, esi
    pop esi
    pop ebp
    ret

# Two paths that each push the arguments, then meet at one call (MSVC's
# shared `call eax`): what they pushed carried into it. (A path that
# skips it meets them after.)
shared:
    push ebp
    mov ebp, esp
    push esi
    mov esi, [ebp+8]
    test esi, esi
    je 8f
    cmp dword ptr [ebp+12], 0
    je 6f
    push 1
    push 2
    jmp 7f
6:
    push 3
    push 4
7:
    call dword ptr [esi+8]
8:
    pop esi
    pop ebp
    ret

# A call to the C library's kind of wrapper of a Windows function, a
# hot-patch prologue that undoes itself, then `jmp [__imp_Sleep]`: Sleep's
# 4 bytes popped.
hotpatch:
    push ebp
    mov ebp, esp
    cmp dword ptr [ebp+8], 0
    je 9f
    push 1
    call sleep_wrapper
9:
    pop ebp
    ret

sleep_wrapper:
    mov edi, edi
    push ebp
    mov ebp, esp
    pop ebp
    jmp dword ptr [__imp__Sleep@4]

# A struct passed by value (`sub esp, 8` after a call, filled in place)
# to a stdcall function through a pointer taking 16.
byval:
    push ebp
    mov ebp, esp
    push esi
    mov esi, [ebp+8]
    test esi, esi
    je 10f
    call none
    push 3
    sub esp, 8
    mov dword ptr [esp], 1
    mov dword ptr [esp+4], 2
    push esi
    call dword ptr [esi+12]
    xor eax, eax
10:
    pop esi
    pop ebp
    ret

# Two cdecl calls through pointers, one `add esp` for both.
twoptr:
    push ebp
    mov ebp, esp
    push esi
    mov esi, [ebp+8]
    test esi, esi
    je 11f
    push 1
    call dword ptr [esi+4]
    push 2
    call dword ptr [esi+4]
    add esp, 8
11:
    pop esi
    pop ebp
    ret

# The table: two cdecl functions, then a stdcall one taking two.
none:
    xor eax, eax
    ret
two_std:
    mov eax, [esp+4]
    add eax, [esp+8]
    ret 8
four_std:
    mov eax, [esp+4]
    ret 16

    .data
table:
    .long none, one, two_std, four_std
