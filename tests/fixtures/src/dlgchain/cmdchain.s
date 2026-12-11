# A dialog procedure (dialog 100, whose template has no text) testing
# WM_COMMAND's id: 1024 compared directly, 2561..2563 by MSVC's chain of
# subtractions on a variable also used elsewhere (so it stays). Dialog 101
# has controls 1 "OK" and 1024 "&Replace": not this dialog's. And a
# dialog from a template in memory (DialogBoxIndirectParamA).
# rsobjdump's tests/fixtures/dlgchain/cmdchain.exe (build.sh: assembled
# by binutils for i386, resources by windres, linked with ld -m i386pe,
# no CRT).
        .intel_syntax noprefix
        .text
        .globl _start
_start:
        push    0
        push    offset _DlgProc@16
        push    0
        push    100
        push    0
        call    dword ptr [__imp__DialogBoxParamA@20]
        push    0
        push    offset _Dlg2Proc@16
        push    0
        push    offset template
        push    0
        call    dword ptr [__imp__DialogBoxIndirectParamA@20]
        push    eax
        call    dword ptr [__imp__ExitProcess@4]
        .p2align 4, 0xcc
_DlgProc@16:
        push    ebp
        mov     ebp, esp
        cmp     dword ptr [ebp+12], 0x111
        jne     5f
        movzx   eax, word ptr [ebp+16]
        cmp     eax, 1024
        jne     1f
        push    eax
        push    dword ptr [ebp+8]
        call    dword ptr [__imp__GetDlgItem@8]
        jmp     3f
1:      sub     eax, 2561
        je      3f
        dec     eax
        je      2f
        dec     eax
        jne     5f
        push    3
        jmp     4f
2:      push    2
        jmp     4f
3:      push    1
4:      push    dword ptr [ebp+8]
        call    dword ptr [__imp__EndDialog@8]
        mov     eax, 1
        jmp     6f
5:      xor     eax, eax
6:      pop     ebp
        ret     16
        .p2align 4, 0xcc
_Dlg2Proc@16:
        xor     eax, eax
        ret     16
        .data
        .p2align 2
# A dialog template of no items, given by address (in memory, no resource).
template:
        .long   0x80c80080, 0
        .short  0, 0, 0, 100, 40, 0, 0, 0
