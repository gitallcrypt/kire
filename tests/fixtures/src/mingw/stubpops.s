# A stdcall library function called through a jump stub
# (`call stub; stub: jmp [__imp_...]`) just before a block start: the
# stub pops the function's arguments, so the code after the call goes on
# (it isn't left with its arguments on the stack, as code that doesn't
# return would be). rsobjdump's tests/fixtures/mingw/stubpops.exe
# Also a table of code addresses among the code.
# (build.sh: assembled for i386 and linked with ld -m i386pe, no CRT).
        .intel_syntax noprefix
        .text
        .globl _start
_start:
        push    -2
        call    _still_running
        push    eax
        call    stub_ExitProcess
_still_running:
        push    ebp
        mov     ebp, esp
        push    ecx
        xor     eax, eax
        cmp     dword ptr [ebp+8], eax
        je      4f
        lea     eax, [ebp-4]
        push    eax
        push    dword ptr [ebp+8]
        call    stub_GetExitCodeThread
4:      test    eax, eax
        jz      1f
        cmp     dword ptr [ebp-4], 259
        jne     2f
        mov     eax, 1
        jmp     3f
2:      xor     eax, eax
        jmp     3f
1:      or      eax, -1
3:      leave
        ret     4
# A table of code addresses among the code (no relocations: the data
# view reads it as pointers, not hex bytes).
        .p2align 2
init_table:
        .long   _start, _still_running, stub_GetExitCodeThread, stub_ExitProcess
stub_GetExitCodeThread:
        jmp     dword ptr [__imp__GetExitCodeThread@8]
stub_ExitProcess:
        jmp     dword ptr [__imp__ExitProcess@4]
