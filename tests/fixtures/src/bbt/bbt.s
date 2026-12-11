// A basic-block-reordered function, as Microsoft's BBT/POGO lays Office 97
// out: `_work` is split into chunks joined by unconditional jumps, with
// other (really called) functions placed between the chunks, so each chunk
// is discovered on its own. Only the first chunk sets up the frame; the
// later chunks read it (`[ebp-4]`, `[ebp-8]`) and are reached only by
// jumps, never called. Built by build.sh with clang for the MSVC ABI, x86.
    .intel_syntax noprefix
    .data
    .globl _g_result
_g_result:
    .long 0
    .globl _g_result2
_g_result2:
    .long 0
    .text

    .globl _work
_work:                      // the entry chunk: sets up the frame; the
    push ebp                // conditional stays inside it, the onward
    mov ebp, esp            // edges to the far chunks are unconditional
    sub esp, 16
    mov [ebp-4], ecx
    mov eax, [ebp-4]
    cmp eax, 10
    jle Lcold
    jmp work_hot
Lcold:
    jmp work_cold

    .globl _between1
_between1:                  // a real function, called, between the chunks
    push ebp
    mov ebp, esp
    mov eax, 7
    imul eax, edx
    pop ebp
    ret

work_hot:                   // a chunk: reads [ebp-4], joins the tail
    mov eax, [ebp-4]
    add eax, 100
    mov [ebp-8], eax
    jmp work_join

    .globl _between2
_between2:                  // a real function, called
    push ebp
    mov ebp, esp
    xor eax, eax
    pop ebp
    ret

work_cold:                  // the cold chunk: reads [ebp-4], joins the tail
    mov eax, [ebp-4]
    neg eax
    mov [ebp-8], eax
    jmp work_join

work_join:                  // the shared tail: reads [ebp-8], stores the
    mov eax, [ebp-8]        // result in a global (so it is observable),
    add eax, 5             // returns
    mov [_g_result], eax
    mov esp, ebp
    pop ebp
    ret

    .globl _work2
_work2:                     // a hot path with a cold chunk far away that
    push ebp                // jumps back into its middle (work2_back), so
    mov ebp, esp            // the finder cuts the hot path there: the
    sub esp, 8              // pieces run into each other
    mov [ebp-4], ecx
    cmp ecx, 0
    je work2_cold
work2_back:
    mov eax, [ebp-4]
    add eax, 1
    mov [_g_result2], eax
    mov esp, ebp
    pop ebp
    ret

    .globl _between3
_between3:                  // a real function, called, before the cold chunk
    push ebp
    mov ebp, esp
    mov eax, 3
    pop ebp
    ret

work2_cold:                 // the cold chunk: sets [ebp-4], jumps back
    mov dword ptr [ebp-4], 42
    jmp work2_back

    .globl _main
_main:
    push ebp
    mov ebp, esp
    mov ecx, 20
    call _work
    call _between1
    call _between2
    mov ecx, 3
    call _work
    mov ecx, 0
    call _work2
    call _between3
    call _usesj
    call _between4
    xor eax, eax
    pop ebp
    ret

    .globl _sj
_sj:                        // _setjmp3's shape (MSACCESS): stores, a test
    mov edx, [esp+4]        // whose rare side jumps to a far chunk, then
    mov [edx], ebp          // falls into a piece (sj_ret) that the far
    mov ecx, [esp+8]        // chunk jumps back to, so the finder makes
    test ecx, ecx           // it a function of its own: the result (0) is
    jne sj_cold             // set only there; the far chunk also jumps
sj_mid:                     // back into the middle (sj_mid)
    mov [edx+8], ecx
sj_ret:
    sub eax, eax
    ret

    .globl _between4
_between4:                  // a real function, called, with the cold chunk
    mov eax, 4              // laid out inside it (jumped over), so the
    jmp between4_end        // finder counts the chunk in its range, as
sj_cold:                    // MSACCESS's is in sub_30155e2a's
    mov dword ptr [edx+4], -1
    dec ecx
    je sj_mid
    jmp sj_ret
between4_end:
    ret

    .globl _usesj
_usesj:                     // reads sj's result
    push ebp
    mov ebp, esp
    sub esp, 16
    lea eax, [ebp-16]
    push 0
    push eax
    call _sj
    add esp, 8
    test eax, eax
    jne usesj_done
    mov dword ptr [_g_result], 1
usesj_done:
    mov esp, ebp
    pop ebp
    ret
