# As msvcstr.s, 32-bit, where `delete` is told the size (change 1091).
# x86_64-w64-mingw32-as --32 -o m.o msvcstr32.s; ld.lld -m i386pe -shared -e _drop -o msvcstr32.dll m.o
    .intel_syntax noprefix
    .text
    .globl _drop
    .def _drop; .scl 2; .type 32; .endef
_drop:
    push esi
    mov esi, [esp + 8]
    mov ecx, [esi + 24]
    cmp ecx, 16
    jb 2f
    mov eax, [esi + 4]
    inc ecx
    cmp ecx, 0x1000
    jb 1f
    mov edx, [eax - 4]
    add ecx, 35
    sub eax, edx
    add eax, -4
    cmp eax, 31
    ja 3f
    mov eax, edx
1:  push ecx
    push eax
    call "??3@YAXPAXI@Z"
    add esp, 8
2:  mov dword ptr [esi + 20], 0
    mov dword ptr [esi + 24], 15
    mov byte ptr [esi + 4], 0
    mov dword ptr [esi], 0
    pop esi
    ret
3:  call __invalid_parameter_noinfo_noreturn
    int3

    .globl "??3@YAXPAXI@Z"
    .def "??3@YAXPAXI@Z"; .scl 2; .type 32; .endef
"??3@YAXPAXI@Z":
    mov eax, [esp + 4]
    mov ecx, heap
    mov [eax], ecx
    mov heap, eax
    ret

    .globl __invalid_parameter_noinfo_noreturn
    .def __invalid_parameter_noinfo_noreturn; .scl 2; .type 32; .endef
__invalid_parameter_noinfo_noreturn:
    mov ecx, 5
    int 0x29

    .data
heap: .long 1
