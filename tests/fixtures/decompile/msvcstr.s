# MSVC's std::string freed inline, as `cl /O2` writes it (change 1088):
# `void drop(Token *t) { t->value.~string(); t->type = 0; }`, and a struct
# with an empty string made.
# x86_64-w64-mingw32-gcc -shared -nostdlib -e drop -o msvcstr.dll msvcstr.s
    .intel_syntax noprefix
    .text
    .globl drop
    .def drop; .scl 2; .type 32; .endef
    .seh_proc drop
drop:
    push rbx
    .seh_pushreg rbx
    sub rsp, 32
    .seh_stackalloc 32
    .seh_endprologue
    mov rbx, rcx
    mov rdx, [rcx + 32]
    cmp rdx, 16
    jb 2f
    mov rcx, [rcx + 8]
    inc rdx
    cmp rdx, 0x1000
    jb 1f
    mov r8, [rcx - 8]
    sub rcx, r8
    lea rax, [rcx - 8]
    cmp rax, 31
    ja 3f
    mov rcx, r8
1:  call free
2:  mov qword ptr [rbx + 24], 0
    mov qword ptr [rbx + 32], 15
    mov byte ptr [rbx + 8], 0
    mov dword ptr [rbx], 0
    add rsp, 32
    pop rbx
    ret
3:  call _invalid_parameter_noinfo_noreturn
    int3
    .seh_endproc

    .globl make
    .def make; .scl 2; .type 32; .endef
make:
    xor eax, eax
    mov dword ptr [rcx], edx
    mov qword ptr [rcx + 8], rax
    mov qword ptr [rcx + 24], rax
    mov qword ptr [rcx + 32], 15
    mov byte ptr [rcx + 8], al
    ret

    .globl free
    .def free; .scl 2; .type 32; .endef
free:
    mov rax, [rip + heap]
    mov [rcx], rax
    mov [rip + heap], rcx
    ret

    .globl _invalid_parameter_noinfo_noreturn
    .def _invalid_parameter_noinfo_noreturn; .scl 2; .type 32; .endef
_invalid_parameter_noinfo_noreturn:
    mov ecx, 5
    int 0x29

    .data
heap: .quad 1
