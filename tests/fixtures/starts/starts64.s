# MSVC x64's clean-up pieces without unwind data of their own, `f'::dtor$0`
# and dtor$1, which nothing refers to when the tables give the destructor
# itself (change 1054). Stripped:
#   clang --target=x86_64-pc-windows-msvc -c starts64.s
#   lld-link /entry:start /subsystem:console /nodefaultlib /out:starts64.exe starts64.o
.intel_syntax noprefix
.text
.globl start
.seh_proc start
start:
    sub rsp, 56
    .seh_stackalloc 56
    .seh_endprologue
    lea rcx, [rsp+32]
    call destroy
    add rsp, 56
    ret
.seh_endproc
    .p2align 4, 0xcc
destroy:
    mov qword ptr [rcx], 0
    ret
    .p2align 4, 0xcc
.seh_proc catch
catch:
    sub rsp, 40
    .seh_stackalloc 40
    .seh_endprologue
    call destroy
    add rsp, 40
    ret
.seh_endproc
    .byte 0x48, 0x8d, 0x8a      # lea rcx, [rdx+0x20]
    .long 0x20
    .byte 0xe9
    .long destroy-.-4
    .byte 0x48, 0x8b, 0x8a      # mov rcx, [rdx+0x30]; add rcx, 16
    .long 0x30
    .byte 0x48, 0x83, 0xc1, 16
    .byte 0xe9
    .long destroy-.-4
