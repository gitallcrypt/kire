# What MSVC's x64 run-time library and Lua by MSVC showed (change 1047).
#
#   clang --target=x86_64-pc-windows-msvc -c winpuns.s -o winpuns.obj
#   lld-link winpuns.obj /entry:kind /subsystem:console /nodefaultlib /out:winpuns.exe /export:setexp /export:special /export:kind
.intel_syntax noprefix
.text
# A double in the home space, then its top two bytes (`_set_exp`).
.globl setexp
.p2align 4
setexp:
  movsd [rsp+0x18], xmm0
  mov rax, [rsp+0x18]
  shr rax, 0x30
  and ax, 0x800f
  add dx, 0x3fe
  shl dx, 4
  or ax, dx
  mov [rsp+0x1e], ax
  movsd xmm0, [rsp+0x18]
  ret
# A NaN's bits put in a double's slot; the slot given both (`floor`,
# `_sincos_special`).
.globl special
.p2align 4
special:
  movsd [rsp+8], xmm0
  mov rax, [rsp+8]
  movabs rdx, 0x7ff0000000000000
  mov rcx, rax
  and rcx, rdx
  cmp rcx, rdx
  jne 1f
  movabs rcx, 0xfffffffffffff
  test rcx, rax
  jne 2f
  movabs rax, 0xfff8000000000000
  mov [rsp+8], rax
  jmp 1f
2:
  movabs rcx, 0x8000000000000
  or rax, rcx
  mov [rsp+8], rax
1:
  movsd xmm0, [rsp+8]
  ret
# A jump table whose block only a branch reaches, the image's base set in
# it (Lua's `luaV_equalobj`).
.globl kind
.p2align 4
kind:
  movzx r9d, byte ptr [rdx+8]
  movzx ecx, byte ptr [rcx+8]
  mov eax, r9d
  xor al, cl
  test al, 0x3f
  je .Lsame
  xor eax, eax
  ret
.Lsame:
  mov eax, ecx
  and eax, 0x3f
  cmp eax, 5
  ja .Lnone
  lea rdx, [rip+__ImageBase]
  cdqe
  mov ecx, [rdx+rax*4+.Ltable@IMGREL]
  add rcx, rdx
  jmp rcx
.La: mov eax, 11
  ret
.Lb: mov eax, 22
  ret
.Lc: mov eax, 33
  ret
.Lnone: mov eax, -1
  ret
.p2align 2
.Ltable:
  .long .La@IMGREL
  .long .Lb@IMGREL
  .long .Lc@IMGREL
  .long .La@IMGREL
  .long .Lnone@IMGREL
  .long .Lc@IMGREL
