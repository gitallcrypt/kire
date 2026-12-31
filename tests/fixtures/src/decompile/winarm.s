// What MSVC's ARM64 builds showed (change 1047).
//
//   llvm-dlltool -m arm64 -d winarm.def -l winarm.lib   (LIBRARY KERNEL32.dll, EXPORTS Beep)
//   clang --target=aarch64-pc-windows-msvc -c winarm.s -o winarm.obj
//   lld-link winarm.obj winarm.lib /entry:beeps /subsystem:console /nodefaultlib /out:winarm.exe /export:invalid /export:less /export:loud /export:owner
.text
// `isnan`: the V flag of a compare is "unordered" (`__math_invalid`).
.globl invalid
.p2align 2
invalid:
  fsub d16, d0, d0
  fcmp d0, d0
  fdiv d1, d16, d16
  b.vs 1f
  mov w8, #33
  str w8, [x0]
1:
  fmov d0, d1
  ret
// An ordered less: false for a NaN.
.globl less
.p2align 2
less:
  fcmp d0, d1
  cset w0, mi
  ret
// Fixed point: divided by 2^31 (SDL3's sound samples).
.globl loud
.p2align 2
loud:
  ld1 {v0.4s}, [x1]
  scvtf v0.4s, v0.4s, #31
  st1 {v0.4s}, [x0]
  ret
// The thread's block in x18 (`__scrt_acquire_startup_lock`).
.globl owner
.p2align 2
owner:
  mov x8, x18
  ldr x0, [x8, #8]
  ret
// An import whose page another block left in a register
// (`WIN_OpenClipboard`).
.globl beeps
.p2align 2
beeps:
  stp x19, x21, [sp, #-32]!
  str x30, [sp, #16]
  mov w19, #0
  adrp x21, __imp_Beep
2:
  ldr x8, [x21, :lo12:__imp_Beep]
  mov w0, #440
  mov w1, #100
  blr x8
  cbnz w0, 3f
  add w19, w19, #1
  cmp w19, #3
  b.lt 2b
3:
  ldr x30, [sp, #16]
  ldp x19, x21, [sp], #32
  ret
