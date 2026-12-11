#!/bin/sh
# Builds tests/fixtures/jumptables from jt.c (one switch of each shape:
# dense from 0 or from 100, holes, no bound check, a char's classes, bit
# tests, around zero, two in one function) and stubs.c, one binary per
# kind of jump table:
#   gcc64          x86-64 ELF, gcc -O2, not PIC: absolute 8-byte entries
#                  in .rodata (jmp [table+rax*8])
#   gcc64-pie      gcc -O2 -fPIE: 4-byte offsets from the table, .rodata
#   gcc64-large    gcc -O2 -mcmodel=large: 8-byte offsets from the table
#   gcc32          x86 ELF, gcc -m32 -O2, not PIC: absolute 4-byte entries
#   gcc32-pie      gcc -m32 -O2 -fPIE: 4-byte offsets from the GOT, whose
#                  address a thunk gives (`call __x86.get_pc_thunk.bx`)
#   clang-arm64    AArch64 ELF, clang -O2: byte or halfword offsets,
#                  scaled by 4, from the code after the jump
#   clang-x64.exe  x86-64 PE, clang (MSVC ABI) -O2: 4-byte offsets, .rdata
#   clang-x86.exe  x86 PE, clang (MSVC ABI) -O2
#   clang-arm64.exe AArch64 PE, clang (MSVC ABI) -O2
#   mingw64.exe    x86-64 PE, MinGW-w64 gcc -O2: 4-byte offsets, .rdata
# (No C library: entry point `dense`.)
# The msvc-*.exe fixtures (with their PDBs) aren't built here: MSVC built
# jt-msvc.c and stubs.c through the compile server (see README.md, "MSVC").
set -e
cd "$(dirname "$0")"
out=../../jumptables
mkdir -p build "$out"
f="-nostdlib -static -fno-stack-protector -fcf-protection=none -Wl,-e,dense"
gcc -O2 -fno-pic -no-pie $f jt.c stubs.c -o "$out/gcc64"
gcc -O2 -fPIE $f jt.c stubs.c -o "$out/gcc64-pie"
gcc -O2 -mcmodel=large $f jt.c stubs.c -o "$out/gcc64-large"
gcc -m32 -O2 -fno-pic -no-pie $f jt.c stubs.c -o "$out/gcc32"
gcc -m32 -O2 -fPIE $f jt.c stubs.c -o "$out/gcc32-pie"
clang --target=aarch64-linux-gnu -O2 -nostdlib -static -fuse-ld=lld -Wl,-e,dense jt.c stubs.c -o "$out/clang-arm64"
for t in x86_64:x64 i686:x86 aarch64:arm64; do
  tg=${t%%:*}; n=${t##*:}
  clang --target=$tg-pc-windows-msvc -O2 -fno-builtin -c jt.c -o build/jt-$n.obj
  clang --target=$tg-pc-windows-msvc -O2 -c stubs.c -o build/stubs-$n.obj
  lld-link /nologo /nodefaultlib /subsystem:console /entry:dense /debug:symtab $( [ $n = x86 ] && echo /safeseh:no ) build/jt-$n.obj build/stubs-$n.obj /out:"$out/clang-$n.exe"
done
x86_64-w64-mingw32-gcc -O2 -nostdlib -Dmain=notmain -Wl,-e,dense jt.c stubs.c -o "$out/mingw64.exe"
