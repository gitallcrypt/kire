#!/bin/sh
# MIPS32r2 o32 programs, big- and little-endian (GCC 12, Ubuntu's
# mips-linux-gnu and mipsel-linux-gnu cross compilers).
set -e
cd "$(dirname "$0")"
out=../../mips
mkdir -p $out
mips-linux-gnu-gcc -O2 -c -o $out/hello-be.o hello.c
mips-linux-gnu-gcc -O2 -o $out/hello-be hello.c
mipsel-linux-gnu-gcc -O2 -o $out/hello-le hello.c
# Instruction words, at MIPS32r2 little-endian and MIPS I big-endian.
mipsel-linux-gnu-gcc -c -march=mips32r2 -o $out/words-r2.o words.s
mips-linux-gnu-gcc -c -march=mips1 -mfp32 -o $out/words-mips1.o words.s
# Jump tables: absolute (a program) and gp-relative (position-independent).
mipsel-linux-gnu-gcc -O2 -o $out/switch switch.c
mipsel-linux-gnu-gcc -O2 -fPIE -pie -o $out/switch-pie switch.c
# Functions found in stripped programs: a program and a PIE.
mipsel-linux-gnu-gcc -O2 -o $out/calls calls.c
mipsel-linux-gnu-strip -o $out/calls-stripped $out/calls
mips-linux-gnu-gcc -O2 -fPIE -pie -o $out/calls-pie calls.c
mips-linux-gnu-strip -o $out/calls-pie-stripped $out/calls-pie
# 64-bit numbers in pairs of registers, with debug information (their
# prototypes): both byte orders.
mipsel-linux-gnu-gcc -O2 -g -o $out/pairs-le ../decompile/pairs.c
mips-linux-gnu-gcc -O2 -g -o $out/pairs-be ../decompile/pairs.c
# A double computed in the FPU and passed in a2:a3 (mfc1/mfhc1).
mips-linux-gnu-gcc -O2 -o $out/dhalves-be dhalves.c
# Unaligned loads and stores (a packed struct, memcpy): lwl/lwr, swl/swr.
mipsel-linux-gnu-gcc -O2 -o $out/unaligned-le unaligned.c
mips-linux-gnu-gcc -O2 -o $out/unaligned-be unaligned.c
# An interpreter loop through computed gotos (Lua 5.4's luaV_execute's
# shape): the table's address kept in a saved register, the index masked.
mipsel-linux-gnu-gcc -O2 -o $out/dispatch dispatch.c
# Run on the emulator (change 395): Linux called directly (`syscall`, no C
# library), both byte orders; a program whose main prints what its
# functions compute, both byte orders, a PIE, and the AArch64 build of the
# same source (what they all print).
F="-g -O2 -nostdlib -static -fno-pic -mno-abicalls -fno-builtin -fno-tree-loop-distribute-patterns"
mips-linux-gnu-gcc $F -o $out/sysmips-be sysmips.c
mipsel-linux-gnu-gcc $F -o $out/sysmips-le sysmips.c
mips-linux-gnu-gcc -O2 -o $out/runmips-be runmips.c
mipsel-linux-gnu-gcc -O2 -o $out/runmips-le runmips.c
mipsel-linux-gnu-gcc -O2 -fPIE -pie -o $out/runmips-pie runmips.c
aarch64-linux-gnu-gcc -O2 -o $out/runmips-arm64 runmips.c
# 64-bit parameters in pairs of registers without debug information (change
# 399): big-endian, a1 left as padding before a2:a3; push64's stored as one
# number (change 757); readat's on the stack after three, a3 left (change
# 763).
mips-linux-gnu-gcc -g -O2 -o $out/pair64-be ../decompile/pair64.c
mips-linux-gnu-strip --strip-debug -o $out/pair64-be-nodebug $out/pair64-be
rm $out/pair64-be
# A variadic function without debug information, saving a1-a3 in the home
# slots, and the functions calling it (change 762).
mips-linux-gnu-gcc -g -O2 -o $out/vararg32-be ../decompile/vararg32.c
mips-linux-gnu-strip --strip-debug -o $out/vararg32-be-nodebug $out/vararg32-be
rm $out/vararg32-be
# Known constants (a CRC-32 table, the base64 alphabet, SHA-256's initial
# values made from halves) in both byte orders, stripped (change 698).
mips-linux-gnu-gcc -O2 -s -o $out/consts-be-stripped ../decompile/consts.c
mipsel-linux-gnu-gcc -O2 -s -o $out/consts-le-stripped ../decompile/consts.c
