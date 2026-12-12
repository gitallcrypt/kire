#!/bin/sh
# 32-bit ARM programs for finding functions and decompiling (GCC 13,
# Ubuntu's arm-linux-gnueabihf cross compiler: Thumb by default).
set -e
cd "$(dirname "$0")"
out=../../arm
mkdir -p $out
arm-linux-gnueabihf-gcc -O2 -mthumb -o $out/armcalls armcalls.c
arm-linux-gnueabihf-strip -o $out/armcalls-stripped $out/armcalls
# Functions reached only through pointers PIE code makes from the pc
# (change 424), Thumb and ARM, stripped.
arm-linux-gnueabihf-gcc -O2 -mthumb -fPIE -pie -o $out/armpic-thumb armpic.c
arm-linux-gnueabihf-strip $out/armpic-thumb
arm-linux-gnueabihf-gcc -O2 -marm -fPIE -pie -o $out/armpic-arm armpic.c
arm-linux-gnueabihf-strip $out/armpic-arm
# A computed goto's labels in a table in data, the only calls of some
# functions in their code; a pointer made from the pc across a push
# (change 432), Thumb and ARM, stripped.
arm-linux-gnueabihf-gcc -O2 -mthumb -fPIE -pie -o $out/cgoto-thumb cgoto.c
arm-linux-gnueabihf-strip $out/cgoto-thumb
arm-linux-gnueabihf-gcc -O2 -marm -fPIE -pie -o $out/cgoto-arm cgoto.c
arm-linux-gnueabihf-strip $out/cgoto-arm
arm-linux-gnueabihf-gcc -O2 -mthumb -o $out/switch switch.c
arm-linux-gnueabihf-gcc -O2 -marm -o $out/wide wide.c
# The AArch64 run test's program, run on the emulated machine.
arm-linux-gnueabihf-gcc -O2 -mthumb -o $out/runarm ../decompile/runa64.c
arm-linux-gnueabihf-gcc -O2 -marm -o $out/runarm-a32 ../decompile/runa64.c
# 64-bit numbers in pairs of registers, with debug information.
arm-linux-gnueabihf-gcc -O2 -g -o $out/pairs ../decompile/pairs.c
arm-linux-gnueabihf-strip -o $out/runarm-a32-stripped $out/runarm-a32
# Division helpers (ARMv7-A has no divide instruction), a 64-bit result
# without debug information.
arm-linux-gnueabihf-gcc -O2 -marm -o $out/helpers helpers.c
# A `va_list` passed on, a double's square root (with debug information).
arm-linux-gnueabihf-gcc -O2 -g -marm -o $out/derefs ../decompile/derefs.c -lm
# The EABI's float conversions (a 64-bit integer to a double).
arm-linux-gnueabihf-gcc -O2 -marm -o $out/floats floats.c
# What running the functions side by side found (change 376): a pointer to
# a Thumb function, a call to an import from Thumb (`blx fflush@plt+4`),
# `x == y` as `clz`, `ldrd` loading its own base.
arm-linux-gnueabihf-gcc -O2 -mthumb -o $out/thumbs thumbs.c thumbs-lib.c
# A conditional compare, a table of the C library's functions in writable
# data (change 381).
arm-linux-gnueabihf-gcc -O2 -g -marm -o $out/condcmp condcmp.c
# A function jumping on through a pointer with what came in (change 397),
# without its debug information (its callers say how many it takes).
arm-linux-gnueabihf-gcc -g -O2 -mthumb -o $out/passon passon.c
arm-linux-gnueabihf-strip --strip-debug -o $out/passon-nodebug $out/passon
rm $out/passon
# 64-bit parameters in pairs of registers without debug information (change
# 399): one parameter each, as the code uses them; push64's stored as one
# number after r1 the code never reads (change 757); readat's on the stack
# after three, r3 left (change 763).
arm-linux-gnueabihf-gcc -g -O2 -mthumb -o $out/pair64 ../decompile/pair64.c
arm-linux-gnueabihf-strip --strip-debug -o $out/pair64-nodebug $out/pair64
rm $out/pair64
# A variadic function without debug information, saving r1-r3 below the
# stack arguments, and the functions calling it (change 762).
arm-linux-gnueabihf-gcc -g -O2 -mthumb -o $out/vararg32 ../decompile/vararg32.c
arm-linux-gnueabihf-strip --strip-debug -o $out/vararg32-nodebug $out/vararg32
rm $out/vararg32
# Known constants (a CRC-32 table, the base64 alphabet, SHA-256's initial
# values made by movw and movt) found through the addresses the code makes
# (change 700): Thumb and ARM, position-independent, stripped.
arm-linux-gnueabihf-gcc -O2 -mthumb -fPIE -pie -s -o $out/consts-thumb-stripped ../decompile/consts.c
arm-linux-gnueabihf-gcc -O2 -marm -fPIE -pie -s -o $out/consts-arm-stripped ../decompile/consts.c
# A volatile double copied through two core registers, a double's bits
# masked in core registers and moved back (change 710), debug information.
arm-linux-gnueabihf-gcc -O2 -g -fno-stack-protector -o $out/dparts dparts.c
# A pointer one byte below a stack buffer, stepped before each store;
# halfwords multiplied (`smlabb`) (change 712), debug information.
arm-linux-gnueabihf-gcc -O2 -g -fno-stack-protector -o $out/below below.c
# ARM state's `add r3, pc, #imm` before an `ldrd` of a 64-bit constant
# (change 712), debug information.
arm-linux-gnueabihf-gcc -O2 -marm -g -o $out/adrpc adrpc.c
# A Thumb jump table of offsets from its own start, its cases before it
# (change 712), stripped.
arm-linux-gnueabihf-gcc -nostdlib -static -s -o $out/otab-stripped otab.s
# A `char*` read with the sign of its bytes (change 715), stripped.
arm-linux-gnueabihf-gcc -O2 -mthumb -s -o $out/schar-stripped schar.c
# GCC's EABI helpers linked into a stripped Thumb program (change 716).
arm-linux-gnueabihf-gcc -O2 -mthumb -s -o $out/eabi-stripped eabi.c
# An unsigned member's bit tested with `lsls #27; bmi` (change 721).
arm-linux-gnueabihf-gcc -O2 -g -mthumb -o $out/ubits ubits.c
# A stack argument stored by two conditional instructions before the call
# (`strlt ip, [sp]; strge ip, [sp]; bl take5`, change 783), ARM mode.
arm-linux-gnueabihf-gcc -O2 -marm -o $out/stackargs-arm ../decompile/stackargs.c
