#!/bin/sh
# Builds tests/fixtures/sig: libmini.a (with symbols) and programs linked
# with it, stripped (x86-64 and AArch64 ELF, no C library).
set -e
cd "$(dirname "$0")"
out=../../sig
rm -rf "$out" build
mkdir -p "$out" build
for t in x86_64 aarch64; do
    clang --target=$t-linux-gnu -O2 -fno-pic -fno-stack-protector -c mini.c -o build/mini.o
    clang --target=$t-linux-gnu -O2 -fno-pic -fno-stack-protector -c prog.c -o build/prog.o
    llvm-ar rcs "$out/libmini-$t.a" build/mini.o
    ld.lld -static -e _start build/prog.o "$out/libmini-$t.a" -o build/prog
    llvm-strip build/prog -o "$out/prog-$t"
done
rm -rf build
