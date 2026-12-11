#!/bin/sh
# Builds tests/fixtures/built from built.c (symbols, no debug information):
#   built        x86-64 ELF (gcc -O2)
#   built.exe    x86-64 PE (MinGW-w64 gcc -O2: 8-byte immediates)
#   built32.exe  x86 PE (MinGW-w64 gcc -O2: 4-byte immediates)
#   built-arm64  AArch64 ELF (gcc -O2)
set -e
cd "$(dirname "$0")"
out=../../built
mkdir -p "$out"
gcc -O2 -fno-stack-protector built.c -o "$out/built"
x86_64-w64-mingw32-gcc -O2 built.c -o "$out/built.exe"
i686-w64-mingw32-gcc -O2 built.c -o "$out/built32.exe"
aarch64-linux-gnu-gcc -O2 -fno-stack-protector built.c -o "$out/built-arm64"
