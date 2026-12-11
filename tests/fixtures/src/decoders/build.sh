#!/bin/sh
# Builds tests/fixtures/decoders/decoders.exe: x86 PE, clang for the MSVC
# ABI, -O2; strings kept encoded (decoders.c, enc.h from gen.py). And
# decoders-arm64 from decoders-arm64.c.
set -e
cd "$(dirname "$0")"
out=../../decoders
mkdir -p "$out" build
python3 gen.py
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c decoders.c -o build/decoders.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/decoders.obj build/user32.lib /out:"$out/decoders.exe"
rm -rf build
# decoders-arm64: the same decoders, AArch64 Linux (gcc -O2).
aarch64-linux-gnu-gcc -O2 -fno-builtin decoders-arm64.c -o "$out/decoders-arm64"
