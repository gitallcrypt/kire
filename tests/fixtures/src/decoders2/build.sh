#!/bin/sh
# Builds tests/fixtures/decoders2/decoders2.exe: x86 PE, clang for the MSVC
# ABI, -O2; strings kept encoded (decoders2.c, enc.h from gen.py).
set -e
cd "$(dirname "$0")"
out=../../decoders2
mkdir -p "$out" build
python3 gen.py
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c decoders2.c -o build/decoders2.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/decoders2.obj build/user32.lib /out:"$out/decoders2.exe"
rm -rf build
# decoders2-arm64: the same, AArch64 Linux (gcc -O2), from decoders2-arm64.c.
aarch64-linux-gnu-gcc -O2 -fno-builtin decoders2-arm64.c -o "$out/decoders2-arm64"
