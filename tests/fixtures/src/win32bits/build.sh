#!/bin/sh
# Builds tests/fixtures/win32bits/win32bits.exe: x86 PE, clang for the
# MSVC ABI, -O2 (win32bits.c says what each function is for).
set -e
cd "$(dirname "$0")"
out=../../win32bits
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c win32bits.c -o build/win32bits.obj
llvm-dlltool -m i386 -k -d user32.def -l build/kernel32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/win32bits.obj build/kernel32.lib /out:"$out/win32bits.exe"
rm -rf build
