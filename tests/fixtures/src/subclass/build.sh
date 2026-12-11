#!/bin/sh
# Builds tests/fixtures/subclass/subclass.exe: x86 PE, clang for the MSVC
# ABI, -O2; a window subclassed with SetWindowLongA(GWL_WNDPROC).
set -e
cd "$(dirname "$0")"
out=../../subclass
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c subclass.c -o build/subclass.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/subclass.obj build/user32.lib /out:"$out/subclass.exe"
rm -rf build
