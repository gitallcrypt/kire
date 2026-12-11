#!/bin/sh
# Builds tests/fixtures/wndclass/wndclass.exe: x86 PE, clang for the MSVC
# ABI, -O2; a window class registered by a function given its name.
# (GetModuleHandleA imported from user32 for brevity: only names matter.)
set -e
cd "$(dirname "$0")"
out=../../wndclass
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c wndclass.c -o build/wndclass.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/wndclass.obj build/user32.lib /out:"$out/wndclass.exe"
rm -rf build
