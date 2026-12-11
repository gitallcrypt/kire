#!/bin/sh
# Builds tests/fixtures/gui/gui.exe from gui.c and gui.rc: x86 PE, clang
# for the MSVC ABI, -O2, functions packed (-falign-functions=1), the
# resources by llvm-rc, imports from import libraries made from the .def
# files (llvm-dlltool, stdcall names undecorated).
set -e
cd "$(dirname "$0")"
out=../../gui
rm -rf "$out" build
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -falign-functions=1 -fno-builtin -c gui.c -o build/gui.obj
llvm-rc /fo build/gui.res gui.rc
for d in user32 kernel32; do
    llvm-dlltool -m i386 -k -d $d.def -l build/$d.lib
done
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/gui.obj build/gui.res build/user32.lib build/kernel32.lib /out:"$out/gui.exe"
rm -rf build
