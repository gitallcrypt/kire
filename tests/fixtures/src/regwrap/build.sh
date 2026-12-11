#!/bin/sh
# Builds tests/fixtures/regwrap/regwrap.exe from regwrap.c: x86 PE, clang
# for the MSVC ABI, -O2; a window procedure passed in edx to the program's
# own __fastcall wrapper of RegisterClassA. Imports from import libraries
# made from the .def files (llvm-dlltool). hookproc.s: a window procedure
# lending msg's stack slot to a filter's result, its copy of msg in edi. Frame pointers kept, as MSVC
# keeps them, so the window procedure starts as a function does.
# shared.exe from shared.c: a WNDCLASSEXA and a WNDCLASSA 8 bytes into the
# same stack bytes, one per branch.
set -e
cd "$(dirname "$0")"
out=../../regwrap
rm -rf "$out" build
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-omit-frame-pointer -fno-builtin -c regwrap.c -o build/regwrap.obj
clang --target=i686-pc-windows-msvc -c hookproc.s -o build/hookproc.obj
for d in user32 kernel32; do
    llvm-dlltool -m i386 -k -d $d.def -l build/$d.lib
done
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/regwrap.obj build/hookproc.obj build/user32.lib build/kernel32.lib /out:"$out/regwrap.exe"
clang --target=i686-pc-windows-msvc -O2 -fno-omit-frame-pointer -fno-builtin -c shared.c -o build/shared.obj
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/shared.obj build/user32.lib build/kernel32.lib /out:"$out/shared.exe"
rm -rf build
