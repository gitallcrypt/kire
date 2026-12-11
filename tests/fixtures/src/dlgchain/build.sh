#!/bin/sh
# Builds tests/fixtures/dlgchain/dlgchain.exe: x86 PE, clang for the MSVC
# ABI, -O2; a dialog procedure testing its message with MSVC's chain of
# subtractions (in assembly), and two dialogs (dlgchain.rc).
set -e
cd "$(dirname "$0")"
out=../../dlgchain
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c dlgchain.c -o build/dlgchain.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
cp dlgchain.rc build/
(cd build && llvm-rc /fo dlgchain.res dlgchain.rc)
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/dlgchain.obj build/dlgchain.res build/user32.lib /out:"$out/dlgchain.exe"
rm -rf build
# cmdchain.exe: a dialog procedure testing WM_COMMAND's id by a chain of
# subtractions on a variable that stays, in a dialog whose template has no
# text (binutils: lld's assembler doesn't take `_DlgProc@16` in Intel
# syntax).
t=$(mktemp -d)
x86_64-w64-mingw32-as --32 cmdchain.s -o "$t/cmdchain.o"
x86_64-w64-mingw32-windres -F pe-i386 cmdchain.rc -O coff -o "$t/res.o"
x86_64-w64-mingw32-dlltool -m i386 --as-flags=--32 -d cmdchain-user32.def -l "$t/libu.a" -k
x86_64-w64-mingw32-dlltool -m i386 --as-flags=--32 -d cmdchain-kernel32.def -l "$t/libk.a" -k
ld -m i386pe -s --disable-reloc-section -e _start --subsystem windows "$t/cmdchain.o" "$t/res.o" "$t/libu.a" "$t/libk.a" -o "$out/cmdchain.exe"
rm -r "$t"
