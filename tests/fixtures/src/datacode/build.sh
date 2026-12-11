#!/bin/sh
# Builds tests/fixtures/datacode/datacode.exe: x86 PE, clang for the MSVC
# ABI, -O2; two records kept in the code section (datacode.c) that
# don't start functions. switches.exe from switches.c: a table of
# 12-byte records and their short names in the code section, linked
# /fixed (no relocations).
set -e
cd "$(dirname "$0")"
out=../../datacode
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c datacode.c -o build/datacode.obj
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/datacode.obj build/user32.lib /out:"$out/datacode.exe"
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c switches.c -o build/switches.obj
llvm-dlltool -m i386 -k -d kernel32.def -l build/kernel32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no /fixed build/switches.obj build/user32.lib build/kernel32.lib /out:"$out/switches.exe"
rm -rf build
