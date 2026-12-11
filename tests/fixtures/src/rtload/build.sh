#!/bin/sh
# Builds tests/fixtures/rtload/main.exe and helper.dll: x86 PE, clang for
# the MSVC ABI; main.exe imports kernel32 only and loads helper.dll by
# name (LoadLibraryA), and absent_plugin.dll, which isn't there.
set -e
cd "$(dirname "$0")"
out=../../rtload
rm -rf "$out" build
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c main.c -o build/main.obj
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c helper.c -o build/helper.obj
llvm-dlltool -m i386 -k -d kernel32.def -l build/kernel32.lib
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/main.obj build/kernel32.lib /out:"$out/main.exe"
lld-link /nologo /nodefaultlib /dll /entry:entry /safeseh:no build/helper.obj /out:"$out/helper.dll"
rm -rf build "$out"/*.lib "$out"/*.exp
