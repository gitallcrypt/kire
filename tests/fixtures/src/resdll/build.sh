#!/bin/sh
# Builds tests/fixtures/resdll/main.exe and uires.dll: x86 PE; main.exe
# loads uires.dll by name and loads string 3001 from it; uires.dll holds
# only resources. (LoadStringW and MessageBoxW imported from kernel32 for
# brevity: only their names matter here.)
set -e
cd "$(dirname "$0")"
out=../../resdll
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c main.c -o build/main.obj
llvm-dlltool -m i386 -k -d imports.def -l build/kernel32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/main.obj build/kernel32.lib /out:"$out/main.exe"
cp uires.rc build/
(cd build && llvm-rc /fo uires.res uires.rc)
lld-link /nologo /nodefaultlib /dll /noentry /safeseh:no /machine:x86 build/uires.res /out:"$out/uires.dll"
rm -rf build "$out"/*.lib "$out"/*.exp
