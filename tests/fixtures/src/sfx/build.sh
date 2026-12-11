#!/bin/sh
# Builds tests/fixtures/sfx/sfx.exe: x86 PE, clang for the MSVC ABI, -O2,
# no C library; a self-extractor of its own making with two files packed
# after it (pack.py): readme.txt and rtload's helper.dll.
set -e
cd "$(dirname "$0")"
out=../../sfx
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c sfx.c -o build/sfx.obj
llvm-dlltool -m i386 -k -d kernel32.def -l build/kernel32.lib
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/sfx.obj build/kernel32.lib build/user32.lib /out:build/stub.exe
python3 pack.py build/stub.exe "$out/sfx.exe" readme.txt=readme.txt helper.dll=../../rtload/helper.dll
rm -rf build
