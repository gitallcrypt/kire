#!/bin/sh
# Builds tests/fixtures/sfxres/sfxres.exe: x86 PE, clang for the MSVC ABI,
# -O2, no C library; a self-extractor with its payload (rtload's
# helper.dll, LZ77-packed by ../sfx/pack.py's packer) in an RCDATA resource.
set -e
cd "$(dirname "$0")"
out=../../sfxres
mkdir -p "$out" build
python3 payload.py ../../rtload/helper.dll
llvm-rc /fo build/sfxres.res sfxres.rc
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c sfxres.c -o build/sfxres.obj
llvm-dlltool -m i386 -k -d kernel32.def -l build/kernel32.lib
llvm-dlltool -m i386 -k -d user32.def -l build/user32.lib
lld-link /nologo /nodefaultlib /subsystem:windows /entry:entry /safeseh:no build/sfxres.obj build/sfxres.res build/kernel32.lib build/user32.lib /out:"$out/sfxres.exe"
rm -rf build
