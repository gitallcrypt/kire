#!/bin/sh
# Builds tests/fixtures/lookup/lookup32.dll and lookup64.dll: clang for the
# MSVC ABI, -O2, no C library; functions looked up with GetProcAddress
# and kept in globals. And tests/fixtures/lookup/dlsym (x86-64 ELF, gcc
# -O2, PLT entries with endbr64) and dlsym-noplt (-fno-plt: called through
# the GOT slot): functions looked up with dlsym. And ordinals.exe:
# functions by ordinal (imports, and GetProcAddress with a number). Built,
# never run.
set -e
cd "$(dirname "$0")"
out=../../lookup
mkdir -p "$out" build
for t in 32 64; do
    if [ $t = 32 ]; then target=i686-pc-windows-msvc; m=i386; k=-k; else target=x86_64-pc-windows-msvc; m=i386:x86-64; k=; fi
    sed "s/@[0-9]*$//" kernel32.def > build/k64.def
    def=kernel32.def; [ $t = 64 ] && def=build/k64.def
    clang --target=$target -O2 -fno-builtin -fno-stack-protector -c lookup.c -o build/lookup$t.obj
    llvm-dlltool -m $m $k -d $def -l build/kernel32-$t.lib
    lld-link /nologo /nodefaultlib /dll /noentry /safeseh:no build/lookup$t.obj build/kernel32-$t.lib /out:"$out/lookup$t.dll"
    rm -f "$out/lookup$t.lib"
done
rm -rf build
gcc -O2 dlsym.c -o "$out/dlsym" -ldl
# ordinals.exe: MinGW, WS2_32 imported by ordinal only (an import library
# made from ws2_ord.def), XInput's functions looked up by number.
mkdir -p build
llvm-dlltool -m i386:x86-64 -d ws2_ord.def -l build/libws2_ord.a
x86_64-w64-mingw32-gcc -O2 -g0 ordinals.c -o "$out/ordinals.exe" -Lbuild -lws2_ord -Wl,-S
rm -rf build
gcc -O2 -fno-plt dlsym.c -o "$out/dlsym-noplt" -ldl
# dlsym-aarch64: the same for AArch64 Linux (gcc cross).
aarch64-linux-gnu-gcc -O2 dlsym.c -o "$out/dlsym-aarch64" -ldl
