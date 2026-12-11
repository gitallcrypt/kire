#!/bin/sh
# Builds tests/fixtures/dbmac: mapp -> @rpath/libab.dylib (re-exports
# @rpath/libc2.dylib) and a stub /usr/lib/libSystem.B.dylib, laid out as a
# sysroot (--sysroot tests/fixtures/dbmac).
set -e
cd "$(dirname "$0")"
out=../../dbmac
mkdir -p "$out/lib" "$out/usr/lib" build
T=--target=x86_64-apple-macos11
L="ld64.lld -arch x86_64 -platform_version macos 11.0 11.0"
clang $T -c sys.s -o build/sys.o
for c in a b c m; do clang $T -O1 -c $c.c -o build/$c.o; done
$L -dylib -install_name /usr/lib/libSystem.B.dylib build/sys.o -o build/libSystem.B.dylib
$L -dylib -install_name @rpath/libc2.dylib build/c.o build/libSystem.B.dylib -o build/libc2.dylib
$L -dylib -install_name @rpath/libab.dylib -rpath @loader_path/. -L build build/a.o build/b.o \
   -reexport_library build/libc2.dylib build/libSystem.B.dylib -o build/libab.dylib
$L -e _main -rpath @executable_path/lib build/m.o build/libab.dylib build/libSystem.B.dylib -o "$out/mapp"
cp build/libab.dylib build/libc2.dylib "$out/lib/"
cp build/libSystem.B.dylib "$out/usr/lib/"
rm -rf build
