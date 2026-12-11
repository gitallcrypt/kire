#!/bin/sh
# Builds tests/fixtures/sfx2/sfx2.exe: x86 PE, clang for the MSVC ABI, -O2,
# on msvcrt.dll's start-up (no static C library); rtload's helper.dll
# appended raw, with a trailer, for it to write out, load and call.
set -e
cd "$(dirname "$0")"
out=../../sfx2
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -fno-stack-protector -c sfx2.c -o build/sfx2.obj
llvm-dlltool -m i386 -k -d kernel32.def -l build/kernel32.lib
llvm-dlltool -m i386 -d msvcrt.def -l build/msvcrt.lib
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/sfx2.obj build/kernel32.lib build/msvcrt.lib /out:build/stub.exe
python3 - build/stub.exe ../../rtload/helper.dll "$out/sfx2.exe" <<'PY'
import struct, sys
stub, lib, out = sys.argv[1:4]
blob = bytearray(open(stub, "rb").read())
data = open(lib, "rb").read()
off = len(blob)
blob += data
blob += struct.pack("<II4s", off, len(data), b"RSF2")
open(out, "wb").write(blob)
PY
rm -rf build
