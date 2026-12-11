#!/bin/sh
# Builds tests/fixtures/declared/thiscall.exe: x86 PE, clang for the MSVC
# ABI, -O2, no debug information, no imports.
set -e
cd "$(dirname "$0")"
out=../../declared
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -O2 -fno-builtin -c thiscall.c -o build/thiscall.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/thiscall.obj /out:"$out/thiscall.exe"
rm -rf build
