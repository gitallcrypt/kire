#!/bin/sh
# Builds tests/fixtures/caps from caps.c: caps (x86-64 ELF, gcc) and
# caps.exe (x86-64 PE, clang for the MSVC ABI, imports from import
# libraries made from the .def files).
set -e
cd "$(dirname "$0")"
out=../../caps
rm -rf "$out" build
mkdir -p "$out" build
gcc -O1 caps.c -o "$out/caps"
clang --target=x86_64-pc-windows-msvc -O1 -c caps.c -o build/caps.obj
for d in win advapi winhttp; do
    llvm-lib /nologo /machine:x64 /def:$d.def /out:build/$d.lib
done
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry build/caps.obj build/win.lib build/advapi.lib build/winhttp.lib /out:"$out/caps.exe"
rm -rf build
