#!/bin/sh
# Builds tests/fixtures/types: one C++ program, zoo.cpp, as
#   zoo           ELF with DWARF (g++ -g)
#   zoo-stripped  the same, stripped: only RTTI and vtables are left
#   zoo.exe       PE with zoo.pdb (clang, MSVC ABI, RTTI on)
#   nopdb/zoo.exe the same PE without its PDB next to it (only MSVC RTTI)
#   zoo32         32-bit ELF, no debug information, linked without a C++
#                 runtime (rt32.c stands in for it): Itanium RTTI 32-bit
#   methods       methods.cpp, a class without virtual functions (symbols,
#                 no debug information)
#   sigs          sigs.cpp, functions whose parameters only their mangled
#                 names give (symbols, no debug information)
#   lambda.exe    lambda.cpp with lambda.pdb (clang, MSVC ABI): a lambda's
#                 closure type (change 929)
set -e
cd "$(dirname "$0")"
out=../../types
rm -rf "$out" build
mkdir -p "$out/nopdb" build
g++ -O1 -g -fno-omit-frame-pointer zoo.cpp -o "$out/zoo"
strip -o "$out/zoo-stripped" "$out/zoo"
T=--target=x86_64-pc-windows-msvc
clang $T -O1 -g -gcodeview -fno-exceptions -c zoo.cpp -o build/zoo.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:mainCRTStartup /debug \
  /pdbaltpath:%_PDB% /pdb:"$out/zoo.pdb" build/zoo.obj /out:"$out/zoo.exe"
cp "$out/zoo.exe" "$out/nopdb/zoo.exe"
clang $T -O1 -g -gcodeview -fno-exceptions -c lambda.cpp -o build/lambda.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:mainCRTStartup /debug \
  /pdbaltpath:%_PDB% /pdb:"$out/lambda.pdb" build/lambda.obj /out:"$out/lambda.exe"
g++ -m32 -O1 -fno-exceptions -fno-stack-protector -fno-pie -fno-asynchronous-unwind-tables \
  -fno-omit-frame-pointer -c zoo.cpp -o build/zoo32.o
gcc -m32 -O1 -fno-stack-protector -fno-pie -c rt32.c -o build/rt32.o
ld -m elf_i386 -e main -o "$out/zoo32" build/zoo32.o build/rt32.o
g++ -O1 -fno-inline methods.cpp -o "$out/methods"
g++ -O1 -fno-inline sigs.cpp -o "$out/sigs"
rm -rf build
