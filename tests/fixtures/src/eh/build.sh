#!/bin/sh
# Builds tests/fixtures/eh from eh.cpp:
#   eh       x86-64 ELF (g++): .eh_frame with a personality and LSDAs
#   eh.exe   x86-64 PE (clang, MSVC ABI): .pdata/.xdata with
#            __CxxFrameHandler3 tables and __C_specific_handler scope tables
#            (handlers imported from VCRUNTIME140.dll), and eh.pdb
#   eh-mac   x86-64 Mach-O (clang, ld64.lld): LSDAs in __unwind_info,
#            with the C++ runtime stubbed (stubs_mac.c)
#   nested, nested.exe (and nested.pdb): from nested.cpp, try blocks nested
#            several ways (a try in a try, a try in a catch, a rethrow, a
#            destructor in a try, __try in __try in __finally)
#   nested-fh4.exe: nested.cpp and read_int.c built by MSVC itself (19.38,
#            x64), not here: __CxxFrameHandler4's compressed tables, no
#            PDB kept (a stripped build). Through the compile server:
#              cl /O2 /EHsc /MD /GS- /DUSE_MAIN nested.cpp read_int.c
#              /link /INCREMENTAL:NO /OPT:REF /OPT:ICF /Brepro
#            sha256 7f8e4e2117dc2399efb5a133a31a6e03f195a97082eb6ebca6f108381d0ccd05
#   nested-x86.exe (and nested-x86.pdb): the same for 32-bit x86 (/O2 /EHsc
#            /MD /GS- /DUSE_MAIN, /Brepro): handlers registered by the
#            prologues (FuncInfo, _except_handler3's scope tables)
#            sha256 feb22addc185575d44f1ef84787fe1733c54054d1d689aa04f1497a3c3388882
#   filters.exe, filters-x86.exe, filters-arm64.exe: filters.c, `__except`
#            blocks whose filters are code, by MSVC (19.37 for x64 and x86,
#            19.31 for ARM64) through the compile server: /O2 /MD /GS- /Brepro,
#            no debug information
#            sha256 54f1f9bea6d051c66c06961697934f30eb3a1aa4f34a61d9c4132eddd66cabf5,
#            24ba7d1be0ef9839feab0caad147f1a4fa12a832896b98a6a7da7b110a242197,
#            aea1645ab393cefd6fbf393af99892c63ae4b161fa5c74dfab994b2e2c036ee9
set -e
cd "$(dirname "$0")"
out=../../eh
rm -rf build
rm -f "$out/eh" "$out/eh.exe" "$out/eh.pdb" "$out/eh-mac" "$out/nested" "$out/nested.exe" "$out/nested.pdb"
mkdir -p "$out" build
g++ -O1 eh.cpp -o "$out/eh"
for f in eh stubs; do
    clang --target=x86_64-pc-windows-msvc -O1 -g -fexceptions -fcxx-exceptions -fms-extensions -c $f.cpp -o build/$f.obj
done
for d in vcruntime helper; do
    llvm-lib /nologo /machine:x64 /def:$d.def /out:build/$d.lib
done
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /debug /pdbaltpath:eh.pdb \
    build/eh.obj build/stubs.obj build/vcruntime.lib build/helper.lib /out:"$out/eh.exe" /pdb:"$out/eh.pdb"
M=--target=x86_64-apple-macos11
clang++ $M -O1 -c eh.cpp -o build/eh-mac.o
clang $M -O1 -c stubs_mac.c -o build/stubs_mac.o
LD64=$(command -v ld64.lld || command -v ld64.lld-18)
"$LD64" -arch x86_64 -platform_version macos 11.0 11.0 -e _main build/eh-mac.o build/stubs_mac.o -o "$out/eh-mac"
g++ -O1 nested.cpp -o "$out/nested"
mkdir -p build
for f in nested stubs; do
    clang --target=x86_64-pc-windows-msvc -O1 -g -fexceptions -fcxx-exceptions -fms-extensions -c $f.cpp -o build/$f.obj
done
for d in vcruntime helper; do
    llvm-lib /nologo /machine:x64 /def:$d.def /out:build/$d.lib
done
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /debug /pdbaltpath:nested.pdb \
    build/nested.obj build/stubs.obj build/vcruntime.lib build/helper.lib /out:"$out/nested.exe" /pdb:"$out/nested.pdb"
rm -rf build
