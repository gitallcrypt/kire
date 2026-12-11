#!/bin/sh
# Builds tests/fixtures/dbg: programs whose debug information is in a
# separate file.
#   win/shapes.exe + win/shapes.pdb   stripped PE, PDB next to it
#   win/other/shapes.pdb              a PDB from a different build (must be rejected)
#   linux/tool + linux/tool.debug     stripped ELF with .gnu_debuglink
#   linux/debugroot/.build-id/xx/yyyy.debug   the same debug file, by build ID
#   mac/mtool + mac/mtool.dSYM        Mach-O without local symbols, dSYM bundle
set -e
cd "$(dirname "$0")"
out=../../dbg
rm -rf "$out" build
mkdir -p "$out/win/other" "$out/linux/debugroot" "$out/mac" build

# Windows: clang-cl style objects with CodeView, linked by lld-link.
T=--target=x86_64-pc-windows-msvc
clang $T -O1 -g -gcodeview -fno-exceptions -fno-rtti -c shapes.cpp -o build/shapes.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:mainCRTStartup /debug \
  /pdbaltpath:%_PDB% /pdb:"$out/win/shapes.pdb" build/shapes.obj /out:"$out/win/shapes.exe"
clang $T -O1 -g -gcodeview -fno-exceptions -fno-rtti -DOTHER -c shapes.cpp -o build/other.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:mainCRTStartup /debug \
  /pdbaltpath:%_PDB% /pdb:"$out/win/other/shapes.pdb" build/other.obj /out:build/other.exe

# Linux: debug info split off, then stripped.
gcc -O1 -g -Wl,--build-id=sha1 tool.c -o build/tool
objcopy --only-keep-debug build/tool "$out/linux/tool.debug"
objcopy --strip-all --add-gnu-debuglink="$out/linux/tool.debug" build/tool "$out/linux/tool"
id=$(readelf -n build/tool | sed -n 's/.*Build ID: //p')
mkdir -p "$out/linux/debugroot/.build-id/$(echo "$id" | cut -c1-2)"
cp "$out/linux/tool.debug" "$out/linux/debugroot/.build-id/$(echo "$id" | cut -c1-2)/$(echo "$id" | cut -c3-).debug"

# macOS: dSYM from the debug map, then local symbols removed.
M=--target=x86_64-apple-macos11
clang $M -O1 -g -c mtool.c -o build/mtool.o
LD64=$(command -v ld64.lld || command -v ld64.lld-18)
"$LD64" -arch x86_64 -platform_version macos 11.0 11.0 -e _main build/mtool.o -o build/mtool
dsymutil build/mtool -o "$out/mac/mtool.dSYM"
llvm-strip -x build/mtool -o "$out/mac/mtool"
rm -rf build
