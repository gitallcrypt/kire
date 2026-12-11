#!/bin/sh
# Builds tests/fixtures/dbapp/{app.exe,util.dll,lib/core.dll}.
set -e
cd "$(dirname "$0")"
out=../../dbapp
mkdir -p "$out/lib" build
T=--target=x86_64-pc-windows-msvc
for c in core util app; do clang $T -O1 -fno-stack-protector -c $c.c -o build/$c.obj; done
lld-link /nologo /dll /noentry /nodefaultlib /def:core.def build/core.obj /out:"$out/lib/core.dll" /implib:build/core.lib
lld-link /nologo /dll /noentry /nodefaultlib /def:util.def build/util.obj build/core.lib /out:"$out/util.dll" /implib:build/util.lib
for d in core_imp sys apiset; do llvm-dlltool -m i386:x86-64 -d $d.def -l build/$d.lib; done
lld-link /nologo /nodefaultlib /subsystem:console /entry:mainCRTStartup build/app.obj build/util.lib build/core_imp.lib build/sys.lib build/apiset.lib /out:"$out/app.exe"
rm -rf build
