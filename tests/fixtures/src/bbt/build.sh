#!/bin/sh
# Builds tests/fixtures/bbt/bbt.exe from bbt.s: a hand-written x86 program
# whose function `work` is split into basic-block-reordered chunks joined
# by jumps, with unrelated functions between them (as Office 97's BBT
# layout). The chunks are reached only by jumps, never called, and only
# the first sets up the frame. clang assembles for the MSVC ABI (symbols
# are underscore-prefixed as that ABI wants); lld-link makes the PE.
set -e
cd "$(dirname "$0")"
out=../../bbt
rm -rf "$out" build
mkdir -p "$out" build
clang --target=i686-pc-windows-msvc -c bbt.s -o build/bbt.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:main /safeseh:no build/bbt.obj /out:"$out/bbt.exe"
rm -rf build
