#!/bin/sh
# Builds tests/fixtures/dbobj: libab.a (a.o needs helper/counter from b.o)
# and main.o (needs api from libab.a, and missing_fn from nowhere).
set -e
cd "$(dirname "$0")"
out=../../dbobj
mkdir -p "$out" build
for c in a b main; do clang --target=x86_64-linux-gnu -O1 -fno-asynchronous-unwind-tables -c $c.c -o build/$c.o; done
rm -f "$out/libab.a"
llvm-ar rcsD "$out/libab.a" build/a.o build/b.o
cp build/main.o "$out/"
rm -rf build
