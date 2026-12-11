#!/bin/sh
# Builds tests/fixtures/flatten/flatten: x86-64 ELF, gcc -O2, symbols
# kept; and flatten-clang (clang -O2). Each flat_* function is its plain_*
# flattened by hand as an obfuscating compiler would.
set -e
cd "$(dirname "$0")"
out=../../flatten
mkdir -p "$out"
gcc -O2 -o "$out/flatten" flatten.c
clang -O2 -o "$out/flatten-clang" flatten.c
