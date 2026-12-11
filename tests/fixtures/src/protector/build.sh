#!/bin/sh
# Builds tests/fixtures/protector/flagops (gcc -O2, x86-64 Linux) and
# flagops-nosections: the same file with its section headers taken off.
set -e
cd "$(dirname "$0")"
out=../../protector
mkdir -p "$out"
gcc -O2 -fno-pie -no-pie -o "$out/flagops" flagops.c
python3 - "$out/flagops" "$out/flagops-nosections" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
# e_shoff (0x28), e_shnum (0x3c), e_shstrndx (0x3e): no section headers.
struct.pack_into("<Q", d, 0x28, 0)
struct.pack_into("<HH", d, 0x3c, 0, 0)
open(sys.argv[2], "wb").write(d)
PY
# junk32: 4 KB of scrambled bytes as a function (32-bit, no C library).
python3 junk.py
gcc -m32 -nostdlib -static -o "$out/junk32" junk.s
rm -f junk.s
