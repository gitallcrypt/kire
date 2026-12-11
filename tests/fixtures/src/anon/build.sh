#!/bin/sh
# Builds tests/fixtures/anon from anon.c: structs and unions with C11
# anonymous members (unions, structs, bit fields among them), whose
# members the decompiler reads as the record's own (`s->i`).
#   gcc64   x86-64 ELF, gcc -O2 -g
set -e
cd "$(dirname "$0")"
gcc -O2 -g anon.c -o ../../anon/gcc64
