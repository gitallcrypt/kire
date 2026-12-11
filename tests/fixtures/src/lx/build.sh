#!/bin/sh
# rsobjdump's LX fixture: tests/fixtures/lx/hello.exe, an OS/2 program laid
# out as LX by make_lx.py (gcc -m32 and ld for the code; no OS/2 linker).
set -e
cd "$(dirname "$0")"
out=${1:-../../lx}
python3 make_lx.py "$out/hello.exe"
