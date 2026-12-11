#!/bin/sh
# Builds tests/fixtures/media/media.exe: x86 PE with a WAVE resource whose
# samples are printable bytes ("sound samples..." repeated) and an RCDATA
# resource of text.
set -e
cd "$(dirname "$0")"
out=../../media
mkdir -p "$out" build
python3 - build/beep.wav build/note.txt <<'PY'
import struct, sys
samples = b"sound samples that look like text " * 8
fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
wav = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(samples)) + samples
open(sys.argv[1], "wb").write(b"RIFF" + struct.pack("<I", len(wav)) + wav)
open(sys.argv[2], "wb").write(b"A note kept as text in the resources\0")
PY
cp media.rc build/
(cd build && llvm-rc /fo media.res media.rc)
clang --target=i686-pc-windows-msvc -O2 -c media.c -o build/media.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/media.obj build/media.res /out:"$out/media.exe"
rm -rf build
