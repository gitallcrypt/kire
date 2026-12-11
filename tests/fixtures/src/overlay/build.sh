#!/bin/sh
# Builds tests/fixtures/overlay/sfx.exe: rtload's main.exe with an overlay,
# as a self-extractor carries its payload past the image: a header
# ("SFXH", the stream's offset) and helper.dll compressed with zlib.
set -e
cd "$(dirname "$0")"
out=../../overlay
mkdir -p "$out"
python3 - ../../rtload/main.exe ../../rtload/helper.dll "$out/sfx.exe" <<'PY'
import struct, sys, zlib
exe, dll, out = sys.argv[1:4]
image = open(exe, "rb").read()
payload = zlib.compress(open(dll, "rb").read(), 9)
header = b"SFXH" + struct.pack("<I", len(image) + 16) + b"\0" * 8
open(out, "wb").write(image + header + payload)
PY
