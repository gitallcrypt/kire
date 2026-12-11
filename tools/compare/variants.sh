#!/bin/sh
# Make the three copies of a program the comparison scores, from ONE
# build with debug information, so the code is byte for byte the same in
# all three and every function sits at the same address in each:
#
#   NAME.debug     as built (-g): symbols and DWARF (the answer key)
#   NAME           symbols only (strip --strip-debug): names, no types
#   NAME.stripped  nothing (strip --strip-all)
#
# and a manifest (NAME.json): SHA-256s, the compiler and options DWARF
# records (DW_AT_producer), the build command you give.
#
# ELF (gcc, clang) and PE with DWARF (MinGW). MSVC's PE and PDB:
# variants_msvc.ps1.
#
# usage: variants.sh BINARY OUTDIR [BUILD-COMMAND-TEXT]
#   e.g. variants.sh build/lz4 /mnt/d/cmp/bins "make CC=gcc CFLAGS='-O2 -g'"
set -eu
bin=$1
out=$2
cmd=${3:-}
name=$(basename "$bin")
mkdir -p "$out"
if ! objdump -h "$bin" | grep -q '\.debug_info'; then
    echo "$bin: no .debug_info: build it with -g" >&2
    exit 1
fi
cp "$bin" "$out/$name.debug"
strip --strip-debug -o "$out/$name" "$bin"
strip --strip-all -o "$out/$name.stripped" "$bin"
# The code must not have moved (strip only drops sections).
for v in "$name" "$name.stripped"; do
    a=$(objcopy -O binary --only-section=.text "$out/$name.debug" /dev/stdout | sha256sum | cut -c1-64)
    b=$(objcopy -O binary --only-section=.text "$out/$v" /dev/stdout | sha256sum | cut -c1-64)
    [ "$a" = "$b" ] || { echo "$v: .text differs from the debug build" >&2; exit 1; }
done
producer=$(objdump --dwarf=info "$bin" 2>/dev/null | grep -m1 'DW_AT_producer' | sed 's/.*: //' | tr -d '"\\')
python3 - "$out" "$name" "$producer" "$cmd" <<'EOF'
import hashlib, json, os, sys
out, name, producer, cmd = sys.argv[1:]
def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()
m = {
    "name": name,
    "producer": producer,
    "build": cmd,
    "variants": {v: {"file": f, "sha256": sha(os.path.join(out, f))}
                 for v, f in (("debug", name + ".debug"), ("normal", name), ("stripped", name + ".stripped"))},
}
json.dump(m, open(os.path.join(out, name + ".json"), "w"), indent=1)
print(json.dumps(m, indent=1))
EOF
