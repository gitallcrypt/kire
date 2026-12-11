#!/bin/bash
# snap.sh BIN OUTDIR [FIXTURES]: every fixture binary through --decompile,
# --functions, --types, -x, --strings and --exceptions, one file each in
# OUTDIR. Run it with the binary before a change and the one after, then
# `diff -rq`: a cleanup must leave every file the same.
set -u
BIN=$(realpath "$1"); OUT=$(realpath -m "$2"); FIX=${3:-$(dirname "$0")/../../tests/fixtures}
mkdir -p "$OUT"
cd "$FIX" || exit 1
find . -type f ! -name '*.txt' ! -name '*.c' ! -name '*.cpp' ! -name '*.h' ! -name '*.md' \
  ! -name '*.rs' ! -name '*.py' ! -name '*.sh' ! -name '*.pdb' ! -name '*.s' ! -name '*.rc' \
  ! -name '*.sig*' ! -name '*.json' | sort | while read -r f; do
  n=$(echo "$f" | sed 's#^\./##; s#/#__#g')
  timeout 300 "$BIN" --decompile -C "$f" > "$OUT/$n.dec" 2>&1
  timeout 300 "$BIN" --decompile --compilable "$f" > "$OUT/$n.c" 2>&1
  timeout 120 "$BIN" --functions -C "$f" > "$OUT/$n.fun" 2>&1
  timeout 120 "$BIN" --types "$f" > "$OUT/$n.typ" 2>&1
  timeout 120 "$BIN" -x "$f" > "$OUT/$n.x" 2>&1
  timeout 120 "$BIN" --strings "$f" > "$OUT/$n.str" 2>&1
  timeout 120 "$BIN" --exceptions "$f" > "$OUT/$n.eh" 2>&1
done
echo "done: $OUT"
