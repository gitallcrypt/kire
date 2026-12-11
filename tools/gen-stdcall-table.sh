#!/bin/sh
# Regenerate src/decompile/stdcall.txt.gz: the bytes of arguments each
# 32-bit Windows API function takes off the stack (stdcall, `ret N`), from
# the decorated names (`_CreateFileA@28`) in MinGW-w64's i686 import
# libraries. The decompiler uses it to know what a call to an import pops,
# and how many arguments it takes.
#
#   sudo apt install gcc-mingw-w64-i686     # or any i686-w64-mingw32 sysroot
#   tools/gen-stdcall-table.sh [/usr/i686-w64-mingw32/lib]
set -e
lib=${1:-/usr/i686-w64-mingw32/lib}
out=$(dirname "$0")/../src/decompile/stdcall.txt.gz
for f in "$lib"/lib*.a; do
    nm -A "$f" 2>/dev/null | grep -oE ' I __imp__[A-Za-z0-9_]+@[0-9]+$' | sed 's/ I __imp__//'
done | sort -u | awk -F@ '
    { n[$1]++; b[$1] = $2 }
    END { for (k in n) if (n[k] == 1) print k " " b[k] }' | LC_ALL=C sort | gzip -9n > "$out"
echo "$(gzip -dc "$out" | wc -l) functions in $out"
