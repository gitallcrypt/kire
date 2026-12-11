#!/bin/sh
# Builds tests/fixtures/run/ (change 370): objrun.c as object files for
# x86-64, 32-bit x86 (clang), AArch64 and 32-bit ARM (Thumb, the
# cross gcc's default), and the x86-64 one's code as raw bytes.
set -e
cd "$(dirname "$0")"
out=../../run
gcc -O2 -fno-pic -c objrun.c -o "$out/objrun-x64.o"
clang -O2 -m32 -fno-pic -c objrun.c -o "$out/objrun-x86.o"
aarch64-linux-gnu-gcc -O2 -c objrun.c -o "$out/objrun-a64.o"
arm-linux-gnueabihf-gcc -O2 -c objrun.c -o "$out/objrun-arm.o"
objcopy -O binary -j .text "$out/objrun-x64.o" "$out/objrun-x64.bin"
# The program run beside them (`db run --against`): objrun.c and
# objmain.c linked; and objrun.c with two bugs (sum skips the fourth
# element, lookup uses i & 1), as an object file.
gcc -O2 -fno-pic -no-pie objrun.c objmain.c -o "$out/objrun-x64"
sed 's/s += a\[i\];/s += i < 3 ? a[i] : 0;/; s/return table\[i \& 3\];/return table[i \& 1];/' objrun.c > /tmp/objrun-bug.c
gcc -O2 -fno-pic -c /tmp/objrun-bug.c -o "$out/objrun-bug-x64.o"
aarch64-linux-gnu-gcc -O2 objrun.c objmain.c -o "$out/objrun-a64"
aarch64-linux-gnu-gcc -O2 -c /tmp/objrun-bug.c -o "$out/objrun-bug-a64.o"
rm -f /tmp/objrun-bug.c
python3 "$(dirname "$0")/mkdumps.py"
