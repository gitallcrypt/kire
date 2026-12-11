#!/bin/sh
# Builds tests/fixtures/packed: four of the fixtures packed with UPX 4.2
# (Ubuntu's upx-ucl): the ELF decompile/fnptrs, the PE win32bits/win32bits.exe,
# MinGW's 64-bit mingw/hello-stripped.exe and the DLL decompile/scale.dll.
set -e
cd "$(dirname "$0")/../.."
upx -q -f -o packed/fnptrs-upx decompile/fnptrs
upx -q -f -o packed/win32bits-upx.exe win32bits/win32bits.exe
upx -q -f -o packed/hello64-upx.exe mingw/hello-stripped.exe
upx -q -f -o packed/scale-upx.dll decompile/scale.dll
# AArch64 (change 363; UPX 4.2.4's own amd64 build packs these too):
# fnptrs.c built for AArch64 (kept as packed/fnptrs-a64, to compare) and
# packed; tiny.c built static (the stub then opens nothing: it goes
# straight into the program) and packed.
aarch64-linux-gnu-gcc -O2 -o packed/fnptrs-a64 src/decompile/fnptrs.c
upx -q -f -o packed/fnptrs-a64-upx packed/fnptrs-a64
aarch64-linux-gnu-gcc -Os -static -s -Wl,--gc-sections -o /tmp/tiny-a64 src/packed/tiny.c
upx -q --best -o packed/tiny-a64-upx /tmp/tiny-a64
