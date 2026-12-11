#!/bin/sh
# Builds tests/fixtures/objc/zoo: Objective-C classes, a category, for
# AArch64 macOS (clang, ld64.lld; objc_msgSend left undefined), stripped.
set -e
cd "$(dirname "$0")"
out=../../objc
rm -rf "$out" build
mkdir -p "$out" build
clang --target=arm64-apple-macos11 -O1 -c zoo.m -o build/zoo.o
LD64=$(command -v ld64.lld || command -v ld64.lld-18)
"$LD64" -arch arm64 -platform_version macos 11.0 11.0 -e _main -undefined dynamic_lookup build/zoo.o -o build/zoo
llvm-strip build/zoo -o "$out/zoo"
rm -rf build
