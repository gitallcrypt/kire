#!/bin/sh
# WebAssembly for the WebAssembly decompiler's tests (Ubuntu's clang 18
# and lld: wasm-ld).
set -e
cd "$(dirname "$0")"
mkdir -p ../../wasm
clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-dynamic -o ../../wasm/ops.wasm ops.c
