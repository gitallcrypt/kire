#!/bin/sh
# Builds tests/fixtures/dispatch from vm.c: a small bytecode interpreter
# that dispatches again at the end of each opcode through one table of
# labels (GNU C's `goto *tab[*pc++]`, as qjs and gcc Lua do), so gcc
# leaves an indirect jump through the same table at each opcode's end.
#   gcc64   x86-64 ELF, gcc -O2 -g
set -e
cd "$(dirname "$0")"
gcc -O2 -g vm.c -o ../../dispatch/gcc64
