#!/bin/sh
# Lua bytecode for the Lua decompiler's tests (Ubuntu's lua5.3 and lua5.4).
set -e
cd "$(dirname "$0")"
out=../../lua
mkdir -p "$out"
luac5.4 -o "$out/exprs54.luac" exprs.lua
luac5.4 -o "$out/conds54.luac" conds.lua
luac5.3 -o "$out/conds53.luac" conds.lua
luac5.4 -o "$out/values54.luac" values.lua
luac5.4 -s -o "$out/close54s.luac" close.lua
luac5.4 -s -o "$out/values54s.luac" values.lua
