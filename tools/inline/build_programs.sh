#!/bin/sh
# Item 2's answer-key programs, built with gcc and clang at -O2 -g into
# OUT (default /root/cpp): leveldb and yaml-cpp, each with a driver here
# that pulls most of the library in (ldrv.cc, ydrv.cc), and tinyxml2's
# own test (no std code inlined: a check that nothing is matched by
# accident). Then `answer_key.py OUT/ldrv-gcc --out key.json`.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-/root/cpp}
mkdir -p "$out" && cd "$out"
get() { [ -d "$1" ] || git clone -q https://github.com/$2.git "$1"; git -C "$1" checkout -q "$3"; }
get leveldb google/leveldb 29465588d3dfdc80fba5e198037582b8fdb5dd60
get yaml-cpp jbeder/yaml-cpp ea41c141deaf479761657fc0beb7802eeaec5847
get tinyxml2 leethomason/tinyxml2 8224e427b655b83dae5e2298f1e6919523a78737
for c in gcc clang; do
  if [ $c = gcc ]; then cc=gcc; cxx=g++; else cc=clang; cxx=clang++; fi
  for p in leveldb yaml-cpp; do
    mkdir -p $p/b-$c
    (cd $p/b-$c && cmake -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O2 -g" -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O2 -g" \
      -DCMAKE_C_COMPILER=$cc -DCMAKE_CXX_COMPILER=$cxx \
      -DLEVELDB_BUILD_TESTS=OFF -DLEVELDB_BUILD_BENCHMARKS=OFF -DBUILD_SHARED_LIBS=OFF \
      -DYAML_CPP_BUILD_TESTS=OFF -DYAML_CPP_BUILD_TOOLS=OFF .. >/dev/null && ninja >/dev/null)
  done
  $cxx -O2 -g -std=c++17 -Ileveldb/include "$here/ldrv.cc" leveldb/b-$c/libleveldb.a -lpthread -o ldrv-$c
  $cxx -O2 -g -std=c++17 -Iyaml-cpp/include "$here/ydrv.cc" yaml-cpp/b-$c/libyaml-cpp.a -o ydrv-$c
  $cxx -O2 -g -w tinyxml2/tinyxml2.cpp tinyxml2/xmltest.cpp -o xml-$c
done
