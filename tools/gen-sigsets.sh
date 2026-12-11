#!/bin/sh
# Makes the signature sets that come with Kire (src/sigsets) from the
# static libraries of the build machine (Ubuntu 24.04: glibc 2.39, GCC 13,
# MinGW-w64 GCC 13). Packages: libc6-dev, libc6-dev-arm64-cross, g++,
# libc6-dev-armhf-cross, g++-arm-linux-gnueabihf,
# g++-mingw-w64. Run from the repository after `cargo build --release`.
set -e
r=target/release/kire
o=src/sigsets
l=/usr/lib/x86_64-linux-gnu
a=/usr/aarch64-linux-gnu/lib
g=/usr/lib/gcc/x86_64-linux-gnu/13
$r --write-signatures $o/x86_64-linux-glibc.sig.gz --match $l/libc.a --match $l/libm-2.39.a --match $l/libmvec.a
$r --write-signatures $o/x86_64-linux-gcc.sig.gz --match $g/libgcc.a --match $g/libgcc_eh.a --match $g/libstdc++.a
$r --write-signatures $o/aarch64-linux-glibc.sig.gz --match $a/libc.a --match $a/libm-2.39.a
# 32-bit ARM, hard float (packages libc6-dev-armhf-cross, g++-arm-linux-gnueabihf).
h=/usr/arm-linux-gnueabihf/lib
hg=/usr/lib/gcc-cross/arm-linux-gnueabihf/13
$r --write-signatures $o/arm-linux-glibc.sig.gz --match $h/libc.a --match $h/libm.a
$r --write-signatures $o/arm-linux-gcc.sig.gz --match $hg/libgcc.a --match $hg/libgcc_eh.a --match $hg/libstdc++.a
for t in x86_64 i686; do
  case $t in x86_64) n=x86_64 ;; *) n=x86 ;; esac
  m=/usr/$t-w64-mingw32/lib
  $r --write-signatures $o/$n-windows-mingw.sig.gz --match $m/libmingw32.a --match $m/libmingwex.a \
    --match /usr/lib/gcc/$t-w64-mingw32/13-win32/libgcc.a
done
