#!/bin/sh
# Makes Kire's signature sets of MSVC's static C library and runtime
# (src/sigsets/*-windows-msvc.sig.gz) from a Visual Studio (or EWDK)
# installation's libraries. Run from the repository after `cargo build
# --release`, with the two library folders (copied or mounted where this
# shell sees them):
#
#   tools/gen-msvc-sigsets.sh MSVC_LIB UCRT_LIB [OUT_DIR] [SUFFIX]
#
#   MSVC_LIB  ...\VC\Tools\MSVC\<version>\lib       (x86, x64, arm64 below it)
#   UCRT_LIB  ...\Windows Kits\10\Lib\<sdk>\ucrt     (x86, x64, arm64 below it)
#   OUT_DIR   default src/sigsets
#   SUFFIX    default msvc; another toolset's sets side by side: msvc-14.44
#
# The sets that come with Kire (change 503) are MSVC 14.50.35717 (Visual
# Studio 2026, the EWDK's) and Windows SDK 10.0.28000's UCRT. Each set is
# the release libraries (libcmt, libvcruntime, libcpmt, libucrt); the
# debug ones (libcmtd, ...) can be added the same way.
#
# Older toolsets: their code differs from version to version (of x86
# SDL3's library functions built with 14.44, 73% have the same code in
# 14.50's; x64 52%, ARM64 49%), so a binary built with another Visual
# Studio needs that version's set. Visual Studio's installer adds older
# toolsets side by side (Build Tools: "MSVC v143 - VS 2022 C++ x64/x86
# build tools", "... ARM64 build tools", v142 for VS 2019, v141 for VS
# 2017); each lands in VC\Tools\MSVC\<version>\lib. Make its sets with a
# SUFFIX of their own and add them to SHIPPED in src/sigs.rs, or use one
# for a single program with `--match FILE.sig.gz`. Not done yet: for when
# a program needs it.
set -e
r=target/release/kire
m=$1
u=$2
o=${3:-src/sigsets}
s=${4:-msvc}
for a in x86 x64 arm64; do
  case $a in x86) n=x86 ;; x64) n=x86_64 ;; arm64) n=aarch64 ;; esac
  $r --write-signatures "$o/$n-windows-$s.sig.gz" \
    --match "$m/$a/libcmt.lib" --match "$m/$a/libvcruntime.lib" --match "$m/$a/libcpmt.lib" \
    --match "$u/$a/libucrt.lib"
done
