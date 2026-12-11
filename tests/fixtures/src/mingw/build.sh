#!/bin/sh
# Builds tests/fixtures/mingw/hello-stripped.exe: MinGW-w64 GCC -O2,
# stripped. Its words near the top of the address space (-1 and the
# like in the CRT's tables) once made the function finder read out of
# its sections.
set -e
cd "$(dirname "$0")"
x86_64-w64-mingw32-gcc -O2 hello.c -o hello.exe
x86_64-w64-mingw32-strip -o ../../mingw/hello-stripped.exe hello.exe
rm hello.exe
# exitcode.exe: GetExitCodeThread's exit code compared with STILL_ACTIVE.
x86_64-w64-mingw32-gcc -O2 -s exitcode.c -o ../../mingw/exitcode.exe
# stubpops.exe: x86, a stdcall import called through a `jmp [slot]` stub
# just before a block start (no i686 MinGW gcc: assembled, an import
# library from k32.def, linked with binutils' i386pe emulation).
t=$(mktemp -d)
x86_64-w64-mingw32-as --32 stubpops.s -o "$t/stubpops.o"
x86_64-w64-mingw32-dlltool -m i386 --as-flags=--32 -d k32.def -l "$t/libk32.a" -k
ld -m i386pe -s --disable-reloc-section -e _start --subsystem console "$t/stubpops.o" "$t/libk32.a" -o ../../mingw/stubpops.exe
rm -r "$t"
# ordlib.dll exports by ordinal only (ordlib.def), ordexe.exe imports
# from it by ordinal: an ordinal named once for every importer.
t=$(mktemp -d)
x86_64-w64-mingw32-gcc -O2 -s -shared ordlib.c ordlib.def -o ../../mingw/ordlib.dll -Wl,--out-implib,"$t/libordlib.a"
x86_64-w64-mingw32-gcc -O2 -s ordexe.c "$t/libordlib.a" -o ../../mingw/ordexe.exe
rm -r "$t"
# widefiles.exe: the UTF-16 file functions the emulator stands in for.
x86_64-w64-mingw32-gcc -O2 -s widefiles.c -o ../../mingw/widefiles.exe
# guessnames.exe: a stripped program's names guessed (db guess-names): a
# message of its own, a wrapper of one import.
x86_64-w64-mingw32-gcc -O2 -s guessnames.c -o ../../mingw/guessnames.exe
# 64-bit numbers in edx:eax and two stack slots, Windows API functions
# stdcall (change 381).
i686-w64-mingw32-gcc -O2 -g pairs32.c -o ../../mingw/pairs32.exe
