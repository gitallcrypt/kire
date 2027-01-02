# Overview

## What it is

Kire is two programs in one binary:

1. **A reimplementation of GNU objdump in Rust.** The same options and
   the same output layout (`-d`, `-x`, `-h`, `-t`, `-r`, `-s`, `-p`,
   `-l`, `-S`, ...) for ELF, PE (Windows), Mach-O (macOS), OS/2 LX,
   16-bit NE, DOS MZ, `.NET` assemblies, Java `.class`/`.jar`, Lua `.luac`,
   WebAssembly `.wasm`, Python `.pyc`, embedded firmware images and raw
   files, on x86-64, 32-bit x86, 16-bit x86 (`i8086`), AArch64, 32-bit
   ARM and MIPS, plus things objdump doesn't do: every string with what
   refers to it (`--strings`), the functions of a stripped binary
   (`--functions`), the types its debug information or C++ run-time type
   information describes (`--types`, printed as C++ declarations), how it
   was built (`--build`), exception handling tables (`--exceptions`), the
   languages and libraries it was built from (`--lang`), and a decompiler
   (`--decompile`) that turns native machine code into C (with light C++
   touches such as demangled names and `try`/`catch` in the readable view),
   `.NET` CIL into C#, JVM bytecode into Java, Lua `.luac` into Lua,
   WebAssembly into C-like code, and Python `.pyc` into Python.
2. **A project database for reverse engineering** (`kire db
   PROJECT ...`): binaries added to an SQLite file are analysed once,
   linked with the libraries they use (an import to the export that
   provides it), and kept with everything found: functions, calls,
   strings, types, the decompiler's whole-program analysis, what each
   function does. People browse it in a web viewer (`db serve`), scripts
   and other tools use its HTTP API, and AI assistants use it through
   MCP (`db mcp`). What people add (names, comments, prototypes, types)
   is kept and feeds back into the decompiler.

It is meant for the work tools like IDA Pro, Ghidra and Binary Ninja are
used for: understanding programs without their source, finding what
changed between two versions, checking what a binary does.

## The parts

| Part | What it does |
|---|---|
| Reading files | ELF, PE, Mach-O, OS/2 LX, 16-bit NE, DOS MZ, `.NET`, Java `.class`/`.jar`, Lua `.luac`, WebAssembly `.wasm`, Python `.pyc`, embedded firmware images, archives and raw bytes, into one format-independent view (sections, symbols, relocations) |
| Debug information | DWARF (in the file or a separate `.debug`/`.dSYM`), PDB and Portable PDB files (also from symbol servers), Go's and Objective-C's metadata, C++ RTTI |
| Finding functions | From every source the file offers (symbols, unwind tables, exports, calls followed, pointers in data), so stripped binaries give a useful list; the calls between them |
| Disassembly | x86/x86-64/i8086 (iced-x86), AArch64 and 32-bit ARM/Thumb (yaxpeax), MIPS (`isa/mips.isa`), `.NET` CIL, JVM bytecode (`javap`-style), Lua VM (`luac -l`-style), WebAssembly (WAT), and Python bytecode (`dis`-style), laid out like objdump / `ildasm` |
| The decompiler | Native machine code to C (lifting to an intermediate form, data-flow passes, calling conventions, types, structuring into `if`/`while`/`switch`, printing; also C that compiles, and light C++ readable syntax for C++ binaries), plus `.NET` CIL to C#, JVM `.class`/`.jar` to Java, Lua `.luac` to Lua, WebAssembly `.wasm` to C-like code, and Python `.pyc` to Python |
| Whole-program analysis | Every function's summary (what it takes, returns, changes, whether it returns, its parameters' types) worked out from its callees', and structs from how the whole program uses its pointers |
| The project | SQLite database, linking, signatures (library code named), behaviour tags (what functions do), known constants (crypto and checksum code), diffs between builds |
| Viewer, API, MCP | The same queries and changes through a web page, HTTP and an AI assistant's tools |
| Measuring | The decompiler scored against the source code of real programs, its C recompiled and compared, and run side by side with the binary |

## How it is measured

Nothing in the decompiler is judged by eye alone. A corpus of real
programs (SQLite, Lua, curl, BusyBox, OpenSSL, bzip2, zlib, tinyxml2
and SDL, each built with gcc and clang, some also with MinGW and MSVC
for x86, x64 and ARM64, and ripgrep in Rust) is built from source with debug
information, and every function is:

- **compared with its source** (`check-decompiler`): the calls, their
  order, the control flow and the types against the original;
- **recompiled** (`recompile`): the decompiled C compiled with the same
  compiler and options, and the machine code compared with the binary's;
- **run side by side** (`tools/difftest`): the binary's function and the
  recompiled one run in an emulator with the same inputs, and their
  results, memory writes and calls compared.

The same is done with the programs stripped of symbols and debug
information, so the decompiler's own work is measured, not the debug
information's. A **hold-out set** of programs (jq, zstd, nginx, jsoncpp, fd;
jsoncpp by MSVC too) is only ever measured, never looked at while fixing things, so that tuning
to the corpus would show.

The latest figures are on [What works](status.md#latest-measures):
on the corpus (c500), 99.1% of the functions that could be run behave
the same side by side with the binary (98.8% stripped); on the hold-out
set, 97.8% stripped; MSVC's builds without their PDB, 96.9% (the
programs' own functions 97.3%).

## How the work is organised

[What works](status.md) lists the themes in priority order. Each change is measured on the programs it can reach, the
hold-out set after each batch of changes, and the whole corpus after
batches that change fundamental things.
