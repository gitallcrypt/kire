# Kire

Kire, a kit for intelligent reverse engineering. It reads a program,
finds its functions, types and strings, and decompiles it to C that
compiles: C that, compiled again, behaves like the program's own code.
Every function's decompiled C can be checked by compiling it and running
it side by side with the original on the same inputs. It keeps a
program, its libraries and your work on them in a project that you can
browse in a web browser or hand to an AI assistant over MCP.

It reads Windows (PE), Linux and BSD (ELF) and macOS (Mach-O) programs,
OS/2 LX, 16-bit NE and DOS MZ executables, `.NET` assemblies (decompiled
to C#), Java `.class` and `.jar` archives (decompiled to Java), Lua
5.1–5.4 `.luac` chunks (decompiled to Lua), WebAssembly `.wasm` modules
(disassembled to WAT and decompiled to C-like code), Python 3.8–3.13
`.pyc` bytecode (decompiled to Python), embedded ARM/MIPS firmware images,
object files and archives, and decompiles x86-64, 32-bit x86, AArch64,
32-bit ARM, MIPS and basic 16-bit x86 (`i8086`) code. Native C++ binaries
decompile to compilable C (with demangled names, `this`, and `try`/`catch`
blocks in the readable view).

**Kire doesn't run the programs it analyses.** Where running is needed
(unpacking, arbitrary assembly snippets via the built-in multi-architecture
assembler, checking decompiled code side by side), Kire's own emulator
carries out the instructions on its own memory, with stand-ins for the
system's functions. The one exception is the live debugger, and only
when it is asked to start a program, in the viewer's Debug tab or by an
AI assistant over MCP (not with `--read-only`): its WinDbg backend
launches the program for real under `cdb.exe` (by default the project's
binary), and a `gdbserver` runs whatever it is given. Use the debugger
only where running the program is safe, such as a virtual machine.

Kire began as a Rust implementation of GNU `objdump` (it was named
rsobjdump until change 354; the `RSO_*` switches are still read), and
the objdump views are still
there ([The objdump side](docs/guide/objdump.md)).

## What it does well

- **Decompiled C that does what the program does,** with or without
  debug information: on the corpus (zlib, bzip2, Lua, SQLite, tinyxml2,
  BusyBox, curl, OpenSSL; gcc, clang, MinGW, ARM, MIPS), 98-99% of the
  functions' C compiles and of those run side by side 98.8-99.1% behave
  the same; on MSVC's builds without their PDB, 96.9% (the programs'
  own functions 97.3%); on programs it was never tuned on, 97.8%
  ([the latest measures](docs/status.md#latest-measures)).
- **Stripped binaries:** functions found from the code alone, library
  code named by its code (glibc, GCC's runtime, MinGW and MSVC 14.50's C
  library), parameter and result types from how they are used, structs
  recovered from the whole program, known constants (AES, SHA, CRC)
  naming the functions that use them.
- **Windows programs:** MSVC's conventions and helpers, exception
  handling written as `try`/`catch` and `__try`/`__except`, window
  procedures, dialogs and menus as event handlers, the Windows API's
  prototypes and constants, C++ classes from RTTI and vtables.
- **The whole program as C:** one file of the program's own code
  (without the library code linked in and what the compiler made), with
  its types and globals, for searching, indexing, or building again.
- **Packed & self-extracting programs:** UPX (PE 32/64-bit, ELF 32/64-bit
  & AArch64, multi-layer stubs), VMProtect (unpacked and devirtualised via
  VM IR) and ASProtect unpacked in the emulator; CAB, 7-Zip, NSIS, Inno
  Setup and RAR self-extractors unpacked statically without running stubs.
- **Projects, debugger & tooling:** a program with the libraries it loads,
  analysed once and kept (with `KIRE_MEMORY_BUDGET` scheduling for very
  large binaries); names, comments, types, bookmarks, and BinSync-style
  JSONL annotations export/import (`export-annotations` / `import-annotations`);
  YARA rule generation (`db yara`); live GDB RSP & WinDbg (`cdb.exe`)
  debugging with explicit fact persistence; a web viewer with Debug,
  Emulate/defuse.ca, cross-binary `goto` (`libfoo.so+0x1234`), and
  binary Keep/Download controls; an HTTP API; an MCP server with 80+ tools
  for AI assistants.

Compared with IDA 9.3 and Ghidra 12.2 on five programs kept apart from
tuning (19,803 functions), Kire's C compiled for 81.6% of the functions
without debug information (IDA 60.4%, Ghidra 40.4%) and had the right
parameter types for 58% (36%, 40%); IDA finds more functions in stripped
MSVC binaries and writes control flow closer to the source. Where Kire
is strong, usable with care, or not there yet:
[What works and what doesn't yet](docs/status.md).

## Building

Rust 1.95 or newer (`rustup update`) and a C compiler (SQLite is built
from source): MSVC's `cl.exe` on Windows, `cc` or `gcc` on Linux and
WSL, Xcode's command line tools on macOS.

```sh
cargo build --release
target/release/kire --version
```

The binary (`target/release/kire`, `kire.exe` on Windows) is one
self-contained file. `cargo test --release` runs the tests.

## A quick tour

Look at a program without a project:

```sh
F=tests/fixtures/msvcgui/msvcgui.exe      # a small stripped MSVC GUI program
kire --functions $F                       # every function, found in the stripped code
kire --decompile=sub_4011f0 $F            # one function as pseudo-C
kire --strings $F                         # every string, with the code that uses it
kire --build $F                           # what it was built with
```

For real work, make a project: the analysis is done once and kept, with
everything you add.

```sh
kire db app.db add $F                         # the program and the libraries it loads
kire db app.db functions msvcgui.exe          # its functions
kire db app.db events msvcgui.exe             # its windows, dialogs and their handlers
kire db app.db export-c msvcgui.exe -o app.c  # the program's own code as one C file
kire db app.db serve                          # browse it: http://localhost:8080/
kire db app.db mcp                            # serve it to an AI assistant (MCP on stdio)
```

Check the decompiled code by running it: `kire db app.db recompile
msvcgui.exe --objects out` compiles each function's C again, and
`tools/difftest/difftest.py out` runs each one side by side with the
binary's own code in an emulator.

[Getting started](docs/getting-started.md) goes through these steps with
the files in the repository, including connecting an AI assistant.

## Documentation

- [Getting started](docs/getting-started.md): from building to a first
  project, the viewer and an AI assistant.
- [What works and what doesn't yet](docs/status.md): the state of each
  part, the latest measures and where Kire is going.
- [The user guide](docs/guide/README.md): every command and option, by
  topic: [functions and library code](docs/guide/functions.md),
  [types](docs/guide/types.md), [decompiling](docs/guide/decompiling.md),
  [exception handling](docs/guide/exceptions.md),
  [debug files](docs/guide/debug-files.md),
  [projects, the viewer, the API and MCP](docs/guide/projects.md),
  [strings](docs/guide/strings.md), [the objdump side](docs/guide/objdump.md).
- [How Kire works](docs/README.md): the architecture, the data, how
  information propagates, how it is measured, every switch.
- [HTTP API reference](docs/api.md): every `/api/...` endpoint served by
  `kire db PROJECT serve`.
- [Developing Kire](docs/guide/developing.md): building, the source
  layout, the compile server for test programs, the tests.

## License

MIT: see [LICENSE](LICENSE). The libraries Kire uses keep their own
licenses (all permissive: MIT, Apache-2.0, BSD and the like).
