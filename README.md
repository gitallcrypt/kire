# Kire

Kire, a Kit for Intelligent Reverse Engineering, is a program meant as a 
one stop shop for reverse engineering executable binaries. The vision is to decompile 
common executable formats from C to Python .pyc files. The goal is to get the
decompilation as close to the original source as possible. Since that is often 
not achievable we have the dual measure of getting code that compiles to a 
function which behaves like the one in the binary, and getting code that is 
readable. We therefore have two output modes for the decompilation, both 
strive for correctness, but one is focused on the compiler, and the other for 
reading.

Kire was developed to have full support to all features through MCP. 
This is a work in progress, currently with 80+ tools.

Kire never runs the programs you analyse. Unpacking, stepping and checking
happen in its own emulator. The one exception is the live debugger: when you, or
an AI assistant over MCP, ask it to start a program, it really runs on the
debugger's machine. Use a virtual machine, or serve with `--read-only`.

The development cycle is to take programs, decompile, recompile and compare.
The decompilation is also compared to source where available, and checked
manually. Patterns are generalized and checked against a set of other programs,
that are never used for tuning to not overfit to patterns that aren't 
general. 

## Features

Kire has a built-in emulator that can be used to step through the code in the
program, with support to change values and set breakpoints. The input for the
emulation can either be set manually, be read from a memory dump, or by
connecting Kire to a debugger.

There is also a connection to one or more compilation servers that can be used
to recompile the decompiled code. This is very useful for checking if the
decompiled code agrees with the original machine code.

There is built-in support for handling a few known packers and obfuscators. 
Here the built-in emulator can help by running the entry stub and let the 
program unpack itself.

Stripped binaries: finding functions, naming library code and recovering structs.
Special focus has been given to show C++ virtual tables, classes and exceptions.

A webserver view to show and edit the result together with the AI assistant.

Reads PE, ELF, Mach-O, .NET, Java, Android APK/DEX, Lua, WebAssembly and Python files, and firmware images.

## Current Status

### Programming languages

| Language | Output | Status |
|---|---|---|
| C | C | Strongest: Nearly everything compiles again and behaves the same |
| C++ | C | Good: classes, virtual calls and try/catch shown, but the output is C, not C++ |
| Java (JVM) | Java | Mostly close to source |
| Java / Kotlin (Android DEX) | Java | Good: Dalvik `.dex`/`.apk` to Java (Smali disassembly), resources & JNI linking; newer than JVM |
| C#/.NET | C# | Mostly close to source |
| Rust | C | Usable: names, strings and conventions known; doesn't read like Rust |
| Go | C | Usable: as Rust; 1.17+ on x86-64 |
| WebAssembly | C | Good: whole modules rebuilt and run against the original |
| Lua 5.1-5.4, LuaJIT 2.0/2.1 | Lua | Good: standard Lua checked with its own test suite (5.3 and 5.4); LuaJIT is new | 
| Python 3.8-3.13 | Python | Works, least tested |

### Architectures

| Architecture | Disassembly | Decompiler | Emulator |
|---|---|---|---|
| x86-64 | strong | strong | strong |
| x86 (32-bit) | strong | strong | strong |
| AArch64 | strong | strong | good |
| 32-bit ARM (ARM and Thumb) | good | good | good |
| MIPS (32-bit, MIPS I to MIPS32r2) | good | good | good |
| 16-bit x86 (`i8086`, NE & DOS MZ) | strong | early | no |
| PowerPC | future release | future release | future release |
| RISC-V (RV32 / RV64) | early | early | early |
| Others | when need arises | when need arises | when need arises |

* Strong = tested on many real programs, good = well tested, but with known
gaps, early = new or basic support, not yet thoroughly tested

### Operating systems

Decompilation support for code written for these operating systems, i.e. 
do we handle functions like LoadLibrary or dlopen. 

| OS | Decompilation | Emulation |
|---|---|---|
| Windows | User and Kernel Mode | Yes |
| Linux | User and Kernel Mode | Yes |
| BSD | User mode | Yes |
| macOS | C library, but not Apple's frameworks | Partly |
| iOS | Untested | Untested |
| Android | APK (DEX + native `.so`, JNI, manifest & resources) | Partly (native JNI & pure Dalvik) |
| Other | Patchy support | Partly |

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
