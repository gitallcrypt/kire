# What works and what doesn't yet

An honest map for a first-time user (as of 2026.12.27; kept up to date with each batch of changes): where Kire is strong, where it is usable with care, where it is not there yet, the latest measures and where it is going. [Getting started](getting-started.md) shows how to use it; the [user guide](guide/README.md) has the details of each part.

## Latest measures

How the measures are made: [Measuring](measuring.md). "Behave the same" counts the functions whose decompiled C compiled and ran to a verdict side by side with the binary's own code (difftest: 8 runs on the same inputs, no difference; not a proof).

| Measure | Value |
|---|---|
| Programs Kire wasn't tuned on, C and Rust (the hold-out set: jq, zstd, nginx, fd; x86-64, and AArch64 but for fd), c1012 | 99.2% compile with debug information (8,442 of 8,511) and 99.3% stripped (8,468 of 8,528); of those run, 99.4% (8,179 of 8,230) and 98.6% (8,047 of 8,159) behave the same (121 and 127 functions not run); 100% of the named functions found (12,670). x86-64 alone: 99.0% and 99.0%, 99.3% and 98.3% (95.2% compiled with debug information at c964) |
| The hold-out set's C++ program (jsoncpp, which uses exceptions and the standard library; x86-64 and AArch64), c1012 | 91.7% compile with debug information (3,087 of 3,365) and 99.5% stripped (3,599 of 3,616); of those run, 99.0% (2,934 of 2,965) and 97.2% (3,108 of 3,196) behave the same (290 and 26 functions not run); 100% of the named functions found (3,603) (79.1% compiled with debug information and 98.2% behaved the same at its first measure, c1010) |
| Programs Kire had never met, before anything was fixed for them: Opus 1.5.2 (C, x86-64, gcc and clang), c1007 | 95.9% compile with debug information (625 of 652) and 95.2% stripped (618 of 649); of those run, 95.4% (563 of 590) and 91.3% (522 of 572) behave the same |
| The same, 7-Zip 26.06 (C++; gcc and clang x86-64, gcc AArch64), c1009 | 86.3% compile with debug information (7,718 of 8,946; 99.4% after 1010) and 94.7% stripped (8,838 of 9,332; 98.9%); of those run, 95.3% (3,858 of 4,047; 99.3%) and 99.0% (4,271 of 4,313) behave the same |
| The same, 7-Zip with MSVC (x86, x64, ARM64), c1009 | 26.7% compile with the PDB (3,049 of 11,422; 99.5% after 1010) and 99.1% without (10,443 of 10,539); of those run, 91.5% (2,731 of 2,985; 99.0%) and 94.9% (4,121 of 4,342; 98.4%) behave the same; 91.9% of the PDB's functions found without it |
| The corpus, which Kire is worked on with (zlib, bzip2, xz, Lua, SQLite, tinyxml2, BusyBox, curl, OpenSSL, ripgrep; gcc, clang, MinGW, FreeBSD, 32-bit ARM, AArch64, MIPS), c1006 (symbols only c874) | decompiled C compiles for 99.8% of functions with debug information (60,495 of 60,612), 99.4% with symbols only, 99.8% stripped (60,023 of 60,153); of those run, 99.9% (27,866 of 27,891), 99.1% (21,639 of 21,832) and 99.5% (27,693 of 27,837) behave the same; stripped copies find 99.7% of the named functions (91,966 of 92,240) and 3,257 more; the readable view 45.6 marks per 100 lines stripped |
| MSVC builds without their PDB (the corpus's programs with cl 14.50 for x86, x64 and ARM64, and SDL3 as released), c1012 | 99.7% compile (41,458 of 41,566), 98.9% behave the same (19,166 of 19,375); 99.2% of the PDB's functions found; the readable view 58.5 marks per 100 lines; at c513: the programs' own functions 97.3% (32-bit x86 95.0% at c504), the statically linked C library's 96.7%, the compiler's funclets 99.6% |
| Library code told from the program's own without the PDB (MSVC builds of tinyxml2 and Lua x86, SDL3 x86 and x64, against their PDBs), c509 | 98.6-99.5% of the library functions found (by signature sets and where they lie), 0.04-0.9% of the program's functions taken for library code (most of them compiler-made destructors or UCRT code the PDB's folders count as the program's) |
| MSVC builds with their PDB, c1012 | 99.6% compile (41,844 of 42,005; 90.5% at c572): the programs' own functions 99.8%, the statically linked C runtime's 99.3% (36.2% at c855), the compiler's 100%; 98.3% behave the same (18,716 of 19,041; 95.3% at c934) |
| Against IDA 9.3 and Ghidra 12.2 (2026-11-06; five programs kept apart from tuning, gcc, clang and MSVC, 19,803 functions) | on the symbols-only copies Kire's C compiles for 81.6% of functions (IDA 60.4%, Ghidra 40.4%) and has the right parameter types for 58% (36%, 40%); IDA finds more functions in stripped MSVC binaries (86% against 54%) and writes control flow closer to the source |

## File formats

| Format | State |
|---|---|
| ELF (Linux, BSD), PE/COFF (Windows EXE, DLL, OBJ), Mach-O (and universal binaries, per slice), `ar` archives | Read in full: headers, symbols, relocations, imports and exports, debug information. The objdump views match GNU objdump's output almost line for line on x86. |
| OS/2 LX (32-bit OS/2 programs and DLLs) | Read by rebuilding them as a PE image in memory: objects, fixups, imports by ordinal named for the system DLLs. 16-bit objects are kept as data. Self-extractors run in the emulator with OS/2's functions as stand-ins. |
| DOS MZ (16-bit real mode) | Header, load module, overlay, strings, and `unpack` of an archive after it; 16-bit x86 (`i8086`) disassembly, function/call-graph discovery, and basic lifting (`retf`, `int 21h`). Segments, far pointers and `DX:AX` pairs are not yet lifted. |
| NE (16-bit Windows 3.x, OS/2 1.x) | Parsed (`src/ne.rs`): segments, entry table, resident/non-resident exports, imported modules; 16-bit x86 (`i8086`) disassembly, function discovery, and basic lifting (`retf`, `int 21h`). |
| LE (VxDs, DOS extenders) | Not read: recognized and named in the error. |
| Embedded firmware images | Raw ARM/MIPS blobs (`--find-base`), U-Boot uImage & FIT/FDT, TRX, vendor headers (Netgear/SEAMA/TP-Link/CFE), SquashFS (gzip/xz/lzma/zstd), CPIO `newc`, JFFS2, UBI, VxWorks symbol tables and U-Boot command tables (`src/firmware/`). |
| .NET assemblies | Full static ECMA-335 metadata, `ildasm`-style CIL disassembly, structured C# decompilation with compiler-lowering recovery (`using`, `lock`, `foreach`, string `switch`, `??`/`?.`, interpolation, `async`/`await`, iterators, lambdas, records, Portable PDB locals), static deobfuscation, Single-File bundle unpacking, and compilable whole-assembly C# export (`--decompile --compilable`). |
| Java / JVM (`.class`, `.jar`) | Full `.class` constant pool & attribute parser (`src/jvm/`), `.jar` ZIP unpacking, `javap -c`-style bytecode disassembly, structured Java decompiler (generics, `try`/`catch`/`finally`, `try`-with-resources, `switch`, `invokedynamic` lambdas & string concatenation, inner classes), clickable cross-class links, and whole-project `.zip` Java source export (`/api/export-java`). |
| Lua 5.1–5.4 and LuaJIT 2.0/2.1 (`.luac`) | Binary chunk parser (`src/lua/`), `luac -l`-style bytecode disassembly, and structured Lua decompiler (closures/upvalues, table constructors, numeric & generic `for`, `while`/`repeat`, `if`/`elseif`/`else`, short-circuit `and`/`or`), `<close>` variables, verified against Lua 5.3/5.4's own test suite (`tools/corpus/bytecode.py`): every function parses, with names and stripped (994 of 5.4's, 652 of 5.3's); of the test files that pass as they are, 22 of 26 and 20 of 26 pass decompiled, stripped 20 of 21 and 20 of 21. Of 100 random programs no fix was made from (`tools/corpus/luafuzz.py`, seeds 7001 to 7100; 5.1 to 5.4 and LuaJIT), all decompiled ones print the same with names, and 97 to 100 stripped. |
| WebAssembly (`.wasm`) | Binary module parser (`src/wasm/`), WAT disassembler, and structured C-like decompiler (direct `block`/`loop`/`if`/`else`/`br_table` lowering, linear memory & global recovery, indirect calls, `do`/`while`, `switch` and `if`/`else`, exceptions (`try_table`, tags)), verified against WASI builds of zlib, bzip2, lz4 and Lua, each built again from its C and run beside the original with the same output (`tools/corpus/bytecode.py`). |
| Python 3.8–3.13 (`.pyc`) | PEP 552 header (timestamp & hash-based) and `marshal` deserializer (`src/pyc/`), version-aware `dis`-style disassembly, and structured Python decompiler (classes, defaults/`kwdefaults`, decorators, f-strings, `for`/`while`, `if`/`else`, `try`/`except`/`finally`, `with`, `*args`/`**kwargs`, PEP 709 comprehensions, `and`/`or`/ternary) with clickable method & cross-module links in the viewer. |

## Architectures

| | Disassembly | Decompiler | Emulator (`run`, `unpack`) |
|---|---|---|---|
| x86-64 | yes | yes, the best tested | yes |
| x86 (32-bit) | yes | yes (cdecl, stdcall, thiscall, fastcall, GCC's regparm, MSVC and GCC; 64-bit numbers in edx:eax and their helpers as operators) | yes |
| AArch64 | yes | yes | `run`: Linux, Windows on ARM, macOS; `unpack`: Linux (UPX); built-in assembler (`isa/arm64.isa`) |
| 32-bit ARM (ARM and Thumb) | yes (no NEON) | good (measured on Lua, ARM and Thumb code; the whole-program analysis; 64-bit numbers in pairs; the division helpers as `/` and `%`) | `run`: Linux (its system calls too); `unpack`: no; built-in assembler (common A32) |
| MIPS (32-bit, MIPS I to MIPS32r2) | yes (no ASEs), from a description (`isa/mips.isa`) | good, not yet run side by side (Lua, zlib and SQLite compile again; o32; the whole-program analysis; 64-bit numbers in pairs) | `run`: Linux, o32, both byte orders (system calls, per-DSO shared-library loading, `$gp` setup, `cfc1`/`ctc1`, `jr $t9` stand-ins); `unpack`: no; built-in assembler (`isa/mips.isa`) |
| 16-bit x86 (`i8086`, NE & DOS MZ) | yes (`iced-x86` 16-bit) | basic (function discovery, `retf`, `int 21h`; segments/far pointers/`DX:AX` still TODO) | no |
| PowerPC, RISC-V | planned | planned | planned |
| Others | no | no | no |

Coverage from other tools (drcov, tiny_tracer's `.tag`, address lists; `db coverage`) is kept per binary and shown on the code: how much of each function ran, and the instructions and decompiled lines that did. The emulator runs x86's SSE instructions (SSE2 to SSE4.1; AVX's 256-bit ones not yet), 32-bit ARM's Linux system calls, and MIPS programs (o32, both byte orders). The viewer's Emulate view steps through a function (or arbitrary assembly / hex bytes, assembled natively by Kire's built-in assembler with no external tools, with an optional **defuse.ca** output view showing Raw Hex, String Literal, Array Literal, and offset disassembly) using an in-memory session (registers, flags, stack, memory, breakpoints, step back), also on memory dumps (core files, minidumps, raw memory) or from a dump's thread. The emulator also runs code that isn't in a project (`kire --run=SPEC FILE`): an executable, an object file a compiler made (laid out as a program first; x86-64, 32-bit x86, AArch64, 32-bit ARM) or raw machine code.

## Operating systems

What is known of each system's functions (prototypes, constants, what they do), and what the emulator stands in for.

| | Decompiler | Emulator |
|---|---|---|
| Windows | the Windows API's prototypes and constants, exception handling, window procedures; drivers | programs, and drivers (the kernel functions that have stand-ins) |
| Linux | the C library and system calls by name; kernel modules (`.ko`) | programs; system calls on x86, AArch64, 32-bit ARM and MIPS |
| BSD | the C library as on Linux, FreeBSD's own layouts (`struct stat`); measured on FreeBSD 14 (x86-64, AArch64) | functions and calls to the C library; not system calls made directly: FreeBSD's numbers are read as Linux's |
| macOS | the C library, `errno`, `open`'s flags; Objective-C's classes and methods; not Apple's frameworks | small programs, x86-64 and AArch64; not system calls made directly |
| iOS | the files are read as macOS's; not tested | not tested |
| Android | native libraries as Linux's; not `.dex` | not tested |

## The decompiler

**Strong:**
- C from gcc, clang and MSVC at -O2, with or without debug information. On five programs kept apart from tuning and without debug information, its C compiled for 81.6% of the functions (IDA 9.3: 60.4%, Ghidra 12.2: 40.4%) and had the right parameter types for 58% (IDA 36%, Ghidra 40%).
- Shown the same with a solver (`db same`): two functions (two builds of one, a function and a variant) run symbolically and an SMT solver (z3, cvc5, Python's z3 module, found on the machine) asked for an input telling them apart; integer code, loops to a bound.
- Checked by running: each function and its decompiled C compiled again, run side by side in an independent emulator (Unicorn) on the same inputs, for x86-64, 32-bit x86 (PE), AArch64 (ELF and PE) and 32-bit ARM ([Latest measures](#latest-measures)).
- Types from debug information and from the whole program: structs recovered from how pointers are used, prototypes from library headers, Windows API constants by name.
- C++: classes from RTTI and vtables, virtual calls, `this`, mangled names. Types are printed as C++ declarations (`--types`); the readable decompiler view shows C with light C++ touches (demangled `Class::method` names, `this`, `try`/`catch` blocks), while compilable output (`Download as C` / `recompile`) is strict C.
- Windows GUI programs: window procedures, dialogs, menus and their handlers (`events`, `event_map`).
- Reading from the binary alone: file formats a program parses, decoders of obfuscated strings run, control-flow flattening put back, functions looked up with `GetProcAddress` (by name or by ordinal) or `dlsym` (x86-64/AArch64/32-bit PIC ELF, Mach-O, PE x86/x64/AArch64; globals, locals, struct fields and tail calls) named and called with their prototypes.

**Usable with care:**
- Control flow against the source: more `goto`s and different loop shapes than IDA writes.
- Rust and Go: names, crates and modules are read; the code reads like their compilers' output, not like Rust or Go.
- Stripped MSVC programs: IDA finds more of the functions.
- Exception handling written as `try`/`catch`, `__try`/`__except` and `__finally` with each clause's code: MSVC x64 (FuncInfo, FuncInfo4, scope tables) and 32-bit (handlers registered by the prologue), with or without a PDB, and GCC/Clang's landing pads on ELF and Mach-O.

- Code whose basic blocks are reordered across the binary (Office 97's BBT layout, GCC's `.cold` parts, POGO): the pieces are joined into one function in the decompiled code and in the whole-program analysis, and a project marks the pieces found as functions and counts their calls as the whole function's (its call graph).
- A program's own calling conventions (Office's arguments in ecx and edx, and a window procedure passed in edx to its own wrapper of RegisterClass): found, but less tested than the standard ones.

**Weak:**
- A parameter's stack slot reused for another value (a window procedure's `msg` slot taking a hook's result): the slot keeps the parameter's name; the copy kept of the parameter is named after it (`msg_2`) and read as the message.
- Code virtualised by a protector. Hand-written assembly (the C library's x87 routines) is left as asm in the C; `export-c --asm FILE.S` keeps those functions as assembly that assembles again instead (x86, x86-64, AArch64; GNU as and clang).

## Packed, protected and self-extracting programs

| | State |
|---|---|
| UPX (PE 32/64-bit, ELF 32/64-bit & AArch64, multi-layer stubs) | Unpacked by running its stub in the emulator; imports, 32-bit code/data sections and DLL relocations are rebuilt. |
| A packer of the program's own | Unpacked the same way, if its stub only uses the Windows functions that have stand-ins (memory, libraries, files, resources). Multi-stage `VirtualAlloc` loaders run through to the real OEP in the binary image. It stops and says where if it needs more. |
| Self-extractors writing files | Microsoft CAB, 7-Zip (Copy/Deflate/LZMA1/LZMA2/BCJ), NSIS, Inno Setup (`src/sfx.rs`), and RAR 1.5-4 archives after a program are listed (`file --scan`) and extracted statically without running stubs; zlib, gzip and deflate streams in an overlay are found and inflated by `file --scan` and `carve`; other stubs run in the emulator and the files they write are kept and added. |
| Self-extractors on MSVC's C library | msvcrt.dll's start-up runs in the emulator, and a DLL the stub writes and loads is loaded and run (the Ardamax keylogger's installer: its seven files taken out). |
| ASPack, ASProtect, MPRESS, PECompact, Themida, VMProtect and others | Detected by their marks. ASProtect (Ardamax's DPBJ.exe): unpacked by running its loader in the emulator, 146.9 million instructions to the program's entry point (MSVC's `mainCRTStartup`), its 384 imports rebuilt; the loader finds a kernel32 of the emulator's, checks ntdll's functions for hooks and runs copies of their first instructions, writes its trial marks in the registry (kept nowhere). VMProtect 3.x (PE and ELF): `unpack` runs its stub to decryption completion, and virtualised functions are devirtualised via VM IR (`src/decompile/vmir.rs`). |

## Projects, the viewer and MCP

- **Projects:** large programs with their libraries are routine (with `KIRE_MEMORY_BUDGET` batch scheduling and thread capping for very large binaries). A test project holds Access 97, Office 97's DLLs and Windows' system DLLs: 42 binaries, 96,000 functions.
- **Sharing & signatures:** BinSync-style deterministic JSONL annotations export/import (`db PROJECT export-annotations` / `import-annotations`, HTTP API, MCP `sync_annotations`) keyed by binary SHA-256; YARA rule generation (`db PROJECT yara FUNCTION`, HTTP API, MCP `yara_rule`, Function view button) masking relocatable displacements and immediates.
- **Live debugger:** GDB RSP and WinDbg (`cdb.exe`) live debugging in the Debug view and MCP, with explicit-only persistence of runtime facts (`regs`, `modules`, `indirect_call`, `memory_value`, `crash_stack`) into the project DB (`debugger_facts`, MCP `debug_facts`).
- **Viewer:** browsing, naming, comments and bookmarks, **Decompiled only** mode, whole-class C# view on `.NET` types, live Debug view, Debug-style Emulate view, cross-binary `goto` (`libfoo.so+0x1234`) from the top search box, and binary-page bytes-kept status with Keep and Download buttons; a type's page says where the type is used (members, globals, functions, the fields read and written through its pointers), and can be linked by its binary and name (`#/b/BID/t/NAME`); a global of a struct type is shown on the Data tab with the type laid over its bytes, field by field.
- **Names guessed for stripped binaries** (by `add` since change 520; `guess-names`, `guess_names`): from a function's own message naming it (right for 13 of 13 functions on SDL3), tables of names and functions in the data (Lua's `luaL_Reg`: 145 of gcc's stripped Lua, all as Lua registers them) and wrappers of one import (named as wrappers: `guess_CloseHandleWrapper`). Few functions get one in programs without such tables: 41 of SDL3's 6,872 without a name. Each starts `guess_` and says in its comment what it came from.
- **MCP server:** over 80 tools, with each call on a thread of its own. Long calls (`search_code` over a big program) report their progress, and `decompile_status` gives the answer if the client stopped waiting.
- **Debug information:** PDB (also from symbol servers), DWARF (also from debuginfod) and dSYM bundles.

## Known rough edges

- Analysing a large program takes a while the first time (the whole-program analysis and the decompiled code of every function are worked out then); after that it is kept, and opening the project is quick. Each run is recorded with how long it took (`db info`, `binary_info`). A newer Kire analyses a project again once; the MCP server and the viewer answer meanwhile, with the older analysis.
- A project file holds the binaries' bytes: sharing it shares them.
- Messages and output are in English only.
- Libraries that export only ordinals (MSJET35) keep `#101` names: the file holds no others (decompiled code calls them `msjet35_ordinal_101`). (Common Windows DLLs imported by ordinal, ws2_32, wsock32, oleaut32, xinput and the ordinal-only functions of comctl32, shell32 and shlwapi, are named from a table: `src/decompile/ordinals.txt`.) A PDB (also from a symbol server) names them, and so does a name given once by hand (`rename_functions` with `msjet35.dll#101`), at every caller.

## Where it is going

The themes, in priority order.

1. **Decompiled code that does what the binary does,** first without debug information: 32-bit x86 without a PDB at 95% of the programs' own functions behaving the same (reached, c502), then the functions stripped copies miss, then the solver as a second judge beside running side by side.
2. **The program apart from what was linked in.** Library code and the compiler's code (funclets, startup, stack probes, cookie checks) told from the program's own, by signature sets and by the binary's tables, layout and call graph; a whole-program export of the program alone (`export-c` since change 504), which builds against the real libraries.
3. **Readable structure and types without debug information:** names from what values are passed to, types from their uses, switch cases as the source writes them, C++ `this`; fewer `goto`s and control flow as close to the source as IDA's; struct recovery that doesn't join unrelated things through reused stack slots.
4. **The hardest binaries:** stripped (functions reached only through pointers), optimized, C++, statically linked; obfuscated and packed code (VMProtect's virtual machine); other architectures and formats (16-bit code, NE executables, DOS programs).
5. **Telling what a program does:** library code by its code, names from debug files, strings built by code, behaviour from API calls, known constants, two builds compared function by function.
6. **The viewer, the MCP server and the tools around them;** **code health** (the code review's checks kept in `tools/review/`).
