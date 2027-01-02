# Developing Kire

Building, the source layout, the compile server used for test programs, and the tests. Part of the [user guide](README.md).

## Building

You need a recent stable Rust toolchain: Rust 1.95 or newer (developed with
1.97; the code uses `if let` guards, stable since 1.95; `rustup update` gets it),
and a C compiler, because SQLite is compiled from source and linked in:
MSVC's `cl.exe` on Windows (installed with the Visual Studio Build Tools that
the Rust MSVC toolchain already needs), `cc`/`gcc` on Linux and WSL, and the
Xcode command line tools on macOS.

```sh
cargo build --release
# the binary is target/release/kire (kire.exe on Windows)
```

`kire --version` says which build it is: `kire 2026.12.12 (72c565f,
2026-12-12 22:10), analysis 220`. The version is the date of the release
(`.2` after it for a second release that day; `tools/publish` sets it),
then the commit built and its time, with `changed` when the source
differed from it. The analysis version is a number of its own,
raised when what the project keeps of the whole-program analysis (each
function's summary and facts) changes in meaning (a project analysed by
a build with another one is analysed again when opened: by a command
before it runs; by the MCP server and the viewer in the background, so
they answer at once, `project_info` saying how far it has got and the
decompiled code saying it is from the older analysis until then; a
refresh cut short goes on from the binaries not done yet). A release
that changes only the viewer, the docs or other code leaves it, so
nothing is analysed or decompiled again. The MCP server gives the same to its client
and in `project_info` (`kire`, beside the project's own
`meta.analysis_version`).

## Project layout

Where it is going: [docs/status.md](../../docs/status.md) (what works,
the latest measures and where it is going, on one page).

```
src/main.rs        command line (clap) and per-file driver, archives, raw binary
src/model.rs       format-independent view: sections with BFD-style flags, target names
src/headers.rs     -f, -h, -s
src/cheaders/      header files for projects: mod.rs (presets, reading a directory, declarations
                   with where they are), cpp.rs (the C preprocessor)
src/symbols.rs     -t, -T, symbol versions, demangling, address->symbol lookup
src/relocs.rs      -r, -R, relocation type names
src/private.rs     -p for ELF, PE/COFF and Mach-O
src/lx.rs          OS/2 LX executables, rebuilt as PE32 images; lx_ordinals.rs: DOSCALLS' ordinals
src/lines.rs       DWARF line tables for -l / -S (gimli + addr2line)
src/strings/       --strings: raw scanner, PE resources/.NET/imports, cross-references, output
src/functions.rs   --functions: function discovery (symbols, exports, unwind data, stubs, calls)
src/types/         --types: DWARF (dwarf.rs), PDB (pdb.rs) and C++ RTTI (rtti.rs), merged in mod.rs;
                   cpp.rs prints them as C++
src/decompile/     --decompile: x86.rs and arm64.rs (finding and lifting the code), ir.rs, simplify.rs,
                   context.rs (what is known of the binary), prepare.rs, passes/ (stack, calls,
                   parameters, propagation, type inference), exceptions.rs, structure.rs
                   (if/while/switch), print/ (C text), compare.rs (scores against the source), proto.rs and
                   protos.txt (prototypes, calling conventions, the library table), ctypes.rs (C
                   declarations, struct layout), typing.rs (members through typed pointers),
                   built.rs (strings built by stores, also for --strings),
                   analysis.rs (the whole-program analysis, in parallel, and again after changes),
                   split.rs (registers split into variables, call results put in place),
                   recover.rs (a struct from how one function uses a pointer), structs.rs
                   (structs from the whole program: pointer facts per function, joined),
                   arith.rs (division and remainders by constants), libtypes.h (the C
                   library's and Windows' types), ssa.rs (SSA: versions, φ, forwarding,
                   constants and dead code across blocks), consts.rs and consts.txt (library constants by name)
src/pointers.rs    pointers stored in the image (relocations, or the data), for --functions
src/dataview.rs    the data view: sections split into rows (pointers, import slots, strings, the
                   format's tables, RTTI), with names and references
src/build.rs       --build: how a binary was built (compiler, options, linker, runtime; recorded or probable)
src/langmeta/      --lang: Go (pclntab, build info), Rust (crates), Objective-C (method lists), .NET, C/C++
src/sigs.rs        code signatures (--match, signature sets, and name matching in projects);
                   src/sigsets/ holds the sets that come with kire
src/eh.rs          --exceptions: Windows unwind handlers (SEH scope tables, C++ FuncInfo/FuncInfo4),
                   Itanium personality routines and LSDAs (.eh_frame, __unwind_info)
src/debuginfo.rs   separate debug files: finding and checking PDB, .debug and .dSYM files, reading them
src/symsrv.rs      symbol paths (_NT_SYMBOL_PATH syntax) and downloads from symbol servers
src/db/            db: schema.sql, extract.rs (facts per binary), resolve.rs (library search),
                   link.rs (dependency and import linking), query.rs (reports), mod.rs (CLI, add),
                   funcs.rs (calls across binaries, disassembly for the viewer), diff.rs (two
                   binaries compared function by function),
                   serve.rs (web server and JSON API), web/ (the page, embedded in the binary),
                   notes.rs (names, comments, bookmarks), mcp.rs (the MCP server), mcp_setup.rs
                   (registering it with AI apps), analysis.rs (signature matching, behaviour tags,
                   the stored decompiler analysis),
                   check.rs (check-decompiler), callgraph.rs (call graphs), data.rs (the data
                   view with the project's names), decls.rs (prototypes,
                   variables and declarations given to the decompiler, recovered structs),
                   pending.rs (the analysis again after changes, held or not), goto.rs (addresses
                   as crash reports give them), headers.rs (header files in a project)
src/disasm/mod.rs  disassembly driver (labels, raw bytes, relocations, zero skipping)
src/disasm/x86.rs  x86/x86-64 via iced-x86, with objdump-style formatting
src/disasm/arm64.rs AArch64 via yaxpeax-arm
src/disasm/arm32.rs 32-bit ARM and Thumb (yaxpeax-arm, and its own decoding of what that lacks)
src/disasm/mips.rs MIPS headers, and the decoder build.rs writes from isa/mips.isa around it
isa/               instruction sets described line by line (mips.isa: pattern, GNU's spelling,
                   ISA level, delay slots); gen.rs (run by build.rs) writes their Rust decoders
tests/compare.rs   compares output against stored GNU objdump 2.42 output
tests/db.rs        project database tests (PE, Mach-O, ELF, archives, functions and calls, debug files,
                   types, decompiling)
tests/serve.rs     web server tests (pages, API, changes, read-only access, Host check, types given to
                   the decompiler)
tools/compile-mcp/ an MCP server that compiles test programs (gcc, clang, MSVC from an EWDK); Python
tools/bench/       benchmark programs and bench.py: disassembly against objdump, decompiler scores; cputime.py: CPU seconds of two builds
tools/corpus/      corpus.py: real programs built and measured (finding functions, decompiling,
                   recompiling, running side by side); --msvc on Windows
tools/difftest/    difftest.py: a binary's functions and their recompiled decompiled code run side by
                   side in an emulator (Unicorn)
tools/diff/        score.py: how well `db diff` matches functions, against names or addresses
tools/inline/      inlined C++ library code (NEXT item 2): build_programs.sh, answer_key.py (from
                   DWARF's inlined subroutines), patterns.cc, match_anchors.py and match_facts.py
                   (the latter on `db facts --generic`)
tools/realworld/   container_gen.py, compress_gen.py, pagedb_gen.py and score.py: a test program's
                   file format worked out from the binary alone, a parser written and scored against
                   sealed samples
tools/review/      snap.sh (every fixture's output before against after a change), fuzz.py
                   (damaged binaries through every option, for panics)
```

Main dependencies:

- [`object`](https://crates.io/crates/object): file parsing.
- [`iced-x86`](https://crates.io/crates/iced-x86): x86 decoding and formatting.
- [`yaxpeax-arm`](https://crates.io/crates/yaxpeax-arm): AArch64 decoding.
- [`gimli`](https://crates.io/crates/gimli) and [`addr2line`](https://crates.io/crates/addr2line): DWARF.
- [`pdb2`](https://crates.io/crates/pdb2): PDB files, and
  [`msvc-demangler`](https://crates.io/crates/msvc-demangler): Microsoft C++ names.
- [`ureq`](https://crates.io/crates/ureq) (with rustls) and
  [`cab`](https://crates.io/crates/cab): downloads from symbol servers.
- `cpp_demangle` and `rustc-demangle`: name demangling.
- [`rusqlite`](https://crates.io/crates/rusqlite) (with bundled SQLite) and
  `sha2`: the project database.
- [`tiny_http`](https://crates.io/crates/tiny_http) and `serde_json`: the
  project viewer.

Everything except SQLite and the cryptography behind HTTPS (`ring`, used
by rustls) is pure Rust. Both are compiled from source, so no SQLite or
TLS library needs to be installed. The only requirement is a C compiler
(see [Building](#building)).

## Compiling test programs: compile-mcp

`tools/compile-mcp/compile_mcp.py` is a second MCP server, in Python (no
dependencies), that compiles C and C++ for an AI assistant: on Linux with
gcc, clang and cross compilers, on Windows with MSVC from a mounted EWDK
ISO or Visual Studio (x64, x86, ARM64, kernel drivers) and the compilers
inside WSL. It takes sources as text or compiles them in place from
folders it allows, C and C++ files each as their own language, links
earlier builds' libraries, and can copy its outputs out (with MSVC's
public PDB and the linker's map if asked). It can run on another machine
(`--host`, `--port`, a bearer token), and returns the compiler's messages
and the binaries, to add to a Kire project. See
[its README](../../tools/compile-mcp/README.md) for running it and connecting
Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex, Gemini CLI
and opencode.

## Tests

```sh
cargo test --release
```

`tests/fixtures` contains small ELF, PE and COFF binaries, together with the
reference output that GNU objdump 2.42 produced for them (the AArch64 and
MinGW builds of objdump for those files). Features that GNU objdump doesn't
have (`--strings`) are tested against reviewed snapshots instead. `tests/db.rs` builds
projects from small PE, Mach-O, ELF and archive fixtures, using `--sysroot`
so that the results don't depend on the libraries installed on the machine.
`tests/fixtures/README.md` explains how each fixture was built.
