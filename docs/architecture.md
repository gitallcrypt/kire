# Architecture

How a file goes through the program, and where each piece of code sits.
The data structures named here are described in [data.md](data.md), and
how what is learnt about one function reaches others in
[propagation.md](propagation.md).

## The three ways in

```
                      ┌──────────────── kire FILE [options] ────────────────┐
 file ──► model::Obj ─┤  headers, symbols, relocs, disassembly, strings, types,  │──► text
                      │  functions, build, exceptions, decompiled C / C# / Java / Lua / Python / WASM │
                      └──────────────────────────────────────────────────────────┘
                      ┌──────────────── kire db PROJECT add FILE ───────────┐
 file ──► model::Obj ─┤  db::extract::extract  ──►  Facts  ──►  SQLite tables     │
                      │  then db::link (dependencies, imports), db::analysis      │
                      │  (signatures, behaviour tags)                             │
                      └──────────────────────────────────────────────────────────┘
                      ┌──── db PROJECT serve / mcp / functions / check-decompiler ┐
 project ────────────►│  queries on the tables; the file read again from disk    │──► page, JSON,
                      │  for disassembly and decompiled code, with the stored    │    MCP tools, text
                      │  analysis and what people added                          │
                      └──────────────────────────────────────────────────────────┘
```

`main.rs` parses the command line. Without `db`, each option prints one
view of one file, as objdump does. With `db PROJECT`, `db/mod.rs`
dispatches to the project's subcommands.

## Reading a file

`model.rs` turns the `object` crate's view of a file into `model::Obj`: a
list of sections with BFD-style flags (what objdump prints), the format
and architecture names, and the raw bytes. Everything else reads `Obj`.

| Module | What it reads |
|---|---|
| `headers.rs` | `-f`, `-h`, `-s`: file and section headers, contents |
| `private.rs` | `-p`: the format's own headers (PE optional header, data directories, ELF program headers and dynamic section, Mach-O load commands) |
| `symbols.rs` | `-t`, `-T`: symbol tables, versions, demangling; the address-to-symbol map the disassembler uses |
| `relocs.rs` | `-r`, `-R`: relocations, and relocations shown inline in disassembly |
| `lines.rs` | DWARF line tables for `-l` and `-S` |
| `disasm/` | `-d`, `-D`: x86, x86-64 and 16-bit `i8086` with iced-x86 (AT&T or Intel syntax), AArch64 and 32-bit ARM/Thumb with yaxpeax-arm, MIPS from `isa/mips.isa`, laid out like GNU objdump |
| `strings/` | `--strings`: a raw scan (`scan.rs`), structured strings of PE files (`pe.rs`: resources, .NET heaps, import names), and what refers to each (`xrefs.rs`: instructions computing the address, pointers in data, relocations) |
| `debuginfo.rs`, `symsrv.rs` | Separate debug files: PDBs (from a symbol path or server, as WinDbg reads `_NT_SYMBOL_PATH`), ELF `.debug` files by build ID or debuglink, `.dSYM` bundles; each used only when it belongs to the binary |
| `types/` | `--types`: classes, structs, unions, enums and typedefs from DWARF (`dwarf.rs`), PDB type records (`pdb.rs`) and C++ RTTI (`rtti.rs`), printed as C++ declarations with their layout (`cpp.rs`) |
| `langmeta/` | `--lang`: Go's function table and build information (`go.rs`), Rust's crates from panic paths (`rust.rs`), Objective-C's classes and methods (`objc.rs`) |
| `build.rs` | `--build`: the compiler, its options, the linker and its hardening, the C runtime, each fact certain (recorded) or probable (inferred from the code) |
| `eh.rs` | `--exceptions`: what code is protected and by what (Windows scope tables and C++ `FuncInfo`, ELF `.gcc_except_table` and its landing pads) |
| `pointers.rs` | Pointers stored in data (tables of functions, `.init_array`): functions reached only that way |
| `functions.rs` | `--functions`: functions from every source (symbols, debug files, exports, unwind tables, function starts, stubs, vtables, language metadata, direct calls followed, addresses taken in code and stored in data), with the calls between them |
| `sigs.rs`, `sigsets/` | Code signatures: a function's code hashed with what depends on where it was linked masked out, to name library code in stripped binaries (`--match`, `--write-signatures`); the signature sets kept in the repository |
| `consts.rs` | Known constants (AES's tables, SHA-2's numbers, CRC tables, the base64 alphabet) found in data and immediates, and the functions that use them; the constants themselves in `consts.txt` (built in, read by its parser at the first use) |
| `dataview.rs` | A binary's data split into rows (pointers, import slots, strings, table entries), with names and references, for the viewer and `db data` |
| `cheaders/` | A C preprocessor (`cpp.rs`) and declaration reader, for header files a project adds |
| `hmap.rs`, `util.rs` | Hash maps whose order is the same every run (so output doesn't change from run to run); small helpers |

## The decompiler

`decompile/` turns one native function's machine code into C (compilable C, or readable C with light C++ touches such as demangled names and `try`/`catch` for C++ binaries), while `dotnet/`, `jvm/`, `lua/`, `wasm/`, and `pyc/` handle `.NET` (C#), Java/JVM (`.class`/`.jar`), Lua 5.1–5.4 (`.luac`), WebAssembly (`.wasm`), and Python 3.8–3.13 (`.pyc`) respectively. The native entries are
`decompile::decompile` (one function) and `decompile::analyze_binary`
(the whole-program analysis, run once per binary when it is added).

### One function

```
code ──► discover ──► lift ──► passes ──► split ──► structure ──► print ──► C text
        (x86.rs,     (ir.rs   (passes.rs, (split.rs) (structure.rs) (print/*,  + line map
         arm64.rs,    statements) ssa.rs,                         typing.rs)
         arm32.rs,             simplify.rs, arith.rs, built.rs)
         mips.rs)
```

1. **Discover and lift** (`x86.rs`, `arm64.rs`, `arm32.rs`, `mips.rs`): the code is followed
   from the start through every branch, jump tables decoded (with their
   size worked out, or given by the user), and each instruction lifted to
   a few statements (`ir.rs`): assignments to registers, stores, calls,
   branches. An instruction the lifter doesn't know becomes an `__asm`
   statement: nothing is dropped. `lift.rs` cuts the statements into
   blocks the same way for both.
2. **Prepare** (`prepare.rs::prepare_with`): exception landing pads and
   handlers attached, Go's stack check and the stack protector's canary
   recognised, constants read from read-only data.
3. **Passes** (`passes.rs` and `passes/`, in the order `final_ir` runs them):
   - `stack`: the stack pointer tracked, stack slots become variables
     (`var_18`), the frame setup goes away;
   - `call_args`, `params`, `returns_with`: the calling convention
     (System V, Win64, cdecl/stdcall/fastcall/thiscall, AAPCS64, Go's)
     gives each call its arguments, the function its parameters and its
     result, using the callees' summaries and prototypes;
   - `spills`, `propagate`: values substituted into their uses, flags
     into comparisons (`simplify.rs`), what nothing reads removed; SSA
     (`ssa.rs`) gives each use its definition across blocks;
   - `built::rewrite`: strings built by stores (`mov qword [rdi],
     0x6f6c6c6568`) shown as the `strcpy` they stand for;
   - `narrow_params`, `fold_branches`, `merge_conditions`;
   - `arith::rewrite`: divisions and remainders by constants that
     compilers write as multiplications by a reciprocal;
   - `split::variables`: a register holding unrelated values becomes one
     variable per value (`rax`, `rax_2`), each with its own type.
4. **Structure** (`structure.rs`): blocks and branches into `if`/`else`,
   `while`, `do`/`while`, `for`, `switch`, `break`, `continue`, and
   `goto` where nothing fits.
5. **Print** (`print/`: `vars.rs` the variables, their names and types,
   `exprs.rs` and `calls.rs` the expressions, `stmts.rs` the statements
   and the tree; with `typing.rs`, `ctypes.rs`, `proto.rs`): C text
   with types (`p->next->value` through a typed pointer), a header
   comment saying what the decompiler did or couldn't, and a map from
   each instruction's address to the line it ended up on (the viewer
   uses it to tie the disassembly and the C together).

`emit.rs` puts decompiled functions into a C file that compiles (the
types, the globals and the callees' prototypes they use declared first),
for `--compilable`, `db export-c`, `db recompile` and side-by-side runs;
`neon.rs` defines AArch64 vector intrinsics for it. `consts.rs` (in
`decompile/`) gives symbolic constants for library calls' arguments
(`O_WRONLY | O_CREAT`). `compare.rs` scores decompiled code against the
source (see [measuring.md](measuring.md)). `recover.rs` declares a struct
for one pointer from the offsets one function uses (`db struct`).

### The whole program

`analysis.rs` works out a `Summary` of every function (what it takes,
changes and returns, whether it returns, its parameters' types), callees
before callers, in parallel, and keeps each function's facts (calls,
results read, what it passes, what it does through its pointers);
`structs.rs` then joins the pointers that meet across the program into
recovered structs. [propagation.md](propagation.md) explains both.

## The project

`db/` keeps a project in one SQLite file (the schema is
`db/schema.sql`; [data.md](data.md) lists the tables).

**Adding a binary** (`db/mod.rs`): `extract.rs` gathers everything about
the file into `Facts` (metadata, sections, dependencies, symbols,
imports, strings, functions and calls, types, build facts, language
metadata, the whole-program analysis, known constants), and
`store_functions` and its siblings write the rows. Unless `--no-deps`,
the libraries it needs are found the way the platform's loader would
(`resolve.rs`) and added too. Then, every time the project changes:

- `link.rs` links each dependency to the library's row and each import
  to the export that provides it (PE by name or ordinal following
  forwarders, Mach-O's two-level namespace, ELF's breadth-first search);
- `analysis.rs` names functions without a name after functions elsewhere
  in the project with the same code (signatures), and computes behaviour
  tags (`network`, `file-write`, `crypto`, ...) from the APIs functions
  call and the known constants they use, up the call graph.

**Querying** (`query.rs`, `funcs.rs`, `callgraph.rs`, `data.rs`,
`goto.rs`): listings, dependency trees, symbols, strings, functions and
calls across binaries, the call graph, a binary's data, an address as a
crash report gives it.

**The decompiler in a project**: disassembly and decompiled code are made
when asked for, by reading the file again from its path (checked by its
SHA-256; not there, the same file under the project's folder by the
end of its path, for a project copied to another computer with its
binaries beside it; else the copy the project keeps, `store.rs`) with
the stored analysis applied, plus what people told the
decompiler (`decls.rs`: declarations, prototypes, variables; `headers.rs`:
header files) and gave (`notes.rs`: names, comments, bookmarks). A change
to what the decompiler is told is recorded in `analysis_pending` and
worked through by `pending.rs`, which runs the analysis again only for
the functions it concerns. What is worked out is kept (`store.rs`, `code_cache`), stamped
with the program and the project's generation, which triggers on the
tables that change what the decompiler shows move on.

**Comparing**: `diff.rs` compares two binaries function by function (by
name, code, strings, fingerprints, then outwards through calls), carries
names over from sure pairs, and puts two functions' code side by side; `check.rs` and `layouts.rs` score the
decompiler against the source; `recompile.rs` recompiles decompiled
functions and compares the machine code; `compile.rs` is the viewer's
Compiler tab (source compiled on a compile server).

**Serving**: `serve.rs` is a local web server: the page (`db/web/`:
`index.html`, `app.js`, `app.css`, embedded in the binary) and a JSON API
under `/api/`. GET requests use read-only connections; changes (names,
comments, bookmarks, prototypes, adding binaries) are POST, PUT and
DELETE. `mcp.rs` serves the same queries and changes as MCP tools over
stdin and stdout (`db mcp`) and over HTTP at the web server's `/mcp`
(`http_message`, beside the page, with a token beyond loopback), and
`mcp_setup.rs` registers the stdio server with AI apps.
Every view the page has, the API has, and the MCP server's tools are the
API's.

## Tools outside `src/`

| Tool | What it is |
|---|---|
| `tools/corpus/corpus.py` | Builds the corpus (and the hold-out set) from source with each compiler and measures everything; [measuring.md](measuring.md) |
| `tools/difftest/difftest.py` | Runs a binary's functions and their recompiled code side by side in an emulator (Unicorn) |
| `tools/compile-mcp/` | A compile server (MCP over stdio or HTTP) with gcc, clang and MSVC, and named tasks (build, test, corpus, demo) for another machine |
| `tools/diff/score.py` | Scores `db diff` against the symbols of two builds |
| `tools/bench/` | Speed measurements |
| `tools/demo/regen.py` | Rebuilds the demo project |
| `tools/gen-sigsets.sh`, `gen-stdcall-table.sh` | Regenerate the signature sets and the table of Windows APIs' argument sizes |

## Every source module

For finding one's way: each file of `src/` and where it is described
above.

| Module | Section |
|---|---|
| `main.rs` | The three ways in |
| `model.rs`, `headers.rs`, `private.rs`, `symbols.rs`, `relocs.rs`, `lines.rs`, `disasm/*` | Reading a file |
| `lx.rs`, `lx_ordinals.rs`, `ne.rs`, `mz.rs`, `packing.rs`, `rar.rs`, `sfx.rs`, `unpack.rs`, `dumps.rs` | Containers, packers, SFX overlays, dumps |
| `dotnet/*` (ECMA-335 metadata, CIL disasm, C# decompiler, lowerings, deobfuscator, Portable PDB, Single-File bundle) | `.NET` / C# |
| `jvm/*` (`.class` parser, `.jar` extraction, bytecode disasm, Java decompiler, `.zip` source export) | Java / JVM |
| `lua/*` (Lua 5.1–5.4 `.luac` parser, bytecode disasm, Lua decompiler) | Lua |
| `wasm/*` (`.wasm` binary parser, WAT disasm, structured C-like decompiler) | WebAssembly |
| `pyc/*` (CPython 3.8–3.13 PEP 552 header & marshal parser, `dis`-style disasm, Python decompiler) | Python |
| `firmware/*` (raw blobs, uImage, FIT/FDT, TRX, vendor headers, SquashFS, CPIO, JFFS2, UBI, LZMA, RTOS symbols) | Embedded firmware |
| `asm.rs`, `isa_asm.rs`, `objlink.rs`, `runcode.rs` | Built-in multi-arch assembler & standalone `run` |
| `strings/*`, `debuginfo.rs`, `symsrv.rs`, `types/*`, `langmeta/*`, `build.rs`, `eh.rs` | Reading a file |
| `pointers.rs`, `functions.rs`, `sigs.rs`, `consts.rs`, `dataview.rs`, `cheaders/*`, `hmap.rs`, `util.rs`, `switches.rs`, `progress.rs` | Reading a file |
| `codesign/*` (DER, CMS and X.509, SHA-1 and RSA checking) | Reading a file: code signatures |
| `decompile/mod.rs` (the order of the work: `decompile`, `final_ir`), `context.rs` (what is known of the binary, `Ctx`), `prepare.rs`, `summary.rs`, `hints.rs`, `variables.rs`, `exceptions.rs`, `checks.rs`, `chunks.rs`, `go.rs`, `names.rs`, `origins.rs`, `unit.rs` (C that compiles), `x86.rs`, `arm64.rs`, `arm32.rs`, `mips.rs`, `lift.rs`, `ir.rs`, `passes.rs` and `passes/*` (`frame`, `calls`, `params`, `returns`, `summary`, `propagate`, `conditions`, `param_types`, `patterns`), `ssa.rs`, `simplify.rs`, `arith.rs`, `built.rs`, `split.rs`, `structure.rs`, `print/*`, `typing.rs`, `ctypes.rs`, `proto.rs`, `emit.rs`, `neon.rs`, `neon_crypto.rs`, `sse_emu.rs`, `consts.rs`, `compare.rs`, `recover.rs` | The decompiler: one function |
| `decompile/emulate.rs`, `vmir.rs`, `looked_up.rs`, `unflatten.rs`, `decoders.rs`, `dialogs.rs`, `dispatch.rs`, `chains.rs`, `implied.rs`, `pairs.rs`, `same.rs`, `cfg.rs` | Emulator, devirtualisation, deobfuscation, equivalence |
| `decompile/analysis.rs`, `decompile/structs.rs` | The decompiler: the whole program |
| `db/mod.rs`, `extract.rs`, `resolve.rs`, `link.rs`, `analysis.rs`, `libpaths.rs`, `projects.rs`, `jobs.rs` | The project: adding & management |
| `db/query.rs`, `funcs.rs`, `callgraph.rs`, `data.rs`, `goto.rs`, `grep.rs`, `events.rs`, `filebytes.rs`, `code.rs`, `consts.rs`, `coverage.rs`, `guess.rs` | The project: querying & overlays |
| `db/decls.rs`, `headers.rs`, `notes.rs`, `pending.rs`, `store.rs`, `kept.rs`, `sync.rs`, `yara.rs` | The project: decompiler state, annotations sync, YARA |
| `db/diff.rs`, `check.rs`, `layouts.rs`, `recompile.rs`, `compile.rs`, `asmfile.rs`, `same.rs`, `decompile/fingerprint.rs` | The project: comparing & equivalence |
| `db/run.rs`, `external.rs`, `debug.rs`, `debug_windbg.rs`, `debug_facts.rs` | The project: emulator & live debugger |
| `db/serve.rs`, `mcp.rs`, `mcp_setup.rs`, `web/*` | The project: serving |
