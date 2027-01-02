# Measuring

How the program's output is checked, from one function to the whole
corpus. Every change to the decompiler is measured by at least one of
these before it is kept. What has to be installed for each:
[test-setup.md](test-setup.md).

## Against the source: `db check-decompiler`

For functions whose source is known (debug information, and the source
file found with `-I`), `decompile/compare.rs` ties the decompiled code
and the source together through the machine code: the line table gives
each instruction's source line, the decompiler each instruction's line of
C. That gives measures that don't need to understand C:

- **calls**: of the calls a source line names, how many the decompiled
  line names too;
- **order**: whether the decompiled lines go the same way as the source
  lines, instruction to instruction;
- **control flow**: the loops and conditionals each has, and the `goto`s
  the decompiled code needed (also against the binary's own control flow
  graph);
- **typed**: lines that say what they do in the program's types rather
  than as raw memory (no `*(int64_t*)&x`, no bytes of a variable by
  offset);
- **signature**: the parameters, result and their types against the
  debug information's prototype;
- **locals** (`locals`, not in the score): the stack variables the debug
  information describes, matched by their slot (the offset from the stack
  pointer on entry; clang's, placed from the stack pointer after the
  prologue, moved by where the analysis finds that): how many have a
  decompiled variable there, of the same type, of the same kind and size,
  named as the source names them. Locals kept in registers have no slot
  and aren't counted.
- **names at all** (`param_names_any`, `locals_named_any`, not in the
  score): the parameters, and the locals at a slot, given a name of
  their own rather than one made up (`a2`, `var_18`, a register's,
  `v5`), whatever the source calls them: without debug information the
  binary says nothing of most source names (Lua's `lua_State* L`), so a
  name that tells something (`path` for the source's `filename`) counts
  here and not in `param_names`. `KIRE_PARAM_DUMP=1` prints each
  parameter's and local's names, the source's and ours.

With `--external DUMP` another tool's decompiled code is scored the same
way (`tools/compare`); the corpus uses it for the stripped and
symbols-only copies: their decompiled code, written by `db export-dump`,
scored on the program with its debug information (the same addresses).

`--json` gives every function's measures. By default the decompiler
works here without the debug information's prototypes and types (they
are only what it is scored against; `--use-prototypes` gives them to
it), and `db/layouts.rs` scores the structs it recovers on its own
against the real ones: of the recovered members, those at a real member's offset; of
the real members, those found; widths and kinds; parameters given
another struct's layout (merged); real structs split over several
recovered ones.

## Recompiled: `db recompile`

`db/recompile.rs` compiles each function's decompiled code (as C that
compiles, `decompile/emit.rs`) with the compiler and options the binary
was built with (from its build facts: gcc or clang here, MSVC through a
compile server) and compares the machine code with the binary's,
instruction by instruction: a score of how alike they are, whether it
compiles at all, and why not (the errors grouped by kind).

## Side by side: `tools/difftest`

`tools/difftest/difftest.py` runs each function of the binary and its
recompiled code in an emulator (Unicorn; x86-64 ELF and PE, 32-bit x86 PE, RV64 and AArch64 ELF
and PE, 32-bit ARM ELF in Thumb and ARM state), with the same
arguments and the same memory, several times with different inputs, and
compares what they do: the result, the memory they write, the calls they
make and their arguments. A function agrees, differs, or gives no verdict
(it couldn't be run the same way twice: a fault the binary also has
after the same calls, an endless loop). The inputs are the same each time
(`--seed 1`), so that two runs compare; now and then `corpus.py --seed 2`
shows what agrees only on the usual ones. Library functions are stand-ins
that behave alike for both; values the binary never set aren't compared.
This is the strictest measure: the decompiled code does what the binary
does, on the inputs tried. `--jobs N` runs N functions at a time, each
process with its own emulator (a function's verdict doesn't depend on
the others: the same results as one at a time).

### Small random functions: `randprog.py`

`tools/difftest/randprog.py` writes small random C functions (sums and
products of mixed widths, tables of structs, branches and loops, values
kept on the stack over calls, structs passed and returned by value),
compiles them with gcc and clang, decompiles, compiles again and runs
both side by side: it finds wrong C of kinds no program at hand has.

    python3 tools/difftest/randprog.py --kire target/release/kire --seeds 1-20
    python3 tools/difftest/randprog.py --kire ... --seeds 7 --kind tables --keep DIR

`--compiler` takes a cross compiler too (`aarch64-linux-gnu-gcc`,
`arm-linux-gnueabihf-gcc`, `x86_64-w64-mingw32-gcc`): the functions run in
the emulator. `--shrink N` cuts the first N failing functions of each program down to
the lines that matter. A seed makes the same functions each time. It prints each function that
runs differently or whose C doesn't compile, with its source.

### The readable view, run too

The readable view (what `decompile` and the viewer show) is written for
people and isn't compiled; it may only differ from the C that compiles
in how it writes things, never in what they do. To check that: with
`KIRE_RECOMPILE_READABLE` set, `recompile` writes each function as the
readable view prints it, in the same units, and the functions whose
readable text compiles run side by side with the binary's like any
other. A function that agrees as C that compiles and differs as readable
text is one the readable view misleads about. (Set
`KIRE_GLOBAL_NAMES_OFF` with it: a global named `g_470bf0` in a unit of
its own is a variable of its own, not the binary's.)

    KIRE_RECOMPILE_READABLE=1 KIRE_GLOBAL_NAMES_OFF=1 kire db P recompile BIN --objects R
    python3 tools/difftest/difftest.py R --json R.json
    # then compare R.json with the C that compiles' verdicts by address

Some differences come from the units, not the readable view: a call of
a function nothing declares used as 32 bits outside a compare (the unit
declares it returning 64 bits), a sized global the unit declares as
bytes (`luaT_typenames_[a2 + 1]`). At change 537: Lua x86 (MSVC) 1,259
of the 1,459 that agree as C that compiles and compile as readable text
agree (0 differ), gcc's Lua x86-64 621 of 631 (1 differs: a unit's
undeclared call), 32-bit ARM Lua 563 of 572 (1: a unit's global).

## The corpus: `tools/corpus/corpus.py`

The corpus is real programs built from source: zlib, bzip2, Lua, SQLite,
tinyxml2, BusyBox, curl, xz, OpenSSL and SDL with gcc and clang (`-O2`, with
debug information), some also with MinGW and MSVC for x86, x64 and ARM64,
with gcc for AArch64 Linux (Lua) and for 32-bit ARM (Thumb and ARM
state) and MIPS (both byte orders) Linux (Lua, zlib, SQLite: compiled
and compared; 32-bit ARM's also run side by side, MIPS's not), with clang
for FreeBSD 14 on x86-64 (zlib, bzip2, Lua, SQLite, tinyxml2; when WSL
has `ld.lld` and FreeBSD's headers and libraries from its `base.txz` in
`FREEBSD_SYSROOT`, default `~/sysroots/freebsd-14.5-amd64`), and ripgrep in Rust. `corpus.py` builds them (in WSL on the laptop,
through the compile server's `corpus` task) and measures, per binary:

1. **functions found** in a stripped copy (`--functions`) against the
   symbols; each one missed sorted by why, as far as the binary shows
   (`missed_kinds`, since change 423): `inside` a function found (taken
   for part of it), `called` or `referenced` (the project with symbols
   says what calls it or takes its address), `in_file` (its address is in
   the stripped file: a table of pointers, a relocation, an export, a
   literal pool) or `unreferenced` (none of these: likely code nothing
   reaches, or reached in a way neither sees, such as 32-bit ARM's
   `ldr r1, [pc, #N]; add r1, pc`), with the unreferenced ones' names
   (`missed_unreferenced`); and since change 617 the ones found that the
   symbols don't name, by kind (`extra_kinds`): `stubs` (import stubs
   and start-up code in `.plt*`, `.init`, `.fini`, `.MIPS.stubs`:
   real code the symbols leave unnamed), `inside` (a false start within
   a named function), `between` (in an executable section but in no
   named function: unnamed code, or data taken for code; by section in
   `extra_between`), `not code` (outside the executable sections); and of
   those found at a symbol's address, `shorter` and `longer` (the size
   Kire gives against the symbol's: on 32-bit ARM `longer` is mostly a
   literal pool the symbol's size leaves out). headline.py's "functions
   found" line sums them;
2. **check-decompiler** against the sources, and the recovered structs;
3. **how the code reads**: lines per function, `goto`s and casts per 100
   lines, variables, flags left, `__asm`, constants and strings shown as
   such;
4. **recompiled** and compared;
5. **side by side** (difftest);
6. with `--stripped`, all of it again on copies without symbols or debug
   information (the decompiler's own prototypes and structs), and the
   **known constants** found in them against the symbols; with
   `--symbols-only`, on copies with only the debug information stripped.
   Every configuration since change 423 (before, gcc and clang on x86-64
   only; MIPS isn't run side by side); MSVC's binaries without their PDB
   (`--msvc --stripped`); each copy with its errors by kind
   (`error_kinds`) and each function's first error (`first_errors`).
   With `--readable-check` (change 548) the stripped copies' readable
   view is recompiled and run side by side too (`KIRE_RECOMPILE_READABLE`):
   of the functions whose compiled view agrees, those whose readable view
   differs (`readable_check`; headline.py's "readable view run side by
   side" line); each such function's two units are copied to
   `target/readable-differs/<copies>/<configuration>/<program>/` (`c/` and `r/`,
   with `differs.txt`) to read side by side. The corpus run took 2,835 s with it against 2,414 s
   without (c548).
   With `--solver` (change 602) the gcc and clang copies' functions that
   difftest gives no verdict for are asked of an SMT solver too (`kire db
   same --recompiled`, 20 s and 8 loop rounds each): `solver` per copy
   (asked, counts of same / differ / unknown / not handled, the functions
   it tells apart, the commonest reasons it can't), and headline.py's
   "the solver on N without a verdict" line.

`tools/corpus/headline.py result.json` gives the number that matters
most first: how many functions' decompiled C compiles, and how many of
those run side by side behave the same (per kind of copy). With an
older result too (`headline.py NEW OLD`), the two compared on the
functions both difftest samples hold (difftest runs at most 1,500 of a
binary's functions, chosen by a hash of the address: more functions
compiling moves others out, so the plain counts compare different
functions; since change 469). Since change 502 headline.py also gives the share by where the functions came
from, by the debug information: the program's own code, library code
linked in (the C library, the compiler's runtime: sources under a
toolchain's or the system's folders) and code the compiler made (MSVC's
funclets). The finish lines are for the program's own. Since change
510 the stripped copies' lines also count by Kire's own origins
(`kire db P origins`: without the debug information, as `export-c`
leaves code
out), and say how Kire's origins line up with the debug information's
(for each of the debug information's origins, how many functions Kire
takes for the program's, library code and the compiler's). The corpus
score (check-decompiler's) is lenient, structure rather than
correctness: it is for catching regressions.

**How much the C still reads like the machine code** (since change 516):
compiling and behaving the same is the floor; for the stripped copies
`tools/corpus/readability.py` counts, in each function's C, variables
named after registers (`rbx_2`, `x19`) or stack offsets (`var_20`),
memory read or written through a cast (`*(int32_t*)(p + 8)`), other
casts, `goto`s, bit-pattern helpers (`__bits_double`, `pair_`), unions
made of a stack slot and addresses from the image's start, for the
readable view (the project's cache, as the viewer shows it) and for the
C that compiles (recompile's units). headline.py gives them as marks per
100 lines for the program's own functions (lower reads more like
source), and, against an older result, on the functions both measured.
The two views' difference is what only C that compiles needs: it should
stay out of the readable view (`image` there is 0). (The readable view
counts every function, the C that compiles those recompile wrote a unit
for; a piece of a function laid out in pieces, which the readable view
shows whole, is counted once, with its function.) Comments and string
literals don't count; a register name is a variable's (MIPS's `a0`-`a3`
aren't counted, Kire's parameters being `a1`, `a2`). Alone:
`readability.py PROJECT.db BINARY`. At 516 (the cloud's stand-ins, the
readable view): gcc's Lua x86-64 52.8, MSVC's tinyxml2 x86 46.9, Lua
x86 48.6 (the C that compiles 53.5).

Results are compared with a saved baseline (`baseline.json`; `--save`
replaces it): which functions got better or worse, by how much. A cache
keeps each function's compiled and run results, so a run after a change
only recompiles and reruns the functions whose decompiled C changed.

`corpus.py --pairs` measures `db diff` on real release pairs: an older
release of a corpus program built the same way (zlib 1.3, Lua 5.4.6,
curl 8.9.1; and Lua 5.4.6 with the oldest gcc present against 5.4.7 with
the newest), names carried from it to the newer release stripped, scored
against the newer one's symbols (`tools/diff/score.py`): the sure pairs'
precision and recall, and all pairs'.

## The hold-out set

`corpus.py --holdout` builds and measures jq, zstd, nginx (C), jsoncpp
(C++ with exceptions and the standard library), each with gcc and clang
and with gcc for AArch64, and fd (Rust) the same way, with its own
baseline (`holdout.json`). `headline.py --only arm64` (`--not arm64`)
gives one processor's numbers, `--only jsoncpp` one program's. On
Windows `corpus.py --msvc --holdout` measures jsoncpp built by MSVC for
x64, x86 and ARM64 (`target/holdout-msvc-result.json`). These
programs are only measured: their code is never looked at while fixing
the decompiler, so a change that only helps the corpus shows as a gap
between the two.

When a batch makes the hold-out worse, `--switch NAME` (again for more)
runs it with a change's switch on (each change has one, in
[switches.md](switches.md)): the run whose loss goes away names the
change, without looking at the hold-out's code.

## Lua bytecode and WebAssembly: `tools/corpus/bytecode.py`

The Lua decompiler is measured on Lua's own test suite (`testes/` of
Lua 5.4.7 and 5.3.6, from Lua's repository): each test file compiled
with that version's `luac`, with its debug information and stripped
(`-s`), and checked three ways:

- **functions parse**: each function of the chunk decompiled on its own
  (`kire --decompile=ADDRESS`) and given to `luac -p`;
- **files parse**: the whole chunk decompiled, given to `luac -p`;
- **run**: the decompiled file run with that version's `lua` in a copy
  of `testes/`, against the original bytecode run the same way. The tests
  check themselves with `assert`, so a run that ends without an error is
  "the same"; a file whose original fails here (some need Lua's C test
  library, or the debug information `-s` takes away) gives no verdict.
  The decompiled file runs three times (`--runs`), each run must pass:
  some tests draw random numbers, and math.lua's `goto doagain` written
  as an empty `while` loop ran for ever with one draw in nine.

A decompiler that drops a condition (`assert(true)`) passes more
asserts, not fewer, so "the same" is the weakest of the three; the
errors are listed by kind to show what to fix. It needs `lua5.3`,
`lua5.4` and their `luac`s (docs/test-setup.md) and runs Lua's tests in
Lua's own VM, on Linux.

**Random programs: `tools/corpus/luafuzz.py`.** Lua's tests check Lua,
not a decompiler: they hold few of the shapes that go wrong. This writes
random programs (ifs, loops, closures, `goto`, `and`/`or` over calls that
print), compiles them for Lua 5.1 to 5.4 and LuaJIT with and without
names, decompiles, and compares what both print.

    tools/corpus/luafuzz.py --setup            # once: builds the five Luas
    tools/corpus/luafuzz.py                    # seeds 1-100, all versions
    tools/corpus/luafuzz.py --versions 5.4 --shrink 3   # cut down to the lines that matter
    tools/corpus/luafuzz.py --cases            # small programs, one per fault met
    tools/corpus/luafuzz.py --files DIR        # real .lua files: do they load again

A seed is the same program each time. On Linux or in WSL; `--setup`
needs git, gcc and make.

WebAssembly (`--what wasm`): zlib's `minigzip`, bzip2, lz4's command
line program and Lua's interpreter (`onelua.c`; WASI has no `setjmp`,
so a stand-in aborts on a Lua error) built with clang for WASI (`--target=wasm32-wasi -O2 -g`, Ubuntu's `wasi-libc`),
each function decompiled on its own and compiled as C for the same
target (`clang -fsyntax-only`), after the module's own declarations as
Kire writes them (its imports, globals, helpers and fixed addresses)
and a prototype of each of its functions. Then the whole module's C is
built again as a module (clang for WASI, its own memory placed above the
original's, which gets the original's data before it starts) and run
against the original (wasmtime for Python, with a fuel limit): each
compressor compresses a file twice and decompresses the result, Lua
runs `tools/corpus/wasm-input.lua` (floats, strings, tables,
metatables), and the two must give the same exit code and the same
bytes.

`tools/corpus/corpus.py --bytecode` runs it with the corpus's own
settings (its `kire`, `--spare-cores`, `--only`, `--switch`), its
sources and builds in `OUT/bytecode`, and every file's results in
`target/bytecode-result.json`; that is how the corpus task in WSL
runs it (`corpus ["--bytecode","--spare-cores","12"]`).

## Smaller tools

- `tools/diff/score.py`: `db diff` between two builds scored against
  their symbols (sure pairs' precision, how many functions are paired).
- `tools/bench/bench.py`: how long the main commands take, against a
  baseline.
- `tools/bench/cputime.py`: the per-batch timing measure: CPU seconds
  (user + system) of `db add` for two or more builds (or one build with
  and without a switch), run in turn round after round on files you
  name, with each build's median and total against the first. Quiet
  machine, interleaved runs: a shared machine's times move by several
  percent with other jobs.
- The tests (`cargo test`): fixtures built from small C, C++ and
  assembly files (`tests/fixtures/src`, each listed in
  `tests/fixtures/README.md`), one test per behaviour (`tests/db.rs`,
  `tests/serve.rs`, and unit tests in the modules), and objdump's options
  compared with GNU objdump 2.42's output on the cases in
  `tests/fixtures/cases.txt` (`tests/compare.rs`).

## How a change is measured

Per change: the programs and measures it can reach (a decompiler change:
check-decompiler and side by side on the binaries where it matters, with
the cache). Per batch of changes: the whole corpus with `--stripped`, the
hold-out set now and then, and the demo project rebuilt. docs/status.md has
the latest figures.
