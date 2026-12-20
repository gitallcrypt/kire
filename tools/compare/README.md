# Comparing Kire with IDA and Ghidra

The NEXT item "Against IDA and Ghidra": three programs you pick and keep
apart (nothing in Kire is tuned on them; only their measures are
looked at, as with the hold-out set), each in three copies, run through
IDA, Ghidra and Kire, and scored the same way:

- **functions found**: against the debug build's DWARF (start addresses,
  and how far each tool's function ends agree);
- **decompiled code compiling**: each function's C compiled with the
  compiler and options the program was built with (C++ programs'
  decompiled code too, as C), with the header each
  tool's C needs (IDA's `defs.h` and local types, Ghidra's data types);
- **agreeing side by side**: the compiled functions run against the
  binary's own in tools/difftest (same inputs; result, calls and memory
  written compared), where they can be run;
- the same two **in DecompileBench's columns** (re-compiles, behaves the
  same, over *all* the functions: a failure to decompile or compile
  counts against), which puts the three beside the paper's Hex-Rays 58%
  / 42% and Ghidra 41% / 28% (its programs, not these: a placement, not
  a ranking);
- **control flow** (SAILR's measures): `goto`s per function and per 100
  lines, those beyond the source's own `goto`s (`+goto/f`: SAILR counts
  only those, as a decompiler should keep the source's), and the edit
  distance between each function's control-flow graph and its
  source's, so that fewer gotos can't hide a shape further from the
  source;
- **names and types against the debug information**: parameters' and
  locals' names (parameters by position, locals by stack slot or
  register where the tools say), and parameter and return types against
  the DWARF or PDB prototypes, as a type distance (exact, same kind and
  size, wrong), for the symbols-only and stripped copies (in the debug
  copy all three just read them);
- **readability by a judge**: blind pairwise preference between the
  three tools' code for a sample of functions, by a language model
  against the source (DecompileBench's Elo over its criteria), reported
  beside the measures above, never alone;
- time taken, and the decompilers' failures.

What you run is here; the scoring runs in the cloud workspace on what
you send back.

## Building the programs

**One build with debug information, three copies made from it.** Build
each program once with `-g`, then `variants.sh` makes the other two by
stripping:

| copy | made by | what a decompiler gets |
|---|---|---|
| `prog.debug` | the build (`-O2 -g`) | symbols and DWARF: names, types, prototypes |
| `prog` | `strip --strip-debug` | symbols only: names, no types |
| `prog.stripped` | `strip --strip-all` | nothing but the code |

Stripping only drops sections, so the code is byte for byte the same in
all three and every function is at the same address in each (the script
checks `.text`). That keeps the scoring simple: a function is matched
across the copies and the tools by its address, and the debug copy's
DWARF is the answer key for all three (which functions exist, where they
end, their real prototypes). Building three times instead (with and
without `-g`) can move code and makes that matching guesswork.

How to build:

- **C and C++ both.** The decompilers all write C-like code for either;
  for C++ the comparison also shows classes, virtual calls, `this`,
  templates and exceptions, and the compile-and-run score still works
  (the corpus's tinyxml2 is C++: Kire's code for it runs side by
  side, 99% agreeing). Names like `Foo::bar<int>` are made into C
  identifiers when the C is compiled, the same for every tool.
- **Linux x86-64 ELF, in WSL** (gcc or clang): everything is scored,
  side by side included. Then `variants.sh`.
- **Windows, MinGW-w64** (`x86_64-w64-mingw32-gcc`/`g++`, PE with
  DWARF): everything is scored too; difftest runs MinGW's PE. Then
  `variants.sh` (it handles PE).
- **Windows, MSVC** (PE with a PDB): the copies come from one link that
  writes both the full PDB and one with public symbols only (`link ...
  /DEBUG /PDBSTRIPPED:prog.public.pdb`), and `variants_msvc.ps1` puts
  them in three folders (the same `.exe` beside the full PDB, the public
  one, none). Functions found and decompiled code compiling are scored
  (with MSVC through the compile server); running MSVC-compiled code
  side by side is new for difftest (the corpus doesn't do it yet), so
  that part may come later than the rest. This is the build for
  telling whether IDA does better than Ghidra on Windows.
- **The same program built more than one way** makes the cleanest A/B:
  one source, gcc (or clang) on Linux and MSVC on Windows, so a
  difference between the tools isn't a difference between programs.
- **Optimised, with debug information**: `-O2 -g` (gcc, clang, MinGW);
  `/O2 /Zi` and `/DEBUG /INCREMENTAL:NO` for MSVC (incremental linking
  adds jump thunks). The usual defaults otherwise (stack protector, PIE,
  `/GS` are fine). No `-march=native` or `/arch:AVX512` (vector
  instructions the emulator may not run), no LTO or `/GL` (code moved
  across files muddles what the debug information says).
- **The C library linked dynamically** (gcc's default; MSVC `/MD`): a
  static one would make the C library most of what is compared.
- Not one of the corpus's or hold-out's programs (zlib, bzip2, Lua,
  SQLite, tinyxml2, BusyBox, curl, OpenSSL, SDL, ripgrep, jq, zstd,
  nginx, fd). Some hundreds to a few thousand functions each is plenty.
- **Keep each program's source tree and the exact build command**:
  difftest compiles the decompiled C with the same compiler and options
  (DWARF records them, `variants.sh` copies them into `prog.json`; for
  MSVC give the command), and Kire's own source-likeness score
  reads the source.

Then, per program, in WSL (ELF, MinGW):

```sh
sh tools/compare/variants.sh path/to/built/prog /mnt/d/cmp/bins "the build command"
```

which writes `prog.debug`, `prog`, `prog.stripped` and `prog.json`
(SHA-256s, compiler and options, the build command) to the folder; and
for MSVC, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File variants_msvc.ps1 -Exe build\prog.exe -Pdb build\prog.pdb -PublicPdb build\prog.public.pdb -Out D:\cmp\bins\prog-msvc -Build "the build command"
```

which writes `debug\`, `normal\` and `stripped\` (each with
`prog.exe`, the first two with their `prog.pdb`) and `prog.exe.json`.

## Running IDA and Ghidra

From PowerShell, on the folder of binaries (subfolders included: the
MSVC copies' folders; dumps are named after the path, `prog-msvc-debug-
prog.exe.ida.jsonl`). Keep the output folders outside it. Both skip
binaries already dumped, so they can be started again after a stop.

```powershell
cd D:\projects\decompile\tools\compare
powershell -ExecutionPolicy Bypass -File run_ida.ps1 -Ida "C:\Program Files\IDA Professional 9.1\idat.exe" -In D:\cmp\bins -Out D:\cmp\ida
powershell -ExecutionPolicy Bypass -File run_ghidra.ps1 -Ghidra C:\ghidra_11.4_PUBLIC -In D:\cmp\bins -Out D:\cmp\ghidra
```

(IDA 8 and older: `idat64.exe`. Ghidra: the folder with `support\`.)

Before IDA: **switch off Lumina's automatic use** in IDA (Options,
General, Lumina). Lumina is Hex-Rays' online server of function names
and prototypes, which would hand IDA what the binary doesn't have. The
setting is IDA's own, so `idat.exe` keeps it too. `run_ida.ps1` checks
each log and stops when Lumina gave anything (`-AllowLumina`: only says
so). It also hides, for each run, the PDB a Windows binary names where it
was built (IDA loads that one first, so every MSVC copy got the full
PDB): each copy then gets its own folder's (`-KeepBuildPdb`: not).
`-Force` dumps again binaries already done.

- **IDA** (`dump_ida.py`, IDAPython, IDA 7.7 or later): auto-analysis,
  (with the PDB beside an `.exe`, which IDA finds by itself), then each
  function's chunks, name, flags (library, thunk, no return), the
  decompiled variables (names, types, where they live),
  prototype and Hex-Rays output (or its failure), every name (with the
  C declaration of the data or import there, and the data the C names
  that has only an address name, `dword_4040`), the local types as C
  (`prog.ida.types.h`) and a copy of IDA's `defs.h` if the SDK is
  installed (`ida-defs.h`; not needed: `ida-types.h` here does its job,
  and it stays out of the repository).
- **Ghidra** (`DumpGhidra.java`, a headless post-script, Ghidra 10 or
  later): default auto-analysis (DWARF for the debug copy; the PDB
  beside an `.exe`: the dump says whether it was loaded),
  then each function's address ranges, name, flags, prototype, calling
  convention, decompiled C, its variables and the globals it names with
  their types (120 seconds per function at most: `-Timeout`), every
  label (with the C declaration of the data there), and its data types
  as C (`prog.ghidra.types.h`).

Each tool's default analysis options, nothing tuned. To look at the
results before sending them:

```powershell
python check_dumps.py D:\cmp\ida D:\cmp\ghidra
```

prints, per dump, the functions, how many decompiled, the commonest
errors, the time, whether the run finished, and how many functions
still have address names (`sub_`, `FUN_`): nearly all of them in a
stripped copy, few in the others, else the symbols or the PDB weren't
read. For IDA it also reads the log: the PDB loaded (flagged when a
stripped copy got one or it isn't the copy's own) and anything Lumina
gave (flagged).

## What to send back

The `bins` folder (the binaries, PDBs and `.json` files), the
`*.jsonl`, `*.types.h` and `ida-defs.h` files from the IDA and Ghidra
folders (not the `.i64` databases or Ghidra projects), and each
program's source tree. In the cloud they go in a folder of their own
outside the corpus; Kire is run on the same binaries there,
and the three tools are scored side by side into one written
comparison.

## How the dumps are scored

All of it at once, in the cloud workspace, on the folder sent back:

```
python3 tools/compare/score.py --cmp DIR --src SRC --progs lua=lua,minigzip.exe=zlib
```

runs Kire on the same copies, scores the three tools' dumps as
below and prints a table per program (`DIR/work/score.json` has every
number): functions found (a `.cold` part inside its parent's ranges
counts), ends that agree, decompiled, the check measures, compiled and
run side by side, seconds. To compile IDA's and Ghidra's C it builds a
preamble per dump: `ida-types.h` or `ghidra-types.h` (their types and
helpers: `_DWORD`, `LODWORD`, `__ROL4__`, `CONCAT44`, `SUB84`...), the
tool's own types header (IDA's made C: a typedef for each struct tag,
`KOption::Knop` as `Knop`, nested types one name; Ghidra's `.conflict`
names one identifier), a declaration of each function from its C's
first line and of each global its C names (the dump's declaration,
else what its address name says: `dword_`, `off_`, `PTR_`...). The
declarations in an order C accepts; any that still doesn't compile is
left out and counted (`preamble.left_out`). Dumps from before
2026-11-05 have no declarations for named globals or imports: their C
that names one doesn't compile (dump again for the full count).

Each tool's C is scored against the debug copy's DWARF and source, the
same way the corpus scores Kire's own:

```
kire db prog.debug.db check-decompiler prog.debug --json -I SRC \
    --external prog.stripped.ida.jsonl
kire db prog.debug.db recompile prog.debug --external prog.ida.jsonl \
    --preamble ida-types.h
kire db prog.db export-dump prog -o prog.kire.jsonl
```

`--external` reads a dump in this format and moves its addresses onto
the project's (by the dump's image base, if that lands more functions
on known starts). check-decompiler then measures each function's C
instead of Kire's: control flow, gotos, the graph's edit distance
to the source's, constants, strings, parameter and return types against
the DWARF prototype (IDA's `__int64`, `_DWORD`, `__fastcall` and
Ghidra's `undefined8`, `uint`, `ulong` read as their kinds and sizes).
What another tool's C can't give is left out, not counted as zero:
statement order (needs line addresses) and calls (needs Kire's
call analysis). `recompile --external` compiles each function's C with
the preamble and runs it side by side with the original. `export-dump`
writes Kire's own output in the same format, so all three go
through the same path; for Kire that path gives the same numbers
as the ordinary one.

**Windows programs** (`bins/prog/{debug,normal,stripped}/x.exe`, each
copy with its PDB, and `bins/prog/x.exe.json`): found by their folder,
dumps named `prog-debug-x.exe.ida.jsonl` and so on. Without MSVC here,
every tool's C for an MSVC program is compiled with **clang for the
MSVC ABI** (`KIRE_MSVC_AS_CLANG`: `clang --target=x86_64-pc-windows-msvc
-fms-extensions -fms-compatibility -O2`, MSVC's warnings left warnings)
and run side by side as the others: one compiler for the three tools,
as DecompileBench compiles everything with one; the recompile score
(likeness to the binary's instructions) then compares clang's code with
MSVC's and says less. The preambles are checked with the same clang,
after the standard headers the unit includes (a type a tool's header
declares again, Ghidra's `typedef short wchar_t;`, is left out).

**Time**: each tool's analysis (IDA's `analysis_seconds` in its dump,
Ghidra's headless `Total Time` from its log, Kire's `db add`) and
its decompiling, both in `score.json`; `secs` in the table is the sum.

## Readability by a judge

```
python3 tools/compare/judge.py prepare --cmp DIR [--per-prog 30]
ANTHROPIC_API_KEY=... python3 tools/compare/judge.py run --cmp DIR
python3 tools/compare/judge.py elo --cmp DIR
```

As DecompileBench: blind pairwise comparisons by a language model of the
three tools' C for the same function, against its source, over criteria
(control flow, names, types, literals, expressions and idioms, how
easily the meaning comes back, overall), then ratings on the Elo scale
(Bradley-Terry, 1000 the mean, a 95% interval by bootstrap over
functions) per copy and criterion. `prepare` samples functions every
tool decompiled (source 5-150 lines, C under 300 lines), takes the
tools' comments out (they name the tool), randomises which is A and
which B, and writes `DIR/judge/pairs.jsonl`; the function's own source
comes from check-decompiler (`KIRE_CHECK_SOURCE=1`). `run` asks the model
through the Anthropic API; any other judge can write
`DIR/judge/verdicts.jsonl` instead (one line per pair: `{"id": ...,
"verdict": {"overall": "A", ...}}`). Reported beside the measures above,
never alone: a judge has its own tastes (and can tell the tools apart by
style).
