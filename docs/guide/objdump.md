# The objdump side

Kire began as a Rust implementation of GNU objdump and still is one: the options, the output, and how it differs from GNU objdump. Part of the [user guide](README.md).

Kire reads ELF, PE/COFF and Mach-O files (and `ar` archives of them, and
OS/2 LX executables), prints headers, symbols, relocations and section
contents, and disassembles x86, x86-64, AArch64, 32-bit ARM (ARM and
Thumb) and MIPS code, with GNU objdump's options. The output layout
follows GNU objdump closely. For x86 and x86-64 it is byte-for-byte
identical in most cases. Matching output was checked on large real-world
binaries in both AT&T and Intel syntax: `bash`, `ls`, `gcc`, `python3`,
`libstdc++.so` and `libc.so.6`. In `libc.so.6`, 2 lines out of about
405,000 differ (see [Known differences](#known-differences)). The views
objdump doesn't have (`--strings`, `--functions`, `--types`,
`--decompile`, `--exceptions`, `--build`, `--lang`) have pages of their
own in the [user guide](README.md).

## Usage

```sh
kire -d  program            # disassemble code sections
kire -d -M intel program    # ... in Intel syntax
kire -S  program            # disassembly mixed with source (needs DWARF)
kire -dr file.o             # disassembly with relocations inline
kire -x  program.exe        # all headers
kire -h -t -r file.o        # sections, symbols, relocations
kire -s -j .rodata program  # hex dump of one section
kire -b binary -m i386:x86-64 -D blob.bin   # raw machine code
kire --strings program.exe  # all strings, with addresses and references
kire --functions program.exe  # all functions, with sizes and call counts
kire db app.db add program  # analyse program and its libraries into a project
```

### Options

| Option | Meaning |
|---|---|
| `-a`, `--archive-headers` | Archive member headers |
| `-f`, `--file-headers` | Overall file header (architecture, flags, entry point) |
| `-p`, `--private-headers` | Format-specific headers: ELF program headers, dynamic section and symbol versions. For PE: optional header, data directories, import/export tables, `.pdata` unwind info, base relocations and the debug directory. Mach-O load commands are summarised more briefly than GNU's output. |
| `-h`, `--section-headers` | Section table |
| `-x`, `--all-headers` | `-a -f -h -p -r -t` |
| `-t`, `--syms` / `-T`, `--dynamic-syms` | Symbol tables (ELF symbol versions; COFF native layout) |
| `-r`, `--reloc` / `-R`, `--dynamic-reloc` | Relocations |
| `-s`, `--full-contents` | Hex and ASCII dump of sections |
| `-d`, `--disassemble[=SYM]` | Disassemble code sections, or one symbol |
| `-D`, `--disassemble-all` | Disassemble every section with contents |
| `-S`, `--source` / `-l`, `--line-numbers` | Source lines and file:line info from DWARF (and PDBs, see [Debug files](debug-files.md#debug-files)) |
| `-I DIR`, `--include DIR` | Also look for source files in DIR (repeatable). A file recorded with a path that doesn't exist here (built on another machine) is looked for by the end of its path under DIR, and under the binary's directory and the ones above it |
| `-M intel` / `-M att` | x86 syntax |
| `-C`, `--demangle` | Demangle C++ and Rust names |
| `-j NAME`, `--section NAME` | Restrict output to a section (repeatable) |
| `-z`, `--disassemble-zeroes` | Do not collapse runs of zero bytes into `...` |
| `--no-show-raw-insn` | Hide instruction bytes |
| `--start-address`, `--stop-address` | Restrict the address range |
| `-w`, `--wide` | Wide output |
| `-b binary -m MACHINE [--adjust-vma=ADDR]` | Treat input as raw bytes (`i386`, `i386:x86-64`, `aarch64`, `arm`) |
| `-i`, `--info` | List supported formats |
| `--strings` | List all strings with addresses (see below) |
| `--string-min-len N` | Minimum length for scanned strings (default 4) |
| `--string-encodings LIST` | `default`, `all`, or a list of `ascii,utf8,utf16le,utf16be,utf32le,utf32be`; add `xor` for text hidden by XOR with one byte in data, resources and the overlay (`default,xor`: Access 97's credits, `.rsrc XOR 0x45`) |
| `--string-format FMT` | `text` (default), `json` or `csv` |
| `--no-xrefs` | Don't look for references to the strings |
| `--functions` | List the functions and the number of calls (see below). `-j`, `--start-address`, `--stop-address` and `-C` apply |
| `--types[=PATTERN]` | Describe the classes, structs, unions, enums and typedefs (see [Types](types.md#types)). PATTERN picks types by name (`*` and `?` wildcards) |
| `--types-all` | With `--types`, also show the types of the standard library and the compiler's run time |
| `--types-cpp` | Show the types as C++ declarations, with the layout in comments |
| `--declarations FILE` | With `--decompile`: C declarations to use (structs, typedefs, prototypes by name; see [Telling the decompiler about types](decompiling.md#telling-the-decompiler-about-types)) |
| `--decompile[=NAME]` | Decompile functions to pseudo-C, for x86, x86-64, AArch64 and 32-bit ARM (see [Decompiling](decompiling.md#decompiling)); NAME picks them by name or address. `-j`, `--start-address`, `--stop-address` and `-C` apply |
| `--exceptions` | Show the exception handling of each function: its handler or personality routine, the protected ranges of code and what happens there (see [Exception handling](exceptions.md#exception-handling)) |
| `--lang` | Show the languages and libraries the binary was built from (see [Languages and libraries](functions.md#languages-and-libraries)) |
| `--build` | Show how the binary was built: compiler, options, linker and its options, C runtime, debug information; what is recorded, and what is probable (see [How it was built](functions.md#how-it-was-built)) |
| `--code-signature` | Show the code signature: whether the bytes are the ones signed, whether the signer's signature holds, who signed it (see [Code signatures](functions.md#code-signatures)) |
| `--match FILE` | With `--functions`: name functions without a name after functions with the same code in FILE, e.g. `libc.a`, or a signature set (see [Naming library code by its code](functions.md#naming-library-code-by-its-code)); repeatable |
| `--write-signatures FILE` | With `--match`: write the names the files give code to FILE as a signature set (gzip-compressed when FILE ends in `.gz`), to use with `--match` |
| `--debug-file FILE` | Use FILE as the separate debug file (`.pdb`, `.debug`, `.dSYM`). It must still belong to the binary |
| `--debug-dir DIR` | Also look for debug files in DIR (repeatable; see [Debug files](debug-files.md#debug-files)) |
| `--no-debug-files` | Don't look for separate debug files |
| `--symbol-path PATH` | Where to look for PDBs, in `_NT_SYMBOL_PATH` syntax, including symbol servers (see [Symbol servers](debug-files.md#symbol-servers)) |
| `--offline` | Don't download from symbol servers (their caches are still searched) |

### What the disassembler reproduces from objdump

- PLT entries are labelled as `name@plt`: these synthetic symbols are derived
  from the dynamic relocations (x86, x86-64, AArch64 and 32-bit ARM, whose
  Thumb callers' `bx pc` stubs belong to the entry).
- RIP-relative operands get `# addr <sym+off>` comments, including objdump's
  rules for naming GOT slots after their dynamic relocations.
- Symbols are chosen the way objdump chooses them: the same ordering of
  candidate symbols, the same section preferences, `<sym-0x..>` forward
  matches, and `name@@VERSION` for dynamic symbols.
- Prefixes the instruction doesn't use are printed by name, as objdump does:
  `data16`, `cs`, `rex.W` and so on.
- Other details: `%eiz`/`%riz`, string-instruction segments, x87 operand
  forms (and `fwait` merged into the instruction after it, as in `fstsw`),
  `movabs`, zero-run skipping (`...`), and continuation lines for
  instructions longer than 7 bytes.
- PE/COFF: the per-object section symbols (`.text`, `.rdata`) the linker
  keeps are used as labels (`<.rdata+0x124>`), as BFD does.
- AArch64: GNU's operand spelling (decimal offsets and shift amounts,
  `mov` immediates with their decimal value as a comment, condition
  aliases such as `// b.none`, `bti c`, `dc zva`, system register names,
  register ranges), and in object files branch and `adrp` targets named
  after their relocation's symbol.
- 32-bit ARM: the mapping symbols (`$a`, `$t`, `$d`) say which bytes are
  ARM code, Thumb code or data (`.word`, `.short`, `.byte`), and an `it`
  block's conditions go onto the instructions it covers; GNU's spelling
  (unified syntax, `sl`/`fp`/`ip` register names, `push`/`pop` and
  shift aliases, `.w`/`.n` where GNU writes them, `@ 0x..` after
  immediates above 32 or below -16, `@ addr <sym>` after pc-relative
  loads, a rotated immediate written `#0, 12` when another rotation is
  shorter, VFP registers and `vmov` immediates with their value); a Thumb
  function's address without its low bit; the architecture from the
  build attributes (`armv7`) and `-p`'s `private flags` line; BFD's names
  for ARM relocations (`R_ARM_THM_CALL`).
- MIPS (32-bit: MIPS I, II, MIPS32 Release 1 and 2, with the FPU; both
  byte orders): decoded from a description, `isa/mips.isa`, one line per
  instruction (its bit pattern, how GNU spells it, from which ISA level,
  whether it has a delay slot), which `build.rs` turns into Rust (a
  mistake in it stops the build with its line). GNU's aliases (`move`,
  `li`, `b`, `beqz`, `negu`, ...), o32 register names, coprocessor
  register names by ISA level, the instruction in a delay slot shown even
  when it is zeros, words in the file's byte order. Not decoded (`.word`):
  the ASEs GNU also decodes for MIPS32r2 (DSP, MSA, MT, MCU, EVA,
  MIPS-3D, SmartMIPS beyond `ror`), MIPS64, Release 6, microMIPS, MIPS16.

### OS/2 LX executables

GNU objdump doesn't read OS/2's 32-bit LX executables; Kire reads one
by rebuilding it as a PE32 image in memory, which everything else (`-h`,
`-d`, `--functions`, `--decompile`, `db add`, the MCP server) then reads
as any other, with the format called `lx-i386`:

- Each object becomes a section at its address (`OBJ1`, `OBJ2`, ...;
  `OBJ4_16` for 16-bit code, kept as data so it isn't disassembled as
  32-bit), its pages loaded from the page map, iterated (EXEPACK) pages
  expanded, invalid and zero-filled pages as zeros.
- The fixups are applied (internal references, imports by ordinal and by
  name, references through the entry table; additive values, source
  lists, pages crossed); a call to an import goes through a `jmp [slot]`
  stub in `.lxstub`, whose slot the import table (`.idata`) fills, so it
  reads `DosWrite(...)`. The system DLLs' functions imported by ordinal
  are named: DOSCALLS, VIOCALLS, KBDCALLS, MOUCALLS, MONCALLS, MSG, NLS,
  QUECALLS and SESMGR (`src/lx_ordinals.rs`, from Free Pascal's OS/2
  run-time library).
- The entry table becomes the exports, named from the resident and
  non-resident name tables (forwarders as `MODULE.#ordinal`); the
  internal 32-bit fixups become base relocations; the entry point is the
  module's EIP.
- What a flat image can't carry is counted, not dropped: 16-bit
  selectors and 16:16 pointers (their offsets are filled), pages
  compressed with EXEPACK2 (left as zeros: its encoding isn't documented
  anywhere this was written from). The note in section `.rsolx` says what
  the module was (its name and description, its objects) and what was
  left; `db info` shows it among the build facts, with the target OS/2.

`-p` shows the rebuilt image's PE headers, not LX's. File offsets are the
LX file's own: `--strings` lists the strings of its objects' pages where
the pages are in the file, and its header, fixup and name tables as
themselves (none of the rebuilt image's own: its section names, the
`.rsolx` note); `db file` shows the file's parts. Borland's 32-bit
start-up (the module table the entry point pushes) names `main`, which
gets C's prototype (`int main(int argc, char **argv)`), and a frame made
with `enter` reads as one.

A DOS program (16-bit real mode MZ, no newer header after it) is read as
format `msdos` (`i8086`): its load module is disassembled as 16-bit x86
with function/call-graph discovery and basic lifting (`retf`, `int 21h`),
`db file` shows its header, load module (with the entry point `CS:IP`)
and overlay, its strings are listed by file offset, and `unpack` takes
out an archive after it (RAR 2.50's DOS self-extractor's 21 files, its
DOS programs added as files too). 16-bit NE executables (Windows 3.x and
OS/2 1.x) are likewise parsed (`src/ne.rs`) with segment mapping, entry
table, resident/non-resident exports, imported modules, `i8086`
disassembly, function discovery, and basic 16-bit lifting.

A file of a kind not read says what it is after objdump's message: `file
format not recognized (an LE executable (a Windows VxD or a DOS
extender's): not supported)`, or a truncated NE/PE header whose headers
can't be read.

## Known differences

- AArch64 instructions are decoded by yaxpeax-arm and respelled the GNU
  way; checked against GNU objdump on Ubuntu's AArch64 glibc, libstdc++,
  libm and libgomp (1.3 million instructions), only SVE, SME and the
  memory-copy instructions (`cpyfp`, `setp`, ...) differ: yaxpeax-arm
  doesn't decode them (`.inst ... ; undefined`). Mapping symbols (`$d`)
  are not used to switch to data display.
- x86: a few byte sequences that only occur in data decode differently
  (GNU prints `(bad)` for `salc` and the x87 aliases such as `dc df`, and
  `mov %?,...` for an invalid segment register).
- 32-bit ARM: yaxpeax-arm decodes the integer instructions; the VFP
  floating-point ones, ARM state's media instructions (`ubfx`, `uxtb`,
  `rev`, `sdiv`, ...), all of 16-bit Thumb and 32-bit Thumb's data
  processing, bit fields and branches are decoded here. Checked against
  GNU objdump on Lua and zlib built by GCC 13 for ARM and for Thumb
  (objects and linked programs, glibc's start-up code among them, 240,000
  lines): no difference. Advanced SIMD (NEON) instructions are not decoded
  (`@ <UNDEFINED> instruction`), nor big-endian code; `-M force-thumb`
  isn't taken.
- 32-bit ARM decompiling (first version): AAPCS (r0-r3, hard float in
  d0-d7 and s0-s15), ARM and Thumb state (from the mapping symbols or a
  Thumb function symbol's low bit; a stripped program's guessed from its
  code), `it` blocks, conditional instructions (a choice for one that
  only writes registers, `r0 = cond ? 1 : r0`, or the flags, a
  conditional compare `cmp r4, #44; cmpls r0, #0`, else a branch over
  it),
  literal pools read as their values, VFP, gcc's jump tables (`tbb`/`tbh`,
  `addls pc, pc, rN, lsl #2`, `ldrls pc, [pc, rN, lsl #2]`) as switches,
  64-bit numbers in pairs of registers (`adds`/`adc`, `subs`/`sbc`, a
  compare by `subs`/`sbcs`; with a prototype, `long long` parameters and
  results as one value, and `__aeabi_ldivmod` as `/` and `%`: see the
  MIPS point for what else is joined). Not yet: NEON, a pair found
  without a prototype, the relocations of object files' calls (as for
  AArch64 objects).
- 32-bit x86's 64-bit numbers (change 381): a `long long` result in
  edx:eax and a parameter's two stack slots as one value; the halves'
  arithmetic (`add`/`adc`, `sub`/`sbb`, `neg`/`adc`/`neg`, `mul` and two
  `imul`s) and compares (`cmp lo; sbb hi` read by `jl`/`setb`,
  `xor`/`or`) joined; libgcc's helpers (`___divdi3`) and MSVC's
  (`__alldiv`, `__aullrem`, `__allmul`, `__alldvrm` with the remainder in
  ebx:ecx, the shifts `__allshl`/`__allshr`/`__aullshr` of edx:eax by cl,
  also jumped to at a function's end) as C's operators. Not yet: GCC's
  inline 64-bit shifts (`shld` and a test of bit 5), a pair in GCC's
  regparm registers. C that compiles declares the Windows API's
  functions stdcall (from MinGW-w64's import libraries' table) and the
  program's own that take their arguments off (`ret N`).
- 32-bit MIPS decompiling (first version): what each instruction does
  comes from `isa/mips.isa` (`=> rd = rs + rt`, in words the lifter in
  `src/decompile/mips.rs` gives meaning to: `build.rs` writes the calls,
  the Rust compiler checks them); delay slots (the instruction after a
  branch runs before it lands, its condition taken first; a
  branch-likely's only when taken), o32 (a0-a3, then sp + 16; $f12 and
  $f14 for leading floating point parameters, at call sites too; v0, or
  $f0), `$gp` as the constant it is (the GOT's address + 0x7ff0), the
  GOT's local entries read, its global entries named after their dynamic
  symbols (calls through t9 named, the program's own functions called by
  address), `lui`/`addiu` addresses as strings and globals, gcc's jump
  tables (absolute and gp-relative) as switches, `.MIPS.stubs` explained
  rather than decompiled, the stack protector's canary and check left
  out as on x86. Both byte orders; in stripped programs the
  functions are found by their calls (`jal`, `bal`, `jalr t9` after
  `lui`/`addiu` or a GOT entry), pointers to plausible starts and the
  gaps between them (Lua: 685 of 708, 21 that aren't). 64-bit numbers
  in register pairs (a2:a3, v0:v1; the high half first on big-endian):
  with a prototype, `long long` parameters, results and arguments as one
  value; libgcc's `__divdi3` family as operators; the halves' sums,
  differences, negations, compares, loads and stores joined (`return a +
  b;`, `top->n = n;`, `printf("%lld", n)`). Not yet: a pair found
  without a prototype (Lua's `lua_pushinteger(L, n)` shows four
  parameters), multiplications and shifts in halves, `run`. `lwl`/`lwr`
  and `swl`/`swr` pairs are one unaligned load or store
  (`*(int32_t*)a1->f_1`); a jump table whose address a saved register
  keeps from the function's start, bounded by a mask (Lua's interpreter
  loop, `disptab[op & 127]`) is a switch.
- MIPS: the ASEs (DSP, MSA, MT, MIPS-3D, ...) print as `.word` where GNU
  decodes them (only in data, in practice: `-D`), and MIPS64, Release 6,
  microMIPS and MIPS16 aren't disassembled.
- No disassembler is included for other architectures (RISC-V, PowerPC,
  ...). Their headers, symbols and relocations are still printed.
- `-D` on non-code data can differ in rare corner cases of invalid encodings,
  such as broken EVEX prefixes or 32-bit branch-hint prefixes.
- When two dynamic symbols share an address and a name and differ only in
  version, objdump's choice depends on how `qsort` happens to order them.
  This is why 2 lines differ in `libc.so.6`.
- Not implemented: DWARF dumps (`-g`, `-W`, `--dwarf`), `-P`, `--prefix-addresses`,
  `--visualize-jumps`, and the PE resource directory in `-p`.
- PE timestamps are printed in local time, as GNU objdump does.
- `-S` and `-l` read DWARF, and PDB files for Windows binaries (see
  [Debug files](debug-files.md#debug-files)). GNU objdump doesn't read PDBs, so for a
  Windows binary with a PDB the output has more in it than objdump's.
