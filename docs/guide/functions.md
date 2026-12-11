# Functions and library code

Finding functions (also in stripped binaries) and the calls between them; languages, libraries and how a binary was built; naming library code by its code. Part of the [user guide](README.md).

## Functions

`--functions` lists the functions in a file. Like `--strings`, it is not an
objdump option. The functions come from every place the file records them,
so stripped binaries still give a useful list:

| Found by | Where it comes from |
|---|---|
| `symbol` | Function symbols (ELF, Mach-O, COFF), with their sizes |
| `export` | PE export table, Mach-O export trie, exported ELF dynamic symbols |
| `entry` | The entry point |
| `unwind` | `.pdata` (PE x64 and ARM64) and `.eh_frame` (ELF, Mach-O). Every function that can unwind has an entry, so stripped 64-bit binaries are covered well |
| `function-starts` | Mach-O `LC_FUNCTION_STARTS` |
| `stub` | Import stubs: ELF PLT entries, Mach-O `__stubs`, and PE thunks that jump through the import address table. Each is named after the import it jumps to |
| `call` | Targets of direct calls and of tail jumps, followed until no new function turns up (x86, x86-64, AArch64) |
| `vtable` | The slots of C++ vtables (see [Types](types.md#types)): virtual functions, even in stripped binaries |
| `metadata` | What language runtimes keep, stripped or not: Go's function table (every function's name, size and source line) and Objective-C method lists (`-[Dog sound]`); see [Languages and libraries](#languages-and-libraries) |
| `pointer` | Addresses of code stored in data: tables of functions, constructors (`.init_array`), vtables without RTTI, callbacks kept in structs. Taken from the relocations that put them there (ELF dynamic relocations, PE base relocations); without relocations (non-PIE ELF, Mach-O), from the aligned words of the data sections. Data kept in a code section (older MSVC and Borland merge `.rdata` into `.text`): in the parts no function covers that the code refers to as data, the words that are addresses where a function starts as one does (with relocations, those they say are pointers): Access 97's switch table of 12-byte records with a handler's address, and its COM vtables kept in `.text` (910 functions more; Office 97's mso97.dll 358). The entries of a `switch`'s jump table (`jmp [table+rax*8]`) are left out |
| `reference` | Addresses of code taken in code: `lea rdi, [rip+compare]` before `qsort`, `push offset handler`, AArch64 `adrp`+`add` and `adr`. A code address passed to an API that calls it back (one whose prototype has a function-pointer parameter, or a struct holding one like `WNDCLASS`: `CreateThread`, `SetTimer`, `RegisterClass`, `DialogBoxParam`, `EnumWindows`, `SetWindowsHookEx`, `qsort`, `atexit`, `signal`, ...) is a function for sure, even on 32-bit x86 and even where it sits inside a first-found function's overreaching range |
| `gap` | 64-bit PE only: code in a gap between the known functions that nothing calls or points to (the leaf functions a stripped binary's `.pdata` leaves out): after the padding, at a 16-byte boundary as MSVC aligns functions, decoding to an end (`ret`, `jmp`) before the next function, and not a table of addresses. SDL3's release DLL without its PDB: 7,980 -> 7,991 of 7,995, none wrong. `KIRE_NO_GAP_SWEEP=1` turns it off |

While looking for call targets, every call instruction is recorded. This
includes calls through the import table (`call [__imp_CreateFileW]`),
calls through ELF GOT slots and AArch64 `adrp`/`ldr`/`blr` sequences, and
tail calls (a jump to another function, or through an import slot). In
object files, calls are found through relocations.

A function only reached through a pointer is never called directly, so
without the last two sources it wouldn't be found at all. Not every
address of code is a function, though: an address known to be one (a
relocation, an address relative to the instruction) must hold valid code;
a number that only looks like one (a word in data without relocations,
an immediate operand), and anything on 32-bit x86, whose function sizes
aren't known, must also follow the end of other code (a return, padding),
or set up a frame as a function does (`push ebp; mov ebp, esp`), unless it
starts with `endbr64` or is passed to an API that calls it back. Code that
reads through the frame pointer before setting it is a piece of another
function (an `__except` filter, a `__finally` block), not a function, and
text kept in the code section (as Office 97 keeps its strings) is not
where a function an address points to starts, nor is a record kept
there that starts with two addresses in the image, nor bytes whose first
instructions are what data decodes as and code doesn't do (`add [eax],
al`, `push ds`, BCD arithmetic, ports: 286 of MSACCESS's were data). The
decompiler reads such text in a PE's code section as a string where an
address points to it (plain ASCII after a NUL, where no function
starts): `CreateDialogParamA(h, "OPENDLG", ...)`. A function reordered into
chunks (Microsoft's BBT/POGO, as Office 97 is built) is decompiled as one
function: a branch to a chunk that is never called, has only an address
for a name, and sets up no frame of its own is joined in, not read as a
tail call (as GCC's `.cold` paths are), and so is the next piece when the
code runs off its end into it (the finder cuts a function where a cold
chunk jumps back into it; padding after a call that doesn't return is no
piece). Asked for alone in the project's views, such a piece is shown as
the whole function, from its entry, with where the piece starts said
(`// sub_30001c89 at 0x30001c89 is a piece of entry at 0x30001be8, a
function laid out in pieces joined by jumps: shown whole (sub_30001c89
starts at line 46)`). In a project, such pieces are marked as pieces of
their function (`functions.piece_of`; `db functions` and MCP's
`list_functions` say `piece of entry`), and the calls made from all of a
function's pieces, also those in another function's range as the finder
measured it, are the function's: its call graph, callers and
`import_callers` count them, and a piece's call graph is its function's.
Tables of function pointers
kept in the code section (an initialiser list, a vtable), runs of code
addresses with most entries starting as functions do, are read for
functions too. Where an address is taken
is recorded too (see `db calls`).

```
$ kire --functions hello

hello:     file format elf64-x86-64

Functions: 13 (12 named, 4 import stubs), 7 calls
ADDRESS              SIZE SECTION  FOUND BY            CALLS CALLERS  NAME
0000000000001070       10 .plt.sec unwind,stub             0       1  puts@plt  -> puts
...
00000000000010a0       26 .text    symbol,entry,unwind     1       0  _start
0000000000001189       61 .text    symbol,unwind           3       0  main
```

Sizes are in hex. When the file doesn't record a size (exported functions
without symbols, x64 leaf functions, which have no `.pdata` entry, and
call targets), it is measured by following the code from the start through
every branch, to the last instruction reached (x86, x86-64, AArch64).
A `~` in front of a size means that wasn't possible either (an indirect
jump that may be a jump table), so the function is taken to run up to the
next one, minus any padding (int3, NOPs, zero bytes) at the end. Unnamed functions are shown as
`sub_ADDRESS`, and an unnamed entry point as `entry`. `CALLERS` counts
call sites in the same file. To follow calls into other binaries, use the
[project database](projects.md#project-database).

### Naming library code by its code

Statically linked code (the C library, libstdc++, zlib, OpenSSL, your own
libraries) has no names in a stripped binary. `--match FILE` names such
functions after the functions in FILE (an object, a library or an archive
with symbols, such as `libc.a`) that have the same code:

```
$ kire --functions --match /usr/lib/x86_64-linux-gnu/libc.a prog-stripped
Functions: 1073 (0 named, 777 more by matching code, 0 import stubs), 4137 calls
...
0000000000401192      1a3 .text   unwind           7      38  abort  [same code]
```

Each function's code is hashed with everything a linker fills in masked
out (call and jump targets, RIP-relative and absolute addresses, TLS
offsets, and the instructions linkers rewrite: `call [got]` and
`addr32 call f`, `mov reg, [got]` and `lea`/`mov reg, imm`, AArch64
`adrp`/`add` and `nop`/`adr`), so the same function gives the same hash in
an object file and in every program it was linked into. Numbers stay, so
`mmap` and `munmap` don't match each other. Functions under 24 bytes (or 5
instructions) aren't matched: too many look alike. Functions with the same
code under different names (`__get_nprocs` and `__get_nprocs_conf`) aren't
named either. On a statically linked, stripped program, `libc.a` names 777
of its 1,073 functions, all correctly (some by an alias of the same
function: `__memmove_ssse3` for `__memcpy_ssse3`).

In a [project](projects.md#project-database), every binary with names names the
others: add `libc.a`, or a build with symbols, next to the stripped ones.

**Signature sets that come with Kire.** Without `--match`, the code of
common static libraries is recognised anyway: glibc 2.39 (x86-64 and
AArch64), GCC 13's `libgcc` and `libstdc++` (x86-64), and MinGW-w64's
runtime (x86-64 and x86), and MSVC 14.50's static C library and runtime
with the UCRT (`libcmt`, `libvcruntime`, `libcpmt`, `libucrt`: x86, x64,
ARM64; Visual Studio 2026); see `src/sigsets`. Their names show as `[library
code]` in `--functions`, are used by `--decompile` (with the prototypes the
library table has for them), and name functions in projects (after the
project's own binaries). A set for other libraries is made with
`--write-signatures OUT.sig.gz --match LIB.a ...` and used with `--match
OUT.sig.gz`; `tools/gen-sigsets.sh` makes the shipped ones (`tools/gen-msvc-sigsets.sh`
MSVC's, from a Visual Studio's library folders). They only name code
compiled the same way: another version of a library, or the same one
built with other options, mostly doesn't match (of x86 SDL3's library
functions built with MSVC 14.44, 73% have the same code in 14.50; x64
52%): a binary built with an older Visual Studio needs its toolset's set,
made the same way. Code that several names have (MSVC's small wrappers
around one runtime function) and functions of a few bytes get no name.

In a project, a match outside the part of an MSVC program where its
libraries were linked (below) whose code calls or jumps to the
program's own functions is taken for the program's own code with the
same instructions and isn't named after the library function: SDL3's
dynamic API stubs (`SDL_..._DEFAULT`, 50 of them on x64) had been named
`longjmp`, and `SDL_snprintf_REAL` `_snprintf` (change 509;
`KIRE_LIBRARY_REGION_OFF`).

**Where the library code is.** MSVC's linker puts the program's own
object files first and the libraries' after, so the C library and
runtime are one stretch at the end of the code. Kire takes that stretch
to be the end of the function list (by address, without the compiler's
funclets) with the most set matches, counting a quarter less for each
function that isn't one (and at least 20 matches); every function in it
is library code, those no set names too (another toolset's version of
the runtime). This is only done for files MSVC's linker made (they have
a Rich header). On SDL3, tinyxml2 and Lua built with MSVC, checked
against their PDBs: 98.6-99.5% of the library functions found this way
(43-74% by the sets alone), and no program functions taken for library
code other than compiler-made destructors of `type_info` and
`std::exception`, and three whose code is the same as a library
function's (`SDL_copysign`, SDL's two performance-counter wrappers).

GNU ld lays files out alike (change 515), with two differences Kire
allows for: the C runtime's start-up objects come first (ELF's `_start`
and crtstuff's `deregister_tm_clones`, `register_tm_clones`,
`__do_global_dtors_aux` and `frame_dummy`, with `.init`, `.fini` and the
PLT; MinGW's `pre_c_init` ... `mainCRTStartup`, up to the entry point),
and GCC's `main` and the `.cold` parts of functions may come after the
libraries (MinGW). So in an ELF executable or a MinGW program the library
code is the stretch of the code where the matches are most of the
functions (not all of what follows), with the functions after its start
that only library code calls, and the start-up code is library code too.
Against the DWARF: MinGW's Lua and SQLite 69-75% of the library functions
found by the sets alone, 86-88% so; a statically linked Lua (glibc) 81.1%
-> 96.8%; dynamically linked ELF programs' start-up code (x86-64,
AArch64, 32-bit ARM, MIPS) all found, but 32-bit ARM's and MIPS's
libgcc helpers (no set for them). No program function taken for library
code (`KIRE_GNU_LAYOUT_OFF`).

## Languages and libraries

`--lang` shows what a binary was built from, from the metadata compilers
and language runtimes leave in it (stripped or not):

```
$ kire --lang gh
Languages: Go
  Go version: go1.26.1
  module: github.com/cli/cli/v2 v2.89.0
  GOOS: linux
  vcs.revision: b62671151b7c98852b7023dd672f5092d1c9dab0
  functions named by the metadata: 42723
Built with (168):
  github.com/AlecAivazis/survey/v2  v2.3.7
  ...
```

- **Go:** every function's name, size and source line (`pclntab`, which
  the runtime needs for stack traces; Go 1.2 to 1.26 formats), and the
  Go version, main module, build settings and every module it was built
  with (`.go.buildinfo`).
- **Rust:** the crates and their versions, and the compiler's commit, from
  the source paths panic messages keep (`.../registry/src/.../serde-1.0.190/`).
- **Objective-C:** the classes, their methods and categories, which name the
  methods' code (`+[Animal alloc]`, `-[Dog(Tricks) fetch:]`).
- **C, C++:** the compiler (ELF `.comment`), and C++ from its runtime
  library or mangled names.
- **.NET:** recognized (the code is managed; its methods aren't machine
  code).

`--functions` names functions from this metadata too, and says which
language it found.

## How it was built

`--build` gathers what can be told about how a binary was built, and says
for each fact whether the binary (or its debug information) records it,
or whether it is inferred from the code and what it uses (probable), and
where it came from:

```
$ kire --build 09_classes.exe
Build (recorded in the binary or its debug information):
  compiler           MSVC 19.50.35724.0 (Microsoft (R) Optimizing Compiler)  [PDB compile records]
  optimization       -O2  [PDB command line, 1 object file]
  options            -nologo -O2 -Zi -EHs -EHc -TP -c -MT -X  [PDB command line, 1 object file]
  C runtime          static CRT (/MT)  [PDB command line]
  toolchain          MSVC C++ compiler: build 35724 (1 object file), build 35403 (39 object files), ...  [Rich header]
  linker options     ASLR (/DYNAMICBASE)  [PE header]
  hardening          code instrumented for Control Flow Guard (/guard:cf)  [load configuration]
  ...
Build (probable: inferred from the code and what it uses):
  compiler           Visual Studio 2026  [MSVC version]
```

A packed binary says so: the packer named by its marks (UPX by its
sections and `UPX!` with its version; ASPack, MPRESS, PECompact, Themida,
VMProtect and others by their sections), or, where nothing names one,
the signs of packing when there are two or more (code of entropy above
7.2, a section empty in the file and large in memory, writable code,
the entry point outside the usual code, a handful of imports most of
them what an unpacking stub needs); and a payload after the image
(an archive, an installer's data, or a large share of the file):

```
$ kire --build win32bits-upx.exe
  packer          UPX 4.22  [sections UPX0, UPX1, UPX2; its mark `UPX!` in the headers]
  packing         the entry point is in UPX1, not a code section; 4 imports only, 4 of them what an unpacking stub needs (...)
```

Recorded:

- **The compiler and its version:** ELF `.comment` (and which entries are
  only the C runtime's start-up files), the DWARF producers, the PDB's
  compile records (`S_COMPILE3`), MinGW's GCC identification strings,
  Mach-O's `LC_BUILD_VERSION` (target, SDK, tools), Go's build
  information (version and every build setting).
- **The options:** GCC records its command line in the DWARF producer
  (`-O2 -fstack-protector-strong -fcf-protection ...`); MSVC each object
  file's command line in the PDB (`S_BUILDINFO`), and `/GS`, `/sdl`, LTCG
  and PGO in its compile records. The program's own compile units are told
  from the C runtime's and libraries' by their source paths.
- **The toolchain:** MSVC's Rich header (each tool, its builds, and how
  many object files each made).
- **The linker and what it was asked for:** PE linker version, ASLR,
  high-entropy ASLR, DEP, CFG, SafeSEH, the `/GS` cookie, `/guard:ehcont`,
  `/Brepro`, `/CETCOMPAT`, LTCG/PGO (POGO), the PDB path at build time,
  how many object files used `/GS`, `/sdl`, `/guard:cf` (VC_FEATURE); ELF
  PIE, static linking, RELRO, the stack's permissions, CET or BTI/PAC
  (`.note.gnu.property`), the oldest kernel (`.note.ABI-tag`), stack
  protector and `_FORTIFY_SOURCE` (the calls they add), stripped or not
  (whether it has a symbol table).
- **The operating system** (`target`): an ELF file's OS/ABI byte (AROS,
  FreeBSD, ...), its notes (GNU's ABI tag: Linux and its oldest kernel;
  Android's API level; the BSDs'), a kernel module's `.modinfo`, else its
  interpreter (probable); a PE file's subsystem (Windows, its kernel mode,
  UEFI); a Mach-O file's platform and minimum version. AROS programs
  (relocatable files its loader places anywhere) are said to be so, not
  static executables.
- **The C runtime:** glibc or musl (the interpreter), the MSVC CRT as DLLs
  (`/MD`, `/MDd`) or msvcrt.dll, `/MT` from the command line.

Probable (inferred, and said to be):

- the Visual Studio release a compiler or linker version came with;
- the optimization level, from the functions' prologues (unoptimized
  code stores its arguments in the frame first), when nothing records it;
- a static CRT (`/MT`) when MSVC built it and it imports no CRT DLL;
- LLVM's lld-link (linker version 14.0 and no Rich header), GNU ld (2.x);
- the compiler family when nothing names it (MinGW's runtime messages,
  glibc's start-up code, Rust's and Go's runtime strings).

In a project, `db info`, the viewer's binary page (*How it was built*) and
MCP's `capabilities` show the same (table `build_facts`).

## Code signatures

`--code-signature` checks a signed binary and says what it finds; it
doesn't decide whether to trust the signer (no certificate store, no
revocation checks): that is checked where the binary is meant to run.

- **Bytes:** unmodified (as signed) or MODIFIED. PE: the Authenticode
  hash (the file without its checksum and certificate table) against
  the signed one. Mach-O: every page's hash in the CodeDirectory (which
  pages changed), the requirements' and entitlements' hashes, and the
  CodeDirectory against the CMS signature's digest. Linux kernel
  modules: the bytes before the appended signature.
- **Signature:** the signer's RSA signature checked with the key in its
  certificate (over the signed attributes, or straight over the bytes'
  digest for a kernel module); EC keys are named, not checked. Ad hoc
  Mach-O signatures have no signer: the hashes only.
- **Who:** the signer's certificate as embedded (subject, issuer,
  serial, validity, key, SHA-1 and SHA-256 thumbprints), the rest of the
  chain (each checked against its issuer's key when that is there), the
  signing time and the timestamp (a countersignature or an RFC 3161
  token); Apple's identifier, team, flags (hardened runtime, ad hoc,
  linker-signed) and entitlement keys. A kernel module signed without
  its certificate (as `sign-file` does) names the signer's issuer and
  serial.
- Authenticode's nested signatures (dual SHA-1 and SHA-256) are each
  checked. A fat Mach-O's slices are each checked. An ELF `.signature`
  section (bsign, DigSig) is noted.

```
$ kire --code-signature app.exe
Authenticode:
  bytes:      unmodified (as signed)
  signature:  valid (the signer's key)
  digest:     SHA-256
  signed by:  CN=kire test signer, O=kire tests, C=SE
  ...
  timestamp:  2026-09-21 14:13:20 UTC
```

In a project: `db PROJECT signature BINARY`, the binary page's *Code
signature* in the viewer, `/api/binary/ID/signature`, and MCP's
`code_signature` (a project's kept copy of the binary is used when the
file isn't there).
