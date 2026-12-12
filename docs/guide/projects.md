# Projects, the viewer, the API and MCP

The project database: binaries and the libraries they load, the analysis kept, the web viewer, the HTTP API and the MCP server. Part of the [user guide](README.md).

## Project database

`kire db PROJECT.db COMMAND` keeps analysed binaries in an SQLite
database. (An AROS program, a 32-bit x86 ELF *relocatable* file the way
AROS ships its programs, is laid out in a project as its loader does: each
section at an address of its own, the relocations applied, so calls and
the data they read resolve; `KIRE_LINK_OFF` reads it as the object file it
is, as objdump's own views always do. Its stubs for the system's shared
libraries, `mov eax, [aroscbase]; jmp [eax - 0x14]`, are noted with the
library and the vector (`an AROS library stub: arosc.library's function
at -0x14 of its base (vector 5), through aroscbase`), and the emulator
takes a call to one for a call to that library's function.) `add` analyses a program, finds the libraries it loads (and the
libraries those load), and adds them all. It then links everything
together:

- each dependency to the library it resolves to;
- each imported symbol to the exported symbol that provides it, the way the
  loader binds it.

Adding to an existing project adds the new files and relinks the whole
project, so libraries shared between programs are stored once.

```
$ kire db app.db add -L ./lib app.exe
+ /work/app.exe (executable pei-x86-64, i386:x86-64): 4 dependencies, 7 imports, 0 exports, 14 strings
    ! kernel32.dll not found (needed)
+ /work/util.dll (shared-library pei-x86-64, i386:x86-64, needed by app.exe): 1 dependencies, 1 imports, 2 exports, 9 strings
+ /work/lib/core.dll (shared-library pei-x86-64, i386:x86-64, needed by app.exe): 0 dependencies, 0 imports, 3 exports, 6 strings

3 added, 0 updated, 0 unchanged
linked 3/4 dependencies to binaries in the project (1 API sets not counted), resolved 5/8 imports

$ kire db app.db deps app.exe
app.exe (/work/app.exe)
+-- util.dll => /work/util.dll
|   \-- core.dll => /work/lib/core.dll
+-- core.dll => /work/lib/core.dll (see above)
+-- kernel32.dll => not found
\-- api-ms-win-core-processthreads-l1-1-0.dll (API set)

$ kire db app.db imports app.exe
app.exe (/work/app.exe): 7 imports
LIBRARY       SYMBOL       FLAGS  PROVIDED BY
util.dll      util_add            core.dll!core_add @ 180001000
util.dll      util_twice          util.dll!util_twice @ 180001000
core.dll      core_gone           UNRESOLVED
core.dll      #7                  core.dll!#7 @ 180001020
...
```

(Here `util_add` is a forwarder to `core.core_add`, and `#7` is an import by
ordinal of an export that has no name.)

| Command | What it does |
|---|---|
| `add FILE...` | Analyse files and add them, with the libraries they need. Accepts executables, libraries, objects, archives (each member is added as `lib.a(member.o)`) and Mach-O universal binaries (each slice is added as `file[arch]`). Re-adding a file that hasn't changed only refreshes the dependency search; `--again` analyses it anew (as this version of Kire reads it: a project made by an older one), keeping its names, comments, bookmarks and the rest given (MCP's `add_binaries` with `again`). `add` says how far it has got on standard error as it goes (each level of dependencies, each file with the seconds so far; MCP's `add_binaries` sends the same lines as progress notifications when the client asks for them, and to its standard error, the client's log); the files of a level are analysed four at a time and stored as they are done, so memory stays that of four files. The decompiled code of the files given is worked out then and kept (several threads at once; the AROS program's 3,341 functions in 8 s on two cores), so that it shows and is searched at once later (`--no-code`: made when first asked for; the measuring scripts and the demo pass it). |
| `list` | All binaries, with linked/total dependencies and resolved/total imports |
| `info BINARY` | Metadata (format, hashes, soname, rpath, build id / PDB) and direct dependencies |
| `deps BINARY [--flat]` | Dependency tree, or the libraries in loader search order |
| `rdeps LIBRARY` | Everything that needs a library, directly or through other libraries |
| `symbol NAME` | Where a symbol is defined and who imports it (`*`, `?` wildcards; matches demangled names too) |
| `imports BINARY [--unresolved]` | Each import and the binary and symbol it resolves to |
| `exports BINARY` | Exported symbols, with how many imports use each |
| `unresolved [BINARY]` | Missing libraries and unresolved imports |
| `strings PATTERN [--binary B]` | Search the stored strings (substring, case-insensitive, or wildcards) |
| `data BINARY [WHERE] [--rows N]` | The binary's data (see [The data view](#the-data-view)): its loaded sections; with WHERE (a hex address or a section name), the rows from there |
| `at BINARY ADDRESS` | Everything known about one address: section, file offset, the function or data it is in, what is there, what refers to it |
| `functions BINARY [PATTERN]` | The functions of a binary (see [Functions](functions.md#functions)); PATTERN matches the name or address |
| `calls BINARY FUNCTION [--depth N]` | What a function calls and what calls it, across binaries: a call to an import is followed to the function in the library that provides it; also the functions whose addresses it takes (callbacks it passes on) and where its own address is taken (by code, or stored in data). FUNCTION is a name or a hex address. `--depth N`: the call graph N levels up and down, as a tree; a callback is under the function that takes its address with the library function it is given to within the next 8 calls, with only library calls between (`sub_401140 (callback for RegisterClassExW)`; else `(address taken)`) |
| `prototype BINARY FUNCTION [DECL]` | Give a function a C prototype (it names the function too; `''` removes it), or show the one given |
| `variable BINARY FUNCTION [VAR] [--name N] [--type T]` | Name or type a variable of a function as the decompiled code calls it (`a1`, `var_18`, `rbx`, `rax_2`), or list those given |
| `struct BINARY FUNCTION VAR [--name N] [--apply]` | Declare a struct for a pointer variable from the offsets the function uses through it; `--apply` adds it to the declarations and makes the variable a pointer to it |
| `declarations [FILE]` | Show the project's C declarations, or replace them with FILE's (`-`: standard input) |
| `types BINARY [PATTERN] [--all]` | The types of a binary (see [Types](types.md#types)); `--all` includes the standard library's |
| `type BINARY NAME [--cpp]` | One type, with the functions in its vtable slots and the classes, in any binary, that derive from it; `--cpp` as a C++ declaration |
| `remove BINARY` | Remove a binary, and the libraries nothing else needs any more |
| `relink` | Recompute all links |
| `sql QUERY` | Run a read-only SQL query; the output is tab-separated |
| `capabilities BINARY` | What a binary does (network, files, registry, processes, ...; see below), and what it was built with |
| `annotations [BINARY]` | Everything annotated so far, by binary and function: names given, comments on functions and instructions, bookmarks, prototypes, variables named or typed, jump tables given, structs renamed; and how many declarations and header directories (`/api/annotations[?binary=ID]`, MCP's `annotations`) |
| `run BINARY [FUNCTION] [ARGS...] [--spec JSON\|@FILE] [--buffer NAME=SIZE] [--max-steps N] [--json]` | Run a function (or several calls in order) on an emulated machine: what it returns, writes and prints (see [Running a function](#running-a-function)) |
| `analyze [BINARY...] [--hold \| --resume \| --pending \| --status]` | Rerun the [whole-program analysis](decompiling.md#whole-program-analysis) the decompiler uses (all binaries by default) and store it; `--hold` makes changes to prototypes, variables and declarations wait until `--resume`; `--pending` runs what waits; `--status` says what waits |
| `origins BINARY [--counts]` | Where each function comes from: `program` (its own code), `library` (library code linked in: a [signature set](functions.md#naming-library-code-by-its-code) that comes with Kire names it, or it lies where an MSVC program's libraries were linked) or `compiler` (exception-handling funclets and stubs), with why; one line each, address, origin, why (`--counts`: how many of each). What `export-c` leaves out; also `GET /api/binary/ID/origins` (JSON: `counts`, `functions`) |
| `export-c BINARY [-o FILE] [--asm FILE.S] [--all]` | The binary's functions decompiled as one C file that compiles (see [C that compiles](decompiling.md#c-that-compiles)), without the library code linked in and the code the compiler made (`--all`: with them); `--asm`: hand-written assembly kept as assembly in a `.S` file |
| `diff A B [--ignore-names] [--all] [--carry] [--carry-possible] [--json]` | Two binaries compared function by function: identical, changed (how alike), only in one, each pair sure or possible; `--carry` names the second's functions after the first's surely matched ones (see [Comparing two binaries](#comparing-two-binaries)) |
| `recompile BINARY [FUNCTION] [--server S] [--source FILE] [--object FILE] [--objects DIR] [--json]` | The decompiled code compiled as the binary was and its machine code compared with the binary's: one function side by side, or all of them scored (see [Recompiled and compared](decompiling.md#recompiled-and-compared)); `--objects` keeps each function's object file for [running side by side](decompiling.md#run-side-by-side) |
| `check-decompiler [BINARY...] [-I DIR] [--worst N] [--use-prototypes]` | How close the decompiled code is to the source, for the functions with debug information and source (see [How close it gets](decompiling.md#how-close-it-gets)) |
| `serve [--port N] [--bind ADDR] [--read-only] [-I DIR] [--compile-server [NAME=]URL] [--no-mcp]` | Browse the project in a web browser, and name functions, comment, bookmark and add binaries there (see below); `--compile-server` gives the Compiler tab a compile server (its token from `COMPILE_MCP_TOKEN`); `/mcp` serves the MCP tools over HTTP to AI assistants, on this or another machine (see "MCP server") |
| `mcp [--read-only]` | Serve the project to an AI assistant over MCP (see [MCP server](#mcp-server)) |
| `mcp --install APP` | Register that MCP server with an AI app: `claude-desktop`, `claude-code`, `cursor`, `vscode`, `windsurf`, `codex`, `gemini`, `opencode`, or `all` |

`BINARY` can be an id from `list`, a file name, or the end of a path
(`lib/core.dll`).

The binaries analysed often aren't installed, so the libraries they need
aren't where the system keeps them: `db PROJECT lib-paths --add DIR`
(repeatable; `--remove DIR`, `--sysroot DIR`, `--no-sysroot`) keeps
folders to look in, before the system's, for every add and add-again;
the libraries the project's binaries lacked that are in a folder added
are added at once. Without options it lists what is kept. MCP's
`add_binaries` takes `lib_paths` and `sysroot` (kept the same way), and
`library_paths` lists and changes them; the API's `GET` and `PUT
/api/lib_paths`.

Options of `add`:

| Option | Meaning |
|---|---|
| `-L DIR`, `--lib-path DIR` | Also search DIR for libraries, before the system directories (repeatable). Kept in the project: later adds (and `--again`) look there too (`db PROJECT lib-paths`) |
| `--sysroot DIR` | Look up system paths (`/usr/lib`, `C:\Windows\System32`, ...) under DIR: for analysing a copy of another machine's files. Kept in the project too |
| `--no-deps` | Add only the given files |
| `--system-libraries` | Analyse the system's libraries the files need (the Windows directory, `/lib`, `/usr/lib`, macOS's `/usr/lib` and `/System`) as fully as the files and follow their own libraries. Without it a system library is added with its exports, imports and symbols only (no functions, strings, types or debug file), so the files' imports from it are named and resolved, and its own libraries are not followed: followed, a Windows program's thirteen system DLLs pulled in some hundred more, most of Windows, an hour and more of work and more memory than the computer had. MCP's `add_binaries` and the API take `system_libraries` |
| `--system-functions` | A middle way: the system libraries the files need directly are analysed for their functions as the files are, and their own libraries are not followed (`libc.so.6` beside `/usr/bin/true`: 3,850 functions, `ld-linux` not gone into further). The viewer's Add page has it as a checkbox; MCP's `add_binaries` and the API take `system_functions` |
| `--unpack` | Then unpack each file given, as `unpack` does: its start run in the emulator (never on this computer) until it jumps into code it wrote; a packed program's image (`NAME.unpacked.exe` in `PROJECT.carved/`), or the files an installer writes, added beside it. A file that unpacks nothing is left as it is, and the output says why (`xml86.exe: nothing unpacked (the program stopped at 0x42092f: it calls FlsGetValue2...)`). A program that writes code and runs it (a JIT) is taken as unpacked too. Off by default: it takes a while per file. The viewer's Add page has it as a checkbox; MCP's `add_binaries` and the API take `unpack` |
| `--no-run-time-libraries` | Don't add the libraries the files load by name at run time. By default a string the code refers to that names a library file (`helper.dll`, `libfoo.so.1`), in a binary that imports `LoadLibrary*` or `dlopen`, is a dependency of kind `run-time` ("loaded by name at run time" in `info`), looked for and added like the import table's (exports only when a system library): a program's resource DLL (Access 97's `MSAIN800.DLL`, its menus and dialogs), its plug-ins. Those not found are said on one line, not as errors (often optional). With this option they are kept as dependencies but not added. MCP's `add_binaries` and the API take `run_time_libraries` (default true) |
| `--run-time-max-mb MB` | Don't analyse a library loaded by name at run time larger than MB megabytes (a system library's exports are read whatever its size): kept as a dependency, said on one line (`loaded by name at run time, larger than --run-time-max-mb, not analysed: libcef.dll (280 MB)`), not followed; add it by itself to analyse it. Without it all are analysed. (Spotify loads Chromium's `libcef.dll`, 294,325,632 bytes, by name: analysed in full, it took over 20 GB.) MB are of 1,048,576 bytes. Any file of 32 MB or more analysed in full is said when it starts (`analysing ...libcef.dll (280 MB, 30s so far)`), as a level's lines come a group of four files at a time |
| `--progress` | Say what it is doing as it goes, on standard error: each step of each file's analysis as it starts and ends, with the time since the start and the memory in use (`progress [1834s, 3120 MB] libcef.dll: whole-program analysis ...`), and inside the long steps how far they are every 30 seconds (`analysis round 2: levels of the call graph: 1234 of 9876`). As `KIRE_PROGRESS=1`. |
| `--no-embed` | Don't keep the bytes of the binaries added in the project (by default they are kept compressed, not the exports-only system libraries', so the project works without the files) |
| `--embed` | Keep the bytes of all the project's binaries, the system libraries too |
| `--no-strings` | Don't store strings (much faster for big libraries) |
| `--string-min-len N` | Minimum length of scanned strings (default 4) |
| `--code-strings` | Also store strings found in code sections that nothing refers to. These are nearly always instruction bytes that happen to be printable, so by default they are left out. |
| `--no-functions` | Don't look for functions and calls (or types) |
| `--no-types` | Don't look for types |
| `--no-analysis` | Don't run the [whole-program analysis](decompiling.md#whole-program-analysis) for the decompiler (the decompiler then looks only at the direct callees of the function it decompiles) |
| `--debug-dir DIR` | Also look for debug files in DIR (repeatable; see [Debug files](debug-files.md#debug-files)) |
| `--no-debug-files` | Don't look for separate debug files |
| `--symbol-path PATH` | Where to look for PDBs, in `_NT_SYMBOL_PATH` syntax, including symbol servers (see [Symbol servers](debug-files.md#symbol-servers)) |
| `--offline` | Don't download from symbol servers (their caches are still searched) |

Functions are linked across binaries through the imports. In the example
above, `app.exe` calls `util_add` through its import table. `util_add` is
a forwarder, so the call leads to `core_add` in `core.dll`:

```
$ kire db app.db calls core.dll core_add
core_add in core.dll at 180001000

Calls (0):
  (none)

Called by (2):
         14000101d  app.exe!entry @ 140001000  (imports util_add)
         180001002  util.dll!util_twice @ 180001000  (imports core_add)  (tail call)
```

Projects made by an earlier version are upgraded when they are opened.
What newer versions find in binaries (functions, the addresses taken)
is filled in by adding the same files again: unchanged files are not
analysed again, only scanned for functions.
An unchanged file is also scanned again when a debug file turns up for it
(for example with a new `--debug-dir`). `info` shows which debug file a
binary uses, or what was looked for.

How libraries are found, per format:

- **ELF:** `DT_RPATH` (when there is no `DT_RUNPATH`), `LD_LIBRARY_PATH`,
  `DT_RUNPATH`, `/etc/ld.so.conf`, then the standard directories. `$ORIGIN`
  is expanded. The interpreter (`PT_INTERP`) is recorded as a dependency too.
- **PE:** the program's directory, the system directories (`System32`, or
  `SysWOW64` for 32-bit programs), then `PATH`. Names are matched
  case-insensitively. API sets (`api-ms-win-*`, `ext-ms-*`) are virtual DLLs
  that Windows maps at load time. They are recorded but not looked up.
- **Mach-O:** `@rpath` (from `LC_RPATH`), `@loader_path`, `@executable_path`
  and absolute install names.

A candidate file is only used if its format and architecture match the
binary that needs it. A 32-bit program is never linked to a 64-bit DLL of
the same name. Symlinks to the same file count as one library.

How imports are resolved, per format:

- **PE:** by name or ordinal in the named DLL, following forwarders
  (`NTDLL.RtlAllocateHeap`, `DLL.#12`) when the target DLL is in the project.
- **Mach-O:** in the named library (two-level namespace) and the libraries
  it re-exports.
- **ELF:** breadth-first through the dependency tree, which is the dynamic
  loader's search order. The library named by the symbol's version
  requirement is tried first, versions must match, and strong definitions
  win over weak ones.
- **Objects:** another member of the same archive, then any object of the
  same format and architecture in the project.

Weak undefined symbols that nothing defines (`__gmon_start__`, ...) are
normal. `unresolved` only counts them when it reports on the whole project.

### What a binary does

Each time the project changes, every function gets behaviour tags from
the APIs it calls: `network`, `network-server`, `dns`, `http`, `tls`,
`file-read`, `file-write`, `file-delete`, `file-enumerate`,
`registry-read`, `registry-write`, `process-create`, `shell`,
`process-inject`, `process-enumerate`, `process-kill`, `thread`,
`dynamic-load`, `memory-exec`, `crypto`, `compression`, `anti-debug`,
`privileges`, `service`, `input-capture`, `screen-capture`, `clipboard`,
`environment`, `system-info`, `ipc`, `gui` and `com`. The APIs are known by
name: imports (`connect`, `CreateFileW`, `RegSetValueExW`, `WinHttpOpen`,
...), functions in statically linked code named like them, and Go's
standard library (`net.Dial`, `os/exec.(*Cmd).Start`, `crypto/tls.*`).

A function that calls such an API gets the tag directly; its callers get
it too, through local calls and through imports resolved to functions in
other binaries of the project (a call to a library function that writes
files makes the caller `file-write` too). `db capabilities BINARY`, the
binary's page and the MCP `capabilities` tool show the summary:

```
$ kire db app.db capabilities caps.exe
DOES                CALLERS     APIS    REACH  APIS
file-read                 1        0        2  CreateFileW
http                      1        0        2  WinHttpOpen
registry-write            1        0        2  RegSetValueExW
process-create            1        0        1  CreateProcessW
```

### Known constants

Functions that use the constants algorithms are built from are found
too, in stripped binaries as well: AES's S-boxes, T-tables and round
constants, SHA-1's, SHA-256's and SHA-512's round constants and initial
values (SHA-224 and SHA-384 told apart from them by the halves their
numbers share), MD5's sines, RIPEMD-160's, Blowfish's, ChaCha20's and
DES's tables, the CRC-32 tables (and CRC-32C, and most significant bit
first), the base64 alphabets and deflate's length and distance tables,
and (since change 701) Camellia's, SM3's, SM4's, Keccak's (SHA-3),
Whirlpool's, xxHash's, MurmurHash3's, CRC-64's and Adler-32's. A
table counts where its first entries are in the data, in a row, and the
functions are those whose code takes an address within it; numbers kept
in code count where a function holds several of a set as immediates.
Each function gets the behaviour tag of what the algorithm does
(`crypto`, `checksum`, `encoding`, `compression`) with the constants as
its reason, and its page in the viewer, the API's `/api/function/ID`
(`consts`: the algorithm, the constant and where it is) and the MCP
function tool say which algorithm it is likely part of:

```
Uses known constants of: aes (AES Te0, AES Te1, AES Te2, AES Te3, AES rcon)
```

On OpenSSL and zlib stripped (gcc and clang), every function named this
way is one whose real name fits the algorithm (64 and 14 functions); the
corpus's stripped pass checks it for every program (`Known constants`).
SHA-2's initial values are BLAKE2's too: such a function is said to be
either.

The constants are a text file, `src/consts.txt`, built into Kire (one
`algo` line per algorithm: its tag, kind and the names a function using
it may have; a `table` with its entry width, whole length and first
entries; a set of `numbers` with how many of them a function must hold
and the sets that rule it out). Values are written as numbers, not
bytes, and looked for in the binary's own byte order, so a big-endian
binary's tables are found as a little-endian one's are (before change
698 only little-endian; `KIRE_CONSTS_LITTLE_ONLY` brings that back).
On 32-bit MIPS a number counts when the code makes it from its halves
(`lui`, then `ori` or `addiu`), a 64-bit one by both halves, and a
table's users are found through the addresses the code makes (`lui` and
`addiu`, the GOT plus `%lo`); on 32-bit ARM from `movw` and `movt`, and
through a literal pool's word added to the pc, `adr`, or `movw`/`movt`,
followed to the offsets read from gcc's section anchors (one address for
all of an object's tables). The file's head describes the format.

More constants are read from files of the same form, which the project
keeps (their text, so it opens with them on another computer):

```
kire db proj.db consts add mycrypto.txt
kire db proj.db consts list
kire db proj.db consts remove 1
```

A file is read after the built-in set and the files added before it, so
`algo=aes` names the built-in AES and a label a file defines serves the
files after it. A file with errors is not added, all its errors given
with their file and line (`mycrypto.txt:7: ...`); a file that can no longer be read (it used a
label of a file removed since) is listed with its errors and not used.
Adding or removing a file finds the functions using known constants
again in every binary, and their behaviour tags; binaries added later
are looked at with them too. A file of one's own:

```
algo sm4 id=sm4 kind=crypto names=sm4
table SM4 S-box | algo=sm4 width=1 length=256
    d6 90 e9 fe cc e1 3d b7 16 b6 14 c2 28 fb 2c 05
numbers SM4 FK | algo=sm4 min=3
    a3b1bac6 56aa3350 677d9197 b27022dc
```

### Comparing two binaries

`db diff A B` compares two binaries of the project function by function:
two versions of a program, two compilers' builds, or a stripped copy
against one with symbols. It says which functions are identical (the same
code, addresses aside), which changed and how much, and which are only in
one:

```
$ kire db p.db diff diff-v1 diff-v2
diff-v1 (15 functions) and diff-v2 (13 functions): 12 matched (11 sure, 1 possible), 9 identical, 3 changed; 3 only in diff-v1, 1 only in diff-v2
matched by: calls 2, fingerprint 1, name 9

changed (least alike first):
   64.7%        10b0 main                                   10c0 main                             (name)
   90.1%        12e0 bump                                   1300 sub_1300                         (calls)

possible: not sure enough to carry names over (least alike first):
   53.3%        1300 clear                                  1320 sub_1320                         (calls)
...
```

(`diff-v2`, stripped, is the next version of `diff-v1`: `bump` changed,
`clear` is gone and `longest` new; the guess that pairs them is only
possible.)

`db facts BINARY` prints what each function computes, fact by fact (a
store, a test, a return, a call, as canonical text), with the address of
the instruction each comes from; `--generic` names every register,
parameter and local `x`, adds a sum's constants into one and prints a
branch's condition as the compare that set its flags, to match code
inlined into other functions (`tools/inline/match_facts.py`).

It matches in stages, each taking only what the ones before left: the
same name (functions with symbols in both; not with `--ignore-names`);
the same code with addresses masked; the same strings; the same
fingerprint (the strings, library calls and constants a function uses and
the shape of its control flow), each when one function on each side has
it. Then outwards from the pairs found: the callees at the same place in
two matched functions' call sequences, the other callees and callers, the
entries at the same offset of two tables of functions (a struct of
callbacks), taking the pairs that are each other's best by a margin, in
rounds. Last, what is left that shares a string, a constant or a library
call, most alike first. How alike two functions are (0 to 1): their
instructions by kind, their blocks, edges and loops, the strings,
constants (in the code and loaded from read-only data), struct member
offsets and library functions they use, and how many of their callees and
callers are matched to each other.

Every pair is *sure* or only *possible*. A wrong pair is worse than a
missed one: it says "this is `luaK_ret`" as plainly as a right one, and a
name carried over from it misleads, and spreads to the functions named
after it. A pair is sure when the code is identical or the names are
the same, or when the two are alike enough (70-75%, by how they were
found), of similar size, with their matched callers and callees mostly
matched to each other's, and well ahead of the next candidate on either
side; the rest are possible. `--carry` gives the second binary's
functions without a name the names (and function comments) of the ones
they matched surely in the first: a stripped build named after one with
symbols, or a new release after the old one you annotated.
`--carry-possible` takes the possible pairs' names too, each with a
comment that says the match isn't sure. `--all` lists the identical
pairs too, `--json` gives it all as JSON (`sure` per pair, `margin`,
`agree` and `disagree`: what decides it). In the viewer, *Compare* shows
the same (the sure and the possible pairs apart, least alike first,
linked to each function, and a button to carry the names over);
`GET /api/diff/A/B[?ignore_names=1&all=1]` and `POST
/api/diff/A/B/carry` (`{"possible": true}`) are its API, `diff_binaries`
and `carry_names` the MCP tools.

Each pair's *side by side* link shows the two functions' code next to
each other: their decompiled code (or their disassembly) aligned line by
line, addresses aside (`sub_4012a0` and `sub_4013b0` are alike), the
lines that changed, that are only in the first and only in the second
marked. `GET /api/function/A/versus/B[?code=disasm]` is its API (the
rows, each `same`, `changed`, `only-a` or `only-b`, and their counts),
`compare_functions` the MCP tool.

How well it matches, where the answer is known (`tools/diff/score.py`:
the pairs against the functions' own names, or against the same address
for a stripped copy; matched with `--ignore-names`), as precision (of the
pairs, the right ones) and recall (of the functions in both, the ones
matched right), for the sure pairs and for all:

| binaries | sure: precision | sure: recall | all: precision | all: recall |
|---|---|---|---|---|
| Real releases, the older with symbols against the newer stripped (`corpus.py --pairs`): zlib 1.3 against 1.3.1 (gcc, clang), Lua 5.4.6 against 5.4.7 (gcc, clang), curl 8.9.1 against 8.10.1 (gcc) | 100% each | 96.3%, 96.2%, 99.7%, 98.8%, 86.6% | 100% each | 96.3%, 96.2%, 100%, 99.8%, 94.7% |
| Across compiler versions: Lua 5.4.6 with gcc 12 against 5.4.7 with gcc 14 stripped (`--pairs`) | 100% | 97.8% | 99.7% | 99.4% |
| gcc 12 with symbols against gcc 14 stripped (`-O2`): Lua 5.4.7, Lua 5.4.6 against 5.4.7, SQLite (a shared library), bzip2 | 100%, 100%, 100%, 100% | 98.2%, 97.8%, 94.5%, 94.4% | 99.7%, 99.7%, 99.5%, 100% | 99.6%, 99.4%, 96.3%, 97.2% |
| Lua 5.4.6 against 5.4.7 (gcc), and against 5.4.7 stripped | 100%, 100% | 99.6%, 99.7% | 100%, 100% | 99.9%, 100% |
| with symbols against stripped (gcc): SQLite, BusyBox | 100%, 100% | 96.7%, 98.5% | 100%, 99.9% | 96.7%, 98.5% |
| gcc against clang (`-O2`): curl, Lua (tuned on) | 99.5%, 99.7% | 47.1%, 56.2% | 98.1%, 96.8% | 86.0%, 87.4% |
| gcc against clang: SQLite, BusyBox, bzip2, zlib (minigzip), tinyxml2 | 98.8%, 100%, 100%, 100%, 98.1% | 24-51% | 81.7-100% | 44.6-85.2% |
| gcc against clang, the hold-out: zstd, jq, nginx | 99.3%, 99.6%, 99.5% | 32.9%, 42.6%, 56.0% | 93.1%, 94.4%, 98.2% | 66.2%, 82.0%, 92.6% |

The first row is the usual case: an old build you have symbols for (or
named yourself) against a newer one without. Two compilers' builds (gcc
against clang) are the hardest test, not the usual case.

(A name two functions have, `f` and GCC's `f.part.0`, or two static `f`s,
isn't counted either way; nor are C++'s complete and base object
constructors told apart.) Two compilers' builds of one source are the
hard case: few functions are identical, and each compiler inlines
different ones, so a pair can be alike and still wrong (`luaG_typeerror`
in one is `typeerror` with it inlined in the other); there half the
functions are matched surely. What is missed is mostly small functions
alike in everything but a field (`lua_gethook`, `lua_gethookmask`), and
C++'s many small methods (tinyxml2). OpenSSL's 13,000 functions take 18
seconds.

### Browsing a project in the browser

```sh
kire db app.db serve            # then open http://localhost:8080/
kire db app.db serve --port 9000
kire db app.db serve -I ~/src/myproject   # where the sources are
```

`serve` starts a small web server for viewing the project:

- **Overview:** the dependency graph. The binaries you added are in the
  first column, and each column further right is one step further down the
  load chain. Missing libraries are drawn dashed in amber. Point at a
  binary to highlight its links, and select it to open it.
- **A page per binary**, with a *Go to address* box (an address as a
  crash report gives it: see [Going to an address](#going-to-an-address)),
  and tabs:
  - overview: what it does (see [What a binary does](#what-a-binary-does)),
    what it was built with (languages, Go modules, Rust crates), what it
    needs and what uses it, imports grouped by the library that provides
    them, hashes and build ID;
  - dependency tree, or the libraries in load order;
  - imports, each linked to the binary and symbol that provides it, its
    name to the function when the library's functions are in the project,
    and how many times the binary calls it: the count opens the calling
    functions and their call sites, found in the binary itself whether or
    not the library was analysed (as `import-callers`);
  - exports, with which binaries import each one;
  - functions: search by name or address, pick what they do (`network`,
    `file-write`, ...), and sort by address, name, size, or number of
    calls or callers;
  - types: search by name, pick a kind, and sort by name, size, number of
    members or of derived classes;
  - recovered structs: each struct recovered from the whole program, with
    the functions whose parameters point to it; renamed here, or copied
    into the declarations to name its fields (see [Structs from the whole
    program](decompiling.md#structs-from-the-whole-program));
  - sections (each opens in the data view);
  - data: the loaded sections, raw and parsed (see
    [The data view](#the-data-view));
  - strings (each opens in the data view).
- **A page per function:** where it was found (or which function, with the
  same code, its name comes from) and what it does; then its disassembly
  in Intel or AT&T syntax; then what it calls and what calls it (across
  binaries, through imports) as tables or as a **call graph** (callers
  some levels up, callees some levels down, a box per function: select
  one to go to its call graph; a dashed line where an address is taken
  rather than called, blue when it is a callback given to a library
  function soon after: the line's tip says which, `RegisterClassExW`,
  `SetTimer`, `CreateThread`), where its address is taken and the addresses it
  takes; and last its exception handling, when it has any. Calls and function names in the disassembly are links,
  and so are addresses of data, in the disassembly and the decompiled
  code (globals, strings, vtables, constants read from `.rodata`): they
  open the data view there.
  Beside the disassembly, a second pane shows the original source (with
  debug information) or the function decompiled to pseudo-C (see
  [Decompiling](decompiling.md#decompiling)); a badge at the top of the pane says which
  (green *Original source*, purple *Decompiled*). In the decompiled code,
  select a variable to see its type and give it a name or a type;
  a middle click (or Shift+click) on a variable, register or label, in the
  decompiled code or the disassembly, marks every place it appears (a
  register with its other sizes: `eax` marks `rax`, `ax`, `al`), to
  follow it through the function; the same again, or Esc, clears them;
  *Prototype* (beside *Rename*) gives the function its C prototype (see
  [Telling the decompiler about types](decompiling.md#telling-the-decompiler-about-types));
  *Copy as C* (also on a read-only server) copies the decompiled code as
  C that compiles alone, for Compiler Explorer (see [C that
  compiles](decompiling.md#c-that-compiles)); if the
  browser won't let the page copy, the code is shown selected (to copy
  with Ctrl+C) with a link to download it as a `.c` file. As the disassembly scrolls, the pane
  follows and marks the line the code at the top comes from, pointing at
  an instruction marks its line, and pointing at a line marks all of its
  instructions (selecting it scrolls to them). Each run of instructions
  shows its line number. *Source vs decompiled* puts the two side by side
  instead, tied through the instructions each line became (pointing at a
  line marks the lines it corresponds to on the other side), under the
  scores for how close they are (see [How close it gets](decompiling.md#how-close-it-gets)).
  *Recompiled vs binary* compiles the decompiled code with the compiler
  and options the binary was built with (on the viewer's machine, or a
  compile server picked there) and shows its machine code next to the
  binary's, aligned, the differences marked, with the scores (see
  [Recompiled and compared](decompiling.md#recompiled-and-compared)).
  The listing marks where each basic block starts and the jumps that lead
  there (*Basic blocks*); *Graph* draws the function's control flow
  graph instead: a box of instructions per basic block, arrows green
  where a condition holds, red where it doesn't, blue for jumps, purple
  for switch cases, dashed for loops back; zoom with the buttons or
  Ctrl+wheel, drag to pan, select a block to mark its arrows. In the
  decompiled code, the functions it calls are links.
  The page also shows the function's exception handling: its handler, the
  protected ranges and what each does, with links to the catch funclets
  (or, on a funclet's page, to the function it belongs to); the
  disassembly marks where protected ranges begin and end and where
  landing pads and handlers start.
  The code is read from the binary on disk, so the page says so when the
  file has moved or changed since it was added. Source files are looked
  for at the path recorded in the debug information, then by the end of
  that path under the `-I` directories, the binary's directory and the
  project's directory (and the directories above them). A project made on Windows
  can be served from WSL, and the other way round: `C:\dir` and
  `/mnt/c/dir` are taken to be the same place.
- **Download as C** on a binary's page: the whole program decompiled as
  one C file (see [C that compiles](decompiling.md#c-that-compiles)).
- **A page per type:** its layout as a table of offsets and sizes, with
  the padding between members shown; base classes and member types link
  to their own pages. Then its methods, each linked to its code (through
  the vtable for virtual ones, by name for the others), its vtables with
  the function in each slot (thunks and inherited functions are marked),
  the classes that derive from it, and the same type in other binaries,
  and the type as a C++ declaration. A function page says which vtables
  the function is in.
- **Functions:** search the functions of every binary.
- **Types:** search the types of every binary.
- **Analysis** (in the header): whether the analysis is up to date,
  updating after a change, or held for a batch of changes (select it to
  hold or resume).
- **Declarations:** the project's C declarations for the decompiler, with
  the problems found in them (by line) and how the structs are laid out
  (for a binary of your choice).
- **Headers:** look a name up in the project's header files (a
  function's prototype as written, a struct laid out, a macro), the
  directories of headers with how each was read and its problems, and
  adding one (see [Header files](decompiling.md#header-files)). Pointing at a call in
  the disassembly or the decompiled code shows the prototype of what it
  calls, and where it is declared.
- **Symbols:** where a name is defined and who imports it (substring, or
  `*` and `?` wildcards).
- **Strings:** search across every binary. Where a string is used links to the instruction in its function (the function page opens there, with the instruction marked).
- **Unresolved:** missing libraries and imports that nothing provides.
- **SQL:** a query console over the schema below.
- **Compiler:** like [Compiler Explorer](https://godbolt.org), with your
  own compile servers ([compile-mcp](developing.md#compiling-test-programs-compile-mcp)):
  pick a server, a compiler (gcc, clang, cross compilers, MSVC from an
  EWDK), the language, architecture, optimisation and flags, and see the
  source as the compiler's **assembly** (directives and debug sections
  left out), or as the program it makes **disassembled** or
  **decompiled** by Kire (the source's functions only, each
  decompiled one scored against the source). Each source line has a
  colour and the code it became has the same; point at either side to
  see the other. It compiles as you type (or Ctrl+Enter); the files can be
  downloaded, and the program added to the project. Servers given with
  `--compile-server` are fixed; more can be added on the page (kept in
  `compile-servers.json` in your configuration directory, not in the
  project). Compiling works read-only too, on this machine.

The pages work offline (nothing is loaded from the internet) and follow
the system's light or dark setting.

The address bar holds the whole view, so a link (or a bookmark in the
browser) opens exactly what was on the screen: on a function's page the
listing or the graph, the syntax, what is beside the disassembly, the
options (`bytes`, `srclines`, `blocks`) and the selected instruction
(`at`, set by selecting an address in the listing), for example
`#/b/3/f/1040?view=graph&syntax=att&at=1088`; searches and sorting in the lists;
and on the Compiler tab the source, the compiler and every option (packed
into `?s=`). Switching between the listing and the graph, the syntax or
what is beside the disassembly makes a browser history entry, so Back
returns to the previous view.

A function's address is the binary's id and the function's address
(`#/b/3/f/1040`: binary 3, the function at 0x1040), so it stays the same
when the binary is scanned again; an address inside a function opens the
function with that instruction selected. (Links of the older form,
`#/f/ID`, still work and are turned into the new one.) A type can be
linked the same way, by its binary and name (`#/b/3/t/cfg`), as well as
by its id in the project (`#/t/ID`). The page's title
names what is shown, the binary it is in and the project (`main · zoo – demo.db`).
`GET /api/binary/ID/function/ADDR` gives the function at or around an
address (`id`, `address`).

**Changing the project from the page:**

- **Names:** "Rename" on a function's page gives it a name. The name is
  shown instead of its symbol everywhere: in lists, calls and callers, the
  disassembly, the decompiled code, and the CLI (`db functions`). An
  empty name goes back to the symbol.
- **Comments:** a comment on the function (on its page), and on any
  instruction (✎ beside it in the disassembly). Instruction comments show
  above the instruction and in the decompiled code.
- **Bookmarks:** "☆ Bookmark" on a function's page; the Bookmarks view
  lists them with their notes.
- **Binaries:** "Add binaries…" in the sidebar adds files by their path on
  the server's computer, or uploads them from the browser (they are kept
  next to the project, in `PROJECT.files/`), with or without the libraries
  they need. A binary's page can remove it from the project.

Disassembly and decompiled code are made from the binary itself when
asked for: the project keeps what the analysis found and, if asked, the
files themselves.

- **On another computer:** a project copied with its binaries finds
  them in the same folders beside it (`demo/corpus.db` and
  `demo/corpus/gcc-O2/lua-gcc`: by the end of the path each was added
  from, checked by its SHA-256).
- **Events (Windows):** `db PROJECT events BINARY` (MCP's `event_map`,
  the API's `GET /api/binary/ID/events`) is the way into "what happens
  when I click X?": each window class (its window procedure) and dialog
  (its caption and dialog procedure) with what handles each message
  (`WM_COMMAND`, `WM_PAINT`, ...) and command (the menu item or control
  it is), the calls each makes and the line of the decompiled code it
  starts on; then the other callbacks (timers with their id and period,
  threads, hooks, enumeration callbacks) with where each is registered.
  The decompiler finds each message's code by running the procedure's
  tests with the message known (and, for `WM_COMMAND`, each command id
  the resources or the code have): a test on anything else goes both
  ways, and what any message the code doesn't test reaches (the default
  procedure, the epilogue) is left out. So it follows a `switch` and its
  jump tables, a tree of range tests (`msg <= 5`, `msg > 15`), a chain
  of subtractions, copies of the message, and code two cases share; the
  keys of `WM_KEYDOWN` and `WM_KEYUP` (`VK_ESCAPE`, `VK_F1`, `'A'`),
  `WM_CHAR`'s characters and `WM_SYSCOMMAND`'s commands (`SC_KEYMENU`)
  are broken down as `WM_COMMAND`'s ids are, and each handler's calls
  are the decompiler's own list (calls inside others' arguments too, in
  the order they run)
  (`WM_CREATE` starting the thread the Count windows command starts
  too); messages with the same code are listed together, code most of
  a big procedure's messages run once as `(most messages handled)`. The
  lines and calls are the decompiled code's (kept, or made and kept);
  without that reading (`KIRE_DISPATCH_OFF`, or a procedure whose
  parameters are neither named `msg`, `wparam` nor typed `(HWND, UINT,
  WPARAM, LPARAM)`) the handlers are read from the code's text, where a
  value is a command only under WM_COMMAND (or WM_NOTIFY): WM_SIZE's 2
  is no IDCANCEL. A class name the registering function is given
  (`wc.lpszClassName = a2`) is named from the strings its callers pass
  (`"msaoleClass1"`); a window procedure passed to the program's own
  wrapper gets the class name passed with it in the same call, or, when
  the wrapper takes a number into a table of names (`*(a1 * 4 +
  0x302883c8)`, MSACCESS's RegisterWindowClass), that table's string for
  the caller's number. `--name` (MCP's `name_callbacks`) names the callbacks
  that have no name yet for what registers them (`GuiTest_WndProc`,
  `AboutGUITest_DlgProc`, `TimerProc_7`, `ThreadProc`,
  `HookProc_MSGFILTER`, `EnumWindowsProc`).
- **Names guessed for a stripped binary:** `add` names the functions
  that have no name (since change 520; `add --no-guess-names`, or `db
  PROJECT guess-names BINARY` later, MCP's `guess_names`) from the kinds
  of evidence measured right often enough on binaries with symbols
  (`tools/names/measure.py`): a message of its own that
  starts with its name as `__func__` writes it (`"SDL_DrawLines():
  dst"`: `guess_SDL_DrawLines`; 13 of 13 functions right on SDL3); a
  table of names and functions in its data (records of a pointer to a
  name and a pointer to the function, at least three in a row:
  Lua's `luaL_Reg`, `{"getupvalue", db_getupvalue}`: `guess_getupvalue`;
  145 functions of gcc's stripped Lua, 136 of a static one, all named as
  Lua registers them; change 520); the known constants it uses (see
  [Known constants](#known-constants): `guess_sha256_block` where it
  holds SHA-256's round constants, `guess_sha256_init` where only its
  initial values, `guess_aes`; 122 of 135 functions with a right word
  on 14 builds; change 703); and a
  wrapper of one import (one call, at most 32 bytes, its address taken
  nowhere: a callback is named for what registers it), named as a wrapper
  because what it does is certain and what it is called is not
  (`_lock_file` wraps `EnterCriticalSection`: `guess_EnterCriticalSectionWrapper`;
  `guess_fopen64_wrapper` on Linux: the binary's own style where it has
  names, else the OS's). A guess starts `guess_`, so it never passes for
  a real name and guesses group in the function list; it ranks below
  every other name (a symbol, a library function matched by its code);
  the function's comment says what it was guessed from. Renamed
  (`rename_functions`), it is a name like any other. Messages that name
  a call (`"CreateFileA() failed"`), a function's strings and the
  imports of larger functions were measured too, and too seldom right
  to name from.
- **The file as bytes:** `db PROJECT file BINARY` shows where the
  file's headers, sections, signature and overlay lie (what is past the
  image, not loaded: an installer's or dropper's payload; MCP's
  `binary_info` says `overlay` too). `db PROJECT file BINARY OFFSET
  [--length N]` reads bytes by file offset, not address (a header a
  self-extractor reads from inside the DOS header), saying which section
  and address they are loaded at; `--inflate auto|zlib|gzip|deflate`
  inflates from there and says what came out (a PE DLL, an archive);
  `--scan` lists what is embedded from OFFSET, or in the overlay
  (executables, archives, zlib and gzip streams that inflate);
  `--carve` writes the bytes from OFFSET (`--length`, inflated with
  `--inflate`) beside the project, in `PROJECT.carved/`, and adds them as
  a binary of their own. MCP's `file_bytes` and `carve`; the API's
  `GET /api/binary/ID/file?offset=&length=&inflate=&scan=1` and `POST
  /api/binary/ID/carve`.
- **Packed programs unpacked:** `db PROJECT unpack BINARY` runs a packed
  PE's own stub (UPX's, or a packer of the program's own) in the
  emulator from the entry point until it runs code it wrote itself
  outside the stub's section: the original entry point. The image then
  in memory is written as a PE again, beside the project in
  `PROJECT.carved/NAME.unpacked.exe`, and added as a binary: the
  sections with their bytes from memory, the original entry point, and
  an import table rebuilt (section `.rsounp`) from what the stub looked
  up with `GetProcAddress`, at the slots it put it in. Its facts say
  where it came from (`--build`, MCP `binary_info`: `unpacked: from
  app.exe; packer: UPX 4.22; original entry point 0x401200; ...`), and
  it is analysed as any other binary. Windows functions a stub calls
  have stand-ins (`LoadLibrary`, `GetModuleHandle`, `GetProcAddress`,
  `VirtualProtect`, `VirtualAlloc`, `ExitProcess`, ...); a stub that
  needs more stops and says where. PE programs and DLLs, 32- and 64-bit
  x86, and x86-64 and AArch64 Linux programs (UPX's stub run with
  Linux's system calls to where it opens the program interpreter, or, a
  static program, goes into the program it wrote over its first segment;
  the program written back with section headers made from its segments,
  and on AArch64 its PLT found by its code: `KIRE_UNPACK_AARCH64_OFF`,
  `KIRE_UNPACK_DATA_SEGMENTS_OFF`). A program
  decrypted in place, in its own segments (VMProtect's stub, run from
  DT_INIT), is stopped where it goes into the code it wrote, and
  written out as it then is in memory, with that address as its entry
  point (`KIRE_UNPACK_IN_PLACE_OFF`). A Windows stub that finds kernel32 by
  itself (ASProtect's loader: from its entry's return address down to
  an `MZ`, then the export table read) finds one of the emulator's,
  whose functions are its stand-ins (`KIRE_UNPACK_KERNEL32_OFF`); a
  later stage decrypting itself in its own section isn't taken for the
  program (`KIRE_UNPACK_SAME_SECTION_OFF`); a loader that writes the
  program over its own first stage, in its entry's section, is stopped
  where it jumps there from elsewhere (not where it calls a `ret` it
  wrote there; `KIRE_UNPACK_OWN_SECTION_OFF`); a message box it shows is
  answered OK, and `unpack` says what it said: VMProtect's demo program, 452.7
  million instructions. The stand-ins' addresses read as Windows XP's
  system call stubs (`mov eax, N; mov edx, 0x7ffe0300; call [edx]`),
  whose call leads to the stand-in numbered N wherever the stub was
  copied: ASProtect checks ntdll's functions for hooks and runs copies
  of their first instructions. ASProtect (Ardamax's DPBJ.exe): 146.9
  million instructions to its program's entry point, 384 imports
  rebuilt. The emulator is a processor of its own to a
  program that asks (`cpuid`: an Intel one, one core, no hypervisor),
  not the computer it runs on. A self-extractor is run the
  same way: the files it writes (Windows' file functions over files of
  the emulator's own, its own file and resources to read) are kept in
  `PROJECT.carved/NAME.extracted/`, the programs and libraries among them
  added, with what it would start. A program on msvcrt.dll's start-up
  (Visual C++ 6's) runs through it (`__set_app_type`, `__getmainargs`,
  `_initterm` calling its initialisers, `_acmdln`), and a library it
  writes and then loads (a two-stage self-extractor) is loaded as a
  loader does: placed, relocated, its imports filled, its `DllMain`
  run, `GetProcAddress` giving its functions (the Ardamax stub: its DLL
  stage, then the keylogger's seven files and the program it would
  start). A program carrying a RAR archive
  after it has the archive's files taken out without running anything
  (`src/rar.rs`: RAR 1.5-4's headers, RAR 2.0's method and stored files,
  solid archives, each file checked by its CRC32): RAR 2.50's OS/2
  self-extractor gives its 23 files, its OS/2 programs among them added.
  An OS/2 program's stub runs too (with `KIRE_RAR_OFF`, or when there is
  no archive the reader knows): OS/2's functions have stand-ins
  (DosOpen, DosRead, DosWrite, DosSetFilePtr, DosQueryFileInfo,
  DosAllocMem, DosGetInfoBlocks, DosExit and the rest a C library's
  start-up calls; handles small numbers as OS/2's; the program's own
  file its LX bytes; its entry given the module handle, environment and
  command line), and its thunks to 16-bit functions (`Vio16GetAnsi`,
  `Kbd16CharIn`: a `jmp far` to a `call far` in a 16-bit object, named
  so in the functions) return 0. RAR 2.50's OS/2 stub runs 41.8 million
  instructions to its exit and writes the same 23 files as the reader.
  `db file --scan` lists such an archive's files. MCP's `unpack`; the API's `POST
  /api/binary/ID/unpack`.
- **The emulator checked against Unicorn:** `tools/emucheck/emucheck.py`
  runs the same code as the emulator in
  [Unicorn](https://www.unicorn-engine.org/) (`pip install unicorn`),
  from the emulator's own state at an address, and says at which
  instruction the two first differ and in which registers or flags.
  Nothing is run natively, so it works on any sample, protected or not
  (`KIRE_EMU_SNAPSHOT=DIR KIRE_EMU_SNAPSHOT_AT=ADDR kire db P unpack
  BIN`, then `python3 tools/emucheck/emucheck.py DIR`; any `db P run`
  that reaches the address works too). Calls into the emulator's
  stand-ins, rdtsc and cpuid take the emulator's results. 32-bit code
  gets fs and gs through descriptors whose bases are the emulator's
  thread blocks, so reads and writes through them reach the same memory
  in both. `EMUCHECK_WATCH=START-END` prints Unicorn's writes there and
  from where. VMProtect's stub: the first 60,000 instructions from
  DT_INIT the same.
- **Binaries kept in the project:** `db PROJECT add` keeps the bytes of
  the binaries it adds compressed in the project (not those of the
  system libraries, added with their exports only), so the project needs
  nothing else: on another computer, or from the other system (a file
  added from WSL, read by a Windows MCP server). `--no-embed` doesn't
  keep them, `--embed` keeps all the project's binaries, system
  libraries too; `db PROJECT embed [BINARY...]` afterwards (all of them
  without BINARY; `--remove` to stop). `db PROJECT add --again FILE`
  of a binary whose file is gone (or is on the other system: give the
  path as the project has it) reads the kept copy. `db PROJECT extract
  BINARY OUT` writes a binary back byte for byte (checked by its
  SHA-256).
- **Code kept in the project:** a function's disassembly and decompiled
  code, once worked out, are kept and shown from there the next time
  (`code_cache`; `db add` works out the decompiled code of the files
  given). Each is stamped with the format of what is kept
  (`store::CODE_FORMAT`), the project's generation, which only headers
  added, read again or removed move on (they may touch any function),
  and the build that made it: code an older build made stays current
  while the format and the generation are (a new architecture alone
  doesn't mean decompiling a big library again), and `db PROJECT cache
  --refresh [BINARY...]` makes it again with this build (to have what
  the decompiler does now). A change drops the code it
  touches, the rest stays: a name given, the function's and its
  callers' (and those taking its address; an exported function's
  callers in other binaries too: an import by ordinal only, `#505`, is
  called by the name given its function in the library, in every
  importer); a comment, a variable or a jump table,
  the function's; a prototype, the function's and its callers'; the
  analysis finding something else about a function, its and its
  callers'; the declarations, the code that names what changed in them
  (and what uses that: a prototype taking a typedef that changed); a
  struct recovered from the program changing or named, the code that
  names it and the functions whose parameters or results point to it
  (with their callers; all of the binary's when a global's struct
  changed); an import resolved to another binary, or no longer (a
  binary added or removed), the functions that call it. So nothing out
  of date is shown (it is worked out again), and the rest stays: after
  renaming a function or adding a struct, a search of the decompiled
  code decompiles a few functions again, not all. (Declarations,
  recovered structs or struct names changed by another program than
  Kire make all of it out of date, as what changed isn't known.)
  `db PROJECT cache --fill [BINARY...]` works out every function ahead
  (a project to take elsewhere), `db PROJECT cache` says how much is
  current, and how much of that an older build made, by binary (MCP's
  `decompile_status`), `--clear` drops it; `--fill --decompiled` only
  the decompiled code, several threads at once as `add` does (SDL3's
  8,099 functions in 21 s on two cores, against 83 s with the disassembly
  too; change 519). A
  project served `--read-only` keeps nothing new.

Names, comments and bookmarks belong to the binary's content (its SHA-256),
not to its row: they survive removing and adding the binary again, and
apply to every copy of it. They are in the `user_names`, `comments` and
`bookmarks` tables.

An import can be named too, for every binary importing it, whether or not
the library is in the project: a library that exports only ordinals
(MSJET35's `#101`), or one the project doesn't have.

```sh
kire db app.db import-name msjet35.dll '#101' JetInit   # an empty name takes it back
kire db app.db import-name                              # the imports named
```

MCP's `rename_functions` does the same for `function_id`
`msjet35.dll#101` (or `LIBRARY!IMPORT`); when the library's function is in
the project, that function is named instead (and its importers show the
name, as above). The names are in `user_import_names` (library, import,
name) and in `annotations`.

`--read-only` serves the project without any of this. Reading never
changes the project: the API reads through read-only connections, and SQL
console queries are limited to 5,000 rows and 10 seconds. Changes are
POST, PUT and DELETE requests with a JSON body; a page on another web site
can't send those without asking the server first (which it never allows),
and requests must name this machine in their `Host` header.

By default the server listens only on this machine (127.0.0.1). To let
other machines connect, use `--bind 0.0.0.0`; anyone who can reach the
port can then read the whole project, and, without `--read-only`, change
it and make the server add any file it can read. The MCP endpoint
(`/mcp`) asks for a token then (see "MCP server").

You can keep `serve` running while you add files to the project. Reload
the page afterwards to see the new binaries.

### Going to an address

A crash gives an address; each binary's page has a *Go to address* box
(and `db at BINARY ADDRESS`, MCP's `what_is_at`, `/api/binary/ID/goto?q=`)
that takes it as the report writes it:

- `0x4012a3` (or `4012a3`, `00000001``400012a3` as WinDbg writes it);
- a glibc backtrace line, `./prog(+0x12a3) [0x55d4c00012a3]` or
  `./prog(main+0x1a) [0x...]`: the part in parentheses (the address in
  brackets when they are empty);
- a module and an offset, `prog.exe+0x12a3` (from the image base on
  Windows: an RVA) or WinDbg's `prog!main+0x1a`;
- a sum, `0x55d4c00012a3-0x55d4c0000000` (the address minus where the
  program was loaded, for a position-independent one), with names in it
  (`main+0x1a`, `+#26` for decimal).

An address in code opens the function there with the instruction marked
(the one it is inside, if it falls in the middle of one) and the line of
the source or the decompiled code beside it; when the instruction before
is a call, the address is one it returns to (a backtrace's frames after
the first) and the call is marked too. Any other address opens the data
view there.

```
$ kire db app.db at lua './lua(luaL_checkinteger+0x2b) [0x55d4c000116a]'
(the part in parentheses of a backtrace line; luaL_checkinteger at 0x24bc0)
0x24beb in .text, file offset 0x24beb
in function luaL_checkinteger (+0x2b)
after the call at 0x24be6 (a return address: the call is where the function was)
```

### The data view

A binary's loaded sections (`.data`, `.rdata`/`.rodata`, `.pdata`,
`.data.rel.ro`, `.got`, `.bss`, ...), raw and parsed: the viewer's *Data*
tab, `db PROJECT data BINARY [WHERE]`, `db PROJECT at BINARY ADDRESS`, MCP
`read_data` and `what_is_at`, and the API below. Each section is split into
rows:

- **pointers** (from the relocations that set them, or aligned words that
  point into the code where there are none; in a code section, runs of
  3 or more such words: MSACCESS's table of 69 initializers in `.text`),
  with what they point to: a function, a string, named data, a vtable,
  an RTTI structure;
- **import slots** (IAT, GOT) with the import;
- **strings** (those of the strings list), with their NUL;
- **entries of tables the format defines**, each with what it says:
  - PE: the import descriptors, their name tables and hint/name entries,
    the export directory and its address, name and ordinal tables, the
    function table (`.pdata`) and x64 unwind info (prolog, unwind codes,
    frame register, handler, chaining), the debug directory and the
    CodeView record (the PDB's path, GUID and age); the data directories
    are named where they start;
  - ELF: `.dynamic`, the symbol tables that are loaded (`.dynsym`), the
    relocation tables (`.rela.dyn`, `.rela.plt`, `.rel.*`);
  - C++ RTTI: MSVC's type descriptors, complete object locators, class
    hierarchy descriptors and base class arrays and descriptors;
    Itanium's `type_info` objects with their bases; the offset to the top
    of the object before each GCC/Clang vtable;
- **raw bytes**, 16 a row, and runs of zeros as one row (`.bss` and the
  end of sections past the file's bytes: zero when loaded), cut at each
  address something refers to, so each variable of a stripped program
  is its own row with its own users.
- **data kept in a code section** (older MSVC merges `.rdata` into
  `.text`): where no function is and the code refers to the bytes as
  data, the words that are addresses are pointers, and the short names
  they point to strings (`pointer 0x30003620 -> "USER"`); the project
  keeps those names as strings, used by the table (`(data)`), even
  those shorter than strings are scanned for (`RO`, `X`).

Each row has the names that start there (symbols, the PDB's data names,
vtables, the format's areas) and what refers to it: instructions (and the
function they are in, also those reading a table by index, `[rdx*4 +
0x202650]`) and pointers in data. Rows break where a name
starts.

A global whose debug information (DWARF, a PDB) gives it a struct or
union type is shown with the type laid over its bytes, above the rows:
each field's offset, type and value (an integer, a float, a `char`
array's text, a pointer with the string it points to, a bit field's
bits), `cfg as cfg: version 3, port 8080, name "kire", greeting 0x2022
"hello", ...`; for one in `.bss`, the fields without values. A type's
page links its globals to that view.

```
$ kire db demo.db data zoo.exe .rdata
...
RTTI Complete Object Locator for zoo::Dog:
         140002040  01 00 00 00 00 00 00 00 00 00 00 00 00 30 00 00 ...  RTTI complete object locator: the vtable's pointer is at offset 0 in a zoo::Dog -> RTTI Type Descriptor for zoo::Dog -> RTTI Class Hierarchy Descriptor for zoo::Dog
                    used by: 140002000 (data)
...
zoo::Dog::vftable_for_Named:
         140002028  10 11 00 40 01 00 00 00                              pointer 0x140001110 -> zoo::Dog::name
                    used by: 140001081 <mainCRTStartup+0x21>
```

The API (the page uses it too):

- `GET /api/binary/ID/origins`: each function's origin (`program`, `library`, `compiler`) and why, and how many of each (`counts`): as `kire db P origins`.
- `GET /api/binary/ID/data`: the loaded sections (`name`, `address`,
  `size`, `contents`: false where the file has no bytes, `code`, `flags`).
- `GET /api/binary/ID/data?at=ADDR` (hexadecimal) or `?section=NAME`, and
  `rows=N` (default 200, at most 1000): `section`, `section_address`,
  `section_size`, `code`, `rows`, and `next` (the address to continue
  from). A row has `address`, `size`, `kind` (`pointer`, `import slot`,
  `string`, `raw`, `zeros`, `RTTI`, `function table entry`, `unwind info`,
  `import descriptor`, `dynamic entry`, `relocation`, `symbol entry`,
  ...), `bytes` (hex) and `text` (as characters), `labels`, `value`,
  `targets` (`address`, `label`, `kind`, and `function_id` for a function)
  and `refs` (`from`, `label`, `kind`, `function_id`), with `more_refs`
  beyond the first 20.
- `GET /api/binary/ID/data?at=ADDR&type=T[&count=N]`: the bytes from ADDR
  read as N values of type T one after the other (`i8`, `u8`, `i16`,
  `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `f80` for x87's long
  double, `ptr` for the binary's pointers): `values` (`address`, `bytes`,
  `value`, as C writes it, floats in their shortest exact form,
  `points_to` for a pointer, `label` for a name that starts there) and
  `next`. MCP's `read_data` with `type` and `count`.
- `GET /api/binary/ID/global?at=ADDR`: the global the debug information
  says starts at ADDR, with its struct type laid over its bytes: `name`,
  `type`, `type_id`, `kind`, `size`, `in_file` (false in `.bss`) and
  `fields` (`name`, `type`, `offset`, `size`, `bit_offset` and `bit_size`
  for a bit field, `address`, `bytes`, `value`); 404 where no global of a
  struct type starts there. (A typedef is followed once.)
- `GET /api/binary/ID/type/NAME`: a type by its binary and name (what
  `GET /api/type/ID` answers; a struct before a typedef of that name),
  the viewer's `#/b/ID/t/NAME`.
- `GET /api/binary/ID/at/ADDR`: `section`, `file_offset`, `function` (the
  one the address is in: `name`, `id`, `offset`), `data` (named data it is
  in), `row` (as above) and `refs` (what refers to exactly that address).

### Parts of the code, and searching it

So that an assistant reads the lines it is after rather than whole
functions:

- `GET /api/function/ID/disasm?start=ADDR&stop=ADDR` (hexadecimal): a part
  of a function, or past the 64 KB a listing holds at most: when it was cut
  short, `next` is the address to go on from (`start`, `stop` and
  `section` say what was shown). `GET /api/binary/ID/disasm?start=ADDR
  [&stop=ADDR]`: any stretch of a binary's code, across functions (by
  default 256 bytes; not past its section). The command line has the same
  as objdump's `-d --start-address --stop-address`.
- `?grep=PATTERN[&context=N]` on a function's `disasm`, `decompile` and
  `compilable`: only the lines that match and N around each (default 2),
  groups apart with `--`, and `matches`, how many matched; decompiled lines
  start with their number in the whole (`12: ` for a match, `12- ` around
  it). A pattern is text to look for, case-insensitively, with `|` between
  alternatives and `*` for any run of characters (`fld|fstp`,
  `call*parse`).
- `GET /api/binary/ID/search?q=PATTERN[&code=c][&context=N][&limit=N]`:
  every function of the binary searched, in its disassembly (the binary's
  code read once: a second or so for thousands of functions) or with
  `code=c` its decompiled code (the code the project keeps where it is
  current, the rest decompiled and kept as each is done, to the end or for
  at most `seconds`; `next` is the `offset` to go on from): the functions with lines that
  match (`found`: `function_id`, `name`, `address`, `matches`, `lines`).
  The kept code is picked by one query (`LIKE`) and only what may match is
  read: 0.1 s for the 3,341 functions of a program once their code is
  kept.

In the project's disassembly, the constant a floating-point instruction
loads from a fixed address is written beside it (x87's loads and
arithmetic, and their integer forms; SSE's scalar instructions;
AArch64's `ldr` of an `s` or `d` register from a literal):

```
   368ae:	dd 05 e8 54 07 00    	fld    QWORD PTR ds:0x754e8  ; 7e-5
    1190:	f2 0f 10 05 c8 10 00 	movsd  xmm0,QWORD PTR [rip+0x10c8]        # 2260 <log2tab+0x100>  ; 3.141592653589793
```

The import a slot holds is written beside an instruction that uses the
slot: `call DWORD PTR ds:0x404004`, and on 32-bit x86, where objdump
names neither, `mov esi, DWORD PTR ds:0x40400c` and the `call esi` after
it (MSVC keeps an import it calls more than once in a register; until the
register is written again, in the listing's order, an epilogue's pops of
the saved registers aside), so searching the disassembly for an API finds
its calls:

```
  4010b7:	8b 35 18 20 40 00    	mov    esi,DWORD PTR ds:0x402018  ; KERNEL32.dll!CreateFileW
  4010d4:	ff d6                	call   esi  ; KERNEL32.dll!CreateFileW
```

(The command line's `-d` stays as GNU objdump writes it.)

`GET /api/import_callers?name=NAME[&binary=ID]` (MCP's `import_callers`,
`db PROJECT import-callers NAME [--binary B]`): where the project's
binaries call an imported function, each calling function with its call
sites, calls through a register loaded from the slot among them. The
import needn't be a function of the project (a system library added with
its exports only has none, so `call_graph` can't start from it; it says
so and points here). `*` and `?` are wildcards; without them, the name
and its `A` and `W` forms (`CreateFile`: `CreateFileA` and
`CreateFileW`).

`GET /api/function/ID/arg_source?site=HEX|callee=NAME[&arg=N][&depth=N]`
(MCP's `argument_source`): where a call's arguments come from, read from
the function's decompiled code: the call (by its address, or the
callee's name), each argument's expression, the lines that set each
variable in it (assigned, or its address passed on), the variables those
lines read in turn, a few steps (`eax_2 = a2->f_0`: `a2 (read setting
eax_2)`), and for a parameter of the function what each of its callers
passes there (`a4: parameter 4`, `Esegui passes &var_598`); with `depth`
(up to 3), further up while what a caller passes is a parameter of its
own (`level2 passes a1`, `a1: its parameter 1`, `level3 passes a1`, ...).
It reads the code as text, so a variable set through a pointer elsewhere
isn't seen.

The MCP tools: `disassemble` (`start`, `stop`, or `binary_id` and `start`
for any stretch of code; `grep`, `context`), `decompile` (`grep`,
`context`) and `search_code`.

### Running a function

A function can be run with the arguments you choose, to see what it
returns, writes and prints: to check a reading of it, or a
reimplementation against it. `db PROJECT run BINARY FUNCTION [ARGS...]`,
`GET /api/function/ID/run?args=JSON[&buffers=JSON]`, `GET
/api/binary/ID/run?spec=JSON` and MCP's `run_function` do it on an
emulated machine (x86, 32-bit and 64-bit: cdecl, System V and Win64;
AArch64 (Linux, Windows on ARM, macOS): AAPCS64, the return address in x30, Linux's system calls
through `svc`, its vector instructions run as the intrinsics the
decompiler writes, as x86's SSE ones are (`_mm_add_epi8`, `pshufb`'s
`_mm_shuffle_epi8`, `pmovmskb`'s `_mm_movemask_epi8`, `ptest`, packed
float compares and square roots; AVX's 256-bit forms not yet)): each instruction lifted as the decompiler lifts it
and run, on the binary's sections, a stack and a heap. The x87 stack is followed as it
is at run time; the rounding the x87 control word sets applies to its
conversions (`fistp`). The binary's functions it calls run too, and so do
the libraries of the project its imports lead to (and theirs): each is
loaded at an address of its own and relocated as a loader does (ELF's
dynamic relocations, a copy relocation's data copied, an ifunc's resolver
run; PE's base relocations), its import slots filled with the exports
the project links them to. The C library's common functions run by
stand-ins, also where the C library is in the project (its own code
needs start-up a call doesn't do): math, `strlen`, `memcpy`, `strcmp`
and the rest (glibc's variants too, `__strlen_sse2`), `malloc`, `new`
and `delete`, `atoi`, `atof`, `puts`, `printf` and its family (`fprintf`,
`sprintf`, `snprintf`, the `v` forms through a `va_list`, glibc's
`_chk` forms, MinGW's `__mingw_` ones, UCRT's `__stdio_common_`),
`fputs`, `fwrite`, `atexit`. Linux system calls made by the code itself
run too: `write` and `writev` to the output, `read` from `"stdin"`,
`exit` and `exit_group` ending the run with their code, `brk` and
anonymous `mmap` from the heap, and plain answers to what start-up code
asks; `fs:` and `gs:` address a thread block of their own (the stack
protector's canary in it). Windows' file functions work on files of the
emulator's own (the program's own file to read, what it writes kept in
memory, never the disk): `GetModuleFileName`, `CreateFile`, `ReadFile`,
`WriteFile`, `SetFilePointer`, `GetFileSize`, `GetTempPath`,
`GetTempFileName`, `MoveFile`, `lstrlen`/`lstrcpy`/`lstrcat`/`lstrcmp`,
in their `A` and `W` (UTF-16) forms, and MSVC's `operator new` and
`delete` (`??2@YAPAXI@Z`).

Several calls run in order on one machine, sharing its memory: a
constructor, then a method on the same object. A spec:

```json
{"buffers": {"rng": {"size": 1024}},
 "calls": [
  {"function": "MyCustomRandom::MyCustomRandom", "args": [{"buffer": "rng"}, 5]},
  {"function": "MyCustomRandom::GetRandomNumber", "args": [{"buffer": "rng"}, 0, 127]},
  {"function": "MyCustomRandom::GetRandomNumber", "args": [{"buffer": "rng"}, 0, 127]}],
 "max_steps": 1000000}
```

`"stdin": "text"` is what `read` reads. An argument is a number (an integer; with a fraction, a double),
`{"int": N}`, `{"double": X}`, `{"float": X}`, `{"string": "text"}` (put
in memory, its address passed), `{"buffer": "name"}` (one of `buffers`:
`{"size": N}`, starting with `"hex": "00ff.."` or `"fill": B`) or
`{"pointer": "0x1234"}`. On the command line an argument is a number,
`@NAME` for a buffer given with `--buffer NAME=SIZE`, JSON, or text (a
string); `--spec` takes the JSON above (`@FILE` for a file).

What comes back: each call's result (the integer register, with edx or r1
as the high half where 32-bit code's prototype returns a `long long`, and st(0) or
xmm0 as a float where the function may return one), or the code it exited
with, how many instructions it took, the libraries loaded and where, what the buffers hold
afterwards (rows of zeros left out), the binary's own data it wrote (by
name: `4014 counter (4 bytes): 03000000`), the functions it called, and
what it printed. `MyCustomRandom::GetRandomNumber` of the AROS program
gives 48, 12, 10 for seed 5, as the reimplementation does (200 draws for
40 seeds alike); `loops-O2`'s `main` the value whose low byte the native
program exits with.

It stops, saying where and why, at an instruction the decompiler doesn't
translate (one shown as `__asm`: the rarer vector instructions, AVX's
256-bit ones, `long double`), a
call to a function neither in the binary nor in a library loaded with it
that has no stand-in (`signal`), a system call it doesn't run (or one of
Windows, whose numbers change between versions: there the stand-ins are
for what `kernel32` and the C library export), memory outside the
binaries, the stack and what was set up, or after `max_steps` (2,000,000
by default). x86 (32- and 64-bit), AArch64, 32-bit ARM (Thumb and
ARM state, Linux's AAPCS hard-float convention) and MIPS (o32, big- and
little-endian, MIPS I to MIPS32r2) run, 32-bit ARM's system calls (`svc
#0`, the number in r7) and MIPS's (`syscall`, the number in v0, an
error's with a3 set) too. On MIPS each branch's, jump's and call's delay
slot runs before it lands (a branch-likely's only when taken), a single
float register is half of its double pair, the GOT's entries are filled
as the loader does (the program's own functions and data, the C
library's stand-ins for imports), and `run` shows a 64-bit result from
v0 and v1 in the byte order's way; the program's libraries aren't loaded
there yet (the stand-ins take their place).

A call returning a pointer to memory shows what is there (`dup_upper(...)
= 0x1000004060, pointing to "HELLO, WORLD"`).

#### Step by step

`--step N` stops the run before its instruction N (counted over all its
calls) and shows the machine there: the instruction, the registers (the
ones that changed marked in the viewer), the flags, the vector and
floating-point registers holding something, the top of the stack.
`--break ADDRESS` (again for more) stops at the first of those
addresses reached; a spec's `"pause": {"at": [...], "from": N}` at the
first reached after instruction N (on from a breakpoint), and
`"show_memory": [{"address": "0x402010", "size": 16}]` reads memory
where it stops (or ends). A run is the same each time, so a step back
is the run done again to the instruction before. The viewer's **Run**
tab on a binary (and **Run** on a function's page) does this with
buttons: Run, Start stepping, Back, Step, Step 10, To breakpoint, with
the code ahead, the registers, the stack and a memory view (an address
or a register: `rsp`, `x0`); its address keeps the form, so a state can
be linked to. MCP's `run_function` takes `pause` and `show_memory`.

```
$ kire db app.db run objrun-x64 lookup 6 --break 40121e
lookup(6): paused after 3 steps

paused before instruction 4 at 40121e (lookup+0xe): mov    eax,DWORD PTR [rdi*4+0x402010]
  rax=0 rcx=0 rdx=0 rbx=0 rsp=7ff000fffef8 rbp=0
  rsi=0 rdi=2 r8=0 r9=0 r10=0 r11=0
  ...
  flags: c=false z=false s=false o=false
  stack:
    7ff000fffef8: fffffffffffff000 (the run's return)
```

#### Memory dumps

`--dump FILE` (again for more; a spec's `"dumps"`, MCP's
`run_function` with `dumps`, the Run tab's Memory dumps) loads memory
from where the program really ran before the calls: a Linux core file
(its loaded segments), a Windows minidump (its memory lists), or raw
memory as `FILE@ADDRESS`. Its memory is the run's (over the binary's
own sections where it lies on them), so a function can run on
structures that would take long to set up by hand: give it pointers
into the dump. `--from-dump` (`"start": "dump"`) runs on from the
dump's thread instead, its registers as the dump has them (a core
file's first thread, a minidump's exception thread or else its first),
from where it was, to where it stops; `--step` and `--break` work there
too. For x86-64, 32-bit x86, AArch64 and 32-bit ARM (a minidump's
32-bit ARM context isn't read yet). The dump is read, never changed.
Through the viewer, dumps (files of its computer) are read only where
it may change the project.

```
$ kire db app.db run objrun-x64 --dump crash.dmp --from-dump --break 5000002000
the dump's thread at 0x401230: paused after 11 steps
dump loaded: a minidump: 1 ranges, 12288 bytes, its thread at 401230

paused before instruction 12 at 5000002000: ...
  rax=19 rcx=0 rdx=10 rbx=0 rsp=5000001008 rbp=0
  rsi=5000000008 rdi=5000000000 ...
$ kire db app.db run objrun-x64 dist2 0x5000000000 0x5000000008 --dump points.bin@0x5000000000
dist2({"pointer":"0x5000000000"}, {"pointer":"0x5000000008"}) = 25 (0x19) after 11 steps
```

#### Code that isn't in a project

`kire --run=SPEC FILE` runs functions of a file without a project, the
same way (the spec above, `@FILE` for a file; `--run-json` for the
result as JSON). The file can be an executable, an object file a
compiler made (`gcc -c`: x86-64, 32-bit x86, AArch64, 32-bit ARM in ARM
or Thumb state, `-fPIC` or not), or raw machine code (`-b binary -m
i386:x86-64`, placed at `--adjust-vma`). An object file is laid out as a
loader would a program: each section it loads at an address of its own,
the relocations applied, a GOT for what it reads through one, and a stub
for each function it calls but doesn't define, named by it, so
`strlen` and `malloc` reach the stand-ins. A function is given by name,
or by address (`"0x401000"`); raw code starts at its first byte when
none is given. What a structure needs in memory is given as buffers;
what isn't set up stops it, saying where.

```
$ gcc -O2 -c objrun.c && kire --run=@spec.json objrun.o
sum({"buffer":"a"}, 4) = 10 (0xa) after 24 steps
lookup(6) = 30 (0x1e) after 5 steps
dist2({"buffer":"p"}, {"buffer":"q"}) = 25 (0x19) after 11 steps
dup_upper({"string":"hello, World"}) = 16480 (0x1000004060), pointing to "HELLO, WORLD" after 144 steps

called: malloc (1x), strlen (1x)
...
the binary's data written (1 runs):
  10124 counter (4 bytes): 02000000
$ printf '\x8d\x04\x37\xc3' > lea.bin    # lea eax, [rdi+rsi]; ret
$ kire --run='{"calls": [{"args": [40, 2]}]}' -b binary -m i386:x86-64 lea.bin
sub_0(40, 2) = 42 (0x2a) after 2 steps
```

#### Side by side with an object file

`db PROJECT run ... --against OBJECT` (a spec's `"against"`, MCP's
`run_function` with `against`) also runs the same calls to the
functions of the same names in an object file: the decompiled code
compiled (`export-c`, then `gcc -c`), or a reimplementation of yours.
It is laid out right after the binary on a machine of its own (so its
calls reach the binary), the names it only uses given the binary's
functions and globals (`sub_401000` too), and a global it defines that
the binary has is the binary's, so a function put in place of the
binary's shares its data. Then it says what differs: each call's result
(a pointer by what it points to) and how it ended, the buffers, the
binary's data written, the functions called, what was printed. A call's
`"against": NAME` names the object's function when it is called
otherwise. For every architecture `run` runs (difftest does x86-64,
32-bit x86 PE, AArch64 ELF and PE, and 32-bit ARM with Unicorn).

```
$ kire db app.db run objrun-a64 --spec @spec.json --against objrun-bug.o
...
against objrun-bug.o:
  sum = 6 (0x6)
  lookup = 10 (0xa)
  ...
  differs:
    call 1 (sum): returned 0xa in the binary, 0x6 in the other
    call 2 (lookup): returned 0x1e in the binary, 0xa in the other
$ kire db app.db export-c objrun-a64 -o dec.c && aarch64-linux-gnu-gcc -O1 -c dec.c
$ kire db app.db run objrun-a64 --spec @spec.json --against dec.o
...
  the same: results, buffers, data written, calls and output
```

### Coverage

What a run executed, from a coverage file another tool wrote, kept in
the project and shown on the code: `db PROJECT coverage BINARY FILE
[--name NAME]`, `POST /api/binary/ID/coverage` (`{"name", "text"}`, or
`"base64"` for a binary file) and MCP's `coverage` (a file's `path`).
Kire reads drcov (DynamoRIO's `drcov` tool, Lighthouse's format, and
`difftest.py --coverage`, which writes the blocks of the binary that ran
on its side of every run), tiny_tracer's `.tag` (`rva;what`), and a list
of addresses, one a line, optionally with a count after it (`0x401000 3`)
or as `module+offset`; a drcov file's module is found by the binary's
name, its offsets taken from where the binary starts (a PE's image base,
an ELF's lowest page). The sets are kept by the binary's content, under
their names (the file's by default).

```
$ kire db app.db coverage loops-O2 loops-O2.drcov
imported loops-O2.drcov (drcov): 36 blocks
loops-O2: 8 of 17 functions ran (loops-O2.drcov (drcov, 36 blocks)):
      11e0   81.4%  sum
      1210   54.9%  classify
      ...
```

Without FILE, what is kept (`GET /api/binary/ID/coverage`): each function
that ran, the share of its bytes in blocks that ran, and how often it was
entered where the file counts it; `--clear` (`DELETE`) removes it. In the
viewer a function's page says how much of it ran, and marks its
instructions in a block that ran, and the source or decompiled lines they
come from, with a green bar (`GET /api/function/ID/coverage`: its ranges).

### MCP server

`db PROJECT mcp` serves the project to an AI assistant over the Model
Context Protocol (JSON-RPC on stdin and stdout). Each tool call runs on a
thread of its own, so a quick call isn't kept waiting behind a long one
(a `search_code` over decompiled code, an `add_binaries`); replies go out
as calls end. A batch keeps its meaning: a call that reads waits for the
calls before it that change the project, one that changes it for all
calls before it. A call the client stops waiting for
(`notifications/cancelled`, after its own time limit: 60 s for some)
goes on to the end and isn't answered; `decompile_status` shows how far
the calls under way have got (a `search_code` decompiling: so many of
so many functions) and, with `job`, the answer of one that ended (the
last 20 are kept). It also says, by binary, how many functions have
their decompiled code kept and current, out of date, and not made, and
it is answered at once, not after the calls before it (the web API's
`GET /api/status[?job=N][&binary=ID]`). Its tools are the web API's: `list_binaries`, `binary_info`, `imports`, `list_functions` (a
line a function: id, address, size, calls, callers, name; `full` for
every field as JSON),
`function_info` (calls and callers across binaries), `diff_binaries`
(see [Comparing two binaries](#comparing-two-binaries)), `disassemble`,
`decompile`, `search_code` and `argument_source` (see [Parts of the
code, and searching it](#parts-of-the-code-and-searching-it)), `run_function` (see [Running a
function](#running-a-function)), `recompile` (see [Recompiled and compared](decompiling.md#recompiled-and-compared)), `exceptions`, `capabilities` (what a binary does and what it
was built with), `search_symbols`, `search_strings`, `list_types`,
`type_info` (as C++), `list_bookmarks`, `sql` (read-only) and
`project_info`, `call_graph` (callers and callees some levels up and down),
`import_callers` (where an import is called), `decompile_status` (kept
code by binary, the calls under way, a finished call's answer),
`get_declarations`, `read_data` and `what_is_at` (an address as a crash
report gives it: see [Going to an address](#going-to-an-address) and
[The data view](#the-data-view)), `recovered_structs` (see [Structs from
the whole program](decompiling.md#structs-from-the-whole-program)), `lookup_declaration`
and `list_headers` (see [Header files](decompiling.md#header-files)), `list_consts`
(see [Known constants](#known-constants)); and, unless
`--read-only` is given, `annotate_function` (a function's name,
prototype, comments, variables and bookmark in one call, the analysis run
once after), `rename_function`, `rename_functions` (several at
once, with comments), `carry_names`, `set_comment`, `add_bookmark`, `remove_bookmark`,
`add_binaries`, and for the decompiler `set_prototype`, `set_variable`,
`set_jump_table`, `define_code`,
`set_declarations`, `struct_from_usage`, `rename_struct`, `add_headers`
and `remove_headers` (see [Telling the decompiler about
types](decompiling.md#telling-the-decompiler-about-types)), `add_consts` and
`remove_consts` (the file's text given, or its path), and `analysis` to hold the
analysis for a batch of them and resume it. What the assistant
names, comments and bookmarks shows up in the web viewer, and the other way
round; `annotations` shows all of it at once, by binary and function, to
see where the work stands.

The live debugger, the same session as the viewer's Debug tab:
`debug_status` (the session's state, its stop reason, registers, stack,
breakpoints, threads and modules; it can wait for the next stop), and,
unless `--read-only` is given, `debug_connect` and `debug_disconnect`,
`debug_control` (continue, interrupt, step, run to an address, restart),
`debug_breakpoint`, `debug_memory`, `debug_register`, `debug_thread` and
`debug_command` (the debugger's own command). These run the program for
real, unlike everything else in Kire: `debug_connect` with the WinDbg
backend and no process, remote session or crash dump to open launches
`program` under `cdb.exe`, or the project's binary when none is given,
and a `gdbserver` started with `--multi` runs the `program` it is given
(`debug_control`'s `restart` again); with `gdb` and a `gdbserver` you
started yourself, it debugs what that runs. So an assistant can start
the program it is looking at. Serve the project with `--read-only`
where that mustn't happen, and debug only where running the program is
safe, such as a virtual machine.

A function is given to the tools by its id, or by its name or address: the
name `list_functions` shows, its symbol, its demangled name, a C++ name
without its parameters (`Parser::parse`, which names all its overloads) or
a method's own (`parse`, when only one class has it), or its address
(`0x4012a0`), with `BINARY!` before any of them for one binary's
(`app.exe!parse`). A name that names none or several says which come close
or which there are, with their ids. The API takes the same in its paths
(`/api/function/parse/decompile`, URL-encoded: `app.exe%21Parser%3A%3Aparse`),
and the command line's `BINARY FUNCTION` arguments the same names.

For naming a stripped binary bottom-up, `naming_queue` lists its functions
without a name, those whose callees all have names first, and
`function_evidence` gathers what hints at what one does: the functions and
imports it calls, its callers, the strings it uses, its behaviour tags and
its decompiled code. Name a batch with `rename_functions`, ask again, and
their callers move up the queue.

A project that doesn't exist yet is made, empty, by `mcp` and `mcp
--install` (not read-only), so the assistant can add the first binaries
with `add_binaries`.

#### Switching projects while it runs

One `serve` (or `mcp`) works on several projects without a restart
(change 624). The project is one for the whole server: switched from
the page or over MCP, the page, its other tabs and every MCP client work
on the new one (a page notices a switch made elsewhere within a few
seconds, says so and shows the new project). Projects are chosen by
file name among the projects in the starting project's folder, or in
`--projects-dir DIR`; names only (no folders, no `..`), so a client on
another machine can open or make nothing else.

- **Page:** the project's name at the top left opens *Projects*: the
  projects of the folder (Open), and *New project* (an empty one, opened
  at once). *Add binaries* takes *Into a new project*: the project is
  made first and the files added to it.
- **MCP:** `list_projects`, `open_project` (`lua.db`, or `lua`),
  `new_project`, and `add_binaries` with `new_project` (made and filled
  in one call). A switch waits for the calls before it, and the calls
  after it run on the new project.
- **API:** `GET /api/projects`; `POST /api/projects/open` and
  `/api/projects/new` with `{"name": ...}`; `new_project` in `POST
  /api/binaries` and `/api/upload?new_project=`.
- `--read-only`: switching, but no new projects.

#### Over the network, beside the page (`serve`'s `/mcp`)

`db PROJECT serve` also serves the MCP tools over HTTP at `/mcp` (MCP's
streamable HTTP transport, each message answered as JSON), so a person
in the browser and an AI assistant look at the same project through the
same Kire: a name, comment or bookmark either adds is the other's at
once (reload the page), and both use the same kept decompiled code. The
AI client can be on another machine. Each MCP call runs on a thread of
its own, beside the page's requests, in the order rules above;
`--read-only` gives the tools that read only, `--no-mcp` none.

A token is asked for (`Authorization: Bearer TOKEN`) when
`KIRE_MCP_TOKEN` is set, and always when the server listens beyond this
machine (`--bind 0.0.0.0`): one is made up and printed at the start
then. On loopback without `KIRE_MCP_TOKEN` none is needed (the page
itself has no login there either), and the `Host` check stops other web
sites. The token guards `/mcp` only: with `--bind 0.0.0.0` the page and
its API stay open to anyone who can reach the port, so use `--read-only`
or a network you trust. The start shows the address and a command for
Claude Code:

```sh
KIRE_MCP_TOKEN=... kire db app.db serve --bind 0.0.0.0 --port 8080
# on the other machine:
claude mcp add --transport http kire http://kire-host:8080/mcp --header "Authorization: Bearer ..."
```

Without `serve`, the stdio server runs on another machine through SSH:
`ssh user@kire-host kire db /path/app.db mcp` as the server's command.

`mcp --install APP` registers the server with an AI app by writing the
app's configuration (`--read-only` registers the read-only server, `--name`
chooses its name, by default `kire-PROJECT`, `--print` shows what would
be written, and `--uninstall APP` takes it out again):

```sh
kire db app.db mcp --install claude-desktop --install cursor
kire db app.db mcp --install all      # every app found on this computer
```

| APP | Configuration |
|---|---|
| `claude-desktop` | `claude_desktop_config.json` (on Windows, the Microsoft Store app's `%LOCALAPPDATA%\Claude-Data\claude_...` in newer versions, `%APPDATA%\Claude`, or `%LOCALAPPDATA%\Packages\Claude_...\LocalCache\Roaming\Claude`: the first whose file holds something, since which the app reads has changed between its versions; `~/Library/Application Support/Claude` on macOS) |
| `claude-code` | `claude mcp add-json --scope user` (or `~/.claude.json` when `claude` isn't on the PATH) |
| `cursor` | `~/.cursor/mcp.json` |
| `vscode` | `mcp.json` in VS Code's user settings folder |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` |
| `codex` | `~/.codex/config.toml` (`[mcp_servers.NAME]`) |
| `gemini` | `~/.gemini/settings.json` |
| `opencode` | `~/.config/opencode/opencode.json` |

Other servers and settings in those files are kept, and the old file is
kept as `FILE.bak`. Run from WSL, the apps that run on Windows (Claude
Desktop, Cursor, VS Code, Windsurf) get their Windows configuration, and
start the server through `wsl.exe`.

Approvals: most clients ask before each tool call, which for a session of
reading code is a prompt every few seconds (MCP test 2 ran with *allow
always* set partway). The tools that only read (`decompile`,
`disassemble`, `read_data`, `search_code`, ...) can be allowed once for
all in the client (Claude's *Always allow*, Claude Code's
`permissions.allow` with `mcp__kire-NAME__decompile` and the like, or
the whole server as `mcp__kire-NAME`); those that change the project
(names, comments, declarations, `add_binaries`) change only the project:
its database, and what `carve` and `unpack` take out of a binary, written
beside it (`PROJECT.carved/`); never the binaries or other files.
`--read-only` leaves them out altogether.

### Schema

The database is plain SQLite, so it can be opened with any SQLite tool.
The tables are:

- `binaries`: one row per file, with the debug file it uses (`debug_file`,
  `debug_kind`), or what was looked for (`debug_note`).
- `sections`.
- `dependencies`: `resolved_id` is the library's row.
- `symbols`.
- `imports`: `resolved_symbol_id` and `resolved_binary_id` point to the provider.
- `strings`: with addresses, file offsets, origin and references.
- `functions`: address, size (`size_known` = 1 from the file, 2 measured
  by following the code, 0 estimated), name,
  `sources` (how it was found), import stubs' target, call counts, and
  `source_file` / `source_line` when there is debug information.
- `calls`: one row per call instruction: `caller_id`, `site`, and the
  `callee_id` (a function of the same binary) or the import it calls
  (`import_library`, `import_name`). `tail` = 1 for tail calls.
- `refs`: one row per place a function's address is taken (not called):
  `function_id`, `from_id` (the function whose code takes it; NULL when it
  is stored in data) and `site` (the instruction, or the data address).
- `types`: one row per type: `kind`, `name` (qualified), `size`,
  `source_file` / `source_line`, `sources` (`dwarf`, `pdb`, `rtti`),
  `underlying` (of a typedef or enum), `header` (the declaration line),
  `system` = 1 for standard library types, and member and vtable counts.
  `binaries.types_scanned` = 1 once a binary's types have been looked for.
- `type_members`: `kind` (`field`, `base`, `virtual base`, `vptr`,
  `method`, `static`, `enumerator`), `name`, `type` (a method's
  signature), `offset`, `size`, `bit_offset` / `bit_size`, `value` of
  enumerators, `flags` (`virtual`, `pure`, `private`, ...) and the vtable
  `slot` of virtual methods.
- `vtables`: `address` and `object_offset`; `vtable_slots`: the `address`
  in each slot and the `function_id` it is.
- `functions.sig`: the hash of the function's code (see
  [Naming library code by its code](functions.md#naming-library-code-by-its-code));
  `matched_name` / `matched_from`: the name taken from a function with the
  same code, and its binary.
- `function_tags`: `tag`, `direct` (2: the function is such an API, 1: it
  calls one, 0: it reaches one through others) and some of the `apis`.
- `binaries.lang` (JSON: languages and facts) and `built_with`: the Go
  modules or Rust crates a binary was built with, and their versions.
- `build_facts`: how a binary was built (`what`: compiler, options,
  optimization, linker, linker options, toolchain, C runtime, hardening,
  ...; `value`; `certain` 1 when recorded, 0 when inferred; `source`).
- `user_names`, `comments` (`scope` = `function` or `line`) and
  `bookmarks`: what was added in the web viewer or over MCP, keyed by the
  binary's `sha256` and an address.
- `functions.piece_of`: for a piece of a function laid out in pieces
  (basic-block reordered), that function's id; filled in by the
  whole-program analysis (at `add`, and when it runs again in full).
- `user_import_names`: names given to a library's imports (`library`,
  `import` as the imports table writes it, `#101` or a name, `name`),
  for every binary importing them.
- `user_prototypes` (a function's C prototype, `decl`) and
  `user_variables` (`var` as the decompiled code calls it, its `name` and
  `type`), keyed the same way; `user_declarations`: the project's C
  declarations (one row).
- `functions.analysis`: what the whole-program analysis found (JSON): the
  summary, the prototype, and the facts the analysis needs to run again
  after a change (`calls`, `reads`, `hints`, `voided`; `ptrs`: what it
  reads and writes through its pointers and where they go).
- `recovered_structs`: the structs recovered from the whole program, per
  binary (JSON: the declarations, the parameters and results that point
  to each, the pointer each is named after); `struct_names`: names given
  to them, keyed by `sha256` and that pointer (`p1234.0`).
- `header_sets`: directories of header files, how each is read (`config`:
  the directory, preset, defines, undefines, include directories), how it
  went (`report`: the command line, predefined macros, files read with
  their SHA-256, problems) and the preprocessed `text`; `header_decls`:
  their declarations (`kind`, `name`, `decl` as read, `source` as written,
  `file`, `line`).
- `debug_globals`: global variables debug information describes
  (`address`, `name`, `type` as C++ writes it, `size`), per binary; the
  decompiler shows their members by name. Filled in when a binary is
  added (again, for projects made before version 13).
- `analysis_pending`: changes whose analysis hasn't run again yet
  (`meta.analysis_hold` = 1 while it is held).
- `analysis_runs`: each run of the whole-program analysis, per binary:
  when (`at`), by which Kire (its version line) and
  `analysis_version`, `kind` (`full` or `update`), what asked for it
  (`why`: `added`, `added again`, `db analyze`, `changes: 2 prototype`,
  `headers changed`, `analysis from an older kire (215)`), why an
  update ran in full (`full_because`), the functions with a summary
  afterwards, the functions an update worked out again (`changed`), the
  structs recovered and the `seconds` it took. `db info`, the viewer's
  binary page and MCP's `binary_info` show the last runs; `project_info`
  sums the binaries' last full runs.

Three views are provided: `links`, `import_links` and `call_graph`. Addresses are stored as
64-bit integers, so values of 2^63 and above appear as negative numbers.
The full schema is in `src/db/schema.sql`.

```sh
kire db app.db sql "SELECT binary, library, resolved_path FROM links WHERE lookup = 'not-found'"
kire db app.db sql "SELECT provided_by, COUNT(*) FROM import_links WHERE binary = 'app.exe' GROUP BY 1"
```

Files are analysed in parallel, one level of the dependency tree at a time.
Adding clang 18 and lldb on Linux takes about 20 seconds on two cores and
gives 52 binaries and 10,000 linked imports. Most of that time is spent
finding the strings in `libLLVM.so`; with `--no-strings` it takes 4
seconds.
