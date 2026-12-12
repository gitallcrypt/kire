# Getting started

How to build Kire, look at a program with it, keep the work in a project, browse it, and hand it to an AI assistant. Each step uses files in the repository (`tests/fixtures/`), so you can follow along before trying your own programs. The [user guide](guide/README.md) describes every command and option. [What works and what doesn't yet](status.md) says where the tool is strong and where it is still weak.

## 1. Build it

You need:
- Rust 1.95 or newer (`rustup update`);
- a C compiler, because SQLite is built from source:
  - Windows: MSVC's `cl.exe` (the Visual Studio Build Tools, which the Rust MSVC toolchain needs anyway);
  - Linux and WSL: `cc` or `gcc`;
  - macOS: Xcode's command line tools.

```sh
cd objdump_rust                          # the source folder
cargo build --release
target/release/kire --version     # kire 2026.12.12 (a425c1f, 2026-12-12 22:10), analysis 220
```

The binary is `target/release/kire` (`kire.exe` on Windows). It is one self-contained file; copy it anywhere on your PATH. `cargo test --release` runs the test suite (a few minutes).

## 2. A first look, without a project

Kire reads a file directly the way GNU objdump does, and adds views objdump doesn't have:

```sh
F=tests/fixtures/msvcgui/msvcgui.exe     # a small stripped MSVC GUI program
kire -f $F                          # what it is
kire -x $F                          # all headers
kire -d -M intel $F                 # disassembly
kire --strings $F                   # every string, with the code that uses it
kire --functions $F                 # every function, found in the stripped code
kire --decompile=sub_4011f0 $F      # one function as pseudo-C
kire --build $F                     # what it was built with (compiler, linker, options)
```

These read the file afresh each time and remember nothing. For real work, make a project.

## 3. A project: analyse once, keep your work

A project is one SQLite file. `add` analyses a program, finds the libraries it loads, and keeps:
- the facts: functions, calls, strings, imports and exports, types;
- the whole-program analysis;
- the decompiled code;
- a compressed copy of the binary's bytes.

```sh
kire db first.db add tests/fixtures/msvcgui/msvcgui.exe
kire db first.db list                       # the binaries in it
kire db first.db info msvcgui.exe           # metadata, and what it was built with
kire db first.db capabilities msvcgui.exe   # what it does, from the APIs it calls
kire db first.db events msvcgui.exe         # windows, menus, dialogs, and their handlers
```

`events` is often the quickest way into a GUI program. Here it shows the window class "MsvcGui" with its procedure, then each message and each menu command with the calls it makes:

```
Window class "MsvcGui": sub_4011f0 (registered in sub_401000)
  WM_CREATE (line 16): SetTimer, CreateThread, CloseHandle
  WM_COMMAND (line 36): (no calls)
    1002 menu "&File > &Save" (line 42): CreateFileA, lstrlenA, WriteFile, CloseHandle, LoadStringA, MessageBoxA
```

### Commands worth knowing first

| Command | What it gives |
|---|---|
| `db P functions BINARY [PATTERN]` | its functions, by name or address (wildcards `*`, `?`) |
| `db P calls BINARY FUNCTION` | what a function calls and what calls it, across binaries |
| `db P strings TEXT [--binary B]` | strings and the functions that use them (`'*'` for all of a binary's) |
| `db P import-callers CreateFile*` | where an imported function is called |
| `db P at BINARY 0x4011f0` | everything about one address (accepts a crash report's form: `prog.exe+0x11f0`) |
| `db P data BINARY .rdata` | the data, parsed: pointers, strings, tables |
| `db P file BINARY [--scan]` | the file by offset: headers, sections, overlay; `--scan` lists what is inside an overlay (archives, compressed streams) |
| `db P unpack BINARY` | a packed program unpacked (UPX's or a home-made stub run in the emulator), or a self-extractor's files taken out; the results are added to the project |
| `db P run BINARY FUNCTION ARGS...` | one function run in the emulator, with what it returns, writes and prints |
| `db P run BINARY ... --dump FILE` | the same on memory from a core file, a minidump or raw memory (`--from-dump`: on from the dump's thread) |
| `db P run BINARY ... --against OBJ` | the same calls also in an object file (the decompiled code compiled, or yours) beside the binary, and what differs |
| `kire --run=SPEC FILE` | the same without a project: functions of an executable, of an object file (`gcc -c`) or of raw code (`-b binary -m ARCH`) run |
| `db P guess-names BINARY` | names guessed for a stripped binary's functions, where the evidence is strong (`guess_load_settings`, `guess_CloseHandleWrapper`); each says in its comment what it came from |
| `db P sql "select ..."` | the database itself, read-only |

Decompiled code is read in the viewer or through MCP (below), or with `kire --decompile=NAME FILE` on the file.

Try `unpack` on a packed fixture:

```sh
kire db first.db add tests/fixtures/packed/win32bits-upx.exe
kire db first.db unpack win32bits-upx.exe
# the stub at 0x406360 ran 100604 instructions to the original entry point 0x401200; 6 imports rebuilt
```

## 4. Browse it

```sh
kire db first.db serve        # then open http://localhost:8080/
```

The viewer shows:
- the binaries and their dependency graph;
- a page per binary: functions, imports, exports, strings, data, the file's layout and events;
- for each function, its decompiled code beside the disassembly;
- a Run tab per binary: a function run in Kire's emulator, to its end or step by step (the code ahead, registers, stack, memory);
- for each type, its layout and where it is used: the types with a member of it, its globals, the functions taking or returning it, and the fields read and written through its pointers.

Click a name to rename it, add a comment or bookmark it. The decompiled code updates as you name things and give prototypes. `-I DIR` tells it where sources are when you have them.

One server can work on several projects without a restart: click the project's name at the top left to switch to another project of the same folder, or to make a new, empty one. On *Add binaries*, *Into a new project* makes the project first and adds the files to it. The switch is for the whole server: the page, other tabs and AI assistants connected to its `/mcp` follow it (a page notices a switch made elsewhere within a few seconds). Projects are chosen by file name among those in the starting project's folder, or in `--projects-dir DIR`; nothing outside it can be opened or made from the page or over MCP.

## 5. Hand it to an AI assistant (MCP)

The same project can be served to an assistant over the Model Context Protocol. Register it once with your app:

```sh
kire db first.db mcp --install claude-desktop     # or claude-code, cursor, vscode, windsurf, codex, gemini, opencode, all
```

Restart the app. The assistant then has about 60 tools, including:
- reading: `list_functions`, `decompile`, `disassemble`, `call_graph`, `import_callers`, `search_strings`, `search_code`, `read_data`, `what_is_at`, `event_map`, `run_function`, `sql`;
- changing: `rename_functions`, `annotate_function` (a name, prototype, comment and variables in one call), `set_prototype`, `set_declarations`, `add_binaries`, `unpack`, `guess_names`.

What it names shows up in the viewer and the other way round. `--read-only` registers a server without the tools that change things.

A good first request is something like: "Use the Kire tools on msvcgui.exe: find what the File > Save command writes, name the functions on the way, and tell me what the program does."

A project that doesn't exist yet is created empty by `mcp --install`, so the assistant can add binaries itself with `add_binaries`.

The assistant can also switch projects itself, as the page does: `list_projects`, `open_project`, `new_project`, and `add_binaries` with `new_project` (a new project made and the files added to it in one call), among the projects of the server's folder (`--projects-dir DIR` for another one).

## 6. Your own programs

```sh
kire db work.db add /path/to/program.exe -L /path/to/its/libs
```

- Libraries it can't find are listed as missing. Add them later, or give folders with `-L` (kept per project: `db work.db lib-paths`).
- System libraries are added with their exports only.
- Debug information is used when present: PDBs (also from symbol servers), separate `.debug` files and `.dSYM` bundles. See [Debug files](guide/debug-files.md).
- Re-adding a file that changed, or one added by an older Kire, keeps your names and comments: `add --again FILE`.

## 7. What a project keeps

- **The binaries' bytes, compressed** (unless `--no-embed`). A project opens on another computer without the files, and **sharing a project file shares the binaries in it**. Keep that in mind for anything you aren't free to pass on. `db P extract BINARY OUT` writes one back byte for byte.
- **Everything you give it:** names, comments, bookmarks, prototypes, declarations, variable names and types. `db P annotations` lists it all.
- **Next to the project file:** `carve` and `unpack` write the files they produce into `PROJECT.carved/` and add the programs among them to the project.
- **Nothing is run for real.** `unpack`, `run` and the decoders carry out a program's instructions in Kire's own emulator, on its own memory; the system's functions are stand-ins (a file written is kept in memory, then saved under `PROJECT.carved/`; a program "started" is only noted). The analysed program never runs, on your computer or any other: no command of Kire's starts it, except the live debugger when it is asked to, in the viewer's Debug tab or by an AI assistant over MCP (its WinDbg backend launches the program under `cdb.exe`, by default the project's binary; a `gdbserver` runs what it is given; an assistant can't with `--read-only`). Use the debugger only where running the program is safe, such as a virtual machine.

## 8. Reporting what you find

Please send:
1. **The version line:** `kire --version`. The commit matters, and so does `changed` if you built from modified source.
2. **The binary's kind:** `kire -f FILE` (format and architecture) and, from a project, `db P info BINARY` (what it was built with). Say whether it is packed or obfuscated, and how, if you know.
3. **The command or MCP call,** and the function or address involved.
4. **What you got and what you expected:** the decompiled line against the disassembly, or a crash's message.

If you can share the binary, do. If you can't, a small program built the same way that shows the same thing helps just as much.

Every feature that changes the output can be turned off with an environment variable (`KIRE_..._OFF`, listed in [switches.md](switches.md)). If output got worse after a change, the switch for that change tells whether it is the cause.
