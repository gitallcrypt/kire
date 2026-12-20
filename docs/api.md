# HTTP API

When running `kire db PROJECT serve`, the viewer's web UI and external
scripts share the same JSON HTTP API under `/api/`. Read requests (`GET`)
run on read-only SQLite connections; mutating requests (`POST`, `PUT`,
`DELETE`) require a writable server (not `--read-only`).

Parameters in `{braces}` are path segments (numeric IDs, hex addresses,
or names). Query parameters are listed in parentheses.

## Project & binaries

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/project` | Project metadata, counts, schema/analysis version, and `writable` flag |
| `GET` | `/api/projects` | List `.db` projects in the server's folder and the currently open one |
| `POST` | `/api/projects/open` | Switch the open project for the server (`{ "name": "..." }`) |
| `POST` | `/api/projects/new` | Create and open a new empty project (`{ "name": "..." }`) |
| `GET` | `/api/status` | Background job / refresh / decompile-all status |
| `GET` | `/api/binaries` | List all binaries in the project |
| `POST` | `/api/binaries` | Add binaries by path (`paths`, `again`, `deps`, `embed`, `new_project`) |
| `POST` | `/api/upload` | Upload a binary file (multipart/raw) and add it to the project |
| `GET` | `/api/graph` | Project-wide binary dependency graph (`nodes`, `edges`) |
| `GET` | `/api/binary/{id}` | Binary metadata, counts, dependencies, language, build facts, overlay, capabilities, and `bytes_kept` |
| `DELETE` | `/api/binary/{id}` | Remove an explicitly added binary (and unused dependencies) |
| `POST` | `/api/binary/{id}/keep` | Store a compressed copy of the binary's bytes in `binary_files` |
| `GET` | `/api/binary/{id}/download` | Download the raw binary bytes (`application/octet-stream`) |
| `GET` | `/api/binary/{id}/compilable` | Download the whole binary as a compilable `.c` file (`text/x-c`) |
| `GET` | `/api/binary/{id}/sections` | Section table of a binary |
| `GET` | `/api/binary/{id}/imports` | Imports and their resolved targets |
| `GET` | `/api/binary/{id}/exports` | Paged exports (`q`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/resources` | PE resources (`q`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/signature` | Code signature / Authenticode / Mach-O signature inspection |
| `GET` | `/api/binary/{id}/file` | File byte layout, offset view, inflation, and overlay scan (`offset`, `length`, `inflate`, `scan`) |
| `GET` | `/api/binary/{id}/events` | Windows GUI event map (window classes, dialogs, menus, handlers) |
| `GET` | `/api/binary/{id}/origins` | Function discovery origin breakdown |
| `GET` | `/api/binary/{id}/code` | User code/data marks for a binary |
| `PUT` | `/api/binary/{id}/code` | Mark an address range as function or data |
| `PUT` | `/api/binary/{id}/comment` | Set or clear a comment at an address in a binary |
| `GET` | `/api/binary/{id}/coverage` | Binary code-coverage summary |
| `POST` | `/api/binary/{id}/coverage` | Import coverage (drcov, tiny_tracer `.tag`, or address list) |
| `DELETE` | `/api/binary/{id}/coverage` | Clear coverage for a binary |
| `POST` | `/api/binary/{id}/unpack` | Unpack a packed binary or extract a self-extractor (`max_steps`) |
| `POST` | `/api/binary/{id}/carve` | Carve an embedded stream or binary at `offset`/`length`/`inflate` |
| `POST` | `/api/binary/{id}/name_callbacks` | Apply inferred GUI callback names |
| `POST` | `/api/binary/{id}/guess_names` | Guess names for stripped functions |
| `GET` | `/api/lib_paths` | Project library search paths and sysroot |
| `PUT` | `/api/lib_paths` | Update project library search paths and sysroot |

## Functions & decompilation

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/functions` | Paged functions across all binaries (`q`, `sort`, `stubs`, `tag`, `direct`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/functions` | Paged functions of one binary (`q`, `sort`, `stubs`, `tag`, `direct`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/function/{addr}` | Look up a function by hex address |
| `GET` | `/api/binary/{id}/search` | Search decompiled code across a binary (`q`, `regex`, `limit`) |
| `GET` | `/api/binary/{id}/disasm` | Disassemble an arbitrary address range (`at`, `length`, `syntax`) |
| `GET` | `/api/binary/{id}/protos` | Look up function prototypes by comma-separated `names` |
| `POST` | `/api/decompile_all` | Start background decompilation of all functions in the project |
| `POST` | `/api/binary/{id}/decompile_all` | Start background decompilation of all functions in one binary |
| `GET` | `/api/function/{id}` | Function metadata, callers, callees, xrefs, vtables, tags, constants, comment, bookmark, coverage |
| `GET` | `/api/function/{id}/disasm` | Disassembly of a function (`syntax=intel\|att`) |
| `GET` | `/api/function/{id}/decompile` | Decompiled C, C# (`.NET`), Java (`.class`/`.jar`), Lua (`.luac`), Python (`.pyc`), or C-like WebAssembly (`.wasm`) with address-to-line map |
| `GET` | `/api/function/{id}/compilable` | Standalone compilable C for one function |
| `GET` | `/api/function/{id}/recompile` | Recompile a function on a compile server and compare (`server`) |
| `GET` | `/api/function/{id}/compare` | Compare decompiled C against original source (when available) |
| `GET` | `/api/function/{a}/versus/{b}` | Side-by-side comparison of two functions |
| `GET` | `/api/function/{id}/graph` | Control-flow graph (basic blocks and edges) |
| `GET` | `/api/binary/{id}/callgraph` | Whole-binary call graph from entry points and exports (`down`, `limit`) |
| `GET` | `/api/function/{id}/callgraph` | Local call graph around a function (`depth`, `direction`) |
| `GET` | `/api/binary/{id}/exceptions` | Readable outline of exception handling tables across a binary |
| `GET` | `/api/binary/{id}/audit` | Vulnerability sink/source audit across decompiled functions (`high`/`medium`/`info`) |
| `GET` | `/api/function/{id}/exceptions` | Exception handling scopes/handlers for a function |
| `GET` | `/api/function/{id}/ir` | Lifted IR basic blocks and statements for a function (pass inspector) |
| `GET` | `/api/function/{id}/slice` | Backward or forward data-flow slice for a variable (`var`, `dir=backward\|forward`) |
| `GET` | `/api/function/{id}/decompile-graph` | Structured JSON AST/CFG export (`mode=fast\|thorough`) |
| `GET` | `/api/function/{id}/xref-snippets` | Inline decompiled call-site snippets from every caller of a function |
| `GET` | `/api/diff-carry-preview` | Preview candidate name carry-overs between two binaries (`a`, `b`) with confidence scores |
| `POST` | `/api/diff-carry-apply` | Apply selected carry-over renames to a target binary (`{ "target_binary_id", "items": [...] }`) |
| `GET` | `/api/function/{id}/coverage` | Instruction/line coverage for a function |
| `GET` | `/api/function/{id}/arg_source` | Trace where a call's argument value came from (`site`, `arg`) |
| `GET` | `/api/function/{id}/yara` | Generate a YARA rule from the function's masked bytes |
| `GET` | `/api/hashdb` | Resolve 32-bit API hashes (`hash`, `algo`) or scan a `binary` / `function` for hashed imports |
| `PUT` | `/api/function/{id}/name` | Rename a function (`{ "name": "..." }`) |
| `PUT` | `/api/function/{id}/comment` | Set a function or instruction comment |
| `PUT` | `/api/function/{id}/prototype` | Set a C prototype for a function |
| `PUT` | `/api/function/{id}/variable` | Rename or retype a local variable/parameter |
| `PUT` | `/api/function/{id}/switch` | Define or override a jump table / switch size |
| `POST` | `/api/function/{id}/struct` | Recover a struct definition from a pointer variable's field accesses |

## Types, structs & declarations

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/types` | Paged types across all binaries (`q`, `system`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/types` | Paged types of one binary (`q`, `system`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/type/{name}` | Look up a type by binary and name |
| `GET` | `/api/type/{id}` | Type layout, members, vtables, derived classes, and where used (`?users=0` defers `used_by`) |
| `GET` | `/api/type/{id}/users` | Where a type is used (members, globals, function prototypes, pointer field accesses) |
| `GET` | `/api/type/{id}/decompile` | Whole-class C# decompilation for a `.NET` type |
| `GET` | `/api/export-java` | Download all decompiled Java `.class` files (or `?jar=<name>`) as a `.zip` source tree |
| `GET` | `/api/binary/{id}/structs` | Recovered structs for a binary (`q`, `offset`, `limit`) |
| `PUT` | `/api/binary/{id}/struct/{name}` | Rename a recovered struct |
| `GET` | `/api/binary/{id}/field_refs` | Functions reading/writing a struct field (`struct`, `offset`) |
| `GET` | `/api/declarations` | User C declarations for the project |
| `PUT` | `/api/declarations` | Update user C declarations |

## Data, strings, symbols & navigation

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/binary/{id}/data` | Structured data view (`at`, `section`, `rows`, `type`, `count`) |
| `GET` | `/api/binary/{id}/at/{addr}` | Everything known about one hex address |
| `GET` | `/api/binary/{id}/global` | Struct overlay for a global or manual struct type at `at` (`type`, `count`) |
| `GET` | `/api/goto` | Cross-binary address resolution (`q=libfoo.so+0x1234`, `core.dll!sym+0x10`, backtrace line) |
| `GET` | `/api/binary/{id}/goto` | Address expression resolution with default binary (`q`) |
| `GET` | `/api/strings` | Paged strings across all binaries (`q`, `encoding`, `offset`, `limit`) |
| `GET` | `/api/binary/{id}/strings` | Paged strings of one binary (`q`, `encoding`, `offset`, `limit`) |
| `GET` | `/api/symbols` | Search symbols across all binaries (`q`, `offset`, `limit`) |
| `GET` | `/api/import_callers` | Find callers of an imported function (`name`, `binary`, `library`) |
| `GET` | `/api/import-names` | List user-assigned names for ordinal imports |
| `PUT` | `/api/import-name` | Assign a name to an ordinal import (`library`, `import`, `name`) |
| `GET` | `/api/users/{id}` | List binaries/imports resolving to a symbol ID |
| `GET` | `/api/unresolved` | Unresolved dependencies and imports across the project |
| `GET` | `/api/sql` | Run a read-only SQLite query (`q`) |

## Analysis, diffing, headers & constants

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/analysis` | Pending incremental analysis queue and hold state |
| `PUT` | `/api/analysis` | Toggle `analysis_hold` (`{ "hold": true\|false }`) |
| `POST` | `/api/analysis/run` | Run pending incremental analysis now |
| `GET` | `/api/diff/{a}/{b}` | Function-by-function diff between two binaries |
| `POST` | `/api/diff/{a}/{b}/carry` | Carry user names from binary `a` to matched functions in binary `b` |
| `GET` | `/api/headers` | List added C header sets |
| `POST` | `/api/headers` | Add a C header set |
| `GET` | `/api/headers/{id}` | Parse report for one header set |
| `POST` | `/api/headers/{id}/parse` | Re-parse a header set |
| `DELETE` | `/api/headers/{id}` | Remove a header set |
| `GET` | `/api/headers/lookup` | Search declarations in parsed headers (`q`, `kind`, `limit`) |
| `GET` | `/api/consts` | List constant definition files |
| `POST` | `/api/consts` | Add a constant definition file |
| `DELETE` | `/api/consts/{id}` | Remove a constant definition file |

## Annotations & bookmarks

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/annotations` | List all user annotations (`binary` optional) |
| `GET` | `/api/annotations/export` | Export deterministic BinSync-style JSONL annotations |
| `POST` | `/api/annotations/import` | Import JSONL annotations (`jsonl`, `overwrite`) |
| `GET` | `/api/bookmarks` | List all bookmarks |
| `POST` | `/api/bookmarks` | Create a bookmark (`binary_id`, `address`, `note`) |
| `PUT` | `/api/bookmark/{id}` | Update a bookmark's note |
| `DELETE` | `/api/bookmark/{id}` | Delete a bookmark |

## Emulator (`run`)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/function/{id}/run` | Run a function in the emulator with query parameters |
| `GET` | `/api/binary/{id}/run` | Run a binary entry/address in the emulator |
| `POST` | `/api/binary/{id}/run` | Run with JSON arguments, memory setup, or dump file |
| `POST` | `/api/emulate/assemble` | Assemble snippets with Kire's built-in multi-arch assembler (returns defuse.ca-style hex/disasm) |
| `POST` | `/api/emulate/asm` | Assemble and run arbitrary assembly/hex code |
| `POST` | `/api/emulate/session/start` | Start a stateful interactive emulation session |
| `POST` | `/api/emulate/session/step` | Step N instructions forward |
| `POST` | `/api/emulate/session/continue` | Continue to next breakpoint or exit |
| `POST` | `/api/emulate/session/back` | Step back to an earlier instruction count |
| `POST` | `/api/emulate/session/memory` | Read memory from the active emulation session |
| `POST` | `/api/emulate/session/register` | Modify a register in the active emulation session |
| `POST` | `/api/emulate/session/stop` | Stop the active emulation session |

## Live debugger

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/debug/status` | Live debugger connection state, registers, threads, breakpoints |
| `POST` | `/api/debug/connect` | Connect to GDB RSP or launch under WinDbg (`cdb.exe`) |
| `POST` | `/api/debug/disconnect` | Disconnect the live debugger |
| `POST` | `/api/debug/control` | Execution control (`continue`, `step`, `step_over`, `pause`, `kill`) |
| `POST` | `/api/debug/breakpoint` | Set a breakpoint |
| `DELETE` | `/api/debug/breakpoint` | Remove a breakpoint |
| `GET` | `/api/debug/memory` | Read target memory (`address`, `length`) |
| `POST` | `/api/debug/memory` | Write target memory |
| `POST` | `/api/debug/register` | Set a target register |
| `POST` | `/api/debug/thread` | Select active thread |
| `POST` | `/api/debug/command` | Run a raw debugger command |
| `GET` | `/api/debug/facts` | List persisted debugger runtime facts (`binary`, `kind`) |
| `POST` | `/api/debug/facts/record` | Explicitly persist a runtime fact (`regs`, `modules`, `indirect_call`, `memory_value`, `crash_stack`) |
| `DELETE` | `/api/debug/facts/{id}` | Delete a persisted debugger fact |

## Compiler tab

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/compile/servers` | List configured compile servers |
| `POST` | `/api/compile/servers` | Add or update a compile server |
| `DELETE` | `/api/compile/servers/{name}` | Remove a compile server |
| `GET` | `/api/compile/toolchains` | List available compilers/targets on a compile server (`server`) |
| `POST` | `/api/compile` | Compile source code on a compile server |
| `POST` | `/api/compile/add` | Add a compiled binary directly into the project |
| `GET` | `/api/compile/download` | Download a compiled artifact (`server`, `id`, `name`) |

## MCP over HTTP

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/mcp` | Streamable HTTP JSON-RPC endpoint for MCP clients (same tools as `kire db PROJECT mcp`) |
