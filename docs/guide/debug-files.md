# Debug files

PDBs, separate ELF debug files and dSYM bundles; symbol servers and debuginfod. Part of the [user guide](README.md).

## Debug files

Debug information is often kept apart from the binary: in a `.pdb` file
for Windows programs, in a `.debug` file for stripped Linux binaries, and
in a `.dSYM` bundle on macOS. Kire finds these files and uses them
for:

- `--functions` and the project database: function names (static and
  virtual functions too), with exact sizes. These are listed as found by
  `debug`;
- `-l` and `-S`: file and line numbers, and the source lines;
- `-d` on Windows binaries: function names as labels, since these binaries
  rarely have symbols of their own. GNU objdump can't read PDBs, so this
  output goes beyond objdump's. For ELF and Mach-O, `-d` labels stay the
  same as objdump's;
- the web viewer: each function's source file and line, and source lines
  in its disassembly.

Where they are looked for:

| Binary | Debug file | Looked for in |
|---|---|---|
| PE | the PDB named in the binary's CodeView record | next to the binary; the path recorded by the linker (also as seen from the other side of WSL); each `--debug-dir`, both directly and as a symbol store (`name.pdb/GUIDAGE/name.pdb`); the symbol path (`--symbol-path` or `_NT_SYMBOL_PATH`, see below), including symbol servers |
| ELF | the `.gnu_debuglink` file, or the build ID | `.build-id/xx/rest.debug` under each `--debug-dir` and `/usr/lib/debug` (under `--sysroot` for `db add`); the debuglink name next to the binary, in `.debug/` beside it, in each `--debug-dir` and under `/usr/lib/debug`; the debuginfod cache, then the servers in `DEBUGINFOD_URLS` (see below) |
| Mach-O | `NAME.dSYM/Contents/Resources/DWARF/NAME` | next to the binary, and in each `--debug-dir` |

A debug file is only used when it belongs to this exact build: the PDB's
GUID and age, the ELF build ID or debuglink CRC, or the Mach-O UUID must
match. A file that doesn't match is reported and skipped:

```
$ kire --functions --debug-file old/shapes.pdb shapes.exe
...
Debug file: not found: shapes.pdb (DA9F9C0BFA89ED864C4C44205044422E1); old/shapes.pdb is for another build (GUID C50CB5F3F6C551604C4C44205044422E)
```

### Symbol servers

The symbol path uses WinDbg's `_NT_SYMBOL_PATH` syntax, so the same
setting works for both. `--symbol-path` takes the same text and is used
instead of the variable. For Microsoft's public symbols:

```sh
export _NT_SYMBOL_PATH='srv*C:\symbols*https://msdl.microsoft.com/download/symbols'
# or, for one run:
kire --functions -C --symbol-path "srv*$HOME/symbols*https://msdl.microsoft.com/download/symbols" ntdll.dll
```

```
kire: looking for ntdll.pdb on msdl.microsoft.com
...
Debug file: /home/me/symbols/ntdll.pdb/CDE33ED1E32C78E3ECA6171C84A5493B1/ntdll.pdb (symbol server)
Functions: 4685 (4666 named, 0 import stubs), 14770 calls
```

The elements, separated by `;`:

| Element | Meaning |
|---|---|
| `DIR` | A directory: searched directly and as a symbol store |
| `srv*CACHE*URL` | A symbol server. Files are downloaded into `CACHE` (a symbol store), which is searched first. More stores can sit in between: `srv*CACHE*\\share\symbols*URL` |
| `srv*URL` | A server with the cache from the last `cache*DIR` element, or the default cache (`%LOCALAPPDATA%\kire\symbols` on Windows, `~/.cache/kire/symbols` elsewhere) |
| `symsrv*symsrv.dll*CACHE*URL` | The same as `srv*` |
| `cache*DIR` | Where downloads from servers listed after it go |

Local copies are tried before any server. From a server, Kire asks
for `URL/name.pdb/GUIDAGE/name.pdb`, then for the compressed `name.pd_`
(a CAB file, as `symstore /compress` makes them), then for `file.ptr`.
Downloaded files are checked like any other: a PDB that doesn't match is
not kept. A missing PDB is only asked for once per run. A server that
doesn't start answering within 30 seconds, or answers with an error, is
not asked again during the same run (the same goes for debuginfod
servers). The proxy
settings in `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` are used.
`--offline` searches the caches without contacting any server, and
`--no-debug-files` turns the whole search off. `db add` takes
`--symbol-path` and `--offline` too; the web viewer never downloads.

Microsoft's public PDBs have the names of functions (and their sizes, from
the unwind data), but not source lines.

### debuginfod

Linux distributions run debuginfod servers, which hand out the debug
files of their packages by build ID: the Linux counterpart of a symbol
server. When `DEBUGINFOD_URLS` is set (space-separated URLs, as for gdb),
a stripped ELF binary whose debug file isn't found locally is looked up
there, as `URL/buildid/ID/debuginfo`. Downloads go to the same cache gdb
and the elfutils tools use (`$DEBUGINFOD_CACHE_PATH`, or
`~/.cache/debuginfod_client/ID/debuginfo`), so files are shared with them.
`--offline` uses only the cache.

```sh
export DEBUGINFOD_URLS="https://debuginfod.ubuntu.com"
kire --functions /usr/bin/ls
```

Binaries built with `-g` carry their own DWARF and don't need any of this.

ELF binaries that carry their own DWARF are not looked up. Microsoft C++
names (`?area@Rect@geo@@UEBAHXZ`) are shown demangled in `--functions -C`,
the `db` reports and the web viewer
(`public: virtual int __cdecl geo::Rect::area(void) const`). `-t` and
`-d -C` leave them as they are, like objdump.
