# User guide

Every command and option of Kire, by topic. New to Kire? Start with
[Getting started](../getting-started.md); [What works and what doesn't
yet](../status.md) says where each part stands.

| Page | What it covers |
|---|---|
| [Functions and library code](functions.md) | `--functions`: functions found in any binary, also stripped, and the calls between them; languages and runtimes (Go, Rust, Objective-C), how a binary was built (`--build`), code signatures and the signature sets that come with Kire (`--match`) |
| [Types](types.md) | `--types`: types, structs and classes from debug information, C++ RTTI and the whole program |
| [Decompiling](decompiling.md) | `--decompile`: the decompiler, the C that compiles (`export-c`), recompiling and running side by side, conventions, switches and jump tables, C++, Windows programs |
| [Exception handling](exceptions.md) | `--exceptions`: how exception handling is read (MSVC, GCC/Clang) and written in decompiled code |
| [Debug files](debug-files.md) | PDBs, separate ELF debug files, dSYM bundles; symbol servers and debuginfod |
| [Projects, the viewer, the API and MCP](projects.md) | `db`: a project of binaries and the libraries they load, every `db` command, the web viewer, the HTTP API, the MCP server, running functions in the emulator, unpacking |
| [Strings](strings.md) | `--strings`: every string with its address, origin and the code that uses it |
| [The objdump side](objdump.md) | GNU objdump's options and output, and where Kire's differs |
| [Developing Kire](developing.md) | Building, the source layout, the compile server for test programs, the tests |
