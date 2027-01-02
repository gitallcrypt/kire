# Data

The main data structures, in the order a binary meets them, and the
project database's tables. Field lists are the important ones, not all;
the source has the rest, each with a comment.

## The loaded file: `model::Obj`

One file, parsed (`model.rs`):

| Field | What |
|---|---|
| `path`, `data` | Where it came from, its bytes |
| `file` | The `object` crate's parsed file (`None` for raw bytes) |
| `sections` | `Section`s: name, address (`vma`), size, file offset, BFD flags, `code`, `contents`, the bytes |
| `format_name`, `arch_name`, `arch`, `bits64` | `elf64-x86-64`, `i386:x86-64`, ... as objdump names them |
| `relocatable` | An object file read as it is: addresses are section-relative (not an ELF or Windows one, laid out as a program: from 0x10000, and from 0x140000000, or 0x400000 in 32 bits) |

Everything reads files through it; nothing below keeps a reference to
the file beyond one call (a project reads the file again when it needs
the code).

## Functions: `functions::Functions`

`functions::find` returns:

| Field | What |
|---|---|
| `list` | `Function`s: section, `address`, `size` (and whether the file gave it or it was measured by following the code), `name` (none for an unnamed function in a stripped binary), `sources` (where it was found: symbol, export, unwind, call, ...), `import` (for a stub: the symbol it jumps to) |
| `calls` | Every call instruction: caller, site, target, callee (index in `list`), import, whether it is a tail call |
| `refs` | Addresses of functions taken without a call: from which function (or from data), where |
| `data` | Data a debug file names (PDB globals, vtables) |

## The decompiler's intermediate form: `decompile::ir`

A function is a list of basic blocks; each block a list of statements
(`Stmt`, with the addresses of the instructions it came from) and its
successors.

- **Locations** (`Loc`): `Reg(n)` (a register by its full-width number),
  `Flags`, `Stack(offset, width)` (offset from the stack pointer on
  entry), `Temp(n)` (the lifter's temporaries), `Web(reg, n)` (one of the
  values a register holds, after `split::variables`).
- **Expressions** (`Expr`): constants (`Const`, `FConst`), `Loc`, `Param`,
  `Load(address, width, float)`, `StackAddr`, `Global` (an address in the
  binary), `Bin`/`Neg`/`Not`, logical `LNot`/`LAnd`/`LOr`, `Cmp`, width
  changes (`Trunc`, `Zext`, `Sext`), conversions, `Bits` (a value seen as
  another type), `Select` (`c ? a : b`), `Flags` and `Cond` (flags left
  by an operation, read by a condition), `Call` (a call used as a value,
  or a builtin), `Literal` (a string put together from stores), `Unknown`.
- **Statements** (`StmtKind`): `Assign(loc, expr)`, `Store(address,
  value, width)`, `Call` (callee, arguments, result, a second result,
  the registers it clobbers, whether it is a tail call), `Asm` (an
  instruction not translated, with what it reads and writes), and the
  block ends: `Jump`, `Branch`, `IndirectJump` (with the targets a jump
  table gives), `Return`, `NoReturn`; `Nop` keeps an address for the line
  map.

`passes::Func` holds the blocks and what the passes find: the calling
convention, the parameters and result (`params`, `returns`), saved
registers, the frame size, stack slots whose address is taken
(`escaped`), jump tables, exception landing pads and protected ranges,
the prototype from debug information (`proto`), the parameters' and
result's declared or inferred types, variables' names and types
(`vars`), and `notes` for the header comment.

## A function's summary: `passes::Summary`

What callers need to know about a function, worked out by the
whole-program analysis and stored with it in the project:

| Field | What |
|---|---|
| `args`, `fargs`, `regs`, `stack_args` | The argument registers (integer, vector) and stack slots it reads: what calls to it pass |
| `ret`, `ret2` | Where it returns a value (and a second one, `rax:rdx`) |
| `clobbers` | The registers it may change: what a call to it destroys |
| `noreturn` | Every path ends in a call that doesn't return |
| `variadic` | It takes a variable number of arguments |
| `param_types`, `ret_type` | What its code says its parameters (and result) are |
| `callback` | Passed as a callback of this function pointer type (to `qsort`): its prototype |
| `alloc` | It returns memory it allocates, sized by this parameter (times that one) |

With it, `analysis::Facts` keeps what the analysis needs to run again
after a change: the functions it calls, which results it reads, what it
passes them (typed pointers, strings: `hints`), function pointers it
stores at fixed addresses, and its pointer facts.

## Pointer facts: `structs::PtrFacts`

What one function does through the pointers it has, each pointer a
`Path`: a base (`Param(i)`, `Ret`, `Global(address)`, `CallRet(callee)`,
`CallArg(callee, i)`, `Local(n)`) and the offsets read through on the way
(`p->next->value` is `Param(0)` then `[8]`):

| Field | What |
|---|---|
| `access` | Reads and writes through a pointer: offset, width, flags (written, floating point, a pointer, a function's address, a vtable) |
| `same` | Pointers that are one type: a parameter and what a call passes it, a call's result and what is kept of it, what is returned |
| `weak` | Pointers that may be one type: a pointer stored in a field, a field passed on, a variable on the stack passed by address (joined only where they agree) |
| `steps` | A pointer stepping through an array (`p += 16`) |
| `inner` | A struct inside another (`&p->inner` passed on) |
| `vt` | A C++ vtable stored at an object's start: the class |
| `code`, `icalls` | A function's address stored in a field, and calls through a field: callbacks |
| `sizes`, `allocs` | What `operator new(N)` and `malloc(N)` (or the program's own allocators) returned |

`structs::recover` joins them over the whole program into a
`Recovered`: the C declarations of the structs, the struct each function
parameter and result points to (`params`, `rets`), the pointer each
struct is named after (`anchors`, which keep the names people give
them), classes and vtables.

## What a project stores

`db/extract.rs`'s `Facts` is everything about one file in the shape the
tables take: identity (name, path, SHA-256, size, format, architecture,
kind, entry, build ID, PDB path), sections, dependencies, symbols,
imports, strings, `Functions`, the functions' source lines, the debug
file used, types, language metadata, build facts, the whole-program
`Analysis` (summaries, facts, recovered structs), debug prototypes and
known constants.

## The project database

One SQLite file; the schema is `src/db/schema.sql`, each table and
column commented there. Grouped:

**Binaries and how they link**

| Table | One row per |
|---|---|
| `binaries` | Analysed file: path, SHA-256, format, architecture, kind, entry, build ID, debug file used |
| `sections` | Section of a binary |
| `dependencies` | Library a binary needs, and `resolved_id`: the library's row, when it is in the project |
| `symbols` | Symbol a binary defines or exports (and data names from a PDB, `debug`) |
| `imports` | Imported symbol, and `resolved_symbol_id`: the export that provides it |
| `strings` | String: address, encoding, where it is, what refers to it |
| `binary_files` | Binary the project keeps (those added, by default; `embed`): its bytes, zlib-compressed, by SHA-256 |
| `lib_paths` | Folders the libraries are looked for in besides the system's (`lib`), and a sysroot (`sysroot`): `add -L`, `--sysroot`, `lib-paths` |

**Code**

| Table | One row per |
|---|---|
| `functions` | Function: address, size, name, where it was found, calls and callers counted, source position, code signature, the name of a function elsewhere with the same code (`matched_name`), and `analysis`: the stored summary, prototype and facts as JSON |
| `calls` | Call instruction: caller, site, callee (or import) |
| `refs` | Address of a function taken: in code or in data |
| `recovered_structs` | Binary: its recovered structs as JSON |
| `function_tags` | (Function, behaviour tag): whether it is such an API (2), calls one (1) or reaches one through others (0), and some of the APIs |
| `function_consts` | (Function, known constant): the algorithm, its kind, the constant, where it is |
| `code_cache` | (Function, kind): its disassembly or decompiled code as the API gives it, stamped with the program and the project's `generation` (in `meta`, moved on by triggers on every table that changes what the decompiler shows) |

**Types and how it was built**

| Table | One row per |
|---|---|
| `types`, `type_members` | Class, struct, union, enum or typedef from debug information or RTTI, and its members |
| `vtables`, `vtable_slots` | Virtual function table, and its slots |
| `debug_globals` | Global variable debug information describes |
| `built_with`, `build_facts` | Library a binary was built with (Go modules, Rust crates), and fact about how it was built |

**What people add** (keyed by the binary's SHA-256 and an address, so it
survives removing and adding a binary again)

| Table | One row per |
|---|---|
| `user_names`, `comments`, `bookmarks` | Name given to a function, comment, bookmark |
| `user_prototypes`, `user_variables`, `user_jump_tables` | Prototype given to a function, name and type given to a variable, jump table size given |
| `user_declarations` | The project's C declarations (one text) |
| `header_sets`, `header_decls` | Directory of header files, how it was read, and its declarations |
| `const_sets` | A file of known constants of one's own (`consts add`): where it was read from, its text |
| `struct_names` | Name given to a recovered struct |
| `analysis_pending` | Change whose analysis hasn't run again yet |

`meta` holds the schema version and settings (such as `analysis_hold`).
