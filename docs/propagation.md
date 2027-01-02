# Propagation

How what is learnt in one place reaches the others: inside a function,
between functions, between binaries, and from people back into the
decompiler.

## Inside a function

The lifted statements are rewritten in place (`decompile/passes/propagate.rs`).
`ssa.rs` gives each use of a variable (a register, the flags, a stack
slot whose address is never taken, memory) the definition it reads,
whatever path led there, with φs where paths with different values
meet. On that, `propagate` substitutes values into their uses (`rax = a1
+ 8; *rax = 0` becomes `*(a1 + 8) = 0`), turns flags into comparisons
(`simplify.rs`), and removes what nothing reads; `constants_across`,
`dead_across` and `forward_across` do the same across blocks. Types
flow the same way: a parameter's type (from a prototype) types the
variables that hold it, and a typed pointer turns loads and stores into
member accesses (`typing.rs`: `p->next->value`).

## Between functions: the whole-program analysis

A call's arguments, its result and what it destroys depend on the
callee: which registers it reads, where it returns a value, whether it
returns at all. `decompile/analysis.rs` works out a `Summary` of every
function of a binary so that each call is decompiled with what its
callee really does.

1. **Bottom up, in rounds.** The call graph's strongly connected
   components are put in levels, a function's callees in lower levels.
   Each round goes up the levels; the components of one level are worked
   out at the same time, on all cores. A function's summary is worked
   out from its callees' (`summarize_with`): the arguments it reads, its
   result, the registers it clobbers, whether it returns. In a loop of
   calls, the previous round's answer is used. Rounds run until nothing
   changes: a function found not to return changes its callers' code
   (what follows a call to it is never reached), a result no caller
   reads is dropped (`void`), and both change the callers' summaries.
   Then once more for the types: what its code says each parameter is
   (`infer_param_types`: read through as a pointer, passed to a function
   whose parameter is a `char *`), what it returns, and whether it is an
   allocator (`alloc`: it returns what `malloc` or another allocator gave
   for one of its parameters).
2. **Then top down, a worklist.** What callers pass says what a callee's
   parameters are: a typed pointer, a string (`hints`). That changes what
   the callee passes on, and so on. Only the functions something changed
   for are worked out again: a function whose summary changes puts its
   callers on the list, one whose arguments say something new puts its
   callees on it.
3. **Callbacks.** A function passed to `qsort`, `signal`,
   `pthread_create` or stored in a table gets the prototype the callback
   type gives (`callback`).

Each function's `Facts` (what it calls, which results it reads, what it
passes, what it does through its pointers) are stored with its summary,
so the analysis can run again from where it was.

## Prototypes and types: who wins

A call's callee gets its prototype (`Ctx::callee_proto`) from the first
of:

1. one given in the project (`db prototype`, the viewer, MCP);
2. the binary's debug information (DWARF, PDB), except where it is
   clearly wrong (a PDB's `void f(void)` for an assembly routine the
   library table knows; a DWARF prototype of a function the compiler
   changed, `DW_CC_nocall`, with a parameter dropped from the middle);
3. the project's C declarations and header files, by name;
4. the table of common library functions (`proto::library`);
5. the summary the analysis worked out.

Types for structs and variables come the same way: the project's
declarations and headers, the debug information's types, then what the
decompiler recovers (below). Symbolic constants for library calls'
arguments (`O_WRONLY | O_CREAT`) come from a table of sets
(`decompile/consts.txt`).

## Structs from the whole program

A stripped binary has no struct types; `decompile/structs.rs` recovers
them from how the program uses its pointers.

Each function's pointer facts (`PtrFacts`) say what it reads and writes
through each pointer it has, and where pointers go: passed to a function,
returned, stored in a field, called through. `recover` then joins the
pointers that meet into types, as Steensgaard's analysis does: a
parameter and what its callers pass, a call's result and what the callee
returns, a field and what is stored in it; the fields at one offset of a
type are one type too. Every type of pointer with fields gets a struct
with every field any function uses.

Joining everything that meets would make every struct one (a `free`
wrapper takes them all), so joins are guarded:

- only pointers something reads fields through, or passes to a function
  that does, are joined (a function that only passes a pointer on joins
  nothing);
- two types aren't joined where they disagree: a pointer at an offset
  where the other has a narrower number or a floating point value;
- weaker evidence (a pointer stored in a field, a field passed on, a
  variable on the stack passed by address) joins only where the two
  agree closely, and for a stack slot only where what they point to
  agrees too (a slot reused for out-parameters of other types);
- functions stored in one field and the calls through it take the same
  types, parameter by parameter (a walker's callbacks); a field holding
  pointers to types that don't agree (a union of pointers) is left a
  `void *`, what it points to kept apart;
- C++ objects with different vtables aren't joined, and a pointer
  objects of several classes reach becomes a pointer to their common
  base.

Then arrays (a pointer stepping by 16 is an array of 16-byte elements),
structs inside structs (`&p->inner` passed on), and sizes (what
`operator new`, `malloc` or one of the program's own allocators gave).
Each struct is named after a pointer it stands for (its anchor: the first
parameter of the function at 0x1234), so a name people give it stays
when the analysis runs again. `db check-decompiler` scores the result
against the debug information (see [measuring.md](measuring.md)).

## Names

A function's name, in the order the project shows them:

1. the name a person gave it (`user_names`);
2. its symbol, or the debug file's name for it;
3. language metadata (Go's function table, Objective-C's method lists);
4. the name of a function elsewhere in the project with the same code
   (`matched_name`: a static library, an object, a binary with symbols;
   `sigs.rs`), or from the repository's signature sets;
5. `sub_` and its address.

`db diff` carries names from one build to another for the pairs it is
sure of (a wrong pair is worse than a missed one). Known constants
(`consts.rs`) say which algorithm a nameless function is likely part of
(`aes`, `sha256`, `crc32`).

## Between binaries

`db/link.rs` links each import to the export that provides it, the way
the platform's loader would. Through that link:

- calls to an import are followed to the function in the library
  (the call graph, "called by", across binaries);
- behaviour tags go up across binaries: a function calling a library
  function that writes files is `file-write` too.

The decompiler itself works on one binary at a time: an import's
prototype comes from the project's declarations, headers or the library
table (above), not from the library's own analysis (open work).

## Behaviour tags

`db/analysis.rs::compute_tags` runs each time the project changes. A
function that is an API (an import stub, or code named like one in
statically linked code: `connect`, `CreateFileW`, Go's `net.Dial`) gets
the API's tags (level 2); a function that calls one, or uses a known
constant (an AES table: `crypto`; a CRC table: `checksum`), gets them
directly (level 1); its callers, and theirs, get them through what they
call (level 0), across binaries. The viewer, the API and MCP show the
strongest reason for each.

## From people back into the decompiler

What people tell the decompiler (a prototype, a variable's name and type,
a jump table's size, C declarations, header files) changes what other
functions look like: a prototype changes every call to the function,
and through the worklist what their callers pass on. Each change is
recorded in `analysis_pending`; `db/pending.rs` then runs the analysis
again (`decompile::analysis::reanalyze`) from the functions the change
concerns, on the stored summaries and facts, and only what that reaches
is worked out again (the whole analysis runs when the change concerns
too much). `meta.analysis_hold` holds it for a batch of changes. Names,
comments and bookmarks (`notes.rs`) are shown wherever the function is,
and don't need the analysis to run.
