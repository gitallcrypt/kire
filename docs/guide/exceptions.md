# Exception handling

How exception handling is read and shown, and written in decompiled code. Part of the [user guide](README.md).

## Exception handling

`--exceptions` reads the tables the compiler leaves for exceptions and
shows, for each function, its handler, the ranges of code it protects and
what happens when an exception arrives there:

```
$ kire -C --exceptions eh
guarded [0x125a..0x12ca]  personality __gxx_personality_v0: C++ exceptions (Itanium ABI)
  LSDA at 0x21d8
  0x125f..0x1264
      catch (eh::NotFound) -> 0x126d
      catch (eh::Error) -> 0x126d
      catch (int) -> 0x126d
      catch (...) -> 0x126d

$ kire -C --exceptions eh.exe
guarded [0x140001060..0x140001087]  handler __CxxFrameHandler3 (0x140001330): C++ exceptions (MSVC FuncInfo)
  handler data at 0x140002234
  0x14000107a..0x14000107f
      catch (eh::NotFound &) -> sub_140001090 (0x140001090)
      ...
sub_140001090 [0x140001090..0x1400010b2]  handler __CxxFrameHandler3 (0x140001330): C++ exceptions (MSVC FuncInfo)
  funclet of guarded (0x140001060): catch (eh::NotFound &)
seh [0x1400011a0..0x1400011bd]  handler __C_specific_handler (0x140001320): structured exception handling (__try)
  0x1400011aa..0x1400011b0
      __except (EXCEPTION_EXECUTE_HANDLER) -> 0x1400011b6
```

What is read:

- **Windows x64 and ARM64:** the handler named in each function's unwind
  information (`.pdata`/`.xdata`), and its data. `__C_specific_handler`
  and `__GSHandlerCheck_SEH`: the scope table of `__try` blocks, with their
  `__except` filters (constants or filter functions) and `__finally`
  blocks. `__CxxFrameHandler3` and `__GSHandlerCheck_EH`: the C++
  `FuncInfo` (try blocks, catch clauses with their types from the RTTI
  type descriptors, the destructors to run, and the map from code to
  state, turned into ranges of code). `__CxxFrameHandler4` and
  `__GSHandlerCheck_EH4`: the compressed `FuncInfo4` of newer compilers
  (decoded from its published layout; tested on `eh/nested-fh4.exe`, built
  by MSVC 19.38), with where the function goes on after each catch (the
  listing's `then 0x...`) and, for each catch funclet, the catches around
  it (FuncInfo4's funclets have no tables of their own).
  `__GSHandlerCheck` only checks the stack cookie. MinGW's
  `__gxx_personality_seh0` points at an LSDA, read as below. Handlers are
  recognized by name (an import, a symbol, the PDB), and without a name by
  what their data looks like. Catch blocks, cleanups, filters and
  `__finally` blocks are funclets, functions of their own: each says which
  function it belongs to and what it is.
- **ELF:** the personality routine of each FDE in `.eh_frame` and its LSDA
  in `.gcc_except_table`: the call sites, their landing pads, and what each
  landing pad does: catch clauses (types from the typeinfo objects, found
  through relocations, symbols, or the type name the object points at),
  cleanups (destructors run while unwinding) and exception
  specifications.
- **Mach-O:** the same, from `__eh_frame` and from `__unwind_info`, where
  functions with a compact unwind encoding keep their personality and LSDA.

- **32-bit Windows:** no tables say where the handlers are: each function
  registers one on the stack in its prologue (`push ebp; mov ebp, esp;
  push -1; push X; ...; mov eax, fs:[0]`, with `mov eax, fs:[0]` first in
  Visual C++ 5's). X is a stub naming the function's `FuncInfo` (`mov eax,
  FuncInfo; jmp __CxxFrameHandler3`) for C++, or a scope table for
  `__try` (`_except_handler3`, or `_except_handler4`'s with cookie offsets
  first). Where each try block is comes from the code: the state (C++) or
  try level (`__try`) it stores at `[ebp-4]`, followed from the function's
  start and from each handler. Catch blocks are code of the function's,
  ending with the address it goes on at (`mov eax, cont; ret`), which
  `--exceptions` gives (`then 0x401105`); `__finally` blocks are code it
  calls on its way out. MSVC's shared prologue is read too (`push size;
  push scope_table; call __SEH_prolog4`, which registers
  `_except_handler4`), and a try level set by `and dword [ebp-4], 0`. The decompiler leaves the registration and the stored states out
  and writes the blocks (`KIRE_EH32_OFF`, `KIRE_EH32_FRAME_KEEP`).

**In C that compiles.** MSVC's `__try`/`__except`/`__finally` are C as cl
takes it. A C++ `try`/`catch` isn't C: a unit with one is written for a
C++ compiler (since change 508), its functions and globals still with
C's names and linkage (`extern "C"`), the catch types as the C names of
their structs (`eh2__Error`), and recompiled as C++ (`g++`/`clang++
-std=gnu++17 -fexceptions`; cl `/TP /EHs /EHc-`: functions with C's
linkage may throw); its first line says so. A catch in recompiled code
catches what other recompiled code throws; matching what the original
program throws needs the types' C++ names, not yet written
(`KIRE_CPP_UNITS_OFF`: as C, which a C compiler refuses). In the other
units `try`, `catch` and `throw` are names like any (a C program's
variable `catch`; change 513).
