# Jump tables: what compilers make, and what tells their size

`jt.c` has one `switch` of each shape (dense from 0, dense from 100, holes,
no range check, a char's classes, bit tests, around zero, two in one
function). `build.sh` builds the kinds kept as fixtures; the study below
built it with every compiler and option at hand (gcc 13, clang 18, MinGW-w64
gcc 13; `-O1`, `-O2`, `-Os`, `-O3`; PIE or not; x86-64, x86, AArch64; ELF
and PE) and surveyed each switch's jump, its table and its range check.
MSVC (19.37 for x64 and x86, 19.31 for ARM64; `/O2 /GS- /Zl /Ob0`) built
`jt-msvc.c` (`jt.c` with `__assume(0)` for `__builtin_unreachable()` and an
entry, `all`, calling every switch) through the compile server; see
"MSVC" below.

## Where the table goes, and what its entries are

| Compiler, target | Entries | Where |
|---|---|---|
| gcc, clang; x86-64, not PIC | absolute 8-byte addresses: `jmp [table+rax*8]` | `.rodata` |
| gcc, clang; x86-64 PIC/PIE; MinGW-w64 gcc; clang for the MSVC ABI | 4-byte signed offsets from the table itself: `movsxd rax, [rcx+rax*4]; add rax, rcx; jmp rax` | `.rodata` / `.rdata` |
| gcc `-mcmodel=large` | 8-byte offsets from the table: `lea rax, [table]; add rax, [rax+rdi*8]` | `.rodata` |
| gcc, clang; x86, not PIC; clang x86 for the MSVC ABI | absolute 4-byte addresses: `jmp [table+eax*4]` (on Windows each has a base relocation) | `.rodata` / `.rdata` |
| gcc, clang; x86 PIC/PIE | 4-byte offsets from the GOT, whose address a thunk gives: `call __x86.get_pc_thunk.bx; add ebx, GOT-here; ...; mov edx, [ebx+eax*4-0x1ff4]; add edx, ebx` (clang: `call next; next: pop ebx`) | `.rodata` |
| clang; AArch64 (ELF and PE) | byte or halfword offsets (`ldrb`/`ldrh`), times 4, from a label after the branch (`adr`) | `.rodata` / `.rdata` |
| MSVC x64 | 4-byte RVAs added to the image base: `lea r8, [__ImageBase]; mov edx, [r8+rax*4+RVA]; add rdx, r8; jmp rdx`; a byte table of indexes first where few targets serve many values (`classify`, `bits`) | after the function in `.text`; `.rdata` with `/jumptablerdata` (VS 17.7+, x64 only) |
| MSVC x86 | absolute 4-byte addresses: `jmp [table+eax*4]`, an index table first as on x64 (also for `holes`) | after the function in `.text` |
| MSVC ARM64 | signed byte offsets, times 4, from the table itself: `adr x9, table; ldrsb x8, [x9, w19, uxtw]; add x8, x9, x8, lsl #2; br x8`; no index tables (`classify` is one table of 74) | after the function in `.text` |

With `-fno-jump-tables`, or retpolines (`-mindirect-branch=thunk`,
`-mretpoline`: an indirect jump costs too much), neither gcc nor clang
makes tables: compare trees. With `-fcf-protection` the jump is `notrack
jmp` (the targets have no `endbr64`). The optimization level changes
little: `-O1` to `-O3` and `-Os` make the same kinds.

## Shapes

- Dense, from 0 or from n: a range check (`cmp eax, 8; ja default`), `n`
  subtracted first (`lea eax, [rdi-100]`).
- Holes: the holes are entries leading to the default.
- Around zero: `x + 4` (the lowest case) indexes the table.
- A char's classes (many values, few targets): clang makes one table of
  all 74 values (x86-64: 4-byte offsets; AArch64: byte offsets); gcc range
  checks and bit tests.
- A few sparse values with the same targets: bit tests, `1 << x` against
  a mask (gcc `shl; test`, clang `bt`, AArch64 `lsl; tst`), no table.
- No range check: with the range promised (`__builtin_unreachable()`)
  clang drops the check (`unchecked` in the x86-64 PE build); gcc kept it
  here. AArch64 clang made trees of `unchecked` and `around` instead.
- Two switches in one function: two tables; in 32-bit PIC code the GOT's
  register is set once at the start, for both.

## Where else a table's size is

- The range check, mostly right before the jump; gcc may put the saving
  of registers between them, or branch to the table's code from
  elsewhere when in range (`cmp; jbe L`). None at all when the range is
  promised, or checked by a caller.
- Relocations: absolute entries in a PE have a base relocation each (and
  in object files a relocation each); relative entries have none.
- CodeView's `S_ARMSWITCHTABLE` record (kind 0x1159) in a PDB: the base,
  the entry type (pointer, 4-byte offset, shifted byte or halfword), the
  branch, the table and the number of entries. LLVM emits it for every
  Windows target since 2023 (clang-cl's PDBs). MSVC writes it for ARM64
  only: one per table in the object (`/Z7`) and in the PDB (`msvc-arm64.pdb`
  has nine, entry type `int8`, each count the size read here), none for
  x64 or x86 (19.37, objects and PDBs). Not read by rsobjdump yet; the
  test checks each ARM64 table's size against it.
- DWARF says nothing of jump tables. LLVM's `MachineJumpTableInfo` (the
  entry kinds: block addresses, GP-relative, label differences) is the
  compiler's own record, gone by the binary.

## How rsobjdump does on them

All the shapes that make tables are found, in every build above (the
fixtures, `decompile_every_kind_of_jump_table`). Found while doing this:
32-bit PIC tables (offsets from the GOT, whose address a thunk gives,
once at the start for a second switch) and gcc's large code model (8-byte
offsets) weren't read; AArch64's `cmn w0, #3; b.gt` (an add compared) was
a `__flags_` fallback, which also kept a tree of comparisons from being a
`switch`. Left: a tree whose root tests the value under another name
(`(int32_t)a1 > 2`, then `w19 == 3`) stays `if`s.

## MSVC

Four builds kept as fixtures with their PDBs (`msvc-x64.exe`,
`msvc-x64-rdata.exe`, `msvc-x86.exe`, `msvc-arm64.exe`; the compile
server's `exe` output with `/NODEFAULTLIB /ENTRY:all /SUBSYSTEM:CONSOLE
/INCREMENTAL:NO`, x86 adding `/SAFESEH:NO`, ARM64 from the EWDK). All
nine tables in each are read, with their sizes from the range checks.
Found missing: MSVC's ARM64 puts an unrelated instruction between the
compare and its branch (`cmp w19, #5; mov w20, w1; b.hi`), which left
the bound unfound (the table was guessed); the branch is now the next
one after the compare with nothing that sets the flags between.
MSVC kept the range check in `unchecked` despite `__assume(0)`.

## Sources

- LLVM: [`MachineJumpTableInfo`](https://llvm.org/doxygen/classllvm_1_1MachineJumpTableInfo.html)
  (entry kinds), the CodeView jump table test
  [`jump-table.ll`](https://llvm.googlesource.com/llvm-project/llvm/+/3bc8af8352c3783ae4d3cd3ca6bc4237aecf79a1/test/DebugInfo/COFF/jump-table.ll)
  and the change that emits [`S_ARMSWITCHTABLE`](https://lists.llvm.org/pipermail/llvm-commits/Week-of-Mon-20230501/1153348.html).
- MSVC: [`/jumptablerdata`](https://learn.microsoft.com/en-us/cpp/build/reference/jump-table-rdata?view=msvc-170).
- GCC: [`tree-switch-conversion`](https://codebrowser.dev/gcc/gcc/tree-switch-conversion.cc.html)
  (switch lowering, bit tests, `case_values_threshold`); retpolines turn
  jump tables off ([Linux, 2019](https://lkml.iu.edu/1903.3/01222.html)).
- Ghidra: [`JumpBasic`](https://ghidradocs.com/12.1_PUBLIC/docs/DecompilerDoxygen/html/classghidra_1_1JumpBasic.html)
  (the guard's range, from the data flow to the jump).
- C. Cifuentes, M. Van Emmerik, [Recovery of jump table case statements
  from binary code](https://bibtex.github.io/IWPC-1999-CifuentesE.html)
  (IWPC 1999; Science of Computer Programming 2001): normal forms of the
  index expression, the bound from the guard.
