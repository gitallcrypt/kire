# Decompiling

The decompiler: what it writes, the C that compiles, recompiling and running side by side, and the switches behind it. Part of the [user guide](README.md).

## Decompiling

`--decompile` turns the code of each function into pseudo-C, for x86-64
(System V and Windows calling conventions), 32-bit x86, AArch64,
32-bit ARM (ARM and Thumb state, first version: see below) and 32-bit
MIPS (o32, first version, lifted from what `isa/mips.isa` says each
instruction does). It is
meant for reading what a function does when there is no source; with
`--compilable` it is also C that compiles, to compare what it compiles to
with the binary (see [C that compiles](#c-that-compiles)):

```
$ kire --decompile=0x11e0 loops-stripped
// sub_11e0 at 0x11e0
// note: parameter types inferred
int32_t sub_11e0(int32_t* a1, int32_t a2)
{
    int32_t* rdx;
    int32_t result;

    if (a2 <= 0) {
        return 0;
    }
    result = 0;
    rdx = a1 + (int64_t)a2;
    do {
        result += *a1;
        a1++;
    } while (a1 != rdx);
    return result;
}
```

With debug information the same function gets its real prototype:

```
// sum at 0x11e0: prototype from DWARF
int sum(const int* a, int n)
```

How it works:

- The code is followed from the function's start through every branch,
  and jump tables are read, so `switch` statements come out as `switch`
  (the range check before the table becomes its `default:`; a switch
  on a value less a constant is on the value, the cases as the source
  has them: `switch (x) { case 1001: ...` for `eax = LOWORD(wparam) -
  1001; switch (eax) { case 0:`, also for a 32-bit program's variable;
  a switch
  entered once with a known value, other paths jumping in after it, as
  zlib's `inflateBack` does, is found from those paths). The table's size
  comes from that range check, also where gcc puts the saving of
  registers between it and the jump, or branches to the table's code
  from elsewhere when in range (`cmp sil, 0x1e; jbe L`); what follows the
  table is never read as more of it. Every kind of table gcc, clang and
  MinGW make is read: absolute addresses, offsets from the table (4 or 8
  bytes), from the GOT (32-bit PIC), scaled byte or halfword offsets
  (AArch64); which compiler makes which, and where else a table's size
  can be found, is in `tests/fixtures/src/jumptables/README.md`. A compiler
  makes a sparse `switch` into a chain or a tree of comparisons of one
  value (`if (d == 3) return ...; if (d > 3) { if (d == 5) ... }`);
  three cases or more of those are a `switch` again, in order of value,
  with what the other values do as `default:`. An `if` with an `else`
  keeps the machine code's order: the arm the branch falls through to
  comes first, as compilers lay out `if (c) A else B`, so the code reads
  (and recompiles) in the binary's order.
  An interpreter that jumps through one table of labels at the end of
  every opcode (GNU C's `goto *table[*pc++]`: gcc Lua's `luaV_execute`,
  QuickJS) has one jump per opcode, each through the same table: those
  are one `switch` in a loop, each opcode setting the next one's value
  and going round (`while (true) { switch (op) { case 0: ...; op =
  *pc++; continue; ...`), not a `switch` with a `goto` per entry at each
  jump (Lua's `luaV_execute`: 362 -> 124 `goto`s). `KIRE_NO_DISPATCH_MERGE=1`
  turns it off.
- A pointer that walks a stack array up to its end, compared with the
  address just past it, compares with `&count[16]`, not with the variable
  that happens to follow (`offs`): C (and GCC's alias analysis) says no
  pointer into `count` reaches `offs`, and recompiled, the loop would
  never end.
- Comparisons compare as the machine code does: C compares narrow values
  as `int`, so an operand of the wrong signedness is cast (`(int16_t)x !=
  di`) and a narrow constant is written as the other side reads it
  (`al == 173` for a `uint8_t`, not `-83`, which it never equals).
- Each instruction becomes a few statements over expressions. The stack
  pointer is tracked, so stack slots become variables (`var_18`, named by
  their distance below the return address) and the frame setup disappears.
  Registers saved on entry and restored at the end are listed in the
  header comment (`saves rbx, rbp`) instead, also those a compiler saves
  only on the path that needs them, past an early return (*shrink
  wrapping*: the save is to a slot of its own, of the value the register
  had on entry). rbp holding stack addresses that differ between paths,
  or read from memory, is a pointer like any other, not a frame pointer
  (BusyBox's `copynodelist`: `lpp = &start`, then `lpp =
  &(*lpp)->next`; `KIRE_FP_MERGE_OFF`).
- The calling convention gives the parameters (`a1`, `a2`, ...), the
  arguments of calls and the return value. For calls to functions in the
  same binary, the callee itself is looked at: the registers it reads and
  changes, and whether it returns a value (compilers that know their
  callees keep values in registers the calling convention says a call
  changes). See [Whole-program analysis](#whole-program-analysis).
- Prototypes, where they are known, give the types and names of the
  parameters and the type of the result: from DWARF or the PDB for the
  binary's own functions, and from a table of C library, POSIX and Win32
  functions (`src/decompile/protos.txt`) for imports. The header comment
  says where a prototype came from. Calls to functions with a prototype
  get exactly its arguments (and, for `printf`-like functions, the extra
  ones that were set up).
- Constant arguments of library functions are shown as the constants
  they stand for, with the values of the platform the binary is for
  (Linux on x86 or AArch64, macOS, Windows): `open(path, O_WRONLY |
  O_CREAT | O_TRUNC, 0644)`, `socket(AF_INET, SOCK_STREAM, 0)`,
  `mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`,
  `signal(SIGINT, handler)`, `CreateFileA(name, GENERIC_READ, 0, 0,
  OPEN_EXISTING, 0, 0)`, `VirtualAlloc(0, n, MEM_COMMIT | MEM_RESERVE,
  PAGE_READWRITE)`, `MessageBoxW(0, text, title, MB_OKCANCEL)`. The sets
  and which arguments take them are data (`src/decompile/consts.txt`); a
  value with bits no constant stands for stays a number. C's errno
  (`*__errno_location()`, macOS's `__error()`, Windows' `_errno()`) is
  `errno`, and what it or a library function with known results is
  compared with, set to or switched on is shown by name too: `errno ==
  EINTR`, `errno = 0`, `GetLastError() == ERROR_ALREADY_EXISTS`,
  `WaitForSingleObject(h, INFINITE) == WAIT_FAILED`, `case ENOENT:`
  (also where the result went through a variable first). C that compiles
  keeps the numbers (it doesn't include the system headers).
- Struct types (from DWARF, PDBs, or declarations given; see
  [Telling the decompiler about types](#telling-the-decompiler-about-types))
  show members by name: `l->head`, `n->pos.y`, `l->weights[i]`,
  `strncpy(n->name, ...)`. A register or stack slot that only ever holds
  values of one pointer type (`rbx = l->head; ... rbx = rbx->next`), or is
  only used as one (stored into a `struct node*` member, returned as one),
  gets that type and is declared with it.
- Without a prototype the types are inferred: a parameter used as an
  address becomes a pointer, typed by how it is read (`int32_t*`,
  `char*`, `double*`, or `void*` when the widths differ), also when it is
  passed on to a function whose prototype says it takes a pointer, or
  when callers pass a string literal; floating-point parameters are found
  from the vector registers read on entry. Pointers are then indexed the
  way C does (`a1[i]`, `*a1`, `a1++`, `m[r][c]`) instead of with byte
  offsets.
- Values are substituted into the places they are used, comparisons and
  `test`s are combined with the jumps that read their flags (AArch64
  conditional compares become `&&` and `||`), and values nobody reads go
  away. A call whose result is used once, right after it, is written where
  the result goes (`n += count(p)`, `while (ReadFile(...) != 0)`,
  `return f(x)`). Across blocks this works on SSA (`src/decompile/ssa.rs`:
  each register, stack slot and the flags numbered by definition, with φ
  where paths join, at the iterated dominance frontiers; landing pads,
  which no branch reaches, hang off a root of their own): a value moves
  to a use in another block when everything it reads, memory included,
  is still what it was where it was computed; one that is cheap to repeat
  goes to every such use, anything else only to its one use. A value the
  same on every path into a block (`rbx = -1` on each arm before `key.t
  = rbx`, an address set on each path before a call) is that value there
  (`key.t = -1; key.f = -1;`, `luaO_rawarith(L, op, &v1, &v2, &res)`):
  constants over φs, found as a fixed point, so a loop that never changes
  a value keeps it. Assignments nothing with an effect needs go too, also
  those that only feed themselves round a loop (an accumulator nobody
  reads), which liveness alone keeps.
- A register or stack slot that holds unrelated values at different
  times is split into variables (`var_10`, `var_10_2`), stack slots like
  registers where their address isn't taken; a register saved to a slot
  around calls and loaded back (a *spill*) stays the register's variable
  instead. `rep stos` and `rep movs` (`memset`, `memcpy`) change exactly
  edi, esi and ecx, so values in other registers live across them.
- Branches become `if`/`else`, `&&` and `||`, `while`, `do`/`while`,
  `break` and `continue`; `goto` is used where nothing else fits. Short
  stretches that several paths share are repeated rather than jumped to,
  as compilers duplicate them: a few statements before a return, before
  going round a loop again or leaving it (`r8 += 16; if (r8 == r9) break;
  continue;`), a few blocks that end the function on every path
  (`if (db->pnBytesFreed != 0) { ...; return; } sqlite3_free(p);
  return;`), and in a loop a few blocks whose every path goes round
  again, leaves the loop or returns (`if (p->nOut >= t->nOut) break; pp
  = &p->pNext; p = p->pNext; continue;`).
- A loop's step that several paths come to (`p = p->next` after each
  `continue`) is a `for` loop's step (`for (; p != 0; p = p->next)`) or
  goes into the test of a `do`/`while` (`while ((p = p->next) != 0)`,
  `++i`). Code that both arms of an `if` come to is placed after it,
  where they meet, not inside the first arm with a `goto` from the other;
  the same test at the end of both arms (the compiler's copy of a test
  that followed the `if`) is one test after it. A loop the compiler
  turned round (the test before it and again at its end, `if (p) do {
  ... } while (p);`, or a test at the end leading on through blocks that
  only jump) is one loop on its test again (`for (; p != 0; p =
  p->next)`), unless that would give a loop a second way in. A loop
  left for different places that meet again after a few blocks (a
  search: `r = i;` when found, `r = -1;` at the end) leaves for where
  they meet, each with its code before its `break`; the way out of a
  loop comes first (`if (i == n) { r = -1; break; }`). A loop inside
  another that leaves either for the outer loop's next round or out of
  both (a search of each entry's name) leaves for the next round, so
  that code stays in the outer loop, and the way out of both is a
  repeated `return` where it can be; nothing is printed after a loop
  only a `return` leaves. Small blocks the compiler shared between
  paths that were apart in the source (cross jumping: one
  `fallbackSort(s)` jumped to from both places that call it) are copied
  back for each way in before structuring, where that leaves fewer
  `goto`s (up to 8 statements; `KIRE_NO_SPLIT` turns it off). A switch
  whose cases don't all meet in one place (some return, or go round the
  loop) is followed by the code most of them go on to; a case that
  leaves the loop around for a short return returns there (a `break`
  would only leave the switch); code after a switch that only one case
  goes on to (every other returns: MSVC shares a case's end with
  another's) is printed in that case. Should a block be
  left out by mistake, it is shown at the end (`// not placed by the
  structuring:`), never dropped.
- Flags read away from where they are set are put back together from
  the paths that reach the read: the same compare on every path to a
  branch (`esi == 13` read again before each jump back to a loop's test)
  is the compare at the branch; otherwise the compares and the reads they
  reach are joined into webs, and a web whose reads all take one
  condition or its opposite is a boolean (`flags = a1 < tab[mid]; lo =
  !flags ? mid : lo; hi = flags ? mid : hi;`, declared `bool flags`),
  rather than `__flags_sub(...)` and `__cc_l(flags)`. Overflow checks
  (`jo` after `add`, `sub`, `imul`, `mul`) are helpers of plain C the
  compilable code defines where it uses them: `__ofadd_i64(a, b)`,
  `__ofsub_i32(a, b)`, `__ofmul_u64(a, b)`.
- Calls to imports and to functions with symbols are shown by name,
  addresses of strings as string literals, and globals by their symbol
  (`counter`, `(char*)&table + 16`; read at another width than the
  symbol's size, `*(int16_t*)&counter`). Globals debug information
  describes (DWARF's variables, DWARF 5 too) have their types, so a
  member of one is by name (`fchmod(fd, fileMetaInfo.st_mode)`, not
  `*(int32_t*)((char*)&fileMetaInfo + 24)`), as is an element of a
  global array, and a register loaded from one is typed by it. Functions
  that never return (`abort`, `__stack_chk_fail`, `exit`, ...) end the
  code that follows, as does `TerminateProcess(GetCurrentProcess(), ...)`
  (MSVC's stack cookie failure: without it every function checking its
  cookie seemed to lose its result, `KIRE_TERMINATE_SELF_OFF`). A call to an import nothing describes (no prototype
  in a header, the table or the project) passes what the caller set up
  and returns what it reads (`fchmod(eax_10, ...)`), rather than nothing.
- Every register variable is declared, with one name and the width it is
  written with: `int32_t eax` for a register only written as 32 bits
  (read as 64 bits it is zero-extended: `(uint32_t)eax`, as the processor
  does), `uint8_t dl` for a byte loaded with `movzx`, the call's result
  type for a call's result (`int32_t eax_2 = fgetc(...)`), `double xmm0`
  or `float` for a vector register holding a number (constants loaded
  into it as their bits are shown as the number: `9.223372036854776e18`),
  `__m128` for one holding all 16 bytes. Read narrower than declared, a
  variable is cast (`(int8_t)eax`); copies of a variable to itself are
  left out.
- Register variables nothing names (debug information, the project) are
  named from how they are used: after what a well-known function returns
  (`fd = fileno(stream)`, `len = strlen(s)`, `fp = fopen(...)`, `file =
  CreateFileA(...)`), the parameter of a prototype they are passed to
  (`exc` for `__cxa_begin_catch`'s, `code` for `TerminateProcess`'s), the
  parameter they copy (`stream_2 = stream`; a copy of a stack parameter
  too, with its type: `UINT msg_2 = msg`, a window procedure's message
  compared as `msg_2 == WM_CLOSE`), the struct they point to
  (`node = l->head`; `state` for an `internal_state*`, as `internal_state`
  is a type), or `result` for what the function returns; each name once
  (`fd_2`). A C++ method's first parameter is `this` when nothing else
  names its parameters: MSVC's names say which functions are methods
  (not `static`); the Itanium ABI's say so for `const` methods,
  constructors and destructors, and otherwise a method is one that takes
  one parameter more than its name declares (tinyxml2's symbols-only
  copy: parameter names as in the source 10.9% -> 40.4%). `KIRE_NO_THIS=1`
  turns it off. The register stays in the variable list (and the viewer's
  pop-up) as its key, so a name can still be given to it.
  `KIRE_NO_USE_NAMES=1` turns this off. `_mm_xor_pd(x, sign)` and `_mm_and_pd(x, ~sign)`, what
  compilers make of `-x` and `fabs(x)`, are written as those.

On 32-bit x86 the stack pointer is followed across calls to functions
that pop their own arguments (stdcall and thiscall): functions in the
binary by their `ret N`, Windows APIs by a table of the bytes of
arguments each takes (`src/decompile/stdcall.txt.gz`, from MinGW-w64's
import libraries; `tools/gen-stdcall-table.sh`), and other calls through
pointers on Windows by what was pushed for them unless the caller pops it
(its `add esp` may come a few instructions on, past ones that leave the
stack alone: `call eax; mov edi, [edi+0x10]; add esp, 8`;
`KIRE_LATER_ADD_ESP_OFF`); with nothing pushed since the call before, such
a call takes nothing that call left, which the caller pops later
(`KIRE_PTR_CALL_LEFT_OFF`); an `add esp, N` further on that pops all then
on the stack, what the calls between are known to pop taken off, makes it
cdecl (MSVC's one cleanup for several calls), or stdcall with its own
arguments only when N is all but those (`KIRE_DEFERRED_CLEANUP_OFF`). What
the ways into a block pushed since their last call, when two or more agree,
is carried into it (MSVC's paths that each push an argument, then meet at
one `call eax`: SDL's `SDL_SetError("Parameter '%s' is invalid", var_c)`
with `var_c` "finger" or "touchpad"; `KIRE_CARRIED_PUSHES_OFF`). A call to
a hot-patch prologue that undoes itself (`mov edi, edi; push ebp; mov ebp,
esp; pop ebp`) then `jmp [import]`, the C library's wrapper of a Windows
function, pops what that function does (`KIRE_HOTPATCH_THUNKS_OFF`); `sub
esp, N` after a call is room for an argument passed by value
(`KIRE_SUB_ESP_ARGS_OFF`); another call through a pointer on the way to a
cleanup of several calls is taken to pop nothing, if the cleanup then takes
all (`KIRE_DEFERRED_CLEANUP_PTRS_OFF`). A push of a callee-saved register not yet
written is a save, before the first call, or where nothing pushed is
outstanding and the register is written over next (MSVC's `push esi` past
an early return; `KIRE_LATE_SAVES_OFF`).
MSVC's frame helpers (`__SEH_prolog4` and the like, which set up the
caller's ebp) are run on the values pushed for them. The same table limits
the arguments of Windows API calls on x86-64.

What was pushed and not taken by a call stays for a later one. MSVC
pushes the last arguments of `sum4(a + 1, twice(b), a * 3, pick(a, b))`,
then works out `twice(b)`: a call the caller pops right after (`add esp,
4`, taking no more than was pushed since the call before) took that
many, and a function of the binary that reads k arguments, followed by a
call whose arguments start at or below where those k end, took k; the
rest are the later call's (`sum4(a1 + 1, twice(a2), a1 * 3, var_8)`, not
`twice(a2, a1 * 3, var_8)` and `sum4(a1 + 1, ...)` with two).

A PDB's prototype of a C library function written in assembly says it
returns nothing (MSVC's static runtime: `void _strncmp(unsigned char*,
unsigned char*, unsigned long)`); where the library table knows the
function returns something, that is what it returns (`int _strncmp`).
Where the table doesn't know the function, a `void` prototype (a PDB's or
DWARF's) of code that sets the result register on every path to a return,
whose callers read it, returns an `int` (`// prototype from DWARF (`void`
there: the code returns what its callers read)`).

A stack slot is a variable only while its address isn't taken; that holds
above the return address too (Win64's home space, where MSVC keeps
locals of its own: `GetRawInputDeviceList(p, &arg_10, 16)` writes
`arg_10`, so what is read after the call is read from it).

More on 32-bit x86:

- **x87:** the floating point stack is followed as registers (`st0` the
  top, as it is at each instruction), with values as doubles: loads,
  stores (`*(float*)p = (float)st0`), arithmetic, conversions (`fild`,
  `fistp` as casts), and results returned in `st0` (`return st0 /
  (double)n;`, `st0 = sqrt_approx(x)`). A compare (`fcom`, `fucom`,
  `ftst`) read through `fnstsw ax` and a status-word test (`sahf`, `test
  ah, K`, `and ah; cmp ah`) becomes the comparison it stands for (`if
  (s > threshold)`, `a == b`, `__isunordered(a, b)`). The rounding
  switched to truncation around a conversion to an integer (`fnstcw;
  fldcw; fistp; fldcw`, a C cast) is left to the cast, not shown. The
  stack's depth is followed across branches and calls: a call returns a
  float where its prototype says so (`st0 = atof(s)`), or where the code
  after it reads st(0) first, a guess that gives way where a path
  without one meets it with another depth (GCC's call of `sqrt` for
  errno, which stores the stack around it, then `fld; fxch`), so the
  shuffles (`fsubp`, `fxch`, `fld st(1)`, `fstp st(1)`) are code too. A
  compare whose operands are popped before its status word is tested
  (`fucom st(1); fnstsw ax; fstp st(1)`) keeps the values it compared.
  80-bit `long double` loads and stores (`tbyte`) stay `__asm`.
- **A realigned stack** (`and esp, -16` in `main`) is taken as aligned
  already, so the locals and the arguments of calls after it keep their
  names; the header says so.
- **64-bit arguments** stored as two halves are put back together
  (`div64(-1234567890123, (int64_t)(argc + 6))`), and floats stored as
  integers are shown as floats (`lerp(1.0, 3.0, …)`).
- **Arguments in registers:** a prototype from a PDB (or a declaration
  with `__thiscall`/`__fastcall`) takes `this` in ecx (fastcall: the first
  two in ecx and edx). Without one, the code says: a function that reads
  ecx (and edx) before writing them takes its first arguments there
  (MSVC's thiscall and fastcall), one that reads eax takes them in eax,
  edx and ecx (GCC's regparm, which GCC also gives `static` functions on
  its own), and its callers pass them (`ebx = scale(esi, ebp, edi)`).
  What doesn't count as reading a register: writing part of it (`mov cl,
  5`), MSVC's `push ecx` to make room for a local (unless a call takes the
  slot as its argument), and saving it to restore it later (`push ecx` …
  `pop ecx`). DWARF doesn't say how arguments are passed, so its
  prototype is placed in the registers the code reads (`// note: its first
  3 arguments in registers (eax, edx, ecx)`), and C that compiles
  declares and defines it with the convention (`int
  __attribute__((regparm(3))) scale(int x, int y, int z)`, fastcall,
  thiscall; MSVC's spelling for MSVC), so the recompiled callers pass the
  arguments where the binary's function takes them. A virtual call with the
  object in ecx (`mov eax, [ecx]; call [eax+8]`) passes it as `this`. A
  call to a function of the binary takes no more stack arguments than the
  function reads where the next slot is one of the caller's own variables.
- **`int 0x29`** is Windows' `__fastfail(code)`, which doesn't return.

Local variables kept on the stack get their names and types from the
debug information: DWARF's (`DW_OP_fbreg`, from the CFA or from rbp/ebp)
and the PDB's (`S_REGREL32` and frame-relative `S_LOCAL`s; the
rsp-relative ones of x64 are placed from the stack pointer after the
prologue). So `main` reads `shapes::Rect r; … r.base_Shape.id_ = 1;
all[0] = &r; … xs[1] = argc * 9;`. Names given in the project win. A
class's vtable is shown by name (`&shapes::Rect::vtable`; a base's at
its offset: `&zoo::Dog::vtable_32`), from the RTTI and debug
information. A virtual base is laid out where a complete object has it
(see [Types](types.md#types)): `b.base_Animal.legs_ = 2;`. Bytes of a variable its
type doesn't lay out are shown by offset (`*(int32_t*)((char*)&b + 28)`).

Without debug information, the classes C++ RTTI describes still give
types. A function in a class's vtable is a virtual method of it and takes
`this` (inherited ones go to the class that declares them: the smallest
vtable holding them); a pointer or stack slot a class's vtable is stored
in is an object of the class, and the function is noted as a constructor
or destructor (or code with one inlined); and a call through the object's
vtable shows the function in that slot (`a1->sub_1242()`, or the method's
name when there are symbols). Its bases with a vtable pointer of their own
are members, where RTTI places them (`var_88.base_Named.vptr`,
`sub_1169(&var_58.base_Animal)`). RTTI doesn't give their other members:
those come from how the code uses the objects (the members the whole
program reads and writes through pointers to the class, as for [structs
from the whole program](#structs-from-the-whole-program): `a1->f_c =
a2`); where none are known, bytes past the vtable pointer are shown by
offset (`*(int32_t*)((char*)a1 + 208)`), not as another object
(`a1[52]`).

A C++ program built without RTTI (`-fno-rtti`, `/GR-`) still has its
vtables. In a C++ program (one with C++ names among its symbols or
imports, or C++'s runtime: `operator new`, `__cxa_*`, `msvcp*`), the
address of a run of functions in data that can't change once loaded
(`.rdata`, `.rodata`, `.data.rel.ro`) stored at the start of an object is
taken for a vtable, of a class of its own named after it (`class_402000`;
vtables laid out one after another end where the next begins). Its
functions are its virtual methods (`int32_t sub_4010f0(class_402000*
this)`), calls through it are named (`esi->sub_4010d0(1)`), and the class
gets the members the code uses, as above:

```
esi = ??2@YAPAXI@Z(16);
esi->vtable = &class_402000::vtable;
esi->f_4 = 1;
esi->f_8 = a1 + a1;
```

Go binaries (Go 1.17 and later on x86-64, from their build information or
function table) are decompiled with Go's own calling convention:
arguments and results in rax, rbx, rcx, rdi, rsi, r8-r11 (floats in
xmm0-14), r14 the current goroutine. The stack check each function starts
with (`if rsp <= g->stackguard0: runtime.morestack_noctxt()`, then start
again) is left out and said so; a function takes no more arguments than
the function table's argument size allows; the runtime's assembly helpers
with conventions of their own (the write barriers, `duffzero`,
`duffcopy`) and the functions that never return (`runtime.throw`, the
panics, `os.Exit`, `log.Fatal`) are known; and since Go's strings are an
address and a length, not NUL-terminated, a call's (address, length)
pair is shown as the string (`runtime.throw("makechan: bad alignment",
23)`).

Rust binaries (found by the paths and strings Rust's runtime leaves) are
decompiled with what Rust's own calling convention does:

- **Prototypes from DWARF** are taken as the code passes them: a value of
  two scalars (`&str`, `&[T]`, `&dyn Trait`, `(u64, u64)`, a struct of two
  fields, `Option<usize>`) in two registers (`count_spaces(u8* s, usize
  s_len)`), a value of no size not at all, a larger struct by reference
  (`big_total(struct rabi::Big* b)`). Types may be in other compilation
  units (LTO); units with line tables only (Rust's standard library) give
  no prototypes rather than empty ones.
- **Two results:** a function that gives back two values (rax and rdx:
  Rust's pairs, and `Option<usize>`) returns `{a, b}`, and its calls read
  both: `{rax_2, rdx} = core::slice::memchr::memchr_aligned(10, rsi,
  rdx);`. Without debug information it is found from the callers: when at
  least half of them read rdx after the call. A function found to return
  nothing whose result callers read anyway (one that ends calling
  through a pointer, like `Formatter::write_str`) returns that call's
  result.
- **Strings** are an address and a length, as in Go:
  `<core::fmt::Formatter>::write_str(a2, "JSON", 4)`.
- **Names:** trait methods by their demangled names
  (`<rg::flags::defs::JSON as core::fmt::Debug>::fmt`).

Calls through a GOT slot of position-independent code (`call
[rip+f@GOT]`, filled in by a RELATIVE relocation) are calls of the
function it holds, so its prototype and summary apply; so are calls
through a register given a function's address once (`r12 =
memchr_aligned; ... (*r12)(...)` in a loop).
Calls through a register that every path loaded from one import slot
(MSVC's `mov esi, [__imp__CreateFileW@28]` ... `call esi` ... `call esi`,
across blocks and calls: the slots don't change once loaded) are calls of
the import by name, with its prototype (`CreateFileW(name, GENERIC_READ,
...)`); the slot's bytes in the file (the name's RVA, which may read as
text) are never taken for the value.

C++ virtual calls through a pointer to a class the debug information
describes are shown as the method (`s[i]->area()`, `a->legs()`): the
vtable slot is read off the call (`*(*(p) + 16)`) and named from the
class's virtual methods (DWARF's `DW_AT_vtable_elem_location`, the PDB's
vtable offsets; an override is found through its base). The object passed
first is the method's `this` and isn't repeated, and the arguments are
cut to the ones the method takes. A `double` returned by a call through
a pointer is kept (xmm0, st0).

Division by a constant, written by the compiler as a multiplication by a
"magic" reciprocal and shifts (`(x * 0x66666667 >> 34) - (x >> 31)`), a
select and a shift for a power of two, the remainder as `x - x / d * d`,
and tests of divisibility as a multiplication by the divisor's inverse
(`__ror(y * 0xc28f5c29 + 0x51eb850, 2) <= 0x28f5c28`) come out as `x /
10`, `x % 10` and `y % 100 == 0`, signed or unsigned, 32 or 64 bits. No
compiler's sequence is matched as such: an expression of one value that
looks like one of these is evaluated on a few hundred values (the edges,
multiples of the divisor and around them, values over the whole range)
and replaced when it agrees with the division on all of them. A product
kept in a register and tested in other blocks (GCC's leap year test reuses
`y * 0xc28f5c29 + 0x51eb850` for `% 100` and `% 400`) is followed there.

Other x86 instructions translated: `maxsd`/`minsd` (as `a > b ? a : b`),
`movlpd`/`movlps`, atomics (`xchg`, `lock xadd`, `cmpxchg` as
`__atomic_exchange_n`, `__atomic_fetch_add`,
`__sync_val_compare_and_swap`), `bts`/`btr`/`btc`, `shld`/`shrd`, single
string instructions, writes through fs/gs (`__writefsdword`). Two
`setcc`s of one compare show the compare in each (`(x < y) - (x > y)`).

Registers that aren't stack variables or parameters keep their names,
at the width they are used with (`eax` for the low half of `rax`). A
register that holds unrelated values in different parts of a function
(a counter, later a pointer, later a result) is one variable per value:
the definitions that reach the same uses belong together, and so does a
value computed from the register's own (`rbx = rbx->next`). The first
keeps the register's name, the others are numbered (`rax_2`, `eax_2` at
32 bits), and each gets its own type and can be named on its own. A copy
into another variable that holds nothing else is merged with it (`rax =
malloc(40); rbx = rax;` is `rbx = malloc(40);`). Stack slots aren't split
this way yet.
Stack clash protection (`-fstack-clash-protection`, on by default in
Ubuntu's and Fedora's GCC) grows a big frame a page at a time, touching
each (`lea r11, [rsp-0x4000]` then a loop of `sub rsp, 0x1000; or qword
[rsp], 0` until `rsp` reaches `r11`): that is the frame grown at once,
not a loop, and the touches are nothing.

GCC moves a function's rarely taken paths (error handling, `abort()`)
into a part of its own, `f.cold`, elsewhere in `.text`, and jumps there
and back. The jumps to `f.cold` are followed: its code is decoded with the
function's (the function's entry stays its first block), so the
decompiled `f` has those paths where the source has them, rather than a
call to `f_cold()` that returns.

Checks the compiler adds against stack overflows, which the source doesn't
have, are left out and the header says so: the stack protector's
(`var_30 = __readfsqword(40); … if (var_30 != __readfsqword(40))
__stack_chk_fail();`, GCC and Clang, x86 and AArch64), MSVC's /GS cookie
(`__security_check_cookie(cookie ^ rsp)`, and on ARM64
`__security_push_cookie`/`__security_pop_cookie`), Go's stack check. They would
otherwise add a branch and a variable to every function that has a
buffer. The control flow graph in the viewer keeps them (it is the
machine code's).

Constants the compiler keeps in read-only data (a float's constant pool,
MSVC's vbtables) are read: a read of an unnamed constant that isn't a
pointer gives its value. Named data, strings and import slots stay reads.
A constant stored where the type says a float is shows as the float
(`b.wingspan = 30.0;`, which x86 stores as the bits `0x403e000000000000`,
often copied from the constant pool with integer moves). Where no type
says, 64 bits that hold a plain number (few digits, a sensible size) are
a double (`*(double*)((char*)&var_58 + 8) = 30.0;`). A constant stored
over several members at once is a store to each (`int a[10] = {9, 3,
...}`, which GCC sets 8 bytes at a time, is `a[0] = 9; a[1] = 3;`).
Stores that together write text are the call they stand for:
`strcpy(a1, "hello world, this is");`, `wcscpy(a1, L"wide text here");`,
and for an array padded with zeros `strcpy(buf, "hello");
memset(buf + 6, 0, 58);` (a `memcpy` of the bytes when the padding is
short). A stack buffer one is built in is a `char` array, the destination
is named by the character array it is in (`strcpy(ps[1].name, "bob")`),
and an array is shown as itself where its address is used (`puts(buf)`).
Text needs at least three characters and two letters (or six
characters) and only zeros after its NUL, and isn't taken where a
prototype says the memory holds something else (`int* p`). On 32-bit x86
a lone 4-byte store of an address in the program stays a pointer, even
when its bytes spell text.
An address stored in a stack variable is read back as that address, also
after calls that can't reach the variable. That is how MSVC's
`(char*)&b + *(int32_t*)(b.vbptr + 4)` becomes `&b.base_Animal`. MSVC's
pointer to a class's virtual-base table is `vbptr`, set to
`&zoo::Bird::vbtable`, and the vtordisp before a virtual base is
`vtordisp_Animal`. A PDB's data names (globals, statics, vftables,
vbtables) name the data they are at, in the decompiled code and in the
project's symbols (as `debug` symbols), since a PE file keeps no symbols
of its own.

Vector instructions are their compilers' intrinsics: SSE and AVX on x86
(`xmm0 = _mm_add_epi32(xmm0, xmm2)`), NEON on AArch64 (`v16 =
vaddq_s32(v16, v17)`, `vld1q_u32(p)`, `vgetq_lane_u16(v16, 3)`, the crypto
ones `vaeseq_u8`, `vsha256hq_u32`, `vmull_p64`, the saturating
`vqshrn_n_s32`, `vqrdmulhq_s16`); AArch64's
exclusive loads and stores (the loops of atomic operations) as plain
ones, and its ARMv8.1 atomics as GCC's builtins (`__atomic_fetch_add`).
Nothing is left out silently: an instruction the decompiler doesn't
translate (the rarer vector ones, x87 control) is shown as `__asm("...")`,
and code nothing reaches is shown after a comment. In the project viewer
every instruction is tied to the line it ended up on.

### Telling the decompiler about types

Without debug information the decompiler sees bytes at offsets. Tell it
what they are and it shows `p->next->value` instead of
`*(int32_t*)(*(int64_t*)(a1 + 16) + 0)`:

```
$ cat list.h
struct point { int x, y; };
struct node { int value; struct point pos; struct node *next; char name[16]; };
struct list { struct node *head; long count; double weights[4]; };
int report(struct list *l);
$ kire --decompile=sum_list --declarations list.h structs-O2
// sum_list at 0x11f0
// note: parameter types inferred
int32_t sum_list(struct list* a1)
{
    struct node* rax;

    rax = a1->head;
    ecx = 0;
    if (rax != 0) {
        do {
            edx = rax->pos.y + rax->value;
            rax = rax->next;
            ecx += edx;
        } while (rax != 0);
    }
    return ecx;
}
```

Only `report` was declared: it passes its `struct list*` on to
`sum_list`, so `sum_list`'s parameter is one too (see
[Whole-program analysis](#whole-program-analysis)).

- **Declarations** (`--declarations FILE`, or the project's, below): C
  declarations as a header writes them: structs and unions (with nested
  and anonymous members, arrays, bit fields, `#pragma pack` and
  `__attribute__((packed))`), enums, typedefs, function pointers, and
  prototypes of functions by name, which apply to imports and to the
  binary's functions with that name (`__thiscall`, `__fastcall` as
  written: `this` in ecx; a prototype that passes nothing in ecx for a
  function that reads it first gets a note saying so). A value of a
  declared enum's type, in a member, a variable or a switch, prints as
  its enumerator (`s->mode = FLAGS`, `case TIME:`; `typedef enum {...}
  mode` too). Structs are laid out for the
  binary's architecture (pointer size, `long` on Windows, i386's 4-byte
  alignment of `double`). Types from the binary's debug information can be
  used in them by name.
- **In a project:** the declarations are kept in the project (`db
  declarations FILE`, the viewer's Declarations page, or MCP's
  `set_declarations`) and apply to every binary. A function gets its own
  prototype, which also names it (`db prototype BINARY FUNCTION 'int
  parse(const char *s, struct cfg *c)'`, the Prototype button on its page,
  `set_prototype`); a variable as the decompiled code calls it (`var_18`,
  `arg_8`, `rbx`, `rax_2`, or the name the decompiler gave it, `buf`,
  `state`, through the API and MCP: one the code doesn't show is
  refused) a name and a type (`db variable BINARY FUNCTION rbx
  --name n --type 'struct node*'`, selecting it in the decompiled code,
  `set_variable`). A stack variable typed as a struct holds all of it:
  `l.count`, `&l`, `*(__m128*)&l.weights` for a vector store into it.
  A jump table's size, where the decompiler got it wrong or had to guess
  (the decompiled code says so: `// note: the jump table at 0x4010c1: 3
  entries, read until one led outside the function (no range check
  found; ...)`), is given by the address of the jump through it (`db
  switch BINARY 4010c1 2`, or `--targets 4010cf,4010c3`, `--remove`; the
  Jump tables box under a function's decompiled code; `set_jump_table`);
  `db switch BINARY JUMP` shows what the decompiler finds there. A
  table's size isn't always in the code (the range may be checked by a
  caller, or not at all), so this is how it is said.
  Where code and data are, where function discovery got it wrong (IDA's
  `P` and `D`): `db define BINARY 401170` says a function starts there
  (source `user`), `db define BINARY 4012a0 --data 4012b0` that those
  bytes are data (no function starts there, the one before ends there),
  `--remove` takes it back, and without an address it lists what was
  said (MCP `define_code`, `PUT`/`GET /api/binary/ID/code`; also in
  `annotations`). The binary's functions are looked for again at once,
  from its file or the copy the project keeps, and again whenever it is
  added again; the functions found as they were keep their kept code.
  The project's disassembly (the viewer, MCP `disassemble`) shows bytes
  said to be data as `.byte` lines, and tables of code addresses in a
  code section (3 or more in a row: a jump table, a list of
  initializers) as `.long`/`.quad` words with what they point to, not as
  the instructions they would decode to.
  After each change the analysis works out again what the change reaches
  (in the background in the viewer), so callers and callees see it too;
  it can be held for a batch of changes (see
  [Whole-program analysis](#whole-program-analysis)).
- **From debug information:** DWARF and PDB struct types are used
  without being declared, for the binary's own prototypes and for
  whatever is passed to them. In a project, the types of the other
  binaries with the same data model can be used by name too, where the
  binary has none of its own by that name: a stripped copy uses the types
  of the build with debug information (`void computeFloor(DateTime *p)`
  given to SQLite's stripped binary shows `p->Y`).
- **The C library's and the system's types** (`src/decompile/libtypes.h`)
  are known without being declared, laid out for the binary's target:
  `struct stat` (x86-64 and AArch64 Linux), `struct sockaddr_in`, `struct
  addrinfo`, `struct tm`, `struct timeval`, `struct dirent`, `struct
  sigaction` and more; on Windows `STARTUPINFOA`, `PROCESS_INFORMATION`,
  `WIN32_FIND_DATAW`, `SYSTEM_INFO`, `MEMORY_BASIC_INFORMATION`,
  `PROCESSENTRY32`, `WSADATA`, the PE headers (`IMAGE_NT_HEADERS64`, ...)
  and more. A prototype that takes a pointer to one makes the stack
  variable passed to it that struct: `int connect(int fd, const struct
  sockaddr_in *a, unsigned len);` declared, `connect(fd, &var_28, 16)`
  shows `var_28.sin_port = 0x5000`.
- **Structs from how pointers are used:** `db struct BINARY FUNCTION VAR`
  (the variable's *Make a struct from its use* in the viewer, MCP's
  `struct_from_usage`) declares a struct with a field at each offset the
  function reads or writes through the pointer, and the functions it
  passes it to (`int32_t f_4`; `struct NAME *f_10` where the pointer
  moves on to what it holds, as in a list);
  with `--apply` it is added to the project's declarations and the
  variable (a parameter `a1` too) becomes a pointer to it. The fields can
  then be renamed in the declarations. To take it back, clear the
  variable's type (for a parameter, *Remove the type given here*; `db
  variable ... --type ''`) and delete the struct from the declarations.

### Structs from the whole program

Without debug information, a pointer is only offsets read and written
through it. The whole-program analysis (below) records, for each
function, what it does through each pointer it has: the offsets it reads
and writes (and how wide, whether as floating point, whether what it
reads there is used as a pointer itself), and where each pointer goes:
passed to a function of the binary, returned, stored in a field, given
to a variable that steps through an array. Joining the pointers that meet
(a parameter and what its callers pass it, a call's result and what the
callee returns, a field and what is stored in it, `p` and `p->next` in a
loop) gives one type for each set of them, with every field any of the
functions uses:

```
$ kire --decompile=sum_list structs-O2     # symbols, no debug information
// sum_list at 0x11f0
// note: parameter types inferred
int32_t sum_list(struct sum_list_a1* a1)
{
    struct count_pos_a1* rax;

    rax = a1->f_0;
    ecx = 0;
    if (rax != 0) {
        do {
            edx = rax->f_8 + rax->f_0;
            rax = rax->f_10;
            ...
```

The same program with `struct list` and `struct node` in its source: the
list (`f_0` its head, `f_8` its count) is joined across `push`, `report`
and `sum_list` (all passed the same variable), and the node is
`count_pos`'s parameter, holding a pointer to another node at `f_10`.
`--decompile` of the whole binary puts the declarations at the top; in a
project they are stored with the analysis (`db structs BINARY` lists them
with the functions whose parameters point to each).

- **Names** are made up from the first function (by address) with a
  parameter of the type (`parse_a1`), what it returns (`parse_ret`), a
  global (`g_4010`), or the struct a field of another points to
  (`list_f10`). Rename one (`db structs BINARY --rename OLD NEW`, the
  *Recovered structs* tab of a binary, MCP's `rename_struct`): the name is
  kept by the pointer it was named after, so it stays when the analysis
  runs again and when functions are renamed. To name the fields, copy the
  struct into the declarations (*Edit in the declarations*): a declared
  struct of the same name wins; giving it as a variable's type does that
  copy (`set_variable`, `annotate_function`).
- **Where its fields are used:** `/api/binary/ID/field_refs?struct=NAME
  [&offset=HEX]`, MCP's `field_refs`: by field, each function that reads
  it, writes it, or both, through a pointer of the struct (a parameter, a
  function's result, an argument passed on, what a call returns, or a
  field of another struct pointing to one: `p->q->f`, "through parameter
  1, field +0x8"), with the width.
- **Declared types win.** A pointer whose type debug information, a
  prototype given in the project or the declarations say (`DateTime *`)
  gives that type to the pointers joined with it, and no struct is made
  up for them.
- **What isn't joined.** A function that only passes a pointer on (a
  `free` wrapper, a container's `push(void *)`) doesn't join what its
  callers pass it: only pointers something reads or writes fields
  through, or that go to one that does, are joined. Reading before the
  start (`p[-1]`, the size an allocator keeps there, as Office's
  `operator delete` does) doesn't count. Pointers to things
  whose fields disagree (a pointer at an offset where the other has a
  number or a `double`; a variable on the stack whose place is reused) are
  kept apart, and so are objects with different C++ vtables.
- **Arrays:** a pointer that steps through memory (`p += 16`, `L->top++`
  kept in a field) is to elements of that size: their fields are those of
  one element (`p[1].x` is `x`, and `p[-1]`), and the struct is padded to
  the step.
- **Structs inside others:** `&p->inner` passed to a function makes the
  struct at that offset the function's parameter type, declared inside
  the outer one (`struct sum_list_a2 f_10;`) where it fits as C lays it
  out.
- **C++ classes:** an object whose vtable a constructor or destructor
  stores is that class (its name from run-time type information): the
  struct is named after it (`// class tinyxml2::XMLElement` above `struct
  XMLElement`, with `void **vtable` first), its methods' `this` gets its
  fields, and objects of different classes aren't joined. Without RTTI
  the class is named after its vtable (`class_402000`). A method's
  `this`, as its mangled name says (`_ZN8FormMain9GeneraKeyESs`, a method
  of `FormMain`), is an object of its class too, also in methods that
  store no vtable and in classes without virtual functions (`struct
  MyCustomRandom *this`), where no run-time type information or debug
  information describes the class. Without debug information, a C++
  function's parameters are typed as its mangled name declares them,
  over what the code's use suggests: `this` its class (`FormMain*
  this`, one RTTI describes too), a reference or a class the ABI passes
  by invisible reference a pointer (`std::string` a `struct string*`,
  not the class with virtual bases its copy-on-write header looked like),
  `double`, `const char*` and the rest as they are. Not where their
  places aren't sure: after a class passed by value, nor in a function
  that may return a class through a hidden first parameter.
  - **Bases:** a constructor that stores a base's vtable and then its own
    (the base's constructor inlined), or that passes its object to a
    function storing another class's vtable in it (the base's
    constructor called), makes its class derived from that one (`//
    class class_3d30, derived from class_3cf8`); the object is of the
    derived class, and its struct starts with its base's (`struct
    class_3cf8 base;`, accessed `this->base.f_8`): the members both have
    are the base's. With RTTI, its hierarchy is used too: a derived class
    that adds no virtual functions (its vtable as long as its base's)
    isn't taken for the base, and a virtual method both inherit takes a
    pointer to the base.
  - **Pointers to a base:** a pointer that objects of several classes
    reach (`walk(Visitor *v)` given a `Printer` and a `Counter`) is a
    pointer to the base they all derive from, or, where that isn't
    known, to a base of its own (`// a base class of class_3d30,
    class_3d70`), not to whichever class came first, nor to the class one
    caller happens to pass.
  - **Sizes:** an object made by `operator new(40)` is 40 bytes: the
    struct is padded to that (`// class class_3d30, 40 bytes (operator
    new)`).
- **What it can't tell:** fields are named by offset and typed by how
  they are used (`int32_t f_8`, `double f_10`, `void (*f_18)()` for a
  function's address); unions and structs that share a header (Lua's
  `GCObject` and the objects that start with one) come out as one struct
  with every field; code that casts between unrelated structs joins them.

The corpus's measures of it (struct pointer parameters declared as
structs, members accessed by name instead of by offset, on stripped
binaries): SQLite 62% and 34% (gcc), Lua 81% and 62%, zlib 64% and 60%,
ripgrep 49% and 27%; 0% and 1-7% before. See [How close it
gets](#how-close-it-gets).

`KIRE_NO_STRUCTS=1` leaves it out; `KIRE_STRUCTS_DEBUG=1` prints the joins
(and those refused) and each struct's fields as found.

### Header files

The headers a program was built with know what its calls take: `int
fchown(int fd, uid_t owner, gid_t group)`. A project can hold
directories of them:

```
$ kire db app.db headers add /usr/include \
      -I /usr/include/x86_64-linux-gnu -I /usr/lib/gcc/x86_64-linux-gnu/13/include
headers 1: /usr/include: 148 headers, 361 files read; 3757 functions, 256 structs, 891 typedefs, 32 enums, 11918 macros; 50 problems (0.24s)
read as: --preset gcc-x86_64-linux -I/usr/include -I/usr/include/x86_64-linux-gnu -I/usr/lib/gcc/x86_64-linux-gnu/13/include
  /usr/include/etip.h:351: <iostream> not found
  /usr/include/pcre2.h:971: #error PCRE2_CODE_UNIT_WIDTH must be defined before including pcre2.h.
  ...
$ kire db app.db headers lookup fchown
function fchown  (/usr/include/unistd.h:498)
extern int fchown (int __fd, __uid_t __owner, __gid_t __group) __THROW __wur;
  read as: int fchown(int __fd, __uid_t __owner, __gid_t __group);
```

- **Read as a compiler would.** Kire's own C preprocessor reads
  them: `#include` (and `#include_next`, `__has_include`) through the
  directory and the `-I` directories in order, object- and function-like
  macros (`#`, `##`, `__VA_ARGS__`, `__VA_OPT__`), `#if`/`#elif` with
  expressions, `#pragma once`, `#pragma pack`. The predefined macros are
  those of a compiler and target (`--preset`: `gcc-x86_64-linux`,
  `gcc-i386-linux`, `gcc-aarch64-linux`, `clang-x86_64-macos`,
  `clang-arm64-macos`, `msvc-x64`, `msvc-x86`, `msvc-arm64`, `none`; by
  default the project's first binary's), then `-D NAME[=VALUE]` and `-U
  NAME`. The headers read are those at the top of the directory (they
  include the rest), all of them with `--recursive`, or only `--file`
  ones.
- **Recorded.** The project keeps how each directory was read (the
  command line above, the predefined macros), every file read with its
  SHA-256 and every problem (an include not found, an `#error`, a
  declaration the parser left out: C++ headers' classes, mostly), so it is
  known exactly how the declarations came about (`db headers show ID`).
  `db headers reparse ID` reads them again after they change.
- **Used by the decompiler.** Their prototypes are used for imports and
  for the binary's own functions by name (a static library linked in),
  their structs, typedefs and enums wherever a type is named; under the
  binary's debug information, the prototypes and declarations given in
  the project, and above the built-in table of library prototypes. Adding
  or removing headers runs the analysis again.
- **A reminder.** Pointing at a call in the decompiled code or the
  disassembly shows what it takes (`int fchown(int __fd, __uid_t
  __owner, __gid_t __group);` and `/usr/include/unistd.h:498`). The
  viewer's *Headers* page, `db headers lookup NAME`, MCP's
  `lookup_declaration` and `/api/headers/lookup?q=NAME` look up any
  function, struct (laid out), typedef, enum or macro by name, as the
  header writes it.

Since the declarations are the project's, a project should hold binaries
built with the same headers (and the same macros); one with Windows
programs takes the Windows SDK's `um` and `shared` directories with
`--preset msvc-x64` and, say, `-D WINVER=0x0A00 -D _AMD64_`.

### Whole-program analysis

Decompiling one function well needs facts about the functions it calls:
how many arguments they take, which registers they change, whether they
return a value or return at all. These come from a pass over the whole
binary before anything is decompiled. It works bottom-up through the
call graph (callees first; in a cycle the previous round's answer is
used) and repeats until nothing changes, since what one function turns
out to be changes what its callers look like. It runs for x86, x86-64,
AArch64, 32-bit ARM and MIPS (the last two since change 358,
`KIRE_ANALYSIS_ARM32_MIPS_OFF`: there a pair of result registers,
r0:r1 or v0:v1, that callers read is one 64-bit result, `int64_t`):

- **arguments:** the argument registers (and stack slots) a function
  reads before writing them, also on its callees' behalf;
- **result:** whether a value is returned, and its type. A function whose
  result none of its callers read is made `void`, unless it is exported,
  an entry point, in a vtable, has a prototype, or returns a float;
- **does not return:** functions that end in nothing but calls to
  `exit`, `abort` and the like (and to other such functions), so code
  after a call to them is not followed;
- **types:** the parameter types inferred as above, in a last round once
  the shapes are settled; then the pointer types callers pass (a
  `struct list*` parameter given on, a member read through one) become
  their callees' parameter types, and so on down, and string literals
  callers pass make parameters `const char*`. A type only a few of many
  callers give (fewer than a quarter, with four or more passing
  something of no known type) isn't the parameter's: `operator delete`
  isn't a `const MSG*` because one caller frees a message. Prototypes
  given in the project and the declarations are where these types
  start;
- **callbacks:** a function passed where the callee's prototype says a
  function pointer goes (`qsort`'s `int (*cmp)(const void *, const void
  *)`, `pthread_create`, `signal`, `atexit`, `CreateThread`, `EnumWindows`,
  `__libc_start_main`'s `main`, or a parameter of the binary's own
  function inferred as one) gets that prototype: its parameters, their
  types and its result (`// note: passed as a callback: int (*)(const
  void*, const void*)`); so does one stored in a struct's
  function-pointer member (`wc.lpfnWndProc = wnd_proc` before
  `RegisterClassExW(&wc)`). Windows callbacks' parameters are named as
  the SDK names them (`LRESULT wnd_proc(HWND hwnd, UINT msg, WPARAM
  wparam, LPARAM lparam)`), and a window or dialog procedure's message
  is by name: `if (msg == WM_TIMER)`, `case WM_COMMAND:`, a program's
  own `case WM_USER + 1:` (`KIRE_WINDOW_MESSAGES_OFF`), also where MSVC tests it by a chain of
  subtractions (`sub eax, 0x86; je; sub eax, 0x8a; je; dec eax`, read
  as `msg == WM_NCACTIVATE`, `msg == WM_INITDIALOG`, `msg ==
  WM_COMMAND` rather than `eax = msg - 134; if (eax == 0)`; any
  variable held so and only compared with constants:
  `KIRE_SUBTRACTION_CHAINS_OFF`); the ids of the binary's resources say
  what they are: a command id from `wparam` compared in a window or
  dialog procedure, `wparam_2 == 1003 /* menu "&Help > &About..." */`;
  at a call, `LoadStringW(h, 2001 /* "Open which database?" */, ...)`,
  `DialogBoxParamW(h, 101 /* dialog "About GUI test" */, ...)`,
  `GetDlgItem(dlg, 1 /* control "OK" of dialog 101 */)` (an id in
  several dialogs: in a dialog procedure, its own dialog's control, the
  dialog passed with it to `DialogBoxParam` or `CreateDialogParam`;
  elsewhere `control "Cancel" (2 dialogs)` where they say the same,
  else the standard id, `1 /* IDOK */`, or nothing); a window
  procedure's `WPARAM` read in its low 16 bits is `(uint16_t)wparam`
  (`LOWORD`), not `*(int16_t*)&wparam`;
- **variadic:** a function that saves its last argument registers next to
  each other and takes their address for a `va_list` (Win64, Windows on
  ARM64; AArch64's `__gr_top`; SysV's register save area, with `al`
  read) takes its named parameters and then `...`: its callers pass the
  arguments they set up next to the call, not every register;
- **pointers that stand for a function:** a pointer at a fixed address
  (a table of function pointers filled in at run time, like SDL's
  dynamic API) that the code and the data only ever give one function,
  besides functions that just call on through the pointer: a call
  through it takes and returns what that function does (the pointer,
  unnamed, is `fp_ADDRESS`; in a table, `((void**)jump_table)[1187]`).
  On 32-bit x86, a jump to a function passes the caller's stack
  arguments on.

A tail call (a jump to another function at the end) returns what the
function jumped to returns, when that is known (`return strcmp(...)`).
A function taken from a table of functions, called (`(*table[i])(a, b)`)
or passed on (`qsort(base, n, 16, table[i])`), is marked with the
functions the table holds (`// one of by_key, by_name`), and each of them
gets what is passed (argument types, the callback's prototype). The
function the entry point passes to `__libc_start_main` is named `main`;
in an MSVC program without symbols, what its C library's start-up calls
with the program's base address first (`push 0x400000; call`) is named
`WinMain` (`wWinMain` after `GetCommandLineW`; `KIRE_WINMAIN_OFF`).

Import thunks (`jmp [slot]` stubs and incremental-linking tables) are seen
through, so a call through one is a call to what it jumps to. The
analysis is run by `--decompile`, and `db add` stores it with each
function (`db analyze` reruns it for binaries already in a project;
`--no-analysis` skips it), so the project viewer and the MCP server don't
redo it for every function they show.

**On all cores.** The call graph's strongly connected components (functions
that call each other) are put in levels, each above the functions it
calls, and a round goes up the levels with the components of a level
worked out at the same time. The rounds come out the same whatever the
number of threads, and from run to run (`KIRE_THREADS=N` sets it; by default all cores; `db
add`, which already analyses several files at once, shares them). What
callers pass is then followed with a worklist: only the functions it tells
something new are worked out again, in waves, each in parallel. glibc's
`libc.so.6` (3,850 functions): 13 seconds on two cores, 21 on one (29
before).

**After a change, only what it reaches.** With each function the project
stores what its code says about the functions it calls (which it calls,
whose results it reads, what it passes them). A prototype, a variable or
the declarations changed, the same worklist starts from the functions
the change concerns (a function given a prototype and its callers; one
whose variable was typed; those whose prototypes, types or stored results
name a struct, typedef or function declared differently), and stops where
nothing changes any more. In libc a prototype takes about 0.3 seconds
instead of 13, and gives the same analysis as running all of it again.
When a change reaches more than a quarter of a binary's functions, or the
stored analysis is from before this, all of it runs.

**Holding it for a batch of changes.** `db analyze --hold` (the viewer's
*Analysis* button in the header; MCP's `analysis` tool) makes changes
wait: the function changed shows its change at once, the rest of the
binary when the analysis is resumed (`db analyze --resume`), or run
without resuming (`db analyze --pending`). `db analyze --status` says
whether it is held and how many changes wait. Changes wait in the
project, so a batch can be made from the viewer, the command line and an
assistant together.

### How close it gets

For functions whose source is known (debug information with line tables,
and the source file found), the decompiled code can be compared with the
source. Both are tied to the machine code: the line table gives each
instruction's source line, the decompiler each instruction's line of
pseudo-C. That gives scores that don't need to understand C:

- **calls:** of the calls whose callee the source line names, how many
  the decompiled line names too, with as many arguments as the callee
  takes when the debug information gives its prototype (a call with stray
  arguments, `gzclose(a2, a2, rdx, rcx)`, isn't found);
- **order:** going through the instructions, where the source moves to
  another line, whether the decompiled code moves the same way (down, or
  back up): the code reads in the same order;
- **control flow:** how close the numbers of loops and conditionals are,
  less a penalty for each `goto`. The source's count takes in the code
  inlined into the function from other functions of the same file (the
  lines its instructions are on), and leaves out comments and `#if`
  branches compiled out (no instruction on them). The function's own
  source is found by its name in the signature (the first instruction may
  be inlined code, or split off before the function as `f.cold`, which
  isn't scored on its own);
- **size:** lines of decompiled code against lines of source, and
  instructions left as `__asm`;
- **typed:** the lines that say what they do in the program's types rather
  than as raw memory: no reinterpreting access (`*(int64_t*)&x`), no bytes
  of a variable by offset (`*(int32_t*)((char*)&b + 36)`), no memory at
  an address with no name (`*(int32_t*)0x4014`), no `__bits_` view, no
  float written as its bit pattern (`0x403e000000000000` for 30.0), no
  member read at an offset from a cast pointer (`*(int64_t*)(rax + 16)`),
  no memory through a variable that holds a number (`*(int8_t*)rbx` with
  `int64_t rbx`), no register's bytes merged by mask (`rax & -256 | 1`).
  Of the lines of code: declarations aren't counted.

More measures are given beside the score, not in it:

- **source likeness:** how much of what the source writes the decompiled
  code writes too: its **constants** (other than 0 and 1, compared by
  value, so `0xffffffff` is `-1`, and `'a'` is 97), its **string
  literals** (three characters or more) and the **members** it names
  (`->next`, `.count`). Each is counted of the distinct ones in the
  function's own source. Likeness is the mean of the constants' and the
  strings' shares; members are left out of it, because without the debug
  information's types their names are made up (`field_10`), so they only
  measure what the debug information gives;
- **control flow against the machine code:** an optimizer adds and
  removes loops and branches, so the counts in the source are a rough
  target. The natural loops of the function's control flow graph are what
  the decompiler can show as loops; this compares the decompiled loops
  with those (one loop for each loop there, no `while (true)` the machine
  code doesn't have), less the same penalty for `goto`s. A function well
  below its control flow score but near 100% here reads the way its
  machine code goes, and the difference is the optimizer's;
- **the control-flow graph against the source's** (SAILR's measure):
  both bodies' graphs from their text (`if`, loops, `switch`, `break`,
  `continue`, `goto`, `return`; a run of plain statements one node, so
  only the shape counts; macros in the source are plain statements),
  and an upper bound on their edit distance (a node or an edge put in or
  taken out costs 1), with both graphs' sizes. Code inlined from other
  functions makes the decompiled graph bigger whoever decompiles it;
- **types and names against the prototype:** each parameter's type
  against the debug information's (the same, written alike; the same
  kind and size, a pointer to the same kind of thing; the same kind only,
  a number of another width; or wrong), the return type the same way,
  and parameters named as the source names them. Without prototypes
  (check-decompiler's default) this measures the decompiler's own.

`--json` gives them for each function (`constants`, `strings`, `members`
as found/all, `likeness`, `binary_loops`, `binary_flow`, `cfg_distance`
as distance, source's size, decompiled size, `param_types` as same,
close, kind only, of all, `param_names`, `ret_type` 3 to 0). The corpus
prints them per program beside DecompileBench's and SAILR's published
figures (`tools/corpus`).

Only the function's own lines of source count: from the line its first
instruction is on, out to the braces of the function around it. Code
inlined from elsewhere in the same file (all of SQLite is one file) has
lines outside them; the viewer dims those. Order needs three steps or
more to be scored. Rust source counts `loop`, `match` and each arm, and
`?` (a return when it fails) too.

The overall score is the mean of calls, order, control flow, typed and
the signature. The viewer's *Source vs decompiled* scores the decompiled
code as the viewer shows it (with the debug information's types and the
project's declarations); `check-decompiler` and the bench decompile
without the debug information's prototypes, to measure what the
decompiler finds on its own.

`db PROJECT check-decompiler [BINARY...]` scores every function with
source and lists the worst; the project viewer shows the scores for one
function, with the source and the decompiled code side by side (see
[Browsing a project in the browser](projects.md#browsing-a-project-in-the-browser)):

```
$ kire db loops.db check-decompiler --worst 2 loops-g2
loops-g2 (/src/loops-g2): 8 functions with source
  score  64%   calls 100% (6/6)   order  56%   control flow  64%   gotos 1   __asm 0   lines 106 (source 36)
  worst (loops, branches: decompiled/source):
     45%  hash 0x1310 (loops.c)  calls 0/0  order  40%  flow  50%  loops 1/1  branches 1/0  gotos 0
     45%  avg 0x1340 (loops.c)  calls 0/0  order  44%  flow  46%  loops 1/1  branches 4/1  gotos 1
```

By default the functions are decompiled *blind*: without the prototypes
from the debug information (which would otherwise be used), so the
signature can be scored too. **signature** compares the decompiled
parameters and result with the real prototype: the number of parameters,
whether there is a result, and which parameters are pointers. It is
averaged into the score; `--use-prototypes` decompiles with the
prototypes instead and leaves it out. Parameters at the end that the
code never reads (the debug information gives them no location, as
optimized code does) aren't counted: nothing in the machine code shows
them. For Rust, the prototype counted is the one the calling convention
makes of it (see above).

Blind, the structs the decompiler recovered on its own (from how the
whole program uses its pointers) are scored against the real ones too:
for each parameter the debug information declares a pointer to a struct,
the recovered struct it was given against that struct. Each recovered
struct is compared with the real struct it has most members of: of its
members, those at a real member's offset (nested structs flattened,
small arrays by element, strings, unions and bit fields as one span);
of the real struct's members, those found (by any recovered struct
standing for it); widths and kinds (pointer, integer, floating point)
of those found; and the recovered struct no bigger than the real one.
Members past the real struct's end aren't counted wrong (C programs
derive one struct from another by putting the base first, and a
recovered struct may know the bigger one). Parameters given a struct
standing mainly for another real struct are counted apart (merged), as
are real structs that more than one recovered struct stands for
(split):

```
  structs: 4 of 4 struct parameters given one (2 recovered structs for 2 real); members at a real member 100% (6/6, 0 past its end), real members found 55% (6/11); widths 100%, kinds 83%; no bigger than the real struct 100%; given another struct's layout 0 parameters (0 structs); real structs split 0
```

For C++ programs the line goes on with the classes: of the real classes
with a vtable of their own, those the decompiler made a class for (by the
vtable's address, or a class RTTI names), classes made for no real
class's vtable, and of the classes whose base has a vtable, those given
a base and those given the right one. Debug information doesn't say
where a class's vtable is; RTTI does, and for a program built without
RTTI the symbol that names it (`_ZTV7Counter`, "vtable for Counter") does.
In the corpus, tinyxml2 (gcc and clang): all 14 classes found, the 6
bases right; `inherit-g` (a fixture without RTTI): 3 of 3, 2 bases of 2.

```
  ...; C++ classes: 3 of 3 with a vtable found (0 more made), bases 2 of 2 given, 2 right
```

In the corpus (2026-10-30, gcc / clang `-O2`; before the changes below
in brackets):

| program | struct parameters given one | recovered / real structs | members at a real member | real members found | kinds right | merged parameters |
|---|---|---|---|---|---|---|
| Lua | 95% / 96% | 108 / 29, 106 / 27 | 99% / 99% | 73% / 72% (71 / 70) | 83% / 86% (84 / 84) | 20 / 9 (51 / 43) |
| SQLite | 89% / 88% | 505 / 101, 560 / 94 | 98% / 97% (98 / 95) | 81% / 81% (80 / 78) | 83% / 81% (81 / 77) | 49 / 43 (69 / 236) |
| curl | 81% / 77% | 371 / 90, 394 / 85 | 98% / 96% (96 / 97) | 74% / 73% (75 / 73) | 71% / 70% (70 / 69) | 23 / 16 (41 / 28) |
| BusyBox | 79% / 77% | 337 / 172, 345 / 152 | 90% / 93% (92 / 92) | 57% / 57% | 83% / 87% (83 / 85) | 73 / 16 (137 / 35) |

What it showed, and what was done about it:

- **A stack slot the compiler reuses.** A variable on the stack passed
  by address was one type wherever it went, and so were all the
  variables that went where it did: clang SQLite gave `sqlite3`'s
  struct to 236 parameters of `Vdbe`, `Expr`, `Table`... A variable on
  the stack passed by address is now joined only where the two agree
  (integers of different widths agreeing: `(int)l->count` reads part
  of a `long`).
- **Callbacks.** Functions stored in one field of a type (`w.cb = f`,
  on the stack or through a pointer, or a table of them in read-only
  data whose address is stored there) and the calls through that field
  (`w->cb(w, e)`) take the same types parameter by parameter: SQLite's
  walker callbacks are one walker now (30 recovered structs before).
  Joined unless they disagree where the call passes a pointer of its
  own, only where they agree closely where it passes a field it read
  (`void *` user data). Where the two would join pointers to types that
  don't agree at a field both have (the walker's union of pointers, a
  different member for each callback), they are joined and that field
  is left a `void *`, what it points to kept apart. Two functions'
  addresses stored at once (gcc puts them together in a vector register
  and stores 16 bytes) count as two.
- **Stack slots reused.** A variable on the stack passed by address is
  joined with what the callee takes only where the two agree, and where
  what they point to agrees (a slot reused for out-parameters of other
  types: `&bn`, then `&md`).
- **Kinds.** A field indexed (`p->a[i]`), called through, passed as a
  pointer to a library function (`free(p->buf)`, also through a pointer
  set once to one, curl's `Curl_cfree`) or to a function of the binary
  whose code takes a pointer there, or set to what a library function
  returns as a pointer (`strdup`), holds a pointer.
- **Sizes.** A struct is the size `malloc(N)` (`calloc`, `xzalloc`, or
  through a pointer set to one, curl's `Curl_cmalloc`, or one of the
  program's own allocators) gives it, where every allocation of it says
  the same and its fields fit (structs.c's `node`: 40 bytes, the name at
  0x18 within it, instead of 24). `operator new` already did this for
  C++ classes. The program's own allocators are found by what they do:
  a function returning what an allocator gave for one of its parameters
  (through copies, `memset`, which gives back its first argument, and
  tail calls; other paths returning 0 or what a call through a pointer
  gave), as OpenSSL's `CRYPTO_malloc` and `CRYPTO_zalloc` and BusyBox's
  `xmalloc` (`allocs.c`'s `get_mem` and `get_zeroed`).

What remains is mostly joining: a real struct is still several recovered
ones (SQLite: five for each; public functions nothing in the program
calls, derived types declared as their base, unions with an `int` in
some functions and a pointer in others), and pointer members only copied
or compared stay integers. `KIRE_STRUCTS_TRACE=f:k,g:j` (functions'
addresses in hexadecimal and parameter indexes) prints the join that
first makes two parameters one type.
Members are found only where the program uses them, so the real members
found can't reach 100%. (`KIRE_LAYOUTS_SHOW=1` prints each pair compared;
`KIRE_STRUCTS_OFF=callbacks,allocs` and, when a project is added,
`stackweak,used` turn the changes off, to measure them.)

The scores are rough: an optimizer changes the shape of the code (a
`while` becomes an `if` around a `do`/`while`, a loop is unrolled), so even
perfect decompiled code of optimized code doesn't score 100%. They are
for comparing versions of the decompiler, and for finding the functions
it does worst on. `--json` gives them as JSON.

`tools/bench/bench.py` is the yardstick for changing the disassembler or
the decompiler: it builds the programs in `tools/bench/src` (from simple
arithmetic to loops, strings, switches, structures, recursion, callbacks,
bit tricks and C++ classes) with every compiler it finds (gcc and clang at
`-O0` and `-O2`, AArch64 and MinGW cross compilers, and MSVC fetched from a
[compile server](developing.md#compiling-test-programs-compile-mcp) with `--msvc URL`),
then compares `kire -d` with the matching GNU objdump line by line,
scores the decompiled code, counts warning signs (`__asm`, `goto`,
`__unknown`), and compares everything with `tools/bench/baseline.json`
(`--save` replaces it; `--show cfg/program:function` prints one function).
Setting `KIRE_NO_ANALYSIS=1` turns off the whole-program analysis, and
`KIRE_NO_PROTOS=1` the use of debug prototypes, to measure what they add.

The decompiled code is the same every run: the decompiler's hash maps
hash with fixed keys, so even what depends on the order they are walked
in doesn't change. `KIRE_HASH_SEED=N` hashes with other keys: code whose
output changes with it depends on that order, a bug to fix (one was
choosing between two stores to the same stack argument by it).

`tools/corpus/corpus.py` does the same at scale with real programs: it
fetches known versions of zlib, bzip2, Lua, SQLite, tinyxml2, BusyBox,
curl, xz, OpenSSL and ripgrep, builds them with debug information (gcc and
clang `-O2`, MinGW-w64's gcc `-O2` for Windows, cargo), takes a Windows
program as its makers release it (SDL 3.2.24's own build with Visual
Studio 2022, `/O2`, with its PDBs, for x64, x86 and arm64; `--no-windows`
leaves it out), and measures how many of the functions `--functions`
finds in stripped copies (a Windows binary: without its PDB or its DWARF),
how long `db add` and `check-decompiler` take, the decompiler's scores,
`goto`s and `__asm`, crashes, and the types it finds without the debug
information's (struct pointer parameters declared as such, members
accessed by name rather than by offset); `tools/corpus/baseline.json`
holds the last results to compare with (`--save` replaces it).
The programs are built once (kept in `--out`); a run decompiles them
again, then compiles each function's decompiled C and runs it side by
side. What that gave is kept in `OUT/cache`, by what decides it (the C
and the compiler; the object file, the binary and difftest itself), so a
run after a change compiles and runs only the functions whose C changed:
the Lua programs, every configuration and stripped, 343 s, then 43 s with
nothing changed (`--no-cache` to redo all; delete the folder to start
over). `db recompile` keeps them where `KIRE_COMPILE_CACHE` says, and
difftest where `--cache` or `KIRE_DIFFTEST_CACHE` does.
`--holdout` measures a hold-out set instead (jq, zstd and nginx built with
gcc and clang, fd with cargo), against its own `tools/corpus/holdout.json`:
programs no change is ever made by looking at, to see that what helps the
corpus helps elsewhere too (the latest, 2026-10-30, after two days of
fixes made looking at the corpus: check-decompiler 83.9%, recompile
78.3%, difftest 94.4% of 4,237, 96.7% stripped, against 83.6%, 78.1%,
93.6% and 96.1% before them: they carried over; its structs: members at
a real member 98-99.9% for the C programs, real members found 64-72%). The first measurement (9,820 functions):
check-decompiler 83.7% (nginx 87-89%, jq 86%, zstd 83-84%, fd 78%),
recompile 77.4%, difftest 89.7% of 4,172 (zstd 84-85%), against the
corpus's 89.0%, 80.3% and 94.0%: the gap is what the corpus doesn't
teach (zstd's SIMD-like bit twiddling and structs passed by value, jq's
code that doesn't recompile, 42%). `--stripped` also takes the gcc and
clang programs without symbols or debug information, as a binary often
comes: decompiled with the prototypes, results and structs the decompiler
works out itself, recompiled and run side by side, beside the same with
them (corpus 34: 98.4% of 13,330 agree stripped, against 98.7% with
them; 95.9-99.4% per program). `--symbols-only` does the same with
only the debug information stripped (`strip --strip-debug`): what a
default build without `-g` keeps, names and sizes but no types (Lua:
99.2% agree, against 99.4% stripped and 99.7% with debug information).
The structs recovered for parameters are scored against the source's
too (see [How close it gets](#how-close-it-gets)), in their own table. At the time of writing (corpus
28), 75,953 functions (mean score 89.1%):

| program | functions | found (stripped) | score | signature | functions with `goto` | struct parameters | members by name |
|---|---|---|---|---|---|---|---|
| zlib (gcc / clang / MinGW) | 141 / 128 / 299 | 100% / 100% / 95% | 87% / 87% / 88% | 93% / 93% / 94% | 25 / 29 / 23 | 96% / 97% / 97% | 85% / 82% / 82% |
| bzip2 | 69 / 62 / 234 | 100% / 100% / 93% | 86% / 87% / 86% | 89% / 91% / 91% | 24 / 17 / 23 | 91% / 88% / 93% | 51% / 73% / 82% |
| Lua | 698 / 645 / 946 | 100% / 100% / 95% | 87% / 88% / 87% | 90% / 92% / 92% | 82 / 66 / 83 | 92% / 92% / 92% | 69% / 67% / 69% |
| SQLite | 1,531 / 1,503 / 1,726 | 100% / 100% / 99.3% | 84% / 83% / 84% | 87% / 86% / 88% | 342 / 459 / 340 | 83% / 86% / 85% | 48% / 44% / 46% |
| tinyxml2 (C++) | 323 / 289 / 638 | 100% / 100% / 96% | 84% / 83% / 85% | 84% / 83% / 86% | 12 / 18 / 12 | 78% / 75% / 77% | 82% / 78% / 85% |
| BusyBox (gcc / clang) | 2,945 / 2,371 | 99.5% / 95% | 88% / 86% | 88% / 90% | 546 / 548 | 75% / 74% | 28% / 27% |
| curl | 1,353 / 1,289 | 100% | 87% / 87% | 91% / 90% | 210 / 209 | 75% / 75% | 72% / 69% |
| OpenSSL (the `openssl` program) | 13,521 / 13,431 | 100% | 90% / 90% | 89% / 90% | 892 / 969 | 72% / 71% | 70% / 68% |
| ripgrep (Rust) | 8,645 | 100% | 92% | 91% | 480 | 58% | 60% |
| SDL 3 (MSVC: x64 / x86 / arm64) | 7,995 / 8,075 / 7,096 | 99.8% / 98% / 99.7% | 90% / 90% / 87% | 82% / 79% / 78% | 391 / 448 / 543 | 52% / 50% / 50% | 61% / 51% / 59% |

The MinGW builds count the C runtime MinGW links in (`functions` is all
their symbols, the scores only those with source); what isn't found
stripped is the import thunks (`jmp [__imp_Sleep]`, which MinGW's symbols
list as functions and `--functions` doesn't) and `___CTOR_LIST__`.
BusyBox's clang build misses some 120 callbacks only ever reached through
function pointers (`fileAction`, `alarm_handler`).

Besides the scores, the corpus counts how the decompiled code reads, per
binary and against the baseline: lines per function, `goto`s and casts
per 100 lines, variables per function, the `__flags_` fallbacks (flags
read where no comparison could be put back together), `__asm` lines, the
constants and strings of the source found, and the control flow against
the machine code (see [How close it gets](#how-close-it-gets)).
They measure mechanisms rather than one program's quirks: a change that
helps in general shows there, one that only fits the corpus doesn't. At
the time of writing (corpus 28), over all of it: 44.0 lines per
function, 2.0 `goto`s (2.3 in corpus 23, 3.0 in corpus 18) and 35 casts
per 100 lines, 8.5 variables per function, 1,357 `__flags_` (2,890 in
corpus 21, 9,648 before) and 3,793 `__asm` lines; 66% of the source's
constants and 75% of its strings found (Rust's strings 43%: a `&str` is
a pointer and a length), and control flow 98.7% against the machine
code's loops (97.8% in corpus 23).

On Windows, `corpus.py --msvc` measures MSVC's code the same way: it
builds zlib, bzip2, Lua, SQLite and tinyxml2 with `cl /O2 /Zi` for x64,
x86 and arm64 (whichever the Visual Studio or EWDK installations it finds
can target, as `tools/compile-mcp` finds them; `--compile-config FILE`
for its settings), takes SDL's release, and recompiles every function's
decompiled code with MSVC through a compile server it starts for the run:

```
cargo build --release
python tools/corpus/corpus.py --msvc
```

It takes hours. Every corpus run leaves two cores to the rest of the
computer (`--spare-cores N`; Kire's threads through `KIRE_THREADS`,
difftest's processes through `--jobs`, the stripped binaries' functions
found side by side). The log has a line, with the time, for each step
of the measuring (finding functions, adding, `check-decompiler`, each
binary's recompile and difftest), and a warning when adding or
`check-decompiler` takes more than three times as long as in the last
run in the same folder (and a minute): something to look into, not to
wait out. The log is plain ASCII (PowerShell's `*> run.log` reads the
output in the console's code page).
To work on Kire meanwhile, give the run a copy of the program
(`KIRE=C:\rso-msvc\kire.exe`): building replaces
`target\release\kire.exe`, which Windows won't do while it runs.

SDL shows what the programs built with gcc and clang don't. ARM64's
unwind data describes pieces of functions apart (`.xdata` prologs that
end in `end_c`, packed fragments; x64's chained entries): they are part
of the function before them, not functions. A third of SDL's functions
are its dynamic API's: `SDL_Foo` jumps through a table of function
pointers (`jump_table`), filled in at run time with `SDL_Foo_REAL`; a
pointer at a fixed address only ever given one function (besides
functions that just call on through it, `SDL_Foo_DEFAULT`) *stands for*
it, so calls through it take and return what that function does. And
`SDL_SetError(fmt, ...)` saves its argument registers for a `va_list`:
found variadic, its callers pass what they set up, not four arguments.

Recompiled with MSVC (the functions with source): 92-98% of the x64
programs' functions compile (Lua 98%, zlib 97%, SQLite 97%, bzip2 95%,
tinyxml2 92%), 84-97% for x86, 67-97% for arm64, and 94-96% of SDL's;
the machine code scores 67% overall (SDL x64 71%, arm64 64%, x86 60%).
Two runs earlier it was 80-96% for x64 and 65-92% for arm64. What kept
the rest from compiling, since fixed: ARM64's vector intrinsics declared
as functions returning a number, and SSE's, which MSVC takes for its own
(they take `__m128i`, not the code's `__m128`). Both are now defined lane
by lane in plain C that GCC, Clang and MSVC take. Also fixed: `void*`
arithmetic; pointers in arithmetic and as indexes; a vector value used
as the `double` it holds; x86 switch tables read through a table of byte
indexes; ARM64 tables bounded by a signed range.

**Recompiled:** for the gcc, clang and MinGW programs the corpus also
compiles each function's decompiled code as the binary was compiled and
compares the machine code (see [Recompiled and
compared](#recompiled-and-compared)); of the functions with source, 89-99%
of the gcc and clang programs' compile (94% overall), and the mean score
is 80.0% (`--no-recompile` leaves it out; it takes some 25 minutes on two
cores). Repeating shared tails rather than jumping to them cost some of
it at first (79.7% -> 79.3%: the copies compile to code of their own
where the binary has one); placing shared code where paths meet, `for`
loops and the flags as conditions won it back, with 23% fewer `goto`s
than before either:

| program | compiles (gcc / clang / MinGW) | score | exact | in any order |
|---|---|---|---|---|
| zlib (minigzip) | 98% / 99% / 96% | 71% / 81% / 68% | 50% / 66% / 48% | 88% / 90% / 87% |
| bzip2 | 97% / 97% / 60% | 72% / 79% / 68% | 58% / 62% / 52% | 88% / 88% / 87% |
| Lua | 96% / 96% / 96% | 79% / 79% / 68% | 65% / 68% / 54% | 91% / 91% / 90% |
| SQLite | 95% / 96% / 94% | 68% / 80% / 62% | 51% / 65% / 44% | 88% / 90% / 86% |
| tinyxml2 (C++, as C) | 92% / 98% / 92% | 78% / 83% / 67% | 66% / 73% / 57% | 86% / 88% / 86% |
| BusyBox | 92% / 92% | 70% / 79% | 54% / 60% | 89% / 88% |
| curl | 89% / 89% | 77% / 83% | 64% / 71% | 90% / 90% |
| OpenSSL | 96% / 95% | 82% / 85% | 72% / 74% | 91% / 89% |

The corpus lists the functions that recompile worst, those better or worse
than the baseline, and why the ones that don't compile don't (the
compiler's errors, by kind).

`tools/corpus/out/corpus.db` is the project they are measured in, to
browse with `db ... serve`.

Exception handling shows too (see [Exception handling](exceptions.md#exception-handling)).
MSVC's (x64) is written as code: the protected statements in a `try`
block, each catch clause with its code (the catch funclet, a function
of its own that reaches the function's frame through its second
argument, brought in, so what it does reads in the function's
variables), what it catches in the variable the runtime puts it in;
`__try` with `__except (filter)` (the handler's code in the clause) or
`__finally` (its copy on the normal path not printed twice):

```c
    try {
        may_throw(v);
    } catch (eh::NotFound &) {
        return 1;
    } catch (eh::Error &e) {
        return e.code + 2;
    } catch (int x) {
        return x;
    } catch (...) {
        return -1;
    }
    return 0;
```

Nested blocks come back nested (the tables flatten them: a range's
clauses are those of every block it is in), `__try` in `__try` in
`__finally` too; where writing a block would be wrong (a catch resuming
past code the block doesn't hold), it stays a comment.

(A catch block can't return from the function, so the compiler has it
store the value for the return after the block: that is returned from
the clause. A reference is read as the object. MSVC's slot for the C++
runtime, set to -2 by the prologue, isn't shown. The PDB's locals
relative to the frame pointer, `e` and `x` here, are placed by the
unwind codes.)

GCC's and Clang's landing pads too: one pad serves all the clauses and
tests a selector to choose one, so each clause gets the pad's code for
its selector value, without the runtime's calls that begin and end the
catch (`} catch (eh::NotFound) {\n        return 1;`; `KIRE_TRY_PADS_OFF`:
as before).

32-bit MSVC code has no tables of where its handlers are: each function
registers one in its prologue, and the state it stores at `[ebp-4]` says
which try block the code is in. Kire reads both and writes the same
`try`/`catch` and `__try`/`__except`/`__finally` blocks (the catch and
`__except` code is the function's own there, not a funclet).

Elsewhere (cleanups that run destructors, and a block that can't be
written as one) a comment marks each protected range (`// try
0x125f..0x1264: catch (eh::NotFound), catch (int) -> 0x126d`), and
landing pads, which only an exception reaches, are shown under a comment
that says what they handle, with the selector value of each catch clause
and the registers the exception arrives in (`KIRE_TRY_BLOCKS_OFF`: all as
comments). Functions whose catch blocks are separate funclets (MSVC)
keep their stack variables in memory, since the funclets change them.

### C that compiles

The decompiled code is meant to be read, but most of it is C a compiler
takes, so with a few declarations it compiles: paste a function into
[Compiler Explorer](https://godbolt.org) (or the viewer's Compiler tab)
and compare the assembly it makes with the binary's, or change it and
see. `--compilable` (with `--decompile`) writes that:

```
$ kire --decompile=compressStream --compilable bzip2
/* bzip2: file format elf64-x86-64 */
/* Decompiled by kire: C that compiles (gcc, clang: -std=gnu17
   -fno-strict-aliasing -fwrapv: memory is read as other types than
   declared, and arithmetic wraps, as the machine does it). */
#include <stdint.h>
...
/* Types */
typedef void BZFILE;
typedef _IO_FILE FILE;
struct stat {
    __dev_t st_dev;
    ...
} __attribute__((packed, aligned(8)));

/* Globals */
extern stat fileMetaInfo;
extern Int32 verbosity;

/* Functions */
BZFILE* BZ2_bzWriteOpen(int* bzerror, FILE* f, int blockSize100k, int verbosity, int workFactor);
int64_t fchmod();
...
void compressStream(FILE* stream, FILE* zStream);

/* kire: compressStream */
void compressStream(FILE* stream, FILE* zStream)
{
    ...
```

Before the functions come:

- **The types they use**, and those those need, in an order C takes:
  structs declared first, then typedefs (each after those it names), then
  each struct after the structs it holds by value. Structs are laid out as
  in the binary whatever C would do (members at their offsets, explicit
  padding, `packed` with the binary's alignment, bit fields where they
  are). A type nothing describes (`typedef void BZFILE`, a struct only
  declared) is an opaque struct; C++'s names are made identifiers
  (`tinyxml2::XMLNode` is `tinyxml2__XMLNode`, `DynArray<char, 10>` is
  `DynArray_char_10`), `class` is `struct`, references are pointers.
- **The globals they use:** with debug information's types, otherwise by
  their symbol's size (`int32_t`, `uint8_t[n]`).
- **The functions they call:** with their prototypes (the project's
  headers and declarations, debug information, the library table), and
  otherwise unprototyped (`int64_t f();`, `void f();` when nothing reads
  a result), which C calls with any arguments; then every function of the
  unit declared, so they can call each other in any order.
- **Helpers:** `__m128` as a GCC vector, `__rol`/`__ror`, and for vector
  registers that hold a number in one place and 16 bytes in another
  `__vec_f64(x)`, `__lo_i64(v)` and the like (only in this output: the
  usual one shows `xmm0 = x`); `__bits_double(x)`, `__bits_int64_t(x)`
  and the like for the same bits read as another type (GNU statement
  expressions over `memcpy`, which compile to nothing; unions for MSVC),
  also where a pointer or an integer goes into a vector register (`movq
  xmm1, rdx`). The SSE2 intrinsics a function uses (`_mm_shuffle_epi32`,
  `_mm_unpacklo_epi64`, `_mm_packs_epi32`, ...) are defined as GNU C
  vector operations, so the compiler sees what they do rather than a call;
  the rest lane by lane (`_mm_movemask_epi8`, `_mm_extract_epi16`,
  `_mm_insert_epi32`, `_mm_testz_si128`, `_mm_cmplt_ps`, `_mm_sqrt_ps` as
  the instruction's own builtin, so no `sqrt` is called for `errno`). A
  float constant passed to one is a float (`4.0f`), which it takes by type.
  No system header is included: its declarations would clash with the
  binary's own (`<emmintrin.h>` brings `<stdlib.h>`).

In this output calls through a C++ vtable are calls through the slot
(`((int64_t (*)())(*(void***)p)[3])(p) /* ToText */`), vtables are their
symbols, and a call into the middle of a function is through its address.
Names that aren't C identifiers (`uInt64_toAscii.isra.0`,
`ns::f`) are made ones throughout. A function without parameters is
`f(void)` (`f()` would take anything, and a call to it set `al` as for a
variadic function). A struct named like a function (`struct stat64`
and `stat64()`) gets no typedef, which would hide the function. `const`
is left out (the decompiled
code writes through what it is given), and a call through a function
pointer whose type says fewer arguments than the call passes, or `void`
where the result is used, goes through a cast (`((int64_t (*)())p)(a,
b)`). Members that share their bytes (a union with no name inside a
struct, `OVERLAPPED`'s `Offset` and `Pointer`) are an anonymous union of
anonymous structs, so either name works. A struct's or union's anonymous
members (C11's `union { int i; float f; };`, in DWARF) are its own, as C
reads them (`s->i`), bit fields among them. Code nothing reaches from the
entry (after a call that doesn't return) is left out, and a comment says
so. A stack buffer passed with its size (`read(fd, &var_a8, 110)`) is that
many bytes (`uint8_t var_a8[110]`), so a byte read inside it is part of it
rather than a variable of its own that is never written (which a compiler
may take for undefined, and drop the code that depends on it); characters
where the callee says so (`LoadStringA(h, id, text, 64)`: `char text[64]`;
a count of wide characters, `wchar_t`s). Characters a callee writes
without their size (`wsprintfA(buffer, ...)`) are as many as there are up
to the next thing on the stack, and a struct the callee's parameter
points at is that struct (`PAINTSTRUCT paint` for `BeginPaint`). Two
structs in the same stack bytes, one per branch (a `WNDCLASSEXA` for
`RegisterClassExA` and a `WNDCLASSA` 8 bytes in for `RegisterClassA`,
as the compiler shares the slots of two branches), are two variables,
each branch filling its own (`wc_2.lpszClassName = name;
RegisterClassA(&wc_2);`). A
`repe cmpsb` (MSVC's inlined `memcmp` of a known length) is a `memcmp`
call. A call given data that isn't text (with constants and the
caller's buffers for the rest) runs in the emulator, and text it leaves
in a buffer it was given, in the data itself or at the address it
returns is said above it: `// decoded: "Licence check"` (whatever the
scheme, the program's own code decodes; `KIRE_DECODERS_OFF`).
A call
to a function that reads like a decoder (a loop storing bytes it XORs)
given what its caller works out (a table's entries in a loop, a length
another call counts) is run as the caller runs it: the caller from its
start, paused at the call each time it gets there, the call run on
(`KIRE_DECODERS_COMPUTED_OFF`); each text it decodes is said. In a
project the strings list has them too (`db strings`, MCP
`search_strings`), with the code kept at `add`: at the encoded data's
address, encoding `decoded`, origin `decoded by running sub_401000`, used
by the call. A
global variable nothing names is named after its address, the same in
every function (`g_415918 = module;`, `&g_415920` for its address), except
in C that compiles. A typedef
of a function type is declared as one (`typedef OSSL_PARAM *(X)(void *)`),
so a pointer to it, `X*`, is a function pointer as in the source. A
function flattened by an obfuscating compiler (each block a case of a
dispatcher on a state variable, each block setting the next state) has
the dispatcher worked out with the state each block leaves, and reads
in its own order again (`KIRE_UNFLATTEN_OFF`).

Of the [corpus](#how-close-it-gets)'s functions, each alone with what it
needs, 93% compile as the binary was compiled (gcc or clang `-O2` and the
binary's other options):

| | gcc -O2 | clang -O2 |
|---|---|---|
| zlib (minigzip) | 97% (144/148) | 98% (132/135) |
| bzip2 | 89% (68/76) | 91% (63/69) |
| Lua | 95% (667/705) | 94% (612/652) |
| SQLite | 94% (1,442/1,539) | 94% (1,416/1,510) |
| tinyxml2 (C++) | 91% (299/330) | 96% (284/296) |
| BusyBox | 91% (2,673/2,952) | 91% (2,153/2,378) |
| curl | 84% (1,148/1,360) | 84% (1,085/1,296) |
| OpenSSL | 95% (12,805/13,528) | 93% (12,523/13,438) |

What is left: values assigned across types C won't convert (a float
register given a struct, a pointer multiplied), calls passing more
arguments than a prototype takes, structs passed by value whose type is
only declared, functions returning two values (`{rax, rdx} = f(x)`), and
`__asm` lines the assembler doesn't take as written.

In the viewer, *Copy as C* on a function's page copies it as C that
compiles; `GET /api/function/ID/compilable` gives it (`text`), and the MCP
`decompile` tool with `compilable: true`.

**The whole program** as one C file, for tools that search or index
source code (grep, ctags, an IDE, an assistant): *Download as C* on a
binary's page, `GET /api/binary/ID/compilable` (a `.c` file to download),
or

```sh
kire db app.db export-c app -o app.c
```

It uses what the project knows (names, prototypes and types given, the
headers, the whole-program analysis); each function keeps its header
comment (`// push at 0x1260: ...`), and one that can't be decompiled is
listed at the end with why. The functions are decompiled on all cores:
ripgrep's 8,112 in about 30 s on two cores, Lua's 705 in 4 s.

`export-c` leaves out what isn't the program's own: library code linked
in (functions whose code is one of the [signature sets that come with
Kire](functions.md#naming-library-code-by-its-code): the C library, the compiler's runtime)
and code the compiler made (MSVC's exception-handling funclets and the
stubs that name a function's tables), which the new build's compiler and
libraries supply themselves. A comment at the top lists each with why;
the program's calls to them stay, to functions declared, not defined:
library functions by their C names with the library's prototypes
(`strncmp(char* a, char* b, size_t n)`, for the new build's C library;
change 511), the rest (C++'s and `stdcall`'s decorated names, the
compiler's code) as `sub_ADDR`. `kire db P origins BINARY` lists every
function's origin and why.
`--all` keeps everything (as `/api/binary/ID/compilable` and *Download as
C* still do). In a file MSVC's linker made, the library code no set
knows (another version of the library, functions too small for a
signature) is left out too, by where it lies ([where the library code
is](functions.md#naming-library-code-by-its-code); change 509); in other
files it stays in.

**Hand-written assembly kept as assembly.** A function whose C would
still hold an instruction Kire doesn't translate (the C library's x87
routines, `cpuid`, `memcpy`'s 32-byte moves) traps there when it runs,
and MSVC has no inline asm on x64 or ARM64. With `--asm FILE.S` such
functions go to an assembly file instead, as source GNU as, clang and
clang-cl assemble, with the program's names for what they call and
branch to and the C's own way to reach data (`__ImageBase+0x7d0a0(%rip)`);
the C declares them:

```sh
kire db app.db export-c app -o app.c --asm app.S
cc -c app.c app.S
```

x86 and x86-64 as AT&T text; AArch64 as the instruction words (`.inst`,
each with its text as a comment) except what reaches something by the PC
(branches, `adrp` and its `:lo12:` partner, literal loads), which uses
labels and names. Instructions an assembler would encode another length
(padding `nop`s, a zero displacement written out) stay their bytes, so
every instruction is where it was: in the cloud check, 148 of the 149
functions kept from Lua (x64, x86, ARM64) and SDL3 (x64, ARM64)
assembled and linked back to the same instructions at the same places
(the other calls a fastcall function, `@f@8`, which the check's linker
couldn't define). One it can't
write so (a branch into the middle of another function, a jump table
inside it) stays in C, and the assembly file says why. 32-bit MSVC's
frame helpers (`__SEH_prolog4`, `__EH_prolog3` and their epilogues),
which rewrite their caller's frame, are kept as assembly too. MSVC's own
assemblers (ml, armasm64) not yet. `recompile --objects` marks these
functions (`"asm": true`) and difftest counts them apart, "kept as
assembly", without running them.

### Recompiled and compared

The real test of decompiled code: compile it, and compare the machine
code with the binary's. `db recompile` compiles a function's C (as *Copy
as C* gives it) with the compiler and the options the binary records
(its [build facts](projects.md#what-a-binary-does): DWARF's producer, `gcc -O2
-fstack-protector-strong -fcf-protection`, or MSVC's command line in the
PDB, `cl /O2 /Ob1 /GS- /fp:precise`), and `-fno-strict-aliasing -fwrapv`
(the decompiled code reads memory as other types than declared,
`*(int64_t*)&p->n`, and its arithmetic wraps, as the machine's does; with
strict aliasing a compiler may take a read of a field after such a store
for the value before it, and take `n - 3 > i` not to overflow),
disassembles what that makes and lines the two up:

```
$ kire db corpus.db recompile gcc-O2/lua luaH_getint
compiled with gcc -O2 -mtune=generic -march=x86-64 ... (the binary's: 13.3.0) on this machine in 0.4s
luaH_getint: score 67.9% (exact 53.6%, in any order 78.6%), 56 instructions in the binary, 46 recompiled

   1bd20 endbr64                                                  0 endbr64
   1bd24 mov    eax,DWORD PTR [rdi+0xc]                           4 mov    eax,DWORD PTR [rdi+0xc]
   ...
   1bd5a xor    edx,edx                                  |       35 movsxd rcx,ecx
   1bd5c div    rcx                                      |       38 cqo
   1bd5f mov    rax,QWORD PTR [rdi+0x18]                 |       3a idiv   rcx
```

(there the decompiled code divides signed where the binary divides
unsigned: what this is for). `|` marks instructions that differ, `<` one
only the binary has, `>` one only the recompiled code has. The scores:

- **score:** the same instructions in the same order: 1 − the edit
  distance between the two sequences of mnemonics, over the longer's
  length;
- **exact:** the same with the operands (registers kept; numbers,
  addresses and jump targets masked);
- **in any order:** the mnemonics the two have in common however the
  blocks are laid out, over the longer's length (a compiler lays out
  `if (!p) return` and `if (p) {...}` differently).

Calls, and the addresses the code takes, show their targets on both
sides (`call 1c3a0 <luaG_runerror>`; in the object file from its
relocations), so a call to the wrong function shows as a difference.

Without a function, every function of the binary is compiled alone (on
all cores) and scored, the worst first; those whose C doesn't compile are
listed with the compiler's errors. Before them, **what differs most**
over all the functions: the pairs of instructions most often different
(`mov -> (none)`, `ja -> jg`: signedness), and in the JSON each
mnemonic's count on both sides (`mnemonics`: more `xor` in the
recompiled code, fewer `cmov`), which points at what the decompiler gets
wrong most often. `--json` gives it all as JSON.

With `-fcf-protection` every function that isn't `static` starts with
`endbr64`; one in the binary without it was static (only direct calls
reach it), so it is compiled `__attribute__((nocf_check))` and doesn't
get one either.

gcc and clang run on this machine (cross compiling: `-m32`, or clang's
`--target` for AArch64; MinGW's `x86_64-w64-mingw32-gcc` for a PE
binary that GCC built). MSVC runs on a [compile
server](developing.md#compiling-test-programs-compile-mcp): `--server NAME` (one added
on the Compiler tab) or `--server host:8765` (the token from
`COMPILE_MCP_TOKEN`); the server's toolchain closest to the binary's
version is used, and a whole binary's functions go to it four at a time
(`KIRE_SERVER_JOBS`). For MSVC the C is made MSVC's (structs laid out with
`#pragma pack` and `__declspec(align)`, `__m128` a union, GCC's builtins
as MSVC's intrinsics, the SSE intrinsics the code uses defined lane by
lane, the helpers that take a value's bits chosen by its type with
`_Generic`). ARM64's vector intrinsics (`vaddq_s64`, `vld1q_u8`, ...,
the AES, SHA and polynomial ones as the architecture defines them) are
defined the same way for every compiler, so no `<arm_neon.h>` is
needed; `__m128` is declared `aligned(1)`, so a vector read or written
through a pointer at any address works as it did in the binary. To compile elsewhere, `--source FILE` writes the C
(the whole binary as one file, or the one function) and says the command
to compile it with; `--object FILE` then compares what that made.

In the viewer: *Beside it* → *Recompiled vs binary* on a function's page;
`GET /api/function/ID/recompile[?server=NAME]` (with `original`,
`recompiled`, the aligned `rows`, the scores and the C compiled); the MCP
`recompile` tool. The [corpus](#how-close-it-gets) measures it for its
gcc, clang and MinGW programs.

### Run side by side

Recompiled code that looks like the binary's can still do something else
(the same shape with a wrong constant), and code that looks different can
do the same (another instruction sequence). `tools/difftest/difftest.py`
runs both: the binary's function and its recompiled decompiled code, in an
emulator ([Unicorn](https://www.unicorn-engine.org/), `pip install unicorn
pyelftools`), on the same inputs, and compares what they do.

```
kire db app.db recompile app --objects objs    # keep each function's object file
python3 tools/difftest/difftest.py objs              # run each both ways
python3 tools/difftest/difftest.py objs --only zError
python3 tools/difftest/difftest.py objs --jobs 8     # 8 functions at a time
python3 tools/difftest/difftest.py objs --coverage app.drcov   # and what ran, as drcov
```

The binary is loaded as it would be (its relocations applied, each import
a stand-in); each recompiled function is placed next to it, its undefined
names resolved to the binary's own functions and globals. Then, a dozen
times per function:

- **arguments** as the function's prototype says: integers from a few
  telling values (0, 1, -1, the edges of their type) and random ones,
  pointers to buffers of random bytes in which a third, most or nearly all
  of the words (by run) point to other buffers, floats;
- **every other function** stands in for itself: the call is recorded,
  with its arguments by its prototype, and returns a value made from them,
  the same on both sides; `memcpy`, `strlen`, `malloc` and the like do
  what they do; one that doesn't return (`exit`, or one the analysis
  found) ends the run; one returning a pointer returns null on some runs
  (the caller's error path) and a buffer on the others (the path on); a
  call through a pointer the buffers' random bytes gave (a callback
  member) stands in the same way: the buffers and the heap aren't code;
- a `bool` argument is 0 or 1, a `bool` result compares by its truth,
  and a callee declared `bool` returns 0 or 1;
- what was never set isn't compared: an integer argument whose register
  still holds its starting value is 0 on both sides (a callee that
  doesn't read a parameter isn't passed one), a void callee leaves rax
  as it found it, and a result the binary leaves that way isn't compared
  (a compiler drops a static function's result no caller reads, though
  the prototype still says `int`);
- **compared:** the result, the calls in order with their arguments, and
  the memory left (the binary's data, the buffers, the heap), a pointer to
  a string counting as the same as another to the same string.

Each run starts from the same state on both sides: the data, buffers,
heap, stack and the imports' stand-ins (a library's data objects,
`optind`, among them) as loaded, and every register (those no parameter
takes too) set to the same values. A library function's stand-in leaves
the registers a callee may change (rdi, rsi, rdx, rcx, r8-r11) at that
value too, so code counting on one kept across the call differs (not the
binary's own functions: GCC knows which registers those keep). A function's verdict doesn't depend on which
functions ran before it, so samples of different sizes agree on the
functions they share. A sample (`--sample N`, the corpus's 1,500) is
chosen by a hash of each function's address, so one more function
compiling changes it by at most one (taking every n-th, as before change
366, shifted the whole sample: `DIFFTEST_STRIDE_SAMPLE=1`).

32-bit ARM (change 376): Thumb and ARM code alike, the hard-float
convention (r0-r3, s0-s15 / d0-d7, a 64-bit number in an even pair of
registers, the rest on the stack; a result in r0, r0:r1, s0 or d0). The
stand-ins' trap is one word that stops the emulator in either state
(`bkpt` in ARM, its first halfword `bkpt` in Thumb), so a call reaches
it however the caller branches; a Thumb function is run, and pointed to,
with its address's low bit set (the manifest's `thumb` list). The
run-time's helpers in the binary (`__aeabi_idiv`, `__aeabi_ldivmod`,
`__aeabi_d2lz`, ...) are done for real and not counted as calls (a
compiler divides by a constant inline or calls them as it likes); the
run-time's own functions (libgcc's soft float, hand-written in their own
convention) aren't run.

32-bit x86 PE (change 377; MinGW's and MSVC's): the arguments on the
stack (fastcall's, thiscall's and GCC regparm's first ones in registers,
as the C declares them), the result in eax or edx:eax, a floating point
one in st(0) (a stand-in's pushed there). A stand-in takes off the stack
what the binary's function's `ret N` does (the manifest's `pops`), an
import from a DLL that isn't the C runtime's its stdcall arguments; the
stack probes (`_chkstk`, `_alloca_probe_16`, MinGW's `___chkstk_ms`) and
the 64-bit helpers (`_alldiv`, `_aullrem`, `_allmul`, `_allshl`, libgcc's
`__divdi3`, ...) are done for real; fs is the thread's block (the
exception list's end, the stack's bounds, itself). A call is recorded by
its name without the underscores and `@N` 32-bit names carry.

ARM64 PE (change 379; MSVC's): AArch64's machine and convention with
MSVC's COFF objects (`BRANCH26`, `PAGEBASE_REL21`, `PAGEOFFSET_12A`/`12L`,
`ADDR64`, ...), x18 the thread's block, and the stack protector's check,
Control Flow Guard's and `__chkstk` returning with every register kept.

A run that faults on both sides at the same address after the same calls
did the same up to there, and is compared like one that returned, but for
the memory it left (a store and the faulting load in either order is the
same code where they don't overlap). A run
that doesn't end on both sides (a loop over garbage), or faults on both at
different places (a garbage pointer read in another order), gives no
verdict; so does one where the binary faults and the recompiled code,
after the same calls, goes on: a read whose value nothing uses, which C
lets a compiler leave out or move after a test (`isDupColumn` reading
`pPk->aiColumn[iCol]` before its `nKey > 0`; the reverse, the recompiled
code faulting alone, is a difference). A trap matches a trap whatever its
number; a function with none says why (`no run finished on both sides
(limit/limit 6, fault/fault near null 2)`). A function **agrees** when
every run with one did the same, and **differs** otherwise, with the first
difference:

```
differs  _tr_tally @10550: run 1 (arguments 0x600000000100, 0x1, 0x2):
         memory at 0x6000000005d8: binary 0x2d, recompiled 0x2e
```

(that one: `&_length_code + lc`, which C scales by the array's size; now
`(char*)&_length_code + lc`). What it found and was fixed: a parameter's
register reused for another value printed with the parameter's name,
32-bit values passed to 64-bit parameters sign-extended where the processor
zero-extends, `(uint64_t)(int16_t)x` for a zero extension, `&g + n`,
`(char*)p + i * 4 + 6` with the cast binding to `p` alone, a pointer
compared with the variable after an array rather than the array's end,
the carry of `neg`, `""` at a string's end, stack probes, noreturn
callees; later (Lua: clang 84% -> 97% agree, gcc 93% -> 96%) a number
plus a typed pointer written number first (`((int64_t)idx << 4) +
ci->func` steps 16 elements per index in C), a `double` parameter given
a constant's bits (`lua_pushnumber(L, 0x400921fb54442d18)`), negative
32-bit constants written unsigned in signed comparisons and sums
(`idx >= 0xfff0b9d9`), a zero-extended value negated in 32 bits, an
unsigned shift of a variable declared signed, and a 32-bit number
compared in 64-bit code taken for an address (`nCcalls < (char*)&rethook
+ 80` for `nCcalls < 0x10000`), a function that calls itself last with
nothing after the call taken to return.

x86-64 ELF binaries (gcc and clang builds), x86-64 PE binaries
(MinGW's: their COFF objects placed and relocated, the Windows x64
convention, the binary loaded where it was linked) and AArch64 ELF
binaries (Unicorn's ARM64, AAPCS64, the AArch64 relocations); the
[corpus](#how-close-it-gets) runs it on its programs: of the functions
run, 99.3% agree (corpus 37: 13,232 functions with a verdict, 97.8-100%
per program); without symbols or debug information (`--stripped`),
99.3%. MinGW's Lua: 97.9% of 706, SQLite 99.2% of 1,313; AArch64 Lua
99.5% of 653. Each run starts
from the binary as loaded (its data, read-only data too, the whole stack
and the heap), so a verdict doesn't depend on the functions run before.
(Corpus 30 also changed what difftest counts: a callback read from a
buffer's random bytes was run as code, differently on each side; now it
stands in for a callee. Some of the rise from 96.8% is that.)

### Shown the same, with a solver

Running both on chosen inputs can miss the one input that tells them
apart (a constant off by one, signed against unsigned). `db same` asks an
SMT solver instead: both functions are lifted as the emulator lifts them
(machine code to the IR, nothing simplified away) and run symbolically,
their registers, flags and memory expressions of the same inputs, along
every path (a loop's body at most `--rounds` times, 16 by default); the
solver is asked for inputs that make the two results, or the memory they
leave outside their stack frames, differ.

```
$ kire db demo.db same same-O0 div100 div100 --in same-O2
same: div100 and div100 give the same for every input (their 32-bit results and the memory they leave outside their stack frames)
  1 and 1 paths; z3 in 0.04 s
$ kire db demo.db same same-O2 div100 udiv100
differ: div100 and udiv100 give different results (their 32-bit results and the memory they leave outside their stack frames)
  for edi=0xc0ca597c: div100 returns 0xff5e2efa, udiv100 0x1ed8b22
  1 and 1 paths; z3 in 0.06 s
```

(`same-O0` and `same-O2` are `tests/fixtures/src/decompile/same.c` built
at -O0 and -O2; the first `div100` divides, the second multiplies by a
magic number and shifts.) Constants are worked out as it goes, so a loop
whose counter is known (`for (i = 0; i < 8; i++)`, at -O0 on the stack
too) is one path; the binary's read-only data the code refers to (a
table of constants) is what the file holds.

None found: the same, proven, for code without loops, and for loops run
at most so many rounds (said so). One found: the arguments that show it,
and what each returned. The result is compared at its prototype's width
(an `int`'s 32 bits of rax; `--width` to choose, 0 for memory only), the
memory byte by byte outside the frames. Taken as given: the arguments
don't point into the functions' own stack frames, and a call (by its
name, with the same argument registers and memory outside the frame)
gives the same result and changes memory the same way on both sides; the
two must take their arguments the same way (the same architecture and
convention: two builds of a function, a function and its recompiled
code). Floating point isn't compared yet (a float result: memory only).

The query is SMT-LIB 2 (bit-vectors, an array for memory, uninterpreted
functions for calls), run by the first solver found here: `z3`, `cvc5`,
or Python's `z3` module (`pip install z3-solver`); `--solver CMD` for
another, `--smt FILE` to write it (alone: without running one). Nothing
is linked into Kire for it.

### Tasks from the binary alone

The measures above compare decompiled code with source. `tools/realworld`
tests what a person does with it instead: work out a program's file
format from its machine code and write a parser for it. A generator
writes a test program from a seed that picks the details, builds it, has
it write sample files, and seals the spec, the source and what each
sample holds; the analysis sees only the program and the samples.

```
python3 tools/realworld/container_gen.py 7101         # tools/realworld/out/container-7101/
python3 tools/realworld/score.py tools/realworld/out/container-7101 parse.py
```

`container_gen.py` makes a program that packs files into a chunked
container (RIFF/PNG-like): the seed picks the magic, byte order, the
header's fields and their order, a chunk's length as 32 bits or a
variable-length integer, where its CRC-32 goes, the flag bit for a
run-length compression, an XOR key, the tags. `score.py` runs the parser
(`python3 parse.py SAMPLE`, printing the version, flags, count and each
file's name, size and SHA-256) on every sample and counts the fields it
gets right. `tools/realworld/parsers/` has the parsers written so far,
each from Kire's decompiled code alone.

`compress_gen.py SEED` (into `tools/realworld/out/compress-SEED/`) makes
a program that packs one file with a compression of its own: LZSS with
flag bytes, LZ77 written bit by bit, or LZ77 with canonical Huffman
codes; the seed picks the scheme, window and match sizes, how distances
are stored, the bit and byte order, the header's layout and a checksum.
The same `score.py` scores its parsers (the file unpacked: its name,
size and SHA-256).

`pagedb_gen.py SEED` (into `tools/realworld/out/pagedb-SEED/`) makes a
small paged database engine like Jet: `prog c DB INPUT` builds a
database from a text file of tables and rows, `prog d DB` reads it back
through each table's B-tree index. The seed picks the page size, byte
order, header layout, page checksum, row layout (null bitmap, text
lengths, overflow pages for long text), how deleted rows are marked, and
whether pages are encrypted with a key from a password kept masked in
the header. A parser prints every table's name, columns and rows in the
index's order; `score.py` counts the rows it gets right.
