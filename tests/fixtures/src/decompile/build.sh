#!/bin/sh
# Builds tests/fixtures/decompile from loops.c:
#   loops-O0, loops-O2  x86-64 ELF (gcc), without debug information
#   loops.exe           x86-64 PE (clang, MSVC ABI, Win64 calling convention)
#   loops32.exe         x86 PE (cdecl, arguments on the stack)
#   loops-arm64         AArch64 ELF (clang, without a C library)
# from structs.c (declarations, prototypes and variable types):
#   structs-O2          x86-64 ELF (gcc), symbols but no debug information
#   structs-O0g         x86-64 ELF (gcc -O0 -g): struct types from DWARF
# from bytes.c (a result of which only a byte means something):
#   bytes-stripped      x86-64 ELF (clang -O2), stripped
# from consts.c (known constants: a CRC-32 table, the base64 alphabet,
# SHA-256's initial values):
#   consts-stripped     x86-64 ELF (gcc -O2), stripped
# from consts2.c (known constants added in change 701: MurmurHash3's
# numbers, Keccak's round constants as a table, SM3's initial values):
#   consts2-stripped    x86-64 ELF (gcc -O2), stripped
# from consts-end.s (a loop's end pointer where AES's inverse S-box
# starts, change 702):
#   consts-end-stripped x86-64 ELF (gcc -nostdlib -static-pie), stripped
# from table0.c (a table of bytes starting with 0 right after text; a
# tail call through a pointer):
#   table0-stripped     x86-64 ELF (gcc -O2), stripped
# from ptrname.c (a struct whose first member points at its name):
#   ptrname-stripped    x86-64 ELF (gcc -O2), stripped
# from overlap.c (a member written inside a struct on the stack moved 16
# bytes at a time):
#   overlap-stripped    x86-64 ELF (gcc -O2), stripped
# from strtab.c (a table of 3-byte strings indexed):
#   strtab-stripped     x86-64 ELF (gcc -O2), stripped
# from fpreg.c (rbp a register like any other holding a stack address):
#   fpreg-Os            x86-64 ELF (gcc -Os), symbols (copy_list)
#   fpreg-O2            x86-64 ELF (gcc -O2), symbols (pick)
# from longsum.c (a sum of fifty loads in one statement: the decompiler
# took time growing threefold with each term working out its type):
#   longsum             x86-64 ELF (gcc -O2 -g)
# from vaprobe.c (a variadic function starting `push rax; pop rax`,
# called with `xor eax, eax`: no vector registers passed):
#   vaprobe             x86-64 ELF (gcc -O2), symbols, no debug information
#   vaprobe-arm64       AArch64 ELF (aarch64-linux-gnu-gcc -O2): the entry
#                       saves q0-q7 for va_arg, with no count of them
# from vafmt.c (a variadic call given a printf format: as many arguments as
# its conversions take, one left in its register as it came in too):
#   vafmt               x86-64 ELF (gcc -O2), symbols, no debug information
# from guardcopy.c (a loop over a copy of a parameter behind a test of the
# parameter: `while` again):
#   guardcopy           x86-64 ELF (gcc -O2 -g)
# from fnslot.c (a function pointer variable first given a function's
# address, set elsewhere: the test of it and the call through it kept):
#   fnslot              x86-64 ELF (gcc -O2, PIE), symbols, no debug information
# from passon.c (a function jumping on through a pointer with what came in:
# its callers say how many arguments it takes):
#   passon              x86-64 ELF (gcc -O2), symbols, no debug information
# from runa64.c (for the emulator: the C library through the PLT, doubles,
# loops gcc makes vector code of) and sysa64.c (Linux called with `svc`, no
# C library):
#   runa64, runa64-O3   AArch64 ELF (aarch64-linux-gnu-gcc -O2, -O3)
#   sysa64              AArch64 ELF (clang, static, without a C library)
# from vecops.c (more vector code for the emulator):
#   vecops-arm64        AArch64 ELF (aarch64-linux-gnu-gcc -O3)
#   vecops-x64          x86-64 ELF (gcc -O3: SSE2 vector code)
#   vecops-clang        x86-64 ELF (clang -O2)
# from sseints.c (x86's packed integer instructions through intrinsics,
# each beside the same computed element by element):
#   sseints             x86-64 ELF (gcc -O2 -msse4.1, debug information)
#   sseints-clang       x86-64 ELF (clang -O2 -msse4.1, debug information)
#   sseints-arm64       AArch64 ELF (-DPLAIN_ONLY: the scalar code alone,
#                       what the x86 builds print)
# from sysa32.c (32-bit ARM calling Linux with `svc`, a 64-bit result):
#   sysa32, sysa32t     32-bit ARM ELF, ARM and Thumb code (static, without a
#                       C library, debug information)
# from cfgglobal.c (globals of a struct type, for the types view):
#   cfgglobal           x86-64 ELF (gcc -O1, debug information)
# from u64ascii.c (bzip2's uInt64_toAscii):
#   u64ascii            x86-64 ELF (clang -O2, debug information)
# from vaa64.c (vprintf given a va_list) and winarm64.c (Windows on ARM):
#   vaa64               AArch64 ELF (aarch64-linux-gnu-gcc -O2)
#   winarm64.exe        AArch64 PE (clang for aarch64-pc-windows-msvc, import
#                       libraries from winarm64-kernel32.def, winarm64-msvcrt.def)
# from maca64.c (macOS on AArch64):
#   maca64              AArch64 Mach-O (clang for arm64-apple-macos11, ld64.lld
#                       against maca64-libSystem.tbd)
# from callpops32.s (32-bit Windows calls whose arguments the caller pops
# later, one `add esp` for several; a save past an early return; paths
# that push the arguments and meet at one call; a wrapper of Sleep, a
# struct by value):
#   callpops32.exe      x86 PE (clang -c, lld-link)
# from walk.c (pointers on the stack walked by a pointer):
#   walk-stripped       x86-64 ELF (gcc -O2), stripped
# from tailptr.c (an exported function jumping on through a pointer):
#   libtailptr.so       x86-64 ELF shared library (gcc -O2), stripped
# from pushint.c (an `int` in the slot `push rax` makes):
#   pushint-stripped    x86-64 ELF (clang -O2), stripped
# from keep.c (a double kept in d8 across a call that saves d8 itself):
#   keep-arm64          AArch64 ELF (aarch64-linux-gnu-gcc -O2 -fno-ipa-ra,
#                       no C library)
# from vla.c (variable-length arrays under stack clash protection):
#   vla                 x86-64 ELF (gcc -O2 -g -fstack-clash-protection)
# from jtcold.c and jtcold-stubs.c (a jump table whose impossible cases
# are in the function's cold part, `classify.cold`):
#   jtcold              x86-64 ELF (gcc -O2), symbols
# from winptr.c and winptr-stubs.c (Win64: a fifth argument set to 0 in
# the caller's own stack argument slot before a jump to the callee; rbp a
# pointer to a local that later points into a list, not a frame pointer):
#   winptr.exe          x86-64 PE (MinGW-w64 gcc -O2), symbols
# from structval.c (a 16-byte struct passed and returned by value):
#   structval           x86-64 ELF (gcc -O2 -g)
#   structval-arm64     AArch64 ELF (aarch64-linux-gnu-gcc -O2 -g)
# from quot.c (a 64-bit quotient narrowed to int and divided again):
#   quot-stripped       x86-64 ELF (gcc -O2), stripped
# from allocs.c (the program's own allocators, found by what they do):
#   allocs              x86-64 ELF (gcc -O2), symbols but no debug information
# from tailvoid.c (a jump to `free` on one path, through a hook on the
# other, and a caller reading a result it doesn't give; change 705):
#   tailvoid-stripped   x86-64 ELF (gcc -O2), stripped
# from storeleft.c (a word computed and stored last, left in eax, in a
# function called only through a pointer; change 708):
#   storeleft-stripped  x86-64 ELF (gcc -O2), stripped
# from passdrop.c (a result ten calls drop, passed on only by a function in
# a table handed out; change 707):
#   passdrop-stripped   x86-64 ELF (gcc -O2), stripped
# from baseleft.s (a pointer left in rax, read through, at a return, in a
# function called only through a pointer; change 706):
#   baseleft-stripped   x86-64 ELF (gcc -nostdlib -static-pie), stripped
# from voidcb.c (functions of one field of a table of structs, all void,
# called through what a hash lookup returns; change 704):
#   voidcb-stripped     x86-64 ELF (gcc -O2), stripped
# from datatab.c (functions of one field of a table of records in the data,
# all void, the table stepped through by a loop inlined in main; change 880):
#   datatab-stripped    x86-64 ELF (gcc -O2), stripped
#   datatab-arm32       32-bit ARM PIE (arm-linux-gnueabihf-gcc -O2), stripped:
#                       its data's pointers RELATIVE relocations of a REL
#                       table, the addend at the place (change 885)
# from tabbe.c (the same table passed with its length; change 887):
#   tabbe-mips-be       big-endian MIPS (mips-linux-gnu-gcc -O2), stripped
# from getf.c (a call through the GOT after a return that comes back;
# change 893):
#   getf-mips           big-endian MIPS (mips-linux-gnu-gcc -O2 -no-pie), stripped
# from mtables.c (functions only stored in method tables: a table registered
# by its address and kept in a global list, an array of structs passed with
# its length):
#   mtables-stripped    x86-64 ELF (gcc -O2), stripped
# from callbacks.c (functions passed to qsort, signal, atexit and
# pthread_create, and kept in a table):
#   callbacks           x86-64 ELF (gcc -O2), stripped
# from win32.c:
#   win32.exe           x86 PE (MinGW-w64 gcc -O2: stdcall APIs, segment
#                       registers, wide strings)
# from loops2.c (loops that go round from more than one place, paths that
# each end in the loop's test, a search whose ways out meet again, a search
# of each entry's name, two loops one after the other):
#   loops2              x86-64 ELF (gcc -O2)
# from regs32.c (arguments in registers: regparm, fastcall, thiscall):
#   regs32              x86 ELF (gcc -m32 -O2 -g, no C library)
#   regs32-stripped     the same, stripped
# and from virt32.cpp (C++ classes without RTTI, virtual calls):
#   virt32.exe          x86 PE (clang, MSVC ABI, -fno-rtti; operator new and
#                       delete from msvcrt.dll, import library from virt32.def)
# and from pushes32.c (not built here: MSVC x86, cl /O2 /GS-, through
# tools/compile-mcp):
#   pushes32.exe        x86 PE (an outer call's arguments pushed around an
#                       inner call's)
# from arith.c (constants and arithmetic C reads differently from the
# machine code: a double passed as its bits, negative numbers compared
# signed, a number plus a typed pointer, a zero-extended value negated in
# 64 bits, an unsigned shift of a signed variable, a 16-bit value compared
# signed, a function that ends calling itself, never returning, a table of
# structs that starts like text, a table indexed with a char, a member of
# an element whose index is scaled before the pointer is added, a clone of
# GCC's without its pointer parameter, a signed parameter shifted
# logically, two pointers subtracted at 32 bits, rotates at 16 and 32
# bits, a 32-bit member widened, a quotient of an unsigned-only constant
# compared signed):
#   arith               x86-64 ELF (gcc -O2 -g)
# from dupnames-a.c and dupnames-b.c (two static functions of one name):
#   dupnames            x86-64 ELF (gcc -O2)
# from floats.c (doubles without a prototype):
#   floats-stripped     x86-64 ELF (gcc -O2, stack protector, stripped)
# from libret.c (a library function's result returned after a check):
#   libret-stripped     x86-64 ELF (gcc -O2, stripped)
# from fnptrs.c (calls through a function pointer parameter and a global
# one, a variable initialized to an address, the end of a stack array, a
# call made before a test the compiler moved first, a struct on the stack
# a callee gets the address of):
#   fnptrs              x86-64 ELF (gcc -O2 -g)
#   fnptrs-stripped     the same, stripped
# from objects.c (a struct on the stack a callee fills in, read after; a
# struct zeroed 16 bytes at a time before a pointer to it is returned; a
# count from a sum shifted arithmetically; a struct on the stack written
# through a pointer to it kept in a register):
#   objects-stripped    x86-64 ELF (gcc -O2, stripped)
# from deadargs.c (a call to a function clang dropped a parameter from,
# made after another call):
#   deadargs            x86-64 ELF (clang -O2 -g)
# from casts.c (an 8-bit sum shifted with its sign; an array on the stack
# zeroed sixteen bytes at a time, then indexed; all ones made in a vector
# register; a variable-length array; a 32-bit count widened, then
# scaled; a parameter clang dropped; one of two pointers stepped by bytes):
#   casts               x86-64 ELF (clang -O2 -g)
# from diff.c (two versions of one program for `db diff`: one function
# changed, one gone, one new):
#   diff-v1             x86-64 ELF (gcc -O2 -g)
#   diff-v2             the second version (gcc -O2 -DV2, stripped)
# from ipara.c (values kept in r9-r11 across a call to a local function
# that copies with rep movsq, GCC's -fipa-ra):
#   ipara               x86-64 ELF (gcc -O2 -g)
# from errnos.c (errno and results compared with constants):
#   errnos              x86-64 ELF (gcc -O2)
# from statglobal.c (a global filled in by stat, its members passed to
# fchmod and fchown):
#   statglobal          x86-64 ELF (gcc -O2), symbols, no debug information
# from copies.c (a copy of a named variable kept in another register across
# a call; text whose fields are separated by control characters; a
# parameter passed on to a function that passes it to the C library; a
# struct's fields passed to write and close):
#   copies-stripped     x86-64 ELF (gcc -O2, stripped)
# from ctype.c (glibc's <ctype.h> macros, reading tables through
# __ctype_b_loc() and __ctype_tolower_loc(); a pointer returned through a
# choice of two):
#   ctype-stripped      x86-64 ELF (gcc -O2, stripped)
# from flags.c (flags read away from their compare: two conditional moves,
# the same compare on every path to a test, overflow checks):
#   flags               x86-64 ELF (gcc -O2)
# from ssa.c (values across the paths of a function: one constant on both
# arms, an accumulator nothing reads):
#   ssa-O0              x86-64 ELF (gcc -O0)
# from jumpfar.s (switches whose bound check is far before their jump, as
# gcc lays out Lua's luaK_dischargevars, or in a branch to the table's code
# from elsewhere, BusyBox's arith_apply):
#   jumpfar             x86-64 ELF (gcc -nostdlib -static)
# from shared.s (code gcc shares between paths: a loop entered from a test
# after it, a call jumped to from two places, BusyBox's skip_whitespace and
# bzip2's BZ2_blockSort by hand; a switch in a loop whose cases meet where
# a test before it goes too, one leaving for a short return; a jump
# table's address worked out into its index's register):
#   shared              x86-64 ELF (gcc -nostdlib -static)
# from adler.c (Adler-32's remainders by 65521 of a sum, in a function
# whose registers also hold pointers; Fletcher-16's by 255, the sum kept
# in a copy while its register gets the quotient):
#   adler               x86-64 ELF object (gcc -O2 -c)
# from tailpush.s (a jump to a function nothing calls, which saves
# registers of its own: a tail call; a compare whose flags a `rep movsb`
# leaves alone, read after it):
#   tailpush            x86-64 ELF (gcc -nostdlib -static -s)
# from regstruct32.s (a 32-bit function taking ecx and edx, edx's value
# filled into a stack struct whose address is passed on):
#   regstruct32         i386 ELF (gcc -m32 -nostdlib -static -no-pie)
# from bytereg32.s (a 32-bit function taking a character in dl, called
# with `mov dl, 0x20` while edx held something else):
#   bytereg32           i386 ELF (gcc -m32 -nostdlib -static -no-pie)
# from subchain32.s (a result kept in a copy, tested, then stepped down a
# chain of subtractions):
#   subchain32          i386 ELF (gcc -m32 -nostdlib -static -no-pie)
# from borland32.s (Borland's 32-bit start-up: main from the module table
# the entry point pushes; main's frame made with `enter`, a buffer read
# with a size and a counter just after it):
#   borland32           i386 ELF (gcc -m32 -nostdlib -static -no-pie)
# from pops32.s (a 32-bit call whose two arguments the caller pops into
# registers, as GCC 4 does: `pop ecx; pop ebx`):
#   pops32              i386 ELF (gcc -m32 -nostdlib -static)
# from x87.c (32-bit x87 floating point: compares read with fnstsw ax, a
# cast to int switching the rounding to truncation):
#   x87                 i386 ELF (gcc -m32 -mfpmath=387 -nostdlib)
# from x87b.c and x87b-stubs.c (the x87 stack across sqrt's errno call,
# which stores what the stack holds around it; a compare whose operands
# are popped before its status word is tested; float constants widened;
# .rodata then marked writable, as AROS's toolchain leaves it):
#   x87b                i386 ELF (gcc -m32 -mfpmath=387 -nostdlib, objcopy)
# from fieldpath.c (a struct reached only through a field of another):
#   fieldpath           x86-64 ELF (gcc -O2, symbols)
# from argchain.c (an argument passed down through three functions'
# parameters to the call it ends in):
#   argchain            x86-64 ELF (gcc -O2 -fno-inline, symbols)
# from names.c (parameters and variables named without debug information,
# changes 932-934):
#   names               x86-64 ELF (gcc -O2 -fno-inline, symbols)
# from libstub.s (an AROS program's library stub by hand: a jump through
# arosc.library's base, the epilogue after it never run):
#   libstub             i386 ELF (gcc -m32 -nostdlib -static)
# for running functions with their libraries: libscale.c and withlib.c (a
# program and its own shared library, found beside it), the same for
# Windows (scale-dll.c, withlib-pe.c: a DLL), syscalls.s (Linux system
# calls made by hand), vaprint.c (printing through a va_list):
#   libscale.so         x86-64 ELF shared library (gcc -O2 -fPIC -shared)
#   withlib             x86-64 ELF (gcc -O2, -lscale, rpath $ORIGIN)
#   scale.dll           x86-64 PE DLL (x86_64-w64-mingw32-gcc -O2 -shared)
#   withlib.exe         x86-64 PE (x86_64-w64-mingw32-gcc -O2, scale.dll)
#   syscalls            x86-64 ELF (gcc -nostdlib -static)
#   vaprint             x86-64 ELF (gcc -O2)
# from retcopy.c (a switch whose cases return their own values, joined
# by the compiler at one return; one whose unnamed values return what its
# end does):
#   retcopy             x86-64 ELF (clang -O2, symbols)
# from voidret.c and voidret-main.c (functions defined void that set eax,
# called as returning int):
#   voidret             x86-64 ELF (gcc -O2 -g)
# from homeslot.s (MSVC's code, from its listing, for a local in the
# caller's home space whose address a call writes through):
#   homeslot.exe        x86-64 PE (clang -c, lld-link)
# and from inherit.cpp (a base class and two derived ones):
#   inherit             x86-64 ELF (g++ -O2 -fno-rtti, stripped)
#   inherit-rtti        x86-64 ELF (g++ -O2, with RTTI, stripped)
#   inherit-g           x86-64 ELF (g++ -O2 -g -fno-rtti: the classes in the
#                       debug information, their vtables found by symbol)
# from fpa64.c (AArch64's fccmp, scvtf d, d and the rounding conversions;
# item 7, change 946):
#   fpa64               AArch64 ELF (clang -O2, lld, glibc's crt files)
# from tlsa64.c and libtv.c (the thread pointer, `mrs x, tpidr_el0`; a
# thread-local of a library read through its GOT slot, R_AARCH64_TLS_TPREL64;
# a 32-bit variable widened by `ubfiz`; item 7, change 947):
#   tlsa64, libtv.so    AArch64 ELF (clang -O2, lld, glibc's crt files)
# from swloopa64.c (a switch in a loop, its table's address set by `adrp`
# and `add` before the loop; item 7, change 948):
#   swloopa64           AArch64 ELF (clang -O2, lld --no-relax, which keeps
#                       the `adrp`)
# from trapa64.c (`__builtin_trap()`, clang's `brk #1`; item 7, change 949):
#   trapa64             AArch64 ELF (clang -O2, lld, glibc's crt files)
# from deinta64.c (interleaved loads and stores, `ld2`, `ld4`, `st2`, of
# clang's vectorized loops; item 7, change 950):
#   deinta64            AArch64 ELF (clang -O2, lld, glibc's crt files)
# from voidstep.c (a pointer at a member that is a union with no name,
# declared `void*`, stepped by bytes; item 7, change 951):
#   voidstep            x86-64 ELF (gcc -O2 -g)
# from walkcount.c (an array on the stack walked by a pointer in a loop
# another counts; change 973):
#   walkcount           x86-64 ELF (gcc -O2)
# from runcause.c, runcause2.c, runcause-arm.s and runcause-a64.s (change
# 976: functions that ran differently, by cause):
#   runcause            x86-64 ELF (gcc -O2 -g)
#   runcause2           x86-64 ELF (clang -O2 -g)
#   runcause-arm        32-bit ARM ELF (zig cc, `pip install ziglang`)
#   runcause-a64        AArch64 ELF (the same)
# from batch977.c (change 977: what the batch at 976 found):
#   batch977            x86-64 ELF (gcc -O2 -g)
#   batch977-clang      x86-64 ELF (clang -O2 -g)
# from flagcopies.c (changes 984 to 986: several bit fields at once, a
# callback's `void *`, flags read once):
#   flagcopies          x86-64 ELF (gcc -O2 -g)
#   flagcopies-clang    x86-64 ELF (clang -O2 -g)
# from vartypes.c (changes 989 and 990: variables typed by what they are given):
#   vartypes            x86-64 ELF (gcc -O2 -g)
#   vartypes-clang      x86-64 ELF (clang -O2 -g)
# from rows.c (change 995: tables of structs walked and indexed):
#   rows                x86-64 ELF (gcc -O2 -g)
#   rows-clang          x86-64 ELF (clang -O2 -g)
# from slots.c (change 1000: values kept on the stack in turn):
#   slots               x86-64 ELF (gcc -O2 -g)
#   slots-clang         x86-64 ELF (clang -O2 -g)
# from members.c (change 982: sixteen bytes stored over several members):
#   members             x86-64 ELF (gcc -O2 -g)
#   members-clang       x86-64 ELF (clang -O2 -g)
# from unions.c (change 981: members that are unions without a name):
#   unions              x86-64 ELF (gcc -O2 -g)
#   unions-clang        x86-64 ELF (clang -O2 -g)
# from bitfields.c (change 980: bit fields by name):
#   bitfields           x86-64 ELF (gcc -O2 -g)
#   bitfields-clang     x86-64 ELF (clang -O2 -g)
#   bitfields-a64       AArch64 ELF (zig cc -O2 -g)
# from regvars.c (change 979: variables debug information has in registers):
#   regvars             x86-64 ELF (gcc -O2 -g)
#   regvars-a64         AArch64 ELF (zig cc -O2 -g)
# from sameglobals.c, sameglobals2.c, sameglobals3.c (change 978: a struct
# of one name in each file):
#   sameglobals         x86-64 ELF (gcc -O2 -g)
# from functypes.c (change 976: types declared inside functions):
#   functypes           x86-64 ELF (gcc -O2 -g)
# from narrowidx.c (change 972: byte arithmetic as an index, a value read
# several times by one statement, arrays of arrays, a dropped parameter):
#   narrowidx           x86-64 ELF (clang -O2 -g)
# from stackarr.c (stack arrays read with an index: through an address a few
# elements below one, and two of an inlined function's; item 7, change 952):
#   stackarr            x86-64 ELF (clang -O2 -g)
#   stackarra64         AArch64 ELF (clang -O2 -g, lld, glibc's crt files;
#                       its variables at `DW_OP_breg31 WSP+n`, change 952)
# from poola64.s (constants in a literal pool after a function's code, as
# MSVC keeps them for ARM64; item 7, change 954):
#   poola64             AArch64 ELF (clang's assembler, lld, glibc's crt files)
set -e
cd "$(dirname "$0")"
out=../../decompile
find "$out" -mindepth 1 ! -name pushes32.exe -delete 2>/dev/null || true
gcc -O2 -s -fno-stack-protector -fcf-protection=none table0.c -o "$out/table0-stripped"
gcc -O2 -s -fno-stack-protector -fcf-protection=none ptrname.c -o "$out/ptrname-stripped"
gcc -O2 -s -fno-stack-protector -fcf-protection=none overlap.c -o "$out/overlap-stripped"
gcc -O2 -s -fno-stack-protector -fcf-protection=none strtab.c -o "$out/strtab-stripped"
gcc -O2 -s -fno-stack-protector -fcf-protection=none walk.c -o "$out/walk-stripped"
gcc -Os fpreg.c -o "$out/fpreg-Os"
gcc -O2 fpreg.c -o "$out/fpreg-O2"
gcc -O2 -g longsum.c -o "$out/longsum"
gcc -O2 vaprobe.c -o "$out/vaprobe"
aarch64-linux-gnu-gcc -O2 vaprobe.c -o "$out/vaprobe-arm64"
gcc -O2 vafmt.c -o "$out/vafmt"
gcc -O2 -g guardcopy.c -o "$out/guardcopy"
gcc -O2 -fno-stack-protector -fcf-protection=none fnslot.c -o "$out/fnslot"
gcc -O2 -fno-stack-protector -fcf-protection=none passon.c -o "$out/passon"
aarch64-linux-gnu-gcc -O2 runa64.c -o "$out/runa64"
aarch64-linux-gnu-gcc -O3 runa64.c -o "$out/runa64-O3"
clang --target=aarch64-linux-gnu -O2 -nostdlib -fuse-ld=lld -static sysa64.c -o "$out/sysa64"
aarch64-linux-gnu-gcc -O3 vecops.c -o "$out/vecops-arm64"
gcc -O3 vecops.c -o "$out/vecops-x64"
clang -O2 vecops.c -o "$out/vecops-clang"
gcc -g -O2 -fno-math-errno -msse4.1 sseints.c -o "$out/sseints"
clang -g -O2 -fno-math-errno -msse4.1 sseints.c -o "$out/sseints-clang"
aarch64-linux-gnu-gcc -O2 -fno-math-errno -DPLAIN_ONLY sseints.c -o "$out/sseints-arm64"
clang -g -O2 u64ascii.c -o "$out/u64ascii"
gcc -g -O1 cfgglobal.c -o "$out/cfgglobal"
arm-linux-gnueabihf-gcc -g -O2 -marm -nostdlib -static -fno-tree-loop-distribute-patterns sysa32.c -o "$out/sysa32"
arm-linux-gnueabihf-gcc -g -O2 -mthumb -nostdlib -static -fno-tree-loop-distribute-patterns sysa32.c -o "$out/sysa32t"
aarch64-linux-gnu-gcc -O2 vaa64.c -o "$out/vaa64"
mkdir -p build-winarm64
llvm-dlltool -m arm64 -d winarm64-kernel32.def -l build-winarm64/kernel32.lib
llvm-dlltool -m arm64 -d winarm64-msvcrt.def -l build-winarm64/msvcrt.lib
clang --target=aarch64-pc-windows-msvc -O2 -c winarm64.c -o build-winarm64/winarm64.obj
lld-link /nologo /nodefaultlib /entry:entry /subsystem:console build-winarm64/winarm64.obj \
    build-winarm64/kernel32.lib build-winarm64/msvcrt.lib /out:"$out/winarm64.exe"
rm -rf build-winarm64
clang --target=arm64-apple-macos11 -O2 -c maca64.c -o maca64.o
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -o "$out/maca64" maca64.o maca64-libSystem.tbd
rm -f maca64.o
gcc -O2 -shared -fPIC -s -fno-stack-protector -fcf-protection=none tailptr.c -o "$out/libtailptr.so"
aarch64-linux-gnu-gcc -O2 -fno-ipa-ra -nostdlib -static -e keep keep.c -o "$out/keep-arm64"
gcc -O2 -g -fstack-clash-protection -fno-stack-protector -fcf-protection=none vla.c -o "$out/vla"
gcc -O2 -g -fno-stack-protector -fcf-protection=none structval.c -o "$out/structval"
gcc -O2 -fno-stack-protector -fcf-protection=none jtcold.c jtcold-stubs.c -o "$out/jtcold"
x86_64-w64-mingw32-gcc -O2 winptr.c winptr-stubs.c -o "$out/winptr.exe"
gcc -O2 -s -fno-stack-protector -fcf-protection=none quot.c -o "$out/quot-stripped"
aarch64-linux-gnu-gcc -O2 -g -fno-stack-protector structval.c -o "$out/structval-arm64"
rm -rf build
mkdir -p "$out" build
gcc -O0 -fno-stack-protector loops.c -o "$out/loops-O0"
gcc -O2 -fno-stack-protector loops.c -o "$out/loops-O2"
gcc -O2 -fno-stack-protector structs.c -o "$out/structs-O2"
gcc -O0 -g -fno-stack-protector structs.c -o "$out/structs-O0g"
gcc -O2 -fno-stack-protector allocs.c -o "$out/allocs"
gcc -O2 -fno-stack-protector -s mtables.c -o "$out/mtables-stripped"
gcc -O2 -fno-stack-protector -s voidcb.c -o "$out/voidcb-stripped"
gcc -O2 -fno-stack-protector -s datatab.c -o "$out/datatab-stripped"
arm-linux-gnueabihf-gcc -O2 -fno-stack-protector -pie -fPIE -s datatab.c -o "$out/datatab-arm32"
mips-linux-gnu-gcc -O2 -fno-stack-protector -s tabbe.c -o "$out/tabbe-mips-be"
mips-linux-gnu-gcc -O2 -fno-stack-protector -no-pie -s getf.c -o "$out/getf-mips"
gcc -O2 -fno-stack-protector -s tailvoid.c -o "$out/tailvoid-stripped"
gcc -nostdlib -static-pie -s baseleft.s -o "$out/baseleft-stripped"
gcc -O2 -fno-stack-protector -s passdrop.c -o "$out/passdrop-stripped"
gcc -O2 -fno-stack-protector -s storeleft.c -o "$out/storeleft-stripped"
gcc -O2 -fno-stack-protector -s consts.c -o "$out/consts-stripped"
gcc -O2 -fno-stack-protector -s consts2.c -o "$out/consts2-stripped"
gcc -nostdlib -static-pie -s consts-end.s -o "$out/consts-end-stripped"
clang -O2 -s bytes.c -o "$out/bytes-stripped"
clang -O2 -s pushint.c -o "$out/pushint-stripped"
gcc -O2 -fcf-protection=none -s callbacks.c -o "$out/callbacks" -lpthread
for t in x86_64 i686; do
  clang --target=$t-pc-windows-msvc -O2 -fno-builtin -c loops.c -o build/loops-$t.obj
done
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry build/loops-x86_64.obj /out:"$out/loops.exe"
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/loops-i686.obj /out:"$out/loops32.exe"
clang --target=i686-pc-windows-msvc -c callpops32.s -o build/callpops32.obj
printf 'LIBRARY kernel32.dll\nEXPORTS\nSleep@4\n' > build/k32.def
llvm-dlltool -k -m i386 -d build/k32.def -l build/k32.lib
lld-link /nologo /nodefaultlib /subsystem:console /entry:start /safeseh:no /fixed build/callpops32.obj build/k32.lib /out:"$out/callpops32.exe"
clang --target=aarch64-linux-gnu -O2 -nostdlib -fuse-ld=lld -Wl,-e,main loops.c -o "$out/loops-arm64"
i686-w64-mingw32-gcc -O2 -fomit-frame-pointer -s win32.c -o "$out/win32.exe" -luser32
gcc -O2 -fno-stack-protector -fcf-protection=none loops2.c -o "$out/loops2"
gcc -O2 -g -fno-stack-protector -fcf-protection=none arith.c -o "$out/arith"
gcc -O2 -fno-stack-protector -fcf-protection=none dupnames-a.c dupnames-b.c -o "$out/dupnames"
gcc -O2 -fstack-protector-all -fcf-protection=none floats.c -o "$out/floats-stripped" -lm && strip "$out/floats-stripped"
gcc -O2 -fno-stack-protector -fcf-protection=none libret.c -o "$out/libret-stripped" && strip "$out/libret-stripped"
gcc -O2 -g -fno-stack-protector -fcf-protection=none fnptrs.c -o "$out/fnptrs"
strip -o "$out/fnptrs-stripped" "$out/fnptrs"
gcc -O2 -fno-stack-protector -fcf-protection=none objects.c -o build/objects && strip -o "$out/objects-stripped" build/objects
clang -O2 -g -fcf-protection=none deadargs.c -o "$out/deadargs"
clang -O2 -g -fno-stack-protector -fcf-protection=none casts.c -o "$out/casts"
gcc -O2 -g -fno-stack-protector -fcf-protection=none ipara.c -o "$out/ipara"
gcc -O2 -g -fcf-protection=none diff.c -o "$out/diff-v1"
gcc -O2 -DV2 -fcf-protection=none diff.c -o "$out/diff-v2" && strip "$out/diff-v2"
gcc -m32 -O2 -g -nostdlib -static -fno-pie -no-pie -fcf-protection=none regs32.c -o "$out/regs32"
strip -o "$out/regs32-stripped" "$out/regs32"
clang --target=i686-pc-windows-msvc -O2 -fno-rtti -fno-builtin -fno-exceptions -c virt32.cpp -o build/virt32.obj
llvm-lib /nologo /machine:x86 /def:virt32.def /out:build/msvcrt.lib
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry /safeseh:no build/virt32.obj build/msvcrt.lib /out:"$out/virt32.exe"
clang --target=x86_64-pc-windows-msvc -c homeslot.s -o build/homeslot.obj
lld-link /nologo /nodefaultlib /subsystem:console /entry:entry build/homeslot.obj /out:"$out/homeslot.exe"
gcc -O2 -fno-stack-protector -fcf-protection=none errnos.c -o "$out/errnos"
gcc -O2 -fno-stack-protector -fcf-protection=none -Wno-unused-result statglobal.c -o "$out/statglobal"
gcc -O2 -fno-stack-protector -fcf-protection=none copies.c -o "$out/copies-stripped" && strip "$out/copies-stripped"
gcc -O2 -fno-stack-protector -fcf-protection=none ctype.c -o "$out/ctype-stripped" && strip "$out/ctype-stripped"
gcc -O2 -fno-stack-protector -fcf-protection=none flags.c -o "$out/flags"
gcc -O0 -fno-stack-protector -fcf-protection=none ssa.c -o "$out/ssa-O0"
gcc -nostdlib -static -no-pie jumpfar.s -o "$out/jumpfar"
gcc -nostdlib -static -no-pie shared.s -o "$out/shared"
gcc -nostdlib -static -no-pie -s tailpush.s -o "$out/tailpush"
gcc -O2 -fno-stack-protector -fcf-protection=none -c adler.c -o "$out/adler"
gcc -O2 -shared -fPIC -fcf-protection=none methods.c -o "$out/methods.so"
g++ -O2 -shared -fPIC -fcf-protection=none nsfuncs.cpp -o "$out/nsfuncs.so"
gcc -O2 -g -fcf-protection=none enums.c -o "$out/enums"
g++ -O2 -no-pie -fno-devirtualize -fcf-protection=none globalobj.cpp -o "$out/globalobj" && strip "$out/globalobj"
gcc -m32 -c divzero.s -o "$out/divzero.o"
gcc -m32 -nostdlib -static pops32.s -o "$out/pops32"
gcc -m32 -nostdlib -static -no-pie borland32.s -o "$out/borland32"
gcc -m32 -nostdlib -static -no-pie regstruct32.s -o "$out/regstruct32"
gcc -m32 -nostdlib -static -no-pie bytereg32.s -o "$out/bytereg32"
gcc -m32 -nostdlib -static -no-pie subchain32.s -o "$out/subchain32"
gcc -m32 -O2 -mfpmath=387 -march=i386 -fno-pic -no-pie -fno-stack-protector -nostdlib \
  -Wl,-e,greater x87.c -o "$out/x87"
gcc -m32 -O2 -mfpmath=387 -march=i386 -fno-pic -no-pie -fno-stack-protector -nostdlib \
  -Wl,-e,spread x87b.c x87b-stubs.c -o "$out/x87b"
objcopy --set-section-flags .rodata=contents,alloc,load,data "$out/x87b"
gcc -O2 -fno-stack-protector -fcf-protection=none fieldpath.c -o "$out/fieldpath"
gcc -O2 -fno-stack-protector -fcf-protection=none -fno-inline -fno-ipa-sra -fno-ipa-cp \
  argchain.c -o "$out/argchain"
gcc -O2 -fno-stack-protector -fcf-protection=none -fno-inline -fno-ipa-sra -fno-ipa-cp \
  names.c -o "$out/names"
gcc -m32 -nostdlib -static -no-pie libstub.s -o "$out/libstub"
gcc -O2 -fPIC -shared -fno-stack-protector -fcf-protection=none libscale.c -o "$out/libscale.so"
gcc -O2 -fno-stack-protector -fcf-protection=none withlib.c -o "$out/withlib" -L"$out" -lscale \
  -Wl,-rpath,'$ORIGIN'
x86_64-w64-mingw32-gcc -O2 -g0 -shared scale-dll.c -o "$out/scale.dll" -Wl,-S,--out-implib,/tmp/libscale.a
x86_64-w64-mingw32-gcc -O2 -g0 withlib-pe.c -o "$out/withlib.exe" -L/tmp -lscale -Wl,-S
gcc -nostdlib -static -no-pie syscalls.s -o "$out/syscalls"
gcc -O2 vaprint.c -o "$out/vaprint"
clang -O2 -fno-stack-protector -fcf-protection=none retcopy.c -o "$out/retcopy"
gcc -O2 -g -fno-stack-protector -fcf-protection=none voidret.c voidret-main.c -o "$out/voidret"
gcc -O2 -g -fno-stack-protector -fcf-protection=none voidstep.c -o "$out/voidstep"
clang -O2 -g -fno-stack-protector -fcf-protection=none stackarr.c -o "$out/stackarr"
clang -O2 -g -fno-stack-protector -fcf-protection=none narrowidx.c -o "$out/narrowidx"
gcc -O2 -fno-stack-protector -fcf-protection=none walkcount.c -o "$out/walkcount"
g++ -O2 -fno-rtti -fcf-protection=none -s inherit.cpp -o "$out/inherit"
g++ -O2 -fcf-protection=none -s inherit.cpp -o "$out/inherit-rtti"
g++ -O2 -g -fno-rtti -fcf-protection=none inherit.cpp -o "$out/inherit-g"
x86_64-w64-mingw32-gcc -O2 -g0 -shared tailfmt-dll.c -o /tmp/tailfmt.dll -Wl,--out-implib,/tmp/libtailfmt.a
x86_64-w64-mingw32-gcc -O2 -g0 tailfmt.c -o "$out/tailfmt.exe" -L/tmp -ltailfmt -Wl,-S
rm -rf build
# derefs.c: `(*argv)->flags`, a row of a two-dimensional array (x86-64,
# with debug information; tests/fixtures/src/arm/build.sh makes its ARM
# build).
gcc -O2 -g -o "$out/derefs" derefs.c -lm
# freeops.c: a register read to make a bit only tested isn't an argument.
gcc -O2 -o "$out/freeops" freeops.c
# carrya64.c: adc/sbc after a compare (AArch64; run in the emulator).
aarch64-linux-gnu-gcc -O2 -o "$out/carrya64" carrya64.c
# veca64.c: crypto and saturating vector instructions (AArch64; run).
aarch64-linux-gnu-gcc -O2 -march=armv8-a+crypto -o "$out/veca64" veca64.c
# from same.c (functions to show alike, or not, with a solver: change 396):
gcc -O0 -g same.c -o "$out/same-O0"
gcc -O2 -g same.c -o "$out/same-O2"
aarch64-linux-gnu-gcc -O2 -g same.c -o "$out/same-arm64"
# samecall.c: the same with calls (change 591: calls in lockstep):
gcc -O0 -g samecall.c -o "$out/samecall-O0"
gcc -O2 -g samecall.c -o "$out/samecall-O2"
# from ipdo.c (BusyBox's ip_do: a pass-on that reads its second argument
# itself; change 398):
gcc -O2 ipdo.c -o "$out/ipdo"
# Calls through a pointer without debug information (change 401): clang's
# `call *r14` with rsi still holding the pointer called, rcx a value worked
# with (OpenSSL's OPENSSL_sk_pop_free).
clang -g -O2 ptrcall.c -o "$out/ptrcall"
strip --strip-debug "$out/ptrcall" -o "$out/ptrcall-nodebug"
rm "$out/ptrcall"
# Structs returned through memory the caller gives (change 403), with
# debug information.
gcc -O2 -g retmem.c -o "$out/retmem"
# ... and without it (change 404: found from the code).
strip --strip-debug "$out/retmem" -o "$out/retmem-nodebug"
# A struct returned through memory into a bigger struct of the caller's
# (change 407), without debug information.
gcc -O2 retmem2.c -o "$out/retmem2-nodebug"
strip --strip-debug "$out/retmem2-nodebug"
# Structs returned through memory passed on from one function to the next
# (change 408), without debug information.
gcc -O2 retmem3.c -o "$out/retmem3-nodebug"
strip --strip-debug "$out/retmem3-nodebug"
# A call through a pointer, not last, setting only the first argument
# register (change 409), without debug information.
clang -O2 ptrfree.c -o "$out/ptrfree-nodebug"
strip --strip-debug "$out/ptrfree-nodebug"
# An argument no callee reads, left unset by clang (change 409), without
# debug information.
clang -O2 unread.c -o "$out/unread-nodebug"
strip --strip-debug "$out/unread-nodebug"
# A function jumping on through a pointer with what came in, called with
# three arguments set and from a wrapper jumping on to it (change 410),
# without debug information.
clang -O2 passon2.c -o "$out/passon2-nodebug"
strip --strip-debug "$out/passon2-nodebug"
# A function whose last parameter its code never reads, called with it set
# (change 415), without debug information.
clang -O2 unusedp.c -o "$out/unusedp-nodebug"
strip --strip-debug "$out/unusedp-nodebug"
# Functions returning a 16-byte struct in two registers (change 427),
# without debug information.
gcc -O2 pairret.c -o "$out/pairret-nodebug"
strip --strip-debug "$out/pairret-nodebug"
# Globals named `catch` and `throw` in C (change 513): names in a unit
# that isn't C++.
gcc -O2 -fno-stack-protector -fcf-protection=none cwords.c -o "$out/cwords"
# A table of names and functions, stripped (change 520): names guessed
# from it.
gcc -O2 -fno-stack-protector -fcf-protection=none nametable.c -o "$out/nametable" && strip "$out/nametable"
# A chain of `adc`s ending in `sbb rax, rax` (change 722).
gcc -O2 -g -fno-stack-protector -fcf-protection=none adcchain.c -o "$out/adcchain"
# A table's names walked by a pointer (723; its rule taken out in 724).
gcc -O2 -g -fno-stack-protector -fcf-protection=none -fPIE -pie strobj.c -o "$out/strobj"
# 16 bytes read at once from where a short string starts (change 723).
gcc -O2 -g -fno-stack-protector -fcf-protection=none wideload.c -o "$out/wideload"
# Two pointer arguments stored at once from xmm0; an `_Atomic` member (change 728).
clang -O2 -g -fno-stack-protector -fcf-protection=none vecargs.c -o "$out/vecargs"
strip --strip-debug -o "$out/vecargs-nodebug" "$out/vecargs"
# A parameter passed on as it came to a call through a struct's function
# pointer, never read, which every caller sets (change 767).
gcc -O2 -fno-stack-protector -fcf-protection=none passcall.c -o "$out/passcall" && strip --strip-debug "$out/passcall"
# A variadic function's .constprop clone, a parameter listed again after the ... (change 729).
gcc -O2 -g -fno-stack-protector -fcf-protection=none vaclone.c -o "$out/vaclone"
# A function pointer type taking a pointer to an array, a struct's member (change 730).
gcc -O2 -g -fno-stack-protector -fcf-protection=none arrptr.c -o "$out/arrptr"
# A pointer compared with a struct's address read from its GOT slot (change 731).
clang -O2 -g -fPIE -pie -fno-stack-protector -fcf-protection=none ownslot.c ownslot2.c -o "$out/ownslot"
# A struct result through a function pointer, stored into its member (change 732).
clang -O2 -g -fno-stack-protector -fcf-protection=none structret.c -o "$out/structret"
# `floor` written out, shifts in place; MinGW's arguments (change 970).
gcc -O2 -g -fno-inline floorshift.c -lm -Wl,--build-id=none -o "$out/floorshift"
x86_64-w64-mingw32-gcc -O2 -g -fno-inline -nostdlib -e main mingwargs.c -o "$out/mingwargs.exe"
# Structs over 16 bytes passed on x86-64's stack (change 968).
gcc -O2 -g -fno-inline stackstruct.c -Wl,--build-id=none -o "$out/stackstruct"
# Variables pointing to a struct only declared (change 733): opaquevar2.c without -g.
clang -O2 -g -fno-stack-protector -fcf-protection=none -c opaquevar.c -o "$out/opaquevar.o"
clang -O2 -fno-stack-protector -fcf-protection=none -c opaquevar2.c -o "$out/opaquevar2.o"
clang "$out/opaquevar.o" "$out/opaquevar2.o" -o "$out/opaquevar"
rm -f "$out/opaquevar.o" "$out/opaquevar2.o"
# A parameter pointing to a struct with no name, an array of one (change 734).
gcc -O2 -g -fno-stack-protector -fcf-protection=none anonparam.c -o "$out/anonparam"
# An array of one struct with no name, both typedef names used (change 735).
gcc -O2 -g -fno-stack-protector -fcf-protection=none anontd.c -o "$out/anontd"
# A struct-returning function jumping on through a function pointer (change 736).
clang -O2 -g -fno-stack-protector -fcf-protection=none structtail.c -o "$out/structtail"
# Two variables of one struct spelled two ways (change 737): only bareuse_a.c and bareuse_b.c with -g.
clang -O2 -fno-stack-protector -fcf-protection=none -c bareuse.c -o "$out/bareuse.o"
clang -O2 -g -fno-stack-protector -fcf-protection=none -c bareuse_a.c -o "$out/bareuse_a.o"
clang -O2 -g -fno-stack-protector -fcf-protection=none -c bareuse_b.c -o "$out/bareuse_b.o"
clang -O2 -fno-stack-protector -fcf-protection=none -c bareuse_c.c -o "$out/bareuse_c.o"
clang "$out/bareuse.o" "$out/bareuse_a.o" "$out/bareuse_b.o" "$out/bareuse_c.o" -o "$out/bareuse"
rm -f "$out/bareuse.o" "$out/bareuse_a.o" "$out/bareuse_b.o" "$out/bareuse_c.o"
# Two source files, each with its own `struct var` (change 744): each
# function takes its own file's.
gcc -O2 -g -fno-stack-protector -fcf-protection=none twovar.c twovar2.c -o "$out/twovar"
# A struct of 8 bytes given in a register used as a number (change 746):
# its bits.
gcc -O2 -g -fno-stack-protector -fcf-protection=none structop.c -o "$out/structop"
# A variadic function with a parameter named `al` (change 747): the
# register its prologue tests is `al_r`.
gcc -O2 -g -fno-stack-protector -fcf-protection=none regparam.c -o "$out/regparam"
# Two files' `static` arrays of one name and different types (change
# 749): each function declares its own.
gcc -O2 -g -fno-stack-protector -fcf-protection=none twostatic.c twostatic2.c -o "$out/twostatic"
# Two programs with an `enum action` and a `struct action` (change 750):
# one project, each program's own.
gcc -O2 -g -fno-stack-protector -fcf-protection=none kinds_a.c -o "$out/kinds_a"
gcc -O2 -g -fno-stack-protector -fcf-protection=none kinds_b.c -o "$out/kinds_b"
# Shifts of 128 bits by a count in cl (change 751): C, not assembly.
gcc -O2 -g -fno-stack-protector -fcf-protection=none dshift.c -o "$out/dshift"
# glibc's `struct in6_addr` from the debug information (change 752): the
# code and its unit name the same members.
gcc -O2 -g -fno-stack-protector -fcf-protection=none in6.c -o "$out/in6"
# `mov al, ah; shl al, 2; or al, ah` (changes 753 and 754): the first
# byte write keeps ah.
gcc -O2 -g -fno-stack-protector -fcf-protection=none ahbits.c -o "$out/ahbits"
# A struct of one pointer used as the pointer (change 925): through its
# bits.
gcc -O2 -g -fno-stack-protector -fcf-protection=none structptr.c -o "$out/structptr"
# A local named as its type, as C++ allows (change 925): `Frame_2`.
g++ -O2 -g -fno-stack-protector -fcf-protection=none tname.cpp -o "$out/tname"
# A seventh argument in the slot `push rax` made, the slot read back after
# the call (change 784); stackargs.c's ARM build is arm/stackargs-arm.
clang -O2 -s stackargs.c -o "$out/stackargs-stripped"
# AArch64 by clang, linked by lld against the cross glibc's crt files and
# libc (fpa64.c, tlsa64.c need no headers).
L=/usr/aarch64-linux-gnu/lib
a64="clang --target=aarch64-linux-gnu -fuse-ld=lld -O2"
a64exe="-nostartfiles -nodefaultlibs -nostdinc $L/crt1.o $L/crti.o"
a64end="$L/libc.so.6 $L/libc_nonshared.a $L/crtn.o -Wl,--dynamic-linker=/lib/ld-linux-aarch64.so.1"
$a64 $a64exe fpa64.c $a64end -o "$out/fpa64"
$a64 -fPIC -shared -nostdlib -Wl,-soname,libtv.so libtv.c -o "$out/libtv.so"
$a64 $a64exe tlsa64.c $a64end "$out/libtv.so" -o "$out/tlsa64"
$a64 $a64exe swloopa64.c $a64end -Wl,--no-relax -o "$out/swloopa64"
$a64 $a64exe trapa64.c $a64end -o "$out/trapa64"
$a64 $a64exe deinta64.c $a64end -o "$out/deinta64"
$a64 -g $a64exe stackarr.c $a64end -o "$out/stackarra64"
clang --target=aarch64-linux-gnu -fuse-ld=lld -nostartfiles -nodefaultlibs $L/crt1.o $L/crti.o poola64.s $a64end -o "$out/poola64"
gcc -O2 -g -fno-stack-protector -fcf-protection=none runcause.c -o "$out/runcause" -lm
clang -O2 -g -fno-stack-protector runcause2.c -o "$out/runcause2"
gcc -O2 -g -fno-stack-protector functypes.c -o "$out/functypes"
gcc -O2 -g -fno-stack-protector -fcf-protection=none sameglobals.c sameglobals2.c sameglobals3.c -o "$out/sameglobals"
gcc -O2 -g -fno-stack-protector -fcf-protection=none regvars.c -o "$out/regvars"
python3 -m ziglang cc -target aarch64-linux-gnu -O2 -g -shared -nostdlib -fPIC regvars.c -o "$out/regvars-a64"
gcc -O2 -g -fno-stack-protector -fcf-protection=none bitfields.c -o "$out/bitfields"
clang -O2 -g -fno-stack-protector bitfields.c -o "$out/bitfields-clang"
python3 -m ziglang cc -target aarch64-linux-gnu -O2 -g -shared -nostdlib -fPIC bitfields.c -o "$out/bitfields-a64"
gcc -O2 -g -fno-stack-protector -fcf-protection=none flagcopies.c -o "$out/flagcopies"
clang -O2 -g -fno-stack-protector flagcopies.c -o "$out/flagcopies-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none vartypes.c -o "$out/vartypes"
clang -O2 -g -fno-stack-protector vartypes.c -o "$out/vartypes-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none rows.c -o "$out/rows"
clang -O2 -g -fno-stack-protector rows.c -o "$out/rows-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none slots.c -o "$out/slots"
clang -O2 -g -fno-stack-protector slots.c -o "$out/slots-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none members.c -o "$out/members"
clang -O2 -g -fno-stack-protector members.c -o "$out/members-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none unions.c -o "$out/unions"
clang -O2 -g -fno-stack-protector unions.c -o "$out/unions-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none batch977.c -o "$out/batch977"
clang -O2 -g -fno-stack-protector batch977.c -o "$out/batch977-clang"
gcc -O2 -g -fno-stack-protector -fcf-protection=none byvalue.c -o "$out/byvalue"
clang -O2 -g -fno-stack-protector byvalue.c -o "$out/byvalue-clang"
zig="python3 -m ziglang cc -O2 -g -fno-sanitize=all -fno-stack-protector -nostdlib -static -Wl,-e,main"
$zig -target arm-linux-gnueabihf -mcpu=cortex_a7 byvalue.c -o "$out/byvalue-arm"
$zig -target aarch64-linux-gnu byvalue.c -o "$out/byvalue-a64"
x86_64-w64-mingw32-gcc -O2 -g -w -nostdlib -Wl,-e,main -Wl,--defsym,__main=shifted byvalue.c -o "$out/byvalue-win64.exe"
# (The MSVC ABI's, with a PDB: change 1007.)
for a in i686:x86 x86_64:x64; do
    n="$out/byvalue-${a#*:}"
    clang --target=${a%:*}-pc-windows-msvc -msse2 -O2 -w -g -gcodeview -ffreestanding -c byvalue.c -o "$n.obj"
    lld-link /nologo /debug /pdbaltpath:%_PDB% /entry:main /subsystem:console /nodefaultlib /force:unresolved "$n.obj" /pdb:"$n.pdb" /out:"$n.exe"
    rm "$n.obj"
done
$zig -fno-vectorize -fno-unroll-loops -target arm-linux-gnueabihf -mcpu=cortex_a7 armops.c -o "$out/armops"
python3 -m ziglang cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -nostdlib -static runcause-arm.s -o "$out/runcause-arm"
python3 -m ziglang cc -target aarch64-linux-gnu -nostdlib -static runcause-a64.s -o "$out/runcause-a64"
# from cppunits.cpp (change 1010: C++ classes, references, operators and
# `noexcept`), and cppret.cpp (methods returning a class, for the MSVC
# ABI) and ehprolog.s (32-bit C++ frames set up by a shared prologue).
g++ -O2 -g -fno-stack-protector -fdebug-prefix-map="$PWD"=. cppunits.cpp -o "$out/cppunits-gcc"
clang++ -O2 -g -fdebug-prefix-map="$PWD"=. cppunits.cpp -o "$out/cppunits"
for a in i686:x86 x86_64:x64 aarch64:arm64; do
    n="cppret-${a#*:}"
    case $a in i686*) safeseh=/safeseh:no ;; *) safeseh= ;; esac
    clang --target=${a%:*}-pc-windows-msvc -O2 -g -gcodeview -gno-codeview-command-line -fno-exceptions -fdebug-compilation-dir=. -c cppret.cpp -o "$out/$n.obj"
    (cd "$out" && lld-link /nologo /nodefaultlib /debug /pdbaltpath:%_PDB% /entry:entry /subsystem:console /Brepro $safeseh $n.obj /pdb:$n.pdb /out:$n.exe && rm $n.obj)
done
printf 'LIBRARY VCRUNTIME140.dll\nEXPORTS\n__CxxFrameHandler3\n' > "$out/v.def"
llvm-dlltool -m i386 -d "$out/v.def" -l "$out/v.lib"
clang --target=i686-pc-windows-msvc -c ehprolog.s -o "$out/ehprolog.obj"
lld-link /nologo /nodefaultlib /entry:entry /subsystem:console /safeseh:no /Brepro "$out/ehprolog.obj" "$out/v.lib" /out:"$out/ehprolog.exe"
rm "$out/v.def" "$out/v.lib" "$out/ehprolog.obj"

# cppstd: from cppstd.cpp (change 1012: C++ with the standard library: a
# stream member, vectors of values and of pointers, a deque, a unique_ptr,
# a stringstream, a function's static object, an operator).
g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppstd.cpp -o "$out/cppstd"

# cppparts: from cppparts.cpp (change 1016: a function with its unlikely
# code in a part of its own, `app::code.cold`, small structs passed in
# registers, pointers to members, an anonymous namespace, a class's static
# member).
g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppparts.cpp -o "$out/cppparts"

# leftguard, leftguard-arm64: from leftguard.c (change 1016: a stack check
# that leaves its value where a result goes).
gcc -O2 -fstack-protector-strong -s leftguard.c -o "$out/leftguard"
/usr/bin/aarch64-linux-gnu-gcc -O2 -fstack-protector-strong -s leftguard.c -o "$out/leftguard-arm64"

# cppvirtual: from cppvirtual.cpp (change 1017: what a virtual call takes
# and gives), with debug information.
g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppvirtual.cpp -o "$out/cppvirtual"
/usr/bin/aarch64-linux-gnu-g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppvirtual.cpp -o "$out/cppvirtual-arm64"

# tagged-gcc, tagged-clang: from tagged.cpp (change 1018: a class one build
# describes and the other only declares, in one project).
g++ -O2 -g -fdebug-prefix-map="$PWD"=. tagged.cpp -o "$out/tagged-gcc"
clang++ -O2 -g -fdebug-prefix-map="$PWD"=. tagged.cpp -o "$out/tagged-clang"

# cppstrings: from cppstrings.cpp (change 1019: the standard library's code
# put inline), with debug information, gcc's and clang's.
g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppstrings.cpp -o "$out/cppstrings"
clang++ -O2 -g -fdebug-prefix-map="$PWD"=. cppstrings.cpp -o "$out/cppstrings-clang"
/usr/bin/aarch64-linux-gnu-g++ -O2 -g -fdebug-prefix-map="$PWD"=. cppstrings.cpp -o "$out/cppstrings-arm64"

# entryloop: from entryloop.c (change 1021), clang's for x86-64, stripped.
clang -O2 -s entryloop.c -o "$out/entryloop"

# catchgoto: from catchgoto.cpp (change 1022), clang's for x86-64, with
# debug information.
clang++ -O2 -g -fdebug-prefix-map="$PWD"=. catchgoto.cpp -o "$out/catchgoto"

# facelike: from facelike.c (changes 1028 to 1034), with debug
# information, for x86-64 and AArch64.
gcc -O2 -g -fdebug-prefix-map="$PWD"=. facelike.c -o "$out/facelike"
/usr/bin/aarch64-linux-gnu-gcc -O2 -g -fdebug-prefix-map="$PWD"=. facelike.c -o "$out/facelike-arm64"

# classret-arm64: from classret.cpp (changes 1031, 1035), with debug information.
/usr/bin/aarch64-linux-gnu-g++ -O2 -g -std=gnu++17 -fdebug-prefix-map="$PWD"=. classret.cpp -o "$out/classret-arm64"

# fixedgot-arm64: from fixedgot.c (change 1036), at a fixed address, its
# GOT kept.
clang --target=aarch64-linux-gnu -O2 -fPIC -c fixedgot.c -o /tmp/fixedgot.o
aarch64-linux-gnu-ld --no-relax /tmp/fixedgot.o -o "$out/fixedgot-arm64"

# flagsfrom.o, flagsfrom-a32.o: from flagsfrom.s and flagsfrom-a32.s
# (change 1037).
aarch64-linux-gnu-as flagsfrom.s -o "$out/flagsfrom.o"
clang --target=arm-linux-gnueabihf -c flagsfrom-a32.s -o "$out/flagsfrom-a32.o"

# rounds: from rounds.c (change 1038), stripped.
gcc -O2 -fstack-protector-strong -s rounds.c -o "$out/rounds"

# servekit, servekit-arm64: from servekit.c (changes 1039 and 1040), with
# debug information.
clang -O2 -g -fdebug-prefix-map="$PWD"=. servekit.c -lm -o "$out/servekit"
/usr/bin/aarch64-linux-gnu-gcc -O2 -g -fdebug-prefix-map="$PWD"=. servekit.c -lm -o "$out/servekit-arm64"

# tablesapart: from tablesapart.s and tablesapart-a64.s (change 1040).
gcc -shared -nostdlib tablesapart.s -o "$out/tablesapart.so"
aarch64-linux-gnu-as tablesapart-a64.s -o /tmp/tablesapart.o
aarch64-linux-gnu-ld -shared /tmp/tablesapart.o -o "$out/tablesapart-arm64.so"

# flagwords: from flagwords.c (change 1041), with debug information.
gcc -O2 -g -fdebug-prefix-map="$PWD"=. flagwords.c -o "$out/flagwords"
