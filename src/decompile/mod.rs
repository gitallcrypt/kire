//! A decompiler: machine code to pseudo-C.
//!
//! The function's code is followed from its start through every branch
//! (`x86::discover`), each instruction is lifted to statements over
//! expression trees (`ir`), and passes make that readable:
//!
//! - `passes::stack`: the stack pointer is tracked, stack slots become
//!   variables (`var_18`), the frame setup goes away;
//! - `passes::saved_registers`: callee-saved registers pushed on entry and
//!   popped before returning are listed instead of shown;
//! - `passes::call_args`, `params`, `returns`: the calling convention
//!   (System V, Win64, cdecl) gives the arguments of calls, the
//!   parameters and the return value;
//! - `passes::propagate`: values are substituted into their uses, flags
//!   into comparisons (`simplify`), and what is never read goes;
//! - `structure`: branches become `if`/`else`, `while`, `do`/`while`,
//!   `switch` (jump tables), `break` and `continue`, or `goto`;
//! - `print`: C text, with the line each instruction ended up on.
//!
//! Nothing is dropped silently: an instruction the lifter doesn't know is
//! printed as `__asm("...")`, and every instruction maps to a line.

pub mod analysis;
pub(crate) mod arith;
mod arm32;
mod arm64;
pub mod built;
pub mod cfg;
mod chains;
pub mod fingerprint;
pub mod compare;
pub mod consts;
mod cpp_casts;
pub mod ctypes;
pub mod decoders;
pub mod dialogs;
pub mod dispatch;
pub mod emit;
pub mod emulate;
mod implied;
mod inlined;
mod lanes;
mod varargs;
mod ir;
mod lift;
pub mod looked_up;
pub mod mips;
pub mod neon;
pub mod neon_crypto;
pub mod same;
pub mod sse_emu;
#[cfg(test)]
mod pass_tests;
mod pairs;
pub mod passes;
pub mod print;
pub mod proto;
mod recover;
pub mod simplify;
mod split;
mod string_tables;
pub(crate) mod ssa;
pub mod structs;
mod structure;
mod trees;
pub mod typing;
mod unflatten;
mod virtuals;
pub mod vmir;
mod x86;

use crate::hmap::{HashMap, HashSet};

use crate::model::{Arch, Obj};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conv {
    /// x86-64 Linux, macOS, BSD.
    SysV,
    /// x86-64 Windows.
    Win64,
    /// 32-bit x86: arguments on the stack.
    Cdecl32,
    /// AArch64.
    Aapcs64,
    /// 32-bit ARM (ARM and Thumb): r0-r3, then the stack; the result in
    /// r0 (r0:r1 for 64 bits); hard float: d0-d7.
    Aapcs32,
    /// 32-bit MIPS (o32): a0-a3, then the stack from sp + 16 (a home for
    /// a0-a3 below it); $f12 and $f14 for floating point; the result in
    /// v0 (v0:v1 for 64 bits) or $f0.
    O32,
    /// Go 1.17+ on x86-64 (ABIInternal): integer arguments and results in
    /// rax, rbx, rcx, rdi, rsi, r8-r11, floats in xmm0-xmm14; r14 is the
    /// current goroutine.
    GoAmd64,
    /// Go 1.18+ on AArch64 (ABIInternal): integer arguments and results in
    /// x0-x15, floats in v0-v15; x28 is the current goroutine.
    GoArm64,
}

/// For each function in a vtable: the class and the slot.
type MethodClasses = std::sync::Arc<HashMap<u64, (String, usize)>>;

/// What the decompiler needs from the binary.
/// `Ctx::types_memo`: shared by the contexts a kept decompiler sets up.
pub(crate) type TypesMemo = std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<ctypes::TypeEnv>>>>;

pub struct Ctx<'a> {
    /// Bytes at a virtual address.
    pub read: std::sync::Arc<dyn Fn(u64, usize) -> Option<Vec<u8>> + Send + Sync + 'a>,
    /// A shared library's import entries (PLT) for functions of its own,
    /// and where those are.
    pub own_stubs: std::sync::Arc<HashMap<u64, u64>>,
    /// The import an import slot (IAT entry, GOT entry) is for.
    pub slot_name: std::sync::Arc<dyn Fn(u64) -> Option<String> + Send + Sync + 'a>,
    /// A GOT slot holding a data object's address (`stdout`): what it
    /// points at is the variable, so loading the slot is `&stdout`.
    pub slot_data: std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync + 'a>,
    /// A pointer to an import in writable data, not a slot (the program
    /// can change it: SQLite's `aSyscall[4].pCurrent`, `stat` at first):
    /// the import it first holds, whose prototype a call through it takes.
    pub slot_init: std::sync::Arc<HashMap<u64, String>>,
    /// What the loader puts in a pointer of the binary (a RELATIVE
    /// relocation's address: a GOT slot of position-independent code).
    pub relocated: std::sync::Arc<std::collections::BTreeMap<u64, u64>>,
    /// The library it comes from.
    pub slot_lib: std::sync::Arc<dyn Fn(u64) -> Option<String> + Send + Sync + 'a>,
    /// Up to n bytes of code from an address (to the end of its section).
    pub code_from: std::sync::Arc<dyn Fn(u64, usize) -> Option<Vec<u8>> + Send + Sync + 'a>,
    /// A Windows binary (32-bit Windows APIs pop their arguments).
    pub pe: bool,
    /// x86 or x86-64 code (not AArch64).
    pub x86: bool,
    /// 32-bit ARM code: libgcc's GCC-named float conversions there are the
    /// EABI's (`__fixdfdi` is `__aeabi_d2lz`), in the base convention.
    pub arm32: bool,
    /// A 64-bit ELF loaded anywhere (a PIE or a shared library): its code
    /// reaches its data relative to itself, never by an address as a
    /// number in the instruction (`mov esi, 0x10004` is a number).
    pub pic: bool,
    /// A Go binary passing arguments in registers (Go 1.17+, amd64).
    pub go_abi: bool,
    /// C++ (symbols or imports of its runtime): stores of tables of
    /// functions into objects are vtables, also without RTTI.
    pub cpp: bool,
    /// Data the program can't change once loaded: read-only sections, and
    /// those made read-only after relocation (`.data.rel.ro`, `.got`).
    pub fixed: std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync + 'a>,
    /// What the binary runs on (for library constants' values).
    pub platform: consts::Platform,
    /// What the binary's resources say by id (a string, a dialog, a menu
    /// item or a control), for the comments at the calls and comparisons
    /// that use them.
    pub resources: std::sync::Arc<crate::hmap::HashMap<(crate::strings::ResKind, u64), String>>,
    /// Dialog procedures and the dialogs (template ids) passed with them:
    /// a command id the procedure tests is its own dialog's control.
    pub dialogs: std::sync::Arc<HashMap<u64, Vec<u64>>>,
    /// A Rust program: a string is passed as an address and a length.
    pub rust: bool,
    /// Go functions' bytes of arguments and results (from the function
    /// table): at most that many words of arguments.
    pub go_args: std::sync::Arc<HashMap<u64, u32>>,
    /// Go runtime reflection type at a `.rodata`/`.rdata` address (`internal/abi.Type`).
    pub go_type_at: std::sync::Arc<dyn Fn(u64) -> Option<crate::langmeta::go::GoType> + Send + Sync + 'a>,
    /// Go runtime reflection type looked up by qualified name (e.g. `main.Person`).
    #[allow(clippy::type_complexity)]
    pub go_type_by_name: std::sync::Arc<dyn Fn(&str) -> Option<crate::langmeta::go::GoType> + Send + Sync + 'a>,
    /// Go runtime interface table at an address (`runtime.itab`).
    pub go_itab_at: std::sync::Arc<dyn Fn(u64) -> Option<crate::langmeta::go::GoItab> + Send + Sync + 'a>,
    /// The name of the function or data at an address.
    pub name_at: std::sync::Arc<dyn Fn(u64) -> Option<String> + Send + Sync + 'a>,
    /// A C string stored at an address, and whether it is a wide one
    /// (wchar_t: UTF-16 on Windows, UTF-32 elsewhere).
    pub string_at: std::sync::Arc<dyn Fn(u64) -> Option<(String, bool)> + Send + Sync + 'a>,
    /// Is the address in code?
    pub is_code: std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync + 'a>,
    /// 32-bit ARM: is the code at the address Thumb code (the mapping
    /// symbols, a function symbol's low bit)? None: nothing says.
    pub thumb: std::sync::Arc<dyn Fn(u64) -> Option<bool> + Send + Sync + 'a>,
    /// MIPS: the program's ISA level, byte order, `$gp` and GOT.
    pub mips: Option<std::sync::Arc<mips::Info>>,
    /// Is the address in a section the binary loads (`.bss` too)?
    pub in_image: std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync + 'a>,
    /// A 64-bit PE's image base: C that compiles names an address nothing
    /// else names from `__ImageBase` there (`exprs::image_address`).
    pub image_base64: Option<u64>,
    /// 32-bit x86: where an ELF file's GOT starts (`got_relative`).
    pub got: Vec<u64>,
    /// An object file laid out by Kire: where the stubs of the functions it
    /// only calls are (`objlink::laid_out`).
    pub stub_area: Option<(u64, u64)>,
    /// A PE's Control Flow Guard pointers (check, dispatch; 0 for none):
    /// `guard_calls`.
    pub guard_ptrs: Option<(u64, u64)>,
    /// The data symbol an address is inside: (name, offset).
    pub inside: std::sync::Arc<dyn Fn(u64) -> Option<(String, u64)> + Send + Sync + 'a>,
    /// Whether an address is the target of a direct `call` somewhere in the
    /// binary. `None` when it isn't known (then nothing is taken for a
    /// basic-block-reordered chunk). Set by the project, not `context_with`.
    pub called: Option<std::sync::Arc<dyn Fn(u64) -> bool + Send + Sync + 'a>>,
    /// The function start addresses of the binary, sorted: the boundary a
    /// basic-block-reordered chunk runs to. Empty when not known.
    pub starts: std::sync::Arc<Vec<u64>>,
    /// A piece of a function laid out in pieces asked for alone is shown as
    /// the whole function, from its entry (the project's views; not the
    /// command line's dump of every function, which shows the entry once).
    pub reroot: bool,
    /// The project's pieces of functions laid out in pieces (piece →
    /// its function's entry), from the whole-program analysis: a piece
    /// reached from far away, which the piece before doesn't lead to.
    pub pieces: std::sync::Arc<HashMap<u64, u64>>,
    /// The functions the project's user named (`db name`, MCP
    /// `rename_function`): only their `Class::method` names make methods
    /// share their object, not the names symbols give (Rust's
    /// `<ignore::walk::DirEntry>::path`).
    pub hand_named: std::sync::Arc<std::collections::HashSet<u64>>,
    /// Globals holding a function looked up by name (`GetProcAddress`),
    /// and its name: they are also slots (`slot_name`).
    pub looked_up: std::sync::Arc<HashMap<u64, String>>,
    /// The functions an ELF binary takes from its libraries, by name, and
    /// whether weakly (null where no library has it: `__gmon_start__`).
    pub lib_functions: std::sync::Arc<HashMap<String, bool>>,
    /// Globals given a function looked up by name and something else too:
    /// variables of that function's type (`looked_up::globals_and_variables`).
    pub looked_up_vars: std::sync::Arc<HashMap<u64, String>>,
    /// Those of `looked_up` holding a function no other global or import
    /// slot is for (`set_types` may rename them).
    pub looked_up_sole: std::sync::Arc<std::collections::HashSet<u64>>,
    /// C that compiles: the functions of `looked_up_sole` globals the
    /// debug information declares as a function pointer of a name of its
    /// own, and that name (x86 SDL3's `HidP_GetButtonCaps`, held by
    /// `SDL_HidP_GetButtonCaps`): written as that variable (`set_types`).
    pub looked_up_renames: std::sync::Arc<std::sync::RwLock<HashMap<String, (String, u64)>>>,
    /// A function's code running off its end into a chunk joins it (the
    /// views; the whole-program analysis at `add` leaves it out: each
    /// piece of a long chain would join the rest of it again).
    pub bbt_falls: bool,
    /// Join only pieces that branch back into the function (cold parts),
    /// not code only jumped to: C that compiles from a project, change 598.
    pub chunks_come_back: bool,
    /// The size of the data symbol that starts at an address.
    pub data_size: std::sync::Arc<dyn Fn(u64) -> Option<u64> + Send + Sync + 'a>,
    /// The value of `width` bytes at an address in read-only data: for
    /// constants the compiler keeps in memory (a float's constant pool).
    pub constant: std::sync::Arc<dyn Fn(u64, u8) -> Option<u64> + Send + Sync + 'a>,
    /// Bytes in read-only data (what a constant pool or a string copied
    /// 16 bytes at a time holds).
    pub rodata: std::sync::Arc<dyn Fn(u64, usize) -> Option<Vec<u8>> + Send + Sync + 'a>,
    /// The exception handling tables of the binary (pre-indexed for O(log N) lookups).
    pub eh: std::sync::Arc<crate::eh::EhIndex>,
    /// Summaries of the functions, by (address, depth), for every function
    /// decompiled with this context.
    summaries: std::cell::RefCell<HashMap<(u64, u32), Option<passes::Summary>>>,
    /// Bytes of arguments functions pop when they return (`ret N`), by
    /// address (32-bit x86).
    pub(crate) pops: std::cell::RefCell<HashMap<u64, Option<u32>>>,
    /// What the whole-program analysis found about the functions (see
    /// `analyze`): used before anything worked out from one function.
    known: std::sync::Arc<std::sync::RwLock<HashMap<u64, passes::Summary>>>,
    /// During the analysis: functions some caller reads a second result
    /// of (rdx after the call: a pair, such as Rust's `Option<usize>`).
    pairs: std::sync::Arc<std::sync::RwLock<crate::hmap::HashSet<u64>>>,
    /// During the analysis: functions found to return nothing whose
    /// result some caller reads (they end in a call through a pointer, or
    /// in a call to one of these).
    needs: std::sync::Arc<std::sync::RwLock<crate::hmap::HashSet<u64>>>,
    /// During the analysis: how many arguments its callers say a function
    /// takes that passes on what came in through a pointer (see
    /// `analysis::passed_on`).
    pub(crate) passed_on: std::sync::Arc<std::sync::RwLock<HashMap<u64, usize>>>,
    /// And fewer than its own code reads: what nine in ten of its calls
    /// set at most (`sqlite3_free(p)` jumping on through a pointer with
    /// r1 and r2 as they came on one path: not three arguments).
    pub(crate) passed_on_less: std::sync::Arc<std::sync::RwLock<HashMap<u64, usize>>>,
    /// During the analysis: the functions some caller passes a
    /// sign-extended number in the third and fourth argument registers
    /// (see `analysis::Facts::ext_pairs`).
    pub(crate) ext_pairs: std::sync::Arc<std::sync::RwLock<crate::hmap::HashSet<u64>>>,
    /// The branches `implied::implied_branches` made jumps, by function:
    /// (the blocks it had then, the jumps), so that a function lifted
    /// again in each round of the analysis isn't searched again.
    pub(crate) implied: std::sync::Arc<std::sync::RwLock<implied::Memo>>,
    /// Pointers at fixed addresses only ever given one function of the
    /// binary (besides ones that just go on through them): calls through
    /// them take and return what that function does. By slot.
    stand_ins: std::sync::Arc<std::sync::RwLock<HashMap<u64, u64>>>,
    /// Prototypes of the binary's functions (debug information).
    protos: std::cell::RefCell<HashMap<u64, proto::Proto>>,
    /// The prototypes in classes' vtables, for the types they were made
    /// with (`virtuals`), and those of the virtual calls of the function
    /// at hand, by slot.
    slot_protos: std::cell::RefCell<Option<(usize, std::sync::Arc<virtuals::SlotProtos>)>>,
    vcalls: std::cell::RefCell<HashMap<i64, proto::Proto>>,
    /// The code is made to be read, not to be run or compared: the library's
    /// code put inline may be said by its name (`inlined`).
    printing: std::cell::Cell<bool>,
    /// Functions are named as C++ writes them (the command line's `-C`):
    /// those reached through the import table too.
    pub demangled: bool,
    /// C that compiles: the own names of 32-bit ARM's base-convention
    /// helpers it calls by address (`keep_base_abi_proto`).
    renamed_base_abi: std::cell::RefCell<HashMap<u64, String>>,
    /// During the analysis: functions as lifted, for the next round.
    lifted: std::sync::Arc<std::sync::Mutex<HashMap<u64, (passes::Func, u32)>>>,
    keep_lifted: std::cell::Cell<bool>,
    /// Print C that compiles where that reads worse (vector registers
    /// written as scalars: `__vec_i64(x)`).
    pub compilable: std::cell::Cell<bool>,
    /// C that compiles a function to a unit of its own (`recompile`),
    /// where a function of the binary it calls is declared from what is
    /// known of it alone (`int64_t f();` when nothing is), not from its
    /// definition beside it (change 529).
    pub alone: std::cell::Cell<bool>,
    /// Local pointers' structs, by the instruction defining them (its
    /// address) -> type (struct recovery's, change 535).
    pub local_types: std::cell::RefCell<HashMap<u64, proto::CType>>,
    /// Pointer size, for the library prototypes.
    ptr: u32,
    /// The data model, for laying out declared structs.
    pub abi: ctypes::Abi,
    /// The binary's calling convention (none: an architecture without one
    /// here).
    pub(crate) conv: Option<Conv>,
    /// Structs, typedefs and prototypes: from debug information and the
    /// project's declarations.
    pub(crate) types: std::cell::RefCell<std::sync::Arc<ctypes::TypeEnv>>,
    /// A copy of `types` the printer adds a function's own types to (its
    /// stack slots seen as unions) and takes them out of again, kept for
    /// the next function: made once, not again for each function that
    /// needs one (a copy of Spotify's libcef.dll's 576,000 structs each
    /// time had been most of its code step). With the `types` it is a
    /// copy of (by `Weak`, so not one that went and another at its
    /// address). Since change 459; `KIRE_TYPES_COPY_EACH`.
    pub(crate) scratch_types: std::cell::RefCell<Option<(std::sync::Weak<ctypes::TypeEnv>, std::sync::Arc<ctypes::TypeEnv>)>>,
    /// The source file of each function whose file has types of its own
    /// (`TypeEnv::unit_defs`), by address; `enter_fn` gives it them, as
    /// `unit_envs` keeps them, over `unit_base`, the types as set. Change
    /// 744.
    unit_files: std::cell::RefCell<std::sync::Arc<HashMap<u64, String>>>,
    unit_base: std::cell::RefCell<Option<std::sync::Arc<ctypes::TypeEnv>>>,
    unit_envs: std::cell::RefCell<HashMap<String, std::sync::Arc<ctypes::TypeEnv>>>,
    /// The types with the recovered structs (`analysis::apply_structs`),
    /// kept for the next context set up from the same declarations and
    /// structs: a binary's kept decompiler set up again after a name was
    /// given (`serve::session`) parses them once, not again (576,000
    /// structs for Spotify's libcef.dll). Since change 464.
    pub(crate) types_memo: Option<TypesMemo>,
    /// The C library's and the system's types (`libtypes.h`), under those.
    lib_types: std::sync::Arc<ctypes::TypeEnv>,
    /// Names and types people gave variables, by function: (variable as
    /// the decompiler names it, name, type).
    user_vars: std::cell::RefCell<HashMap<u64, Vec<UserVar>>>,
    /// The class each function in a vtable is a virtual method of, and its
    /// slot (worked out once for the types in use).
    methods: std::cell::RefCell<Option<(usize, MethodClasses)>>,
    /// Jump tables as the project says they are, by the jump's address.
    table_fixes: std::cell::RefCell<std::sync::Arc<HashMap<u64, TableFix>>>,
    /// The symbol table's C++ names as they are (mangled): read once, for
    /// what a C++ name says that its demangled one doesn't.
    mangled: std::sync::Arc<std::sync::OnceLock<Mangled>>,
    /// Cached post-`DT_INIT` / post-`Loader()` protector singleton snapshot
    /// (`Core::self_`, `StringManager`) so raw non-packed VMProtect binaries
    /// run their startup at most once across all decompiled functions.
    pub(crate) vmp_init_snap:
        std::sync::Arc<std::sync::OnceLock<Option<emulate::VmSnapshot>>>,
    /// Rust functions implementing a standard trait's method whose
    /// signature is fixed (`<T as core::fmt::Debug>::fmt`), by address:
    /// that prototype (see `proto::rust_trait_proto`). From the symbol
    /// table, so a copy without debug information has them too.
    trait_protos: std::sync::Arc<HashMap<u64, proto::Proto>>,
}

/// The symbol table's C++ names.
#[derive(Default)]
pub struct Mangled {
    /// By address.
    pub by_addr: HashMap<u64, String>,
    /// The scopes known to be classes (`ns::Dog`): those with a vtable
    /// or `typeinfo`, a constructor, a destructor or a `const` method
    /// among the symbols. The Itanium ABI mangles `ns::f` and `C::f`
    /// alike, so this is what tells a method from a function in a
    /// namespace.
    pub classes: HashSet<String>,
    /// The scopes those classes are in (`ns`), which are namespaces (or,
    /// rarely, classes with a nested class and nothing of the above).
    pub namespaces: HashSet<String>,
}

/// What someone said about a jump table (`db switch`): how many entries it
/// has, or its targets outright.
#[derive(Clone, Debug, PartialEq)]
pub enum TableFix {
    Count(u64),
    Targets(Vec<u64>),
}

/// A jump table's entry for a value the code never switches on: clang's
/// `default: __builtin_unreachable()` (Lua's `lua_assume`), whose
/// entries lead to the padding after the function, between the cases
/// it does have (`luaC_barrierback_`'s `case 9`). No case is made of it.
/// Change 867.
pub const TABLE_HOLE: u64 = u64::MAX;

/// How a jump table's size was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableSize {
    /// From the range check before it (`cmp eax, 10; ja`).
    Bound,
    /// Given in the project (`db switch`).
    Given,
    /// No range check found: entries read until one points outside the
    /// function.
    Guessed,
}

/// The notes a function's jump tables give (where their size didn't come
/// from a range check in the code).
fn table_notes(sizes: &HashMap<u64, (TableSize, usize)>) -> Vec<String> {
    let mut v: Vec<(&u64, &(TableSize, usize))> = sizes.iter().collect();
    v.sort_by_key(|x| *x.0);
    v.into_iter()
        .filter_map(|(a, (how, n))| match how {
            TableSize::Bound => None,
            TableSize::Given => Some(format!(
                "the jump table at {a:#x}: {n} entries, as the project gives them"
            )),
            TableSize::Guessed => Some(format!(
                "the jump table at {a:#x}: {n} entries, read until one led outside the function (no range check found; `db switch` sets them)"
            )),
        })
        .collect()
}

fn table_list(sizes: &HashMap<u64, (TableSize, usize)>) -> Vec<(u64, TableSize, usize)> {
    let mut v: Vec<(u64, TableSize, usize)> =
        sizes.iter().map(|(a, (h, n))| (*a, *h, *n)).collect();
    v.sort_by_key(|x| x.0);
    v
}

/// A name or type someone gave a variable of a function (`var_18`, `rbx`).
#[derive(Clone, Debug, Default)]
pub struct UserVar {
    pub var: String,
    pub name: Option<String>,
    /// As C writes it (`struct node*`).
    pub ty: Option<String>,
}

impl<'a> Ctx<'a> {
    /// Update the name lookup, inside-object lookup, and object sizes in place
    /// after a user rename, keeping expensive binary-derived tables (`slots`,
    /// `eh`, `relocated`, `resources`, `known`, `types`, `protos`) intact.
    pub fn update_names(
        &mut self,
        names: Box<dyn Fn(u64) -> Option<String> + Send + Sync + 'a>,
        mut sized: Vec<(u64, u64, String)>,
    ) {
        sized.retain(|s| s.1 > 0);
        sized.sort();
        let sizes: HashMap<u64, u64> = sized.iter().map(|s| (s.0, s.1)).collect();
        let inside = move |a: u64| -> Option<(String, u64)> {
            let i = sized.partition_point(|s| s.0 <= a);
            let (start, size, name) = sized.get(i.checked_sub(1)?)?;
            (a > *start && a < start + size).then(|| (name.clone(), a - start))
        };
        let name_at = move |a: u64| -> Option<String> {
            let n = names(a)?;
            let n = n.strip_suffix("@plt").map(str::to_string).unwrap_or(n);
            (!n.is_empty()).then_some(n)
        };
        self.name_at = std::sync::Arc::new(name_at);
        self.inside = std::sync::Arc::new(inside);
        self.data_size = std::sync::Arc::new(move |a| sizes.get(&a).copied());
    }

    fn known_ref(&self) -> std::sync::RwLockReadGuard<'_, HashMap<u64, passes::Summary>> {
        self.known.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The global object every caller passes function `f` first, from the
    /// whole-program analysis (see `Summary::this_global`).
    pub(crate) fn this_global_of(&self, f: u64) -> Option<u64> {
        self.known_ref().get(&f)?.this_global
    }

    fn known_mut(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<u64, passes::Summary>> {
        self.known.write().unwrap_or_else(|e| e.into_inner())
    }

    fn lifted_mut(&self) -> std::sync::MutexGuard<'_, HashMap<u64, (passes::Func, u32)>> {
        self.lifted.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A context for another thread: the same binary, prototypes, types
    /// Whether the binary is big-endian (e.g. big-endian MIPS).
    pub fn is_big_endian(&self) -> bool {
        self.mips.as_ref().is_some_and(|m| m.big)
    }

    /// and analysis results (shared), caches of its own.
    pub fn fork(&self) -> Ctx<'a> {
        Ctx {
            read: self.read.clone(),
            own_stubs: self.own_stubs.clone(),
            slot_name: self.slot_name.clone(),
            slot_data: self.slot_data.clone(),
            slot_init: self.slot_init.clone(),
            slot_lib: self.slot_lib.clone(),
            relocated: self.relocated.clone(),
            code_from: self.code_from.clone(),
            pe: self.pe,
            x86: self.x86,
            arm32: self.arm32,
            pic: self.pic,
            go_abi: self.go_abi,
            cpp: self.cpp,
            fixed: self.fixed.clone(),
            platform: self.platform,
            resources: self.resources.clone(),
            dialogs: self.dialogs.clone(),
            rust: self.rust,
            go_args: self.go_args.clone(),
            go_type_at: self.go_type_at.clone(),
            go_type_by_name: self.go_type_by_name.clone(),
            go_itab_at: self.go_itab_at.clone(),
            name_at: self.name_at.clone(),
            string_at: self.string_at.clone(),
            is_code: self.is_code.clone(),
            thumb: self.thumb.clone(),
            mips: self.mips.clone(),
            in_image: self.in_image.clone(),
            image_base64: self.image_base64,
            guard_ptrs: self.guard_ptrs,
            got: self.got.clone(),
            stub_area: self.stub_area,
            inside: self.inside.clone(),
            called: self.called.clone(),
            starts: self.starts.clone(),
            reroot: self.reroot,
            pieces: self.pieces.clone(),
            hand_named: self.hand_named.clone(),
            looked_up: self.looked_up.clone(),
            lib_functions: self.lib_functions.clone(),
            looked_up_vars: self.looked_up_vars.clone(),
            looked_up_sole: self.looked_up_sole.clone(),
            looked_up_renames: self.looked_up_renames.clone(),
            bbt_falls: self.bbt_falls,
            chunks_come_back: self.chunks_come_back,
            data_size: self.data_size.clone(),
            constant: self.constant.clone(),
            rodata: self.rodata.clone(),
            eh: self.eh.clone(),
            summaries: Default::default(),
            pops: Default::default(),
            known: self.known.clone(),
            pairs: self.pairs.clone(),
            needs: self.needs.clone(),
            passed_on: self.passed_on.clone(),
            passed_on_less: self.passed_on_less.clone(),
            ext_pairs: self.ext_pairs.clone(),
            implied: self.implied.clone(),
            stand_ins: self.stand_ins.clone(),
            protos: std::cell::RefCell::new(self.protos.borrow().clone()),
            slot_protos: std::cell::RefCell::new(self.slot_protos.borrow().clone()),
            vcalls: Default::default(),
            printing: Default::default(),
            demangled: self.demangled,
            renamed_base_abi: std::cell::RefCell::new(self.renamed_base_abi.borrow().clone()),
            lifted: self.lifted.clone(),
            keep_lifted: std::cell::Cell::new(self.keep_lifted.get()),
            compilable: std::cell::Cell::new(self.compilable.get()),
            alone: std::cell::Cell::new(self.alone.get()),
            local_types: std::cell::RefCell::new(self.local_types.borrow().clone()),
            ptr: self.ptr,
            abi: self.abi,
            conv: self.conv,
            types: std::cell::RefCell::new(self.types.borrow().clone()),
            scratch_types: Default::default(),
            unit_files: std::cell::RefCell::new(self.unit_files.borrow().clone()),
            unit_base: std::cell::RefCell::new(self.unit_base.borrow().clone()),
            unit_envs: std::cell::RefCell::new(self.unit_envs.borrow().clone()),
            types_memo: self.types_memo.clone(),
            lib_types: self.lib_types.clone(),
            user_vars: std::cell::RefCell::new(self.user_vars.borrow().clone()),
            methods: std::cell::RefCell::new(self.methods.borrow().clone()),
            table_fixes: std::cell::RefCell::new(self.table_fixes.borrow().clone()),
            mangled: self.mangled.clone(),
            vmp_init_snap: self.vmp_init_snap.clone(),
            trait_protos: self.trait_protos.clone(),
        }
    }

    /// The class whose vtable holds the function at each address (the one
    /// with the smallest vtable when several do: the class that declares
    /// it, which derived classes inherit), and the slot.
    fn method_classes(&self) -> MethodClasses {
        let env = self.types.borrow().clone();
        let key = std::sync::Arc::as_ptr(&env) as usize;
        if let Some((k, m)) = self.methods.borrow().as_ref()
            && *k == key
        {
            return m.clone();
        }
        let m = std::sync::Arc::new(self.methods_in(&env.vtables));
        *self.methods.borrow_mut() = Some((key, m.clone()));
        m
    }

    /// The functions in the vtables (address -> class and offset in the
    /// object): each one's class and slot (a function in several classes'
    /// at the same slot: the one with the fewest, the base most likely).
    pub(crate) fn methods_in(
        &self,
        vtables: &HashMap<u64, (String, i64)>,
    ) -> HashMap<u64, (String, usize)> {
        let full = self.ptr as u64;
        let mut seen: HashMap<u64, Vec<(String, usize, usize)>> = HashMap::default();
        for (&vt, (class, o)) in vtables {
            if *o != 0 {
                continue;
            }
            let mut slots = Vec::new();
            for k in 0..1024u64 {
                // (Up to the next vtable: without RTTI, MSVC lays them
                // out one after another.)
                if k > 0 && vtables.contains_key(&(vt + k * full)) {
                    break;
                }
                let Some(b) = (self.read)(vt + k * full, full as usize) else {
                    break;
                };
                let a = read_ptr_endian(&b, full, self.is_big_endian());
                if !(self.is_code)(a) {
                    break;
                }
                slots.push(a);
            }
            for (i, &a) in slots.iter().enumerate() {
                seen.entry(a)
                    .or_default()
                    .push((class.clone(), i, slots.len()));
            }
        }
        // How deep in the hierarchy RTTI or debug information gives a
        // class is (its base at its start, `base_Visitor`).
        let types = self.types.borrow();
        let depth = |c: &str| {
            let mut d = 0usize;
            let mut cur = c.to_string();
            while d < 16
                && let Some(b) = types.base_at_start(&cur)
            {
                cur = b;
                d += 1;
            }
            d
        };
        let mut out = HashMap::default();
        for (a, mut v) in seen {
            // The same function in different slots: code shared by unrelated
            // classes (identical code folded), not a method of one.
            if v.iter().any(|x| x.1 != v[0].1) {
                continue;
            }
            // The class with the shortest vtable, the base of the others
            // when they are as long (a derived class adding no virtual
            // functions inherits this one).
            v.sort_by(|x, y| {
                x.2.cmp(&y.2)
                    .then(depth(&x.0).cmp(&depth(&y.0)))
                    .then(x.0.cmp(&y.0))
            });
            out.insert(a, (v[0].0.clone(), v[0].1));
        }
        out
    }

    /// Use the results of `analyze` (from the project database, or run
    /// just now).
    /// Jump tables as the project says they are (`db switch`).
    pub fn set_table_fixes(&self, fixes: HashMap<u64, TableFix>) {
        *self.table_fixes.borrow_mut() = std::sync::Arc::new(fixes);
        self.lifted_mut().clear();
        self.summaries.borrow_mut().clear();
    }

    pub(crate) fn table_fix(&self, jump: u64) -> Option<TableFix> {
        self.table_fixes.borrow().get(&jump).cloned()
    }

    pub fn set_known(&self, known: HashMap<u64, passes::Summary>) {
        // A `void` prototype the analysis found returns after all (its
        // summary has a result, which a `void` one only gets that way): so
        // again, the prototypes being read afresh from debug information.
        {
            // (rax, or AArch64's x0: register 0 both.)
            let mut protos = self.protos.borrow_mut();
            for (a, s) in &known {
                if let Some(p) = protos.get_mut(a)
                    && p.ret.is_void()
                    && s.ret == Some(ir::Loc::Reg(0))
                {
                    proto::returns_after_all(p, proto::base_type("int", self.ptr));
                }
            }
        }
        *self.known_mut() = known;
        self.summaries.borrow_mut().clear();
    }

    /// Use an analysis run just now: its summaries, and the structs it
    /// recovered.
    pub fn use_analysis(&self, a: analysis::Analysis) {
        self.set_stand_ins(a.stand_ins);
        let found: Vec<(u64, String)> = a
            .facts
            .values()
            .flat_map(|f| f.globals.iter().cloned())
            .collect();
        type_globals(self, &found);
        let mut known = a.summaries;
        analysis::apply_structs(self, &mut known, &a.structs);
        self.set_known(known);
    }

    /// Structs recovered from the whole program (stored in the project),
    /// into the types and the summaries already known.
    pub fn use_structs(&self, r: &structs::Recovered) {
        let mut known = std::mem::take(&mut *self.known_mut());
        analysis::apply_structs(self, &mut known, r);
        self.set_known(known);
    }

    /// Prototypes from debug information, by address.
    pub fn set_protos(&self, mut protos: HashMap<u64, proto::Proto>) {
        // A PDB's `void` for a C library function written in assembly
        // (MSVC's static runtime: `void _strncmp(unsigned char*, unsigned
        // char*, unsigned long)`, which sets eax on every path and whose
        // callers read it): the library table's return type.
        for (a, p) in protos.iter_mut() {
            if let Some(n) = (self.name_at)(*a) {
                proto::library_ret_over_void(p, &n, self.ptr);
            }
        }
        // A clone of GCC's that took a struct parameter apart (`.isra`):
        // what the convention passes by its address arrives as a value
        // (MinGW's `__pformat_int.isra.0` gets a number in rcx, not the
        // address of its union), so the source's prototype says nothing
        // of it: none, as for a clone without some parameters.
        if let Some(conv) = self.conv
            && !crate::switches::on("KIRE_STRUCT_BY_ADDRESS_OFF")
        {
            protos.retain(|a, p| {
                !((self.name_at)(*a).is_some_and(|n| n.contains(".isra"))
                    && (0..p.params.len()).any(|k| p.param_by_address(conv, k)))
            });
        }
        *self.protos.borrow_mut() = protos;
        self.summaries.borrow_mut().clear();
    }

    /// More prototypes, for functions with none yet (the project's
    /// headers').
    pub fn add_weak_protos(&self, protos: HashMap<u64, proto::Proto>) {
        let mut mine = self.protos.borrow_mut();
        for (a, p) in protos {
            mine.entry(a).or_insert(p);
        }
        drop(mine);
        self.summaries.borrow_mut().clear();
    }

    /// More prototypes (given in the project): these win.
    pub fn add_protos(&self, protos: HashMap<u64, proto::Proto>) {
        self.protos.borrow_mut().extend(protos);
        self.summaries.borrow_mut().clear();
    }

    /// Declared types (debug information, the project's declarations).
    pub fn set_types(&self, env: std::sync::Arc<ctypes::TypeEnv>) {
        let mut all = (*self.lib_types).clone();
        all.extend(&env);
        // (C that compiles: a global holding a function looked up by name
        // which the debug information declares as a function pointer of
        // another name, x86 SDL3's `SDL_HidP_GetButtonCaps =
        // GetProcAddress(dll, "HidP_GetButtonCaps")`, written as that
        // variable where it is read or called through, as it is where it
        // is set: it had been `HidP_GetButtonCaps` there, declared both as
        // a variable and as a function, which clang stops at. The readable
        // view stays as it was. Change 650, `KIRE_LOOKED_UP_NAMED_OFF`.)
        if !crate::switches::on("KIRE_LOOKED_UP_NAMED_OFF") {
            let renames: HashMap<String, (String, u64)> = self
                .looked_up
                .iter()
                .filter(|(g, _)| self.looked_up_sole.contains(*g))
                .filter_map(|(g, n)| {
                    let (s, name, t) = all.global_at(*g)?;
                    let v = emit::ident(name);
                    (s == *g && t.text.contains("(*") && v != *n).then(|| (n.clone(), (v, *g)))
                })
                .collect();
            if let Ok(mut w) = self.looked_up_renames.write() {
                *w = renames;
            }
        }
        *self.types.borrow_mut() = std::sync::Arc::new(all);
        self.summaries.borrow_mut().clear();
    }

    /// The functions in files with types of their own (`unit_files`).
    pub fn set_unit_files(&self, files: HashMap<u64, String>) {
        *self.unit_files.borrow_mut() = std::sync::Arc::new(files);
        *self.unit_base.borrow_mut() = None;
        self.unit_envs.borrow_mut().clear();
    }

    /// The types as the function at `start` sees them: its source file's
    /// where it has types of its own (`TypeEnv::unit_overlay`), else the
    /// types as set; kept as the context's until the next function's.
    /// Change 744.
    pub fn enter_fn(&self, start: u64) {
        if self.unit_files.borrow().is_empty() {
            return;
        }
        let cur = self.types.borrow().clone();
        let mine = self.unit_envs.borrow().values().any(|e| std::sync::Arc::ptr_eq(e, &cur));
        if !mine && !self.unit_base.borrow().as_ref().is_some_and(|b| std::sync::Arc::ptr_eq(b, &cur)) {
            // (Set anew since: the base, and the files' made again.)
            *self.unit_base.borrow_mut() = Some(cur.clone());
            self.unit_envs.borrow_mut().clear();
        }
        let Some(base) = self.unit_base.borrow().clone() else { return };
        let file = self.unit_files.borrow().get(&start).cloned();
        let want = match file {
            Some(f) => {
                let kept = self.unit_envs.borrow().get(&f).cloned();
                match kept {
                    Some(e) => e,
                    None => match base.unit_overlay(&f, self.abi) {
                        Some(env) => {
                            let e = std::sync::Arc::new(env);
                            self.unit_envs.borrow_mut().insert(f, e.clone());
                            e
                        }
                        None => base,
                    },
                }
            }
            None => base,
        };
        if !std::sync::Arc::ptr_eq(&want, &cur) {
            *self.types.borrow_mut() = want;
        }
    }

    /// The types as set, not a file's (a unit of the whole program).
    pub fn enter_base(&self) {
        if let Some(b) = self.unit_base.borrow().clone() {
            let cur = self.types.borrow().clone();
            if self.unit_envs.borrow().values().any(|e| std::sync::Arc::ptr_eq(e, &cur)) {
                *self.types.borrow_mut() = b;
            }
        }
    }

    /// C that compiles: the variable a function looked up by name is
    /// written as (`looked_up_renames`).
    pub fn looked_up_rename(&self, n: &str) -> Option<String> {
        if !self.compilable.get() {
            return None;
        }
        self.looked_up_renames.read().ok()?.get(n).map(|x| x.0.clone())
    }

    /// A function looked up by name with no prototype of its own, kept in
    /// a variable the debug information declares (`looked_up_renames`):
    /// the prototype of that variable's type (x64 SDL3's
    /// `pTryAcquireSRWLockShared`, taking the lock: its argument passed,
    /// not left out). Change 650.
    fn looked_up_var_type_proto(&self, n: &str) -> Option<proto::Proto> {
        let g = self.looked_up_renames.read().ok()?.get(n)?.1;
        self.pointer_proto(&ir::Expr::Load(Box::new(ir::Expr::Global(g)), self.ptr as u8, false))
    }

    /// Names and types given to functions' variables.
    pub fn set_user_vars(&self, vars: HashMap<u64, Vec<UserVar>>) {
        *self.user_vars.borrow_mut() = vars;
    }

    /// C that compiles calls a function only a signature set names by its
    /// address (`sub_8b624`, `compilable_names`): on 32-bit ARM, libgcc's
    /// helpers in the base convention among them (`__fixdfdi`, which is
    /// `__aeabi_d2lz`) keep that prototype by address, as `named_proto`
    /// gives it by name. Change 718, a fix of 716: stripped Thumb SQLite's
    /// recompiled `sub_9d44` had passed the double as two words and lost
    /// the 64-bit result's high word. `KIRE_RENAMED_BASE_ABI_OFF`.
    pub fn keep_base_abi_proto(&self, address: u64, real_name: &str) {
        if self.arm32
            && proto::base_abi_on_arm(real_name)
            && !crate::switches::on("KIRE_RENAMED_BASE_ABI_OFF")
            && !crate::switches::on("KIRE_ARM_BASE_ABI_BITS_OFF")
            && let Some(p) = proto::arm_base_abi_proto(real_name)
        {
            self.protos.borrow_mut().entry(address).or_insert(p);
            self.renamed_base_abi.borrow_mut().insert(address, real_name.to_string());
        }
    }

    /// The name of a function as its own (a renamed base-convention
    /// helper's, `keep_base_abi_proto`), else as the code is given it.
    pub(crate) fn own_name_at(&self, address: u64) -> Option<String> {
        self.renamed_base_abi.borrow().get(&address).cloned().or_else(|| (self.name_at)(address))
    }

    /// A prototype by name: declared in the project, or from the library
    /// table.
    fn named_proto(&self, name: &str) -> Option<proto::Proto> {
        let env = self.types.borrow();
        if !env.funcs.is_empty() {
            let mut n = name.strip_prefix("__imp_").unwrap_or(name);
            n = n.split('@').next().unwrap_or(n);
            if let Some(p) = env
                .funcs
                .get(n)
                .or_else(|| env.funcs.get(n.trim_start_matches('_')))
            {
                return Some(p.clone());
            }
        }
        if self.arm32 && proto::base_abi_on_arm(name) {
            return if crate::switches::on("KIRE_ARM_BASE_ABI_BITS_OFF") {
                None
            } else {
                proto::arm_base_abi_proto(name)
            };
        }
        if !self.compilable.get()
            && let Some(p) = inlined::said_proto(name)
        {
            return Some(p);
        }
        let mut p = proto::library(name, self.ptr)?;
        // (`long double`: on x86-64 Linux, where its values are read.)
        let long = |t: &proto::CType| t.is_float() && t.size == 16;
        if self.conv != Some(Conv::SysV) && (long(&p.ret) || p.params.iter().any(|x| long(&x.ty))) {
            return None;
        }
        if self.abi.wchar != 2 {
            p.ret.wide_chars(self.abi.wchar);
            p.params.iter_mut().for_each(|q| q.ty.wide_chars(self.abi.wchar));
        }
        Some(p)
    }

    /// The prototype of what a call calls: given in the project, from debug
    /// information, or declared or in the library table by name.
    /// The struct a callee returns through memory its caller gives (a
    /// hidden pointer before its arguments): by its prototype, or, without
    /// one, as the analysis found (`Summary::ret_mem`, the struct its first
    /// parameter's type points at).
    pub(crate) fn ret_mem_of(&self, c: &ir::Callee, conv: Conv) -> Option<proto::CType> {
        if let Some(p) = self.callee_proto(c) {
            return p.returns_in_memory(conv).then(|| p.ret.clone());
        }
        let t = match c {
            ir::Callee::Addr(t) => *t,
            c => self.via(c)?,
        };
        // (Not the whole summary copied: asked for each name of each unit.)
        let known = self.known_ref();
        let k = known.get(&t)?;
        let n = k.ret_mem?;
        let pt = k.param_types.first()?.as_ref()?.pointee.as_deref()?;
        // (The struct exactly as big as what the function stores: one the
        // recovery made bigger, from other uses of the pointer, would be
        // copied over what follows the caller's.)
        (pt.kind == proto::TKind::Aggregate && pt.size == n && !pt.text.contains('['))
            .then(|| pt.clone())
    }

    pub(crate) fn callee_proto(&self, c: &ir::Callee) -> Option<proto::Proto> {
        match c {
            ir::Callee::Addr(t) => {
                if let Some(p) = self.protos.borrow().get(t) {
                    // `void f(void)`: what a PDB says of a function written
                    // in assembly (MSVC's static C runtime: memmove,
                    // memset); the library table knows better.
                    if p.params.is_empty()
                        && p.ret.is_void()
                        && !p.variadic
                        && let Some(n) = (self.name_at)(*t)
                        && !(self.arm32 && proto::base_abi_on_arm(&n))
                        && let Some(lib) = proto::library(&n, self.ptr)
                    {
                        return Some(lib);
                    }
                    let p = p.clone();
                    return Some(match self.conv {
                        Some(c) if self.compilable.get() || p.result_place(c).is_some() => p.result_said(c),
                        _ => p,
                    });
                }
                self.named_proto(&(self.name_at)(*t)?)
            }
            ir::Callee::Named(n) => self.named_proto(n).or_else(|| self.looked_up_var_type_proto(n)),
            ir::Callee::Ptr(p) => match self.via(c) {
                Some(t) => self.callee_proto(&ir::Callee::Addr(t)),
                None => self
                    .init_proto(p)
                    .or_else(|| self.pointer_proto(p))
                    .or_else(|| self.slot_proto(p))
                    .or_else(|| self.looked_up_var_proto(p))
                    .or_else(|| self.vcall_proto(c)),
            },
        }
    }

    /// A call through a global variable whose type is a pointer to a
    /// function with its parameters (`alloc_fn my_alloc`, curl's
    /// `Curl_cmalloc`): the prototype that type gives (the arguments it
    /// takes, which registers set before the call don't tell when one is
    /// still the caller's own parameter).
    fn pointer_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
        let ir::Expr::Load(a, w, false) = p else {
            return None;
        };
        let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
            return None;
        };
        if u32::from(*w) != self.ptr {
            return None;
        }
        let env = self.types.borrow();
        let (start, _, ty) = env.global_at(g)?;
        if start != g {
            return None;
        }
        let mut ty = ty.clone();
        for _ in 0..4 {
            if ty.text.contains("(*)") {
                break;
            }
            ty = env.typedefs.get(ty.text.trim())?.clone();
        }
        let i = ty.text.find("(*)(")?;
        // (`()` says nothing of the parameters.)
        if ty.text[i + 4..].trim_start().starts_with(')') {
            return None;
        }
        let parse = |d: &str| ctypes::parse_prototype(d, self.abi, &env).ok().map(|x| x.1);
        let mut p = proto::pointed_proto(&ty, self.ptr, &parse)?;
        p.source = "pointer";
        Some(p)
    }

    /// A call through a variable given a function looked up by name and
    /// something else as well (`p_puts = dlsym(h, "puts")`, or `no_puts`):
    /// that function's prototype, the variable's type.
    fn looked_up_var_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
        let ir::Expr::Load(a, w, false) = p else {
            return None;
        };
        let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
            return None;
        };
        if u32::from(*w) != self.ptr {
            return None;
        }
        let mut q = self.named_proto(self.looked_up_vars.get(&g)?)?;
        q.source = "pointer";
        Some(q)
    }

    /// A call through a pointer in writable data that first holds an
    /// import (`slot_init`): the import's prototype (`stat`'s, not the
    /// table's `void (*)(void)`), the call still through the pointer.
    pub(crate) fn init_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
        self.named_proto(self.init_slot(p)?)
    }

    /// The import a pointer in writable data first holds (`slot_init`),
    /// for a load of it: `mremap` for SQLite's `aSyscall[24].pCurrent`,
    /// with a prototype or not.
    pub(crate) fn init_slot(&self, p: &ir::Expr) -> Option<&str> {
        let ir::Expr::Load(a, w, false) = p else {
            return None;
        };
        let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
            return None;
        };
        if u32::from(*w) != self.ptr {
            return None;
        }
        self.slot_init.get(&g).map(String::as_str)
    }

    /// A call through a variable the loader gives an import's address
    /// (curl's `Curl_ccalloc`, `calloc` until the program sets another):
    /// that import's prototype, where the variable's type doesn't say.
    fn slot_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
        let ir::Expr::Load(a, w, false) = p else {
            return None;
        };
        let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
            return None;
        };
        if u32::from(*w) != self.ptr {
            return None;
        }
        self.named_proto(&(self.slot_name)(g)?)
    }

    /// The function of the binary a call calls, or stands for (a pointer
    /// at a fixed address only ever given that function).
    pub(crate) fn via(&self, c: &ir::Callee) -> Option<u64> {
        match c {
            ir::Callee::Addr(t) => Some(*t),
            // (MIPS: a function's address in t9, set in another block.)
            ir::Callee::Ptr(ir::Expr::Global(t)) if self.mips.is_some() && (self.is_code)(*t) => {
                Some(*t)
            }
            ir::Callee::Ptr(ir::Expr::Load(a, _, false)) => {
                let (ir::Expr::Global(slot) | ir::Expr::Const(slot, _)) = **a else {
                    return None;
                };
                if crate::switches::on("KIRE_SLOTS_DEBUG") {
                    eprintln!(
                        "via {slot:x}: {:?} {:?}",
                        self.stands_for(slot),
                        self.stands_for(slot)
                            .and_then(|t| self.known_ref().get(&t).map(|k| (k.args, k.ret)))
                    );
                }
                self.stand_ins
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&slot)
                    .copied()
            }
            _ => None,
        }
    }

    /// The function a pointer at a fixed address stands for.
    pub(crate) fn stands_for(&self, slot: u64) -> Option<u64> {
        self.stand_ins
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&slot)
            .copied()
    }

    /// The size of a pointer, in bytes.
    pub(crate) fn ptr_bytes(&self) -> usize {
        self.ptr as usize
    }

    /// Use the pointers that stand for functions (see `analysis::stand_ins`).
    pub fn set_stand_ins(&self, m: HashMap<u64, u64>) {
        *self.stand_ins.write().unwrap_or_else(|e| e.into_inner()) = m;
        self.summaries.borrow_mut().clear();
    }

    /// A function of the binary that the analysis found never returns.
    pub(crate) fn known_noreturn(&self, a: u64) -> bool {
        self.known_ref().get(&a).is_some_and(|s| s.noreturn)
    }
}

/// The function's calls through a slot of the vtable of the object passed
/// first, by (the slot's byte offset, the number of arguments): each one's
/// address and what its callee takes off (`callee_pops`), when known
/// (`Func::vcall_pops`).
fn vcall_pops(f: &passes::Func) -> passes::VcallPops {
    let mut out = passes::VcallPops::default();
    for b in &f.blocks {
        for s in &b.stmts {
            if let ir::StmtKind::Call { callee, args, hints, .. } = &s.kind
                && let Some(k) = vtable_slot_of_first(callee, args)
            {
                out.entry((k, args.len()))
                    .or_default()
                    .push((hints.pops_at.zip(hints.callee_pops), hints.this_ecx));
            }
        }
    }
    out
}

/// A call through a slot of the vtable of the object passed first
/// (`(*(*o + 8))(o, ...)`, 32-bit): the slot's byte offset.
pub(crate) fn vtable_slot_of_first(callee: &ir::Callee, args: &[ir::Expr]) -> Option<i64> {
    let ir::Callee::Ptr(ir::Expr::Load(a, 4, _)) = callee else { return None };
    let (vptr, k) = match &**a {
        ir::Expr::Bin(ir::BinOp::Add, v, k, _) => match **k {
            ir::Expr::Const(k, 4) => (&**v, k as u32 as i32 as i64),
            _ => return None,
        },
        v => (v, 0),
    };
    match vptr {
        ir::Expr::Load(obj, 4, _) if args.first() == Some(&**obj) && k >= 0 && k % 4 == 0 => Some(k),
        _ => None,
    }
}

/// 32-bit x86: the address a call at `at` returns to, the instruction
/// there being a call through a pointer (for the calls C that compiles
/// names in its note, `print::POPS_NOTE`; change 848).
pub fn indirect_call_return(ctx: &Ctx, at: u64) -> Option<u64> {
    let b = (ctx.read)(at, 16)?;
    let ins = iced_x86::Decoder::with_ip(32, &b, at, iced_x86::DecoderOptions::NONE).decode();
    (ins.flow_control() == iced_x86::FlowControl::IndirectCall).then(|| at + ins.len() as u64)
}

/// 32-bit x86: the length of a frame that does nothing before a
/// `jmp [slot]` at a function's start (`x86::hotpatch_frame_len`).
pub fn hotpatch_frame_len(code: &[u8]) -> usize {
    x86::hotpatch_frame_len(code)
}

/// The bytes of arguments a Windows API function takes off the stack on
/// 32-bit x86 (stdcall: `CreateFileA` 28), from MinGW-w64's import
/// libraries (see tools/gen-stdcall-table.sh); also from a decorated name
/// (`_CreateFileA@28`). On x86-64, a quarter of it is an upper bound on the
/// number of arguments.
pub fn api_arg_bytes(name: &str) -> Option<u32> {
    static TABLE: std::sync::OnceLock<HashMap<String, u32>> = std::sync::OnceLock::new();
    let n = name.strip_prefix("__imp_").unwrap_or(name);
    if let Some((base, b)) = n.rsplit_once('@')
        && !base.is_empty()
        && !b.is_empty()
        && b.bytes().all(|c| c.is_ascii_digit())
        && !base.starts_with('?')
    {
        return b.parse().ok();
    }
    let t = TABLE.get_or_init(|| {
        use std::io::Read as _;
        let gz: &[u8] = include_bytes!("stdcall.txt.gz");
        let mut text = String::new();
        let _ = flate2::read::GzDecoder::new(gz).read_to_string(&mut text);
        text.lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(' ')?;
                Some((k.to_string(), v.parse().ok()?))
            })
            .collect()
    });
    t.get(n).copied()
}

/// C run-time libraries: their functions are cdecl (the caller pops).
pub fn is_crt_library(lib: &str) -> bool {
    let l = lib.to_ascii_lowercase();
    l.starts_with("msvcr")
        || l.starts_with("msvcp")
        || l.starts_with("ucrtbase")
        || l.starts_with("vcruntime")
        || l.starts_with("api-ms-win-crt-")
        || l == "msvcrt.dll"
        || l.starts_with("libgcc")
        || l.starts_with("libstdc++")
}

/// The decompiled function.
pub struct Output {
    pub text: String,
    /// Instruction address -> line (1-based), by address.
    pub map: Vec<(u64, u32)>,
    /// The variables in the text, for naming and typing them.
    pub vars: Vec<print::VarRef>,
    /// Data the text names, as written (`sink`, `"woof"`, `0x4014`), and
    /// its address.
    pub data: Vec<(String, u64)>,
    /// Its jump tables: the jump's address, how the size was found, how
    /// many entries.
    pub tables: Vec<(u64, TableSize, usize)>,
    /// The natural loops of its control flow graph (as many as the code
    /// can have as loops).
    pub cfg_loops: usize,
    /// The stack pointer after the prologue, from the one on entry (where
    /// locals placed from there are, as the variables' `[sp-0x..]`).
    pub low_sp: Option<i64>,
    /// A window or dialog procedure's code for each message and command.
    pub dispatch: Vec<dispatch::Handler>,
    /// What its calls decode (`decoders`).
    pub decoded: Vec<decoders::Decoded>,
}

/// Whether a function is a window or dialog procedure (its parameters
/// named `msg`, `wparam`, one after the other): those parameters' numbers.
fn window_procedure(names: &[String]) -> Option<(u32, u32)> {
    let find = |name: &str| names.iter().position(|n| n == name).map(|i| i as u32);
    let m = find("msg")?;
    let w = find("wparam")?;
    (m + 1 == w).then_some((m, w))
}

/// `summarize`, once per context.
fn cached_summary(obj: &Obj, ctx: &Ctx, t: u64, depth: u32) -> Option<passes::Summary> {
    if let Some(s) = go_special(obj, ctx, t) {
        return Some(s);
    }
    if let Some(s) = ctx.known_ref().get(&t) {
        return Some(s.clone());
    }
    if let Some(s) = ctx.summaries.borrow().get(&(t, depth)) {
        return s.clone();
    }
    // Mark as in progress (recursion).
    ctx.summaries.borrow_mut().insert((t, depth), None);
    // (The virtual calls known are another function's: change 1017.)
    let vcalls = ctx.vcalls.take();
    let s = summarize(obj, ctx, t, depth);
    *ctx.vcalls.borrow_mut() = vcalls;
    ctx.summaries.borrow_mut().insert((t, depth), s.clone());
    s
}

/// What a function in the binary takes and changes, for its callers.
fn summarize(obj: &Obj, ctx: &Ctx, start: u64, depth: u32) -> Option<passes::Summary> {
    // A stub that jumps to an import nothing describes: not known (its
    // callers pass what they set up, and read what they read), rather
    // than a function that takes and returns nothing.
    if import_stub(ctx, start) && ctx.callee_proto(&ir::Callee::Addr(start)).is_none() {
        return None;
    }
    // The functions it calls, a few levels down.
    let callee = |t: u64| -> Option<passes::Summary> {
        if depth >= 3 || t == start {
            return None;
        }
        cached_summary(obj, ctx, t, depth + 1)
    };
    let s = summarize_with(obj, ctx, start, 0, &callee, false, None, None)?.s;
    if crate::switches::on("KIRE_DECOMPILE_DEBUG") {
        eprintln!("summary {start:#x}: {s:?}");
    }
    Some(s)
}

/// 32-bit x86's position-independent code reaches a table from the GOT,
/// `mov eax, [ebx + eax*4 - 168]`: at its address, `names[k]`, not `(char*)
/// &_GLOBAL_OFFSET_TABLE_ + k * 4 - 168`. (Not any global: `table[i - 1]` is
/// `table + i*4 - 4`.) Change 1053, `KIRE_FROM_GOT_KEPT`.
fn got_relative(f: &mut passes::Func, got: &[u64]) {
    use ir::{BinOp, Expr};
    if crate::switches::on("KIRE_FROM_GOT_KEPT") {
        return;
    }
    // The GOT's start in a sum, and the numbers added to it.
    fn split(e: &Expr, got: &[u64], base: &mut Option<u64>, off: &mut u64, rest: &mut Vec<Expr>) {
        match e {
            Expr::Bin(BinOp::Add, a, b, 4) => {
                split(a, got, base, off, rest);
                split(b, got, base, off, rest);
            }
            Expr::Global(g) if base.is_none() && got.contains(g) => *base = Some(*g),
            Expr::Const(c, _) => *off = off.wrapping_add(*c),
            e => rest.push(e.clone()),
        }
    }
    for s in f.all_stmts_mut() {
        s.map_exprs(&mut |e| {
            e.map(&mut |x| {
                if !matches!(x, Expr::Bin(BinOp::Add, .., 4)) {
                    return x;
                }
                let (mut base, mut off, mut rest) = (None, 0u64, Vec::new());
                split(&x, got, &mut base, &mut off, &mut rest);
                let Some(g) = base.filter(|_| off != 0 && !rest.is_empty()) else { return x };
                let at = Expr::Global(g.wrapping_add(off) & 0xffff_ffff);
                rest.into_iter().fold(at, |a, b| Expr::bin(BinOp::Add, a, b, 4))
            })
        });
    }
}

/// Is the code at `a` a stub that jumps through an import slot (a PLT
/// entry: `jmp [rip+x]`, after `endbr64` and `bnd`; AArch64's `adrp, ldr,
/// add, br x17`)?
fn import_stub(ctx: &Ctx, a: u64) -> bool {
    if ctx.stub_area.is_some_and(|(from, to)| (from..to).contains(&a)) {
        return true;
    }
    if ctx.arm32 && !crate::switches::on("KIRE_ARM32_PLT_STUB_OFF") {
        return arm32_plt_stub(ctx, a);
    }
    let Some(b) = (ctx.code_from)(a, 16) else {
        return false;
    };
    let mut b: &[u8] = &b;
    if b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) || b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfb]) {
        b = &b[4..];
    }
    // 32-bit x86: the slot by its address, `jmp [0x804c00c]`, or from the
    // GOT's in ebx, `jmp [ebx+12]`, followed by the entry's number (`push
    // 0`) or its padding. (Read as x86-64's, no slot was there, and an
    // entry was a function that returns nothing.) Change 1053,
    // `KIRE_X86_PLT_STUB_OFF`.
    if ctx.x86 && ctx.ptr == 4 && !crate::switches::on("KIRE_X86_PLT_STUB_OFF") {
        if b.starts_with(&[0xff, 0x25]) {
            let slot = b.get(2..6).map(|d| u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
            return slot.is_some_and(|d| (ctx.slot_name)(d.into()).is_some());
        }
        return b.starts_with(&[0xff, 0xa3])
            && b.get(6..).is_some_and(|n| n.starts_with(&[0x68]) || n.starts_with(&[0x66, 0x0f, 0x1f, 0x44]) || n.starts_with(&[0x66, 0x90]));
    }
    if b.first() == Some(&0xf2) {
        b = &b[1..];
    }
    if b.starts_with(&[0xff, 0x25]) {
        let disp = b
            .get(2..6)
            .map(|d| i32::from_le_bytes([d[0], d[1], d[2], d[3]]));
        // The slot: an import's.
        let next = a + (16 - b.len() as u64) + 6;
        return disp.is_some_and(|d| (ctx.slot_name)(next.wrapping_add(d as i64 as u64)).is_some());
    }
    // Windows on ARM: `adrp x16, page; ldr x16, [x16, #n]; br x16`, the
    // slot an import's. (Taken for a function that takes and gives nothing
    // without a prototype: `_seh_filter_exe()`.) Change 1065,
    // `KIRE_ARM64_IMPORT_STUB_OFF`.
    if b.len() >= 12 && b[8..12] == [0x00, 0x02, 0x1f, 0xd6] && !crate::switches::on("KIRE_ARM64_IMPORT_STUB_OFF") {
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let (page, load) = (w(0), w(4));
        if page & 0x9f00_001f == 0x9000_0010 && load & 0xffc0_03ff == 0xf940_0210 {
            let imm = (page >> 5 & 0x7_ffff) << 2 | page >> 29 & 3;
            let pages = i64::from((imm << 11) as i32 >> 11) << 12;
            let slot = (a & !0xfff).wrapping_add_signed(pages) + u64::from(load >> 10 & 0xfff) * 8;
            return (ctx.slot_name)(slot).is_some();
        }
    }
    // AArch64: br x17 as the fourth instruction.
    b.len() >= 16 && b[12..16] == [0x20, 0x02, 0x1f, 0xd6]
}

/// 32-bit ARM: is the code at `a` a PLT entry (`add ip, pc, #x; add ip,
/// ip, #y; ldr pc, [ip, #z]!`, with a third `add` in the long form, or
/// `ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]`), maybe after a
/// Thumb caller's `bx pc` stub? Before change 631 an entry was summarized
/// as a function that takes and returns nothing: Thumb SQLite's calls to
/// its own exports through the PLT lost their arguments and results
/// (`sqlite3_malloc` tested an `r0` nothing had set).
fn arm32_plt_stub(ctx: &Ctx, a: u64) -> bool {
    let Some(b) = (ctx.code_from)(a & !1, 24) else {
        return false;
    };
    let w: Vec<u32> = b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
    let w = match w.first() {
        Some(&(0x46c0_4778 | 0xe7fd_4778)) => &w[1..],
        _ => &w[..],
    };
    if w.len() >= 3 && w[0] == 0xe59f_c004 && w[1] == 0xe08c_c00f && w[2] == 0xe59c_f000 {
        return true;
    }
    if w.first().is_none_or(|x| x & 0xffff_f000 != 0xe28f_c000) {
        return false;
    }
    for x in w.iter().skip(1).take(3) {
        match x & 0xffff_f000 {
            0xe28c_c000 => continue,
            0xe5bc_f000 => return true,
            _ => return false,
        }
    }
    false
}

/// What `summarize_with` finds about a function.
pub(crate) struct SumOut {
    pub s: passes::Summary,
    /// For each call with a result: the callee, whether the result is
    /// used, and how many bytes of it are read (see `call_result_uses`).
    pub uses: Vec<(u64, u8, u8)>,
    /// What it passes functions of the binary that says what their
    /// parameters are: (callee, argument, hint). Only with `types`.
    pub hints: Vec<(u64, usize, ArgHint)>,
    /// What it does with results of functions of the binary that says
    /// they are pointers: (callee, type). Only with `types`.
    pub ret_hints: Vec<(u64, proto::CType)>,
    /// The addresses it calls directly.
    pub calls: Vec<u64>,
    /// What it does through its pointers. Only with `types`.
    pub ptrs: structs::PtrFacts,
    /// Functions it reads a second result of (rdx after the call).
    pub pairs: Vec<u64>,
    /// Functions taken to return nothing whose result it reads (or
    /// returns: it tail-calls them and its own result is read).
    pub needs: Vec<u64>,
    /// Function pointers it stores at fixed addresses, and the fixed
    /// addresses it calls through (see `passes::slot_uses`).
    pub slots: (Vec<(u64, u64)>, Vec<u64>),
    /// Globals it passes by address to a library function taking a pointer
    /// to a struct (`stat64(name, &fileMetaInfo)`): (global, the struct).
    /// Only with `types`.
    pub globals: Vec<(u64, String)>,
    /// For each direct call: the callee and the argument registers set
    /// before it (see `passes::args_set_at_calls`).
    pub sets: Vec<(u64, u8)>,
    /// ... counted for saying it takes more (`args_set_at_calls`).
    pub sets_more: Vec<(u64, u8)>,
    /// ... only those nothing reads on the way (`args_set_fresh`).
    pub sets_fresh: Vec<(u64, u8)>,
    /// What it calls the values it passes functions of the binary
    /// (`Facts::arg_names`). Only with `types`.
    pub arg_names: Vec<(u64, u8, analysis::ArgName)>,
    /// The functions it passes a sign-extended number in the third and
    /// fourth argument registers (`passes::sign_extended_pairs`).
    pub ext_pairs: Vec<u64>,
    /// It jumps on through a pointer with what came in: how many
    /// arguments it takes is for its callers to say.
    pub open: bool,
    /// It calls through a pointer (not last): when fewer, too.
    pub open_call: bool,
}

/// x86-64 System V: the structs each call passes by value on the stack
/// (`Func::struct_args`), once the jumps that are calls are known (`return
/// h1(st, copy(v), get(v, p), none())`, the last struct where the
/// function's own came. Change 969).
fn stack_struct_args(f: &mut passes::Func, ctx: &Ctx) {
    let x86 = f.conv == Conv::Cdecl32 && proto::Proto::small_structs32();
    if !proto::Proto::structs_on_stack(f.conv) && !x86 {
        return;
    }
    let (ints, floats) = arg_reg_lists(f.conv);
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let ir::StmtKind::Call { callee, .. } = &s.kind
            && let Some(&a) = s.addrs.first()
            && let Some(p) = ctx.callee_proto(callee)
        {
            if x86 && !p.variadic && p.reg_args == 0 {
                let words: i64 = p.params.iter().map(|x| i64::from(x.ty.size.div_ceil(4).max(1) * 4)).sum();
                f.args_end.insert(a, 4 + words + if p.returns_in_memory(f.conv) { 4 } else { 0 });
            }
            if !p.params.iter().any(|x| x.ty.kind == proto::TKind::Aggregate && (x.ty.size > 8 || f.conv == Conv::Aapcs32 || x86))
            {
                continue;
            }
            let v: Vec<(i64, u32)> = p
                .stack_structs(f.conv, &ints, &floats)
                .into_iter()
                .zip(&p.params)
                .filter_map(|(o, x)| Some((o?, x.ty.size)))
                .collect();
            if !v.is_empty() {
                f.struct_args.insert(a, v);
            }
        }
    }
}

/// The function at `start` lifted, its stack worked out: kept (in the
/// analysis) while what it is lifted with is the same.
pub(crate) fn lifted(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Option<(passes::Func, u32)> {
    if let Some(x) = ctx.lifted_mut().get(&start).cloned() {
        return Some(x);
    }
    let (mut f, bits) = prepare(obj, ctx, start, size).ok()?;
    if f.blocks.len() > 2000 {
        return None;
    }
    unflatten::unflatten(&mut f);
    stack_struct_args(&mut f, ctx);
    passes::unset_halves(&mut f);
    passes::stack(&mut f);
    passes::split_stack_arg_copies(&mut f);
    f.simplify_all();
    // Branches the tests on the way to them decide: jumps (or a way the
    // code can't go makes a register it sets on all others a parameter).
    implied::implied_branches_memo(&mut f, start, &ctx.implied);
    passes::resolve_register_callees(&mut f, &|e| code_value(ctx, e));
    passes::fold_slot_callees(&mut f);
    // (PE, and MIPS through its GOT: ELF and Mach-O call imports through
    // their stubs elsewhere. AArch64: the globals given a function looked
    // up by name, loaded into a register and called through it.)
    if ctx.pe || ctx.mips.is_some() {
        if ctx.pe && f.conv == Conv::Aapcs64 {
            passes::import_slot_loads(&mut f, &|g| (ctx.slot_name)(g));
        }
        passes::import_reg_callees(&mut f, &|g| (ctx.slot_name)(g));
    } else if f.conv == Conv::Aapcs64 && !ctx.looked_up.is_empty() {
        passes::import_reg_callees(&mut f, &|g| ctx.looked_up.get(&g).cloned());
    }
    // (Not past the memory budget: then each round lifts them again, and
    // those kept are let go.)
    if ctx.keep_lifted.get() {
        if crate::progress::over_budget() && !crate::switches::on("KIRE_MEMORY_BUDGET_OFF") {
            let mut l = ctx.lifted_mut();
            if !l.is_empty() {
                l.clear();
                l.shrink_to_fit();
            }
        } else {
            ctx.lifted_mut().insert(start, (f.clone(), bits));
        }
    }
    Some((f, bits))
}

/// The function of the binary a pointer in it holds (a GOT slot in
/// position-independent code): called through it, it is that function.
pub(crate) fn code_in_slot(ctx: &Ctx, slot: u64) -> Option<u64> {
    // (Not an import's slot, which holds its PLT entry until bound.)
    let t = *ctx.relocated.get(&slot)?;
    // (Nor a variable of the program's own first given a function's
    // address, which can change: OpenSSL's `free_impl = CRYPTO_free`, in
    // `.data`, set by CRYPTO_set_mem_functions. Read as the function,
    // CRYPTO_free's `if (free_impl != CRYPTO_free)` was always false and
    // its call through free_impl left out.)
    if !(ctx.fixed)(slot) && !crate::switches::on("KIRE_WRITABLE_CODE_SLOTS") {
        return None;
    }
    (ctx.is_code)(t).then_some(t)
}

/// The function a value is: its address, or a pointer to it read from
/// the binary (a GOT slot: `mov r12, [rip+memchr@GOT]`).
fn code_value(ctx: &Ctx, e: &ir::Expr) -> Option<u64> {
    match e {
        ir::Expr::Global(g) | ir::Expr::Const(g, 8) if (ctx.is_code)(*g) => Some(*g),
        ir::Expr::Load(a, w, false) if *w as u32 == ctx.ptr => {
            let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
                return None;
            };
            code_in_slot(ctx, g)
        }
        _ => None,
    }
}

/// The addresses a lifted function calls directly.
pub(crate) fn direct_calls(f: &passes::Func) -> Vec<u64> {
    let mut out: Vec<u64> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.kind {
            ir::StmtKind::Call {
                callee: ir::Callee::Addr(t),
                ..
            } => Some(*t),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Is `c` an allocator: the arguments giving the size of what it
/// returns (in bytes; times the second, `calloc`'s count)? The C
/// library's and wrappers' by name, the binary's own by their summaries.
pub(crate) fn alloc_args(
    ctx: &Ctx,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    c: &ir::Callee,
) -> Option<(usize, Option<usize>)> {
    if let ir::Callee::Addr(t) = c
        && let Some((n, m)) = callee(*t).and_then(|s| s.alloc)
    {
        return Some((n as usize, m.map(|m| m as usize)));
    }
    let n = match c {
        ir::Callee::Named(n) => n.clone(),
        ir::Callee::Addr(a) => (ctx.name_at)(*a)?,
        // Through a pointer set once to it (curl's `Curl_cmalloc =
        // malloc`).
        ir::Callee::Ptr(ir::Expr::Load(a, _, false)) => match **a {
            ir::Expr::Global(s) | ir::Expr::Const(s, _) => {
                (ctx.slot_name)(s).or_else(|| ctx.via(c).and_then(|t| (ctx.name_at)(t)))?
            }
            _ => return None,
        },
        _ => return None,
    };
    let n = n.strip_prefix("__imp_").unwrap_or(&n);
    let n = n.split('@').next().unwrap_or(n);
    match n.trim_start_matches('_') {
        "malloc" | "xmalloc" | "xzalloc" | "zalloc" | "g_malloc" | "g_malloc0" => Some((0, None)),
        "calloc" | "xcalloc" | "g_malloc0_n" | "g_malloc_n" => Some((0, Some(1))),
        _ => None,
    }
}

/// Does `f` return memory it allocates, its size one of its parameters
/// (`xmalloc(n)`: `malloc(n)`, and dying when that fails;
/// `CRYPTO_zalloc(n, file, line)`: `CRYPTO_malloc` then `memset`, which
/// gives back its first argument; a header in front, `malloc(n + 8)`
/// returned 8 bytes on)? Each value it returns is what such a call gave
/// (sized by the same parameters), 0, or what a call through a pointer
/// gave (an allocator set at run time, as the program's own may be); one
/// at least the first.
fn allocates(
    ctx: &Ctx,
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
) -> Option<(u8, Option<u8>)> {
    use ir::{BinOp, Expr, StmtKind};
    if crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == "allocsum"))
    {
        return None;
    }
    fn param(e: &Expr) -> Option<u32> {
        match e {
            Expr::Param(k, _) => Some(*k),
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => param(x),
            Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => param(x),
            _ => None,
        }
    }
    fn zero(e: &Expr) -> bool {
        match e {
            Expr::Const(0, _) => true,
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => zero(x),
            _ => false,
        }
    }
    let first_back = |c: &ir::Callee| {
        let n = match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) => (ctx.name_at)(*a),
            _ => None,
        };
        n.is_some_and(|n| {
            let n = n.strip_prefix("__imp_").unwrap_or(&n);
            matches!(
                n.split('@').next().unwrap_or(n).trim_start_matches('_'),
                "memset" | "memcpy" | "memmove" | "strcpy" | "strcat"
            )
        })
    };
    // What gives a value back: a statement defining it, or a use of a
    // location (block, statement) to look back from.
    enum Item {
        /// (A definition, of the location if one is given.)
        Def(usize, usize, Option<ir::Loc>),
        Use(usize, usize, ir::Loc),
    }
    // (Only what the entry reaches.)
    let mut reached = vec![false; f.blocks.len()];
    let mut stack = vec![0usize];
    while let Some(b) = stack.pop() {
        if b >= f.blocks.len() || reached[b] {
            continue;
        }
        reached[b] = true;
        stack.extend(f.blocks[b].succs.iter().copied());
    }
    let mut work: Vec<Item> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        if !reached[bi] {
            continue;
        }
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Return(Some(e)) => {
                    let e = match e {
                        Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => &**x,
                        e => e,
                    };
                    match e {
                        e if zero(e) => {}
                        Expr::Loc(l) => work.push(Item::Use(bi, si, *l)),
                        _ => return None,
                    }
                }
                // (A tail call: what it gives back is returned.)
                StmtKind::Call { tail: true, .. } => work.push(Item::Def(bi, si, None)),
                _ => {}
            }
        }
    }
    let ssa = ssa::Ssa::build(f);
    let mut found: Option<(u32, Option<u32>)> = None;
    let mut steps = 0;
    while let Some(item) = work.pop() {
        steps += 1;
        if steps > 256 {
            return None;
        }
        let (b2, s2, l) = match item {
            Item::Def(b, s, l) => (b, s, l),
            Item::Use(bi, si, l) => {
                let v = ssa.var(l)?;
                for d in ssa.reaching(f, bi, si, v, 64)? {
                    let ssa::Def::Stmt(b2, s2) = d else {
                        return None;
                    };
                    work.push(Item::Def(b2, s2, Some(l)));
                }
                // (Each definition checked as an item of its own, against
                // the location it defines.)
                continue;
            }
        };
        let stmt = &f.blocks[b2].stmts[s2].kind;
        // (A call that only changes the location, returning nothing in it.)
        if let (StmtKind::Call { ret, .. }, Some(l)) = (stmt, l)
            && ret.as_ref() != Some(&l)
        {
            return None;
        }
        match stmt {
            StmtKind::Call {
                callee: ir::Callee::Ptr(_),
                ..
            } => {}
            StmtKind::Call {
                callee: ir::Callee::Addr(t),
                ..
            } if *t == start => {}
            // (`memset(p, 0, n)` gives `p` back.)
            StmtKind::Call {
                callee: c, args, ..
            } if first_back(c) => match args.first() {
                Some(Expr::Loc(x)) => work.push(Item::Use(b2, s2, *x)),
                _ => return None,
            },
            StmtKind::Call {
                callee: c, args, ..
            } => {
                let (n, m) = alloc_args(ctx, callee, c)?;
                let n = param(args.get(n)?)?;
                let m = match m {
                    Some(m) => Some(param(args.get(m)?)?),
                    None => None,
                };
                if found.is_some_and(|x| x != (n, m)) {
                    return None;
                }
                found = Some((n, m));
            }
            StmtKind::Assign(_, z) if zero(z) => {}
            StmtKind::Assign(_, Expr::Loc(x)) => work.push(Item::Use(b2, s2, *x)),
            _ => return None,
        }
    }
    let (n, m) = found?;
    Some((u8::try_from(n).ok()?, m.and_then(|m| u8::try_from(m).ok())))
}

/// Does `f` return only a byte: each value it returns a comparison's
/// result, a byte, a register of which only the low byte was written (the
/// rest left as it was: `setne bl; mov eax, ebx`), a small constant, or what
/// a function returning a byte gave; one at least not a constant? Then 8:
/// its result's width in bits (the rest of the register means nothing).
fn result_bits(
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    via: &dyn Fn(&ir::Callee) -> Option<u64>,
) -> Option<u8> {
    use ir::{BinOp, Expr, StmtKind};
    if crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == "retbits")) {
        return None;
    }
    let (_, w) = f.returns?;
    if f.returns2.is_some() {
        return None;
    }
    // (Returned in a byte register already: `al`.)
    if w == 1 {
        return Some(8);
    }
    // What a value is: 0 a small constant (any width does), 8 a byte (the
    // rest of the register zero), 9 a byte the rest of whose register is
    // left as it was, None wider or not known; with the locations to look
    // back from. Only where some path leaves the rest (9) is the result a
    // byte: a function zero-extending its comparisons returns an `int`.
    fn kind(e: &Expr, locs: &mut Vec<ir::Loc>, calls: &mut Vec<ir::Callee>) -> Option<u8> {
        match e {
            Expr::Const(c, _) => (*c <= 0xff).then_some(0),
            Expr::Zext(x, 1, _) | Expr::Trunc(x, 1) => {
                let _ = x;
                Some(8)
            }
            Expr::Zext(x, _, _) | Expr::Trunc(x, _) => kind(x, locs, calls),
            Expr::Sext(_, 1, _) => Some(8),
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) => Some(8),
            Expr::Bin(BinOp::And, _, k, _) if matches!(**k, Expr::Const(k, _) if k <= 0xff) => {
                Some(8)
            }
            // (The byte cleared, the rest kept: `xor al, al`. In a 32-bit
            // register too, `and eax, 0xffffff00` (MSVC's x86 CRT, its
            // `bool` results); `KIRE_BYTE_CLEARED_32_OFF`: as before change
            // 441, only all 64 bits.)
            Expr::Bin(BinOp::And, _, k, w)
                if matches!(**k, Expr::Const(k, _) if k & 0xff == 0
                    && (k | 0xff == u64::MAX
                        || (*w == 4 && k | 0xff == 0xffff_ffff
                            && !crate::switches::on("KIRE_BYTE_CLEARED_32_OFF")))) =>
            {
                Some(9)
            }
            // (A byte written into a register the rest of which is kept.)
            Expr::Bin(BinOp::Or, x, y, _) => match &**x {
                Expr::Bin(BinOp::And, _, k, _) if matches!(**k, Expr::Const(k, _) if k & 0xff == 0) => {
                    kind(y, locs, calls).map(|k| k.max(8)).map(|_| 9)
                }
                _ => {
                    let (a, b) = (kind(x, locs, calls)?, kind(y, locs, calls)?);
                    Some(a.max(b))
                }
            },
            Expr::Bin(BinOp::Xor, x, y, _) => {
                let (a, b) = (kind(x, locs, calls)?, kind(y, locs, calls)?);
                Some(a.max(b))
            }
            Expr::Select(_, a, b) => {
                let (a, b) = (kind(a, locs, calls)?, kind(b, locs, calls)?);
                Some(a.max(b))
            }
            Expr::Loc(l) => {
                locs.push(*l);
                Some(0)
            }
            Expr::Call(c, _) => {
                calls.push((**c).clone());
                Some(0)
            }
            _ => None,
        }
    }
    let bits_of = |c: &ir::Callee| -> Option<u8> {
        let t = match c {
            ir::Callee::Addr(t) => *t,
            // (Through a pointer that stands for a function.)
            ir::Callee::Ptr(_) => via(c)?,
            _ => return None,
        };
        if t == start {
            return Some(0);
        }
        match callee(t)?.ret_bits {
            Some(8) => Some(9),
            Some(7) => Some(0),
            _ => None,
        }
    };
    let mut reached = vec![false; f.blocks.len()];
    let mut stack = vec![0usize];
    while let Some(b) = stack.pop() {
        if b >= f.blocks.len() || reached[b] {
            continue;
        }
        reached[b] = true;
        stack.extend(f.blocks[b].succs.iter().copied());
    }
    let ssa = ssa::Ssa::build(f);
    let mut best = 0u8;
    // (One path that leaves the rest of the register and gives 0, 1 or a
    // comparison's result is a `bool`'s, whatever the others give: `mov
    // al, 1` beside `return result;` of a call through a pointer, or
    // `xor al, al` of 0x9800. SDL3's x64 build has 45 such functions, all
    // `bool` in the source. Change 1061, `KIRE_BOOL_RESULT_ALL_PATHS`.)
    let any_path = !crate::switches::on("KIRE_BOOL_RESULT_ALL_PATHS") && f.full == 8;
    let mut merged = false;
    let mut unknown = false;
    fn bool_merge(e: &Expr) -> bool {
        let Expr::Bin(BinOp::Or, x, y, _) = e else { return false };
        let one = |y: &Expr| match y {
            Expr::Const(c, _) => *c <= 1,
            Expr::Zext(c, 1, _) => matches!(**c, Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..)),
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) => true,
            _ => false,
        };
        matches!(&**x, Expr::Bin(BinOp::And, _, k, 8)
            if matches!(**k, Expr::Const(k, _) if k == !0xff))
            && one(y)
    }
    macro_rules! know {
        ($e:expr) => {
            match $e {
                Some(x) => x,
                None if any_path => {
                    unknown = true;
                    continue;
                }
                None => return None,
            }
        };
    }
    // (Values to look at: an expression where it is, or a statement
    // defining a location.)
    let mut work: Vec<(usize, usize, Option<Expr>)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        if !reached[bi] {
            continue;
        }
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Return(Some(e)) => work.push((bi, si, Some(e.clone()))),
                StmtKind::Call {
                    tail: true,
                    callee: c,
                    ..
                } => best = best.max(know!(bits_of(c))),
                _ => {}
            }
        }
    }
    let mut steps = 0;
    let mut seen: crate::hmap::HashSet<(usize, usize)> = Default::default();
    while let Some((bi, si, e)) = work.pop() {
        steps += 1;
        if steps > 256 {
            return None;
        }
        let Some(e) = e else {
            // A definition.
            if !seen.insert((bi, si)) {
                continue;
            }
            match &f.blocks[bi].stmts[si].kind {
                StmtKind::Assign(_, e) => work.push((bi, si, Some(e.clone()))),
                StmtKind::Call { callee: c, .. } => best = best.max(know!(bits_of(c))),
                _ => know!(None),
            }
            continue;
        };
        let (mut locs, mut calls) = (Vec::new(), Vec::new());
        merged |= bool_merge(&e);
        best = best.max(know!(kind(&e, &mut locs, &mut calls)));
        for c in calls {
            best = best.max(know!(bits_of(&c)));
        }
        for l in locs {
            if zero_here(f, bi, si, l) {
                continue;
            }
            let v = know!(ssa.var(l));
            for d in know!(ssa.reaching(f, bi, si, v, 64)) {
                let ssa::Def::Stmt(b2, s2) = d else {
                    know!(None)
                };
                work.push((b2, s2, None));
            }
        }
    }
    if unknown {
        return merged.then_some(8);
    }
    match best {
        9 => Some(8),
        // (Only small constants, on every path: 7, which says nothing of
        // its type but lets a caller returning it with bytes be one, as a
        // `return SDL_SetError(...)` beside `return true`.)
        0 if !crate::switches::on("KIRE_SMALL_RESULT_OFF") => Some(7),
        _ => None,
    }
}

/// `result_bits`, or 32 when the code writes 32 bits of the integer
/// register on every path (an `int`, which callers' `returns_with` take as
/// such).
fn own_result_bits(
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    via: &dyn Fn(&ir::Callee) -> Option<u64>,
) -> Option<u8> {
    let b = result_bits(f, start, callee, via);
    if b.is_none() && f.returns == Some((ir::Loc::Reg(f.ret_regs.0), 4)) && f.full == 8 {
        return Some(32);
    }
    b
}

/// Is `l` known to be 0 at statement `si` of block `bi`: nothing before it
/// in the block sets it, and the only way in is a branch's on `l == 0`
/// (`if (module == 0) return module;`)?
fn zero_here(f: &passes::Func, bi: usize, si: usize, l: ir::Loc) -> bool {
    use ir::{CmpOp, Expr, StmtKind};
    let b = &f.blocks[bi];
    if b.stmts[..si.min(b.stmts.len())]
        .iter()
        .any(|s| s.defs().contains(&l))
    {
        return false;
    }
    let [p] = b.preds.as_slice() else {
        return false;
    };
    let Some(StmtKind::Branch(c, t, e)) = f.blocks[*p].stmts.last().map(|s| &s.kind) else {
        return false;
    };
    // (Only a test of all of it says the whole register is 0.)
    let whole = |x: &Expr| matches!(x, Expr::Loc(m) if *m == l);
    match c {
        Expr::Cmp(CmpOp::Eq, x, z, _) if matches!(**z, Expr::Const(0, _)) && whole(x) => {
            *t == b.start && *e != b.start
        }
        Expr::Cmp(CmpOp::Ne, x, z, _) if matches!(**z, Expr::Const(0, _)) && whole(x) => {
            *e == b.start && *t != b.start
        }
        _ => false,
    }
}

/// A function's summary, with `callee` for the functions it calls; and
/// for each call with a result, whether the result is used. With `types`,
/// its parameters' types (`seeds`: types its callers pass it, used where
/// its own code says less) and what it passes the functions it calls.
#[allow(clippy::too_many_arguments)]
pub(crate) fn summarize_with(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    types: bool,
    seeds: Option<&[Option<proto::CType>]>,
    callback: Option<&proto::CType>,
) -> Option<SumOut> {
    if !(ctx.is_code)(start) {
        return None;
    }
    if let Some(s) = go_special(obj, ctx, start) {
        return Some(SumOut {
            s,
            uses: Vec::new(),
            hints: Vec::new(),
            ret_hints: Vec::new(),
            calls: Vec::new(),
            ptrs: Default::default(),
            pairs: Vec::new(),
            needs: Vec::new(),
            slots: Default::default(),
            globals: Vec::new(),
            sets: Vec::new(),
            sets_more: Vec::new(),
            sets_fresh: Vec::new(),
            arg_names: Vec::new(),
            ext_pairs: Vec::new(),
            open: false,
            open_call: false,
        });
    }
    let (mut f, bits) = lifted(obj, ctx, start, size)?;
    let slots = passes::slot_uses(&f, &*ctx.is_code);
    let sets = passes::args_set_at_calls(&f, false);
    let sets_more = passes::args_set_at_calls(&f, true);
    let sets_fresh = passes::args_set_fresh(&f, &|t| callee(t).map(|s| s.args));
    let ext_pairs = passes::sign_extended_pairs(&f);
    // Passed as a callback (to `qsort`, `pthread_create`, ...): the
    // prototype the function pointer's type gives it.
    let callback = callback.filter(|_| f.proto.is_none());
    if let Some(cb) = callback {
        // (What it reads counts registers only: none on 32-bit x86.)
        let used = callee(start)
            .map(|s| s.args)
            .filter(|_| f.conv != Conv::Cdecl32);
        f.proto = callback_proto(ctx, cb, used);
    }
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    let arm = matches!(f.conv, Conv::Aapcs64 | Conv::GoArm64);
    simplify::VEC_BASE.with(|v| {
        v.set(match f.conv {
            Conv::Aapcs64 | Conv::GoArm64 => arm64::V0,
            Conv::Aapcs32 => arm32::D0,
            Conv::O32 => mips::D0,
            _ => x86::XMM0,
        })
    });
    library_calls(&mut f, ctx);
    passes::call_args(
        &mut f,
        callee,
        &|c| ctx.callee_proto(c),
        &|c| ctx.via(c),
        &|a| (ctx.string_at)(a).filter(|x| !x.1).map(|x| x.0),
    );
    passes::narrow_call_args(&mut f, callee, &|c| ctx.callee_proto(c), &|c| ctx.via(c));
    passes::unread_args(&mut f, callee, &|c| ctx.via(c));
    passes::choices_branched_on(&mut f);
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    // Callers read a result it seemed not to have: what it tail-calls (a
    // function through a pointer, or one like it) gives it.
    let needed = f.proto.is_none()
        && ctx
            .needs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&start);
    let int_ret = ir::Loc::Reg(f.ret_regs.0);
    passes::returns_with_image(&mut f, &*ctx.in_image, &|c| {
        let given = match c {
            ir::Callee::Addr(t) if *t == start => None,
            ir::Callee::Addr(t) if callee(*t).is_some() => {
                let k = callee(*t)?;
                k.ret.map(|r| (r, ret_width(ctx, c, &k)))
            }
            ir::Callee::Ptr(_)
                if ctx
                    .via(c)
                    .is_some_and(|t| t != start && callee(t).is_some()) =>
            {
                // (Its width as the function's it stands for.)
                let t = ctx.via(c)?;
                let k = callee(t)?;
                k.ret.map(|r| (r, ret_width(ctx, &ir::Callee::Addr(t), &k)))
            }
            c => gives_by_proto(obj, ctx, c),
        };
        given.or(needed.then_some((int_ret, 8)))
    }, &|c| void_by_proto(ctx, c));
    if (left_nothing(&f) || for_the_unwinder(obj, ctx, start)) && f.proto.is_none() {
        passes::make_void(&mut f);
    } else
    // A caller reads a second result: the function returns a pair.
    if f.proto.is_none()
        && ctx
            .pairs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&start)
    {
        passes::second_return(&mut f);
    } else if passes::pair_by_code(&f, &|c| ctx.callee_proto(c).is_some_and(|p| proto::Proto::pair64(f.conv, &p.ret)))
        || go_pair_by_code(obj, &f, ctx)
    {
        // (Or the code gives back a pair, 32-bit ARM and MIPS: change
        // 611, so its callers read the second half too; or Go string /
        // (T, error) / multi-return.)
        passes::second_return(&mut f);
    }
    // A prototype that says `void` (and wasn't found to return after all):
    // nothing, here as when it is decompiled, so its returns don't read
    // what the call before them left (`enterinc(g); return;` isn't a read
    // of enterinc's result).
    if f.proto.as_ref().is_some_and(|p| p.ret.is_void()) {
        passes::make_void(&mut f);
    }
    let pairs = passes::second_result_reads(&f);
    let mut needs = passes::unexpected_result_reads(&f);
    if needed {
        needs.extend(passes::tail_callees(&f));
        needs.sort_unstable();
        needs.dedup();
    }
    let uses = passes::call_result_uses(&f);
    let calls = direct_calls(&f);
    let open = f.proto.is_none()
        && passes::passes_on_through_pointer(&f, &|c| {
            ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
        });
    // (`KIRE_PASSED_ON_CALL_OFF`: only a jump on, as before change 409.)
    let open_call = f.proto.is_none()
        && !crate::switches::on("KIRE_PASSED_ON_CALL_OFF")
        && passes::calls_through_pointer(&f, &|c| {
            ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
        });
    let mut s = passes::summary(&f, callee);
    // (32-bit x86: a function taking its stack arguments off as it returns
    // (`ret 8`: stdcall, thiscall) is no variadic one, which can't; the
    // address of one of its arguments isn't `va_start`'s. MSVC tinyxml2's
    // `XMLElement::IntAttribute(name, defaultValue)` passes `&i`, kept in
    // `defaultValue`'s slot, to `XMLUtil::ToInt`: taken for variadic, it
    // was declared cdecl and run so side by side, `this` on the stack.
    // As many stack arguments as it takes off. Change 813,
    // `KIRE_X86_POPS_NOT_VARIADIC_OFF`.)
    if f.conv == Conv::Cdecl32
        && f.proto.is_none()
        && !crate::switches::on("KIRE_X86_POPS_NOT_VARIADIC_OFF")
        && let Some(n) = x86::ret_pops(ctx, start)
        && n > 0
        && n % 4 == 0
    {
        s.variadic = false;
        s.stack_args = Some(s.stack_args.unwrap_or(0).max(n as usize / 4));
    }
    // What its callers say it takes, when it passes on what came in
    // through a pointer (EVP_PKEY_verify's `jmp r9` with rdi to r8).
    // (And what nine in ten of its calls set beyond what any function's
    // code reads: parameters it never reads; see `analysis::passed_on`.)
    // (Since change 767 also one calling through a pointer, not last:
    // `analysis::passed_on`'s others; those positions kept below, which
    // is how a decompiled function takes them, the vote not being kept.)
    let mut voted: Vec<u8> = Vec::new();
    // (Not one calling through the link register, code decoded in the
    // wrong state: in c767 eight such functions of the stripped ARM-mode
    // Lua and SQLite were given their callers' arguments and differed.
    // Change 768, `KIRE_LR_CALL_VOTES_KEPT`.)
    if (open
        || (f.proto.is_none()
            && (!open_call
                || (!crate::switches::on("KIRE_PASSED_ON_CALLS_OFF")
                    && (crate::switches::on("KIRE_LR_CALL_VOTES_KEPT")
                        || !passes::calls_through_link_register(&f))))
            && !s.variadic))
        && let Some(&n) = ctx.passed_on.read().unwrap_or_else(|e| e.into_inner()).get(&start)
    {
        // (The ones its own code doesn't read: unread, so a call's that
        // nothing sets is 0.)
        if !open {
            s.unread.extend((s.args..n).map(|k| k as u8));
            if open_call {
                voted.extend((s.args..n).map(|k| k as u8));
            }
        }
        s.args = s.args.max(n);
    }
    if (open || open_call)
        && let Some(&n) = ctx.passed_on_less.read().unwrap_or_else(|e| e.into_inner()).get(&start)
    {
        // (Never fewer than its code reads itself, leaving out what it
        // passes on through pointers: BusyBox's `ip_do(func, argv)`
        // moves argv to rdi for `jmp func`, a read, though its callers
        // pass argv on as it came to them.)
        let mut own = f.clone();
        for b in &mut own.blocks {
            for st in &mut b.stmts {
                if let ir::StmtKind::Call { callee: ir::Callee::Ptr(_), args, arg_regs, .. } = &mut st.kind {
                    args.clear();
                    arg_regs.clear();
                }
            }
        }
        let floor = passes::summary(&own, callee).args;
        s.args = s.args.min(n.max(floor));
    }
    // (Positions its callers' say it takes more of, or fewer, than its
    // code reads: not for them to leave unset.)
    if open || open_call {
        s.unread.clear();
        s.unread.extend(voted.iter().copied());
    }
    s.unread.retain(|&k| (k as usize) < s.args);
    s.callback = callback.cloned();
    if !types {
        // (The result's width in every round, so that a caller's goes by
        // its callees' found in the round before: `return
        // WIN_SetErrorFromHRESULT(...)`, a byte as the callee's.)
        if f.proto.is_none() {
            s.ret_bits = own_result_bits(&f, start, callee, &|c| ctx.via(c));
        }
        return Some(SumOut {
            s,
            uses,
            hints: Vec::new(),
            ret_hints: Vec::new(),
            calls,
            ptrs: Default::default(),
            pairs,
            needs,
            slots,
            globals: Vec::new(),
            sets,
            sets_more,
            sets_fresh,
            arg_names: Vec::new(),
            ext_pairs,
            open,
            open_call,
        });
    }
    // The parameters' types, from how the code uses them (strings built
    // in a buffer as the `strcpy` they stand for: a `char*`).
    // 32-bit ARM and MIPS: 64-bit parameters in pairs of registers, as
    // the code uses them (found with a parameter for each register, then
    // made one).
    let x86_two = f.conv == Conv::Cdecl32 && s.stack_args.unwrap_or(0) >= 2;
    if f.proto.is_none() && (s.args >= 2 && matches!(f.conv, Conv::Aapcs32 | Conv::O32) || x86_two) {
        let mut probe = f.clone();
        passes::params(&mut probe);
        passes::propagate(&mut probe);
        let extended = ctx.ext_pairs.read().unwrap_or_else(|e| e.into_inner()).contains(&start);
        let found = passes::pair_params(&probe, extended);
        if !found.is_empty() {
            let (live_in, _) = passes::liveness(&f);
            f.pad = found.contains(&2)
                && f.conv != Conv::Cdecl32
                && live_in
                    .first()
                    .is_some_and(|e| !e.contains(&ir::Loc::Reg(f.arg_regs[1])));
            f.pairs64 = found;
        }
    }
    passes::params(&mut f);
    passes::propagate(&mut f);
    // A frame MSVC keeps in memory for its funclets: a parameter's home
    // slot read as the parameter (as `frame_stores` does when the funclets
    // are brought in), so that what the code passes it to types it.
    if f.frame_shared
        && !crate::switches::on("KIRE_HOME_PARAMS_OFF")
        && funclets_leave_frame(obj, ctx, start)
        && home_params(&mut f)
    {
        passes::propagate(&mut f);
    }
    s.pairs64 = f.pairs64.clone();
    s.pad = f.pad;
    // A struct returned through memory the caller gives.
    s.ret_mem = passes::ret_mem_blind(&f, &|c| {
        if let Some(p) = ctx.callee_proto(c) {
            return p.returns_in_memory(f.conv).then_some(p.ret.size);
        }
        match c {
            ir::Callee::Addr(t) if *t != start => callee(*t)?.ret_mem,
            _ => None,
        }
    });
    let typed = typed_other(&f);
    if !built::rewrite(&mut f.blocks, ctx, f.full, &typed).is_empty() {
        passes::propagate(&mut f);
    }
    let callee_type = |c: &ir::Callee, k: usize| -> Option<proto::CType> {
        if let Some(p) = ctx.callee_proto(c) {
            return p.params.get(k).map(|p| p.ty.clone());
        }
        match c {
            ir::Callee::Addr(t) if *t != start => callee(*t)?.param_types.get(k)?.clone(),
            // (Through a pointer that stands for one of the binary's
            // functions: its.)
            ir::Callee::Ptr(_) => {
                let t = ctx.via(c).filter(|t| *t != start)?;
                if let Some(p) = ctx.protos.borrow().get(&t) {
                    return p.params.get(k).map(|p| p.ty.clone());
                }
                callee(t)?.param_types.get(k)?.clone()
            }
            _ => None,
        }
    };
    // (What a callee returns of what it was given: `ctx =
    // ossl_lib_ctx_get_concrete(a1); ctx->x`, a1 read through.)
    let returns_arg = |c: &ir::Callee| -> Vec<u8> {
        match c {
            ir::Callee::Addr(t) if *t != start => {
                callee(*t).map(|s| s.returned).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    };
    s.param_types = passes::infer_param_types(&f, &callee_type, &returns_arg);
    // A Rust trait method with a fixed signature (`<T as Debug>::fmt`):
    // its parameters are pointers where the code says less (`void*`, which
    // struct recovery may make a struct).
    if f.proto.is_none()
        && let Some(p) = ctx.trait_protos.get(&start)
    {
        for (k, q) in p.params.iter().enumerate().take(f.params.len()) {
            if s.param_types.len() <= k {
                s.param_types.resize(k + 1, None);
            }
            if s.param_types[k].is_none() && f.params[k].1 == f.full {
                s.param_types[k] = Some(q.ty.clone());
            }
        }
    }
    s.returned = passes::returned_params(&f);
    if !crate::switches::on("KIRE_PARAM_NAMES_OFF") {
        // (From prototypes only, a library function's: names carried
        // further down a chain of the binary's functions name what is
        // only passed on, often a register a callee doesn't read.)
        s.param_names =
            passes::param_names(&f, &|c, k| ctx.callee_proto(c)?.params.get(k)?.name.clone());
    }
    // Types callers pass it: kept where its own code says less.
    if let Some(seeds) = seeds
        && f.proto.is_none()
    {
        for (k, t) in s.param_types.iter_mut().enumerate() {
            if let Some(Some(p)) = seeds.get(k)
                && t.as_ref().is_none_or(|t| less_specific(t, p))
            {
                *t = Some(p.clone());
            }
        }
    }
    // Parameters used only as floating-point values (32-bit x86 passes
    // floats on the stack): `float`, `double`.
    if f.proto.is_none() {
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none()
                && let Some(w) = passes::param_float_width(&f, i)
            {
                *t = Some(proto::base_type(
                    if w == 4 { "float" } else { "double" },
                    ctx.ptr,
                ));
            }
        }
    }
    // ... or passed only for another function's `float` (change 492).
    if f.proto.is_none() && !crate::switches::on("KIRE_FLOAT_PARAM_PASSED_OFF") {
        let is4 = |c: &ir::Callee, k: usize| match c {
            // (What the analysis has for the callee: `callee`, not the
            // context's summaries, which it hasn't been given yet.)
            ir::Callee::Addr(t) if *t != start && callee(*t).is_some_and(|q| q.args == 0 && q.floats4.contains(&(k as u8))) => {
                true
            }
            // (A library function's, by its prototype: `return floorf(x);`,
            // a jump. Change 1008.)
            c => {
                !crate::switches::on("KIRE_FLOAT_PARAM_LIBRARY_OFF")
                    && ctx
                        .callee_proto(c)
                        .is_some_and(|p| p.params.get(k).is_some_and(|x| x.ty.is_float() && x.ty.size == 4))
            }
        };
        let (_, float_regs) = arg_reg_lists(f.conv);
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none() && passes::param_passed_as_float4(&f, i, &is4) {
                *t = Some(proto::base_type("float", ctx.ptr));
                // (And its callers pass it so.)
                if let Some((ir::Loc::Reg(r), _)) = f.params.get(i)
                    && let Some(k) = float_regs.iter().position(|x| x == r)
                    && !s.floats4.contains(&(k as u8))
                {
                    s.floats4.push(k as u8);
                    s.floats4.sort_unstable();
                }
            }
        }
    }
    // Integer parameters used only as 32 bits (or passed for another
    // function's `int`): `int32_t`, which callers' parameters passed for
    // them take in turn.
    if f.proto.is_none() && !crate::switches::on("KIRE_PARAM_INT_OFF") {
        let width = |c: &ir::Callee, k: usize| match c {
            ir::Callee::Addr(t) if *t == start => None,
            c => int_param_width(ctx, c, k, callee),
        };
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none()
                && let Some(w) = passes::param_narrow_width(&f, i, &width)
            {
                *t = Some(proto::base_type(&format!("int{}_t", w as u32 * 8), ctx.ptr));
            }
        }
    }
    // Parameters passed for a `printf` format's conversions: `%s` a
    // string, `%d` an `int`.
    if f.proto.is_none() {
        for (i, t) in format_param_types(&f, ctx, callee) {
            if let Some(slot) = s.param_types.get_mut(i)
                && slot.is_none()
                && f.params[i].1 == f.full
            {
                *slot = Some(t);
            }
        }
    }
    // A C++ function's parameters as its mangled name declares them
    // (`FormMain::GeneraKey(std::string)`): over what the code's use
    // suggests (a `std::string`'s copy-on-write header read at -12 looked
    // like a virtual base's offset, so a class with virtual bases).
    if f.proto.is_none() && !crate::switches::on("KIRE_SIGNATURE_TYPES_OFF") {
        let mangled = ctx.mangled.get_or_init(|| mangled_names(obj));
        if let Some(sym) = mangled.by_addr.get(&start) {
            let returns_first = passes::returned_params(&f).contains(&0);
            for (k, t) in signature_types(ctx, start, sym, &f, mangled, returns_first) {
                if s.param_types.len() <= k {
                    s.param_types.resize(k + 1, None);
                }
                s.param_types[k] = Some(t);
            }
        }
    }
    s.ret_type = passes::infer_ret_type(&f, &s.param_types);
    // (A `float` in the vector register's low 4 bytes, every return giving
    // the bits of a 4-byte float there: `movss xmm0, [rsp+0x40]` or a
    // `float` parameter as it came, MSVC tinyxml2's
    // `XMLElement::FloatAttribute(name, defaultValue)`, which had been a
    // `double`. Change 816, `KIRE_FLOAT_RESULT_LOW_OFF`.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && !crate::switches::on("KIRE_FLOAT_RESULT_LOW_OFF")
        && matches!(f.conv, Conv::Win64 | Conv::SysV)
        && matches!(f.returns, Some((ir::Loc::Reg(r), 8)) if Some(r) == f.ret_regs.1)
    {
        let mut any = false;
        let mut all = true;
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let ir::StmtKind::Return(Some(e)) = &st.kind {
                any = true;
                let low = match e {
                    ir::Expr::Bits(x, 8, true) => match &**x {
                        ir::Expr::Load(_, 4, true) => true,
                        // (A 4-byte parameter that came in a vector register.)
                        ir::Expr::Param(k, 4) => matches!(f.params.get(*k as usize),
                            Some((ir::Loc::Reg(r), 4)) if simplify::is_vec(*r)),
                        _ => false,
                    },
                    _ => false,
                };
                all &= low;
            }
        }
        if any && all {
            s.ret_type = Some(proto::base_type("float", ctx.ptr));
        }
    }
    // (A `float` in the vector register: change 491.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && matches!(f.returns, Some((ir::Loc::Reg(r), 4))
            if Some(r) == f.ret_regs.1
                || (f.conv == Conv::O32 && f.ret_regs.1.map(|x| x + 32) == Some(r))
                || (passes::arm_singles(f.conv) && r == arm32::S0))
    {
        s.ret_type = Some(proto::base_type("float", ctx.ptr));
    }
    // (AArch64: all 16 bytes of q0, a `long double`: callers' `__m128`.
    // Change 625, `KIRE_FLOAT16_RESULT_OFF`.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && f.conv == Conv::Aapcs64
        && f.returns == Some((ir::Loc::Reg(arm64::V0), 16))
        && !crate::switches::on("KIRE_FLOAT16_RESULT_OFF")
        && (!matches!(ctx.platform, consts::Platform::Windows | consts::Platform::MacOs)
            || crate::switches::on("KIRE_FLOAT16_EVERYWHERE"))
    {
        s.ret_type = Some(proto::CType {
            text: "__m128".into(),
            size: 16,
            kind: proto::TKind::Float,
            pointee: None,
        });
    }
    if s.ret_type.is_none() && f.proto.is_none() {
        s.ret_type = own_pointer_result(&f, ctx, start, callee, &s.param_types);
    }
    s.alloc = allocates(ctx, &f, start, callee);
    if f.proto.is_none() {
        s.ret_bits = own_result_bits(&f, start, callee, &|c| ctx.via(c));
    }
    // What it passes functions of the binary: strings, and values of known
    // types (evidence of their parameters' types).
    if f.proto.is_none() && s.param_types.len() == f.params.len() {
        f.param_decls = s
            .param_types
            .iter()
            .enumerate()
            .map(|(i, t)| t.clone().map(|t| (format!("a{}", i + 1), t)))
            .collect();
    }
    let bits_ = bits;
    let conv_ = f.conv;
    let go_abi = ctx.go_abi;
    let reg_name = move |r: u8, w: u8| match conv_ {
        Conv::GoAmd64 if r == 14 => "g".to_string(),
        Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
        Conv::Aapcs32 => arm32::reg_name(r, w),
        Conv::O32 => mips::reg_name(r, w),
        _ if arm => arm64::reg_name(r, w),
        _ => x86::reg_name(r, bits_, w),
    };
    split::shared_objects(&mut f, ctx);
    split::variables(&mut f);
    let ptrs = {
        let env = ctx.types.borrow().clone();
        let full = f.full as u64;
        let vtable = |a: u64| -> Option<(String, i64, u32)> {
            // One RTTI or debug information doesn't name (a C++ program
            // built without RTTI): a run of functions in read-only data
            // stored at the start of an object, a class of its own.
            let (class, o) = match env.vtables.get(&a) {
                Some(x) => x.clone(),
                None if ctx.cpp
                    && !(ctx.is_code)(a)
                    && (ctx.fixed)(a)
                    && (ctx.read)(a, full as usize)
                        .is_some_and(|b| (ctx.is_code)(read_ptr_endian(&b, full, ctx.is_big_endian()))) =>
                {
                    // (Its symbol names it, in a program built without
                    // RTTI: `_ZTVN7leveldb21InternalKeyComparatorE`, two
                    // pointers before. Change 1043, `KIRE_VTABLE_SYMBOL_OFF`.)
                    let named = (ctx.name_at)(a.wrapping_sub(2 * full))
                        .filter(|n| n.starts_with("_ZTV") && !crate::switches::on("KIRE_VTABLE_SYMBOL_OFF"))
                        .and_then(|n| class_of_symbol(&n))
                        .filter(|c| env.records.contains_key(c));
                    (named.unwrap_or_else(|| unnamed_class(a)), 0)
                }
                None => return None,
            };
            // Its slots: the functions it lists.
            let mut n = 0;
            while n < 1024 {
                if n > 0 && env.vtables.contains_key(&(a + n as u64 * full)) {
                    break;
                }
                let Some(b) = (ctx.read)(a + n as u64 * full, full as usize) else {
                    break;
                };
                if !(ctx.is_code)(read_ptr_endian(&b, full, ctx.is_big_endian())) {
                    break;
                }
                n += 1;
            }
            Some((class, o, n))
        };
        let is_new = |c: &ir::Callee| {
            let n = match c {
                ir::Callee::Named(n) => Some(n.clone()),
                ir::Callee::Addr(a) => (ctx.name_at)(*a),
                _ => None,
            };
            n.is_some_and(|n| is_operator_new(&n))
        };
        // A library function's prototype: called by name, or through a
        // pointer set once to one (curl's `Curl_cfree = free`).
        let lib_proto = |c: &ir::Callee| -> Option<proto::Proto> {
            match c {
                ir::Callee::Named(_) => ctx.callee_proto(c),
                ir::Callee::Ptr(_) => {
                    let t = ctx.via(c)?;
                    let n = (ctx.name_at)(t)?;
                    let n = n.strip_prefix("__imp_").unwrap_or(&n);
                    proto::library(n.split('@').next().unwrap_or(n), ctx.ptr)
                }
                ir::Callee::Addr(_) => None,
            }
        };
        structs::collect(
            &f,
            &structs::Known {
                is_code: &|a| (ctx.is_code)(a),
                is_const: &|a| (ctx.constant)(a, 1).is_some(),
                vtable: &vtable,
                is_new: &is_new,
                alloc_size: &|c, args| {
                    let konst = |e: Option<&ir::Expr>| match e? {
                        ir::Expr::Const(v, _) => Some(*v),
                        ir::Expr::Zext(x, ..) | ir::Expr::Sext(x, ..) => match **x {
                            ir::Expr::Const(v, _) => Some(v),
                            _ => None,
                        },
                        _ => None,
                    };
                    let (n, m) = alloc_args(ctx, callee, c)?;
                    let n = konst(args.get(n))?;
                    match m {
                        Some(m) => n.checked_mul(konst(args.get(m))?),
                        None => Some(n),
                    }
                },
                ptr_arg: &|c, k| match c {
                    // (A function of the binary's: what its own code says
                    // of the parameter, `free`d or read through.)
                    ir::Callee::Addr(_) => {
                        callee_type(c, k).is_some_and(|t| t.kind == proto::TKind::Pointer)
                    }
                    _ => lib_proto(c).is_some_and(|p| {
                        p.params
                            .get(k)
                            .is_some_and(|q| q.ty.kind == proto::TKind::Pointer)
                    }),
                },
                ptr_ret: &|c| lib_proto(c).is_some_and(|p| p.ret.kind == proto::TKind::Pointer),
                via: &|c| ctx.via(c).filter(|t| *t != start),
                arg_name: &|c, k| ctx.callee_proto(c)?.params.get(k)?.name.clone(),
                size: &|a| (ctx.data_size)(a).filter(|&s| s > 0),
                word: &|a| {
                    // (Writable data too, for the functions a table there
                    // holds as it was built: SQLite's `memdb_vfs`, whose
                    // other fields are set when it starts, so not read-only;
                    // its other words read as 0. Change 687,
                    // `KIRE_WRITABLE_TABLES_OFF`.)
                    let fixed = (ctx.fixed)(a);
                    if !fixed && crate::switches::on("KIRE_WRITABLE_TABLES_OFF") {
                        return None;
                    }
                    let b = (ctx.read)(a, full as usize)?;
                    let v = read_ptr_endian(&b, full, ctx.is_big_endian());
                    Some(if fixed || (ctx.is_code)(v) { v } else { 0 })
                },
            },
        )
    };
    user_vars_into(ctx, start, &mut f, &reg_name);
    recheck_float_slots(&mut f);
    let gotos = crate::hmap::HashSet::default();
    let printer = print::Printer::new(&f, ctx, &reg_name, &gotos);
    // What a call calls, by name (an import's, without `__imp_` or `@N`).
    let callee_name = |c: &ir::Callee| -> Option<String> {
        let n = match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(t) => (ctx.name_at)(*t),
            ir::Callee::Ptr(p) => match ctx.via(c) {
                Some(t) => (ctx.name_at)(t),
                None => match p {
                    ir::Expr::Load(a, _, false) => match **a {
                        ir::Expr::Global(g) | ir::Expr::Const(g, _) => (ctx.name_at)(g),
                        _ => None,
                    },
                    _ => None,
                },
            },
        }?;
        let n = n.strip_prefix("__imp_").unwrap_or(&n);
        let n = n.trim_start_matches('_');
        Some(n.split('@').next().unwrap_or(n).to_string())
    };
    let mut hints = Vec::new();
    // (What it calls what it passes: change 932.)
    let mut arg_names = Vec::new();
    let own_names = if crate::switches::on("KIRE_CALLER_NAMES_OFF") {
        None
    } else {
        Some(printer.param_names())
    };
    let ret_hints = result_hints(&f, ctx, &callee_type);
    let mut calls = calls;
    for b in &f.blocks {
        for st in &b.stmts {
            let mut sites: Vec<(ir::Callee, Vec<ir::Expr>)> = Vec::new();
            if let ir::StmtKind::Call { callee, args, .. } = &st.kind {
                sites.push((callee.clone(), args.clone()));
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let ir::Expr::Call(c, args) = x {
                        sites.push(((**c).clone(), args.clone()));
                    }
                });
            }
            for (c, args) in &sites {
                // A window procedure set by `SetWindowLong(Ptr)(hwnd,
                // GWL_WNDPROC, proc)` (subclassing: the value is a number
                // to the prototype): a callback of the window procedure's
                // type.
                if let Some(n) = callee_name(c)
                    && matches!(
                        n.as_str(),
                        "SetWindowLongA"
                            | "SetWindowLongW"
                            | "SetWindowLongPtrA"
                            | "SetWindowLongPtrW"
                    )
                    && let (Some(ir::Expr::Const(idx, _)), Some(v)) = (args.get(1), args.get(2))
                    && *idx as u32 as i32 == -4
                    && let Some(ty) = ctx
                        .named_proto("CallWindowProcA")
                        .and_then(|p| p.params.first().map(|x| x.ty.clone()))
                {
                    for g in code_addresses(ctx, v) {
                        hints.push((g, 2, ArgHint::Callback(ty.clone())));
                        calls.push(g);
                    }
                }
                for (k, a) in args.iter().enumerate() {
                    // A function of the binary passed as a callback: it
                    // gets the prototype the parameter's type says.
                    let gs = code_addresses(ctx, a);
                    if !gs.is_empty()
                        && let Some(ty) = callee_type(c, k).filter(|t| {
                            // (`()` says nothing of the parameters: the
                            // decompiler's own for one it calls through.)
                            t.text
                                .find("(*)(")
                                .is_some_and(|i| !t.text[i + 4..].trim_start().starts_with(')'))
                        })
                    {
                        for g in gs {
                            hints.push((g, k, ArgHint::Callback(ty.clone())));
                            calls.push(g);
                        }
                        continue;
                    }
                    // A call to a function of the binary, or through a table
                    // of them (each may be the one called).
                    let targets = match c {
                        ir::Callee::Addr(t) => vec![*t],
                        ir::Callee::Ptr(p) => code_addresses(ctx, p),
                        _ => Vec::new(),
                    };
                    if targets.is_empty() {
                        continue;
                    }
                    if let Some(h) = arg_hint(ctx, &printer, a) {
                        for t in &targets {
                            hints.push((*t, k, h.clone()));
                        }
                    }
                    if let Some(own) = &own_names
                        && k < 256
                        && let Some(n) = arg_name(&printer, own, a)
                    {
                        for t in &targets {
                            arg_names.push((*t, k as u8, n.clone()));
                        }
                    }
                }
            }
        }
    }
    // (What it gives no name kept only beside a name it gives the same
    // argument at another call: see `analysis::caller_names`. In a fixed
    // order, each once.)
    {
        let named: HashSet<(u64, u8)> = arg_names
            .iter()
            .filter(|x| !matches!(x.2, analysis::ArgName::Other))
            .map(|x| (x.0, x.1))
            .collect();
        arg_names.retain(|x| !matches!(x.2, analysis::ArgName::Other) || named.contains(&(x.0, x.1)));
        let key = |n: &analysis::ArgName| match n {
            analysis::ArgName::Name(s) => (0u8, s.clone()),
            analysis::ArgName::Param(i) => (1, i.to_string()),
            analysis::ArgName::Other => (2, String::new()),
        };
        arg_names.sort_by_key(|x| (x.0, x.1, key(&x.2)));
        arg_names.dedup();
    }
    // A function of the binary stored where a function pointer of a
    // known type goes (`wc.lpfnWndProc = wnd_proc` before
    // `RegisterClassExW(&wc)`): a callback of that type too.
    for b in &f.blocks {
        for st in &b.stmts {
            let ir::StmtKind::Store(a, v, w) = &st.kind else {
                continue;
            };
            let gs = code_addresses(ctx, v);
            if gs.is_empty() {
                continue;
            }
            let path = match a {
                ir::Expr::StackAddr(o) => typing::stack_access(&printer, *o, *w, false),
                a => typing::access(&printer, a, *w, false),
            };
            let Some(ty) = path.map(|p| p.ty).filter(|t| {
                t.text
                    .find("(*)(")
                    .is_some_and(|i| !t.text[i + 4..].trim_start().starts_with(')'))
            }) else {
                continue;
            };
            for g in gs {
                hints.push((g, 0, ArgHint::Callback(ty.clone())));
                calls.push(g);
            }
        }
    }
    // A parameter stored where a function pointer of a known type goes
    // (MSACCESS's RegisterWindowClass: its edx stored in
    // `wc.lpfnWndProc` before `RegisterClassExA(&wc)`): the parameter has
    // that type, so a function its callers pass there is a callback of it.
    if f.proto.is_none() && !crate::switches::on("KIRE_FIELD_PARAM_TYPES_OFF") {
        for b in &f.blocks {
            for st in &b.stmts {
                let ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Param(i, pw), w) =
                    &st.kind
                else {
                    continue;
                };
                if *pw != f.full || *w != f.full {
                    continue;
                }
                let Some(ty) = typing::stack_access(&printer, *o, *w, false)
                    .map(|p| p.ty)
                    .filter(|t| {
                        t.text
                            .find("(*)(")
                            .is_some_and(|k| !t.text[k + 4..].trim_start().starts_with(')'))
                    })
                else {
                    continue;
                };
                let i = *i as usize;
                if s.param_types.len() <= i {
                    s.param_types.resize(i + 1, None);
                }
                if s.param_types[i]
                    .as_ref()
                    .is_none_or(|t| t.kind != proto::TKind::Pointer || t.text.ends_with("void*"))
                {
                    s.param_types[i] = Some(ty);
                }
            }
        }
    }
    // Functions called through a table of them.
    for b in &f.blocks {
        for st in &b.stmts {
            if let ir::StmtKind::Call {
                callee: ir::Callee::Ptr(p),
                ..
            } = &st.kind
            {
                calls.extend(code_addresses(ctx, p));
            }
        }
    }
    calls.sort_unstable();
    calls.dedup();
    let globals = struct_globals(ctx, &f);
    // The register positions its callers' votes added (`voted`), untyped,
    // before the types of its stack parameters, which come after all its
    // registers: as a decompiled function takes them (otherwise those
    // types fall one place short and all are dropped: clang OpenSSL's
    // `CRYPTO_cfb128_8_encrypt` with r9 added, all `int64_t`). Change 767.
    let regs_own = f.params.iter().take_while(|(l, _)| matches!(l, ir::Loc::Reg(_))).count();
    if s.param_types.len() > regs_own {
        let mut v = voted.clone();
        v.sort_unstable();
        for k in v {
            let k = k as usize;
            if k >= regs_own && k <= s.param_types.len() {
                s.param_types.insert(k, None);
            }
        }
    }
    Some(SumOut {
        s,
        uses,
        hints,
        ret_hints,
        calls,
        ptrs,
        pairs,
        needs,
        slots,
        globals,
        sets,
        sets_more,
        sets_fresh,
        arg_names,
        ext_pairs,
        open,
        open_call,
    })
}

/// Globals passed by address to a library function whose prototype
/// takes a pointer to a struct there (`stat64(name, &fileMetaInfo)`): the
/// global is one (`struct stat`), as a parameter passed there would be.
fn struct_globals(ctx: &Ctx, f: &passes::Func) -> Vec<(u64, String)> {
    if crate::switches::on("KIRE_GLOBAL_TYPES_OFF") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let ir::StmtKind::Call { callee, args, .. } = &st.kind else {
            continue;
        };
        // (A library function's, through its PLT stub or import slot: the
        // program's own functions take what their code says.)
        let Some(p) = ctx.callee_proto(callee) else {
            continue;
        };
        if p.source != "library" {
            continue;
        }
        for (k, a) in args.iter().enumerate() {
            let ir::Expr::Global(g) = a else { continue };
            let Some(t) = p.params.get(k).map(|q| &q.ty) else {
                continue;
            };
            if t.kind != proto::TKind::Pointer || (ctx.is_code)(*g) {
                continue;
            }
            let Some(pointee) = t.pointee.as_deref() else {
                continue;
            };
            let text = pointee.text.trim_start_matches("const ").to_string();
            if pointee.kind == proto::TKind::Aggregate
                && ctx.types.borrow().record_of(pointee).is_some()
                && !out.contains(&(*g, text.clone()))
            {
                out.push((*g, text));
            }
        }
    }
    out
}

/// What the facts of the program's functions say its globals are (see
/// `struct_globals`), where they agree and nothing else does already
/// (debug information): their types, named as the symbols name them.
pub(crate) fn type_globals(ctx: &Ctx, found: &[(u64, String)]) {
    let mut by: HashMap<u64, Option<String>> = HashMap::default();
    for (g, t) in found {
        let e = by.entry(*g).or_insert_with(|| Some(t.clone()));
        if e.as_deref().is_some_and(|x| x != t) {
            *e = None;
        }
    }
    let mut add: Vec<(u64, String, String)> = Vec::new();
    {
        let env = ctx.types.borrow();
        for (g, t) in by {
            let Some(t) = t else { continue };
            if env.global_at(g).is_some() {
                continue;
            }
            let Some(name) = (ctx.name_at)(g) else {
                continue;
            };
            add.push((g, name, t));
        }
    }
    if add.is_empty() {
        return;
    }
    add.sort();
    let abi = ctx.abi;
    let mut env = (**ctx.types.borrow()).clone();
    env.add_globals(&add, abi);
    *ctx.types.borrow_mut() = std::sync::Arc::new(env);
}

/// What a function's code does with the results of the binary's functions
/// it calls that says they are pointers: passed for a parameter of a
/// pointer type (that type: `strlen(f())`, a `const char*`), or read
/// through (`f()->x`, `*(int*)(f() + 8)`: a `void*`). Each as (callee,
/// type). A result is a call's when the call is the only thing that sets
/// the variable it is in.
fn result_hints(
    f: &passes::Func,
    ctx: &Ctx,
    callee_type: &dyn Fn(&ir::Callee, usize) -> Option<proto::CType>,
) -> Vec<(u64, proto::CType)> {
    use ir::{BinOp, Expr, StmtKind};
    if crate::switches::on("KIRE_RET_PTR_OFF") {
        return Vec::new();
    }
    // Locations set once, by a call's result.
    let mut defs: HashMap<ir::Loc, (usize, Option<u64>)> = HashMap::default();
    for b in &f.blocks {
        for st in &b.stmts {
            let by = match &st.kind {
                StmtKind::Call {
                    callee: ir::Callee::Addr(t),
                    ..
                } => Some(*t),
                _ => None,
            };
            for l in st.defs() {
                let e = defs.entry(l).or_insert((0, None));
                e.0 += 1;
                e.1 = by;
            }
        }
    }
    // (A parameter's register too has a value from before.)
    for (l, _) in &f.params {
        defs.entry(*l).or_insert((0, None)).0 += 1;
    }
    let of = |e: &Expr| -> Option<u64> {
        match e {
            Expr::Call(c, _) => match &**c {
                ir::Callee::Addr(t) => Some(*t),
                _ => None,
            },
            Expr::Loc(l) => match defs.get(l) {
                Some((1, Some(t))) => Some(*t),
                _ => None,
            },
            _ => None,
        }
    };
    let ptr = ctx.ptr;
    let void_ptr = proto::pointer_to(proto::base_type("void", ptr), ptr);
    let mut out: Vec<(u64, proto::CType)> = Vec::new();
    for b in &f.blocks {
        for st in &b.stmts {
            let mut sites: Vec<(ir::Callee, Vec<Expr>)> = Vec::new();
            if let StmtKind::Call { callee, args, .. } = &st.kind {
                sites.push((callee.clone(), args.clone()));
            }
            let mut loads: Vec<u64> = Vec::new();
            if let StmtKind::Store(a, _, _) = &st.kind {
                let base = match a {
                    Expr::Bin(BinOp::Add, x, y, _) if matches!(**y, Expr::Const(..)) => x,
                    a => a,
                };
                loads.extend(of(base));
            }
            for e in st.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Call(c, args) => sites.push(((**c).clone(), args.clone())),
                    Expr::Load(a, ..) => {
                        let base = match &**a {
                            Expr::Bin(BinOp::Add, x, y, _) if matches!(**y, Expr::Const(..)) => x,
                            a => a,
                        };
                        loads.extend(of(base));
                    }
                    _ => {}
                });
            }
            for (c, args) in &sites {
                for (k, a) in args.iter().enumerate() {
                    if let Some(t) = of(a)
                        && let Some(ty) = callee_type(c, k)
                        && ty.pointee.is_some()
                        && !ty.text.contains("(*)")
                    {
                        out.push((t, ty));
                    }
                }
            }
            for t in loads {
                out.push((t, void_ptr.clone()));
            }
        }
    }
    out.sort_by(|a, b| (a.0, &a.1.text).cmp(&(b.0, &b.1.text)));
    out.dedup_by(|a, b| a.0 == b.0 && a.1.text == b.1.text);
    out
}

/// The types a `printf`-like call's format gives the parameters passed
/// for its conversions: (parameter, type). `%s` a `const char*`, `%p` a
/// `void*`, `%d` (`%u`, `%x`, `%c`) an `int`, `%ld` and the like an
/// `int64_t`. The format is the variadic library function's last named
/// parameter, a string literal.
fn format_param_types(
    f: &passes::Func,
    ctx: &Ctx,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
) -> Vec<(usize, proto::CType)> {
    use ir::{Expr, StmtKind};
    if crate::switches::on("KIRE_FORMAT_TYPES_OFF") {
        return Vec::new();
    }
    let ptr = ctx.ptr;
    let mut out = Vec::new();
    for b in &f.blocks {
        for st in &b.stmts {
            let StmtKind::Call {
                callee: c, args, ..
            } = &st.kind
            else {
                continue;
            };
            let name = match c {
                ir::Callee::Named(n) => n.clone(),
                ir::Callee::Addr(t) => (ctx.name_at)(*t).unwrap_or_default(),
                _ => continue,
            };
            if !name.contains("printf") {
                continue;
            }
            // Where the format is: the prototype's last parameter, or (a
            // program's own printf, `BIO_printf`) the last fixed one of a
            // function the analysis found variadic.
            let fi = match ctx.callee_proto(c) {
                Some(p) => {
                    if !p.variadic || p.params.is_empty() {
                        continue;
                    }
                    let fi = p.params.len() - 1;
                    if !p.params[fi].ty.text.contains("char") {
                        continue;
                    }
                    fi
                }
                None => match c {
                    ir::Callee::Addr(t) => match callee(*t) {
                        Some(k) if k.variadic && k.args > 0 => k.args - 1,
                        _ => continue,
                    },
                    _ => continue,
                },
            };
            // The format: a string, or either of two (`mr ? "%s..." :
            // "+DT:%s..."`), where they agree.
            let string = |e: &Expr| match e {
                Expr::Global(a) | Expr::Const(a, _) => match (ctx.string_at)(*a) {
                    Some((s, false)) => Some(s),
                    _ => None,
                },
                _ => None,
            };
            let fmts: Vec<String> = match args.get(fi) {
                Some(Expr::Select(_, x, y)) => match (string(x), string(y)) {
                    (Some(x), Some(y)) => vec![x, y],
                    _ => continue,
                },
                Some(e) => match string(e) {
                    Some(s) => vec![s],
                    None => continue,
                },
                None => continue,
            };
            let Some(mut convs) = format_convs(&fmts[0], ptr) else {
                continue;
            };
            for other in &fmts[1..] {
                let Some(more) = format_convs(other, ptr) else {
                    convs.clear();
                    break;
                };
                let agree = convs
                    .iter()
                    .zip(&more)
                    .take_while(|(a, b)| matches!((a, b), (Some(a), Some(b)) if a.text == b.text))
                    .count();
                convs.truncate(agree);
            }
            for (j, t) in convs.into_iter().enumerate() {
                let Some(t) = t else { break };
                let Some(a) = args.get(fi + 1 + j) else { break };
                let i = match a {
                    Expr::Param(i, _) => *i as usize,
                    Expr::Trunc(x, _) => match &**x {
                        Expr::Param(i, _) => *i as usize,
                        _ => continue,
                    },
                    _ => continue,
                };
                // (An `int` only from a whole parameter used as one.)
                if t.kind != proto::TKind::Pointer && !matches!(a, Expr::Trunc(..)) {
                    continue;
                }
                out.push((i, t));
            }
        }
    }
    out
}

/// A `printf` format's conversions, in order, as the types of the integer
/// arguments they take (`None` where one isn't understood, which ends
/// them); none when there are floats among them (which go in other
/// registers, so the rest can't be lined up).
fn format_convs(fmt: &str, ptr: u32) -> Option<Vec<Option<proto::CType>>> {
    let mut convs: Vec<Option<proto::CType>> = Vec::new();
    let mut it = fmt.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            continue;
        }
        let mut long = 0;
        let mut star = 0;
        let conv = loop {
            match it.next() {
                None => break None,
                Some('*') => star += 1,
                Some('l') | Some('j') | Some('z') | Some('t') | Some('q') => long += 1,
                Some('L') => long += 2,
                Some(c) if "-+ #0123456789.'hI".contains(c) => {}
                Some(c) => break Some(c),
            }
        };
        for _ in 0..star {
            convs.push(Some(proto::base_type("int", ptr)));
        }
        let t = match conv {
            Some('s') if long == 0 => {
                Some(proto::pointer_to(proto::base_type("const char", ptr), ptr))
            }
            Some('p') => Some(proto::pointer_to(proto::base_type("void", ptr), ptr)),
            Some('d' | 'i' | 'u' | 'x' | 'X' | 'o' | 'c') => Some(proto::base_type(
                if long > 0 { "int64_t" } else { "int" },
                ptr,
            )),
            // (Floats go in their own registers; `%n`, `%ls`.)
            Some('f' | 'g' | 'e' | 'a' | 'F' | 'G' | 'E' | 'A') => None,
            _ => {
                // Not understood: the rest can't be placed.
                convs.push(None);
                break;
            }
        };
        // (A float's place among the integer arguments: none.)
        if !matches!(conv, Some('f' | 'g' | 'e' | 'a' | 'F' | 'G' | 'E' | 'A')) {
            convs.push(t);
        }
    }
    // (Floats skipped above: only when there are none can the integer
    // arguments be lined up with the conversions.)
    if fmt.contains(['f', 'g', 'e'])
        && fmt.split('%').skip(1).any(|c| {
            c.trim_start_matches(|x: char| "-+ #0123456789.lL".contains(x))
                .starts_with(['f', 'g', 'e', 'a', 'F', 'G', 'E', 'A'])
        })
    {
        return None;
    }
    Some(convs)
}

/// The width of a callee's integer parameter `k` when it is 32 bits or
/// less (4): by its prototype, or the analysis' summary of it.
fn int_param_width(
    ctx: &Ctx,
    c: &ir::Callee,
    k: usize,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
) -> Option<u8> {
    let narrow = |t: &proto::CType| {
        matches!(t.kind, proto::TKind::Int | proto::TKind::Uint) && matches!(t.size, 1..=4)
    };
    if let Some(p) = ctx.callee_proto(c) {
        return p.params.get(k).filter(|p| narrow(&p.ty)).map(|_| 4);
    }
    if crate::switches::on("KIRE_PARAM_INT_OFF") {
        return None;
    }
    let t = match c {
        ir::Callee::Addr(t) => *t,
        ir::Callee::Ptr(_) => ctx.via(c)?,
        _ => return None,
    };
    if let Some(p) = ctx.protos.borrow().get(&t) {
        return p.params.get(k).filter(|p| narrow(&p.ty)).map(|_| 4);
    }
    let s = callee(t)?;
    s.param_types
        .get(k)?
        .as_ref()
        .filter(|t| narrow(t))
        .map(|_| 4)
}

/// A pointer its own code returns: a string's address (`const char*`),
/// what a callee returning a pointer gave (its type: `return
/// malloc(n)`, a `void*`), on every path that says, none returning a
/// number but 0.
fn own_pointer_result(
    f: &passes::Func,
    ctx: &Ctx,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    params: &[Option<proto::CType>],
) -> Option<proto::CType> {
    use ir::{Expr, StmtKind};
    if crate::switches::on("KIRE_RET_PTR_OFF") {
        return None;
    }
    let (rl, w) = f.returns?;
    if rl != ir::Loc::Reg(f.ret_regs.0) || w != f.full || f.returns2.is_some() {
        return None;
    }
    let ptr = ctx.ptr;
    let of_callee = |c: &ir::Callee| -> Option<Option<proto::CType>> {
        if let Some(p) = ctx.callee_proto(c) {
            return Some((p.ret.kind == proto::TKind::Pointer).then_some(p.ret.clone()));
        }
        match c {
            ir::Callee::Addr(t) if *t != start => {
                let k = callee(*t)?;
                let t = k.ret_type?;
                Some((t.kind == proto::TKind::Pointer).then_some(t))
            }
            _ => None,
        }
    };
    let copies_off = crate::switches::on("KIRE_RET_PTR_COPIES_OFF");
    let mut found: Option<proto::CType> = None;
    let mut add = |t: Option<Option<proto::CType>>| -> bool {
        match t {
            // (Not known: says nothing.)
            None => true,
            // A number.
            Some(None) => false,
            Some(Some(t)) => {
                // (`char *` and `const char *` both: text it may change.)
                let plain = |x: &proto::CType| x.text.replace("const ", "");
                match &found {
                    Some(x) if x.text != t.text && plain(x) == plain(&t) => {
                        found = Some(if x.text.starts_with("const ") {
                            t
                        } else {
                            x.clone()
                        });
                    }
                    // (`void *` and a typed pointer: the typed one.)
                    Some(x) if x.text == "void*" && !copies_off => found = Some(t),
                    Some(_) if t.text == "void*" && !copies_off => {}
                    Some(x) if x.text != t.text => {
                        found = Some(proto::pointer_to(proto::base_type("void", ptr), ptr));
                    }
                    Some(_) => {}
                    None => found = Some(t),
                }
                true
            }
        }
    };
    for (bi, b) in f.blocks.iter().enumerate() {
        let Some(last) = b.stmts.last() else { continue };
        let e = match &last.kind {
            StmtKind::Call {
                callee, tail: true, ..
            } => {
                if !add(of_callee(callee)) {
                    return None;
                }
                continue;
            }
            StmtKind::Return(Some(e)) => e,
            _ => continue,
        };
        let e: &Expr = match e {
            Expr::Zext(x, ..) => x,
            e => e,
        };
        let t = match e {
            Expr::Const(0, _) => None,
            Expr::Const(..) => Some(None),
            // A parameter returned as it came (`return p;`): its type,
            // where it is a pointer.
            Expr::Param(i, _) if !copies_off => params
                .get(*i as usize)
                .cloned()
                .flatten()
                .map(|t| (t.kind == proto::TKind::Pointer).then_some(t)),
            Expr::Global(a) if !(ctx.is_code)(*a) => Some(Some(match (ctx.string_at)(*a) {
                Some((_, wide)) => proto::pointer_to(
                    proto::base_type(if wide { "const wchar_t" } else { "const char" }, ptr).with_wide_chars(ctx.abi.wchar),
                    ptr,
                ),
                None => proto::pointer_to(proto::base_type("void", ptr), ptr),
            })),
            Expr::Call(c, _) => of_callee(c),
            // An entry of a read-only table of addresses (`return
            // fmtmappings[i].guid;`): a pointer, a string's when the
            // first entry is one.
            Expr::Load(a, lw, false) if *lw == f.full => table_entry(ctx, a).map(|v| {
                Some(match (ctx.string_at)(v) {
                    Some((_, wide)) => proto::pointer_to(
                        proto::base_type(if wide { "const wchar_t" } else { "const char" }, ptr).with_wide_chars(ctx.abi.wchar),
                        ptr,
                    ),
                    None => proto::pointer_to(proto::base_type("void", ptr), ptr),
                })
            }),
            // A choice of two (`found != 0 ? found + 1 : s`): each.
            Expr::Select(_, x, y) if !copies_off => {
                let arm = |e: &Expr| -> Option<Option<proto::CType>> {
                    let mut e = e;
                    if let Expr::Bin(ir::BinOp::Add | ir::BinOp::Sub, x, c, _) = e
                        && matches!(**c, Expr::Const(..))
                    {
                        e = x;
                    }
                    match e {
                        Expr::Const(0, _) => None,
                        Expr::Const(..) => Some(None),
                        Expr::Loc(r @ ir::Loc::Reg(_)) => {
                            reg_pointer(f, bi, b.stmts.len() - 1, *r, 0, &of_callee, params)
                        }
                        Expr::Param(i, _) => params
                            .get(*i as usize)
                            .cloned()
                            .flatten()
                            .map(|t| (t.kind == proto::TKind::Pointer).then_some(t)),
                        Expr::Call(c, _) => of_callee(c),
                        _ => None,
                    }
                };
                // (A number on either side says nothing for sure: a size
                // chosen, a flag; the other side may still be a pointer.)
                match (arm(x), arm(y)) {
                    (Some(None), _) | (_, Some(None)) => None,
                    (Some(Some(a)), Some(Some(b))) => {
                        let plain = |t: &proto::CType| t.text.replace("const ", "");
                        if a.text == b.text {
                            Some(Some(a))
                        } else if plain(&a) == plain(&b) {
                            Some(Some(if a.text.starts_with("const ") { b } else { a }))
                        } else if a.text == "void*" {
                            // (`void *` from one, a typed pointer from the
                            // other: the typed one.)
                            Some(Some(b))
                        } else if b.text == "void*" {
                            Some(Some(a))
                        } else {
                            Some(Some(proto::pointer_to(proto::base_type("void", ptr), ptr)))
                        }
                    }
                    (Some(Some(a)), None) | (None, Some(Some(a))) => Some(Some(a)),
                    _ => None,
                }
            }
            Expr::Loc(l @ ir::Loc::Reg(_)) => {
                // What set it last: a call's result, through copies
                // between registers (`rbx = malloc(512); ...; rax = rbx;`),
                // a pointer stepped (`found + 1`) and a choice of two
                // (`found != 0 ? found + 1 : s`), and into the block
                // before when it has only one.
                if copies_off {
                    let mut t = None;
                    for st in b.stmts.iter().rev().skip(1) {
                        if st.defs().contains(l) {
                            if let StmtKind::Call {
                                callee,
                                ret: Some(r),
                                ..
                            } = &st.kind
                                && r == l
                            {
                                t = of_callee(callee);
                            }
                            break;
                        }
                    }
                    t
                } else {
                    reg_pointer(f, bi, b.stmts.len() - 1, *l, 0, &of_callee, params)
                }
            }
            _ => None,
        };
        if !add(t) {
            return None;
        }
    }
    found
}

/// What register `l` holds when statement `upto` of block `bi` runs, for
/// `own_pointer_result`: a pointer of a type (`Some(Some(t))`), a number
/// (`Some(None)`), or not known (`None`).
fn reg_pointer(
    f: &passes::Func,
    bi: usize,
    upto: usize,
    l: ir::Loc,
    depth: u32,
    of_callee: &dyn Fn(&ir::Callee) -> Option<Option<proto::CType>>,
    params: &[Option<proto::CType>],
) -> Option<Option<proto::CType>> {
    use ir::{BinOp, Expr, StmtKind};
    if depth > 16 {
        return None;
    }
    let (mut at, mut upto, mut steps) = (bi, upto, 0);
    loop {
        let stmts = &f.blocks[at].stmts[..upto.min(f.blocks[at].stmts.len())];
        if let Some((k, st)) = stmts
            .iter()
            .enumerate()
            .rev()
            .find(|(_, s)| s.defs().contains(&l))
        {
            // A value an expression gives, at statement k.
            let value = |e: &Expr| -> Option<Option<proto::CType>> {
                let mut e = e;
                // (A pointer stepped by a constant: still one; a number
                // stepped says nothing for sure.)
                let mut stepped = false;
                if let Expr::Bin(BinOp::Add | BinOp::Sub, x, c, _) = e
                    && matches!(**c, Expr::Const(..))
                {
                    e = x;
                    stepped = true;
                }
                let v = match e {
                    // (A null pointer says nothing.)
                    Expr::Const(0, _) => None,
                    Expr::Const(..) => Some(None),
                    Expr::Loc(r @ ir::Loc::Reg(_)) => {
                        reg_pointer(f, at, k, *r, depth + 1, of_callee, params)
                    }
                    Expr::Param(i, _) => params
                        .get(*i as usize)
                        .cloned()
                        .flatten()
                        .map(|t| (t.kind == proto::TKind::Pointer).then_some(t)),
                    _ => None,
                };
                if stepped || depth > 0 {
                    v.filter(Option::is_some)
                } else {
                    v
                }
            };
            return match &st.kind {
                StmtKind::Call {
                    callee,
                    ret: Some(r),
                    ..
                } if *r == l => of_callee(callee),
                StmtKind::Assign(d, Expr::Select(_, x, y)) if *d == l => {
                    let zero = |e: &Expr| matches!(e, Expr::Const(0, _));
                    match (zero(x), zero(y)) {
                        (true, _) => value(y),
                        (_, true) => value(x),
                        _ => match (value(x), value(y)) {
                            (Some(Some(a)), Some(Some(b))) => Some(Some(if a.text == b.text {
                                a
                            } else {
                                // (`char *` and `const char *`: `char *`.)
                                let plain = |t: &proto::CType| t.text.replace("const ", "");
                                if plain(&a) == plain(&b) {
                                    if a.text.starts_with("const ") { b } else { a }
                                } else if a.text == "void*" {
                                    b
                                } else if b.text == "void*" {
                                    a
                                } else {
                                    return None;
                                }
                            })),
                            (Some(Some(a)), None) | (None, Some(Some(a))) => Some(Some(a)),
                            _ => None,
                        },
                    }
                }
                StmtKind::Assign(d, e) if *d == l => value(e),
                _ => None,
            };
        }
        let [p] = f.blocks[at].preds[..] else {
            return None;
        };
        if p == at || steps > 16 {
            return None;
        }
        at = p;
        upto = f.blocks[p].stmts.len();
        steps += 1;
    }
}

/// The first entry of a table of addresses in read-only data that `a`
/// indexes (`table + i * 16`, `table + 8 + i * 8`): its value, when it is
/// an address in the binary (not 0, not a number).
fn table_entry(ctx: &Ctx, a: &ir::Expr) -> Option<u64> {
    use ir::{BinOp, Expr};
    if crate::switches::on("KIRE_TABLE_PTR_OFF") {
        return None;
    }
    let mut base = None;
    let mut off: u64 = 0;
    let mut terms = vec![a];
    while let Some(t) = terms.pop() {
        match t {
            Expr::Bin(BinOp::Add, x, y, _) => {
                terms.push(x);
                terms.push(y);
            }
            Expr::Global(g) if base.is_none() => base = Some(*g),
            Expr::Global(_) => return None,
            Expr::Const(k, _) => off = off.wrapping_add(*k),
            _ => {}
        }
    }
    let at = base?.wrapping_add(off);
    if !(ctx.fixed)(at) {
        return None;
    }
    let b = (ctx.read)(at, ctx.ptr as usize)?;
    let v = read_ptr_endian(&b, ctx.ptr as u64, ctx.is_big_endian());
    (v != 0 && (ctx.read)(v, 1).is_some()).then_some(v)
}

/// What an argument says about the parameter it is passed for.
#[derive(Clone, Debug, PartialEq)]
pub enum ArgHint {
    /// A string literal (wide or not).
    String(bool),
    /// A value of this (pointer) type.
    Type(proto::CType),
    /// The function passed, as a callback of this function pointer type
    /// (`int (*)(const void*, const void*)` for `qsort`).
    Callback(proto::CType),
    /// A pointer, by the caller's own code (a local's or a global's
    /// address, a value it reads through), of no type that says more.
    Pointer,
    /// A number that isn't an address (`f(x, 3)`), or a value of fewer
    /// bits than a pointer.
    Scalar,
    /// A global's address (`f(&g)`): a pointer, and which object.
    Global(u64),
}

/// What a caller calls a value it passes a function of the binary, as its
/// code prints it (change 932): a name its code gives it (`fp` from `fp =
/// fopen(...)`, without the `_2` of a second one; a parameter's a
/// prototype names), or its own parameter (named as its summary names it,
/// or as its callers do: `analysis::caller_names`). Something else (no name it
/// gives) for a name made up (`rax`, `var_18`), a name for only what kind
/// of value it is (`Printer::weak_name`), `result`, `main`'s parameters'
/// names (what they are to `main`, not to the function it passes them to:
/// `argc` was the length `skip_spaces` takes), or anything but a
/// variable.
fn arg_name(p: &print::Printer, own: &[String], a: &ir::Expr) -> Option<analysis::ArgName> {
    let mut a = a;
    while let ir::Expr::Zext(x, ..) | ir::Expr::Sext(x, ..) | ir::Expr::Trunc(x, _) = a {
        a = x;
    }
    if !matches!(a, ir::Expr::Param(..) | ir::Expr::Loc(_)) {
        return Some(analysis::ArgName::Other);
    }
    let t = p.expr(a, 0);
    // (Its own parameter, as the summary names it: the names the code gives
    // it while the analysis goes on aren't always those it ends with,
    // `memset`'s `s` for ARM's `pool_zero`'s pool, passed on to `pool_grab`.)
    // (A name a prototype gives it, the declarations' or the debug
    // information's, as it is.)
    if let Some(i) = own.iter().position(|n| *n == t) {
        let declared = p
            .param_decl(i as u32)
            .is_some_and(|(n, _)| *n == t && *n != format!("a{}", i + 1));
        if !declared {
            return Some(match u8::try_from(i) {
                Ok(i) => analysis::ArgName::Param(i),
                Err(_) => analysis::ArgName::Other,
            });
        }
    }
    if compare::made_up_name(&t) || p.weak_name(&t) {
        return Some(analysis::ArgName::Other);
    }
    let base = match t.rsplit_once('_') {
        Some((b, d)) if !b.is_empty() && !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => b,
        _ => t.as_str(),
    };
    let ok = base.len() <= 32
        && base.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !matches!(base, "result" | "this" | "argc" | "argv" | "envp")
        && !compare::made_up_name(base);
    Some(if ok {
        analysis::ArgName::Name(base.to_string())
    } else {
        analysis::ArgName::Other
    })
}

/// The address of code an argument is (a function passed on).
/// The functions an argument may be: an address of code, or an entry of
/// a table of them (`table[i]`).
fn code_addresses(ctx: &Ctx, a: &ir::Expr) -> Vec<u64> {
    if let Some(g) = code_address(ctx, a) {
        return vec![g];
    }
    let ptr = ctx.ptr as u64;
    let ir::Expr::Load(addr, w, false) = a else {
        return Vec::new();
    };
    let ir::Expr::Bin(ir::BinOp::Add, base, idx, _) = &**addr else {
        return Vec::new();
    };
    let (ir::Expr::Global(t) | ir::Expr::Const(t, _)) = **base else {
        return Vec::new();
    };
    let scaled = match &**idx {
        ir::Expr::Bin(ir::BinOp::Mul, _, k, _) => matches!(**k, ir::Expr::Const(k, _) if k == ptr),
        ir::Expr::Bin(ir::BinOp::Shl, _, k, _) => {
            matches!(**k, ir::Expr::Const(k, _) if 1u64 << k == ptr)
        }
        _ => false,
    };
    if *w as u64 != ptr || !scaled {
        return Vec::new();
    }
    let mut out = Vec::new();
    for k in 0..64 {
        let Some(b) = (ctx.read)(t + k * ptr, ptr as usize) else {
            break;
        };
        let v = read_ptr_endian(&b, ptr, ctx.is_big_endian());
        if !(ctx.is_code)(v) {
            break;
        }
        out.push(v);
    }
    out
}

fn read_ptr_endian(b: &[u8], full: u64, big: bool) -> u64 {
    if full == 8 && b.len() >= 8 {
        let arr: [u8; 8] = b[..8].try_into().unwrap_or_default();
        if big { u64::from_be_bytes(arr) } else { u64::from_le_bytes(arr) }
    } else if b.len() >= 4 {
        let arr: [u8; 4] = b[..4].try_into().unwrap_or_default();
        (if big { u32::from_be_bytes(arr) } else { u32::from_le_bytes(arr) }) as u64
    } else {
        0
    }
}

fn code_address(ctx: &Ctx, a: &ir::Expr) -> Option<u64> {
    let g = match a {
        ir::Expr::Global(g) => *g,
        ir::Expr::Const(g, w) if *w >= 4 => *g,
        _ => return None,
    };
    (ctx.is_code)(g).then_some(g)
}

fn arg_hint(ctx: &Ctx, p: &print::Printer, a: &ir::Expr) -> Option<ArgHint> {
    if let ir::Expr::Global(g) = a
        && let Some((_, wide)) = (ctx.string_at)(*g)
    {
        return Some(ArgHint::String(wide));
    }
    let ptr = ctx.ptr;
    match a {
        ir::Expr::Global(g)
            if !crate::switches::on("KIRE_GLOBAL_THIS_OFF") && !(ctx.is_code)(*g) =>
        {
            return Some(ArgHint::Global(*g));
        }
        ir::Expr::StackAddr(_) | ir::Expr::Global(_) => return Some(ArgHint::Pointer),
        ir::Expr::Const(0, _) => return None,
        ir::Expr::Const(v, w) => {
            return Some(if *w as u32 == ptr && (ctx.read)(*v, 1).is_some() {
                ArgHint::Pointer
            } else {
                ArgHint::Scalar
            });
        }
        // (A narrower value widened, or a wide one cut: a number. `mov
        // edi, 96` is `Zext(96, 4, 8)`.)
        ir::Expr::Zext(x, from, _) | ir::Expr::Sext(x, from, _)
            if (*from as u32) < ptr && !matches!(**x, ir::Expr::Const(0, _)) =>
        {
            return Some(ArgHint::Scalar);
        }
        ir::Expr::Trunc(_, w) if (*w as u32) < ptr => return Some(ArgHint::Scalar),
        _ => {}
    }
    let t = typing::expr_type(p, a)?;
    if t.kind != proto::TKind::Pointer {
        return (t.size != 0 && t.size < ptr && t.kind != proto::TKind::Void)
            .then_some(ArgHint::Scalar);
    }
    let pointee = t.pointee.as_deref()?;
    // Only types that say more than the code itself would: pointers to
    // declared structs (or typedefs of them), and named pointer types.
    let env = ctx.types.borrow();
    if !pointee.is_void()
        && (env.record_of(pointee).is_some() || env.typedefs.contains_key(&t.text))
    {
        Some(ArgHint::Type(t))
    } else {
        Some(ArgHint::Pointer)
    }
}

/// Is `t` (what a function's own code says) less than `p` (what it was
/// passed)? `void*` or a scalar pointer, where a struct pointer is passed.
pub(crate) fn less_specific(t: &proto::CType, p: &proto::CType) -> bool {
    // (Text is never less: a `const char *` a function passes to
    // `strrchr` stays one, whatever a caller's mistaken struct says; a
    // caller's type and the callee's fed each other, BusyBox's
    // `bb_basename(struct stat *s)` from the stat prototypes.)
    let text = |x: &proto::CType| {
        x.kind == proto::TKind::Int && x.size == 1 && !crate::switches::on("KIRE_TEXT_LESS")
    };
    t.kind == proto::TKind::Pointer
        && p.kind == proto::TKind::Pointer
        && t.text != p.text
        && t.pointee
            .as_ref()
            .is_none_or(|x| x.kind != proto::TKind::Aggregate && !text(x))
        && p.pointee
            .as_ref()
            .is_some_and(|x| x.kind == proto::TKind::Aggregate)
}

/// Give a function the names and types people gave its variables.
fn user_vars_into(
    ctx: &Ctx,
    start: u64,
    f: &mut passes::Func,
    reg_name: &dyn Fn(u8, u8) -> String,
) {
    debug_vars_into(f);
    results_fill_their_slots(ctx, f);
    register_vars_into(ctx, f);
    class_types_into(ctx, start, f);
    let Some(vars) = ctx.user_vars.borrow().get(&start).cloned() else {
        return;
    };
    let env = ctx.types.borrow().clone();
    for v in vars {
        // A parameter (`a1`): its name and type in the signature.
        if let Some(i) = v
            .var
            .trim()
            .strip_prefix('a')
            .and_then(|n| n.parse::<usize>().ok())
            .filter(|&n| n >= 1 && n <= f.params.len())
            .map(|n| n - 1)
        {
            let ty =
                v.ty.as_deref()
                    .filter(|t| !t.trim().is_empty())
                    .and_then(|t| env.parse_type(t, ctx.abi));
            if f.param_decls.len() < f.params.len() {
                f.param_decls.resize(f.params.len(), None);
            }
            let old = f.param_decls[i].clone();
            let name = v
                .name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .or_else(|| old.as_ref().map(|o| o.0.clone()))
                .unwrap_or_else(|| format!("a{}", i + 1));
            let ty = ty.or_else(|| old.map(|o| o.1)).unwrap_or_else(|| {
                proto::base_type(&print::int_type(f.params[i].1, true), ctx.ptr)
            });
            f.param_decls[i] = Some((name, ty));
            continue;
        }
        let Some(key) = var_key(&v.var, f, reg_name) else {
            f.notes.push(format!(
                "no variable {} here (named or typed in the project: set_variable with no name and no type takes that back)",
                v.var
            ));
            continue;
        };
        let ty = match v.ty.as_deref().filter(|t| !t.trim().is_empty()) {
            Some(t) => match env.parse_type(t, ctx.abi) {
                Some(ty) => Some(ty),
                None => {
                    f.notes
                        .push(format!("the type of {} isn't understood: {t}", v.var));
                    None
                }
            },
            None => None,
        };
        let name = v.name.clone().filter(|n| !n.trim().is_empty());
        // What debug information says stays where the project says nothing.
        let old = f.vars.remove(&key).filter(|o| o.debug);
        f.vars.insert(
            key,
            typing::VarInfo {
                name: name.or_else(|| old.as_ref().and_then(|o| o.name.clone())),
                ty: ty.or_else(|| old.and_then(|o| o.ty)),
                debug: false,
            },
        );
    }
}

/// C++ classes from their vtables, where nothing better says: a function
/// in a class's vtable takes a pointer to it as `this`; a pointer the
/// vtable is stored through (by a constructor or destructor) points to
/// one, and a stack slot it is stored in starts one.
fn class_types_into(ctx: &Ctx, start: u64, f: &mut passes::Func) {
    use ir::{Expr, StmtKind};
    let env = ctx.types.borrow().clone();
    if env.vtables.is_empty() {
        return;
    }
    let full = f.full;
    let class_type = |c: &str| proto::CType {
        text: c.to_string(),
        size: env.records.get(c).map_or(0, |r| r.size),
        kind: proto::TKind::Aggregate,
        pointee: None,
    };
    let class_ptr = |c: &str| proto::pointer_to(class_type(c), full as u32);
    if f.param_decls.len() < f.params.len() {
        f.param_decls.resize(f.params.len(), None);
    }
    // A virtual method: `this` in the first argument register (ecx on
    // 32-bit x86: MSVC's thiscall).
    let first = if f.conv == Conv::Cdecl32 {
        Some(x86::RCX)
    } else {
        arg_reg_lists(f.conv).0.first().copied()
    };
    if f.proto.is_none()
        && let Some((class, slot)) = ctx.method_classes().get(&start).cloned()
    {
        f.notes.push(format!(
            "in the vtable of {class} (slot {slot}): a virtual method"
        ));
        // Over a type guessed from use (no prototype here).
        if let (Some((ir::Loc::Reg(r), _)), Some(fr)) = (f.params.first(), first)
            && *r == fr
        {
            f.param_decls[0] = Some(("this".into(), class_ptr(&class)));
        }
    }
    // Vtables stored: the most derived class's (a constructor stores its
    // bases' first, a destructor after).
    let vt_of = |e: &Expr| -> Option<(String, i64)> {
        let a = match e {
            Expr::Global(a) => *a,
            Expr::Const(a, w) if *w == full => *a,
            _ => return None,
        };
        env.vtables.get(&a).cloned()
    };
    let slots_of = |c: &str| -> usize {
        ctx.method_classes()
            .values()
            .filter(|(k, _)| k == c)
            .map(|(_, s)| s + 1)
            .max()
            .unwrap_or(0)
    };
    let mut found: Vec<(Expr, String)> = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            let (target, v) = match &s.kind {
                StmtKind::Store(a, v, w) if *w == full => (a.clone(), v),
                StmtKind::Assign(ir::Loc::Stack(o, w), v) if *w == full => (Expr::StackAddr(*o), v),
                _ => continue,
            };
            let Some((class, o)) = vt_of(v) else { continue };
            // The object: where the vtable pointer is, less its offset.
            let obj = match &target {
                Expr::StackAddr(s) => Some(Expr::StackAddr(s - o)),
                x if o == 0 => Some(x.clone()),
                Expr::Bin(ir::BinOp::Add, p, k, _) if matches!(**k, Expr::Const(k, kw) if ir::sign_extend(k, kw) == o) => {
                    Some((**p).clone())
                }
                _ => None,
            };
            if let Some(obj) = obj {
                found.push((obj, class));
            }
        }
    }
    let mut noted: Vec<String> = Vec::new();
    let mut objs: Vec<Expr> = Vec::new();
    for (obj, _) in &found {
        if !objs.contains(obj) {
            objs.push(obj.clone());
        }
    }
    for obj in objs {
        let Some(class) = found
            .iter()
            .filter(|(o, _)| *o == obj)
            .map(|(_, c)| c.clone())
            .max_by_key(|c| slots_of(c))
        else {
            continue;
        };
        match obj {
            Expr::Param(i, _) => {
                if let Some(d) = f.param_decls.get_mut(i as usize)
                    && (d.is_none() || f.proto.is_none())
                {
                    *d = Some((format!("a{}", i + 1), class_ptr(&class)));
                }
            }
            Expr::Loc(l) => {
                if let Some(v) = typing::Var::of_loc(&l, full) {
                    f.vars.entry(v).or_insert(typing::VarInfo {
                        name: None,
                        ty: Some(class_ptr(&class)),
                        debug: true,
                    });
                }
            }
            Expr::StackAddr(o) => {
                f.vars
                    .entry(typing::Var::Stack(o))
                    .or_insert(typing::VarInfo {
                        name: None,
                        ty: Some(class_type(&class)),
                        debug: true,
                    });
            }
            _ => {}
        }
        if !noted.contains(&class) {
            noted.push(class);
        }
    }
    if !noted.is_empty() {
        f.notes.push(format!(
            "sets the vtable of {}: a constructor or destructor (or one inlined)",
            noted.join(", ")
        ));
    }
}

/// Where a local of the prototype is, by the offsets used here (once
/// `passes::stack` found the stack pointer after the prologue and the frame
/// pointer).
fn local_place(f: &passes::Func, l: &proto::ProtoLocal) -> Option<i64> {
    let base = if l.after_prologue {
        f.low_sp?
    } else if l.from_fp {
        f.fp_offset?
    } else {
        0
    };
    Some(base + l.offset)
}

/// The classes calls return into the stack: where, and the class.
fn results_into_slots(ctx: &Ctx, f: &passes::Func) -> Vec<(i64, proto::CType)> {
    f.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.kind {
            ir::StmtKind::Call { callee, hints, .. } => match hints.into.as_deref()? {
                ir::Expr::StackAddr(o) => Some((*o, ctx.ret_mem_of(callee, f.conv)?)),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// A class returned into a variable smaller than it is, where the compiler
/// has a temporary share the variable's place (`r.append(status.ToString())`
/// where a `Slice` is later): the variable is as big as the class, not
/// written over into the next. LevelDB's `CorruptionReporter::Corruption`.
/// Change 1043, `KIRE_RESULT_PAST_ITS_SLOT`.
fn results_fill_their_slots(ctx: &Ctx, f: &mut passes::Func) {
    if crate::switches::on("KIRE_RESULT_PAST_ITS_SLOT") {
        return;
    }
    for (o, t) in results_into_slots(ctx, f) {
        let end = o + i64::from(t.size);
        let next = f.vars.iter().any(|(v, i)| matches!(v, typing::Var::Stack(p) if *p > o && *p < end) && i.debug);
        if let Some(i) = f.vars.get_mut(&typing::Var::Stack(o))
            && let Some(have) = &i.ty
            && have.kind == proto::TKind::Aggregate
            && have.size > 0
            && have.size < t.size
            && !next
            && end <= 0
        {
            i.ty = Some(t);
        }
    }
}

/// Debug information's names and types of the stack variables (`r`,
/// `shapes::Rect` for `var_88`).
fn debug_vars_into(f: &mut passes::Func) {
    let Some(p) = &f.proto else { return };
    let ptr = f.full as i64;
    let top = -(f.saved.len() as i64) * ptr;
    for mut l in p.locals.clone() {
        let Some(o) = local_place(f, &l) else { continue };
        // Below the return address: locals (parameters are the
        // prototype's).
        if o >= 0 {
            continue;
        }
        // (An object of a class only declared, a `std::stringstream`: its
        // bytes, up to the next variable or the saved registers. C takes no
        // variable of a type it doesn't know, and what is read inside it
        // was variables of their own. Change 1012,
        // `KIRE_DECLARED_LOCAL_KEPT`.)
        if l.ty.kind == proto::TKind::Aggregate
            && l.ty.size == 0
            && l.ty.pointee.is_none()
            && l.ty.text != "?"
            && !l.ty.text.contains(['[', '(', '{'])
            && !crate::switches::on("KIRE_DECLARED_LOCAL_KEPT")
        {
            let next = p.locals.iter().filter_map(|m| local_place(f, m)).filter(|&m| m > o).min().unwrap_or(0).min(top);
            let n = next - o;
            if (1..=4096).contains(&n) {
                l.ty = proto::CType {
                    text: format!("uint8_t[{n}]"),
                    size: n as u32,
                    kind: proto::TKind::Aggregate,
                    pointee: Some(Box::new(proto::base_type("uint8_t", 1))),
                };
            }
        }
        // Over what the decompiler worked out (a string's buffer).
        let e = f
            .vars
            .entry(typing::Var::Stack(o))
            .or_insert(typing::VarInfo {
                name: None,
                ty: None,
                debug: true,
            });
        if e.name.is_none() {
            *e = typing::VarInfo {
                name: Some(l.name),
                ty: Some(l.ty).filter(|t| t.text != "?"),
                debug: true,
            };
        }
    }
}

/// C that compiles: a parameter named as a type (Redis's `quicklist*
/// quicklist`, `dict* dict`) hides it from the declarations and casts
/// after it: `quicklist_` (a stack variable's is change 925's). Change 1039,
/// `KIRE_NAMED_AS_TYPES`.
fn names_apart_from_types(ctx: &Ctx, f: &mut passes::Func) {
    if crate::switches::on("KIRE_NAMED_AS_TYPES") {
        return;
    }
    let env = ctx.types.borrow().clone();
    let is_type = |n: &str| env.typedefs.contains_key(n) || (!n.contains(' ') && env.records.contains_key(n));
    let mut taken: crate::hmap::HashSet<String> = f
        .param_decls
        .iter()
        .flatten()
        .map(|p| p.0.clone())
        .chain(f.vars.values().filter_map(|v| v.name.clone()))
        .chain(f.debug_names.values().cloned())
        .collect();
    for (n, t) in f.param_decls.iter_mut().flatten() {
        // (A tag hides nothing, `struct mail* mail`, `char* param` beside a
        // `struct param`; a C++ class is a type by its name, `Frame* Frame`.)
        let named = env.typedefs.contains_key(&*n)
            || t.text.trim_start_matches("const ").trim_end_matches(['*', '&', ' ']) == n;
        if is_type(n) && named {
            while taken.contains(&*n) || is_type(n) {
                n.push('_');
            }
            taken.insert(n.clone());
        }
    }
}

/// Names and types of the variables debug information has in registers
/// (`Proto::regs`: each with the addresses it is there at): curl's
/// `Curl_connect` wrote `*(int64_t*)(conn_2 + 536)` for `conn->created`.
///
/// A register holds several in turn, and the code between them was moved
/// about, so one is given only where it fits: it is in the register right
/// after every instruction that sets the variable (where any is), and
/// where one is known at a use, at least as often it as not. Of several
/// (`conn` of the function, and of what is inlined in it) the outermost.
/// A pointer's type too, all such having the same; other types are left
/// to how the value is used (a register is wider). Change 979,
/// `KIRE_REGISTER_LOCALS_OFF`.
fn register_vars_into(ctx: &Ctx, f: &mut passes::Func) {
    use ir::{BinOp, CmpOp, Expr, Loc, StmtKind};
    let Some(p) = &f.proto else { return };
    if p.regs.is_empty() || crate::switches::on("KIRE_REGISTER_LOCALS_OFF") {
        return;
    }
    let regs = p.regs.clone();
    let params = p.params.clone();
    let full = f.full;
    // Where the instruction at `a` ends: a value it makes is there then.
    let x86 = !matches!(f.conv, Conv::Aapcs64 | Conv::Aapcs32 | Conv::O32);
    let ends: std::cell::RefCell<HashMap<u64, u64>> = Default::default();
    let end = |a: u64| -> u64 {
        if !x86 {
            return a + 4;
        }
        *ends.borrow_mut().entry(a).or_insert_with(|| {
            let b = (4..=15usize).rev().find_map(|n| (ctx.read)(a, n)).unwrap_or_default();
            let mut d = iced_x86::Decoder::with_ip(u32::from(full) * 8, &b, a, iced_x86::DecoderOptions::NONE);
            d.decode().next_ip()
        })
    };
    // The variables in register `r` at `a`.
    let at = |r: u8, a: u64| -> Vec<usize> {
        regs.iter()
            .enumerate()
            .filter(|(_, v)| v.reg == r && v.ranges.iter().any(|&(x, y)| x <= a && a < y))
            .map(|(i, _)| i)
            .collect()
    };
    let register = |l: &Loc| match l {
        Loc::Reg(r) | Loc::Web(r, _) => Some(*r),
        _ => None,
    };
    // Where each is set, and used: the variables known there.
    type Seen = (Vec<Vec<usize>>, Vec<Vec<usize>>);
    // Those multiplied or divided: numbers there, whatever pointer another
    // range of the register holds (`option_mask32` in BusyBox's
    // `cal_main`, before its `hp`); and those stepped on from themselves.
    let mut numbers: std::collections::BTreeSet<typing::Var> = Default::default();
    let mut stepped: std::collections::BTreeSet<typing::Var> = Default::default();
    let mut bits: std::collections::BTreeSet<typing::Var> = Default::default();
    let mut seen: std::collections::BTreeMap<typing::Var, Seen> = Default::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        let mut set: Vec<(&Loc, u64)> = Vec::new();
        let Some(&own) = s.addrs.first() else { continue };
        // (The last of its instructions: those before it made what it is
        // made of.)
        let last = s.addrs.iter().copied().max().unwrap_or(own);
        match &s.kind {
            StmtKind::Assign(l, _) => set.push((l, last)),
            StmtKind::Call { ret, ret2, .. } => {
                set.extend([ret, ret2].into_iter().flatten().map(|l| (l, last)));
            }
            _ => {}
        }
        // (A number put there where no variable is known, another value's
        // turn of the register: its name only. Change 989.)
        fn number(e: &Expr, full: u8) -> bool {
            match e {
                // (`xor ebx, ebx`, a null.)
                Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => !matches!(**x, Expr::Const(0, _)),
                Expr::Cmp(..) | Expr::Neg(..) | Expr::Not(..) => true,
                Expr::Const(v, _) => *v != 0,
                Expr::Load(_, w, fl) => *w < full || *fl,
                Expr::Bin(op, a, b, _) => match op {
                    BinOp::Add => number(a, full) && number(b, full),
                    BinOp::Sub => number(a, full),
                    _ => true,
                },
                Expr::Select(_, a, b) => number(a, full) || number(b, full),
                e => e.is_float(),
            }
        }
        let a_number = match &s.kind {
            StmtKind::Assign(_, e) => number(e, full),
            StmtKind::Call { callee, .. } => {
                ctx.callee_proto(callee).is_some_and(|p| matches!(p.ret.kind, proto::TKind::Int | proto::TKind::Uint | proto::TKind::Float))
            }
            _ => false,
        };
        for (l, a) in set {
            if let (Some(r), Some(v)) = (register(l), typing::Var::of_loc(l, full)) {
                let known = at(r, end(a));
                if known.is_empty() && a_number {
                    bits.insert(v);
                }
                seen.entry(v).or_default().0.push(known);
            }
        }
        if let StmtKind::Assign(l, e) = &s.kind
            && let Some(v) = typing::Var::of_loc(l, full)
            && e.walk_any(&Expr::Loc(*l))
        {
            stepped.insert(v);
        }
        // (A `double` kept in it at times: curl's `formatf`.)
        if let StmtKind::Assign(l, e) = &s.kind
            && e.is_float()
            && let Some(v) = typing::Var::of_loc(l, full)
        {
            bits.insert(v);
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                // (Compared with its sign, or its low half's sign spread, or
                // negated: a number.)
                let signed: Vec<&Expr> = match x {
                    Expr::Cmp(CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge, y, z, _) => vec![y, z],
                    Expr::Sext(y, ..) | Expr::Neg(y, _) | Expr::Not(y, _) => vec![y],
                    _ => Vec::new(),
                };
                for y in signed {
                    let mut y = y;
                    while let Expr::Trunc(z, _) = y {
                        y = z;
                    }
                    if let Expr::Loc(l) = y {
                        bits.extend(typing::Var::of_loc(l, full));
                    }
                }
                if let Expr::Bin(op, y, z, _) = x {
                    let to = match op {
                        BinOp::Mul | BinOp::Shl | BinOp::UDiv | BinOp::SDiv | BinOp::URem | BinOp::SRem => Some(&mut numbers),
                        // (And those with bits taken: its name, but
                        // `p & 7` of a pointer is no C.)
                        BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shr | BinOp::Sar => Some(&mut bits),
                        // (One of two addresses' difference put to the
                        // other: `s += "down"`.)
                        BinOp::Add if matches!((&**y, &**z), (Expr::Global(_), _) | (_, Expr::Global(_))) => Some(&mut bits),
                        _ => None,
                    };
                    if let Some(to) = to {
                        let mut work: Vec<&Expr> = vec![y, z];
                        while let Some(y) = work.pop() {
                            match y {
                                Expr::Zext(z, ..) | Expr::Sext(z, ..) | Expr::Trunc(z, _) => work.push(z),
                                Expr::Select(_, a, b) => work.extend([&**a, &**b]),
                                // (`(p + 15) & -16`.)
                                Expr::Bin(BinOp::Add | BinOp::Sub, a, b, _) if !matches!(op, BinOp::Add) => {
                                    work.extend([&**a, &**b]);
                                }
                                Expr::Loc(l) => to.extend(typing::Var::of_loc(l, full)),
                                _ => {}
                            }
                        }
                    }
                }
                if let Expr::Loc(l) = x
                    && let (Some(r), Some(v)) = (register(l), typing::Var::of_loc(l, full))
                {
                    let mut known: Vec<usize> = s.addrs.iter().flat_map(|&a| at(r, a)).collect();
                    known.sort_unstable();
                    known.dedup();
                    seen.entry(v).or_default().1.push(known);
                }
            });
        }
    }
    let says_more = !crate::switches::on("KIRE_VOID_BESIDE_A_TYPE");
    let mut found: Vec<(typing::Var, Option<usize>, Option<proto::CType>)> = Vec::new();
    for (v, (sets, uses)) in &seen {
        let sets: Vec<&Vec<usize>> = sets.iter().filter(|s| !s.is_empty()).collect();
        let uses: Vec<&Vec<usize>> = uses.iter().filter(|s| !s.is_empty()).collect();
        // (Known at no instruction that sets it, clang's `mov x20, x0` of
        // a call's result: where all its known uses agree.)
        let Some(first) = sets.first().or(uses.first()) else { continue };
        let same = |i: usize, j: usize| regs[i].name == regs[j].name && regs[i].ty.text == regs[j].ty.text;
        let has = |known: &[usize], i: usize| known.iter().any(|&j| same(i, j));
        // (In the order of `regs`: the outermost first.)
        let one = first.iter().copied().find(|&i| {
            let agree = uses.iter().filter(|u| has(u, i)).count();
            sets.iter().all(|s| has(s, i))
                && if sets.is_empty() { agree == uses.len() } else { 2 * agree >= uses.len() }
        });
        let all = || sets.iter().chain(&uses).flat_map(|s| s.iter().copied());
        let ty = &regs[one.unwrap_or(first[0])].ty;
        if ty.kind == proto::TKind::Pointer && numbers.contains(v) {
            continue;
        }
        // (A step of a struct whose size isn't known is no C.)
        let sized = |t: &proto::CType| {
            t.kind != proto::TKind::Aggregate || t.pointee.is_some() || ctx.types.borrow().record_of(t).is_some()
        };
        let pointer = ty.kind == proto::TKind::Pointer
            && !crate::switches::on("KIRE_REGISTER_TYPES_OFF")
            && !bits.contains(v)
            && (!stepped.contains(v) || ty.pointee.as_deref().is_none_or(sized))
            && ty.size == u32::from(full)
            && ty.pointee.as_ref().is_some_and(|x| !x.is_void() && x.text != "?")
            && all().all(|i| {
                // (A `void*` of a macro's there too, FreeType's
                // `FT_Pointer _tmp_` beside `FT_Service_PsInfo service`:
                // the one that says more. Change 1032.)
                let t = &regs[i].ty;
                t.text == ty.text || (says_more && t.pointee.as_deref().is_some_and(proto::CType::is_void))
            });
        if one.is_some() || pointer {
            found.push((*v, one, pointer.then(|| ty.clone())));
        }
    }
    for (v, one, ty) in found {
        let key = match v {
            typing::Var::Reg(r) => (r, 0),
            typing::Var::Web(r, n) => (r, n),
            typing::Var::Stack(_) => continue,
        };
        if let Some(i) = one {
            f.debug_names.entry(key).or_insert_with(|| regs[i].name.clone());
        }
        // (A parameter's own register: typed as the parameter, unless it
        // is another variable there.)
        let param = key.1 == 0
            && f.params.iter().position(|(l, _)| *l == Loc::Reg(key.0)).is_some_and(|i| {
                let own = params.get(i).and_then(|q| q.name.as_ref());
                f.debug_names.get(&key).is_none_or(|n| Some(n) == own)
                    // (Or the parameter itself, stepped on: `hostname++`
                    // in curl's `Curl_is_ASCII_name`, `ch` in its source.)
                    || f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                        matches!(&s.kind, StmtKind::Assign(Loc::Reg(x), e) if *x == key.0 && e.walk_any(&Expr::reg(*x)))
                    })
            });
        if ty.is_some() && !param {
            let e = f.vars.entry(v).or_insert(typing::VarInfo {
                name: None,
                ty: None,
                debug: true,
            });
            if e.ty.is_none() {
                e.ty = ty;
            }
        }
    }
}

/// A `void*` parameter the function has as a struct's (curl's callbacks:
/// `struct per_transfer *per = userdata;`): where debug information has
/// the two in one register at once, a variable of its own at the start.
/// Change 985, `KIRE_VOID_PARAM_VAR_OFF`.
fn void_param_vars(ctx: &Ctx, f: &mut passes::Func) {
    use ir::{Expr, Loc, StmtKind};
    let Some(p) = &f.proto else { return };
    if p.regs.is_empty()
        || crate::switches::on("KIRE_REGISTER_LOCALS_OFF")
        || crate::switches::on("KIRE_VOID_PARAM_VAR_OFF")
    {
        return;
    }
    let regs = p.regs.clone();
    let params = p.params.clone();
    let full = f.full;
    let mut made: Vec<(Loc, Loc, usize, bool)> = Vec::new();
    for (i, (l, _)) in f.params.iter().enumerate() {
        let (Loc::Reg(r), Some(q)) = (l, params.get(i)) else { continue };
        let bare = q.ty.text.replace("const ", "").replace("void const", "void").replace(' ', "");
        // (Or a pointer to a struct only its own file knows, SQLite's
        // `Vdbe *v = (Vdbe*)pStmt;`, or to the first part of a larger one,
        // `unixFile *p = (unixFile*)id;`. Change 992,
        // `KIRE_OPAQUE_PARAM_VAR_OFF`.)
        let size = |t: &proto::CType| -> Option<u32> {
            let x = t.pointee.as_deref()?;
            Some(ctx.types.borrow().record_of(x).map_or(0, |r| r.size))
        };
        let of = if bare == "void*" {
            Some(0)
        } else if q.ty.kind == proto::TKind::Pointer
            && q.ty.pointee.as_deref().is_some_and(|x| x.kind == proto::TKind::Aggregate && x.pointee.is_none())
            && !crate::switches::on("KIRE_OPAQUE_PARAM_VAR_OFF")
        {
            size(&q.ty)
        } else {
            None
        };
        let Some(of) = of else { continue };
        // (Its register given another value further on, `mov rdi,
        // [rdi+0x108]` before a call: those places that read the parameter
        // itself, where there are some. FreeType's `BDF_Face_Done`,
        // `BDF_Face bdfface = (BDF_Face)face;`. Change 1034,
        // `KIRE_PARAM_VAR_ONE_VALUE`.)
        let reused = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| match &s.kind {
                StmtKind::Assign(x, _) => x == l,
                StmtKind::Call { ret, ret2, .. } => [ret, ret2].into_iter().flatten().any(|x| x == l),
                _ => false,
            });
        if reused
            && (crate::switches::on("KIRE_PARAM_VAR_ONE_VALUE")
                || !f.blocks.iter().flat_map(|b| &b.stmts).flat_map(|s| s.exprs()).any(|e| {
                    let mut own = false;
                    e.walk(&mut |x| own |= matches!(x, Expr::Param(n, _) if *n as usize == i));
                    own
                }))
        {
            continue;
        }
        let mut own: Vec<(u8, u64, u64)> = regs
            .iter()
            .filter(|v| Some(&v.name) == q.name.as_ref() && v.ty.text == q.ty.text)
            .flat_map(|v| v.ranges.iter().map(|x| (v.reg, x.0, x.1)))
            .collect();
        // (The hidden pointer to a result: no variable of the source's, and
        // what debug information has in its register is the next parameter,
        // moved there: LevelDB's `path_2 = result` in `GetTestDirectory`.
        // Change 1044, `KIRE_HIDDEN_RESULT_A_VARIABLE`.)
        if own.is_empty()
            && q.name.as_deref().is_some_and(|n| matches!(n, "result" | "returned" | "returned_"))
            && q.ty.text == p.ret.text
            && !crate::switches::on("KIRE_HIDDEN_RESULT_A_VARIABLE")
        {
            continue;
        }
        // (At one place all along: its register.)
        if own.is_empty() {
            own.push((*r, 0, u64::MAX));
        }
        let known = |t: &proto::CType| {
            t.pointee.as_deref().is_some_and(|x| x.kind == proto::TKind::Aggregate && ctx.types.borrow().record_of(x).is_some())
        };
        let same: Vec<(usize, &proto::ProtoReg)> = regs.iter().enumerate().filter(|(_, v)| {
            Some(&v.name) != q.name.as_ref()
                && v.ty.kind == proto::TKind::Pointer
                && known(&v.ty)
                && size(&v.ty).is_some_and(|n| n > of)
                && v.ranges.iter().any(|x| own.iter().any(|y| y.0 == v.reg && x.0.max(y.1) < x.1.min(y.2)))
        }).collect();
        // (One, or several of one type: an inlined function's too. Of two
        // types the one there for most of the code, three times the rest.)
        let there = |v: &proto::ProtoReg| -> u64 {
            v.ranges
                .iter()
                .flat_map(|x| own.iter().filter(|y| y.0 == v.reg).map(move |y| x.1.min(y.2).saturating_sub(x.0.max(y.1))))
                .sum()
        };
        let Some(&(k, first)) = same.iter().max_by_key(|(i, v)| (there(v), std::cmp::Reverse(*i))) else { continue };
        let rest: u64 = same.iter().filter(|(_, v)| !typing::same_record(&v.ty, &first.ty)).map(|(_, v)| there(v)).sum();
        if rest > 0 && (rest * 3 > there(first) || crate::switches::on("KIRE_OPAQUE_PARAM_VAR_OFF")) {
            continue;
        }
        // (A struct's own pointer, and a larger one's only in a part of the
        // code, an inlined function's `FT_Renderer render` in FreeType's
        // `FT_Remove_Module(library, module)`: the parameter as it is, cast
        // there.)
        let all: u64 = own.iter().map(|y| y.2.saturating_sub(y.1)).sum();
        if reused && of > 0 && there(first) * 2 < all && all < u64::MAX / 2 {
            continue;
        }
        let mut web = 0;
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(Loc::Web(x, n), _) = &s.kind
                && x == r
            {
                web = web.max(*n);
            }
            if let StmtKind::Call { ret, ret2, .. } = &s.kind {
                for x in [ret, ret2].into_iter().flatten() {
                    if let Loc::Web(x, n) = x
                        && x == r
                    {
                        web = web.max(*n);
                    }
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Loc(Loc::Web(x, n)) = x
                        && x == r
                    {
                        web = web.max(*n);
                    }
                });
            }
        }
        made.push((*l, Loc::Web(*r, web + 1), k, reused));
    }
    for (param, var, k, reused) in made {
        let i = f.params.iter().position(|(l, _)| *l == param).unwrap_or(usize::MAX) as u32;
        for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            s.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Loc(l) if l == param && !reused => Expr::Loc(var),
                    Expr::Param(k, _) if k == i => Expr::Loc(var),
                    x => x,
                })
            });
        }
        let at = f.blocks.first().and_then(|b| b.stmts.first()).and_then(|s| s.addrs.first()).copied();
        if let Some(b) = f.blocks.first_mut() {
            let addrs = at.into_iter().collect();
            // (The value it comes with, where the register has others.)
            let from = if reused { Expr::Param(i, full) } else { Expr::Loc(param) };
            b.stmts.insert(0, ir::Stmt { kind: StmtKind::Assign(var, from), addrs });
        }
        if let (Loc::Web(r, n), Some(v)) = (var, typing::Var::of_loc(&var, full)) {
            f.debug_names.insert((r, n), regs[k].name.clone());
            f.vars.insert(v, typing::VarInfo { name: None, ty: Some(regs[k].ty.clone()), debug: true });
        }
    }
}

/// What is known of the types before printing: the parameters', the
/// variables' debug information describes and those set once from them.
struct EarlyTypes {
    env: std::sync::Arc<ctypes::TypeEnv>,
    ptr: u32,
    params: Vec<proto::CType>,
    vars: HashMap<ir::Loc, proto::CType>,
    /// The stack's structs and arrays, by offset.
    slots: std::collections::BTreeMap<i64, proto::CType>,
}

impl EarlyTypes {
    /// `defs`: how often each location is set.
    fn new(ctx: &Ctx, f: &passes::Func, defs: &HashMap<ir::Loc, u32>) -> EarlyTypes {
        let mut g = f.clone();
        debug_vars_into(&mut g);
        register_vars_into(ctx, &mut g);
        let mut t = EarlyTypes {
            slots: Default::default(),
            env: ctx.types.borrow().clone(),
            ptr: u32::from(f.full),
            params: f.proto.as_ref().map(|p| p.params.iter().map(|q| q.ty.clone()).collect()).unwrap_or_default(),
            vars: HashMap::default(),
        };
        for (i, (l, _)) in f.params.iter().enumerate() {
            if let Some(ty) = t.params.get(i)
                && !defs.contains_key(l)
            {
                t.vars.insert(*l, ty.clone());
            }
        }
        for (v, i) in &g.vars {
            let l = match v {
                typing::Var::Reg(r) => ir::Loc::Reg(*r),
                typing::Var::Web(r, n) => ir::Loc::Web(*r, *n),
                typing::Var::Stack(o) => {
                    if let Some(ty) = i.ty.as_ref().filter(|t| t.kind == proto::TKind::Aggregate) {
                        t.slots.insert(*o, ty.clone());
                    }
                    continue;
                }
            };
            if let Some(ty) = &i.ty {
                t.vars.insert(l, ty.clone());
            }
        }
        for _ in 0..2 {
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                if let ir::StmtKind::Assign(l, e) = &s.kind
                    && matches!(l, ir::Loc::Reg(_) | ir::Loc::Web(..))
                    && defs.get(l) == Some(&1)
                    && !t.vars.contains_key(l)
                    && let Some(ty) = typing::expr_type(&t, e).filter(|t| t.kind == proto::TKind::Pointer)
                {
                    t.vars.insert(*l, ty);
                }
            }
        }
        t
    }
}

impl typing::Types for EarlyTypes {
    fn env(&self) -> &ctypes::TypeEnv {
        &self.env
    }
    fn ptr(&self) -> u32 {
        self.ptr
    }
    fn leaf_type(&self, e: &ir::Expr) -> Option<proto::CType> {
        match e {
            ir::Expr::Param(i, _) => self.params.get(*i as usize).cloned(),
            ir::Expr::Loc(l) => self.vars.get(l).cloned(),
            _ => None,
        }
    }
    fn stack_var(&self, o: i64) -> Option<(i64, proto::CType)> {
        let (at, t) = self.slots.range(..=o).next_back()?;
        (o < at + i64::from(t.size)).then(|| (*at, t.clone()))
    }
}

/// How often each location is set (what an instruction not translated
/// touches: more than once).
fn times_set(f: &passes::Func) -> HashMap<ir::Loc, u32> {
    use ir::StmtKind;
    let mut defs: HashMap<ir::Loc, u32> = HashMap::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &s.kind {
            StmtKind::Assign(l, _) => *defs.entry(*l).or_default() += 1,
            StmtKind::Call { ret, ret2, .. } => {
                for l in [ret, ret2].into_iter().flatten() {
                    *defs.entry(*l).or_default() += 1;
                }
            }
            StmtKind::Asm { reads, writes, .. } => {
                for l in reads.iter().chain(writes) {
                    *defs.entry(*l).or_default() += 2;
                }
            }
            _ => {}
        }
    }
    defs
}

/// An address as a base and what is added to it (a stack slot's: none).
pub(crate) fn base_and_offset(a: &ir::Expr) -> (Option<ir::Expr>, i64) {
    match a {
        ir::Expr::StackAddr(o) => (None, *o),
        ir::Expr::Bin(ir::BinOp::Add, b, k, _) if let ir::Expr::Const(k, w) = **k => {
            ((Some((**b).clone())), ir::sign_extend(k, w))
        }
        a => (Some(a.clone()), 0),
    }
}

/// A struct or an array set to zero, or a struct copied, sixteen bytes at
/// a time (`struct termios t = saved;`, `char buf[64] = {0};`): one
/// `memset` or one assignment, where the stores in a row cover all of it.
/// Change 987, `KIRE_WHOLE_STORES_OFF`.
fn whole_stores(ctx: &Ctx, f: &mut passes::Func) {
    use ir::{BinOp, Expr, Loc, StmtKind};
    if crate::switches::on("KIRE_WHOLE_STORES_OFF") {
        return;
    }
    // Bytes stored: where, how many, what.
    type Put = (Option<Expr>, i64, u8, Expr);
    fn put(s: &ir::Stmt) -> Option<Put> {
        match &s.kind {
            StmtKind::Store(a, v, w) => {
                let (b, o) = base_and_offset(a);
                Some((b, o, *w, v.clone()))
            }
            StmtKind::Assign(Loc::Stack(o, w), v) => Some((None, *o, *w, v.clone())),
            _ => None,
        }
    }
    let zero = |v: &Expr| match v {
        Expr::Const(0, _) => true,
        Expr::FConst(x, _) => *x == 0.0 && x.is_sign_positive(),
        _ => false,
    };
    let source = |v: &Expr, w: u8| -> Option<(Option<Expr>, i64)> {
        match v {
            Expr::Load(a, n, _) if *n == w => Some(base_and_offset(a)),
            Expr::Loc(Loc::Stack(o, n)) if *n == w => Some((None, *o)),
            _ => None,
        }
    };
    let wide = |s: &ir::Stmt| matches!(&s.kind, StmtKind::Store(_, _, 16) | StmtKind::Assign(Loc::Stack(_, 16), _));
    if !f.blocks.iter().flat_map(|b| &b.stmts).any(wide) {
        return;
    }
    let defs = times_set(f);
    let mut used: HashMap<Loc, u32> = HashMap::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Loc(l) = x {
                    *used.entry(*l).or_default() += 1;
                }
            });
        }
    }
    let types = EarlyTypes::new(ctx, f, &defs);
    let full = f.full;
    let address = |b: &Option<Expr>, o: i64| match b {
        None => Expr::StackAddr(o),
        Some(b) if o == 0 => b.clone(),
        Some(b) => Expr::bin(BinOp::Add, b.clone(), Expr::c(o as u64, full), full),
    };
    let reads = |e: &Expr, l: Loc| e.walk_any(&Expr::Loc(l));
    let memory = |e: &Expr| {
        let mut any = false;
        e.walk(&mut |x| any |= matches!(x, Expr::Load(..) | Expr::Loc(Loc::Stack(..)) | Expr::Call(..)));
        any
    };
    let call = |name: &str, args: Vec<Expr>| StmtKind::Call {
        ret: None,
        ret2: None,
        callee: ir::Callee::Named(name.to_string()),
        args,
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: Default::default(),
    };
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            // The run from here: zeros, or a copy's loads and stores.
            let mut base: Option<Option<Expr>> = None;
            let mut from: Option<(Option<Expr>, i64)> = None;
            let mut held: Vec<(Loc, Option<Expr>, i64, u8, usize)> = Vec::new();
            let mut puts: Vec<(i64, u8, usize)> = Vec::new();
            let mut others: Vec<(i64, i64, usize)> = Vec::new();
            let mut taken: Vec<usize> = Vec::new();
            let mut loads: Vec<(usize, usize)> = Vec::new();
            let mut zeros = None;
            let mut j = i;
            while j < b.stmts.len() {
                let s = &b.stmts[j];
                if matches!(s.kind, StmtKind::Nop) {
                    j += 1;
                    continue;
                }
                if let Some((to, o, w, v)) = put(s) {
                    let z = zero(&v);
                    let same = base.as_ref().is_none_or(|x| *x == to);
                    if z && same && zeros != Some(false) {
                        zeros = Some(true);
                        base = Some(to);
                        puts.push((o, w, j));
                        taken.push(j);
                        j += 1;
                        continue;
                    }
                    let src = match &v {
                        Expr::Loc(x) => held.iter().find(|h| h.0 == *x && h.3 == w).map(|h| (h.1.clone(), h.2, Some(h.4))),
                        _ => None,
                    }
                    .or_else(|| source(&v, w).map(|(b, o)| (b, o, None)));
                    if let Some((sb, so, load)) = src
                        && same
                        && zeros != Some(true)
                        && from.as_ref().is_none_or(|(fb, d)| *fb == sb && *d == so - o)
                    {
                        zeros = Some(false);
                        from = Some((sb, so - o));
                        base = Some(to);
                        puts.push((o, w, j));
                        taken.push(j);
                        taken.extend(load);
                        loads.extend(load.map(|l| (j, l)));
                        j += 1;
                        continue;
                    }
                    // (Another store to it in between.)
                    if zeros.is_some() && same && !memory(&v) {
                        others.push((o, o + i64::from(w), j));
                        j += 1;
                        continue;
                    }
                    break;
                }
                match &s.kind {
                    StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), v) => {
                        let bases = base.iter().flatten().chain(from.iter().filter_map(|x| x.0.as_ref()));
                        if bases.clone().any(|e| reads(e, *l)) || held.iter().any(|h| h.1.as_ref().is_some_and(|e| reads(e, *l))) {
                            break;
                        }
                        if let Expr::Load(_, w @ (8 | 16), _) = v
                            && zeros != Some(true)
                            && defs.get(l) == Some(&1)
                            && used.get(l) == Some(&1)
                            && let Some((sb, so)) = source(v, *w)
                        {
                            held.push((*l, sb, so, *w, j));
                        } else if let Expr::Loc(Loc::Stack(so, w @ (8 | 16))) = v
                            && zeros != Some(true)
                            && defs.get(l) == Some(&1)
                            && used.get(l) == Some(&1)
                        {
                            held.push((*l, None, *so, *w, j));
                        } else if memory(v) {
                            break;
                        }
                        j += 1;
                    }
                    _ => break,
                }
            }
            let next = if puts.is_empty() { i + 1 } else { puts.iter().map(|p| p.2).max().unwrap_or(i) + 1 };
            // What is stored in a row of addresses: each such part.
            puts.sort_by_key(|p| p.0);
            let mut spans: Vec<(i64, i64, Vec<usize>)> = Vec::new();
            for &(o, w, k) in &puts {
                let end = o + i64::from(w);
                match spans.last_mut() {
                    Some(x) if o <= x.1 => {
                        x.1 = x.1.max(end);
                        x.2.push(k);
                    }
                    _ => spans.push((o, end, vec![k])),
                }
            }
            let all_puts = puts.clone();
            for (lo, hi, ks) in spans {
                let Some(to) = base.as_ref().filter(|_| puts.iter().any(|p| p.1 == 16 && ks.contains(&p.2))) else { continue };
                let n = hi - lo;
                let first = ks.iter().copied().min().unwrap_or(i);
                // (Other stores there in between: after what it puts there.)
                let clear = others.iter().all(|&(x, y, k)| {
                    y <= lo || hi <= x || all_puts.iter().all(|p| p.2 < k || p.0 >= y || p.0 + i64::from(p.1) <= x)
                });
                // (Nor is something read in the middle that isn't part of
                // it.)
                let clear = clear && held.iter().all(|h| h.4 < first || taken.contains(&h.4));
                let dest = address(to, lo);
                let kind = if !clear || !(16..=4096).contains(&n) {
                    None
                } else if let Some((sb, d)) = &from {
                    let src = address(sb, lo + d);
                    (n > 16 || taken.len() > puts.len())
                        .then(|| {
                            let x = typing::whole_access(&types, &dest, n as u32)?;
                            let y = typing::whole_access(&types, &src, n as u32)?;
                            (typing::same_record(&x.ty, &y.ty) && dest != src).then(|| {
                                call("__builtin_memcpy", vec![dest.clone(), src.clone(), Expr::c(n as u64, full)])
                            })
                        })
                        .flatten()
                } else {
                    (n >= 32 && ks.len() > 1 && typing::region_access(&types, &dest, n as u32).is_some())
                        .then(|| call("memset", vec![dest.clone(), Expr::c(0, 4), Expr::c(n as u64, full)]))
                };
                if let Some(kind) = kind {
                    let mut addrs: Vec<u64> = Vec::new();
                    // (A copy: with its loads, whose values nothing else has.)
                    let read = loads.iter().filter(|l| ks.contains(&l.0)).map(|l| l.1);
                    for k in ks.iter().copied().chain(read) {
                        addrs.append(&mut b.stmts[k].addrs);
                        b.stmts[k].kind = StmtKind::Nop;
                    }
                    addrs.sort_unstable();
                    addrs.dedup();
                    b.stmts[first] = ir::Stmt { kind, addrs };
                }
            }
            i = next.max(i + 1);
        }
    }
}

/// Bytes of bit fields read once into a register and tested, set and
/// cleared there (`al = *(int8_t*)((char*)d + 24); if (al & 1) ... *(...) =
/// al | 2;`): each use reads them itself, where nothing in between can have
/// changed them, so it is the field it is (`if (d->done) ... d->more =
/// 1;`). Change 986, `KIRE_FLAG_COPIES_OFF`.
fn flag_copies(ctx: &Ctx, f: &mut passes::Func) {
    use ir::{BinOp, CmpOp, Expr, Loc, StmtKind};
    if ctx.is_big_endian() || crate::switches::on("KIRE_FLAG_COPIES_OFF") || crate::switches::on("KIRE_BIT_FIELDS_OFF") {
        return;
    }
    fn bare(mut e: &Expr) -> &Expr {
        while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = e {
            e = x;
        }
        e
    }
    let reg = |l: &Loc| matches!(l, Loc::Reg(_) | Loc::Web(..));
    let mut defs: HashMap<Loc, u32> = HashMap::default();
    let mut from: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Assign(l, e) => {
                    *defs.entry(*l).or_default() += 1;
                    if reg(l) && matches!(bare(e), Expr::Load(_, w, false) if *w <= 8) {
                        from.push((bi, si, *l));
                    }
                }
                StmtKind::Call { ret, ret2, .. } => {
                    for l in [ret, ret2].into_iter().flatten() {
                        *defs.entry(*l).or_default() += 1;
                    }
                }
                StmtKind::Asm { reads, writes, .. } => {
                    for l in reads.iter().chain(writes) {
                        *defs.entry(*l).or_default() += 2;
                    }
                }
                _ => {}
            }
        }
    }
    from.retain(|(_, _, l)| defs.get(l) == Some(&1) && !f.params.iter().any(|(p, _)| p == l));
    if from.is_empty() {
        return;
    }
    // Every use of `x` in an expression: how many, and the bits asked of it
    // where each is a mask's; none with another use.
    let uses = |s: &ir::Stmt, x: Loc| -> (usize, Vec<u64>) {
        let (mut all, mut masks) = (0, Vec::new());
        for e in s.exprs() {
            e.walk(&mut |y| match y {
                Expr::Loc(l) if *l == x => all += 1,
                Expr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Shr), a, k, w)
                    if matches!(bare(a), Expr::Loc(l) if *l == x) =>
                {
                    if let Expr::Const(k, _) = **k {
                        let wide = u64::MAX >> (64 - 8 * u32::from((*w).clamp(1, 8)));
                        let k = k & wide;
                        masks.push(match op {
                            BinOp::Shr => u64::MAX << k.min(63),
                            // (Cleared: the bits it leaves out.)
                            BinOp::And if (!k & wide).count_ones() < k.count_ones() => !k & wide,
                            _ => k,
                        });
                    }
                }
                Expr::Cmp(CmpOp::Lt | CmpOp::Ge, a, k, w)
                    if matches!(**k, Expr::Const(0, _)) && matches!(bare(a), Expr::Loc(l) if *l == x) =>
                {
                    masks.push(1 << (8 * u32::from((*w).clamp(1, 8)) - 1));
                }
                _ => {}
            });
        }
        (all, masks)
    };
    from.retain(|&(_, _, x)| {
        let mut n = 0;
        let ok = f.blocks.iter().flat_map(|b| &b.stmts).all(|s| {
            let (all, masks) = uses(s, x);
            n += all;
            all == masks.len()
        });
        ok && n > 0
    });
    if from.is_empty() {
        return;
    }
    let types = EarlyTypes::new(ctx, f, &defs);
    // An address as a base and what is added to it.
    let parts = |a: &Expr| -> (Expr, i64) {
        match a {
            Expr::Bin(BinOp::Add, b, k, _) if let Expr::Const(k, w) = **k => ((**b).clone(), ir::sign_extend(k, w)),
            a => (a.clone(), 0),
        }
    };
    for (bi, si, x) in from {
        let StmtKind::Assign(_, value) = f.blocks[bi].stmts[si].kind.clone() else { continue };
        let Expr::Load(a, w, _) = bare(&value) else { continue };
        let (a, w) = ((**a).clone(), *w);
        let mut locs: Vec<Loc> = Vec::new();
        value.walk(&mut |e| {
            if let Expr::Loc(l) = e {
                locs.push(*l);
            }
        });
        let (base, off) = parts(&a);
        // The code it reaches before anything may have changed the bytes.
        let mut found: Vec<(usize, usize)> = Vec::new();
        let (mut met, mut masks) = (0, Vec::new());
        let mut work = vec![(bi, si + 1)];
        let mut been = vec![bi];
        let mut through: Vec<usize> = Vec::new();
        while let Some((b, from)) = work.pop() {
            let mut open = true;
            for (i, s) in f.blocks[b].stmts.iter().enumerate().skip(from) {
                let (n, m) = uses(s, x);
                if n > 0 {
                    met += n;
                    masks.extend(m);
                    found.push((b, i));
                }
                open = match &s.kind {
                    StmtKind::Store(to, _, n) => {
                        let (tb, to) = parts(to);
                        tb == base && (to + i64::from(*n) <= off || off + i64::from(w) <= to)
                    }
                    StmtKind::Call { .. } | StmtKind::Asm { .. } => false,
                    StmtKind::Assign(Loc::Stack(..), _) => false,
                    StmtKind::Assign(l, _) => !locs.contains(l),
                    _ => true,
                };
                if !open {
                    break;
                }
            }
            // (On to where every way in comes from such code.)
            if open {
                through.push(b);
                for &n in &f.blocks[b].succs {
                    if !been.contains(&n) && f.blocks[n].preds.iter().all(|p| through.contains(p)) {
                        been.push(n);
                        work.push((n, 0));
                    }
                }
            }
        }
        let total: usize = f.blocks.iter().flat_map(|b| &b.stmts).map(|s| uses(s, x).0).sum();
        if met != total {
            continue;
        }
        // One of the bits asked for is a bit field.
        let bits = 8 * u32::from(w);
        let named = masks.iter().any(|m| {
            let m = m & (u64::MAX >> (64 - bits));
            if m == 0 {
                return false;
            }
            let at = m.trailing_zeros();
            let run = (m >> at).trailing_ones().min(32);
            let to = Expr::bin(
                BinOp::Add,
                base.clone(),
                Expr::c((off + i64::from(at / 8)) as u64, f.full),
                f.full,
            );
            (1..=run).any(|n| typing::bit_access(&types, &to, at % 8, n).is_some())
        });
        if !named {
            continue;
        }
        for (b, i) in found {
            f.blocks[b].stmts[i].map_exprs(&mut |e| e.subst(x, &value));
        }
        f.blocks[bi].stmts[si].kind = StmtKind::Nop;
    }
}

/// Where a function returns its value, and its width, by its prototype.
fn gives_by_proto(obj: &Obj, ctx: &Ctx, c: &ir::Callee) -> Option<(ir::Loc, u8)> {
    // (What gives back its first argument, `memcpy(d, s, n)`'s `d`: a
    // function that ends copying isn't taken to return the copy; tinyxml2's
    // `StrPair::SetStr`, stripped, was.)
    let name = match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(ir::Expr::Load(a, ..)) => match **a {
            ir::Expr::Global(g) | ir::Expr::Const(g, _) => (ctx.slot_name)(g),
            _ => None,
        },
        _ => None,
    };
    if let Some(n) = name {
        let n = n.split('@').next().unwrap_or(&n);
        let n = n.strip_prefix("__imp_").unwrap_or(n);
        if matches!(
            n,
            "memcpy"
                | "memmove"
                | "memset"
                | "strcpy"
                | "strcat"
                | "strncpy"
                | "strncat"
                | "__memcpy_chk"
                | "__memmove_chk"
                | "__memset_chk"
                | "__strcpy_chk"
                | "__strcat_chk"
                | "wmemcpy"
                | "wmemset"
                | "wcscpy"
        ) {
            return None;
        }
    }
    let p = ctx.callee_proto(c)?;
    Some((proto_ret(obj, &p)?, p.ret.size.clamp(1, 8) as u8))
}

/// A callee its prototype says returns nothing and that returns (not
/// `exit` or `abort`): a jump to it ends a function that returns nothing
/// (change 705, `KIRE_TAIL_VOID_OFF`).
fn void_by_proto(ctx: &Ctx, c: &ir::Callee) -> bool {
    if crate::switches::on("KIRE_TAIL_VOID_OFF") || matches!(c, ir::Callee::Ptr(_)) {
        return false;
    }
    let name = match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => None,
    };
    if name.as_deref().is_some_and(is_noreturn) {
        return false;
    }
    ctx.callee_proto(c).is_some_and(|p| p.ret.is_void() && !p.variadic)
}

/// Where a function with this prototype returns its value.
pub(crate) fn proto_ret(obj: &Obj, p: &proto::Proto) -> Option<ir::Loc> {
    if p.ret.is_void() {
        return None;
    }
    let pe = obj
        .file
        .as_ref()
        .is_some_and(|f| {
            matches!(f.format(), object::BinaryFormat::Pe | object::BinaryFormat::Coff)
        });
    match (obj.arch, p.ret.is_float()) {
        // 32-bit x86: on the x87 stack.
        (Arch::X86, true) => Some(ir::Loc::Reg(x86::FPU0)),
        (Arch::Aarch64, true) => Some(ir::Loc::Reg(arm64::V0)),
        (Arch::Aarch64, false) => Some(ir::Loc::Reg(0)),
        // (Hard float: a double in d0, a float in s0.)
        (Arch::Arm, true) if p.ret.size == 4 => Some(ir::Loc::Reg(arm32::S0)),
        (Arch::Arm, true) => Some(ir::Loc::Reg(arm32::D0)),
        (Arch::Arm, false) => Some(ir::Loc::Reg(0)),
        (Arch::Mips, true) if p.ret.size == 4 => Some(ir::Loc::Reg(mips::F0)),
        (Arch::Mips, true) => Some(ir::Loc::Reg(mips::D0)),
        (Arch::Mips, false) => Some(ir::Loc::Reg(2)),
        // (`long double`, on the x87 stack; Windows has it as a `double`.)
        (_, true) if p.ret.is_x87(Conv::SysV) && !pe => Some(ir::Loc::Reg(x86::FPU0)),
        (_, true) => Some(ir::Loc::Reg(x86::XMM0)),
        (_, false) => Some(ir::Loc::Reg(x86::RAX)),
    }
}

/// `analyze` over the functions the function finder found.
pub fn analyze_found(
    obj: &Obj,
    ctx: &Ctx,
    found: &crate::functions::Functions,
) -> analysis::Analysis {
    use crate::functions::{FROM_ENTRY, FROM_EXPORT, FROM_VTABLE};
    let funcs: Vec<(u64, u64)> = found
        .list
        .iter()
        .filter(|f| f.import.is_none())
        .map(|f| (f.address, f.size))
        .collect();
    let keep = found
        .list
        .iter()
        .filter(|f| f.exported || f.sources & (FROM_EXPORT | FROM_ENTRY | FROM_VTABLE) != 0)
        .map(|f| f.address)
        .collect();
    analysis::analyze(obj, ctx, &funcs, &keep)
}

/// `analyze_found` with a context of its own (names from the symbols and
/// the function finder), for storing the results.
/// `types`: what debug information describes; `declarations`: the
/// project's (whose prototypes of the binary's functions, by name, are
/// added to `protos`).
pub fn analyze_binary(
    obj: &Obj,
    found: &crate::functions::Functions,
    protos: &mut HashMap<u64, proto::Proto>,
    types: Option<&crate::types::Types>,
    declarations: &str,
) -> analysis::Analysis {
    let arm_mips = matches!(obj.arch, Arch::Arm | Arch::Mips);
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64 | Arch::Aarch64 | Arch::Arm | Arch::Mips)
        || (arm_mips && crate::switches::on("KIRE_ANALYSIS_ARM32_MIPS_OFF"))
        || obj.file.is_none()
    {
        return Default::default();
    }
    // (Qualified, as the project names them when the analysis runs again
    // after a change: the same structs' names then, and so the same
    // results.)
    let names = names_of(obj, found, !crate::switches::on("KIRE_RAW_NAMES_AT_ADD"));
    let mut sized = sized_symbols(obj);
    sized.extend(found.data.iter().filter(|d| d.1 > 0).cloned());
    sized.extend(found.list.iter().filter(|f| f.size > 0).map(|f| {
        (
            f.address,
            f.size,
            names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
        )
    }));
    let names2 = names.clone();
    let mut ctx = context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized);
    // Direct `call` targets, so basic-block-reordered chunks (jumped to,
    // never called) can be told from the functions a function tail-calls.
    let called: crate::hmap::HashSet<u64> = found
        .calls
        .iter()
        .filter(|c| !c.tail)
        .filter_map(|c| c.target)
        .chain(found.list.iter().filter(|f| f.exported).map(|f| f.address))
        .collect();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = found.list.iter().map(|f| f.address).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    ctx.bbt_falls = false;
    let mut env = match types {
        Some(t) => debug_env_of(t, ctx.abi),
        None => ctypes::TypeEnv::default(),
    };
    if !declarations.trim().is_empty() {
        let (mine, _) = ctypes::parse_header(declarations, ctx.abi, &env);
        env.extend(&mine);
        for f in &found.list {
            let n = names2.get(&f.address).cloned().unwrap_or_else(|| f.label());
            if let Some(p) = mine
                .funcs
                .get(&n)
                .or_else(|| mine.funcs.get(qualified_name(&n)))
            {
                protos.insert(f.address, p.clone());
            }
        }
    }
    ctx.set_types(std::sync::Arc::new(env));
    ctx.set_protos(protos.clone());
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        analyze_found(obj, &ctx, found)
    }));
    r.unwrap_or_default()
}

/// What a project stores about a function: its summary, prototype, and
/// what its code says about the functions it calls (for running the
/// analysis again after a change).
pub fn analysis_json(
    s: Option<&passes::Summary>,
    p: Option<&proto::Proto>,
    f: Option<&analysis::Facts>,
) -> Option<String> {
    if s.is_none() && p.is_none() {
        return None;
    }
    let mut v = s.map(summary_json).unwrap_or_else(|| serde_json::json!({}));
    if let Some(p) = p {
        v["proto"] = p.to_json();
    }
    if let Some(f) = f {
        v["facts"] = f.to_json();
    }
    Some(v.to_string())
}

/// The facts `analysis_json` stored.
pub fn facts_from_json(text: &str) -> Option<analysis::Facts> {
    let v = serde_json::from_str::<serde_json::Value>(text).ok()?;
    analysis::Facts::from_json(v.get("facts")?)
}

/// What `analysis_json` stored.
pub fn analysis_from_json(text: &str) -> (Option<passes::Summary>, Option<proto::Proto>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return (None, None);
    };
    (
        summary_from_json(&v),
        v.get("proto").and_then(proto::Proto::from_json),
    )
}

/// A C++ class known only by its vtable (no RTTI names it): `class_402008`.
pub fn unnamed_class(vtable: u64) -> String {
    format!("class_{vtable:x}")
}

/// The vtable of a class `unnamed_class` named.
pub fn unnamed_class_vtable(class: &str) -> Option<u64> {
    u64::from_str_radix(class.strip_prefix("class_")?, 16).ok()
}

/// Is the binary C++: symbols or imports with C++ names (`_Z...`, `?...@`)
/// or of its runtime (`__cxa_*`, `__gxx_personality_v0`,
/// `__CxxFrameHandler`, `msvcp`, `libstdc++`)?
fn is_cpp(obj: &Obj) -> bool {
    use object::{Object, ObjectSymbol};
    let Some(file) = &obj.file else { return false };
    let cpp_name = |n: &str| {
        let n = n.trim_start_matches("__imp_");
        let n = n
            .strip_prefix('_')
            .filter(|r| r.starts_with("_Z"))
            .unwrap_or(n);
        n.starts_with("_Z")
            || (n.starts_with('?') && n.contains('@'))
            // (Not `__cxa_finalize` and `__cxa_atexit`: glibc's, which
            // every C program built position-independent imports.)
            || (n.starts_with("__cxa_")
                && !n.starts_with("__cxa_finalize")
                && !n.starts_with("__cxa_atexit"))
            || n.starts_with("__gxx_personality")
            || n.starts_with("__CxxFrameHandler")
    };
    let cpp_lib = |l: &str| {
        let l = l.to_ascii_lowercase();
        // (Not vcruntime: MSVC's C programs import memcpy from it.)
        l.contains("stdc++") || l.contains("c++") || l.starts_with("msvcp")
    };
    if let Ok(mut imports) = file.imports()
        && imports.any(|i| {
            i.is_ok_and(|i| {
                matches!(i.name(), object::NameOrOrdinal::Name(n) if std::str::from_utf8(n).is_ok_and(cpp_name))
                    || std::str::from_utf8(i.library()).is_ok_and(cpp_lib)
            })
        })
    {
        return true;
    }
    if file
        .symbols()
        .chain(file.dynamic_symbols())
        .take(200_000)
        .any(|s| s.name().is_ok_and(cpp_name))
    {
        return true;
    }
    crate::langmeta::has_cpp_rdata_markers(obj)
}

/// A summary as JSON, to store it in a project.
pub fn summary_json(s: &passes::Summary) -> serde_json::Value {
    let loc = |l: &ir::Loc| match l {
        ir::Loc::Reg(r) => Some(format!("r{r}")),
        ir::Loc::Flags => Some("flags".to_string()),
        _ => None,
    };
    let mut v = serde_json::json!({
        "args": s.args,
        "ret": s.ret.as_ref().and_then(loc),
        "ret2": s.ret2.as_ref().and_then(loc),
        "clobbers": s.clobbers.iter().filter_map(loc).collect::<Vec<_>>(),
        "noreturn": s.noreturn,
    });
    if let Some(t) = &s.ret_type {
        v["ret_type"] = t.to_json();
    }
    if let Some(t) = &s.callback {
        v["callback"] = t.to_json();
    }
    if s.variadic {
        v["variadic"] = serde_json::json!(true);
    }
    if let Some(n) = s.stack_args {
        v["stack_args"] = serde_json::json!(n);
    }
    if !s.regs.is_empty() {
        v["regs"] = serde_json::json!(s.regs);
    }
    if s.fargs > 0 {
        v["fargs"] = serde_json::json!(s.fargs);
    }
    if let Some((n, m)) = s.alloc {
        v["alloc"] = serde_json::json!([n, m]);
    }
    if let Some(b) = s.ret_bits {
        v["ret_bits"] = serde_json::json!(b);
    }
    if !s.returned.is_empty() {
        v["returned"] = serde_json::json!(s.returned);
    }
    if !s.param_names.is_empty() {
        v["pnames"] = serde_json::json!(s.param_names);
    }
    if let Some(g) = s.this_global {
        v["gthis"] = serde_json::json!(g);
    }
    if !s.names_down.is_empty() {
        v["pdown"] = serde_json::json!(s.names_down);
    }
    if let Some(n) = s.ret_mem {
        v["retmem"] = serde_json::json!(n);
    }
    if !s.unread.is_empty() {
        v["unread"] = serde_json::json!(s.unread);
    }
    if !s.floats4.is_empty() {
        v["floats4"] = serde_json::json!(s.floats4);
    }
    if !s.wfloats.is_empty() {
        v["wfloats"] = serde_json::json!(s.wfloats);
    }
    if !s.floats16.is_empty() {
        v["floats16"] = serde_json::json!(s.floats16);
    }
    if !s.stack_whole.is_empty() {
        v["stack_whole"] = serde_json::json!(s.stack_whole);
    }
    if !s.pairs64.is_empty() {
        v["pairs64"] = serde_json::json!(s.pairs64);
        if s.pad {
            v["pad"] = serde_json::json!(true);
        }
    }
    if s.param_types.iter().any(Option::is_some) {
        v["types"] = s
            .param_types
            .iter()
            .map(|t| {
                t.as_ref()
                    .map(|t| t.to_json())
                    .unwrap_or(serde_json::Value::Null)
            })
            .collect();
    }
    v
}

/// A summary stored by `summary_json`.
pub fn summary_from_json(v: &serde_json::Value) -> Option<passes::Summary> {
    let loc = |s: &str| -> Option<ir::Loc> {
        if s == "flags" {
            return Some(ir::Loc::Flags);
        }
        Some(ir::Loc::Reg(s.strip_prefix('r')?.parse().ok()?))
    };
    Some(passes::Summary {
        args: v.get("args")?.as_u64()? as usize,
        ret: v.get("ret").and_then(|r| r.as_str()).and_then(loc),
        ret2: v.get("ret2").and_then(|r| r.as_str()).and_then(loc),
        clobbers: v
            .get("clobbers")?
            .as_array()?
            .iter()
            .filter_map(|c| loc(c.as_str()?))
            .collect(),
        noreturn: v.get("noreturn").and_then(|n| n.as_bool()).unwrap_or(false),
        param_types: v
            .get("types")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().map(proto::CType::from_json).collect())
            .unwrap_or_default(),
        ret_type: v.get("ret_type").and_then(proto::CType::from_json),
        callback: v.get("callback").and_then(proto::CType::from_json),
        variadic: v
            .get("variadic")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        stack_args: v
            .get("stack_args")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as usize),
        regs: v
            .get("regs")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        fargs: v
            .get("fargs")
            .and_then(serde_json::Value::as_u64)
            .map_or(0, |n| n as usize),
        ret_bits: v
            .get("ret_bits")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as u8),
        alloc: v.get("alloc").and_then(|a| {
            let a = a.as_array()?;
            Some((
                a.first()?.as_u64()? as u8,
                a.get(1)
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as u8),
            ))
        }),
        returned: v
            .get("returned")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        param_names: v
            .get("pnames")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().map(|n| n.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        this_global: v.get("gthis").and_then(serde_json::Value::as_u64),
        names_down: v
            .get("pdown")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().map(|n| n.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        pairs64: v
            .get("pairs64")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        pad: v.get("pad").and_then(serde_json::Value::as_bool).unwrap_or(false),
        ret_mem: v.get("retmem").and_then(serde_json::Value::as_u64).map(|n| n as u32),
        unread: v
            .get("unread")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        wfloats: v
            .get("wfloats")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        floats4: v
            .get("floats4")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        floats16: v
            .get("floats16")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        stack_whole: v
            .get("stack_whole")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
    })
}

/// The prototype a function passed as a callback of type `cb` has
/// (`int (*)(const void*, const void*)`), down to the `used` parameters its
/// code reads (`main` without `envp`) when that is known.
pub(crate) fn callback_proto(
    ctx: &Ctx,
    cb: &proto::CType,
    used: Option<usize>,
) -> Option<proto::Proto> {
    let env = ctx.types.borrow().clone();
    let parse = |d: &str| ctypes::parse_prototype(d, ctx.abi, &env).ok().map(|x| x.1);
    let mut p = proto::pointed_proto(cb, ctx.ptr, &parse)?;
    p.source = "callback";
    // (A type's text keeps no parameter names: Windows' callbacks by their
    // shape, as the SDK names them: a window procedure's `msg`.)
    if p.params.iter().all(|x| x.name.is_none()) {
        let types: Vec<&str> = p.params.iter().map(|x| x.ty.text.as_str()).collect();
        let names: &[&str] = match types.as_slice() {
            ["HWND", "UINT", "WPARAM", "LPARAM"] => &["hwnd", "msg", "wparam", "lparam"],
            ["HWND", "UINT", "UINT_PTR", "DWORD"] => &["hwnd", "msg", "id", "time"],
            ["int", "WPARAM", "LPARAM"] => &["code", "wparam", "lparam"],
            ["HWND", "LPARAM"] => &["hwnd", "param"],
            // (`__libc_start_main`'s `main`.)
            ["int", "char**", "char**"] | ["int", "char**"]
                if !crate::switches::on("KIRE_MAIN_PROTO_OFF") =>
            {
                &["argc", "argv", "envp"]
            }
            _ => &[],
        };
        for (x, n) in p.params.iter_mut().zip(names) {
            x.name = Some(n.to_string());
        }
    }
    if let Some(n) = used
        && !p.variadic
        && p.params.iter().all(|x| !x.ty.is_float())
    {
        p.params.truncate(n);
    }
    Some(p)
}

/// The width of what a callee returns, as its prototype says (an `int`:
/// 4), else the register's.
fn ret_width(ctx: &Ctx, c: &ir::Callee, k: &passes::Summary) -> u8 {
    match ctx.callee_proto(c) {
        Some(p)
            if matches!(p.ret.kind, proto::TKind::Int | proto::TKind::Uint)
                && matches!(p.ret.size, 1..=4) =>
        {
            4
        }
        // (A `float` in a vector register: change 492; not x87's.)
        Some(p)
            if p.ret.kind == proto::TKind::Float
                && p.ret.size == 4
                && !(ctx.x86 && ctx.ptr == 4)
                && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF") =>
        {
            4
        }
        Some(_) => 8,
        // (A `float` its own code gives: change 492.)
        None if k.ret_type.as_ref().is_some_and(|t| t.kind == proto::TKind::Float && t.size == 4)
            && !(ctx.x86 && ctx.ptr == 4)
            && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF") =>
        {
            4
        }
        // (A 16-byte result in v0, AArch64's `long double` by its own
        // code: change 626, `KIRE_FLOAT16_TAIL_OFF`.)
        None if k.ret == Some(ir::Loc::Reg(arm64::V0))
            && ctx.conv == Some(Conv::Aapcs64)
            && k.ret_type.as_ref().is_some_and(|t| t.size == 16)
            && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") =>
        {
            16
        }
        // (Without one: an `int` by its own code or its callers' reads.)
        None if matches!(k.ret_bits, Some(32) | Some(7))
            && !crate::switches::on("KIRE_RET_INT_OFF") =>
        {
            4
        }
        None => 8,
    }
}

/// Functions that never return: code after a call to one is not part of
/// the function.
pub fn is_noreturn(name: &str) -> bool {
    let n = name.trim_start_matches('_').trim_end_matches("@plt");
    let n = n.split('@').next().unwrap_or(n);
    matches!(
        n,
        "stack_chk_fail"
            | "stack_chk_fail_local"
            | "abort"
            | "exit"
            | "Exit"
            | "_exit"
            | "assert_fail"
            | "assert_rtn"
            | "panic"
            | "fortify_panic"
            | "cxa_throw"
            | "cxa_rethrow"
            | "cxa_bad_cast"
            | "cxa_bad_typeid"
            | "cxa_pure_virtual"
            | "cxa_throw_bad_array_new_length"
            | "longjmp"
            | "siglongjmp"
            | "longjmp_chk"
            | "fortify_fail"
            | "chk_fail"
            | "libc_fatal"
            | "err"
            | "errx"
            | "verr"
            | "verrx"
            | "libc_start1"
            | "ExitProcess"
            | "ExitThread"
            | "FatalExit"
            | "RaiseFailFastException"
            | "report_gsfailure"
            | "report_rangecheckfailure"
            | "invalid_parameter_noinfo_noreturn"
            | "invoke_watson"
            | "CxxThrowException"
            | "std_terminate"
            | "terminate"
            | "pthread_exit"
            | "Unwind_Resume"
    ) || n
        // (libstdc++'s, all of them: by their names' lengths, 28's
        // `std::__throw_bad_array_new_length` wasn't one. Change 1016.)
        .strip_prefix("ZSt")
        .is_some_and(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with("__throw_"))
        || n.starts_with("ZSt9terminate")
        || go_noreturn(name)
        || rust_noreturn(name)
}

/// Rust panic / unwind / bounds-check functions that never return.
fn rust_noreturn(name: &str) -> bool {
    let d = crate::symbols::demangle(name);
    let check = |s: &str| {
        s.contains("core::panicking::panic")
            || s.contains("std::panicking::begin_panic")
            || s.contains("std::rt::begin_panic")
            || s.contains("rust_begin_unwind")
            || s.contains("core::result::unwrap_failed")
            || s.contains("core::option::expect_failed")
            || s.contains("core::option::unwrap_failed")
            || s.contains("slice_end_index_len_fail")
            || s.contains("slice_start_index_len_fail")
            || s.contains("slice_index_order_fail")
            || s.contains("slice_error_fail")
            || s.contains("handle_alloc_error")
            || s.contains("__rust_alloc_error_handler")
            || s.contains("alloc::raw_vec::handle_error")
            || s.contains("capacity_overflow")
            || s.contains("panicking5panic")
    };
    check(name) || check(&d)
}

/// Go runtime helpers in assembly with conventions of their own (they save
/// every register they touch), plus core Go runtime & stdlib functions whose
/// argument and return registers are fixed by Go's register ABI (`GoAmd64` /
/// `GoArm64`).
fn go_special(obj: &Obj, ctx: &Ctx, t: u64) -> Option<passes::Summary> {
    if !ctx.go_abi || !matches!(obj.arch, Arch::X86_64 | Arch::Aarch64) {
        return None;
    }
    let n = (ctx.name_at)(t)?;
    let r = ir::Loc::Reg;
    let is_arm = obj.arch == Arch::Aarch64;
    let (r0, r1) = if is_arm {
        (r(0), r(1))
    } else {
        (r(x86::RAX), r(x86::RBX))
    };

    // 1. Assembly helpers with special save-all conventions.
    let asm_special: Option<(usize, Vec<ir::Loc>, Option<ir::Loc>)> =
        if n.starts_with("runtime.gcWriteBarrier") {
            let buf = if is_arm { r(25) } else { r(11) };
            Some((0, vec![buf], Some(buf)))
        } else if n == "runtime.duffzero" {
            let clob = if is_arm { vec![r(20)] } else { vec![r(x86::RDI)] };
            Some((0, clob, None))
        } else if n == "runtime.duffcopy" {
            let clob = if is_arm {
                vec![r(20), r(21)]
            } else {
                vec![r(x86::RSI), r(x86::RDI), r(x86::XMM0)]
            };
            Some((0, clob, None))
        } else if n.starts_with("runtime.morestack") {
            Some((0, Vec::new(), None))
        } else {
            None
        };

    let (args, clobbers, ret, ret2, noreturn) = if let Some((a, c, rv)) = asm_special {
        (a, c, rv, None, false)
    } else {
        // 2. Standard Go ABIInternal runtime/stdlib helpers (caller-saved clobbers).
        let (a, rv, rv2, nr): (usize, Option<ir::Loc>, Option<ir::Loc>, bool) = match n.as_str() {
            "runtime.newobject" => (1, Some(r0), None, false),
            "runtime.makeslice" | "runtime.makeslice64" => (3, Some(r0), None, false),
            "runtime.makeslicecopy" => (4, Some(r0), None, false),
            "runtime.growslice" => (5, Some(r0), Some(r1), false),
            "runtime.makemap_small" => (0, Some(r0), None, false),
            "runtime.makemap" | "runtime.makemap64" => (3, Some(r0), None, false),
            "runtime.mapaccess1"
            | "runtime.mapaccess1_fast32"
            | "runtime.mapaccess1_fast64"
            | "runtime.mapassign"
            | "runtime.mapassign_fast32"
            | "runtime.mapassign_fast64" => (3, Some(r0), None, false),
            "runtime.mapaccess1_faststr" | "runtime.mapassign_faststr" => {
                (4, Some(r0), None, false)
            }
            "runtime.mapaccess2"
            | "runtime.mapaccess2_fast32"
            | "runtime.mapaccess2_fast64" => (3, Some(r0), Some(r1), false),
            "runtime.mapaccess2_faststr" => (4, Some(r0), Some(r1), false),
            "runtime.mapdelete"
            | "runtime.mapdelete_fast32"
            | "runtime.mapdelete_fast64"
            | "runtime.mapiterinit" => (3, None, None, false),
            "runtime.mapdelete_faststr" => (4, None, None, false),
            "runtime.mapiternext" | "runtime.closechan" | "runtime.newproc"
            | "runtime.deferproc" | "runtime.deferprocStack" => (1, None, None, false),
            "runtime.deferreturn" | "runtime.printnl" => (0, None, None, false),
            "runtime.makechan" | "runtime.makechan64" => (2, Some(r0), None, false),
            "runtime.chansend1" | "runtime.chanrecv1" => (2, None, None, false),
            "runtime.chanrecv2" => (2, Some(r0), None, false),
            "runtime.convT"
            | "runtime.convTnoptr"
            | "runtime.convTstring"
            | "runtime.assertE2I"
            | "runtime.assertE2I2"
            | "runtime.assertI2I"
            | "runtime.assertI2I2"
            | "runtime.typeAssert" => (2, Some(r0), None, false),
            "runtime.convT16" | "runtime.convT32" | "runtime.convT64" => {
                (1, Some(r0), None, false)
            }
            "runtime.convTslice" | "runtime.memequal" => (3, Some(r0), None, false),
            "runtime.concatstring2" => (5, Some(r0), Some(r1), false),
            "runtime.concatstring3" => (7, Some(r0), Some(r1), false),
            "runtime.concatstring4" => (9, Some(r0), Some(r1), false),
            "runtime.concatstring5" => (11, Some(r0), Some(r1), false),
            "runtime.slicebytetostring" | "runtime.stringtoslicebyte" => {
                (3, Some(r0), Some(r1), false)
            }
            "runtime.intstring" | "runtime.gorecover" => (2, Some(r0), Some(r1), false),
            "runtime.gopanic" => (2, None, None, true),
            "strings.TrimSpace" | "strings.ToLower" | "strings.ToUpper" | "strconv.Atoi"
            | "errors.New" => (2, Some(r0), Some(r1), false),
            "strconv.Itoa" => (1, Some(r0), Some(r1), false),
            "fmt.Sprintf" | "fmt.Errorf" | "fmt.Printf" => (5, Some(r0), Some(r1), false),
            "fmt.Println" => (3, Some(r0), Some(r1), false),
            _ => return None,
        };
        let conv = if is_arm {
            Conv::GoArm64
        } else {
            Conv::GoAmd64
        };
        (a, call_regs(conv).0, rv, rv2, nr)
    };
    Some(passes::Summary {
        args,
        clobbers,
        ret,
        ret2,
        noreturn,
        param_types: Vec::new(),
        ret_type: None,
        callback: None,
        variadic: false,
        stack_args: None,
        regs: Vec::new(),
        fargs: 0,
        wfloats: Vec::new(),
        alloc: None,
        ret_bits: None,
        returned: Vec::new(),
        param_names: Vec::new(),
        this_global: None,
        names_down: Vec::new(),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
        unread: Vec::new(),
        floats4: Vec::new(),
        floats16: Vec::new(),
        stack_whole: Vec::new(),
    })
}

/// Go's functions that never return: the runtime's throws and panics,
/// `os.Exit`, `log.Fatal*`.
fn go_noreturn(n: &str) -> bool {
    matches!(
        n,
        "runtime.throw"
            | "runtime.fatal"
            | "runtime.fatalthrow"
            | "runtime.fatalpanic"
            | "runtime.gopanic"
            | "runtime.Goexit"
            | "runtime.goexit0"
            | "runtime.exit"
            | "runtime.abort"
            | "runtime.panicwrap"
            | "os.Exit"
            | "syscall.Exit"
    ) || n.starts_with("runtime.panic")
        || n.starts_with("runtime.goPanic")
        || n.starts_with("log.Fatal")
        || n.starts_with("log.Panic")
}

/// The calling convention of a binary's code (None: not decompiled).
pub fn conv_of(obj: &Obj) -> Option<Conv> {
    match obj.arch {
        Arch::X86_64 if crate::langmeta::go::register_abi(obj) => Some(Conv::GoAmd64),
        Arch::X86_64 => Some(if obj.format_name.starts_with("pe") {
            Conv::Win64
        } else {
            Conv::SysV
        }),
        Arch::X86 => Some(Conv::Cdecl32),
        Arch::Aarch64 if crate::langmeta::go::register_abi(obj) => Some(Conv::GoArm64),
        Arch::Aarch64 => Some(Conv::Aapcs64),
        Arch::Arm => Some(Conv::Aapcs32),
        Arch::Mips => Some(Conv::O32),
        _ => None,
    }
}

/// 32-bit ARM: which code is Thumb code, from the mapping symbols (`$t`,
/// `$a`) and the function symbols (a Thumb one's address has its low bit
/// set). Elsewhere, and without either: never.
fn thumb_marks(obj: &Obj) -> impl Fn(u64) -> Option<bool> + Send + Sync + use<> {
    let file = obj.file.as_ref().filter(|_| obj.arch == Arch::Arm);
    thumb_marks_of(file)
}

/// 32-bit ARM: whether the code at an address is Thumb, from the mapping
/// symbols and the function symbols' low bit, else guessed from the code
/// (`code`: the bytes from the address on).
pub fn arm32_thumb_at(file: &object::File) -> impl Fn(u64, &[u8]) -> bool + use<> {
    let marks = thumb_marks_of(Some(file));
    move |a: u64, code: &[u8]| marks(a).unwrap_or_else(|| arm32::guess_thumb(code, a))
}

fn thumb_marks_of(file: Option<&object::File>) -> impl Fn(u64) -> Option<bool> + Send + Sync + use<> {
    use object::{Object, ObjectSymbol};
    let mut funcs: HashMap<u64, bool> = HashMap::default();
    let mut ranges: Vec<(u64, bool)> = Vec::new();
    if let Some(file) = file {
        for s in file.symbols() {
            let Ok(name) = s.name() else { continue };
            match crate::disasm::arm32::mapping_kind(name) {
                Some(crate::disasm::arm32::Mode::Thumb) => ranges.push((s.address(), true)),
                Some(_) => ranges.push((s.address(), false)),
                None if s.kind() == object::SymbolKind::Text => {
                    funcs.insert(s.address() & !1, s.address() & 1 == 1);
                }
                None => {}
            }
        }
        // (And the dynamic symbols' functions: a stripped shared library
        // keeps only those, their low bit saying Thumb; ARM glibc's
        // `iscntrl` had been decoded as ARM code, `goto *(r2 & r0)`.
        // Change 599.)
        if !crate::switches::on("KIRE_THUMB_DYNSYM_OFF") {
            for s in file.dynamic_symbols() {
                if s.kind() == object::SymbolKind::Text && s.is_definition() {
                    funcs.entry(s.address() & !1).or_insert(s.address() & 1 == 1);
                }
            }
        }
    }
    ranges.sort();
    move |a: u64| {
        if let Some(t) = funcs.get(&a) {
            return Some(*t);
        }
        let i = ranges.partition_point(|r| r.0 <= a);
        (i > 0).then(|| ranges[i - 1].1)
    }
}

/// The integer and floating point argument registers of a calling
/// convention, in order.
pub fn arg_reg_lists(conv: Conv) -> (Vec<u8>, Vec<u8>) {
    match conv {
        Conv::SysV => (
            vec![x86::RDI, x86::RSI, x86::RDX, x86::RCX, 8, 9],
            (0..8).map(|i| x86::XMM0 + i).collect(),
        ),
        Conv::Win64 => (
            vec![x86::RCX, x86::RDX, 8, 9],
            (0..4).map(|i| x86::XMM0 + i).collect(),
        ),
        Conv::Cdecl32 => (Vec::new(), Vec::new()),
        Conv::Aapcs64 => ((0..8).collect(), (0..8).map(|i| arm64::V0 + i).collect()),
        Conv::GoArm64 => ((0..16).collect(), (0..16).map(|i| arm64::V0 + i).collect()),
        Conv::Aapcs32 => ((0..4).collect(), (0..8).map(|i| arm32::D0 + i).collect()),
        Conv::O32 => ((4..8).collect(), vec![mips::D0 + 6, mips::D0 + 7]),
        Conv::GoAmd64 => (
            vec![
                x86::RAX,
                x86::RBX,
                x86::RCX,
                x86::RDI,
                x86::RSI,
                8,
                9,
                10,
                11,
            ],
            (0..15).map(|i| x86::XMM0 + i).collect(),
        ),
    }
}

/// Registers a call may change, and the ones arguments are passed in.
pub fn call_regs(conv: Conv) -> (Vec<ir::Loc>, Vec<ir::Loc>) {
    match conv {
        Conv::Aapcs64 => arm64::call_regs(),
        Conv::GoArm64 => arm64::go_call_regs(),
        Conv::Aapcs32 => arm32::call_regs(),
        Conv::O32 => mips::call_regs(),
        _ => x86::call_regs(conv),
    }
}

/// The functions an ELF file both has and gives to others (its dynamic
/// symbols), by name.
fn own_exports(obj: &Obj) -> HashMap<String, u64> {
    use object::{Object, ObjectSymbol};
    let Some(file) = obj.file.as_ref().filter(|f| f.format() == object::BinaryFormat::Elf) else {
        return HashMap::default();
    };
    // (32-bit ARM: a Thumb function's address without its low bit.)
    let even = if obj.arch == Arch::Arm { !1 } else { !0 };
    file.dynamic_symbols()
        .filter(|s| s.is_definition() && s.kind() == object::SymbolKind::Text && s.address() != 0)
        .filter_map(|s| Some((s.name().ok()?.to_string(), s.address() & even)))
        .collect()
}

/// The context for an object file: its sections, imports and strings.
/// `names` gives the names of functions and data (from the function
/// finder, the symbols or the project database).
/// With data symbols and their sizes (address, size, name), for addresses
/// inside them (`&table + 16`).
pub fn context_with<'a>(
    obj: &'a Obj<'a>,
    names: Box<dyn Fn(u64) -> Option<String> + Send + Sync + 'a>,
    mut sized: Vec<(u64, u64, String)>,
) -> Ctx<'a> {
    sized.retain(|s| s.1 > 0);
    sized.sort();
    let sizes: HashMap<u64, u64> = sized.iter().map(|s| (s.0, s.1)).collect();
    let inside = move |a: u64| -> Option<(String, u64)> {
        let i = sized.partition_point(|s| s.0 <= a);
        let (start, size, name) = sized.get(i.checked_sub(1)?)?;
        (a > *start && a < start + size).then(|| (name.clone(), a - start))
    };
    // Pointer slots: import slots (IAT, Mach-O pointers) and ELF GOT
    // entries, which name an import, or point at something with a name.
    let imports = crate::functions::import_slots(obj);
    let libs: HashMap<u64, String> = imports
        .iter()
        .filter_map(|(a, imp)| Some((*a, imp.library.clone()?)))
        .collect();
    let mut slots: HashMap<u64, String> =
        imports.into_iter().map(|(a, imp)| (a, imp.name)).collect();
    // Imports by ordinal (`#23` of WS2_32.dll): the function's name when
    // the table knows it, else one made from the library and the number
    // (`ws2_32_ordinal_23`), so the C is C (the project's copy of the DLL,
    // if added, and names given by hand name them over this).
    for (a, n) in slots.iter_mut() {
        if let Some(o) = n.strip_prefix('#').and_then(|o| o.parse().ok())
            && let Some(lib) = libs.get(a)
            && let Some(name) = looked_up::ordinal_name(lib, o)
        {
            *n = name;
        }
    }
    // Pointers the loader fills in (RELATIVE relocations: zero in the
    // file of a position-independent executable), by address.
    let mut relocated: std::collections::BTreeMap<u64, u64> = Default::default();
    let mut data_slots: crate::hmap::HashSet<u64> = Default::default();
    let mut slot_init: HashMap<u64, String> = Default::default();
    let mut own_stubs: HashMap<u64, u64> = Default::default();
    let mips_info = if obj.arch == Arch::Mips {
        mips::info(obj).map(std::sync::Arc::new)
    } else {
        None
    };
    if obj.is_elf() {
        let got = crate::symbols::got_info(obj);
        data_slots = got
            .slots
            .iter()
            .filter(|(_, e)| e.data)
            .map(|(a, _)| *a)
            .collect();
        // (REL, not RELA, for 32-bit ARM, i386 and MIPS: a RELATIVE
        // relocation's addend is the word at the place, `*ABS*+0x0` in
        // the table. Taken for the target, every pointer a 32-bit ARM
        // PIE's data holds was read as null: no table of records found
        // there, change 880. Change 885, `KIRE_REL_ADDEND_OFF`.)
        let rel = !obj.bits64
            && matches!(obj.arch, Arch::Arm | Arch::X86 | Arch::Mips)
            && !crate::switches::on("KIRE_REL_ADDEND_OFF");
        let big = mips_info.as_ref().is_some_and(|m| m.big);
        let place = |a: u64| -> Option<u64> {
            let s = obj
                .sections
                .iter()
                .find(|s| s.alloc && s.contents && a >= s.vma && a + 4 <= s.vma + s.data.len() as u64)?;
            let o = (a - s.vma) as usize;
            let b: [u8; 4] = s.data.get(o..o + 4)?.try_into().ok()?;
            Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) } as u64)
        };
        // A shared library's own functions it calls through its import
        // table (the PLT; another library may stand in for them): their
        // slots and entries, to where they are. Called as imports they had
        // no name but the symbol's and no prototype: 71 of LevelDB's 184,
        // `_ZNK7leveldb6Status8ToStringB5cxx11Ev(s)` without the pointer
        // to its result. Change 1042, `KIRE_OWN_IMPORTS_OFF`.
        let defined = if crate::switches::on("KIRE_OWN_IMPORTS_OFF") { HashMap::default() } else { own_exports(obj) };
        let own = |n: &str| defined.get(n.split('@').next().unwrap_or(n)).copied();
        if !defined.is_empty() {
            let plt = match obj.arch {
                Arch::X86 | Arch::X86_64 => crate::disasm::x86::plt_symbols(obj, &got.plt_names),
                Arch::Aarch64 => crate::disasm::arm64::plt_symbols(obj, &got.plt_names),
                Arch::Arm => crate::disasm::arm32::plt_symbols(obj, &got.plt_names),
                Arch::Mips | Arch::Other => Vec::new(),
            };
            own_stubs = plt.iter().filter_map(|s| Some((s.addr, own(&s.name)?))).collect();
        }
        for (a, n) in got.plt_names {
            let target = own(&n).or_else(|| n
                .strip_prefix("*ABS*+0x")
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                .map(|t| if rel { t.wrapping_add(place(a).unwrap_or(0)) & 0xffff_ffff } else { t }));
            if let Some(t) = target {
                relocated.insert(a, t);
            }
            // A variable of the program's own initialized to an address
            // (`char **built_in_protos = &no_protos;`, curl's
            // `Curl_cmalloc = malloc` in `.data`) isn't a slot: what it
            // holds changes, and reading it isn't what it first pointed to
            // (a call through `Curl_cmalloc` printed as `malloc`, which GCC
            // then turned into `calloc` before a `memset`). A GOT entry, or
            // a table in `.data.rel.ro`, which the loader makes read-only
            // once relocated, is.
            let in_mips_got = mips_info
                .as_ref()
                .is_some_and(|m| a >= m.global_got.0 && a < m.global_got.1);
            let writable = !in_mips_got
                && obj
                    .sections
                    .iter()
                    .find(|s| s.alloc && s.contains(a))
                    .is_some_and(|s| {
                        !s.name.starts_with(".got")
                            && !s.name.starts_with(".data.rel.ro")
                            && !s.flags.iter().any(|f| f == "READONLY")
                            && !s.code
                    });
            // (A copy relocation's address is the object itself: `stdout`
            // in `.bss`, named by its symbol, `stdout@GLIBC_2.2.5`.)
            let base = n.split('@').next().unwrap_or(&n);
            let other =
                target.is_some() || names(a).is_some_and(|m| m.split('@').next() != Some(base));
            // (Nor one inside a table with no name of its own at the
            // entry: SQLite's `aSyscall[7].pCurrent`, `fcntl` until
            // `xSetSystemCall` changes it; read, not taken for `fcntl`.)
            let unnamed = names(a).is_none() && !crate::switches::on("KIRE_WRITABLE_SLOTS_OFF");
            if writable && (other || unnamed) {
                if unnamed && !other && !n.starts_with("*ABS*") {
                    slot_init.insert(a, n.split('@').next().unwrap_or(&n).to_string());
                }
                continue;
            }
            let name = match target {
                Some(t) => names(t),
                None if n.starts_with("*ABS*") => None,
                None => Some(n),
            };
            if let Some(name) = name {
                // (A slot holding the address of the program's own data,
                // a RELATIVE relocation into no code: a data slot too, its
                // load `&ossl_dhx_asn1_meth`, not the object, which clang
                // OpenSSL's `a->ameth != ossl_dhx_asn1_meth` compared with
                // a pointer. Change 731, `KIRE_OWN_DATA_SLOT_OFF`.)
                if let Some(t) = target
                    && !obj.sections.iter().any(|s| s.code && s.contains(t))
                    && !crate::switches::on("KIRE_OWN_DATA_SLOT_OFF")
                {
                    data_slots.insert(a);
                }
                slots.entry(a).or_insert(name);
            }
        }
        // (An executable linked at a fixed address has no relocation for a
        // GOT entry of its own functions and data: what the entry holds,
        // clang's `adrp x8, :got:z_alloc; ldr x8, [x8, ...]` in a static
        // AArch64 program: `s.zalloc = z_alloc`, not `*(int64_t*)0x1020a88`.
        // Change 1036, `KIRE_FIXED_GOT_OFF`.)
        let fixed = obj.file.as_ref().is_some_and(|f| object::Object::kind(f) == object::ObjectKind::Executable);
        if fixed && !matches!(obj.arch, Arch::Mips) && !crate::switches::on("KIRE_FIXED_GOT_OFF") {
            let w = if obj.bits64 { 8usize } else { 4 };
            for s in obj.sections.iter().filter(|s| s.alloc && s.contents && s.name == ".got") {
                for (k, b) in s.data.chunks_exact(w).enumerate() {
                    let a = s.vma + (k * w) as u64;
                    let t = read_ptr_endian(b, w as u64, false);
                    let Some(to) = obj.sections.iter().find(|s| s.alloc && s.contains(t)) else { continue };
                    if t == 0 || relocated.contains_key(&a) || slots.contains_key(&a) || data_slots.contains(&a) {
                        continue;
                    }
                    relocated.insert(a, t);
                    if !to.code {
                        data_slots.insert(a);
                    }
                    if let Some(n) = names(t) {
                        slots.insert(a, n);
                    }
                }
            }
        }
    }
    let read_raw = move |a: u64, n: usize| -> Option<Vec<u8>> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.alloc && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let off = (a - s.vma) as usize;
        s.data.get(off..off + n).map(<[u8]>::to_vec)
    };
    let ptr_bytes = if obj.bits64 { 8usize } else { 4 };
    let relocated = std::sync::Arc::new(relocated);
    let relocated_ctx = relocated.clone();
    let read = move |a: u64, n: usize| -> Option<Vec<u8>> {
        let mut v = read_raw(a, n)?;
        // What the loader puts there.
        for (&at, &t) in relocated.range(a.saturating_sub(ptr_bytes as u64 - 1)..a + n as u64) {
            for (k, byte) in t.to_le_bytes().into_iter().take(ptr_bytes).enumerate() {
                let p = at + k as u64;
                if p >= a && p < a + n as u64 {
                    v[(p - a) as usize] = byte;
                }
            }
        }
        Some(v)
    };
    // Read-only data in a linked binary (an object file's addresses are
    // all relocated).
    let image = obj.sections.iter().filter(|s| s.alloc && s.size > 0).fold(
        None,
        |r: Option<(u64, u64)>, s| {
            Some(match r {
                None => (s.vma, s.end()),
                Some((a, b)) => (a.min(s.vma), b.max(s.end())),
            })
        },
    );
    let rodata = move |a: u64, n: usize| -> Option<Vec<u8>> {
        if obj.relocatable {
            return None;
        }
        // (`.rodata` by its name too: AROS's toolchain, joining the
        // objects into one, marks it writable.)
        let named_ro = |n: &str| {
            (n == ".rodata" || n.starts_with(".rodata."))
                && !crate::switches::on("KIRE_RODATA_BY_NAME_OFF")
        };
        // (And a PE's code section, read-only too, where Office 97 keeps its
        // strings: `mov eax, [lit]; mov [esp+x], eax` copies one.)
        let pe_code = (obj.format_name.starts_with("pe") || obj.format_name.starts_with("lx"))
            && !crate::switches::on("KIRE_CODE_STRINGS_OFF");
        let elf_segments = obj.is_elf()
            && !crate::switches::on("KIRE_CODE_STRINGS_OFF")
            && obj.sections.iter().all(|s| !s.code || s.name.starts_with("segment"));
        let s = obj.sections.iter().find(|s| {
            s.contents
                && s.alloc
                && (if s.code {
                    pe_code || (elf_segments && s.flags.iter().any(|f| f == "READONLY"))
                } else {
                    s.flags.iter().any(|f| f == "READONLY") || named_ro(&s.name)
                })
                && a >= s.vma
                && a.checked_add(n as u64).is_some_and(|e| e <= s.vma + s.data.len() as u64)
        })?;
        let off = (a - s.vma) as usize;
        Some(s.data[off..off + n].to_vec())
    };
    // (Big-endian MIPS: its constants most significant byte first.)
    let big_endian = obj
        .file
        .as_ref()
        .is_some_and(|f| !object::Object::is_little_endian(f));
    let constant = move |a: u64, w: u8| -> Option<u64> {
        if !matches!(w, 1 | 2 | 4 | 8) || !a.is_multiple_of(w as u64) {
            return None;
        }
        let bytes = rodata(a, w as usize)?;
        let v = if big_endian {
            bytes[..w as usize].iter().fold(0u64, |v, b| v << 8 | *b as u64)
        } else {
            let mut b = [0u8; 8];
            b[..w as usize].copy_from_slice(&bytes);
            u64::from_le_bytes(b)
        };
        // An address in the binary: a pointer (relocated if the binary
        // moves), not a constant.
        if w as u32 * 8 >= if obj.bits64 { 64 } else { 32 }
            && image.is_some_and(|(lo, hi)| v >= lo && v < hi)
        {
            return None;
        }
        Some(v)
    };
    let is_code = move |a: u64| -> bool {
        obj.sections
            .iter()
            .any(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64)
    };
    // Wide strings are wchar_t's: 2 bytes on Windows, 4 elsewhere.
    let pe_strings = obj.format_name.starts_with("pe") || obj.format_name.starts_with("lx");
    // (An object the symbols give a size for, bigger than the text that
    // starts it, isn't a string: `ERR_STRING_DATA BN_str_reasons[]`, whose
    // first error code's bytes read "d".)
    let object_sizes = sizes.clone();
    let code_text = !crate::switches::on("KIRE_CODE_STRINGS_OFF");
    // Section-header-stripped ELFs (`sstrip`, e.g. OpenWrt firmware) merge
    // `.text` and `.rodata` into a single `r-x` `PT_LOAD` segment (`segment*`).
    let elf_merged_rodata = obj.is_elf()
        && obj.sections.iter().all(|s| !s.code || s.name.starts_with("segment"));
    let string_at = move |a: u64| -> Option<(String, bool)> {
        let Some(s) = obj.sections.iter().find(|s| {
            s.contents && s.alloc && !s.code && a >= s.vma && a < s.vma + s.data.len() as u64
        }) else {
            // Text kept in a PE's code section (Office 97 keeps its strings
            // and records there) or a section-header-stripped ELF's merged
            // `r-x` segment: plain ASCII after a NUL (or padding of NULs),
            // where no function starts (`push ebx; push esi; push edi; push 0`
            // reads "SVWj" too).
            if !code_text || (!pe_strings && !elf_merged_rodata) || object_sizes.contains_key(&a) {
                return None;
            }
            let s = obj
                .sections
                .iter()
                .find(|s| s.code && s.contents && a > s.vma && a < s.vma + s.data.len() as u64)?;
            let off = (a - s.vma) as usize;
            if s.data[off - 1] != 0 {
                return None;
            }
            let rest = &s.data[off..];
            let end = rest.iter().take(256).position(|&b| b == 0)?;
            let t = &rest[..end];
            if elf_merged_rodata {
                let ascii_ok = |&c: &u8| (0x20..0x7f).contains(&c) || matches!(c, b'\n' | b'\r' | b'\t');
                let ok = end >= 1
                    && t.iter().all(ascii_ok)
                    && (end >= 4
                        && t.iter().any(|c| c.is_ascii_alphabetic())
                        || (end < 4 && crate::functions::looks_like_text(rest)));
                return ok.then(|| (String::from_utf8_lossy(t).into_owned(), false));
            }
            // (Or two or three characters with more text after them, as
            // the function finder reads them: Access's `"PCR"`.)
            return (end >= 2
                && t.iter().all(|&c| (0x20..0x7f).contains(&c))
                && t.iter().any(|c| c.is_ascii_alphabetic())
                && (end >= 4 || crate::functions::looks_like_text(rest)))
            .then(|| (String::from_utf8_lossy(t).into_owned(), false));
        };
        let off = (a - s.vma) as usize;
        let rest = &s.data[off..];
        let printable = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
        // UTF-32 (wchar_t elsewhere): at least two characters.
        if !pe_strings
            && a.is_multiple_of(4)
            && rest.len() >= 12
            && rest[0] != 0
            && rest[1..4] == [0, 0, 0]
            && rest[4] != 0
            && rest[5..8] == [0, 0, 0]
        {
            let chars: Option<String> = rest
                .as_chunks::<4>()
                .0
                .iter()
                .take(512)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .take_while(|&u| u != 0)
                .map(char::from_u32)
                .collect();
            if let Some(text) = chars
                && text.chars().count() < 512
                && text.chars().all(printable)
            {
                return Some((text, true));
            }
        }
        // UTF-16 (Windows' wide strings): at least two characters, the
        // ASCII ones with a zero high byte.
        if pe_strings
            && a.is_multiple_of(2)
            && rest.len() >= 6
            && rest[0] != 0
            && rest[1] == 0
            && rest[2] != 0
            && rest[3] == 0
        {
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .take(512)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            // Beyond Latin-1 (`L"ab搥"`): more likely narrow strings one
            // character long, one after the other.
            let ascii_pair = |u: u16| {
                let (lo, hi) = (u & 0xff, u >> 8);
                let text = |b: u16| (0x20..0x7f).contains(&b) || matches!(b, 9 | 10 | 13);
                text(lo) && text(hi)
            };
            let wide: Vec<u16> = units.iter().copied().filter(|&u| u >= 0x100).collect();
            let narrow_pairs = !wide.is_empty() && wide.iter().all(|&u| ascii_pair(u));
            if units.len() < 512
                && !narrow_pairs
                && let Ok(text) = String::from_utf16(&units)
                && text.chars().all(printable)
            {
                return Some((text, true));
            }
        }
        let end = rest.iter().take(4096).position(|&b| b == 0)?;
        // A pointer, not a short string: an aligned word holding an
        // address in the image (`3c 00 09 00 ...`, a struct's first
        // member pointing at its name, read as `"<"`).
        if end < 8
            && a.is_multiple_of(8)
            && let Some(w) = rest.get(..8)
        {
            let v = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
            if v != 0
                && obj
                    .sections
                    .iter()
                    .any(|s| s.alloc && v >= s.vma && v < s.vma + s.size)
            {
                return None;
            }
        }
        // (32-bit: the same in data that isn't read-only, `.data.rel.ro`'s
        // table of pointers, `59 27 00 00` read as `"Y'"`. Not in read-only
        // data: there a short string's bytes, `"%s"`, are as often a number
        // inside a small image.)
        if end < 4
            && !obj.bits64
            && a.is_multiple_of(4)
            && !s.flags.iter().any(|f| f == "READONLY")
            && !crate::switches::on("KIRE_STRINGS32_POINTERS_OFF")
            && let Some(w) = rest.get(..4)
        {
            let v = if big_endian {
                u32::from_be_bytes([w[0], w[1], w[2], w[3]])
            } else {
                u32::from_le_bytes([w[0], w[1], w[2], w[3]])
            } as u64;
            if v != 0
                && obj
                    .sections
                    .iter()
                    .any(|s| s.alloc && v >= s.vma && v < s.vma + s.size)
            {
                return None;
            }
        }
        // `""`: the end of a string in read-only data (linkers merge an
        // empty string with another's terminator).
        if end == 0
            && off > 0
            && s.flags.iter().any(|f| f == "READONLY")
            && (s.data[off - 1].is_ascii_graphic() || s.data[off - 1].is_ascii_whitespace())
            // (Not a table that starts with 0: SQLite's
            // `sqlite3UpperToLower`, read as `"" + c`.)
            && object_sizes.get(&a).is_none_or(|&n| n <= 1)
            // (Nor, without the object's size, one that goes on 1, 2, 3,
            // or 0, 2, 3 as 16-bit numbers: the next string, after any
            // padding, would start with text.)
            && rest[1..]
                .iter()
                .take(64)
                .find(|&&c| c != 0)
                .is_none_or(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace() || c >= 0x80)
        {
            return Some((String::new(), false));
        }
        let bytes = &rest[..end];
        if object_sizes.get(&a).is_some_and(|&n| n > end as u64 + 1) {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        // One white space character (`"\n"`, `"\t"`): where strings are,
        // the end of another (a linker merges `"\n"` into `"...\n"`) or
        // with another right after it; not the 10 starting a table of
        // numbers (`0a 00 00 00`).
        let text_byte = |c: u8| c.is_ascii_graphic() || c.is_ascii_whitespace();
        let lone_space = || {
            text.len() == 1
                && matches!(bytes[0], b'\n' | b'\t' | b'\r')
                && s.flags.iter().any(|f| f == "READONLY")
                && ((off > 0 && text_byte(s.data[off - 1]))
                    || rest.get(2).is_some_and(|&c| text_byte(c)))
        };
        // (A few other control characters among text: separators, as
        // curl's SASL messages put `\x01` between fields: `"n,a=%s,\001
        // host=%s\001..."`. At least four characters, starting with
        // text, at most one in four of them control characters.)
        let controls = text.chars().filter(|&c| !printable(c)).count();
        let separated = controls > 0
            && text.len() >= 4
            && controls * 4 <= text.chars().count()
            && text.chars().next().is_some_and(|c| c.is_ascii_graphic())
            && text.chars().all(|c| printable(c) || (c as u32) < 0x20);
        let ok = !text.is_empty()
            && (text.chars().all(printable) || separated)
            && (text.len() >= 2 || text.chars().all(|c| c.is_ascii_graphic()) || lone_space());
        ok.then(|| (text.to_string(), false))
    };
    // Globals holding a function looked up by name (`GetProcAddress`):
    // slots for it, as import slots are.
    let (looked_up, looked_up_vars) = looked_up::globals_and_variables(obj, &slots);
    let lib_functions: HashMap<String, bool> = if let Some(file) = &obj.file
        && file.format() == object::BinaryFormat::Elf
    {
        use object::{Object as _, ObjectSymbol as _};
        file.dynamic_symbols()
            .filter(|s| {
                s.is_undefined()
                    && (s.kind() == object::SymbolKind::Text
                        || s.is_weak() && s.kind() == object::SymbolKind::Unknown)
            })
            .filter_map(|s| Some((s.name().ok()?.to_string(), s.is_weak())))
            .collect()
    } else {
        HashMap::default()
    };
    let looked_up_sole: std::collections::HashSet<u64> = {
        let base = |n: &str| n.split('@').next().unwrap_or(n).to_string();
        let imported: std::collections::HashSet<String> = slots.values().map(|n| base(n)).collect();
        let mut count: HashMap<String, usize> = HashMap::default();
        for n in looked_up.values() {
            *count.entry(base(n)).or_default() += 1;
        }
        looked_up
            .iter()
            .filter(|(g, n)| !slots.contains_key(g) && count[&base(n)] == 1 && !imported.contains(&base(n)))
            .map(|(g, _)| *g)
            .collect()
    };
    for (g, n) in &looked_up {
        slots.entry(*g).or_insert(n.clone());
    }
    let eh = crate::eh::find(obj, &|a| names(a).or_else(|| slots.get(&a).cloned()));
    let dialogs = if obj.format_name.starts_with("pe") {
        dialogs::procedures(obj, &slots)
    } else {
        Default::default()
    };
    let slot_name = move |a: u64| slots.get(&a).cloned();
    let slot_lib = move |a: u64| libs.get(&a).cloned();
    let code_from = move |a: u64, n: usize| -> Option<Vec<u8>> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let rest = s.data.get((a - s.vma) as usize..)?;
        Some(rest[..rest.len().min(n)].to_vec())
    };
    let pe = obj.format_name.starts_with("pe");
    // (Rust's symbols are mangled like C++'s; its vtables are trait
    // objects', not classes'.)
    let rust = crate::langmeta::rust::detect(obj).is_rust;
    let go_abi =
        matches!(obj.arch, Arch::X86_64 | Arch::Aarch64) && crate::langmeta::go::register_abi(obj);
    let go_rt_types = std::sync::Arc::new(if go_abi {
        crate::langmeta::go::runtime_types(obj)
    } else {
        None
    });
    let go_rt_for_type = go_rt_types.clone();
    let go_rt_for_itab = go_rt_types;
    let lib_types = ctypes::library_types(
        if pe {
            "windows"
        } else if obj.is_elf()
            && obj.data.get(7) == Some(&9)
            && !crate::switches::on("KIRE_FREEBSD_TYPES_OFF")
        {
            // (ELF's OS/ABI: FreeBSD. Change 875.)
            "freebsd"
        } else if obj.is_elf() {
            "linux"
        } else {
            "macos"
        },
        match obj.arch {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
            _ => "x86",
        },
        ctypes::Abi::new(if obj.bits64 { 8 } else { 4 }, pe),
    );
    let name_at = move |a: u64| -> Option<String> {
        let n = names(a)?;
        let n = n.strip_suffix("@plt").map(str::to_string).unwrap_or(n);
        // (No name: a label without one, MSVC's ARM64 jump tables.)
        (!n.is_empty()).then_some(n)
    };
    Ctx {
        read: std::sync::Arc::new(read),
        own_stubs: std::sync::Arc::new(own_stubs),
        slot_name: std::sync::Arc::new(slot_name),
        slot_data: std::sync::Arc::new(move |a| data_slots.contains(&a)),
        slot_init: std::sync::Arc::new(slot_init),
        relocated: relocated_ctx,
        slot_lib: std::sync::Arc::new(slot_lib),
        code_from: std::sync::Arc::new(code_from),
        pe,
        x86: obj.arch != Arch::Aarch64,
        arm32: obj.arch == Arch::Arm,
        // (32-bit x86's too, since change 1053: `add ebx, 0x2fca` is the way
        // to the GOT, not address 0x2fca of a library linked at 0.)
        pic: (obj.bits64 || obj.arch == Arch::X86 && !crate::functions::text_relocated(obj) && !crate::switches::on("KIRE_PC_THUNK_CALLED"))
            && obj.is_elf()
            && obj
                .file
                .as_ref()
                .is_some_and(|f| object::Object::kind(f) == object::ObjectKind::Dynamic),
        go_abi,
        cpp: !rust && is_cpp(obj),
        fixed: std::sync::Arc::new(move |a: u64| {
            obj.sections.iter().any(|s| {
                s.alloc
                    && !s.code
                    && a >= s.vma
                    && a < s.vma + s.data.len() as u64
                    && (s.flags.iter().any(|f| f == "READONLY")
                        || s.name.starts_with(".data.rel.ro")
                        || s.name == ".got"
                        || s.name == ".rdata")
            })
        }),
        resources: std::sync::Arc::new(if pe {
            crate::strings::resource_texts(obj)
        } else {
            Default::default()
        }),
        dialogs: std::sync::Arc::new(dialogs),
        platform: if pe {
            consts::Platform::Windows
        } else if !obj.is_elf() {
            consts::Platform::MacOs
        } else if obj.arch == Arch::Aarch64 {
            consts::Platform::LinuxArm64
        } else {
            consts::Platform::LinuxX86
        },
        rust,
        go_args: std::sync::Arc::new(if go_abi {
            crate::langmeta::go::functions(obj)
                .into_iter()
                .filter_map(|f| Some((f.address, f.args?)))
                .collect()
        } else {
            HashMap::default()
        }),
        go_type_at: std::sync::Arc::new({
            let rt = go_rt_for_type.clone();
            move |a: u64| rt.as_ref().as_ref()?.type_at(obj, a)
        }),
        go_type_by_name: std::sync::Arc::new(move |name: &str| {
            go_rt_for_type.as_ref().as_ref()?.type_by_name(name).cloned()
        }),
        go_itab_at: std::sync::Arc::new(move |a: u64| {
            go_rt_for_itab.as_ref().as_ref()?.itab_at(a).cloned()
        }),
        name_at: std::sync::Arc::new(name_at),
        string_at: std::sync::Arc::new(string_at),
        is_code: std::sync::Arc::new(is_code),
        thumb: std::sync::Arc::new(thumb_marks(obj)),
        mips: mips_info,
        in_image: std::sync::Arc::new(move |a: u64| {
            !obj.relocatable
                && obj
                    .sections
                    .iter()
                    .any(|s| s.alloc && s.size > 0 && a >= s.vma && a < s.vma + s.size)
        }),
        image_base64: (pe && obj.bits64).then(|| crate::types::image_base(obj)).filter(|b| *b > 0),
        guard_ptrs: if pe { crate::types::guard_pointers(obj) } else { None },
        got: if !obj.bits64 && matches!(obj.arch, Arch::X86) && !pe {
            obj.sections.iter().filter(|s| matches!(s.name.as_str(), ".got" | ".got.plt" | ".kire.got")).map(|s| s.vma).collect()
        } else {
            Vec::new()
        },
        stub_area: obj.sections.iter().find(|s| s.name == ".kire.stubs").map(|s| (s.vma, s.vma + s.size)),
        inside: std::sync::Arc::new(inside),
        called: None,
        starts: std::sync::Arc::new(Vec::new()),
        reroot: false,
        pieces: Default::default(),
        hand_named: Default::default(),
        looked_up: std::sync::Arc::new(looked_up),
        lib_functions: std::sync::Arc::new(lib_functions),
        looked_up_vars: std::sync::Arc::new(looked_up_vars),
        looked_up_sole: std::sync::Arc::new(looked_up_sole),
        looked_up_renames: Default::default(),
        bbt_falls: true,
        chunks_come_back: false,
        data_size: std::sync::Arc::new(move |a| sizes.get(&a).copied()),
        constant: std::sync::Arc::new(constant),
        rodata: std::sync::Arc::new(rodata),
        eh: std::sync::Arc::new(crate::eh::EhIndex::new(eh)),
        summaries: Default::default(),
        pops: Default::default(),
        known: Default::default(),
        pairs: Default::default(),
        needs: Default::default(),
        passed_on: Default::default(),
        passed_on_less: Default::default(),
        ext_pairs: Default::default(),
        implied: Default::default(),
        stand_ins: Default::default(),
        protos: Default::default(),
        slot_protos: Default::default(),
        printing: Default::default(),
        demangled: false,
        vcalls: Default::default(),
        renamed_base_abi: Default::default(),
        lifted: Default::default(),
        keep_lifted: Default::default(),
        compilable: Default::default(),
        alone: Default::default(),
        local_types: Default::default(),
        ptr: if obj.bits64 { 8 } else { 4 },
        abi: ctypes::Abi::new(if obj.bits64 { 8 } else { 4 }, pe),
        conv: conv_of(obj),
        types: std::cell::RefCell::new(lib_types.clone()),
        scratch_types: Default::default(),
        unit_files: Default::default(),
        unit_base: Default::default(),
        unit_envs: Default::default(),
        types_memo: None,
        lib_types,
        user_vars: Default::default(),
        methods: Default::default(),
        table_fixes: Default::default(),
        mangled: Default::default(),
        vmp_init_snap: Default::default(),
        trait_protos: std::sync::Arc::new(rust_trait_protos(obj)),
    }
}

/// The Rust functions of the symbol table that implement a standard
/// trait's method with a fixed signature: their prototypes, by address.
fn rust_trait_protos(obj: &Obj) -> HashMap<u64, proto::Proto> {
    use object::{Object, ObjectSymbol};
    let mut out = HashMap::default();
    let Some(file) = obj.file.as_ref() else {
        return out;
    };
    let ptr = if obj.bits64 { 8 } else { 4 };
    for s in file.symbols() {
        let Ok(n) = s.name() else { continue };
        if !s.is_definition() || !(n.starts_with("_R") || n.starts_with("_ZN")) {
            continue;
        }
        if let Some(p) = proto::rust_trait_proto(n, ptr) {
            out.entry(s.address()).or_insert(p);
        }
    }
    out
}

/// Is the instruction at `a` an indirect jump (`jmp rax`, `jmp [table +
/// rax*8]`, AArch64's `br x1`): what a jump table is gone through with?
pub fn is_indirect_jump(obj: &Obj, ctx: &Ctx, a: u64) -> bool {
    match obj.arch {
        Arch::Aarch64 => (ctx.read)(a, 4).is_some_and(|b| {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            // BR, BRAA/BRAB and the like: 1101011 0?00 11111 0000?? Rn ...
            w & 0xfefff800 == 0xd61f0000 || w & 0xfefff800 == 0xd61f0800
        }),
        Arch::X86_64 | Arch::X86 => (ctx.read)(a, 15).is_some_and(|b| {
            let bits = if obj.arch == Arch::X86 { 32 } else { 64 };
            let ins =
                iced_x86::Decoder::with_ip(bits, &b, a, iced_x86::DecoderOptions::NONE).decode();
            ins.flow_control() == iced_x86::FlowControl::IndirectBranch
        }),
        _ => false,
    }
}

/// Decompile the function at `start` (`size` bytes; 0 if not known).
/// A bug in the decompiler is reported as an error, not a crash.
/// Control Flow Guard's calls (code compiled /guard:cf), found by the
/// pointers the load configuration names (`Ctx::guard_ptrs`), as what
/// they stand for: a call through the check pointer (it only checks the
/// target, kept in its register: x64 rcx, ARM64 x15, x86 ecx) is left out,
/// and so doesn't wipe the registers a call does; a call through the
/// dispatch pointer is the call through the register holding the target
/// (x64 rax, ARM64 x15). The call through x15 after an ARM64 check had
/// read x15 as never set: the recompiled code called 0 (about half of
/// MSVC's stripped ARM64 functions faulting at 0, c470). Within a block,
/// the pointer read into a register first (ARM64's `adrp x8; ldr x8,
/// [x8, #off]; blr x8`). A tail call through the check pointer is a
/// return. Change 472, `KIRE_GUARD_CALLS_KEPT`.
fn guard_calls(blocks: &mut [ir::Block], ptrs: Option<(u64, u64)>, target_reg: Option<u8>) {
    use ir::{BinOp, Callee, Expr, Loc, StmtKind};
    use std::collections::HashMap;
    let Some((check, dispatch)) = ptrs else { return };
    if crate::switches::on("KIRE_GUARD_CALLS_KEPT") {
        return;
    }
    fn eval(e: &Expr, known: &HashMap<u8, u64>) -> Option<u64> {
        match e {
            Expr::Const(c, _) | Expr::Global(c) => Some(*c),
            Expr::Loc(Loc::Reg(r)) => known.get(r).copied(),
            Expr::Bin(BinOp::Add, a, b, _) => Some(eval(a, known)?.wrapping_add(eval(b, known)?)),
            _ => None,
        }
    }
    for b in blocks.iter_mut() {
        // A register's value where known (a constant), and which guard
        // pointer a register was read from.
        let mut known: HashMap<u8, u64> = HashMap::new();
        let mut holds: HashMap<u8, u64> = HashMap::new();
        for s in b.stmts.iter_mut() {
            match &mut s.kind {
                StmtKind::Assign(Loc::Reg(r), e) => {
                    let r = *r;
                    let loaded = match e {
                        Expr::Load(a, _, _) => eval(a, &known).filter(|a| *a == check || *a == dispatch),
                        _ => None,
                    };
                    match eval(e, &known) {
                        Some(v) => known.insert(r, v),
                        None => known.remove(&r),
                    };
                    match loaded {
                        Some(p) => holds.insert(r, p),
                        None => holds.remove(&r),
                    };
                }
                StmtKind::Assign(..) => {}
                StmtKind::Call { callee, tail, .. } => {
                    let via = match callee {
                        Callee::Ptr(Expr::Load(a, _, _)) => eval(a, &known),
                        Callee::Ptr(Expr::Loc(Loc::Reg(r))) => holds.get(r).copied(),
                        _ => None,
                    };
                    match via {
                        Some(p) if p == check && check != 0 && !*tail => s.kind = StmtKind::Nop,
                        // (A tail call to the check, a thunk checking the
                        // target its caller gave: a return, the check
                        // leaving every register as it was.)
                        Some(p) if p == check && check != 0 => s.kind = StmtKind::Return(None),
                        Some(p) if p == dispatch && dispatch != 0 && target_reg.is_some() => {
                            *callee = Callee::Ptr(Expr::reg(target_reg.unwrap_or_default()));
                            known.clear();
                            holds.clear();
                        }
                        _ => {
                            known.clear();
                            holds.clear();
                        }
                    }
                }
                StmtKind::Asm { .. } => {
                    known.clear();
                    holds.clear();
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod guard_tests {
    use super::ir::{BinOp, Block, Callee, CallHints, Expr, Loc, Stmt, StmtKind};

    fn call(callee: Callee, tail: bool) -> StmtKind {
        StmtKind::Call {
            ret: Some(Loc::Reg(0)),
            ret2: None,
            callee,
            args: Vec::new(),
            clobbers: (0..18).map(Loc::Reg).collect(),
            arg_regs: (0..8).map(Loc::Reg).collect(),
            tail,
            hints: CallHints::default(),
        }
    }

    fn block(kinds: Vec<StmtKind>) -> Block {
        Block {
            start: 0x1000,
            stmts: kinds.into_iter().map(|kind| Stmt { kind, addrs: vec![0x1000] }).collect(),
            succs: Vec::new(),
            preds: Vec::new(),
        }
    }

    /// Control Flow Guard's calls as what they stand for (change 472).
    #[test]
    fn guard_calls_as_what_they_do() {
        let (check, dispatch) = (0x1_4006_42f0u64, 0x1_4006_42f8u64);
        // ARM64: `mov x15, x0; adrp x16, page; ldr x16, [x16, #0x2f0];
        // blr x16; blr x15`: the check left out, the call through x15 kept.
        let page = Expr::Global(0x1_4006_4000);
        let load = Expr::load(Expr::Bin(BinOp::Add, Box::new(Expr::reg(16)), Box::new(Expr::c(0x2f0, 8)), 8), 8);
        let mut b = vec![block(vec![
            StmtKind::Assign(Loc::Reg(15), Expr::reg(0)),
            StmtKind::Assign(Loc::Reg(16), page.clone()),
            StmtKind::Assign(Loc::Reg(16), load.clone()),
            call(Callee::Ptr(Expr::reg(16)), false),
            call(Callee::Ptr(Expr::reg(15)), false),
        ])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(15));
        assert!(matches!(b[0].stmts[3].kind, StmtKind::Nop), "{:?}", b[0].stmts[3].kind);
        assert!(matches!(&b[0].stmts[4].kind, StmtKind::Call { callee: Callee::Ptr(Expr::Loc(Loc::Reg(15))), .. }));
        // x64: `call [__guard_dispatch_icall_fptr]` is the call through rax.
        let mut b = vec![block(vec![call(Callee::Ptr(Expr::load(Expr::c(dispatch, 8), 8)), false)])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(super::x86::RAX));
        assert!(matches!(&b[0].stmts[0].kind, StmtKind::Call { callee: Callee::Ptr(Expr::Loc(Loc::Reg(r))), .. } if *r == super::x86::RAX));
        // A tail call to the check: a return. Another pointer: as it was.
        let mut b = vec![block(vec![
            call(Callee::Ptr(Expr::load(Expr::c(0x1_4006_4300, 8), 8)), false),
            call(Callee::Ptr(Expr::load(Expr::c(check, 8), 8)), true),
        ])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(15));
        assert!(matches!(b[0].stmts[0].kind, StmtKind::Call { .. }));
        assert!(matches!(b[0].stmts[1].kind, StmtKind::Return(None)));
        // Without the pointers (not a PE, or no load configuration): as it was.
        let mut b = vec![block(vec![call(Callee::Ptr(Expr::load(Expr::c(check, 8), 8)), false)])];
        super::guard_calls(&mut b, None, Some(15));
        assert!(matches!(b[0].stmts[0].kind, StmtKind::Call { .. }));
    }
}

pub fn decompile(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
) -> Result<Output, String> {
    decompile_with_reroot(obj, ctx, start, size, name, true)
}

fn decompile_with_reroot(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
    allow_reroot: bool,
) -> Result<Output, String> {
    // JVM `.class` method: decompile bytecode to Java directly.
    if let Some(cf) = obj.jvm()
        && let Some(method) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == start))
    {
        return Ok(Output {
            text: crate::jvm::decompile::decompile_method(cf, method),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // Lua `.luac` function prototype: decompile bytecode to Lua directly.
    if let Some(chunk) = obj.lua()
        && let Some(proto) = chunk.proto_by_va(start)
    {
        return Ok(Output {
            text: crate::lua::decompile::decompile_proto(proto, chunk.version),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // WebAssembly `.wasm` function: decompile structured WASM to C-like code.
    if let Some(wm) = obj.wasm()
        && let Some(func) = wm.func_by_va(start)
    {
        return Ok(Output {
            text: crate::wasm::decompile::decompile_func(wm, func),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // Python `.pyc` code object: decompile CPython bytecode to Python.
    if let Some(pyc) = obj.pyc()
        && let Some(func) = pyc.func_by_vma(start)
    {
        return Ok(Output {
            text: crate::pyc::decompile::decompile_func(pyc, func),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // .NET managed method: decompile CIL to C# directly.
    if let Some(asm) = obj.dotnet()
        && let Some(method) = asm.method_at_va(start)
    {
        let dec = crate::dotnet::decompile::decompile_method(obj, asm, method);
        let map = dec
            .line_addrs
            .into_iter()
            .map(|(line, va)| (va, line as u32))
            .collect();
        return Ok(Output {
            text: dec.code,
            map,
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // (Its source file's types, where they differ: change 744.)
    ctx.enter_fn(start);
    // The PLT's header and lazy-binding entries: the linker's code, with
    // no source to give (its jumps decompiled would read as a function).
    if matches!(obj.arch, Arch::X86 | Arch::X86_64)
        && let Some((_, n)) = crate::disasm::x86::plt_header(obj, start)
    {
        let entries = n / 16 - 1;
        let mut text = format!(
            "// {name} at {start:#x}: the PLT's header, code the linker made (no source):\n\
             // it pushes the GOT's second entry and jumps through its third, to the\n\
             // dynamic linker's resolver.\n"
        );
        if entries > 0 {
            text.push_str(&format!(
                "// Then {entries} lazy-binding entries (endbr64; push N; jmp {start:#x}), one\n\
                 // for each import: the first call through the import's `name@plt` (in\n\
                 // .plt.sec) comes here, to have the resolver look up `.rela.plt`'s Nth\n\
                 // relocation and fill in its GOT slot.\n"
            ));
        }
        return Ok(Output {
            text,
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // A function in a section Microsoft's Warbird keeps encrypted until the
    // program runs (ClipSp.sys's `PAGEwx3`, entropy 7.75): its bytes as
    // they are aren't its code, so not decompiled. Change 646,
    // `KIRE_WARBIRD_OFF`.
    if obj.format_name.starts_with("pe")
        && !crate::switches::on("KIRE_WARBIRD_OFF")
        && let Some(sec) = obj.sections.iter().find(|s| {
            s.name.starts_with("PAGEwx")
                && s.name[6..].chars().all(|c| c.is_ascii_digit())
                && s.contains(start)
                && s.data.len() >= 512
                && crate::packing::entropy(&s.data) > 7.5
        })
    {
        return Ok(Output {
            text: format!(
                "// {name} at {start:#x}: in {}, a section Microsoft's Warbird keeps\n\
                 // encrypted until the driver runs (its bytes' entropy {:.2}): read as they\n\
                 // are they aren't its code, so it isn't decompiled. The disassembly shows\n\
                 // the encrypted bytes.\n",
                sec.name,
                crate::packing::entropy(&sec.data)
            ),
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // MIPS's lazy-binding stubs (`.MIPS.stubs`): the linker's code too.
    if obj.arch == Arch::Mips
        && let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.name == ".MIPS.stubs" && start >= s.vma && start < s.vma + s.size)
    {
        let n = (sec.vma + sec.size - start) / 16;
        let text = format!(
            "// {name} at {start:#x}: lazy-binding stubs the linker made (no source), about\n\
             // {n} of them: each loads the dynamic linker's resolver from the GOT's first\n\
             // entry, keeps ra in t7 and calls it with a dynamic symbol's number in t8; an\n\
             // import's GOT entry points at its stub until the first call fills it in.\n"
        );
        return Ok(Output {
            text,
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // A piece of a function laid out in pieces (basic-block reordering),
    // asked for alone: the whole function, from its entry, where the piece
    // starts said. Resolved iteratively (`chunk_entry`), and `allow_reroot`
    // turns re-rooting off on the entry call so long chains of frameless
    // chunks cannot recurse on the call stack.
    if allow_reroot
        && let Some(entry) = chunk_entry(obj, ctx, start)
    {
        let ename = (ctx.name_at)(entry).unwrap_or_else(|| format!("sub_{entry:x}"));
        let next = ctx.starts.partition_point(|&s| s <= entry);
        let esize = ctx.starts.get(next).map_or(size, |&n| n - entry).max(1);
        let span = start..start + size.max(1);
        if let Ok(mut out) = decompile_with_reroot(obj, ctx, entry, esize, &ename, false)
            && let Some(line) = out
                .map
                .iter()
                .filter(|(a, _)| span.contains(a))
                .map(|&(_, l)| l)
                .min()
        {
            out.text = format!(
                "// {name} at {start:#x} is a piece of {ename} at {entry:#x}, a function laid out in pieces joined by jumps: shown whole ({name} starts at line {})\n{}",
                line + 1,
                out.text
            );
            for m in out.map.iter_mut() {
                m.1 += 1;
            }
            return Ok(out);
        }
    }
    let before = ssa::FOR_READER.with(|x| x.replace(true));
    note_panic_places();
    PANIC_AT.with(|p| p.borrow_mut().take());
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile_inner(obj, ctx, start, size, name)
    }));
    ssa::FOR_READER.with(|x| x.set(before));
    match r {
        Ok(r) => r,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            // (Where in Kire: to fix it from the report alone.)
            let at = PANIC_AT
                .with(|p| p.borrow_mut().take())
                .map(|a| format!(" at {a}"))
                .unwrap_or_default();
            Err(format!("the decompiler failed on this function ({msg}{at})"))
        }
    }
}

thread_local! {
    /// Where the last panic on this thread happened (file:line:column).
    static PANIC_AT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// A panic hook (once, before the one there) that notes where each panic
/// happened, for the error a function the decompiler failed on reports.
fn note_panic_places() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(l) = info.location() {
                let at = format!("{}:{}:{}", l.file().replace('\\', "/"), l.line(), l.column());
                let _ = PANIC_AT.try_with(|p| *p.borrow_mut() = Some(at));
            }
            prev(info);
        }));
    });
}

/// A basic block of a function, for drawing its control flow graph.
pub struct GraphBlock {
    pub start: u64,
    /// Its instructions.
    pub addrs: Vec<u64>,
    /// Where it goes: (block start, kind): "true" and "false" for the two
    /// ways of a conditional branch, "jump", "next" (falls through),
    /// "switch" (a jump table).
    pub succs: Vec<(u64, &'static str)>,
    /// How it ends: "return", "noreturn" (a call that doesn't return, a
    /// trap), "indirect" (a jump nothing is known about), or "".
    pub end: &'static str,
    /// Reached from the function's entry (others: landing pads, handlers
    /// and code nothing was found to reach).
    pub reached: bool,
}

/// The basic blocks of the function at `start` (the decompiler's
/// discovery, before any of its passes).
pub fn graph(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<Vec<GraphBlock>, String> {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (f, _) = prepare_with(obj, ctx, start, size, true)?;
        let reached: crate::hmap::HashSet<usize> = f.rpo().into_iter().collect();
        let mut out = Vec::new();
        for (i, b) in f.blocks.iter().enumerate() {
            let mut addrs: Vec<u64> = b
                .stmts
                .iter()
                .flat_map(|s| s.addrs.iter().copied())
                .collect();
            addrs.sort_unstable();
            addrs.dedup();
            let next = f.blocks.get(i + 1).map(|n| n.start);
            let mut succs = Vec::new();
            let mut end = "";
            match b.stmts.last().map(|s| &s.kind) {
                Some(ir::StmtKind::Branch(_, t, e)) => {
                    succs.push((*t, "true"));
                    succs.push((*e, "false"));
                }
                Some(ir::StmtKind::Jump(t)) => {
                    succs.push((*t, if Some(*t) == next { "next" } else { "jump" }));
                }
                Some(ir::StmtKind::IndirectJump(_, ts)) => {
                    for t in ts.iter().filter(|t| **t != TABLE_HOLE) {
                        if !succs.iter().any(|(x, _)| x == t) {
                            succs.push((*t, "switch"));
                        }
                    }
                    if ts.is_empty() {
                        end = "indirect";
                    }
                }
                Some(ir::StmtKind::Return(_)) => end = "return",
                Some(ir::StmtKind::Call { tail: true, .. }) => end = "return",
                Some(ir::StmtKind::NoReturn) => end = "noreturn",
                _ => {}
            }
            // Successors that aren't blocks (outside the function): kept
            // as edges only if they are blocks.
            succs.retain(|(t, _)| f.blocks.iter().any(|x| x.start == *t));
            out.push(GraphBlock {
                start: b.start,
                addrs,
                succs,
                end,
                reached: reached.contains(&i),
            });
        }
        Ok(out)
    }));
    match r {
        Ok(r) => r,
        Err(_) => Err("the decompiler failed on this function".into()),
    }
}

/// Dump the lifted IR basic blocks and statements of the function at `start`
/// (IDA 9 Microcode Viewer / Lucid-style pass inspector).
pub fn dump_ir(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<String, String> {
    if let Some(cf) = obj.jvm()
        && let Some(m) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == start))
    {
        return Ok(crate::jvm::bytecode::format_method_listing(cf, m));
    }
    if let Some(chunk) = obj.lua()
        && let Some(p) = chunk.proto_by_va(start)
    {
        return Ok(crate::lua::bytecode::disassemble_proto(p, chunk.version));
    }
    if let Some(wm) = obj.wasm()
        && let Some(f) = wm.func_by_va(start)
    {
        return Ok(crate::wasm::bytecode::disassemble_func(wm, f));
    }
    if let Some(pyc) = obj.pyc()
        && let Some(f) = pyc.func_by_vma(start)
    {
        return Ok(crate::pyc::bytecode::disassemble_func(pyc, f));
    }
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        use std::fmt::Write;
        let (f, _) = prepare_with(obj, ctx, start, size, true)?;
        let reached: crate::hmap::HashSet<usize> = f.rpo().into_iter().collect();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "; Kire IR for function at {start:#x} ({} blocks, {} reachable)",
            f.blocks.len(),
            reached.len()
        );
        for (i, b) in f.blocks.iter().enumerate() {
            let tag = if reached.contains(&i) { "" } else { " [unreachable]" };
            let _ = writeln!(out, "\nbb_{i} ({:#x}){tag}:", b.start);
            for s in &b.stmts {
                let addr = s
                    .addrs
                    .first()
                    .map(|a| format!("{a:#x}"))
                    .unwrap_or_else(|| "?".into());
                let _ = writeln!(out, "  {addr:>12}: {:?}", s.kind);
            }
        }
        Ok(out)
    }));
    match r {
        Ok(r) => r,
        Err(_) => Err("the decompiler failed while lifting IR for this function".into()),
    }
}

/// Go functions start by checking the goroutine's stack (`if (rsp <=
/// g->stackguard0) runtime.morestack_noctxt()`, then start again): the
/// runtime's business, not the function's. The check is left out (and the
/// header says so); otherwise the call makes every argument register look
/// used, and the function a loop.
fn go_stack_check(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    let calls_morestack = |b: &ir::Block| {
        b.stmts.iter().any(|s| {
            matches!(&s.kind, StmtKind::Call { callee: Callee::Addr(t), .. }
                if (ctx.name_at)(*t).is_some_and(|n| n.starts_with("runtime.morestack")))
        })
    };
    let grow: Vec<u64> = f
        .blocks
        .iter()
        .filter(|b| calls_morestack(b))
        .map(|b| b.start)
        .collect();
    // The stub may lie outside what was decoded (after the function's
    // body, when its size isn't known): a `call runtime.morestack*` in its
    // first bytes.
    let have: crate::hmap::HashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let stub_outside = |t: u64| -> bool {
        if have.contains(&t) {
            return false;
        }
        let Some(code) = (ctx.code_from)(t, 48) else {
            return false;
        };
        (0..code.len().saturating_sub(4)).any(|i| {
            code[i] == 0xe8 && {
                let rel = i32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
                let to = (t as i64 + i as i64 + 5 + rel as i64) as u64;
                (ctx.name_at)(to).is_some_and(|n| n.starts_with("runtime.morestack"))
            }
        })
    };
    let mut redirected = false;
    for b in &mut f.blocks {
        if let Some(s) = b.stmts.last_mut()
            && let StmtKind::Branch(_, t, e) = &s.kind
        {
            let other = if grow.contains(t) || stub_outside(*t) {
                Some(*e)
            } else if grow.contains(e) || stub_outside(*e) {
                Some(*t)
            } else {
                None
            };
            if let Some(o) = other {
                s.kind = StmtKind::Jump(o);
                redirected = true;
            }
        }
    }
    if !redirected {
        return;
    }
    // The blocks that grow the stack, and what only they lead to (the jump
    // back to the start, after the call).
    let start = f.blocks.first().map_or(0, |b| b.start);
    let after: Vec<u64> = f
        .blocks
        .windows(2)
        .filter(|w| grow.contains(&w[0].start))
        .filter(|w| {
            matches!(w[1].stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(t)) if *t == start)
                && w[1]
                    .stmts
                    .iter()
                    .all(|s| !matches!(s.kind, StmtKind::Call { .. } | StmtKind::Store(..)))
        })
        .map(|w| w[1].start)
        .collect();
    f.blocks
        .retain(|b| !grow.contains(&b.start) && !after.contains(&b.start));
    f.notes.push(
        "the goroutine's stack check (runtime.morestack) left out: added by the compiler".into(),
    );
}

/// Go autogenerated pointer-receiver method wrappers start by fixing up
/// `g->_panic->argp` (`r12 = g[4]; if (r12 != 0 && *r12 == &caller_frame) *r12 = &frame;`):
/// compiler-inserted runtime bookkeeping, not the wrapper's logic.
fn go_wrapper_prologue(f: &mut passes::Func) {
    use ir::{BinOp, Expr, Loc, StmtKind};
    let g_reg = match f.conv {
        Conv::GoAmd64 => 14u8,
        Conv::GoArm64 => 28u8,
        _ => return,
    };
    let Some(entry_idx) = f.blocks.iter().position(|b| {
        b.stmts.iter().any(|s| {
            matches!(
                &s.kind,
                StmtKind::Assign(Loc::Reg(_), Expr::Load(addr, 8, false))
                    if matches!(
                        &**addr,
                        Expr::Bin(BinOp::Add, a, b, _)
                            if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                                && matches!(&**b, Expr::Const(0x20, _))
                    )
            )
        })
    }) else {
        return;
    };
    let p_reg = f.blocks[entry_idx].stmts.iter().find_map(|s| match &s.kind {
        StmtKind::Assign(Loc::Reg(dst), Expr::Load(addr, 8, false))
            if matches!(
                &**addr,
                Expr::Bin(BinOp::Add, a, b, _)
                    if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                        && matches!(&**b, Expr::Const(0x20, _))
            ) =>
        {
            Some(*dst)
        }
        _ => None,
    });
    let Some(p_reg) = p_reg else { return };
    let Some(StmtKind::Branch(_, t, e)) = f.blocks[entry_idx].stmts.last().map(|s| &s.kind) else {
        return;
    };
    let (t, e) = (*t, *e);
    let blk = |addr: u64| f.blocks.iter().find(|b| b.start == addr);
    let check_fixup = |fixup_addr: u64, body_addr: u64| -> Option<Vec<u64>> {
        let fb = blk(fixup_addr)?;
        if fb.stmts.iter().any(|s| matches!(s.kind, StmtKind::Call { .. })) {
            return None;
        }
        let StmtKind::Branch(_, b1, b2) = fb.stmts.last()?.kind else {
            return None;
        };
        let store_addr = if b1 == body_addr {
            b2
        } else if b2 == body_addr {
            b1
        } else {
            return None;
        };
        let sb = blk(store_addr)?;
        if sb.stmts.iter().any(|s| matches!(s.kind, StmtKind::Call { .. })) {
            return None;
        }
        let writes_p = sb.stmts.iter().any(|s| {
            matches!(
                &s.kind,
                StmtKind::Store(addr, _, 8)
                    if matches!(addr, Expr::Loc(Loc::Reg(r)) if *r == p_reg)
                        || matches!(
                            addr,
                            Expr::Bin(BinOp::Add, a, b, _)
                                if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == p_reg)
                                    && matches!(&**b, Expr::Const(0, _))
                        )
            )
        });
        let jumps_body = matches!(sb.stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(j)) if *j == body_addr);
        (writes_p && jumps_body).then(|| vec![fixup_addr, store_addr])
    };
    let (body, drop_blocks) = if let Some(d) = check_fixup(t, e) {
        (e, d)
    } else if let Some(d) = check_fixup(e, t) {
        (t, d)
    } else {
        return;
    };
    if let Some(last) = f.blocks[entry_idx].stmts.last_mut() {
        last.kind = StmtKind::Jump(body);
    }
    f.blocks[entry_idx].stmts.retain(|s| {
        !matches!(
            &s.kind,
            StmtKind::Assign(Loc::Reg(dst), Expr::Load(addr, 8, false))
                if *dst == p_reg
                    && matches!(
                        &**addr,
                        Expr::Bin(BinOp::Add, a, b, _)
                            if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                                && matches!(&**b, Expr::Const(0x20, _))
                    )
        )
    });
    f.blocks.retain(|b| !drop_blocks.contains(&b.start));
    f.notes.push(
        "the goroutine's panic-frame wrapper prologue left out: added by the compiler".into(),
    );
}

/// Go functions returning a 2-register value (`string` `{ptr, len}`, `error`
/// `{itab, data}`, `(T, error)`, `(T, bool)`) that are called only via an
/// interface `itab` or decompiled standalone: detect when every return path
/// defines the second return register (`rbx` on GoAmd64, `x1` on GoArm64)
/// and at least one return produces an unambiguous Go pair (string literal,
/// `itab`, or tail/final call returning 2 values).
fn go_pair_by_code(obj: &Obj, f: &passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, Expr, Loc, StmtKind};
    if !matches!(f.conv, Conv::GoAmd64 | Conv::GoArm64)
        || f.proto.is_some()
        || f.returns2.is_some()
    {
        return false;
    }
    let first = Loc::Reg(f.ret_regs.0);
    let second = Loc::Reg(if f.conv == Conv::GoAmd64 {
        x86::RBX
    } else {
        1
    });
    if !matches!(f.returns, Some((l, _)) if l == first)
        || passes::unset_on_some_path(f, second)
    {
        return false;
    }
    let is_ro_string = |addr: u64, len: u64| -> bool {
        if len == 0 || len > 4096 {
            return false;
        }
        let Some(bytes) = (ctx.rodata)(addr, len as usize) else {
            return false;
        };
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return false;
        };
        !s.is_empty()
            && s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    };
    let callee_returns_pair = |c: &Callee| -> bool {
        match c {
            Callee::Addr(a) => {
                ctx.known_ref().get(a).is_some_and(|s| s.ret2.is_some())
                    || go_special(obj, ctx, *a).is_some_and(|s| s.ret2.is_some())
            }
            Callee::Named(_) | Callee::Ptr(_) => false,
        }
    };
    for b in &f.blocks {
        if !matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_))) {
            continue;
        }
        let mut first_val: Option<u64> = None;
        let mut second_val: Option<u64> = None;
        for s in b.stmts.iter().rev() {
            match &s.kind {
                StmtKind::Return(_) => {}
                StmtKind::Assign(l, Expr::Global(a) | Expr::Const(a, _))
                    if *l == second && second_val.is_none() =>
                {
                    if (ctx.go_itab_at)(*a).is_some() {
                        return true;
                    }
                    second_val = Some(*a);
                }
                StmtKind::Assign(l, Expr::Global(a) | Expr::Const(a, _))
                    if *l == first && first_val.is_none() =>
                {
                    first_val = Some(*a);
                }
                StmtKind::Call {
                    callee,
                    ret,
                    ret2,
                    ..
                } if first_val.is_none() && second_val.is_none() => {
                    if (*ret == Some(first) && *ret2 == Some(second))
                        || callee_returns_pair(callee)
                    {
                        return true;
                    }
                    break;
                }
                _ => {}
            }
        }
        if let (Some(a), Some(n)) = (first_val, second_val)
            && is_ro_string(a, n)
        {
            return true;
        }
    }
    false
}

/// Elide compiler-inserted GC write barrier slow paths (`if (runtime.writeBarrier.enabled)
/// { runtime.gcWriteBarrierN(); ... }`) on GoAmd64 and GoArm64, keeping the direct fast path.
fn go_write_barrier(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    let is_wb_call = |s: &ir::Stmt| {
        matches!(&s.kind, StmtKind::Call { callee: Callee::Addr(t), .. }
            if (ctx.name_at)(*t).is_some_and(|n| n.starts_with("runtime.gcWriteBarrier")))
    };
    let is_other_call = |s: &ir::Stmt| {
        matches!(&s.kind, StmtKind::Call { .. }) && !is_wb_call(s)
    };
    let wb_blocks: crate::hmap::HashSet<u64> = f
        .blocks
        .iter()
        .filter(|b| {
            b.stmts.iter().any(is_wb_call)
                && !b.stmts.iter().any(is_other_call)
                && matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(_)))
        })
        .map(|b| b.start)
        .collect();
    if wb_blocks.is_empty() {
        return;
    }
    let mut redirected = false;
    for b in &mut f.blocks {
        if let Some(s) = b.stmts.last_mut()
            && let StmtKind::Branch(_, t, e) = &s.kind
        {
            let fast = if wb_blocks.contains(t) && !wb_blocks.contains(e) {
                Some(*e)
            } else if wb_blocks.contains(e) && !wb_blocks.contains(t) {
                Some(*t)
            } else {
                None
            };
            if let Some(target) = fast {
                s.kind = StmtKind::Jump(target);
                redirected = true;
            }
        }
    }
    if !redirected {
        return;
    }
    f.blocks.retain(|b| !wb_blocks.contains(&b.start));
    f.notes.push(
        "GC write barriers (runtime.gcWriteBarrier) left out: added by the compiler".into(),
    );
}

/// On GoAmd64 (`ABIInternal`), `xmm15` is reserved as a permanent zero register
/// used by the compiler to zero-initialize stack slots (`movups [rsp+...], xmm15`).
/// Replace reads of `xmm15` with `0` (splitting 16-byte zero stores into two
/// 8-byte zero stores so dead-store elimination and struct typing work cleanly).
fn go_zero_xmm15(f: &mut passes::Func) {
    if f.conv != Conv::GoAmd64 {
        return;
    }
    let x15 = ir::Loc::Reg(x86::XMM0 + 15);
    let writes_x15 = f.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| {
            matches!(&s.kind, ir::StmtKind::Assign(l, v) if *l == x15 && !matches!(v, ir::Expr::Const(0, _)))
        })
    });
    if writes_x15 {
        return;
    }
    let zero = ir::Expr::Const(0, 8);
    for b in &mut f.blocks {
        let mut out = Vec::with_capacity(b.stmts.len());
        for mut s in std::mem::take(&mut b.stmts) {
            if let ir::StmtKind::Store(addr, val, 16) = &s.kind
                && matches!(val, ir::Expr::Loc(l) if *l == x15)
            {
                let a = s.addrs.first().copied().unwrap_or(0);
                let a1 = addr.clone();
                let a2 = ir::Expr::bin(ir::BinOp::Add, addr.clone(), ir::Expr::Const(8, 8), 8);
                out.push(ir::Stmt::new(
                    ir::StmtKind::Store(a1, zero.clone(), 8),
                    a,
                ));
                out.push(ir::Stmt::new(
                    ir::StmtKind::Store(a2, zero.clone(), 8),
                    a,
                ));
                continue;
            }
            s.map_exprs(&mut |e| e.subst(x15, &zero));
            out.push(s);
        }
        b.stmts = out;
    }
}

/// Find the function's code, lift it, and build the function (blocks
/// linked, nothing else done yet).
/// The `.cold` parts of the function at `start` its code jumps to: their
/// address and code.
fn cold_parts(ctx: &Ctx, start: u64, len: u64, d: &x86::Decoded) -> Vec<(u64, Vec<u8>)> {
    let Some(name) = (ctx.name_at)(start) else {
        return Vec::new();
    };
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    for ins in d.insns.values() {
        if !matches!(
            ins.flow_control(),
            iced_x86::FlowControl::ConditionalBranch | iced_x86::FlowControl::UnconditionalBranch
        ) || !matches!(
            ins.op0_kind(),
            iced_x86::OpKind::NearBranch64
                | iced_x86::OpKind::NearBranch32
                | iced_x86::OpKind::NearBranch16
        ) {
            continue;
        }
        let t = ins.near_branch_target();
        if (t >= start && t < start + len) || out.iter().any(|(s, _)| *s == t) {
            continue;
        }
        let Some(n) = (ctx.name_at)(t) else { continue };
        if n != format!("{name}.cold") && !n.starts_with(&format!("{name}.cold.")) {
            continue;
        }
        // Its size: as far as the addresses are still in it.
        let mut size = 0u64;
        let mut step = 0x8000u64;
        while step > 0 {
            if (ctx.inside)(t + size + step).is_some_and(|(m, off)| m == n && off == size + step) {
                size += step;
            } else {
                step /= 2;
            }
        }
        if let Some(b) = (ctx.code_from)(t, (size + 1) as usize) {
            out.push((t, b));
        }
    }
    out
}

/// A frame-setting or guarded entry (`push ebp; mov ebp, esp`, with a
/// hot-patch `mov edi, edi` or `endbr` before it): a real function, not a
/// chunk of another.
fn sets_up_frame(b: &[u8]) -> bool {
    let b = b
        .strip_prefix(&[0x8b, 0xff])
        .or_else(|| b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfb]))
        .or_else(|| b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]))
        .unwrap_or(b);
    b.starts_with(&[0x55, 0x8b, 0xec])
        || b.starts_with(&[0x55, 0x89, 0xe5])
        || b.starts_with(&[0x55, 0x48, 0x8b, 0xec])
        || b.starts_with(&[0x55, 0x48, 0x89, 0xe5])
}

/// x86-64 code that starts by saving a callee-saved register (`push r15`,
/// `push rbx`): a function's entry. A chunk runs in its function's frame
/// and saves nothing (in 32-bit code a `push` may be an argument instead).
fn saves_registers_x64(b: &[u8]) -> bool {
    let b = b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]).unwrap_or(b);
    !crate::switches::on("KIRE_TAIL_PUSH_OFF")
        && (matches!(b.first(), Some(0x53 | 0x55)) || matches!(b, [0x41, 0x54..=0x57, ..]))
}

/// Padding between functions (`int3`, `nop`s, zeros), where the code before
/// ends, perhaps after a call that doesn't return but isn't known not to
/// (MSVC's `_invoke_watson`): not a chunk to join.
fn is_padding(b: &[u8]) -> bool {
    matches!(b.first(), Some(0xcc | 0x90))
        || b.starts_with(&[0x00, 0x00])
        || b.starts_with(&[0x66, 0x90])
        || b.starts_with(&[0x0f, 0x1f])
        || b.starts_with(&[0x66, 0x0f, 0x1f])
}

/// A name a chunk may have: only its address (`sub_...`), or one given by
/// hand as its function's name and a number (`WinMainCRTStartup_2`, after
/// the function the pieces are of), which says it is a piece, not a
/// function of its own. `parent` is that function's name, when known.
fn chunk_name(name: &str, parent: Option<&str>) -> bool {
    if name.starts_with("sub_") {
        return true;
    }
    if crate::switches::on("KIRE_CHUNK_NAMES_OFF") {
        return false;
    }
    let Some((base, n)) = name.rsplit_once('_') else {
        return false;
    };
    !base.is_empty()
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && parent.is_none_or(|p| p == base)
}

/// The entry of the function `f` is a piece of, when `f` is a chunk (never
/// called, named only by its address, no frame of its own) that the piece
/// before it runs into or jumps to, back to a piece that is no chunk (the
/// function's entry). `None` for a function of its own, or when the piece
/// before doesn't lead to it.
fn chunk_entry(obj: &Obj, ctx: &Ctx, f: u64) -> Option<u64> {
    if !ctx.reroot
        || crate::switches::on("KIRE_BBT_CHUNKS_OFF")
        || !matches!(obj.arch, Arch::X86 | Arch::X86_64)
    {
        return None;
    }
    const MAX_HOPS: usize = 32;
    let use_pieces = !crate::switches::on("KIRE_PIECES_OFF");
    let mut cur = f;
    let mut root = None;
    let mut seen = crate::hmap::HashSet::default();
    seen.insert(cur);
    for _ in 0..MAX_HOPS {
        if use_pieces
            && let Some(&w) = ctx.pieces.get(&cur)
            && w != cur
        {
            if !seen.insert(w) {
                break;
            }
            cur = w;
            root = Some(cur);
            continue;
        }
        let Some(prev) = chunk_prev_entry(obj, ctx, cur, use_pieces) else {
            break;
        };
        if !seen.insert(prev) {
            break;
        }
        cur = prev;
        root = Some(cur);
    }
    root
}

fn chunk_prev_entry(obj: &Obj, ctx: &Ctx, f: u64, use_pieces: bool) -> Option<u64> {
    let called = ctx.called.as_ref()?;
    let is_chunk = |a: u64| -> bool {
        !called(a)
            && (ctx.name_at)(a).is_none_or(|n| chunk_name(&n, None))
            && (ctx.code_from)(a, 16).is_some_and(|h| {
                !sets_up_frame(&h) && !(obj.arch == Arch::X86_64 && saves_registers_x64(&h))
            })
    };
    if !is_chunk(f) {
        return None;
    }
    let bits = if obj.arch == Arch::X86_64 { 64 } else { 32 };
    let mut cur = f;
    for _ in 0..64 {
        let i = ctx.starts.partition_point(|&s| s < cur);
        let prev = *ctx.starts.get(i.checked_sub(1)?)?;
        let len = cur - prev;
        if len == 0 || len > 0x10000 {
            return None;
        }
        let code = (ctx.code_from)(prev, len as usize)?;
        let d = x86::discover(&code, prev, bits, ctx, &[], false);
        let reaches = d.insns.values().any(|ins| {
            let fc = ins.flow_control();
            let falls = matches!(
                fc,
                iced_x86::FlowControl::Next
                    | iced_x86::FlowControl::Call
                    | iced_x86::FlowControl::ConditionalBranch
            ) && ins.next_ip() == cur
                && !(fc == iced_x86::FlowControl::Call && x86::call_noreturn(ins, ctx));
            let jumps = matches!(
                fc,
                iced_x86::FlowControl::ConditionalBranch
                    | iced_x86::FlowControl::UnconditionalBranch
            ) && matches!(
                ins.op0_kind(),
                iced_x86::OpKind::NearBranch64
                    | iced_x86::OpKind::NearBranch32
                    | iced_x86::OpKind::NearBranch16
            ) && ins.near_branch_target() == cur;
            falls || jumps
        });
        if !reaches {
            return None;
        }
        if use_pieces
            && let Some(&w) = ctx.pieces.get(&prev)
            && w != prev
        {
            return Some(prev);
        }
        if !is_chunk(prev) {
            // (Pieces named by hand after their function: after this one.)
            let entry = (ctx.name_at)(prev);
            let mut a = f;
            loop {
                if let Some(n) = (ctx.name_at)(a)
                    && !n.starts_with("sub_")
                    && !chunk_name(&n, entry.as_deref())
                {
                    return None;
                }
                if a == cur {
                    break;
                }
                let i = ctx.starts.partition_point(|&s| s < a);
                a = *ctx.starts.get(i.checked_sub(1)?)?;
            }
            return Some(prev);
        }
        cur = prev;
    }
    None
}

/// The chunks of a basic-block-reordered function (Microsoft's BBT/POGO
/// moves a function's blocks apart, joined by jumps; Office 97 is built
/// this way). A branch target of the code so far that lies outside the
/// function and its parts, is never the target of a direct `call`
/// (`ctx.called`), has only an address for a name (`sub_...`, not a real
/// symbol), and does not set up its own frame is a chunk of this function,
/// not a function it tail-calls. Returns the new chunks (address and
/// code), to add to `parts` and decode again (a chunk may jump to another).
fn bbt_parts(
    ctx: &Ctx,
    start: u64,
    len: u64,
    d: &x86::Decoded,
    parts: &[(u64, Vec<u8>)],
) -> Vec<(u64, Vec<u8>)> {
    if crate::switches::on("KIRE_BBT_CHUNKS_OFF") {
        return Vec::new();
    }
    let Some(called) = ctx.called.as_ref() else {
        return Vec::new();
    };
    let in_part = |a: u64| parts.iter().any(|(s, b)| a >= *s && a < s + b.len() as u64);
    let parent = (ctx.name_at)(start);
    let x64 = d
        .insns
        .values()
        .next()
        .is_some_and(|i| i.code_size() == iced_x86::CodeSize::Code64);
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut seen: std::collections::BTreeSet<u64> = Default::default();
    // A function has only so many chunks; stop well before anything runs
    // away (a mis-measured part reaching across the binary).
    let cap = 128usize;
    // Where the code goes outside the function and its parts: the targets
    // of its branches, and where it runs off the end into the next piece
    // (the finder cut a function where a cold chunk jumps back into it).
    let mut targets: Vec<u64> = Vec::new();
    for ins in d.insns.values() {
        let fc = ins.flow_control();
        let near = matches!(
            ins.op0_kind(),
            iced_x86::OpKind::NearBranch64
                | iced_x86::OpKind::NearBranch32
                | iced_x86::OpKind::NearBranch16
        );
        if near
            && matches!(
                fc,
                iced_x86::FlowControl::ConditionalBranch
                    | iced_x86::FlowControl::UnconditionalBranch
            )
        {
            targets.push(ins.near_branch_target());
        }
        // (Not after a call that doesn't return: `exit` ends the code.)
        if matches!(
            fc,
            iced_x86::FlowControl::Next
                | iced_x86::FlowControl::Call
                | iced_x86::FlowControl::ConditionalBranch
        ) && !(fc == iced_x86::FlowControl::Call && x86::call_noreturn(ins, ctx))
            && ctx.bbt_falls
            && !crate::switches::on("KIRE_BBT_FALLTHROUGH_OFF")
        {
            targets.push(ins.next_ip());
        }
    }
    for t in targets {
        if out.len() >= cap {
            break;
        }
        if (t >= start && t < start + len) || in_part(t) || !seen.insert(t) {
            continue;
        }
        if !(ctx.in_image)(t) || !(ctx.is_code)(t) || called(t) {
            continue;
        }
        // Not a function of its own (a real name means a tail call, not a
        // chunk); an auto name (`sub_...`), no name, or one given after
        // this function (`NAME_2`) is a chunk.
        if (ctx.name_at)(t).is_some_and(|n| !chunk_name(&n, parent.as_deref())) {
            continue;
        }
        let Some(head) = (ctx.code_from)(t, 16) else {
            continue;
        };
        if sets_up_frame(&head) || is_padding(&head) || (x64 && saves_registers_x64(&head)) {
            continue;
        }
        // Its extent: up to the next function start (a chunk runs to the
        // function after it), capped so a mis-measure can't reach far.
        let next = ctx.starts.partition_point(|&s| s <= t);
        let end = ctx.starts.get(next).copied().unwrap_or(t + 0x4000);
        let size = (end - t).min(0x4000);
        if size == 0 {
            continue;
        }
        if let Some(b) = (ctx.code_from)(t, size as usize) {
            // (C that compiles: only a piece that comes back into the
            // function, a cold part; code only jumped to may be a function
            // tail-called, which run inline is no longer the call difftest
            // sees: gcc Lua's `sub_1af30`. Change 598.)
            if ctx.chunks_come_back
                && !crate::switches::on("KIRE_COMPILABLE_ANY_CHUNK")
                && !comes_back(&b, t, x64, start, len)
            {
                continue;
            }
            out.push((t, b));
        }
    }
    out
}

/// Whether the code at `t` (its first instructions, to a return or a
/// jump away) branches back into the function at `start`.
pub fn comes_back(b: &[u8], t: u64, x64: bool, start: u64, len: u64) -> bool {
    let mut dec = iced_x86::Decoder::with_ip(if x64 { 64 } else { 32 }, b, t, iced_x86::DecoderOptions::NONE);
    for _ in 0..256 {
        if !dec.can_decode() {
            break;
        }
        let ins = dec.decode();
        let fc = ins.flow_control();
        if matches!(fc, iced_x86::FlowControl::ConditionalBranch | iced_x86::FlowControl::UnconditionalBranch)
            && matches!(ins.op0_kind(), iced_x86::OpKind::NearBranch64 | iced_x86::OpKind::NearBranch32)
        {
            let to = ins.near_branch_target();
            if to >= start && to < start + len {
                return true;
            }
        }
        if matches!(fc, iced_x86::FlowControl::Return | iced_x86::FlowControl::IndirectBranch | iced_x86::FlowControl::Interrupt)
            || ins.is_invalid()
        {
            break;
        }
        if fc == iced_x86::FlowControl::UnconditionalBranch {
            // (Jumping on within the piece: read on; away: done.)
            let to = ins.near_branch_target();
            if to < t || to >= t + b.len() as u64 {
                break;
            }
        }
    }
    false
}

fn prepare(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<(passes::Func, u32), String> {
    prepare_with(obj, ctx, start, size, false)
}

/// `prepare`; `raw`: keep the checks compilers add (the stack
/// protector's, Go's stack check), for the graph of the machine code.
fn prepare_with(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    raw: bool,
) -> Result<(passes::Func, u32), String> {
    let (bits, conv) = match obj.arch {
        Arch::X86_64 if ctx.go_abi => (64, Conv::GoAmd64),
        Arch::X86_64 => {
            let pe = obj.format_name.starts_with("pe") || obj.format_name.starts_with("pei");
            (64, if pe { Conv::Win64 } else { Conv::SysV })
        }
        Arch::X86 if obj.is_16bit() => (16, Conv::Cdecl32),
        Arch::X86 => (32, Conv::Cdecl32),
        Arch::Aarch64 if ctx.go_abi => (64, Conv::GoArm64),
        Arch::Aarch64 => (64, Conv::Aapcs64),
        Arch::Arm => (32, Conv::Aapcs32),
        Arch::Mips => (32, Conv::O32),
        _ => {
            return Err(format!(
                "decompiling {} code isn't supported yet",
                obj.arch_name
            ));
        }
    };
    let sec = obj
        .sections
        .iter()
        .find(|s| s.code && start >= s.vma && start < s.vma + s.data.len() as u64)
        .ok_or_else(|| format!("{start:#x} is not in a code section"))?;
    let off = (start - sec.vma) as usize;
    let max = if size == 0 { 0x10000 } else { size as usize };
    let code = &sec.data[off..sec.data.len().min(off + max)];
    simplify::FULL.with(|f| f.set((bits / 8) as u8));
    simplify::BIG_ENDIAN.with(|b| {
        b.set(
            obj.file
                .as_ref()
                .is_some_and(|f| !object::Object::is_little_endian(f)),
        )
    });
    let arm = matches!(conv, Conv::Aapcs64 | Conv::GoArm64);
    let arm32 = conv == Conv::Aapcs32;
    let mips = conv == Conv::O32;
    // (32-bit ARM: the state from the symbols; a stripped program's
    // guessed from its code.)
    let arm32_thumb = arm32
        && (ctx.thumb)(start).unwrap_or_else(|| arm32::guess_thumb(code, start));
    simplify::VEC_BASE.with(|v| {
        v.set(if arm {
            arm64::V0
        } else if arm32 {
            arm32::D0
        } else if mips {
            mips::D0
        } else {
            x86::XMM0
        })
    });

    // The unwind data knows where a function ends (sizes from debug
    // information may include its funclets).
    let mut code = code;
    // (And past a size that stops short of it: a Mach-O function's size
    // to its first return, its landing pads after it.)
    if let Some(e) = ctx.eh.find_start(start)
        && e.end > start + code.len() as u64
        && !crate::switches::on("KIRE_EH_END_OFF")
    {
        code = &sec.data[off..sec.data.len().min(off + (e.end - start) as usize)];
    }
    if let Some(e) = ctx.eh.find_start(start)
        && e.end > start
        && ((e.end - start) as usize) < code.len()
    {
        // Parts of it with unwind data of their own right after it (ARM64
        // and x64 fragments; not funclets) are more of it.
        let mut stop = e.end;
        while let Some(n) = ctx
            .eh
            .at_start(stop)
            .iter()
            .find(|x| x.end > x.start && x.parent.is_none())
            && ((n.end - start) as usize) <= code.len()
        {
            stop = n.end;
        }
        // Up to its first funclet; with none in its size, all of it (x64
        // fragments with chained unwind data, not listed here: the rest
        // after a save shrink-wrapped into the middle).
        let end = start + code.len() as u64;
        let funclet = ctx
            .eh
            .children(start)
            .into_iter()
            .filter(|x| x.start >= e.end && x.start < end)
            .map(|x| x.start)
            .min();
        if let Some(f) = funclet {
            stop = stop.max(e.end).min(f);
            code = &code[..(stop.max(e.end) - start) as usize];
        } else if !ctx.eh.starts_in(stop, end).is_empty() {
            code = &code[..(stop - start) as usize];
        }
    }
    // Landing pads and handlers in the function: entries of their own.
    let end = start + code.len() as u64;
    let names = |a: u64| (ctx.name_at)(a);
    let entries = ctx.eh.entries(start, end, &names);
    // Where the function goes on after a catch, when the tables say
    // (FuncInfo4): reached from the runtime, with the stack as at the
    // protected code (the establisher frame).
    let resumes: Vec<(u64, u64)> = ctx
        .eh
        .at_start(start)
        .iter()
        .flat_map(|e| e.regions.iter())
        .flat_map(|r| {
            r.actions.iter().flat_map(move |a| match a {
                crate::eh::Action::Catch { conts, .. } => {
                    conts.iter().map(|&c| (c, r.begin)).collect::<Vec<_>>()
                }
                _ => Vec::new(),
            })
        })
        .chain(fh3_resumes(obj, ctx, start, end))
        .filter(|&(c, _)| c > start && c < end)
        .collect();
    // (32-bit MSVC: catch and `__except` blocks run with the stack the
    // prologue left, which it keeps for them.)
    let (entries, resumes) = match eh32(obj, ctx, start).and_then(|_| eh32_saved_sp(obj, start)) {
        Some(sp) => (
            entries
                .into_iter()
                .map(|(a, n, _)| (a, n, sp))
                .collect::<Vec<_>>(),
            resumes
                .into_iter()
                .map(|(a, _)| (a, sp))
                .collect::<Vec<_>>(),
        ),
        None => (entries, resumes),
    };
    let roots: Vec<u64> = entries
        .iter()
        .map(|e| e.0)
        .chain(resumes.iter().map(|r| r.0))
        .collect();
    let pad_regs = match conv {
        Conv::SysV => " (rax: the exception, edx: the selector)",
        Conv::Aapcs64 | Conv::GoArm64 => " (x0: the exception, w1: the selector)",
        _ => "",
    };
    let fill = size != 0;
    // Instruction starts, to place protected ranges on instructions.
    let starts: Vec<u64>;
    let notes: Vec<String>;
    let jump_tables: Vec<(u64, TableSize, usize)>;
    let mut blocks = if mips {
        let Some(info) = ctx.mips.as_deref() else {
            return Err("a MIPS program whose ISA level isn't decoded".into());
        };
        let d = mips::discover(code, start, ctx, info, &roots);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        mips::lift(&d, ctx, info, start)
    } else if arm32 {
        // (Not filling in what nothing reaches: in 32-bit ARM code that
        // is mostly literal pools, data.)
        let d = arm32::discover(code, start, arm32_thumb, ctx, &roots, false);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        arm32::lift(&d, ctx)
    } else if arm {
        let d = arm64::discover(code, start, ctx, &roots, fill);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        arm64::lift(&d, ctx)
    } else {
        let mut d = x86::discover(code, start, bits, ctx, &roots, fill);
        // GCC's `f.cold`: the rarely taken paths of f, jumped to and back
        // from; part of it, not a function it calls. And a
        // basic-block-reordered function's other chunks (Office 97 built
        // with BBT/POGO): jumped to, never called, part of the same frame.
        let mut parts = cold_parts(ctx, start, code.len() as u64, &d);
        if !parts.is_empty() {
            d = x86::discover_with(code, start, bits, ctx, &roots, fill, &parts);
        }
        loop {
            let more = bbt_parts(ctx, start, code.len() as u64, &d, &parts);
            if more.is_empty() {
                break;
            }
            parts.extend(more);
            d = x86::discover_with(code, start, bits, ctx, &roots, fill, &parts);
        }
        // (A catch's continuation in the middle of code already read: a
        // block starts there.)
        for &(c, _) in &resumes {
            if d.insns.contains_key(&c) {
                d.leaders.insert(c);
            }
        }
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        // Bytes that aren't code (encrypted, data), or more code than one
        // function is worth: said so, not a long wait for C of no use —
        // unless `start` is a VM-protected entry stub whose inline bytecode
        // after `call vm_enter` was misread as junk instructions.
        let junk = x86::not_worth_it(&d);
        let vm_entry = !raw && vmir::starts_with_vmp_entry(obj, start);
        if let Some(ref why) = junk
            && (raw || (d.insns.len() > 256 && !vm_entry))
        {
            return Err(why.clone());
        }
        starts = d.insns.keys().copied().collect();
        let mut n = table_notes(&d.sizes);
        if x86::has_dynamic_probes(&d) {
            n.push(
                "stack clash protection's probes of memory taken at run time left out: added by the compiler"
                    .into(),
            );
        }
        let mut lifted_blocks = x86::lift(&d, bits, conv, ctx).0;
        let mut devirt = false;
        if !raw
            && vmir::is_vm_candidate(obj, start, &lifted_blocks)
            && let Some((vm_blocks, vm_note)) = vmir::try_lift_vm(obj, ctx, start, bits, conv)
        {
            n.push(vm_note);
            lifted_blocks = vm_blocks;
            devirt = true;
        }
        if !devirt && let Some(why) = junk {
            return Err(why);
        }
        notes = n;
        jump_tables = table_list(&d.sizes);
        lifted_blocks
    };
    // (The dispatch's target: x64 rax, ARM64 x15; 32-bit x86 has none.)
    let target_reg = if mips || arm32 {
        None
    } else if arm {
        Some(15)
    } else {
        (bits == 64).then_some(x86::RAX)
    };
    guard_calls(&mut blocks, ctx.guard_ptrs, target_reg);
    // MSVC's tables start a range after the call's first byte (they
    // look up return addresses): the instruction it starts in.
    let snap = |a: u64| -> u64 {
        let i = starts.partition_point(|&s| s <= a);
        i.checked_sub(1).map(|i| starts[i]).unwrap_or(a)
    };
    let (_, arg_regs) = call_regs(conv);
    let preserved: Vec<u8> = match conv {
        Conv::SysV => vec![x86::RBX, x86::RBP, 12, 13, 14, 15],
        // (And xmm6-xmm15, saved 16 bytes at a time: what a callee does
        // with them doesn't change them for its callers, `math_atan`'s
        // first number kept in xmm6 across `luaL_optnumber`.)
        Conv::Win64 => [x86::RBX, x86::RBP, x86::RSI, x86::RDI, 12, 13, 14, 15]
            .into_iter()
            .chain((6..16).map(|i| x86::XMM0 + i))
            .collect(),
        Conv::Cdecl32 => vec![x86::RBX, x86::RBP, x86::RSI, x86::RDI],
        // The frame pointer, the goroutine (r14) and the GOT (r15).
        Conv::GoAmd64 => vec![x86::RBP, 14, 15],
        // x19..x28, the frame pointer and the link register (saved by the
        // prologue), and d8-d15 (the same on ARM64: `math_atan`'s first
        // number in d8 across `luaL_optnumber`).
        Conv::Aapcs64 => (19..=30).chain((8..16).map(|i| arm64::V0 + i)).collect(),
        // x28 (g), x29 (fp), x30 (lr).
        Conv::GoArm64 => vec![28, 29, 30],
        // r4-r11 and lr (saved by the prologue), d8-d15 and the singles
        // in them.
        Conv::Aapcs32 => (4..=11)
            .chain([arm32::LR])
            .chain((8..16).map(|i| arm32::D0 + i))
            .chain((16..32).map(|i| arm32::S0 + i))
            .collect(),
        // s0-s7, fp, ra (saved by the prologue), $gp, and $f20-$f31.
        Conv::O32 => (16..=23)
            .chain([mips::GP, mips::FP, mips::RA])
            .chain((20..32).map(|i| mips::F0 + i))
            .chain((10..16).map(|i| mips::D0 + i))
            .collect(),
    };
    let mut f = passes::Func {
        blocks,
        conv,
        sp: if arm {
            arm64::SP
        } else if arm32 {
            arm32::SP
        } else if mips {
            mips::SP
        } else {
            x86::RSP
        },
        // (32-bit ARM: r11 in ARM state, r7 in Thumb.)
        fp: Some(if arm {
            arm64::FP
        } else if arm32 {
            if arm32_thumb { 7 } else { 11 }
        } else if mips {
            mips::FP
        } else {
            x86::RBP
        }),
        full: (bits / 8) as u8,
        preserved,
        arg_regs: arg_regs
            .iter()
            .filter_map(|l| match l {
                ir::Loc::Reg(r) => Some(*r),
                _ => None,
            })
            .collect(),
        ret_regs: if arm {
            (0, Some(arm64::V0))
        } else if arm32 {
            (0, Some(arm32::D0))
        } else if mips {
            (2, Some(mips::D0))
        } else {
            (
                x86::RAX,
                Some(if bits == 32 { x86::FPU0 } else { x86::XMM0 }),
            )
        },
        params: Vec::new(),
        returns: None,
        returns2: None,
        saved: Vec::new(),
        frame: 0,
        escaped: Default::default(),
        slot_webs: Default::default(),
        values_apart: false,
        gives_nothing: false,
        sparse: Default::default(),
        debug_names: Default::default(),
        shared_objects: Default::default(),
        vcall_pops: Default::default(),
        float_slots: Default::default(),
        notes,
        jump_tables,
        entry_notes: entries
            .iter()
            .map(|(a, n, _)| {
                let regs = if n.starts_with("landing pad") {
                    pad_regs
                } else {
                    ""
                };
                (*a, format!("{n}{regs}"))
            })
            .collect(),
        tries: Vec::new(),
        try_regions: Vec::new(),
        filters: Default::default(),
        held_pads: Vec::new(),
        eh32_sp_slot: eh32(obj, ctx, start).map(|e| {
            if e.scheme == crate::eh::Scheme::Seh {
                -0x1c
            } else {
                -0x14
            }
        }),
        fp_offset: None,
        struct_args: Default::default(),
        args_end: Default::default(),
        passed: Default::default(),
        stack_structs: Default::default(),
        decoded: Vec::new(),
        folded_away: Default::default(),
        entry_seeds: entries
            .iter()
            .map(|(a, _, p)| (*a, *p))
            .chain(resumes.iter().copied())
            .collect(),
        frame_shared: false,
        low_sp: None,
        max_args: matches!(conv, Conv::GoAmd64 | Conv::GoArm64)
            .then(|| ctx.go_args.get(&start).map(|a| (*a / 8) as usize))
            .flatten(),
        min_args: None,
        variadic: false,
        proto: ctx.protos.borrow().get(&start).cloned().or_else(|| {
            // (The EABI's float conversions in the program: as they are
            // called, `long long __floatdidf(long long)`.)
            let n = (ctx.name_at)(start).filter(|_| ctx.arm32)?;
            if !proto::base_abi_on_arm(&n) || crate::switches::on("KIRE_ARM_BASE_ABI_BITS_OFF") {
                return None;
            }
            proto::arm_base_abi_proto(&n)
        })
        .map(|p| if ctx.compilable.get() || p.result_place(conv).is_some() { p.result_said(conv) } else { p }),
        param_decls: Vec::new(),
        this_param: false,
        named_params: Vec::new(),
        caller_names: Vec::new(),
        ret_decl: None,
        vars: HashMap::default(),
        big_endian: obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f)),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
    };
    if f.proto
        .as_ref()
        .is_some_and(|p| p.locals.iter().any(|l| l.from_fp))
    {
        f.fp_offset = crate::eh::frame_pointer_offset(obj, start);
    }
    // MSVC's protected ranges (each with what happens there, the inner
    // try blocks' clauses first), for `try_blocks`.
    let mut msvc_regions: Vec<(u64, u64, Vec<crate::eh::Action>)> = Vec::new();
    for e in ctx.eh.for_function(start, end) {
        if e.start != start {
            // Funclets after the function: their own.
        } else if let Some(p) = e.parent {
            f.notes.push(format!(
                "funclet of {}{}",
                names(p).unwrap_or_else(|| format!("{p:#x}")),
                e.role
                    .as_ref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ));
        }
        if e.start == start
            && let Some(h) = &e.handler_name
        {
            f.notes
                .push(format!("exception handler {h}: {}", e.scheme.describe()));
        }
        if e.start == start
            && matches!(
                e.scheme,
                crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Cxx4 | crate::eh::Scheme::Seh
            )
            && !e.regions.is_empty()
            // (32-bit's handlers are the function's own code.)
            && eh32(obj, ctx, start).is_none()
        {
            f.frame_shared = true;
            f.notes
                .push("funclets use this frame: stack variables are kept in memory".into());
        }
        for r in &e.regions {
            if r.begin >= start && r.begin < end {
                f.tries.push((
                    snap(r.begin),
                    r.end,
                    crate::eh::grouped_text(&r.actions, &names),
                ));
                use crate::eh::Action;
                // (GCC's and Clang's: catch clauses sharing one landing pad
                // in the function, each chosen by its selector value.)
                let sel_reg = match conv {
                    Conv::SysV => Some(x86::RDX),
                    Conv::Aapcs64 => Some(1u8),
                    _ => None,
                };
                if e.scheme == crate::eh::Scheme::Itanium
                    && !crate::switches::on("KIRE_TRY_PADS_OFF")
                    && !crate::switches::on("KIRE_CLEANUP_LINES_OFF")
                    && let Some(Action::Cleanup { target }) = r.actions.first()
                    && r.actions
                        .iter()
                        .all(|a| matches!(a, Action::Cleanup { .. }))
                    && *target > start
                    && *target < end
                {
                    f.try_regions.push(passes::TryRegion {
                        begin: snap(r.begin),
                        end: r.end,
                        seh: false,
                        clauses: vec![("cleanup".into(), *target)],
                        objs: vec![None],
                        pad: None,
                        level: 0,
                    });
                    continue;
                }
                if e.scheme == crate::eh::Scheme::Itanium
                    && !crate::switches::on("KIRE_TRY_PADS_OFF")
                    && let Some(reg) = sel_reg
                    && let Some(groups) = pad_groups(&e.regions, r, start, end, &names)
                {
                    if groups.is_empty()
                        && let Some(a) =
                            r.actions.iter().find(|a| matches!(a, Action::Catch { .. }))
                    {
                        f.held_pads.push((snap(r.begin), r.end, a.target()));
                    }
                    for (level, group) in groups.into_iter().enumerate() {
                        f.try_regions.push(passes::TryRegion {
                            begin: snap(r.begin),
                            end: r.end,
                            seh: false,
                            clauses: group
                                .iter()
                                .map(|a| (a.describe(&names), a.target()))
                                .collect(),
                            objs: vec![None; group.len()],
                            level,
                            pad: Some((
                                reg,
                                group
                                    .iter()
                                    .map(|a| match a {
                                        Action::Catch {
                                            selector: Some(s), ..
                                        } => *s,
                                        _ => 0,
                                    })
                                    .collect(),
                            )),
                        });
                    }
                    continue;
                }
                if e.scheme != crate::eh::Scheme::Itanium {
                    // (C++'s ranges end a byte past a call's return
                    // address, to keep the return address in the call's
                    // state: the instruction there is the code after.)
                    let end =
                        if matches!(e.scheme, crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Cxx4)
                            && r.end > r.begin + 1
                            && starts.binary_search(&(r.end - 1)).is_ok()
                            && !crate::switches::on("KIRE_TRY_END_AS_IS")
                        {
                            r.end - 1
                        } else {
                            r.end
                        };
                    msvc_regions.push((snap(r.begin), end, r.actions.clone()));
                }
            }
        }
    }
    if !raw && !ctx.compilable.get() && !crate::switches::on("KIRE_FILTERS_BY_NAME") {
        except_filters(&mut f, &msvc_regions);
    }
    // (A catch funclet's own ranges are those of the try blocks around
    // the one it catches for: where the flattened lists split.)
    let enclosing: Vec<Vec<crate::eh::Action>> = ctx
        .eh
        .iter()
        .filter(|e| e.parent == Some(start))
        .flat_map(|e| e.regions.iter().map(|r| r.actions.clone()))
        .collect();
    try_blocks(
        &mut f,
        &msvc_regions,
        &enclosing,
        funclet_frame(obj, ctx, start).or_else(|| eh32(obj, ctx, start).map(|_| -4)),
        &names,
        eh32(obj, ctx, start).is_some(),
    );
    arm64_funclet_frame(obj, ctx, start, &mut f);
    if matches!(conv, Conv::GoAmd64 | Conv::GoArm64) && !raw {
        go_stack_check(&mut f, ctx);
        go_wrapper_prologue(&mut f);
        go_write_barrier(&mut f, ctx);
        go_zero_xmm15(&mut f);
    }
    f.link();
    // A loop that starts with the function's first instruction (clang's
    // `while (n->state != 2) { ...; n = n->up; }`, no prologue before it;
    // GCC has its `endbr64`): a block of its own before it, which nothing
    // comes back to. What the function is given was taken for the loop's
    // value all along, `n = n->up` lost, and the way in with it. Change
    // 1021, `KIRE_ENTRY_IN_LOOP`.
    if !raw && f.blocks.first().is_some_and(|b| !b.preds.is_empty()) && !crate::switches::on("KIRE_ENTRY_IN_LOOP") {
        let to = f.blocks[0].start;
        let own = (1..).map(|k| to.wrapping_sub(k)).find(|a| f.index_of(*a).is_none()).unwrap_or(to);
        f.blocks.insert(
            0,
            ir::Block {
                start: own,
                stmts: vec![ir::Stmt::new(ir::StmtKind::Jump(to), to)],
                succs: Vec::new(),
                preds: Vec::new(),
            },
        );
        f.link();
    }
    // Calls and tail jumps to jump thunks: to where they lead.
    if !ctx.own_stubs.is_empty() {
        for st in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let ir::StmtKind::Call { callee: ir::Callee::Addr(t), .. } = &mut st.kind
                && let Some(to) = ctx.own_stubs.get(t)
            {
                *t = *to;
            }
        }
    }
    if !arm {
        for b in &mut f.blocks {
            for st in &mut b.stmts {
                if let ir::StmtKind::Call { callee, .. } = &mut st.kind
                    && let ir::Callee::Addr(t) = callee
                {
                    *callee = x86::follow_thunks(ctx, *t, bits);
                }
            }
        }
    }
    if !raw {
        mingw_main_call(&mut f, ctx);
    }
    if !raw && stack_checks(&mut f, ctx) {
        f.link();
    }
    Ok((f, bits))
}

/// With the stack checks left out (`stack_checks`): the canary or cookie
/// the prologue stores in a stack slot nothing reads any more (`var_30 =
/// __readfsqword(40)`, `var_4 = __security_cookie ^ &var_78`).
/// Is `dest` (a parameter, or a local) where the prototype says data
/// other than characters is: a pointer to `int`, a local `double`?
fn typed_other(f: &passes::Func) -> impl Fn(&ir::Expr) -> bool + use<> {
    let chars = |t: &proto::CType| {
        let t = t
            .text
            .trim_start_matches("const ")
            .trim_start_matches("unsigned ");
        let t = t.trim_start_matches("signed ");
        [
            "char", "int8_t", "uint8_t", "wchar_t", "char16_t", "char32_t", "void", "BYTE", "WCHAR",
        ]
        .iter()
        .any(|c| t == *c || t.starts_with(&format!("{c}[")) || t.starts_with(&format!("{c} [")))
    };
    let params: Vec<bool> = f
        .proto
        .as_ref()
        .map(|p| {
            p.params
                .iter()
                .map(|q| {
                    q.ty.pointee
                        .as_deref()
                        .is_some_and(|t| !chars(t) && t.kind != proto::TKind::Aggregate)
                })
                .collect()
        })
        .unwrap_or_default();
    let locals: Vec<(i64, u32, bool)> = f
        .proto
        .as_ref()
        .map(|p| {
            p.locals
                .iter()
                .filter(|l| !l.after_prologue)
                .map(|l| {
                    let elem = l.ty.pointee.as_deref().unwrap_or(&l.ty);
                    (
                        l.offset,
                        l.ty.size,
                        !chars(elem) && elem.kind != proto::TKind::Aggregate,
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    move |e: &ir::Expr| {
        let base = match e {
            ir::Expr::Bin(ir::BinOp::Add, b, _, _) => &**b,
            b => b,
        };
        match base {
            ir::Expr::Param(i, _) => params.get(*i as usize).copied().unwrap_or(false),
            ir::Expr::StackAddr(o) => locals
                .iter()
                .any(|&(lo, size, other)| other && lo <= *o && *o < lo + size.max(1) as i64),
            _ => false,
        }
    }
}

/// Reads of constants the compiler keeps in read-only data, nameless
/// (a float's constant pool, a vbtable): their values. A float read gives
/// the float; other reads the bits, which the types then show. Named data,
/// strings, import slots and pointers stay reads.
fn constant_reads(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::Expr;
    let mut changed = false;
    let big = f.big_endian;
    let f_full = f.full;
    let value = |g: u64, w: u8, fl: bool| -> Option<Expr> {
        // (A GOT slot of the program's own data: the address it holds, so a
        // sum with it is one with the array, `(char*)gains + row * 8`, not
        // `row * 8 + gains`, eight rows in C. Change 1008,
        // `KIRE_OWN_DATA_SLOT_READ`.)
        if !fl
            && w == f_full
            && (ctx.slot_data)(g)
            && let Some(&t) = ctx.relocated.get(&g)
            && !crate::switches::on("KIRE_OWN_DATA_SLOT_READ")
        {
            return Some(Expr::Global(t));
        }
        // (32-bit ARM: a float loaded from a literal pool inside a
        // function's code, `vldr d6, [pc, #60]`, is the constant it holds,
        // whatever its value; read relative to the function's own symbol,
        // `*(double*)((char*)&sqlite3VdbeIntValue + 120)`, the recompiled
        // copy read its own code's bytes. Change 611,
        // `KIRE_A32_POOL_FLOATS_OFF`.)
        // (AArch64 too: MSVC keeps its constants after a function's code,
        // `ldr d0, [pc, #80]`, ARM64 Lua's `luaopen_coroutine` read
        // `*(double*)((char*)&luaopen_coroutine + 80)` for 504.0; a 4-byte
        // number as well, never an address there. Change 954,
        // `KIRE_A64_POOL_CONSTS_OFF`.)
        let a64 = !ctx.x86
            && !ctx.arm32
            && ctx.mips.is_none()
            && !crate::switches::on("KIRE_A64_POOL_CONSTS_OFF");
        // (32-bit ARM: a word of one too, a `double` stored by its halves,
        // `add r2, pc, #240; ldm r2, {r2, r3}; strd r2, r3, [r4, #40]`,
        // SQLite's `pragmaVtabBestIndex`. Change 1046,
        // `KIRE_A32_POOL_WORDS_OFF`.)
        let a32 = ctx.arm32 && !crate::switches::on("KIRE_A32_POOL_WORDS_OFF");
        if (fl && (w == 4 || w == 8) || w == 8 || (a64 || a32) && w == 4)
            && (ctx.arm32 || a64)
            && (ctx.inside)(g).is_some()
            && (ctx.name_at)(g).is_none()
            && !crate::switches::on("KIRE_A32_POOL_FLOATS_OFF")
            && g.is_multiple_of(4)
            && let Some(bytes) = (ctx.code_from)(g, w as usize)
            && bytes.len() >= w as usize
        {
            let v = if big {
                bytes[..w as usize].iter().fold(0u64, |v, b| v << 8 | *b as u64)
            } else {
                bytes[..w as usize].iter().rev().fold(0u64, |v, b| v << 8 | *b as u64)
            };
            // (And a 64-bit number, `ldrd` from the pool: computeYMD's
            // divisor. On AArch64 not one that is an address in the
            // binary: a pointer, which the loader moves.)
            if !fl {
                if (a64 && w == 8 || a32 && w == 4)
                    && ((ctx.code_from)(v, 1).is_some() || (ctx.inside)(v).is_some() || (ctx.rodata)(v, 1).is_some())
                {
                    return None;
                }
                return Some(Expr::Const(v, w));
            }
            let x = if w == 8 { f64::from_bits(v) } else { f32::from_bits(v as u32) as f64 };
            // (An infinity too, `HUGE_VAL` in Lua's `luaopen_math`; not a
            // NaN, whose bits the C wouldn't keep.)
            if !x.is_nan() {
                return Some(Expr::FConst(x, w));
            }
        }
        if (ctx.slot_name)(g).is_some()
            || (ctx.name_at)(g).is_some()
            || (ctx.inside)(g).is_some()
            || (!fl && (ctx.string_at)(g).is_some())
        {
            return None;
        }
        // (A `long double`: the number where a `double` is exactly it; the
        // printer writes the others.)
        if fl && w == simplify::X87_W {
            let bytes = (ctx.rodata)(g, 10)?;
            return simplify::long_value(&bytes).map(|x| Expr::FConst(x, w));
        }
        let v = (ctx.constant)(g, w)?;
        // Read into a float register: the float when it is a plausible one
        // (data is copied through those registers too: the bits then).
        if fl && v == 0 {
            return Some(Expr::FConst(0.0, w));
        }
        // (And a whole number too big for that test whose low half is all
        // zero bits, ±2^63 or 2^53 as a conversion's bounds: Lua's
        // `luaV_flttointns`, `comisd xmm0, [-9.2233720368547758e18]`
        // had compared a double with the integer 0xc3e0000000000000.
        // Change 482, `KIRE_WIDE_FLOAT_CONST_OFF`.)
        let wide = |v: u64| {
            let x = f64::from_bits(v);
            w == 8
                && x.is_finite()
                && x.fract() == 0.0
                && x.abs() >= 1e12
                && x.abs() <= 1.9e19
                && v & 0xffff_ffff == 0
                && !crate::switches::on("KIRE_WIDE_FLOAT_CONST_OFF")
        };
        Some(match ir::plain_float(v, w) {
            Some(x) if fl => Expr::FConst(x, w),
            _ if fl && wide(v) => Expr::FConst(f64::from_bits(v), w),
            _ => Expr::Const(v, w),
        })
    };
    let thread_block =
        ctx.pe && !ctx.x86 && !ctx.arm32 && ctx.mips.is_none() && !crate::switches::on("KIRE_X18_A_VARIABLE");
    for s in f.all_stmts_mut() {
        s.map_exprs(&mut |e| {
            e.map(&mut |x| match x {
                // (Windows on ARM64 keeps the thread's block in x18: a word
                // of it, by MSVC's intrinsic, as x86-64's `gs:` is; it was
                // read through a variable nothing sets, `x18 = 0;
                // *(int64_t*)(x18 + 8)`, MSVC's
                // `__scrt_acquire_startup_lock`. Change 1047,
                // `KIRE_X18_A_VARIABLE`.)
                Expr::Load(a, w @ (1 | 2 | 4 | 8), false)
                    if thread_block && let Some(at) = arm64::teb_offset(&a) =>
                {
                    changed = true;
                    let size = match w {
                        1 => "byte",
                        2 => "word",
                        4 => "dword",
                        _ => "qword",
                    };
                    Expr::Call(Box::new(ir::Callee::Named(format!("__readx18{size}"))), vec![Expr::c(at, 4)])
                }
                Expr::Load(a, w, fl) => match *a {
                    Expr::Global(g) if let Some(v) = value(g, w, fl) => {
                        changed = true;
                        v
                    }
                    // (MIPS: an address made by `lui` and `addiu` in
                    // different blocks, a number until propagated.)
                    Expr::Const(g, _)
                        if ctx.mips.is_some()
                            && (ctx.in_image)(g)
                            && let Some(v) = value(g, w, fl) =>
                    {
                        changed = true;
                        v
                    }
                    a => Expr::Load(Box::new(a), w, fl),
                },
                // (A pool's float taken apart as integers, its halves
                // moved to core registers, `(int32_t)(x >> 32)`: its bits,
                // not the double; SQLite's `strftimeFunc` on 32-bit ARM had
                // `59.999 >> 32`. Change 614.)
                Expr::Bin(op, a, b, w)
                    if ctx.arm32
                        && !matches!(op, ir::BinOp::FAdd | ir::BinOp::FSub | ir::BinOp::FMul | ir::BinOp::FDiv)
                        && matches!((&*a, &*b), (Expr::FConst(..), _) | (_, Expr::FConst(..))) =>
                {
                    let bits = |e: Expr| match e {
                        Expr::FConst(x, 8) => Expr::Const(x.to_bits(), 8),
                        Expr::FConst(x, 4) => Expr::Const((x as f32).to_bits() as u64, 4),
                        e => e,
                    };
                    Expr::Bin(op, Box::new(bits(*a)), Box::new(bits(*b)), w)
                }
                Expr::Trunc(a, w) if ctx.arm32 && matches!(*a, Expr::FConst(_, 8)) => {
                    let Expr::FConst(x, _) = *a else { unreachable!() };
                    Expr::Const(x.to_bits() & ((1u64 << (8 * w as u32).min(63)) - 1), w)
                }
                x => x,
            })
        });
    }
    changed
}

/// Stack slots marked as holding a float when the code was first read,
/// whose float writes and reads later passes folded away, leaving only an
/// integer register written there: not floats. (AArch64 Lua's
/// `luaV_execute` piece: `var_70 = d0`, a spill, gone once `frint` is
/// translated, and the pointer the slot then held declared `double`; C
/// can't cast that to a pointer. Change 489,
/// `KIRE_FLOAT_SLOT_RECHECK_OFF`.)
fn recheck_float_slots(f: &mut passes::Func) {
    use ir::{Expr, Loc, StmtKind};
    if f.float_slots.is_empty() || crate::switches::on("KIRE_FLOAT_SLOT_RECHECK_OFF") {
        return;
    }
    let vec_base = simplify::VEC_BASE.with(|v| v.get());
    let mut floaty: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut int: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    for s in f.blocks.iter().flat_map(|b| b.stmts.iter()) {
        if let StmtKind::Assign(Loc::Stack(o, _), v) | StmtKind::Store(Expr::StackAddr(o), v, _) = &s.kind {
            if matches!(v, Expr::Loc(l) if l.reg_base().is_some_and(|r| r < vec_base)) {
                int.insert(*o);
            } else if !matches!(v, Expr::Const(..)) {
                floaty.insert(*o);
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Load(a, _, true) = x
                    && let Expr::StackAddr(o) = **a
                {
                    floaty.insert(o);
                }
            });
        }
    }
    f.float_slots.retain(|o| floaty.contains(o) || !int.contains(o));
}

fn drop_canary(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Expr, Loc, StmtKind};
    // (Without the check, MSVC's cookie alone: a function that never
    // returns (ends in `ExitProcess`) keeps the prologue's store, `var_28 =
    // g_1400143c8 ^ &var_b08` in t64.exe's `sub_140001728`, which nothing
    // reads; only that exact form, its slot neither read nor its address
    // taken. Change 646, `KIRE_LONE_COOKIE_KEEP`.)
    let checked = f.notes.iter().any(|n| n.contains("added by the compiler"));
    if !checked && (crate::switches::on("KIRE_LONE_COOKIE_KEEP") || f.conv != Conv::Win64 && f.conv != Conv::Cdecl32) {
        return false;
    }
    let msvc_cookie = |e: &Expr| {
        matches!(e, Expr::Bin(ir::BinOp::Xor, a, b, _)
            if matches!(&**a, Expr::Load(g, _, _) if matches!(**g, Expr::Global(_) | Expr::Const(..)))
                && matches!(**b, Expr::StackAddr(_)))
    };
    let guard = |e: &Expr| -> bool {
        let mut hit = false;
        e.walk(&mut |x| match x {
            Expr::Call(c, _) if matches!(&**c, ir::Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")) => hit = true,
            Expr::Load(a, _, _) => {
                if let Expr::Global(g) | Expr::Const(g, _) = **a
                    && (ctx.name_at)(g)
                        .or_else(|| (ctx.slot_name)(g))
                        .is_some_and(|n| n.contains("stack_chk_guard") || n.contains("security_cookie"))
                {
                    hit = true;
                }
            }
            _ => {}
        });
        // MSVC's cookie: a global xor'ed with the stack pointer.
        if let Expr::Bin(ir::BinOp::Xor, a, b, _) = e
            && matches!(**a, Expr::Load(..))
            && matches!(**b, Expr::StackAddr(_))
        {
            hit = true;
        }
        hit
    };
    // The stack slots something reads.
    let mut read: crate::hmap::HashSet<i64> = Default::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for u in s.uses() {
                if let Loc::Stack(o, _) = u {
                    read.insert(o);
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, _, _) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        read.insert(o);
                    }
                });
            }
        }
    }
    // (The slots whose address is taken other than as a store's target.)
    let mut addressed: crate::hmap::HashSet<i64> = Default::default();
    for b in &f.blocks {
        for s in &b.stmts {
            let target = match &s.kind {
                StmtKind::Store(Expr::StackAddr(o), _, _) => Some(*o),
                _ => None,
            };
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x
                        && Some(*o) != target
                    {
                        addressed.insert(*o);
                    }
                });
            }
        }
    }
    let mut changed = false;
    for b in &mut f.blocks {
        // Track registers holding a cookie expression (`eax = __security_cookie ^ &var_4`)
        // when MSVC stores the same register into two `/GS` + EH3 cookie slots
        // (`var_18 = eax; var_30 = eax;`) so propagation didn't inline it.
        let mut cookie_regs: crate::hmap::HashSet<u8> = Default::default();
        let mut guard_ptr_regs: crate::hmap::HashSet<u8> = Default::default();
        for s in &mut b.stmts {
            let is_cookie_val = |e: &Expr, regs: &crate::hmap::HashSet<u8>, ptr_regs: &crate::hmap::HashSet<u8>| -> bool {
                (guard(e) && (checked || msvc_cookie(e)))
                    || matches!(e, Expr::Loc(Loc::Reg(r)) if regs.contains(r))
                    || (checked && matches!(
                        e,
                        Expr::Load(a, _, _) if matches!(
                            &**a,
                            Expr::Loc(Loc::Reg(r)) if ptr_regs.contains(r)
                        ) || matches!(
                            &**a,
                            Expr::Load(g, _, _) if matches!(&**g, Expr::Global(_) | Expr::Const(..))
                        )
                    ))
            };
            match &s.kind {
                StmtKind::Assign(Loc::Reg(r), e) if guard(e) && (checked || msvc_cookie(e)) => {
                    cookie_regs.insert(*r);
                    guard_ptr_regs.remove(r);
                    continue;
                }
                StmtKind::Assign(Loc::Reg(r), Expr::Load(a, _, _))
                    if checked && matches!(**a, Expr::Global(_) | Expr::Const(..)) =>
                {
                    guard_ptr_regs.insert(*r);
                    cookie_regs.remove(r);
                    continue;
                }
                StmtKind::Assign(Loc::Reg(r), _) => {
                    cookie_regs.remove(r);
                    guard_ptr_regs.remove(r);
                    continue;
                }
                _ => {}
            }
            let o = match &s.kind {
                StmtKind::Assign(Loc::Stack(o, _), e) if is_cookie_val(e, &cookie_regs, &guard_ptr_regs) => *o,
                StmtKind::Store(Expr::StackAddr(o), e, _) if is_cookie_val(e, &cookie_regs, &guard_ptr_regs) => *o,
                _ => continue,
            };
            if !read.contains(&o) && (checked || !addressed.contains(&o)) {
                s.kind = StmtKind::Nop;
                changed = true;
            }
        }
    }
    changed
}

/// GCC for Windows (MinGW, Cygwin) calls `__main` first in every `main` it
/// compiles, to run the constructors: not in the source, and compiled
/// again it would be there twice. Left out (the header says so). Change
/// 970, `KIRE_MINGW_MAIN_KEPT`.
fn mingw_main_call(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    if !ctx.pe || crate::switches::on("KIRE_MINGW_MAIN_KEPT") {
        return;
    }
    // (32-bit x86's names have one more underscore.)
    let extra = if f.full == 4 && ctx.x86 { "_" } else { "" };
    let Some(first) = f.blocks.first_mut() else { return };
    if (ctx.name_at)(first.start).as_deref() != Some(&format!("{extra}main")) {
        return;
    }
    let runs_them = |c: &Callee| {
        let n = match c {
            Callee::Named(n) => Some(n.clone()),
            Callee::Addr(t) => (ctx.name_at)(*t),
            Callee::Ptr(_) => None,
        };
        n.as_deref() == Some(&format!("{extra}__main"))
    };
    let mut hit = false;
    for s in &mut first.stmts {
        if let StmtKind::Call { callee, tail: false, .. } = &s.kind
            && runs_them(callee)
        {
            s.kind = StmtKind::Nop;
            hit = true;
        }
    }
    if hit {
        f.notes.push("the call of __main (it runs the constructors) left out: added by the compiler".into());
    }
}

/// Is this (the start of a function's code) the report of a smashed stack:
/// `__fastfail` (`int 0x29`) and the status `overrun`, before its first
/// `ret`, `jmp` or `int3`? What lies after belongs to the next function:
/// MSVC x86's `__security_check_cookie` has `__report_gsfailure` after it,
/// and each branch to an epilogue calling it had been left out as a check
/// (SDL3's `_qsort` lost `if (num >= 2)` and the loop's end, `if (--stkptr
/// < 0) return`). Change 967.
fn reports_overrun(code: &[u8], bits: u8, overrun: [u8; 4]) -> bool {
    use iced_x86::{Code, Decoder, DecoderOptions, FlowControl};
    let mut d = Decoder::new(u32::from(bits), code, DecoderOptions::NONE);
    let (mut fast, mut status) = (false, false);
    while d.can_decode() {
        let at = d.position();
        let ins = d.decode();
        if ins.is_invalid()
            || ins.code() == Code::Int3
            || matches!(ins.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch)
        {
            break;
        }
        let own = &code[at..d.position()];
        fast |= own == [0xcd, 0x29];
        status |= own.windows(4).any(|w| w == overrun);
    }
    fast && status
}

/// The call of `fmod` gcc adds after working the remainder out itself, for
/// `errno` alone: its result isn't used. The remainder is written as
/// `fmod` (`x86::remainder_loops`), which sets it. True when one was left
/// out. Change 976.
fn errno_calls(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, Expr, StmtKind};
    let mut worked_out = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| {
                worked_out |= matches!(x, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "fmod"));
            });
        }
    }
    if !worked_out {
        return false;
    }
    let mut hit = false;
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        if let StmtKind::Call { callee, ret: None, tail: false, .. } = &s.kind {
            let name = match callee {
                Callee::Named(n) => Some(n.clone()),
                Callee::Addr(t) => (ctx.name_at)(*t),
                Callee::Ptr(_) => None,
            };
            if name.is_some_and(|n| n.split('@').next() == Some("fmod")) {
                s.kind = StmtKind::Nop;
                hit = true;
            }
        }
    }
    hit
}

/// Whether what `f` was taken to return is what a stack check left (and not
/// a floating point number, which has a register of its own).
fn left_nothing(f: &passes::Func) -> bool {
    f.gives_nothing && f.returns.is_none_or(|(l, _)| l == ir::Loc::Reg(f.ret_regs.0))
}

/// Whether a return of `f` comes right after a check of the stack
/// protector's (`fails`: the blocks it reports in) that leaves the guard,
/// its address or the canary in the result register: `mov rax, [rsp+8];
/// sub rax, fs:0x28; jne`, AArch64's `adrp x0; ldr x0`. A compiler does so
/// only where nothing is returned, and takes another register else. Change
/// 1016, `KIRE_CHECK_LEAVES_NOTHING_OFF`.
fn left_by_check(f: &passes::Func, fails: &[u64], guard: &dyn Fn(&ir::Expr) -> bool) -> bool {
    use ir::StmtKind;
    let ret = ir::Loc::Reg(f.ret_regs.0);
    // (The register's last value in a block is the check's:
    // Some(false) another, None not set there.)
    let last = |b: &ir::Block| {
        let mut known: Vec<(ir::Loc, ir::Expr)> = Vec::new();
        let mut found = None;
        for s in &b.stmts {
            if let StmtKind::Assign(l @ ir::Loc::Reg(_), e) = &s.kind {
                let mut v = e.clone();
                for (k, x) in &known {
                    v = v.subst(*k, x);
                }
                let v = simplify::simplify(v);
                known.retain(|(k, _)| k != l);
                if *l == ret {
                    found = Some(guard(e) || guard(&v));
                }
                // (A small one: the guard is a load and a compare. The
                // rounds of a hash in one block, each made of those before,
                // doubled it at every step: Redis's `add` took all memory.
                // Change 1038.)
                if !v.larger_than(64) {
                    known.push((*l, v));
                }
            } else {
                let defs = s.defs();
                if defs.contains(&ret) {
                    found = Some(false);
                }
                known.retain(|(k, _)| !defs.contains(k));
            }
        }
        found
    };
    f.blocks.iter().any(|b| {
        matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_)))
            && last(b).is_none()
            && f.blocks.iter().any(|p| {
                matches!(p.stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(_, t, e))
                    if *t == b.start && fails.contains(e) || *e == b.start && fails.contains(t))
                    && last(p) == Some(true)
            })
    })
}

/// What a stack protector's check that passes says of the flags, for the
/// instructions before its branch that run by the same flags (32-bit ARM's
/// `eors r2, r3, r2; movweq r1, #...; bne fail`): they run. Left as they
/// were, `luaE_setdebt(g, -2000)` in Lua's `luaC_step` was `debt = (var_28 ^
/// __stack_chk_guard) == 0 ? -2000 : debt`. Change 1025.
fn flags_of_passed_checks(f: &mut passes::Func, fails: &[u64]) {
    use ir::{Expr, Loc, StmtKind};
    let of_flags = |e: &Expr| match e {
        Expr::Cond(c, x) if **x == Expr::Loc(Loc::Flags) => Some(*c),
        _ => None,
    };
    let sets = |b: &ir::Block| b.stmts.iter().any(|s| s.defs().contains(&Loc::Flags));
    // The condition that holds where each block starts.
    let mut known: crate::hmap::HashMap<u64, ir::Cc> = Default::default();
    let mut seen: crate::hmap::HashSet<usize> = Default::default();
    loop {
        let mut more = Vec::new();
        for (i, b) in f.blocks.iter().enumerate() {
            let Some(last) = b.stmts.last() else { continue };
            let (holds, to) = match &last.kind {
                StmtKind::Branch(c, t, e) => {
                    let Some(c) = of_flags(c) else { continue };
                    if fails.contains(t) {
                        (c.negate(), None)
                    } else if fails.contains(e) {
                        (c, None)
                    } else {
                        let (Some(a), Some(b)) = (known.get(t), known.get(e)) else { continue };
                        if a != b {
                            continue;
                        }
                        if c == *a {
                            (c, Some(*t))
                        } else if c.negate() == *a {
                            (*a, Some(*e))
                        } else {
                            continue;
                        }
                    }
                }
                StmtKind::Jump(t) if let Some(k) = known.get(t) => (*k, None),
                _ => continue,
            };
            let open = !sets(b) && !known.contains_key(&b.start);
            if open || to.is_some() || !seen.contains(&i) {
                seen.insert(i);
                more.push((i, holds, to, open));
            }
        }
        if more.is_empty() {
            break;
        }
        for (i, holds, to, open) in more {
            let b = &mut f.blocks[i];
            if open {
                known.insert(b.start, holds);
            }
            if let (Some(t), Some(s)) = (to, b.stmts.last_mut()) {
                s.kind = StmtKind::Jump(t);
            }
            // The values chosen by them, after they were set.
            let from = b.stmts.iter().rposition(|s| s.defs().contains(&Loc::Flags)).map_or(0, |i| i + 1);
            for s in &mut b.stmts[from..] {
                if !matches!(s.kind, StmtKind::Assign(..) | StmtKind::Store(..)) {
                    continue;
                }
                s.map_exprs(&mut |e| match e {
                    Expr::Select(c, a, b) => match of_flags(&c) {
                        Some(c) if c == holds => *a,
                        Some(c) if c.negate() == holds => *b,
                        _ => Expr::Select(c, a, b),
                    },
                    e => e,
                });
            }
        }
    }
}

/// The checks compilers add against stack overflows, which the source
/// doesn't have: the stack protector's (`if (canary != fs:0x28)
/// __stack_chk_fail();`, GCC and Clang) and MSVC's /GS
/// (`__security_check_cookie(cookie ^ rsp)`). Left out (the header says
/// so); the canary's load then goes as unused. True when something was.
fn stack_checks(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, StmtKind};
    let name = |c: &Callee| -> Option<String> {
        match c {
            Callee::Named(n) => Some(n.clone()),
            Callee::Addr(t) => (ctx.name_at)(*t),
            Callee::Ptr(_) => None,
        }
    };
    let is = |c: &Callee, what: &str| {
        name(c).is_some_and(|n| {
            n.trim_start_matches('_')
                .trim_end_matches("@plt")
                .starts_with(what)
        })
    };
    // Stripped statically-linked MinGW `libssp` `__stack_chk_fail` (or MSVC
    // `__report_gsfailure`): invokes `__fastfail` (`int 0x29`) and terminates
    // with `STATUS_STACK_BUFFER_OVERRUN` (`0xc0000409`).
    let overrun_bytes = consts::value_on("STATUS_STACK_BUFFER_OVERRUN", consts::Platform::Windows)
        .map(|v| (v as u32).to_le_bytes());
    let is_stripped_ssp_fail = |c: &Callee| -> bool {
        let Callee::Addr(t) = c else { return false };
        let Some(overrun) = overrun_bytes else {
            return false;
        };
        if !ctx.pe {
            return false;
        }
        let Some(bytes) = (ctx.code_from)(*t, 96) else {
            return false;
        };
        reports_overrun(&bytes, f.full * 8, overrun)
    };
    // Blocks that only report a smashed stack.
    let fails: Vec<u64> = f
        .blocks
        .iter()
        .filter(|b| {
            b.stmts.iter().any(|s| {
                matches!(
                    &s.kind,
                    StmtKind::Call { callee, .. }
                        // (32-bit x86 position-independent code's goes
                        // through one of its own. Change 1053.)
                        if is(callee, "stack_chk_fail") || is(callee, "stack_chk_fail_local") || is_stripped_ssp_fail(callee)
                )
            })
        })
        .map(|b| b.start)
        .collect();
    // (And those that only save registers and go on there: AArch64's GCC
    // shares one call among the function's ends, `stp x21, x22, [sp, #80]`
    // before it where they weren't saved yet; left, it ran on out of the
    // function. Change 1016, `KIRE_STACK_CHECK_SAVES_KEPT`.)
    let mut fails = fails;
    let sp = if ctx.x86 { x86::RSP } else { arm64::SP };
    while !fails.is_empty() && !crate::switches::on("KIRE_STACK_CHECK_SAVES_KEPT") {
        let more: Vec<u64> = f
            .blocks
            .iter()
            .filter(|b| b.start != f.blocks[0].start && !fails.contains(&b.start))
            .filter(|b| {
                b.stmts.split_last().is_some_and(|(last, rest)| {
                    matches!(&last.kind, StmtKind::Jump(t) if fails.contains(t))
                        && rest.iter().all(|s| {
                            match &s.kind {
                                StmtKind::Store(at, ir::Expr::Loc(ir::Loc::Reg(_)), _) => {
                                    let mut read = Vec::new();
                                    at.reads(&mut read);
                                    !read.is_empty() && read.iter().all(|l| *l == ir::Loc::Reg(sp))
                                }
                                StmtKind::Nop => true,
                                _ => false,
                            }
                        })
                })
            })
            .map(|b| b.start)
            .collect();
        if more.is_empty() {
            break;
        }
        fails.extend(more);
    }
    let mut canary = false;
    // (In the block that made the check, a register given the guard's
    // address or value, `x0 = &__stack_chk_guard` (AArch64: `adrp; ldr`),
    // read by nothing but the check: gone too, so it isn't taken for the
    // result (`__kernel_standard_l` returned `&__stack_chk_guard`). Change
    // 626, `KIRE_GUARD_REG_DEAD_OFF`.)
    let guard_named = |g: u64| {
        (ctx.name_at)(g)
            .or_else(|| (ctx.slot_name)(g))
            .or_else(|| (ctx.inside)(g).filter(|x| x.1 == 0).map(|x| x.0))
            .is_some_and(|n| n.contains("stack_chk_guard"))
    };
    let reads_guard = |e: &ir::Expr| {
        let mut hit = false;
        e.walk(&mut |x| match x {
            ir::Expr::Global(g) | ir::Expr::Const(g, _) if guard_named(*g) => hit = true,
            ir::Expr::Load(a, _, _) => {
                // (Or the GOT slot holding its address, relocated.)
                if let ir::Expr::Global(g) | ir::Expr::Const(g, _) = **a
                    && (guard_named(g) || (ctx.constant)(g, ctx.ptr as u8).is_some_and(guard_named))
                {
                    hit = true;
                }
            }
            _ => {}
        });
        hit
    };
    if !fails.is_empty() && !crate::switches::on("KIRE_CHECK_LEAVES_NOTHING_OFF") {
        f.gives_nothing = left_by_check(f, &fails, &|e| {
            let mut hit = reads_guard(e);
            // (x86's: `sub rax, fs:0x28`.)
            e.walk(&mut |x| {
                hit |= matches!(x, ir::Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")));
            });
            hit
        });
    }
    if !fails.is_empty() && !crate::switches::on("KIRE_CHECK_FLAGS_KNOWN_OFF") {
        flags_of_passed_checks(f, &fails);
    }
    let guard_regs = !crate::switches::on("KIRE_GUARD_REG_DEAD_OFF");
    // (The loads through such a register, the guard's value read for the
    // check or for the prologue's copy, `ldr x1, [x2]`: given its address
    // in its place, not left reading what the register held before: a
    // prologue's guard register dropped had made AArch64 Lua's
    // `luaL_loadstring` store `*(int64_t*)x2` with x2 = 0; and a check's
    // `ldr x1, [x0]` left reading what a call before it returned, callers
    // were taken to read results their callees don't give: `lua_load`
    // returned a pair, void `luaK_indexed`, `luaK_posfix` and `luaH_newkey`
    // a leftover x0. Change 628, `KIRE_GUARD_LOADS_SUBST_OFF`.)
    let guard_subst = guard_regs && !crate::switches::on("KIRE_GUARD_LOADS_SUBST_OFF");
    if !fails.is_empty() {
        for b in &mut f.blocks {
            if let Some(s) = b.stmts.last_mut()
                && let StmtKind::Branch(_, t, e) = &s.kind
            {
                let other = if fails.contains(t) {
                    Some(*e)
                } else if fails.contains(e) {
                    Some(*t)
                } else {
                    None
                };
                if let Some(o) = other {
                    s.kind = StmtKind::Jump(o);
                    canary = true;
                    if guard_regs {
                        // (Register values within the block, put in: the
                        // guard's address is built in two steps, `x0 =
                        // 0x9f000; x0 = *(x0 + 0xfe0)`.)
                        let n = b.stmts.len();
                        let mut known: crate::hmap::HashMap<ir::Loc, ir::Expr> = Default::default();
                        let mut drop: Vec<usize> = Vec::new();
                        let mut substs: Vec<(usize, ir::Loc, ir::Expr)> = Vec::new();
                        for i in 0..n {
                            let st = &b.stmts[i];
                            if let ir::StmtKind::Assign(ir::Loc::Reg(r), e) = &st.kind {
                                let r = ir::Loc::Reg(*r);
                                let mut v = e.clone();
                                let mut read = Vec::new();
                                e.reads(&mut read);
                                for (l, x) in &known {
                                    if read.contains(l) {
                                        v = v.subst(*l, x);
                                    }
                                }
                                let v = simplify::simplify(v);
                                if reads_guard(&v) || reads_guard(e) {
                                    // (Read after only by loads through it,
                                    // the check's, until it is set again.)
                                    let mut only_check = true;
                                    for s2 in &b.stmts[i + 1..] {
                                        let reads = s2.uses().contains(&r);
                                        let load = matches!(&s2.kind,
                                            ir::StmtKind::Assign(ir::Loc::Reg(_), ir::Expr::Load(..)));
                                        if reads && !load {
                                            only_check = false;
                                            break;
                                        }
                                        if s2.defs().contains(&r) {
                                            break;
                                        }
                                    }
                                    if only_check {
                                        drop.push(i);
                                        let mut vr = Vec::new();
                                        v.reads(&mut vr);
                                        if guard_subst && vr.is_empty() {
                                            substs.push((i, r, v.clone()));
                                        }
                                        // (And the steps before that only
                                        // built it.)
                                        for j in (0..i).rev() {
                                            let sj = &b.stmts[j];
                                            if sj.defs().contains(&r) {
                                                if matches!(sj.kind, ir::StmtKind::Assign(..))
                                                    && !b.stmts[j + 1..i].iter().any(|x| x.uses().contains(&r))
                                                {
                                                    drop.push(j);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                                // (Only addresses and constants kept: a
                                // value built of others would grow round
                                // after round in a long block.)
                                if matches!(v, ir::Expr::Global(_) | ir::Expr::Const(..)) {
                                    known.insert(r, v);
                                } else {
                                    known.remove(&r);
                                }
                            } else {
                                for d in st.defs() {
                                    known.remove(&d);
                                }
                            }
                        }
                        for (i, r, v) in substs {
                            for k in i + 1..n {
                                let st = &mut b.stmts[k];
                                let reads = st.uses().contains(&r);
                                let defs = st.defs().contains(&r);
                                if reads && let StmtKind::Assign(ir::Loc::Reg(_), e @ ir::Expr::Load(..)) = &mut st.kind {
                                    *e = simplify::simplify(e.clone().subst(r, &v));
                                }
                                if defs {
                                    break;
                                }
                            }
                        }
                        for i in drop {
                            b.stmts[i].kind = StmtKind::Nop;
                        }
                    }
                }
            }
        }
        if canary {
            f.blocks.retain(|b| !fails.contains(&b.start));
            // (What still ran into one, after a call that doesn't return:
            // `__throw_bad_array_new_length()` just before it.)
            if !crate::switches::on("KIRE_STACK_CHECK_SAVES_KEPT") {
                for b in &mut f.blocks {
                    if let Some(s) = b.stmts.last_mut()
                        && matches!(&s.kind, StmtKind::Jump(t) if fails.contains(t))
                    {
                        s.kind = StmtKind::NoReturn;
                    }
                }
            }
            f.notes.push(
                "the stack protector's check (__stack_chk_fail) left out: added by the compiler"
                    .into(),
            );
        }
    }
    // MSVC's /GS on ARM64: `__security_push_cookie` and
    // `__security_pop_cookie` around the body (by name, or by their code:
    // `sub sp, sp, #16; adrp x17; ldr x17; sub x17, sp, x17; str x17,
    // [sp, #8]` and `adrp x17; ldr x16, [sp, #8]; ldr x17; sub x16, sp,
    // x16`).
    let arm_cookie = |c: &Callee| -> bool {
        if is(c, "security_push_cookie") || is(c, "security_pop_cookie") {
            return true;
        }
        let Callee::Addr(t) = c else { return false };
        let Some(b) = (ctx.code_from)(*t, 16) else {
            return false;
        };
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        b.len() >= 16
            && ((w(0) == 0xd10043ff && w(12) == 0xcb3163f1)
                || (w(4) == 0xf94007f0 && w(12) == 0xcb3063f0))
    };
    // MSVC's /GS: the cookie checked before returning.
    let mut cookie = false;
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if f.conv == Conv::Aapcs64
                && let StmtKind::Call {
                    callee,
                    tail: false,
                    ..
                } = &s.kind
                && arm_cookie(callee)
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
            // (ARM64's stack probe before a big frame, `mov x15, #N; bl
            // __chkstk`: the compiler adds it, as for x64 in x86.rs.
            // Since change 427, with `KIRE_MSVC_HELPERS_OFF`: kept.)
            if f.conv == Conv::Aapcs64
                && let StmtKind::Call {
                    callee,
                    tail: false,
                    ..
                } = &s.kind
                && is(callee, "chkstk")
                && !crate::switches::on("KIRE_MSVC_HELPERS_OFF")
            {
                s.kind = StmtKind::Nop;
            }
            if let StmtKind::Call {
                callee,
                tail: false,
                ..
            } = &s.kind
                && is(callee, "security_check_cookie")
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
            // x86: `@__security_check_cookie@4`.
            if let StmtKind::Call {
                callee,
                tail: false,
                ..
            } = &s.kind
                && name(callee).is_some_and(|n| n.contains("__security_check_cookie"))
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
        }
    }
    if cookie {
        f.notes.push(
            "the /GS security cookie's check (__security_check_cookie) left out: added by the compiler"
                .into(),
        );
    }
    canary || cookie
}

/// The note on a 32-bit frame helper (`x86::is_frame_helper`), which
/// `export-c --asm` and `recompile --objects` look for.
pub(crate) const FRAME_HELPER_NOTE: &str = "a helper rewriting its caller's frame (C can't): kept as assembly with --asm";

/// The note on a function using AVX's 256-bit vectors, which the C here
/// holds as 16 bytes (`_mm256_add_epi32` of `__m128`s: neither compiles
/// nor computes the upper half); `export-c --asm` and `recompile
/// --objects` keep it as assembly. Change 673, `KIRE_AVX256_IN_C`.
pub(crate) const AVX256_NOTE: &str = "AVX's 256-bit vectors (C here holds 16 bytes): kept as assembly with --asm";

/// The note on a function of the binary named as a compiler built-in
/// (MSVC ARM64's out-of-line `_InterlockedIncrement`, `_InterlockedAdd`),
/// which a C unit can't define ("definition of builtin function"):
/// kept as assembly with `--asm`. Change 682, `KIRE_BUILTIN_BODIES_IN_C`.
pub(crate) const BUILTIN_BODY_NOTE: &str = "a compiler built-in's own code (C can't define it): kept as assembly with --asm";

/// A name the compilers know as an interlocked built-in
/// (`_InterlockedIncrement`, `_InterlockedCompareExchange64_acq`), not
/// MSVC ARM64's own helpers around them (`_InterlockedExchange_acq_Function`,
/// `_InterlockedDetectSupport`), whose C compiles and agrees.
fn builtin_interlocked(n: &str) -> bool {
    let Some(mut b) = n.strip_prefix("_Interlocked") else {
        return false;
    };
    for s in ["_acq", "_rel", "_nf"] {
        b = b.strip_suffix(s).unwrap_or(b);
    }
    for s in ["64", "16", "8"] {
        b = b.strip_suffix(s).unwrap_or(b);
    }
    matches!(
        b,
        "Increment" | "Decrement" | "Add" | "Exchange" | "ExchangeAdd" | "CompareExchange"
            | "CompareExchangePointer" | "ExchangePointer" | "Or" | "And" | "Xor"
    )
}

/// Does a function's C say it is kept as assembly with `--asm`?
pub(crate) fn kept_as_asm_note(text: &str) -> bool {
    text.contains(FRAME_HELPER_NOTE) || text.contains(AVX256_NOTE) || text.contains(BUILTIN_BODY_NOTE)
}

/// The function as the passes leave it, ready to be structured and
/// printed.
pub(crate) fn final_ir(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
) -> Result<(passes::Func, u32), String> {
    let (mut f, bits) = prepare(obj, ctx, start, size)?;
    // A helper that rewrites its caller's frame: said so, for `export-c
    // --asm` to keep it as assembly (change 495, `KIRE_ASM_KEPT_OFF`).
    if ctx.compilable.get() && ctx.x86 && !crate::switches::on("KIRE_ASM_KEPT_OFF") && x86::is_frame_helper(ctx, start) {
        f.notes.push(FRAME_HELPER_NOTE.into());
    }
    if ctx.compilable.get()
        && ctx.x86
        && !crate::switches::on("KIRE_AVX256_IN_C")
        && f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            s.exprs().iter().any(|e| {
                let mut hit = false;
                e.walk(&mut |x| {
                    hit |= matches!(x, ir::Expr::Call(c, _) if matches!(&**c, ir::Callee::Named(n) if n.starts_with("_mm256_")));
                });
                hit
            })
        })
    {
        f.notes.push(AVX256_NOTE.into());
    }
    if ctx.compilable.get()
        && ctx.pe
        && !crate::switches::on("KIRE_BUILTIN_BODIES_IN_C")
        && (ctx.name_at)(start).is_some_and(|n| builtin_interlocked(&n))
    {
        f.notes.push(BUILTIN_BODY_NOTE.into());
    }
    // Passed as a callback: the prototype its type gives.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start).cloned()
        && let Some(cb) = k.callback.clone()
        && let Some(p) = callback_proto(ctx, &cb, (f.conv != Conv::Cdecl32).then_some(k.args))
    {
        f.notes.push(format!("passed as a callback: {}", cb.text));
        f.proto = Some(p);
    }
    // One that ends by jumping on to a function giving nothing gives
    // nothing itself, whatever its debug information says: a clone of GCC's
    // that dropped a result nobody read (`vector::emplace_back.isra.0`,
    // which had returned 0 there). Change 1016, `KIRE_CLONE_RESULTS_KEPT`.
    if let Some(p) = &f.proto
        && !p.ret.is_void()
        && p.ret.kind != proto::TKind::Aggregate
        && f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, ir::StmtKind::Call { callee: c @ ir::Callee::Addr(a), tail: true, .. }
                if !ctx.known_noreturn(*a) && ctx.callee_proto(c).is_some_and(|q| q.ret.is_void()))
        })
        && !crate::switches::on("KIRE_CLONE_RESULTS_KEPT")
    {
        let mut p = p.clone();
        p.ret = proto::CType::void();
        f.proto = Some(p);
    }
    let debug = crate::switches::on("KIRE_DECOMPILE_DEBUG");
    let dump = |f: &passes::Func, what: &str| {
        if debug {
            eprintln!("== {what}");
            for (i, b) in f.blocks.iter().enumerate() {
                eprintln!("block {i} {:#x} succs {:?}", b.start, b.succs);
                for s in &b.stmts {
                    eprintln!("    {:x?} {:?}", s.addrs, s.kind);
                }
            }
        }
    };
    dump(&f, "lifted");
    if unflatten::unflatten(&mut f) {
        dump(&f, "unflattened");
    }
    stack_struct_args(&mut f, ctx);
    f.values_apart = true;
    passes::unset_halves(&mut f);
    passes::stack(&mut f);
    passes::split_stack_arg_copies(&mut f);
    dump(&f, "stack");
    constant_reads(&mut f, ctx);
    f.simplify_all();
    // (As when it is summarized.)
    if implied::implied_branches_memo(&mut f, start, &ctx.implied) {
        dump(&f, "implied branches");
    }
    passes::resolve_register_callees(&mut f, &|e| code_value(ctx, e));
    passes::fold_slot_callees(&mut f);
    // (PE, and MIPS through its GOT: ELF and Mach-O call imports through
    // their stubs elsewhere. AArch64: the globals given a function looked
    // up by name, loaded into a register and called through it.)
    if ctx.pe || ctx.mips.is_some() {
        if ctx.pe && f.conv == Conv::Aapcs64 {
            passes::import_slot_loads(&mut f, &|g| (ctx.slot_name)(g));
        }
        passes::import_reg_callees(&mut f, &|g| (ctx.slot_name)(g));
    } else if f.conv == Conv::Aapcs64 && !ctx.looked_up.is_empty() {
        passes::import_reg_callees(&mut f, &|g| ctx.looked_up.get(&g).cloned());
    }
    // What the functions it calls take and change (compilers that know
    // their callees keep values in registers the ABI says a call changes).
    let summary = |t: u64| -> Option<passes::Summary> {
        if t == start {
            // A recursive call: what the whole-program analysis found.
            return ctx.known_ref().get(&t).cloned();
        }
        cached_summary(obj, ctx, t, 0)
    };
    ctx.vcalls.borrow_mut().clear();
    let vcalls = virtuals::virtual_calls(&mut f, ctx);
    *ctx.vcalls.borrow_mut() = vcalls;
    virtuals::compared_callees(&mut f, ctx);
    library_calls(&mut f, ctx);
    passes::call_args(
        &mut f,
        &summary,
        &|c| ctx.callee_proto(c),
        &|c| ctx.via(c),
        &|a| (ctx.string_at)(a).filter(|x| !x.1).map(|x| x.0),
    );
    passes::narrow_call_args(&mut f, &summary, &|c| ctx.callee_proto(c), &|c| ctx.via(c));
    passes::unread_args(&mut f, &summary, &|c| ctx.via(c));
    passes::choices_branched_on(&mut f);
    passes::struct_results(&mut f, &|c| ctx.callee_proto(c));
    passes::kept_lanes(&mut f);
    passes::div32_helpers(&mut f, &|c| match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => ctx.via(c).and_then(|t| (ctx.name_at)(t)),
    });
    passes::pair_results(&mut f, &|c| ctx.callee_proto(c));
    passes::helper_operators(&mut f, &|c| match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => ctx.via(c).and_then(|t| (ctx.name_at)(t)),
    });
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    // `main` found from the start-up without being passed as a callback
    // (Borland's, from its module table): C's prototype, with as many
    // parameters as it reads.
    if f.proto.is_none()
        && !crate::switches::on("KIRE_MAIN_PROTO_OFF")
        && (ctx.name_at)(start).as_deref() == Some("main")
    {
        let env = ctx.types.borrow().clone();
        if let Ok((_, mut p)) = ctypes::parse_prototype(
            "int main(int argc, char **argv, char **envp)",
            ctx.abi,
            &env,
        ) {
            // (As many as it reads: the parameters without a prototype.)
            let mut probe = f.clone();
            passes::params(&mut probe);
            p.params.truncate(probe.params.len());
            // (One that ends in `exit` and returns nothing: `void`.)
            if ctx.known_ref().get(&start).is_some_and(|k| k.ret.is_none()) {
                p.ret = proto::CType::void();
            }
            p.source = "main";
            f.proto = Some(p);
        }
    }
    // Jumping on through a pointer with what came in, taking fewer than
    // its code reads, as its callers pass (the analysis's
    // `passed_on_less`): its own parameters as many.
    if f.proto.is_none()
        && !crate::switches::on("KIRE_PASSED_ON_LESS_OFF")
        && let Some(k) = ctx.known_ref().get(&start).map(|k| k.args)
        && k >= 1
        && (passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
            || (!crate::switches::on("KIRE_PASSED_ON_CALL_OFF")
                && passes::calls_through_pointer(&f, &|c| {
                    ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
                })))
    {
        f.max_args = Some(f.max_args.map_or(k, |m| m.min(k)));
    }
    // Taking more than its code reads, as its summary says (the ones its
    // code doesn't read, `unread`: what its callers or the calls through
    // the fields it is stored in pass; `analysis::passed_on`,
    // `Recovered::callback_args`): its own parameters as many. (A
    // project keeps the summary but not `passed_on`.) Change 632,
    // `KIRE_UNREAD_ARGS_OWN_OFF`.
    if f.proto.is_none()
        && !f.variadic
        && !crate::switches::on("KIRE_UNREAD_ARGS_OWN_OFF")
        && let Some(k) = ctx.known_ref().get(&start).filter(|k| !k.unread.is_empty()).map(|k| k.args)
        && !passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
    {
        f.min_args = Some(f.min_args.map_or(k, |m| m.max(k)));
    }
    // Taking more than its code reads, as nine in ten of its calls set
    // (the analysis's `passed_on`, for one not jumping on through a
    // pointer): its own parameters as many.
    if f.proto.is_none()
        && !f.variadic
        && let Some(&n) = ctx.passed_on.read().unwrap_or_else(|e| e.into_inner()).get(&start)
        && ctx.known_ref().get(&start).is_some_and(|k| k.args >= n)
        && !passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
    {
        f.min_args = Some(n);
    }
    // 64-bit parameters in pairs of registers, and a struct returned
    // through memory the caller gives, as the analysis found.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
    {
        f.pairs64 = k.pairs64.clone();
        f.pad = k.pad;
        f.ret_mem = k.ret_mem;
    }
    passes::params(&mut f);
    // (What a call through a pointer would pass that nothing sets.)
    passes::drop_unset_ptr_args(&mut f);
    // A prototype given by hand that takes nothing in ecx, for a function
    // that reads ecx before setting it (a method: `this`): said, as the
    // fix is in the prototype (`__thiscall`).
    if bits == 32
        && let Some(p) = f.proto.as_ref()
        && matches!(p.source, "user" | "declared")
        && p.reg_args == 0
        && !f.blocks.is_empty()
        && split::live_in(&f, ir::Loc::Reg(1)).first() == Some(&true)
    {
        f.notes.push(
            "ecx is read before it is set, and the prototype given passes nothing in it: if this is a method (`this` in ecx), declare it __thiscall".into(),
        );
    }
    // Parameter types the whole-program analysis inferred.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
        // (Or more, for one taking fewer than its code reads, as its
        // callers pass: the first ones.)
        && (k.param_types.len() == f.params.len()
            || (k.param_types.len() > f.params.len() && f.max_args == Some(f.params.len()))
            // (Or fewer, for one taking more than its code reads, as its
            // summary's `unread` says (change 632's own parameters): the
            // ones after, unread, untyped. Before, all the types were
            // dropped: BusyBox's `zbc_num_sub(BcNum*, BcNum*, BcNum*,
            // size_t)` all `int64_t`, difftest's runs fault on both
            // sides. `KIRE_UNREAD_ARGS_TYPES_OFF`.)
            || (k.param_types.len() < f.params.len()
                && !crate::switches::on("KIRE_UNREAD_ARGS_TYPES_OFF")
                && (k.param_types.len()..f.params.len()).all(|i| k.unread.contains(&(i as u8)))))
        && k.param_types.iter().take(f.params.len()).any(Option::is_some)
    {
        f.param_decls = (0..f.params.len())
            .map(|i| k.param_types.get(i).cloned().flatten().map(|t| (format!("a{}", i + 1), t)))
            .collect();
        f.ret_decl = k.ret_type.clone();
        f.notes.push("parameter types inferred".into());
    } else if f.proto.is_none()
        && let Some(t) = ctx.known_ref().get(&start).and_then(|k| k.ret_type.clone())
    {
        // (A result type without parameter types: from its callers.)
        f.ret_decl = Some(t);
    }
    // What the analysis found it returns, where what it tail-calls doesn't
    // say (a call through a pointer).
    let own_ret = ctx
        .known_ref()
        .get(&start)
        .and_then(|k| k.ret)
        .filter(|_| f.proto.is_none());
    passes::returns_with_image(&mut f, &*ctx.in_image, &|c| {
        let given = match c {
            ir::Callee::Addr(t) if *t == start => None,
            ir::Callee::Addr(t) if ctx.known_ref().contains_key(t) => {
                let k = ctx.known_ref().get(t)?.clone();
                k.ret.map(|r| (r, ret_width(ctx, c, &k)))
            }
            ir::Callee::Ptr(_)
                if ctx
                    .via(c)
                    .is_some_and(|t| t != start && ctx.known_ref().contains_key(&t)) =>
            {
                let t = ctx.via(c)?;
                let k = ctx.known_ref().get(&t)?.clone();
                k.ret.map(|r| (r, ret_width(ctx, &ir::Callee::Addr(t), &k)))
            }
            c => gives_by_proto(obj, ctx, c),
        };
        given.or(own_ret.map(|r| (r, 8)))
    }, &|c| void_by_proto(ctx, c));
    if f.proto.is_some() {
        // The prototype knows.
        passes::proto_returns(&mut f);
    } else if left_nothing(&f) || for_the_unwinder(obj, ctx, start) || ctx.known_ref().get(&start).is_some_and(|k| k.ret.is_none()) {
        // (Or the stack protector's check left its own in the register.)
        // The whole-program analysis found that no caller reads a result.
        passes::make_void(&mut f);
    } else if ctx
        .known_ref()
        .get(&start)
        .is_some_and(|k| k.ret2.is_some())
    {
        // ... or that callers read a second one.
        passes::second_return(&mut f);
    } else if passes::pair_by_code(&f, &|c| ctx.callee_proto(c).is_some_and(|p| proto::Proto::pair64(f.conv, &p.ret)))
        || go_pair_by_code(obj, &f, ctx)
    {
        // ... or the code gives back a pair (32-bit ARM, MIPS, Go).
        passes::second_return(&mut f);
    }
    // Only 32 bits of what it returns mean something (its callers read
    // no more, `test eax, eax`): it returns an `int`.
    if f.proto.is_none()
        && ctx.known_ref().get(&start).and_then(|k| k.ret_bits) == Some(32)
        && !crate::switches::on("KIRE_RET_INT_OFF")
        && let Some((l, w)) = f.returns
        && l == ir::Loc::Reg(f.ret_regs.0)
        && w > 4
        && f.returns2.is_none()
    {
        f.returns = Some((l, 4));
        f.ret_decl = Some(proto::base_type("int32_t", ctx.ptr));
    }
    // Only a byte of what it returns means something (`setne bl; mov eax,
    // ebx`): it returns a byte.
    if f.proto.is_none()
        && ctx.known_ref().get(&start).and_then(|k| k.ret_bits) == Some(8)
        && let Some((l, w)) = f.returns
        && w > 1
        && f.returns2.is_none()
    {
        f.returns = Some((l, 1));
        f.ret_decl = Some(proto::base_type("uint8_t", ctx.ptr));
    }
    // What it returns decided: partial writes that keep bits nothing reads,
    // again (a `void` function's eax).
    if f.proto.is_some() || ctx.known_ref().get(&start).is_some() {
        passes::dead_kept_bits_decided(&mut f);
    }
    // The one way out copied onto each jump to it.
    passes::copy_value_returns(&mut f);
    // Registers saved around calls and loaded back: kept instead.
    passes::spills(&mut f);
    passes::propagate(&mut f);
    if drop_canary(&mut f, ctx) | constant_reads(&mut f, ctx) | errno_calls(&mut f, ctx) {
        passes::propagate(&mut f);
    }
    if ssa::stack_elements(&mut f) {
        passes::propagate(&mut f);
    }
    // The standard library's code put inline: the readable view has it as
    // the source does.
    if ctx.printing.get() && !ctx.compilable.get() && inlined::as_source(&mut f, ctx) {
        passes::propagate(&mut f);
        if inlined::joined(&mut f, ctx) {
            passes::propagate(&mut f);
            inlined::joined(&mut f, ctx);
        }
    }
    // Strings built by stores: the call they stand for (what fed the
    // stores goes with them).
    let typed = typed_other(&f);
    let strings = built::rewrite(&mut f.blocks, ctx, f.full, &typed);
    if !strings.is_empty() {
        passes::propagate(&mut f);
    }
    passes::narrow_params(&mut f, &|c, k| {
        int_param_width(ctx, c, k, &|t| ctx.known_ref().get(&t).cloned())
    });
    passes::fold_branches(&mut f);
    passes::merge_conditions(&mut f);
    if !crate::switches::on("KIRE_NO_REGIONS") {
        passes::merge_condition_regions(&mut f);
    }
    f.simplify_all();
    // (Flags whose conditions were joined just now.)
    if !crate::switches::on("KIRE_FLAGS_JOINED_KEPT") {
        passes::flags_webs(&mut f);
    }
    // Division by constants, remainders and tests of divisibility the
    // compiler wrote as multiplications.
    if arith::rewrite(&mut f) | arith::rewrite_across(&mut f) {
        passes::propagate(&mut f);
        // (What propagation joined: a remainder's parts in two blocks, a
        // loop's last `x - x / 255 * 255` read after it.)
        if !crate::switches::on("KIRE_DIVIDEND_SUM_OFF") && arith::rewrite(&mut f) {
            passes::propagate(&mut f);
        }
    }
    // `(i + i * 2) * 8`, two `lea`s for one element of 24 bytes: `i * 24`.
    passes::scaled_sums(&mut f);
    // One stack area two objects in two branches: each its own.
    split::shared_objects(&mut f, ctx);
    // Registers holding unrelated values: a variable for each.
    split::variables(&mut f);
    passes::low_bytes(&mut f);
    // (The readable view: a call whose result struct recovery typed
    // stays in its variable, which is declared with the struct (change
    // 536): `eax->f_8`, not `*(int8_t*)(f(...) + 8)`.)
    {
        let lt = ctx.local_types.borrow();
        // (A function of the binary's nothing declares: a library
        // function's result is what its prototype says, `__cxa_begin_catch`
        // the caught object.)
        let keep = |a: u64, c: &ir::Callee| {
            !ctx.compilable.get()
                && !crate::switches::on("KIRE_LOCAL_STRUCTS_OFF")
                && lt.contains_key(&a)
                && matches!(c, ir::Callee::Addr(_))
                && ctx.callee_proto(c).is_none()
        };
        // (What vtable calls' callees take off, before the calls fold:
        // change 846.)
        f.vcall_pops = vcall_pops(&f);
        split::fold_calls_keeping(&mut f, &keep);
    }
    split::coalesce(&mut f);
    split::spill_pairs(&mut f);
    split::drop_self_copies(&mut f);
    split::tail_stack_args(&mut f);
    if ctx.compilable.get() {
        if !crate::switches::on("KIRE_FLOOR_COMPILABLE_OFF") {
            split::floor_idioms(&mut f, true);
        }
    } else {
        split::floor_idioms(&mut f, false);
        split::errno_registers(&mut f, &|c| match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) => (ctx.name_at)(*a),
            ir::Callee::Ptr(_) => (ctx.name_at)(ctx.via(c)?),
        });
    }
    // A switch tested by subtracting (`eax = msg - 134; if (eax == 0)`):
    // the value compared (`msg == 134`).
    chains::subtraction_chains(&mut f);
    // A stack buffer a string is built in is a char array (unless the
    // debug information says what is there).
    let described: Vec<(i64, i64)> = f
        .proto
        .as_ref()
        .map(|p| {
            p.locals
                .iter()
                .filter(|l| !l.after_prologue)
                .map(|l| (l.offset, l.offset + l.ty.size.max(1) as i64))
                .collect()
        })
        .unwrap_or_default();
    // (Of several built in one buffer the longest, and what is read of it
    // whole, `*(__m128*)&dst`: with the first one's nine bytes, "Eggplant",
    // the others wrote over what lay after it. Dear ImGui's
    // `ExampleAppDocuments::ExampleAppDocuments`. Change 1050,
    // `KIRE_FIRST_STRING_SIZE`.)
    let mut strings = strings;
    if !crate::switches::on("KIRE_FIRST_STRING_SIZE") {
        let mut most: HashMap<i64, (usize, usize)> = HashMap::default();
        for s in &strings {
            if let ir::Expr::StackAddr(o) = s.dest {
                let m = most.entry(o).or_insert((0, 0));
                *m = (m.0.max(s.bytes.len()), m.1 + 1);
            }
        }
        most.retain(|_, m| m.1 > 1);
        if !most.is_empty() {
            let mut slots: Vec<(i64, i64)> = Vec::new();
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                for l in s.defs() {
                    if let ir::Loc::Stack(o, w) = l {
                        slots.push((o, i64::from(w)));
                    }
                }
                for e in s.exprs() {
                    e.walk(&mut |x| match x {
                        ir::Expr::Loc(ir::Loc::Stack(o, w)) => slots.push((*o, i64::from(*w))),
                        ir::Expr::Load(a, w, _) if let ir::Expr::StackAddr(o) = **a => slots.push((o, i64::from(*w))),
                        _ => {}
                    });
                }
            }
            slots.sort_unstable();
            for s in &mut strings {
                if let ir::Expr::StackAddr(o) = s.dest
                    && let Some(&(n, _)) = most.get(&o)
                {
                    let mut end = o + n as i64;
                    for &(a, w) in &slots {
                        if a >= o && a < end {
                            end = end.max(a + w);
                        }
                    }
                    s.bytes.resize((end - o) as usize, 0);
                }
            }
        }
    }
    for s in strings {
        if let ir::Expr::StackAddr(o) = s.dest
            && !described
                .iter()
                .any(|&(a, b)| a < o + s.bytes.len() as i64 && o < b)
            && !f
                .proto
                .as_ref()
                .is_some_and(|p| p.locals.iter().any(|l| l.after_prologue))
        {
            f.vars
                .entry(typing::Var::Stack(o))
                .or_insert(typing::VarInfo {
                    name: None,
                    ty: Some(built::buffer_type(&s, ctx.pe)),
                    debug: true,
                });
        }
    }
    if ctx.arm32 {
        passes::floats_chosen(&mut f);
    }
    passes::stores_of_built_vectors(&mut f);
    let two = f.proto.as_ref().is_some_and(|p| p.ret.kind == proto::TKind::Aggregate && p.ret.size == 8);
    let vector = match (ctx.x86, ctx.arm32) {
        (true, false) => Some(x86::XMM0),
        (true, true) => None,
        _ => Some(arm64::V0),
    };
    if !ctx.got.is_empty() {
        got_relative(&mut f, &ctx.got);
    }
    lanes::split(&mut f, two.then_some(2), vector, &*ctx.rodata);
    varargs::starting(&mut f, ctx.compilable.get());
    passes::alloca_addresses(&mut f);
    passes::split_jump_targets(&mut f);
    passes::merge_dispatch(&mut f);
    // (MIPS: a call through t9 holding a function's address: of it.)
    if ctx.mips.is_some() {
        for s in f.all_stmts_mut() {
            if let ir::StmtKind::Call { callee, .. } = &mut s.kind
                && let ir::Callee::Ptr(ir::Expr::Global(t)) = callee
                && (ctx.is_code)(*t)
            {
                *callee = ir::Callee::Addr(*t);
            }
        }
    }
    dump(&f, "final");
    Ok((f, bits))
}

fn decompile_inner(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
) -> Result<Output, String> {
    ctx.printing.set(true);
    let ir = final_ir(obj, ctx, start, size);
    ctx.printing.set(false);
    let (mut f, bits) = ir?;
    // Data its calls decode, decoded by running them.
    f.decoded = decoders::decoded(&f, obj, ctx, start);
    if let Some(note) = library_stub(obj, ctx, start) {
        f.notes.push(note);
    }
    // A C++ method without debug information: its first parameter is
    // `this` (as its demangled name says, or one parameter more than it
    // declares).
    if f.proto.is_none() && !f.params.is_empty() && !crate::switches::on("KIRE_NO_THIS") {
        let mangled = ctx.mangled.get_or_init(|| mangled_names(obj));
        let sym = match mangled.by_addr.get(&start) {
            Some(m) => m.as_str(),
            None => name,
        };
        f.this_param = cpp_method(sym, f.params.len(), mangled);
    }
    // A Rust trait method with a fixed signature: its parameters' names.
    if f.proto.is_none()
        && let Some(p) = ctx.trait_protos.get(&start)
    {
        f.named_params = p
            .params
            .iter()
            .enumerate()
            .take(f.params.len())
            .filter_map(|(k, q)| Some((k as u32, q.name.clone()?)))
            .collect();
        f.notes
            .push("parameters named as the Rust trait method its name says it implements".into());
    }

    // Parameters named by their callers (change 932).
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
    {
        f.caller_names = k
            .names_down
            .iter()
            .enumerate()
            .take(f.params.len())
            .filter_map(|(i, n)| Some((i as u32, n.clone()?)))
            .collect();
    }

    // MSVC's catch and `__finally` blocks, compiled as functions of their
    // own: brought in, to print in their `try` blocks.
    inline_funclets(obj, ctx, start, &mut f);

    // (Again: `final_ir`'s later passes moved calls into tests, so more
    // blocks are now tests alone, and merge.)
    if !crate::switches::on("KIRE_NO_REGIONS") && !crate::switches::on("KIRE_NO_REGIONS2") {
        passes::merge_condition_regions(&mut f);
    }
    void_param_vars(ctx, &mut f);
    flag_copies(ctx, &mut f);
    whole_stores(ctx, &mut f);
    trees::tree_switches(&mut f);
    structure::merge_tests(&mut f);
    let cfg_loops = structure::Structurer::new(&f).loop_count();
    if !crate::switches::on("KIRE_NO_SPLIT") {
        f = fewest_gotos(f);
    }
    // A landing pad for a range in a catch's code that the blocks around
    // it hold: its code (end that catch, then theirs) is written there,
    // so it is said in a note, not printed again.
    if f.try_regions.iter().any(|r| r.pad.is_some()) {
        for (b, e, pad) in f.held_pads.clone() {
            let Some(pi) = f.index_of(pad) else { continue };
            // Its blocks: those only it reaches.
            let others: Vec<usize> = std::iter::once(0)
                .chain(
                    f.entry_notes
                        .keys()
                        .chain(f.entry_seeds.keys())
                        .filter(|a| **a != pad)
                        .filter_map(|a| f.index_of(*a)),
                )
                .collect();
            let mut shared = vec![false; f.blocks.len()];
            for o in others {
                for x in f.rpo_from(o) {
                    shared[x] = true;
                }
            }
            for x in f.rpo_from(pi) {
                if !shared[x] {
                    for st in &mut f.blocks[x].stmts {
                        st.kind = ir::StmtKind::Nop;
                    }
                }
            }
            f.entry_notes.remove(&pad);
            f.entry_seeds.remove(&pad);
            f.notes.push(format!(
                "landing pad for {b:#x}..{e:#x} (in a catch's code): ends that catch, then the catch of the blocks around it, as written there"
            ));
        }
        f.link();
    }
    // An epilogue nothing reaches (MSVC leaves one after a `__finally`'s
    // code), only returning a register: said in a note, not printed.
    if !f.try_regions.is_empty() && !crate::switches::on("KIRE_UNREACHED_EPILOGUE_KEEP") {
        let mut reached = vec![false; f.blocks.len()];
        let roots: Vec<usize> = std::iter::once(0)
            .chain(
                f.entry_notes
                    .keys()
                    .chain(f.entry_seeds.keys())
                    .filter_map(|a| f.index_of(*a)),
            )
            .collect();
        for r in roots {
            for x in f.rpo_from(r) {
                reached[x] = true;
            }
        }
        let mut dropped = false;
        for (i, b) in f.blocks.iter_mut().enumerate() {
            let live: Vec<&ir::Stmt> = b
                .stmts
                .iter()
                .filter(|s| !matches!(s.kind, ir::StmtKind::Nop))
                .collect();
            let bare_return = match live.as_slice() {
                [s] => match &s.kind {
                    ir::StmtKind::Return(None) => true,
                    ir::StmtKind::Return(Some(e)) => matches!(
                        match e {
                            ir::Expr::Trunc(x, _)
                            | ir::Expr::Zext(x, ..)
                            | ir::Expr::Sext(x, ..) => &**x,
                            e => e,
                        },
                        ir::Expr::Loc(_)
                    ),
                    _ => false,
                },
                _ => false,
            };
            if !reached[i] && b.preds.is_empty() && bare_return {
                for st in &mut b.stmts {
                    st.kind = ir::StmtKind::Nop;
                }
                dropped = true;
            }
        }
        if dropped {
            f.notes
                .push("an epilogue nothing reaches (only a return) left out".into());
        }
    }
    let mut st = structure::Structurer::new(&f);
    let mut nodes = st.run();
    if crate::switches::on("KIRE_NODES_DEBUG") {
        eprintln!("{nodes:#?}");
    }
    // (`goto`s to short code that goes on as the code after them would:
    // that code repeated. Change 938.)
    // (And a `case` that only jumps to another's start: one case with both
    // values. Change 939.)
    structure::merge_goto_cases(&mut nodes);
    // (Code only one `goto` reaches, moved into its place. Change 942.)
    structure::move_goto_tails(&mut nodes);
    let mut left = structure::copy_goto_tails(&mut nodes, &f);
    // (Code nothing reaches, left after a `goto` or `return`. Change 943.)
    // (Not where `try` regions or other ways in than the entry are, which
    // the unwinder enters: as the printer's own, change 685.)
    if f.try_regions.is_empty() && f.entry_seeds.is_empty() && structure::drop_unreached(&mut nodes) > 0 {
        left = structure::goto_targets(&nodes);
    }
    structure::merge_same_cases(&mut nodes, &f, &left);
    let gotos: crate::hmap::HashSet<usize> = st.gotos.iter().copied().filter(|b| left.contains(b)).collect();
    if crate::switches::on("KIRE_GOTO_STATS") {
        for r in st.goto_report() {
            eprintln!("GOTO {r}");
        }
    }
    // The code of `try` blocks' clauses: out of the end, into the blocks.
    let clause_code: Vec<u64> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|c| c.1))
        .chain(f.filters.values().copied())
        .collect();
    let mut filters: crate::hmap::HashMap<u64, ir::Expr> = Default::default();
    let mut handlers = if clause_code.is_empty() || crate::switches::on("KIRE_TRY_BLOCKS_OFF") {
        Default::default()
    } else {
        // (`__except` handlers in the function, which go back to the code
        // after their block.)
        let back: Vec<u64> = f
            .try_regions
            .iter()
            .filter(|r| r.seh)
            .flat_map(|r| {
                r.clauses
                    .iter()
                    .filter(|c| c.0.starts_with("__except"))
                    .map(|c| c.1)
            })
            .collect();
        // (Targets only cleanups go to: no catch.)
        let cleanups: Vec<u64> = clause_code
            .iter()
            .copied()
            .filter(|t| {
                f.try_regions
                    .iter()
                    .flat_map(|r| &r.clauses)
                    .filter(|c| c.1 == *t)
                    .all(|c| c.0 == "cleanup")
            })
            .collect();
        let mut handlers = structure::take_handlers(&mut nodes, &f, &clause_code, &back, &cleanups);
        // (A filter that is one expression: in the `__except`'s brackets.
        // Another: shown at the end, as it was.)
        for (t, c) in f.filters.clone() {
            let Some(mut body) = handlers.remove(&c) else { continue };
            let at = f.index_of(c);
            match (filter_expression(&f, &body), at) {
                (Some(e), Some(i)) => {
                    f.blocks[i].stmts = vec![ir::Stmt::new(filter_value(e.clone()), c)];
                    filters.insert(t, e);
                }
                _ => {
                    for st in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
                        filter_returned(st);
                    }
                    body.iter_mut().for_each(|n| {
                        if let structure::Node::Stmt(s) = n {
                            filter_returned(s);
                        }
                    });
                    if let Some(n) = f.entry_notes.get(&c) {
                        nodes.push(structure::Node::Comment(format!("{n}:")));
                    }
                    nodes.extend(body);
                }
            }
        }
        structure::repeat_handler_tails(&mut handlers);
        handlers
    };
    // A landing pad's code for each clause: where its selector tests lead
    // for the clause's value (each clause's code then has a place of its
    // own); a pad whose tests don't all say is left as it was.
    let mut next_key = u64::MAX;
    let mut decided: Vec<Option<Vec<Vec<structure::Node>>>> = Vec::new();
    for r in &f.try_regions {
        let Some((reg, sels)) = r.pad.clone() else {
            decided.push(None);
            continue;
        };
        let pad = r.clauses.first().and_then(|c| handlers.get(&c.1)).cloned();
        // (Each decided: none still reading the selector, through a copy
        // of it as GCC makes for nested blocks.)
        let bodies: Option<Vec<Vec<structure::Node>>> = pad.and_then(|pad| {
            let copies = if crate::switches::on("KIRE_PAD_NESTING_OFF") {
                Vec::new()
            } else {
                structure::selector_copies(&pad, &f, reg)
            };
            sels.iter()
                .map(|&s| structure::select(&pad, reg, &copies, s))
                .collect::<Option<Vec<_>>>()
                .filter(|bs| !bs.iter().any(|b| structure::reads_reg(b, &f, reg, &copies)))
        });
        decided.push(Some(bodies.unwrap_or_default()));
    }
    for (r, d) in f.try_regions.iter_mut().zip(decided) {
        let Some(bodies) = d else { continue };
        if bodies.is_empty() {
            r.pad = None;
            r.clauses.clear();
            continue;
        }
        for (c, b) in r.clauses.iter_mut().zip(bodies) {
            c.1 = next_key;
            handlers.insert(next_key, b);
            next_key -= 1;
        }
    }
    f.try_regions.retain(|r| !r.clauses.is_empty());
    let conv = f.conv;
    let go_abi = ctx.go_abi;
    // (Names the source gave its own variables, `v1` on AArch64: the
    // register's variable is `v1_r` there. Change 1007,
    // `KIRE_REG_NAMES_SHARED`.)
    let given: std::collections::HashSet<String> = if crate::switches::on("KIRE_REG_NAMES_SHARED") {
        Default::default()
    } else {
        f.vars
            .values()
            .filter_map(|v| v.name.clone())
            .chain(f.proto.iter().flat_map(|p| p.locals.iter().map(|l| l.name.clone())))
            // (A parameter's name is `KIRE_REG_PARAM_WIDTHS_OFF`'s.)
            .filter(|n| !f.param_decls.iter().flatten().any(|p| p.0 == *n))
            .collect()
    };
    let reg_name = move |r: u8, w: u8| {
        let n = match conv {
            Conv::GoAmd64 if r == 14 => "g".to_string(),
            Conv::GoArm64 if r == 28 => "g".to_string(),
            Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
            Conv::Aapcs64 | Conv::GoArm64 => arm64::reg_name(r, w),
            Conv::Aapcs32 => arm32::reg_name(r, w),
            Conv::O32 => mips::reg_name(r, w),
            _ => x86::reg_name(r, bits, w),
        };
        if given.contains(&n) { n + "_r" } else { n }
    };
    // What catch clauses catch, in the variables the runtime puts it in
    // (a reference's address).
    for (ty, o) in f
        .try_regions
        .iter()
        .flat_map(|r| r.objs.iter().flatten().cloned())
        .collect::<Vec<_>>()
    {
        let text = ty.trim_end_matches('&').trim();
        let text = if ty.ends_with('&') {
            format!("{text}*")
        } else {
            text.to_string()
        };
        let parsed = ctx.types.borrow().parse_type(&text, ctx.abi);
        if let Some(t) = parsed {
            f.vars
                .entry(typing::Var::Stack(o))
                .or_insert(typing::VarInfo {
                    name: None,
                    ty: Some(t),
                    debug: true,
                });
        }
    }
    // Names and types people gave the variables.
    user_vars_into(ctx, start, &mut f, &reg_name);
    recheck_float_slots(&mut f);
    if ctx.compilable.get() {
        names_apart_from_types(ctx, &mut f);
    }
    string_tables::say(&mut f, ctx);
    let mut printer = print::Printer::new(&f, ctx, &reg_name, &gotos);
    printer.handler_nodes = handlers;
    printer.filters = filters;
    // A window or dialog procedure (its parameters printed `msg`,
    // `wparam`): each message's own code.
    let dispatch = window_procedure(&printer.param_names())
        .or_else(|| {
            (!crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF"))
                .then(|| printer.window_params())
                .flatten()
        })
        .map(|(m, w)| {
            let ids: Vec<u64> = ctx
                .resources
                .keys()
                .filter(|(k, _)| {
                    matches!(
                        k,
                        crate::strings::ResKind::Command | crate::strings::ResKind::Control(_)
                    )
                })
                .map(|(_, v)| *v)
                .collect();
            let callee_name = |c: &ir::Callee| match c {
                ir::Callee::Named(n) => Some(
                    n.trim_start_matches("__imp_")
                        .trim_start_matches('_')
                        .split('@')
                        .next()
                        .unwrap_or(n)
                        .to_string(),
                ),
                ir::Callee::Addr(a) => {
                    Some((ctx.name_at)(*a).unwrap_or_else(|| format!("sub_{a:x}")))
                }
                ir::Callee::Ptr(_) => None,
            };
            dispatch::handlers(&f, m, w, &ids, &|a, n| (ctx.read)(a, n), &callee_name)
        })
        .unwrap_or_default();
    let vars = printer.vars();
    let (mut text, mut map, data) = printer.function(name, start, &nodes);
    if !ctx.compilable.get() {
        text = inlined::named_strings(text);
    }
    map.sort();
    map.dedup_by_key(|m| m.0);
    Ok(Output {
        text,
        map,
        vars,
        data,
        tables: f.jump_tables.clone(),
        cfg_loops,
        low_sp: f.low_sp,
        dispatch,
        decoded: f.decoded.clone(),
    })
}

/// MSVC's try blocks from its protected ranges: a range's clauses are
/// those of every try block it is in, the innermost first (the tables
/// flatten nested blocks), and one block's code can be in several ranges
/// (clang splits a `__finally`'s around an inner `__try`). Each run of
/// clauses that starts some range's list is a block's; its ranges (a few
/// bytes apart at most) joined are its extent. Cleanups (destructors
/// run while unwinding) aren't clauses; a range with an exception
/// specification isn't written as code.
fn try_blocks(
    f: &mut passes::Func,
    regions: &[(u64, u64, Vec<crate::eh::Action>)],
    enclosing: &[Vec<crate::eh::Action>],
    frame: Option<i64>,
    names: &dyn Fn(u64) -> Option<String>,
    // (32-bit: a block's ranges are one block however far apart, the
    // code between them not its handlers'.)
    join_far: bool,
) {
    use crate::eh::Action;
    let key = |a: &Action| (a.target(), a.describe(names));
    // Ranges with only destructors to run (no catch): said in one line.
    if !crate::switches::on("KIRE_CLEANUP_LINES_OFF") {
        for (b, e, acts) in regions {
            if let Some(Action::Cleanup { target }) = acts.first()
                && acts.iter().all(|a| matches!(a, Action::Cleanup { .. }))
            {
                f.try_regions.push(passes::TryRegion {
                    begin: *b,
                    end: *e,
                    seh: false,
                    clauses: vec![("cleanup".into(), *target)],
                    objs: vec![None],
                    pad: None,
                    level: 0,
                });
            }
        }
    }
    let seqs: Vec<(u64, u64, Vec<Action>)> = regions
        .iter()
        .filter(|r| !r.2.iter().any(|a| matches!(a, Action::Spec { .. })))
        .map(|r| {
            (
                r.0,
                r.1,
                r.2.iter()
                    .filter(|a| !matches!(a, Action::Cleanup { .. }))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .filter(|r| !r.2.is_empty())
        .collect();
    // (A catch block's code in the function, in the blocks around its try
    // block: held by them, not a block of its own. 32-bit MSVC.)
    let held: Vec<(u64, u64)> = seqs
        .iter()
        .filter(|r| {
            seqs.iter().any(|q| {
                q.0 != r.0
                    && q.2.len() > r.2.len()
                    && q.2.iter().any(|a| a.target() == r.0)
                    && q.2[q.2.len() - r.2.len()..]
                        .iter()
                        .zip(&r.2)
                        .all(|(x, y)| key(x) == key(y))
            })
        })
        .map(|r| (r.0, r.1))
        .collect();
    for &(b, e) in &held {
        f.held_pads.push((b, e, 0));
    }
    let seqs: Vec<(u64, u64, Vec<Action>)> = seqs
        .iter()
        .filter(|r| {
            !seqs.iter().any(|q| {
                q.0 != r.0
                    && q.2.len() > r.2.len()
                    && q.2.iter().any(|a| a.target() == r.0)
                    && q.2[q.2.len() - r.2.len()..]
                        .iter()
                        .zip(&r.2)
                        .all(|(x, y)| key(x) == key(y))
            })
        })
        .cloned()
        .collect();
    let starts: Vec<(u64, String)> = seqs
        .iter()
        .map(|r| key(&r.2[0]))
        .chain(enclosing.iter().filter_map(|l| {
            l.iter()
                .find(|a| !matches!(a, Action::Cleanup { .. }))
                .map(key)
        }))
        .collect();
    // Block (its clauses) -> its ranges, and how deep it is.
    type Block = (Vec<Action>, Vec<(u64, u64)>, usize);
    let mut blocks: Vec<Block> = Vec::new();
    for (b, e, acts) in &seqs {
        let mut i = 0;
        let mut level = 0;
        while i < acts.len() {
            let mut j = i + 1;
            while j < acts.len() && !starts.contains(&key(&acts[j])) {
                j += 1;
            }
            let group = acts[i..j].to_vec();
            match blocks.iter_mut().find(|x| {
                x.0.len() == group.len() && x.0.iter().zip(&group).all(|(p, q)| key(p) == key(q))
            }) {
                Some(x) => {
                    x.1.push((*b, *e));
                    x.2 = x.2.max(level);
                }
                None => blocks.push((group, vec![(*b, *e)], level)),
            }
            i = j;
            level += 1;
        }
    }
    for (acts, mut ranges, level) in blocks {
        let seh = acts
            .iter()
            .any(|a| matches!(a, Action::Except { .. } | Action::Finally { .. }));
        let ok = if seh {
            acts.len() == 1
        } else {
            acts.iter().all(|a| matches!(a, Action::Catch { .. }))
        };
        if !ok {
            continue;
        }
        ranges.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (b, e) in ranges {
            let far_ok = join_far
                && !crate::switches::on("KIRE_EH32_SPLIT_RANGES")
                && joined
                    .last()
                    .is_some_and(|l| !acts.iter().any(|a| a.target() >= l.1 && a.target() < b));
            match joined.last_mut() {
                Some(l) if b <= l.1 + 16 || far_ok => l.1 = l.1.max(e),
                _ => joined.push((b, e)),
            }
        }
        for (b, e) in joined {
            f.try_regions.push(passes::TryRegion {
                begin: b,
                end: e,
                seh,
                clauses: acts
                    .iter()
                    .map(|a| (a.describe(names), a.target()))
                    .collect(),
                objs: acts
                    .iter()
                    .map(|a| match a {
                        Action::Catch {
                            ty: Some(t),
                            obj: Some(d),
                            ..
                        } => Some((t.clone(), frame? + d)),
                        _ => None,
                    })
                    .collect(),
                pad: None,
                level,
            });
        }
    }
}

/// The registers an ARM64 Windows funclet at `start` is called with its
/// function's frame in, each from its second argument.
pub fn funclet_registers(obj: &Obj, ctx: &Ctx, start: u64) -> Vec<(u8, i64)> {
    if obj.arch != crate::model::Arch::Aarch64 || crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF") {
        return Vec::new();
    }
    // (The function around it, not a funclet around this one.)
    let up = |a: u64| ctx.eh.at_start(a).iter().find_map(|e| e.parent);
    let Some(mut parent) = up(start) else { return Vec::new() };
    for _ in 0..8 {
        match up(parent) {
            Some(p) if p != parent => parent = p,
            _ => break,
        }
    }
    frame_registers(obj, ctx, parent)
}

/// The registers the ARM64 Windows function at `start` keeps its frame in,
/// from what it gives its funclets as their second argument.
fn frame_registers(obj: &Obj, ctx: &Ctx, start: u64) -> Vec<(u8, i64)> {
    let Some(frame) = crate::eh::arm64_frame(obj, start) else { return Vec::new() };
    let given = match frame.regs.iter().find(|r| r.0 == 29) {
        Some(r) if seh_tables(ctx, start) => r.1,
        _ => 0,
    };
    frame.regs.iter().map(|r| (r.0, r.1 - given)).collect()
}

/// The frame the funclets of the function at `start` get as their second
/// argument, from the stack pointer at entry. ARM64's with structured
/// exceptions get the function's x29 (`mov x29, x1`), and with C++'s the
/// stack pointer as it came.
fn funclet_frame(obj: &Obj, ctx: &Ctx, start: u64) -> Option<i64> {
    let e = crate::eh::establisher_offset(obj, start)?;
    if obj.arch != crate::model::Arch::Aarch64 || !seh_tables(ctx, start) {
        return Some(e);
    }
    let f = crate::eh::arm64_frame(obj, start)?;
    f.regs.iter().find(|r| r.0 == 29).map(|r| r.1 + f.pushed)
}

/// Is the function at `start` a piece the unwinder runs, a `__finally`
/// block or (ARM64) a clean-up? It returns nothing. (x64's tables name
/// destructors themselves as clean-ups.)
fn for_the_unwinder(obj: &Obj, ctx: &Ctx, start: u64) -> bool {
    let arm64 = obj.arch == crate::model::Arch::Aarch64;
    !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF")
        && ctx.eh.at_start(start).iter().any(|e| {
            e.parent.is_some()
                && matches!(e.role.as_deref(), Some("__finally" | "cleanup"))
                && arm64
        })
}

/// Are the exception tables of the function at `start` those of `__try`?
fn seh_tables(ctx: &Ctx, start: u64) -> bool {
    ctx.eh.at_start(start).iter().any(|e| e.scheme == crate::eh::Scheme::Seh)
}

/// The end of a `__try` block MSVC gives a range of its own, one that only
/// keeps a register in the frame (`return *p;`'s value): nothing there can
/// fail, and as a block of its own it is a second `__try` with the same
/// `__except`. Left out. Change 1065, `KIRE_QUIET_TRY_KEPT`.
fn quiet_ends_of_try(f: &mut passes::Func) {
    use ir::{Expr, StmtKind};
    if crate::switches::on("KIRE_QUIET_TRY_KEPT") {
        return;
    }
    let fails = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| hit |= !matches!(x, Expr::Const(..) | Expr::Loc(_) | Expr::Param(..) | Expr::StackAddr(_) | Expr::Global(_)));
        hit
    };
    let quiet = |r: &passes::TryRegion| {
        f.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter(|s| s.addrs.iter().any(|a| (r.begin..r.end).contains(a)))
            .all(|s| match &s.kind {
                StmtKind::Nop | StmtKind::Jump(_) => true,
                StmtKind::Assign(_, e) | StmtKind::Store(Expr::StackAddr(_), e, _) => !fails(e),
                _ => false,
            })
    };
    let out: Vec<usize> = (0..f.try_regions.len())
        .filter(|&i| {
            let r = &f.try_regions[i];
            r.seh
                && quiet(r)
                && f.try_regions.iter().enumerate().any(|(k, o)| k != i && o.clauses == r.clauses && !quiet(o))
        })
        .collect();
    let gone: Vec<(u64, u64)> = out.iter().map(|&i| (f.try_regions[i].begin, f.try_regions[i].end)).collect();
    f.tries.retain(|t| !gone.contains(&(t.0, t.1)));
    let mut i = 0;
    f.try_regions.retain(|_| {
        i += 1;
        !out.contains(&(i - 1))
    });
}

/// What an `__except` block's filter gives: a call of this, no function of
/// the program's, with it.
const FILTER: &str = "__except_filter";

/// `__except` filters in code, by the block they are for; 32-bit's are
/// the function's own code, what one leaves in eax its value, whatever the
/// function returns. Change 1065.
fn except_filters(f: &mut passes::Func, regions: &[(u64, u64, Vec<crate::eh::Action>)]) {
    for a in regions.iter().flat_map(|r| &r.2) {
        let Some(c) = a.filter_code() else { continue };
        if f.filters.insert(a.target(), c).is_some() || f.conv != Conv::Cdecl32 {
            continue;
        }
        let value = ir::Expr::reg(f.ret_regs.0);
        if let Some(b) = f.blocks.iter_mut().find(|b| b.start == c)
            && matches!(b.stmts.last().map(|s| &s.kind), Some(ir::StmtKind::Return(_)))
            && let Some(last) = b.stmts.pop()
        {
            let at = last.addrs.first().copied().unwrap_or(c);
            b.stmts.push(ir::Stmt::new(filter_value(value), at));
            b.stmts.push(ir::Stmt::new(ir::StmtKind::NoReturn, at));
        }
    }
}

fn named_call(n: &str, args: Vec<ir::Expr>) -> ir::Expr {
    ir::Expr::Call(Box::new(ir::Callee::Named(n.into())), args)
}

fn filter_value(e: ir::Expr) -> ir::StmtKind {
    ir::StmtKind::Call {
        ret: None,
        ret2: None,
        callee: ir::Callee::Named(FILTER.into()),
        args: vec![e],
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: Default::default(),
    }
}

/// A filter shown at the end, not in the `__except`'s brackets: its value
/// returned, as code of its own says it.
fn filter_returned(st: &mut ir::Stmt) {
    if let ir::StmtKind::Call { callee: ir::Callee::Named(n), args, .. } = &mut st.kind
        && n == FILTER
    {
        st.kind = ir::StmtKind::Return(args.pop());
    }
}

/// What statements that do nothing else give: what they return, or what
/// `FILTER` is called with. Variables set on the way are written out.
fn only_value<'a>(stmts: impl Iterator<Item = &'a ir::Stmt>) -> Option<ir::Expr> {
    use ir::{Callee, Expr, Loc, StmtKind};
    let calls = |e: &Expr| {
        let mut n = 0;
        e.walk(&mut |x| n += usize::from(matches!(x, Expr::Call(..))));
        n
    };
    let mut set: Vec<(Loc, Expr)> = Vec::new();
    let mut value: Option<Expr> = None;
    // (A call whose result nothing takes: the value, where it is last.)
    let mut last: Option<Expr> = None;
    let mut called = 0;
    for st in stmts {
        let known = |e: &Expr| {
            e.clone().map(&mut |x| match &x {
                Expr::Loc(l) => set.iter().rev().find(|s| s.0 == *l).map_or(x, |s| s.1.clone()),
                _ => x,
            })
        };
        if value.is_some() && !matches!(st.kind, StmtKind::Nop | StmtKind::NoReturn) {
            return None;
        }
        match &st.kind {
            StmtKind::Nop | StmtKind::Jump(_) | StmtKind::NoReturn => {}
            StmtKind::Call { callee: Callee::Named(n), args, .. } if n == FILTER => value = Some(known(args.first()?)),
            StmtKind::Return(Some(e)) => value = Some(known(e)),
            StmtKind::Return(None) => value = Some(last.take()?),
            StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Stack(..)), e) => {
                let e = known(e);
                called += calls(&e);
                set.push((*l, e));
            }
            // (Its own frame's: registers kept, its arguments.)
            StmtKind::Store(Expr::StackAddr(_), e, _) if calls(e) == 0 => {}
            StmtKind::Store(a, Expr::Param(0, _), _) if a.only_param(1) => {}
            StmtKind::Call { ret, ret2: None, callee, args, .. } if last.is_none() => {
                let e = Expr::Call(Box::new(callee.clone()), args.iter().map(known).collect());
                called += calls(&e);
                match ret {
                    Some(l) => set.push((*l, e)),
                    None => last = Some(e),
                }
            }
            _ => return None,
        }
    }
    // (Every call it makes is in it, once.)
    value.filter(|e| last.is_none() && (called == 0 || calls(e) == called))
}

/// x64 and ARM64: the filters, functions of their own given the
/// exception's record and the function's frame, brought into `f` where
/// they are one expression.
fn bring_filters(obj: &Obj, ctx: &Ctx, f: &mut passes::Func, frame: i64) {
    use ir::{Expr, Loc, StmtKind};
    let filters: Vec<(u64, u64)> = f.filters.iter().map(|(t, c)| (*t, *c)).collect();
    for (target, c) in filters {
        if f.blocks.iter().any(|b| b.start == c) {
            continue;
        }
        let Some(fe) = ctx.eh.at_start(c).iter().find(|e| e.end > e.start) else { continue };
        let Ok((g, _)) = final_ir(obj, ctx, c, fe.end - fe.start) else { continue };
        let mut e = match only_value(g.rpo_from(0).into_iter().flat_map(|b| &g.blocks[b].stmts)) {
            Some(e) => e,
            None => continue,
        };
        let mut ok = true;
        e.walk(&mut |x| {
            if matches!(x, Expr::Loc(Loc::Stack(..) | Loc::Reg(_)) | Expr::StackAddr(_)) || matches!(x, Expr::Param(k, _) if *k > 1) {
                ok = false;
            }
        });
        if !ok {
            continue;
        }
        e = e.map(&mut |x| match x {
            Expr::Param(0, _) => named_call("_exception_info", Vec::new()),
            Expr::Param(1, _) => Expr::StackAddr(frame),
            x => x,
        });
        f.entry_notes.insert(c, format!("exception filter for {target:#x}"));
        f.blocks.push(ir::Block {
            start: c,
            stmts: vec![ir::Stmt::new(filter_value(e), c), ir::Stmt::new(StmtKind::NoReturn, c)],
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }
}

/// The value of a filter whose code is `body` (`filter_value`), and only
/// that: what `__except` has in its brackets.
fn filter_expression(f: &passes::Func, body: &[structure::Node]) -> Option<ir::Expr> {
    use ir::{Callee, Expr, Loc};
    let mut stmts: Vec<&ir::Stmt> = Vec::new();
    for n in body {
        match n {
            structure::Node::Block(b) => stmts.extend(&f.blocks.get(*b)?.stmts),
            structure::Node::Stmt(s) => stmts.push(s),
            structure::Node::Label(_) => {}
            _ => return None,
        }
    }
    // (32-bit: the runtime leaves the exception's record at `[ebp-0x14]`.)
    let x86 = f.conv == Conv::Cdecl32;
    let is_info = |e: &Expr| matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "_exception_info"));
    let e = only_value(stmts.into_iter())?.map(&mut |x| match x {
        Expr::Loc(Loc::Stack(-0x18, 4)) if x86 => named_call("_exception_info", Vec::new()),
        Expr::Load(a, 4, _) if x86 && matches!(*a, Expr::StackAddr(-0x18)) => named_call("_exception_info", Vec::new()),
        x => x,
    });
    Some(e.map(&mut |x| match x {
        Expr::Load(a, 4, _) if matches!(&*a, Expr::Load(b, _, _) if is_info(b)) => named_call("_exception_code", Vec::new()),
        x => x,
    }))
}

/// ARM64 Windows: a funclet is called with the registers its function
/// keeps its frame in as they were there (`add x0, x26, #0x1978`), and with
/// the frame as its second argument, as x64's: those registers worked out
/// from it, so that what it reads through them is the function's variables
/// where it is brought in (`inline_funclets`), and a parameter where it
/// stands alone, not a register nothing sets. Change 1063.
fn arm64_funclet_frame(obj: &Obj, ctx: &Ctx, start: u64, f: &mut passes::Func) {
    use ir::{BinOp, Expr, Loc, Stmt, StmtKind};
    if f.conv != Conv::Aapcs64 {
        return;
    }
    for (r, off) in funclet_registers(obj, ctx, start) {
        let l = Loc::Reg(r);
        // (Kept in its own frame, not a use.)
        let saved = |s: &Stmt| matches!(&s.kind, StmtKind::Store(_, Expr::Loc(x), 8) if *x == l);
        let read = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| s.uses().contains(&l) && !saved(s));
        let Some(b) = f.blocks.iter_mut().find(|b| b.start == start) else { return };
        if !read {
            continue;
        }
        let at = b.stmts.iter().position(saved).map_or(0, |k| k + 1);
        let from = b.stmts.get(at).or(b.stmts.last()).and_then(|s| s.addrs.first()).copied().unwrap_or(start);
        let e = Expr::bin(BinOp::Add, Expr::reg(1), Expr::c(off as u64, 8), 8);
        b.stmts.insert(at, Stmt::new(StmtKind::Assign(l, e), from));
    }
}

/// The funclets of `f`'s `try` blocks (MSVC x64: a catch or `__finally`
/// block compiled as a function of its own, given the function's frame as
/// its second argument) brought into `f` as code reached only by an
/// exception, each noted with its clause: their second argument is `f`'s
/// establisher frame, so what they do to `f`'s variables reads as that.
/// Not one that keeps anything of its own on the stack or reads its other
/// arguments (the exception).
fn inline_funclets(obj: &Obj, ctx: &Ctx, start: u64, f: &mut passes::Func) {
    let x86 = eh32(obj, ctx, start);
    let Some(frame) = funclet_frame(obj, ctx, start).or_else(|| x86.map(|_| -4)) else {
        return;
    };
    if let Some(fe) = x86 {
        eh32_frame_code(f, fe, ctx);
    }
    // MSVC's slot for the runtime, set to -2 by the prologue: no code of
    // the program's (`var_20 = -2;`).
    if let Some(fe) = ctx.eh.find_start(start)
        && let Some(d) = crate::eh::unwind_help(obj, fe)
        && !crate::switches::on("KIRE_UNWIND_HELP_KEEP")
    {
        let slot = frame + d;
        for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
            let it = match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), ir::Expr::Const(..)) => *o == slot,
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Const(..), _) => *o == slot,
                _ => false,
            };
            if it {
                st.kind = ir::StmtKind::Nop;
            }
        }
    }
    quiet_ends_of_try(f);
    if f.try_regions.is_empty() || crate::switches::on("KIRE_TRY_BLOCKS_OFF") {
        return;
    }
    let names = |a: u64| (ctx.name_at)(a);
    let names: &dyn Fn(u64) -> Option<String> = &names;
    let mut done: crate::hmap::HashSet<u64> = Default::default();
    // (Clause, its funclet, the function whose tables name it.)
    let mut work: Vec<(String, u64, u64)> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|(w, t)| (w.clone(), *t, start)))
        .rev()
        .collect();
    let mut brought = false;
    // Where each catch funclet says the function goes on.
    let mut conts: crate::hmap::HashMap<u64, u64> = Default::default();
    let parent_lists: Vec<Vec<u64>> = ctx
        .eh
        .iter()
        .filter(|e| e.start == start)
        .flat_map(|e| e.regions.iter())
        .map(|r| r.actions.iter().map(|a| a.target()).collect())
        .collect();
    while let Some((what, t, owner)) = work.pop() {
        if !done.insert(t) || f.blocks.iter().any(|b| b.start == t) {
            continue;
        }
        let Some(fe) = ctx.eh.at_start(t).iter().find(|e| {
            // (Or the piece of two functions, folded into one by the
            // linker, which names one of them. Change 1063.)
            e.end > e.start
                && (e.parent == Some(start)
                    || owner != start
                    || what == "cleanup" && !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF"))
        }) else {
            continue;
        };
        // (ARM64: its registers were worked out from the frame of the
        // function its tables name.)
        let frame = match fe.parent {
            Some(p) if p != start && obj.arch == crate::model::Arch::Aarch64 => {
                let theirs = funclet_registers(obj, ctx, t);
                let ours = frame_registers(obj, ctx, start);
                match (theirs.as_slice(), ours.as_slice()) {
                    ([a], [b]) if a.0 == b.0 => frame + b.1 - a.1,
                    (a, b) if a == b => frame,
                    _ => continue,
                }
            }
            _ => frame,
        };
        // Its own try blocks (a try in a catch): the clauses of its ranges
        // the function's own ranges don't end with (FuncInfo lists the
        // blocks around it too; FuncInfo4's funclets list only theirs).
        let mut own: Vec<(u64, u64, Vec<crate::eh::Action>)> = Vec::new();
        for r in &fe.regions {
            let l: Vec<u64> = r.actions.iter().map(|a| a.target()).collect();
            let keep = (0..=l.len())
                .find(|&k| k == l.len() || parent_lists.iter().any(|p| p.ends_with(&l[k..])))
                .unwrap_or(l.len());
            if keep > 0 {
                own.push((r.begin, r.end, r.actions[..keep].to_vec()));
            }
        }
        let own_ok = own.iter().all(|(_, _, a)| {
            a.iter()
                .all(|x| matches!(x, crate::eh::Action::Catch { .. }))
        }) && !crate::switches::on("KIRE_CATCH_TRY_OFF");
        if !own.is_empty() && !own_ok {
            continue;
        }
        let fh4_conts: Vec<u64> = ctx
            .eh
            .iter()
            .filter(|e| e.start == owner)
            .flat_map(|e| e.regions.iter())
            .flat_map(|r| r.actions.iter())
            .find_map(|a| match a {
                crate::eh::Action::Catch { target, conts, .. } if *target == t => {
                    Some(conts.clone())
                }
                _ => None,
            })
            .unwrap_or_default();
        let Ok((mut g, _)) = final_ir(obj, ctx, t, fe.end - fe.start) else {
            continue;
        };
        // (Its arguments kept in its own home area: nothing of the code.)
        for st in g.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
            let home = match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), ir::Expr::Param(..)) => *o > 0,
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Param(..), _) => *o > 0,
                _ => false,
            };
            if home {
                st.kind = ir::StmtKind::Nop;
            }
        }
        let mut ok = true;
        for st in g.blocks.iter().flat_map(|b| &b.stmts) {
            if st
                .defs()
                .into_iter()
                .chain(st.uses())
                .any(|l| matches!(l, ir::Loc::Stack(..)))
            {
                ok = false;
            }
            for e in st.exprs() {
                e.walk(&mut |x| match x {
                    ir::Expr::StackAddr(_) => ok = false,
                    ir::Expr::Param(k, _) if *k != 1 => ok = false,
                    _ => {}
                });
            }
        }
        if !ok || g.blocks.is_empty() {
            continue;
        }
        // (A return shared by paths that each give it a number: FuncInfo4's
        // continuation chosen by the path. Each returns its own.)
        split_returned_numbers(&mut g);
        for b in &mut g.blocks {
            for st in &mut b.stmts {
                st.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        ir::Expr::Param(1, _) => ir::Expr::StackAddr(frame),
                        x => x,
                    })
                });
                // (Where it goes on after a catch is where the `try`
                // statement does.)
                if let ir::StmtKind::Return(r) = &st.kind {
                    fn addr(e: &ir::Expr) -> Option<u64> {
                        match e {
                            ir::Expr::Global(a) | ir::Expr::Const(a, _) => Some(*a),
                            ir::Expr::Bin(ir::BinOp::Add, x, y, _) => {
                                Some(addr(x)?.wrapping_add(addr(y)?))
                            }
                            _ => None,
                        }
                    }
                    if let Some(a) = r.as_ref().and_then(addr) {
                        // (FuncInfo4: the number of the continuation.)
                        let a = match fh4_conts.get(a as usize) {
                            Some(&c) if a < 2 => c,
                            _ => a,
                        };
                        // (Code nothing else reaches, which the clause
                        // alone goes on to: MSVC's own exits for each
                        // clause, `return 2` for `catch (...) { return 2;
                        // }`. Its code, written in the clause.)
                        if a != start
                            && !crate::switches::on("KIRE_CATCH_EXITS_OFF")
                            && f.blocks
                                .iter()
                                .find(|b| b.start == a)
                                .is_some_and(|b| b.preds.is_empty())
                        {
                            st.kind = ir::StmtKind::Jump(a);
                            continue;
                        }
                        conts.insert(t, a);
                    }
                    st.kind = ir::StmtKind::Return(None);
                }
            }
        }
        g.simplify_all();
        passes::propagate(&mut g);
        let base = f.blocks.len();
        for mut b in g.blocks {
            b.succs.iter_mut().for_each(|x| *x += base);
            b.preds.iter_mut().for_each(|x| *x += base);
            f.blocks.push(b);
        }
        f.entry_notes.insert(t, what);
        brought = true;
        for (b, e, acts) in own {
            // (C++'s ranges end a byte past the call's return address.)
            let e = if f
                .blocks
                .iter()
                .flat_map(|x| x.stmts.iter())
                .any(|s| s.addrs.contains(&(e - 1)))
                && e > b + 1
                && !crate::switches::on("KIRE_TRY_END_AS_IS")
            {
                e - 1
            } else {
                e
            };
            let b = f
                .blocks
                .iter()
                .flat_map(|x| x.stmts.iter())
                .flat_map(|s| s.addrs.iter().copied())
                .filter(|&a| a <= b)
                .max()
                .unwrap_or(b);
            for a in acts.iter().rev() {
                work.push((a.describe(names), a.target(), t));
            }
            f.try_regions.push(passes::TryRegion {
                begin: b,
                end: e,
                seh: false,
                clauses: acts
                    .iter()
                    .map(|a| (a.describe(names), a.target()))
                    .collect(),
                objs: acts
                    .iter()
                    .map(|a| match a {
                        crate::eh::Action::Catch {
                            ty: Some(ty),
                            obj: Some(d),
                            ..
                        } => Some((ty.clone(), frame + d)),
                        _ => None,
                    })
                    .collect(),
                pad: None,
                level: 0,
            });
        }
    }
    if x86.is_none() && !f.filters.is_empty() {
        let n = f.blocks.len();
        bring_filters(obj, ctx, f, frame);
        brought |= f.blocks.len() > n;
    }
    // 32-bit MSVC: catch blocks are code of the function's, ending with
    // the address it goes on at (`mov eax, cont; ret`).
    if let Some(fe) = x86
        && fe.scheme == crate::eh::Scheme::Cxx3
    {
        brought |= eh32_catch_exits(f, fe, &mut conts);
    }
    if brought {
        f.link();
        f.simplify_all();
    }
    if brought && !crate::switches::on("KIRE_CATCH_RETURNS_OFF") {
        catch_returns(f, &conts);
    }
    let clause_starts: Vec<u64> = conts.keys().copied().collect();
    // Code between a protected range and where its catches resume that
    // can't throw (no calls: `r += 10` after an inner block): in the block
    // too, as written.
    for i in 0..f.try_regions.len() {
        let r = &f.try_regions[i];
        let Some(c) = r
            .clauses
            .iter()
            .filter_map(|(_, t)| conts.get(t))
            .copied()
            .max()
        else {
            continue;
        };
        if c <= r.end
            || r.clauses
                .iter()
                .any(|(_, t)| conts.get(t).is_some_and(|x| *x != c))
        {
            continue;
        }
        let calls = f
            .blocks
            .iter()
            .filter(|b| !clause_starts.contains(&b.start))
            .flat_map(|b| b.stmts.iter())
            .filter(|s| s.addrs.iter().any(|a| *a >= r.end && *a < c))
            .any(|s| {
                let mut call = matches!(s.kind, ir::StmtKind::Call { .. });
                for e in s.exprs() {
                    e.walk(&mut |x| call |= matches!(x, ir::Expr::Call(..)));
                }
                call
            });
        // (A slot a clause sets that this code sets too: only where the
        // code it goes on to still reads the slot, not a value worked out
        // from this code alone: `return 1` for `var_14 = 1; return
        // var_14;`.)
        let stored = |st: &ir::Stmt| -> Option<i64> {
            match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), _) => Some(*o),
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ..) => Some(*o),
                _ => None,
            }
        };
        let clause_slots: Vec<i64> = f
            .blocks
            .iter()
            .filter(|b| r.clauses.iter().any(|c| c.1 == b.start))
            .flat_map(|b| b.stmts.iter())
            .filter_map(stored)
            .collect();
        let gap_slots: Vec<i64> = f
            .blocks
            .iter()
            .filter(|b| !clause_starts.contains(&b.start))
            .flat_map(|b| b.stmts.iter())
            .filter(|s| s.addrs.iter().any(|a| *a >= r.end && *a < c))
            .filter_map(stored)
            .filter(|o| clause_slots.contains(o))
            .collect();
        let reads_at_c = |o: i64| {
            f.blocks
                .iter()
                .filter(|b| !clause_starts.contains(&b.start))
                .find_map(|b| {
                    let k = b.stmts.iter().position(|s| {
                        s.addrs.contains(&c) && !matches!(s.kind, ir::StmtKind::Jump(_))
                    })?;
                    b.stmts[k..]
                        .iter()
                        .find(|s| !matches!(s.kind, ir::StmtKind::Nop))
                })
                .is_some_and(|s| {
                    s.uses().contains(&ir::Loc::Stack(o, 4))
                        || s.uses()
                            .iter()
                            .any(|l| matches!(l, ir::Loc::Stack(x, _) if *x == o))
                        || s.exprs().iter().any(|e| {
                            let mut r = false;
                            e.walk(&mut |x| r |= matches!(x, ir::Expr::StackAddr(a) if *a == o));
                            r
                        })
                })
        };
        if !calls && gap_slots.iter().all(|&o| reads_at_c(o)) {
            f.try_regions[i].end = c;
        }
    }
    // A clause that goes on where the code after its block isn't (code
    // between the protected range and where the catch resumes): written
    // as a block, it would run that code; left as it was.
    let resumes = |f: &passes::Func, t: u64| -> bool {
        f.blocks
            .iter()
            .filter(|b| b.start == t)
            .flat_map(|b| b.stmts.iter())
            .any(|s| matches!(s.kind, ir::StmtKind::Return(None)))
    };
    let bad: Vec<usize> = f
        .try_regions
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.clauses.iter().any(|(_, t)| {
                let Some(&c) = conts.get(t) else { return false };
                resumes(f, *t)
                    && f.blocks
                        .iter()
                        .filter(|b| !clause_starts.contains(&b.start))
                        .flat_map(|b| b.stmts.iter())
                        .any(|s| {
                            !matches!(s.kind, ir::StmtKind::Nop)
                                && s.addrs.iter().any(|a| *a >= r.end && *a < c)
                        })
            })
        })
        .map(|(i, _)| i)
        .collect();
    for i in bad.into_iter().rev() {
        f.try_regions.remove(i);
    }
    // With every funclet of the function brought in, what reads its frame
    // is all here: the frame kept in memory for them needn't show.
    let funclets_in = ctx
        .eh
        .iter()
        .filter(|e| e.parent == Some(start))
        .all(|e| f.blocks.iter().any(|b| b.start == e.start));
    if f.frame_shared
        && funclets_in
        && !crate::switches::on("KIRE_FRAME_STORES_KEEP")
        && !crate::switches::on("KIRE_UNWIND_HELP_KEEP")
    {
        frame_stores(f);
        for n in &mut f.notes {
            if n == "funclets use this frame: stack variables are kept in memory" {
                *n = "funclets use this frame (brought in)".into();
            }
        }
    }
}

/// The funclets of the function at `start` (its catch and `__finally`
/// blocks, compiled as functions of their own) store nothing through a
/// pointer: they can't change a slot of its frame (a parameter's home slot
/// stays what the prologue stored there; SEH's `__finally { counter++; }`).
fn funclets_leave_frame(obj: &Obj, ctx: &Ctx, start: u64) -> bool {
    use ir::{Loc, StmtKind};
    ctx.eh.children(start).into_iter().all(|e| {
        let Some((mut g, _)) = lifted(obj, ctx, e.start, e.end.saturating_sub(e.start)) else {
            return false;
        };
        passes::propagate(&mut g);
        // (What came in, the establisher frame among it: not stored
        // through, nor passed to a call.)
        let (live_in, _) = passes::liveness(&g);
        let Some(entry) = live_in.first() else { return true };
        let incoming = |e: &ir::Expr| {
            let mut v = Vec::new();
            e.reads(&mut v);
            v.iter().any(|l| matches!(l, Loc::Reg(r) if *r != g.sp) && entry.contains(l))
        };
        g.blocks.iter().flat_map(|b| &b.stmts).all(|st| match &st.kind {
            StmtKind::Store(a, _, _) => !incoming(a),
            StmtKind::Call { args, .. } => !args.iter().any(incoming),
            StmtKind::Asm { .. } => false,
            _ => true,
        })
    })
}

/// A parameter's home slot (Win64's [entry+8..0x20]) the function stores
/// the parameter in once and nothing else in, its address not taken, read
/// as the parameter (`rdi = arg_10` on the way back from an `__except`
/// block is `rdi = a2`). Whether anything changed.
fn home_params(f: &mut passes::Func) -> bool {
    use ir::{Expr, Loc, StmtKind};
    let mut taken: Vec<i64> = Vec::new();
    let mut writes: crate::hmap::HashMap<i64, usize> = Default::default();
    let mut homes: Vec<(i64, u8, Expr)> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        // (Addresses taken: not those only loaded from.)
        fn walk(e: &Expr, taken: &mut Vec<i64>) {
            match e {
                Expr::Load(a, _, _) if matches!(**a, Expr::StackAddr(_)) => {}
                Expr::StackAddr(o) => taken.push(*o),
                e => {
                    for c in e.children() {
                        walk(c, taken);
                    }
                }
            }
        }
        for e in exprs {
            walk(e, &mut taken);
        }
        match &st.kind {
            StmtKind::Store(Expr::StackAddr(o), v, w) | StmtKind::Assign(Loc::Stack(o, w), v) => {
                *writes.entry(*o).or_default() += 1;
                if *o > 0 && matches!(v, Expr::Param(..)) {
                    homes.push((*o, *w, v.clone()));
                }
            }
            _ => {
                // (Written otherwise: a call's result, a store through a
                // computed address into the frame can't be seen here.)
                for l in st.defs() {
                    if let Loc::Stack(o, _) = l {
                        *writes.entry(o).or_default() += 1;
                    }
                }
            }
        }
    }
    if !taken.iter().all(|&o| o >= 0) {
        // (An address of a local taken: anything may write through it.)
        return false;
    }
    homes.retain(|h| writes.get(&h.0) == Some(&1) && !taken.contains(&h.0));
    if homes.is_empty() {
        return false;
    }
    let mut changed = false;
    for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
        // (Not the store itself.)
        if matches!(&st.kind, StmtKind::Store(Expr::StackAddr(o), ..) | StmtKind::Assign(Loc::Stack(o, _), _)
            if homes.iter().any(|h| h.0 == *o))
        {
            continue;
        }
        for (o, w, p) in &homes {
            let (o, w) = (*o, *w);
            st.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Load(a, lw, _) if lw == w && matches!(*a, Expr::StackAddr(k) if k == o) => {
                        changed = true;
                        p.clone()
                    }
                    Expr::Loc(Loc::Stack(k, lw)) if k == o && lw == w => {
                        changed = true;
                        p.clone()
                    }
                    x => x,
                })
            });
        }
    }
    changed
}

/// A frame MSVC keeps in memory for its funclets, all of them brought in:
/// stores to a variable nothing reads (`var_18 = result;`, the copy kept
/// for an `__except` block that doesn't read it) left out, and a
/// parameter's home slot, given the parameter once and nothing else, read
/// as the parameter (`rdi = arg_10` in an `__except` block is `rdi = a2`).
fn frame_stores(f: &mut passes::Func) {
    use ir::{Expr, Loc, StmtKind};
    // Slots read (offset, width), slots whose address is taken.
    let mut read: Vec<(i64, i64)> = Vec::new();
    let mut taken: Vec<i64> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in st.uses() {
            if let Loc::Stack(o, w) = l {
                read.push((o, w as i64));
            }
        }
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        for e in exprs {
            fn walk(e: &Expr, read: &mut Vec<(i64, i64)>, taken: &mut Vec<i64>) {
                match e {
                    Expr::Load(a, w, _) if matches!(**a, Expr::StackAddr(_)) => {
                        let Expr::StackAddr(o) = **a else {
                            unreachable!()
                        };
                        read.push((o, *w as i64));
                    }
                    Expr::StackAddr(o) => taken.push(*o),
                    e => {
                        for c in e.children() {
                            walk(c, read, taken);
                        }
                    }
                }
            }
            walk(e, &mut read, &mut taken);
        }
    }
    if !taken.iter().all(|&o| o >= 0) {
        // (An address of a local taken: anything may read through it.)
        return;
    }
    let unread = |o: i64, w: i64| !read.iter().any(|&(r, rw)| r < o + w && o < r + rw);
    // Home slots given a parameter once.
    let mut homes: Vec<(i64, u8, Expr)> = Vec::new();
    let mut writes: crate::hmap::HashMap<i64, usize> = Default::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(o, w), v) | StmtKind::Store(Expr::StackAddr(o), v, w) => {
                *writes.entry(*o).or_default() += 1;
                if *o > 0 && matches!(v, Expr::Param(..)) {
                    homes.push((*o, *w, v.clone()));
                }
            }
            _ => {}
        }
    }
    homes.retain(|h| writes.get(&h.0) == Some(&1) && !taken.contains(&h.0));
    for b in &mut f.blocks {
        for st in &mut b.stmts {
            let drop = match &st.kind {
                StmtKind::Assign(Loc::Stack(o, w), v)
                | StmtKind::Store(Expr::StackAddr(o), v, w) => {
                    (*o < 0 && unread(*o, *w as i64) && !v.has_call())
                        || homes.iter().any(|h| h.0 == *o)
                }
                _ => false,
            };
            if drop {
                st.kind = StmtKind::Nop;
                continue;
            }
            for (o, w, p) in &homes {
                let (o, w, p) = (*o, *w, p.clone());
                st.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Load(a, lw, _)
                            if lw == w && matches!(*a, Expr::StackAddr(k) if k == o) =>
                        {
                            p.clone()
                        }
                        Expr::Loc(Loc::Stack(k, lw)) if k == o && lw == w => p.clone(),
                        x => x,
                    })
                });
            }
        }
    }
    f.simplify_all();
    passes::propagate(f);
}

/// A GCC or Clang landing pad's protected range as `try` blocks: its catch
/// clauses (each with its selector value; all at one landing pad in the
/// function), split into the blocks nested there, innermost first, where
/// a clause starts another range's list (the clauses of the blocks around
/// a catch's code, as GCC lists them for a range in it). None for a range
/// not written so (other actions than catches and cleanups, clauses at
/// several pads); none for a range in another's catch code whose clauses
/// are all that other range's outer blocks' (they hold it).
fn pad_groups(
    regions: &[crate::eh::Region],
    r: &crate::eh::Region,
    start: u64,
    end: u64,
    names: &dyn Fn(u64) -> Option<String>,
) -> Option<Vec<Vec<crate::eh::Action>>> {
    use crate::eh::Action;
    let catches = |r: &crate::eh::Region| -> Option<Vec<Action>> {
        let mut out = Vec::new();
        for a in &r.actions {
            match a {
                Action::Catch {
                    selector: Some(_), ..
                } => out.push(a.clone()),
                Action::Cleanup { .. } => {}
                _ => return None,
            }
        }
        let t = out.first()?.target();
        (out.iter().all(|a| a.target() == t) && t > start && t < end).then_some(out)
    };
    let mine = catches(r)?;
    // (Cleanups too only where the nested blocks are told apart.)
    let nested = !crate::switches::on("KIRE_PAD_NESTING_OFF");
    if !nested && r.actions.len() != mine.len() {
        return None;
    }
    let others: Vec<(u64, Vec<Action>)> = regions
        .iter()
        .filter(|q| q.begin != r.begin)
        .filter_map(|q| Some((q.begin, catches(q)?)))
        .collect();
    let key = |a: &Action| a.describe(names);
    if nested {
        // In another range's catch code (after its pad), with only clauses
        // of the blocks around it there: the other's blocks hold it.
        let pad_of = |l: &[Action]| l[0].target();
        for (_, q) in &others {
            if r.begin > pad_of(q)
                && q.len() > mine.len()
                && q[q.len() - mine.len()..]
                    .iter()
                    .zip(&mine)
                    .all(|(x, y)| key(x) == key(y))
            {
                return Some(Vec::new());
            }
        }
    }
    let starts: Vec<String> = others.iter().map(|(_, q)| key(&q[0])).collect();
    let mut groups = Vec::new();
    let mut i = 0;
    while i < mine.len() {
        let mut j = i + 1;
        while nested && j < mine.len() && !starts.contains(&key(&mine[j])) {
            j += 1;
        }
        if !nested {
            j = mine.len();
        }
        groups.push(mine[i..j].to_vec());
        i = j;
    }
    Some(groups)
}

/// A 32-bit MSVC function that registers its handler in its prologue
/// (`eh::pe32`): its entry.
fn eh32<'c>(obj: &Obj, ctx: &'c Ctx, start: u64) -> Option<&'c crate::eh::FuncEh> {
    if obj.bits64
        || obj.arch != crate::model::Arch::X86
        || crate::switches::on("KIRE_EH32_FRAME_KEEP")
    {
        return None;
    }
    ctx.eh.at_start(start).iter().find(|e| {
        e.handler.is_some()
            && matches!(e.scheme, crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Seh)
    })
}

/// Where a function of the binary came from, as far as its code and the
/// binary's tables say (change 504): the program's own, library code linked
/// in (its code one of a signature set's that come with Kire), or code the
/// compiler made (MSVC's funclets: catch and `__finally` blocks, filters,
/// unwinding, compiled as functions of their own; 32-bit MSVC's stubs that
/// name a function's exception tables for the runtime). A whole-program
/// export leaves the last two out (`export-c --all` keeps them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Program,
    Library,
    Compiler,
}

impl Origin {
    /// The word for it: `program`, `library`, `compiler`.
    pub fn word(self) -> &'static str {
        match self {
            Origin::Program => "program",
            Origin::Library => "library",
            Origin::Compiler => "compiler",
        }
    }
}

/// `Origin` of each of `funcs` (address, its code's signature), with why.
/// `callees`: the functions each calls or jumps to (change 509: with the
/// layout, they decide library code no set names, and set matches that are
/// the program's own code with the same instructions).
pub fn origins(
    obj: &Obj,
    ctx: &Ctx,
    funcs: &[(u64, Option<u64>)],
    callees: &HashMap<u64, Vec<u64>>,
) -> HashMap<u64, (Origin, String)> {
    let mut out: HashMap<u64, (Origin, String)> = HashMap::default();
    let starts: crate::hmap::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let name = |a: u64| (ctx.name_at)(a).unwrap_or_else(|| format!("sub_{a:x}"));
    for e in ctx.eh.iter() {
        // A funclet: its tables name the function it belongs to.
        if let Some(p) = e.parent
            && starts.contains(&e.start)
        {
            let role = e.role.clone().unwrap_or_else(|| "funclet".into());
            out.insert(e.start, (Origin::Compiler, format!("{role} of {}", name(p))));
        }
        // 32-bit MSVC: the stub a prologue registers (`mov eax, FuncInfo;
        // jmp __CxxFrameHandler3`), when it is a function of its own.
        if !obj.bits64
            && obj.arch == crate::model::Arch::X86
            && let Some(h) = e.handler
            && starts.contains(&h)
            && h != e.start
            && matches!(e.scheme, crate::eh::Scheme::Cxx3)
        {
            out.entry(h)
                .or_insert((Origin::Compiler, format!("the exception tables' stub of {}", name(e.start))));
        }
    }
    let (arch, os) = crate::sigs::target_of(obj);
    let known = crate::sigs::shipped(arch, os);
    for &(a, sig) in funcs {
        if out.contains_key(&a) {
            continue;
        }
        if let Some(s) = sig
            && let Some(n) = known.get(&s)
        {
            let what = match n {
                Some(n) => format!("library code ({n})"),
                None => "library code (one of several functions with this code)".to_string(),
            };
            out.insert(a, (Origin::Library, what));
        }
    }
    library_region(obj, funcs, callees, &mut out);
    startup(obj, ctx, funcs, &mut out);
    out
}

/// MSVC's linker lays out the object files of the program first and those
/// of the libraries after (change 509): the end of the code where set
/// matches are most of the functions is the C library and runtime linked in,
/// the functions there no set names (another toolset's version, code a set
/// misses) too. Outside it, a match whose code calls or jumps to a function
/// of the program's is the program's own with the same instructions (SDL's
/// `SDL_snprintf` as `_snprintf`; its dynamic API's `_DEFAULT` stubs as
/// `longjmp`), as are the matches calling it, in turn.
/// `KIRE_LIBRARY_REGION_OFF`.
fn library_region(
    obj: &Obj,
    funcs: &[(u64, Option<u64>)],
    callees: &HashMap<u64, Vec<u64>>,
    out: &mut HashMap<u64, (Origin, String)>,
) {
    if !msvc_linked(obj.data) && !gnu_linked(obj) {
        return;
    }
    let order: Vec<u64> = funcs
        .iter()
        .map(|f| f.0)
        .filter(|a| !matches!(out.get(a), Some((Origin::Compiler, _))))
        .collect();
    let matched: HashSet<u64> = out.iter().filter(|(_, (o, _))| *o == Origin::Library).map(|(a, _)| *a).collect();
    let compiler: HashSet<u64> = out.iter().filter(|(_, (o, _))| *o == Origin::Compiler).map(|(a, _)| *a).collect();
    let bounded = !msvc_linked(obj.data);
    let (range, wrong) = library_region_of(&order, &matched, &compiler, callees, bounded);
    for a in wrong {
        out.remove(&a);
    }
    if let Some((start, end)) = range {
        for &a in order.iter().filter(|a| **a >= start && **a <= end) {
            out.entry(a)
                .or_insert((Origin::Library, "library code (with the C library and runtime linked in, after the program's code)".into()));
        }
        // GNU-linked: after the region's start, a function only library
        // code calls (MinGW's `mbrtowc`, `_lock_file` after the last match,
        // before `main` and the `.cold` parts; change 515).
        if bounded {
            let mut callers: HashMap<u64, Vec<u64>> = HashMap::default();
            for (a, cs) in callees {
                for c in cs {
                    if c != a {
                        callers.entry(*c).or_default().push(*a);
                    }
                }
            }
            loop {
                let more: Vec<u64> = order
                    .iter()
                    .copied()
                    .filter(|a| *a >= start && !out.contains_key(a))
                    .filter(|a| {
                        callers.get(a).is_some_and(|cs| {
                            !cs.is_empty() && cs.iter().all(|c| matches!(out.get(c), Some((Origin::Library, _))))
                        })
                    })
                    .collect();
                if more.is_empty() {
                    break;
                }
                for a in more {
                    out.insert(a, (Origin::Library, "library code (only library code calls it)".into()));
                }
            }
        }
    }
}

/// Whether a file was linked by GNU ld (or a linker laying it out alike:
/// lld, gold): an executable or shared ELF file, or a PE file without
/// MSVC's Rich header (MinGW's), and `KIRE_GNU_LAYOUT_OFF` isn't set
/// (change 515). Its libraries' objects come after the program's too; the
/// C runtime's start-up objects first.
pub fn gnu_linked(obj: &Obj) -> bool {
    !crate::switches::on("KIRE_LIBRARY_REGION_OFF")
        && !crate::switches::on("KIRE_GNU_LAYOUT_OFF")
        && !obj.relocatable
        && (obj.is_elf() || (obj.format_name.starts_with("pe") && crate::build::rich_header(obj.data).is_empty()))
}

/// The C runtime's start-up code in a GNU-linked file (change 515), which
/// no signature set names (crt1's, crtstuff's, MinGW's crtexe): in ELF,
/// the entry point, the four functions crtstuff puts in front of the
/// program (`name_crt` names them in a stripped file), and the code in
/// `.init`, `.fini` and the linker's call stubs (`.plt`, MIPS's
/// `.MIPS.stubs`); in a PE file, the functions from the start of the code
/// up to the entry point (MinGW's `pre_c_init` ... `mainCRTStartup`), when
/// it is among the first 16. Library code, as `export-c` leaves it out.
fn startup(obj: &Obj, ctx: &Ctx, funcs: &[(u64, Option<u64>)], out: &mut HashMap<u64, (Origin, String)>) {
    if !gnu_linked(obj) {
        return;
    }
    let mut entry = obj.file.as_ref().map(object::Object::entry).unwrap_or(0);
    if obj.arch == crate::model::Arch::Arm {
        entry &= !1;
    }
    let mut order: Vec<u64> = funcs.iter().map(|f| f.0).collect();
    order.sort_unstable();
    let why = "library code (the C runtime's start-up)";
    if obj.is_elf() {
        const CRT: &[&str] = &["deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "_start", "__start", "_init", "_fini"];
        const STUBS: &[&str] = &[".init", ".fini", ".plt", ".plt.sec", ".plt.got", ".iplt", ".MIPS.stubs"];
        for &a in &order {
            let named = (ctx.name_at)(a).is_some_and(|n| CRT.contains(&n.as_str()));
            let section = obj
                .sections
                .iter()
                .find(|s| s.code && a >= s.vma && a < s.vma + s.size)
                .is_some_and(|s| STUBS.contains(&s.name.as_str()));
            if (named || a == entry || section) && !matches!(out.get(&a), Some((Origin::Compiler, _))) {
                out.insert(a, (Origin::Library, why.into()));
            }
        }
        return;
    }
    let Some(i) = order.iter().position(|a| *a == entry) else { return };
    if i >= 16 {
        return;
    }
    let first = obj.sections.iter().find(|s| s.code && entry >= s.vma && entry < s.vma + s.size);
    for &a in &order[..=i] {
        if first.is_some_and(|s| a >= s.vma) && !matches!(out.get(&a), Some((Origin::Compiler, _))) {
            out.insert(a, (Origin::Library, why.into()));
        }
    }
}

/// Whether a file's linker was MSVC's (it writes a Rich header), and
/// `library_region` is on.
pub fn msvc_linked(data: &[u8]) -> bool {
    !crate::switches::on("KIRE_LIBRARY_REGION_OFF") && !crate::build::rich_header(data).is_empty()
}

/// `library_region`'s work, on addresses: of the functions `addrs` (but
/// the compiler's), those a signature set matched, those the compiler made,
/// and who calls whom, where the library region is (first and last
/// address), and the matches that are the program's own code. The region:
/// the suffix by address with the most matches, less a quarter for each
/// function that isn't one; with `bounded` (a GNU-linked file, change
/// 515), the stretch anywhere with the most, so what follows the libraries
/// stays the program's (GCC's `main` in `.text.startup`, the `.cold` parts
/// in `.text.unlikely`, which MinGW's ld puts last). It needs 20 matches.
pub fn library_region_of(
    addrs: &[u64],
    matched: &HashSet<u64>,
    compiler: &HashSet<u64>,
    callees: &HashMap<u64, Vec<u64>>,
    bounded: bool,
) -> (Option<(u64, u64)>, HashSet<u64>) {
    let mut order: Vec<u64> = addrs.iter().copied().filter(|a| !compiler.contains(a)).collect();
    order.sort_unstable();
    order.dedup();
    let score = |a: &u64| if matched.contains(a) { 1.0 } else { -0.25 };
    let mut range: Option<(u64, u64)> = None;
    if bounded {
        // (The stretch with the highest sum: Kadane's.)
        let (mut best, mut acc, mut from) = (0.0f64, 0.0f64, 0usize);
        for (i, a) in order.iter().enumerate() {
            if acc <= 0.0 {
                acc = 0.0;
                from = i;
            }
            acc += score(a);
            if acc > best {
                best = acc;
                range = Some((order[from], *a));
            }
        }
    } else {
        let (mut best, mut acc) = (0.0f64, 0.0f64);
        for a in order.iter().rev() {
            acc += score(a);
            if acc > best {
                best = acc;
                range = Some((*a, u64::MAX));
            }
        }
    }
    if let Some((s, e)) = range
        && order.iter().filter(|a| **a >= s && **a <= e && matched.contains(*a)).count() < 20
    {
        range = None;
    }
    let region = |a: u64| range.is_some_and(|(s, e)| a >= s && a <= e);
    let mut wrong: HashSet<u64> = HashSet::default();
    loop {
        let more: Vec<u64> = order
            .iter()
            .copied()
            .filter(|&a| !region(a) && matched.contains(&a) && !wrong.contains(&a))
            .filter(|a| {
                callees.get(a).is_some_and(|cs| {
                    cs.iter().any(|c| {
                        *c != *a && !region(*c) && !compiler.contains(c) && (!matched.contains(c) || wrong.contains(c))
                    })
                })
            })
            .collect();
        if more.is_empty() {
            break;
        }
        wrong.extend(more);
    }
    (range, wrong)
}

/// Where a 32-bit MSVC function keeps its stack pointer for its handlers
/// (`mov [ebp-0x10], esp` for C++, `[ebp-0x18]` for `__try`): the
/// instruction, whose stack is the one its catch and `__except` blocks run
/// with.
fn eh32_saved_sp(obj: &Obj, start: u64) -> Option<u64> {
    let sec = obj
        .sections
        .iter()
        .find(|s| s.code && start >= s.vma && start < s.vma + s.data.len() as u64)?;
    let off = (start - sec.vma) as usize;
    let d = &sec.data[off..sec.data.len().min(off + 64)];
    (0..d.len().saturating_sub(2))
        .find(|&i| d[i] == 0x89 && d[i + 1] == 0x65 && matches!(d[i + 2], 0xf0 | 0xe8))
        .map(|i| start + i as u64)
}

/// Where FuncInfo's (x64) catch funclets say the function goes on: the
/// address each loads for its return (`lea rax, [rip + ...]`) in the
/// function, with the protected code it is for. Known before the funclets
/// are brought in, so nothing is worked out past it from the code before
/// (`var_14 = 1; return var_14;` isn't `return 1` when a catch stores 2).
fn fh3_resumes(obj: &Obj, ctx: &Ctx, start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_FH3_RESUMES_OFF") || !obj.bits64 {
        return out;
    }
    for e in ctx
        .eh
        .iter()
        .filter(|e| e.start == start && e.scheme == crate::eh::Scheme::Cxx3)
    {
        for r in &e.regions {
            for a in &r.actions {
                let crate::eh::Action::Catch { target, .. } = a else {
                    continue;
                };
                let Some(fe) = ctx
                    .eh
                    .iter()
                    .find(|x| x.start == *target && x.parent == Some(start) && x.end > x.start)
                else {
                    continue;
                };
                let Some(sec) = obj
                    .sections
                    .iter()
                    .find(|s| s.code && fe.start >= s.vma && fe.end <= s.vma + s.data.len() as u64)
                else {
                    continue;
                };
                let code = &sec.data[(fe.start - sec.vma) as usize..(fe.end - sec.vma) as usize];
                for i in 0..code.len().saturating_sub(6) {
                    if code[i..i + 3] == [0x48, 0x8d, 0x05] {
                        let d = i32::from_le_bytes([
                            code[i + 3],
                            code[i + 4],
                            code[i + 5],
                            code[i + 6],
                        ]);
                        let to = (fe.start + i as u64 + 7).wrapping_add(d as i64 as u64);
                        if to > start && to < end {
                            out.push((to, r.begin));
                        }
                    }
                }
            }
        }
    }
    out
}

/// A 32-bit MSVC function's handler frame, no code of the program's: the
/// registration on the stack (`var_10[1] = sub_40215d; var_10[0] =
/// __readfsdword(0); __writefsdword(0, var_10);`), its removal before each
/// return, the state or try level stored at `[ebp-4]`, the stack pointer
/// kept for the handlers, an `__except` block's taking it back.
fn eh32_frame_code(f: &mut passes::Func, fe: &crate::eh::FuncEh, ctx: &Ctx) {
    use ir::{Callee, Expr, Loc, StmtKind};
    // (Offsets from the stack pointer on entry: ebp is -4.)
    let slots: &[i64] = if fe.scheme == crate::eh::Scheme::Seh {
        &[-8, -0xc, -0x10, -0x14, -0x1c]
    } else if !crate::switches::on("KIRE_EH_PROLOG_OFF")
        && !fe.regions.iter().flat_map(|r| &r.actions).any(|a| matches!(a, crate::eh::Action::Catch { .. }))
    {
        // (Nothing to catch: no stack pointer kept at `[ebp-0x10]`, a
        // variable of the function's there.)
        &[-8, -0xc, -0x10]
    } else {
        &[-8, -0xc, -0x10, -0x14]
    };
    let in_slot = |o: i64| slots.iter().any(|&x| o >= x && o < x + 4);
    let fs = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| {
            if let Expr::Call(c, _) = x
                && matches!(&**c, Callee::Named(n) if n.starts_with("__readfs"))
            {
                hit = true;
            }
        });
        hit
    };
    // (MSVC's shared prologue and epilogue, `__SEH_prolog4` and
    // `__SEH_epilog4`: what they do to the frame is followed already.)
    let shared = |a: u64| {
        let n = (ctx.name_at)(a).unwrap_or_default();
        let n = n.trim_start_matches('_');
        let code = (ctx.read)(a, 12).unwrap_or_default();
        n.starts_with("SEH_prolog4")
            || n.starts_with("SEH_epilog4")
            || (code.len() >= 12
                && code[0] == 0x68
                && code[5..12] == [0x64, 0xff, 0x35, 0, 0, 0, 0])
            || code.starts_with(&[0x8b, 0x4d, 0xf0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x59, 0x5f])
    };
    for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
        let it = match &st.kind {
            StmtKind::Call {
                callee: Callee::Named(n),
                ..
            } => n.starts_with("__writefs"),
            StmtKind::Call {
                callee: Callee::Addr(a),
                tail: false,
                ..
            } => shared(*a),
            StmtKind::Assign(Loc::Stack(o, _), _) => in_slot(*o),
            StmtKind::Store(Expr::StackAddr(o), _, _) => in_slot(*o),
            StmtKind::Assign(Loc::Reg(_), e) => fs(e),
            _ => false,
        };
        if it {
            st.kind = StmtKind::Nop;
        }
    }
    // A `__finally` block is code the function calls on its way out of the
    // block (`call` into itself) and the runtime while unwinding: the block
    // written once, as `__finally`; its return the end of the block. A
    // constant filter (`mov eax, 1; ret`) is said in the `__except`.
    let finals: Vec<u64> = fe
        .regions
        .iter()
        .flat_map(|r| r.actions.iter())
        .filter_map(|a| match a {
            crate::eh::Action::Finally { target } => Some(*target),
            _ => None,
        })
        .collect();
    let mut body: Vec<usize> = Vec::new();
    for t in &finals {
        if let Some(i) = f.index_of(*t) {
            body.extend(f.rpo_from(i));
        }
    }
    let in_body: crate::hmap::HashSet<u64> = body
        .iter()
        .flat_map(|&b| {
            f.blocks[b]
                .stmts
                .iter()
                .flat_map(|s| s.addrs.iter().copied())
        })
        .collect();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for st in &mut b.stmts {
            match &st.kind {
                StmtKind::Call {
                    callee: Callee::Addr(a),
                    ..
                } if in_body.contains(a) => st.kind = StmtKind::Nop,
                StmtKind::Return(_) if body.contains(&bi) => st.kind = StmtKind::Return(None),
                _ => {}
            }
        }
    }
    for &a in &fe.const_filters {
        if let Some(i) = f.index_of(a) {
            for st in &mut f.blocks[i].stmts {
                st.kind = StmtKind::Nop;
            }
        }
    }
}

/// 32-bit MSVC catch blocks (code of the function's) end by returning the
/// address the function goes on at: that address, as for x64's funclets
/// (a jump where only the catch goes, else where the `try` statement goes
/// on). Whether any was found.
fn eh32_catch_exits(
    f: &mut passes::Func,
    fe: &crate::eh::FuncEh,
    conts: &mut crate::hmap::HashMap<u64, u64>,
) -> bool {
    use ir::{Expr, StmtKind};
    fn addr(e: &Expr) -> Option<u64> {
        match e {
            Expr::Global(a) | Expr::Const(a, _) => Some(*a),
            Expr::Bin(ir::BinOp::Add, x, y, _) => Some(addr(x)?.wrapping_add(addr(y)?)),
            _ => None,
        }
    }
    let mut found = false;
    let clauses: Vec<(u64, Vec<u64>)> = fe
        .regions
        .iter()
        .flat_map(|r| r.actions.iter())
        .filter_map(|a| match a {
            crate::eh::Action::Catch { target, conts, .. } => Some((*target, conts.clone())),
            _ => None,
        })
        .collect();
    // (A catch block in another goes on in that one's code, which then
    // goes on where it does.)
    let all: Vec<u64> = clauses.iter().flat_map(|c| c.1.iter().copied()).collect();
    let mut again = true;
    let mut rounds = 0;
    while again && rounds < 8 {
        again = false;
        rounds += 1;
        for (t, cs) in &clauses {
            let (t, cs) = (*t, cs);
            let Some(ti) = f.index_of(t) else { continue };
            for b in f.rpo_from(ti) {
                let k = f.blocks[b].stmts.len();
                for j in 0..k {
                    let StmtKind::Return(Some(e)) = &f.blocks[b].stmts[j].kind else {
                        continue;
                    };
                    let Some(a) = addr(e).filter(|a| cs.contains(a) || all.contains(a)) else {
                        continue;
                    };
                    found = true;
                    let only_here = f.index_of(a).is_some_and(|ai| {
                        f.blocks[ai]
                            .preds
                            .iter()
                            .all(|&p| f.rpo_from(ti).contains(&p))
                    });
                    f.blocks[b].stmts[j].kind =
                        if only_here && !crate::switches::on("KIRE_CATCH_EXITS_OFF") {
                            again = true;
                            StmtKind::Jump(a)
                        } else {
                            conts.insert(t, a);
                            StmtKind::Return(None)
                        };
                }
            }
        }
        if again {
            f.link();
        }
    }
    found
}

/// A block that only returns a register, reached from blocks that each set
/// it to a number last: each of them returns its number instead.
fn split_returned_numbers(g: &mut passes::Func) {
    use ir::{Expr, StmtKind};
    // (One set in the same block: `result = 1; return (int32_t)result;`.)
    for b in &mut g.blocks {
        let Some(k) = b
            .stmts
            .iter()
            .rposition(|s| matches!(s.kind, StmtKind::Return(Some(_))))
        else {
            continue;
        };
        let StmtKind::Return(Some(e)) = &b.stmts[k].kind else {
            continue;
        };
        let inner = match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, ..) => &**x,
            e => e,
        };
        let Expr::Loc(l) = inner else { continue };
        let l = *l;
        let Some(j) = b.stmts[..k].iter().rposition(|s| s.defs().contains(&l)) else {
            continue;
        };
        if let StmtKind::Assign(_, v @ Expr::Const(..)) = &b.stmts[j].kind {
            b.stmts[k].kind = StmtKind::Return(Some(v.clone()));
        }
    }
    let mut changed = false;
    for ri in 0..g.blocks.len() {
        let live: Vec<&ir::Stmt> = g.blocks[ri]
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        let [ret] = live.as_slice() else { continue };
        let StmtKind::Return(Some(e)) = &ret.kind else {
            continue;
        };
        let Expr::Loc(l) = (match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, ..) => &**x,
            e => e,
        }) else {
            continue;
        };
        let (l, ret) = (*l, (*ret).clone());
        let rstart = g.blocks[ri].start;
        let preds = g.blocks[ri].preds.clone();
        let mut split = 0;
        for &p in &preds {
            if p == ri {
                continue;
            }
            let b = &mut g.blocks[p];
            let Some(k) = b.stmts.iter().rposition(|s| s.defs().contains(&l)) else {
                continue;
            };
            let StmtKind::Assign(_, v @ Expr::Const(..)) = &b.stmts[k].kind else {
                continue;
            };
            let v = v.clone();
            let last = b
                .stmts
                .iter()
                .rposition(|s| !matches!(s.kind, StmtKind::Nop));
            let tail = match last.map(|i| &b.stmts[i].kind) {
                Some(StmtKind::Jump(t)) if *t == rstart => last,
                Some(StmtKind::Jump(_) | StmtKind::Branch(..) | StmtKind::Return(_)) => continue,
                _ => None,
            };
            let mut r = ret.clone();
            r.kind = StmtKind::Return(Some(v));
            match tail {
                Some(i) => b.stmts[i] = r,
                None => b.stmts.push(r),
            }
            changed = true;
            split += 1;
        }
        // (Nothing goes there any more: no code left.)
        if split > 0 && split == preds.len() {
            for st in &mut g.blocks[ri].stmts {
                st.kind = StmtKind::Nop;
            }
        }
    }
    if changed {
        g.link();
    }
}

/// A catch block can't return from the function: the compiler has it
/// store the value in a slot and go on where the function returns that
/// slot (`var_24 = 1;` ... `return var_24;`). Each brought-in clause
/// ending so returns the value itself, and where the slot's only other
/// value is set once before (`var_24 = 0;`), the function returns that.
fn catch_returns(f: &mut passes::Func, conts: &crate::hmap::HashMap<u64, u64>) {
    use ir::{Expr, Loc, StmtKind};
    let slot_of = |e: &Expr| -> Option<(i64, u8)> {
        let e = match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => &**x,
            e => e,
        };
        match e {
            Expr::Loc(Loc::Stack(o, w)) => Some((*o, *w)),
            Expr::Load(a, w, _) => match &**a {
                Expr::StackAddr(o) => Some((*o, *w)),
                _ => None,
            },
            _ => None,
        }
    };
    let funclets: Vec<u64> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|c| c.1))
        .filter(|t| f.entry_notes.contains_key(t))
        .collect();
    // Where the clauses go on: the function's return of one slot, with
    // nothing between.
    let mut slot: Option<(i64, u8, usize)> = None;
    for t in &funclets {
        let Some(&c) = conts.get(t) else { return };
        let Some((i, k)) = f.blocks.iter().enumerate().find_map(|(i, b)| {
            (!funclets.contains(&b.start))
                .then(|| {
                    b.stmts
                        .iter()
                        .position(|s| s.addrs.contains(&c) && !matches!(s.kind, StmtKind::Jump(_)))
                        .map(|k| (i, k))
                })
                .flatten()
        }) else {
            return;
        };
        let rest: Vec<&ir::Stmt> = f.blocks[i].stmts[k..]
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        let [r] = rest.as_slice() else { return };
        let StmtKind::Return(Some(v)) = &r.kind else {
            return;
        };
        let Some((o, w)) = slot_of(v) else { return };
        if slot.is_some_and(|x| x.0 != o) {
            return;
        }
        slot = Some((o, w, i));
    }
    let Some((o, w, _)) = slot else { return };
    // (Its address taken, not only read or written through: anything
    // could set it.)
    fn taken(e: &Expr, o: i64) -> bool {
        match e {
            Expr::StackAddr(a) => *a == o,
            Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(_)) => false,
            e => e.children().into_iter().any(|c| taken(c, o)),
        }
    }
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        if exprs.iter().any(|e| taken(e, o)) {
            return;
        }
    }
    let sets = |st: &ir::Stmt| -> Option<Expr> {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(a, aw), v) if *a == o && *aw == w => Some(v.clone()),
            StmtKind::Store(Expr::StackAddr(a), v, aw) if *a == o && *aw == w => Some(v.clone()),
            _ => None,
        }
    };
    // Each clause's code: its last setting of the slot, then its end.
    let starts: Vec<usize> = (0..f.blocks.len())
        .filter(|&i| funclets.contains(&f.blocks[i].start))
        .collect();
    let mut all = !starts.is_empty();
    for i in 0..f.blocks.len() {
        let in_clause = {
            // (A block of a clause: reached from its start.)
            starts
                .iter()
                .any(|&s| s == i || f.blocks[s].succs.contains(&i))
        };
        if !in_clause {
            continue;
        }
        let b = &mut f.blocks[i];
        let Some(k) = b
            .stmts
            .iter()
            .rposition(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            continue;
        };
        if !matches!(b.stmts[k].kind, StmtKind::Return(None)) {
            continue;
        }
        let Some(j) = b.stmts[..k]
            .iter()
            .rposition(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            all = false;
            continue;
        };
        match sets(&b.stmts[j]) {
            Some(v) => {
                b.stmts[j].kind = StmtKind::Nop;
                b.stmts[k].kind = StmtKind::Return(Some(v));
            }
            None => all = false,
        }
    }
    if !all {
        return;
    }
    // The function's own value, set once before (and nowhere else).
    let mut set_at: Vec<(usize, usize, Expr)> = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        for (k, st) in b.stmts.iter().enumerate() {
            if let Some(v) = sets(st) {
                set_at.push((i, k, v));
            }
        }
    }
    if let [(i, k, v)] = set_at.as_slice()
        && matches!(v, Expr::Const(..))
    {
        let (i, k, v) = (*i, *k, v.clone());
        f.blocks[i].stmts[k].kind = StmtKind::Nop;
        for b in &mut f.blocks {
            for st in &mut b.stmts {
                if let StmtKind::Return(Some(r)) = &st.kind
                    && slot_of(r).is_some_and(|x| x.0 == o)
                {
                    st.kind = StmtKind::Return(Some(v.clone()));
                }
            }
        }
    }
}

/// Blocks the compiler shared between paths copied back where that saves
/// `goto`s: all at once, else one by one (in smaller functions); kept only
/// when there are fewer.
fn fewest_gotos(mut f: passes::Func) -> passes::Func {
    let rounds: usize = crate::switches::var("KIRE_SPLIT_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    // (Copies that leave as many: one may let the next save one.)
    let ties = !crate::switches::on("KIRE_SPLIT_NO_TIES");
    let limit: usize = crate::switches::var("KIRE_SPLIT_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    // (Copies can make tests that only lead to each other.)
    let remerge = |g: &mut passes::Func| {
        if !crate::switches::on("KIRE_SPLIT_NO_REMERGE") {
            passes::merge_condition_regions(g);
        }
    };
    let count = |g: &passes::Func| {
        let mut st = structure::Structurer::new(g);
        let nodes = st.run_for_gotos();
        (structure::count_gotos(&nodes), st.gotos.clone())
    };
    let (mut gotos, mut targets) = count(&f);
    let mut best: Option<(passes::Func, usize)> = None;
    let orig = ties.then(|| f.clone());
    let mut tried: crate::hmap::HashSet<usize> = Default::default();
    // (Fewest copies first: one block copied that saves as many `goto`s as
    // copying them all, the smallest, rather than every candidate at once:
    // gcc's `lua_isnumber` had its shared tail copied into each way in,
    // where copying one small block on two ways leaves none.)
    let smallest = !crate::switches::on("KIRE_SPLIT_ALL_FIRST");
    for _ in 0..rounds {
        if gotos == 0 {
            break;
        }
        let cands = structure::split_candidates(&f, &targets);
        if smallest {
            let mut pick: Option<(usize, usize, passes::Func, crate::hmap::HashSet<usize>)> = None;
            // (A block, or a tail of several with its tests and loops:
            // change 938.)
            for (&c, region) in cands.iter().take(32).flat_map(|c| [(c, false), (c, true)]) {
                let mut g = f.clone();
                let cost = if !region && structure::split_shared(&mut g, &[c]) {
                    structure::copy_cost(&f, c)
                } else if region && structure::split_region(&mut g, c) {
                    structure::region_cost(&f, c)
                } else {
                    continue;
                };
                remerge(&mut g);
                let (after, t2) = count(&g);
                if after < gotos && pick.as_ref().is_none_or(|p| (after, cost) < (p.0, p.1)) {
                    pick = Some((after, cost, g, t2));
                }
            }
            if let Some((after, _, g, t2)) = pick {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                continue;
            }
        }
        let mut g = f.clone();
        if structure::split_shared(&mut g, &cands) {
            remerge(&mut g);
            let (after, t2) = count(&g);
            if after < gotos {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                continue;
            }
        }
        if f.blocks.len() > limit {
            break;
        }
        let mut moved = false;
        let mut tie: Option<(passes::Func, usize, crate::hmap::HashSet<usize>, usize)> = None;
        for (&c, region) in cands.iter().take(32).flat_map(|c| [(c, false), (c, true)]) {
            let mut g = f.clone();
            let done = if region {
                structure::split_region(&mut g, c)
            } else {
                structure::split_shared(&mut g, &[c])
            };
            if !done {
                continue;
            }
            remerge(&mut g);
            let (after, t2) = count(&g);
            if after < gotos {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                moved = true;
                break;
            }
            if ties && after == gotos && tie.is_none() && !tried.contains(&c) {
                tie = Some((g, after, t2, c));
            }
        }
        if !moved {
            let Some((g, after, t2, c)) = tie else { break };
            tried.insert(c);
            (f, gotos, targets) = (g, after, t2);
        }
    }
    // The fewest found (ties alone gain nothing: as it was).
    match (best, orig) {
        (Some((g, _)), _) => f = g,
        (None, Some(o)) => f = o,
        _ => {}
    }
    f
}

/// A struct declaration for the pointer `var` of the function at `start`
/// (`a1`, `rbx`, `rax_2`, `var_18`, as the decompiled code calls it), from
/// the offsets it is read and written at; the struct is called `name`.
pub fn struct_from_usage(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    var: &str,
    name: &str,
) -> Result<String, String> {
    let (f, bits) = final_ir(obj, ctx, start, size)?;
    let conv = f.conv;
    let go_abi = ctx.go_abi;
    let reg_name = move |r: u8, w: u8| match conv {
        Conv::GoAmd64 if r == 14 => "g".to_string(),
        Conv::GoArm64 if r == 28 => "g".to_string(),
        Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
        Conv::Aapcs64 | Conv::GoArm64 => arm64::reg_name(r, w),
        Conv::Aapcs32 => arm32::reg_name(r, w),
        Conv::O32 => mips::reg_name(r, w),
        _ => x86::reg_name(r, bits, w),
    };
    let var = var.trim();
    let p = match var.strip_prefix('a').and_then(|n| n.parse::<u32>().ok()) {
        Some(n) if n >= 1 && (n as usize) <= f.params.len() => recover::Pointer {
            vars: recover::param_places(&f, n - 1),
            param: Some(n - 1),
        },
        _ => recover::Pointer {
            vars: vec![
                var_key(var, &f, &reg_name).ok_or_else(|| format!("no variable {var} here"))?,
            ],
            param: None,
        },
    };
    // Its use here, and in the functions it is passed to (two levels
    // down).
    let mut use_ = recover::usage(&f, &p);
    let mut seen: crate::hmap::HashSet<u64> = crate::hmap::HashSet::from_iter([start]);
    let mut todo: Vec<(u64, u32, u32)> = recover::passed_to(&f, &p)
        .into_iter()
        .map(|(t, k)| (t, k, 1))
        .collect();
    while let Some((t, k, depth)) = todo.pop() {
        if !seen.insert(t) {
            continue;
        }
        // Its size isn't known here: followed from its start.
        let Ok((g, _)) = final_ir(obj, ctx, t, 0) else {
            continue;
        };
        let q = recover::Pointer {
            vars: recover::param_places(&g, k),
            param: Some(k),
        };
        if depth < 2 {
            todo.extend(
                recover::passed_to(&g, &q)
                    .into_iter()
                    .map(|(t, k)| (t, k, depth + 1)),
            );
        }
        use_.merge(recover::usage(&g, &q));
    }
    // If the pointer already has a known struct type (or `name` is already a
    // declared struct in `ctx.types`), merge its existing fields and offer
    // only the missing ones.
    let types = ctx.types.borrow();
    let user_ty_name = ctx
        .user_vars
        .borrow()
        .get(&start)
        .and_then(|vs| vs.iter().find(|v| v.var == var || v.name.as_deref() == Some(var)))
        .and_then(|v| v.ty.as_deref())
        .map(|t| {
            let s = t.trim().trim_end_matches('*').trim();
            s.strip_prefix("struct ").unwrap_or(s).to_string()
        });
    let existing = types
        .records
        .get(name)
        .or_else(|| user_ty_name.as_deref().and_then(|s| types.records.get(s)));
    let merged_name = existing.map(|r| r.name.as_str()).unwrap_or(name);
    use_.declare_merging(merged_name, f.full, existing)
        .map_err(|e| format!("{var}: {e}"))
}

/// A variable by the name the decompiler gives it: `var_18` and `arg_8`
/// (stack slots), or a register (`rbx`, `ebx`, `x19`).
fn var_key(
    name: &str,
    f: &passes::Func,
    reg_name: &dyn Fn(u8, u8) -> String,
) -> Option<typing::Var> {
    let name = name.trim();
    if let Some(h) = name.strip_prefix("var_") {
        return i64::from_str_radix(h, 16)
            .ok()
            .map(|o| typing::Var::Stack(-o));
    }
    if let Some(h) = name.strip_prefix("arg_") {
        return i64::from_str_radix(h, 16).ok().map(typing::Var::Stack);
    }
    // The registers the function uses, and their values kept apart
    // (`rax_2`).
    for (r, n) in print::reg_vars(f) {
        for w in [f.full, 4, 2, 1] {
            if print::web_name(&reg_name(r, w), n) == name {
                return Some(if n == 0 {
                    typing::Var::Reg(r)
                } else {
                    typing::Var::Web(r, n)
                });
            }
        }
    }
    None
}

fn matches(name: &str, addr: u64, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    let p = pattern.trim_start_matches("0x");
    if u64::from_str_radix(p, 16).is_ok_and(|a| a == addr) {
        return true;
    }
    if pattern.contains(['*', '?']) {
        glob(pattern.as_bytes(), name.as_bytes())
    } else {
        name.contains(pattern)
    }
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
        _ => false,
    }
}

/// GCC's `f.cold`, the part of `f` with its unlikely code: `f` and what is
/// after it (`.cold`).
pub fn cold_of(name: &str) -> Option<(&str, &str)> {
    let i = name.find(".cold")?;
    let rest = &name[i + 5..];
    (i > 0 && (rest.is_empty() || rest.starts_with('.')) && !crate::switches::on("KIRE_COLD_PARTS_AS_FUNCTIONS")).then(|| name.split_at(i))
}

/// Each `.cold` part by the name its function has, `Session::cli.cold`:
/// demangled they had the function's own, which was then the one with its
/// address after it (`Session::cli_1c5c0`), and wasn't found to have the
/// part, so the code jumping there and back read as calls. `raw`: the
/// functions by their symbols. Change 1016, `KIRE_COLD_PARTS_AS_FUNCTIONS`.
pub fn name_cold_parts<'a, S: std::hash::BuildHasher>(
    raw: impl Iterator<Item = (&'a str, u64)>,
    names: &std::collections::HashMap<u64, String, S>,
) -> Vec<(u64, String)> {
    // (Not two static functions of one name: whose part is whose isn't said.)
    let mut at: HashMap<&str, Option<u64>> = HashMap::default();
    for (n, a) in raw {
        at.entry(n).and_modify(|x| *x = x.filter(|x| *x == a)).or_insert(Some(a));
    }
    at.iter()
        .filter_map(|(n, a)| {
            let (of, rest) = cold_of(n)?;
            Some(((*a)?, format!("{}{rest}", names.get(&(*at.get(of)?)?)?)))
        })
        .collect()
}

/// The names of functions (from the function finder) and data (symbols).
pub fn names_of(
    obj: &Obj,
    found: &crate::functions::Functions,
    demangle: bool,
) -> HashMap<u64, String> {
    use object::{Object, ObjectSymbol};
    let mut names: HashMap<u64, String> = HashMap::default();
    if let Some(file) = obj.file.as_ref() {
        for s in file.symbols().chain(file.dynamic_symbols()) {
            if s.is_definition()
                && let Ok(n) = s.name()
                && !n.is_empty()
                && s.kind() != object::SymbolKind::Section
                && s.kind() != object::SymbolKind::File
                // (Not an absolute symbol at 0: an ELF version's name,
                // `GLIBC_2.17`, which had named every 0 read from memory,
                // a TLS offset in the GOT printed `x1 = GLIBC_2.17;`, C
                // that doesn't compile: change 595.)
                && !(s.address() == 0
                    && s.section() == object::SymbolSection::Absolute
                    && !crate::switches::on("KIRE_ABS_ZERO_NAMES"))
            {
                names.entry(s.address()).or_insert_with(|| n.to_string());
            }
        }
    }
    // Unnamed functions with the code of a library function (the
    // signature sets that come with Kire): its name.
    let (arch, os) = crate::sigs::target_of(obj);
    let shipped = crate::sigs::shipped(arch, os);
    for f in &found.list {
        let label = match &f.import {
            Some(imp) => imp.name.clone(),
            None => match (&f.name, f.sig.and_then(|s| shipped.get(&s))) {
                (None, Some(Some(n))) => n.clone(),
                _ => f.label(),
            },
        };
        names.insert(f.address, label);
    }
    // Data the debug file names (PDB globals, vtables).
    for (a, _, n) in &found.data {
        names.entry(*a).or_insert_with(|| n.clone());
    }
    if demangle {
        let raw: Vec<(String, u64)> = names.iter().map(|(a, n)| (n.clone(), *a)).collect();
        for v in names.values_mut() {
            if cold_of(v).is_some() {
                continue;
            }
            let d = crate::symbols::demangle_any(v);
            // Functions by their qualified name (`zoo::Dog::sound`); other
            // demangled names (`vtable for X`) aren't C names: keep those.
            // Rust's names have no arguments, and a trait's method has
            // spaces (`<rg::Foo as core::fmt::Debug>::fmt`).
            let rust = v.starts_with("_R") || (v.starts_with("_ZN") && v.contains("17h"));
            if let Some(n) = static_local(&d).filter(|_| !rust) {
                *v = n;
            } else if d.contains('(') && !rust {
                *v = qualified_name(&d).to_string();
            } else if !d.contains(' ') || rust {
                *v = d;
            }
        }
        // Two of one name (overloads, static functions in different
        // files): the first by it, the others with their address after it,
        // as a project names them (`serve::binary_names`).
        let mut by_name: HashMap<String, Vec<u64>> = HashMap::default();
        for (a, n) in &names {
            by_name.entry(n.clone()).or_default().push(*a);
        }
        for (n, mut addrs) in by_name {
            if addrs.len() < 2 {
                continue;
            }
            addrs.sort_unstable();
            for a in &addrs[1..] {
                names.insert(*a, format!("{n}_{a:x}"));
            }
        }
        for (a, n) in name_cold_parts(raw.iter().map(|(n, a)| (n.as_str(), *a)), &names) {
            names.insert(a, n);
        }
    }
    names
}

/// Does the function at `a` return a float, as far as its prototype or the
/// analysis says (None: nothing known)?
/// Whether the function at `a` returns a 64-bit integer, by its prototype
/// (on 32-bit code: in edx:eax, r1:r0).
pub fn returns_int64(ctx: &Ctx, a: u64) -> bool {
    ctx.callee_proto(&ir::Callee::Addr(a)).is_some_and(|p| {
        p.ret.size == 8 && matches!(p.ret.kind, proto::TKind::Int | proto::TKind::Uint)
    })
}

/// How wide the `float` or `double` one of the binary's functions gives
/// is, as the C declares it (`float_ret`).
pub fn float_result_width(ctx: &Ctx, a: u64) -> Option<u8> {
    if returns_float(ctx, a) != Some(true) {
        return None;
    }
    let size = match ctx.callee_proto(&ir::Callee::Addr(a)) {
        Some(p) => p.ret.size,
        None if crate::switches::on("KIRE_FLOAT_DECL_OFF") => 8,
        None => ctx.known_ref().get(&a).and_then(|s| s.ret_type.as_ref()).map_or(8, |t| t.size),
    };
    matches!(size, 4 | 8).then_some(size as u8)
}

pub fn returns_float(ctx: &Ctx, a: u64) -> Option<bool> {
    if let Some(p) = ctx.callee_proto(&ir::Callee::Addr(a)) {
        return Some(!p.ret.is_void() && p.ret.is_float());
    }
    let from = |s: &passes::Summary| match &s.ret_type {
        Some(t) => t.is_float(),
        // (In xmm0 or on the x87 stack; in rax or nowhere, not. AArch64's
        // v0, 32-bit ARM's d0 and MIPS's $f0 too, unless
        // `KIRE_RETURNS_FLOAT_X86_ONLY`: change 489.)
        None => matches!(s.ret, Some(ir::Loc::Reg(r)) if r == 16 || r == simplify::FPU0
            || (!crate::switches::on("KIRE_RETURNS_FLOAT_X86_ONLY")
                && if ctx.x86 {
                    false
                } else if ctx.mips.is_some() {
                    r == mips::D0
                } else if ctx.arm32 {
                    r == arm32::D0
                } else {
                    r == arm64::V0
                })),
    };
    if let Some(s) = ctx.known_ref().get(&a) {
        return Some(from(s));
    }
    let sums = ctx.summaries.borrow();
    let s = sums.iter().find(|(k, _)| k.0 == a)?.1.as_ref()?;
    Some(from(s))
}

/// An AROS library stub (`mov eax, [aroscbase]; jmp [eax - 0x14]`): the
/// library, the function's place in its vector table, and the base it
/// goes through, as a note.
pub(crate) fn library_stub(obj: &Obj, ctx: &Ctx, start: u64) -> Option<String> {
    let (base, off) = library_stub_parts(obj, start)?;
    let name = (ctx.name_at)(base)?;
    let lib = name.strip_suffix("base").filter(|l| !l.is_empty())?;
    Some(format!(
        "an AROS library stub: {lib}.library's function at -0x{:x} of its base (vector {}), through {name}",
        -off,
        -off / 4
    ))
}

/// `mov reg, [base]; jmp [reg - N]` at `start` (32-bit x86): the
/// address the base is read from, and the jump's offset from it.
pub(crate) fn library_stub_parts(obj: &Obj, start: u64) -> Option<(u64, i64)> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
    if obj.arch != Arch::X86 || crate::switches::on("KIRE_LIBRARY_STUBS_OFF") {
        return None;
    }
    let s = obj
        .sections
        .iter()
        .find(|s| s.code && s.contents && start >= s.vma && start < s.vma + s.data.len() as u64)?;
    let bytes = &s.data[(start - s.vma) as usize..];
    let mut dec = Decoder::with_ip(
        32,
        &bytes[..bytes.len().min(16)],
        start,
        DecoderOptions::NONE,
    );
    let a = dec.decode();
    let b = dec.decode();
    let reg = a.op0_register();
    let ok = a.mnemonic() == Mnemonic::Mov
        && a.op0_kind() == OpKind::Register
        && a.op1_kind() == OpKind::Memory
        && a.memory_base() == Register::None
        && a.memory_index() == Register::None
        && b.mnemonic() == Mnemonic::Jmp
        && b.op0_kind() == OpKind::Memory
        && b.memory_base() == reg
        && b.memory_index() == Register::None
        && (b.memory_displacement32() as i32) < 0;
    ok.then(|| {
        (
            a.memory_displacement32() as u64,
            b.memory_displacement32() as i32 as i64,
        )
    })
}

/// The name of a function's own static variable, `Exp::Blank()::e`, as
/// `Exp::Blank::e`, and of what the compiler keeps beside it (`guard
/// variable for Exp::Blank()::e`): cut at the arguments they had the
/// function's own. Change 1012, `KIRE_STATIC_LOCALS_BY_FUNCTION`.
pub fn static_local(demangled: &str) -> Option<String> {
    let (rest, tail) = [("guard variable for ", "_guard"), ("reference temporary #", "_temp")]
        .iter()
        .find_map(|(p, t)| demangled.strip_prefix(p).map(|r| (r, *t)))
        .unwrap_or((demangled, ""));
    let rest = if tail == "_temp" { rest.split_once(" for ")?.1 } else { rest };
    let (f, var) = rest.rsplit_once("::")?;
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let f = f.strip_suffix(" const").unwrap_or(f);
    if !f.ends_with(')') || f.ends_with("(anonymous namespace)") || var.is_empty() || !var.chars().all(word) {
        return None;
    }
    if crate::switches::on("KIRE_STATIC_LOCALS_BY_FUNCTION") {
        return None;
    }
    Some(format!("{}::{var}{tail}", qualified_name(f)))
}

#[cfg(test)]
mod static_local_tests {
    #[test]
    fn named_by_their_function() {
        let n = |s: &str| super::static_local(s);
        assert_eq!(n("ns::Exp::Blank()::e").as_deref(), Some("ns::Exp::Blank::e"));
        assert_eq!(n("guard variable for ns::f(int, a::b const&)::e").as_deref(), Some("ns::f::e_guard"));
        assert_eq!(n("reference temporary #0 for C::g() const::x").as_deref(), Some("C::g::x_temp"));
        assert_eq!(n("ns::(anonymous namespace)::x"), None);
        assert_eq!(n("C::g() const"), None);
        assert_eq!(n("f(int)::{lambda()#1}::operator()() const"), None);
    }
}

/// The qualified name in a demangled function name, without the return
/// type, calling convention and arguments:
/// `public: virtual char const * __cdecl zoo::Dog::sound(void) const` and
/// `zoo::Dog::sound() const` are both `zoo::Dog::sound`.
pub fn qualified_name(demangled: &str) -> &str {
    // The argument list is the last top-level parenthesis group.
    let bytes = demangled.as_bytes();
    let mut depth = 0i32;
    let mut open = None;
    for (i, &c) in bytes.iter().enumerate().rev() {
        match c {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    open = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    // (Not a scope: `leveldb::crc32c::(anonymous namespace)::kTable`, data,
    // was `leveldb::crc32c::`. Change 1042, `KIRE_ANONYMOUS_DATA_CUT`.)
    let open = open.filter(|&i| {
        !demangled[i..].starts_with("(anonymous namespace)") || crate::switches::on("KIRE_ANONYMOUS_DATA_CUT")
    });
    let head = match open {
        Some(i) => &demangled[..i],
        None => demangled,
    };
    // A thunk keeps saying so (`non-virtual thunk to zoo::Dog::name`): the
    // method's name alone is the method's.
    if [
        "non-virtual thunk to ",
        "virtual thunk to ",
        "covariant return thunk to ",
    ]
    .iter()
    .any(|p| head.starts_with(p))
    {
        return head;
    }
    // The name starts after the last space outside template arguments and
    // MSVC's quoted names (`` `vector deleting destructor' ``).
    let mut angle = 0i32;
    let mut quoted = false;
    let mut round = 0i32;
    let whole = !crate::switches::on("KIRE_ANONYMOUS_NAMES_CUT");
    let mut start = 0;
    for (i, c) in head.char_indices() {
        // (From `operator` on it is all name: a conversion's type,
        // `UString::operator wchar_t const *`, whose name was `*` and read
        // as a dereference, `*(s)`; and `operator<` opens nothing. Change
        // 1010.)
        if angle == 0
            && !quoted
            && head[i..].strip_prefix("operator").is_some_and(|r| {
                // (`operator new` stays `new`, C's `malloc` as it reads.)
                !r.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    && !r.starts_with(" new")
                    && !r.starts_with(" delete")
            })
            && !head[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
            && !crate::switches::on("KIRE_OPERATORS_UNNAMED")
        {
            break;
        }
        match c {
            '`' => quoted = true,
            '\'' => quoted = false,
            '<' => angle += 1,
            '>' => angle -= 1,
            // (And a function's arguments, `f(int, char)::Local::g`, and
            // `Catch::(anonymous namespace)::print`, which had been
            // `namespace)::print`. Change 1016,
            // `KIRE_ANONYMOUS_NAMES_CUT`.)
            '(' if whole => round += 1,
            ')' if whole => round -= 1,
            ' ' if angle == 0 && round == 0 && !quoted => start = i + 1,
            _ => {}
        }
    }
    head[start..].trim()
}

/// Data symbols with their sizes.
pub fn sized_symbols(obj: &Obj) -> Vec<(u64, u64, String)> {
    use object::{Object, ObjectSymbol};
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    file.symbols()
        .chain(file.dynamic_symbols())
        .filter(|s| s.is_definition() && s.kind() == object::SymbolKind::Data && s.size() > 0)
        .filter_map(|s| Some((s.address(), s.size(), s.name().ok()?.to_string())))
        .collect()
}

/// Which structs are written without `packed` (`emit::Natural`).
fn natural_structs(ctx: &Ctx) -> emit::Natural {
    match ctx.conv {
        Some(Conv::Aapcs32) if !crate::switches::on("KIRE_ARM_STRUCT_PARTS_OFF") => emit::Natural::Aligned,
        Some(Conv::Cdecl32) if proto::Proto::small_structs32() => emit::Natural::Plain,
        _ => emit::Natural::No,
    }
}

/// The types debug information describes, and its global variables.
pub fn debug_env_of(t: &crate::types::Types, abi: ctypes::Abi) -> ctypes::TypeEnv {
    let files: Vec<Option<String>> = t.list.iter().map(|t| t.file.as_ref().map(|f| f.to_string())).collect();
    let units: HashMap<usize, Vec<String>> = t
        .list
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.units.is_empty())
        .map(|(i, t)| (i, t.units.iter().map(|u| u.to_string()).collect()))
        .collect();
    let mut env = ctypes::debug_env_by_file(&crate::types::debug_types(t), &files, &units, abi);
    let globals: Vec<(u64, String, String)> = t
        .globals
        .iter()
        .map(|g| (g.address, g.name.clone(), g.type_name.clone()))
        .collect();
    env.add_globals(&globals, abi);
    env
}

/// Prototypes of the functions from debug information: the binary's own
/// DWARF, or a separate debug file (DWARF or PDB).
pub fn debug_protos(
    obj: &Obj,
    debug: Option<&crate::debuginfo::DebugInfo>,
) -> HashMap<u64, proto::Proto> {
    let mut out = HashMap::default();
    if let Some(file) = obj.file.as_ref()
        && obj
            .sections
            .iter()
            .any(|s| s.name == ".debug_info" && !s.data.is_empty())
    {
        out.extend(crate::types::dwarf_protos(file));
    }
    if out.is_empty()
        && let Some(d) = debug
    {
        match d.kind {
            crate::debuginfo::Kind::Dwarf => {
                if let Ok(bytes) = std::fs::read(&d.path)
                    && let Ok(file) = object::File::parse(&*bytes)
                {
                    out.extend(crate::types::dwarf_protos(&file));
                }
            }
            crate::debuginfo::Kind::Pdb => {
                out.extend(crate::types::pdb_protos(&d.path, obj));
            }
        }
    }
    // A clone of GCC's (`.isra`) that takes a value instead of the pointer to
    // it, `const ImVec2&` passed as two `float`s: debug information leaves
    // that parameter without a place. The body had read registers nothing
    // set, `xmm3 = xmm0`, and its callers passed none of them: Dear ImGui's
    // `CalcWindowSizeAfterConstraint.isra.0`. Change 1050,
    // `KIRE_ISRA_POINTERS_KEPT`.
    let split = |p: &proto::Proto| p.params.iter().any(|q| q.unused && q.ty.kind == proto::TKind::Pointer);
    if out.values().any(split) && !crate::switches::on("KIRE_ISRA_POINTERS_KEPT") {
        use object::{Object, ObjectSymbol};
        let mut drop = |file: &object::File| {
            for s in file.symbols() {
                if s.name().is_ok_and(|n| n.contains(".isra.")) && out.get(&s.address()).is_some_and(split) {
                    out.remove(&s.address());
                }
            }
        };
        if let Some(file) = obj.file.as_ref() {
            drop(file);
        }
        if let Some(d) = debug
            && matches!(d.kind, crate::debuginfo::Kind::Dwarf)
            && let Ok(bytes) = std::fs::read(&d.path)
            && let Ok(file) = object::File::parse(&*bytes)
        {
            drop(&file);
        }
    }
    out
}

/// 32-bit x86: a function's prototype from debug information (which
/// doesn't say how arguments are passed) with the registers the
/// whole-program analysis found it takes its first ones in (GCC's regparm,
/// MSVC's fastcall and thiscall): so C that compiles declares the
/// convention (`emit::conv_attr`), as the callers' calls already pass
/// them.
fn reg_conv(ctx: &Ctx, a: u64, p: proto::Proto) -> proto::Proto {
    if p.reg_args > 0 || crate::switches::on("KIRE_X86_CONV_DECL_OFF") {
        return p;
    }
    let regs = ctx.known_ref().get(&a).map(|s| s.regs.clone()).unwrap_or_default();
    let mut p = passes::in_registers(&p, &regs).unwrap_or(p);
    // Its stack arguments taken off as it returns (`ret N`, no register
    // arguments): stdcall, a Windows callback (`WndProc`) or a function
    // declared so. (Not `ret 4` returning a struct: GCC's caller-allocated
    // result's pointer.)
    if p.reg_args == 0
        && windows32(ctx)
        && !crate::switches::on("KIRE_X86_STDCALL_DECL_OFF")
        && let Some(n) = x86::ret_pops(ctx, a)
        && n > 0
        && !(n == 4 && p.ret.kind == proto::TKind::Aggregate)
    {
        p.stdcall = true;
    }
    p
}

impl Ctx<'_> {
    /// 32-bit Windows: the convention of a function of the binary without
    /// a prototype, as the analysis found it takes its arguments, for C
    /// that compiles to declare (`emit::conv_attr`'s spelling), and how
    /// many it takes (4-byte ones): `this` in ecx, thiscall (a C++ member,
    /// MSVC's); ecx and edx, fastcall; none in registers and its stack
    /// arguments taken off as it returns (`ret 4`), stdcall. So the
    /// recompiled caller passes them where the function reads them, as
    /// many as it takes off, and doesn't take them off again (C++ code and
    /// the C library's own, without a PDB).
    pub(crate) fn guessed_conv(&self, a: u64) -> Option<(&'static str, usize)> {
        if !windows32(self)
            || crate::switches::on("KIRE_X86_STDCALL_DECL_OFF")
            || crate::switches::on("KIRE_STDCALL_NO_PROTO_OFF")
            || self.protos.borrow().contains_key(&a)
        {
            return None;
        }
        let (regs, variadic, ret_mem, stack_args) = {
            let k = self.known_ref();
            let s = k.get(&a)?;
            (s.regs.clone(), s.variadic, s.ret_mem.is_some(), s.stack_args)
        };
        if variadic || ret_mem || self.ret_mem_of(&ir::Callee::Addr(a), self.conv?).is_some() {
            return None;
        }
        let pops = match x86::ret_pops(self, a) {
            Some(n) => n,
            // (A virtual method, `this` in ecx, that jumps on through a
            // pointer with the stack as it came: thiscall, the method it
            // jumps to taking off the arguments it was passed. MSVC
            // tinyxml2's `XMLComment::Accept(visitor)`, `return
            // visitor->Visit(*this)`. Change 819, `KIRE_X86_TAIL_POPS_OFF`.)
            None if regs.as_slice() == [x86::RCX]
                && !crate::switches::on("KIRE_X86_TAIL_POPS_OFF")
                && self.method_classes().contains_key(&a)
                && x86::jumps_on_through_pointer(self, a) =>
            {
                4 * stack_args? as u32
            }
            None => return None,
        };
        if pops % 4 != 0 {
            return None;
        }
        let stack = pops as usize / 4;
        // (Registers and stack arguments it reads but doesn't take off: a
        // convention of the compiler's own, MSVC's whole-program one; C
        // has none such.)
        let members = !crate::switches::on("KIRE_THISCALL_NO_PROTO_OFF")
            && (pops > 0 || stack_args == Some(0));
        match regs.as_slice() {
            [] if pops > 0 => Some(("__attribute__((stdcall)) ", stack)),
            [x86::RCX] if members => Some(("__attribute__((thiscall)) ", 1 + stack)),
            [x86::RCX, x86::RDX] if members => Some(("__attribute__((fastcall)) ", 2 + stack)),
            _ => None,
        }
    }

    /// A function's prototype as C that compiles declares it: with the
    /// convention `reg_conv` finds (stdcall, regparm, ...).
    pub(crate) fn declared_proto(&self, a: u64) -> Option<proto::Proto> {
        self.callee_proto(&ir::Callee::Addr(a)).map(|p| reg_conv(self, a, p))
    }

    /// An import's prototype as C that compiles declares it (a Windows API
    /// function stdcall, `api_conv`).
    pub(crate) fn declared_import_proto(&self, name: &str) -> Option<proto::Proto> {
        self.named_proto(name).map(|p| api_conv(self, name, p))
    }
}

/// 32-bit Windows: a Windows API function without a prototype that the
/// table of MinGW-w64's import libraries says is stdcall (`FlushFileBuffers`
/// takes 4 bytes off): how many 4-byte arguments, for C that compiles to
/// declare it stdcall where its calls pass as many (`emit`), so the
/// recompiled caller doesn't take them off again and links to
/// `_FlushFileBuffers@4` (change 501, `KIRE_API_STDCALL_NO_PROTO_OFF`; it
/// had been `int64_t FlushFileBuffers();`, cdecl).
fn import_stdcall(ctx: &Ctx, name: &str) -> Option<usize> {
    if !windows32(ctx)
        || crate::switches::on("KIRE_X86_STDCALL_DECL_OFF")
        || crate::switches::on("KIRE_API_STDCALL_NO_PROTO_OFF")
    {
        return None;
    }
    let n = api_arg_bytes(name).filter(|n| *n > 0 && n % 4 == 0)?;
    Some(n as usize / 4)
}

/// 32-bit Windows code (its API's functions stdcall).
fn windows32(ctx: &Ctx) -> bool {
    ctx.pe && ctx.x86 && ctx.ptr == 4
}

/// 32-bit Windows: a Windows API function's prototype marked stdcall (the
/// table of MinGW-w64's import libraries says it takes its arguments off:
/// `CloseHandle` 4), so C that compiles declares it so and the recompiled
/// caller doesn't take them off again.
fn api_conv(ctx: &Ctx, name: &str, mut p: proto::Proto) -> proto::Proto {
    if windows32(ctx)
        && !p.variadic
        && p.reg_args == 0
        && !crate::switches::on("KIRE_X86_STDCALL_DECL_OFF")
        && api_arg_bytes(name).is_some()
    {
        p.stdcall = true;
    }
    p
}

/// Decompiled functions (as `decompile` writes them) as C that compiles
/// alone: with the types, globals and prototypes they use declared first.
/// `funcs`: the binary's functions (name, address); `data`: its data
/// symbols (address, size, name).
pub fn compilable(
    ctx: &Ctx,
    texts: &[String],
    funcs: &[(String, u64)],
    data: &[(u64, u64, String)],
) -> String {
    compilable_with(ctx, &UnitTypes::new(ctx, funcs, data), texts)
}

/// What `compilable` works out from the context's types and the binary's
/// names alone (the types cleaned and named for C, the names to replace,
/// the globals' types): kept with a binary's kept decompiler
/// (`serve::session`) for the next function's unit, not worked out again
/// (all of Spotify's libcef.dll's 576,000 structs each time). Since change
/// 465.
pub struct UnitTypes {
    /// The types it was made from (`Arc::as_ptr`), and what it was made
    /// with: a function given its file's types (`Ctx::enter_fn`) has its
    /// unit made from those instead. Change 744.
    key: usize,
    funcs: Vec<(String, u64)>,
    data: Vec<(u64, u64, String)>,
    by_name: HashMap<String, u64>,
    sizes: HashMap<String, u64>,
    typed: HashMap<String, proto::CType>,
    plain: HashMap<String, String>,
    prepared: emit::Prepared,
}

/// The debug information's globals' types by the names a unit writes:
/// their own (and as an identifier), and as one of two things of its name
/// is called, `n_<address>`. Of two globals of one name (`static`s of two
/// files, OpenSSL's `curve_list` an `ec_list_element[82]` in ec_curve.c and
/// an `EC_NAME2NID[82]` in ec_support.c) the name is the first's, as
/// `names_at` names them; the last's type had won (`curve_list[0].comment`
/// in `EC_get_builtin_curves`, no such member). Change 749,
/// `KIRE_GLOBAL_NAME_FIRST_OFF`.
fn typed_globals(env: &ctypes::TypeEnv, data: &[(u64, u64, String)]) -> HashMap<String, proto::CType> {
    let mut typed: HashMap<String, proto::CType> = HashMap::default();
    let last = crate::switches::on("KIRE_GLOBAL_NAME_FIRST_OFF");
    for (n, t) in env.globals.values() {
        for k in [emit::ident(n), n.clone()] {
            if last {
                typed.insert(k, t.clone());
            } else {
                typed.entry(k).or_insert_with(|| t.clone());
            }
        }
    }
    for (a, (n, t)) in &env.globals {
        typed.insert(format!("{}_{a:x}", emit::ident(n)), t.clone());
    }
    // (By the symbol's own name too, where the code has it: a function's
    // static variable, `getInternal::s_instance`. Change 1016,
    // `KIRE_MANGLED_GLOBALS_UNTYPED`.)
    if !crate::switches::on("KIRE_MANGLED_GLOBALS_UNTYPED") {
        for (a, _, n) in data {
            if let Some((_, t)) = env.globals.get(a) {
                let n = emit::ident(&static_local(n).unwrap_or_else(|| n.clone()));
                typed.entry(n).or_insert_with(|| t.clone());
            }
        }
    }
    typed
}

/// The type of the global the C names `n`: by its C++ name too, where the
/// code has the symbol's own (a class's static member,
/// `_ZN5Catch7Context14currentContextE`, which had been an `int64_t` read
/// through as a pointer). Change 1016, `KIRE_MANGLED_GLOBALS_UNTYPED`.
fn typed_global(typed: &HashMap<String, proto::CType>, n: &str) -> Option<proto::CType> {
    if let Some(t) = typed.get(n) {
        return Some(t.clone());
    }
    if !n.starts_with("_Z") || crate::switches::on("KIRE_MANGLED_GLOBALS_UNTYPED") {
        return None;
    }
    typed.get(&emit::ident(&crate::symbols::demangle(n))).cloned()
}

/// The classes members and bases name that no unit of the program has
/// (`std::runtime_error`, which YAML's `Exception` is made of): names to
/// write as C's, as the known ones are. Change 1012,
/// `KIRE_DECLARED_NAMES_KEPT`.
fn declared_members(env: &ctypes::TypeEnv) -> Vec<String> {
    if crate::switches::on("KIRE_DECLARED_NAMES_KEPT") {
        return Vec::new();
    }
    let mut out = std::collections::BTreeSet::new();
    for f in env.records.values().flat_map(|r| &r.fields) {
        let mut t = &f.ty;
        while let Some(p) = t.pointee.as_deref() {
            t = p;
        }
        if t.size == 0 && t.kind == proto::TKind::Aggregate && t.text.contains("::") && !t.text.contains(['(', '[', '*', '&', '{']) {
            let n = t.text.trim_start_matches("const ");
            let n = ["struct ", "union ", "enum ", "class "].iter().find_map(|k| n.strip_prefix(k)).unwrap_or(n);
            out.insert(n.to_string());
        }
    }
    out.into_iter().collect()
}

impl UnitTypes {
    pub fn new(ctx: &Ctx, funcs: &[(String, u64)], data: &[(u64, u64, String)]) -> UnitTypes {
        let mut env = (*ctx.lib_types).clone();
        env.extend(&ctx.types.borrow());
        let by_name: HashMap<String, u64> = funcs.iter().map(|(n, a)| (n.clone(), *a)).collect();
        let sizes: HashMap<String, u64> = data.iter().map(|(_, s, n)| (n.clone(), *s)).collect();
        let typed = typed_globals(&env, data);
        let mut odd: Vec<String> = funcs.iter().map(|f| f.0.clone()).collect();
        odd.extend(data.iter().map(|d| d.2.clone()));
        odd.extend(env.globals.values().map(|g| g.0.clone()));
        // C++'s types (`tinyxml2::XMLNode`, `DynArray<char, 20>`).
        for n in env
            .records
            .keys()
            .chain(env.typedefs.keys())
            .chain(env.enums.keys())
        {
            let bare = ["struct ", "union ", "enum ", "class "]
                .iter()
                .find_map(|k| n.strip_prefix(k))
                .unwrap_or(n);
            odd.push(bare.to_string());
        }
        odd.extend(declared_members(&env));
        // Names as the unit spells them (`f.isra.0` is `f_isra_0`).
        let plain: HashMap<String, String> = odd.iter().map(|n| (emit::ident(n), n.clone())).collect();
        let prepared = emit::prepare(&env, &odd);
        UnitTypes {
            key: std::sync::Arc::as_ptr(&ctx.types.borrow()) as usize,
            funcs: funcs.to_vec(),
            data: data.to_vec(),
            by_name,
            sizes,
            typed,
            plain,
            prepared,
        }
    }
}

/// A function of the binary taking only floats in vector registers, some
/// of them `float`s (or giving one): its declaration's result and
/// parameters (`float`, `float, double`), so callers pass a `float` as
/// one, not promoted to the `double` an unprototyped call passes (the
/// callee reading its low half: SDL3 ARM64's `floorf`-like helpers).
/// Conventions with vector registers apart from the integer ones only
/// (System V x86-64, AArch64). Change 491, `KIRE_FLOAT_SIG_OFF`.
pub(crate) fn float_sig_of(ctx: &Ctx, a: u64) -> Option<(String, String)> {
    if crate::switches::on("KIRE_FLOAT_SIG_OFF") || !matches!(ctx.conv, Some(Conv::SysV | Conv::Aapcs64)) {
        return None;
    }
    let s = ctx.known_ref().get(&a)?.clone();
    if s.args != 0 || s.stack_args != Some(0) || s.variadic || s.fargs == 0 || s.fargs > 8 {
        return None;
    }
    let fret = if ctx.x86 { x86::XMM0 } else { arm64::V0 };
    let ret4 = s.ret_type.as_ref().is_some_and(|t| t.kind == proto::TKind::Float && t.size == 4);
    if s.floats4.is_empty() && !ret4 {
        return None;
    }
    let ret = match s.ret {
        None => "void",
        Some(ir::Loc::Reg(r)) if r == fret => {
            if ret4 {
                "float"
            } else {
                "double"
            }
        }
        _ => return None,
    };
    let params: Vec<&str> = (0..s.fargs)
        .map(|k| if s.floats4.contains(&(k as u8)) { "float" } else { "double" })
        .collect();
    Some((ret.to_string(), params.join(", ")))
}

/// `compilable` with what it works out from the types and names alone.
pub fn compilable_with(ctx: &Ctx, u: &UnitTypes, texts: &[String]) -> String {
    // (Made from other types than the context has now, a function's file's
    // (change 744): made again from these.)
    let fresh;
    let u = if std::sync::Arc::as_ptr(&ctx.types.borrow()) as usize != u.key && !ctx.unit_files.borrow().is_empty() {
        fresh = UnitTypes::new(ctx, &u.funcs, &u.data);
        &fresh
    } else {
        u
    };
    let (by_name, sizes, typed, plain) = (&u.by_name, &u.sizes, &u.typed, &u.plain);
    let real = |n: &str| -> String { plain.get(n).map_or(n.to_string(), |r| r.to_string()) };
    let proto = |n: &str| -> Option<proto::Proto> {
        let n = real(n);
        if let Some(a) = by_name.get(n.as_str())
            && ctx.protos.borrow().contains_key(a)
        {
            return ctx.callee_proto(&ir::Callee::Addr(*a)).map(|p| reg_conv(ctx, *a, p));
        }
        ctx.named_proto(&n).map(|p| api_conv(ctx, &n, p))
    };
    let returns = |n: &str| -> Option<bool> {
        let a = by_name.get(real(n).as_str())?;
        Some(ctx.known_ref().get(a).is_none_or(|s| s.ret.is_some()))
    };
    let float_sig = |n: &str| -> Option<(String, String)> {
        float_sig_of(ctx, *by_name.get(real(n).as_str())?)
    };
    // (32-bit ARM's d0, a `double`, and s0, a `float`: change 625,
    // `KIRE_ARM_SINGLE_FLOATS_OFF`; `int64_t` before, ARM glibc's
    // `__strtof_l` returning its callee's float converted from that.)
    let float_ret = |n: &str| -> Option<&'static str> {
        let a = by_name.get(real(n).as_str())?;
        let s = ctx.known_ref().get(a).cloned()?;
        let arm32_too = !crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") && ctx.conv == Some(Conv::Aapcs32);
        // (A 16-byte result in v0, AArch64's `long double`: `__m128`, not
        // `double`, `__asinl_finite`. Change 626, `KIRE_V0_WIDE_DECL_OFF`.)
        let wide = s.ret_type.as_ref().is_some_and(|t| t.size == 16)
            && !crate::switches::on("KIRE_V0_WIDE_DECL_OFF");
        // (A `float` its own code gives, in xmm0 or v0: the unit
        // calling it declares it so, as its own unit does. SDL3 x64's
        // `SDL_GetDefaultSDRWhitePoint` jumping on to
        // `SDL_GetSurfaceSDRWhitePoint`, declared `double` there, `float`
        // since 816: run side by side, the binary's 4 bytes of a double.
        // Change 817, `KIRE_FLOAT_DECL_OFF`.)
        let float4 = s.ret_type.as_ref().is_some_and(|t| t.kind == proto::TKind::Float && t.size == 4)
            && !crate::switches::on("KIRE_FLOAT_DECL_OFF");
        match s.ret {
            Some(ir::Loc::Reg(r)) if r == arm64::V0 && wide => Some("__m128"),
            Some(ir::Loc::Reg(r)) if (r == x86::XMM0 || r == arm64::V0) && float4 => Some("float"),
            Some(ir::Loc::Reg(r)) if simplify::is_fpu(r) && s.ret_type.as_ref().is_some_and(|t| t.is_x87(Conv::SysV)) => {
                Some("long double")
            }
            Some(ir::Loc::Reg(r)) if r == x86::XMM0 || r == arm64::V0 || simplify::is_fpu(r) => Some("double"),
            Some(ir::Loc::Reg(r)) if arm32_too && r == arm32::D0 => Some("double"),
            Some(ir::Loc::Reg(r)) if arm32_too && r == arm32::S0 => Some("float"),
            _ => None,
        }
    };
    let global = |n: &str| sizes.get(real(n).as_str()).copied();
    let global_type = |n: &str| typed_global(typed, n);
    let noreturn = |n: &str| -> bool {
        let n = real(n);
        is_noreturn(&n)
            || by_name
                .get(n.as_str())
                .is_some_and(|a| ctx.known_ref().get(a).is_some_and(|s| s.noreturn))
    };
    // A function of the binary returning a struct through memory its
    // caller gives, as the analysis found: the struct.
    let ret_struct = |n: &str| -> Option<proto::CType> {
        let a = by_name.get(real(n).as_str())?;
        ctx.ret_mem_of(&ir::Callee::Addr(*a), ctx.conv?)
    };
    // A function returning a struct through memory its caller gives (by
    // its prototype or as the analysis found): the hidden pointer comes
    // before its arguments (for running the code side by side).
    let in_memory = |n: &str| -> Option<u32> {
        let conv = ctx.conv?;
        if let Some(p) = proto(n) {
            return (p.returns_in_memory(conv) && passes::hidden_result_reg(conv, &arg_reg_lists(conv).0).is_some())
                .then_some(p.ret.size);
        }
        ret_struct(n).map(|t| t.size)
    };
    // 32-bit Windows: the convention of a function of the binary without a
    // prototype (`Ctx::guessed_conv`).
    let conv = |n: &str| -> Option<(String, usize)> {
        let a = *by_name.get(real(n).as_str())?;
        ctx.guessed_conv(a).map(|(c, k)| (c.to_string(), k))
    };
    // ... and of a Windows API function without a prototype.
    let api_conv = |n: &str| -> Option<usize> {
        if by_name.contains_key(real(n).as_str()) {
            return None;
        }
        import_stdcall(ctx, n)
    };
    let lib_function = |n: &str| ctx.lib_functions.get(real(n).as_str()).copied();
    let names = emit::Names {
        platform: Some(ctx.platform),
        lib_function: &lib_function,
        proto: &proto,
        returns: &returns,
        float_ret: &float_ret,
        float_sig: &float_sig,
        ret_struct: &ret_struct,
        natural: natural_structs(ctx),
        in_memory: &in_memory,
        global: &global,
        global_type: &global_type,
        noreturn: &noreturn,
        conv: &conv,
        api_conv: &api_conv,
    };
    emit::unit_prepared(texts, &u.prepared, &names)
}

/// `text` with the type names `names` has replaced: whole words outside
/// literals, not a field's (after `.` or `->`).
fn types_renamed(text: &str, names: &HashMap<String, String>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 64);
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q && b[i] != b'\n' {
                    i += 1 + usize::from(b[i] == b'\\');
                }
                i += 1;
            }
            c if c.is_ascii_alphanumeric() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let field = text[..start].ends_with('.') || text[..start].ends_with("->");
                if !field && let Some(n) = names.get(&text[start..i]) {
                    out.push_str(&text[from..start]);
                    out.push_str(n);
                    from = i;
                }
            }
            _ => i += 1,
        }
    }
    out.push_str(&text[from.min(text.len())..]);
    out
}

/// A whole program as one unit (`compilable_with`), its functions at
/// `addrs`, where two of its files define a type differently (BusyBox, 91
/// `struct globals`): C has one meaning for a name in a file, so each
/// file's is named after it (`globals__less`) in its functions, and a
/// global of such a type is read as that file's. Before, the functions'
/// C had their own fields and the unit one of the structs. Change 978,
/// `KIRE_EXPORT_TYPES_ONE_NAME`.
pub fn compilable_program(ctx: &Ctx, u: &UnitTypes, addrs: &[u64], texts: &[String]) -> String {
    ctx.enter_base();
    let files = ctx.unit_files.borrow().clone();
    let base = ctx.types.borrow().clone();
    if files.is_empty()
        || base.unit_defs.is_empty()
        || addrs.len() != texts.len()
        || crate::switches::on("KIRE_EXPORT_TYPES_ONE_NAME")
    {
        return compilable_with(ctx, u, texts);
    }
    let mut order: Vec<&String> = base.unit_defs.keys().collect();
    order.sort();
    let renamed = |t: &ctypes::DebugType, m: &HashMap<String, String>| -> ctypes::DebugType {
        let mut t = t.clone();
        if let Some(n) = m.get(&t.name) {
            t.name = n.clone();
        }
        t.underlying = t.underlying.map(|x| types_renamed(&x, m));
        for f in &mut t.members {
            f.2 = types_renamed(&f.2, m);
        }
        t.virtuals.clear();
        t.vtables.clear();
        t
    };
    // Each file's names, until those naming a renamed one are named apart
    // too (a struct holding it).
    let mut maps: HashMap<&String, HashMap<String, String>> = HashMap::default();
    for _ in 0..4 {
        // A name's definitions, as each file has them.
        let mut meant: std::collections::BTreeMap<&str, Vec<(String, Vec<&String>)>> = Default::default();
        for f in &order {
            let none = HashMap::default();
            let m = maps.get(*f).unwrap_or(&none);
            let mut own: std::collections::BTreeMap<&str, String> = Default::default();
            for t in &base.unit_defs[*f] {
                let mut r = renamed(t, m);
                r.name = t.name.clone();
                own.entry(&t.name).or_default().push_str(&format!(
                    "{}|{}|{:?}|{:?}|{:?};",
                    r.kind, r.size, r.underlying, r.members, r.enumerators
                ));
            }
            for (n, what) in own {
                let v = meant.entry(n).or_default();
                match v.iter_mut().find(|x| x.0 == what) {
                    Some(x) => x.1.push(f),
                    None => v.push((what, vec![f])),
                }
            }
        }
        let mut next: HashMap<&String, HashMap<String, String>> = HashMap::default();
        for (n, defs) in meant {
            if defs.len() < 2 && !base.several.contains(n) {
                continue;
            }
            let mut used: HashSet<String> = HashSet::default();
            for (_, fs) in defs {
                let stem = std::path::Path::new(fs[0].as_str())
                    .file_stem()
                    .map_or("file".into(), |s| s.to_string_lossy().into_owned());
                let first = emit::ident(&format!("{n}__{stem}"));
                let mut new = first.clone();
                let mut k = 2;
                while !used.insert(new.clone()) {
                    new = format!("{first}_{k}");
                    k += 1;
                }
                for f in fs {
                    next.entry(f).or_default().insert(n.to_string(), new.clone());
                }
            }
        }
        if next == maps {
            break;
        }
        maps = next;
    }
    let mut all: Vec<ctypes::DebugType> = Vec::new();
    let mut have: HashSet<(String, String)> = HashSet::default();
    for f in &order {
        let Some(m) = maps.get(*f) else { continue };
        for t in &base.unit_defs[*f] {
            let t = renamed(t, m);
            if have.insert((t.kind.clone(), t.name.clone())) {
                all.push(t);
            }
        }
    }
    let mut env = (*base).clone();
    env.define(&all, ctx.abi);
    // Globals of such types, by the names the functions write.
    let odd: Vec<(u64, &String, &String)> = base
        .globals
        .iter()
        .filter(|(_, (_, t))| maps.values().any(|m| types_renamed(&t.text, m) != t.text))
        .map(|(a, (n, t))| (*a, n, &t.text))
        .collect();
    let texts: Vec<String> = addrs
        .iter()
        .zip(texts)
        .map(|(a, text)| {
            let Some(m) = files.get(a).and_then(|f| maps.get(f)) else { return text.clone() };
            let mut text = types_renamed(text, m);
            for (at, n, ty) in &odd {
                let new = types_renamed(ty, m);
                if new == **ty {
                    continue;
                }
                let (elem, array) = match new.split_once('[') {
                    Some((e, _)) => (e.trim_end().to_string(), true),
                    None => (new, false),
                };
                let n = emit::ident(n);
                for n in [format!("{n}_{at:x}"), n] {
                    text = global_read_as(&text, &n, &elem, array);
                }
            }
            text
        })
        .collect();
    // The prototypes the unit declares its functions with.
    let protos = ctx.protos.borrow().clone();
    fn retype(t: &mut proto::CType, m: &HashMap<String, String>) {
        t.text = types_renamed(&t.text, m);
        if let Some(p) = &mut t.pointee {
            retype(p, m);
        }
    }
    for (a, p) in ctx.protos.borrow_mut().iter_mut() {
        if let Some(m) = files.get(a).and_then(|f| maps.get(f)) {
            retype(&mut p.ret, m);
            for q in &mut p.params {
                retype(&mut q.ty, m);
            }
        }
    }
    *ctx.types.borrow_mut() = std::sync::Arc::new(env);
    let out = compilable_with(ctx, u, &texts);
    *ctx.types.borrow_mut() = base;
    *ctx.protos.borrow_mut() = protos;
    out
}

/// The global `name` read through (`name->f`, `name.f`, `name[i]`) as one
/// of type `ty` (an array of them).
fn global_read_as(text: &str, name: &str, ty: &str, array: bool) -> String {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (i, _) in text.match_indices(name) {
        let end = i + name.len();
        let whole = (i == 0 || !word(b[i - 1])) && b.get(end).is_none_or(|c| !word(*c));
        let field = text[..i].ends_with('.') || text[..i].ends_with("->");
        let rest = &text[end..];
        if i < from || !whole || field || !(rest.starts_with("->") || rest.starts_with('.') || rest.starts_with('[')) {
            continue;
        }
        out.push_str(&text[from..i]);
        if array {
            out.push_str(&format!("(({ty}*){name})"));
        } else {
            out.push_str(&format!("(*({ty}*)&{name})"));
        }
        from = end;
    }
    out.push_str(&text[from..]);
    out
}

/// `compilable` for each text alone (a unit per function), the work on
/// the types done once. With each text's function's address (`addrs`,
/// as many as `texts`): a function in a file with types of its own
/// (`Ctx::enter_fn`) has its unit made with those, those of a file
/// worked out once (change 744).
pub fn compilable_many_at(
    ctx: &Ctx,
    texts: &[String],
    addrs: &[u64],
    funcs: &[(String, u64)],
    data: &[(u64, u64, String)],
) -> Vec<String> {
    if addrs.len() == texts.len() && !ctx.unit_files.borrow().is_empty() {
        let files = ctx.unit_files.borrow().clone();
        let mut out: Vec<String> = vec![String::new(); texts.len()];
        // (Those of the types as set first, then each file's.)
        let mut groups: Vec<(Option<String>, Vec<usize>)> = Vec::new();
        for (i, a) in addrs.iter().enumerate() {
            let f = files.get(a).cloned();
            match groups.iter_mut().find(|g| g.0 == f) {
                Some(g) => g.1.push(i),
                None => groups.push((f, vec![i])),
            }
        }
        groups.sort_by_key(|g| g.0.is_some());
        for (_, ix) in groups {
            ctx.enter_fn(addrs[ix[0]]);
            let mine: Vec<String> = ix.iter().map(|&i| texts[i].clone()).collect();
            for (k, u) in compilable_many_at(ctx, &mine, &[], funcs, data).into_iter().enumerate() {
                out[ix[k]] = u;
            }
        }
        ctx.enter_base();
        return out;
    }
    let mut env = (*ctx.lib_types).clone();
    env.extend(&ctx.types.borrow());
    let by_name: HashMap<&str, u64> = funcs.iter().map(|(n, a)| (n.as_str(), *a)).collect();
    let sizes: HashMap<&str, u64> = data.iter().map(|(_, s, n)| (n.as_str(), *s)).collect();
    let typed = typed_globals(&env, data);
    let mut odd: Vec<String> = funcs.iter().map(|f| f.0.clone()).collect();
    odd.extend(data.iter().map(|d| d.2.clone()));
    odd.extend(env.globals.values().map(|g| g.0.clone()));
    // C++'s types (`tinyxml2::XMLNode`, `DynArray<char, 20>`).
    for n in env
        .records
        .keys()
        .chain(env.typedefs.keys())
        .chain(env.enums.keys())
    {
        let bare = ["struct ", "union ", "enum ", "class "]
            .iter()
            .find_map(|k| n.strip_prefix(k))
            .unwrap_or(n);
        odd.push(bare.to_string());
    }
    odd.extend(declared_members(&env));
    // Names as the unit spells them (`f.isra.0` is `f_isra_0`).
    let plain: HashMap<String, &str> = odd.iter().map(|n| (emit::ident(n), n.as_str())).collect();
    let real = |n: &str| -> String { plain.get(n).map_or(n.to_string(), |r| r.to_string()) };
    let proto = |n: &str| -> Option<proto::Proto> {
        let n = real(n);
        if let Some(a) = by_name.get(n.as_str())
            && ctx.protos.borrow().contains_key(a)
        {
            return ctx.callee_proto(&ir::Callee::Addr(*a)).map(|p| reg_conv(ctx, *a, p));
        }
        ctx.named_proto(&n).map(|p| api_conv(ctx, &n, p))
    };
    let returns = |n: &str| -> Option<bool> {
        let a = by_name.get(real(n).as_str())?;
        Some(ctx.known_ref().get(a).is_none_or(|s| s.ret.is_some()))
    };
    let float_sig = |n: &str| -> Option<(String, String)> {
        float_sig_of(ctx, *by_name.get(real(n).as_str())?)
    };
    // (32-bit ARM's d0, a `double`, and s0, a `float`: change 625,
    // `KIRE_ARM_SINGLE_FLOATS_OFF`; `int64_t` before, ARM glibc's
    // `__strtof_l` returning its callee's float converted from that.)
    let float_ret = |n: &str| -> Option<&'static str> {
        let a = by_name.get(real(n).as_str())?;
        let s = ctx.known_ref().get(a).cloned()?;
        let arm32_too = !crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") && ctx.conv == Some(Conv::Aapcs32);
        // (A 16-byte result in v0, AArch64's `long double`: `__m128`, not
        // `double`, `__asinl_finite`. Change 626, `KIRE_V0_WIDE_DECL_OFF`.)
        let wide = s.ret_type.as_ref().is_some_and(|t| t.size == 16)
            && !crate::switches::on("KIRE_V0_WIDE_DECL_OFF");
        // (A `float` its own code gives, in xmm0 or v0: the unit
        // calling it declares it so, as its own unit does. SDL3 x64's
        // `SDL_GetDefaultSDRWhitePoint` jumping on to
        // `SDL_GetSurfaceSDRWhitePoint`, declared `double` there, `float`
        // since 816: run side by side, the binary's 4 bytes of a double.
        // Change 817, `KIRE_FLOAT_DECL_OFF`.)
        let float4 = s.ret_type.as_ref().is_some_and(|t| t.kind == proto::TKind::Float && t.size == 4)
            && !crate::switches::on("KIRE_FLOAT_DECL_OFF");
        match s.ret {
            Some(ir::Loc::Reg(r)) if r == arm64::V0 && wide => Some("__m128"),
            Some(ir::Loc::Reg(r)) if (r == x86::XMM0 || r == arm64::V0) && float4 => Some("float"),
            Some(ir::Loc::Reg(r)) if simplify::is_fpu(r) && s.ret_type.as_ref().is_some_and(|t| t.is_x87(Conv::SysV)) => {
                Some("long double")
            }
            Some(ir::Loc::Reg(r)) if r == x86::XMM0 || r == arm64::V0 || simplify::is_fpu(r) => Some("double"),
            Some(ir::Loc::Reg(r)) if arm32_too && r == arm32::D0 => Some("double"),
            Some(ir::Loc::Reg(r)) if arm32_too && r == arm32::S0 => Some("float"),
            _ => None,
        }
    };
    let global = |n: &str| sizes.get(real(n).as_str()).copied();
    let global_type = |n: &str| typed_global(&typed, n);
    let noreturn = |n: &str| -> bool {
        let n = real(n);
        is_noreturn(&n)
            || by_name
                .get(n.as_str())
                .is_some_and(|a| ctx.known_ref().get(a).is_some_and(|s| s.noreturn))
    };
    // A function of the binary returning a struct through memory its
    // caller gives, as the analysis found: the struct.
    let ret_struct = |n: &str| -> Option<proto::CType> {
        let a = by_name.get(real(n).as_str())?;
        ctx.ret_mem_of(&ir::Callee::Addr(*a), ctx.conv?)
    };
    // A function returning a struct through memory its caller gives (by
    // its prototype or as the analysis found): the hidden pointer comes
    // before its arguments (for running the code side by side).
    let in_memory = |n: &str| -> Option<u32> {
        let conv = ctx.conv?;
        if let Some(p) = proto(n) {
            return (p.returns_in_memory(conv) && passes::hidden_result_reg(conv, &arg_reg_lists(conv).0).is_some())
                .then_some(p.ret.size);
        }
        ret_struct(n).map(|t| t.size)
    };
    // 32-bit Windows: the convention of a function of the binary without a
    // prototype (`Ctx::guessed_conv`).
    let conv = |n: &str| -> Option<(String, usize)> {
        let a = *by_name.get(real(n).as_str())?;
        ctx.guessed_conv(a).map(|(c, k)| (c.to_string(), k))
    };
    // ... and of a Windows API function without a prototype.
    let api_conv = |n: &str| -> Option<usize> {
        if by_name.contains_key(real(n).as_str()) {
            return None;
        }
        import_stdcall(ctx, n)
    };
    let lib_function = |n: &str| ctx.lib_functions.get(real(n).as_str()).copied();
    let names = emit::Names {
        platform: Some(ctx.platform),
        lib_function: &lib_function,
        proto: &proto,
        returns: &returns,
        float_ret: &float_ret,
        float_sig: &float_sig,
        ret_struct: &ret_struct,
        natural: natural_structs(ctx),
        in_memory: &in_memory,
        global: &global,
        global_type: &global_type,
        noreturn: &noreturn,
        conv: &conv,
        api_conv: &api_conv,
    };
    let prepared = emit::prepare(&env, &odd);
    texts
        .iter()
        .map(|t| emit::unit_prepared(std::slice::from_ref(t), &prepared, &names))
        .collect()
}

/// Functions (address, size, name) decompiled on all cores, in order: each
/// one's text, or why it couldn't be.
pub fn decompile_many(
    obj: &Obj,
    ctx: &Ctx,
    funcs: &[(u64, u64, String)],
) -> Vec<Result<String, String>> {
    let mut threads = analysis::cores()
        .clamp(1, 16)
        .min(funcs.len().max(1));
    if let Some(cap) = crate::util::active_thread_cap() {
        threads = threads.min(cap).max(1);
    }
    // The next one to do (sizes vary too much to split them evenly).
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<(usize, Result<String, String>)> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..threads)
            .map(|_| {
                let ctx = ctx.fork();
                let next = &next;
                crate::util::spawn_scoped(sc, move || {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((a, size, name)) = funcs.get(i) else {
                            break;
                        };
                        done.push((i, decompile(obj, &ctx, *a, *size, name).map(|o| o.text)));
                    }
                    done
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}

/// `kire --decompile`: each function as pseudo-C.
#[allow(clippy::too_many_arguments)]
pub fn dump(
    obj: &Obj,
    pattern: &str,
    only: &[String],
    start: Option<u64>,
    stop: Option<u64>,
    demangle: bool,
    debug: Option<&crate::debuginfo::DebugInfo>,
    declarations: Option<&str>,
    compile: bool,
    out: &mut String,
) {
    use std::fmt::Write as _;
    // Lua and WebAssembly: the functions whose name or address matches,
    // each by its own decompiler (the whole file goes to the chunk's or
    // module's decompiler in main.rs).
    if let Some(chunk) = obj.lua() {
        for p in chunk.all_protos() {
            if matches(&p.name, p.code_offset, pattern) {
                out.push_str(&crate::lua::decompile::decompile_proto(p, chunk.version));
                out.push('\n');
            }
        }
        return;
    }
    if let Some(wm) = obj.wasm() {
        for f in &wm.funcs {
            if matches(&f.name, f.code_offset, pattern) {
                out.push_str(&crate::wasm::decompile::decompile_func(wm, f));
                out.push('\n');
            }
        }
        return;
    }
    if let Some(pyc) = obj.pyc() {
        for f in &pyc.funcs {
            if matches(&f.display_name, f.vma, pattern) || matches(&f.code.name, f.vma, pattern) {
                out.push_str(&crate::pyc::decompile::decompile_func(pyc, f));
                out.push('\n');
            }
        }
        return;
    }
    if obj.file.is_none() {
        return;
    }
    let found = crate::functions::find(obj, true, debug);
    let names = names_of(obj, &found, demangle);
    let names2 = names.clone();
    // Data symbols and functions, for addresses inside them.
    let mut sized = sized_symbols(obj);
    sized.extend(found.data.iter().filter(|d| d.1 > 0).cloned());
    sized.extend(found.list.iter().filter(|f| f.size > 0).map(|f| {
        (
            f.address,
            f.size,
            names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
        )
    }));
    let mut ctx = context_with(obj, Box::new(move |a| names2.get(&a).cloned()), sized);
    ctx.demangled = demangle && !compile && !crate::switches::on("KIRE_SLOT_NAMES_MANGLED");
    // Direct `call` targets, so a basic-block-reordered function's chunks
    // (jumped to, never called) can be told from a tail-called function.
    let called: crate::hmap::HashSet<u64> = found
        .calls
        .iter()
        .filter(|c| !c.tail)
        .filter_map(|c| c.target)
        .chain(found.list.iter().filter(|f| f.exported).map(|f| f.address))
        .collect();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = found.list.iter().map(|f| f.address).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    // Types: from debug information, and the declarations given.
    let mut protos = if !crate::switches::on("KIRE_NO_PROTOS") {
        debug_protos(obj, debug)
    } else {
        HashMap::default()
    };
    let mut env = debug_env_of(&crate::types::find(obj, debug), ctx.abi);
    if let Some(text) = declarations {
        let (mine, errors) = ctypes::parse_header(text, ctx.abi, &env);
        for e in errors {
            let _ = writeln!(out, "// declarations, line {}: {}", e.line, e.message);
        }
        env.extend(&mine);
        // Prototypes of the binary's functions, by name.
        for f in &found.list {
            let n = names.get(&f.address).cloned().unwrap_or_else(|| f.label());
            if let Some(p) = mine
                .funcs
                .get(&n)
                .or_else(|| mine.funcs.get(qualified_name(&n)))
            {
                protos.insert(f.address, p.clone());
            }
        }
    }
    // (Each function the types of its own file, as in a project. Change
    // 983.)
    if !env.unit_defs.is_empty() {
        let of = protos.iter().filter_map(|(a, p)| Some((*a, p.file.as_ref()?.to_string())));
        ctx.set_unit_files(env.files_of(of));
    }
    ctx.set_types(std::sync::Arc::new(env));
    ctx.set_protos(protos);
    if !crate::switches::on("KIRE_NO_ANALYSIS") {
        let t0 = std::time::Instant::now();
        let a = analyze_found(obj, &ctx, &found);
        if crate::switches::on("KIRE_DECOMPILE_TIME") {
            eprintln!(
                "analysis: {} functions in {:.3}s",
                a.summaries.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        // The structs recovered, when the whole program is shown.
        if pattern.is_empty() && start.is_none() && stop.is_none() && !a.structs.decls.is_empty() && !compile {
            let _ = writeln!(
                out,
                "\n// Structs from how the program uses its pointers (names and fields made up).\n"
            );
            out.push_str(a.structs.decls.trim_end());
            out.push('\n');
        }
        ctx.use_analysis(a);
    }
    if !compile {
        let _ = writeln!(out);
    }
    ctx.compilable.set(compile);
    let mut texts: Vec<String> = Vec::new();
    for f in &found.list {
        if f.import.is_some()
            || !(only.is_empty() || only.contains(&f.section_name))
            || start.is_some_and(|s| f.address < s)
            || stop.is_some_and(|s| f.address >= s)
        {
            continue;
        }
        let name = names.get(&f.address).cloned().unwrap_or_else(|| f.label());
        if !matches(&name, f.address, pattern) && !matches(&f.label(), f.address, pattern) {
            continue;
        }
        let t0 = std::time::Instant::now();
        let r = decompile(obj, &ctx, f.address, f.size, &name);
        if crate::switches::on("KIRE_DECOMPILE_TIME") {
            eprintln!("{:8.3} {name}", t0.elapsed().as_secs_f64());
        }
        match r {
            Ok(o) if compile => texts.push(o.text),
            Ok(o) => {
                out.push_str(&o.text);
                out.push('\n');
            }
            Err(e) if compile => texts.push(format!(
                "// {name} at {:#x}: not decompiled: {e}\n",
                f.address
            )),
            Err(e) => {
                let _ = writeln!(out, "// {name} at {:#x}: {e}\n", f.address);
            }
        }
    }
    if compile {
        let funcs: Vec<(String, u64)> = found
            .list
            .iter()
            .map(|f| {
                (
                    names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
                    f.address,
                )
            })
            .collect();
        out.push_str(&compilable(&ctx, &texts, &funcs, &sized_symbols(obj)));
    }
}

/// A string the code builds with stores (see `built`), for the strings
/// list.
#[derive(Clone, Debug)]
pub struct BuiltString {
    /// The instructions that write it, in order.
    pub addrs: Vec<u64>,
    pub text: String,
    /// Bytes a character (1; 2 or 4 for wide text).
    pub unit: u8,
    /// Bytes written.
    pub bytes: usize,
}

/// The strings the functions build with stores, at least `min_len`
/// characters.
pub fn built_strings(
    obj: &Obj,
    found: &crate::functions::Functions,
    min_len: usize,
) -> Vec<BuiltString> {
    built_strings_but(obj, found, min_len, &Default::default())
}

/// The architectures whose code `built` reads.
fn builds_strings(obj: &Obj) -> bool {
    matches!(obj.arch, Arch::X86 | Arch::X86_64 | Arch::Aarch64) && obj.file.is_some() && !obj.relocatable
}

/// `built_strings`, but not for the functions in `done` (looked at by the
/// whole-program analysis already, `built_from_lifted`).
pub fn built_strings_but(
    obj: &Obj,
    found: &crate::functions::Functions,
    min_len: usize,
    done: &crate::hmap::HashSet<u64>,
) -> Vec<BuiltString> {
    if !builds_strings(obj) {
        return Vec::new();
    }
    let names = names_of(obj, found, false);
    let ctx = context_with(obj, Box::new(move |a| names.get(&a).cloned()), Vec::new());
    let funcs: Vec<(u64, u64)> = found
        .list
        .iter()
        .filter(|f| f.import.is_none() && (ctx.is_code)(f.address) && !done.contains(&f.address))
        .map(|f| (f.address, f.size))
        .collect();
    let threads = analysis::cores().clamp(1, 16);
    // The functions taken a few at a time by whichever thread is free
    // (not a fixed share each: libcef.dll's run went on for an hour on
    // one core, the other threads done with theirs); how far, every 30
    // seconds with `--progress`. `KIRE_STRINGS_SHARES_OFF`: fixed shares,
    // as before change 445.
    let dynamic = !crate::switches::on("KIRE_STRINGS_SHARES_OFF");
    let chunk = if dynamic { 64 } else { funcs.len().div_ceil(threads).max(1) };
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<&[(u64, u64)]> = funcs.chunks(chunk).collect();
    let workers = if dynamic { threads.min(parts.len()) } else { parts.len() };
    let mut out: Vec<BuiltString> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..workers)
            .map(|w| {
                let ctx = ctx.fork();
                let (next, parts, funcs) = (&next, &parts, &funcs);
                crate::util::spawn_scoped(sc, move || {
                    let mut out = Vec::new();
                    loop {
                        // (Fixed shares: each worker its own, once.)
                        let k = if dynamic {
                            next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        } else {
                            w
                        };
                        let Some(part) = parts.get(k) else { break };
                        if dynamic {
                            crate::progress::tick(
                                "strings the code builds: functions read",
                                (k * chunk).min(funcs.len()),
                                funcs.len(),
                            );
                        }
                        for &(start, size) in *part {
                            let Some((f, _)) = lifted(obj, &ctx, start, size) else {
                                continue;
                            };
                            if f.blocks.len() > 2000 {
                                continue;
                            }
                            for s in built::find(&f.blocks, &ctx, min_len.max(3)) {
                                out.push(BuiltString {
                                    addrs: s.addrs,
                                    text: s.text,
                                    unit: s.unit,
                                    bytes: s.bytes.len(),
                                });
                            }
                        }
                        if !dynamic {
                            break;
                        }
                    }
                    out
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|s| s.addrs.first().copied());
    out.dedup_by_key(|s| s.addrs.first().copied());
    out
}

/// The strings the functions the whole-program analysis lifted build
/// (its lifted functions, as it ends: `built_strings` had lifted every
/// function again, a second time over Spotify's libcef.dll's 780,000), at
/// least 3 characters (the strings list takes its own fewest after); and
/// the functions looked at. Since change 446.
pub(crate) fn built_from_lifted(
    obj: &Obj,
    ctx: &Ctx,
    lifted: HashMap<u64, (passes::Func, u32)>,
) -> (crate::hmap::HashSet<u64>, Vec<BuiltString>) {
    if !builds_strings(obj) {
        return Default::default();
    }
    let funcs: Vec<(u64, passes::Func)> = lifted.into_iter().map(|(a, (f, _))| (a, f)).collect();
    let done: crate::hmap::HashSet<u64> = funcs.iter().map(|x| x.0).collect();
    let threads = analysis::cores().clamp(1, 16);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<&[(u64, passes::Func)]> = funcs.chunks(64).collect();
    let mut out: Vec<BuiltString> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..threads.min(parts.len()))
            .map(|_| {
                let ctx = ctx.fork();
                let (next, parts) = (&next, &parts);
                crate::util::spawn_scoped(sc, move || {
                    let mut out = Vec::new();
                    while let Some(part) = parts.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                        for (_, f) in *part {
                            if f.blocks.len() > 2000 {
                                continue;
                            }
                            for s in built::find(&f.blocks, &ctx, 3) {
                                out.push(BuiltString {
                                    addrs: s.addrs,
                                    text: s.text,
                                    unit: s.unit,
                                    bytes: s.bytes.len(),
                                });
                            }
                        }
                    }
                    out
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|s| s.addrs.first().copied());
    out.dedup_by_key(|s| s.addrs.first().copied());
    (done, out)
}

/// `operator new` for one object (not `new[]`): `_Znwm`, MSVC's
/// `??2@YAPEAX_K@Z`, their nothrow forms.
fn is_operator_new(name: &str) -> bool {
    let n = name.strip_prefix("__imp_").unwrap_or(name);
    let n = n
        .split('@')
        .next()
        .filter(|_| !n.starts_with("??"))
        .unwrap_or(n);
    let n = n.trim_start_matches('_');
    n.starts_with("Znwm") || n.starts_with("Znwj") || n.starts_with("??2@Y") || n == "operator new"
}

/// The symbol table's C++ names (mangled: `_ZN...`, `?...`), and the
/// scopes they show to be classes.
fn mangled_names(obj: &Obj) -> Mangled {
    use object::{Object, ObjectSymbol};
    let mut out = Mangled::default();
    let Some(file) = obj.file.as_ref() else {
        return out;
    };
    for s in file.symbols().chain(file.dynamic_symbols()) {
        let Ok(n) = s.name() else { continue };
        // (Free functions too, `_Z4bumpR7Counterd`: their parameters'
        // types; what takes `this` checks for `_ZN` itself.)
        if s.is_definition() && (n.starts_with("_Z") || n.starts_with('?')) {
            out.by_addr
                .entry(s.address())
                .or_insert_with(|| n.to_string());
        }
        // (Defined or not: an undefined vtable still names a class.)
        if let Some(c) = class_of_symbol(n) {
            out.classes.insert(c);
        }
    }
    for c in &out.classes {
        // Each scope around it, `::` inside template arguments aside.
        let mut angle = 0i32;
        let b = c.as_bytes();
        for i in 1..b.len() {
            match b[i] {
                b'<' => angle += 1,
                b'>' => angle -= 1,
                b':' if angle == 0 && b[i - 1] == b':' && !out.classes.contains(&c[..i - 1]) => {
                    out.namespaces.insert(c[..i - 1].to_string());
                }
                _ => {}
            }
        }
    }
    out
}

/// The class an Itanium C++ symbol shows to exist: `vtable for C`,
/// `typeinfo for C`, `typeinfo name for C`, a constructor or destructor
/// (`C::C(...)`, `C::~C()`), or a `const` method (`_ZNK`, `_ZNVK`),
/// which only a class has.
fn class_of_symbol(name: &str) -> Option<String> {
    if name.starts_with("_ZTV") || name.starts_with("_ZTI") || name.starts_with("_ZTS") {
        let d = crate::symbols::demangle_any(name);
        return d
            .strip_prefix("vtable for ")
            .or_else(|| d.strip_prefix("typeinfo for "))
            .or_else(|| d.strip_prefix("typeinfo name for "))
            .map(str::to_string);
    }
    if !name.starts_with("_ZN") {
        return None;
    }
    let d = crate::symbols::demangle_any(name);
    let (scope, last, _) = method_scope(&d)?;
    // (A template's arguments aren't part of the class's own name.)
    fn bare(s: &str) -> &str {
        s.split('<').next().unwrap_or(s)
    }
    (name.starts_with("_ZNK")
        || name.starts_with("_ZNVK")
        || last.starts_with('~')
        || bare(last) == bare(scope))
    .then(|| scope.to_string())
}

/// The types an Itanium C++ name (`_Z...`) declares for a function's
/// parameters, by their place among the ones the code reads (`f.params`):
/// `this` a pointer to its class, references and classes passed by
/// invisible reference (`std::string`) pointers, the C types as they are.
/// Only where the places are sure: what a class passed by value takes is
/// not known, so nothing after one; nothing at all where a struct may be
/// returned through a hidden first parameter (it pops 4 bytes on 32-bit
/// x86, or returns its first parameter), nor for MSVC's names.
pub(crate) fn signature_types(
    ctx: &Ctx,
    start: u64,
    sym: &str,
    f: &passes::Func,
    mangled: &Mangled,
    returns_first: bool,
) -> Vec<(usize, proto::CType)> {
    let mut out = Vec::new();
    if !sym.starts_with("_Z") || f.params.is_empty() || returns_first {
        return out;
    }
    if f.conv == Conv::Cdecl32
        && (matches!(x86::ret_pops(ctx, start), Some(n) if n > 0)
            || f.params.iter().any(|(l, _)| matches!(l, ir::Loc::Reg(_))))
    {
        return out;
    }
    let d = crate::symbols::demangle_any(sym);
    if d == sym {
        return out;
    }
    // The arguments: what the parentheses after the name hold.
    let qualified = qualified_name(&d);
    let Some(at) = d.find(qualified) else {
        return out;
    };
    let Some(rest) = d[at + qualified.len()..].strip_prefix('(') else {
        return out;
    };
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in rest.char_indices() {
        match c {
            '(' | '<' | '[' => depth += 1,
            ')' if depth == 0 => {
                close = Some(i);
                break;
            }
            ')' | '>' | ']' => depth -= 1,
            _ => {}
        }
    }
    let Some(close) = close else { return out };
    let args_text = rest[..close].trim();
    let mut args: Vec<String> = Vec::new();
    if !args_text.is_empty() && args_text != "void" {
        let mut depth = 0i32;
        let mut cur = String::new();
        for c in args_text.chars() {
            match c {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    args.push(std::mem::take(&mut cur).trim().to_string());
                    continue;
                }
                _ => {}
            }
            cur.push(c);
        }
        args.push(cur.trim().to_string());
    }
    let env = ctx.types.borrow().clone();
    let ptr = ctx.ptr;
    // (A class the types don't hold yet: `void*`, what struct recovery
    // gives a type of its own to, and not a class the code's use
    // suggests; the class once its record is there.)
    let class_ptr = |c: &str| -> Option<proto::CType> {
        if c.is_empty() || c.contains(['(', '&', '*']) {
            return None;
        }
        Some(match env.records.get(c) {
            Some(r) => proto::pointer_to(
                proto::CType {
                    text: c.to_string(),
                    size: r.size,
                    kind: proto::TKind::Aggregate,
                    pointee: None,
                },
                ptr,
            ),
            None => proto::pointer_to(proto::base_type("void", ptr), ptr),
        })
    };
    // What an argument is: its type (None: one not to give, a class
    // not known), and whether it is a float, and how many bytes of
    // stack it takes on 32-bit x86 (None: not known, a class by value).
    let arg = |a: &str| -> (Option<proto::CType>, bool, Option<u32>) {
        let a = a.trim();
        let a = a.strip_suffix(" const").unwrap_or(a).trim();
        if let Some(inner) = a.strip_suffix('&') {
            let inner = inner.trim_end_matches('&').trim();
            let inner = inner.strip_suffix(" const").unwrap_or(inner).trim();
            let b = proto::base_type(inner, ptr);
            let t = if b.kind != proto::TKind::Aggregate {
                Some(proto::pointer_to(b, ptr))
            } else {
                class_ptr(inner)
            };
            return (t, false, Some(4));
        }
        if let Some(inner) = a.strip_suffix('*') {
            let inner = inner.trim();
            let bare = inner.strip_suffix(" const").unwrap_or(inner).trim();
            let b = proto::base_type(bare, ptr);
            let t = if bare.contains(['*', '(']) {
                // (A pointer to a pointer, to a function: a pointer.)
                Some(proto::pointer_to(proto::base_type("void", ptr), ptr))
            } else if b.kind != proto::TKind::Aggregate {
                let text = if inner.ends_with(" const") {
                    format!("const {bare}")
                } else {
                    bare.to_string()
                };
                Some(proto::pointer_to(proto::base_type(&text, ptr), ptr))
            } else {
                class_ptr(bare)
            };
            return (t, false, Some(4));
        }
        let b = proto::base_type(a, ptr);
        match b.kind {
            proto::TKind::Float => {
                let size = b.size;
                (Some(b), true, (size <= 8).then_some(size.max(4)))
            }
            proto::TKind::Int | proto::TKind::Uint => {
                let size = b.size;
                (Some(b), false, Some(size.max(4)))
            }
            _ => {
                // Classes the Itanium ABI passes by invisible reference
                // (not trivially copyable): the library's strings and
                // containers.
                let by_ref = [
                    "std::string",
                    "std::wstring",
                    "std::basic_string<",
                    "std::__cxx11::basic_string<",
                    "std::vector<",
                    "std::list<",
                    "std::map<",
                    "std::set<",
                    "std::deque<",
                    "std::__cxx11::list<",
                ];
                if by_ref
                    .iter()
                    .any(|p| a == p.trim_end_matches('<') || a.starts_with(p))
                {
                    (class_ptr(a), false, Some(4))
                } else {
                    (None, false, None)
                }
            }
        }
    };
    // (A thunk to a virtual function, `_ZThn8_...`: `this` first too, of a
    // base inside the class, its bytes. It had the first argument's type:
    // `wchar_t* a1` and `a1 - 4`. Change 1010, `KIRE_THUNK_THIS_OFF`.)
    let thunk = (sym.starts_with("_ZTh") || sym.starts_with("_ZTv") || sym.starts_with("_ZTc"))
        && !crate::switches::on("KIRE_THUNK_THIS_OFF");
    // (A virtual one whatever it reads: 7-Zip's `ScanProgress(const
    // CDirItemsStat&, const FString&, bool)`, whose last parameter nothing
    // reads, had each of its types one too early. Change 1010,
    // `KIRE_VIRTUAL_THIS_OFF`.)
    let method = !thunk
        && (cpp_method(sym, f.params.len(), mangled)
            || sym.starts_with("_ZN")
                && !crate::switches::on("KIRE_VIRTUAL_THIS_OFF")
                && ctx.method_classes().contains_key(&start));
    // (A clone of GCC's, `ImDrawList::PathArcTo(ImVec2 const&, float, float,
    // float, int) [clone .part.0]`, may leave parameters out: as many as the
    // name says doesn't mean there is no `this`. It had `ImVec2* this_2, int
    // center`. Change 1050, `KIRE_CLONE_PARAMS_COUNTED`.)
    let clone = [".part.", ".isra.", ".constprop."].iter().any(|c| sym.contains(c));
    if clone && !method && sym.starts_with("_ZN") && !crate::switches::on("KIRE_CLONE_PARAMS_COUNTED") {
        return out;
    }
    let mut kinds: Vec<(Option<proto::CType>, bool, Option<u32>)> = Vec::new();
    if method {
        let Some((scope, _, _)) = method_scope(&d) else {
            return out;
        };
        kinds.push((class_ptr(scope), false, Some(4)));
    } else if thunk {
        kinds.push((Some(proto::pointer_to(proto::base_type("void", ptr), ptr)), false, Some(4)));
    }
    for a in &args {
        if a == "..." {
            break;
        }
        let mut k = arg(a);
        if let Some(t) = &mut k.0 {
            t.wide_chars(ctx.abi.wchar);
        }
        kinds.push(k);
    }
    // Where each goes.
    let mut places: Vec<(ir::Loc, Option<proto::CType>)> = Vec::new();
    match f.conv {
        Conv::Cdecl32 => {
            let mut off = 4i64;
            for (t, _, size) in kinds {
                let Some(size) = size else { break };
                places.push((ir::Loc::Stack(off, 0), t));
                off += size as i64;
            }
        }
        Conv::SysV | Conv::Aapcs64 => {
            let (ints, floats) = arg_reg_lists(f.conv);
            let (mut i, mut v) = (0, 0);
            for (t, fl, size) in kinds {
                if size.is_none() {
                    break;
                }
                let r = if fl {
                    v += 1;
                    floats.get(v - 1)
                } else {
                    i += 1;
                    ints.get(i - 1)
                };
                let Some(&r) = r else { break };
                places.push((ir::Loc::Reg(r), t));
            }
        }
        Conv::Win64 => {
            let (ints, floats) = arg_reg_lists(f.conv);
            for (k, (t, fl, size)) in kinds.into_iter().enumerate() {
                if size.is_none() {
                    break;
                }
                let r = if fl { floats.get(k) } else { ints.get(k) };
                let Some(&r) = r else { break };
                places.push((ir::Loc::Reg(r), t));
            }
        }
        _ => {}
    }
    // Every parameter the code reads where one goes (one elsewhere: the
    // places aren't what the name says, so none).
    let known = places.len();
    for (k, (l, _)) in f.params.iter().enumerate() {
        let hit = places.iter().find(|(p, _)| match (p, l) {
            (ir::Loc::Stack(a, _), ir::Loc::Stack(b, _)) => a == b,
            (a, b) => a == b,
        });
        match hit {
            Some((_, Some(t))) => out.push((k, t.clone())),
            Some((_, None)) => {}
            // Past what is known (after a class by value): left alone.
            None if k >= known => {}
            None => return Vec::new(),
        }
    }
    out
}

/// Each call of a C++ library function of another file: the arguments its
/// name declares (`library_args`).
fn library_calls(f: &mut passes::Func, ctx: &Ctx) {
    if !matches!(f.conv, Conv::SysV | Conv::Aapcs64) || crate::switches::on("KIRE_LIBRARY_ARGS_UNSAID") {
        return;
    }
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        let ir::StmtKind::Call { callee, hints, .. } = &mut s.kind else { continue };
        let name = match callee {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) if import_stub(ctx, *a) => (ctx.name_at)(*a),
            _ => None,
        };
        match name.and_then(|n| library_args(&n)) {
            Some((m, true)) => hints.regargs = Some(m),
            Some((m, false)) => hints.maxargs = Some(m),
            None => {}
        }
    }
}

/// The argument registers a C++ library function (Itanium names) takes, by
/// what its name declares, and whether that many exactly (or at most): `std::ios_base::~ios_base()` one, its
/// object; `std::ostream::put(char)` two. None where the name doesn't say:
/// a class by value, `...`, a class returned (a pointer to it goes first).
/// Change 1017, `KIRE_LIBRARY_ARGS_UNSAID`.
pub(crate) fn library_args(name: &str) -> Option<(usize, bool)> {
    let bare = name.split('@').next().unwrap_or(name);
    // (Demangled already, as the command line's `-C` gives them.)
    let shown = bare.starts_with("std::");
    if !(shown || bare.starts_with("_ZNS") || bare.starts_with("_ZNKS") || bare.starts_with("_ZS")) {
        return None;
    }
    // (Without its arguments: those whose name alone says.)
    if shown && !bare.contains('(') {
        return match bare {
            "std::ostream::put" => Some((2, true)),
            // (A number written may be in a register of floats.)
            "std::ostream::operator<<" | "std::istream::operator>>" => Some((2, false)),
            "std::ostream::flush" | "std::ios_base::~ios_base" | "std::locale::~locale" => Some((1, true)),
            n if n.starts_with("std::__ostream_insert<") => Some((3, true)),
            _ => None,
        };
    }
    let d = if shown { bare.to_string() } else { crate::symbols::demangle_any(bare) };
    let (scope, last, args) = method_scope(&d)?;
    if d.contains("[abi:") || scope.contains("filesystem") || scope.contains("chrono") {
        return None;
    }
    let own = |s: &str| {
        // (The class's own name, without its arguments and scope.)
        let s = s.split('<').next().unwrap_or(s);
        s.rsplit("::").next().unwrap_or(s).to_string()
    };
    let made = last.starts_with('~') || own(last) == own(scope);
    // (A result that may be a class, for which a pointer is passed.)
    let gives = last.contains("throw") || matches!(last, "put" | "write" | "flush" | "seekp" | "init" | "clear" | "setstate" | "close")
        || last.starts_with("operator") && last.contains('=')
        || matches!((scope, last), ("std::ostream", "operator<<") | ("std::istream", "operator>>"))
        || last.starts_with("_M_insert<")
        || last.starts_with("_Rb_tree_")
        || last.starts_with("__ostream_insert<");
    if !made && !gives {
        return None;
    }
    let namespace = matches!(scope, "std" | "std::__detail" | "std::__cxx11");
    let mut n = usize::from(!namespace);
    // (The virtual bases' table, for a stream's base-object constructor.)
    let table =
        made && scope.contains("stream") && !scope.contains("streambuf") && (shown || bare.contains("C2E") || bare.contains("D2E"));
    n += usize::from(table);
    let mut depth = 0;
    let mut from = 0;
    let mut each = Vec::new();
    for (i, c) in args.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                each.push(args[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    each.push(args[from..].trim());
    for a in each.into_iter().filter(|a| !a.is_empty() && *a != "void") {
        n += match a {
            "double" | "float" | "long double" => 0,
            "bool" | "char" | "signed char" | "unsigned char" | "short" | "unsigned short" | "int" | "unsigned int"
            | "long" | "unsigned long" | "long long" | "unsigned long long" | "wchar_t" => 1,
            a if a.ends_with(['*', '&']) || a.ends_with("* const") || a.starts_with("std::_Ios_") => 1,
            _ => return None,
        };
    }
    Some((n, !table))
}

/// A demangled function's scope, its own name and its arguments:
/// `ns::C::f<int>(int, X<a::b>)` gives (`ns::C`, `f<int>`, `int, X<a::b>`).
/// The return type a template function shows is left out, and `::` inside
/// template arguments doesn't count. None for a name with no scope.
fn method_scope(d: &str) -> Option<(&str, &str, &str)> {
    let qualified = qualified_name(d);
    let q_at = d.find(qualified)?;
    let rest = d[q_at + qualified.len()..].strip_prefix('(')?;
    // The arguments: up to the parenthesis that closes the list.
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => {
                close = Some(i);
                break;
            }
            ')' => depth -= 1,
            _ => {}
        }
    }
    let args = &rest[..close?];
    // The last `::` outside `<...>`.
    let mut angle = 0i32;
    let mut split = None;
    let bytes = qualified.as_bytes();
    for (i, &c) in bytes.iter().enumerate() {
        match c {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b':' if angle == 0 && i > 0 && bytes[i - 1] == b':' => split = Some(i - 1),
            _ => {}
        }
    }
    let at = split?;
    let (scope, last) = (&qualified[..at], &qualified[at + 2..]);
    (!scope.is_empty() && !last.is_empty()).then_some((scope, last, args))
}

/// Is `name` (a symbol, mangled) a C++ method that takes `this`, given
/// the `found` parameters the code reads? MSVC's names say (`public: void
/// __cdecl C::f(int)`, `static` when not); the Itanium ABI's say only for
/// `const` methods, constructors and destructors; otherwise a function
/// that reads one parameter more than its name declares takes `this`,
/// unless its scope is known to be a namespace (`Mangled::namespaces`:
/// a struct passed by value takes two registers, and `...` any number).
pub fn cpp_method(name: &str, found: usize, mangled: &Mangled) -> bool {
    if !(name.starts_with("_ZN") || name.starts_with('?')) {
        return false;
    }
    let d = crate::symbols::demangle_any(name);
    if d == name {
        return false;
    }
    if name.starts_with('?') {
        let member = ["public: ", "protected: ", "private: "]
            .iter()
            .any(|a| d.starts_with(a));
        return member && !d.contains(": static ");
    }
    // `const` methods: `_ZNK...`, `_ZNVK...`.
    if name.starts_with("_ZNK") || name.starts_with("_ZNVK") {
        return true;
    }
    let Some((scope, last, args)) = method_scope(&d) else {
        return false;
    };
    // (A template's arguments aren't part of the class's own name.)
    fn bare(s: &str) -> &str {
        s.split('<').next().unwrap_or(s)
    }
    if last.starts_with('~') || bare(last) == bare(scope) {
        return true;
    }
    if mangled.namespaces.contains(scope) && !mangled.classes.contains(scope) {
        return false;
    }
    // The parameters it declares: top-level commas, `()` none.
    let declared = if args.trim().is_empty() || args.trim() == "void" {
        0
    } else {
        let mut depth = 0i32;
        let mut n = 1;
        for c in args.chars() {
            match c {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth -= 1,
                ',' if depth == 0 => n += 1,
                _ => {}
            }
        }
        n
    };
    found == declared + 1
}

#[cfg(test)]
mod cpp_this_tests {
    use super::{Mangled, class_of_symbol, cpp_method};

    #[test]
    fn methods_take_this() {
        let mut known = Mangled::default();
        known.classes.extend(["Foo", "ns::Bar"].map(str::to_string));
        known.namespaces.insert("ns".to_string());
        let m = |n: &str, found: usize| cpp_method(n, found, &known);
        // Itanium: `const` methods, constructors and destructors always;
        // otherwise, in a class, one parameter more than the name declares.
        assert!(m("_ZNK3Foo3getEv", 1));
        assert!(m("_ZN3FooC2Ev", 1));
        assert!(m("_ZN3FooD2Ev", 1));
        assert!(m("_ZN3Foo3barEi", 2));
        assert!(!m("_ZN3Foo3barEi", 1));
        // A static method: as many as declared.
        assert!(!m("_ZN8tinyxml27XMLUtil14SkipWhiteSpaceEPKcPi", 2));
        // A function in a known namespace: never, whatever it reads
        // (`ns::f(P)` with `P` two words takes two registers).
        assert!(!m("_ZN2ns1fEi", 1));
        assert!(!m("_ZN2ns1fEi", 2));
        assert!(!m("_ZN2ns1fENS_1PE", 2));
        // A scope nothing is known about: one more than declared.
        assert!(m("_ZN3Baz3barEi", 2));
        assert!(!m("_ZN3Baz3barEi", 1));
        // Not C++: never.
        assert!(!m("main", 2));
        // MSVC says: a member, unless static.
        assert!(m("?bar@Foo@@QEAAXH@Z", 2));
        assert!(!m("?bar@Foo@@SAXH@Z", 1));
    }

    #[test]
    fn classes_from_symbols() {
        assert_eq!(
            class_of_symbol("_ZTVN8tinyxml27XMLNodeE").as_deref(),
            Some("tinyxml2::XMLNode")
        );
        assert_eq!(class_of_symbol("_ZTI3Foo").as_deref(), Some("Foo"));
        assert_eq!(class_of_symbol("_ZN3FooC2Ev").as_deref(), Some("Foo"));
        assert_eq!(
            class_of_symbol("_ZN2ns3FooD1Ev").as_deref(),
            Some("ns::Foo")
        );
        assert_eq!(
            class_of_symbol("_ZNK2ns3Foo3getEv").as_deref(),
            Some("ns::Foo")
        );
        assert_eq!(class_of_symbol("_ZN2ns3Foo3setEi"), None);
        assert_eq!(class_of_symbol("_ZN2ns1fEi"), None);
        assert_eq!(class_of_symbol("main"), None);
    }

    #[test]
    fn arguments_library_names_declare() {
        use super::library_args;
        assert_eq!(library_args("_ZNSt8ios_baseD2Ev"), Some((1, true)));
        assert_eq!(library_args("_ZNSo3putEc@GLIBCXX_3.4"), Some((2, true)));
        assert_eq!(library_args("_ZNSo9_M_insertIdEERSoT_"), Some((1, true)));
        assert_eq!(library_args("_ZSt16__throw_bad_castv"), Some((0, true)));
        assert_eq!(library_args("_ZSt20__throw_length_errorPKc"), Some((1, true)));
        assert_eq!(library_args("std::ios_base::~ios_base()"), Some((1, true)));
        assert_eq!(library_args("std::ostream::put"), Some((2, true)));
        assert_eq!(library_args("std::ostream::operator<<"), Some((2, false)));
        assert_eq!(library_args("_ZNSolsEi@GLIBCXX_3.4"), Some((2, true)));
        assert_eq!(library_args("_ZNSo9_M_insertIdEERSoT_"), Some((1, true)));
        // The virtual bases' table too.
        assert_eq!(library_args("_ZNSdD2Ev"), Some((2, false)));
        // What may return a class through a pointer: not said.
        assert_eq!(library_args("_ZNKSt8ios_base6getlocEv"), None);
        assert_eq!(library_args("printf"), None);
        assert_eq!(library_args("_ZN5Catch3runEv"), None);
    }

    #[test]
    fn scopes_of_demangled_names() {
        use super::method_scope;
        assert_eq!(method_scope("ns::C::f(int)"), Some(("ns::C", "f", "int")));
        assert_eq!(method_scope("f(int)"), None);
        // A template method shows its return type, and `::` in its arguments.
        assert_eq!(
            method_scope(
                "tinyxml2::XMLText* tinyxml2::XMLDocument::CreateUnlinkedNode<tinyxml2::XMLText, 112ul>(tinyxml2::MemPoolT<112ul>&)"
            ),
            Some((
                "tinyxml2::XMLDocument",
                "CreateUnlinkedNode<tinyxml2::XMLText, 112ul>",
                "tinyxml2::MemPoolT<112ul>&"
            ))
        );
        assert_eq!(
            method_scope("Foo::operator()(int, int)"),
            Some(("Foo", "operator()", "int, int"))
        );
        assert_eq!(
            method_scope("ns::Foo::~Foo()"),
            Some(("ns::Foo", "~Foo", ""))
        );
        // A template argument with a cast in it (how the demangler writes
        // `10ul`): not the argument list. (`cpp_method` used to take the
        // first `(` for it and miss this destructor's `this`.)
        assert_eq!(
            method_scope("tinyxml2::DynArray<char, (unsigned long)10>::~DynArray()"),
            Some((
                "tinyxml2::DynArray<char, (unsigned long)10>",
                "~DynArray",
                ""
            ))
        );
    }
}

#[cfg(test)]
mod format_tests {
    use super::format_convs;

    fn texts(f: &str) -> Option<Vec<String>> {
        format_convs(f, 8).map(|v| {
            v.into_iter()
                .map(|t| t.map(|t| t.text).unwrap_or_else(|| "?".into()))
                .collect()
        })
    }

    #[test]
    fn conversions_in_order() {
        assert_eq!(
            texts("Doing %s ops for %ds on %d size blocks: %%"),
            Some(vec!["const char*".into(), "int".into(), "int".into()])
        );
        assert_eq!(
            texts("%*s %lu %p"),
            Some(vec![
                "int".into(),
                "const char*".into(),
                "int64_t".into(),
                "void*".into()
            ])
        );
        // Floats can't be lined up with the integer arguments; an unknown
        // conversion ends the list.
        assert_eq!(texts("%s %.2f"), None);
        assert_eq!(
            texts("%s %n %d"),
            Some(vec!["const char*".into(), "?".into()])
        );
    }
}

#[cfg(test)]
mod less_specific_tests {
    use super::{less_specific, proto};

    #[test]
    fn text_is_not_less_than_a_struct() {
        let st = proto::CType::from_json(&serde_json::json!(
            {"k": "p", "p": {"k": "a", "s": 144, "t": "struct stat"}, "s": 8, "t": "struct stat*"}
        ))
        .unwrap();
        let text = proto::pointer_to(proto::base_type("const char", 8), 8);
        let void = proto::pointer_to(proto::base_type("void", 8), 8);
        // (A caller's struct takes a `void *`'s place, not text's.)
        assert!(less_specific(&void, &st));
        assert!(!less_specific(&text, &st));
    }
}

#[cfg(test)]
mod library_region_tests {
    use super::library_region_of;
    use crate::hmap::{HashMap, HashSet};

    #[test]
    fn the_end_where_matches_are_most_is_library_code() {
        // 100 functions of the program, then 60 of library code, 40 of them
        // matched (every third not); a match among the program's calls one
        // of the program's (the same code as a library function's), another
        // only the library's.
        let addrs: Vec<u64> = (0..160).map(|i| 0x1000 + i * 0x10).collect();
        let mut matched: HashSet<u64> = (100..160u64).filter(|i| i % 3 != 0).map(|i| 0x1000 + i * 0x10).collect();
        let stub = 0x1000 + 10 * 0x10;
        let inline = 0x1000 + 20 * 0x10;
        matched.insert(stub);
        matched.insert(inline);
        let mut callees: HashMap<u64, Vec<u64>> = HashMap::default();
        callees.insert(stub, vec![0x1000 + 11 * 0x10]);
        callees.insert(inline, vec![0x1000 + 101 * 0x10]);
        let (range, wrong) = library_region_of(&addrs, &matched, &HashSet::default(), &callees, false);
        assert_eq!(range, Some((0x1000 + 100 * 0x10, u64::MAX)));
        assert!(wrong.contains(&stub));
        assert!(!wrong.contains(&inline));
        // Fewer than 20 matches: no region.
        let few: HashSet<u64> = (140..150u64).map(|i| 0x1000 + i * 0x10).collect();
        assert_eq!(library_region_of(&addrs, &few, &HashSet::default(), &HashMap::default(), false).0, None);
        // GNU-linked (change 515): what follows the libraries (`main`, the
        // `.cold` parts) isn't in the region.
        let mut addrs2 = addrs.clone();
        addrs2.extend((160..170u64).map(|i| 0x1000 + i * 0x10));
        let (range, _) = library_region_of(&addrs2, &matched, &HashSet::default(), &HashMap::default(), true);
        assert_eq!(range, Some((0x1000 + 100 * 0x10, 0x1000 + 158 * 0x10)));
    }
}

#[cfg(test)]
mod chunk_entry_tests {
    use super::{chunk_entry, context_with, decompile};
    use crate::hmap::HashMap;
    use iced_x86::{Code, Encoder, Instruction, Register};
    use std::sync::Arc;

    fn encode_at(ip: u64, insns: &[Instruction], pad_to: usize) -> Vec<u8> {
        let mut enc = Encoder::new(64);
        let mut at = ip;
        for ins in insns {
            let n = enc.encode(ins, at).expect("encode instruction");
            at += n as u64;
        }
        let mut buf = enc.take_buffer();
        let nop = {
            let mut e = Encoder::new(64);
            e.encode(&Instruction::with(Code::Nopd), 0).expect("nop");
            e.take_buffer()[0]
        };
        while buf.len() < pad_to {
            buf.push(nop);
        }
        buf
    }

    #[test]
    fn a_rel_tables_pointers_are_read_with_the_word_at_the_place() {
        // (32-bit ARM's RELATIVE relocations keep their addend at the
        // place: `defs[]`'s strings and functions, not null; change 885.)
        let bytes = std::fs::read("tests/fixtures/decompile/datatab-arm32").expect("read datatab-arm32");
        let obj = crate::model::Obj::parse("datatab-arm32", &bytes).expect("parse");
        let ctx = super::context_with(&obj, Box::new(|_| None), Vec::new());
        let raw = |a: u64| {
            let s = obj.sections.iter().find(|s| s.contents && s.vma <= a && a < s.vma + s.data.len() as u64).unwrap();
            let o = (a - s.vma) as usize;
            u32::from_le_bytes(s.data[o..o + 4].try_into().unwrap())
        };
        let mut n = 0;
        for &a in ctx.relocated.keys() {
            let read = u32::from_le_bytes((ctx.read)(a, 4).unwrap().try_into().unwrap());
            assert_eq!(read, raw(a), "{a:x}");
            n += usize::from(read != 0);
        }
        assert!(n >= 12, "{n}");
    }

    #[test]
    fn long_frameless_chunk_chains_and_cycles_do_not_overflow_stack() {
        let handle = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let bytes = std::fs::read("tests/fixtures/hello").expect("read hello fixture");
                let mut obj = crate::model::Obj::parse("hello", &bytes).expect("parse hello");

                // 1. Short 3-hop chain from a framed root resolves back to the root.
                let short_base = 0x50_0000u64;
                let mut short_mem = Vec::new();
                short_mem.extend(encode_at(
                    short_base,
                    &[
                        Instruction::with1(Code::Push_r64, Register::RBP).unwrap(),
                        Instruction::with2(Code::Mov_r64_rm64, Register::RBP, Register::RSP)
                            .unwrap(),
                        Instruction::with_branch(Code::Jmp_rel8_64, short_base + 0x10).unwrap(),
                    ],
                    0x10,
                ));
                for k in 1..3u64 {
                    let ip = short_base + k * 0x10;
                    short_mem.extend(encode_at(
                        ip,
                        &[
                            Instruction::with2(Code::Add_rm32_imm8, Register::EAX, 1).unwrap(),
                            Instruction::with_branch(Code::Jmp_rel8_64, ip + 0x10).unwrap(),
                        ],
                        0x10,
                    ));
                }
                short_mem.extend(encode_at(
                    short_base + 0x30,
                    &[
                        Instruction::with1(Code::Pop_r64, Register::RBP).unwrap(),
                        Instruction::with(Code::Retnq),
                    ],
                    0x10,
                ));

                // 2. 2,000-node alternating `ctx.pieces` + fallthrough/jump frameless chain.
                let chain_base = 0x60_0000u64;
                let count = 2_000usize;
                let stride = 0x10u64;
                let mut chain_mem = Vec::with_capacity((count + 1) * stride as usize);
                for k in 0..count {
                    let ip = chain_base + k as u64 * stride;
                    let insns = if k + 1 < count {
                        vec![
                            Instruction::with2(Code::Add_rm32_imm8, Register::EAX, 1).unwrap(),
                            Instruction::with_branch(Code::Jmp_rel8_64, ip + stride).unwrap(),
                        ]
                    } else {
                        vec![Instruction::with(Code::Retnq)]
                    };
                    chain_mem.extend(encode_at(ip, &insns, stride as usize));
                }

                // 3. 2-node `ctx.pieces` cycle.
                let cycle_base = 0x70_0000u64;
                let mut cycle_mem = Vec::new();
                for k in 0..2u64 {
                    cycle_mem.extend(encode_at(
                        cycle_base + k * 0x10,
                        &[Instruction::with(Code::Retnq)],
                        0x10,
                    ));
                }

                let mut starts: Vec<u64> = (0..4).map(|k| short_base + k * 0x10).collect();
                starts.extend((0..count as u64).map(|k| chain_base + k * stride));
                starts.extend([cycle_base, cycle_base + 0x10]);
                starts.sort_unstable();

                let mut pieces: HashMap<u64, u64> = HashMap::default();
                for k in (2..count).step_by(2) {
                    pieces.insert(
                        chain_base + k as u64 * stride,
                        chain_base + (k as u64 - 1) * stride,
                    );
                }
                pieces.insert(cycle_base, cycle_base + 0x10);
                pieces.insert(cycle_base + 0x10, cycle_base);

                let sec = obj
                    .sections
                    .iter_mut()
                    .find(|s| s.code)
                    .expect("code section");
                let total_len = ((cycle_base - short_base) as usize) + cycle_mem.len();
                let mut combined = vec![0u8; total_len];
                combined[..short_mem.len()].copy_from_slice(&short_mem);
                let chain_off = (chain_base - short_base) as usize;
                combined[chain_off..chain_off + chain_mem.len()].copy_from_slice(&chain_mem);
                let cycle_off = (cycle_base - short_base) as usize;
                combined[cycle_off..cycle_off + cycle_mem.len()].copy_from_slice(&cycle_mem);
                sec.vma = short_base;
                sec.lma = short_base;
                sec.size = combined.len() as u64;
                sec.data = std::borrow::Cow::Owned(combined);

                let mut ctx = context_with(&obj, Box::new(|_| None), Vec::new());
                ctx.reroot = true;
                ctx.called = Some(Arc::new(|_| false));
                ctx.starts = Arc::new(starts);
                ctx.pieces = Arc::new(pieces);
                ctx.name_at = Arc::new(|_| None);

                assert_eq!(chunk_entry(&obj, &ctx, short_base + 0x30), Some(short_base));

                let tail = chain_base + (count as u64 - 1) * stride;
                let hop_capped = chunk_entry(&obj, &ctx, tail);
                assert!(hop_capped.is_some());
                assert!(hop_capped.unwrap() > chain_base);

                let code_chain = decompile(&obj, &ctx, tail, stride, "sub_tail").expect("decompile chain");
                assert!(!code_chain.text.is_empty());

                let code_cycle = decompile(&obj, &ctx, cycle_base, 0x10, "sub_cycle").expect("decompile cycle");
                assert!(!code_cycle.text.is_empty());
            })
            .expect("spawn 1MB thread");
        handle.join().expect("thread finished without stack overflow");
    }
}

#[cfg(test)]
mod overrun_tests {
    /// The report itself, and MSVC x86's `__security_check_cookie`, the
    /// report only in what lies after its `ret`.
    #[test]
    fn overrun_report_ends_with_its_function() {
        let status = 0xc000_0409u32.to_le_bytes();
        // push 2; pop ecx; int 0x29; push 0xc0000409; call +0
        let report: &[u8] = &[0x6a, 2, 0x59, 0xcd, 0x29, 0x68, 9, 4, 0, 0xc0, 0xe8, 0, 0, 0, 0];
        assert!(super::reports_overrun(report, 32, status));
        // cmp ecx, [0x101ef180]; jne +1; ret; jmp +0
        let mut check = vec![0x3b, 0x0d, 0x80, 0xf1, 0x1e, 0x10, 0x75, 1, 0xc3, 0xe9, 0, 0, 0, 0];
        check.extend_from_slice(report);
        assert!(!super::reports_overrun(&check, 32, status));
    }
}
