//! What the decompiler knows of the binary while it works on a function
//! (`Ctx`): its names, prototypes, tables and conventions, and how that is
//! put together (`context_with`).

use super::*;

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
    /// 32-bit RISC-V (ILP32D): a0-a7, fa0-fa7, then the stack; result in a0/a1 or fa0/fa1.
    RiscV32,
    /// 64-bit RISC-V (LP64D): a0-a7, fa0-fa7, then the stack; result in a0/a1 or fa0/fa1.
    RiscV64,
    /// Go 1.17+ on x86-64 (ABIInternal): integer arguments and results in
    /// rax, rbx, rcx, rdi, rsi, r8-r11, floats in xmm0-xmm14; r14 is the
    /// current goroutine.
    GoAmd64,
    /// Go 1.18+ on AArch64 (ABIInternal): integer arguments and results in
    /// x0-x15, floats in v0-v15; x28 is the current goroutine.
    GoArm64,
}

/// For each function in a vtable: the class and the slot.
pub(super) type MethodClasses = std::sync::Arc<HashMap<u64, (String, usize)>>;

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
    /// RISC-V: XLEN width and optional `__global_pointer$`.
    pub riscv: Option<std::sync::Arc<riscv::Info>>,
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
    pub(super) summaries: std::cell::RefCell<HashMap<(u64, u32), Option<passes::Summary>>>,
    /// Bytes of arguments functions pop when they return (`ret N`), by
    /// address (32-bit x86).
    pub(crate) pops: std::cell::RefCell<HashMap<u64, Option<u32>>>,
    /// What the whole-program analysis found about the functions (see
    /// `analyze`): used before anything worked out from one function.
    pub(super) known: std::sync::Arc<std::sync::RwLock<HashMap<u64, passes::Summary>>>,
    /// During the analysis: functions some caller reads a second result
    /// of (rdx after the call: a pair, such as Rust's `Option<usize>`).
    pub(super) pairs: std::sync::Arc<std::sync::RwLock<crate::hmap::HashSet<u64>>>,
    /// During the analysis: functions found to return nothing whose
    /// result some caller reads (they end in a call through a pointer, or
    /// in a call to one of these).
    pub(super) needs: std::sync::Arc<std::sync::RwLock<crate::hmap::HashSet<u64>>>,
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
    pub(super) stand_ins: std::sync::Arc<std::sync::RwLock<HashMap<u64, u64>>>,
    /// Prototypes of the binary's functions (debug information).
    pub(super) protos: std::cell::RefCell<HashMap<u64, proto::Proto>>,
    /// The prototypes in classes' vtables, for the types they were made
    /// with (`virtuals`), and those of the virtual calls of the function
    /// at hand, by slot.
    /// The function in each slot of each class's vtable (see `virtuals`),
    /// for the types they were made from.
    pub(super) slot_methods: std::cell::RefCell<Option<(usize, std::sync::Arc<virtuals::SlotMethods>)>>,
    pub(super) slot_protos: std::cell::RefCell<Option<(usize, std::sync::Arc<virtuals::SlotProtos>)>>,
    pub(super) vcalls: std::cell::RefCell<HashMap<i64, proto::Proto>>,
    /// The code is made to be read, not to be run or compared: the library's
    /// code put inline may be said by its name (`inlined`).
    pub(super) printing: std::cell::Cell<bool>,
    /// Functions are named as C++ writes them (the command line's `-C`):
    /// those reached through the import table too.
    pub demangled: bool,
    /// Imports' stubs by their mangled names, where `name_at` gives them
    /// demangled, without their parameters. Change 1078.
    pub(super) import_names: std::sync::Arc<HashMap<u64, String>>,
    /// C that compiles: the own names of 32-bit ARM's base-convention
    /// helpers it calls by address (`keep_base_abi_proto`).
    pub(super) renamed_base_abi: std::cell::RefCell<HashMap<u64, String>>,
    /// During the analysis: functions as lifted, for the next round.
    pub(super) lifted: std::sync::Arc<std::sync::Mutex<HashMap<u64, (passes::Func, u32)>>>,
    pub(super) keep_lifted: std::cell::Cell<bool>,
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
    pub(super) ptr: u32,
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
    pub(super) unit_files: std::cell::RefCell<std::sync::Arc<HashMap<u64, String>>>,
    pub(super) unit_base: std::cell::RefCell<Option<std::sync::Arc<ctypes::TypeEnv>>>,
    pub(super) unit_envs: std::cell::RefCell<HashMap<String, std::sync::Arc<ctypes::TypeEnv>>>,
    /// The types with the recovered structs (`analysis::apply_structs`),
    /// kept for the next context set up from the same declarations and
    /// structs: a binary's kept decompiler set up again after a name was
    /// given (`serve::session`) parses them once, not again (576,000
    /// structs for Spotify's libcef.dll). Since change 464.
    pub(crate) types_memo: Option<TypesMemo>,
    /// The C library's and the system's types (`libtypes.h`), under those.
    pub(super) lib_types: std::sync::Arc<ctypes::TypeEnv>,
    /// Names and types people gave variables, by function: (variable as
    /// the decompiler names it, name, type).
    pub(super) user_vars: std::cell::RefCell<HashMap<u64, Vec<UserVar>>>,
    /// The class each function in a vtable is a virtual method of, and its
    /// slot (worked out once for the types in use).
    pub(super) methods: std::cell::RefCell<Option<(usize, MethodClasses)>>,
    /// Jump tables as the project says they are, by the jump's address.
    pub(super) table_fixes: std::cell::RefCell<std::sync::Arc<HashMap<u64, TableFix>>>,
    /// The symbol table's C++ names as they are (mangled): read once, for
    /// what a C++ name says that its demangled one doesn't.
    pub(super) mangled: std::sync::Arc<std::sync::OnceLock<Mangled>>,
    /// Cached post-`DT_INIT` / post-`Loader()` protector singleton snapshot
    /// (`Core::self_`, `StringManager`) so raw non-packed VMProtect binaries
    /// run their startup at most once across all decompiled functions.
    pub(crate) vmp_init_snap:
        std::sync::Arc<std::sync::OnceLock<Option<emulate::VmSnapshot>>>,
    /// Rust functions implementing a standard trait's method whose
    /// signature is fixed (`<T as core::fmt::Debug>::fmt`), by address:
    /// that prototype (see `proto::rust_trait_proto`). From the symbol
    /// table, so a copy without debug information has them too.
    pub(super) trait_protos: std::sync::Arc<HashMap<u64, proto::Proto>>,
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
pub(super) fn table_notes(sizes: &HashMap<u64, (TableSize, usize)>) -> Vec<String> {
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

pub(super) fn table_list(sizes: &HashMap<u64, (TableSize, usize)>) -> Vec<(u64, TableSize, usize)> {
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

    pub(super) fn known_ref(&self) -> std::sync::RwLockReadGuard<'_, HashMap<u64, passes::Summary>> {
        self.known.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The global object every caller passes function `f` first, from the
    /// whole-program analysis (see `Summary::this_global`).
    pub(crate) fn this_global_of(&self, f: u64) -> Option<u64> {
        self.known_ref().get(&f)?.this_global
    }

    pub(super) fn known_mut(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<u64, passes::Summary>> {
        self.known.write().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn lifted_mut(&self) -> std::sync::MutexGuard<'_, HashMap<u64, (passes::Func, u32)>> {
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
            riscv: self.riscv.clone(),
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
            slot_methods: std::cell::RefCell::new(self.slot_methods.borrow().clone()),
            slot_protos: std::cell::RefCell::new(self.slot_protos.borrow().clone()),
            vcalls: Default::default(),
            printing: Default::default(),
            demangled: self.demangled,
            import_names: self.import_names.clone(),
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
    pub(super) fn method_classes(&self) -> MethodClasses {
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
    pub(super) fn looked_up_var_type_proto(&self, n: &str) -> Option<proto::Proto> {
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
    pub(super) fn named_proto(&self, name: &str) -> Option<proto::Proto> {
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
        // (`long double`: on x86-64 and AArch64 Linux, where its values are
        // read.)
        let long = |t: &proto::CType| t.is_float() && t.size == 16;
        let read = self.conv == Some(Conv::SysV)
            || self.conv == Some(Conv::Aapcs64) && !self.pe && !crate::switches::on("KIRE_QUADS_OFF");
        if !read && (long(&p.ret) || p.params.iter().any(|x| long(&x.ty))) {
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

    /// The bytes that say a `long double`.
    pub(crate) fn long_bytes(&self) -> usize {
        if self.conv == Some(Conv::Aapcs64) { 16 } else { 10 }
    }

    /// The registers a callee takes `long double`s in on AArch64, and
    /// whether it gives one: by its prototype, or what is known of its own
    /// code.
    pub(crate) fn long_doubles_of(&self, c: &ir::Callee) -> Option<quads::Takes> {
        let conv = self.conv.filter(|c| *c == Conv::Aapcs64)?;
        if let Some(p) = self.callee_proto(c) {
            return Some((quads::passed(conv, p.params.iter().map(|x| &x.ty)), p.ret.is_quad(conv)));
        }
        let t = match c {
            ir::Callee::Addr(t) => *t,
            c => self.via(c)?,
        };
        let known = self.known_ref();
        let s = known.get(&t)?;
        let gives = s.ret_type.as_ref().is_some_and(|t| t.is_quad(conv) && t.text == "long double");
        // (Its integer parameters, then its floating point ones.)
        let regs: Vec<u8> = s
            .param_types
            .iter()
            .skip(s.args)
            .take(8)
            .enumerate()
            .filter(|(_, t)| t.as_ref().is_some_and(|t| t.text == "long double"))
            .map(|(k, _)| arm64::V0 + k as u8)
            .collect();
        (gives || !regs.is_empty()).then_some((regs, gives))
    }

    /// The name of what a call calls.
    pub(crate) fn called_name(&self, c: &ir::Callee) -> Option<String> {
        match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(t) => (self.name_at)(*t),
            ir::Callee::Ptr(_) => self.via(c).and_then(|t| (self.name_at)(t)),
        }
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
    pub(super) fn pointer_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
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
    pub(super) fn looked_up_var_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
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
    pub(super) fn slot_proto(&self, p: &ir::Expr) -> Option<proto::Proto> {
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
            // (MIPS / RISC-V: a function's address in a register, set in another block.)
            ir::Callee::Ptr(ir::Expr::Global(t))
                if (self.mips.is_some() || self.riscv.is_some()) && (self.is_code)(*t) =>
            {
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
        // (Of another object file: a loop, which `cofflink` makes of one
        // nothing follows a call of.)
        if self.stub_area.is_some_and(|(from, to)| (from..to).contains(&a)) {
            return (self.code_from)(a, 4).is_some_and(|c| c.starts_with(&[0xeb, 0xfe]) || c.starts_with(&[0, 0, 0, 0x14]));
        }
        self.known_ref().get(&a).is_some_and(|s| s.noreturn)
    }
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
        Arch::RiscV32 => Some(Conv::RiscV32),
        Arch::RiscV64 => Some(Conv::RiscV64),
        _ => None,
    }
}

/// 32-bit ARM: which code is Thumb code, from the mapping symbols (`$t`,
/// `$a`) and the function symbols (a Thumb one's address has its low bit
/// set). Elsewhere, and without either: never.
pub(super) fn thumb_marks(obj: &Obj) -> impl Fn(u64) -> Option<bool> + Send + Sync + use<> {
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

pub(super) fn thumb_marks_of(file: Option<&object::File>) -> impl Fn(u64) -> Option<bool> + Send + Sync + use<> {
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
        Conv::RiscV32 | Conv::RiscV64 => (
            (riscv::A0..riscv::A0 + 8).collect(),
            (0..8).map(|i| riscv::FA0 + i).collect(),
        ),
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
        Conv::RiscV32 | Conv::RiscV64 => riscv::call_regs(),
        _ => x86::call_regs(conv),
    }
}

/// The functions an ELF file both has and gives to others (its dynamic
/// symbols), by name.
pub(super) fn own_exports(obj: &Obj) -> HashMap<String, u64> {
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

/// The data an ELF file both has and gives to others, by name.
fn own_data_exports(obj: &Obj) -> HashMap<String, u64> {
    use object::{Object, ObjectSymbol, ObjectSymbolTable};
    let Some(file) = obj.file.as_ref().filter(|f| f.format() == object::BinaryFormat::Elf) else {
        return HashMap::default();
    };
    let Some(all) = file.dynamic_symbol_table() else { return HashMap::default() };
    // (Not `is_definition`: a template's has a binding of GNU's own.)
    all.symbols()
        .filter(|s| s.kind() == object::SymbolKind::Data && !s.is_undefined() && s.address() != 0)
        .filter_map(|s| Some((s.name().ok()?.to_string(), s.address())))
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
    let riscv_info = if matches!(obj.arch, Arch::RiscV32 | Arch::RiscV64) {
        Some(std::sync::Arc::new(riscv::info(obj)))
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
        // (Its own data too, which another library may stand in for just the
        // same: the GOT entry is the object's address, `kept.type = type`
        // for `rax = &kept; *(int32_t*)(rax + 16) = type`. Only there, where
        // nothing is added to it. Change 1106, `KIRE_OWN_DATA_IMPORTS_OFF`.)
        let own_data = if crate::switches::on("KIRE_OWN_DATA_IMPORTS_OFF") { HashMap::default() } else { own_data_exports(obj) };
        let in_got = |a: u64| obj.sections.iter().any(|s| s.alloc && s.contains(a) && s.name.starts_with(".got"));
        if !defined.is_empty() {
            let plt = match obj.arch {
                Arch::X86 | Arch::X86_64 => crate::disasm::x86::plt_symbols(obj, &got.plt_names),
                Arch::Aarch64 => crate::disasm::arm64::plt_symbols(obj, &got.plt_names),
                Arch::Arm => crate::disasm::arm32::plt_symbols(obj, &got.plt_names),
                Arch::RiscV32 | Arch::RiscV64 => {
                    crate::disasm::riscv::plt_symbols(obj, &got.plt_names)
                }
                Arch::Mips | Arch::Other => Vec::new(),
            };
            own_stubs = plt.iter().filter_map(|s| Some((s.addr, own(&s.name)?))).collect();
        }
        for (a, n) in got.plt_names {
            let data = own_data.get(n.split('@').next().unwrap_or(&n)).copied().filter(|&t| t != a && in_got(a));
            let target = own(&n).or(data).or_else(|| n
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
    let moved = obj.is_elf()
        && !crate::switches::on("KIRE_STRINGS_SHORT_AS_POINTERS")
        && obj
            .file
            .as_ref()
            .is_some_and(|f| object::Object::kind(f) == object::ObjectKind::Dynamic);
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
        // (None longer than what is there: two numbers one after the other,
        // `static uint32_t x = 42;` in two functions, aren't `L"**"`. Change
        // 1082, `KIRE_WIDE_TEXT_PAST_OBJECT`.)
        let inside = |bytes: usize| {
            object_sizes.get(&a).is_none_or(|&n| n == 0 || n >= bytes as u64)
                || crate::switches::on("KIRE_WIDE_TEXT_PAST_OBJECT")
        };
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
                && inside(4 * (text.chars().count() + 1))
                // (In data that is written, numbers as often: four at least.)
                && (text.chars().count() > 3
                    || s.flags.iter().any(|f| f == "READONLY")
                    || crate::switches::on("KIRE_WIDE_TEXT_PAST_OBJECT"))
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
                && inside(2 * (units.len() + 1))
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
        // (Not in the read-only data of a file that is moved where it's
        // loaded, as Linux's programs are: an address in it takes a
        // relocation, and those are in `.data.rel.ro`. `"_G"` is 0x475f, in
        // such a file's code. Change 1111.)
        if end < 8
            && a.is_multiple_of(8)
            && !(moved && s.flags.iter().any(|f| f == "READONLY"))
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
        // (One character in data that is written, four bytes of a number as
        // likely, `x = 42`. Change 1082.)
        let number = text.len() == 1
            && a.is_multiple_of(4)
            && rest.get(1..4).is_some_and(|z| z == [0, 0, 0])
            && !s.flags.iter().any(|f| f == "READONLY")
            && !crate::switches::on("KIRE_WIDE_TEXT_PAST_OBJECT");
        let ok = !text.is_empty()
            && !number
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
        riscv: riscv_info,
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
        slot_methods: Default::default(),
        slot_protos: Default::default(),
        printing: Default::default(),
        demangled: false,
        import_names: Default::default(),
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
pub(super) fn rust_trait_protos(obj: &Obj) -> HashMap<u64, proto::Proto> {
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
