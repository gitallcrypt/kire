//! Printing the structured function as pseudo-C, with a map from each
//! instruction address to the line it ended up on.

use crate::hmap::{HashMap, HashSet};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Each instruction address and the line it is printed on.
pub type LineMap = Vec<(u64, u32)>;
/// The start of the mark a call's cast as one whose callee takes its
/// arguments off carries, `/*kire-pops 0x40c1dc 8*/`, which the function's
/// text takes out (change 848).
pub(super) const POPS_MARK: &str = "/*kire-pops ";
/// A statement's call (Some): its callee taking bytes off at the call's
/// address, and whether its object is in ecx (`Printer::call_pops`).
pub(super) type CallPops = Option<(Option<(u64, u32)>, bool)>;
/// The mark before a call of a member of a class's vtable struct, C that
/// compiles (`/*kire-vslot tinyxml2::XMLVisitor|2|__fastcall|void*,
/// int32_t, void*||13*/visitor->vptr->VisitEnter(...)`: the class, the
/// slot, the member's convention and parameters (none: `()`), the name
/// for a const method's if another slot has its name (`ToText_const`), the
/// length of the vtable pointer's text after it), from which `emit`
/// declares the struct and writes the call through it (change 850).
pub const VSLOT_MARK: &str = "/*kire-vslot ";
/// The note naming those calls (`// note: calls whose callee takes its
/// arguments off: 0x40c1dc (8 bytes)`), which `recompile --objects` reads
/// for the run side by side (change 848).
pub const POPS_NOTE: &str = "// note: calls whose callee takes its arguments off: ";
/// Data the text names: as written, and its address.
pub type DataRefs = Vec<(String, u64)>;

use super::Ctx;
use super::ir::*;
use super::passes::Func;
use super::structure::{LoopKind, Node};

mod calls;
mod exprs;
mod stmts;
mod vars;

use vars::{passed_structs, var_widths, walked_arrays};

pub struct Printer<'a> {
    /// Data the text names, as written (`sink`, `"woof"`, `0x4014`), and
    /// its address: for links to the data.
    data_refs: std::cell::RefCell<Vec<(String, u64)>>,
    /// The function's address, as `function` is given it.
    start: std::cell::Cell<u64>,
    /// Printing a load wider than the string at its address: the address
    /// not as that string (`load_p`, change 723).
    no_string: std::cell::Cell<bool>,
    f: &'a Func,
    ctx: &'a Ctx<'a>,
    reg_name: &'a dyn Fn(u8, u8) -> String,
    gotos: &'a HashSet<usize>,
    /// Protected ranges not yet shown (begin, end, what happens).
    tries: Vec<(u64, u64, String)>,
    /// Protected ranges written as `try`/`__try` blocks, outermost first;
    /// those opened; those open (with the depth of the sequence they were
    /// opened in); the code of each clause, by where it is.
    try_regions: Vec<super::passes::TryRegion>,
    tries_opened: HashSet<usize>,
    tries_open: Vec<(usize, usize, usize)>,
    pub handler_nodes: HashMap<u64, Vec<Node>>,
    /// How deep in nested statement sequences the printing is.
    seq_depth: usize,
    /// Printing a landing pad's clause: the C++ runtime's calls that
    /// begin and end the catch, on their own, left out.
    in_pad_clause: usize,
    /// The clause's caught object (its type, its name, whether a class),
    /// and whether the clause's code read it.
    catch_obj: std::cell::RefCell<Option<(String, String, bool)>>,
    catch_used: std::cell::Cell<bool>,
    /// The selector register of the landing pad whose clause is printed.
    pad_sel: std::cell::Cell<Option<u8>>,
    /// A `__finally` block's lines: its copy on the normal path, right
    /// after the block, isn't printed again.
    skip_lines: std::collections::VecDeque<String>,
    /// A `__finally` block (its first line and its closing brace) whose
    /// normal-path copy `skip_lines` is looking for (change 840), and the
    /// lines taken for that copy so far.
    finally_open: Option<(usize, usize)>,
    skipped: Vec<(String, Vec<u64>)>,
    /// Those whose copy wasn't the next lines: judged at the function's
    /// end (`guard_finallies`).
    finally_pending: Vec<(usize, usize)>,
    /// What calls decode (`decoders`), said above them once.
    decoded: Vec<(u64, String)>,
    lines: Vec<String>,
    map: Vec<(u64, u32)>,
    pending: Vec<u64>,
    /// Variables whose setting line a switch took the place of (their
    /// declarations go when nothing else names them).
    dropped: Vec<String>,
    /// The function's return type as written (`int32_t`).
    ret_text: String,
    indent: usize,
    /// Widths each stack slot is used with.
    slot_widths: BTreeMap<i64, Vec<u8>>,
    /// Stack slots that hold a parameter (Win64 home area).
    param_slots: HashMap<i64, u32>,
    /// 32-bit x86: stack slots declared as parameters (in a gap between
    /// the parameters, or past them), not as locals.
    slot_params: std::cell::RefCell<Vec<i64>>,
    /// Registers that hold a parameter all along: (param index, width).
    param_regs: HashMap<u8, (u32, u8)>,
    /// Stack slots only ever given a parameter (unoptimized code keeps them
    /// there): that parameter.
    slot_copies: HashMap<i64, u32>,
    /// Stack variables given a name another variable or a parameter has
    /// (debug information's, two scopes' `v`): numbered apart.
    slot_renames: HashMap<i64, String>,
    /// Struct and array stack variables: (start, type), by start.
    stack_vars: BTreeMap<i64, super::proto::CType>,
    /// Where stack arrays walked by a pointer end (`walked_arrays`).
    walked_ends: HashSet<i64>,
    /// Stack slots read or written as a variable (not only through an
    /// address): not a base below an array (`vars::biased_base`).
    direct_slots: HashSet<i64>,
    /// `index` asked for an array below which its base is (`biased_index`).
    biasing: std::cell::Cell<bool>,
    /// Stack slots read whole somewhere (their offset and width).
    read_slots: HashSet<(i64, u8)>,
    /// The types declared (debug information, the project's declarations).
    env: std::sync::Arc<super::ctypes::TypeEnv>,
    /// The records `env` got for this function (`env_mut`), with what each
    /// name had before: taken out again when the printer goes, and `env`
    /// given back to the context for the next function. With the shared
    /// `types` `env` is a copy of.
    overlaid: Vec<(String, Option<super::ctypes::Record>)>,
    env_base: Option<std::sync::Weak<super::ctypes::TypeEnv>>,
    /// Pointer types of registers and stack slots, from what they are
    /// given (every value put in them has that type).
    inferred: std::cell::RefCell<HashMap<super::typing::Var, super::proto::CType>>,
    /// The call being printed: its result is used.
    result_used: std::cell::Cell<bool>,
    /// The call being printed is a statement's (Some), whose callee takes
    /// this many bytes of arguments off at this call (its `pops_at` and
    /// `callee_pops`, change 846; 848), and whether its object is in ecx
    /// (`this_ecx`, 852).
    call_pops: std::cell::Cell<CallPops>,
    /// Register variables named from how they are used (`fd` for what
    /// `fileno` returns), where nothing gives them a name.
    named: std::cell::RefCell<HashMap<(u8, u16), String>>,
    /// Parameters the prototype gives no name, named from how they are
    /// used (`names_from_use`: the parameter of a prototype they are
    /// passed to).
    param_named: std::cell::RefCell<HashMap<u32, String>>,
    /// Stack variables named from how they are used: their address passed
    /// to a library function's parameter (`ReadFile(..., &read, ...)`).
    slot_named: std::cell::RefCell<HashMap<i64, String>>,
    /// Names `names_from_use` gave that say only what kind of value it is
    /// (a struct pointer's type's name, `buf` for what `malloc` returns):
    /// not what it is to a function it is passed to, which isn't named
    /// after them (`analysis::caller_names`; change 932).
    weak_names: std::cell::RefCell<HashSet<String>>,
    /// The width each register variable is declared with (see
    /// `var_widths`): its name everywhere (`eax_2`, not `rax_2` here and
    /// `eax_2` there), cast where it is read narrower.
    widths: HashMap<(u8, u16), u8>,
    /// Register variables only ever written zero-extended from a byte or
    /// two (`movzx`): declared unsigned, read wider as they are.
    unsigned: HashSet<(u8, u16)>,
    /// Register variables set once to the address just past a stack array
    /// and compared with a pointer that walks it: written as the array's
    /// end (`&count[16]`), not as the variable after it, which C (and
    /// GCC's alias analysis) says no pointer into the array reaches.
    array_ends: HashMap<(u8, u16), String>,
    /// Each location given a value in one place only: that value (a
    /// call's result as the call), for where a compared value comes from.
    single_defs: std::cell::OnceCell<HashMap<Loc, Expr>>,
    /// The stack slots the code writes (`written_slots`, change 837).
    written: std::cell::OnceCell<HashSet<i64>>,
    /// C that compiles: stack slots declared narrower than the 16 bytes
    /// the code also moves through them (`vector_companions`).
    vec_comp: std::cell::OnceCell<std::collections::BTreeSet<i64>>,
}

/// The width each register variable (`Loc::Reg`, `Loc::Web`) is declared
/// with: the widest value it is given or read at, where a value
/// zero-extended from 32 bits (x86-64's `mov eax, ...`) counts as 32 and
/// a call's result as what the callee returns (`int fileno(FILE*)`: 32).
/// A register variable: (register, web).
type VarKey = (u8, u16);

/// A call, for naming: what it calls, its arguments, the variable its
/// result goes to.
type NameCall = (Callee, Vec<Expr>, Option<VarKey>);

/// Register variables (register, web): the width each is declared with.
type Widths = HashMap<(u8, u16), u8>;

/// A variable in the decompiled code.
#[derive(Clone, Debug)]
pub struct VarRef {
    /// How the decompiler calls it: `a1`, `var_18`, `rbx`.
    pub key: String,
    /// The names it is shown with (a name given; a register at its widths).
    pub names: Vec<String>,
    /// Its type (given, from the prototype, or inferred).
    pub ty: Option<String>,
    /// param, stack or reg
    pub kind: &'static str,
    /// A name or type was given in the project.
    pub given: bool,
}

/// `_mm_xor_pd(x, sign bits)`: `-x`; `_mm_and_pd(x, all but the sign)`:
/// `fabs(x)` (what compilers make of them): (negated, x, width).
fn sign_idiom<'e>(ctx: &Ctx, e: &'e Expr) -> Option<(bool, &'e Expr, u8)> {
    let Expr::Call(c, args) = e else { return None };
    let Callee::Named(n) = &**c else { return None };
    let (neg, w) = match n.as_str() {
        "_mm_xor_pd" => (true, 8u8),
        "_mm_xor_ps" => (true, 4),
        "_mm_and_pd" => (false, 8),
        "_mm_and_ps" => (false, 4),
        _ => return None,
    };
    let [x, m] = args.as_slice() else { return None };
    let bits = match m {
        Expr::Const(v, _) => *v,
        Expr::Load(a, _, _) => match **a {
            Expr::Global(g) => {
                let b = (ctx.read)(g, 8)?;
                u64::from_le_bytes(b.try_into().ok()?)
            }
            _ => return None,
        },
        _ => return None,
    };
    let sign = if w == 8 { 1u64 << 63 } else { 1u64 << 31 };
    let all = if w == 8 { u64::MAX } else { 0xffff_ffff };
    let want = if neg { sign } else { all & !sign };
    (bits & all == want).then_some((neg, x, w))
}

/// C's keywords and the names the decompiled code uses for itself.
const C_WORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
    "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
    "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
    "union", "unsigned", "void", "volatile", "while", "bool", "true", "false", "this", "new",
    "delete", "class", "flags",
];

/// A name a variable can take: an identifier of two letters or more that
/// isn't one the decompiler makes up (`a1`, `var_18`).
fn good_name(n: &str) -> bool {
    n.len() >= 2
        && n.len() <= 32
        && n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !n.starts_with("__")
        && !(n.starts_with('a') && n[1..].chars().all(|c| c.is_ascii_digit()))
        && !n.starts_with("var_")
}

/// A name `result_name` gives that says only what kind of value it is
/// (`buf`, `cmp`), not what it is to a function it is passed to.
fn weak_result_name(n: &str) -> bool {
    matches!(n, "buf" | "cmp" | "found" | "copy" | "value" | "now" | "error" | "nread" | "nwritten")
}

/// Whether `names_from_use` gave the name only for what kind of value it
/// is (see `weak_names`).
impl Printer<'_> {
    pub fn weak_name(&self, n: &str) -> bool {
        self.weak_names.borrow().contains(n)
    }
}

/// What a variable holding what a well-known function returns is called.
fn result_name(callee: &str) -> Option<&'static str> {
    let n = callee.strip_prefix("__imp_").unwrap_or(callee);
    let n = n.split('@').next().unwrap_or(n).trim_start_matches('_');
    Some(match n {
        "strlen" | "wcslen" | "strnlen" | "lstrlenA" | "lstrlenW" => "len",
        "malloc" | "calloc" | "realloc" | "xmalloc" | "xcalloc" | "xrealloc" | "reallocarray" => {
            "buf"
        }
        "fopen" | "fopen64" | "fdopen" | "freopen" | "popen" | "tmpfile" => "fp",
        "fileno" | "open" | "open64" | "openat" | "creat" | "dup" | "dup2" | "socket"
        | "accept" | "accept4" | "eventfd" | "epoll_create1" => "fd",
        "fgetc" | "getc" | "getchar" | "IO_getc" => "ch",
        "read" | "fread" | "recv" | "recvfrom" | "pread" | "pread64" => "nread",
        "write" | "fwrite" | "send" | "sendto" | "pwrite" | "pwrite64" => "nwritten",
        "strcmp" | "strncmp" | "memcmp" | "strcasecmp" | "strncasecmp" | "wcscmp" => "cmp",
        "strchr" | "strrchr" | "strstr" | "memchr" | "strpbrk" => "found",
        "strdup" | "strndup" | "wcsdup" => "copy",
        "getenv" | "secure_getenv" => "value",
        "fork" | "getpid" | "waitpid" | "wait" => "pid",
        "opendir" | "fdopendir" => "dir",
        "readdir" | "readdir64" => "entry",
        "time" => "now",
        "GetLastError" | "WSAGetLastError" => "error",
        "CreateFileA" | "CreateFileW" => "file",
        "GetProcAddress" => "proc",
        "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExA" | "LoadLibraryExW"
        | "GetModuleHandleA" | "GetModuleHandleW" => "module",
        _ => return None,
    })
}

/// A pointer to a struct: the struct's name as a variable's (`struct node*`
/// is `node`, `FILE*` is `fp`, `zoo::Animal*` is `animal`).
fn pointee_name(t: &super::proto::CType) -> Option<String> {
    if t.kind != super::proto::TKind::Pointer {
        return None;
    }
    let p = t.pointee.as_deref()?;
    if p.kind != super::proto::TKind::Aggregate || p.pointee.is_some() {
        return None;
    }
    let name = p.text.trim_start_matches("const ");
    let name = ["struct ", "union ", "class "]
        .iter()
        .find_map(|k| name.strip_prefix(k))
        .unwrap_or(name);
    if name == "FILE" || name == "_IO_FILE" {
        return Some("fp".into());
    }
    let name = name.rsplit("::").next()?;
    if name.contains(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) || made_up_struct(name) {
        return None;
    }
    let name = name.trim_start_matches('_');
    let mut cs = name.chars();
    let first = cs.next()?.to_ascii_lowercase();
    Some(format!("{first}{}", cs.as_str()))
}

/// A struct the decompiler named (from how a pointer is used:
/// `count_pos_a1`, `parse_ret`, `g_table`, `x_obj`, `x_f10`).
fn made_up_struct(n: &str) -> bool {
    let tail = |p: &str| {
        n.rsplit_once(p)
            .is_some_and(|(_, t)| !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit()))
    };
    tail("_a") || tail("_f") || n.ends_with("_ret") || n.ends_with("_obj") || n.starts_with("g_")
}

/// A variable's declaration. A struct or union with no name (`union
/// {...}`), which C can't name again: a pointer to it is a `void*`, it is
/// its bytes.
fn declare(t: &super::proto::CType, name: &str) -> String {
    if t.text.contains("{...}") {
        return match t.kind {
            super::proto::TKind::Pointer => format!("void* {name}"),
            _ => format!("uint8_t {name}[{}]", t.size.max(1)),
        };
    }
    t.declare(name)
}

/// Format MSVC-PDB Rust type names (`ref$<slice2$<u64> >`, `ref$<str$>`,
/// `ptr_const$<u8>`, `ref_mut$<T>`) in idiomatic Rust syntax for readability mode.
fn format_rust_type(ty: &str) -> String {
    let mut s = ty.trim().to_string();
    for _ in 0..6 {
        let prev = s.clone();
        s = rewrite_rust_wrapper(&s, "ref$<", "&");
        s = rewrite_rust_wrapper(&s, "ref_mut$<", "&mut ");
        s = rewrite_rust_wrapper(&s, "ptr_const$<", "*const ");
        s = rewrite_rust_wrapper(&s, "ptr_mut$<", "*mut ");
        s = rewrite_rust_slice(&s);
        s = s.replace("str$", "str");
        if s == prev {
            break;
        }
    }
    s
}

fn rewrite_rust_wrapper(s: &str, prefix: &str, repl: &str) -> String {
    let Some(start) = s.find(prefix) else {
        return s.to_string();
    };
    let rest = &s[start + prefix.len()..];
    let mut depth = 1usize;
    let mut end = None;
    for (i, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return s.to_string();
    };
    let inner = rest[..end].trim();
    format!("{}{repl}{inner}{}", &s[..start], &rest[end + 1..])
}

fn rewrite_rust_slice(s: &str) -> String {
    let prefix = "slice2$<";
    let Some(start) = s.find(prefix) else {
        return s.to_string();
    };
    let rest = &s[start + prefix.len()..];
    let mut depth = 1usize;
    let mut end = None;
    for (i, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return s.to_string();
    };
    let inner = rest[..end].trim();
    format!("{}[{inner}]{}", &s[..start], &rest[end + 1..])
}

/// A floating point constant as C writes it.
fn float_text(v: f64) -> String {
    if v.is_nan() {
        "__builtin_nan(\"\")".into()
    } else if v.is_infinite() {
        if v < 0.0 {
            "-__builtin_inf()".into()
        } else {
            "__builtin_inf()".into()
        }
    } else if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.1}")
    } else if v != 0.0 && (v.abs() < 1e-5 || v.abs() >= 1e15) {
        // `4.24399158e-314`, not 300 zeros.
        format!("{v:e}")
    } else {
        format!("{v}")
    }
}

/// C that compiles: two results in registers (`{int64_t, int64_t}`) as
/// one type the convention returns in the same two (x86-64's rax and rdx,
/// AArch64's x0 and x1: `unsigned __int128`; 32-bit eax and edx:
/// `uint64_t`; two doubles in xmm0 and xmm1: `_Complex double`): its C
/// type, and for numbers the second's shift. (jq's every function
/// returning its 16-byte `jv` didn't compile: `{int64_t, int64_t} f(void);`.
/// Since change 427, `KIRE_PAIR_RETURN_OFF`: not.) Windows on ARM64
/// (`pe_arm64`): MSVC has no `__int128` there, so a struct of the two,
/// `PAIR_STRUCT`, returned in the same two registers (change 467: 50 of
/// its stripped copies' errors; `KIRE_PAIR_STRUCT_OFF`: as elsewhere).
pub fn pair_type(a: &Loc, b: &Loc, full: u8, pe_arm64: bool) -> Option<(&'static str, Option<u32>)> {
    if crate::switches::on("KIRE_PAIR_RETURN_OFF") {
        return None;
    }
    let pe_arm64 = pe_arm64 && !crate::switches::on("KIRE_PAIR_STRUCT_OFF");
    // (A register's value kept apart, `rax_2`, too; at a call, a result
    // put straight into a stack variable counts as a number.)
    // (Integer registers below the vector ones: x86's 16, AArch64's and
    // ARM's 32; AArch64's x22 had counted as a vector, `{x22, x1} =
    // __nss_files_fopen(...)` left as it was, change 596.)
    let vb = if crate::switches::on("KIRE_PAIR_INT_LOW16") {
        16
    } else {
        crate::decompile::simplify::VEC_BASE.with(|v| v.get())
    };
    let float = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if *r >= vb);
    let int = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if *r < vb) || matches!(l, Loc::Stack(..));
    if int(a) && int(b) {
        return match full {
            8 if pe_arm64 => Some((PAIR_STRUCT, Some(64))),
            8 => Some(("unsigned __int128", Some(64))),
            4 => Some(("uint64_t", Some(32))),
            _ => None,
        };
    }
    if float(a) && float(b) && full == 8 {
        return Some(("_Complex double", None));
    }
    None
}

/// Two 64-bit results as a struct (`pair_type`, Windows on ARM64): the
/// preamble's, with `__pair128_make(lo, hi)` and `__pair128_of(x)` (a
/// call's result, the struct or a number declared so).
pub const PAIR_STRUCT: &str = "__pair128";

pub fn int_type(w: u8, signed: bool) -> String {
    match w {
        32 => "__m256".into(),
        16 => "__m128".into(),
        1..=8 => format!("{}int{}_t", if signed { "" } else { "u" }, w as u32 * 8),
        _ => format!("{}int{}_t", if signed { "" } else { "u" }, 64),
    }
}

/// The registers a function uses, and their values kept apart
/// (`Loc::Web`): (register, value number).
pub fn reg_vars(f: &Func) -> std::collections::BTreeSet<(u8, u16)> {
    let mut regs = std::collections::BTreeSet::new();
    let mut note = |l: &Loc| match l {
        Loc::Reg(r) => {
            regs.insert((*r, 0));
        }
        Loc::Web(r, n) => {
            regs.insert((*r, *n));
        }
        _ => {}
    };
    for b in &f.blocks {
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Assign(l, _) => note(l),
                StmtKind::Call { ret, ret2, .. } => {
                    ret.iter().chain(ret2.iter()).for_each(&mut note);
                }
                _ => {}
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Loc(l) = x {
                        note(l);
                    }
                });
            }
        }
    }
    regs
}

/// The name of a register's `n`th value (from 0): `rax_2` for 1.
pub fn web_name(reg: &str, n: u16) -> String {
    if n == 0 {
        reg.to_string()
    } else {
        format!("{reg}_{}", n + 1)
    }
}

impl Printer<'_> {
    /// `float_type` for this binary: sixteen bytes a `__m128` only where
    /// `long double` is sixteen bytes (AArch64 Linux), not on Windows or
    /// macOS, where it is a `double` and a 16-byte vector parameter is a
    /// `double` used whole (`mov v16.16b, v0.16b`): MSVC ARM64 SDL3's
    /// `atan` had been `double atan(__m128 a1)`, `-a1` not C to cl.
    /// `KIRE_FLOAT16_EVERYWHERE` as change 625 left it.
    fn float_type(&self, w: u8) -> &'static str {
        if w == 16
            && matches!(self.ctx.platform, super::consts::Platform::Windows | super::consts::Platform::MacOs)
            && !crate::switches::on("KIRE_FLOAT16_EVERYWHERE")
        {
            return "double";
        }
        float_type(w)
    }
}

fn float_type(w: u8) -> &'static str {
    // (Sixteen bytes: a vector register's whole, AArch64's `long double`
    // in q0, change 625; before, a `double` its callers' `__m128` didn't
    // fit. `KIRE_FLOAT16_RESULT_OFF` too.)
    match w {
        4 => "float",
        32 => "__m256",
        16 if !crate::switches::on("KIRE_FLOAT16_RESULT_OFF") => "__m128",
        _ => "double",
    }
}

fn type_of(w: u8, float: bool) -> String {
    if w >= 32 {
        "__m256".into()
    } else if w > 8 {
        "__m128".into()
    } else if float {
        float_type(w).into()
    } else {
        int_type(w, true)
    }
}

fn constant(v: u64, w: u8) -> String {
    let s = sign_extend(v, w);
    if s < 0 && s > -0x10000 {
        return s.to_string();
    }
    // A negative number that is no bit pattern: as one (`-1001000`, Lua's
    // `LUA_REGISTRYINDEX`, not `0xfff0b9d8`); a mask stays in hex
    // (`0xffffff00`, `0xffefffff`: what it clears is a run of bits, or
    // two), as do Windows HRESULT (`0x8xxxxxxx`) and NTSTATUS (`0xcxxxxxxx`)
    // error codes. Change 531, `KIRE_NEGATIVE_HEX`.
    let is_win_status = w == 4 && matches!((v as u32) >> 28, 0x8 | 0xc | 0xe);
    if s < 0 && s > -0x8000_0000 && !is_win_status && !crate::switches::on("KIRE_NEGATIVE_HEX") {
        let cleared = !v & mask(u64::MAX, w);
        let low = cleared & cleared.wrapping_neg();
        let run = cleared.wrapping_add(low) & cleared == 0;
        if !run && cleared.count_ones() > 2 {
            return s.to_string();
        }
    }
    let v = mask(v, w);
    if v < 0x1000 {
        v.to_string()
    } else {
        format!("{v:#x}")
    }
}

/// A type's text without qualifiers and tags, for comparing types written
/// differently (`const struct node*`, `node *`).
fn strip_const(t: &str) -> String {
    let mut out = String::new();
    for w in t.split(|c: char| c.is_whitespace()) {
        if matches!(
            w,
            "const" | "volatile" | "struct" | "union" | "class" | "enum" | ""
        ) {
            continue;
        }
        out.push_str(w);
    }
    out
}

fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // (Octal: three digits at most, so a hex digit after it can't
            // run on into the escape as it would after `\x01`.)
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

impl Drop for Printer<'_> {
    /// The records this function added to `env` taken out again, and the
    /// copy given back to the context for the next function (`env_mut`).
    fn drop(&mut self) {
        let Some(base) = self.env_base.take() else {
            return;
        };
        let Some(env) = std::sync::Arc::get_mut(&mut self.env) else {
            return;
        };
        for (k, before) in self.overlaid.drain(..).rev() {
            match before {
                Some(r) => {
                    env.records.insert(k, r);
                }
                None => {
                    env.records.remove(&k);
                }
            }
        }
        let copy = std::mem::take(&mut self.env);
        *self.ctx.scratch_types.borrow_mut() = Some((base, copy));
    }
}

impl<'a> Printer<'a> {
    /// Windows on ARM64: two 64-bit results as `PAIR_STRUCT` (`pair_type`).
    fn pe_arm64(&self) -> bool {
        self.ctx.pe && !self.ctx.x86 && !self.ctx.arm32
    }

    /// `env` to add this function's own records to (`overlay_slots`):
    /// the context's copy of its types if it has one (kept from the last
    /// function, its records taken out again), else a copy made now; each
    /// record added with `overlay`. With KIRE_TYPES_COPY_EACH, a copy for
    /// each function (as before change 459).
    pub(super) fn overlay(&mut self, name: String, r: super::ctypes::Record) {
        if crate::switches::on("KIRE_TYPES_COPY_EACH") {
            std::sync::Arc::make_mut(&mut self.env).records.insert(name, r);
            return;
        }
        if self.env_base.is_none() && std::sync::Arc::get_mut(&mut self.env).is_none() {
            let base = self.env.clone();
            let kept = self
                .ctx
                .scratch_types
                .borrow_mut()
                .take()
                .filter(|(w, _)| w.upgrade().is_some_and(|b| std::sync::Arc::ptr_eq(&b, &base)))
                .map(|(_, e)| e);
            self.env = kept.unwrap_or_else(|| std::sync::Arc::new((*base).clone()));
            self.env_base = Some(std::sync::Arc::downgrade(&base));
        }
        let env = std::sync::Arc::make_mut(&mut self.env);
        let before = env.records.insert(name.clone(), r);
        if self.env_base.is_some() {
            self.overlaid.push((name, before));
        }
    }

    pub fn new(
        f: &'a Func,
        ctx: &'a Ctx<'a>,
        reg_name: &'a dyn Fn(u8, u8) -> String,
        gotos: &'a HashSet<usize>,
    ) -> Printer<'a> {
        let mut slot_widths: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
        for b in &f.blocks {
            for s in &b.stmts {
                let mut note = |e: &Expr| {
                    e.walk(&mut |x| match x {
                        Expr::Loc(Loc::Stack(o, w)) => {
                            let v = slot_widths.entry(*o).or_default();
                            if !v.contains(w) {
                                v.push(*w);
                            }
                        }
                        Expr::Load(a, w, _) => {
                            if let Expr::StackAddr(o) = **a {
                                let v = slot_widths.entry(o).or_default();
                                if !v.contains(w) {
                                    v.push(*w);
                                }
                            }
                        }
                        Expr::StackAddr(o) => {
                            slot_widths.entry(*o).or_default();
                        }
                        _ => {}
                    })
                };
                for e in s.exprs() {
                    note(e);
                }
                match &s.kind {
                    StmtKind::Assign(Loc::Stack(o, w), _) => {
                        let v = slot_widths.entry(*o).or_default();
                        if !v.contains(w) {
                            v.push(*w);
                        }
                    }
                    StmtKind::Store(Expr::StackAddr(o), _, w) => {
                        let v = slot_widths.entry(*o).or_default();
                        if !v.contains(w) {
                            v.push(*w);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut param_slots = HashMap::default();
        for (i, (l, _)) in f.params.iter().enumerate() {
            if let Loc::Stack(o, _) = l {
                param_slots.insert(*o, i as u32);
            }
        }
        // Win64: the home slot of a register parameter.
        if f.conv == super::Conv::Win64 {
            for b in &f.blocks {
                for s in &b.stmts {
                    if let StmtKind::Assign(Loc::Stack(o, _), Expr::Param(i, _)) = &s.kind
                        && (8..=0x20).contains(o)
                    {
                        param_slots.insert(*o, *i);
                    }
                }
            }
        }
        // A register that comes in with a parameter, and is only ever
        // updated from its own value (a pointer walking an array), is that
        // parameter.
        let mut param_regs = HashMap::default();
        for (i, (l, w)) in f.params.iter().enumerate() {
            let Loc::Reg(r) = l else { continue };
            let reg = Expr::reg(*r);
            let mut ok = true;
            // Updated, and the value it came in with read after that too
            // (`r12 = rdi; rdi = rdi->strm; ... r12->x`): two variables.
            // Where an update may have happened: from the statement after
            // it, and the blocks reachable from there.
            let n = f.blocks.len();
            let mut after = vec![false; n];
            let mut first_update: Vec<Option<usize>> = vec![None; n];
            for (bi, b) in f.blocks.iter().enumerate() {
                for (si, s) in b.stmts.iter().enumerate() {
                    match &s.kind {
                        StmtKind::Assign(Loc::Reg(x), e) if x == r => {
                            if matches!(e, Expr::Param(p, _) if *p == i as u32) {
                                continue;
                            }
                            first_update[bi].get_or_insert(si);
                            if !e.walk_any(&reg) {
                                ok = false;
                            }
                        }
                        StmtKind::Asm { writes, .. } if writes.contains(l) => ok = false,
                        // A call's result in it (`rdi = malloc(n)`); not
                        // in a narrower parameter (`int size` given a
                        // pointer: two variables).
                        StmtKind::Call { ret, ret2, .. }
                            if *ret == Some(*l) || *ret2 == Some(*l) =>
                        {
                            first_update[bi].get_or_insert(si);
                            if *w < f.full {
                                ok = false;
                            }
                        }
                        _ => {}
                    }
                }
            }
            let mut work: Vec<usize> = (0..n)
                .filter(|&b| first_update[b].is_some())
                .flat_map(|b| f.blocks[b].succs.clone())
                .collect();
            while let Some(b) = work.pop() {
                if b < n && !after[b] {
                    after[b] = true;
                    work.extend(f.blocks[b].succs.iter().copied());
                }
            }
            let reads_entry = |s: &Stmt| {
                s.exprs().iter().any(|e| {
                    let mut hit = false;
                    e.walk(&mut |x| {
                        if matches!(x, Expr::Param(p, _) if *p == i as u32) {
                            hit = true;
                        }
                    });
                    hit
                })
            };
            for (bi, b) in f.blocks.iter().enumerate() {
                for (si, s) in b.stmts.iter().enumerate() {
                    let late = after[bi] || first_update[bi].is_some_and(|u| si > u);
                    if late
                        && !matches!(&s.kind, StmtKind::Assign(Loc::Reg(x), Expr::Param(..)) if x == r)
                        && reads_entry(s)
                    {
                        ok = false;
                    }
                }
            }
            if ok {
                param_regs.insert(*r, (i as u32, *w));
            }
        }
        // Stack slots only ever given one parameter.
        let mut copies: HashMap<i64, Option<u32>> = HashMap::default();
        for b in &f.blocks {
            for s in &b.stmts {
                match &s.kind {
                    StmtKind::Assign(Loc::Stack(o, w), e) => {
                        let v = match e {
                            Expr::Param(i, pw) if pw == w && *w == f.full => Some(*i),
                            _ => None,
                        };
                        let c = copies.entry(*o).or_insert(v);
                        if *c != v {
                            *c = None;
                        }
                    }
                    StmtKind::Store(Expr::StackAddr(o), ..) => {
                        copies.insert(*o, None);
                    }
                    _ => {}
                }
            }
        }
        let slot_copies = copies
            .into_iter()
            .filter_map(|(o, i)| Some((o, i?)))
            .filter(|(o, _)| !param_slots.contains_key(o))
            .collect();
        let stack_vars = f
            .vars
            .iter()
            .filter_map(|(v, info)| match (v, &info.ty) {
                (super::typing::Var::Stack(o), Some(t))
                    if t.kind == super::proto::TKind::Aggregate =>
                {
                    Some((*o, t.clone()))
                }
                _ => None,
            })
            .collect();
        let mut stack_vars = passed_structs(f, ctx, stack_vars, &param_slots);
        // Structs returned in registers: the function's and its calls'.
        if let Some(p) = f.proto.as_ref().filter(|p| p.ret_struct) {
            stack_vars.insert(super::passes::STRUCT_LOCALS, p.ret.clone());
        }
        for b in &f.blocks {
            for st in &b.stmts {
                if let StmtKind::Call {
                    ret: Some(Loc::Stack(o, _)),
                    callee,
                    ..
                } = &st.kind
                    && *o > super::passes::STRUCT_LOCALS
                    && let Some(p) = ctx.callee_proto(callee)
                {
                    stack_vars.insert(*o, p.ret.clone());
                }
                // (Only its second half read: the variable is the whole
                // struct still, `st1.u`, not an `int64_t st1` of its last
                // eight bytes given a struct through an `__int128`. Change
                // 969, `KIRE_STRUCT_RESULT_HALF_OFF`.)
                if let StmtKind::Call {
                    ret: None,
                    ret2: Some(Loc::Stack(o, _)),
                    callee,
                    ..
                } = &st.kind
                    && *o > super::passes::STRUCT_LOCALS + 8
                    && !crate::switches::on("KIRE_STRUCT_RESULT_HALF_OFF")
                    && let Some(p) = ctx.callee_proto(callee)
                    && p.ret.kind == super::proto::TKind::Aggregate
                {
                    stack_vars.insert(*o - 8, p.ret.clone());
                }
            }
        }
        // Structs passed in registers: their slots typed. (And one passed
        // on the stack, x86-64 System V: `c.h`, not an `arg_10` nothing
        // sets. Change 968.)
        for (o, i) in &param_slots {
            if (*o >= super::passes::STRUCT_PARAMS || f.stack_structs.iter().any(|(s, _)| s == o))
                && let Some(Some((_, t))) = f.param_decls.get(*i as usize)
                && t.kind == super::proto::TKind::Aggregate
            {
                stack_vars.insert(*o, t.clone());
            }
        }
        let (widths, mut unsigned) = var_widths(f, ctx);
        // (A register that is a parameter is declared as the parameter,
        // not by its uses: `int32_t a2` read only unsigned is still
        // signed in C, and `a2 >>= 6` shifts it with its sign: Lua's
        // `luaO_utf8esc` on 32-bit ARM. Change 527,
        // `KIRE_UNSIGNED_PARAM_REGS`.)
        if !crate::switches::on("KIRE_UNSIGNED_PARAM_REGS") {
            unsigned.retain(|(r, n)| *n != 0 || !param_regs.contains_key(r));
        }
        let p = Printer {
            widths,
            unsigned,
            array_ends: HashMap::default(),
            data_refs: Default::default(),
            start: Default::default(),
            no_string: Default::default(),
            inferred: Default::default(),
            result_used: Default::default(),
            call_pops: Default::default(),
            named: Default::default(),
            param_named: Default::default(),
            slot_named: Default::default(),
            weak_names: Default::default(),
            single_defs: Default::default(),
            written: Default::default(),
            vec_comp: Default::default(),
            env: ctx.types.borrow().clone(),
            overlaid: Vec::new(),
            env_base: None,
            slot_copies,
            slot_renames: HashMap::default(),
            walked_ends: walked_arrays(f)
                .iter()
                .map(|(o, t)| o + t.size as i64)
                .collect(),
            biasing: Default::default(),
            direct_slots: f
                .blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .flat_map(|st| st.defs().into_iter().chain(st.uses()))
                .filter_map(|l| match l {
                    Loc::Stack(s, _) => Some(s),
                    _ => None,
                })
                .collect(),
            read_slots: {
                let mut r = HashSet::default();
                for b in &f.blocks {
                    for st in &b.stmts {
                        for u in st.uses() {
                            if let Loc::Stack(o, w) = u {
                                r.insert((o, w));
                            }
                        }
                        for e in st.exprs() {
                            e.walk(&mut |x| {
                                if let Expr::Load(a, w, _) = x
                                    && let Expr::StackAddr(o) = **a
                                {
                                    r.insert((o, *w));
                                }
                            });
                        }
                    }
                }
                r
            },
            stack_vars,
            param_regs,
            f,
            ctx,
            reg_name,
            gotos,
            tries: f.tries.clone(),
            try_regions: {
                let mut v = if crate::switches::on("KIRE_TRY_BLOCKS_OFF") {
                    Vec::new()
                } else {
                    f.try_regions.clone()
                };
                v.sort_by_key(|r| {
                    (
                        r.begin,
                        std::cmp::Reverse(r.end),
                        std::cmp::Reverse(r.level),
                    )
                });
                v
            },
            tries_opened: HashSet::default(),
            tries_open: Vec::new(),
            handler_nodes: HashMap::default(),
            seq_depth: 0,
            in_pad_clause: 0,
            catch_obj: Default::default(),
            catch_used: Default::default(),
            pad_sel: Default::default(),
            skip_lines: Default::default(),
            finally_open: None,
            skipped: Vec::new(),
            finally_pending: Vec::new(),
            decoded: f.decoded.iter().map(|d| (d.at, d.text.clone())).collect(),
            lines: Vec::new(),
            map: Vec::new(),
            pending: Vec::new(),
            dropped: Vec::new(),
            ret_text: String::new(),
            indent: 0,
            slot_widths,
            param_slots,
            slot_params: Default::default(),
        };
        let mut p = p;
        if f.this_param {
            p.param_named.borrow_mut().insert(0, "this".into());
        }
        for (k, n) in &f.named_params {
            p.param_named
                .borrow_mut()
                .entry(*k)
                .or_insert_with(|| n.clone());
        }
        p.overlay_slots();
        p.array_ends = p.find_array_ends();
        p.slot_renames = p.find_slot_renames();
        p.infer_var_types();
        if !crate::switches::on("KIRE_NO_USE_NAMES") {
            p.names_from_use();
        }
        p
    }

    /// Nodes that print nothing.
    fn blank(&self, nodes: &[Node]) -> bool {
        nodes.iter().all(|n| match n {
            Node::Label(b) => !self.gotos.contains(b),
            Node::Block(b) => self.f.blocks[*b].stmts.iter().all(|s| {
                matches!(
                    s.kind,
                    StmtKind::Nop | StmtKind::Jump(_) | StmtKind::NoReturn
                )
            }),
            _ => false,
        })
    }

    /// A parameter's name and type from the prototype.
    pub(super) fn param_decl(&self, i: u32) -> Option<&(String, super::proto::CType)> {
        self.f.param_decls.get(i as usize)?.as_ref()
    }

    /// What the flags kept as a condition are called: `flags`, unless a
    /// parameter is (curl's `unsigned int flags`).
    fn flags_name(&self) -> &'static str {
        if self
            .f
            .param_decls
            .iter()
            .flatten()
            .any(|(n, _)| n == "flags")
        {
            "cc_flags"
        } else {
            "flags"
        }
    }

    /// The variables of the function: parameters, stack slots and the
    /// registers it uses.
    pub fn vars(&self) -> Vec<VarRef> {
        use super::typing::Var;
        let mut out = Vec::new();
        for i in 0..self.f.params.len() as u32 {
            out.push(VarRef {
                key: format!("a{}", i + 1),
                names: vec![self.param_name(i)],
                ty: self.param_decl(i).map(|d| d.1.text.clone()),
                kind: "param",
                given: false,
            });
        }
        let slot_ty = |o: i64| -> Option<String> {
            self.var_info(Var::Stack(o))
                .and_then(|v| v.ty.clone())
                .or_else(|| self.inferred.borrow().get(&Var::Stack(o)).cloned())
                .or_else(|| self.stack_vars.get(&o).cloned())
                .map(|t| t.text)
        };
        let mut offsets: Vec<i64> = self.slot_widths.keys().copied().collect();
        offsets.extend(self.stack_vars.keys().copied());
        offsets.sort();
        offsets.dedup();
        for o in offsets {
            if self.param_slots.contains_key(&o) {
                continue;
            }
            let key = if o < 0 {
                format!("var_{:x}", -o)
            } else {
                format!("arg_{o:x}")
            };
            let name = self.slot_name(o);
            out.push(VarRef {
                names: vec![name],
                ty: slot_ty(o).or_else(|| {
                    let w = self.main_width(o);
                    Some(if self.f.float_slots.contains(&o) {
                        self.float_type(w).to_string()
                    } else {
                        int_type(w, true)
                    })
                }),
                kind: "stack",
                given: self.var_info(Var::Stack(o)).is_some_and(|v| !v.debug),
                key,
            });
        }
        for (r, n) in reg_vars(self.f) {
            if r == self.f.sp || (n == 0 && self.param_regs.contains_key(&r)) {
                continue;
            }
            let v = if n == 0 { Var::Reg(r) } else { Var::Web(r, n) };
            let key = web_name(&(self.reg_name)(r, self.f.full), n);
            let mut names: Vec<String> = Vec::new();
            if let Some(name) = self.var_info(v).and_then(|v| v.name.clone()) {
                names.push(name);
            } else {
                // Named from its use (`fd`), and the register's names.
                if let Some(name) = self.named.borrow().get(&(r, n)) {
                    names.push(name.clone());
                }
                for w in [self.f.full, 4, 2, 1] {
                    let name = web_name(&(self.reg_name)(r, w), n);
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
            out.push(VarRef {
                key,
                names,
                ty: self
                    .var_info(v)
                    .and_then(|v| v.ty.clone())
                    .or_else(|| self.inferred.borrow().get(&v).cloned())
                    .map(|t| t.text),
                kind: "reg",
                given: self.var_info(v).is_some_and(|v| !v.debug),
            });
        }
        out
    }

    /// What a typed pointer expression points at (with a size).
    /// An expression of a pointer type.
    fn is_pointer(&self, e: &Expr) -> bool {
        super::typing::expr_type(self, e).is_some_and(|t| t.kind == super::proto::TKind::Pointer)
    }

    /// A `void*` (C that compiles: MSVC doesn't step one by bytes), or a
    /// pointer to a type of no known size.
    fn void_pointer(&self, e: &Expr) -> bool {
        self.c_type(e).is_some_and(|t| {
            t.kind == super::proto::TKind::Pointer
                && t.pointee.as_deref().is_none_or(|p| {
                    (p.size == 0 && self.env.record_of(p).is_none_or(|r| r.size == 0))
                        // (A struct or union with no name: declared `void*`.)
                        || p.text.contains("{...}")
                })
        })
    }

    /// An expression C takes for a pointer: a variable declared as one, an
    /// address, or arithmetic on one (`p - n`).
    fn ptr_like(&self, e: &Expr) -> bool {
        match e {
            Expr::StackAddr(_) => true,
            Expr::Bin(BinOp::Add, x, y, _) => self.ptr_like(x) != self.ptr_like(y),
            Expr::Bin(BinOp::Sub, x, y, _) => self.ptr_like(x) && !self.ptr_like(y),
            e => self.c_pointer(e),
        }
    }

    /// An expression C takes for a pointer (a variable as declared).
    fn c_pointer(&self, e: &Expr) -> bool {
        self.c_type(e)
            .is_some_and(|t| t.kind == super::proto::TKind::Pointer)
    }

    /// A pointer whose bits an `&`, `|` or `^` takes: typed so, or in C
    /// that compiles a member its struct declares a pointer. (A member
    /// typed a pointer to a function pointer, `void (*)()*`, the C
    /// runtime's `_onexit_table_t::_first`, comes as a number: XORed with
    /// the `/GS` cookie as it is, `r8 ^ table->_first`, which C refuses.
    /// Change 929, `KIRE_MEMBER_POINTER_BITS_OFF`.)
    fn pointer_bits(&self, e: &Expr) -> bool {
        if self.is_pointer(e) {
            return true;
        }
        let Expr::Load(a, w, fl) = e else { return false };
        self.ctx.compilable.get()
            && !crate::switches::on("KIRE_MEMBER_POINTER_BITS_OFF")
            && super::typing::access(self, a, *w, *fl).is_some_and(|p| {
                p.ty.kind == super::proto::TKind::Pointer || p.ty.text.trim_end().ends_with('*')
            })
    }

    /// C that compiles: an operand C takes for a pointer, whose bits an
    /// `&`, `|` or `^` takes (change 962, `KIRE_PTR_BITS_ANY_OFF`).
    fn any_ptr_bits(&self, e: &Expr) -> bool {
        self.ctx.compilable.get() && !crate::switches::on("KIRE_PTR_BITS_ANY_OFF") && self.c_pointer(e)
    }

    /// A pointer to a struct only declared (not `void*`).
    fn opaque_pointer(&self, e: &Expr) -> bool {
        let Some(t) = super::typing::expr_type(self, e) else {
            return false;
        };
        let Some(p) = t
            .pointee
            .as_deref()
            .filter(|_| t.kind == super::proto::TKind::Pointer)
        else {
            return false;
        };
        p.size == 0
            && p.kind != super::proto::TKind::Void
            && p.text != "void"
            && self.env.record_of(p).is_none_or(|r| r.size == 0)
    }

    fn typed_pointee(&self, e: &Expr) -> Option<super::proto::CType> {
        let t = super::typing::expr_type(self, e)?;
        if t.kind != super::proto::TKind::Pointer {
            return None;
        }
        let mut p = t.pointee.as_deref()?.clone();
        // A struct or union with no name: its pointer is declared `void*`
        // (`declare`), so stepped and offset by bytes, not by its elements
        // (`r14 += 6` stepped `&a[0].fg`, a 4-byte struct of bit fields, by
        // 6 bytes in C where the binary steps 24: SQLite's
        // `wherePathMatchSubqueryOB` read past its items).
        // Item 7, `KIRE_VOID_STEP_ELEMS`.
        if p.text.contains("{...}") && !crate::switches::on("KIRE_VOID_STEP_ELEMS") {
            return None;
        }
        if p.size == 0
            && let Some(r) = self.env.record_of(&p)
        {
            p.size = r.size;
        }
        (p.size > 0).then_some(p)
    }

    /// A constant `v` (`w` bytes) where a value of `of`'s type goes, when
    /// that is an enum the declarations give: its enumerator (`s->mode =
    /// HEAD`, `case TYPE:`).
    pub(super) fn enumerator(&self, of: &Expr, v: u64, w: u8) -> Option<String> {
        use super::typing::Types;
        if self.ctx.compilable.get() || crate::switches::on("KIRE_ENUM_NAMES_OFF") {
            return None;
        }
        // A window or dialog procedure's message: `WM_COMMAND`.
        if self.ctx.platform == super::consts::Platform::Windows
            && !crate::switches::on("KIRE_WINDOW_MESSAGES_OFF")
            && self.is_message(of)
        {
            // (A program's own messages: `WM_USER + 1`, `WM_APP + 2`.)
            return super::consts::named("window_message", v, w.max(4), self.ctx.platform).or_else(
                || match v {
                    0x401..=0x7fff => Some(format!("WM_USER + {}", v - 0x400)),
                    0x8001..=0xbfff => Some(format!("WM_APP + {}", v - 0x8000)),
                    _ => None,
                },
            );
        }
        let env = self.env();
        if env.enumerators.is_empty() {
            return None;
        }
        let t = super::typing::expr_type(self, of)?;
        let members = env.enumerators.get(t.text.trim())?;
        let b = 8 * w.clamp(1, 8) as u32;
        let sv = if b >= 64 {
            v as i64
        } else {
            ((v << (64 - b)) as i64) >> (64 - b)
        };
        members
            .iter()
            .find(|(_, x)| *x == sv || (b < 64 && (*x as u64) & ((1u64 << b) - 1) == v))
            .map(|(n, _)| n.clone())
    }

    /// A window or dialog procedure's message parameter, by name: `msg`
    /// (`UINT`), or the second parameter of `(HWND, UINT, WPARAM, LPARAM)`
    /// whatever it is called (`uMsg`, `Msg`).
    fn message_param(&self) -> Option<String> {
        let decls: Vec<&(String, super::proto::CType)> =
            self.f.param_decls.iter().flatten().collect();
        if let Some((n, _)) = decls.iter().find(|(n, t)| n == "msg" && t.text == "UINT") {
            return Some(n.clone());
        }
        if crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF") || decls.len() != 4 {
            return None;
        }
        let types: Vec<&str> = decls.iter().map(|(_, t)| t.text.trim()).collect();
        (types == ["HWND", "UINT", "WPARAM", "LPARAM"]).then(|| decls[1].0.clone())
    }

    /// A window or dialog procedure's message and wparam parameters (their
    /// numbers), whatever they are called (`msg`, `wParam`).
    pub fn window_params(&self) -> Option<(u32, u32)> {
        let m = self.message_param()?;
        let i = self
            .f
            .param_decls
            .iter()
            .position(|d| d.as_ref().is_some_and(|(n, _)| *n == m))? as u32;
        let next = self.f.param_decls.get(i as usize + 1)?.as_ref()?;
        (next.1.text.trim() == "WPARAM" || next.0.eq_ignore_ascii_case("wparam"))
            .then_some((i, i + 1))
    }

    /// `of` is the message: the parameter, or a copy of it named after it
    /// (`msg_2 = msg`, kept while msg's slot is lent out for a result).
    fn is_message(&self, of: &Expr) -> bool {
        let Some(m) = self.message_param() else {
            return false;
        };
        let text = self.expr(of, 0);
        text == m
            || (!crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF")
                && text
                    .strip_prefix(m.as_str())
                    .and_then(|r| r.strip_prefix('_'))
                    .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit())))
    }

    /// In a window or dialog procedure, a constant compared with what
    /// comes from its `wparam` (`WM_COMMAND`'s id): the menu item or
    /// dialog control of the binary's resources it is, for a comment.
    pub(super) fn command_note(&self, of: &Expr, v: u64) -> Option<String> {
        if self.ctx.resources.is_empty()
            || self.ctx.compilable.get()
            || v == 0
            || v > 0xffff
            || self.message_param().is_none()
        {
            return None;
        }
        if !self.expr(of, 0).to_ascii_lowercase().contains("wparam") {
            return None;
        }
        // (Not a variable moved on down a chain of subtractions it couldn't
        // be taken out of: `wparam_2 -= 2561; wparam_2--; if (wparam_2 !=
        // 1)` is 2563, not IDOK.)
        if let Expr::Loc(l) = of
            && !crate::switches::on("KIRE_STEPPED_COMMAND_OFF")
            && self.f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                matches!(&st.kind, super::ir::StmtKind::Assign(d, e)
                    if d == l
                        && matches!(e, Expr::Bin(super::ir::BinOp::Add | super::ir::BinOp::Sub, a, c, _)
                            if matches!(**a, Expr::Loc(x) if x == *l) && matches!(**c, Expr::Const(..))))
            })
        {
            return None;
        }
        self.own_control(v).or_else(|| {
            let t = self
                .ctx
                .resources
                .get(&(crate::strings::ResKind::Command, v))
                .cloned();
            // In a dialog's procedure, not another dialog's control
            // (`control "&Replace" of dialog 5034` in dialog 5003's, whose
            // template has no text): the standard id's name, or nothing.
            match self.ctx.dialogs.get(&self.start.get()) {
                Some(ds) if !crate::switches::on("KIRE_OTHER_DIALOG_OFF") => {
                    let other = t.as_deref().and_then(|t| {
                        let n = t.rsplit_once(" of dialog ")?.1.parse::<u64>().ok()?;
                        Some(!ds.contains(&n))
                    });
                    if other == Some(true) {
                        crate::strings::standard_id(v).map(str::to_string)
                    } else {
                        t
                    }
                }
                _ => t,
            }
        })
    }

    /// In the procedure of a dialog (or of dialogs that agree), control
    /// `v` of that dialog: where the id alone could be any dialog's.
    pub(super) fn own_control(&self, v: u64) -> Option<String> {
        let ds = self.ctx.dialogs.get(&self.start.get())?;
        let texts: Vec<Option<&String>> = ds
            .iter()
            .map(|d| {
                self.ctx
                    .resources
                    .get(&(crate::strings::ResKind::Control(*d), v))
            })
            .collect();
        let t = (*texts.first()?)?;
        texts.iter().all(|x| *x == Some(t)).then(|| t.clone())
    }

    /// An access through a typed pointer or in a typed stack variable:
    /// `p[3]`, `*p`, `m[1][2]`, `p->next->value`, `cfg.name`.
    fn access_text(&self, a: &Expr, w: u8, fl: bool) -> Option<String> {
        // C that compiles: nothing is read through a `void*` as declared.
        if self.ctx.compilable.get() && matches!(a, Expr::Loc(_)) && self.void_pointer(a) {
            return None;
        }
        let p = super::typing::access(self, a, w, fl)?;
        Some(self.path(&p))
    }

    /// A `w`-byte access to stack offset `o` inside a struct or array
    /// variable: the member (`l.count`), or the bytes at a member
    /// (`*(__m128*)&l.weights`).
    fn in_stack_var(&self, o: i64, w: u8, fl: bool) -> Option<String> {
        use super::typing::Types;
        // (A scalar variable is itself: `n`, not `*(int64_t*)&n`.)
        let (start, t) = self
            .stack_var(o)
            .filter(|(_, t)| t.kind == super::proto::TKind::Aggregate)?;
        // A struct the decompiler made a variable for (passed or returned
        // in registers): all of it is the variable.
        if start == o && start >= super::passes::STRUCT_PARAMS && w as u32 >= t.size.min(16) {
            return Some(self.slot_name(o));
        }
        if let Some(p) = super::typing::stack_access(self, o, w, fl).filter(|p| !p.segs.is_empty())
        {
            return Some(self.path(&p));
        }
        if let Some(p) = super::typing::stack_addr(self, o) {
            return Some(format!("*({}*)&{}", type_of(w, fl), self.path(&p)));
        }
        // Bytes the variable's type doesn't describe (a virtual base laid
        // out after the class): by offset.
        let (start, _) = self.stack_var(o)?;
        Some(format!(
            "*({}*)((char*)&{} + {})",
            type_of(w, fl),
            self.slot_name(start),
            o - start
        ))
    }

    fn path(&self, p: &super::typing::Path) -> String {
        // A global debug information names as another thing of the same
        // name is (two files' static `feature_names`): by the name the
        // binary's names give it (`feature_names_b6420`), which C that
        // compiles links to it.
        let renamed;
        let p = match &p.base {
            super::typing::Base::Global(s, n)
                if (self.ctx.name_at)(*s).is_some_and(|x| x == format!("{n}_{s:x}")) =>
            {
                renamed = super::typing::Path {
                    base: super::typing::Base::Global(*s, format!("{n}_{s:x}")),
                    segs: p.segs.clone(),
                    ty: p.ty.clone(),
                };
                &renamed
            }
            _ => p,
        };
        super::typing::render(
            p,
            &|e, prec| {
                // A byte or 16 bits widened without its sign, as an index:
                // as unsigned unless known to be (`a1[(uint8_t)r9d]` for
                // `movzx edx, r9b`; `s[k[1]]` for a `const unsigned char*
                // k`). Change 645.
                if let Expr::Zext(x, f @ (1 | 2), _) = e {
                    if let Some(t) = self.narrow_index(x, *f) {
                        return t;
                    }
                    let t = self.expr(x, 0);
                    if self.sign_of(x, &t).or_else(|| self.declared_signed(x)) == Some(false) {
                        return t;
                    }
                    let (u, s) = if *f == 1 { ("uint8_t", "(int8_t)") } else { ("uint16_t", "(int16_t)") };
                    if t.starts_with(&format!("({u})")) {
                        return t;
                    }
                    return match t.strip_prefix(s) {
                        Some(rest) => format!("({u}){rest}"),
                        None => format!("({u}){}", self.expr(x, 15)),
                    };
                }
                // C that compiles: an index that is a pointer, as a number.
                if self.ctx.compilable.get() && matches!(prec, 0 | 6) && self.ptr_like(e) {
                    return format!("(intptr_t)({})", self.expr(e, 0));
                }
                self.expr(e, prec)
            },
            &|o| self.slot_name(o),
            &|e| {
                // A catch clause's reference (`catch (eh::Error &var_10)`):
                // the slot holds the object's address.
                let o = match e {
                    Expr::Loc(Loc::Stack(o, _)) => *o,
                    Expr::Load(a, ..) => match **a {
                        Expr::StackAddr(o) => o,
                        _ => return false,
                    },
                    _ => return false,
                };
                self.try_regions.iter().any(|r| {
                    r.objs
                        .iter()
                        .flatten()
                        .any(|(t, x)| *x == o && t.ends_with('&'))
                })
            },
        )
    }

    /// Does the parameter arrive in a floating point register?
    pub(super) fn param_is_float(&self, i: u32) -> bool {
        match self.param_decl(i) {
            Some(d) => d.1.is_float(),
            None => self
                .f
                .params
                .get(i as usize)
                .is_some_and(|(l, _)| {
                    matches!(l, Loc::Reg(r) if super::simplify::is_vec(*r)
                        || (self.ctx.arm32 && (crate::decompile::arm32::S0..crate::decompile::arm32::S0 + 32).contains(r)))
                }),
        }
    }

    /// The parameters' names as the code prints them.
    pub fn param_names(&self) -> Vec<String> {
        (0..self.f.params.len() as u32)
            .map(|i| self.param_name(i))
            .collect()
    }

    fn param_name(&self, i: u32) -> String {
        match self.param_decl(i) {
            Some((n, _)) if *n != format!("a{}", i + 1) => n.clone(),
            _ => self
                .param_named
                .borrow()
                .get(&i)
                .cloned()
                .unwrap_or_else(|| format!("a{}", i + 1)),
        }
    }

    /// The whole function: header comments, signature, declarations, body.
    /// The function's text, the line each instruction is on, and the data
    /// the text names (as written, and its address).
    pub fn function(
        mut self,
        name: &str,
        start: u64,
        nodes: &[Node],
    ) -> (String, LineMap, DataRefs) {
        self.start.set(start);
        let f = self.f;
        let mut notes = Vec::new();
        if !f.saved.is_empty() {
            let names: Vec<String> = f
                .saved
                .iter()
                .map(|r| (self.reg_name)(*r, f.full))
                .collect();
            notes.push(format!("saves {}", names.join(", ")));
        }
        if f.frame > 0 {
            notes.push(format!("{:#x} bytes of stack", f.frame));
        }
        if let Some(p) = &f.proto {
            notes.push(format!(
                "prototype from {}",
                match p.source {
                    "dwarf" => "DWARF",
                    "pdb" => "the PDB",
                    "user" => "the project (given for this function)",
                    "declared" => "the declarations",
                    "callback" => "its use as a callback",
                    "main" => "C's for `main`",
                    "dwarf-ret" => "DWARF (`void` there: the code returns what its callers read)",
                    "pdb-ret" => "the PDB (`void` there: the code returns what its callers read)",
                    "ret" =>
                        "the declarations (`void` there: the code returns what its callers read)",
                    _ => "the library table",
                }
            ));
        }
        self.line(
            format!(
                "// {name} at {start:#x}{}",
                if notes.is_empty() {
                    String::new()
                } else {
                    format!(": {}", notes.join(", "))
                }
            ),
            &[],
        );
        for n in &f.notes {
            self.line(format!("// note: {n}"), &[]);
        }
        let notes_end = self.lines.len();
        let one = |r: Option<(Loc, u8)>| match r {
            // (A `float` where only its low 4 bytes are given, unless
            // `KIRE_FLOAT_RET_DOUBLE`: change 491.)
            Some((Loc::Reg(r), 4)) if r >= 16 && !crate::switches::on("KIRE_FLOAT_RET_DOUBLE") => "float".to_string(),
            Some((Loc::Reg(r), w)) if r >= 16 => self.float_type(w).to_string(),
            Some((_, w)) => int_type(w, true),
            None => "void".into(),
        };
        let ret = match (&f.proto, f.returns) {
            (Some(p), _) => p.ret.text.clone(),
            // A 64-bit number in two registers (32-bit ARM, MIPS).
            (None, Some(_)) if crate::decompile::passes::returns_joined_pair(f) => "int64_t".into(),
            // Two results: `{int64_t, int64_t}` (C that compiles: one
            // type the convention returns in the same two, `pair_type`).
            (None, Some((a, _))) if f.returns2.is_some() => {
                match f.returns2.and_then(|(b, _)| pair_type(&a, &b, f.full, self.pe_arm64())).filter(|_| self.ctx.compilable.get()) {
                    Some((t, _)) => t.to_string(),
                    None => format!("{{{}, {}}}", one(f.returns), one(f.returns2)),
                }
            }
            (None, Some(_)) if f.ret_decl.is_some() => f.ret_decl.as_ref().unwrap().text.clone(),
            (None, r) => one(r),
        };
        // A struct returned through memory the caller gives: the hidden
        // pointer is no parameter (a local, pointing at the struct the
        // function returns).
        let ret_mem = self.ret_mem_self();
        let ret = match &ret_mem {
            Some(t) => t.declare("").trim_end().to_string(),
            None => ret,
        };
        // 32-bit x86, stack parameters without a prototype: one the code
        // doesn't read before or between them (Lua's `luaV_modf(L, m, n)`
        // never reads `L`) kept as a place, as the callers push it, so the
        // others are where the code reads them (it had taken `m` for the
        // first argument). Since change 437; `KIRE_X86_PARAM_GAPS_OFF`.
        // (Not where the stack offsets are uncertain: a frame realigned,
        // the stack pointer differing between paths.)
        let gaps = f.conv == crate::decompile::Conv::Cdecl32
            && f.proto.is_none()
            && !f.notes.iter().any(|n| {
                n.starts_with("the stack is realigned") || n.starts_with("the stack pointer differs")
            })
            && !crate::switches::on("KIRE_X86_PARAM_GAPS_OFF");
        // (A slot there the code uses as a variable, `&arg_4` passed on, is
        // that parameter: declared as it would be, not as a local.)
        let mut next_slot: i64 = 4;
        let mut params: Vec<String> = Vec::new();
        let mut slot_params: Vec<i64> = Vec::new();
        let fill = |upto: i64, next_slot: &mut i64, params: &mut Vec<String>, slot_params: &mut Vec<i64>| {
            while *next_slot + 4 <= upto {
                let g = *next_slot;
                if self.slot_widths.contains_key(&g) && !self.param_slots.contains_key(&g) {
                    let w = self.main_width(g).max(1);
                    params.push(self.slot_decl(g, w));
                    slot_params.push(g);
                    *next_slot += ((w as i64).max(4) + 3) / 4 * 4;
                } else {
                    params.push(format!("int32_t unread_{g:x}"));
                    *next_slot += 4;
                }
            }
        };
        for (i, (l, w)) in f.params.iter().enumerate().skip(usize::from(ret_mem.is_some())) {
            if gaps && let Loc::Stack(o, _) = l {
                fill((*o).min(0x104), &mut next_slot, &mut params, &mut slot_params);
                next_slot = next_slot.max(o + (*w as i64).max(4));
            }
            // (Its name as the body writes it: its own, or one from how
            // it is used.)
            let n = self.param_name(i as u32);
            params.push(match self.param_decl(i as u32) {
                // (A pointer to a struct with no name, `struct {...}*`
                // (curve448's `niels_t`, an array of one, as a
                // parameter): a `void*`, as such a variable is. Change 734,
                // `KIRE_ANON_STRUCT_PARAM_KEPT`.)
                Some((_, t))
                    if self.ctx.compilable.get()
                        && t.kind == super::proto::TKind::Pointer
                        && t.text.contains("{...}")
                        && !crate::switches::on("KIRE_ANON_STRUCT_PARAM_KEPT") =>
                {
                    declare(t, &n)
                }
                Some((_, t)) if self.ctx.rust && !self.ctx.compilable.get() => {
                    format_rust_type(&t.declare(&n))
                }
                Some((_, t)) => t.declare(&n),
                None if self.param_is_float(i as u32) => format!("{} {n}", self.float_type(*w)),
                None => format!("{} {n}", int_type(*w, true)),
            });
        }
        // (Slots past the last parameter the code uses: parameters too.)
        // (Also past register ones first, thiscall's `this` in ecx: MSVC
        // tinyxml2's `XMLPrinter::PrintString(p, restricted)` reads its
        // `bool` as `arg_8`, which was a local of its own beside the
        // `unused_2` it was declared with. Change 814,
        // `KIRE_X86_REG_PARAM_GAPS_OFF`.)
        let stack_after_regs = if crate::switches::on("KIRE_X86_REG_PARAM_GAPS_OFF") {
            f.params.iter().all(|(l, _)| matches!(l, Loc::Stack(..)))
        } else {
            f.params
                .iter()
                .skip_while(|(l, _)| matches!(l, Loc::Reg(_)))
                .all(|(l, _)| matches!(l, Loc::Stack(..)))
        };
        if gaps && stack_after_regs {
            let end = self
                .slot_widths
                .keys()
                // (Within the first 64 words: a slot further is no
                // argument the callers push.)
                .filter(|&&o| o >= next_slot && o < 0x104 && !self.param_slots.contains_key(&o))
                .map(|&o| o + (self.main_width(o) as i64).max(4))
                .max()
                .unwrap_or(0);
            fill(end, &mut next_slot, &mut params, &mut slot_params);
            // (Unread ones at the end are no parameters.)
            while params.last().is_some_and(|p| p.starts_with("int32_t unread_")) {
                params.pop();
            }
        }
        *self.slot_params.borrow_mut() = slot_params;
        if f.variadic || f.proto.as_ref().is_some_and(|p| p.variadic) {
            params.push("...".into());
        }
        // C that compiles, 32-bit Windows: as many 4-byte parameters as it
        // takes off the stack (and in registers) where it reads fewer
        // (`Ctx::guessed_conv`: its callers pass that many).
        // (Counted in 4-byte words: a `double` or 64-bit parameter is two,
        // MSVC tinyxml2's `DoubleAttribute(name, defaultValue)` taking 12
        // bytes off, not given a fourth (change 813).)
        let wide: usize = if crate::switches::on("KIRE_X86_POPS_NOT_VARIADIC_OFF") {
            0
        } else {
            f.params.iter().map(|(_, w)| (*w as usize).div_ceil(4).saturating_sub(1)).sum()
        };
        if self.ctx.compilable.get()
            && f.proto.is_none()
            && let Some((_, n)) = self.ctx.guessed_conv(self.start.get())
            && params.len() + wide < n
        {
            for k in params.len() + wide..n {
                params.push(format!("int32_t unused_{k}"));
            }
        }
        // C that compiles: `f(void)`, a prototype (`f()` takes anything,
        // and a call to it sets al as for a variadic function).
        if params.is_empty() && self.ctx.compilable.get() {
            params.push("void".into());
        }
        self.ret_text = ret.clone();
        self.line(
            super::proto::declare_text(&ret, &format!("{name}({})", params.join(", "))),
            &[],
        );

        self.line("{".into(), &[]);
        self.indent = 1;
        if let Some(t) = &ret_mem {
            let n = self.param_name(0);
            let ty = t.declare("").trim_end().to_string();
            self.line(format!("{ty} {n}_value;"), &[]);
            self.line(format!("{ty}* {n} = &{n}_value;"), &[]);
        }
        // Stack variables (those inside a struct or array variable are part
        // of it).
        let slots: Vec<(i64, u8)> = self
            .slot_widths
            .keys()
            .filter(|o| !self.param_slots.contains_key(o))
            .filter(|o| {
                use super::typing::Types;
                self.stack_var(**o).is_none_or(|(start, _)| start == **o)
            })
            // (Nor those inside a wider slot: part of it.)
            .filter(|o| self.inside_slot(**o).is_none())
            // (Nor those inside a parameter: part of it, change 837.)
            .filter(|o| self.inside_param(**o).is_none())
            .map(|&o| (o, self.main_width(o)))
            .collect();
        let mut slots = slots;
        for o in self.stack_vars.keys() {
            if !slots.iter().any(|(x, _)| x == o) && !self.param_slots.contains_key(o) {
                slots.push((*o, self.f.full));
            }
        }
        // (Nor what a `catch` clause declares: `catch (int var_14)`.)
        let caught: HashSet<i64> = self
            .try_regions
            .iter()
            .filter(|r| {
                r.clauses
                    .iter()
                    .all(|c| self.handler_nodes.contains_key(&c.1))
            })
            .flat_map(|r| r.objs.iter().flatten().map(|o| o.1))
            .collect();
        slots.retain(|(o, _)| !caught.contains(o) && !self.slot_params.borrow().contains(o));
        // (By where each is: an object given its own offset where it is.)
        slots.sort_by_key(|&(o, w)| (self.f.shared_objects.get(&o).copied().unwrap_or(o), o, w));
        for (o, w) in &slots {
            let ty = self.slot_decl(*o, *w);
            let at = self
                .f
                .slot_webs
                .get(o)
                .map(|w| w.0)
                .or_else(|| self.f.shared_objects.get(o).copied())
                .unwrap_or(*o);
            let what = if at < 0 {
                format!("[sp-{:#x}]", -at)
            } else {
                format!("[sp+{at:#x}]")
            };
            // (C that compiles: its vector companion first, `vector_companions`.)
            if self.vector_companions().contains(o) {
                self.line(format!("__m128 {}_v;", self.slot_name(*o)), &[]);
            }
            let mut decl = format!("{ty};");
            // (A 64-bit value made of two registers' halves has no place on
            // the stack: no `[sp+0x58000010]`. Change 543.)
            if at < crate::decompile::passes::PAIR_LOCALS || crate::switches::on("KIRE_PAIR_SLOT_COMMENT") {
                let pad = 32usize.saturating_sub(decl.len()).max(1);
                decl.push_str(&" ".repeat(pad));
                let _ = write!(decl, "// {what}");
            }
            self.line(decl, &[]);
        }
        // Registers with a type (given, or inferred from what they hold).
        let reg_of = |v: &super::typing::Var| match v {
            super::typing::Var::Reg(r) => Some((*r, 0)),
            super::typing::Var::Web(r, n) => Some((*r, *n)),
            _ => None,
        };
        let present = reg_vars(self.f);
        let mut regs: Vec<((u8, u16), super::proto::CType)> = self
            .inferred
            .borrow()
            .iter()
            .filter_map(|(v, t)| Some((reg_of(v)?, t.clone())))
            .collect();
        for (v, info) in &self.f.vars {
            if let (Some(r), Some(t)) = (reg_of(v), &info.ty) {
                regs.push((r, t.clone()));
            }
        }
        regs.sort_by_key(|r| r.0);
        regs.dedup_by_key(|r| r.0);
        regs.retain(|(r, _)| r.1 == 0 || present.contains(r));
        // Every other register variable: by the width it is declared with
        // (so the code compiles as C).
        let typed: HashSet<(u8, u16)> = regs.iter().map(|r| r.0).collect();
        let mut rest: Vec<((u8, u16), super::proto::CType)> = Vec::new();
        for &(r, n) in &present {
            if typed.contains(&(r, n)) || (n == 0 && self.param_regs.contains_key(&r)) {
                continue;
            }
            let dw = self.declared_width(r, n);
            let text = if self.vector(r) {
                match self.vector_width(r, n) {
                    4 => "float".to_string(),
                    8 => "double".to_string(),
                    32 => "__m256".to_string(),
                    _ => "__m128".to_string(),
                }
            } else {
                int_type(dw, !self.unsigned.contains(&(r, n)))
            };
            rest.push(((r, n), super::proto::base_type(&text, self.f.full as u32)));
        }
        let named: HashSet<(u8, u16)> = regs
            .iter()
            .chain(rest.iter())
            .map(|r| r.0)
            .filter(|&(r, n)| {
                let v = if n == 0 {
                    super::typing::Var::Reg(r)
                } else {
                    super::typing::Var::Web(r, n)
                };
                self.var_info(v).and_then(|v| v.name.clone()).is_some()
            })
            .collect();
        let given_name = |r: u8, n: u16| named.contains(&(r, n));
        // C that compiles: a variable that may be read before anything
        // sets it (a register's value on entry, passed on or returned) is
        // set to 0 first: read uninitialized, a compiler takes the paths
        // that read it for ones never taken and drops them
        // (`verifyDbFile`'s whole `fstat` test).
        // (And the readable check, `KIRE_RECOMPILE_READABLE`: its unit is
        // compiled the same way; the readable view itself shows no `= 0`.
        // Change 557, `KIRE_READABLE_CHECK_ZERO_OFF`.)
        let check = crate::switches::on("KIRE_RECOMPILE_READABLE")
            && !crate::switches::on("KIRE_READABLE_CHECK_ZERO_OFF");
        let live_on_entry: HashSet<Loc> = if self.ctx.compilable.get() || check {
            super::passes::liveness(self.f)
                .0
                .first()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            HashSet::default()
        };
        for ((r, n), t) in regs.iter().chain(rest.iter()) {
            let l = if *n == 0 {
                Loc::Reg(*r)
            } else {
                Loc::Web(*r, *n)
            };
            let name = self.lvalue(&l).0;
            let own = web_name(&(self.reg_name)(*r, self.f.full), *n);
            let zeroed = live_on_entry.contains(&l)
                && !self.vector(*r)
                && matches!(
                    t.kind,
                    super::proto::TKind::Int
                        | super::proto::TKind::Uint
                        | super::proto::TKind::Pointer
                        | super::proto::TKind::Float
                );
            let mut decl = if zeroed {
                format!("{} = 0;", declare(t, &name))
            } else {
                format!("{};", declare(t, &name))
            };
            let own = if given_name(*r, *n) {
                own
            } else {
                name.clone()
            };
            if name != own {
                let pad = 32usize.saturating_sub(decl.len()).max(1);
                decl.push_str(&" ".repeat(pad));
                let _ = write!(decl, "// {own}");
            }
            self.line(decl, &[]);
        }
        // Flags kept as a condition (`flags = eax_10 != 0; ... if (flags)`).
        // (Or as the flags themselves, one compare's or another's: 32-bit
        // ARM's conditional compare, `flags = r3 != 6 ? __flags_sub(r3, 0)
        // : __flags_sub(r3, 6)`, tested by `__cc_e(flags)`: x86's bits, not
        // a `bool`.)
        fn flagsy(e: &Expr) -> bool {
            match e {
                Expr::Flags(..) | Expr::Loc(Loc::Flags) => true,
                Expr::Select(_, a, b) => flagsy(a) && flagsy(b),
                _ => false,
            }
        }
        let flags_bool = self.f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, StmtKind::Assign(Loc::Flags, e)
                if !matches!(e, Expr::Flags(..) | Expr::Unknown(_)) && !flagsy(e))
        });
        let flags_word = !crate::switches::on("KIRE_ARM32_COND_FLAGS_OFF")
            && self.f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                matches!(&s.kind, StmtKind::Assign(Loc::Flags, e @ Expr::Select(..)) if flagsy(e))
            });
        // (Both, a condition here and the flags themselves there, `flags =
        // (r0 & 128) == 0` beside `flags = __flags(13, r1 & 128, ...)`
        // tested by `__cc_e(flags)`: a word, which holds either; a `bool`
        // made x86's bits 1 or 0, and `__cc_e` (ZF, 2) never true: 32-bit
        // ARM SQLite's `btreeParseCellPtr`, its `tst`s keeping the carry
        // since change 626. Change 628, `KIRE_FLAGS_MIXED_WORD_OFF`.)
        let flags_raw = flags_bool
            && !crate::switches::on("KIRE_FLAGS_MIXED_WORD_OFF")
            && self.f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                matches!(&s.kind, StmtKind::Assign(Loc::Flags, e) if flagsy(e) && !matches!(e, Expr::Loc(Loc::Flags)))
            });
        if flags_raw {
            self.line(format!("uint32_t {};", self.flags_name()), &[]);
        } else if flags_bool {
            self.line(format!("bool {};", self.flags_name()), &[]);
        } else if flags_word {
            self.line(format!("uint32_t {};", self.flags_name()), &[]);
        }
        // The lifter's temporaries left after simplifying (a count
        // `repne scasb` gave, an operand kept for its flags).
        let mut temps: Vec<(u32, bool, bool)> = self
            .f
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.kind {
                StmtKind::Assign(Loc::Temp(t), e) => Some((*t, e.is_float(), wide_helper(e))),
                _ => None,
            })
            .collect();
        temps.sort_by_key(|t| (t.0, !t.2));
        temps.dedup_by_key(|t| t.0);
        // (Wide wherever one of its values is: a temporary is assigned the
        // same kind of value each time.)
        for (t, float, wide) in &temps {
            let ty = if *float {
                "double".to_string()
            } else if *wide {
                int_type(8, true)
            } else {
                int_type(self.f.full, true)
            };
            let name = self.loc(&Loc::Temp(*t), self.f.full);
            self.line(format!("{ty} {name};"), &[]);
        }
        let flags_bool = flags_bool || !temps.is_empty();
        let slots: Vec<i64> = slots
            .iter()
            .map(|s| s.0)
            .chain(regs.iter().chain(rest.iter()).map(|_| 0))
            .collect();
        if !slots.is_empty() || flags_bool {
            self.line(String::new(), &[]);
        }
        let decl_end = self.lines.len();
        self.nodes(nodes);
        self.indent = 0;
        self.line("}".into(), &[]);
        self.guard_finallies();
        // A variable whose only line a switch took (`eax = e->k - 9;`): no
        // declaration either.
        for name in std::mem::take(&mut self.dropped) {
            let word = |l: &str| {
                l.match_indices(name.as_str()).any(|(i, _)| {
                    let ok = |c: Option<char>| !c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                    ok(l[..i].chars().next_back()) && ok(l[i + name.len()..].chars().next())
                })
            };
            if self.lines[decl_end..].iter().any(|l| word(l)) {
                continue;
            }
            let Some(k) = self.lines[..decl_end].iter().position(|l| {
                l.trim_end().ends_with(&format!(" {name};")) && l.starts_with("    ")
            }) else {
                continue;
            };
            // (And the blank line after the declarations, none left.)
            let blank = k + 1 < self.lines.len()
                && self.lines[k + 1].is_empty()
                && k > 0
                && self.lines[k - 1].trim_end().ends_with('{');
            for _ in 0..1 + usize::from(blank) {
                self.lines.remove(k);
                let removed = k as u32 + 1;
                self.map.retain(|m| m.1 != removed);
                for m in self.map.iter_mut() {
                    if m.1 > removed {
                        m.1 -= 1;
                    }
                }
            }
        }
        // (32-bit x86 on Windows, C that compiles: the calls cast as ones
        // whose callee takes its arguments off (change 846), by the marks
        // their casts carry, taken out: named in a note, which the run side
        // by side reads, so what its stand-in for code that isn't there
        // takes off is what the C's call leaves to it. Change 848.)
        let mut cast: BTreeMap<u64, u32> = BTreeMap::new();
        for l in self.lines.iter_mut() {
            // (A cast to the same narrow type twice, `(uint8_t)(uint8_t)~x`:
            // once. 859's narrow complement under a cast of its own.)
            for t in ["(uint8_t)", "(uint16_t)"] {
                let twice = format!("{t}{t}");
                while l.contains(&twice) {
                    *l = l.replace(&twice, t);
                }
            }
            while let Some(i) = l.find(POPS_MARK) {
                let Some(j) = l[i..].find("*/") else { break };
                if let Some((a, n)) = l[i + POPS_MARK.len()..i + j].split_once(' ')
                    && let Some(a) = a.strip_prefix("0x").and_then(|a| u64::from_str_radix(a, 16).ok())
                    && let Ok(n) = n.parse::<u32>()
                {
                    cast.insert(a, n);
                }
                l.replace_range(i..i + j + 2, "");
            }
        }
        if !cast.is_empty() {
            let list: Vec<String> = cast.iter().map(|(a, n)| format!("{a:#x} ({n} bytes)")).collect();
            self.lines.insert(notes_end, format!("{POPS_NOTE}{}", list.join(", ")));
            let at = notes_end as u32 + 1;
            for m in self.map.iter_mut() {
                if m.1 >= at {
                    m.1 += 1;
                }
            }
        }
        let mut text = self.lines.join("\n");
        text.push('\n');
        let mut data = self.data_refs.take();
        data.sort();
        data.dedup();
        (text, std::mem::take(&mut self.map), data)
    }
}

impl super::typing::Types for Printer<'_> {
    fn env(&self) -> &super::ctypes::TypeEnv {
        self.env_ref()
    }

    fn ptr(&self) -> u32 {
        self.f.full as u32
    }

    fn leaf_type(&self, e: &Expr) -> Option<super::proto::CType> {
        use super::typing::Var;
        let (var, width) = match e {
            Expr::Param(i, _) => return self.param_decl(*i).map(|d| d.1.clone()),
            Expr::Call(c, _) => {
                if let Some(t) = self.ctx.callee_proto(c).map(|p| p.ret).filter(|t| !t.is_void()) {
                    return Some(t);
                }
                // (Through a member typed as a pointer to a function,
                // `(*videodata->ImmLockIMCC)(h)` of `void* (*)(HIMCC)`: its
                // result type, so `+ 24` on a `void*` is written in bytes,
                // which MSVC requires (C2036 in x64 SDL3's
                // `IME_GetReadingString`). Change 646,
                // `KIRE_FIELD_CALL_RESULT_TYPE_OFF`.)
                if let super::ir::Callee::Ptr(f) = &**c
                    && !crate::switches::on("KIRE_FIELD_CALL_RESULT_TYPE_OFF")
                    && let Some(ft) = super::typing::expr_type(self, f)
                    && let Some(i) = ft.text.find("(*")
                {
                    let ret = ft.text[..i].trim();
                    if !ret.is_empty() && ret != "void" {
                        // (`T*`: a pointer to T, by as many stars.)
                        let stars = ret.chars().rev().take_while(|c| *c == '*' || *c == ' ').filter(|c| *c == '*').count();
                        let base = ret.trim_end_matches(['*', ' ']);
                        let mut t = super::proto::base_type(base, self.f.full as u32);
                        if stars == 0 && t.kind == super::proto::TKind::Aggregate {
                            return None;
                        }
                        for _ in 0..stars {
                            t = super::proto::pointer_to(t, self.f.full as u32);
                        }
                        return Some(t);
                    }
                }
                return None;
            }
            Expr::Loc(Loc::Reg(r)) => {
                if let Some((i, _)) = self.param_regs.get(r) {
                    return self.param_decl(*i).map(|d| d.1.clone());
                }
                (Var::Reg(*r), self.f.full)
            }
            Expr::Loc(Loc::Web(r, n)) => (Var::Web(*r, *n), self.f.full),
            Expr::Loc(Loc::Stack(o, w)) => (Var::Stack(*o), *w),
            Expr::Load(a, w, _) => match **a {
                Expr::StackAddr(o) => (Var::Stack(o), *w),
                _ => return None,
            },
            _ => return None,
        };
        if let Var::Stack(o) = var
            && let Some(i) = self
                .param_slots
                .get(&o)
                .or_else(|| self.slot_copies.get(&o))
        {
            return self.param_decl(*i).map(|d| d.1.clone());
        }
        let t = match self.var_info(var).and_then(|v| v.ty.clone()) {
            Some(t) => t,
            None => self.inferred.borrow().get(&var)?.clone(),
        };
        (t.size == width as u32 && t.kind != super::proto::TKind::Aggregate).then_some(t)
    }

    fn stack_var(&self, o: i64) -> Option<(i64, super::proto::CType)> {
        self.stack_var_at(o)
    }
}

impl Printer<'_> {
    /// The type a stack variable is declared with, where one is known (a
    /// struct or array the code uses it as before a type inferred from its
    /// first bytes).
    /// A stack slot's declaration (`int32_t var_14`, `double arg_1c`).
    fn slot_decl(&self, o: i64, w: u8) -> String {
        let name = self.slot_name(o);
        // (A struct or array the code uses it as before a type inferred
        // from the first bytes.)
        if let Some(t) = self.slot_type(o) {
            declare(&t, &name)
        } else if w == 32 {
            // Thirty-two bytes moved at once: a 256-bit AVX vector.
            format!("__m256 {name}")
        } else if w == 16 {
            // Sixteen bytes moved at once: a vector.
            format!("__m128 {name}")
        } else if w > 8 {
            format!("uint8_t {name}[{w}]")
        } else if self.f.float_slots.contains(&o) {
            format!("{} {name}", self.float_type(w))
        } else {
            format!("{} {name}", int_type(w, true))
        }
    }

    pub(super) fn slot_type(&self, o: i64) -> Option<super::proto::CType> {
        self.var_info(super::typing::Var::Stack(o))
            .and_then(|v| v.ty.clone())
            .filter(|t| !self.grown_array(o, t))
            .or_else(|| self.stack_vars.get(&o).cloned())
            .or_else(|| self.inferred.borrow().get(&super::typing::Var::Stack(o)).cloned())
            .or_else(|| {
                self.slot_copies
                    .get(&o)
                    .and_then(|i| self.param_decl(*i))
                    .map(|d| d.1.clone())
            })
    }

    /// A one-element array the typing inferred for a slot (not debug
    /// information's), where an array read with an index was found
    /// longer (`int32_t var_388[1]` for FreeBSD AArch64 bzip2's
    /// `stackLo[100]`): the longer one. Item 7,
    /// `KIRE_INDEXED_SLOT_HELD_OFF`.
    fn grown_array(&self, o: i64, t: &super::proto::CType) -> bool {
        !crate::switches::on("KIRE_INDEXED_SLOT_HELD_OFF")
            && t.kind == super::proto::TKind::Aggregate
            && t.pointee.as_deref().is_some_and(|p| p.size == t.size)
            && !self.var_info(super::typing::Var::Stack(o)).is_some_and(|i| i.debug)
            && self.stack_vars.get(&o).is_some_and(|g| {
                g.kind == super::proto::TKind::Aggregate
                    && g.size > t.size
                    && g.pointee.as_deref().is_some_and(|p| p.size == t.size)
            })
    }

    fn stack_var_at(&self, o: i64) -> Option<(i64, super::proto::CType)> {
        if let Some((start, t)) = self.stack_vars.range(..=o).next_back()
            && o < start + t.size.max(1) as i64
        {
            // (The variable is declared with the type the debug
            // information or people gave it (`slot_type`): paths go by
            // that one too, not a struct found for the same slot (`int
            // min_h` read as `min_h.left`, a RECT the PDB's other local
            // there, in MSVC x64 SDL3's `WIN_WindowProc`). Change 646,
            // `KIRE_STACK_PATH_DECLARED_OFF`.)
            if !crate::switches::on("KIRE_STACK_PATH_DECLARED_OFF")
                && let Some(v) = self
                    .var_info(super::typing::Var::Stack(*start))
                    .and_then(|i| i.ty.clone())
                && v.text != t.text
                && v.size > 0
                && !self.grown_array(*start, &v)
            {
                // (Past the declared variable's end, in the struct found
                // there but not in it: another of the PDB's locals at those
                // bytes, a variable of its own, not part of this one
                // (`var_70` after `SDL_AudioDevice* device` at -0x78 in
                // ARM64 SDL3's `SDL_DefaultAudioDeviceChanged`, left out of
                // the declarations and declared `extern`). Change 662,
                // `KIRE_NAMED_PART_DECL_OFF`.)
                if o >= *start + i64::from(v.size) && !crate::switches::on("KIRE_NAMED_PART_DECL_OFF") {
                    return None;
                }
                return Some((*start, v));
            }
            return Some((*start, t.clone()));
        }
        // A variable of a scalar type given (debug information, people):
        // `&n` is a pointer to it.
        let t = self.var_info(super::typing::Var::Stack(o))?.ty.clone()?;
        (t.size > 0 && t.kind != super::proto::TKind::Aggregate).then_some((o, t))
    }
}

/// How many parameters a function pointer's type says it takes: none
/// known for `()`, which in C says nothing of them (and is how a pointer
/// to a function comes from DWARF: `CURLcode (*hash)()` for one that takes
/// three, whose calls kept none of their arguments). `(void)` takes none.
fn fn_ptr_params(sig: &str) -> Option<usize> {
    let open = sig.find('(')?;
    if sig[open + 1..].trim_start().starts_with(')') {
        return None;
    }
    param_count(sig)
}

/// The number of parameters a signature (`double (int, char*) const`)
/// lists; none when it can't tell (`...`).
fn param_count(sig: &str) -> Option<usize> {
    let open = sig.find('(')?;
    let mut depth = 0;
    let mut close = None;
    for (i, c) in sig[open..].char_indices() {
        match c {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = sig[open + 1..close?].trim();
    if inner.contains("...") {
        return None;
    }
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    let mut n = 1;
    let mut d = 0;
    for c in inner.chars() {
        match c {
            '(' | '<' | '[' => d += 1,
            ')' | '>' | ']' => d -= 1,
            ',' if d == 0 => n += 1,
            _ => {}
        }
    }
    Some(n)
}

/// Is `a` in a loaded section that isn't code (data a bare address names)?
fn obj_section_data(ctx: &Ctx, a: u64) -> bool {
    !(ctx.is_code)(a) && (ctx.read)(a, 1).is_some()
}

/// A loop's step and test as one test where the step is a variable going
/// up or down and the test reads it once: `++i < n`, `(p += 16) != end`.
fn fold_step(step: &str, cond: &str) -> Option<String> {
    // (Two steps: before the test, `(rsi += 2, r8 += 112, n != rsi)`; the
    // first's amount was read as `2, r8 += 112`, and `n != (rsi += 2, r8 +=
    // 112)` compares r8: 16 functions of clang's SQLite, `writeJournalHdr`'s
    // savepoints. Change 973.)
    let mut depth = 0i32;
    for c in step.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => return None,
            _ => {}
        }
    }
    let ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let (var, new) = if let Some(v) = step.strip_suffix("++") {
        (v, format!("++{v}"))
    } else if let Some(v) = step.strip_suffix("--") {
        (v, format!("--{v}"))
    } else if let Some((v, k)) = step.split_once(" += ").or_else(|| step.split_once(" -= ")) {
        let op = if step.contains(" += ") { "+=" } else { "-=" };
        (v, format!("({v} {op} {k})"))
    } else if let Some((v, e)) = step.split_once(" = ")
        && !step.contains(", ")
    {
        // `p = p->next; p != 0` -> `(p = p->next) != 0`
        (v, format!("({v} = {e})"))
    } else {
        return None;
    };
    if !ident(var) {
        return None;
    }
    // The variable once in the test, as a whole word.
    let bytes = cond.as_bytes();
    let word = |i: usize| i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_');
    let mut at = None;
    let mut from = 0;
    while let Some(k) = cond[from..].find(var) {
        let i = from + k;
        let j = i + var.len();
        if !(i > 0 && word(i - 1)) && !word(j) {
            if at.is_some() {
                return None;
            }
            at = Some(i);
        }
        from = j;
    }
    let i = at?;
    let rest = &cond[i + var.len()..];
    // (Before a postfix operator, which binds first: `(++rbx)->name`, not
    // `++rbx->name`, the member incremented.)
    let new = if new.starts_with("++") || new.starts_with("--") {
        if ["->", "[", ".", "(", "++", "--"]
            .iter()
            .any(|op| rest.starts_with(op))
        {
            format!("({new})")
        } else {
            new
        }
    } else {
        new
    };
    Some(format!("{}{new}{rest}", &cond[..i]))
}

/// A helper whose result is 64 bits wide on 32-bit x86 too (`cpuid`'s and
/// `xgetbv`'s register pairs, change 499): its temporary is an `int64_t`.
fn wide_helper(e: &Expr) -> bool {
    matches!(e, Expr::Call(c, _) if matches!(&**c,
        Callee::Named(n) if matches!(n.as_str(), "__cpuid_ab" | "__cpuid_cd" | "__xgetbv")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two 64-bit results: `unsigned __int128`, but a struct on Windows on
    /// ARM64, where MSVC has no `__int128` (change 467).
    #[test]
    fn two_results_type_by_target() {
        let (x0, x1) = (Loc::Reg(0), Loc::Reg(1));
        assert_eq!(pair_type(&x0, &x1, 8, false), Some(("unsigned __int128", Some(64))));
        assert_eq!(pair_type(&x0, &x1, 8, true), Some((PAIR_STRUCT, Some(64))));
        assert_eq!(pair_type(&x0, &x1, 4, true), Some(("uint64_t", Some(32))));
    }

    #[test]
    fn a_step_folded_into_its_test() {
        assert_eq!(fold_step("i++", "i < n").as_deref(), Some("++i < n"));
        // Two steps don't fold into the test.
        assert_eq!(fold_step("rsi += 2, r8 += 112", "n != rsi"), None);
        assert_eq!(
            fold_step("p += 16", "p != end").as_deref(),
            Some("(p += 16) != end")
        );
        // (The pointer incremented, not the member: curl's
        // `curl_version_info`.)
        assert_eq!(
            fold_step("rbx++", "rbx->name != 0").as_deref(),
            Some("(++rbx)->name != 0")
        );
        assert_eq!(
            fold_step("rbx++", "*rbx != 0").as_deref(),
            Some("*++rbx != 0")
        );
    }
}
