//! Names: what a symbol says of a function's class, prototype and place,
//! cold parts, static locals.

use super::*;

/// A variable by the name the decompiler gives it: `var_18` and `arg_8`
/// (stack slots), or a register (`rbx`, `ebx`, `x19`).
pub(super) fn var_key(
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

pub(super) fn matches(name: &str, addr: u64, pattern: &str) -> bool {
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

pub(super) fn glob(p: &[u8], s: &[u8]) -> bool {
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
                // (Nor RISC-V's local labels, `.LJTI1_0`, kept for the
                // linker: no names of the program's. Change 1110.)
                && !(n.starts_with(".L")
                    && matches!(obj.arch, crate::model::Arch::RiscV32 | crate::model::Arch::RiscV64)
                    && !crate::switches::on("KIRE_RISCV_LOCAL_LABELS"))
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

/// The qualified name in a demangled function name, without the return
/// type, calling convention and arguments:
/// `public: virtual char const * __cdecl zoo::Dog::sound(void) const` and
/// `zoo::Dog::sound() const` are both `zoo::Dog::sound`.
pub fn qualified_name(demangled: &str) -> &str {
    // The argument list is the last top-level parenthesis group.
    let bytes = demangled.as_bytes();
    // (Not in a template's arguments: `string_literal<char, (char)44,
    // (char)32>::value`, data, was `string_literal<char, (char)44,`.
    // Change 1104, `KIRE_TEMPLATE_CONSTANTS_CUT`.)
    let angles = !crate::switches::on("KIRE_TEMPLATE_CONSTANTS_CUT");
    let mut depth = 0i32;
    let mut deep = 0i32;
    let mut open = None;
    for (i, &c) in bytes.iter().enumerate().rev() {
        match c {
            b'>' if depth == 0 && angles => deep += 1,
            b'<' if deep > 0 && depth == 0 => deep -= 1,
            _ if deep > 0 => {}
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
        .chain(object_sizes(file))
        .collect()
}

/// A Windows object file's variables (`cofflink`; change 1099).
fn object_sizes(file: &object::File) -> Vec<(u64, u64, String)> {
    use object::{Object, ObjectSymbol};
    let sizes = crate::cofflink::sizes(file);
    if sizes.is_empty() {
        return Vec::new();
    }
    file.symbols().filter_map(|s| Some((s.address(), *sizes.get(&s.address())?, s.name().ok()?.to_string()))).collect()
}

/// `operator new` for one object (not `new[]`): `_Znwm`, MSVC's
/// `??2@YAPEAX_K@Z`, their nothrow forms.
pub(super) fn is_operator_new(name: &str) -> bool {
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
pub(super) fn mangled_names(obj: &Obj) -> Mangled {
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
pub(super) fn class_of_symbol(name: &str) -> Option<String> {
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
    // (And a lambda's or local class's, `_ZZ4mainENKUliE_clEi.isra.0`: what
    // it captured in its first registers, taken for the `int` it is called
    // with. Change 1075, `KIRE_LAMBDA_CLONES_COUNTED`.)
    if clone && !method && sym.starts_with("_ZZ") && !crate::switches::on("KIRE_LAMBDA_CLONES_COUNTED") {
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
    // (A lambda's `operator()`: what it captured first, as any method's
    // `this`. Change 1075, `KIRE_LAMBDA_THIS_OFF`.)
    if kinds.is_empty()
        && sym.starts_with("_ZZ")
        && (qualified.ends_with("}::operator()") || d.contains("::$_") && qualified.ends_with("::operator()"))
        && !crate::switches::on("KIRE_LAMBDA_THIS_OFF")
    {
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
pub(super) fn library_calls(f: &mut passes::Func, ctx: &Ctx) {
    if !matches!(f.conv, Conv::SysV | Conv::Aapcs64) || crate::switches::on("KIRE_LIBRARY_ARGS_UNSAID") {
        return;
    }
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        let ir::StmtKind::Call { callee, hints, .. } = &mut s.kind else { continue };
        let name = match callee {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) if import_stub(ctx, *a) => ctx.import_names.get(a).cloned().or_else(|| (ctx.name_at)(*a)),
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
        || last.starts_with("__ostream_insert<")
        // (`std::string`'s, but for the two that return an object:
        // `resize(result, n, 0, data_2, chunks, remainder)` in yaml-cpp's
        // `EncodeBase64`. Change 1078, `KIRE_STRING_ARGS_UNSAID`.)
        || (scope == "std::string" || scope.starts_with("std::__cxx11::basic_string<"))
            && !matches!(last, "substr" | "get_allocator")
            && !crate::switches::on("KIRE_STRING_ARGS_UNSAID");
    if !made && !gives {
        return None;
    }
    // (No `this` in a namespace, nor for the library's static functions.)
    let namespace = matches!(scope, "std" | "std::__detail" | "std::__cxx11") || last.starts_with("_S_");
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

/// The class whose type information `&_ZTIN4YAML15ParserExceptionE` is, as
/// C++ names it; or as demangled, `&typeinfo for YAML::ParserException`.
pub(crate) fn typeinfo_class(text: &str) -> Option<String> {
    let t = text.trim_start_matches('&').split('@').next()?;
    let d = if t.starts_with("_ZTI") { crate::symbols::demangle_any(t) } else { t.to_string() };
    let c = d.strip_prefix("typeinfo for ")?.trim();
    (!c.is_empty()).then(|| c.to_string())
}

/// A qualified name's scope and last part (`YAML::Node`, `size`), by the
/// last `::` outside `<...>`.
pub(crate) fn last_scope(q: &str) -> Option<(&str, &str)> {
    // (`operator<` and its like aren't brackets.)
    if let Some(i) = q.find("::operator") {
        return Some((&q[..i], &q[i + 2..]));
    }
    let b = q.as_bytes();
    let (mut angle, mut at) = (0i32, None);
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b':' if angle == 0 && i > 0 && b[i - 1] == b':' => at = Some(i - 1),
            _ => {}
        }
    }
    at.map(|i| (&q[..i], &q[i + 2..]))
}

/// A demangled function's scope, its own name and its arguments:
/// `ns::C::f<int>(int, X<a::b>)` gives (`ns::C`, `f<int>`, `int, X<a::b>`).
/// The return type a template function shows is left out, and `::` inside
/// template arguments doesn't count. None for a name with no scope.
pub(super) fn method_scope(d: &str) -> Option<(&str, &str, &str)> {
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
