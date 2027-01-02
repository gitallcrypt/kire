//! C that compiles: a function's, or the whole program's, with the types and
//! declarations it needs.

use super::*;

/// Which structs are written without `packed` (`emit::Natural`).
pub(super) fn natural_structs(ctx: &Ctx) -> emit::Natural {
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
pub(super) fn reg_conv(ctx: &Ctx, a: u64, p: proto::Proto) -> proto::Proto {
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

/// 32-bit Windows: a Windows API function without a prototype that the
/// table of MinGW-w64's import libraries says is stdcall (`FlushFileBuffers`
/// takes 4 bytes off): how many 4-byte arguments, for C that compiles to
/// declare it stdcall where its calls pass as many (`emit`), so the
/// recompiled caller doesn't take them off again and links to
/// `_FlushFileBuffers@4` (change 501, `KIRE_API_STDCALL_NO_PROTO_OFF`; it
/// had been `int64_t FlushFileBuffers();`, cdecl).
pub(super) fn import_stdcall(ctx: &Ctx, name: &str) -> Option<usize> {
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
pub(super) fn windows32(ctx: &Ctx) -> bool {
    ctx.pe && ctx.x86 && ctx.ptr == 4
}

/// 32-bit Windows: a Windows API function's prototype marked stdcall (the
/// table of MinGW-w64's import libraries says it takes its arguments off:
/// `CloseHandle` 4), so C that compiles declares it so and the recompiled
/// caller doesn't take them off again.
pub(super) fn api_conv(ctx: &Ctx, name: &str, mut p: proto::Proto) -> proto::Proto {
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
    pub(super) key: usize,
    pub(super) funcs: Vec<(String, u64)>,
    pub(super) data: Vec<(u64, u64, String)>,
    pub(super) by_name: HashMap<String, u64>,
    pub(super) sizes: HashMap<String, u64>,
    pub(super) typed: HashMap<String, proto::CType>,
    pub(super) plain: HashMap<String, String>,
    pub(super) prepared: emit::Prepared,
}

/// The debug information's globals' types by the names a unit writes:
/// their own (and as an identifier), and as one of two things of its name
/// is called, `n_<address>`. Of two globals of one name (`static`s of two
/// files, OpenSSL's `curve_list` an `ec_list_element[82]` in ec_curve.c and
/// an `EC_NAME2NID[82]` in ec_support.c) the name is the first's, as
/// `names_at` names them; the last's type had won (`curve_list[0].comment`
/// in `EC_get_builtin_curves`, no such member). Change 749,
/// `KIRE_GLOBAL_NAME_FIRST_OFF`.
pub(super) fn typed_globals(env: &ctypes::TypeEnv, data: &[(u64, u64, String)]) -> HashMap<String, proto::CType> {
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
pub(super) fn typed_global(typed: &HashMap<String, proto::CType>, n: &str) -> Option<proto::CType> {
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
pub(super) fn declared_members(env: &ctypes::TypeEnv) -> Vec<String> {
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
            Some(ir::Loc::Reg(r)) if r == riscv::FA0 && ctx.riscv.is_some() => Some(if float4 { "float" } else { "double" }),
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
pub(super) fn types_renamed(text: &str, names: &HashMap<String, String>) -> String {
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
pub(super) fn global_read_as(text: &str, name: &str, ty: &str, array: bool) -> String {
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
            Some(ir::Loc::Reg(r)) if r == riscv::FA0 && ctx.riscv.is_some() => Some(if float4 { "float" } else { "double" }),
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
