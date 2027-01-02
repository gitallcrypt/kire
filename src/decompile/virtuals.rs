//! What a virtual call calls, before its arguments are found: the class of
//! the object each register points at, followed forward from the function's
//! parameters (debug information's types), and the prototype of a function
//! in that slot of the class's vtable, or of a class derived from it.
//!
//! Without it a call through a vtable was one through any pointer: a struct
//! passed in two registers lost its second (`benchmarkFailed(error.m_start)`
//! for `benchmarkFailed(error)`), one returned in two its second as well
//! (`write({iConfig->name(), rdx_6})`, `rdx_6` set nowhere), and one
//! returned through memory was lost whole, the object passed in the hidden
//! pointer's place (`std::string s = factory->getDescription()`). Change
//! 1017, `KIRE_VIRTUAL_PROTOS_OFF`.

use std::sync::Arc;

use super::ctypes::{Record, TypeEnv};
use super::ir::{BinOp, Callee, Expr, Loc, StmtKind};
use super::proto::{CType, Proto, TKind};
use super::{Conv, Ctx, passes::Func};
use crate::hmap::{HashMap, HashSet};

/// By class and the slot's byte offset. `None`: its functions' prototypes
/// don't agree on how it is called.
pub(crate) type SlotProtos = HashMap<(String, i64), Option<Proto>>;

/// By class and the slot's byte offset: the function there.
pub(crate) type SlotMethods = HashMap<(String, i64), u64>;

/// Is the function at `a` what a pure virtual method's slot holds?
pub(crate) fn is_pure(ctx: &Ctx, a: u64) -> bool {
    (ctx.name_at)(a).is_some_and(|n| n.contains("__cxa_pure_virtual") || n.contains("_purecall"))
}

/// The class whose part of a `class` starts at `off`, and the bases each
/// starts with.
fn bases_at(env: &TypeEnv, class: &str, mut off: i64) -> Vec<String> {
    let mut out = Vec::new();
    let Some(mut r) = env.records.get(class) else {
        return if off == 0 { vec![class.to_string()] } else { out };
    };
    for _ in 0..16 {
        if off == 0 {
            out.push(r.name.clone());
        }
        let base = r.fields.iter().find(|f| {
            (f.name == "base" || f.name.starts_with("base_"))
                && (i64::from(f.offset) == off || (i64::from(f.offset)..i64::from(f.offset + f.ty.size)).contains(&off))
        });
        let Some((f, b)) = base.and_then(|f| Some((f, env.record_of(&f.ty)?))) else { break };
        off -= i64::from(f.offset);
        r = b;
    }
    out
}

/// How many arguments the methods of the class `f`'s first parameter
/// points at take (its type the analysis's, without debug information),
/// for the calls of them that pass its own parameters on as they came:
/// `f->write(c)` first in `both(File *f, int c)` lost its `c`. Change 1103.
pub(crate) fn own_methods(f: &mut Func, ctx: &Ctx, start: u64, summary: &dyn Fn(u64) -> Option<super::passes::Summary>) {
    if f.proto.is_some()
        || !matches!(f.conv, Conv::SysV | Conv::Win64 | Conv::Aapcs64)
        || !f.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(&s.kind, StmtKind::Call { callee: Callee::Ptr(_), .. }))
    {
        return;
    }
    let Some(class) = ctx
        .known_ref()
        .get(&start)
        .and_then(|k| k.param_types.first().cloned().flatten())
        .and_then(|t| t.pointee.map(|p| plain(&p.text).to_string()))
    else {
        return;
    };
    let methods = ctx.slot_methods();
    for k in 0..256 {
        let k = k * i64::from(f.full);
        if let Some(&t) = methods.get(&(class.clone(), k))
            && t != start
            && let Some(s) = summary(t)
            && s.fargs == 0
            && !s.variadic
        {
            let width = |i: usize| match s.param_types.get(i).cloned().flatten() {
                Some(t) if matches!(t.kind, TKind::Int | TKind::Uint) && t.size == 4 => 4,
                _ => f.full,
            };
            f.own_methods.insert(k, (0..s.args).map(width).collect());
        }
    }
}

/// What a register or stack slot holds.
#[derive(Clone, Debug, PartialEq)]
enum Held {
    /// The address `off` bytes into a `ty`.
    Into(CType, i64),
    /// The vtable pointer of an object of this class.
    Vtable(String),
    /// What is in a slot of its vtable: the method itself, compared with
    /// the one GCC expects before the call (`if (f == Kept::quiet) ...; else
    /// f(s)`).
    Method(String, i64),
    /// Read at this offset from what isn't known: maybe a method too.
    Read(i64),
    /// A pointer to a function of this type, read from a struct's member
    /// (`ctx->pk_info->sign_func`).
    Function(CType),
}

type State = HashMap<Loc, Held>;

/// The offset a call through a vtable's slot reads (`*(vt + 88)`).
fn slot_of(c: &Callee, full: u8) -> Option<(&Expr, i64)> {
    let Callee::Ptr(Expr::Load(a, w, _)) = c else { return None };
    if *w != full {
        return None;
    }
    Some(match &**a {
        Expr::Bin(BinOp::Add, v, k, _) if let Expr::Const(k, kw) = **k => (&**v, super::ir::sign_extend(k, kw)),
        v => (v, 0),
    })
}

/// `ty` and `off` with the elements before it left out (a pointer going
/// through an array of them).
fn into(ty: CType, off: i64) -> Held {
    let n = i64::from(ty.size);
    let off = if n > 0 { off.rem_euclid(n) } else { off };
    Held::Into(ty, off)
}

/// A pointer to a function whose type says its parameters, `int (*)(void*,
/// size_t)`, itself or by a name.
fn function_type(env: &TypeEnv, ty: &CType) -> Option<CType> {
    if ty.kind != TKind::Pointer {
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
    // (`()` says nothing of them.)
    (!ty.text[i + 4..].trim_start().starts_with(')')).then_some(ty)
}

/// The record of `ty` that starts at `off`, the outermost.
fn record_at<'e>(env: &'e TypeEnv, ty: &CType, mut off: i64) -> Option<&'e Record> {
    let mut r = env.record_of(ty)?;
    for _ in 0..16 {
        if off == 0 {
            return Some(r);
        }
        let f = r.fields.iter().find(|f| {
            f.ty.kind == TKind::Aggregate && (i64::from(f.offset)..i64::from(f.offset + f.ty.size)).contains(&off)
        })?;
        off -= i64::from(f.offset);
        r = env.record_of(&f.ty)?;
    }
    None
}

/// What a pointer-sized load at `off` bytes into a `ty` gives.
fn loaded(env: &TypeEnv, ty: &CType, off: i64, full: u8) -> Option<Held> {
    if off == 0 && ty.pointee.is_some() {
        return Some(into((**ty.pointee.as_ref()?).clone(), 0));
    }
    let outer = record_at(env, ty, off);
    let mut r = env.record_of(ty)?;
    let mut off = off;
    for _ in 0..16 {
        if r.union {
            return None;
        }
        // (Not an empty base, which shares the vtable pointer's place.)
        let f = r.fields.iter().find(|f| {
            f.bits.is_none()
                && i64::from(f.offset) <= off
                && off + i64::from(full) <= i64::from(f.offset + f.ty.size)
        })?;
        off -= i64::from(f.offset);
        if off == 0 && f.name == "vptr" {
            return Some(Held::Vtable(outer?.name.clone()));
        }
        if off == 0
            && f.ty.size == u32::from(full)
            && !crate::switches::on("KIRE_MEMBER_CALL_TYPES_OFF")
            && let Some(t) = function_type(env, &f.ty)
        {
            return Some(Held::Function(t));
        }
        if off == 0
            && f.ty.size == u32::from(full)
            && let Some(p) = &f.ty.pointee
        {
            return Some(into((**p).clone(), 0));
        }
        r = env.record_of(&f.ty)?;
    }
    None
}

impl Ctx<'_> {
    /// The function in slot `k` (a byte offset) of `class`'s vtable: its
    /// own, or, where it has none (an abstract class, whose vtable the
    /// program may not hold), one of a class derived from it.
    pub(crate) fn slot_method(&self, class: &str, k: i64) -> Option<u64> {
        self.slot_methods().get(&(class.to_string(), k)).copied()
    }

    fn slot_methods(&self) -> Arc<SlotMethods> {
        let env = self.types.borrow().clone();
        let key = Arc::as_ptr(&env) as usize;
        if let Some((k, m)) = self.slot_methods.borrow().as_ref()
            && *k == key
        {
            return m.clone();
        }
        let full = u64::from(self.ptr);
        let mut vts: Vec<(&u64, &(String, i64))> = env.vtables.iter().collect();
        vts.sort_unstable();
        let mut own = SlotMethods::default();
        let mut derived = SlotMethods::default();
        for (&vt, (class, off)) in vts {
            let classes = bases_at(&env, class, *off);
            // (As in `slot_protos`.)
            let mut none = 0;
            for k in 0..512u64 {
                let at = vt + k * full;
                if none == 3 || k > 0 && env.vtables.contains_key(&at) {
                    break;
                }
                let Some(b) = (self.read)(at, full as usize).filter(|b| b.len() == full as usize) else { break };
                let f = super::read_ptr_endian(&b, full, self.is_big_endian());
                if !(self.is_code)(f) || is_pure(self, f) {
                    none += 1;
                    continue;
                }
                none = 0;
                for (i, c) in classes.iter().enumerate() {
                    let of = if i == 0 && *off == 0 { &mut own } else { &mut derived };
                    of.entry((c.clone(), (k * full) as i64)).or_insert(f);
                }
            }
        }
        if !crate::switches::on("KIRE_BASES_METHODS_UNNAMED") {
            for (k, f) in derived {
                own.entry(k).or_insert(f);
            }
        }
        let m = Arc::new(own);
        *self.slot_methods.borrow_mut() = Some((key, m.clone()));
        m
    }

    /// The prototype of what is in each slot of each class's vtable: the
    /// class's own function, or, for a class that leaves it to others, a
    /// derived one's.
    fn slot_protos(&self) -> Arc<SlotProtos> {
        let env = self.types.borrow().clone();
        let key = Arc::as_ptr(&env) as usize;
        if let Some((k, m)) = self.slot_protos.borrow().as_ref()
            && *k == key
        {
            return m.clone();
        }
        let full = u64::from(self.ptr);
        let protos = self.protos.borrow();
        let mut vts: Vec<(&u64, &String)> = env.vtables.iter().filter(|(_, v)| v.1 == 0).map(|(a, v)| (a, &v.0)).collect();
        vts.sort_unstable();
        let mut out = SlotProtos::default();
        for (&vt, class) in vts {
            let mut classes = vec![class.clone()];
            while classes.len() < 16
                && let Some(b) = classes.last().and_then(|c| env.base_at_start(c))
            {
                classes.push(b);
            }
            // (Pure virtual functions and an abstract class's destructors
            // have no code there; past the vtable's end is another's
            // offset and type.)
            let mut none = 0;
            for k in 0..512u64 {
                let at = vt + k * full;
                if none == 3 || k > 0 && env.vtables.contains_key(&at) {
                    break;
                }
                let Some(b) = (self.read)(at, full as usize).filter(|b| b.len() == full as usize) else { break };
                let f = super::read_ptr_endian(&b, full, self.is_big_endian());
                let Some(p) = protos.get(&f).filter(|_| (self.is_code)(f)) else {
                    none = if (self.is_code)(f) { 0 } else { none + 1 };
                    continue;
                };
                none = 0;
                if p.params.is_empty() || p.params[0].ty.pointee.is_none() {
                    continue;
                }
                for c in &classes {
                    out.entry((c.clone(), (k * full) as i64))
                        .and_modify(|q| {
                            let same = q.as_ref().is_some_and(|q| {
                                q.variadic == p.variadic
                                    && q.param_parts.iter().map(Vec::len).eq(p.param_parts.iter().map(Vec::len))
                                    && q.params.iter().map(|x| (x.ty.size, x.ty.is_float())).eq(p.params.iter().map(|x| (x.ty.size, x.ty.is_float())))
                                    && q.ret_memory == p.ret_memory
                                    && q.ret_struct == p.ret_struct
                                    && q.ret.size == p.ret.size
                            });
                            if !same {
                                *q = None;
                            }
                        })
                        .or_insert_with(|| {
                            let mut q = Proto {
                                locals: Vec::new(),
                                regs: Vec::new(),
                                ..p.clone()
                            };
                            q.params[0].name = Some("this".into());
                            q.params[0].ty = object(&env, c, self.ptr);
                            Some(q)
                        });
                }
            }
        }
        // Methods nothing in the program implements, from what their classes
        // declare: a struct as other functions are passed or return it.
        let mut parts: HashMap<String, Vec<CType>> = HashMap::default();
        // (And the classes returned through memory whatever their size.)
        let mut memory: HashSet<String> = HashSet::default();
        for p in protos.values() {
            if p.ret_memory {
                memory.insert(plain(&p.ret.text).to_string());
            }
            for (q, r) in p.params.iter().zip(&p.param_parts) {
                if !r.is_empty() && !parts.contains_key(plain(&q.ty.text)) {
                    parts.insert(plain(&q.ty.text).to_string(), r.clone());
                }
            }
            if p.ret_struct && !p.ret_parts.is_empty() && !parts.contains_key(plain(&p.ret.text)) {
                parts.insert(plain(&p.ret.text).to_string(), p.ret_parts.clone());
            }
        }
        for (class, methods) in &env.virtuals {
            for (&k, (_, sig)) in methods {
                let key = (class.clone(), i64::from(k) * full as i64);
                if let Some(p) = (!out.contains_key(&key)).then(|| self.declared(&env, class, sig, &parts, &memory)).flatten() {
                    out.insert(key, Some(p));
                }
            }
        }
        drop(protos);
        let m = Arc::new(out);
        *self.slot_protos.borrow_mut() = Some((key, m.clone()));
        m
    }

    /// The prototype of a method of `class` with the signature `sig`
    /// (`std::string (Catch::StringRef) const`), where how each type is
    /// passed is known: a struct of up to 16 bytes only from `parts` or
    /// `memory` (a class with a destructor goes by its address, which its
    /// size doesn't say).
    fn declared(
        &self,
        env: &TypeEnv,
        class: &str,
        sig: &str,
        parts: &HashMap<String, Vec<CType>>,
        memory: &HashSet<String>,
    ) -> Option<Proto> {
        let (ret, args) = signature(sig)?;
        let mut p = Proto {
            source: "dwarf",
            params: vec![super::proto::ProtoParam {
                ty: object(env, class, self.ptr),
                name: Some("this".into()),
                ..Default::default()
            }],
            param_parts: vec![Vec::new()],
            ..Default::default()
        };
        // (None: not known; empty: as its type says.)
        let how = |t: &CType| -> Option<Vec<CType>> {
            if t.kind != TKind::Aggregate {
                return (t.size > 0 || t.is_void()).then(Vec::new);
            }
            parts.get(plain(&t.text)).cloned()
        };
        p.ret = if ret == "void" { CType::void() } else { env.parse_type(ret, self.abi)? };
        if p.ret.kind == TKind::Aggregate && (p.ret.size > 16 || memory.contains(plain(&p.ret.text))) {
            p.ret_memory = true;
        } else {
            p.ret_parts = how(&p.ret)?;
            p.ret_struct = !p.ret_parts.is_empty();
        }
        for a in args {
            let ty = env.parse_type(a, self.abi)?;
            p.param_parts.push(how(&ty)?);
            p.params.push(super::proto::ProtoParam {
                ty,
                ..Default::default()
            });
        }
        if p.param_parts.iter().all(Vec::is_empty) {
            p.param_parts.clear();
        }
        Some(p)
    }

    /// The prototype of a virtual call, by its slot: found for this function
    /// by `virtual_calls`.
    pub(crate) fn vcall_proto(&self, c: &Callee) -> Option<Proto> {
        let known = self.vcalls.borrow();
        if known.is_empty() {
            return None;
        }
        let p = known.get(&slot_of(c, self.ptr as u8)?.1)?.clone();
        let mut p = match self.conv {
            Some(c) if self.compilable.get() || p.result_place(c).is_some() => p.result_said(c),
            _ => p,
        };
        // (The object isn't called `this` here.)
        for q in p.params.iter_mut().filter(|q| q.name.as_deref() == Some("this")) {
            q.name = None;
        }
        Some(p)
    }
}

/// A pointer to an object of `class`.
fn object(env: &TypeEnv, class: &str, ptr: u32) -> CType {
    super::proto::pointer_to(
        CType {
            text: class.to_string(),
            size: env.records.get(class).map_or(0, |r| r.size),
            kind: TKind::Aggregate,
            pointee: None,
        },
        ptr,
    )
}

/// A type's name without `const`, `class` and `struct`.
fn plain(mut t: &str) -> &str {
    while let Some(r) = ["const ", "class ", "struct "].iter().find_map(|w| t.trim_start().strip_prefix(w)) {
        t = r;
    }
    t.trim()
}

/// A method's signature, `bool (const std::string&, int) const`, in parts.
fn signature(sig: &str) -> Option<(&str, Vec<&str>)> {
    let (mut depth, mut open, mut from) = (0, None, 0);
    let mut args = Vec::new();
    for (i, c) in sig.char_indices() {
        match c {
            '(' if depth == 0 && open.is_none() => {
                (open, from) = (Some(i), i + 1);
                depth = 1;
            }
            '(' | '<' | '[' => depth += 1,
            ',' if depth == 1 && open.is_some() => {
                args.push(sig[from..i].trim());
                from = i + 1;
            }
            ')' if depth == 1 && open.is_some() => {
                args.push(sig[from..i].trim());
                // (Then `const`, `&` or nothing: not a function returned.)
                if sig[i + 1..].contains('(') || args.contains(&"...") {
                    return None;
                }
                args.retain(|a| !a.is_empty() && *a != "void");
                return Some((sig[..open?].trim(), args));
            }
            ')' | '>' | ']' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The prototype a pointer to a function's type gives, where each argument
/// is a number or an address: how a struct is passed its type doesn't say.
/// Change 1084, `KIRE_MEMBER_CALL_TYPES_OFF`.
fn scalar_proto(ctx: &Ctx, env: &TypeEnv, t: &CType) -> Option<Proto> {
    let parse = |d: &str| super::ctypes::parse_prototype(d, ctx.abi, env).ok().map(|x| x.1);
    let mut p = super::proto::pointed_proto(t, ctx.ptr, &parse)?;
    let known = |t: &CType| t.kind != TKind::Aggregate && t.text != "?" && (t.size > 0 || t.is_void());
    if p.variadic || !known(&p.ret) || !p.params.iter().all(|q| known(&q.ty) && !q.ty.is_void()) {
        return None;
    }
    p.source = "pointer";
    Some(p)
}

/// The virtual calls of `f` whose method is known, by slot: only where
/// every call through a pointer read at that offset is of the same method,
/// as a call is asked about without its place.
pub(crate) fn virtual_calls(f: &mut Func, ctx: &Ctx) -> HashMap<i64, Proto> {
    let mut out = HashMap::default();
    if !matches!(f.conv, Conv::SysV | Conv::Win64 | Conv::Aapcs64)
        || crate::switches::on("KIRE_VIRTUAL_PROTOS_OFF")
        || !f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, StmtKind::Call { callee, .. }
                if matches!(callee, Callee::Ptr(Expr::Loc(_)))
                    || slot_of(callee, f.full).is_some_and(|x| !matches!(x.0, Expr::Const(..) | Expr::Global(_))))
        })
    {
        return out;
    }
    let slots = ctx.slot_protos();
    let members = !crate::switches::on("KIRE_MEMBER_CALL_TYPES_OFF");
    if slots.is_empty() && !members {
        return out;
    }
    let env = ctx.types.borrow().clone();
    if env.records.is_empty() {
        return out;
    }
    let full = f.full;
    let eval = |st: &State, e: &Expr| value(&env, st, e, full, 0);
    // What the function is given.
    let mut entry = State::default();
    if let Some(p) = &f.proto {
        let (ints, floats) = super::arg_reg_lists(f.conv);
        for (q, l) in p.params.iter().zip(p.locations(f.conv, &ints, &floats)) {
            if let Some(l @ Loc::Reg(_)) = l
                && let Some(t) = &q.ty.pointee
            {
                entry.insert(l, into((**t).clone(), 0));
            }
        }
    }
    let step = |st: &mut State, k: &StmtKind| match k {
        StmtKind::Assign(l, e) => {
            let v = eval(st, e);
            forget(st, l);
            if let Some(v) = v {
                st.insert(*l, v);
            }
        }
        StmtKind::Call { callee, ret, .. } => {
            let given = ctx.callee_proto(callee).filter(|p| !p.returns_in_memory(f.conv));
            for l in (super::ir::Stmt { kind: k.clone(), addrs: Vec::new() }).defs() {
                forget(st, &l);
            }
            if let (Some(l), Some(p)) = (ret, given)
                && let Some(t) = &p.ret.pointee
            {
                st.insert(*l, into((**t).clone(), 0));
            }
        }
        k => {
            for l in (super::ir::Stmt { kind: k.clone(), addrs: Vec::new() }).defs() {
                forget(st, &l);
            }
        }
    };
    // What holds on every way in, until nothing changes.
    let n = f.blocks.len();
    let mut ins: Vec<Option<State>> = vec![None; n];
    if n == 0 {
        return out;
    }
    ins[0] = Some(entry);
    let mut work = std::collections::VecDeque::from([0usize]);
    let mut left = 20 * n + 200;
    while let Some(b) = work.pop_front() {
        left -= 1;
        if left == 0 {
            return out;
        }
        let Some(mut st) = ins[b].clone() else { continue };
        for s in &f.blocks[b].stmts {
            step(&mut st, &s.kind);
        }
        for &t in &f.blocks[b].succs {
            let changed = match &mut ins[t] {
                None => {
                    ins[t] = Some(st.clone());
                    true
                }
                Some(have) => {
                    let was = have.len();
                    have.retain(|l, v| st.get(l) == Some(v));
                    have.len() != was
                }
            };
            if changed && !work.contains(&t) {
                work.push_back(t);
            }
        }
    }
    let mut found: HashMap<i64, Option<Proto>> = HashMap::default();
    let mut again: Vec<(usize, usize, Loc, i64)> = Vec::new();
    let mut through: Vec<(usize, usize, Proto)> = Vec::new();
    for (bi, (b, st)) in f.blocks.iter().zip(ins).enumerate() {
        let mut st = st.unwrap_or_default();
        for (i, s) in b.stmts.iter().enumerate() {
            // (Through a struct's member, of the type it has: Mbed TLS's
            // `(*info->sign_func)(ctx, md_alg, hash)` passes nine.)
            if let StmtKind::Call { callee: Callee::Ptr(e), .. } = &s.kind {
                let held = if let Expr::Loc(l) = e { st.get(l).cloned() } else { eval(&st, e) };
                if let Some(Held::Function(t)) = held
                    && let Some(p) = scalar_proto(ctx, &env, &t)
                {
                    through.push((bi, i, p));
                }
            }
            let at = match &s.kind {
                StmtKind::Call { callee, .. } => match callee {
                    Callee::Ptr(Expr::Loc(l)) => match st.get(l) {
                        Some(Held::Method(c, k)) => Some((Some(Held::Vtable(c.clone())), *k, true)),
                        // (Of no known class, and once propagated a call
                        // through that slot as the others: they can't be
                        // told apart.)
                        Some(Held::Read(k)) => Some((None, *k, false)),
                        _ => None,
                    },
                    c => slot_of(c, full).map(|(vt, k)| (eval(&st, vt), k, matches!(vt, Expr::Loc(_)))),
                },
                _ => None,
            };
            if let Some((vt, k, kept)) = at {
                let p = match &vt {
                    Some(Held::Vtable(c)) => method(&env, &slots, c, k),
                    _ => None,
                };
                // (The vtable pointer, or the method, read before other
                // things and kept in a register, `rax = o->vptr; o->n = 0;
                // (*(rax + 24))(o)`: read where it is used, `o->f()`.)
                if let (true, Some(p)) = (kept, &p)
                    && let Some(o) = object_in(f.conv, p)
                    && let Some(Held::Into(t, off)) = st.get(&o)
                    && loaded(&env, t, *off, full) == vt
                {
                    again.push((bi, i, o, k));
                }
                found
                    .entry(k)
                    .and_modify(|q| {
                        if *q != p {
                            *q = None;
                        }
                    })
                    .or_insert(p);
            }
            step(&mut st, &s.kind);
        }
    }
    for (b, i, p) in through {
        if let StmtKind::Call { hints, .. } = &mut f.blocks[b].stmts[i].kind {
            hints.through = Some(Arc::new(p));
        }
    }
    out.extend(found.into_iter().filter_map(|(k, p)| Some((k, p?))));
    for (b, i, o, k) in again {
        if out.contains_key(&k)
            && let StmtKind::Call { callee, .. } = &mut f.blocks[b].stmts[i].kind
        {
            let vt = Expr::Load(Box::new(Expr::Loc(o)), full, false);
            let at = if k == 0 { vt } else { Expr::bin(BinOp::Add, vt, Expr::c(k as u64, full), full) };
            *callee = Callee::Ptr(Expr::Load(Box::new(at), full, false));
        }
    }
    out
}

/// For each call through a pointer the function it was compared with on
/// every way there, as GCC does with a virtual method it has a guess for:
/// `if (o->vptr->open == Env::open) ... else o->vptr->open(o)`. What is
/// called is of the same type. Change 1043, `KIRE_COMPARED_CALLEE_OFF`.
pub(crate) fn compared_callees(f: &mut Func, ctx: &Ctx) {
    #[derive(Clone, Copy, PartialEq)]
    enum V {
        Code(u64),
        Compared(u64),
        /// Read at this offset (a method, by its slot).
        Read(i64),
    }
    let read_at = |e: &Expr, full: u8| match e {
        Expr::Load(a, w, false) if *w == full => match &**a {
            Expr::Bin(BinOp::Add, _, k, _) if let Expr::Const(k, kw) = **k => Some(super::ir::sign_extend(k, kw)),
            _ => None,
        },
        _ => None,
    };
    // The function what is read at each offset is compared with (`None`:
    // several): what is called through that slot without a comparison, the
    // last of GCC's row of guesses, is the same method.
    let by_slot: std::cell::RefCell<HashMap<i64, Option<u64>>> = Default::default();
    if !matches!(f.conv, Conv::SysV | Conv::Aapcs64) {
        return;
    }
    let mut any = false;
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        if let StmtKind::Call { callee: Callee::Ptr(e), hints, .. } = &mut s.kind {
            any |= matches!(e, Expr::Loc(_) | Expr::Load(..));
            // (The call's address: difftest's, for the results x8 says
            // where to put.)
            if f.conv == Conv::Aapcs64 && hints.pops_at.is_none() {
                hints.pops_at = s.addrs.first().copied();
            }
        }
    }
    let n = f.blocks.len();
    if !any || n == 0 || crate::switches::on("KIRE_COMPARED_CALLEE_OFF") {
        return;
    }
    let full = f.full;
    // (`adrp x5, page; add x5, x5, #off`; `ldr x5, [x5, #off]` of a GOT
    // slot.)
    let made = |st: &HashMap<Loc, V>, e: &Expr| match e {
        Expr::Loc(l) => match st.get(l) {
            Some(V::Code(g)) => Some(*g),
            _ => None,
        },
        Expr::Global(g) => Some(*g),
        _ => None,
    };
    let address = |st: &HashMap<Loc, V>, e: &Expr| match e {
        Expr::Bin(BinOp::Add, a, k, _) if let Expr::Const(k, w) = **k => {
            Some(made(st, a)?.wrapping_add_signed(super::ir::sign_extend(k, w)))
        }
        e => made(st, e),
    };
    let code = |st: &HashMap<Loc, V>, e: &Expr| match e {
        Expr::Load(a, w, false) if *w == full => super::code_in_slot(ctx, address(st, a)?),
        e => address(st, e),
    };
    let step = |st: &mut HashMap<Loc, V>, s: &super::ir::Stmt| {
        let mut set: Vec<(Loc, V)> = Vec::new();
        if let StmtKind::Assign(l, e) = &s.kind {
            if let Expr::Loc(x) = e
                && let Some(v) = st.get(x)
            {
                set.push((*l, *v));
            } else if let Some(g) = code(st, e) {
                set.push((*l, V::Code(g)));
            } else if let Some(k) = read_at(e, full) {
                set.push((*l, V::Read(k)));
            }
            if let (Loc::Flags, Expr::Flags(super::ir::FlagOp::Sub, a, b, w)) = (l, e)
                && *w == full
            {
                for (x, y) in [(a, b), (b, a)] {
                    // (Or with one that was itself compared with it.)
                    let with = code(st, y).filter(|g| (ctx.is_code)(*g)).or_else(|| match &**y {
                        Expr::Loc(y) => match st.get(y) {
                            Some(V::Compared(g)) => Some(*g),
                            _ => None,
                        },
                        _ => None,
                    });
                    if let Expr::Loc(x) = &**x
                        && let Some(g) = with
                        && !matches!(st.get(x), Some(V::Code(_) | V::Compared(_)))
                    {
                        if let Some(V::Read(k)) = st.get(x) {
                            by_slot
                                .borrow_mut()
                                .entry(*k)
                                .and_modify(|h| *h = h.filter(|h| *h == g))
                                .or_insert(Some(g));
                        }
                        set.push((*x, V::Compared(g)));
                    }
                }
            }
        }
        for l in s.defs() {
            st.remove(&l);
        }
        st.extend(set);
    };
    let mut ins: Vec<Option<HashMap<Loc, V>>> = vec![None; n];
    ins[0] = Some(HashMap::default());
    let mut work = std::collections::VecDeque::from([0usize]);
    let mut left = 20 * n + 200;
    while let Some(b) = work.pop_front() {
        left -= 1;
        if left == 0 {
            return;
        }
        let Some(mut st) = ins[b].clone() else { continue };
        for s in &f.blocks[b].stmts {
            step(&mut st, s);
        }
        for &t in &f.blocks[b].succs {
            let changed = match &mut ins[t] {
                None => {
                    ins[t] = Some(st.clone());
                    true
                }
                Some(have) => {
                    let was = have.len();
                    have.retain(|l, v| st.get(l) == Some(v));
                    have.len() != was
                }
            };
            if changed && !work.contains(&t) {
                work.push_back(t);
            }
        }
    }
    for (b, st) in f.blocks.iter_mut().zip(ins) {
        let mut st = st.unwrap_or_default();
        for s in &mut b.stmts {
            if let StmtKind::Call { callee: Callee::Ptr(e), hints, .. } = &mut s.kind {
                let slot = |k: i64| by_slot.borrow().get(&k).copied().flatten();
                hints.compared = match e {
                    Expr::Loc(l) => match st.get(l) {
                        Some(V::Compared(g)) => Some(*g),
                        Some(V::Read(k)) => slot(*k),
                        _ => None,
                    },
                    e => read_at(e, full).and_then(slot),
                };
            }
            step(&mut st, s);
        }
    }
}

/// The register a method's object is passed in.
fn object_in(conv: Conv, p: &Proto) -> Option<Loc> {
    let p = if p.result_place(conv).is_some() { p.clone().result_said(conv) } else { p.clone() };
    let at = p.params.iter().position(|q| q.name.as_deref() == Some("this"))?;
    let (ints, floats) = super::arg_reg_lists(conv);
    *p.locations(conv, &ints, &floats).get(at)?
}

/// The prototype in slot `k` of `class`'s vtable, or of its base's.
fn method(env: &TypeEnv, slots: &SlotProtos, class: &str, k: i64) -> Option<Proto> {
    let mut c = class.to_string();
    for _ in 0..16 {
        if let Some(p) = slots.get(&(c.clone(), k)) {
            return p.clone();
        }
        c = env.base_at_start(&c)?;
    }
    None
}

/// `l` written: it and what overlaps it no longer known.
fn forget(st: &mut State, l: &Loc) {
    st.remove(l);
    if let Loc::Stack(o, w) = *l {
        st.retain(|x, _| !matches!(*x, Loc::Stack(p, v) if p < o + i64::from(w) && o < p + i64::from(v)));
    }
}

fn value(env: &TypeEnv, st: &State, e: &Expr, full: u8, depth: u32) -> Option<Held> {
    if depth > 8 {
        return None;
    }
    let of = |e: &Expr| value(env, st, e, full, depth + 1);
    match e {
        Expr::Loc(l) => st.get(l).cloned(),
        Expr::Global(g) | Expr::Const(g, 8) => {
            let (s, _, t) = env.global_at(*g)?;
            Some(into(t.clone(), (*g - s) as i64))
        }
        Expr::Bin(BinOp::Add, a, k, _) => {
            let Expr::Const(k, kw) = **k else { return None };
            match of(a)? {
                Held::Into(t, o) => Some(into(t, o + super::ir::sign_extend(k, kw))),
                _ => None,
            }
        }
        Expr::Load(a, w, false) if *w == full => {
            let (at, k) = match &**a {
                Expr::Bin(BinOp::Add, v, k, _) if let Expr::Const(k, kw) = **k => (&**v, super::ir::sign_extend(k, kw)),
                v => (v, 0),
            };
            let known = match of(at) {
                Some(Held::Into(t, o)) => match into(t, o + k) {
                    Held::Into(t, o) => loaded(env, &t, o, full),
                    _ => None,
                },
                Some(Held::Vtable(c)) => Some(Held::Method(c, k)),
                _ => None,
            };
            known.or(Some(Held::Read(k)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        assert_eq!(signature("void ()"), Some(("void", vec![])));
        assert_eq!(
            signature("std::map<int, long> (ns::P, std::pair<int, int>&) const"),
            Some(("std::map<int, long>", vec!["ns::P", "std::pair<int, int>&"]))
        );
        assert_eq!(signature("int (const char*, ...)"), None);
        assert_eq!(plain("const class ns::P"), "ns::P");
    }

    #[test]
    fn a_vtable_pointer_beside_an_empty_base() {
        let mut env = TypeEnv::default();
        let int = super::super::proto::base_type("int", 8);
        let void = super::super::proto::pointer_to(CType::void(), 8);
        let field = |name: &str, offset, ty: &CType| super::super::ctypes::Field {
            name: name.into(),
            offset,
            ty: ty.clone(),
            bits: None,
        };
        let mut add = |name: &str, size, fields| {
            env.records.insert(
                name.into(),
                Record { name: name.into(), size, align: 8, union: false, fields, incomplete: false },
            );
        };
        let agg = |text: &str, size| CType { text: text.into(), size, kind: TKind::Aggregate, pointee: None };
        add("Empty", 1, vec![]);
        add("I", 16, vec![field("base_Empty", 0, &agg("Empty", 1)), field("vptr", 0, &void), field("n", 8, &int)]);
        add("D", 24, vec![field("base_I", 0, &agg("I", 16)), field("p", 16, &super::super::proto::pointer_to(agg("I", 16), 8))]);
        assert_eq!(loaded(&env, &agg("D", 24), 0, 8), Some(Held::Vtable("D".into())));
        assert_eq!(loaded(&env, &agg("D", 24), 16, 8), Some(Held::Into(agg("I", 16), 0)));
        assert_eq!(loaded(&env, &agg("D", 24), 8, 8), None);
    }
}
