//! Variables as the debug information and the callers have them: names,
//! types, where they live, and stores of several at once.

use super::*;

/// Give a function the names and types people gave its variables.
pub(super) fn user_vars_into(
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
pub(super) fn class_types_into(ctx: &Ctx, start: u64, f: &mut passes::Func) {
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
pub(super) fn local_place(f: &passes::Func, l: &proto::ProtoLocal) -> Option<i64> {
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
pub(super) fn results_into_slots(ctx: &Ctx, f: &passes::Func) -> Vec<(i64, proto::CType)> {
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
pub(super) fn results_fill_their_slots(ctx: &Ctx, f: &mut passes::Func) {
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
pub(super) fn debug_vars_into(f: &mut passes::Func) {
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
pub(super) fn names_apart_from_types(ctx: &Ctx, f: &mut passes::Func) {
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
pub(super) fn register_vars_into(ctx: &Ctx, f: &mut passes::Func) {
    use ir::{BinOp, CmpOp, Expr, Loc, StmtKind};
    let Some(p) = &f.proto else { return };
    if p.regs.is_empty() || crate::switches::on("KIRE_REGISTER_LOCALS_OFF") {
        return;
    }
    let regs = p.regs.clone();
    let params = p.params.clone();
    let full = f.full;
    // Where the instruction at `a` ends: a value it makes is there then.
    let x86 = !matches!(
        f.conv,
        Conv::Aapcs64 | Conv::Aapcs32 | Conv::O32 | Conv::RiscV32 | Conv::RiscV64
    );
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
pub(super) fn void_param_vars(ctx: &Ctx, f: &mut passes::Func) {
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
pub(super) struct EarlyTypes {
    pub(super) env: std::sync::Arc<ctypes::TypeEnv>,
    pub(super) ptr: u32,
    pub(super) params: Vec<proto::CType>,
    pub(super) vars: HashMap<ir::Loc, proto::CType>,
    /// The stack's structs and arrays, by offset.
    pub(super) slots: std::collections::BTreeMap<i64, proto::CType>,
}

impl EarlyTypes {
    /// `defs`: how often each location is set.
    pub(super) fn new(ctx: &Ctx, f: &passes::Func, defs: &HashMap<ir::Loc, u32>) -> EarlyTypes {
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
pub(super) fn times_set(f: &passes::Func) -> HashMap<ir::Loc, u32> {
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
pub(super) fn whole_stores(ctx: &Ctx, f: &mut passes::Func) {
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
pub(super) fn flag_copies(ctx: &Ctx, f: &mut passes::Func) {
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
