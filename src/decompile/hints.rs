//! What a call's arguments and a function's result say of types: formats,
//! prototypes, tables, callbacks.

use super::*;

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
pub(super) fn result_hints(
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
pub(super) fn format_param_types(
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
pub(super) fn format_convs(fmt: &str, ptr: u32) -> Option<Vec<Option<proto::CType>>> {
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
pub(super) fn int_param_width(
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
pub(super) fn own_pointer_result(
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
pub(super) fn reg_pointer(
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
pub(super) fn table_entry(ctx: &Ctx, a: &ir::Expr) -> Option<u64> {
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
pub(super) fn arg_name(p: &print::Printer, own: &[String], a: &ir::Expr) -> Option<analysis::ArgName> {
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
pub(super) fn code_addresses(ctx: &Ctx, a: &ir::Expr) -> Vec<u64> {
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

pub(super) fn read_ptr_endian(b: &[u8], full: u64, big: bool) -> u64 {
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

pub(super) fn code_address(ctx: &Ctx, a: &ir::Expr) -> Option<u64> {
    let g = match a {
        ir::Expr::Global(g) => *g,
        ir::Expr::Const(g, w) if *w >= 4 => *g,
        _ => return None,
    };
    (ctx.is_code)(g).then_some(g)
}

pub(super) fn arg_hint(ctx: &Ctx, p: &print::Printer, a: &ir::Expr) -> Option<ArgHint> {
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
