//! The types of parameters and results from how they are used.

use super::*;

/// What the code says about the types of the parameters: a parameter used
/// as an address is a pointer (to `intN_t` or `double` when every access
/// through it is one such element, else `void`); one passed where a
/// prototype expects a pointer (`strlen(a1)`) has that type. `callee`:
/// the type a callee expects for argument k. Run after `propagate`.
pub fn infer_param_types(
    f: &Func,
    callee: &dyn Fn(&Callee, usize) -> Option<crate::decompile::proto::CType>,
    returns: &dyn Fn(&Callee) -> Vec<u8>,
) -> Vec<Option<crate::decompile::proto::CType>> {
    use crate::decompile::proto::{CType, TKind};
    let n = f.params.len();
    // Accesses through each parameter: (width, float, step) where step is
    // the constant offset or the index scale.
    let mut access: Vec<Vec<(u8, bool, i64)>> = vec![Vec::new(); n];
    let mut passed: Vec<Option<CType>> = vec![None; n];
    // Parameters whose member's address is passed on (see below).
    let mut members: Vec<bool> = vec![false; n];
    // Parameters what is read through is itself used as a pointer
    // (`CRYPTO_free(*a1)`, `**a1`): they point at pointers.
    let mut to_ptrs: Vec<bool> = vec![false; n];
    // A register that holds a parameter and is only ever stepped from its
    // own value (a pointer walking an array) is that parameter.
    let mut walking: HashMap<u8, usize> = HashMap::default();
    for (i, (l, _)) in f.params.iter().enumerate() {
        let Loc::Reg(r) = l else { continue };
        let reg = Expr::reg(*r);
        let ok = f
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .all(|s| match &s.kind {
                StmtKind::Assign(Loc::Reg(x), e) if x == r => {
                    matches!(e, Expr::Param(p, _) if *p == i as u32) || e.walk_any(&reg)
                }
                StmtKind::Asm { writes, .. } => !writes.contains(l),
                StmtKind::Call { clobbers, ret, .. } => {
                    !clobbers.contains(l) && ret.as_ref() != Some(l)
                }
                _ => true,
            });
        if ok {
            walking.insert(*r, i);
        }
    }
    // So is another register that only ever holds that parameter: copied
    // from it (`result = a1; ... result++`), stepped from its own value,
    // or chosen between it and a local buffer or a null (`end = a2 == 0 ?
    // buf : a2`).
    let mut held: HashMap<u8, Option<usize>> = HashMap::default();
    let mut lost: HashSet<u8> = HashSet::default();
    let mut copies: Vec<(u8, u8)> = Vec::new();
    let null = |x: &Expr| match x {
        Expr::Const(0, _) => true,
        Expr::Zext(z, ..) => matches!(**z, Expr::Const(0, _)),
        _ => false,
    };
    let one_param = |e: &Expr| -> Option<usize> {
        // (The other choice a local buffer, a null, or a constant or a
        // global: `fmt = a1 == 0 ? "default" : a1`. The type still comes
        // only from how the value is used.)
        let other = |x: &Expr| {
            matches!(x, Expr::StackAddr(_) | Expr::Const(..) | Expr::Global(_)) || null(x)
        };
        match e {
            Expr::Param(p, w) if *w == f.full => Some(*p as usize),
            Expr::Select(_, a, b) => match (&**a, &**b) {
                (Expr::Param(p, w), x) | (x, Expr::Param(p, w)) if *w == f.full && other(x) => {
                    Some(*p as usize)
                }
                _ => None,
            },
            _ => None,
        }
    };
    // A register only ever given values worked out from another (`next =
    // *(p + 216)`, then `p = next`: walking a list): copied back, the other
    // is stepped from its own value.
    let mut assigned: HashMap<u8, Vec<&Expr>> = HashMap::default();
    let mut set_otherwise: HashSet<u8> = HashSet::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Reg(r), e) => assigned.entry(*r).or_default().push(e),
            _ => {
                for d in st.defs() {
                    if let Loc::Reg(r) = d {
                        set_otherwise.insert(r);
                    }
                }
            }
        }
    }
    let steps = |x: u8, r: u8| {
        !set_otherwise.contains(&x)
            && assigned
                .get(&x)
                .is_some_and(|es| es.iter().all(|e| e.walk_any(&Expr::reg(r))))
    };
    // What each register holds since it was last set, in a block and on
    // into a block only it leads to (a copy right after a call, past the
    // test of its result: `rbp = rax`, whatever rax holds later).
    let mut at_end: Vec<Option<HashMap<u8, Option<usize>>>> = vec![None; f.blocks.len()];
    // And the registers each one's value was worked out from (`next = *(p
    // + 216)`: p), the same way.
    type From = HashMap<u8, Vec<u8>>;
    let mut from_at_end: Vec<Option<From>> = vec![None; f.blocks.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut cur: HashMap<u8, Option<usize>> = match b.preds[..] {
            [p] if p < bi => at_end[p].clone().unwrap_or_default(),
            _ => HashMap::default(),
        };
        let mut from: From = match b.preds[..] {
            [p] if p < bi => from_at_end[p].clone().unwrap_or_default(),
            _ => HashMap::default(),
        };
        for st in &b.stmts {
            let stepped =
                |x: &u8, r: &u8| steps(*x, *r) || from.get(x).is_some_and(|v| v.contains(r));
            let is_step = matches!(&st.kind, StmtKind::Assign(Loc::Reg(r), Expr::Loc(Loc::Reg(x))) if stepped(x, r));
            match &st.kind {
                // A callee's result that is a parameter passed to it, as it came
                // (`rbp = ossl_lib_ctx_get_concrete(a1)`): reading through the
                // result reads through the parameter (when the callee returns
                // something else, such as a default, that is a pointer too).
                StmtKind::Call {
                    ret: Some(Loc::Reg(r)),
                    callee: c,
                    args,
                    ..
                } => {
                    let back = returns(c);
                    let given: Vec<usize> = back
                        .iter()
                        .filter_map(|&k| match args.get(k as usize)? {
                            Expr::Param(p, w) if *w == f.full => Some(*p as usize),
                            _ => None,
                        })
                        .collect();
                    match given[..] {
                        [p] if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                        }
                    }
                    for d in st.defs() {
                        if let Loc::Reg(x) = d {
                            if x != *r {
                                lost.insert(x);
                            }
                            cur.insert(x, None);
                        }
                    }
                    if let [p] = given[..] {
                        cur.insert(*r, Some(p));
                    }
                }
                // A copy of a step of itself (`p = next`, `next = *(p +
                // 216)`): still what it held.
                StmtKind::Assign(Loc::Reg(_), Expr::Loc(Loc::Reg(_))) if is_step => {}
                // A copy of a register set earlier in the block: what it held
                // then.
                StmtKind::Assign(Loc::Reg(r), Expr::Loc(Loc::Reg(x))) if cur.contains_key(x) => {
                    match cur[x] {
                        Some(p) if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                            cur.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                            cur.insert(*r, None);
                        }
                    }
                }
                StmtKind::Assign(Loc::Reg(r), e) => {
                    if e.walk_any(&Expr::reg(*r)) {
                        // (Stepped from its own value.)
                        continue;
                    }
                    if null(e) {
                        continue;
                    }
                    // A copy of another register: whatever that one holds.
                    if let Expr::Loc(Loc::Reg(x)) = e {
                        copies.push((*r, *x));
                        continue;
                    }
                    match one_param(e) {
                        Some(p) if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                        }
                    }
                }
                _ => {
                    for d in st.defs() {
                        if let Loc::Reg(r) = d {
                            lost.insert(r);
                            cur.insert(r, None);
                        }
                    }
                }
            }
            // (Any other register it sets: not what it was.)
            if !matches!(st.kind, StmtKind::Call { .. }) {
                for d in st.defs() {
                    if let Loc::Reg(x) = d
                        && !held
                            .get(&x)
                            .is_some_and(|h| h.is_some() && !lost.contains(&x))
                    {
                        cur.insert(x, None);
                    }
                }
            }
            // (What each register set here was worked out from.)
            for d in st.defs() {
                if let Loc::Reg(x) = d {
                    from.remove(&x);
                }
            }
            if let StmtKind::Assign(Loc::Reg(x), e) = &st.kind {
                let mut regs: Vec<u8> = Vec::new();
                e.walk(&mut |y| {
                    if let Expr::Loc(Loc::Reg(y)) = y
                        && y != x
                    {
                        regs.push(*y);
                    }
                });
                // (A copy carries what its source came from.)
                if let Expr::Loc(Loc::Reg(y)) = e
                    && let Some(v) = from.get(y).cloned()
                {
                    regs.extend(v);
                }
                if !regs.is_empty() {
                    from.insert(*x, regs);
                }
            }
        }
        at_end[bi] = Some(cur);
        from_at_end[bi] = Some(from);
    }
    copies.retain(|&(r, x)| !steps(x, r));
    // (Copies of copies: a few rounds.)
    for _ in 0..4 {
        for &(r, x) in &copies {
            let from = if lost.contains(&x) {
                None
            } else {
                held.get(&x).copied().flatten()
            };
            match from {
                Some(p) if held.get(&r).is_none_or(|h| *h == Some(p)) => {
                    held.insert(r, Some(p));
                }
                _ if held.contains_key(&x) || lost.contains(&x) => {
                    lost.insert(r);
                }
                // (Not known yet: perhaps next round.)
                _ => {}
            }
        }
    }
    for &(r, x) in &copies {
        if !held.contains_key(&x) {
            lost.insert(r);
        }
    }
    for (r, p) in held {
        if let Some(p) = p
            && !lost.contains(&r)
            && p < n
        {
            walking.entry(r).or_insert(p);
        }
    }
    // A stack slot only ever given a parameter (unoptimized code keeps
    // them there) is that parameter too.
    let mut slot_copies: HashMap<i64, Option<usize>> = HashMap::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(o, w), e) => {
                // Stepped from its own value: still the same pointer.
                if e.walk_any(&Expr::Loc(Loc::Stack(*o, *w))) {
                    continue;
                }
                let v = match e {
                    Expr::Param(i, pw) if pw == w => Some(*i as usize),
                    _ => None,
                };
                let e = slot_copies.entry(*o).or_insert(v);
                if *e != v {
                    *e = None;
                }
            }
            StmtKind::Store(Expr::StackAddr(o), ..) => {
                slot_copies.insert(*o, None);
            }
            _ => {}
        }
    }
    // Parameters whose slot's address is taken stay in memory (`&heap`
    // passed on): read from it, they are the parameter.
    let mut in_memory: HashMap<i64, usize> = f
        .params
        .iter()
        .enumerate()
        .filter_map(|(i, (l, w))| match l {
            Loc::Stack(o, _) if *w == f.full && f.escaped.contains(o) => Some((*o, i)),
            _ => None,
        })
        .collect();
    // So is a slot kept in memory (above one whose address is taken) that
    // is written once, with a whole parameter, and whose own address isn't
    // taken: `var_580 = argv; ... getopt_long(argc, var_580, ...)`.
    let mut memory_copies: HashMap<i64, Option<usize>> = HashMap::default();
    let mut writes: Vec<(i64, u8)> = Vec::new();
    // (A register's value from before the entry, stored there first, is
    // no write of the code's: clang's `push rax` keeping the stack aligned,
    // whose slot then holds `a1`.)
    let mut set: Vec<Loc> = Vec::new();
    let mut called = false;
    for (bi, st) in f
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(bi, b)| b.stmts.iter().map(move |st| (bi, st)))
    {
        if bi == 0 {
            match &st.kind {
                StmtKind::Assign(l, _) => set.push(*l),
                StmtKind::Call { .. } => called = true,
                _ => {}
            }
        }
        if let StmtKind::Store(Expr::StackAddr(_), Expr::Loc(l @ Loc::Reg(_)), _) = &st.kind
            && bi == 0
            && !called
            && !set.contains(l)
            && !f.params.iter().any(|(pl, _)| pl == l)
        {
            continue;
        }
        if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind {
            writes.push((*o, *w));
            let p = match v {
                Expr::Param(i, pw) if *pw == f.full && *w == f.full => Some(*i as usize),
                _ => None,
            };
            memory_copies
                .entry(*o)
                .and_modify(|e| *e = None)
                .or_insert(p);
        }
    }
    // (Escaped or not: a copy whose address is passed on, `var_10 = a1;
    // f(&var_10)`.)
    let held_in: HashMap<i64, usize> = memory_copies
        .iter()
        .filter_map(|(o, p)| Some((*o, (*p)?)))
        .collect();
    for (o, p) in memory_copies {
        let Some(i) = p else { continue };
        let alone = writes
            .iter()
            .all(|&(o2, w2)| o2 == o || o2 + w2 as i64 <= o || o + f.full as i64 <= o2);
        if alone && !f.escaped.contains(&o) {
            in_memory.entry(o).or_insert(i);
        }
    }
    // A register set once to a parameter plus an index (`r14 = (uint64_t)
    // (y * stride) + a8`, the scaled or widened value the index, the
    // parameter the base): read through, the parameter is a pointer.
    let mut derived: HashMap<u8, usize> = HashMap::default();
    if !crate::switches::on("KIRE_DERIVED_PARAM_OFF") {
        let mut defs: HashMap<u8, usize> = HashMap::default();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            for d in st.defs() {
                if let Loc::Reg(r) = d {
                    *defs.entry(r).or_default() += 1;
                }
            }
        }
        let index_like = |x: &Expr| {
            matches!(
                x,
                Expr::Bin(BinOp::Mul | BinOp::Shl, _, _, 8)
                    | Expr::Zext(_, 4, 8)
                    | Expr::Sext(_, 4, 8)
            )
        };
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(Loc::Reg(r), Expr::Bin(BinOp::Add, a, b, 8)) = &st.kind
                && defs.get(r) == Some(&1)
                && !walking.contains_key(r)
            {
                let i = match (&**a, &**b) {
                    (Expr::Param(i, 8), x) | (x, Expr::Param(i, 8))
                        if index_like(x) && !x.walk_any_param() =>
                    {
                        *i as usize
                    }
                    _ => continue,
                };
                derived.insert(*r, i);
            }
        }
    }
    // A global given a parameter and read through here (`argv = a2;
    // opt_progname(*argv)`): reading through it reads through the
    // parameter. Only globals given that one parameter here.
    let mut globals: HashMap<u64, Option<usize>> = HashMap::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Store(Expr::Global(g), v, w) = &st.kind {
            let p = match v {
                Expr::Param(i, pw) if *pw == f.full && *w == f.full => Some(*i as usize),
                _ => None,
            };
            globals.entry(*g).and_modify(|e| *e = None).or_insert(p);
        }
    }
    let param_index = |e: &Expr| -> Option<usize> {
        match e {
            Expr::Param(i, _) => Some(*i as usize),
            Expr::Load(a, w, false) if *w == f.full && matches!(**a, Expr::Global(_)) => {
                let Expr::Global(g) = **a else { return None };
                globals.get(&g).copied().flatten()
            }
            Expr::Loc(Loc::Reg(r)) => walking.get(r).or_else(|| derived.get(r)).copied(),
            Expr::Loc(Loc::Stack(o, w)) if *w == f.full => slot_copies.get(o).copied().flatten(),
            Expr::Load(a, w, false) if *w == f.full => match **a {
                Expr::StackAddr(o) => in_memory.get(&o).copied(),
                _ => None,
            },
            _ => None,
        }
    };
    let param_of = |e: &Expr| -> Option<usize> {
        match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => param_index(x),
            e => param_index(e),
        }
    };
    let base_of = |a: &Expr| -> Option<(usize, i64)> {
        match a {
            Expr::Param(..) | Expr::Loc(_) | Expr::Load(..) => Some((param_index(a)?, 0)),
            // (The index first, the base after: `idx * 4 + a2`.)
            Expr::Bin(BinOp::Add, x, b, 8)
                if matches!(**b, Expr::Param(_, 8))
                    && matches!(
                        **x,
                        Expr::Bin(BinOp::Mul | BinOp::Shl, _, _, 8)
                            | Expr::Zext(_, 4, 8)
                            | Expr::Sext(_, 4, 8)
                    )
                    && !x.walk_any_param()
                    && !crate::switches::on("KIRE_DERIVED_PARAM_OFF") =>
            {
                Some((param_index(b)?, 0))
            }
            Expr::Bin(BinOp::Add, b, rest, _) => {
                let i = param_index(b)?;
                let step = match &**rest {
                    Expr::Const(v, w) => sign_extend(*v, *w),
                    Expr::Bin(BinOp::Mul, _, k, _) => match **k {
                        Expr::Const(k, _) => k as i64,
                        _ => 1,
                    },
                    Expr::Bin(BinOp::Shl, _, k, _) => match **k {
                        Expr::Const(k, _) if k < 6 => 1 << k,
                        _ => 1,
                    },
                    // A byte offset in a register (a pointer walking by
                    // whole elements): says nothing.
                    _ => 0,
                };
                Some((i, step))
            }
            _ => None,
        }
    };
    // Registers stepped from their own value (a pointer walking an array).
    let stepped: HashSet<u8> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|st| match &st.kind {
            StmtKind::Assign(Loc::Reg(r), e) if e.walk_any(&Expr::reg(*r)) => Some(*r),
            _ => None,
        })
        .collect();
    // Whether every access through a parameter is at a fixed offset from
    // it (not an index, not through a pointer stepped along), and the
    // furthest: a record's fields rather than an array's elements.
    let fixed = |a: &Expr| -> Option<i64> {
        let base = |b: &Expr| !matches!(b, Expr::Loc(Loc::Reg(r)) if stepped.contains(r));
        match a {
            Expr::Bin(BinOp::Add, b, o, _) => match **o {
                Expr::Const(v, w) if base(b) => Some(sign_extend(v, w)),
                _ => None,
            },
            a if base(a) => Some(0),
            _ => None,
        }
    };
    let mut furthest: Vec<Option<i64>> = vec![Some(0); n];
    let note = |a: &Expr,
                w: u8,
                fl: bool,
                access: &mut Vec<Vec<(u8, bool, i64)>>,
                furthest: &mut Vec<Option<i64>>| {
        if let Some((i, step)) = base_of(a)
            && i < n
        {
            access[i].push((w, fl, step));
            furthest[i] = match (furthest[i], fixed(a)) {
                (Some(m), Some(o)) => Some(m.max(o)),
                _ => None,
            };
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Store(a, v, w) = &s.kind {
                note(a, *w, v.is_float(), &mut access, &mut furthest);
            }
            if let StmtKind::Call {
                callee: c, args, ..
            } = &s.kind
            {
                // Called through: a pointer to a function.
                if let Callee::Ptr(pe) = c
                    && let Some(i) = param_index(pe)
                    && i < n
                    && passed[i].is_none()
                    && !crate::switches::on("KIRE_CALLED_PARAM_OFF")
                {
                    passed[i] = Some(CType {
                        text: "int64_t (*)()".into(),
                        size: f.full as u32,
                        kind: TKind::Pointer,
                        pointee: None,
                    });
                }
                // An atomic update (`__atomic_fetch_add(a1 + 192, 1, 5)`, a
                // reference count): its first argument is an address it reads
                // and writes, as wide as the value.
                if let Callee::Named(name) = c
                    && (name.starts_with("__atomic_") || name.starts_with("__sync_"))
                    && let [a, v, ..] = &args[..]
                {
                    note(a, v.width(), false, &mut access, &mut furthest);
                }
                for (k, a) in args.iter().enumerate() {
                    if let Some(i) = param_of(a)
                        && i < n
                        && passed[i].is_none()
                        && let Some(t) = callee(c, k).filter(|t| t.kind == TKind::Pointer)
                    {
                        passed[i] = Some(t);
                    }
                    if let Some(t) = callee(c, k).filter(|t| t.kind == TKind::Pointer) {
                        // What it points at passed as a pointer.
                        if let Expr::Load(x, w, false) = a
                            && *w == f.full
                            && let Some((i, 0)) = base_of(x)
                            && i < n
                        {
                            to_ptrs[i] = true;
                        }
                        // The address of a slot holding it passed as a `T*`:
                        // it is a `T` (`ASN1_item_free(a1, it)` passing
                        // `&var_10` on as an `ASN1_VALUE**`).
                        if let Expr::StackAddr(o) = a
                            && let Some(&i) = held_in.get(o)
                            && i < n
                            && passed[i].is_none()
                            && let Some(p) =
                                t.pointee.as_deref().filter(|p| p.kind == TKind::Pointer)
                        {
                            passed[i] = Some(p.clone());
                        }
                    }
                    // A member's address passed where a pointer is expected
                    // (`X509V3_add1_i2d(a1 + 8, ...)`): the parameter points
                    // at something with that member (of a type not known).
                    if let Expr::Bin(BinOp::Add, b, o, _) = a
                        && let Expr::Const(off, _) = **o
                        && off > 0
                        && off < 1 << 16
                        && let Some(i) = param_index(b)
                        && i < n
                        && callee(c, k).is_some_and(|t| t.kind == TKind::Pointer)
                    {
                        members[i] = true;
                    }
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Load(a, w, fl) => {
                        note(a, *w, *fl, &mut access, &mut furthest);
                        if let Some((Expr::Load(inner, iw, false), _)) = match &**a {
                            Expr::Load(..) => Some((&**a, 0)),
                            Expr::Bin(BinOp::Add, b, o, _) if matches!(**o, Expr::Const(..)) => {
                                Some((&**b, 0))
                            }
                            _ => None,
                        } && *iw == f.full
                            && let Some((i, 0)) = base_of(inner)
                            && i < n
                        {
                            to_ptrs[i] = true;
                        }
                    }
                    // (AArch64's atomics are expressions.)
                    Expr::Call(c, args) => {
                        if let Callee::Named(name) = &**c
                            && (name.starts_with("__atomic_") || name.starts_with("__sync_"))
                            && let [a, v, ..] = &args[..]
                        {
                            note(a, v.width(), false, &mut access, &mut furthest);
                        }
                    }
                    _ => {}
                });
            }
        }
    }
    let ptr = f.full as u32;
    (0..n)
        .map(|i| {
            if f.params[i].1 < f.full
                || matches!(f.params[i].0, Loc::Reg(r) if crate::decompile::simplify::is_vec(r))
            {
                return None;
            }
            if let Some(t) = passed[i].clone() {
                // (A callee's `int64_t*`, found as here from its reads, is a
                // `void**` where what is read is used as a pointer.)
                let word = t.pointee.as_deref().is_some_and(|p| {
                    matches!(p.kind, TKind::Int | TKind::Uint)
                        && p.size == f.full as u32
                        && p.text.starts_with("int")
                });
                if word && to_ptrs[i] {
                    return Some(void_ptr_ptr(ptr));
                }
                return Some(t);
            }
            let mut acc: Vec<(u8, bool, i64)> = access[i].clone();
            if acc.is_empty() {
                return members[i].then(|| CType {
                    text: "void*".into(),
                    size: ptr,
                    kind: TKind::Pointer,
                    pointee: None,
                });
            }
            // A vectorized loop reads 16 bytes at a time what the rest of
            // the code reads one element at a time: the elements say.
            if acc.iter().any(|a| a.0 <= 8) {
                acc.retain(|a| a.0 <= 8);
            }
            // The most common access; wider ones of the same kind (two
            // floats at a time) go with it.
            let mut counts: BTreeMap<(u8, bool), usize> = BTreeMap::new();
            for a in &acc {
                *counts.entry((a.0, a.1)).or_default() += 1;
            }
            let ((w, fl), most) = counts
                .iter()
                .max_by_key(|(k, c)| (**c, std::cmp::Reverse(k.0)))
                .map(|(k, c)| (*k, *c))
                .unwrap_or(((acc[0].0, acc[0].1), 1));
            // (Read only at fixed offsets, reaching 16 bytes in: a record's
            // fields, `a1[72] & 2` a flag's byte rather than a string's
            // 73rd character. A plain pointer, which struct recovery may
            // make that record.)
            //
            // (And bytes read only at fixed offsets, none at the start,
            // one 4 or more in: a record's byte fields, Lua's `L->status`
            // as `a1[6]`, not a string read at its 7th character; a
            // string is read at its start or along. Since change 525,
            // `KIRE_BYTE_FIELDS_AS_CHARS`: a `char*`, which made Lua's
            // `lua_State*` one in 60 functions, passed up to callers.)
            let byte_fields = !crate::switches::on("KIRE_BYTE_FIELDS_AS_CHARS")
                && furthest[i].is_some_and(|m| m >= 4)
                && acc.iter().all(|a| a.0 == 1 && !a.1 && a.2 != 0);
            let record = furthest[i].is_some_and(|m| m >= 16) || byte_fields;
            let uniform = !record
                && w <= 8
                && most * 3 >= acc.len() * 2
                && acc.iter().all(|&(x, xf, step)| {
                    x % w == 0 && (xf == fl || x > w) && step % w as i64 == 0
                });
            let pointee = if uniform {
                let text = match (fl, w) {
                    (true, 4) => "float".to_string(),
                    (true, _) => "double".to_string(),
                    (false, 1) => "char".to_string(),
                    (false, w) if w == f.full && to_ptrs[i] => "void*".to_string(),
                    (false, w) => format!("int{}_t", w as u32 * 8),
                };
                let kind = match () {
                    _ if fl => TKind::Float,
                    _ if text == "void*" => TKind::Pointer,
                    _ => TKind::Int,
                };
                Some(Box::new(CType {
                    text,
                    size: w as u32,
                    kind,
                    pointee: None,
                }))
            } else {
                None
            };
            Some(CType {
                text: match &pointee {
                    Some(p) => format!("{}*", p.text),
                    None => "void*".into(),
                },
                size: ptr,
                kind: TKind::Pointer,
                pointee,
            })
        })
        .collect()
}

/// `void**`, as `infer_param_types` writes it.
pub(super) fn void_ptr_ptr(ptr: u32) -> crate::decompile::proto::CType {
    use crate::decompile::proto::{CType, TKind};
    CType {
        text: "void**".into(),
        size: ptr,
        kind: TKind::Pointer,
        pointee: Some(Box::new(CType {
            text: "void*".into(),
            size: ptr,
            kind: TKind::Pointer,
            pointee: None,
        })),
    }
}

/// The type of what the function returns, when every return gives back
/// one typed parameter (or 0, a null pointer): `char *strchr(char *s, ...)`.
pub fn infer_ret_type(
    f: &Func,
    types: &[Option<crate::decompile::proto::CType>],
) -> Option<crate::decompile::proto::CType> {
    let (rl, _) = f.returns?;
    let mut found: Option<usize> = None;
    for b in &f.blocks {
        for s in &b.stmts {
            let StmtKind::Return(Some(e)) = &s.kind else {
                continue;
            };
            let i =
                match e {
                    Expr::Const(0, _) => continue,
                    Expr::Zext(z, ..) if matches!(**z, Expr::Const(0, _)) => continue,
                    Expr::Param(i, _) => *i as usize,
                    Expr::Loc(l) if *l == rl => return None,
                    // (A parameter's register, still holding what came in or
                    // that stepped (`p++`): not given a value of something else;
                    // OpenSSL's `CRYPTO_strndup` returns its copy in rcx, the
                    // fourth parameter's register, long after.)
                    Expr::Loc(Loc::Reg(r))
                        if crate::switches::on("KIRE_RET_PTR_COPIES_OFF")
                            || !f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                                match &st.kind {
                                    StmtKind::Assign(Loc::Reg(d), e) if d == r => {
                                        e.count_loc(Loc::Reg(*r)) == 0
                                    }
                                    StmtKind::Call {
                                        ret: Some(Loc::Reg(d)),
                                        ..
                                    } => d == r,
                                    _ => false,
                                }
                            }) =>
                    {
                        f.params.iter().position(|(p, _)| *p == Loc::Reg(*r))?
                    }
                    _ => return None,
                };
            if found.is_some_and(|x| x != i) {
                return None;
            }
            found = Some(i);
        }
    }
    types.get(found?)?.clone()
}
