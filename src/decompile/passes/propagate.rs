//! Values put where they are used, flags into comparisons, and what is never
//! read left out.

use super::*;

/// Liveness: the locations live at the start and end of each block.
pub fn liveness(f: &Func) -> (Vec<HashSet<Loc>>, Vec<HashSet<Loc>>) {
    let n = f.blocks.len();
    let mut live_in = vec![HashSet::default(); n];
    let mut live_out = vec![HashSet::default(); n];
    // Per block: uses before defs, and defs.
    let mut gen_ = vec![HashSet::default(); n];
    let mut kill = vec![HashSet::default(); n];
    for (i, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            for u in stmt_uses(f, s) {
                if !kill[i].contains(&u) {
                    gen_[i].insert(u);
                }
            }
            for d in s.defs() {
                kill[i].insert(d);
            }
        }
    }
    // Every block, those nothing reaches (landing pads) too.
    let mut order: Vec<usize> = f.rpo().into_iter().rev().collect();
    let mut seen = vec![false; n];
    for &i in &order {
        seen[i] = true;
    }
    order.extend((0..n).filter(|&i| !seen[i]));
    // A call in a protected range may continue at its landing pad.
    let pads = f.pad_edges();
    let given = |l: &Loc| given_to_pad(f.conv, l);
    let mut changed = true;
    while changed {
        changed = false;
        for &i in &order {
            let mut out: HashSet<Loc> = HashSet::default();
            for &s in &f.blocks[i].succs {
                out.extend(live_in[s].iter().copied());
            }
            // An exception arrives at a landing pad with its own values in
            // the exception registers.
            for &s in pads.get(&i).into_iter().flatten() {
                out.extend(live_in[s].iter().copied().filter(|l| !given(l)));
            }
            let mut inn: HashSet<Loc> = gen_[i].clone();
            for l in &out {
                if !kill[i].contains(l) {
                    inn.insert(*l);
                }
            }
            if inn != live_in[i] || out != live_out[i] {
                live_in[i] = inn;
                live_out[i] = out;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

/// A partial write whose kept bits nothing reads (`sete cl; ...; test cl,
/// cl`, the rest of rcx never read): the byte alone (`rcx = (uint8_t)(c ==
/// ' ')`, not `rcx = rcx & ~0xff | ...`), so the register isn't read
/// before it is written, and isn't taken for a parameter.
pub fn dead_kept_bits(f: &mut Func) {
    dead_kept_bits_with(f, false);
}

/// `dead_kept_bits` once what the function returns is decided (`decided`):
/// none (a `void` function), or as wide as it is (a byte returned reads no
/// more of the register). Change 530, `KIRE_KEPT_BITS_DECIDED_OFF`.
pub fn dead_kept_bits_decided(f: &mut Func) {
    if !crate::switches::on("KIRE_KEPT_BITS_DECIDED_OFF") {
        dead_kept_bits_with(f, true);
    }
}

pub(super) fn dead_kept_bits_with(f: &mut Func, decided: bool) {
    if crate::switches::on("KIRE_DEAD_KEPT_BITS_OFF") {
        return;
    }
    // `r = r & ~m | zext(v)`: (block, statement, register, width).
    let mut found: Vec<(usize, usize, Loc, u8)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, st) in b.stmts.iter().enumerate() {
            if let Some((l, w)) = partial_write(st, f.conv == Conv::Cdecl32) {
                found.push((bi, si, l, w));
            }
        }
    }
    let returned: Vec<Loc> = match f.returns {
        // (A byte returned: the byte written is all of it.)
        Some(r) if decided => std::iter::once(r)
            .chain(f.returns2)
            .filter(|&(l, rw)| found.iter().any(|x| x.2 == l && x.3 < rw))
            .map(|r| r.0)
            .collect(),
        Some(r) => std::iter::once(r.0)
            .chain(f.returns2.map(|r| r.0))
            .collect(),
        None if decided => Vec::new(),
        None => std::iter::once(Loc::Reg(f.ret_regs.0))
            .chain(f.ret_regs.1.map(Loc::Reg))
            .collect(),
    };
    // (A register the function returns: its kept bits read where a path
    // reaches the return without writing it again, not wherever it is
    // written, since change 529: eax on 32-bit x86, `mov al, [esi+8]`
    // then `and al, 15`, was `eax = eax & 0xffffff00 | ...` 500 times in
    // Lua x86's readable view. `KIRE_KEPT_BITS_RETURNED`: anywhere.)
    let anywhere = crate::switches::on("KIRE_KEPT_BITS_RETURNED");
    for (bi, si, l, w) in found {
        let ret = returned.contains(&l);
        if (ret && anywhere) || !kept_bits_dead(f, bi, si, l, w, ret) {
            continue;
        }
        if let StmtKind::Assign(_, Expr::Bin(BinOp::Or, _, v, _)) = &mut f.blocks[bi].stmts[si].kind
        {
            let v = std::mem::replace(&mut **v, Expr::c(0, 1));
            f.blocks[bi].stmts[si].kind = StmtKind::Assign(l, v);
        } else if let StmtKind::Assign(_, Expr::Bin(BinOp::And, _, _, w)) = f.blocks[bi].stmts[si].kind {
            // (`xor al, al`.)
            f.blocks[bi].stmts[si].kind = StmtKind::Assign(l, Expr::c(0, w));
        }
    }
}

/// `r = r & ~m | zext(v, w)` or `r = r & ~m | k` (an 8- or 16-bit write
/// keeping the rest). (`bits32`: 32-bit code, whose registers' masks are 32
/// bits wide.)
pub(super) fn partial_write(st: &Stmt, bits32: bool) -> Option<(Loc, u8)> {
    // (`xor al, al`: `r = r & ~0xff`, 0 where nothing reads the rest, as
    // in SDL3's `return false`s, `return rax & -256` 1,114 times in its
    // stripped x64 build. Change 1062, `KIRE_BYTE_CLEARED_KEPT`.)
    if let StmtKind::Assign(l @ Loc::Reg(_), Expr::Bin(BinOp::And, r, m, 8)) = &st.kind
        && **r == Expr::Loc(*l)
        && matches!(**m, Expr::Const(m, _) if m == !0xff)
        && !crate::switches::on("KIRE_BYTE_CLEARED_KEPT")
    {
        return Some((*l, 1));
    }
    let StmtKind::Assign(l @ Loc::Reg(_), Expr::Bin(BinOp::Or, k, v, _)) = &st.kind else {
        return None;
    };
    let Expr::Bin(BinOp::And, r, m, _) = &**k else {
        return None;
    };
    let (Expr::Loc(r), Expr::Const(m, mw)) = (&**r, &**m) else {
        return None;
    };
    // (The mask at the register's width: 0xffffff00 for a 32-bit one.)
    let all = if *mw >= 8 || !bits32 || crate::switches::on("KIRE_KEPT_BITS32_OFF") {
        u64::MAX
    } else {
        (1u64 << (8 * *mw as u32)) - 1
    };
    let w = match &**v {
        Expr::Zext(_, w, _) if matches!(w, 1 | 2) => *w,
        Expr::Const(c, _) => {
            if *m & all == !0xffu64 & all && *c <= 0xff {
                1
            } else if *m & all == !0xffffu64 & all && *c <= 0xffff {
                2
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if r != l || *m & all != !((1u64 << (8 * w as u32)) - 1) & all {
        return None;
    }
    Some((*l, w))
}

/// Are the reads of `l` that the write at (bi, si) reaches all of its low
/// `w` bytes at most (or kept by another such write)?
pub(super) fn kept_bits_dead(f: &Func, bi: usize, si: usize, l: Loc, w: u8, returned: bool) -> bool {
    let low = |e: &Expr| -> bool {
        let all = e.count_loc(l);
        let mut ok = 0;
        e.walk(&mut |x| match x {
            Expr::Trunc(a, tw) if **a == Expr::Loc(l) && *tw <= w => ok += 1,
            Expr::Bin(BinOp::And, a, k, _)
                if **a == Expr::Loc(l)
                    && matches!(**k, Expr::Const(k, _) if k < (1u64 << (8 * w as u32))) =>
            {
                ok += 1
            }
            _ => {}
        });
        ok == all
    };
    // Does the path go on after `st`? None: a read of the kept bits.
    let step = |st: &Stmt| -> Option<bool> {
        if let Some((pl, _)) = partial_write(st, f.conv == Conv::Cdecl32)
            && pl == l
        {
            // (Keeps them on: what follows must not read them either. Nor
            // may the value it writes: `or al, ah` after `mov al, ah; shl
            // al, 2` reads them, `ah`, which had been dropped, `eax =
            // (uint8_t)(...)`, in MSVC x86 SQLite's `sqlite3PagerSetFlags`,
            // once the `or`'s flags no longer read `ah` too (the merge of
            // 739-743). Change 753, `KIRE_KEPT_BITS_VALUE_OFF`.)
            if let StmtKind::Assign(_, Expr::Bin(BinOp::Or, _, v, _)) = &st.kind
                && !low(v)
                && !crate::switches::on("KIRE_KEPT_BITS_VALUE_OFF")
            {
                return None;
            }
            return Some(true);
        }
        match &st.kind {
            StmtKind::Asm { reads, .. } if reads.contains(&l) => return None,
            // (Returned: what the caller gets, all of it; if `!returned`,
            // the function returns at most `w` bytes of `l`, so returning
            // `Expr::Loc(l)` does not read the kept upper bits.)
            StmtKind::Return(None) if returned => return None,
            StmtKind::Return(None) => return Some(false),
            StmtKind::Return(Some(e)) if !returned && *e == Expr::Loc(l) => return Some(false),
            _ => {}
        }
        if !st.exprs().iter().all(|e| low(e)) {
            return None;
        }
        Some(!st.defs().contains(&l))
    };
    let blocks = &f.blocks;
    let mut work: Vec<(usize, usize)> = vec![(bi, si + 1)];
    let mut seen: HashSet<usize> = HashSet::default();
    while let Some((b, from)) = work.pop() {
        let blk = &blocks[b];
        let mut open = true;
        for st in &blk.stmts[from.min(blk.stmts.len())..] {
            if let StmtKind::IndirectJump(_, t) = &st.kind
                && t.is_empty()
            {
                return false;
            }
            match step(st) {
                None => return false,
                Some(true) => {}
                Some(false) => {
                    open = false;
                    break;
                }
            }
        }
        if open {
            for &s in &blk.succs {
                if seen.insert(s) {
                    work.push((s, 0));
                }
            }
        }
    }
    true
}

/// What a statement reads, including the value a return gives back.
pub(super) fn stmt_uses(f: &Func, s: &Stmt) -> Vec<Loc> {
    let mut u = s.uses();
    if let StmtKind::Return(None) = s.kind {
        u.extend(f.returns.iter().chain(f.returns2.iter()).map(|r| r.0));
    }
    u
}

pub(super) fn check_arg(
    c: &Callee,
    k: usize,
    a: &Expr,
    me: &Expr,
    narrow: &mut Option<u8>,
    wide: &mut bool,
    arg_width: &dyn Fn(&Callee, usize) -> Option<u8>,
) {
    if a == me
        && let Some(w) = arg_width(c, k).filter(|w| *w <= 4)
    {
        *narrow = Some(narrow.map_or(w, |n| n.max(w)));
    } else {
        check_param(a, me, narrow, wide, arg_width);
    }
}

pub(super) fn check_param(
    e: &Expr,
    me: &Expr,
    narrow: &mut Option<u8>,
    wide: &mut bool,
    arg_width: &dyn Fn(&Callee, usize) -> Option<u8>,
) {
    match e {
        Expr::Trunc(p, w) if **p == *me => {
            *narrow = Some(narrow.map_or(*w, |n| n.max(*w)));
        }
        x if x == me => *wide = true,
        Expr::Call(c, args) => {
            if let Callee::Ptr(p) = &**c {
                check_param(p, me, narrow, wide, arg_width);
            }
            for (k, a) in args.iter().enumerate() {
                check_arg(c, k, a, me, narrow, wide, arg_width);
            }
        }
        _ => {
            for c in e.children() {
                check_param(c, me, narrow, wide, arg_width);
            }
        }
    }
}

/// Substitute values into the places they are used and drop what is
/// never used. Repeats until nothing changes.
pub fn propagate(f: &mut Func) {
    for _ in 0..40 {
        let mut changed = false;
        changed |= dead_code(f);
        changed |= forward(f);
        if !crate::switches::on("KIRE_NO_SSA") {
            changed |= crate::decompile::ssa::forward_across(f);
            changed |= crate::decompile::ssa::constants_across(f);
        }
        changed |= copies(f);
        changed |= pairs_through_defs(f);
        changed |= pair_vars(f);
        changed |= pair_stores_and_args(f);
        changed |= unaligned_stores(f);
        changed |= flags_across(f);
        changed |= flags_joined(f);
        if !crate::switches::on("KIRE_NO_SSA") {
            changed |= crate::decompile::ssa::dead_across(f);
        }
        f.simplify_all();
        if !changed {
            break;
        }
    }
    flags_webs(f);
    dead_code(f);
}

/// Blocks something executes (reached from the entry or another entry of
/// the function: landing pads, other entry points), and those entries.
pub(in crate::decompile) fn executed(f: &Func) -> (Vec<bool>, Vec<bool>) {
    let n = f.blocks.len();
    let mut live = vec![false; n];
    let mut roots = vec![false; n];
    let mut from = vec![0];
    from.extend(
        f.entry_notes
            .keys()
            .chain(f.entry_seeds.keys())
            .filter_map(|a| f.index_of(*a)),
    );
    for r in from {
        if r < n {
            roots[r] = true;
            for b in f.rpo_from(r) {
                live[b] = true;
            }
        }
    }
    (live, roots)
}

/// Where the flags statement `sj` of block `bj` reads come from, on every
/// path to it: the statements that set them, and the statements the paths
/// pass over on the way (block, from, to). None when a path starts at an
/// entry of the function without setting them.
pub(super) type FlagsReach = (Vec<(usize, usize)>, Vec<(usize, usize, usize)>);

pub(super) fn flags_reach(
    f: &Func,
    live: &[bool],
    roots: &[bool],
    bj: usize,
    sj: usize,
) -> Option<FlagsReach> {
    let sets = |s: &Stmt| s.defs().contains(&Loc::Flags);
    let b = &f.blocks[bj];
    if let Some(k) = b.stmts[..sj].iter().rposition(sets) {
        return Some((vec![(bj, k)], vec![(bj, k + 1, sj)]));
    }
    let mut defs = Vec::new();
    let mut segs = vec![(bj, 0, sj)];
    let mut seen = vec![false; f.blocks.len()];
    let mut work = vec![bj];
    while let Some(x) = work.pop() {
        if roots[x] {
            return None;
        }
        let preds: Vec<usize> = f.blocks[x]
            .preds
            .iter()
            .copied()
            .filter(|&p| live[p])
            .collect();
        if preds.is_empty() {
            return None;
        }
        for p in preds {
            if std::mem::replace(&mut seen[p], true) {
                continue;
            }
            let pb = &f.blocks[p];
            match pb.stmts.iter().rposition(sets) {
                Some(k) => {
                    defs.push((p, k));
                    segs.push((p, k + 1, pb.stmts.len()));
                }
                None => {
                    segs.push((p, 0, pb.stmts.len()));
                    work.push(p);
                }
            }
        }
    }
    Some((defs, segs))
}

/// The same compare on every path to a branch (`flags = esi - 13` before
/// each jump back to the loop's test), with what it compares unchanged
/// since: the compare at the branch.
pub(super) fn flags_joined(f: &mut Func) -> bool {
    let (live, roots) = executed(f);
    let mut plan: Vec<(usize, usize, Expr)> = Vec::new();
    for bj in 0..f.blocks.len() {
        if !live[bj] {
            continue;
        }
        for sj in 0..f.blocks[bj].stmts.len() {
            let st = &f.blocks[bj].stmts[sj];
            if matches!(st.kind, StmtKind::Asm { .. }) || count_uses(st, Loc::Flags) == 0 {
                continue;
            }
            let Some((defs, segs)) = flags_reach(f, &live, &roots, bj, sj) else {
                continue;
            };
            // (One compare in the same block: `forward`'s.)
            if defs.len() == 1 && defs[0].0 == bj {
                continue;
            }
            let mut e: Option<&Expr> = None;
            let same = defs.iter().all(|&(b, s)| match &f.blocks[b].stmts[s].kind {
                StmtKind::Assign(Loc::Flags, x @ Expr::Flags(..)) => {
                    let ok = e.is_none_or(|y| y == x);
                    e = Some(x);
                    ok
                }
                _ => false,
            });
            let Some(e) = e.filter(|e| same && small_compare(e)) else {
                continue;
            };
            let mut reads = Vec::new();
            e.reads(&mut reads);
            let mem = e.reads_memory();
            let clean = segs.iter().all(|&(b, from, to)| {
                f.blocks[b].stmts[from..to].iter().all(|s| {
                    let d = s.defs();
                    !reads.iter().any(|r| d.contains(r))
                        && !(mem && (s.is_barrier() || s.has_side_effect()) && !store_misses(s, e))
                })
            });
            if clean {
                plan.push((bj, sj, e.clone()));
            }
        }
    }
    let changed = !plan.is_empty();
    for (b, s, e) in plan {
        f.blocks[b].stmts[s].map_exprs(&mut |x| x.subst(Loc::Flags, &e));
    }
    changed
}

/// Flags that stay apart from the branches reading them (the register they
/// test changes in between: `test eax, eax; mov eax, 0; jne`; a compare on
/// each path to a branch; one compare read by two conditional moves) are
/// the condition itself, a boolean (`flags = eax_10 != 0; ... if
/// (flags)`), where every read of them takes the same condition or its
/// opposite (`!flags`). The compares and the reads they reach are joined
/// into webs; each web is changed whole or not at all.
pub fn flags_webs(f: &mut Func) {
    use crate::decompile::simplify::simplify;
    let (live, roots) = executed(f);
    // Union-find over the compares (by statement) and the reads.
    let mut ids: HashMap<(bool, usize, usize), usize> = HashMap::default();
    let mut parent: Vec<usize> = Vec::new();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let mut id = |k: (bool, usize, usize), parent: &mut Vec<usize>| -> usize {
        *ids.entry(k).or_insert_with(|| {
            parent.push(parent.len());
            parent.len() - 1
        })
    };
    let mut bad: HashSet<usize> = HashSet::default();
    let mut reads: Vec<(usize, usize, usize)> = Vec::new();
    for bj in 0..f.blocks.len() {
        if !live[bj] {
            continue;
        }
        for sj in 0..f.blocks[bj].stmts.len() {
            let st = &f.blocks[bj].stmts[sj];
            if count_uses(st, Loc::Flags) == 0 {
                continue;
            }
            let u = id((false, bj, sj), &mut parent);
            reads.push((u, bj, sj));
            match flags_reach(f, &live, &roots, bj, sj) {
                Some((defs, _)) => {
                    for (b, s) in defs {
                        let d = id((true, b, s), &mut parent);
                        let (x, y) = (find(&mut parent, u), find(&mut parent, d));
                        parent[x] = y;
                    }
                }
                None => {
                    bad.insert(u);
                }
            }
        }
    }
    let n = parent.len();
    // A web: its compares and its reads, by (block, statement).
    type Web = (Vec<(usize, usize)>, Vec<(usize, usize)>);
    let mut webs: HashMap<usize, Web> = HashMap::default();
    let mut is_bad: HashSet<usize> = HashSet::default();
    let keys: Vec<((bool, usize, usize), usize)> = ids.iter().map(|(k, v)| (*k, *v)).collect();
    for ((def, b, s), i) in keys {
        let r = find(&mut parent, i);
        if bad.contains(&i) {
            is_bad.insert(r);
        }
        let w = webs.entry(r).or_default();
        if def {
            w.0.push((b, s))
        } else {
            w.1.push((b, s))
        }
    }
    debug_assert!(n == parent.len());
    // In the order of the code (the first read's condition is the one
    // kept).
    let mut webs: Vec<(usize, Web)> = webs.into_iter().collect();
    for (_, (d, u)) in &mut webs {
        d.sort_unstable();
        u.sort_unstable();
    }
    webs.sort_unstable_by_key(|w| w.1.1.first().copied());
    for (r, (defs, uses)) in webs {
        if is_bad.contains(&r) || defs.is_empty() {
            continue;
        }
        // Every compare a compare of its own (or a choice of two: 32-bit
        // ARM's conditional compare); no read sets flags itself (`adc`).
        let choice = |e: &Expr| {
            matches!(e, Expr::Select(_, x, y)
                if matches!(**x, Expr::Flags(..)) && matches!(**y, Expr::Flags(..)))
                && !crate::switches::on("KIRE_ARM32_COND_FLAGS_OFF")
        };
        if defs.iter().any(|&(b, s)| match &f.blocks[b].stmts[s].kind {
            StmtKind::Assign(Loc::Flags, Expr::Flags(..)) => false,
            StmtKind::Assign(Loc::Flags, e) => !choice(e),
            _ => true,
        }) || uses.iter().any(|&(b, s)| {
            let st = &f.blocks[b].stmts[s];
            // (A call reads its arguments before it changes the flags.)
            matches!(
                st.kind,
                StmtKind::Asm { .. } | StmtKind::Assign(Loc::Flags, _)
            )
        }) {
            continue;
        }
        // The condition every read takes (or its opposite).
        let mut cc: Option<Cc> = None;
        let mut ok = true;
        for &(b, s) in &uses {
            let st = &f.blocks[b].stmts[s];
            let mut conds = 0;
            for x in st.exprs() {
                x.walk(&mut |y| {
                    if let Expr::Cond(c, a) = y
                        && **a == Expr::Loc(Loc::Flags)
                    {
                        conds += 1;
                        match cc {
                            None => cc = Some(*c),
                            Some(k) if k == *c || k.negate() == *c => {}
                            Some(_) => ok = false,
                        }
                    }
                });
            }
            if conds != count_uses(st, Loc::Flags) {
                ok = false;
            }
        }
        // (Or the same conditions of them together, `jne L; jp L` joined:
        // `while (y != z)` of floats, whose compare is before the copy of
        // one to the other. Change 1041, `KIRE_FLAGS_JOINED_KEPT`.)
        if !ok && !crate::switches::on("KIRE_FLAGS_JOINED_KEPT") {
            if let Some((test, bools)) = conditions_together(f, &defs, &uses) {
                for (&(b, s), c) in defs.iter().zip(bools) {
                    f.blocks[b].stmts[s].kind = StmtKind::Assign(Loc::Flags, c);
                }
                for &(b, s) in &uses {
                    f.blocks[b].stmts[s].map_exprs(&mut |x| x.map(&mut |y| if y == test { Expr::Loc(Loc::Flags) } else { y }));
                }
            }
            continue;
        }
        let Some(cc) = cc.filter(|_| ok) else {
            continue;
        };
        let bools: Option<Vec<Expr>> = defs
            .iter()
            .map(|&(b, s)| {
                let StmtKind::Assign(_, e) = &f.blocks[b].stmts[s].kind else {
                    return None;
                };
                let c = simplify(Expr::Cond(cc, Box::new(e.clone())));
                (!matches!(c, Expr::Cond(..))).then_some(c)
            })
            .collect();
        let Some(bools) = bools else {
            continue;
        };
        for (&(b, s), c) in defs.iter().zip(bools) {
            f.blocks[b].stmts[s].kind = StmtKind::Assign(Loc::Flags, c);
        }
        for &(b, s) in &uses {
            f.blocks[b].stmts[s].map_exprs(&mut |x| {
                x.map(&mut |y| match y {
                    Expr::Cond(c, a) if *a == Expr::Loc(Loc::Flags) => {
                        if c == cc {
                            Expr::Loc(Loc::Flags)
                        } else {
                            Expr::LNot(Box::new(Expr::Loc(Loc::Flags)))
                        }
                    }
                    y => y,
                })
            });
        }
    }
}

/// The one condition, made of several read off the flags, that every read
/// of a web of flags takes, and what it is of each compare (`flags_webs`).
pub(super) fn conditions_together(f: &Func, defs: &[(usize, usize)], uses: &[(usize, usize)]) -> Option<(Expr, Vec<Expr>)> {
    fn only_flags(e: &Expr) -> bool {
        match e {
            Expr::Cond(_, a) => **a == Expr::Loc(Loc::Flags),
            Expr::LNot(x) => only_flags(x),
            Expr::LAnd(x, y) | Expr::LOr(x, y) => only_flags(x) && only_flags(y),
            _ => false,
        }
    }
    // The largest such in an expression; false: the flags read otherwise.
    fn see(e: &Expr, test: &mut Option<Expr>) -> bool {
        if only_flags(e) {
            return match test {
                Some(t) => t == e,
                None => {
                    *test = Some(e.clone());
                    true
                }
            };
        }
        *e != Expr::Loc(Loc::Flags) && e.children().into_iter().all(|c| see(c, test))
    }
    let mut test = None;
    for &(b, s) in uses {
        if !f.blocks[b].stmts[s].exprs().into_iter().all(|e| see(e, &mut test)) {
            return None;
        }
    }
    let test = test?;
    let bools: Option<Vec<Expr>> = defs
        .iter()
        .map(|&(b, s)| {
            let StmtKind::Assign(_, e) = &f.blocks[b].stmts[s].kind else { return None };
            let c = simplify(test.clone().subst(Loc::Flags, e));
            let mut left = false;
            c.walk(&mut |x| left |= matches!(x, Expr::Cond(..) | Expr::Flags(..)));
            (!left && c.is_condition()).then_some(c)
        })
        .collect();
    Some((test, bools?))
}

pub(crate) fn substitutable(l: Loc) -> bool {
    matches!(l, Loc::Reg(_) | Loc::Flags | Loc::Stack(..) | Loc::Temp(_))
}

/// Is `l`, or a stack slot overlapping it, among the live locations?
pub(super) fn live_overlaps(live: &HashSet<Loc>, l: Loc) -> bool {
    if live.contains(&l) {
        return true;
    }
    let Loc::Stack(o, w) = l else {
        return false;
    };
    let end = o + w.max(1) as i64;
    live.iter()
        .any(|x| matches!(*x, Loc::Stack(p, v) if p < end && o < p + v.max(1) as i64))
}

/// Is it a register the unwinder gives a landing pad its own values in (the
/// exception and which clause)? Nothing set before a call is read there.
pub(in crate::decompile) fn given_to_pad(conv: Conv, l: &Loc) -> bool {
    let (Loc::Reg(r) | Loc::Web(r, _)) = l else { return false };
    match conv {
        Conv::SysV => matches!(r, 0 | 2),
        Conv::Aapcs64 | Conv::GoArm64 => matches!(r, 0 | 1),
        Conv::RiscV32 | Conv::RiscV64 => matches!(r, 10 | 11),
        _ => false,
    }
}

/// Remove assignments whose value is never read.
pub(super) fn dead_code(f: &mut Func) -> bool {
    let (live_in, live_out) = liveness(f);
    let mut changed = false;
    let returns = f.returns;
    let returns2 = f.returns2;
    // Calls a landing pad protects: what the pad reads is live there.
    let mut pad_needs: HashMap<u64, HashSet<Loc>> = HashMap::default();
    for (&pad, &p) in &f.entry_seeds {
        if let Some(pi) = f.index_of(pad) {
            // (Not what the exception itself comes in: the result of a call
            // it may leave, which nothing else read, `rax_4 = s.assign(t)`.
            // Change 1086, `KIRE_PAD_READS_RESULT`.)
            let all = crate::switches::on("KIRE_PAD_READS_RESULT");
            let conv = f.conv;
            pad_needs
                .entry(p)
                .or_default()
                .extend(live_in[pi].iter().copied().filter(|l| all || !given_to_pad(conv, l)));
        }
    }
    for (i, b) in f.blocks.iter_mut().enumerate() {
        let mut live: HashSet<Loc> = live_out[i].clone();
        for s in b.stmts.iter_mut().rev() {
            if matches!(s.kind, StmtKind::Call { .. }) {
                for a in &s.addrs {
                    if let Some(n) = pad_needs.get(a) {
                        live.extend(n.iter().copied());
                    }
                }
            }
            let defs = s.defs();
            match &mut s.kind {
                // Drop no-op self-assignments (`x = x`, `*p = *p`).
                StmtKind::Assign(l, Expr::Loc(r)) if l == r => {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                StmtKind::Store(a, Expr::Load(b, lw, _), sw)
                    if *a == **b && lw == sw && !a.has_call() =>
                {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                // (A stack slot is read when any part of it is: `mov dword
                // [rsp], -6` for an argument read as 8 bytes.)
                StmtKind::Assign(l, e) if !live_overlaps(&live, *l) && !e.has_call() => {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                StmtKind::Call { ret, ret2, .. } => {
                    // (Three or four numbers of a struct in two halves: any
                    // of them read. Change 1004.)
                    let read = |l: &Loc| match l {
                        Loc::Stack(o, _) if *o >= STRUCT_LOCALS => live_overlaps(&live, *l),
                        l => live.contains(l),
                    };
                    if let Some(r) = *ret
                        && !read(&r)
                    {
                        *ret = None;
                    }
                    if let Some(r) = *ret2
                        && !read(&r)
                    {
                        *ret2 = None;
                    }
                }
                _ => {}
            }
            for d in defs {
                live.remove(&d);
            }
            let mut u = s.uses();
            if let StmtKind::Return(None) = s.kind
                && let Some((l, _)) = returns
            {
                u.push(l);
                u.extend(returns2.map(|r| r.0));
            }
            live.extend(u);
        }
    }
    changed
}

/// Variables only the low byte (or two) of which is read: what is put
/// there is all of them, `r13d = x == 1`, not `r13d & 0xffffff00 |
/// (uint8_t)(x == 1)` (`sete r13b`, whose upper bytes nothing reads: GCC
/// keeps a `bool` so across blocks). Change 1041,
/// `KIRE_LOW_BYTES_INSERTED`.
pub fn low_bytes(f: &mut Func) {
    if crate::switches::on("KIRE_LOW_BYTES_INSERTED") {
        return;
    }
    for n in [1u8, 2] {
        low_bytes_of(f, n);
    }
}

pub(super) fn low_bytes_of(f: &mut Func, n: u8) {
    let mask = (1u64 << (8 * n)) - 1;
    // `rest | (value of n bytes)`, the rest's low bytes zero: the value.
    fn inserted(e: &Expr, mask: u64) -> Option<&Expr> {
        let Expr::Bin(BinOp::Or, x, y, _) = e else { return None };
        let rest = |e: &Expr| matches!(e, Expr::Bin(BinOp::And, _, m, _) if matches!(**m, Expr::Const(m, _) if m & mask == 0));
        match (rest(x), rest(y)) {
            (true, false) => Some(y),
            (false, true) => Some(x),
            _ => None,
        }
    }
    let mut any = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| any |= inserted(x, mask).is_some());
        }
    }
    if !any {
        return;
    }
    // The variables read further up than that.
    fn read(e: &Expr, low: bool, n: u8, wide: &mut HashSet<Loc>) {
        match e {
            Expr::Loc(l) => {
                if !low {
                    wide.insert(*l);
                }
            }
            Expr::Trunc(x, w) => read(x, low || *w <= n, n, wide),
            Expr::Zext(x, w, _) | Expr::Sext(x, w, _) if *w <= n => read(x, true, n, wide),
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => read(x, low, n, wide),
            Expr::Bin(BinOp::And, x, m, _) if matches!(**m, Expr::Const(m, _) if m < 1 << (8 * n)) => {
                read(x, true, n, wide)
            }
            Expr::Bin(BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Add | BinOp::Sub | BinOp::Mul, x, y, _) => {
                read(x, low, n, wide);
                read(y, low, n, wide);
            }
            Expr::Bin(BinOp::Shl, x, k, _) => {
                read(x, low, n, wide);
                read(k, false, n, wide);
            }
            Expr::Not(x, _) | Expr::Neg(x, _) => read(x, low, n, wide),
            Expr::Select(c, x, y) => {
                read(c, false, n, wide);
                read(x, low, n, wide);
                read(y, low, n, wide);
            }
            e => {
                for c in e.children() {
                    read(c, false, n, wide);
                }
            }
        }
    }
    let ok = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if !crate::decompile::simplify::is_vec(*r) && !crate::decompile::simplify::is_fpu(*r));
    let mut wide: HashSet<Loc> = HashSet::default();
    loop {
        let before = wide.len();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(l, e) = &s.kind {
                read(e, ok(l) && !wide.contains(l), n, &mut wide);
                continue;
            }
            let exprs = s.exprs();
            let mut said = Vec::new();
            for e in &exprs {
                e.reads(&mut said);
                read(e, false, n, &mut wide);
            }
            // (What an `asm` or a call reads otherwise.)
            wide.extend(s.uses().into_iter().filter(|l| !said.contains(l)));
        }
        if wide.len() == before {
            break;
        }
    }
    let returned: Vec<Loc> = f.returns.iter().chain(&f.returns2).map(|r| r.0).collect();
    let implicit = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s.kind, StmtKind::Return(None)));
    // A value of whose low bytes alone something is made.
    fn low_of(e: Expr, mask: u64) -> Expr {
        if let Some(v) = inserted(&e, mask) {
            return low_of(v.clone(), mask);
        }
        match e {
            Expr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor), x, y, w) => {
                Expr::Bin(op, Box::new(low_of(*x, mask)), Box::new(low_of(*y, mask)), w)
            }
            Expr::Select(c, x, y) => Expr::Select(c, Box::new(low_of(*x, mask)), Box::new(low_of(*y, mask))),
            Expr::Zext(x, w, to) => Expr::Zext(Box::new(low_of(*x, mask)), w, to),
            Expr::Sext(x, w, to) => Expr::Sext(Box::new(low_of(*x, mask)), w, to),
            Expr::Trunc(x, w) => Expr::Trunc(Box::new(low_of(*x, mask)), w),
            e => e,
        }
    }
    for s in f.all_stmts_mut() {
        if let StmtKind::Assign(l, e) = &mut s.kind
            && ok(l)
            && !wide.contains(l)
            && !(implicit && returned.contains(l))
        {
            let mut has = false;
            e.walk(&mut |x| has |= inserted(x, mask).is_some());
            if has {
                let old = std::mem::replace(e, Expr::Const(0, 1));
                *e = simplify(low_of(old, mask));
            }
        }
    }
}

/// Within a block: a value used once is moved into its use; constants and
/// copies go to every use.
pub(super) fn forward(f: &mut Func) -> bool {
    let (_, live_out) = liveness(f);
    let mut changed = false;
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        let mut i = 0;
        while i < b.stmts.len() {
            let StmtKind::Assign(l, e) = &b.stmts[i].kind else {
                i += 1;
                continue;
            };
            let (l, e) = (*l, e.clone());
            if !substitutable(l) {
                i += 1;
                continue;
            }
            let mut reads = Vec::new();
            e.reads(&mut reads);
            // (Each once: `test r14d, r14d; mov r14, rax; je` with rax =
            // r14 - 1 reads r14 twice, and the step was undone twice below:
            // clang's `while (count--)` ended one turn late, Redis's
            // `sdsfreesplitres`. Change 1040, `KIRE_STEP_UNDONE_TWICE`.)
            if !crate::switches::on("KIRE_STEP_UNDONE_TWICE") {
                reads.sort();
                reads.dedup();
            }
            // Uses after i, up to a redefinition.
            let mut uses = Vec::new();
            let mut redefined = false;
            for (j, s) in b.stmts.iter().enumerate().skip(i + 1) {
                let n = count_uses(s, l);
                if n > 0 {
                    uses.push((j, n));
                }
                if s.defs().contains(&l) {
                    redefined = true;
                    break;
                }
            }
            let escapes = !redefined && live_out[bi].contains(&l);
            let total: usize = uses.iter().map(|u| u.1).sum();
            let copyable = e.is_simple()
                || e.is_param_in_register(f.conv)
                || (matches!(e, Expr::Loc(_)) && !reads.contains(&l))
                || (l == Loc::Flags && small_compare(&e));
            // The value as it reads at `upto`: nothing between changes what
            // it reads, but flags may follow a register stepped by a
            // constant (`cmp byte [rsi+1], 0x2f; lea rsi, [rsi+1]; je`: the
            // compare is on `rsi` as it is now, less one).
            let value_at = |upto: usize| -> Option<Expr> {
                let mut cur = e.clone();
                for s in &b.stmts[i + 1..upto] {
                    let d = s.defs();
                    for r in reads.iter().filter(|r| d.contains(r)) {
                        let stepped = match &s.kind {
                            StmtKind::Assign(
                                x,
                                Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, c, w),
                            ) if x == r
                                && l == Loc::Flags
                                && **a == Expr::Loc(*r)
                                && matches!(**c, Expr::Const(..)) =>
                            {
                                let back = if *op == BinOp::Add {
                                    BinOp::Sub
                                } else {
                                    BinOp::Add
                                };
                                Some(Expr::bin(back, Expr::Loc(*r), (**c).clone(), *w))
                            }
                            _ => None,
                        };
                        let prev = stepped?;
                        cur = crate::decompile::simplify::simplify(cur.subst(*r, &prev));
                    }
                    if (e.reads_memory() || e.has_call())
                        && s.is_barrier()
                        && !(!e.has_call() && store_misses(s, &e))
                    {
                        return None;
                    }
                    if e.has_call() && s.has_side_effect() {
                        return None;
                    }
                }
                Some(cur)
            };
            let values: Vec<Option<Expr>> = uses.iter().map(|&(j, _)| value_at(j)).collect();
            let oks: Vec<bool> = values.iter().map(Option::is_some).collect();
            if copyable && !uses.is_empty() {
                // Substitute into every use it can reach unchanged.
                let mut done_all = true;
                let mut moved = false;
                for (k, &(j, _)) in uses.iter().enumerate() {
                    if oks[k] && !matches!(b.stmts[j].kind, StmtKind::Asm { .. }) {
                        let with = values[k].clone().unwrap_or_else(|| e.clone());
                        b.stmts[j].map_exprs(&mut |x| x.subst(l, &with));
                        moved = true;
                    } else {
                        done_all = false;
                    }
                }
                if moved {
                    changed = true;
                }
                if done_all && !escapes {
                    let addrs = std::mem::take(&mut b.stmts[i].addrs);
                    if let Some(&(j, _)) = uses.first() {
                        b.stmts[j].addrs.extend(addrs);
                    }
                    b.stmts[i].kind = StmtKind::Nop;
                }
                i += 1;
                continue;
            }
            // `test r, r` after `r = x & 4`: reads `r` twice, but as one
            // value (`x & 4` against itself is `x & 4`).
            let tested = uses.len() == 1
                && total == 2
                && matches!(&b.stmts[uses[0].0].kind,
                    StmtKind::Assign(Loc::Flags, Expr::Flags(FlagOp::Logic, x, y, _))
                        if x == y && x.count_loc(l) == 1 && x.is_simple());
            if (total == 1 || tested) && !escapes {
                let j = uses[0].0;
                if oks[0]
                    && !matches!(b.stmts[j].kind, StmtKind::Asm { .. })
                    && !too_deep(&e, &b.stmts[j])
                {
                    let with = values[0].clone().unwrap_or_else(|| e.clone());
                    b.stmts[j].map_exprs(&mut |x| x.subst(l, &with));
                    let addrs = std::mem::take(&mut b.stmts[i].addrs);
                    b.stmts[j].addrs.splice(0..0, addrs);
                    b.stmts[i].kind = StmtKind::Nop;
                    changed = true;
                }
            }
            i += 1;
        }
    }
    changed
}

/// A store that can't change what `e` reads: every load in `e` and the
/// store at the same base, at offsets that don't overlap (`p->a = 0`
/// between reading `p->b` and testing it).
pub(super) fn store_misses(s: &Stmt, e: &Expr) -> bool {
    let StmtKind::Store(a, _, w) = &s.kind else {
        return false;
    };
    let split = |a: &Expr| -> (Expr, i64) {
        match a {
            Expr::Bin(BinOp::Add, x, c, _) => match **c {
                Expr::Const(v, cw) => ((**x).clone(), crate::decompile::ir::sign_extend(v, cw)),
                _ => (a.clone(), 0),
            },
            a => (a.clone(), 0),
        }
    };
    let (sb, so) = split(a);
    // (Globals: at addresses of their own, `g.a = x` between reading
    // `g.b` and testing it.)
    let absolute = |b: &Expr, o: i64| match b {
        Expr::Global(g) => Some(*g as i64 + o),
        _ => None,
    };
    if !matches!(sb, Expr::Loc(_) | Expr::Param(..) | Expr::Global(_)) {
        return false;
    }
    let mut ok = true;
    e.walk(&mut |x| {
        if let Expr::Load(la, lw, _) = x {
            let (lb, lo) = split(la);
            // (A `long double` fills sixteen bytes on AArch64.)
            let wide = |w: u8| if w == crate::decompile::simplify::X87_W { 16 } else { i64::from(w) };
            let apart = |x: i64, y: i64| x + wide(*lw) <= y || y + wide(*w) <= x;
            let misses = match (absolute(&lb, lo), absolute(&sb, so)) {
                (Some(x), Some(y)) => apart(x, y),
                (None, None) => lb == sb && apart(lo, so),
                _ => false,
            };
            if !misses {
                ok = false;
            }
        }
    });
    ok
}

/// A compare of small operands (`*a1` with `*a2`): fine to repeat in each
/// condition that reads its flags (`(x < y) - (x > y)`).
pub(crate) fn small_compare(e: &Expr) -> bool {
    if !matches!(e, Expr::Flags(..)) || e.has_call() {
        return false;
    }
    let mut n = 0;
    e.walk(&mut |_| n += 1);
    n <= 9
}

/// How deep an expression may grow by substitution. Every walk over an
/// expression (simplifying, printing) is recursive, so a long chain of
/// single uses (`x1 = a + b; x2 = x1 * c; ...`) folded into one tree could
/// overflow the stack; past this depth the values stay in variables.
pub(crate) const MAX_EXPR_DEPTH: usize = 256;

/// Would putting `with` into `s` make an expression deeper than
/// `MAX_EXPR_DEPTH`?
pub(crate) fn too_deep(with: &Expr, s: &Stmt) -> bool {
    with.depth() + s.depth() > MAX_EXPR_DEPTH
}

pub(in crate::decompile) fn count_uses(s: &Stmt, l: Loc) -> usize {
    let mut n = 0;
    let mut tmp = s.clone();
    tmp.map_exprs(&mut |e| {
        n += e.count_loc(l);
        e
    });
    if let StmtKind::Asm { reads, .. } = &s.kind
        && reads.contains(&l)
    {
        n += 2; // never substitute into asm
    }
    n
}

/// Across blocks: a location written once in the whole function, with a
/// value that can't change (a constant, a parameter, an address), is
/// replaced by that value everywhere.
pub(super) fn copies(f: &mut Func) -> bool {
    let (live_in, _) = liveness(f);
    let mut defs: HashMap<Loc, Vec<(usize, usize)>> = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            for d in s.defs() {
                defs.entry(d).or_default().push((bi, si));
            }
        }
    }
    let mut changed = false;
    for (l, ds) in defs {
        if ds.len() != 1 || !substitutable(l) || live_in.first().is_some_and(|e| e.contains(&l)) {
            continue;
        }
        let (bi, si) = ds[0];
        let StmtKind::Assign(_, e) = &f.blocks[bi].stmts[si].kind else {
            continue;
        };
        // (A half of a 64-bit number kept in a slot of the decompiler's,
        // written once if at all: a parameter's, a call's result.)
        let fixed_half = pairs32(f.conv)
            && match half_of(e) {
                Some(o @ Loc::Stack(x, 8)) if x >= STRUCT_PARAMS => {
                    defs_of(&f.blocks, o) <= 1 && !crate::switches::on("KIRE_PAIRS64_OFF")
                }
                _ => false,
            };
        if !e.is_simple() && !e.is_param_in_register(f.conv) && !fixed_half {
            continue;
        }
        let e = e.clone();
        let mut any = false;
        for (bj, b) in f.blocks.iter_mut().enumerate() {
            for (sj, s) in b.stmts.iter_mut().enumerate() {
                if (bj, sj) == (bi, si) {
                    continue;
                }
                if count_uses(s, l) > 0 && !matches!(s.kind, StmtKind::Asm { .. }) {
                    s.map_exprs(&mut |x| x.subst(l, &e));
                    any = true;
                }
            }
        }
        if any {
            changed = true;
        }
    }
    changed
}

/// 32-bit code's 64-bit arithmetic in halves whose parts are in registers
/// set just before (`v0 = lo(a) + lo(b); return v0 | (hi(a) + hi(b) +
/// (v0 < lo(a))) << 32;`): looked at through those registers' values
/// (set in the block, nothing they read changed since), the operation
/// it is (`return a + b;`). Only where it is one: the registers stay
/// otherwise.
pub(super) fn pairs_through_defs(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    fn shaped(e: &Expr) -> bool {
        match e {
            Expr::Bin(BinOp::Or, a, b, 8) => {
                matches!(&**a, Expr::Zext(_, 4, 8))
                    && matches!(&**b, Expr::Bin(BinOp::Shl, _, k, 8) if matches!(**k, Expr::Const(32, _)))
            }
            Expr::Cmp(CmpOp::Eq | CmpOp::Ne, a, z, 4) => {
                matches!(**z, Expr::Const(0, _)) && matches!(&**a, Expr::Bin(BinOp::Or, ..))
            }
            Expr::LOr(a, _) => matches!(&**a, Expr::Cmp(_, _, _, 4)),
            _ => false,
        }
    }
    // The value of `l` before statement `i` of `stmts`, where it was set
    // in the block and what that read is unchanged since. (Not one that
    // read what it set: `r10 = lr > r10 ? lr + 100 : r10` read the r10
    // before it, gone after, which made SQLite's `jsonBlobEdit` pass
    // `sqlite3DbRealloc` that three deep; `KIRE_PAIR_DEFS_SELF_OFF`: as
    // before.)
    fn value_at(stmts: &[Stmt], i: usize, l: Loc) -> Option<Expr> {
        let j = (0..i).rev().find(|&j| stmts[j].defs().contains(&l))?;
        let StmtKind::Assign(_, d) = &stmts[j].kind else {
            return None;
        };
        let mut reads = Vec::new();
        d.reads(&mut reads);
        if reads.contains(&l) && !crate::switches::on("KIRE_PAIR_DEFS_SELF_OFF") {
            return None;
        }
        // (A stack slot whose address a call may have: as memory.)
        let mem = d.reads_memory() || reads.iter().any(|l| matches!(l, Loc::Stack(..)));
        for s in &stmts[j + 1..i] {
            if s.defs().iter().any(|x| reads.contains(x)) {
                return None;
            }
            if mem && matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. }) {
                return None;
            }
        }
        Some(d.clone())
    }
    fn expand(stmts: &[Stmt], i: usize, e: &Expr, depth: u8) -> Expr {
        e.clone().map(&mut |x| match x {
            Expr::Loc(l @ Loc::Reg(_)) if depth > 0 => match value_at(stmts, i, l) {
                Some(d) => expand(stmts, i, &d, depth - 1),
                None => Expr::Loc(l),
            },
            x => x,
        })
    }
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        for i in 0..f.blocks[bi].stmts.len() {
            if !f.blocks[bi].stmts[i].exprs().iter().any(|e| {
                let mut any = false;
                e.walk(&mut |x| any |= shaped(x));
                any
            }) {
                continue;
            }
            // The statements before it on the one path to it: its block's,
            // and those of the blocks before that only lead there (MIPS
            // ends a block at each call).
            let mut chain = vec![bi];
            let mut cur = bi;
            while chain.len() < 8
                && let [p] = f.blocks[cur].preds.as_slice()
                && f.blocks[*p].succs.len() == 1
                && !chain.contains(p)
            {
                cur = *p;
                chain.push(cur);
            }
            let mut trace: Vec<Stmt> = Vec::new();
            for &c in chain[1..].iter().rev() {
                trace.extend(f.blocks[c].stmts.iter().cloned());
            }
            let at = trace.len();
            trace.extend(f.blocks[bi].stmts[..i].iter().cloned());
            let b = &mut f.blocks[bi];
            let mut s = b.stmts[i].clone();
            let mut any = false;
            s.map_exprs(&mut |e| {
                e.map(&mut |x| {
                    if !shaped(&x) {
                        return x;
                    }
                    let wide = simplify(expand(&trace, at + i, &x, 3));
                    if shaped(&wide) {
                        x
                    } else {
                        any = true;
                        wide
                    }
                })
            });
            if any {
                b.stmts[i] = s;
                changed = true;
            }
        }
    }
    changed
}

/// MIPS's `swl`/`swr` pair (lifted as `__swl(p + 3, v)` and `__swr(p, v)`
/// little-endian, the other way big-endian): one store of the four bytes
/// at p, which may not be aligned (`*(int32_t*)p = v`).
pub(super) fn unaligned_stores(f: &mut Func) -> bool {
    if f.conv != Conv::O32 || crate::switches::on("KIRE_MIPS_UNALIGNED_OFF") {
        return false;
    }
    let big = f.big_endian;
    let half = |s: &Stmt| -> Option<(bool, Expr, Expr)> {
        let StmtKind::Assign(Loc::Temp(_), Expr::Call(c, args)) = &s.kind else {
            return None;
        };
        let Callee::Named(n) = &**c else { return None };
        let [a, v] = args.as_slice() else { return None };
        match n.as_str() {
            "__swl" => Some((true, a.clone(), v.clone())),
            "__swr" => Some((false, a.clone(), v.clone())),
            _ => None,
        }
    };
    let mut changed = false;
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            let Some((left1, a1, v1)) = half(&b.stmts[i]) else {
                i += 1;
                continue;
            };
            let Some(j) = (i + 1..b.stmts.len()).find(|&j| !matches!(b.stmts[j].kind, StmtKind::Nop)) else {
                break;
            };
            let Some((left2, a2, v2)) = half(&b.stmts[j]) else {
                i += 1;
                continue;
            };
            if left1 == left2 || v1 != v2 {
                i += 1;
                continue;
            }
            let (l, r) = if left1 { (a1, a2) } else { (a2, a1) };
            let w = crate::decompile::simplify::width(&l).max(4);
            let plus3 = |x: &Expr| simplify(Expr::bin(BinOp::Add, x.clone(), Expr::Const(3, w), w));
            let p = if big {
                (plus3(&l) == r).then_some(l)
            } else {
                (plus3(&r) == l).then_some(r)
            };
            if let Some(p) = p {
                let addrs = b.stmts[j].addrs.clone();
                b.stmts[i].kind = StmtKind::Store(p, v1, 4);
                b.stmts[i].addrs.extend(addrs);
                b.stmts[j].kind = StmtKind::Nop;
                changed = true;
            }
            i += 1;
        }
        // Loads into a register kept apart (several in flight:
        // `t1 = __lwl(t1, p + 3); t0 = __lwl(t0, p + 7); t1 = __lwr(t1, p);`).
        for i in 0..b.stmts.len() {
            let StmtKind::Assign(Loc::Reg(r), Expr::Call(c, args)) = &b.stmts[i].kind else {
                continue;
            };
            let (Callee::Named(n2), [Expr::Loc(Loc::Reg(r0)), a2]) = (&**c, args.as_slice()) else {
                continue;
            };
            if r0 != r || !matches!(n2.as_str(), "__lwl" | "__lwr") {
                continue;
            }
            let (r, n2, a2) = (*r, n2.clone(), a2.clone());
            let Some(j) = (0..i).rev().find(|&j| b.stmts[j].defs().contains(&Loc::Reg(r))) else {
                continue;
            };
            let StmtKind::Assign(_, Expr::Call(c1, args1)) = &b.stmts[j].kind else {
                continue;
            };
            let (Callee::Named(n1), [_, a1]) = (&**c1, args1.as_slice()) else {
                continue;
            };
            let (l, rr) = match (n1.as_str(), n2.as_str()) {
                ("__lwl", "__lwr") => (a1.clone(), a2.clone()),
                ("__lwr", "__lwl") => (a2.clone(), a1.clone()),
                _ => continue,
            };
            let mut reads = Vec::new();
            l.reads(&mut reads);
            rr.reads(&mut reads);
            if b.stmts[j + 1..i].iter().any(|s| {
                s.defs().iter().any(|d| reads.contains(d))
                    || matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. })
            }) {
                continue;
            }
            let w = crate::decompile::simplify::width(&l).max(4);
            let plus3 = |x: &Expr| simplify(Expr::bin(BinOp::Add, x.clone(), Expr::Const(3, w), w));
            let p = if big {
                (plus3(&l) == rr).then_some(l)
            } else {
                (plus3(&rr) == l).then_some(rr)
            };
            if let Some(p) = p {
                b.stmts[i].kind = StmtKind::Assign(Loc::Reg(r), Expr::Load(Box::new(p), 4, false));
                b.stmts[j].kind = StmtKind::Nop;
                changed = true;
            }
        }
    }
    changed
}

/// 32-bit code's 64-bit values stored or passed as halves: one 8-byte
/// store (`top->n = n`), one argument (`printf("%lld", n)`).
pub(super) fn pair_stores_and_args(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    let mut changed = false;
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            // (Not a call whose arguments a prototype lays out, without
            // `...`: its 64-bit ones are put together already, and two
            // halves of one value are two parameters there: SQLite's
            // `setResultStrOrError(pCtx, z, (int)n, 0, xDel)` on MIPS, the
            // 0 the high half known to be zero; `KIRE_PAIR_ARGS_BY_PROTO_OFF`:
            // as before change 400.)
            if let StmtKind::Call { args, hints, .. } = &mut s.kind
                && (!hints.by_proto || crate::switches::on("KIRE_PAIR_ARGS_BY_PROTO_OFF"))
            {
                changed |= crate::decompile::pairs::join_args(args);
            }
        }
        let mut i = 0;
        while i + 1 < b.stmts.len() {
            if let StmtKind::Store(p, v1, 4) = &b.stmts[i].kind
                && let Some(j) = (i + 1..b.stmts.len()).find(|&j| !matches!(b.stmts[j].kind, StmtKind::Nop))
                && let StmtKind::Store(q, v2, 4) = &b.stmts[j].kind
            {
                // (Either order of the two.)
                let joined = crate::decompile::pairs::stores(p, v1, q, v2)
                    .or_else(|| crate::decompile::pairs::stores(q, v2, p, v1));
                if let Some((a, v)) = joined {
                    let addrs = b.stmts[j].addrs.clone();
                    b.stmts[i].kind = StmtKind::Store(a, v, 8);
                    b.stmts[i].addrs.extend(addrs);
                    b.stmts[j].kind = StmtKind::Nop;
                    changed = true;
                }
            }
            i += 1;
        }
    }
    changed
}

/// Two registers holding the halves of a 64-bit number and only ever
/// used together as it (`s0 = lo; s1 = hi; f(s0 | s1 << 32); g(s0 | s1
/// << 32);`): one 64-bit variable (`n64_1 = v.n; f(n64_1); g(n64_1);`).
pub(super) fn pair_vars(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    fn pair_regs(e: &Expr) -> Option<(Loc, Loc)> {
        let Expr::Bin(BinOp::Or, a, b, 8) = e else { return None };
        let Expr::Zext(lo, 4, 8) = &**a else { return None };
        let Expr::Bin(BinOp::Shl, h, k, 8) = &**b else {
            return None;
        };
        if !matches!(**k, Expr::Const(32, _)) {
            return None;
        }
        let Expr::Zext(hi, 4, 8) = &**h else { return None };
        match (&**lo, &**hi) {
            (Expr::Loc(x @ Loc::Reg(_)), Expr::Loc(y @ Loc::Reg(_))) if x != y => Some((*x, *y)),
            _ => None,
        }
    }
    let mut found: HashMap<(Loc, Loc), usize> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Some(p) = pair_regs(x) {
                        *found.entry(p).or_default() += 1;
                    }
                });
            }
        }
    }
    if found.is_empty() {
        return false;
    }
    let mut next = 1 + f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs())
        .filter_map(|l| match l {
            Loc::Stack(o, _) if o >= PAIR_LOCALS => Some((o - PAIR_LOCALS) / 0x10),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let (live_in, _) = liveness(f);
    let mut changed = false;
    let mut pairs: Vec<((Loc, Loc), usize)> = found.into_iter().collect();
    pairs.sort_by_key(|((a, b), _)| (format!("{a}"), format!("{b}")));
    for ((lo, hi), n) in pairs {
        if live_in.first().is_some_and(|e| e.contains(&lo) || e.contains(&hi)) {
            continue;
        }
        // Each register written once, in one block, by an assignment;
        // read nowhere but in the pair.
        let mut defs = Vec::new();
        let (mut uses_lo, mut uses_hi) = (0, 0);
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                let d = s.defs();
                if d.contains(&lo) || d.contains(&hi) {
                    defs.push((bi, si));
                }
                uses_lo += count_uses(s, lo);
                uses_hi += count_uses(s, hi);
            }
        }
        if uses_lo != n || uses_hi != n || defs.len() != 2 || defs[0].0 != defs[1].0 {
            continue;
        }
        let (bi, first, last) = (defs[0].0, defs[0].1, defs[1].1);
        let blk = &f.blocks[bi];
        let (StmtKind::Assign(l1, e1), StmtKind::Assign(l2, e2)) =
            (&blk.stmts[first].kind, &blk.stmts[last].kind)
        else {
            continue;
        };
        if l1 == l2 {
            continue;
        }
        // The first's value still what it was at the second.
        let mut reads = Vec::new();
        e1.reads(&mut reads);
        let mem = e1.reads_memory() || reads.iter().any(|l| matches!(l, Loc::Stack(..)));
        if blk.stmts[first + 1..last].iter().any(|s| {
            s.defs().iter().any(|x| reads.contains(x) || *x == *l1)
                || mem && matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. })
        }) {
            continue;
        }
        let (vlo, vhi) = if *l1 == lo { (e1.clone(), e2.clone()) } else { (e2.clone(), e1.clone()) };
        let t = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
        next += 1;
        let joined = simplify(Expr::pair(vlo, vhi));
        let blk = &mut f.blocks[bi];
        blk.stmts[first].kind = StmtKind::Nop;
        blk.stmts[last].kind = StmtKind::Assign(t, joined);
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| {
                        if pair_regs(&x) == Some((lo, hi)) {
                            Expr::Loc(t)
                        } else {
                            x
                        }
                    })
                });
            }
        }
        changed = true;
    }
    changed
}

/// `(int32_t)v` or `(int32_t)(v >> 32)` of a 64-bit location: the location.
pub(super) fn half_of(e: &Expr) -> Option<Loc> {
    let Expr::Trunc(x, 4) = e else { return None };
    match &**x {
        Expr::Loc(l) => Some(*l),
        Expr::Bin(BinOp::Shr, y, k, 8) if matches!(**k, Expr::Const(32, _)) => match &**y {
            Expr::Loc(l) => Some(*l),
            _ => None,
        },
        _ => None,
    }
}

/// How many statements write `l`.
pub(super) fn defs_of(blocks: &[Block], l: Loc) -> usize {
    blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| s.defs().contains(&l))
        .count()
}
