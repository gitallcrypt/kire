//! Branches: conditions joined into `&&` and `||`, tests decided on the way,
//! jumps to jumps.

use super::*;

/// A branch on a constant condition is a jump; the block it no longer
/// reaches stays (the printer shows code nothing reaches).
pub fn fold_branches(f: &mut Func) {
    for b in f.blocks.iter_mut() {
        let Some(last) = b.stmts.last_mut() else {
            continue;
        };
        if let StmtKind::Branch(Expr::Const(v, _), t, e) = &last.kind {
            let (target, idx) = if *v != 0 { (*t, 0) } else { (*e, 1) };
            let other = if *v != 0 { *e } else { *t };
            if other != target {
                f.folded_away.insert(other);
            }
            last.kind = StmtKind::Jump(target);
            if b.succs.len() == 2 {
                b.succs = vec![b.succs[idx]];
            }
        }
    }
    f.relink();
}

/// `sqrt` or `sqrtf`, if that is what `c` calls.
fn root_name(c: &Callee, name: &dyn Fn(&Callee) -> Option<String>) -> Option<String> {
    let n = name(c)?;
    let n = n.split('@').next().unwrap_or(&n).to_string();
    matches!(n.as_str(), "sqrt" | "sqrtf").then_some(n)
}

/// The square root `b` takes last, with the instruction, where it puts it
/// and of what, if neither changes before its end.
fn root_taken(b: &Block, name: &dyn Fn(&Callee) -> Option<String>) -> Option<(Loc, String, Expr)> {
    let (at, l, n, x) = b.stmts.iter().enumerate().rev().find_map(|(i, s)| match &s.kind {
        StmtKind::Assign(l, Expr::Call(c, args)) if args.len() == 1 && matches!(**c, Callee::Named(_)) => {
            Some((i, l, root_name(c, name)?, &args[0]))
        }
        _ => None,
    })?;
    let x = x.clone().map(&mut |e| match e {
        Expr::Bits(e, _, true) => *e,
        e => e,
    });
    let mut reads = vec![*l];
    x.reads(&mut reads);
    let kept = !x.reads_memory()
        && reads[1..].iter().all(|r| r != l)
        && b.stmts[at + 1..].iter().all(|s| s.defs().iter().all(|d| !reads.contains(d)));
    kept.then_some((*l, n, x))
}

/// What one side of a branch on a square root's argument does, worked out
/// in what the registers held at its start (see `one_root`).
struct Side {
    /// What it leaves where.
    held: Vec<(Loc, Expr)>,
    /// What the call leaves nothing known in.
    lost: Vec<Loc>,
    ret: Option<Expr>,
    /// The function's name and its argument.
    root: (String, Expr),
    /// The library's function, not the instruction.
    library: bool,
}

/// `b`'s `Side`, if it takes one square root and does nothing else that
/// another could see. `taken`: the root the instruction took before the
/// branch, and where it is.
fn root_side(
    b: &Block,
    name: &dyn Fn(&Callee) -> Option<String>,
    taken: Option<&(Loc, String, Expr)>,
) -> Option<Side> {
    if b.stmts.len() > 32 {
        return None;
    }
    let is_root = |c: &Callee| root_name(c, name);
    let mut s = Side { held: Vec::new(), lost: Vec::new(), ret: None, root: (String::new(), Expr::Const(0, 8)), library: false };
    let overlap = |a: &Loc, b: &Loc| match (a, b) {
        (Loc::Stack(x, n), Loc::Stack(y, m)) => *x < *y + *m as i64 && *y < *x + *n as i64,
        _ => a == b,
    };
    let mut roots = 0;
    if let Some((l, n, x)) = taken {
        s.root = (n.clone(), x.clone());
        s.held.push((*l, Expr::Call(Box::new(Callee::Named(n.clone())), vec![x.clone()])));
        roots = 1;
    }
    for st in &b.stmts {
        // The expression in what the side started with; none where it reads
        // what the call lost, or part of a slot.
        let known = |s: &Side, e: &Expr| -> Option<Expr> {
            let mut ok = true;
            e.walk(&mut |x| match x {
                Expr::Loc(l) => {
                    let whole = s.held.iter().any(|(h, _)| h == l);
                    let part = matches!(l, Loc::Stack(..)) && s.held.iter().any(|(h, _)| overlap(h, l));
                    ok &= whole || !(part || s.lost.contains(l));
                }
                Expr::Unknown(_) => ok = false,
                _ => {}
            });
            ok.then(|| {
                e.clone().map(&mut |x| match x {
                    Expr::Loc(l) => match s.held.iter().find(|(h, _)| *h == l) {
                        Some((_, v)) => v.clone(),
                        None => Expr::Loc(l),
                    },
                    Expr::Bits(x, _, true) => *x,
                    x => x,
                })
            })
        };
        let put = |s: &mut Side, l: &Loc, e: Expr| {
            s.held.retain(|(h, _)| !overlap(h, l));
            s.lost.retain(|h| h != l);
            s.held.push((*l, e));
        };
        match &st.kind {
            StmtKind::Nop | StmtKind::Jump(_) => {}
            StmtKind::Assign(Loc::Flags, e) if !e.has_call() => {}
            StmtKind::Assign(l, Expr::Call(c, args)) => {
                let [x] = &args[..] else { return None };
                let n = is_root(c)?;
                let x = known(&s, x)?;
                roots += 1;
                s.root = (n.clone(), x.clone());
                put(&mut s, l, Expr::Call(Box::new(Callee::Named(n)), vec![x]));
            }
            StmtKind::Call { ret: Some(l), ret2: None, callee, args, clobbers, tail, .. } => {
                let [x] = &args[..] else { return None };
                let n = is_root(callee)?;
                let x = known(&s, x)?;
                roots += 1;
                s.root = (n.clone(), x.clone());
                s.library = true;
                s.held.retain(|(h, _)| !clobbers.contains(h));
                s.lost.extend(clobbers.iter().copied());
                let v = Expr::Call(Box::new(Callee::Named(n)), vec![x]);
                if *tail {
                    s.ret = Some(v);
                } else {
                    put(&mut s, l, v);
                }
            }
            StmtKind::Assign(l, e) if !e.has_call() => {
                let v = known(&s, e)?;
                put(&mut s, l, v);
            }
            StmtKind::Return(Some(e)) if !e.has_call() => s.ret = Some(known(&s, e)?),
            _ => return None,
        }
    }
    (roots == 1).then_some(s)
}

/// `sqrt(x)` with math that sets `errno`, which C has by default: the
/// instruction where `x` isn't negative, the library's function, which sets
/// it, where `x` is (`if (x >= 0.0) { y = sqrt(x); } else { y = sqrt(x);
/// }`, with the registers the function needs not keep put away around it).
/// One call in the source: the branch goes, with the instruction's side
/// kept, where the two leave the same. `name` says what a call calls.
/// Change 1111.
pub fn one_root(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) -> bool {
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        let b = &f.blocks[bi];
        let Some(StmtKind::Branch(c, t, e)) = b.stmts.last().map(|s| &s.kind) else {
            continue;
        };
        if c.has_call() {
            continue;
        }
        let (t, e) = (*t, *e);
        let (Some(ti), Some(ei)) = (f.index_of(t), f.index_of(e)) else { continue };
        let (tb, eb) = (&f.blocks[ti], &f.blocks[ei]);
        if ti == ei {
            continue;
        }
        // (Or the instruction before the branch and the function where what
        // it gave is no number: `y = sqrt(x); if (y != y) y = sqrt(x);`,
        // clang's for RISC-V and AArch64.)
        let taken = root_taken(b, name);
        let taken = taken.as_ref();
        let none = Block { start: 0, stmts: Vec::new(), succs: Vec::new(), preds: Vec::new() };
        let sides = if taken.is_some() && tb.preds == [bi] && tb.succs == [ei] {
            (root_side(tb, name, None), root_side(&none, name, taken))
        } else if taken.is_some() && eb.preds == [bi] && eb.succs == [ti] {
            (root_side(&none, name, taken), root_side(eb, name, None))
        } else if tb.preds != [bi] || eb.preds != [bi] || tb.succs != eb.succs || tb.succs.len() > 1 {
            continue;
        } else if taken.is_some() {
            match (root_side(tb, name, None), root_side(eb, name, None)) {
                (Some(x), _) if x.library => (Some(x), root_side(eb, name, taken)),
                (_, Some(y)) if y.library => (root_side(tb, name, taken), Some(y)),
                _ => continue,
            }
        } else {
            (root_side(tb, name, None), root_side(eb, name, None))
        };
        let (Some(x), Some(y)) = sides else { continue };
        if x.library == y.library || x.root != y.root || x.ret != y.ret {
            continue;
        }
        let (own, library, keep, gone) = if x.library { (&y, &x, e, ti) } else { (&x, &y, t, ei) };
        // What a side left alone is what it started with. (What the function
        // lost nothing reads after it; nor a slot only its side wrote, and a
        // number compared with and lost is loaded anew.)
        let compared = |l: &Loc| b.stmts.iter().any(|s| s.uses().contains(l));
        let left = |s: &Side, l: &Loc| match s.held.iter().find(|(h, _)| h == l) {
            Some((_, v)) => v.clone(),
            None => Expr::Loc(*l),
        };
        let same = x.ret.is_some()
            || own
                .held
                .iter()
                .all(|(l, v)| library.lost.contains(l) || left(library, l) == *v)
                && library.held.iter().all(|(l, v)| {
                    left(own, l) == *v
                        || matches!(l, Loc::Stack(..)) && matches!(v, Expr::Loc(_))
                        || matches!(v, Expr::FConst(..)) && compared(l)
                        // (The register the function returns in, where the
                        // root is wanted in another.)
                        || matches!(v, Expr::Call(..))
                            && own.held.iter().any(|(o, w)| w == v && left(library, o) == *v)
                });
        if !same {
            continue;
        }
        let last = f.blocks[bi].stmts.len() - 1;
        f.blocks[bi].stmts[last].kind = StmtKind::Jump(keep);
        f.blocks[bi].succs = f.index_of(keep).into_iter().collect();
        f.blocks[gone].stmts.clear();
        f.blocks[gone].succs.clear();
        changed = true;
    }
    if changed {
        f.relink();
    }
    changed
}

/// The flags set at the end of a block, read by a branch in a block that
/// only that block leads to (`test esi, esi; jle L; ...; L: jne M`), are
/// substituted there too, so the branch reads as a comparison.
pub(super) fn flags_across(f: &mut Func) -> bool {
    let mut changed = false;
    // (Blocks nothing reaches, as padding after a return can be (`ret;
    // jmp L`), don't count among a block's predecessors.)
    let mut live = vec![false; f.blocks.len()];
    let mut roots = vec![0];
    roots.extend(
        f.entry_notes
            .keys()
            .chain(f.entry_seeds.keys())
            .filter_map(|a| f.index_of(*a)),
    );
    for r in roots {
        for b in f.rpo_from(r) {
            live[b] = true;
        }
    }
    for bi in 0..f.blocks.len() {
        // The last flags definition in the block, if what it reads isn't
        // changed after it.
        let b = &f.blocks[bi];
        let Some(i) = b.stmts.iter().rposition(|s| s.defs().contains(&Loc::Flags)) else {
            continue;
        };
        let StmtKind::Assign(Loc::Flags, e) = &b.stmts[i].kind else {
            continue;
        };
        // A comparison with memory moves too when nothing in between can
        // write memory.
        let mem = e.reads_memory();
        let may_store = |s: &Stmt| {
            !matches!(
                s.kind,
                StmtKind::Assign(..) | StmtKind::Nop | StmtKind::Branch(..) | StmtKind::Jump(_)
            )
        };
        let e = e.clone();
        let mut reads = Vec::new();
        e.reads(&mut reads);
        let clean = b.stmts[i + 1..].iter().all(|s| {
            let d = s.defs();
            !reads.iter().any(|r| d.contains(r)) && !(mem && may_store(s))
        });
        if !clean {
            continue;
        }
        let succs = b.succs.clone();
        for s in succs {
            if s == bi
                || f.blocks[s]
                    .preds
                    .iter()
                    .any(|&p| p != bi && !(dead_jump(&f.blocks[p]) && !live[p]))
            {
                continue;
            }
            let sb = &mut f.blocks[s];
            for k in 0..sb.stmts.len() {
                let uses = count_uses(&sb.stmts[k], Loc::Flags);
                let defs = sb.stmts[k].defs();
                if uses > 0 && uses < 2 {
                    let blocked = sb.stmts[..k].iter().any(|x| {
                        let d = x.defs();
                        reads.iter().any(|r| d.contains(r)) || (mem && may_store(x))
                    });
                    if !blocked {
                        sb.stmts[k].map_exprs(&mut |x| x.subst(Loc::Flags, &e));
                        changed = true;
                    }
                }
                if defs.contains(&Loc::Flags) || uses > 0 {
                    break;
                }
            }
        }
    }
    changed
}

/// A block that only jumps (`jmp L` as padding after a `ret`).
pub(super) fn dead_jump(b: &Block) -> bool {
    b.stmts
        .iter()
        .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
}

/// `if (a) goto T; if (b) goto T;` is `if (a || b) goto T;` (and the same
/// for `&&`): a block that is only a branch, reached only from another
/// branch, folds into it.
pub fn merge_conditions(f: &mut Func) {
    use crate::decompile::simplify::simplify;
    let only_branch = |b: &Block| {
        let n = b.stmts.len();
        n > 0
            && matches!(b.stmts[n - 1].kind, StmtKind::Branch(..))
            && b.stmts[..n - 1]
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop))
    };
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 1000 {
        changed = false;
        rounds += 1;
        for a in 0..f.blocks.len() {
            let Some(StmtKind::Branch(c1, ..)) = f.blocks[a].stmts.last().map(|s| &s.kind) else {
                continue;
            };
            if f.blocks[a].succs.len() != 2 {
                continue;
            }
            let c1 = c1.clone();
            let (t1, f1) = (f.blocks[a].succs[0], f.blocks[a].succs[1]);
            for (b, a_true) in [(f1, false), (t1, true)] {
                if b == a
                    || f.blocks[b].preds != [a]
                    || !only_branch(&f.blocks[b])
                    || f.blocks[b].succs.len() != 2
                {
                    continue;
                }
                let Some(StmtKind::Branch(c2, ..)) = f.blocks[b].stmts.last().map(|s| &s.kind) else {
                    continue;
                };
                let c2 = c2.clone();
                let (t2, f2) = (f.blocks[b].succs[0], f.blocks[b].succs[1]);
                let other = if a_true { f1 } else { t1 };
                // (condition, true target, false target)
                let merged = if !a_true && t2 == t1 {
                    Some((Expr::LOr(Box::new(c1.clone()), Box::new(c2)), t1, f2))
                } else if !a_true && f2 == t1 {
                    Some((
                        Expr::LOr(Box::new(c1.clone()), Box::new(Expr::lnot(c2))),
                        t1,
                        t2,
                    ))
                } else if a_true && f2 == other {
                    Some((Expr::LAnd(Box::new(c1.clone()), Box::new(c2)), t2, other))
                } else if a_true && t2 == other {
                    Some((
                        Expr::LAnd(Box::new(c1.clone()), Box::new(Expr::lnot(c2))),
                        f2,
                        other,
                    ))
                } else {
                    None
                };
                let Some((c, t, e)) = merged else { continue };
                if t == e || t == b || e == b {
                    continue;
                }
                let (ta, ea) = (f.blocks[t].start, f.blocks[e].start);
                // Move b's statements (their addresses) into a's branch.
                let moved: Vec<Stmt> = std::mem::take(&mut f.blocks[b].stmts);
                if let Some(last) = f.blocks[a].stmts.last_mut() {
                    for s in moved {
                        last.addrs.extend(s.addrs);
                    }
                    last.kind = StmtKind::Branch(simplify(c), ta, ea);
                }
                f.blocks[a].succs = vec![t, e];
                f.blocks[b].succs.clear();
                f.relink();
                changed = true;
                break;
            }
        }
    }
}

/// A decision taken by several tests with nothing between them, however
/// they branch among themselves, that ends in one of two places: one
/// condition (`if (c == 127 || (c > 64 ? !bit : c <= 44)) A; else B;`).
/// The tests after the first are blocks that only branch, entered only
/// from the first and each other; `&&`, `||` and `!` keep each test
/// evaluated on the paths it was (`?:` where neither fits, once at most).
/// Without it the shared target is placed under one test and jumped to
/// from the others.
pub fn merge_condition_regions(f: &mut Func) {
    use crate::decompile::simplify::simplify;
    enum Val {
        True,
        False,
        E(Expr),
    }
    fn ite(c: Expr, x: Val, y: Val, selects: &mut usize) -> Val {
        let b = Box::new;
        match (x, y) {
            (Val::True, Val::False) => Val::E(c),
            (Val::False, Val::True) => Val::E(Expr::lnot(c)),
            (Val::E(x), Val::False) => Val::E(Expr::LAnd(b(c), b(x))),
            (Val::True, Val::E(y)) => Val::E(Expr::LOr(b(c), b(y))),
            (Val::False, Val::E(y)) => Val::E(Expr::LAnd(b(Expr::lnot(c)), b(y))),
            (Val::E(x), Val::True) => Val::E(Expr::LOr(b(Expr::lnot(c)), b(x))),
            (Val::E(x), Val::E(y)) => {
                *selects += 1;
                Val::E(Expr::Select(b(c), b(x), b(y)))
            }
            (x, _) => x,
        }
    }
    // Through blocks that only jump on.
    fn on(f: &Func, mut x: usize) -> usize {
        for _ in 0..8 {
            let b = &f.blocks[x];
            if x == 0
                || b.succs.len() != 1
                || b.succs[0] == x
                || !b
                    .stmts
                    .iter()
                    .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
            {
                break;
            }
            x = b.succs[0];
        }
        x
    }
    // The condition for reaching `t` from `x`, from the tests in order.
    fn value(
        f: &Func,
        x: usize,
        t: usize,
        e: usize,
        selects: &mut usize,
        tests: &mut usize,
    ) -> Val {
        let x = on(f, x);
        if x == t {
            return Val::True;
        }
        if x == e {
            return Val::False;
        }
        *tests += 1;
        if *tests > 10 {
            return Val::False;
        }
        let (s0, s1) = (f.blocks[x].succs[0], f.blocks[x].succs[1]);
        let v0 = value(f, s0, t, e, selects, tests);
        let v1 = value(f, s1, t, e, selects, tests);
        let Some(StmtKind::Branch(c, ..)) = f.blocks[x].stmts.last().map(|s| &s.kind) else {
            unreachable!()
        };
        ite(c.clone(), v0, v1, selects)
    }
    let only_branch = |b: &Block| {
        let n = b.stmts.len();
        n > 0
            && matches!(b.stmts[n - 1].kind, StmtKind::Branch(..))
            && b.stmts[..n - 1]
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop))
            && b.succs.len() == 2
            && b.succs[0] != b.succs[1]
    };
    let pads: HashSet<u64> = f.entry_seeds.keys().copied().collect();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 100 {
        changed = false;
        rounds += 1;
        for a in 0..f.blocks.len() {
            let blk = &f.blocks[a];
            if blk.succs.len() != 2
                || blk.succs[0] == blk.succs[1]
                || blk.succs.contains(&a)
                || !matches!(
                    blk.stmts.last().map(|s| &s.kind),
                    Some(StmtKind::Branch(..))
                )
            {
                continue;
            }
            // Grow the tests from `a`, keeping the largest set with two
            // ways out.
            let mut region: Vec<usize> = Vec::new();
            let mut best: Option<(Vec<usize>, Vec<usize>)> = None;
            loop {
                let mut exits: Vec<usize> = Vec::new();
                for &x in std::iter::once(&a).chain(&region) {
                    for &s in &f.blocks[x].succs {
                        let s = on(f, s);
                        if s != a && !region.contains(&s) && !exits.contains(&s) {
                            exits.push(s);
                        }
                    }
                }
                if exits.len() == 2 && !region.is_empty() {
                    best = Some((region.clone(), exits.clone()));
                }
                if region.len() >= 8 {
                    break;
                }
                let next = exits.iter().copied().find(|&x| {
                    x != 0
                        && x != a
                        && only_branch(&f.blocks[x])
                        && !pads.contains(&f.blocks[x].start)
                        && !f.blocks[x].succs.contains(&a)
                        && f.blocks[x].preds.iter().all(|&p| {
                            p == a
                                || region.contains(&p)
                                || (on(f, p) == x
                                    && f.blocks[p]
                                        .preds
                                        .iter()
                                        .all(|q| *q == a || region.contains(q)))
                        })
                });
                match next {
                    Some(x) => region.push(x),
                    None => break,
                }
            }
            let Some((region, exits)) = best else {
                continue;
            };
            let (t, e) = (exits[0], exits[1]);
            let mut selects = 0;
            let mut tests = 0;
            let Val::E(c) = value(f, a, t, e, &mut selects, &mut tests) else {
                continue;
            };
            // (Shared tests are repeated in the condition: not too many;
            // one `?:` in it at most, counting those of tests merged
            // before.)
            let mut all_selects = 0;
            c.walk(&mut |x| {
                if matches!(x, Expr::Select(..)) {
                    all_selects += 1;
                }
            });
            if selects > 1 || all_selects > 1 || tests > 10 {
                continue;
            }
            let (ta, ea) = (f.blocks[t].start, f.blocks[e].start);
            let mut addrs = Vec::new();
            for &x in &region {
                for s in std::mem::take(&mut f.blocks[x].stmts) {
                    addrs.extend(s.addrs);
                }
                f.blocks[x].succs.clear();
            }
            if let Some(last) = f.blocks[a].stmts.last_mut() {
                last.addrs.extend(addrs);
                last.kind = StmtKind::Branch(simplify(c), ta, ea);
            }
            f.blocks[a].succs = vec![t, e];
            f.relink();
            changed = true;
        }
    }
}

/// A jump through a table whose address is worked out into the register
/// the index was in (`movzx edx, dl; movsxd rdx, [rcx+rdx*4]; add rdx,
/// rcx; jmp rdx`): the address in a variable of its own, so that the
/// `switch` is on the register's value before (it was printed on the
/// address: `rdx = table + table[(uint8_t)rdx]; switch ((uint8_t)rdx)`).
pub fn split_jump_targets(f: &mut Func) {
    let mut next: HashMap<u8, u16> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Web(r, n) = l {
                    let e = next.entry(r).or_insert(1);
                    *e = (*e).max(n + 1);
                }
            }
        }
    }
    for b in &mut f.blocks {
        let Some(last) = b.stmts.len().checked_sub(1) else {
            continue;
        };
        let StmtKind::IndirectJump(Expr::Loc(l), targets) = &b.stmts[last].kind else {
            continue;
        };
        if targets.is_empty() {
            continue;
        }
        let l = *l;
        let Some(r) = l.reg_base() else { continue };
        let Some(i) = b.stmts[..last].iter().rposition(|s| s.defs().contains(&l)) else {
            continue;
        };
        let StmtKind::Assign(dst, x) = &b.stmts[i].kind else {
            continue;
        };
        let mut reads = Vec::new();
        x.reads(&mut reads);
        // (Only where it reads what it writes, and nothing in between
        // reads the address.)
        if *dst != l
            || !reads.contains(&l)
            || b.stmts[i + 1..last].iter().any(|s| s.uses().contains(&l))
        {
            continue;
        }
        // (From 1: value 0 is the register's own name.)
        let n = next.entry(r).or_insert(1);
        let new = Loc::Web(r, *n);
        *n += 1;
        let x = x.clone();
        b.stmts[i].kind = StmtKind::Assign(new, x);
        if let StmtKind::IndirectJump(e, _) = &mut b.stmts[last].kind {
            *e = Expr::Loc(new);
        }
    }
}

/// Jumps through one table of labels from many places (an interpreter that
/// dispatches again at the end of each opcode's code, GNU C's `goto
/// *table[op]`: qjs's `JS_CallInternal`, gcc Lua's `luaV_execute`): one
/// block does the jump, the others set its index and go there. The
/// handlers then become one `switch` in a loop, not a `switch` at every
/// place that jumps (each with a `goto` per entry: 54,461 in qjs).
/// Only where every place reads the same table the same way, by an index
/// that differs (checked by putting a variable in its place).
pub fn merge_dispatch(f: &mut Func) {
    if crate::switches::on("KIRE_NO_DISPATCH_MERGE") {
        return;
    }
    let mut groups: BTreeMap<Vec<u64>, Vec<usize>> = BTreeMap::new();
    for (i, b) in f.blocks.iter().enumerate() {
        if let Some(StmtKind::IndirectJump(_, ts)) = b.stmts.last().map(|s| &s.kind)
            && ts.len() >= 8
        {
            groups.entry(ts.clone()).or_default().push(i);
        }
    }
    groups.retain(|_, v| v.len() >= 2);
    if groups.is_empty() {
        return;
    }
    let mut next: HashMap<u8, u16> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Web(r, n) = l {
                    let e = next.entry(r).or_insert(1);
                    *e = (*e).max(n + 1);
                }
            }
        }
    }
    let mut changed = false;
    for (targets, sites) in groups {
        // Each place: the address it jumps to worked out in full, the
        // statement that worked it out (dropped), its index.
        let mut info = Vec::new();
        for &b in &sites {
            let stmts = &f.blocks[b].stmts;
            let last = stmts.len() - 1;
            let StmtKind::IndirectJump(e, _) = &stmts[last].kind else {
                continue;
            };
            let mut x = e.clone();
            let mut def = None;
            if let Expr::Loc(l) = e
                && let Some(i) = stmts[..last].iter().rposition(|s| s.defs().contains(l))
                && let StmtKind::Assign(_, v) = &stmts[i].kind
                && !v.has_call()
            {
                let mut reads = Vec::new();
                v.reads(&mut reads);
                let changed_after = stmts[i + 1..last]
                    .iter()
                    .any(|s| s.defs().iter().any(|d| reads.contains(d)) || s.uses().contains(l));
                if !changed_after {
                    x = v.clone();
                    def = Some(i);
                }
            }
            // (The index the table is read with.)
            let Some(idx) = x.scaled_index() else {
                info.clear();
                break;
            };
            info.push((b, x, idx, def));
        }
        if info.len() != sites.len() {
            continue;
        }
        // The variable for the index: a value of a register some place's
        // index is in (a value of its own whatever the register: only its
        // name comes from it).
        let mut reg = None;
        for (_, _, idx, _) in &info {
            idx.walk(&mut |e| {
                if reg.is_none()
                    && let Expr::Loc(l) = e
                {
                    reg = l.reg_base();
                }
            });
        }
        let reg = reg.unwrap_or(0);
        let n = next.entry(reg).or_insert(1);
        let w = Loc::Web(reg, *n);
        let put = |x: &Expr, idx: &Expr| {
            x.clone()
                .map(&mut |e| if &e == idx { Expr::Loc(w) } else { e })
        };
        let template = put(&info[0].1, &info[0].2);
        if info.iter().any(|(_, x, idx, _)| put(x, idx) != template) {
            continue;
        }
        *n += 1;
        // The block that jumps: at an address no block starts at (the
        // first place's jump, or just past it).
        let Some(first_jump) = f.blocks[info[0].0].stmts.last().cloned() else { continue };
        let mut at = first_jump
            .addrs
            .first()
            .copied()
            .unwrap_or(f.blocks[info[0].0].start);
        while f.index_of(at).is_some() {
            at += 1;
        }
        for (b, _, idx, def) in &info {
            let stmts = &mut f.blocks[*b].stmts;
            let Some(jump) = stmts.pop() else { continue };
            let set = StmtKind::Assign(w, idx.clone());
            match def {
                Some(i) => stmts[*i].kind = set,
                None => stmts.push(Stmt {
                    kind: set,
                    addrs: jump.addrs.clone(),
                }),
            }
            stmts.push(Stmt {
                kind: StmtKind::Jump(at),
                addrs: jump.addrs,
            });
        }
        f.blocks.push(Block {
            start: at,
            stmts: vec![Stmt {
                kind: StmtKind::IndirectJump(template, targets),
                addrs: first_jump.addrs,
            }],
            succs: Vec::new(),
            preds: Vec::new(),
        });
        changed = true;
    }
    if changed {
        f.link();
    }
}
