//! Code of MSVC's C++ standard library that the compiler put inline, as
//! what the source has: the readable view only (`inlined` has libstdc++'s).
//! Change 1088, `KIRE_INLINED_LIBRARY_KEPT`.
//!
//! - `std::_Deallocate`, in everything that frees what a container holds:
//!   `if (bytes >= 0x1000) { q = ((void**)p)[-1]; if (p - q - 8 > 31)
//!   _invalid_parameter_noinfo_noreturn(); p = q; } free(p);`: what is
//!   large was allocated with a place to align it, and is freed from where
//!   that began. `free(p);`
//! - `if (s._Myres >= 16) free(s._Ptr); s._Mysize = 0; s._Myres = 15;
//!   s._Buf[0] = 0;`, or without the stores: `std::string::~string(&s);`
//! - The three stores alone: `std::string::string(&s);`, an empty one.
//!
//! By their shape and constants (4,096, 31, 16, 15), so without names or
//! types too.

use super::inlined::{DROP, MAKE};
use super::ir::{BinOp, Callee, CmpOp, Expr, Loc, Stmt, StmtKind, sign_extend};
use super::{Ctx, passes::Func};

type At = (Option<Expr>, i64);

fn at(e: &Expr) -> At {
    match e {
        Expr::StackAddr(o) => (None, *o),
        Expr::Bin(BinOp::Add, a, k, _) if let Expr::Const(k, w) = **k => {
            let (b, o) = at(a);
            (b, o + sign_extend(k, w))
        }
        e => (Some(e.clone()), 0),
    }
}

fn addr((b, o): &At, full: u8) -> Expr {
    match b {
        None => Expr::StackAddr(*o),
        Some(b) if *o == 0 => b.clone(),
        Some(b) => Expr::bin(BinOp::Add, b.clone(), Expr::c(*o as u64, full), full),
    }
}

/// The pointer-sized value read, where it is.
fn read(e: &Expr, full: u8) -> Option<At> {
    match e {
        Expr::Loc(Loc::Stack(o, w)) if *w == full => Some((None, *o)),
        Expr::Load(a, w, false) if *w == full => Some(at(a)),
        _ => None,
    }
}

fn stored(s: &StmtKind) -> Option<(At, &Expr, u8)> {
    match s {
        StmtKind::Assign(Loc::Stack(o, w), v) => Some(((None, *o), v, *w)),
        StmtKind::Store(a, v, w) => Some((at(a), v, *w)),
        _ => None,
    }
}

/// Rewrites `f`; whether anything changed.
pub(crate) fn as_source(f: &mut Func, ctx: &Ctx) -> bool {
    if ctx.platform != super::consts::Platform::Windows || ctx.rust || crate::switches::on("KIRE_INLINED_LIBRARY_KEPT") {
        return false;
    }
    let freed = unwrapped(f);
    let mut changed = !freed.is_empty();
    let known = numbers(f);
    changed |= dropped(f, &freed, &known, ctx);
    changed |= emptied(f, &known);
    changed
}

fn frees(ctx: &Ctx, c: &Callee) -> bool {
    let name = match c {
        Callee::Named(n) => Some(n.clone()),
        Callee::Addr(a) => (ctx.name_at)(*a),
        Callee::Ptr(_) => ctx.via(c).and_then(|a| (ctx.name_at)(a)),
    };
    name.is_some_and(|n| n == "free" || n == "delete" || n.starts_with("??3@") || n.starts_with("operator delete"))
}

/// A branch's condition as `x < k`, unsigned: x, k, and where it goes when
/// so and when not.
fn below(f: &Func, b: usize) -> Option<(&Expr, u64, usize, usize)> {
    let StmtKind::Branch(Expr::Cmp(op, x, k, _), _, _) = &f.blocks[b].stmts.last()?.kind else { return None };
    let Expr::Const(k, _) = **k else { return None };
    let [t, e] = f.blocks[b].succs[..] else { return None };
    Some(match op {
        CmpOp::Ult => (x, k, t, e),
        CmpOp::Ule => (x, k.checked_add(1)?, t, e),
        CmpOp::Uge => (x, k, e, t),
        CmpOp::Ugt => (x, k.checked_add(1)?, e, t),
        _ => return None,
    })
}

/// Registers that hold one number wherever they are set (`xor esi, esi`
/// before a run of stores).
type Numbers = crate::hmap::HashMap<Loc, Option<u64>>;

fn numbers(f: &Func) -> Numbers {
    let mut out = Numbers::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        let k = match &s.kind {
            StmtKind::Assign(Loc::Reg(_), Expr::Const(k, _)) => Some(*k),
            _ => None,
        };
        for d in s.defs() {
            let e = out.entry(d).or_insert(k);
            if *e != k {
                *e = None;
            }
        }
    }
    out
}

fn number(e: &Expr, known: &Numbers) -> Option<u64> {
    match e {
        Expr::Const(k, _) => Some(*k),
        Expr::Loc(l) => known.get(l).copied().flatten(),
        Expr::Trunc(x, w) => Some(number(x, known)? & (u64::MAX >> (64 - 8 * u32::from(*w).clamp(1, 8)))),
        Expr::Zext(x, ..) => number(x, known),
        _ => None,
    }
}

fn live(s: &&Stmt) -> bool {
    !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..))
}

/// Block `b` goes straight to `to`; `gone`, which only it reached, hold
/// nothing any more.
fn straight(f: &mut Func, b: usize, to: usize, gone: &[usize]) {
    let start = f.blocks[to].start;
    for &g in gone {
        for s in &mut f.blocks[g].stmts {
            s.kind = StmtKind::Nop;
        }
        for s in std::mem::take(&mut f.blocks[g].succs) {
            f.blocks[s].preds.retain(|&p| p != g);
        }
        f.blocks[g].preds.clear();
    }
    if let Some(last) = f.blocks[b].stmts.last_mut() {
        last.kind = StmtKind::Jump(start);
    }
    for s in std::mem::replace(&mut f.blocks[b].succs, vec![to]) {
        if s != to && !gone.contains(&s) {
            f.blocks[s].preds.retain(|&p| p != b);
        }
    }
    if !f.blocks[to].preds.contains(&b) {
        f.blocks[to].preds.push(b);
    }
}

/// `std::_Deallocate`'s test for what was allocated aligned left out: the
/// blocks that free, then.
fn unwrapped(f: &mut Func) -> Vec<usize> {
    let full = f.full;
    let mut out = Vec::new();
    for g in 0..f.blocks.len() {
        // `p - q - 8 > 31`, to a block that doesn't come back.
        let Some((x, 32, fine, bad)) = below(f, g) else { continue };
        let [b] = f.blocks[g].preds[..] else { continue };
        if !f.blocks[bad].succs.is_empty() || !f.blocks[bad].stmts.iter().any(|s| matches!(s.kind, StmtKind::NoReturn)) {
            continue;
        }
        let (Some(Expr::Bin(BinOp::Sub, p, q, _)), o) = at(x) else { continue };
        if o != -i64::from(full) {
            continue;
        }
        // All it does: q read from just before the block. (And how much is
        // freed, for a `delete` told: with the place to align it.)
        let more = |st: &&Stmt| {
            !matches!(&st.kind, StmtKind::Assign(d @ Loc::Reg(_), v)
                if at(v) == (Some(Expr::Loc(*d)), 31 + i64::from(full)))
        };
        let mut only = f.blocks[g].stmts.iter().filter(live).filter(more);
        let before = |e: &Expr| matches!(read(e, full), Some((Some(Expr::Loc(_) | Expr::Load(..)), o)) if o == -i64::from(full));
        let plain = match (only.next().map(|s| &s.kind), only.next()) {
            (Some(StmtKind::Assign(d, v)), None) => before(v) && *q == Expr::Loc(*d),
            (None, _) => before(&q),
            _ => false,
        };
        if !plain || !matches!(*p, Expr::Loc(_) | Expr::Load(..)) {
            continue;
        }
        // Then it is freed: where the other way goes too, perhaps past a
        // copy of q.
        let Some((_, 0x1000, small, large)) = below(f, b) else { continue };
        if large != g || small == g {
            continue;
        }
        let mut gone = vec![g];
        if fine != small {
            let copy = &f.blocks[fine];
            let mut only = copy.stmts.iter().filter(live);
            if copy.preds != [g]
                || copy.succs != [small]
                || !matches!(only.next().map(|s| &s.kind), Some(StmtKind::Assign(Loc::Reg(_) | Loc::Stack(..), _)))
                || only.next().is_some()
            {
                continue;
            }
            gone.push(fine);
        }
        straight(f, b, small, &gone);
        if f.blocks[bad].preds.is_empty() {
            for s in &mut f.blocks[bad].stmts {
                s.kind = StmtKind::Nop;
            }
        }
        out.push(small);
    }
    out
}

/// The string `s`'s three members as an empty one has them: the places
/// they are stored, in `stmts[from..]`, before anything else that isn't
/// plainly apart from them.
fn tidied(stmts: &[Stmt], from: usize, s: &At, full: u8, known: &Numbers) -> Option<[usize; 3]> {
    let w = i64::from(full);
    let mut found = [None; 3];
    for (j, st) in stmts.iter().enumerate().skip(from).take(12) {
        if let Some((d, v, n)) = stored(&st.kind)
            && d.0 == s.0
            && let Some(k) = number(v, known)
            && let Some(i) = [(16, 0, full), (16 + w, 15, full), (0, 0, 1)].iter().position(|m| (d.1 - s.1, k, n) == *m)
        {
            found[i].get_or_insert(j);
            if let [Some(a), Some(b), Some(c)] = found {
                return Some([a, b, c]);
            }
            continue;
        }
        match &st.kind {
            StmtKind::Nop => {}
            StmtKind::Assign(Loc::Reg(r), v) if !v.has_call() => {
                // (Not where the string is said to be.)
                if s.0.as_ref().is_some_and(|b| b.count_loc(Loc::Reg(*r)) > 0) {
                    return None;
                }
            }
            k if stored(k).is_some_and(|(d, v, _)| d.0 == s.0 && !v.has_call() && !(s.1..s.1 + 16 + 2 * w).contains(&d.1)) => {}
            _ => return None,
        }
    }
    None
}

/// `if (s._Myres >= 16) free(s._Ptr);`, and the stores that may follow:
/// the destructor.
fn dropped(f: &mut Func, freed: &[usize], known: &Numbers, ctx: &Ctx) -> bool {
    let full = f.full;
    let w = i64::from(full);
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let Some((cap, 16, join, long)) = below(f, b) else { continue };
        if join == long || f.blocks[long].preds != [b] {
            continue;
        }
        // The capacity, read here (or said where it is).
        let cap = match cap {
            Expr::Loc(l @ Loc::Reg(_)) => f.blocks[b].stmts.iter().rev().find_map(|s| match &s.kind {
                StmtKind::Assign(d, v) if d == l => Some(read(v, full)),
                _ if s.defs().contains(l) => Some(None),
                _ => None,
            }),
            c => Some(read(c, full)),
        };
        let Some(Some((base, o))) = cap else { continue };
        let s: At = (base, o - 16 - w);
        // The way that frees: to where both meet, freeing what `s` starts
        // with and nothing else.
        let mut way = vec![long];
        let mut end = long;
        while let [n] = f.blocks[end].succs[..]
            && n != join
            && f.blocks[n].preds == [end]
            && way.len() < 4
        {
            way.push(n);
            end = n;
        }
        if f.blocks[end].succs != [join] {
            continue;
        }
        let mut holds: Vec<Loc> = Vec::new();
        let mut calls = 0;
        let fine = way.iter().flat_map(|&i| &f.blocks[i].stmts).filter(live).all(|st| match &st.kind {
            StmtKind::Assign(d @ Loc::Reg(_), v) => {
                let its = read(v, full).as_ref() == Some(&s) || matches!(v, Expr::Loc(l) if holds.contains(l));
                if its {
                    holds.push(*d);
                }
                // (Its size, for a `delete` that takes one.)
                its || !v.has_call() && calls == 0
            }
            StmtKind::Call { args, ret: None, .. } => {
                calls += 1;
                args.first().is_some_and(|p| read(p, full).as_ref() == Some(&s) || matches!(p, Expr::Loc(l) if holds.contains(l)))
            }
            _ => false,
        });
        if !fine || calls != 1 {
            continue;
        }
        // (What frees says so by `_Deallocate`, or else by its name.)
        let names = |i: &usize| f.blocks[*i].stmts.iter().any(|s| matches!(&s.kind, StmtKind::Call { callee, .. } if frees(ctx, callee)));
        if !way.iter().any(|i| freed.contains(i) || names(i)) {
            continue;
        }
        // What it sets and nothing after reads is gone with it; what is
        // read is not.
        let call = way
            .iter()
            .flat_map(|&i| &f.blocks[i].stmts)
            .find(|s| matches!(s.kind, StmtKind::Call { .. }))
            .cloned();
        let Some(mut call) = call else { continue };
        if let StmtKind::Call { callee, args, tail, .. } = &mut call.kind {
            *callee = Callee::Named(DROP.into());
            *args = vec![addr(&s, full)];
            *tail = false;
        }
        straight(f, b, join, &way);
        let last = f.blocks[b].stmts.len() - 1;
        f.blocks[b].stmts.insert(last, call);
        // The stores after it: the destructor's own.
        if f.blocks[join].preds == [b]
            && let Some(own) = tidied(&f.blocks[join].stmts, 0, &s, full, known)
        {
            for j in own {
                f.blocks[join].stmts[j].kind = StmtKind::Nop;
            }
        }
        changed = true;
    }
    changed
}

/// An empty string made: its length 0, its capacity 15, a NUL.
fn emptied(f: &mut Func, known: &Numbers) -> bool {
    let full = f.full;
    let mut changed = false;
    for b in &mut f.blocks {
        for i in 0..b.stmts.len() {
            let Some((d, v, w)) = stored(&b.stmts[i].kind) else { continue };
            let Some(k) = number(v, known) else { continue };
            // (From whichever is first.)
            let first = [(16, 0, full), (16 + i64::from(full), 15, full), (0, 0, 1)];
            let Some(s) = first
                .iter()
                .filter(|m| (k, w) == (m.1, m.2))
                .map(|m| (d.0.clone(), d.1 - m.0))
                .find(|s| tidied(&b.stmts, i, s, full, known).is_some_and(|own| own.contains(&i)))
            else {
                continue;
            };
            let own = tidied(&b.stmts, i, &s, full, known).unwrap_or([i; 3]);
            let last = own.iter().copied().max().unwrap_or(i);
            let to = addr(&s, full);
            // (Its characters' place set to 0 whole before that.)
            for st in &mut b.stmts[i.saturating_sub(4)..i] {
                if stored(&st.kind).is_some_and(|(d, v, w)| {
                    d.0 == s.0 && (s.1..=s.1 + 16 - i64::from(w)).contains(&d.1) && number(v, known) == Some(0)
                }) {
                    st.kind = StmtKind::Nop;
                }
            }
            for j in own {
                b.stmts[j].kind = StmtKind::Nop;
            }
            b.stmts[last].kind = super::inlined::call(MAKE, vec![to]);
            changed = true;
        }
    }
    changed
}
