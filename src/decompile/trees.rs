//! A sparse `switch` the compiler made a tree of comparisons of (`x > 40 ?
//! x > 52 ? x == 53 ...`): blocks that do nothing but test one value
//! against constants, entered at one of them. Which values lead to which
//! code is worked out from the tests, as sets of ranges, and the first
//! block jumps by them, as through a jump table. PCRE2's `parsed_skip` was
//! `if`s fourteen deep. Change 1049, `KIRE_TREE_SWITCH_OFF`.
//!
//! (`structure::Structurer::chain_switch` reads such trees off the finished
//! `if`s, where nothing in them goes round a loop or meets elsewhere.)

use super::ir::{BinOp, Block, CmpOp, Expr, Loc, Stmt, StmtKind, mask, sign_extend};
use super::passes::Func;
use crate::hmap::HashSet;

/// Values, as ranges in order, none touching another.
type Set = Vec<(u64, u64)>;

/// Blocks after the tests, with the values each is reached with.
type Leaves = Vec<(usize, Set)>;

/// The most values one `case` list, or all of a `switch`'s, may have.
const CASES: u64 = 32;
const VALUES: usize = 256;

fn top(w: u8) -> u64 {
    mask(u64::MAX, w)
}

fn tidy(mut s: Set) -> Set {
    s.sort_unstable();
    let mut out: Set = Vec::with_capacity(s.len());
    for (a, b) in s {
        match out.last_mut() {
            Some(l) if a <= l.1 || a - 1 == l.1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn both(a: &Set, b: &Set) -> Set {
    let mut out = Vec::new();
    for &(p, q) in a {
        for &(r, s) in b {
            if p.max(r) <= q.min(s) {
                out.push((p.max(r), q.min(s)));
            }
        }
    }
    tidy(out)
}

fn either(a: &Set, b: &Set) -> Set {
    tidy(a.iter().chain(b).copied().collect())
}

fn others(a: &Set, w: u8) -> Set {
    let mut out = Vec::new();
    let mut from = Some(0);
    for &(p, q) in a {
        if let Some(f) = from
            && f < p
        {
            out.push((f, p - 1));
        }
        from = (q < top(w)).then(|| q + 1);
    }
    if let Some(f) = from {
        out.push((f, top(w)));
    }
    out
}

/// The values `op k` holds for, of `w` bytes.
fn holds(op: CmpOp, k: u64, w: u8) -> Option<Set> {
    let k = mask(k, w);
    let sign = 1u64 << (8 * u32::from(w) - 1);
    let below = |k: u64| if k == 0 { Vec::new() } else { vec![(0, k - 1)] };
    // (Signed: the order from the sign bit up.)
    let less = |k: u64| -> Set {
        if k >= sign {
            if k == sign { Vec::new() } else { vec![(sign, k - 1)] }
        } else {
            tidy(below(k).into_iter().chain([(sign, top(w))]).collect())
        }
    };
    Some(match op {
        CmpOp::Eq => vec![(k, k)],
        CmpOp::Ne => others(&vec![(k, k)], w),
        CmpOp::Ult => below(k),
        CmpOp::Ule => vec![(0, k)],
        CmpOp::Ugt => others(&vec![(0, k)], w),
        CmpOp::Uge => others(&below(k), w),
        CmpOp::Lt => less(k),
        CmpOp::Ge => others(&less(k), w),
        CmpOp::Le => either(&less(k), &vec![(k, k)]),
        CmpOp::Gt => others(&either(&less(k), &vec![(k, k)]), w),
        _ => return None,
    })
}

/// The value tested, and what is known of its bits: `x = y & m`.
struct Tested {
    x: Expr,
    w: u8,
    bits: u64,
    of: Option<Expr>,
    /// Some test leads to a test both ways.
    forks: bool,
}

impl Tested {
    /// How many values there are in a range (a multiple of the lowest bit
    /// it may have).
    fn count(&self, (a, b): (u64, u64)) -> u64 {
        let step = 1u64 << self.bits.trailing_zeros().min(63);
        let (first, last) = (a.div_ceil(step), b / step);
        if last < first { 0 } else { (last - first).saturating_add(1) }
    }

    fn close(&self, s: &Set) -> Set {
        let step = 1u64 << self.bits.trailing_zeros().min(63);
        let mut out: Set = Vec::new();
        for (a, b) in s.iter().map(|&(a, b)| (a.div_ceil(step), b / step)).filter(|(a, b)| a <= b) {
            match out.last_mut() {
                Some(l) if a - 1 == l.1 => l.1 = b,
                _ => out.push((a, b)),
            }
        }
        out.into_iter().map(|(a, b)| (a * step, b * step)).collect()
    }

    fn size(&self, s: &Set) -> u64 {
        s.iter().fold(0u64, |n, &r| n.saturating_add(self.count(r)))
    }

    fn values(&self, s: &Set) -> Vec<u64> {
        let step = 1u64 << self.bits.trailing_zeros().min(63);
        s.iter()
            .flat_map(|&(a, b)| (a.div_ceil(step)..=b / step).map(move |k| k * step))
            .collect()
    }

    fn all(&self) -> Set {
        vec![(0, self.bits)]
    }

    /// The values for which `e`, of `w` bytes, is in `s`.
    fn before(&self, e: &Expr, s: &Set, w: u8) -> Option<Set> {
        if *e == self.x {
            return (w == self.w).then(|| s.clone());
        }
        match e {
            Expr::Zext(y, f, t) if *t == w => self.before(y, &both(s, &vec![(0, top(*f))]), *f),
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), y, c, v) if *v == w => {
                let Expr::Const(c, _) = **c else { return None };
                let c = mask(if *op == BinOp::Add { c } else { c.wrapping_neg() }, w);
                // (`y + c` in `a..=b`: `y` in `a - c..=b - c`, round the end.)
                let mut out = Vec::new();
                for &(a, b) in s {
                    let (a, b) = (mask(a.wrapping_sub(c), w), mask(b.wrapping_sub(c), w));
                    if a <= b {
                        out.push((a, b));
                    } else {
                        out.extend([(0, b), (a, top(w))]);
                    }
                }
                self.before(y, &tidy(out), w)
            }
            Expr::Bin(BinOp::And, y, m, v) if *v == w => {
                let Expr::Const(m, _) = **m else { return None };
                let m = mask(m, w);
                // (Of what it is itself made of: the bits both have. And of
                // `x + c`: the low bits still none, the others any.)
                let step = 1u64 << self.bits.trailing_zeros().min(63);
                let made = self.of.as_ref() == Some(&**y) && m & !self.bits == 0;
                let bits = match &**y {
                    y if *y == self.x || made => self.bits,
                    Expr::Bin(BinOp::Add | BinOp::Sub, z, c, _)
                        if **z == self.x && matches!(**c, Expr::Const(c, _) if c % step == 0) =>
                    {
                        top(w) & !(step - 1)
                    }
                    _ => return None,
                };
                if w != self.w {
                    return None;
                }
                // One value, or all but one.
                let (k, not) = match (&s[..], &others(s, w)[..]) {
                    (&[(a, b)], _) if a == b => (a, false),
                    (_, &[(a, b)]) if a == b => (a, true),
                    _ => return None,
                };
                let free = bits & !m;
                let with: Set = if k & !m != 0 || k & !bits != 0 {
                    Vec::new()
                } else if free.count_ones() <= 5 {
                    // (Every choice of the bits left out.)
                    let mut v = vec![k];
                    let mut left = free;
                    while left != 0 {
                        let bit = left & left.wrapping_neg();
                        left ^= bit;
                        for i in 0..v.len() {
                            v.push(v[i] | bit);
                        }
                    }
                    tidy(v.into_iter().map(|v| (v, v)).collect())
                } else if (!m & top(w)).wrapping_add(1).is_power_of_two() {
                    vec![(k, k | !m & top(w))]
                } else {
                    return None;
                };
                let with = if not { others(&with, w) } else { with };
                if made { Some(with) } else { self.before(y, &with, w) }
            }
            _ => None,
        }
    }

    /// The values of `within` for which the condition `c` holds. None: a
    /// condition on something else.
    fn when(&self, c: &Expr, within: &Set) -> Option<Set> {
        Some(match c {
            Expr::LNot(a) => both(within, &others(&self.when(a, within)?, self.w)),
            Expr::LAnd(a, b) => {
                let a = self.when(a, within)?;
                self.when(b, &a)?
            }
            Expr::LOr(a, b) => {
                let a = self.when(a, within)?;
                let b = self.when(b, &both(within, &others(&a, self.w)))?;
                either(&a, &b)
            }
            // (`x > 9 ? x == 12 : x == 3`: tests merged before.)
            Expr::Select(c, a, b) => {
                let c = self.when(c, within)?;
                let a = self.when(a, &c)?;
                let b = self.when(b, &both(within, &others(&c, self.w)))?;
                either(&a, &b)
            }
            Expr::Const(k, _) => {
                if *k & 1 != 0 {
                    within.clone()
                } else {
                    Vec::new()
                }
            }
            Expr::Cmp(op, l, r, w) => {
                let Expr::Const(k, _) = **r else { return None };
                // (`1 << x & 0x1420`: one of several small values.)
                if let (CmpOp::Eq | CmpOp::Ne, 0, Expr::Bin(BinOp::And, s, m, _)) = (*op, k, &**l)
                    && let Expr::Const(m, _) = **m
                    && let Expr::Bin(BinOp::Shl, one, n, _) = &**s
                    && one.strip_zext_const() == Some(1)
                {
                    if self.size(within) > 64 {
                        return None;
                    }
                    let mut out = Vec::new();
                    for v in self.values(within) {
                        let n = self.shift_by(n, v).filter(|n| *n < 64)?;
                        if (m >> n & 1 == 0) == (*op == CmpOp::Eq) {
                            out.push((v, v));
                        }
                    }
                    return Some(tidy(out));
                }
                both(within, &self.before(l, &holds(*op, k, *w)?, *w)?)
            }
            _ => return None,
        })
    }

    /// What `n` is when the value is `v`.
    fn shift_by(&self, n: &Expr, v: u64) -> Option<u64> {
        if *n == self.x {
            return Some(v);
        }
        match n {
            // (The whole register the value is the low part of.)
            n if matches!(&self.x, Expr::Trunc(y, _) if **y == *n) => Some(v),
            Expr::Zext(y, ..) | Expr::Trunc(y, _) => self.shift_by(y, v),
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), y, c, w) => {
                let Expr::Const(c, _) = **c else { return None };
                let y = self.shift_by(y, v)?;
                Some(mask(if *op == BinOp::Add { y.wrapping_add(c) } else { y.wrapping_sub(c) }, *w))
            }
            _ => None,
        }
    }
}

impl Expr {
    fn strip_zext_const(&self) -> Option<u64> {
        match self {
            Expr::Const(c, _) => Some(*c),
            Expr::Zext(x, ..) => x.strip_zext_const(),
            _ => None,
        }
    }
}

/// The variable a condition compares with a constant, first.
fn compared(c: &Expr) -> Option<(Expr, u8)> {
    fn variable(e: &Expr) -> bool {
        match e {
            Expr::Loc(Loc::Reg(_) | Loc::Web(..) | Loc::Stack(..)) | Expr::Param(..) => true,
            Expr::Trunc(x, _) => matches!(**x, Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Param(..)),
            _ => false,
        }
    }
    match c {
        Expr::LNot(a) | Expr::LAnd(a, _) | Expr::LOr(a, _) | Expr::Select(a, ..) => compared(a),
        Expr::Cmp(op, l, r, w) if !matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe) => {
            if !matches!(**r, Expr::Const(..)) {
                return None;
            }
            let (mut e, mut w) = (&**l, *w);
            loop {
                if variable(e) {
                    return matches!(w, 1 | 2 | 4 | 8).then(|| (e.clone(), w));
                }
                e = match e {
                    Expr::Bin(BinOp::Add | BinOp::Sub, x, c, _) if matches!(**c, Expr::Const(..)) => x,
                    Expr::Zext(x, f, _) => {
                        w = *f;
                        x
                    }
                    _ => return None,
                };
            }
        }
        _ => None,
    }
}

/// `x = y & m` before the test, on every way to it: the bits `x` may
/// have, and `y` where it is the same still.
fn made_of(f: &Func, root: usize, x: &Expr, w: u8) -> (u64, Option<Expr>) {
    let l = match x {
        Expr::Loc(l) => *l,
        Expr::Trunc(y, _) if let Expr::Loc(l) = **y => l,
        _ => return (top(w), None),
    };
    // The last statements that set it, each with those after it.
    let mut sets: Vec<(&Stmt, usize, usize)> = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    let mut work = vec![root];
    while let Some(b) = work.pop() {
        if seen.contains(&b) {
            continue;
        }
        seen.push(b);
        match f.blocks[b].stmts.iter().rposition(|s| s.defs().contains(&l)) {
            Some(i) => sets.push((&f.blocks[b].stmts[i], b, i)),
            None if b == 0 || f.blocks[b].preds.is_empty() || seen.len() > 256 => return (top(w), None),
            None => work.extend(f.blocks[b].preds.iter().copied()),
        }
    }
    let mut bits = 0;
    let mut of: Option<Expr> = None;
    let mut same = true;
    for (k, &(s, ..)) in sets.iter().enumerate() {
        let StmtKind::Assign(_, e) = &s.kind else { return (top(w), None) };
        let mut e = e;
        while let Expr::Zext(y, f, _) = e
            && *f >= w
        {
            e = y;
        }
        let Expr::Bin(BinOp::And, y, m, _) = e else { return (top(w), None) };
        let Expr::Const(m, _) = **m else { return (top(w), None) };
        bits |= mask(m, w);
        let mut y = &**y;
        while let Expr::Zext(z, f, _) = y
            && *f >= w
        {
            y = z;
        }
        if k == 0 {
            of = Some(y.clone());
        }
        same &= of.as_ref() == Some(y);
    }
    if bits == 0 || !(bits >> bits.trailing_zeros()).wrapping_add(1).is_power_of_two() {
        return (top(w), None);
    }
    // (Nothing `y` is made of set again on the way.)
    let still = same
        && of.as_ref().is_some_and(|y| {
            let mut reads = Vec::new();
            y.reads(&mut reads);
            let mut memory = false;
            y.walk(&mut |e| memory |= matches!(e, Expr::Load(..)));
            !memory
                && !y.has_call()
                && seen.iter().all(|&b| {
                    let from = sets.iter().find(|s| s.1 == b).map_or(0, |s| s.2);
                    !f.blocks[b].stmts[from..].iter().any(|s| s.defs().iter().any(|d| reads.contains(d)))
                })
        });
    (bits, of.filter(|_| still))
}

fn quiet(s: &Stmt) -> bool {
    matches!(s.kind, StmtKind::Nop)
}

/// The comparison that tells one range of values from the rest.
fn in_range(x: &Expr, w: u8, lo: u64, hi: u64) -> Option<Expr> {
    let sign = 1u64 << (8 * u32::from(w) - 1);
    let cmp = |op, k| Some(Expr::Cmp(op, Box::new(x.clone()), Box::new(Expr::c(k, w)), w));
    match (lo, hi) {
        (0, hi) if hi == sign - 1 => cmp(CmpOp::Ge, 0),
        (lo, _) if lo == sign && hi == top(w) => cmp(CmpOp::Lt, 0),
        (0, hi) => cmp(CmpOp::Ule, hi),
        (lo, hi) if hi == top(w) => cmp(CmpOp::Uge, lo),
        _ => None,
    }
}

/// See the module's head.
pub fn tree_switches(f: &mut Func) {
    if crate::switches::on("KIRE_TREE_SWITCH_OFF") {
        return;
    }
    let mut gone: HashSet<usize> = HashSet::default();
    let unreached = |f: &Func| -> HashSet<u64> {
        let mut order: HashSet<usize> = f.rpo().into_iter().collect();
        // (And from the places nothing jumps to: landing pads.)
        for a in f.entry_notes.keys().chain(f.entry_seeds.keys()) {
            order.extend(f.index_of(*a).into_iter().flat_map(|b| f.rpo_from(b)));
        }
        (0..f.blocks.len()).filter(|b| !order.contains(b)).map(|b| f.blocks[b].start).collect()
    };
    let old = unreached(f);
    let mut changed = false;
    for root in f.rpo() {
        if gone.contains(&root) {
            continue;
        }
        let Some((tested, region, mut leaves)) = tree(f, root, &gone) else { continue };
        let first = first_tests(f, root, &tested);
        if let Some((_, s, a)) = &first {
            for l in &mut leaves {
                l.1 = both(&l.1, &others(s, tested.w));
            }
            leaves.retain(|l| !l.1.is_empty());
            match leaves.iter_mut().find(|l| l.0 == *a) {
                Some(l) => l.1 = either(&l.1, s),
                None => leaves.push((*a, s.clone())),
            }
        }
        let Some((cases, default, apart)) = arms(&tested, &leaves) else {
            if crate::switches::on("KIRE_SWITCH_DEBUG") {
                eprintln!("no switch at {:#x}: {} tests, {leaves:x?}", f.blocks[root].start, region.len());
            }
            continue;
        };
        for p in first.iter().flat_map(|x| &x.0) {
            let to = f.blocks[root].start;
            if let Some(s) = f.blocks[*p].stmts.last_mut() {
                s.kind = StmtKind::Jump(to);
            }
        }
        if let Some((preds, ..)) = &first {
            sink(f, preds, root);
        }
        // The other tests go: the blocks are entered from the tree only.
        let mut addrs = f.blocks[root].stmts.last().map(|s| s.addrs.clone()).unwrap_or_default();
        for &b in &region[1..] {
            for s in &mut f.blocks[b].stmts {
                addrs.extend(s.addrs.iter().copied());
                s.kind = StmtKind::Nop;
            }
            gone.insert(b);
        }
        let mut default = f.blocks[default].start;
        if let Some((test, there)) = apart {
            let mut at = f.blocks[region[1]].start;
            while f.index_of(at).is_some() {
                at += 1;
            }
            let there = f.blocks[there].start;
            f.blocks.push(Block {
                start: at,
                stmts: vec![Stmt { kind: StmtKind::Branch(test, there, default), addrs: vec![at] }],
                succs: Vec::new(),
                preds: Vec::new(),
            });
            default = at;
        }
        let mut values = Vec::new();
        let mut targets = Vec::new();
        for (v, t) in cases {
            values.push(v);
            targets.push(f.blocks[t].start);
        }
        targets.push(default);
        let start = f.blocks[root].start;
        f.sparse.insert(start, values);
        if let Some(s) = f.blocks[root].stmts.last_mut() {
            s.kind = StmtKind::IndirectJump(tested.x.clone(), targets);
            s.addrs = addrs;
        }
        changed = true;
    }
    if changed {
        f.link();
        // (What no value leads to, and the tests.)
        let new = unreached(f);
        f.blocks.retain(|b| {
            old.contains(&b.start)
                || !new.contains(&b.start)
                || f.entry_notes.contains_key(&b.start)
                || f.entry_seeds.contains_key(&b.start)
        });
        f.link();
    }
}

/// The first test of the tree, where it stands before each way to the
/// others (a loop's, at its top and copied to its end): the blocks it is
/// in, the values it takes and where they go.
fn first_tests(f: &Func, root: usize, x: &Tested) -> Option<(Vec<usize>, Set, usize)> {
    let mut preds = f.blocks[root].preds.clone();
    preds.sort_unstable();
    preds.dedup();
    if preds.len() < 2 || f.blocks[root].stmts.len() != 1 {
        return None;
    }
    let mut found: Option<(Set, usize)> = None;
    for &p in &preds {
        let Some(StmtKind::Branch(c, t, e)) = f.blocks[p].stmts.last().map(|s| &s.kind) else { return None };
        let (t, e) = (f.index_of(*t)?, f.index_of(*e)?);
        let yes = x.close(&x.when(c, &x.all())?);
        let (s, to) = match (t == root, e == root) {
            (true, false) => (x.close(&both(&x.all(), &others(&yes, x.w))), e),
            (false, true) => (yes, t),
            _ => return None,
        };
        // (A value or a few: the others are what the tree is about.)
        if s.is_empty() || x.size(&s) > CASES || found.as_ref().is_some_and(|x| *x != (s.clone(), to)) {
            return None;
        }
        found = Some((s, to));
    }
    let (s, to) = found?;
    Some((preds, s, to))
}

/// What each way to the block `to` ends with the same, now in `to`: the
/// value the tests are of, read before a loop and again at its end
/// (`code = *p & m;` ... `p++; code = *p & m;`), read at its top.
fn sink(f: &mut Func, preds: &[usize], to: usize) {
    // The last statement but the jump.
    let last = |f: &Func, b: usize| {
        let s = &f.blocks[b].stmts;
        (0..s.len().saturating_sub(1)).rev().find(|&i| !quiet(&s[i]))
    };
    for _ in 0..8 {
        let Some(ends) = preds.iter().map(|&b| last(f, b)).collect::<Option<Vec<usize>>>() else { return };
        // `x = p[1]; p++;`: `p++; x = *p;`.
        for (&b, &i) in preds.iter().zip(&ends) {
            let stmts = &mut f.blocks[b].stmts;
            let Some(j) = (0..i).rev().find(|&j| !quiet(&stmts[j])) else { continue };
            if let (StmtKind::Assign(x, v), StmtKind::Assign(p, step)) = (&stmts[j].kind, &stmts[i].kind)
                && x != p
                && let Expr::Bin(BinOp::Add, q, k, _) = step
                && **q == Expr::Loc(*p)
                && matches!(**k, Expr::Const(..))
                && !v.has_call()
            {
                let (mut all, mut stepped) = (0, 0);
                v.walk(&mut |e| {
                    all += usize::from(*e == Expr::Loc(*p));
                    stepped += usize::from(e == step);
                });
                if stepped == 0 || all != stepped {
                    continue;
                }
                let v = v.clone().map(&mut |e| if e == *step { Expr::Loc(*p) } else { e });
                stmts[j].kind = StmtKind::Assign(*x, v);
                stmts.swap(i, j);
            }
        }
        let kind = |f: &Func, k: usize| f.blocks[preds[k]].stmts[ends[k]].kind.clone();
        // `p = q; x = *q;`: `x = *p`, as another way has it.
        for k in 0..preds.len() {
            let StmtKind::Assign(x, want) = kind(f, k) else { return };
            for (&b, &i) in preds.iter().zip(&ends) {
                let stmts = &mut f.blocks[b].stmts;
                let mut reads = Vec::new();
                want.reads(&mut reads);
                for p in reads {
                    let Some(j) = stmts[..i].iter().rposition(|s| s.defs().contains(&p)) else { continue };
                    let StmtKind::Assign(_, v @ (Expr::Loc(_) | Expr::Param(..))) = &stmts[j].kind else { continue };
                    let v = v.clone();
                    // (`v` is what `p` was given still.)
                    if matches!(v, Expr::Loc(l) if stmts[j..i].iter().any(|s| s.defs().contains(&l))) {
                        continue;
                    }
                    if let StmtKind::Assign(y, e) = &mut stmts[i].kind
                        && *y == x
                        && *e != want
                        && e.clone().map(&mut |e| if e == v { Expr::Loc(p) } else { e }) == want
                    {
                        *e = want.clone();
                    }
                }
            }
        }
        let one = kind(f, 0);
        let StmtKind::Assign(l, v) = &one else { return };
        if (1..preds.len()).any(|k| !matches!(kind(f, k), StmtKind::Assign(m, w) if m == *l && w == *v)) {
            return;
        }
        let mut s = f.blocks[preds[0]].stmts[ends[0]].clone();
        for (&b, &i) in preds.iter().zip(&ends).skip(1) {
            s.addrs.extend(f.blocks[b].stmts[i].addrs.iter().copied());
        }
        for (&b, &i) in preds.iter().zip(&ends) {
            f.blocks[b].stmts.remove(i);
        }
        f.blocks[to].stmts.insert(0, s);
    }
}

/// The tests from `root` on of one value, the blocks they are in, and the
/// values with which each block after them is reached.
fn tree(f: &Func, root: usize, gone: &HashSet<usize>) -> Option<(Tested, Vec<usize>, Leaves)> {
    let test = |b: usize| match f.blocks[b].stmts.last().map(|s| &s.kind) {
        Some(StmtKind::Branch(c, t, e)) => Some((c, f.index_of(*t)?, f.index_of(*e)?)),
        _ => None,
    };
    let (c, ..) = test(root)?;
    let (x, w) = compared(c)?;
    let (bits, of) = made_of(f, root, &x, w);
    let mut tested = Tested { x, w, bits, of, forks: false };
    if crate::switches::on("KIRE_SWITCH_DEBUG") {
        eprintln!("tests from {:#x}: {c:?} bits {bits:#x} of {:?}", f.blocks[root].start, tested.of);
    }
    let mut region = vec![root];
    let mut within: Vec<(usize, Set)> = vec![(root, tested.all())];
    let mut done = 0;
    while done < region.len() {
        let b = region[done];
        done += 1;
        let (c, t, e) = test(b)?;
        let i = within.iter().position(|x| x.0 == b)?;
        let here = within[i].1.clone();
        let yes = tested.when(c, &here)?;
        let no = both(&here, &others(&yes, tested.w));
        for (t, s) in [(t, yes), (e, no)] {
            match within.iter_mut().find(|x| x.0 == t) {
                Some(x) => x.1 = either(&x.1, &s),
                None => within.push((t, s)),
            }
        }
        // Then the blocks only tests lead to, and all of them have been
        // read, that test it too.
        let before = region.len();
        for t in [t, e] {
            let blk = &f.blocks[t];
            if region.contains(&t)
                || gone.contains(&t)
                || f.sparse.contains_key(&blk.start)
                || f.entry_notes.contains_key(&blk.start)
                || f.entry_seeds.contains_key(&blk.start)
                || !blk.preds.iter().all(|p| region[..done].contains(p))
                || !blk.stmts.iter().rev().skip(1).all(quiet)
            {
                continue;
            }
            let Some((c, ..)) = test(t) else { continue };
            if crate::switches::on("KIRE_SWITCH_DEBUG") {
                eprintln!("  {:#x} {c:?}", blk.start);
            }
            let s = &within.iter().find(|x| x.0 == t)?.1;
            if tested.when(c, s).is_some() {
                region.push(t);
            }
        }
        tested.forks |= region.len() == before + 2;
        if region.len() > 512 {
            return None;
        }
    }
    // (Ranges from one value it may have to another.)
    let leaves: Leaves = within
        .into_iter()
        .filter(|(b, _)| !region.contains(b))
        .map(|(b, s)| (b, tested.close(&s)))
        .filter(|(_, s)| !s.is_empty())
        .collect();
    (region.len() >= 3).then_some((tested, region, leaves))
}

/// The cases (a value, the block it leads to), where the others go, and,
/// where they go two ways (`default: if (x < 10) ...`), the test that
/// tells them apart and where the first of them goes.
#[allow(clippy::type_complexity)]
fn arms(x: &Tested, leaves: &[(usize, Set)]) -> Option<(Vec<(u64, usize)>, usize, Option<(Expr, usize)>)> {
    let mut big: Vec<&(usize, Set)> = leaves.iter().filter(|(_, s)| x.size(s) > CASES).collect();
    big.sort_by_key(|(_, s)| std::cmp::Reverse(x.size(s)));
    let mut cases: Vec<(u64, usize)> = Vec::new();
    for (b, s) in leaves.iter().filter(|(_, s)| x.size(s) <= CASES) {
        cases.extend(x.values(s).into_iter().map(|v| (sign_extend(v, x.w) as u64, *b)));
    }
    let targets: HashSet<usize> = cases.iter().map(|c| c.1).collect();
    if cases.len() < 4 || cases.len() > VALUES || targets.len() < 2 {
        return None;
    }
    // (One test after another, no tree: `if`s as well as a `switch`; not
    // one where a range is tested, `c >= '0' && c <= '9'`.)
    if !x.forks && leaves.iter().any(|(_, s)| x.size(s) <= CASES && s.iter().any(|&r| x.count(r) > 3)) {
        return None;
    }
    cases.sort_by_key(|c| c.0 as i64);
    match big[..] {
        [d] => Some((cases, d.0, None)),
        [a, b] => {
            for (d, o) in [(a, b), (b, a)] {
                let (lo, hi) = (o.1.first()?.0, o.1.last()?.1);
                // (Widened over values no code else has: the cases', and
                // to the end.)
                if !both(&d.1, &vec![(lo, hi)]).is_empty() {
                    continue;
                }
                let step = 1u64 << x.bits.trailing_zeros().min(63);
                let (d0, d1) = (d.1.first()?.0, d.1.last()?.1);
                // (Up to the other's.)
                let (lo, hi) = if d1 < lo { (d1 + step, top(x.w)) } else if d0 > hi { (0, d0 - step) } else { (lo, hi) };
                if let Some(t) = in_range(&x.x, x.w, lo, hi) {
                    return Some((cases, d.0, Some((t, o.0))));
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_of_values() {
        assert_eq!(holds(CmpOp::Lt, 5, 1), Some(vec![(0, 4), (128, 255)]));
        assert_eq!(holds(CmpOp::Ge, 0, 4), Some(vec![(0, 0x7fff_ffff)]));
        assert_eq!(holds(CmpOp::Gt, 0xffff_ffff, 4), Some(vec![(0, 0x7fff_ffff)]));
        assert_eq!(others(&vec![(0, 3), (9, 255)], 1), vec![(4, 8)]);
        assert_eq!(others(&vec![(5, 5)], 8), vec![(0, 4), (6, u64::MAX)]);
        let x = Expr::reg(0);
        let t = Tested { x: x.clone(), w: 4, bits: 0xffff_0000, of: None, forks: false };
        // `(x + 1) < 3`, round the end.
        let c = Expr::Cmp(
            CmpOp::Ult,
            Box::new(Expr::Bin(BinOp::Add, Box::new(x.clone()), Box::new(Expr::c(1, 4)), 4)),
            Box::new(Expr::c(3, 4)),
            4,
        );
        assert_eq!(t.when(&c, &vec![(0, u64::from(u32::MAX))]), Some(vec![(0, 1), (0xffff_ffff, 0xffff_ffff)]));
        // All of 64 bits is more than any number of cases.
        assert_eq!(t.count((0, u64::MAX >> 16)), 1 << 32);
        let wide = Tested { x: x.clone(), w: 8, bits: u64::MAX, of: None, forks: false };
        assert_eq!(wide.size(&wide.all()), u64::MAX);
        // `(x & 0xfffe0000) == 0x80140000`: two values of its upper half.
        let c = Expr::Cmp(
            CmpOp::Eq,
            Box::new(Expr::Bin(BinOp::And, Box::new(x), Box::new(Expr::c(0xfffe_0000, 4)), 4)),
            Box::new(Expr::c(0x8014_0000, 4)),
            4,
        );
        let s = t.when(&c, &t.all()).unwrap();
        assert_eq!(t.values(&s), vec![0x8014_0000, 0x8015_0000]);
    }
}
