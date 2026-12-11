//! Branches the tests on every way to them decide.
//!
//! clang's loop that writes a number's bytes from the last, unrolled by
//! eight, tests the count three times: `if (n == 0)`, `if ((n & 7) == 0)`
//! goes to the unrolled part, and there `if (n < 8)` skips it. n is not 0
//! and a multiple of 8 there, so it is at least 8: the third test never
//! skips. Read as a way the code can go, it was a path to after the loop
//! on which the register the loop sets was never set, and the register a
//! parameter (OpenSSL's `wpacket_intern_close` took 6 arguments, and so
//! did everything calling it).
//!
//! What every way to a branch tested of the value it compares (unsigned
//! bounds, not zero, its low bits zero) decides it: the branch is a jump.
//! Only tests of a register no statement on the way changes count.

use super::ir::{BinOp, CmpOp, Expr, Loc, StmtKind};
use super::passes::Func;
use super::simplify::simplify;
use crate::hmap::{HashMap, HashSet};

/// What a test says of a value: (unsigned) at least `lo`, at most `hi`,
/// its low `align` bits zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Range {
    lo: u64,
    hi: u64,
    align: u8,
}

impl Range {
    fn any(w: u8) -> Range {
        Range {
            lo: 0,
            hi: mask(w),
            align: 0,
        }
    }

    /// The lowest value it can have (`None`: none at all, the way can't
    /// be gone).
    fn least(&self) -> Option<u64> {
        let mut lo = self.lo;
        if self.align > 0 && self.align < 64 && lo > 0 {
            let m = (1u64 << self.align) - 1;
            lo = lo.checked_add(m)? & !m;
        }
        (lo <= self.hi).then_some(lo)
    }

    fn and(mut self, p: Pred) -> Range {
        match p {
            Pred::Ult(c) => {
                if c == 0 {
                    self.lo = 1;
                    self.hi = 0;
                } else {
                    self.hi = self.hi.min(c - 1);
                }
            }
            Pred::Ule(c) => self.hi = self.hi.min(c),
            Pred::Ugt(c) => {
                if c == u64::MAX {
                    self.lo = 1;
                    self.hi = 0;
                } else {
                    self.lo = self.lo.max(c + 1);
                }
            }
            Pred::Uge(c) => self.lo = self.lo.max(c),
            Pred::Eq(c) => {
                self.lo = self.lo.max(c);
                self.hi = self.hi.min(c);
            }
            Pred::Ne(0) => self.lo = self.lo.max(1),
            Pred::Ne(_) => {}
            Pred::LowZero(k) => self.align = self.align.max(k),
            // (Some low bit set: not zero.)
            Pred::LowNonzero(_) => self.lo = self.lo.max(1),
        }
        self
    }

    /// Does it decide `p`?
    fn decides(&self, p: Pred) -> Option<bool> {
        let lo = self.least()?;
        let hi = self.hi;
        match p {
            Pred::Ult(c) => (hi < c).then_some(true).or((lo >= c).then_some(false)),
            Pred::Ule(c) => (hi <= c).then_some(true).or((lo > c).then_some(false)),
            Pred::Ugt(c) => (lo > c).then_some(true).or((hi <= c).then_some(false)),
            Pred::Uge(c) => (lo >= c).then_some(true).or((hi < c).then_some(false)),
            Pred::Eq(c) => {
                if lo == c && hi == c {
                    Some(true)
                } else if c < lo || c > hi {
                    Some(false)
                } else {
                    None
                }
            }
            Pred::Ne(c) => Range::decides(self, Pred::Eq(c)).map(|x| !x),
            Pred::LowZero(_) | Pred::LowNonzero(_) => None,
        }
    }
}

fn mask(w: u8) -> u64 {
    if w >= 8 {
        u64::MAX
    } else {
        (1u64 << (w * 8)) - 1
    }
}

/// A test of a value against a constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Pred {
    Ult(u64),
    Ule(u64),
    Ugt(u64),
    Uge(u64),
    Eq(u64),
    Ne(u64),
    /// Its low k bits are zero (`(v & (2^k - 1)) == 0`).
    LowZero(u8),
    LowNonzero(u8),
}

impl Pred {
    fn not(self) -> Pred {
        match self {
            Pred::Ult(c) => Pred::Uge(c),
            Pred::Uge(c) => Pred::Ult(c),
            Pred::Ule(c) => Pred::Ugt(c),
            Pred::Ugt(c) => Pred::Ule(c),
            Pred::Eq(c) => Pred::Ne(c),
            Pred::Ne(c) => Pred::Eq(c),
            Pred::LowZero(k) => Pred::LowNonzero(k),
            Pred::LowNonzero(k) => Pred::LowZero(k),
        }
    }
}

/// The register (or its low part) a condition tests, the width, and the
/// test.
fn test_of(c: &Expr) -> Option<(Expr, u8, Pred)> {
    let Expr::Cmp(op, a, b, w) = c else {
        return None;
    };
    let w = *w;
    let (op, v, k) = match (&**a, &**b) {
        (v, Expr::Const(k, _)) => (*op, v, *k),
        (Expr::Const(k, _), v) => (
            match op {
                CmpOp::Ult => CmpOp::Ugt,
                CmpOp::Ule => CmpOp::Uge,
                CmpOp::Ugt => CmpOp::Ult,
                CmpOp::Uge => CmpOp::Ule,
                o => *o,
            },
            v,
            *k,
        ),
        _ => return None,
    };
    let k = k & mask(w);
    // `(v & 7) == 0`.
    if let Expr::Bin(BinOp::And, x, m, _) = v
        && let Expr::Const(m, _) = **m
        && k == 0
        && m != 0
        && (m & (m + 1)) == 0
        && subject(x)
    {
        let bits = m.count_ones() as u8;
        return match op {
            CmpOp::Eq => Some(((**x).clone(), w, Pred::LowZero(bits))),
            CmpOp::Ne => Some(((**x).clone(), w, Pred::LowNonzero(bits))),
            _ => None,
        };
    }
    if !subject(v) {
        return None;
    }
    let p = match op {
        CmpOp::Eq => Pred::Eq(k),
        CmpOp::Ne => Pred::Ne(k),
        CmpOp::Ult => Pred::Ult(k),
        CmpOp::Ule => Pred::Ule(k),
        CmpOp::Ugt => Pred::Ugt(k),
        CmpOp::Uge => Pred::Uge(k),
        _ => return None,
    };
    Some((v.clone(), w, p))
}

/// A register, or its low part.
fn subject(e: &Expr) -> bool {
    match e {
        Expr::Loc(Loc::Reg(_)) => true,
        Expr::Trunc(x, _) => matches!(**x, Expr::Loc(Loc::Reg(_))),
        _ => false,
    }
}

fn reg_of(v: &Expr) -> Loc {
    match v {
        Expr::Trunc(x, _) => reg_of(x),
        Expr::Loc(l) => *l,
        _ => Loc::Flags,
    }
}

/// The condition a block's last statement branches on, with what the
/// block computed put in (but not `keep`, the register tested, which
/// stays itself), and whether `keep` is written after the condition's
/// parts were: (condition, taken, not taken, `keep` written in the block
/// at all, `keep` written after the test).
fn block_test(f: &Func, b: usize, keep: Loc) -> Option<(Expr, usize, usize, bool, bool)> {
    block_test_with(f, b, &|l| l == keep)
}

/// `block_test`, keeping every location `keep` says.
fn block_test_with(
    f: &Func,
    b: usize,
    keep: &dyn Fn(Loc) -> bool,
) -> Option<(Expr, usize, usize, bool, bool)> {
    let blk = &f.blocks[b];
    let last = blk.stmts.last()?;
    let StmtKind::Branch(c, t, e) = &last.kind else {
        return None;
    };
    if t == e || blk.succs.len() != 2 || blk.succs[0] == blk.succs[1] {
        return None;
    }
    let body = &blk.stmts[..blk.stmts.len() - 1];
    let defs: Vec<Vec<Loc>> = body.iter().map(|s| s.defs()).collect();
    let written = defs.iter().any(|d| d.iter().any(|l| keep(*l)));
    // (Written after the last flags set: the test is of what was there
    // before.)
    let from = body
        .iter()
        .rposition(|s| matches!(s.kind, StmtKind::Assign(Loc::Flags, _)))
        .map_or(0, |i| i + 1);
    let after = defs[from..].iter().any(|d| d.iter().any(|l| keep(*l)));
    let c = resolve(c.clone(), body.len(), body, &defs, keep, 0)?;
    let mut r = Vec::new();
    c.reads(&mut r);
    if r.contains(&Loc::Flags) {
        return None;
    }
    Some((simplify(c), blk.succs[0], blk.succs[1], written, after))
}

/// `e`, read at statement `at` of `body`, with what the statements before
/// set put in for the locations it reads (but those `keep` says), so that
/// it reads them as they are at the block's end: `None` when a location it
/// reads is written after `at` and what it was can't be put in. What is
/// put in is only what nothing after writes the locations of (nor memory,
/// for a load), and small (put into each other, `a ^= a << 5` again and
/// again, they grow without end).
fn resolve(
    e: Expr,
    at: usize,
    body: &[super::ir::Stmt],
    defs: &[Vec<Loc>],
    keep: &dyn Fn(Loc) -> bool,
    depth: u32,
) -> Option<Expr> {
    let mut reads = Vec::new();
    e.reads(&mut reads);
    reads.sort_unstable();
    reads.dedup();
    let written_from = |l: Loc, k: usize| defs[k..].iter().any(|d| d.contains(&l));
    let stores_from = |k: usize| {
        body[k..].iter().any(|s| {
            !matches!(
                s.kind,
                StmtKind::Nop | StmtKind::Assign(Loc::Reg(_) | Loc::Temp(_) | Loc::Flags, _)
            )
        })
    };
    let mut e = e;
    for l in reads {
        if keep(l) {
            // (As it is where it is read: `after` says if it changed.)
            continue;
        }
        let def = (0..at).rev().find(|&k| defs[k].contains(&l));
        let x = match def.map(|k| (k, &body[k].kind)) {
            Some((k, StmtKind::Assign(_, x)))
                if depth < 6 && !matches!(l, Loc::Stack(..)) && {
                    // (What it reads unchanged to the end.)
                    let mut r = Vec::new();
                    x.reads(&mut r);
                    !r.iter().any(|m| written_from(*m, k + 1))
                        && !(x.reads_memory() && stores_from(k + 1))
                } =>
            {
                resolve(x.clone(), k, body, defs, keep, depth + 1).filter(|x| nodes(x) <= 24)
            }
            _ => None,
        };
        match x {
            Some(x) => e = e.subst(l, &x),
            // Left as it is: it must be what it is at the end.
            None if written_from(l, at) => return None,
            None => {}
        }
    }
    Some(e)
}

fn nodes(e: &Expr) -> usize {
    let mut n = 0;
    e.walk(&mut |_| n += 1);
    n
}

/// What `implied_branches` did to a function, by its address: the
/// blocks it had (their starts and successors, hashed), and the branches
/// it made jumps (the block, where it goes).
pub type Memo = HashMap<u64, (u64, Vec<(u64, u64)>)>;

/// `implied_branches`, remembered for the function at `start` while its
/// blocks are the same.
pub fn implied_branches_memo(f: &mut Func, start: u64, memo: &std::sync::RwLock<Memo>) -> bool {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for b in &f.blocks {
        b.start.hash(&mut h);
        b.succs.hash(&mut h);
        b.stmts.len().hash(&mut h);
    }
    let key = h.finish();
    let known = memo
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&start)
        .filter(|(k, _)| *k == key)
        .map(|(_, j)| j.clone());
    if let Some(jumps) = known {
        return jump(f, &jumps);
    }
    let before: Vec<(u64, bool)> = f
        .blocks
        .iter()
        .map(|b| (b.start, matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(..)))))
        .collect();
    let changed = implied_branches(f);
    // (The branches now jumps.)
    let jumps: Vec<(u64, u64)> = f
        .blocks
        .iter()
        .zip(&before)
        .filter(|(b, (_, was))| *was && matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(_))))
        .filter_map(|(b, _)| match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Jump(t)) => Some((b.start, *t)),
            _ => None,
        })
        .collect();
    memo.write().unwrap_or_else(|e| e.into_inner()).insert(start, (key, jumps));
    changed
}

/// Make the branches at these blocks' ends jumps to these addresses.
fn jump(f: &mut Func, jumps: &[(u64, u64)]) -> bool {
    let mut any = false;
    for &(at, to) in jumps {
        let (Some(b), Some(t)) = (f.index_of(at), f.index_of(to)) else {
            continue;
        };
        if !matches!(f.blocks[b].stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(..)))
            || !f.blocks[b].succs.contains(&t)
        {
            continue;
        }
        if let Some(last) = f.blocks[b].stmts.last_mut() {
            last.kind = StmtKind::Jump(to);
        }
        f.blocks[b].succs = vec![t];
        any = true;
    }
    if any {
        f.relink();
    }
    any
}

/// How many blocks one branch's search looks at.
const BUDGET: usize = 96;

/// Branches every way to which decides them: jumps.
pub fn implied_branches(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_IMPLIED_BRANCH_OFF") || f.blocks.len() > 1500 {
        return false;
    }
    let mut roots: HashSet<usize> = HashSet::default();
    roots.insert(0);
    for a in f.entry_notes.keys().chain(f.entry_seeds.keys()) {
        if let Some(i) = f.index_of(*a) {
            roots.insert(i);
        }
    }
    // The registers each branch tests (with what the block computed put
    // in, and without: `r10 = rcx & 7` is a test of rcx, `rcx = [rsi+16];
    // test rcx, rcx` one of rcx): a branch only another tests the
    // register of can be decided (no search, a few blocks back for each
    // of thousands of branches, for the others).
    let branches: Vec<usize> = (0..f.blocks.len())
        .filter(|&b| matches!(f.blocks[b].stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(..))))
        .collect();
    let mut testing: HashMap<Loc, usize> = HashMap::default();
    for &b in &branches {
        let mut regs: Vec<Loc> = Vec::new();
        for c in [
            block_test_with(f, b, &|_| false),
            block_test_with(f, b, &|l| matches!(l, Loc::Reg(_))),
        ]
        .into_iter()
        .flatten()
        {
            if let Some((v, ..)) = test_of(&c.0) {
                regs.push(reg_of(&v));
            }
        }
        regs.sort_unstable();
        regs.dedup();
        for r in regs {
            *testing.entry(r).or_default() += 1;
        }
    }
    let mut cache: Cache = HashMap::default();
    let mut folds = Vec::new();
    for &b in &branches {
        // (What it tests: a register, found with none kept.)
        let Some((c, ..)) = block_test(f, b, Loc::Reg(u8::MAX)) else {
            continue;
        };
        let Some((v, _, _)) = test_of(&c) else {
            continue;
        };
        let keep = reg_of(&v);
        if testing.get(&keep).copied().unwrap_or(0) < 2 {
            continue;
        }
        let Some((c, t, e, _, after)) = block_test(f, b, keep) else {
            continue;
        };
        // (Written in the block before its test: what tested it on the
        // way says nothing.)
        if after || f.blocks[b].stmts.iter().any(|s| s.defs().contains(&keep)) {
            continue;
        }
        let Some((v, w, goal)) = test_of(&c) else {
            continue;
        };
        if let Some(taken) = decided(f, &roots, b, &v, w, goal, &mut cache) {
            folds.push((b, if taken { t } else { e }));
        }
    }
    if folds.is_empty() {
        return false;
    }
    for (b, to) in folds {
        let addr = f.blocks[to].start;
        if let Some(last) = f.blocks[b].stmts.last_mut() {
            last.kind = StmtKind::Jump(addr);
        }
        f.blocks[b].succs = vec![to];
    }
    f.relink();
    true
}

/// Does what every way to block `b` tested of `v` decide `goal`, the
/// same way on all of them?
/// What `block_test` of a block keeping a register said: the test (of
/// what, its width, the test), where it goes either way, and whether the
/// register is written after it.
type Cache = HashMap<(usize, Loc), Option<(Option<(Expr, u8, Pred)>, usize, usize, bool)>>;

fn decided(
    f: &Func,
    roots: &HashSet<usize>,
    b: usize,
    v: &Expr,
    w: u8,
    goal: Pred,
    cache: &mut Cache,
) -> Option<bool> {
    let keep = reg_of(v);
    let mut answer: Option<bool> = None;
    let mut seen: HashSet<(usize, Range)> = HashSet::default();
    // (A block, what holds on entering it.)
    let mut work = vec![(b, Range::any(w))];
    let mut steps = 0;
    while let Some((s, r)) = work.pop() {
        if !seen.insert((s, r)) {
            continue;
        }
        steps += 1;
        if steps > BUDGET {
            return None;
        }
        if roots.contains(&s) || f.blocks[s].preds.is_empty() {
            // The function's entry (or a landing pad's): what is known
            // must be enough.
            match (r.least(), r.decides(goal)) {
                (None, _) => {}
                (_, Some(x)) if answer.is_none_or(|a| a == x) => answer = Some(x),
                _ => return None,
            }
            continue;
        }
        for &p in &f.blocks[s].preds {
            let mut r2 = r;
            // (A test of it after it was last written: of what leaves the
            // block.)
            let tested = cache
                .entry((p, keep))
                .or_insert_with(|| block_test(f, p, keep).map(|(c, t, e, _, after)| (test_of(&c), t, e, after)))
                .clone();
            if let Some((Some((v2, w2, pr)), t, e, after)) = tested
                && !after
                && &v2 == v
                && w2 == w
            {
                if s == t {
                    r2 = r2.and(pr);
                } else if s == e {
                    r2 = r2.and(pr.not());
                }
            }
            let written = f.blocks[p].stmts.iter().any(|st| st.defs().contains(&keep));
            match (r2.least(), r2.decides(goal)) {
                // A way that can't be gone.
                (None, _) => continue,
                (_, Some(x)) => {
                    if answer.is_some_and(|a| a != x) {
                        return None;
                    }
                    answer = Some(x);
                    continue;
                }
                _ => {}
            }
            if written {
                // Set on the way, before anything decided it.
                return None;
            }
            work.push((p, r2));
        }
    }
    answer
}
