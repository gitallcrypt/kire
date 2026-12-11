//! Flattened control flow put back: what obfuscating compilers make of a
//! function (O-LLVM's `-fla`, Tigress's `Flatten`), each block a case of
//! a dispatcher that tests a state variable in one loop, each block
//! setting the state of the next (`state = 0x0b77d104;`, or one of two:
//! `state = i < n ? 0x9d12e6a7 : 0x31c4f05b;`).
//!
//! Where a block leaves for the dispatcher with the state known (a
//! constant, or one of two constants by a condition), the dispatcher's
//! tests are worked out with it, and the block goes straight to the case
//! they pick (or branches on the condition to the two cases). The
//! dispatcher is then reached from nowhere, and the function reads as
//! the blocks' own order: loops and `if`s again.
//!
//! The state variable is the register tested against many constants that
//! it is also given; the dispatcher's blocks are those that only test it.
//! Blocks a dispatcher block jumps to that only pass on to it are copied
//! into the blocks that come to them (a compiler's shared tail of the
//! cases: `r10 = i; r11 = i < n ? A : B;`), and a block reached from one
//! block only is joined to it, so that the state it sets is known where it
//! leaves. Done on the lifted code, before anything else.

use super::ir::*;
use super::passes::Func;
use crate::hmap::{HashMap, HashSet};

/// Most rounds (each a pass over the blocks).
const ROUNDS: usize = 64;
/// Most statements of a block copied into the blocks before it.
const COPY_MAX: usize = 12;

/// The register an expression is (`r`, its low bytes `(uint32_t)r`).
fn reg_of(e: &Expr) -> Option<u8> {
    match e {
        Expr::Loc(Loc::Reg(r)) => Some(*r),
        Expr::Trunc(x, _) | Expr::Zext(x, _, _) => reg_of(x),
        _ => None,
    }
}

/// A constant, through the casts the lifter puts around it.
fn const_of(e: &Expr) -> Option<u64> {
    match e {
        Expr::Const(c, w) => Some(mask(*c, *w)),
        Expr::Zext(x, _, _) => const_of(x),
        Expr::Trunc(x, w) => const_of(x).map(|c| mask(c, *w)),
        _ => None,
    }
}

/// Whether a statement only tests the state register (or does nothing).
fn testing(s: &Stmt, state: u8) -> bool {
    match &s.kind {
        StmtKind::Nop => true,
        StmtKind::Assign(Loc::Flags, Expr::Flags(FlagOp::Sub, a, b, _)) => {
            reg_of(a) == Some(state) && const_of(b).is_some()
        }
        _ => false,
    }
}

/// A dispatcher block: tests of the state, and a jump or a branch on them.
fn dispatching(b: &Block, state: u8) -> bool {
    let Some((last, body)) = b.stmts.split_last() else {
        return false;
    };
    body.iter().all(|s| testing(s, state))
        && match &last.kind {
            StmtKind::Branch(Expr::Cond(_, f), _, _) => matches!(**f, Expr::Loc(Loc::Flags)),
            StmtKind::Jump(_) => true,
            _ => false,
        }
}

/// The state register: tested against three constants or more (in
/// blocks of their own), three of which it is also given, big numbers
/// with scattered bits as obfuscators choose them.
fn state_reg(f: &Func, consts: &HashMap<u8, u64>) -> Option<u8> {
    let mut tested: HashMap<u8, HashSet<u64>> = HashMap::default();
    let mut given: HashMap<u8, HashSet<u64>> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Assign(Loc::Flags, Expr::Flags(FlagOp::Sub, a, k, w)) => {
                    if let (Some(r), Some(k)) = (reg_of(a), const_of(k)) {
                        tested.entry(r).or_default().insert(mask(k, *w));
                    }
                }
                StmtKind::Assign(Loc::Reg(r), e) => {
                    let mut add = |e: &Expr| {
                        let k =
                            const_of(e).or_else(|| reg_of(e).and_then(|q| consts.get(&q).copied()));
                        if let Some(k) = k {
                            given.entry(*r).or_default().insert(mask(k, 4));
                        }
                    };
                    match e {
                        Expr::Zext(x, _, _) if matches!(**x, Expr::Select(..)) => {
                            if let Expr::Select(_, a, b) = &**x {
                                add(a);
                                add(b);
                            }
                        }
                        e => add(e),
                    }
                }
                _ => {}
            }
        }
    }
    // (An obfuscator's state numbers: big, scattered bits; not a
    // character, an enumeration's small values or a mask, which a
    // parser's `ch = '/'` and tests of `ch` would be.)
    let scattered = |k: u64| k >= 0x10000 && (k as u32).count_ones() >= 6;
    tested
        .iter()
        .filter(|(r, ks)| {
            ks.len() >= 3
                && given.get(*r).is_some_and(|g| {
                    ks.iter()
                        .filter(|k| scattered(**k) && g.contains(&mask(**k, 4)))
                        .count()
                        >= 3
                })
        })
        .max_by_key(|(_, ks)| ks.len())
        .map(|(r, _)| *r)
}

/// Registers given one constant in the whole function, in its first
/// block (a compiler's constants kept in registers for `cmov`).
fn const_regs(f: &Func) -> HashMap<u8, u64> {
    let mut defs: HashMap<u8, (usize, Option<u64>)> = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            for l in s.defs() {
                if let Loc::Reg(r) = l {
                    let e = defs.entry(r).or_insert((0, None));
                    e.0 += 1;
                    e.1 = match &s.kind {
                        StmtKind::Assign(_, x) if bi == 0 => const_of(x),
                        _ => None,
                    };
                }
            }
        }
    }
    defs.into_iter()
        .filter_map(|(r, (n, k))| (n == 1).then_some(k).flatten().map(|k| (r, k)))
        .collect()
}

/// Every location an expression reads.
fn reads(e: &Expr) -> Vec<Loc> {
    let mut v = Vec::new();
    e.reads(&mut v);
    v
}

/// What a block's statements leave in its registers and flags, in terms
/// of what they held when it began (`None`: not known, a call between).
struct Sym {
    vals: HashMap<Loc, Expr>,
    /// Locations a call made unknown.
    lost: HashSet<Loc>,
    stores: bool,
}

impl Sym {
    fn new() -> Self {
        Sym {
            vals: HashMap::default(),
            lost: HashSet::default(),
            stores: false,
        }
    }

    fn value(&self, e: &Expr, consts: &HashMap<u8, u64>) -> Option<Expr> {
        let mut unknown = false;
        let out = e.clone().map(&mut |x| match x {
            Expr::Loc(l) => {
                if self.lost.contains(&l) {
                    unknown = true;
                }
                if let Some(v) = self.vals.get(&l) {
                    return v.clone();
                }
                if let Loc::Reg(r) = l
                    && let Some(k) = consts.get(&r)
                {
                    return Expr::Const(*k, 8);
                }
                Expr::Loc(l)
            }
            x => x,
        });
        (!unknown).then(|| super::simplify::simplify(out))
    }

    fn run(&mut self, stmts: &[Stmt], consts: &HashMap<u8, u64>) {
        for s in stmts {
            match &s.kind {
                StmtKind::Assign(l, e) => match self.value(e, consts) {
                    Some(v) => {
                        self.lost.remove(l);
                        self.vals.insert(*l, v);
                    }
                    None => {
                        self.vals.remove(l);
                        self.lost.insert(*l);
                    }
                },
                StmtKind::Store(..) => self.stores = true,
                _ => {
                    for l in s.defs() {
                        self.vals.remove(&l);
                        self.lost.insert(l);
                    }
                    if matches!(s.kind, StmtKind::Call { .. }) {
                        self.stores = true;
                        self.lost.insert(Loc::Flags);
                        self.vals.remove(&Loc::Flags);
                    }
                }
            }
        }
    }
}

/// The state as a block leaves it: a constant, or one of two by a
/// condition (on what the block began with).
enum State {
    Known(u64),
    OneOf(Expr, u64, u64),
}

/// `x`'s value as a `State`: a constant; `c ? a : b`; or the branchless
/// forms a compiler makes of that (`(x >> 31 & k) - c`: `x < 0 ? k - c :
/// -c`).
fn state_of(e: &Expr) -> Option<State> {
    if let Some(k) = const_of(e) {
        return Some(State::Known(mask(k, 4)));
    }
    match e {
        Expr::Zext(x, _, _) | Expr::Trunc(x, _) => state_of(x),
        Expr::Select(c, a, b) => Some(State::OneOf(
            (**c).clone(),
            mask(const_of(a)?, 4),
            mask(const_of(b)?, 4),
        )),
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), x, c, w) => {
            let c = const_of(c)?;
            let Expr::Bin(BinOp::And, s, k, _) = bare(x) else {
                return None;
            };
            let k = const_of(k)?;
            let Expr::Bin(BinOp::Sar, v, n, _) = bare(s) else {
                return None;
            };
            if const_of(n)? != u64::from(*w) * 8 - 1 {
                return None;
            }
            let on = |m: u64| {
                mask(
                    if *op == BinOp::Add {
                        m.wrapping_add(c)
                    } else {
                        m.wrapping_sub(c)
                    },
                    4,
                )
            };
            let neg = Expr::Cmp(
                CmpOp::Lt,
                Box::new((**v).clone()),
                Box::new(Expr::Const(0, *w)),
                *w,
            );
            Some(State::OneOf(neg, on(k), on(0)))
        }
        _ => None,
    }
}

/// The block a test's branch takes with the state `k` (`flags` the test).
fn branch_with(
    by_start: &HashMap<u64, usize>,
    state: u8,
    term: &StmtKind,
    flags: &Option<Expr>,
    k: u64,
) -> Option<usize> {
    match term {
        StmtKind::Jump(t) => by_start.get(t).copied(),
        StmtKind::Branch(c, t, e) => {
            let fl = flags.clone()?;
            let v = c
                .clone()
                .map(&mut |x| match x {
                    Expr::Loc(Loc::Flags) => fl.clone(),
                    x => x,
                })
                .map(&mut |x| match x {
                    Expr::Loc(Loc::Reg(r)) if r == state => Expr::Const(k, 8),
                    x => x,
                });
            let taken = const_of(&super::simplify::simplify(v))?;
            by_start.get(if taken != 0 { t } else { e }).copied()
        }
        _ => None,
    }
}

/// The flags the tests among `stmts` leave (`flags` before them).
fn tested(stmts: &[Stmt], mut flags: Option<Expr>) -> Option<Expr> {
    for s in stmts {
        if let StmtKind::Assign(Loc::Flags, e) = &s.kind {
            flags = Some(e.clone());
        }
    }
    flags
}

/// Where the dispatcher sends the state `k` from the tests `tail` (their
/// branch last): the first block on that isn't a dispatcher block, by the
/// tests worked out.
fn dispatch(
    f: &Func,
    by_start: &HashMap<u64, usize>,
    state: u8,
    tail: &[Stmt],
    k: u64,
) -> Option<usize> {
    let (term, tests) = tail.split_last()?;
    let mut flags = tested(tests, None);
    let mut b = branch_with(by_start, state, &term.kind, &flags, k)?;
    let mut seen = HashSet::default();
    while dispatching(&f.blocks[b], state) {
        if !seen.insert(b) {
            return None;
        }
        let blk = &f.blocks[b];
        let (term, tests) = blk.stmts.split_last()?;
        flags = tested(tests, flags);
        b = branch_with(by_start, state, &term.kind, &flags, k)?;
    }
    Some(b)
}

/// Put back the flattened control flow of `f`; whether anything changed.
pub fn unflatten(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_UNFLATTEN_OFF") {
        return false;
    }
    let consts = const_regs(f);
    let Some(state) = state_reg(f, &consts) else {
        return false;
    };
    let mut changed = false;
    for _ in 0..ROUNDS {
        let mut round = false;
        let by_start: HashMap<u64, usize> = f
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, i))
            .collect();
        for p in 0..f.blocks.len() {
            if f.blocks[p].stmts.is_empty() || dispatching(&f.blocks[p], state) {
                continue;
            }
            if thread(f, &by_start, &consts, state, p) {
                round = true;
            }
        }
        if !round {
            break;
        }
        changed = true;
        relink(f, &by_start_now(f));
        drop_unreached(f);
    }
    changed
}

fn by_start_now(f: &Func) -> HashMap<u64, usize> {
    f.blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| !b.stmts.is_empty())
        .map(|(i, b)| (b.start, i))
        .collect()
}

/// The successors as the blocks' last statements say.
fn relink(f: &mut Func, by_start: &HashMap<u64, usize>) {
    for b in &mut f.blocks {
        b.succs = match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Jump(t)) => by_start.get(t).copied().into_iter().collect(),
            Some(StmtKind::Branch(_, t, e)) => [t, e]
                .iter()
                .filter_map(|x| by_start.get(*x).copied())
                .collect(),
            Some(StmtKind::IndirectJump(_, ts)) => {
                let mut v: Vec<usize> = Vec::new();
                for t in ts {
                    if let Some(&x) = by_start.get(t)
                        && !v.contains(&x)
                    {
                        v.push(x);
                    }
                }
                v
            }
            _ => b.succs.clone(),
        };
    }
    f.relink();
}

/// Blocks no longer reached from the entry: emptied.
fn drop_unreached(f: &mut Func) {
    let mut seen = vec![false; f.blocks.len()];
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        if b >= seen.len() || seen[b] {
            continue;
        }
        seen[b] = true;
        work.extend(f.blocks[b].succs.iter().copied());
    }
    for (i, b) in f.blocks.iter_mut().enumerate() {
        if !seen[i] && !b.stmts.is_empty() {
            b.stmts.clear();
            b.succs.clear();
        }
    }
    f.relink();
}

/// The condition of the `cmov` that chose the state last among `stmts`
/// (through copies, `r9 = r11`), where it holds as they end: nothing it
/// reads set again after it.
fn own_condition(stmts: &[Stmt], state: u8) -> Option<Expr> {
    let mut want = Loc::Reg(state);
    let mut end = stmts.len();
    for _ in 0..4 {
        let i = stmts[..end]
            .iter()
            .rposition(|s| s.defs().contains(&want))?;
        let StmtKind::Assign(_, e) = &stmts[i].kind else {
            return None;
        };
        match bare(e) {
            Expr::Select(c, _, _) => {
                let c = (**c).clone();
                let after = &stmts[i + 1..];
                let read = reads(&c);
                let clobbered = after.iter().any(|s| {
                    s.defs().iter().any(|d| read.contains(d))
                        || (c.reads_memory()
                            && matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. }))
                });
                return (!clobbered).then_some(c);
            }
            Expr::Loc(l @ Loc::Reg(_)) => {
                want = *l;
                end = i;
            }
            _ => return None,
        }
    }
    None
}

/// Strips the lifter's casts (`(uint32_t)`, widening).
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Zext(x, _, _) | Expr::Trunc(x, _) => bare(x),
        e => e,
    }
}

/// Block `p` sent where the state it leaves with takes it. The ways it can
/// leave for the dispatcher:
/// - its last statements test the state (a dispatcher's test at its end:
///   gcc's `cmov` then `cmp edx, K; jne`): those taken off;
/// - it jumps to a dispatcher block;
/// - it jumps to a block that passes on to one (copied in first, when
///   small, or joined, when only this one comes to it).
fn thread(
    f: &mut Func,
    by_start: &HashMap<u64, usize>,
    consts: &HashMap<u8, u64>,
    state: u8,
    p: usize,
) -> bool {
    let blk = &f.blocks[p];
    let n = blk.stmts.len();
    let Some(last) = blk.stmts.last() else {
        return false;
    };
    // Where its own statements end, and the tests that follow them.
    let (body_end, tail): (usize, Vec<Stmt>) = match &last.kind {
        StmtKind::Branch(Expr::Cond(_, fl), _, _) if matches!(**fl, Expr::Loc(Loc::Flags)) => {
            let mut k = n - 1;
            while k > 0
                && testing(&blk.stmts[k - 1], state)
                && !matches!(blk.stmts[k - 1].kind, StmtKind::Nop)
            {
                k -= 1;
            }
            if k == n - 1 {
                return false;
            }
            (k, blk.stmts[k..].to_vec())
        }
        StmtKind::Jump(t) => {
            let Some(&x) = by_start.get(t) else {
                return false;
            };
            if x == p {
                return false;
            }
            if dispatching(&f.blocks[x], state) {
                (n - 1, vec![last.clone()])
            } else {
                // (A block that leaves for the dispatcher: joined if only
                // this one comes to it, copied in if it's small and sets
                // no state.)
                let xb = &f.blocks[x];
                let ends_in = |b: &Block| match b.stmts.last().map(|s| &s.kind) {
                    Some(StmtKind::Jump(t)) => by_start
                        .get(t)
                        .is_some_and(|&d| d != x && dispatching(&f.blocks[d], state)),
                    Some(StmtKind::Branch(Expr::Cond(_, fl), _, _)) => {
                        matches!(**fl, Expr::Loc(Loc::Flags))
                            && b.stmts.len() >= 2
                            && testing(&b.stmts[b.stmts.len() - 2], state)
                    }
                    _ => false,
                };
                if x == 0 || !ends_in(xb) {
                    return false;
                }
                let calls = xb.stmts.iter().any(|s| {
                    matches!(
                        s.kind,
                        StmtKind::Call { .. } | StmtKind::Return(_) | StmtKind::IndirectJump(..)
                    )
                });
                let join = xb.preds == [p];
                let copy = !calls && xb.stmts.len() <= COPY_MAX;
                if !join && !copy {
                    return false;
                }
                // (Only where the state is known as it leaves, the block's
                // statements after its own.)
                let mut sym = Sym::new();
                sym.run(&blk.stmts[..n - 1], consts);
                sym.run(&xb.stmts[..xb.stmts.len() - 1], consts);
                if !join
                    && sym
                        .value(&Expr::Loc(Loc::Reg(state)), consts)
                        .and_then(|v| state_of(bare(&v)))
                        .is_none()
                {
                    return false;
                }
                let mut moved = xb.stmts.clone();
                let addrs = last.addrs.clone();
                if let Some(first) = moved.first_mut() {
                    first.addrs.extend(addrs);
                }
                let pb = &mut f.blocks[p];
                pb.stmts.pop();
                pb.stmts.extend(moved);
                if join {
                    f.blocks[x].stmts.clear();
                    f.blocks[x].succs.clear();
                }
                return true;
            }
        }
        _ => return false,
    };
    let mut sym = Sym::new();
    sym.run(&blk.stmts[..body_end], consts);
    let Some(v) = sym.value(&Expr::Loc(Loc::Reg(state)), consts) else {
        return false;
    };
    let addrs: Vec<u64> = tail.iter().flat_map(|s| s.addrs.iter().copied()).collect();
    let term = match state_of(bare(&v)) {
        Some(State::Known(k)) => {
            let Some(t) = dispatch(f, by_start, state, &tail, k) else {
                return false;
            };
            StmtKind::Jump(f.blocks[t].start)
        }
        Some(State::OneOf(c, a, b)) => {
            // (The condition as the `cmov` that chose has it, where nothing
            // it reads is set again before the block's end; else on what
            // the block began with, where that is still so.)
            let c = match own_condition(&blk.stmts[..body_end], state) {
                Some(own) => own,
                None => {
                    let changed = |l: &Loc| sym.vals.contains_key(l) || sym.lost.contains(l);
                    if reads(&c).iter().any(changed) || (c.reads_memory() && sym.stores) {
                        return false;
                    }
                    c
                }
            };
            let (Some(ta), Some(tb)) = (
                dispatch(f, by_start, state, &tail, a),
                dispatch(f, by_start, state, &tail, b),
            ) else {
                return false;
            };
            if ta == tb {
                StmtKind::Jump(f.blocks[ta].start)
            } else {
                StmtKind::Branch(c, f.blocks[ta].start, f.blocks[tb].start)
            }
        }
        None => return false,
    };
    let pb = &mut f.blocks[p];
    pb.stmts.truncate(body_end);
    pb.stmts.push(Stmt { kind: term, addrs });
    true
}
