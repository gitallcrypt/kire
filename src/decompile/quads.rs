//! `long double` on AArch64 (Linux, the BSDs): 128 bits in a vector
//! register, its arithmetic in libgcc's or compiler-rt's functions.
//! `__addtf3`'s call as `a + b`, `__lttf2`'s result as the comparison it
//! stands for, and the values they work on, copied and loaded as whole
//! vector registers, as `long double`s (`X87_W` wide, as x86-64's are
//! here). Change 1108, `KIRE_QUADS_OFF`.

use std::collections::BTreeSet;

use crate::hmap::HashMap;

use super::arm64::V0;
use super::ir::{BinOp, Callee, Expr, Loc, StmtKind};
use super::passes::Func;
use super::proto::CType;
use super::simplify::X87_W;

const W: u8 = X87_W;

fn vector(l: &Loc) -> Option<u8> {
    match l {
        Loc::Reg(r) if (V0..V0 + 32).contains(r) => Some(*r),
        _ => None,
    }
}

/// The value in the vector register `r`, `w` bytes of it.
fn float(r: u8, w: u8) -> Expr {
    Expr::Bits(Box::new(Expr::Loc(Loc::Reg(r))), w, true)
}

/// What a helper gives: where, and the operation on `q0`, `q1` (or `w0`).
fn helper(name: &str) -> Option<(Loc, Expr)> {
    let (q0, q1) = (Loc::Reg(V0), Loc::Reg(0));
    let (a, b) = (|| float(V0, W), || float(V0 + 1, W));
    let bin = |op| Some((q0, Expr::bin(op, a(), b(), W)));
    // Less than zero, zero or more, with a NaN as `of` has it (one function
    // of two names in libgcc and compiler-rt, `__lttf2` and `__letf2`): a
    // comparison where it is tested (`simplify`'s `cmp`).
    let order = |of: &str| {
        let r = Expr::Call(Box::new(Callee::Named(of.into())), vec![a(), b()]);
        Some((q1, Expr::zext(Expr::trunc(r, 4), 4, 8)))
    };
    let to_float = |x, from| Some((q0, Expr::IntToFloat(Box::new(x), from, W)));
    let to_int = |w| Expr::FloatToInt(Box::new(a()), W, w);
    let x0 = || Expr::Loc(Loc::Reg(0));
    match name {
        "__addtf3" => bin(BinOp::FAdd),
        "__subtf3" => bin(BinOp::FSub),
        "__multf3" => bin(BinOp::FMul),
        "__divtf3" => bin(BinOp::FDiv),
        "__unordtf2" => {
            let c = Expr::Call(Box::new(Callee::Named("__isunordered".into())), vec![a(), b()]);
            Some((q1, Expr::zext(Expr::trunc(c, 4), 4, 8)))
        }
        "__negtf2" => Some((q0, Expr::Neg(Box::new(a()), W))),
        "__extendsftf2" => Some((q0, Expr::FloatToFloat(Box::new(float(V0, 4)), 4, W))),
        "__extenddftf2" => Some((q0, Expr::FloatToFloat(Box::new(float(V0, 8)), 8, W))),
        "__trunctfsf2" => Some((q0, Expr::FloatToFloat(Box::new(a()), W, 4))),
        "__trunctfdf2" => Some((q0, Expr::FloatToFloat(Box::new(a()), W, 8))),
        "__floatsitf" => to_float(Expr::trunc(x0(), 4), 4),
        "__floatditf" => to_float(x0(), 8),
        "__floatunditf" => to_float(super::arm64::unsigned64(x0()), 8),
        "__floatunsitf" => to_float(Expr::zext(Expr::trunc(x0(), 4), 4, 8), 8),
        "__fixunstfdi" => Some((q1, Expr::Call(Box::new(Callee::Named("__f2u64".into())), vec![a()]))),
        "__fixtfsi" => Some((q1, Expr::zext(to_int(4), 4, 8))),
        "__fixunstfsi" => Some((q1, Expr::zext(Expr::Call(Box::new(Callee::Named("__f2u32".into())), vec![a()]), 4, 8))),
        "__fixtfdi" => Some((q1, to_int(8))),
        "__lttf2" | "__letf2" | "__eqtf2" | "__netf2" | "__cmptf2" => order("__quad_lt"),
        "__gttf2" | "__getf2" => order("__quad_gt"),
        _ => None,
    }
}

/// The values of the vector registers, each known by where it is written:
/// those one read can find are one (a tree of them, `up`).
struct Values {
    up: Vec<usize>,
    /// Is a `long double`.
    long: Vec<bool>,
}

impl Values {
    fn add(&mut self) -> usize {
        self.up.push(self.up.len());
        self.long.push(false);
        self.up.len() - 1
    }

    fn top(&mut self, mut i: usize) -> usize {
        while self.up[i] != i {
            self.up[i] = self.up[self.up[i]];
            i = self.up[i];
        }
        i
    }

    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.top(a), self.top(b));
        if a != b {
            self.up[b] = a;
            self.long[a] |= self.long[b];
        }
    }

    fn is_long(&mut self, i: usize) -> bool {
        let i = self.top(i);
        self.long[i]
    }
}

/// The vector registers a `long double` is passed in, by the types of the
/// parameters.
pub fn passed<'a>(conv: super::Conv, params: impl Iterator<Item = &'a CType>) -> Vec<u8> {
    let (mut at, mut out) = (0, Vec::new());
    for t in params {
        if t.is_float() && at < 8 {
            if t.is_quad(conv) {
                out.push(V0 + at);
            }
            at += 1;
        }
    }
    out
}

/// The registers a callee takes `long double`s in, and whether it gives
/// one.
pub type Takes = (Vec<u8>, bool);

/// The operators, and the values.
pub fn long_doubles(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>, callee: &dyn Fn(&Callee) -> Option<Takes>) {
    if f.conv != super::Conv::Aapcs64 || crate::switches::on("KIRE_QUADS_OFF") {
        return;
    }
    let own = f.proto.clone();
    let mut found = own
        .as_ref()
        .is_some_and(|p| p.ret.is_quad(f.conv) || p.params.iter().any(|x| x.ty.is_quad(f.conv)));
    // The calls that take or give one: (block, statement).
    let mut calls: HashMap<(usize, usize), Takes> = HashMap::default();
    for bi in 0..f.blocks.len() {
        let mut i = 0;
        while i < f.blocks[bi].stmts.len() {
            if let StmtKind::Call { callee: c, tail, .. } = &f.blocks[bi].stmts[i].kind {
                let (tail, n) = (*tail, name(c));
                // (Zig's: `compiler_rt.addf3.__addtf3`.)
                let n = n.as_deref().map(|n| match n.strip_prefix("compiler_rt.") {
                    Some(n) => n.rsplit('.').next().unwrap_or(n),
                    None => n.split('@').next().unwrap_or(n),
                });
                if let Some((l, e)) = n.and_then(helper) {
                    found = true;
                    let s = &mut f.blocks[bi].stmts[i];
                    s.kind = StmtKind::Assign(l, e);
                    if tail {
                        let mut r = s.clone();
                        r.kind = StmtKind::Return(None);
                        f.blocks[bi].stmts.insert(i + 1, r);
                    }
                } else if let Some((regs, gives)) = callee(c)
                    && (gives || !regs.is_empty())
                {
                    found = true;
                    calls.insert((bi, i), (regs, gives));
                }
            }
            i += 1;
        }
    }
    if !found {
        return;
    }
    // (A register stored whole, `str q0`, as all its bytes.)
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        if let StmtKind::Assign(_, e) | StmtKind::Store(_, e, 16) = &mut s.kind
            && let Expr::Bits(x, 16, _) = e
            && matches!(**x, Expr::Loc(_))
        {
            *e = std::mem::replace(&mut **x, Expr::Const(0, 8));
        }
    }
    // Each value: those the function starts with, one for each register;
    // one for each write; one for each slot of sixteen bytes.
    let mut v = Values {
        up: Vec::new(),
        long: Vec::new(),
    };
    type State = Vec<BTreeSet<usize>>;
    let n = f.blocks.len();
    let start: State = (0..32).map(|_| BTreeSet::from([v.add()])).collect();
    if let Some(p) = &own {
        for r in passed(f.conv, p.params.iter().map(|x| &x.ty)) {
            v.long[usize::from(r - V0)] = true;
        }
    }
    let mut slots: HashMap<i64, usize> = HashMap::default();
    let mut written: HashMap<(usize, usize, u8), usize> = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            for r in s.defs().iter().filter_map(vector) {
                written.entry((bi, i, r)).or_insert_with(|| v.add());
            }
            let mut slot = |l: &Loc| {
                if let Loc::Stack(o, 16) = l {
                    slots.entry(*o).or_insert_with(|| v.add());
                }
            };
            s.defs().iter().for_each(&mut slot);
            s.uses().iter().for_each(&mut slot);
            // (Or in memory, a slot whose address is taken.)
            let (mut from, mut to) = (None, None);
            match &s.kind {
                StmtKind::Assign(_, e) => from = slot_of(e),
                StmtKind::Store(a, _, 16) => to = stack_at(a),
                _ => {}
            }
            for o in from.into_iter().chain(to) {
                slots.entry(o).or_insert_with(|| v.add());
            }
        }
    }
    let mut at: Vec<State> = vec![vec![BTreeSet::new(); 32]; n];
    at[0] = start;
    let mut work: Vec<usize> = (0..n).rev().collect();
    while let Some(b) = work.pop() {
        let mut now = at[b].clone();
        for i in 0..f.blocks[b].stmts.len() {
            for r in f.blocks[b].stmts[i].defs().iter().filter_map(vector) {
                now[usize::from(r - V0)] = BTreeSet::from([written[&(b, i, r)]]);
            }
        }
        for &s in &f.blocks[b].succs {
            let mut more = false;
            for (to, from) in at[s].iter_mut().zip(&now) {
                let had = to.len();
                to.extend(from);
                more |= to.len() > had;
            }
            if more && !work.contains(&s) {
                work.push(s);
            }
        }
    }
    // What each statement reads: one value, and the same as what a copy of
    // it writes.
    let mut read: HashMap<(usize, usize, u8), usize> = HashMap::default();
    let mut given: Option<usize> = None;
    for b in 0..n {
        let mut now = std::mem::take(&mut at[b]);
        for (i, s) in f.blocks[b].stmts.iter().enumerate() {
            let mut look = |r: u8, v: &mut Values| -> Option<usize> {
                let mut of = now[usize::from(r - V0)].iter().copied();
                let first = of.next()?;
                of.for_each(|x| v.join(first, x));
                read.insert((b, i, r), first);
                Some(first)
            };
            for r in s.uses().iter().filter_map(vector) {
                look(r, &mut v);
            }
            // (Without a prototype, one value of the returns': where one
            // is a `long double`, so are the others.)
            if let StmtKind::Return(None) = s.kind
                && own.as_ref().is_none_or(|p| p.ret.is_quad(f.conv))
                && let Some(x) = look(V0, &mut v)
            {
                match given {
                    Some(g) => v.join(g, x),
                    None => given = Some(x),
                }
                if own.is_some() {
                    let x = v.top(x);
                    v.long[x] = true;
                }
            }
            if let Some((regs, _)) = calls.get(&(b, i)) {
                for &r in regs {
                    if let Some(x) = look(r, &mut v) {
                        let x = v.top(x);
                        v.long[x] = true;
                    }
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Bits(x, W, true) = x
                        && let Expr::Loc(l) = &**x
                        && let Some(r) = vector(l)
                        && let Some(x) = look(r, &mut v)
                    {
                        let x = v.top(x);
                        v.long[x] = true;
                    }
                });
            }
            for r in s.defs().iter().filter_map(vector) {
                let d = written[&(b, i, r)];
                match &s.kind {
                    StmtKind::Assign(_, e @ (Expr::Loc(_) | Expr::Load(_, 16, _))) => {
                        let from = match e {
                            Expr::Loc(l) if let Some(r) = vector(l) => now[usize::from(r - V0)].iter().next().copied(),
                            e => slot_of(e).and_then(|o| slots.get(&o).copied()),
                        };
                        if let Some(x) = from {
                            v.join(x, d);
                        }
                    }
                    StmtKind::Assign(_, e) if e.is_float() && e.width() == W => {
                        let d = v.top(d);
                        v.long[d] = true;
                    }
                    StmtKind::Call { .. }
                        if r == V0 && calls.get(&(b, i)).is_some_and(|c| c.1) =>
                    {
                        let d = v.top(d);
                        v.long[d] = true;
                    }
                    _ => {}
                }
            }
            let (to, e) = match &s.kind {
                StmtKind::Assign(Loc::Stack(o, 16), e) => (Some(*o), Some(e)),
                StmtKind::Store(a, e, 16) => (stack_at(a), Some(e)),
                _ => (None, None),
            };
            if let (Some(o), Some(e)) = (to, e) {
                let from = match e {
                    Expr::Loc(l) if let Some(r) = vector(l) => now[usize::from(r - V0)].iter().next().copied(),
                    e => slot_of(e).and_then(|o| slots.get(&o).copied()),
                };
                if let Some(x) = from {
                    v.join(x, slots[&o]);
                }
            }
            for r in s.defs().iter().filter_map(vector) {
                now[usize::from(r - V0)] = BTreeSet::from([written[&(b, i, r)]]);
            }
        }
    }
    let long_slots: BTreeSet<i64> = slots.iter().filter(|(_, x)| v.is_long(**x)).map(|(o, _)| *o).collect();
    // Those whose bytes are used on their own too (`fabsl`'s sign) stay
    // sixteen, and a union.
    let mut used: BTreeSet<(i64, u8)> = BTreeSet::new();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, w) = l {
                used.insert((o, w));
            }
        }
        if let StmtKind::Store(Expr::StackAddr(o), _, w) = s.kind {
            used.insert((o, w));
        }
        for e in s.exprs() {
            e.walk(&mut |e| {
                if let Expr::Load(a, w, _) = e
                    && let Expr::StackAddr(o) = **a
                {
                    used.insert((o, *w));
                }
            });
        }
    }
    let parts = |o: i64| used.iter().any(|&(p, w)| (p, w) != (o, 16) && p < o + 16 && o < p + i64::from(w));
    let whole = |o: &i64| long_slots.contains(o) && !parts(*o);
    let mut quad_slots: BTreeSet<i64> = long_slots.iter().copied().filter(|o| parts(*o)).collect();
    for b in 0..n {
        for (i, s) in f.blocks[b].stmts.iter_mut().enumerate() {
            let copy = matches!(&s.kind, StmtKind::Assign(_, Expr::Loc(_)) | StmtKind::Store(_, Expr::Loc(_), 16));
            s.map_exprs(&mut |e| {
                e.map(&mut |e| match e {
                    // (A vector made of one: all its bits.)
                    Expr::Loc(l) if !copy && let Some(r) = vector(&l) && read.get(&(b, i, r)).is_some_and(|x| v.is_long(*x)) => {
                        Expr::Bits(Box::new(float(r, W)), 16, false)
                    }
                    Expr::Bits(x, w, fl) => match *x {
                        Expr::Bits(y, 16, false) if matches!(*y, Expr::Bits(_, W, true)) => {
                            if (w, fl) == (W, true) { *y } else { Expr::Bits(Box::new(Expr::Bits(y, 16, false)), w, fl) }
                        }
                        x => Expr::Bits(Box::new(x), w, fl),
                    },
                    e => e,
                })
            });
            match &mut s.kind {
                StmtKind::Assign(l, e) => {
                    let slot = matches!(l, Loc::Stack(o, 16) if long_slots.contains(o));
                    let long = slot || vector(l).is_some_and(|r| v.is_long(written[&(b, i, r)]));
                    if let Loc::Stack(o, w @ 16) = l
                        && whole(o)
                    {
                        *w = W;
                    }
                    if long {
                        let old = std::mem::replace(e, Expr::Const(0, 8));
                        *e = match old {
                            Expr::Load(a, 16, _) => match *a {
                                Expr::StackAddr(o) if parts(o) => {
                                    quad_slots.insert(o);
                                    Expr::Bits(Box::new(Expr::Load(a, 16, true)), W, true)
                                }
                                _ => Expr::Load(a, W, true),
                            },
                            Expr::Loc(Loc::Stack(o, 16)) if whole(&o) => Expr::Loc(Loc::Stack(o, W)),
                            // (Zero, as a vector.)
                            e if zero(&e) => Expr::FConst(0.0, W),
                            e if e.is_float() && e.width() == W => e,
                            e => Expr::Bits(Box::new(e), W, true),
                        };
                    }
                }
                StmtKind::Store(a, e, w @ 16)
                    if let Expr::Loc(l) = &*e
                        && let Some(r) = vector(l)
                        && read.get(&(b, i, r)).is_some_and(|x| v.is_long(*x)) =>
                {
                    *e = float(r, W);
                    match *a {
                        Expr::StackAddr(o) if parts(o) => {
                            quad_slots.insert(o);
                            *e = Expr::Bits(Box::new(float(r, W)), 16, false);
                        }
                        _ => *w = W,
                    }
                }
                StmtKind::Store(_, e, w @ 16)
                    if let Expr::Loc(Loc::Stack(o, 16)) = *e
                        && whole(&o) =>
                {
                    *w = W;
                    *e = Expr::Loc(Loc::Stack(o, W));
                }
                _ => {}
            }
        }
    }
    f.quad_slots = quad_slots;
}

/// The stack slot an address is.
fn stack_at(a: &Expr) -> Option<i64> {
    match a {
        Expr::StackAddr(o) => Some(*o),
        _ => None,
    }
}

/// The slot of sixteen bytes read whole, as a variable or in memory.
fn slot_of(e: &Expr) -> Option<i64> {
    match e {
        Expr::Loc(Loc::Stack(o, 16)) => Some(*o),
        Expr::Load(a, 16, _) => stack_at(a),
        _ => None,
    }
}

/// A vector of zeros (`movi v0.2d, #0`).
fn zero(e: &Expr) -> bool {
    match e {
        Expr::Const(0, _) => true,
        Expr::Call(c, args) => {
            matches!(&**c, Callee::Named(n) if n.starts_with("__vec_") || n.starts_with("vmovq_n_"))
                && args.iter().all(|a| matches!(a, Expr::Const(0, _)))
        }
        _ => false,
    }
}
