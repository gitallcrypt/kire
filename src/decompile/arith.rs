//! Division by a constant, the remainder, and tests of divisibility, as
//! compilers write them without a divide instruction: a multiplication by
//! a "magic" reciprocal and shifts (`(x * 0x66666667 >> 34) - (x >> 31)`
//! is `x / 10`), a select and a shift for a power of two, the remainder as
//! `x - x / d * d`, and divisibility as a multiplication by the divisor's
//! inverse (`__ror(y * 0xc28f5c29 + 0x51eb850, 2) <= 0x28f5c28` is `y % 100
//! == 0`).
//!
//! Rather than matching each compiler's sequence, an expression of one
//! value that looks like one of these is evaluated on many values (edges,
//! multiples of the divisor and around them, and a few hundred others) and
//! replaced when it agrees with `x / d`, `x % d` or `x % d == 0` on all of
//! them, signed or unsigned, at the value's width.

use super::ir::*;
use super::passes::Func;
use super::simplify::width;

thread_local! {
    /// Registers every write in the function zero-extends from 32 bits
    /// or fewer (`mov edi, esi`): their upper bytes are known zero, so a
    /// division at 32 bits may read them (`narrow_registers`).
    static NARROW: std::cell::RefCell<std::collections::HashSet<Loc>> = Default::default();
    /// More such registers, for the one expression being read: given 32
    /// bits or fewer, zero-extended, in its block (cleared for each).
    static NARROW_HERE: std::cell::RefCell<Vec<Loc>> = Default::default();
}

/// Where a block's statements write and read each location (sorted
/// statement indices): the last write before a statement, and the reads
/// between two, found without walking the block (one of tens of
/// thousands of statements, as a protector's mutated code has, walked
/// for each expression in it took minutes).
struct BlockIndex {
    defs: crate::hmap::HashMap<Loc, Vec<usize>>,
    uses: crate::hmap::HashMap<Loc, Vec<usize>>,
}

impl BlockIndex {
    fn new(stmts: &[Stmt]) -> Self {
        let mut defs: crate::hmap::HashMap<Loc, Vec<usize>> = Default::default();
        let mut uses: crate::hmap::HashMap<Loc, Vec<usize>> = Default::default();
        for (i, s) in stmts.iter().enumerate() {
            for l in s.defs() {
                let v = defs.entry(l).or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
            for l in s.uses() {
                let v = uses.entry(l).or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
        }
        BlockIndex { defs, uses }
    }

    /// The last statement before `at` that writes `l`.
    fn last_def_before(&self, l: Loc, at: usize) -> Option<usize> {
        let v = self.defs.get(&l)?;
        let k = v.partition_point(|&i| i < at);
        (k > 0).then(|| v[k - 1])
    }

    /// Does a statement in `from..to` write `l`?
    fn written_in(&self, l: Loc, from: usize, to: usize) -> bool {
        self.defs.get(&l).is_some_and(|v| {
            let k = v.partition_point(|&i| i < from);
            k < v.len() && v[k] < to
        })
    }

    /// The first statement at or after `from` that writes `l`.
    fn next_def(&self, l: Loc, from: usize) -> Option<usize> {
        let v = self.defs.get(&l)?;
        let k = v.partition_point(|&i| i < from);
        v.get(k).copied()
    }

    /// How many statements in `from..=to` read `l`.
    fn reads_in(&self, l: Loc, from: usize, to: usize) -> usize {
        self.uses.get(&l).map_or(0, |v| v.partition_point(|&i| i <= to) - v.partition_point(|&i| i < from))
    }

    /// Statement `i` now reads `new` (it read `old`).
    fn reads_changed(&mut self, i: usize, old: &[Loc], new: &[Loc]) {
        for l in old {
            if let Some(v) = self.uses.get_mut(l)
                && let Ok(k) = v.binary_search(&i)
            {
                v.remove(k);
            }
        }
        for l in new {
            let v = self.uses.entry(*l).or_default();
            if let Err(k) = v.binary_search(&i) {
                v.insert(k, i);
            }
        }
    }
}

/// Is `l` known to have its upper 32 bits zero (`NARROW`, `NARROW_HERE`)?
fn known_narrow(l: &Loc) -> bool {
    NARROW.with(|n| n.borrow().contains(l)) || NARROW_HERE.with(|n| n.borrow().contains(l))
}

fn narrow_here(l: Loc) {
    NARROW_HERE.with(|n| {
        let mut n = n.borrow_mut();
        if !n.contains(&l) {
            n.push(l);
        }
    });
}

/// The registers whose every write leaves the upper 32 bits zero.
fn narrow_registers(f: &Func) -> std::collections::HashSet<Loc> {
    let mut ok: std::collections::HashMap<Loc, bool> = Default::default();
    for b in &f.blocks {
        for st in &b.stmts {
            if let StmtKind::Assign(l @ Loc::Reg(_), e) = &st.kind {
                let narrow = match e {
                    Expr::Zext(_, w, 8) => *w <= 4,
                    Expr::Const(c, _) => *c <= u32::MAX as u64,
                    _ => false,
                };
                let v = ok.entry(*l).or_insert(true);
                *v &= narrow;
            } else {
                for l in st.defs() {
                    if matches!(l, Loc::Reg(_)) {
                        ok.insert(l, false);
                    }
                }
            }
        }
    }
    ok.into_iter().filter(|(_, v)| *v).map(|(l, _)| l).collect()
}

fn mask(v: u64, w: u8) -> u64 {
    if w >= 8 {
        v
    } else {
        v & ((1u64 << (w as u32 * 8)) - 1)
    }
}

fn sx(v: u64, w: u8) -> i64 {
    if w >= 8 {
        v as i64
    } else {
        let s = 64 - w as u32 * 8;
        ((v << s) as i64) >> s
    }
}

/// The value of `e` when `leaf` (the one location or parameter it reads)
/// is `x`. None: it does something not followed here.
fn eval(e: &Expr, leaf: &Expr, x: u64) -> Option<u64> {
    let r = |a: &Expr| eval(a, leaf, x);
    Some(match e {
        // (A parameter narrower than the register: its own bits, whatever
        // sign the sample has. `unsigned short a` divided by 10 on 32-bit
        // ARM had been `(int16_t)a / 10`. Change 1004.)
        e if e == leaf => match e {
            Expr::Param(_, w @ (1 | 2)) => mask(x, *w),
            _ => x,
        },
        Expr::Const(v, w) => mask(*v, *w),
        Expr::Bin(op, a, b, w) => {
            let w = *w;
            let (a, b) = (mask(r(a)?, w), mask(r(b)?, w));
            let bits = w as u32 * 8;
            let v = match op {
                BinOp::Add => a.wrapping_add(b),
                BinOp::Sub => a.wrapping_sub(b),
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::SDiv => {
                    let (a, b) = (sx(a, w), sx(b, w));
                    if b == 0 {
                        return None;
                    }
                    a.checked_div(b)? as u64
                }
                BinOp::SRem => {
                    let (a, b) = (sx(a, w), sx(b, w));
                    if b == 0 {
                        return None;
                    }
                    a.checked_rem(b)? as u64
                }
                BinOp::UDiv => a.checked_div(b)?,
                BinOp::URem => a.checked_rem(b)?,
                BinOp::And => a & b,
                BinOp::Or => a | b,
                BinOp::Xor => a ^ b,
                BinOp::Shl => {
                    if b >= bits as u64 {
                        0
                    } else {
                        a << b
                    }
                }
                BinOp::Shr => {
                    if b >= bits as u64 {
                        0
                    } else {
                        a >> b
                    }
                }
                BinOp::Sar => (sx(a, w) >> b.min(bits as u64 - 1)) as u64,
                BinOp::Rol | BinOp::Ror => {
                    let k = (b % bits as u64) as u32;
                    if k == 0 {
                        a
                    } else if *op == BinOp::Rol {
                        (a << k) | (a >> (bits - k))
                    } else {
                        (a >> k) | (a << (bits - k))
                    }
                }
                _ => return None,
            };
            mask(v, w)
        }
        Expr::Neg(a, w) => mask(r(a)?.wrapping_neg(), *w),
        Expr::Not(a, w) => mask(!r(a)?, *w),
        Expr::Trunc(a, w) => mask(r(a)?, *w),
        Expr::Zext(a, from, _) => mask(r(a)?, *from),
        Expr::Sext(a, from, to) => mask(sx(r(a)?, *from) as u64, *to),
        Expr::Cmp(op, a, b, w) => {
            let w = *w;
            let (a, b) = (mask(r(a)?, w), mask(r(b)?, w));
            let (sa, sb) = (sx(a, w), sx(b, w));
            u64::from(match op {
                CmpOp::Eq => a == b,
                CmpOp::Ne => a != b,
                CmpOp::Lt => sa < sb,
                CmpOp::Le => sa <= sb,
                CmpOp::Gt => sa > sb,
                CmpOp::Ge => sa >= sb,
                CmpOp::Ult => a < b,
                CmpOp::Ule => a <= b,
                CmpOp::Ugt => a > b,
                CmpOp::Uge => a >= b,
                _ => return None,
            })
        }
        Expr::LNot(a) => u64::from(r(a)? == 0),
        Expr::LAnd(a, b) => u64::from(r(a)? != 0 && r(b)? != 0),
        Expr::LOr(a, b) => u64::from(r(a)? != 0 || r(b)? != 0),
        Expr::Select(c, a, b) => {
            if r(c)? != 0 {
                r(a)?
            } else {
                r(b)?
            }
        }
        Expr::Call(c, args) if args.len() == 2 => {
            let Callee::Named(n) = &**c else { return None };
            let w = width(&args[0]).min(8);
            let (a, b) = (mask(r(&args[0])?, w), mask(r(&args[1])?, w));
            let bits = w as u32 * 8;
            match n.as_str() {
                "__umulh" => mask(((a as u128 * b as u128) >> bits) as u64, w),
                "__mulh" => {
                    let p = sx(a, w) as i128 * sx(b, w) as i128;
                    mask((p >> bits) as u64, w)
                }
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// A constant, through the casts around it.
fn konst(e: &Expr) -> Option<u64> {
    match e {
        Expr::Const(k, w) => Some(mask(*k, *w)),
        Expr::Zext(a, ..) | Expr::Trunc(a, _) => konst(a),
        Expr::Sext(a, from, to) => konst(a).map(|k| mask(sx(k, *from) as u64, *to)),
        _ => None,
    }
}

/// What makes an expression worth trying: a multiplication by a large
/// constant, the high half of a product, a select (a signed division by
/// a power of two), or a division by a constant (a remainder).
fn interesting(e: &Expr) -> bool {
    let mut found = false;
    e.walk(&mut |x| match x {
        Expr::Bin(BinOp::Mul, a, b, _) if konst(a).or(konst(b)).is_some_and(|k| k >= 0x10000) => {
            found = true
        }
        Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "__mulh" || n == "__umulh") => {
            found = true
        }
        Expr::Select(..) => found = true,
        Expr::Bin(BinOp::SDiv | BinOp::UDiv, _, b, _) if konst(b).is_some() => found = true,
        _ => {}
    });
    found
}

/// The one location or parameter `e` reads, if one.
fn single_leaf(e: &Expr) -> Option<Expr> {
    let mut leaf: Option<Expr> = None;
    let mut ok = true;
    e.walk(&mut |x| {
        if let Expr::Loc(_) | Expr::Param(..) = x {
            match &leaf {
                None => leaf = Some(x.clone()),
                Some(l) if l == x => {}
                Some(_) => ok = false,
            }
        }
        if matches!(x, Expr::Load(..) | Expr::Unknown(_) | Expr::FConst(..)) {
            ok = false;
        }
    });
    leaf.filter(|_| ok)
}

/// Deterministic values to test with, at width `w`, around `d` too.
fn samples(w: u8, signed: bool, d: i64) -> Vec<u64> {
    let bits = w as u32 * 8;
    let (min, max): (i128, i128) = if signed {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    } else {
        (0, (1i128 << bits) - 1)
    };
    let half = 1i128 << (bits - 1);
    let mut v: Vec<i128> = vec![
        0,
        1,
        2,
        3,
        7,
        100,
        1000,
        min,
        min + 1,
        max,
        max - 1,
        -1,
        -2,
        -3,
        half,
        half - 1,
        half + 1,
    ];
    let d = d as i128;
    for k in [1i128, 2, 3, 10, 1000, 123_457, -1, -2, -3, -1000] {
        for r in [-1i128, 0, 1] {
            v.push(k * d + r);
        }
    }
    // A simple generator, spread over the range.
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..300 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        // Over the whole range, and small ones.
        v.push(if signed {
            sx(mask(s, w), w) as i128
        } else {
            mask(s, w) as i128
        });
        v.push((s & 0xffff) as i128);
    }
    v.into_iter()
        .filter(|&x| x >= min && x <= max)
        .map(|x| {
            // As the register holds it: sign- or zero-extended.
            if signed { x as i64 as u64 } else { x as u64 }
        })
        .collect()
}

/// Does `e` agree with `want(x)` on every sample? Compared at `ew` bytes
/// (the expression's width), `want` given at `w`.
fn agrees(
    e: &Expr,
    leaf: &Expr,
    w: u8,
    signed: bool,
    d: i64,
    want: &dyn Fn(u64) -> Option<u64>,
) -> bool {
    let ew = width(e).min(8);
    // A leaf wider than `w` (a 64-bit register taken at 32 bits): the
    // expression mustn't read its upper bytes either (`(int)(x / 1000)
    // / 5` is not `x / 5000` at 32 bits: curl's `tftp_set_timeouts`).
    let lw = match leaf {
        Expr::Param(_, pw) => *pw,
        _ => width(leaf),
    };
    let mut junk: u64 = 0x2545_f491_4f6c_dd1d;
    let known_narrow = matches!(leaf, Expr::Loc(l) if known_narrow(l));
    samples(w, signed, d).into_iter().all(|x| {
        let (Some(got), Some(exp)) = (eval(e, leaf, x), want(x)) else {
            return false;
        };
        if lw > w && w < 8 && !known_narrow {
            junk ^= junk << 13;
            junk ^= junk >> 7;
            junk ^= junk << 17;
            let hi = (junk | 1) << (8 * w as u32);
            let y = mask(x, w) | (hi & mask(u64::MAX, lw));
            match eval(e, leaf, y) {
                Some(g) if mask(g, ew.min(w)) == mask(exp, ew.min(w)) => {}
                _ => return false,
            }
        }
        // A boolean is 0 or 1 at any width; otherwise the low bytes both
        // have.
        let n = if matches!(
            e,
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..)
        ) {
            1
        } else {
            ew.min(w)
        };
        mask(got, n) == mask(exp, n)
    })
}

/// The leaf at width `w`, as the result reads it.
fn at_width(leaf: &Expr, w: u8) -> Expr {
    let lw = match leaf {
        Expr::Param(_, pw) => *pw,
        _ => width(leaf),
    };
    if lw > w {
        Expr::trunc(leaf.clone(), w)
    } else {
        leaf.clone()
    }
}

/// Is `e` only a shift or mask of the leaf (`x >> 3`, `x & 7`)? Those are
/// clearer as they are.
fn plain(e: &Expr) -> bool {
    let mut e = e;
    while let Expr::Trunc(a, _) | Expr::Zext(a, ..) | Expr::Sext(a, ..) = e {
        e = a;
    }
    match e {
        Expr::Bin(BinOp::Shr | BinOp::Sar | BinOp::And, a, b, _) => {
            matches!(**b, Expr::Const(..))
                && matches!(
                    **a,
                    Expr::Loc(_)
                        | Expr::Param(..)
                        | Expr::Trunc(..)
                        | Expr::Zext(..)
                        | Expr::Sext(..)
                )
        }
        _ => false,
    }
}

/// `e` as a division, remainder or divisibility test of its one value, if
/// it is one.
pub fn recognise(e: &Expr) -> Option<Expr> {
    if let Some(r) = exact_division(e) {
        return Some(r);
    }
    if !interesting(e) || plain(e) {
        return None;
    }
    if let Some(r) = recognise_leaf(e) {
        return Some(r);
    }
    divide_expression(e)
}

/// `recognise`, with each memory read in `e` taken as a value of its own
/// (`pBt->usableSize * 0xcccccccd >> 34` is `pBt->usableSize / 5`).
pub fn recognise_over_loads(e: &Expr) -> Option<Expr> {
    let mut loads: Vec<Expr> = Vec::new();
    let stand_in = |i: usize| Expr::Loc(Loc::Temp(60_000 + i as u32));
    let masked = e.clone().map(&mut |x| match x {
        Expr::Load(..) => {
            let i = match loads.iter().position(|l| *l == x) {
                Some(i) => i,
                None => {
                    loads.push(x);
                    loads.len() - 1
                }
            };
            stand_in(i)
        }
        x => x,
    });
    // (Each read whole again: one may be read through another, `L->ci->func`.
    // Until change 1053 the inner one was left as `t60001`.)
    for i in 1..loads.len() {
        let (inner, rest) = loads.split_at_mut(i);
        let l = std::mem::replace(&mut rest[0], Expr::Const(0, 1));
        rest[0] = l.map(&mut |x| match x {
            Expr::Loc(Loc::Temp(t)) if t >= 60_000 && ((t - 60_000) as usize) < inner.len() => {
                inner[(t - 60_000) as usize].clone()
            }
            x => x,
        });
    }
    let r = recognise(&masked).or_else(|| recognise_over_dividend(&masked))?;
    Some(r.map(&mut |x| match x {
        Expr::Loc(Loc::Temp(t)) if t >= 60_000 && ((t - 60_000) as usize) < loads.len() => {
            loads[(t - 60_000) as usize].clone()
        }
        x => x,
    }))
}

/// `recognise`, with the value multiplied by the reciprocal taken as one
/// value when it is made of several (Adler-32's `a = a + p[i]; a -= (a *
/// 0x80078071 >> 47) * 0xfff1` is `a = (a + p[i]) % 65521`).
fn recognise_over_dividend(e: &Expr) -> Option<Expr> {
    if crate::switches::on("KIRE_DIVIDEND_SUM_OFF") || single_leaf(e).is_some() || !interesting(e) {
        return None;
    }
    let strip = |mut x: &Expr| {
        while let Expr::Zext(a, ..) | Expr::Trunc(a, _) | Expr::Sext(a, ..) = x {
            x = a;
        }
        x.clone()
    };
    let mut cands: Vec<Expr> = Vec::new();
    // (Only a small sum of values, `a + p[i]`: a larger expression, a
    // select, stays as it was rather than being written out at each use.)
    let small = |v: &Expr| {
        let mut nodes = 0;
        let mut plain = true;
        v.walk(&mut |x| {
            nodes += 1;
            if matches!(
                x,
                Expr::Select(..) | Expr::Call(..) | Expr::Cond(..) | Expr::Cmp(..)
            ) {
                plain = false;
            }
        });
        plain && nodes <= 6
    };
    let mut add = |v: &Expr| {
        let v = strip(v);
        if !matches!(v, Expr::Loc(_) | Expr::Param(..))
            && konst(&v).is_none()
            && small(&v)
            && !cands.contains(&v)
        {
            cands.push(v);
        }
    };
    e.walk(&mut |x| match x {
        Expr::Bin(BinOp::Mul, a, b, _) => {
            for (v, k) in [(a, b), (b, a)] {
                if konst(k).is_some_and(|k| k >= 0x10000) {
                    add(v);
                }
            }
        }
        // (The quotient already found: `x - x / d * d`.)
        Expr::Bin(BinOp::UDiv | BinOp::SDiv, a, b, _) if konst(b).is_some() => add(a),
        _ => {}
    });
    let stand_in = Expr::Loc(Loc::Temp(61_000));
    for v in cands {
        let masked = e
            .clone()
            .map(&mut |x| if x == v { stand_in.clone() } else { x });
        if single_leaf(&masked).is_none() {
            continue;
        }
        // Its parts first (the quotient), then the whole (the remainder).
        let parts = masked.clone().map(&mut |x| recognise(&x).unwrap_or(x));
        let r = recognise(&parts).or_else(|| (parts != masked).then_some(parts));
        if let Some(r) = r {
            let r = r.map(&mut |x| if x == stand_in { v.clone() } else { x });
            return Some(super::simplify::simplify(r));
        }
    }
    None
}

/// A pointer difference divided by the size of what it points at: the
/// difference shifted and multiplied by the inverse of the odd part
/// (`(int32_t)(end - start >> 4) * 0xcccccccd` is `(end - start) / 80`).
/// Right only when the division is exact, as a pointer difference's is.
fn exact_division(e: &Expr) -> Option<Expr> {
    let Expr::Bin(BinOp::Mul, a, b, w) = e else {
        return None;
    };
    let (m, x) = match (konst(a), konst(b)) {
        (Some(m), None) => (m, &**b),
        (None, Some(m)) => (m, &**a),
        _ => return None,
    };
    if m & 1 == 0 || m < 3 {
        return None;
    }
    let d0 = mask(inverse(m), *w);
    if !(3..=0xffff).contains(&d0) {
        return None;
    }
    // Through the cast to the result's width.
    let inner = match x {
        Expr::Trunc(i, _) | Expr::Zext(i, ..) | Expr::Sext(i, ..) => &**i,
        x => x,
    };
    let (diff, k) = match inner {
        Expr::Bin(BinOp::Sar | BinOp::Shr, d, s, _) => (&**d, konst(s)?),
        d => (d, 0),
    };
    let Expr::Bin(BinOp::Sub, ..) = diff else {
        return None;
    };
    if k > 8 {
        return None;
    }
    let dw = width(diff).min(8);
    let q = Expr::Bin(
        BinOp::SDiv,
        Box::new(diff.clone()),
        Box::new(Expr::Const(d0 << k, dw)),
        dw,
    );
    Some(if dw > *w { Expr::trunc(q, *w) } else { q })
}

/// A division of an expression of one value by a constant (`(x * 9) /
/// 10`, `(n - 56) / 24`): the dividend is what the reciprocal multiplies.
fn divide_expression(e: &Expr) -> Option<Expr> {
    let leaf = single_leaf(e)?;
    let mut dividends: Vec<Expr> = Vec::new();
    e.walk(&mut |n| {
        let operand = match n {
            Expr::Bin(BinOp::Mul, a, b, _) if konst(b).is_some_and(|k| k >= 0x10000) => Some(&**a),
            Expr::Bin(BinOp::Mul, a, b, _) if konst(a).is_some_and(|k| k >= 0x10000) => Some(&**b),
            Expr::Call(c, args)
                if args.len() == 2
                    && matches!(&**c, Callee::Named(f) if f == "__mulh" || f == "__umulh") =>
            {
                if konst(&args[0]).is_some() {
                    Some(&args[1])
                } else {
                    Some(&args[0])
                }
            }
            _ => None,
        };
        if let Some(mut d) = operand {
            // The dividend at its own width, before it was widened.
            while let Expr::Zext(i, ..) | Expr::Sext(i, ..) = d {
                d = i;
            }
            if d != &leaf && !matches!(d, Expr::Const(..)) && !dividends.contains(d) {
                dividends.push(d.clone());
            }
        }
    });
    let ew = width(e).min(8);
    for d in dividends {
        let w = width(&d).min(8);
        if w < 4 {
            continue;
        }
        let vals = samples(w, true, 7);
        for signed in [true, false] {
            // The divisor from where the dividend is largest.
            let (mut best, mut at) = (0i128, 0u64);
            for &x in &vals {
                let Some(v) = eval(&d, &leaf, x) else {
                    continue;
                };
                let v = if signed {
                    sx(mask(v, w), w) as i128
                } else {
                    mask(v, w) as i128
                };
                if v.abs() > best.abs() {
                    best = v;
                    at = x;
                }
            }
            let Some(q) = eval(e, &leaf, at) else {
                continue;
            };
            let q = if signed {
                sx(mask(q, ew.min(w)), ew.min(w)) as i128
            } else {
                mask(q, ew.min(w)) as i128
            };
            if q == 0 {
                continue;
            }
            let est = (best / q) as i64;
            for k in [est, est + 1, est - 1] {
                if k.unsigned_abs() < 2 || (!signed && (k < 2 || (k as u64).is_power_of_two())) {
                    continue;
                }
                let f = |x: u64| -> Option<u64> {
                    let v = mask(eval(&d, &leaf, x)?, w);
                    Some(if signed {
                        mask(sx(v, w).checked_div(k)? as u64, w)
                    } else {
                        v / k as u64
                    })
                };
                if agrees_all(e, &leaf, &vals, ew.min(w), &f) && over_dividend(e, &d, w, signed, k)
                {
                    let op = if signed { BinOp::SDiv } else { BinOp::UDiv };
                    let r = Expr::Bin(
                        op,
                        Box::new(d.clone()),
                        Box::new(Expr::Const(mask(k as u64, w), w)),
                        w,
                    );
                    return Some(if ew < w { Expr::trunc(r, ew) } else { r });
                }
            }
        }
    }
    None
}

/// Does `e` give `want(x)` (in the low `n` bytes) for every value?
/// `e` is the dividend `d` divided by `k` for every value `d` can take,
/// not only those the leaf's samples make (`(int)(x / 1000)` is never
/// negative for the leaf's samples, so a floor division by 5, part of
/// the sequence, looked like C's).
fn over_dividend(e: &Expr, d: &Expr, w: u8, signed: bool, k: i64) -> bool {
    let t = Expr::Loc(Loc::Temp(61_000));
    let e2 = e.clone().map(&mut |x| if x == *d { t.clone() } else { x });
    if single_leaf(&e2).as_ref() != Some(&t) {
        // (The leaf still read apart from the dividend: what the samples
        // showed is what there is to go on.)
        return true;
    }
    let ew = width(e).min(8);
    samples(w, signed, k).into_iter().all(|x| {
        let want = if signed {
            sx(x, w).checked_div(k).map(|q| mask(q as u64, w))
        } else {
            Some(mask(x, w) / k as u64)
        };
        match (eval(&e2, &t, x), want) {
            (Some(g), Some(v)) => mask(g, ew.min(w)) == mask(v, ew.min(w)),
            (None, None) => true,
            _ => false,
        }
    })
}

fn agrees_all(
    e: &Expr,
    leaf: &Expr,
    vals: &[u64],
    n: u8,
    want: &dyn Fn(u64) -> Option<u64>,
) -> bool {
    vals.iter().all(|&x| match (eval(e, leaf, x), want(x)) {
        (Some(g), Some(v)) => mask(g, n) == mask(v, n),
        // Where the dividend can't be worked out, neither can the code.
        (None, None) => true,
        _ => false,
    })
}

fn recognise_leaf(e: &Expr) -> Option<Expr> {
    let leaf = single_leaf(e)?;
    let lw = match &leaf {
        Expr::Param(_, pw) => *pw,
        _ => width(&leaf),
    };
    let boolean = matches!(
        e,
        Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..)
    );
    let ew = width(e).min(8);
    // At the value's own width (a parameter's), else the register's, then
    // its low half.
    let mut opw = 0u8;
    e.walk(&mut |n| {
        if let Expr::Bin(_, _, _, w) | Expr::Cmp(_, _, _, w) = n {
            opw = opw.max(*w);
        }
    });
    let widths: &[u8] = match &leaf {
        Expr::Param(..) => &[lw],
        _ if lw >= 8 && opw >= 8 => &[8, 4],
        _ => &[4],
    };
    for &w in widths {
        if w > lw {
            continue;
        }
        for signed in [true, false] {
            let bits = w as u32 * 8;
            let max: u64 = if signed {
                (1u64 << (bits - 1)) - 1
            } else {
                mask(u64::MAX, w)
            };
            let div = |x: u64, d: i64| -> Option<u64> {
                if signed {
                    Some(mask((sx(x, w).checked_div(d)?) as u64, w))
                } else {
                    Some(mask(x, w) / d as u64)
                }
            };
            let rem = |x: u64, d: i64| -> Option<u64> {
                if signed {
                    Some(mask((sx(x, w).checked_rem(d)?) as u64, w))
                } else {
                    Some(mask(x, w) % d as u64)
                }
            };
            let x = at_width(&leaf, w);
            let divisor = |d: i64| Expr::Const(mask(d as u64, w), w);
            let (dop, rop) = if signed {
                (BinOp::SDiv, BinOp::SRem)
            } else {
                (BinOp::UDiv, BinOp::URem)
            };
            if boolean {
                // x % d == 0 (or != 0): d from the inverse multiplied by
                // and the rotation.
                let mut ds = divisibility_candidates(e);
                e.walk(&mut |n| {
                    if let Expr::Bin(
                        BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem,
                        _,
                        b,
                        bw,
                    ) = n
                        && let Some(k) = konst(b)
                        && !ds.contains(&sx(k, *bw))
                    {
                        ds.push(sx(k, *bw));
                    }
                });
                for d in ds {
                    if d < 2 || (!signed && d as u64 > max) {
                        continue;
                    }
                    for zero in [true, false] {
                        let test = |x: u64| rem(x, d).map(|r| u64::from((r == 0) == zero));
                        if agrees(e, &leaf, w, signed, d, &test) {
                            let r = Expr::Bin(rop, Box::new(x.clone()), Box::new(divisor(d)), w);
                            let op = if zero { CmpOp::Eq } else { CmpOp::Ne };
                            return Some(Expr::Cmp(
                                op,
                                Box::new(r),
                                Box::new(Expr::Const(0, w)),
                                w,
                            ));
                        }
                    }
                }
                continue;
            }
            // x / d: d from the quotient of the largest value.
            let mut cands: Vec<i64> = Vec::new();
            if let Some(q) = eval(e, &leaf, max) {
                let q = if signed {
                    sx(mask(q, ew.min(w)), ew.min(w))
                } else {
                    mask(q, ew.min(w)) as i64
                };
                if q != 0 {
                    let est = if signed {
                        max as i64 / q
                    } else {
                        (max / q as u64) as i64
                    };
                    for d in [est, est.saturating_add(1), est.saturating_sub(1)] {
                        if d.unsigned_abs() >= 2 && !cands.contains(&d) {
                            cands.push(d);
                        }
                    }
                }
            }
            for &d in &cands {
                // An unsigned division by a power of two is a shift; by
                // more than half the range, a comparison.
                if !signed && (d < 2 || (d as u64).is_power_of_two() || d as u64 > max / 2) {
                    continue;
                }
                if agrees(e, &leaf, w, signed, d, &|x| div(x, d))
                    && let Some(r) = extend(
                        Expr::Bin(dop, Box::new(x.clone()), Box::new(divisor(d)), w),
                        e,
                        &leaf,
                        w,
                        signed,
                        d,
                        &|x| div(x, d),
                    )
                {
                    return Some(r);
                }
            }
            // x % d: d from a division in it, or a power of two.
            let mut rc: Vec<i64> = Vec::new();
            e.walk(&mut |n| {
                if let Expr::Bin(BinOp::SDiv | BinOp::UDiv, _, b, bw) = n
                    && let Some(k) = konst(b)
                {
                    rc.push(sx(k, *bw));
                }
            });
            let found = rc.clone();
            if signed {
                rc.extend((1..=16).map(|k| 1i64 << k));
            }
            for &d in &rc {
                if d.unsigned_abs() < 2 || (!signed && (d as u64).is_power_of_two()) {
                    continue;
                }
                // (A divisor the width can hold: `x % 256` on a byte is a
                // `% 0` there.)
                if d.unsigned_abs() > max && !crate::switches::on("KIRE_DIVISOR_FITS_OFF") {
                    continue;
                }
                if agrees(e, &leaf, w, signed, d, &|x| rem(x, d))
                    && let Some(r) = extend(
                        Expr::Bin(rop, Box::new(x.clone()), Box::new(divisor(d)), w),
                        e,
                        &leaf,
                        w,
                        signed,
                        d,
                        &|x| rem(x, d),
                    )
                {
                    return Some(r);
                }
            }
            // A digit: (x / d1) % d2 (`'0' + x / 10 % 10`).
            for &d1 in &found {
                for &d2 in &found {
                    if d1.unsigned_abs() < 2 || d2.unsigned_abs() < 2 {
                        continue;
                    }
                    let f = |v: u64| div(v, d1).and_then(|q| rem(q, d2));
                    if agrees(e, &leaf, w, signed, d1, &f) {
                        let q = Expr::Bin(dop, Box::new(x.clone()), Box::new(divisor(d1)), w);
                        if let Some(r) = extend(
                            Expr::Bin(rop, Box::new(q), Box::new(divisor(d2)), w),
                            e,
                            &leaf,
                            w,
                            signed,
                            d1,
                            &f,
                        ) {
                            return Some(r);
                        }
                    }
                }
            }
        }
    }
    None
}

/// The result at the expression's width: extended the way it is.
fn extend(
    r: Expr,
    e: &Expr,
    leaf: &Expr,
    w: u8,
    signed: bool,
    d: i64,
    f: &dyn Fn(u64) -> Option<u64>,
) -> Option<Expr> {
    let ew = width(e).min(8);
    if ew <= w {
        return Some(if ew < w { Expr::trunc(r, ew) } else { r });
    }
    let sext = samples(w, signed, d).into_iter().all(|x| {
        matches!((eval(e, leaf, x), f(x)), (Some(g), Some(v)) if mask(g, ew) == mask(sx(v, w) as u64, ew))
    });
    if sext {
        return Some(Expr::Sext(Box::new(r), w, ew));
    }
    // Neither extension the expression's (`zext(c) * 0x01010101`, a
    // byte copied into each of four: its low byte is `c`, but not the
    // rest): not the operation (`KIRE_DIVISOR_FITS_OFF`: zero-extended,
    // as before change 443).
    let zext = samples(w, signed, d).into_iter().all(|x| {
        matches!((eval(e, leaf, x), f(x)), (Some(g), Some(v)) if mask(g, ew) == mask(v, w))
    });
    if !zext && !crate::switches::on("KIRE_DIVISOR_FITS_OFF") {
        return None;
    }
    Some(Expr::Zext(Box::new(r), w, ew))
}

/// The inverse of an odd number modulo 2^64.
fn inverse(m: u64) -> u64 {
    let mut x = m;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m.wrapping_mul(x)));
    }
    x
}

/// Divisors a test of divisibility may be for: the inverse of an odd
/// constant multiplied by (modulo its width), times two to the rotation.
fn divisibility_candidates(e: &Expr) -> Vec<i64> {
    let mut odd: Vec<(u64, u8)> = Vec::new();
    let mut rot: Vec<u64> = vec![0];
    e.walk(&mut |n| match n {
        Expr::Bin(BinOp::Mul, a, b, w) => {
            for k in [a, b] {
                if let Some(k) = konst(k)
                    && k & 1 == 1
                    && k > 1
                {
                    odd.push((k, *w));
                }
            }
        }
        Expr::Bin(BinOp::Ror | BinOp::Rol, _, b, _) => {
            if let Some(k) = konst(b) {
                rot.push(k);
            }
        }
        _ => {}
    });
    let mut out = Vec::new();
    for (m, w) in odd {
        let d0 = mask(inverse(m), w);
        if d0 == 0 || d0 > 1 << 31 {
            continue;
        }
        for &k in &rot {
            if k < 32 {
                let d = (d0 << k) as i64;
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

/// Rewrite the expressions of the function: within a block, a register's
/// value is followed back to what it was given (the high half of a
/// product in one statement, the shifts in the next).
pub fn rewrite(f: &mut Func) -> bool {
    let narrow = narrow_registers(f);
    NARROW.with(|n| *n.borrow_mut() = narrow);
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        // (The block as rewritten so far: copied once, kept in step.)
        let mut stmts = f.blocks[bi].stmts.clone();
        let mut index = BlockIndex::new(&stmts);
        let ends = f.blocks[bi].succs.is_empty();
        for si in 0..stmts.len() {
            let mut s = stmts[si].clone();
            let mut done = false;
            s.map_exprs(&mut |e| {
                e.map(&mut |x| {
                    if matches!(x, Expr::Loc(_) | Expr::Param(..) | Expr::Const(..)) {
                        return x;
                    }
                    NARROW_HERE.with(|n| n.borrow_mut().clear());
                    let Some((full, leaves)) = expand(&x, &stmts, &index, si, 0, ends) else {
                        return x;
                    };
                    // The value read must still be there: not written
                    // again between where it was read and here.
                    let intact = |l: Loc, at: usize| !index.written_in(l, at, si);
                    let mut valid = leaves.iter().all(|&(l, at)| intact(l, at));
                    // Else a copy of it that is (`mov rsi, rdx; rdx = rdx /
                    // 255; esi -= rdx * 255`: rdx's sum is rsi).
                    let mut full = full;
                    if !valid && !crate::switches::on("KIRE_DIVIDEND_SUM_OFF") {
                        let mut subst: Vec<(Loc, Loc)> = Vec::new();
                        let ok = leaves.iter().all(|&(l, at)| {
                            if intact(l, at) {
                                return !subst.iter().any(|(a, _)| *a == l);
                            }
                            // Every read of l in the expansion the same one.
                            if leaves.iter().any(|&(l2, at2)| l2 == l && at2 != at) {
                                return false;
                            }
                            let copy = (0..at).rev().find_map(|c| match &stmts[c].kind {
                                StmtKind::Assign(m @ Loc::Reg(_), Expr::Loc(y))
                                    if *y == l
                                        && stmts[c + 1..at].iter().all(|s| !s.defs().contains(&l))
                                        && intact(*m, c + 1) =>
                                {
                                    Some(*m)
                                }
                                _ => None,
                            });
                            match copy {
                                Some(m) => {
                                    if !subst.contains(&(l, m)) {
                                        subst.push((l, m));
                                    }
                                    true
                                }
                                None => false,
                            }
                        });
                        if ok && !subst.is_empty() {
                            full = full.map(&mut |n| match n {
                                Expr::Loc(l) => subst.iter().find(|(a, _)| *a == l).map(|(_, m)| Expr::Loc(*m)).unwrap_or(n),
                                n => n,
                            });
                            valid = true;
                        }
                    }
                    // Else as it reads the registers here.
                    let full = if valid {
                        full
                    } else {
                        // (A register last given 32 bits or fewer,
                        // zero-extended, in the block: its upper bytes
                        // are zero here, `add eax, ecx; imul rax, r8`.)
                        x.walk(&mut |n| {
                            if let Expr::Loc(l @ Loc::Reg(_)) = n
                                && let Some(j) = index.last_def_before(*l, si)
                                && matches!(&stmts[j].kind, StmtKind::Assign(d, Expr::Zext(_, w, 8)) if d == l && *w <= 4)
                                && !crate::switches::on("KIRE_DIVIDEND_SUM_OFF")
                            {
                                narrow_here(*l);
                            }
                        });
                        x.clone()
                    };
                    match recognise_over_loads(&full) {
                        Some(r) => {
                            done = true;
                            r
                        }
                        None => x,
                    }
                })
            });
            if done {
                index.reads_changed(si, &stmts[si].uses(), &s.uses());
                stmts[si] = s.clone();
                f.blocks[bi].stmts[si] = s;
                changed = true;
            }
        }
    }
    changed
}

/// A register given a product by an odd constant (`y = y * 0xc28f5c29 +
/// 0x51eb850`) whose value other blocks test (`__ror(y, 2) <= ...`): the
/// tests on what it was before (`y % 100 == 0`), and the product gone,
/// when every use of it becomes such a test.
pub fn rewrite_across(f: &mut Func) -> bool {
    let narrow = narrow_registers(f);
    NARROW.with(|n| *n.borrow_mut() = narrow);
    NARROW_HERE.with(|n| n.borrow_mut().clear());
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        for si in 0..f.blocks[bi].stmts.len() {
            let StmtKind::Assign(Loc::Reg(r), e) = &f.blocks[bi].stmts[si].kind else {
                continue;
            };
            let (r, e) = (Loc::Reg(*r), e.clone());
            if divisibility_candidates(&e).is_empty() || !pure(&e) {
                continue;
            }
            let Some(leaf) = single_leaf(&e) else {
                continue;
            };
            let leaf_loc = match &leaf {
                Expr::Loc(l) => Some(*l),
                _ => None,
            };
            let Some(uses) = uses_of(f, bi, si, r, leaf_loc) else {
                continue;
            };
            if uses.is_empty() {
                continue;
            }
            // Each use with the value written out, then recognised.
            let mut new: Vec<((usize, usize), Stmt)> = Vec::new();
            let mut all = true;
            for &(b, i) in &uses {
                let mut s = f.blocks[b].stmts[i].clone();
                let mut ok = true;
                s.map_exprs(&mut |x| {
                    let x = x.subst(r, &e);
                    let mut left = false;
                    let y = x.map(&mut |n| match recognise(&n) {
                        Some(m) => m,
                        None => n,
                    });
                    y.walk(&mut |n| {
                        if !divisibility_candidates(n).is_empty()
                            && matches!(n, Expr::Bin(BinOp::Mul, ..))
                        {
                            left = true;
                        }
                    });
                    if left {
                        ok = false;
                    }
                    y
                });
                if !ok {
                    all = false;
                    break;
                }
                new.push(((b, i), s));
            }
            if !all {
                continue;
            }
            for ((b, i), s) in new {
                f.blocks[b].stmts[i] = s;
            }
            // The register keeps what it held: the tests read that.
            let addrs = std::mem::take(&mut f.blocks[bi].stmts[si].addrs);
            f.blocks[bi].stmts[si] = Stmt {
                kind: StmtKind::Nop,
                addrs,
            };
            changed = true;
        }
    }
    changed
}

/// The statements that read what statement `si` of block `bi` writes to
/// `r`, when only it reaches them and `leaf` (what it was computed from)
/// isn't written on the way (None: some use doesn't qualify).
fn uses_of(
    f: &Func,
    bi: usize,
    si: usize,
    r: Loc,
    leaf: Option<Loc>,
) -> Option<Vec<(usize, usize)>> {
    let mut uses = Vec::new();
    let mut seen = crate::hmap::HashSet::default();
    let mut work = vec![(bi, si + 1)];
    while let Some((b, from)) = work.pop() {
        let blk = &f.blocks[b];
        let mut open = true;
        for (i, s) in blk.stmts.iter().enumerate().skip(from) {
            if s.uses().contains(&r) {
                uses.push((b, i));
            }
            if matches!(s.kind, StmtKind::Return(None)) && f.returns.is_some_and(|x| x.0 == r) {
                return None;
            }
            let defs = s.defs();
            if defs.contains(&r) {
                open = false;
                break;
            }
            // What it was computed from, written again while it is still
            // read: the old value is gone.
            if leaf.is_some_and(|l| l != r && defs.contains(&l)) {
                return None;
            }
        }
        if open {
            if blk.succs.is_empty()
                && !matches!(
                    blk.stmts.last().map(|s| &s.kind),
                    Some(StmtKind::Return(_)) | Some(StmtKind::NoReturn) | None
                )
            {
                return None;
            }
            for &n in &blk.succs {
                if n == bi || !seen.insert(n) {
                    // Back to the start: a loop.
                    if n == bi {
                        return None;
                    }
                    continue;
                }
                work.push((n, 0));
            }
        }
        if seen.len() > 64 {
            return None;
        }
    }
    // Each block with a use is reached only through the definition.
    for &(b, _) in &uses {
        if b == bi {
            continue;
        }
        let mut back = vec![b];
        let mut been = crate::hmap::HashSet::default();
        while let Some(x) = back.pop() {
            if x == bi {
                continue;
            }
            if x == 0 || f.blocks[x].preds.is_empty() {
                return None;
            }
            if x != b && f.blocks[x].stmts.iter().any(|s| s.defs().contains(&r)) {
                return None;
            }
            for &p in &f.blocks[x].preds {
                if been.insert(p) {
                    back.push(p);
                }
            }
        }
    }
    Some(uses)
}

/// Reads no memory and calls nothing (the high half of a product aside).
fn pure(e: &Expr) -> bool {
    let mut ok = true;
    e.walk(&mut |x| match x {
        Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "__mulh" || n == "__umulh") => {
        }
        Expr::Load(..) | Expr::Call(..) | Expr::Unknown(_) => ok = false,
        _ => {}
    });
    ok
}

/// `e` with the registers it reads replaced by what they were given
/// earlier in the block (statements before `at`), and the registers it
/// still reads, with where they are read (the statement index).
fn expand(
    e: &Expr,
    stmts: &[Stmt],
    index: &BlockIndex,
    at: usize,
    depth: u32,
    ends: bool,
) -> Option<(Expr, Vec<(Loc, usize)>)> {
    let mut leaves: Vec<(Loc, usize)> = Vec::new();
    let mut fail = false;
    let out = e.clone().map(&mut |x| match x {
        Expr::Loc(l @ (Loc::Reg(_) | Loc::Temp(_))) if depth < 6 => {
            // The last write to it before `at`.
            let def = index.last_def_before(l, at);
            match def.map(|j| (j, &stmts[j].kind)) {
                // A value of its own used elsewhere too (`abs(x)` divided
                // by several numbers) stays a variable rather than being
                // written out at each use.
                Some((j, StmtKind::Assign(d, v)))
                    if *d == l
                        && pure(v)
                        && !interesting(v)
                        && konst(v).is_none()
                        && shared(index, stmts.len(), j, l, ends) =>
                {
                    // (Given 32 bits or fewer zero-extended: its upper
                    // bytes are zero where it is read.)
                    if matches!(v, Expr::Zext(_, w, 8) if *w <= 4) {
                        narrow_here(l);
                    }
                    leaves.push((l, at));
                    Expr::Loc(l)
                }
                Some((j, StmtKind::Assign(d, v))) if *d == l && pure(v) => {
                    match expand(v, stmts, index, j, depth + 1, ends) {
                        Some((v2, ls)) => {
                            leaves.extend(ls);
                            v2
                        }
                        None => {
                            fail = true;
                            Expr::Loc(l)
                        }
                    }
                }
                Some(_) => {
                    // Written another way (a call, a partial write).
                    leaves.push((l, at));
                    Expr::Loc(l)
                }
                None => {
                    leaves.push((l, 0));
                    Expr::Loc(l)
                }
            }
        }
        Expr::Loc(l) => {
            leaves.push((l, at));
            Expr::Loc(l)
        }
        x => x,
    });
    (!fail).then_some((out, leaves))
}

/// Is what statement `j` writes to `l` read by more than one statement
/// (or maybe after the block, when it doesn't end the function)?
fn shared(index: &BlockIndex, len: usize, j: usize, l: Loc, ends: bool) -> bool {
    // (Reads up to and with the next write; past the block when none.)
    match index.next_def(l, j + 1) {
        Some(k) => index.reads_in(l, j + 1, k) > 1,
        None => index.reads_in(l, j + 1, len - 1) > 1 || !ends,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x() -> Expr {
        Expr::Param(0, 4)
    }
    fn c(v: u64, w: u8) -> Box<Expr> {
        Box::new(Expr::Const(v, w))
    }

    #[test]
    fn signed_division_by_ten() {
        // (int32_t)((int64_t)x * 0x66666667 >> 34) - (x >> 31)
        let prod = Expr::Bin(
            BinOp::Mul,
            Box::new(Expr::Sext(Box::new(x()), 4, 8)),
            c(0x66666667, 8),
            8,
        );
        let q = Expr::Trunc(
            Box::new(Expr::Bin(BinOp::Sar, Box::new(prod), c(34, 1), 8)),
            4,
        );
        let e = Expr::Bin(
            BinOp::Sub,
            Box::new(q),
            Box::new(Expr::Bin(BinOp::Sar, Box::new(x()), c(31, 1), 4)),
            4,
        );
        let r = recognise(&e).expect("a division");
        assert_eq!(r, Expr::Bin(BinOp::SDiv, Box::new(x()), c(10, 4), 4));
    }

    #[test]
    fn divisible_by_one_hundred() {
        // __ror(x * 0xc28f5c29 + 0x51eb850, 2) > 0x28f5c28
        let v = Expr::Bin(
            BinOp::Add,
            Box::new(Expr::Bin(BinOp::Mul, Box::new(x()), c(0xc28f5c29, 4), 4)),
            c(0x51eb850, 4),
            4,
        );
        let e = Expr::Cmp(
            CmpOp::Ugt,
            Box::new(Expr::Bin(BinOp::Ror, Box::new(v), c(2, 1), 4)),
            c(0x28f5c28, 4),
            4,
        );
        let r = recognise(&e).expect("a test of divisibility");
        assert_eq!(
            r,
            Expr::Cmp(
                CmpOp::Ne,
                Box::new(Expr::Bin(BinOp::SRem, Box::new(x()), c(100, 4), 4)),
                c(0, 4),
                4
            )
        );
    }

    #[test]
    fn pointer_difference_by_size() {
        // (int32_t)(end - start >> 4) * 0xcccccccd: (end - start) / 80.
        let diff = Expr::Bin(
            BinOp::Sub,
            Box::new(Expr::Param(0, 8)),
            Box::new(Expr::Param(1, 8)),
            8,
        );
        let e = Expr::Bin(
            BinOp::Mul,
            Box::new(Expr::Trunc(
                Box::new(Expr::Bin(BinOp::Sar, Box::new(diff.clone()), c(4, 1), 8)),
                4,
            )),
            c(0xcccccccd, 4),
            4,
        );
        let r = recognise(&e).expect("an exact division");
        assert_eq!(
            r,
            Expr::trunc(Expr::Bin(BinOp::SDiv, Box::new(diff), c(80, 8), 8), 4)
        );
    }

    #[test]
    fn unsigned_division_through_a_wider_product() {
        // (int32_t)((uint64_t)x * 0xcccccccd >> 35): x / 10, unsigned.
        let p = Expr::Param(0, 4);
        let e = Expr::Trunc(
            Box::new(Expr::Bin(
                BinOp::Shr,
                Box::new(Expr::Bin(
                    BinOp::Mul,
                    Box::new(Expr::Zext(Box::new(p.clone()), 4, 8)),
                    Box::new(Expr::Zext(c(0xcccccccd, 4), 4, 8)),
                    8,
                )),
                c(35, 1),
                8,
            )),
            4,
        );
        assert_eq!(
            recognise(&e),
            Some(Expr::Bin(BinOp::UDiv, Box::new(p), c(10, 4), 4))
        );
    }

    #[test]
    fn remainder_of_a_sum() {
        // (a + b) - ((uint64_t)(a + b) * 0x80078071 >> 47) * 0xfff1:
        // (a + b) % 65521, unsigned (Adler-32's step).
        let sum = Expr::Bin(BinOp::Add, Box::new(x()), Box::new(Expr::Param(1, 4)), 4);
        let q = Expr::Trunc(
            Box::new(Expr::Bin(
                BinOp::Shr,
                Box::new(Expr::Bin(
                    BinOp::Mul,
                    Box::new(Expr::Zext(Box::new(sum.clone()), 4, 8)),
                    Box::new(Expr::Zext(c(0x80078071, 4), 4, 8)),
                    8,
                )),
                c(47, 1),
                8,
            )),
            4,
        );
        let e = Expr::Bin(
            BinOp::Sub,
            Box::new(sum.clone()),
            Box::new(Expr::Bin(BinOp::Mul, Box::new(q), c(0xfff1, 4), 4)),
            4,
        );
        assert_eq!(recognise(&e), None);
        assert_eq!(
            recognise_over_loads(&e),
            Some(Expr::Bin(BinOp::URem, Box::new(sum), c(0xfff1, 4), 4))
        );
    }

    #[test]
    fn not_a_division() {
        // x * 0x10001 + 3 is nothing of the kind.
        let e = Expr::Bin(
            BinOp::Add,
            Box::new(Expr::Bin(BinOp::Mul, Box::new(x()), c(0x10001, 4), 4)),
            c(3, 4),
            4,
        );
        assert_eq!(recognise(&e), None);
    }
}
