//! 64-bit numbers that 32-bit code works on as two halves (32-bit ARM's
//! r0:r1, MIPS's a2:a3; `adds`/`adc`, `addu`/`sltu`/`addu`): the halves'
//! arithmetic read back as the 64-bit operation (`lo(a) + lo(b)` and
//! `hi(a) + hi(b) + carry` joined are `a + b`).

use super::ir::{BinOp, CmpOp, Expr, Loc};

fn off() -> bool {
    // (32-bit code only: on a 64-bit machine two halves put together are
    // more often two fields copied at once than one number.)
    super::simplify::FULL.with(|f| f.get()) != 4 || crate::switches::on("KIRE_PAIRS64_OFF")
}

/// The 64-bit value `e` is a half of: `(false, v)` for `(int32_t)v`,
/// `(true, v)` for `(int32_t)(v >> 32)`.
pub fn half(e: &Expr) -> Option<(bool, &Expr)> {
    let Expr::Trunc(x, 4) = e else { return None };
    match &**x {
        Expr::Bin(BinOp::Shr | BinOp::Sar, y, k, 8) if matches!(**k, Expr::Const(32, _)) => {
            Some((true, &**y))
        }
        y if super::simplify::width(y) == 8 => Some((false, y)),
        _ => None,
    }
}

/// A 64-bit operand given as its two halves (either both halves of one
/// value, or two constants).
fn joined(lo: &Expr, hi: &Expr) -> Option<Expr> {
    match (lo, hi) {
        (Expr::Const(l, _), Expr::Const(h, _)) => {
            Some(Expr::Const((h & 0xffff_ffff) << 32 | (l & 0xffff_ffff), 8))
        }
        // (Two loads of the halves: one of the whole.)
        (Expr::Load(p, 4, false), Expr::Load(q, 4, false)) => {
            let (first, second) = if super::simplify::big_endian() { (q, p) } else { (p, q) };
            (plus4(first) == **second).then(|| Expr::Load(first.clone(), 8, false))
        }
        // (The two halves of a stack slot.)
        (Expr::Loc(Loc::Stack(p, 4)), Expr::Loc(Loc::Stack(q, 4))) => {
            let (first, second) = if super::simplify::big_endian() { (*q, *p) } else { (*p, *q) };
            (second == first + 4).then_some(Expr::Loc(Loc::Stack(first, 8)))
        }
        // (A 32-bit number widened: its high half 0.)
        (l, Expr::Const(0, _)) if half(l).is_none() && super::simplify::width(l) == 4 => {
            Some(Expr::Zext(Box::new(l.clone()), 4, 8))
        }
        _ => match (half(lo), half(hi)?) {
            (Some((false, a)), (true, b)) if a == b => Some(a.clone()),
            // (The low half simplified on its own: `x * c` beside
            // `(int64_t)x * c >> 32`.)
            (_, (true, v))
                if super::simplify::width(lo) == 4
                    && super::simplify::simplify(Expr::Trunc(Box::new(v.clone()), 4)) == *lo =>
            {
                Some(v.clone())
            }
            _ => None,
        },
    }
}

/// The address 4 bytes past `a`.
fn plus4(a: &Expr) -> Expr {
    match a {
        Expr::StackAddr(o) => Expr::StackAddr(o + 4),
        _ => {
            let w = super::simplify::width(a).max(4);
            super::simplify::simplify(Expr::Bin(BinOp::Add, Box::new(a.clone()), Box::new(Expr::Const(4, w)), w))
        }
    }
}

/// Two 4-byte stores of a 64-bit value's halves, at `p` and `q`: the
/// address of one 8-byte store and the value.
pub fn stores(p: &Expr, v1: &Expr, q: &Expr, v2: &Expr) -> Option<(Expr, Expr)> {
    if off() {
        return None;
    }
    // (In memory order: the low half first, unless big-endian.)
    let (lo, hi) = if super::simplify::big_endian() { (v2, v1) } else { (v1, v2) };
    if plus4(p) != *q {
        return None;
    }
    let (Some((false, a)), Some((true, b))) = (half(lo), half(hi)) else {
        return None;
    };
    (a == b).then(|| (p.clone(), a.clone()))
}

/// Arguments of a call that are the halves of one 64-bit value, at an
/// even word (where 32-bit ARM and MIPS put a 64-bit argument): the value
/// (`printf("%lld", lo(n), hi(n))` is `printf("%lld", n)`).
pub fn join_args(args: &mut Vec<Expr>) -> bool {
    if off() {
        return false;
    }
    let mut changed = false;
    let mut words = 0usize;
    let mut i = 0;
    while i < args.len() {
        let w = super::simplify::width(&args[i]).min(8);
        if w == 8 {
            words += words % 2;
        }
        if w == 4 && words.is_multiple_of(2) && i + 1 < args.len() {
            let (a, b) = if super::simplify::big_endian() {
                (&args[i + 1], &args[i])
            } else {
                (&args[i], &args[i + 1])
            };
            if let (Some((false, x)), Some((true, y))) = (half(a), half(b))
                && x == y
            {
                let v = x.clone();
                args[i] = v;
                args.remove(i + 1);
                changed = true;
                words += 2;
                i += 1;
                continue;
            }
        }
        words += if w == 8 { 2 } else { 1 };
        i += 1;
    }
    changed
}

fn is_zext_of_cmp(e: &Expr) -> Option<(CmpOp, &Expr, &Expr)> {
    let c = match e {
        Expr::Zext(c, 1, _) => &**c,
        c @ Expr::Cmp(..) => c,
        _ => return None,
    };
    match c {
        Expr::Cmp(op, a, b, 4) => Some((*op, &**a, &**b)),
        _ => None,
    }
}

/// The terms of a sum (`a + b - c`), with their signs.
fn terms(e: &Expr, neg: bool, out: &mut Vec<(bool, Expr)>) {
    match e {
        Expr::Bin(BinOp::Add, a, b, 4) => {
            terms(a, neg, out);
            terms(b, neg, out);
        }
        Expr::Bin(BinOp::Sub, a, b, 4) => {
            terms(a, neg, out);
            terms(b, !neg, out);
        }
        Expr::Neg(a, 4) => terms(a, !neg, out),
        // (`x << 1` is x + x: ARM's `rsc`, `hi - (hi << 1)`.)
        Expr::Bin(BinOp::Shl, a, k, 4) if matches!(**k, Expr::Const(1, _)) => {
            terms(a, neg, out);
            terms(a, neg, out);
        }
        Expr::Const(v, _) if *v as u32 >= 0x8000_0000 => {
            out.push((!neg, Expr::Const((*v as u32).wrapping_neg() as u64, 4)))
        }
        _ => out.push((neg, e.clone())),
    }
}

/// The terms of a sum with those that cancel out taken away (`a - a`).
fn sum_terms(e: &Expr) -> Vec<(bool, Expr)> {
    let mut t = Vec::new();
    terms(e, false, &mut t);
    let mut out: Vec<(bool, Expr)> = Vec::new();
    for (n, x) in t {
        if let Some(k) = out.iter().position(|(m, y)| *m != n && *y == x) {
            out.remove(k);
        } else {
            out.push((n, x));
        }
    }
    out
}

/// `lo` and `hi` the halves of one 64-bit result, `hi << 32 | lo`: that
/// result, when the halves are those of a sum, a difference or a
/// negation done in halves.
pub fn join(lo: &Expr, hi: &Expr) -> Option<Expr> {
    if off() {
        return None;
    }
    if let Some(v) = joined(lo, hi) {
        return Some(v);
    }
    // -x: `-lo` and `-hi - (lo != 0)`.
    let negated = match lo {
        Expr::Neg(l, 4) => Some(&**l),
        Expr::Bin(BinOp::Sub, z, l, 4) if matches!(**z, Expr::Const(0, _)) => Some(&**l),
        _ => None,
    };
    if let Some(l) = negated
        && let Some((false, x)) = half(l)
    {
        // (`0 - hi - borrow`, x86's `neg; adc edx, 0; neg edx`: the 0 no
        // term.)
        let mut t = sum_terms(hi);
        t.retain(|(_, e)| !matches!(e, Expr::Const(0, _)));
        if t.len() == 2 {
            let hi_neg = t.iter().any(|(n, e)| *n && half(e) == Some((true, x)));
            let borrow = t.iter().any(|(n, e)| {
                *n && matches!(is_zext_of_cmp(e), Some((CmpOp::Ne, a, Expr::Const(0, _))) if a == l)
            });
            if hi_neg && borrow {
                return Some(Expr::Neg(Box::new(x.clone()), 8));
            }
        }
    }
    // a * b: `lo(a) * lo(b)` and `umulh(lo(a), lo(b)) + hi(a) * lo(b) +
    // hi(b) * lo(a)` (x86's `mul` and two `imul`s; the order any).
    if let Expr::Bin(BinOp::Mul, la, lb, 4) = lo
        && let (Some((false, x)), Some((false, y))) = (half(la), half(lb))
    {
        let t = sum_terms(hi);
        let same2 = |p: &Expr, q: &Expr, u: &Expr, v: &Expr| (p == u && q == v) || (p == v && q == u);
        let umulh = |e: &Expr| {
            matches!(e, Expr::Call(c, args) if matches!(&**c, super::ir::Callee::Named(n) if n == "__umulh")
                && args.len() == 2 && same2(&args[0], &args[1], la, lb))
        };
        let cross = |e: &Expr, h: &Expr, l: &Expr| {
            matches!(e, Expr::Bin(BinOp::Mul, p, q, 4)
                if matches!(half(p), Some((true, v)) if v == h) && **q == *l
                    || matches!(half(q), Some((true, v)) if v == h) && **p == *l)
        };
        if t.len() == 3
            && t.iter().all(|(n, _)| !*n)
            && t.iter().any(|(_, e)| umulh(e))
            && t.iter().any(|(_, e)| cross(e, x, lb))
            && t.iter().any(|(_, e)| cross(e, y, la))
        {
            return Some(Expr::Bin(BinOp::Mul, Box::new(x.clone()), Box::new(y.clone()), 8));
        }
    }
    // a + b: `lo(a) + lo(b)` and `hi(a) + hi(b) + carry`, the carry
    // `(uint32_t)sum < lo(b)` (or lo(a)); a - b: `lo(a) - lo(b)` and
    // `hi(a) - hi(b) - borrow`, `lo(a) < lo(b)`.
    let (op, la, lb) = match lo {
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, 4) => (*op, &**a, &**b),
        _ => return None,
    };
    // (`x + 0xffffffff` is `x - 1`.)
    let flipped;
    let (op, lb) = match (op, lb) {
        (BinOp::Add, Expr::Const(c, _)) if *c as u32 >= 0x8000_0000 => {
            flipped = Expr::Const((*c as u32).wrapping_neg() as u64, 4);
            (BinOp::Sub, &flipped)
        }
        _ => (op, lb),
    };
    let t = sum_terms(hi);
    let sub = op == BinOp::Sub;
    // The carry (or borrow) term.
    let ci = t.iter().position(|(n, e)| {
        *n == sub
            && match is_zext_of_cmp(e) {
                Some((CmpOp::Ult, s, y)) if !sub => s == lo && (y == la || y == lb),
                Some((CmpOp::Ugt, y, s)) if !sub => s == lo && (y == la || y == lb),
                Some((CmpOp::Ult, x, y)) if sub => x == la && (y == lb || y == lo),
                Some((CmpOp::Ugt, y, x)) if sub => x == la && (y == lb || y == lo),
                // (lo + 1 carries when lo was -1; lo - 1 borrows at 0.)
                Some((CmpOp::Eq, x, Expr::Const(c, _))) => {
                    x == la
                        && matches!(lb, Expr::Const(1, _))
                        && *c as u32 == if sub { 0 } else { u32::MAX }
                }
                _ => false,
            }
    });
    let mut rest = t.clone();
    // (No carry: not a sum done in halves.)
    rest.remove(ci?);
    // The high halves: hi(a) + hi(b), or hi(a) alone for a constant
    // whose high half is 0.
    let hi_a = rest.iter().position(|(n, e)| !*n && joined(la, e).is_some())?;
    let (_, ea) = rest.remove(hi_a);
    let a = joined(la, &ea)?;
    let b = match rest.as_slice() {
        [] => joined(lb, &Expr::Const(0, 4))?,
        [(n, eb)] if *n == sub => joined(lb, eb)?,
        [(n, Expr::Const(c, _))] => {
            let c = if *n != sub { (*c as u32).wrapping_neg() } else { *c as u32 };
            joined(lb, &Expr::Const(c as u64, 4))?
        }
        _ => return None,
    };
    Some(Expr::Bin(op, Box::new(a), Box::new(b), 8))
}

/// `(lo(x) | hi(x)) == 0` is `x == 0`.
pub fn or_zero(x: &Expr) -> Option<Expr> {
    if off() {
        return None;
    }
    let Expr::Bin(BinOp::Or, p, q, 4) = x else { return None };
    if let (Expr::Bin(BinOp::Xor, p1, q1, 4), Expr::Bin(BinOp::Xor, p2, q2, 4)) = (&**p, &**q) {
        for (lo, hi) in [((p1, q1), (p2, q2)), ((p2, q2), (p1, q1))] {
            if let (Some(a), Some(b)) = (joined(lo.0, hi.0), joined(lo.1, hi.1)) {
                return Some(Expr::Bin(BinOp::Xor, Box::new(a), Box::new(b), 8));
            }
        }
    }
    joined(p, q).or_else(|| joined(q, p))
}

/// `hi(a) < hi(b) || hi(a) == hi(b) && lo(a) <u lo(b)`: `a < b` (and the
/// other orders, signed or not).
pub fn compare(p: &Expr, q: &Expr) -> Option<Expr> {
    if off() {
        return None;
    }
    let Expr::Cmp(op, ha, hb, 4) = p else { return None };
    let Expr::LAnd(e, l) = q else { return None };
    use CmpOp::*;
    let more = !crate::switches::on("KIRE_PAIRS64_COMPARE_MORE_OFF");
    let Expr::Cmp(eop, e1, e2, 4) = &**e else {
        return None;
    };
    // (Or `hi(a) <= hi(b)` beside `hi(a) < hi(b) ||`: the same. Change
    // 545, `KIRE_PAIRS64_COMPARE_MORE_OFF`.)
    let loose = more
        && e1 == ha
        && e2 == hb
        && matches!((op, eop), (Lt, Le) | (Gt, Ge) | (Ult, Ule) | (Ugt, Uge));
    if !(loose || (*eop == Eq && ((e1 == ha && e2 == hb) || (e1 == hb && e2 == ha)))) {
        return None;
    }
    let Expr::Cmp(lop, la, lb, 4) = &**l else {
        return None;
    };
    // (`lo(a) == 0` is `lo(a) <= 0` unsigned, `!= 0` `> 0`.)
    let lop = &match lop {
        Eq if more && matches!(**lb, Expr::Const(0, _)) => Ule,
        Ne if more && matches!(**lb, Expr::Const(0, _)) => Ugt,
        o => *o,
    };
    let (unsigned, strict_lo) = match (op, lop) {
        (Lt | Gt | Ult | Ugt, Ult | Ugt | Ule | Uge) => (
            matches!(op, Ult | Ugt),
            matches!(lop, Ult | Ugt),
        ),
        _ => return None,
    };
    // Both the same way round: a < b throughout, or a > b.
    let less = matches!(op, Lt | Ult);
    let lo_less = matches!(lop, Ult | Ule);
    if less != lo_less {
        return None;
    }
    let a = joined(la, ha)?;
    let b = joined(lb, hb)?;
    let op64 = match (less, strict_lo, unsigned) {
        (true, true, false) => Lt,
        (true, false, false) => Le,
        (false, true, false) => Gt,
        (false, false, false) => Ge,
        (true, true, true) => Ult,
        (true, false, true) => Ule,
        (false, true, true) => Ugt,
        (false, false, true) => Uge,
    };
    Some(Expr::Cmp(op64, Box::new(a), Box::new(b), 8))
}

/// The halves of `a` and `b` (`la`/`ha`, `lb`/`hb`): both 64-bit values,
/// one of them a 64-bit value's own halves.
fn joined_pair(la: &Expr, ha: &Expr, lb: &Expr, hb: &Expr) -> Option<(Expr, Expr)> {
    // (One side a 64-bit value's own halves: two members side by side
    // compared stay two.)
    let halves = |l: &Expr, h: &Expr| {
        matches!((half(l), half(h)), (Some((false, x)), Some((true, y))) if x == y)
    };
    if !halves(la, ha) && !halves(lb, hb) {
        return None;
    }
    Some((joined(la, ha)?, joined(lb, hb)?))
}

/// `lo(a) == lo(b) && hi(a) == hi(b)` is `a == b`, and `!=` with `||`
/// (`op` the comparison of the halves). Change 545,
/// `KIRE_PAIRS64_COMPARE_MORE_OFF`.
pub fn equal(op: CmpOp, p: &Expr, q: &Expr) -> Option<Expr> {
    if off() || crate::switches::on("KIRE_PAIRS64_COMPARE_MORE_OFF") {
        return None;
    }
    let (Expr::Cmp(o1, x1, y1, 4), Expr::Cmp(o2, x2, y2, 4)) = (p, q) else {
        return None;
    };
    if *o1 != op || *o2 != op {
        return None;
    }
    let (a, b) = joined_pair(x1, x2, y1, y2).or_else(|| joined_pair(x2, x1, y2, y1))?;
    Some(Expr::Cmp(op, Box::new(a), Box::new(b), 8))
}

/// `hi(a) <= hi(b) && (hi(a) < hi(b) || lo(a) <u lo(b))`: `a < b` (the
/// other orders too), as `compare` reads `hi(a) < hi(b) || hi(a) ==
/// hi(b) && lo(a) <u lo(b)`. Change 545, `KIRE_PAIRS64_COMPARE_MORE_OFF`.
pub fn compare_and(p: &Expr, q: &Expr) -> Option<Expr> {
    if off() || crate::switches::on("KIRE_PAIRS64_COMPARE_MORE_OFF") {
        return None;
    }
    let Expr::Cmp(op, ha, hb, 4) = p else { return None };
    let Expr::LOr(s, l) = q else { return None };
    let Expr::Cmp(sop, sa, sb, 4) = &**s else { return None };
    use CmpOp::*;
    let strict = match op {
        Le => Lt,
        Ge => Gt,
        Ule => Ult,
        Uge => Ugt,
        _ => return None,
    };
    if *sop != strict || sa != ha || sb != hb {
        return None;
    }
    let eq = Expr::Cmp(Eq, ha.clone(), hb.clone(), 4);
    compare(s, &Expr::LAnd(Box::new(eq), l.clone()))
}

/// `hi(a) != 0 || lo(a) >u k`: `a >u k` (and `hi(a) == 0 && lo(a) <=u k`:
/// `a <=u k`), `k` a 32-bit constant. Change 545,
/// `KIRE_PAIRS64_COMPARE_MORE_OFF`.
pub fn above(p: &Expr, q: &Expr, or: bool) -> Option<Expr> {
    if off() || crate::switches::on("KIRE_PAIRS64_COMPARE_MORE_OFF") {
        return None;
    }
    let (Expr::Cmp(hop, h, z, 4), Expr::Cmp(lop, l, k, 4)) = (p, q) else {
        return None;
    };
    let want = if or { (CmpOp::Ne, CmpOp::Ugt, CmpOp::Uge) } else { (CmpOp::Eq, CmpOp::Ule, CmpOp::Ult) };
    if *hop != want.0 || !matches!(**z, Expr::Const(0, _)) || (*lop != want.1 && *lop != want.2) {
        return None;
    }
    let Expr::Const(k, _) = **k else { return None };
    let (Some((false, x)), Some((true, y))) = (half(l), half(h)) else {
        return None;
    };
    if x != y {
        return None;
    }
    Some(Expr::Cmp(*lop, Box::new(x.clone()), Box::new(Expr::Const(k & 0xffff_ffff, 8)), 8))
}
