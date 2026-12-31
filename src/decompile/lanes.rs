//! Pairs and fours of `float`s worked out together, each on its own again:
//! `size = ImVec2(a.x + b.x, a.y + b.y)` is one `addps`
//! of two eight-byte loads and a `movlps`, which read
//! `*(double*)&size = _mm_add_ps(*(double*)&a, *(double*)&b)`. Here the
//! stores of a packed value become one for each `float`, and a vector
//! variable only ever used that way one variable for each. Change 1051,
//! `KIRE_FLOAT_LANES_OFF`.

use super::ir::*;
use super::passes::{Func, STRUCT_PARAMS};
use crate::hmap::{HashMap, HashSet};
use std::cell::RefCell;
use std::collections::BTreeSet;

/// A value of several lanes for the printer: `(ImVec2){x, y}`.
pub const LANES: &str = "__lanes";

/// The lanes of a value `LANES` puts together.
pub fn parts(e: &Expr) -> Option<&[Expr]> {
    match e {
        Expr::Bits(x, 8, _) => parts(x),
        Expr::Call(c, args) if matches!(&**c, Callee::Named(n) if n == LANES) => Some(args),
        _ => None,
    }
}

/// Two of them as the eight bytes they are.
pub fn together(parts: &[Expr]) -> Expr {
    Expr::Bits(Box::new(Expr::Call(Box::new(Callee::Named("_mm_unpacklo_ps".into())), parts.to_vec())), 8, true)
}

/// The most nodes one lane's expression may have.
const MOST: usize = 48;

/// Bytes of read-only data at an address.
type Rodata<'a> = dyn Fn(u64, usize) -> Option<Vec<u8>> + 'a;

struct Cx<'a> {
    /// The vector variables taken apart.
    vars: &'a HashSet<Loc>,
    /// Those of them that only ever hold a mask of one lane.
    masks: &'a HashSet<Loc>,
    /// Which lanes of them are read.
    need: RefCell<BTreeSet<(Loc, u8)>>,
    /// The variable for a lane.
    part: &'a HashMap<(Loc, u8), Loc>,
    /// Is a stack slot (its offset, its width) a struct's bytes, not a
    /// register kept there?
    described: &'a dyn Fn(i64, u8) -> bool,
    rodata: &'a Rodata<'a>,
    /// The masks set before in this block, still what they were:
    /// `x = !(a <= b) ? -1 : 0` where they are read.
    known: RefCell<HashMap<(Loc, u8), Expr>>,
    /// What the variables given one value, a constant, are given.
    constants: &'a HashMap<Loc, Expr>,
    /// The next new variable: its register, its number.
    next: std::cell::Cell<Option<(u8, u16)>>,
}

fn float(x: Expr) -> Expr {
    match x {
        Expr::Bits(x, 4, true) if matches!(&*x, Expr::Bits(..)) => float(*x),
        Expr::Bits(x, 4, true) if matches!(*x, Expr::Const(v, _) if !f32::from_bits(v as u32).is_nan() && !matches!(v as u32, 1..0x80_0000)) => float(*x),
        x if x.is_float() => x,
        Expr::Bits(x, 4, false) if x.is_float() && x.width() == 4 => *x,
        Expr::Bits(x, 4, false) => Expr::Bits(x, 4, true),
        // (Its bits, where a conversion would change them.)
        // (Or a small number, or -1: no `float` anyone writes.)
        Expr::Const(v, _) if f32::from_bits(v as u32).is_nan() || matches!(v as u32, 1..0x80_0000) => {
            Expr::Bits(Box::new(Expr::Const(v & 0xffff_ffff, 4)), 4, true)
        }
        Expr::Const(v, _) => Expr::FConst(f64::from(f32::from_bits(v as u32)), 4),
        x => Expr::Bits(Box::new(x), 4, true),
    }
}

/// A lane as a number.
fn number(x: Expr) -> Expr {
    match x {
        Expr::Bits(x, 4, true) if x.width() == 4 && !x.is_float() && !matches!(*x, Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Param(..)) => *x,
        Expr::Load(a, 4, true) => Expr::Load(a, 4, false),
        Expr::FConst(v, 4) => Expr::Const(u64::from((v as f32).to_bits()), 4),
        Expr::Bits(x, 4, true) => Expr::Bits(x, 4, false),
        x => Expr::Bits(Box::new(x), 4, false),
    }
}

/// The address `off` bytes after `a`.
pub fn at(a: &Expr, off: u64, full: u8) -> Expr {
    if off == 0 {
        return a.clone();
    }
    match a {
        Expr::StackAddr(o) => Expr::StackAddr(o + off as i64),
        Expr::Global(g) => Expr::Global(g + off),
        Expr::Bin(BinOp::Add, x, c, w) if matches!(**c, Expr::Const(..)) => {
            let Expr::Const(k, cw) = **c else { unreachable!() };
            let k = k.wrapping_add(off);
            let k = if cw < 8 { k & ((1u64 << (8 * cw)) - 1) } else { k };
            if k == 0 { (**x).clone() } else { Expr::Bin(BinOp::Add, x.clone(), Box::new(Expr::Const(k, cw)), *w) }
        }
        a => Expr::bin(BinOp::Add, a.clone(), Expr::c(off, full), full),
    }
}

fn named(e: &Expr) -> Option<(&str, &[Expr])> {
    match e {
        Expr::Call(c, args) => match &**c {
            Callee::Named(n) => Some((n.as_str(), args)),
            _ => None,
        },
        _ => None,
    }
}

/// The variable a value is, whole or eight bytes of it.
fn bare(e: &Expr) -> Option<Loc> {
    match e {
        Expr::Bits(x, 8 | 16, _) => bare(x),
        Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..) | Loc::Stack(_, 8 | 16))) => Some(*l),
        _ => None,
    }
}

/// The pair the second of which it is, as a number: `(int32_t)(x >> 32)`.
fn second(e: &Expr) -> Option<&Expr> {
    match e {
        Expr::Trunc(x, 4) => match &**x {
            Expr::Bin(BinOp::Shr, y, n, 8) if matches!(**n, Expr::Const(32, _)) => match &**y {
                Expr::Bits(v, 8, false) => Some(v),
                v @ Expr::Loc(Loc::Reg(_) | Loc::Web(..)) => Some(v),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

/// Two `float`s put together as a number, `lo | hi << 32`, as gcc and
/// AArch64 pass them: each, four bytes.
fn pair(e: &Expr) -> Option<(Expr, Expr)> {
    let Expr::Bin(BinOp::Or, a, b, 8) = e else { return None };
    let high = |x: &Expr| match x {
        Expr::Bin(BinOp::Shl, x, n, 8) if matches!(**n, Expr::Const(32, _)) => match &**x {
            Expr::Zext(x, 4, 8) => Some((**x).clone()),
            _ => None,
        },
        _ => None,
    };
    let low = |x: &Expr| match x {
        Expr::Zext(x, 4, 8) => Some((**x).clone()),
        Expr::Loc(Loc::Reg(_) | Loc::Web(..)) => Some(x.clone()),
        Expr::Bin(BinOp::And, x, m, 8) if matches!(**m, Expr::Const(0xffff_ffff, _)) => match &**x {
            Expr::Bits(y, 8, false) if y.width() == 4 => Some(Expr::Bits(y.clone(), 4, false)),
            _ => None,
        },
        _ => None,
    };
    let (lo, hi) = match (high(a), high(b)) {
        (None, Some(h)) => (low(a)?, h),
        (Some(h), None) => (low(b)?, h),
        _ => return None,
    };
    let bits = |x: &Expr| matches!(x, Expr::Bits(_, 4, false));
    (bits(&lo) || bits(&hi)).then_some((lo, hi))
}

/// The variables it is a copy of: one, or one of two.
fn moved(e: &Expr) -> Vec<Loc> {
    match e {
        Expr::Bits(x, 4, true) if matches!(**x, Expr::Select(..)) => moved(x),
        Expr::Select(_, a, b) => match (bare(a), bare(b)) {
            (Some(a), Some(b)) => vec![a, b],
            _ => Vec::new(),
        },
        e => bare(e).into_iter().collect(),
    }
}

/// `_mm_cmplt_ps(a, b)`: the comparison, whether it is the opposite of it
/// (`_mm_cmpnlt_ps`), and the two.
fn compared(e: &Expr) -> Option<(CmpOp, bool, &Expr, &Expr)> {
    let (n, [a, b]) = named(e)? else { return None };
    let (op, not) = match n {
        "_mm_cmpeq_ps" => (CmpOp::Eq, false),
        "_mm_cmplt_ps" => (CmpOp::FLt, false),
        "_mm_cmple_ps" => (CmpOp::FLe, false),
        "_mm_cmpneq_ps" => (CmpOp::Ne, false),
        "_mm_cmpnlt_ps" => (CmpOp::FLt, true),
        "_mm_cmpnle_ps" => (CmpOp::FLe, true),
        _ => return None,
    };
    Some((op, not, a, b))
}

/// AArch64's on sixteen bytes, `vaddq_f32`, as the one on eight: each lane
/// is worked out the same.
fn four(n: &str) -> &str {
    match n {
        "vaddq_f32" => "vadd_f32",
        "vsubq_f32" => "vsub_f32",
        "vmulq_f32" => "vmul_f32",
        "vdivq_f32" => "vdiv_f32",
        "vcvtq_f32_s32" => "vcvt_f32_s32",
        "vcvtq_s32_f32" => "vcvt_s32_f32",
        "vmovq_n_f32" => "vmov_n_f32",
        "vmovq_n_u32" => "vmov_n_u32",
        "vandq_u8" => "vand_u8",
        "vshrq_n_u32" => "vshr_n_u32",
        "vrev64q_u32" => "vrev64_u32",
        n => n,
    }
}

/// An intrinsic whose lanes are known here.
fn packed_name(n: &str) -> bool {
    matches!(
        four(n),
        "_mm_add_ps"
            | "_mm_sub_ps"
            | "_mm_mul_ps"
            | "_mm_div_ps"
            | "_mm_unpacklo_ps"
            | "_mm_unpacklo_epi32"
            | "_mm_movelh_ps"
            | "_mm_unpacklo_pd"
            | "_mm_unpacklo_epi64"
            | "_mm_shuffle_ps"
            | "_mm_shuffle_epi32"
            | "_mm_move_ss"
            | "_mm_cvtepi32_ps"
            | "_mm_cvttps_epi32"
            | "_mm_xor_ps"
            | "vadd_f32"
            | "vsub_f32"
            | "vmul_f32"
            | "vdiv_f32"
            | "vcvt_f32_s32"
            | "vcvt_s32_f32"
            | "vmov_n_f32"
            | "vmov_n_u32"
            | "_mm_move_sd"
            | "vshr_n_u64"
            | "vrev64_u32"
    )
}

impl Cx<'_> {
    /// A variable for one lane.
    fn fresh(&self) -> Option<Loc> {
        let (r, n) = self.next.get()?;
        self.next.set(Some((r, n.checked_add(1)?)));
        Some(Loc::Web(r, n))
    }

    /// After a statement: what it changed is no longer known, and the mask
    /// it set is.
    fn after(&self, s: &Stmt, to: Option<&[StmtKind]>, full: u8) {
        let own = [s.kind.clone()];
        for k in to.unwrap_or(&own) {
            let calls = matches!(k, StmtKind::Call { .. } | StmtKind::Asm { .. });
            let memory = calls || matches!(k, StmtKind::Store(..) | StmtKind::Assign(Loc::Stack(..), _));
            let defs = Stmt { kind: k.clone(), addrs: Vec::new() }.defs();
            self.known.borrow_mut().retain(|_, m| {
                !reads(m, &|x| match x {
                    Expr::Loc(l @ Loc::Stack(..)) => memory || defs.contains(l),
                    Expr::Loc(l) => defs.contains(l),
                    Expr::Load(..) => memory,
                    Expr::Call(..) | Expr::Unknown(_) => true,
                    _ => false,
                })
            });
        }
        if let StmtKind::Assign(l, e) = &s.kind {
            self.known.borrow_mut().retain(|x, _| x.0 != *l);
            if self.vars.contains(l) && (self.masks.contains(l) || compared(e).is_some()) {
                for k in 0..4 {
                    // (Not one worked out from what this changed.)
                    if let Some(m) = self.mask(e, k, full)
                        && !reads(&m, &|x| matches!(x, Expr::Call(..) | Expr::Unknown(_)))
                        && !to.unwrap_or_default().iter().any(|t| {
                            matches!(t, StmtKind::Assign(d, _) if reads(&m, &|x| *x == Expr::Loc(*d)))
                        })
                    {
                        self.known.borrow_mut().insert((*l, k), m);
                    }
                }
            }
        }
    }

    /// A `float` of one in read-only data.
    fn constant(&self, a: &Expr, k: u8) -> Option<Expr> {
        let Expr::Global(g) = a else { return None };
        let b = (self.rodata)(g + 4 * u64::from(k), 4)?;
        Some(float(Expr::Const(u64::from(u32::from_le_bytes(b.get(..4)?.try_into().ok()?)), 4)))
    }

    /// Is it worked out as lanes, not loaded or copied whole only?
    fn packed(&self, e: &Expr) -> bool {
        match e {
            Expr::Bits(x, 8 | 16, _) => self.packed(x),
            Expr::Loc(l) => self.vars.contains(l),
            Expr::Bin(BinOp::Or, ..) => match pair(e) {
                Some((Expr::Loc(l), _)) => self.vars.contains(&l),
                x => x.is_some(),
            },
            e => named(e).is_some_and(|(n, _)| packed_name(n)) || self.chosen(e).is_some(),
        }
    }

    /// One of two by a mask, `_mm_or_ps(_mm_and_ps(a, m), _mm_andnot_ps(m,
    /// b))`: the mask, and the two.
    fn chosen<'e>(&self, e: &'e Expr) -> Option<(&'e Expr, &'e Expr, &'e Expr)> {
        let or = |n: &str| matches!(n, "_mm_or_ps" | "_mm_or_pd");
        let (_, [x, y]) = named(e).filter(|(n, _)| or(n))? else { return None };
        let and = |e: &'e Expr| match named(e) {
            Some(("_mm_and_ps" | "_mm_and_pd", [a, b])) => Some((a, b)),
            _ => None,
        };
        let andnot = |e: &'e Expr| match named(e) {
            Some(("_mm_andnot_ps" | "_mm_andnot_pd", [m, b])) => Some((m, b)),
            _ => None,
        };
        let ((a, b), (m, other)) = match (and(x), andnot(y)) {
            (Some(p), Some(q)) => (p, q),
            _ => (and(y)?, andnot(x)?),
        };
        if b == m {
            Some((m, a, other))
        } else if a == m {
            Some((m, b, other))
        } else {
            None
        }
    }

    /// Whether a mask of `cmpltss`'s is set: the condition itself, or the
    /// variable it is in.
    fn mask(&self, m: &Expr, k: u8, full: u8) -> Option<Expr> {
        match m {
            Expr::Select(c, a, b) if k == 0 && matches!((&**a, &**b), (Expr::Const(x, _), Expr::Const(0, _)) if *x as u32 == u32::MAX) => {
                Some(self.scalars((**c).clone(), full))
            }
            Expr::Bits(x, ..) => self.mask(x, k, full),
            Expr::Loc(l) if self.known.borrow().contains_key(&(*l, k)) => self.known.borrow().get(&(*l, k)).cloned(),
            Expr::Call(..) => {
                let (op, not, a, b) = compared(m)?;
                let c = Expr::Cmp(op, Box::new(self.lane(a, k, full)?), Box::new(self.lane(b, k, full)?), 4);
                Some(if not { Expr::LNot(Box::new(c)) } else { c })
            }
            Expr::Loc(l) if k == 0 && self.vars.contains(l) && self.masks.contains(l) => {
                self.need.borrow_mut().insert((*l, 0));
                Some(Expr::Cmp(
                    CmpOp::Ne,
                    Box::new(Expr::Loc(*self.part.get(&(*l, 0))?)),
                    Box::new(Expr::Const(0, 4)),
                    4,
                ))
            }
            _ => None,
        }
    }

    /// The `float` (or the four bytes) in lane `k` of `e`.
    fn lane(&self, e: &Expr, k: u8, full: u8) -> Option<Expr> {
        let at4 = |v: u64| Some(float(Expr::Const(v & 0xffff_ffff, 4)));
        let zero = || Some(Expr::FConst(0.0, 4));
        match e {
            Expr::Bits(x, w @ (8 | 16), _) if 4 * k < *w => self.lane(x, k, full),
            Expr::Bits(_, 4, _) => (k == 0).then(|| self.scalars(e.clone(), full)),
            Expr::Loc(l) if self.vars.contains(l) && self.constants.contains_key(l) => self.lane(&self.constants[l], k, full),
            Expr::Loc(l) if self.vars.contains(l) => {
                self.need.borrow_mut().insert((*l, k));
                Some(Expr::Bits(Box::new(Expr::Loc(*self.part.get(&(*l, k))?)), 4, true))
            }
            // (One not taken apart: its first is what reads of a `float`
            // in it read.)
            Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Param(_, 4) => {
                (k == 0).then(|| Expr::Bits(Box::new(e.clone()), 4, true))
            }
            // (A constant's.)
            Expr::Load(a, w @ (8 | 16), _) if 4 * k < *w && matches!(**a, Expr::Global(_)) && self.constant(a, k).is_some() => {
                self.constant(a, k)
            }
            Expr::Loc(Loc::Stack(o, w @ (8 | 16))) if 4 * k < *w && (self.described)(*o, *w) => {
                Some(float(Expr::Loc(Loc::Stack(o + 4 * i64::from(k), 4))))
            }
            Expr::Load(a, w @ (8 | 16), _) if 4 * k < *w => {
                if matches!(**a, Expr::StackAddr(o) if !(self.described)(o, *w)) {
                    return None;
                }
                Some(Expr::Load(Box::new(at(&self.scalars((**a).clone(), full), 4 * u64::from(k), full)), 4, true))
            }
            Expr::Loc(Loc::Stack(_, 4)) => if k == 0 { Some(float(e.clone())) } else { zero() },
            Expr::Load(_, 4, _) => if k == 0 { Some(e.clone()) } else { zero() },
            Expr::FConst(v, 4) => if k == 0 { Some(Expr::FConst(*v, 4)) } else { zero() },
            Expr::FConst(v, 8) if k < 2 => at4(v.to_bits() >> (32 * k)),
            Expr::Const(v, w) if *w <= 8 => if k < 2 { at4(v >> (32 * k)) } else { zero() },
            Expr::Zext(x, 4, 8) => match k {
                0 => Some(float(self.scalars((**x).clone(), full))),
                _ => at4(0),
            },
            Expr::Bin(BinOp::Or, .., 8) if k < 2 => {
                let (lo, hi) = pair(e)?;
                match if k == 0 { lo } else { hi } {
                    // (A general register that only ever holds a `float`'s
                    // bits.)
                    Expr::Loc(l) => self.vars.contains(&l).then(|| self.lane(&Expr::Loc(l), 0, full)).flatten(),
                    x => Some(float(self.scalars(x, full))),
                }
            }
            Expr::Sext(x, 4, 8) if k == 0 => Some(float(self.scalars((**x).clone(), full))),
            Expr::Select(c, a, b) if !reads(c, &|x| matches!(x, Expr::Call(..))) => Some(Expr::Select(
                Box::new(self.scalars((**c).clone(), full)),
                Box::new(self.lane(a, k, full)?),
                Box::new(self.lane(b, k, full)?),
            )),
            Expr::Call(..) => {
                if let Some((m, a, b)) = self.chosen(e) {
                    return Some(Expr::Select(
                        Box::new(self.mask(m, k, full)?),
                        Box::new(self.lane(a, k, full)?),
                        Box::new(self.lane(b, k, full)?),
                    ));
                }
                // (A mask: all ones, or none.)
                if compared(e).is_some() {
                    let ones = |v: u64| Box::new(Expr::Const(v, 4));
                    let m = Expr::Select(Box::new(self.mask(e, k, full)?), ones(0xffff_ffff), ones(0));
                    return Some(Expr::Bits(Box::new(m), 4, true));
                }
                let (n, args) = named(e)?;
                let n = four(n);
                let two = |op: BinOp| {
                    let [a, b] = args else { return None };
                    Some(Expr::bin(op, self.lane(a, k, full)?, self.lane(b, k, full)?, 4))
                };
                let of = |i: usize, k: u8| self.lane(args.get(i)?, k, full);
                match n {
                    "_mm_add_ps" | "vadd_f32" => two(BinOp::FAdd),
                    "_mm_sub_ps" | "vsub_f32" => two(BinOp::FSub),
                    "_mm_mul_ps" | "vmul_f32" => two(BinOp::FMul),
                    "_mm_div_ps" | "vdiv_f32" => two(BinOp::FDiv),
                    "vmov_n_f32" => of(0, 0),
                    // (Numbers, two of them.)
                    "vmov_n_u32" => match args.first()? {
                        Expr::Const(v, _) => at4(*v),
                        _ => None,
                    },
                    "vand_u8" => Some(float(Expr::bin(BinOp::And, number(self.lane(args.first()?, k, full)?), number(self.lane(args.get(1)?, k, full)?), 4))),
                    "vsetq_lane_u32" => match args.get(2)? {
                        // (The value, the vector, which.)
                        Expr::Const(i, _) if *i == u64::from(k) => {
                            let v = args.first()?;
                            match named(v) {
                                Some(_) => self.lane(v, 0, full),
                                None => Some(float(self.scalars(v.clone(), full))),
                            }
                        }
                        Expr::Const(i, _) if *i < 4 => of(1, k),
                        _ => None,
                    },
                    "vgetq_lane_u32" => match args.get(1)? {
                        Expr::Const(i, _) if k == 0 && *i < 4 => of(0, *i as u8),
                        _ => None,
                    },
                    // (Eight bytes of one, as a number.)
                    "vgetq_lane_u64" => match args.get(1)? {
                        Expr::Const(i @ (0 | 1), _) if k < 2 => of(0, 2 * *i as u8 + k),
                        _ => None,
                    },
                    "vrev64_u32" => of(0, k ^ 1),
                    "vshr_n_u32" => match args.get(1)? {
                        Expr::Const(i, _) if *i < 32 => {
                            Some(float(Expr::bin(BinOp::Shr, number(self.lane(args.first()?, k, full)?), Expr::Const(*i, 1), 4)))
                        }
                        _ => None,
                    },
                    "vshr_n_u64" if matches!(args.get(1), Some(Expr::Const(32, _))) => if k == 0 { of(0, 1) } else { zero() },
                    "_mm_unpacklo_ps" | "_mm_unpacklo_epi32" => of(usize::from(k & 1), k >> 1),
                    "_mm_movelh_ps" | "_mm_unpacklo_pd" | "_mm_unpacklo_epi64" => {
                        if k < 2 { of(0, k) } else { of(1, k - 2) }
                    }
                    "_mm_shuffle_ps" => {
                        let Expr::Const(i, _) = args.get(2)? else { return None };
                        of(usize::from(k >= 2), (i >> (2 * k) & 3) as u8)
                    }
                    "_mm_shuffle_epi32" => {
                        let Expr::Const(i, _) = args.get(1)? else { return None };
                        of(0, (i >> (2 * k) & 3) as u8)
                    }
                    "_mm_move_sd" => if k < 2 { of(1, k) } else { of(0, k) },
                    "_mm_move_ss" => if k == 0 { of(1, 0) } else { of(0, k) },
                    "_mm_cvtepi32_ps" | "vcvt_f32_s32" => {
                        let x = match of(0, k)? {
                            Expr::Bits(x, 4, true) if x.width() == 4 && !x.is_float() => *x,
                            Expr::Load(a, 4, true) => Expr::Load(a, 4, false),
                            x => Expr::Bits(Box::new(x), 4, false),
                        };
                        Some(Expr::IntToFloat(Box::new(x), 4, 4))
                    }
                    "_mm_cvttps_epi32" | "vcvt_s32_f32" => {
                        Some(float(Expr::FloatToInt(Box::new(of(0, k)?), 4, 4)))
                    }
                    // (The signs of the lanes its mask has them of.)
                    "_mm_xor_ps" => {
                        // (The sign of each second one: of two `double`s,
                        // `-r`, whose halves are no `float`s. SQLite's
                        // `codeReal` by clang. Change 1068.)
                        let double = |i: usize| {
                            args.get(i).is_some_and(|m| {
                                (0..4).all(|j| {
                                    matches!(self.lane(m, j, full), Some(Expr::FConst(v, _))
                                        if v == 0.0 && v.is_sign_negative() == (j % 2 == 1))
                                })
                            })
                        };
                        if double(0) || double(1) {
                            return None;
                        }
                        let mask = |i: usize| match self.lane(args.get(i)?, k, full)? {
                            Expr::FConst(v, _) if v == 0.0 => Some(v.is_sign_negative()),
                            _ => None,
                        };
                        let (m, x) = match (mask(0), mask(1)) {
                            (Some(m), None) => (m, of(1, k)?),
                            (None, Some(m)) => (m, of(0, k)?),
                            _ => return None,
                        };
                        Some(if m { Expr::Neg(Box::new(x), 4) } else { x })
                    }
                    "__vec_f32" | "__vec_i32" => if k == 0 { args.first().map(|a| float(self.scalars(a.clone(), full))) } else { zero() },
                    "__vec_f64" | "__vec_i64" => if k < 2 { of(0, k) } else { zero() },
                    "__vec_u64x2" => of(usize::from(k >= 2), k & 1),
                    // (The C library's: `cosf(a)`.)
                    n if k == 0 && n.ends_with('f') && !n.starts_with('_') => {
                        Some(Expr::Bits(Box::new(self.scalars(e.clone(), full)), 4, true))
                    }
                    _ => None,
                }
            }
            // (A `float` worked out alone: the first.)
            e if e.is_float() && e.width() == 4 => (k == 0).then(|| self.scalars(e.clone(), full)),
            // (A number made in a vector register: `fcvtzu s0, s0`.)
            Expr::FloatToInt(_, _, 4) => (k == 0).then(|| float(self.scalars(e.clone(), full))),
            _ => None,
        }
    }

    /// The lanes of `e`, `n` of them, none of them long.
    fn lanes(&self, e: &Expr, n: u8, full: u8) -> Option<Vec<Expr>> {
        (0..n)
            .map(|k| {
                let x = self.lane(e, k, full)?;
                let mut size = 0;
                let mut calls = false;
                x.walk(&mut |y| {
                    size += 1;
                    calls |= matches!(y, Expr::Call(..) | Expr::Unknown(_));
                });
                (size <= MOST && !calls).then_some(x)
            })
            .collect()
    }

    fn scalar(&self, x: Expr, full: u8) -> Expr {
        match x {
            // (A `float` as a number, as a `float`.)
            Expr::Bits(ref y, 4, true) if matches!(&**y, Expr::Bits(_, 4, false) | Expr::Const(..)) => float(x),
            Expr::Bits(ref y, 4, true) if self.packed(y) => self.lane(y, 0, full).unwrap_or(x),
            // (As a number, and the second of them: `(int32_t)(x >> 32)`.)
            Expr::Bits(ref y, 4, false) if self.packed(y) => match self.lane(y, 0, full) {
                Some(l) => Expr::Bits(Box::new(l), 4, false),
                None => x,
            },
            Expr::Bits(ref y, 4, true) if second(y).is_some_and(|y| self.packed(y)) => {
                second(y).and_then(|y| self.lane(y, 1, full)).unwrap_or(x)
            }
            Expr::Trunc(ref y, 4) if matches!(**y, Expr::Loc(l) if self.vars.contains(&l)) => match self.lane(y, 0, full) {
                Some(l) => Expr::Bits(Box::new(l), 4, false),
                None => x,
            },
            // (One of two registers.)
            Expr::Bits(ref y, 4, true)
                if matches!(&**y, Expr::Select(_, a, b) if [a, b].iter().all(|x| matches!(***x, Expr::Loc(Loc::Reg(_) | Loc::Web(..))))) =>
            {
                self.lane(y, 0, full).unwrap_or(x)
            }
            Expr::Trunc(..) if second(&x).is_some_and(|y| self.packed(y)) => {
                match second(&x).and_then(|y| self.lane(y, 1, full)) {
                    Some(l) => Expr::Bits(Box::new(l), 4, false),
                    None => x,
                }
            }
            // (A struct of them passed: `(ImVec2){x, y}`.)
            Expr::Call(c, args) if matches!(&*c, Callee::Named(n) if n.starts_with(super::passes::STRUCT_ARG)) => {
                let args = args
                    .into_iter()
                    .map(|a| match self.packed(&a).then(|| self.lanes(&a, 2, full)).flatten() {
                        Some(ls) => Expr::Call(Box::new(Callee::Named(LANES.into())), ls),
                        None => a,
                    })
                    .collect();
                Expr::Call(c, args)
            }
            x => x,
        }
    }

    /// The low lane of each packed value read as one `float`.
    fn scalars(&self, e: Expr, full: u8) -> Expr {
        e.map(&mut |x| self.scalar(x, full))
    }
}

/// What a lane is stored as: a number as itself, not as the `float` its
/// bits make.
fn plain(x: Expr) -> Expr {
    match x {
        Expr::Bits(y, 4, true) if y.width() == 4 && !y.is_float() && !matches!(*y, Expr::Loc(_) | Expr::Param(..)) => *y,
        x => x,
    }
}

/// An address as what it is counted from, and how far.
fn from(a: &Expr) -> (Expr, i64) {
    match a {
        Expr::StackAddr(o) => (Expr::StackAddr(0), *o),
        Expr::Global(g) => (Expr::Global(0), *g as i64),
        Expr::Bin(BinOp::Add, x, c, 8) if matches!(**c, Expr::Const(..)) => {
            let Expr::Const(k, _) = **c else { unreachable!() };
            ((**x).clone(), k as i64)
        }
        a => (a.clone(), 0),
    }
}

/// Does lane `j` read what storing the ones before it at `to` has changed,
/// if `to` is the first thing read there: `at` in `*out = Vec2(at->y,
/// at->x)`?
fn crossed(ls: &[Expr], j: usize, to: &Expr) -> bool {
    let to = from(to).0;
    let of = |i: usize| {
        let mut v = Vec::new();
        ls[i].walk(&mut |x| {
            if let Expr::Load(a, ..) = x {
                v.push(from(a));
            }
        });
        v.retain(|x| x.0 != to);
        v
    };
    let all: Vec<(Expr, i64)> = (0..ls.len()).flat_map(of).collect();
    of(j).iter().any(|(b, o)| {
        let first = all.iter().filter(|x| x.0 == *b).map(|x| x.1).min().unwrap_or(*o);
        (0..j).any(|k| *o == first + 4 * k as i64)
    })
}

fn reads(e: &Expr, what: &dyn Fn(&Expr) -> bool) -> bool {
    let mut hit = false;
    e.walk(&mut |x| hit |= what(x));
    hit
}

/// One statement's stores, one for each lane.
fn rewrite(cx: &Cx, s: &Stmt, full: u8, fail: &mut HashSet<Loc>) -> Option<Vec<StmtKind>> {
    match &s.kind {
        StmtKind::Store(a, e, w @ (8 | 16)) if cx.packed(e) => {
            if matches!(a, Expr::StackAddr(o) if !(cx.described)(*o, *w)) {
                return None;
            }
            let ls = cx.lanes(e, w / 4, full)?;
            let a = cx.scalars(a.clone(), full);
            let to: Vec<Expr> = (0..w / 4).map(|k| at(&a, 4 * u64::from(k), full)).collect();
            // (One read after it is written: not.)
            for (j, l) in ls.iter().enumerate() {
                if to[..j].iter().any(|t| reads(l, &|x| matches!(x, Expr::Load(y, ..) if **y == *t))) {
                    return None;
                }
            }
            // (One that reads what the first stores may have written, where
            // the two pointers are one: read before them. `*out =
            // Vec2(-at->y, at->x)`.)
            let mut before = Vec::new();
            let mut ls = ls;
            for j in 1..ls.len() {
                if crossed(&ls, j, &a) {
                    let t = cx.fresh()?;
                    let l = std::mem::replace(&mut ls[j], Expr::Bits(Box::new(Expr::Loc(t)), 4, true));
                    before.push(StmtKind::Assign(t, l));
                }
            }
            before.extend(to.into_iter().zip(ls).map(|(t, l)| StmtKind::Store(t, plain(l), 4)));
            Some(before)
        }
        StmtKind::Assign(Loc::Stack(o, w @ (8 | 16)), e) if cx.packed(e) && (cx.described)(*o, *w) => {
            let ls = cx.lanes(e, w / 4, full)?;
            let to: Vec<Loc> = (0..w / 4).map(|k| Loc::Stack(o + 4 * i64::from(k), 4)).collect();
            for (j, l) in ls.iter().enumerate() {
                if to[..j].iter().any(|t| reads(l, &|x| *x == Expr::Loc(*t))) {
                    return None;
                }
            }
            Some(to.into_iter().zip(ls).map(|(t, l)| StmtKind::Assign(t, plain(l))).collect())
        }
        StmtKind::Assign(v, e) if cx.vars.contains(v) => {
            let ks: Vec<u8> = cx.need.borrow().iter().filter(|n| n.0 == *v).map(|n| n.1).collect();
            let mut out: Vec<(Loc, Expr)> = Vec::new();
            if cx.masks.contains(v) {
                let to = (!ks.is_empty()).then(|| cx.part.get(&(*v, 0))).flatten();
                let m = cx.mask(e, 0, full);
                return Some(match (to, m) {
                    (Some(t), Some(m)) => vec![StmtKind::Assign(*t, Expr::Zext(Box::new(m), 1, 4))],
                    _ => Vec::new(),
                });
            }
            for k in ks {
                let one = cx.lane(e, k, full).filter(|x| {
                    let mut size = 0;
                    let mut calls = false;
                    x.walk(&mut |y| {
                        size += 1;
                        calls |= matches!(y, Expr::Call(..) | Expr::Unknown(_));
                    });
                    size <= MOST && (!calls || k == 0 && !cx.packed(e))
                });
                // (`divss` leaves the others as they were.)
                if one.is_none() && k > 0 && e.is_float() && e.width() == 4 && !cx.packed(e) {
                    continue;
                }
                let Some(x) = one else {
                    fail.insert(*v);
                    return None;
                };
                out.push((*cx.part.get(&(*v, k))?, x));
            }
            // (One that reads what another was: that one first.)
            let clash = |list: &[(Loc, Expr)]| {
                (1..list.len()).any(|j| list[..j].iter().any(|(t, _)| reads(&list[j].1, &|x| *x == Expr::Loc(*t))))
            };
            if clash(&out) {
                out.reverse();
                if clash(&out) {
                    fail.insert(*v);
                    return None;
                }
            }
            Some(out.into_iter().map(|(t, x)| StmtKind::Assign(t, x)).collect())
        }
        _ => {
            let mut s = s.clone();
            // (A pair passed as its two: the first is the register as it is.)
            if let StmtKind::Call { args, .. } = &mut s.kind {
                for i in 1..args.len() {
                    if let Expr::Loc(l) = &args[i - 1]
                        && cx.vars.contains(l)
                        && let Expr::Bits(y, 4, true) = &args[i]
                        && second(y).and_then(bare) == Some(*l)
                    {
                        args[i - 1] = Expr::Bits(Box::new(args[i - 1].clone()), 4, true);
                    }
                }
            }
            s.map_exprs(&mut |x| cx.scalars(x, full));
            Some(vec![s.kind])
        }
    }
}

/// See the module.
pub fn split(f: &mut Func, returns: Option<u8>, vector: Option<u8>, rodata: &Rodata) {
    if crate::switches::on("KIRE_FLOAT_LANES_OFF") {
        return;
    }
    let constants = constants(f, rodata);
    let locals: Vec<(i64, i64)> = f
        .proto
        .iter()
        .flat_map(|p| &p.locals)
        .filter(|l| l.ty.kind == super::proto::TKind::Aggregate)
        .map(|l| (l.offset, l.offset + i64::from(l.ty.size)))
        .chain(f.vars.iter().filter_map(|(v, i)| match (v, &i.ty) {
            (super::typing::Var::Stack(o), Some(t)) if t.kind == super::proto::TKind::Aggregate && t.size > 0 => {
                Some((*o, *o + i64::from(t.size)))
            }
            _ => None,
        }))
        .collect();
    let described = |o: i64, w: u8| o >= STRUCT_PARAMS || f.escaped.contains(&o) || locals.iter().any(|&(a, b)| a <= o && o + i64::from(w) <= b);
    let full = f.full;
    // The vector variables, as far as only these intrinsics touch them.
    let mut vars: HashSet<Loc> = HashSet::default();
    let mut top: HashMap<u8, u16> = HashMap::default();
    let mut given: HashSet<Loc> = HashSet::default();
    let mut any = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Some((n, args)) = named(x)
                    && (packed_name(n) || matches!(n, "_mm_and_ps" | "_mm_andnot_ps" | "_mm_and_pd" | "_mm_andnot_pd") || compared(x).is_some())
                {
                    any = true;
                    vars.extend(args.iter().filter_map(bare));
                }
                if let Some(v) = second(x).filter(|v| !matches!(v, Expr::Loc(l) if l.reg_base().is_some_and(|r| vector.is_none_or(|v| r < v)))).and_then(bare) {
                    any = true;
                    vars.insert(v);
                }
            });
        }
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Web(r, n) = l {
                let t = top.entry(r).or_insert(0);
                *t = (*t).max(n);
            }
        }
        match &s.kind {
            StmtKind::Assign(l, e) => {
                given.insert(*l);
                if named(e).is_some_and(|(n, _)| packed_name(n)) && matches!(l, Loc::Reg(_) | Loc::Web(..)) {
                    vars.insert(*l);
                }
            }
            StmtKind::Call { ret, ret2, .. } => {
                for l in ret.iter().chain(ret2.iter()) {
                    vars.remove(l);
                    given.remove(l);
                }
            }
            _ => {}
        }
    }
    // (A general register that only ever holds a `float`'s bits: `movd`,
    // before two are put together.)
    let bits = |e: &Expr| matches!(e, Expr::Zext(x, 4, 8) if matches!(&**x, Expr::Bits(_, 4, false)))
        || pair(e).is_some()
        || named(e).is_some_and(|(n, a)| n == "vgetq_lane_u64" && a.first().is_some_and(|a| named(a).is_some_and(|(n, _)| packed_name(n)) || bare(a).is_some_and(|l| vars.contains(&l))));
    let mut number: HashSet<Loc> = HashSet::default();
    let mut not: HashSet<Loc> = HashSet::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &s.kind {
            StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), e) if bits(e) => _ = number.insert(*l),
            // (What a call may change nothing reads after it.)
            StmtKind::Call { ret, ret2, .. } => not.extend(ret.iter().chain(ret2.iter())),
            _ => not.extend(s.defs()),
        }
    }
    number.retain(|l| !not.contains(l));
    // (Only one put beside another, or of two: a count worked out in a
    // vector register is a number.)
    let mut beside: HashSet<Loc> = HashSet::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Assign(l, e) = &s.kind
            && !matches!(e, Expr::Zext(..))
        {
            beside.insert(*l);
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Some((Expr::Loc(l), _)) = pair(x) {
                    beside.insert(l);
                }
            });
        }
    }
    number.retain(|l| beside.contains(l));
    // (Named as a vector register: it is a `float`.)
    if vector.is_none() {
        number.clear();
    }
    any |= !number.is_empty();
    // (Moved into a vector register from there: `fmov d6, x4` of the first.)
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), Expr::Bits(e, 8, true)) = &s.kind
            && let Expr::Sext(x, 4, 8) = &**e
            && matches!(&**x, Expr::Trunc(y, 4) if matches!(&**y, Expr::Loc(y) if number.contains(y)))
        {
            vars.insert(*l);
        }
    }
    vars.extend(number.iter().copied());
    if !any {
        return;
    }
    // (Copied into one another: registers, and where they are kept on the
    // stack over a call.)
    let mut slots: HashMap<i64, HashSet<u8>> = HashMap::default();
    let mut addressed: Vec<i64> = Vec::new();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, w) = l {
                slots.entry(o).or_default().insert(w);
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::StackAddr(o) = x {
                    addressed.push(*o);
                }
            });
        }
    }
    let kept = |o: i64, w: u8| {
        let end = o + i64::from(w);
        o < 0
            && matches!(w, 8 | 16)
            && !described(o, w)
            && !f.escaped.iter().any(|x| (o..end).contains(x))
            && !addressed.iter().any(|x| (o..end).contains(x))
            && slots.iter().all(|(a, ws)| ws.iter().all(|v| (*a, *v) == (o, w) || *a >= end || a + i64::from(*v) <= o))
            // (Not one of debug information's.)
            && !f.vars.iter().any(|(v, i)| matches!(v, super::typing::Var::Stack(x) if (o..end).contains(x)) && i.ty.is_some())
    };
    loop {
        let before = vars.len();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(l, e) = &s.kind
                && let mut all = moved(e)
                && !all.is_empty()
                && (vars.contains(l) || all.iter().any(|m| vars.contains(m)))
            {
                all.push(*l);
                for x in all {
                    if !matches!(x, Loc::Stack(o, w) if !kept(o, w)) && !matches!(x, Loc::Flags | Loc::Temp(_)) {
                        vars.insert(x);
                    }
                }
            }
        }
        if vars.len() == before {
            break;
        }
    }
    // (One a call gives, or no statement does.)
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Call { ret, ret2, .. } = &s.kind {
            for l in ret.iter().chain(ret2.iter()) {
                vars.remove(l);
            }
        }
    }
    vars.retain(|l| given.contains(l));
    // (A mask of one lane: each value given the variable one.)
    let is_mask = |e: &Expr| {
        let mut e = e;
        while let Expr::Bits(x, ..) = e {
            e = x;
        }
        matches!(e, Expr::Select(_, a, b)
            if matches!((&**a, &**b), (Expr::Const(x, _), Expr::Const(0, _)) if *x as u32 == u32::MAX))
    };
    let mut masks: HashSet<Loc> = HashSet::default();
    let mut other: HashSet<Loc> = HashSet::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), e) = &s.kind {
            if is_mask(e) { masks.insert(*l) } else { other.insert(*l) };
        }
    }
    masks.retain(|l| !other.contains(l));
    vars.extend(masks.iter().copied().filter(|l| given.contains(l)));
    // A variable for each lane of each.
    let mut order: Vec<Loc> = vars.iter().copied().collect();
    order.sort_unstable();
    let mut part: HashMap<(Loc, u8), Loc> = HashMap::default();
    for l in &order {
        if let Loc::Stack(o, _) = l {
            for k in 0..4 {
                part.insert((*l, k), Loc::Stack(o + 4 * i64::from(k), 4));
            }
            continue;
        }
        // (One moved through a general register: named as a vector one too.)
        let Some(r) = l.reg_base().max(vector) else { continue };
        for k in 0..4 {
            let t = top.entry(r).or_insert(0);
            *t += 1;
            part.insert((*l, k), Loc::Web(r, *t));
        }
    }
    let new = vector.map(|r| (r, top.get(&r).map_or(1, |t| t + 1)));
    loop {
        let cx = Cx { vars: &vars, masks: &masks, need: RefCell::default(), part: &part, described: &described, rodata, known: RefCell::default(), next: new.into(), constants: &constants };
        let mut fail: HashSet<Loc> = HashSet::default();
        // The lanes read: as long as reading one asks for more.
        loop {
            let before = cx.need.borrow().len();
            cx.next.set(new);
            for b in &f.blocks {
                cx.known.borrow_mut().clear();
                for s in &b.stmts {
                    let to = whole(&cx, s, full, returns, &mut fail);
                    cx.after(s, to.as_deref(), full);
                }
            }
            if cx.need.borrow().len() == before {
                break;
            }
        }
        // What is left of them after: those aren't taken apart.
        cx.next.set(new);
        let mut new: Vec<Vec<Option<Vec<StmtKind>>>> = Vec::with_capacity(f.blocks.len());
        for b in &f.blocks {
            let mut list = Vec::with_capacity(b.stmts.len());
            cx.known.borrow_mut().clear();
            for s in &b.stmts {
                let to = whole(&cx, s, full, returns, &mut fail);
                cx.after(s, to.as_deref(), full);
                let kinds: Vec<&StmtKind> = match &to {
                    Some(v) => v.iter().collect(),
                    None => vec![&s.kind],
                };
                for k in kinds {
                    let t = Stmt { kind: k.clone(), addrs: Vec::new() };
                    for l in t.uses() {
                        if vars.contains(&l) {
                            fail.insert(l);
                        }
                    }
                }
                list.push(to);
            }
            new.push(list);
        }
        if fail.is_empty() {
            // (Another value a slot holds in turn, `var_38_2`: its parts so
            // too; and each a `float`.)
            for l in &vars {
                if let Loc::Stack(o, w) = l {
                    for k in 0..i64::from(w / 4) {
                        f.float_slots.insert(o + 4 * k);
                        if k > 0 && let Some(&(slot, n)) = f.slot_webs.get(o) {
                            f.slot_webs.insert(o + 4 * k, (slot + 4 * k, n));
                        }
                    }
                }
            }
            let mut set: Vec<i64> = Vec::new();
            for (s, to) in f.blocks.iter().flat_map(|b| &b.stmts).zip(new.iter().flatten()) {
                if matches!(s.kind, StmtKind::Assign(Loc::Stack(_, 8 | 16), _)) {
                    set.extend(to.iter().flatten().filter_map(|k| match k {
                        StmtKind::Assign(Loc::Stack(o, 4), e) if e.is_float() => Some(*o),
                        _ => None,
                    }));
                }
            }
            let made: HashSet<Loc> =
                part.iter().filter(|(l, _)| vars.contains(&l.0)).map(|(_, l)| *l).collect();
            for (b, list) in f.blocks.iter_mut().zip(new) {
                let old = std::mem::take(&mut b.stmts);
                for (s, to) in old.into_iter().zip(list) {
                    match to {
                        None => b.stmts.push(s),
                        Some(v) if v.is_empty() => b.stmts.push(Stmt { kind: StmtKind::Nop, addrs: s.addrs }),
                        Some(v) => b.stmts.extend(v.into_iter().map(|kind| Stmt { kind, addrs: s.addrs.clone() })),
                    }
                }
            }
            // (A struct's `float`s set each on its own.)
            for o in set {
                f.float_slots.insert(o);
            }
            unread(f, &made);
            return;
        }
        vars.retain(|l| !fail.contains(l));
    }
}

/// `rewrite`, and a struct of `float`s returned: `return (ImVec2){x, y};`.
fn whole(cx: &Cx, s: &Stmt, full: u8, returns: Option<u8>, fail: &mut HashSet<Loc>) -> Option<Vec<StmtKind>> {
    if let StmtKind::Return(Some(e)) = &s.kind
        && let Some(n) = returns
        && cx.packed(e)
    {
        let ls = cx.lanes(e, n, full)?;
        return Some(vec![StmtKind::Return(Some(Expr::Call(Box::new(Callee::Named(LANES.into())), ls)))]);
    }
    rewrite(cx, s, full, fail)
}

/// The variables given one value, a constant of sixteen bytes; those only
/// stored a few times are the constant there, `*(int64_t*)&s->side =
/// ...`, for the printer to say of which members.
fn constants(f: &mut Func, rodata: &Rodata) -> HashMap<Loc, Expr> {
    let value = |e: &Expr| -> Option<[u64; 2]> {
        let twice = |v: u64| {
            let v = v & 0xffff_ffff;
            [v | v << 32; 2]
        };
        match e {
            Expr::Load(a, 16, _) => match **a {
                Expr::Global(g) => {
                    let b = rodata(g, 16).filter(|b| b.len() == 16)?;
                    let at = |i: usize| b[i..i + 8].try_into().ok().map(u64::from_le_bytes);
                    Some([at(0)?, at(8)?])
                }
                _ => None,
            },
            e => match (four(named(e)?.0), named(e)?.1) {
                ("__vec_u64x2", [Expr::Const(a, _), Expr::Const(b, _)]) => Some([*a, *b]),
                ("vmov_n_u32", [Expr::Const(a, _)]) => Some(twice(*a)),
                ("vmov_n_f32", [Expr::FConst(a, _)]) => Some(twice(u64::from((*a as f32).to_bits()))),
                _ => None,
            },
        }
    };
    let mut given: HashMap<Loc, Option<[u64; 2]>> = HashMap::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &s.kind {
            StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), e) => {
                let v = value(e);
                given.entry(*l).and_modify(|x| *x = None).or_insert(v);
            }
            StmtKind::Call { ret, ret2, .. } => {
                for l in ret.iter().chain(ret2.iter()) {
                    given.insert(*l, None);
                }
            }
            _ => {
                for l in s.defs() {
                    given.insert(l, None);
                }
            }
        }
    }
    let given: HashMap<Loc, [u64; 2]> = given.into_iter().filter_map(|(l, v)| Some((l, v?))).collect();
    let mut out = HashMap::default();
    if given.is_empty() {
        return out;
    }
    // (Stored whole or in half, and nothing else done with it.)
    let stored = |s: &Stmt| match &s.kind {
        StmtKind::Store(a, e, w @ (8 | 16)) => bare(e).filter(|l| given.contains_key(l) && !a.walk_any(&Expr::Loc(*l))).map(|l| (l, *w)),
        _ => None,
    };
    let mut times: HashMap<Loc, usize> = HashMap::default();
    let mut other: HashSet<Loc> = HashSet::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        match stored(s) {
            Some((l, _)) => *times.entry(l).or_default() += 1,
            None => other.extend(s.uses()),
        }
    }
    times.retain(|l, n| *n <= 4 && !other.contains(l));
    let two = |v: [u64; 2]| {
        Expr::Call(Box::new(Callee::Named("__vec_u64x2".into())), vec![Expr::Const(v[0], 8), Expr::Const(v[1], 8)])
    };
    let mut changed: Vec<(usize, usize, StmtKind)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Some((l, w)) = stored(s)
                && times.contains_key(&l)
                && let StmtKind::Store(a, ..) = &s.kind
            {
                let v = if w == 8 { Expr::Const(given[&l][0], 8) } else { two(given[&l]) };
                changed.push((bi, si, StmtKind::Store(a.clone(), v, w)));
            } else if matches!(&s.kind, StmtKind::Assign(l, _) if times.contains_key(l)) {
                changed.push((bi, si, StmtKind::Nop));
            }
        }
    }
    for (bi, si, k) in changed {
        f.blocks[bi].stmts[si].kind = k;
    }
    for (l, v) in given {
        if !times.contains_key(&l) {
            out.insert(l, two(v));
        }
    }
    out
}

/// Assignments to lanes nothing reads after, left out.
fn unread(f: &mut Func, made: &HashSet<Loc>) {
    let n = f.blocks.len();
    let mut live: Vec<HashSet<Loc>> = vec![HashSet::default(); n];
    // What is live before a block, given what is after it; and with `drop`,
    // the assignments that aren't.
    let step = |b: &Block, after: &HashSet<Loc>, mut drop: Option<&mut Vec<usize>>| {
        let mut l = after.clone();
        for (i, s) in b.stmts.iter().enumerate().rev() {
            if let StmtKind::Assign(v, _) = &s.kind
                && made.contains(v)
            {
                if !l.contains(v) {
                    if let Some(d) = &mut drop {
                        d.push(i);
                    }
                    continue;
                }
                l.remove(v);
            }
            l.extend(s.uses().into_iter().filter(|x| made.contains(x)));
        }
        l
    };
    let after = |live: &[HashSet<Loc>], b: &Block| {
        let mut l: HashSet<Loc> = HashSet::default();
        for &t in &b.succs {
            if t < n {
                l.extend(live[t].iter().copied());
            }
        }
        l
    };
    loop {
        let mut changed = false;
        for i in (0..n).rev() {
            let l = step(&f.blocks[i], &after(&live, &f.blocks[i]), None);
            if l != live[i] {
                live[i] = l;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for i in 0..n {
        let mut gone = Vec::new();
        step(&f.blocks[i], &after(&live, &f.blocks[i]), Some(&mut gone));
        for k in gone {
            f.blocks[i].stmts[k].kind = StmtKind::Nop;
        }
    }
}
