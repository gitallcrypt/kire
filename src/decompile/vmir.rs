//! Virtual-machine intermediate representation (`vmir`): devirtualizing
//! stack- and register-VM bytecode functions by concolic provenance tracing
//! over `emulate::Machine`, simplifying VM-level boolean/flag/stack idioms,
//! and lowering into Kire's native `ir::Block` CFG.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};

use super::emulate::{Machine, VmSnapshot};
use super::ir::*;
use super::{Conv, Ctx, x86};
use crate::model::{Arch, Obj};

thread_local! {
    static IN_VM_LIFT: Cell<bool> = const { Cell::new(false) };
}

const MAX_VM_STEPS_PER_PATH: usize = 2_500_000;
const MAX_VM_BLOCKS: usize = 256;
const MAX_EXPR_DEPTH: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VmCast {
    IntToFloat,
    FloatToInt,
    FloatToFloat,
}

/// A VM-level expression, keeping symbolic provenance from function inputs,
/// memory loads, and external call results while concrete VM interpreter
/// bookkeeping (bytecode fetch, rolling keys, handler table dispatch) drops away.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum VmExpr {
    Const(u64, u8),
    /// IEEE-754 floating-point constant bits (`w` = 4 or 8).
    FConst(u64, u8),
    /// An ABI integer input parameter: (index, byte width).
    Arg(u16, u8),
    /// An ABI floating-point XMM input parameter: (index, byte width 4 or 8).
    FArg(u16, u8),
    /// A VM local / loop-carried / memory-load / call-return variable.
    Var(u32, u8),
    /// Address of a local stack slot relative to `entry_sp` (`offset < 0`, `ptr_w`).
    StackSlot(i64, u8),
    /// Address of an image global symbol `(vma, ptr_w)`.
    Global(u64, u8),
    /// Decrypted or static C string literal `(formatted_c_literal, ptr_w)`.
    Literal(String, u8),
    /// Int/float conversion `(kind, expr, from_w, to_w)`.
    Cast(VmCast, Box<VmExpr>, u8, u8),
    /// Program memory read `*(uW*)addr`.
    Load(Box<VmExpr>, u8),
    Bin(BinOp, Box<VmExpr>, Box<VmExpr>, u8),
    Neg(Box<VmExpr>, u8),
    Not(Box<VmExpr>, u8),
    LNot(Box<VmExpr>),
    Cmp(CmpOp, Box<VmExpr>, Box<VmExpr>, u8),
    Trunc(Box<VmExpr>, u8),
    Zext(Box<VmExpr>, u8, u8),
    Sext(Box<VmExpr>, u8, u8),
    Select(Box<VmExpr>, Box<VmExpr>, Box<VmExpr>, u8),
    /// Symbolic x86 RFLAGS word produced by `pushfq` / `__readeflags`.
    FlagsWord(FlagOp, Box<VmExpr>, Box<VmExpr>, u8),
}

#[derive(Clone, Debug)]
pub enum VmCallee {
    Addr(u64),
    Named(String),
}

#[derive(Clone, Debug)]
pub enum VmStmt {
    Assign(u32, u8, VmExpr),
    Store(VmExpr, VmExpr, u8),
    Call {
        callee: VmCallee,
        args: Vec<VmExpr>,
        ret: Option<(u32, u8)>,
    },
    Branch(VmExpr, usize, usize),
    Jump(usize),
    Return(Option<VmExpr>),
}

#[derive(Clone, Debug)]
pub struct VmBlock {
    pub id: usize,
    pub addr: u64,
    pub stmts: Vec<VmStmt>,
}

#[derive(Clone, Debug)]
pub struct VmFunc {
    pub entry: u64,
    pub conv: Conv,
    pub bits: u32,
    pub blocks: Vec<VmBlock>,
    pub steps: u64,
    pub float_ret: bool,
    pub decrypted_strings: Vec<String>,
}

fn mask(v: u64, w: u8) -> u64 {
    if w >= 8 {
        v
    } else if w == 0 {
        0
    } else {
        v & ((1u64 << (w as u32 * 8)) - 1)
    }
}

impl VmExpr {
    pub fn width(&self) -> u8 {
        match self {
            VmExpr::Const(_, w)
            | VmExpr::FConst(_, w)
            | VmExpr::Arg(_, w)
            | VmExpr::FArg(_, w)
            | VmExpr::Var(_, w)
            | VmExpr::StackSlot(_, w)
            | VmExpr::Global(_, w)
            | VmExpr::Literal(_, w)
            | VmExpr::Cast(_, _, _, w)
            | VmExpr::Load(_, w)
            | VmExpr::Bin(_, _, _, w)
            | VmExpr::Neg(_, w)
            | VmExpr::Not(_, w)
            | VmExpr::Trunc(_, w)
            | VmExpr::Zext(_, _, w)
            | VmExpr::Sext(_, _, w)
            | VmExpr::Select(_, _, _, w) => *w,
            VmExpr::FlagsWord(..) => 8,
            VmExpr::LNot(_) | VmExpr::Cmp(..) => 1,
        }
    }

    fn is_float(&self) -> bool {
        match self {
            VmExpr::FConst(..) | VmExpr::FArg(..) => true,
            VmExpr::Cast(VmCast::IntToFloat | VmCast::FloatToFloat, ..) => true,
            VmExpr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, ..) => true,
            VmExpr::Select(_, t, f, _) => t.is_float() || f.is_float(),
            _ => false,
        }
    }

    fn collect_vars(&self, out: &mut HashSet<u32>) {
        match self {
            VmExpr::Var(v, _) => {
                out.insert(*v);
            }
            VmExpr::Load(a, _)
            | VmExpr::Cast(_, a, ..)
            | VmExpr::Neg(a, _)
            | VmExpr::Not(a, _)
            | VmExpr::LNot(a)
            | VmExpr::Trunc(a, _)
            | VmExpr::Zext(a, ..)
            | VmExpr::Sext(a, ..) => a.collect_vars(out),
            VmExpr::Bin(_, a, b, _)
            | VmExpr::Cmp(_, a, b, _)
            | VmExpr::FlagsWord(_, a, b, _) => {
                a.collect_vars(out);
                b.collect_vars(out);
            }
            VmExpr::Select(c, a, b, _) => {
                c.collect_vars(out);
                a.collect_vars(out);
                b.collect_vars(out);
            }
            VmExpr::Const(..)
            | VmExpr::FConst(..)
            | VmExpr::Arg(..)
            | VmExpr::FArg(..)
            | VmExpr::StackSlot(..)
            | VmExpr::Global(..)
            | VmExpr::Literal(..) => {}
        }
    }

    fn depth(&self) -> usize {
        match self {
            VmExpr::Const(..)
            | VmExpr::FConst(..)
            | VmExpr::Arg(..)
            | VmExpr::FArg(..)
            | VmExpr::Var(..)
            | VmExpr::StackSlot(..)
            | VmExpr::Global(..)
            | VmExpr::Literal(..) => 1,
            VmExpr::Load(a, _)
            | VmExpr::Cast(_, a, ..)
            | VmExpr::Neg(a, _)
            | VmExpr::Not(a, _)
            | VmExpr::LNot(a)
            | VmExpr::Trunc(a, _)
            | VmExpr::Zext(a, ..)
            | VmExpr::Sext(a, ..) => 1 + a.depth(),
            VmExpr::Bin(_, a, b, _)
            | VmExpr::Cmp(_, a, b, _)
            | VmExpr::FlagsWord(_, a, b, _) => 1 + a.depth().max(b.depth()),
            VmExpr::Select(c, a, b, _) => 1 + c.depth().max(a.depth()).max(b.depth()),
        }
    }
}

fn materialize_if_deep<A: FnMut(u8) -> u32>(
    e: VmExpr,
    stmts_out: &mut Vec<VmStmt>,
    temp_defs: &mut HashMap<u32, VmExpr>,
    alloc_var: &mut A,
) -> VmExpr {
    let e = simplify_expr(e);
    if e.depth() >= MAX_EXPR_DEPTH {
        let w = e.width().max(1);
        let vid = alloc_var(w);
        temp_defs.insert(vid, e.clone());
        stmts_out.push(VmStmt::Assign(vid, w, e));
        VmExpr::Var(vid, w)
    } else {
        e
    }
}

fn expand_temp_defs(e: &VmExpr, defs: &HashMap<u32, VmExpr>, depth: usize) -> VmExpr {
    if depth >= 16 || defs.is_empty() {
        return e.clone();
    }
    match e {
        VmExpr::Var(v, _) => match defs.get(v) {
            Some(rhs) => expand_temp_defs(rhs, defs, depth + 1),
            None => e.clone(),
        },
        VmExpr::Load(a, w) => VmExpr::Load(Box::new(expand_temp_defs(a, defs, depth + 1)), *w),
        VmExpr::Cast(k, a, f, t) => {
            VmExpr::Cast(*k, Box::new(expand_temp_defs(a, defs, depth + 1)), *f, *t)
        }
        VmExpr::Neg(a, w) => VmExpr::Neg(Box::new(expand_temp_defs(a, defs, depth + 1)), *w),
        VmExpr::Not(a, w) => VmExpr::Not(Box::new(expand_temp_defs(a, defs, depth + 1)), *w),
        VmExpr::LNot(a) => VmExpr::LNot(Box::new(expand_temp_defs(a, defs, depth + 1))),
        VmExpr::Trunc(a, w) => VmExpr::Trunc(Box::new(expand_temp_defs(a, defs, depth + 1)), *w),
        VmExpr::Zext(a, f, t) => {
            VmExpr::Zext(Box::new(expand_temp_defs(a, defs, depth + 1)), *f, *t)
        }
        VmExpr::Sext(a, f, t) => {
            VmExpr::Sext(Box::new(expand_temp_defs(a, defs, depth + 1)), *f, *t)
        }
        VmExpr::Bin(op, a, b, w) => VmExpr::Bin(
            *op,
            Box::new(expand_temp_defs(a, defs, depth + 1)),
            Box::new(expand_temp_defs(b, defs, depth + 1)),
            *w,
        ),
        VmExpr::Cmp(op, a, b, w) => VmExpr::Cmp(
            *op,
            Box::new(expand_temp_defs(a, defs, depth + 1)),
            Box::new(expand_temp_defs(b, defs, depth + 1)),
            *w,
        ),
        VmExpr::FlagsWord(op, a, b, w) => VmExpr::FlagsWord(
            *op,
            Box::new(expand_temp_defs(a, defs, depth + 1)),
            Box::new(expand_temp_defs(b, defs, depth + 1)),
            *w,
        ),
        VmExpr::Select(c, t, f, w) => VmExpr::Select(
            Box::new(expand_temp_defs(c, defs, depth + 1)),
            Box::new(expand_temp_defs(t, defs, depth + 1)),
            Box::new(expand_temp_defs(f, defs, depth + 1)),
            *w,
        ),
        other => other.clone(),
    }
}

fn coerce_width(e: VmExpr, want: u8) -> VmExpr {
    let cur = e.width();
    if cur == want {
        return e;
    }
    if let VmExpr::Const(c, _) = e {
        return VmExpr::Const(mask(c, want), want);
    }
    if want < cur {
        simplify_expr(VmExpr::Trunc(Box::new(e), want))
    } else {
        simplify_expr(VmExpr::Zext(Box::new(e), cur, want))
    }
}

/// Algebraic, boolean (NAND/De Morgan), and x86 flag-word simplification on `VmExpr`.
/// Decompose `x + c` / `x - c` / `x` into `(base, additive_offset_mod_w)`.
fn split_add_const(e: &VmExpr, w: u8) -> (&VmExpr, u64) {
    match e {
        VmExpr::Bin(BinOp::Add, x, c, _) => {
            if let VmExpr::Const(cv, _) = **c {
                (x, mask(cv, w))
            } else {
                (e, 0)
            }
        }
        VmExpr::Bin(BinOp::Sub, x, c, _) => {
            if let VmExpr::Const(cv, _) = **c {
                (x, mask(cv.wrapping_neg(), w))
            } else {
                (e, 0)
            }
        }
        _ => (e, 0),
    }
}

pub fn simplify_expr(e: VmExpr) -> VmExpr {
    match e {
        VmExpr::Const(v, w) => VmExpr::Const(mask(v, w), w),
        VmExpr::Trunc(x, w) => {
            let x = simplify_expr(*x);
            if x.width() == w {
                return x;
            }
            match x {
                VmExpr::Const(c, _) => VmExpr::Const(mask(c, w), w),
                VmExpr::Bin(BinOp::Shl, _, sh, _)
                    if matches!(&*sh, VmExpr::Const(k, _) if *k >= (w as u64) * 8) =>
                {
                    VmExpr::Const(0, w)
                }
                VmExpr::Zext(inner, from, _) if from == w => *inner,
                VmExpr::Zext(inner, from, _) if from < w => {
                    VmExpr::Zext(inner, from, w)
                }
                VmExpr::Trunc(inner, _) => simplify_expr(VmExpr::Trunc(inner, w)),
                VmExpr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Add | BinOp::Sub | BinOp::Mul), a, b, _)
                    if matches!(&*a, VmExpr::Const(..))
                        || matches!(&*b, VmExpr::Const(..))
                        || matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) =>
                {
                    simplify_expr(VmExpr::Bin(
                        op,
                        Box::new(VmExpr::Trunc(a, w)),
                        Box::new(VmExpr::Trunc(b, w)),
                        w,
                    ))
                }
                VmExpr::Bin(BinOp::Shr, a, b, ow) if matches!(&*b, VmExpr::Const(..)) => {
                    if let VmExpr::Const(sh, _) = *b
                        && let VmExpr::Bin(op @ (BinOp::Or | BinOp::Xor | BinOp::And), x, y, _) = *a
                    {
                        return simplify_expr(VmExpr::Trunc(
                            Box::new(VmExpr::Bin(
                                op,
                                Box::new(VmExpr::Bin(
                                    BinOp::Shr,
                                    x,
                                    Box::new(VmExpr::Const(sh, ow)),
                                    ow,
                                )),
                                Box::new(VmExpr::Bin(
                                    BinOp::Shr,
                                    y,
                                    Box::new(VmExpr::Const(sh, ow)),
                                    ow,
                                )),
                                ow,
                            )),
                            w,
                        ));
                    }
                    VmExpr::Trunc(Box::new(VmExpr::Bin(BinOp::Shr, a, b, ow)), w)
                }
                VmExpr::Select(c, t, f, _)
                    if matches!(*t, VmExpr::Const(..)) && matches!(*f, VmExpr::Const(..)) =>
                {
                    simplify_expr(VmExpr::Select(
                        c,
                        Box::new(VmExpr::Trunc(t, w)),
                        Box::new(VmExpr::Trunc(f, w)),
                        w,
                    ))
                }
                other => VmExpr::Trunc(Box::new(other), w),
            }
        }
        VmExpr::Zext(x, from, to) => {
            let x = simplify_expr(*x);
            if from == to || x.width() == to {
                return x;
            }
            match x {
                VmExpr::Const(c, _) => VmExpr::Const(mask(c, from), to),
                VmExpr::Zext(inner, f0, _) => VmExpr::Zext(inner, f0, to),
                VmExpr::Select(c, t, f, _)
                    if matches!(*t, VmExpr::Const(..)) && matches!(*f, VmExpr::Const(..)) =>
                {
                    simplify_expr(VmExpr::Select(
                        c,
                        Box::new(VmExpr::Zext(t, from, to)),
                        Box::new(VmExpr::Zext(f, from, to)),
                        to,
                    ))
                }
                other => {
                    let ow = other.width();
                    VmExpr::Zext(Box::new(other), ow, to)
                }
            }
        }
        VmExpr::Sext(x, from, to) => {
            let x = simplify_expr(*x);
            if from == to || x.width() == to {
                return x;
            }
            if let VmExpr::Const(c, _) = x {
                let shift = 64 - (from as u32 * 8).min(64);
                let sc = (((c << shift) as i64) >> shift) as u64;
                return VmExpr::Const(mask(sc, to), to);
            }
            if let VmExpr::Select(c, t, f, _) = &x
                && matches!(**t, VmExpr::Const(..))
                && matches!(**f, VmExpr::Const(..))
            {
                return simplify_expr(VmExpr::Select(
                    c.clone(),
                    Box::new(VmExpr::Sext(t.clone(), from, to)),
                    Box::new(VmExpr::Sext(f.clone(), from, to)),
                    to,
                ));
            }
            VmExpr::Sext(Box::new(x), from, to)
        }
        VmExpr::Neg(x, w) => {
            let x = simplify_expr(*x);
            match x {
                VmExpr::Const(c, _) => VmExpr::Const(mask(c.wrapping_neg(), w), w),
                VmExpr::Neg(inner, _) => *inner,
                VmExpr::Select(c, t, f, _)
                    if matches!(*t, VmExpr::Const(..)) && matches!(*f, VmExpr::Const(..)) =>
                {
                    simplify_expr(VmExpr::Select(
                        c,
                        Box::new(VmExpr::Neg(t, w)),
                        Box::new(VmExpr::Neg(f, w)),
                        w,
                    ))
                }
                other => VmExpr::Neg(Box::new(other), w),
            }
        }
        VmExpr::Not(x, w) => {
            let x = simplify_expr(*x);
            match x {
                VmExpr::Const(c, _) => VmExpr::Const(mask(!c, w), w),
                // ~~a -> a
                VmExpr::Not(inner, _) => *inner,
                VmExpr::Select(c, t, f, _)
                    if matches!(*t, VmExpr::Const(..)) && matches!(*f, VmExpr::Const(..)) =>
                {
                    simplify_expr(VmExpr::Select(
                        c,
                        Box::new(VmExpr::Not(t, w)),
                        Box::new(VmExpr::Not(f, w)),
                        w,
                    ))
                }
                // De Morgan on `~(... & ...)`
                VmExpr::Bin(BinOp::And, a, b, bw) => match (*a, *b) {
                    (VmExpr::Not(ia, _), VmExpr::Not(ib, _)) => {
                        simplify_expr(VmExpr::Bin(BinOp::Or, ia, ib, bw))
                    }
                    (VmExpr::Not(ia, _), b) => simplify_expr(VmExpr::Bin(
                        BinOp::Or,
                        ia,
                        Box::new(VmExpr::Not(Box::new(b), bw)),
                        bw,
                    )),
                    (a, VmExpr::Not(ib, _)) => simplify_expr(VmExpr::Bin(
                        BinOp::Or,
                        Box::new(VmExpr::Not(Box::new(a), bw)),
                        ib,
                        bw,
                    )),
                    (a, VmExpr::Const(c, _)) => simplify_expr(VmExpr::Bin(
                        BinOp::Or,
                        Box::new(VmExpr::Not(Box::new(a), bw)),
                        Box::new(VmExpr::Const(mask(!c, bw), bw)),
                        bw,
                    )),
                    (a, b) => VmExpr::Not(
                        Box::new(VmExpr::Bin(BinOp::And, Box::new(a), Box::new(b), bw)),
                        w,
                    ),
                },
                // De Morgan on `~(... | ...)` (4-NOR idioms: `~(p | ~q)` -> `~p & q`)
                VmExpr::Bin(BinOp::Or, a, b, bw) => match (*a, *b) {
                    (VmExpr::Not(ia, _), VmExpr::Not(ib, _)) => {
                        simplify_expr(VmExpr::Bin(BinOp::And, ia, ib, bw))
                    }
                    (VmExpr::Not(ia, _), b) => simplify_expr(VmExpr::Bin(
                        BinOp::And,
                        ia,
                        Box::new(VmExpr::Not(Box::new(b), bw)),
                        bw,
                    )),
                    (a, VmExpr::Not(ib, _)) => simplify_expr(VmExpr::Bin(
                        BinOp::And,
                        Box::new(VmExpr::Not(Box::new(a), bw)),
                        ib,
                        bw,
                    )),
                    (a, VmExpr::Const(c, _)) => simplify_expr(VmExpr::Bin(
                        BinOp::And,
                        Box::new(VmExpr::Not(Box::new(a), bw)),
                        Box::new(VmExpr::Const(mask(!c, bw), bw)),
                        bw,
                    )),
                    (a, b) => VmExpr::Not(
                        Box::new(VmExpr::Bin(BinOp::Or, Box::new(a), Box::new(b), bw)),
                        w,
                    ),
                },
                other => VmExpr::Not(Box::new(other), w),
            }
        }
        VmExpr::LNot(x) => {
            let x = simplify_expr(*x);
            match x {
                VmExpr::Const(c, _) => VmExpr::Const((c == 0) as u64, 1),
                VmExpr::LNot(inner) => *inner,
                VmExpr::Cmp(op, a, b, w) => {
                    if let Some(neg) = op.negate() {
                        VmExpr::Cmp(neg, a, b, w)
                    } else {
                        VmExpr::LNot(Box::new(VmExpr::Cmp(op, a, b, w)))
                    }
                }
                other => VmExpr::LNot(Box::new(other)),
            }
        }
        VmExpr::Bin(op, a, b, w) => {
            let mut a = simplify_expr(*a);
            let mut b = simplify_expr(*b);
            if matches!(
                op,
                BinOp::Add | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor
            ) && matches!(a, VmExpr::Const(..))
                && !matches!(b, VmExpr::Const(..))
            {
                std::mem::swap(&mut a, &mut b);
            }
            if let (VmExpr::Const(ca, _), VmExpr::Const(cb, _)) = (&a, &b)
                && let Some(r) = eval_const_bin(op, *ca, *cb, w)
            {
                return VmExpr::Const(r, w);
            }
            // Fold constant-arm Select through any binary operation so encrypted
            // branchless VIP / handler addresses stay `Select(cond, Const(a), Const(b))`.
            if let (VmExpr::Select(c, xt, xf, _), VmExpr::Const(cb, _)) = (&a, &b)
                && let (VmExpr::Const(vt, _), VmExpr::Const(vf, _)) = (&**xt, &**xf)
                && let (Some(rt), Some(rf)) =
                    (eval_const_bin(op, *vt, *cb, w), eval_const_bin(op, *vf, *cb, w))
            {
                return simplify_expr(VmExpr::Select(
                    c.clone(),
                    Box::new(VmExpr::Const(rt, w)),
                    Box::new(VmExpr::Const(rf, w)),
                    w,
                ));
            }
            if let (VmExpr::Const(ca, _), VmExpr::Select(c, xt, xf, _)) = (&a, &b)
                && let (VmExpr::Const(vt, _), VmExpr::Const(vf, _)) = (&**xt, &**xf)
                && let (Some(rt), Some(rf)) =
                    (eval_const_bin(op, *ca, *vt, w), eval_const_bin(op, *ca, *vf, w))
            {
                return simplify_expr(VmExpr::Select(
                    c.clone(),
                    Box::new(VmExpr::Const(rt, w)),
                    Box::new(VmExpr::Const(rf, w)),
                    w,
                ));
            }
            if let (VmExpr::Select(c1, t1, f1, _), VmExpr::Select(c2, t2, f2, _)) = (&a, &b)
                && c1 == c2
                && let (
                    VmExpr::Const(vt1, _),
                    VmExpr::Const(vf1, _),
                    VmExpr::Const(vt2, _),
                    VmExpr::Const(vf2, _),
                ) = (&**t1, &**f1, &**t2, &**f2)
                && let (Some(rt), Some(rf)) =
                    (eval_const_bin(op, *vt1, *vt2, w), eval_const_bin(op, *vf1, *vf2, w))
            {
                return simplify_expr(VmExpr::Select(
                    c1.clone(),
                    Box::new(VmExpr::Const(rt, w)),
                    Box::new(VmExpr::Const(rf, w)),
                    w,
                ));
            }
            // Fold direct bit extractions from `FlagsWord` (`(flags >> k) & 1`, `flags & 0x40`,
            // `(~x) & 1`) into 0/1 `Zext(Cmp(..))` so stack-indexed VM branches see clean conditions.
            if op == BinOp::And
                && let VmExpr::Const(m_val, _) = &b
            {
                if *m_val == 1 {
                    if let VmExpr::Not(inner, _) = &a
                        && let VmExpr::Zext(cmp_e, 1, _) = &**inner
                    {
                        return simplify_expr(VmExpr::Zext(
                            Box::new(VmExpr::LNot(cmp_e.clone())),
                            1,
                            w,
                        ));
                    }
                    if let VmExpr::Zext(cmp_e, 1, _) = &a {
                        return VmExpr::Zext(cmp_e.clone(), 1, w);
                    }
                    let probe = VmExpr::Bin(
                        BinOp::And,
                        Box::new(a.clone()),
                        Box::new(VmExpr::Const(1, w)),
                        w,
                    );
                    if let Some((cond, a1, a0)) = extract_flags_word_two_valued(&probe) {
                        if a1 == 1 && a0 == 0 {
                            return simplify_expr(VmExpr::Zext(Box::new(cond), 1, w));
                        }
                        if a1 == 0 && a0 == 1 {
                            return simplify_expr(VmExpr::Zext(
                                Box::new(VmExpr::LNot(Box::new(cond))),
                                1,
                                w,
                            ));
                        }
                    }
                    if let Some(cmp) = fold_flags_test(true, &probe) {
                        return simplify_expr(VmExpr::Zext(Box::new(cmp), 1, w));
                    }
                } else if m_val.is_power_of_two() {
                    let bit = m_val.trailing_zeros() as u64;
                    let probe = VmExpr::Bin(
                        BinOp::And,
                        Box::new(a.clone()),
                        Box::new(VmExpr::Const(*m_val, w)),
                        w,
                    );
                    if let Some((cond, a1, a0)) = extract_flags_word_two_valued(&probe) {
                        if a1 == *m_val && a0 == 0 {
                            return simplify_expr(VmExpr::Bin(
                                BinOp::Shl,
                                Box::new(VmExpr::Zext(Box::new(cond), 1, w)),
                                Box::new(VmExpr::Const(bit, w)),
                                w,
                            ));
                        }
                        if a1 == 0 && a0 == *m_val {
                            return simplify_expr(VmExpr::Bin(
                                BinOp::Shl,
                                Box::new(VmExpr::Zext(Box::new(VmExpr::LNot(Box::new(cond))), 1, w)),
                                Box::new(VmExpr::Const(bit, w)),
                                w,
                            ));
                        }
                    }
                    if let Some(cmp) = fold_flags_test(true, &probe) {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Shl,
                            Box::new(VmExpr::Zext(Box::new(cmp), 1, w)),
                            Box::new(VmExpr::Const(bit, w)),
                            w,
                        ));
                    }
                }
            }
            if op == BinOp::Shr
                && let VmExpr::Const(k, _) = &b
            {
                if let VmExpr::Zext(_, from, _) = &a
                    && *k >= (*from as u64) * 8
                {
                    return VmExpr::Const(0, w);
                }
                if *k < (w as u64 * 8)
                    && let VmExpr::Bin(BinOp::Shl, inner, sh_l, ow) = &a
                    && *ow == w
                    && let VmExpr::Const(kl, _) = &**sh_l
                    && kl == k
                    && let VmExpr::Zext(_, from, _) = &**inner
                    && (*from as u64) * 8 + *k <= (w as u64) * 8
                {
                    return (**inner).clone();
                }
            }
            if op == BinOp::Shr
                && let VmExpr::Const(k, _) = &b
                && *k < (w as u64 * 8)
                && let VmExpr::Bin(BinOp::Shl, inner, sh_l, _) = &a
                && let VmExpr::Const(kl, _) = &**sh_l
                && matches!(**inner, VmExpr::Zext(_, 1, _))
            {
                return if kl >= k {
                    simplify_expr(VmExpr::Bin(
                        BinOp::Shl,
                        inner.clone(),
                        Box::new(VmExpr::Const(kl - k, w)),
                        w,
                    ))
                } else {
                    VmExpr::Const(0, w)
                };
            }
            match op {
                BinOp::Add => {
                    if matches!(b, VmExpr::Const(0, _)) {
                        return a;
                    }
                    if matches!(a, VmExpr::Const(0, _)) {
                        return b;
                    }
                    // base + Select(c, x, y) -> Select(c, base + x, base + y)
                    if let (VmExpr::Const(base, _), VmExpr::Select(c, x, y, sw)) = (&a, &b)
                        && matches!(**x, VmExpr::Const(..))
                        && matches!(**y, VmExpr::Const(..))
                    {
                        let xt = simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            Box::new(VmExpr::Const(*base, w)),
                            x.clone(),
                            w,
                        ));
                        let yf = simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            Box::new(VmExpr::Const(*base, w)),
                            y.clone(),
                            w,
                        ));
                        return simplify_expr(VmExpr::Select(
                            c.clone(),
                            Box::new(xt),
                            Box::new(yf),
                            *sw,
                        ));
                    }
                    if let (VmExpr::Select(c, x, y, sw), VmExpr::Const(base, _)) = (&a, &b)
                        && matches!(**x, VmExpr::Const(..))
                        && matches!(**y, VmExpr::Const(..))
                    {
                        let xt = simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            x.clone(),
                            Box::new(VmExpr::Const(*base, w)),
                            w,
                        ));
                        let yf = simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            y.clone(),
                            Box::new(VmExpr::Const(*base, w)),
                            w,
                        ));
                        return simplify_expr(VmExpr::Select(
                            c.clone(),
                            Box::new(xt),
                            Box::new(yf),
                            *sw,
                        ));
                    }
                    // (x + c1) + c2 -> x + (c1 + c2), (x - c1) + c2 -> x + (c2 - c1)
                    if let (VmExpr::Bin(BinOp::Add, x, c1, _), VmExpr::Const(c2, _)) = (&a, &b)
                        && let VmExpr::Const(c1v, _) = **c1
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            x.clone(),
                            Box::new(VmExpr::Const(mask(c1v.wrapping_add(*c2), w), w)),
                            w,
                        ));
                    }
                    if let (VmExpr::Bin(BinOp::Sub, x, c1, _), VmExpr::Const(c2, _)) = (&a, &b)
                        && let VmExpr::Const(c1v, _) = **c1
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            x.clone(),
                            Box::new(VmExpr::Const(mask(c2.wrapping_sub(c1v), w), w)),
                            w,
                        ));
                    }
                }
                BinOp::Sub => {
                    if matches!(b, VmExpr::Const(0, _)) {
                        return a;
                    }
                    if a == b {
                        return VmExpr::Const(0, w);
                    }
                    // (x + c1) - c2 -> x + (c1 - c2), (x - c1) - c2 -> x - (c1 + c2)
                    if let (VmExpr::Bin(BinOp::Add, x, c1, _), VmExpr::Const(c2, _)) = (&a, &b)
                        && let VmExpr::Const(c1v, _) = **c1
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Add,
                            x.clone(),
                            Box::new(VmExpr::Const(mask(c1v.wrapping_sub(*c2), w), w)),
                            w,
                        ));
                    }
                    if let (VmExpr::Bin(BinOp::Sub, x, c1, _), VmExpr::Const(c2, _)) = (&a, &b)
                        && let VmExpr::Const(c1v, _) = **c1
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Sub,
                            x.clone(),
                            Box::new(VmExpr::Const(mask(c1v.wrapping_add(*c2), w), w)),
                            w,
                        ));
                    }
                    // (x + c1) - (x + c2) -> c1 - c2
                    let (ba, ca) = split_add_const(&a, w);
                    let (bb, cb) = split_add_const(&b, w);
                    if ba == bb {
                        return VmExpr::Const(mask(ca.wrapping_sub(cb), w), w);
                    }
                }
                BinOp::Mul => {
                    if matches!(b, VmExpr::Const(0, _)) || matches!(a, VmExpr::Const(0, _)) {
                        return VmExpr::Const(0, w);
                    }
                    if matches!(b, VmExpr::Const(1, _)) {
                        return a;
                    }
                    if matches!(a, VmExpr::Const(1, _)) {
                        return b;
                    }
                }
                BinOp::Xor => {
                    if matches!(b, VmExpr::Const(0, _)) {
                        return a;
                    }
                    if matches!(a, VmExpr::Const(0, _)) {
                        return b;
                    }
                    if a == b {
                        return VmExpr::Const(0, w);
                    }
                    // a ^ (a ^ b) -> b, (a ^ b) ^ a -> b (Oreans XOR-swap / mutation)
                    if let VmExpr::Bin(BinOp::Xor, x, y, _) = &b {
                        if **x == a {
                            return (**y).clone();
                        }
                        if **y == a {
                            return (**x).clone();
                        }
                    }
                    if let VmExpr::Bin(BinOp::Xor, x, y, _) = &a {
                        if **x == b {
                            return (**y).clone();
                        }
                        if **y == b {
                            return (**x).clone();
                        }
                    }
                    // (x ^ c1) ^ c2 -> x ^ (c1 ^ c2)
                    if let (VmExpr::Bin(BinOp::Xor, x, c1, _), VmExpr::Const(c2, _)) = (&a, &b)
                        && let VmExpr::Const(c1v, _) = **c1
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Xor,
                            x.clone(),
                            Box::new(VmExpr::Const(mask(c1v ^ *c2, w), w)),
                            w,
                        ));
                    }
                    if let VmExpr::Const(m, _) = b
                        && m == mask(u64::MAX, w)
                    {
                        return simplify_expr(VmExpr::Not(Box::new(a), w));
                    }
                    if let (VmExpr::Zext(c1, 1, _), VmExpr::Const(1, _)) = (&a, &b) {
                        return simplify_expr(VmExpr::Zext(
                            Box::new(VmExpr::LNot(c1.clone())),
                            1,
                            w,
                        ));
                    }
                    if let (VmExpr::Zext(c1, 1, _), VmExpr::Zext(c2, 1, _)) = (&a, &b) {
                        return simplify_expr(VmExpr::Zext(
                            Box::new(VmExpr::Bin(BinOp::Xor, c1.clone(), c2.clone(), 1)),
                            1,
                            w,
                        ));
                    }
                }
                BinOp::And => {
                    if matches!(b, VmExpr::Const(0, _)) || matches!(a, VmExpr::Const(0, _)) {
                        return VmExpr::Const(0, w);
                    }
                    if let VmExpr::Const(m, _) = b
                        && m == mask(u64::MAX, w)
                    {
                        return a;
                    }
                    if a == b {
                        return a;
                    }
                    if matches!(&b, VmExpr::Not(nb, _) if **nb == a)
                        || matches!(&a, VmExpr::Not(na, _) if **na == b)
                    {
                        return VmExpr::Const(0, w);
                    }
                    if let (VmExpr::Zext(c1, 1, _), VmExpr::Zext(c2, 1, _)) = (&a, &b) {
                        if let Some(merged) = merge_bool_pair(BinOp::And, c1, c2) {
                            return simplify_expr(VmExpr::Zext(Box::new(merged), 1, w));
                        }
                        return simplify_expr(VmExpr::Zext(
                            Box::new(VmExpr::Bin(BinOp::And, c1.clone(), c2.clone(), 1)),
                            1,
                            w,
                        ));
                    }
                    // Absorption for 4-NAND XOR: a & ~(a & y) -> a & ~y
                    if let VmExpr::Not(inner, _) = &b
                        && let VmExpr::Bin(BinOp::And, ia, ib, _) = &**inner
                    {
                        if **ia == a {
                            return simplify_expr(VmExpr::Bin(
                                BinOp::And,
                                Box::new(a),
                                Box::new(VmExpr::Not(ib.clone(), w)),
                                w,
                            ));
                        }
                        if **ib == a {
                            return simplify_expr(VmExpr::Bin(
                                BinOp::And,
                                Box::new(a),
                                Box::new(VmExpr::Not(ia.clone(), w)),
                                w,
                            ));
                        }
                    }
                    // (x | y) & ~(x & y) -> x ^ y
                    let xor_pair = match (&a, &b) {
                        (VmExpr::Bin(BinOp::Or, x1, y1, _), VmExpr::Not(n, _))
                        | (VmExpr::Not(n, _), VmExpr::Bin(BinOp::Or, x1, y1, _)) => {
                            if let VmExpr::Bin(BinOp::And, x2, y2, _) = &**n
                                && ((x1 == x2 && y1 == y2) || (x1 == y2 && y1 == x2))
                            {
                                Some(((**x1).clone(), (**y1).clone()))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some((x, y)) = xor_pair {
                        return simplify_expr(VmExpr::Bin(BinOp::Xor, Box::new(x), Box::new(y), w));
                    }
                    // (~x | y) & (~y | x) -> ~(x ^ y)
                    if let (
                        VmExpr::Bin(BinOp::Or, la, lb, _),
                        VmExpr::Bin(BinOp::Or, ra, rb, _),
                    ) = (&a, &b)
                        && let Some((x, y)) = match_xor_halves(la, lb, ra, rb)
                    {
                        return simplify_expr(VmExpr::Not(
                            Box::new(VmExpr::Bin(BinOp::Xor, Box::new(y), Box::new(x), w)),
                            w,
                        ));
                    }
                }
                BinOp::Or => {
                    if matches!(b, VmExpr::Const(0, _)) {
                        return a;
                    }
                    if matches!(a, VmExpr::Const(0, _)) {
                        return b;
                    }
                    if a == b {
                        return a;
                    }
                    if matches!(&b, VmExpr::Not(nb, _) if **nb == a)
                        || matches!(&a, VmExpr::Not(na, _) if **na == b)
                    {
                        return VmExpr::Const(mask(u64::MAX, w), w);
                    }
                    if let (VmExpr::Zext(c1, 1, _), VmExpr::Zext(c2, 1, _)) = (&a, &b) {
                        if let Some(merged) = merge_bool_pair(BinOp::Or, c1, c2) {
                            return simplify_expr(VmExpr::Zext(Box::new(merged), 1, w));
                        }
                        return simplify_expr(VmExpr::Zext(
                            Box::new(VmExpr::Bin(BinOp::Or, c1.clone(), c2.clone(), 1)),
                            1,
                            w,
                        ));
                    }
                    // (x & ~y) | (y & ~x) -> x ^ y
                    if let (
                        VmExpr::Bin(BinOp::And, la, lb, _),
                        VmExpr::Bin(BinOp::And, ra, rb, _),
                    ) = (&a, &b)
                        && let Some((x, y)) = match_xor_halves(la, lb, ra, rb)
                    {
                        return simplify_expr(VmExpr::Bin(
                            BinOp::Xor,
                            Box::new(x),
                            Box::new(y),
                            w,
                        ));
                    }
                }
                BinOp::Shl | BinOp::Shr | BinOp::Sar => {
                    if matches!(b, VmExpr::Const(0, _)) {
                        return a;
                    }
                }
                _ => {}
            }
            VmExpr::Bin(op, Box::new(a), Box::new(b), w)
        }
        VmExpr::Cmp(op, a, b, w) => {
            let a = simplify_expr(*a);
            let b = simplify_expr(*b);
            if let (VmExpr::Const(ca, _), VmExpr::Const(cb, _)) = (&a, &b)
                && let Some(r) = eval_const_cmp(op, *ca, *cb, w)
            {
                return VmExpr::Const(r as u64, 1);
            }
            if a == b {
                match op {
                    CmpOp::Eq | CmpOp::Le | CmpOp::Ge | CmpOp::Ule | CmpOp::Uge => {
                        return VmExpr::Const(1, 1);
                    }
                    CmpOp::Ne | CmpOp::Lt | CmpOp::Gt | CmpOp::Ult | CmpOp::Ugt => {
                        return VmExpr::Const(0, 1);
                    }
                    _ => {}
                }
            }
            if matches!(op, CmpOp::Eq | CmpOp::Ne) {
                let (ba, ca) = split_add_const(&a, w);
                let (bb, cb) = split_add_const(&b, w);
                if ba == bb {
                    let eq = ca == cb;
                    return VmExpr::Const(if op == CmpOp::Eq { eq } else { !eq } as u64, 1);
                }
                // `(x & m) == c` is always false (and `!= c` always true) when `c` has bits outside `m`
                if let (VmExpr::Bin(BinOp::And, _, mask_e, _), VmExpr::Const(cv, _)) = (&a, &b)
                    && let VmExpr::Const(mv, _) = **mask_e
                    && (mask(*cv, w) & !mask(mv, w)) != 0
                {
                    return VmExpr::Const((op == CmpOp::Ne) as u64, 1);
                }
                // Canonicalize `(x & 1) == 1` -> `(x & 1) != 0`, `(x & 1) != 1` -> `(x & 1) == 0`
                if let (VmExpr::Bin(BinOp::And, _, mask_e, _), VmExpr::Const(1, _)) = (&a, &b)
                    && matches!(**mask_e, VmExpr::Const(1, _))
                {
                    let new_op = if op == CmpOp::Eq { CmpOp::Ne } else { CmpOp::Eq };
                    return VmExpr::Cmp(new_op, Box::new(a), Box::new(VmExpr::Const(0, w)), w);
                }
            }
            // Fold x86 RFLAGS bit tests (`(flags & MASK) == 0` / `!= 0`) back to comparisons.
            if matches!(op, CmpOp::Eq | CmpOp::Ne) && matches!(b, VmExpr::Const(0, _)) {
                if let Some((cond, a1, a0)) = extract_flags_word_two_valued(&a) {
                    if a1 != 0 && a0 == 0 {
                        return if op == CmpOp::Ne {
                            cond
                        } else {
                            simplify_expr(VmExpr::LNot(Box::new(cond)))
                        };
                    }
                    if a1 == 0 && a0 != 0 {
                        return if op == CmpOp::Eq {
                            cond
                        } else {
                            simplify_expr(VmExpr::LNot(Box::new(cond)))
                        };
                    }
                }
                if let Some(folded) = fold_flags_test(op == CmpOp::Ne, &a) {
                    return folded;
                }
            }
            VmExpr::Cmp(op, Box::new(a), Box::new(b), w)
        }
        VmExpr::Select(c, t, f, w) => {
            let c = simplify_expr(*c);
            let t = simplify_expr(*t);
            let f = simplify_expr(*f);
            if t == f {
                return t;
            }
            if let VmExpr::Const(cv, _) = c {
                return if cv != 0 { t } else { f };
            }
            if let VmExpr::LNot(inner) = c {
                return VmExpr::Select(inner, Box::new(f), Box::new(t), w);
            }
            VmExpr::Select(Box::new(c), Box::new(t), Box::new(f), w)
        }
        VmExpr::Load(a, w) => VmExpr::Load(Box::new(simplify_expr(*a)), w),
        VmExpr::Cast(k, a, f, t) => VmExpr::Cast(k, Box::new(simplify_expr(*a)), f, t),
        VmExpr::FlagsWord(op, a, b, w) => VmExpr::FlagsWord(
            op,
            Box::new(simplify_expr(*a)),
            Box::new(simplify_expr(*b)),
            w,
        ),
        other => other,
    }
}

fn merge_bool_pair(op: BinOp, c1: &VmExpr, c2: &VmExpr) -> Option<VmExpr> {
    let (VmExpr::Cmp(op1, a1, b1, w1), VmExpr::Cmp(op2, a2, b2, w2)) = (c1, c2) else {
        return None;
    };
    if w1 != w2 || a1 != a2 || b1 != b2 {
        return None;
    }
    let merged = match (op, op1, op2) {
        (BinOp::And, CmpOp::Uge, CmpOp::Ne) | (BinOp::And, CmpOp::Ne, CmpOp::Uge) => CmpOp::Ugt,
        (BinOp::And, CmpOp::Ge, CmpOp::Ne) | (BinOp::And, CmpOp::Ne, CmpOp::Ge) => CmpOp::Gt,
        (BinOp::Or, CmpOp::Ult, CmpOp::Eq) | (BinOp::Or, CmpOp::Eq, CmpOp::Ult) => CmpOp::Ule,
        (BinOp::Or, CmpOp::Lt, CmpOp::Eq) | (BinOp::Or, CmpOp::Eq, CmpOp::Lt) => CmpOp::Le,
        _ => return None,
    };
    Some(VmExpr::Cmp(merged, a1.clone(), b1.clone(), *w1))
}

fn match_xor_halves(
    la: &VmExpr,
    lb: &VmExpr,
    ra: &VmExpr,
    rb: &VmExpr,
) -> Option<(VmExpr, VmExpr)> {
    let split_and_not = |p: &VmExpr, q: &VmExpr| -> Option<(VmExpr, VmExpr)> {
        if let VmExpr::Not(nq, _) = q {
            Some((p.clone(), (**nq).clone()))
        } else if let VmExpr::Not(np, _) = p {
            Some((q.clone(), (**np).clone()))
        } else {
            None
        }
    };
    let (x1, y1) = split_and_not(la, lb)?;
    let (x2, y2) = split_and_not(ra, rb)?;
    if x1 == y2 && y1 == x2 {
        Some((x1, y1))
    } else {
        None
    }
}

/// Fold `(FlagsWord(op, a, b, w) & mask) != 0` or `== 0` into a direct `VmExpr::Cmp`.
fn fold_flags_test(non_zero: bool, e: &VmExpr) -> Option<VmExpr> {
    // Also unwrap `(flags >> k) & 1` into `flags & (1 << k)`.
    let (fw, bit_mask) = match e {
        VmExpr::Bin(BinOp::And, lhs, rhs, _) => match (&**lhs, &**rhs) {
            (VmExpr::FlagsWord(op, a, b, w), VmExpr::Const(m, _)) => ((*op, a, b, *w), *m),
            (VmExpr::Trunc(inner, _), VmExpr::Const(m, _))
                if matches!(**inner, VmExpr::FlagsWord(..)) =>
            {
                let VmExpr::FlagsWord(op, a, b, w) = &**inner else {
                    return None;
                };
                ((*op, a, b, *w), *m)
            }
            (VmExpr::Bin(BinOp::Shr, inner, sh, _), VmExpr::Const(1, _)) => {
                if let (VmExpr::FlagsWord(op, a, b, w), VmExpr::Const(k, _)) = (&**inner, &**sh)
                    && *k < 16
                {
                    ((*op, a, b, *w), 1u64 << *k)
                } else {
                    return None;
                }
            }
            _ => return None,
        },
        _ => return None,
    };
    let (fop, a, b, w) = fw;
    match fop {
        FlagOp::Sub => {
            let op = match (bit_mask, non_zero) {
                // CF (bit 0)
                (0x01, true) => CmpOp::Ult,
                (0x01, false) => CmpOp::Uge,
                // ZF (bit 6)
                (0x40, true) => CmpOp::Eq,
                (0x40, false) => CmpOp::Ne,
                // CF | ZF (bits 0 and 6)
                (0x41, true) => CmpOp::Ule,
                (0x41, false) => CmpOp::Ugt,
                // SF (bit 7)
                (0x80, true) => CmpOp::Lt,
                (0x80, false) => CmpOp::Ge,
                _ => return None,
            };
            Some(VmExpr::Cmp(op, a.clone(), b.clone(), w))
        }
        FlagOp::Logic | FlagOp::LogicR | FlagOp::ResultOnly => {
            let zero = Box::new(VmExpr::Const(0, w));
            let op = match (bit_mask, non_zero) {
                (0x40, true) => CmpOp::Eq,
                (0x40, false) => CmpOp::Ne,
                (0x80, true) => CmpOp::Lt,
                (0x80, false) => CmpOp::Ge,
                _ => return None,
            };
            Some(VmExpr::Cmp(op, a.clone(), zero, w))
        }
        FlagOp::FCmp => {
            let op = match (bit_mask, non_zero) {
                (0x01, true) => CmpOp::FLt,
                (0x01, false) => CmpOp::FGe,
                (0x40, true) => CmpOp::Eq,
                (0x40, false) => CmpOp::Ne,
                (0x41, true) => CmpOp::FLe,
                (0x41, false) => CmpOp::FGt,
                (0x44, false) => CmpOp::Eq,
                _ => return None,
            };
            Some(VmExpr::Cmp(op, a.clone(), b.clone(), w))
        }
        _ => None,
    }
}

fn eval_const_bin(op: BinOp, x: u64, y: u64, w: u8) -> Option<u64> {
    let (x, y) = (mask(x, w), mask(y, w));
    let bits = (w as u32 * 8).max(1);
    let cnt = (y & if w == 8 { 63 } else { 31 }) as u32;
    let r = match op {
        BinOp::Add => x.wrapping_add(y),
        BinOp::Sub => x.wrapping_sub(y),
        BinOp::Mul => x.wrapping_mul(y),
        BinOp::And => x & y,
        BinOp::Or => x | y,
        BinOp::Xor => x ^ y,
        BinOp::Shl => if cnt >= bits { 0 } else { x << cnt },
        BinOp::Shr => if cnt >= bits { 0 } else { x >> cnt },
        BinOp::Sar => {
            let sh = 64 - bits.min(64);
            let sx = ((x << sh) as i64) >> sh;
            (sx >> cnt.min(63)) as u64
        }
        BinOp::Rol => {
            let k = cnt % bits;
            if k == 0 { x } else { (x << k) | (x >> (bits - k)) }
        }
        BinOp::Ror => {
            let k = cnt % bits;
            if k == 0 { x } else { (x >> k) | (x << (bits - k)) }
        }
        BinOp::UDiv if y != 0 => x / y,
        BinOp::URem if y != 0 => x % y,
        BinOp::SDiv if y != 0 => {
            let sh = 64 - bits.min(64);
            let sx = ((x << sh) as i64) >> sh;
            let sy = ((y << sh) as i64) >> sh;
            sx.wrapping_div(sy) as u64
        }
        BinOp::SRem if y != 0 => {
            let sh = 64 - bits.min(64);
            let sx = ((x << sh) as i64) >> sh;
            let sy = ((y << sh) as i64) >> sh;
            sx.wrapping_rem(sy) as u64
        }
        _ => return None,
    };
    Some(mask(r, w))
}

fn eval_const_cmp(op: CmpOp, x: u64, y: u64, w: u8) -> Option<bool> {
    let (ux, uy) = (mask(x, w), mask(y, w));
    let bits = (w as u32 * 8).clamp(1, 64);
    let sh = 64 - bits;
    let sx = ((ux << sh) as i64) >> sh;
    let sy = ((uy << sh) as i64) >> sh;
    Some(match op {
        CmpOp::Eq => ux == uy,
        CmpOp::Ne => ux != uy,
        CmpOp::Ult => ux < uy,
        CmpOp::Ule => ux <= uy,
        CmpOp::Ugt => ux > uy,
        CmpOp::Uge => ux >= uy,
        CmpOp::Lt => sx < sy,
        CmpOp::Le => sx <= sy,
        CmpOp::Gt => sx > sy,
        CmpOp::Ge => sx >= sy,
        _ => return None,
    })
}

/// Symbolic shadow state accompanying `emulate::Machine`.
#[derive(Clone, Default)]
struct SymShadow {
    regs: HashMap<u8, VmExpr>,
    temps: HashMap<u32, VmExpr>,
    flags: Option<(FlagOp, VmExpr, VmExpr, u8)>,
    /// Per-byte symbolic memory tags: address -> (expr, total_width, byte_index).
    mem: HashMap<u64, (VmExpr, u8, u8)>,
    /// Materialized subexpression definitions (`materialize_if_deep`) so branch/VIP
    /// condition recovery can expand temporary variables back into `FlagsWord`/`Cmp`.
    temp_defs: HashMap<u32, VmExpr>,
    /// Return addresses pushed by ordinary `call` instructions so subroutine `ret`s
    /// are distinguished from `push handler; ret` VM handler dispatches.
    call_rets: Vec<u64>,
    /// Local caller stack ranges `[lo, hi)` passed by address to external/native calls.
    escaped_stack: Vec<(u64, u64)>,
    /// Most recent 1-byte VM bytecode fetch address from `"binary"`, preserved across forks/rewinds.
    last_bc_read: u64,
    /// Path constraints already assumed true/false on the current branch arm, so
    /// repeated tests of the same condition (e.g. Oreans CV 4.x dual-path encoding)
    /// do not re-fork into infeasible paths.
    path_true: Vec<VmExpr>,
    path_false: Vec<VmExpr>,
}

impl SymShadow {
    fn known_cond(&self, cond: &VmExpr) -> Option<bool> {
        let neg = simplify_expr(VmExpr::LNot(Box::new(cond.clone())));
        if self.path_true.contains(cond) || self.path_false.contains(&neg) {
            return Some(true);
        }
        if self.path_false.contains(cond) || self.path_true.contains(&neg) {
            return Some(false);
        }
        None
    }

    fn record_cond(&mut self, cond: &VmExpr, truth: bool) {
        let list = if truth {
            &mut self.path_true
        } else {
            &mut self.path_false
        };
        if list.len() < 64 && !list.contains(cond) {
            list.push(cond.clone());
        }
    }
    fn is_escaped_stack(&self, addr: u64, w: u8) -> bool {
        let end = addr.saturating_add(w as u64);
        self.escaped_stack
            .iter()
            .any(|&(lo, hi)| addr < hi && end > lo)
    }

    fn mark_escaped_stack(&mut self, lo: u64, hi: u64) {
        if lo < hi && !self.escaped_stack.contains(&(lo, hi)) {
            self.escaped_stack.push((lo, hi));
        }
    }

    fn store_mem(&mut self, addr: u64, val: Option<VmExpr>, w: u8) {
        for i in 0..w {
            self.mem.remove(&addr.wrapping_add(i as u64));
        }
        if let Some(e) = val {
            let sw = if w == 16 { e.width().clamp(1, 8) } else { w };
            let e = coerce_width(e, sw);
            for i in 0..sw {
                self.mem.insert(addr.wrapping_add(i as u64), (e.clone(), sw, i));
            }
        }
    }

    fn load_mem(&self, addr: u64, w: u8) -> Option<VmExpr> {
        if w == 16 {
            return self.load_mem(addr, 8).or_else(|| self.load_mem(addr, 4));
        }
        if let Some(first) = self.mem.get(&addr) {
            let (base_expr, orig_w, idx0) = first;
            let same = (1..w).all(|i| {
                self.mem
                    .get(&addr.wrapping_add(i as u64))
                    .is_some_and(|(e, ow, ix)| *ow == *orig_w && *ix == idx0 + i && e == base_expr)
            });
            if same {
                let mut e = base_expr.clone();
                if *idx0 > 0 {
                    e = simplify_expr(VmExpr::Bin(
                        BinOp::Shr,
                        Box::new(e),
                        Box::new(VmExpr::Const((*idx0 as u64) * 8, *orig_w)),
                        *orig_w,
                    ));
                }
                if w < *orig_w {
                    e = simplify_expr(VmExpr::Trunc(Box::new(e), w));
                }
                return Some(e);
            }
            // Zero-extended read of a narrower symbolic value (e.g. a 32-bit `uint32_t`
            // stored at `[slot..slot+4]` with upper bytes `[slot+4..slot+8]` concrete 0,
            // later popped as an 8-byte `rax`).
            if *idx0 == 0 && *orig_w < w {
                let low_ok = (1..*orig_w).all(|i| {
                    self.mem
                        .get(&addr.wrapping_add(i as u64))
                        .is_some_and(|(e, ow, ix)| *ow == *orig_w && *ix == i && e == base_expr)
                });
                let high_clear = (*orig_w..w)
                    .all(|i| !self.mem.contains_key(&addr.wrapping_add(i as u64)));
                if low_ok && high_clear {
                    return Some(simplify_expr(VmExpr::Zext(
                        Box::new(base_expr.clone()),
                        *orig_w,
                        w,
                    )));
                }
            }
        }
        // 8-byte block copy across two adjacent 4-byte symbolic slots (e.g. `uint32_t pair[2]`).
        if w == 8 {
            let lo4 = self.load_mem(addr, 4);
            let hi4 = self.load_mem(addr.wrapping_add(4), 4);
            let lo_clean = lo4.is_some()
                || (0..4u64).all(|i| !self.mem.contains_key(&addr.wrapping_add(i)));
            let hi_clean = hi4.is_some()
                || (4..8u64).all(|i| !self.mem.contains_key(&addr.wrapping_add(i)));
            if (lo4.is_some() || hi4.is_some()) && lo_clean && hi_clean {
                let lo_e = lo4.unwrap_or(VmExpr::Const(0, 4));
                let hi_e = hi4.unwrap_or(VmExpr::Const(0, 4));
                return Some(simplify_expr(VmExpr::Bin(
                    BinOp::Or,
                    Box::new(VmExpr::Zext(Box::new(lo_e), 4, 8)),
                    Box::new(VmExpr::Bin(
                        BinOp::Shl,
                        Box::new(VmExpr::Zext(Box::new(hi_e), 4, 8)),
                        Box::new(VmExpr::Const(32, 8)),
                        8,
                    )),
                    8,
                )));
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SlotKey {
    Reg(u8),
    Stack(u64, u8),
}

#[derive(Clone)]
struct Ancestor {
    key: (u64, u64, u64, u64),
    arm_t: u64,
    pre_block: usize,
    hdr_block: usize,
    blocks_len_at_hdr: usize,
    snap: VmSnapshot,
    sym: SymShadow,
    pc: u64,
    promoted: BTreeMap<SlotKey, (u32, u8)>,
    rounds: u8,
}

#[derive(Clone)]
struct WorkItem {
    pc: u64,
    block_id: usize,
    snap: VmSnapshot,
    sym: SymShadow,
    ancestors: Vec<Ancestor>,
}

/// Find VM/protector code section VMAs in an unpacked binary (such as an unpacked
/// ELF whose `.vmp0` / `.vmp1` segments were all named `.text` when section headers
/// were reconstructed from `PT_LOAD` segments: every `.text` section after the first).
pub(crate) fn unpacked_vmp_vmas(obj: &Obj) -> Vec<u64> {
    unpacked_vmp_sec_vmas(obj)
}

/// Section names used by commercial VM protectors (VMProtect, Themida,
/// WinLicense, Code Virtualizer).
fn is_vm_section_name(name: &str) -> bool {
    name.starts_with(".vmp")
        || matches!(
            name,
            ".vlizer" | ".rtcod" | ".themida" | ".winlice" | ".oreans"
        )
}

fn unpacked_vmp_sec_vmas(obj: &Obj) -> Vec<u64> {
    let multi_load_elf = obj.is_elf()
        && obj
            .sections
            .iter()
            .filter(|s| s.code && s.name.starts_with("load_"))
            .count()
            >= 2;
    if crate::unpack::note_of(obj).is_none() && !multi_load_elf {
        return Vec::new();
    }
    let code_secs: Vec<u64> = obj
        .sections
        .iter()
        .filter(|s| s.code && s.size > 0 && !is_vm_section_name(&s.name))
        .map(|s| s.vma)
        .collect();
    if code_secs.len() < 2 {
        return Vec::new();
    }
    code_secs[1..].to_vec()
}

/// True when a short conditional branch inside a VM section (`t_pc` / `f_pc`
/// within 512 bytes) is a semantically equivalent diamond: both arms reconverge
/// at the same PC within 48 instructions with identical GPRs and no non-stack
/// memory writes (e.g. Oreans Code Virtualizer 4.x mutated handler diamonds).
fn is_equivalent_vm_diamond(
    m: &mut Machine<'_>,
    lifter: &mut x86::Lifter<'_>,
    bits: u32,
    pc: u64,
    t_pc: u64,
    f_pc: u64,
) -> bool {
    if t_pc.abs_diff(pc) > 512 || f_pc.abs_diff(pc) > 512 {
        return false;
    }
    let snap = m.vm_snapshot();
    let step_arm = |m: &mut Machine<'_>,
                    lifter: &mut x86::Lifter<'_>,
                    start_pc: u64|
     -> Vec<(u64, [u64; 16])> {
        let mut trace = Vec::with_capacity(48);
        let mut cur = start_pc;
        for _ in 0..48 {
            let mut regs = [0u64; 16];
            for (r, slot) in regs.iter_mut().enumerate() {
                *slot = m.vm_reg_u(r as u8);
            }
            trace.push((cur, regs));
            let mut ibytes = [0u8; 15];
            let mut n = 0usize;
            for (i, slot) in ibytes.iter_mut().enumerate() {
                match m.vm_read_uint(cur + i as u64, 1) {
                    Ok(b) => {
                        *slot = b as u8;
                        n += 1;
                    }
                    Err(_) => break,
                }
            }
            if n == 0 {
                break;
            }
            let mut dec = Decoder::with_ip(bits, &ibytes[..n], cur, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid()
                || matches!(
                    ins.mnemonic(),
                    Mnemonic::Call | Mnemonic::Ret | Mnemonic::Syscall | Mnemonic::Int3
                )
            {
                break;
            }
            let next = ins.next_ip();
            let stmts = lifter.lift(&ins);
            let mut next_pc = next;
            let mut ok = true;
            for s in &stmts {
                if let StmtKind::Store(addr_e, _, _) = &s.kind
                    && let Ok(ca) = m.vm_eval_u(addr_e)
                    && m.vm_region(ca) != Some("stack")
                {
                    ok = false;
                    break;
                }
                if matches!(s.kind, StmtKind::IndirectJump(..) | StmtKind::Return(_)) {
                    ok = false;
                    break;
                }
                match m.vm_exec_stmt(s, cur, next, 0) {
                    Ok(np) => next_pc = np,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            cur = next_pc;
        }
        trace
    };

    let trace_t = step_arm(m, lifter, t_pc);
    m.vm_restore(&snap);
    let trace_f = step_arm(m, lifter, f_pc);
    m.vm_restore(&snap);

    for (f_p, f_regs) in &trace_f {
        if let Some((_, t_regs)) = trace_t.iter().find(|(t_p, _)| t_p == f_p) {
            if t_regs == f_regs {
                return true;
            }
            // Same stack pointer: if every differing GPR is overwritten before
            // being read after `merge_pc`, the diamond is dead junk.
            if t_regs[x86::RSP as usize] == f_regs[x86::RSP as usize] {
                let mut diff_mask: u16 = 0;
                for r in 0..16usize {
                    if t_regs[r] != f_regs[r] {
                        diff_mask |= 1u16 << r;
                    }
                }
                if regs_dead_after(m, lifter, bits, *f_p, diff_mask) {
                    return true;
                }
            }
        }
    }
    false
}

/// True if every GPR in `diff_mask` is overwritten before being read along the
/// straight-line (following unconditional jumps) path starting at `start_pc`.
fn regs_dead_after(
    m: &mut Machine<'_>,
    lifter: &mut x86::Lifter<'_>,
    bits: u32,
    start_pc: u64,
    mut diff_mask: u16,
) -> bool {
    let mut cur = start_pc;
    for _ in 0..160 {
        if diff_mask == 0 {
            return true;
        }
        let mut ibytes = [0u8; 15];
        let mut n = 0usize;
        for (i, slot) in ibytes.iter_mut().enumerate() {
            match m.vm_read_uint(cur + i as u64, 1) {
                Ok(b) => {
                    *slot = b as u8;
                    n += 1;
                }
                Err(_) => break,
            }
        }
        if n == 0 {
            return false;
        }
        let mut dec = Decoder::with_ip(bits, &ibytes[..n], cur, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid()
            || matches!(
                ins.mnemonic(),
                Mnemonic::Call | Mnemonic::Ret | Mnemonic::Syscall | Mnemonic::Int3
            )
            || ins.is_jcc_short_or_near()
        {
            return false;
        }
        if ins.mnemonic() == Mnemonic::Jmp {
            if ins.is_jmp_short_or_near() {
                cur = ins.near_branch_target();
                continue;
            }
            return false;
        }
        let stmts = lifter.lift(&ins);
        for s in &stmts {
            let mut reads_diff = false;
            for e in s.exprs() {
                e.walk(&mut |sub| {
                    if let Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) = sub
                        && (*r as usize) < 16
                        && (diff_mask & (1u16 << *r)) != 0
                    {
                        reads_diff = true;
                    }
                });
            }
            if reads_diff {
                return false;
            }
            if let StmtKind::Assign(Loc::Reg(r) | Loc::Web(r, _), _) = &s.kind
                && (*r as usize) < 16
            {
                diff_mask &= !(1u16 << *r);
            }
        }
        cur = ins.next_ip();
    }
    diff_mask == 0
}

struct HandlerMergeCtx<'a, 'b> {
    obj: &'a Obj<'a>,
    ctx: &'a Ctx<'a>,
    extra_vmp: &'a [u64],
    scratch_range: &'a std::ops::Range<u64>,
    entry_sp: u64,
    bits: u32,
    ptr_w: u8,
    pe: bool,
    lifter: &'b mut x86::Lifter<'a>,
}

struct HandlerArmResult {
    dispatch_pc: u64,
    snap: VmSnapshot,
    sym: SymShadow,
    written: BTreeMap<u64, u8>,
    steps: u64,
}

/// Step one arm of a symbolic branch inside a VM section, stopping either at
/// `stop_at_pc` (if `Some`), or at the first PC in `stop_set` (if non-empty),
/// or at the next VM handler dispatch (`IndirectJump` / non-call `Return`).
/// When `record_pcs` is `Some`, records every visited PC (for fast first-merge
/// discovery without cloning snapshots).
fn step_vm_handler_arm(
    hc: &mut HandlerMergeCtx<'_, '_>,
    m: &mut Machine<'_>,
    mut sym: SymShadow,
    start_pc: u64,
    stop_set: Option<&HashSet<u64>>,
    mut record_pcs: Option<&mut Vec<u64>>,
    depth: u8,
) -> Option<HandlerArmResult> {
    const MAX_MERGE_STEPS: usize = 48;
    let mut pc = start_pc;
    let mut written: BTreeMap<u64, u8> = BTreeMap::new();
    let mut dummy_stmts: Vec<VmStmt> = Vec::new();
    let mut dummy_var: u32 = 0x7000_0000;
    let mut dummy_alloc = |_: u8| -> u32 {
        let v = dummy_var;
        dummy_var += 1;
        v
    };
    let mut dummy_bc = sym.last_bc_read;
    let mut dummy_float = false;
    let mut dummy_strs: Vec<String> = Vec::new();
    let mut steps = 0u64;

    for _ in 0..MAX_MERGE_STEPS {
        if let Some(pcs) = record_pcs.as_deref_mut() {
            pcs.push(pc);
        }
        if let Some(ss) = stop_set
            && ss.contains(&pc)
        {
            sym.last_bc_read = dummy_bc;
            return Some(HandlerArmResult {
                dispatch_pc: pc,
                snap: m.vm_snapshot(),
                sym,
                written,
                steps,
            });
        }
        if !addr_in_vmp_sec(hc.obj, hc.extra_vmp, pc) || m.vm_thunk_name(pc).is_some() {
            return None;
        }
        let mut ibytes = [0u8; 15];
        let mut n = 0usize;
        for (i, slot) in ibytes.iter_mut().enumerate() {
            match m.vm_read_uint(pc + i as u64, 1) {
                Ok(b) => {
                    *slot = b as u8;
                    n += 1;
                }
                Err(_) => break,
            }
        }
        if n == 0 {
            return None;
        }
        let mut dec = Decoder::with_ip(hc.bits, &ibytes[..n], pc, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid()
            || matches!(ins.mnemonic(), Mnemonic::Syscall | Mnemonic::Int3)
        {
            return None;
        }
        let next = ins.next_ip();
        let ret_imm = if ins.mnemonic() == Mnemonic::Ret
            && ins.op_count() == 1
            && ins.op0_kind() == OpKind::Immediate16
        {
            ins.immediate16() as u64
        } else {
            0
        };
        let stmts = hc.lifter.lift(&ins);
        steps += 1;
        let mut next_pc = next;

        for s in &stmts {
            match &s.kind {
                StmtKind::Assign(loc, expr) => {
                    let prev_len = dummy_stmts.len();
                    let se = {
                        let mut env = EvalEnv {
                            ctx: hc.ctx,
                            scratch_range: hc.scratch_range,
                            entry_sp: hc.entry_sp,
                            ptr_w: hc.ptr_w,
                            pe: hc.pe,
                            last_bc_read: &mut dummy_bc,
                            saw_float_op: &mut dummy_float,
                            decrypted_strings: &mut dummy_strs,
                        };
                        eval_sym_expr(expr, m, &sym, &mut env, &mut dummy_stmts, &mut dummy_alloc)
                    };
                    if dummy_stmts.len() != prev_len {
                        return None;
                    }
                    if matches!(loc, Loc::Flags) {
                        let mut env = EvalEnv {
                            ctx: hc.ctx,
                            scratch_range: hc.scratch_range,
                            entry_sp: hc.entry_sp,
                            ptr_w: hc.ptr_w,
                            pe: hc.pe,
                            last_bc_read: &mut dummy_bc,
                            saw_float_op: &mut dummy_float,
                            decrypted_strings: &mut dummy_strs,
                        };
                        sym.flags = eval_sym_flags(
                            expr,
                            m,
                            &sym,
                            &mut env,
                            &mut dummy_stmts,
                            &mut dummy_alloc,
                        );
                        if dummy_stmts.len() != prev_len {
                            return None;
                        }
                    } else if let Some((nonzero_shift, sw)) = shift_call_info(expr, m)
                        && nonzero_shift
                    {
                        sym.flags = se.as_ref().map(|e| {
                            let ce = simplify_expr(coerce_width(e.clone(), sw));
                            (FlagOp::ResultOnly, ce, VmExpr::Const(0, sw), sw)
                        });
                    }
                    m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    match loc {
                        Loc::Flags => {}
                        Loc::Reg(r) | Loc::Web(r, _) => {
                            if let Some(e) = se {
                                sym.regs.insert(*r, e);
                            } else {
                                sym.regs.remove(r);
                            }
                        }
                        Loc::Temp(t) => {
                            if let Some(e) = se {
                                sym.temps.insert(*t, e);
                            } else {
                                sym.temps.remove(t);
                            }
                        }
                        Loc::Stack(..) => {}
                    }
                }
                StmtKind::Store(addr_e, val_e, w) => {
                    let conc_addr = m.vm_eval_u(addr_e).ok()?;
                    let conc_addr = if hc.bits == 32 {
                        mask(conc_addr, 4)
                    } else {
                        conc_addr
                    };
                    let prev_len = dummy_stmts.len();
                    let sym_addr = {
                        let mut env = EvalEnv {
                            ctx: hc.ctx,
                            scratch_range: hc.scratch_range,
                            entry_sp: hc.entry_sp,
                            ptr_w: hc.ptr_w,
                            pe: hc.pe,
                            last_bc_read: &mut dummy_bc,
                            saw_float_op: &mut dummy_float,
                            decrypted_strings: &mut dummy_strs,
                        };
                        eval_sym_expr(
                            addr_e,
                            m,
                            &sym,
                            &mut env,
                            &mut dummy_stmts,
                            &mut dummy_alloc,
                        )
                    };
                    let sym_val = {
                        let mut env = EvalEnv {
                            ctx: hc.ctx,
                            scratch_range: hc.scratch_range,
                            entry_sp: hc.entry_sp,
                            ptr_w: hc.ptr_w,
                            pe: hc.pe,
                            last_bc_read: &mut dummy_bc,
                            saw_float_op: &mut dummy_float,
                            decrypted_strings: &mut dummy_strs,
                        };
                        eval_sym_expr(
                            val_e,
                            m,
                            &sym,
                            &mut env,
                            &mut dummy_stmts,
                            &mut dummy_alloc,
                        )
                    };
                    if dummy_stmts.len() != prev_len {
                        return None;
                    }
                    let is_prog_ptr = sym_addr.is_some()
                        && (hc.scratch_range.contains(&conc_addr)
                            || !matches!(m.vm_region(conc_addr), Some("stack") | Some("binary")));
                    if is_prog_ptr || sym.is_escaped_stack(conc_addr, *w) {
                        return None;
                    }
                    if m.vm_region(conc_addr).is_some() {
                        m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    }
                    if m.vm_region(conc_addr) != Some("stack") {
                        written
                            .entry(conc_addr)
                            .and_modify(|ew| *ew = (*ew).max(*w))
                            .or_insert(*w);
                    }
                    sym.store_mem(conc_addr, sym_val, *w);
                }
                StmtKind::Call {
                    callee: Callee::Named(n),
                    ..
                } if n == "__writeeflags" => {
                    let sp = m.vm_sp();
                    let popped_sym = sym.load_mem(sp, hc.ptr_w);
                    m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    sym.flags = popped_sym.and_then(unwrap_flags_word);
                }
                StmtKind::Call {
                    callee: Callee::Named(n),
                    ret,
                    args,
                    ..
                } if matches!(
                    n.as_str(),
                    "__atomic_exchange_n" | "__atomic_fetch_add" | "__sync_val_compare_and_swap"
                ) && args.len() == 3 =>
                {
                    let conc_a = m.vm_eval_u(&args[0]).ok()?;
                    let w = args[1].width().clamp(1, hc.ptr_w);
                    let old_sym = sym.load_mem(conc_a, w);
                    m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    if m.vm_region(conc_a) != Some("stack") {
                        written
                            .entry(conc_a)
                            .and_modify(|ew| *ew = (*ew).max(w))
                            .or_insert(w);
                    }
                    sym.store_mem(conc_a, None, w);
                    if let Some(Loc::Reg(r) | Loc::Web(r, _)) = ret {
                        if let Some(e) = old_sym {
                            sym.regs.insert(*r, coerce_width(e, hc.ptr_w));
                        } else {
                            sym.regs.remove(r);
                        }
                    }
                }
                StmtKind::Branch(cond_e, t_pc, f_pc) => {
                    let prev_len = dummy_stmts.len();
                    let sym_cond = {
                        let mut env = EvalEnv {
                            ctx: hc.ctx,
                            scratch_range: hc.scratch_range,
                            entry_sp: hc.entry_sp,
                            ptr_w: hc.ptr_w,
                            pe: hc.pe,
                            last_bc_read: &mut dummy_bc,
                            saw_float_op: &mut dummy_float,
                            decrypted_strings: &mut dummy_strs,
                        };
                        eval_sym_expr(
                            cond_e,
                            m,
                            &sym,
                            &mut env,
                            &mut dummy_stmts,
                            &mut dummy_alloc,
                        )
                    }
                    .map(simplify_expr);
                    if dummy_stmts.len() != prev_len {
                        return None;
                    }
                    if let Some(ref sc) = sym_cond {
                        if let Some(known) = sym.known_cond(sc) {
                            next_pc = if known { *t_pc } else { *f_pc };
                        } else if matches!(sc, VmExpr::Const(..))
                            || is_vm_internal_addr_cmp(hc.obj, hc.extra_vmp, sc)
                            || is_equivalent_vm_diamond(m, hc.lifter, hc.bits, pc, *t_pc, *f_pc)
                        {
                            next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        } else if depth < 1 {
                            let conc_next = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                            let (merged_pc, merged_sym, extra_steps) = try_merge_vm_handler_branch(
                                hc,
                                m,
                                &sym,
                                sc,
                                *t_pc,
                                *f_pc,
                                conc_next,
                                depth + 1,
                            )?;
                            sym = merged_sym;
                            dummy_bc = sym.last_bc_read;
                            steps += extra_steps;
                            next_pc = merged_pc;
                        } else {
                            return None;
                        }
                    } else {
                        next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    }
                }
                StmtKind::IndirectJump(..) => {
                    next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    if addr_in_vmp_sec(hc.obj, hc.extra_vmp, next_pc) {
                        if let Some(pcs) = record_pcs.as_deref_mut() {
                            pcs.push(next_pc);
                        }
                        sym.last_bc_read = dummy_bc;
                        return Some(HandlerArmResult {
                            dispatch_pc: next_pc,
                            snap: m.vm_snapshot(),
                            sym,
                            written,
                            steps,
                        });
                    }
                    return None;
                }
                StmtKind::Return(_) => {
                    next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    if let Some(pos) = sym.call_rets.iter().rposition(|&ra| ra == next_pc) {
                        sym.call_rets.truncate(pos);
                    } else if addr_in_vmp_sec(hc.obj, hc.extra_vmp, next_pc) {
                        if let Some(pcs) = record_pcs.as_deref_mut() {
                            pcs.push(next_pc);
                        }
                        sym.last_bc_read = dummy_bc;
                        return Some(HandlerArmResult {
                            dispatch_pc: next_pc,
                            snap: m.vm_snapshot(),
                            sym,
                            written,
                            steps,
                        });
                    } else {
                        return None;
                    }
                }
                _ => {
                    next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                }
            }
        }
        if ins.mnemonic() == Mnemonic::Call {
            sym.store_mem(m.vm_sp(), None, hc.ptr_w);
            sym.call_rets.push(next);
            if sym.call_rets.len() > 64 {
                sym.call_rets.remove(0);
            }
        }
        pc = next_pc;
    }
    None
}

/// Try to merge both arms of a symbolic branch inside a VM section at the next
/// VM handler dispatch boundary. Returns `Some((dispatch_pc, merged_sym, steps))`
/// with `m` updated to the concrete arm's post-handler state if both arms reach
/// the same next handler with matching `RSP` and VM control pointers (`VIP`).
#[allow(clippy::too_many_arguments)]
fn try_merge_vm_handler_branch(
    hc: &mut HandlerMergeCtx<'_, '_>,
    m: &mut Machine<'_>,
    sym: &SymShadow,
    sc: &VmExpr,
    t_pc: u64,
    f_pc: u64,
    conc_next_pc: u64,
    depth: u8,
) -> Option<(u64, SymShadow, u64)> {
    if t_pc.abs_diff(f_pc) > 512 {
        return None;
    }
    let snap0 = m.vm_snapshot();

    // Pass 1: discover PCs reached by arm T within 48 instructions (no intermediate snapshots).
    let mut t_pcs: Vec<u64> = Vec::with_capacity(48);
    let mut sym_t_in = sym.clone();
    sym_t_in.record_cond(sc, true);
    let _ = step_vm_handler_arm(hc, m, sym_t_in, t_pc, None, Some(&mut t_pcs), depth);
    if t_pcs.is_empty() {
        m.vm_restore(&snap0);
        return None;
    }
    let t_set: HashSet<u64> = t_pcs.into_iter().collect();

    // Pass 2: step arm F until it hits the first PC also visited by arm T (`merge_pc`).
    m.vm_restore(&snap0);
    let mut sym_f_in = sym.clone();
    sym_f_in.record_cond(sc, false);
    let Some(arm_f) = step_vm_handler_arm(hc, m, sym_f_in, f_pc, Some(&t_set), None, depth) else {
        m.vm_restore(&snap0);
        return None;
    };
    let merge_pc = arm_f.dispatch_pc;
    if !t_set.contains(&merge_pc) {
        m.vm_restore(&snap0);
        return None;
    }

    // Pass 3: step arm T up to `merge_pc`.
    m.vm_restore(&snap0);
    let mut merge_set = HashSet::new();
    merge_set.insert(merge_pc);
    let mut sym_t_in2 = sym.clone();
    sym_t_in2.record_cond(sc, true);
    let Some(arm_t) = step_vm_handler_arm(hc, m, sym_t_in2, t_pc, Some(&merge_set), None, depth)
    else {
        m.vm_restore(&snap0);
        return None;
    };

    if arm_t.dispatch_pc != arm_f.dispatch_pc {
        m.vm_restore(&snap0);
        return None;
    }

    // Collect concrete GPRs and non-stack written values from both arms.
    let mut all_written: BTreeMap<u64, u8> = arm_t.written.clone();
    for (&addr, &w) in &arm_f.written {
        all_written
            .entry(addr)
            .and_modify(|ew| *ew = (*ew).max(w))
            .or_insert(w);
    }

    m.vm_restore(&arm_t.snap);
    let sp_t = m.vm_sp();
    let mut regs_t = [0u64; 16];
    for (r, slot) in regs_t.iter_mut().enumerate() {
        *slot = mask(m.vm_reg_u(r as u8), hc.ptr_w);
    }
    let mut mem_t: Vec<(u64, u8, u64)> = Vec::with_capacity(all_written.len());
    for (&addr, &w) in &all_written {
        mem_t.push((addr, w, mask(m.vm_read_uint(addr, w).unwrap_or(0), w)));
    }

    m.vm_restore(&arm_f.snap);
    let sp_f = m.vm_sp();
    if sp_t != sp_f {
        m.vm_restore(&snap0);
        return None;
    }
    let mut regs_f = [0u64; 16];
    for (r, slot) in regs_f.iter_mut().enumerate() {
        *slot = mask(m.vm_reg_u(r as u8), hc.ptr_w);
    }
    let mut mem_f: Vec<(u64, u8, u64)> = Vec::with_capacity(all_written.len());
    for (&addr, &w) in &all_written {
        mem_f.push((addr, w, mask(m.vm_read_uint(addr, w).unwrap_or(0), w)));
    }

    // Abort if any differing GPR or VM_CONTEXT slot holds a VM-section address
    // (such as `VIP` — meaning the two arms took different user bytecode paths).
    for r in 0..16usize {
        if regs_t[r] != regs_f[r]
            && (addr_in_vmp_sec(hc.obj, hc.extra_vmp, regs_t[r])
                || addr_in_vmp_sec(hc.obj, hc.extra_vmp, regs_f[r]))
        {
            m.vm_restore(&snap0);
            return None;
        }
    }
    for (i, &(_, w, ct)) in mem_t.iter().enumerate() {
        let cf = mem_f[i].2;
        if w == hc.ptr_w
            && ct != cf
            && (addr_in_vmp_sec(hc.obj, hc.extra_vmp, ct)
                || addr_in_vmp_sec(hc.obj, hc.extra_vmp, cf))
        {
            m.vm_restore(&snap0);
            return None;
        }
    }

    // Restore the concrete arm that matches `conc_next_pc` and merge symbolic state.
    let take_t = conc_next_pc == t_pc;
    m.vm_restore(if take_t { &arm_t.snap } else { &arm_f.snap });
    let mut merged = if take_t {
        arm_t.sym.clone()
    } else {
        arm_f.sym.clone()
    };
    // After the reconverging diamond, neither `sc` nor `!sc` is assumed anymore.
    merged.path_true = sym.path_true.clone();
    merged.path_false = sym.path_false.clone();

    for r in 0..16usize {
        let rb = r as u8;
        let st = arm_t.sym.regs.get(&rb);
        let sf = arm_f.sym.regs.get(&rb);
        if st != sf || regs_t[r] != regs_f[r] {
            let et = st
                .cloned()
                .unwrap_or_else(|| VmExpr::Const(regs_t[r], hc.ptr_w));
            let ef = sf
                .cloned()
                .unwrap_or_else(|| VmExpr::Const(regs_f[r], hc.ptr_w));
            let sel = simplify_expr(VmExpr::Select(
                Box::new(sc.clone()),
                Box::new(coerce_width(et, hc.ptr_w)),
                Box::new(coerce_width(ef, hc.ptr_w)),
                hc.ptr_w,
            ));
            if matches!(sel, VmExpr::Const(..)) {
                merged.regs.remove(&rb);
            } else {
                merged.regs.insert(rb, sel);
            }
        }
    }
    for (i, &(addr, w, ct)) in mem_t.iter().enumerate() {
        let cf = mem_f[i].2;
        let st = arm_t.sym.load_mem(addr, w);
        let sf = arm_f.sym.load_mem(addr, w);
        if st != sf || ct != cf {
            let et = st.unwrap_or(VmExpr::Const(ct, w));
            let ef = sf.unwrap_or(VmExpr::Const(cf, w));
            let sel = simplify_expr(VmExpr::Select(
                Box::new(sc.clone()),
                Box::new(coerce_width(et, w)),
                Box::new(coerce_width(ef, w)),
                w,
            ));
            if matches!(sel, VmExpr::Const(..)) {
                merged.store_mem(addr, None, w);
            } else {
                merged.store_mem(addr, Some(sel), w);
            }
        }
    }

    Some((arm_t.dispatch_pc, merged, arm_t.steps + arm_f.steps))
}

fn addr_in_vmp_sec(obj: &Obj, extra_vmp_vmas: &[u64], a: u64) -> bool {
    obj.sections.iter().any(|s| {
        (is_vm_section_name(&s.name) || extra_vmp_vmas.contains(&s.vma)) && s.contains(a)
    })
}

/// True when a branch condition inside a VM section compares against a constant
/// address inside the VM section itself (e.g. Oreans `VM_CONTEXT` sentinel /
/// lock-owner checks). Those are interpreter-internal checks, not user branches.
fn is_vm_internal_addr_cmp(obj: &Obj, extra_vmp: &[u64], e: &VmExpr) -> bool {
    match e {
        VmExpr::Cmp(CmpOp::Eq | CmpOp::Ne, a, b, _) => {
            matches!(&**a, VmExpr::Const(c, _) if addr_in_vmp_sec(obj, extra_vmp, *c))
                || matches!(&**b, VmExpr::Const(c, _) if addr_in_vmp_sec(obj, extra_vmp, *c))
        }
        VmExpr::LNot(inner) => is_vm_internal_addr_cmp(obj, extra_vmp, inner),
        _ => false,
    }
}

fn read_obj_ptr(obj: &Obj, slot: u64) -> Option<u64> {
    let w = if obj.bits64 { 8usize } else { 4usize };
    if let Some(sec) = obj.sections.iter().find(|s| {
        s.contents && slot >= s.vma && slot.saturating_add(w as u64) <= s.vma + s.data.len() as u64
    }) {
        let off = (slot - sec.vma) as usize;
        let mut buf = [0u8; 8];
        buf[..w].copy_from_slice(&sec.data[off..off + w]);
        let v = u64::from_le_bytes(buf);
        if v != 0 {
            return Some(v);
        }
    }
    crate::symbols::got_info(obj)
        .plt_names
        .get(&slot)
        .and_then(|n| n.strip_prefix("*ABS*+0x"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .filter(|&v| v != 0)
}

/// Quick byte-level check before full x86 CFG lifting: is `start` outside `.vmp*`
/// and jumping/calling directly (or through a short `.text`/PLT trampoline) into
/// `.vmp*` or a `dispatcher_like` VMENTER stub within its first 8 instructions?
pub(crate) fn starts_with_vmp_entry(obj: &Obj, start: u64) -> bool {
    if crate::switches::on("KIRE_VM_OFF") || !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return false;
    }
    if obj.file.as_ref().is_some_and(|f| object::Object::entry(f) == start)
        && crate::unpack::note_of(obj).is_none()
    {
        return false;
    }
    let extra_vmp = unpacked_vmp_sec_vmas(obj);
    if addr_in_vmp_sec(obj, &extra_vmp, start) {
        return false;
    }
    let bits = if obj.bits64 { 64 } else { 32 };
    let mut cur = start;
    for _ in 0..4 {
        let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.code && cur >= s.vma && cur < s.vma + s.data.len() as u64)
        else {
            return false;
        };
        let off = (cur - sec.vma) as usize;
        let slice = &sec.data[off..sec.data.len().min(off + 128)];
        let mut dec = Decoder::with_ip(bits, slice, cur, DecoderOptions::NONE);
        let mut hopped = false;
        let mut saw_arg_setup = false;
        let mut saw_non_vmenter_setup = false;
        for _ in 0..16 {
            if !dec.can_decode() {
                break;
            }
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            if ins.mnemonic() == Mnemonic::Jmp && ins.is_jmp_short_or_near() {
                let t = ins.near_branch_target();
                if !saw_arg_setup && (addr_in_vmp_sec(obj, &extra_vmp, t) || dispatcher_like(obj, t))
                {
                    return true;
                }
                cur = t;
                hopped = true;
                break;
            }
            if ins.mnemonic() == Mnemonic::Call
                && matches!(
                    ins.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
            {
                let t = ins.near_branch_target();
                if !saw_non_vmenter_setup
                    && (addr_in_vmp_sec(obj, &extra_vmp, t) || dispatcher_like(obj, t))
                {
                    return true;
                }
                break;
            }
            if ins.mnemonic() == Mnemonic::Jmp
                && ins.op0_kind() == OpKind::Memory
                && ins.is_ip_rel_memory_operand()
                && let Some(t) = read_obj_ptr(obj, ins.ip_rel_memory_address())
            {
                if !saw_arg_setup && (addr_in_vmp_sec(obj, &extra_vmp, t) || dispatcher_like(obj, t))
                {
                    return true;
                }
                cur = t;
                hopped = true;
                break;
            }
            if matches!(ins.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp) || ins.is_jcc_short_or_near()
            {
                break;
            }
            if matches!(ins.mnemonic(), Mnemonic::Lea | Mnemonic::Mov)
                && ins.op0_kind() == OpKind::Register
                && matches!(
                    ins.op0_register(),
                    iced_x86::Register::RCX
                        | iced_x86::Register::ECX
                        | iced_x86::Register::RDX
                        | iced_x86::Register::EDX
                        | iced_x86::Register::RDI
                        | iced_x86::Register::EDI
                        | iced_x86::Register::RSI
                        | iced_x86::Register::ESI
                        | iced_x86::Register::R8
                        | iced_x86::Register::R8D
                        | iced_x86::Register::R9
                        | iced_x86::Register::R9D
                )
            {
                saw_arg_setup = true;
            }
            if !matches!(
                ins.mnemonic(),
                Mnemonic::Endbr64
                    | Mnemonic::Endbr32
                    | Mnemonic::Nop
                    | Mnemonic::Push
                    | Mnemonic::Pushfq
                    | Mnemonic::Pushfd
            ) {
                saw_non_vmenter_setup = true;
            }
        }
        if !hopped {
            break;
        }
    }
    false
}

/// Detect whether a function lifted natively looks like a VM-protected entry
/// (jumps into a `.vmp*` section or enters a context-saving indirect-jump dispatcher).
pub(crate) fn is_vm_candidate(
    obj: &Obj,
    start: u64,
    blocks: &[Block],
) -> bool {
    if crate::switches::on("KIRE_VM_OFF") || IN_VM_LIFT.with(|c| c.get()) {
        return false;
    }
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return false;
    }
    // Never devirtualize the raw packed binary's outer unpacker entry point.
    if obj.file.as_ref().is_some_and(|f| object::Object::entry(f) == start)
        && crate::unpack::note_of(obj).is_none()
    {
        return false;
    }
    let extra_vmp = unpacked_vmp_sec_vmas(obj);
    let in_vmp_sec = |a: u64| addr_in_vmp_sec(obj, &extra_vmp, a);
    if in_vmp_sec(start) || blocks.is_empty() {
        return false;
    }
    if starts_with_vmp_entry(obj, start) {
        return true;
    }
    // Check if the entry block at `start` (outside `.vmp*`) transitions into `.vmp*`
    // within 32 pre-VMP statements (even if `.vmp*` subsequently merged many statements).
    let pre_vmp_stmts = blocks[0]
        .stmts
        .iter()
        .take_while(|s| !s.addrs.iter().any(|&a| in_vmp_sec(a)))
        .count();
    if pre_vmp_stmts <= 32
        && (pre_vmp_stmts < blocks[0].stmts.len()
            || blocks[0].stmts.iter().take(32).any(|s| match &s.kind {
                StmtKind::Jump(t) => in_vmp_sec(*t),
                StmtKind::Branch(_, t, f) => in_vmp_sec(*t) || in_vmp_sec(*f),
                _ => false,
            }))
    {
        return true;
    }
    let has_vmp_secs =
        !extra_vmp.is_empty() || obj.sections.iter().any(|s| is_vm_section_name(&s.name));
    let total_stmts: usize = blocks.iter().map(|b| b.stmts.len()).sum();
    if blocks.len() > 16 || total_stmts > 256 {
        return false;
    }
    // Without `.vmp*` sections, only a tiny non-returning entry stub (<= 2 blocks,
    // <= 32 statements, no native `Return`) can be a custom-section VM entry stub.
    let has_native_return = blocks
        .iter()
        .any(|b| b.stmts.iter().any(|s| matches!(s.kind, StmtKind::Return(_))));
    if !has_vmp_secs && (blocks.len() > 2 || total_stmts > 32 || has_native_return) {
        return false;
    }
    let mut const_regs: HashMap<u8, u64> = HashMap::new();
    for b in blocks {
        const_regs.clear();
        let mut saw_arg_reg_def = false;
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Assign(Loc::Reg(r), Expr::Const(v, _)) => {
                    if matches!(*r, x86::RCX | x86::RDI) {
                        saw_arg_reg_def = true;
                    }
                    const_regs.insert(*r, *v);
                }
                StmtKind::Assign(Loc::Reg(r), _) => {
                    if matches!(*r, x86::RCX | x86::RDI) {
                        saw_arg_reg_def = true;
                    }
                    const_regs.remove(r);
                }
                StmtKind::Jump(t) if in_vmp_sec(*t) => return true,
                StmtKind::Jump(t)
                    if blocks.len() <= 2
                        && total_stmts <= 32
                        && !has_native_return
                        && dispatcher_like(obj, *t) =>
                {
                    return true;
                }
                StmtKind::Call { callee, .. } => {
                    let target = match callee {
                        Callee::Addr(t) => Some(*t),
                        Callee::Ptr(Expr::Loc(Loc::Reg(r))) => const_regs.get(r).copied(),
                        Callee::Ptr(Expr::Const(t, _)) => Some(*t),
                        _ => None,
                    };
                    let call_is_block_end = si + 1 == b.stmts.len();
                    if let Some(t) = target
                        && call_is_block_end
                        && !saw_arg_reg_def
                        && blocks.len() <= 2
                        && total_stmts <= 32
                        && !has_native_return
                        && (in_vmp_sec(t) || dispatcher_like(obj, t))
                    {
                        return true;
                    }
                }
                StmtKind::IndirectJump(target_e, targets)
                    if targets.is_empty()
                        && blocks.len() <= 2
                        && total_stmts <= 32
                        && !has_native_return =>
                {
                    if let Expr::Loc(Loc::Reg(r)) = target_e
                        && let Some(&t) = const_regs.get(r)
                        && (in_vmp_sec(t) || dispatcher_like(obj, t))
                    {
                        return true;
                    }
                    let saved_flags = blocks.iter().flat_map(|x| &x.stmts).any(|st| {
                        matches!(
                            &st.kind,
                            StmtKind::Store(_, Expr::Call(c, _), _)
                                if matches!(&**c, Callee::Named(n) if n == "__readeflags")
                        )
                    });
                    let reg_stores = blocks
                        .iter()
                        .flat_map(|x| &x.stmts)
                        .filter(|st| matches!(&st.kind, StmtKind::Store(_, Expr::Loc(Loc::Reg(_)), _)))
                        .count();
                    if saved_flags && reg_stores >= 6 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// Check if target address `at` saves flags (`pushf`/`pushfd`/`pushfq`) and at least 6
/// registers (possibly across chained unconditional `jmp` fragments, as in VMProtect 3.x)
/// and leads directly into an indirect jump (`jmp reg` or `push reg; ret`) without
/// crossing `ret`, `int3`, conditional branches, or ordinary subroutine calls.
fn dispatcher_like(obj: &Obj, mut at: u64) -> bool {
    let bits = if obj.bits64 { 64 } else { 32 };
    let mut pushes = 0usize;
    let mut pushf = false;
    let mut last_push_reg = false;
    let mut hops = 0usize;
    let mut steps = 0usize;

    'hop: while hops < 32 && steps < 96 {
        let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.code && at >= s.vma && at < s.vma + s.data.len() as u64)
        else {
            return false;
        };
        let off = (at - sec.vma) as usize;
        let slice = &sec.data[off..sec.data.len().min(off + 192)];
        if slice.is_empty() {
            return false;
        }
        let mut dec = Decoder::with_ip(bits, slice, at, DecoderOptions::NONE);
        while steps < 96 && dec.can_decode() {
            let ins = dec.decode();
            if ins.is_invalid() {
                return false;
            }
            steps += 1;
            match ins.mnemonic() {
                Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => {
                    pushf = true;
                    last_push_reg = false;
                }
                Mnemonic::Pusha | Mnemonic::Pushad => {
                    pushes += 8;
                    last_push_reg = false;
                }
                Mnemonic::Push => {
                    pushes += 1;
                    last_push_reg = ins.op0_kind() == OpKind::Register;
                }
                Mnemonic::Jmp if ins.op0_kind() == OpKind::Register => {
                    return pushf && pushes >= 6;
                }
                Mnemonic::Ret => {
                    return last_push_reg && pushf && pushes >= 6;
                }
                Mnemonic::Jmp if ins.is_jmp_short_or_near() => {
                    at = ins.near_branch_target();
                    hops += 1;
                    continue 'hop;
                }
                Mnemonic::Call => {
                    let is_pic_next = matches!(
                        ins.op0_kind(),
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                    ) && ins.near_branch_target() == ins.next_ip();
                    if !is_pic_next {
                        return false;
                    }
                    last_push_reg = false;
                }
                Mnemonic::Int3 | Mnemonic::Int | Mnemonic::Ud2 | Mnemonic::Hlt => {
                    return false;
                }
                _ if ins.is_jcc_short_or_near() => {
                    return false;
                }
                _ => {
                    last_push_reg = false;
                }
            }
        }
        break;
    }
    false
}

/// Trace a VM-protected function at `start` into a `VmFunc`, simplify it,
/// and lower it into Kire `ir::Block`s.
pub(crate) fn try_lift_vm(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    bits: u32,
    conv: Conv,
) -> Option<(Vec<Block>, String)> {
    if crate::switches::on("KIRE_VM_OFF") || IN_VM_LIFT.with(|c| c.get()) {
        return None;
    }
    IN_VM_LIFT.with(|c| c.set(true));
    let res = trace_vm_func(obj, ctx, start, bits, conv);
    IN_VM_LIFT.with(|c| c.set(false));
    let mut vf = res?;
    simplify_vm_func(&mut vf);
    let str_note = if vf.decrypted_strings.is_empty() {
        String::new()
    } else {
        let quoted: Vec<String> = vf
            .decrypted_strings
            .iter()
            .map(|s| format!("\"{}\"", escape_c_str(s)))
            .collect();
        format!("; decrypted strings: {}", quoted.join(", "))
    };
    let note = format!(
        "devirtualized via VM IR ({} VM block{}, {} machine instructions traced){str_note}",
        vf.blocks.len(),
        if vf.blocks.len() == 1 { "" } else { "s" },
        vf.steps
    );
    let blocks = lower_vm_func(&vf);
    if blocks.is_empty() {
        return None;
    }
    Some((blocks, note))
}

fn arg_reg_list(conv: Conv) -> Vec<u8> {
    match conv {
        Conv::SysV => vec![x86::RDI, x86::RSI, x86::RDX, x86::RCX, x86::R8, x86::R9],
        Conv::Win64 => vec![x86::RCX, x86::RDX, x86::R8, x86::R9],
        _ => Vec::new(),
    }
}

fn trace_vm_func(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    bits: u32,
    conv: Conv,
) -> Option<VmFunc> {
    let mut m = Machine::with_libraries(obj, ctx, Vec::new()).ok()?;
    let _ = m.link(&Default::default());
    if obj.format_name.starts_with("pe") {
        m.map_headers();
        let _ = m.windows_kernel32();
        let _ = m.windows_blocks();
    } else if obj.is_elf() {
        m.map_segments();
    }
    m.vm_ensure_vmp_init(obj);
    let ptr_w = (bits / 8) as u8;
    let arg_regs = arg_reg_list(conv);
    let scratch_size = 0x8_0000u64;
    let scratch_base = m.alloc(scratch_size).ok()?;
    let scratch_range = scratch_base..scratch_base + scratch_size;

    // Seed 6 ABI arguments with distinct, well-separated addresses inside scratch_range
    // so both arithmetic/comparisons and pointer dereferences execute cleanly.
    let seeds: [u64; 6] = [
        scratch_base + 0x08000 + 0x130,
        scratch_base + 0x18000 + 0x270,
        scratch_base + 0x28000 + 0x090,
        scratch_base + 0x38000 + 0x410,
        scratch_base + 0x48000 + 0x1d0,
        scratch_base + 0x58000 + 0x350,
    ];
    let win64 = conv == Conv::Win64;
    let sentinel = m.vm_init(&arg_regs, &seeds, win64).ok()?;
    let entry_sp = m.vm_sp();

    let mut sym0 = SymShadow::default();
    for i in 0..seeds.len() {
        let ae = VmExpr::Arg(i as u16, ptr_w);
        if i < arg_regs.len() {
            sym0.regs.insert(arg_regs[i], ae);
        } else {
            let slot = if win64 {
                entry_sp + ptr_w as u64 + 32 + ((i - arg_regs.len()) as u64) * ptr_w as u64
            } else {
                entry_sp + ptr_w as u64 + ((i - arg_regs.len()) as u64) * ptr_w as u64
            };
            sym0.store_mem(slot, Some(ae), ptr_w);
        }
    }
    let max_fargs = if win64 { 4 } else { 8 };
    for i in 0..max_fargs {
        sym0.regs
            .insert(x86::XMM0 + i as u8, VmExpr::FArg(i as u16, 8));
    }
    let pe = obj.format_name.starts_with("pe");

    // Track which section holds the VM dispatcher once execution enters it,
    // so VM handlers inside that section are never treated as external calls.
    let extra_vmp = unpacked_vmp_sec_vmas(obj);
    let mut vm_sec_vma: Option<u64> = extra_vmp.first().copied().or_else(|| {
        obj.sections
            .iter()
            .find(|s| is_vm_section_name(&s.name) && s.contains(start))
            .map(|s| s.vma)
    });

    let mut lifter = x86::Lifter::new(bits, conv, ctx);
    lifter.exact_carry = true;

    let mut blocks = vec![VmBlock {
        id: 0,
        addr: start,
        stmts: Vec::new(),
    }];
    let mut next_var: u32 = 0;
    let mut alloc_var = |w: u8| -> u32 {
        let v = next_var;
        next_var += 1;
        let _ = w;
        v
    };

    let snap0 = m.vm_snapshot();
    let mut work = vec![WorkItem {
        pc: start,
        block_id: 0,
        snap: snap0,
        sym: sym0,
        ancestors: Vec::new(),
    }];

    let mut total_steps = 0u64;
    let mut indirect_jumps_seen = 0usize;
    let mut saw_float_op = false;
    let mut float_ret = false;
    let mut decrypted_strings: Vec<String> = Vec::new();
    let mut entered_vm = obj
        .sections
        .iter()
        .any(|s| is_vm_section_name(&s.name) && s.contains(start));

    while let Some(mut item) = work.pop() {
        if blocks.len() > MAX_VM_BLOCKS {
            return None;
        }
        m.vm_restore(&item.snap);
        let mut sym = item.sym.clone();
        let mut pc = item.pc;
        let mut cur_blk = item.block_id;
        let mut path_steps = 0usize;
        let mut last_bc_read = sym.last_bc_read;
        let mut prev_was_call = false;
        let mut prev_was_cf = false;
        let mut prev_in_vmp = addr_in_vmp_sec(obj, &extra_vmp, pc)
            || obj.sections.iter().any(|s| Some(s.vma) == vm_sec_vma && s.contains(pc));

        'path: loop {
            if pc == sentinel {
                let rax_sym = sym
                    .regs
                    .get(&x86::RAX)
                    .cloned()
                    .map(|e| simplify_expr(expand_temp_defs(&e, &sym.temp_defs, 0)));
                let xmm0_sym = sym
                    .regs
                    .get(&x86::XMM0)
                    .cloned()
                    .map(|e| simplify_expr(expand_temp_defs(&e, &sym.temp_defs, 0)));
                let xmm0_is_float_expr = xmm0_sym
                    .as_ref()
                    .is_some_and(|e| *e != VmExpr::FArg(0, 8) && e.is_float());
                let xmm0_conc_float = xmm0_sym.is_none()
                    && saw_float_op
                    && mask(m.vm_reg_u(x86::RAX), ptr_w)
                        == mask(super::emulate::VM_RAX_SEED, ptr_w)
                    && m.vm_reg_u(x86::XMM0) != 1.25f64.to_bits();
                let use_xmm_ret = rax_sym.is_none() && (xmm0_is_float_expr || xmm0_conc_float);
                let ret_expr = if use_xmm_ret {
                    float_ret = true;
                    xmm0_sym.unwrap_or_else(|| VmExpr::FConst(m.vm_reg_u(x86::XMM0), 8))
                } else if let Some(re) = rax_sym {
                    re
                } else {
                    let ret_u = mask(m.vm_reg_u(x86::RAX), ptr_w);
                    if let Some((raw, lit)) =
                        decode_heap_string(&mut m, ret_u, &scratch_range, pe)
                    {
                        if !decrypted_strings.contains(&raw) {
                            decrypted_strings.push(raw);
                        }
                        VmExpr::Literal(lit, ptr_w)
                    } else {
                        VmExpr::Const(ret_u, ptr_w)
                    }
                };
                blocks[cur_blk]
                    .stmts
                    .push(VmStmt::Return(Some(simplify_expr(ret_expr))));
                break 'path;
            }
            if path_steps >= MAX_VM_STEPS_PER_PATH {
                return None;
            }

            let cur_in_vmp = addr_in_vmp_sec(obj, &extra_vmp, pc)
                || obj.sections.iter().any(|s| Some(s.vma) == vm_sec_vma && s.contains(pc));

            // External import thunk call
            if let Some(thunk_name) = m.vm_thunk_name(pc) {
                let sp_now = m.vm_sp();
                let ret_addr = m.vm_read_uint(sp_now, ptr_w).ok()?;
                let ret_in_vmp = addr_in_vmp_sec(obj, &extra_vmp, ret_addr)
                    || obj
                        .sections
                        .iter()
                        .any(|s| Some(s.vma) == vm_sec_vma && s.contains(ret_addr));
                let first_arg_concrete = arg_regs
                    .first()
                    .is_none_or(|r| !sym.regs.contains_key(r));
                // Internal runtime call from `.vmp*`'s own C++ helpers (e.g. `HeapAlloc`,
                // `TlsGetValue`, `_Znam`, `malloc` inside `VMProtectDecryptStringA`/`W`):
                // run the stand-in concretely on `m` without emitting a user-level call.
                if ret_in_vmp && sym.call_rets.contains(&ret_addr) && first_arg_concrete {
                    let next_after = m.vm_step_thunk(pc).ok()?;
                    if let Some(pos) = sym.call_rets.iter().rposition(|&ra| ra == next_after) {
                        sym.call_rets.truncate(pos);
                    }
                    let (clobbers, _) = super::call_regs(conv);
                    for l in clobbers {
                        if let Loc::Reg(r) = l {
                            sym.regs.remove(&r);
                        }
                    }
                    sym.regs.remove(&x86::RAX);
                    sym.flags = None;
                    pc = next_after;
                    prev_was_call = false;
                    prev_was_cf = false;
                    prev_in_vmp = addr_in_vmp_sec(obj, &extra_vmp, pc)
                        || obj
                            .sections
                            .iter()
                            .any(|s| Some(s.vma) == vm_sec_vma && s.contains(pc));
                    continue;
                }
                let bare = thunk_name.split('@').next().unwrap_or(&thunk_name).to_string();
                pc = emit_vmexit_call(
                    obj,
                    ctx,
                    VmCallee::Named(bare),
                    &mut m,
                    &mut sym,
                    &mut blocks[cur_blk].stmts,
                    &mut alloc_var,
                    (&arg_regs, conv, entry_sp, ptr_w, win64, pe),
                    &scratch_range,
                    scratch_base + 0x68000,
                    &mut decrypted_strings,
                )?;
                prev_was_call = false;
                prev_was_cf = false;
                prev_in_vmp = false;
                continue;
            }

            // `VMEXIT` or direct `call` out of the VM dispatcher to a native function or PLT/IAT stub
            if entered_vm
                && (prev_was_call || prev_in_vmp || prev_was_cf)
                && !cur_in_vmp
                && pc != start
            {
                let sp_now = m.vm_sp();
                let top_ret = m.vm_read_uint(sp_now, ptr_w).ok();
                let has_code_ret = top_ret.is_some_and(|ra| {
                    ra == sentinel
                        || obj.sections.iter().any(|s| s.code && s.contains(ra))
                });
                let is_vmexit_ret = top_ret.is_some_and(|ra| {
                    ra == sentinel
                        || addr_in_vmp_sec(obj, &extra_vmp, ra)
                        || obj
                            .sections
                            .iter()
                            .any(|s| Some(s.vma) == vm_sec_vma && s.contains(ra))
                        || starts_with_vmp_entry(obj, ra)
                        || dispatcher_like(obj, ra)
                });
                if has_code_ret
                    && let Some(ext_callee) = classify_external_callee(
                        obj,
                        ctx,
                        &mut m,
                        pc,
                        vm_sec_vma,
                        &extra_vmp,
                        is_vmexit_ret,
                        bits,
                        ptr_w,
                    )
                {
                    pc = emit_vmexit_call(
                        obj,
                        ctx,
                        ext_callee,
                        &mut m,
                        &mut sym,
                        &mut blocks[cur_blk].stmts,
                        &mut alloc_var,
                        (&arg_regs, conv, entry_sp, ptr_w, win64, pe),
                        &scratch_range,
                        scratch_base + 0x68000,
                        &mut decrypted_strings,
                    )?;
                    prev_was_call = false;
                    prev_was_cf = false;
                    prev_in_vmp = false;
                    continue;
                }
            }

            if let Some(sec) = obj.sections.iter().find(|s| {
                (is_vm_section_name(&s.name) || extra_vmp.contains(&s.vma)) && s.contains(pc)
            }) {
                entered_vm = true;
                vm_sec_vma.get_or_insert(sec.vma);
            }
            prev_in_vmp = cur_in_vmp;

            let mut ibytes = Vec::with_capacity(15);
            for i in 0..15 {
                match m.vm_read_uint(pc + i, 1) {
                    Ok(b) => ibytes.push(b as u8),
                    Err(_) => break,
                }
            }
            if ibytes.is_empty() {
                return None;
            }
            let mut dec = Decoder::with_ip(bits, &ibytes, pc, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                return None;
            }
            let next = ins.next_ip();
            if ins.mnemonic() == Mnemonic::Syscall && bits == 64 {
                m.vm_syscall(pc).ok()?;
                sym.regs.remove(&x86::RAX);
                sym.regs.remove(&x86::RCX);
                sym.regs.remove(&11);
                path_steps += 1;
                total_steps += 1;
                prev_was_call = false;
                pc = next;
                continue 'path;
            }
            let stmts = lifter.lift(&ins);
            sym.last_bc_read = last_bc_read;

            // Check before stepping if any memory load in this instruction reads from a register
            // holding a branchless `Select(cond, vip_true, vip_false)` bytecode pointer!
            if let Some((reg_r, cond, addr_t, addr_f)) =
                detect_branchless_vip_load(&stmts, &m, &sym)
            {
                let bkey = (pc, 0, addr_t.min(addr_f), addr_t.max(addr_f));
                if handle_loop_or_fork(
                    obj,
                    bkey,
                    addr_t,
                    &mut pc,
                    &cond,
                    &mut cur_blk,
                    &mut blocks,
                    &mut m,
                    &mut sym,
                    &mut item.ancestors,
                    &mut work,
                    &mut alloc_var,
                    entry_sp,
                    ptr_w,
                    |(m_arm, sym_arm), take_true, cur_pc| {
                        let chosen = if take_true { addr_t } else { addr_f };
                        m_arm.vm_set_reg_u(reg_r, chosen);
                        sym_arm.regs.remove(&reg_r);
                        cur_pc
                    },
                ) {
                    break 'path;
                }
                prev_was_call = false;
                continue 'path;
            }

            let ret_imm = if ins.mnemonic() == Mnemonic::Ret
                && ins.op_count() == 1
                && ins.op0_kind() == OpKind::Immediate16
            {
                ins.immediate16() as u64
            } else {
                0
            };

            path_steps += 1;
            total_steps += 1;

            let mut next_pc = next;
            for s in &stmts {
                match &s.kind {
                    StmtKind::Assign(loc, expr) => {
                        let se = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                expr,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        if matches!(loc, Loc::Flags) {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            sym.flags = eval_sym_flags(
                                expr,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            );
                        } else if let Some((nonzero_shift, sw)) = shift_call_info(expr, &mut m)
                            && nonzero_shift
                        {
                            sym.flags = se.as_ref().map(|e| {
                                let ce = simplify_expr(coerce_width(e.clone(), sw));
                                (FlagOp::ResultOnly, ce, VmExpr::Const(0, sw), sw)
                            });
                        }
                        m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        match loc {
                            Loc::Flags => {}
                            Loc::Reg(r) | Loc::Web(r, _) => {
                                if let Some(e) = se {
                                    let me = materialize_if_deep(
                                        e,
                                        &mut blocks[cur_blk].stmts,
                                        &mut sym.temp_defs,
                                        &mut alloc_var,
                                    );
                                    sym.regs.insert(*r, me);
                                } else {
                                    sym.regs.remove(r);
                                }
                            }
                            Loc::Temp(t) => {
                                if let Some(e) = se {
                                    let me = materialize_if_deep(
                                        e,
                                        &mut blocks[cur_blk].stmts,
                                        &mut sym.temp_defs,
                                        &mut alloc_var,
                                    );
                                    sym.temps.insert(*t, me);
                                } else {
                                    sym.temps.remove(t);
                                }
                            }
                            Loc::Stack(..) => {}
                        }
                    }
                    StmtKind::Store(addr_e, val_e, w) => {
                        let conc_addr = m.vm_eval_u(addr_e).ok()?;
                        let conc_addr = if bits == 32 { mask(conc_addr, 4) } else { conc_addr };
                        let sym_addr = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                addr_e,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        let conc_val = m.vm_eval_u(val_e).ok()?;
                        let sym_val = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                val_e,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        let is_prog_ptr = sym_addr.is_some()
                            && (scratch_range.contains(&conc_addr)
                                || !matches!(m.vm_region(conc_addr), Some("stack") | Some("binary")));
                        if let Some(sa) = sym_addr.filter(|_| is_prog_ptr) {
                            let val_out = sym_val
                                .clone()
                                .unwrap_or_else(|| VmExpr::Const(mask(conc_val, *w), *w));
                            blocks[cur_blk].stmts.push(VmStmt::Store(
                                simplify_expr(sa),
                                simplify_expr(coerce_width(val_out, *w)),
                                *w,
                            ));
                        } else if sym.is_escaped_stack(conc_addr, *w)
                            && *w <= 8
                            && conc_addr >= m.vm_sp()
                            && !m.vm_is_stack_canary(mask(conc_val, *w), *w)
                        {
                            let off = (conc_addr as i64).wrapping_sub(entry_sp as i64);
                            let val_out = sym_val
                                .clone()
                                .unwrap_or_else(|| VmExpr::Const(mask(conc_val, *w), *w));
                            blocks[cur_blk].stmts.push(VmStmt::Store(
                                VmExpr::StackSlot(off, ptr_w),
                                simplify_expr(coerce_width(val_out, *w)),
                                *w,
                            ));
                        }
                        if m.vm_region(conc_addr).is_some() {
                            m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        }
                        let sym_val = sym_val.map(|e| {
                            materialize_if_deep(
                                e,
                                &mut blocks[cur_blk].stmts,
                                &mut sym.temp_defs,
                                &mut alloc_var,
                            )
                        });
                        sym.store_mem(conc_addr, sym_val, *w);
                    }
                    StmtKind::Call {
                        callee: Callee::Named(n),
                        ..
                    } if n == "__writeeflags" => {
                        let sp = m.vm_sp();
                        let popped_sym = sym.load_mem(sp, ptr_w);
                        m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        sym.flags = popped_sym.and_then(unwrap_flags_word);
                    }
                    StmtKind::Call {
                        callee: Callee::Named(n),
                        ret,
                        args,
                        ..
                    } if matches!(
                        n.as_str(),
                        "__atomic_exchange_n" | "__atomic_fetch_add" | "__sync_val_compare_and_swap"
                    ) && args.len() == 3 =>
                    {
                        let conc_a = m.vm_eval_u(&args[0]).ok()?;
                        let w = args[1].width().clamp(1, ptr_w);
                        let old_sym = sym.load_mem(conc_a, w);
                        let new_sym = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                &args[1],
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        if n == "__atomic_exchange_n" {
                            sym.store_mem(conc_a, new_sym, w);
                        } else {
                            sym.store_mem(conc_a, None, w);
                        }
                        if let Some(loc) = ret {
                            match loc {
                                Loc::Reg(r) | Loc::Web(r, _) => {
                                    if let Some(e) = old_sym {
                                        sym.regs.insert(*r, coerce_width(e, ptr_w));
                                    } else {
                                        sym.regs.remove(r);
                                    }
                                }
                                Loc::Temp(t) => {
                                    if let Some(e) = old_sym {
                                        sym.temps.insert(*t, e);
                                    } else {
                                        sym.temps.remove(t);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    StmtKind::Branch(cond_e, t_pc, f_pc) => {
                        let sym_cond = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                cond_e,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        let sym_cond = sym_cond.map(simplify_expr);
                        if let Some(ref sc) = sym_cond
                            && let Some(known) = sym.known_cond(sc)
                        {
                            next_pc = if known { *t_pc } else { *f_pc };
                        } else {
                            let sym_cond = sym_cond.filter(|e| {
                                !matches!(e, VmExpr::Const(..))
                                    && !(cur_in_vmp && is_vm_internal_addr_cmp(obj, &extra_vmp, e))
                                    && !(cur_in_vmp
                                        && is_equivalent_vm_diamond(
                                            &mut m, &mut lifter, bits, pc, *t_pc, *f_pc,
                                        ))
                            });
                            if let Some(sc) = sym_cond {
                                if cur_in_vmp
                                    && let Ok(conc_next) = m.vm_exec_stmt(s, pc, next, ret_imm)
                                {
                                    let mut hc = HandlerMergeCtx {
                                        obj,
                                        ctx,
                                        extra_vmp: &extra_vmp,
                                        scratch_range: &scratch_range,
                                        entry_sp,
                                        bits,
                                        ptr_w,
                                        pe,
                                        lifter: &mut lifter,
                                    };
                                    if let Some((merged_pc, merged_sym, extra_steps)) =
                                        try_merge_vm_handler_branch(
                                            &mut hc, &mut m, &sym, &sc, *t_pc, *f_pc, conc_next, 0,
                                        )
                                    {
                                        sym = merged_sym;
                                        last_bc_read = sym.last_bc_read;
                                        total_steps += extra_steps;
                                        indirect_jumps_seen += 1;
                                        prev_was_call = false;
                                        prev_was_cf = true;
                                        pc = merged_pc;
                                        continue 'path;
                                    }
                                }
                                sym.last_bc_read = last_bc_read;
                                let (tp, fp) = (*t_pc, *f_pc);
                                let bkey = (pc, last_bc_read, tp.min(fp), tp.max(fp));
                                if handle_loop_or_fork(
                                    obj,
                                    bkey,
                                    tp,
                                    &mut pc,
                                    &sc,
                                    &mut cur_blk,
                                    &mut blocks,
                                    &mut m,
                                    &mut sym,
                                    &mut item.ancestors,
                                    &mut work,
                                    &mut alloc_var,
                                    entry_sp,
                                    ptr_w,
                                    |_, take_true, _| if take_true { tp } else { fp },
                                ) {
                                    break 'path;
                                }
                                last_bc_read = sym.last_bc_read;
                                prev_was_call = false;
                                continue 'path;
                            } else {
                                next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                            }
                        }
                    }
                    StmtKind::IndirectJump(jt, _) => {
                        let sym_t = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                jt,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        if let Some(st) = sym_t
                            && let Some((c, pt, pf)) =
                                extract_two_valued_addr_with(&st, &sym.temp_defs)
                        {
                            sym.last_bc_read = last_bc_read;
                            let bkey = (pc, last_bc_read, pt.min(pf), pt.max(pf));
                            if handle_loop_or_fork(
                                obj,
                                bkey,
                                pt,
                                &mut pc,
                                &c,
                                &mut cur_blk,
                                &mut blocks,
                                &mut m,
                                &mut sym,
                                &mut item.ancestors,
                                &mut work,
                                &mut alloc_var,
                                entry_sp,
                                ptr_w,
                                |_, take_true, _| if take_true { pt } else { pf },
                            ) {
                                break 'path;
                            }
                            last_bc_read = sym.last_bc_read;
                            prev_was_call = false;
                            continue 'path;
                        }
                        next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        if next_pc != sentinel && (entered_vm || pc != start) {
                            if !entered_vm {
                                entered_vm = true;
                                vm_sec_vma = obj
                                    .sections
                                    .iter()
                                    .find(|s| s.contains(next_pc))
                                    .map(|s| s.vma);
                            } else {
                                indirect_jumps_seen += 1;
                            }
                        }
                    }
                    StmtKind::Call {
                        callee: Callee::Ptr(jt),
                        tail: true,
                        ..
                    } => {
                        let sym_t = {
                            let mut env = EvalEnv {
                                ctx,
                                scratch_range: &scratch_range,
                                entry_sp,
                                ptr_w,
                                pe,
                                last_bc_read: &mut last_bc_read,
                                saw_float_op: &mut saw_float_op,
                                decrypted_strings: &mut decrypted_strings,
                            };
                            eval_sym_expr(
                                jt,
                                &mut m,
                                &sym,
                                &mut env,
                                &mut blocks[cur_blk].stmts,
                                &mut alloc_var,
                            )
                        };
                        if let Some(st) = sym_t
                            && let Some((c, pt, pf)) =
                                extract_two_valued_addr_with(&st, &sym.temp_defs)
                        {
                            sym.last_bc_read = last_bc_read;
                            let bkey = (pc, last_bc_read, pt.min(pf), pt.max(pf));
                            if handle_loop_or_fork(
                                obj,
                                bkey,
                                pt,
                                &mut pc,
                                &c,
                                &mut cur_blk,
                                &mut blocks,
                                &mut m,
                                &mut sym,
                                &mut item.ancestors,
                                &mut work,
                                &mut alloc_var,
                                entry_sp,
                                ptr_w,
                                |_, take_true, _| if take_true { pt } else { pf },
                            ) {
                                break 'path;
                            }
                            last_bc_read = sym.last_bc_read;
                            prev_was_call = false;
                            continue 'path;
                        }
                        next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        if next_pc != sentinel && (entered_vm || pc != start) {
                            if !entered_vm {
                                entered_vm = true;
                                vm_sec_vma = obj
                                    .sections
                                    .iter()
                                    .find(|s| s.contains(next_pc))
                                    .map(|s| s.vma);
                            } else {
                                indirect_jumps_seen += 1;
                            }
                        }
                    }
                    StmtKind::Return(_) => {
                        let sp_top = m.vm_sp();
                        let sym_ret = sym.load_mem(sp_top, ptr_w);
                        if let Some(sr) = sym_ret
                            && let Some((c, pt, pf)) =
                                extract_two_valued_addr_with(&sr, &sym.temp_defs)
                        {
                            sym.last_bc_read = last_bc_read;
                            let bkey = (pc, last_bc_read, pt.min(pf), pt.max(pf));
                            let new_sp = sp_top + ptr_w as u64 + ret_imm;
                            if handle_loop_or_fork(
                                obj,
                                bkey,
                                pt,
                                &mut pc,
                                &c,
                                &mut cur_blk,
                                &mut blocks,
                                &mut m,
                                &mut sym,
                                &mut item.ancestors,
                                &mut work,
                                &mut alloc_var,
                                entry_sp,
                                ptr_w,
                                |(m_arm, _), take_true, _| {
                                    m_arm.vm_set_sp(new_sp);
                                    if take_true { pt } else { pf }
                                },
                            ) {
                                break 'path;
                            }
                            last_bc_read = sym.last_bc_read;
                            prev_was_call = false;
                            continue 'path;
                        }
                        next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                        if next_pc != sentinel {
                            if let Some(pos) = sym.call_rets.iter().rposition(|&ra| ra == next_pc) {
                                sym.call_rets.truncate(pos);
                            } else if entered_vm || pc != start {
                                if !entered_vm {
                                    entered_vm = true;
                                    vm_sec_vma = obj
                                        .sections
                                        .iter()
                                        .find(|s| s.contains(next_pc))
                                        .map(|s| s.vma);
                                } else {
                                    indirect_jumps_seen += 1;
                                }
                            }
                        }
                    }
                    _ => {
                        next_pc = m.vm_exec_stmt(s, pc, next, ret_imm).ok()?;
                    }
                }
            }
            if ins.mnemonic() == Mnemonic::Call {
                // `call` pushed a concrete return address at the new top of stack;
                // clear any stale symbolic taint that previously lived in that slot.
                sym.store_mem(m.vm_sp(), None, ptr_w);
                sym.call_rets.push(next);
                if sym.call_rets.len() > 64 {
                    sym.call_rets.remove(0);
                }
                prev_was_call = true;
                prev_was_cf = true;
            } else {
                prev_was_call = false;
                prev_was_cf = matches!(ins.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp)
                    || ins.is_jcc_short_or_near();
            }
            pc = next_pc;
        }
    }

    if indirect_jumps_seen < 3 {
        return None;
    }

    Some(VmFunc {
        entry: start,
        conv,
        bits,
        blocks,
        steps: total_steps,
        float_ret,
        decrypted_strings,
    })
}

/// Handle a symbolic branch at `bkey`:
/// - If `bkey` matches an active ancestor on this path, check for changed VM slots
///   and either promote newly discovered loop variables (re-running the loop header)
///   or emit the parallel loop back-edge updates + `Jump(hdr_block)`.
/// - Otherwise create a dedicated header block + true/false successor blocks, push
///   the false arm onto `work`, and continue along the true arm.
///
/// Returns `true` if the current path terminated (closed a loop back-edge), `false`
/// if execution should immediately `continue 'path` with the updated `(pc, cur_blk, m, sym)`.
#[allow(clippy::too_many_arguments)]
fn handle_loop_or_fork<F, A>(
    obj: &Obj,
    bkey: (u64, u64, u64, u64),
    arm_t: u64,
    pc: &mut u64,
    cond: &VmExpr,
    cur_blk: &mut usize,
    blocks: &mut Vec<VmBlock>,
    m: &mut Machine<'_>,
    sym: &mut SymShadow,
    ancestors: &mut Vec<Ancestor>,
    work: &mut Vec<WorkItem>,
    alloc_var: &mut A,
    entry_sp: u64,
    ptr_w: u8,
    mut arm_setup: F,
) -> bool
where
    F: FnMut((&mut Machine<'_>, &mut SymShadow), bool, u64) -> u64,
    A: FnMut(u8) -> u32,
{
    let cur_pc = *pc;
    if let Some(anc_idx) = ancestors.iter().position(|a| a.key == bkey) {
        let rewound_hdr =
            *cur_blk == ancestors[anc_idx].hdr_block && blocks[*cur_blk].stmts.is_empty();
        if rewound_hdr {
            ancestors[anc_idx].arm_t = arm_t;
            let hdr_blk = *cur_blk;
            let t_blk = blocks.len();
            blocks.push(VmBlock {
                id: t_blk,
                addr: cur_pc,
                stmts: Vec::new(),
            });
            let f_blk = blocks.len();
            blocks.push(VmBlock {
                id: f_blk,
                addr: cur_pc,
                stmts: Vec::new(),
            });
            blocks[hdr_blk]
                .stmts
                .push(VmStmt::Branch(cond.clone(), t_blk, f_blk));

            let snap_here = m.vm_snapshot();
            let sym_here = sym.clone();

            m.vm_restore(&snap_here);
            let mut sym_false = sym_here.clone();
            let pc_false = arm_setup((m, &mut sym_false), false, cur_pc);
            let snap_false = m.vm_snapshot();
            work.push(WorkItem {
                pc: pc_false,
                block_id: f_blk,
                snap: snap_false,
                sym: sym_false,
                ancestors: ancestors.clone(),
            });

            m.vm_restore(&snap_here);
            *sym = sym_here;
            let pc_true = arm_setup((m, sym), true, cur_pc);
            *cur_blk = t_blk;
            *pc = pc_true;
            blocks[t_blk].addr = pc_true;
            return false;
        }

        let mut new_slots: Vec<(SlotKey, VmExpr)> = Vec::new();
        if ancestors[anc_idx].rounds < 4 {
            new_slots = find_changed_vm_slots(
                obj,
                (m, sym),
                (&ancestors[anc_idx].snap, &ancestors[anc_idx].sym),
                &ancestors[anc_idx].promoted,
                entry_sp,
                ptr_w,
            );
        }
        if !new_slots.is_empty() {
            // Promote newly discovered loop-carried slots in pre_block, tag anc.sym,
            // rewind blocks/work created inside this loop attempt, and re-trace hdr_block!
            let anc = &mut ancestors[anc_idx];
            anc.rounds += 1;
            let pre_blk = anc.pre_block;
            // Pop the trailing Jump(hdr_block) from pre_block to insert initializers before it.
            let jmp_stmt = blocks[pre_blk].stmts.pop();
            for (slot, init_expr) in new_slots {
                let sw = match slot {
                    SlotKey::Reg(_) => ptr_w,
                    SlotKey::Stack(_, w) => w,
                };
                let vid = alloc_var(sw);
                blocks[pre_blk]
                    .stmts
                    .push(VmStmt::Assign(vid, sw, simplify_expr(init_expr)));
                let var_e = VmExpr::Var(vid, sw);
                match slot {
                    SlotKey::Reg(r) => {
                        anc.sym.regs.insert(r, var_e);
                    }
                    SlotKey::Stack(addr, w) => {
                        anc.sym.store_mem(addr, Some(var_e), w);
                    }
                }
                anc.promoted.insert(slot, (vid, sw));
            }
            if let Some(j) = jmp_stmt {
                blocks[pre_blk].stmts.push(j);
            }
            let hdr_blk = anc.hdr_block;
            let keep_len = anc.blocks_len_at_hdr;
            blocks.truncate(keep_len);
            blocks[hdr_blk].stmts.clear();
            // Drop any queued work items spawned below this ancestor.
            work.retain(|w| !w.ancestors.iter().any(|a| a.hdr_block == hdr_blk));

            m.vm_restore(&anc.snap);
            *sym = anc.sym.clone();
            *cur_blk = hdr_blk;
            *pc = anc.pc;
            ancestors.truncate(anc_idx + 1);
            return false;
        }

        // Fixed point reached: emit parallel back-edge updates for promoted variables and jump to hdr_block.
        let hdr_blk = ancestors[anc_idx].hdr_block;
        let mut updates: Vec<(u32, u8, VmExpr)> = Vec::new();
        for (&slot, &(vid, w)) in &ancestors[anc_idx].promoted {
            let cur_e = read_slot_expr(m, sym, slot, w);
            let cur_e = simplify_expr(expand_temp_defs(&cur_e, &sym.temp_defs, 0));
            if cur_e != VmExpr::Var(vid, w) {
                updates.push((vid, w, cur_e));
            }
        }
        if let Some(VmStmt::Branch(hdr_cond, ..)) = blocks[hdr_blk].stmts.last_mut() {
            let mut generalized = simplify_expr(expand_temp_defs(cond, &sym.temp_defs, 0));
            for &(vid, w, ref cur_e) in &updates {
                let mut vars = HashSet::new();
                cur_e.collect_vars(&mut vars);
                if vars.contains(&vid) {
                    generalized = replace_vm_expr(generalized, cur_e, &VmExpr::Var(vid, w));
                }
            }
            if arm_t != ancestors[anc_idx].arm_t {
                generalized = VmExpr::LNot(Box::new(generalized));
            }
            *hdr_cond = simplify_expr(generalized);
        }
        emit_parallel_assigns(&mut blocks[*cur_blk].stmts, updates, alloc_var);
        blocks[*cur_blk].stmts.push(VmStmt::Jump(hdr_blk));
        return true;
    }

    // First visit to this branch on the current path: always create a dedicated header block
    // so `pre_blk` can hold promoted loop-variable initializers and `ancestors` tracks it.
    let pre_blk = *cur_blk;
    let hdr_blk = blocks.len();
    blocks.push(VmBlock {
        id: hdr_blk,
        addr: cur_pc,
        stmts: Vec::new(),
    });
    blocks[pre_blk].stmts.push(VmStmt::Jump(hdr_blk));
    let t_blk = blocks.len();
    blocks.push(VmBlock {
        id: t_blk,
        addr: cur_pc,
        stmts: Vec::new(),
    });
    let f_blk = blocks.len();
    blocks.push(VmBlock {
        id: f_blk,
        addr: cur_pc,
        stmts: Vec::new(),
    });
    blocks[hdr_blk]
        .stmts
        .push(VmStmt::Branch(cond.clone(), t_blk, f_blk));

    let snap_here = m.vm_snapshot();
    let sym_here = sym.clone();
    ancestors.push(Ancestor {
        key: bkey,
        arm_t,
        pre_block: pre_blk,
        hdr_block: hdr_blk,
        blocks_len_at_hdr: hdr_blk + 1,
        snap: snap_here.clone(),
        sym: sym_here.clone(),
        pc: cur_pc,
        promoted: BTreeMap::new(),
        rounds: 0,
    });

    // Prepare false arm in `work`
    m.vm_restore(&snap_here);
    let mut sym_false = sym_here.clone();
    sym_false.record_cond(cond, false);
    let pc_false = arm_setup((m, &mut sym_false), false, cur_pc);
    let snap_false = m.vm_snapshot();
    work.push(WorkItem {
        pc: pc_false,
        block_id: f_blk,
        snap: snap_false,
        sym: sym_false,
        ancestors: ancestors.clone(),
    });

    // Continue along true arm
    m.vm_restore(&snap_here);
    *sym = sym_here;
    sym.record_cond(cond, true);
    let pc_true = arm_setup((m, sym), true, cur_pc);
    *cur_blk = t_blk;
    *pc = pc_true;
    blocks[t_blk].addr = pc_true;
    false
}

fn replace_vm_expr(e: VmExpr, from: &VmExpr, to: &VmExpr) -> VmExpr {
    if &e == from {
        return to.clone();
    }
    match e {
        VmExpr::Load(a, w) => VmExpr::Load(Box::new(replace_vm_expr(*a, from, to)), w),
        VmExpr::Cast(k, a, f, t) => VmExpr::Cast(k, Box::new(replace_vm_expr(*a, from, to)), f, t),
        VmExpr::Bin(op, a, b, w) => VmExpr::Bin(
            op,
            Box::new(replace_vm_expr(*a, from, to)),
            Box::new(replace_vm_expr(*b, from, to)),
            w,
        ),
        VmExpr::Neg(a, w) => VmExpr::Neg(Box::new(replace_vm_expr(*a, from, to)), w),
        VmExpr::Not(a, w) => VmExpr::Not(Box::new(replace_vm_expr(*a, from, to)), w),
        VmExpr::LNot(a) => VmExpr::LNot(Box::new(replace_vm_expr(*a, from, to))),
        VmExpr::Cmp(op, a, b, w) => VmExpr::Cmp(
            op,
            Box::new(replace_vm_expr(*a, from, to)),
            Box::new(replace_vm_expr(*b, from, to)),
            w,
        ),
        VmExpr::Trunc(a, w) => VmExpr::Trunc(Box::new(replace_vm_expr(*a, from, to)), w),
        VmExpr::Zext(a, f, t) => VmExpr::Zext(Box::new(replace_vm_expr(*a, from, to)), f, t),
        VmExpr::Sext(a, f, t) => VmExpr::Sext(Box::new(replace_vm_expr(*a, from, to)), f, t),
        VmExpr::Select(c, t, f, w) => VmExpr::Select(
            Box::new(replace_vm_expr(*c, from, to)),
            Box::new(replace_vm_expr(*t, from, to)),
            Box::new(replace_vm_expr(*f, from, to)),
            w,
        ),
        VmExpr::FlagsWord(op, a, b, w) => VmExpr::FlagsWord(
            op,
            Box::new(replace_vm_expr(*a, from, to)),
            Box::new(replace_vm_expr(*b, from, to)),
            w,
        ),
        other => other,
    }
}

fn emit_parallel_assigns<A: FnMut(u8) -> u32>(
    stmts: &mut Vec<VmStmt>,
    mut updates: Vec<(u32, u8, VmExpr)>,
    alloc_var: &mut A,
) {
    // Order non-interfering assignments first; break cycles via temporaries.
    while !updates.is_empty() {
        let mut picked = None;
        for i in 0..updates.len() {
            let dst = updates[i].0;
            let read_by_other = updates.iter().enumerate().any(|(j, (_, _, rhs))| {
                if i == j {
                    return false;
                }
                let mut vars = HashSet::new();
                rhs.collect_vars(&mut vars);
                vars.contains(&dst)
            });
            if !read_by_other {
                picked = Some(i);
                break;
            }
        }
        if let Some(i) = picked {
            let (vid, w, rhs) = updates.remove(i);
            stmts.push(VmStmt::Assign(vid, w, rhs));
        } else {
            // Break dependency cycle with a temporary variable.
            let (vid, w, rhs) = updates.remove(0);
            let tmp = alloc_var(w);
            stmts.push(VmStmt::Assign(tmp, w, rhs));
            stmts.push(VmStmt::Assign(vid, w, VmExpr::Var(tmp, w)));
        }
    }
}

fn read_slot_expr(m: &mut Machine<'_>, sym: &SymShadow, slot: SlotKey, w: u8) -> VmExpr {
    match slot {
        SlotKey::Reg(r) => sym
            .regs
            .get(&r)
            .cloned()
            .unwrap_or_else(|| VmExpr::Const(mask(m.vm_reg_u(r), w), w)),
        SlotKey::Stack(addr, sw) => sym.load_mem(addr, sw).unwrap_or_else(|| {
            let v = m.vm_read_uint(addr, sw).unwrap_or(0);
            VmExpr::Const(mask(v, sw), sw)
        }),
    }
}

fn find_changed_vm_slots(
    obj: &Obj,
    (m_now, sym_now): (&mut Machine<'_>, &SymShadow),
    (snap_anc, sym_anc): (&VmSnapshot, &SymShadow),
    already: &BTreeMap<SlotKey, (u32, u8)>,
    entry_sp: u64,
    ptr_w: u8,
) -> Vec<(SlotKey, VmExpr)> {
    let is_code_ptr = |v: u64| v >= 0x1000 && obj.sections.iter().any(|s| s.code && s.contains(v));
    let snap_cur = m_now.vm_snapshot();
    // Temporarily inspect snap_anc values via m_now
    m_now.vm_restore(snap_anc);
    let sp_anc = m_now.vm_sp();
    let mut anc_regs = [0u64; 16];
    let mut stack_min = sp_anc.min(entry_sp);
    for r in 0..16u8 {
        let rv = mask(m_now.vm_reg_u(r), ptr_w);
        anc_regs[r as usize] = rv;
        if m_now.vm_region(rv) == Some("stack") && rv <= entry_sp + 0x1000 {
            stack_min = stack_min.min(rv);
        }
    }
    let hi = (entry_sp + 64) & !(ptr_w as u64 - 1);
    let lo = stack_min
        .saturating_sub(0x400)
        .max(hi.saturating_sub(0x4000))
        & !(ptr_w as u64 - 1);
    let span = (hi.saturating_sub(lo)) as usize;
    let mut anc_bytes = vec![0u8; span];
    for (i, slot_b) in anc_bytes.iter_mut().enumerate() {
        *slot_b = m_now.vm_read_uint(lo + i as u64, 1).unwrap_or(0) as u8;
    }

    m_now.vm_restore(&snap_cur);
    let mut now_bytes = vec![0u8; span];
    for (i, slot_b) in now_bytes.iter_mut().enumerate() {
        *slot_b = m_now.vm_read_uint(lo + i as u64, 1).unwrap_or(0) as u8;
    }

    let mut out = Vec::new();

    let is_branch_scratch = |e: &VmExpr, defs: &HashMap<u32, VmExpr>| -> bool {
        let exp = simplify_expr(expand_temp_defs(e, defs, 0));
        let mut fw = None;
        let mut conflict = false;
        collect_unique_flags_word(&exp, &mut fw, &mut conflict);
        fw.is_some() || conflict || extract_two_valued_addr(&exp).is_some()
    };

    for r in 0..16u8 {
        if r == x86::RSP || already.contains_key(&SlotKey::Reg(r)) {
            continue;
        }
        let v_now = mask(m_now.vm_reg_u(r), ptr_w);
        let v_anc = anc_regs[r as usize];
        if is_code_ptr(v_now) && is_code_ptr(v_anc) {
            continue;
        }
        let anc_s = sym_anc.regs.get(&r);
        let now_s = sym_now.regs.get(&r);
        let newly_sym = anc_s.is_none() && now_s.is_some();
        if m_now.vm_region(v_now) == Some("stack")
            && m_now.vm_region(v_anc) == Some("stack")
            && !newly_sym
        {
            continue;
        }
        let scratch_sym = anc_s.is_some_and(|e| is_branch_scratch(e, &sym_anc.temp_defs))
            || now_s.is_some_and(|e| is_branch_scratch(e, &sym_now.temp_defs));
        if scratch_sym && v_now == v_anc {
            continue;
        }
        let sym_changed = anc_s.is_some() && anc_s != now_s && !scratch_sym;
        if v_now != v_anc || newly_sym || sym_changed {
            let init = anc_s.cloned().unwrap_or(VmExpr::Const(v_anc, ptr_w));
            out.push((SlotKey::Reg(r), init));
        }
    }

    let mut covered = vec![false; span];
    for &k in already.keys() {
        if let SlotKey::Stack(a, sw) = k
            && a >= lo
            && a < hi
        {
            let st = (a - lo) as usize;
            for b in covered.iter_mut().skip(st).take(sw as usize) {
                *b = true;
            }
        }
    }

    let sym_slot_at = |addr: u64| -> Option<u8> {
        if let Some((_, w, 0)) = sym_now.mem.get(&addr)
            && matches!(*w, 1 | 2 | 4 | 8)
        {
            return Some(*w);
        }
        if let Some((_, w, 0)) = sym_anc.mem.get(&addr)
            && matches!(*w, 1 | 2 | 4 | 8)
        {
            return Some(*w);
        }
        None
    };

    let read_le = |buf: &[u8], off: usize, w: u8| -> u64 {
        let mut tmp = [0u8; 8];
        let n = (w as usize).min(buf.len().saturating_sub(off));
        tmp[..n].copy_from_slice(&buf[off..off + n]);
        mask(u64::from_le_bytes(tmp), w)
    };

    let mut off = 0usize;
    while off < span {
        if covered[off] {
            off += 1;
            continue;
        }
        let addr = lo + off as u64;
        let sym_w = sym_slot_at(addr).filter(|&sw| {
            let end = off + sw as usize;
            end <= span && !covered[off..end].iter().any(|&c| c)
        });
        let slot_w = if let Some(sw) = sym_w {
            sw
        } else if now_bytes[off] != anc_bytes[off] {
            let mut pick = ptr_w;
            for cand in [ptr_w, 4, 2, 1] {
                if cand > ptr_w {
                    continue;
                }
                let end = off + cand as usize;
                if end <= span
                    && !covered[off..end].iter().any(|&c| c)
                    && !(1..cand as usize).any(|k| sym_slot_at(addr + k as u64).is_some())
                {
                    pick = cand;
                    break;
                }
            }
            pick
        } else {
            off += 1;
            continue;
        };

        let v_anc = read_le(&anc_bytes, off, slot_w);
        let v_now = read_le(&now_bytes, off, slot_w);
        let anc_s = sym_anc.load_mem(addr, slot_w);
        let now_s = sym_now.load_mem(addr, slot_w);
        let newly_sym = anc_s.is_none() && now_s.is_some();

        let both_code_or_stack = slot_w == ptr_w
            && !newly_sym
            && ((is_code_ptr(v_now) && is_code_ptr(v_anc))
                || (m_now.vm_region(v_now) == Some("stack")
                    && m_now.vm_region(v_anc) == Some("stack")));

        let scratch_sym = anc_s
            .as_ref()
            .is_some_and(|e| is_branch_scratch(e, &sym_anc.temp_defs))
            || now_s
                .as_ref()
                .is_some_and(|e| is_branch_scratch(e, &sym_now.temp_defs));

        if !both_code_or_stack
            && !(scratch_sym && v_now == v_anc)
            && (v_now != v_anc
                || newly_sym
                || (anc_s.is_some() && anc_s != now_s && !scratch_sym))
        {
            let init = anc_s.unwrap_or(VmExpr::Const(v_anc, slot_w));
            out.push((SlotKey::Stack(addr, slot_w), init));
        }
        off += slot_w as usize;
    }
    out
}

/// Check if `stmts` contains a memory load through a register `r` whose symbolic
/// value is `Select(cond, Const(addr_true), Const(addr_false))` pointing into `"binary"`.
fn detect_branchless_vip_load(
    stmts: &[Stmt],
    m: &Machine<'_>,
    sym: &SymShadow,
) -> Option<(u8, VmExpr, u64, u64)> {
    let mut found = None;
    let check_reg = |r: u8, disp: u64| -> Option<(u8, VmExpr, u64, u64)> {
        let se = sym.regs.get(&r)?;
        let (c, at, af) = extract_two_valued_addr_with(se, &sym.temp_defs)?;
        if at != af
            && m.vm_region(at.wrapping_add(disp)) == Some("binary")
            && m.vm_region(af.wrapping_add(disp)) == Some("binary")
        {
            Some((r, c, at, af))
        } else {
            None
        }
    };
    let mut check_expr = |e: &Expr| {
        e.walk(&mut |sub| {
            if found.is_some() {
                return;
            }
            if let Expr::Load(addr_e, _, _) = sub {
                match &**addr_e {
                    Expr::Loc(Loc::Reg(r)) => {
                        found = check_reg(*r, 0);
                    }
                    Expr::Bin(BinOp::Add, lhs, rhs, _) => match (&**lhs, &**rhs) {
                        (Expr::Loc(Loc::Reg(r)), Expr::Const(d, _)) => {
                            found = check_reg(*r, *d);
                        }
                        (Expr::Const(d, _), Expr::Loc(Loc::Reg(r))) => {
                            found = check_reg(*r, *d);
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        });
    };
    for s in stmts {
        for e in s.exprs() {
            check_expr(e);
        }
    }
    found
}

fn find_bool_unit(e: &VmExpr) -> Option<VmExpr> {
    match e {
        VmExpr::Zext(_, 1, _) | VmExpr::Cmp(..) | VmExpr::LNot(..) => Some(e.clone()),
        VmExpr::Bin(BinOp::And, a, b, _)
            if matches!(**a, VmExpr::Const(1, _)) || matches!(**b, VmExpr::Const(1, _)) =>
        {
            Some(e.clone())
        }
        VmExpr::Load(a, _)
        | VmExpr::Neg(a, _)
        | VmExpr::Not(a, _)
        | VmExpr::Trunc(a, _)
        | VmExpr::Zext(a, ..)
        | VmExpr::Sext(a, ..) => find_bool_unit(a),
        VmExpr::Bin(_, a, b, _) | VmExpr::FlagsWord(_, a, b, _) => {
            find_bool_unit(a).or_else(|| find_bool_unit(b))
        }
        VmExpr::Select(c, _, _, _) => Some((**c).clone()),
        _ => None,
    }
}

fn shift_call_info(e: &Expr, m: &mut Machine<'_>) -> Option<(bool, u8)> {
    let mut found: Option<(u64, u64, u8)> = None;
    e.walk(&mut |sub| {
        if found.is_some() {
            return;
        }
        if let Expr::Call(callee, args) = sub
            && let Callee::Named(n) = &**callee
        {
            if n == "__x86_shift" && args.len() == 4 {
                let op = m.vm_eval_u(&args[0]).unwrap_or(0);
                let cnt = m.vm_eval_u(&args[2]).unwrap_or(0);
                let w = (m.vm_eval_u(&args[3]).unwrap_or(8) as u8).clamp(1, 8);
                found = Some((op, cnt, w));
            } else if n == "__x86_dshift" && args.len() == 5 {
                let cnt = m.vm_eval_u(&args[3]).unwrap_or(0);
                let w = (m.vm_eval_u(&args[4]).unwrap_or(8) as u8).clamp(2, 8);
                found = Some((0, cnt, w));
            }
        }
    });
    let (op, cnt, w) = found?;
    let cnt_mask = if w == 8 { 63 } else { 31 };
    let c = cnt & cnt_mask;
    if c == 0 || op >= 3 {
        Some((false, w))
    } else {
        Some((true, w))
    }
}

fn unwrap_flags_word(e: VmExpr) -> Option<(FlagOp, VmExpr, VmExpr, u8)> {
    match e {
        VmExpr::FlagsWord(op, a, b, w) => Some((op, *a, *b, w)),
        VmExpr::Trunc(inner, _) | VmExpr::Zext(inner, ..) | VmExpr::Sext(inner, ..) => {
            unwrap_flags_word(*inner)
        }
        _ => None,
    }
}

fn collect_unique_flags_word(e: &VmExpr, found: &mut Option<VmExpr>, conflict: &mut bool) {
    if *conflict {
        return;
    }
    match e {
        VmExpr::FlagsWord(..) => match found {
            None => *found = Some(e.clone()),
            Some(prev) if prev == e => {}
            Some(_) => *conflict = true,
        },
        VmExpr::Load(a, _)
        | VmExpr::Cast(_, a, ..)
        | VmExpr::Neg(a, _)
        | VmExpr::Not(a, _)
        | VmExpr::LNot(a)
        | VmExpr::Trunc(a, _)
        | VmExpr::Zext(a, ..)
        | VmExpr::Sext(a, ..) => collect_unique_flags_word(a, found, conflict),
        VmExpr::Bin(_, a, b, _) | VmExpr::Cmp(_, a, b, _) => {
            collect_unique_flags_word(a, found, conflict);
            collect_unique_flags_word(b, found, conflict);
        }
        VmExpr::Select(c, a, b, _) => {
            collect_unique_flags_word(c, found, conflict);
            collect_unique_flags_word(a, found, conflict);
            collect_unique_flags_word(b, found, conflict);
        }
        VmExpr::Const(..)
        | VmExpr::FConst(..)
        | VmExpr::Arg(..)
        | VmExpr::FArg(..)
        | VmExpr::Var(..)
        | VmExpr::StackSlot(..)
        | VmExpr::Global(..)
        | VmExpr::Literal(..) => {}
    }
}

/// Evaluate `sa` across all realizable x86 `(CF, ZF, SF, OF)` RFLAGS combinations
/// for a unique embedded `FlagsWord`. If `sa` evaluates to exactly two concrete values
/// `(a1, a0)` independent of `PF`/`AF`/`IF`, reconstruct the exact `VmExpr::Cmp`.
fn extract_flags_word_two_valued(sa: &VmExpr) -> Option<(VmExpr, u64, u64)> {
    let mut found = None;
    let mut conflict = false;
    collect_unique_flags_word(sa, &mut found, &mut conflict);
    if conflict {
        return None;
    }
    let fw_node = found?;
    let VmExpr::FlagsWord(fop, fa, fb, cmp_w) = &fw_node else {
        return None;
    };
    let cmp_w = *cmp_w;
    let eval_at = |rf: u64| -> Option<u64> {
        let r1 = simplify_expr(replace_vm_expr(
            sa.clone(),
            &fw_node,
            &VmExpr::Const(rf, 8),
        ));
        let r2 = simplify_expr(replace_vm_expr(
            sa.clone(),
            &fw_node,
            &VmExpr::Const(rf | 0x216, 8),
        ));
        match (r1, r2) {
            (VmExpr::Const(v1, _), VmExpr::Const(v2, _)) if v1 == v2 => Some(v1),
            _ => None,
        }
    };

    const SUB_VECS: [u64; 7] = [0x040, 0x081, 0x000, 0x001, 0x080, 0x800, 0x881];
    let match_7 = |vals: &[u64; 7], lhs: &VmExpr, rhs: &VmExpr| -> Option<(VmExpr, u64, u64)> {
        let a0 = vals[0];
        let a1 = vals.iter().copied().find(|&v| v != a0)?;
        if vals.iter().any(|&v| v != a0 && v != a1) {
            return None;
        }
        let bits: [bool; 7] = std::array::from_fn(|i| vals[i] == a1);
        let cond = match bits {
            [true, false, false, false, false, false, false] => {
                VmExpr::Cmp(CmpOp::Eq, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, true, true, true, true, true, true] => {
                VmExpr::Cmp(CmpOp::Ne, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, true, false, true, false, false, true] => {
                VmExpr::Cmp(CmpOp::Ult, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [true, false, true, false, true, true, false] => {
                VmExpr::Cmp(CmpOp::Uge, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [true, true, false, true, false, false, true] => {
                VmExpr::Cmp(CmpOp::Ule, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, false, true, false, true, true, false] => {
                VmExpr::Cmp(CmpOp::Ugt, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, true, false, false, true, true, false] => {
                VmExpr::Cmp(CmpOp::Lt, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [true, false, true, true, false, false, true] => {
                VmExpr::Cmp(CmpOp::Ge, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [true, true, false, false, true, true, false] => {
                VmExpr::Cmp(CmpOp::Le, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, false, true, true, false, false, true] => {
                VmExpr::Cmp(CmpOp::Gt, Box::new(lhs.clone()), Box::new(rhs.clone()), cmp_w)
            }
            [false, true, false, false, true, false, true] => {
                let diff = simplify_expr(VmExpr::Bin(
                    BinOp::Sub,
                    Box::new(lhs.clone()),
                    Box::new(rhs.clone()),
                    cmp_w,
                ));
                VmExpr::Cmp(CmpOp::Lt, Box::new(diff), Box::new(VmExpr::Const(0, cmp_w)), cmp_w)
            }
            [true, false, true, true, false, true, false] => {
                let diff = simplify_expr(VmExpr::Bin(
                    BinOp::Sub,
                    Box::new(lhs.clone()),
                    Box::new(rhs.clone()),
                    cmp_w,
                ));
                VmExpr::Cmp(CmpOp::Ge, Box::new(diff), Box::new(VmExpr::Const(0, cmp_w)), cmp_w)
            }
            _ => return None,
        };
        Some((simplify_expr(cond), a1, a0))
    };

    let match_3_zero = |vals: &[u64; 3], val_e: &VmExpr| -> Option<(VmExpr, u64, u64)> {
        let a0 = vals[0];
        let a1 = vals.iter().copied().find(|&v| v != a0)?;
        if vals.iter().any(|&v| v != a0 && v != a1) {
            return None;
        }
        let op = match [vals[0] == a1, vals[1] == a1, vals[2] == a1] {
            [true, false, false] => CmpOp::Eq,
            [false, true, true] => CmpOp::Ne,
            [false, true, false] => CmpOp::Lt,
            [true, false, true] => CmpOp::Ge,
            [true, true, false] => CmpOp::Le,
            [false, false, true] => CmpOp::Gt,
            _ => return None,
        };
        let zero = VmExpr::Const(0, cmp_w);
        Some((
            simplify_expr(VmExpr::Cmp(op, Box::new(val_e.clone()), Box::new(zero), cmp_w)),
            a1,
            a0,
        ))
    };

    match fop {
        FlagOp::Sub | FlagOp::SubR => {
            let mut vals = [0u64; 7];
            for (i, &rf) in SUB_VECS.iter().enumerate() {
                vals[i] = eval_at(rf)?;
            }
            let lhs = if *fop == FlagOp::SubR {
                simplify_expr(VmExpr::Bin(BinOp::Add, fa.clone(), fb.clone(), cmp_w))
            } else {
                (**fa).clone()
            };
            match_7(&vals, &lhs, fb)
        }
        FlagOp::Logic | FlagOp::LogicR | FlagOp::ResultOnly => {
            let vals = [eval_at(0x040)?, eval_at(0x080)?, eval_at(0x000)?];
            let val_e = if *fop == FlagOp::Logic && fa != fb {
                simplify_expr(VmExpr::Bin(BinOp::And, fa.clone(), fb.clone(), cmp_w))
            } else {
                (**fa).clone()
            };
            match_3_zero(&vals, &val_e)
        }
        FlagOp::AddR => {
            let mut vals = [0u64; 7];
            for (i, &rf) in SUB_VECS.iter().enumerate() {
                vals[i] = eval_at(rf)?;
            }
            let sum = (**fa).clone();
            // Pure ZF/SF test on `sum` (independent of CF and OF):
            if vals[1] == vals[4]
                && vals[4] == vals[6]
                && vals[2] == vals[3]
                && vals[3] == vals[5]
            {
                let v3 = [vals[0], vals[4], vals[2]];
                if let Some(res) = match_3_zero(&v3, &sum) {
                    return Some(res);
                }
            }
            let orig_a = simplify_expr(VmExpr::Bin(BinOp::Sub, fa.clone(), fb.clone(), cmp_w));
            if let VmExpr::Const(c, _) = &**fb
                && *c != 0
            {
                let k = mask(c.wrapping_neg(), cmp_w);
                let mut add_vals = [0u64; 7];
                for (i, &rf) in SUB_VECS.iter().enumerate() {
                    add_vals[i] = eval_at(rf ^ 1)?;
                }
                let rhs = VmExpr::Const(k, cmp_w);
                if let Some(res) = match_7(&add_vals, &orig_a, &rhs) {
                    return Some(res);
                }
            }
            if let VmExpr::Not(y, _) = &**fb
                && vals[0] == vals[2]
                && vals[2] == vals[4]
                && vals[4] == vals[5]
                && vals[1] == vals[3]
                && vals[3] == vals[6]
                && vals[0] != vals[1]
            {
                let cond =
                    simplify_expr(VmExpr::Cmp(CmpOp::Ugt, Box::new(orig_a), y.clone(), cmp_w));
                return Some((cond, vals[1], vals[0]));
            }
            None
        }
        FlagOp::FCmp => {
            let eval_fcmp_at = |rf: u64| -> Option<u64> {
                let r1 = simplify_expr(replace_vm_expr(
                    sa.clone(),
                    &fw_node,
                    &VmExpr::Const(rf, 8),
                ));
                let r2 = simplify_expr(replace_vm_expr(
                    sa.clone(),
                    &fw_node,
                    &VmExpr::Const(rf | 0x212, 8),
                ));
                match (r1, r2) {
                    (VmExpr::Const(v1, _), VmExpr::Const(v2, _)) if v1 == v2 => Some(v1),
                    _ => None,
                }
            };
            // Ordered outcomes of `ucomisd(fa, fb)`: eq = 0x040, lt = 0x001, gt = 0x000.
            let vals = [eval_fcmp_at(0x040)?, eval_fcmp_at(0x001)?, eval_fcmp_at(0x000)?];
            let a0 = vals[0];
            let a1 = vals.iter().copied().find(|&v| v != a0)?;
            if vals.iter().any(|&v| v != a0 && v != a1) {
                return None;
            }
            let op = match [vals[0] == a1, vals[1] == a1, vals[2] == a1] {
                [true, false, false] => CmpOp::Eq,
                [false, true, true] => CmpOp::Ne,
                [false, true, false] => CmpOp::FLt,
                [true, false, true] => CmpOp::FGe,
                [true, true, false] => CmpOp::FLe,
                [false, false, true] => CmpOp::FGt,
                _ => return None,
            };
            Some((
                simplify_expr(VmExpr::Cmp(op, fa.clone(), fb.clone(), cmp_w)),
                a1,
                a0,
            ))
        }
        _ => None,
    }
}

/// If a symbolic stack/table address `sa` evaluates to two distinct concrete addresses
/// `addr_1` and `addr_0` depending on a boolean 0/1 subexpression `unit`, return
/// `(cond, addr_1, addr_0)` so the load produces `Select(cond, [addr_1], [addr_0])`.
fn extract_two_valued_addr_with(
    sa: &VmExpr,
    temp_defs: &HashMap<u32, VmExpr>,
) -> Option<(VmExpr, u64, u64)> {
    let expanded = simplify_expr(expand_temp_defs(sa, temp_defs, 0));
    extract_two_valued_addr(&expanded)
}

fn extract_two_valued_addr(sa: &VmExpr) -> Option<(VmExpr, u64, u64)> {
    if let VmExpr::Select(c, t, f, _) = sa
        && let (VmExpr::Const(at, _), VmExpr::Const(af, _)) = (&**t, &**f)
        && at != af
    {
        return Some(((**c).clone(), *at, *af));
    }
    if let Some(res) = extract_flags_word_two_valued(sa) {
        return Some(res);
    }
    let unit = find_bool_unit(sa)?;
    let uw = unit.width().max(1);
    let e1 = simplify_expr(replace_vm_expr(sa.clone(), &unit, &VmExpr::Const(1, uw)));
    let e0 = simplify_expr(replace_vm_expr(sa.clone(), &unit, &VmExpr::Const(0, uw)));
    let (VmExpr::Const(a1, _), VmExpr::Const(a0, _)) = (e1, e0) else {
        return None;
    };
    if a1 == a0 {
        return None;
    }
    let cond = match unit {
        VmExpr::Zext(inner, 1, _) => *inner,
        other if other.width() == 1 => other,
        other => simplify_expr(VmExpr::Cmp(
            CmpOp::Ne,
            Box::new(other),
            Box::new(VmExpr::Const(0, uw)),
            uw,
        )),
    };
    Some((cond, a1, a0))
}

fn is_external_native_func(
    obj: &Obj,
    ctx: &Ctx,
    vm_sec_vma: Option<u64>,
    extra_vmp_vmas: &[u64],
    from_vmexit: bool,
    pc: u64,
) -> bool {
    if obj.sections.iter().any(|s| {
        (is_vm_section_name(&s.name)
            || Some(s.vma) == vm_sec_vma
            || extra_vmp_vmas.contains(&s.vma))
            && s.contains(pc)
    }) {
        return false;
    }
    if !obj.sections.iter().any(|s| s.code && s.contains(pc)) {
        return false;
    }
    let known_func = ctx.starts.binary_search(&pc).is_ok() || (ctx.name_at)(pc).is_some();
    if !known_func && !from_vmexit {
        return false;
    }
    let in_vmp = |t: u64| {
        addr_in_vmp_sec(obj, extra_vmp_vmas, t)
            || obj.sections.iter().any(|s| Some(s.vma) == vm_sec_vma && s.contains(t))
    };
    let bits = if obj.bits64 { 64 } else { 32 };
    let mut cur = pc;
    for _ in 0..4 {
        let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.code && cur >= s.vma && cur < s.vma + s.data.len() as u64)
        else {
            break;
        };
        let off = (cur - sec.vma) as usize;
        let slice = &sec.data[off..sec.data.len().min(off + 256)];
        let mut dec = Decoder::with_ip(bits, slice, cur, DecoderOptions::NONE);
        let mut first_push = false;
        let mut hopped = false;
        let mut real_step = 0usize;
        for _ in 0..48 {
            if !dec.can_decode() {
                break;
            }
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            if matches!(ins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Nop) {
                continue;
            }
            let step = real_step;
            real_step += 1;
            if step == 0 && ins.mnemonic() == Mnemonic::Ret {
                return false;
            }
            if step == 0 && ins.mnemonic() == Mnemonic::Push {
                first_push = true;
            } else if step == 1 && first_push && ins.mnemonic() == Mnemonic::Ret {
                return false;
            }
            if ins.mnemonic() == Mnemonic::Jmp && ins.op0_kind() == OpKind::Register {
                return false;
            }
            if ins.mnemonic() == Mnemonic::Jmp && ins.is_jmp_short_or_near() {
                let t = ins.near_branch_target();
                if in_vmp(t) {
                    return false;
                }
                cur = t;
                hopped = true;
                break;
            }
            if ins.mnemonic() == Mnemonic::Call
                && matches!(
                    ins.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
                && in_vmp(ins.near_branch_target())
            {
                return false;
            }
            if ins.is_jcc_short_or_near() {
                if in_vmp(ins.near_branch_target()) {
                    return false;
                }
                break;
            }
            if matches!(ins.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp) {
                break;
            }
        }
        if !hopped {
            break;
        }
    }
    !dispatcher_like(obj, cur)
}

/// Classify an address `pc` outside `.vmp*` reached via `VMEXIT` (or direct call):
/// - Follows up to 2 direct `jmp` hops (e.g. MSVC `/INCREMENTAL` ILT thunks),
///   returning `None` if a hop enters `.vmp*` (such as `VMProtectDecryptStringA@plt`,
///   which should run concretely inside `m`).
/// - Recognizes ELF PLT / PE IAT indirect `jmp [slot]` stubs as `VmCallee::Named`.
/// - Recognizes real intra-binary native functions as `VmCallee::Addr`.
#[allow(clippy::too_many_arguments)]
fn classify_external_callee(
    obj: &Obj,
    ctx: &Ctx,
    m: &mut Machine<'_>,
    mut target: u64,
    vm_sec_vma: Option<u64>,
    extra_vmp_vmas: &[u64],
    from_vmexit: bool,
    bits: u32,
    ptr_w: u8,
) -> Option<VmCallee> {
    let in_vmp = |t: u64| {
        addr_in_vmp_sec(obj, extra_vmp_vmas, t)
            || obj.sections.iter().any(|s| Some(s.vma) == vm_sec_vma && s.contains(t))
    };
    for _ in 0..3 {
        if in_vmp(target) {
            return None;
        }
        if let Some(tn) = m.vm_thunk_name(target) {
            let bare = tn.split('@').next().unwrap_or(&tn).to_string();
            return Some(VmCallee::Named(bare));
        }
        if let Some(n) = (ctx.name_at)(target)
            && let Some(plt_base) = n.strip_suffix("@plt")
        {
            let bare = plt_base.split('@').next().unwrap_or(plt_base).to_string();
            return Some(VmCallee::Named(bare));
        }
        let mut ib = Vec::with_capacity(16);
        for i in 0..16 {
            match m.vm_read_uint(target + i, 1) {
                Ok(b) => ib.push(b as u8),
                Err(_) => break,
            }
        }
        if ib.is_empty() {
            break;
        }
        let mut dec = Decoder::with_ip(bits, &ib, target, DecoderOptions::NONE);
        let mut ins = dec.decode();
        if matches!(ins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) && dec.can_decode() {
            ins = dec.decode();
        }
        if ins.mnemonic() == Mnemonic::Jmp && ins.is_jmp_short_or_near() {
            target = ins.near_branch_target();
            continue;
        }
        if ins.mnemonic() == Mnemonic::Jmp
            && ins.op0_kind() == OpKind::Memory
            && let Ok(slot) = m.vm_mem_addr(&ins)
        {
            if let Some(sn) = (ctx.slot_name)(slot) {
                let bare = sn
                    .split('@')
                    .next()
                    .unwrap_or(&sn)
                    .strip_prefix("__imp_")
                    .unwrap_or(&sn)
                    .to_string();
                return Some(VmCallee::Named(bare));
            }
            if let Ok(dest) = m.vm_read_uint(slot, ptr_w) {
                if in_vmp(dest) {
                    let mut tb = Vec::with_capacity(16);
                    for i in 0..16 {
                        match m.vm_read_uint(dest + i, 1) {
                            Ok(b) => tb.push(b as u8),
                            Err(_) => break,
                        }
                    }
                    if !tb.is_empty() {
                        let mut tdec = Decoder::with_ip(bits, &tb, dest, DecoderOptions::NONE);
                        let mut tins = tdec.decode();
                        if matches!(tins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32)
                            && tdec.can_decode()
                        {
                            tins = tdec.decode();
                        }
                        if tins.mnemonic() == Mnemonic::Jmp
                            && tins.op0_kind() == OpKind::Memory
                            && let Ok(slot2) = m.vm_mem_addr(&tins)
                        {
                            if let Some(sn2) = (ctx.slot_name)(slot2) {
                                let bare = sn2
                                    .split('@')
                                    .next()
                                    .unwrap_or(&sn2)
                                    .strip_prefix("__imp_")
                                    .unwrap_or(&sn2)
                                    .to_string();
                                return Some(VmCallee::Named(bare));
                            }
                            if let Ok(dest2) = m.vm_read_uint(slot2, ptr_w)
                                && let Some(tn2) = m.vm_thunk_name(dest2)
                            {
                                let bare = tn2.split('@').next().unwrap_or(&tn2).to_string();
                                return Some(VmCallee::Named(bare));
                            }
                        }
                    }
                    return None;
                }
                if let Some(tn) = m.vm_thunk_name(dest) {
                    let bare = tn.split('@').next().unwrap_or(&tn).to_string();
                    return Some(VmCallee::Named(bare));
                }
                if dest != target && dest != ins.next_ip() {
                    target = dest;
                    continue;
                }
            }
        }
        break;
    }
    if !in_vmp(target)
        && is_external_native_func(obj, ctx, vm_sec_vma, extra_vmp_vmas, from_vmexit, target)
    {
        Some(VmCallee::Addr(target))
    } else {
        None
    }
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                for b in c.to_string().as_bytes() {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
        }
    }
    out
}

/// If `addr` points into `"heap"` outside `scratch_range` and holds a readable
/// NUL-terminated ASCII or UTF-16LE string (such as a buffer returned by
/// `VMProtectDecryptStringA`/`W`), return `(raw_text, formatted_c_literal)`.
fn decode_heap_string(
    m: &mut Machine<'_>,
    addr: u64,
    scratch_range: &std::ops::Range<u64>,
    pe: bool,
) -> Option<(String, String)> {
    if addr == 0 || scratch_range.contains(&addr) || !m.vm_is_heap_or_rsoheap(addr) {
        return None;
    }
    let mut bytes = Vec::with_capacity(256);
    for i in 0..256u64 {
        match m.vm_read_uint(addr + i, 1) {
            Ok(b) => bytes.push(b as u8),
            Err(_) => break,
        }
    }
    if let Some(end) = bytes.iter().position(|&c| c == 0) {
        let t = &bytes[..end];
        let printable = t
            .iter()
            .all(|&c| (0x20..0x7f).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r'));
        let letters = t.iter().filter(|c| c.is_ascii_alphabetic()).count();
        if t.len() >= 3 && printable && letters * 2 >= t.len() {
            let raw = String::from_utf8_lossy(t).into_owned();
            let lit = format!("\"{}\"", escape_c_str(&raw));
            return Some((raw, lit));
        }
    }
    let mut units = Vec::new();
    for &pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            let printable = units
                .iter()
                .all(|&c| (0x20..0x7f).contains(&c) || matches!(c, 0x09 | 0x0a | 0x0d));
            let letters = units
                .iter()
                .filter(|&&c| c < 0x80 && (c as u8).is_ascii_alphabetic())
                .count();
            if units.len() >= 3 && printable && letters * 2 >= units.len() {
                let raw = String::from_utf16_lossy(&units);
                let prefix = if pe { "L" } else { "u" };
                let lit = format!("{prefix}\"{}\"", escape_c_str(&raw));
                return Some((raw, lit));
            }
            break;
        }
        units.push(u);
    }
    None
}

fn record_heap_alloc_string(
    m: &mut Machine<'_>,
    addr: u64,
    scratch_range: &std::ops::Range<u64>,
    pe: bool,
    out: &mut Vec<String>,
) {
    if scratch_range.contains(&addr) || !m.vm_is_heap_or_rsoheap(addr) {
        return;
    }
    for back in (0..=32u64).rev() {
        if let Some(c) = addr.checked_sub(back)
            && !scratch_range.contains(&c)
            && m.vm_is_heap_or_rsoheap(c)
            && let Some((raw, _)) = decode_heap_string(m, c, scratch_range, pe)
        {
            if !out.iter().any(|s| s.contains(&raw)) {
                out.retain(|s| !raw.contains(s.as_str()));
                out.push(raw);
            }
            return;
        }
    }
}

/// Flush pending symbolic stores inside caller's local stack frame `(sp_now..entry_sp)`
/// into explicit `VmStmt::Store(StackSlot(off), ...)` statements before a call that
/// receives a pointer into the local stack frame.
fn flush_local_stack_for_call(
    sym: &mut SymShadow,
    sp_now: u64,
    buf_addr: u64,
    entry_sp: u64,
    win64: bool,
    ptr_w: u8,
    stmts_out: &mut Vec<VmStmt>,
) {
    let lo = sp_now.saturating_add(ptr_w as u64).min(buf_addr);
    let hi = entry_sp + if win64 { 40 } else { 0 };
    let mut slots: Vec<(u64, VmExpr, u8)> = sym
        .mem
        .iter()
        .filter(|&(&a, (_, w, idx))| {
            *idx == 0 && a >= lo && a.saturating_add(*w as u64) <= hi && *w <= 8
        })
        .map(|(&a, (e, w, _))| (a, e.clone(), *w))
        .collect();
    slots.sort_unstable_by_key(|x| x.0);
    for (a, e, w) in slots {
        let off = (a as i64).wrapping_sub(entry_sp as i64);
        let se = simplify_expr(coerce_width(e, w));
        if w == 8
            && let VmExpr::Bin(BinOp::Or, lhs, rhs, 8) = &se
            && let VmExpr::Zext(l0, 4, 8) = &**lhs
            && let VmExpr::Bin(BinOp::Shl, z1, sh, 8) = &**rhs
            && matches!(&**sh, VmExpr::Const(32, _))
            && let VmExpr::Zext(l1, 4, 8) = &**z1
        {
            stmts_out.push(VmStmt::Store(
                VmExpr::StackSlot(off, ptr_w),
                simplify_expr((**l0).clone()),
                4,
            ));
            stmts_out.push(VmStmt::Store(
                VmExpr::StackSlot(off + 4, ptr_w),
                simplify_expr((**l1).clone()),
                4,
            ));
        } else {
            stmts_out.push(VmStmt::Store(VmExpr::StackSlot(off, ptr_w), se, w));
        }
        sym.store_mem(a, None, w);
        sym.mark_escaped_stack(a, a.saturating_add(w as u64));
    }
    let esc_hi = buf_addr.saturating_add(256).min(hi);
    for a in buf_addr..esc_hi {
        sym.mem.remove(&a);
    }
    sym.mark_escaped_stack(buf_addr, esc_hi);
}

#[allow(clippy::too_many_arguments)]
fn emit_vmexit_call<A: FnMut(u8) -> u32>(
    obj: &Obj,
    ctx: &Ctx,
    callee: VmCallee,
    m: &mut Machine<'_>,
    sym: &mut SymShadow,
    stmts_out: &mut Vec<VmStmt>,
    alloc_var: &mut A,
    (arg_regs, conv, entry_sp, ptr_w, win64, pe): (&[u8], Conv, u64, u8, bool, bool),
    scratch_range: &std::ops::Range<u64>,
    conc_ret: u64,
    decrypted_strings: &mut Vec<String>,
) -> Option<u64> {
    let sp_now = m.vm_sp();
    let frame_hi = entry_sp + if win64 { 40 } else { 0 };
    let nargs = match &callee {
        VmCallee::Named(n) => infer_call_arity(
            ctx,
            &Callee::Named(n.clone()),
            arg_regs,
            sym,
            m,
            (sp_now, frame_hi, ptr_w, pe),
            scratch_range,
        ),
        VmCallee::Addr(t) => infer_native_arity(
            obj,
            ctx,
            *t,
            arg_regs,
            sym,
            m,
            (sp_now, frame_hi, ptr_w, pe),
            scratch_range,
        ),
    };
    let mut cargs = Vec::with_capacity(nargs);
    let mut stack_ptrs = Vec::new();
    for i in 0..nargs {
        let (ae, stack_ptr) = read_abi_arg(
            ctx,
            m,
            sym,
            (arg_regs, i),
            (sp_now, entry_sp, ptr_w, win64, pe),
            scratch_range,
            decrypted_strings,
        );
        if let Some(p) = stack_ptr {
            stack_ptrs.push(p);
        }
        cargs.push(ae);
    }
    for p in stack_ptrs {
        flush_local_stack_for_call(sym, sp_now, p, entry_sp, win64, ptr_w, stmts_out);
    }
    let vid = alloc_var(ptr_w);
    apply_call_return((obj, ctx, &callee), m, sym, conv, vid, ptr_w, conc_ret);
    stmts_out.push(VmStmt::Call {
        callee,
        args: cargs,
        ret: Some((vid, ptr_w)),
    });
    let sp = m.vm_sp();
    let ret_addr = m.vm_read_uint(sp, ptr_w).ok()?;
    m.vm_set_sp(sp + ptr_w as u64);
    if let Some(pos) = sym.call_rets.iter().rposition(|&ra| ra == ret_addr) {
        sym.call_rets.truncate(pos);
    }
    Some(ret_addr)
}

fn reg_holds_interesting_concrete(
    m: &mut Machine<'_>,
    r: u8,
    (sp_now, entry_sp, ptr_w, pe): (u64, u64, u8, bool),
    scratch_range: &std::ops::Range<u64>,
) -> bool {
    let v = mask(m.vm_reg_u(r), ptr_w);
    (v > sp_now && v < entry_sp && m.vm_region(v) == Some("stack"))
        || decode_heap_string(m, v, scratch_range, pe).is_some()
}

fn infer_call_arity(
    ctx: &Ctx,
    callee: &Callee,
    arg_regs: &[u8],
    sym: &SymShadow,
    m: &mut Machine<'_>,
    frame: (u64, u64, u8, bool),
    scratch_range: &std::ops::Range<u64>,
) -> usize {
    if let Some(p) = ctx.callee_proto(callee) {
        return p.params.len();
    }
    let mut n = 0;
    for (i, r) in arg_regs.iter().enumerate() {
        if sym.regs.contains_key(r) || reg_holds_interesting_concrete(m, *r, frame, scratch_range) {
            n = i + 1;
        }
    }
    n
}

#[allow(clippy::too_many_arguments)]
fn infer_native_arity(
    obj: &Obj,
    ctx: &Ctx,
    target: u64,
    arg_regs: &[u8],
    sym: &SymShadow,
    m: &mut Machine<'_>,
    frame: (u64, u64, u8, bool),
    scratch_range: &std::ops::Range<u64>,
) -> usize {
    if let Some(p) = ctx.callee_proto(&Callee::Addr(target)) {
        return p.params.len();
    }
    if let Some(k) = ctx.known_ref().get(&target) {
        return k.args;
    }
    if let Some(k) = super::cached_summary(obj, ctx, target, 0) {
        return k.args;
    }
    let mut n = 0;
    for (i, r) in arg_regs.iter().enumerate() {
        if sym.regs.contains_key(r) || reg_holds_interesting_concrete(m, *r, frame, scratch_range) {
            n = i + 1;
        }
    }
    n
}

fn read_abi_arg(
    ctx: &Ctx,
    m: &mut Machine<'_>,
    sym: &SymShadow,
    (arg_regs, idx): (&[u8], usize),
    (sp_now, entry_sp, ptr_w, win64, pe): (u64, u64, u8, bool, bool),
    scratch_range: &std::ops::Range<u64>,
    decrypted_strings: &mut Vec<String>,
) -> (VmExpr, Option<u64>) {
    let (sym_e, conc_v) = if idx < arg_regs.len() {
        let r = arg_regs[idx];
        (sym.regs.get(&r).cloned(), mask(m.vm_reg_u(r), ptr_w))
    } else {
        let off = if win64 {
            sp_now + ptr_w as u64 + 32 + ((idx - arg_regs.len()) as u64) * ptr_w as u64
        } else {
            sp_now + ptr_w as u64 + ((idx - arg_regs.len()) as u64) * ptr_w as u64
        };
        (
            sym.load_mem(off, ptr_w),
            mask(m.vm_read_uint(off, ptr_w).unwrap_or(0), ptr_w),
        )
    };
    if let Some(se) = sym_e {
        return (se, None);
    }
    let frame_hi = entry_sp + if win64 { 40 } else { 0 };
    if conc_v > sp_now && conc_v < frame_hi && m.vm_region(conc_v) == Some("stack") {
        let off = (conc_v as i64).wrapping_sub(entry_sp as i64);
        return (VmExpr::StackSlot(off, ptr_w), Some(conc_v));
    }
    if let Some((raw, lit)) = decode_heap_string(m, conc_v, scratch_range, pe) {
        if !decrypted_strings.contains(&raw) {
            decrypted_strings.push(raw);
        }
        return (VmExpr::Literal(lit, ptr_w), None);
    }
    if (ctx.in_image)(conc_v)
        && let Some((s, wide)) = (ctx.string_at)(conc_v)
    {
        let lit = if wide {
            format!("L\"{}\"", escape_c_str(&s))
        } else {
            format!("\"{}\"", escape_c_str(&s))
        };
        return (VmExpr::Literal(lit, ptr_w), None);
    }
    (VmExpr::Const(conc_v, ptr_w), None)
}

fn apply_call_return(
    (obj, ctx, callee): (&Obj, &Ctx, &VmCallee),
    m: &mut Machine<'_>,
    sym: &mut SymShadow,
    conv: Conv,
    ret_var: u32,
    ptr_w: u8,
    conc_ret: u64,
) {
    let summary_clobbers = if let VmCallee::Addr(target) = callee {
        ctx.known_ref()
            .get(target)
            .cloned()
            .or_else(|| super::cached_summary(obj, ctx, *target, 0))
            .map(|s| s.clobbers)
    } else {
        None
    };
    let clobbers = summary_clobbers.unwrap_or_else(|| super::call_regs(conv).0);
    for l in clobbers {
        if let Loc::Reg(r) = l {
            sym.regs.remove(&r);
        }
    }
    m.vm_set_reg_u(x86::RAX, conc_ret);
    sym.regs.insert(x86::RAX, VmExpr::Var(ret_var, ptr_w));
    sym.flags = None;
}

struct EvalEnv<'a, 'b> {
    ctx: &'a Ctx<'a>,
    scratch_range: &'b std::ops::Range<u64>,
    entry_sp: u64,
    ptr_w: u8,
    pe: bool,
    last_bc_read: &'b mut u64,
    saw_float_op: &'b mut bool,
    decrypted_strings: &'b mut Vec<String>,
}

fn eval_sym_flags<A: FnMut(u8) -> u32>(
    e: &Expr,
    m: &mut Machine<'_>,
    sym: &SymShadow,
    env: &mut EvalEnv<'_, '_>,
    stmts_out: &mut Vec<VmStmt>,
    alloc_var: &mut A,
) -> Option<(FlagOp, VmExpr, VmExpr, u8)> {
    match e {
        Expr::Loc(Loc::Flags) => sym.flags.clone(),
        Expr::Flags(op, a, b, w) => {
            if *op == FlagOp::FCmp {
                *env.saw_float_op = true;
            }
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var);
            let sb = eval_sym_expr(b, m, sym, env, stmts_out, alloc_var);
            if sa.is_none() && sb.is_none() {
                return None;
            }
            let ca = m.vm_eval_u(a).unwrap_or(0);
            let cb = m.vm_eval_u(b).unwrap_or(0);
            if *op == FlagOp::FCmp {
                let ea = sa.unwrap_or_else(|| VmExpr::FConst(mask(ca, *w), *w));
                let eb = sb.unwrap_or_else(|| VmExpr::FConst(mask(cb, *w), *w));
                return Some((*op, simplify_expr(ea), simplify_expr(eb), *w));
            }
            let ea = sa.unwrap_or_else(|| VmExpr::Const(mask(ca, *w), *w));
            let eb = sb.unwrap_or_else(|| VmExpr::Const(mask(cb, *w), *w));
            Some((
                *op,
                simplify_expr(coerce_width(ea, *w)),
                simplify_expr(coerce_width(eb, *w)),
                *w,
            ))
        }
        Expr::Select(c, x, y) => {
            if m.vm_eval_u(c).unwrap_or(0) & 1 != 0 {
                eval_sym_flags(x, m, sym, env, stmts_out, alloc_var)
            } else {
                eval_sym_flags(y, m, sym, env, stmts_out, alloc_var)
            }
        }
        _ => None,
    }
}

fn eval_sym_cond(cc: Cc, sf: &(FlagOp, VmExpr, VmExpr, u8)) -> Option<VmExpr> {
    let (fop, a, b, w) = sf;
    let cmp_op = match fop {
        FlagOp::Sub => match cc {
            Cc::E => CmpOp::Eq,
            Cc::Ne => CmpOp::Ne,
            Cc::B => CmpOp::Ult,
            Cc::Ae => CmpOp::Uge,
            Cc::Be => CmpOp::Ule,
            Cc::A => CmpOp::Ugt,
            Cc::L => CmpOp::Lt,
            Cc::Ge => CmpOp::Ge,
            Cc::Le => CmpOp::Le,
            Cc::G => CmpOp::Gt,
            Cc::S => CmpOp::Lt,
            Cc::Ns => CmpOp::Ge,
            _ => return None,
        },
        FlagOp::Logic | FlagOp::LogicR | FlagOp::ResultOnly => {
            let zero = VmExpr::Const(0, *w);
            let val = if *fop == FlagOp::Logic && a != b {
                simplify_expr(VmExpr::Bin(
                    BinOp::And,
                    Box::new(a.clone()),
                    Box::new(b.clone()),
                    *w,
                ))
            } else {
                a.clone()
            };
            let op = match cc {
                Cc::E => CmpOp::Eq,
                Cc::Ne => CmpOp::Ne,
                Cc::S | Cc::L => CmpOp::Lt,
                Cc::Ns | Cc::Ge => CmpOp::Ge,
                Cc::Le => CmpOp::Le,
                Cc::G => CmpOp::Gt,
                _ => return None,
            };
            return Some(simplify_expr(VmExpr::Cmp(
                op,
                Box::new(val),
                Box::new(zero),
                *w,
            )));
        }
        FlagOp::SubR => {
            // FlagOp::SubR holds (r = a - b, b), so original lhs = r + b.
            let orig_a = simplify_expr(VmExpr::Bin(
                BinOp::Add,
                Box::new(a.clone()),
                Box::new(b.clone()),
                *w,
            ));
            let op = match cc {
                Cc::E => CmpOp::Eq,
                Cc::Ne => CmpOp::Ne,
                Cc::B => CmpOp::Ult,
                Cc::Ae => CmpOp::Uge,
                Cc::Be => CmpOp::Ule,
                Cc::A => CmpOp::Ugt,
                Cc::L => CmpOp::Lt,
                Cc::Ge => CmpOp::Ge,
                Cc::Le => CmpOp::Le,
                Cc::G => CmpOp::Gt,
                _ => return None,
            };
            return Some(simplify_expr(VmExpr::Cmp(
                op,
                Box::new(orig_a),
                Box::new(b.clone()),
                *w,
            )));
        }
        FlagOp::AddR => {
            let zero = VmExpr::Const(0, *w);
            let op = match cc {
                Cc::E => CmpOp::Eq,
                Cc::Ne => CmpOp::Ne,
                Cc::S => CmpOp::Lt,
                Cc::Ns => CmpOp::Ge,
                _ => return None,
            };
            return Some(simplify_expr(VmExpr::Cmp(
                op,
                Box::new(a.clone()),
                Box::new(zero),
                *w,
            )));
        }
        FlagOp::FCmp => match cc {
            Cc::E => CmpOp::Eq,
            Cc::Ne => CmpOp::Ne,
            Cc::B => CmpOp::FLt,
            Cc::Ae => CmpOp::FGe,
            Cc::Be => CmpOp::FLe,
            Cc::A => CmpOp::FGt,
            _ => return None,
        },
        _ => return None,
    };
    Some(simplify_expr(VmExpr::Cmp(
        cmp_op,
        Box::new(a.clone()),
        Box::new(b.clone()),
        *w,
    )))
}

fn is_sign_ext_64(hi: &VmExpr, lo: &VmExpr) -> bool {
    let pos = simplify_expr(replace_vm_expr(
        hi.clone(),
        lo,
        &VmExpr::Const(0x1234_5678_9abc_def0, 8),
    ));
    let neg = simplify_expr(replace_vm_expr(
        hi.clone(),
        lo,
        &VmExpr::Const(0xfedc_ba98_7654_3210, 8),
    ));
    matches!(
        (pos, neg),
        (VmExpr::Const(0, _), VmExpr::Const(u64::MAX, _))
    )
}

fn is_zero_64(hi: &VmExpr, lo: &VmExpr) -> bool {
    let pos = simplify_expr(replace_vm_expr(
        hi.clone(),
        lo,
        &VmExpr::Const(0x1234_5678_9abc_def0, 8),
    ));
    let neg = simplify_expr(replace_vm_expr(
        hi.clone(),
        lo,
        &VmExpr::Const(0xfedc_ba98_7654_3210, 8),
    ));
    matches!((pos, neg), (VmExpr::Const(0, _), VmExpr::Const(0, _)))
}

fn eval_sym_expr<A: FnMut(u8) -> u32>(
    e: &Expr,
    m: &mut Machine<'_>,
    sym: &SymShadow,
    env: &mut EvalEnv<'_, '_>,
    stmts_out: &mut Vec<VmStmt>,
    alloc_var: &mut A,
) -> Option<VmExpr> {
    let res = eval_sym_expr_inner(e, m, sym, env, stmts_out, alloc_var)?;
    if matches!(res, VmExpr::Const(..) | VmExpr::FConst(..)) {
        None
    } else {
        Some(res)
    }
}

fn eval_sym_expr_inner<A: FnMut(u8) -> u32>(
    e: &Expr,
    m: &mut Machine<'_>,
    sym: &SymShadow,
    env: &mut EvalEnv<'_, '_>,
    stmts_out: &mut Vec<VmStmt>,
    alloc_var: &mut A,
) -> Option<VmExpr> {
    match e {
        Expr::Const(..) | Expr::Global(..) => None,
        Expr::FConst(..) => {
            *env.saw_float_op = true;
            None
        }
        Expr::Loc(l) => match l {
            Loc::Reg(r) | Loc::Web(r, _) => sym.regs.get(r).cloned(),
            Loc::Temp(t) => sym.temps.get(t).cloned(),
            _ => None,
        },
        Expr::Bits(inner, w, is_float) => {
            if *is_float {
                *env.saw_float_op = true;
            }
            let sa = eval_sym_expr(inner, m, sym, env, stmts_out, alloc_var)?;
            if *is_float {
                if *w < sa.width() && sa.width() <= 8 {
                    Some(simplify_expr(VmExpr::Trunc(Box::new(sa), *w)))
                } else {
                    Some(sa)
                }
            } else {
                Some(coerce_width(sa, *w))
            }
        }
        Expr::IntToFloat(a, from, to) => {
            *env.saw_float_op = true;
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(VmExpr::Cast(VmCast::IntToFloat, Box::new(sa), *from, *to))
        }
        Expr::FloatToInt(a, from, to) => {
            *env.saw_float_op = true;
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(VmExpr::Cast(VmCast::FloatToInt, Box::new(sa), *from, *to))
        }
        Expr::FloatToFloat(a, from, to) => {
            *env.saw_float_op = true;
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(VmExpr::Cast(VmCast::FloatToFloat, Box::new(sa), *from, *to))
        }
        Expr::Load(addr_e, w, is_float) => {
            if *is_float {
                *env.saw_float_op = true;
            }
            let conc_addr = m.vm_eval_u(addr_e).ok()?;
            record_heap_alloc_string(
                m,
                conc_addr,
                env.scratch_range,
                env.pe,
                env.decrypted_strings,
            );
            let sym_addr = eval_sym_expr(addr_e, m, sym, env, stmts_out, alloc_var);
            if sym_addr.is_none() && m.vm_region(conc_addr) == Some("binary") && *w == 1 {
                *env.last_bc_read = conc_addr;
            }
            if let Some(ref sa) = sym_addr {
                let is_prog_ptr = env.scratch_range.contains(&conc_addr)
                    || !matches!(m.vm_region(conc_addr), Some("stack") | Some("binary"));
                if is_prog_ptr {
                    let vid = alloc_var(*w);
                    stmts_out.push(VmStmt::Assign(
                        vid,
                        *w,
                        VmExpr::Load(Box::new(simplify_expr(sa.clone())), *w),
                    ));
                    return Some(VmExpr::Var(vid, *w));
                }
                if let Some((cond, a1, a0)) = extract_two_valued_addr_with(sa, &sym.temp_defs)
                    && m.vm_region(a1).is_some()
                    && m.vm_region(a0).is_some()
                {
                    let v1 = sym.load_mem(a1, *w).unwrap_or_else(|| {
                        VmExpr::Const(mask(m.vm_read_uint(a1, *w).unwrap_or(0), *w), *w)
                    });
                    let v0 = sym.load_mem(a0, *w).unwrap_or_else(|| {
                        VmExpr::Const(mask(m.vm_read_uint(a0, *w).unwrap_or(0), *w), *w)
                    });
                    return Some(simplify_expr(VmExpr::Select(
                        Box::new(cond),
                        Box::new(coerce_width(v1, *w)),
                        Box::new(coerce_width(v0, *w)),
                        *w,
                    )));
                }
            }
            if let Some(se) = sym.load_mem(conc_addr, *w) {
                return Some(se);
            }
            if sym_addr.is_none()
                && sym.is_escaped_stack(conc_addr, *w)
                && *w <= 8
            {
                let cv = m.vm_read_uint(conc_addr, *w).unwrap_or(0);
                if !m.vm_is_stack_canary(cv, *w) {
                    let off = (conc_addr as i64).wrapping_sub(env.entry_sp as i64);
                    let vid = alloc_var(*w);
                    stmts_out.push(VmStmt::Assign(
                        vid,
                        *w,
                        VmExpr::Load(Box::new(VmExpr::StackSlot(off, env.ptr_w)), *w),
                    ));
                    return Some(VmExpr::Var(vid, *w));
                }
            }
            if sym_addr.is_none()
                && *w == env.ptr_w
                && m.vm_region(conc_addr) == Some("binary")
                && let Some(sym_name) = (env.ctx.name_at)(conc_addr)
                && matches!(
                    sym_name.split('@').next().unwrap_or(&sym_name),
                    "stdin" | "stdout" | "stderr"
                )
            {
                return Some(VmExpr::Load(
                    Box::new(VmExpr::Global(conc_addr, env.ptr_w)),
                    *w,
                ));
            }
            None
        }
        Expr::Bin(op, a, b, w) => {
            let is_fop = matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv);
            if is_fop {
                *env.saw_float_op = true;
            }
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var);
            let sb = eval_sym_expr(b, m, sym, env, stmts_out, alloc_var);
            if sa.is_none() && sb.is_none() {
                return None;
            }
            // Short-circuit masking/multiplying by concrete 0 so concrete register clearing drops taint!
            if matches!(op, BinOp::And | BinOp::Mul) {
                let ca = if sa.is_none() { m.vm_eval_u(a).ok() } else { None };
                let cb = if sb.is_none() { m.vm_eval_u(b).ok() } else { None };
                if ca.is_some_and(|v| mask(v, *w) == 0) || cb.is_some_and(|v| mask(v, *w) == 0) {
                    return None;
                }
            }
            if matches!(op, BinOp::Xor | BinOp::Sub) && sa.is_some() && sa == sb {
                return None;
            }
            let ca = m.vm_eval_u(a).unwrap_or(0);
            let cb = m.vm_eval_u(b).unwrap_or(0);
            if is_fop {
                let ea = sa.unwrap_or_else(|| VmExpr::FConst(mask(ca, *w), *w));
                let eb = sb.unwrap_or_else(|| VmExpr::FConst(mask(cb, *w), *w));
                return Some(simplify_expr(VmExpr::Bin(
                    *op,
                    Box::new(ea),
                    Box::new(eb),
                    *w,
                )));
            }
            let ea = sa.unwrap_or_else(|| VmExpr::Const(mask(ca, *w), *w));
            let eb = sb.unwrap_or_else(|| VmExpr::Const(mask(cb, *w), *w));
            let res = simplify_expr(VmExpr::Bin(
                *op,
                Box::new(coerce_width(ea, *w)),
                Box::new(coerce_width(eb, *w)),
                *w,
            ));
            if matches!(res, VmExpr::Const(..)) {
                return None;
            }
            Some(res)
        }
        Expr::Neg(a, w) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::Neg(
                Box::new(coerce_width(sa, *w)),
                *w,
            )))
        }
        Expr::Not(a, w) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::Not(
                Box::new(coerce_width(sa, *w)),
                *w,
            )))
        }
        Expr::LNot(a) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::LNot(Box::new(sa))))
        }
        Expr::Trunc(a, w) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::Trunc(Box::new(sa), *w)))
        }
        Expr::Zext(a, from, to) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::Zext(Box::new(sa), *from, *to)))
        }
        Expr::Sext(a, from, to) => {
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var)?;
            Some(simplify_expr(VmExpr::Sext(Box::new(sa), *from, *to)))
        }
        Expr::Cmp(op, a, b, w) => {
            let is_fcmp = matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe);
            if is_fcmp {
                *env.saw_float_op = true;
            }
            let sa = eval_sym_expr(a, m, sym, env, stmts_out, alloc_var);
            let sb = eval_sym_expr(b, m, sym, env, stmts_out, alloc_var);
            if sa.is_none() && sb.is_none() {
                return None;
            }
            let ca = m.vm_eval_u(a).unwrap_or(0);
            let cb = m.vm_eval_u(b).unwrap_or(0);
            if is_fcmp {
                let ea = sa.unwrap_or_else(|| VmExpr::FConst(mask(ca, *w), *w));
                let eb = sb.unwrap_or_else(|| VmExpr::FConst(mask(cb, *w), *w));
                return Some(simplify_expr(VmExpr::Cmp(
                    *op,
                    Box::new(ea),
                    Box::new(eb),
                    *w,
                )));
            }
            let ea = sa.unwrap_or_else(|| VmExpr::Const(mask(ca, *w), *w));
            let eb = sb.unwrap_or_else(|| VmExpr::Const(mask(cb, *w), *w));
            Some(simplify_expr(VmExpr::Cmp(
                *op,
                Box::new(coerce_width(ea, *w)),
                Box::new(coerce_width(eb, *w)),
                *w,
            )))
        }
        Expr::Cond(cc, f) => {
            let sf = match &**f {
                Expr::Loc(Loc::Flags) => sym.flags.clone(),
                other => eval_sym_flags(other, m, sym, env, stmts_out, alloc_var),
            }?;
            eval_sym_cond(*cc, &sf)
        }
        Expr::Select(c, t, f) => {
            let sc = eval_sym_expr(c, m, sym, env, stmts_out, alloc_var);
            if let Some(cond) = sc {
                let st = eval_sym_expr(t, m, sym, env, stmts_out, alloc_var);
                let sf = eval_sym_expr(f, m, sym, env, stmts_out, alloc_var);
                let w = t.width().max(f.width()).max(1);
                let ct = m.vm_eval_u(t).unwrap_or(0);
                let cf = m.vm_eval_u(f).unwrap_or(0);
                let float_arms = st.as_ref().is_some_and(VmExpr::is_float)
                    || sf.as_ref().is_some_and(VmExpr::is_float);
                if float_arms {
                    let et = st.unwrap_or_else(|| VmExpr::FConst(mask(ct, w), w));
                    let ef = sf.unwrap_or_else(|| VmExpr::FConst(mask(cf, w), w));
                    return Some(simplify_expr(VmExpr::Select(
                        Box::new(cond),
                        Box::new(et),
                        Box::new(ef),
                        w,
                    )));
                }
                let et = st.unwrap_or_else(|| VmExpr::Const(mask(ct, w), w));
                let ef = sf.unwrap_or_else(|| VmExpr::Const(mask(cf, w), w));
                Some(simplify_expr(VmExpr::Select(
                    Box::new(cond),
                    Box::new(coerce_width(et, w)),
                    Box::new(coerce_width(ef, w)),
                    w,
                )))
            } else if m.vm_eval_u(c).unwrap_or(0) != 0 {
                eval_sym_expr(t, m, sym, env, stmts_out, alloc_var)
            } else {
                eval_sym_expr(f, m, sym, env, stmts_out, alloc_var)
            }
        }
        Expr::Call(callee, args) => match &**callee {
            Callee::Named(n) if n == "__readeflags" => {
                let (op, a, b, w) = sym.flags.clone()?;
                Some(VmExpr::FlagsWord(op, Box::new(a), Box::new(b), w))
            }
            Callee::Named(n) if n == "__lahf" => {
                let (op, a, b, w) = sym.flags.clone()?;
                Some(VmExpr::Trunc(
                    Box::new(VmExpr::FlagsWord(op, Box::new(a), Box::new(b), w)),
                    1,
                ))
            }
            Callee::Named(n) if n == "__cf" => {
                let sf = sym.flags.clone()?;
                eval_sym_cond(Cc::B, &sf)
            }
            Callee::Named(n)
                if matches!(
                    n.as_str(),
                    "__udiv128_q" | "__udiv128_r" | "__idiv128_q" | "__idiv128_r"
                ) && args.len() == 3 =>
            {
                let signed = n.starts_with("__idiv");
                let shi = eval_sym_expr(&args[0], m, sym, env, stmts_out, alloc_var);
                let slo = eval_sym_expr(&args[1], m, sym, env, stmts_out, alloc_var);
                let sd = eval_sym_expr(&args[2], m, sym, env, stmts_out, alloc_var);
                if shi.is_none() && slo.is_none() && sd.is_none() {
                    return None;
                }
                let chi = m.vm_eval_u(&args[0]).unwrap_or(0);
                let clo = m.vm_eval_u(&args[1]).unwrap_or(0);
                let cd = m.vm_eval_u(&args[2]).unwrap_or(1);
                let ea = simplify_expr(coerce_width(slo.unwrap_or(VmExpr::Const(clo, 8)), 8));
                let eb = simplify_expr(coerce_width(sd.unwrap_or(VmExpr::Const(cd, 8)), 8));
                let ok_64 = if signed {
                    match &shi {
                        None => chi == ((clo as i64) >> 63) as u64,
                        Some(h) => {
                            let h_exp = simplify_expr(expand_temp_defs(h, &sym.temp_defs, 0));
                            let lo_exp = simplify_expr(expand_temp_defs(&ea, &sym.temp_defs, 0));
                            is_sign_ext_64(&h_exp, &lo_exp) || is_sign_ext_64(h, &ea)
                        }
                    }
                } else {
                    match &shi {
                        None => chi == 0,
                        Some(h) => {
                            let h_exp = simplify_expr(expand_temp_defs(h, &sym.temp_defs, 0));
                            let lo_exp = simplify_expr(expand_temp_defs(&ea, &sym.temp_defs, 0));
                            is_zero_64(&h_exp, &lo_exp)
                        }
                    }
                };
                if ok_64 {
                    let op = match (signed, n.ends_with("_q")) {
                        (false, true) => BinOp::UDiv,
                        (false, false) => BinOp::URem,
                        (true, true) => BinOp::SDiv,
                        (true, false) => BinOp::SRem,
                    };
                    Some(simplify_expr(VmExpr::Bin(op, Box::new(ea), Box::new(eb), 8)))
                } else {
                    None
                }
            }
            Callee::Named(n) if n == "_mm_shuffle_epi32" && args.len() == 2 => {
                let sa = eval_sym_expr(&args[0], m, sym, env, stmts_out, alloc_var)?;
                let imm = m.vm_eval_u(&args[1]).ok()? as u8;
                let lane = |idx: u8| -> VmExpr {
                    match idx & 3 {
                        0 => simplify_expr(VmExpr::Trunc(Box::new(coerce_width(sa.clone(), 8)), 4)),
                        1 => simplify_expr(VmExpr::Trunc(
                            Box::new(VmExpr::Bin(
                                BinOp::Shr,
                                Box::new(coerce_width(sa.clone(), 8)),
                                Box::new(VmExpr::Const(32, 8)),
                                8,
                            )),
                            4,
                        )),
                        _ => VmExpr::Const(0, 4),
                    }
                };
                let l0 = lane(imm);
                let l1 = lane(imm >> 2);
                Some(simplify_expr(VmExpr::Bin(
                    BinOp::Or,
                    Box::new(VmExpr::Zext(Box::new(l0), 4, 8)),
                    Box::new(VmExpr::Bin(
                        BinOp::Shl,
                        Box::new(VmExpr::Zext(Box::new(l1), 4, 8)),
                        Box::new(VmExpr::Const(32, 8)),
                        8,
                    )),
                    8,
                )))
            }
            Callee::Named(n)
                if matches!(n.as_str(), "_mm_add_epi32" | "_mm_sub_epi32") && args.len() == 2 =>
            {
                let sa = eval_sym_expr(&args[0], m, sym, env, stmts_out, alloc_var);
                let sb = eval_sym_expr(&args[1], m, sym, env, stmts_out, alloc_var);
                if sa.is_none() && sb.is_none() {
                    return None;
                }
                let ca = m.vm_eval_u(&args[0]).unwrap_or(0);
                let cb = m.vm_eval_u(&args[1]).unwrap_or(0);
                let ea = coerce_width(sa.unwrap_or(VmExpr::Const(ca, 8)), 8);
                let eb = coerce_width(sb.unwrap_or(VmExpr::Const(cb, 8)), 8);
                let op = if n == "_mm_add_epi32" {
                    BinOp::Add
                } else {
                    BinOp::Sub
                };
                let lane_of = |e: &VmExpr, hi: bool| -> VmExpr {
                    if hi {
                        simplify_expr(VmExpr::Trunc(
                            Box::new(VmExpr::Bin(
                                BinOp::Shr,
                                Box::new(e.clone()),
                                Box::new(VmExpr::Const(32, 8)),
                                8,
                            )),
                            4,
                        ))
                    } else {
                        simplify_expr(VmExpr::Trunc(Box::new(e.clone()), 4))
                    }
                };
                let l0 = simplify_expr(VmExpr::Bin(
                    op,
                    Box::new(lane_of(&ea, false)),
                    Box::new(lane_of(&eb, false)),
                    4,
                ));
                let l1 = simplify_expr(VmExpr::Bin(
                    op,
                    Box::new(lane_of(&ea, true)),
                    Box::new(lane_of(&eb, true)),
                    4,
                ));
                Some(simplify_expr(VmExpr::Bin(
                    BinOp::Or,
                    Box::new(VmExpr::Zext(Box::new(l0), 4, 8)),
                    Box::new(VmExpr::Bin(
                        BinOp::Shl,
                        Box::new(VmExpr::Zext(Box::new(l1), 4, 8)),
                        Box::new(VmExpr::Const(32, 8)),
                        8,
                    )),
                    8,
                )))
            }
            Callee::Named(n) if n == "__x86_shift" && args.len() == 4 => {
                let op = m.vm_eval_u(&args[0]).ok()?;
                let w0 = (m.vm_eval_u(&args[3]).ok()? as u8).clamp(1, 8);
                let cnt_mask = if w0 == 8 { 63u64 } else { 31u64 };
                let bits = (w0 as u64) * 8;
                let sa = eval_sym_expr(&args[1], m, sym, env, stmts_out, alloc_var);
                let sb = eval_sym_expr(&args[2], m, sym, env, stmts_out, alloc_var);
                let ca = mask(m.vm_eval_u(&args[1]).unwrap_or(0), w0);
                let cb = m.vm_eval_u(&args[2]).unwrap_or(0) & cnt_mask;
                if sb.is_none() && cb == 0 {
                    return sa.map(|e| {
                        simplify_expr(VmExpr::Zext(Box::new(coerce_width(e, w0)), w0, 8))
                    });
                }
                if sa.is_none() && sb.is_none() {
                    return None;
                }
                let ea = coerce_width(sa.unwrap_or(VmExpr::Const(ca, w0)), w0);
                let eb = match sb {
                    Some(e) => simplify_expr(VmExpr::Bin(
                        BinOp::And,
                        Box::new(coerce_width(e, w0)),
                        Box::new(VmExpr::Const(cnt_mask, w0)),
                        w0,
                    )),
                    None => VmExpr::Const(cb, w0),
                };
                let bin_op = match op {
                    0 => BinOp::Shl,
                    1 => BinOp::Shr,
                    2 => BinOp::Sar,
                    3 => {
                        if let VmExpr::Const(k, _) = eb {
                            let rk = k % bits;
                            let res = if rk == 0 {
                                ea
                            } else {
                                VmExpr::Bin(
                                    BinOp::Or,
                                    Box::new(VmExpr::Bin(
                                        BinOp::Shl,
                                        Box::new(ea.clone()),
                                        Box::new(VmExpr::Const(rk, w0)),
                                        w0,
                                    )),
                                    Box::new(VmExpr::Bin(
                                        BinOp::Shr,
                                        Box::new(ea),
                                        Box::new(VmExpr::Const(bits - rk, w0)),
                                        w0,
                                    )),
                                    w0,
                                )
                            };
                            return Some(simplify_expr(VmExpr::Zext(
                                Box::new(simplify_expr(res)),
                                w0,
                                8,
                            )));
                        }
                        BinOp::Rol
                    }
                    _ => {
                        if let VmExpr::Const(k, _) = eb {
                            let rk = k % bits;
                            let res = if rk == 0 {
                                ea
                            } else {
                                VmExpr::Bin(
                                    BinOp::Or,
                                    Box::new(VmExpr::Bin(
                                        BinOp::Shr,
                                        Box::new(ea.clone()),
                                        Box::new(VmExpr::Const(rk, w0)),
                                        w0,
                                    )),
                                    Box::new(VmExpr::Bin(
                                        BinOp::Shl,
                                        Box::new(ea),
                                        Box::new(VmExpr::Const(bits - rk, w0)),
                                        w0,
                                    )),
                                    w0,
                                )
                            };
                            return Some(simplify_expr(VmExpr::Zext(
                                Box::new(simplify_expr(res)),
                                w0,
                                8,
                            )));
                        }
                        BinOp::Ror
                    }
                };
                let res = simplify_expr(VmExpr::Bin(bin_op, Box::new(ea), Box::new(eb), w0));
                Some(simplify_expr(VmExpr::Zext(Box::new(res), w0, 8)))
            }
            Callee::Named(n) if n == "__x86_dshift" && args.len() == 5 => {
                let right = m.vm_eval_u(&args[0]).ok()? == 1;
                let w0 = (m.vm_eval_u(&args[4]).ok()? as u8).clamp(2, 8);
                let cnt_mask = if w0 == 8 { 63u64 } else { 31u64 };
                let bits = (w0 as u64) * 8;
                let sa = eval_sym_expr(&args[1], m, sym, env, stmts_out, alloc_var);
                let sb = eval_sym_expr(&args[2], m, sym, env, stmts_out, alloc_var);
                let sc = eval_sym_expr(&args[3], m, sym, env, stmts_out, alloc_var);
                let ca = mask(m.vm_eval_u(&args[1]).unwrap_or(0), w0);
                let cb = mask(m.vm_eval_u(&args[2]).unwrap_or(0), w0);
                let cc = m.vm_eval_u(&args[3]).unwrap_or(0) & cnt_mask;
                if sc.is_none() && cc == 0 {
                    return sa.map(|e| {
                        simplify_expr(VmExpr::Zext(Box::new(coerce_width(e, w0)), w0, 8))
                    });
                }
                if sa.is_none() && sb.is_none() && sc.is_none() {
                    return None;
                }
                let ea = coerce_width(sa.unwrap_or(VmExpr::Const(ca, w0)), w0);
                let eb = coerce_width(sb.unwrap_or(VmExpr::Const(cb, w0)), w0);
                let res = if let Some(ce) = sc {
                    let ec = simplify_expr(VmExpr::Bin(
                        BinOp::And,
                        Box::new(coerce_width(ce, w0)),
                        Box::new(VmExpr::Const(cnt_mask, w0)),
                        w0,
                    ));
                    if matches!(eb, VmExpr::Const(0, _)) {
                        VmExpr::Bin(
                            if right { BinOp::Shr } else { BinOp::Shl },
                            Box::new(ea),
                            Box::new(ec),
                            w0,
                        )
                    } else if ea == eb {
                        VmExpr::Bin(
                            if right { BinOp::Ror } else { BinOp::Rol },
                            Box::new(ea),
                            Box::new(ec),
                            w0,
                        )
                    } else {
                        let (op_a, op_b) = if right {
                            (BinOp::Shr, BinOp::Shl)
                        } else {
                            (BinOp::Shl, BinOp::Shr)
                        };
                        let b1 = VmExpr::Bin(
                            op_b,
                            Box::new(eb),
                            Box::new(VmExpr::Const(1, w0)),
                            w0,
                        );
                        let rem = VmExpr::Bin(
                            BinOp::Sub,
                            Box::new(VmExpr::Const(bits - 1, w0)),
                            Box::new(ec.clone()),
                            w0,
                        );
                        VmExpr::Bin(
                            BinOp::Or,
                            Box::new(VmExpr::Bin(op_a, Box::new(ea), Box::new(ec), w0)),
                            Box::new(VmExpr::Bin(op_b, Box::new(b1), Box::new(rem), w0)),
                            w0,
                        )
                    }
                } else if cc == bits {
                    eb
                } else {
                    let (first, second, k) = if cc < bits {
                        (ea, eb, cc)
                    } else {
                        (eb, ea, cc - bits)
                    };
                    let (op_a, op_b) = if right {
                        (BinOp::Shr, BinOp::Shl)
                    } else {
                        (BinOp::Shl, BinOp::Shr)
                    };
                    VmExpr::Bin(
                        BinOp::Or,
                        Box::new(VmExpr::Bin(
                            op_a,
                            Box::new(first),
                            Box::new(VmExpr::Const(k, w0)),
                            w0,
                        )),
                        Box::new(VmExpr::Bin(
                            op_b,
                            Box::new(second),
                            Box::new(VmExpr::Const(bits - k, w0)),
                            w0,
                        )),
                        w0,
                    )
                };
                let res = simplify_expr(res);
                Some(simplify_expr(VmExpr::Zext(Box::new(res), w0, 8)))
            }
            _ => None,
        },
        _ => None,
    }
}

fn expr_reads_local_stack(e: &VmExpr) -> bool {
    match e {
        VmExpr::Load(a, _) => matches!(&**a, VmExpr::StackSlot(off, _) if *off < 0) || expr_reads_local_stack(a),
        VmExpr::Cast(_, a, ..)
        | VmExpr::Neg(a, _)
        | VmExpr::Not(a, _)
        | VmExpr::LNot(a)
        | VmExpr::Trunc(a, _)
        | VmExpr::Zext(a, ..)
        | VmExpr::Sext(a, ..) => expr_reads_local_stack(a),
        VmExpr::Bin(_, a, b, _) | VmExpr::Cmp(_, a, b, _) | VmExpr::FlagsWord(_, a, b, _) => {
            expr_reads_local_stack(a) || expr_reads_local_stack(b)
        }
        VmExpr::Select(c, a, b, _) => {
            expr_reads_local_stack(c) || expr_reads_local_stack(a) || expr_reads_local_stack(b)
        }
        _ => false,
    }
}

/// Optimize `VmFunc`: simplify expressions and eliminate dead `VmVar` assignments
/// (such as discarded VM flag pops or scratch registers promoted during loop detection).
pub fn simplify_vm_func(vf: &mut VmFunc) {
    for blk in &mut vf.blocks {
        for s in &mut blk.stmts {
            match s {
                VmStmt::Assign(_, w, e) => *e = coerce_width(simplify_expr(e.clone()), *w),
                VmStmt::Store(a, v, w) => {
                    *a = simplify_expr(a.clone());
                    *v = coerce_width(simplify_expr(v.clone()), *w);
                }
                VmStmt::Call { args, .. } => {
                    for a in args {
                        *a = simplify_expr(a.clone());
                    }
                }
                VmStmt::Branch(c, ..) => *c = simplify_expr(c.clone()),
                VmStmt::Return(Some(e)) => *e = simplify_expr(e.clone()),
                VmStmt::Return(None) | VmStmt::Jump(_) => {}
            }
        }
        // In any block ending with `Return`, local stack frame (`StackSlot(off)` with `off < 0`)
        // stores occurring after the last `Call` and last local-stack `Load` are dead
        // (e.g. `VMEXIT` scratch register-restore spills into a popped local frame).
        if matches!(blk.stmts.last(), Some(VmStmt::Return(_))) {
            let mut seen_call_or_stack_load = false;
            let mut keep = vec![true; blk.stmts.len()];
            for idx in (0..blk.stmts.len()).rev() {
                match &blk.stmts[idx] {
                    VmStmt::Return(Some(e)) => {
                        if expr_reads_local_stack(e) {
                            seen_call_or_stack_load = true;
                        }
                    }
                    VmStmt::Call { .. } => {
                        seen_call_or_stack_load = true;
                    }
                    VmStmt::Assign(_, _, rhs) => {
                        if expr_reads_local_stack(rhs) {
                            seen_call_or_stack_load = true;
                        }
                    }
                    VmStmt::Store(addr, val, _) => {
                        if !seen_call_or_stack_load
                            && matches!(addr, VmExpr::StackSlot(off, _) if *off < 0)
                        {
                            keep[idx] = false;
                        } else if expr_reads_local_stack(addr) || expr_reads_local_stack(val) {
                            seen_call_or_stack_load = true;
                        }
                    }
                    VmStmt::Branch(c, ..) => {
                        if expr_reads_local_stack(c) {
                            seen_call_or_stack_load = true;
                        }
                    }
                    VmStmt::Return(None) | VmStmt::Jump(_) => {}
                }
            }
            let mut it = keep.into_iter();
            blk.stmts.retain(|_| it.next().unwrap_or(true));
        }
    }

    // Backwards liveness fixed-point to eliminate dead variables (including self-referential dead phis).
    let mut live: HashSet<u32> = HashSet::new();
    for blk in &vf.blocks {
        for s in &blk.stmts {
            match s {
                VmStmt::Store(a, v, _) => {
                    a.collect_vars(&mut live);
                    v.collect_vars(&mut live);
                }
                VmStmt::Call { args, .. } => {
                    for a in args {
                        a.collect_vars(&mut live);
                    }
                }
                VmStmt::Branch(c, ..) => c.collect_vars(&mut live),
                VmStmt::Return(Some(e)) => e.collect_vars(&mut live),
                _ => {}
            }
        }
    }
    loop {
        let before = live.len();
        for blk in &vf.blocks {
            for s in &blk.stmts {
                if let VmStmt::Assign(dst, _, rhs) = s
                    && live.contains(dst)
                {
                    rhs.collect_vars(&mut live);
                }
            }
        }
        if live.len() == before {
            break;
        }
    }

    for blk in &mut vf.blocks {
        blk.stmts.retain(|s| match s {
            VmStmt::Assign(dst, _, _) => live.contains(dst),
            _ => true,
        });
        for s in &mut blk.stmts {
            if let VmStmt::Call { ret, .. } = s
                && let Some((vid, _)) = ret
                && !live.contains(vid)
            {
                *ret = None;
            }
        }
    }
}

/// Lower a simplified `VmFunc` into Kire's native `ir::Block` CFG so that
/// `passes`, `ssa`, `structure`, `typing`, `analysis`, and `print` analyze
/// the devirtualized logic as ordinary code.
pub fn lower_vm_func(vf: &VmFunc) -> Vec<Block> {
    let ptr_w = (vf.bits / 8) as u8;
    let arg_regs = arg_reg_list(vf.conv);
    let win64 = vf.conv == Conv::Win64;

    // Assign a synthetic distinct instruction/block address per VmBlock starting at `vf.entry`
    // so Kire's block indexing (`Block::start`) and line map stay monotonic and unique.
    let block_addr = |id: usize| vf.entry + (id as u64) * 4;

    let has_calls = vf
        .blocks
        .iter()
        .any(|b| b.stmts.iter().any(|s| matches!(s, VmStmt::Call { .. })));

    // Find the highest variable id in `vf` so synthetic entry-arg and call-staging
    // temporaries never collide with existing `VmExpr::Var(vid, _)`.
    let mut next_tmp: u32 = 0;
    fn bump_vars(e: &VmExpr, next_tmp: &mut u32) {
        let mut vs = HashSet::new();
        e.collect_vars(&mut vs);
        for v in vs {
            *next_tmp = (*next_tmp).max(v + 1);
        }
    }
    let mut used_args: std::collections::BTreeSet<u16> = Default::default();
    let mut used_fargs: std::collections::BTreeSet<u16> = Default::default();
    fn scan_args(
        e: &VmExpr,
        ia: &mut std::collections::BTreeSet<u16>,
        fa: &mut std::collections::BTreeSet<u16>,
    ) {
        match e {
            VmExpr::Arg(i, _) => {
                ia.insert(*i);
            }
            VmExpr::FArg(i, _) => {
                fa.insert(*i);
            }
            VmExpr::Load(a, _)
            | VmExpr::Cast(_, a, ..)
            | VmExpr::Neg(a, _)
            | VmExpr::Not(a, _)
            | VmExpr::LNot(a)
            | VmExpr::Trunc(a, _)
            | VmExpr::Zext(a, ..)
            | VmExpr::Sext(a, ..) => scan_args(a, ia, fa),
            VmExpr::Bin(_, a, b, _) | VmExpr::Cmp(_, a, b, _) | VmExpr::FlagsWord(_, a, b, _) => {
                scan_args(a, ia, fa);
                scan_args(b, ia, fa);
            }
            VmExpr::Select(c, a, b, _) => {
                scan_args(c, ia, fa);
                scan_args(a, ia, fa);
                scan_args(b, ia, fa);
            }
            _ => {}
        }
    }
    for blk in &vf.blocks {
        for s in &blk.stmts {
            match s {
                VmStmt::Assign(vid, _, rhs) => {
                    next_tmp = next_tmp.max(*vid + 1);
                    bump_vars(rhs, &mut next_tmp);
                    scan_args(rhs, &mut used_args, &mut used_fargs);
                }
                VmStmt::Store(a, v, _) => {
                    bump_vars(a, &mut next_tmp);
                    bump_vars(v, &mut next_tmp);
                    scan_args(a, &mut used_args, &mut used_fargs);
                    scan_args(v, &mut used_args, &mut used_fargs);
                }
                VmStmt::Call { args, ret, .. } => {
                    if let Some((vid, _)) = ret {
                        next_tmp = next_tmp.max(*vid + 1);
                    }
                    for a in args {
                        bump_vars(a, &mut next_tmp);
                        scan_args(a, &mut used_args, &mut used_fargs);
                    }
                }
                VmStmt::Branch(c, ..) => {
                    bump_vars(c, &mut next_tmp);
                    scan_args(c, &mut used_args, &mut used_fargs);
                }
                VmStmt::Return(Some(v)) => {
                    bump_vars(v, &mut next_tmp);
                    scan_args(v, &mut used_args, &mut used_fargs);
                }
                VmStmt::Jump(_) | VmStmt::Return(None) => {}
            }
        }
    }

    // When `vf` contains external/native calls, save entry ABI register parameters
    // into dedicated `Loc::Temp`s at the top of block 0 so call argument assignments
    // and call clobbers on `RCX`/`RDI`/etc. never overwrite live function parameters!
    let mut arg_tmps: HashMap<u16, u32> = HashMap::new();
    let mut farg_tmps: HashMap<u16, u32> = HashMap::new();
    if has_calls {
        for &idx in &used_args {
            if (idx as usize) < arg_regs.len() {
                let tid = next_tmp;
                next_tmp += 1;
                arg_tmps.insert(idx, tid);
            }
        }
        for &idx in &used_fargs {
            let tid = next_tmp;
            next_tmp += 1;
            farg_tmps.insert(idx, tid);
        }
    }

    let lctx = LowerCtx {
        arg_regs: &arg_regs,
        ptr_w,
        win64,
        arg_tmps: &arg_tmps,
        farg_tmps: &farg_tmps,
    };

    let mut out = Vec::with_capacity(vf.blocks.len());
    for (bi, blk) in vf.blocks.iter().enumerate() {
        let b_addr = block_addr(blk.id);
        let mut stmts = Vec::new();
        if bi == 0 && has_calls {
            for &idx in &used_args {
                if let Some(&tid) = arg_tmps.get(&idx) {
                    let r = arg_regs[idx as usize];
                    stmts.push(Stmt::new(
                        StmtKind::Assign(Loc::Temp(tid), Expr::reg(r)),
                        b_addr,
                    ));
                }
            }
            for &idx in &used_fargs {
                if let Some(&tid) = farg_tmps.get(&idx) {
                    stmts.push(Stmt::new(
                        StmtKind::Assign(Loc::Temp(tid), Expr::reg(x86::XMM0 + idx as u8)),
                        b_addr,
                    ));
                }
            }
        }
        for s in &blk.stmts {
            match s {
                VmStmt::Assign(vid, _w, rhs) => {
                    let e = lower_expr(rhs, &lctx);
                    stmts.push(Stmt::new(StmtKind::Assign(Loc::Temp(*vid), e), b_addr));
                }
                VmStmt::Store(addr, val, w) => {
                    let ae = lower_expr(addr, &lctx);
                    let ve = lower_expr(val, &lctx);
                    stmts.push(Stmt::new(StmtKind::Store(ae, ve, *w), b_addr));
                }
                VmStmt::Call { callee, args, ret } => {
                    let (clobbers, _) = super::call_regs(vf.conv);
                    let mut staged = Vec::new();
                    for (i, a) in args.iter().enumerate() {
                        if i < arg_regs.len() {
                            let ae = lower_expr(a, &lctx);
                            let stg = next_tmp;
                            next_tmp += 1;
                            stmts.push(Stmt::new(StmtKind::Assign(Loc::Temp(stg), ae), b_addr));
                            staged.push((arg_regs[i], stg));
                        }
                    }
                    let mut pre_regs = Vec::with_capacity(staged.len());
                    for (r, stg) in staged {
                        stmts.push(Stmt::new(
                            StmtKind::Assign(Loc::Reg(r), Expr::Loc(Loc::Temp(stg))),
                            b_addr,
                        ));
                        pre_regs.push(Loc::Reg(r));
                    }
                    let ir_callee = match callee {
                        VmCallee::Addr(a) => Callee::Addr(*a),
                        VmCallee::Named(n) => Callee::Named(n.clone()),
                    };
                    let ret_loc = ret.map(|_| Loc::Reg(x86::RAX));
                    stmts.push(Stmt::new(
                        StmtKind::Call {
                            ret: ret_loc,
                            ret2: None,
                            callee: ir_callee,
                            args: Vec::new(),
                            clobbers,
                            arg_regs: pre_regs,
                            tail: false,
                            hints: Default::default(),
                        },
                        b_addr,
                    ));
                    if let Some((vid, w)) = ret {
                        let mut re = Expr::reg(x86::RAX);
                        if *w < ptr_w {
                            re = Expr::trunc(re, *w);
                        }
                        stmts.push(Stmt::new(StmtKind::Assign(Loc::Temp(*vid), re), b_addr));
                    }
                }
                VmStmt::Branch(cond, t_id, f_id) => {
                    let ce = lower_cond_expr(cond, &lctx);
                    stmts.push(Stmt::new(
                        StmtKind::Branch(ce, block_addr(*t_id), block_addr(*f_id)),
                        b_addr,
                    ));
                }
                VmStmt::Jump(target_id) => {
                    stmts.push(Stmt::new(StmtKind::Jump(block_addr(*target_id)), b_addr));
                }
                VmStmt::Return(val) => {
                    if let Some(v) = val {
                        let mut ve = lower_expr(v, &lctx);
                        if vf.float_ret {
                            ve = as_float_ir(ve, v.width().clamp(4, 8));
                            stmts.push(Stmt::new(
                                StmtKind::Assign(Loc::Reg(x86::XMM0), ve),
                                b_addr,
                            ));
                        } else {
                            if v.width() < ptr_w {
                                ve = Expr::zext(ve, v.width(), ptr_w);
                            }
                            stmts.push(Stmt::new(
                                StmtKind::Assign(Loc::Reg(x86::RAX), ve),
                                b_addr,
                            ));
                        }
                    }
                    stmts.push(Stmt::new(StmtKind::Return(None), b_addr));
                }
            }
        }
        out.push(Block {
            start: b_addr,
            stmts,
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }
    out
}

struct LowerCtx<'a> {
    arg_regs: &'a [u8],
    ptr_w: u8,
    win64: bool,
    arg_tmps: &'a HashMap<u16, u32>,
    farg_tmps: &'a HashMap<u16, u32>,
}

fn lower_cond_expr(e: &VmExpr, lctx: &LowerCtx<'_>) -> Expr {
    let ir_e = lower_expr(e, lctx);
    match &ir_e {
        Expr::Cmp(..) | Expr::LNot(..) | Expr::LAnd(..) | Expr::LOr(..) => ir_e,
        _ => Expr::cmp(CmpOp::Ne, ir_e, Expr::c(0, e.width().max(1)), e.width().max(1)),
    }
}

fn as_float_ir(e: Expr, w: u8) -> Expr {
    let fw = if w == 4 { 4 } else { 8 };
    match e {
        Expr::FConst(..)
        | Expr::Bits(_, _, true)
        | Expr::Load(_, _, true)
        | Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, ..)
        | Expr::IntToFloat(..)
        | Expr::FloatToFloat(..) => e,
        Expr::Const(bits, _) => {
            let fv = if fw == 4 {
                f32::from_bits(bits as u32) as f64
            } else {
                f64::from_bits(bits)
            };
            Expr::FConst(fv, fw)
        }
        other => Expr::Bits(Box::new(other), fw, true),
    }
}

fn lower_expr(e: &VmExpr, lctx: &LowerCtx<'_>) -> Expr {
    let arg_regs = lctx.arg_regs;
    let ptr_w = lctx.ptr_w;
    let win64 = lctx.win64;
    match e {
        VmExpr::Const(v, w) => Expr::c(*v, *w),
        VmExpr::FConst(bits, w) => {
            let fv = if *w == 4 {
                f32::from_bits(*bits as u32) as f64
            } else {
                f64::from_bits(*bits)
            };
            Expr::FConst(fv, if *w == 4 { 4 } else { 8 })
        }
        VmExpr::Arg(idx, w) => {
            let i = *idx as usize;
            let base = if let Some(&tid) = lctx.arg_tmps.get(idx) {
                Expr::Loc(Loc::Temp(tid))
            } else if i < arg_regs.len() {
                Expr::reg(arg_regs[i])
            } else {
                let off = if win64 {
                    ptr_w as i64 + 32 + ((i - arg_regs.len()) as i64) * ptr_w as i64
                } else {
                    ptr_w as i64 + ((i - arg_regs.len()) as i64) * ptr_w as i64
                };
                Expr::Loc(Loc::Stack(off, ptr_w))
            };
            if *w < ptr_w {
                Expr::trunc(base, *w)
            } else {
                base
            }
        }
        VmExpr::FArg(idx, w) => {
            let fw = if *w == 4 { 4 } else { 8 };
            let src = if let Some(&tid) = lctx.farg_tmps.get(idx) {
                Expr::Loc(Loc::Temp(tid))
            } else {
                Expr::reg(x86::XMM0 + *idx as u8)
            };
            Expr::Bits(Box::new(src), fw, true)
        }
        VmExpr::Var(vid, _) => Expr::Loc(Loc::Temp(*vid)),
        VmExpr::StackSlot(off, _) => Expr::StackAddr(*off),
        VmExpr::Global(g, _) => Expr::Global(*g),
        VmExpr::Literal(lit, _) => Expr::Literal(lit.clone()),
        VmExpr::Cast(kind, a, from, to) => {
            let la = lower_expr(a, lctx);
            match kind {
                VmCast::IntToFloat => Expr::IntToFloat(Box::new(la), *from, *to),
                VmCast::FloatToInt => {
                    Expr::FloatToInt(Box::new(as_float_ir(la, *from)), *from, *to)
                }
                VmCast::FloatToFloat => {
                    Expr::FloatToFloat(Box::new(as_float_ir(la, *from)), *from, *to)
                }
            }
        }
        VmExpr::Load(a, w) => Expr::load(lower_expr(a, lctx), *w),
        VmExpr::Bin(op, a, b, w) => {
            let mut la = lower_expr(a, lctx);
            let mut lb = lower_expr(b, lctx);
            if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) {
                la = as_float_ir(la, *w);
                lb = as_float_ir(lb, *w);
            }
            Expr::bin(*op, la, lb, *w)
        }
        VmExpr::Neg(a, w) => Expr::Neg(Box::new(lower_expr(a, lctx)), *w),
        VmExpr::Not(a, w) => Expr::Not(Box::new(lower_expr(a, lctx)), *w),
        VmExpr::LNot(a) => Expr::lnot(lower_cond_expr(a, lctx)),
        VmExpr::Cmp(op, a, b, w) => {
            let mut la = lower_expr(a, lctx);
            let mut lb = lower_expr(b, lctx);
            if matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe)
                || (matches!(op, CmpOp::Eq | CmpOp::Ne) && (a.is_float() || b.is_float()))
            {
                la = as_float_ir(la, *w);
                lb = as_float_ir(lb, *w);
            }
            Expr::cmp(*op, la, lb, *w)
        }
        VmExpr::Trunc(a, w) => Expr::trunc(lower_expr(a, lctx), *w),
        VmExpr::Zext(a, from, to) => {
            Expr::zext(lower_expr(a, lctx), *from, *to)
        }
        VmExpr::Sext(a, from, to) => {
            Expr::sext(lower_expr(a, lctx), *from, *to)
        }
        VmExpr::Select(c, t, f, _) => Expr::Select(
            Box::new(lower_cond_expr(c, lctx)),
            Box::new(lower_expr(t, lctx)),
            Box::new(lower_expr(f, lctx)),
        ),
        VmExpr::FlagsWord(_, a, b, w) => Expr::bin(
            BinOp::Sub,
            lower_expr(a, lctx),
            lower_expr(b, lctx),
            *w,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmir_vmexit_multi_call_stack_buf_and_dead_store_elim() {
        let mut vf = VmFunc {
            entry: 0x1000,
            conv: Conv::SysV,
            bits: 64,
            steps: 100,
            float_ret: false,
            decrypted_strings: vec!["VmpSecretKey2026".into()],
            blocks: vec![VmBlock {
                id: 0,
                addr: 0x1000,
                stmts: vec![
                    VmStmt::Store(
                        VmExpr::StackSlot(-16, 8),
                        VmExpr::Bin(
                            BinOp::Add,
                            Box::new(VmExpr::Trunc(Box::new(VmExpr::Arg(0, 8)), 4)),
                            Box::new(VmExpr::Const(1, 4)),
                            4,
                        ),
                        4,
                    ),
                    VmStmt::Call {
                        callee: VmCallee::Addr(0x1400),
                        args: vec![
                            VmExpr::StackSlot(-16, 8),
                            VmExpr::Literal("\"VmpSecretKey2026\"".into(), 8),
                        ],
                        ret: Some((0, 8)),
                    },
                    VmStmt::Call {
                        callee: VmCallee::Named("puts".into()),
                        args: vec![VmExpr::Var(0, 8)],
                        ret: Some((1, 8)),
                    },
                    VmStmt::Assign(
                        2,
                        4,
                        VmExpr::Load(Box::new(VmExpr::StackSlot(-16, 8)), 4),
                    ),
                    // Trailing dead VMEXIT register-spill store below entry_sp before Return:
                    VmStmt::Store(VmExpr::StackSlot(-8, 8), VmExpr::Arg(3, 8), 8),
                    VmStmt::Return(Some(VmExpr::Zext(Box::new(VmExpr::Var(2, 4)), 4, 8))),
                ],
            }],
        };
        simplify_vm_func(&mut vf);
        // Dead post-call StackSlot(-8) store and unused second call return `Var(1)` are dropped.
        assert_eq!(
            vf.blocks[0]
                .stmts
                .iter()
                .filter(|s| matches!(s, VmStmt::Store(..)))
                .count(),
            1
        );
        assert!(matches!(
            &vf.blocks[0].stmts[2],
            VmStmt::Call { ret: None, .. }
        ));
        let ir_blocks = lower_vm_func(&vf);
        assert_eq!(ir_blocks.len(), 1);
        let has_lit = ir_blocks[0].stmts.iter().any(|s| {
            let mut found = false;
            for e in s.exprs() {
                e.walk(&mut |sub| {
                    if matches!(sub, Expr::Literal(l) if l == "\"VmpSecretKey2026\"") {
                        found = true;
                    }
                });
            }
            found
        });
        assert!(has_lit);
    }

    #[test]
    fn vmir_divmod_and_sse_float_lowering() {
        let vf_div = VmFunc {
            entry: 0x2000,
            conv: Conv::Win64,
            bits: 64,
            steps: 50,
            float_ret: false,
            decrypted_strings: Vec::new(),
            blocks: vec![VmBlock {
                id: 0,
                addr: 0x2000,
                stmts: vec![VmStmt::Return(Some(VmExpr::Bin(
                    BinOp::Add,
                    Box::new(VmExpr::Bin(
                        BinOp::UDiv,
                        Box::new(VmExpr::Arg(0, 8)),
                        Box::new(VmExpr::Arg(1, 8)),
                        8,
                    )),
                    Box::new(VmExpr::Bin(
                        BinOp::SRem,
                        Box::new(VmExpr::Arg(2, 8)),
                        Box::new(VmExpr::Arg(3, 8)),
                        8,
                    )),
                    8,
                )))],
            }],
        };
        let b_div = lower_vm_func(&vf_div);
        assert!(b_div[0].stmts.iter().any(|s| matches!(
            &s.kind,
            StmtKind::Assign(Loc::Reg(x86::RAX), _)
        )));

        let vf_flt = VmFunc {
            entry: 0x3000,
            conv: Conv::SysV,
            bits: 64,
            steps: 40,
            float_ret: true,
            decrypted_strings: Vec::new(),
            blocks: vec![
                VmBlock {
                    id: 0,
                    addr: 0x3000,
                    stmts: vec![VmStmt::Branch(
                        VmExpr::Cmp(
                            CmpOp::FGt,
                            Box::new(VmExpr::FArg(0, 8)),
                            Box::new(VmExpr::FConst(10.0f64.to_bits(), 8)),
                            8,
                        ),
                        1,
                        2,
                    )],
                },
                VmBlock {
                    id: 1,
                    addr: 0x3004,
                    stmts: vec![VmStmt::Return(Some(VmExpr::Bin(
                        BinOp::FMul,
                        Box::new(VmExpr::FArg(0, 8)),
                        Box::new(VmExpr::FArg(1, 8)),
                        8,
                    )))],
                },
                VmBlock {
                    id: 2,
                    addr: 0x3008,
                    stmts: vec![VmStmt::Return(Some(VmExpr::Bin(
                        BinOp::FAdd,
                        Box::new(VmExpr::FArg(0, 8)),
                        Box::new(VmExpr::FArg(1, 8)),
                        8,
                    )))],
                },
            ],
        };
        let b_flt = lower_vm_func(&vf_flt);
        assert_eq!(b_flt.len(), 3);
        assert!(b_flt[1].stmts.iter().any(|s| matches!(
            &s.kind,
            StmtKind::Assign(Loc::Reg(x86::XMM0), Expr::Bin(BinOp::FMul, ..))
        )));
    }

    #[test]
    fn vmir_end_to_end_div_vmexit_continuation_and_sse() {
        let mut text = vec![0x90u8; 0x100];
        // 0x1000: jmp 0x2000 (virtualized function entry)
        text[0..5].copy_from_slice(&[0xe9, 0xfb, 0x0f, 0x00, 0x00]);
        // 0x1010: jmp 0x2040 (VMENTER continuation stub)
        text[0x10..0x15].copy_from_slice(&[0xe9, 0x2b, 0x10, 0x00, 0x00]);
        // 0x1040: lea (%rdi,%rsi,1), %rax; ret (native helper)
        text[0x40..0x45].copy_from_slice(&[0x48, 0x8d, 0x04, 0x37, 0xc3]);
        // 0x1060: plain native caller calling .vmp0 helper (must NOT match starts_with_vmp_entry)
        // sub $0x28, %rsp; lea 0x10(%rip), %rcx; call 0x2000; add $0x28, %rsp; ret
        text[0x60..0x75].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x0d, 0x10, 0x00, 0x00, 0x00, 0xe8, 0x8c, 0x0f,
            0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        // 0x1080: jmp 0x2080 (SSE float virtualized function entry)
        text[0x80..0x85].copy_from_slice(&[0xe9, 0xfb, 0x0f, 0x00, 0x00]);

        let mut vmp0 = vec![0x90u8; 0x200];
        // 0x2000: mov %rdi,%rax; xor %edx,%edx; div %rsi; mov %rdx,%r12; mov %rax,%rdi; mov $0x2100,%ecx; jmp *(%rcx)
        let h0 = [
            0x48, 0x89, 0xf8, 0x31, 0xd2, 0x48, 0xf7, 0xf6, 0x49, 0x89, 0xd4, 0x48, 0x89, 0xc7,
            0xb9, 0x00, 0x21, 0x00, 0x00, 0xff, 0x21,
        ];
        vmp0[0..h0.len()].copy_from_slice(&h0);
        // 0x2020: pushq $0x1010; mov $0x1040,%ecx; jmp *%rcx (VMEXIT to native_helper)
        let h1 = [
            0x68, 0x10, 0x10, 0x00, 0x00, 0xb9, 0x40, 0x10, 0x00, 0x00, 0xff, 0xe1,
        ];
        vmp0[0x20..0x20 + h1.len()].copy_from_slice(&h1);
        // 0x2040: add %r12,%rax; mov $0x2108,%ecx; jmp *(%rcx)
        let h2 = [
            0x4c, 0x01, 0xe0, 0xb9, 0x08, 0x21, 0x00, 0x00, 0xff, 0x21,
        ];
        vmp0[0x40..0x40 + h2.len()].copy_from_slice(&h2);
        // 0x2060: ret
        vmp0[0x60] = 0xc3;
        // 0x2080: mulsd %xmm1,%xmm0; mov $0x2110,%ecx; jmp *(%rcx)
        let hf0 = [
            0xf2, 0x0f, 0x59, 0xc1, 0xb9, 0x10, 0x21, 0x00, 0x00, 0xff, 0x21,
        ];
        vmp0[0x80..0x80 + hf0.len()].copy_from_slice(&hf0);
        // 0x20a0: addsd %xmm1,%xmm0; mov $0x2118,%ecx; jmp *(%rcx) -> 0x20c0 -> 0x2060: ret
        let hf1 = [
            0xf2, 0x0f, 0x58, 0xc1, 0xb9, 0x18, 0x21, 0x00, 0x00, 0xff, 0x21,
        ];
        vmp0[0xa0..0xa0 + hf1.len()].copy_from_slice(&hf1);
        let hf2 = [0xb9, 0x08, 0x21, 0x00, 0x00, 0xff, 0x21];
        vmp0[0xc0..0xc0 + hf2.len()].copy_from_slice(&hf2);

        // Handler jump table at 0x2100..0x2120
        vmp0[0x100..0x108].copy_from_slice(&0x2020u64.to_le_bytes());
        vmp0[0x108..0x110].copy_from_slice(&0x2060u64.to_le_bytes());
        vmp0[0x110..0x118].copy_from_slice(&0x20a0u64.to_le_bytes());
        vmp0[0x118..0x120].copy_from_slice(&0x20c0u64.to_le_bytes());

        let mut obj = Obj::raw_binary("vmtest", &text, Arch::X86_64, "i386:x86-64", 0x1000);
        obj.bits64 = true;
        obj.sections[0].name = ".text".into();
        obj.sections[0].code = true;
        let mut vmp_sec = Obj::raw_binary("vmp0", &vmp0, Arch::X86_64, "i386:x86-64", 0x2000)
            .sections
            .remove(0);
        vmp_sec.name = ".vmp0".into();
        vmp_sec.code = true;
        obj.sections.push(vmp_sec);

        assert!(starts_with_vmp_entry(&obj, 0x1000));
        assert!(!starts_with_vmp_entry(&obj, 0x1060));

        let mut ctx = super::super::context_with(
            &obj,
            Box::new(|a| (a == 0x1040).then(|| "native_helper".to_string())),
            Vec::new(),
        );
        ctx.starts = vec![0x1000, 0x1040, 0x1060, 0x1080].into();

        let (blocks, note) =
            try_lift_vm(&obj, &ctx, 0x1000, 64, Conv::SysV).expect("devirtualize div + vmexit");
        assert!(note.contains("devirtualized via VM IR"));
        let has_native_call = blocks.iter().any(|b| {
            b.stmts.iter().any(|s| {
                matches!(
                    &s.kind,
                    StmtKind::Call {
                        callee: Callee::Addr(0x1040),
                        ..
                    }
                )
            })
        });
        assert!(has_native_call);

        let (fblocks, _) =
            try_lift_vm(&obj, &ctx, 0x1080, 64, Conv::SysV).expect("devirtualize SSE double");
        let has_xmm_ret = fblocks.iter().any(|b| {
            b.stmts
                .iter()
                .any(|s| matches!(&s.kind, StmtKind::Assign(Loc::Reg(x86::XMM0), _)))
        });
        assert!(has_xmm_ret);
    }

    #[test]
    fn oreans_mutation_and_opaque_predicate_simplification() {
        assert!(is_vm_section_name(".vlizer"));
        assert!(is_vm_section_name(".themida"));
        assert!(is_vm_section_name(".winlice"));
        assert!(is_vm_section_name(".oreans"));
        assert!(is_vm_section_name(".vmp0"));
        assert!(!is_vm_section_name(".text"));

        let x = VmExpr::Var(14, 8);
        let c1 = VmExpr::Const(393688323, 8);
        let c2 = VmExpr::Const(261054576, 8);
        // (x - c1) != ((x - c1) - c2 + c2) -> 0 (false)
        let x_minus_c1 = VmExpr::Bin(BinOp::Sub, Box::new(x.clone()), Box::new(c1.clone()), 8);
        let mutated = VmExpr::Bin(
            BinOp::Add,
            Box::new(VmExpr::Bin(
                BinOp::Sub,
                Box::new(x_minus_c1.clone()),
                Box::new(c2.clone()),
                8,
            )),
            Box::new(c2),
            8,
        );
        let opq_ne = VmExpr::Cmp(CmpOp::Ne, Box::new(x_minus_c1), Box::new(mutated), 8);
        assert_eq!(simplify_expr(opq_ne), VmExpr::Const(0, 1));

        // (x + 123) == (x + 265) -> 0 (false)
        let opq_eq = VmExpr::Cmp(
            CmpOp::Eq,
            Box::new(VmExpr::Bin(
                BinOp::Add,
                Box::new(x.clone()),
                Box::new(VmExpr::Const(123, 8)),
                8,
            )),
            Box::new(VmExpr::Bin(
                BinOp::Add,
                Box::new(x.clone()),
                Box::new(VmExpr::Const(265, 8)),
                8,
            )),
            8,
        );
        assert_eq!(simplify_expr(opq_eq), VmExpr::Const(0, 1));

        // x ^ (x ^ C) -> C
        let xor_cancel = VmExpr::Bin(
            BinOp::Xor,
            Box::new(x.clone()),
            Box::new(VmExpr::Bin(
                BinOp::Xor,
                Box::new(x),
                Box::new(VmExpr::Const(0x7ffffffdfb28, 8)),
                8,
            )),
            8,
        );
        assert_eq!(simplify_expr(xor_cancel), VmExpr::Const(0x7ffffffdfb28, 8));

        // (x & 1) != 255 -> 1 (always true); (x & 1) == 255 -> 0 (always false)
        let bit0 = VmExpr::Bin(
            BinOp::And,
            Box::new(VmExpr::Var(1, 1)),
            Box::new(VmExpr::Const(1, 1)),
            1,
        );
        assert_eq!(
            simplify_expr(VmExpr::Cmp(
                CmpOp::Ne,
                Box::new(bit0.clone()),
                Box::new(VmExpr::Const(255, 1)),
                1
            )),
            VmExpr::Const(1, 1)
        );
        assert_eq!(
            simplify_expr(VmExpr::Cmp(
                CmpOp::Eq,
                Box::new(bit0.clone()),
                Box::new(VmExpr::Const(255, 1)),
                1
            )),
            VmExpr::Const(0, 1)
        );

        // Path-condition tracking: recording `(x & 1) != 0` as true resolves both
        // `(x & 1) == 1` (true) and `(x & 1) != 1` (false) without re-forking.
        let mut sym = SymShadow::default();
        let cond_nz = simplify_expr(VmExpr::Cmp(
            CmpOp::Ne,
            Box::new(bit0.clone()),
            Box::new(VmExpr::Const(0, 1)),
            1,
        ));
        let cond_eq1 = simplify_expr(VmExpr::Cmp(
            CmpOp::Eq,
            Box::new(bit0.clone()),
            Box::new(VmExpr::Const(1, 1)),
            1,
        ));
        let cond_ne1 = simplify_expr(VmExpr::Cmp(
            CmpOp::Ne,
            Box::new(bit0),
            Box::new(VmExpr::Const(1, 1)),
            1,
        ));
        sym.record_cond(&cond_nz, true);
        assert_eq!(sym.known_cond(&cond_eq1), Some(true));
        assert_eq!(sym.known_cond(&cond_ne1), Some(false));
    }
}
