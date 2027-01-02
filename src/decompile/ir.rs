//! The decompiler's intermediate form: statements over expression trees.
//!
//! Each machine instruction is lifted to a few statements (assignments to
//! registers, stores, calls, branches). The passes then rewrite them
//! (stack slots to variables, flags into conditions, values substituted
//! into the places they are used) and the printer turns them into C.

use std::fmt;

/// A location a value is stored in, and the passes reason about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Loc {
    /// A machine register, by its full-width number (see `Arch::reg_name`).
    Reg(u8),
    /// The condition flags, as left by the last instruction setting them.
    Flags,
    /// A stack slot: offset from the stack pointer on entry (0 is the
    /// return address on x86), and its width.
    Stack(i64, u8),
    /// A temporary the lifter needed.
    Temp(u32),
    /// One of the unrelated values a register holds, as a variable of its
    /// own (`rax_2`): the register and the number of the value (from 1;
    /// the first stays `Reg`). Made by `split::variables` once the passes
    /// are done.
    Web(u8, u16),
}

impl Loc {
    /// The register it is, or one of whose values it is.
    pub fn reg_base(&self) -> Option<u8> {
        match self {
            Loc::Reg(r) | Loc::Web(r, _) => Some(*r),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    /// Signed and unsigned division and remainder.
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    /// Logical (unsigned) and arithmetic (signed) right shift.
    Shr,
    Sar,
    Rol,
    Ror,
    /// Floating point.
    FAdd,
    FSub,
    FMul,
    FDiv,
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add | BinOp::FAdd => "+",
            BinOp::Sub | BinOp::FSub => "-",
            BinOp::Mul | BinOp::FMul => "*",
            BinOp::SDiv | BinOp::UDiv | BinOp::FDiv => "/",
            BinOp::SRem | BinOp::URem => "%",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr | BinOp::Sar => ">>",
            BinOp::Rol => "rol",
            BinOp::Ror => "ror",
        }
    }

    pub fn precedence(self) -> u8 {
        match self {
            BinOp::Mul | BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => 13,
            BinOp::FMul | BinOp::FDiv => 13,
            BinOp::Add | BinOp::Sub | BinOp::FAdd | BinOp::FSub => 12,
            BinOp::Shl | BinOp::Shr | BinOp::Sar => 11,
            BinOp::And => 8,
            BinOp::Xor => 7,
            BinOp::Or => 6,
            BinOp::Rol | BinOp::Ror => 16,
        }
    }

    pub fn commutative(self) -> bool {
        matches!(
            self,
            BinOp::Add
                | BinOp::Mul
                | BinOp::And
                | BinOp::Or
                | BinOp::Xor
                | BinOp::FAdd
                | BinOp::FMul
        )
    }
}

/// Comparisons: the result of a condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    /// Signed.
    Lt,
    Le,
    Gt,
    Ge,
    /// Unsigned.
    Ult,
    Ule,
    Ugt,
    Uge,
    /// Floating point (unordered compares false).
    FLt,
    FLe,
    FGt,
    FGe,
}

impl CmpOp {
    pub fn symbol(self) -> &'static str {
        match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Lt | CmpOp::Ult | CmpOp::FLt => "<",
            CmpOp::Le | CmpOp::Ule | CmpOp::FLe => "<=",
            CmpOp::Gt | CmpOp::Ugt | CmpOp::FGt => ">",
            CmpOp::Ge | CmpOp::Uge | CmpOp::FGe => ">=",
        }
    }

    pub fn unsigned(self) -> bool {
        matches!(self, CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge)
    }

    pub fn negate(self) -> Option<CmpOp> {
        Some(match self {
            CmpOp::Eq => CmpOp::Ne,
            CmpOp::Ne => CmpOp::Eq,
            CmpOp::Lt => CmpOp::Ge,
            CmpOp::Le => CmpOp::Gt,
            CmpOp::Gt => CmpOp::Le,
            CmpOp::Ge => CmpOp::Lt,
            CmpOp::Ult => CmpOp::Uge,
            CmpOp::Ule => CmpOp::Ugt,
            CmpOp::Ugt => CmpOp::Ule,
            CmpOp::Uge => CmpOp::Ult,
            // !(a < b) is not a >= b when a value is NaN.
            _ => return None,
        })
    }

    pub fn swap(self) -> CmpOp {
        match self {
            CmpOp::Lt => CmpOp::Gt,
            CmpOp::Le => CmpOp::Ge,
            CmpOp::Gt => CmpOp::Lt,
            CmpOp::Ge => CmpOp::Le,
            CmpOp::Ult => CmpOp::Ugt,
            CmpOp::Ule => CmpOp::Uge,
            CmpOp::Ugt => CmpOp::Ult,
            CmpOp::Uge => CmpOp::Ule,
            CmpOp::FLt => CmpOp::FGt,
            CmpOp::FLe => CmpOp::FGe,
            CmpOp::FGt => CmpOp::FLt,
            CmpOp::FGe => CmpOp::FLe,
            x => x,
        }
    }
}

/// What set the flags: the operation and its operands, so a later
/// conditional jump can be read as a comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagOp {
    /// `cmp a, b`: flags of a - b, from its operands.
    Sub,
    /// `test a, b`: flags of a & b.
    Logic,
    /// `ucomisd a, b` and friends.
    FCmp,
    /// After `r = a - b` (`sub`, `dec`): (r, b).
    SubR,
    /// After `r = a + b` (`add`, `inc`): (r, b).
    AddR,
    /// After `r = a + b + 1` (`adc` with the carry set): (r, b).
    AddCR,
    /// After `r = a - b - 1` (`sbb` with the carry set): (r, b).
    SubCR,
    /// After `and`, `or`, `xor`: (r, _).
    LogicR,
    /// Shifts, `neg` and the rest: only zero and sign are meaningful: (r, _).
    ResultOnly,
    /// `bt a, b`: the carry is bit b of a.
    Bit,
    /// 32-bit ARM's `ands`, `orrs`, `eors`, `bics` with a register shifted
    /// by a constant: (r, carry), the carry the shifter's, 0 or 1 (change
    /// 620).
    LogicC,
    /// `imul a, b`: only overflow (and carry, the same) is meaningful.
    Mul,
    /// `mul`: the same for an unsigned product.
    UMul,
    /// Flags with fixed values (AArch64 `ccmp` when its condition fails):
    /// a is a constant with x86 flags (1 CF, 2 ZF, 4 SF, 8 OF).
    Fixed,
}

/// x86 condition codes (also used for AArch64 after translation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cc {
    O,
    No,
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    L,
    Ge,
    Le,
    G,
}

impl Cc {
    pub fn negate(self) -> Cc {
        match self {
            Cc::O => Cc::No,
            Cc::No => Cc::O,
            Cc::B => Cc::Ae,
            Cc::Ae => Cc::B,
            Cc::E => Cc::Ne,
            Cc::Ne => Cc::E,
            Cc::Be => Cc::A,
            Cc::A => Cc::Be,
            Cc::S => Cc::Ns,
            Cc::Ns => Cc::S,
            Cc::P => Cc::Np,
            Cc::Np => Cc::P,
            Cc::L => Cc::Ge,
            Cc::Ge => Cc::L,
            Cc::Le => Cc::G,
            Cc::G => Cc::Le,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Cc::O => "o",
            Cc::No => "no",
            Cc::B => "b",
            Cc::Ae => "ae",
            Cc::E => "e",
            Cc::Ne => "ne",
            Cc::Be => "be",
            Cc::A => "a",
            Cc::S => "s",
            Cc::Ns => "ns",
            Cc::P => "p",
            Cc::Np => "np",
            Cc::L => "l",
            Cc::Ge => "ge",
            Cc::Le => "le",
            Cc::G => "g",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// A constant of the given width (bytes).
    Const(u64, u8),
    /// A floating point constant (width 4 or 8).
    FConst(f64, u8),
    /// The value in a location; registers read at their full width.
    Loc(Loc),
    /// The value a parameter came in with: (index, width).
    Param(u32, u8),
    /// `*(T*)addr` with the given width (float if `float`).
    Load(Box<Expr>, u8, bool),
    /// The address of a stack slot (offset from the entry stack pointer).
    StackAddr(i64),
    /// The address of something in the binary (code or data).
    Global(u64),
    Bin(BinOp, Box<Expr>, Box<Expr>, u8),
    Neg(Box<Expr>, u8),
    Not(Box<Expr>, u8),
    /// Logical not of a condition.
    LNot(Box<Expr>),
    LAnd(Box<Expr>, Box<Expr>),
    LOr(Box<Expr>, Box<Expr>),
    Cmp(CmpOp, Box<Expr>, Box<Expr>, u8),
    /// Keep the low bytes.
    Trunc(Box<Expr>, u8),
    /// Widen: (value, from width, to width).
    Zext(Box<Expr>, u8, u8),
    Sext(Box<Expr>, u8, u8),
    /// Integer <-> floating point: (value, from width, to width).
    IntToFloat(Box<Expr>, u8, u8),
    FloatToInt(Box<Expr>, u8, u8),
    FloatToFloat(Box<Expr>, u8, u8),
    /// The bits of a value seen as another type of the same width.
    Bits(Box<Expr>, u8, bool),
    /// `c ? a : b`.
    Select(Box<Expr>, Box<Expr>, Box<Expr>),
    /// The flags left by an operation: (op, a, b, width).
    Flags(FlagOp, Box<Expr>, Box<Expr>, u8),
    /// A condition code read from flags.
    Cond(Cc, Box<Expr>),
    /// A call used as a value, or a builtin (`__builtin_bswap32(x)`).
    Call(Box<Callee>, Vec<Expr>),
    /// A value the decompiler couldn't express (shown as is).
    Unknown(String),
    /// C text for a constant with no address of its own: a string literal
    /// put together from the stores that build it (`"hello"`).
    Literal(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Callee {
    /// A function at an address in the binary.
    Addr(u64),
    /// A named function: an import, or a builtin.
    Named(String),
    /// Through a pointer.
    Ptr(Expr),
}

impl Expr {
    pub fn c(v: u64, w: u8) -> Expr {
        Expr::Const(mask(v, w), w)
    }

    pub fn reg(r: u8) -> Expr {
        Expr::Loc(Loc::Reg(r))
    }

    pub fn bin(op: BinOp, a: Expr, b: Expr, w: u8) -> Expr {
        Expr::Bin(op, Box::new(a), Box::new(b), w)
    }

    pub fn cmp(op: CmpOp, a: Expr, b: Expr, w: u8) -> Expr {
        Expr::Cmp(op, Box::new(a), Box::new(b), w)
    }

    pub fn load(addr: Expr, w: u8) -> Expr {
        Expr::Load(Box::new(addr), w, false)
    }

    pub fn trunc(e: Expr, w: u8) -> Expr {
        Expr::Trunc(Box::new(e), w)
    }

    pub fn zext(e: Expr, from: u8, to: u8) -> Expr {
        Expr::Zext(Box::new(e), from, to)
    }

    pub fn sext(e: Expr, from: u8, to: u8) -> Expr {
        Expr::Sext(Box::new(e), from, to)
    }

    pub fn lnot(e: Expr) -> Expr {
        Expr::LNot(Box::new(e))
    }

    /// The direct sub-expressions.
    pub fn children(&self) -> Vec<&Expr> {
        match self {
            Expr::Load(a, ..)
            | Expr::Neg(a, _)
            | Expr::Not(a, _)
            | Expr::LNot(a)
            | Expr::Trunc(a, _)
            | Expr::Zext(a, ..)
            | Expr::Sext(a, ..)
            | Expr::IntToFloat(a, ..)
            | Expr::FloatToInt(a, ..)
            | Expr::FloatToFloat(a, ..)
            | Expr::Bits(a, ..)
            | Expr::Cond(_, a) => vec![a],
            Expr::Bin(_, a, b, _)
            | Expr::Cmp(_, a, b, _)
            | Expr::LAnd(a, b)
            | Expr::LOr(a, b)
            | Expr::Flags(_, a, b, _) => vec![a, b],
            Expr::Select(c, a, b) => vec![c, a, b],
            Expr::Call(c, args) => {
                let mut v: Vec<&Expr> = Vec::new();
                if let Callee::Ptr(p) = &**c {
                    v.push(p);
                }
                v.extend(args.iter());
                v
            }
            _ => Vec::new(),
        }
    }

    /// Whether it has more than `n` parts.
    pub fn larger_than(&self, n: usize) -> bool {
        let mut seen = 0;
        let mut work = vec![self];
        while let Some(e) = work.pop() {
            seen += 1;
            if seen > n {
                return true;
            }
            work.extend(e.children());
        }
        false
    }

    /// Visit every sub-expression, this one first.
    /// The longest path from it to a leaf, counted without recursion (so
    /// it is safe on any tree).
    pub fn depth(&self) -> usize {
        let mut deepest = 0;
        let mut work = vec![(self, 1)];
        while let Some((e, d)) = work.pop() {
            deepest = deepest.max(d);
            work.extend(e.children().into_iter().map(|c| (c, d + 1)));
        }
        deepest
    }

    pub fn walk(&self, f: &mut dyn FnMut(&Expr)) {
        f(self);
        match self {
            Expr::Load(a, ..)
            | Expr::Neg(a, _)
            | Expr::Not(a, _)
            | Expr::LNot(a)
            | Expr::Trunc(a, _)
            | Expr::Zext(a, ..)
            | Expr::Sext(a, ..)
            | Expr::IntToFloat(a, ..)
            | Expr::FloatToInt(a, ..)
            | Expr::FloatToFloat(a, ..)
            | Expr::Bits(a, ..)
            | Expr::Cond(_, a) => a.walk(f),
            Expr::Bin(_, a, b, _)
            | Expr::Cmp(_, a, b, _)
            | Expr::LAnd(a, b)
            | Expr::LOr(a, b)
            | Expr::Flags(_, a, b, _) => {
                a.walk(f);
                b.walk(f);
            }
            Expr::Select(c, a, b) => {
                c.walk(f);
                a.walk(f);
                b.walk(f);
            }
            Expr::Call(c, args) => {
                if let Callee::Ptr(p) = &**c {
                    p.walk(f);
                }
                for a in args {
                    a.walk(f);
                }
            }
            _ => {}
        }
    }

    /// Rewrite bottom-up: `f` gets each node after its children.
    pub fn map(self, f: &mut dyn FnMut(Expr) -> Expr) -> Expr {
        let e = match self {
            Expr::Load(a, w, fl) => Expr::Load(Box::new(a.map(f)), w, fl),
            Expr::Neg(a, w) => Expr::Neg(Box::new(a.map(f)), w),
            Expr::Not(a, w) => Expr::Not(Box::new(a.map(f)), w),
            Expr::LNot(a) => Expr::LNot(Box::new(a.map(f))),
            Expr::Trunc(a, w) => Expr::Trunc(Box::new(a.map(f)), w),
            Expr::Zext(a, x, y) => Expr::Zext(Box::new(a.map(f)), x, y),
            Expr::Sext(a, x, y) => Expr::Sext(Box::new(a.map(f)), x, y),
            Expr::IntToFloat(a, x, y) => Expr::IntToFloat(Box::new(a.map(f)), x, y),
            Expr::FloatToInt(a, x, y) => Expr::FloatToInt(Box::new(a.map(f)), x, y),
            Expr::FloatToFloat(a, x, y) => Expr::FloatToFloat(Box::new(a.map(f)), x, y),
            Expr::Bits(a, w, fl) => Expr::Bits(Box::new(a.map(f)), w, fl),
            Expr::Cond(c, a) => Expr::Cond(c, Box::new(a.map(f))),
            Expr::Bin(op, a, b, w) => Expr::Bin(op, Box::new(a.map(f)), Box::new(b.map(f)), w),
            Expr::Cmp(op, a, b, w) => Expr::Cmp(op, Box::new(a.map(f)), Box::new(b.map(f)), w),
            Expr::LAnd(a, b) => Expr::LAnd(Box::new(a.map(f)), Box::new(b.map(f))),
            Expr::LOr(a, b) => Expr::LOr(Box::new(a.map(f)), Box::new(b.map(f))),
            Expr::Flags(op, a, b, w) => Expr::Flags(op, Box::new(a.map(f)), Box::new(b.map(f)), w),
            Expr::Select(c, a, b) => {
                Expr::Select(Box::new(c.map(f)), Box::new(a.map(f)), Box::new(b.map(f)))
            }
            Expr::Call(c, args) => {
                let c = match *c {
                    Callee::Ptr(p) => Callee::Ptr(p.map(f)),
                    other => other,
                };
                Expr::Call(Box::new(c), args.into_iter().map(|a| a.map(f)).collect())
            }
            other => other,
        };
        f(e)
    }

    /// The locations this expression reads.
    pub fn reads(&self, out: &mut Vec<Loc>) {
        self.walk(&mut |e| {
            if let Expr::Loc(l) = e {
                out.push(*l);
            }
        });
    }

    /// Does it read a parameter (`Param`)?
    pub fn walk_any_param(&self) -> bool {
        let mut found = false;
        self.walk(&mut |e| found |= matches!(e, Expr::Param(..)));
        found
    }

    /// The index a table is read with: `i` of the first `i * k` or `i << k`
    /// (`k` a constant) in it, this expression first.
    pub fn scaled_index(&self) -> Option<Expr> {
        let mut found = None;
        self.walk(&mut |e| {
            if found.is_none()
                && let Expr::Bin(BinOp::Mul | BinOp::Shl, a, c, _) = e
                && matches!(**c, Expr::Const(..))
            {
                found = Some((**a).clone());
            }
        });
        found
    }

    /// Does `x` appear anywhere in it?
    pub fn walk_any(&self, x: &Expr) -> bool {
        let mut found = false;
        self.walk(&mut |e| {
            if e == x {
                found = true;
            }
        });
        found
    }

    /// Is parameter `k` in it, and no other?
    pub fn only_param(&self, k: u32) -> bool {
        let (mut own, mut other) = (false, false);
        self.walk(&mut |e| {
            if let Expr::Param(n, _) = e {
                own |= *n == k;
                other |= *n != k;
            }
        });
        own && !other
    }

    pub fn count_loc(&self, l: Loc) -> usize {
        let mut n = 0;
        self.walk(&mut |e| {
            if let Expr::Loc(x) = e
                && *x == l
            {
                n += 1;
            }
        });
        n
    }

    /// Does it read memory (so it can't move past a store or a call)?
    pub fn reads_memory(&self) -> bool {
        let mut found = false;
        self.walk(&mut |e| {
            if matches!(e, Expr::Load(..) | Expr::Call(..) | Expr::Unknown(_)) {
                found = true;
            }
        });
        found
    }

    pub fn has_call(&self) -> bool {
        let mut found = false;
        self.walk(&mut |e| {
            if let Expr::Call(c, _) = e
                && !matches!(&**c, Callee::Named(n) if n.starts_with("__builtin") || n.starts_with("__read"))
                // (The high half of a product: arithmetic, which a
                // division by a constant leaves unread, `x8 = __mulh(a1,
                // 0xa3d70a3d70a3d70b) + a1 >> 6;` beside `a1 / 100`.)
                && !(matches!(&**c, Callee::Named(n) if n == "__mulh" || n == "__umulh")
                    && !crate::switches::on("KIRE_MULH_AS_CALL"))
            {
                found = true;
            }
        });
        found
    }

    /// Replace every read of `l` by `with`.
    pub fn subst(self, l: Loc, with: &Expr) -> Expr {
        self.map(&mut |e| match e {
            Expr::Loc(x) if x == l => with.clone(),
            e => e,
        })
    }

    /// Is it simple enough to copy to several places (constants, other
    /// variables, addresses)?
    pub fn is_simple(&self) -> bool {
        match self {
            Expr::Const(..)
            | Expr::FConst(..)
            | Expr::Param(..)
            | Expr::StackAddr(_)
            | Expr::Global(_) => true,
            // A 32-bit constant in a 64-bit register (`eax = 7`).
            Expr::Zext(c, 4, 8) => matches!(**c, Expr::Const(..)),
            // A half of a 64-bit parameter in a pair of registers (32-bit
            // ARM, MIPS), read from its own slot, which nothing writes
            // after the entry: as the parameter itself, so that the pair
            // put together again is it (`a < b`, not `(int64_t)((uint64_t)
            // (uint32_t)((uint64_t)a >> 32) << 32 | (uint64_t)(uint32_t)
            // result) < b` after `result = (int32_t)a`).
            Expr::Trunc(x, 4) => {
                let slot = |e: &Expr| {
                    matches!(e, Expr::Loc(Loc::Stack(o, 8)) if *o >= super::passes::STRUCT_PARAMS)
                };
                (slot(x)
                    || matches!(&**x, Expr::Bin(BinOp::Shr, y, c, 8)
                        if slot(y) && matches!(**c, Expr::Const(32, _))))
                    && !crate::switches::on("KIRE_PAIR_HALVES_OFF")
            }
            _ => false,
        }
    }

    /// A 32-bit parameter as RISC-V holds it in its register, as simple as
    /// the parameter itself. Change 1112.
    pub fn is_param_in_register(&self, conv: super::Conv) -> bool {
        conv == super::Conv::RiscV64 && matches!(self, Expr::Sext(p, 4, 8) if matches!(**p, Expr::Param(_, 4)))
    }

    /// The width of the value in bytes, as far as it is known.
    pub fn width(&self) -> u8 {
        match self {
            Expr::Const(_, w)
            | Expr::FConst(_, w)
            | Expr::Param(_, w)
            | Expr::Load(_, w, _)
            | Expr::Bin(.., w)
            | Expr::Neg(_, w)
            | Expr::Not(_, w)
            | Expr::Trunc(_, w)
            | Expr::Bits(_, w, _) => *w,
            Expr::Zext(_, _, w)
            | Expr::Sext(_, _, w)
            | Expr::IntToFloat(_, _, w)
            | Expr::FloatToInt(_, _, w)
            | Expr::FloatToFloat(_, _, w) => *w,
            Expr::Loc(Loc::Stack(_, w)) => *w,
            Expr::Select(_, a, _) => a.width(),
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..) => 1,
            _ => 8,
        }
    }

    pub fn is_float(&self) -> bool {
        match self {
            Expr::FConst(..) | Expr::IntToFloat(..) | Expr::FloatToFloat(..) => true,
            Expr::Load(_, _, f) | Expr::Bits(_, _, f) => *f,
            // The x87 stack only holds floats.
            Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) => super::simplify::is_fpu(*r),
            Expr::Bin(op, ..) => {
                matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
            }
            Expr::Select(_, a, _) => a.is_float(),
            Expr::Neg(a, _) => a.is_float(),
            _ => false,
        }
    }

    /// A 64-bit value from its 32-bit halves.
    pub fn pair(lo: Expr, hi: Expr) -> Expr {
        Expr::Bin(
            BinOp::Or,
            Box::new(Expr::Zext(Box::new(lo), 4, 8)),
            Box::new(Expr::Bin(
                BinOp::Shl,
                Box::new(Expr::Zext(Box::new(hi), 4, 8)),
                Box::new(Expr::Const(32, 8)),
                8,
            )),
            8,
        )
    }

    pub fn is_condition(&self) -> bool {
        matches!(
            self,
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..)
        )
    }
}

pub fn mask(v: u64, w: u8) -> u64 {
    if w >= 8 {
        v
    } else {
        v & ((1u64 << (w as u32 * 8)) - 1)
    }
}

pub fn sign_extend(v: u64, w: u8) -> i64 {
    if w >= 8 {
        v as i64
    } else {
        let bits = w as u32 * 8;
        ((v << (64 - bits)) as i64) >> (64 - bits)
    }
}

/// A statement, with the addresses of the instructions it came from.
#[derive(Clone, Debug)]
pub struct Stmt {
    pub kind: StmtKind,
    pub addrs: Vec<u64>,
}

/// What the lifter and the stack pass learn about a call's arguments
/// before `call_args` finds them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CallHints {
    /// The stack pointer at the call, when the stack pass knows it (for
    /// arguments passed on the stack).
    pub sp: Option<i64>,
    /// The number of 4-byte arguments, when the lifter knows it (a callee
    /// that pops them, `ret n`).
    pub nargs: Option<usize>,
    /// The most 4-byte slots of arguments it takes (a Windows API).
    pub maxargs: Option<usize>,
    /// The argument registers it takes, no more and no fewer (a C++ library
    /// function's, by its name: `library_args`).
    pub regargs: Option<usize>,
    /// Its arguments are as a prototype without `...` lays them out
    /// (`call_args`).
    pub by_proto: bool,
    /// The callee returns a struct through memory the caller gives it (a
    /// hidden pointer, not among `args`): where (`*into = f(args)`).
    pub into: Option<Box<Expr>>,
    /// 32-bit x86 on Windows, a call through a pointer: the bytes of
    /// arguments the callee takes off the stack (stdcall, thiscall), as
    /// the caller's code shows (no `add esp, N` after it). Change 846.
    pub callee_pops: Option<u32>,
    /// ... and the call's own address, which C that compiles names in a
    /// note where it casts the call so (change 848).
    pub pops_at: Option<u64>,
    /// 32-bit x86: a virtual call whose object is in ecx, MSVC's thiscall
    /// (`this_of_virtual`): its first argument is ecx (change 852).
    pub this_ecx: bool,
    /// The function the pointer called was compared with on the way here
    /// (`if (f != Env::Open) f(env)`, GCC's guess at a virtual method):
    /// one of its type (change 1043).
    pub compared: Option<u64>,
    /// The prototype the type of the struct's member it is called through
    /// gives (`virtuals::virtual_calls`, change 1084).
    pub through: Option<std::sync::Arc<super::proto::Proto>>,
}

#[derive(Clone, Debug)]
pub enum StmtKind {
    /// `loc = value`.
    Assign(Loc, Expr),
    /// `*(T*)addr = value`.
    Store(Expr, Expr, u8),
    /// A call: its result goes to `ret` (when used). `args` is filled in
    /// once the arguments are known; `clobbers` are the registers it
    /// doesn't preserve.
    Call {
        ret: Option<Loc>,
        /// A second result (Rust's pairs, rax:rdx), when used.
        ret2: Option<Loc>,
        callee: Callee,
        args: Vec<Expr>,
        clobbers: Vec<Loc>,
        /// The registers that may hold arguments, in order.
        arg_regs: Vec<Loc>,
        /// A call that doesn't return (a jump to another function).
        tail: bool,
        /// What is known of the arguments before they are found.
        hints: CallHints,
    },
    /// An instruction the decompiler doesn't translate, with the
    /// locations it reads and writes.
    Asm {
        text: String,
        reads: Vec<Loc>,
        writes: Vec<Loc>,
    },
    /// Block ends.
    Jump(u64),
    Branch(Expr, u64, u64),
    /// The path ends without returning (a trap, a call that doesn't
    /// return, or code that runs into something not decoded).
    NoReturn,
    /// Indirect jump: `goto *target`, with the known targets (a switch).
    IndirectJump(Expr, Vec<u64>),
    Return(Option<Expr>),
    /// Nothing left (an instruction that was folded away); keeps its
    /// address for the line map.
    Nop,
}

impl Stmt {
    pub fn new(kind: StmtKind, addr: u64) -> Stmt {
        Stmt {
            kind,
            addrs: vec![addr],
        }
    }

    /// Locations written.
    pub fn defs(&self) -> Vec<Loc> {
        match &self.kind {
            StmtKind::Assign(l, _) => vec![*l],
            StmtKind::Call {
                ret,
                ret2,
                clobbers,
                callee,
                arg_regs,
                ..
            } => {
                let mut v = clobbers.clone();
                if let Some(r) = ret {
                    v.push(*r);
                }
                if let Some(r) = ret2 {
                    v.push(*r);
                }
                // (`rep movs` and `rep stos`, lifted as `__movs8` and
                // `__stos1`, leave the flags as they were: `cmp byte
                // [rsp+8], 0; rep movsb; jns`.)
                // (Nor does a call that stands for the stores of a string
                // built in place, `built::rewrite`, change anything: MinGW
                // SQLite's `pragmaVtabConnect` compares, stores "CREATE
                // TABLE x", then branches; it had become `if (!flags)`,
                // which nothing sets. Change 976, `KIRE_BUILT_CALL_FLAGS`.)
                let stores = matches!(callee, Callee::Named(_))
                    && clobbers.is_empty()
                    && arg_regs.is_empty()
                    && !crate::switches::on("KIRE_BUILT_CALL_FLAGS");
                if !stores && !keeps_flags(callee) {
                    v.push(Loc::Flags);
                }
                v
            }
            StmtKind::Asm { writes, .. } => writes.clone(),
            _ => Vec::new(),
        }
    }

    /// Locations read.
    pub fn uses(&self) -> Vec<Loc> {
        let mut v = Vec::new();
        match &self.kind {
            StmtKind::Assign(_, e) => e.reads(&mut v),
            StmtKind::Store(a, e, _) => {
                a.reads(&mut v);
                e.reads(&mut v);
            }
            StmtKind::Call { callee, args, hints, .. } => {
                if let Callee::Ptr(p) = callee {
                    p.reads(&mut v);
                }
                for a in args {
                    a.reads(&mut v);
                }
                if let Some(d) = &hints.into {
                    d.reads(&mut v);
                }
            }
            StmtKind::Asm { reads, .. } => v.extend(reads),
            StmtKind::Branch(c, ..) => c.reads(&mut v),
            StmtKind::IndirectJump(e, _) => e.reads(&mut v),
            StmtKind::Return(Some(e)) => e.reads(&mut v),
            _ => {}
        }
        v
    }

    /// Has an effect besides the locations it writes (memory, calls,
    /// control flow)?
    pub fn has_side_effect(&self) -> bool {
        match &self.kind {
            StmtKind::Assign(_, e) => e.has_call(),
            StmtKind::Nop => false,
            _ => true,
        }
    }

    pub fn is_barrier(&self) -> bool {
        matches!(
            self.kind,
            StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. }
        )
    }

    /// Apply `f` to every expression of the statement.
    pub fn map_exprs(&mut self, f: &mut dyn FnMut(Expr) -> Expr) {
        let take = |e: &mut Expr, f: &mut dyn FnMut(Expr) -> Expr| {
            let old = std::mem::replace(e, Expr::Const(0, 1));
            *e = f(old);
        };
        match &mut self.kind {
            StmtKind::Assign(_, e) => take(e, f),
            StmtKind::Store(a, e, _) => {
                take(a, f);
                take(e, f);
            }
            StmtKind::Call { callee, args, hints, .. } => {
                if let Callee::Ptr(p) = callee {
                    take(p, f);
                }
                for a in args {
                    take(a, f);
                }
                if let Some(d) = &mut hints.into {
                    take(d, f);
                }
            }
            StmtKind::Branch(c, ..) => take(c, f),
            StmtKind::IndirectJump(e, _) => take(e, f),
            StmtKind::Return(Some(e)) => take(e, f),
            _ => {}
        }
    }

    /// The deepest of its expressions.
    pub fn depth(&self) -> usize {
        self.exprs().into_iter().map(Expr::depth).max().unwrap_or(0)
    }

    /// The statement's expressions.
    pub fn exprs(&self) -> Vec<&Expr> {
        match &self.kind {
            StmtKind::Assign(_, e) => vec![e],
            StmtKind::Store(a, e, _) => vec![a, e],
            StmtKind::Call { callee, args, hints, .. } => {
                let mut v: Vec<&Expr> = Vec::new();
                if let Callee::Ptr(p) = callee {
                    v.push(p);
                }
                v.extend(args.iter());
                if let Some(d) = &hints.into {
                    v.push(d);
                }
                v
            }
            StmtKind::Branch(c, ..) => vec![c],
            StmtKind::IndirectJump(e, _) => vec![e],
            StmtKind::Return(Some(e)) => vec![e],
            _ => Vec::new(),
        }
    }

    pub fn is_terminator(&self) -> bool {
        matches!(
            self.kind,
            StmtKind::Jump(_)
                | StmtKind::Branch(..)
                | StmtKind::IndirectJump(..)
                | StmtKind::Return(_)
                | StmtKind::NoReturn
                | StmtKind::Call { tail: true, .. }
        )
    }
}

/// A basic block: straight-line statements, ending in a terminator.
#[derive(Clone, Debug)]
pub struct Block {
    pub start: u64,
    pub stmts: Vec<Stmt>,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
}

impl fmt::Display for Loc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Loc::Reg(r) => write!(f, "r{r}"),
            Loc::Flags => write!(f, "flags"),
            Loc::Stack(o, _) => write!(f, "stack{o:+}"),
            Loc::Temp(t) => write!(f, "t{t}"),
            Loc::Web(r, n) => write!(f, "r{r}_{}", n + 1),
        }
    }
}

/// The float `w` bytes (4 or 8) hold when it is a plain number (see
/// `plain_double`).
pub fn plain_float(bits: u64, w: u8) -> Option<f64> {
    match w {
        8 => plain_double(bits),
        4 => {
            let f = f32::from_bits(bits as u32);
            if !f.is_finite() || f == 0.0 || !(1e-6..1e12).contains(&f.abs()) {
                return None;
            }
            let digits = format!("{f}")
                .trim_start_matches('-')
                .replace('.', "")
                .trim_start_matches('0')
                .len();
            (digits <= 8).then_some(f as f64)
        }
        _ => None,
    }
}

/// The double 64 bits hold when it is a plain number (few digits, a
/// sensible size, like 30.0 for 0x403e000000000000): bits more likely a
/// float than an integer.
pub fn plain_double(bits: u64) -> Option<f64> {
    let f = f64::from_bits(bits);
    if !f.is_finite() || f == 0.0 || !(1e-6..1e12).contains(&f.abs()) {
        return None;
    }
    let s = format!("{f}");
    let digits = s
        .trim_start_matches('-')
        .replace('.', "")
        .trim_start_matches('0')
        .len();
    (digits <= 8).then_some(f)
}

/// A string instruction's stand-in (`__movs8`, `__stos1`, from `rep movs`
/// and `rep stos`), which doesn't change the flags, unlike a call.
pub fn keeps_flags(c: &Callee) -> bool {
    matches!(c, Callee::Named(n) if !crate::switches::on("KIRE_STRING_FLAGS_OFF")
        && (n.starts_with("__movs") || n.starts_with("__stos"))
        && n[6..].parse::<u8>().is_ok())
}
