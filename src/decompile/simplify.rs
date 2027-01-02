//! Expression simplification: constant folding, casts, the merging of
//! partial register writes, and flags into comparisons.

use std::cell::Cell;

use super::ir::*;

thread_local! {
    /// The width of a general register (8 for x86-64, 4 for x86).
    pub static FULL: Cell<u8> = const { Cell::new(8) };
    /// The first register number that is a vector register (16 on x86).
    pub static VEC_BASE: Cell<u8> = const { Cell::new(16) };
    /// The binary is big-endian (MIPS): a value's low bytes are its last.
    pub static BIG_ENDIAN: Cell<bool> = const { Cell::new(false) };
}

pub fn big_endian() -> bool {
    BIG_ENDIAN.with(|b| b.get())
}

/// Vector (and floating-point) registers: 32 from VEC_BASE. Numbers above
/// them are other registers (x86 segment registers).
/// The x87 registers (x86), by their place on the stack from the bottom:
/// 8-byte floating point values.
pub const FPU0: u8 = 72;

/// The bytes of an 80-bit `long double`: `x86::X87_W`.
pub const X87_W: u8 = 10;

/// A `long double`'s mantissa, and the exponent of its lowest bit: of an
/// 80-bit number, or AArch64's of 128 (by how many bytes there are).
fn long_parts(bytes: &[u8]) -> Option<(bool, u128, i32)> {
    if bytes.len() == 16 {
        let v = u128::from_le_bytes(bytes.try_into().ok()?);
        let x = (v >> 112) as i32 & 0x7fff;
        let m = v & ((1 << 112) - 1);
        let m = if x == 0 { m } else { m | 1 << 112 };
        return (x != 0x7fff).then_some((v >> 127 == 1, m, x.max(1) - 16383 - 112));
    }
    let m = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
    let e = u16::from_le_bytes(bytes.get(8..10)?.try_into().ok()?);
    let x = i32::from(e & 0x7fff);
    // (A number as the unit writes it: its first bit said.)
    (x != 0x7fff && (m >> 63 == 1 || m == 0 && x == 0)).then_some((e >> 15 == 1, m.into(), x - 16383 - 63))
}

/// The number, where a `double` is exactly it.
pub fn long_value(bytes: &[u8]) -> Option<f64> {
    if bytes.get(..10)? == [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x7f] {
        return Some(f64::INFINITY);
    }
    if bytes.len() == 16 && bytes[..14].iter().all(|b| *b == 0) && bytes[14..] == [0xff, 0x7f] {
        return Some(f64::INFINITY);
    }
    let (neg, m, e) = long_parts(bytes)?;
    // (More digits than a `double` has; the last 11 of an 80-bit number's.)
    let rest = if bytes.len() == 16 { (1 << 60) - 1 } else { 0x7ff };
    if m != 0 && !(-1000..=950).contains(&e) || m & rest != 0 {
        return None;
    }
    let x = m as f64 * 2f64.powi(e);
    Some(if neg { -x } else { x })
}

/// The number as C writes it: `LDBL_MAX` to read, a decimal one that is it
/// (`0.1L`), else its bits, `0xc90fdaa22168c235p-62L`.
pub fn long_literal(bytes: &[u8], names: bool) -> Option<String> {
    let (neg, m, e) = long_parts(bytes)?;
    let sign = if neg { "-" } else { "" };
    let bits = if bytes.len() == 16 { 113 } else { 64 };
    if names && m == (1 << bits) - 1 && e == 16384 - bits {
        return Some(format!("{sign}LDBL_MAX"));
    }
    if names && m == 1 << (bits - 1) && e == 1 - 16382 - bits {
        return Some(format!("{sign}LDBL_MIN"));
    }
    if m != 0 && (-1000..=950).contains(&e) {
        let near = format!("{}", m as f64 * 2f64.powi(e));
        if decimal_as_long(&near, bits) == Some((m, e)) {
            return Some(format!("{sign}{near}L"));
        }
    }
    Some(format!("{sign}{m:#x}p{e}L"))
}

/// The nearest number of `bits` bits to a decimal one (`0.1`) of a few
/// digits: its mantissa and the exponent of its lowest bit.
fn decimal_as_long(text: &str, bits: i32) -> Option<(u128, i32)> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    if part.len() > 18 {
        return None;
    }
    let digits: u128 = format!("{whole}{part}").parse().ok()?;
    let by = 10u128.pow(part.len() as u32);
    if digits == 0 || digits >= 1 << 64 {
        return None;
    }
    // Its bits, one after another, as many from the first set and one to
    // round.
    let (mut m, mut rest) = (digits / by, digits % by);
    let mut e = 0;
    while m < 1 << bits {
        rest *= 2;
        m = m << 1 | u128::from(rest >= by);
        rest %= by;
        e -= 1;
    }
    let half = m & 1 == 1;
    m >>= 1;
    e += 1;
    if half && (rest > 0 || m & 1 == 1) {
        m += 1;
    }
    Some(if m == 1 << bits { (1 << (bits - 1), e + 1) } else { (m, e) })
}

pub fn is_fpu(r: u8) -> bool {
    (FPU0..FPU0 + 8).contains(&r)
}

pub fn is_vec(r: u8) -> bool {
    let b = VEC_BASE.with(|v| v.get());
    r >= b && r < b + 32
}

fn full() -> u8 {
    FULL.with(|f| f.get())
}

fn width_of_addr() -> u8 {
    full()
}

/// The width of an expression, knowing register widths.
pub fn width(e: &Expr) -> u8 {
    match e {
        Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) => {
            if is_fpu(*r) {
                8
            } else if is_vec(*r) {
                16
            } else {
                full()
            }
        }
        Expr::Loc(Loc::Flags) => 8,
        Expr::Loc(Loc::Temp(_)) => full(),
        Expr::StackAddr(_) | Expr::Global(_) => full(),
        e => e.width(),
    }
}

fn pure(e: &Expr) -> bool {
    !e.reads_memory()
}

fn all_ones(w: u8) -> u64 {
    mask(u64::MAX, w)
}

/// Simplify until nothing changes (a few rounds at most).
pub fn simplify(e: Expr) -> Expr {
    let mut e = e;
    for _ in 0..6 {
        let next = e.clone().map(&mut step);
        if next == e {
            return next;
        }
        e = next;
    }
    e
}

/// The finite float with bits `v` (`w` bytes wide).
/// The float bits hold, when a program would have it as a constant: not
/// a NaN or an infinity, and not so tiny or huge (`4.2e-314`, integers
/// copied through a float register) that it is more likely other data.
fn float_bits(v: u64, w: u8) -> Option<f64> {
    let f = match w {
        4 => f32::from_bits(v as u32) as f64,
        8 => f64::from_bits(v),
        _ => return None,
    };
    (f.is_finite() && (f == 0.0 || (1e-30..1e30).contains(&f.abs()))).then_some(f)
}

fn konst(e: &Expr) -> Option<u64> {
    match e {
        Expr::Const(v, _) => Some(*v),
        Expr::Zext(c, 4, 8) => match **c {
            Expr::Const(v, _) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

fn fold_bin(op: BinOp, a: u64, b: u64, w: u8) -> Option<u64> {
    let bits = w as u32 * 8;
    let sa = sign_extend(a, w);
    let sb = sign_extend(b, w);
    Some(mask(
        match op {
            BinOp::Add => a.wrapping_add(b),
            BinOp::Sub => a.wrapping_sub(b),
            BinOp::Mul => a.wrapping_mul(b),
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
                    mask(a, w) >> b
                }
            }
            BinOp::Sar => (sa >> b.min(63)) as u64,
            BinOp::UDiv if b != 0 => mask(a, w) / mask(b, w),
            BinOp::URem if b != 0 => mask(a, w) % mask(b, w),
            BinOp::SDiv if sb != 0 => sa.wrapping_div(sb) as u64,
            BinOp::SRem if sb != 0 => sa.wrapping_rem(sb) as u64,
            _ => return None,
        },
        w,
    ))
}

fn fold_cmp(op: CmpOp, a: u64, b: u64, w: u8) -> Option<bool> {
    let (sa, sb) = (sign_extend(a, w), sign_extend(b, w));
    let (ua, ub) = (mask(a, w), mask(b, w));
    Some(match op {
        CmpOp::Eq => ua == ub,
        CmpOp::Ne => ua != ub,
        CmpOp::Lt => sa < sb,
        CmpOp::Le => sa <= sb,
        CmpOp::Gt => sa > sb,
        CmpOp::Ge => sa >= sb,
        CmpOp::Ult => ua < ub,
        CmpOp::Ule => ua <= ub,
        CmpOp::Ugt => ua > ub,
        CmpOp::Uge => ua >= ub,
        _ => return None,
    })
}

fn b(e: Expr) -> Box<Expr> {
    Box::new(e)
}

/// One simplification step at a node whose children are simplified.
/// A constant compared as a float, or added, subtracted, multiplied or
/// divided as one, is one, whatever it looks like: `x > 1e-10f`, whose
/// constant out of memory had been taken for the number 0x2edbe6ff (not a
/// `plain_float`) and compared with as such. Change 1008,
/// `KIRE_FLOAT_OPERAND_BITS`.
fn float_operands(e: Expr) -> Expr {
    let one = |c: Expr| match c {
        Expr::Const(v, w @ (4 | 8)) => {
            let x = if w == 4 { f32::from_bits(v as u32) as f64 } else { f64::from_bits(v) };
            if x.is_nan() || crate::switches::on("KIRE_FLOAT_OPERAND_BITS") { Expr::Const(v, w) } else { Expr::FConst(x, w) }
        }
        c => c,
    };
    let konst = |e: &Expr| matches!(e, Expr::Const(_, 4 | 8));
    match e {
        Expr::Cmp(op, a, b, w)
            // (Beside a float: `memcmp`'s result is compared by these too.)
            if (konst(&a) || konst(&b))
                && (a.is_float() || b.is_float())
                && matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe | CmpOp::Eq | CmpOp::Ne) =>
        {
            Expr::Cmp(op, Box::new(one(*a)), Box::new(one(*b)), w)
        }
        Expr::Bin(op @ (BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv), a, b, w) if konst(&a) || konst(&b) => {
            Expr::Bin(op, Box::new(one(*a)), Box::new(one(*b)), w)
        }
        Expr::Flags(FlagOp::FCmp, a, b, w) if (konst(&a) || konst(&b)) && (a.is_float() || b.is_float()) => {
            Expr::Flags(FlagOp::FCmp, Box::new(one(*a)), Box::new(one(*b)), w)
        }
        e => e,
    }
}

fn step(e: Expr) -> Expr {
    match float_operands(e) {
        Expr::Bin(op, x, y, w) => bin(op, *x, *y, w),
        Expr::Neg(x, w) => match *x {
            Expr::Const(v, _) => Expr::c(v.wrapping_neg(), w),
            Expr::FConst(v, fw) => Expr::FConst(-v, fw),
            Expr::Neg(y, _) => *y,
            x => Expr::Neg(b(x), w),
        },
        Expr::Not(x, w) => match *x {
            Expr::Const(v, _) => Expr::c(!v, w),
            Expr::Not(y, _) => *y,
            x => Expr::Not(b(x), w),
        },
        Expr::Trunc(x, w) => trunc(*x, w),
        Expr::Zext(x, f, t) => {
            if f >= t {
                return trunc(*x, t);
            }
            match *x {
                // A 32-bit constant written to a 64-bit register stays one,
                // so it prints as `eax = 10`.
                Expr::Const(v, 4) if f == 4 && t == 8 => Expr::Zext(b(Expr::Const(v, 4)), 4, 8),
                // An address put in a 32-bit register of 64-bit code that
                // isn't position-independent (`mov esi, offset string`,
                // FreeBSD's programs): the 64-bit register holds the
                // address, not a 32-bit number (`"os_unix.c:%d"`, not
                // `(uint32_t)("os_unix.c:%d")`: 1,079 in FreeBSD's SQLite).
                // Change 867, `KIRE_GLOBAL_ZEXT_OFF`.
                Expr::Global(g)
                    if f == 4
                        && t == 8
                        && g <= u32::MAX as u64
                        && !crate::switches::on("KIRE_GLOBAL_ZEXT_OFF") =>
                {
                    Expr::Global(g)
                }
                Expr::Const(v, _) => Expr::c(v, t),
                Expr::Zext(y, f2, _) => Expr::Zext(y, f2, t),
                x => Expr::Zext(b(x), f, t),
            }
        }
        Expr::Sext(x, f, t) => {
            if f >= t {
                return trunc(*x, t);
            }
            match *x {
                Expr::Const(v, _) => Expr::c(sign_extend(v, f) as u64, t),
                Expr::Sext(y, f2, _) => Expr::Sext(y, f2, t),
                x => Expr::Sext(b(x), f, t),
            }
        }
        Expr::LNot(x) => match *x {
            Expr::LNot(y) => *y,
            Expr::Const(v, w) => Expr::Const((v == 0) as u64, w),
            Expr::Cmp(op, a, c, w) => match op.negate() {
                Some(n) => Expr::Cmp(n, a, c, w),
                None => Expr::LNot(b(Expr::Cmp(op, a, c, w))),
            },
            Expr::LAnd(p, q) => Expr::LOr(b(Expr::lnot(*p)), b(Expr::lnot(*q))),
            Expr::LOr(p, q) => Expr::LAnd(b(Expr::lnot(*p)), b(Expr::lnot(*q))),
            x => Expr::LNot(b(x)),
        },
        Expr::Cmp(op, x, y, w) => cmp(op, *x, *y, w),
        // A 64-bit compare done in halves.
        Expr::LOr(p, q) => match super::pairs::compare(&p, &q)
            .or_else(|| super::pairs::equal(CmpOp::Ne, &p, &q))
            .or_else(|| super::pairs::above(&p, &q, true))
            .or_else(|| float_equality(&p, &q, CmpOp::Ne))
        {
            Some(c) => c,
            None => Expr::LOr(p, q),
        },
        Expr::LAnd(p, q) => match super::pairs::compare_and(&p, &q)
            .or_else(|| super::pairs::equal(CmpOp::Eq, &p, &q))
            .or_else(|| super::pairs::above(&p, &q, false))
            .or_else(|| float_equality(&p, &q, CmpOp::Eq))
        {
            Some(c) => c,
            None => Expr::LAnd(p, q),
        },
        Expr::Select(c, x, y) => {
            if x == y {
                return *x;
            }
            if let Some(e) = float_equality_chosen(&c, &x, &y) {
                return e;
            }
            // c ? 1 : 0 and c ? 0 : 1 are the condition as a number.
            if c.is_condition() {
                match (&*x, &*y) {
                    (Expr::Const(1, w), Expr::Const(0, _)) => return Expr::zext(*c, 1, *w),
                    (Expr::Const(0, w), Expr::Const(1, _)) => {
                        return Expr::zext(simplify_lnot(*c), 1, *w);
                    }
                    _ => {}
                }
            }
            // c ? x : (!c ? y : z) is c ? x : y (ARM's `movge r0, #0;
            // movlt r0, #1`, a choice each).
            if let Expr::Select(c2, y2, _) = &*y
                && (simplify_lnot((*c).clone()) == **c2 || simplify_lnot((**c2).clone()) == *c)
                && !crate::switches::on("KIRE_SELECT_NEGATED_KEEP")
            {
                return simplify(Expr::Select(c, x, y2.clone()));
            }
            // c ? x : (c ? y : z) is c ? x : z, and c ? (c ? x : y) : z is
            // c ? x : z (`ldrgt r3, [pc, 16]; addgt r3, pc, r3`).
            if let Expr::Select(c2, _, z) = &*y
                && c == *c2
                && !crate::switches::on("KIRE_SELECT_SAME_KEEP")
            {
                return simplify(Expr::Select(c, x, z.clone()));
            }
            if let Expr::Select(c2, x2, _) = &*x
                && c == *c2
                && !crate::switches::on("KIRE_SELECT_SAME_KEEP")
            {
                return simplify(Expr::Select(c, x2.clone(), y));
            }
            match *c {
                Expr::Const(v, _) => {
                    if v != 0 {
                        *x
                    } else {
                        *y
                    }
                }
                c => Expr::Select(b(c), x, y),
            }
        }
        Expr::Cond(cc, f) => cond(cc, *f),
        Expr::Bits(x, w, fl) => match *x {
            // (A `float` where eight bytes are taken, `movss xmm0, [one];
            // movlps [rbx+0x534], xmm0`: its four, then the zeros the load
            // left after them, two members `1.0f` and `0.0f`, not the
            // `double` 1.0. Dear ImGui's `ImGuiStyle`. Change 1050,
            // `KIRE_FLOAT_BITS_AS_DOUBLE`.)
            Expr::FConst(v, 4) if fl && w == 8 && !crate::switches::on("KIRE_FLOAT_BITS_AS_DOUBLE") => {
                Expr::Const(u64::from((v as f32).to_bits()), 8)
            }
            Expr::FConst(v, _) if fl => Expr::FConst(v, w),
            // An integer constant used as a float: the float it holds.
            Expr::Const(v, cw) if fl && cw == w && let Some(x) = float_bits(v, w) => Expr::FConst(x, w),
            Expr::Bits(y, _, _) => Expr::Bits(y, w, fl),
            x if fl && x.is_float() && x.width() == w => x,
            // (The first of two floats loaded together: it, `min.x > *want`'s
            // `x`, not the eight bytes as a `double`. Change 1050,
            // `KIRE_FIRST_FLOAT_AS_DOUBLE`.)
            Expr::Load(a, 8, true) if fl && w == 4 && !big_endian() && !crate::switches::on("KIRE_FIRST_FLOAT_AS_DOUBLE") => {
                Expr::Load(a, 4, true)
            }
            // (A zero vector's half as a number: 0, not `__bits_int64_t(0.0)`
            // (two null pointers passed through `xorps xmm0, xmm0; movups
            // [rsp+8], xmm0`). Change 728.)
            Expr::Const(0, _) if !fl => Expr::Const(0, w),
            Expr::FConst(v, _) if !fl && v == 0.0 && v.is_sign_positive() => Expr::Const(0, w),
            // (The low lane of a packed conversion of a scalar, `movss
            // xmm0, [esp+0xd0]; cvtps2pd xmm0, xmm0`, MSVC's float to
            // double: the conversion, `(double)a2`, not the vector's bits
            // passed on (`_mm_cvtps_pd(a2)` given to `printf`'s `%g`, 16
            // bytes on the stack, MSVC tinyxml2's
            // `XMLAttribute::SetAttribute(float)`). Change 827,
            // `KIRE_PACKED_CVT_LOW_OFF`.)
            Expr::Call(ref c, ref args)
                if fl
                    && let [a] = args.as_slice()
                    && let Callee::Named(n) = &**c
                    && ((n == "_mm_cvtps_pd" && w == 8 && width(a) == 4)
                        || (n == "_mm_cvtpd_ps" && w == 4 && width(a) == 8))
                    && !crate::switches::on("KIRE_PACKED_CVT_LOW_OFF") =>
            {
                let from = width(a);
                simplify(Expr::FloatToFloat(b(a.clone()), from, w))
            }
            // (A `float` constant set up as a vector's lanes, `movi v0.2s,
            // #0x38, lsl #24`, clang's way for 1/32768: the constant.
            // Change 1009, `KIRE_NEON_LOW_LANE_OFF`.)
            Expr::Call(ref c, ref args)
                if fl
                    && let [Expr::Const(v, _)] = args.as_slice()
                    && matches!(&**c, Callee::Named(n)
                        if matches!((n.as_str(), w), ("vmov_n_u32" | "vmovq_n_u32", 4) | ("vmov_n_u64" | "vmovq_n_u64", 8)))
                    && let Some(x) = float_bits(*v, w)
                    && !crate::switches::on("KIRE_NEON_LOW_LANE_OFF") =>
            {
                Expr::FConst(x, w)
            }
            x => Expr::Bits(b(x), w, fl),
        },
        // A float constant widened: the double, where it reads the same
        // (`100.0`; `0.1f` is 0.10000000149011612 as a double: kept).
        Expr::FloatToFloat(x, 4, to @ (8 | X87_W)) => match *x {
            Expr::FConst(v, 4)
                if (format!("{}", v as f32).parse::<f64>() == Ok(v)
                    // (A whole number: `9223372036854775808.0`.)
                    || (v.fract() == 0.0 && v.abs() < 2e19 && !crate::switches::on("KIRE_FLOAT_BITS_WIDENED")))
                    && !crate::switches::on("KIRE_FCONST_WIDEN_OFF") =>
            {
                Expr::FConst(v, to)
            }
            // (One loaded as its bits, `flds [ebx - 0x1234]`: the number, not
            // `(double)0x5f000000`, which C converts. Change 1053,
            // `KIRE_FLOAT_BITS_WIDENED`.)
            Expr::Const(v, 4)
                if f32::from_bits(v as u32).is_finite() && !crate::switches::on("KIRE_FLOAT_BITS_WIDENED") =>
            {
                simplify(Expr::FloatToFloat(b(Expr::FConst(f32::from_bits(v as u32).into(), 4)), 4, to))
            }
            // (An infinity's bits: `v == HUGE_VALL`.)
            Expr::Const(v, 4) if to == X87_W && f32::from_bits(v as u32).is_infinite() => {
                Expr::FConst(f32::from_bits(v as u32).into(), to)
            }
            x => Expr::FloatToFloat(b(x), 4, to),
        },
        Expr::FloatToFloat(x, 8, X87_W) => match *x {
            Expr::FConst(v, 8) => Expr::FConst(v, X87_W),
            x => Expr::FloatToFloat(b(x), 8, X87_W),
        },
        Expr::Load(a, w, fl) => Expr::Load(a, w, fl),
        // (A zero vector's high half: zero. Change 728.)
        Expr::Call(c, args)
            if matches!(&*c, Callee::Named(n) if n == "_mm_unpackhi_epi64")
                && args.iter().all(|a| match a {
                    Expr::Const(0, _) => true,
                    Expr::FConst(v, _) => *v == 0.0 && v.is_sign_positive(),
                    _ => false,
                }) =>
        {
            Expr::Const(0, 16)
        }
        Expr::Call(c, args) => match unaligned_load(&c, &args) {
            Some(e) => e,
            None => Expr::Call(c, args),
        },
        e => e,
    }
}

/// `addr + 3`, as the simplifier writes it.
fn plus3(a: &Expr) -> Expr {
    let w = width(a).max(4);
    simplify(Expr::Bin(BinOp::Add, b(a.clone()), b(Expr::Const(3, w)), w))
}

/// MIPS's `lwl`/`lwr` pair (`__lwr(__lwl(old, p + 3), p)` little-endian,
/// `__lwr(__lwl(old, p), p + 3)` big-endian, either way round): the four
/// bytes at p, read where they may not be aligned (`*(int32_t*)p`).
fn unaligned_load(c: &Callee, args: &[Expr]) -> Option<Expr> {
    let Callee::Named(outer) = c else { return None };
    let [inner, a_out] = args else { return None };
    let Expr::Call(ic, iargs) = inner else { return None };
    let Callee::Named(inner_n) = &**ic else { return None };
    let [_, a_in] = iargs.as_slice() else { return None };
    let (l, r) = match (outer.as_str(), inner_n.as_str()) {
        ("__lwr", "__lwl") => (a_in, a_out),
        ("__lwl", "__lwr") => (a_out, a_in),
        _ => return None,
    };
    if crate::switches::on("KIRE_MIPS_UNALIGNED_OFF") {
        return None;
    }
    // (lwl takes the word's most significant bytes: at p + 3
    // little-endian, at p big-endian.)
    let p = if big_endian() {
        (plus3(l) == *r).then_some(l)
    } else {
        (plus3(r) == *l).then_some(r)
    }?;
    Some(Expr::Load(b(p.clone()), 4, false))
}

/// `(uint64_t)(uint32_t)v | (uint64_t)(uint32_t)(v >> 32) << 32` is `v`;
/// with the high half 0, the low one widened.
fn halves_joined(x: &Expr, y: &Expr) -> Option<Expr> {
    if full() != 4 || crate::switches::on("KIRE_PAIRS64_OFF") {
        return None;
    }
    let Expr::Zext(lo, 4, 8) = x else { return None };
    let Expr::Bin(BinOp::Shl, h, k, 8) = y else {
        return None;
    };
    if !matches!(**k, Expr::Const(32, _)) {
        return None;
    }
    let hi = match &**h {
        Expr::Zext(hi, 4, 8) => &**hi,
        Expr::Const(0, _) => return Some(Expr::Zext(lo.clone(), 4, 8)),
        _ => return None,
    };
    if matches!(hi, Expr::Const(0, _)) {
        return Some(Expr::Zext(lo.clone(), 4, 8));
    }
    if let Some(v) = super::pairs::join(lo, hi) {
        return Some(v);
    }
    let Expr::Trunc(v, 4) = &**lo else { return None };
    let Expr::Trunc(s, 4) = hi else { return None };
    let Expr::Bin(BinOp::Shr | BinOp::Sar, v2, n, 8) = &**s else {
        return None;
    };
    if matches!(**n, Expr::Const(32, _)) && v2 == v && width(v) == 8 && pure(v) {
        return Some((**v).clone());
    }
    None
}

/// The value under widenings and narrowings (to compare two of them).
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => bare(x),
        e => e,
    }
}

/// `(x & ~0xff00) | (byte)((x >> 8) OP c) << 8` (an operation on `ah`):
/// `x OP (c << 8)`.
fn second_byte_op(kept: &Expr, put: &Expr, w: u8) -> Option<Expr> {
    if w < 2 {
        return None;
    }
    let all = mask(u64::MAX, w);
    let Expr::Bin(BinOp::And, x, m, _) = kept else {
        return None;
    };
    if konst(m)? & all != all & !0xff00 {
        return None;
    }
    let Expr::Bin(BinOp::Shl, v, k, _) = put else {
        return None;
    };
    if konst(k)? != 8 {
        return None;
    }
    let Expr::Bin(op, h, c, _) = bare(v) else {
        return None;
    };
    let c = konst(c)? & 0xff;
    let Expr::Bin(BinOp::Shr | BinOp::Sar, y, eight, _) = bare(h) else {
        return None;
    };
    if konst(eight)? != 8 || bare(y) != bare(x) {
        return None;
    }
    let x = (**x).clone();
    Some(match op {
        BinOp::Or => Expr::bin(BinOp::Or, x, Expr::c(c << 8, w), w),
        BinOp::Xor => Expr::bin(BinOp::Xor, x, Expr::c(c << 8, w), w),
        BinOp::And => Expr::bin(BinOp::And, x, Expr::c(all & !0xff00 | c << 8, w), w),
        _ => return None,
    })
}

fn bin(op: BinOp, x: Expr, y: Expr, w: u8) -> Expr {
    // `~-(cond) & k` -> `(!cond ? k : 0)` and `-(cond) & k` -> `(cond ? k : 0)`
    // (MSVC `setne; neg; not; and` / `setne; neg; and` branchless bitmasks).
    if op == BinOp::And
        && let Expr::Const(k, _) = y
    {
        let cmp_of = |e: &Expr| -> Option<Expr> {
            match e {
                c @ Expr::Cmp(..) => Some(c.clone()),
                Expr::Zext(c, 1, _) if matches!(**c, Expr::Cmp(..)) => Some((**c).clone()),
                _ => None,
            }
        };
        if let Expr::Not(inner, _) = &x
            && let Expr::Neg(n, _) = &**inner
            && let Some(cond) = cmp_of(n)
        {
            return simplify(Expr::Select(
                b(simplify_lnot(cond)),
                b(Expr::c(k, w)),
                b(Expr::c(0, w)),
            ));
        }
        if let Expr::Neg(n, _) = &x
            && let Some(cond) = cmp_of(n)
        {
            return simplify(Expr::Select(b(cond), b(Expr::c(k, w)), b(Expr::c(0, w))));
        }
    }
    // `1 - (a != b)` (`neg; sbb; inc`: `-(a != b) + 1`): `a == b`.
    if op == BinOp::Add
        && matches!(y, Expr::Const(1, _))
        && let Expr::Neg(n, _) = &x
    {
        let flipped = |c: &Expr| match c {
            Expr::Cmp(o, a, b2, cw) => o.negate().map(|o| Expr::Cmp(o, a.clone(), b2.clone(), *cw)),
            _ => None,
        };
        match &**n {
            Expr::Zext(c, 1, t) if let Some(f) = flipped(c) => return Expr::Zext(b(f), 1, *t),
            c @ Expr::Cmp(..) if let Some(f) = flipped(c) => return f,
            _ => {}
        }
    }
    // `lo | hi << 32` with hi the sign of lo: lo sign-extended.
    if op == BinOp::Or
        && w == 8
        && let Expr::Zext(lo, 4, 8) = &x
        && let Expr::Bin(BinOp::Shl, h, k, 8) = &y
        && matches!(**k, Expr::Const(32, _))
        && let Expr::Zext(hi, 4, 8) = &**h
        && let Expr::Bin(BinOp::Sar, s, n, 4) = &**hi
        && matches!(**n, Expr::Const(31, _))
        && s == lo
    {
        return Expr::Sext(lo.clone(), 4, 8);
    }
    // `lo | hi << 32` with lo and hi the halves of one 64-bit value: that
    // value (a `long long` taken apart into two registers and put back).
    if op == BinOp::Or
        && w == 8
        && let Some(v) = halves_joined(&x, &y).or_else(|| halves_joined(&y, &x))
    {
        return v;
    }
    if let (Some(a), Some(c)) = (konst(&x), konst(&y))
        && let Some(v) = fold_bin(op, a, c, w)
    {
        return Expr::Const(v, w);
    }
    // A change to the second byte of a register (`or ah, 0x80`): to the
    // whole value (`x | 0x8000`).
    if op == BinOp::Or
        && let Some(e) = second_byte_op(&x, &y, w).or_else(|| second_byte_op(&y, &x, w))
    {
        return e;
    }
    // Constants on the right.
    let (x, y) = if op.commutative() && konst(&x).is_some() && konst(&y).is_none() {
        (y, x)
    } else {
        (x, y)
    };
    let c = konst(&y);
    // An address in the binary plus a constant is another address.
    if let (Expr::Global(g), BinOp::Add, Some(v)) = (&x, op, c) {
        return Expr::Global(g.wrapping_add(sign_extend(v, w) as u64));
    }
    // `(&var + i) + k`: the constant into the address (`&all + i`), so
    // the access is seen as indexing the variable at `&var + k`.
    // (The address either side of the sum: `[edx + ebp*1 - 0x808]`.)
    let addr_and_index = |x: &Expr| -> Option<(i64, Box<Expr>)> {
        let Expr::Bin(BinOp::Add, a, b, w2) = x else {
            return None;
        };
        if *w2 != w {
            return None;
        }
        match (&**a, &**b) {
            (Expr::StackAddr(o), _) => Some((*o, b.clone())),
            (_, Expr::StackAddr(o)) if !crate::switches::on("KIRE_STACK_FOLD_OFF") => {
                Some((*o, a.clone()))
            }
            _ => None,
        }
    };
    if op == BinOp::Add
        && let Some(v) = c
        && let Some((o, i)) = addr_and_index(&x)
    {
        return Expr::Bin(
            BinOp::Add,
            Box::new(Expr::StackAddr(o + sign_extend(v, w))),
            i,
            w,
        );
    }
    // `(&var + i) - k`, `&var + (i + k)`, `&var + (i - k)`: the same, the
    // constant into the address (`ebp + eax - 0x808` through Borland's
    // `enter` frame: the buffer indexed, not the saved frame pointer's
    // slot).
    if op == BinOp::Sub
        && let Some(v) = c
        && !crate::switches::on("KIRE_STACK_FOLD_OFF")
        && let Some((o, i)) = addr_and_index(&x)
    {
        return Expr::Bin(
            BinOp::Add,
            Box::new(Expr::StackAddr(o - sign_extend(v, w))),
            i,
            w,
        );
    }
    if op == BinOp::Add
        && let Expr::StackAddr(o) = x
        && let Expr::Bin(inner @ (BinOp::Add | BinOp::Sub), i, k, w2) = &y
        && *w2 == w
        && let Some(v) = konst(k)
        && !crate::switches::on("KIRE_STACK_FOLD_OFF")
        // (A byte index: one scaled, `&a + (i * 4 + 4)`, is an element of
        // an array of words, left to be read as `(&a[1])[i]`.)
        && !matches!(**i, Expr::Bin(BinOp::Mul | BinOp::Shl, ..))
    {
        let d = sign_extend(v, w);
        let o2 = if *inner == BinOp::Add { o + d } else { o - d };
        return Expr::Bin(BinOp::Add, Box::new(Expr::StackAddr(o2)), i.clone(), w);
    }
    // `(i * 8 - 368) + rbp`, the frame pointer on the right (`lea
    // -0x170(,%rdx,8),%rsi; add %rbp,%rsi`: FreeBSD's SQLite's
    // `rowSetEntrySort`, kept frame pointers): the constant into the
    // address, a scaled index too, as the frame pointer's own slot (the
    // saved one, just below the return address) is no array: `&aBucket[i]`
    // rather than `&var_8 - 368 + i * 8`, which steps out of `var_8` and
    // which the compiler then takes for no `aBucket` element. Change 867,
    // `KIRE_FRAME_INDEX_FOLD_OFF`.
    if op == BinOp::Add
        && let Expr::StackAddr(o) = y
        && o == -(w as i64)
        && let Expr::Bin(inner @ (BinOp::Add | BinOp::Sub), i, k, w2) = &x
        && *w2 == w
        && let Some(v) = konst(k)
        && !crate::switches::on("KIRE_STACK_FOLD_OFF")
        && !crate::switches::on("KIRE_FRAME_INDEX_FOLD_OFF")
    {
        let d = sign_extend(v, w);
        let o2 = if *inner == BinOp::Add { o + d } else { o - d };
        return Expr::Bin(BinOp::Add, Box::new(Expr::StackAddr(o2)), i.clone(), w);
    }
    // Stack addresses are offsets from the entry stack pointer.
    if let Expr::StackAddr(o) = x {
        match (op, &y) {
            (BinOp::Add, Expr::Const(v, cw)) => return Expr::StackAddr(o + sign_extend(*v, *cw)),
            (BinOp::Sub, Expr::Const(v, cw)) => return Expr::StackAddr(o - sign_extend(*v, *cw)),
            (BinOp::Sub, Expr::StackAddr(p)) => return Expr::c((o - *p) as u64, w),
            _ => {}
        }
    }
    match (op, c) {
        (
            BinOp::Add | BinOp::Sub | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr | BinOp::Sar,
            Some(0),
        ) => {
            return x;
        }
        (BinOp::Mul | BinOp::SDiv | BinOp::UDiv, Some(1)) => return x,
        (BinOp::Mul | BinOp::And, Some(0)) => return Expr::Const(0, w),
        (BinOp::And, Some(m)) if m == all_ones(w) => return x,
        (BinOp::Or, Some(m)) if m == all_ones(w) => return Expr::Const(m, w),
        _ => {}
    }
    // a - c => a + (-c), so constants fold together.
    if op == BinOp::Sub
        && let Some(v) = c
    {
        return bin(BinOp::Add, x, Expr::c(v.wrapping_neg(), w), w);
    }
    if op == BinOp::Add
        && let Some(v) = c
        && let Expr::Bin(BinOp::Add, p, q, w2) = &x
        && *w2 == w
        && let Some(v2) = konst(q)
    {
        return bin(BinOp::Add, (**p).clone(), Expr::c(v.wrapping_add(v2), w), w);
    }
    // A condition's 0 or 1 xor 1: the opposite condition (MIPS's
    // `slti v0, s1, 101; xori v0, v0, 1`).
    if op == BinOp::Xor
        && c == Some(1)
        && let Expr::Zext(cond, 1, _) = &x
        && let Expr::Cmp(cop, a, b, cw) = &**cond
        && let Some(n) = cop.negate()
        && !crate::switches::on("KIRE_XOR1_KEEP")
    {
        return Expr::zext(Expr::cmp(n, (**a).clone(), (**b).clone(), *cw), 1, w);
    }
    // `slli a1, a1, 32; srli a1, a1, 29`, RISC-V's `(uint64_t)n * 8` of a
    // 32-bit `n`: widened, then shifted (`n << 32` in C is of an `int`, and
    // says nothing). The same with 48 and 56. Change 1111.
    if matches!(op, BinOp::Shr | BinOp::Sar)
        && w == 8
        && let Some(k) = c
        && let Expr::Bin(BinOp::Shl, v, up, 8) = &x
        && let Expr::Const(up @ (32 | 48 | 56), _) = **up
        && (1..=up).contains(&k)
        && !crate::switches::on("KIRE_WIDENED_BY_SHIFTS")
    {
        let from = (8 - up / 8) as u8;
        let low = trunc((**v).clone(), from);
        let wide = if op == BinOp::Shr { Expr::zext(low, from, 8) } else { Expr::sext(low, from, 8) };
        return if k == up { wide } else { bin(BinOp::Shl, wide, Expr::c(up - k, 8), 8) };
    }
    // x - x, x ^ x
    if matches!(op, BinOp::Sub | BinOp::Xor) && x == y && pure(&x) {
        return Expr::Const(0, w);
    }
    if matches!(op, BinOp::And | BinOp::Or) && x == y && pure(&x) {
        return x;
    }
    // (a - b) + b and (a + b) - b
    if op == BinOp::Add
        && let Expr::Bin(BinOp::Sub, p, q, _) = &x
        && **q == y
        && pure(&y)
    {
        return (**p).clone();
    }
    if op == BinOp::Sub
        && let Expr::Bin(BinOp::Add, p, q, _) = &x
        && **q == y
        && pure(&y)
    {
        return (**p).clone();
    }
    // (a & ~255 | b) & 1 (a byte register's bits put into the rest of the
    // register, then one of them read: gcc's `mov eax, [m]; shr al, 1; and
    // eax, 1`): b & 1. Change 980, `KIRE_MASKED_REST_OFF`.
    if op == BinOp::And
        && let (Expr::Bin(BinOp::Or, p, q, _), Some(m)) = (&x, c)
        && !crate::switches::on("KIRE_MASKED_REST_OFF")
    {
        let may = |e: &Expr| match e {
            Expr::Bin(BinOp::And, _, k, kw) => konst(k).map_or(u64::MAX, |k| k & all_ones(*kw)),
            Expr::Zext(_, f, _) => all_ones(*f),
            _ => u64::MAX,
        };
        let m = m & all_ones(w);
        if may(p) & m == 0 && pure(p) {
            return bin(BinOp::And, (**q).clone(), y, w);
        }
        if may(q) & m == 0 && pure(q) {
            return bin(BinOp::And, (**p).clone(), y, w);
        }
    }
    // zext(x) & mask-of-x
    if op == BinOp::And
        && let (Expr::Zext(_, f, _), Some(m)) = (&x, c)
        && m == all_ones(*f)
    {
        return x;
    }
    // x * 2^n stays a multiplication; x << n with small n reads better as
    // a multiplication only in addresses, so leave shifts alone.
    Expr::Bin(op, b(x), b(y), w)
}

fn trunc(x: Expr, w: u8) -> Expr {
    let xw = width(&x);
    if xw <= w && !matches!(x, Expr::Load(..)) {
        return x;
    }
    match x {
        Expr::Const(v, _) => Expr::c(v, w),
        Expr::Trunc(y, _) => trunc(*y, w),
        Expr::Zext(y, f, t) | Expr::Sext(y, f, t) if t >= w && f >= w => trunc(*y, w),
        Expr::Zext(y, f, _) => Expr::Zext(y, f, w),
        Expr::Sext(y, f, _) => Expr::Sext(y, f, w),
        // The low bytes of a sum are the sum of the low bytes.
        Expr::Bin(
            op @ (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor),
            p,
            q,
            _,
        ) => bin(op, trunc(*p, w), trunc(*q, w), w),
        // (All of it shifted past what is kept: `(uint8_t)(r << 8 | q)` is q.)
        Expr::Bin(BinOp::Shl, _, q, v) if matches!(*q, Expr::Const(k, _) if k >= 8 * u64::from(w) && k < 8 * u64::from(v)) => {
            Expr::c(0, w)
        }
        Expr::Bin(BinOp::Shl, p, q, _) => bin(BinOp::Shl, trunc(*p, w), *q, w),
        Expr::Neg(p, _) => Expr::Neg(b(trunc(*p, w)), w),
        Expr::Not(p, _) => Expr::Not(b(trunc(*p, w)), w),
        Expr::Select(c, p, q) => Expr::Select(c, b(trunc(*p, w)), b(trunc(*q, w))),
        // A load of the low bytes: the first (little endian), the last
        // (big endian).
        Expr::Load(a, lw, fl) if lw > w && !fl && big_endian() => Expr::Load(
            b(bin(BinOp::Add, *a, Expr::c((lw - w) as u64, width_of_addr()), width_of_addr())),
            w,
            false,
        ),
        Expr::Load(a, lw, fl) if lw > w && !fl => Expr::Load(a, w, false),
        Expr::Load(a, lw, fl) if lw <= w => Expr::Load(a, lw, fl),
        x => Expr::Trunc(b(x), w),
    }
}

/// The comparison `x op 0` is, where `x` is what `__lttf2(a, b)` gives
/// (less than zero, zero or more; more with a NaN), or `__gttf2(a, b)` (less
/// with one):
/// a comparison with a NaN is false, `!=` true.
fn quad_order(op: CmpOp, x: &Expr) -> Option<Expr> {
    let bare = |mut x: &Expr| -> Option<(bool, Expr, Expr)> {
        while let Expr::Trunc(y, 4) | Expr::Zext(y, 4, _) | Expr::Sext(y, 4, _) = x {
            x = y;
        }
        let Expr::Call(c, args) = x else { return None };
        let (Callee::Named(n), [a, b]) = (&**c, args.as_slice()) else { return None };
        match n.as_str() {
            "__quad_lt" => Some((false, a.clone(), b.clone())),
            "__quad_gt" => Some((true, a.clone(), b.clone())),
            _ => None,
        }
    };
    let ((less, p, q), op) = match x {
        // (Its sign: `tbz w0, #31`.)
        Expr::Bin(BinOp::And, v, k, _) if konst(k) == Some(0x8000_0000) => match op {
            CmpOp::Ne => (bare(v)?, CmpOp::Lt),
            CmpOp::Eq => (bare(v)?, CmpOp::Ge),
            _ => return None,
        },
        x => (bare(x)?, op),
    };
    let is = |op| Expr::Cmp(op, b(p.clone()), b(q.clone()), X87_W);
    let not = |op| Expr::LNot(b(is(op)));
    Some(match (op, less) {
        (CmpOp::Eq, _) => is(CmpOp::Eq),
        (CmpOp::Ne, _) => is(CmpOp::Ne),
        (CmpOp::Lt, false) => is(CmpOp::FLt),
        (CmpOp::Le, false) => is(CmpOp::FLe),
        (CmpOp::Gt, false) => not(CmpOp::FLe),
        (CmpOp::Ge, false) => not(CmpOp::FLt),
        (CmpOp::Gt, true) => is(CmpOp::FGt),
        (CmpOp::Ge, true) => is(CmpOp::FGe),
        (CmpOp::Le, true) => not(CmpOp::FGt),
        (CmpOp::Lt, true) => not(CmpOp::FGe),
        _ => return None,
    })
}

fn cmp(op: CmpOp, x: Expr, y: Expr, w: u8) -> Expr {
    if let (Some(a), Some(c)) = (konst(&x), konst(&y))
        && let Some(v) = fold_cmp(op, a, c, w)
    {
        return Expr::Const(v as u64, 1);
    }
    // Constants on the right.
    if konst(&x).is_some() && konst(&y).is_none() {
        return cmp(op.swap(), y, x, w);
    }
    // `(lo(v) | hi(v)) == 0`: `v == 0`.
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && w == 4
        && konst(&y) == Some(0)
        && let Some(v) = super::pairs::or_zero(&x)
    {
        // (`(a ^ b) == 0`: `a == b`.)
        if let Expr::Bin(BinOp::Xor, p, q, 8) = v {
            return Expr::Cmp(op, p, q, 8);
        }
        return Expr::Cmp(op, b(v), b(Expr::Const(0, 8)), 8);
    }
    // `xor a0, a0, a1; seqz a0, a0`, how RISC-V and MIPS compare two
    // values: `a == b`, which two pointers can be. Change 1111.
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && konst(&y) == Some(0)
        && let Expr::Bin(BinOp::Xor, p, q, n) = &x
        && *n == w
        && !crate::switches::on("KIRE_XOR_COMPARES_SHOWN")
    {
        return cmp(op, (**p).clone(), (**q).clone(), w);
    }
    // A flag in a register's second byte, `test ah, 4`: `(x & 0x400) == 0`,
    // not `((int8_t)(x >> 8) & 4) == 0`. Change 1041,
    // `KIRE_SECOND_BYTE_TESTS`.
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && konst(&y) == Some(0)
        && let Expr::Bin(BinOp::And, p, m, _) = &x
        && let Expr::Const(m, _) = **m
        && let Expr::Trunc(s, n @ (1 | 2)) = &**p
        && let Expr::Bin(BinOp::Shr, v, k, vw) = &**s
        && let Expr::Const(k, _) = **k
        && m != 0
        && m < 1 << (8 * n)
        && k + 8 * u64::from(*n) <= 8 * u64::from(*vw)
        && !crate::switches::on("KIRE_SECOND_BYTE_TESTS")
    {
        return Expr::Cmp(op, b(Expr::Bin(BinOp::And, v.clone(), b(Expr::Const(m << k, *vw)), *vw)), b(Expr::Const(0, *vw)), *vw);
    }
    // Unsigned against 0 and 1: `x > 0` is `x != 0`.
    match (op, konst(&y)) {
        (CmpOp::Ugt, Some(0)) | (CmpOp::Uge, Some(1)) => {
            return cmp(CmpOp::Ne, x, Expr::c(0, w), w);
        }
        (CmpOp::Ule, Some(0)) | (CmpOp::Ult, Some(1)) => {
            return cmp(CmpOp::Eq, x, Expr::c(0, w), w);
        }
        // (Always and never, change 543: `(uint32_t)a3 >= 0` from a
        // 64-bit compare's halves, `hi != 0 || hi >= 0 && lo > k`.)
        (CmpOp::Uge, Some(0)) if pure(&x) && !crate::switches::on("KIRE_UNSIGNED_ZERO_FOLD_OFF") => {
            return Expr::Const(1, 1);
        }
        (CmpOp::Ult, Some(0)) if pure(&x) && !crate::switches::on("KIRE_UNSIGNED_ZERO_FOLD_OFF") => {
            return Expr::Const(0, 1);
        }
        _ => {}
    }
    // x == x
    if x == y
        && pure(&x)
        && !matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe)
        && !x.is_float()
    {
        let v = matches!(
            op,
            CmpOp::Eq | CmpOp::Le | CmpOp::Ge | CmpOp::Ule | CmpOp::Uge
        );
        return Expr::Const(v as u64, 1);
    }
    // What `__lttf2` and `__gttf2` give of two `long double`s (AArch64),
    // against zero, or its sign taken: the comparison. Change 1108.
    if konst(&y) == Some(0)
        && let Some(c) = quad_order(op, &x)
    {
        return c;
    }
    // A boolean compared with 0 or 1.
    if x.is_condition() || matches!(&x, Expr::Zext(c, 1, _) if c.is_condition()) {
        let c = match x {
            Expr::Zext(c, ..) => *c,
            c => c,
        };
        match (op, konst(&y)) {
            (CmpOp::Ne, Some(0)) | (CmpOp::Eq, Some(1)) => return c,
            (CmpOp::Eq, Some(0)) | (CmpOp::Ne, Some(1)) => return simplify_lnot(c),
            _ => return Expr::Cmp(op, b(c), b(y), w),
        }
    }
    // (a - b) == 0 -> a == b
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && konst(&y) == Some(0)
        && let Expr::Bin(BinOp::Sub, p, q, w2) = &x
    {
        return Expr::Cmp(op, p.clone(), q.clone(), *w2);
    }
    // (a + c) == 0 -> a == -c
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && let Some(k) = konst(&y)
        && let Expr::Bin(BinOp::Add, p, q, w2) = &x
        && let Some(c) = konst(q)
    {
        return Expr::Cmp(op, p.clone(), b(Expr::c(k.wrapping_sub(c), *w2)), *w2);
    }
    // Compare narrow values directly: zext(x) < c.
    if let Expr::Zext(inner, f, _) = &x
        && let Some(c) = konst(&y)
        && c <= all_ones(*f)
        && !matches!(op, CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge)
    {
        return Expr::Cmp(op, inner.clone(), b(Expr::c(c, *f)), *f);
    }
    // Both widened by their sign, which keeps their order as unsigned
    // numbers too: RISC-V's registers, `bltu a4, a2` of two `unsigned`s.
    // Change 1112.
    if let Expr::Sext(p, f, _) = &x
        && *f == 4
        && w == 8
        && !crate::switches::on("KIRE_SIGNED_WIDE_COMPARES")
    {
        let unsigned = matches!(op, CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge);
        let signed = matches!(op, CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge | CmpOp::Eq | CmpOp::Ne);
        match &y {
            Expr::Sext(q, 4, _) if unsigned || signed => return Expr::Cmp(op, p.clone(), q.clone(), 4),
            Expr::Const(c, _) if unsigned && i32::try_from(*c as i64).is_ok() => {
                return Expr::Cmp(op, p.clone(), b(Expr::c(*c, 4)), 4);
            }
            _ => {}
        }
    }
    if let Expr::Sext(inner, f, _) = &x
        && let Some(c) = konst(&y)
        && sign_extend(c, w) >= sign_extend(1u64 << (*f as u32 * 8 - 1), *f)
        && sign_extend(c, w) < (1i64 << (*f as u32 * 8 - 1))
        && matches!(
            op,
            CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge | CmpOp::Eq | CmpOp::Ne
        )
    {
        return Expr::Cmp(op, inner.clone(), b(Expr::c(c, *f)), *f);
    }
    Expr::Cmp(op, b(x), b(y), w)
}

/// `c ? x : y` for conditions: `c && x`, `!c || x`, ...
fn select(c: Expr, x: Expr, y: Expr) -> Expr {
    match (&x, &y) {
        (_, Expr::Const(0, _)) => Expr::LAnd(b(c), b(x)),
        (_, Expr::Const(1, _)) => Expr::LOr(b(simplify_lnot(c)), b(x)),
        (Expr::Const(0, _), _) => Expr::LAnd(b(simplify_lnot(c)), b(y)),
        (Expr::Const(1, _), _) => Expr::LOr(b(c), b(y)),
        _ => Expr::Select(b(c), b(x), b(y)),
    }
}

fn simplify_lnot(c: Expr) -> Expr {
    step(Expr::LNot(b(c)))
}

/// A condition code read from the flags an operation left.
fn mask_of(w: u8) -> u64 {
    if w >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * w as u32)) - 1
    }
}

fn cond(cc: Cc, f: Expr) -> Expr {
    // Flags that depend on a condition (AArch64 ccmp).
    if let Expr::Select(c, x, y) = f {
        return select(*c, cond(cc, *x), cond(cc, *y));
    }
    let Expr::Flags(op, a, c, w) = f else {
        return Expr::Cond(cc, b(f));
    };
    if op == FlagOp::Fixed
        && let Expr::Const(bits, _) = *a
    {
        let (cf, zf, sf, of) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
        let v = match cc {
            Cc::O => of,
            Cc::No => !of,
            Cc::B => cf,
            Cc::Ae => !cf,
            Cc::E => zf,
            Cc::Ne => !zf,
            Cc::Be => cf || zf,
            Cc::A => !cf && !zf,
            Cc::S => sf,
            Cc::Ns => !sf,
            Cc::L => sf != of,
            Cc::Ge => sf == of,
            Cc::Le => zf || sf != of,
            Cc::G => !zf && sf == of,
            Cc::P | Cc::Np => return Expr::Cond(cc, a),
        };
        return Expr::Const(v as u64, 1);
    }
    let (a, c) = (*a, *c);
    let keep = |a: Expr, c: Expr| Expr::Cond(cc, b(Expr::Flags(op, b(a), b(c), w)));
    let zero = || Expr::Const(0, w);
    let k = |op: CmpOp, x: Expr, y: Expr| cmp(op, x, y, w);
    // Overflow: `__ofadd_i32(a, b)` and the like (helpers of the preamble,
    // plain C: the operation overflowed at this width).
    let of = |name: &str, signed: bool, x: Expr, y: Expr, neg: bool| {
        let n = format!(
            "__of{name}_{}{}",
            if signed { 'i' } else { 'u' },
            8 * w as u32
        );
        let e = Expr::Call(Box::new(Callee::Named(n)), vec![x, y]);
        if neg { Expr::lnot(e) } else { e }
    };
    let widths = matches!(w, 1 | 2 | 4 | 8);
    match op {
        FlagOp::Sub if widths && matches!(cc, Cc::O | Cc::No) => {
            of("sub", true, a, c, cc == Cc::No)
        }
        // a = r - c.
        FlagOp::AddR if widths && matches!(cc, Cc::O | Cc::No) => of(
            "add",
            true,
            bin(BinOp::Sub, a, c.clone(), w),
            c,
            cc == Cc::No,
        ),
        FlagOp::Mul | FlagOp::UMul if widths && matches!(cc, Cc::O | Cc::No | Cc::B | Cc::Ae) => {
            of(
                "mul",
                op == FlagOp::Mul,
                a,
                c,
                matches!(cc, Cc::No | Cc::Ae),
            )
        }
        FlagOp::Mul | FlagOp::UMul => keep(a, c),
        FlagOp::Sub => match cc {
            Cc::E => k(CmpOp::Eq, a, c),
            Cc::Ne => k(CmpOp::Ne, a, c),
            Cc::B => k(CmpOp::Ult, a, c),
            Cc::Ae => k(CmpOp::Uge, a, c),
            Cc::Be => k(CmpOp::Ule, a, c),
            Cc::A => k(CmpOp::Ugt, a, c),
            Cc::L => k(CmpOp::Lt, a, c),
            Cc::Ge => k(CmpOp::Ge, a, c),
            Cc::Le => k(CmpOp::Le, a, c),
            Cc::G => k(CmpOp::Gt, a, c),
            Cc::S => k(CmpOp::Lt, bin(BinOp::Sub, a, c, w), zero()),
            Cc::Ns => k(CmpOp::Ge, bin(BinOp::Sub, a, c, w), zero()),
            _ => keep(a, c),
        },
        // (32-bit ARM's `ands r3, r3, r2, asr #32`: (r, the shifter's
        // carry); change 620.)
        FlagOp::LogicC => match cc {
            Cc::B => k(CmpOp::Ne, c, zero()),
            Cc::Ae => k(CmpOp::Eq, c, zero()),
            Cc::E => k(CmpOp::Eq, a, zero()),
            Cc::Ne => k(CmpOp::Ne, a, zero()),
            Cc::S => k(CmpOp::Lt, a, zero()),
            Cc::Ns => k(CmpOp::Ge, a, zero()),
            _ => keep(a, c),
        },
        FlagOp::Logic | FlagOp::LogicR => {
            let r = if op == FlagOp::LogicR || a == c {
                a
            } else {
                bin(BinOp::And, a, c, w)
            };
            match cc {
                Cc::E | Cc::Be => k(CmpOp::Eq, r, zero()),
                Cc::Ne | Cc::A => k(CmpOp::Ne, r, zero()),
                Cc::S | Cc::L => k(CmpOp::Lt, r, zero()),
                Cc::Ns | Cc::Ge => k(CmpOp::Ge, r, zero()),
                Cc::Le => k(CmpOp::Le, r, zero()),
                Cc::G => k(CmpOp::Gt, r, zero()),
                Cc::B | Cc::O => Expr::Const(0, 1),
                Cc::Ae | Cc::No => Expr::Const(1, 1),
                _ => Expr::Cond(cc, b(Expr::Flags(FlagOp::LogicR, b(r), b(zero()), w))),
            }
        }
        FlagOp::SubR => match cc {
            Cc::E => k(CmpOp::Eq, a, zero()),
            Cc::Ne => k(CmpOp::Ne, a, zero()),
            Cc::S => k(CmpOp::Lt, a, zero()),
            Cc::Ns => k(CmpOp::Ge, a, zero()),
            // The comparison of the operands: a = r + c.
            _ => cond(
                cc,
                Expr::Flags(FlagOp::Sub, b(bin(BinOp::Add, a, c.clone(), w)), b(c), w),
            ),
        },
        FlagOp::AddR => match cc {
            Cc::E => k(CmpOp::Eq, a, zero()),
            Cc::Ne => k(CmpOp::Ne, a, zero()),
            Cc::S => k(CmpOp::Lt, a, zero()),
            Cc::Ns => k(CmpOp::Ge, a, zero()),
            // Carry: the sum wrapped around.
            Cc::B => k(CmpOp::Ult, a, c),
            Cc::Ae => k(CmpOp::Uge, a, c),
            // Signed, of x + n against zero with the overflow (ARM64's
            // `cmn w0, #3; b.gt`): x against -n.
            Cc::G | Cc::Ge | Cc::L | Cc::Le
                if let Expr::Const(n, cw) = &c
                    && *cw <= 8
                    && *n & mask_of(*cw) != 1u64 << (8 * *cw as u32 - 1) =>
            {
                let (n, cw) = (*n, *cw);
                let x = simplify(bin(BinOp::Sub, a, Expr::Const(n, cw), w));
                let neg = Expr::Const((n as i64).wrapping_neg() as u64 & mask_of(cw), cw);
                let op = match cc {
                    Cc::G => CmpOp::Gt,
                    Cc::Ge => CmpOp::Ge,
                    Cc::L => CmpOp::Lt,
                    _ => CmpOp::Le,
                };
                k(op, x, neg)
            }
            // Signed, of a sum of two values of 32 bits or less: the sign
            // and overflow say what the sum is without wrapping, which the
            // sum in 64 bits is (`add ecx, ebp; jle`: `(int64_t)ecx + ebp
            // <= 0`).
            Cc::G | Cc::Ge | Cc::L | Cc::Le if w <= 4 => {
                let x = simplify(bin(BinOp::Sub, a, c.clone(), w));
                let wide = bin(
                    BinOp::Add,
                    Expr::Sext(b(x), w, 8),
                    Expr::Sext(b(c), w, 8),
                    8,
                );
                let op = match cc {
                    Cc::G => CmpOp::Gt,
                    Cc::Ge => CmpOp::Ge,
                    Cc::L => CmpOp::Lt,
                    _ => CmpOp::Le,
                };
                Expr::cmp(op, wide, Expr::Const(0, 8), 8)
            }
            _ => keep(a, c),
        },
        // (After `adc` with the carry set: the carry is r <= b.)
        FlagOp::AddCR | FlagOp::SubCR => match cc {
            Cc::E => k(CmpOp::Eq, a, zero()),
            Cc::Ne => k(CmpOp::Ne, a, zero()),
            Cc::S => k(CmpOp::Lt, a, zero()),
            Cc::Ns => k(CmpOp::Ge, a, zero()),
            Cc::B if op == FlagOp::AddCR => k(CmpOp::Ule, a, c),
            Cc::Ae if op == FlagOp::AddCR => k(CmpOp::Ugt, a, c),
            _ => keep(a, c),
        },
        // x87's status word masked by two of C0, C2, C3 (x86.rs:
        // `status_word_use`): `odd | even * 3`, the two never both true;
        // the parity is set unless `odd`, the result 0 unless either.
        FlagOp::ResultOnly
            if let Expr::Bin(BinOp::Or, odd, three, _) = &a
                && let Expr::Bin(BinOp::Mul, even, k3, _) = &**three
                && matches!(**k3, Expr::Const(3, _))
                && matches!(cc, Cc::P | Cc::Np | Cc::E | Cc::Ne) =>
        {
            let (odd, even) = ((**odd).clone(), (**even).clone());
            match cc {
                Cc::Np => odd,
                Cc::P => Expr::lnot(odd),
                Cc::Ne => Expr::LOr(Box::new(odd), Box::new(even)),
                _ => Expr::lnot(Expr::LOr(Box::new(odd), Box::new(even))),
            }
        }
        FlagOp::ResultOnly => match cc {
            Cc::E => k(CmpOp::Eq, a, zero()),
            Cc::Ne => k(CmpOp::Ne, a, zero()),
            Cc::S => k(CmpOp::Lt, a, zero()),
            Cc::Ns => k(CmpOp::Ge, a, zero()),
            _ => keep(a, c),
        },
        FlagOp::Bit => {
            let bit = bin(BinOp::And, bin(BinOp::Shr, a, c, w), Expr::Const(1, w), w);
            match cc {
                Cc::B => k(CmpOp::Ne, bit, zero()),
                Cc::Ae => k(CmpOp::Eq, bit, zero()),
                _ => Expr::Cond(cc, b(Expr::Flags(FlagOp::Bit, b(bit), b(zero()), w))),
            }
        }
        // `ptest`'s flags (`_mm_testz_si128(a, b) << 1 | _mm_testc_si128(a,
        // b)`): the condition on the one it reads.
        FlagOp::Fixed
            if let Expr::Bin(BinOp::Or, z, cf, _) = &a
                && let Expr::Bin(BinOp::Shl, z, one, _) = &**z
                && matches!(**one, Expr::Const(1, _))
                && matches!(&**z, Expr::Call(n, _) if matches!(&**n, Callee::Named(n) if n == "_mm_testz_si128"))
                && matches!(&**cf, Expr::Call(n, _) if matches!(&**n, Callee::Named(n) if n == "_mm_testc_si128")) =>
        {
            let (z, cf) = ((**z).clone(), (**cf).clone());
            let zero = || Expr::Const(0, 4);
            match cc {
                Cc::E => k(CmpOp::Ne, z, zero()),
                Cc::Ne => k(CmpOp::Eq, z, zero()),
                Cc::B => k(CmpOp::Ne, cf, zero()),
                Cc::Ae => k(CmpOp::Eq, cf, zero()),
                Cc::Be => k(CmpOp::Ne, bin(BinOp::Or, z, cf, 4), zero()),
                Cc::A => k(CmpOp::Eq, bin(BinOp::Or, z, cf, 4), zero()),
                _ => keep(a, c),
            }
        }
        FlagOp::Fixed => keep(a, c),
        FlagOp::FCmp => match cc {
            Cc::A => Expr::cmp(CmpOp::FGt, a, c, w),
            Cc::Ae => Expr::cmp(CmpOp::FGe, a, c, w),
            Cc::B => Expr::lnot(Expr::cmp(CmpOp::FGe, a, c, w)),
            Cc::Be => Expr::lnot(Expr::cmp(CmpOp::FGt, a, c, w)),
            // (Ordered `<` and `<=`, and their negations: 32-bit ARM's
            // `mi`, `ls`, `pl`, `hi` after `vmrs`; change 611.)
            Cc::L => Expr::cmp(CmpOp::FGt, c, a, w),
            Cc::Le => Expr::cmp(CmpOp::FGe, c, a, w),
            Cc::Ge => Expr::lnot(Expr::cmp(CmpOp::FGt, c, a, w)),
            Cc::G => Expr::lnot(Expr::cmp(CmpOp::FGe, c, a, w)),
            Cc::E => Expr::cmp(CmpOp::Eq, a, c, w),
            Cc::Ne => Expr::cmp(CmpOp::Ne, a, c, w),
            Cc::P => Expr::Call(Box::new(Callee::Named("__isunordered".into())), vec![a, c]),
            Cc::Np => Expr::lnot(Expr::Call(
                Box::new(Callee::Named("__isunordered".into())),
                vec![a, c],
            )),
            _ => keep(a, c),
        },
    }
}

/// What an `__isunordered(a, b)` compares, and whether it is negated.
fn unordered(e: &Expr) -> Option<(&Expr, &Expr, bool)> {
    match e {
        Expr::Zext(x, ..) | Expr::Trunc(x, _) => unordered(x),
        Expr::LNot(x) => unordered(x).map(|(a, b, n)| (a, b, !n)),
        Expr::Cmp(CmpOp::Eq, x, z, _) if matches!(**z, Expr::Const(0, _)) => unordered(x).map(|(a, b, n)| (a, b, !n)),
        Expr::Cmp(CmpOp::Ne, x, z, _) if matches!(**z, Expr::Const(0, _)) => unordered(x),
        Expr::Call(c, args) if matches!(&**c, Callee::Named(n) if n == "__isunordered" || n == "__builtin_isunordered") => {
            let [a, b] = args.as_slice() else { return None };
            Some((a, b, false))
        }
        _ => None,
    }
}

/// `x != y || isunordered(x, y)` (`jne L; jp L` after `ucomisd`) is C's `x
/// != y`, true of what isn't a number already, and `x == y &&
/// !isunordered(x, y)` its `x == y`. Change 1041, `KIRE_UNORDERED_SAID`.
fn float_equality(p: &Expr, q: &Expr, want: CmpOp) -> Option<Expr> {
    if crate::switches::on("KIRE_UNORDERED_SAID") {
        return None;
    }
    let one = |p: &Expr, q: &Expr| -> Option<Expr> {
        let Expr::Cmp(op, a, b, _) = p else { return None };
        let (x, y, negated) = unordered(q)?;
        let same = (**a == *x && **b == *y) || (**a == *y && **b == *x);
        (*op == want && same && negated == (want == CmpOp::Eq)).then(|| p.clone())
    };
    one(p, q).or_else(|| one(q, p))
}

/// The same as a number chosen (`setnp dl; cmovne edx, ecx`): `x != y ? 0 :
/// !isunordered(x, y)` is `x == y`.
fn float_equality_chosen(c: &Expr, x: &Expr, y: &Expr) -> Option<Expr> {
    let Expr::Cmp(op @ (CmpOp::Eq | CmpOp::Ne), a, b, w) = c else { return None };
    // (What it is where they aren't equal, and the test where they are.)
    let (k, test) = if *op == CmpOp::Eq { (y, x) } else { (x, y) };
    let Expr::Const(k @ (0 | 1), kw) = *k else { return None };
    let (_, _, negated) = unordered(test)?;
    let is = if k == 0 && negated {
        CmpOp::Eq
    } else if k == 1 && !negated {
        CmpOp::Ne
    } else {
        return None;
    };
    let e = Expr::Cmp(is, a.clone(), b.clone(), *w);
    float_equality(&e, test, is)?;
    Some(Expr::zext(e, 1, kw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_doubles_written_as_numbers() {
        let text = |b: [u8; 10], names| (super::long_value(&b), super::long_literal(&b, names));
        // (128 bits: 3.0 and 0.1L.)
        let quad = |v: u128| (super::long_value(&v.to_le_bytes()), super::long_literal(&v.to_le_bytes(), true));
        assert_eq!(quad(0x4000_8000 << 96).0, Some(3.0));
        assert_eq!(quad(0x3ffb_9999_9999_9999_9999_9999_9999_999a), (None, Some("0.1L".into())));
        assert_eq!(quad((0x7fff << 112) - 1).1, Some("LDBL_MAX".into()));
        // 1.5, 0.1L, LDBL_MAX and M_PIl.
        assert_eq!(text([0, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0x3f], false).0, Some(1.5));
        let tenth = [0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xfb, 0x3f];
        assert_eq!(text(tenth, false), (None, Some("0.1L".into())));
        let most = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7f];
        assert_eq!(text(most, true), (None, Some("LDBL_MAX".into())));
        assert_eq!(text(most, false).1, Some("0xffffffffffffffffp16320L".into()));
        let pi = [0x35, 0xc2, 0x68, 0x21, 0xa2, 0xda, 0x0f, 0xc9, 0x00, 0xc0];
        assert_eq!(text(pi, true).1, Some("-0xc90fdaa22168c235p-62L".into()));
    }

    #[test]
    fn a_float_compared_equal_says_it_is_a_number() {
        // Change 1041.
        let (x, y) = (Expr::Loc(Loc::Temp(1)), Expr::Loc(Loc::Temp(2)));
        let un = || Expr::Call(Box::new(Callee::Named("__isunordered".into())), vec![x.clone(), y.clone()]);
        let c = |op| Expr::cmp(op, x.clone(), y.clone(), 8);
        let or = Expr::LOr(Box::new(c(CmpOp::Ne)), Box::new(un()));
        assert_eq!(simplify(or), c(CmpOp::Ne));
        let and = Expr::LAnd(Box::new(Expr::lnot(un())), Box::new(c(CmpOp::Eq)));
        assert_eq!(simplify(and), c(CmpOp::Eq));
        let chosen = |op, p, q| Expr::Select(Box::new(c(op)), Box::new(p), Box::new(q));
        let np = || Expr::zext(Expr::lnot(un()), 1, 4);
        assert_eq!(simplify(chosen(CmpOp::Ne, Expr::c(0, 4), np())), Expr::zext(c(CmpOp::Eq), 1, 4));
        assert_eq!(
            simplify(chosen(CmpOp::Eq, Expr::zext(un(), 1, 4), Expr::c(1, 4))),
            Expr::zext(c(CmpOp::Ne), 1, 4)
        );
        // Not `x == y || isunordered(x, y)`, which C has no operator for.
        let or = Expr::LOr(Box::new(c(CmpOp::Eq)), Box::new(un()));
        assert_eq!(simplify(or.clone()), or);
    }

    #[test]
    fn halves_of_a_64_bit_value_compared_as_it() {
        // Change 545: 32-bit code's forms of 64-bit compares.
        FULL.with(|f| f.set(4));
        let v = Expr::Param(0, 8);
        let lo = Expr::trunc(v.clone(), 4);
        let hi = Expr::trunc(Expr::bin(BinOp::Shr, v.clone(), Expr::c(32, 8), 8), 4);
        let w = Expr::Param(1, 8);
        let wlo = Expr::trunc(w.clone(), 4);
        let whi = Expr::trunc(Expr::bin(BinOp::Shr, w.clone(), Expr::c(32, 8), 8), 4);
        let c = |op, a: &Expr, b: &Expr| Expr::Cmp(op, Box::new(a.clone()), Box::new(b.clone()), 4);
        let or = |p, q| Expr::LOr(Box::new(p), Box::new(q));
        let and = |p, q| Expr::LAnd(Box::new(p), Box::new(q));
        let c64 = |op, a: &Expr, b: Expr| Expr::Cmp(op, Box::new(a.clone()), Box::new(b), 8);
        assert_eq!(simplify(or(c(CmpOp::Ne, &lo, &wlo), c(CmpOp::Ne, &hi, &whi))), c64(CmpOp::Ne, &v, w.clone()));
        assert_eq!(simplify(and(c(CmpOp::Eq, &lo, &wlo), c(CmpOp::Eq, &hi, &whi))), c64(CmpOp::Eq, &v, w.clone()));
        // hi <= whi && (hi < whi || lo <u wlo)
        let e = and(c(CmpOp::Le, &hi, &whi), or(c(CmpOp::Lt, &hi, &whi), c(CmpOp::Ult, &lo, &wlo)));
        assert_eq!(simplify(e), c64(CmpOp::Lt, &v, w.clone()));
        // hi < 0 || hi <= 0 && lo == 0
        let z = Expr::c(0, 4);
        let e = or(c(CmpOp::Lt, &hi, &z), and(c(CmpOp::Le, &hi, &z), c(CmpOp::Eq, &lo, &z)));
        assert_eq!(simplify(e), c64(CmpOp::Le, &v, Expr::Const(0, 8)));
        // hi != 0 || lo >u 255
        let e = or(c(CmpOp::Ne, &hi, &z), c(CmpOp::Ugt, &lo, &Expr::c(255, 4)));
        assert_eq!(simplify(e), c64(CmpOp::Ugt, &v, Expr::Const(255, 8)));
        // Two values side by side that aren't one stay two.
        let (x, y) = (Expr::Loc(Loc::Temp(3)), Expr::Loc(Loc::Temp(4)));
        let e = or(c(CmpOp::Ne, &x, &z), c(CmpOp::Ne, &y, &z));
        assert_eq!(simplify(e.clone()), e);
    }

    #[test]
    fn status_word_parity_read_off_its_outcomes() {
        // `test ah, 0x44` after a compare: equal | unordered * 3 (change 473).
        let (a, b) = (Expr::Loc(Loc::Temp(1)), Expr::Loc(Loc::Temp(2)));
        let eq = Expr::cmp(CmpOp::Eq, a.clone(), b.clone(), 8);
        let unord = Expr::Call(Box::new(Callee::Named("__isunordered".into())), vec![a, b]);
        let v = Expr::bin(BinOp::Or, eq.clone(), Expr::bin(BinOp::Mul, unord.clone(), Expr::c(3, 1), 1), 1);
        let on = |cc| simplify(Expr::Cond(cc, Box::new(Expr::Flags(FlagOp::ResultOnly, Box::new(v.clone()), Box::new(Expr::c(0, 1)), 1))));
        assert_eq!(on(Cc::Np), eq);
        assert_eq!(on(Cc::P), simplify(Expr::lnot(eq.clone())));
        assert_eq!(on(Cc::Ne), simplify(Expr::LOr(Box::new(eq.clone()), Box::new(unord.clone()))));
    }

    #[test]
    fn arm_shifter_carry_read() {
        // Change 620: `ands r2, r2, r8, asr #32; it cc`: the carry is the
        // shifter's (bit 31 of r8), zero and sign the result's.
        let r = Expr::Loc(Loc::Temp(1));
        let c = Expr::bin(
            BinOp::And,
            Expr::bin(BinOp::Shr, Expr::Loc(Loc::Temp(2)), Expr::c(31, 4), 4),
            Expr::c(1, 4),
            4,
        );
        let f = || Expr::Flags(FlagOp::LogicC, Box::new(r.clone()), Box::new(c.clone()), 4);
        assert_eq!(cond(Cc::B, f()), Expr::cmp(CmpOp::Ne, c.clone(), Expr::c(0, 4), 4));
        assert_eq!(cond(Cc::Ae, f()), Expr::cmp(CmpOp::Eq, c.clone(), Expr::c(0, 4), 4));
        assert_eq!(cond(Cc::E, f()), Expr::cmp(CmpOp::Eq, r.clone(), Expr::c(0, 4), 4));
    }

    #[test]
    fn folds() {
        let rax = Expr::reg(0);
        // The low lane of `cvtps2pd` of a 4-byte float: `(double)x`
        // (change 827).
        let cvt = Expr::Call(Box::new(Callee::Named("_mm_cvtps_pd".into())), vec![Expr::Param(1, 4)]);
        assert_eq!(
            simplify(Expr::Bits(Box::new(cvt), 8, true)),
            Expr::FloatToFloat(Box::new(Expr::Param(1, 4)), 4, 8)
        );
        // (rax + 8) - 8
        let e = Expr::bin(
            BinOp::Sub,
            Expr::bin(BinOp::Add, rax.clone(), Expr::c(8, 8), 8),
            Expr::c(8, 8),
            8,
        );
        assert_eq!(simplify(e), rax);
        // The low byte of (rax & ~0xff) | zext(x): x.
        let x = Expr::Loc(Loc::Temp(1));
        let merged = Expr::bin(
            BinOp::Or,
            Expr::bin(BinOp::And, rax.clone(), Expr::c(!0xff, 8), 8),
            Expr::zext(x.clone(), 1, 8),
            8,
        );
        assert_eq!(simplify(Expr::trunc(merged, 1)), Expr::trunc(x, 1));
        // cmp a, b; jl
        let c = Expr::Cond(
            Cc::L,
            Box::new(Expr::Flags(
                FlagOp::Sub,
                Box::new(rax.clone()),
                Box::new(Expr::c(5, 8)),
                8,
            )),
        );
        assert_eq!(
            simplify(c),
            Expr::cmp(CmpOp::Lt, rax.clone(), Expr::c(5, 8), 8)
        );
        // test eax, eax; je
        let c = Expr::Cond(
            Cc::E,
            Box::new(Expr::Flags(
                FlagOp::Logic,
                Box::new(rax.clone()),
                Box::new(rax.clone()),
                8,
            )),
        );
        assert_eq!(simplify(c), Expr::cmp(CmpOp::Eq, rax, Expr::c(0, 8), 8));
        // add ecx, ebp; jle: the sum without wrapping, in 64 bits.
        let (x, y) = (Expr::Loc(Loc::Temp(2)), Expr::Loc(Loc::Temp(3)));
        let c = Expr::Cond(
            Cc::Le,
            Box::new(Expr::Flags(
                FlagOp::AddR,
                Box::new(Expr::bin(BinOp::Add, x.clone(), y.clone(), 4)),
                Box::new(y.clone()),
                4,
            )),
        );
        let wide = Expr::bin(
            BinOp::Add,
            Expr::Sext(Box::new(x), 4, 8),
            Expr::Sext(Box::new(y), 4, 8),
            8,
        );
        assert_eq!(
            simplify(c),
            simplify(Expr::cmp(CmpOp::Le, wide, Expr::c(0, 8), 8))
        );
    }
}
