//! Statements: assignments, compound assignments, stores, and the
//! structured tree (`nodes`).

use super::*;

/// A call through a pointer cast to a function giving a number, as one
/// giving a `float` (`w` 4) or a `double`. Change 1008,
/// `KIRE_FLOAT_RESULT_PTR_OFF`.
pub(super) fn through_float_pointer(call: &str, w: u8) -> Option<String> {
    returning(call, if w == 4 { "float" } else { "double" }).filter(|_| !crate::switches::on("KIRE_FLOAT_RESULT_PTR_OFF"))
}

/// A call through a pointer taken as one to a function giving a number, as
/// one giving a `t`: the cast's type, or a vtable struct's member's
/// (`iter->vtbl->key(iter)`, whose second register had been lost through an
/// `int64_t (*key)()`: LevelDB's `BuildTable`. Change 1043,
/// `KIRE_SLOT_RESULT_KEPT`).
fn returning(call: &str, t: &str) -> Option<String> {
    if call.starts_with("((int64_t (*)())") {
        return Some(call.replacen("int64_t", t, 1));
    }
    let rest = call.strip_prefix(super::VSLOT_MARK).filter(|_| !crate::switches::on("KIRE_SLOT_RESULT_KEPT"))?;
    let mut parts = rest.splitn(4, '|');
    let (class, slot, ret, after) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    (ret.is_empty() && after.starts_with("||")).then(|| format!("{}{class}|{slot}|{t}|{after}", super::VSLOT_MARK))
}

impl Printer<'_> {
    /// A bit field given a value: `*a = (*a & ~mask) | (x & 1) << 1` as
    /// `data->set.quiet = x`. Only where `x` can't reach other bits.
    fn bits_put(&self, a: &Expr, w: u8, v: &Expr) -> Option<String> {
        fn bare(mut e: &Expr) -> &Expr {
            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = e {
                e = x;
            }
            e
        }
        // (What is kept, all of it from the bytes stored to.)
        let kept = |e: &Expr| -> Option<u64> {
            let Expr::Bin(BinOp::And, x, m, _) = bare(e) else { return None };
            let (Expr::Load(b, bw, false), Expr::Const(m, _)) = (bare(x), &**m) else { return None };
            (**b == *a && *bw == w).then_some(*m)
        };
        if w > 8 {
            return None;
        }
        let Expr::Bin(BinOp::Or | BinOp::Add, x, y, _) = bare(v) else { return None };
        let (keep, put) = kept(x).map(|k| (k, y)).or_else(|| kept(y).map(|k| (k, x)))?;
        let mask = !keep & (u64::MAX >> (64 - 8 * u32::from(w)));
        let (at, n) = (mask.trailing_zeros(), mask.count_ones());
        if mask == 0 || n > 32 || mask >> at != u64::MAX >> (64 - n) {
            return None;
        }
        let ones = (1u64 << n) - 1;
        let number = |e: &Expr| match e {
            Expr::Const(k, _) => Some(*k),
            _ => None,
        };
        // `z << at`.
        let moved = |e: &'_ Expr| -> Option<Expr> {
            match bare(e) {
                Expr::Bin(BinOp::Shl, z, k, _) if number(k) == Some(u64::from(at)) => Some((**z).clone()),
                Expr::Bin(BinOp::Mul, z, k, _) if number(k) == Some(1 << at) => Some((**z).clone()),
                z if at == 0 => Some(z.clone()),
                _ => None,
            }
        };
        // `z & ones`, or a truth value.
        let within = |z: &Expr| -> Option<Expr> {
            match bare(z) {
                Expr::Bin(BinOp::And, z, m, _) if number(m) == Some(ones) => Some((**z).clone()),
                Expr::Bin(BinOp::And, _, m, _) if number(m).is_some_and(|m| m & !ones == 0) => Some(z.clone()),
                Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) => Some(z.clone()),
                // (A `bool enable`, put as it is.)
                b if self.c_type(b).is_some_and(|t| matches!(t.text.as_str(), "bool" | "_Bool")) => Some(b.clone()),
                _ => None,
            }
        };
        let value = match bare(put) {
            Expr::Const(k, _) if k & !mask == 0 => Expr::c(k >> at, 4),
            Expr::Bin(BinOp::And, z, m, _) if number(m) == Some(mask) && at > 0 => moved(z)?,
            y => within(&moved(y)?)?,
        };
        let t = self.bit_member(a, at, n, w)?;
        Some(format!("{t} = {}", self.expr(&value, 2)))
    }

    /// `name = value` with the register written at the width that matters:
    /// `eax = ...` for a 32-bit write, `al = ...` for a byte merged in.
    fn assign(&self, l: &Loc, e: &Expr) -> String {
        if let Loc::Stack(o, 16) = l
            && let Some(t) = self.long_into_slot(*o, e)
        {
            return t;
        }
        // (A variable of an enumeration's: by the enumerator. Change 1084.)
        if let Expr::Const(v, w) = if let Expr::Zext(x, ..) = e { &**x } else { e }
            && let Some(t) = self.enum_var(l)
            && let Some(t) = self.enumerator_in(&t, *v, *w)
        {
            return format!("{} = {t}", self.lvalue(l).0);
        }
        // (A `float` of a struct passed in an integer's place, Win64's: that
        // member, `xmm3 = s0.m0`, not its bits as a number. Change 1005.)
        if let Expr::Loc(Loc::Stack(o, w @ (4 | 8))) = e
            && *o >= crate::decompile::passes::STRUCT_PARAMS
            && !self.f.float_slots.contains(o)
            && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")
            && match l {
                Loc::Reg(q) => self.vector(*q) && self.vector_width(*q, 0) == *w,
                Loc::Web(q, k) => self.vector(*q) && self.vector_width(*q, *k) == *w,
                _ => false,
            }
        {
            return self.assign(l, &Expr::Bits(Box::new(e.clone()), *w, true));
        }
        // (32-bit x86: a `double` slot copied on into a struct's bytes, `fld
        // [esp+0x2c]; fstp [esp+0xc]`: the number it holds. Change 1007.)
        if let Loc::Stack(o, w) = l
            && *w == e.width()
            && let Some(e) = self.held_float(e)
            && let Some(t) = self.in_stack_var(*o, *w, true)
        {
            return format!("{t} = {}", self.expr(&e, 2));
        }
        // (Read from a union: the member of the variable's type.)
        let from = match l {
            Loc::Stack(o, _) if matches!(e, Expr::Load(..)) => self.slot_type(*o),
            _ if matches!(e, Expr::Load(..)) => self.c_type(&Expr::Loc(*l)),
            _ => None,
        };
        let _hint = self.hinted(from);
        let full = self.f.full;
        // (C that compiles: a struct of 1, 2, 4 or 8 bytes returned in a
        // register and moved into another register's variable, `mov rcx,
        // rax` after the call: its bits, as 643 has it for the result
        // register's, `rcx_3 = ((union { OSSL_TIME s_; uint64_t i_; }){
        // (*ackm->now)(ackm->now_arg) }).i_`. Change 732,
        // `KIRE_STRUCT_RESULT_STORE_OFF`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_STRUCT_RESULT_STORE_OFF")
            // (Or into a slot that is a number: `int64_t var_d0`.)
            && match l {
                Loc::Stack(o, 4 | 8) => self
                    .slot_type(*o)
                    .is_none_or(|t| matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)),
                Loc::Stack(..) => false,
                _ => true,
            }
            && let Expr::Call(callee, _) = e
            && let Some(p) = self.ctx.callee_proto(callee).or_else(|| self.fn_ptr_proto(callee))
            && p.ret.kind == crate::decompile::proto::TKind::Aggregate
            && matches!(p.ret.size, 1 | 2 | 4 | 8)
            && p.ret_parts.is_empty()
            && !p.ret.text.contains('[')
            && self
                .c_type(&Expr::Loc(*l))
                .is_none_or(|t| t.kind != crate::decompile::proto::TKind::Aggregate)
        {
            let (name, _) = self.lvalue(l);
            return format!(
                "{name} = ((union {{ {}; {} i_; }}){{ {} }}).i_",
                p.ret.declare("s_").trim_end(),
                int_type(p.ret.size as u8, false),
                self.expr(e, 0)
            );
        }
        // Zero stored from a floating-point register (`movsd [esp+x],
        // xmm0` of 0.0, MSVC x86's way to clear 8 bytes) into a pointer
        // or an integer: 0, the same bits (`res = 0`, not `res = 0.0`
        // into an `int*`, MSVC x86 Lua's `lua_tointegerx`). Change 640,
        // `KIRE_FLOAT_ZERO_TO_INT_OFF`.
        if self.ctx.compilable.get()
            && let Some(w) = match e {
                Expr::FConst(v, w) if *v == 0.0 && v.is_sign_positive() => Some(*w),
                Expr::Const(0, w) => Some(*w),
                _ => None,
            }
            && !crate::switches::on("KIRE_FLOAT_ZERO_TO_INT_OFF")
            && let Some(t) = match l {
                Loc::Stack(o, _) => self.slot_type(*o),
                _ => self.c_type(&Expr::Loc(*l)),
            }
            && matches!(
                t.kind,
                crate::decompile::proto::TKind::Pointer
                    | crate::decompile::proto::TKind::Int
                    | crate::decompile::proto::TKind::Uint
            )
            && t.size == u32::from(w)
            // (Not an array, `DWORD dwRet[2]` cleared 8 bytes at once in x64
            // SDL3's `IME_GetId`: C assigns no array. Change 668.)
            && !t.text.contains('[')
        {
            let (name, _) = self.lvalue(l);
            return format!("{name} = 0");
        }
        // A double or float into a 16-byte vector slot (`movsd xmm0,
        // [rdi]; movaps [rsp], xmm0`: a spill of the whole register): its
        // bytes, the rest zero as `movsd` leaves them, `var_28 =
        // __as_vec(*(double*)cipher)`; C assigns no double to an `__m128`
        // (clang OpenSSL's `EVP_CIPHER_meth_dup`). Only a load or a zero
        // (`xorpd xmm0, xmm0`), whose high half is zero; `movsd xmm0, xmm1`
        // and `addsd` keep the register's, which this doesn't know. Change
        // 728, `KIRE_VECTOR_ARG_HALVES_OFF`.
        if self.ctx.compilable.get()
            && matches!(l, Loc::Stack(_, 16))
            && e.is_float()
            && matches!(e.width(), 4 | 8)
            && match e {
                Expr::Load(..) => true,
                Expr::FConst(v, _) => *v == 0.0 && v.is_sign_positive(),
                _ => false,
            }
            && !crate::switches::on("KIRE_VECTOR_ARG_HALVES_OFF")
            && match l {
                Loc::Stack(o, _) => self.slot_type(*o).is_none_or(|t| t.text.contains("__m128")),
                _ => false,
            }
        {
            let (name, _) = self.lvalue(l);
            return format!("{name} = __as_vec({})", self.expr(e, 0));
        }
        // A float or double register variable spilled as the whole
        // register into a 16-byte vector slot (`str q2, [sp, #32]` of a
        // `double d2`): its bytes in the low lane, as stores through memory
        // do (`__vec_f64(d2)`); C assigns no double to an `__m128`
        // (FreeBSD AArch64 SQLite's `memjrnlWrite`). Item 7,
        // `KIRE_SCALAR_SPILL_OFF`.
        if self.ctx.compilable.get()
            && let Loc::Stack(o, 16) = l
            && let Expr::Loc(v @ (Loc::Reg(_) | Loc::Web(..))) = match e {
                Expr::Bits(x, 16, _) => &**x,
                e => e,
            }
            && let Some(r) = v.reg_base()
            && self.vector(r)
            && self.slot_type(*o).is_none_or(|t| t.text.contains("__m128"))
            && !crate::switches::on("KIRE_SCALAR_SPILL_OFF")
        {
            let n = match v {
                Loc::Web(_, n) => *n,
                _ => 0,
            };
            let f = match self.vector_width(r, n) {
                4 => Some("__vec_f32"),
                8 => Some("__vec_f64"),
                _ => None,
            };
            if let Some(f) = f {
                let (name, _) = self.lvalue(l);
                return format!("{name} = {f}({})", self.lvalue(v).0);
            }
        }
        // (Any other scalar the register holds, kept on the stack whole
        // (`movaps [rsp], xmm1`): the same. Change 1003,
        // `KIRE_SCALAR_INTO_VECTOR_SLOT_OFF`.)
        if self.ctx.compilable.get()
            && let Loc::Stack(o, 16) = l
            && e.is_float()
            && let w @ (4 | 8) = e.width()
            && self.vec_scalar(e, w, true).is_none()
            && self.slot_type(*o).is_none_or(|t| t.text.contains("__m128"))
            && !crate::switches::on("KIRE_SCALAR_INTO_VECTOR_SLOT_OFF")
        {
            let (name, _) = self.lvalue(l);
            return format!(
                "{name} = {}({})",
                if w == 8 { "__vec_f64" } else { "__vec_f32" },
                self.vec_lane(e, w, true).unwrap_or_else(|| self.expr(e, 0))
            );
        }
        // (A call's `float`, or a pointer or a number eight bytes wide
        // (`movq xmm1, [rsp+8]; movaps [rsp+32], xmm1`): the same. Change
        // 1008.)
        if let Loc::Stack(o, 16) = l
            && let Some(t) = self.scalar_into_vector_slot(*o, e)
        {
            return format!("{} = {t}", self.lvalue(l).0);
        }
        // (A number whose bits are a float's put in a slot declared a
        // `float`: half of a struct's register, `r13 >> 32`. Assigned, C
        // converts it. Change 1003, `KIRE_NUMBER_INTO_FLOAT_SLOT_OFF`.)
        // (In readable text too, and a constant, a NaN's bits: `arg_8 =
        // 0xfff8000000000000` is 1.8e19 in C, MSVC's `_sincos_special`.
        // Change 1047, `KIRE_NAN_BITS_A_NUMBER`.)
        let bits_said = !crate::switches::on("KIRE_NAN_BITS_A_NUMBER") && !self.rust_mode() && !self.go_mode();
        if (self.ctx.compilable.get() || bits_said)
            && let Loc::Stack(o, w @ (4 | 8)) = l
            && !e.is_float()
            && !crate::switches::on("KIRE_NUMBER_INTO_FLOAT_SLOT_OFF")
            && self
                .declared_slot_type(*o)
                .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Float && t.size == u32::from(*w))
        {
            let t = if *w == 8 { "double" } else { "float" };
            match e {
                // (A float's bits, back.)
                Expr::Bits(x, bw, false) if bw == w && self.is_float_slot(x) => {
                    let v = Expr::Bits(x.clone(), *w, true);
                    return format!("{} = {}", self.slot_name(*o), self.expr(&v, 2));
                }
                // (A struct's integer register.)
                Expr::Loc(Loc::Stack(p, _))
                    if *p >= crate::decompile::passes::STRUCT_PARAMS && !self.f.float_slots.contains(p) =>
                {
                    return format!("{} = __bits_{t}({})", self.slot_name(*o), self.expr(e, 0));
                }
                Expr::Trunc(..) | Expr::Zext(..) | Expr::Sext(..) | Expr::Not(..) => {
                    return format!("{} = __bits_{t}({})", self.slot_name(*o), self.expr(e, 0));
                }
                Expr::Const(v, _) if *v != 0 && bits_said => {
                    let v = match crate::decompile::ir::plain_float(*v, *w) {
                        Some(x) => self.expr(&Expr::FConst(x, *w), 2),
                        None => format!("__bits_{t}({})", self.expr(e, 0)),
                    };
                    return format!("{} = {v}", self.slot_name(*o));
                }
                Expr::Bin(op, ..) if !matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) => {
                    return format!("{} = __bits_{t}({})", self.slot_name(*o), self.expr(e, 0));
                }
                _ => {}
            }
        }
        // (A pointer into a variable declared a float as wide, MSVC x86
        // reusing a PDB float's slot: into its bytes, `*(SDL_FRect**)&x =
        // rect` in x86 SDL3's `SDL_RenderTextureTiled`, which C doesn't
        // assign. Change 675, `KIRE_FLOAT_INTO_POINTER_OFF`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_FLOAT_INTO_POINTER_OFF")
            && let Some(size) = match match l {
                Loc::Stack(o, _) => self.slot_type(*o),
                _ => None,
            }
            .or_else(|| self.c_type(&Expr::Loc(*l)))
            {
                Some(t) => (t.kind == crate::decompile::proto::TKind::Float).then_some(t.size),
                // (A part of a pair variable Kire made, `var_3c.f4` of a
                // `union { int64_t v; struct { int32_t f0; float f4; }; }`:
                // a float where the slot is one.)
                None => match l {
                    Loc::Stack(o, sw) if self.slot_is_float(*o, *sw) => Some(u32::from(*sw)),
                    _ => None,
                },
            }
            && let Some(vt) = self.c_type(e)
            && vt.kind == crate::decompile::proto::TKind::Pointer
            && vt.size == size
            && !vt.text.contains('(')
            && !vt.text.contains('[')
        {
            let (name, _) = self.lvalue(l);
            return format!("*({}*)&{name} = {}", vt.text.trim(), self.expr(e, 2));
        }
        // A whole register's 16 bytes loaded into a variable that is a
        // `double` or `float`: the low ones, which is all C keeps of them
        // (`ldr q20, [sp, #0x28]` of `double rr[2]`: `d20 = rr[0]`, not
        // `*(__m128*)&rr[0]` as an array's bits, which C doesn't assign;
        // MSVC ARM64 SQLite's `sqlite3AtoF` once its locals were read).
        // Change 958, `KIRE_WIDE_LOAD_LOW_OFF`.
        if let Some(r) = l.reg_base()
            && self.vector(r)
            && matches!(e, Expr::Load(_, 16, _) | Expr::Loc(Loc::Stack(..)))
            && let Some(size) = match self.c_type(&Expr::Loc(*l)) {
                Some(t) => (t.kind == crate::decompile::proto::TKind::Float).then_some(t.size as u8),
                None => Some(self.vector_width(r, if let Loc::Web(_, n) = l { *n } else { 0 })),
            }
            && matches!(size, 4 | 8)
            && !crate::switches::on("KIRE_WIDE_LOAD_LOW_OFF")
            && let Some(low) = match e {
                Expr::Load(a, _, _) => Some(Expr::Load(a.clone(), size, true)),
                // (A stack slot read whole or as wide as the variable, where
                // it is an array of floats as wide (`rr[0]` read as 8 bytes,
                // which `KIRE_STRUCT_TO_REG_BITS_OFF`'s rule wrote as the
                // array's bits), so the value is the same.)
                Expr::Loc(Loc::Stack(o, w))
                    if (*w == 16 || *w == size)
                        && self.slot_type(*o).or_else(|| self.c_type(e)).is_some_and(|t| {
                            t.text.contains('[')
                                && t.pointee.as_ref().is_some_and(|p| {
                                    p.kind == crate::decompile::proto::TKind::Float && p.size == u32::from(size)
                                })
                        }) =>
                {
                    Some(Expr::Loc(Loc::Stack(*o, size)))
                }
                _ => None,
            }
        {
            return format!("{} = {}", self.lvalue(l).0, self.expr(&low, 0));
        }
        // A struct parameter or stack variable copied whole into a
        // variable of another type (`movups xmm0, [rdx]` of a Win64
        // `SDL_GUID` passed by address, `mov rax, [rsp+x]` of an
        // 8-byte `POINTL`): its bytes, since C converts no struct to a
        // number (`var_58 = *(__m128*)&guid`; MSVC x64 SDL3's
        // `CreateMappingString` hadn't compiled). Change 633,
        // `KIRE_STRUCT_TO_REG_BITS_OFF`.
        // (Through a 32-bit load's zero-extension too, `mov r9d, [rsp+0xb0]`
        // of a 4-byte struct parameter; change 646.)
        let outer = e;
        let e = match e {
            Expr::Zext(x, 4, 8)
                if matches!(**x, Expr::Param(..) | Expr::Loc(Loc::Stack(..)) | Expr::Load(..))
                    && self.ctx.compilable.get()
                    && !crate::switches::on("KIRE_STRUCT_TO_REG_BITS_OFF")
                    && self.c_type(x).is_some_and(|t| t.kind == crate::decompile::proto::TKind::Aggregate && t.size == 4) =>
            {
                &**x
            }
            _ => e,
        };
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_STRUCT_TO_REG_BITS_OFF")
            && matches!(e, Expr::Param(..) | Expr::Loc(Loc::Stack(..)) | Expr::Load(..))
            // (A stack slot by its variable's type: a struct parameter
            // passed on the stack, `c1_2 = c1` of an `SDL_Color` in MSVC
            // x64 SDL3's `SDL_BlitTriangle_Slow`; change 646.)
            && let Some(t) = match e {
                Expr::Loc(Loc::Stack(o, _)) if !crate::switches::on("KIRE_STRUCT_TO_REG_BITS_OFF") => {
                    self.slot_type(*o).or_else(|| self.c_type(e))
                }
                _ => self.c_type(e),
            }
            && t.kind == crate::decompile::proto::TKind::Aggregate
            && t.size == u32::from(self.lvalue(l).1)
            && matches!(t.size, 1 | 2 | 4 | 8 | 16)
            && self.c_type(&Expr::Loc(*l)).is_none_or(|x| x.kind != crate::decompile::proto::TKind::Aggregate)
        {
            let (name, dw) = self.lvalue(l);
            return format!("{name} = *({}*)&{}", int_type(dw, true), self.expr(e, 16));
        }
        let e = outer;
        // (A float stored into a slot declared a pointer or an integer as
        // wide, MSVC x86 reusing a dead parameter's slot: into its bytes,
        // `*(float*)&window = ...`, as `float_bits_slot` reads it. Change
        // 651, `KIRE_SLOT_FLOAT_BYTES_OFF`.)
        if let Loc::Stack(o, w) = l
            && let Some(t) = self.number_bits_slot(*o, e, *w)
        {
            return t;
        }
        if let Loc::Stack(_, w) = l
            && e.is_float()
            && self.float_bits_slot(&Expr::Loc(*l), *w).is_some()
        {
            let (name, _) = self.lvalue(l);
            let t = if *w == 8 { "double" } else { "float" };
            let v = self.vector_operand(e, *w).unwrap_or_else(|| self.expr(e, 2));
            return format!("*({t}*)&{name} = {v}");
        }
        if let Some(r) = l.reg_base() {
            let me = Expr::Loc(*l);
            let (name, dw) = self.lvalue(l);
            let vector = self.vector(r);
            // The readable view: a floating-point variable given memory
            // read as an integer as wide (bytes moved through xmm2, a
            // struct copied): read as the variable's kind, the same bytes
            // (`xmm2 = *(double*)&a3->f_10`), not an integer converted to a
            // double. Change 537, `KIRE_READABLE_BITS_LOAD_OFF`.
            if !self.ctx.compilable.get()
                && !crate::switches::on("KIRE_READABLE_BITS_LOAD_OFF")
                && let Expr::Load(addr, lw, false) = e
                && matches!(*lw, 4 | 8)
                && {
                    // (A vector register's variable declared as a float or
                    // double: as wide as the read.)
                    let n = match l {
                        Loc::Web(_, n) => *n,
                        _ => 0,
                    };
                    (vector && self.vector_width(r, n) == *lw && self.c_type(&me).is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float))
                        || (*lw == dw
                            && self
                                .c_type(&me)
                                .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Float))
                }
            {
                return format!("{name} = {}", self.expr(&Expr::Load(addr.clone(), *lw, true), 2));
            }
            // 32-bit write, zero-extended.
            if let Expr::Zext(v, 4, 8) = e
                && full == 8
                && !vector
            {
                if dw <= 4 {
                    return self.compound(&name, &Expr::trunc(me, 4), v);
                }
                if let Expr::Const(c, _) = **v {
                    return format!("{name} = {}", constant(c & 0xffff_ffff, 8));
                }
                // (A struct of four bytes kept on the stack, a number here:
                // its bits, `fa = *(uint32_t*)&color`. FreeType's
                // `FT_Bitmap_Blend`. Change 1037.)
                if self.ctx.compilable.get()
                    && let Expr::Load(..) = **v
                    && self.c_type(v).is_some_and(|t| {
                        t.kind == crate::decompile::proto::TKind::Aggregate && t.pointee.is_none() && !t.text.contains('[')
                    })
                {
                    return format!("{name} = *(uint32_t*)&{}", self.expr(v, 15));
                }
                return format!("{name} = (uint32_t){}", self.expr(v, 15));
            }
            // (Only the low byte or two written, which is all that is read of
            // it: as wide as the variable is, `c |= 32`, `ecx = (uint8_t)x`.
            // Change 1042, `KIRE_LOW_BYTES_WIDENED`.)
            if let Expr::Zext(v, zw @ (1 | 2), 8) = e
                && full == 8
                && !vector
                && dw <= 4
                && !crate::switches::on("KIRE_LOW_BYTES_WIDENED")
            {
                return if dw <= *zw {
                    self.compound(&name, &Expr::trunc(me, *zw), v)
                } else {
                    self.compound(&name, &Expr::trunc(me, 4), &Expr::zext((**v).clone(), *zw, 4))
                };
            }
            // Partial write: (r & ~m) | zext(v)
            if let Expr::Bin(BinOp::Or, x, y, _) = e
                && let Expr::Bin(BinOp::And, rr, m, _) = &**x
                && **rr == me
                && let Expr::Const(m, _) = **m
            {
                if let Expr::Zext(v, w, _) = &**y
                    && mask(!m, full) == mask(u64::MAX, *w)
                {
                    if dw <= *w {
                        return self.compound(&name, &Expr::trunc(me, *w), v);
                    }
                    // The rest kept.
                    // (In a variable C takes for a pointer, which `&`
                    // refuses: the low bytes written in place, a
                    // parameter's register reused for a byte, `pChanged`
                    // in gcc SQLite's `walTryBeginRead`. Change 962,
                    // `KIRE_PTR_BITS_ANY_OFF`.)
                    if self.ctx.compilable.get()
                        && self.c_pointer(&me)
                        && !crate::switches::on("KIRE_PTR_BITS_ANY_OFF")
                    {
                        return format!("*({}*)&{name} = {}", int_type(*w, false), self.expr(v, 15));
                    }
                    return format!(
                        "{name} = {name} & {:#x} | ({}){}",
                        mask(m, dw),
                        int_type(*w, false),
                        self.expr(v, 15)
                    );
                }
                if mask(!m, full) == 0xff00
                    && let Expr::Bin(BinOp::Shl, v, _, _) = &**y
                    && let Expr::Zext(v, 1, _) = &**v
                {
                    // ah, bh, ch, dh.
                    return format!(
                        "{name} = {name} & {:#x} | (uint{}_t)(uint8_t){} << 8",
                        mask(m, dw),
                        dw as u32 * 8,
                        self.expr(v, 15)
                    );
                }
            }
            // mov eax, -1 (folded to a 64-bit constant).
            if let Expr::Const(v, 8) = e
                && full == 8
                && !vector
                && *v <= 0xffff_ffff
                && *v >= 0x8000_0000
            {
                if dw <= 4 {
                    return format!("{name} = {}", constant(*v, 4));
                }
                return format!("{name} = {}", constant(*v, 8));
            }
            // `xmm4 = xmm4`: nothing.
            if *e == me {
                return String::new();
            }
            // A scalar in a variable that is a whole vector (C that
            // compiles only).
            if vector && self.ctx.compilable.get() {
                let n = match l {
                    Loc::Web(_, n) => *n,
                    _ => 0,
                };
                // (Another whole vector: as it is.)
                let whole = |x: &Expr| match x {
                    Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => l.reg_base().is_some_and(|q| {
                        self.vector(q)
                            && self.vector_width(
                                q,
                                match l {
                                    Loc::Web(_, k) => *k,
                                    _ => 0,
                                },
                            ) == 16
                    }),
                    _ => false,
                };
                // (`-a1`, `fabs(a1)`: the sign idiom on a scalar, `xmm3 =
                // _mm_xor_ps(a1, sign)`; change 476,
                // `KIRE_CALL_RESULT_INTO_VECTOR_OFF`.)
                // (On a whole vector too: printed on its low lane.)
                let idiom = super::sign_idiom(self.ctx, e)
                    .filter(|(_, x, _)| {
                        (!whole(x) || !crate::switches::on("KIRE_SELECT_LANE_OFF"))
                            && !crate::switches::on("KIRE_CALL_RESULT_INTO_VECTOR_OFF")
                    })
                    .map(|(_, _, w)| w);
                // (The preamble's roundings, `__rnd_mode(d18, 1)`: a double,
                // or a float for the names ending in `f`; change 489.)
                let rnd = match e {
                    Expr::Call(c, _) => match &**c {
                        Callee::Named(n) if n.starts_with("__rnd_") || n.starts_with("__fused_madd") => {
                            Some(if n.ends_with('f') { 4u8 } else { 8 })
                        }
                        Callee::Named(n) if matches!(n.as_str(), "__rsqrtss" | "__rcpss") => Some(4),
                        _ => None,
                    },
                    _ => None,
                };
                // (C that compiles: an AArch64 intrinsic giving a number,
                // `vgetq_lane_u32(v, 1)` (`mov s17, v16.s[1]`), into a
                // vector variable: its bits in the low lane,
                // `__vec_i64((int64_t)...)`; as it was, MSVC refused
                // ("cannot convert from 'uint64_t' to '__m128'") and clang
                // made a vector of its value converted to float. MSVC ARM64
                // SDL3's `SDL_GetTextureColorMod`. Change 646,
                // `KIRE_NEON_SCALAR_INTO_VECTOR_OFF`.)
                if self.ctx.compilable.get()
                    && self.vector_width(r, n) == 16
                    && let Expr::Call(c, _) = e
                    && let Callee::Named(nm) = &**c
                    && crate::decompile::neon::returns_scalar(nm)
                    && !crate::switches::on("KIRE_NEON_SCALAR_INTO_VECTOR_OFF")
                {
                    return format!("{name} = __vec_i64((int64_t){})", self.expr(e, 15));
                }
                // (`fcvtzu s0, s0`: a number in its low lane. Dear ImGui's
                // `RenderColorRectWithAlphaCheckerboard`. Change 1051,
                // `KIRE_UNSIGNED_INTO_VECTOR_OFF`.)
                if self.ctx.compilable.get()
                    && self.vector_width(r, n) == 16
                    && let Expr::Call(c, _) = e
                    && let Callee::Named(nm) = &**c
                    && matches!(nm.as_str(), "__f2u32" | "__f2u64")
                    && !crate::switches::on("KIRE_UNSIGNED_INTO_VECTOR_OFF")
                {
                    return format!("{name} = {}({})", if nm == "__f2u32" { "__vec_i32" } else { "__vec_i64" }, self.expr(e, 0));
                }
                let scalar = match e {
                    Expr::Call(..) if idiom.is_some() || rnd.is_some() => true,
                    // (A function's scalar result: a `double` into a vector
                    // variable.)
                    Expr::Call(c, _) => self.ctx.callee_proto(c).is_some_and(|p| {
                        matches!(
                            p.ret.kind,
                            crate::decompile::proto::TKind::Float
                                | crate::decompile::proto::TKind::Int
                                | crate::decompile::proto::TKind::Uint
                                | crate::decompile::proto::TKind::Pointer
                        )
                    }) || (
                        // (A local function with no prototype whose result
                        // is printed as a `double`: `double sub_140003c90();`
                        // into `xmm6`, MSVC's "cannot convert from 'double'
                        // to '__m128'"; change 475,
                        // `KIRE_CALL_RESULT_INTO_VECTOR_OFF`.)
                        self.ctx.callee_proto(c).is_none()
                            && !crate::switches::on("KIRE_CALL_RESULT_INTO_VECTOR_OFF")
                            && matches!(&**c, crate::decompile::ir::Callee::Addr(a)
                                if crate::decompile::returns_float(self.ctx, *a) == Some(true))
                    ),
                    Expr::Loc(_) => !whole(e),
                    _ => true,
                };
                if self.vector_width(r, n) == 16 && e.width() < 16 && !e.is_condition() && scalar {
                    if matches!(e, Expr::Const(0, _))
                        || matches!(e, Expr::FConst(x, _) if *x == 0.0)
                    {
                        if self.rust_mode() {
                            return format!("{name} = __m128::zeroed()");
                        }
                        return format!("{name} = (__m128){{0}}");
                    }
                    let fl = e.is_float()
                        || matches!(e, Expr::Param(i, _) if self.param_is_float(*i))
                        || matches!(e, Expr::Loc(Loc::Stack(o, _)) if self.f.float_slots.contains(o))
                        || matches!(e, Expr::Loc(l @ (Loc::Reg(q) | Loc::Web(q, _)))
                            if self.vector(*q) && crate::decompile::typing::expr_type(self, &Expr::Loc(*l))
                                .is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float))
                        || crate::decompile::typing::expr_type(self, e)
                            .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Float)
                        || matches!(e, Expr::Call(c, _) if matches!(&**c,
                            crate::decompile::ir::Callee::Addr(a)
                                if crate::decompile::returns_float(self.ctx, *a) == Some(true)))
                        || idiom.is_some()
                        || rnd.is_some();
                    let width = match e {
                        _ if let Some(w) = idiom => w,
                        _ if let Some(w) = rnd => w,
                        _ if let Some(w) = super::vars::scalar_call(self.ctx, e) => w,
                        Expr::Loc(Loc::Reg(q)) if self.vector(*q) => self.vector_width(*q, 0),
                        Expr::Loc(Loc::Web(q, k)) if self.vector(*q) => self.vector_width(*q, *k),
                        e => e.width(),
                    };
                    // A pointer: its bits (`movq xmm0, rax`).
                    if self
                        .c_type(e)
                        .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
                    {
                        return format!("{name} = __vec_i64((int64_t){})", self.expr(e, 15));
                    }
                    let f = match (width, fl) {
                        (8, true) => "__vec_f64",
                        (4, true) => "__vec_f32",
                        (8, false) => "__vec_i64",
                        _ => "__vec_i32",
                    };
                    // (One vector's low lane, back from the slot it was kept
                    // in: `xmm6 = __vec_f32(__lo_f32(xmm6))`. Change 1008.)
                    let text = match e {
                        // (Or an AArch64 intrinsic's: change 1009.)
                        Expr::Bits(x, w @ (4 | 8), _)
                            if matches!(&**x, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if crate::decompile::neon::helper(n).is_some()))
                                && !crate::switches::on("KIRE_NEON_LOW_LANE_OFF") =>
                        {
                            self.vec_scalar(e, *w, fl)
                        }
                        Expr::Bits(_, w @ (4 | 8), _) => self.vec_scalar_var(e, *w, fl),
                        _ => None,
                    };
                    let text = text.or_else(|| fl.then(|| self.vec_lane(e, width, true)).flatten());
                    return format!("{name} = {f}({})", text.unwrap_or_else(|| self.expr(e, 0)));
                }
                // A `double` (or `float`) variable given an integer's or a
                // pointer's bits.
                let vw = self.vector_width(r, n);
                // (One of two whole vectors' low lanes, `fcsel s1, s12,
                // s15`: each. Dear ImGui's `BeginColumns`. Change 1051,
                // `KIRE_CHOSEN_VECTOR_AS_FLOAT`.)
                if self.ctx.compilable.get()
                    && matches!(vw, 4 | 8)
                    && let Expr::Select(c, a, b) = e
                    && let (x, y) = (self.vec_lane(a, vw, true), self.vec_lane(b, vw, true))
                    && (x.is_some() || y.is_some())
                    && !crate::switches::on("KIRE_CHOSEN_VECTOR_AS_FLOAT")
                {
                    let one = |t: Option<String>, e: &Expr| t.unwrap_or_else(|| self.expr(e, 3));
                    return format!("{name} = {} ? {} : {}", self.expr(c, 3), one(x, a), one(y, b));
                }
                // (A float's own, back from an integer register or a slot:
                // it. Change 1003, `KIRE_NUMBER_INTO_FLOAT_SLOT_OFF`.)
                if matches!(vw, 4 | 8)
                    && let Expr::Bits(x, bw, false) = e
                    && *bw == vw
                    && match &**x {
                        Expr::Loc(Loc::Reg(q)) => self.vector(*q) && self.vector_width(*q, 0) == vw,
                        Expr::Loc(Loc::Web(q, k)) => self.vector(*q) && self.vector_width(*q, *k) == vw,
                        x => x.width() == vw && (x.is_float() || self.is_float_slot(x)),
                    }
                    && !crate::switches::on("KIRE_NUMBER_INTO_FLOAT_SLOT_OFF")
                {
                    return format!("{name} = {}", self.expr(x, 2));
                }
                if matches!(vw, 4 | 8)
                    && !e.is_float()
                    && !matches!(e, Expr::Const(..))
                    && self
                        .c_type(&Expr::Loc(*l))
                        .is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float)
                    && match self.c_type(e) {
                        Some(t) => matches!(
                            t.kind,
                            crate::decompile::proto::TKind::Pointer
                                | crate::decompile::proto::TKind::Int
                                | crate::decompile::proto::TKind::Uint
                        ),
                        // (Bytes loaded as an integer, `*(int64_t*)&e->t`:
                        // two `int`s moved at once, Lua's `luaK_prefix`;
                        // converted as a number, they were a `double`.)
                        None => {
                            matches!(e, Expr::Load(_, lw, false) if *lw == vw)
                                // (What a function that gives a number
                                // returned: `movq xmm0, rax`. Change 1003,
                                // `KIRE_RESULT_BITS_AS_NUMBER`.)
                                || matches!(e, Expr::Call(c, _) if self.gives_number(c))
                                // (Two core registers' bits joined, 32-bit
                                // ARM's `vmov d4, r2, r3`: `(uint64_t)lo |
                                // (uint64_t)hi << 32`, SQLite's
                                // `dekkerMul2` masking a double's bits;
                                // converted as a number, it was another
                                // double. Change 710,
                                // `KIRE_JOINED_BITS_AS_NUMBER`.)
                                || (!crate::switches::on("KIRE_JOINED_BITS_AS_NUMBER")
                                    && e.width() == vw
                                    && matches!(e, Expr::Bin(BinOp::Or | BinOp::And | BinOp::Xor | BinOp::Shl | BinOp::Shr, ..)))
                        }
                    }
                {
                    let t = if vw == 8 { "double" } else { "float" };
                    return format!("{name} = __bits_{t}({})", self.expr(e, 0));
                }
                // A scalar variable given a whole vector's low lane (AArch64's
                // `fsqrt d0, d0` into a register another path holds as q0:
                // `d21 = v22`, which C can't assign; change 468,
                // `KIRE_VECTOR_LOW_ASSIGN_OFF`).
                if matches!(vw, 4 | 8)
                    && !crate::switches::on("KIRE_VECTOR_LOW_ASSIGN_OFF")
                    && let Some(s) = self.vec_scalar_var(
                        e,
                        vw,
                        self.c_type(&Expr::Loc(*l))
                            .is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float),
                    )
                {
                    return format!("{name} = {s}");
                }
            }
            // The bits of a float or double (`movq xmm1, rax`).
            if vector && let Expr::Const(v, _) = e {
                let n = match l {
                    Loc::Web(_, n) => *n,
                    _ => 0,
                };
                match self.vector_width(r, n) {
                    4 => {
                        return format!("{name} = {}", single_text(f32::from_bits(*v as u32) as f64));
                    }
                    8 => return format!("{name} = {}", float_text(f64::from_bits(*v))),
                    _ => {}
                }
            }
            return self.compound(&name, &me, e);
        }
        let w = match l {
            Loc::Stack(_, w) => *w,
            _ => full,
        };
        self.compound(&self.loc(l, w), &Expr::Loc(*l), e)
    }

    /// In C that compiles, the x86 stack pointer as a variable (where a
    /// run-time allocation left it): `rsp - n` below it is more memory
    /// taken (`alloca`).
    pub(super) fn stack_pointer(&self, e: &Expr) -> bool {
        // (The readable view too: BusyBox's `vgetopt32` read `rdi = dst -
        // rdx`, the stack pointer under a name, and its readable check
        // wrote below the stack. Change 579, `KIRE_READABLE_SP_ALLOCA_OFF`.)
        (self.ctx.compilable.get() || !crate::switches::on("KIRE_READABLE_SP_ALLOCA_OFF"))
            && !matches!(
                self.f.conv,
                crate::decompile::Conv::Aapcs64 | crate::decompile::Conv::Aapcs32
            )
            && matches!(e, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if *r == crate::decompile::x86::RSP)
    }

    /// Is there a variable below stack offset `o` (`buf + sizeof(buf) -
    /// len`, Mbed TLS's writers of ASN.1)? Then what is counted down from it
    /// is no `alloca`, which starts where the stack pointer is, below all
    /// the function's own. Change 1082, `KIRE_BUFFER_END_ALLOCA`.
    pub(super) fn past_a_variable(&self, o: i64) -> bool {
        // (32-bit x86 pushes arguments below what it takes: as it was.)
        self.f.full == 8
            && !crate::switches::on("KIRE_BUFFER_END_ALLOCA")
            && (self.stack_vars.keys().next().is_some_and(|s| *s < o)
                || self.slot_widths.keys().any(|s| *s < o)
                || self.f.vars.keys().any(|v| matches!(v, crate::decompile::typing::Var::Stack(s) if *s < o)))
    }

    /// `alloca` as the readable view writes it, `__builtin_alloca` in C
    /// that compiles (and the readable view's check).
    pub(super) fn alloca_name(&self) -> &'static str {
        if self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE") {
            "__builtin_alloca"
        } else {
            "alloca"
        }
    }

    /// `x = x + v` as `x += v`.
    fn compound(&self, name: &str, me: &Expr, e: &Expr) -> String {
        // (A struct operand as its bits, `rax += *(uint64_t*)&ack_delay`;
        // change 746.)
        let bits = self.struct_results_as_bits(e);
        let e = bits.as_ref().unwrap_or(e);
        // (A floating point register's variable, read as the `double` it
        // is: `d0 += x`, not `d0 = d0 + x`. Change 1110.)
        let whole = match e {
            Expr::Bin(op @ (BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv), a, b, w)
                if matches!(&**a, Expr::Bits(x, aw, true) if **x == *me && aw == w)
                    && matches!(me, Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..)))
                        if l.reg_base().is_some_and(|r| self.vector(r)
                            && self.vector_width(r, if let Loc::Web(_, n) = l { *n } else { 0 }) == *w))
                    && !crate::switches::on("KIRE_FLOAT_COMPOUND_WRITTEN_OUT") =>
            {
                Some(Expr::Bin(*op, Box::new(me.clone()), b.clone(), *w))
            }
            _ => None,
        };
        let e = whole.as_ref().unwrap_or(e);
        // A few flags cleared: which, `c->flags &= ~0x400000000000`, not all
        // the others. (An alignment, `&= -16`, as it is; not bit 31 alone,
        // whose `~` is 32 bits wide in C.) Change 1041,
        // `KIRE_FLAGS_KEPT_NOT_CLEARED`.
        if let Expr::Bin(BinOp::And, a, m, w @ (4 | 8)) = e
            && **a == *me
            && let Expr::Const(m, _) = **m
            && !self.rust_mode()
            && !self.go_mode()
            // (Not a pointer, which C takes no bits of: a member another
            // use gave a pointer's type. Change 1042.)
            && !self.c_pointer(me)
            && !self.pointer_bits(me)
            && !crate::switches::on("KIRE_FLAGS_KEPT_NOT_CLEARED")
        {
            let cleared = !m & (u64::MAX >> (64 - 8 * u32::from(*w)));
            if (1..=8).contains(&cleared.count_ones())
                && !cleared.wrapping_add(1).is_power_of_two()
                && !(1 << 31..1 << 32).contains(&cleared)
            {
                return format!("{name} &= ~{}", super::constant(cleared, *w));
            }
        }
        // C that compiles: the stack pointer taken down by a number that
        // isn't a constant (a second `alloca` or variable-length array).
        if let Expr::Bin(BinOp::Sub, a, b, _) = e
            && **a == *me
            && self.stack_pointer(me)
        {
            return format!("{name} = (char*){}({})", self.alloca_name(), self.expr(b, 0));
        }
        // A typed pointer parameter stepped by bytes: by elements.
        if let Some(pt) = self.typed_pointee(me)
            && let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = e
            && **a == *me
            && let Expr::Const(v, cw) = **b
        {
            let v = sign_extend(v, cw);
            let v = if *op == BinOp::Sub { -v } else { v };
            let s = pt.size as i64;
            if s > 0 && v % s == 0 {
                // (What a pointer points at: `(*ptr)++`, `*ptr++` steps the
                // pointer. Change 1026.)
                let name = if name.starts_with('*') && matches!(v / s, 1 | -1) && !self.rust_mode() {
                    format!("({name})")
                } else {
                    name.to_string()
                };
                return match v / s {
                    1 if self.rust_mode() => format!("{name} += 1"),
                    -1 if self.rust_mode() => format!("{name} -= 1"),
                    1 => format!("{name}++"),
                    -1 => format!("{name}--"),
                    k if k < 0 => format!("{name} -= {}", -k),
                    k => format!("{name} += {k}"),
                };
            }
            // (Not a whole number of elements: in bytes. `p += 16` would
            // step 16 of them: a stripped Lua's `L->top` typed as the
            // struct it was joined with.)
            if s > 1 {
                let ty = if pt.text.contains("{...}") {
                    "void".to_string()
                } else {
                    declare(&pt, "")
                };
                let (sym, k) = if v < 0 { ("-", -v) } else { ("+", v) };
                return format!("{name} = ({}*)((char*){name} {sym} {k})", ty.trim());
            }
        }
        // A typed pointer stepped by a number of bytes that isn't a
        // constant: by elements where the bytes are a multiple of them
        // (`p += n` for `p += n << 4`), otherwise as bytes (C would scale
        // `p += x` by the element's size).
        if let Some(pt) = self.typed_pointee(me).filter(|p| p.size > 1)
            && let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = e
            && **a == *me
            && !matches!(**b, Expr::Const(..))
            && !self.c_pointer(b)
        {
            let s = pt.size as u64;
            let elems = match &**b {
                Expr::Bin(BinOp::Shl, i, k, _) if matches!(**k, Expr::Const(k, _) if k < 63 && 1u64 << k == s) => {
                    Some(i)
                }
                Expr::Bin(BinOp::Mul, i, k, _) if matches!(**k, Expr::Const(k, _) if k == s) => {
                    Some(i)
                }
                _ => None,
            };
            if let Some(i) = elems {
                return format!("{name} {}= {}", op.symbol(), self.expr(i, 2));
            }
            let ty = if pt.text.contains("{...}") {
                "void".to_string()
            } else {
                declare(&pt, "")
            };
            return format!(
                "{name} = ({}*)((char*){name} {} {})",
                ty.trim(),
                op.symbol(),
                self.expr(b, 13)
            );
        }
        // C that compiles: a `void*` stepped by bytes, an integer given a
        // pointer's value (MSVC takes neither).
        // (An integer given a pointer's value also in the readable view
        // since change 537: `result += a1` for a pointer `a1` is no C, and
        // reads as either; `KIRE_READABLE_INT_PTR_ADD`: as before.)
        if let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = e
            && **a == *me
            && !self.ctx.compilable.get()
            && !crate::switches::on("KIRE_READABLE_INT_PTR_ADD")
            && !self.c_pointer(me)
            && self.c_pointer(b)
            && self.plain_integer(me)
        {
            return format!("{name} {}= (intptr_t){}", op.symbol(), self.expr(b, 15));
        }
        if self.ctx.compilable.get()
            && let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = e
            && **a == *me
        {
            if self.void_pointer(me) && !self.c_pointer(b) {
                return format!(
                    "{name} = (char*){name} {} {}",
                    op.symbol(),
                    self.expr(b, 13)
                );
            }
            if !self.c_pointer(me) && self.ptr_like(b) {
                return format!("{name} {}= (intptr_t){}", op.symbol(), self.expr(b, 15));
            }
        }
        // C that compiles: an integer operation of a variable declared
        // floating point with itself (`var_4c ^= 0x80000000`, a float's
        // sign flipped, MIPS libm): on its bits, and back. Change 621,
        // `KIRE_FLOAT_CALL_BITS_OFF`.
        if (self.ctx.compilable.get()
            || !crate::switches::on("KIRE_NAN_BITS_A_NUMBER") && !self.rust_mode() && !self.go_mode())
            && !crate::switches::on("KIRE_FLOAT_CALL_BITS_OFF")
            && let Expr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr | BinOp::Sar), a, b, _) = e
            && **a == *me
            && let Some(n) = self.declared_float(me)
            && self.declared_float(b).is_none()
        {
            let (ty, bits) = if n == 4 { ("float", 32) } else { ("double", 64) };
            return format!(
                "{name} = __bits_{ty}(__f{bits}_bits({name}) {} {})",
                op.symbol(),
                self.expr(b, op.precedence() + 1)
            );
        }
        // (Other arithmetic: on the pointer as a number, either side.)
        if self.ctx.compilable.get()
            && let Expr::Bin(op, a, b, _) = e
            && **a == *me
            && !matches!(op, BinOp::Rol | BinOp::Ror)
            && if matches!(op, BinOp::Add | BinOp::Sub) {
                self.ptr_like(me) && self.ptr_like(b)
            } else {
                self.ptr_like(me) || self.ptr_like(b)
            }
        {
            let cast = if self.ptr_like(me) { "(intptr_t)" } else { "" };
            return format!(
                "{name} = {cast}{name} {} (intptr_t){}",
                op.symbol(),
                self.expr(b, 15)
            );
        }
        if let Expr::Bin(op, a, b, _) = e
            && **a == *me
            && !matches!(op, BinOp::Rol | BinOp::Ror)
        {
            if *op == BinOp::Add
                && let Expr::Const(v, w) = **b
            {
                let s = sign_extend(v, w);
                let ident = name.chars().all(|c| c.is_alphanumeric() || c == '_');
                if s == 1 && ident {
                    return if self.rust_mode() {
                        format!("{name} += 1")
                    } else {
                        format!("{name}++")
                    };
                }
                if s == -1 && ident {
                    return if self.rust_mode() {
                        format!("{name} -= 1")
                    } else {
                        format!("{name}--")
                    };
                }
                if s < 0 && s > -0x10000 {
                    return format!("{name} -= {}", -s);
                }
            }
            // An unsigned shift or division of a signed variable: on its
            // unsigned value (`eax = (uint32_t)eax >> 8`; `eax >>= 8` would
            // shift its sign in).
            if matches!(op, BinOp::Shr | BinOp::UDiv | BinOp::URem)
                && self.declared_signed(me) == Some(true)
            {
                return format!("{name} = {}", self.expr(e, 2));
            }
            // (Through a cast to a signed type of this width: to the
            // unsigned one, `*(uint32_t*)(r9 - 4) >>= 32 - n`; gdtoa's
            // `__set_ones_D2A` made 0xffffffff of 0xffffffff >> 30.
            // Change 970, `KIRE_SHIFT_STORE_SIGNED`.)
            if matches!(op, BinOp::Shr | BinOp::UDiv | BinOp::URem)
                && let Some(rest) = name.strip_prefix("*(int")
                && rest.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with("_t*)")
                && !crate::switches::on("KIRE_SHIFT_STORE_SIGNED")
            {
                return format!("*(uint{rest} {}= {}", op.symbol(), self.expr(b, 2));
            }
            // An integer operand cut to the width the arithmetic is done
            // at, of `+ - * & | ^`: without the cast, the result being cut
            // anyway (`a1->f_34 += a2`, not `+= (int8_t)a2`; change 517).
            if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor)
                && let Expr::Trunc(x, tw) = &**b
                && *tw == e.width()
                && matches!(*tw, 1 | 2 | 4)
                && !crate::switches::on("KIRE_STORE_CAST_KEEP")
                && self.plain_integer(x)
                && self.plain_integer(me)
                && let Some(rest) = self.cast_only(b, x, *tw)
            {
                return format!("{name} {}= {rest}", op.symbol());
            }
            // (A floating-point operation with a constant: the whole
            // expression, which writes the constant as a number; alone it
            // was its bits, `d0 *= 0x3f91df46a2529d39` for `d0 *=
            // 0.017453292519943295`, MIPS Lua's `math_rad` once 775 made
            // `d0` a variable. `KIRE_FLOAT_COMPOUND_KEPT`: as before.)
            if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
                && matches!(**b, Expr::Const(..))
                && !crate::switches::on("KIRE_FLOAT_COMPOUND_KEPT")
            {
                return format!("{name} = {}", self.expr(e, 2));
            }
            // (A whole vector variable: its low lane, `r14->cur_time +=
            // __lo_f64(xmm1_2)`. Change 1006.)
            if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
                && let Some(v) = self.vec_lane(b, e.width(), true)
            {
                return format!("{name} {}= {v}", op.symbol());
            }
            return format!("{name} {}= {}", op.symbol(), self.expr(b, 2));
        }
        // A value made wider to the variable's own type, from one whose
        // narrower type is written already (`cl = *(uint8_t*)eax`, not
        // `cl = (uint32_t)*(uint8_t*)eax`): C widens it so (change 517).
        // (Or to the narrower type itself: `uint8_t cl = *(uint8_t*)eax`.)
        if let Expr::Zext(_, f, t) | Expr::Sext(_, f, t) = e
            && matches!(*f, 1 | 2 | 4)
            && !crate::switches::on("KIRE_STORE_CAST_KEEP")
            && self.plain_integer(me)
            && {
                // (A register's variable: as wide as it is declared.)
                let dw = match me {
                    Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => self.lvalue(l).1 as u32,
                    _ => self.c_type(me).map(|t| t.size).filter(|s| *s > 0).unwrap_or(me.width() as u32),
                };
                dw == *t as u32 || dw == *f as u32
            }
        {
            // (Given to a variable as narrow as the value before it was
            // widened, `uint8_t al_2`: the value itself, which C narrows
            // to the variable's width again, `al_2 = *(int8_t*)(p + 8) &
            // 15`. Change 533, `KIRE_BYTE_THROUGH_SAME`.)
            if let Expr::Zext(x, f, _) | Expr::Sext(x, f, _) = e
                && let Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) = me
                && self.lvalue(l).1 == *f
                && x.width() == *f
                && !x.is_float()
                && !crate::switches::on("KIRE_BYTE_THROUGH_SAME")
            {
                return format!("{name} = {}", self.expr(x, 2));
            }
            let signed = matches!(e, Expr::Sext(..));
            let text = self.expr(e, 2);
            let outer = format!("({})", super::int_type(*t, signed));
            let outer_u = format!("({})", super::int_type(*t, !signed));
            let inner = [format!("({})", super::int_type(*f, signed)), format!("*({}*)", super::int_type(*f, signed))];
            if let Some(rest) = text.strip_prefix(&outer).or_else(|| text.strip_prefix(&outer_u))
                && inner.iter().any(|p| rest.starts_with(p.as_str()))
            {
                return format!("{name} = {rest}");
            }
        }
        format!("{name} = {}", self.expr(e, 2))
    }

    /// `v`, `x` cut to `w` bytes, as written without the cast it is written
    /// with (`(int8_t)a2` -> `a2`): only where that cast is all there is
    /// to it (where `x` is printed wider, `(uint32_t)ebp` for a 64-bit
    /// register's 32-bit variable, it isn't).
    fn cast_only(&self, v: &Expr, x: &Expr, w: u8) -> Option<String> {
        let vt = self.expr(v, 2);
        let xt = self.expr(x, 15);
        [int_type(w, true), int_type(w, false)]
            .iter()
            .any(|t| vt == format!("({t}){xt}"))
            .then(|| self.expr(x, 2))
    }

    /// An expression whose C type is an integer (not a pointer, float,
    /// vector or `bool`): by its type, or a register's variable without one
    /// (declared an integer as wide as the register).
    fn plain_integer(&self, e: &Expr) -> bool {
        if e.is_float() {
            return false;
        }
        match self.c_type(e) {
            Some(t) => {
                matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
                    && !t.text.contains("bool")
            }
            None => match e {
                Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) => !self.vector(*r),
                // (A parameter without a type: declared an integer.)
                Expr::Param(..) => true,
                Expr::Load(_, _, false) => true,
                _ => false,
            },
        }
    }

    /// An integer constant stored where the type says a float is: the
    /// float it holds (`b.wingspan = 30.0`, stored as the bits
    /// 0x403e000000000000 since x86 can't store a float constant).
    fn float_store(&self, a: &Expr, v: &Expr, w: u8) -> Option<String> {
        let bits = match v {
            Expr::Const(c, cw) if *cw == w => *c,
            Expr::Zext(c, 4, 8) if w == 4 => match **c {
                Expr::Const(c, _) => c,
                _ => return None,
            },
            _ => return None,
        };
        let p = match a {
            Expr::StackAddr(o) => crate::decompile::typing::stack_access(self, *o, w, true),
            a => crate::decompile::typing::access(self, a, w, true),
        }?;
        if !p.ty.is_float() || p.ty.size != w as u32 {
            return None;
        }
        let f = match w {
            4 => f32::from_bits(bits as u32) as f64,
            8 => f64::from_bits(bits),
            _ => return None,
        };
        if !f.is_finite() {
            // (Infinity and not a number, `R_PosInf = INFINITY` in Redis:
            // as bits in C that compiles (`store`'s), or the readable
            // view's C names. Change 1040, `KIRE_NUMBER_INTO_FLOAT`.)
            if self.ctx.compilable.get() || self.rust_mode() || crate::switches::on("KIRE_NUMBER_INTO_FLOAT") {
                return None;
            }
            let quiet = if w == 4 { 0x7fc0_0000 } else { 0x7ff8 << 48 };
            let lit = match () {
                _ if f == f64::INFINITY => "INFINITY",
                _ if f == f64::NEG_INFINITY => "-INFINITY",
                _ if bits == quiet => "NAN",
                _ => return None,
            };
            return Some(format!("{} = {lit}", self.path(&p)));
        }
        let lit = self.expr(&Expr::FConst(f, w), 0);
        Some(format!("{} = {lit}", self.path(&p)))
    }

    /// Whether C has this value as an integer, by its kind (not a variable,
    /// a load or a call, which may be declared a float).
    fn integer_valued(&self, e: &Expr) -> bool {
        match e {
            Expr::Const(..) => true,
            Expr::Bin(op, ..) => !matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv),
            Expr::Call(c, _) => matches!(&**c, Callee::Named(n) if n.starts_with("__builtin_bswap")),
            Expr::Zext(..) | Expr::Sext(..) => true,
            _ => false,
        }
    }

    /// The number, pointer or float that is a member at address `a` and
    /// `k` bytes long.
    fn scalar_member<'e>(&self, a: &'e Expr, k: u8, floats: bool) -> Option<crate::decompile::typing::Path<'e>> {
        use crate::decompile::typing;
        let of = |fl| match a {
            Expr::StackAddr(o) => typing::stack_access(self, *o, k, fl),
            a => typing::access(self, a, k, fl),
        };
        of(false)
            .or_else(|| if floats && matches!(k, 4 | 8) { of(true) } else { None })
            .filter(|p| p.ty.size == k as u32 && p.ty.kind != crate::decompile::proto::TKind::Aggregate)
    }

    /// C that compiles: a struct of up to sixteen bytes returned as what a
    /// call through a pointer nothing is known of gives, `return
    /// iter_->value();` as a jump: through a pointer to a function that
    /// gives the struct. Change 1042, `KIRE_POINTER_STRUCT_RESULT_OFF`.
    fn struct_from_pointer(&self, e: &Expr) -> Option<String> {
        let Expr::Call(c, _) = e else { return None };
        let t = &self.f.proto.as_ref()?.ret;
        if !self.ctx.compilable.get()
            || !matches!(**c, Callee::Ptr(_))
            // (Or a `bool`, whose byte alone the callee sets.)
            || t.kind != crate::decompile::proto::TKind::Aggregate && !matches!(t.text.as_str(), "bool" | "_Bool")
            || t.text.contains('{')
            || crate::switches::on("KIRE_POINTER_STRUCT_RESULT_OFF")
        {
            return None;
        }
        let call = self.expr(e, 0);
        Some(format!("return {};", returning(&call, &t.text)?))
    }

    /// A constant stored where no member has its width but smaller ones
    /// fill it: the stores to them (low bytes first), or None. Sixteen
    /// zero bytes too, and what is copied from the same members of another
    /// struct (`*(__m128*)&a->x = *(__m128*)&b->x`), one assignment where
    /// they are a struct of their own (`conn->keepalive = conn->created`);
    /// change 982, `KIRE_VECTOR_MEMBERS_OFF`.
    fn split_store(&self, a: &Expr, v: &Expr, w: u8) -> Option<Vec<String>> {
        use crate::decompile::typing;
        // Several bit fields set or cleared at once.
        if let Expr::Bin(op @ (BinOp::Or | BinOp::And), x, m, _) = v
            && let (Expr::Load(b, bw, false), Expr::Const(m, _)) = (&**x, &**m)
            && **b == *a
            && *bw == w
            && w <= 8
        {
            let all = u64::MAX >> (64 - 8 * u32::from(w));
            let bits = if *op == BinOp::Or { *m & all } else { !*m & all };
            let parts = self.bit_members(a, bits, w)?;
            return Some(
                parts
                    .into_iter()
                    .map(|(t, _, n)| format!("{t} = {}", if *op == BinOp::Or { u64::MAX >> (64 - n) } else { 0 }))
                    .collect(),
            );
        }
        let members = !crate::switches::on("KIRE_VECTOR_MEMBERS_OFF");
        let from = match v {
            Expr::Load(b, bw, _) if *bw == w && members => Some((**b).clone()),
            Expr::Loc(Loc::Stack(o, sw)) if *sw == w && members => Some(Expr::StackAddr(*o)),
            _ => None,
        };
        let c = match v {
            Expr::Const(c, _) if w < 16 || (*c == 0 && members) => *c,
            Expr::FConst(x, _) if w == 16 && members && *x == 0.0 && x.is_sign_positive() => 0,
            _ if from.is_some() => 0,
            _ => return None,
        };
        if !matches!(w, 2 | 4 | 8 | 16) || (from.is_some() && w < 8) {
            return None;
        }
        // (C that is run beside the binary's: what is on the stack stays the
        // bytes it is, however the slots around it are declared.)
        if self.ctx.compilable.get()
            && (w == 16 || from.is_some())
            && std::iter::once(a).chain(&from).any(|e| matches!(e, Expr::StackAddr(_)))
        {
            return None;
        }
        // (A float member too: a copy and zero are its bits.)
        if self.scalar_member(a, w, members).is_some() || from.as_ref().is_some_and(|b| w < 16 && self.scalar_member(b, w, members).is_some()) {
            return None;
        }
        let last = |p: &typing::Path| {
            p.segs.iter().rev().find_map(|s| match s {
                typing::Seg::Field(n) => Some(n.clone()),
                typing::Seg::Index(_) => None,
            })
        };
        if let Some(b) = &from
            && let (Some(x), Some(y)) =
                (typing::whole_access(self, a, w.into()), typing::whole_access(self, b, w.into()))
            && typing::same_record(&x.ty, &y.ty)
        {
            return Some(vec![format!("{} = {}", self.path(&x), self.path(&y))]);
        }
        let full = self.f.full;
        let at = |a: &Expr, k: u8| match a {
            Expr::StackAddr(o) => Expr::StackAddr(o + k as i64),
            Expr::Global(g) => Expr::Global(g + k as u64),
            a => crate::decompile::simplify::simplify(Expr::bin(
                BinOp::Add,
                a.clone(),
                Expr::Const(k as u64, full),
                full,
            )),
        };
        let bytes = |k: u8, n: u8| if k < 8 { mask(c >> (8 * u32::from(k)), n) } else { 0 };
        // Copied within one object, `rep[1..3] = rep[0..2]`: from the far end
        // where it goes up, so none is read after it is written (a
        // history of offsets; change 988: each had been a copy of the first). Not
        // known where from: only what can't overlap.
        let (up, apart) = match &from {
            Some(b) => {
                let (x, y) = (crate::decompile::base_and_offset(a), crate::decompile::base_and_offset(b));
                (x.0 == y.0 && x.1 > y.1, x.0 == y.0)
            }
            None => (false, true),
        };
        // The parts: where, how many bytes.
        let mut parts: Vec<(u8, u8)> = Vec::new();
        let mut once: Vec<String> = Vec::new();
        // (An array's elements stay together: sixteen `a[i] = 0;` for one
        // `memset` say no more.)
        if w == 16
            && from.is_none()
            && [8, 4].iter().any(|&k| {
                self.scalar_member(a, k, members)
                    .is_some_and(|p| matches!(p.segs.last(), Some(typing::Seg::Index(_))))
            })
        {
            return None;
        }
        let mut todo = vec![(0u8, w)];
        while let Some((k, n)) = todo.pop() {
            let to = at(a, k);
            if let Some(p) = self.scalar_member(&to, n, members) {
                // (Copied: the same member of the same kind of struct, so
                // the two are one or don't overlap.)
                if let Some(b) = &from {
                    let name = last(&p)?;
                    let y = at(b, k);
                    if last(&self.scalar_member(&y, n, members)?)? != name {
                        return None;
                    }
                    // (An array's elements are one name: of the same array
                    // for all that is known, moved along in it.)
                    // (Two elements' members too, `{a, b}, {a, b}`: a name
                    // twice.)
                    if !apart && (matches!(p.segs.last(), Some(typing::Seg::Index(_))) || once.contains(&name)) {
                        return None;
                    }
                    once.push(name);
                }
                parts.push((k, n));
                continue;
            }
            // (Bytes between members: nothing to say, but in C that is
            // run beside the binary's code.)
            if members
                && !self.ctx.compilable.get()
                && k > 0
                && bytes(k, n) == 0
                && (0..n).all(|j| typing::between_members(self, &at(a, k + j)))
            {
                continue;
            }
            if n == 1 {
                return None;
            }
            todo.push((k + n / 2, n / 2));
            todo.push((k, n / 2));
        }
        // Not byte by byte (eight `name[i] = 0;`).
        let most = if w == 16 || from.is_some() { 4 } else { w as usize / 2 };
        if parts.is_empty() || parts.len() > most || (parts.len() < 2 && w < 16 && from.is_none()) {
            return None;
        }
        if up {
            parts.reverse();
        }
        // (A copy, by the members themselves: `store` may write a slot as a
        // variable of its own, beside the struct the rest of the code
        // reads.)
        let copied: Option<Vec<String>> = match &from {
            Some(b) => Some(
                parts
                    .iter()
                    .map(|&(k, n)| {
                        let (x, y) = (at(a, k), at(b, k));
                        let (x, y) = (self.scalar_member(&x, n, members)?, self.scalar_member(&y, n, members)?);
                        (x.ty.is_float() == y.ty.is_float()).then(|| format!("{} = {}", self.path(&x), self.path(&y)))
                    })
                    .collect::<Option<Vec<String>>>()?,
            ),
            None => None,
        };
        // (An address read from memory a store before it may have changed,
        // `n->next->a = 0; n->next->b = 0` where `n->next` is `n`: only
        // one read from a member of another name.)
        if parts.len() > 1 {
            let put: Vec<String> = parts
                .iter()
                .filter_map(|&(k, n)| last(&self.scalar_member(&at(a, k), n, members)?))
                .collect();
            let mut safe = true;
            for e in std::iter::once(a).chain(&from) {
                e.walk(&mut |x| match x {
                    Expr::Load(p, n, _) => {
                        safe &= self.scalar_member(p, *n, members).and_then(|p| last(&p)).is_some_and(|m| !put.contains(&m));
                    }
                    // (A pointer in the stack area stored to.)
                    Expr::Loc(Loc::Stack(o, n)) => {
                        if let Expr::StackAddr(to) = a {
                            safe &= o + i64::from(*n) <= *to || to + i64::from(w) <= *o;
                        }
                    }
                    Expr::Call(..) => safe = false,
                    _ => {}
                });
            }
            if !safe {
                return None;
            }
        }
        if copied.is_some() {
            return copied;
        }
        Some(parts.into_iter().map(|(k, n)| self.store(&at(a, k), &Expr::Const(bytes(k, n), n), n)).collect())
    }

    /// A stack slot that holds floating point.
    fn is_float_slot(&self, e: &Expr) -> bool {
        matches!(e, Expr::Loc(Loc::Stack(o, _)) if self.f.float_slots.contains(o))
    }

    /// C that compiles: a struct of one register another function gives
    /// (`call`), which this one returns as the number or pointer in it,
    /// `return number(Out{p}, v).p;`: its bits. Change 1104,
    /// `KIRE_LIBRARY_STRUCT_TAIL_BARE`.
    fn struct_member_given(&self, callee: &Callee, call: &str) -> Option<String> {
        use crate::decompile::proto::TKind;
        let own = &self.f.proto.as_ref()?.ret;
        if !self.ctx.compilable.get()
            || !matches!(own.kind, TKind::Int | TKind::Uint | TKind::Pointer)
            || crate::switches::on("KIRE_LIBRARY_STRUCT_TAIL_BARE")
        {
            return None;
        }
        let q = self.ctx.callee_proto(callee)?;
        let t = &q.ret;
        let one = t.kind == TKind::Aggregate
            && matches!(t.size, 1 | 2 | 4 | 8)
            && !q.ret_memory
            && !q.ret_parts.iter().any(|x| x.is_float())
            && !t.text.contains(['[', '{']);
        one.then(|| {
            let bits = int_type(t.size as u8, false);
            format!("((union {{ {}; {bits} i_; }}){{ {call} }}).i_", t.declare("s_").trim_end())
        })
    }

    /// C that compiles: a small struct the function returns in a
    /// register (Win64's `D3D12_CPU_DESCRIPTOR_HANDLE`, eight bytes in
    /// rax), the value a variable of another type: its bytes, `return
    /// *(T*)&rax` (change 633, `KIRE_STRUCT_TO_REG_BITS_OFF`).
    fn struct_ret_bits(&self, e: &Expr) -> Option<String> {
        if !self.ctx.compilable.get() || crate::switches::on("KIRE_STRUCT_TO_REG_BITS_OFF") {
            return None;
        }
        if let Expr::Call(c, _) = e
            && let Some(t) = self.struct_member_given(c, &self.expr(e, 0))
        {
            return Some(format!("return {t};"));
        }
        let p = self.f.proto.as_ref()?;
        let t = &p.ret;
        if t.kind != crate::decompile::proto::TKind::Aggregate || !matches!(t.size, 1 | 2 | 4 | 8) || !p.ret_parts.is_empty() {
            return None;
        }
        let lvalue = matches!(e, Expr::Loc(Loc::Reg(_) | Loc::Web(..) | Loc::Stack(..)) | Expr::Param(..) | Expr::Load(..));
        let et = self.c_type(e);
        if et.as_ref().is_some_and(|x| x.kind == crate::decompile::proto::TKind::Aggregate) {
            return None;
        }
        let same = e.width() as u32 == t.size || et.as_ref().is_some_and(|x| x.size == t.size);
        // (Wider: its low bytes. Change 1003.)
        if !same && ((e.width() as u32) < t.size || crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")) {
            return None;
        }
        // (Anything else through a compound literal of its width.)
        Some(if lvalue && same {
            format!("return *({}*)&{};", t.text, self.expr(e, 16))
        } else {
            format!("return *({}*)&({}){{ {} }};", t.text, int_type(t.size as u8, false), self.expr(e, 2))
        })
    }

    /// 32-bit x86, C that compiles: a stack slot, or a struct's member in
    /// one, that C has as a `float` or a `double` of its width, as the
    /// number it holds.
    pub(super) fn held_float(&self, e: &Expr) -> Option<Expr> {
        let (o, w) = match e {
            Expr::Loc(Loc::Stack(o, w @ (4 | 8))) => (o, w),
            Expr::Load(a, w @ (4 | 8), false) if let Expr::StackAddr(o) = &**a => (o, w),
            _ => return None,
        };
        if self.f.conv != crate::decompile::Conv::Cdecl32
            || !self.ctx.compilable.get()
            || !crate::decompile::proto::Proto::small_structs32()
        {
            return None;
        }
        let fl = self.f.float_slots.contains(o);
        let float = match crate::decompile::typing::stack_access(self, *o, *w, fl)
            .filter(|p| !p.segs.is_empty())
            .map(|p| p.ty)
            .or_else(|| self.c_type(e))
        {
            Some(t) => t.kind == crate::decompile::proto::TKind::Float && t.size == u32::from(*w),
            // (A slot nothing types, which is declared a float then.)
            None => {
                fl && crate::decompile::typing::Types::stack_var(self, *o).is_none()
                    && self.slot_widths.get(o).is_some_and(|v| v.iter().all(|x| x == w))
            }
        };
        float.then(|| match e {
            Expr::Load(a, w, _) => Expr::Load(a.clone(), *w, true),
            e => Expr::Bits(Box::new(e.clone()), *w, true),
        })
    }

    pub(super) fn store(&self, a: &Expr, v: &Expr, w: u8) -> String {
        if w == 16
            && let Expr::StackAddr(o) = a
            && let Some(t) = self.long_into_slot(*o, v)
        {
            return t;
        }
        // (A struct's floating point register stored: as one, not its bits
        // as a number, which a `double` slot converts. Change 1003.)
        if let Expr::Bits(x, vw, false) = v
            && *vw == w
            && self.is_float_slot(x)
            && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")
        {
            return self.store(a, &Expr::Bits(x.clone(), w, true), w);
        }
        // (32-bit x86: a `double` slot copied on, `fld [esp+0x2c]; fstp
        // [eax+8]`: the number it holds. Change 1007.)
        if v.width() == w
            && let Some(v) = self.held_float(v)
        {
            return self.store(a, &v, w);
        }
        // (To or from a union: the member of the other side's type.)
        let of = (w == self.f.full).then(|| match v {
            Expr::Load(..) => crate::decompile::typing::access(self, a, w, false).map(|p| p.ty),
            v => self.c_type(v),
        });
        let _hint = self.hinted(of.flatten());
        // (Written through a struct of one pointer: through its bits, as
        // a read is. Change 925, `KIRE_STRUCT_ADDRESS_BITS_OFF`.)
        if matches!(a, Expr::Param(..) | Expr::Loc(_))
            && let Some(Expr::Load(b, ..)) = self.struct_results_as_bits(&Expr::Load(Box::new(a.clone()), w, false))
        {
            return self.store(&b, v, w);
        }
        // A bit field set or cleared: `conn->bits.close = 1`.
        if let Expr::Bin(op @ (BinOp::Or | BinOp::And), x, m, _) = v
            && let (Expr::Load(b, bw, false), Expr::Const(m, _)) = (&**x, &**m)
            && **b == *a
            && *bw == w
            && w <= 8
        {
            let all = u64::MAX >> (64 - 8 * u32::from(w));
            let bits = if *op == BinOp::Or { *m & all } else { !*m & all };
            let (at, n) = (bits.trailing_zeros(), bits.count_ones());
            if bits != 0
                && n <= 32
                && bits >> at == u64::MAX >> (64 - n)
                && let Some(t) = self.bit_member(a, at, n, w)
            {
                let new = if *op == BinOp::Or { (1u64 << n) - 1 } else { 0 };
                return format!("{t} = {new}");
            }
        }
        // Flags set or cleared in one byte of a wider member (`and byte
        // [rdi+13], 0xbf`): in the member, `c->flags &= ~0x400000000000`.
        // Change 1041, `KIRE_FLAG_BYTES_KEPT`.
        if let Expr::Bin(op @ (BinOp::Or | BinOp::And | BinOp::Xor), x, m, _) = v
            && let (Expr::Load(b, bw, false), Expr::Const(m, _)) = (&**x, &**m)
            && **b == *a
            && *bw == w
            && let Some((t, shift, mw)) = self.wider_member(a, w)
        {
            let all = (1u64 << (8 * u32::from(w))) - 1;
            let bits = (if *op == BinOp::And { !*m & all } else { *m & all }) << shift;
            let wide = if mw == 8 && (1 << 31..1 << 32).contains(&bits) { "(uint64_t)" } else { "" };
            return match op {
                BinOp::And => format!("{t} &= ~{wide}{}", super::constant(bits, 8)),
                BinOp::Or => format!("{t} |= {}", super::constant(bits, 8)),
                _ => format!("{t} ^= {}", super::constant(bits, 8)),
            };
        }
        if let Some(t) = self.bits_put(a, w, v) {
            return t;
        }
        // (A float the value is: one the IR says, or a call of a function
        // that returns one, `fstp qword [ebp-0x10]` of `sin`'s result
        // after the call in stripped x86 SDL3's
        // `_SDLgfx_rotozoomSurfaceSizeTrig`, which had been stored as
        // `*(int64_t*)&var_24[16] = sub_100d6e60(...)`, converting it.
        // Change 665, `KIRE_CALL_FLOAT_STORE_OFF`.)
        let vf = v.is_float()
            // (A `double` parameter stored as it came, x87's `fldl [esp+8];
            // fstpl [eax]`: Lua's `lua_pushnumber(L, n)` to a union was
            // `io->value_.i = n;`, converted to an integer. Change 1053,
            // `KIRE_FLOAT_PARAM_STORED_AS_INT`.)
            || matches!(v, Expr::Param(i, _) if self.param_is_float(*i))
                && matches!(w, 4 | 8)
                && !crate::switches::on("KIRE_FLOAT_PARAM_STORED_AS_INT")
            || (!crate::switches::on("KIRE_CALL_FLOAT_STORE_OFF")
                && matches!(w, 4 | 8)
                && match v {
                    Expr::Call(c, _) => match &**c {
                        Callee::Addr(t) => crate::decompile::returns_float(self.ctx, *t) == Some(true),
                        c => self.ctx.callee_proto(c).is_some_and(|p| !p.ret.is_void() && p.ret.is_float()),
                    },
                    _ => false,
                });
        // (A float stored into a slot declared a pointer or an integer as
        // wide, MSVC x86 reusing a dead parameter's slot: into its bytes,
        // `*(float*)&window = ...`. Change 651, `KIRE_SLOT_FLOAT_BYTES_OFF`.)
        if let Expr::StackAddr(o) = a
            && let Some(t) = self.number_bits_slot(*o, v, w)
        {
            return t;
        }
        if let Expr::StackAddr(_) = a
            && vf
            && let Some(d) = self.float_bits_slot(&Expr::Load(Box::new(a.clone()), w, true), w)
        {
            let v = self.vector_operand(v, w).unwrap_or_else(|| self.expr(v, 2));
            return format!("{d} = {v}");
        }
        // A struct stored whole where something else is declared (an
        // `__m128` stack variable given a Win64 `SDL_GUID` parameter):
        // its bytes, as `assign` does (change 633,
        // `KIRE_STRUCT_TO_REG_BITS_OFF`).
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_STRUCT_TO_REG_BITS_OFF")
            // (Or a register's variable holding the struct, `var_164.f4 =
            // c2_2` of an `SDL_Color` in x86 SDL3's `_SDL_SW_BlitTriangle`.
            // Change 669.)
            && matches!(v, Expr::Param(..) | Expr::Loc(Loc::Stack(..) | Loc::Reg(_) | Loc::Web(..)) | Expr::Load(..))
            && matches!(w, 1 | 2 | 4 | 8 | 16)
            && let Some(t) = self.c_type(v)
            && t.kind == crate::decompile::proto::TKind::Aggregate
            && t.size == u32::from(w)
        {
            let dest = Expr::Load(Box::new(a.clone()), w, false);
            if self.c_type(&dest).is_none_or(|x| x.kind != crate::decompile::proto::TKind::Aggregate) {
                return format!("{} = *({}*)&{}", self.expr(&dest, 0), int_type(w, true), self.expr(v, 16));
            }
        }
        // (An integer worked out in a floating-point register, MIPS's
        // `trunc.w.d $f0, $f0; swc1 $f0, 28($a1)`, stored where a pointer is
        // declared: the number, which C doesn't make of a `double` by
        // itself. Stripped SQLite's `resolveExprStep`. Change 1046.)
        if self.ctx.compilable.get()
            && w == 4
            && self.f.full == 4
            && !v.is_float()
            && let Expr::Loc(l @ (Loc::Reg(r) | Loc::Web(r, _))) = v
            && self.vector(*r)
            && self.vector_width(*r, if let Loc::Web(_, n) = l { *n } else { 0 }) == 8
        {
            let dest = Expr::Load(Box::new(a.clone()), w, false);
            if self.c_type(&dest).is_some_and(|x| x.kind == crate::decompile::proto::TKind::Pointer) {
                return format!("{} = (int32_t){}", self.expr(&dest, 0), self.expr(v, 15));
            }
        }
        // (A pointer stored where a float as wide is declared (a struct's
        // member, `var_3c.f4 = stream` in x86 SDL3): into its bytes.
        // Change 675, `KIRE_FLOAT_INTO_POINTER_OFF`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_FLOAT_INTO_POINTER_OFF")
            && matches!(w, 4 | 8)
            && let Some(vt) = self.c_type(v)
            && vt.kind == crate::decompile::proto::TKind::Pointer
            && vt.size == u32::from(w)
            && !vt.text.contains('(')
            && !vt.text.contains('[')
        {
            let dest = Expr::Load(Box::new(a.clone()), w, false);
            if self
                .c_type(&dest)
                .is_some_and(|x| x.kind == crate::decompile::proto::TKind::Float && x.size == u32::from(w))
            {
                return format!("*({}*)&{} = {}", vt.text.trim(), self.expr(&dest, 15), self.expr(v, 2));
            }
        }
        // The readable view: a floating-point variable's bits stored as
        // an integer as wide: stored as its kind, the same bytes
        // (`*(double*)&a4->f_10 = xmm2`). Change 537,
        // `KIRE_READABLE_BITS_LOAD_OFF`.
        if !self.ctx.compilable.get()
            && !crate::switches::on("KIRE_READABLE_BITS_LOAD_OFF")
            && let Expr::Bits(x, bw, false) = v
            && *bw == w
            && matches!(w, 4 | 8)
            && let Expr::Loc(l @ (Loc::Reg(r) | Loc::Web(r, _))) = &**x
            && self.vector(*r)
            && {
                let n = match l {
                    Loc::Web(_, n) => *n,
                    _ => 0,
                };
                self.vector_width(*r, n) == w
            }
        {
            return format!(
                "{} = {}",
                self.expr(&Expr::Load(Box::new(a.clone()), w, true), 0),
                self.expr(x, 2)
            );
        }
        // C's errno (`errno = 0`), with its constants by name.
        if w == 4
            && !self.ctx.compilable.get()
            && self
                .value_source(&Expr::Load(Box::new(a.clone()), 4, false), 0)
                .as_deref()
                == Some("errno")
        {
            let t = match v {
                Expr::Const(c, cw) => {
                    crate::decompile::consts::symbolic_ret("errno", *c, *cw, self.ctx.platform)
                        .filter(|_| *c != 0)
                }
                _ => None,
            };
            return format!("errno = {}", t.unwrap_or_else(|| self.expr(v, 2)));
        }
        // C that compiles: a vector variable stored as the scalar it holds.
        if matches!(w, 4 | 8)
            && let Some(t) =
                self.vec_scalar(v, w, vf || matches!(v, Expr::Bits(_, _, true)))
        {
            let fl = vf || matches!(v, Expr::Bits(_, _, true));
            return format!(
                "{} = {t}",
                self.expr(&Expr::Load(Box::new(a.clone()), w, fl), 0)
            );
        }
        // (A call's `double` spilled with the register, `var_38 =
        // __vec_f64(strtod(s, &end))`. Change 1006.)
        if w == 16
            && let Expr::StackAddr(o) = a
            && let Expr::Call(c, _) = v
            && let Some(f) = self.scalar_result_into_vector(&Loc::Stack(*o, 16), c)
        {
            return format!("{} = {f}({})", self.expr(&Expr::Load(Box::new(a.clone()), 16, false), 0), self.expr(v, 0));
        }
        // C that compiles: sixteen bytes stored from a vector register
        // variable that holds a scalar (`*(__m128*)a6 = d12`, the register's
        // other uses 8 bytes wide): the scalar as a vector, its upper lane
        // zero (change 468, `KIRE_VECTOR_STORE_SCALAR_OFF`).
        if w == 16
            && self.ctx.compilable.get()
            && !crate::switches::on("KIRE_VECTOR_STORE_SCALAR_OFF")
            && let Expr::Loc(l @ (Loc::Reg(r) | Loc::Web(r, _))) = match v {
                Expr::Bits(x, 16, _) => &**x,
                v => v,
            }
            && self.vector(*r)
        {
            let n = match l {
                Loc::Web(_, n) => *n,
                _ => 0,
            };
            let vw = self.vector_width(*r, n);
            if matches!(vw, 4 | 8) {
                let fl = self
                    .c_type(&Expr::Loc(*l))
                    .is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float);
                let f = match (vw, fl) {
                    (8, true) => "__vec_f64",
                    (4, true) => "__vec_f32",
                    (8, false) => "__vec_i64",
                    _ => "__vec_i32",
                };
                return format!(
                    "{} = {f}({})",
                    self.expr(&Expr::Load(Box::new(a.clone()), w, false), 0),
                    self.lvalue(l).0
                );
            }
        }
        if let Some(s) = self.float_store(a, v, w) {
            return s;
        }
        // An integer's bits stored where a float is, or through a float
        // register (AArch64's `rev64 v0.8b, v0.8b; str d0, [x19, #56]`,
        // Redis's `sha256_final`): into its bytes, not converted. Change
        // 1040, `KIRE_NUMBER_INTO_FLOAT`.
        if matches!(w, 4 | 8) && !self.rust_mode() && !crate::switches::on("KIRE_NUMBER_INTO_FLOAT") {
            if let Expr::Bits(x, bw, true) = v
                && *bw == w
                && x.width() == w
                && !x.is_float()
                && self.integer_valued(x)
            {
                return self.store(a, x, w);
            }
            if self.ctx.compilable.get() && !vf && self.integer_valued(v) {
                let dest = Expr::Load(Box::new(a.clone()), w, false);
                let of_global = match a {
                    Expr::Global(g) => self.env.global_at(*g).filter(|(s, ..)| s == g).map(|x| x.2.clone()),
                    _ => None,
                };
                if self
                    .c_type(&dest)
                    .or(of_global)
                    .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Float && t.size == u32::from(w))
                {
                    return format!("*({}*)&{} = {}", int_type(w, true), self.expr(&dest, 15), self.expr(v, 2));
                }
            }
        }
        // Bits copied through a float register that aren't a plausible
        // float (data moves through those registers too), stored where no
        // type says a float is: the bits.
        if let Expr::FConst(x, fw) = v
            && *fw == w
            && *x != 0.0
            && crate::decompile::ir::plain_float(
                if w == 4 {
                    (*x as f32).to_bits() as u64
                } else {
                    x.to_bits()
                },
                w,
            )
            .is_none()
            && !match a {
                Expr::StackAddr(o) => crate::decompile::typing::stack_access(self, *o, w, true),
                a => crate::decompile::typing::access(self, a, w, true),
            }
            .is_some_and(|p| p.ty.is_float())
        {
            let bits = if w == 4 {
                (*x as f32).to_bits() as u64
            } else {
                x.to_bits()
            };
            return self.store(a, &Expr::Const(bits, w), w);
        }
        // 64 bits that hold a plain double, stored where no type says
        // what is there: the double (compilers copy float constants with
        // integer moves).
        if let Expr::Const(c, 8) = v
            && w == 8
            && let Some(x) = crate::decompile::ir::plain_double(*c)
            && match a {
                Expr::StackAddr(o) => crate::decompile::typing::stack_access(self, *o, w, false),
                a => crate::decompile::typing::access(self, a, w, false),
            }
            .is_none()
        {
            return self.store(a, &Expr::FConst(x, 8), w);
        }
        let target = match a {
            Expr::StackAddr(o) if w == 16 && self.vector_companions().contains(o) => {
                format!("{}_v", self.slot_name(*o))
            }
            Expr::StackAddr(o) if let Some(t) = self.in_stack_var(*o, w, vf) => t,
            Expr::StackAddr(o) => {
                let name = self.slot_name(*o);
                if w == self.main_width(*o) {
                    name
                } else if self.rust_mode() {
                    format!("*(&mut {name} as *mut {})", super::rust_type(&type_of(w, vf)))
                } else {
                    format!("*({}*)&{name}", type_of(w, vf))
                }
            }
            // In a global variable of a struct or array type: the member.
            Expr::Global(g)
                if let Some(p) =
                    crate::decompile::typing::global_access(self, *g, w, vf)
                        .filter(|p| !p.segs.is_empty()) =>
            {
                if let crate::decompile::typing::Base::Global(s, n) = &p.base {
                    self.note_data(n, *s);
                }
                self.path(&p)
            }
            Expr::Global(g) if let Some(n) = self.unnamed_global(*g) => n,
            Expr::Global(g)
                if let Some(n) = (self.ctx.name_at)(*g) && (self.ctx.string_at)(*g).is_none() =>
            {
                self.note_data(&n, *g);
                // (Or an array the debug information declares, written
                // whole: C assigns no array, `static DWORD dwRet[2]` cleared
                // 8 bytes at once in x64 SDL3's `IME_GetId`, `dwRet = 0`.
                // Change 669.)
                let array = self.ctx.compilable.get()
                    && self.env.global_at(*g).is_some_and(|(start, _, t)| start == *g && t.text.contains('['));
                // (A struct global written whole from a vector register,
                // x64 SDL3's `immcallbacks = xmm0` of an
                // `SDL_IMMDevice_callbacks`: through its address. Change
                // 677, `KIRE_STRUCT_GLOBAL_FROM_VECTOR_OFF`.)
                // (Or of eight bytes or fewer, a number: `singleton =
                // &vtable`, a class kept in `char storage[8]`. LevelDB's
                // `BytewiseComparator`. Change 1042,
                // `KIRE_STRUCT_GLOBAL_FROM_NUMBER`.)
                let array = array
                    || (self.ctx.compilable.get()
                        && matches!(w, 1 | 2 | 4 | 8)
                        && !crate::switches::on("KIRE_STRUCT_GLOBAL_FROM_NUMBER")
                        && self.env.global_at(*g).is_some_and(|(start, _, t)| {
                            start == *g
                                && t.kind == crate::decompile::proto::TKind::Aggregate
                                && (self.c_type(v).is_none_or(|vt| vt.kind != crate::decompile::proto::TKind::Aggregate)
                                    // (Another such global, its bytes. Change 1050.)
                                    || matches!(v, Expr::Load(a, _, _) if matches!(**a, Expr::Global(_)))
                                        && !crate::switches::on("KIRE_SMALL_STRUCT_GLOBAL_WHOLE"))
                        }))
                    || (self.ctx.compilable.get()
                        && w == 16
                        && !crate::switches::on("KIRE_STRUCT_GLOBAL_FROM_VECTOR_OFF")
                        && self.env.global_at(*g).is_some_and(|(start, _, t)| {
                            start == *g
                                && t.kind == crate::decompile::proto::TKind::Aggregate
                                && self.c_type(v).is_none_or(|vt| vt.text != t.text)
                        }));
                if ((self.ctx.data_size)(*g).is_some_and(|s| s != w as u64) || array)
                    && !(self.ctx.is_code)(*g)
                {
                    if self.rust_mode() {
                        format!("*(&mut {n} as *mut {})", super::rust_type(&type_of(w, vf)))
                    } else {
                        format!("*({}*)&{n}", type_of(w, vf))
                    }
                } else {
                    n
                }
            }
            a => {
                // (A double moved as its bits, through an integer register,
                // from a variable typed double, to where no type says: as
                // a double; `*(int64_t*)p = d` would convert it.)
                let fl = vf
                    || (matches!(w, 4 | 8)
                        && match v {
                            Expr::Load(x, lw, false) if *lw == w => match **x {
                                Expr::StackAddr(o) => {
                                    crate::decompile::typing::Types::stack_var(self, o).is_some_and(
                                        |(s, t)| s == o && t.is_float() && t.size == w as u32,
                                    ) || (self.main_width(o) == w
                                        && (self.f.float_slots.contains(&o)
                                            || self
                                                .inferred
                                                .borrow()
                                                .get(&crate::decompile::typing::Var::Stack(o))
                                                .is_some_and(|t| {
                                                    t.is_float() && t.size == w as u32
                                                })))
                                }
                                _ => false,
                            },
                            _ => false,
                        });
                self.go_field_expr(a, w)
                    .or_else(|| self.biased_index(a, w, vf))
                    .or_else(|| self.access_text(a, w, vf))
                    .or_else(|| self.index(a, w, vf))
                    .or_else(|| self.struct_step_bytes(a, w, fl))
                    .unwrap_or_else(|| self.deref_cast(&type_of(w, fl), a, true))
            }
        };
        let target = Self::as_place(target);
        // Sixteen zero bytes.
        if w == 16
            && (matches!(v, Expr::Const(0, _)) || matches!(v, Expr::FConst(x, _) if *x == 0.0))
        {
            if self.rust_mode() {
                return format!("{target} = __m128::zeroed()");
            }
            return format!("{target} = (__m128){{0}}");
        }
        // A float or double variable stored as a whole vector (C that
        // compiles only).
        if w == 16
            && self.ctx.compilable.get()
            && let Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) = v
            && let Some(r) = l.reg_base()
            && self.vector(r)
        {
            let n = match l {
                Loc::Web(_, n) => *n,
                _ => 0,
            };
            match self.vector_width(r, n) {
                4 => return format!("{target} = __vec_f32({})", self.lvalue(l).0),
                8 => return format!("{target} = __vec_f64({})", self.lvalue(l).0),
                _ => {}
            }
        }
        if w == 16
            && let Expr::StackAddr(o) = a
            && let Some(t) = self.scalar_into_vector_slot(*o, v)
        {
            return format!("{target} = {t}");
        }
        // A scalar stored as 16 bytes (C that compiles only).
        // (Through its widening to 16 bytes too, `Bits(load, 16)`: `ldr d0,
        // [x0, #52]; str q0, [sp, #16]` into a slot whose address is
        // taken, FreeBSD AArch64 SQLite's `windowCodeOp`, "assigning to
        // '__m128' from 'double'". Item 7, `KIRE_SCALAR_SPILL_OFF`.)
        let widened = match v {
            Expr::Bits(x, 16, _)
                if self.ctx.compilable.get()
                    && x.width() < 16
                    && !matches!(**x, Expr::Call(..) | Expr::Loc(_))
                    && !crate::switches::on("KIRE_SCALAR_SPILL_OFF") =>
            {
                Some(&**x)
            }
            _ => None,
        };
        if let Some(v) = widened.or(Some(v))
            && w == 16
            && self.ctx.compilable.get()
            && v.width() < 16
            && !matches!(v, Expr::Call(..) | Expr::Loc(_))
        {
            // (A `float` parameter's too: kept across a call, Dear ImGui's
            // `ImDrawList::AddLineH`, its `max_x` came back a number
            // converted. Change 1050, `KIRE_FLOAT_PARAM_SPILL_AS_INT`.)
            let vf = vf
                || matches!(v, Expr::Param(i, _) if self.param_is_float(*i))
                    && !crate::switches::on("KIRE_FLOAT_PARAM_SPILL_AS_INT");
            let f = match (v.width(), vf) {
                (8, true) => "__vec_f64",
                (4, true) => "__vec_f32",
                (8, false) => "__vec_i64",
                _ => "__vec_i32",
            };
            return format!("{target} = {f}({})", self.expr(v, 0));
        }
        // The low part of a vector register.
        if w < 16
            && let Some(t) = self.vector_low(v, w)
        {
            return format!("{target} = {t}");
        }
        let me = Expr::Load(Box::new(a.clone()), w, vf);
        // (C that compiles: a struct of 1, 2, 4 or 8 bytes returned in a
        // register stored into a number, `nr->cong_recovery_start_time.t =
        // (*nr->now_cb)(nr->now_cb_arg)`, an `OSSL_TIME`: its bits, through
        // a union made of it, as change 643 has it for a variable. Change
        // 732, `KIRE_STRUCT_RESULT_STORE_OFF`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_STRUCT_RESULT_STORE_OFF")
            && let Expr::Call(callee, _) = v
            && let Some(p) = self.ctx.callee_proto(callee).or_else(|| self.fn_ptr_proto(callee))
            && p.ret.kind == crate::decompile::proto::TKind::Aggregate
            && matches!(p.ret.size, 1 | 2 | 4 | 8)
            && p.ret.size == u32::from(w)
            && p.ret_parts.is_empty()
            && !p.ret.text.contains('[')
            && crate::decompile::typing::expr_type(self, &me)
                .is_none_or(|t| t.kind != crate::decompile::proto::TKind::Aggregate)
        {
            return format!(
                "{target} = ((union {{ {}; {} i_; }}){{ {} }}).i_",
                p.ret.declare("s_").trim_end(),
                int_type(w, false),
                self.expr(v, 0)
            );
        }
        // A declared enum's member set: by its enumerator.
        if let Expr::Const(c, _) = v
            && let Some(t) = self.enumerator(&me, *c, w)
        {
            return format!("{target} = {t}");
        }
        // An integer cut to the width it is stored at, where an integer of
        // that width is: without the cast, which the store makes anyway
        // (`*(int8_t*)(esi + 80) = a2`, not `= (int8_t)a2`; change 517,
        // the C the same: gcc, clang and cl cut a signed value modulo too).
        // `KIRE_STORE_CAST_KEEP`.
        if let Expr::Trunc(x, tw) | Expr::Bits(x, tw, false) = v
            && *tw == w
            && matches!(w, 1 | 2 | 4)
            && !x.is_float()
            && !crate::switches::on("KIRE_STORE_CAST_KEEP")
            && match self.c_type(x) {
                Some(t) => matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint),
                // (A register's variable with no type: declared an integer
                // as wide as the register, but a vector register's.)
                None => matches!(&**x, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if !self.vector(*r)),
            }
            && crate::decompile::typing::expr_type(self, &me).is_none_or(|t| {
                // (Not a `bool`: storing makes any other value 1 there.)
                matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
                    && !t.text.contains("bool")
                    && !t.text.contains("_Bool")
            })
            && (target.starts_with("*(int") || target.starts_with("*(uint") || crate::decompile::typing::expr_type(self, &me).is_some())
            && let Some(rest) = self.cast_only(v, x, w)
        {
            return format!("{target} = {rest}");
        }
        self.compound(&target, &me, v)
    }

    /// A vector intrinsic's result (or a vector register's variable) used
    /// as a `w`-byte float: its low lane (`__lo_f32(_mm_cvtepi32_ps(x))`).
    pub(super) fn low_lane(&self, e: &Expr, w: u8) -> Option<String> {
        let f = if w == 8 { "__lo_f64" } else { "__lo_f32" };
        let e = match e {
            Expr::Bits(x, _, true) | Expr::Trunc(x, _) => &**x,
            e => e,
        };
        if self.vector_slot(e) {
            return Some(format!("{f}({})", self.expr(e, 0)));
        }
        match e {
            // (The sign idioms print as the scalar already, `-x` and
            // `__builtin_fabs(x)`: not wrapped again, `__lo_f64(
            // __builtin_fabs(...))`, libpng's 31 functions that didn't
            // compile. Change 625.)
            Expr::Call(..) if super::sign_idiom(self.ctx, e).is_some() && !crate::switches::on("KIRE_SELECT_LANE_OFF") => {
                Some(self.expr(e, 0))
            }
            // (An AArch64 intrinsic giving a number, `vgetq_lane_u32(v18,
            // 1)` used as a float: its bits, as `vec_scalar` has them since
            // 653; `__lo_f32` takes a vector. Change 667.)
            Expr::Call(c, _)
                if matches!(&**c, Callee::Named(n) if crate::decompile::neon::returns_scalar(n))
                    && !crate::switches::on("KIRE_NEON_SCALAR_LOW_OFF") =>
            {
                let t = if w == 8 { "double" } else { "float" };
                Some(format!("__bits_{t}({})", self.expr(e, 0)))
            }
            Expr::Call(c, _)
                if matches!(&**c, Callee::Named(n) if (n.starts_with("_mm_") && !crate::decompile::neon::sse_scalar(n))
                    || crate::decompile::neon::helper(n).is_some()) =>
            {
                Some(format!("{f}({})", self.expr(e, 0)))
            }
            Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => {
                let r = l.reg_base()?;
                let n = match l {
                    Loc::Web(_, n) => *n,
                    _ => 0,
                };
                (self.vector(r) && self.vector_width(r, n) == 16)
                    .then(|| format!("{f}({})", self.lvalue(l).0))
            }
            _ => None,
        }
    }

    /// An AArch64 `long double` put in a slot of sixteen bytes whose parts
    /// are used too: into the union's whole (`overlay_slots`).
    fn long_into_slot(&self, o: i64, e: &Expr) -> Option<String> {
        let e = match e {
            Expr::Bits(x, 16, _) => &**x,
            e => e,
        };
        if !self.long_double(e) {
            return None;
        }
        let long = self.slot_type(o).is_some_and(|t| t.text.contains("long double"));
        let into = Expr::Load(Box::new(Expr::StackAddr(o)), if long { crate::decompile::simplify::X87_W } else { 16 }, true);
        let (into, e) = (self.expr(&into, 0), self.expr(e, 0));
        Some(if long || !self.ctx.compilable.get() { format!("{into} = {e}") } else { format!("{into} = __vec_ld({e})") })
    }

    /// An AArch64 `long double`, in a register's variable or worked out.
    pub(super) fn long_double(&self, e: &Expr) -> bool {
        const W: u8 = crate::decompile::simplify::X87_W;
        self.f.conv == crate::decompile::Conv::Aapcs64
            && match e {
                Expr::Bits(_, W, true) => true,
                Expr::Loc(Loc::Reg(r)) => self.vector(*r) && self.vector_width(*r, 0) == W,
                Expr::Loc(Loc::Web(r, n)) => self.vector(*r) && self.vector_width(*r, *n) == W,
                Expr::Param(_, W) | Expr::Loc(Loc::Stack(_, W)) => true,
                Expr::Call(c, _) => self.ctx.callee_proto(c).is_some_and(|p| p.ret.is_quad(self.f.conv)),
                e => e.is_float() && e.width() == W,
            }
    }

    /// C that compiles: what a 16-byte stack slot, a vector, is given when
    /// that is a call's `float` or `double`, or a pointer or a number of
    /// eight bytes.
    fn scalar_into_vector_slot(&self, o: i64, e: &Expr) -> Option<String> {
        if !self.ctx.compilable.get()
            || crate::switches::on("KIRE_SCALAR_INTO_VECTOR_SLOT_OFF")
            || !self.slot_type(o).is_none_or(|t| t.text.contains("__m128"))
        {
            return None;
        }
        let e = match e {
            Expr::Bits(x, 16, _) => &**x,
            e => e,
        };
        if self.long_double(e) {
            return Some(format!("__vec_ld({})", self.expr(e, 0)));
        }
        match e {
            // (`-x`, `fabsf(x)`, as the sign idioms print.)
            Expr::Call(..) if let Some((_, _, w)) = super::sign_idiom(self.ctx, e)
                && !crate::switches::on("KIRE_INTRINSIC_LANE_OFF") =>
            {
                Some(format!("{}({})", if w == 8 { "__vec_f64" } else { "__vec_f32" }, self.expr(e, 0)))
            }
            Expr::Call(c, _) => {
                let f = self.scalar_result_into_vector(&Loc::Stack(o, 16), c)?;
                Some(format!("{f}({})", self.expr(e, 0)))
            }
            Expr::Loc(l) if l.reg_base().is_none_or(|r| !self.vector(r)) && !matches!(l, Loc::Stack(_, 16 | 32)) => {
                let t = self.c_type(e);
                if e.width() != 8 && t.as_ref().is_none_or(|t| t.size != 8) {
                    return None;
                }
                Some(match t.map(|t| t.kind) {
                    Some(crate::decompile::proto::TKind::Float) => format!("__vec_f64({})", self.expr(e, 0)),
                    _ => format!("__vec_i64((int64_t){})", self.expr(e, 15)),
                })
            }
            // (What was worked out, a `float`, the slot's other lanes not
            // read: `var_80 = __vec_f32(n > 9 ? 0.1f : x)`. Change 1009,
            // `KIRE_NEON_LOW_LANE_OFF`.)
            e if e.is_float() && matches!(e.width(), 4 | 8) && !crate::switches::on("KIRE_NEON_LOW_LANE_OFF") => Some(format!(
                "{}({})",
                if e.width() == 8 { "__vec_f64" } else { "__vec_f32" },
                self.vec_lane(e, e.width(), true).unwrap_or_else(|| self.expr(e, 0))
            )),
            _ => None,
        }
    }

    /// `vec_scalar` for a whole vector variable only, not an intrinsic's
    /// result (which the printer may already write as the scalar it
    /// gives: `_mm_xor_pd` with the sign mask is `-xmm0`; wrapped again,
    /// `__lo_f64(-xmm0)` of a `double` didn't compile: change 468's new
    /// uses, fixed in 470).
    /// The helper that puts a call's scalar float result into `r`, when
    /// `r` is a variable that is a whole vector (C that compiles):
    /// `__vec_f64` for a `double`, `__vec_f32` for a `float`.
    fn scalar_result_into_vector(&self, r: &Loc, callee: &crate::decompile::ir::Callee) -> Option<&'static str> {
        if !self.ctx.compilable.get() || crate::switches::on("KIRE_CALL_RESULT_INTO_VECTOR_OFF") {
            return None;
        }
        match r {
            Loc::Reg(q) | Loc::Web(q, _) => {
                let n = if let Loc::Web(_, n) = r { *n } else { 0 };
                if !self.vector(*q) || self.vector_width(*q, n) != 16 {
                    return None;
                }
            }
            // (A 16-byte stack variable, `__m128`, a vector register's
            // spill: clang Lua's `math_modf`, `var_18 =
            // luaL_checknumber(L, 1)`, "assigning to '__m128' from
            // 'lua_Number'". Change 964, `KIRE_VEC_SLOT_SCALAR_OFF`.)
            Loc::Stack(_, 16)
                if !crate::switches::on("KIRE_VEC_SLOT_SCALAR_OFF")
                    && self.c_type(&Expr::Loc(*r)).is_none_or(|t| t.text.trim() == "__m128") => {}
            _ => return None,
        }
        match self.ctx.callee_proto(callee) {
            Some(p) => (p.ret.kind == crate::decompile::proto::TKind::Float).then_some(())
                .and(match p.ret.size {
                    8 => Some("__vec_f64"),
                    4 => Some("__vec_f32"),
                    _ => None,
                }),
            None => match callee {
                // (A callee giving all 16 bytes already, AArch64's `long
                // double`: as it is, `canonicalizef64x`'s `v0 =
                // sub_51890(v0, v0)`. Change 626, `KIRE_FLOAT16_TAIL_OFF`.)
                crate::decompile::ir::Callee::Addr(a)
                    if !crate::switches::on("KIRE_FLOAT16_TAIL_OFF")
                        && self
                            .ctx
                            .known_ref()
                            .get(a)
                            .is_some_and(|q| q.ret_type.as_ref().is_some_and(|r| r.size == 16)) =>
                {
                    None
                }
                crate::decompile::ir::Callee::Addr(a)
                    if crate::decompile::returns_float(self.ctx, *a) == Some(true) =>
                {
                    Some(match crate::decompile::float_result_width(self.ctx, *a) {
                        Some(4) => "__vec_f32",
                        _ => "__vec_f64",
                    })
                }
                _ => None,
            },
        }
    }

    /// C that compiles: a vector register kept on the stack whole, 16 bytes
    /// (`var_e8`, or `var_e8.v` of a slot used at other widths too).
    pub(super) fn vector_slot(&self, e: &Expr) -> bool {
        let o = match e {
            Expr::Loc(Loc::Stack(o, 16)) => *o,
            Expr::Load(a, 16, _) => match **a {
                Expr::StackAddr(o) => o,
                _ => return false,
            },
            _ => return false,
        };
        self.ctx.compilable.get()
            && !crate::switches::on("KIRE_VECTOR_SLOT_AS_SCALAR")
            && self.slot_type(o).is_none_or(|t| t.text.contains("__m128"))
    }

    pub(super) fn vec_scalar_var(&self, e: &Expr, w: u8, float: bool) -> Option<String> {
        let x = match e {
            Expr::Bits(x, ..) | Expr::Trunc(x, _) => &**x,
            e => e,
        };
        if !matches!(x, Expr::Loc(Loc::Reg(_) | Loc::Web(..) | Loc::Stack(_, 16))) {
            return None;
        }
        self.vec_scalar(e, w, float)
    }

    /// `vec_scalar_var`, for what an intrinsic gives too: `(double)
    /// _mm_shuffle_ps(x, x, 85)` is no C (an `ImVec2`'s second `float`).
    /// Change 1050, `KIRE_INTRINSIC_LANE_OFF`.
    pub(super) fn vec_lane(&self, e: &Expr, w: u8, float: bool) -> Option<String> {
        self.vec_scalar_var(e, w, float).or_else(|| {
            let x = match e {
                Expr::Bits(x, ..) | Expr::Trunc(x, _) => &**x,
                e => e,
            };
            let whole = self.vector_slot(x) || matches!(x, Expr::Call(c, _) if matches!(&**c, Callee::Named(n)
                if n.starts_with("_mm_") && !crate::decompile::neon::sse_scalar(n)));
            (whole && super::sign_idiom(self.ctx, x).is_none() && !crate::switches::on("KIRE_INTRINSIC_LANE_OFF"))
                .then(|| self.vec_scalar(x, w, float))
                .flatten()
        })
    }

    /// A whole vector variable where a `w`-byte scalar goes (C that
    /// compiles): its low lane, as a float or a number.
    pub(super) fn vec_scalar(&self, e: &Expr, w: u8, float: bool) -> Option<String> {
        if !self.ctx.compilable.get() {
            return None;
        }
        let e = match e {
            Expr::Bits(x, ..) | Expr::Trunc(x, _) => &**x,
            e => e,
        };
        let f = match (w, float) {
            (8, true) => "__lo_f64",
            (4, true) => "__lo_f32",
            (8, false) => "__lo_i64",
            _ => "__lo_i32",
        };
        // (An AArch64 intrinsic giving a number, `vgetq_lane_u32(v17, 1)`,
        // not a vector: its bits as the scalar, `__bits_float(...)`, not
        // `__lo_f32(...)`, which takes a vector. Change 653,
        // `KIRE_NEON_SCALAR_LOW_OFF`.)
        if let Expr::Call(c, _) = e
            && matches!(&**c, Callee::Named(n) if crate::decompile::neon::returns_scalar(n))
            && !crate::switches::on("KIRE_NEON_SCALAR_LOW_OFF")
        {
            let t = match (w, float) {
                (8, true) => "double",
                (4, true) => "float",
                (8, false) => "int64_t",
                _ => "int32_t",
            };
            return Some(format!("__bits_{t}({})", self.expr(e, 0)));
        }
        // (A sign idiom of a scalar, `-viewport->h` (`xorps` with the
        // sign mask): the scalar it prints as, not wrapped again,
        // `__lo_f32(-viewport->h)`, which takes a vector (x64 SDL3's
        // `VULKAN_SetViewport` and sensor code). As `low_lane` does since
        // 625. Change 677, `KIRE_SIGN_SCALAR_OFF`.)
        if let Some((_, x, _)) = super::sign_idiom(self.ctx, e)
            && !matches!(x, Expr::Call(..))
            && !crate::switches::on("KIRE_SIGN_SCALAR_OFF")
            && !crate::switches::on("KIRE_SELECT_LANE_OFF")
        {
            return Some(self.expr(e, 0));
        }
        // An intrinsic's result.
        if let Expr::Call(c, _) = e
            && matches!(&**c, Callee::Named(n) if (n.starts_with("_mm_") && !crate::decompile::neon::sse_scalar(n)) || crate::decompile::neon::helper(n).is_some())
        {
            return Some(format!("{f}({})", self.expr(e, 0)));
        }
        // (One kept on the stack whole, `var_78.v`. Change 1006,
        // `KIRE_VECTOR_SLOT_AS_SCALAR`.)
        if self.vector_slot(e) {
            return Some(format!("{f}({})", self.expr(e, 0)));
        }
        let Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) = e else {
            return None;
        };
        let r = l.reg_base()?;
        let n = match l {
            Loc::Web(_, n) => *n,
            _ => 0,
        };
        if !self.vector(r) || self.vector_width(r, n) != 16 {
            return None;
        }
        Some(format!("{f}({})", self.lvalue(l).0))
    }

    /// A vector register variable declared as a whole vector, read as
    /// `w` bytes (C that compiles only: `__lo_f64(xmm0)`).
    fn vector_low(&self, v: &Expr, w: u8) -> Option<String> {
        let Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) = v else {
            return None;
        };
        let r = l.reg_base()?;
        let n = match l {
            Loc::Web(_, n) => *n,
            _ => 0,
        };
        if !self.ctx.compilable.get() || !self.vector(r) || self.vector_width(r, n) != 16 {
            return None;
        }
        let f = match (w, v.is_float()) {
            (8, true) => "__lo_f64",
            (4, true) => "__lo_f32",
            (8, false) => "__lo_i64",
            _ => "__lo_i32",
        };
        Some(format!("{f}({})", self.lvalue(l).0))
    }

    /// A constant of 8 or 16 bytes written over several members at once:
    /// where each is, and its value. `style->ItemSpacing.x = 8.0f;
    /// style->ItemSpacing.y = 4.0f;`, not `*(__m128*)&style->ItemSpacing =
    /// __vec_u64x2(0x4080000041000000, ...)`. Change 1051,
    /// `KIRE_MEMBERS_SET_TOGETHER`.
    fn members_set(&self, s: &Stmt) -> Option<Vec<StmtKind>> {
        use crate::decompile::proto::TKind;
        if self.rust_mode() || self.go_mode() || self.f.big_endian || crate::switches::on("KIRE_MEMBERS_SET_TOGETHER") {
            return None;
        }
        let at;
        let (a, v, w) = match &s.kind {
            StmtKind::Store(a, v, w @ (8 | 16)) => (a, v, *w),
            StmtKind::Assign(Loc::Stack(o, w @ (8 | 16)), v) => {
                at = Expr::StackAddr(*o);
                (&at, v, *w)
            }
            _ => return None,
        };
        fn bytes(e: &Expr, w: u8) -> Option<Vec<u8>> {
            match e {
                Expr::Bits(x, ..) => bytes(x, w),
                Expr::Const(0, _) => Some(vec![0; w.into()]),
                Expr::Const(v, 8) if w == 8 => Some(v.to_le_bytes().to_vec()),
                Expr::FConst(v, 8) if w == 8 => Some(v.to_bits().to_le_bytes().to_vec()),
                Expr::Call(c, args) if w == 16 && matches!(&**c, Callee::Named(n) if n == "__vec_u64x2") => {
                    let [Expr::Const(x, _), Expr::Const(y, _)] = args.as_slice() else { return None };
                    Some(x.to_le_bytes().into_iter().chain(y.to_le_bytes()).collect())
                }
                _ => None,
            }
        }
        // (Loaded from the constants.)
        let loaded = |e: &Expr| match e {
            Expr::Load(p, n, _) if *n == w => match **p {
                Expr::Global(g) | Expr::Const(g, _) => (self.ctx.rodata)(g, w.into()).filter(|b| b.len() == usize::from(w)),
                _ => None,
            },
            _ => None,
        };
        let b = bytes(v, w).or_else(|| loaded(match v { Expr::Bits(x, ..) => x, v => v }))?;
        let full = self.f.full;
        let place = |k: usize| crate::decompile::lanes::at(a, k as u64, full);
        let mut out = Vec::new();
        let (mut k, mut whole) = (0, 0);
        while k < b.len() {
            let p = place(k);
            let size = [8usize, 4, 2, 1].into_iter().find(|n| {
                k + n <= b.len()
                    && [false, true].iter().any(|fl| {
                        crate::decompile::typing::access(self, &p, *n as u8, *fl).is_some_and(|q| {
                            !q.segs.is_empty()
                                && q.ty.size as usize == *n
                                && q.ty.kind != TKind::Aggregate
                                && *fl == (q.ty.kind == TKind::Float)
                        })
                    })
            });
            match size {
                // (Not the bytes of an array one by one, `buf[128] = 0;
                // buf[129] = 0; ...`. Change 1068.)
                Some(1 | 2)
                    if crate::decompile::typing::access(self, &p, size.unwrap_or(1) as u8, false)
                        .is_some_and(|q| matches!(q.segs.last(), Some(crate::decompile::typing::Seg::Index(_)))) =>
                {
                    return None;
                }
                Some(n) => {
                    let mut v = [0u8; 8];
                    v[..n].copy_from_slice(&b[k..k + n]);
                    let v = u64::from_le_bytes(v);
                    let float = crate::decompile::typing::access(self, &p, n as u8, true)
                        .is_some_and(|q| q.ty.kind == TKind::Float);
                    // (No `float` anyone writes.)
                    if float && n == 4 && f32::from_bits(v as u32).is_nan() {
                        return None;
                    }
                    let v = match (float, n) {
                        (true, 4) => Expr::FConst(f64::from(f32::from_bits(v as u32)), 4),
                        (true, 8) => Expr::FConst(f64::from_bits(v), 8),
                        _ => Expr::Const(v, n as u8),
                    };
                    out.push(StmtKind::Store(p, v, n as u8));
                    k += n;
                    whole = k;
                }
                // (Between two members: whatever is written there. But in C
                // that is run beside the binary's: the type may be another
                // than the bytes', curl's `Curl_init_userdefined`. Change
                // 1068.)
                None if self.ctx.compilable.get() => return None,
                None if b[k] == 0 && !out.is_empty() && crate::decompile::typing::between_members(self, &p) => k += 1,
                None => return None,
            }
        }
        // (Not one that ends after the last member: the struct may be the
        // first part of another, Lua's `GCObject` of a `Udata`, whose own
        // member is there.)
        (out.len() > 1 && whole == b.len()).then_some(out)
    }

    /// A struct of 8 or 16 bytes copied as one: `size = ret1;`. Change 1051,
    /// `KIRE_SMALL_STRUCT_COPIED_AS_BYTES`.
    fn struct_copied(&self, s: &Stmt) -> Option<String> {
        if self.rust_mode() || self.go_mode() || crate::switches::on("KIRE_SMALL_STRUCT_COPIED_AS_BYTES") {
            return None;
        }
        let at;
        let (a, v, w) = match &s.kind {
            StmtKind::Store(a, v, w @ (8 | 16)) => (a, v, *w),
            StmtKind::Assign(Loc::Stack(o, w @ (8 | 16)), v) => {
                at = Expr::StackAddr(*o);
                (&at, v, *w)
            }
            _ => return None,
        };
        let mut v = v;
        while let Expr::Bits(x, n, _) = v
            && *n == w
        {
            v = x;
        }
        let from;
        let b = match v {
            Expr::Load(b, n, _) if *n == w => &**b,
            Expr::Loc(Loc::Stack(o, n)) if *n == w => {
                from = Expr::StackAddr(*o);
                &from
            }
            _ => return None,
        };
        let p = crate::decompile::typing::whole_access(self, a, w.into())?;
        let q = crate::decompile::typing::whole_access(self, b, w.into())?;
        let bare = |t: &str| t.trim_start_matches("const ").trim_start_matches("struct ").to_string();
        // (Not one without a name, `union {...}`: two of them alike are two
        // types. The hold-out's 17 functions at 1051.)
        (p.ty.kind == crate::decompile::proto::TKind::Aggregate && !p.ty.text.contains(['[', '{']) && bare(&p.ty.text) == bare(&q.ty.text))
            .then(|| format!("{} = {};", self.path(&p), self.path(&q)))
    }

    fn stmt(&mut self, s: &Stmt) {
        if let Some(list) = self.members_set(s) {
            for kind in list {
                self.stmt(&Stmt { kind, addrs: s.addrs.clone() });
            }
            return;
        }
        if let Some(t) = self.struct_copied(s) {
            self.line(t, &s.addrs);
            return;
        }
        // `a0 = f(); a0 = (int32_t)a0;`, an `int`'s result in a wider
        // variable, which C widens the same (RISC-V, `widened_results`).
        // Change 1112.
        let before = self.int_result.take();
        if let StmtKind::Assign(l, Expr::Sext(x, 4, 8)) = &s.kind
            && before == Some(*l)
            && matches!(&**x, Expr::Trunc(y, 4) if **y == Expr::Loc(*l))
            && self.lines.last().is_some_and(|t| t.trim_start().starts_with(&format!("{} = ", self.lvalue(l).0)))
        {
            self.pending.extend(s.addrs.iter().copied());
            return;
        }
        if let StmtKind::Call { ret: Some(l), callee, .. } = &s.kind
            && self.f.conv == crate::decompile::Conv::RiscV64
            && self
                .ctx
                .callee_proto(callee)
                .is_some_and(|p| p.ret.size == 4 && p.ret.kind == crate::decompile::proto::TKind::Int)
        {
            self.int_result = Some(*l);
        }
        // What a call here decodes, run in the emulator.
        let mut k = 0;
        while k < self.decoded.len() {
            if s.addrs.contains(&self.decoded[k].0) {
                let (_, t) = self.decoded.remove(k);
                self.line(format!("// decoded: \"{}\"", super::escape(&t)), &[]);
            } else {
                k += 1;
            }
        }
        // Protected ranges written as `try` blocks: opened and closed
        // here; the others said where they start.
        self.try_at(&s.addrs);
        // (In a landing pad's clause: the runtime's registers, the exception
        // and the selector, copied as GCC does for nested blocks: what the
        // catch statement is.)
        if self.in_pad_clause > 0
            && let StmtKind::Assign(l, e) = &s.kind
            && let Some(sel) = self.pad_sel.get()
            && matches!(
                match e {
                    Expr::Trunc(x, _) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => &**x,
                    e => e,
                },
                Expr::Loc(Loc::Reg(r)) if *r == sel || *r == 0
            )
            && !crate::switches::on("KIRE_PAD_NESTING_OFF")
        {
            // (Declared only where something else names them.)
            let name = self.lvalue(l).0;
            self.dropped.push(name);
            if let Expr::Loc(r) = e {
                let name = self.lvalue(r).0;
                self.dropped.push(name);
            }
            self.pending.extend(s.addrs.iter().copied());
            return;
        }
        // (In a landing pad's clause: what the catch statement does.)
        if self.in_pad_clause > 0
            && let StmtKind::Call { callee, ret, .. } = &s.kind
            && ret.as_ref().is_none_or(|l| self.catch_vars.borrow().contains(l))
            && matches!(
                self.callee(callee).as_str(),
                "__cxa_begin_catch" | "__cxa_end_catch" | "___cxa_begin_catch" | "___cxa_end_catch"
            )
        {
            if let Some(l) = ret {
                let name = self.lvalue(l).0;
                self.dropped.push(name);
                self.dropped.push("exc".into());
            }
            self.pending.extend(s.addrs.iter().copied());
            return;
        }
        let mut i = 0;
        while i < self.tries.len() {
            let (b, e, _) = &self.tries[i];
            if s.addrs.iter().any(|a| a >= b && a < e) {
                let (b, e, what) = self.tries.remove(i);
                let written = self
                    .tries_opened
                    .iter()
                    // (C++'s ranges: a byte past where the block ends.)
                    .any(|&k| self.try_regions[k].begin <= b && e <= self.try_regions[k].end + 1)
                    // (A range in a catch's code that the blocks around
                    // hold.)
                    || (!self.tries_opened.is_empty()
                        && self.f.held_pads.iter().any(|h| h.0 == b && (h.1 == e || h.1 + 1 == e)));
                if !written {
                    self.line(format!("// try {b:#x}..{e:#x}: {what}"), &[]);
                }
            } else {
                i += 1;
            }
        }
        // (Zero from a floating-point register into a pointer or integer
        // variable kept in memory (not members of a struct variable there,
        // which `split_store` sets): 0, as `assign` has it. Change 640;
        // 642 kept it off members; 643 before `split_store` again, which
        // set a pointer variable's would-be members, `device.format = 0`
        // in MSVC ARM64 SDL3's `SDL_DefaultAudioDeviceChanged`.)
        if self.ctx.compilable.get()
            && let StmtKind::Store(Expr::StackAddr(o), v, w) = &s.kind
            && match v {
                Expr::FConst(x, _) => *x == 0.0 && x.is_sign_positive(),
                Expr::Const(0, _) => true,
                _ => false,
            }
            && !crate::switches::on("KIRE_FLOAT_ZERO_TO_INT_OFF")
            && self.slot_type(*o).is_some_and(|t| t.kind != crate::decompile::proto::TKind::Float)
            && let Some(names) = {
                // (Each variable the bytes cover, `res`'s two halves
                // declared as two: each set to 0.)
                let mut names = Vec::new();
                let mut p = 0i64;
                while p < i64::from(*w) {
                    // (Not a member of a struct variable there, which
                    // `split_store` sets: `instanceCreateInfo.flags = 0`.)
                    if self.stack_var_at(o + p).is_some_and(|(start, _)| start != o + p) {
                        break;
                    }
                    match self.slot_type(o + p) {
                        // (Not an array, `DWORD dwRet[2]`: change 668.)
                        Some(t)
                            if t.size > 0
                                && i64::from(t.size) <= i64::from(*w) - p
                                && t.kind != crate::decompile::proto::TKind::Aggregate
                                && !t.text.contains('[') =>
                        {
                            names.push(self.slot_name(o + p));
                            p += i64::from(t.size);
                        }
                        // (A slot of no known type, declared as its reads
                        // are: 4 bytes.)
                        None if p > 0 && i64::from(*w) - p == 4 => {
                            names.push(self.slot_name(o + p));
                            p += 4;
                        }
                        _ => break,
                    }
                }
                (p == i64::from(*w)).then_some(names)
            }
        {
            for (i, n) in names.into_iter().enumerate() {
                self.line(format!("{n} = 0;"), if i == 0 { &s.addrs } else { &[] });
            }
            return;
        }
        // A struct copied whole (`whole_stores`): `x = y`.
        if let StmtKind::Call { callee: Callee::Named(n), args, .. } = &s.kind
            && n == "__builtin_memcpy"
            && let [to, from, Expr::Const(k, _)] = &args[..]
        {
            use crate::decompile::typing::whole_access;
            let text = match (whole_access(self, to, *k as u32), whole_access(self, from, *k as u32)) {
                (Some(x), Some(y)) if crate::decompile::typing::same_record(&x.ty, &y.ty) => format!("{} = {};", self.path(&x), self.path(&y)),
                _ => format!("__builtin_memcpy({}, {}, {k});", self.expr(to, 2), self.expr(from, 2)),
            };
            if self.rust_mode()
            && text == "unreachable!();"
            && self.lines.last().is_some_and(|l| l.trim() == "unreachable!();")
        {
            return;
        }
        self.line(text, &s.addrs);
            return;
        }
        // A constant stored over several members at once (`int a[] = {9,
        // 3, ...}` set 8 bytes at a time): a store to each.
        let split = match &s.kind {
            StmtKind::Store(a, v, w) => self.split_store(a, v, *w),
            StmtKind::Assign(Loc::Stack(o, w), v) => self.split_store(&Expr::StackAddr(*o), v, *w),
            _ => None,
        };
        if let Some(parts) = split {
            for (i, p) in parts.into_iter().enumerate() {
                self.line(format!("{p};"), if i == 0 { &s.addrs } else { &[] });
            }
            return;
        }
        let text = match &s.kind {
            StmtKind::Nop | StmtKind::Jump(_) => {
                self.pending.extend(s.addrs.iter().copied());
                return;
            }
            StmtKind::Assign(Loc::Stack(o, _), Expr::Param(i, _))
                if self.param_slots.get(o) == Some(i) =>
            {
                // A parameter spilled to its own home slot.
                self.pending.extend(s.addrs.iter().copied());
                return;
            }
            // (A parameter whose slot has its address taken: kept in
            // memory, stored there as it came in.)
            StmtKind::Store(Expr::StackAddr(o), Expr::Param(i, _), _)
                if self.param_slots.get(o) == Some(i) =>
            {
                self.pending.extend(s.addrs.iter().copied());
                return;
            }
            StmtKind::Assign(Loc::Reg(r), Expr::Param(i, _))
                if self.param_regs.get(r).map(|p| p.0) == Some(*i) =>
            {
                // The register is the parameter.
                self.pending.extend(s.addrs.iter().copied());
                return;
            }
            // A stack variable's member that is a float, set from bits.
            StmtKind::Assign(Loc::Stack(o, w), e)
                if let Some(t) = self.float_store(&Expr::StackAddr(*o), e, *w) =>
            {
                format!("{t};")
            }
            StmtKind::Assign(l @ (Loc::Web(..) | Loc::Reg(_)), e @ Expr::StackAddr(_))
                if let Some(end) = self.array_ends.get(&match l {
                    Loc::Web(r, n) => (*r, *n),
                    Loc::Reg(r) => (*r, 0),
                    _ => unreachable!(),
                }) =>
            {
                let t = self.assign(l, e);
                match t.split_once(" = ") {
                    Some((lhs, _)) => format!("{lhs} = {end};"),
                    None => format!("{t};"),
                }
            }
            // C that compiles: a whole vector variable put in a scalar
            // stack variable (`var_48 = xmm4`, the vector from `cvttpd2dq`
            // on another path): its low lane. Change 491,
            // `KIRE_SLOT_FROM_VECTOR_OFF`.
            StmtKind::Assign(l @ Loc::Stack(o, w), e)
                if matches!(*w, 4 | 8)
                    && !crate::switches::on("KIRE_SLOT_FROM_VECTOR_OFF")
                    && let Some(t) = self.vec_scalar_var(
                        e,
                        *w,
                        self.f.float_slots.contains(o) || matches!(e, Expr::Bits(_, _, true)),
                    ) =>
            {
                format!("{} = {t};", self.lvalue(l).0)
            }
            // (A struct's floating point register given an intrinsic's
            // result, two floats put together: `*(double*)&p =
            // __lo_f64(_mm_unpacklo_ps(x, y))`. Change 1003.)
            StmtKind::Assign(l @ Loc::Stack(o, w), e)
                if matches!(*w, 4 | 8)
                    && self.f.float_slots.contains(o)
                    && let Some(t) = self.vec_scalar(e, *w, true) =>
            {
                format!("{} = {t};", self.lvalue(l).0)
            }
            // Eight bytes of a struct variable put together from its
            // members (`n << 32 | 4`): each member set.
            StmtKind::Assign(Loc::Stack(o, w), e)
                if let Some(mut lines) = self.split_packed(*o, *w, e) =>
            {
                let last = lines.pop().unwrap_or_default();
                for l in lines {
                    self.line(l, &s.addrs);
                }
                last
            }
            StmtKind::Assign(l, e) => {
                let t = self.assign(l, e);
                // (A variable given itself, `xmm0 = xmm0;` (two values of a
                // register one variable, gcc Lua's `sub_2ae70`): nothing
                // for C to do, left out. Change 571, `KIRE_SELF_COPY_KEEP`.)
                let same = t.split_once(" = ").is_some_and(|(x, y)| {
                    x == y && !x.is_empty() && x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                }) && !crate::switches::on("KIRE_SELF_COPY_KEEP");
                if t.is_empty() || same {
                    self.pending.extend(s.addrs.iter().copied());
                    return;
                }
                format!("{t};")
            }
            StmtKind::Store(a, v, w) => format!("{};", self.store(a, v, *w)),
            StmtKind::Call {
                ret,
                ret2,
                callee,
                args,
                tail,
                hints,
                ..
            } => {
                // A struct returned through memory the caller gives (the
                // hidden pointer): stored where it points (`*(OSSL_PARAM*)
                // &var_a0 = OSSL_PARAM_construct_end();`); and the pointer,
                // which the call gives back, where that is read. (Without
                // a prototype the pointer is the first argument.)
                // (A jump on to one from one that returns so too: `return
                // g(...)`, the same struct.)
                *self.compared.borrow_mut() = hints.compared.map(|g| (callee.clone(), g));
                let blind_into = (hints.into.is_none()
                    && (!*tail || self.ret_mem_self().is_some())
                    && !args.is_empty()
                    && self.ctx.callee_proto(callee).is_none())
                .then(|| self.ret_mem_type(callee))
                .flatten()
                .map(|_| Box::new(args[0].clone()));
                let (into, args) = match &blind_into {
                    Some(d) => (Some(d), &args[1..]),
                    None => (hints.into.as_ref(), &args[..]),
                };
                self.result_used
                    .set(ret.is_some() || (*tail && self.f.returns.is_some()));
                self.result_a_struct.set(ret.as_ref().is_some_and(
                    |l| matches!(l, Loc::Stack(o, _) if *o >= crate::decompile::passes::STRUCT_LOCALS),
                ));
                self.call_pops.set(Some((hints.pops_at.zip(hints.callee_pops), hints.this_ecx)));
                let call = self.call_text(callee, args);
                self.call_pops.set(None);
                self.result_used.set(false);
                self.result_a_struct.set(false);
                if let Some(dest) = into
                    && !*tail
                    && let Some(t) = self.ret_mem_type(callee)
                {
                    let d = self.expr(dest, 15);
                    // (The hidden pointer read from a float's bytes, MSVC
                    // x86 keeping it in a reused PDB local: as a pointer,
                    // `*(Float4X4*)*(void**)((char*)&var_130 + 60) =
                    // _MatrixIdentity()`. Change 675,
                    // `KIRE_FLOAT_INTO_POINTER_OFF`.)
                    let d = match d.strip_prefix(if self.f.full == 8 { "*(double*)" } else { "*(float*)" }) {
                        Some(rest)
                            if self.ctx.compilable.get()
                                && !crate::switches::on("KIRE_FLOAT_INTO_POINTER_OFF")
                                && matches!(**dest, Expr::Load(..) | Expr::Loc(Loc::Stack(..)))
                                && dest.width() == self.f.full =>
                        {
                            format!("*(void**){rest}")
                        }
                        _ => d,
                    };
                    // (Into a variable of the struct: the variable.)
                    // (Into an element of an array of it: the element,
                    // `ps[1] = make_int(...)`.)
                    let into_var = match **dest {
                        Expr::StackAddr(o) => match crate::decompile::typing::Types::stack_var(&*self, o) {
                            // (The same struct under another of its names, readable
                            // view: `std::string`, `std::basic_string<char, ...>`.)
                            Some((start, _))
                                if start == o
                                    && self.slot_type(o).is_some_and(|v| {
                                        v.text == t.text
                                            || !self.ctx.compilable.get()
                                                && !crate::switches::on("KIRE_VIRTUAL_PROTOS_OFF")
                                                && self
                                                    .env
                                                    .record_of(&v)
                                                    .zip(self.env.record_of(&t))
                                                    .is_some_and(|(a, b)| a.name == b.name)
                                    }) =>
                            {
                                Some(self.slot_name(o))
                            }
                            Some((start, v))
                                if v.kind == crate::decompile::proto::TKind::Aggregate
                                    && v.pointee.as_deref().is_some_and(|e| {
                                        e.text == t.text && e.size > 0 && (o - start) % e.size as i64 == 0
                                    })
                                    && v.text.ends_with(']') =>
                            {
                                let e = v.pointee.as_deref().map_or(1, |e| e.size.max(1)) as i64;
                                Some(format!("{}[{}]", self.slot_name(start), (o - start) / e))
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    let mut text = match into_var {
                        Some(v) => format!("{v} = {call};"),
                        None => format!("*({}*){d} = {call};", t.declare("").trim_end()),
                    };
                    // (Where the binary has it from x8 and C from x0 and
                    // x1, for difftest's stand-in: change 1043.)
                    if self.ctx.compilable.get()
                        && self.f.conv == crate::decompile::Conv::Aapcs64
                        && matches!(callee, Callee::Ptr(_))
                        && (1..=16).contains(&t.size)
                        && let Some(at) = hints.pops_at
                    {
                        text.push_str(&format!(" {}{at:#x} {} */", super::X8_NOTE, t.size));
                    }
                    if let Some(r) = ret {
                        if self.rust_mode()
            && text == "unreachable!();"
            && self.lines.last().is_some_and(|l| l.trim() == "unreachable!();")
        {
            return;
        }
        self.line(text, &s.addrs);
                        format!("{} = {d};", self.lvalue(r).0)
                    } else {
                        text
                    }
                } else if *tail {
                    // C that compiles: a jump on to a function giving
                    // nothing (a `void` prototype), from one that gives
                    // something (GCC's `.isra` clones drop results their
                    // debug information still has): the call, then a
                    // result (what the register holds then isn't known).
                    let void_callee = self.ctx.compilable.get()
                        && !crate::switches::on("KIRE_VOID_TAIL_OFF")
                        && self.ctx.callee_proto(callee).is_some_and(|p| p.ret.is_void());
                    if self.f.returns.is_some() && void_callee {
                        self.line(format!("{call};"), &s.addrs);
                        "return 0;".to_string()
                    } else if self.f.returns.is_some() {
                        // C that compiles: a jump on through a pointer
                        // taken as one to a function giving a number, from
                        // one giving a float (SDL3 ARM64's `SDL_ceil`, `br`
                        // through a pointer in data): through one giving
                        // the float, which comes back where floats do (the
                        // number converted had been in x0). Change 491,
                        // `KIRE_FLOAT_TAIL_PTR_OFF`.
                        let call = match self.ret_float_width() {
                            Some(w)
                                if self.ctx.compilable.get()
                                    && let Some(call) = returning(&call, if w == 4 { "float" } else { "double" })
                                    && !crate::switches::on("KIRE_FLOAT_TAIL_PTR_OFF") =>
                            {
                                call
                            }
                            _ => call,
                        };
                        // (The same from one giving a struct of 1, 2, 4 or
                        // 8 bytes in a register, `jmp rax` to OpenSSL's
                        // time callback in `get_time_cb`: through one giving
                        // the struct, `((OSSL_TIME (*)())rax)(...)`, not a
                        // number C doesn't return as one. Change 736,
                        // `KIRE_STRUCT_TAIL_PTR_OFF`.)
                        let call = match self.f.proto.as_ref() {
                            // (Two registers passed on as they are: as one
                            // giving both.)
                            None if self.ctx.compilable.get()
                                && call.starts_with("((struct ")
                                && let Some(((a, _), (b, _))) = self.f.returns.zip(self.f.returns2)
                                && let Some((t, _)) = super::pair_type(&a, &b, self.f.full, self.pe_arm64())
                                && let Some(at) = call.find(" (*)())") =>
                            {
                                format!("(({t}{}", &call[at..])
                            }
                            // (A `bool`: its byte alone, not whether the
                            // whole register is anything. Change 1042.)
                            Some(p)
                                if self.ctx.compilable.get()
                                    && matches!(p.ret.text.as_str(), "bool" | "_Bool")
                                    && let Some(call) = returning(&call, &p.ret.text)
                                    && !crate::switches::on("KIRE_POINTER_STRUCT_RESULT_OFF") =>
                            {
                                call
                            }
                            Some(p)
                                if self.ctx.compilable.get()
                                    && p.ret.kind == crate::decompile::proto::TKind::Aggregate
                                    && (matches!(p.ret.size, 1 | 2 | 4 | 8) && p.ret_parts.is_empty()
                                        || !crate::switches::on("KIRE_POINTER_STRUCT_RESULT_OFF"))
                                    && !p.ret.text.contains('[')
                                    && !p.ret.text.contains("{...}")
                                    && let Some(call) = returning(&call, p.ret.text.trim())
                                    && !crate::switches::on("KIRE_STRUCT_TAIL_PTR_OFF") =>
                            {
                                call
                            }
                            // (A number another function gives, passed on as
                            // the struct: `return *(id*)&(uint32_t){ f(x) };`.
                            // Change 1003.)
                            Some(p)
                                if self.ctx.compilable.get()
                                    && p.ret.kind == crate::decompile::proto::TKind::Aggregate
                                    && matches!(p.ret.size, 1 | 2 | 4 | 8)
                                    && p.ret_parts.is_empty()
                                    && self.gives_number(callee)
                                    && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") =>
                            {
                                format!("*({}*)&({}){{ {call} }}", p.ret.text, int_type(p.ret.size as u8, false))
                            }
                            _ if let Some(t) = self.struct_member_given(callee, &call) => t,
                            // (A library's function nothing describes, in
                            // C one giving a number: `return std::chrono::
                            // system_clock::now();`. Change 1104,
                            // `KIRE_LIBRARY_STRUCT_TAIL_BARE`.)
                            Some(p)
                                if self.ctx.compilable.get()
                                    && p.ret.kind == crate::decompile::proto::TKind::Aggregate
                                    && matches!(p.ret.size, 1 | 2 | 4 | 8)
                                    && p.ret_parts.len() <= 1
                                    && !p.ret_parts.iter().any(|x| x.is_float())
                                    && !matches!(callee, Callee::Ptr(_))
                                    && self.ctx.callee_proto(callee).is_none()
                                    && !crate::switches::on("KIRE_LIBRARY_STRUCT_TAIL_BARE") =>
                            {
                                format!("*({}*)&({}){{ {call} }}", p.ret.text, int_type(p.ret.size as u8, false))
                            }
                            // (A vector register's low part, another
                            // function's `double` or `float` by its own
                            // code: `return *(ImVec2*)&(double){ f(x) };`.
                            // Change 1050, `KIRE_FLOAT_TAIL_AS_STRUCT`.)
                            Some(p)
                                if self.ctx.compilable.get()
                                    && p.ret.kind == crate::decompile::proto::TKind::Aggregate
                                    && p.ret_parts.len() <= 1
                                    && let Callee::Addr(a) = callee
                                    && let Some(w) = crate::decompile::float_result_width(self.ctx, *a)
                                    && u32::from(w) == p.ret.size
                                    && !crate::switches::on("KIRE_FLOAT_TAIL_AS_STRUCT") =>
                            {
                                format!("*({}*)&({}){{ {call} }}", p.ret.text, if w == 4 { "float" } else { "double" })
                            }
                            _ => call,
                        };
                        format!("return {call};")
                    } else {
                        self.line(format!("{call};"), &s.addrs);
                        "return;".to_string()
                    }
                } else {
                    match (ret, ret2) {
                        // A struct returned in two registers: the variable.
                        (Some(Loc::Stack(o, _)), Some(_))
                            if *o > crate::decompile::passes::STRUCT_LOCALS =>
                        {
                            format!("{} = {call};", self.slot_name(*o))
                        }
                        // (One of its two registers read after: the struct
                        // still, `st1 = mk(3, 0)`, not its first half as a
                        // number, which C doesn't assign a struct to. Change
                        // 968, `KIRE_STRUCT_RESULT_HALF_OFF`.)
                        (Some(Loc::Stack(o, _)), None) | (None, Some(Loc::Stack(o, _)))
                            if *o > crate::decompile::passes::STRUCT_LOCALS
                                && !crate::switches::on("KIRE_STRUCT_RESULT_HALF_OFF")
                                && let Some((at, t)) = crate::decompile::typing::Types::stack_var(self, *o)
                                && let Some(p) = self
                                    .ctx
                                    .callee_proto(callee)
                                    .or_else(|| self.ctx.callee_proto(&Callee::Addr(hints.compared?)))
                                && t.kind == crate::decompile::proto::TKind::Aggregate
                                && t.text == p.ret.text =>
                        {
                            format!("{} = {call};", self.slot_name(at))
                        }
                        // (A pointer whose type says it gives nothing, curl's
                        // `Curl_cfree(p)`: the second register read after it
                        // is what the callee left. Change 1046.)
                        (_, Some(_))
                            if matches!(callee, Callee::Ptr(_))
                                && self.fn_ptr_proto(callee).is_some_and(|p| p.ret.is_void()) =>
                        {
                            format!("{call};")
                        }
                        // Two results: `{a, b} = f(x)` (C that compiles: the
                        // one type they come in, taken apart, `pair_type`).
                        (r1, Some(r2))
                            if self.ctx.compilable.get()
                                && let Some((t, shift)) = super::pair_type(r1.as_ref().unwrap_or(r2), r2, self.f.full, self.pe_arm64()) =>
                        {
                            // (Only the second read: the first not set.)
                            let first = |set: String| if r1.is_some() { set } else { String::new() };
                            let a = r1.as_ref().map(|r| self.lvalue(r).0).unwrap_or_default();
                            let b = self.lvalue(r2).0;
                            // (Through a pointer: one to a function giving both.)
                            let call = if t == super::PAIR_STRUCT || crate::switches::on("KIRE_PAIR_CALLEES_AS_ONE") {
                                call
                            } else if call.starts_with("((int64_t (*)") {
                                call.replacen("int64_t", t, 1)
                            } else {
                                returning(&call, t).unwrap_or(call)
                            };
                            match shift {
                                _ if t == super::PAIR_STRUCT => format!(
                                    "{{ {t} pair_ = __pair128_of({call}); {}{b} = (__typeof__({b}))pair_.hi; }}",
                                    first(format!("{a} = (__typeof__({a}))pair_.lo; "))
                                ),
                                Some(k) => {
                                    let u = if k == 64 { "uint64_t" } else { "uint32_t" };
                                    format!(
                                        "{{ {t} pair_ = {call}; {}{b} = (__typeof__({b}))({u})(pair_ >> {k}); }}",
                                        first(format!("{a} = (__typeof__({a}))({u})pair_; "))
                                    )
                                }
                                None => format!(
                                    "{{ {t} pair_ = {call}; {}{b} = __imag__ pair_; }}",
                                    first(format!("{a} = __real__ pair_; "))
                                ),
                            }
                        }
                        // Two results: `(a, b) = f(x)` in Rust mode, `a, b = f(x)` in Go mode, `{a, b} = f(x)` in C mode.
                        (_, Some(r2)) => {
                            let lhs1 = ret.map(|r| self.lvalue(&r).0).unwrap_or_else(|| "_".into());
                            let lhs2 = self.lvalue(r2).0;
                            if self.rust_mode() {
                                format!("({lhs1}, {lhs2}) = {call};")
                            } else if self.go_mode() {
                                format!("{lhs1}, {lhs2} = {call};")
                            } else {
                                format!("{{{lhs1}, {lhs2}}} = {call};")
                            }
                        }
                        // (Through a pointer whose type isn't known, the
                        // result in a vector register: `xmm0 = ((double
                        // (*)())r13)(a, b)`, not a number, which C looks for
                        // in rax. Change 1008.)
                        (Some(r @ (Loc::Reg(q) | Loc::Web(q, _))), None)
                            if self.vector(*q)
                                && let w = self.vector_width(*q, if let Loc::Web(_, n) = r { *n } else { 0 })
                                && matches!(w, 4 | 8 | 16)
                                && let Some(call) = through_float_pointer(&call, w) =>
                        {
                            let name = self.lvalue(r).0;
                            if w == 16 && self.ctx.compilable.get() {
                                format!("{name} = __vec_f64({call});")
                            } else {
                                format!("{name} = {call};")
                            }
                        }
                        // C that compiles: a scalar float result into a
                        // variable that is a whole vector (`xmm0_2 =
                        // sub_18013cfb0(...)`, a `double` function: MSVC
                        // "cannot convert from 'double' to '__m128'"; change
                        // 476, `KIRE_CALL_RESULT_INTO_VECTOR_OFF`).
                        (Some(r), None)
                            if let Some(f) = self.scalar_result_into_vector(r, callee) =>
                        {
                            format!("{} = {f}({call});", self.lvalue(r).0)
                        }
                        // C that compiles: a struct of 1, 2, 4 or 8 bytes
                        // returned in a register, into a number variable
                        // (`rax_7 = D3D12_GetCurrentRenderTargetView(...)`,
                        // a `D3D12_CPU_DESCRIPTOR_HANDLE`): its bits,
                        // through a union made of it. Change 643,
                        // `KIRE_STRUCT_RESULT_BITS_OFF`.
                        (Some(r), None)
                            if self.ctx.compilable.get()
                                && !crate::switches::on("KIRE_STRUCT_RESULT_BITS_OFF")
                                && let Some(p) = self.ctx.callee_proto(callee).or_else(|| {
                                    // (Through a function pointer's type too,
                                    // and on AArch64 a struct of 9 to 16 bytes
                                    // in x0 and x1, its first 8 bytes: MSVC
                                    // ARM64 SDL3's `x0_2 = (*SDL_joystick_drivers[w1]->GetDeviceGUID)(w21)`
                                    // of an `SDL_GUID`. Change 671,
                                    // `KIRE_PTR_STRUCT_ARGS_OFF`.)
                                    (!crate::switches::on("KIRE_PTR_STRUCT_ARGS_OFF"))
                                        .then(|| self.fn_ptr_proto(callee))
                                        .flatten()
                                })
                                && p.ret.kind == crate::decompile::proto::TKind::Aggregate
                                && (matches!(p.ret.size, 1 | 2 | 4 | 8)
                                    || (self.f.conv == crate::decompile::Conv::Aapcs64
                                        && (9..=16).contains(&p.ret.size)
                                        && self.ctx.callee_proto(callee).is_none()
                                        && self.all_float(&p.ret, 0) == Some(false)))
                                && p.ret_parts.is_empty()
                                && !p.ret.text.contains('[')
                                // (Or into a slot that is a number, libstdc++'s
                                // `__merge_without_buffer`: change 1074,
                                // `KIRE_STRUCT_RESULT_SLOT_OFF`.)
                                && match r {
                                    Loc::Stack(o, 4 | 8) => {
                                        !crate::switches::on("KIRE_STRUCT_RESULT_SLOT_OFF")
                                            && self.slot_type(*o).is_none_or(|t| {
                                                use crate::decompile::proto::TKind;
                                                matches!(t.kind, TKind::Int | TKind::Uint)
                                            })
                                    }
                                    Loc::Stack(..) => false,
                                    _ => true,
                                }
                                && self
                                    .c_type(&Expr::Loc(*r))
                                    .is_none_or(|t| t.kind != crate::decompile::proto::TKind::Aggregate) =>
                        {
                            let (name, _) = self.lvalue(r);
                            format!(
                                "{name} = ((union {{ {}; {} i_; }}){{ {call} }}).i_;",
                                p.ret.declare("s_").trim_end(),
                                int_type(p.ret.size.min(8) as u8, false)
                            )
                        }
                        // (An object made, and where it is: change 1093.)
                        (Some(r), None)
                            if !self.ctx.compilable.get()
                                && let Some(made) = call.strip_prefix("&(").and_then(|x| x.strip_suffix(')'))
                                && let Some((object, _)) = made.split_once(" = ") =>
                        {
                            format!("{made}; {} = &{object};", self.lvalue(r).0)
                        }
                        (Some(r), None) => format!("{} = {call};", self.lvalue(r).0),
                        // The runtime's rethrow (MSVC: no object, no
                        // type): `throw;`.
                        (None, None)
                            if (call == "_CxxThrowException(0, 0)"
                                || call == "__cxa_rethrow()")
                                && !crate::switches::on("KIRE_RETHROW_CALL") =>
                        {
                            "throw;".to_string()
                        }
                        // (The Itanium runtime's: the object, its type's
                        // `typeinfo`, its destructor. Change 1093.)
                        (None, None)
                            if self.callee(callee).split('@').next() == Some("__cxa_throw")
                                && args.len() >= 2
                                && !self.ctx.compilable.get()
                                && !self.ctx.rust
                                && !crate::switches::on("KIRE_RETHROW_CALL")
                                && let Some(ty) = crate::decompile::names::typeinfo_class(&self.expr(&args[1], 15)) =>
                        {
                            format!("throw *{}; /* {ty} */", self.expr(&args[0], 15))
                        }
                        (None, None)
                            if matches!(
                                self.callee(callee).as_str(),
                                "_CxxThrowException" | "CxxThrowException"
                            ) && args.len() >= 2
                                && !self.ctx.compilable.get()
                                && !crate::switches::on("KIRE_RETHROW_CALL") =>
                        {
                            let ti_addr = match &args[1] {
                                Expr::Const(a, _) | Expr::Global(a) => Some(*a),
                                _ => None,
                            };
                            if let Some(ty) = ti_addr.and_then(|a| self.msvc_throw_type(a)) {
                                let obj_s = self.expr(&args[0], 15);
                                let thrown = if let Some(inner) = obj_s.strip_prefix('&') {
                                    inner.to_string()
                                } else {
                                    format!("*{obj_s}")
                                };
                                format!("throw {thrown}; /* {ty} */")
                            } else {
                                format!("{call};")
                            }
                        }
                        (None, None)
                            if self.ctx.rust
                                && !self.ctx.compilable.get()
                                && {
                                    let cn = self.callee(callee);
                                    cn.contains("panic_bounds_check")
                                        || cn.contains("slice_end_index_len_fail")
                                        || cn.contains("slice_start_index_len_fail")
                                        || cn.contains("slice_index_order_fail")
                                        || cn.contains("slice_error_fail")
                                } =>
                        {
                            format!("{call}; // bounds check")
                        }
                        (None, None) => format!("{call};"),
                    }
                }
            }
            StmtKind::Asm { text, reads, writes } => {
                if text.starts_with("/*") {
                    text.clone()
                } else if text.starts_with("svc #")
                    && self.ctx.compilable.get()
                    && !crate::switches::on("KIRE_SVC_BARE")
                {
                    // 32-bit ARM's system call, C that compiles and does
                    // it: its registers bound (the number in r7, the
                    // arguments in r0-r6, the result in r0), change 597.
                    let mut set = String::new();
                    let mut ins = Vec::new();
                    for l in reads {
                        let (Loc::Reg(r) | Loc::Web(r, _)) = l else { continue };
                        // (Not a register nothing sets: what it holds then
                        // doesn't matter, and it has no variable.)
                        let set_here = self.f.params.iter().any(|(p, _)| p == l)
                            || self.f.blocks.iter().flat_map(|b| &b.stmts).any(|x| x.defs().contains(l));
                        if *r == 0 || !set_here {
                            continue;
                        }
                        set.push_str(&format!("register uint32_t a{r}_ __asm(\"r{r}\") = (uint32_t){}; ", self.expr(&Expr::Loc(*l), 15)));
                        ins.push(format!("\"r\"(a{r}_)"));
                    }
                    let r0 = reads.iter().find(|l| {
                        matches!(l, Loc::Reg(0) | Loc::Web(0, _))
                            && (self.f.params.iter().any(|(p, _)| p == *l)
                                || self.f.blocks.iter().flat_map(|b| &b.stmts).any(|x| x.defs().contains(l)))
                    });
                    let first = match r0 {
                        Some(l) => format!("(uint32_t){}", self.expr(&Expr::Loc(*l), 15)),
                        None => "0".into(),
                    };
                    let out = writes.iter().find(|l| matches!(l, Loc::Reg(0) | Loc::Web(0, _)));
                    let back = match out {
                        Some(l) => {
                            let v = self.lvalue(l).0;
                            format!(" {v} = (__typeof__({v}))a0_;")
                        }
                        None => String::new(),
                    };
                    format!(
                        "{{ register uint32_t a0_ __asm(\"r0\") = {first}; {set}__asm volatile(\"{}\" : \"+r\"(a0_) : {} : \"memory\");{back} }}",
                        escape(text),
                        ins.join(", ")
                    )
                } else {
                    format!("__asm(\"{}\");", escape(text))
                }
            }
            StmtKind::Branch(c, t, f) => {
                format!("if ({}) goto L_{t:x}; else goto L_{f:x};", self.expr(c, 0))
            }
            // (C that compiles: through a number, not a pointer, as a
            // pointer: `goto *(a1 & a1 >> 3)`, ARM glibc's hand-written
            // `bx`, "computed goto must be pointer type". Change 625.)
            StmtKind::IndirectJump(e, _)
                if self.ctx.compilable.get()
                    && !self.ptr_like(e)
                    && !crate::switches::on("KIRE_GOTO_NUMBER_OFF") =>
            {
                format!("goto *(void*)(uintptr_t)({});", self.expr(e, 0))
            }
            StmtKind::IndirectJump(e, _) => format!("goto *{};", self.expr(e, 15)),
            // (A struct of one register: the variable, or put together
            // here. Change 1003.)
            StmtKind::Return(Some(e)) if let Some(v) = self.struct_returned(e) => {
                format!("return {v};")
            }
            StmtKind::Return(Some(e)) if let Some(t) = self.enum_returned(e) => {
                format!("return {t};")
            }
            StmtKind::Return(Some(e)) => {
                // C that compiles: a vector variable returned as the
                // `double` (or number) the function gives: its low lane.
                let shape = self.ret_shape();
                if self.ret_mem_self().is_some() {
                    // (The struct the hidden pointer points at: the local
                    // itself, which C then builds where the caller's
                    // pointer points, leaving what the function doesn't
                    // store as it was, as the binary does. In Rust, `sret`
                    // callees do not return the hidden pointer in `rax`, so
                    // `rax` holds scratch; always return `{n}_value`.)
                    let n = self.param_name(0);
                    let v = self.expr(e, 15);
                    if self.ctx.rust || v == n {
                        format!("return {n}_value;")
                    } else {
                        format!("return *{v};")
                    }
                } else {
                    // (C that compiles: two results, `return {x, y}`, as the
                    // one type the header says, `pair_type`.)
                    let pair = match (e, self.f.returns, self.f.returns2) {
                        (Expr::Call(c, args), Some((a, _)), Some((b, _)))
                            if matches!(&**c, Callee::Named(n) if n == crate::decompile::passes::PAIR)
                                && args.len() == 2
                                && self.f.proto.is_none()
                                && self.ctx.compilable.get() =>
                        {
                            super::pair_type(&a, &b, self.f.full, self.pe_arm64()).map(|(t, shift)| {
                                let (x, y) = (self.expr(&args[0], 15), self.expr(&args[1], 15));
                                match shift {
                                    _ if t == super::PAIR_STRUCT => {
                                        format!("return __pair128_make((uint64_t){x}, (uint64_t){y});")
                                    }
                                    Some(k) => {
                                        let u = if k == 64 { "uint64_t" } else { "uint32_t" };
                                        format!("return ({t})({u}){x} | ({t})({u}){y} << {k};")
                                    }
                                    None => format!("return __builtin_complex((double){x}, (double){y});"),
                                }
                            })
                        }
                        _ => None,
                    };
                    match pair {
                        Some(p) => p,
                        None => match shape
                            .filter(|(size, _)| matches!(size, 4 | 8))
                            .and_then(|(size, float)| self.vec_scalar(e, size as u8, float))
                        {
                            // (A struct of two floats, in rax on Win64: 1005.)
                            Some(v)
                                if let Some(t) = self.f.proto.as_ref().map(|p| &p.ret).filter(|t| {
                                    t.kind == crate::decompile::proto::TKind::Aggregate && !t.text.contains("{...}")
                                }) =>
                            {
                                format!("return *({}*)&({}){{ {v} }};", t.text, int_type(t.size as u8, false))
                            }
                            Some(v) => format!("return {v};"),
                            None => match self.struct_from_pointer(e).or_else(|| self.struct_ret_bits(e)) {
                                Some(t) => t,
                                None => match self.int_result_widened(e) {
                                    Some(cast) => format!("return {cast}{};", self.expr(e, 15)),
                                    // (The low part of a sum given by a
                                    // function that returns that much: C
                                    // cuts it, `return a / b;`. Change
                                    // 1050, `KIRE_RETURN_CUT_TWICE`.)
                                    None if let Expr::Trunc(x, w @ (1 | 2)) = e
                                        && matches!(&**x, Expr::Bin(_, _, _, 4))
                                        && self.f.proto.as_ref().is_some_and(|p| {
                                            use crate::decompile::proto::TKind;
                                            p.ret.size == u32::from(*w)
                                                && matches!(p.ret.kind, TKind::Int | TKind::Uint)
                                                && !p.ret.text.to_ascii_lowercase().contains("bool")
                                        })
                                        && !self.ctx.rust
                                        && !crate::switches::on("KIRE_RETURN_CUT_TWICE") =>
                                    {
                                        format!("return {};", self.expr(x, 0))
                                    }
                                    // (A byte widened, by a function that
                                    // returns one.)
                                    None if let Expr::Zext(x, 1, _) = e
                                        && self.f.ret_decl.as_ref().is_some_and(|t| t.text == "uint8_t")
                                        && !crate::switches::on("KIRE_BYTE_CLEARED_KEPT") =>
                                    {
                                        format!("return {};", self.expr(x, 0))
                                    }
                                    None => format!("return {};", self.expr(e, 0)),
                                },
                            },
                        },
                    }
                }
            }
            // (A struct returned through memory the caller gives: the
            // struct, whether or not a caller reads the pointer.)
            StmtKind::Return(None) if self.ret_mem_self().is_some() => {
                format!("return {}_value;", self.param_name(0))
            }
            StmtKind::Return(None) => "return;".into(),
            StmtKind::NoReturn => {
                self.pending.extend(s.addrs.iter().copied());
                return;
            }
        };
        let text = match self.table_note(s) {
            Some(n) => format!("{text}  // {n}"),
            None => text,
        };
        // `v = 1; return v;`: `return 1;` (a constant, `v` of the type the
        // function returns, so nothing converts on the way).
        if let StmtKind::Return(Some(_)) = &s.kind
            && !crate::switches::on("KIRE_RETURN_FOLD_OFF")
            && let Some(v) = text
                .strip_prefix("return ")
                .and_then(|t| t.strip_suffix(';'))
            && let Some(value) = self.set_just_before(v)
        {
            self.dropped.push(v.to_string());
            let addrs = s.addrs.clone();
            self.retake_line(format!("return {value};"), &addrs);
            return;
        }
        // Rust `&str` literal materialized into two consecutive assignments
        // in either order: (`ptr = 0x...; len = N;` or `len = N; ptr = 0x...;`)
        // -> annotate `// "..."` in readability mode.
        let text = if self.rust_mode() && !text.contains("//") && let StmtKind::Assign(_, rhs) = &s.kind {
            if let Some(n) = self.const_u64(rhs, 0, false)
                && (2..=4096).contains(&n)
                && let Some(prev) = self.lines.last()
                && let Some(addr) = prev_hex_assign(prev, self.indent)
                && let Some(lit) = self.slice_str_at(addr, n)
            {
                format!("{text}  // \"{}\"", escape(&lit))
            } else if let Some(addr) = self.const_u64(rhs, 0, false)
                && addr > 0x1000
                && let Some(prev) = self.lines.last()
                && let Some(n) = prev_dec_assign(prev, self.indent)
                && (2..=4096).contains(&n)
                && let Some(lit) = self.slice_str_at(addr, n)
            {
                format!("{text}  // \"{}\"", escape(&lit))
            } else {
                text
            }
        } else {
            text
        };
        if self.rust_mode()
            && text == "unreachable!();"
            && self.lines.last().is_some_and(|l| l.trim() == "unreachable!();")
        {
            return;
        }
        self.line(text, &s.addrs);
    }

    /// The line just printed, when it is `v = k;` at this indent with `k` a
    /// number or a string, and `v` is declared with the type the function
    /// returns: `k`.
    fn set_just_before(&self, v: &str) -> Option<String> {
        if v.is_empty() || !v.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        let pad = "    ".repeat(self.indent);
        let last = self.lines.last()?.strip_prefix(&pad)?;
        let value = last
            .strip_prefix(v)?
            .strip_prefix(" = ")?
            .strip_suffix(';')?;
        let number = {
            let t = value.strip_prefix('-').unwrap_or(value);
            !t.is_empty()
                && (t.chars().all(|c| c.is_ascii_digit())
                    || t.strip_prefix("0x")
                        .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())))
        };
        let string = value.len() >= 2
            && value.starts_with('"')
            && value.ends_with('"')
            && !value[1..value.len() - 1].contains('"');
        if !(number || string) {
            return None;
        }
        // (Declared as the function returns; or a small number, which
        // any integer or floating type holds as it is; or a pointer
        // returned as a pointer.)
        let decl = format!(" {v};");
        let ty = self.lines.iter().take(64).find_map(|l| {
            if !l.starts_with("    ") || l.starts_with("     ") {
                return None;
            }
            l.trim_end()
                .strip_suffix(&decl)
                .map(|t| t.trim().to_string())
        })?;
        if ty.starts_with("struct ") || ty.starts_with("union ") || ty.contains('[') {
            return None;
        }
        let ret = self.ret_text.trim();
        let small = number && value.parse::<i64>().is_ok_and(|k| (0..=127).contains(&k));
        let pointers = ty.ends_with('*') && ret.ends_with('*');
        // (0 is a null pointer as well.)
        let declared = small && (!ret.ends_with('*') || value == "0") && ret != "void"
            || pointers
            || ty == ret;
        declared.then(|| value.to_string())
    }

    /// The statements of block `b` (a loop's step) as one expression
    /// (`i++, p += 16`), and their addresses; `None` when one of them
    /// doesn't print as a single assignment.
    fn step_text(&mut self, b: usize) -> Option<(String, Vec<u64>)> {
        let stmts: Vec<Stmt> = self.f.blocks[b]
            .stmts
            .iter()
            .filter(|s| !s.is_terminator() && !matches!(s.kind, StmtKind::Nop))
            .cloned()
            .collect();
        let mut addrs: Vec<u64> = self.f.blocks[b]
            .stmts
            .iter()
            .filter(|s| s.is_terminator() || matches!(s.kind, StmtKind::Nop))
            .flat_map(|s| s.addrs.iter().copied())
            .collect();
        let (lines, map, pending, indent) = (
            self.lines.len(),
            self.map.len(),
            self.pending.clone(),
            self.indent,
        );
        self.indent = 0;
        for s in &stmts {
            self.stmt(s);
        }
        let new: Vec<String> = self.lines.drain(lines..).collect();
        let got: Vec<(u64, u32)> = self.map.drain(map..).collect();
        let printed = std::mem::replace(&mut self.pending, pending);
        self.indent = indent;
        addrs.extend(got.iter().map(|x| x.0));
        addrs.extend(printed);
        let mut parts = Vec::new();
        for t in &new {
            let t = t.trim().strip_suffix(';')?;
            if t.contains(';') || t.contains("//") || t.contains('{') || t.is_empty() {
                return None;
            }
            parts.push(t.to_string());
        }
        // (Every statement printed one line; and not too many of them to
        // read as one.)
        if parts.len() != stmts.len() || parts.len() > 2 {
            return None;
        }
        Some((parts.join(", "), addrs))
    }

    /// A landing pad's code as lines, printed aside, without the runtime's
    /// own; region `k` taken as opened.
    fn handler_lines(&mut self, k: usize, body: &[Node]) -> Vec<String> {
        let save = self.lines.len();
        let map_save = self.map.len();
        let pending = self.pending.clone();
        let indent = self.indent;
        self.indent = 0;
        // (Taken as opened first: a handler inside its own region,
        // as gcc's in yaml-cpp's `Node::Node<char const*>`, came
        // back here for it without end, change 693.)
        self.tries_opened.insert(k);
        self.nodes(body);
        self.indent = indent;
        let lines = self
            .lines
            .split_off(save)
            .into_iter()
            .map(|l| l.trim_end().to_string())
            // (Not the runtime's: resuming, the exception's
            // register copied, `exc = rax;`.)
            .filter(|l| {
                let t = l.trim();
                !t.is_empty()
                    && !t.contains("Unwind_Resume(")
                    && !t.starts_with("//")
                    && t != "return;"
                    && !t.ends_with(" = rax;")
                    && !t.ends_with(" = x0;")
            })
            .collect();
        self.map.truncate(map_save);
        self.pending = pending;
        lines
    }

    /// Does a landing pad only end the program?
    fn only_terminates(&mut self, k: usize, body: &[Node]) -> bool {
        if body.len() > 3 {
            return false;
        }
        let lines = self.handler_lines(k, body);
        self.tries_opened.remove(&k);
        matches!(lines.as_slice(), [l] if {
            let name = l.trim().split('(').next().unwrap_or("");
            matches!(name, "__clang_call_terminate" | "_ZSt9terminatev" | "std::terminate" | "std__terminate")
        })
    }

    /// Protected ranges at a statement (its addresses): a `try` block
    /// that ends before it closed (with its clauses), one that starts at
    /// it opened. Only where each clause's code is at hand.
    pub(super) fn try_at(&mut self, addrs: &[u64]) {
        if addrs.is_empty() || self.try_regions.is_empty() {
            return;
        }
        while let Some(&(k, d, _)) = self.tries_open.last() {
            let r = &self.try_regions[k];
            if d == self.seq_depth && addrs.iter().all(|a| *a < r.begin || *a >= r.end) {
                self.close_try();
            } else {
                break;
            }
        }
        for k in 0..self.try_regions.len() {
            let r = &self.try_regions[k];
            if self.tries_opened.contains(&k)
                || !addrs.iter().any(|a| *a >= r.begin && *a < r.end)
                || !r
                    .clauses
                    .iter()
                    .all(|c| self.handler_nodes.contains_key(&c.1))
            {
                continue;
            }
            // The end of the program for an exception that would leave a
            // `noexcept` function (clang's `__clang_call_terminate`, GCC's
            // `std::terminate`): no `catch` of the source's. Said in one
            // line. Change 1010, `KIRE_NOEXCEPT_AS_CATCH`.
            if let [(what, t)] = r.clauses.as_slice()
                && r.pad.is_some()
                && what == "catch (...)"
                && !crate::switches::on("KIRE_NOEXCEPT_AS_CATCH")
                && let Some(b) = self.handler_nodes.get(t).cloned()
                && self.only_terminates(k, &b)
            {
                self.tries_opened.insert(k);
                self.line("// noexcept: an exception going through here ends the program".into(), &[]);
                self.dropped.push("exc".into());
                continue;
            }
            let r = &self.try_regions[k];
            // Destructors run while unwinding, no catch: said in one line,
            // with their code.
            if r.clauses.iter().all(|c| c.0 == "cleanup") {
                let body: Vec<Node> = r
                    .clauses
                    .iter()
                    .flat_map(|c| self.handler_nodes.get(&c.1).cloned().unwrap_or_default())
                    .collect();
                let lines = self.handler_lines(k, &body);
                if lines.len() <= 4
                    && lines.iter().all(|l| !l.ends_with('{') && l.trim() != "}" && !l.ends_with(':'))
                {
                    let what = if lines.is_empty() {
                        "nothing of the program's".to_string()
                    } else {
                        lines.iter().map(|l| l.trim()).collect::<Vec<_>>().join(" ")
                    };
                    // (Nothing to say of one that runs nothing.)
                    if !lines.is_empty() || crate::switches::on("KIRE_OPERATORS_AS_CALLS") {
                        self.line(
                            format!("// an exception going through here runs: {what}"),
                            &[],
                        );
                    }
                } else {
                    // (Longer, or with blocks of its own: a line each, as
                    // comments; nothing of it left out.)
                    self.line("// an exception going through here runs:".into(), &[]);
                    for l in &lines {
                        self.line(format!("//     {l}"), &[]);
                    }
                }
                // (The exception's variable, when nothing else names it.)
                self.dropped.push("exc".into());
                continue;
            }
            let open = if r.seh { "__try {" } else { "try {" };
            self.tries_opened.insert(k);
            self.line(open.into(), &[]);
            self.indent += 1;
            self.tries_open.push((k, self.seq_depth, self.lines.len()));
        }
    }

    /// The variables a clause keeps the address of what it caught in:
    /// given what `__cxa_begin_catch` gives, and nothing else anywhere.
    /// Change 1105, `KIRE_CAUGHT_BY_ADDRESS`. Of a clause without a name for
    /// it (`named`), `catch (...)`, those nothing reads.
    fn caught_in(&self, body: &[Node], pad: bool, named: bool) -> Vec<Loc> {
        if !pad || self.ctx.compilable.get() || crate::switches::on("KIRE_CAUGHT_BY_ADDRESS") {
            return Vec::new();
        }
        let mut blocks = Default::default();
        crate::decompile::structure::blocks_in(body, &mut blocks);
        let own = blocks.iter().flat_map(|&b| &self.f.blocks[b].stmts);
        let given: Vec<Loc> = own
            .chain(body.iter().filter_map(|n| if let Node::Stmt(s) = n { Some(s) } else { None }))
            .filter_map(|s| match &s.kind {
                StmtKind::Call { callee, ret: Some(l), .. }
                    if matches!(self.callee(callee).as_str(), "__cxa_begin_catch" | "___cxa_begin_catch") =>
                {
                    Some(*l)
                }
                _ => None,
            })
            .collect();
        let defs = |l: &Loc| {
            let all = self.f.blocks.iter().flat_map(|b| &b.stmts);
            all.filter(|s| s.defs().contains(l) && !matches!(&s.kind, StmtKind::Call { ret, .. } if ret.as_ref() != Some(l))).count()
        };
        let read = |l: &Loc| blocks.iter().flat_map(|&b| &self.f.blocks[b].stmts).any(|s| s.uses().contains(l));
        given.into_iter().filter(|l| defs(l) == 1 && (named || !read(l))).collect()
    }

    /// The innermost open `try` block closed: its clauses, each with its
    /// code (without the return to where the block goes on).
    fn close_try(&mut self) {
        let Some((k, _, body_start)) = self.tries_open.pop() else {
            return;
        };
        let body_end = self.lines.len();
        if body_end == body_start && body_start > 0 {
            self.indent = self.indent.saturating_sub(1);
            self.remove_lines(body_start - 1, body_start);
            return;
        }
        let r = self.try_regions[k].clone();
        self.indent = self.indent.saturating_sub(1);
        let mut finally: Vec<String> = Vec::new();
        let mut fin_header: Option<usize> = None;
        for (i, (what, t)) in r.clauses.iter().enumerate() {
            // (With the variable the runtime puts what it catches in.)
            let what = match r.objs.get(i).cloned().flatten() {
                Some((ty, o)) => {
                    let name = self.slot_name(o);
                    let sep = if ty.ends_with('&') || ty.ends_with('*') {
                        ""
                    } else {
                        " "
                    };
                    format!("catch ({ty}{sep}{name})")
                }
                // (Its filter's code, where it is one expression.)
                None if let Some(e) = self.filters.get(t).cloned() => {
                    let e = match &e {
                        Expr::Const(1, _) => "EXCEPTION_EXECUTE_HANDLER".to_string(),
                        Expr::Const(0, _) => "EXCEPTION_CONTINUE_SEARCH".to_string(),
                        e => self.expr(e, 0),
                    };
                    format!("__except ({e})")
                }
                None => what.clone(),
            };
            self.line(format!("}} {what} {{"), &[]);
            let header = self.lines.len() - 1;
            self.indent += 1;
            // (A landing pad's clause: what it catches as a variable.)
            let caught = r
                .pad
                .as_ref()
                .filter(|_| !crate::switches::on("KIRE_CAUGHT_OBJECT_OFF"))
                .and_then(|_| what.strip_prefix("catch (")?.strip_suffix(')'))
                .filter(|t| *t != "...")
                .map(|t| {
                    let t = t.trim_end_matches('&').trim().to_string();
                    let scalar = t.ends_with('*')
                        || matches!(
                            t.trim_start_matches("unsigned ")
                                .trim_start_matches("signed "),
                            "int"
                                | "char"
                                | "short"
                                | "long"
                                | "long long"
                                | "bool"
                                | "float"
                                | "double"
                                | "long double"
                                | "wchar_t"
                                | "char16_t"
                                | "char32_t"
                        );
                    let name = if scalar { "x" } else { "e" };
                    (t, name.to_string(), !scalar)
                });
            *self.catch_obj.borrow_mut() = caught.clone();
            self.catch_used.set(false);
            if what == "__finally" {
                fin_header = Some(header);
            }
            let mut body = self.handler_nodes.get(t).cloned().unwrap_or_default();
            while matches!(
                body.last(),
                Some(Node::Stmt(Stmt {
                    kind: StmtKind::Return(None),
                    ..
                }))
            ) {
                body.pop();
            }
            *self.catch_vars.borrow_mut() = self.caught_in(&body, r.pad.is_some(), caught.is_some());
            let before = self.lines.len();
            if let Some((sel, _)) = r.pad {
                self.in_pad_clause += 1;
                self.pad_sel.set(Some(sel));
            }
            self.nodes(&body);
            if r.pad.is_some() {
                self.in_pad_clause -= 1;
            }
            if let Some((t, name, class)) = self.catch_obj.borrow_mut().take()
                && self.catch_used.get()
            {
                let amp = if class { " &" } else { " " };
                let line = &mut self.lines[header];
                if let Some(i) = line.find("} catch (") {
                    line.truncate(i);
                    line.push_str(&format!("}} catch ({t}{amp}{name}) {{"));
                }
                // (The exception's variable, when nothing else reads it.)
                self.dropped.push("exc".into());
            }
            self.indent -= 1;
            // (The `__finally` code's own return, to whatever ran it, is the
            // block's end, not a return from the function: `return;` there
            // left the block abnormally, which clang compiles as undefined
            // (the recompiled code faulted at 0). Change 474,
            // `KIRE_FINALLY_RETURN_KEPT`.)
            if what == "__finally"
                && self.lines.len() > before
                && self.lines.last().is_some_and(|l| {
                    let l = l.trim();
                    // (Also with a value, in a function returning one, MSVC
                    // x64 Lua's `_pclose`: `return 0;` there made the
                    // function return 0. Change 541,
                    // `KIRE_FINALLY_RETURN_VALUE_KEPT`.)
                    l == "return;"
                        || (l.starts_with("return ")
                            && l.ends_with(';')
                            && !crate::switches::on("KIRE_FINALLY_RETURN_VALUE_KEPT"))
                })
                && !crate::switches::on("KIRE_FINALLY_RETURN_KEPT")
            {
                let n = self.lines.len();
                self.remove_lines(n - 1, n);
            }
            if what == "__finally" {
                finally = self.lines[before..]
                    .iter()
                    .map(|l| l.trim().to_string())
                    .collect();
            }
        }
        self.line("}".into(), &[]);
        // (The selector the landing pad tested: declared only if named.)
        if let Some((reg, _)) = r.pad {
            let name = self.reg(reg, self.f.full);
            self.dropped.push(name);
        }
        // A `__finally` block's copy on the normal path: at the end of the
        // protected code (taken out), or right after it (not printed).
        let n = finally.len();
        if n > 0
            && body_end >= body_start + n
            && self.lines[body_end - n..body_end]
                .iter()
                .map(|l| l.trim())
                .eq(finally.iter().map(String::as_str))
        {
            self.remove_lines(body_end - n, body_end);
            finally.clear();
        }
        // (x64 Windows: the `__finally` funclet runs only as an exception
        // goes through, the normal path running a copy of its own. Where
        // that copy isn't the very next lines (`line` takes them out), the
        // block is for that alone: `if (_abnormal_termination())`, or the
        // normal path ran both (MSVC x64's `__crt_seh_guarded_call`,
        // `LeaveCriticalSection` twice). Change 840,
        // `KIRE_FINALLY_ABNORMAL_OFF`.)
        self.finally_open = None;
        self.skipped.clear();
        if !finally.is_empty()
            && let Some(h) = fin_header
            && matches!(self.f.conv, crate::decompile::Conv::Win64 | crate::decompile::Conv::Aapcs64)
            && !crate::switches::on("KIRE_FINALLY_ABNORMAL_OFF")
        {
            self.finally_open = Some((h, self.lines.len() - 1));
        }
        self.skip_lines = finally.into();
    }

    /// The `__finally` blocks whose normal-path copy wasn't the very next
    /// lines (`finally_pending`): those followed, within a few lines, by
    /// the calls they make, in order (the copy, differing in a variable's
    /// name: `*arg_20` for `*a4`), run only for an exception. A block
    /// making no call, or not followed by its calls (clang's normal path
    /// calling the funclet), as before.
    pub(super) fn guard_finallies(&mut self) {
        let mut pending = std::mem::take(&mut self.finally_pending);
        pending.sort_unstable();
        // (ARM64: a copy on each way out, inside the block too, unless the
        // function calls the funclet itself. Change 1063.)
        let own_copies = self.f.conv == crate::decompile::Conv::Aapcs64
            && !self.f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                matches!(&s.kind, StmtKind::Call { callee: Callee::Addr(t), .. }
                    if self.f.try_regions.iter().any(|r| r.clauses.iter().any(|c| c.0 == "__finally" && c.1 == *t)))
            });
        while let Some((h, e)) = pending.pop() {
            if e >= self.lines.len()
                || !self.lines[h].trim_end().ends_with("__finally {")
                || self.lines[e].trim() != "}"
            {
                continue;
            }
            let body = called(&self.lines[h + 1..e]);
            if body.is_empty() {
                continue;
            }
            let end = (e + 1 + 2 * (e - h) + 2).min(self.lines.len());
            let after = called(&self.lines[e + 1..end]);
            if own_copies || after.len() >= body.len() && after[..body.len()] == body[..] {
                self.guard_finally(h, e);
                // (Two lines put in before the end of a block around it.)
                for p in &mut pending {
                    if p.1 > e {
                        p.1 += 2;
                    }
                }
            }
        }
    }

    /// C++ takes no jump into a `try` block or a handler from outside it,
    /// where the code of several landing pads joins, and none has a label
    /// twice. A handler's jump to the end of its own `try` block is to
    /// what follows both (`try { close(); } catch (...) { }`); one to code
    /// in another handler has that code itself (what it destroys, then
    /// `throw;`); a label in several clauses' copies of the same code is
    /// each copy's own. Change 1016, `KIRE_HANDLER_JUMPS_KEPT`.
    pub(super) fn join_handlers(&mut self) {
        let clause = |l: &str| l.trim_start().starts_with("} catch (") && l.ends_with('{');
        if !self.lines.iter().any(|l| clause(l)) || crate::switches::on("KIRE_HANDLER_JUMPS_KEPT") {
            return;
        }
        let depth = |l: &str| l.len() - l.trim_start().len();
        fn label(l: &str) -> Option<&str> {
            let n = l.trim().trim_end_matches(';').trim_end().strip_suffix(':')?;
            (n.starts_with("L_") && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).then_some(n)
        }
        fn jump(l: &str) -> Option<&str> {
            l.trim().strip_prefix("goto ")?.strip_suffix(';')
        }
        // (Where the block opened, or gone on with, at line `i` ends.)
        let end = |lines: &[String], i: usize| {
            let d = depth(&lines[i]);
            (i + 1..lines.len()).find(|&j| depth(&lines[j]) == d && lines[j].trim_start().starts_with('}'))
        };
        // The innermost handler line `i` is in: its header and its end.
        let handler = |lines: &[String], i: usize| {
            (0..i).rev().filter(|&h| clause(&lines[h])).find_map(|h| end(lines, h).filter(|&e| e > i).map(|e| (h, e)))
        };
        // To the end of the `try` block.
        let mut i = 0;
        while i < self.lines.len() {
            i += 1;
            if self.lines[i - 1].trim() != "try {" {
                continue;
            }
            let Some(e) = end(&self.lines, i - 1).filter(|&e| clause(&self.lines[e])) else { continue };
            let Some(n) = label(&self.lines[e - 1]).map(str::to_string) else { continue };
            let pad = self.lines[e - 1][..depth(&self.lines[e - 1])].to_string();
            let inner = depth(&self.lines[e]) + 4;
            self.remove_lines(e - 1, e);
            let mut at = e - 1;
            while clause(&self.lines[at]) {
                let Some(z) = end(&self.lines, at) else { break };
                if depth(&self.lines[z - 1]) == inner && jump(&self.lines[z - 1]) == Some(&n) {
                    self.remove_lines(z - 1, z);
                    at = z - 1;
                } else {
                    at = z;
                }
            }
            if self.lines.iter().any(|l| jump(l) == Some(&n)) {
                self.insert_line(at + 1, format!("{pad}{n}: ;"));
            }
        }
        // A label of each copy's own.
        let mut taken: std::collections::HashSet<String> = Default::default();
        let free = |taken: &std::collections::HashSet<String>, lines: &[String], n: &str| {
            (2..)
                .map(|k| format!("{n}_{k}"))
                .find(|m| !taken.contains(m) && !lines.iter().any(|l| label(l) == Some(m)))
                .unwrap_or_default()
        };
        let mut i = 0;
        while i < self.lines.len() {
            if let Some(n) = label(&self.lines[i]).map(str::to_string)
                && !taken.insert(n.clone())
                && let Some((h, e)) = handler(&self.lines, i)
            {
                let new = free(&taken, &self.lines, &n);
                for l in &mut self.lines[h..e] {
                    if jump(l) == Some(&n) {
                        *l = l.replace(&n, &new);
                    }
                }
                self.lines[i] = self.lines[i].replace(&n, &new);
                taken.insert(new);
            }
            i += 1;
        }
        // (A clause that names what it caught, `catch (Error &e) {`.)
        let names_it = |l: &str| l.trim().trim_start_matches("} catch (").trim_end_matches(") {").contains([' ', '&']);
        // To code in another handler.
        let most = self.lines.len() + self.lines.len() / 2 + 40;
        let mut i = 0;
        let mut rounds = 0;
        while i < self.lines.len() && rounds < 64 && self.lines.len() < most {
            i += 1;
            let g = i - 1;
            let Some(n) = jump(&self.lines[g]).map(str::to_string) else { continue };
            let Some(at) = self.lines.iter().position(|l| label(l) == Some(&n)) else { continue };
            let Some((h, e)) = handler(&self.lines, at) else { continue };
            let body = &self.lines[at + 1..e];
            // (One that only jumps on: from anywhere.)
            let on = matches!(body, [l] if jump(l).is_some_and(|m| m != n));
            if h < g && g < e || !on && (handler(&self.lines, g).is_none() || names_it(&self.lines[h])) {
                continue;
            }
            let inner = depth(&self.lines[h]) + 4;
            let ends = |l: &String| {
                let t = l.trim();
                depth(l) == inner && (t == "throw;" || t.starts_with("goto ") || t.starts_with("return"))
            };
            if depth(&self.lines[at]) + 4 != inner || body.len() > 24 || !body.last().is_some_and(ends) {
                continue;
            }
            let by = depth(&self.lines[g]) as i64 - inner as i64;
            let mut copy: Vec<String> = body.to_vec();
            let own: Vec<String> = copy.iter().filter_map(|l| label(l)).map(str::to_string).collect();
            for o in own {
                let new = free(&taken, &self.lines, &o);
                for l in &mut copy {
                    if label(l) == Some(&o) || jump(l) == Some(&o) {
                        *l = l.replace(&o, &new);
                    }
                }
                taken.insert(new);
            }
            self.lines[g] = String::new();
            for (k, l) in copy.iter().enumerate() {
                let l = if l.is_empty() {
                    String::new()
                } else {
                    format!("{:1$}{2}", "", (depth(l) as i64 + by).max(0) as usize, l.trim_start())
                };
                if k == 0 {
                    self.lines[g] = l;
                } else {
                    self.insert_line(g + k, l);
                }
            }
            rounds += 1;
            // (Again from here: the copy may jump on.)
            i = g;
        }
        // The labels nothing jumps to now.
        let mut i = 0;
        while i < self.lines.len() {
            if let Some(n) = label(&self.lines[i])
                && !self.lines.iter().any(|l| l.contains(&format!("goto {n};")))
                && !self.lines[i].trim_end().ends_with(';')
            {
                self.remove_lines(i, i + 1);
            } else {
                i += 1;
            }
        }
    }

    /// The `__finally` block from line `h` to its closing brace at `e`
    /// (from 0): its code under `if (_abnormal_termination())`.
    pub(super) fn guard_finally(&mut self, h: usize, e: usize) {
        let pad: String = self.lines[e].chars().take_while(|c| *c == ' ').collect();
        for l in &mut self.lines[h + 1..e] {
            if !l.is_empty() {
                l.insert_str(0, "    ");
            }
        }
        self.insert_line(e, format!("{pad}    }}"));
        self.insert_line(h + 1, format!("{pad}    if (_abnormal_termination()) {{"));
    }

    /// A line put in at `a` (from 0): what the map has on later lines
    /// moves with them.
    fn insert_line(&mut self, a: usize, text: String) {
        self.lines.insert(a, text);
        for m in &mut self.map {
            if m.1 as usize > a {
                m.1 += 1;
            }
        }
    }

    /// Lines `a..b` (from 0) taken out: what the map had on them goes to
    /// the line after them.
    fn remove_lines(&mut self, a: usize, b: usize) {
        self.lines.drain(a..b);
        let gone = (b - a) as u32;
        for m in &mut self.map {
            let n = m.1 as usize;
            if n > a && n <= b {
                m.1 = a as u32 + 1;
            } else if n > b {
                m.1 -= gone;
            }
        }
    }

    pub fn nodes(&mut self, nodes: &[Node]) {
        self.seq_depth += 1;
        self.nodes_in(nodes);
        // (A `try` block opened in this sequence ends with it.)
        while self
            .tries_open
            .last()
            .is_some_and(|&(_, d, _)| d == self.seq_depth)
        {
            self.close_try();
        }
        self.seq_depth -= 1;
    }

    fn nodes_in(&mut self, nodes: &[Node]) {
        // (After a return, a jump on to another function or a call that
        // doesn't return, what follows in the same sequence with no label
        // in it is reached by nothing in C: not printed. The structurer
        // copies a small shared tail into the branch that jumps to it
        // (x86 SDL3's `Win32OpenModeFromString`) and the original was
        // printed after the loop's `return`, 48 such functions in x86
        // SDL3. Not where `try` regions are, whose opening a skipped
        // statement could carry. Change 685, `KIRE_DEAD_TAIL_SHOWN`.)
        // (Nor in a function with other ways in than its entry, landing
        // pads among them.)
        let skip_dead = self.try_regions.is_empty()
            && self.f.entry_seeds.is_empty()
            && !crate::switches::on("KIRE_DEAD_TAIL_SHOWN");
        let mut ended = false;
        for n in nodes {
            if ended && skip_dead {
                // (A label no `goto` names isn't printed: no way in.)
                let gotos = self.gotos;
                // (A comment can open another way in: a landing pad, which
                // the unwinder enters.)
                match n {
                    Node::Label(b) if gotos.contains(b) => ended = false,
                    Node::Comment(_) => ended = false,
                    Node::Label(_) => {}
                    n if !has_label(std::slice::from_ref(n), &|b| gotos.contains(&b)) => continue,
                    _ => ended = false,
                }
            }
            if let Node::Stmt(s) = n
                && matches!(s.kind, StmtKind::Return(_) | StmtKind::NoReturn | StmtKind::Call { tail: true, .. })
            {
                ended = true;
            }
            if let Node::If(_, _, _, a) | Node::Loop(_, _, a) | Node::Switch(_, _, a) = n {
                self.try_at(a);
            }
            match n {
                Node::Label(b) => {
                    if self.gotos.contains(b) {
                        let start = self.f.blocks[*b].start;
                        self.indent = self.indent.saturating_sub(1);
                        self.line(format!("L_{start:x}:"), &[]);
                        self.indent += 1;
                    }
                }
                Node::Block(b) => {
                    let stmts = &self.f.blocks[*b].stmts;
                    let last = stmts.iter().rposition(|s| !matches!(s.kind, StmtKind::Nop));
                    for (i, s) in stmts.iter().enumerate() {
                        if Some(i) == last && s.is_terminator() {
                            // Printed by the structure (if, return, ...).
                            if matches!(s.kind, StmtKind::Jump(_)) {
                                self.pending.extend(s.addrs.iter().copied());
                            }
                            continue;
                        }
                        self.stmt(s);
                    }
                }
                Node::Stmt(s) => self.stmt(s),
                Node::If(c, t, e, addrs) => {
                    // `if (c) { do { ... } while (c); }`, the same test
                    // (as printed, without calls) before a loop the compiler
                    // turned round: `while (c) { ... }`, as written.
                    if (e.is_empty() || self.blank(e))
                        && !crate::switches::on("KIRE_GUARDED_DO_OFF")
                        && let Some((c2, body, la)) = self.guarded_do(t)
                        && !has_call(c)
                    {
                        let cond = self.expr(c, 0);
                        if cond == self.expr(c2, 0) {
                            let mut a = addrs.clone();
                            a.extend(la.iter().copied());
                            if self.rust_mode() {
                                self.line(format!("while {cond} {{"), &a);
                            } else if self.go_mode() {
                                self.line(format!("for {cond} {{"), &a);
                            } else {
                                self.line(format!("while ({cond}) {{"), &a);
                            }
                            self.indent += 1;
                            self.nodes(body);
                            self.indent -= 1;
                            self.line("}".into(), &[]);
                            self.nodes(e);
                            continue;
                        }
                    }
                    if self.rust_mode() || self.go_mode() {
                        self.line(format!("if {} {{", self.expr(c, 0)), addrs);
                    } else {
                        self.line(format!("if ({}) {{", self.expr(c, 0)), addrs);
                    }
                    self.indent += 1;
                    self.nodes(t);
                    self.indent -= 1;
                    if e.is_empty() || self.blank(e) {
                        self.line("}".into(), &[]);
                        self.nodes(e);
                    } else if let [Node::If(..)] = e.as_slice()
                        && let Node::If(c2, t2, e2, a2) = &e[0]
                    {
                        // else if
                        if self.rust_mode() || self.go_mode() {
                            self.line(format!("}} else if {} {{", self.expr(c2, 0)), a2);
                        } else {
                            self.line(format!("}} else if ({}) {{", self.expr(c2, 0)), a2);
                        }
                        self.indent += 1;
                        self.nodes(t2);
                        self.indent -= 1;
                        if e2.is_empty() {
                            self.line("}".into(), &[]);
                        } else {
                            self.line("} else {".into(), &[]);
                            self.indent += 1;
                            self.nodes(e2);
                            self.indent -= 1;
                            self.line("}".into(), &[]);
                        }
                    } else {
                        self.line("} else {".into(), &[]);
                        self.indent += 1;
                        self.nodes(e);
                        self.indent -= 1;
                        self.line("}".into(), &[]);
                    }
                }
                Node::Loop(LoopKind::For(c, l), body, addrs) => {
                    if self.rust_mode() {
                        let kind = match c {
                            Some(c) => LoopKind::While(c.clone()),
                            None => LoopKind::Forever,
                        };
                        let mut body = crate::decompile::structure::unfold(body.clone(), *l);
                        if matches!(body.last(), Some(Node::Continue)) {
                            body.pop();
                        }
                        self.nodes(&[Node::Loop(kind, body, addrs.clone())]);
                        continue;
                    }
                    let Some((step, mut a)) = self.step_text(*l) else {
                        // (A step that doesn't print as one expression: in
                        // the body where the loop goes round.)
                        let kind = match c {
                            Some(c) => LoopKind::While(c.clone()),
                            None => LoopKind::Forever,
                        };
                        let body = crate::decompile::structure::unfold(body.clone(), *l);
                        self.nodes(&[Node::Loop(kind, body, addrs.clone())]);
                        continue;
                    };
                    a.extend(addrs.iter().copied());
                    let c = c.as_ref().map(|c| self.expr(c, 0)).unwrap_or_default();
                    // The loop variable's first value, set on the line just
                    // before (`ci = L->ci; for (; ci != 0; ci = ci->previous)`):
                    // the loop's own (`for (ci = L->ci; ...)`), on that line.
                    let init = self.for_init(&c, &step);
                    let sep = if c.is_empty() { "" } else { " " };
                    match init {
                        Some(init) if self.go_mode() => {
                            self.retake_line(format!("for {init};{sep}{c}; {step} {{"), &a)
                        }
                        None if self.go_mode() => {
                            self.line(format!("for ;{sep}{c}; {step} {{"), &a)
                        }
                        Some(init) => {
                            self.retake_line(format!("for ({init};{sep}{c}; {step}) {{"), &a)
                        }
                        None => self.line(format!("for (;{sep}{c}; {step}) {{"), &a),
                    }
                    self.indent += 1;
                    self.nodes(body);
                    self.indent -= 1;
                    self.line("}".into(), &[]);
                }
                Node::Loop(LoopKind::DoStep(c, l), body, addrs) => {
                    if self.rust_mode() || self.go_mode() {
                        let mut b = crate::decompile::structure::unfold(body.clone(), *l);
                        if matches!(b.last(), Some(Node::Continue)) {
                            b.pop();
                        }
                        let head = if self.go_mode() { "for {" } else { "loop {" };
                        self.line(head.into(), &[]);
                        self.indent += 1;
                        self.nodes(&b);
                        self.line(format!("if {} {{ break; }}", self.negated_cond_text(c)), addrs);
                        self.indent -= 1;
                        self.line("}".into(), &[]);
                        continue;
                    }
                    let cond = self.expr(c, 0);
                    let Some((step, mut a)) = self.step_text(*l) else {
                        let mut b = crate::decompile::structure::unfold(body.clone(), *l);
                        // (The test after the step, at the end.)
                        if matches!(b.last(), Some(Node::Continue)) {
                            b.pop();
                        }
                        self.line("do {".into(), &[]);
                        self.indent += 1;
                        self.nodes(&b);
                        self.indent -= 1;
                        self.line(format!("}} while ({cond});"), addrs);
                        continue;
                    };
                    a.extend(addrs.iter().copied());
                    self.line("do {".into(), &[]);
                    self.indent += 1;
                    self.nodes(body);
                    self.indent -= 1;
                    let test = if step.is_empty() {
                        cond
                    } else {
                        fold_step(&step, &cond).unwrap_or_else(|| format!("({step}, {cond})"))
                    };
                    self.line(format!("}} while ({test});"), &a);
                }
                Node::Loop(kind, body, addrs) => {
                    match kind {
                        LoopKind::Forever => {
                            let h = if self.rust_mode() {
                                "loop {"
                            } else if self.go_mode() {
                                "for {"
                            } else {
                                "while (true) {"
                            };
                            self.line(h.into(), addrs);
                        }
                        LoopKind::While(c) => {
                            if self.rust_mode() {
                                self.line(format!("while {} {{", self.expr(c, 0)), addrs);
                            } else if self.go_mode() {
                                self.line(format!("for {} {{", self.expr(c, 0)), addrs);
                            } else {
                                self.line(format!("while ({}) {{", self.expr(c, 0)), addrs);
                            }
                        }
                        LoopKind::DoWhile(_) => {
                            let h = if self.rust_mode() {
                                "loop {"
                            } else if self.go_mode() {
                                "for {"
                            } else {
                                "do {"
                            };
                            self.line(h.into(), &[]);
                        }
                        LoopKind::For(..) | LoopKind::DoStep(..) => unreachable!(),
                    }
                    self.indent += 1;
                    self.nodes(body);
                    match kind {
                        LoopKind::DoWhile(c) if self.rust_mode() || self.go_mode() => {
                            self.line(format!("if {} {{ break; }}", self.negated_cond_text(c)), addrs);
                            self.indent -= 1;
                            self.line("}".into(), &[]);
                        }
                        LoopKind::DoWhile(c) => {
                            self.indent -= 1;
                            self.line(format!("}} while ({});", self.expr(c, 0)), addrs);
                        }
                        _ => {
                            self.indent -= 1;
                            self.line("}".into(), &[]);
                        }
                    }
                }
                Node::Switch(v, cases, addrs) => {
                    // (A jump table's switch on a byte or register set just
                    // before from a value less a constant: on that.)
                    let jt = self.f.blocks.iter().position(|bl| {
                        bl.stmts.last().is_some_and(|st| {
                            matches!(st.kind, StmtKind::IndirectJump(..))
                                && !self.f.sparse.contains_key(&bl.start)
                                && st.addrs.first().is_some_and(|a| addrs.contains(a))
                        })
                    });
                    let v0 = v;
                    let biased;
                    // (Its own statement just before, `ecx -= 11;`, taken
                    // into the switch: that line becomes the switch's.)
                    let mut retake = false;
                    let v = match jt {
                        Some(b) => {
                            let n = match &self.f.blocks[b].stmts.last().map(|s| &s.kind) {
                                Some(StmtKind::IndirectJump(_, t)) => t.len(),
                                _ => 0,
                            };
                            biased = match self.own_bias(b, v, n) {
                                Some(x) => {
                                    retake = true;
                                    x
                                }
                                None => {
                                    let x = crate::decompile::structure::biased_byte(
                                        self.f,
                                        b,
                                        v.clone(),
                                        n,
                                    );
                                    // (The variable set just before for
                                    // the table and read by nothing else,
                                    // `eax = e->k - 9;`: that line goes.)
                                    if x != *v
                                        && !crate::switches::on("KIRE_SWITCH_OWN_BIAS_OFF")
                                        && let Some((l, _)) = table_var(v)
                                        && self.def_before_table(b, l).is_some()
                                    {
                                        retake = true;
                                    }
                                    x
                                }
                            };
                            &biased
                        }
                        None => v,
                    };
                    // On a value less a constant (a jump table from 0,
                    // `switch (c - 97)`): on the value, the constant added
                    // back to each case (`case 'a':`), as the source has it.
                    let w = v.width().clamp(1, 8);
                    let (v, bias) = match v {
                        Expr::Bin(BinOp::Sub, x, k, _)
                            if matches!(**k, Expr::Const(..))
                                && x.width() == w
                                && !crate::switches::on("KIRE_SWITCH_BIAS_OFF") =>
                        {
                            let Expr::Const(c, _) = **k else {
                                unreachable!()
                            };
                            (&**x, c)
                        }
                        Expr::Bin(BinOp::Add, x, k, _)
                            if matches!(**k, Expr::Const(..))
                                && x.width() == w
                                && !crate::switches::on("KIRE_SWITCH_BIAS_OFF") =>
                        {
                            let Expr::Const(c, _) = **k else {
                                unreachable!()
                            };
                            (&**x, c.wrapping_neg())
                        }
                        v => (v, 0),
                    };
                    // (A byte's value: printable cases as characters.)
                    // (Or the constant and every case printable: a
                    // character's, read as an `int`, `tolower(c) - 'a'`.)
                    let printable = |x: u64| (0x20..0x7f).contains(&x);
                    // (A constant below a space, `x - 5`: numbers.)
                    // (A byte's own values, tests made a `switch`: characters
                    // when one is a sign, `'$'`; not letters' numbers alone,
                    // PCRE2's opcodes.)
                    // (Or a variable declared a byte, read in a register.)
                    let one_byte = match v {
                        Expr::Zext(_, 1, _) | Expr::Sext(_, 1, _) => true,
                        Expr::Loc(l) => self.lvalue(l).1 == 1,
                        Expr::Trunc(x, _) => matches!(&**x, Expr::Loc(l) if self.lvalue(l).1 == 1),
                        _ => w == 1,
                    };
                    let tested = bias == 0
                        && one_byte
                        && !super::exprs::masked(v)
                        && jt.is_none()
                        && cases
                            .iter()
                            .flat_map(|c| &c.0)
                            .all(|&k| printable(k) || matches!(k, 0 | 9..=13 | 27))
                        && cases
                            .iter()
                            .flat_map(|c| &c.0)
                            .any(|&k| matches!(k, 0x20..=0x2f | 0x3a..=0x40 | 0x5b | 0x5c | 0x7b));
                    let byte = tested || printable(bias)
                        && (matches!(
                            v,
                            Expr::Zext(_, 1, _) | Expr::Sext(_, 1, _) | Expr::Load(_, 1, false)
                        ) || cases
                            .iter()
                            .flat_map(|c| &c.0)
                            .all(|&k| printable(k.wrapping_add(bias))));
                    // (On a narrow value widened, every case fitting it: on
                    // the value, `switch ((uint16_t)wparam)`, as C
                    // promotes it anyway.)
                    // (A part of a value cut off: unsigned, as zero-extended;
                    // anything else whichever way it prints, so the cases
                    // below its sign bit.)
                    let shown = match v {
                        Expr::Zext(inner, f, _) if *f < w => {
                            let bits =
                                *f as u32 * 8 - u32::from(!matches!(**inner, Expr::Trunc(..)));
                            cases
                                .iter()
                                .flat_map(|c| &c.0)
                                .all(|&k| {
                                    crate::decompile::ir::mask(k.wrapping_add(bias), w)
                                        < 1u64 << bits
                                })
                                .then(|| match &**inner {
                                    Expr::Trunc(x, f) => {
                                        let cast = format!("({})", super::int_type(*f, false));
                                        // (Its low bytes are the low bytes of what was cut
                                        // or widened to it: `(uint8_t)edx`, not
                                        // `(uint8_t)(uint32_t)edx`.)
                                        let mut x: &Expr = x;
                                        while !crate::switches::on("KIRE_SWITCH_CAST_TWICE") {
                                            match x {
                                                Expr::Trunc(y, m) | Expr::Zext(y, m, _) | Expr::Sext(y, m, _)
                                                    if *m >= *f && y.width() >= *f =>
                                                {
                                                    x = y
                                                }
                                                _ => break,
                                            }
                                        }
                                        let mut t = self.expr(x, 15);
                                        // (A variable or memory widened as it prints,
                                        // `(uint32_t)edx`: the variable.)
                                        if !crate::switches::on("KIRE_SWITCH_CAST_TWICE")
                                            && let Some(close) = t.find(')')
                                            && let Some(bits) = t[1..close]
                                                .strip_prefix("uint")
                                                .or_else(|| t[1..close].strip_prefix("int"))
                                                .and_then(|r| r.strip_suffix("_t"))
                                                .and_then(|r| r.parse::<u32>().ok())
                                            && t.starts_with('(')
                                            && bits >= *f as u32 * 8
                                            && {
                                                let rest = &t[close + 1..];
                                                rest.starts_with("*(")
                                                    || (!rest.is_empty()
                                                        && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                                            }
                                        {
                                            t = t[close + 1..].to_string();
                                        }
                                        // (Not cast twice, `(uint8_t)(uint8_t)a2->f_8`, nor
                                        // its signed twin first. Change 547,
                                        // `KIRE_SWITCH_CAST_TWICE`.)
                                        let signed = format!("({})", super::int_type(*f, true));
                                        if crate::switches::on("KIRE_SWITCH_CAST_TWICE") {
                                            format!("{cast}{t}")
                                        } else if t.starts_with(&cast) {
                                            t
                                        } else if let Some(rest) = t.strip_prefix(&signed) {
                                            format!("{cast}{rest}")
                                        } else {
                                            format!("{cast}{t}")
                                        }
                                    }
                                    x => self.expr(x, 0),
                                })
                        }
                        _ => None,
                    };
                    // (C that compiles: a pointer switched on (a member
                    // typed `void*` that also holds small numbers, ARM
                    // glibc's `psiginfo`) as the number it is. Change 625,
                    // `KIRE_SWITCH_POINTER_OFF`.)
                    let shown = shown.or_else(|| {
                        (self.ctx.compilable.get()
                            && !crate::switches::on("KIRE_SWITCH_POINTER_OFF")
                            && {
                                let pointer = |e: &Expr| {
                                    self.c_type(e).is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
                                };
                                // (Less the first case's number too, `switch
                                // ((char*)r7 - 165)`. Change 1025.)
                                pointer(v)
                                    || matches!(v, Expr::Bin(BinOp::Add | BinOp::Sub, a, k, _)
                                        if matches!(**k, Expr::Const(..)) && pointer(a))
                            })
                        .then(|| format!("(intptr_t){}", self.expr(v, 15)))
                    });
                    let sw_expr = shown.unwrap_or_else(|| self.expr(v, 0));
                    let head = if self.go_mode() {
                        format!("switch {sw_expr} {{")
                    } else {
                        format!("switch ({sw_expr}) {{")
                    };
                    if retake {
                        if let Some((l, _)) = table_var(v0) {
                            // (The bare name, without a cast.)
                            let name = self.expr(&Expr::Loc(l), 0);
                            let name = name.rsplit(')').next().unwrap_or(&name).to_string();
                            self.dropped.push(name);
                        }
                        self.retake_line(head, addrs);
                    } else {
                        self.line(head, addrs);
                    }
                    // On errno or a library function's result: its constants
                    // by name (`case EINTR:`).
                    let src = (!self.ctx.compilable.get())
                        .then(|| self.value_source(v, 0))
                        .flatten();
                    let switched = v;
                    for (vals, body) in cases {
                        // (Case values are sign-extended constants.)
                        let labels: Vec<String> = if vals.is_empty() {
                            vec!["default:".to_string()]
                        } else {
                            vals.iter()
                                .map(|&v| {
                                    // (Back to the value's width, sign-extended
                                    // as the cases are.)
                                    let v = if bias == 0 {
                                        v
                                    } else {
                                        let b = 8 * w as u32;
                                        let x = v.wrapping_add(bias);
                                        if b >= 64 {
                                            x
                                        } else {
                                            (((x << (64 - b)) as i64) >> (64 - b)) as u64
                                        }
                                    };
                                    if let Some(t) = self.enumerator(switched, v, w) {
                                        return format!("case {t}:");
                                    }
                                    if let Some(t) = self.command_note(switched, v) {
                                        return format!("case {v}: /* {t} */");
                                    }
                                    if byte && (0x20..0x7f).contains(&v) {
                                        let c = v as u8 as char;
                                        return match c {
                                            '\\' => "case '\\\\':".to_string(),
                                            '\'' => "case '\\'':".to_string(),
                                            c => format!("case '{c}':"),
                                        };
                                    }
                                    if let Some(t) = src.as_deref().and_then(|s| {
                                        crate::decompile::consts::symbolic_ret(
                                            s,
                                            v,
                                            w,
                                            self.ctx.platform,
                                        )
                                    }) {
                                        format!("case {t}:")
                                    } else if let Some(t) = (!self.ctx.compilable.get())
                                        .then(|| {
                                            crate::decompile::consts::windows_status(
                                                v,
                                                w,
                                                self.ctx.platform,
                                            )
                                        })
                                        .flatten()
                                    {
                                        // (A Windows exception code: by
                                        // name; C that compiles has no
                                        // header for it.)
                                        format!("case {t}:")
                                    } else if (v as i64).unsigned_abs() >= 0x10000
                                        && !crate::switches::on("KIRE_CASE_HEX_OFF")
                                    {
                                        // (A code, a flag word: in hex, at
                                        // the value's width, `0xc000008d`.)
                                        let m = if w >= 8 {
                                            u64::MAX
                                        } else {
                                            (1u64 << (8 * w as u32)) - 1
                                        };
                                        format!("case {:#x}:", v & m)
                                    } else if (v as i64) < 0 {
                                        format!("case {}:", v as i64)
                                    } else {
                                        format!("case {v}:")
                                    }
                                })
                                .collect()
                        };
                        self.line(labels.join(" "), &[]);
                        self.indent += 1;
                        self.nodes(body);
                        self.indent -= 1;
                    }
                    self.line("}".into(), &[]);
                }
                Node::Break => self.line("break;".into(), &[]),
                // C that compiles: code nothing reaches is left out (after a
                // call that doesn't return, the stack isn't known there).
                Node::Comment(c)
                    if self.ctx.compilable.get() && c.starts_with("not reached from the entry") =>
                {
                    self.line("// (code not reached from the entry left out)".into(), &[]);
                    break;
                }
                Node::Comment(c) => self.line(format!("// {c}"), &[]),
                Node::Continue => self.line("continue;".into(), &[]),
                Node::Goto(b) => {
                    let start = self.f.blocks[*b].start;
                    self.line(format!("goto L_{start:x};"), &[]);
                }
            }
        }
    }
}

impl Printer<'_> {
    /// The `do { ... } while (c)` alone in an `if`'s branch (nothing else
    /// there that prints): its test, body and addresses.
    fn guarded_do<'n>(&self, t: &'n [Node]) -> Option<(&'n Expr, &'n [Node], &'n [u64])> {
        let mut found = None;
        for (i, n) in t.iter().enumerate() {
            match n {
                Node::Loop(LoopKind::DoWhile(c), body, a) if found.is_none() => {
                    found = Some((c, body.as_slice(), a.as_slice()))
                }
                _ if self.blank(std::slice::from_ref(&t[i])) => {}
                _ => return None,
            }
        }
        found
    }
}

/// The variable a jump table's switch is on, all of it or its low byte
/// (with the byte's width as read).
fn table_var(v: &Expr) -> Option<(Loc, Option<u8>)> {
    match v {
        Expr::Loc(l) => Some((*l, None)),
        Expr::Zext(t, 1, w) => match &**t {
            Expr::Trunc(x, 1) => match &**x {
                Expr::Loc(l) => Some((*l, Some(*w))),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

/// Whether an expression calls something (its value may differ each time).
fn has_call(e: &Expr) -> bool {
    let mut call = false;
    e.walk(&mut |x| {
        if matches!(x, Expr::Call(..)) {
            call = true;
        }
    });
    call
}

impl Printer<'_> {
    /// A jump table's switch on a variable that its own statement, the line
    /// just printed, made less a constant (`ecx -= 11; switch (ecx)`, as
    /// `sub ecx, 11` before the table): the switch on the value less the
    /// constant (`ecx - 11`, or its byte), so the cases read as the source
    /// has them (`case 11:`) and that line goes. Only where nothing but the
    /// tests on the way to the table reads the new value, and no case
    /// does. `jt`: the table's block, `n`: its entries.
    fn own_bias(&mut self, jt: usize, v: &Expr, n: usize) -> Option<Expr> {
        if crate::switches::on("KIRE_SWITCH_OWN_BIAS_OFF")
            || crate::switches::on("KIRE_SWITCH_BIAS_OFF")
        {
            return None;
        }
        let (l, byte_w) = table_var(v)?;
        let st = self.def_before_table(jt, l)?;
        let StmtKind::Assign(_, e) = &st.kind else {
            return None;
        };
        let inner = match e {
            Expr::Zext(x, 4, 8) => &**x,
            e => e,
        };
        let (a, c) = match inner {
            Expr::Bin(BinOp::Sub, a, k, _) => match **k {
                Expr::Const(c, _) => (a, c),
                _ => return None,
            },
            Expr::Bin(BinOp::Add, a, k, _) => match **k {
                Expr::Const(c, _) => (a, c.wrapping_neg()),
                _ => return None,
            },
            _ => return None,
        };
        let own = match &**a {
            Expr::Loc(x) => *x == l,
            Expr::Trunc(x, 4) => **x == Expr::Loc(l),
            _ => false,
        };
        if !own {
            return None;
        }
        // The value as the switch reads it, less the constant.
        match byte_w {
            Some(w) => {
                let c = c & 0xff;
                if c == 0 || c as usize + n > 256 {
                    return None;
                }
                let byte = Expr::Zext(Box::new(Expr::trunc(Expr::Loc(l), 1)), 1, w);
                Some(Expr::Bin(
                    BinOp::Sub,
                    Box::new(byte),
                    Box::new(Expr::Const(c, w)),
                    w,
                ))
            }
            // (As a subtraction of the constant at the value's width:
            // `ecx + -32` is `ecx - 32`.)
            None => {
                let w = inner.width().clamp(1, 8);
                let mask = if w >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (8 * w as u32)) - 1
                };
                Some(Expr::Bin(
                    BinOp::Sub,
                    a.clone(),
                    Box::new(Expr::Const(c & mask, w)),
                    w,
                ))
            }
        }
    }

    /// The statement setting `l` on the way to the jump table `jt`, when it
    /// is the line just printed, nothing but the tests on the way reads
    /// what it sets, and no way off that path (a range check's default, a
    /// case) does: a line the switch can take the place of.
    fn def_before_table(&mut self, jt: usize, l: Loc) -> Option<Stmt> {
        let f = self.f;
        let mut bi = jt;
        let mut path = vec![jt];
        let mut def: Option<(usize, usize)> = None;
        'walk: for _ in 0..4 {
            let stmts = &f.blocks[bi].stmts;
            for (si, st) in stmts.iter().enumerate().rev() {
                if st.defs().contains(&l) {
                    def = Some((bi, si));
                    break 'walk;
                }
                // (Read on the way only by the tests.)
                if !st.is_terminator() && st.uses().contains(&l) {
                    return None;
                }
            }
            match f.blocks[bi].preds.as_slice() {
                [p] => {
                    bi = *p;
                    path.push(bi);
                }
                _ => return None,
            }
        }
        let (db, si) = def?;
        let st = f.blocks[db].stmts[si].clone();
        // That statement is the line just printed.
        let (n0, m0, pend) = (self.lines.len(), self.map.len(), self.pending.clone());
        self.stmt(&st);
        let printed: Vec<String> = self.lines.drain(n0..).collect();
        self.map.truncate(m0);
        self.pending = pend;
        if printed.len() != 1 || self.lines.last() != printed.first() {
            return None;
        }
        let live = crate::decompile::passes::liveness(f).0;
        for &b in &path {
            for &s in &f.blocks[b].succs {
                if !path.contains(&s) && live[s].contains(&l) {
                    return None;
                }
            }
        }
        Some(st)
    }

    /// The line just printed, at this indent, when it sets the variable a
    /// `for` loop's step changes and its test reads (`x = e;`): `x = e`,
    /// taken off (`retake_line` prints in its place).
    fn for_init(&mut self, cond: &str, step: &str) -> Option<String> {
        if crate::switches::on("KIRE_FOR_INIT_OFF") {
            return None;
        }
        let pad = "    ".repeat(self.indent);
        let last = self.lines.last()?;
        let text = last.strip_prefix(&pad)?;
        if text.starts_with(char::is_whitespace) {
            return None;
        }
        let body = text.strip_suffix(';')?;
        let (var, value) = body.split_once(" = ")?;
        let word = |t: &str| {
            t.match_indices(var).any(|(i, _)| {
                let before = t[..i].chars().next_back();
                let after = t[i + var.len()..].chars().next();
                let id = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                !id(before) && !id(after)
            })
        };
        let plain = |t: &str| t.chars().all(|c| c.is_alphanumeric() || c == '_');
        if !plain(var)
            || value.contains([';', '{', '}'])
            || value.contains("//")
            || !step.starts_with(var)
            || !word(cond)
        {
            return None;
        }
        Some(body.to_string())
    }

    /// Print `text` in place of the line just printed (keeping that line's
    /// addresses, now this one's).
    /// The size of what the function gives and whether it is a float:
    /// its prototype's, else the declared result's; with neither, a
    /// vector register's result is the `double` the signature says (an
    /// AArch64 function that leaves a whole vector in v0).
    fn ret_shape(&self) -> Option<(usize, bool)> {
        let ret = self.f.proto.as_ref().map(|p| p.ret.clone()).or_else(|| self.f.ret_decl.clone());
        match ret {
            Some(t) => Some((t.size as usize, t.kind == crate::decompile::proto::TKind::Float)),
            None => match self.f.returns {
                Some((Loc::Reg(r), _))
                    if r >= 16
                        && self.f.returns2.is_none()
                        && !crate::switches::on("KIRE_VECTOR_RETURN_LANE_OFF") =>
                {
                    Some((8, true))
                }
                _ => None,
            },
        }
    }

    /// C that compiles, a 64-bit machine: a function giving a 64-bit value
    /// returns what a library function giving an `int` left (no `movsxd`
    /// between: the machine's 32-bit result, its upper half zeros): the
    /// cast that keeps it so (`(char*)(uintptr_t)(uint32_t)`), where C would
    /// widen the `int` with its sign. clang leaves a static function's
    /// result no caller reads as the last call's (xz's `progress_sizes`
    /// returning `snprintf`'s). Change 859, `KIRE_INT_RESULT_ZEXT_OFF`.
    fn int_result_widened(&self, e: &Expr) -> Option<String> {
        use crate::decompile::proto::TKind;
        if !self.ctx.compilable.get() || self.f.full != 8 || crate::switches::on("KIRE_INT_RESULT_ZEXT_OFF") {
            return None;
        }
        let Expr::Call(c, _) = e else { return None };
        if !matches!(&**c, Callee::Named(_)) {
            return None;
        }
        let ret = self.f.proto.as_ref().map(|p| p.ret.clone()).or_else(|| self.f.ret_decl.clone())?;
        if ret.size != 8 || !matches!(ret.kind, TKind::Int | TKind::Uint | TKind::Pointer) {
            return None;
        }
        let t = crate::decompile::typing::expr_type(self, e)?;
        if t.size != 4 || t.kind != TKind::Int {
            return None;
        }
        Some(if ret.kind == TKind::Pointer {
            format!("({})(uintptr_t)(uint32_t)", ret.text)
        } else {
            format!("({})(uint32_t)", ret.text)
        })
    }

    /// The width of the float the function gives (4 or 8), if it gives one.
    fn ret_float_width(&self) -> Option<u8> {
        match self.ret_shape()? {
            (4, true) => Some(4),
            (8, true) => Some(8),
            _ => None,
        }
    }

    fn retake_line(&mut self, text: String, addrs: &[u64]) {
        self.lines.pop();
        let n = self.lines.len() as u32 + 1;
        self.lines
            .push(format!("{}{}", "    ".repeat(self.indent), text));
        for a in self.pending.drain(..).chain(addrs.iter().copied()) {
            self.map.push((a, n));
        }
    }
}

/// Does a sequence hold a label a `goto` names (where one may land)?
fn has_label(nodes: &[Node], named: &dyn Fn(usize) -> bool) -> bool {
    nodes.iter().any(|n| match n {
        Node::Label(b) => named(*b),
        Node::If(_, t, e, _) => has_label(t, named) || has_label(e, named),
        Node::Loop(_, b, _) => has_label(b, named),
        Node::Switch(_, cases, _) => cases.iter().any(|(_, b)| has_label(b, named)),
        _ => false,
    })
}

/// The functions the lines call, in order (a name right before `(`, not a
/// keyword).
fn called(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for l in lines {
        let b = l.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let w = &l[s..i];
                let mut j = i;
                while j < b.len() && b[j] == b' ' {
                    j += 1;
                }
                // (Not a cast's type, `(int8_t)x`: preceded by `(`, followed by `)`.)
                if j < b.len()
                    && b[j] == b'('
                    && !matches!(w, "if" | "while" | "for" | "switch" | "return" | "sizeof" | "_abnormal_termination")
                {
                    out.push(w.to_string());
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

impl Printer<'_> {
    /// Decode MSVC `_CxxThrowException(&obj, &ThrowInfo)`'s `ThrowInfo` ->
    /// `CatchableTypeArray` -> `CatchableType[0]` -> `TypeDescriptor.name`
    /// so the thrown C++ type name can be shown directly.
    fn msvc_throw_type(&self, ti_addr: u64) -> Option<String> {
        if !self.ctx.pe || ti_addr == 0 {
            return None;
        }
        let u32_le = |b: &[u8], o: usize| -> Option<u32> {
            Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
        };
        let to_va = |v: u32| -> Option<u64> {
            if v == 0 {
                return None;
            }
            Some(match self.ctx.image_base64 {
                Some(base) => base.checked_add(v as u64)?,
                None => v as u64,
            })
        };
        let ti = (self.ctx.read)(ti_addr, 16)?;
        let cta_va = to_va(u32_le(&ti, 12)?)?;
        let cta = (self.ctx.read)(cta_va, 8)?;
        if u32_le(&cta, 0)? == 0 {
            return None;
        }
        let ct_va = to_va(u32_le(&cta, 4)?)?;
        let ct = (self.ctx.read)(ct_va, 8)?;
        let td_va = to_va(u32_le(&ct, 4)?)?;
        let name_off = if self.ctx.image_base64.is_some() { 16 } else { 8 };
        let mut raw_bytes = Vec::with_capacity(64);
        for i in 0..256u64 {
            let b = (self.ctx.read)(td_va + name_off + i, 1)?;
            if b[0] == 0 {
                break;
            }
            raw_bytes.push(b[0]);
        }
        let raw = std::str::from_utf8(&raw_bytes).ok()?;
        if !raw.starts_with('.') || raw.len() < 2 {
            return None;
        }
        let demangled = crate::eh::msvc_type_name(raw);
        if demangled.is_empty() {
            None
        } else {
            Some(demangled)
        }
    }

    /// Format the logical negation of a loop exit condition cleanly for Rust
    /// `loop { ... if <negated> { break; } }`.
    fn negated_cond_text(&self, c: &Expr) -> String {
        if let Expr::Cmp(op, l, r, w) = c {
            let neg = match op {
                CmpOp::Eq => Some(CmpOp::Ne),
                CmpOp::Ne => Some(CmpOp::Eq),
                CmpOp::Lt => Some(CmpOp::Ge),
                CmpOp::Le => Some(CmpOp::Gt),
                CmpOp::Gt => Some(CmpOp::Le),
                CmpOp::Ge => Some(CmpOp::Lt),
                CmpOp::Ult => Some(CmpOp::Uge),
                CmpOp::Ule => Some(CmpOp::Ugt),
                CmpOp::Ugt => Some(CmpOp::Ule),
                CmpOp::Uge => Some(CmpOp::Ult),
                _ => None,
            };
            if let Some(neg) = neg {
                return self.expr(&Expr::Cmp(neg, l.clone(), r.clone(), *w), 0);
            }
        }
        format!("!({})", self.expr(c, 0))
    }
}

/// If `line` is `<indent><lhs> = 0x<hex>;` at the given indent level, return the hex address.
fn prev_hex_assign(line: &str, indent: usize) -> Option<u64> {
    let spaces = indent * 4;
    if line.len() <= spaces || !line.as_bytes()[..spaces].iter().all(|&b| b == b' ') {
        return None;
    }
    let body = &line[spaces..];
    if body.starts_with(' ') {
        return None;
    }
    let (_, rhs) = body.split_once(" = 0x")?;
    let hex = rhs.strip_suffix(';')?;
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// If `line` is `<indent><lhs> = <dec>;` at the given indent level, return the integer.
fn prev_dec_assign(line: &str, indent: usize) -> Option<u64> {
    let spaces = indent * 4;
    if line.len() <= spaces || !line.as_bytes()[..spaces].iter().all(|&b| b == b' ') {
        return None;
    }
    let body = &line[spaces..];
    if body.starts_with(' ') {
        return None;
    }
    let (_, rhs) = body.split_once(" = ")?;
    rhs.strip_suffix(';')?.parse::<u64>().ok()
}
