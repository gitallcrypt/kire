//! Typed memory accesses: what a load or store through a typed pointer (or
//! in a typed stack variable) reaches, as a C access path (`p->next`,
//! `p[i].w[2]`, `cfg.name`) with the type it has. Shared by the printer and
//! the analysis (which passes the types of arguments on to callees).

use super::ctypes::TypeEnv;
use super::ir::*;
use super::proto::{CType, TKind, pointer_to};
use crate::hmap::HashMap;
use std::collections::BTreeMap;

/// Where the types of the leaves of expressions come from.
pub trait Types {
    fn env(&self) -> &TypeEnv;
    fn ptr(&self) -> u32;
    /// The declared type of a parameter, a typed register or stack
    /// variable (the whole expression is that variable).
    fn leaf_type(&self, e: &Expr) -> Option<CType>;
    /// A typed stack variable (a struct or an array) that covers stack
    /// offset `o`: its start and type.
    fn stack_var(&self, o: i64) -> Option<(i64, CType)>;
    /// The type the value looked for is given to or comes from, when known:
    /// which of a union's members it is.
    fn hint(&self) -> Option<CType> {
        None
    }
    /// What a pointer read past its struct points at: a struct that starts
    /// with it, as a pointer to it (`print/derived.rs`).
    fn derived(&self, _e: &Expr) -> Option<CType> {
        None
    }
    /// What the function's code says of the unions it uses.
    fn unions(&self) -> Option<&Unions> {
        None
    }
}

/// Which members of each union (by its type's name) a function uses where
/// only one can be meant: those it is taken to use elsewhere too (curl's
/// `imap_do`: `conn->proto.imapc`, whose first member all the protocols'
/// structs have). Noted before printing, `noting`.
#[derive(Default)]
pub struct Unions {
    pub noting: std::cell::Cell<bool>,
    uses: std::cell::RefCell<HashMap<String, BTreeMap<String, u32>>>,
}

/// The types, and what is known of the place looked at.
#[derive(Clone, Copy)]
struct In<'x> {
    env: &'x TypeEnv,
    hint: Option<&'x CType>,
    unions: Option<&'x Unions>,
}

/// One step of an access path.
#[derive(Clone, Debug)]
pub enum Seg<'e> {
    Field(String),
    Index(Index<'e>),
}

#[derive(Clone, Debug)]
pub enum Index<'e> {
    Const(i64),
    /// `i + k`.
    Expr(&'e Expr, i64),
}

/// What an access starts from.
#[derive(Clone, Debug)]
pub enum Base<'e> {
    /// A pointer: the access is through it (`p->x`, `p[1]`, `*p`).
    Ptr(&'e Expr),
    /// A stack variable at this offset (`v.x`, `v[1]`, `v`).
    Stack(i64),
    /// A global variable of a type debug information gives: its address
    /// and name (`g.x`, `g[1]`).
    Global(u64, String),
    /// Through a pointer taken for one to a struct that starts with what it
    /// points at, by that type's name: `((BDF_Face)face)->`.
    As(&'e Expr, String),
}

#[derive(Clone, Debug)]
pub struct Path<'e> {
    pub base: Base<'e>,
    pub segs: Vec<Seg<'e>>,
    pub ty: CType,
}

fn is_array(t: &CType) -> bool {
    t.kind == TKind::Aggregate && t.pointee.is_some()
}

/// Does a value of type `t` fill a `w`-byte access (floating point or not)?
fn fits(t: &CType, w: u8, fl: bool) -> bool {
    t.holds(w.into())
        && t.kind != TKind::Aggregate
        && (t.is_float() == fl || (t.kind == TKind::Pointer && !fl) || t.text == "__m128")
}

/// What is looked for at an address.
#[derive(Clone, Copy)]
enum Want {
    /// A value of so many bytes (a float).
    Value(u8, bool),
    /// A bit field: its first bit in the byte there, and how many.
    Bits(u32, u32),
    /// A struct or union of so many bytes, all of it.
    Whole(u32),
    /// A struct, union or array of so many bytes, all of it.
    Region(u32),
    /// Whatever has the byte there.
    Byte,
}

/// Walk into `ty` to the value (or the bit field) at `off`.
fn descend<'e>(
    cx: In<'_>,
    ty: &CType,
    off: i64,
    want: Want,
    segs: &mut Vec<Seg<'e>>,
) -> Option<CType> {
    let env = cx.env;
    if off < 0 {
        return None;
    }
    if let Want::Value(w, fl) = want
        && off == 0
        && fits(ty, w, fl)
    {
        return Some(ty.clone());
    }
    match want {
        Want::Whole(n) if off == 0 && ty.size == n && !is_array(ty) && env.record_of(ty).is_some() => {
            return Some(ty.clone());
        }
        Want::Region(n) if off == 0 && ty.size == n && (is_array(ty) || env.record_of(ty).is_some()) => {
            return Some(ty.clone());
        }
        Want::Byte if ty.kind != TKind::Aggregate => {
            return (off < i64::from(ty.size.max(1))).then(|| ty.clone());
        }
        _ => {}
    }
    if let Some(e) = ty.pointee.as_deref().filter(|_| is_array(ty)) {
        let es = e.size as i64;
        if es == 0 || off >= ty.size.max(1) as i64 && ty.size > 0 {
            return None;
        }
        segs.push(Seg::Index(Index::Const(off / es)));
        return descend(cx, e, off % es, want, segs);
    }
    let r = env.record_of(ty)?;
    if r.union && !crate::switches::on("KIRE_UNION_MEMBER_OFF") {
        let (inner, t) = union_member(cx, &ty.text, r, off, want)?;
        segs.extend(inner);
        return Some(t);
    }
    let f = match want {
        Want::Value(w, fl) => env.field_at(r, off as u32, w as u32, fl)?,
        Want::Bits(at, n) => {
            let bit = off as u64 * 8 + u64::from(at);
            let own = |f: &&super::ctypes::Field| {
                f.bits.is_some_and(|(b, k)| k == n && u64::from(f.offset) * 8 + u64::from(b) == bit) && !f.name.is_empty()
            };
            if let Some(f) = r.fields.iter().find(own) {
                segs.push(Seg::Field(f.name.clone()));
                return Some(f.ty.clone());
            }
            r.fields.iter().find(|f| {
                f.bits.is_none()
                    && f.ty.kind == TKind::Aggregate
                    && off >= i64::from(f.offset)
                    && off < i64::from(f.offset + f.ty.size)
            })?
        }
        Want::Whole(_) | Want::Region(_) => r.fields.iter().find(|f| {
            f.bits.is_none() && off >= i64::from(f.offset) && off < i64::from(f.offset + f.ty.size)
        })?,
        Want::Byte => r.fields.iter().find(|f| match f.bits {
            Some((b, n)) => {
                let (from, to) = (i64::from(f.offset) + i64::from(b / 8), i64::from(f.offset) + i64::from((b + n).div_ceil(8)));
                off >= from && off < to
            }
            None => off >= i64::from(f.offset) && off < i64::from(f.offset + f.ty.size.max(1)),
        })?,
    };
    if f.bits.is_some() {
        segs.push(Seg::Field(f.name.clone()));
        return Some(f.ty.clone());
    }
    segs.push(Seg::Field(f.name.clone()));
    descend(cx, &f.ty, off - f.offset as i64, want, segs)
}

/// Which member of a union a value (or a bit field) at `off` is: the only
/// one that has such a value there, the one of the type it is known to have
/// (`ftp = data->req.p.ftp`), else the first, unless two structs (or
/// pointers to two) have members of different names there: nothing says
/// which it is then. Change 981, `KIRE_UNION_MEMBER_OFF`.
fn union_member<'e>(
    cx: In<'_>,
    union: &str,
    r: &super::ctypes::Record,
    off: i64,
    want: Want,
) -> Option<(Vec<Seg<'e>>, CType)> {
    let env = cx.env;
    let mut found: Vec<(&super::ctypes::Field, Vec<Seg<'e>>, CType)> = Vec::new();
    for f in &r.fields {
        let at = off - i64::from(f.offset);
        let mut segs = vec![Seg::Field(f.name.clone())];
        let t = match (want, f.bits) {
            (Want::Bits(b, n), Some((fb, fnn))) => {
                (n == fnn && off * 8 + i64::from(b) == i64::from(f.offset * 8 + fb)).then(|| f.ty.clone())
            }
            (Want::Byte, Some(_)) if at == 0 => Some(f.ty.clone()),
            (_, Some(_)) => None,
            _ if at < 0 || at >= i64::from(f.ty.size.max(1)) => None,
            _ => descend(cx, &f.ty, at, want, &mut segs),
        };
        if let Some(t) = t {
            found.push((f, segs, t));
        }
    }
    let plain = |t: &CType| t.text.replace("struct ", "").replace("union ", "").replace("const ", "").replace(' ', "");
    let note = |f: &super::ctypes::Field| {
        if let Some(u) = cx.unions.filter(|u| u.noting.get()) {
            *u.uses.borrow_mut().entry(union.to_string()).or_default().entry(f.name.clone()).or_insert(0) += 1;
        }
    };
    let by_type = cx.hint.filter(|_| found.len() > 1 && matches!(want, Want::Value(..))).and_then(|h| {
        found.iter().position(|(_, _, t)| plain(t) == plain(h))
    });
    if let Some(i) = by_type.or((found.len() == 1).then_some(0)) {
        let (f, segs, t) = found.swap_remove(i);
        note(f);
        return Some((segs, t));
    }
    // (The one the function uses where only one can be meant.)
    if let Some(u) = cx.unions
        && let Some(uses) = u.uses.borrow().get(union)
        && let Some((n, i)) = found
            .iter()
            .enumerate()
            .filter_map(|(i, (f, ..))| Some((uses.get(&f.name).copied()?, i)))
            .max_by_key(|(n, i)| (*n, std::cmp::Reverse(*i)))
        && n > 0
    {
        let (_, segs, t) = found.swap_remove(i);
        return Some((segs, t));
    }
    // (The members that are a struct's, by what they are called.)
    let name = |f: &super::ctypes::Field, segs: &[Seg], t: &CType| -> Option<String> {
        if f.ty.kind == TKind::Aggregate {
            segs.iter().rev().find_map(|s| match s {
                Seg::Field(n) => Some(n.clone()),
                Seg::Index(_) => None,
            })
        } else {
            t.pointee.as_deref().filter(|p| env.record_of(p).is_some() || p.kind == TKind::Aggregate).map(|p| p.text.clone())
        }
    };
    let mut names = found.iter().filter_map(|(f, s, t)| name(f, s, t));
    if let Some(first) = names.next()
        && names.any(|n| n != first)
    {
        return None;
    }
    let first = match want {
        Want::Value(w, fl) => env
            .field_at(r, off as u32, u32::from(w), fl)
            .and_then(|f| found.iter().position(|x| std::ptr::eq(x.0, f))),
        _ => None,
    };
    if found.is_empty() {
        return None;
    }
    let (_, segs, t) = found.swap_remove(first.unwrap_or(0));
    Some((segs, t))
}

/// Walk into `ty` to whatever starts at `off` (for `&p->x`): the outermost
/// member that starts there.
fn descend_start<'e>(
    env: &TypeEnv,
    ty: &CType,
    off: i64,
    segs: &mut Vec<Seg<'e>>,
) -> Option<CType> {
    if off == 0 {
        return Some(ty.clone());
    }
    if off < 0 {
        return None;
    }
    if let Some(e) = ty.pointee.as_deref().filter(|_| is_array(ty)) {
        let es = e.size as i64;
        if es == 0 {
            return None;
        }
        segs.push(Seg::Index(Index::Const(off / es)));
        return descend_start(env, e, off % es, segs);
    }
    let r = env.record_of(ty)?;
    // (Inside a union: the member, where only one has something there or
    // all call it the same.)
    if r.union && !crate::switches::on("KIRE_UNION_MEMBER_OFF") {
        let mut found: Vec<(Vec<Seg<'e>>, CType)> = Vec::new();
        for f in r.fields.iter().filter(|f| f.bits.is_none() && off < i64::from(f.ty.size)) {
            let mut inner = vec![Seg::Field(f.name.clone())];
            if let Some(t) = descend_start(env, &f.ty, off, &mut inner) {
                found.push((inner, t));
            }
        }
        let last = |s: &[Seg]| match s.last() {
            Some(Seg::Field(n)) => Some(n.clone()),
            _ => None,
        };
        if found.is_empty() || found.iter().any(|(s, _)| last(s) != last(&found[0].0)) {
            return None;
        }
        let (inner, t) = found.swap_remove(0);
        segs.extend(inner);
        return Some(t);
    }
    let f = r.fields.iter().find(|f| {
        f.bits.is_none() && off >= f.offset as i64 && off < (f.offset + f.ty.size.max(1)) as i64
    })?;
    segs.push(Seg::Field(f.name.clone()));
    descend_start(env, &f.ty, off - f.offset as i64, segs)
}

/// An address as base + index * scale + constant.
fn scaled(x: &Expr) -> Option<(&Expr, u64)> {
    match x {
        Expr::Bin(BinOp::Mul, i, k, _) => match **k {
            Expr::Const(k, _) => Some((&**i, k)),
            _ => None,
        },
        Expr::Bin(BinOp::Shl, i, k, _) => match **k {
            // (Elements of 64 bytes and more too, `t7 + (a << 6)`: the
            // printer writes them so. Change 995, `KIRE_SHIFTED_ROWS_OFF`.)
            Expr::Const(k, _) if k < 6 || k < 24 && !crate::switches::on("KIRE_SHIFTED_ROWS_OFF") => Some((&**i, 1u64 << k)),
            _ => None,
        },
        _ => None,
    }
}

fn split(a: &Expr) -> (&Expr, Option<(&Expr, u64)>, i64) {
    let (b, idx, c) = split_raw(a);
    // (i + k) * s: index i, and k elements more.
    if let Some((i, k)) = idx
        && let Expr::Bin(BinOp::Add, x, m, _) = i
        && let Expr::Const(m, mw) = **m
    {
        return (b, Some((&**x, k)), c + sign_extend(m, mw) * k as i64);
    }
    (b, idx, c)
}

fn split_raw(a: &Expr) -> (&Expr, Option<(&Expr, u64)>, i64) {
    match a {
        Expr::Bin(BinOp::Add, b, rest, _) => match &**rest {
            Expr::Const(v, cw) => {
                let c = sign_extend(*v, *cw);
                // (b + i*k) + c
                if let Expr::Bin(BinOp::Add, b2, r2, _) = &**b
                    && let Some(ix) = scaled(r2)
                {
                    return (b2, Some(ix), c);
                }
                (b, None, c)
            }
            // b + (i*k + c)
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), r2, c, _)
                if let Some(ix) = scaled(r2)
                    && let Expr::Const(v, cw) = **c
                    && !crate::switches::on("KIRE_ONE_STEP_ELEMENTS") =>
            {
                let c = sign_extend(v, cw);
                (b, Some(ix), if *op == BinOp::Sub { -c } else { c })
            }
            r => match scaled(r) {
                Some(ix) => (b, Some(ix), 0),
                None => (a, None, 0),
            },
        },
        b => (b, None, 0),
    }
}

/// The C type of an expression, when the types say.
pub fn expr_type(t: &dyn Types, e: &Expr) -> Option<CType> {
    if let Some(ty) = t.leaf_type(e) {
        return Some(ty);
    }
    match e {
        Expr::Load(a, w, fl) => access(t, a, *w, *fl).map(|p| p.ty),
        Expr::Loc(Loc::Stack(o, w)) => stack_access(t, *o, *w, false).map(|p| p.ty),
        Expr::Zext(x, f, to) | Expr::Sext(x, f, to) if f == to => expr_type(t, x),
        Expr::StackAddr(o) => {
            let p = stack_addr(t, *o)?;
            Some(pointer_to(decay(p.ty), t.ptr()))
        }
        Expr::Global(g) => {
            let p = global_addr(t, *g)?;
            Some(pointer_to(decay(p.ty), t.ptr()))
        }
        Expr::Bin(BinOp::Add, b, c, _) => {
            // (Each side's type worked out once: asking again at every
            // level of a long sum took time growing fourfold with each,
            // and bzip2's x86 build never finished being added. The left
            // side's also for the member it may be the address of, not
            // asked again by `addr_of`: twice as long with each level,
            // and functions of 9 KB in Spotify's libcef.dll never
            // finished; since change 463, `KIRE_ADDR_OF_ASKS_AGAIN`.)
            let again = crate::switches::on("KIRE_ADDR_OF_ASKS_AGAIN");
            let bt = if again { None } else { expr_type(t, b) };
            if matches!(**c, Expr::Const(..))
                && let Some(p) = if again { addr_of(t, e) } else { addr_of_typed(t, e, bt.as_ref()) }
            {
                return Some(pointer_to(decay(p.ty), t.ptr()));
            }
            let bt = if again { expr_type(t, b) } else { bt };
            // A number plus a pointer: the pointer first.
            if !matches!(**b, Expr::Const(..)) && bt.as_ref().is_none_or(|x| x.kind != TKind::Pointer)
            {
                let ct = expr_type(t, c);
                if let Some(ct) = ct.filter(|x| x.kind == TKind::Pointer) {
                    return whole_elements(t, ct, b);
                }
            }
            whole_elements(t, bt?, c)
        }
        // (Elements back: the same. A pointer less a pointer isn't one.)
        Expr::Bin(BinOp::Sub, b, c, _) if !crate::switches::on("KIRE_ONE_STEP_ELEMENTS") => {
            whole_elements(t, expr_type(t, b).filter(|x| x.kind == TKind::Pointer)?, c)
        }
        _ => None,
    }
}

/// An array is the address of its first element (`p->a` is a `T*`).
fn decay(t: CType) -> CType {
    if is_array(&t)
        && let Some(e) = t.pointee
    {
        return *e;
    }
    t
}

/// A number of bytes as elements of `s` bytes: a sum of variables times
/// how many, and a constant's (`i * 48 - 24` of 24: `(i, 2), -1`).
pub fn elements(n: &Expr, s: i64) -> Option<Vec<(Option<&Expr>, i64)>> {
    fn go<'e>(n: &'e Expr, s: i64, sign: i64, out: &mut Vec<(Option<&'e Expr>, i64)>, last: &mut i64) -> Option<()> {
        match n {
            Expr::Const(v, w) => {
                let v = sign_extend(*v, *w);
                (v % s == 0).then(|| *last += sign * (v / s))
            }
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) => {
                go(a, s, sign, out, last)?;
                go(b, s, if *op == BinOp::Sub { -sign } else { sign }, out, last)
            }
            n => {
                let (i, k) = scaled(n)?;
                (k as i64 % s == 0).then(|| out.push((Some(i), sign * (k as i64 / s))))
            }
        }
    }
    let (mut out, mut last) = (Vec::new(), 0);
    go(n, s, 1, &mut out, &mut last)?;
    out.push((None, last));
    Some(out)
}

/// Pointer arithmetic by whole elements keeps the type: `pt` (the
/// pointer's type) plus the number `n`.
fn whole_elements(t: &dyn Types, pt: CType, n: &Expr) -> Option<CType> {
    // (A sum of such, `op + (i * 20 - 20)`, too: change 991,
    // `KIRE_ONE_STEP_ELEMENTS`.)
    fn whole(n: &Expr, s: i64, sums: bool) -> bool {
        match n {
            Expr::Const(v, w) => sign_extend(*v, *w) % s == 0,
            Expr::Bin(BinOp::Add | BinOp::Sub, a, b, _) if sums => whole(a, s, sums) && whole(b, s, sums),
            // (A row's worth of bytes added to a `char*`: anything's.)
            x => scaled(x).is_some_and(|(_, k)| k as i64 == s || sums && s > 1 && k as i64 % s == 0),
        }
    }
    let s = pointee_of(t, &pt)?.size as i64;
    whole(n, s, !crate::switches::on("KIRE_ONE_STEP_ELEMENTS")).then_some(pt)
}

/// What a pointer-typed expression points at.
fn pointee(t: &dyn Types, e: &Expr) -> Option<CType> {
    pointee_of(t, &expr_type(t, e)?)
}

/// What a pointer of type `ty` points at.
fn pointee_of(t: &dyn Types, ty: &CType) -> Option<CType> {
    if ty.kind != TKind::Pointer {
        return None;
    }
    let p = ty.pointee.as_deref()?;
    // A struct known by name only in the pointer: its size from the record.
    if p.size == 0
        && let Some(r) = t.env().record_of(p)
    {
        return (r.size > 0).then(|| CType {
            size: r.size,
            ..p.clone()
        });
    }
    (p.size > 0).then(|| p.clone())
}

/// A `w`-byte access at address `a` through a typed pointer (not to the
/// bytes between the fields of a struct made from use: they have none).
pub fn access<'e>(t: &dyn Types, a: &'e Expr, w: u8, fl: bool) -> Option<Path<'e>> {
    access_any(t, a, Want::Value(w, fl)).filter(|p| !p.segs.iter().any(is_padding))
}

/// The bit field of `n` bits from bit `at` (0-7) of the byte at address
/// `a`, exactly that. Change 980.
pub fn bit_access<'e>(t: &dyn Types, a: &'e Expr, at: u32, n: u32) -> Option<Path<'e>> {
    access_any(t, a, Want::Bits(at, n)).filter(|p| !p.segs.iter().any(is_padding))
}

/// Whether two types are one struct or union, `term` or `struct term`.
pub fn same_record(a: &CType, b: &CType) -> bool {
    let bare = |t: &CType| {
        let t = t.text.trim().trim_start_matches("const ");
        t.strip_prefix("struct ").or_else(|| t.strip_prefix("union ")).unwrap_or(t).to_string()
    };
    // (Not a compiler's own `va_list`, which no assignment takes.)
    bare(a) == bare(b) && !a.text.contains("va_list")
}

/// The struct or union of `size` bytes at address `a`, all of it.
pub fn whole_access<'e>(t: &dyn Types, a: &'e Expr, size: u32) -> Option<Path<'e>> {
    access_any(t, a, Want::Whole(size)).filter(|p| !p.segs.iter().any(is_padding))
}

/// The struct, union or array of `size` bytes at address `a`, all of it.
pub fn region_access<'e>(t: &dyn Types, a: &'e Expr, size: u32) -> Option<Path<'e>> {
    access_any(t, a, Want::Region(size)).filter(|p| !p.segs.iter().any(is_padding))
}

/// No member has the byte at address `a` (of a struct whose members are
/// known: the caller's to know).
pub fn between_members(t: &dyn Types, a: &Expr) -> bool {
    access_any(t, a, Want::Byte).is_none()
}

fn access_any<'e>(t: &dyn Types, a: &'e Expr, want: Want) -> Option<Path<'e>> {
    match access_first(t, a, want) {
        // (`(t6 + a)[-1][0]`: `t6[a - 1][0]`.)
        Some(p) if matches!(p.base, Base::Ptr(Expr::Bin(BinOp::Add | BinOp::Sub, ..))) => {
            Some(indexed(t, a, want).unwrap_or(p))
        }
        Some(p) => Some(p),
        None => indexed(t, a, want),
    }
}

/// An address as a sum: its base (what points, or is, an object), the
/// indexes and how many bytes each steps, and the constant.
struct Sum<'e> {
    base: Option<&'e Expr>,
    steps: Vec<(&'e Expr, u64)>,
    c: i64,
}

impl<'e> Sum<'e> {
    fn add(&mut self, t: &dyn Types, e: &'e Expr) -> Option<()> {
        match e {
            Expr::Const(v, w) => self.c += sign_extend(*v, *w),
            Expr::Bin(BinOp::Add, a, b, _) => {
                self.add(t, a)?;
                self.add(t, b)?;
            }
            Expr::Bin(BinOp::Sub, a, b, _) if let Expr::Const(v, w) = **b => {
                self.add(t, a)?;
                self.c -= sign_extend(v, w);
            }
            e => {
                if let Some((i, k)) = scaled(e) {
                    // (i + m) * k: index i, and m elements more.
                    match i {
                        Expr::Bin(BinOp::Add, x, m, _) if let Expr::Const(m, mw) = **m => {
                            self.c += sign_extend(m, mw).wrapping_mul(k as i64);
                            self.steps.push((x, k));
                        }
                        i => self.steps.push((i, k)),
                    }
                } else if matches!(e, Expr::Global(_) | Expr::StackAddr(_)) || pointee(t, e).is_some() {
                    if self.base.replace(e).is_some() {
                        return None;
                    }
                } else {
                    self.steps.push((e, 1));
                }
            }
        }
        Some(())
    }
}

/// Several indexes, or one of an array further in: `table[i][j].v`,
/// `p->rows[i].cells[j]`, `t1[i + 1].m1` from the address of `t1[1].m1`.
/// Not an array's rows run through as one (`table[0][i]` for all of
/// them), which C may take to stop at the first's end. Change 996,
/// `KIRE_NESTED_INDEX_OFF`.
fn indexed<'e>(t: &dyn Types, a: &'e Expr, want: Want) -> Option<Path<'e>> {
    if !matches!(a, Expr::Bin(BinOp::Add | BinOp::Sub, ..)) || crate::switches::on("KIRE_NESTED_INDEX_OFF") {
        return None;
    }
    let mut sum = Sum { base: None, steps: Vec::new(), c: 0 };
    sum.add(t, a)?;
    if sum.steps.is_empty() || sum.steps.len() > 3 {
        return None;
    }
    sum.steps.sort_by_key(|s| std::cmp::Reverse(s.1));
    if sum.steps.windows(2).any(|w| w[0].1 == w[1].1) {
        return None;
    }
    let env = t.env();
    let mut c = sum.c;
    let mut segs: Vec<Seg<'e>> = Vec::new();
    let mut steps = sum.steps.into_iter().peekable();
    let (base, mut ty) = match sum.base? {
        Expr::Global(g) => {
            let (start, name, ty) = env.global_at(*g)?;
            c += (*g - start) as i64;
            (Base::Global(start, name.to_string()), ty.clone())
        }
        Expr::StackAddr(o) => {
            let (start, ty) = t.stack_var(*o)?;
            c += o - start;
            (Base::Stack(start), ty)
        }
        b => {
            let p = pointee(t, b)?;
            if env.record_of(&p).is_some_and(|r| r.layout_unknown()) {
                return None;
            }
            let s = i64::from(p.size);
            if let Some((i, _)) = steps.next_if(|x| x.1 as i64 == s) {
                segs.push(Seg::Index(Index::Expr(i, c.div_euclid(s))));
                c = c.rem_euclid(s);
            } else if is_array(&p) {
                return None;
            } else if c < 0 || c >= s {
                segs.push(Seg::Index(Index::Const(c.div_euclid(s))));
                c = c.rem_euclid(s);
            }
            (Base::Ptr(b), p)
        }
    };
    for (i, k) in steps {
        // To the array of such elements the constant is in.
        for _ in 0..8 {
            if is_array(&ty) {
                break;
            }
            let r = env.record_of(&ty).filter(|r| !r.union)?;
            let f = r.fields.iter().find(|f| {
                f.bits.is_none() && f.ty.kind == TKind::Aggregate && c >= i64::from(f.offset) && c < i64::from(f.offset + f.ty.size)
            })?;
            segs.push(Seg::Field(f.name.clone()));
            c -= i64::from(f.offset);
            ty = f.ty.clone();
        }
        let e = ty.pointee.as_deref().filter(|e| is_array(&ty) && u64::from(e.size) == k)?.clone();
        // (Near the end of a variable on the stack or a global: from before
        // the start of the one after it, `b[i - 3]` and not `a[i + 29]`,
        // which C may keep apart from what `b` holds. Change 998,
        // `KIRE_INDEX_OF_NEXT_ARRAY`.)
        let at = c.div_euclid(k as i64);
        let count = i64::from(ty.size) / k as i64;
        if segs.is_empty()
            && !matches!(base, Base::Ptr(_))
            && at > 0
            && at * 2 >= count
            && count - at <= 16
            && !crate::switches::on("KIRE_INDEX_OF_NEXT_ARRAY")
        {
            return None;
        }
        // (From before its first element, `t[i - 1]`: the variable's own.)
        if c < 0 && segs.iter().any(|s| matches!(s, Seg::Field(_))) {
            return None;
        }
        segs.push(Seg::Index(Index::Expr(i, c.div_euclid(k as i64))));
        c = c.rem_euclid(k as i64);
        ty = e;
    }
    let hint = t.hint();
    let cx = In { env, hint: hint.as_ref(), unions: t.unions() };
    let ty = descend(cx, &ty, c, want, &mut segs)?;
    Some(Path { base, segs, ty })
}

fn access_first<'e>(t: &dyn Types, a: &'e Expr, want: Want) -> Option<Path<'e>> {
    if let Expr::StackAddr(o) = a {
        return stack_find(t, *o, want);
    }
    if let Expr::Global(g) = a {
        return global_find(t, *g, want);
    }
    let (base, idx, c) = split(a);
    let env = t.env();
    let hint = t.hint();
    let cx = In { env, hint: hint.as_ref(), unions: t.unions() };
    // A global array indexed: `table[i]`.
    if let (Expr::Global(g), Some((i, k))) = (base, idx)
        && let Some(gp) = global_addr(t, *g)
        && let Some(e) = gp.ty.pointee.as_deref().filter(|_| is_array(&gp.ty))
        && e.size as u64 == k
        && k > 0
    {
        let es = k as i64;
        let mut segs = gp.segs.clone();
        segs.push(Seg::Index(Index::Expr(i, c.div_euclid(es))));
        let ty = descend(cx, e, c.rem_euclid(es), want, &mut segs)?;
        return Some(Path {
            base: gp.base,
            segs,
            ty,
        });
    }
    // An array on the stack indexed: `all[i]` (`&all + i * 8`).
    if let (Expr::StackAddr(o), Some((i, k))) = (base, idx)
        && let Some(sp) = stack_addr(t, *o)
        && let Some(e) = sp.ty.pointee.as_deref().filter(|_| is_array(&sp.ty))
        && e.size as u64 == k
        && k > 0
    {
        let es = k as i64;
        let mut segs = sp.segs.clone();
        segs.push(Seg::Index(Index::Expr(i, c.div_euclid(es))));
        let ty = descend(cx, e, c.rem_euclid(es), want, &mut segs)?;
        return Some(Path {
            base: sp.base,
            segs,
            ty,
        });
    }
    let p = pointee(t, base)?;
    let s = p.size as i64;
    let mut segs = Vec::new();
    // Past the struct, in one that starts with it.
    if !(0..s).contains(&c)
        && let Some(d) = t.derived(base)
        && let Some(dp) = d.pointee.as_deref()
        && c >= s
        && c < i64::from(dp.size)
    {
        let ty = match idx {
            None => descend(cx, dp, c, want, &mut segs)?,
            Some((i, k)) => {
                let r = env.record_of(dp)?;
                let f = r.fields.iter().find(|f| {
                    is_array(&f.ty)
                        && f.ty.pointee.as_ref().is_some_and(|e| e.size as u64 == k)
                        && c >= f.offset as i64
                        && c < (f.offset + k as u32) as i64
                })?;
                segs.push(Seg::Field(f.name.clone()));
                segs.push(Seg::Index(Index::Expr(i, 0)));
                descend(cx, f.ty.pointee.as_deref()?, c - f.offset as i64, want, &mut segs)?
            }
        };
        return Some(Path { base: Base::As(base, d.text.clone()), segs, ty });
    }
    match idx {
        Some((i, k)) if k as i64 == s => {
            segs.push(Seg::Index(Index::Expr(i, c.div_euclid(s))));
            let ty = descend(cx, &p, c.rem_euclid(s), want, &mut segs)?;
            Some(Path {
                base: Base::Ptr(base),
                segs,
                ty,
            })
        }
        Some((i, k)) => {
            // An array member indexed: p->a[i].
            let r = env.record_of(&p)?;
            let f = r.fields.iter().find(|f| {
                is_array(&f.ty)
                    && f.ty.pointee.as_ref().is_some_and(|e| e.size as u64 == k)
                    && c >= f.offset as i64
                    && c < (f.offset + k as u32) as i64
            })?;
            segs.push(Seg::Field(f.name.clone()));
            segs.push(Seg::Index(Index::Expr(i, 0)));
            let ty = descend(
                cx,
                f.ty.pointee.as_deref()?,
                c - f.offset as i64,
                want,
                &mut segs,
            )?;
            Some(Path {
                base: Base::Ptr(base),
                segs,
                ty,
            })
        }
        None => {
            // (Through a pointer to an array, its row first: `(*v0)[1]` is
            // `v0[0][1]`; `v0[1]` would be the next row.)
            let rows = is_array(&p) && !crate::switches::on("KIRE_ARRAY_ROWS_OFF");
            if c < 0 || c >= s || rows {
                // Past a class RTTI gives no members of: not another one
                // (its size isn't known).
                if env.record_of(&p).is_some_and(|r| r.layout_unknown()) {
                    return None;
                }
                segs.push(Seg::Index(Index::Const(c.div_euclid(s))));
            }
            let ty = descend(cx, &p, c.rem_euclid(s), want, &mut segs)?;
            // A scalar pointer: `p[k]` and `*p` only for whole elements.
            if env.record_of(&p).is_none() && !is_array(&p) && c % s != 0 {
                return None;
            }
            if segs.is_empty() && c != 0 {
                return None;
            }
            Some(Path {
                base: Base::Ptr(base),
                segs,
                ty,
            })
        }
    }
}

/// A `w`-byte access to stack offset `o`, in a typed stack variable.
pub fn stack_access<'e>(t: &dyn Types, o: i64, w: u8, fl: bool) -> Option<Path<'e>> {
    stack_find(t, o, Want::Value(w, fl))
}

fn stack_find<'e>(t: &dyn Types, o: i64, want: Want) -> Option<Path<'e>> {
    let (start, ty) = t.stack_var(o)?;
    // A scalar variable: only all of it.
    if ty.kind != TKind::Aggregate
        && (o != start || !matches!(want, Want::Value(w, _) if u32::from(w) == ty.size))
    {
        return None;
    }
    let hint = t.hint();
    let cx = In { env: t.env(), hint: hint.as_ref(), unions: t.unions() };
    let mut segs = Vec::new();
    let ty = descend(cx, &ty, o - start, want, &mut segs)?;
    Some(Path {
        base: Base::Stack(start),
        segs,
        ty,
    })
}

/// A `w`-byte access to address `a`, in a global variable of a known type.
pub fn global_access<'e>(t: &dyn Types, a: u64, w: u8, fl: bool) -> Option<Path<'e>> {
    global_find(t, a, Want::Value(w, fl))
}

fn global_find<'e>(t: &dyn Types, a: u64, want: Want) -> Option<Path<'e>> {
    let (start, name, ty) = t.env().global_at(a)?;
    let hint = t.hint();
    let cx = In { env: t.env(), hint: hint.as_ref(), unions: t.unions() };
    let mut segs = Vec::new();
    let ty = descend(cx, ty, (a - start) as i64, want, &mut segs)?;
    Some(Path {
        base: Base::Global(start, name.to_string()),
        segs,
        ty,
    })
}

/// Whether a struct has a member at offset `c`, `w` bytes read there as one
/// (0: a member that starts there).
pub fn has_member(env: &TypeEnv, ty: &CType, c: i64, w: u8, fl: bool) -> bool {
    let mut segs = Vec::new();
    if w == 0 {
        return descend_start(env, ty, c, &mut segs).is_some() && !segs.is_empty();
    }
    let cx = In { env, hint: None, unions: None };
    descend(cx, ty, c, Want::Value(w, fl), &mut segs).is_some() && !segs.iter().any(is_padding)
}

/// `&g.x`: the address `a` in a global variable of a known type.
pub fn global_addr<'e>(t: &dyn Types, a: u64) -> Option<Path<'e>> {
    let (start, name, ty) = t.env().global_at(a)?;
    let mut segs = Vec::new();
    let ty = descend_start(t.env(), ty, (a - start) as i64, &mut segs)?;
    Some(Path {
        base: Base::Global(start, name.to_string()),
        segs,
        ty,
    })
}

/// `&v.x`: the address of stack offset `o` in a typed stack variable.
pub fn stack_addr<'e>(t: &dyn Types, o: i64) -> Option<Path<'e>> {
    let (start, ty) = t.stack_var(o)?;
    if ty.kind != TKind::Aggregate && o != start {
        return None;
    }
    let mut segs = Vec::new();
    let ty = descend_start(t.env(), &ty, o - start, &mut segs)?;
    Some(Path {
        base: Base::Stack(start),
        segs,
        ty,
    })
}

/// The member that starts at address `a` (through a typed pointer, or in a
/// typed stack variable), whatever its size.
pub fn access_start<'e>(t: &dyn Types, a: &'e Expr) -> Option<Path<'e>> {
    match a {
        Expr::StackAddr(o) => stack_addr(t, *o).filter(|p| !p.segs.is_empty()),
        Expr::Bin(BinOp::Add, ..) => addr_of(t, a),
        _ => None,
    }
}

/// `&p->x`: the address of a member, for `p + c` with `p` a typed pointer
/// to a struct (or an array).
pub fn addr_of<'e>(t: &dyn Types, e: &'e Expr) -> Option<Path<'e>> {
    let Expr::Bin(BinOp::Add, base, _, _) = e else {
        return None;
    };
    addr_of_typed(t, e, expr_type(t, base).as_ref())
}

/// `addr_of` with the type of `p` (`base_ty`) worked out already.
fn addr_of_typed<'e>(t: &dyn Types, e: &'e Expr, base_ty: Option<&CType>) -> Option<Path<'e>> {
    let Expr::Bin(BinOp::Add, base, c, _) = e else {
        return None;
    };
    let Expr::Const(v, cw) = **c else {
        return None;
    };
    let c = sign_extend(v, cw);
    let p = pointee_of(t, base_ty?)?;
    let env = t.env();
    if env.record_of(&p).is_none() && !is_array(&p) {
        return None;
    }
    let s = p.size as i64;
    if s > 0
        && c >= s
        && let Some(d) = t.derived(base)
        && let Some(dp) = d.pointee.as_deref()
        && c < i64::from(dp.size)
    {
        let mut segs = Vec::new();
        let ty = descend_start(env, dp, c, &mut segs)?;
        if segs.is_empty() || segs.iter().any(is_padding) {
            return None;
        }
        return Some(Path { base: Base::As(base, d.text.clone()), segs, ty });
    }
    if s == 0 || c < 0 || c >= s {
        return None;
    }
    let mut segs = Vec::new();
    // (A pointer to an array: its row first, as an access through it
    // (`&ivec[0][4]`; `&ivec[4]` is the fourth block after it, 32 bytes on:
    // OpenSSL's `DES_xcbc_encrypt`). Change 972, `KIRE_ARRAY_ROW_ADDR_OFF`.)
    if is_array(&p) && !crate::switches::on("KIRE_ARRAY_ROW_ADDR_OFF") {
        segs.push(Seg::Index(Index::Const(0)));
    }
    let ty = descend_start(env, &p, c, &mut segs)?;
    if segs.is_empty() || segs.iter().any(is_padding) {
        return None;
    }
    Some(Path {
        base: Base::Ptr(base),
        segs,
        ty,
    })
}

/// Bytes between the fields of a struct made from how a pointer is used
/// (`_10`: no field of its own, so no address of one).
fn is_padding(s: &Seg) -> bool {
    matches!(s, Seg::Field(n) if n.len() > 1 && n.starts_with('_') && n[1..].chars().all(|c| c.is_ascii_hexdigit()))
}

/// For `render`'s printer: a 32-bit number widened with zeros, something
/// taken off it next: as 64 bits unless C has it signed.
pub const WIDENED: u8 = 0xff;

/// The path as C, given how to print an expression (at a precedence) and
/// how to name a stack variable.
pub fn render(
    p: &Path,
    expr: &dyn Fn(&Expr, u8) -> String,
    var: &dyn Fn(i64) -> String,
    reference: &dyn Fn(&Expr) -> bool,
) -> String {
    // An index widened to the pointer's size: as it was.
    // (A byte or 16 bits widened without the sign (`movzx`): given as it
    // is, for the printer to write as unsigned unless it knows it is
    // (`a1[(uint8_t)r9d]`, ClipSp.sys; change 645,
    // `KIRE_INDEX_ZEXT_UNKNOWN_SIGN_OFF`).)
    let unsigned_idx = !crate::switches::on("KIRE_INDEX_ZEXT_UNKNOWN_SIGN_OFF");
    // (Widened with the sign (`movsx`): for the printer too, which writes
    // `nodesize[(int8_t)al]` unless `al` is known to be signed. Change 998,
    // `KIRE_INDEX_SEXT_UNKNOWN_SIGN_OFF`.)
    let signed_idx = !crate::switches::on("KIRE_INDEX_SEXT_UNKNOWN_SIGN_OFF");
    let whole = |e: &Expr| match e {
        Expr::Zext(_, 4, 8) if !crate::switches::on("KIRE_INDEX_BACK_NARROW") => expr(e, WIDENED),
        Expr::Zext(_, 1 | 2, _) if unsigned_idx => expr(e, 12),
        Expr::Sext(_, 1 | 2, _) if signed_idx => expr(e, 12),
        // (32 bits of arithmetic: the caller says whether C has it signed.
        // Change 1049.)
        Expr::Sext(x, 4, _) if matches!(**x, Expr::Bin(..)) => expr(e, 12),
        Expr::Sext(x, ..) | Expr::Zext(x, ..) => expr(x, 12),
        e => expr(e, 12),
    };
    let expr = |e: &Expr, p: u8| match e {
        Expr::Zext(_, 1 | 2, _) if unsigned_idx => expr(e, p),
        Expr::Sext(_, 1 | 2, _) if signed_idx => expr(e, p),
        // (32 bits of arithmetic: the caller says whether C has it signed.
        // Change 1049.)
        Expr::Sext(x, 4, _) if matches!(**x, Expr::Bin(..)) => expr(e, p),
        Expr::Sext(x, ..) | Expr::Zext(x, ..) => expr(x, p),
        e => expr(e, p),
    };
    let index = |i: &Index| match i {
        Index::Const(k) => k.to_string(),
        Index::Expr(e, 0) => expr(e, 0),
        // (An unsigned 32-bit number: `p[n % 3 - 2]` is far past `p` in C
        // where `n % 3` is less than 2: for the printer to widen first.
        // Change 995, `KIRE_INDEX_BACK_NARROW`.)
        Index::Expr(e, k) if *k < 0 => format!("{} - {}", whole(e), -k),
        Index::Expr(e, k) => format!("{} + {k}", expr(e, 12)),
    };
    let mut s;
    let mut rest = &p.segs[..];
    match &p.base {
        // (A reference, holding the address: as the object.)
        Base::Ptr(e) if reference(e) => s = expr(e, 16),
        Base::Ptr(e) => {
            let b = expr(e, 16);
            match p.segs.first() {
                None => return format!("*{}", expr(e, 15)),
                Some(Seg::Field(f)) => s = format!("{b}->{f}"),
                Some(Seg::Index(i)) => s = format!("{b}[{}]", index(i)),
            }
            rest = &rest[1..];
        }
        Base::As(e, to) => {
            s = format!("(({to}){})", expr(e, 15));
            if let Some(Seg::Field(f)) = p.segs.first() {
                s = format!("{s}->{f}");
                rest = &rest[1..];
            }
        }
        Base::Stack(o) => s = var(*o),
        Base::Global(_, n) => s = n.clone(),
    }
    for seg in rest {
        match seg {
            Seg::Field(f) => {
                s.push('.');
                s.push_str(f);
            }
            Seg::Index(i) => s = format!("{s}[{}]", index(i)),
        }
    }
    s
}

/// A variable people can name and type: a stack slot (by its offset) or a
/// register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Var {
    Stack(i64),
    Reg(u8),
    /// One of the values a register holds (`Loc::Web`).
    Web(u8, u16),
}

impl Var {
    /// The variable a location is (stack slots at the full width).
    pub fn of_loc(l: &Loc, full: u8) -> Option<Var> {
        match l {
            Loc::Reg(r) => Some(Var::Reg(*r)),
            Loc::Web(r, n) => Some(Var::Web(*r, *n)),
            Loc::Stack(o, w) if *w == full => Some(Var::Stack(*o)),
            _ => None,
        }
    }

    /// The variable as an expression.
    pub fn expr(&self, full: u8) -> Expr {
        match self {
            Var::Stack(o) => Expr::Loc(Loc::Stack(*o, full)),
            Var::Reg(r) => Expr::reg(*r),
            Var::Web(r, n) => Expr::Loc(Loc::Web(*r, *n)),
        }
    }
}

/// A name and a type given to a variable.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VarInfo {
    pub name: Option<String>,
    pub ty: Option<CType>,
    /// Not given in the project: from debug information, or worked out
    /// (the buffer a string is built in).
    pub debug: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Types where parameter 0 is an `int64_t*`, counting the questions.
    struct Counted {
        env: TypeEnv,
        asked: std::cell::Cell<usize>,
    }

    impl Types for Counted {
        fn env(&self) -> &TypeEnv {
            &self.env
        }
        fn ptr(&self) -> u32 {
            8
        }
        fn leaf_type(&self, e: &Expr) -> Option<CType> {
            self.asked.set(self.asked.get() + 1);
            let int = CType { text: "int64_t".into(), size: 8, kind: TKind::Int, pointee: None };
            matches!(e, Expr::Param(0, _)).then(|| pointer_to(int, 8))
        }
        fn stack_var(&self, _: i64) -> Option<(i64, CType)> {
            None
        }
    }

    #[test]
    fn a_long_sums_types_asked_once_each() {
        // `((p + 8) + 8) + ...`: each level's left side once, not once
        // for the member it may be the address of and once more for the sum
        // (change 463: twice as long with each level; Spotify's libcef.dll's
        // functions of 9 KB never finished).
        let chain = |n: usize| {
            let mut e = Expr::Param(0, 8);
            for _ in 0..n {
                e = Expr::Bin(BinOp::Add, Box::new(e), Box::new(Expr::Const(8, 8)), 8);
            }
            e
        };
        let t = Counted { env: TypeEnv::default(), asked: Default::default() };
        let ty = expr_type(&t, &chain(40));
        assert_eq!(ty.map(|c| c.text), Some("int64_t*".to_string()));
        assert!(t.asked.get() < 200, "{}", t.asked.get());
    }
}
