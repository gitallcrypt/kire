//! Typed memory accesses: what a load or store through a typed pointer (or
//! in a typed stack variable) reaches, as a C access path (`p->next`,
//! `p[i].w[2]`, `cfg.name`) with the type it has. Shared by the printer and
//! the analysis (which passes the types of arguments on to callees).

use super::ctypes::TypeEnv;
use super::ir::*;
use super::proto::{CType, TKind, pointer_to};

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
    t.size == w as u32
        && t.kind != TKind::Aggregate
        && (t.is_float() == fl || (t.kind == TKind::Pointer && !fl) || t.text == "__m128")
}

/// Walk into `ty` to the `w`-byte value at `off`.
fn descend<'e>(
    env: &TypeEnv,
    ty: &CType,
    off: i64,
    w: u8,
    fl: bool,
    segs: &mut Vec<Seg<'e>>,
) -> Option<CType> {
    if off < 0 {
        return None;
    }
    if off == 0 && fits(ty, w, fl) {
        return Some(ty.clone());
    }
    if let Some(e) = ty.pointee.as_deref().filter(|_| is_array(ty)) {
        let es = e.size as i64;
        if es == 0 || off >= ty.size.max(1) as i64 && ty.size > 0 {
            return None;
        }
        segs.push(Seg::Index(Index::Const(off / es)));
        return descend(env, e, off % es, w, fl, segs);
    }
    let r = env.record_of(ty)?;
    let f = env.field_at(r, off as u32, w as u32, fl)?;
    segs.push(Seg::Field(f.name.clone()));
    descend(env, &f.ty, off - f.offset as i64, w, fl, segs)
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
            Expr::Const(k, _) if k < 6 => Some((&**i, 1u64 << k)),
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

/// Pointer arithmetic by whole elements keeps the type: `pt` (the
/// pointer's type) plus the number `n`.
fn whole_elements(t: &dyn Types, pt: CType, n: &Expr) -> Option<CType> {
    let s = pointee_of(t, &pt)?.size as i64;
    let whole = match n {
        Expr::Const(v, w) => sign_extend(*v, *w) % s == 0,
        x => scaled(x).is_some_and(|(_, k)| k as i64 == s),
    };
    whole.then_some(pt)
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
    access_any(t, a, w, fl).filter(|p| !p.segs.iter().any(is_padding))
}

fn access_any<'e>(t: &dyn Types, a: &'e Expr, w: u8, fl: bool) -> Option<Path<'e>> {
    if let Expr::StackAddr(o) = a {
        return stack_access(t, *o, w, fl);
    }
    if let Expr::Global(g) = a {
        return global_access(t, *g, w, fl);
    }
    let (base, idx, c) = split(a);
    let env = t.env();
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
        let ty = descend(env, e, c.rem_euclid(es), w, fl, &mut segs)?;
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
        let ty = descend(env, e, c.rem_euclid(es), w, fl, &mut segs)?;
        return Some(Path {
            base: sp.base,
            segs,
            ty,
        });
    }
    let p = pointee(t, base)?;
    let s = p.size as i64;
    let mut segs = Vec::new();
    match idx {
        Some((i, k)) if k as i64 == s => {
            segs.push(Seg::Index(Index::Expr(i, c.div_euclid(s))));
            let ty = descend(env, &p, c.rem_euclid(s), w, fl, &mut segs)?;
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
                env,
                f.ty.pointee.as_deref()?,
                c - f.offset as i64,
                w,
                fl,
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
            let ty = descend(env, &p, c.rem_euclid(s), w, fl, &mut segs)?;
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
    let (start, ty) = t.stack_var(o)?;
    // A scalar variable: only all of it.
    if ty.kind != TKind::Aggregate && (o != start || w as u32 != ty.size) {
        return None;
    }
    let mut segs = Vec::new();
    let ty = descend(t.env(), &ty, o - start, w, fl, &mut segs)?;
    Some(Path {
        base: Base::Stack(start),
        segs,
        ty,
    })
}

/// A `w`-byte access to address `a`, in a global variable of a known type.
pub fn global_access<'e>(t: &dyn Types, a: u64, w: u8, fl: bool) -> Option<Path<'e>> {
    let (start, name, ty) = t.env().global_at(a)?;
    let mut segs = Vec::new();
    let ty = descend(t.env(), ty, (a - start) as i64, w, fl, &mut segs)?;
    Some(Path {
        base: Base::Global(start, name.to_string()),
        segs,
        ty,
    })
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
    let expr = |e: &Expr, p: u8| match e {
        Expr::Zext(_, 1 | 2, _) if unsigned_idx => expr(e, p),
        Expr::Sext(x, ..) | Expr::Zext(x, ..) => expr(x, p),
        e => expr(e, p),
    };
    let index = |i: &Index| match i {
        Index::Const(k) => k.to_string(),
        Index::Expr(e, 0) => expr(e, 0),
        Index::Expr(e, k) if *k < 0 => format!("{} - {}", expr(e, 12), -k),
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
