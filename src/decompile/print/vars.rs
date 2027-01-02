//! Variables: which registers and stack slots are variables, their names
//! (from their uses, the calls they are passed to), types and widths, and
//! the slots that overlay or pack others.

use super::*;

/// The width of the `float` or `double` a function gives, by its prototype
/// (`sqrt`, `floorf`, one of the binary's) or its name (the preamble's
/// `__rnd_mode`).
pub(super) fn scalar_call(ctx: &Ctx, e: &Expr) -> Option<u8> {
    let Expr::Call(c, _) = e else { return None };
    if crate::switches::on("KIRE_ROUNDED_AS_VECTOR") {
        return None;
    }
    if let Callee::Named(n) = &**c {
        if n.starts_with("_mm") {
            return None;
        }
        if matches!(n.as_str(), "__rsqrtss" | "__rcpss") {
            return Some(4);
        }
        if n.starts_with("__rnd_") {
            return Some(if n.ends_with('f') { 4 } else { 8 });
        }
    }
    let Some(p) = ctx.callee_proto(c) else {
        let Callee::Addr(a) = &**c else { return None };
        return crate::decompile::float_result_width(ctx, *a);
    };
    let t = p.ret;
    if t.is_quad(crate::decompile::Conv::Aapcs64) && ctx.conv == Some(crate::decompile::Conv::Aapcs64) {
        return Some(crate::decompile::simplify::X87_W);
    }
    (t.kind == crate::decompile::proto::TKind::Float && matches!(t.size, 4 | 8)).then_some(t.size as u8)
}

pub(super) fn var_widths(f: &Func, ctx: &Ctx) -> (Widths, HashSet<(u8, u16)>) {
    let full = f.full;
    // The width of the x87 unit's values: `long double`s in 64-bit code
    // with any, else `double`s (`x86::lift`).
    let x87 = || {
        const LONG: u8 = crate::decompile::simplify::X87_W;
        let long = full == 8
            && f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                let mut hit = s.defs().iter().any(|l| matches!(l, Loc::Stack(_, LONG)))
                    || matches!(s.kind, StmtKind::Store(_, _, LONG))
                    || matches!(&s.kind, StmtKind::Call { callee, .. }
                        if ctx.callee_proto(callee).is_some_and(|p| p.ret.is_x87(f.conv)));
                for e in s.exprs() {
                    e.walk(&mut |x| hit |= x.is_float() && x.width() == LONG || matches!(x, Expr::FloatToFloat(_, LONG, _)));
                }
                hit
            });
        if long { LONG } else { 8 }
    };
    let key = |l: &Loc| match l {
        Loc::Reg(r) => Some((*r, 0u16)),
        Loc::Web(r, n) => Some((*r, *n)),
        _ => None,
    };
    // Widths written (none: a call's result whose width isn't known) and
    // read (full: read whole somewhere).
    let mut defs: HashMap<(u8, u16), Option<u8>> = HashMap::default();
    let mut unknown: HashSet<(u8, u16)> = HashSet::default();
    let mut read: HashMap<(u8, u16), u8> = HashMap::default();
    let mut def = |k: (u8, u16), w: Option<u8>| match w {
        Some(w) => {
            let e = defs.entry(k).or_insert(Some(0));
            *e = Some(e.unwrap_or(0).max(w));
        }
        None => {
            unknown.insert(k);
        }
    };
    let mut reads: HashMap<(u8, u16), (u32, u32)> = HashMap::default();
    let mut vec: HashMap<(u8, u16), u8> = HashMap::default();
    // Vector variables given another's value: (to, from).
    let mut copies: Vec<((u8, u16), (u8, u16))> = Vec::new();
    // Those given eight bytes as they are (loaded, moved from an integer
    // register, a struct's), and those read as a `float`.
    let mut moved: HashSet<(u8, u16)> = HashSet::default();
    let mut single: HashSet<(u8, u16)> = HashSet::default();
    // (Read as a `double`; a result of a call through a pointer.)
    let mut double: HashSet<(u8, u16)> = HashSet::default();
    let mut given: HashSet<(u8, u16)> = HashSet::default();
    // (Written other than zero-extended from 1 or 2 bytes.)
    let mut signed: HashSet<(u8, u16)> = HashSet::default();
    for b in &f.blocks {
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Assign(l, e)
                    if let Some(k) = key(l)
                        && k.0 >= crate::decompile::simplify::VEC_BASE.with(|v| v.get()) =>
                {
                    // A vector register: a float, a double or all of it (a
                    // constant is the bits of whichever).
                    let w = match e {
                        Expr::Const(..) => 0,
                        // (Zeroed, `pxor xmm1, xmm1`, for a `float` or a
                        // `double`: by its other values. A sum of `float`s
                        // had been a `double`, and rounded as one. Change
                        // 1008, `KIRE_ZEROED_AS_DOUBLE`.)
                        Expr::FConst(v, _) if *v == 0.0 && !crate::switches::on("KIRE_ZEROED_AS_DOUBLE") => 0,
                        // A copy of another: as wide as that (below).
                        Expr::Loc(src)
                            if let Some(sk) = key(src)
                                && sk.0
                                    >= crate::decompile::simplify::VEC_BASE.with(|v| v.get()) =>
                        {
                            copies.push((k, sk));
                            0
                        }
                        e if e.is_float() => e.width(),
                        e if let Some((_, _, w)) = sign_idiom(ctx, e) => w,
                        // A scalar put there (from memory, a stack slot).
                        e @ (Expr::Load(..) | Expr::Loc(Loc::Stack(..)) | Expr::Bits(..))
                            if matches!(e.width(), 4 | 8) =>
                        {
                            e.width()
                        }
                        // (A rounding's or a square root's, `floorf(x)`: the
                        // number it gives, not a whole vector. Change 1008,
                        // `KIRE_ROUNDED_AS_VECTOR`.)
                        e if let Some(w) = scalar_call(ctx, e) => w,
                        // (A parameter that is a `long double`.)
                        Expr::Param(_, crate::decompile::simplify::X87_W) => crate::decompile::simplify::X87_W,
                        // The x87 stack only holds doubles (`sqrt(st0)`).
                        // (`long double`s in 64-bit code.)
                        _ if crate::decompile::simplify::is_fpu(k.0) => {
                            x87()
                        }
                        // (32-bit ARM's d0-d31 and MIPS's floating-point
                        // registers hold a double at most: `d0 =
                        // sqrt(d0)` isn't a `__m128`.)
                        _ if matches!(
                            f.conv,
                            crate::decompile::Conv::O32
                                | crate::decompile::Conv::Aapcs32
                                | crate::decompile::Conv::RiscV32
                        ) && !crate::switches::on("KIRE_FLOAT_REGS32_OFF") =>
                        {
                            8
                        }
                        // A 256-bit AVX vector load or `_mm256_*` result.
                        Expr::Load(_, 32, _) => 32,
                        Expr::Call(c, _)
                            if matches!(
                                c.as_ref(),
                                Callee::Named(n)
                                    if n.starts_with("_mm256_")
                                        && !n.contains("extract")
                                        && !n.contains("movemask")
                                        && !n.contains("testz")
                            ) =>
                        {
                            32
                        }
                        _ => 16,
                    };
                    if w == 8
                        && matches!(e, Expr::Load(_, 8, _) | Expr::Loc(Loc::Stack(_, 8)) | Expr::Bits(_, 8, _))
                    {
                        moved.insert(k);
                    }
                    // (One `float` put in it on another way: the first.)
                    if w == 4 && e.is_float() {
                        single.insert(k);
                    }
                    let e = vec.entry(k).or_insert(0);
                    *e = (*e).max(w);
                }
                StmtKind::Assign(l, e) if let Some(k) = key(l) => {
                    let me = Expr::Loc(*l);
                    let w = match e {
                        Expr::Zext(_, from, _) => *from,
                        Expr::Const(v, 8)
                            if full == 8 && (0x8000_0000..=0xffff_ffff).contains(v) =>
                        {
                            4
                        }
                        // A partial write keeps the rest: the width of what
                        // is written.
                        Expr::Bin(BinOp::Or, x, y, _) if matches!(&**x, Expr::Bin(BinOp::And, r, _, _) if **r == me) => {
                            match &**y {
                                Expr::Zext(_, w, _) => *w,
                                _ => full,
                            }
                        }
                        e => e.width().max(1),
                    };
                    // (A parameter declared unsigned comes in widened with
                    // zeros: ARM SQLite's `freeSpace`, `u16 iSize`, whose
                    // other values an `int16_t` gave `memset` as negative.
                    // Change 977.)
                    let unsigned_param = matches!(e, Expr::Param(i, 1 | 2)
                        if f.param_decls.get(*i as usize).is_some_and(|d| d.as_ref()
                            .is_some_and(|(_, t)| t.kind == crate::decompile::proto::TKind::Uint && t.size <= 2)));
                    if !matches!(e, Expr::Zext(_, 1 | 2, _)) && !unsigned_param {
                        signed.insert(k);
                    }
                    def(k, Some(w.min(full)));
                }
                StmtKind::Call {
                    ret, ret2, callee, ..
                } => {
                    if let Some(k) = ret.as_ref().and_then(key) {
                        // (A double in a vector register on a 32-bit
                        // processor: 8 bytes, wider than its integers.)
                        let vector = k.0 >= crate::decompile::simplify::VEC_BASE.with(|v| v.get())
                            && matches!(
                                f.conv,
                                crate::decompile::Conv::O32
                                    | crate::decompile::Conv::Aapcs32
                                    | crate::decompile::Conv::RiscV32
                            )
                            && !crate::switches::on("KIRE_VEC_RET_FULL");
                        let w = ctx
                            .callee_proto(callee)
                            .map(|p| p.ret.size as u8)
                            .filter(|w| matches!(w, 1 | 2 | 4 | 8) && (*w <= full || vector));
                        if vector && let Some(w) = w {
                            let e = vec.entry(k).or_insert(0);
                            *e = (*e).max(w);
                        }
                        // (AArch64's `long double`: change 1108.)
                        if ctx.callee_proto(callee).is_some_and(|p| p.ret.is_quad(f.conv)) {
                            let e = vec.entry(k).or_insert(0);
                            *e = (*e).max(crate::decompile::simplify::X87_W);
                        }
                        // (A result on the x87 stack is a double, as there
                        // assigned: without a prototype it had taken the
                        // integers' width on 32-bit x86, `float st0_2 =
                        // floor(x)`, and lost digits before an exact
                        // compare. Change 482, `KIRE_X87_RESULT_FLOAT`.)
                        if crate::decompile::simplify::is_fpu(k.0)
                            && w.is_none()
                            && !crate::switches::on("KIRE_X87_RESULT_FLOAT")
                        {
                            let e = vec.entry(k).or_insert(0);
                            *e = (*e).max(x87());
                        }
                        def(k, w);
                    }
                    // (A vector register's from a function nothing declares.)
                    if let Some(k) = ret.as_ref().and_then(key)
                        && k.0 >= crate::decompile::simplify::VEC_BASE.with(|v| v.get())
                        && matches!(callee, Callee::Ptr(_))
                        && ctx.callee_proto(callee).is_none()
                    {
                        given.insert(k);
                    }
                    if let Some(k) = ret2.as_ref().and_then(key) {
                        def(k, None);
                    }
                }
                _ => {}
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Bits(a, 4, true) => {
                        if let Expr::Loc(l) = &**a
                            && let Some(k) = key(l)
                        {
                            single.insert(k);
                        }
                    }
                    Expr::Bits(a, 8, _) => {
                        if let Expr::Loc(l) = &**a
                            && let Some(k) = key(l)
                        {
                            double.insert(k);
                        }
                    }
                    Expr::Trunc(a, w) => {
                        if let Expr::Loc(l) = &**a
                            && let Some(k) = key(l)
                        {
                            reads.entry(k).or_default().1 += 1;
                            let e = read.entry(k).or_insert(0);
                            *e = (*e).max(*w);
                        }
                    }
                    Expr::Loc(l) => {
                        if let Some(k) = key(l) {
                            reads.entry(k).or_default().0 += 1;
                        }
                    }
                    _ => {}
                });
            }
        }
    }
    for (k, (all, narrow)) in reads {
        if all > narrow {
            // (MIPS: a floating point register read whole is a double's
            // 8 bytes, not the integers' 4.)
            let vector = matches!(
                f.conv,
                crate::decompile::Conv::O32 | crate::decompile::Conv::RiscV32
            ) && k.0 >= crate::decompile::simplify::VEC_BASE.with(|v| v.get());
            read.insert(k, if vector { 8 } else { full });
        }
    }
    // What is written decides (read wider, it is zero-extended: what
    // the processor does); where a width written isn't known, what is
    // read.
    let mut out: HashMap<(u8, u16), u8> = HashMap::default();
    let keys: HashSet<(u8, u16)> = defs
        .keys()
        .chain(unknown.iter())
        .chain(read.keys())
        .copied()
        .collect();
    for k in keys {
        let d = defs.get(&k).copied().flatten().unwrap_or(0);
        let r = read.get(&k).copied().unwrap_or(0);
        let w = if defs.contains_key(&k) && !unknown.contains(&k) {
            d
        } else if unknown.contains(&k) && r == 0 {
            full
        } else {
            d.max(r)
        };
        // (The readable view: written wider than it is ever read, `edx =
        // al & 7` read only as `(int8_t)edx == 5`, as wide as it is read;
        // C keeps what is read. Change 567, `KIRE_READ_WIDTH_VARS_OFF`.)
        let w = if r > 0
            && r < w
            && defs.contains_key(&k)
            && !unknown.contains(&k)
            && k.0 < crate::decompile::simplify::VEC_BASE.with(|v| v.get())
            && !ctx.compilable.get()
            && !crate::switches::on("KIRE_READ_WIDTH_VARS_OFF")
        {
            r
        } else {
            w
        };
        out.insert(k, w);
    }
    // Two floats moved as eight bytes and read one by one (a struct's in
    // xmm0): a whole vector, `__lo_f32(xmm0)`; declared a `double`, C
    // compares both as one. (32-bit ARM and MIPS have no such: their
    // registers hold a double at most.) Change 1003,
    // `KIRE_TWO_FLOATS_AS_DOUBLE`.
    if !matches!(
        f.conv,
        crate::decompile::Conv::O32
            | crate::decompile::Conv::Aapcs32
            | crate::decompile::Conv::RiscV32
    ) && !single.is_empty()
        && !moved.is_empty()
        && !crate::switches::on("KIRE_TWO_FLOATS_AS_DOUBLE")
    {
        let mut more = true;
        while more {
            more = false;
            for (k, sk) in &copies {
                for set in [&mut single, &mut moved] {
                    if set.contains(k) != set.contains(sk) {
                        set.insert(*k);
                        set.insert(*sk);
                        more = true;
                    }
                }
            }
        }
        for k in single.intersection(&moved) {
            if vec.get(k) == Some(&8) && !crate::decompile::simplify::is_fpu(k.0) {
                vec.insert(*k, 16);
            }
        }
    }
    // (What a function through a pointer gives, read as a `float` only: one.
    // Change 1008.)
    for k in given.difference(&double).filter(|k| single.contains(k)) {
        if vec.get(k).is_none_or(|&w| w == 0) && !crate::switches::on("KIRE_FLOAT_RESULT_PTR_OFF") {
            vec.insert(*k, 4);
        }
    }
    // A copy is as wide as what it copies (both ways: they hold the same).
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 20 {
        changed = false;
        rounds += 1;
        for (k, sk) in &copies {
            let a = vec.get(k).copied().unwrap_or(0);
            let b = vec.get(sk).copied().unwrap_or(0);
            let m = a.max(b);
            if m != a || m != b {
                vec.insert(*k, m);
                vec.insert(*sk, m);
                changed = true;
            }
        }
    }
    let mut unsigned: HashSet<(u8, u16)> = out
        .iter()
        .filter(|(k, w)| {
            **w <= 2 && defs.contains_key(k) && !unknown.contains(k) && !signed.contains(k)
        })
        .map(|(k, _)| *k)
        .collect();
    // A 32-bit variable the code uses only unsigned (compared unsigned,
    // shifted right logically, divided unsigned) and never signed: unsigned (change 518; `(uint32_t)edx < 5` had been
    // written for each compare of an `int32_t`). `KIRE_UNSIGNED_VARS_OFF`.
    if !crate::switches::on("KIRE_UNSIGNED_VARS_OFF") {
        let mut votes: HashMap<(u8, u16), (u32, u32)> = HashMap::default();
        let var = |e: &Expr| -> Option<(u8, u16)> {
            match e {
                Expr::Loc(l) => key(l),
                Expr::Trunc(x, 4) => match &**x {
                    Expr::Loc(l) => key(l),
                    _ => None,
                },
                _ => None,
            }
        };
        for b in &f.blocks {
            for s in &b.stmts {
                // (A store's address as a load's, below.)
                if let StmtKind::Store(addr, ..) = &s.kind {
                    addr.walk(&mut |y| {
                        if let Expr::Zext(a, 4, 8) = y
                            && let Some(k) = var(a)
                        {
                            votes.entry(k).or_default().0 += 1;
                        }
                    });
                }
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        let mut vote = |e: &Expr, unsigned: bool| {
                            if let Some(k) = var(e) {
                                let v = votes.entry(k).or_default();
                                if unsigned {
                                    v.0 += 1;
                                } else {
                                    v.1 += 1;
                                }
                            }
                        };
                        match x {
                            Expr::Cmp(op, a, b, _) => match op {
                                CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge => {
                                    vote(a, true);
                                    vote(b, true);
                                }
                                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                                    vote(a, false);
                                    vote(b, false);
                                }
                                _ => {}
                            },
                            Expr::Bin(BinOp::Shr | BinOp::UDiv | BinOp::URem, a, b, _) => {
                                vote(a, true);
                                if !matches!(**b, Expr::Const(..)) {
                                    vote(b, true);
                                }
                            }
                            Expr::Bin(BinOp::Sar | BinOp::SDiv | BinOp::SRem, a, b, _) => {
                                vote(a, false);
                                vote(b, false);
                            }
                            // (Widened with zeros: where registers are 32
                            // bits, chosen (a 64-bit value put together from
                            // two halves); with 64-bit registers every 32-bit
                            // write is: `int top` had come out a `uint32_t`.)
                            Expr::Zext(a, 4, _) if full == 4 => vote(a, true),
                            // (With 64-bit registers, widened with zeros
                            // inside an address: an index the compiler
                            // took for unsigned, `buf[pending++]`, ARM64's
                            // `uxtw`; a signed one is widened with its
                            // sign. Change 522.)
                            Expr::Load(addr, ..) => {
                                addr.walk(&mut |y| {
                                    if let Expr::Zext(a, 4, 8) = y {
                                        vote(a, true);
                                    }
                                });
                            }
                            Expr::Sext(a, 4, _) => vote(a, false),
                            _ => {}
                        }
                    });
                }
            }
        }
        for (k, (u, sg)) in votes {
            // (And 64 bits wide where registers are, in the readable view:
            // `(uint64_t)r9_6 < (uint64_t)r10_5` for each compare of a
            // pointer walked as a number. Change 568,
            // `KIRE_UNSIGNED_VARS64_OFF`.)
            let wide = full == 8
                && out.get(&k) == Some(&8)
                && !ctx.compilable.get()
                && !crate::switches::on("KIRE_UNSIGNED_VARS64_OFF");
            if u > 0 && sg == 0 && (out.get(&k) == Some(&4) || wide) && !vec.contains_key(&k) {
                unsigned.insert(k);
            }
        }
    }
    out.extend(vec);
    (out, unsigned)
}

/// Stack variables whose address is passed where a prototype says a
/// pointer to a struct goes (`stat(path, &st)` with `struct stat*`): that
/// struct, where nothing else is said about the place.
/// Objects on the stack whose address a callee taking any data gets
/// (`lua_load(L, getS, &ls, ...)` with `void* data`), and the slots after
/// it the function only writes: one object, its bytes (`struct LoadS ls =
/// {s, strlen(s)}` was two variables, `var_38 = s; var_30 = len;`, and the
/// recompiling compiler dropped the store to the second, which nothing it
/// could see read, and the `strlen` with it).
fn escaping_objects(
    f: &Func,
    ctx: &Ctx,
    env: &crate::decompile::ctypes::TypeEnv,
    found: &[(i64, crate::decompile::proto::CType)],
) -> Vec<(i64, crate::decompile::proto::CType)> {
    let mut stored: HashMap<i64, u8> = HashMap::default();
    let mut loaded: HashSet<i64> = HashSet::default();
    let mut addressed: HashMap<i64, usize> = HashMap::default();
    let mut passed: Vec<i64> = Vec::new();
    let mut held: Vec<i64> = Vec::new();
    let mut indexed: Vec<i64> = Vec::new();
    let mut chosen: Vec<i64> = Vec::new();
    let mut kept: Vec<i64> = Vec::new();
    let mut derefs: HashSet<i64> = HashSet::default();
    // Bytes a string instruction or `memset`/`memcpy` with a constant
    // length covers from a slot (`rep stosq` of 32 zeroing `a[32]`): the
    // object is at least that big.
    let mut covers: HashMap<i64, i64> = HashMap::default();
    // Constants passed right after a slot's address (see `look`).
    let mut sized_by: HashMap<i64, Vec<i64>> = HashMap::default();
    // The same, by a callee of the binary nothing declares (not a string
    // instruction's count of words, `__movs4(p, &var_e0, 55)`).
    let mut sized_unknown: HashMap<i64, Vec<i64>> = HashMap::default();
    // Passed to a callee nothing declares (what it reads through the
    // pointer not known: `passed_neighbours`, change 610).
    let mut unknown_callee: HashSet<i64> = HashSet::default();
    let mut look = |c: &Callee, args: &[Expr]| {
        let konst = |e: Option<&Expr>| match e? {
            Expr::Const(n, _) => Some(*n as i64),
            Expr::Zext(x, ..) => match **x {
                Expr::Const(n, _) => Some(n as i64),
                _ => None,
            },
            _ => None,
        };
        // (Through its stub, `memset@plt`, by the stub's name.)
        let stub = match c {
            Callee::Addr(t) => (ctx.name_at)(*t).map(|n| n.split('@').next().unwrap_or(&n).to_string()),
            _ => None,
        };
        let named = match c {
            Callee::Named(n) => Some(n.as_str()),
            _ => stub.as_deref().filter(|n| matches!(*n, "memset" | "memcpy" | "memmove")),
        };
        if let (Some(n), Some(Expr::StackAddr(o))) = (named, args.first()) {
            let bytes = match n {
                "__stos1" | "__movs1" => konst(args.get(2)),
                "__stos2" | "__movs2" => konst(args.get(2)).map(|k| k * 2),
                "__stos4" | "__movs4" => konst(args.get(2)).map(|k| k * 4),
                "__stos8" | "__movs8" => konst(args.get(2)).map(|k| k * 8),
                "memset" | "memcpy" | "memmove" => konst(args.get(2)),
                _ => None,
            };
            if let Some(b) = bytes.filter(|b| (1..0x10000).contains(b)) {
                let e = covers.entry(*o).or_insert(0);
                *e = (*e).max(b);
            }
        }
        let p = ctx.callee_proto(c);
        for (k, a) in args.iter().enumerate() {
            let Expr::StackAddr(o) = a else { continue };
            // (Passed with a constant after it, `read(fd, &buf, 2048)`:
            // perhaps its size, whatever the callee is.)
            if let Some(n) = konst(args.get(k + 1)).filter(|n| (2..=0x10000).contains(n)) {
                sized_by.entry(*o).or_default().push(n);
                if p.is_none() && !matches!(c, Callee::Named(_)) {
                    sized_unknown.entry(*o).or_default().push(n);
                }
            }
            let opaque = match &p {
                None => true,
                // (`void* data`, or a number: a prototype worked out from
                // the code, which says nothing of what it points at.)
                Some(p) => p.params.get(k).is_none_or(|q| {
                    q.ty.pointee
                        .as_deref()
                        .is_none_or(|t| t.size <= 1 && env.record_of(t).is_none())
                }),
            };
            if opaque {
                passed.push(*o);
            }
            if p.is_none() {
                unknown_callee.insert(*o);
            }
        }
    };
    // (A slot read or written as itself, `*(T*)(sp + o)`, isn't its
    // address taken: those are counted off.)
    let mut accessed: HashMap<i64, usize> = HashMap::default();
    // Each slot's widest access, and whether its first access (in the
    // order the blocks run, reads before the write in a statement) is a
    // read: what something else filled in (a callee given the object's
    // address: `lua_getinfo(L, "n", &ar)`, then `ar.namewhat` read).
    let mut width: BTreeMap<i64, u8> = BTreeMap::new();
    let mut first_load: HashMap<i64, bool> = HashMap::default();
    for bi in f.rpo() {
        let b = &f.blocks[bi];
        for s in &b.stmts {
            let mut reads: Vec<(i64, u8)> = Vec::new();
            let mut writes: Vec<(i64, u8)> = Vec::new();
            for l in s.defs() {
                if let Loc::Stack(o, w) = l {
                    writes.push((o, w));
                }
            }
            for l in s.uses() {
                if let Loc::Stack(o, w) = l {
                    reads.push((o, w));
                }
            }
            if let StmtKind::Store(Expr::StackAddr(o), _, w) = &s.kind {
                writes.push((*o, *w));
                *accessed.entry(*o).or_default() += 1;
            }
            if let StmtKind::Call { callee, args, .. } = &s.kind {
                look(callee, args);
            }
            // A stack address kept in a register: what is reached through
            // it may be other slots too (`rsi = &head; ... *(rsi + 8) =
            // p;`, then `head.pRight` read as a slot of its own).
            if let StmtKind::Assign(Loc::Reg(_) | Loc::Web(..), Expr::StackAddr(o)) = &s.kind {
                held.push(*o);
            }
            // Kept in something elsewhere (`fs->bl = &bl;`, Lua's blocks, a
            // list through its callers' frames): what reads it there
            // reads the slots after it too. Change 1040,
            // `KIRE_STORED_ADDRESS_ONE_SLOT`.
            if let StmtKind::Store(a, Expr::StackAddr(o), _) = &s.kind
                && !matches!(a, Expr::StackAddr(_))
                && !crate::switches::on("KIRE_STORED_ADDRESS_ONE_SLOT")
            {
                kept.push(*o);
            }
            // One of two places, a variable on the stack the other
            // (`p = malloc(n); if (!p) p = &standin;`): what is reached
            // through it is that variable's, as far as the callee would
            // reach.
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Select(_, a, b) = x {
                        for y in [a, b] {
                            if let Expr::StackAddr(o) = **y {
                                chosen.push(o);
                            }
                        }
                    }
                });
            }
            // A slot indexed (`((int64_t*)&var_158)[i]`): an array, over
            // the slots after it only written as themselves (an inlined
            // `PgHdr *a[32]` zeroed sixteen bytes at a time).
            let indexed_at = |a: &Expr| -> Option<i64> {
                let a = match a {
                    Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => &**x,
                    a => a,
                };
                let Expr::Bin(BinOp::Add, x, y, _) = a else {
                    return None;
                };
                match (&**x, &**y) {
                    (Expr::StackAddr(o), i) | (i, Expr::StackAddr(o))
                        if !matches!(i, Expr::Const(..) | Expr::StackAddr(_)) =>
                    {
                        Some(*o)
                    }
                    _ => None,
                }
            };
            if let StmtKind::Store(a, ..) = &s.kind
                && let Some(o) = indexed_at(a)
            {
                indexed.push(o);
            }
            // Slots whose value is used as an address (a pointer the
            // function keeps there).
            let deref_of = |a: &Expr| -> Option<i64> {
                let slot = |a: &Expr| match a {
                    Expr::Load(x, w, _) if *w == f.full => match **x {
                        Expr::StackAddr(n) => Some(n),
                        _ => None,
                    },
                    Expr::Loc(Loc::Stack(n, w)) if *w == f.full => Some(*n),
                    _ => None,
                };
                // (`p + k`, `p + i * 8`: either side.)
                let a = match a {
                    Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => &**x,
                    a => a,
                };
                match a {
                    Expr::Bin(BinOp::Add | BinOp::Sub, x, y, _) => slot(x).or_else(|| slot(y)),
                    a => slot(a),
                }
            };
            if let StmtKind::Store(a, ..) = &s.kind
                && let Some(n) = deref_of(a)
            {
                derefs.insert(n);
            }
            // (Called through: `(*p->f)(...)`, `(*f)(...)`.)
            let mut through = |e: &Expr| {
                if let Some(n) = deref_of(e) {
                    derefs.insert(n);
                }
                if let Expr::Load(a, ..) = e
                    && let Some(n) = deref_of(a)
                {
                    derefs.insert(n);
                }
            };
            if let StmtKind::Call {
                callee: Callee::Ptr(e),
                ..
            } = &s.kind
            {
                through(e);
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, _) = x
                        && let Callee::Ptr(e) = &**c
                    {
                        through(e);
                    }
                });
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::StackAddr(o) => *addressed.entry(*o).or_default() += 1,
                    Expr::Load(a, w, _) if let Expr::StackAddr(o) = **a => {
                        reads.push((o, *w));
                        *accessed.entry(o).or_default() += 1;
                    }
                    Expr::Load(a, ..) if let Some(o) = indexed_at(a) => indexed.push(o),
                    Expr::Load(a, ..) if let Some(n) = deref_of(a) => {
                        derefs.insert(n);
                    }
                    Expr::Call(c, args) => look(c, args),
                    _ => {}
                });
            }
            for &(o, w) in &reads {
                loaded.insert(o);
                first_load.entry(o).or_insert(true);
                let e = width.entry(o).or_insert(w);
                *e = (*e).max(w);
            }
            for &(o, w) in &writes {
                let e = stored.entry(o).or_insert(w);
                *e = (*e).max(w);
                first_load.entry(o).or_insert(false);
                let e = width.entry(o).or_insert(w);
                *e = (*e).max(w);
            }
        }
    }
    for (o, n) in accessed {
        if let Some(k) = addressed.get_mut(&o) {
            *k = k.saturating_sub(n);
            if *k == 0 {
                addressed.remove(&o);
            }
        }
    }
    let byte = crate::decompile::proto::CType {
        text: "uint8_t".into(),
        size: 1,
        kind: crate::decompile::proto::TKind::Uint,
        pointee: None,
    };
    let mut out = Vec::new();
    let indexed_set: HashSet<i64> = indexed.iter().copied().collect();
    let chosen_set: HashSet<i64> = chosen.iter().copied().collect();
    passed.extend(chosen);
    // (Of those only kept elsewhere: the slots written right after, and not
    // with debug information, which says where a struct is: the members'
    // types would go.)
    kept.retain(|o| {
        f.proto.is_none()
            && !passed.contains(o)
            && !f.vars.get(&crate::decompile::typing::Var::Stack(*o)).is_some_and(|v| v.name.is_some() || v.ty.is_some())
    });
    let kept_only: HashSet<i64> = kept.iter().copied().collect();
    passed.extend(kept);
    let passed_set: HashSet<i64> = passed.iter().copied().collect();
    passed.extend(indexed);
    passed.sort_unstable();
    passed.dedup();
    held.sort_unstable();
    held.dedup();
    let held_all = held.clone();
    held.retain(|o| passed.binary_search(o).is_err());
    // (Held: only slots read and never written as themselves follow, up
    // to the last of them: what else would write them is the pointer.)
    let objects = passed
        .iter()
        .map(|o| (*o, false))
        .chain(held.iter().map(|o| (*o, true)));
    for (o, held) in objects {
        // (Inside an object already made: part of it.)
        if out
            .iter()
            .any(|(s, t): &(i64, crate::decompile::proto::CType)| o > *s && o < s + t.size as i64)
        {
            continue;
        }
        if found.iter().any(|(s, _)| *s == o)
            || f.vars
                .get(&crate::decompile::typing::Var::Stack(o))
                .is_some_and(|v| v.ty.is_some())
        {
            continue;
        }
        // (The object's own first bytes may be accessed only by the
        // callee: then the next slot within 8 bytes.)
        let w0 = width.get(&o).map_or(0, |w| *w as i64);
        // (An address one element below an array debug information
        // declares, never read or written there: the array's, `buf - 1`
        // (gcc's `p = buf - 1; *++p = c`, 32-bit ARM SQLite's
        // `putVarint64`); as a variable of its own, the stores through it
        // missed the array. Change 712, `KIRE_BELOW_ARRAY_OFF`.)
        if w0 == 0
            && !crate::switches::on("KIRE_BELOW_ARRAY_OFF")
            && below_array(f, o).is_some()
        {
            continue;
        }
        let mut end = o + w0;
        // (A slot first read, nothing between: the callee filled it in,
        // however far into the object: an `XMLPrinter`'s member 0x6c bytes
        // in, read after its constructor. One only written: right after.)
        while let Some((&n, &w)) = width.range(end..).next()
            && n < 0
            && !addressed.contains_key(&n)
            && (!held || (!stored.contains_key(&n) && n - end < 0x40))
            && ((stored.contains_key(&n)
                && !loaded.contains(&n)
                && (n == end || (w0 == 0 && n - o <= 8)))
                || (first_load.get(&n) == Some(&true) && n - end < 0x1000 && !kept_only.contains(&o))
                // (Written and read, right after it, within 32 bytes of
                // its start: the callee may read and write it through the
                // pointer, so its place beside the object is kept; as a
                // variable of its own the recompiled code kept it in a
                // register (stripped Lua's `sub_fe80` passing `&var_58`
                // to a call that reads `var_50`, `struct CloseP { level;
                // status; }`; the solver's find). Change 610,
                // `KIRE_PASSED_NEIGHBOURS_OFF`.)
                // (Scalars only, the object's first slot and this, which
                // is no wider than it: a 16-byte copy, a struct the
                // recovery names, stays as it was, `var_38.f8`; nor an
                // 8-byte spill after an `int` passed, SQLite's `isDate`,
                // whose `context` and `argv` had been taken in.)
                || (!held
                    && unknown_callee.contains(&o)
                    && n == end
                    && n - o < 0x20
                    && w0 <= 8
                    && i64::from(w) <= w0
                    // (64-bit: narrower than a pointer; a pointer-wide
                    // neighbour may be a pointer the typing uses as one
                    // (clang OpenSSL's `des_ede3_cfb1_cipher`, curl's
                    // `Curl_altsvc_load` stopped compiling). 32-bit code,
                    // where an `int` is as wide, keeps it: SQLite's
                    // `sqlite3UniqueConstraint` on ARM. Change 614.)
                    && (w < f.full || f.full == 4)
                    // (Not where debug information names either: separate
                    // variables there. And only an object passed to a
                    // callee nothing declares: one with a prototype says
                    // what it reaches, and BusyBox's `udhcpc_main` passing
                    // `&addr` to `inet_aton` had differed so.)
                    && ![o, n].iter().any(|x| {
                        f.vars
                            .get(&crate::decompile::typing::Var::Stack(*x))
                            .is_some_and(|v| v.name.is_some() || v.ty.is_some())
                    })
                    && stored.contains_key(&n)
                    && loaded.contains(&n)
                    // (Not a pointer the function keeps there: an element
                    // of the object, it lost its type, `*var_c[1]` on
                    // 32-bit x86, which doesn't compile.)
                    && !derefs.contains(&n)
                    && !f.vars
                        .get(&crate::decompile::typing::Var::Stack(n))
                        .and_then(|v| v.ty.as_ref())
                        .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
                    && !crate::switches::on("KIRE_PASSED_NEIGHBOURS_OFF")))
        {
            end = n + w as i64;
        }
        // (Indexed: to the next slot or the saved registers, below; past
        // any other slot indexed above it, which may be the same array
        // indexed from another place, `W[i - 15]` as `(&w2)[i]`.)
        // (An array indexed doesn't take in a slot that is a variable of
        // its own: a pointer the function keeps there, used as one.)
        let typed_at = |n: i64| {
            derefs.contains(&n)
                || f.vars
                    .get(&crate::decompile::typing::Var::Stack(n))
                    .and_then(|v| v.ty.as_ref())
                    .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
        };
        // (Nor another object's start: a struct passed to a callee, which
        // may share the bytes in another branch.)
        let other_object = |n: i64| {
            (passed_set.contains(&n) && !indexed_set.contains(&n))
                || found.iter().any(|(s, _)| *s == n)
        };
        // (Nor the slot exactly as far on as a constant passed with its
        // address: `read(fd, &buf, 2048)` and a counter at `buf + 2048`,
        // a variable of its own.)
        let sized_end = |n: i64| {
            !crate::switches::on("KIRE_SIZED_BUFFER_OFF")
                && sized_by.get(&o).is_some_and(|v| v.contains(&(n - o)))
                // (Not inside what a `memset` covers: bzip2's `int
                // ftab[257]`, zeroed whole, its first 1,024 bytes then
                // copied. Change 1025, `KIRE_SIZED_INSIDE_COVER`.)
                && (covers.get(&o).is_none_or(|b| n - o >= *b)
                    || crate::switches::on("KIRE_SIZED_INSIDE_COVER"))
        };
        let first_typed = if indexed_set.contains(&o) {
            width
                .range(o + 1..)
                .map(|(n, _)| *n)
                .find(|n| typed_at(*n) || other_object(*n) || sized_end(*n))
                .unwrap_or(i64::MAX)
        } else {
            i64::MAX
        };
        if indexed_set.contains(&o) {
            let top_indexed = indexed_set
                .iter()
                .copied()
                .filter(|n| *n - o <= 0x400 && *n < first_typed)
                .max()
                .unwrap_or(o);
            end = end.max(top_indexed + 1);
        }
        // (Passed to a callee nothing declares with a constant after it,
        // and the address of a slot within that many bytes taken too, or
        // nothing else there read or written, the slot itself read or
        // written as bytes at most: a buffer of that size. MSVC
        // tinyxml2's `XMLAttribute::SetAttribute(int)`: `char buf[200]`
        // given to its `snprintf`, then `strlen(buf)` inlined, `lea ecx,
        // [buf+1]` ... `sub edi, ecx`, had been `int32_t var_cc` and
        // `var_cb`, two variables C lays out as it likes;
        // `XMLElement::SetText(float)` an `int32_t` the text overran.
        // Change 826, `KIRE_PASSED_SIZE_BUFFER_OFF`.)
        let mut sized_cap: Option<i64> = None;
        if !held
            && unknown_callee.contains(&o)
            && !crate::switches::on("KIRE_PASSED_SIZE_BUFFER_OFF")
            // (One size wherever it is passed: an object passed with
            // other numbers after it, a printer's `PushText(&p, 11)` and
            // more, says nothing of its size.)
            && let Some(&b) = sized_unknown.get(&o).filter(|v| v.iter().all(|x| *x == v[0])).and_then(|v| v.first())
            && o + b <= 0
            && b > w0
            && b >= f.full as i64
            // (Read or written here as bytes at most: a number kept in the
            // slot passed with a code after it, `send(ctx, msg, &rep, 19)`,
            // is no buffer of 19.)
            && w0 <= 1
            && (addressed.keys().chain(held_all.iter()).any(|h| *h > o && *h < o + b)
                || width.range(o + w0.max(1)..o + b).next().is_none())
            && o + b > end
        {
            end = o + b;
            sized_cap = Some(end);
        }
        // (At least what a string instruction or `memset` covers.)
        if let Some(&b) = covers.get(&o)
            && o + b > end
            && o + b <= 0
        {
            end = o + b;
        }
        if end > o + w0.max(1) || indexed_set.contains(&o) || chosen_set.contains(&o) {
            // (What it is read and written as, where that is one width at
            // whole multiples of it: an array of those, `var_38[1] = len`,
            // not bytes cast at each use.)
            let read_end = end;
            // To the next variable, or the saved registers: what the callee
            // writes past the last byte read here is the object's too (an
            // `XMLPrinter` of 0x300 bytes its constructor fills, read here
            // up to 0x70).
            let top = if f.sp == crate::decompile::x86::RSP && !held {
                -8 * f.saved.len() as i64
            } else {
                end
            };
            let next = width.range(end..).next().map_or(top, |(&n, _)| n.min(top));
            // (Not past the size it was passed with.)
            if next > end && sized_cap.is_none_or(|c| c > end) {
                end = next.min(sized_cap.unwrap_or(i64::MAX));
            }
            // (Indexed: the slots after it read and written as themselves
            // are its elements too, `yy[1]` beside `yy[i]`, up to a
            // pointer the function keeps or another object.)
            if indexed_set.contains(&o) && !held {
                end = end.max(top.min(first_typed).min(o + 0x2000));
            }
            end = end.min(first_typed);
            // (At least a byte: one of two places with nothing known of
            // its size, AArch64's `w8 == 0 ? a1 : var_40` with the next
            // slot not found, had been `uint8_t var_40[0]`, which MSVC
            // rejects: C2466; change 467, `KIRE_EMPTY_OBJECT_OFF`.)
            if end <= o && !crate::switches::on("KIRE_EMPTY_OBJECT_OFF") {
                end = o + 1;
            }
            let n = (end - o) as u32;
            let ws: std::collections::BTreeSet<u8> =
                width.range(o..read_end).map(|(_, w)| *w).collect();
            let elem = match ws.iter().next() {
                Some(&w)
                    if ws.len() == 1
                        && matches!(w, 4 | 8)
                        && n.is_multiple_of(w as u32)
                        && width
                            .range(o..read_end)
                            .all(|(k, _)| (k - o) % w as i64 == 0) =>
                {
                    crate::decompile::proto::CType {
                        text: crate::decompile::print::int_type(w, true),
                        size: w as u32,
                        kind: crate::decompile::proto::TKind::Int,
                        pointee: None,
                    }
                }
                _ => byte.clone(),
            };
            out.push((
                o,
                crate::decompile::proto::CType {
                    text: format!("{}[{}]", elem.text, n / elem.size),
                    size: n,
                    kind: crate::decompile::proto::TKind::Aggregate,
                    pointee: Some(Box::new(elem)),
                },
            ));
        }
    }
    out
}

/// The slots whose address a call gets and whose first access in the
/// function, in the order it runs, is a read: variables a callee sets. One
/// right behind an array isn't the array's end (BusyBox's
/// `xwrite_encrypted`: the tag after `aad[16]`). Change 1025,
/// `KIRE_SET_BY_CALLEE_OFF`.
pub(super) fn set_by_callee(f: &Func) -> HashSet<i64> {
    let mut read_first: HashMap<i64, bool> = HashMap::default();
    let mut passed: HashSet<i64> = HashSet::default();
    if crate::switches::on("KIRE_SET_BY_CALLEE_OFF") {
        return passed;
    }
    for bi in f.rpo() {
        for s in &f.blocks[bi].stmts {
            if let StmtKind::Call { args, .. } = &s.kind {
                passed.extend(args.iter().filter_map(|a| match a {
                    Expr::StackAddr(o) => Some(*o),
                    _ => None,
                }));
            }
            for l in s.uses() {
                if let Loc::Stack(o, _) = l {
                    read_first.entry(o).or_insert(true);
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, ..) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        read_first.entry(o).or_insert(true);
                    }
                });
            }
            if let StmtKind::Store(Expr::StackAddr(o), ..) = &s.kind {
                read_first.entry(*o).or_insert(false);
            }
            for l in s.defs() {
                if let Loc::Stack(o, _) = l {
                    read_first.entry(o).or_insert(false);
                }
            }
        }
    }
    passed.retain(|o| read_first.get(o) == Some(&true));
    passed
}

/// The array debug information declares right above the stack address
/// `o`, one element on (`buf` for `buf - 1`): its start and how many
/// elements below it `o` is.
pub(crate) fn below_array(f: &crate::decompile::passes::Func, o: i64) -> Option<(i64, i64)> {
    let (start, ty) = f
        .vars
        .iter()
        .filter_map(|(v, i)| match (v, &i.ty) {
            (crate::decompile::typing::Var::Stack(s), Some(t)) if *s > o && i.debug && i.name.is_some() => {
                Some((*s, t))
            }
            _ => None,
        })
        .min_by_key(|(s, _)| *s)?;
    let elem = ty.pointee.as_deref()?;
    if ty.kind != crate::decompile::proto::TKind::Aggregate || elem.size == 0 || start - o != elem.size as i64 {
        return None;
    }
    Some((start, 1))
}

/// A Win32 parameter giving the size of the buffer before it: a count of
/// characters or bytes (`cchBufferMax`, `cbData`, `nMaxCount`, `nSize`).
fn win32_size(n: &str) -> bool {
    let camel = |p: &str| {
        n.strip_prefix(p)
            .and_then(|r| r.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase())
    };
    camel("cch")
        || camel("cb")
        || matches!(
            n,
            "nMaxCount" | "nSize" | "nBufferLength" | "uSize" | "cchMax" | "cbMax"
        )
}

/// Whether a type's text names characters (`char`, `CHAR`, `WCHAR`,
/// `wchar_t`, `TCHAR`).
fn is_char_text(t: &str) -> bool {
    let t = t.trim_start_matches("const ").trim();
    matches!(
        t,
        "char"
            | "CHAR"
            | "WCHAR"
            | "wchar_t"
            | "TCHAR"
            | "signed char"
            | "unsigned char"
            | "OLECHAR"
    )
}

pub(super) fn passed_structs(
    f: &Func,
    ctx: &Ctx,
    mut vars: BTreeMap<i64, crate::decompile::proto::CType>,
    param_slots: &HashMap<i64, u32>,
) -> BTreeMap<i64, crate::decompile::proto::CType> {
    let env = ctx.types.borrow().clone();
    let mut found: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    // Slots written whole as one value (`var_4 = 1; setsockopt(..., &var_4,
    // 4)`): the value, not a buffer of its bytes.
    let mut whole: HashSet<(i64, u64)> = HashSet::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Store(Expr::StackAddr(o), _, w) | StmtKind::Assign(Loc::Stack(o, w), _) => {
                whole.insert((*o, *w as u64));
            }
            _ => {}
        }
    }
    // Every stack offset the function reads, writes or takes the address
    // of: where a buffer passed without its size can end.
    let mut used: std::collections::BTreeSet<i64> = Default::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in st.defs().into_iter().chain(st.uses()) {
            if let Loc::Stack(o, _) = l {
                used.insert(o);
            }
        }
        for e in st.exprs() {
            e.walk(&mut |x| {
                if let Expr::StackAddr(o) = x {
                    used.insert(*o);
                }
            });
        }
    }
    let covered = zeroed(f, ctx);
    let indexed = if covered.is_empty() { Default::default() } else { indexed_bases(f) };
    let mut look = |c: &Callee, args: &[Expr]| {
        let Some(p) = ctx.callee_proto(c) else { return };
        for (k, (a, pp)) in args.iter().zip(&p.params).enumerate() {
            let Expr::StackAddr(o) = a else { continue };
            // A buffer and its size (`read(fd, &buf, 110)`): that many
            // bytes (what is read into it isn't other variables).
            let size = args.get(k + 1).and_then(|a| match a {
                Expr::Const(n, _) => Some(*n),
                Expr::Zext(c, ..) | Expr::Sext(c, ..) => match **c {
                    Expr::Const(n, _) => Some(n),
                    _ => None,
                },
                _ => None,
            });
            // (Not less than a `memset` covers: bzip2's `int ftab[257]`,
            // zeroed whole, its first 1,024 bytes then copied, had been
            // `uint8_t src[1024]`. Change 1025, `KIRE_SIZED_INSIDE_COVER`.)
            let covers = covered
                .get(o)
                .map(|c| *c as u64)
                .filter(|c| size.is_some_and(|n| *c > n) && !crate::switches::on("KIRE_SIZED_INSIDE_COVER"));
            let size = covers.or(size);
            // (Not a variable debug information types: `uint32_t v`.)
            let typed = f
                .vars
                .get(&crate::decompile::typing::Var::Stack(*o))
                .is_some_and(|v| v.ty.is_some());
            if !typed
                && let (Some(q), Some(n)) = (p.params.get(k + 1), size.as_ref())
                && !whole.contains(&(*o, *n))
                && matches!(
                    q.ty.kind,
                    crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint
                )
                && (q.ty.text.contains("size_t")
                    || q.name.as_deref().is_some_and(win32_size)
                    || q.name.as_deref().is_some_and(|n| {
                        matches!(
                            n,
                            "n" | "len"
                                | "size"
                                | "count"
                                | "nbytes"
                                | "sz"
                                | "maxlen"
                                | "bufsize"
                                | "buflen"
                                | "length"
                                | "nmemb"
                                | "cnt"
                        )
                    }))
                && (2..=0x10000).contains(n)
                && pp
                    .ty
                    .pointee
                    .as_deref()
                    // (Bytes: `void*`, `char*`, or wide characters; a struct
                    // pointer types it as the struct.)
                    .is_none_or(|t| {
                        (t.size <= 1 || t.size == ctx.abi.wchar && is_char_text(&t.text))
                            && env.record_of(t).is_none()
                    })
            {
                // Characters where the callee says so (`LPSTR`: `char
                // text[128]`; `LPWSTR` and a count of characters, `cch...`:
                // that many `wchar_t`s), else bytes.
                let pointee = pp.ty.pointee.as_deref();
                let wide = pointee.is_some_and(|t| t.size == ctx.abi.wchar && is_char_text(&t.text))
                    && q.name.as_deref().is_some_and(|n| n.starts_with("cch"));
                let (elem, count, size) = if wide {
                    ("wchar_t", *n, *n as u32 * ctx.abi.wchar)
                } else if pointee.is_some_and(|t| t.size == 1 && is_char_text(&t.text)) {
                    ("char", *n, *n as u32)
                } else if covers.is_some()
                    && let Some(w @ (4 | 8)) = indexed.get(o).copied()
                    && n.is_multiple_of(u64::from(w))
                {
                    // (Read and written as numbers of one width: those.)
                    (if w == 4 { "int32_t" } else { "int64_t" }, *n / u64::from(w), *n as u32)
                } else {
                    ("uint8_t", *n, *n as u32)
                };
                let one = crate::decompile::proto::CType {
                    text: elem.into(),
                    size: size / count as u32,
                    kind: if elem == "uint8_t" {
                        crate::decompile::proto::TKind::Uint
                    } else {
                        crate::decompile::proto::TKind::Int
                    },
                    pointee: None,
                };
                found.push((
                    *o,
                    crate::decompile::proto::CType {
                        text: format!("{elem}[{count}]"),
                        size,
                        kind: crate::decompile::proto::TKind::Aggregate,
                        pointee: Some(Box::new(one)),
                    },
                ));
                continue;
            }
            // Characters a callee writes, without their size (`wsprintfA(&text,
            // ...)`): as many as there are up to the next thing on the stack
            // (`char text[64]`).
            if !typed
                && size.is_none()
                && !crate::switches::on("KIRE_BUFFER_BY_GAP_OFF")
                && let Some(t) = pp.ty.pointee.as_deref()
                && t.size == 1
                && is_char_text(&t.text)
                && !pp.ty.text.starts_with("const")
                && !pp.ty.text.starts_with("LPC")
                && let Some(&next) = used.range(*o + 1..).next()
                && (8..=4096).contains(&(next - *o))
                && (*o >= 0 || next <= 0)
            {
                let n = (next - *o) as u32;
                found.push((
                    *o,
                    crate::decompile::proto::CType {
                        text: format!("char[{n}]"),
                        size: n,
                        kind: crate::decompile::proto::TKind::Aggregate,
                        pointee: Some(Box::new(crate::decompile::proto::CType {
                            text: "char".into(),
                            size: 1,
                            kind: crate::decompile::proto::TKind::Int,
                            pointee: None,
                        })),
                    },
                ));
                continue;
            }
            let Some(t) = pp.ty.pointee.as_deref() else {
                continue;
            };
            if let Some(r) = env.record_of(t)
                && r.size > 0
            {
                let mut t = t.clone();
                t.size = r.size;
                // The variable itself isn't const (the callee only reads it).
                t.text = t.text.trim_start_matches("const ").to_string();
                found.push((*o, t));
            }
        }
    };
    let mut rets: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    // A struct passed by value where the caller copied it to the stack
    // (32-bit x86, change 638): the slots there one variable of it, not
    // four `int32_t`s read as one (`*(SDL_GUID*)&var_58`).
    let struct_args = !crate::switches::on("KIRE_X86_STACK_STRUCT_ARGS_OFF");
    let mut copied: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    // (A call inside an expression too, `x += area(p)`: change 1003.)
    let in_expressions = !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF");
    let mut copies = |callee: &Callee, args: &[Expr]| {
        if (struct_args && f.conv == crate::decompile::Conv::Cdecl32
            || crate::decompile::proto::Proto::structs_on_stack(f.conv)
            // (Win64: the copy whose address is passed. Change 1005.)
            || f.conv == crate::decompile::Conv::Win64 && !crate::switches::on("KIRE_WIN64_STRUCT_PARTS_OFF"))
            && let Some(p) = ctx.callee_proto(callee)
        {
            for (a, pp) in args.iter().zip(&p.params) {
                if let Expr::Call(c, v) = a
                    && matches!(&**c, Callee::Named(n) if n.starts_with(crate::decompile::passes::STRUCT_REF))
                    && let [Expr::StackAddr(o)] = v.as_slice()
                    && pp.ty.kind == crate::decompile::proto::TKind::Aggregate
                    && let Some(r) = env.record_of(&pp.ty)
                    && r.size > 0
                {
                    let mut t = pp.ty.clone();
                    t.size = r.size;
                    copied.push((*o, t));
                }
            }
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &s.kind {
                look(callee, args);
                copies(callee, args);
            }
            // A struct returned through memory the caller gives, into a
            // stack slot: the slot a variable of the struct
            // (`OSSL_PARAM var_a0;`).
            if let StmtKind::Call { callee, hints, args, tail: false, .. } = &s.kind
                && let Some(d) = hints.into.as_deref().or_else(|| {
                    ctx.callee_proto(callee).is_none().then(|| args.first()).flatten()
                })
                && let Expr::StackAddr(o) = *d
                && !crate::switches::on("KIRE_RET_MEM_SLOT_OFF")
                && let Some(ret) = ctx.ret_mem_of(callee, f.conv)
                && let Some(r) = env.record_of(&ret)
                && r.size > 0
            {
                let mut t = ret;
                t.size = r.size;
                rets.push((o, t));
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, args) = x {
                        look(c, args);
                        if in_expressions {
                            copies(c, args);
                        }
                    }
                });
            }
        }
    }
    found.extend(rets);
    // (32-bit x86: a store of 8 or 16 bytes that goes on past one, a
    // `double` for another call from its last word on, `movaps [esp], xmm0`
    // of twelve bytes and the argument after them: those bytes too. Change
    // 1007.)
    if f.conv == crate::decompile::Conv::Cdecl32 && crate::decompile::proto::Proto::small_structs32() {
        let of: Vec<(i64, i64)> = copied.iter().map(|(o, t)| (*o, *o + i64::from(t.size))).collect();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(Loc::Stack(x, w @ (8 | 16)), _) | StmtKind::Store(Expr::StackAddr(x), _, w @ (8 | 16)) = &s.kind
                && of.iter().any(|&(a, b)| (a..b).contains(x) && *x + i64::from(*w) > b)
            {
                copied.push((*x, byte_array(u32::from(*w))));
            }
        }
    }
    // (A struct a parameter points to, copied whole: `ImFontConfig dst; memcpy(
    // &dst, font_cfg, 160)`. It had been the 40 bytes another call was given
    // and what was read of the rest variables of their own, which C needn't
    // put after them. Dear ImGui's `ImFontAtlas::AddFontDefault`. Change
    // 1050, `KIRE_COPIED_STRUCT_PIECES`.)
    if !crate::switches::on("KIRE_COPIED_STRUCT_PIECES") {
        let copies = written_by(f, ctx, &["memcpy", "memmove"]);
        let mut from: Vec<(i64, u32)> = Vec::new();
        for s in f.blocks.iter().flat_map(|b| &b.stmts).filter(|_| !copies.is_empty()) {
            if let StmtKind::Call { args, .. } = &s.kind
                && let [Expr::StackAddr(o), Expr::Param(i, _), ..] = args.as_slice()
                && copies.contains_key(o)
            {
                from.push((*o, *i));
            }
        }
        for (o, i) in from {
            if let Some((_, t)) = f.param_decls.get(i as usize).and_then(|p| p.as_ref())
                && let Some(e) = t.pointee.as_deref()
                && let Some(r) = env.record_of(e)
                && i64::from(r.size) == copies[&o]
                && !vars.contains_key(&o)
            {
                let mut t = e.clone();
                t.size = r.size;
                t.text = t.text.trim_start_matches("const ").to_string();
                copied.push((o, t));
            }
        }
    }
    // (Two calls' structs in one place: the larger, which holds both;
    // `var_88` a `params7` then passed as a 40-byte `params`. Change 968.)
    copied.sort_by_key(|(o, t)| (*o, std::cmp::Reverse(t.size)));
    copied.dedup_by_key(|x| x.0);
    // (Two that share only some of their bytes, the arguments of two calls
    // whose stacks aren't aligned alike: the bytes of both. Change 1003.)
    if in_expressions {
        let mut merged: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
        for (o, t) in copied {
            if let Some((a, l)) = merged.last_mut()
                && o < *a + i64::from(l.size)
            {
                let end = (o + i64::from(t.size)).max(*a + i64::from(l.size));
                if end > *a + i64::from(l.size) {
                    *l = byte_array((end - *a) as u32);
                }
                continue;
            }
            merged.push((o, t));
        }
        copied = merged;
    }
    // (One shorter than its place, `struct { char a, b; }` in a word, and
    // written as the whole word: all of the place's bytes, or C takes the
    // write to go past it and leaves it out. Change 1004,
    // `KIRE_SHORT_STACK_STRUCT`.)
    if !crate::switches::on("KIRE_SHORT_STACK_STRUCT") {
        let word = i64::from(f.full);
        for (o, t) in &mut copied {
            let (a, end) = (*o, *o + i64::from(t.size));
            let place = a + i64::from(t.size.next_multiple_of(word as u32));
            if end == place {
                continue;
            }
            let mut past = false;
            let mut see = |x: i64, w: u8| past |= (a..end).contains(&x) && x + i64::from(w) > end && x + i64::from(w) <= place;
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                match &s.kind {
                    StmtKind::Assign(Loc::Stack(x, w), _) | StmtKind::Store(Expr::StackAddr(x), _, w) => see(*x, *w),
                    _ => {}
                }
            }
            if past {
                *t = byte_array((place - a) as u32);
            }
        }
    }
    // (32-bit x86: where each struct another function fills in, or is
    // passed, is, which an array before it doesn't go on into: the ten
    // words a struct is copied from, `int32_t var_68[18]` over the one at
    // var_40. Change 1007.)
    let structs: Vec<i64> = if f.conv == crate::decompile::Conv::Cdecl32 && crate::decompile::proto::Proto::small_structs32() {
        found.iter().chain(&copied).map(|x| x.0).collect()
    } else {
        Vec::new()
    };
    let larger: Vec<(i64, u32)> = copied.iter().map(|(o, t)| (*o, t.size)).collect();
    found.extend(copied);
    // (Copied to with a constant length and indexed from places inside it,
    // all by one width: an array of that many. bzip2's `ftabCopy[256]`,
    // copied whole and read as `ftabCopy[k + 1]`, was an `int64_t dst` and
    // an array after it, which C needn't put side by side. Change 1025,
    // `KIRE_COPIED_ARRAY_OFF`.)
    let mut arrays: Vec<(i64, i64)> = Vec::new();
    if !crate::switches::on("KIRE_COPIED_ARRAY_OFF") {
        let copies = written_by(f, ctx, &["memcpy", "memmove"]);
        let bases = if copies.is_empty() { Default::default() } else { indexed_bases(f) };
        for (&o, &n) in &copies {
            let mut inside = bases.range(o..(o + n).min(0));
            let Some((_, &w @ (2 | 4 | 8))) = inside.clone().next() else { continue };
            let w = i64::from(w);
            // (What debug information or the recovery types stays.)
            let typed = f.vars.iter().any(|(v, i)| {
                matches!(v, crate::decompile::typing::Var::Stack(s) if (o..o + n).contains(s))
                    && (i.debug || i.ty.as_ref().is_some_and(|t| t.kind == crate::decompile::proto::TKind::Aggregate))
            });
            if typed
                || n % w != 0
                || o + n > 0
                || !inside.all(|(b, x)| (b - o) % w == 0 && i64::from(*x) == w)
                || found.iter().any(|(s, t)| *s < o + n && o < *s + i64::from(t.size))
            {
                continue;
            }
            let elem = crate::decompile::proto::CType {
                text: super::int_type(w as u8, true),
                size: w as u32,
                kind: crate::decompile::proto::TKind::Int,
                pointee: None,
            };
            arrays.push((o, o + n));
            found.push((
                o,
                crate::decompile::proto::CType {
                    text: format!("{}[{}]", elem.text, n / w),
                    size: n as u32,
                    kind: crate::decompile::proto::TKind::Aggregate,
                    pointee: Some(Box::new(elem)),
                },
            ));
        }
    }
    let mut escaping = escaping_objects(f, ctx, &env, &found);
    escaping.retain(|(o, _)| !arrays.iter().any(|(a, end)| (*a..*end).contains(o)));
    found.extend(escaping);
    // (One that starts inside what a `memset` covers is part of that:
    // `PgHdr* a[32]` in SQLite's `sqlite3PcacheDirtyList`, all of it
    // zeroed, then walked from `a[1]`, was three variables. Change 977.)
    let covers = zeroed(f, ctx);
    let mut whole: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    for (a, t) in walked_arrays(f) {
        let w = i64::from(f.full);
        let around = covers.iter().find(|&(&o, &n)| {
            o < a && a + i64::from(t.size) <= o + n && n % w == 0 && (a - o) % w == 0 && o + n <= 0
        });
        let Some((&o, &n)) = around else {
            found.push((a, t));
            continue;
        };
        let elem = crate::decompile::proto::CType {
            text: super::int_type(w as u8, true),
            size: w as u32,
            kind: crate::decompile::proto::TKind::Int,
            pointee: None,
        };
        let t = crate::decompile::proto::CType {
            text: format!("{}[{}]", elem.text, n / w),
            size: n as u32,
            kind: crate::decompile::proto::TKind::Aggregate,
            pointee: Some(Box::new(elem)),
        };
        if !whole.iter().any(|x| x.0 == o) {
            whole.push((o, t));
        }
    }
    // (Change 952, `KIRE_INDEXED_SLOT_HELD_OFF`: an indexed array where a
    // one-element array was inferred,
    // `int32_t var_388[1]` for FreeBSD AArch64 bzip2's `stackLo[100]`:
    // the indexed one.)
    let mut indexed = indexed_arrays(f, &vars, &used);
    indexed.retain(|(o, _)| !whole.iter().any(|(a, t)| a <= o && *o < a + i64::from(t.size)));
    indexed.extend(whole);
    let grow = !crate::switches::on("KIRE_INDEXED_SLOT_HELD_OFF");
    for (o, t) in indexed.iter().filter(|_| grow) {
        if vars.get(o).is_some_and(|v| {
            v.kind == crate::decompile::proto::TKind::Aggregate && v.size > 0 && v.size < t.size
                && v.pointee.as_deref().is_some_and(|p| p.size == v.size)
        }) {
            vars.remove(o);
        }
    }
    found.extend(indexed.iter().cloned());
    found.retain(|(o, t)| !larger.iter().any(|(at, n)| at == o && t.size < *n));
    for (o, t) in &mut found {
        if let Some(e) = t.pointee.clone().filter(|e| e.size > 0 && t.text == format!("{}[{}]", e.text, t.size / e.size))
            && let Some(at) = structs.iter().filter(|&&s| s > *o && s < *o + i64::from(t.size)).min()
            && (at - *o) % i64::from(e.size) == 0
        {
            t.size = (at - *o) as u32;
            t.text = format!("{}[{}]", e.text, t.size / e.size);
        }
    }
    found.sort_by_key(|x| x.0);
    found.dedup_by(|a, b| a.0 == b.0 && a.1.text == b.1.text);
    for (o, t) in found {
        let end = o + t.size as i64;
        // Not over a parameter, another struct, or the return address.
        let clash = vars
            .iter()
            .any(|(s, v)| *s < end && o < s + v.size.max(1) as i64)
            || param_slots.keys().any(|s| (o..end).contains(s))
            || (o < 0 && end > 0);
        if !clash {
            vars.insert(o, t);
        }
    }
    // (And over a one-element array found there by another way, the
    // indexed one.)
    for (o, t) in indexed.into_iter().filter(|_| grow) {
        let end = o + t.size as i64;
        let small = vars.get(&o).is_some_and(|v| {
            v.kind == crate::decompile::proto::TKind::Aggregate
                && v.size < t.size
                && v.pointee.as_deref().is_some_and(|p| p.size == v.size)
        });
        let clash = vars
            .iter()
            .any(|(s, v)| *s != o && *s < end && o < s + v.size.max(1) as i64)
            || param_slots.keys().any(|s| (o..end).contains(s));
        if small && !clash {
            vars.insert(o, t);
        }
    }
    // (An array set with a wider store that starts before it, `movaps
    // [rsp-0x38], xmm0` where the code then indexes from `rsp-0x34`: it
    // starts there, `(&var_38[1])[i]`. Change 1040,
    // `KIRE_ARRAY_FROM_VECTOR_OFF`.)
    if !crate::switches::on("KIRE_ARRAY_FROM_VECTOR_OFF") {
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            // (A vector register's: a pointer kept there in turn is its own.)
            let StmtKind::Store(Expr::StackAddr(s), _, w @ 16..) = st.kind else { continue };
            let Some((&o, t)) = vars.range(s + 1..s + i64::from(w)).next() else { continue };
            let Some(e) = t.pointee.clone().filter(|e| e.size > 0 && t.text == format!("{}[{}]", e.text, t.size / e.size)) else {
                continue;
            };
            let size = t.size + (o - s) as u32;
            if (o - s) % i64::from(e.size) != 0
                || o + i64::from(t.size) < s + i64::from(w)
                || vars.iter().any(|(v, t)| *v <= s && s < v + i64::from(t.size.max(1)))
                || param_slots.keys().any(|p| (s..o).contains(p))
            {
                continue;
            }
            let t = crate::decompile::proto::CType {
                text: format!("{}[{}]", e.text, size / e.size),
                size,
                kind: crate::decompile::proto::TKind::Aggregate,
                pointee: Some(e),
            };
            vars.remove(&o);
            vars.insert(s, t);
        }
    }
    for (o, t) in partly_shared(f, &vars, param_slots) {
        vars.insert(o, t);
    }
    vars
}

/// Slots that share only some of their bytes (4 bytes at -0x34 and 8 at
/// -0x30 read as 8 at -0x34, two floats put together): the bytes of all of
/// them as one variable. Declared one by one, C puts each where it likes.
/// Not where one of a debug or found variable is among them. Change 1003,
/// `KIRE_SHARED_SLOTS_APART`.
fn partly_shared(
    f: &Func,
    vars: &std::collections::BTreeMap<i64, crate::decompile::proto::CType>,
    param_slots: &HashMap<i64, u32>,
) -> Vec<(i64, crate::decompile::proto::CType)> {
    if crate::switches::on("KIRE_SHARED_SLOTS_APART") {
        return Vec::new();
    }
    let mut used: std::collections::BTreeSet<(i64, i64)> = std::collections::BTreeSet::new();
    let mut see = |o: i64, w: u8| {
        if o < 0 && o > crate::decompile::split::SHARED_OBJECTS {
            used.insert((o, o + i64::from(w.max(1))));
        }
    };
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, w) = l {
                see(o, w);
            }
        }
        if let StmtKind::Store(Expr::StackAddr(o), _, w) = &s.kind {
            see(*o, *w);
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Load(a, w, _) = x
                    && let Expr::StackAddr(o) = **a
                {
                    see(o, *w);
                }
            });
        }
    }
    let mut out = Vec::new();
    let mut group: Vec<(i64, i64)> = Vec::new();
    let mut end = i64::MIN;
    let mut close = |group: &mut Vec<(i64, i64)>, end: i64| {
        let part = group
            .iter()
            .enumerate()
            .any(|(k, &(a, b))| group[k + 1..].iter().any(|&(c, d)| a < c && c < b && b < d));
        if part
            && let Some(&(start, _)) = group.first()
            && !vars.iter().any(|(s, t)| *s < end && start < s + i64::from(t.size.max(1)))
            && !param_slots.keys().any(|s| (start..end).contains(s))
        {
            out.push((start, byte_array((end - start) as u32)));
        }
        group.clear();
    };
    for (a, b) in used {
        if a >= end {
            close(&mut group, end);
            end = b;
        }
        end = end.max(b);
        group.push((a, b));
    }
    close(&mut group, end);
    out
}

/// `uint8_t[n]`.
fn byte_array(n: u32) -> crate::decompile::proto::CType {
    crate::decompile::proto::CType {
        text: format!("uint8_t[{n}]"),
        size: n,
        kind: crate::decompile::proto::TKind::Aggregate,
        pointee: Some(Box::new(crate::decompile::proto::CType {
            text: "uint8_t".into(),
            size: 1,
            kind: crate::decompile::proto::TKind::Uint,
            pointee: None,
        })),
    }
}

/// The stack addresses a `memset` of a constant size starts at, and the
/// size.
fn zeroed(f: &Func, ctx: &Ctx) -> HashMap<i64, i64> {
    written_by(f, ctx, &["memset"])
}

/// The same for the library functions `names`.
fn written_by(f: &Func, ctx: &Ctx, names: &[&str]) -> HashMap<i64, i64> {
    let mut out: HashMap<i64, i64> = HashMap::default();
    let mut look = |c: &Callee, args: &[Expr]| {
        let named = match c {
            Callee::Named(n) => names.contains(&n.as_str()),
            Callee::Addr(t) => {
                (ctx.name_at)(*t).is_some_and(|n| names.contains(&n.split('@').next().unwrap_or(&n)))
            }
            _ => false,
        };
        let n = match args.get(2) {
            Some(Expr::Const(n, _)) => *n as i64,
            Some(Expr::Zext(x, ..)) if let Expr::Const(n, _) = **x => n as i64,
            _ => return,
        };
        if let Some(Expr::StackAddr(o)) = args.first()
            && named
            && (1..0x10000).contains(&n)
        {
            let e = out.entry(*o).or_insert(0);
            *e = (*e).max(n);
        }
    };
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Call { callee, args, .. } = &s.kind {
            look(callee, args);
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Call(c, args) = x {
                    look(c, args);
                }
            });
        }
    }
    out
}

/// The stack addresses read or written with an index that isn't a
/// constant (`*(int32_t*)(&var_668 + i * 4)`), with the width.
fn indexed_bases(f: &Func) -> std::collections::BTreeMap<i64, u8> {
    // (Or through a register given the address, of one slot only: `x5 =
    // &var_1f8; ... ((int32_t*)x5)[i]`, FreeBSD AArch64 bzip2's `stackHi`.
    // Only where the array ends is taken from it: what else the register
    // holds elsewhere doesn't matter.)
    let mut held: HashMap<Loc, Option<i64>> = HashMap::default();
    let held_on = !crate::switches::on("KIRE_INDEXED_SLOT_HELD_OFF");
    for st in f.blocks.iter().flat_map(|b| &b.stmts).filter(|_| held_on) {
        if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), Expr::StackAddr(o)) = &st.kind {
            held.entry(*l)
                .and_modify(|x| {
                    if *x != Some(*o) {
                        *x = None;
                    }
                })
                .or_insert(Some(*o));
        }
    }
    let mut out = std::collections::BTreeMap::new();
    let mut see = |a: &Expr, w: u8| {
        let Expr::Bin(BinOp::Add, b, i, _) = a else { return };
        let o = match &**b {
            Expr::StackAddr(o) => *o,
            Expr::Loc(l) => match held.get(l) {
                Some(Some(o)) => *o,
                _ => return,
            },
            _ => return,
        };
        let scaled = match &**i {
            Expr::Bin(BinOp::Mul, _, k, _) => matches!(**k, Expr::Const(k, _) if k == u64::from(w)),
            Expr::Bin(BinOp::Shl, _, k, _) => matches!(**k, Expr::Const(k, _) if k < 4 && 1u64 << k == u64::from(w)),
            Expr::Const(..) => false,
            _ => w == 1,
        };
        if scaled {
            out.entry(o).or_insert(w);
        }
    };
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Store(a, _, w) = &st.kind {
            see(a, *w);
        }
        for e in st.exprs() {
            e.walk(&mut |x| {
                if let Expr::Load(a, w, _) = x {
                    see(a, *w);
                }
            });
        }
    }
    out
}

/// An indexed base a few elements (1 to 4) below another, or below an
/// array known already: where a loop from the k-th element reads the
/// array (`ftab[rax - 3]`), not a variable of its own.
pub(crate) fn biased_base(
    o: i64,
    w: u8,
    bases: &std::collections::BTreeMap<i64, u8>,
    arrays: &BTreeMap<i64, crate::decompile::proto::CType>,
) -> Option<(i64, i64)> {
    (1..=4i64).map(|k| (o + k * i64::from(w), k)).find(|(s, _)| {
        bases.get(s) == Some(&w)
            || arrays.get(s).is_some_and(|t| {
                t.kind == crate::decompile::proto::TKind::Aggregate
                    && t.pointee.as_deref().is_some_and(|p| p.size == u32::from(w))
            })
    })
}

/// Of the bases below an array (`far_below`), those named nowhere else:
/// no variables.
pub(super) fn only_indexed(f: &Func, far: &HashMap<i64, (i64, i64)>) -> Vec<i64> {
    let mut left: HashMap<i64, i64> = far.keys().map(|o| (*o, 0)).collect();
    let indexed = |a: &Expr, left: &mut HashMap<i64, i64>| {
        if let Expr::Bin(BinOp::Add, b, ..) = a
            && let Expr::StackAddr(o) = **b
            && let Some(n) = left.get_mut(&o)
        {
            *n -= 1;
        }
    };
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, _) = l {
                left.remove(&o);
            }
        }
        if let StmtKind::Store(a, ..) = &s.kind {
            indexed(a, &mut left);
        }
        for e in s.exprs() {
            e.walk(&mut |x| match x {
                Expr::Load(a, ..) => indexed(a, &mut left),
                Expr::StackAddr(o) => {
                    if let Some(n) = left.get_mut(o) {
                        *n += 1;
                    }
                }
                _ => {}
            });
        }
    }
    left.into_iter().filter(|(_, n)| *n == 0).map(|(o, _)| o).collect()
}

/// Bases an element or a few below an array, only ever part of a pointer (`p =
/// (char*)&A[-1] + n * 4`, `-0x4(%rsp,%rax,4)`, a loop that counts down to
/// the first element), with the array's start: no variable, though the
/// debug information that would say so is gone. x86-64's compilers put an
/// array of 16 bytes and more at a multiple of 16, so the base isn't where
/// one starts. Change 1008, `KIRE_BELOW_ARRAY_OFF`.
pub(super) fn one_below(
    f: &Func,
    vars: &BTreeMap<i64, crate::decompile::proto::CType>,
    far: &HashMap<i64, (i64, i64)>,
) -> HashMap<i64, i64> {
    use crate::decompile::Conv;
    let mut out: HashMap<i64, i64> = HashMap::default();
    if !matches!(f.conv, Conv::SysV | Conv::Win64) || crate::switches::on("KIRE_BELOW_ARRAY_OFF") {
        return out;
    }
    let base = |x: &Expr| -> Option<(i64, i64)> {
        let Expr::Bin(BinOp::Add, b, i, _) = x else { return None };
        let Expr::StackAddr(o) = **b else { return None };
        let (_, size) = scaled_index(i, 1)?;
        Some((o, size))
    };
    // How often each address is named, and how often as such a base.
    let mut named: HashMap<i64, (u32, u32)> = HashMap::default();
    let mut direct: HashSet<i64> = HashSet::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, _) = l {
                direct.insert(o);
            }
        }
        // (Read or written from there: `far_below`'s.)
        if let StmtKind::Store(a, ..) = &s.kind {
            match a {
                Expr::StackAddr(o) => {
                    direct.insert(*o);
                }
                a => direct.extend(base(a).map(|(o, _)| o).filter(|o| !far.contains_key(o))),
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| match x {
                Expr::Load(a, ..) => direct.extend(base(a).map(|(o, _)| o).filter(|o| !far.contains_key(o))),
                Expr::StackAddr(o) => named.entry(*o).or_default().0 += 1,
                x => {
                    if let Some((o, size)) = base(x) {
                        let array = |s: &i64| {
                            (s + 8) % 16 == 0
                                && vars.get(s).is_some_and(|t| {
                                    t.kind == crate::decompile::proto::TKind::Aggregate
                                        && t.size >= 16
                                        && t.pointee.as_deref().is_some_and(|p| i64::from(p.size) == size)
                                })
                        };
                        if let Some(start) = (1..=4).map(|k| o + k * size).take_while(|s| s - o < 16).find(array) {
                            named.entry(o).or_default().1 += 1;
                            out.insert(o, start);
                        }
                    }
                }
            });
        }
    }
    out.retain(|o, _| !direct.contains(o) && !vars.contains_key(o) && named.get(o).is_some_and(|(all, as_base)| all == as_base));
    out
}

/// The least a value can be (`far_below`).
struct Least<'a> {
    f: &'a Func,
    ssa: crate::decompile::ssa::Ssa,
}

impl Least<'_> {
    /// ... at a statement: a constant, a variable every way there sets to
    /// one or adds to. `i64::MAX`: only itself, round a loop.
    fn of(&self, e: &Expr, at: (usize, usize), seen: &mut Vec<(usize, Loc)>) -> Option<i64> {
        use crate::decompile::ir::sign_extend;
        match e {
            Expr::Const(v, w) => Some(sign_extend(*v, *w)),
            Expr::Bin(BinOp::Add, x, c, _) => match **c {
                Expr::Const(v, w) => {
                    let (x, k) = (self.of(x, at, seen)?, sign_extend(v, w));
                    // (Round a loop only up.)
                    if x == i64::MAX { (k >= 0).then_some(x) } else { x.checked_add(k) }
                }
                _ => None,
            },
            Expr::Zext(x, 4, _) => self.of(x, at, seen).filter(|x| *x >= 0),
            Expr::Loc(l) => self.def(*l, self.ssa.before(at.0, at.1, self.ssa.var(*l)?)?, seen),
            _ => None,
        }
    }

    fn def(&self, l: Loc, d: crate::decompile::ssa::Def, seen: &mut Vec<(usize, Loc)>) -> Option<i64> {
        use crate::decompile::ssa::Def;
        match d {
            Def::Stmt(b, s) => match &self.f.blocks[b].stmts[s].kind {
                StmtKind::Assign(x, e) if *x == l => self.of(e, (b, s), seen),
                _ => None,
            },
            Def::Phi(b) => {
                if seen.contains(&(b, l)) {
                    return Some(i64::MAX);
                }
                if seen.len() > 8 {
                    return None;
                }
                seen.push((b, l));
                let mut least = i64::MAX;
                for &p in &self.f.blocks[b].preds {
                    let n = self.f.blocks[p].stmts.len();
                    let v = self.ssa.before(p, n, self.ssa.var(l)?).and_then(|d| self.def(l, d, seen));
                    least = least.min(v?);
                }
                seen.pop();
                Some(least)
            }
            _ => None,
        }
    }
}

/// An index into elements at least `w` bytes wide, `i * 8`: what is
/// multiplied, and the elements' size.
pub(super) fn scaled_index(i: &Expr, w: u8) -> Option<(&Expr, i64)> {
    let (x, size) = match i {
        Expr::Bin(BinOp::Mul, i, k, _) if let Expr::Const(k @ (2 | 4 | 8), _) = **k => (&**i, k as i64),
        Expr::Bin(BinOp::Shl, i, k, _) if let Expr::Const(k @ 1..=3, _) = **k => (&**i, 1 << k),
        Expr::Const(..) => return None,
        i => (i, 1),
    };
    (size >= i64::from(w)).then_some((x, size))
}

/// Bases below an array in `vars` that the code indexes from far enough up
/// to be in it: the array's start, and how many elements below it the base
/// is. The index never gets smaller than a constant it starts from:
/// `W[i - 15]` in a loop from 16 (`-0x9c(%rsp,%rax,4)`, clang BusyBox's
/// `sha256_process_block64`, had been `var_174[i]`, seven elements that
/// something else is after). Change 976, `KIRE_BELOW_ARRAY_FAR_OFF`.
pub(super) fn far_below(
    f: &Func,
    vars: &BTreeMap<i64, crate::decompile::proto::CType>,
) -> HashMap<i64, (i64, i64)> {
    let mut out: HashMap<i64, Option<(i64, i64)>> = HashMap::default();
    if crate::switches::on("KIRE_BELOW_ARRAY_FAR_OFF") {
        return HashMap::default();
    }
    // (Only where there is such a base.)
    let far = |a: &Expr| {
        matches!(a, Expr::Bin(BinOp::Add, b, i, _)
            if matches!(**b, Expr::StackAddr(_)) && scaled_index(i, 1).is_some())
    };
    let any = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        let mut hit = matches!(&s.kind, StmtKind::Store(a, ..) if far(a));
        for e in s.exprs() {
            e.walk(&mut |x| hit |= matches!(x, Expr::Load(a, ..) if far(a)));
        }
        hit
    });
    if !any {
        return HashMap::default();
    }
    let least = Least { f, ssa: crate::decompile::ssa::Ssa::build(f) };
    let mut see = |a: &Expr, w: u8, at: (usize, usize)| {
        let Expr::Bin(BinOp::Add, b, i, _) = a else { return };
        let Expr::StackAddr(o) = **b else { return };
        // (An element's low bytes too: `*(int32_t*)&W[j - 2]` of 8 bytes
        // each, curl's `sha256_compress`.)
        let read = i64::from(w);
        let Some((i, w)) = scaled_index(i, w) else { return };
        let found = least.of(i, at, &mut Vec::new()).filter(|m| (1..=0x1000).contains(m)).and_then(|m| {
            let first = o + m * w;
            let (s, t) = vars.range(..=first).next_back()?;
            let array = t.kind == crate::decompile::proto::TKind::Aggregate
                && t.pointee.as_deref().is_some_and(|p| i64::from(p.size) == w);
            // (Or an array inside a struct, read by whole elements: `W[80]`
            // of a struct of all its variables, Mbed TLS's SHA-256 and
            // SHA-512. Change 1082, `KIRE_BELOW_STRUCT_OFF`.)
            let array = array
                || t.kind == crate::decompile::proto::TKind::Aggregate
                    && read == w
                    && !crate::switches::on("KIRE_BELOW_STRUCT_OFF");
            (array && *s > o && first < s + i64::from(t.size) && (s - o) % w == 0).then_some((*s, (s - o) / w))
        });
        // (Every access from there, or none.)
        out.entry(o).and_modify(|x| *x = x.filter(|x| Some(*x) == found)).or_insert(found);
    };
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, st) in b.stmts.iter().enumerate() {
            if let StmtKind::Store(a, _, w) = &st.kind {
                see(a, *w, (bi, si));
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, _) = x {
                        see(a, *w, (bi, si));
                    }
                });
            }
        }
    }
    out.into_iter().filter_map(|(o, x)| Some((o, x?))).collect()
}

/// Stack slots read and written with an index that isn't a constant
/// (`((int32_t*)&var_668)[i]`): an array, from there to the next slot
/// the code uses, not one number C may put anywhere (bzip2's
/// `fallbackSort`, its inlined `fallbackQSort3`'s `stackLo[100]` and
/// `stackHi[100]`: its stores went past one `int32_t`). Item 7,
/// `KIRE_INDEXED_SLOT_ARRAYS_OFF`.
fn indexed_arrays(
    f: &Func,
    vars: &BTreeMap<i64, crate::decompile::proto::CType>,
    used: &std::collections::BTreeSet<i64>,
) -> Vec<(i64, crate::decompile::proto::CType)> {
    if crate::switches::on("KIRE_INDEXED_SLOT_ARRAYS_OFF") {
        return Vec::new();
    }
    let bases = indexed_bases(f);
    let grow = !crate::switches::on("KIRE_INDEXED_SLOT_HELD_OFF");
    let far = far_below(f, vars);
    let biased: HashSet<i64> = bases
        .iter()
        .filter(|(o, w)| far.contains_key(*o) || biased_base(**o, **w, &bases, vars).is_some())
        .map(|(o, _)| *o)
        .collect();
    let mut out = Vec::new();
    for (&o, &w) in &bases {
        // (Inside a variable known: its own, but for a one-element array
        // inferred at the very address, which the indexed one replaces.)
        let one = |t: &crate::decompile::proto::CType| {
            t.kind == crate::decompile::proto::TKind::Aggregate && t.pointee.as_deref().is_some_and(|p| p.size == t.size)
        };
        if biased.contains(&o)
            || vars
                .range(..=o)
                .next_back()
                .is_some_and(|(s, t)| o < s + t.size.max(1) as i64 && !(*s == o && one(t) && grow))
        {
            continue;
        }
        // (To the next slot the code uses, a variable known, or the
        // return address; not another's base below its array.)
        let next_used = used.range(o + 1..).find(|u| !biased.contains(u)).copied();
        let next_var = vars.range(o + 1..).next().map(|(s, _)| *s);
        let end = [next_used, next_var, (o < 0).then_some(0)].into_iter().flatten().min();
        let Some(end) = end else { continue };
        let n = (end - o) / i64::from(w);
        if !(2..=0x1000).contains(&n) {
            continue;
        }
        let elem = crate::decompile::proto::CType {
            text: super::int_type(w, true),
            size: u32::from(w),
            kind: crate::decompile::proto::TKind::Int,
            pointee: None,
        };
        out.push((
            o,
            crate::decompile::proto::CType {
                text: format!("{}[{n}]", elem.text),
                size: (n as u32) * u32::from(w),
                kind: crate::decompile::proto::TKind::Aggregate,
                pointee: Some(Box::new(elem)),
            },
        ));
    }
    out
}

/// Stack slots walked by a pointer (`p = &var_58; do ... while (p += 8 !=
/// &var_48)`): one array from the first to the end the pointer is
/// compared with (C may lay out two variables apart, or the other way
/// round).
pub(super) fn walked_arrays(f: &Func) -> Vec<(i64, crate::decompile::proto::CType)> {
    let mut starts: HashMap<Loc, std::collections::BTreeSet<i64>> = HashMap::default();
    // (Stepped: `p += 8`; not a choice of one of two objects.)
    let mut stepped: HashSet<Loc> = HashSet::default();
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Assign(l, Expr::StackAddr(o)) = &s.kind {
                starts.entry(*l).or_default().insert(*o);
            }
            if let StmtKind::Assign(l, Expr::Bin(BinOp::Add, x, c, _)) = &s.kind
                && **x == Expr::Loc(*l)
                && matches!(**c, Expr::Const(k, _) if k > 0 && k <= 64)
            {
                stepped.insert(*l);
            }
        }
    }
    starts.retain(|l, _| stepped.contains(l));
    let base = |e: &Expr| -> Option<Loc> {
        match e {
            Expr::Loc(l) => Some(*l),
            Expr::Bin(BinOp::Add | BinOp::Sub, x, c, _) if matches!(**c, Expr::Const(..)) => {
                match &**x {
                    Expr::Loc(l) => Some(*l),
                    _ => None,
                }
            }
            _ => None,
        }
    };
    // Variables that only ever hold one address on the stack, or another
    // such variable (32-bit ARM SQLite's `sqlite3_randomness` keeps the
    // end in a register, then in a slot): that address.
    let wide = !crate::switches::on("KIRE_WALKED_ARRAYS_64_ONLY");
    let mut held: HashMap<Loc, i64> = HashMap::default();
    if wide {
        // What each is copied from (a slot and the register it is loaded
        // back into: each other), taken to hold what any of it says until
        // something says otherwise.
        let mut defs: HashMap<Loc, Vec<&Expr>> = HashMap::default();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            for l in s.defs() {
                match &s.kind {
                    StmtKind::Assign(_, e @ (Expr::StackAddr(_) | Expr::Loc(_))) => defs.entry(l).or_default().push(e),
                    _ => defs.entry(l).or_default().push(&Expr::Const(0, 1)),
                }
            }
        }
        let says = |e: &Expr, held: &HashMap<Loc, i64>| match e {
            Expr::StackAddr(o) => Some(*o),
            Expr::Loc(m) => held.get(m).copied(),
            _ => None,
        };
        for _ in 0..4 {
            for (l, es) in &defs {
                if let Some(o) = es.iter().find_map(|e| says(e, &held)) {
                    held.entry(*l).or_insert(o);
                }
            }
        }
        loop {
            let wrong: Vec<Loc> = held
                .iter()
                .filter(|(l, o)| !defs[*l].iter().all(|e| says(e, &held) == Some(**o)))
                .map(|(l, _)| *l)
                .collect();
            if wrong.is_empty() {
                break;
            }
            for l in wrong {
                held.remove(&l);
            }
        }
    }
    let mut out = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    let Expr::Cmp(_, l, r, w) = x else { return };
                    // (Pointers compared, on 32-bit machines too. Change
                    // 976, `KIRE_WALKED_ARRAYS_64_ONLY`.)
                    if *w != if wide { f.full } else { 8 } {
                        return;
                    }
                    let end_of = |e: &Expr| match e {
                        Expr::Loc(l) => held.get(l).copied(),
                        _ => None,
                    };
                    let (end, other) = match (&**l, &**r) {
                        (Expr::StackAddr(o), y) | (y, Expr::StackAddr(o)) => (*o, y),
                        (x, y) if let Some(o) = end_of(x) => (o, y),
                        (x, y) if let Some(o) = end_of(y) => (o, x),
                        _ => return,
                    };
                    let Some(v) = base(other) else { return };
                    let Some(set) = starts.get(&v) else { return };
                    for &a in set.range(..end) {
                        let n = end - a;
                        if (2..=0x1000).contains(&n) {
                            let byte = crate::decompile::proto::CType {
                                text: "uint8_t".into(),
                                size: 1,
                                kind: crate::decompile::proto::TKind::Uint,
                                pointee: None,
                            };
                            out.push((
                                a,
                                crate::decompile::proto::CType {
                                    text: format!("uint8_t[{n}]"),
                                    size: n as u32,
                                    kind: crate::decompile::proto::TKind::Aggregate,
                                    pointee: Some(Box::new(byte)),
                                },
                            ));
                        }
                    }
                });
            }
        }
    }
    if !crate::switches::on("KIRE_WALKED_WITH_COUNTER_OFF") {
        out.extend(walked_with_counter(f));
    }
    if !crate::switches::on("KIRE_WALKED_TO_MARK_OFF") {
        out.extend(walked_to_mark(f, &starts, &out));
    }
    if !crate::switches::on("KIRE_WALKED_FROM_INSIDE_OFF") {
        out.extend(walked_from_inside(f, &out));
    }
    out
}

/// Stack slots written at once and then byte by byte from an address inside
/// them (`char buf[2]; fill(buf, '0'); p = buf + 2; do *--p = digits[n &
/// 15]; while (n >>= 4);`, {fmt}'s): one array of bytes. The address had
/// been another variable's, and the digits lost. Change 1107.
fn walked_from_inside(
    f: &Func,
    others: &[(i64, crate::decompile::proto::CType)],
) -> Vec<(i64, crate::decompile::proto::CType)> {
    let stmts = || f.blocks.iter().flat_map(|b| &b.stmts);
    let mut stepped: HashSet<Loc> = HashSet::default();
    let mut from: HashMap<Loc, Vec<i64>> = HashMap::default();
    let mut through: HashSet<Loc> = HashSet::default();
    // What is read and written by name, and how wide at most.
    let mut named: BTreeMap<i64, u8> = BTreeMap::new();
    let mut wide: BTreeMap<i64, u8> = BTreeMap::new();
    for s in stmts() {
        match &s.kind {
            StmtKind::Assign(l, Expr::StackAddr(o)) => from.entry(*l).or_default().push(*o),
            StmtKind::Assign(l, Expr::Bin(BinOp::Add | BinOp::Sub, x, c, _))
                if **x == Expr::Loc(*l) && matches!(**c, Expr::Const(1 | u64::MAX, _)) =>
            {
                stepped.insert(*l);
            }
            StmtKind::Store(Expr::Loc(l), _, 1) => {
                through.insert(*l);
            }
            StmtKind::Store(Expr::StackAddr(o), _, w) | StmtKind::Assign(Loc::Stack(o, w), _) => {
                let e = wide.entry(*o).or_default();
                *e = (*e).max(*w);
                let e = named.entry(*o).or_default();
                *e = (*e).max(*w);
            }
            _ => {}
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                let at = match x {
                    Expr::Loc(Loc::Stack(o, w)) => Some((*o, *w)),
                    Expr::Load(a, w, _) if let Expr::StackAddr(o) = **a => Some((o, *w)),
                    _ => None,
                };
                if let Some((o, w)) = at {
                    let e = named.entry(o).or_default();
                    *e = (*e).max(w);
                }
            });
        }
    }
    let mut out: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    for at in from.iter().filter(|(l, _)| stepped.contains(l) && through.contains(l)).flat_map(|(_, v)| v) {
        let Some((&start, &w)) = wide.range(..*at).next_back() else { continue };
        let end = start + i64::from(w);
        let taken = |v: &[(i64, crate::decompile::proto::CType)]| v.iter().any(|(o, t)| *o < end && start < o + i64::from(t.size));
        if *at >= end || named.range(start + 1..end).next().is_some() || taken(others) || taken(&out) {
            continue;
        }
        out.push((start, byte_array(u32::from(w))));
    }
    out
}

/// Stack slots walked by a pointer until what it reads ends the walk
/// (`tmp[0] = c; tmp[1] = NOTACHAR; list = tmp; ... while (*(++list) !=
/// NOTACHAR)`, PCRE2's `parse_class`): the
/// slots after the one it starts at that are as wide as its steps, next to
/// each other, and written but read by no name: one array. As variables of
/// their own C drops what is put in them. Change 1049.
fn walked_to_mark(
    f: &Func,
    starts: &HashMap<Loc, std::collections::BTreeSet<i64>>,
    others: &[(i64, crate::decompile::proto::CType)],
) -> Vec<(i64, crate::decompile::proto::CType)> {
    let stmts = || f.blocks.iter().flat_map(|b| &b.stmts);
    // How wide each walking pointer's steps are, all the same and what is
    // read through it.
    let mut steps: HashMap<Loc, Option<i64>> = HashMap::default();
    for s in stmts() {
        if let StmtKind::Assign(l, Expr::Bin(BinOp::Add, x, c, _)) = &s.kind
            && **x == Expr::Loc(*l)
            && let Expr::Const(k, _) = **c
            && starts.contains_key(l)
        {
            let e = steps.entry(*l).or_insert(Some(k as i64));
            if *e != Some(k as i64) {
                *e = None;
            }
        }
    }
    let mut read_through: HashSet<(Loc, u8)> = HashSet::default();
    // What is written and read by name.
    let mut written: std::collections::BTreeSet<(i64, u8)> = Default::default();
    let mut read: HashSet<i64> = HashSet::default();
    for s in stmts() {
        if let StmtKind::Store(Expr::StackAddr(o), _, w) | StmtKind::Assign(Loc::Stack(o, w), _) = &s.kind {
            written.insert((*o, *w));
        }
        for e in s.exprs() {
            e.walk(&mut |x| match x {
                Expr::Loc(Loc::Stack(o, _)) => {
                    read.insert(*o);
                }
                Expr::Load(a, w, _) => match &**a {
                    Expr::StackAddr(o) => {
                        read.insert(*o);
                    }
                    Expr::Loc(l) => {
                        read_through.insert((*l, *w));
                    }
                    _ => {}
                },
                _ => {}
            });
        }
    }
    let mut out: Vec<(i64, crate::decompile::proto::CType)> = Vec::new();
    for (l, k) in steps {
        let Some(k @ (1 | 2 | 4 | 8)) = k else { continue };
        let w = k as u8;
        if !read_through.contains(&(l, w)) {
            continue;
        }
        for &a in &starts[&l] {
            if a >= 0 || !written.contains(&(a, w)) {
                continue;
            }
            let mut n = 1;
            while written.contains(&(a + n * k, w)) && !read.contains(&(a + n * k)) && a + n * k < 0 {
                n += 1;
            }
            let end = a + n * k;
            let taken = |v: &[(i64, crate::decompile::proto::CType)]| v.iter().any(|(o, t)| *o < end && a < o + i64::from(t.size));
            if n < 2 || taken(others) || taken(&out) {
                continue;
            }
            let elem = crate::decompile::proto::CType {
                text: super::int_type(w, true),
                size: u32::from(w),
                kind: crate::decompile::proto::TKind::Int,
                pointee: None,
            };
            out.push((
                a,
                crate::decompile::proto::CType {
                    text: format!("{}[{n}]", elem.text),
                    size: (n * k) as u32,
                    kind: crate::decompile::proto::TKind::Aggregate,
                    pointee: Some(Box::new(elem)),
                },
            ));
        }
    }
    out
}

/// Constant addresses that are places in a table, whatever text may start
/// there: put in a variable that is stepped by two bytes or more, or past
/// a string's end (`p += strlen(p) + 1`), or taken away from a pointer or
/// compared with one. As a string of its own, C has another object there:
/// BusyBox's `print_signames`, `for (i = 1; i < 32; i++)` over `char
/// signals[32][7]`, was `rbp = "HUP"; do {...} while (rbp += 7, ...)`, and
/// `strchr(xxreadtoken_chars, c) - xxreadtoken_chars` two strings. Change
/// 976, `KIRE_WALKED_STRINGS_OFF`.
pub(super) fn walked_strings(f: &Func) -> HashSet<u64> {
    let mut out = HashSet::default();
    if crate::switches::on("KIRE_WALKED_STRINGS_OFF") {
        return out;
    }
    let mut stepped: HashSet<Loc> = HashSet::default();
    let stmts = || f.blocks.iter().flat_map(|b| &b.stmts);
    for s in stmts() {
        if let StmtKind::Assign(l, Expr::Bin(BinOp::Add, x, c, _)) = &s.kind {
            let on = |e: &Expr| *e == Expr::Loc(*l);
            let past_the_end = match (&**x, &**c) {
                (x, Expr::Const(k, w)) if on(x) => crate::decompile::ir::sign_extend(*k, *w).abs() >= 2,
                (Expr::Bin(BinOp::Add, a, b, _), Expr::Const(1, _)) => on(a) || on(b),
                _ => false,
            };
            if past_the_end {
                stepped.insert(*l);
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Bin(BinOp::Sub, a, b, _) | Expr::Cmp(_, a, b, _) = x {
                    match (&**a, &**b) {
                        (Expr::Global(_), Expr::Global(_) | Expr::Const(..)) | (Expr::Const(..), Expr::Global(_)) => {}
                        (Expr::Global(g), _) | (_, Expr::Global(g)) => {
                            out.insert(*g);
                        }
                        _ => {}
                    }
                }
            });
        }
    }
    // (An element of a table of `float`s or `double`s whose first bytes are
    // zero, `x[i & 1 ? 0 : 1]` of `{0.0f, 1.0f}`: `((float*)"")[...]` read
    // past the empty string. Change 1050, `KIRE_FLOATS_AS_STRING`.)
    if !crate::switches::on("KIRE_FLOATS_AS_STRING") {
        for s in stmts() {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, _, true) = x
                        && let Expr::Bin(BinOp::Add, a, b, _) = &**a
                        && let (Expr::Global(g) | Expr::Const(g, 8), _) | (_, Expr::Global(g) | Expr::Const(g, 8)) = (&**a, &**b)
                    {
                        out.insert(*g);
                    }
                });
            }
        }
    }
    // (Read at an offset of 16 bits taken from memory, `texts[offsets[n]]`:
    // many strings, one after the other, PCRE2's messages, of which the
    // first was written, `"no error"[r8]`. Change 1049,
    // `KIRE_STRINGS_BY_OFFSET_OFF`.)
    if !crate::switches::on("KIRE_STRINGS_BY_OFFSET_OFF") {
        let from_memory = |e: &Expr| {
            let mut e = e;
            while let Expr::Zext(x, ..) = e {
                e = x;
            }
            matches!(e, Expr::Load(_, 2, false))
        };
        // The variables given such an offset.
        let mut offsets: HashMap<Loc, bool> = HashMap::default();
        for s in stmts() {
            for l in s.defs() {
                let one = matches!(&s.kind, StmtKind::Assign(_, e) if from_memory(e));
                *offsets.entry(l).or_insert(false) |= one;
            }
        }
        let offset = |e: &Expr| {
            let mut x = e;
            while let Expr::Zext(y, ..) | Expr::Trunc(y, _) = x {
                x = y;
            }
            from_memory(e) || matches!(x, Expr::Loc(l) if offsets.get(l) == Some(&true))
        };
        for s in stmts() {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    // (Its address given, `return texts + offsets[n]`.)
                    if let Expr::Bin(BinOp::Add, a, b, _) = x
                        && let (Expr::Global(g) | Expr::Const(g, 8), i) | (i, Expr::Global(g) | Expr::Const(g, 8)) = (&**a, &**b)
                        && offset(i)
                    {
                        out.insert(*g);
                    }
                    let Expr::Load(a, 1, _) = x else { return };
                    let Expr::Bin(BinOp::Add, a, b, _) = &**a else { return };
                    for (p, i) in [(a, b), (b, a)] {
                        match &**p {
                            _ if !offset(i) => {}
                            Expr::Global(g) => {
                                out.insert(*g);
                            }
                            Expr::Loc(l) => {
                                stepped.insert(*l);
                            }
                            _ => {}
                        }
                    }
                });
            }
        }
    }
    for s in stmts() {
        if let StmtKind::Assign(l, Expr::Global(g)) = &s.kind
            && stepped.contains(l)
        {
            out.insert(*g);
        }
    }
    out
}

/// Stack slots walked by a pointer in a loop of one block that something
/// else counts, from a constant to a constant (`do { *(q + 64) = *q + *p;
/// q += 16; p++; } while (q != sqlite3Prng.out);`, p from `&var_88`): one
/// array of as many bytes as the pointer steps over. As four variables, C
/// takes the loop to end after the first: gcc SQLite's
/// `sqlite3_randomness`, `u32 x[16]` in its source. Change 973.
fn walked_with_counter(f: &Func) -> Vec<(i64, crate::decompile::proto::CType)> {
    let step = |s: &Stmt| -> Option<(Loc, i64)> {
        let StmtKind::Assign(l, Expr::Bin(op, x, c, _)) = &s.kind else {
            return None;
        };
        let Expr::Const(v, w) = **c else { return None };
        let k = crate::decompile::ir::sign_extend(v, w);
        match op {
            BinOp::Add if **x == Expr::Loc(*l) => Some((*l, k)),
            BinOp::Sub if **x == Expr::Loc(*l) => Some((*l, -k)),
            _ => None,
        }
    };
    let fixed = |e: &Expr| match e {
        Expr::Const(v, w) => Some(crate::decompile::ir::sign_extend(*v, *w)),
        Expr::Global(g) => Some(*g as i64),
        _ => None,
    };
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        if !b.succs.contains(&bi) || b.preds.len() != 2 {
            continue;
        }
        let steps: Vec<(Loc, i64)> = b.stmts.iter().filter_map(step).collect();
        let once = |l: &Loc| b.stmts.iter().filter(|s| s.defs().contains(l)).count() == 1;
        // What each is on the way in: set in the one block before the loop.
        let Some(&before) = b.preds.iter().find(|&&p| p != bi) else { continue };
        let start = |l: &Loc| {
            f.blocks[before].stmts.iter().rev().find(|s| s.defs().contains(l)).and_then(|s| match &s.kind {
                StmtKind::Assign(_, e) => Some(e.clone()),
                _ => None,
            })
        };
        // How often: the counter's way from its start to what ends it.
        let mut times = None;
        if let Some(StmtKind::Branch(c, ..)) = b.stmts.last().map(|s| &s.kind) {
            c.walk(&mut |x| {
                let Expr::Cmp(CmpOp::Ne | CmpOp::Eq, l, r, _) = x else { return };
                let (Expr::Loc(c), end) = (match (&**l, &**r) {
                    (Expr::Loc(_), r) => (&**l, r),
                    (l, r) => (r, l),
                }) else {
                    return;
                };
                let (Some(end), Some((_, k))) = (fixed(end), steps.iter().find(|(l, _)| l == c)) else {
                    return;
                };
                let Some(from) = start(c).as_ref().and_then(fixed) else { return };
                if *k != 0 && once(c) && (end - from) % k == 0 && (end - from) / k > 1 {
                    times = Some((end - from) / k);
                }
            });
        }
        let Some(times) = times.filter(|t| *t <= 0x1000) else { continue };
        for (l, k) in &steps {
            let Some(Expr::StackAddr(a)) = start(l) else { continue };
            let n = times * k;
            if *k <= 0 || !once(l) || n > 0x1000 || a + n > 0 {
                continue;
            }
            // Its elements as wide as the narrowest access to it.
            let mut w = *k as u64;
            let mut see = |o: i64, sw: u8| {
                if o >= a && o < a + n {
                    w = w.min(u64::from(sw)).min(1 << (o - a).trailing_zeros().min(12));
                }
            };
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                for d in s.defs() {
                    if let Loc::Stack(o, sw) = d {
                        see(o, sw);
                    }
                }
                if let StmtKind::Store(Expr::StackAddr(o), _, sw) = &s.kind {
                    see(*o, *sw);
                }
                for e in s.exprs() {
                    e.walk(&mut |x| match x {
                        Expr::Loc(Loc::Stack(o, sw)) => see(*o, *sw),
                        Expr::Load(p, sw, _) if let Expr::StackAddr(o) = **p => see(o, *sw),
                        _ => {}
                    });
                }
            }
            let w = if w.is_power_of_two() { w.min(8) as u8 } else { 1 };
            let elem = crate::decompile::proto::CType {
                text: super::int_type(w, true),
                size: u32::from(w),
                kind: crate::decompile::proto::TKind::Int,
                pointee: None,
            };
            out.push((
                a,
                crate::decompile::proto::CType {
                    text: format!("{}[{}]", elem.text, n / i64::from(w)),
                    size: n as u32,
                    kind: crate::decompile::proto::TKind::Aggregate,
                    pointee: Some(Box::new(elem)),
                },
            ));
        }
    }
    out
}

/// 32-bit arithmetic with a byte or two shifted left into the sign bit of
/// the `int` C makes of them.
fn promoted_into_sign(e: &Expr) -> bool {
    match e {
        Expr::Bin(BinOp::Shl, x, k, 4) => {
            let bits = match &**x {
                Expr::Zext(_, w @ (1 | 2), 4) => 8 * u64::from(*w),
                _ => return false,
            };
            matches!(**k, Expr::Const(k, _) if k < 32 && k + bits >= 32)
        }
        Expr::Bin(BinOp::Or | BinOp::Xor | BinOp::Add, x, y, 4) => promoted_into_sign(x) || promoted_into_sign(y),
        _ => false,
    }
}

impl Printer<'_> {
    /// See `slot_renames`.
    pub(super) fn find_slot_renames(&self) -> HashMap<i64, String> {
        let mut taken: HashSet<String> = (0..self.f.params.len() as u32)
            .map(|i| self.param_name(i))
            .collect();
        // And the register variables' names (`len_2` as a register's
        // second value).
        for (v, info) in &self.f.vars {
            if matches!(
                v,
                crate::decompile::typing::Var::Reg(_) | crate::decompile::typing::Var::Web(..)
            ) && let Some(n) = &info.name
            {
                taken.insert(n.clone());
            }
        }
        let mut slots: Vec<(i64, String)> = self
            .f
            .vars
            .iter()
            .filter_map(|(v, info)| match v {
                crate::decompile::typing::Var::Stack(o) if !self.param_slots.contains_key(o) => {
                    info.name.clone().map(|n| (*o, n))
                }
                _ => None,
            })
            .collect();
        slots.sort();
        // (And the names the slots' other values take, `skip_2` for the
        // second value of the slot named `skip`: not given to a second
        // slot of the same name, which had declared `skip_2` twice (MSVC
        // x64 SDL3's `SDL_BlendFillRect_RGB`, two scopes' `skip`). Change
        // 636, `KIRE_SLOT_WEB_NAMES_TAKEN_OFF`.)
        let webs_taken = !crate::switches::on("KIRE_SLOT_WEB_NAMES_TAKEN_OFF");
        let mut webs: HashMap<i64, Vec<u16>> = HashMap::default();
        for &(slot, k) in self.f.slot_webs.values() {
            webs.entry(slot).or_default().push(k);
        }
        // (And a parameter's slot's other values, `id_2`, change 640: a
        // local of the PDB named `id` isn't renamed to that too.)
        if webs_taken {
            for (&slot, ks) in &webs {
                if let Some(&i) = self.param_slots.get(&slot) {
                    let n = self.param_name(i);
                    for k in ks {
                        taken.insert(format!("{n}_{}", k + 1));
                    }
                }
            }
        }
        let mut out = HashMap::default();
        for (o, n) in slots {
            // (Free, and so are its other values' names, `error_2`: a
            // register the debug information has two `error`s for took
            // that. FreeType's `pfr_face_init`. Change 1027.)
            let free = |m: &str| {
                !taken.contains(m)
                    && !(webs_taken
                        && webs
                            .get(&o)
                            .is_some_and(|ks| ks.iter().any(|k| *k > 0 && taken.contains(&format!("{m}_{}", k + 1)))))
            };
            let kept = free(&n);
            let m = if kept {
                n.clone()
            } else {
                let mut k = 2;
                while !free(&format!("{n}_{k}")) {
                    k += 1;
                }
                format!("{n}_{k}")
            };
            taken.insert(m.clone());
            if webs_taken && let Some(ks) = webs.get(&o) {
                for k in ks {
                    taken.insert(format!("{m}_{}", k + 1));
                }
            }
            if !kept {
                out.insert(o, m);
            }
        }
        out
    }

    /// See `array_ends`: `r12 = offs; ... while (r12 != p)` with `p` set
    /// to `&count[2]` and `count` just below `offs`.
    pub(super) fn find_array_ends(&self) -> HashMap<(u8, u16), String> {
        let key = |l: &Loc| match l {
            Loc::Web(r, n) => Some((*r, *n)),
            Loc::Reg(r) => Some((*r, 0)),
            _ => None,
        };
        // The stack addresses each variable is set to, and how often it is set.
        let mut addrs: HashMap<(u8, u16), Vec<i64>> = HashMap::default();
        let mut sets: HashMap<(u8, u16), usize> = HashMap::default();
        for b in &self.f.blocks {
            for st in &b.stmts {
                if let StmtKind::Assign(l, e) = &st.kind
                    && let Some(k) = key(l)
                {
                    *sets.entry(k).or_default() += 1;
                    if let Expr::StackAddr(o) = e {
                        addrs.entry(k).or_default().push(*o);
                    }
                }
            }
        }
        let mut out = HashMap::default();
        for b in &self.f.blocks {
            for st in &b.stmts {
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        let Expr::Cmp(_, a, b, _) = x else { return };
                        let (Expr::Loc(la), Expr::Loc(lb)) = (&**a, &**b) else {
                            return;
                        };
                        let (Some(ka), Some(kb)) = (key(la), key(lb)) else {
                            return;
                        };
                        for (end, walker) in [(ka, kb), (kb, ka)] {
                            let (Some([o]), Some(1)) =
                                (addrs.get(&end).map(|v| v.as_slice()), sets.get(&end))
                            else {
                                continue;
                            };
                            let Some((start, ty)) =
                                crate::decompile::typing::Types::stack_var(self, o - 1)
                            else {
                                continue;
                            };
                            let Some(el) = ty.pointee.as_ref().filter(|e| e.size > 0) else {
                                continue;
                            };
                            if ty.kind != crate::decompile::proto::TKind::Aggregate
                                || start + ty.size as i64 != *o
                                || !addrs
                                    .get(&walker)
                                    .is_some_and(|w| w.iter().any(|w| *w >= start && w < o))
                            {
                                continue;
                            }
                            let name = self.expr(&Expr::StackAddr(start), 16);
                            out.insert(end, format!("&{name}[{}]", ty.size / el.size));
                        }
                    });
                }
            }
        }
        out
    }

    /// The member a value is loaded from, by its name.
    fn member_loaded(&self, v: &Expr) -> Option<String> {
        use crate::decompile::typing::Seg;
        let mut v = v;
        while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = v {
            v = x;
        }
        let Expr::Load(a, w, fl) = v else { return None };
        let p = crate::decompile::typing::access(self, a, *w, *fl)?;
        if !matches!(p.segs.last(), Some(Seg::Field(_))) {
            return None;
        }
        // (C++: without the mark of a member, `m_column`, `_M_finish`; and
        // what a smart pointer is, not its word for the pointer in it:
        // `tablePrinter` for `this->m_tablePrinter.m_ptr`.)
        let n = p
            .segs
            .iter()
            .rev()
            .map_while(|s| if let Seg::Field(n) = s { Some(n.as_str()) } else { None })
            .map(|n| n.strip_prefix("m_").or(n.strip_prefix("_M_")).unwrap_or(n))
            .find(|n| !matches!(*n, "ptr" | "px" | "head_impl" | "first" | "second"))?;
        if n.starts_with('_') {
            return None;
        }
        let made = n.strip_prefix("f_").is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
            || n.starts_with("base_")
            // (Half of a slot, `var_c.f0`.)
            || n.strip_prefix('f').is_some_and(|h| h.starts_with(|c: char| c.is_ascii_digit()) && h.chars().all(|c| c.is_ascii_hexdigit()));
        // (Nor the mark at the end: `prog` for `prog_`, which the member
        // itself keeps. Change 1086, `KIRE_MEMBER_MARK_KEPT`.)
        let n = match n.trim_end_matches('_') {
            x if x.len() >= 2 && !crate::switches::on("KIRE_MEMBER_MARK_KEPT") => x,
            _ => n,
        };
        (!made).then(|| n.to_string())
    }

    /// Names for register variables from how they are used, where nothing
    /// gives them one: what a well-known function returns (`fd =
    /// fileno(f)`, `len = strlen(s)`), the parameter of a prototype it is
    /// passed to (`fchown(fd, owner, group)`), the struct it points to
    /// (`node`), or `result` for what is returned. Each name once.
    pub(super) fn names_from_use(&self) {
        use crate::decompile::typing::Var;
        let f = self.f;
        let key = |e: &Expr| -> Option<(u8, u16)> {
            let mut e = e;
            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = e {
                e = x;
            }
            match e {
                Expr::Loc(Loc::Reg(r)) if !self.param_regs.contains_key(r) => Some((*r, 0)),
                Expr::Loc(Loc::Web(r, n)) => Some((*r, *n)),
                _ => None,
            }
        };
        let given = |k: (u8, u16)| {
            let v = if k.1 == 0 {
                Var::Reg(k.0)
            } else {
                Var::Web(k.0, k.1)
            };
            self.var_info(v).is_some_and(|i| i.name.is_some())
        };
        // Names of the parameters and of variables given names.
        let mut taken: HashSet<String> = HashSet::default();
        for i in 0..f.params.len() {
            taken.insert(self.param_name(i as u32));
        }
        for v in f.vars.values() {
            if let Some(n) = &v.name {
                taken.insert(n.clone());
            }
        }
        // (And the stack variables renamed apart: `len_2`.)
        taken.extend(self.slot_renames.values().cloned());
        // (And a slot's other values, `channels_2` for the second value
        // in the parameter `channels`'s slot: a register isn't given the
        // name too, which had declared `channels_2` twice in x86 SDL3's
        // `SwizzleAudio`. Change 640, `KIRE_SLOT_WEB_NAMES_KEPT_OFF`.)
        if !crate::switches::on("KIRE_SLOT_WEB_NAMES_KEPT_OFF") {
            for &w in f.slot_webs.keys() {
                taken.insert(self.slot_name(w));
            }
        }
        // (And the binary's own variables the function uses: `t7 = &t7[1]`
        // for a `T7*` named after its type. Change 995,
        // `KIRE_GLOBALS_SHADOWED`.)
        if !crate::switches::on("KIRE_GLOBALS_SHADOWED") {
            for e in f.blocks.iter().flat_map(|b| &b.stmts).flat_map(|s| s.exprs()) {
                e.walk(&mut |x| {
                    if let Expr::Global(g) = x {
                        taken.extend(self.env.global_at(*g).map(|(_, n, _)| n.to_string()));
                        taken.extend((self.ctx.name_at)(*g));
                    }
                });
            }
        }
        let named_already = taken.clone();
        // Type names (a struct known by its name alone, `node`, is written
        // so as a type too): no variable takes one.
        // (Looked up, not a set of them all made for each function: Spotify's
        // libcef.dll's 576,000 structs. Since change 459; with
        // KIRE_TYPE_NAMES_SET, the set as before.)
        let as_set = crate::switches::on("KIRE_TYPE_NAMES_SET");
        let type_set: HashSet<&str> = if as_set {
            self.env
                .typedefs
                .keys()
                .map(String::as_str)
                .chain(self.env.records.keys().map(|k| k.as_str()).filter(|k| !k.contains(' ')))
                .collect()
        } else {
            HashSet::default()
        };
        let env = &self.env;
        let is_type = |n: &str| {
            if as_set {
                type_set.contains(n)
            } else {
                env.typedefs.contains_key(n) || (!n.contains(' ') && env.records.contains_key(n))
            }
        };
        // A parameter the prototype doesn't name, as it is passed on: the
        // first parameter of a prototype it goes to (IDA names them so).
        let param_of = |e: &Expr| -> Option<u32> {
            let mut e = e;
            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = e {
                e = x;
            }
            let i = match e {
                Expr::Param(i, _) => *i,
                Expr::Loc(Loc::Reg(r)) => self.param_regs.get(r)?.0,
                _ => return None,
            };
            if (i == 0 && self.f.this_param) || self.f.named_params.iter().any(|(k, _)| *k == i) {
                return None;
            }
            // (No name of its own: none, or the `a1` an inferred type
            // comes with.)
            match self.param_decl(i) {
                None => Some(i),
                Some((n, _)) if *n == format!("a{}", i + 1) => Some(i),
                _ => None,
            }
        };
        // Registers that only ever hold a copy of one parameter (kept in a
        // callee-saved register across calls: `rbx = a2; ... fopen(rbx)`).
        let mut copy_of: HashMap<VarKey, Option<u32>> = HashMap::default();
        for b in &f.blocks {
            for s in &b.stmts {
                for d in s.defs() {
                    let Some(k) = key(&Expr::Loc(d)) else {
                        continue;
                    };
                    let p = match &s.kind {
                        StmtKind::Assign(l, v) if *l == d => {
                            let mut v = v;
                            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = v
                            {
                                v = x;
                            }
                            match v {
                                Expr::Param(i, _) => Some(*i),
                                Expr::Loc(Loc::Reg(r)) => self.param_regs.get(r).map(|p| p.0),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    let e = copy_of.entry(k).or_insert(p);
                    if *e != p {
                        *e = None;
                    }
                }
            }
        }
        let param_of = |e: &Expr| -> Option<u32> {
            param_of(e).or_else(|| {
                let i = (*copy_of.get(&key(e)?)?)?;
                if (i == 0 && self.f.this_param) || self.f.named_params.iter().any(|(k, _)| *k == i)
                {
                    return None;
                }
                match self.param_decl(i) {
                    None => Some(i),
                    Some((n, _)) if *n == format!("a{}", i + 1) => Some(i),
                    _ => None,
                }
            })
        };
        let mut param_want: HashMap<u32, (usize, String)> = HashMap::default();
        let mut slot_want: HashMap<i64, (usize, String)> = HashMap::default();
        // (Copies of parameters: named after them once they are named.)
        let mut copies: Vec<(Option<VarKey>, u32)> = Vec::new();
        // (priority, order seen, name)
        let mut want: HashMap<(u8, u16), (u8, usize, String)> = HashMap::default();
        // (The names offered that say only what kind of value it is: see
        // `weak_names`.)
        let mut weak_offers: HashSet<((u8, u16), String)> = HashSet::default();
        // (And what a library function's result is, `fp` from `fopen`,
        // named so by its type too.)
        let mut strong_offers: HashSet<((u8, u16), String)> = HashSet::default();
        let mut seen = 0usize;
        let mut offer = |k: Option<(u8, u16)>, prio: u8, name: &str| {
            let Some(k) = k else { return };
            if given(k) || !good_name(name) {
                return;
            }
            // A prototype's parameter named like a variable already (its
            // address in a register: `&nbytes_out`): not that name again.
            if prio == 1 && named_already.contains(name) {
                return;
            }
            seen += 1;
            let e = want.entry(k).or_insert((u8::MAX, 0, String::new()));
            if prio < e.0 {
                *e = (prio, seen, name.to_string());
            }
        };
        // A variable given one member and nothing else (but null): the
        // member's name, `get_interface = module->clazz->get_interface`,
        // which says more than its type's (`fT_LibraryRec_` for
        // `slot->library`). Not a name the decompiler gave the member
        // (`f_18`). Change 1033, `KIRE_MEMBER_NAMES_OFF`.
        if !crate::switches::on("KIRE_MEMBER_NAMES_OFF") {
            let mut of: HashMap<VarKey, (usize, Option<String>)> = HashMap::default();
            let mut at = 0usize;
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                // (What a call may change is nobody's value: its results.)
                let set = match &s.kind {
                    StmtKind::Call { ret, ret2, .. } => ret.iter().chain(ret2).copied().collect(),
                    _ => s.defs(),
                };
                for d in set {
                    let Some(k) = key(&Expr::Loc(d)) else { continue };
                    let n = match &s.kind {
                        StmtKind::Assign(l, Expr::Const(0, _)) if *l == d => continue,
                        StmtKind::Assign(l, v) if *l == d => self.member_loaded(v),
                        _ => None,
                    };
                    at += 1;
                    let e = of.entry(k).or_insert((at, n.clone()));
                    if e.1 != n {
                        e.1 = None;
                    }
                }
            }
            let mut of: Vec<(VarKey, (usize, Option<String>))> = of.into_iter().collect();
            of.sort_by_key(|(k, (at, _))| (*at, *k));
            for (k, (_, n)) in of {
                if let Some(n) = n {
                    offer(Some(k), 1, &n);
                }
            }
        }
        let callee_name = |c: &Callee| -> Option<String> {
            match c {
                Callee::Named(n) => Some(n.clone()),
                Callee::Addr(a) => (self.ctx.name_at)(*a),
                Callee::Ptr(_) => None,
            }
        };
        for b in &f.blocks {
            for s in &b.stmts {
                // Calls: what they return, what their parameters are called.
                let mut calls: Vec<NameCall> = Vec::new();
                match &s.kind {
                    StmtKind::Call {
                        callee, args, ret, ..
                    } => calls.push((
                        callee.clone(),
                        args.clone(),
                        ret.as_ref().and_then(|l| key(&Expr::Loc(*l))),
                    )),
                    StmtKind::Assign(l, Expr::Call(c, args)) => {
                        calls.push(((**c).clone(), args.clone(), key(&Expr::Loc(*l))))
                    }
                    StmtKind::Return(Some(e)) => offer(key(e), 4, "result"),
                    // A copy of a parameter (kept in a register a call
                    // leaves alone): the parameter's name, again.
                    StmtKind::Assign(l, v) => {
                        let mut v = v;
                        while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = v {
                            v = x;
                        }
                        let param = match v {
                            Expr::Param(i, _) => Some(*i),
                            Expr::Loc(Loc::Reg(r)) => self.param_regs.get(r).map(|p| p.0),
                            _ => None,
                        };
                        if let Some(i) = param {
                            copies.push((key(&Expr::Loc(*l)), i));
                        }
                    }
                    _ => {}
                }
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Call(c, args) = x {
                            calls.push(((**c).clone(), args.clone(), None));
                        }
                    });
                }
                for (c, args, ret) in &calls {
                    let (c, ret) = (c, *ret);
                    let name = callee_name(c);
                    if let Some(n) = name.as_deref() {
                        taken.insert(n.to_string());
                        if let Some(r) = result_name(n) {
                            // (Memory: what it is for, from its type, first.)
                            offer(ret, if r == "buf" { 3 } else { 0 }, r);
                            if let Some(k) = ret {
                                if super::weak_result_name(r) {
                                    weak_offers.insert((k, r.to_string()));
                                } else {
                                    strong_offers.insert((k, r.to_string()));
                                }
                            }
                        }
                    }
                    // (A function of the binary's without a prototype: the
                    // names its summary gives its parameters, from what it
                    // passes them to.)
                    let pnames: Vec<Option<String>> = match self.ctx.callee_proto(c) {
                        Some(p) => p.params.iter().map(|q| q.name.clone()).collect(),
                        None => match c {
                            crate::decompile::ir::Callee::Addr(t) => self
                                .ctx
                                .known_ref()
                                .get(t)
                                .map(|k| k.param_names.clone())
                                .unwrap_or_default(),
                            _ => Vec::new(),
                        },
                    };
                    {
                        for (a, n) in args.iter().zip(&pnames) {
                            if let Some(n) = n {
                                offer(key(a), 1, n);
                                // (A one-letter name too, as C's
                                // prototypes have them: `s`, `n`, `p`.)
                                // A stack variable whose address it is.
                                if let Expr::StackAddr(o) = a
                                    && *o < 0
                                    && good_name(n)
                                    && !self.slot_renames.contains_key(o)
                                    && !slot_want.contains_key(o)
                                {
                                    slot_want.insert(*o, (slot_want.len(), n.clone()));
                                }
                                if let Some(i) = param_of(a)
                                    && (good_name(n)
                                        || (n.len() == 1
                                            && n.chars().all(|c| c.is_ascii_alphabetic())
                                            && n != "a"))
                                    && !param_want.contains_key(&i)
                                {
                                    param_want.insert(i, (param_want.len(), n.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
        // Then what its callers call them (change 932): after the names
        // from its own code.
        for (i, n) in &f.caller_names {
            let i = *i;
            if param_want.contains_key(&i)
                || (i == 0 && f.this_param)
                || f.named_params.iter().any(|(k, _)| *k == i)
                || self.param_decl(i).is_some_and(|(m, _)| *m != format!("a{}", i + 1))
            {
                continue;
            }
            param_want.insert(i, (param_want.len(), n.clone()));
        }
        // Then names by convention, which say less (so not carried down to
        // the functions it passes them to: `weak_names`).
        // By use (change 933, `KIRE_NAMES_BY_USE_OFF`): a loop's counters
        // (set to a constant, stepped by one, compared; `i`, `j`, `k` in
        // the order they are first set, below); a parameter one is
        // compared with, its bound, `n` (then `m`); a parameter called
        // through, `fn`.
        let mut conventional: HashSet<u32> = HashSet::default();
        let by_use = !crate::switches::on("KIRE_NAMES_BY_USE_OFF");
        let counters: Vec<VarKey> = if by_use { loop_counters(f, &key) } else { Vec::new() };
        if by_use {
            let mut called: Vec<u32> = Vec::new();
            let mut bounds: Vec<u32> = Vec::new();
            for st in f.blocks.iter().flat_map(|b| &b.stmts) {
                if let StmtKind::Call {
                    callee: Callee::Ptr(e), ..
                } = &st.kind
                    && let Some(i) = param_of(e)
                {
                    called.push(i);
                }
                for e in st.exprs() {
                    e.walk(&mut |x| match x {
                        Expr::Call(c, _) => {
                            if let Callee::Ptr(e) = &**c
                                && let Some(i) = param_of(e)
                            {
                                called.push(i);
                            }
                        }
                        Expr::Cmp(_, a, b, _) | Expr::Flags(_, a, b, _) => {
                            for (u, v) in [(a, b), (b, a)] {
                                if key(u).is_some_and(|k| counters.contains(&k))
                                    && let Some(i) = param_of(v)
                                {
                                    bounds.push(i);
                                }
                            }
                        }
                        _ => {}
                    });
                }
            }
            for i in called {
                if !param_want.contains_key(&i) {
                    param_want.insert(i, (param_want.len(), "fn".to_string()));
                    conventional.insert(i);
                }
            }
            for i in bounds {
                if !param_want.contains_key(&i) {
                    let n = if conventional.iter().any(|j| param_want[j].1 == "n") { "m" } else { "n" };
                    param_want.insert(i, (param_want.len(), n.to_string()));
                    conventional.insert(i);
                }
            }
        }
        // By type (change 933; only with `KIRE_NAMES_BY_TYPE_ON` since 934:
        // `s` for every string and `x` for every double tell a reader
        // nothing the type doesn't, and a type guessed wrong names it
        // wrong): a string `s`, a `double` `x`, a function pointer `fn`, a
        // pointer to a struct with a name of its own (a library's, one
        // renamed) as the struct's (`FILE*` `fp`); not a struct the
        // decompiler named itself (`lstop_a1`), nor one whose name would
        // hide its type.
        if crate::switches::on("KIRE_NAMES_BY_TYPE_ON") {
            for (i, &(_, w)) in f.params.iter().enumerate() {
                let i = i as u32;
                if param_want.contains_key(&i) || param_of(&Expr::Param(i, w)).is_none() {
                    continue;
                }
                let n = match self.param_decl(i) {
                    Some((_, ty)) => type_convention(ty, &is_type),
                    // (A float in a vector register: its type as declared.)
                    None if self.param_is_float(i) => Some("x".to_string()),
                    None => None,
                };
                let Some(n) = n else { continue };
                param_want.insert(i, (param_want.len(), n));
                conventional.insert(i);
            }
        }
        // Names already in use: functions, globals, types.
        // (From here on a name is taken if a type has it too: `is_type`.)
        for b in &f.blocks {
            for s in &b.stmts {
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Global(g) = x
                            && let Some(n) = (self.ctx.name_at)(*g)
                        {
                            taken.insert(n);
                        }
                    });
                }
            }
        }
        // The parameters' first (their names are the function's
        // interface), each once.
        let mut params: Vec<(u32, (usize, String))> = param_want.into_iter().collect();
        params.sort_by_key(|(i, (at, _))| (*at, *i));
        let mut pnamed = self.param_named.borrow_mut();
        for (i, (_, n)) in params {
            let mut name = n.clone();
            let mut k = 2;
            while taken.contains(&name) || is_type(&name) || C_WORDS.contains(&name.as_str()) {
                name = format!("{n}_{k}");
                k += 1;
            }
            taken.insert(name.clone());
            if conventional.contains(&i) {
                self.weak_names.borrow_mut().insert(name.clone());
            }
            pnamed.insert(i, name);
        }
        drop(pnamed);
        // Then the stack variables (not those the debug information or the
        // typing named).
        let mut slots: Vec<(i64, (usize, String))> = slot_want
            .into_iter()
            .filter(|(o, _)| {
                self.var_info(crate::decompile::typing::Var::Stack(*o))
                    .and_then(|v| v.name.as_ref())
                    .is_none()
                    && !self.param_slots.contains_key(o)
                    && !self.f.slot_webs.contains_key(o)
            })
            .collect();
        slots.sort_by_key(|(o, (at, _))| (*at, *o));
        let mut snamed = self.slot_named.borrow_mut();
        for (o, (_, n)) in slots {
            let mut name = n.clone();
            let mut k = 2;
            // (The names its other values get from it, `error_2`, are taken
            // with it: a register had been given one too. FreeType's
            // `pfr_face_init`. Change 1027.)
            let others: Vec<u16> =
                f.slot_webs.values().filter(|(s, k)| *s == o && *k > 0).map(|(_, k)| *k).collect();
            let of = |name: &str| others.iter().map(|k| format!("{name}_{}", k + 1)).collect::<Vec<_>>();
            while taken.contains(&name)
                || is_type(&name)
                || C_WORDS.contains(&name.as_str())
                || of(&name).iter().any(|x| taken.contains(x))
            {
                name = format!("{n}_{k}");
                k += 1;
            }
            taken.extend(of(&name));
            taken.insert(name.clone());
            snamed.insert(o, name);
        }
        drop(snamed);
        for (k, i) in copies {
            offer(k, 2, &self.param_name(i));
        }
        // The struct a pointer points to.
        let types: Vec<((u8, u16), crate::decompile::proto::CType)> = self
            .inferred
            .borrow()
            .iter()
            .filter_map(|(v, t)| match v {
                Var::Reg(r) if !self.param_regs.contains_key(r) => Some(((*r, 0), t.clone())),
                Var::Web(r, n) => Some(((*r, *n), t.clone())),
                _ => None,
            })
            .collect();
        // (In the order they are first written: the first is `node`.)
        let mut first: HashMap<VarKey, usize> = HashMap::default();
        let mut at = 0usize;
        for b in &f.blocks {
            for s in &b.stmts {
                for d in s.defs() {
                    if let Some(k) = key(&Expr::Loc(d)) {
                        first.entry(k).or_insert(at);
                    }
                }
                at += 1;
            }
        }
        let mut types = types;
        types.sort_by_key(|(k, _)| (first.get(k).copied().unwrap_or(usize::MAX), *k));
        // (The pointed-to types other variables are written with by their
        // bare names, `stack_st_SSL_CIPHER*`: a variable named so, from
        // `struct stack_st_SSL_CIPHER*`, would hide it from their
        // declarations (clang OpenSSL's `SSL_CTX_new_ex`). Change 737,
        // `KIRE_BARE_TYPE_VAR_NAME`.)
        let bare_used: HashSet<String> = if crate::switches::on("KIRE_BARE_TYPE_VAR_NAME") {
            HashSet::default()
        } else {
            types
                .iter()
                .filter_map(|(_, t)| t.pointee.as_deref())
                .map(|p| p.text.trim_start_matches("const ").trim().to_string())
                .filter(|x| !x.contains(' '))
                .collect()
        };
        for (k, t) in types {
            if let Some(n) = pointee_name(&t) {
                // (A struct only declared, written by its own name, `typedef
                // struct stack_st_void stack_st_void;`, which no table of
                // types holds, is a type too: a variable called that hid it
                // from the declarations after it, `stack_st_void*
                // stack_st_void_2;` in clang OpenSSL's `DTLSv1_listen`. Its
                // last part, as for a type (`globals_var` is `var`), or
                // none (`void`). Change 733, `KIRE_OPAQUE_TYPE_VAR_NAME`.)
                let opaque = (!crate::switches::on("KIRE_OPAQUE_TYPE_VAR_NAME")
                    && t.pointee.as_deref().is_some_and(|p| p.text.trim_start_matches("const ").trim() == n))
                    || bare_used.contains(&n);
                if opaque && !is_type(n.as_str()) {
                    match n.rsplit_once('_') {
                        Some((_, last))
                            if !last.is_empty()
                                && !last.starts_with(|c: char| c.is_ascii_digit())
                                && !is_type(last)
                                && !crate::decompile::emit::keyword(last) =>
                        {
                            offer(Some(k), 2, last);
                            weak_offers.insert((k, last.to_string()));
                        }
                        _ => {}
                    }
                    continue;
                }
                // `node` is a type: no variable called that (`internal_state`
                // is `state`).
                let n = if is_type(n.as_str()) {
                    match n.rsplit_once('_') {
                        Some((_, last)) if !is_type(last) => last.to_string(),
                        _ => continue,
                    }
                } else {
                    n
                };
                offer(Some(k), 2, &n);
                weak_offers.insert((k, n.clone()));
            }
        }
        // (The loop counters, last of all: `i`, `j`, `k`.)
        for (at, &k) in counters.iter().enumerate() {
            // (Directly: `offer` takes no name of one letter.)
            if given(k) || want.contains_key(&k) {
                continue;
            }
            let n = ["i", "j", "k"][at % 3];
            want.insert(k, (5, usize::MAX - counters.len() + at, n.to_string()));
            weak_offers.insert((k, n.to_string()));
        }
        // (What debug information calls them, before all.)
        for (at, (&k, n)) in f.debug_names.iter().enumerate() {
            if !given(k) && !(k.1 == 0 && self.param_regs.contains_key(&k.0)) {
                want.insert(k, (0, at, n.clone()));
                strong_offers.insert((k, n.clone()));
            }
        }
        let mut order: Vec<(VarKey, (u8, usize, String))> = want.into_iter().collect();
        order.sort_by_key(|(k, (p, at, _))| (*p, *at, *k));
        // (The copies of parameters, by statement, worked out before the
        // names are taken: printing a value reads them.)
        let param_copies: HashMap<usize, String> = if crate::switches::on("KIRE_COPY_NAMES_OFF")
            || crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF")
        {
            HashMap::default()
        } else {
            let params: HashSet<String> = (0..f.params.len())
                .map(|i| self.param_name(i as u32))
                .collect();
            f.blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .enumerate()
                .filter_map(|(i, st)| {
                    let StmtKind::Assign(_, v) = &st.kind else {
                        return None;
                    };
                    let mut v = v;
                    while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = v {
                        v = x;
                    }
                    // (Only what can be a parameter is printed to see:
                    // printing every value cost mso97 half an hour.)
                    if !could_be_param(v) {
                        return None;
                    }
                    let t = self.expr(v, 0);
                    params.contains(&t).then_some((i, t))
                })
                .collect()
        };
        // (And the names registers keep, at each width: a variable isn't
        // named `cl` beside the register `cl`, which had declared `cl`
        // twice in MSVC x86 Lua's `propagateall` (`traverseLclosure(g,
        // cl)`). Change 640, `KIRE_REG_NAMES_TAKEN_OFF`.)
        let mut reg_names: HashSet<String> = HashSet::default();
        if !crate::switches::on("KIRE_REG_NAMES_TAKEN_OFF") {
            for st in f.blocks.iter().flat_map(|b| &b.stmts) {
                for l in st.defs().into_iter().chain(st.uses()) {
                    let (r, n) = match l {
                        Loc::Reg(r) => (r, 0),
                        Loc::Web(r, n) => (r, n),
                        _ => continue,
                    };
                    for w in [1, 2, 4, 8, f.full] {
                        reg_names.insert(web_name(&(self.reg_name)(r, w), n));
                    }
                }
            }
        }
        let mut named = self.named.borrow_mut();
        for (k, (_, _, n)) in order {
            let mut name = n.clone();
            let mut i = 2;
            // (Named as its type, curl's `struct connectdata *conn` beside
            // `conn`: the source's own name stays where the code is to
            // read; C that compiles may cast to the type further on.)
            let own = !self.ctx.compilable.get() && f.debug_names.get(&k) == Some(&n);
            while taken.contains(&name)
                || reg_names.contains(&name)
                || (is_type(&name) && !(own && name == n))
                || C_WORDS.contains(&name.as_str())
            {
                name = format!("{n}_{i}");
                i += 1;
            }
            taken.insert(name.clone());
            if weak_offers.contains(&(k, n.clone())) && !strong_offers.contains(&(k, n.clone())) {
                self.weak_names.borrow_mut().insert(name.clone());
            }
            named.insert(k, name);
        }
        // A register whose own name is a parameter's (MIPS's a1-a3 beside
        // the parameters a1, a2, ...): `a1_r`, not a second `a1`.
        let mut pnames: HashSet<String> = (0..f.params.len() as u32).map(|i| self.param_name(i)).collect();
        // (And a stack local's the debug information names so, `rdi` a
        // `tagRID_DEVICE_INFO` in x64 SDL3's
        // `WIN_CheckKeyboardAndMouseHotplug`: declared twice. Change 668,
        // `KIRE_REG_LOCAL_NAME_OFF`.)
        if !crate::switches::on("KIRE_REG_LOCAL_NAME_OFF") {
            for (v, info) in &f.vars {
                if let (crate::decompile::typing::Var::Stack(_), Some(n)) = (v, &info.name) {
                    pnames.insert(n.clone());
                }
            }
        }
        let mut regs: std::collections::BTreeSet<u8> = Default::default();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            for l in st.defs().into_iter().chain(st.uses()) {
                if let Loc::Reg(r) = l
                    && !self.param_regs.contains_key(&r)
                {
                    regs.insert(r);
                }
            }
        }
        for r in regs {
            let mut n = (self.reg_name)(r, f.full);
            // (Its name at any width: a variadic function's `al`, the
            // count of vector registers its prologue tests, beside a
            // parameter `al`, declared twice in OpenSSL's
            // `ossl_rlayer_fatal`. Change 747, `KIRE_REG_PARAM_WIDTHS_OFF`.)
            // (Only at the width it is declared with: `int32_t ebx` beside
            // a parameter `bl` is no clash.)
            if !pnames.contains(&n)
                && !crate::switches::on("KIRE_REG_PARAM_WIDTHS_OFF")
                && let Some(&w) = self.widths.get(&(r, 0)).filter(|w| matches!(w, 1 | 2 | 4))
            {
                let m = (self.reg_name)(r, w);
                if pnames.contains(&m) {
                    n = m;
                }
            }
            // (Or a type's: Redis's `rax`, its radix tree, `rax* rax_8;`
            // beside the register `rax`. Change 1039.)
            let declared = match self.widths.get(&(r, 0)) {
                Some(&w) if matches!(w, 1 | 2 | 4) => (self.reg_name)(r, w),
                _ => n.clone(),
            };
            let hides = is_type(&declared) && !crate::switches::on("KIRE_NAMED_AS_TYPES");
            if !(pnames.contains(&n) || hides) || named.contains_key(&(r, 0)) || given((r, 0)) {
                continue;
            }
            let mut name = format!("{n}_r");
            let mut i = 2;
            while taken.contains(&name) || is_type(&name) || pnames.contains(&name) {
                name = format!("{n}_r{i}");
                i += 1;
            }
            taken.insert(name.clone());
            named.insert((r, 0), name);
        }
        // A register given only a copy of a named variable (kept where a
        // call leaves it: `fd = fileno(f); ebp = fd; ... fchown(ebp, ...)`):
        // that name again (`fd_2`), not the register's.
        if crate::switches::on("KIRE_COPY_NAMES_OFF") {
            return;
        }
        let mut defs: HashMap<VarKey, usize> = HashMap::default();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            for d in st.defs() {
                if let Some(k) = key(&Expr::Loc(d)) {
                    *defs.entry(k).or_default() += 1;
                }
            }
        }
        // (Not a name another register's values have by themselves: MIPS's
        // a1, whose second value is `a1_2`, beside a copy of the parameter
        // `a1`. Change 1025.)
        // (Read without being set too: declared all the same.)
        let mut webs: HashSet<(u8, u16)> = HashSet::default();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            webs.extend(st.defs().iter().chain(&st.uses()).filter_map(|l| match l {
                Loc::Web(r, n) => Some((*r, *n)),
                _ => None,
            }));
        }
        for &(r, n) in &webs {
            if n > 0 && !named.contains_key(&(r, n)) && !given((r, n)) {
                let w = self.widths.get(&(r, n)).copied().unwrap_or(f.full);
                taken.insert(super::web_name(&(self.reg_name)(r, w), n));
            }
        }
        for _ in 0..3 {
            let mut more: Vec<(VarKey, String)> = Vec::new();
            for (si, st) in f.blocks.iter().flat_map(|b| &b.stmts).enumerate() {
                let StmtKind::Assign(l, v) = &st.kind else {
                    continue;
                };
                let mut v = v;
                while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = v {
                    v = x;
                }
                let Some(to) = key(&Expr::Loc(*l)) else {
                    continue;
                };
                if named.contains_key(&to) || given(to) || defs.get(&to) != Some(&1) {
                    continue;
                }
                // A copy of a parameter (`edi = msg`, kept while msg's own
                // slot is lent out for a result): its name again, `msg_2`.
                let from_param = param_copies.get(&si);
                let n = match (key(v), from_param) {
                    (_, Some(p)) => p,
                    (Some(from), None) if from != to => match named.get(&from) {
                        Some(n) => n,
                        None => continue,
                    },
                    _ => continue,
                };
                // (The base name, not `fd_2_2`.)
                let base = match n.rsplit_once('_') {
                    Some((b, d)) if d.chars().all(|c| c.is_ascii_digit()) => b.to_string(),
                    _ => n.clone(),
                };
                more.push((to, base));
            }
            if more.is_empty() {
                break;
            }
            for (k, n) in more {
                if named.contains_key(&k) {
                    continue;
                }
                let mut name = format!("{n}_2");
                let mut i = 3;
                while taken.contains(&name) || is_type(&name) || C_WORDS.contains(&name.as_str()) {
                    name = format!("{n}_{i}");
                    i += 1;
                }
                taken.insert(name.clone());
                named.insert(k, name);
            }
        }
    }

    /// Registers and stack slots that only ever hold values of one pointer
    /// type (`rbx = l->head; ... rbx = rbx->next`) have that type.
    pub(super) fn infer_var_types(&self) {
        use crate::decompile::typing::{Var, expr_type};
        let f = self.f;
        let full = f.full;
        let mut given: HashMap<Var, Vec<&Expr>> = HashMap::default();
        let mut rets: HashMap<Var, Vec<Option<crate::decompile::proto::CType>>> =
            HashMap::default();
        let mut bad: HashSet<Var> = HashSet::default();
        // Where variables' values go: (variable, the use) to learn their
        // type from (stored into a typed place, passed to a typed
        // parameter, returned, copied to a typed variable).
        enum Use<'u> {
            Store(&'u Expr, u8),
            Arg(Callee, usize),
            Ret,
            Copy(Var),
        }
        let var_of = |e: &Expr| -> Option<Var> {
            match e {
                Expr::Loc(l) => Var::of_loc(l, full),
                Expr::Load(a, w, _) if *w == full => match **a {
                    Expr::StackAddr(o) => Some(Var::Stack(o)),
                    _ => None,
                },
                _ => None,
            }
        };
        // (Not a vector register with a pointer's bits: those are moved in
        // as a `double`, `d0 = *(double*)&s.text`, which C puts in no
        // pointer. LevelDB's `VersionEdit::DecodeFrom` on AArch64, clang's
        // Redis's `rdbLoadObject`. Change 1042, `KIRE_VECTOR_REG_POINTER`.)
        let in_vector = |v: &Var, t: &crate::decompile::proto::CType| {
            matches!(v, Var::Reg(r) | Var::Web(r, _) if self.vector(*r))
                && t.kind == crate::decompile::proto::TKind::Pointer
                && !crate::switches::on("KIRE_VECTOR_REG_POINTER")
        };
        let mut uses: Vec<(Var, Use)> = Vec::new();
        for b in &f.blocks {
            for s in &b.stmts {
                match &s.kind {
                    StmtKind::Store(a, v, w) => {
                        if let Some(x) = var_of(v) {
                            uses.push((x, Use::Store(a, *w)));
                        }
                    }
                    StmtKind::Return(Some(v)) => {
                        if let Some(x) = var_of(v) {
                            uses.push((x, Use::Ret));
                        }
                    }
                    StmtKind::Assign(l, v) => {
                        let to = Var::of_loc(l, full);
                        if let (Some(x), Some(to)) = (var_of(v), to) {
                            uses.push((x, Use::Copy(to)));
                        }
                    }
                    _ => {}
                }
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Call(c, args) = x {
                            for (k, a) in args.iter().enumerate() {
                                if let Some(v) = var_of(a) {
                                    uses.push((v, Use::Arg((**c).clone(), k)));
                                }
                            }
                        }
                    });
                }
                if let StmtKind::Call { callee, args, .. } = &s.kind {
                    for (k, a) in args.iter().enumerate() {
                        if let Some(v) = var_of(a) {
                            uses.push((v, Use::Arg(callee.clone(), k)));
                        }
                    }
                }
                match &s.kind {
                    StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), e) => {
                        // (Not a register that is its parameter.)
                        let own = matches!((l, e), (Loc::Reg(r), Expr::Param(i, _))
                            if self.param_regs.get(r).is_some_and(|p| p.0 == *i));
                        if !own && let Some(v) = Var::of_loc(l, full) {
                            given.entry(v).or_default().push(e);
                        }
                    }
                    StmtKind::Assign(Loc::Stack(o, w), e) => {
                        if *w == full {
                            given.entry(Var::Stack(*o)).or_default().push(e);
                        } else {
                            bad.insert(Var::Stack(*o));
                        }
                    }
                    StmtKind::Store(Expr::StackAddr(o), v, w) => {
                        if *w == full {
                            given.entry(Var::Stack(*o)).or_default().push(v);
                        } else {
                            bad.insert(Var::Stack(*o));
                        }
                    }
                    StmtKind::Call {
                        ret, ret2, callee, ..
                    } => {
                        let proto = self.ctx.callee_proto(callee);
                        for (k, l) in [(0, ret), (1, ret2)] {
                            let Some(l) = l else { continue };
                            let v = match l {
                                Loc::Stack(o, _) => Var::Stack(*o),
                                l => match Var::of_loc(l, full) {
                                    Some(v) => v,
                                    None => continue,
                                },
                            };
                            // A pair: the part this register holds.
                            let t = proto
                                .as_ref()
                                .and_then(|p| match p.ret_parts.get(k) {
                                    Some(t) => Some(t.clone()),
                                    None if k == 0 => Some(p.ret.clone()),
                                    None => None,
                                })
                                .filter(|t| !t.is_void());
                            rets.entry(v).or_default().push(t);
                        }
                    }
                    StmtKind::Asm { writes, .. } => {
                        for l in writes {
                            match l {
                                Loc::Reg(_) | Loc::Web(..) => {
                                    bad.extend(Var::of_loc(l, full));
                                }
                                Loc::Stack(o, _) => {
                                    bad.insert(Var::Stack(*o));
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let fixed = |v: &Var| -> bool {
            match v {
                Var::Reg(r) => self.param_regs.contains_key(r),
                Var::Web(..) => false,
                Var::Stack(o) => {
                    self.param_slots.contains_key(o) || self.slot_copies.contains_key(o)
                }
            }
        };
        let cands: Vec<Var> = given
            .keys()
            .chain(rets.keys())
            .copied()
            .filter(|v| {
                !bad.contains(v) && !fixed(v) && self.f.vars.get(v).is_none_or(|i| i.ty.is_none())
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if cands.is_empty() {
            return;
        }
        // (Or pointers to one struct by two of its names, SQLite's `Mem*`
        // and `sqlite3_value*`. Change 989, `KIRE_TWO_NAMES_TWO_TYPES`.)
        let two_names = crate::switches::on("KIRE_TWO_NAMES_TWO_TYPES");
        let same = |a: &crate::decompile::proto::CType, b: &crate::decompile::proto::CType| {
            a.size == b.size
                && (strip_const(&a.text) == strip_const(&b.text)
                    || !two_names
                        && a.pointee.as_deref().zip(b.pointee.as_deref()).is_some_and(|(x, y)| {
                            self.env_ref().record_of(x).zip(self.env_ref().record_of(y)).is_some_and(|(r, q)| std::ptr::eq(r, q))
                        }))
        };
        let is_null = |e: &Expr| matches!(e, Expr::Const(0, _));
        // The readable view: a variable given a string literal points at
        // characters (`const char* ecx_3 = "<eof>"`, not `int32_t`; then
        // `ecx_3[1]`); C that compiles keeps its type (a C++ unit can't
        // write through a `const char*`). Change 523,
        // `KIRE_STRING_VARS_OFF`.
        let literals = !self.ctx.compilable.get() && !crate::switches::on("KIRE_STRING_VARS_OFF");
        let literal = |e: &Expr| -> bool {
            literals
                && matches!(e, Expr::Global(g)
                    if (self.ctx.name_at)(*g).is_none()
                        && (self.ctx.string_at)(*g).is_some_and(|(_, wide)| !wide))
        };
        let chars = crate::decompile::proto::pointer_to(
            crate::decompile::proto::CType {
                text: "const char".into(),
                size: 1,
                kind: crate::decompile::proto::TKind::Int,
                pointee: None,
            },
            full as u32,
        );
        let is_chars = |t: &crate::decompile::proto::CType| {
            t.kind == crate::decompile::proto::TKind::Pointer
                && t.pointee.as_deref().is_some_and(|p| p.size == 1 && is_char_text(&p.text))
        };
        let void_ptr =
            |t: &crate::decompile::proto::CType| t.pointee.as_ref().is_some_and(|p| p.is_void());
        // (A pointer, or an enum the declarations give: its values then
        // print as its enumerators.)
        // (Or to a function, `FT_Module_Requester get_interface =
        // module->clazz->get_interface`: a call through it then has the
        // arguments and the result its type says. Change 1032,
        // `KIRE_FUNCTION_POINTER_VARS_OFF`.)
        let fn_vars = !crate::switches::on("KIRE_FUNCTION_POINTER_VARS_OFF");
        let enums = &self.env_ref().enumerators;
        let useful = |t: &crate::decompile::proto::CType| {
            if fn_vars
                && t.kind == crate::decompile::proto::TKind::Pointer
                && t.pointee.is_none()
                && self.fn_ptr_text_of(t.text.clone()).is_some()
            {
                return true;
            }
            (t.kind == crate::decompile::proto::TKind::Pointer
                && t.pointee.is_some()
                && !void_ptr(t))
                || (!enums.is_empty()
                    && !self.ctx.compilable.get()
                    && enums.contains_key(t.text.trim()))
        };
        let ret_type = self
            .f
            .proto
            .as_ref()
            .map(|p| p.ret.clone())
            .or_else(|| self.f.ret_decl.clone());
        // The type a use wants.
        let wanted = |u: &Use| -> Option<crate::decompile::proto::CType> {
            match u {
                Use::Store(a, w) => {
                    crate::decompile::typing::access(self, a, *w, false).map(|p| p.ty)
                }
                Use::Arg(c, k) => self
                    .ctx
                    .callee_proto(c)?
                    .params
                    .get(*k)
                    .map(|p| p.ty.clone()),
                Use::Ret => ret_type.clone(),
                Use::Copy(to) => expr_type(self, &to.expr(full)),
            }
        };
        // Every value it is given has the type: whatever a use takes it
        // for (a struct passed as its first member's type, `list_add(&n->
        // head)`; a cast in the source). Change 989,
        // `KIRE_USES_DROP_TYPES`.
        let uses_drop = crate::switches::on("KIRE_USES_DROP_TYPES");
        let from_values = |v: &Var, t: &crate::decompile::proto::CType| -> bool {
            !uses_drop
                && !void_ptr(t)
                && (rets.get(v).into_iter().flatten().any(|r| r.is_some())
                    || given.get(v).into_iter().flatten().any(|e| !is_null(e)))
                && rets.get(v).into_iter().flatten().all(|r| r.as_ref().is_some_and(|x| same(x, t)))
                && given
                    .get(v)
                    .into_iter()
                    .flatten()
                    .all(|e| is_null(e) || expr_type(self, e).is_some_and(|x| same(&x, t)))
        };
        // A register given a parameter's value only (`msg_2 = msg`, a copy
        // kept while the parameter's slot holds something else): the
        // parameter's type.
        let params: HashSet<String> = if crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF") {
            HashSet::default()
        } else {
            (0..f.params.len())
                .map(|i| self.param_name(i as u32))
                .collect()
        };
        let param_copy = |v: &Var| -> Option<crate::decompile::proto::CType> {
            if params.is_empty() || matches!(v, Var::Stack(_)) || rets.contains_key(v) {
                return None;
            }
            let [e] = given.get(v)?.as_slice() else {
                return None;
            };
            if !could_be_param(e) || !params.contains(&self.expr(e, 0)) {
                return None;
            }
            expr_type(self, e).filter(|t| !t.is_void() && t.size == full as u32)
        };
        let one_by_one = crate::switches::on("KIRE_COPY_TYPES_ONE_BY_ONE");
        let mut dropped_once: HashSet<Var> = HashSet::default();
        // (Typed as a copy of another variable: every value it is given
        // must have the type, none only not known.)
        let mut strict: HashSet<Var> = HashSet::default();
        // First what the values say, all of them together: a variable has
        // the one pointer type its values have (`var_ec = p->aOp`, `r9 =
        // var_ec + pc * 20`, `r9++`), and one given two is none. Where one
        // is found to be none, what was read through it is worked out
        // again without it. A use's type (what a function takes it as)
        // comes after, and never against these. Change 991,
        // `KIRE_TYPES_JOINED_OFF`.
        let mut joined: HashSet<Var> = HashSet::default();
        // (Whose values say nothing that stands.)
        let mut stale: HashSet<Var> = HashSet::default();
        let mut never: HashSet<Var> = HashSet::default();
        let joins = !crate::switches::on("KIRE_TYPES_JOINED_OFF");
        if joins {
            let through = |e: &Expr, of: &HashSet<Var>| -> bool {
                let mut found = false;
                e.walk(&mut |x| found |= var_of(x).is_some_and(|v| of.contains(&v)));
                found
            };
            for _ in 0..24 {
                self.inferred.borrow_mut().retain(|v, _| !joined.contains(v));
                joined.clear();
                let mut two: HashSet<Var> = HashSet::default();
                for _ in 0..24 {
                    let mut more = false;
                    for v in cands.iter().filter(|v| !never.contains(v)) {
                        let mut has = self.inferred.borrow().get(v).cloned();
                        let first = has.is_none();
                        let values = given.get(v).into_iter().flatten().filter(|e| !is_null(e) && !literal(e));
                        let types = values
                            .map(|e| (Some(*e), expr_type(self, e)))
                            .chain(rets.get(v).into_iter().flatten().map(|t| (None, t.clone())));
                        for (e, t) in types {
                            // (A number as wide as a pointer that Kire
                            // named: not known.)
                            let own = |t: &crate::decompile::proto::CType| {
                                t.size == full as u32 && [super::int_type(full, true), super::int_type(full, false)].contains(&t.text)
                            };
                            let Some(t) = t.filter(|t| !void_ptr(t) && !own(t)) else { continue };
                            if useful(&t) && has.as_ref().is_none_or(|x| same(x, &t)) {
                                has = has.or(Some(t));
                            } else if e.is_none_or(|e| !through(e, &two)) {
                                two.insert(*v);
                            }
                        }
                        if first && let Some(t) = has {
                            if in_vector(v, &t) {
                                continue;
                            }
                            self.inferred.borrow_mut().insert(*v, t);
                            joined.insert(*v);
                            more = true;
                        }
                    }
                    if !more {
                        break;
                    }
                }
                // (Given two: only where it doesn't come from another that is.)
                let first: Vec<Var> = two
                    .iter()
                    .copied()
                    .filter(|v| {
                        let mut others = two.clone();
                        others.remove(v);
                        !given.get(v).into_iter().flatten().any(|e| through(e, &others))
                    })
                    .collect();
                if two.is_empty() {
                    break;
                }
                never.extend(if first.is_empty() { two.into_iter().collect() } else { first });
            }
            self.inferred.borrow_mut().retain(|v, _| !never.contains(v));
            joined.retain(|v| !never.contains(v));
        }
        for _ in 0..6 {
            let mut changed = false;
            // Propose: the type of a value given, or of a use, now known.
            // (And of copies of those: a pointer in a register kept on the
            // stack over calls and read back into another, `var_c8 = r13;
            // ... r13_4 = var_c8;`, each given another's value: checked
            // once all have one. Change 989, `KIRE_COPY_TYPES_ONE_BY_ONE`.)
            for round in 0..if one_by_one { 1 } else { 12 } {
            let mut more = false;
            for v in &cands {
                if self.inferred.borrow().contains_key(v) || (round > 0 && dropped_once.contains(v)) {
                    continue;
                }
                let t = param_copy(v).or_else(|| {
                    if never.contains(v) {
                        return None;
                    }
                    given
                        .get(v)
                        .filter(|_| !stale.contains(v))
                        .into_iter()
                        .flatten()
                        .filter_map(|e| expr_type(self, e))
                        .find(|t| useful(t))
                        .or_else(|| {
                            rets.get(v)
                                .into_iter()
                                .flatten()
                                .flatten()
                                .find(|t| useful(t))
                                .cloned()
                        })
                        .or_else(|| {
                            // (Not a copy's: only from what it is given.)
                            // (What a function takes it as, or a member,
                            // before what a copy is.)
                            let of = |copies: bool| {
                                uses.iter()
                                    .filter(|(x, u)| x == v && round == 0 && (!joins || matches!(u, Use::Copy(_)) == copies))
                                    .filter_map(|(_, u)| wanted(u))
                                    .find(|t| useful(t))
                            };
                            of(false).or_else(|| if joins { of(true) } else { None })
                        })
                        // A string literal given: characters.
                        .or_else(|| {
                            given
                                .get(v)
                                .into_iter()
                                .flatten()
                                .any(|e| literal(e))
                                .then(|| chars.clone())
                        })
                        // Last: an untyped pointer (`void *`), given or returned.
                        .or_else(|| {
                            given
                                .get(v)
                                .into_iter()
                                .flatten()
                                .filter_map(|e| expr_type(self, e))
                                .chain(rets.get(v).into_iter().flatten().flatten().cloned())
                                .find(|t| void_ptr(t))
                        })
                });
                // (Nor a pointer one narrower than an address is, the low byte
                // of a register that had held one: clang's Mbed TLS, `sete
                // sil`. Change 1082.)
                let narrow = |t: &crate::decompile::proto::CType| {
                    t.kind == crate::decompile::proto::TKind::Pointer
                        && matches!(*v, Var::Reg(r) | Var::Web(r, _) if {
                            let n = if let Var::Web(_, n) = *v { n } else { 0 };
                            !self.vector(r) && self.declared_width(r, n) < self.f.full
                        })
                };
                if let Some(t) = t.filter(|t| !in_vector(v, t) && !narrow(t)) {
                    self.inferred.borrow_mut().insert(*v, t);
                    if round > 0 {
                        strict.insert(*v);
                    }
                    changed = true;
                    more = true;
                }
            }
            if !more {
                break;
            }
            }
            // Check: every value given has it (or is a null or void
            // pointer; for stack slots, a value of unknown type).
            loop {
                let mut current: Vec<(Var, crate::decompile::proto::CType)> = self
                    .inferred
                    .borrow()
                    .iter()
                    .map(|(k, t)| (*k, t.clone()))
                    .collect();
                // In a fixed order: what is dropped first can matter.
                current.sort_by_key(|(v, _)| *v);
                let mut dropped = false;
                for (v, t) in current {
                    // Stack slots (variables in unoptimized code) and
                    // registers given one value only hold one thing.
                    let lenient = !strict.contains(&v)
                        && (matches!(v, Var::Stack(_))
                        || given.get(&v).map_or(0, |g| g.len())
                            + rets.get(&v).map_or(0, |r| r.len())
                            <= 1);
                    // (An enum's own values: constants among its
                    // enumerators', or a choice between them.)
                    let members = (!crate::switches::on("KIRE_DEBUG_ENUMS_OFF"))
                        .then(|| enums.get(t.text.trim()))
                        .flatten();
                    let enum_value = |e: &Expr| -> bool {
                        fn consts(e: &Expr, out: &mut Vec<u64>) -> bool {
                            match e {
                                Expr::Const(k, _) => {
                                    out.push(*k);
                                    true
                                }
                                Expr::Select(_, a, b) => consts(a, out) && consts(b, out),
                                _ => false,
                            }
                        }
                        let Some(m) = members else { return false };
                        let mut ks = Vec::new();
                        consts(e, &mut ks)
                            && ks.iter().all(|k| {
                                m.iter()
                                    .any(|(_, x)| *x as u64 & 0xffff_ffff == *k & 0xffff_ffff)
                            })
                    };
                    let ok = given.get(&v).into_iter().flatten().all(|e| {
                        is_null(e)
                            || enum_value(e)
                            || (literal(e) && is_chars(&t))
                            || match expr_type(self, e) {
                                Some(x) => same(&x, &t) || void_ptr(&x),
                                None => lenient,
                            }
                    }) && rets
                        .get(&v)
                        .into_iter()
                        .flatten()
                        .all(|r| r.as_ref().is_some_and(|x| same(x, &t) || void_ptr(x)))
                        && (from_values(&v, &t)
                            || uses
                            .iter()
                            .filter(|(x, _)| *x == v)
                            // (A copy may hold other things too.)
                            .filter(|(_, u)| !joins || !matches!(u, Use::Copy(_)))
                            .all(|(_, u)| match wanted(u) {
                                Some(x) if useful(&x) => same(&x, &t),
                                _ => true,
                            }));
                    if !ok {
                        self.inferred.borrow_mut().remove(&v);
                        // (Twice: it is no better the third time, and what
                        // is worked out from it is wrong each time.)
                        if !dropped_once.insert(v) && joins {
                            stale.insert(v);
                        }
                        dropped = true;
                    }
                }
                if !dropped {
                    break;
                }
                changed = true;
            }
            if !changed {
                break;
            }
        }
        self.locals_from_structs();
        self.pointers_from_use();
    }

    /// The readable view: a register's variable with no type that holds a
    /// pointer struct recovery gave a struct (what a call returned, read
    /// through at several widths: Lua's `TValue*` from `luaH_get`):
    /// that struct, its reads its members. Change 535,
    /// `KIRE_LOCAL_STRUCTS_OFF`.
    fn locals_from_structs(&self) {
        use crate::decompile::typing::Var;
        if self.ctx.compilable.get() || crate::switches::on("KIRE_LOCAL_STRUCTS_OFF") {
            return;
        }
        let lt = self.ctx.local_types.borrow();
        if lt.is_empty() {
            return;
        }
        let full = self.f.full;
        let mut found: HashMap<Var, Option<crate::decompile::proto::CType>> = HashMap::default();
        for b in &self.f.blocks {
            for s in &b.stmts {
                let Some(a) = s.addrs.first() else { continue };
                let Some(t) = lt.get(a) else { continue };
                let l = match &s.kind {
                    StmtKind::Call { ret: Some(l), .. } | StmtKind::Assign(l, _) => *l,
                    _ => continue,
                };
                let Some(v) = Var::of_loc(&l, full) else { continue };
                // (Two different ones given: neither.)
                let e = found.entry(v).or_insert_with(|| Some(t.clone()));
                if e.as_ref().is_some_and(|x| x.text != t.text) {
                    *e = None;
                }
            }
        }
        for (v, t) in found {
            let Some(t) = t else { continue };
            let (reg, n) = match v {
                Var::Reg(r) => (r, 0),
                Var::Web(r, n) => (r, n),
                _ => continue,
            };
            // (Not one narrower than a pointer: OpenSSL's `int32_t` result
            // of a call, `eax_2`, typed a struct pointer, compared `> 0` at
            // 64 bits. Change 559, `KIRE_LOCAL_STRUCTS_ANY_WIDTH`.)
            if self.declared_width(reg, n) < full && !crate::switches::on("KIRE_LOCAL_STRUCTS_ANY_WIDTH") {
                continue;
            }
            if self.param_regs.contains_key(&reg) && matches!(v, Var::Reg(_))
                || self.inferred.borrow().contains_key(&v)
                || self.var_info(v).is_some_and(|i| i.ty.is_some())
                || self.vector(reg)
            {
                continue;
            }
            self.inferred.borrow_mut().insert(v, t);
        }
    }

    /// The readable view: a register's variable with no type that is only
    /// ever read or written through at one width (`*(int8_t*)(edx + 4)`,
    /// `*(int8_t*)(edx + 5)`) points at numbers of that width: declared
    /// so, its reads print as elements (`edx[4]`, `edx[5]`). C that
    /// compiles keeps the number (what it is given, an `int`, would need a
    /// cast). Change 534, `KIRE_POINTERS_FROM_USE_OFF`.
    fn pointers_from_use(&self) {
        use crate::decompile::typing::Var;
        if self.ctx.compilable.get() || crate::switches::on("KIRE_POINTERS_FROM_USE_OFF") {
            return;
        }
        let f = self.f;
        let full = f.full;
        // (variable -> the widths it is read or written through at; None:
        // a way that rules it out, a float, an offset not a whole number
        // of elements or below it).
        let mut seen: HashMap<Var, Option<u8>> = HashMap::default();
        let mut note = |a: &Expr, w: u8, fl: bool| {
            let (l, k) = match a {
                Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => (*l, 0i64),
                Expr::Bin(BinOp::Add, x, k, _) => match (&**x, &**k) {
                    (Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))), Expr::Const(k, kw)) => {
                        (*l, crate::decompile::ir::sign_extend(*k, *kw))
                    }
                    _ => return,
                },
                _ => return,
            };
            let Some(v) = Var::of_loc(&l, full) else { return };
            let ok = !fl && matches!(w, 1 | 2 | 4 | 8) && k >= 0 && k % i64::from(w) == 0;
            let e = seen.entry(v).or_insert(Some(w));
            if !ok || *e != Some(w) {
                *e = None;
            }
        };
        // (Returned, or given a string: what the function returns, or a
        // string, says what it is; not the reads through it.)
        let mut not: HashSet<Var> = HashSet::default();
        for b in &f.blocks {
            for s in &b.stmts {
                match &s.kind {
                    StmtKind::Return(Some(Expr::Loc(l))) => {
                        not.extend(Var::of_loc(l, full));
                    }
                    StmtKind::Assign(l, Expr::Global(g)) if (self.ctx.string_at)(*g).is_some() => {
                        not.extend(Var::of_loc(l, full));
                    }
                    _ => {}
                }
                if let StmtKind::Store(a, v, w) = &s.kind {
                    note(a, *w, v.is_float());
                }
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Load(a, w, fl) = x {
                            note(a, *w, *fl);
                        }
                    });
                }
            }
        }
        for (v, w) in seen {
            let Some(w) = w else { continue };
            if not.contains(&v) {
                continue;
            }
            // (Typed already, a parameter, a stack slot: as it is.)
            let reg = match v {
                Var::Reg(r) | Var::Web(r, _) => r,
                _ => continue,
            };
            if self.param_regs.contains_key(&reg) && matches!(v, Var::Reg(_))
                || self.inferred.borrow().contains_key(&v)
                || self.var_info(v).is_some_and(|i| i.ty.is_some())
                || self.vector(reg)
            {
                continue;
            }
            // (The variable is as wide as a pointer.)
            let dw = match v {
                Var::Reg(r) => self.declared_width(r, 0),
                Var::Web(r, n) => self.declared_width(r, n),
                _ => 0,
            };
            if dw != full {
                continue;
            }
            let t = crate::decompile::proto::pointer_to(
                crate::decompile::proto::base_type(&super::int_type(w, true), self.ctx.ptr),
                self.ctx.ptr,
            );
            self.inferred.borrow_mut().insert(v, t);
        }
    }

    pub(super) fn line(&mut self, text: String, addrs: &[u64]) {
        // (A `__finally` block's copy on the normal path, right after it.)
        if let Some(want) = self.skip_lines.front() {
            if *want == text.trim() {
                self.skip_lines.pop_front();
                if self.finally_open.is_some() {
                    if self.skip_lines.is_empty() {
                        self.finally_open = None;
                        self.skipped.clear();
                    } else {
                        self.skipped.push((text, addrs.to_vec(), self.indent));
                    }
                }
                self.pending.extend(addrs.iter().copied());
                return;
            }
            self.skip_lines.clear();
            // (Not the copy: the lines taken for it put back, and the
            // funclet's code only for an exception, change 840.)
            if let Some((h, e)) = self.finally_open.take() {
                let indent = self.indent;
                for (t, a, i) in std::mem::take(&mut self.skipped) {
                    self.indent = i;
                    self.line(t, &a);
                }
                self.indent = indent;
                self.finally_pending.push((h, e));
            }
        }
        // (A label right before a block's end gets an empty statement: C
        // before C23 wants one after every label, MSVC said "missing ';'
        // before '}'" (`L_1400140f8:` before `} __except`). Change 475,
        // `KIRE_LABEL_AT_END_BARE`.)
        if text.trim_start().starts_with('}')
            && let Some(last) = self.lines.last_mut()
            && last.trim_start().starts_with("L_")
            && last.ends_with(':')
            && !last.trim_start().contains(' ')
            && !crate::switches::on("KIRE_LABEL_AT_END_BARE")
        {
            last.push_str(" ;");
        }
        if text.is_empty() {
            self.lines.push(text);
        } else {
            self.lines
                .push(format!("{}{}", "    ".repeat(self.indent), text));
        }
        let n = self.lines.len() as u32;
        for a in self.pending.drain(..).chain(addrs.iter().copied()) {
            self.map.push((a, n));
        }
    }

    /// A register at a width: its name, or the parameter it holds.
    pub(super) fn reg(&self, r: u8, w: u8) -> String {
        if let Some(n) = self
            .var_info(crate::decompile::typing::Var::Reg(r))
            .and_then(|v| v.name.clone())
        {
            if w >= self.f.full {
                return n;
            }
            return self.cast_str(&int_type(w, true), &n, 16).0;
        }
        if let Some((i, pw)) = self.param_regs.get(&r) {
            let name = self.param_name(*i);
            if w >= *pw || w == self.f.full {
                return name;
            }
            return self.cast_str(&int_type(w, true), &name, 16).0;
        }
        self.sized(r, 0, w)
    }

    /// The width a register variable is declared with.
    pub(super) fn declared_width(&self, r: u8, n: u16) -> u8 {
        if self.vector(r) {
            return 16;
        }
        self.widths
            .get(&(r, n))
            .copied()
            .filter(|w| *w > 0)
            .unwrap_or(self.f.full)
    }

    /// What a vector register variable holds: a float (4), a double (8),
    /// or the whole vector (16).
    pub(super) fn vector_width(&self, r: u8, n: u16) -> u8 {
        // A vector register variable given a type (a pointer moved through
        // xmm0): as wide as that.
        let v = if n == 0 {
            crate::decompile::typing::Var::Reg(r)
        } else {
            crate::decompile::typing::Var::Web(r, n)
        };
        let ty = self
            .inferred
            .borrow()
            .get(&v)
            .cloned()
            .or_else(|| self.var_info(v).and_then(|i| i.ty.clone()));
        if let Some(t) = ty
            && matches!(t.size, 4 | 8)
        {
            return t.size as u8;
        }
        // (A parameter still in its register: as declared, `double x`, though
        // a loop's vector code reads the whole of it (Redis's `hllTau`).
        // Change 1039, `KIRE_FLOAT_PARAM_AS_VECTOR`.)
        if n == 0
            && let Some(p) = self.param_regs.get(&r)
            && let Some((_, t)) = self.param_decl(p.0)
            && t.is_float()
            && matches!(t.size, 4 | 8)
            && !crate::switches::on("KIRE_FLOAT_PARAM_AS_VECTOR")
        {
            return t.size as u8;
        }
        match self.widths.get(&(r, n)) {
            Some(&w) if w > 0 => w,
            _ => 8,
        }
    }

    /// An expression's C type, a register variable's as declared.
    pub(super) fn c_type(&self, e: &Expr) -> Option<crate::decompile::proto::CType> {
        let v = match e {
            Expr::Loc(Loc::Reg(r)) => crate::decompile::typing::Var::Reg(*r),
            Expr::Loc(Loc::Web(r, n)) => crate::decompile::typing::Var::Web(*r, *n),
            _ => return crate::decompile::typing::expr_type(self, e),
        };
        self.inferred
            .borrow()
            .get(&v)
            .cloned()
            .or_else(|| self.var_info(v).and_then(|i| i.ty.clone()))
            .or_else(|| crate::decompile::typing::expr_type(self, e))
    }

    pub(super) fn vector(&self, r: u8) -> bool {
        // (Not x86's segment registers, numbered after the vector ones:
        // `cs` copied into a context record had been declared `__m128 cs`
        // and stored as a 16-bit number, which C can't; change 468,
        // `KIRE_SEGMENT_AS_VECTOR`.)
        // (`ctx.x86` is every architecture but AArch64: not 32-bit ARM,
        // whose s0-s5 are numbered there and had been declared integers
        // too. Change 625, `KIRE_ARM_SINGLE_FLOATS_OFF`. MIPS's singles
        // there as before: no difftest for MIPS to measure a change.)
        let x86 = if crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") {
            self.ctx.x86
        } else {
            self.ctx.x86 && !self.ctx.arm32
        };
        if x86
            && (crate::decompile::x86::SEG0..crate::decompile::x86::SEG0 + 6).contains(&r)
            && !crate::switches::on("KIRE_SEGMENT_AS_VECTOR")
        {
            return false;
        }
        r >= crate::decompile::simplify::VEC_BASE.with(|v| v.get())
    }

    /// Whether C takes an expression as printed (`text`) for signed,
    /// when that is known: by the cast it starts with, its type, or the
    /// variable's declaration.
    pub(super) fn sign_of(&self, e: &Expr, text: &str) -> Option<bool> {
        if matches!(e, Expr::Const(..) | Expr::FConst(..)) || e.is_float() {
            return None;
        }
        // (`(uint8_t)p[4] << 24` is an `int` to C, negative where the byte's
        // top bit is set, though it starts with an unsigned cast: made 64
        // bits wide its sign went into the high half, a big-endian number
        // read a byte at a time, clang OpenSSL's
        // `ossl_quic_vlint_decode_unchecked`. Change 1046,
        // `KIRE_PROMOTED_SHIFTS_UNSIGNED`.)
        // (Not where the byte is printed cast wider first, `(uint32_t)*(uint8_t*)p
        // << 29`: that is unsigned, and `>= 0` of it always true. 32-bit ARM
        // SQLite's `getSafetyLevel`. Change 1068.)
        if promoted_into_sign(e)
            && !text.trim_start().starts_with("(uint32_t)")
            && !crate::switches::on("KIRE_PROMOTED_SHIFTS_UNSIGNED")
            && !self.unsigned_arith(e, 4)
        {
            return Some(true);
        }
        let t = text.trim_start();
        // (What gives an unsigned value.)
        if t.starts_with("__builtin_bswap") && matches!(e, Expr::Bin(BinOp::Rol | BinOp::Ror, ..)) {
            return Some(false);
        }
        // (A sum, `(int32_t)x ^ edi`: the cast is the first operand's, not
        // the whole's, an unsigned `edi` makes it unsigned: luaV_mod's
        // `(hi ^ edi) < 0` printed as a test that never holds. Change 543,
        // `KIRE_SIGN_OF_SUM_CAST`.)
        // (A shift is its left operand's type; an unsigned operand makes
        // any other unsigned too: only a signed cast before other
        // operations says nothing.)
        // (Nor is what `c ? a : b` starts with: that is `c`'s. Its arms say.
        // Change 997, `KIRE_ARMS_MIXED_OFF`.)
        if matches!(e, Expr::Select(..)) && !crate::switches::on("KIRE_ARMS_MIXED_OFF") {
            return self.mixed_unsigned(e).then_some(false);
        }
        let whole = !matches!(e, Expr::Bin(op, ..) if !matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar))
            || crate::switches::on("KIRE_SIGN_OF_SUM_CAST");
        for (pre, s) in [
            ("(uint", false),
            ("(int", true),
            ("*(uint", false),
            ("*(int", true),
            // (An element through a cast pointer: `((int8_t*)p)[i]`.)
            ("((uint", false),
            ("((int", true),
        ] {
            if (whole || !s) && t.starts_with(pre) && t[pre.len()..].starts_with(|c: char| c.is_ascii_digit()) {
                return Some(s);
            }
        }
        // Bits of an unsigned value: what is left of it (`p[1] & -64` is
        // 0 to 192 in C, which compares it with 128, not -128).
        if let Expr::Bin(BinOp::And, x, y, _) = e
            && [x, y].iter().any(|v| self.unsigned_value(v))
        {
            return Some(false);
        }
        // (Through a typed pointer, `*p`: the type's.)
        if t.starts_with('(') || t.starts_with("*(") {
            return None;
        }
        // (A shift is its left operand's type in C: a variable typed
        // unsigned shifted left is unsigned (`eax_2 << 7`, then `sar`'d:
        // xz's `sparc_code`). Change 859, `KIRE_TYPED_UNSIGNED_VAR_OFF`.)
        if let Expr::Bin(BinOp::Shl | BinOp::Shr, x, _, w) = e
            && matches!(&**x, Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Trunc(..))
            && self.unsigned_arith(x, *w)
        {
            return Some(false);
        }
        if let Some(ty) = crate::decompile::typing::expr_type(self, e) {
            return match ty.kind {
                crate::decompile::proto::TKind::Int => Some(true),
                crate::decompile::proto::TKind::Uint => Some(false),
                _ => None,
            };
        }
        match e {
            Expr::Loc(Loc::Web(r, n)) if !self.vector(*r) => {
                Some(!self.unsigned.contains(&(*r, *n)))
            }
            Expr::Loc(Loc::Reg(r)) if !self.vector(*r) => Some(!self.unsigned.contains(&(*r, 0))),
            _ => None,
        }
    }

    /// Arithmetic C does unsigned because an operand as wide is unsigned
    /// (`r3_2 + (38 - (r5_2 >> 5))` with `uint32_t r5_2`): what a signed
    /// conversion to floating point must cast first (SQLite's `computeJD`
    /// on 32-bit ARM). Change 612.
    pub(super) fn mixed_unsigned(&self, e: &Expr) -> bool {
        match e {
            Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor, x, y, w) => [x, y].iter().any(|v| {
                crate::decompile::simplify::width(v) == *w
                    && !matches!(***v, Expr::Const(..))
                    && (self.mixed_unsigned(v) || self.sign_of(v, &self.expr(v, 15)) == Some(false))
            }),
            Expr::Bin(BinOp::Shr, x, _, w) => crate::decompile::simplify::width(x) == *w && self.sign_of(x, &self.expr(x, 15)) == Some(false),
            // (Negated, or shifted left: as what it is made of. Change
            // 994, `KIRE_CMP_MIXED_OFF`.)
            Expr::Bin(BinOp::Shl, x, _, w) | Expr::Neg(x, w) | Expr::Not(x, w)
                if !crate::switches::on("KIRE_CMP_MIXED_OFF") && crate::decompile::simplify::width(x) == *w =>
            {
                self.mixed_unsigned(x) || self.sign_of(x, &self.expr(x, 15)) == Some(false)
            }
            // (`c ? a * 3 : (uint64_t)n` is unsigned, all of it. Change
            // 997, `KIRE_ARMS_MIXED_OFF`.)
            Expr::Select(_, x, y) if !crate::switches::on("KIRE_ARMS_MIXED_OFF") => [x, y].iter().any(|v| {
                !matches!(***v, Expr::Const(..))
                    // (A byte is an `int` there.)
                    && !matches!(***v, Expr::Zext(_, 1 | 2, 4))
                    && (self.mixed_unsigned(v) || self.sign_of(v, &self.expr(v, 15)) == Some(false))
            }),
            _ => false,
        }
    }

    /// Arithmetic C does unsigned for a 64-bit constant in it that only
    /// fits unsigned (`-(0x8000000000000000 / n)`: compared with a signed
    /// value, C makes that unsigned too).
    pub(super) fn c_unsigned(&self, e: &Expr) -> bool {
        // (And 32-bit ones, written `0xcccccccd`, an `unsigned int`:
        // `(int32_t)(n >> 3) * 0xcccccccd <= 19998` in AArch64 Lua's
        // `luaD_pcall`. Change 1040, `KIRE_UNSIGNED_CONST32_OFF`.)
        let w32 = |x: &Expr| crate::decompile::simplify::width(x) == 4 && !crate::switches::on("KIRE_UNSIGNED_CONST32_OFF");
        match e {
            Expr::Const(v, 8) => *v >= 1 << 63,
            Expr::Const(v, 4) if w32(e) => (1 << 31..1 << 32).contains(v) && self.expr(e, 0).starts_with("0x"),
            Expr::Neg(x, 8) | Expr::Not(x, 8) => self.c_unsigned(x),
            Expr::Neg(x, 4) | Expr::Not(x, 4) if w32(x) => self.c_unsigned(x),
            Expr::Bin(
                BinOp::Add
                | BinOp::Sub
                | BinOp::Mul
                | BinOp::UDiv
                | BinOp::SDiv
                | BinOp::URem
                | BinOp::SRem
                | BinOp::And
                | BinOp::Or
                | BinOp::Xor,
                x,
                y,
                w @ (4 | 8),
            ) => (*w == 8 || w32(e)) && (self.c_unsigned(x) || self.c_unsigned(y)),
            _ => false,
        }
    }

    /// A variable declared unsigned as wide as `w` because its uses voted
    /// so (518).
    pub(super) fn declared_unsigned_var(&self, e: &Expr, w: u8) -> bool {
        match e {
            Expr::Loc(Loc::Web(r, n)) if !self.vector(*r) => {
                self.unsigned.contains(&(*r, *n)) && self.declared_width(*r, *n) == w
            }
            Expr::Loc(Loc::Reg(r)) if !self.vector(*r) => {
                self.unsigned.contains(&(*r, 0)) && self.declared_width(*r, 0) == w
            }
            _ => false,
        }
    }

    /// A variable or parameter whose own declaration makes it unsigned and
    /// `w` bytes wide (`uint32_t c`: `c >> 1`, `c <= 255`, not
    /// `(uint32_t)c`), printed by its name. Change 1049,
    /// `KIRE_UNSIGNED_NAME_CAST`.
    pub(super) fn plain_unsigned(&self, e: &Expr, w: u8, text: &str) -> bool {
        let v = match e {
            Expr::Trunc(x, t) if *t == w => x,
            e => e,
        };
        matches!(v, Expr::Param(..) | Expr::Loc(Loc::Reg(_) | Loc::Web(..)))
            && w >= 4
            && !crate::switches::on("KIRE_UNSIGNED_NAME_CAST")
            && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && self.unsigned_arith(v, w)
            // (Not an enum's: unsigned to the machine, whatever the
            // compiler chose in C, `error > 31` of curl's `CURLUcode`.)
            && self.c_type(v).is_none_or(|t| {
                let t = t.text.to_ascii_lowercase();
                ["uint", "unsigned", "u32", "u64", "ulong", "size_t"].iter().any(|n| t.contains(n))
            })
    }

    /// Arithmetic C does unsigned because a variable in it is declared
    /// unsigned as wide as the arithmetic (`uint32_t r1; r1 << 31`: an
    /// arithmetic shift of it then needs `(int32_t)(r1 << 31) >> 31`,
    /// zlib's `crc32_combine_op`). Change 526, `KIRE_UNSIGNED_EXPR_CAST_OFF`.
    pub(super) fn unsigned_arith(&self, e: &Expr, w: u8) -> bool {
        if crate::switches::on("KIRE_UNSIGNED_EXPR_CAST_OFF") || !matches!(w, 4 | 8) {
            return false;
        }
        // (A variable whose type says unsigned (`uint32_t eax_2`, from the
        // typing, not the uses' vote): as declared. `eax_2 << 7 >> 9` of
        // `sar` had shifted logically: xz's `sparc_code`. Change 859,
        // `KIRE_TYPED_UNSIGNED_VAR_OFF`.)
        let typed = |e: &Expr, r: u8, n: u16| {
            self.declared_width(r, n) == w
                && !crate::switches::on("KIRE_TYPED_UNSIGNED_VAR_OFF")
                && self
                    .c_type(e)
                    .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Uint && t.size == u32::from(w))
        };
        match e {
            Expr::Loc(Loc::Web(r, n)) if !self.vector(*r) => {
                (self.unsigned.contains(&(*r, *n)) && self.declared_width(*r, *n) == w) || typed(e, *r, *n)
            }
            Expr::Loc(Loc::Reg(r)) if !self.vector(*r) => {
                (self.unsigned.contains(&(*r, 0)) && self.declared_width(*r, 0) == w) || typed(e, *r, 0)
            }
            // (A member or parameter declared unsigned and as wide: shifted,
            // `db->mDbFlags << 27 >= 0`, always true in C, where the
            // machine tested bit 4: 32-bit ARM SQLite's `sqlite3LocateTable`
            // read the schema again. Change 721,
            // `KIRE_UNSIGNED_LOAD_CAST_OFF`.)
            Expr::Load(_, lw, _) | Expr::Param(_, lw)
                if *lw == w && !crate::switches::on("KIRE_UNSIGNED_LOAD_CAST_OFF") =>
            {
                self.c_type(e).is_some_and(|t| {
                    t.kind == crate::decompile::proto::TKind::Uint && t.size == u32::from(w)
                })
            }
            Expr::Neg(x, v) | Expr::Not(x, v) if *v == w => self.unsigned_arith(x, w),
            // (A wider register's variable read at its declared width:
            // the variable, `eax_2`. Change 859.)
            Expr::Trunc(x, v)
                if *v == w
                    && matches!(**x, Expr::Loc(Loc::Reg(_) | Loc::Web(..)))
                    && !crate::switches::on("KIRE_TYPED_UNSIGNED_VAR_OFF") =>
            {
                self.unsigned_arith(x, w)
            }
            Expr::Bin(BinOp::Shl | BinOp::Shr, x, _, v) if *v == w => self.unsigned_arith(x, w),
            Expr::Bin(
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor,
                x,
                y,
                v,
            ) if *v == w => self.unsigned_arith(x, w) || self.unsigned_arith(y, w),
            // (One of two: unsigned when either is, `(n >= 0 ? n : x + y +
            // 0xffff) >> 16` of `uint32_t`s. FreeType's
            // `FT_Vector_NormLen`. Change 1027, `KIRE_ARMS_MIXED_OFF`.)
            Expr::Select(_, x, y) if !crate::switches::on("KIRE_ARMS_MIXED_OFF") => {
                self.unsigned_arith(x, w) || self.unsigned_arith(y, w)
            }
            _ => false,
        }
    }

    /// A parameter read at `w` bytes, declared wider (not a float).
    pub(super) fn narrowed_param(&self, i: u32, w: u8) -> bool {
        self.param_decl(i)
            .is_some_and(|(_, t)| !t.is_float() && t.size > w as u32 && t.size <= 8)
    }

    /// `w` bytes of a pointer: the pointer, as C (at a precedence), and
    /// its type.
    pub(super) fn narrowed_pointer(&self, e: &Expr, w: u8, prec: u8) -> Option<(String, String)> {
        match e {
            Expr::Param(i, pw) if *pw == w && self.narrowed_param(*i, w) => self
                .param_decl(*i)
                .filter(|(_, t)| t.kind == crate::decompile::proto::TKind::Pointer)
                .map(|(n, t)| (n.clone(), t.text.clone())),
            Expr::Trunc(x, tw) if *tw == w && self.c_pointer(x) => Some((
                self.expr(x, prec),
                self.c_type(x).map(|t| t.text).unwrap_or_default(),
            )),
            _ => None,
        }
    }

    /// A value C has as unsigned (or, promoted, as never negative): one
    /// zero-extended, or of an unsigned type.
    fn unsigned_value(&self, e: &Expr) -> bool {
        match e {
            Expr::Zext(..) => true,
            Expr::Const(..) | Expr::FConst(..) => false,
            Expr::Loc(Loc::Web(r, n)) if !self.vector(*r) => self.unsigned.contains(&(*r, *n)),
            Expr::Loc(Loc::Reg(r)) if !self.vector(*r) => self.unsigned.contains(&(*r, 0)),
            _ => crate::decompile::typing::expr_type(self, e)
                .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Uint),
        }
    }

    /// A register variable's name (at the width it is declared with), read
    /// at a width: cast when narrower.
    pub(super) fn sized(&self, r: u8, n: u16, w: u8) -> String {
        if self.vector(r) {
            if let Some(name) = self.named.borrow().get(&(r, n)) {
                return name.clone();
            }
            return web_name(&(self.reg_name)(r, self.vector_width(r, n)), n);
        }
        let dw = self.declared_width(r, n);
        let name = self.var_name(r, n, dw);
        if w < dw {
            self.cast_str(&int_type(w, true), &name, 16).0
        } else if w > dw && !self.unsigned.contains(&(r, n)) {
            // Written narrower: the rest is zero.
            self.cast_str(&int_type(dw, false), &name, 16).0
        } else {
            name
        }
    }

    /// A register variable's name: from its use, or the register's at the
    /// width it is declared with (`eax_3`).
    fn var_name(&self, r: u8, n: u16, dw: u8) -> String {
        if let Some(name) = self.named.borrow().get(&(r, n)) {
            return name.clone();
        }
        web_name(&(self.reg_name)(r, dw), n)
    }

    /// A register variable as assigned to: its name, and the width it is
    /// declared with.
    pub(super) fn lvalue(&self, l: &Loc) -> (String, u8) {
        let (r, n) = match l {
            Loc::Reg(r) => (*r, 0),
            Loc::Web(r, n) => (*r, *n),
            l => return (self.loc(l, self.f.full), self.f.full),
        };
        let given = match l {
            Loc::Reg(_) => self.var_info(crate::decompile::typing::Var::Reg(r)),
            _ => self.var_info(crate::decompile::typing::Var::Web(r, n)),
        }
        .and_then(|v| v.name.clone());
        if let Some(name) = given {
            return (name, self.f.full);
        }
        if let (Loc::Reg(_), Some((i, _))) = (l, self.param_regs.get(&r)) {
            return (self.param_name(*i), self.f.full);
        }
        let dw = self.declared_width(r, n);
        if let Some(name) = self.named.borrow().get(&(r, n)) {
            return (name.clone(), dw);
        }
        if self.vector(r) {
            return (
                web_name(&(self.reg_name)(r, self.vector_width(r, n)), n),
                dw,
            );
        }
        (web_name(&(self.reg_name)(r, dw), n), dw)
    }

    /// One of the values a register holds, as a variable of its own: its
    /// name, or the register's with the number (`rax_2`, `eax_2`).
    pub(super) fn web(&self, r: u8, n: u16, w: u8) -> String {
        if let Some(name) = self
            .var_info(crate::decompile::typing::Var::Web(r, n))
            .and_then(|v| v.name.clone())
        {
            if w >= self.f.full {
                return name;
            }
            return self.cast_str(&int_type(w, true), &name, 16).0;
        }
        self.sized(r, n, w)
    }

    /// A register or one of its values (`Loc::Web`), at a width.
    pub(super) fn reg_loc(&self, l: &Loc, w: u8) -> String {
        match l {
            Loc::Web(r, n) => self.web(*r, *n, w),
            Loc::Reg(r) => self.reg(*r, w),
            l => self.loc(l, w),
        }
    }

    pub(super) fn env_ref(&self) -> &crate::decompile::ctypes::TypeEnv {
        &self.env
    }

    /// Whether a register variable is declared signed (its declaration:
    /// a type given, or the width with the signedness the code uses).
    /// The width of a floating-point value as declared (a parameter
    /// declared `double`, a variable of a floating-point register that
    /// isn't a whole vector), else None.
    /// The size the typing gives a register variable's floating point
    /// type, if it gives one (change 617).
    pub(super) fn typed_float_size(&self, e: &Expr) -> Option<u32> {
        let v = match e {
            Expr::Loc(Loc::Reg(r)) => crate::decompile::typing::Var::Reg(*r),
            Expr::Loc(Loc::Web(r, n)) => crate::decompile::typing::Var::Web(*r, *n),
            _ => return None,
        };
        self.var_info(v)
            .and_then(|i| i.ty.as_ref())
            .filter(|t| t.kind == crate::decompile::proto::TKind::Float)
            .map(|t| t.size)
    }

    pub(super) fn declared_float(&self, e: &Expr) -> Option<u8> {
        match e {
            Expr::Param(i, _) if self.param_is_float(*i) => {
                Some(self.param_decl(*i).map(|(_, t)| t.size as u8).filter(|s| matches!(s, 4 | 8)).unwrap_or(8))
            }
            // (On x86 a vector register's variable is a whole `__m128`.)
            // (`ctx.x86` can't say: it is set for other code too.)
            Expr::Loc(Loc::Reg(r) | Loc::Web(r, _))
                if !(crate::decompile::simplify::VEC_BASE.with(|v| v.get()) == 16 && self.vector(*r)) =>
            {
                let n = if let Expr::Loc(Loc::Web(_, n)) = e { *n } else { 0 };
                let v = if n == 0 {
                    crate::decompile::typing::Var::Reg(*r)
                } else {
                    crate::decompile::typing::Var::Web(*r, n)
                };
                // (A parameter's register: as the parameter is declared.)
                if let Some(i) = self.f.params.iter().position(|(l, _)| *l == Loc::Reg(*r))
                    && n == 0
                {
                    return self.declared_float(&Expr::Param(i as u32, 0));
                }
                let ty = self.var_info(v).and_then(|i| i.ty.as_ref());
                let four = ty.is_some_and(|t| t.kind == crate::decompile::proto::TKind::Float && t.size == 4);
                // (A floating-point register's variable is declared
                // `double`, whatever else is known of it.)
                if crate::decompile::simplify::is_vec(*r) {
                    return Some(if four { 4 } else { 8 });
                }
                // (ARM's s0-s31 and MIPS's $f0-$f31 as singles, numbered
                // just above the doubles: 4 bytes. Not on x86, whose
                // registers there are others.)
                let vb = crate::decompile::simplify::VEC_BASE.with(|v| v.get());
                if vb != 16 && *r >= vb.saturating_add(32) && *r < vb.saturating_add(64) {
                    return Some(4);
                }
                match ty {
                    Some(t) if t.kind == crate::decompile::proto::TKind::Float => Some(if four { 4 } else { 8 }),
                    _ => None,
                }
            }
            // (A call returning floating point: MIPS libm's `mfc1 v1,
            // $f6` after `sqrt.s $f6`, then `and v0, v0, v1`: `sqrtf(x) &
            // -4096` didn't compile. Change 621,
            // `KIRE_FLOAT_CALL_BITS_OFF`.)
            // (And the other floating-point values: arithmetic, a
            // conversion, a stack variable declared so: MIPS libm's
            // `-0.63 / x & 0x7fffffff`, `(float)d0 & 0x7fffffff`, `var_44
            // & 0x7fffffff`.)
            // (A stack variable: as `slot_decl` declares it.)
            Expr::Loc(Loc::Stack(o, w)) if matches!(w, 4 | 8) && !crate::switches::on("KIRE_FLOAT_CALL_BITS_OFF") => {
                match self.slot_type(*o) {
                    Some(t) => (t.kind == crate::decompile::proto::TKind::Float && t.size == *w as u32).then_some(*w),
                    None => self.f.float_slots.contains(o).then_some(*w),
                }
            }
            Expr::Call(..) if !crate::switches::on("KIRE_FLOAT_CALL_BITS_OFF") => self
                .c_type(e)
                .filter(|t| t.kind == crate::decompile::proto::TKind::Float && matches!(t.size, 4 | 8))
                .map(|t| t.size as u8),
            Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, _, _, w)
            | Expr::IntToFloat(_, _, w)
            | Expr::FloatToFloat(_, _, w)
                if matches!(w, 4 | 8) && !crate::switches::on("KIRE_FLOAT_CALL_BITS_OFF") =>
            {
                Some(*w)
            }
            _ => None,
        }
    }

    pub(super) fn declared_signed(&self, e: &Expr) -> Option<bool> {
        let e = match e {
            Expr::Trunc(x, _) => x,
            e => e,
        };
        // (A parameter: as its declaration says, `int32_t a1` when
        // nothing does.)
        if let Expr::Param(i, _) = e
            && !crate::switches::on("KIRE_PARAM_SIGN_OFF")
        {
            return match self.param_decl(*i) {
                Some((_, t)) => match t.kind {
                    crate::decompile::proto::TKind::Int => Some(true),
                    crate::decompile::proto::TKind::Uint => Some(false),
                    _ => None,
                },
                None if self.param_is_float(*i) => None,
                None => Some(true),
            };
        }
        let (r, n) = match e {
            Expr::Loc(Loc::Reg(r)) => (*r, 0),
            Expr::Loc(Loc::Web(r, n)) => (*r, *n),
            _ => return None,
        };
        if self.vector(r) {
            return None;
        }
        let v = if n == 0 {
            crate::decompile::typing::Var::Reg(r)
        } else {
            crate::decompile::typing::Var::Web(r, n)
        };
        if let Some(ty) = self.var_info(v).and_then(|i| i.ty.as_ref()) {
            return match ty.kind {
                crate::decompile::proto::TKind::Int => Some(true),
                crate::decompile::proto::TKind::Uint => Some(false),
                _ => None,
            };
        }
        Some(!self.unsigned.contains(&(r, n)))
    }

    pub(super) fn var_info(
        &self,
        v: crate::decompile::typing::Var,
    ) -> Option<&crate::decompile::typing::VarInfo> {
        self.f.vars.get(&v)
    }

    pub(super) fn slot_name(&self, o: i64) -> String {
        // Another value the slot holds: named after it.
        if let Some(&(slot, k)) = self.f.slot_webs.get(&o) {
            if k == 0 {
                return self.slot_name(slot);
            }
            // (One inside a wider one, which has no name of its own.)
            let n = self.slot_name(slot);
            let n = if n.starts_with('(') { format!("var_{:x}", -slot) } else { n };
            return format!("{n}_{}", k + 1);
        }
        if let Some(i) = self.param_slots.get(&o) {
            return self.param_name(*i);
        }
        // (A `va_list` the code had no place for, change 1052.)
        if o == crate::decompile::varargs::VA_LIST {
            if let Some(n) = self.var_info(crate::decompile::typing::Var::Stack(o)).and_then(|v| v.name.clone()) {
                return n;
            }
            let used = self
                .f
                .vars
                .iter()
                .any(|(v, i)| i.name.as_deref() == Some("ap") && *v != crate::decompile::typing::Var::Stack(o))
                || self.f.param_decls.iter().flatten().any(|p| p.0 == "ap");
            return if used { "ap_2" } else { "ap" }.into();
        }
        // A 64-bit number a call returned in two registers.
        if o >= crate::decompile::passes::PAIR_LOCALS {
            return format!("n64_{}", (o - crate::decompile::passes::PAIR_LOCALS) / 0x10);
        }
        // A struct returned in registers: the function's, or a call's.
        if o >= crate::decompile::passes::STRUCT_LOCALS {
            let k = (o - crate::decompile::passes::STRUCT_LOCALS) / 0x40;
            return if k == 0 {
                // (Not a name debug information gives a local: MSVC ARM64's
                // `write_text_ansi_nolock` has its own `result`, read since
                // change 957, and C two of one name, C2086.)
                if self.f.vars.iter().any(|(v, i)| {
                    matches!(v, crate::decompile::typing::Var::Stack(x) if *x < crate::decompile::passes::STRUCT_LOCALS)
                        && i.name.as_deref() == Some("result")
                }) && !crate::switches::on("KIRE_PDB_ARM64_LOCALS_OFF")
                    // (Nor a parameter's. Change 1042.)
                    || self.f.param_decls.iter().flatten().any(|p| p.0 == "result")
                        && !crate::switches::on("KIRE_HIDDEN_RESULT_NAME_KEPT")
                {
                    "result_2".into()
                } else {
                    "result".into()
                }
            } else {
                // (`st1` until change 1050: a register of the x87 unit too,
                // two variables of one name in 6 of Dear ImGui's functions.)
                format!("ret{k}")
            };
        }
        if let Some(n) = self.slot_renames.get(&o) {
            return n.clone();
        }
        if let Some(n) = self
            .var_info(crate::decompile::typing::Var::Stack(o))
            .and_then(|v| v.name.clone())
        {
            // (Debug information's local of a type's name, C++'s
            // `FrameInfo FrameInfo;` in MSVC's C runtime's
            // `__FrameHandler3::CxxCallCatchBlock`: in C the variable hides
            // the type from the declarations after it (`FrameInfo*
            // frameInfo;`). In C that compiles, `FrameInfo_2`. Change 925,
            // `KIRE_TYPE_NAMED_LOCAL_KEPT`.)
            if self.ctx.compilable.get()
                && (self.env.typedefs.contains_key(&n) || self.env.records.contains_key(&n))
                && !crate::switches::on("KIRE_TYPE_NAMED_LOCAL_KEPT")
            {
                // (Not the name another has: two scopes' `addr`, a type's
                // name too, were both `addr_2` in BusyBox's `do_iproute`.
                // Change 977.)
                let mut k = 2;
                while self.slot_renames.values().any(|m| *m == format!("{n}_{k}"))
                    || self.f.vars.values().any(|i| i.name.as_deref() == Some(format!("{n}_{k}").as_str()))
                {
                    k += 1;
                }
                return format!("{n}_{k}");
            }
            return n;
        }
        if let Some(n) = self.slot_named.borrow().get(&o) {
            return n.clone();
        }
        // (Inside a scalar variable declared before it, which the
        // declarations leave it to: MSVC reusing a PDB local's bytes,
        // `var_74` in ARM64 SDL3's `SDL_DefaultAudioDeviceChanged` inside
        // `SDL_AudioDevice* device` at -0x78, which C that compiles had
        // declared `extern int64_t var_74;`. Its bytes there. Change 662,
        // `KIRE_NAMED_PART_DECL_OFF`.)
        if o < 0
            && !crate::switches::on("KIRE_NAMED_PART_DECL_OFF")
            && !self.f.slot_webs.contains_key(&o)
            && !self.param_slots.contains_key(&o)
            && let Some((start, t)) = crate::decompile::typing::Types::stack_var(self, o)
            && start != o
            && t.kind != crate::decompile::proto::TKind::Aggregate
            // (All of it inside: not past the variable's end.)
            && o + i64::from(self.main_width(o)) <= start + i64::from(t.size)
        {
            let w = self.main_width(o);
            let ty = if self.f.float_slots.contains(&o) {
                self.float_type(w).to_string()
            } else {
                int_type(w, true)
            };
            return format!("(*({ty}*)((char*)&{} + {}))", self.slot_name(start), o - start);
        }
        // Inside a wider slot declared before it (`var_74` in the 16
        // bytes of `var_78`, a struct moved with vector stores): its bytes
        // there, so the wider one's copy sees what is written.
        if let Some((start, ty)) = self.inside_slot(o) {
            let name = self.slot_name(start);
            return format!("(*({ty}*)((char*)&{name} + {}))", o - start);
        }
        // Inside a wider parameter (the high half of a `double` passed on
        // the stack, `int32_t arg_8; // [sp+0x8]` read as `arg_4`'s sign
        // in MSVC x86's `_fpclass(double)`): its bytes there, not a local
        // of its own the C never sets. Change 837,
        // `KIRE_PARAM_PART_OFF`.
        if let Some(start) = self.inside_param(o) {
            let w = self.main_width(o);
            let ty = if self.f.float_slots.contains(&o) {
                self.float_type(w).to_string()
            } else {
                int_type(w, true)
            };
            return format!("(*({ty}*)((char*)&{} + {}))", self.slot_name(start), o - start);
        }
        // An object given its own offset (sharing another's bytes): named
        // after where it is.
        if let Some(&at) = self.f.shared_objects.get(&o) {
            return format!("var_{:x}", -at);
        }
        if o < 0 {
            format!("var_{:x}", -o)
        } else {
            format!("arg_{o:x}")
        }
    }

    /// Slots inside a wider one (`inside_slot`), where the bytes go from
    /// one to the other: the wider slot as a union of its whole and its
    /// parts (`union { __m128 v; struct { int64_t f0; int32_t f8; }; }`),
    /// so `t.f8` reads what the vector store or the callee wrote, in a
    /// type, rather than bytes by offset. (Only parts laid out as C
    /// would lay out such a struct: each at a multiple of its size, none
    /// over another.)
    pub(super) fn overlay_slots(&mut self) {
        use crate::decompile::proto::{CType, TKind};
        use crate::decompile::typing::Types;
        let mut parts: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        for &o in self.slot_widths.keys() {
            // (Not in a variable debug information types: its bytes by
            // offset, `typed_around`.)
            if self.typed_around(o).is_some() {
                continue;
            }
            if let Some((start, _)) = self.inside_slot(o) {
                parts.entry(start).or_default().push(o);
            }
        }
        // And sixteen bytes moved at once with the first eight (or fewer)
        // used on their own: `var_28.f0 = a2`, not `*(int64_t*)&var_28`.
        let lone: Vec<i64> = self
            .slot_widths
            .iter()
            .filter(|(o, ws)| {
                **o < 0
                    && ws.contains(&16)
                    && ws.iter().any(|w| *w < 16)
                    && !self.f.slot_webs.contains_key(o)
                    && !self.param_slots.contains_key(o)
                    && self.stack_var(**o).is_none()
                    && self.inside_slot(**o).is_none()
                    && self
                        .var_info(crate::decompile::typing::Var::Stack(**o))
                        .is_none_or(|v| v.ty.is_none() && v.name.is_none())
            })
            .map(|(o, _)| *o)
            .collect();
        for o in lone {
            parts.entry(o).or_default();
        }
        let f16 = self.float_type(16);
        let scalar = |w: u8, fl: bool| CType {
            text: if fl {
                if w == 16 { f16.to_string() } else { float_type(w).to_string() }
            } else {
                int_type(w, true)
            },
            size: w as u32,
            kind: if fl { TKind::Float } else { TKind::Int },
            pointee: None,
        };
        for (start, inner) in parts {
            let whole = self.main_width(start);
            if whole != 8 && whole != 16 {
                continue;
            }
            // The fields: what the start is read as besides the whole,
            // then the parts.
            let mut fields: Vec<(i64, u8, bool)> = Vec::new();
            if let Some(&w) = self.slot_widths[&start]
                .iter()
                .filter(|w| **w < whole)
                .max()
            {
                fields.push((0, w, self.slot_is_float(start, w)));
            }
            for o in inner {
                let w = self.main_width(o);
                fields.push((o - start, w, self.slot_is_float(o, w)));
            }
            let mut at = 0i64;
            let mut ok = true;
            let mut text = String::new();
            let mut fs = Vec::new();
            for &(off, w, fl) in &fields {
                if off < at || off % w as i64 != 0 || off + w as i64 > whole as i64 {
                    ok = false;
                    break;
                }
                if off > at {
                    text += &format!(" uint8_t _{at:x}[{}];", off - at);
                }
                let t = scalar(w, fl);
                text += &format!(" {} f{off:x};", t.text);
                fs.push(crate::decompile::ctypes::Field {
                    name: format!("f{off:x}"),
                    offset: off as u32,
                    ty: t,
                    bits: None,
                });
                at = off + w as i64;
            }
            if !ok || fs.is_empty() {
                continue;
            }
            let v = if whole == 16 {
                CType {
                    // (Change 1108.)
                    text: if self.f.quad_slots.contains(&start) { "long double" } else { "__m128" }.into(),
                    size: 16,
                    kind: TKind::Float,
                    pointee: None,
                }
            } else {
                scalar(whole, self.f.float_slots.contains(&start))
            };
            let text = format!("union {{ {} v; struct {{{text} }}; }}", v.text);
            fs.insert(
                0,
                crate::decompile::ctypes::Field {
                    name: "v".into(),
                    offset: 0,
                    ty: v,
                    bits: None,
                },
            );
            self.overlay(
                text.clone(),
                crate::decompile::ctypes::Record {
                    name: text.clone(),
                    size: whole as u32,
                    align: whole.min(8) as u32,
                    union: true,
                    fields: fs,
                    incomplete: false,
                },
            );
            self.stack_vars.insert(
                start,
                CType {
                    text,
                    size: whole as u32,
                    kind: TKind::Aggregate,
                    pointee: None,
                },
            );
        }
    }

    /// A store of `w` bytes to struct variable bytes at `o` that no one
    /// member is, of a value put together by shifts and `|` (`n << 32 |
    /// 4`): one assignment per member, when each part is a member's
    /// bytes and the constant's other bytes are members' or zero.
    pub(super) fn split_packed(&self, o: i64, w: u8, e: &Expr) -> Option<Vec<String>> {
        use crate::decompile::typing::Types;
        if w > 8 || !matches!(e, Expr::Bin(BinOp::Or, ..) | Expr::Bin(BinOp::Shl, ..)) {
            return None;
        }
        let (start, t) = self
            .stack_var(o)
            .filter(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)?;
        if crate::decompile::typing::stack_access(self, o, w, false)
            .is_some_and(|p| !p.segs.is_empty() && p.ty.size == w as u32)
        {
            return None;
        }
        let mut terms = Vec::new();
        let mut stack = vec![e];
        while let Some(x) = stack.pop() {
            match x {
                Expr::Bin(BinOp::Or, a, b, _) => {
                    stack.push(b);
                    stack.push(a);
                }
                x => terms.push(x),
            }
        }
        let mut konst = 0u64;
        let mut covered = 0u64;
        let mut lines = Vec::new();
        for x in terms {
            let (v, b) = match x {
                Expr::Const(c, _) => {
                    konst |= c;
                    continue;
                }
                Expr::Bin(BinOp::Shl, v, k, _) => match **k {
                    Expr::Const(k, _) if k % 8 == 0 && k < 64 => (&**v, (k / 8) as u8),
                    _ => return None,
                },
                v => (v, 0),
            };
            let (v, vw) = match v {
                Expr::Zext(y, f, _) => (&**y, *f),
                Expr::Bin(BinOp::And, y, m, _) => match **m {
                    Expr::Const(0xff, _) => (&**y, 1),
                    Expr::Const(0xffff, _) => (&**y, 2),
                    Expr::Const(0xffff_ffff, _) => (&**y, 4),
                    _ => (v, 8),
                },
                v => (v, 8),
            };
            let n = vw.min(w.checked_sub(b)?);
            let mask = (if n >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * n)) - 1
            }) << (8 * b);
            if covered & mask != 0 {
                return None;
            }
            covered |= mask;
            if let Some(p) = crate::decompile::typing::stack_access(self, o + b as i64, n, false)
                .filter(|p| !p.segs.is_empty() && p.ty.size == n as u32)
            {
                lines.push(format!("{} = {};", self.place(&p), self.expr(v, 0)));
                continue;
            }
            // Bytes of another struct variable (`(uint32_t)*(int64_t*)&a`):
            // member by member (`result.kind = a.kind; ...`).
            let src = match v {
                Expr::Trunc(x, tw) if *tw == n => match **x {
                    Expr::Loc(Loc::Stack(s, _)) => s,
                    _ => return None,
                },
                Expr::Loc(Loc::Stack(s, sw)) if *sw >= n => *s,
                _ => return None,
            };
            self.stack_var(src)
                .filter(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)?;
            let rec = self.env.record_of(&t)?.clone();
            let rel = (o - start) as u32 + b as u32;
            let mut got = 0u32;
            for fl in &rec.fields {
                if fl.bits.is_some() || fl.offset < rel || fl.offset + fl.ty.size > rel + n as u32 {
                    continue;
                }
                let k = (fl.offset - rel) as i64;
                let sz = fl.ty.size as u8;
                let fl_ = fl.ty.is_float();
                let d = crate::decompile::typing::stack_access(self, o + b as i64 + k, sz, fl_)
                    .filter(|p| !p.segs.is_empty() && p.ty.size == sz as u32)?;
                let sp = crate::decompile::typing::stack_access(self, src + k, sz, fl_)
                    .filter(|p| !p.segs.is_empty() && p.ty.size == sz as u32)?;
                lines.push(format!("{} = {};", self.path(&d), self.path(&sp)));
                got += sz as u32;
            }
            if got != n as u32 {
                return None;
            }
        }
        if konst & covered != 0 {
            return None;
        }
        // The constant's bytes: the members there.
        let rec = self.env.record_of(&t)?.clone();
        let rel = (o - start) as u32;
        let mut left = !covered
            & if w >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * w)) - 1
            };
        for fl in &rec.fields {
            if fl.bits.is_some() || fl.offset < rel || fl.offset + fl.ty.size > rel + w as u32 {
                continue;
            }
            let b = fl.offset - rel;
            let n = fl.ty.size;
            if n == 0 || n > 8 || fl.ty.kind == crate::decompile::proto::TKind::Aggregate {
                continue;
            }
            let mask = (if n >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * n)) - 1
            }) << (8 * b);
            if left & mask != mask {
                continue;
            }
            left &= !mask;
            let v = (konst & mask) >> (8 * b);
            let p = crate::decompile::typing::stack_access(
                self,
                o + b as i64,
                n as u8,
                fl.ty.is_float(),
            )
            .filter(|p| !p.segs.is_empty())?;
            lines.push(format!("{} = {};", self.place(&p), constant(v, n as u8)));
        }
        // (Bytes no member covers: zero, padding.)
        if konst & left != 0 || lines.is_empty() {
            return None;
        }
        Some(lines)
    }

    /// `w` bytes of eight read from a struct variable on the stack, by
    /// truncating and shifting (`(int32_t)(*(int64_t*)&v >> 32)`): the
    /// member there, when one is exactly those bytes (`v.size`).
    pub(super) fn unsigned_part(&self, a: &Expr, w: u8) -> Option<String> {
        use crate::decompile::typing::Types;
        let a = match a {
            Expr::Trunc(x, _) => &**x,
            a => a,
        };
        let (o, k) = match a {
            Expr::Loc(Loc::Stack(o, _)) => (*o, 0),
            Expr::Bin(BinOp::Shr | BinOp::Sar, x, c, _) => match (&**x, &**c) {
                (Expr::Loc(Loc::Stack(o, _)), Expr::Const(k, _)) if k % 8 == 0 => {
                    (*o, *k as i64 / 8)
                }
                _ => return None,
            },
            _ => return None,
        };
        self.stack_var(o)
            .filter(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)?;
        let p = crate::decompile::typing::stack_access(self, o + k, w, false)?;
        (!p.segs.is_empty()
            && p.ty.size == w as u32
            && p.ty.kind == crate::decompile::proto::TKind::Uint)
            .then(|| self.path(&p))
    }

    pub(super) fn part_of_slot(&self, a: &Expr, w: u8) -> Option<String> {
        use crate::decompile::typing::Types;
        let (l, k) = match a {
            Expr::Loc(l) => (l, 0),
            Expr::Bin(BinOp::Shr | BinOp::Sar, x, c, _) => match (&**x, &**c) {
                (Expr::Loc(l), Expr::Const(k, _)) if k % 8 == 0 => (l, *k as i64 / 8),
                _ => return None,
            },
            _ => return None,
        };
        let Loc::Stack(o, sw) = *l else { return None };
        if k + w as i64 > sw as i64 {
            return None;
        }
        self.stack_var(o)
            .filter(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)?;
        let p = crate::decompile::typing::stack_access(self, o + k, w, false)?;
        (!p.segs.is_empty() && p.ty.size == w as u32).then(|| self.path(&p))
    }

    /// A slot inside a wider one (by the widths it is used with), with
    /// no type of its own: the wider slot and the type of its bytes.
    /// The stack parameter whose bytes slot `o` (no parameter's own
    /// start, no value of its own) is inside, all of it: its start.
    pub(super) fn inside_param(&self, o: i64) -> Option<i64> {
        if o <= 0
            || crate::switches::on("KIRE_PARAM_PART_OFF")
            || self.param_slots.contains_key(&o)
            || self.slot_params.borrow().contains(&o)
            || self.f.slot_webs.contains_key(&o)
            // (Only a slot the code reads and never writes, nor takes the
            // address of: else a variable of its own MSVC keeps in a
            // parameter's dead bytes, Lua x86's `l_str2int` and its `char`
            // at `[esp+7]`, clearer so.)
            || self.f.escaped.contains(&o)
            || self.written_slots().contains(&o)
            // (Nor one holding other values in turn, `arg_8_2`.)
            || self.f.slot_webs.values().any(|(s, _)| *s == o)
        {
            return None;
        }
        // (A parameter of the prototype, as wide as it is passed, declared
        // or read whole; or a slot the declaration makes one, `fill` in
        // the header: as wide as it is declared.)
        let mut best: Option<(i64, i64)> = None;
        for (&s, &i) in &self.param_slots {
            if s > 0 && s < o && let Some((_, w)) = self.f.params.get(i as usize) {
                let pw = i64::from(*w)
                    .max(self.param_decl(i).map_or(0, |(_, t)| i64::from(t.size)))
                    .max(i64::from(self.main_width(s)));
                if best.is_none_or(|b| s > b.0) {
                    best = Some((s, pw));
                }
            }
        }
        for &s in self.slot_params.borrow().iter() {
            if s > 0 && s < o && best.is_none_or(|b| s > b.0) {
                best = Some((s, i64::from(self.main_width(s))));
            }
        }
        let (start, pw) = best?;
        (o + i64::from(self.main_width(o)) <= start + pw).then_some(start)
    }

    /// The stack slots the code writes (assigns or stores to).
    fn written_slots(&self) -> &HashSet<i64> {
        self.written.get_or_init(|| {
            let mut w = HashSet::default();
            for b in &self.f.blocks {
                for st in &b.stmts {
                    match &st.kind {
                        StmtKind::Assign(Loc::Stack(o, _), _) => {
                            w.insert(*o);
                        }
                        StmtKind::Store(Expr::StackAddr(o), _, _) => {
                            w.insert(*o);
                        }
                        _ => {}
                    }
                }
            }
            w
        })
    }

    pub(super) fn inside_slot(&self, o: i64) -> Option<(i64, String)> {
        use crate::decompile::typing::Types;
        // (Above the return address too, where Windows' x64 functions keep
        // values of their own: MSVC's `_set_exp` writes a `double` there,
        // then its top two bytes, and returned the first unchanged. Change
        // 1047, `KIRE_HOME_SLOT_PARTS_OFF`.)
        if o >= 0 && (self.f.full != 8 || !self.ctx.pe || crate::switches::on("KIRE_HOME_SLOT_PARTS_OFF"))
            || self.stack_var(o).is_some()
            || self.f.slot_webs.contains_key(&o)
            || self.param_slots.contains_key(&o)
        {
            return None;
        }
        if let Some(start) = self.typed_around(o) {
            return Some((start, int_type(self.main_width(o), true)));
        }
        if self
            .var_info(crate::decompile::typing::Var::Stack(o))
            .is_some_and(|v| v.ty.is_some() || v.name.is_some())
        {
            return None;
        }
        let (&start, _) = self
            .slot_widths
            .range(..o)
            .rev()
            .find(|(s, _)| **s + self.main_width(**s) as i64 > o)?;
        // (Only where the bytes go from one to the other: the wider slot
        // read whole (a struct copied with wide moves) or the part read
        // after the whole was written. Not `push rax` keeping the stack
        // aligned with an `int` in its upper half, `setsockopt_1`'s `one`,
        // whose address is passed.)
        let read_part = self.read_slots.iter().any(|(x, _)| *x == o);
        if !(self.read_slots.contains(&(start, self.main_width(start))) || read_part)
            || self.stack_var(start).is_some()
            || self.param_slots.contains_key(&start)
            || o >= 0 && start < 0
            || self.inside_slot(start).is_some()
            || start + (self.main_width(start) as i64) < o + self.main_width(o) as i64
        {
            return None;
        }
        let w = self.main_width(o);
        let ty = if self.f.float_slots.contains(&o) {
            self.float_type(w).to_string()
        } else {
            int_type(w, true)
        };
        Some((start, ty))
    }

    /// A slot in the bytes of a scalar variable that debug information
    /// types wider, after its start (Lua's `lua_Integer i2` on 32-bit ARM,
    /// its high half read and written as a 4-byte slot of its own): where
    /// that variable starts. Change 613, `KIRE_TYPED_SLOT_PARTS_OFF`. A
    /// `double` too (SQLite's `volatile double s` in
    /// `kahanBabuskaNeumaierStep`, copied through two core registers, its
    /// high word was `var_c`, so `s` lost it): change 710,
    /// `KIRE_TYPED_FLOAT_PARTS_OFF`.
    pub(super) fn typed_around(&self, o: i64) -> Option<i64> {
        if crate::switches::on("KIRE_TYPED_SLOT_PARTS_OFF") {
            return None;
        }
        self.f
            .vars
            .iter()
            .filter_map(|(v, i)| match (v, &i.ty) {
                (crate::decompile::typing::Var::Stack(s), Some(t))
                    if *s < o
                        && o < s + t.size as i64
                        && (matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
                            || (t.kind == crate::decompile::proto::TKind::Float
                                && !crate::switches::on("KIRE_TYPED_FLOAT_PARTS_OFF"))) =>
                {
                    Some(*s)
                }
                _ => None,
            })
            .max()
    }

    /// Fewer bytes of a scalar variable debug information types wider,
    /// from its start: those bytes, not the variable (`i2 = r2` writes
    /// all 8 bytes). Change 613.
    fn typed_low_part(&self, o: i64, sw: u8) -> Option<String> {
        if crate::switches::on("KIRE_TYPED_SLOT_PARTS_OFF") || self.f.float_slots.contains(&o) {
            return None;
        }
        let t = self.var_info(crate::decompile::typing::Var::Stack(o))?.ty.as_ref()?;
        if !matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
            || t.size <= u32::from(sw)
            || !self.slot_widths.keys().any(|k| self.typed_around(*k) == Some(o))
        {
            return None;
        }
        Some(format!("*({}*)&{}", int_type(sw, true), self.slot_name(o)))
    }

    /// C that compiles: stack slots the debug information (or people)
    /// declare as a scalar narrower than 16 bytes that the code also moves
    /// 16 bytes through, a vector spilled where MSVC keeps a pointer at
    /// other times (`unsigned char* y_ptr1` given `xmm14` in x64 SDL3's
    /// `yuv420_rgb24_sseu`, which C refuses): each gets a companion `__m128
    /// y_ptr1_v`, which the 16-byte moves go through. Change 666,
    /// `KIRE_VECTOR_COMPANIONS_OFF`.
    pub(super) fn vector_companions(&self) -> &std::collections::BTreeSet<i64> {
        self.vec_comp.get_or_init(|| {
            let mut out = std::collections::BTreeSet::new();
            if !self.ctx.compilable.get() || crate::switches::on("KIRE_VECTOR_COMPANIONS_OFF") {
                return out;
            }
            // (A scalar variable starting at the slot, of the type given:
            // not a struct's member, whose bytes a 16-byte move reads as
            // they are, `*(__m128*)&info.pName`.)
            let narrow = |o: i64| {
                use crate::decompile::typing::Types;
                !self.param_slots.contains_key(&o)
                    && self
                        .stack_var(o)
                        .is_some_and(|(start, t)| {
                            start == o
                                && t.size > 0
                                && t.size < 16
                                && t.kind != crate::decompile::proto::TKind::Aggregate
                        })
                    && self
                        .var_info(crate::decompile::typing::Var::Stack(o))
                        .is_some_and(|v| v.ty.as_ref().is_some_and(|t| t.size < 16))
            };
            let mut seen: Vec<i64> = Vec::new();
            for b in &self.f.blocks {
                for st in &b.stmts {
                    for l in st.defs().into_iter().chain(st.uses()) {
                        if let Loc::Stack(o, 16) = l {
                            seen.push(o);
                        }
                    }
                    if let StmtKind::Store(Expr::StackAddr(o), _, 16) = &st.kind {
                        seen.push(*o);
                    }
                    for e in st.exprs() {
                        e.walk(&mut |x| {
                            if let Expr::Load(a, 16, _) = x
                                && let Expr::StackAddr(o) = **a
                            {
                                seen.push(o);
                            }
                        });
                    }
                }
            }
            for o in seen {
                if narrow(o) {
                    out.insert(o);
                }
            }
            out
        })
    }

    pub(super) fn loc(&self, l: &Loc, w: u8) -> String {
        match l {
            Loc::Reg(r) => self.reg(*r, w),
            Loc::Web(r, n) => self.web(*r, *n, w),
            Loc::Flags => self.flags_name().into(),
            Loc::Stack(o, 16) if self.vector_companions().contains(o) => format!("{}_v", self.slot_name(*o)),
            Loc::Stack(o, sw) => {
                if let Some(t) = self.in_stack_var(*o, *sw, self.slot_is_float(*o, *sw)) {
                    return t;
                }
                if let Some(t) = self.typed_low_part(*o, *sw) {
                    return t;
                }
                let name = self.slot_name(*o);
                let widths = self.slot_widths.get(o).map(|v| v.len()).unwrap_or(1);
                if widths > 1 && *sw != self.main_width(*o) {
                    format!("*({}*)&{name}", int_type(*sw, true))
                } else {
                    name
                }
            }
            // (32-bit ARM: a jump table's index kept before the load
            // that overwrites it, `arm32::TABLE_INDEX`.)
            Loc::Temp(0xa322) => "case_index".to_string(),
            Loc::Temp(t) => format!("t{t}"),
        }
    }

    /// The width a stack variable is declared with: the widest use.
    /// Is a stack slot a `float` or a `double` where `w` bytes of it are
    /// used (`number_words`)?
    pub(super) fn slot_is_float(&self, o: i64, w: u8) -> bool {
        self.f.float_slots.contains(&o) && !(w == 4 && self.number_words.contains(&o))
    }

    pub(super) fn main_width(&self, o: i64) -> u8 {
        self.slot_widths
            .get(&o)
            .and_then(|v| v.iter().max().copied())
            .unwrap_or(self.f.full)
    }

    /// The function in slot `k` (a byte offset) of `class`'s main vtable,
    /// named as a method.
    pub(super) fn slot_function(&self, class: &str, k: i64) -> Option<String> {
        let full = self.f.full as u64;
        let own = || -> Option<u64> {
            let (&vt, _) = self
                .env
                .vtables
                .iter()
                .find(|(_, (c, o))| c == class && *o == 0)?;
            let b = (self.ctx.read)(vt + k as u64, full as usize)?;
            if b.len() < full as usize {
                return None;
            }
            let a = super::super::read_ptr_endian(&b, full, self.ctx.is_big_endian());
            ((self.ctx.is_code)(a) && !super::super::virtuals::is_pure(self.ctx, a)).then_some(a)
        };
        // (An abstract class's method by a derived one's name; not by
        // `sub_...`, one of several.)
        let (a, derived) = match own() {
            Some(a) => (a, false),
            None => (self.ctx.slot_method(class, k)?, true),
        };
        let n = match (self.ctx.name_at)(a) {
            Some(n) if !(derived && n.starts_with("sub_")) => n,
            _ if derived => return None,
            _ => format!("sub_{a:x}"),
        };
        // `zoo::Dog::legs() const`: the method's own name.
        let n = crate::symbols::demangle_any(&n).replace("(anonymous namespace)::", "");
        let head = n.split('(').next().unwrap_or(&n);
        if head.ends_with("operator") {
            return Some("operator()".into());
        }
        // (A destructor is named after its class: not a derived one's.)
        if derived && head.contains('~') {
            return None;
        }
        Some(match head.rsplit_once("::") {
            Some((_, m)) if n.contains('(') || !head.contains(" operator") && !head.contains("::operator") => m.to_string(),
            _ => n.clone(),
        })
    }

    /// A class's vtable at `a`: `&shapes::Rect::vtable` (the one for a
    /// base at offset 16: `&zoo::Dog::vtable_16`).
    pub(super) fn vtable_name(&self, a: u64) -> Option<String> {
        // (C has no `X::vtable`: the symbol, or the address.)
        if self.ctx.compilable.get() {
            return None;
        }
        let (class, o) = self.env.vtables.get(&a)?;
        Some(if *o == 0 {
            format!("&{class}::vtable")
        } else {
            format!("&{class}::vtable_{o}")
        })
    }

    /// Note that the text names data at `a` as `text`.
    pub(super) fn note_data(&self, text: &str, a: u64) {
        if !(self.ctx.is_code)(a) {
            self.data_refs.borrow_mut().push((text.to_string(), a));
        }
    }
}

/// An expression that may print as a parameter's name: the parameter
/// itself, a register, or a stack slot read (not a computation, whose
/// printing can be costly).
fn could_be_param(e: &Expr) -> bool {
    match e {
        Expr::Param(..) | Expr::Loc(_) => true,
        Expr::Load(a, ..) => matches!(**a, Expr::StackAddr(_)),
        _ => false,
    }
}

/// A loop's counters (change 933): register variables set only to a
/// constant or to themselves plus or minus one, both, and compared with
/// something; in the order they are first set.
fn loop_counters(f: &Func, key: &dyn Fn(&Expr) -> Option<VarKey>) -> Vec<VarKey> {
    let strip = |e: &Expr| -> Expr {
        let mut e = e;
        while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = e {
            e = x;
        }
        e.clone()
    };
    // (first set, set to a constant, stepped, set otherwise)
    let mut sets: HashMap<VarKey, (usize, bool, bool, bool)> = HashMap::default();
    let mut compared: HashSet<VarKey> = HashSet::default();
    for (at, st) in f.blocks.iter().flat_map(|b| &b.stmts).enumerate() {
        for d in st.defs() {
            let Some(k) = key(&Expr::Loc(d)) else { continue };
            let e = sets.entry(k).or_insert((at, false, false, false));
            match &st.kind {
                StmtKind::Assign(l, v) if *l == d => match strip(v) {
                    Expr::Const(..) => e.1 = true,
                    Expr::Bin(BinOp::Add | BinOp::Sub, a, b, _)
                        if key(&a) == Some(k) && matches!(strip(&b), Expr::Const(1, _)) =>
                    {
                        e.2 = true
                    }
                    _ => e.3 = true,
                },
                _ => e.3 = true,
            }
        }
        for e in st.exprs() {
            e.walk(&mut |x| {
                if let Expr::Cmp(_, a, b, _) | Expr::Flags(_, a, b, _) = x {
                    compared.extend(key(a));
                    compared.extend(key(b));
                }
            });
        }
    }
    let mut out: Vec<(usize, VarKey)> = sets
        .into_iter()
        .filter(|(k, (_, init, step, other))| *init && *step && !*other && compared.contains(k))
        .map(|(k, (at, ..))| (at, k))
        .collect();
    out.sort_unstable();
    out.into_iter().map(|(_, k)| k).collect()
}

/// A parameter's name by its type alone (change 933; see
/// `names_from_use`): `s`, `x`, `fn`, or a named struct's.
fn type_convention(ty: &crate::decompile::proto::CType, is_type: &dyn Fn(&str) -> bool) -> Option<String> {
    use crate::decompile::proto::TKind;
    if ty.text.contains("(*") {
        return Some("fn".into());
    }
    if matches!(ty.text.as_str(), "double" | "float" | "long double") {
        return Some("x".into());
    }
    match ty.kind {
        TKind::Float => return Some("x".into()),
        TKind::Pointer => {}
        _ => return None,
    }
    let p = ty.pointee.as_deref()?;
    let bare = p.text.trim_start_matches("const ").trim_start_matches("volatile ").trim();
    if matches!(bare, "char" | "signed char" | "wchar_t" | "char16_t" | "char32_t") {
        return Some("s".into());
    }
    let n = pointee_name(ty)?;
    // (Not the type's own name, `node` for a `node*`, which would hide
    // it: its last part, `state` for `internal_state`, or nothing.)
    let own = ["struct ", "union ", "class "]
        .iter()
        .find_map(|k| bare.strip_prefix(k))
        .unwrap_or(bare);
    if is_type(&n) || n.eq_ignore_ascii_case(own) {
        let (_, last) = n.rsplit_once('_')?;
        if last.is_empty()
            || last.starts_with(|c: char| c.is_ascii_digit())
            || is_type(last)
            || crate::decompile::emit::keyword(last)
        {
            return None;
        }
        return Some(last.to_string());
    }
    Some(n)
}
