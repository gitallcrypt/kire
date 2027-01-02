//! What compilers make of an operation put back: 64-bit helpers, vectors built
//! from parts, `alloca`, scaled sums.

use super::*;

/// 32-bit division without a divide instruction (ARMv7-A): the EABI's
/// and libgcc's helpers, the quotient in r0 (and the remainder in r1,
/// `__aeabi_idivmod`), as operators. (Before `pair_results`: what the
/// analysis says of them, r0:r1 read, isn't a 64-bit result.)
pub fn div32_helpers(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) {
    if f.conv != Conv::Aapcs32 || crate::switches::on("KIRE_PAIRS64_OFF") {
        return;
    }
    let words = !crate::switches::on("KIRE_DIV32_HELPERS_OFF");
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            // 32-bit division without a divide instruction (ARMv7-A):
            // the EABI's and libgcc's helpers, the quotient in r0 (and the
            // remainder in r1, `__aeabi_idivmod`), as operators.
            if words
                && let StmtKind::Call {
                    callee,
                    args,
                    tail: false,
                    ..
                } = &blk.stmts[i].kind
                && args.len() == 2
                && args.iter().all(|a| crate::decompile::simplify::width(a) == 4)
                && let Some(n) = name(callee)
                && let Some((op, rem)) = match n.split('@').next().unwrap_or("") {
                    "__aeabi_idiv" | "__divsi3" => Some((BinOp::SDiv, None)),
                    "__aeabi_uidiv" | "__udivsi3" => Some((BinOp::UDiv, None)),
                    "__modsi3" => Some((BinOp::SRem, None)),
                    "__umodsi3" => Some((BinOp::URem, None)),
                    "__aeabi_idivmod" => Some((BinOp::SDiv, Some(BinOp::SRem))),
                    "__aeabi_uidivmod" => Some((BinOp::UDiv, Some(BinOp::URem))),
                    _ => None,
                }
                && f.conv == Conv::Aapcs32
            {
                let (a, b) = (args[0].clone(), args[1].clone());
                let addrs = blk.stmts[i].addrs.clone();
                // (Both worked out before either register is written: the
                // divisor is r1.)
                let q = Expr::bin(op, a.clone(), b.clone(), 4);
                match rem {
                    None => blk.stmts[i].kind = StmtKind::Assign(Loc::Reg(0), q),
                    Some(rop) => {
                        let tq = Loc::Temp(0x4d30);
                        blk.stmts[i].kind = StmtKind::Assign(tq, q);
                        let new = [
                            StmtKind::Assign(Loc::Reg(1), Expr::bin(rop, a, b, 4)),
                            StmtKind::Assign(Loc::Reg(0), Expr::Loc(tq)),
                        ];
                        for (k, kind) in new.into_iter().enumerate() {
                            blk.stmts.insert(
                                i + 1 + k,
                                Stmt {
                                    kind,
                                    addrs: addrs.clone(),
                                },
                            );
                        }
                        i += 2;
                    }
                }
                i += 1;
                continue;
            }
            i += 1;
        }
    }
}

/// Calls of GCC's 64-bit arithmetic on 32-bit machines (`__divdi3(a,
/// b)`, libgcc's) as the operators they stand for (`a / b`).
pub fn helper_operators(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return;
    }
    let big = f.big_endian;
    // (Slots for remainders after those of the calls' results.)
    let mut next = 1 + f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs())
        .filter_map(|l| match l {
            Loc::Stack(o, _) if o >= PAIR_LOCALS => Some((o - PAIR_LOCALS) / 0x10),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            // MSVC's 64-bit shifts on 32-bit x86 jumped to at the end
            // (`jmp __allshl`): the function's result.
            if let StmtKind::Call {
                callee,
                args,
                tail: true,
                ..
            } = &blk.stmts[i].kind
                && f.conv == Conv::Cdecl32
                && args.is_empty()
                && (f.returns2.is_some()
                    || f.proto.as_ref().is_some_and(|p| x86_pair64(f.conv, &p.ret))
                    || f.proto.is_none() && !crate::switches::on("KIRE_SHIFT_TAIL_BLIND_OFF"))
                && let Some(n) = name(callee)
                && let Some(op) = match n.split('@').next().unwrap_or("").trim_start_matches('_') {
                    "allshl" => Some(BinOp::Shl),
                    "allshr" => Some(BinOp::Sar),
                    "aullshr" => Some(BinOp::Shr),
                    _ => None,
                }
            {
                use crate::decompile::x86::{RAX, RCX, RDX};
                let v = Expr::bin(
                    op,
                    Expr::pair(Expr::Loc(Loc::Reg(RAX)), Expr::Loc(Loc::Reg(RDX))),
                    Expr::zext(Expr::trunc(Expr::Loc(Loc::Reg(RCX)), 1), 1, 8),
                    8,
                );
                // (Into a slot, the halves in edx:eax for the return, which
                // the prototype's pair makes of them.)
                let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                next += 1;
                let w = Expr::Loc(at);
                let lo = Expr::trunc(w.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, w, Expr::Const(32, 8), 8), 4);
                let addrs = blk.stmts[i].addrs.clone();
                blk.stmts[i].kind = StmtKind::Assign(at, v);
                for (k, kind) in [
                    StmtKind::Assign(Loc::Reg(RAX), lo),
                    StmtKind::Assign(Loc::Reg(RDX), hi),
                    StmtKind::Return(None),
                ]
                .into_iter()
                .enumerate()
                {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind,
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 4;
                continue;
            }
            let StmtKind::Call {
                callee,
                ret: Some(l),
                args,
                tail: false,
                ..
            } = &blk.stmts[i].kind
            else {
                i += 1;
                continue;
            };
            // MSVC's 64-bit shifts on 32-bit x86, edx:eax by cl (no
            // arguments on the stack): `x << k`.
            if f.conv == Conv::Cdecl32
                && args.is_empty()
                && let Some(n) = name(callee)
                && let Some(op) = match n.split('@').next().unwrap_or("").trim_start_matches('_') {
                    "allshl" => Some(BinOp::Shl),
                    "allshr" => Some(BinOp::Sar),
                    "aullshr" => Some(BinOp::Shr),
                    _ => None,
                }
            {
                use crate::decompile::x86::{RAX, RCX, RDX};
                let l = *l;
                let v = Expr::bin(
                    op,
                    Expr::pair(Expr::Loc(Loc::Reg(RAX)), Expr::Loc(Loc::Reg(RDX))),
                    Expr::zext(Expr::trunc(Expr::Loc(Loc::Reg(RCX)), 1), 1, 8),
                    8,
                );
                let addrs = blk.stmts[i].addrs.clone();
                if matches!(l, Loc::Stack(..)) {
                    // (`pair_results` gave it a slot, the halves after.)
                    blk.stmts[i].kind = StmtKind::Assign(l, v);
                } else {
                    let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                    next += 1;
                    let w = Expr::Loc(at);
                    let lo = Expr::trunc(w.clone(), 4);
                    let hi = Expr::trunc(Expr::bin(BinOp::Shr, w, Expr::Const(32, 8), 8), 4);
                    blk.stmts[i].kind = StmtKind::Assign(at, v);
                    for (k, kind) in [StmtKind::Assign(Loc::Reg(RAX), lo), StmtKind::Assign(Loc::Reg(RDX), hi)]
                        .into_iter()
                        .enumerate()
                    {
                        blk.stmts.insert(
                            i + 1 + k,
                            Stmt {
                                kind,
                                addrs: addrs.clone(),
                            },
                        );
                    }
                    i += 2;
                }
                i += 1;
                continue;
            }
            // (32-bit x86: the two 64-bit operands as the words pushed
            // where they weren't joined, `(a, lo, hi)`; words past them
            // aren't the helper's, which takes 16 bytes off. MSVC's named
            // by their code without a PDB, 439.)
            let joined: Vec<Expr>;
            let args: &Vec<Expr> = if f.conv == Conv::Cdecl32
                && args.len() > 2
                && !crate::switches::on("KIRE_PAIR_WORDS_OFF")
            {
                let mut ops = Vec::new();
                let mut k = 0;
                while ops.len() < 2 && k < args.len() {
                    if crate::decompile::simplify::width(&args[k]) == 8 {
                        ops.push(args[k].clone());
                        k += 1;
                    } else if k + 1 < args.len()
                        && crate::decompile::simplify::width(&args[k]) <= 4
                        && crate::decompile::simplify::width(&args[k + 1]) <= 4
                    {
                        ops.push(Expr::pair(args[k].clone(), args[k + 1].clone()));
                        k += 2;
                    } else {
                        break;
                    }
                }
                joined = ops;
                &joined
            } else {
                args
            };
            if args.len() != 2 || crate::decompile::simplify::width(&args[0]) != 8 {
                i += 1;
                continue;
            }
            let Some(n) = name(callee) else {
                i += 1;
                continue;
            };
            // (32-bit Windows: MinGW's names keep the C underscore,
            // `___divdi3`.)
            let base = n.split('@').next().unwrap_or("");
            let base = match base.strip_prefix('_') {
                Some(b) if f.conv == Conv::Cdecl32 && b.starts_with("__") => b,
                _ => base,
            };
            // (MSVC's, `__alldiv` or `_alldiv`.)
            let msvc = if f.conv == Conv::Cdecl32 { base.trim_start_matches('_') } else { "" };
            let (op, rem) = match msvc {
                "alldiv" => (BinOp::SDiv, None),
                "aulldiv" => (BinOp::UDiv, None),
                "allrem" => (BinOp::SRem, None),
                "aullrem" => (BinOp::URem, None),
                "allmul" => (BinOp::Mul, None),
                "alldvrm" => (BinOp::SDiv, Some(BinOp::SRem)),
                "aulldvrm" => (BinOp::UDiv, Some(BinOp::URem)),
                _ => match base {
                "__divdi3" => (BinOp::SDiv, None),
                "__moddi3" => (BinOp::SRem, None),
                "__udivdi3" => (BinOp::UDiv, None),
                "__umoddi3" => (BinOp::URem, None),
                "__muldi3" | "__aeabi_lmul" => (BinOp::Mul, None),
                "__ashldi3" | "__aeabi_llsl" => (BinOp::Shl, None),
                "__ashrdi3" | "__aeabi_lasr" => (BinOp::Sar, None),
                "__lshrdi3" | "__aeabi_llsr" => (BinOp::Shr, None),
                // (The remainder in r2:r3, the quotient in r0:r1.)
                "__aeabi_ldivmod" => (BinOp::SDiv, Some(BinOp::SRem)),
                "__aeabi_uldivmod" => (BinOp::UDiv, Some(BinOp::URem)),
                _ => {
                    i += 1;
                    continue;
                }
                },
            };
            let shift = matches!(op, BinOp::Shl | BinOp::Sar | BinOp::Shr);
            if !shift && crate::decompile::simplify::width(&args[1]) != 8 {
                i += 1;
                continue;
            }
            let (a, b, l) = (args[0].clone(), args[1].clone(), *l);
            let addrs = blk.stmts[i].addrs.clone();
            blk.stmts[i].kind = StmtKind::Assign(l, Expr::bin(op, a.clone(), b.clone(), 8));
            if let Some(rop) = rem {
                // (Into a slot of its own first: the registers it is put in
                // are the divisor's.)
                let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                next += 1;
                let v = Expr::Loc(at);
                let lo = Expr::trunc(v.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
                let (x, y) = if big { (hi, lo) } else { (lo, hi) };
                // (The remainder's registers: r2:r3, x86's ebx:ecx.)
                let (rx, ry) = if f.conv == Conv::Cdecl32 {
                    (crate::decompile::x86::RCX, crate::decompile::x86::RBX)
                } else {
                    (2, 3)
                };
                let new = [
                    StmtKind::Assign(at, Expr::bin(rop, a, b, 8)),
                    StmtKind::Assign(Loc::Reg(rx), x),
                    StmtKind::Assign(Loc::Reg(ry), y),
                ];
                for (k, kind) in new.into_iter().enumerate() {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind,
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 3;
            }
            i += 1;
        }
    }
}

/// A floating-point register given memory by a choice, `d7 = c ? *(int64_t*)p
/// : d7` (32-bit ARM's `vmovne d7, r0, r1` of two registers loaded from
/// it): a `double` there, its bits, where C converted the integer (stripped
/// or not, SQLite's `avgFinalize`). Change 1025.
pub fn floats_chosen(f: &mut Func) {
    if crate::switches::on("KIRE_CHOSEN_FLOATS_OFF") {
        return;
    }
    fn float(e: &mut Expr) {
        match e {
            Expr::Load(_, 4 | 8, fl) => *fl = true,
            Expr::Select(_, a, b) => {
                float(a);
                float(b);
            }
            _ => {}
        }
    }
    for s in f.all_stmts_mut() {
        if let StmtKind::Assign(Loc::Reg(r) | Loc::Web(r, _), e @ Expr::Select(..)) = &mut s.kind
            && crate::decompile::simplify::is_vec(*r)
        {
            float(e);
        }
    }
}

/// Two or four values put together in a vector register to be stored at
/// once: the stores they are. GCC's `movq xmm0, rax; movq xmm1, rdx;
/// punpcklqdq xmm0, xmm1; movups [rbx+8], xmm0` for `hash->lookup =
/// hash_str_lookup; hash->compare = hash_str_compare;`, which was
/// `*(__m128*)&hash->lookup = _mm_unpacklo_epi64(__bits_double(...),
/// __bits_double(...))`. Change 1028.
pub fn stores_of_built_vectors(f: &mut Func) {
    if crate::switches::on("KIRE_BUILT_VECTOR_STORES_OFF") {
        return;
    }
    if !crate::switches::on("KIRE_DOUBLED_VECTOR_STORES_OFF") {
        doubled_vectors(f);
    }
    let mut uses: HashMap<Loc, usize> = HashMap::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.uses() {
            *uses.entry(l).or_default() += 1;
        }
    }
    let touches = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| hit |= matches!(x, Expr::Load(..) | Expr::Call(..) | Expr::Unknown(_)));
        hit
    };
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            let StmtKind::Store(addr, v, 16) = &b.stmts[i].kind else {
                i += 1;
                continue;
            };
            // The value where it is stored, or in a variable set above in the
            // block and read by nothing else.
            let (mut parts, from) = match v {
                Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) if uses.get(l) == Some(&1) => {
                    let Some(d) = b.stmts[..i].iter().rposition(|s| s.defs().contains(l)) else {
                        i += 1;
                        continue;
                    };
                    let StmtKind::Assign(_, e) = &b.stmts[d].kind else {
                        i += 1;
                        continue;
                    };
                    (vector_parts(e), Some((d, *l)))
                }
                e => (vector_parts(e), None),
            };
            // (What a part reads is what it read where the vector was made.)
            if let (Some(ps), Some((d, _))) = (&parts, from) {
                let mut reads = Vec::new();
                for p in ps {
                    p.reads(&mut reads);
                }
                if ps.iter().any(touches)
                    || b.stmts[d + 1..i].iter().any(|s| s.defs().iter().any(|x| reads.contains(x)))
                {
                    parts = None;
                }
            }
            let Some(ps) = parts else {
                i += 1;
                continue;
            };
            // (One that reads memory goes first; two might read what the
            // first store changes.)
            let first: Vec<usize> = (0..ps.len()).filter(|&k| touches(&ps[k])).collect();
            if first.len() > 1 || touches(addr) {
                i += 1;
                continue;
            }
            let addr = addr.clone();
            let w = (16 / ps.len()) as u8;
            let old = b.stmts[i].clone();
            let mut order: Vec<usize> = first.clone();
            order.extend((0..ps.len()).filter(|k| !first.contains(k)));
            let new: Vec<Stmt> = order
                .iter()
                .map(|&k| {
                    let at = (k * w as usize) as i64;
                    let a = match (&addr, at) {
                        (_, 0) => addr.clone(),
                        (Expr::StackAddr(o), at) => Expr::StackAddr(o + at),
                        (Expr::Bin(BinOp::Add, p, c, cw), at) if let Expr::Const(c, vw) = **c => {
                            Expr::Bin(BinOp::Add, p.clone(), Box::new(Expr::Const(c.wrapping_add(at as u64), vw)), *cw)
                        }
                        (p, at) => Expr::Bin(
                            BinOp::Add,
                            Box::new(p.clone()),
                            Box::new(Expr::Const(at as u64, f.full)),
                            f.full,
                        ),
                    };
                    let mut s = old.clone();
                    s.kind = StmtKind::Store(a, ps[k].clone(), w);
                    s
                })
                .collect();
            let n = new.len();
            b.stmts.splice(i..=i, new);
            if let Some((d, _)) = from {
                b.stmts[d].kind = StmtKind::Nop;
            }
            i += n;
        }
    }
}

/// The eight-byte number put in a vector register, from memory or from
/// another register.
fn number_in(e: &Expr) -> Option<Expr> {
    match e {
        Expr::Load(a, 8, _) => Some(Expr::Load(a.clone(), 8, false)),
        Expr::Bits(x, 8 | 16, _) => number_in(x),
        Expr::Zext(x, 8, 16) => number_in(x),
        Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if crate::decompile::simplify::is_vec(*r) => None,
        Expr::Call(..) | Expr::Unknown(_) => None,
        e => (crate::decompile::simplify::width(e) == 8 && !e.is_float()).then(|| e.clone()),
    }
}

/// One number in both halves of a vector only stored, `movq xmm0, [rsi+8];
/// punpcklqdq xmm0, xmm0; movups [rdi+0x20], xmm0` (`it.at = it.first = p`):
/// the number in a variable of its own, and the vector made of it where it
/// is stored, which `stores_of_built_vectors` makes two stores. Change
/// 1080, `KIRE_DOUBLED_VECTOR_STORES_OFF`.
fn doubled_vectors(f: &mut Func) {
    let used = |l: &Loc| f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| s.uses().contains(l)).count();
    fn halves(e: &Expr) -> Option<Loc> {
        let Expr::Call(c, args) = e else { return None };
        match (&**c, &args[..]) {
            (Callee::Named(n), [Expr::Loc(x), Expr::Loc(y)]) if n == "_mm_unpacklo_epi64" && x == y => Some(*x),
            _ => None,
        }
    }
    // (The number's statement, the vector's where it has one, the store.)
    let mut found: Vec<(usize, usize, Option<usize>, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Store(a, v, 16) = &s.kind else { continue };
            let made = |l: &Loc, to: usize| b.stmts[..to].iter().rposition(|s| s.defs().contains(l));
            let (x, d, reads) = match v {
                Expr::Loc(l) => {
                    let Some(d) = made(l, i) else { continue };
                    let StmtKind::Assign(_, e) = &b.stmts[d].kind else { continue };
                    let Some(x) = halves(e) else { continue };
                    (x, Some(d), if x == *l { used(l) == 2 } else { used(&x) == 1 && used(l) == 1 })
                }
                e => {
                    let Some(x) = halves(e) else { continue };
                    (x, None, used(&x) == 1)
                }
            };
            // (Read by these alone.)
            if !reads
                || a.count_loc(x) > 0
                || !matches!(x, Loc::Reg(r) | Loc::Web(r, _) if crate::decompile::simplify::is_vec(r))
            {
                continue;
            }
            let Some(v) = made(&x, d.unwrap_or(i)) else { continue };
            if matches!(&b.stmts[v].kind, StmtKind::Assign(_, e) if number_in(e).is_some()) {
                found.push((bi, v, d, i));
            }
        }
    }
    let r = f.ret_regs.0;
    let mut next = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs().into_iter().chain(s.uses()))
        .filter_map(|l| if let Loc::Web(q, n) = l { (q == r).then_some(n) } else { None })
        .max()
        .unwrap_or(0);
    for (bi, v, d, i) in found {
        let Some(n) = next.checked_add(1) else { return };
        next = n;
        let one = Loc::Web(r, n);
        let stmts = &mut f.blocks[bi].stmts;
        let StmtKind::Assign(l, e) = &mut stmts[v].kind else { continue };
        *l = one;
        let Some(number) = number_in(e) else { continue };
        *e = number;
        let made = d.map(|d| std::mem::replace(&mut stmts[d].kind, StmtKind::Nop));
        let StmtKind::Store(_, to, _) = &mut stmts[i].kind else { continue };
        if let Some(StmtKind::Assign(_, e)) = made {
            *to = e;
        }
        if let Expr::Call(_, args) = to {
            args.iter_mut().for_each(|a| *a = Expr::Loc(one));
        }
    }
}

/// The two 8-byte or four 4-byte values a vector is made of.
pub(super) fn vector_parts(e: &Expr) -> Option<Vec<Expr>> {
    fn made<'a>(e: &'a Expr, names: &[&str]) -> Option<(&'a Expr, &'a Expr)> {
        match e {
            Expr::Call(c, args) => match (&**c, &args[..]) {
                (Callee::Named(n), [a, b]) if names.contains(&n.as_str()) => Some((a, b)),
                _ => None,
            },
            Expr::Bits(x, 16, _) => made(x, names),
            _ => None,
        }
    }
    // The low `w` bytes, where they are a number of its own.
    fn low(e: &Expr, w: u8) -> Option<Expr> {
        match e {
            Expr::Bits(x, bw, _) if *bw >= w => low(x, w),
            Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if crate::decompile::simplify::is_vec(*r) => None,
            Expr::Load(_, lw, _) => (*lw == w).then(|| e.clone()),
            Expr::Call(..) | Expr::Unknown(_) => None,
            e if crate::decompile::simplify::width(e) == w => Some(e.clone()),
            _ => None,
        }
    }
    let (a, b) = made(e, &["_mm_unpacklo_epi64", "_mm_unpacklo_pd"])?;
    if let (Some(a), Some(b)) = (low(a, 8), low(b, 8)) {
        return Some(vec![a, b]);
    }
    let four = &["_mm_unpacklo_epi32", "_mm_unpacklo_ps"];
    let (a0, a1) = made(a, four)?;
    let (b0, b1) = made(b, four)?;
    Some(vec![low(a0, 4)?, low(a1, 4)?, low(b0, 4)?, low(b1, 4)?])
}

/// Stack memory taken at run time (`p = &var - n`, an `alloca`) reached
/// again from where the stack pointer was before, `*(&var + -n)`: from
/// `p`, the only one of the two C has a word for (Clang's BusyBox
/// `echo_dg`: `lsa->len = n` was written to `(char*)var_28 + -rcx`, below
/// the function's own variables). Within a block, until `p` or what `n`
/// is worked out from changes. Change 1025.
pub fn alloca_addresses(f: &mut Func) {
    if crate::switches::on("KIRE_ALLOCA_ADDRESS_OFF") {
        return;
    }
    let full = f.full;
    // (Windows x64: what is taken lies above the room every call's
    // arguments get at the stack pointer, `(rsp - n) + 32`, and `alloca`
    // gives its address, not the stack pointer: with the 32 added what is
    // written there ran past its end. x64 SDL3's `RenderPointsWithRects`.
    // Change 1026.)
    if f.conv == crate::decompile::Conv::Win64 {
        for s in f.all_stmts_mut() {
            s.map_exprs(&mut |e| match e {
                Expr::Bin(BinOp::Add, a, k, _)
                    if matches!(*k, Expr::Const(k, _) if (0x20..=0x100).contains(&k) && k % 16 == 0)
                        && matches!(&*a, Expr::Bin(BinOp::Sub, sp, n, _)
                            if matches!(**sp, Expr::StackAddr(_)) && !matches!(**n, Expr::Const(..))) =>
                {
                    *a
                }
                e => e,
            });
        }
    }
    for b in &mut f.blocks {
        let mut taken: Vec<(Loc, i64, Expr)> = Vec::new();
        for s in &mut b.stmts {
            if !taken.is_empty() {
                s.map_exprs(&mut |e| {
                    let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, n, w) = &e else { return e };
                    let Expr::StackAddr(o) = **a else { return e };
                    let n = match (op, &**n) {
                        (BinOp::Add, Expr::Neg(n, _)) => &**n,
                        (BinOp::Sub, n) => n,
                        _ => return e,
                    };
                    match taken.iter().find(|(_, to, tn)| *to == o && tn == n) {
                        Some((l, ..)) if *w == full => Expr::Loc(*l),
                        _ => e,
                    }
                });
            }
            let defs = s.defs();
            taken.retain(|(l, _, n)| {
                let mut reads = vec![*l];
                n.reads(&mut reads);
                !reads.iter().any(|r| defs.contains(r))
            });
            if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), Expr::Bin(BinOp::Sub, a, n, _)) = &s.kind
                && let Expr::StackAddr(o) = **a
                && !matches!(**n, Expr::Const(..))
                && {
                    // (Of registers alone: memory may change on the way.)
                    let mut plain = true;
                    n.walk(&mut |x| plain &= !matches!(x, Expr::Load(..) | Expr::Call(..) | Expr::Loc(Loc::Stack(..))));
                    let mut reads = Vec::new();
                    n.reads(&mut reads);
                    plain && !reads.contains(l)
                }
            {
                taken.push((*l, o, (**n).clone()));
            }
        }
    }
}

/// A number times a constant built of its own multiples, as `lea` makes
/// them (`(i + i * 2) * 8`, `(i * 3) << 3`): one multiplication, `i * 24`,
/// which the size of what is indexed says. (Not `i + i * 2` alone.) After the divisions and remainders are
/// read, which are built the same way. Change 993, `KIRE_SCALED_SUMS_KEEP`.
pub fn scaled_sums(f: &mut Func) {
    if crate::switches::on("KIRE_SCALED_SUMS_KEEP") {
        return;
    }
    fn times(e: &Expr) -> (&Expr, u64) {
        match e {
            Expr::Bin(BinOp::Mul, x, k, _) => match **k {
                Expr::Const(k, _) => (&**x, k),
                _ => (e, 1),
            },
            Expr::Bin(BinOp::Shl, x, k, _) => match **k {
                Expr::Const(k, _) if k < 16 => (&**x, 1 << k),
                _ => (e, 1),
            },
            e => (e, 1),
        }
    }
    let full = f.full;
    let one = |e: Expr| -> Expr {
        let Expr::Bin(op, _, _, w) = &e else { return e };
        if *w != full {
            return e;
        }
        let made = |x: &Expr, k: u64| Expr::Bin(BinOp::Mul, Box::new(x.clone()), Box::new(Expr::Const(k, *w)), *w);
        match op {
            BinOp::Mul | BinOp::Shl => {
                let (x, k) = times(&e);
                // (`i + i * 2` under it: three of them.)
                let (y, j) = match x {
                    Expr::Bin(BinOp::Add, p, q, _) => {
                        let ((y, i), (z, j)) = (times(p), times(q));
                        let plain = !matches!(y, Expr::Const(..)) && !y.reads_memory();
                        if y == z && plain && i < 1 << 20 && j < 1 << 20 { (y, i + j) } else { (x, 1) }
                    }
                    x => times(x),
                };
                if k > 1 && j > 1 && !j.is_power_of_two() && j < 1 << 20 && k < 1 << 20 { made(y, j * k) } else { e }
            }
            _ => e,
        }
    };
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        s.map_exprs(&mut |e| e.map(&mut |x| one(x)));
    }
}
