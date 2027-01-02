//! The function's result: in which registers, two of them, a struct through
//! memory.

use super::*;

/// Decide whether the function returns a value: when, on some path, the
/// last write to the return register before a return is an assignment
/// (not a call that leaves its own result there).
/// `returns`, where a call to a function in `gives(addr)` that is known to
/// return a value counts as setting the return register (a function that
/// returns what it calls returns).
pub fn returns_with(f: &mut Func, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) {
    returns_with_image(f, &|_| false, gives, &|_| false)
}

/// Is what statement `si` puts in `l` stored after it in its block, and read
/// by nothing else there?
fn only_stored_after(b: &Block, si: usize, l: Loc) -> bool {
    let mut stored = false;
    for s in &b.stmts[si + 1..] {
        if s.uses().contains(&l) {
            match &s.kind {
                StmtKind::Store(a, ..) if a.count_loc(l) == 0 => stored = true,
                // (Built on.)
                StmtKind::Assign(x, _) if *x == l => continue,
                _ => return false,
            }
        }
        if s.defs().contains(&l) {
            break;
        }
    }
    stored
}

/// Is `l` given a value before statement `si` of its block that nothing
/// reads after, up to its end? (Not the stack protector's `xor
/// eax, eax` after the canary is put away.)
fn set_for_the_return(b: &Block, si: usize, l: Loc) -> bool {
    let Some(j) = b.stmts[..si].iter().rposition(|s| s.defs().contains(&l)) else { return false };
    let StmtKind::Assign(_, e) = &b.stmts[j].kind else { return false };
    let guard = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| {
            hit |= matches!(x, Expr::Call(c, _)
                if matches!(&**c, Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")));
        });
        hit
    };
    let cleared = matches!(e, Expr::Const(0, _) | Expr::Zext(..))
        && b.stmts[..j]
            .iter()
            .rev()
            .find(|s| s.defs().contains(&l))
            .is_some_and(|s| matches!(&s.kind, StmtKind::Assign(_, e) if guard(e)));
    // (A constant that is no small number may have been part of an address
    // or a floating-point number's bits, put where it was used since.)
    let inner = if let Expr::Zext(x, ..) = e { &**x } else { e };
    let small = !matches!(inner, Expr::Const(c, w)
        if !(-0x1_0000..=0x1_0000).contains(&crate::decompile::ir::sign_extend(*c, *w)));
    !cleared
        && small
        && !guard(e)
        && b.stmts[j + 1..]
            .iter()
            .all(|s| matches!(s.kind, StmtKind::Return(_)) || !s.uses().contains(&l) && !s.defs().contains(&l))
}

/// `returns_with`, knowing the binary's addresses: an address in the image
/// (from 0x400000 up) put in the result register's low half, `mov eax,
/// 0x7bcec0` in a binary that isn't position-independent, says the
/// function returns a pointer, not an `int` (change 594).
/// `void_callee`: a callee its prototype says returns nothing (and does
/// return): a path ending in a jump to one returns nothing, and the
/// function nothing (C has no `return free(p);` in a function with a
/// result): OpenSSL's `CRYPTO_free`, `jmp free` on one path and a jump
/// through its hook on the other, had been taken to return the hook's
/// result (change 705).
pub fn returns_with_image(
    f: &mut Func,
    image: &dyn Fn(u64) -> bool,
    gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>,
    void_callee: &dyn Fn(&Callee) -> bool,
) {
    let (ret, fret) = f.ret_regs;
    let frame_shared = f.frame_shared;
    let tail_void = f.blocks.iter().any(|b| {
        matches!(b.stmts.last().map(|s| &s.kind),
            Some(StmtKind::Call { callee, tail: true, .. }) if void_callee(callee))
    });
    if tail_void {
        return;
    }
    // (MIPS: a `float` result is in $f0 as a single, a register of its own
    // beside the double $f0 (`add.s $f0, ...`, a stripped libm's
    // `__acosf_finite`, taken to return the GOT address left in v0):
    // one of the return registers too. Change 625,
    // `KIRE_MIPS_SINGLE_RESULT_OFF`.)
    let single = single_result(f);
    let regs: Vec<Loc> = std::iter::once(Loc::Reg(ret))
        .chain(fret.map(Loc::Reg))
        .chain(single)
        .collect();
    // On the way back from each return: which of the return registers was
    // written last, and was it an assignment (not a call's result)?
    let mut votes: HashMap<Loc, usize> = HashMap::default();
    // Tail calls through a pointer: a vote for the integer register that
    // wins a tie.
    let mut ints: HashMap<Loc, usize> = HashMap::default();
    // Are the writes that reach a return all 32-bit ones? All 8-bit ones
    // (`mov al, 1`: a `bool`, the rest of rax left as it was)?
    let mut all32 = true;
    let mut all8 = true;
    let low_byte = |e: &Expr| {
        matches!(e, Expr::Bin(BinOp::Or, x, _, _)
            if matches!(&**x, Expr::Bin(BinOp::And, r, m, _)
                if **r == Expr::Loc(Loc::Reg(ret))
                    && matches!(**m, Expr::Const(m, _) if m & 0xff == 0 && m | 0xff == u64::MAX)))
    };
    let mut seen = HashSet::default();
    let mut work: Vec<usize> = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(_)) => work.push(i),
            // A tail call to a function that returns a value returns it.
            Some(StmtKind::Call {
                callee, tail: true, ..
            }) => {
                let given = gives(callee).filter(|(l, _)| regs.contains(l));
                if let Callee::Ptr(_) = callee {
                    // Through a pointer: what it returns (or what the
                    // analysis found), most likely in the integer register,
                    // winning a tie (`return vfs->xCurrentTimeInt64(vfs, t)`
                    // beside `*t = 86400000.0 * day`).
                    let l = given.map(|g| g.0).unwrap_or(Loc::Reg(ret));
                    *ints.entry(l).or_default() += 1;
                }
                if let Some((l, w)) = given {
                    *votes.entry(l).or_default() += 1;
                    if w != 4 {
                        all32 = false;
                    }
                    if w != 1 {
                        all8 = false;
                    }
                }
            }
            _ => {}
        }
    }
    // clang's `push rax` that only makes room on the stack: what rax held on
    // entry, back in it before the return (`pop rax`), is no result
    // (`double dot2(...)` that ends in `addsd xmm0, xmm0; pop rax; ret` had
    // returned it as a number). Change 1008, `KIRE_POPPED_ROOM_RETURNED`.
    let room: Option<i64> = f
        .blocks
        .first()
        .filter(|_| matches!(f.conv, Conv::SysV) && !crate::switches::on("KIRE_POPPED_ROOM_RETURNED"))
        .and_then(|b| {
            b.stmts
                .iter()
                .take_while(|s| !s.defs().contains(&Loc::Reg(ret)))
                .find_map(|s| match &s.kind {
                    StmtKind::Store(Expr::StackAddr(o), Expr::Loc(l), 8) | StmtKind::Assign(Loc::Stack(o, 8), Expr::Loc(l))
                        if *l == Loc::Reg(ret) =>
                    {
                        Some(*o)
                    }
                    _ => None,
                })
        })
        .filter(|o| {
            f.blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .filter(|s| {
                    matches!(&s.kind, StmtKind::Store(Expr::StackAddr(p), ..) | StmtKind::Assign(Loc::Stack(p, _), _) if p == o)
                })
                .count()
                == 1
        });
    // Blocks on the way back from a return that read the integer register
    // (`p->refs++` before `return p`).
    let mut read_on_way: HashSet<usize> = HashSet::default();
    let mut steps = 0;
    while let Some(bi) = work.pop() {
        steps += 1;
        if !seen.insert(bi) || steps > 10_000 {
            continue;
        }
        let b = &f.blocks[bi];
        let mut found = false;
        // (The stack protector's check before the return: `rax =
        // canary; rax -= fs:[0x28]`, which isn't the result: `movsd xmm0,
        // ...` before it is.)
        let mut canary = false;
        // (xmm0 stored 16 bytes at a time after it was set, `xorps xmm0,
        // xmm0; movups [rax+0x20], xmm0`: zeroing memory, not the
        // result, which the integer register holds: a stripped Lua's
        // `luaH_new`, taken to return 0.0.)
        let mut vec_stored = false;
        for (si, s) in b.stmts.iter().enumerate().rev() {
            if let StmtKind::Store(_, Expr::Loc(v), 16) = &s.kind
                && fret.map(Loc::Reg) == Some(*v)
            {
                vec_stored = true;
            }
            let defs = s.defs();
            if vec_stored
                && let Some(fr) = fret.map(Loc::Reg)
                && defs.contains(&fr)
                && !defs.contains(&Loc::Reg(ret))
            {
                // (Built in parts, `movq xmm0, rdi; movhps xmm0, [rcx+8]`:
                // stored still, down to the part that starts it.)
                // (Two pointers at once, `movq xmm0, rax; punpcklqdq xmm0,
                // xmm0; movups [rbx+0x30], xmm0`, too: a `std::deque`'s
                // iterator. Change 1080, `KIRE_VECTOR_PARTS_RETURNED`.)
                if !matches!(s.kind, StmtKind::Asm { .. })
                    && (!s.uses().contains(&fr) || crate::switches::on("KIRE_VECTOR_PARTS_RETURNED"))
                {
                    vec_stored = false;
                }
                continue;
            }
            // (A call: the register it returns in first, not one it
            // only clobbers: `return jump_table.SDL_fabs(x)`'s d0, the
            // call changing x0 too.)
            let call_ret = match &s.kind {
                StmtKind::Call { ret: Some(r), .. } if regs.contains(r) => Some(r),
                _ => None,
            };
            if let Some(l) = call_ret.or_else(|| regs.iter().find(|l| defs.contains(l))) {
                // (Before it, in the same block, the integer register given a
                // value nothing reads: the result, no compiler writes one
                // for nothing; what the vector register holds was stored.
                // `xor eax, eax` and then the last of a struct through
                // xmm0, Mbed TLS's `mbedtls_x509_time_gmtime`, `void` and
                // its callers reading what nothing set. Change 1082,
                // `KIRE_INT_RESULT_BEFORE_VECTOR`.)
                if fret.map(Loc::Reg) == Some(*l)
                    && matches!(s.kind, StmtKind::Assign(..))
                    && matches!(
                        f.conv,
                        Conv::SysV | Conv::Win64 | Conv::Aapcs64 | Conv::RiscV64
                    )
                    && only_stored_after(b, si, *l)
                    && !crate::switches::on("KIRE_INT_RESULT_BEFORE_VECTOR")
                    && !read_on_way.contains(&bi)
                    && b.succs.iter().all(|s| seen.contains(s))
                    && set_for_the_return(b, si, Loc::Reg(ret))
                {
                    continue;
                }
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                    && let Some(o) = room
                    && match e {
                        Expr::Loc(Loc::Stack(p, 8)) => *p == o,
                        Expr::Load(a, 8, _) => **a == Expr::StackAddr(o),
                        _ => false,
                    }
                {
                    continue;
                }
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                {
                    let reads_guard = {
                        let mut hit = false;
                        e.walk(&mut |x| {
                            hit |= matches!(x, Expr::Call(c, _)
                                if matches!(&**c, Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")));
                        });
                        hit
                    };
                    if reads_guard {
                        canary = true;
                        continue;
                    }
                    // The canary's copy on the stack, read for the check.
                    if canary && matches!(e, Expr::Loc(Loc::Stack(..)) | Expr::Load(..)) {
                        canary = false;
                        continue;
                    }
                }
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                    && !read_on_way.contains(&bi)
                    && ((matches!(e, Expr::Load(..)) && base_leftover(b, si, l))
                        || (stored_leftover(b, si, l, frame_shared) && !copied_within(b, si, e))
                        || stored_in_vector(b, si, l))
                {
                    found = true;
                    break;
                }
                if let StmtKind::Assign(_, e) = &s.kind {
                    *votes.entry(*l).or_default() += 1;
                    // (A constant that fits in 32 bits says nothing: `mov
                    // eax, 1` folded; with the other paths' 32-bit values,
                    // or alone, the function returns an `int`, as C's
                    // `return 0;` / `return 1;` do.)
                    let small_const = matches!(e, Expr::Const(c, _) if *c <= 0x7fff_ffff
                            && !(*c >= 0x40_0000 && f.full == 8 && image(*c) && !crate::switches::on("KIRE_RET_IMAGE_CONST_INT")))
                        && !crate::switches::on("KIRE_RET_CONST64");
                    // (A narrower value zero-extended too: `movzx eax, bl`.)
                    if *l == Loc::Reg(ret)
                        && !matches!(e, Expr::Zext(_, 1 | 2 | 4, 8))
                        && !small_const
                    {
                        all32 = false;
                    }
                    if *l == Loc::Reg(ret) && !low_byte(e) {
                        all8 = false;
                    }
                } else if let StmtKind::Call {
                    callee,
                    ret: Some(r),
                    ..
                } = &s.kind
                    && r == l
                    // (A library function's too: `return opendir(path)`,
                    // BusyBox's `xopendir`, as its callers read it.)
                    && gives(callee).is_some_and(|g| g.0 == *l)
                {
                    *votes.entry(*l).or_default() += 1;
                    // (An `int` it returns: 32 bits, as the callee's.)
                    if gives(callee).is_none_or(|g| g.1 != 4) {
                        all32 = false;
                    }
                    if gives(callee).is_none_or(|g| g.1 != 1) {
                        all8 = false;
                    }
                } else if *l == Loc::Reg(ret) {
                    // A call's result: its width isn't known. Through a
                    // pointer, what it returns, most likely in the integer
                    // register (`rc = pager->xGet(pager, n, &page)`
                    // returned, beside a vector built on another path).
                    if let StmtKind::Call {
                        callee: Callee::Ptr(_),
                        ..
                    } = &s.kind
                    {
                        *ints.entry(*l).or_default() += 1;
                    }
                    // (Unless the code reads it as 32 bits itself, `if
                    // ((int32_t)hr >= 0)`, before it is returned: an `int`
                    // passed back, Windows' `HRESULT`.)
                    if !read_as_32(b, si, l) {
                        all32 = false;
                    }
                    all8 = false;
                }
                found = true;
                break;
            }
        }
        if !found {
            let r = Loc::Reg(ret);
            if read_on_way.contains(&bi)
                || b.stmts.iter().any(|s| !matches!(s.kind, StmtKind::Return(_)) && s.uses().contains(&r))
            {
                read_on_way.extend(b.preds.iter().copied());
            }
            work.extend(b.preds.iter().copied());
        }
    }
    let tally = |l: &Loc| {
        (
            votes.get(l).copied().unwrap_or(0) + ints.get(l).copied().unwrap_or(0),
            ints.get(l).copied().unwrap_or(0),
        )
    };
    // (The pointer calls' votes only break a tie with what the code
    // writes: alone, a wrapper jumping on through a pointer stays void,
    // `jump_table->close(c)`, as callers then say.)
    let best = regs
        .iter()
        .filter(|l| votes.contains_key(l) || (!votes.is_empty() && ints.contains_key(l)))
        .max_by_key(|l| tally(l))
        .copied();
    let Some(l) = best else { return };
    // A path on which nothing sets the register (and it isn't a
    // parameter) returns no value: the function is void and the writes
    // that were seen are leftovers (`movaps (%rsp),%xmm0` copying a struct).
    let is_param = f.params.iter().any(|(p, _)| *p == l)
        || (f.arg_regs.iter().any(|r| Loc::Reg(*r) == l)
            && liveness(f).0.first().is_some_and(|e| e.contains(&l)));
    if !is_param && !float_as_it_came(f, l) && unset_on_some_path(f, l) {
        return;
    }
    let w = match l {
        _ if Some(l) == single => 4,
        Loc::Reg(r) if Some(r) == fret && float4_result(f, r, gives) => 4,
        Loc::Reg(r) if Some(r) == fret && quad_result(f, r, gives) => crate::decompile::simplify::X87_W,
        Loc::Reg(r) if Some(r) == fret && float16_result(f, r, gives) => 16,
        Loc::Reg(r) if Some(r) == fret => 8,
        Loc::Reg(_) => {
            if all8 && votes.get(&l).is_some_and(|n| *n > 0) {
                1
            } else if all32 && f.full == 8 {
                4
            } else {
                f.full
            }
        }
        _ => f.full,
    };
    set_returns(f, l, w);
}

/// The vector result register, a `float` or `double` parameter's too,
/// given another value on some paths which nothing but the return reads:
/// `if (fabsf(x) < 8388608.0f) x = floorf(x); return x;`. (Read, it was
/// worked out for that, `if (v < 0) v = 0; p->v = v;`, and the function
/// returns nothing.) Such a function had been `void`. Change 1008,
/// `KIRE_FLOAT_AS_IT_CAME_VOID`.
pub(super) fn float_as_it_came(f: &Func, l: Loc) -> bool {
    if f.ret_regs.1.map(Loc::Reg) != Some(l)
        || crate::switches::on("KIRE_FLOAT_AS_IT_CAME_VOID")
        || !liveness(f).0.first().is_some_and(|e| e.contains(&l))
    {
        return false;
    }
    let mut seen: HashSet<usize> = HashSet::default();
    let mut todo: Vec<(usize, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if s.defs().contains(&l) {
                todo.push((bi, si + 1));
            }
        }
    }
    while let Some((bi, from)) = todo.pop() {
        let b = &f.blocks[bi];
        let mut on = true;
        for s in &b.stmts[from..] {
            if s.uses().contains(&l) {
                return false;
            }
            if s.defs().contains(&l) {
                on = false;
                break;
            }
        }
        if on {
            for &t in b.succs.iter().filter(|&&t| t < f.blocks.len()) {
                if seen.insert(t) {
                    todo.push((t, 0));
                }
            }
        }
    }
    true
}

/// Does every return give a 4-byte `float` in the vector register `r`
/// (set in the returning block to one: `v0 = fabsf(v0:4)`, `s0 = s0 *
/// s1`)? Not if `KIRE_FLOAT_RET_DOUBLE` (change 491: a `float` function
/// had been declared `double`, its callers reading all of d0).
pub(super) fn float4_result(f: &Func, r: u8, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) -> bool {
    if crate::switches::on("KIRE_FLOAT_RET_DOUBLE") {
        return false;
    }
    let four = |e: &Expr| match e {
        Expr::Call(c, _) => matches!(&**c, Callee::Named(n)
            if matches!(n.as_str(), "fabsf" | "sqrtf" | "__fused_maddf" | "__rsqrtss" | "__rcpss" | "__builtin_fmaxf" | "__builtin_fminf")
                || (n.starts_with("__rnd_") && n.ends_with('f'))),
        e => e.is_float() && e.width() == 4,
    };
    // (A call giving a `float` there, as a tail call or the last write:
    // SDL3's `SDL_truncf`, `b truncf`.)
    let call4 = |c: &Callee| {
        gives(c) == Some((Loc::Reg(r), 4)) && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF")
    };
    // (Where the value returned was given, in whatever block, through
    // copies: the return comes after the stack protector's check. A
    // `float` somewhere and nothing else known anywhere: nothing said of
    // what another function gives, or of what was there on entry. Change
    // 1008, `KIRE_FLOAT_RET_IN_BLOCK`.)
    if !crate::switches::on("KIRE_FLOAT_RET_IN_BLOCK") {
        let mut any = false;
        let mut seen: BTreeSet<(usize, u8)> = BTreeSet::new();
        let mut todo: Vec<(usize, usize, u8)> = Vec::new();
        for (bi, b) in f.blocks.iter().enumerate() {
            match b.stmts.last().map(|s| &s.kind) {
                Some(StmtKind::Return(None)) => todo.push((bi, b.stmts.len(), r)),
                Some(StmtKind::Call { callee, tail: true, .. }) => any |= call4(callee),
                _ => {}
            }
        }
        // (Each place once: a sign changed round a loop.)
        let mut done: BTreeSet<(usize, usize, u8)> = BTreeSet::new();
        while let Some((bi, end, reg)) = todo.pop() {
            if !done.insert((bi, end, reg)) {
                continue;
            }
            let b = &f.blocks[bi];
            let Some(si) = b.stmts[..end].iter().rposition(|s| s.defs().contains(&Loc::Reg(reg))) else {
                for &p in b.preds.iter().filter(|&&p| p < f.blocks.len()) {
                    if seen.insert((p, reg)) {
                        todo.push((p, f.blocks[p].stmts.len(), reg));
                    }
                }
                continue;
            };
            match &b.stmts[si].kind {
                StmtKind::Assign(_, Expr::Loc(Loc::Reg(q))) => todo.push((bi, si, *q)),
                StmtKind::Assign(_, Expr::Const(0, _)) => {}
                StmtKind::Assign(_, Expr::FConst(v, _)) if *v == 0.0 => {}
                StmtKind::Assign(_, e) if four(e) => any = true,
                // (Its sign changed, `xorps`, which compilers use for a
                // `double` too.)
                StmtKind::Assign(_, Expr::Call(c, args))
                    if matches!(&**c, Callee::Named(n) if matches!(n.as_str(),
                        "_mm_xor_ps" | "_mm_and_ps" | "_mm_or_ps" | "_mm_andnot_ps")) =>
                {
                    for a in args {
                        match a {
                            Expr::Loc(Loc::Reg(q)) => todo.push((bi, si, *q)),
                            a => any |= four(a),
                        }
                    }
                }
                StmtKind::Call { callee, ret: Some(l), .. } if *l == Loc::Reg(reg) => match gives(callee) {
                    Some((_, 4)) => any = true,
                    Some(_) => return false,
                    None => {}
                },
                StmtKind::Call { .. } => {}
                _ => return false,
            }
        }
        return any;
    }
    let mut any = false;
    for b in &f.blocks {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(None)) => {}
            Some(StmtKind::Call { callee, tail: true, .. }) => {
                if call4(callee) {
                    any = true;
                    continue;
                }
                return false;
            }
            _ => continue,
        }
        let last = b.stmts.iter().rev().find_map(|s| match &s.kind {
            StmtKind::Assign(Loc::Reg(d), e) if *d == r => Some(Some(Ok(e))),
            StmtKind::Call { callee, ret: Some(Loc::Reg(d)), .. } if *d == r => Some(Some(Err(callee))),
            _ if s.defs().contains(&Loc::Reg(r)) => Some(None),
            _ => None,
        });
        match last {
            Some(Some(Ok(e))) if four(e) => any = true,
            Some(Some(Err(c))) if call4(c) => any = true,
            _ => return false,
        }
    }
    any
}

/// AArch64: what a path leaves in q0 for the return is a `long double`
/// (`quads`), or what a callee that gives one gave. Change 1108.
fn quad_result(f: &Func, r: u8, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) -> bool {
    const W: u8 = crate::decompile::simplify::X87_W;
    if r != crate::decompile::arm64::V0 || f.conv != Conv::Aapcs64 {
        return false;
    }
    f.blocks.iter().any(|b| match b.stmts.last().map(|s| &s.kind) {
        Some(StmtKind::Call { tail: true, callee, .. }) => gives(callee) == Some((Loc::Reg(r), W)),
        Some(StmtKind::Return(None)) => {
            // (Up the blocks that lead to it, one before another.)
            let (mut b, mut seen) = (b, 0);
            loop {
                match b.stmts.iter().rev().find(|s| s.defs().contains(&Loc::Reg(r))).map(|s| &s.kind) {
                    Some(StmtKind::Assign(_, e)) => break e.is_float() && e.width() == W,
                    Some(StmtKind::Call { callee, .. }) => break gives(callee) == Some((Loc::Reg(r), W)),
                    Some(_) => break false,
                    None => {}
                }
                seen += 1;
                match b.preds.first() {
                    Some(&p) if seen < 16 => b = &f.blocks[p],
                    _ => break false,
                }
            }
        }
        _ => false,
    })
}

/// AArch64: every path's result in q0 is all 16 bytes of it (a loaded
/// `long double`, its high half set by `fmov v0.d[1], x1`, a call giving
/// one): the function returns 16 bytes, not a `double` (AArch64 libm's
/// `atanhl` returned its `__m128` as a `double`: 596 of the errors there).
/// Change 625, `KIRE_FLOAT16_RESULT_OFF`.
pub(super) fn float16_result(f: &Func, r: u8, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) -> bool {
    if r != crate::decompile::arm64::V0 || crate::switches::on("KIRE_FLOAT16_RESULT_OFF") {
        return false;
    }
    let sixteen = |e: &Expr| match e {
        Expr::Call(c, _) => matches!(&**c, Callee::Named(n) if n.starts_with("vsetq_lane_")),
        Expr::Load(_, 16, _) | Expr::Loc(Loc::Stack(_, 16)) => true,
        _ => false,
    };
    let mut any = false;
    for b in &f.blocks {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(None)) => {}
            // (A call's result passed on says nothing: its callee may be
            // declared otherwise, `__kernel_standard_l`.)
            // (Unless the callee gives 16 bytes there: `asinf128`'s only
            // returns are tail calls to `__asinl_finite`. Change 626,
            // `KIRE_FLOAT16_TAIL_OFF`.)
            Some(StmtKind::Call { tail: true, callee, .. }) => {
                if gives(callee) == Some((Loc::Reg(r), 16)) && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") {
                    any = true;
                }
                continue;
            }
            _ => continue,
        }
        #[allow(clippy::type_complexity)]
        fn find(b: &Block, r: u8) -> Option<Option<Result<&Expr, &Callee>>> {
            b.stmts.iter().rev().find_map(|s| match &s.kind {
                StmtKind::Assign(Loc::Reg(d), e) if *d == r => Some(Some(Ok(e))),
                StmtKind::Call { callee, ret: Some(Loc::Reg(d)), .. } if *d == r => Some(Some(Err(callee))),
                _ if s.defs().contains(&Loc::Reg(r)) => Some(None),
                _ => None,
            })
        }
        // (Nothing sets it in the block: up the blocks that lead to it,
        // all of them 16 bytes, `__extenddftf2`'s lone `ret` after `b.hi`,
        // `__kernel_standard_l`'s five calls meeting at one check. Change
        // 626, `KIRE_FLOAT16_TAIL_OFF`.)
        fn up(f: &Func, bi: usize, r: u8, hops: u32, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>, seen: &mut Vec<usize>) -> Option<bool> {
            if hops > 8 || seen.contains(&bi) {
                return None;
            }
            seen.push(bi);
            let b = &f.blocks[bi];
            match find(b, r) {
                Some(Some(Ok(e))) => Some(matches!(e, Expr::Load(_, 16, _) | Expr::Loc(Loc::Stack(_, 16)))
                    || matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n.starts_with("vsetq_lane_")))),
                Some(Some(Err(c))) => Some(gives(c) == Some((Loc::Reg(r), 16))),
                Some(None) => Some(false),
                None => {
                    if b.preds.is_empty() {
                        return None;
                    }
                    let mut all = true;
                    for &p in &b.preds {
                        match up(f, p, r, hops + 1, gives, seen) {
                            Some(true) => {}
                            _ => all = false,
                        }
                    }
                    Some(all)
                }
            }
        }
        let last = find(b, r);
        if last.is_none() && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") {
            let bi = f.blocks.iter().position(|x| std::ptr::eq(x, b)).unwrap_or(0);
            let mut seen = Vec::new();
            if up(f, bi, r, 0, gives, &mut seen) == Some(true) {
                any = true;
                continue;
            }
            return false;
        }
        match last {
            Some(Some(Ok(e))) if sixteen(e) => any = true,
            Some(Some(Err(c))) if gives(c) == Some((Loc::Reg(r), 16)) => any = true,
            Some(Some(Err(_))) => {}
            _ => return false,
        }
    }
    any
}

/// The function returns a `w`-byte value in `l`.
pub fn set_returns(f: &mut Func, l: Loc, w: u8) {
    let fret = f.ret_regs.1;
    // (MIPS's single $f0, ARM's s0: a float result too.)
    let single = single_result(f);
    f.returns = Some((l, w));
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Return(None) = s.kind {
                let e = if Some(l) == fret.map(Loc::Reg) || Some(l) == single {
                    Expr::Bits(Box::new(Expr::Loc(l)), w, true)
                } else if w < f.full {
                    Expr::trunc(Expr::Loc(l), w)
                } else {
                    Expr::Loc(l)
                };
                s.kind = StmtKind::Return(Some(e));
            }
        }
    }
}

/// A protected range and its clauses, for `try`/`__try` blocks.
#[derive(Clone, Debug, Default)]
pub struct TryRegion {
    pub begin: u64,
    pub end: u64,
    /// Structured exception handling (`__try`), not C++'s `try`.
    pub seh: bool,
    /// Each clause: as written (`catch (int)`, `__except
    /// (EXCEPTION_EXECUTE_HANDLER)`, `__finally`), and where its code is.
    pub clauses: Vec<(String, u64)>,
    /// For each clause, what it catches and where (a stack offset) the
    /// runtime puts it: `catch (eh::Error &var_10)`.
    pub objs: Vec<Option<(String, i64)>>,
    /// GCC's and Clang's: one landing pad for all the clauses, which tests
    /// a selector to choose one (this register), each clause's value.
    pub pad: Option<(u8, Vec<i64>)>,
    /// How many try blocks inside it share its first range (0: none):
    /// the outer of two over the same code opens first.
    pub level: usize,
}

/// Where the decompiler keeps a struct a function returns in two
/// registers (`STRUCT_LOCALS`), and those calls give it (the slots after).
pub const STRUCT_LOCALS: i64 = 0x5000_0000;

/// Each return: the registers' bytes stored in the result variable, which
/// is returned.
pub(super) fn struct_return(f: &mut Func, regs: &[Loc], places: &[(i64, u8, bool)], size: u8) {
    f.returns = Some((regs[0], places[0].1));
    f.returns2 = regs.get(1).map(|l| (*l, places[1].1));
    f.float_slots.extend(places.iter().filter(|x| x.2).map(|x| STRUCT_LOCALS + x.0));
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Return(None) = blk.stmts[i].kind {
                let addrs = blk.stmts[i].addrs.clone();
                blk.stmts[i].kind =
                    StmtKind::Return(Some(Expr::Loc(Loc::Stack(STRUCT_LOCALS, size))));
                for (l, &(o, w, fl)) in regs.iter().zip(places).rev() {
                    let v = Expr::Loc(*l);
                    blk.stmts.insert(
                        i,
                        Stmt {
                            kind: StmtKind::Assign(
                                Loc::Stack(STRUCT_LOCALS + o, w),
                                if fl {
                                    Expr::Bits(Box::new(v), w, true)
                                } else if w < 8 {
                                    Expr::trunc(v, w)
                                } else {
                                    v
                                },
                            ),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += regs.len();
            }
            i += 1;
        }
    }
}

/// RISC-V's 64-bit code: a callee's 32-bit result is in the register
/// widened by its sign, an `unsigned` one too, and the code after reads the
/// whole register: `if (f() < 0)` is `bltz a0`. Said here, where a variable
/// of 32 bits read whole would be widened with zeros, as x86-64 and AArch64
/// do it (`if ((int64_t)(uint32_t)a0 < 0)`, never true). Change 1112,
/// `KIRE_RISCV_RESULTS_UNSIGNED`.
pub fn widened_results(f: &mut Func, proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>) {
    use crate::decompile::proto::TKind;
    if f.conv != Conv::RiscV64 || crate::switches::on("KIRE_RISCV_RESULTS_UNSIGNED") {
        return;
    }
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            if let StmtKind::Call { callee, ret: Some(l @ Loc::Reg(0..32)), tail: false, .. } = &b.stmts[i].kind
                && let Some(p) = proto(callee)
                && matches!(p.ret.kind, TKind::Int | TKind::Uint)
                && p.ret.size == 4
            {
                let l = *l;
                let mut s = b.stmts[i].clone();
                s.kind = StmtKind::Assign(l, Expr::sext(Expr::trunc(Expr::Loc(l), 4), 4, 8));
                b.stmts.insert(i + 1, s);
                i += 1;
            }
            i += 1;
        }
    }
}

/// A call that returns a C struct in two registers: the result in a
/// variable of its type, the registers read from it after
/// (`st1 = val_num(c);`).
pub fn struct_results(f: &mut Func, proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>) {
    let mut n = 1;
    let (int, fret) = f.ret_regs;
    let full = f.full;
    let conv = f.conv;
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Call {
                callee,
                ret: ret @ Some(_),
                ret2,
                tail: false,
                hints,
                ..
            } = &mut blk.stmts[i].kind
                && let Some(p) = proto(callee).or_else(|| proto(&Callee::Addr(hints.compared?)))
                && p.ret_struct
                // (Three or four, AArch64's floating point aggregates: change
                // 1004.)
                && let regs = match p.ret_parts.len() {
                    3.. => part_regs(&p.ret_parts, int, fret, conv == Conv::Aapcs32),
                    _ => ret.iter().chain(ret2.iter()).copied().collect::<Vec<Loc>>(),
                }
                && let places = crate::decompile::proto::Proto::part_places(conv, &p.ret_parts, p.ret.size)
                && places.len() == regs.len()
            {
                // (32-bit ARM's and MIPS's 64-bit products are in the
                // fourth.)
                if n == 4 && full == 4 {
                    n += 1;
                }
                let at = STRUCT_LOCALS + 0x40 * n;
                n += 1;
                // (Two halves, as the registers are read after.)
                *ret = Some(Loc::Stack(at, places[0].1));
                *ret2 = places.get(1).map(|x| Loc::Stack(at + x.0, x.1));
                // (More: two halves that hold them all.)
                if places.len() > 2 {
                    let half = places[0].1 * 2;
                    *ret = Some(Loc::Stack(at, half));
                    *ret2 = Some(Loc::Stack(
                        at + i64::from(half),
                        places[2..].iter().map(|x| x.1).sum(),
                    ));
                }
                f.float_slots.extend(places.iter().filter(|x| x.2).map(|x| at + x.0));
                let addrs = blk.stmts[i].addrs.clone();
                for (k, (l, &(o, w, fl))) in regs.iter().zip(&places).enumerate() {
                    let v = Expr::Loc(Loc::Stack(at + o, w));
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind: StmtKind::Assign(*l, part_value(v, w, fl, full)),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += regs.len();
            }
            i += 1;
        }
    }
}

/// Two floats passed in one register, the first put there by an
/// instruction that keeps the rest of it (`movaps xmm0, [k]; cvtsi2ss
/// xmm0, ebx`: the second from the constant): both. A scalar's lifted form
/// says only the first; where all eight bytes go to a struct, the value the
/// register had before is needed too. Change 1003,
/// `KIRE_KEPT_LANES_OFF`.
pub fn kept_lanes(f: &mut Func) {
    if f.conv != Conv::SysV || crate::switches::on("KIRE_KEPT_LANES_OFF") {
        return;
    }
    // Where all eight bytes of a register go to a struct.
    let mut wanted: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let mut whole = |e: &Expr| {
                if let Expr::Bits(x, 8, true) = e
                    && let Expr::Loc(l @ Loc::Reg(_)) = **x
                {
                    wanted.push((bi, i, l));
                }
            };
            match &s.kind {
                StmtKind::Call { args, .. } => {
                    for a in args {
                        if let Expr::Call(c, parts) = a
                            && matches!(&**c, Callee::Named(n) if n.starts_with(STRUCT_ARG))
                        {
                            parts.iter().for_each(&mut whole);
                        }
                    }
                }
                StmtKind::Assign(Loc::Stack(o, 8), e) if *o >= STRUCT_LOCALS => whole(e),
                _ => {}
            }
        }
    }
    kept_over_packed(f, &wanted);
    // The last writes on the ways there: a scalar's, over what was there.
    let mut found: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (bi, i, l) in wanted {
        let mut seen: HashSet<usize> = HashSet::default();
        let mut work = vec![(bi, i)];
        while let Some((b, end)) = work.pop() {
            let last = |end: usize| (0..end).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l));
            match last(end) {
                Some(j) => {
                    if let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind
                        && e.is_float()
                        && e.width() == 4
                        && !matches!(e, Expr::Load(..) | Expr::FConst(..))
                        // (Not over zeros, `pxor xmm0, xmm0` just before.)
                        && !last(j).is_some_and(|k| {
                            matches!(&f.blocks[b].stmts[k].kind,
                                StmtKind::Assign(_, Expr::Const(0, _)) | StmtKind::Assign(_, Expr::FConst(0.0, _)))
                        })
                    {
                        found.insert((b, j));
                    }
                }
                None => {
                    for &p in &f.blocks[b].preds {
                        if seen.insert(p) {
                            work.push((p, f.blocks[p].stmts.len()));
                        }
                    }
                }
            }
        }
    }
    for (b, j) in found {
        if let StmtKind::Assign(l, e) = &mut f.blocks[b].stmts[j].kind {
            let v = std::mem::replace(e, Expr::Const(0, 4));
            *e = Expr::Call(Box::new(Callee::Named("_mm_move_ss".into())), vec![Expr::Loc(*l), v]);
        }
    }
}

/// The same where the register's other lanes come from work on all of them
/// and go on into more: `addps xmm1, xmm0; ...; addss xmm1, [k]; mulps xmm1,
/// xmm5`, a pair of `float`s one of which is moved, `ImVec2(x + 123, y) *
/// scale` in Dear ImGui's `ImFontAtlasGetMouseCursorTexData`, whose `y` was
/// lost. Change 1050, `KIRE_KEPT_LANES_SCALED_OFF`.
pub(super) fn kept_over_packed(f: &mut Func, given: &[(usize, usize, Loc)]) {
    if crate::switches::on("KIRE_KEPT_LANES_SCALED_OFF") {
        return;
    }
    fn reg(e: &Expr) -> Option<Loc> {
        match e {
            Expr::Bits(x, 8 | 16, _) => reg(x),
            Expr::Loc(l @ Loc::Reg(_)) => Some(*l),
            _ => None,
        }
    }
    let packed = |e: &Expr| {
        matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n)
            if ["_mm_add_ps", "_mm_sub_ps", "_mm_mul_ps", "_mm_div_ps", "_mm_min_ps", "_mm_max_ps", "_mm_cvtepi32_ps"].contains(&n.as_str())))
    };
    let mut wanted: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(_, args) = x
                        && packed(x)
                    {
                        wanted.extend(args.iter().filter_map(reg).map(|l| (bi, i, l)));
                    }
                });
            }
            if let StmtKind::Store(_, Expr::Bits(x, 8, true), 8) = &s.kind
                && let Some(l) = reg(x)
            {
                wanted.push((bi, i, l));
            }
        }
    }
    // Is what `l` holds before statement `i` all of a packed value's lanes
    // (in the same block; a scalar's written over it in between)?
    fn whole(f: &Func, packed: &dyn Fn(&Expr) -> bool, b: usize, i: usize, l: Loc, depth: u8) -> bool {
        let Some(j) = (0..i).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l)) else { return false };
        let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind else { return false };
        if packed(e) {
            return true;
        }
        if depth == 0 || matches!(e, Expr::Load(..) | Expr::FConst(..) | Expr::Const(..)) {
            return false;
        }
        match reg(e) {
            Some(m) => whole(f, packed, b, j, m, depth - 1),
            None => e.is_float() && e.width() == 4 && whole(f, packed, b, j, l, depth - 1),
        }
    }
    let mut found: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (b, mut i, mut l) in wanted {
        // (The struct's own are looked at after.)
        if given.contains(&(b, i, l)) {
            continue;
        }
        for _ in 0..8 {
            let Some(j) = (0..i).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l)) else { break };
            let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind else { break };
            if let Some(m) = reg(e) {
                (i, l) = (j, m);
                continue;
            }
            if !e.is_float() || e.width() != 4 || matches!(e, Expr::Load(..) | Expr::FConst(..)) || !whole(f, &packed, b, j, l, 8) {
                break;
            }
            found.insert((b, j));
            i = j;
        }
    }
    for (b, j) in found {
        if let StmtKind::Assign(l, e) = &mut f.blocks[b].stmts[j].kind {
            let v = std::mem::replace(e, Expr::Const(0, 4));
            *e = Expr::Call(Box::new(Callee::Named("_mm_move_ss".into())), vec![Expr::Loc(*l), v]);
        }
    }
}

/// A struct's part as the register that brings it holds it.
pub(super) fn part_value(v: Expr, w: u8, float: bool, full: u8) -> Expr {
    if float {
        Expr::Bits(Box::new(v), w, true)
    } else if w < full {
        Expr::Zext(Box::new(v), w, full)
    } else {
        v
    }
}

/// The callee name of a struct passed in registers, followed by its type:
/// `__struct val` with the registers as arguments.
pub const STRUCT_ARG: &str = "__struct ";

/// The callee name of a struct passed by its address (`Proto::by_address`),
/// followed by its type: `__structref SDL_GUID` with the address as the
/// argument.
pub const STRUCT_REF: &str = "__structref ";

/// Where a result in two registers (`ret_parts`) comes back: integer parts
/// in the integer return registers, floating point ones in the float
/// ones, in order.
pub fn pair_locs(p: &crate::decompile::proto::Proto, ret_reg: u8, fret_reg: Option<u8>, arm32: bool) -> Option<(Loc, Loc)> {
    match part_regs(&p.ret_parts, ret_reg, fret_reg, arm32)[..] {
        [a, b] => Some((a, b)),
        _ => None,
    }
}

/// The registers a result's parts come back in, in order (none where one
/// can't be told). `arm32`: `float`s in the singles, s0 on.
pub fn part_regs(parts: &[crate::decompile::proto::CType], ret_reg: u8, fret_reg: Option<u8>, arm32: bool) -> Vec<Loc> {
    let (mut ni, mut nf) = (0u8, 0u8);
    parts
        .iter()
        .map(|t| {
            let (r, n) = if t.is_float() {
                let first = if arm32 && t.size == 4 { crate::decompile::arm32::S0 } else { fret_reg? };
                (first + nf, &mut nf)
            } else {
                (int_ret_reg(ret_reg, ni, fret_reg), &mut ni)
            };
            *n += 1;
            Some(Loc::Reg(r))
        })
        .collect::<Option<Vec<Loc>>>()
        .unwrap_or_default()
}

/// The `k`th integer result register: rax, rdx (x0, x1 on AArch64).
/// (`fret`: the float result register, which tells AArch64's v0 from
/// x86's: x0 is register 0 as rax is.)
pub(super) fn int_ret_reg(ret_reg: u8, k: u8, fret: Option<u8>) -> u8 {
    match (ret_reg, k) {
        (_, 0) => ret_reg,
        (r, k) if fret == Some(crate::decompile::arm64::V0) => r + k,
        // x86: rax (0), then rdx (2).
        (crate::decompile::x86::RAX, _) => crate::decompile::x86::RDX,
        (r, k) => r + k,
    }
}

/// The function returns a second value in `l` (`w` bytes): each return
/// gives back both.
pub fn add_second_return(f: &mut Func, l: Loc, w: u8) {
    if f.returns.is_none() || f.returns2.is_some() {
        return;
    }
    let fret = f.ret_regs.1;
    f.returns2 = Some((l, w));
    let float =
        Some(l) == fret.map(Loc::Reg) || matches!(l, Loc::Reg(r) if crate::decompile::simplify::is_vec(r));
    let second = if float {
        Expr::Bits(Box::new(Expr::Loc(l)), w, true)
    } else if w < f.full {
        Expr::trunc(Expr::Loc(l), w)
    } else {
        Expr::Loc(l)
    };
    // (32-bit ARM and MIPS: r0:r1, v0:v1 are one 64-bit number, as
    // `long long` is returned.)
    let joined = pairs32(f.conv)
        && !float
        && w == 4
        && l == Loc::Reg(pair_second(f.conv, f.ret_regs.0))
        && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF");
    let big = f.big_endian;
    // (A call through a pointer just before the return: both are what it
    // gave, `return iter_->value();`. Change 1042,
    // `KIRE_POINTER_SECOND_RESULT_OFF`.)
    let two = match f.conv {
        Conv::SysV | Conv::Aapcs64 | Conv::RiscV64 => true,
        // (The halves of one number: change 1046.)
        Conv::Aapcs32 | Conv::O32 | Conv::RiscV32 => !crate::switches::on("KIRE_PAIR_READ_UNSAID"),
        _ => false,
    };
    if !float && two && !crate::switches::on("KIRE_POINTER_SECOND_RESULT_OFF") {
        for b in &mut f.blocks {
            let Some(r) = b.stmts.iter().rposition(|s| matches!(s.kind, StmtKind::Return(Some(_)))) else { continue };
            for s in b.stmts[..r].iter_mut().rev() {
                if let StmtKind::Call { callee, ret2: ret2 @ None, clobbers, .. } = &mut s.kind {
                    if matches!(callee, Callee::Ptr(_)) && clobbers.contains(&l) {
                        *ret2 = Some(l);
                    }
                    break;
                }
                if s.defs().contains(&l) || matches!(s.kind, StmtKind::Call { .. }) {
                    break;
                }
            }
        }
    }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Return(Some(e)) = &mut s.kind {
                let first = std::mem::replace(e, Expr::Const(0, 1));
                *e = if joined {
                    pair_of(big, first, second.clone())
                } else {
                    Expr::Call(Box::new(Callee::Named(PAIR.into())), vec![first, second.clone()])
                };
            }
        }
    }
}

/// A function returning a 64-bit number in two registers without a
/// prototype saying so (32-bit ARM, MIPS: what its callers read).
pub fn returns_joined_pair(f: &Func) -> bool {
    pairs32(f.conv)
        && f.proto.is_none()
        && matches!(f.returns2, Some((Loc::Reg(r), 4)) if r == pair_second(f.conv, f.ret_regs.0))
        && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF")
}

/// The function returns a second integer value (rdx after rax, x1 after
/// x0) when every path to a return sets it.
pub fn second_return(f: &mut Func) {
    let Some((Loc::Reg(r), _)) = f.returns else {
        return;
    };
    if Some(r) != Some(f.ret_regs.0) {
        return;
    }
    let l = Loc::Reg(if f.conv == Conv::GoAmd64 && r == crate::decompile::x86::RAX {
        crate::decompile::x86::RBX
    } else {
        int_ret_reg(r, 1, f.ret_regs.1)
    });
    if unset_on_some_path(f, l) {
        return;
    }
    let full = f.full;
    add_second_return(f, l, full);
}

/// 32-bit ARM, MIPS without a prototype: the function returns a 64-bit
/// number in r0:r1 (v0:v1) when every path to a return sets the second
/// register and some return gives back a pair it is plainly given: the two
/// words of a load (`ldrd r0, r1, [sp]`), or what a call returning a pair
/// left. Its callers may not read the second (an exported
/// `sqlite3_value_int64`, which had been `int32_t`). Change 611,
/// `KIRE_PAIR_BY_CODE_OFF`.
pub fn pair_by_code(f: &Func, callee_pair: &dyn Fn(&Callee) -> bool) -> bool {
    // (Part of the whole-program analysis's results for these machines:
    // off with it.)
    if !pairs32(f.conv)
        || f.proto.is_some()
        || f.returns2.is_some()
        || crate::switches::on("KIRE_PAIR_BY_CODE_OFF")
        || crate::switches::on("KIRE_ANALYSIS_ARM32_MIPS_OFF")
    {
        return false;
    }
    let first = Loc::Reg(f.ret_regs.0);
    let second = Loc::Reg(pair_second(f.conv, f.ret_regs.0));
    if !matches!(f.returns, Some((l, _)) if l == first) || unset_on_some_path(f, second) {
        return false;
    }
    let next_word = |a: &Expr, b: &Expr| -> bool {
        match (a, b) {
            (Expr::StackAddr(x), Expr::StackAddr(y)) => *y == *x + 4,
            (x, Expr::Bin(BinOp::Add, y, k, _)) if **y == *x && matches!(**k, Expr::Const(4, _)) => true,
            (Expr::Bin(BinOp::Add, x, k, _), Expr::Bin(BinOp::Add, y, m, _)) if x == y => {
                matches!((&**k, &**m), (Expr::Const(i, _), Expr::Const(j, _)) if *j == *i + 4)
            }
            _ => false,
        }
    };
    for b in &f.blocks {
        if !matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_))) {
            continue;
        }
        // (Back through blocks with one way in: the stack protector's
        // check between the load and the return.)
        let mut chain: Vec<&Stmt> = b.stmts.iter().rev().collect();
        let mut at = b;
        for _ in 0..4 {
            match at.preds.as_slice() {
                [p] if *p != 0 || f.blocks[*p].stmts.iter().any(|s| s.defs().contains(&second)) => {
                    at = &f.blocks[*p];
                    chain.extend(at.stmts.iter().rev());
                }
                _ => break,
            }
        }
        let (mut lo, mut hi): (Option<&Expr>, Option<&Expr>) = (None, None);
        // (The two halves of one 64-bit value: `r1 = (int32_t)(x >> 32);
        // r0 = (int32_t)x;`, a pair call's result kept whole.)
        let (mut whole_lo, mut whole_hi): (Option<&Expr>, Option<&Expr>) = (None, None);
        for s in chain {
            // (Read after it is set, before the return: a register used for
            // something else, a value copied through r0 and r1 (Lua's
            // `lua_copy`), not a result.)
            if !matches!(s.kind, StmtKind::Return(_)) {
                let u = s.uses();
                if (hi.is_none() && whole_hi.is_none() && u.contains(&second))
                    || (lo.is_none() && whole_lo.is_none() && u.contains(&first))
                {
                    break;
                }
            }
            if let StmtKind::Assign(l, Expr::Trunc(x, 4)) = &s.kind {
                if *l == second && hi.is_none() && whole_hi.is_none()
                    && let Expr::Bin(BinOp::Shr, y, k, 8) = &**x
                    && matches!(**k, Expr::Const(32, _))
                {
                    whole_hi = Some(&**y);
                    if whole_lo.is_some_and(|a| a == &**y) {
                        return true;
                    }
                    continue;
                }
                if *l == first && lo.is_none() && whole_lo.is_none() {
                    whole_lo = Some(&**x);
                    if whole_hi.is_some_and(|a| a == &**x) {
                        return true;
                    }
                    continue;
                }
            }
            match &s.kind {
                // (A call whose prototype returns a 64-bit number, the
                // last to set both: `__aeabi_d2lz`. Not any second
                // result: `__aeabi_uidivmod`'s remainder is none, and Lua's
                // `skip_sep` had become `int64_t`.)
                StmtKind::Call { callee, .. } if hi.is_none() && lo.is_none() && callee_pair(callee) => return true,
                StmtKind::Assign(l, Expr::Load(a, 4, false)) if *l == second && hi.is_none() => hi = Some(a),
                StmtKind::Assign(l, Expr::Load(a, 4, false)) if *l == first && lo.is_none() => lo = Some(a),
                _ => {
                    let d = s.defs();
                    if (hi.is_none() && d.contains(&second)) || (lo.is_none() && d.contains(&first)) {
                        break;
                    }
                }
            }
            if let (Some(a), Some(h)) = (lo, hi) {
                // (Little-endian: r0 the low word, at the lower address.)
                if (!f.big_endian && next_word(a, h)) || (f.big_endian && next_word(h, a)) {
                    return true;
                }
                break;
            }
        }
    }
    false
}

/// The functions whose second result (rdx after rax, x1 after x0) the
/// code reads after calling them.
pub fn second_result_reads(f: &Func) -> Vec<u64> {
    let second = Loc::Reg(
        if f.conv == Conv::GoAmd64 && f.ret_regs.0 == crate::decompile::x86::RAX {
            crate::decompile::x86::RBX
        } else {
            int_ret_reg(f.ret_regs.0, 1, f.ret_regs.1)
        },
    );
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                tail: false,
                clobbers,
                ..
            } = &s.kind
            else {
                continue;
            };
            // Only where the call is taken to change it.
            if !clobbers.contains(&second) {
                continue;
            }
            if read_after(f, bi, i, second) {
                out.push(*t);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The functions taken to return nothing (their calls give no result)
/// whose result the code reads after calling them: rax read before it is
/// written, though the call changes it.
pub fn unexpected_result_reads(f: &Func) -> Vec<u64> {
    let first = Loc::Reg(f.ret_regs.0);
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                tail: false,
                ret: None,
                clobbers,
                ..
            } = &s.kind
            else {
                continue;
            };
            if !clobbers.contains(&first) {
                continue;
            }
            if read_after(f, bi, i, first) {
                out.push(*t);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Is what a call (statement `i` of block `bi`) leaves in `l` read before
/// it is written, on some path? Only plain reads count: another call ends
/// the path.
pub(super) fn read_after(f: &Func, bi: usize, i: usize, l: Loc) -> bool {
    let mut seen = HashSet::default();
    let mut work = vec![(bi, i + 1)];
    while let Some((b, from)) = work.pop() {
        if seen.len() > 64 {
            return false;
        }
        let blk = &f.blocks[b];
        let mut open = true;
        let start = from.min(blk.stmts.len());
        for (j, x) in blk.stmts[start..].iter().enumerate() {
            // (Two writes on opposite conditions, `ite eq; moveq r1, #0;
            // andne r1, r2, #1`: written on every path, not read. Change
            // 719, `KIRE_OPPOSITE_WRITES_READ`.)
            if written_by_opposite_pair(f, b, start + j, l) {
                open = false;
                break;
            }
            // (What a call takes is a guess when it calls through a
            // pointer itself: all the argument registers.)
            // (One write on a condition that keeps it otherwise, `it ge;
            // movge r1, #0`: not a read; what it keeps goes on, and a read
            // of it after is found there. Change 719.)
            if !crate::switches::on("KIRE_OPPOSITE_WRITES_READ")
                && let StmtKind::Assign(d, Expr::Select(c, a, k)) = &x.kind
                && *d == l
                && **k == Expr::Loc(l)
                && a.count_loc(l) == 0
                && c.count_loc(l) == 0
            {
                continue;
            }
            let reads = match &x.kind {
                StmtKind::Call { .. } => false,
                // A write of its low part (`mov al, 1`: `rax = rax &
                // ~0xff | 1`) keeps the rest, it doesn't use the value.
                StmtKind::Assign(d, e) if *d == l && only_kept(e, l) => false,
                _ => stmt_uses(f, x).contains(&l),
            };
            if reads {
                return true;
            }
            if x.defs().contains(&l) || matches!(x.kind, StmtKind::Call { .. }) {
                open = false;
                break;
            }
        }
        if open {
            for &s in &blk.succs {
                if seen.insert(s) {
                    work.push((s, 0));
                }
            }
        }
    }
    false
}

/// Are statement `j` of block `b` and the next one two writes of `l` on
/// opposite conditions of the same flags, each keeping `l` otherwise (32-bit ARM's
/// `ite eq; moveq r1, #0; andne r1, r2, #1`, lifted `r1 = eq ? 0 : r1;
/// r1 = ne ? r2 & 1 : r1`)? Between them every path writes `l`, and
/// neither reads what was there: Thumb SQLite's `pagerWalFrames` had been
/// taken to read the second result of `walWriteOneFrame`, which became
/// `int64_t`, its high word what r1 held before a call. Change 719,
/// `KIRE_OPPOSITE_WRITES_READ`.
pub fn written_by_opposite_pair(f: &Func, b: usize, j: usize, l: Loc) -> bool {
    if crate::switches::on("KIRE_OPPOSITE_WRITES_READ") {
        return false;
    }
    let cond_write = |s: &Stmt| -> Option<(Cc, Expr)> {
        let StmtKind::Assign(d, Expr::Select(c, a, b)) = &s.kind else {
            return None;
        };
        let Expr::Cond(cc, fl) = &**c else {
            return None;
        };
        (*d == l && **b == Expr::Loc(l) && a.count_loc(l) == 0 && fl.count_loc(l) == 0)
            .then(|| (*cc, (**fl).clone()))
    };
    let stmts = &f.blocks[b].stmts;
    let Some((c1, f1)) = stmts.get(j).and_then(cond_write) else {
        return false;
    };
    // (The second in the same block, or, where the block ends there with
    // a plain jump, first in the one block it goes on to: the instructions
    // of an `ite` split across two (Thumb SQLite's `pagerWalFrames`). The
    // flags are the same on that way.)
    let rest: Vec<&Stmt> = stmts[j + 1..].iter().filter(|s| !matches!(s.kind, StmtKind::Nop)).collect();
    let second = match rest.as_slice() {
        [s, ..] if !matches!(s.kind, StmtKind::Jump(_)) => Some(*s),
        [] | [_] if f.blocks[b].succs.len() == 1 => f.blocks[f.blocks[b].succs[0]]
            .stmts
            .iter()
            .find(|s| !matches!(s.kind, StmtKind::Nop)),
        _ => None,
    };
    second.and_then(cond_write).is_some_and(|(c2, f2)| c2 == c1.negate() && f1 == f2)
}

/// Does `e` read `l` only as the bits a partial write keeps (`l & ~0xff`,
/// with the low bits cleared)?
pub(super) fn only_kept(e: &Expr, l: Loc) -> bool {
    let all = e.count_loc(l);
    let mut kept = 0;
    e.walk(&mut |x| {
        if let Expr::Bin(BinOp::And, a, m, _) = x
            && **a == Expr::Loc(l)
            && let Expr::Const(m, _) = **m
            && m & 0xff == 0
        {
            kept += 1;
        }
    });
    all > 0 && kept == all
}

/// The names of the parameters passed unchanged to a callee whose
/// parameter has one (`names(callee, k)`): the first call's, each name
/// once.
pub fn param_names(
    f: &Func,
    names: &dyn Fn(&Callee, usize) -> Option<String>,
) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = vec![None; f.params.len()];
    let mut taken: HashSet<String> = HashSet::default();
    let mut visit = |c: &Callee, args: &[Expr], out: &mut Vec<Option<String>>| {
        for (k, a) in args.iter().enumerate() {
            let mut a = a;
            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = a {
                a = x;
            }
            let Expr::Param(i, _) = a else { continue };
            let i = *i as usize;
            if i >= out.len() || out[i].is_some() {
                continue;
            }
            let Some(n) = names(c, k) else { continue };
            let ok = n.len() >= 2
                && n.len() <= 32
                && n.starts_with(|c: char| c.is_ascii_alphabetic())
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !(n.starts_with('a') && n[1..].chars().all(|c| c.is_ascii_digit()));
            if ok && taken.insert(n.clone()) {
                out[i] = Some(n);
            }
        }
    };
    for b in &f.blocks {
        for st in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &st.kind {
                visit(callee, args, &mut out);
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, args) = x {
                        visit(c, args, &mut out);
                    }
                });
            }
        }
    }
    if out.iter().all(Option::is_none) {
        out.clear();
    }
    out
}

/// The register holding a 64-bit number's second half after `r` (edx
/// after eax on x86, the next register elsewhere).
pub fn pair_second(conv: Conv, r: u8) -> u8 {
    if conv == Conv::Cdecl32 { crate::decompile::x86::RDX } else { r + 1 }
}

/// The callee name of a value given back in two registers: printed
/// `{a, b}`.
pub const PAIR: &str = "__pair";

/// 32-bit x86: a 64-bit integer, returned in edx:eax.
pub fn x86_pair64(conv: Conv, t: &crate::decompile::proto::CType) -> bool {
    conv == Conv::Cdecl32
        && pairs32(conv)
        && t.size == 8
        && !t.is_float()
        && !matches!(t.kind, crate::decompile::proto::TKind::Aggregate | crate::decompile::proto::TKind::Pointer)
}

/// What the prototype says the function returns, instead of what
/// `returns` worked out.
pub fn proto_returns(f: &mut Func) {
    use crate::decompile::proto::TKind;
    let Some(p) = f.proto.clone() else { return };
    make_void(f);
    if p.ret.is_void() {
        return;
    }
    let (ret, fret) = f.ret_regs;
    // ARM's hidden result pointer (x8; r0) comes back nowhere: what is
    // returned is what it points at, whatever the result register holds
    // (`return *a;`, `a` whatever was last in x0). Change 1004,
    // `KIRE_ARM_RESULT_IN_X0`.
    if p.returns_in_memory(f.conv)
        && matches!(f.conv, Conv::Aapcs64 | Conv::Aapcs32)
        && !crate::switches::on("KIRE_ARM_RESULT_IN_X0")
    {
        let full = f.full;
        for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(Expr::Param(0, full)));
            }
        }
        // (A jump on to another that returns so gives its result back.)
        f.returns = Some((Loc::Reg(ret), full));
        return;
    }
    if crate::decompile::proto::Proto::pair64(f.conv, &p.ret) || x86_pair64(f.conv, &p.ret) {
        pair_return(f);
        return;
    }
    // A C struct in registers (rax:rdx, xmm0, one of each): its bytes
    // written to a variable of its type, which is returned (`result.ptr =
    // p; return result;`).
    if p.ret_struct {
        let regs = part_regs(&p.ret_parts, ret, fret, f.conv == Conv::Aapcs32);
        let places = crate::decompile::proto::Proto::part_places(f.conv, &p.ret_parts, p.ret.size);
        if !regs.is_empty() && regs.len() == places.len() {
            struct_return(f, &regs, &places, p.ret.size.min(32) as u8);
            return;
        }
    }
    if let Some((a, b)) = pair_locs(&p, ret, fret, f.conv == Conv::Aapcs32) {
        let full = f.full;
        let width = |t: &crate::decompile::proto::CType| -> u8 {
            match t.size {
                1 | 2 | 4 | 8 => (t.size as u8).min(full),
                _ => full,
            }
        };
        set_returns(f, a, width(&p.ret_parts[0]));
        add_second_return(f, b, width(&p.ret_parts[1]));
        return;
    }
    // (`long double`, on x86-64's x87 stack: change 1045.)
    if p.ret.is_x87(f.conv) {
        let l = Loc::Reg(crate::decompile::simplify::FPU0);
        f.returns = Some((l, crate::decompile::simplify::X87_W));
        for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(Expr::Loc(l)));
            }
        }
        return;
    }
    if p.ret.is_float() {
        if let Some(r) = fret {
            // On the x87 stack, a double whatever the type.
            let w = if crate::decompile::simplify::is_fpu(r) {
                8
            } else if p.ret.is_quad(f.conv) {
                crate::decompile::simplify::X87_W
            } else {
                p.ret.size.clamp(4, 8) as u8
            };
            set_returns(f, Loc::Reg(r), w);
        }
        return;
    }
    let w = if p.returns_in_memory(f.conv) || p.ret.kind == TKind::Pointer {
        f.full
    } else {
        match p.ret.size {
            1 | 2 | 4 | 8 => (p.ret.size as u8).min(f.full),
            _ => f.full,
        }
    };
    set_returns(f, Loc::Reg(ret), w);
}

/// Two 32-bit halves as one 64-bit number: `first` in the lower register
/// (r0, v0, a2), which holds the high half on a big-endian machine.
pub fn pair_of(big_endian: bool, first: Expr, second: Expr) -> Expr {
    if big_endian {
        Expr::pair(second, first)
    } else {
        Expr::pair(first, second)
    }
}

/// A function returning a 64-bit number in two registers (32-bit ARM's
/// r0:r1, MIPS's v0:v1): each return gives back the two as one.
pub(super) fn pair_return(f: &mut Func) {
    let r = f.ret_regs.0;
    let (a, b) = (Loc::Reg(r), Loc::Reg(pair_second(f.conv, r)));
    f.returns = Some((a, 4));
    f.returns2 = Some((b, 4));
    let v = pair_of(f.big_endian, Expr::Loc(a), Expr::Loc(b));
    for blk in &mut f.blocks {
        for s in &mut blk.stmts {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(v.clone()));
            }
        }
    }
}

/// A call of a function returning a 64-bit number in two registers
/// (32-bit ARM, MIPS): the result in a variable, the registers its
/// halves after (`n = f(); r0 = (int32_t)n; r1 = (int32_t)(n >> 32);`).
pub fn pair_results(f: &mut Func, proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>) {
    if !pairs32(f.conv) {
        return;
    }
    let r = f.ret_regs.0;
    let r2 = pair_second(f.conv, r);
    let big = f.big_endian;
    let mut n = 1;
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Call {
                callee,
                ret: ret @ Some(Loc::Reg(_)),
                ret2,
                tail: false,
                ..
            } = &mut blk.stmts[i].kind
                && *ret == Some(Loc::Reg(r))
                && match proto(callee) {
                    Some(p) => crate::decompile::proto::Proto::pair64(f.conv, &p.ret) || x86_pair64(f.conv, &p.ret),
                    // (What the analysis found it returns: both, read.)
                    None => {
                        *ret2 == Some(Loc::Reg(r2))
                            && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF")
                    }
                }
            {
                let at = PAIR_LOCALS + 0x10 * n;
                n += 1;
                *ret = Some(Loc::Stack(at, 8));
                *ret2 = None;
                let v = Expr::Loc(Loc::Stack(at, 8));
                let lo = Expr::trunc(v.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
                let (a, b) = if big { (hi, lo) } else { (lo, hi) };
                let addrs = blk.stmts[i].addrs.clone();
                for (k, (reg, e)) in [(r, a), (r2, b)].into_iter().enumerate() {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind: StmtKind::Assign(Loc::Reg(reg), e),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 2;
            }
            i += 1;
        }
    }
}

/// The parameters the function returns as they came, on some path
/// (`return a1;`, `return x ? a1 : 0;`): see `Summary::returned`.
pub fn returned_params(f: &Func) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let StmtKind::Return(Some(e)) = &st.kind else {
            continue;
        };
        let p = match e {
            Expr::Param(i, w) if *w == f.full => Some(*i),
            Expr::Select(_, a, b) => match (&**a, &**b) {
                (Expr::Param(i, w), _) | (_, Expr::Param(i, w)) if *w == f.full => Some(*i),
                _ => None,
            },
            _ => None,
        };
        if let Some(i) = p
            && let Ok(i) = u8::try_from(i)
            && !out.contains(&i)
        {
            out.push(i);
        }
    }
    out.sort_unstable();
    out
}

/// A block that only returns a value, jumped to from several places (the
/// compiler's one way out: `result = 10; break; ... return result;`): the
/// return copied onto each jump to it, so each way returns its own value
/// (`return 10;`), as the source most often has it (a `case` that returns,
/// an early `return`). Whether anything was copied.
pub fn copy_value_returns(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_RETURN_COPY_OFF") {
        return false;
    }
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let blk = &f.blocks[b];
        // (Three ways in at least: with two, `if (n > 0) { ... } else s =
        // 0; return s;` is the source's one return as often as not.)
        if b == 0 || blk.preds.len() < 3 || !blk.succs.is_empty() {
            continue;
        }
        let mut real = blk
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop));
        let ret = match (real.next(), real.next()) {
            (Some(s), None) if matches!(s.kind, StmtKind::Return(Some(_))) => s.clone(),
            _ => continue,
        };
        let start = blk.start;
        let preds = blk.preds.clone();
        // (Every way that jumps to it: one left with the block would be
        // where other ways, tests chained with `||`, still go, apart
        // from the copies; nothing left, the block is no longer reached.)
        let skip = usize::from(crate::switches::on("KIRE_RETURN_COPY_KEEP_ONE"));
        for &p in &preds[skip..] {
            let pb = &f.blocks[p];
            if p == b || pb.succs.len() != 1 || pb.succs[0] != b {
                continue;
            }
            let Some(last) = pb
                .stmts
                .iter()
                .rposition(|s| !matches!(s.kind, StmtKind::Nop))
            else {
                continue;
            };
            if !matches!(pb.stmts[last].kind, StmtKind::Jump(a) if a == start) {
                continue;
            }
            // (Not an arm of an `if` whose other way is the return itself,
            // or another block that goes straight on to it: `if (sz != 0)
            // top++; return sz;`, `if (f != 0) r = f(); return r;` and `if
            // (n != 0) t = t / n; else t = 0; return t;` (`return n ? t / n
            // : 0;`) go on to it.)
            let arm_of_if = pb.preds.len() == 1 && {
                let qi = pb.preds[0];
                let q = &f.blocks[qi];
                q.succs.len() == 2
                    && q.succs.iter().all(|&o| {
                        o == p || o == b || f.blocks[o].preds == [qi] && f.blocks[o].succs == [b]
                    })
            };
            if arm_of_if {
                continue;
            }
            let pb = &mut f.blocks[p];
            let mut r = ret.clone();
            r.addrs.extend(pb.stmts[last].addrs.iter().copied());
            pb.stmts[last] = r;
            pb.succs.clear();
            f.blocks[b].preds.retain(|&q| q != p);
            changed = true;
        }
        // (No way left in: the block is gone, every way has its copy.)
        if f.blocks[b].preds.is_empty() {
            f.blocks[b].stmts.clear();
        }
    }
    changed
}

/// A function without a prototype that returns a struct through memory
/// its caller gives (x86-64, either convention): the struct's size. The
/// calling convention's contract (run on the parameters `params` found):
/// the first parameter, the hidden pointer, given back as the result on
/// every return; nothing read through it, only stored at fixed offsets
/// (or given on as another such function's hidden pointer, `return
/// g(...)`, or cleared by `memset(p, 0, n)`); and more bytes than the
/// convention returns in registers (16 on x86-64 System V, 8 on Win64).
/// `callee`: another function's size where it returns one so.
pub fn ret_mem_blind(f: &Func, callee: &dyn Fn(&Callee) -> Option<u32>) -> Option<u32> {
    if f.proto.is_some() || crate::switches::on("KIRE_RET_MEM_FIND_OFF") {
        return None;
    }
    let limit = match f.conv {
        Conv::SysV => 16,
        Conv::Win64 => 8,
        _ => return None,
    };
    let (int_regs, _) = crate::decompile::arg_reg_lists(f.conv);
    if f.params.first().map(|p| p.0) != Some(Loc::Reg(*int_regs.first()?)) {
        return None;
    }
    let p0 = |e: &Expr| matches!(e, Expr::Param(0, w) if *w == f.full);
    let mentions = |e: &Expr| {
        let mut m = false;
        e.walk(&mut |x| m |= matches!(x, Expr::Param(0, _)));
        m
    };
    // The offset from the hidden pointer an address is at.
    let offset = |a: &Expr| -> Option<i64> {
        match a {
            e if p0(e) => Some(0),
            Expr::Bin(BinOp::Add, x, c, _) if p0(x) => match **c {
                Expr::Const(k, _) => Some(k as i64),
                _ => None,
            },
            _ => None,
        }
    };
    let mut end: i64 = 0;
    let mut returns = 0;
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Store(a, v, w) => {
                if mentions(v) {
                    return None;
                }
                if mentions(a) {
                    let o = offset(a)?;
                    if o < 0 {
                        return None;
                    }
                    end = end.max(o + *w as i64);
                }
            }
            StmtKind::Return(Some(e)) => {
                if !p0(e) {
                    return None;
                }
                returns += 1;
            }
            StmtKind::Return(None) => return None,
            // (Copied to a register: what it holds is read as the
            // parameter.)
            StmtKind::Assign(Loc::Reg(_), e) if p0(e) => {}
            StmtKind::Call { callee: c, args, .. } => {
                let mut rest = args.iter();
                if let Some(first) = args.first()
                    && p0(first)
                {
                    rest.next();
                    if let Some(n) = callee(c) {
                        end = end.max(n as i64);
                    } else if let Callee::Named(name) = c
                        && matches!(name.as_str(), "memset" | "__memset_chk")
                        && let Some(Expr::Const(n, _)) = args.get(2)
                        && matches!(args.get(1), Some(Expr::Const(0, _)))
                    {
                        end = end.max(*n as i64);
                    } else {
                        return None;
                    }
                }
                if rest.any(&mentions) {
                    return None;
                }
                if let Callee::Ptr(t) = c
                    && mentions(t)
                {
                    return None;
                }
            }
            _ => {
                for e in st.exprs() {
                    if mentions(e) {
                        return None;
                    }
                }
            }
        }
    }
    (returns > 0 && end > limit && end <= 0x10000).then_some(end as u32)
}

/// The decompiler's own stand-ins for instructions that give no result
/// (`rep movsd` as `__movs4`, `fldcw` as `__x87_setcw`): calls nothing
/// returns from.
pub(crate) fn no_result_stand_in(n: &str) -> bool {
    ["__movs", "__stos", "__back_", "__writefs", "__writegs"]
        .iter()
        .any(|p| n.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())))
        // (AArch64's stores too, `vst2q_u32(p, a, b)`: change 1009.)
        || (n.starts_with("vst")
            && crate::decompile::neon::helper(n).is_some()
            && !crate::switches::on("KIRE_ARM64_FLOAT_LANES_AS_ASM"))
        || matches!(
            n,
            "__x87_setcw" | "__x87_clex" | "__setmxcsr" | "__writeeflags" | "__fastfail" | "__debugbreak" | "__halt"
        )
}
