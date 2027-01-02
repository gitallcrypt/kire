//! What a function takes and changes, for its callers (`Summary`).

use super::*;

/// What a function takes and changes, as its callers see it.
#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    /// Argument registers it reads (a count, in order).
    pub args: usize,
    /// Registers it may change.
    pub clobbers: Vec<Loc>,
    /// Where it returns a value (none: it returns nothing).
    pub ret: Option<Loc>,
    /// Where it returns a second value (rdx after rax: a pair).
    pub ret2: Option<Loc>,
    /// It never returns: every path ends in a call that doesn't.
    pub noreturn: bool,
    /// What the code says the parameters are (see `infer_param_types`).
    pub param_types: Vec<Option<crate::decompile::proto::CType>>,
    /// What it returns, when that is one of its typed parameters.
    pub ret_type: Option<crate::decompile::proto::CType>,
    /// Passed as a callback of this function pointer type (to `qsort`,
    /// `pthread_create`): its prototype.
    pub callback: Option<crate::decompile::proto::CType>,
    /// It takes a variable number of arguments after its `args` (its
    /// prologue saves the remaining argument registers next to the ones
    /// on the stack, to walk them as a `va_list`): callers pass what they
    /// set up.
    pub variadic: bool,
    /// The stack slots of arguments it reads (4 bytes on 32-bit x86, else
    /// 8): what a call passes it there, and what a jump to it passes on
    /// of its caller's (none: not known, from an earlier version).
    pub stack_args: Option<usize>,
    /// 32-bit x86: the registers it takes arguments in, in order (`this`
    /// in ecx; see `x86_reg_params`). Elsewhere `args` counts them.
    pub regs: Vec<u8>,
    /// Vector argument registers it reads (a count, in order: xmm0..,
    /// v0..), where they are counted apart from the integer ones (not
    /// Win64): `double` arguments a caller passes.
    pub fargs: usize,
    /// Win64: the argument positions (0 to 3) it takes in a vector
    /// register, xmm0 to xmm3 by position, counted in `args`: `lua_pushnumber(L,
    /// n)` reads rcx and xmm1. (Change 779.)
    pub wfloats: Vec<u8>,
    /// It returns memory it allocates (`xmalloc(n)`, `CRYPTO_zalloc(n,
    /// file, line)`): the parameter giving its size in bytes, and the one
    /// it is multiplied by (`calloc`'s count), if any.
    pub alloc: Option<(u8, Option<u8>)>,
    /// It returns only a byte (`setne al; ret`, the rest of the register
    /// left as it was): its result's width in bits, where that is less
    /// than the register's.
    pub ret_bits: Option<u8>,
    /// The parameters it returns as they came, on some path (`if (ctx ==
    /// NULL) ...; return ctx;`): what a caller does with the result it
    /// may do with what it passed (see `returned_params`).
    pub returned: Vec<u8>,
    /// Its parameters' names without debug information: those of the
    /// library functions (or the binary's, named so in turn) it passes them
    /// to unchanged (`path` passed to `fopen`): what its callers' arguments
    /// are named after too.
    pub param_names: Vec<Option<String>>,
    /// The global object every caller passes as its first argument
    /// (`Loader_Extract(&g_loader)`): a method's `this` that is always
    /// that object, whose vtable then says what its virtual calls call.
    pub this_global: Option<u64>,
    /// Its parameters' names from its callers, where nothing names them
    /// otherwise: what most of the callers that pass something named
    /// there call it (`fp` from `fp = fopen(...)`, or a parameter of
    /// theirs named so in turn). Worked out after the analysis
    /// (`analysis::caller_names`): no other summary depends on it, and
    /// its callers don't name their arguments after it. Change 932.
    pub names_down: Vec<Option<String>>,
    /// 32-bit ARM and MIPS without a prototype: the parameters that are
    /// one 64-bit number in a pair of registers (`pair_params`), by the
    /// first register's number; and whether the register before the pair
    /// is the calling convention's padding (r1 before r2:r3, read by
    /// nothing): no parameter. Its parameters and its callers' arguments
    /// are then one for each pair (`param_types` numbered so).
    pub pairs64: Vec<u8>,
    pub pad: bool,
    /// It returns a struct of this many bytes through memory its caller
    /// gives (its first parameter the hidden pointer: `ret_mem_blind`).
    pub ret_mem: Option<u32>,
    /// Argument registers before the last it reads that it never reads
    /// (by position): what a caller leaves there needn't be set (clang
    /// leaves an argument no callee reads unset: `ossl_quic_conn_get_net_rbio`
    /// calls `quic_raise_non_normal_error(NULL, <rsi as it came>, 210,
    /// ...)`), see `unread_args`.
    pub unread: Vec<u8>,
    /// The vector argument registers (by position, among the `fargs`)
    /// it reads only as a 4-byte `float` (see `float_width`): what a
    /// caller's declaration of it says, so a `float` isn't promoted to a
    /// `double` the callee reads the low half of (change 491).
    pub floats4: Vec<u8>,
    /// The vector argument registers (among the `fargs`) it takes whole,
    /// 16 bytes (AArch64's `long double`, `float_width`): a caller's
    /// `double` given there made a vector (change 625).
    pub floats16: Vec<u8>,
    /// The stack argument slots (by position, as `stack_args` counts
    /// them) it reads wider than a slot from there: one argument (a
    /// 16-byte struct, an `__int128`), not the two that a 16-byte store to
    /// the slots before a call would otherwise be (change 758).
    pub stack_whole: Vec<u8>,
}

pub fn summary(f: &Func, callee: &dyn Fn(u64) -> Option<Summary>) -> Summary {
    let callee_fn = callee;
    let (live_in, _) = liveness(&low_writes_whole(f));
    let mut args = 0;
    if let Some(entry) = live_in.first() {
        for (k, r) in f.arg_regs.iter().enumerate() {
            if entry.contains(&Loc::Reg(*r)) {
                args = k + 1;
            }
        }
        if stack_args_take_all_regs(f, entry) {
            args = args.max(f.arg_regs.len());
        }
    }
    // Vector arguments, as `params_with` takes them (not a variadic
    // function's saved ones: al holds how many there are).
    let mut fargs = 0;
    if let Some(entry) = live_in.first()
        && !matches!(
            f.conv,
            Conv::Win64 | Conv::Cdecl32 | Conv::GoAmd64 | Conv::GoArm64
        )
        && !(f.conv == Conv::SysV && al_counts_vectors(f, entry))
    {
        let (_, float_regs) = crate::decompile::arg_reg_lists(f.conv);
        let saved = variadic_saves_vectors(f, entry);
        for (k, r) in float_regs.iter().enumerate() {
            if entry.contains(&Loc::Reg(*r)) && !saved.contains(r) {
                fargs = k + 1;
            }
        }
        // (ARM's singles: as many as `params` takes.)
        if arm_singles(f.conv) {
            let v = arm_vfp_params(f, entry);
            if v.iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= crate::decompile::arm32::S0)) {
                fargs = v.len();
            }
        }
    }
    // (Win64: a vector register read at entry is the argument in its
    // position, xmm0 to xmm3 as rcx to r9: mingw Lua's `lua_pushnumber(L,
    // n)`, `movsd [rax-0x10], xmm1`, taking `L` alone at its calls, "1 of
    // 2"; MSVC SDL3's `SDL_sRGBfromLinear(v)` none. Change 779,
    // `KIRE_WIN64_FLOAT_ARGS_OFF`.)
    let mut wfloats: Vec<u8> = Vec::new();
    if let Some(entry) = live_in.first()
        && f.conv == Conv::Win64
        && !crate::switches::on("KIRE_WIN64_FLOAT_ARGS_OFF")
    {
        let (int_regs, float_regs) = crate::decompile::arg_reg_lists(f.conv);
        for (k, r) in float_regs.iter().enumerate().take(4) {
            if entry.contains(&Loc::Reg(*r)) && !entry.contains(&Loc::Reg(int_regs[k])) {
                wfloats.push(k as u8);
                args = args.max(k + 1);
            }
        }
    }
    if let Some(m) = f.max_args {
        args = args.min(m);
        wfloats.retain(|k| (*k as usize) < m);
    }
    let floats4: Vec<u8> = {
        let (_, float_regs) = crate::decompile::arg_reg_lists(f.conv);
        float_regs
            .iter()
            .take(fargs)
            .enumerate()
            .filter(|(_, r)| match f.params.iter().find(|(l, _)| *l == Loc::Reg(**r)) {
                Some((_, w)) => *w == 4,
                // (Before the parameters are found: as they would be.)
                None => f.params.is_empty() && float_width(f, **r) == 4,
            })
            .map(|(k, _)| k as u8)
            .collect()
    };
    let floats16: Vec<u8> = {
        let (_, float_regs) = crate::decompile::arg_reg_lists(f.conv);
        float_regs
            .iter()
            .take(fargs)
            .enumerate()
            .filter(|(_, r)| match f.params.iter().find(|(l, _)| *l == Loc::Reg(**r)) {
                Some((_, w)) => *w == 16,
                None => f.params.is_empty() && float_width(f, **r) == 16,
            })
            .map(|(k, _)| k as u8)
            .collect()
    };
    // (ARM's singles: the positions among the parameters `arm_vfp_params`
    // gives, or would, that are singles.)
    let floats4 = match live_in.first() {
        Some(entry) if arm_singles(f.conv) => {
            let v: Vec<(Loc, u8)> = if f.params.is_empty() {
                arm_vfp_params(f, entry)
            } else {
                f.params
                    .iter()
                    .filter(|(l, _)| matches!(l, Loc::Reg(r) if *r >= crate::decompile::arm32::D0))
                    .copied()
                    .collect()
            };
            if v.iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= crate::decompile::arm32::S0)) {
                v.iter()
                    .enumerate()
                    .filter(|(_, (l, w))| *w == 4 || matches!(l, Loc::Reg(r) if *r >= crate::decompile::arm32::S0))
                    .map(|(k, _)| k as u8)
                    .collect()
            } else {
                floats4
            }
        }
        _ => floats4,
    };
    // (The ones before the last it reads that it doesn't.)
    let unread: Vec<u8> = match live_in.first() {
        Some(entry) if f.proto.is_none() => (0..args)
            .filter(|&k| f.arg_regs.get(k).is_some_and(|r| !entry.contains(&Loc::Reg(*r))))
            .map(|k| k as u8)
            .collect(),
        _ => Vec::new(),
    };
    let mut stack_args = 0;
    let mut stack_whole: Vec<u8> = Vec::new();
    let (first, step) = match f.conv {
        Conv::Cdecl32 => (4i64, 4i64),
        Conv::Win64 => (0x28, 8),
        Conv::SysV | Conv::GoAmd64 => (8, 8),
        Conv::Aapcs64 | Conv::GoArm64 | Conv::RiscV64 => (0, 8),
        Conv::Aapcs32 | Conv::RiscV32 => (0, 4),
        Conv::O32 => (16, 4),
    };
    if let Some(entry) = live_in.first() {
        for l in entry {
            if let Loc::Stack(o, w) = l
                && *o >= first
                && *o < first + step * 32
            {
                stack_args = stack_args.max(((*o - first + *w as i64 + step - 1) / step) as usize);
                if (*w as i64) > step && (*o - first) % step == 0 {
                    let k = ((*o - first) / step) as u8;
                    if !stack_whole.contains(&k) {
                        stack_whole.push(k);
                    }
                }
            }
        }
    }
    stack_whole.sort_unstable();
    let mut variadic = false;
    if f.proto.is_none()
        && let Some(entry) = live_in.first()
        && let Some(k) = variadic_fixed(f, entry)
    {
        args = k;
        variadic = true;
    }
    // 32-bit x86: the address of the stack past the arguments it reads
    // (`va_start`): it takes more.
    if f.conv == Conv::Cdecl32 && f.proto.is_none() {
        let past = first + step * stack_args as i64;
        let mut va = false;
        for b in &f.blocks {
            for st in &b.stmts {
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        va |=
                            matches!(x, Expr::StackAddr(o) if *o >= past && *o < first + step * 32);
                    });
                }
            }
        }
        variadic |= va;
    }
    let (abi, _) = crate::decompile::call_regs(f.conv);
    let mut clobbers: BTreeSet<Loc> = BTreeSet::new();
    // Only what happens on the way to a return matters to callers (a path
    // that ends in `__report_gsfailure()` doesn't come back).
    let n = f.blocks.len();
    let mut returns_from = vec![false; n];
    let mut work: Vec<usize> = (0..n)
        .filter(|&i| {
            match f.blocks[i]
                .stmts
                .iter()
                .rev()
                .find(|s| !matches!(s.kind, StmtKind::Nop))
                .map(|s| &s.kind)
            {
                Some(StmtKind::Return(_)) => true,
                // A tail call returns, unless to a function that doesn't.
                Some(StmtKind::Call {
                    tail: true, callee, ..
                }) => match callee {
                    Callee::Addr(t) => !callee_fn(*t).is_some_and(|c| c.noreturn),
                    Callee::Named(n) => !crate::decompile::is_noreturn(n),
                    Callee::Ptr(_) => true,
                },
                _ => false,
            }
        })
        .collect();
    while let Some(i) = work.pop() {
        if std::mem::replace(&mut returns_from[i], true) {
            continue;
        }
        work.extend(f.blocks[i].preds.iter().copied());
    }
    for (bi, b) in f.blocks.iter().enumerate() {
        if !returns_from[bi] {
            continue;
        }
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Call {
                    callee: Callee::Addr(t),
                    ..
                } => match callee(*t) {
                    Some(c) => clobbers.extend(c.clobbers.iter().copied()),
                    // Calling itself changes no more than it does (GCC's
                    // `-fipa-ra` keeps rdi across a call to a recursive
                    // function that leaves it).
                    None if f.blocks.first().is_some_and(|b| {
                        b.start == *t || matches!(&b.stmts[..], [Stmt { kind: StmtKind::Jump(x), .. }] if x == t)
                    }) => {}
                    None => clobbers.extend(abi.iter().copied()),
                },
                // (Its own list: the ABI's for a library function, none
                // for what an instruction does, `rep movsq` as `__movs8`;
                // GCC's `-fipa-ra` keeps values in r9-r11 across a call to
                // a function that copies so.)
                StmtKind::Call { clobbers: c, .. } => clobbers.extend(c.iter().copied()),
                StmtKind::Asm { .. } => clobbers.extend(abi.iter().copied()),
                _ => {}
            }
            // A call's own list is the ABI's; what it really changes was
            // added above.
            let defs = match &s.kind {
                StmtKind::Call { ret, .. } => ret.iter().copied().collect(),
                _ => s.defs(),
            };
            for d in defs {
                if let Loc::Reg(r) = d
                    && r != f.sp
                    && !f.preserved.contains(&r)
                {
                    clobbers.insert(d);
                }
            }
        }
    }
    Summary {
        args,
        clobbers: clobbers.into_iter().collect(),
        ret: f.returns.map(|r| r.0),
        ret2: f.returns2.map(|r| r.0),
        noreturn: never_returns(f, &|t| callee(t).is_some_and(|s| s.noreturn)),
        param_types: Vec::new(),
        ret_type: None,
        callback: None,
        variadic,
        stack_args: Some(stack_args),
        regs: x86_reg_params(f),
        fargs,
        wfloats,
        alloc: None,
        ret_bits: None,
        returned: Vec::new(),
        param_names: Vec::new(),
        this_global: None,
        names_down: Vec::new(),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
        unread,
        floats4,
        floats16,
        stack_whole,
    }
}

/// The functions the code tail-calls directly.
pub fn tail_callees(f: &Func) -> Vec<u64> {
    let mut out: Vec<u64> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.kind {
            StmtKind::Call {
                callee: Callee::Addr(t),
                tail: true,
                ..
            } => Some(*t),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// For each direct call: the callee and how many of its argument
/// registers the block sets before it, up to the last one set (since the
/// call before):
/// what callers say a function takes when its own code can't (it passes
/// on what came in to a function through a pointer).
/// With `more`, for saying it takes more than its own code reads (since
/// change 410): not a tail call's (`KIRE_ARGS_SET_TAIL_OFF`: as before),
/// as a jump on passes on what came in, set by its own callers, so says
/// only that it takes at least what it sets (OpenSSL's `ssl_hmac_update`,
/// `jmp EVP_MAC_update` with rsi and rdx as they came, counted 1); used
/// when at least three other calls vote (`passed_on`). For
/// saying it takes fewer, as before: a tail call setting only what the
/// callee needs says just that (32-bit ARM's `b sqlite3_free` with r1 and
/// r2 as they came). (Not what the blocks before a call at a block's
/// start set: on 32-bit ARM that is the stack protector's r2 and r3 too.)
pub fn args_set_at_calls(f: &Func, more: bool) -> Vec<(u64, u8)> {
    args_set(f, more, false, &|_| None)
}

/// ... and only those whose last value before the call nothing else
/// reads first: not a register used on the way and left (`mov rdx,
/// [rdi+0x470]; mov rdi, [rdx+0x120]; call pqueue_find`), for saying a
/// function with its own code takes more than it reads (see
/// `analysis::passed_on`). `takes`: how many argument registers a
/// function called reads, where known (a call after it reading one set
/// before it: change 780).
pub fn args_set_fresh(f: &Func, takes: &dyn Fn(u64) -> Option<usize>) -> Vec<(u64, u8)> {
    args_set(f, true, true, takes)
}

/// On 32-bit ARM and MIPS, the functions called directly with a
/// sign-extended number in the third and fourth argument registers: the
/// high one (the fourth, or on a big-endian machine the third) the low one
/// shifted right by 31 (`asr r3, r2, #31`), the low one not a constant,
/// as the block computes them before the call. A 64-bit parameter's pair
/// (`pair_params`: Lua's `lua_pushinteger(L, (lua_Integer)argc)`). Change
/// 757.
pub fn sign_extended_pairs(f: &Func) -> Vec<u64> {
    if !matches!(f.conv, Conv::Aapcs32 | Conv::O32) {
        return Vec::new();
    }
    let (int_regs, _) = crate::decompile::arg_reg_lists(f.conv);
    let (Some(&r2), Some(&r3)) = (int_regs.get(2), int_regs.get(3)) else {
        return Vec::new();
    };
    let (lo, hi) = if f.big_endian { (r3, r2) } else { (r2, r3) };
    let size = |e: &Expr| {
        let mut n = 0usize;
        e.walk(&mut |_| n += 1);
        n
    };
    let mut out = Vec::new();
    for b in &f.blocks {
        // Each register's value in terms of what the registers held at
        // the start of the block or after its last call (none: as then).
        let mut env: HashMap<Loc, Expr> = HashMap::default();
        for st in &b.stmts {
            match &st.kind {
                StmtKind::Call { callee, .. } => {
                    if let Callee::Addr(t) = callee {
                        let val = |r: u8| env.get(&Loc::Reg(r)).cloned().unwrap_or(Expr::Loc(Loc::Reg(r)));
                        let (l, h) = (val(lo), val(hi));
                        if !matches!(l, Expr::Const(..))
                            && matches!(&h, Expr::Bin(BinOp::Sar, a, c, _)
                                if **a == l && matches!(**c, Expr::Const(31, _)))
                            && !out.contains(t)
                        {
                            out.push(*t);
                        }
                    }
                    env.clear();
                }
                StmtKind::Assign(l, e) => {
                    let v = e.clone().map(&mut |x| match x {
                        Expr::Loc(r) if env.contains_key(&r) => env[&r].clone(),
                        x => x,
                    });
                    if size(&v) > 64 {
                        env.clear();
                    } else {
                        env.insert(*l, v);
                    }
                }
                _ => {
                    if !st.defs().is_empty() {
                        env.clear();
                    }
                }
            }
        }
    }
    out
}

pub(super) fn args_set(f: &Func, more: bool, fresh: bool, takes: &dyn Fn(u64) -> Option<usize>) -> Vec<(u64, u8)> {
    let tails = more && !crate::switches::on("KIRE_ARGS_SET_TAIL_OFF");
    let mut out = Vec::new();
    for b in &f.blocks {
        for (i, st) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                arg_regs,
                tail,
                ..
            } = &st.kind
            else {
                continue;
            };
            if *tail && tails {
                continue;
            }
            let mut set: HashSet<Loc> = HashSet::default();
            let mut seen: HashSet<Loc> = HashSet::default();
            let mut read: HashSet<Loc> = HashSet::default();
            // (Not a read: the flags an instruction sets from the register
            // it writes, Thumb's `movs r3, #0` being `r3 = 0; flags =
            // logic(r3)`: SQLite's 32-bit ARM `btreeGetPage(pBt, pgno,
            // ppPage, flags)`, called with `movs r3, #0` at most of its
            // calls, so set fresh at too few for the votes, "3 of 4" at
            // c769. Change 774, `KIRE_FRESH_FLAGS_READ_OFF`: a read.)
            let flags_read = crate::switches::on("KIRE_FRESH_FLAGS_READ_OFF");
            for s in b.stmts[..i].iter().rev() {
                if matches!(s.kind, StmtKind::Call { .. }) {
                    break;
                }
                if fresh {
                    for d in s.defs() {
                        if seen.insert(d) && !read.contains(&d) {
                            set.insert(d);
                        }
                    }
                    if flags_read || !matches!(s.kind, StmtKind::Assign(Loc::Flags, _)) {
                        read.extend(s.uses());
                    }
                } else {
                    set.extend(s.defs());
                }
            }
            // (Fresh: not a register the block reads after the call before
            // setting it again, the compiler knowing the callee leaves it:
            // MSVC x64 SDL3's `RemapButton(ctx, button)`, `mov r9d, eax;
            // shr r9d, 3; and r9b, 1; call RemapButton` with r9 for the
            // call after it, "4 of 2" at 36 calls since change 774. Change
            // 780, `KIRE_FRESH_READ_AFTER_OFF`.)
            if fresh && !crate::switches::on("KIRE_FRESH_READ_AFTER_OFF") {
                // (Its result is the call's after it; the registers it may
                // change otherwise, all a call's may until its summary
                // says, are what the compiler knows it leaves.)
                let mut left: HashSet<Loc> = set.clone();
                if let StmtKind::Call { ret, ret2, .. } = &st.kind {
                    for r in ret.iter().chain(ret2.iter()) {
                        left.remove(r);
                    }
                }
                left.remove(&Loc::Flags);
                for s in &b.stmts[i + 1..] {
                    if left.is_empty() {
                        break;
                    }
                    let mut uses = s.uses();
                    // (A call's arguments aren't found yet: those of a
                    // function called whose count is known.)
                    if let StmtKind::Call {
                        callee: Callee::Addr(t2),
                        arg_regs: regs2,
                        ..
                    } = &s.kind
                        && let Some(n2) = takes(*t2)
                    {
                        uses.extend(regs2.iter().take(n2).copied());
                    }
                    for u in uses {
                        if left.remove(&u) {
                            set.remove(&u);
                        }
                    }
                    for d in s.defs() {
                        left.remove(&d);
                    }
                }
            }
            // (Up to the last one set: the first is often passed on as
            // the caller's own, `ctx_verify(c, a, 3, b, 3)` with rdi as
            // it came.)
            let n = arg_regs.iter().rposition(|r| set.contains(r)).map_or(0, |k| k + 1);
            out.push((*t, n as u8));
        }
    }
    out
}

/// Does it jump on through a pointer nothing says the prototype of,
/// passing on what came in (`return ctx->meth->verify(ctx, a, b, c, d)`)?
/// How many arguments it takes is then not in its own code.
pub fn passes_on_through_pointer(f: &Func, known: &dyn Fn(&Callee) -> bool) -> bool {
    f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        matches!(&s.kind, StmtKind::Call { callee: c @ Callee::Ptr(_), tail: true, .. } if !known(c))
    })
}

/// Does it call through a pointer nothing says the prototype of, not
/// as its last act (`ctx->meth->freectx(ctx->algctx); free(ctx);`)? The
/// argument registers it doesn't set before such a call count as passed
/// on, as for a jump on (`passes_on_through_pointer`), and are often only
/// left from its callers: how many it takes is then for them to say too,
/// when fewer.
pub fn calls_through_pointer(f: &Func, known: &dyn Fn(&Callee) -> bool) -> bool {
    f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        matches!(&s.kind, StmtKind::Call { callee: c @ Callee::Ptr(_), tail: false, .. } if !known(c))
    })
}

/// Does it call through the link register (ARM's lr, AArch64's x30, MIPS's
/// ra)? Never a real call: code decoded in the wrong state (ARM read as
/// Thumb in a stripped copy: `r0 = lr(); return (sub_26ad8 + 0xa)(...)`).
/// Change 768.
pub fn calls_through_link_register(f: &Func) -> bool {
    let lr = match f.conv {
        Conv::Aapcs32 => crate::decompile::arm32::LR,
        Conv::Aapcs64 | Conv::GoArm64 => crate::decompile::arm64::LR,
        Conv::O32 => crate::decompile::mips::RA,
        Conv::RiscV32 | Conv::RiscV64 => crate::decompile::riscv::RA,
        _ => return false,
    };
    f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        matches!(&s.kind, StmtKind::Call { callee: Callee::Ptr(Expr::Loc(Loc::Reg(r))), .. } if *r == lr)
    })
}

/// 32-bit code whose 64-bit numbers are in pairs of registers: 32-bit
/// ARM's r0:r1, MIPS's v0:v1, 32-bit x86's edx:eax (since change 381;
/// `KIRE_X86_PAIRS64_OFF`: as before, eax only).
pub fn pairs32(conv: Conv) -> bool {
    matches!(conv, Conv::Aapcs32 | Conv::O32 | Conv::RiscV32)
        || (conv == Conv::Cdecl32 && !crate::switches::on("KIRE_X86_PAIRS64_OFF"))
}
