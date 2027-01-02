//! Calls: what a callee is, which registers and stack slots it is passed,
//! what a format string says it takes.

use super::*;

/// Does every path from the entry end in a call that doesn't return (and
/// none in a return, a tail call or a jump nothing is known about)?
pub fn never_returns(f: &Func, gone: &dyn Fn(u64) -> bool) -> bool {
    let mut ends_in_call = false;
    for bi in f.rpo() {
        let real: Vec<&Stmt> = f.blocks[bi]
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        // `RaiseException(0xE06D7363, ...)` (`_CxxThrowException`) or any call
        // with `EXCEPTION_NONCONTINUABLE` (`flags & 1 != 0`) never returns,
        // even when the compiler emits a dead epilogue `ret` after it.
        if real.iter().any(|s| {
            matches!(
                &s.kind,
                StmtKind::Call { callee: Callee::Named(n), args, .. }
                    if n.trim_start_matches('_').split('@').next() == Some("RaiseException")
                        && (matches!(args.first(), Some(Expr::Const(c, _)) if (*c as u32) == 0xe06d_7363)
                            || matches!(args.get(1), Some(Expr::Const(fl, _)) if fl & 1 != 0))
            )
        }) {
            ends_in_call = true;
            continue;
        }
        match real.last().map(|s| &s.kind) {
            // (A jump to a function that doesn't return, its `.cold` part
            // calling `abort`: Lua's `luaD_throw`, stripped, `jmp
            // luaD_throw.cold` last. Then neither does this.)
            Some(StmtKind::Call {
                tail: true,
                callee: Callee::Addr(t),
                ..
            }) if gone(*t) => {
                ends_in_call = true;
            }
            Some(StmtKind::Return(_)) | Some(StmtKind::Call { tail: true, .. }) => return false,
            Some(StmtKind::IndirectJump(_, ts)) if ts.is_empty() => return false,
            Some(StmtKind::NoReturn) => {
                // After a call (to a function that doesn't return, or a
                // trap): not code that couldn't be decoded.
                let n = real.len();
                // (A call right before the code runs off the function's end,
                // `luaD_throw(...)` calling itself last: the compiler knew
                // it doesn't come back.)
                let falls_off = n >= 3
                    && matches!(&real[n - 2].kind, StmtKind::Asm { text, .. } if text.starts_with("/* falls through"))
                    && matches!(real[n - 3].kind, StmtKind::Call { tail: false, .. });
                if !falls_off
                    && (n < 2 || !matches!(real[n - 2].kind, StmtKind::Call { tail: false, .. }))
                {
                    return false;
                }
                ends_in_call = true;
            }
            _ => {}
        }
    }
    ends_in_call
}

/// For each direct call with a result: the callee, and whether the result
/// is read before something else is written there. Tail calls count as
/// read (the caller may return the result).
/// What becomes of each call's result: 0 nothing reads it, 1 the code
/// reads it, 2 it only becomes this function's own result (a tail call,
/// or returned as it came: read only if this function's result is).
pub fn call_result_uses(f: &Func) -> Vec<(u64, u8, u8)> {
    // (A byte written into the register later, `setne al`, isn't a read
    // of the result.)
    let whole = low_writes_whole(f);
    let f = &whole;
    let (_, live_out) = liveness(f);
    // (The same, without the returns reading the result register.)
    let mut g = f.clone();
    g.returns = None;
    g.returns2 = None;
    for b in &mut g.blocks {
        for st in &mut b.stmts {
            if let StmtKind::Return(r) = &mut st.kind {
                *r = None;
            }
        }
    }
    let (_, live_noret) = liveness(&g);
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                ret: Some(r),
                tail,
                ..
            } = &s.kind
            else {
                continue;
            };
            if *tail {
                out.push((*t, 2, 8));
                continue;
            }
            let mut used = None;
            for (k, x) in b.stmts.iter().enumerate().skip(i + 1) {
                if stmt_uses(&g, &g.blocks[bi].stmts[k]).contains(r) {
                    used = Some(1);
                    break;
                }
                if stmt_uses(f, x).contains(r) {
                    used = Some(2);
                    break;
                }
                if x.defs().contains(r) {
                    used = Some(0);
                    break;
                }
            }
            // How much of it is read: 4 when every read before it is
            // written again, in the block, is of its low 32 bits (`test
            // eax, eax`; `mov [rbx], eax`), else the whole register.
            let mut width = 0;
            let mut written = false;
            for x in b.stmts.iter().skip(i + 1) {
                if stmt_uses(f, x).contains(r) {
                    width = width.max(read_width(x, r));
                }
                if x.defs().contains(r) {
                    written = true;
                    break;
                }
            }
            if !written && live_out[bi].contains(r) {
                width = 8;
            }
            out.push((
                *t,
                used.unwrap_or(if live_noret[bi].contains(r) {
                    1
                } else if live_out[bi].contains(r) {
                    2
                } else {
                    0
                }),
                width.max(1),
            ));
        }
    }
    out
}

/// Is a call's result in `l` (set by statement `si` of block `b`) read in
/// the block after it, before anything sets it again, and only as its low
/// 32 bits (a return aside)?
pub(super) fn read_as_32(b: &Block, si: usize, l: &Loc) -> bool {
    if crate::switches::on("KIRE_RET_READ32_OFF") {
        return false;
    }
    let mut seen = false;
    for x in &b.stmts[si + 1..] {
        if matches!(x.kind, StmtKind::Return(_)) {
            break;
        }
        if x.uses().contains(l) {
            if read_width(x, l) > 4 {
                return false;
            }
            seen = true;
        }
        if x.defs().contains(l) {
            break;
        }
    }
    seen
}

/// Is `e` read from a field of a struct that is written after it, in
/// its block, through the same pointer (`fs->lasttarget = fs->pc;
/// return fs->pc;`, Lua's `luaK_getlabel`, which returns it)?
pub(super) fn copied_within(b: &Block, si: usize, e: &Expr) -> bool {
    let inner = match e {
        Expr::Zext(x, ..) | Expr::Sext(x, ..) => &**x,
        x => x,
    };
    let base_of = |a: &Expr| match a {
        Expr::Bin(BinOp::Add, x, c, _) if matches!(**c, Expr::Const(..)) => (**x).clone(),
        x => x.clone(),
    };
    let Expr::Load(a, ..) = inner else { return false };
    let base = base_of(a);
    b.stmts[si + 1..].iter().any(|x| matches!(&x.kind, StmtKind::Store(sa, ..) if base_of(sa) == base))
}

/// Is the value just put in `l` (statement `si`) only stored after it in
/// its block, as itself and not into memory it points at, before a return
/// that doesn't read it on the way (`a2->f_c = result; return result;`,
/// OpenSSL's `AES_encrypt` storing the last word of its block)? Then it is
/// what was written, left in the register. Change 708, not if
/// `KIRE_RET_STORED_LEFTOVER_OFF`. (With `shared`, a frame its `__except`
/// blocks use too, a variable of the function's is kept there: `r = -2;
/// return r;`. Change 1065.)
pub(super) fn stored_leftover(b: &Block, si: usize, l: &Loc, shared: bool) -> bool {
    if crate::switches::on("KIRE_RET_STORED_LEFTOVER_OFF") {
        return false;
    }
    let mut seen = false;
    for x in &b.stmts[si + 1..] {
        if matches!(x.kind, StmtKind::Return(_)) {
            break;
        }
        if x.uses().contains(l) {
            match &x.kind {
                StmtKind::Store(a, v, _)
                    if a.count_loc(*l) == 0
                        && !(shared && matches!(a, Expr::StackAddr(_)))
                        && (matches!(v, Expr::Loc(y) if y == l)
                            || matches!(v, Expr::Trunc(y, _) if **y == Expr::Loc(*l))) => {}
                _ => return false,
            }
            seen = true;
        }
        if x.defs().contains(l) {
            break;
        }
    }
    seen
}

/// Is the value just put in `l` (statement `si`) only put in a vector
/// register after it in its block, which is then only stored: `rax =
/// node[1]; xmm0 = {rax, rax}; *(__m128*)(d + 48) = xmm0;` before a return?
/// Then it isn't the result. Change 1080, `KIRE_VECTOR_PARTS_RETURNED`.
pub(super) fn stored_in_vector(b: &Block, si: usize, l: &Loc) -> bool {
    if crate::switches::on("KIRE_VECTOR_PARTS_RETURNED") {
        return false;
    }
    let mut held: Vec<Loc> = vec![*l];
    let mut stored = false;
    for x in &b.stmts[si + 1..] {
        if matches!(x.kind, StmtKind::Return(_)) {
            break;
        }
        let reads = x.uses();
        let uses = held.iter().any(|h| reads.contains(h));
        if uses {
            match &x.kind {
                StmtKind::Store(a, Expr::Loc(v), 16) if v != l && held.contains(v) && held.iter().all(|h| a.count_loc(*h) == 0) => {
                    stored = true;
                }
                StmtKind::Assign(v @ Loc::Reg(r), _) if crate::decompile::simplify::is_vec(*r) => {
                    if !held.contains(v) {
                        held.push(*v);
                    }
                    continue;
                }
                _ => return false,
            }
        }
        let defs = x.defs();
        if defs.contains(l) {
            break;
        }
        held.retain(|h| !defs.contains(h));
    }
    stored
}

/// Is the pointer just loaded into `l` (statement `si`) only read or
/// written through later in its block (`rax = p->list; if (i < rax->n)`;
/// `p = L->top; p->value = v;`), before a return that doesn't set it
/// again (nor read it on the way: `p = a->b; if (!*p) ...; p->refs++;
/// return p;` returns it)? Then it is a leftover, not a result: SDL3's
/// `VULKAN_BindComputePipeline`, taken to return `pipeline->f_28`. Not
/// if `KIRE_RET_BASE_LEFTOVER_OFF`.
pub(super) fn base_leftover(b: &Block, si: usize, l: &Loc) -> bool {
    if crate::switches::on("KIRE_RET_BASE_LEFTOVER_OFF") {
        return false;
    }
    let is_base = |a: &Expr| match a {
        Expr::Loc(x) => x == l,
        Expr::Bin(BinOp::Add, x, c, _) => **x == Expr::Loc(*l) && matches!(**c, Expr::Const(..)),
        _ => false,
    };
    let mut seen = false;
    for x in &b.stmts[si + 1..] {
        if matches!(x.kind, StmtKind::Return(_)) {
            break;
        }
        if x.uses().contains(l) {
            let mut all = 0;
            let mut base = 0;
            for e in x.exprs() {
                all += e.count_loc(*l);
                e.walk(&mut |y| {
                    if let Expr::Load(a, ..) = y
                        && is_base(a)
                    {
                        base += 1;
                    }
                });
            }
            // (Written through too: `p = L->top; p->value = v; p->tt =
            // t;`, a stripped Lua's setters.)
            if let StmtKind::Store(a, ..) = &x.kind
                && is_base(a)
            {
                base += 1;
            }
            if all == 0 || base < all {
                return false;
            }
            seen = true;
        }
        if x.defs().contains(l) {
            break;
        }
    }
    seen
}

/// How many bytes of `l` a statement reads: the width of the narrowest
/// part when it reads only a low part of it (`Trunc`, or a store of
/// fewer bytes), else the whole register (8).
pub(super) fn read_width(s: &Stmt, l: &Loc) -> u8 {
    let reg = Expr::Loc(*l);
    let mut all = 0usize;
    let mut low = 0usize;
    let mut width = 0u8;
    if let StmtKind::Store(_, e, w) = &s.kind
        && *e == reg
        && *w <= 4
    {
        width = *w;
        low += 1;
    }
    for e in s.exprs() {
        e.walk(&mut |x| match x {
            Expr::Trunc(y, w) if **y == reg && *w <= 4 => {
                low += 1;
                width = width.max(*w);
            }
            Expr::Loc(y) if y == l => all += 1,
            _ => {}
        });
    }
    if all > 0 && all == low { width } else { 8 }
}

/// Calls through a pointer the binary holds to one of its functions, and
/// through a register given a function's address once, on entry, and
/// nothing else (`r12 = memchr; ... (*r12)(...)` in a loop): calls of that
/// function.
pub fn resolve_register_callees(f: &mut Func, code_at: &dyn Fn(&Expr) -> Option<u64>) {
    // A pointer in the binary that holds a function of it (a GOT slot in
    // position-independent code) is that function's address; calls
    // through it (`call [rip+f@GOT]`) are calls of it.
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            s.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Load(..) => match code_at(&x) {
                        Some(t) => Expr::Global(t),
                        None => x,
                    },
                    x => x,
                })
            });
            if let StmtKind::Call { callee, .. } = &mut s.kind
                && let Callee::Ptr(e) = callee
                && let Some(t) = code_at(e)
            {
                *callee = Callee::Addr(t);
            }
        }
    }
    let mut wanted: Vec<Loc> = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call {
                callee: Callee::Ptr(Expr::Loc(l @ Loc::Reg(_))),
                ..
            } = &s.kind
                && !wanted.contains(l)
            {
                wanted.push(*l);
            }
        }
    }
    for l in wanted {
        // Given exactly once, in the entry block, before any read there.
        let mut target = None;
        let mut ok = true;
        let mut read_first = false;
        for (bi, b) in f.blocks.iter().enumerate() {
            for s in &b.stmts {
                if bi == 0 && target.is_none() && s.uses().contains(&l) {
                    read_first = true;
                }
                if !s.defs().contains(&l) {
                    continue;
                }
                match &s.kind {
                    StmtKind::Assign(_, e)
                        if bi == 0 && target.is_none() && code_at(e).is_some() =>
                    {
                        target = code_at(e);
                    }
                    _ => ok = false,
                }
            }
        }
        let Some(g) = target.filter(|_| ok && !read_first) else {
            continue;
        };
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                if let StmtKind::Call { callee, .. } = &mut s.kind
                    && *callee == Callee::Ptr(Expr::Loc(l))
                {
                    *callee = Callee::Addr(g);
                }
            }
        }
    }
    // A register every path gives the same function's address before the
    // call (MIPS: `lw t9, %got(f)(gp)` in each block that jumps to a
    // shared `jalr t9`, often in the jump's delay slot).
    if crate::switches::on("KIRE_JOINED_CALLEES_OFF") {
        return;
    }
    let mut found: Vec<(usize, usize, u64)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let StmtKind::Call {
                callee: Callee::Ptr(Expr::Loc(l @ Loc::Reg(_))),
                ..
            } = &s.kind
                && let Some(t) = same_code_reaching(f, bi, si, *l, code_at)
            {
                found.push((bi, si, t));
            }
        }
    }
    for (bi, si, t) in found {
        if let StmtKind::Call { callee, .. } = &mut f.blocks[bi].stmts[si].kind {
            *callee = Callee::Addr(t);
        }
    }
}

/// The function's address every definition of `l` reaching statement `si`
/// of block `bi` gives it, when they all give the same one (none when one
/// path reaches the entry, or defines it some other way).
pub(super) fn same_code_reaching(
    f: &Func,
    bi: usize,
    si: usize,
    l: Loc,
    code_at: &dyn Fn(&Expr) -> Option<u64>,
) -> Option<u64> {
    let mut found: Option<u64> = None;
    let mut seen: HashSet<usize> = HashSet::default();
    let mut work: Vec<(usize, usize)> = vec![(bi, si)];
    while let Some((b2, end)) = work.pop() {
        let mut reached = false;
        for s2 in f.blocks[b2].stmts[..end].iter().rev() {
            if !s2.defs().contains(&l) {
                continue;
            }
            let t = match &s2.kind {
                StmtKind::Assign(d, e) if *d == l => code_at(e)?,
                _ => return None,
            };
            if found.is_some_and(|x| x != t) {
                return None;
            }
            found = Some(t);
            reached = true;
            break;
        }
        if reached {
            continue;
        }
        if b2 == 0 || f.blocks[b2].preds.is_empty() {
            return None;
        }
        for &p in &f.blocks[b2].preds {
            if seen.insert(p) {
                work.push((p, f.blocks[p].stmts.len()));
            }
        }
        if seen.len() > 256 {
            return None;
        }
    }
    found
}

/// Calls through a register just loaded from a fixed address (`ldr x8,
/// [x8, #9496]; br x8`): through that pointer, as `call [rip+x]` is.
pub fn fold_slot_callees(f: &mut Func) {
    for b in &mut f.blocks {
        let mut held: HashMap<Loc, u64> = HashMap::default();
        let mut loaded: HashMap<Loc, (u64, u8)> = HashMap::default();
        for s in &mut b.stmts {
            if let StmtKind::Call { callee, .. } = &mut s.kind
                && let Callee::Ptr(Expr::Loc(l)) = callee
                && let Some((slot, w)) = loaded.get(l)
            {
                *callee = Callee::Ptr(Expr::Load(Box::new(Expr::Global(*slot)), *w, false));
            }
            let (value, from) = match &s.kind {
                StmtKind::Assign(_, v) => (
                    known(v, &held),
                    match v {
                        Expr::Load(a, w, false) => known(a, &held).map(|x| (x, *w)),
                        _ => None,
                    },
                ),
                _ => (None, None),
            };
            for d in s.defs() {
                held.remove(&d);
                loaded.remove(&d);
            }
            if matches!(
                s.kind,
                StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. }
            ) {
                // (Memory may have changed.)
                loaded.clear();
            }
            if let StmtKind::Assign(l, _) = &s.kind {
                if let Some(c) = value {
                    held.insert(*l, c);
                } else if let Some(x) = from {
                    loaded.insert(*l, x);
                }
            }
        }
    }
}

/// Calls through a register that every path loaded from the same import
/// slot (MSVC keeps an import it calls more than once in a callee-saved
/// register: `mov esi, [__imp__CloseHandle@4]` ... `call esi` ... `call
/// esi`, across blocks and calls): calls of that import, by name. The
/// slots don't change once the loader has filled them in, so the calls in
/// between don't matter. Switch `KIRE_IMPORT_REG_OFF`.
pub fn import_reg_callees(f: &mut Func, slot_name: &dyn Fn(u64) -> Option<String>) {
    if crate::switches::on("KIRE_IMPORT_REG_OFF") {
        return;
    }
    // The slot a statement loads into `l`: Some(Some(slot)), Some(None) when
    // it defines `l` some other way, None when it doesn't define it.
    let def_of = |s: &Stmt, l: Loc| -> Option<Option<u64>> {
        if !s.defs().contains(&l) {
            return None;
        }
        Some(match &s.kind {
            StmtKind::Assign(d, Expr::Load(a, _, false)) if *d == l => match **a {
                Expr::Global(g) | Expr::Const(g, _) if slot_name(g).is_some() => Some(g),
                _ => None,
            },
            _ => None,
        })
    };
    let mut found: Vec<(usize, usize, u64)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            // Through the slot itself (the load folded into the call in
            // its block): the import.
            if let StmtKind::Call {
                callee: Callee::Ptr(Expr::Load(a, _, false)),
                ..
            } = &s.kind
                && let Expr::Global(g) | Expr::Const(g, _) = **a
                && slot_name(g).is_some()
            {
                found.push((bi, si, g));
                continue;
            }
            let StmtKind::Call {
                callee: Callee::Ptr(Expr::Loc(l)),
                ..
            } = &s.kind
            else {
                continue;
            };
            let l = *l;
            // The definitions that reach the call, walking back.
            let mut slot: Option<u64> = None;
            let mut ok = true;
            let mut seen: HashSet<usize> = HashSet::default();
            // (block, statements before this index to look at)
            let mut work: Vec<(usize, usize)> = vec![(bi, si)];
            'walk: while let Some((b2, end)) = work.pop() {
                let mut reached = false;
                for s2 in f.blocks[b2].stmts[..end].iter().rev() {
                    match def_of(s2, l) {
                        None => continue,
                        Some(Some(g)) if slot.is_none_or(|x| x == g) => {
                            slot = Some(g);
                            reached = true;
                            break;
                        }
                        Some(_) => {
                            ok = false;
                            break 'walk;
                        }
                    }
                }
                if reached {
                    continue;
                }
                // Into the predecessors; the entry reached: a value from
                // the caller, not a slot.
                if b2 == 0 || f.blocks[b2].preds.is_empty() {
                    ok = false;
                    break;
                }
                for &p in &f.blocks[b2].preds {
                    if seen.insert(p) {
                        work.push((p, f.blocks[p].stmts.len()));
                    }
                }
            }
            if ok && let Some(g) = slot {
                found.push((bi, si, g));
            }
        }
    }
    for (bi, si, g) in found {
        if let Some(n) = slot_name(g)
            && let StmtKind::Call { callee, .. } = &mut f.blocks[bi].stmts[si].kind
        {
            *callee = Callee::Named(n);
        }
    }
}

/// AArch64: loads from import slots whose page another block left in a
/// register (`adrp x21, page` before a loop, `ldr x8, [x21, #0x2b0]; blr
/// x8` in it), as loads from the slot, for `import_reg_callees`: MSVC's
/// `WIN_OpenClipboard` called `((int64_t (*)())OpenClipboard)(hwnd)`.
/// Change 1047, `KIRE_IMPORT_PAGE_OFF`.
pub fn import_slot_loads(f: &mut Func, slot_name: &dyn Fn(u64) -> Option<String>) {
    if crate::switches::on("KIRE_IMPORT_PAGE_OFF") || f.blocks.len() < 2 {
        return;
    }
    let after = |s: &Stmt, held: &mut HashMap<Loc, u64>| {
        let v = match &s.kind {
            StmtKind::Assign(l, v) => known(v, held).map(|c| (*l, c)),
            _ => None,
        };
        for d in s.defs() {
            held.remove(&d);
        }
        if let Some((l, c)) = v {
            held.insert(l, c);
        }
    };
    // What each block starts with: what all the ways in agree on.
    let mut at: Vec<Option<HashMap<Loc, u64>>> = vec![None; f.blocks.len()];
    at[0] = Some(HashMap::default());
    let mut work = vec![0usize];
    let mut left = 16 * f.blocks.len();
    while let Some(b) = work.pop() {
        if left == 0 {
            return;
        }
        left -= 1;
        let mut held = at[b].clone().unwrap_or_default();
        for s in &f.blocks[b].stmts {
            after(s, &mut held);
        }
        for &t in &f.blocks[b].succs {
            let Some(there) = at.get_mut(t) else { continue };
            match there {
                None => {
                    *there = Some(held.clone());
                    work.push(t);
                }
                Some(h) => {
                    let n = h.len();
                    h.retain(|l, c| held.get(l) == Some(c));
                    if h.len() != n {
                        work.push(t);
                    }
                }
            }
        }
    }
    for (b, start) in f.blocks.iter_mut().zip(at) {
        let Some(mut held) = start.filter(|h| !h.is_empty()) else { continue };
        for s in &mut b.stmts {
            if let StmtKind::Assign(_, Expr::Load(a, _, false)) = &mut s.kind
                && !matches!(**a, Expr::Global(_))
                && let Some(g) = known(a, &held)
                && slot_name(g).is_some()
            {
                **a = Expr::Global(g);
            }
            after(s, &mut held);
        }
    }
}

/// A fixed address an expression is, with what registers hold
/// (`x1 + 16`, x1 the address of a table).
pub(super) fn known(e: &Expr, held: &HashMap<Loc, u64>) -> Option<u64> {
    match e {
        Expr::Global(a) | Expr::Const(a, _) => Some(*a),
        Expr::Loc(l) => held.get(l).copied(),
        Expr::Bin(BinOp::Add, a, b, _) => Some(known(a, held)?.wrapping_add(known(b, held)?)),
        _ => None,
    }
}

/// Function pointers the code keeps at fixed addresses (a table of
/// functions filled in at run time: SDL's `jump_table`, a driver's
/// callbacks): (slot, code address) for each store of one; and the fixed
/// addresses it calls or jumps through.
pub fn slot_uses(f: &Func, is_code: &dyn Fn(u64) -> bool) -> (Vec<(u64, u64)>, Vec<u64>) {
    let mut stores = Vec::new();
    let mut calls = Vec::new();
    for b in &f.blocks {
        // What registers hold here: the last constant given them.
        let mut held: HashMap<Loc, u64> = HashMap::default();
        // What registers were loaded from.
        let mut loaded: HashMap<Loc, u64> = HashMap::default();
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Store(a, v, w) if *w >= 4 => {
                    if let (Some(slot), Some(t)) = (known(a, &held), known(v, &held))
                        && is_code(t)
                    {
                        stores.push((slot, t));
                    }
                }
                StmtKind::Call {
                    callee: Callee::Ptr(Expr::Load(a, _, false)),
                    ..
                } => {
                    if let Some(slot) = known(a, &held) {
                        calls.push(slot);
                    }
                }
                // Loaded first (`ldr x8, [x8, #9496]; br x8`).
                StmtKind::Call {
                    callee: Callee::Ptr(Expr::Loc(l)),
                    ..
                } => {
                    if let Some(slot) = loaded.get(l) {
                        calls.push(*slot);
                    }
                }
                _ => {}
            }
            // (Worked out before what the statement writes is forgotten:
            // `x8 = x8 + 0x190`.)
            let (value, from) = match &s.kind {
                StmtKind::Assign(_, v) => (
                    known(v, &held),
                    match v {
                        Expr::Load(a, _, false) => known(a, &held),
                        _ => None,
                    },
                ),
                _ => (None, None),
            };
            for d in s.defs() {
                held.remove(&d);
                loaded.remove(&d);
            }
            if let StmtKind::Assign(l, _) = &s.kind {
                if let Some(c) = value {
                    held.insert(*l, c);
                } else if let Some(slot) = from {
                    loaded.insert(*l, slot);
                }
            }
        }
    }
    stores.sort_unstable();
    stores.dedup();
    calls.sort_unstable();
    calls.dedup();
    (stores, calls)
}

/// A register saved to the stack: (offset, register).
pub(super) fn spill(s: &Stmt, w: u8) -> Option<(i64, Loc)> {
    match &s.kind {
        StmtKind::Assign(Loc::Stack(o, sw), Expr::Loc(l @ Loc::Reg(_)))
        | StmtKind::Store(Expr::StackAddr(o), Expr::Loc(l @ Loc::Reg(_)), sw)
            if *sw == w =>
        {
            Some((*o, *l))
        }
        _ => None,
    }
}

/// 32-bit ARM and MIPS: does the function read stack arguments of its own?
/// Then every argument register holds a parameter, even one its code
/// never reads: the compiler puts something on the stack only once they
/// are used, or skipped for a 64-bit one (SQLite's `bindText(p, i, zData,
/// nData, xDel, enc)` and `sqlite3_deserialize`: r3 left, `nData` on the
/// stack). Taken as three, their C passed the next parameter in r3, not
/// where the code reads it (since change 762 found them reading three:
/// c762's 4 agree -> differ). Change 763, `KIRE_STACK_ARGS_ALL_REGS_OFF`.
pub(super) fn stack_args_take_all_regs(f: &Func, entry: &HashSet<Loc>) -> bool {
    let first = match f.conv {
        Conv::Aapcs32 => 0,
        Conv::O32 => 16,
        _ => return false,
    };
    !crate::switches::on("KIRE_STACK_ARGS_ALL_REGS_OFF")
        && entry
            .iter()
            .any(|l| matches!(l, Loc::Stack(o, _) if *o >= first && *o < first + 4 * 32))
}

/// The size of an argument register's save slot for a `va_list` (see
/// `variadic_fixed`): 4 on 32-bit ARM and MIPS (since change 762), else 8.
pub(super) fn va_slot(f: &Func) -> u8 {
    if matches!(f.conv, Conv::Aapcs32 | Conv::O32) && !crate::switches::on("KIRE_VARIADIC_32_OFF") {
        4
    } else {
        8
    }
}

/// The number of fixed parameters of a function that takes a variable
/// number of arguments: its entry saves the last argument registers,
/// from some on, in consecutive stack slots, and takes their address (a
/// `va_list` pointing at the first argument not named: Win64, Windows on
/// ARM64), or the address of the end of them (AArch64's `__gr_top`) or
/// of where the first would be (SysV's `reg_save_area`); on SysV, `al`
/// (how many vector registers are used) is read too.
/// 32-bit ARM and MIPS: 4-byte slots ending where the stack arguments
/// begin (`push {r1, r2, r3}` below them on ARM; o32's home slots for
/// a1-a3 the caller leaves, `sw a1, 4(sp)`), and the address of the first
/// not named taken (`add r2, sp, #16`: Lua's `luaG_runerror(L, fmt, ...)`,
/// read as taking four, so that every function calling it with r2 and r3
/// as they came took them too: `luaM_toobig`, `luaS_newlstr`,
/// `lua_pushlstring`, `luaL_pushresult` "4 of 1", 72 calls). Change 762,
/// `KIRE_VARIADIC_32_OFF`.
pub fn variadic_fixed(f: &Func, entry: &HashSet<Loc>) -> Option<usize> {
    f.blocks.first()?;
    let n = f.arg_regs.len();
    if n == 0 {
        return None;
    }
    let w = va_slot(f);
    let step = i64::from(w);
    let mut slot: Vec<Option<i64>> = vec![None; n];
    let mut written: HashSet<Loc> = HashSet::default();
    // The entry block, and the few after it up to a call (clang saves
    // some after its `test al, al` that skips saving the vector ones:
    // r9 before, rdx, rcx, r8 after).
    'blocks: for &bi in f.rpo().iter().take(4) {
        for s in &f.blocks[bi].stmts {
            if matches!(s.kind, StmtKind::Call { .. }) {
                break 'blocks;
            }
            if let Some((o, l @ Loc::Reg(r))) = spill(s, w)
                && !written.contains(&l)
                && let Some(k) = f.arg_regs.iter().position(|x| *x == r)
            {
                slot[k].get_or_insert(o);
            }
            written.extend(s.defs());
        }
    }
    let last = n - 1;
    let hi = slot[last]?;
    let mut k0 = last;
    while k0 > 0 && slot[k0 - 1].is_some_and(|o| o + step == slot[k0].unwrap_or(0)) {
        k0 -= 1;
    }
    let lo = slot[k0]?;
    // (32-bit: right below the stack arguments, not gcc's `push {r3, lr}`
    // keeping the stack aligned, whose slot is often a local whose address
    // is taken.)
    if w == 4 {
        let first = if f.conv == Conv::O32 { 16 } else { 0 };
        if hi + step != first {
            return None;
        }
    }
    let mut taken: BTreeSet<i64> = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                // (32-bit: not an address only read from, a named
                // parameter read from its slot, `ldr r7, [sp, #56]`.)
                let e = if w == 4 {
                    e.clone().map(&mut |x| match x {
                        Expr::Load(a, ..) if matches!(*a, Expr::StackAddr(_)) => Expr::Const(0, 4),
                        x => x,
                    })
                } else {
                    e.clone()
                };
                e.walk(&mut |x| {
                    if let Expr::StackAddr(a) = x {
                        taken.insert(*a);
                    }
                });
            }
        }
    }
    // (32-bit: the address that is passed on or stored, the `va_list`, as
    // the first blocks compute it: gcc's Thumb code points at the last
    // named one's slot, reads it through the pointer and steps on, `add r4,
    // sp, #28; ldr.w r0, [r4], #4`, passing r4. An address only read
    // through is a named parameter's.)
    if w == 4
        && let Some(a) = escaping_stack_addrs(f).range(lo..=hi).find(|a| (**a - lo) % step == 0)
    {
        return Some(k0 + ((a - lo) / step) as usize);
    }
    // (Win64: taken is an address used other than to store to or load
    // from it, as the saves themselves do. MSVC saves all four argument
    // registers to their home slots in many functions that take no
    // variable arguments; the saves counted as taking the first slot's
    // address, so every such function was variadic with nothing named:
    // the CRT's `_CallSETranslator` and `_fwrite_internal` read as taking
    // none once change 781's entry aliases showed their `mov rax, rsp; mov
    // [rax+8], rcx` saves. More than one slot taken is parameters passed on
    // by reference (`_fwrite_internal` giving `&buffer`, `&size`, `&count`,
    // `&stream` to a lambda); a `va_list` points at the first one not named
    // only. Change 782, `KIRE_WIN64_VA_TAKEN_OFF`.)
    let taken = if f.conv == Conv::Win64 && !crate::switches::on("KIRE_WIN64_VA_TAKEN_OFF") {
        let mut used: BTreeSet<i64> = BTreeSet::new();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            let mut look = |e: &Expr| {
                let e = e.clone().map(&mut |x| match x {
                    Expr::Load(a, ..) if matches!(*a, Expr::StackAddr(_)) => Expr::Const(0, 8),
                    x => x,
                });
                e.walk(&mut |x| {
                    if let Expr::StackAddr(a) = x {
                        used.insert(*a);
                    }
                });
            };
            match &s.kind {
                StmtKind::Store(Expr::StackAddr(_), v, _) => look(v),
                _ => {
                    for e in s.exprs() {
                        look(e);
                    }
                }
            }
        }
        if used.range(lo..=hi).filter(|a| (**a - lo) % step == 0).count() > 1 {
            return None;
        }
        used
    } else {
        taken
    };
    // A pointer to the first one not named.
    if let Some(a) = taken.range(lo..=hi).find(|a| (**a - lo) % step == 0) {
        return Some(k0 + ((a - lo) / step) as usize);
    }
    let al = f.conv == Conv::SysV && entry.contains(&Loc::Reg(f.ret_regs.0));
    (al || taken.contains(&(hi + step)) || (k0 > 0 && taken.contains(&(lo - step * k0 as i64))))
        .then_some(k0)
}

/// The stack addresses the code stores to memory or passes in an argument
/// register, as registers' values computed from them in the block say
/// (`r4 = sp + 28; r4 += 4`; forgotten at a call): see `variadic_fixed`.
/// (SQLite's `jsonPrintf` makes its `va_list` after a first call.)
pub(super) fn escaping_stack_addrs(f: &Func) -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    let mut env: HashMap<Loc, Expr> = HashMap::default();
    let resolve = |env: &HashMap<Loc, Expr>, e: &Expr| -> Expr {
        simplify(stack_fold(e.clone().map(&mut |x| match x {
            Expr::Loc(l @ Loc::Reg(_)) if env.contains_key(&l) => env[&l].clone(),
            x => x,
        })))
    };
    for b in &f.blocks {
        env.clear();
        for s in &b.stmts {
            match &s.kind {
                StmtKind::Call { arg_regs, .. } => {
                    for r in arg_regs {
                        if let Some(Expr::StackAddr(a)) = env.get(r) {
                            out.insert(*a);
                        }
                    }
                    env.clear();
                }
                StmtKind::Store(_, v, _) => {
                    if let Expr::StackAddr(a) = resolve(&env, v) {
                        out.insert(a);
                    }
                }
                StmtKind::Assign(Loc::Stack(..), v) => {
                    if let Expr::StackAddr(a) = resolve(&env, v) {
                        out.insert(a);
                    }
                }
                StmtKind::Assign(l @ Loc::Reg(_), v) => {
                    let r = resolve(&env, v);
                    if matches!(r, Expr::StackAddr(_)) {
                        env.insert(*l, r);
                    } else {
                        env.remove(l);
                    }
                }
                _ => {
                    for d in s.defs() {
                        env.remove(&d);
                    }
                }
            }
        }
    }
    out
}

/// The function returns nothing (its callers never use a result): undo
/// what `returns` decided.
pub fn make_void(f: &mut Func) {
    f.returns = None;
    f.returns2 = None;
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Return(Some(_)) = s.kind {
                s.kind = StmtKind::Return(None);
            }
        }
    }
}

/// The summary of a function: the argument registers it reads before
/// writing, and the registers it writes (all the calling convention's
/// if it calls something).
/// `f` with each write of a register's low bytes that keeps the rest
/// (`setne r8b`: `r8 = r8 & ~0xff | cond`) taken as a write of all of it:
/// what came in in the rest isn't read for that (the byte is all that is
/// used, almost always), and so isn't a parameter.
pub(super) fn low_writes_whole(f: &Func) -> Func {
    fn keeps_rest(e: &Expr, r: u8) -> Option<Expr> {
        let Expr::Bin(BinOp::Or, a, b, _) = e else {
            return None;
        };
        for (k, other) in [(a, b), (b, a)] {
            if let Expr::Bin(BinOp::And, x, m, _) = &**k
                && **x == Expr::Loc(Loc::Reg(r))
                && let Expr::Const(m, _) = **m
                && m & 0xff == 0
                && other.count_loc(Loc::Reg(r)) == 0
            {
                return Some((**other).clone());
            }
        }
        None
    }
    let mut g = f.clone();
    for b in &mut g.blocks {
        for st in &mut b.stmts {
            if let StmtKind::Assign(Loc::Reg(r), e) = &st.kind
                && let Some(x) = keeps_rest(e, *r)
            {
                st.kind = StmtKind::Assign(Loc::Reg(*r), x);
            }
        }
    }
    movehl_writes_whole(&mut g);
    g
}

/// A vector register's low half written from another's high half, its own
/// high half kept (`movhlps xmm3, xmm11`), as a write of all of it: no read
/// of what it held for an argument, which is its low half. mingw bzip2's
/// `BZ2_decompress(s)` read as taking a `double` in xmm3, and called with
/// four arguments once change 779 counted Win64's; gcc OpenSSL's
/// `ossl_gf_sqr` six doubles too many on System V. For the liveness that
/// finds parameters only. Change 786, `KIRE_MOVEHL_READ_KEPT`.
/// So is ARM64's lowest lane loaded, `ld1 {v0.b}[0], [x1]` (Microsoft's
/// `memcpy`): a `float` or `double` passed there would lose its low part.
/// Change 1059, `KIRE_LOW_LANE_READ_KEPT`.
pub(super) fn movehl_writes_whole(g: &mut Func) {
    if !crate::switches::on("KIRE_LOW_LANE_READ_KEPT") {
        for st in g.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if low_lane_loaded(&st.kind)
                && let StmtKind::Assign(_, Expr::Call(_, args)) = &mut st.kind
            {
                args[1] = Expr::c(0, 8);
            }
        }
    }
    if crate::switches::on("KIRE_MOVEHL_READ_KEPT") {
        return;
    }
    for b in &mut g.blocks {
        for st in &mut b.stmts {
            if let StmtKind::Assign(Loc::Reg(r), Expr::Call(c, args)) = &st.kind
                && matches!(&**c, Callee::Named(n) if n == "_mm_movehl_ps")
                && let [Expr::Loc(Loc::Reg(d)), x] = args.as_slice()
                && d == r
                && x.count_loc(Loc::Reg(*r)) == 0
            {
                st.kind = StmtKind::Assign(Loc::Reg(*r), x.clone());
            }
        }
    }
}

/// `v0 = vld1q_lane_u8(p, v0, 0)`.
pub(super) fn low_lane_loaded(k: &StmtKind) -> bool {
    matches!(k, StmtKind::Assign(Loc::Reg(r), Expr::Call(c, args))
        if matches!(&**c, Callee::Named(n) if n.starts_with("vld1q_lane_"))
            && matches!(args.as_slice(), [p, Expr::Loc(Loc::Reg(d)), Expr::Const(0, _)]
                if d == r && p.count_loc(Loc::Reg(*r)) == 0))
}

/// For each call through a pointer: the argument registers whose value
/// reaching it was only compared (read by flag computations alone, then
/// left as it was): with what each was compared. `mov r9d, [rbx+0x28];
/// test r9d, r9d; je; call [rax+0x30]` (OpenSSL's BIO_puts) and `lea rcx,
/// [my_free]; cmp rax, rcx; jne; jmp rax` leave r9 and rcx set for the
/// test, not as arguments.
pub(super) type Compared = HashMap<(usize, usize), Vec<(Loc, Vec<Expr>)>>;

pub(super) fn compared_only(f: &Func) -> Compared {
    let mut out: Compared = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, st) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Ptr(_),
                arg_regs,
                ..
            } = &st.kind
            else {
                continue;
            };
            for &r in arg_regs {
                if let Some(others) = compared_back(f, bi, i, r) {
                    out.entry((bi, i)).or_default().push((r, others));
                }
            }
        }
    }
    out
}

/// Register `r` at statement `i` of block `bi`, back along every way
/// there to where it is set (a few dozen blocks at most): only read by
/// comparisons on the way, set by an assignment on every way (not a call,
/// not as it came in). What it was compared with (empty for `test r, r`),
/// or None. (Every way, not one: a switch's value tested by several
/// compares before a call, evp_pkey_ctx_free_old_ops's ecx.)
pub(super) fn compared_back(f: &Func, bi: usize, i: usize, r: Loc) -> Option<Vec<Expr>> {
    let mut others = Vec::new();
    // (`test r9d, r9d` reads it as both: compared, with nothing else.)
    let mut itself = false;
    let mut todo = vec![(bi, i)];
    let mut seen: HashSet<usize> = HashSet::default();
    let mut steps = 0;
    while let Some((b, end)) = todo.pop() {
        steps += 1;
        if steps > 48 {
            return None;
        }
        let mut set = false;
        for (k, s) in f.blocks[b].stmts[..end].iter().enumerate().rev() {
            if matches!(s.kind, StmtKind::Call { .. }) {
                return None;
            }
            if s.defs().contains(&r) {
                if !matches!(s.kind, StmtKind::Assign(l, _) if l == r) {
                    return None;
                }
                set = true;
                break;
            }
            let mut reads = s.uses();
            if let StmtKind::Branch(c, ..) | StmtKind::IndirectJump(c, _) = &s.kind {
                c.reads(&mut reads);
            }
            if let StmtKind::Return(Some(e)) = &s.kind {
                e.reads(&mut reads);
            }
            if !reads.contains(&r) {
                continue;
            }
            // (Read to make something only tested: a switch's value as a
            // bit, `rax = 1 << ecx; test rax, rdx`.)
            if let StmtKind::Assign(l2 @ Loc::Reg(_), _) = &s.kind
                && *l2 != r
                && !crate::switches::on("KIRE_COMPARED_THROUGH_OFF")
                && only_tested_after(f, b, k + 1, *l2)
            {
                continue;
            }
            let StmtKind::Assign(Loc::Flags, Expr::Flags(_, a, c, _)) = &s.kind else {
                return None;
            };
            itself |= a == c;
            for e in [a, c] {
                if !matches!(&**e, Expr::Loc(l) if *l == r) && !others.contains(&**e) {
                    others.push((**e).clone());
                }
            }
        }
        if set {
            continue;
        }
        let preds = &f.blocks[b].preds;
        if b == 0 || preds.is_empty() {
            return None;
        }
        for &p in preds {
            if seen.insert(p) {
                todo.push((p, f.blocks[p].stmts.len()));
            }
        }
    }
    (!others.is_empty() || itself).then_some(others)
}

/// Register `l` from statement `i` of block `bi` on, along every way on
/// (a few dozen blocks at most): read only by comparisons until set
/// again (a call sets the registers it may change).
pub(super) fn only_tested_after(f: &Func, bi: usize, i: usize, l: Loc) -> bool {
    let mut todo = vec![(bi, i)];
    let mut seen: HashSet<usize> = HashSet::default();
    let mut steps = 0;
    while let Some((b, start)) = todo.pop() {
        steps += 1;
        if steps > 48 {
            return false;
        }
        let mut set = false;
        for s in &f.blocks[b].stmts[start..] {
            let mut reads = s.uses();
            if let StmtKind::Branch(c, ..) | StmtKind::IndirectJump(c, _) = &s.kind {
                c.reads(&mut reads);
            }
            if let StmtKind::Return(Some(e)) = &s.kind {
                e.reads(&mut reads);
            }
            if reads.contains(&l) && !matches!(s.kind, StmtKind::Assign(Loc::Flags, Expr::Flags(..))) {
                return false;
            }
            if s.defs().contains(&l) || matches!(s.kind, StmtKind::Call { .. }) {
                set = true;
                break;
            }
            if matches!(s.kind, StmtKind::Return(_)) {
                set = true;
                break;
            }
        }
        if set {
            continue;
        }
        for &n in &f.blocks[b].succs {
            if seen.insert(n) {
                todo.push((n, 0));
            }
        }
    }
    true
}

/// Calls through a register given a global's address just before (`lea
/// rax, [Curl_crealloc]; call [rax]`): the call (block, statement) ->
/// the same call through the global, whose type may give the prototype.
pub(super) fn calls_through_globals(f: &Func) -> HashMap<(usize, usize), Callee> {
    let mut through: HashMap<(usize, usize), Callee> = HashMap::default();
    let loaded = !crate::switches::on("KIRE_CALL_THROUGH_LOADED_OFF");
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, st) in b.stmts.iter().enumerate() {
            // A call through a register loaded from a global just before
            // (AArch64: `ldr x1, [x1, #40]; mov x16, x1; br x16`): through
            // the global, through copies.
            if loaded
                && let StmtKind::Call { callee: Callee::Ptr(Expr::Loc(l0 @ Loc::Reg(_))), .. } = &st.kind
            {
                let mut l = *l0;
                // A constant address, `adrp`'s page and an offset.
                let addr_at = |j: usize, a: &Expr| -> Option<u64> {
                    match a {
                        Expr::Global(g) | Expr::Const(g, _) => Some(*g),
                        Expr::Bin(BinOp::Add, x, y, _) => {
                            let (Expr::Loc(r @ Loc::Reg(_)), Expr::Const(c, _)) = (&**x, &**y) else {
                                return None;
                            };
                            for prev in b.stmts[..j].iter().rev() {
                                if let StmtKind::Assign(d, Expr::Global(g) | Expr::Const(g, _)) = &prev.kind
                                    && *d == *r
                                {
                                    return Some(g.wrapping_add(*c));
                                }
                                if prev.defs().contains(r) || matches!(prev.kind, StmtKind::Call { .. }) {
                                    return None;
                                }
                            }
                            None
                        }
                        _ => None,
                    }
                };
                for (j, prev) in b.stmts[..i].iter().enumerate().rev() {
                    if matches!(prev.kind, StmtKind::Call { .. }) {
                        break;
                    }
                    match &prev.kind {
                        StmtKind::Assign(d, Expr::Loc(r @ Loc::Reg(_))) if *d == l => {
                            l = *r;
                            continue;
                        }
                        StmtKind::Assign(d, Expr::Load(a, w, false)) if *d == l => {
                            if let Some(g) = addr_at(j, a) {
                                through.insert(
                                    (bi, i),
                                    Callee::Ptr(Expr::Load(Box::new(Expr::Global(g)), *w, false)),
                                );
                            }
                            break;
                        }
                        _ => {}
                    }
                    if prev.defs().contains(&l) {
                        break;
                    }
                }
                continue;
            }
            let StmtKind::Call {
                callee: Callee::Ptr(Expr::Load(a, w, false)),
                ..
            } = &st.kind
            else {
                continue;
            };
            let Expr::Loc(l @ Loc::Reg(_)) = &**a else {
                continue;
            };
            for prev in b.stmts[..i].iter().rev() {
                if let StmtKind::Assign(d, Expr::Global(g) | Expr::Const(g, _)) = &prev.kind
                    && d == l
                {
                    through.insert(
                        (bi, i),
                        Callee::Ptr(Expr::Load(Box::new(Expr::Global(*g)), *w, false)),
                    );
                    break;
                }
                if prev.defs().contains(l) || matches!(prev.kind, StmtKind::Call { .. }) {
                    break;
                }
            }
        }
    }
    through
}

/// Stack slots the code uses as variables: read other than by a call, or
/// their address taken.
pub(super) fn frame_locals(f: &Func) -> HashSet<i64> {
    let mut frame_locals: HashSet<i64> = HashSet::default();
    for b in &f.blocks {
        for st in &b.stmts {
            if !matches!(st.kind, StmtKind::Call { .. }) {
                for u in st.uses() {
                    if let Loc::Stack(o, _) = u {
                        frame_locals.insert(o);
                    }
                }
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x {
                        frame_locals.insert(*o);
                    }
                });
            }
        }
    }
    frame_locals
}

/// The arguments of each call: the argument registers written in the same
/// block before it (since the previous call), and on Win64 and x86 the
/// stack slots written just above the stack pointer.
/// An argument for a parameter of a function of the binary that takes
/// only its low byte or word (Office's character in dl): those bytes
/// (`32`, not `edx & -256 | 32`, the rest of edx being whatever it held).
pub fn narrow_call_args(
    f: &mut Func,
    summary: &dyn Fn(u64) -> Option<Summary>,
    proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>,
    via: &dyn Fn(&Callee) -> Option<u64>,
) {
    pair_call_args(f, summary, proto, via);
    // (64-bit x86's too since change 1061, `KIRE_BYTE_ARGS_WHOLE`:
    // `mov dl, 1` before a call of SDL3's `SDL_GetHintBoolean(name, true)`
    // was `sub_1800f5a10("...", a2 & -256 | 1)`, a parameter of its own
    // that isn't one.)
    let wide = matches!(f.conv, Conv::Win64 | Conv::SysV) && !crate::switches::on("KIRE_BYTE_ARGS_WHOLE");
    if crate::switches::on("KIRE_BYTE_REG_PARAMS_OFF") || !(f.conv == Conv::Cdecl32 || wide) {
        return;
    }
    let regs = f.arg_regs.len();
    // (There only where part of the register was written, so that a whole
    // `int` passed for a byte isn't said to be cut: C does that itself.)
    let mut left: HashMap<(usize, usize), Vec<bool>> = HashMap::default();
    if wide {
        let partly: HashSet<Loc> =
            f.blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| partial_write(s, false)).map(|x| x.0).collect();
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, st) in b.stmts.iter().enumerate() {
                let StmtKind::Call { args, .. } = &st.kind else { continue };
                let v = args.iter().map(|a| {
                    let Expr::Loc(l @ Loc::Reg(_)) = a else { return false };
                    match b.stmts[..si].iter().rev().find(|s| s.defs().contains(l)) {
                        None => partly.contains(l) || byte_as_it_came(f, *l),
                        Some(d) if partial_write(d, false).is_some() => true,
                        // (A byte widened: `movzx edx, byte [...]`.)
                        Some(Stmt { kind: StmtKind::Assign(_, Expr::Zext(_, 1 | 2, _)), .. }) => true,
                        Some(d) => matches!(&d.kind, StmtKind::Assign(_, e)
                            if partly.iter().any(|x| e.count_loc(*x) > 0)
                                && matches!(e, Expr::Loc(_) | Expr::Zext(_, 4, _))),
                    }
                });
                left.insert((bi, si), v.collect());
            }
        }
    }
    for ((bi, si), st) in
        f.blocks.iter_mut().enumerate().flat_map(|(bi, b)| b.stmts.iter_mut().enumerate().map(move |(si, s)| ((bi, si), s)))
    {
        let StmtKind::Call { callee, args, .. } = &mut st.kind else {
            continue;
        };
        let cut = |i: usize| !wide || left.get(&(bi, si)).and_then(|v| v.get(i)) == Some(&true);
        if let Some(p) = proto(callee) {
            // (`VerSetConditionMask(m, 2, 3)`, a BYTE in r8b.)
            for (i, (a, p)) in args.iter_mut().zip(&p.params).enumerate() {
                if wide
                    && cut(i)
                    && matches!(p.ty.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
                    && matches!(p.ty.size, 1 | 2)
                    && matches!(a, Expr::Loc(Loc::Reg(_)))
                    && crate::decompile::simplify::width(a) > p.ty.size as u8
                {
                    *a = Expr::trunc(a.clone(), p.ty.size as u8);
                }
            }
            continue;
        }
        let Some(k) = via(callee).and_then(summary) else {
            continue;
        };
        // (Its arguments in registers: those on the stack are words.)
        let n = if wide { regs } else { k.regs.len() };
        for (i, a) in args.iter_mut().enumerate().take(n) {
            let Some(Some(t)) = k.param_types.get(i) else {
                continue;
            };
            if matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
                && matches!(t.size, 1 | 2)
                && cut(i)
                && crate::decompile::simplify::width(a) > t.size as u8
            {
                *a = crate::decompile::simplify::simplify(Expr::trunc(a.clone(), t.size as u8));
            }
        }
    }
}

/// Is `l` never written, and read as a byte only, but for being passed on
/// (`test dl, dl; je ...; call f`, the `bool` in dl passed on to `f`)?
pub(super) fn byte_as_it_came(f: &Func, l: Loc) -> bool {
    let mut byte = false;
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        if matches!(&st.kind, StmtKind::Assign(d, _) if *d == l) {
            return false;
        }
        for e in st.exprs() {
            if matches!(st.kind, StmtKind::Call { .. }) && *e == Expr::Loc(l) {
                continue;
            }
            let mut low = 0;
            e.walk(&mut |x| {
                if matches!(x, Expr::Trunc(a, 1) if **a == Expr::Loc(l)) {
                    low += 1;
                }
            });
            if low != e.count_loc(l) {
                return false;
            }
            byte |= low > 0;
        }
    }
    byte
}

/// 32-bit ARM and MIPS: an argument for a parameter the analysis found is
/// a 64-bit number in a pair of registers (`Summary::pairs64`): the two
/// put together as one, the padding register before it left out (as for
/// a prototype's, in `call_args`).
pub(super) fn pair_call_args(
    f: &mut Func,
    summary: &dyn Fn(u64) -> Option<Summary>,
    proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>,
    via: &dyn Fn(&Callee) -> Option<u64>,
) {
    let x86 = f.conv == Conv::Cdecl32;
    if !(matches!(f.conv, Conv::Aapcs32 | Conv::O32) || x86) {
        return;
    }
    let (int_regs, _) = crate::decompile::arg_reg_lists(f.conv);
    let big_endian = f.big_endian;
    for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
        let StmtKind::Call { callee, args, .. } = &mut st.kind else {
            continue;
        };
        if proto(callee).is_some() {
            continue;
        }
        let Some(k) = via(callee).and_then(summary) else {
            continue;
        };
        if k.pairs64.is_empty() {
            continue;
        }
        let reg = |e: &Expr, i: usize| matches!(e, Expr::Loc(Loc::Reg(r)) if int_regs.get(i) == Some(r));
        let mut starts = k.pairs64.clone();
        starts.sort_unstable();
        let mut done = Vec::new();
        for &p in starts.iter().rev() {
            let p = p as usize;
            // (32-bit x86: the two pushed, wherever they come from.)
            if args.len() > p + 1 && (x86 || reg(&args[p], p) && reg(&args[p + 1], p + 1)) {
                let second = args.remove(p + 1);
                let first = std::mem::replace(&mut args[p], Expr::Const(0, 4));
                args[p] = pair_of(big_endian, first, second);
                done.push(p);
            }
        }
        if k.pad && done.contains(&2) && args.len() > 1 && reg(&args[1], 1) {
            args.remove(1);
        }
    }
}

/// 32-bit ARM: a conditional move before a branch on the same condition
/// (gcc's `moveq r3, r4; beq out`, the result set on the way out) is the
/// move, where the register is dead on the other way: lifted as a choice,
/// `r3 = eq ? r4 : r3`, it read r3 as it came, SQLite's `sqlite3DbStrDup(db,
/// z)` taking four parameters (ARM mode, "4 of 2", 28 calls at c769).
/// Change 777, `KIRE_ARM32_CHOICE_BRANCHED_OFF`.
pub fn choices_branched_on(f: &mut Func) {
    if f.conv != Conv::Aapcs32 || crate::switches::on("KIRE_ARM32_CHOICE_BRANCHED_OFF") {
        return;
    }
    let at: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut todo: Vec<usize> = Vec::new();
    // (What a return gives back read there: this early, before the
    // returns are known, a path returning r0 as it was left it dead, and
    // SQLite's Thumb `setupLookaside`, `it gt; movgt r0, #5; bgt out`, then
    // returned 5 where it returns `sqlite3LookasideUsed`'s 0.)
    let mut probe = f.clone();
    for b in &mut probe.blocks {
        let at = b.stmts.iter().position(|s| matches!(s.kind, StmtKind::Return(_)));
        if let Some(k) = at {
            let read = Expr::bin(BinOp::Or, Expr::reg(0), Expr::reg(1), 4);
            b.stmts.insert(k, Stmt { kind: StmtKind::Assign(Loc::Temp(u32::MAX), read), addrs: Vec::new() });
        }
    }
    let (live_in, _) = liveness(&probe);
    for (bi, b) in f.blocks.iter().enumerate() {
        let Some(c) = (match b.stmts.first().map(|s| &s.kind) {
            Some(StmtKind::Assign(_, Expr::Select(c, _, _))) => Some(c),
            _ => None,
        }) else {
            continue;
        };
        // (The choices, then the jump on to the branch.)
        let body = match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Jump(_)) => &b.stmts[..b.stmts.len() - 1],
            _ => &b.stmts[..],
        };
        let choices = !body.is_empty()
            && body.iter().all(|s| {
                matches!(&s.kind, StmtKind::Assign(Loc::Reg(r), Expr::Select(c2, _, keep))
                    if *r < 13 && c2 == c && **keep == Expr::Loc(Loc::Reg(*r)))
            });
        let [nb] = b.succs.as_slice() else { continue };
        let Some(StmtKind::Branch(c3, _, other)) = f.blocks[*nb].stmts.first().map(|s| &s.kind) else {
            continue;
        };
        if !choices || f.blocks[*nb].stmts.len() != 1 || c3 != &**c {
            continue;
        }
        let Some(&oi) = at.get(other) else { continue };
        let dead = body.iter().all(|s| match &s.kind {
            StmtKind::Assign(l, _) => !live_in[oi].contains(l),
            _ => false,
        });
        if dead {
            todo.push(bi);
        }
    }
    for bi in todo {
        for s in &mut f.blocks[bi].stmts {
            if let StmtKind::Assign(_, Expr::Select(_, x, _)) = &mut s.kind {
                let x = std::mem::replace(&mut **x, Expr::c(0, 4));
                if let StmtKind::Assign(l, _) = s.kind {
                    s.kind = StmtKind::Assign(l, x);
                }
            }
        }
    }
}

/// x86-64: 16 bytes of the function's own stack arguments copied at once
/// through a vector register to the slots below (`movaps xmm0, [rsp+0x40];
/// movups [rsp+8], xmm0`: clang OpenSSL's `tls13_hkdf_expand` passing two
/// of its own on to `tls13_hkdf_expand_ex`) made two 8-byte copies, the
/// register's load dropped, where nothing reads the register after the
/// store and nothing writes memory or calls in between: the same copy, so
/// that its own parameters there are two (not one `__m128`) and the call
/// passes two (`passes::call_args`, change 758). Change 761,
/// `KIRE_STACK_ARG_COPY_SPLIT_OFF`.
pub fn split_stack_arg_copies(f: &mut Func) {
    if f.full != 8 || crate::switches::on("KIRE_STACK_ARG_COPY_SPLIT_OFF") {
        return;
    }
    // The 16 bytes read: (offset), an argument's of its own (above the
    // return address).
    let src = |e: &Expr| -> Option<i64> {
        match e {
            Expr::Loc(Loc::Stack(a, 16)) if *a > 0 => Some(*a),
            Expr::Load(a, 16, _) => match **a {
                Expr::StackAddr(a) if a > 0 => Some(a),
                _ => None,
            },
            _ => None,
        }
    };
    // The 16 bytes written from a register: (offset, register), below.
    let dst = |k: &StmtKind| -> Option<(i64, Loc)> {
        match k {
            StmtKind::Assign(Loc::Stack(b, 16), Expr::Loc(r @ Loc::Reg(_))) if *b < 0 => Some((*b, *r)),
            StmtKind::Store(Expr::StackAddr(b), Expr::Loc(r @ Loc::Reg(_)), 16) if *b < 0 => Some((*b, *r)),
            _ => None,
        }
    };
    let mut live_out: Option<Vec<HashSet<Loc>>> = None;
    for bi in 0..f.blocks.len() {
        let mut i = 0;
        while i < f.blocks[bi].stmts.len() {
            let found = (|| {
                let b = &f.blocks[bi];
                let StmtKind::Assign(x @ Loc::Reg(_), e) = &b.stmts[i].kind else { return None };
                let a = src(e)?;
                // (Not a struct's bytes, which aren't arguments of their
                // own: gcc copies one, calls a function it knows leaves the
                // register alone, and copies it again from there. Change
                // 968.)
                if f.stack_structs.iter().any(|&(s, t)| s < a + 16 && a < t) {
                    return None;
                }
                // The store, with nothing in between calling, changing the
                // register or writing the 16 bytes read (other stack slots,
                // the other arguments set up: fine; memory through a
                // pointer: not).
                let over = |o: i64, w: u8| o < a + 16 && a < o + i64::from(w);
                let mut j = i + 1;
                loop {
                    let s = b.stmts.get(j)?;
                    if let Some((o, r)) = dst(&s.kind)
                        && r == *x
                    {
                        break Some((j, a, o, *x));
                    }
                    let writes = match &s.kind {
                        StmtKind::Call { .. } => true,
                        StmtKind::Store(Expr::StackAddr(o), _, w) => over(*o, *w),
                        StmtKind::Store(..) => true,
                        _ => false,
                    };
                    if writes
                        || s.defs().iter().any(|d| d == x || matches!(d, Loc::Stack(o, w) if over(*o, *w)))
                        || s.uses().contains(x)
                    {
                        return None;
                    }
                    j += 1;
                }
            })();
            let Some((j, a, o, x)) = found else {
                i += 1;
                continue;
            };
            // Nothing reads the register after: set again in the block
            // first, or not live out of it.
            let mut dead = None;
            for s in &f.blocks[bi].stmts[j + 1..] {
                if s.uses().contains(&x) {
                    dead = Some(false);
                    break;
                }
                if s.defs().contains(&x) {
                    dead = Some(true);
                    break;
                }
            }
            let dead = dead.unwrap_or_else(|| {
                let lo = live_out.get_or_insert_with(|| liveness(f).1);
                !lo[bi].contains(&x)
            });
            if !dead {
                i += 1;
                continue;
            }
            let half = |k: i64| -> Expr {
                match &f.blocks[bi].stmts[i].kind {
                    StmtKind::Assign(_, Expr::Loc(_)) => Expr::Loc(Loc::Stack(a + k, 8)),
                    _ => Expr::Load(Box::new(Expr::StackAddr(a + k)), 8, false),
                }
            };
            let (lo, hi) = (half(0), half(8));
            let store = |k: i64, v: Expr| -> StmtKind {
                match &f.blocks[bi].stmts[j].kind {
                    StmtKind::Assign(..) => StmtKind::Assign(Loc::Stack(o + k, 8), v),
                    _ => StmtKind::Store(Expr::StackAddr(o + k), v, 8),
                }
            };
            let (s0, s1) = (store(0, lo), store(8, hi));
            let mut second = f.blocks[bi].stmts[j].clone();
            second.kind = s1;
            f.blocks[bi].stmts[j].kind = s0;
            f.blocks[bi].stmts.insert(j + 1, second);
            f.blocks[bi].stmts[i].kind = StmtKind::Nop;
            live_out = None;
            i += 1;
        }
    }
}

/// Is the 16 bytes stored at `slot` before a call (the last of `before`)
/// the function's own stack arguments read at once (`movaps xmm0, [rsp+
/// 0x40]; movups [rsp+8], xmm0`: clang OpenSSL's `tls13_hkdf_expand`
/// passing its own on)? Its own parameter there is then one 16-byte value
/// (`__m128`) that the halves would be cut from, which difftest can't
/// run; left as before (change 758).
pub(super) fn own_stack_args_on(before: &[Stmt], slot: Loc) -> bool {
    let mut at = before.iter().rev();
    let v = match at.find(|s| s.defs().contains(&slot)).map(|s| &s.kind) {
        Some(StmtKind::Assign(_, e)) => e.clone(),
        _ => return false,
    };
    let v = match v {
        Expr::Loc(r @ Loc::Reg(_)) => match at.find(|s| s.defs().contains(&r)).map(|s| &s.kind) {
            Some(StmtKind::Assign(_, e)) => e.clone(),
            _ => return false,
        },
        v => v,
    };
    match v {
        Expr::Loc(Loc::Stack(o, _)) => o > 0,
        Expr::Load(a, ..) => matches!(*a, Expr::StackAddr(o) if o > 0),
        _ => false,
    }
}

/// The register the hidden pointer for a struct returned through memory
/// goes in: the first argument register (x8 on AArch64, which isn't one);
/// none on 32-bit x86 (on the stack) and Go (`KIRE_RET_MEM_INTO_OFF`: none,
/// as before change 403: the call printed without where its result goes).
pub fn hidden_result_reg(conv: Conv, int_regs: &[u8]) -> Option<u8> {
    if crate::switches::on("KIRE_RET_MEM_INTO_OFF") {
        return None;
    }
    match conv {
        Conv::Aapcs64 => Some(8),
        Conv::SysV | Conv::Win64 | Conv::Aapcs32 | Conv::O32 | Conv::RiscV32 | Conv::RiscV64 => {
            int_regs.first().copied()
        }
        Conv::Cdecl32 | Conv::GoAmd64 | Conv::GoArm64 => None,
    }
}

/// For each block, the stack slots written in the blocks that lead only to
/// it, one after another, since the last call there, the last written
/// first: 783's way, kept for all but 64-bit ARM (changes 804 and 805),
/// which takes `stack_written_on_every_way`.
pub(super) fn stack_written_leading_only_here(f: &Func) -> Vec<Vec<Loc>> {
    (0..f.blocks.len())
        .map(|bi| {
            let mut out: Vec<Loc> = Vec::new();
            let mut cur = bi;
            for _ in 0..8 {
                let [p] = f.blocks[cur].preds.as_slice() else { break };
                let p = *p;
                if f.blocks[p].succs.as_slice() != [cur] || p == bi {
                    break;
                }
                let mut called = false;
                for s in f.blocks[p].stmts.iter().rev() {
                    if matches!(s.kind, StmtKind::Call { .. }) {
                        called = true;
                        break;
                    }
                    for d in s.defs() {
                        if matches!(d, Loc::Stack(..)) && !out.contains(&d) {
                            out.push(d);
                        }
                    }
                }
                if called {
                    break;
                }
                cur = p;
            }
            out
        })
        .collect()
}

/// For each block, the stack slots written on a way into it since the last
/// call on that way: see `call_args`'s stack arguments (changes 783, 803).
/// A may-analysis to its fixed point: a block with a call passes on only
/// what it writes after its last call.
pub(super) fn stack_written_on_every_way(f: &Func) -> Vec<Vec<Loc>> {
    let n = f.blocks.len();
    // (What each block writes after its last call, and whether it calls.)
    let writes: Vec<(Vec<Loc>, bool)> = f
        .blocks
        .iter()
        .map(|b| {
            let mut out: Vec<Loc> = Vec::new();
            let mut called = false;
            for s in b.stmts.iter().rev() {
                if matches!(s.kind, StmtKind::Call { .. }) {
                    called = true;
                    break;
                }
                for d in s.defs() {
                    if matches!(d, Loc::Stack(..)) && !out.contains(&d) {
                        out.push(d);
                    }
                }
                // (One whose place other calls' words share stays memory.)
                if let StmtKind::Store(Expr::StackAddr(o), _, w @ crate::decompile::simplify::X87_W) = &s.kind
                    && !out.contains(&Loc::Stack(*o, *w))
                {
                    out.push(Loc::Stack(*o, *w));
                }
            }
            (out, called)
        })
        .collect();
    let mut into: Vec<Vec<Loc>> = vec![Vec::new(); n];
    let mut out: Vec<Vec<Loc>> = writes.iter().map(|g| g.0.clone()).collect();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 64 {
        changed = false;
        rounds += 1;
        for b in 0..n {
            let mut inb: Vec<Loc> = Vec::new();
            for &p in &f.blocks[b].preds {
                for l in &out[p] {
                    if !inb.contains(l) {
                        inb.push(*l);
                    }
                }
            }
            if inb.len() != into[b].len() {
                let mut ob = writes[b].0.clone();
                if !writes[b].1 {
                    for l in &inb {
                        if !ob.contains(l) {
                            ob.push(*l);
                        }
                    }
                }
                into[b] = inb;
                out[b] = ob;
                changed = true;
            }
        }
    }
    into
}

/// For each call through a register (`call *r14`) that holds an argument
/// register's value as it came in (`mov r14, rsi` at the entry) while that
/// register still holds it, or only what calls left in it: the argument
/// register. (Forward over the blocks: each register's value as one that
/// came in, or not known.)
pub(super) fn self_arg_regs(f: &Func, int_regs: &[u8]) -> HashMap<(usize, usize), u8> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum V {
        In(u8),
        Unknown,
    }
    let mut out = HashMap::default();
    let n = f.blocks.len();
    // (Only for a function that calls through a register.)
    let any = f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
        matches!(&st.kind, StmtKind::Call { callee: Callee::Ptr(t), .. } if matches!(t, Expr::Loc(Loc::Reg(_))))
    });
    if n == 0 || int_regs.is_empty() || !any {
        return out;
    }
    let regs = 64usize;
    let ret_reg = f.ret_regs.0;
    let entry: Vec<V> = (0..regs).map(|r| V::In(r as u8)).collect();
    let step = |st: &Stmt, cur: &mut Vec<V>| match &st.kind {
        StmtKind::Assign(Loc::Reg(d), Expr::Loc(Loc::Reg(x))) if (*d as usize) < regs && (*x as usize) < regs => {
            cur[*d as usize] = cur[*x as usize];
        }
        StmtKind::Call { clobbers, ret, .. } => {
            for c in clobbers {
                if let Loc::Reg(r) = c
                    && (*r as usize) < regs
                    && cur[*r as usize] != V::In(*r)
                {
                    cur[*r as usize] = V::Unknown;
                }
            }
            if let Some(Loc::Reg(r)) = ret
                && (*r as usize) < regs
            {
                cur[*r as usize] = V::Unknown;
            }
            // (What a callee may return in, whether or not it is known to
            // yet: a result, not garbage; else a caller passing it on
            // seemed not to read it, and the result was dropped.)
            for r in [ret_reg, pair_second(f.conv, ret_reg)] {
                if (r as usize) < regs {
                    cur[r as usize] = V::Unknown;
                }
            }
        }
        _ => {
            for d in st.defs() {
                if let Loc::Reg(r) = d
                    && (r as usize) < regs
                {
                    cur[r as usize] = V::Unknown;
                }
            }
        }
    };
    let mut ins: Vec<Option<Vec<V>>> = vec![None; n];
    ins[0] = Some(entry);
    let order = f.rpo();
    for _ in 0..20 {
        let mut changed = false;
        for &bi in &order {
            let Some(mut cur) = ins[bi].clone() else { continue };
            for st in &f.blocks[bi].stmts {
                step(st, &mut cur);
            }
            for &s in &f.blocks[bi].succs {
                let merged = match &ins[s] {
                    None => cur.clone(),
                    Some(old) => old.iter().zip(&cur).map(|(a, b)| if a == b { *a } else { V::Unknown }).collect(),
                };
                if ins[s].as_ref() != Some(&merged) {
                    ins[s] = Some(merged);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (bi, b) in f.blocks.iter().enumerate() {
        let Some(mut cur) = ins[bi].clone() else { continue };
        for (i, st) in b.stmts.iter().enumerate() {
            if let StmtKind::Call { callee: Callee::Ptr(t), .. } = &st.kind
                && let Expr::Loc(Loc::Reg(t)) = t
                && (*t as usize) < regs
                && let V::In(x) = cur[*t as usize]
                && int_regs.contains(&x)
                && cur[x as usize] == V::In(x)
            {
                out.insert((bi, i), x);
            }
            step(st, &mut cur);
        }
    }
    out
}

/// Intra-function resolution of `GetProcAddress` / `dlsym` / `dlvsym` results
/// kept in a register, stack local, or struct field reached through a pointer
/// (`ctx->fn = GetProcAddress(h, "foo"); if (ctx->fn) return ctx->fn(a, b);`).
/// Rewrites matching `Callee::Ptr(...)` (including tail calls) to
/// `Callee::Named(sym)` before `call_args` assigns prototypes and arguments.
pub(super) fn resolve_local_lookups(
    f: &mut Func,
    int_regs: &[u8],
    string_at: &dyn Fn(u64) -> Option<String>,
) {
    if crate::switches::on("KIRE_LOOKED_UP_OFF") || f.blocks.is_empty() {
        return;
    }
    let is_lookup = |callee: &Callee| -> bool {
        match callee {
            Callee::Named(n) => {
                let bare = n.split('@').next().unwrap_or(n).trim_start_matches('_');
                matches!(bare, "GetProcAddress" | "dlsym" | "dlvsym")
            }
            _ => false,
        }
    };
    if !f.blocks.iter().any(|b| {
        b.stmts
            .iter()
            .any(|s| matches!(&s.kind, StmtKind::Call { callee, .. } if is_lookup(callee)))
    }) {
        return;
    }
    let valid_ident = |s: &str| -> bool {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '?' | '$'))
    };
    let const_addr = |e: &Expr, consts: &HashMap<Loc, u64>| -> Option<u64> {
        match e {
            Expr::Global(a) => Some(*a),
            Expr::Const(a, _) => Some(*a),
            Expr::Loc(l) => consts.get(l).copied(),
            _ => None,
        }
    };
    let base_offset = |e: &Expr| -> Option<(Loc, i64)> {
        match e {
            Expr::Loc(l) => Some((*l, 0)),
            Expr::Bin(BinOp::Add, a, b, _) => match (a.as_ref(), b.as_ref()) {
                (Expr::Loc(l), Expr::Const(k, _)) => Some((*l, *k as i64)),
                (Expr::Const(k, _), Expr::Loc(l)) => Some((*l, *k as i64)),
                _ => None,
            },
            Expr::Bin(BinOp::Sub, a, b, _) => match (a.as_ref(), b.as_ref()) {
                (Expr::Loc(l), Expr::Const(k, _)) => Some((*l, -(*k as i64))),
                _ => None,
            },
            _ => None,
        }
    };

    #[derive(Clone, Default, PartialEq, Eq)]
    struct State {
        consts: HashMap<Loc, u64>,
        syms: HashMap<Loc, String>,
        fields: HashMap<(Loc, i64), String>,
    }

    let step = |st: &Stmt, s: &mut State| {
        match &st.kind {
            StmtKind::Assign(dst, rhs) => {
                let c = const_addr(rhs, &s.consts);
                let sym = match rhs {
                    Expr::Loc(src) => s.syms.get(src).cloned(),
                    Expr::Load(addr, _, _) => base_offset(addr).and_then(|k| s.fields.get(&k).cloned()),
                    _ => None,
                };
                if let Some(v) = c {
                    s.consts.insert(*dst, v);
                } else {
                    s.consts.remove(dst);
                }
                if let Some(n) = sym {
                    s.syms.insert(*dst, n);
                } else {
                    s.syms.remove(dst);
                }
                // If a base register was overwritten, invalidate cached fields on it.
                s.fields.retain(|(base, _), _| base != dst);
            }
            StmtKind::Store(addr, val, _) => {
                if let Some((base, off)) = base_offset(addr) {
                    if let Expr::Loc(src) = val
                        && let Some(sym) = s.syms.get(src).cloned()
                    {
                        s.fields.insert((base, off), sym);
                    } else {
                        s.fields.remove(&(base, off));
                    }
                }
            }
            StmtKind::Call {
                callee,
                ret,
                clobbers,
                ..
            } => {
                let looked = if is_lookup(callee) {
                    int_regs
                        .get(1)
                        .and_then(|&r| s.consts.get(&Loc::Reg(r)).copied())
                        .and_then(string_at)
                        .filter(|n| valid_ident(n))
                } else {
                    None
                };
                for &loc in clobbers {
                    s.consts.remove(&loc);
                    s.syms.remove(&loc);
                    s.fields.retain(|(base, _), _| *base != loc);
                }
                if let Some(dst) = ret {
                    s.consts.remove(dst);
                    if let Some(sym) = looked {
                        s.syms.insert(*dst, sym);
                    } else {
                        s.syms.remove(dst);
                    }
                }
            }
            _ => {}
        }
    };

    let n = f.blocks.len();
    let mut ins: Vec<Option<State>> = vec![None; n];
    ins[0] = Some(State::default());
    for _ in 0..8 {
        let mut changed = false;
        for bi in 0..n {
            let Some(mut cur) = ins[bi].clone() else {
                continue;
            };
            for st in &f.blocks[bi].stmts {
                step(st, &mut cur);
            }
            for &succ in &f.blocks[bi].succs {
                if succ >= n {
                    continue;
                }
                let merged = match &ins[succ] {
                    None => cur.clone(),
                    Some(prev) => State {
                        consts: prev
                            .consts
                            .iter()
                            .filter(|(k, v)| cur.consts.get(*k) == Some(*v))
                            .map(|(k, v)| (*k, *v))
                            .collect(),
                        syms: prev
                            .syms
                            .iter()
                            .filter(|(k, v)| cur.syms.get(*k) == Some(*v))
                            .map(|(k, v)| (*k, v.clone()))
                            .collect(),
                        fields: prev
                            .fields
                            .iter()
                            .filter(|(k, v)| cur.fields.get(*k) == Some(*v))
                            .map(|(k, v)| (*k, v.clone()))
                            .collect(),
                    },
                };
                if ins[succ].as_ref() != Some(&merged) {
                    ins[succ] = Some(merged);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    for (bi, b) in f.blocks.iter_mut().enumerate() {
        let Some(mut cur) = ins[bi].clone() else {
            continue;
        };
        for st in &mut b.stmts {
            if let StmtKind::Call {
                callee: callee @ Callee::Ptr(_),
                ..
            } = &mut st.kind
            {
                let resolved = match callee {
                    Callee::Ptr(Expr::Loc(l)) => cur.syms.get(l).cloned(),
                    Callee::Ptr(Expr::Load(addr, _, _)) => {
                        base_offset(addr).and_then(|k| cur.fields.get(&k).cloned())
                    }
                    _ => None,
                };
                if let Some(sym) = resolved {
                    *callee = Callee::Named(sym);
                }
            }
            step(st, &mut cur);
        }
    }
}

pub fn call_args(
    f: &mut Func,
    summary: &dyn Fn(u64) -> Option<Summary>,
    proto: &dyn Fn(&Callee) -> Option<crate::decompile::proto::Proto>,
    via: &dyn Fn(&Callee) -> Option<u64>,
    string_at: &dyn Fn(u64) -> Option<String>,
) {
    let conv = f.conv;
    let elf = f.elf;
    let full = f.full;
    let big_endian = f.big_endian;
    let sp_reg = f.sp;
    let (int_regs, float_regs) = crate::decompile::arg_reg_lists(conv);
    let (ret_reg, fret_reg) = f.ret_regs;
    resolve_local_lookups(f, &int_regs, string_at);
    // First what each callee is known to change and return: from the
    // whole-program summary, and from its prototype.
    let mut protos: HashMap<(usize, usize), crate::decompile::proto::Proto> = HashMap::default();
    let mut unknown: Vec<(usize, usize)> = Vec::new();
    // A call through a register given a global's address just before
    // (`lea rax, [Curl_crealloc]; call [rax]`): through the global, whose
    // type may give the prototype.
    let through = calls_through_globals(f);
    let compared = if crate::switches::on("KIRE_COMPARED_ARGS_OFF") {
        HashMap::default()
    } else {
        compared_only(f)
    };
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for (i, st) in b.stmts.iter_mut().enumerate() {
            let StmtKind::Call {
                callee,
                clobbers,
                ret,
                ret2,
                hints,
                ..
            } = &mut st.kind
            else {
                continue;
            };
            // A function of the binary, or a pointer only ever given one.
            let stand_in = via(callee).and_then(summary);
            if let Some(k) = &stand_in {
                // (Through a pointer the compiler didn't know what it
                // calls: every register the ABI lets a callee change is
                // changed, whatever the one it stands for leaves. Windows
                // on ARM's SDL `jump_table.SDL_TimeToWindows(a1, a2, a3)`
                // after `x0 = x19`, to a function leaving x0, isn't
                // `return a1`.)
                if !matches!(callee, Callee::Ptr(_))
                    || crate::switches::on("KIRE_PTR_CALL_CLOBBERS_OFF")
                {
                    *clobbers = k.clobbers.clone();
                }
                // (A result on the x87 stack the code shows, which the
                // summary can't: kept. Change 488.)
                let x87 = matches!(*ret, Some(Loc::Reg(r)) if crate::decompile::simplify::is_fpu(r))
                    && !crate::switches::on("KIRE_X87_RESULT_DEPTH_OFF");
                if !x87 {
                    *ret = k.ret;
                    *ret2 = k.ret2;
                }
            }
            let mut known = stand_in.is_some();
            let looked_up = through.get(&(bi, i)).and_then(proto);
            // (Or compared with a function on the way: of its type.)
            let compared = hints.compared.and_then(|g| proto(&Callee::Addr(g)));
            let member = hints.through.as_deref().cloned();
            if let Some(mut p) = proto(callee).or(looked_up).or(compared).or(member) {
                // DWARF's, for a function of the binary that takes
                // arguments in registers.
                if let Some(q) = stand_in.as_ref().and_then(|k| in_registers(&p, &k.regs)) {
                    p = q;
                }
                *ret = if p.ret.is_void() {
                    None
                } else if p.ret.is_x87(conv) {
                    // (Where the stack's depth says.)
                    ret.filter(|l| matches!(l, Loc::Reg(r) if crate::decompile::simplify::is_fpu(*r)))
                        .or(Some(Loc::Reg(crate::decompile::simplify::FPU0)))
                } else if p.ret.is_float() {
                    fret_reg.map(Loc::Reg)
                } else {
                    Some(Loc::Reg(ret_reg))
                };
                *ret2 = None;
                if let Some((a, b)) = pair_locs(&p, ret_reg, fret_reg, conv == Conv::Aapcs32) {
                    *ret = Some(a);
                    *ret2 = Some(b);
                } else if let [l] = part_regs(&p.ret_parts, ret_reg, fret_reg, conv == Conv::Aapcs32)[..] {
                    *ret = Some(l);
                }
                protos.insert((bi, i), p);
                known = true;
            }
            if !known {
                unknown.push((bi, i));
            }
        }
    }
    // ... and gives two results (`Slice key = iter->key();`, sixteen bytes
    // in rax and rdx) when the code after it reads the second register,
    // which a call leaves nothing else in. LevelDB's iterators, whose
    // `value()` had its second half read from nowhere. Change 1042,
    // `KIRE_POINTER_SECOND_RESULT_OFF`.
    if let Some(second) = match conv {
        Conv::SysV => Some(Loc::Reg(2)),
        Conv::Aapcs64 => Some(Loc::Reg(1)),
        Conv::RiscV32 | Conv::RiscV64 => Some(Loc::Reg(crate::decompile::riscv::A1)),
        Conv::Aapcs32 | Conv::O32 => Some(Loc::Reg(pair_second(conv, ret_reg))),
        _ => None,
    }
    .filter(|_| !crate::switches::on("KIRE_POINTER_SECOND_RESULT_OFF"))
    {
        // (32-bit ARM and MIPS: a function of the binary too, whose own code
        // doesn't say it, libgcc's `__aeabi_ldivmod` in a stripped SQLite:
        // the high half of what it gave was taken for the caller's own
        // second parameter. Change 1046, `KIRE_PAIR_READ_UNSAID`.)
        let joined = pairs32(conv);
        let calls: Vec<(usize, usize)> = if joined {
            if crate::switches::on("KIRE_PAIR_READ_UNSAID") {
                Vec::new()
            } else {
                f.blocks
                    .iter()
                    .enumerate()
                    .flat_map(|(bi, b)| (0..b.stmts.len()).map(move |i| (bi, i)))
                    .filter(|at| !protos.contains_key(at))
                    .filter(|&(bi, i)| {
                        matches!(&f.blocks[bi].stmts[i].kind,
                            StmtKind::Call { callee: Callee::Addr(_) | Callee::Ptr(_), tail: false, ret: Some(Loc::Reg(r)), ret2: None, clobbers, .. }
                                if *r == ret_reg && clobbers.contains(&second))
                    })
                    .collect()
            }
        } else {
            unknown
                .iter()
                .copied()
                .filter(|&(bi, i)| {
                    matches!(&f.blocks[bi].stmts[i].kind, StmtKind::Call { callee: Callee::Ptr(_), tail: false, .. })
                })
                .collect()
        };
        let gives_two = f.returns2.is_some_and(|(l, _)| l == second);
        for &(bi, i) in &calls {
            let returned = gives_two && matches!(&f.blocks[bi].stmts[i].kind, StmtKind::Call { callee: Callee::Ptr(_), .. });
            let (mut b, mut from) = (bi, i + 1);
            let mut read = false;
            'way: for _ in 0..4 {
                for st in &f.blocks[b].stmts[from..] {
                    if matches!(st.kind, StmtKind::Call { .. } | StmtKind::Asm { .. }) && !st.uses().contains(&second) {
                        break 'way;
                    }
                    if st.uses().contains(&second) || matches!(st.kind, StmtKind::Return(None)) && returned {
                        read = true;
                        break 'way;
                    }
                    if st.defs().contains(&second) {
                        break 'way;
                    }
                }
                match f.blocks[b].succs.as_slice() {
                    [s] => (b, from) = (*s, 0),
                    _ => break,
                }
            }
            if read && let StmtKind::Call { ret2, .. } = &mut f.blocks[bi].stmts[i].kind {
                *ret2 = Some(second);
            }
        }
    }
    // What the formats say, before the arguments are looked for.
    let formats = variadic_classes(f, &protos, string_at);
    if conv == Conv::SysV && !crate::switches::on("KIRE_LONG_DOUBLE_OFF") {
        long_double_args(f, &protos, &formats);
    }
    // A callee nothing is known about (a call through a pointer, a
    // virtual call): its result is a float when the code after it reads
    // the float result register (xmm0, st0, v0) before setting it, and
    // not the integer one.
    if let Some(fr) = fret_reg.map(Loc::Reg) {
        let ir = Loc::Reg(ret_reg);
        for (bi, i) in unknown {
            let stmts = &f.blocks[bi].stmts;
            // (Not the decompiler's own stand-ins for instructions, which
            // give nothing: `rep movsd` as `__movs4(...)` between an `fld`
            // and its `fstp` had been given the x87 value as its result,
            // `view = (float)__movs4(&var_12c, &projection, 16)` in x86
            // SDL3's `VULKAN_UpdateViewport`. Change 654,
            // `KIRE_STAND_IN_NO_RESULT_OFF`.)
            if let StmtKind::Call { callee: Callee::Named(n), .. } = &stmts[i].kind
                && no_result_stand_in(n)
                && !crate::switches::on("KIRE_STAND_IN_NO_RESULT_OFF")
            {
                continue;
            }
            let mut float = false;
            for s in &stmts[i + 1..] {
                let uses = s.uses();
                if uses.contains(&ir) {
                    break;
                }
                if uses.contains(&fr) {
                    float = true;
                    break;
                }
                let defs = s.defs();
                if defs.contains(&fr) || defs.contains(&ir) {
                    break;
                }
            }
            if float && let StmtKind::Call { ret, .. } = &mut f.blocks[bi].stmts[i].kind {
                *ret = Some(fr);
            }
        }
    }
    // What was written since the last call on every path into each block
    // (an argument may be set up in an earlier block; one written on only
    // some paths isn't an argument: deflate's call through
    // `configuration_table` isn't passed the r8 of an unrelated path).
    // Registers a call is known to leave alone stay (compilers that know
    // their callees set arguments up before an earlier call).
    let n = f.blocks.len();
    let order = f.rpo();
    let transfer = |b: usize, mut set: HashSet<Loc>| -> HashSet<Loc> {
        for s in &f.blocks[b].stmts {
            if let StmtKind::Call { clobbers, ret, .. } = &s.kind {
                set.retain(|l| {
                    matches!(l, Loc::Reg(_)) && !clobbers.contains(l) && ret.as_ref() != Some(l)
                });
            } else {
                set.extend(s.defs());
            }
        }
        set
    };
    // (None: not reached yet, everything.)
    let mut since_out: Vec<Option<HashSet<Loc>>> = vec![None; n];
    let mut since_in: Vec<HashSet<Loc>> = vec![HashSet::default(); n];
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 50 {
        changed = false;
        rounds += 1;
        for &b in &order {
            let mut inn: Option<HashSet<Loc>> = None;
            if b != 0 {
                for &p in &f.blocks[b].preds {
                    let Some(o) = &since_out[p] else { continue };
                    inn = Some(match inn {
                        None => o.clone(),
                        Some(i) => i.intersection(o).copied().collect(),
                    });
                }
            }
            let inn = inn.unwrap_or_default();
            let out = transfer(b, inn.clone());
            since_in[b] = inn;
            if since_out[b].as_ref() != Some(&out) {
                since_out[b] = Some(out);
                changed = true;
            }
        }
    }
    // The integer argument registers nothing has written since the entry
    // (on every path): the caller's parameters, as they came in.
    // (Without a prototype, what the analysis found it reads.)
    let own_params = f.proto.as_ref().map(|p| p.params.len()).or_else(|| {
        f.blocks
            .first()
            .and_then(|b| summary(b.start))
            .map(|k| k.args)
            .filter(|&n| n > 0)
    });
    let all_args: HashSet<Loc> = int_regs.iter().map(|r| Loc::Reg(*r)).collect();
    let mut untouched: Vec<HashSet<Loc>> = vec![all_args.clone(); n];
    if own_params.is_some() && n > 0 {
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (bi, b) in f.blocks.iter().enumerate() {
            for &s in &b.succs {
                preds[s].push(bi);
            }
        }
        let out_of = |set: &HashSet<Loc>, b: &Block| -> HashSet<Loc> {
            let mut o = set.clone();
            for s in &b.stmts {
                for d in s.defs() {
                    o.remove(&d);
                }
                if let StmtKind::Call { clobbers, ret, .. } = &s.kind {
                    for c in clobbers.iter().chain(ret.iter()) {
                        o.remove(c);
                    }
                }
            }
            o
        };
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 50 {
            changed = false;
            rounds += 1;
            for &bi in &order {
                let mut inn = all_args.clone();
                if bi != 0 {
                    for &p in &preds[bi] {
                        let o = out_of(&untouched[p], &f.blocks[p]);
                        inn.retain(|l| o.contains(l));
                    }
                }
                if inn != untouched[bi] {
                    untouched[bi] = inn;
                    changed = true;
                }
            }
        }
    }
    // AArch64's vector registers still as they came in, for a variadic
    // call, and those its own parameters are in (by its prototype, or the
    // code without one: then only what it reads).
    let came_floats: Vec<u8> = match &f.proto {
        Some(p) if conv == Conv::Aapcs64 && elf => {
            let (ints, floats) = crate::decompile::arg_reg_lists(conv);
            p.locations(conv, &ints, &floats)
                .into_iter()
                .filter_map(|l| match l {
                    Some(Loc::Reg(r)) if floats.contains(&r) => Some(r),
                    _ => None,
                })
                .collect()
        }
        None if conv == Conv::Aapcs64 && elf => float_regs.to_vec(),
        _ => Vec::new(),
    };
    let untouched_floats: Vec<HashSet<Loc>> = if came_floats.is_empty() {
        Vec::new()
    } else {
        let all: HashSet<Loc> = came_floats.iter().map(|r| Loc::Reg(*r)).collect();
        let mut at = vec![all.clone(); n];
        let mut again = true;
        while again {
            again = false;
            for &bi in &order {
                let mut inn = all.clone();
                if bi != 0 {
                    for &p in &f.blocks[bi].preds {
                        let mut o = at[p].clone();
                        for d in f.blocks[p].stmts.iter().flat_map(|s| s.defs()) {
                            o.remove(&d);
                        }
                        inn.retain(|l| o.contains(l));
                    }
                }
                if inn != at[bi] {
                    at[bi] = inn;
                    again = true;
                }
            }
        }
        at
    };
    // ... at each call through a pointer, and those some statement reads.
    let mut as_it_came: HashMap<(usize, usize), HashSet<Loc>> = HashMap::default();
    let mut params_read: HashSet<Loc> = HashSet::default();
    if own_params.is_some() {
        for (bi, b) in f.blocks.iter().enumerate() {
            let mut here = untouched[bi].clone();
            for (i, s) in b.stmts.iter().enumerate() {
                params_read.extend(s.uses().into_iter().filter(|l| here.contains(l)));
                if matches!(s.kind, StmtKind::Call { callee: Callee::Ptr(_), .. }) && !here.is_empty() {
                    as_it_came.insert((bi, i), here.clone());
                }
                for d in s.defs() {
                    here.remove(&d);
                }
                if let StmtKind::Call { clobbers, ret, .. } = &s.kind {
                    for c in clobbers.iter().chain(ret.iter()) {
                        here.remove(c);
                    }
                }
            }
        }
    }
    let frame_locals = frame_locals(f);
    // 32-bit x86: each call's stack pointer and how many arguments it
    // takes, where known (what was pushed before it and not taken stays
    // for a later call: `push x; push y; call one_arg; add esp, 4; push z;
    // call three_args`).
    // (`call next; pop ebx`, the code's own address: what the call pushes is
    // no argument, though a later call's padding is in its place.)
    let own_address = |s: &Stmt| {
        matches!(&s.kind, StmtKind::Store(_, Expr::Global(g), 4) | StmtKind::Assign(Loc::Stack(..), Expr::Global(g))
            if s.addrs.contains(&g.wrapping_sub(5)))
    };
    let mut written_slots: HashMap<i64, Vec<(usize, usize)>> = HashMap::default();
    if f.conv == Conv::Cdecl32 {
        for (bi, b) in f.blocks.iter().enumerate() {
            for (i, s) in b.stmts.iter().enumerate().filter(|(_, s)| !own_address(s)) {
                if let StmtKind::Store(Expr::StackAddr(o), ..) = &s.kind {
                    written_slots.entry(*o).or_default().push((bi, i));
                } else {
                    for l in s.defs() {
                        if let Loc::Stack(o, _) = l {
                            written_slots.entry(o).or_default().push((bi, i));
                        }
                    }
                }
            }
        }
    }
    // The slots written, since the last call, in every one of the blocks that
    // meet in each.
    let pushed: Vec<HashSet<i64>> = if f.conv == Conv::Cdecl32 && !crate::switches::on("KIRE_PUSHED_BEFORE_JOIN_LOST") {
        let after: Vec<HashSet<i64>> = f
            .blocks
            .iter()
            .map(|b| {
                b.stmts
                    .iter()
                    .rev()
                    .take_while(|s| !matches!(s.kind, StmtKind::Call { .. }))
                    .flat_map(Stmt::defs)
                    .filter_map(|l| if let Loc::Stack(o, _) = l { Some(o) } else { None })
                    .collect()
            })
            .collect();
        f.blocks
            .iter()
            .map(|b| match &b.preds[..] {
                [first, rest @ ..] if !rest.is_empty() => {
                    after[*first].iter().copied().filter(|o| rest.iter().all(|p| after[*p].contains(o))).collect()
                }
                _ => HashSet::default(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let call_marks: Vec<HashMap<usize, (i64, usize)>> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(bi, b)| {
            // (sp, arguments known, stack slots a function of the binary
            // reads) of each call.
            let calls: Vec<(usize, i64, Option<usize>, Option<usize>)> = b
                .stmts
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    let StmtKind::Call { callee, hints, .. } = &s.kind else {
                        return None;
                    };
                    let reads = via(callee)
                        .and_then(summary)
                        .filter(|k| !k.variadic && !protos.contains_key(&(bi, i)))
                        .and_then(|k| k.stack_args);
                    Some((i, hints.sp?, hints.nargs, reads))
                })
                .collect();
            calls
                .iter()
                .enumerate()
                .filter_map(|(c, &(i, sp, n, reads))| {
                    // A function that reads k stack slots, when a later
                    // call's arguments begin at or below where the k end:
                    // the rest are that call's (MSVC pushes an outer call's
                    // last arguments, then works out an inner call:
                    // `sum4(a, twice(b), c, d)`).
                    let n = n.or_else(|| {
                        let k = reads?;
                        calls[c + 1..]
                            .iter()
                            .any(|&(_, sp2, ..)| sp2 <= sp + 4 * k as i64)
                            .then_some(k)
                    })?;
                    Some((i, (sp, n)))
                })
                .collect()
        })
        .collect();
    // Calls through a register that holds an argument register's value as
    // it came in, that register still holding it there (or what a call
    // left in it): the call -> that register.
    let self_args = self_arg_regs(f, &int_regs);
    // For a block with one block before it, the only way there: the
    // registers that one sets and then reads itself, as it leaves them.
    let ptr_calls = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .any(|st| matches!(st.kind, StmtKind::Call { callee: Callee::Ptr(_), tail: false, args: ref a, .. } if a.is_empty()));
    let used_after_set: Vec<HashSet<Loc>> = if !ptr_calls {
        vec![HashSet::default(); n]
    } else {
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (bi, b) in f.blocks.iter().enumerate() {
            for &s in &b.succs {
                preds[s].push(bi);
            }
        }
        (0..n)
            .map(|bi| {
                let mut out: HashSet<Loc> = HashSet::default();
                let [p] = preds[bi].as_slice() else { return out };
                let mut set: HashSet<Loc> = HashSet::default();
                for s in &f.blocks[*p].stmts {
                    for u in s.uses() {
                        if set.contains(&u) {
                            out.insert(u);
                        }
                    }
                    for d in s.defs() {
                        out.remove(&d);
                        set.insert(d);
                    }
                }
                out
            })
            .collect()
    };
    // 32-bit x86's stack slots in memory that also hold floats (the bytes a
    // call's struct is copied to): an integer passed there is read as one,
    // not `make5(*(float*)&var_e0[48], ...)`. Change 1007.
    let float_memory: HashSet<i64> = if conv == Conv::Cdecl32 && crate::decompile::proto::Proto::small_structs32() {
        f.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .flat_map(|s| match &s.kind {
                // (And a word that a wider store covers, `movaps [esp],
                // xmm0` of a struct's twelve bytes and the `int` after it.)
                StmtKind::Store(Expr::StackAddr(o), _, w @ (8 | 16)) => (*o..*o + i64::from(*w)).step_by(4).collect(),
                StmtKind::Store(Expr::StackAddr(o), ..) if f.float_slots.contains(o) => vec![*o],
                _ => Vec::new(),
            })
            .collect()
    } else {
        HashSet::default()
    };
    // Stack slots given 8 bytes at once somewhere (their halves aren't
    // separate variables there).
    let wide8: HashSet<i64> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs())
        .filter_map(|l| match l {
            Loc::Stack(o, 8) => Some(o),
            _ => None,
        })
        .collect();
    // The stack slots written before the call's block since the last call:
    // a stack argument stored before a conditional instruction splits the
    // block (32-bit ARM's `str ip, [sp]; ...; movge r0, r5; bl
    // sqlite3VdbeAddOp3`, Thumb SQLite's `codeDistinct` passing four of
    // five). On 64-bit ARM, which takes only slots written (not every slot
    // the callee's summary says it reads: MSVC ARM64 SDL3's
    // `VULKAN_UpdateTextureInternal` "13 of 11" at c802), those on any way
    // into the block; elsewhere in the blocks leading only to it. Changes
    // 783, 803 and 805, `KIRE_STACK_ARGS_CHAIN_OFF`.
    let chain_stack: Vec<Vec<Loc>> = if crate::switches::on("KIRE_STACK_ARGS_CHAIN_OFF") {
        vec![Vec::new(); f.blocks.len()]
    } else if conv == Conv::Aapcs64 {
        stack_written_on_every_way(f)
    } else {
        stack_written_leading_only_here(f)
    };
    // (`long double`s set for a variadic call whose format isn't known,
    // `fmt` one of two on the way: Redis's `ld2string`. Change 1045.)
    let longs: Vec<Vec<i64>> = if conv == Conv::SysV && protos.values().any(|p| p.variadic) {
        stack_written_on_every_way(f)
            .into_iter()
            .map(|v| {
                v.into_iter()
                    .filter_map(|l| match l {
                        Loc::Stack(o, crate::decompile::simplify::X87_W) => Some(o),
                        _ => None,
                    })
                    .collect()
            })
            .collect()
    } else {
        Vec::new()
    };
    // The addresses that registers and stack slots hold as each block
    // starts, for a format's (32-bit x86, only with a variadic call).
    let addresses = if conv == Conv::Cdecl32 && protos.values().any(|p| p.variadic) {
        known_addresses(f)
    } else {
        Vec::new()
    };
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for i in 0..b.stmts.len() {
            // A function in the binary: what it really takes and changes.
            let known = match &b.stmts[i].kind {
                StmtKind::Call { callee, .. } => via(callee).and_then(summary),
                _ => None,
            };
            let pr = protos.get(&(bi, i));
            let StmtKind::Call {
                callee,
                arg_regs,
                args,
                hints,
                ..
            } = &b.stmts[i].kind
            else {
                continue;
            };
            // The stack pointer at the call, noted by the stack pass; the
            // number of arguments, when the lifter knows it (functions that
            // pop their arguments, Windows APIs).
            let sp = hints.sp;
            let nargs = hints.nargs.or_else(|| {
                (conv == Conv::Cdecl32)
                    .then(|| call_marks[bi].get(&i).map(|m| m.1))
                    .flatten()
            });
            // (32-bit x86, a format: what it takes. clang takes some of the
            // arguments off after the call and leaves the rest there for the
            // next call's; position-independent code loads the format's
            // address in a register first. Change 1053,
            // `KIRE_X86_FORMAT_COUNT_OFF`.)
            let nargs = pr
                .filter(|p| {
                    conv == Conv::Cdecl32
                        && p.variadic
                        && !p.params.is_empty()
                        && p.params.iter().all(|q| q.ty.size <= 4 && q.ty.kind != crate::decompile::proto::TKind::Aggregate)
                        && !crate::switches::on("KIRE_X86_FORMAT_COUNT_OFF")
                })
                .and_then(|p| {
                    let at = sp? + if tail_call(&b.stmts[i]) { 4 } else { 0 } + 4 * (p.params.len() as i64 - 1);
                    let fmt = pushed_address(&b.stmts[..i], at, addresses.get(bi)?).and_then(string_at)?;
                    let (ints, floats) = format_counts(&fmt)?;
                    Some(p.params.len() + ints + format_wide_ints(&fmt) + 2 * floats)
                })
                .or(nargs);
            let maxargs = hints.maxargs;
            let regargs = hints.regargs;
            if !args.is_empty() {
                continue;
            }
            // (An instruction that takes nothing: `push ecx`, which only
            // makes room, isn't its argument (`__x87_clex(a1)` in the C
            // runtime's `_clearfp`, x86). Change 1003.)
            if matches!(callee, Callee::Named(n) if matches!(n.as_str(), "__x87_clex" | "__debugbreak" | "__halt")) {
                continue;
            }
            let arg_regs = arg_regs.clone();
            let mut written: HashSet<Loc> = HashSet::default();
            // (The same, the last written first: of two stores to an
            // argument's slot, `push rax` then `mov dword [rsp], -6`, the
            // second is the argument.)
            let mut latest: Vec<Loc> = Vec::new();
            let mut call_before = false;
            // Registers a call in between changes (or returns in).
            let mut blocked: HashSet<Loc> = HashSet::default();
            // Stack slots from here up stored before the calls in between
            // are still there for this call: those calls took less.
            let mut pending: Option<i64> = Some(i64::MIN);
            // (Slots stored to as memory since the last call, a slot the
            // stack pass left in memory, written at two widths or read after
            // the call: clang's `push rax` making room, then `mov dword
            // [rsp], edx` the seventh argument and `pop rcx` after, OpenSSL's
            // `EVP_PKEY_CTX_add1_tls1_prf_seed` passing six of seven. Change
            // 784, `KIRE_STACK_ARGS_MEMORY_OFF`.)
            let mut stored: Vec<Loc> = Vec::new();
            if !crate::switches::on("KIRE_STACK_ARGS_MEMORY_OFF") {
                for s in b.stmts[..i].iter().rev() {
                    if matches!(s.kind, StmtKind::Call { .. }) {
                        break;
                    }
                    if let StmtKind::Store(Expr::StackAddr(o), _, w) = &s.kind
                        && !stored.iter().any(|l| matches!(l, Loc::Stack(x, _) if x == o))
                    {
                        stored.push(Loc::Stack(*o, *w));
                    }
                }
            }
            for (j, s) in b.stmts[..i].iter().enumerate().rev() {
                if let StmtKind::Call { clobbers, ret, .. } = &s.kind {
                    call_before = true;
                    blocked.extend(clobbers.iter().copied());
                    blocked.extend(ret.iter().copied());
                    pending = match (pending, call_marks[bi].get(&j)) {
                        (Some(p), Some(&(csp, n))) if conv == Conv::Cdecl32 => {
                            Some(p.max(csp + 4 * n as i64))
                        }
                        _ => None,
                    };
                    continue;
                }
                for d in s.defs() {
                    // Stack arguments are stored after the last call, or
                    // before it and left there (not a variable of the
                    // function's own: those are read).
                    if call_before
                        && !matches!(d, Loc::Reg(_))
                        && !matches!((d, pending), (Loc::Stack(o, _), Some(p))
                            if o >= p && !frame_locals.contains(&o))
                    {
                        continue;
                    }
                    if !blocked.contains(&d) && written.insert(d) {
                        latest.push(d);
                    }
                }
            }
            // A call that doesn't return (`__stack_chk_fail`, `exit(1)`):
            // its arguments are set up next to it, not on the way there.
            let noreturn = b.stmts[i + 1..]
                .iter()
                .find(|s| !matches!(s.kind, StmtKind::Nop))
                .is_some_and(|s| matches!(s.kind, StmtKind::NoReturn));
            // Set up next to the call (for a variadic callee: registers
            // set on the way there are as likely its caller's).
            let local = arg_regs
                .iter()
                .rposition(|r| written.contains(r))
                .map_or(0, |k| k + 1);
            if !noreturn {
                written.extend(
                    since_in[bi]
                        .iter()
                        .copied()
                        .filter(|l| matches!(l, Loc::Reg(_)) && !blocked.contains(l)),
                );
            }
            let _ = call_before;
            let mut count = 0;
            for (k, r) in arg_regs.iter().enumerate() {
                if written.contains(r) {
                    count = k + 1;
                }
            }
            // A call through a pointer that says nothing of what it takes:
            // the highest register set only to be compared is no argument
            // when it is compared with the pointer itself, or when one
            // below it isn't set (r9 tested, rdx to r8 as they came in).
            if known.is_none()
                && pr.is_none()
                && let Some(cs) = compared.get(&(bi, i))
                && let StmtKind::Call {
                    callee: Callee::Ptr(target),
                    ..
                } = &b.stmts[i].kind
            {
                while count > 0 {
                    let r = arg_regs[count - 1];
                    let Some((_, others)) = cs.iter().find(|(l, _)| *l == r) else {
                        break;
                    };
                    let gap = arg_regs[..count - 1].iter().any(|l| !written.contains(l));
                    if !(gap || others.iter().any(|o| o == target)) {
                        break;
                    }
                    count = arg_regs[..count - 1]
                        .iter()
                        .rposition(|l| written.contains(l))
                        .map_or(0, |k| k + 1);
                }
            }
            // ... and none from the one that holds the pointer called
            // itself, as it came in, up: `OPENSSL_sk_pop_free(st, func)`
            // keeps func in r14 for `call *r14` in its loop, rsi still
            // holding it, rdx as it came and rcx a value worked with (it
            // took four arguments, and every caller passed garbage in rdx)
            // (`KIRE_PTR_CALL_SELF_ARG_OFF`: as before change 401).
            if known.is_none()
                && pr.is_none()
                && matches!(b.stmts[i].kind, StmtKind::Call { callee: Callee::Ptr(_), .. })
                && !crate::switches::on("KIRE_PTR_CALL_SELF_ARG_OFF")
                && let Some(x) = self_args.get(&(bi, i))
                && let Some(k) = arg_regs.iter().position(|r| *r == Loc::Reg(*x))
            {
                count = count.min(k);
            }
            // ... and, in a call that comes back (not a jump on with what
            // came in: Lua's `luaE_warning`, `jmp *rax` with rsi and rdx
            // passed on), the highest register set only to be read on the
            // way there when one below it isn't set: a value worked with
            // (clang's `rcx = p->z; ...; call *rax` with rsi and rdx as
            // they came: SQLite's destructor calls), not an argument
            // (`KIRE_PTR_CALL_USED_REG_OFF`: as before change 401).
            if known.is_none()
                && pr.is_none()
                && matches!(b.stmts[i].kind, StmtKind::Call { callee: Callee::Ptr(_), tail: false, .. })
                && !crate::switches::on("KIRE_PTR_CALL_USED_REG_OFF")
            {
                let set = |l: &Loc| written.contains(l);
                while count > 1 {
                    let r = arg_regs[count - 1];
                    let gap = arg_regs[..count - 1].iter().any(|l| !set(l));
                    // (Set in the block, or in the one block before it,
                    // the only way there: `mov rcx, [rbx+8]; mov rdi,
                    // [rcx+r15*8]; test rdi, rdi; je` ends a block.)
                    let read = match (0..i).rev().find(|&j| b.stmts[j].defs().contains(&r)) {
                        Some(j) => b.stmts[j + 1..i].iter().any(|s| s.uses().contains(&r)),
                        None => used_after_set[bi].contains(&r),
                    };
                    if !(gap && read) {
                        break;
                    }
                    count = arg_regs[..count - 1].iter().rposition(set).map_or(0, |k| k + 1);
                }
            }
            if let Some(k) = &known
                && pr.is_none()
            {
                count = if k.variadic {
                    local.max(k.args)
                } else {
                    k.args
                }
                .min(arg_regs.len());
            }
            if let Some(m) = maxargs {
                count = count.min(m);
            }
            // (Those still in place from the function's own parameters too:
            // `void ended(std::ostream& o, char c) { o.put(c); }`.)
            if let Some(n) = regargs {
                count = n.min(arg_regs.len());
            }
            // A jump on to a function that doesn't say how many arguments
            // it takes (or takes more: `...`) passes on its caller's own
            // parameters still as they came in (`return open64(zFile,
            // flags, mode)`).
            let tail = matches!(b.stmts[i].kind, StmtKind::Call { tail: true, .. });
            let unsure = match (&known, pr) {
                (_, Some(p)) => p.variadic,
                (Some(k), None) => k.variadic,
                (None, None) => true,
            };
            if tail
                && unsure
                && let Some(n) = own_params
            {
                let mut here = untouched[bi].clone();
                for s in &b.stmts[..i] {
                    for d in s.defs() {
                        here.remove(&d);
                    }
                    if let StmtKind::Call { clobbers, ret, .. } = &s.kind {
                        for c in clobbers.iter().chain(ret.iter()) {
                            here.remove(c);
                        }
                    }
                }
                for (k, r) in arg_regs.iter().enumerate().take(n) {
                    if here.contains(r) || written.contains(r) {
                        count = count.max(k + 1);
                    } else {
                        break;
                    }
                }
            }
            // A variadic callee given a format just before: as many
            // arguments as its conversions take, no more (not the registers
            // left as they came in: BusyBox's `bb_perror_msg("can't
            // execute '%s'", *argv, edx, 126)`) and no fewer.
            if unsure && !crate::switches::on("KIRE_FORMAT_ARGS_OFF") {
                let fixed = match (&known, pr) {
                    (_, Some(p)) if p.variadic => Some(p.params.len()),
                    (Some(k), None) if k.variadic => Some(k.args),
                    // (A callee nothing describes, given a printf format
                    // first: SDL's `return SDL_SetError("Parameter '%s' is
                    // invalid", "name")` on Win64, a jump on that passed
                    // the caller's r8 and r9 as more.)
                    (None, None) if !crate::switches::on("KIRE_FORMAT_UNKNOWN_OFF") => Some(1),
                    _ => None,
                };
                if let Some(fixed) = fixed.filter(|n| *n > 0 && *n <= arg_regs.len())
                    && let fl = arg_regs[fixed - 1]
                    && let Some(Some((ints, floats))) = b.stmts[..i].iter().rev().find_map(|x| {
                        if !x.defs().contains(&fl) {
                            return None;
                        }
                        Some(match &x.kind {
                            StmtKind::Assign(d, Expr::Global(a) | Expr::Const(a, _)) if *d == fl => {
                                string_at(*a).and_then(|s| format_counts(&s))
                            }
                            _ => None,
                        })
                    })
                {
                    // (More too: a format's argument left in its register
                    // as it came in, `jmp warn_msg` with name still in rsi,
                    // had been dropped. On RISC-V variadic floats also go in
                    // integer argument registers a0-a7.)
                    let extra = if matches!(conv, Conv::RiscV32 | Conv::RiscV64) {
                        ints + floats
                    } else {
                        ints
                    };
                    count = (fixed + extra).min(arg_regs.len());
                }
            }
            // A call through a pointer nothing describes: a last
            // argument register the pointer is worked out from is the
            // pointer's, not an argument (`lea rdx, [table]; call [rdx+rax+8]`,
            // `mov rdx, [rax+16]; call rdx`).
            if known.is_none()
                && pr.is_none()
                && let StmtKind::Call {
                    callee: Callee::Ptr(target),
                    ..
                } = &b.stmts[i].kind
            {
                // If the indirect call target is itself an argument register
                // (`call r8`), neither it nor any higher argument register can
                // be a real argument to that call.
                if let Expr::Loc(Loc::Reg(tr)) = target
                    && let Some(k) = arg_regs.iter().position(|l| *l == Loc::Reg(*tr))
                {
                    count = count.min(k);
                }
                while count > 0
                    && let Loc::Reg(r) = arg_regs[count - 1]
                    && target.count_loc(Loc::Reg(r)) > 0
                {
                    count -= 1;
                }
            }
            let mut narrow: Vec<usize> = Vec::new();
            // ... and a virtual call passes the object whose table it is
            // through, in place as it came in too: `w->write(c)` first in a
            // function was `(*a1->vptr)()`. With it the parameters of its
            // own nothing else in it reads, still in place (`c`, which its
            // callers pass). Change 1103, `KIRE_VIRTUAL_CALL_BARE`.
            if known.is_none()
                && pr.is_none()
                && conv != Conv::Cdecl32
                && let Some(Loc::Reg(this)) = arg_regs.first().copied()
                && let Some(slot) = this_of_virtual(&b.stmts[..i], &b.stmts[i], this)
                && !crate::switches::on("KIRE_VIRTUAL_CALL_BARE")
            {
                count = count.max(1);
                // (Or that one of this class takes, as the function in
                // that slot of its vtable shows.)
                let came = as_it_came.get(&(bi, i));
                let takes = came
                    .filter(|c| c.contains(&Loc::Reg(this)))
                    .and_then(|_| f.own_methods.get(&slot))
                    .map_or(&[][..], |w| w);
                let from = count;
                while count < own_params.unwrap_or(0).min(arg_regs.len())
                    && let l = arg_regs[count]
                    && came.is_some_and(|c| c.contains(&l))
                    && (count < takes.len() || takes.is_empty() && !params_read.contains(&l))
                {
                    count += 1;
                }
                // (`int c`, as the method takes it.)
                narrow = (from..count).filter(|&k| takes.get(k) == Some(&4)).collect();
            }
            let mut new_args: Vec<Expr> = arg_regs[..count].iter().map(|l| Expr::Loc(*l)).collect();
            for k in narrow {
                new_args[k] = Expr::trunc(new_args[k].clone(), 4);
            }
            // 32-bit x86: what the callee takes in registers (`this` in
            // ecx), or `this` of a virtual call (MSVC's thiscall).
            let mut this_ecx = false;
            if conv == Conv::Cdecl32 && pr.is_none() {
                let regs = match &known {
                    Some(k) => k.regs.clone(),
                    None => {
                        let r: Vec<u8> = this_of_virtual(&b.stmts[..i], &b.stmts[i], crate::decompile::x86::RCX)
                            .map(|_| crate::decompile::x86::RCX)
                            .into_iter()
                            .collect();
                        this_ecx = !r.is_empty();
                        r
                    }
                };
                new_args.extend(regs.iter().map(|r| Expr::Loc(Loc::Reg(*r))));
            }
            // A function of the binary's that takes `double`s (counted apart
            // from the integer arguments: after them, as its parameters are).
            // (o32: $f12 in a0/a1's place, $f14 in a2/a3's.)
            if pr.is_none()
                && conv == Conv::O32
                && let Some(k) = &known
                && k.fargs > 0
            {
                let (_, float_regs) = crate::decompile::arg_reg_lists(conv);
                new_args = vec![Expr::Loc(Loc::Reg(float_regs[0]))];
                if k.fargs > 1 {
                    new_args.push(Expr::Loc(Loc::Reg(float_regs[1])));
                } else {
                    new_args.extend((2..count.max(k.args).min(4)).map(|r| Expr::Loc(arg_regs[r])));
                }
            } else if pr.is_none()
                && let Some(k) = &known
                && k.fargs > 0
                && !matches!(
                    conv,
                    Conv::Win64 | Conv::Cdecl32 | Conv::GoAmd64 | Conv::GoArm64
                )
            {
                let (_, float_regs) = crate::decompile::arg_reg_lists(conv);
                // (ARM: `float`s in singles, as AAPCS gives them out;
                // change 625.)
                if arm_singles(conv) && !k.floats4.is_empty() {
                    new_args.extend(arm_vfp_regs(k.fargs, &k.floats4).into_iter().map(Expr::Loc));
                } else {
                    new_args.extend(float_regs.iter().take(k.fargs).map(|r| Expr::Loc(Loc::Reg(*r))));
                }
            }
            // Win64: an argument the callee takes in its vector register
            // (`lua_pushnumber(L, n)`: rcx and xmm1). Change 779.
            if pr.is_none()
                && conv == Conv::Win64
                && let Some(k) = &known
                && !k.wfloats.is_empty()
            {
                let (_, float_regs) = crate::decompile::arg_reg_lists(conv);
                for &p in &k.wfloats {
                    if let Some(a) = new_args.get_mut(p as usize) {
                        *a = Expr::Loc(Loc::Reg(float_regs[p as usize]));
                    }
                }
            }
            // Stack arguments: slots at sp + home area, written before the
            // call; none for a callee known to take fewer than its
            // registers hold.
            // (32-bit ARM and MIPS: not one reading stack arguments, a
            // 64-bit parameter skipping the last register to the stack:
            // SQLite's `bindText(p, i, zData, nData, xDel, enc)` reads
            // three registers and four stack slots. Change 762,
            // `KIRE_VARIADIC_32_OFF`.)
            let regs_suffice = known.as_ref().is_some_and(|k| {
                !k.variadic
                    && !(matches!(conv, Conv::Aapcs32 | Conv::O32)
                        && k.stack_args.is_some_and(|n| n > 0)
                        && !crate::switches::on("KIRE_VARIADIC_32_OFF"))
                    && match conv {
                        Conv::Win64 => k.args < 4,
                        Conv::SysV => k.args < 6,
                        Conv::Aapcs64 | Conv::RiscV32 | Conv::RiscV64 => k.args < 8,
                        Conv::Aapcs32 | Conv::O32 => k.args < 4,
                        Conv::GoAmd64 => k.args < 9,
                        Conv::GoArm64 => k.args < 16,
                        Conv::Cdecl32 => false,
                    }
            });
            // A jump to a function on 32-bit x86: it takes its caller's
            // stack arguments, as many as it reads.
            let tail = matches!(b.stmts[i].kind, StmtKind::Call { tail: true, .. });
            if conv == Conv::Cdecl32
                && tail
                && let Some(n) = known.as_ref().and_then(|k| k.stack_args).filter(|n| *n > 0)
            {
                for j in 0..n {
                    new_args.push(Expr::Loc(Loc::Stack(4 + 4 * j as i64, 4)));
                }
            } else if let Some(sp) = sp.filter(|_| !regs_suffice).filter(|_| {
                // (SysV and AAPCS64: stack arguments come after every
                // register one; with fewer registers set, a slot written
                // before the call is something else, `push rax` keeping
                // the stack aligned. Unless what the callee takes says.)
                !matches!(
                    conv,
                    Conv::SysV
                        | Conv::Aapcs64
                        | Conv::Aapcs32
                        | Conv::O32
                        | Conv::RiscV32
                        | Conv::RiscV64
                        | Conv::GoAmd64
                        | Conv::GoArm64
                ) || count >= arg_regs.len()
                    || nargs.is_some()
                    || pr.is_some()
                    || known
                        .as_ref()
                        .is_some_and(|k| k.stack_args.is_some_and(|n| n > 0))
            }) {
                let (first, step) = match conv {
                    // (A jump: past the return address the caller pushed.)
                    Conv::Win64 if tail => (sp + 0x28, 8),
                    Conv::Win64 => (sp + 0x20, 8),
                    Conv::SysV | Conv::GoAmd64 if tail => (sp + 8, 8),
                    // (A jump: past the return address the caller pushed.)
                    Conv::Cdecl32 if tail => (sp + 4, 4),
                    Conv::Cdecl32 => (sp, 4),
                    Conv::SysV | Conv::GoAmd64 => (sp, 8),
                    Conv::Aapcs64 | Conv::GoArm64 | Conv::RiscV64 => (sp, 8),
                    Conv::Aapcs32 | Conv::RiscV32 => (sp, 4),
                    Conv::O32 => (sp + 16, 4),
                };
                let mut k = 0;
                let mut o = first;
                // Known: exactly that many (or at most that many).
                // A function of the binary takes the stack arguments it
                // reads (none where it reads none: 32-bit x86 aside, where
                // what was pushed may be its arguments still).
                // Win64: a prototype's parameters past the four registers
                // are on the stack, one slot each.
                let proto_stack = pr
                    .filter(|p| conv == Conv::Win64 && !p.variadic && p.params.len() > 4)
                    .map(|p| p.params.len() - 4);
                let stack_args = nargs
                    .or(maxargs.map(|m| m.saturating_sub(count)))
                    .or(proto_stack)
                    .or(known
                        .as_ref()
                        .filter(|k| !k.variadic && conv != Conv::Cdecl32 && pr.is_none())
                        .and_then(|k| k.stack_args));
                // 32-bit x86: past the slots a function of the binary reads,
                // not a local of this one (`push ecx` making room for a
                // variable the code reads later).
                let reads = known
                    .as_ref()
                    .filter(|k| conv == Conv::Cdecl32 && !k.variadic && pr.is_none())
                    .and_then(|k| k.stack_args)
                    .filter(|n| *n > 0);
                loop {
                    if stack_args.is_some_and(|n| k >= n) {
                        break;
                    }
                    if reads.is_some_and(|n| k >= n) && frame_locals.contains(&o) {
                        break;
                    }
                    // (o32: a 64-bit argument at the next multiple of 8,
                    // the word before it padding.)
                    if conv == Conv::O32
                        && o.rem_euclid(8) == 4
                        && !latest
                            .iter()
                            .any(|l| matches!(l, Loc::Stack(x, _) if *x == o))
                        && latest
                            .iter()
                            .any(|l| matches!(l, Loc::Stack(x, 8) if *x == o + 4))
                    {
                        o += 4;
                    }
                    let slot = latest
                        .iter()
                        .find(|l| matches!(l, Loc::Stack(x, _) if *x == o))
                        .copied()
                        // (Written in the blocks leading only here, for a
                        // function of the binary reading stack arguments,
                        // no call in this block before it; or stored to as
                        // memory in this block. Not for a jump on: the slots
                        // at its sp are the caller's own stack arguments, a
                        // stripped ARM-mode SQLite's `sub_84764` passing
                        // sixteen.)
                        .or_else(|| {
                            (!tail && known
                                .as_ref()
                                .is_some_and(|kn| !kn.variadic && kn.stack_args.is_some_and(|n| n > 0)))
                                .then(|| {
                                    // (A wider store covering the slot, a 16-byte
                                    // copy of two of its own stack arguments: the
                                    // slot's part, clang OpenSSL's
                                    // `tls_new_record_layer` passing eighteen.)
                                    stored
                                        .iter()
                                        .find(|l| {
                                            matches!(l, Loc::Stack(x, w)
                                                if *x == o || (conv != Conv::Cdecl32 && *x <= o && o < *x + *w as i64))
                                        })
                                        .map(|l| match l {
                                            Loc::Stack(x, _) if *x == o => *l,
                                            _ => Loc::Stack(o, step as u8),
                                        })
                                        .or_else(|| {
                                            (!call_before)
                                                .then(|| {
                                                    chain_stack[bi]
                                                        .iter()
                                                        .find(|l| matches!(l, Loc::Stack(x, _) if *x == o))
                                                        .copied()
                                                })
                                                .flatten()
                                        })
                                        // (64-bit ARM, where the slot as it is at the
                                        // call is not taken, below: a slot not written
                                        // between written ones the callee reads, an
                                        // argument all the same. Not one past the last
                                        // written: the callee's summary may count slots
                                        // it doesn't take, MSVC ARM64's "13 of 11".
                                        // Changes 803 and 805.)
                                        // (32-bit x86, as 783 had it: the slot as it is
                                        // at the call, as far as the callee reads; MSVC
                                        // x86's pushes made SDL3 x86's `wrong_args` 304
                                        // -> 242 so, and its summaries' counts hold. No
                                        // slots between written ones there either: past
                                        // an earlier call they made cl x86 Lua's
                                        // `str_format` pass a pointer as a double's half.
                                        // Win64 too: MSVC x64 stores them through a copy
                                        // of the stack pointer (`mov r11, rsp; ... mov
                                        // [r11-0x48], r9`), not seen as stores to the
                                        // slots here, SDL3's `win_get_filters` calling
                                        // `convert_filters` with all twelve. Change 804.)
                                        // (Everywhere but 64-bit ARM, whose summaries
                                        // alone count slots the function doesn't take:
                                        // SysV, clang busybox's `dolisten` passing
                                        // `recv_from_to` seven at c802, six at c804.
                                        // Change 805.)
                                        .or_else(|| {
                                            (conv != Conv::Aapcs64
                                                && !call_before
                                                && !crate::switches::on("KIRE_STACK_ARGS_CHAIN_OFF")
                                                && known
                                                    .as_ref()
                                                    .and_then(|kn| kn.stack_args)
                                                    .is_some_and(|n| o < first + n as i64 * step))
                                            .then_some(Loc::Stack(o, step as u8))
                                        })
                                        .or_else(|| {
                                            (conv == Conv::Aapcs64).then_some(())?;
                                            let end = first
                                                + known.as_ref().and_then(|kn| kn.stack_args).unwrap_or(0) as i64 * step;
                                            let after = |x: i64| x > o && x < end;
                                            (latest.iter().any(|l| matches!(l, Loc::Stack(x, _) if after(*x)))
                                                || stored.iter().any(|l| matches!(l, Loc::Stack(x, _) if after(*x)))
                                                || (!call_before
                                                    && chain_stack[bi]
                                                        .iter()
                                                        .any(|l| matches!(l, Loc::Stack(x, _) if after(*x)))))
                                            .then_some(Loc::Stack(o, step as u8))
                                        })
                                })
                                .flatten()
                        })
                        // An argument the callee is known to take, set up
                        // before a branch.
                        // (32-bit x86, where how many comes from what the
                        // caller takes off the stack after the call: not a
                        // word nothing in the function ever writes, gcc's
                        // `sub esp, 8` before two pushes, which keeps the
                        // stack aligned. `put(level, f, var_14, var_10,
                        // var_c, var_8)`. Change 1053, `KIRE_PADDING_PASSED`.)
                        .or_else(|| {
                            nargs
                                .or(proto_stack)
                                .filter(|_| {
                                    conv != Conv::Cdecl32
                                        || pr.is_some()
                                        || o >= 0
                                        // (Not only after the call: the next
                                        // call's argument, pushed where the
                                        // padding was.)
                                        || written_slots.get(&o).is_some_and(|w| w.iter().any(|&(b, k)| b != bi || k < i))
                                        || crate::switches::on("KIRE_PADDING_PASSED")
                                })
                                .map(|_| Loc::Stack(o, step as u8))
                        })
                        // (32-bit x86, a function nothing is known of: pushed
                        // in each of the blocks that meet in this one, clang's
                        // `return k < 4 ? put(shared, names[k]) : put(0,
                        // "many")`, one call after two pairs of pushes. Change
                        // 1053, `KIRE_PUSHED_BEFORE_JOIN_LOST`.)
                        .or_else(|| {
                            (pr.is_none()
                                && known.is_none()
                                && !call_before
                                && !frame_locals.contains(&o)
                                && pushed.get(bi).is_some_and(|p| p.contains(&o)))
                            .then_some(Loc::Stack(o, step as u8))
                        })
                        // A jump on to a function of the binary reading
                        // stack arguments (SysV, Win64, AAPCS64): those
                        // it doesn't write are its own as they came
                        // (`inc rsi; jmp init8` with the caller's two
                        // stack arguments in place). Change 759,
                        // `KIRE_TAIL_STACK_ARGS_OFF`.
                        .or_else(|| {
                            (tail
                                && matches!(conv, Conv::SysV | Conv::Win64 | Conv::Aapcs64)
                                && stack_args.is_some_and(|n| k < n)
                                && known.is_some()
                                && !crate::switches::on("KIRE_TAIL_STACK_ARGS_OFF"))
                            .then_some(Loc::Stack(o, step as u8))
                        });
                    match slot {
                        Some(l) => {
                            if conv == Conv::Win64 && count < 4 {
                                // Register arguments not all set: pad.
                                for r in &arg_regs[count..] {
                                    new_args.push(Expr::Loc(*r));
                                }
                                count = 4;
                            }
                            // Two 8-byte arguments stored at once from a
                            // vector register (`xorps xmm0, xmm0; movups
                            // [rsp], xmm0`: clang OpenSSL's
                            // `ossl_cipher_generic_initkey(..., NULL, NULL)`;
                            // `movaps xmm0, [rsp+0x40]; movups [rsp+8], xmm0`
                            // passing two of its own on) to a function of the
                            // binary without a prototype that reads both
                            // slots, neither as one wider value: each its
                            // half, as change 728 does with a prototype (not
                            // the 16 bytes as one argument, a `double`, and
                            // the second left out: some of clang OpenSSL's
                            // 185 calls with too few arguments to a function
                            // taking more than six, at c754). Not the
                            // function's own stack arguments copied on
                            // (`own_stack_args_on`). Change 758,
                            // `KIRE_VECTOR_ARG_HALVES_BLIND_OFF`.
                            if let Loc::Stack(_, 16) = l
                                && step == 8
                                && matches!(conv, Conv::SysV | Conv::Win64)
                                && pr.is_none()
                                && let Some(kk) = known.as_ref()
                                && kk.stack_args.is_some_and(|n| n >= k + 2)
                                && !kk.stack_whole.contains(&(k as u8))
                                && !kk.stack_whole.contains(&(k as u8 + 1))
                                && !crate::switches::on("KIRE_VECTOR_ARG_HALVES_BLIND_OFF")
                                && !own_stack_args_on(&b.stmts[..i], l)
                            {
                                new_args.push(Expr::Bits(Box::new(Expr::Loc(l)), 8, false));
                                new_args.push(Expr::Bits(
                                    Box::new(Expr::Call(
                                        Box::new(Callee::Named("_mm_unpackhi_epi64".into())),
                                        vec![Expr::Loc(l), Expr::Loc(l)],
                                    )),
                                    8,
                                    false,
                                ));
                                k += 2;
                                o += 16;
                                if k > 16 {
                                    break;
                                }
                                continue;
                            }
                            new_args.push(Expr::Loc(l));
                            k += 1;
                            // A wider argument (a double on 32-bit x86)
                            // takes more than one step.
                            let w = match l {
                                Loc::Stack(_, w) => (w as i64).max(step),
                                _ => step,
                            };
                            o += (w + step - 1) / step * step;
                            // (32-bit x86: how many is counted in words,
                            // `"%f", x` two of them. Change 1053.)
                            if conv == Conv::Cdecl32 && nargs.is_some() {
                                k += ((w + step - 1) / step - 1) as usize;
                            }
                        }
                        None => break,
                    }
                    if k > 16 {
                        break;
                    }
                }
            }
            let mut fixed = false;
            let mut into: Option<Box<Expr>> = None;
            if let Some(p) = pr {
                fixed = !p.variadic;
                // A struct returned through memory the caller gives: where
                // (the hidden pointer, not an argument).
                if p.returns_in_memory(conv)
                    && let Some(h) = hidden_result_reg(conv, &int_regs)
                {
                    into = Some(Box::new(Expr::Loc(Loc::Reg(h))));
                }
                // (32-bit x86: the first stack argument, as the caller
                // stored it. MSVC x86 SDL3's `_SDL_CreateJoystickGUID(&bus,
                // 3, ...)` had passed the pointer as the first argument and
                // shifted the rest. Change 634, `KIRE_X86_RET_MEM_OFF`.)
                if conv == Conv::Cdecl32
                    && p.returns_in_memory(conv)
                    && !crate::switches::on("KIRE_X86_RET_MEM_OFF")
                    && let Some(sp) = sp
                {
                    let at = sp + 4 - if tail { 0 } else { full as i64 };
                    let slot = latest
                        .iter()
                        .find(|l| matches!(l, Loc::Stack(x, 4) if *x == at))
                        .copied()
                        .unwrap_or(Loc::Stack(at, 4));
                    into = Some(Box::new(Expr::Loc(slot)));
                }
                // Where the stack arguments are, seen from the caller: the
                // call pushes the return address on x86 (a jump doesn't).
                let ra = if matches!(conv, Conv::Aapcs64 | Conv::GoArm64 | Conv::Aapcs32 | Conv::O32) || tail {
                    0
                } else {
                    full as i64
                };
                let mut args = Vec::new();
                let locs = p.locations(conv, &int_regs, &float_regs);
                let parts = p.part_locations(conv, &int_regs, &float_regs);
                let stack_structs = p.stack_structs(conv, &int_regs, &float_regs);
                for (pi, l) in locs.into_iter().enumerate() {
                    // A struct passed by its address: what it points at.
                    let n_args = args.len();
                    let by_address = p.param_by_address(conv, pi);
                    // A 64-bit number in two registers (32-bit ARM, MIPS).
                    if let Some(Loc::Reg(r)) = l
                        && crate::decompile::proto::Proto::pair64(conv, &p.params[pi].ty)
                        && let Some(k) = int_regs.iter().position(|x| *x == r)
                        && let Some(&r2) = int_regs.get(k + 1)
                    {
                        args.push(pair_of(big_endian, Expr::Loc(Loc::Reg(r)), Expr::Loc(Loc::Reg(r2))));
                        continue;
                    }
                    if let Some(regs) = parts.get(pi).filter(|r| !r.is_empty())
                        && let places = crate::decompile::proto::Proto::part_places(conv, &p.param_parts[pi], p.params[pi].ty.size)
                        && !places.is_empty()
                        // (32-bit ARM: a word on the stack, which the
                        // registers had no room for.)
                        && (sp.is_some() || regs.iter().all(|r| matches!(r, Loc::Reg(_))))
                    {
                        let held = |r: &Loc| match *r {
                            Loc::Stack(o, w) => {
                                let at = sp.unwrap_or(0) + o - ra;
                                latest
                                    .iter()
                                    .find(|l| matches!(l, Loc::Stack(x, _) if *x == at))
                                    .copied()
                                    .unwrap_or(Loc::Stack(at, w))
                            }
                            r => r,
                        };
                        args.push(Expr::Call(
                            Box::new(Callee::Named(format!(
                                "{STRUCT_ARG}{}",
                                p.params[pi].ty.text
                            ))),
                            regs.iter()
                                .zip(places)
                                .map(|(r, (_, w, fl))| if fl { Expr::Bits(Box::new(Expr::Loc(held(r))), w, true) } else { Expr::Loc(held(r)) })
                                .collect(),
                        ));
                        continue;
                    }
                    match l {
                        // (The stack pointer's offset not known at the call,
                        // after `alloca` moved it on x86-64 (`rsp =
                        // __builtin_alloca(n)` in x64 SDL3's
                        // `WIN_WindowProc`): each stack argument read where
                        // the callee reads it, `*(float*)(rsp + 40)`; it had
                        // stopped at the first, `SDL_SendTouch` passed 4 of
                        // its 8. Change 660, `KIRE_DYNAMIC_SP_ARGS_OFF`.)
                        Some(Loc::Stack(o, w))
                            if sp.is_none()
                                && full == 8
                                && matches!(conv, Conv::Win64 | Conv::SysV)
                                // (Not a struct, by value or by its address:
                                // left as before, `VkComponentMapping` in x64
                                // SDL3's `VULKAN_INTERNAL_CreateSwapchain`.)
                                && !p.params.get(pi).is_some_and(|x| x.ty.kind == crate::decompile::proto::TKind::Aggregate)
                                && !crate::switches::on("KIRE_DYNAMIC_SP_ARGS_OFF") =>
                        {
                            let fl = p.params.get(pi).is_some_and(|x| x.ty.is_float());
                            // (As wide as the parameter: a `float` or an
                            // `int` in the low half of its 8-byte slot.)
                            let pw = p
                                .params
                                .get(pi)
                                .map(|x| x.ty.size)
                                .filter(|s| matches!(s, 1 | 2 | 4 | 8))
                                .map_or(w, |s| (s as u8).min(w));
                            let at = Expr::bin(
                                BinOp::Add,
                                Expr::Loc(Loc::Reg(sp_reg)),
                                Expr::c((o - ra) as u64, full),
                                full,
                            );
                            args.push(Expr::Load(Box::new(at), pw, fl));
                            continue;
                        }
                        Some(Loc::Stack(o, w)) => {
                            let Some(sp) = sp else { break };
                            let at = sp + o - ra;
                            let at_w = |x: i64, lw: u8| {
                                latest
                                    .iter()
                                    .find(|l| matches!(l, Loc::Stack(y, z) if *y == x && *z == lw))
                                    .copied()
                            };
                            // A 64-bit argument on 32-bit x86 stored as two
                            // halves: the two put together.
                            if w == 8
                                && full == 4
                                && at_w(at, 8).is_none()
                                && let (Some(lo), Some(hi)) = (at_w(at, 4), at_w(at + 4, 4))
                            {
                                let v = Expr::pair(Expr::Loc(lo), Expr::Loc(hi));
                                let fl = p.params.get(pi).is_some_and(|x| x.ty.is_float());
                                args.push(if fl {
                                    Expr::Bits(Box::new(v), 8, true)
                                } else {
                                    v
                                });
                                continue;
                            }
                            // The high half stored before the block, on each
                            // way into it: MSVC's tail merging, `push ebx;
                            // jmp L` and `push [ebp-0xc]` falling into `L:
                            // push ebx; push a5; push a4; call __alldiv`
                            // (Lua's x86 `luaV_div` caller). The slot as it
                            // is there (`KIRE_ARG_HALF_BEFORE_OFF`: the low
                            // half alone, as before change 439).
                            if w == 8
                                && full == 4
                                && !call_before
                                && at_w(at, 8).is_none()
                                && !latest.iter().any(|l| matches!(l, Loc::Stack(y, _) if *y == at + 4))
                                && let Some(lo) = at_w(at, 4)
                                && !p.params.get(pi).is_some_and(|x| x.ty.is_float())
                                && !crate::switches::on("KIRE_ARG_HALF_BEFORE_OFF")
                            {
                                args.push(Expr::pair(Expr::Loc(lo), Expr::Loc(Loc::Stack(at + 4, 4))));
                                continue;
                            }
                            // Both halves stored before the block (pushed
                            // before a branch to two calls: MSVC x86 SQLite's
                            // `printfTempBuf`, `push edx; push eax; ... call
                            // sqlite3Malloc`): the two slots put together, not
                            // 8 bytes read over two variables. Change 547,
                            // `KIRE_ARG_HALVES_BEFORE_OFF`.
                            if w == 8
                                && full == 4
                                && !latest.iter().any(|l| matches!(l, Loc::Stack(y, _) if *y == at || *y == at + 4))
                                && !wide8.contains(&at)
                                && !crate::switches::on("KIRE_ARG_HALVES_BEFORE_OFF")
                            {
                                let v = Expr::pair(Expr::Loc(Loc::Stack(at, 4)), Expr::Loc(Loc::Stack(at + 4, 4)));
                                let fl = p.params.get(pi).is_some_and(|x| x.ty.is_float());
                                args.push(if fl { Expr::Bits(Box::new(v), 8, true) } else { v });
                                continue;
                            }
                            // Two 8-byte arguments stored at once from a
                            // vector register (`xorps xmm0, xmm0; movups
                            // [rsp+8], xmm0`: clang's two null pointers):
                            // each its half, not the 16 bytes as the first
                            // (a `double` passed for a pointer: 152 of clang
                            // OpenSSL's functions didn't compile) and the
                            // second unset. Change 728,
                            // `KIRE_VECTOR_ARG_HALVES_OFF`.
                            if full == 8
                                && w == 8
                                && matches!(conv, Conv::SysV | Conv::Win64)
                                && !crate::switches::on("KIRE_VECTOR_ARG_HALVES_OFF")
                            {
                                let fl = p.params.get(pi).is_some_and(|x| x.ty.is_float());
                                if let Some(v) = at_w(at, 16) {
                                    args.push(Expr::Bits(Box::new(Expr::Loc(v)), 8, fl));
                                    continue;
                                }
                                if at_w(at, 8).is_none()
                                    && !latest.iter().any(|l| matches!(l, Loc::Stack(y, _) if *y == at))
                                    && let Some(v) = at_w(at - 8, 16)
                                {
                                    let hi = Expr::Call(
                                        Box::new(Callee::Named("_mm_unpackhi_epi64".into())),
                                        vec![Expr::Loc(v), Expr::Loc(v)],
                                    );
                                    args.push(Expr::Bits(Box::new(hi), 8, fl));
                                    continue;
                                }
                            }
                            let slot = latest
                                .iter()
                                .find(|l| matches!(l, Loc::Stack(x, _) if *x == at))
                                .copied()
                                .unwrap_or(Loc::Stack(at, w));
                            // A float stored as an integer (`mov [esp], 0x3f800000`).
                            let fl = full == 4 && p.params.get(pi).is_some_and(|x| x.ty.is_float());
                            args.push(match slot {
                                Loc::Stack(_, sw) if fl && sw == w => {
                                    Expr::Bits(Box::new(Expr::Loc(slot)), w, true)
                                }
                                Loc::Stack(x, 4) if !fl && float_memory.contains(&x) && !latest.contains(&slot) => {
                                    Expr::Load(Box::new(Expr::StackAddr(x)), 4, false)
                                }
                                _ => Expr::Loc(slot),
                            });
                        }
                        // A parameter the callee never reads (debug
                        // information gives it no location: clang's
                        // dead-argument elimination), its register last
                        // changed by a call: nothing is passed in it, so
                        // 0 (not what the register held on entry).
                        Some(l @ Loc::Reg(r))
                            if p.params.get(pi).is_some_and(|x| x.unused)
                                && b.stmts[..i]
                                    .iter()
                                    .rev()
                                    .find(|x| x.defs().contains(&l))
                                    .is_some_and(|x| matches!(x.kind, StmtKind::Call { .. })) =>
                        {
                            let w = p.params[pi].ty.size.clamp(1, 8) as u8;
                            let _ = r;
                            args.push(Expr::Const(0, w));
                        }
                        Some(l) => args.push(Expr::Loc(l)),
                        // (32-bit x86: a struct over 8 bytes copied to the
                        // stack, where the caller put it: the struct there.
                        // MSVC x86 SDL3's `SDL_GUIDToString(guid, ...)` had
                        // been passed `__unknown("/* struct */")`. Change
                        // 638, `KIRE_X86_STACK_STRUCT_ARGS_OFF`.)
                        // (x86-64 System V, over 16 bytes: the same. Change
                        // 968, `KIRE_X64_STACK_STRUCT_ARGS_OFF`.)
                        None if (conv == Conv::Cdecl32
                            && !crate::switches::on("KIRE_X86_STACK_STRUCT_ARGS_OFF")
                            || crate::decompile::proto::Proto::structs_on_stack(conv))
                            && let Some(Some(o)) = stack_structs.get(pi)
                            && let Some(sp) = sp =>
                        {
                            // (32-bit x86, up to 8 bytes stored whole or by
                            // its words just before: those. Change 1007.)
                            let at = sp + o - ra;
                            let size = p.params[pi].ty.size;
                            let held = |x: i64, w: u8| latest.iter().find(|l| **l == Loc::Stack(x, w)).copied();
                            let parts = match size {
                                _ if conv != Conv::Cdecl32 || size > 8 => None,
                                5..=8 => held(at, 8)
                                    .map(|l| vec![l])
                                    .or_else(|| Some(vec![held(at, 4)?, held(at + 4, 4)?])),
                                _ => held(at, 4).map(|l| vec![l]),
                            };
                            if let Some(v) = parts {
                                args.push(Expr::Call(
                                    Box::new(Callee::Named(format!("{STRUCT_ARG}{}", p.params[pi].ty.text))),
                                    v.into_iter().map(Expr::Loc).collect(),
                                ));
                                continue;
                            }
                            args.push(Expr::Call(
                                Box::new(Callee::Named(format!("{STRUCT_REF}{}", p.params[pi].ty.text))),
                                vec![Expr::StackAddr(sp + o - ra)],
                            ));
                            continue;
                        }
                        None => args.push(Expr::Unknown("/* struct */".into())),
                    }
                    // (A struct of up to 8 bytes the registers had no room
                    // for: on the stack, the struct all the same.)
                    if crate::decompile::proto::Proto::structs_on_stack(conv)
                        && matches!(l, Some(Loc::Stack(..)))
                        && args.len() == n_args + 1
                        && p.params[pi].ty.kind == crate::decompile::proto::TKind::Aggregate
                        && let Some(ps) = p.param_parts.get(pi).filter(|v| v.len() == 1)
                        && let [(_, w, fl)] =
                            crate::decompile::proto::Proto::part_places(conv, ps, p.params[pi].ty.size)[..]
                        && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")
                        && let Some(a) = args.pop()
                    {
                        args.push(Expr::Call(
                            Box::new(Callee::Named(format!("{STRUCT_ARG}{}", p.params[pi].ty.text))),
                            vec![if fl { Expr::Bits(Box::new(a), w, true) } else { a }],
                        ));
                        continue;
                    }
                    if by_address
                        && args.len() == n_args + 1
                        && let Some(a) = args.pop()
                    {
                        args.push(Expr::Call(
                            Box::new(Callee::Named(format!("{STRUCT_REF}{}", p.params[pi].ty.text))),
                            vec![a],
                        ));
                    }
                }
                if p.variadic {
                    // The rest as found, after the fixed arguments.
                    let fixed: Vec<Loc> = args
                        .iter()
                        .filter_map(|a| match a {
                            Expr::Loc(l) => Some(*l),
                            // (32-bit x86: `float_memory`.)
                            Expr::Load(p, w, false) if conv == Conv::Cdecl32 && let Expr::StackAddr(o) = &**p => {
                                Some(Loc::Stack(*o, *w))
                            }
                            Expr::Call(c, v)
                                if matches!(&**c, Callee::Named(n) if n.starts_with(STRUCT_REF))
                                    && let [Expr::Loc(l)] = v.as_slice() =>
                            {
                                Some(*l)
                            }
                            _ => None,
                        })
                        .collect();
                    // A format the last fixed parameter is given (a string
                    // set just before): as many more as its conversions
                    // take. (A register only left as it came in had been
                    // taken for one: SDL_SetError("Parameter '%s' is
                    // invalid", "name", a3, r9), and every caller up the
                    // call graph then passed r8 and r9 on.)
                    // (32-bit x86: the stack words the conversions take, a
                    // `double` two, `%lld` two, as many slots as fill them,
                    // whether stored 8 bytes at once (`movsd [esp], xmm0`) or
                    // 4 at a time: MSVC tinyxml2's `XMLUtil::ToStr(double v,
                    // ...)`, `TIXML_SNPRINTF(buffer, size, "%.17g", v)`, had
                    // passed no `v`, `ToStr(int64_t v, ...)`'s `"%lld"` its
                    // low half. Change 830, `KIRE_X86_FORMAT_WORDS_OFF`.)
                    let x86_words = conv == Conv::Cdecl32 && !crate::switches::on("KIRE_X86_FORMAT_WORDS_OFF");
                    let wanted = if crate::switches::on("KIRE_FORMAT_ARGS_OFF") {
                        None
                    } else {
                        p.params
                            .last()
                            .filter(|x| x.ty.text.contains("char"))
                            .and(fixed.last())
                            .and_then(|l| {
                                (0..i).rev().find_map(|at| {
                                    let x = &b.stmts[at];
                                    if !x.defs().contains(l) {
                                        return None;
                                    }
                                    if let Some(a) = address_in_two(&b.stmts, at).filter(|_| elf) {
                                        return Some(string_at(a));
                                    }
                                    Some(match &x.kind {
                                        StmtKind::Assign(d, Expr::Global(a) | Expr::Const(a, _))
                                            if d == l =>
                                        {
                                            string_at(*a)
                                        }
                                        _ => None,
                                    })
                                })
                            })
                            .flatten()
                            .and_then(|fmt| {
                                // (32-bit ARM and MIPS: a `long long` takes
                                // two words, `%lld`.)
                                let wide = if (matches!(conv, Conv::Aapcs32 | Conv::O32)
                                    || (conv == Conv::Cdecl32 && x86_words))
                                    && !crate::switches::on("KIRE_FORMAT_WIDE_OFF")
                                {
                                    format_wide_ints(&fmt)
                                } else {
                                    0
                                };
                                format_counts(&fmt).map(|(n, fl)| (n + wide, fl))
                            })
                            // (One of two strings, `v > 0 ? "inf" : "-inf"`,
                            // which take the same: change 1045.)
                            .or_else(|| {
                                let c = formats.get(&(bi, i))?;
                                let ints = c.iter().filter(|c| **c == Class::Int).count();
                                Some((ints, c.len() - ints))
                            })
                    };
                    let mut ints = 0usize;
                    let mut words = 0usize;
                    for a in &new_args {
                        if let Expr::Loc(l) = a
                            && !fixed.contains(l)
                            && !int_regs[..p.params.len().min(int_regs.len())]
                                .iter()
                                .any(|r| Loc::Reg(*r) == *l)
                        {
                            if x86_words && let Some((n, fl)) = wanted {
                                if words >= n + 2 * fl {
                                    continue;
                                }
                                words += match l {
                                    Loc::Stack(_, w) => (*w as usize).div_ceil(4).max(1),
                                    _ => 1,
                                };
                                args.push(a.clone());
                                continue;
                            }
                            // (o32: a double passed on the stack, 8 bytes
                            // in its slot.)
                            // (Or a `long double`, x86-64's only ones there.)
                            let vector = matches!(l, Loc::Reg(r) if float_regs.contains(r))
                                || matches!(l, Loc::Stack(_, crate::decompile::simplify::X87_W))
                                || (conv == Conv::O32 && matches!(l, Loc::Stack(_, 8)));
                            if !vector {
                                let limit = if matches!(conv, Conv::RiscV32 | Conv::RiscV64) {
                                    wanted.map(|(n, fl)| n + fl)
                                } else {
                                    wanted.map(|(n, _)| n)
                                };
                                if limit.is_some_and(|m| ints >= m) {
                                    continue;
                                }
                                ints += 1;
                            }
                            args.push(a.clone());
                        }
                    }
                    // (AArch64, no al to say: a `double` the function was
                    // given itself, in its register still, as the format
                    // takes one more: `snprintf(buf, n, "%g", v)`. Change
                    // 1108, `KIRE_FORMAT_OWN_FLOATS_OFF`.)
                    if conv == Conv::Aapcs64
                        && let Some((_, fl)) = wanted
                        && !crate::switches::on("KIRE_FORMAT_OWN_FLOATS_OFF")
                    {
                        let of = |a: &Expr| matches!(a, Expr::Loc(Loc::Reg(r)) if float_regs.contains(r))
                            || matches!(a, Expr::Bits(x, _, true) if matches!(**x, Expr::Loc(Loc::Reg(_))));
                        let used_f = p.params.iter().filter(|x| x.ty.is_float()).count();
                        let have = args.iter().filter(|a| of(a)).count();
                        for r in float_regs.iter().take(used_f + fl).skip(have) {
                            let l = Loc::Reg(*r);
                            if !came_floats.contains(r) || !untouched_floats.get(bi).is_some_and(|u| u.contains(&l)) {
                                break;
                            }
                            if b.stmts[..i].iter().any(|s| s.defs().contains(&l)) {
                                break;
                            }
                            args.push(Expr::Loc(l));
                        }
                    }
                    // SysV: al holds the number of vector registers used.
                    if conv == Conv::SysV {
                        let nvec = b.stmts[..i].iter().rev().find_map(|x| match &x.kind {
                            StmtKind::Assign(Loc::Reg(r), e) if *r == ret_reg => {
                                // (clang's `mov al, 1`, the rest of rax kept:
                                // `printf("%g\n", sum(p, n))` had lost its
                                // double. Change 1045, `KIRE_AL_ALONE_UNREAD`.)
                                let e = match e {
                                    Expr::Bin(BinOp::Or, k, al, _)
                                        if matches!(&**k, Expr::Bin(BinOp::And, r, _, _) if **r == Expr::reg(ret_reg))
                                            && !crate::switches::on("KIRE_AL_ALONE_UNREAD") =>
                                    {
                                        &**al
                                    }
                                    e => e,
                                };
                                let n = match e {
                                    Expr::Const(n, _) => Some(*n),
                                    Expr::Zext(c, ..) => match **c {
                                        Expr::Const(n, _) => Some(n),
                                        _ => None,
                                    },
                                    _ => None,
                                };
                                Some(n.filter(|n| *n <= 8).unwrap_or(0) as usize)
                            }
                            StmtKind::Call { .. } => Some(0),
                            _ => None,
                        });
                        let used_f = p.params.iter().filter(|x| x.ty.is_float()).count();
                        for r in float_regs.iter().take(nvec.unwrap_or(0)).skip(used_f) {
                            args.push(Expr::Bits(Box::new(Expr::reg(*r)), 8, true));
                        }
                        // (`long double`s the function was given itself, in
                        // their place still: a jump on.)
                        for at in formats.get(&(bi, i)).into_iter().flat_map(|c| long_places(p, c)) {
                            let l = Loc::Stack(sp.unwrap_or(0) + at - if tail { 0 } else { 8 }, crate::decompile::simplify::X87_W);
                            if sp.is_some() && !args.contains(&Expr::Loc(l)) {
                                args.push(Expr::Loc(l));
                            }
                        }
                    }
                    if conv == Conv::SysV
                        && let Some(sp) = sp.filter(|_| !formats.contains_key(&(bi, i)))
                    {
                        let since = b.stmts[..i].iter().rposition(|s| matches!(s.kind, StmtKind::Call { .. }));
                        let set = |o: i64| {
                            let l = Loc::Stack(o, crate::decompile::simplify::X87_W);
                            b.stmts[since.map_or(0, |k| k + 1)..i].iter().any(|s| s.defs().contains(&l))
                                || since.is_none() && longs.get(bi).is_some_and(|v| v.contains(&o))
                        };
                        let mut o = sp + if tail { 8 } else { 0 };
                        while set(o) {
                            let l = Expr::Loc(Loc::Stack(o, crate::decompile::simplify::X87_W));
                            if !args.contains(&l) {
                                args.push(l);
                            }
                            o += 16;
                        }
                    }
                    if !matches!(conv, Conv::RiscV32 | Conv::RiscV64)
                        && let Some(classes) = formats.get(&(bi, i))
                    {
                        in_format_order(&mut args, p.params.len(), classes, &float_regs);
                    }
                }
                new_args = args;
            }
            if let StmtKind::Call { args, hints, .. } = &mut b.stmts[i].kind {
                *args = new_args;
                hints.by_proto = fixed;
                hints.into = into;
                hints.this_ecx = this_ecx;
            }
        }
    }
    if !f.passed.is_empty() {
        passed_webs(f);
    }
}

/// The address AArch64 puts together in two steps (`adrp x4, page; add x4,
/// x4, #664`), at the second: a format's. Change 1108,
/// `KIRE_FORMAT_TWO_STEPS_OFF`.
fn address_in_two(stmts: &[Stmt], at: usize) -> Option<u64> {
    let StmtKind::Assign(_, Expr::Bin(BinOp::Add, x, k, 8)) = &stmts[at].kind else { return None };
    let (Expr::Loc(l @ Loc::Reg(_)), Expr::Const(k, _)) = (&**x, &**k) else { return None };
    let s = stmts[..at].iter().rev().find(|s| s.defs().contains(l))?;
    match s.kind {
        StmtKind::Assign(_, Expr::Global(g)) if !crate::switches::on("KIRE_FORMAT_TWO_STEPS_OFF") => Some(g.wrapping_add(*k)),
        _ => None,
    }
}

/// What the format a variadic callee is given takes after it, by class
/// (`format_classes`), where the block sets it to a string, or to one of
/// several that take the same.
pub(super) fn variadic_classes(
    f: &Func,
    protos: &HashMap<(usize, usize), crate::decompile::proto::Proto>,
    string_at: &dyn Fn(u64) -> Option<String>,
) -> HashMap<(usize, usize), Vec<Class>> {
    let mut out = HashMap::default();
    if !matches!(f.conv, Conv::SysV | Conv::Aapcs64) || crate::switches::on("KIRE_FORMAT_ORDER_OFF") {
        return out;
    }
    // (`printed`: a format for certain, which without a conversion takes
    // nothing.)
    fn of(e: &Expr, string_at: &dyn Fn(u64) -> Option<String>, printed: bool) -> Option<Vec<Class>> {
        match e {
            Expr::Global(a) | Expr::Const(a, _) => {
                let s = string_at(*a)?;
                format_classes(&s).or_else(|| (printed && !s.contains('%')).then(Vec::new))
            }
            Expr::Select(_, a, b) => {
                of(a, string_at, printed).filter(|x| of(b, string_at, printed).as_ref() == Some(x))
            }
            _ => None,
        }
    }
    let (ints, floats) = crate::decompile::arg_reg_lists(f.conv);
    for (&(bi, i), p) in protos {
        if !p.variadic || !p.params.last().is_some_and(|x| x.ty.text.contains("char")) {
            continue;
        }
        let Some(Some(l)) = p.locations(f.conv, &ints, &floats).last().copied() else { continue };
        let before = &f.blocks[bi].stmts[..i];
        // (`cmovne r8, rax`: one of two registers' strings.)
        let value = |l: &Loc, to: usize| -> Option<(usize, Expr)> {
            let k = before[..to].iter().rposition(|s| s.defs().contains(l))?;
            if let Some(a) = address_in_two(before, k).filter(|_| f.elf) {
                return Some((k, Expr::Global(a)));
            }
            match &before[k].kind {
                StmtKind::Assign(_, e) => Some((k, e.clone())),
                _ => None,
            }
        };
        let Some((k, e)) = value(&l, i) else { continue };
        let e = match e {
            Expr::Select(c, a, b) => {
                let side = |x: Box<Expr>| match *x {
                    Expr::Loc(l) => value(&l, k).map(|v| Box::new(v.1)),
                    x => Some(Box::new(x)),
                };
                let (Some(a), Some(b)) = (side(a), side(b)) else { continue };
                Expr::Select(c, a, b)
            }
            e => e,
        };
        let printed = p.params.last().and_then(|x| x.name.as_deref()).is_some_and(|n| matches!(n, "fmt" | "format"));
        if let Some(mut c) = of(&e, string_at, printed) {
            // (AArch64's are in vector registers too.)
            if f.conv == Conv::Aapcs64 {
                c.iter_mut().filter(|c| **c == Class::Long).for_each(|c| *c = Class::Float);
            }
            out.insert((bi, i), c);
        }
    }
    out
}

/// Where a variadic x86-64 callee finds the `long double`s among what its
/// format takes (`classes`): offsets as in `Proto::locations`.
pub(super) fn long_places(p: &crate::decompile::proto::Proto, classes: &[Class]) -> Vec<i64> {
    let (ints, floats) = crate::decompile::arg_reg_lists(Conv::SysV);
    let (mut ni, mut nf, mut stack) = (0, 0, 8i64);
    for l in p.locations(Conv::SysV, &ints, &floats) {
        match l {
            Some(Loc::Reg(r)) if floats.contains(&r) => nf += 1,
            Some(Loc::Reg(_)) => ni += 1,
            Some(Loc::Stack(o, w)) => stack = o + if w == crate::decompile::simplify::X87_W { 16 } else { 8 },
            _ => return Vec::new(),
        }
    }
    let mut out = Vec::new();
    for c in classes {
        match c {
            Class::Int if ni < ints.len() => ni += 1,
            Class::Float if nf < floats.len() => nf += 1,
            Class::Int | Class::Float => stack += 8,
            Class::Long => {
                stack = (stack + 7) / 16 * 16 + 8;
                out.push(stack);
                stack += 16;
            }
        }
    }
    out
}

/// A `long double` passed on is two words pushed, `push [rsp+0x18]; push
/// [rsp+0x18]`, or sixteen bytes copied: one value, where the callee's
/// prototype or format has one. Change 1045, `KIRE_LONG_DOUBLE_OFF`.
pub(super) fn long_double_args(
    f: &mut Func,
    protos: &HashMap<(usize, usize), crate::decompile::proto::Proto>,
    formats: &HashMap<(usize, usize), Vec<Class>>,
) {
    const W: u8 = crate::decompile::simplify::X87_W;
    let (ints, floats) = crate::decompile::arg_reg_lists(Conv::SysV);
    for (&(bi, i), p) in protos {
        let StmtKind::Call { hints, tail, .. } = &f.blocks[bi].stmts[i].kind else { continue };
        let Some(sp) = hints.sp else { continue };
        let ra = if *tail { 0 } else { 8 };
        let mut places: Vec<i64> = p
            .locations(Conv::SysV, &ints, &floats)
            .into_iter()
            .filter_map(|l| match l {
                Some(Loc::Stack(o, W)) => Some(o),
                _ => None,
            })
            .collect();
        // (With no format known, one of the function's own passed on.)
        let own: Vec<i64> = match &f.proto {
            Some(q) if p.variadic && !formats.contains_key(&(bi, i)) => {
                places.push(8);
                q.locations(Conv::SysV, &ints, &floats)
                    .into_iter()
                    .filter_map(|l| match l {
                        Some(Loc::Stack(o, W)) => Some(o),
                        _ => None,
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let blind = p.variadic && !formats.contains_key(&(bi, i));
        places.extend(formats.get(&(bi, i)).into_iter().flat_map(|c| long_places(p, c)));
        for at in places.into_iter().map(|o| sp + o - ra) {
            let stmts = &mut f.blocks[bi].stmts;
            let set = |o: i64| {
                stmts[..i].iter().rposition(|s| matches!(&s.kind, StmtKind::Assign(Loc::Stack(x, _), _) if *x == o))
            };
            let Some(a) = set(at) else { continue };
            let StmtKind::Assign(Loc::Stack(_, w), lo) = &stmts[a].kind else { continue };
            // Its first ten bytes' value.
            let whole = |e: &Expr| match e {
                Expr::Loc(Loc::Stack(o, 8 | 16)) => Some(Expr::Loc(Loc::Stack(*o, W))),
                Expr::Load(p, 8 | 16, _) => Some(Expr::Load(p.clone(), W, true)),
                _ => None,
            };
            match *w {
                16 if !blind => {
                    if let Some(v) = whole(lo) {
                        stmts[a].kind = StmtKind::Assign(Loc::Stack(at, W), v);
                    }
                }
                8 => {
                    let Some(b) = set(at + 8) else { continue };
                    let StmtKind::Assign(Loc::Stack(_, 8), hi) = &stmts[b].kind else { continue };
                    let follows = match (lo, hi) {
                        (Expr::Loc(Loc::Stack(x, 8)), Expr::Loc(Loc::Stack(y, 8))) => *y == x + 8,
                        (Expr::Load(x, 8, _), Expr::Load(y, 8, _)) => {
                            **y == crate::decompile::simplify::simplify(Expr::bin(BinOp::Add, (**x).clone(), Expr::Const(8, 8), 8))
                        }
                        _ => false,
                    };
                    let known = !blind || matches!(lo, Expr::Loc(Loc::Stack(x, _)) if own.contains(x));
                    if let Some(v) = whole(lo).filter(|_| follows && known) {
                        stmts[a].kind = StmtKind::Assign(Loc::Stack(at, W), v);
                        stmts[b].kind = StmtKind::Nop;
                    }
                }
                _ => {}
            }
        }
    }
}

/// The arguments after a format in the order it takes them: integers and
/// floating-point numbers come in registers of their own, which said
/// nothing of the order between them (`printf("%g %d", n, x)`). Change
/// 1045, `KIRE_FORMAT_ORDER_OFF`.
pub(super) fn in_format_order(args: &mut Vec<Expr>, fixed: usize, classes: &[Class], float_regs: &[u8]) {
    if args.len() != fixed + classes.len() {
        return;
    }
    let class = |e: &Expr| match e {
        Expr::Loc(Loc::Stack(_, crate::decompile::simplify::X87_W)) => Class::Long,
        Expr::Bits(_, _, true) => Class::Float,
        Expr::Loc(Loc::Reg(r)) if float_regs.contains(r) => Class::Float,
        _ => Class::Int,
    };
    // (One of a register's kind on the stack: not told apart.)
    if args[fixed..].iter().any(|e| matches!(e, Expr::Loc(Loc::Stack(_, w)) if *w != crate::decompile::simplify::X87_W)) {
        return;
    }
    let mut left: Vec<Expr> = args.split_off(fixed);
    let mut out = Vec::new();
    for c in classes {
        match left.iter().position(|e| class(e) == *c) {
            Some(k) => out.push(left.remove(k)),
            None => break,
        }
    }
    if left.is_empty() {
        args.append(&mut out);
    } else {
        // (Not what the format says: as they were.)
        out.append(&mut left);
        out.sort_by_key(|e| class(e));
        args.append(&mut out);
    }
}

/// Each word written for one call where another is passed a struct
/// (`Func::passed`): a variable of its own, not bytes of that struct's
/// place, `ebx = renderer->internal` for a `renderer` pushed first and read
/// back out of a slot that holds a `float` later. Change 1007.
pub(super) fn passed_webs(f: &mut Func) {
    let mut fresh = f.slot_webs.keys().next().copied().unwrap_or(crate::decompile::split::SLOT_WEBS);
    let mut count: HashMap<i64, u16> = HashMap::default();
    for b in &mut f.blocks {
        for i in 0..b.stmts.len() {
            let StmtKind::Assign(Loc::Stack(o, w), v) = &mut b.stmts[i].kind else { continue };
            if !f.passed.contains(o) {
                continue;
            }
            let was = Loc::Stack(*o, *w);
            fresh -= 0x10;
            let k = count.entry(*o).or_default();
            *k += 1;
            f.slot_webs.insert(fresh, (*o, *k));
            if v.is_float() {
                f.float_slots.insert(fresh);
            }
            let now = Loc::Stack(fresh, *w);
            *o = fresh;
            for s in &mut b.stmts[i + 1..] {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Loc(l) if l == was => Expr::Loc(now),
                        x => x,
                    })
                });
                if s.defs().contains(&was) || matches!(s.kind, StmtKind::Call { .. }) {
                    break;
                }
            }
        }
    }
}

/// Is this a jump on to another function?
pub(super) fn tail_call(s: &Stmt) -> bool {
    matches!(s.kind, StmtKind::Call { tail: true, .. })
}

/// Addresses held in registers and in stack slots (by offset).
pub(super) type Held = HashMap<Loc, u64>;

/// The address `e` is, with these held.
pub(super) fn address_value(e: &Expr, held: &Held) -> Option<u64> {
    match e {
        Expr::Global(a) | Expr::Const(a, _) => Some(*a),
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, 4) => {
            let (a, b) = (address_value(a, held)?, address_value(b, held)?);
            Some(if *op == BinOp::Add { a.wrapping_add(b) } else { a.wrapping_sub(b) } & 0xffff_ffff)
        }
        Expr::Loc(l) => held.get(l).copied(),
        Expr::Load(a, 4, _) if let Expr::StackAddr(o) = **a => held.get(&Loc::Stack(o, 4)).copied(),
        _ => None,
    }
}

/// What a statement leaves held.
pub(super) fn hold(s: &Stmt, held: &mut Held) {
    let (to, v) = match &s.kind {
        StmtKind::Assign(l, v) => (Some(*l), address_value(v, held)),
        StmtKind::Store(Expr::StackAddr(o), v, w) => (Some(Loc::Stack(*o, *w)), address_value(v, held)),
        _ => (None, None),
    };
    for d in s.defs().into_iter().chain(to) {
        if let Loc::Stack(o, w) = d {
            held.retain(|l, _| !matches!(l, Loc::Stack(x, _) if *x < o + i64::from(w) && o < *x + 4));
        } else {
            held.remove(&d);
        }
    }
    if let (Some(to @ (Loc::Reg(_) | Loc::Stack(_, 4))), Some(v)) = (to, v) {
        held.insert(to, v);
    }
}

/// The addresses held as each block starts, on every way to it (`ebx`,
/// where position-independent code's data is, kept in the frame and loaded
/// again; a format's, in a register).
pub(super) fn known_addresses(f: &Func) -> Vec<Held> {
    let mut at: Vec<Option<Held>> = vec![None; f.blocks.len()];
    let mut work = vec![0usize];
    if let Some(first) = at.first_mut() {
        *first = Some(Held::default());
    } else {
        return Vec::new();
    }
    while let Some(b) = work.pop() {
        let mut held = at[b].clone().unwrap_or_default();
        for s in &f.blocks[b].stmts {
            hold(s, &mut held);
        }
        for &s in &f.blocks[b].succs {
            let new = match &at[s] {
                None => held.clone(),
                Some(old) => old.iter().filter(|(l, v)| held.get(l) == Some(v)).map(|(l, v)| (*l, *v)).collect(),
            };
            if at[s].as_ref().is_none_or(|old| old.len() != new.len()) {
                at[s] = Some(new);
                work.push(s);
            }
        }
    }
    at.into_iter().map(Option::unwrap_or_default).collect()
}

/// The address last put in stack slot `at` by these statements, through a
/// register or not (`lea ecx, [ebx-0x194c3]; push ecx`).
pub(super) fn pushed_address(stmts: &[Stmt], at: i64, held: &Held) -> Option<u64> {
    let mut held = held.clone();
    for s in stmts {
        hold(s, &mut held);
    }
    held.get(&Loc::Stack(at, 4)).copied()
}

/// The arguments a `printf`-style format takes after it: (integers and
/// pointers, floating-point ones); none for a format not understood or
/// with no conversion.
pub(in crate::decompile) fn format_counts(fmt: &str) -> Option<(usize, usize)> {
    let (mut ints, mut floats) = (0, 0);
    let mut it = fmt.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            continue;
        }
        loop {
            let &c = it.peek()?;
            match c {
                '-' | '+' | ' ' | '#' | '0'..='9' | '.' | '\'' => {
                    it.next();
                }
                '*' => {
                    ints += 1;
                    it.next();
                }
                // (`Z` too: glibc's old spelling of `z`, a length, not a
                // conversion: nginx's `%Z`, its NUL, takes nothing, and was
                // counted as one more argument.)
                'h' | 'l' | 'L' | 'q' | 'j' | 'z' | 'Z' | 't' | 'I' => {
                    it.next();
                }
                'd' | 'i' | 'u' | 'o' | 'x' | 'X' | 'c' | 's' | 'p' | 'n' | 'C' | 'S' => {
                    ints += 1;
                    it.next();
                    break;
                }
                'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a' | 'A' => {
                    floats += 1;
                    it.next();
                    break;
                }
                // `%1$s` and the like: not counted here.
                '$' => return None,
                _ => return None,
            }
        }
    }
    // (No conversion at all: maybe no printf format (getopt32's
    // "^Ft:T:", execl's arguments), nothing said.)
    (ints + floats > 0).then_some((ints, floats))
}

/// A variadic argument's class: which registers it comes in, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::decompile) enum Class {
    Int,
    Float,
    /// A `long double`: on x86-64's stack.
    Long,
}

/// The classes of what a `printf`-style format takes, in order; none for
/// one not understood (`format_counts`).
pub(in crate::decompile) fn format_classes(fmt: &str) -> Option<Vec<Class>> {
    let (ints, floats) = format_counts(fmt)?;
    let mut out = Vec::new();
    let mut it = fmt.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        let mut long = false;
        for c in it.by_ref() {
            match c {
                '%' => break,
                '*' => out.push(Class::Int),
                'L' => long = true,
                'd' | 'i' | 'u' | 'o' | 'x' | 'X' | 'c' | 's' | 'p' | 'n' | 'C' | 'S' => {
                    out.push(Class::Int);
                    break;
                }
                'e' | 'E' | 'f' | 'F' | 'g' | 'G' | 'a' | 'A' => {
                    out.push(if long { Class::Long } else { Class::Float });
                    break;
                }
                _ => {}
            }
        }
    }
    (out.len() == ints + floats).then_some(out)
}

/// The 64-bit integers a `printf`-style format takes (`%lld`, `%llx`,
/// `%jd`, `%qd`, `%Ld`).
pub(in crate::decompile) fn format_wide_ints(fmt: &str) -> usize {
    let mut n = 0;
    let mut it = fmt.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            continue;
        }
        let mut len = String::new();
        while let Some(&c) = it.peek() {
            match c {
                '-' | '+' | ' ' | '#' | '0'..='9' | '.' | '\'' | '*' => {
                    it.next();
                }
                'h' | 'l' | 'L' | 'q' | 'j' | 'z' | 'Z' | 't' => {
                    len.push(c);
                    it.next();
                }
                _ => break,
            }
        }
        if let Some(c) = it.next()
            && matches!(c, 'd' | 'i' | 'u' | 'o' | 'x' | 'X')
            && matches!(len.as_str(), "ll" | "q" | "j" | "L")
        {
            n += 1;
        }
    }
    n
}

/// A call through slot `k` of an object's vtable on 32-bit x86, with ecx
/// holding the object (`mov eax, [ecx]; call [eax+8]`): MSVC's thiscall,
/// so ecx is its `this`. (32-bit GCC passes `this` on the stack.)
/// Elsewhere the same of the first argument register, `this_reg`. The
/// slot's offset.
pub(super) fn this_of_virtual(before: &[Stmt], call: &Stmt, this_reg: u8) -> Option<i64> {
    let StmtKind::Call {
        callee: Callee::Ptr(p),
        ..
    } = &call.kind
    else {
        return None;
    };
    // What a register holds at the call, in terms of what it held earlier
    // in the block (a few steps back).
    let value = |e: &Expr| -> Expr {
        let mut e = e.clone();
        for st in before.iter().rev() {
            if let StmtKind::Call { .. } | StmtKind::Asm { .. } = st.kind {
                break;
            }
            if let StmtKind::Assign(l @ Loc::Reg(_), v) = &st.kind {
                let mut hit = false;
                e.walk(&mut |x| hit |= matches!(x, Expr::Loc(y) if y == l));
                if hit {
                    e = e.subst(*l, v);
                }
            }
        }
        e
    };
    let target = value(p);
    let this = value(&Expr::Loc(Loc::Reg(this_reg)));
    let Expr::Load(a, _, _) = &target else {
        return None;
    };
    let (vptr, slot) = match &**a {
        Expr::Bin(BinOp::Add, v, k, _) if let Expr::Const(k, w) = **k => (&**v, crate::decompile::ir::sign_extend(k, w)),
        v => (v, 0),
    };
    matches!(vptr, Expr::Load(obj, _, _) if **obj == this).then_some(slot)
}

/// The slot of parameter `i`, a struct passed in registers (or by its
/// address: room for a large one).
pub fn struct_param_slot(i: usize) -> i64 {
    STRUCT_PARAMS + 0x10_0000 * i as i64
}
