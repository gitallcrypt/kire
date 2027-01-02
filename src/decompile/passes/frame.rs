//! The function's stack frame: the stack pointer followed, stack slots made
//! variables, registers saved and restored left out.

use super::*;

/// `StackAddr(o) + c` -> `StackAddr(o + c)`.
/// Constants stored on the stack and read back in the same block (`movlpd
/// [esp+0xc], xmm0` of 0.0, then `mov eax, [esp+0xc]`): the reads get the
/// constant. Stores to the function's incoming argument slots that nothing
/// reads afterwards are then dropped.
pub(super) fn stack_constants(f: &mut Func) {
    let meet = |o: i64, w: u8, o2: i64, w2: u8| o2 < o + w as i64 && o < o2 + w2 as i64;
    #[derive(Clone, Copy)]
    enum Val {
        Bits(u64),
        /// An address in the binary (`lea rax, [vbtable]`), read back whole.
        Addr(u64),
    }
    let val_of = |v: &Expr| match v {
        Expr::Const(c, _) => Some(Val::Bits(*c)),
        Expr::FConst(x, 4) => Some(Val::Bits((*x as f32).to_bits() as u64)),
        Expr::FConst(x, _) => Some(Val::Bits(x.to_bits())),
        Expr::Global(g) => Some(Val::Addr(*g)),
        _ => None,
    };
    // Where stack addresses are taken (block, index, offset): what a call
    // or a store through a pointer may change. An object is reached from
    // its start upward: an address above a slot doesn't reach it.
    let mut taken: Vec<(usize, usize, i64)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, st) in b.stmts.iter().enumerate() {
            fn walk(e: &Expr, at: &mut dyn FnMut(i64)) {
                match e {
                    Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(_)) => {}
                    Expr::StackAddr(o) => at(*o),
                    _ => {
                        for c in e.children() {
                            walk(c, at);
                        }
                    }
                }
            }
            let mut at = |o: i64| taken.push((bi, i, o));
            match &st.kind {
                StmtKind::Store(Expr::StackAddr(_), v, _) => walk(v, &mut at),
                _ => {
                    for e in st.exprs() {
                        walk(e, &mut at);
                    }
                }
            }
        }
    }
    let looping: Vec<bool> = (0..f.blocks.len())
        .map(|bi| {
            let mut seen = vec![false; f.blocks.len()];
            let mut stack: Vec<usize> = f.blocks[bi].succs.clone();
            while let Some(x) = stack.pop() {
                if x == bi {
                    return true;
                }
                if x < seen.len() && !seen[x] {
                    seen[x] = true;
                    stack.extend(f.blocks[x].succs.iter().copied());
                }
            }
            false
        })
        .collect();
    let frame_shared = f.frame_shared;
    // May what statement j of block bi does (a call, a store through a
    // pointer) change slot o? Only through an address that reaches it,
    // taken before (later in the block counts too when the block loops).
    let may_change = |bi: usize, j: usize, o: i64| {
        frame_shared
            || taken
                .iter()
                .any(|&(b2, k, p)| p <= o && !(b2 == bi && k >= j && !looping[bi]))
    };
    // The constant stores (block, index): the only ones dropped (a spilled
    // parameter, never read again, still says the function takes it).
    let mut constant = Vec::new();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for i in 0..b.stmts.len() {
            let StmtKind::Store(Expr::StackAddr(o), v, w) = &b.stmts[i].kind else {
                continue;
            };
            let (o, w) = (*o, *w);
            // A register set to a constant earlier in the block.
            let inner = match v {
                Expr::Bits(x, ..) => &**x,
                x => x,
            };
            let from_reg = match inner {
                Expr::Loc(l) => b.stmts[..i].iter().rev().find_map(|s| {
                    if s.defs().contains(l) {
                        Some(match &s.kind {
                            StmtKind::Assign(_, e) => val_of(e),
                            _ => None,
                        })
                    } else {
                        None
                    }
                }),
                _ => None,
            };
            let Some(val) = val_of(inner).or(from_reg.flatten()) else {
                continue;
            };
            if let Val::Bits(_) = val {
                constant.push((bi, i));
            }
            for j in i + 1..b.stmts.len() {
                let s = &mut b.stmts[j];
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match (x, val) {
                        (Expr::Load(a, lw, fl), Val::Bits(bits))
                            if matches!(*a, Expr::StackAddr(lo) if lo >= o && lo + lw as i64 <= o + w as i64) =>
                        {
                            let Expr::StackAddr(lo) = *a else { unreachable!() };
                            let shift = ((lo - o) * 8) as u32;
                            let v = mask(bits.checked_shr(shift).unwrap_or(0), lw);
                            if fl {
                                Expr::Bits(Box::new(Expr::Const(v, lw)), lw, true)
                            } else {
                                Expr::Const(v, lw)
                            }
                        }
                        (Expr::Load(a, lw, false), Val::Addr(g))
                            if lw == w && matches!(*a, Expr::StackAddr(lo) if lo == o) =>
                        {
                            Expr::Global(g)
                        }
                        (x, _) => x,
                    })
                });
                // Stop where the slot may change.
                match &s.kind {
                    StmtKind::Store(Expr::StackAddr(o2), _, w2) if !meet(o, w, *o2, *w2) => {}
                    StmtKind::Store(Expr::StackAddr(_), ..) | StmtKind::Asm { .. } => break,
                    StmtKind::Store(..) | StmtKind::Call { .. } if may_change(bi, j, o) => break,
                    _ => {}
                }
            }
        }
    }
    // Dropping stores needs to know nothing reads the stack through a
    // pointer.
    if f.frame_shared {
        return;
    }
    let mut escapes = false;
    let mut loads: Vec<(usize, usize, i64, u8)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let mut look = |e: &Expr| {
                fn walk(e: &Expr, at: &mut dyn FnMut(i64, u8), esc: &mut bool) {
                    match e {
                        Expr::Load(a, w, _) if matches!(**a, Expr::StackAddr(_)) => {
                            if let Expr::StackAddr(o) = **a {
                                at(o, *w);
                            }
                        }
                        Expr::StackAddr(_) => *esc = true,
                        _ => {
                            for c in e.children() {
                                walk(c, at, esc);
                            }
                        }
                    }
                }
                walk(e, &mut |o, w| loads.push((bi, i, o, w)), &mut escapes);
            };
            match &s.kind {
                StmtKind::Store(Expr::StackAddr(_), v, _) => look(v),
                StmtKind::Asm { .. } => escapes = true,
                _ => {
                    for e in s.exprs() {
                        look(e);
                    }
                }
            }
        }
    }
    if escapes {
        return;
    }
    // The blocks reachable after each block.
    let n = f.blocks.len();
    let after: Vec<Vec<bool>> = (0..n)
        .map(|b| {
            let mut seen = vec![false; n];
            let mut work: Vec<usize> = f.blocks[b].succs.clone();
            while let Some(x) = work.pop() {
                if !std::mem::replace(&mut seen[x], true) {
                    work.extend(f.blocks[x].succs.iter().copied());
                }
            }
            seen
        })
        .collect();
    for (bi, i) in constant {
        {
            let StmtKind::Store(Expr::StackAddr(o), _, w) = f.blocks[bi].stmts[i].kind else {
                continue;
            };
            // Only the incoming arguments' slots (above the return
            // address): a store below may be an argument of a call.
            if o < f.full as i64 {
                continue;
            }
            let read = loads.iter().any(|&(lb, li, lo, lw)| {
                meet(o, w, lo, lw) && ((lb == bi && li > i) || after[bi][lb])
            });
            // A jump to another function after it passes the slot on: its
            // stack argument (Win64: past the home slots; `mov dword
            // [rsp+0x90], 0; ...; jmp sqlite3VdbeAddOp3` is its fifth).
            let first_arg = if f.conv == Conv::Win64 {
                0x28
            } else {
                f.full as i64
            };
            let tail_after = o >= first_arg
                && f.blocks.iter().enumerate().any(|(lb, b)| {
                    (lb == bi || after[bi][lb])
                        && b.stmts.iter().enumerate().any(|(li, s)| {
                            (lb != bi || li > i)
                                && matches!(s.kind, StmtKind::Call { tail: true, .. })
                        })
                });
            if !read && !tail_after {
                f.blocks[bi].stmts[i].kind = StmtKind::Nop;
            }
        }
    }
}

/// The alignment `x & k` rounds down to, when `k` is `-n` for a power of
/// two `n` (8 to 4096).
pub(super) fn realign_of(k: &Expr) -> Option<u64> {
    let Expr::Const(v, w) = k else { return None };
    let n = sign_extend(*v, *w).checked_neg()? as u64;
    (n.is_power_of_two() && (8..=4096).contains(&n)).then_some(n)
}

pub(super) fn stack_fold(e: Expr) -> Expr {
    e.map(&mut |e| match e {
        Expr::Bin(BinOp::Add, a, c, w) => match (*a, *c) {
            (Expr::StackAddr(o), Expr::Const(v, cw)) => Expr::StackAddr(o + sign_extend(v, cw)),
            (a, c) => Expr::Bin(BinOp::Add, Box::new(a), Box::new(c), w),
        },
        e => e,
    })
}

/// Track the stack pointer (and a frame pointer set from it), replace them
/// by addresses relative to the stack pointer on entry, and turn stack
/// slots into variables.
pub fn stack(f: &mut Func) {
    let sp = Loc::Reg(f.sp);
    // (Not a frame pointer when the function's first block gives it
    // another value first, a callee-saved register like any other: `mov
    // rbp, rsi`, then on one path `mov rbp, rsp`, a pointer to a variable;
    // Lua's `luaT_callorderiTM` passed its parameter where that went.)
    let fp_loaded = !crate::switches::on("KIRE_FP_MERGE_OFF");
    let general = f.fp.is_some_and(|r| {
        f.blocks.first().is_some_and(|b| {
            b.stmts
                .iter()
                .find_map(|s| match &s.kind {
                    StmtKind::Assign(l, e) if *l == Loc::Reg(r) => Some(e.count_loc(sp) == 0),
                    _ => None,
                })
                .unwrap_or(false)
        })
    }) || f.fp.is_some_and(|r| {
        // Nor when it is given a value that isn't the stack's anywhere: a
        // pointer that once points at a variable (SQLite's
        // `vdbeSorterMerge`: `lea rbp, [rsp+0x38]` is `pp = &pFinal`, then
        // `lea rbp, [rbx+8]`, `pp = &p1->u.pNext`).
        // Or one read from memory (busybox's `copynodelist`: `mov rbp,
        // rsp`, a pointer to a pointer, then `mov rbp, [rbp]`, walking a
        // list).
        f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, StmtKind::Assign(l, e)
                if *l == Loc::Reg(r)
                    && e.count_loc(sp) == 0
                    && (e.count_loc(Loc::Reg(r)) == 0 || (fp_loaded && e.reads_memory())))
        })
    });
    let fp = f.fp.filter(|_| !general).map(Loc::Reg);
    let fp_merges = !crate::switches::on("KIRE_FP_MERGE_OFF");
    let n = f.blocks.len();
    // (sp offset, fp offset) at each block's start.
    let mut at_start: Vec<Option<(Option<i64>, Option<i64>)>> = vec![None; n];
    if n == 0 {
        return;
    }
    at_start[0] = Some((Some(0), None));
    let mut conflicts = false;
    // Where the frame pointer was set from the stack, and whether paths
    // met with it different (then a register like any other: those
    // settings kept, where it isn't known it is read).
    let mut fp_sets: Vec<(usize, usize, i64)> = Vec::new();
    let mut fp_merged = false;
    let mut realigned = 0u64;
    let mut low_sp: Option<i64> = None;
    // The stack at each instruction (for landing pads, which start with
    // the stack of the code they protect).
    let mut state_at: BTreeMap<u64, (Option<i64>, Option<i64>)> = BTreeMap::new();
    let mut done = vec![false; n];
    let mut queue = f.rpo();
    let mut qi = 0;
    loop {
        while qi < queue.len() {
            let b = queue[qi];
            qi += 1;
            if done[b] {
                continue;
            }
            let Some((mut cur_sp, mut cur_fp)) = at_start[b] else {
                continue;
            };
            done[b] = true;
            // Registers holding a constant here (`mov eax, 0x14a0` before
            // `sub rsp, rax`: a frame allocated after a stack probe).
            let mut consts: HashMap<Loc, Expr> = HashMap::default();
            for (si, s) in f.blocks[b].stmts.iter_mut().enumerate() {
                for &a in &s.addrs {
                    state_at.entry(a).or_insert((cur_sp, cur_fp));
                }
                if let StmtKind::Assign(l, e) = &mut s.kind
                    && *l == sp
                {
                    for (r, c) in &consts {
                        *e = std::mem::replace(e, Expr::Const(0, 1)).subst(*r, c);
                    }
                }
                let defs = s.defs();
                for d in &defs {
                    consts.remove(d);
                }
                if let StmtKind::Assign(l @ Loc::Reg(_), e) = &s.kind
                    && *l != sp
                {
                    let c = match e {
                        Expr::Const(v, _) => Some(*v),
                        Expr::Zext(x, _, _) => match **x {
                            Expr::Const(v, _) => Some(v),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(v) = c {
                        consts.insert(*l, Expr::Const(v, f.full));
                    }
                }
                if let Some(v) = cur_sp {
                    low_sp = Some(low_sp.map_or(v, |l: i64| l.min(v)));
                }
                // Replace sp and fp by stack addresses in what the statement reads.
                let (csp, cfp) = (cur_sp, cur_fp);
                let rewrite = |e: Expr| -> Expr {
                    e.map(&mut |x| match x {
                        Expr::Loc(l) if l == sp && let Some(o) = csp => Expr::StackAddr(o),
                        Expr::Loc(l) if Some(l) == fp && let Some(o) = cfp => Expr::StackAddr(o),
                        x => x,
                    })
                };
                s.map_exprs(&mut |e| simplify(stack_fold(rewrite(e))));
                if let StmtKind::Call { hints, .. } = &mut s.kind
                    && hints.sp.is_none()
                {
                    // Remember where the stack is at the call (for arguments
                    // passed on the stack).
                    hints.sp = cur_sp;
                }
                match &mut s.kind {
                    StmtKind::Assign(l, e) if *l == sp => {
                        match e {
                            Expr::StackAddr(o) => {
                                cur_sp = Some(*o);
                                s.kind = StmtKind::Nop;
                            }
                            // `and esp, -16`: the stack realigned. Where it
                            // ends up depends on the caller's stack; taken
                            // as aligned already, so the slots below keep
                            // their names (and the header says so).
                            Expr::Bin(BinOp::And, a, k, _)
                                if let Expr::StackAddr(o) = **a
                                    && matches!(**k, Expr::Const(..))
                                    && let Some(n) = realign_of(k) =>
                            {
                                realigned = realigned.max(n);
                                cur_sp = Some(o);
                                s.kind = StmtKind::Nop;
                            }
                            _ => {
                                // Set from something unknown: lost track.
                                cur_sp = None;
                            }
                        }
                    }
                    StmtKind::Assign(l, e) if Some(*l) == fp => match e {
                        Expr::StackAddr(o) => {
                            cur_fp = Some(*o);
                            fp_sets.push((b, si, *o));
                            s.kind = StmtKind::Nop;
                        }
                        _ => cur_fp = None,
                    },
                    _ => {}
                }
            }
            for &s in &f.blocks[b].succs {
                match at_start[s] {
                    None => at_start[s] = Some((cur_sp, cur_fp)),
                    // The stack pointer the same, the frame pointer not: a
                    // register like any other that holds a stack address
                    // on some paths (`lea rbp, [rsp+0x20]` in a loop: a
                    // pointer into a buffer): not known where the paths
                    // meet, if they meet before it's read there, or if it
                    // was taken as not known there already. (A frame
                    // pointer has the same value on every path.)
                    Some(prev)
                        if fp_merges
                            && prev.0 == cur_sp
                            && cur_sp.is_some()
                            && prev.1 != cur_fp
                            && (!done[s] || prev.1.is_none()) =>
                    {
                        at_start[s] = Some((prev.0, None));
                        fp_merged = true;
                    }
                    // Not known on one path (alloca) is not a conflict:
                    // code there sets it again from the frame pointer.
                    Some(prev)
                        if prev != (cur_sp, cur_fp)
                            && !(prev.1 == cur_fp && (prev.0.is_none() || cur_sp.is_none())) =>
                    {
                        if crate::switches::on("KIRE_DECOMPILE_DEBUG") {
                            eprintln!(
                                "stack: {:#x} -> {:#x}: {:?} vs {:?}",
                                f.blocks[b].start,
                                f.blocks[s].start,
                                (cur_sp, cur_fp),
                                prev
                            );
                        }
                        conflicts = true
                    }
                    _ => {}
                }
            }
        }
        // Landing pads nothing reached yet: the stack as at what they protect.
        let mut more = false;
        for i in 0..n {
            if done[i] || at_start[i].is_some() {
                continue;
            }
            let Some(&p) = f.entry_seeds.get(&f.blocks[i].start) else {
                continue;
            };
            if let Some((_, &st)) = state_at.range(p..).next() {
                at_start[i] = Some(st);
                queue.extend(f.rpo_from(i));
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    // (Where the frame pointer is, where the unwind information didn't
    // say (x64's does): one place it is set to, for locals the debug
    // information gives from it (MSVC ARM64's x29). Change 957,
    // `KIRE_PDB_ARM64_LOCALS_OFF`.)
    if f.fp_offset.is_none()
        && let Some(&(_, _, o)) = fp_sets.first()
        && fp_sets.iter().all(|x| x.2 == o)
        && !crate::switches::on("KIRE_PDB_ARM64_LOCALS_OFF")
    {
        f.fp_offset = Some(o);
    }
    if fp_merged && let Some(r) = fp {
        for (b, si, o) in fp_sets {
            f.blocks[b].stmts[si].kind = StmtKind::Assign(r, Expr::StackAddr(o));
        }
    }
    f.low_sp = low_sp;
    if realigned > 0 {
        f.notes.push(format!(
            "the stack is realigned to {realigned} bytes; stack offsets take it as aligned already"
        ));
    }
    if conflicts {
        f.notes.push(
            "the stack pointer differs between paths; some stack accesses may be misnamed".into(),
        );
    }
    if f.conv == Conv::Win64 {
        propagate_entry_stack_aliases(f);
    }
    saved_registers(f);
    stack_constants(f);
    if f.values_apart {
        crate::decompile::split::slot_values_apart(f);
    }
    // The frame: the lowest stack address used; which slots are read and
    // written with which widths, and which have their address taken.
    let mut low = 0i64;
    let mut escaped = BTreeSet::new();
    let mut access: BTreeMap<i64, BTreeSet<u8>> = BTreeMap::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Store(Expr::StackAddr(o), v, w) = &s.kind {
                access.entry(*o).or_default().insert(*w);
                if *o > crate::decompile::split::SHARED_OBJECTS {
                    low = low.min(*o);
                }
                scan(v, &mut access, &mut low, &mut escaped);
                continue;
            }
            for e in s.exprs() {
                scan(e, &mut access, &mut low, &mut escaped);
            }
        }
    }
    f.frame = -low;
    // Slots read or written with one width, and whose address isn't taken,
    // become variables.
    // A slot at or above an address that escapes (an array, a struct
    // passed by pointer) may be reached through that pointer.
    // (Or below it: a pointer into an array read a step back, `r10 =
    // &vals[2]; ... r10[-2]`, whose first elements were set before.
    // FreeType's `cf2_doFlex` had lost them. Change 1027,
    // `KIRE_BELOW_ESCAPE_OFF`.)
    let below = if crate::switches::on("KIRE_BELOW_ESCAPE_OFF") {
        None
    } else {
        reached_below(f, &access)
    };
    let lowest_escape = escaped.iter().next().copied().into_iter().chain(below).min();
    // The slots read here (not only written: outgoing arguments are read by
    // the callee alone).
    let mut read: BTreeSet<(i64, u8)> = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, _) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        read.insert((o, *w));
                    }
                });
            }
        }
    }
    let meet = |o: i64, w: u8, o2: i64, w2: u8| o2 < o + w as i64 && o < o2 + w2 as i64;
    // Structs passed by value on the stack (x86-64 System V), the function's
    // own and those it passes on: one object each, read and written at any
    // width by copies that overlap, and read whole by the callee, so no
    // slot in one is a variable of its own (the stores that made
    // `checkp(in.c)`'s argument had been dropped as never read). Change 968,
    // `KIRE_X64_STACK_STRUCT_ARGS_OFF`.
    let mut own: Vec<(i64, i64)> = Vec::new();
    let mut whole: Vec<(i64, i64)> = Vec::new();
    if crate::decompile::proto::Proto::structs_on_stack(f.conv)
        && let Some(p) = &f.proto
    {
        let (ints, floats) = crate::decompile::arg_reg_lists(f.conv);
        for (o, pp) in p.stack_structs(f.conv, &ints, &floats).into_iter().zip(&p.params) {
            own.extend(o.map(|o| (o, o + i64::from(pp.ty.size))));
        }
    }
    // (32-bit x86's too, those it passes on: change 1007. Of up to 8 bytes
    // only one not stored whole or by its words, which are its parts, or
    // where another is.)
    let mut small: Vec<(i64, i64)> = Vec::new();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Call { hints, tail, .. } = &s.kind
            && let Some(sp) = hints.sp
            && let Some(v) = s.addrs.iter().find_map(|a| f.struct_args.get(a))
        {
            let ra = match f.conv {
                _ if *tail => 0,
                Conv::SysV => 8,
                Conv::Cdecl32 => 4,
                _ => 0,
            };
            whole.extend(v.iter().filter_map(|&(o, n)| {
                let (a, b) = (sp + o - ra, sp + o - ra + i64::from(n));
                let parts = f.conv == Conv::Cdecl32
                    && n <= 8
                    && access
                        .range(a - 15..b)
                        .flat_map(|(&x, ws)| ws.iter().map(move |&w| (x, w)))
                        .filter(|&(x, w)| x + i64::from(w) > a)
                        .all(|(x, w)| w == 4 && (x - a) % 4 == 0 || w == 8 && x == a);
                if parts {
                    small.push((a, b));
                }
                (!parts).then_some((a, b))
            }));
        }
    }
    while let Some(k) = small.iter().position(|&(a, b)| whole.iter().any(|&(c, d)| a < d && c < b)) {
        whole.push(small.swap_remove(k));
    }
    // (One of its own of up to 16 bytes that no call is passed in place:
    // its eight bytes are variables where nothing overlaps them, as those
    // of one passed in registers are, `drop(b)` for a `b` kept in r13 and
    // r12 over a call. Change 969.)
    f.stack_structs = whole.iter().chain(&own).copied().collect();
    own.retain(|&(a, b)| b - a > 16 || whole.iter().any(|&(c, d)| a < d && c < b));
    whole.extend(own);
    let in_struct = |o: i64, w: u8| whole.iter().any(|&(a, b)| o < b && a < o + i64::from(w));
    // Slots that share bytes stay in memory when any of them is read (the
    // read may see the other's write); written only, each is its own.
    let overlaps = |o: i64, w: u8, access: &BTreeMap<i64, BTreeSet<u8>>| {
        let others: Vec<(i64, u8)> = access
            .iter()
            .flat_map(|(&o2, ws)| ws.iter().map(move |&w2| (o2, w2)))
            .filter(|&(o2, w2)| (o2, w2) != (o, w) && meet(o, w, o2, w2))
            .collect();
        (!others.is_empty() && (read.contains(&(o, w)) || others.iter().any(|x| read.contains(x))))
            // (Or reaching into it: `movaps [rsp-0x38], xmm0; mov [rsp-0x34],
            // edx; lea ..., [rsp+rcx*4-0x34]`, the months' lengths in
            // Redis's `nolocks_localtime`, whose first store was dropped.
            // Change 1040, `KIRE_SLOT_REACHES_ESCAPE_OFF`.)
            || lowest_escape.is_some_and(|e| {
                let reach = if crate::switches::on("KIRE_SLOT_REACHES_ESCAPE_OFF") { 1 } else { i64::from(w) };
                o + reach > e && o < 0
            })
            // Above the return address (Win64's home space, which the
            // callee keeps its own values in; 32-bit x86's arguments): a
            // slot whose address is taken (`GetRawInputDeviceList(p,
            // &arg_10, 16)` writes arg_10). Only that slot: the others
            // there are arguments of their own.
            || (o >= 0 && escaped.range(o..o + w as i64).next().is_some())
    };
    let mut var: HashMap<(i64, u8), bool> = HashMap::default();
    for (&o, ws) in &access {
        for &w in ws {
            var.insert((o, w), !f.frame_shared && !in_struct(o, w) && !overlaps(o, w, &access));
        }
    }
    // (A slot used at more than one width from one offset, nothing else
    // overlapping it, its address not taken: variables too when each of
    // its values is written and read at one width (a spill slot holding a
    // 32-bit value, then a 64-bit one); `split::variables` gives each its
    // own. A value mixing widths keeps the slot in memory. Change 582,
    // Off unless `KIRE_SLOT_WIDTHS_ON` (change 584): four agreeing
    // functions of the hold-out (gcc zstd's and jq's) differed with it, a
    // case the corpus and the stand-ins don't have yet.)
    if !f.frame_shared && crate::switches::on("KIRE_SLOT_WIDTHS_ON") {
        for (&o, ws) in &access {
            // (4 and 8 bytes only, a register's spills: a 2-byte part, an
            // x87 status word stored over an `ecx` kept there, made its
            // store a variable and its call folded into the next one's
            // argument, `__x87_clex(__x87_getsw())`, Lua x86.)
            if ws.len() < 2 || o >= 0 || lowest_escape.is_some_and(|e| o >= e) || ws.iter().any(|&w| w != 4 && w != 8) {
                continue;
            }
            let Some(&top) = ws.iter().max() else { continue };
            let alone = !access
                .iter()
                .any(|(&o2, ws2)| o2 != o && ws2.iter().any(|&w2| meet(o, top, o2, w2)))
                && escaped.range(o..o + top as i64).next().is_none();
            if !alone {
                continue;
            }
            // (Integers only: whether a slot holds a float is kept per
            // offset, and Lua x86's `var_8`, a `double` 0.0 in one value
            // and an `int32_t` in another, was declared `float` for both.)
            let float = f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                matches!(&st.kind, StmtKind::Store(Expr::StackAddr(o2), v, _) if *o2 == o && v.is_float())
                    || st.exprs().iter().any(|e| {
                        let mut fl = false;
                        e.walk(&mut |x| {
                            if let Expr::Load(a, _, true) = x
                                && matches!(**a, Expr::StackAddr(o2) if o2 == o)
                            {
                                fl = true;
                            }
                        });
                        fl
                    })
            });
            if float {
                continue;
            }
            let def_of = |st: &Stmt| -> Option<(u8, bool)> {
                match &st.kind {
                    StmtKind::Store(Expr::StackAddr(o2), _, w) if *o2 == o => Some((*w, true)),
                    _ => None,
                }
            };
            let read_of = |st: &Stmt| -> Vec<u8> {
                let mut r = Vec::new();
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Load(a, w, _) = x
                            && matches!(**a, Expr::StackAddr(o2) if o2 == o)
                        {
                            r.push(*w);
                        }
                    });
                }
                r
            };
            if crate::decompile::split::slot_values(f, &def_of, &read_of).is_some_and(|v| !v.mixed()) {
                for &w in ws {
                    var.insert((o, w), true);
                }
            }
        }
    }
    // (Slots given floats: one of them read as an integer is the float's
    // bits, not the float converted (`vstr s0, [sp, #4]; ldr r2, [sp,
    // #4]`, ARM glibc's `frexpf`, `r2 = a2`). Change 625,
    // `KIRE_SLOT_FLOAT_BITS_OFF`.)
    // (32-bit x86, passing structs by value: a slot given floats and, by
    // words, a struct's bytes that are one (`var_68 = *(int32_t*)&s1.m1`,
    // converted) holds floats. Not one only written, a call's argument.
    // Change 1007.)
    let mixed = f.conv == Conv::Cdecl32
        && crate::decompile::proto::Proto::small_structs32()
        && (!f.struct_args.is_empty()
            || f.proto.as_ref().is_some_and(|p| p.params.iter().any(|x| x.ty.kind == crate::decompile::proto::TKind::Aggregate)));
    // (Windows x64: a slot a `double` is put in and read back from as an
    // integer in one block, whose other values are integers read back as
    // floats, holds bits: `movsd [rsp+8], xmm0; mov rdx, [rsp+8]` was
    // `value = x`, converted, in MSVC's `floor`. Change 1047,
    // `KIRE_SLOT_PUNS_OFF`.)
    let mut punned: BTreeSet<(i64, u8)> = BTreeSet::new();
    if f.conv == Conv::Win64 && !crate::switches::on("KIRE_SLOT_PUNS_OFF") {
        for b in &f.blocks {
            let mut holds: BTreeSet<(i64, u8)> = BTreeSet::new();
            for st in &b.stmts {
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Load(a, w @ (4 | 8), false) = x
                            && let Expr::StackAddr(o) = **a
                            && holds.contains(&(o, *w))
                        {
                            punned.insert((o, *w));
                        }
                    });
                }
                if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind {
                    holds.retain(|&(o2, w2)| !meet(*o, *w, o2, w2));
                    if v.is_float() {
                        holds.insert((*o, *w));
                    }
                }
            }
        }
    }
    let float_stored: BTreeSet<(i64, u8)> = if crate::switches::on("KIRE_SLOT_FLOAT_BITS_OFF") {
        BTreeSet::new()
    } else {
        let mut fs = BTreeSet::new();
        let mut int_stored = BTreeSet::new();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind {
                if v.is_float() {
                    fs.insert((*o, *w));
                } else {
                    int_stored.insert((*o, *w));
                }
            }
        }
        // (Not a slot of the arguments, at or above the stack pointer on
        // entry: the caller gave it its value first, an integer (MSVC x86
        // reuses a parameter's slot for an x87 temporary: SDL3's
        // `WIN_ApplySystemScale`, `internal` read as its bits, `edi =
        // internal` split off, `internal + k * 8` arithmetic on `void*`).
        // `KIRE_SLOT_FLOAT_BITS_ARGS` as change 625 left it.)
        // (32-bit x86 as change 625 left it: there the parameter's slot
        // reused for an x87 temporary is then assigned the float, `float*
        // a1; a1 = xmm0;`, 16 MSVC SDL3 functions not compiling, for the one
        // `WIN_ApplySystemScale` gained (corpus c626). Change 628,
        // `KIRE_SLOT_FLOAT_BITS_ARGS32`.)
        let args_too = crate::switches::on("KIRE_SLOT_FLOAT_BITS_ARGS")
            || (f.conv == Conv::Cdecl32 && !crate::switches::on("KIRE_SLOT_FLOAT_BITS_ARGS32"));
        // (But a slot there read as an integer only after a float was
        // stored in it, nothing the caller gave it read first: Windows
        // x64's home space used as a spill slot, `movsd [rsp+0x30], xmm1;
        // mov rax, [rsp+0x30]`, the bits of a `double` (MSVC SQLite's
        // `avgFinalize`: `*(double*)p & 0x7ff0000000000000`, which cl
        // refuses). Change 628, `KIRE_SLOT_FLOAT_BITS_HOME_OFF`.)
        let home = !args_too && !crate::switches::on("KIRE_SLOT_FLOAT_BITS_HOME_OFF");
        let mut first_store: BTreeMap<(i64, u8), u64> = BTreeMap::new();
        let mut int_reads: BTreeMap<(i64, u8), Vec<u64>> = BTreeMap::new();
        if home {
            for st in f.blocks.iter().flat_map(|b| &b.stmts) {
                let Some(&at) = st.addrs.first() else { continue };
                if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind
                    && *o >= 0
                    && v.is_float()
                {
                    let e = first_store.entry((*o, *w)).or_insert(at);
                    *e = (*e).min(at);
                }
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Load(a, w, false) = x
                            && let Expr::StackAddr(o) = **a
                            && o >= 0
                        {
                            int_reads.entry((o, *w)).or_default().push(at);
                        }
                    });
                }
            }
        }
        let spill = |k: &(i64, u8)| {
            home && first_store
                .get(k)
                .is_some_and(|s| int_reads.get(k).is_some_and(|r| r.iter().all(|a| a > s)))
        };
        // (And one given only integers that is read as a float.)
        if mixed {
            for e in f.blocks.iter().flat_map(|b| &b.stmts).flat_map(|s| s.exprs()) {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, true) = x
                        && let Expr::StackAddr(o) = **a
                        && o < 0
                        && int_stored.contains(&(o, *w))
                    {
                        fs.insert((o, *w));
                    }
                });
            }
        }
        fs.retain(|k| (mixed && read.contains(k) || punned.contains(k) || !int_stored.contains(k)) && (k.0 < 0 || args_too || spill(k)));
        fs
    };
    // 32-bit x86: the words a call passes where another call is passed a
    // struct: those words, written for that call only (`mov [esp+4], eax`),
    // not bytes of the struct (`make6(*(int32_t*)&var_64.m1, b)`).
    let mut passed: HashSet<(usize, usize)> = HashSet::default();
    if f.conv == Conv::Cdecl32 && !whole.is_empty() {
        for (bi, b) in f.blocks.iter().enumerate() {
            for (ci, s) in b.stmts.iter().enumerate() {
                let StmtKind::Call { hints, tail: false, .. } = &s.kind else { continue };
                let (Some(sp), Some(a)) = (hints.sp, s.addrs.iter().find(|a| f.args_end.contains_key(a))) else {
                    continue;
                };
                let ends = sp + f.args_end[a] - 4;
                let mut taken: Vec<(i64, i64)> = f
                    .struct_args
                    .get(a)
                    .into_iter()
                    .flatten()
                    .map(|&(o, n)| (sp + o - 4, sp + o - 4 + i64::from(n.div_ceil(4) * 4)))
                    .collect();
                for (si, s) in b.stmts[..ci].iter().enumerate().rev() {
                    if matches!(s.kind, StmtKind::Call { .. } | StmtKind::Asm { .. }) {
                        break;
                    }
                    for e in s.exprs() {
                        e.walk(&mut |x| {
                            if let Expr::Load(p, w, _) = x
                                && let Expr::StackAddr(o) = **p
                            {
                                taken.push((o, o + i64::from(*w)));
                            }
                        });
                    }
                    if let StmtKind::Store(Expr::StackAddr(o), _, w) = &s.kind {
                        let (o, end) = (*o, *o + i64::from(*w));
                        if o >= sp && end <= ends && matches!(w, 4 | 8) && !taken.iter().any(|&(x, y)| o < y && x < end) {
                            passed.insert((bi, si));
                        }
                        taken.push((o, end));
                    }
                }
            }
        }
    }
    let mut floats = BTreeSet::new();
    // (Whether each is ever a float of 8 bytes.)
    let mut doubles: BTreeSet<i64> = BTreeSet::new();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for (si, s) in b.stmts.iter_mut().enumerate() {
            if let StmtKind::Store(Expr::StackAddr(o), v, w) = &s.kind {
                if v.is_float() {
                    floats.insert(*o);
                    if *w != 4 {
                        doubles.insert(*o);
                    }
                }
                let to_call = passed.contains(&(bi, si));
                if to_call {
                    f.passed.insert(*o);
                }
                if var.get(&(*o, *w)) == Some(&true) || to_call {
                    let v = if (mixed || punned.contains(&(*o, *w)))
                        && !v.is_float()
                        && matches!(w, 4 | 8)
                        && float_stored.contains(&(*o, *w))
                    {
                        Expr::Bits(Box::new(v.clone()), *w, true)
                    } else {
                        v.clone()
                    };
                    s.kind = StmtKind::Assign(Loc::Stack(*o, *w), v);
                }
            }
            s.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Load(a, w, fl) => match *a {
                        Expr::StackAddr(o) => {
                            if fl {
                                floats.insert(o);
                                if w != 4 {
                                    doubles.insert(o);
                                }
                            }
                            if var.get(&(o, w)) == Some(&true) {
                                if !fl && matches!(w, 4 | 8) && float_stored.contains(&(o, w)) {
                                    Expr::Bits(Box::new(Expr::Loc(Loc::Stack(o, w))), w, false)
                                } else {
                                    Expr::Loc(Loc::Stack(o, w))
                                }
                            } else {
                                Expr::Load(Box::new(Expr::StackAddr(o)), w, fl)
                            }
                        }
                        a => Expr::Load(Box::new(a), w, fl),
                    },
                    x => x,
                })
            });
        }
    }
    // (A slot of 8 bytes, a pointer's spill, whose first 4 hold a `float`
    // elsewhere: no `double`, `oldBandE = var_b8`. Change 1008,
    // `KIRE_SPILL_AS_DOUBLE`.)
    if !crate::switches::on("KIRE_SPILL_AS_DOUBLE") {
        floats.retain(|o| doubles.contains(o) || !access.get(o).is_some_and(|w| w.contains(&8)));
    }
    f.float_slots = floats;
    f.escaped = escaped;
}

/// The lowest slot reached from the address of a higher one with a
/// constant below it, through a register that holds it (stepped or not)
/// until it is set to something else.
pub(super) fn reached_below(f: &Func, access: &BTreeMap<i64, BTreeSet<u8>>) -> Option<i64> {
    let mut lowest: Option<i64> = None;
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Assign(l @ Loc::Reg(_), Expr::StackAddr(o)) = s.kind else { continue };
            // Nothing right below it: nothing to lose.
            if access.range(o - 0x40..o).next().is_none() {
                continue;
            }
            let mut back = 0i64;
            let mut look = |e: &Expr| {
                e.walk(&mut |x| {
                    let Expr::Load(a, ..) = x else { return };
                    back = back.min(step_from(a, l).unwrap_or(0));
                });
            };
            let mut seen: HashSet<usize> = HashSet::default();
            let mut work = vec![(bi, i + 1)];
            let mut stores: Vec<&Expr> = Vec::new();
            while let Some((k, from)) = work.pop() {
                let mut goes_on = true;
                for s in &f.blocks[k].stmts[from..] {
                    for e in s.exprs() {
                        look(e);
                    }
                    if let StmtKind::Store(a, ..) = &s.kind {
                        stores.push(a);
                    }
                    let steps = matches!(&s.kind, StmtKind::Assign(d, e) if *d == l && step_from(e, l).is_some());
                    if !steps && s.defs().contains(&l) {
                        goes_on = false;
                        break;
                    }
                }
                if goes_on {
                    for &n in &f.blocks[k].succs {
                        if seen.insert(n) {
                            work.push((n, 0));
                        }
                    }
                }
            }
            for a in stores {
                back = back.min(step_from(a, l).unwrap_or(0));
            }
            if (-0x40..0).contains(&back) {
                lowest = Some(lowest.unwrap_or(o).min(o + back));
            }
        }
    }
    lowest
}

/// `l + c`: the constant (`l` alone: 0).
pub(super) fn step_from(e: &Expr, l: Loc) -> Option<i64> {
    match e {
        Expr::Loc(x) if *x == l => Some(0),
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, c, _) if **a == Expr::Loc(l) => match **c {
            Expr::Const(c, w) => {
                let c = sign_extend(c, w);
                Some(if *op == BinOp::Sub { -c } else { c })
            }
            _ => None,
        },
        _ => None,
    }
}

/// Note the stack slots `e` loads, and stack addresses it uses other than
/// as a load address (their address escapes).
pub(in crate::decompile) fn scan(
    e: &Expr,
    access: &mut BTreeMap<i64, BTreeSet<u8>>,
    low: &mut i64,
    escaped: &mut BTreeSet<i64>,
) {
    match e {
        Expr::Load(a, w, _) if matches!(**a, Expr::StackAddr(_)) => {
            if let Expr::StackAddr(o) = **a {
                access.entry(o).or_default().insert(*w);
                if o > crate::decompile::split::SHARED_OBJECTS {
                    *low = (*low).min(o);
                }
            }
        }
        Expr::StackAddr(o) => {
            escaped.insert(*o);
            *low = (*low).min(*o);
        }
        _ => {
            for c in e.children() {
                scan(c, access, low, escaped);
            }
        }
    }
}

/// For each block: whether `reg` still holds its entry value at its start
/// on every path there (calls leave it: it is preserved).
pub(super) fn untouched_from_entry(f: &Func, reg: Loc) -> Vec<bool> {
    let n = f.blocks.len();
    let mut inn = vec![true; n];
    let writes: Vec<bool> = f
        .blocks
        .iter()
        .map(|b| b.stmts.iter().any(|s| s.defs().contains(&reg)))
        .collect();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, b) in f.blocks.iter().enumerate() {
        for &s in &b.succs {
            if s < n {
                preds[s].push(i);
            }
        }
    }
    let order = f.rpo();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 50 {
        changed = false;
        rounds += 1;
        for &b in &order {
            let v = b == 0 || preds[b].iter().all(|&p| inn[p] && !writes[p]);
            if v != inn[b] {
                inn[b] = v;
                changed = true;
            }
        }
    }
    inn
}

/// Propagate `mov rax, rsp` / `lea rax, [rsp+k]` stack-address aliases within
/// the entry block before `saved_registers` runs. MSVC x64 prologues commonly
/// save callee-saved registers via `mov rax, rsp; mov [rax+8], rbx; ...` and
/// restore them via `[rsp+...]`; resolving `[rax+k]` to `StackAddr(k)` lets
/// `saved_registers` strip those prologue saves cleanly.
///
/// (Only the saves of registers it keeps for its caller: a parameter spilled
/// to its home slot the same way, `mov rax, rsp; mov [rax+8], rcx`, made a
/// variable there while the reads further on, `mov r15, [rbp+0x60]` through
/// the frame pointer, stayed loads of the memory, so the spill was dropped
/// as never read and the C read the slot unset: MSVC x64 SDL3's
/// `VULKAN_CreateTexture` passing `renderer` so, differing side by side,
/// and with it 5 CRT functions no longer compiling (MSVC c778). So where
/// the frame pointer is set from such an address, `lea rbp, [rax-0x58]`;
/// without one the reads are through rsp and see the variable. Change 781,
/// `KIRE_ENTRY_ALIAS_SAVES_ONLY_OFF`: every statement of the entry block.)
pub(in crate::decompile) fn propagate_entry_stack_aliases(f: &mut Func) {
    let saves_only = !crate::switches::on("KIRE_ENTRY_ALIAS_SAVES_ONLY_OFF") && frame_from_entry_alias(f);
    let kept: Vec<u8> = f
        .preserved
        .iter()
        .copied()
        .chain((crate::decompile::x86::XMM0 + 6)..=(crate::decompile::x86::XMM0 + 15))
        .collect();
    let Some(entry) = f.blocks.first_mut() else {
        return;
    };
    let mut alias: HashMap<u8, i64> = HashMap::default();
    for s in &mut entry.stmts {
        let save = matches!(&s.kind, StmtKind::Store(_, Expr::Loc(Loc::Reg(r)), _) if kept.contains(r));
        if !alias.is_empty() && (save || !saves_only) {
            s.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Loc(Loc::Reg(r)) => match alias.get(&r) {
                        Some(&o) => Expr::StackAddr(o),
                        None => Expr::Loc(Loc::Reg(r)),
                    },
                    Expr::Bin(BinOp::Add, a, b, w) => match (&*a, &*b) {
                        (Expr::StackAddr(o), Expr::Const(k, _))
                        | (Expr::Const(k, _), Expr::StackAddr(o)) => {
                            Expr::StackAddr(o.wrapping_add(*k as i64))
                        }
                        _ => Expr::Bin(BinOp::Add, a, b, w),
                    },
                    Expr::Bin(BinOp::Sub, a, b, w) => match (&*a, &*b) {
                        (Expr::StackAddr(o), Expr::Const(k, _)) => {
                            Expr::StackAddr(o.wrapping_sub(*k as i64))
                        }
                        _ => Expr::Bin(BinOp::Sub, a, b, w),
                    },
                    other => other,
                })
            });
        }
        match &s.kind {
            StmtKind::Assign(Loc::Reg(r), Expr::StackAddr(o)) => {
                alias.insert(*r, *o);
            }
            StmtKind::Call { .. } => {
                alias.clear();
            }
            _ => {
                for d in s.defs() {
                    if let Loc::Reg(r) = d {
                        alias.remove(&r);
                    }
                }
            }
        }
    }
}

/// Is the frame pointer set in the entry block from a register holding a
/// stack address (`mov rax, rsp; ...; lea rbp, [rax-0x58]`)? See
/// `propagate_entry_stack_aliases`.
pub(super) fn frame_from_entry_alias(f: &Func) -> bool {
    let (Some(entry), Some(fp)) = (f.blocks.first(), f.fp) else {
        return false;
    };
    let mut alias: HashSet<u8> = HashSet::default();
    for s in &entry.stmts {
        match &s.kind {
            StmtKind::Assign(Loc::Reg(r), Expr::StackAddr(_)) => {
                alias.insert(*r);
            }
            StmtKind::Assign(Loc::Reg(r), e) if *r == fp && alias.iter().any(|a| e.count_loc(Loc::Reg(*a)) > 0) => {
                return true;
            }
            StmtKind::Call { .. } => alias.clear(),
            _ => {
                for d in s.defs() {
                    if let Loc::Reg(r) = d {
                        alias.remove(&r);
                    }
                }
            }
        }
    }
    false
}

/// Registers saved on entry and restored before returning (push rbx ...
/// pop rbx) are not part of what the function does: drop the saves and
/// restores, and list them in the header. Runs on the stack addresses,
/// before slots become variables.
pub(super) fn saved_registers(f: &mut Func) {
    // (An access by the bytes it is: `int t[2]` just below rbx's slot, its
    // second element 4 bytes below it, kept `var_20 = rbx;` in the C.
    // Change 972, `KIRE_SAVED_SLOT_NEAR`.)
    fn overlaps(a: i64, w: u8, o: i64, reg_w: u8) -> bool {
        a < o + i64::from(reg_w) && a + i64::from(w) > o
    }
    fn reaches(e: &Expr, o: i64, reg_w: u8) -> bool {
        match e {
            Expr::Load(a, w, _) if let Expr::StackAddr(x) = **a => overlaps(x, *w, o, reg_w),
            Expr::StackAddr(x) => *x > o - i64::from(reg_w) && *x < o + i64::from(reg_w),
            e => e.children().iter().any(|c| reaches(c, o, reg_w)),
        }
    }
    let by_width = !crate::switches::on("KIRE_SAVED_SLOT_NEAR");
    let full = f.full;
    // 32-bit ARM: an argument register (or ip) pushed with the saved ones
    // only to keep the stack 8-byte aligned (`push {r3, r4, r5, lr}`),
    // popped back at the end and touched nowhere else: no read of it (gcc's
    // `sqlite3CollapseDatabaseArray(db)` took four arguments, r3 among
    // them).
    // (reg, padding, save_width)
    let mut regs: Vec<(u8, bool, u8)> = f.preserved.iter().map(|&r| (r, false, full)).collect();
    if f.conv == Conv::Win64 {
        // Win64 ABI: XMM6..XMM15 are callee-saved (16-byte saves via movaps/movups).
        for r in (crate::decompile::x86::XMM0 + 6)..=(crate::decompile::x86::XMM0 + 15) {
            regs.push((r, false, 16));
        }
    }
    if f.conv == Conv::Aapcs32 && !crate::switches::on("KIRE_ARM32_PAD_PUSH_OFF") {
        regs.extend(f.arg_regs.iter().map(|&r| (r, true, full)));
        regs.push((12, true, full));
    }
    // (The slots the entry block saves preserved registers and lr in,
    // looked at before those saves are dropped.)
    let saved_slots: HashSet<i64> = f
        .blocks
        .first()
        .map(|b| {
            b.stmts
                .iter()
                .filter_map(|s| match &s.kind {
                    StmtKind::Store(Expr::StackAddr(x), Expr::Loc(Loc::Reg(q)), _)
                        if f.preserved.contains(q) || (f.conv == Conv::Aapcs32 && *q == 14) =>
                    {
                        Some(*x)
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    for (r, padding, reg_w) in regs {
        let reg = Loc::Reg(r);
        // The slot the entry value of r is stored to, in the entry block
        // before r is written.
        // (The entry block, and those it jumps straight on to: what a
        // left-out stack check leaves.)
        let mut slot = None;
        let mut bi = 0;
        'chain: for _ in 0..4 {
            let Some(b) = f.blocks.get(bi) else { break };
            for s in &b.stmts {
                if let StmtKind::Store(Expr::StackAddr(o), Expr::Loc(x), w) = &s.kind
                    && *x == reg
                    && *w == reg_w
                {
                    slot = Some(*o);
                    break 'chain;
                }
                if s.defs().contains(&reg) {
                    break 'chain;
                }
            }
            match (b.stmts.last().map(|s| &s.kind), b.succs.as_slice()) {
                (Some(StmtKind::Jump(_)), [n]) if f.blocks[*n].preds.len() == 1 => bi = *n,
                _ => break,
            }
        }
        // Saved later, where the code needs it (shrink-wrapping: ARM64's
        // pieces of functions, gcc's paths that need it): stored while it
        // still holds what it came in with.
        let mut fresh_saves: Option<Vec<(usize, usize)>> = None;
        if slot.is_none() && !padding {
            let fresh = untouched_from_entry(f, reg);
            let mut found: Vec<(usize, usize, i64)> = Vec::new();
            for (bi, b) in f.blocks.iter().enumerate() {
                let mut here = fresh[bi];
                for (si, s) in b.stmts.iter().enumerate() {
                    if here
                        && let StmtKind::Store(Expr::StackAddr(o), Expr::Loc(x), w) = &s.kind
                        && *x == reg
                        && *w == reg_w
                    {
                        found.push((bi, si, *o));
                    }
                    if s.defs().contains(&reg) {
                        here = false;
                    }
                }
            }
            if let Some(&(_, _, o)) = found.first()
                && found.iter().all(|x| x.2 == o)
            {
                slot = Some(o);
                fresh_saves = Some(found.iter().map(|x| (x.0, x.1)).collect());
            }
        }
        let Some(o) = slot else { continue };
        let is_save = |s: &Stmt| matches!(&s.kind, StmtKind::Store(Expr::StackAddr(x), Expr::Loc(l), w) if *x == o && *l == reg && *w == reg_w);
        let is_restore = |s: &Stmt| matches!(&s.kind, StmtKind::Assign(l, Expr::Load(a, w, _)) if *l == reg && *w == reg_w && matches!(**a, Expr::StackAddr(x) if x == o));
        // Nothing else may touch the slot.
        let mut ok = true;
        let mut saves = 0;
        let mut restores = 0;
        // (Not the frame pointer's, -O0 code's: its `pop rbp` taken out this
        // early leaves a bare `ret`, copied into every arm, and the arms
        // the other way round. TODO.md, "-O0 code's early returns".)
        // (`mov rbp, rsp` is gone by now: a frame pointer is one nothing
        // but the restore sets.)
        let by_width = by_width
            && (Some(r) != f.fp
                || f.blocks.iter().flat_map(|b| &b.stmts).any(|s| s.defs().contains(&reg) && !is_restore(s)));
        for b in &f.blocks {
            for s in &b.stmts {
                if is_save(s) {
                    saves += 1;
                    continue;
                }
                if is_restore(s) {
                    restores += 1;
                    continue;
                }
                if let StmtKind::Store(Expr::StackAddr(to), Expr::StackAddr(_), _) = &s.kind
                    && Some(*to) == f.eh32_sp_slot
                {
                    continue;
                }
                if by_width {
                    match &s.kind {
                        StmtKind::Store(Expr::StackAddr(a), v, _) => {
                            ok &= *a != o && !reaches(v, o, reg_w);
                        }
                        _ => ok &= !s.exprs().iter().any(|e| reaches(e, o, reg_w)),
                    }
                    continue;
                }
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::StackAddr(a) = x
                            && *a > o - reg_w as i64
                            && *a < o + reg_w as i64
                        {
                            ok = false;
                        }
                    });
                }
                if let StmtKind::Store(Expr::StackAddr(a), ..) = &s.kind
                    && *a == o
                {
                    ok = false;
                }
            }
        }
        let saves_ok = match &fresh_saves {
            Some(v) => saves == v.len(),
            None => saves == 1,
        };
        // (Padding is pushed with a saved register just above it, `push
        // {r3, r4, ...}`, and popped back on the way out, only: a store of
        // r3 among a call's stack arguments, `strd r4, r3, [sp]`, or a
        // parameter spilled, `str r3, [sp, #20]`, read back into r3, isn't.)
        if padding {
            let pushed_with = saved_slots.contains(&(o + full as i64));
            let popped_out = f.blocks.iter().all(|b| {
                let mut seen = false;
                for s in &b.stmts {
                    if is_restore(s) {
                        seen = true;
                        continue;
                    }
                    if seen
                        && (s.uses().contains(&reg)
                            || matches!(s.kind, StmtKind::Jump(_) | StmtKind::Branch(..) | StmtKind::IndirectJump(..)))
                    {
                        return false;
                    }
                }
                true
            });
            if restores == 0 || !pushed_with || !popped_out {
                continue;
            }
        }
        if !ok || !saves_ok {
            continue;
        }
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                if is_save(s) || is_restore(s) {
                    s.kind = StmtKind::Nop;
                }
            }
        }
        if !padding {
            f.saved.push(r);
        }
    }
    if by_width {
        made_room(f);
    }
}

/// x86-64: `push rax` first thing makes room for 8 bytes (clang, for `int
/// t[2]`): rax holds nothing there, so nothing is stored (`*(int64_t*)&t =
/// rax;`). Not where the 8 bytes are read back: something that does take
/// rax and keeps it.
pub(super) fn made_room(f: &mut Func) {
    if !matches!(f.conv, Conv::SysV | Conv::Win64) {
        return;
    }
    let rax = Loc::Reg(0);
    let Some(k) = f.blocks.first().and_then(|b| {
        let end = b.stmts.iter().position(|s| s.defs().contains(&rax)).unwrap_or(b.stmts.len());
        b.stmts[..end]
            .iter()
            .position(|s| matches!(&s.kind, StmtKind::Store(Expr::StackAddr(_), Expr::Loc(l), 8) if *l == rax))
    }) else {
        return;
    };
    let StmtKind::Store(Expr::StackAddr(o), ..) = f.blocks[0].stmts[k].kind else {
        return;
    };
    let mut read = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| {
                read |= matches!(x, Expr::Load(a, 8, _) if matches!(**a, Expr::StackAddr(p) if p == o));
            });
        }
    }
    if !read {
        f.blocks[0].stmts[k].kind = StmtKind::Nop;
    }
}

/// Registers saved on the stack around calls and loaded back (`[rsp+0x3c]
/// = ecx; call f; ecx = [rsp+0x3c]`): the compiler keeps a value across a
/// call that may change the register; in C it is a variable that simply
/// keeps its value. Within a block, a slot given a register's value and
/// only read before that register is given another one (calls aside),
/// then never again: its reads are the register's, the save and the loads
/// go, and the calls between keep the register.
pub fn spills(f: &mut Func) -> bool {
    // Where each slot is read and written, in the whole function.
    let mut reads: HashMap<Loc, Vec<(usize, usize)>> = HashMap::default();
    let mut writes: HashMap<Loc, Vec<(usize, usize)>> = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            for l in s.uses() {
                if matches!(l, Loc::Stack(..)) {
                    reads.entry(l).or_default().push((bi, si));
                }
            }
            for l in s.defs() {
                if matches!(l, Loc::Stack(..)) {
                    writes.entry(l).or_default().push((bi, si));
                }
            }
        }
    }
    let (_, live_out) = liveness(f);
    let overlap = |a: Loc, b: Loc| match (a, b) {
        (Loc::Stack(o, w), Loc::Stack(o2, w2)) => a != b && o2 < o + w as i64 && o < o2 + w2 as i64,
        _ => false,
    };
    let all: Vec<Loc> = reads.keys().chain(writes.keys()).copied().collect();
    let ssa = crate::decompile::ssa::Ssa::build(f);
    let mut changed = false;
    for (bi, out) in live_out.iter().enumerate() {
        let mut i = 0;
        while i < f.blocks[bi].stmts.len() {
            // `slot = reg`, or its low part (`[rsp+0x3c] = ecx`).
            let (slot, r, w) = match &f.blocks[bi].stmts[i].kind {
                StmtKind::Assign(slot @ Loc::Stack(_, sw), Expr::Loc(Loc::Reg(r)))
                    if *sw == f.full =>
                {
                    (*slot, *r, *sw)
                }
                StmtKind::Assign(slot @ Loc::Stack(_, sw), Expr::Trunc(x, tw))
                    if sw == tw && matches!(**x, Expr::Loc(Loc::Reg(_))) =>
                {
                    let Expr::Loc(Loc::Reg(r)) = **x else {
                        unreachable!()
                    };
                    (*slot, r, *sw)
                }
                _ => {
                    i += 1;
                    continue;
                }
            };
            let Loc::Stack(o, _) = slot else {
                unreachable!()
            };
            let reg = Loc::Reg(r);
            let part = w < f.full;
            // The register's value as the slot holds it, and a load of it
            // back.
            let value = if part {
                Expr::trunc(Expr::Loc(reg), w)
            } else {
                Expr::Loc(reg)
            };
            // A low part saved and loaded back zero-extended is the
            // register only if its upper part was zero already (what gave
            // it its value wrote that part, zero-extended).
            if part {
                let zero_upper = match ssa.before(bi, i, crate::decompile::ssa::Var::Reg(r)) {
                    Some(crate::decompile::ssa::Def::Stmt(db, ds)) => {
                        matches!(&f.blocks[db].stmts[ds].kind,
                            StmtKind::Assign(_, Expr::Zext(_, fw, _)) if *fw <= w)
                            || matches!(&f.blocks[db].stmts[ds].kind,
                                StmtKind::Assign(_, Expr::Const(c, _)) if w >= 8 || *c >> (8 * w as u32) == 0)
                    }
                    _ => false,
                };
                if !zero_upper {
                    i += 1;
                    continue;
                }
            }
            // This value of the slot: read up to its next write in the block
            // (or the end of the block, if not needed after it).
            let next = f.blocks[bi].stmts[i + 1..]
                .iter()
                .position(|s| s.defs().contains(&slot))
                .map(|k| i + 1 + k);
            let end = next.unwrap_or(f.blocks[bi].stmts.len());
            let ok_slot = o < 0
                && !f.escaped.contains(&o)
                && !all.iter().any(|&x| overlap(slot, x))
                && (next.is_some() || !out.contains(&slot));
            let value_reads: Vec<usize> = reads
                .get(&slot)
                .into_iter()
                .flatten()
                .filter(|&&(b, s)| b == bi && s > i && s <= end)
                .map(|&(_, s)| s)
                .collect();
            if !ok_slot || value_reads.is_empty() {
                i += 1;
                continue;
            }
            // (Read by the next write itself: `slot = slot + 1` is a use.)
            if next.is_some_and(|n| value_reads.contains(&n)) {
                i += 1;
                continue;
            }
            let last = value_reads.iter().copied().max().unwrap_or(i);
            // The register isn't given another value before the last read
            // (a call may change it: that's what the save was for), except
            // by the loads themselves.
            let stmts = &f.blocks[bi].stmts;
            let load = |s: &Stmt| match &s.kind {
                StmtKind::Assign(x, Expr::Loc(y)) => *x == reg && *y == slot && !part,
                StmtKind::Assign(x, Expr::Zext(y, zw, _)) => {
                    *x == reg && part && *zw == w && **y == Expr::Loc(slot)
                }
                _ => false,
            };
            let kept = stmts[i + 1..last].iter().all(|s| {
                load(s)
                    || match &s.kind {
                        StmtKind::Call { ret, ret2, .. } => *ret != Some(reg) && *ret2 != Some(reg),
                        StmtKind::Asm { writes, .. } => !writes.contains(&reg),
                        _ => !s.defs().contains(&reg),
                    }
            });
            // Loaded back at least once (otherwise it's a variable kept on
            // the stack, not a register saved).
            let loaded = stmts[i + 1..=last].iter().any(load);
            if !kept || !loaded {
                i += 1;
                continue;
            }
            for j in i..=last {
                let s = &mut f.blocks[bi].stmts[j];
                if j == i || load(s) {
                    // The save, and the loads: nothing left of them.
                    if j == last || j == i || load(s) {
                        let addrs = std::mem::take(&mut s.addrs);
                        *s = Stmt {
                            kind: StmtKind::Nop,
                            addrs,
                        };
                        continue;
                    }
                }
                s.map_exprs(&mut |e| e.subst(slot, &value));
                if j < last
                    && let StmtKind::Call { clobbers, .. } = &mut s.kind
                {
                    clobbers.retain(|c| *c != reg);
                }
            }
            changed = true;
            i = last + 1;
        }
    }
    changed
}
