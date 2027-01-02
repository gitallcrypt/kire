//! The function's parameters: by the convention, by its prototype, and what
//! its code says of their widths and types.

use super::*;

/// 32-bit x86 functions that take arguments in registers: `this` in ecx
/// (MSVC's thiscall), ecx and edx (fastcall), or eax, edx and ecx (GCC's
/// regparm, which GCC also gives functions only called from their own
/// file). The registers it reads before it writes them, where writing part
/// of one (`mov cl, 5`, which keeps the rest) counts as writing it: a
/// compiler only does that to a register whose other bits it doesn't need.
/// What a store to a slot read nowhere reads (`push ecx` to make room) and
/// what a return gives back don't count either.
pub fn x86_reg_params(f: &Func) -> Vec<u8> {
    use crate::decompile::x86::{RAX, RCX, RDX};
    // A prototype that says how they are passed (from a PDB, or a header)
    // is right; DWARF's doesn't say (see `in_registers`).
    if f.conv != Conv::Cdecl32
        || f.proto
            .as_ref()
            .is_some_and(|p| p.source != "dwarf" || p.reg_args > 0 || p.variadic)
    {
        return Vec::new();
    }
    let cands = [RAX, RCX, RDX];
    let (live_in, _) = liveness(f);
    if !live_in
        .first()
        .is_some_and(|e| cands.iter().any(|r| e.contains(&Loc::Reg(*r))))
    {
        return Vec::new();
    }
    // (What the function returns may not be decided yet: what it leaves
    // in eax counts, so that what it computes for that is kept.)
    let mut g = f.clone();
    if g.returns.is_none() {
        g.returns = Some((Loc::Reg(f.ret_regs.0), 4));
    }
    // The same for part of a stack slot (MSVC's `push ecx` to make room
    // for a local `bool`, then `mov [ebp-4], bl` and `push [ebp-4]`): a
    // write of its low bytes writes it.
    // Slots still in memory, as locations; where the address of one is
    // taken (`&var_8` passed to `sscanf`), what it holds counts as read.
    let mut widths: std::collections::BTreeMap<i64, BTreeSet<u8>> = Default::default();
    for b in &g.blocks {
        for st in &b.stmts {
            if let StmtKind::Store(Expr::StackAddr(o), _, w) = &st.kind {
                widths.entry(*o).or_default().insert(*w);
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, _) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        widths.entry(o).or_default().insert(*w);
                    }
                });
            }
        }
    }
    // Where an address is taken anywhere: one object each, up to the next
    // (a struct filled field by field, `wc.lpfnWndProc = edi`, then `&wc`
    // passed: its fields are read through the address, not only the
    // first).
    let mut objects: BTreeSet<i64> = BTreeSet::new();
    for st in g.blocks.iter().flat_map(|b| &b.stmts) {
        let mut seen: HashMap<i64, usize> = HashMap::default();
        let mut dir: HashMap<i64, usize> = HashMap::default();
        if let StmtKind::Store(Expr::StackAddr(o), ..) = &st.kind {
            *dir.entry(*o).or_default() += 1;
        }
        for e in st.exprs() {
            e.walk(&mut |x| match x {
                Expr::StackAddr(o) => *seen.entry(*o).or_default() += 1,
                Expr::Load(a, ..) => {
                    if let Expr::StackAddr(o) = **a {
                        *dir.entry(o).or_default() += 1;
                    }
                }
                _ => {}
            });
        }
        for (o, n) in seen {
            if dir.get(&o).copied().unwrap_or(0) < n {
                objects.insert(o);
            }
        }
    }
    let whole = !crate::switches::on("KIRE_TAKEN_FIRST_SLOT_ONLY");
    let read_of = |taken: &[i64]| -> Stmt {
        let reads: Vec<Loc> = taken
            .iter()
            .flat_map(|o| {
                let end = if whole && *o < 0 {
                    objects.range(o + 1..).next().copied().unwrap_or(0).min(0)
                } else {
                    o + 1
                };
                widths
                    .range(*o..end.max(o + 1))
                    .flat_map(|(at, ws)| ws.iter().map(|w| Loc::Stack(*at, *w)))
                    .collect::<Vec<_>>()
            })
            .collect();
        Stmt {
            kind: StmtKind::Asm {
                text: String::new(),
                reads,
                writes: Vec::new(),
            },
            addrs: Vec::new(),
        }
    };
    for b in &mut g.blocks {
        let old = std::mem::take(&mut b.stmts);
        // An address put in a register (`lea eax, [ebp-4]`): read when
        // something could use it (a call, a store, a load through a
        // pointer, the block's end).
        let mut pending: Vec<i64> = Vec::new();
        for mut st in old {
            let uses_memory = matches!(
                &st.kind,
                StmtKind::Call { .. }
                    | StmtKind::Asm { .. }
                    | StmtKind::Return(_)
                    | StmtKind::Jump(_)
                    | StmtKind::Branch(..)
                    | StmtKind::IndirectJump(..)
            ) || matches!(&st.kind, StmtKind::Store(a, ..) if !matches!(a, Expr::StackAddr(_)))
                || st.exprs().iter().any(|e| {
                    let mut through = false;
                    e.walk(&mut |x| {
                        through |=
                            matches!(x, Expr::Load(a, ..) if !matches!(**a, Expr::StackAddr(_)));
                    });
                    through
                });
            if uses_memory && !pending.is_empty() {
                b.stmts.push(read_of(&pending));
                pending.clear();
            }
            // Addresses taken here.
            let mut taken: Vec<i64> = Vec::new();
            let mut seen: HashMap<i64, usize> = HashMap::default();
            let mut dir: HashMap<i64, usize> = HashMap::default();
            if let StmtKind::Store(Expr::StackAddr(o), ..) = &st.kind {
                *dir.entry(*o).or_default() += 1;
            }
            for e in st.exprs() {
                e.walk(&mut |x| match x {
                    Expr::StackAddr(o) => *seen.entry(*o).or_default() += 1,
                    Expr::Load(a, ..) => {
                        if let Expr::StackAddr(o) = **a {
                            *dir.entry(o).or_default() += 1;
                        }
                    }
                    _ => {}
                });
            }
            for (o, n) in &seen {
                if dir.get(o).copied().unwrap_or(0) < *n {
                    taken.push(*o);
                }
            }
            if !taken.is_empty() {
                if matches!(st.kind, StmtKind::Assign(..)) && !uses_memory {
                    pending.extend(taken);
                } else {
                    b.stmts.push(read_of(&taken));
                }
            }
            if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind {
                st.kind = StmtKind::Assign(Loc::Stack(*o, *w), v.clone());
            }
            st.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Load(a, w, _) if matches!(*a, Expr::StackAddr(_)) => {
                        let Expr::StackAddr(o) = *a else {
                            unreachable!()
                        };
                        Expr::Loc(Loc::Stack(o, w))
                    }
                    x => x,
                })
            });
            b.stmts.push(st);
        }
        if !pending.is_empty() {
            b.stmts.push(read_of(&pending));
        }
    }
    // MSVC's `push ecx` at the start to make room for a local (an out
    // argument's, say): the register's value isn't what is wanted there,
    // unless a call takes the slot as an argument (`push ecx; call f`:
    // `f(this)`).
    let passed: HashSet<i64> = g
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|st| match &st.kind {
            StmtKind::Call { args, .. } => Some(args),
            _ => None,
        })
        .flatten()
        .filter_map(|a| match a {
            Expr::Loc(Loc::Stack(o, _)) => Some(*o),
            _ => None,
        })
        .collect();
    // (But a slot written once, there, and read as it is (`mov [ebp-8],
    // edx` ... `push [ebp-8]`: MSVC's __fastcall keeping its arguments in
    // the frame) holds the argument.)
    // (Not one whose address is taken: `push ecx` to make room for an out
    // argument, `f(&x)`, then `x` read.)
    let mut stores: HashMap<i64, usize> = HashMap::default();
    let mut direct: HashSet<i64> = HashSet::default();
    let mut taken: HashSet<i64> = HashSet::default();
    for st in g.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Assign(Loc::Stack(o, _), _) = &st.kind {
            *stores.entry(*o).or_default() += 1;
        }
        for u in st.uses() {
            if let Loc::Stack(o, _) = u {
                direct.insert(o);
            }
        }
        for e in st.exprs() {
            e.walk(&mut |x| {
                if let Expr::StackAddr(o) = x {
                    taken.insert(*o);
                }
            });
        }
    }
    let kept = |o: i64| {
        !crate::switches::on("KIRE_FRAME_ARGS_OFF")
            && stores.get(&o).copied() == Some(1)
            && direct.contains(&o)
            && !taken.iter().any(|t| (*t - o).abs() < 4)
    };
    if let Some(b) = g.blocks.first_mut() {
        let mut read: HashSet<u8> = HashSet::default();
        // (Nor one written before: what it holds then is the function's,
        // `lea eax, [ecx+1]; mov [ebp-0x18], eax`, not the entry value.)
        let mut written: HashSet<u8> = HashSet::default();
        let fresh = !crate::switches::on("KIRE_ROOM_PUSH_ANY_REG");
        for st in &mut b.stmts {
            if let StmtKind::Assign(Loc::Stack(o, 4), Expr::Loc(Loc::Reg(c))) = &st.kind
                && *o < 0
                && cands.contains(c)
                && !read.contains(c)
                && !(fresh && written.contains(c))
                && !passed.contains(o)
                && !kept(*o)
            {
                let c = *c;
                st.kind = StmtKind::Assign(Loc::Stack(*o, 4), Expr::c(0, 4));
                read.insert(c);
                continue;
            }
            for u in st.uses() {
                if let Loc::Reg(r) = u {
                    read.insert(r);
                }
            }
            if let StmtKind::Assign(Loc::Reg(r), _) = &st.kind {
                written.insert(*r);
            }
            if matches!(st.kind, StmtKind::Call { .. }) {
                break;
            }
        }
    }
    // Saved and restored (`push ecx` ... `pop ecx`): kept for the
    // caller, not read. (Read after it is loaded again, it is an argument
    // kept in the frame: clang's `mov [esp+12], ecx`, then `mov ecx,
    // [esp+12]; mov ecx, [ecx]`, Lua's `patchlistaux`. Change 1053,
    // `KIRE_RELOADED_ARG_TAKEN_FOR_SAVED`.)
    let reloaded = !crate::switches::on("KIRE_RELOADED_ARG_TAKEN_FOR_SAVED");
    let restored: HashSet<(i64, u8)> = {
        let loads = |st: &Stmt| match &st.kind {
            StmtKind::Assign(Loc::Reg(c), Expr::Loc(Loc::Stack(o, 4))) if cands.contains(c) => Some((*o, *c)),
            _ => None,
        };
        let used = |b: &Block, k: usize, c: u8| {
            for st in &b.stmts[k + 1..] {
                if st.uses().contains(&Loc::Reg(c)) {
                    return !matches!(st.kind, StmtKind::Call { .. } | StmtKind::Return(_));
                }
                if st.defs().contains(&Loc::Reg(c)) {
                    return false;
                }
            }
            false
        };
        let mut all: HashSet<(i64, u8)> = HashSet::default();
        let mut read: HashSet<(i64, u8)> = HashSet::default();
        for b in &g.blocks {
            for (k, st) in b.stmts.iter().enumerate() {
                if let Some(l) = loads(st) {
                    all.insert(l);
                    if reloaded && used(b, k, l.1) {
                        read.insert(l);
                    }
                }
            }
        }
        all.retain(|l| !read.contains(l));
        all
    };
    for b in &mut g.blocks {
        for st in &mut b.stmts {
            if let StmtKind::Assign(Loc::Stack(o, 4), Expr::Loc(Loc::Reg(c))) = &st.kind
                && restored.contains(&(*o, *c))
            {
                st.kind = StmtKind::Assign(Loc::Stack(*o, 4), Expr::c(0, 4));
            }
        }
    }
    let mut wide: HashMap<i64, u8> = HashMap::default();
    for b in &g.blocks {
        for st in &b.stmts {
            for l in st.uses() {
                if let Loc::Stack(o, w) = l {
                    let e = wide.entry(o).or_default();
                    *e = (*e).max(w);
                }
            }
        }
    }
    for b in &mut g.blocks {
        for st in &mut b.stmts {
            if let StmtKind::Assign(Loc::Reg(n), e) = &mut st.kind
                && cands.contains(n)
                && let Some(v) = merged_part(e, *n)
            {
                *e = v;
            }
            if let StmtKind::Assign(Loc::Stack(o, w), e) = &st.kind
                && let Some(&ww) = wide.get(o).filter(|ww| **ww > *w)
            {
                st.kind = StmtKind::Assign(Loc::Stack(*o, ww), Expr::zext(e.clone(), *w, ww));
            }
        }
    }
    let mut rounds = 0;
    while dead_code(&mut g) && rounds < 20 {
        rounds += 1;
    }
    // Read by the code itself, not only given back as it came (by a void
    // function on some path).
    g.returns = None;
    g.returns2 = None;
    let (live_in, _) = liveness(&g);
    let Some(entry) = live_in.first() else {
        return Vec::new();
    };
    let live = |r: u8| entry.contains(&Loc::Reg(r));
    let order: &[u8] = if live(RAX) {
        &[RAX, RDX, RCX]
    } else if live(RCX) {
        &[RCX, RDX]
    } else {
        return Vec::new();
    };
    let n = order.iter().rposition(|r| live(*r)).map_or(0, |k| k + 1);
    let regs = order[..n].to_vec();
    // With a prototype: only where its parameters fit them, and the stack
    // slots read are the rest's.
    if let Some(p) = &f.proto {
        let Some(q) = in_registers(p, &regs) else {
            return Vec::new();
        };
        let slots: HashSet<i64> = q
            .locations(Conv::Cdecl32, &[], &[])
            .into_iter()
            .flatten()
            // (A 64-bit one's halves, read one at a time: Lua's `intarith`,
            // `lua_Integer v1`. Change 1053, `KIRE_REG_PARAMS_BESIDE_PAIR`.)
            .flat_map(|l| match l {
                Loc::Stack(o, w @ 5..) if !crate::switches::on("KIRE_REG_PARAMS_BESIDE_PAIR") => {
                    (0..i64::from(w).div_euclid(4)).map(|k| o + 4 * k).collect()
                }
                Loc::Stack(o, _) => vec![o],
                _ => Vec::new(),
            })
            .collect();
        let past = entry.iter().any(|l| match l {
            Loc::Stack(o, _) => *o >= 4 && !slots.contains(o),
            _ => false,
        });
        if past {
            return Vec::new();
        }
    }
    regs
}

/// A 32-bit x86 prototype from DWARF (which doesn't say how arguments are
/// passed) for a function that takes its first ones in `regs`
/// (`x86_reg_params`): the leading parameters there, the rest on the
/// stack. `None` when they aren't ones that can be (a struct, a float).
pub fn in_registers(p: &crate::decompile::proto::Proto, regs: &[u8]) -> Option<crate::decompile::proto::Proto> {
    if regs.is_empty() || p.reg_args > 0 || p.variadic || p.params.len() < regs.len() {
        return None;
    }
    let fits = p.params[..regs.len()]
        .iter()
        .all(|x| x.ty.kind != crate::decompile::proto::TKind::Aggregate && !x.ty.is_float() && x.ty.size <= 4);
    if !fits {
        return None;
    }
    let mut q = p.clone();
    q.reg_args = regs.len() as u8;
    q.regparm = regs[0] == crate::decompile::x86::RAX;
    Some(q)
}

/// A write of part of register `r` (`(r & ~0xff) | x`): the part written
/// (`x`), or `None` for any other value.
pub(super) fn merged_part(e: &Expr, r: u8) -> Option<Expr> {
    // (Written with 0: `xor cl, cl`.)
    if let Expr::Bin(BinOp::And, p, q, w) = e
        && let (Expr::Loc(Loc::Reg(y)), Expr::Const(c, _))
        | (Expr::Const(c, _), Expr::Loc(Loc::Reg(y))) = (&**p, &**q)
        && *y == r
    {
        let m = if *w >= 8 {
            u64::MAX
        } else {
            (1u64 << (*w as u32 * 8)) - 1
        };
        let c = c & m;
        if c == m & !0xff || c == m & !0xffff || c == m & !0xff00 {
            return Some(Expr::c(0, *w));
        }
    }
    let Expr::Bin(BinOp::Or, a, b, _) = e else {
        return None;
    };
    let keeps = |x: &Expr| match x {
        Expr::Bin(BinOp::And, p, q, _) => match (&**p, &**q) {
            (Expr::Loc(Loc::Reg(y)), Expr::Const(..))
            | (Expr::Const(..), Expr::Loc(Loc::Reg(y))) => *y == r,
            _ => false,
        },
        _ => false,
    };
    if keeps(a) {
        Some((**b).clone())
    } else if keeps(b) {
        Some((**a).clone())
    } else {
        None
    }
}

/// Parameters: argument registers (and stack slots above the return
/// address) read before they are written. Their entry values become
/// `Param`s.
pub fn params(f: &mut Func) {
    dead_kept_bits(f);
    if let Some(p) = f.proto.clone() {
        // DWARF's prototype, for a function that takes arguments in
        // registers (GCC's regparm).
        let regs = x86_reg_params(f);
        if let Some(q) = in_registers(&p, &regs) {
            f.notes.push(format!(
                "its first {} ({})",
                if regs.len() == 1 {
                    "argument in a register".to_string()
                } else {
                    format!("{} arguments in registers", regs.len())
                },
                regs.iter()
                    .map(|r| crate::decompile::x86::reg_name(*r, 32, 4))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            f.proto = Some(q.clone());
            proto_params(f, &q);
            return;
        }
        proto_params(f, &p);
        return;
    }
    // 32-bit x86: arguments in registers (thiscall, fastcall, regparm).
    if f.conv == Conv::Cdecl32 {
        f.arg_regs = x86_reg_params(f);
    }
    let movehl = f.blocks.iter().flat_map(|b| &b.stmts).any(
        |s| matches!(&s.kind, StmtKind::Assign(_, Expr::Call(c, _)) if matches!(&**c, Callee::Named(n) if n == "_mm_movehl_ps"))
            || low_lane_loaded(&s.kind),
    );
    let (live_in, _) = if movehl {
        let mut g = f.clone();
        movehl_writes_whole(&mut g);
        liveness(&g)
    } else {
        liveness(f)
    };
    let Some(entry) = live_in.first() else { return };
    let mut regs = 0;
    for (k, r) in f.arg_regs.iter().enumerate() {
        if entry.contains(&Loc::Reg(*r)) {
            regs = k + 1;
        }
    }
    if stack_args_take_all_regs(f, entry) {
        regs = regs.max(f.arg_regs.len());
    }
    // No more than the function table says it takes (Go).
    if let Some(m) = f.max_args {
        regs = regs.min(m);
    }
    if let Some(m) = f.min_args {
        regs = regs.max(m.min(f.arg_regs.len()));
    }
    // Arguments after the parameters, saved for a `va_list`: not
    // parameters (the saving is what `va_start` does).
    if let Some(k) = variadic_fixed(f, entry) {
        regs = k;
        f.variadic = true;
        let rest: Vec<Loc> = f.arg_regs[k..].iter().map(|r| Loc::Reg(*r)).collect();
        let mut written: HashSet<Loc> = HashSet::default();
        let w = va_slot(f);
        for s in &mut f.blocks[0].stmts {
            if let Some((_, l)) = spill(s, w)
                && rest.contains(&l)
                && !written.contains(&l)
            {
                s.kind = StmtKind::Nop;
                continue;
            }
            written.extend(s.defs());
        }
        return params_with(f, regs, &HashSet::default());
    }
    params_with(f, regs, entry)
}

/// SSE2's widening of numbers with their sign, `punpckhwd xmm4, xmm3; psrad
/// xmm4, 16`: what xmm4 held goes to the low halves, which the shift drops,
/// and clang leaves there whatever it was. Nothing is read of it: `xmm3`
/// twice, as gcc writes it. (It had been a value from outside the loop, and
/// a `double` parameter of the function: clang's Opus' `silk_interpolate`
/// took five.) Change 1008, `KIRE_UNSET_HALVES_READ`.
pub fn unset_halves(f: &mut Func) {
    if crate::switches::on("KIRE_UNSET_HALVES_READ") {
        return;
    }
    fn call(e: &Expr) -> Option<(&str, &[Expr])> {
        match e {
            Expr::Call(c, a) => match &**c {
                Callee::Named(n) => Some((n.as_str(), &a[..])),
                _ => None,
            },
            _ => None,
        }
    }
    for b in &mut f.blocks {
        for i in 0..b.stmts.len() {
            let StmtKind::Assign(d @ Loc::Reg(_), e) = &b.stmts[i].kind else { continue };
            let Some((n, [x, y])) = call(e) else { continue };
            let bits: u64 = match n {
                "_mm_unpacklo_epi8" | "_mm_unpackhi_epi8" => 8,
                "_mm_unpacklo_epi16" | "_mm_unpackhi_epi16" => 16,
                _ => continue,
            };
            let me = Expr::Loc(*d);
            if *x != me || y.count_loc(*d) > 0 {
                continue;
            }
            // Its next use: a shift by those bits at least, in place (or,
            // from bytes to 32 bits, its own words twice first).
            let mut wide = 2 * bits;
            let mut dropped = false;
            for s in &b.stmts[i + 1..] {
                let uses = s.uses().contains(d);
                if !uses && !s.defs().contains(d) {
                    continue;
                }
                let StmtKind::Assign(to, e) = &s.kind else { break };
                if to != d {
                    break;
                }
                match call(e) {
                    Some(("_mm_unpacklo_epi16" | "_mm_unpackhi_epi16", [p, q])) if wide == 16 && *p == me && *q == me => {
                        wide = 32;
                    }
                    Some((n, [p, Expr::Const(k, _)])) if *p == me => {
                        let lanes = match n {
                            "_mm_srai_epi16" | "_mm_srli_epi16" => 16,
                            "_mm_srai_epi32" | "_mm_srli_epi32" => 32,
                            _ => 0,
                        };
                        // (Words twice, `ab ab`: the upper of the four bytes.)
                        dropped = lanes == wide && *k >= if wide == 2 * bits { bits } else { 24 };
                        break;
                    }
                    _ => break,
                }
            }
            if !dropped {
                continue;
            }
            let with = if matches!(y, Expr::Loc(_)) { y.clone() } else { Expr::Const(0, 16) };
            if let StmtKind::Assign(_, Expr::Call(_, a)) = &mut b.stmts[i].kind {
                a[0] = with;
            }
        }
    }
}

/// The width of a float parameter in a vector register: 4 (a `float`)
/// when the code reads what came in only as one, else 8. (By what came
/// in, where it is and copied: change 1008,
/// `KIRE_FLOAT_WIDTH_BY_REGISTER`.)
pub(super) fn float_width(f: &Func, r: u8) -> u8 {
    if crate::switches::on("KIRE_FLOAT_WIDTH_BY_REGISTER") {
        return float_width_by_register(f, r);
    }
    // The registers that hold what came in (copied whole, `movaps xmm1,
    // xmm0`), at each block's start: on every path to it.
    let n = f.blocks.len();
    let step = |held: &mut BTreeSet<u8>, s: &Stmt| {
        let copy = match &s.kind {
            StmtKind::Assign(Loc::Reg(d), Expr::Loc(Loc::Reg(q))) if held.contains(q) => Some(*d),
            _ => None,
        };
        for d in s.defs() {
            if let Loc::Reg(d) = d {
                held.remove(&d);
            }
        }
        held.extend(copy);
    };
    let mut at: Vec<Option<BTreeSet<u8>>> = vec![None; n];
    if n > 0 {
        at[0] = Some(BTreeSet::from([r]));
    }
    let mut todo = vec![0usize];
    while let Some(b) = todo.pop() {
        let Some(mut held) = at.get(b).cloned().flatten() else { continue };
        for s in &f.blocks[b].stmts {
            step(&mut held, s);
        }
        for &t in f.blocks[b].succs.iter().filter(|&&t| t < n) {
            let new = match &at[t] {
                None => held.clone(),
                Some(x) => x.intersection(&held).copied().collect(),
            };
            if at[t].as_ref() != Some(&new) {
                at[t] = Some(new);
                todo.push(t);
            }
        }
    }
    let mut widths: BTreeSet<u8> = BTreeSet::new();
    for (b, held) in f.blocks.iter().zip(at) {
        let Some(mut held) = held else { continue };
        for s in &b.stmts {
            if held.is_empty() {
                break;
            }
            let is = |e: &Expr| matches!(e, Expr::Loc(Loc::Reg(q)) if held.contains(q));
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Bits(y, w, true) if is(y) => {
                        widths.insert(*w);
                    }
                    Expr::Bin(op, a, c, w)
                        if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) && (is(a) || is(c)) =>
                    {
                        widths.insert(*w);
                    }
                    Expr::FloatToFloat(y, w, _) | Expr::FloatToInt(y, w, _) if is(y) => {
                        widths.insert(*w);
                    }
                    Expr::Call(c, a) if let Callee::Named(n) = &**c && a.iter().any(is) => {
                        // (Its lanes read: all 16 bytes, a `long double` on
                        // AArch64 (`fmov x3, v0.d[1]`). Change 625,
                        // `KIRE_FMOV_LANE_AS_ASM`.)
                        if n.starts_with("vgetq_lane_") || n.starts_with("vsetq_lane_") {
                            widths.insert(16);
                        }
                        // (Its first four bytes in every lane, or put beside
                        // another's: a `float`.)
                        if matches!(n.as_str(), "_mm_unpacklo_ps" | "_mm_broadcast_ss" | "_mm256_broadcast_ss")
                            || n == "_mm_shuffle_ps" && matches!(a.last(), Some(Expr::Const(0, _)))
                        {
                            widths.insert(4);
                        }
                    }
                    _ => {}
                });
            }
            // (Stored whole: `str q0, [sp, #16]`, a `long double` kept.
            // AArch64 only, change 625.)
            if r >= crate::decompile::arm64::V0
                && f.ret_regs.1 == Some(crate::decompile::arm64::V0)
                && !crate::switches::on("KIRE_FMOV_LANE_AS_ASM")
                && matches!(&s.kind, StmtKind::Store(_, v, 16) | StmtKind::Assign(Loc::Stack(_, 16), v) if is(v))
            {
                widths.insert(16);
            }
            step(&mut held, s);
        }
    }
    // (AArch64's `long double`: change 1108.)
    if widths.contains(&crate::decompile::simplify::X87_W) {
        crate::decompile::simplify::X87_W
    } else if widths.contains(&16) {
        16
    } else if widths.len() == 1 && widths.contains(&4) {
        4
    } else {
        8
    }
}

/// As before change 1008: by every read of the register up to its next
/// value in each block, whatever it holds there by then.
pub(super) fn float_width_by_register(f: &Func, r: u8) -> u8 {
    let reg = Expr::Loc(Loc::Reg(r));
    let mut widths: BTreeSet<u8> = BTreeSet::new();
    let mut other = false;
    for b in &f.blocks {
        for s in &b.stmts {
            // Written: what it is after says nothing more. (What the
            // statement writing it reads still counts, `v0 =
            // fabsf(v0:4)`, unless `KIRE_FLOAT_WIDTH_WRITER_OFF`: change
            // 491; such a function had been taken for a `double` one.)
            let writes = matches!(&s.kind, StmtKind::Assign(Loc::Reg(d), _) if *d == r);
            if writes && crate::switches::on("KIRE_FLOAT_WIDTH_WRITER_OFF") {
                break;
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Bits(y, w, true) if **y == reg => {
                        widths.insert(*w);
                    }
                    Expr::Bin(op, a, c, w)
                        if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
                            && (**a == reg || **c == reg) =>
                    {
                        widths.insert(*w);
                    }
                    Expr::FloatToFloat(y, w, _) | Expr::FloatToInt(y, w, _) if **y == reg => {
                        widths.insert(*w);
                    }
                    // (Its lanes read: all 16 bytes, a `long double` on
                    // AArch64 (`fmov x3, v0.d[1]`). Change 625,
                    // `KIRE_FMOV_LANE_AS_ASM`.)
                    Expr::Call(c, a)
                        if matches!(&**c, Callee::Named(n) if n.starts_with("vgetq_lane_") || n.starts_with("vsetq_lane_"))
                            && a.contains(&reg) =>
                    {
                        widths.insert(16);
                    }
                    _ => {}
                });
            }
            // (Stored whole: `str q0, [sp, #16]`, a `long double` kept.
            // AArch64 only, change 625.)
            if r >= crate::decompile::arm64::V0
                && f.ret_regs.1 == Some(crate::decompile::arm64::V0)
                && !crate::switches::on("KIRE_FMOV_LANE_AS_ASM")
                && matches!(&s.kind, StmtKind::Store(_, v, 16) | StmtKind::Assign(Loc::Stack(_, 16), v) if *v == reg)
            {
                widths.insert(16);
            }
            if s.uses().contains(&Loc::Reg(r)) && widths.is_empty() {
                other = true;
            }
            if writes {
                break;
            }
        }
    }
    // (AArch64's `long double`: change 1108.)
    if widths.contains(&crate::decompile::simplify::X87_W) {
        crate::decompile::simplify::X87_W
    } else if widths.contains(&16) {
        16
    } else if !other && widths.len() == 1 && widths.contains(&4) {
        4
    } else {
        8
    }
}

/// Does al, read on entry, say how many vector registers a variadic
/// function was given? Not when all that reads it is a `push rax` making
/// room on the stack (`luaL_checkversion_(L, double ver, size_t sz)`,
/// stripped, lost its `double`).
/// AArch64: the vector registers a variadic function's entry saves for
/// `va_arg` (q0-q7 to `__vr_top`, with no count like SysV's al) and uses
/// for nothing else: not parameters. Lua's luaO_pushfstring: its eight
/// had been taken for `double` parameters, which every caller up the call
/// graph passed on.
pub(super) fn variadic_saves_vectors(f: &Func, entry: &HashSet<Loc>) -> HashSet<u8> {
    let mut saved = HashSet::default();
    if f.conv != Conv::Aapcs64
        || crate::switches::on("KIRE_AARCH64_VA_VECTORS_OFF")
        || variadic_fixed(f, entry).is_none()
    {
        return saved;
    }
    let (_, float_regs) = crate::decompile::arg_reg_lists(f.conv);
    let mut cand: Vec<u8> = float_regs
        .iter()
        .copied()
        .filter(|r| entry.contains(&Loc::Reg(*r)))
        .collect();
    // Each read of what came in (before the register is written: GCC
    // loads q0 and q1 again to copy the va_list) is a save to the stack,
    // whole (`str q0, [sp, #..]`) or its low part.
    let mut written: HashSet<u8> = HashSet::default();
    for &bi in &f.rpo() {
        for s in &f.blocks[bi].stmts {
            let uses = s.uses();
            cand.retain(|&r| {
                let l = Loc::Reg(r);
                if written.contains(&r) || !uses.contains(&l) {
                    return true;
                }
                let is_l = |e: &Expr| match e {
                    Expr::Loc(x) => *x == l,
                    Expr::Bits(x, ..) => matches!(**x, Expr::Loc(y) if y == l),
                    _ => false,
                };
                matches!(&s.kind,
                    StmtKind::Store(Expr::StackAddr(_), x, _)
                    | StmtKind::Assign(Loc::Stack(..), x) if is_l(x))
            });
            for d in s.defs() {
                if let Loc::Reg(r) = d {
                    written.insert(r);
                }
            }
        }
    }
    saved.extend(cand);
    saved
}

pub(super) fn al_counts_vectors(f: &Func, entry: &HashSet<Loc>) -> bool {
    let al = Loc::Reg(f.ret_regs.0);
    if !entry.contains(&al) {
        return false;
    }
    // (GCC's `push rax; pop rax` at the entry, a probe of the stack: the
    // pop puts back what came in, so the `test al, al` after it still
    // reads the caller's al. ash_msg_and_raise_error in BusyBox: its eight
    // vector registers had been taken for `double` parameters, and every
    // caller up the call graph passed eight more on.)
    let popped_back = !crate::switches::on("KIRE_PUSH_POP_AL_OFF");
    let pushed_only = f.blocks.first().is_some_and(|b| {
        let mut slot: Option<i64> = None;
        for s in &b.stmts {
            let back = match &s.kind {
                StmtKind::Assign(r, Expr::Loc(Loc::Stack(o, 8))) if *r == al => Some(*o),
                StmtKind::Assign(r, Expr::Load(a, 8, _)) if *r == al => match **a {
                    Expr::StackAddr(o) => Some(o),
                    _ => None,
                },
                _ => None,
            };
            if popped_back && back.is_some() && back == slot {
                // Back as it came in: reads after it are the caller's al.
                slot = None;
                continue;
            }
            if s.defs().contains(&al) {
                break;
            }
            if !s.uses().contains(&al) {
                continue;
            }
            match &s.kind {
                StmtKind::Store(Expr::StackAddr(o), Expr::Loc(l), _) if *l == al => slot = Some(*o),
                StmtKind::Assign(Loc::Stack(o, _), Expr::Loc(l)) if *l == al => slot = Some(*o),
                _ => return false,
            }
        }
        true
    });
    !pushed_only
}

/// 32-bit ARM, hard float (change 625, `KIRE_ARM_SINGLE_FLOATS_OFF`: a
/// function taking or returning only `float`s had been `void f(void)`):
/// whether the singles s0-s15 are argument registers here.
pub fn arm_singles(conv: Conv) -> bool {
    conv == Conv::Aapcs32 && !crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF")
}

/// 32-bit ARM, hard float: the registers of `n` floating-point
/// arguments, those at the positions in `singles` `float`s, the others
/// `double`s, as AAPCS gives them out (a `float` the next free single, a
/// later one filling a gap a `double` left; a `double` the next free
/// pair): `float, float` in s0, s1; `float, double, float` in s0, d1, s1.
pub fn arm_vfp_regs(n: usize, singles: &[u8]) -> Vec<Loc> {
    let mut used = [false; 16];
    let mut out = Vec::new();
    for k in 0..n {
        if singles.contains(&(k as u8)) {
            let Some(i) = used.iter().position(|u| !u) else { break };
            used[i] = true;
            out.push(Loc::Reg(crate::decompile::arm32::S0 + i as u8));
        } else {
            let Some(j) = (0..8).find(|&j| !used[2 * j] && !used[2 * j + 1]) else { break };
            used[2 * j] = true;
            used[2 * j + 1] = true;
            out.push(Loc::Reg(crate::decompile::arm32::D0 + j as u8));
        }
    }
    out
}

/// 32-bit ARM, hard float: the floating-point parameters the code reads
/// on entry (`entry`), in the order of the singles they hold, a single
/// covered by a double read too left out: (register, width).
pub(super) fn arm_vfp_params(f: &Func, entry: &HashSet<Loc>) -> Vec<(Loc, u8)> {
    let (s0, d0) = (crate::decompile::arm32::S0, crate::decompile::arm32::D0);
    let mut v: Vec<(u8, Loc, u8)> = Vec::new();
    for j in 0..8u8 {
        if entry.contains(&Loc::Reg(d0 + j)) {
            v.push((2 * j, Loc::Reg(d0 + j), 8));
        }
    }
    // (A single read as a float somewhere, `vadd.f32 s0, s0, s0`: not one
    // only moved or stored, a register a copy loop saves.)
    let read_as_float = |r: u8| {
        let reg = Expr::Loc(Loc::Reg(r));
        f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
            st.exprs().iter().any(|e| {
                let mut hit = false;
                e.walk(&mut |x| {
                    if let Expr::Bits(y, 4, _) = x
                        && **y == reg
                    {
                        hit = true;
                    }
                });
                hit
            })
        })
    };
    // (And some single read as a float in the function: not a copy loop
    // through the vector registers, ARM glibc's NEON `memcpy`.)
    let any_float = f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
        st.exprs().iter().any(|e| {
            let mut hit = false;
            e.walk(&mut |x| {
                if let Expr::Bits(y, 4, true) = x
                    && matches!(**y, Expr::Loc(Loc::Reg(r)) if (s0..s0 + 32).contains(&r))
                {
                    hit = true;
                }
            });
            hit
        })
    });
    for i in 0..16u8 {
        if any_float
            && entry.contains(&Loc::Reg(s0 + i))
            && !entry.contains(&Loc::Reg(d0 + i / 2))
            && read_as_float(s0 + i)
        {
            v.push((i, Loc::Reg(s0 + i), 4));
        }
    }
    v.sort_by_key(|x| x.0);
    // (As AAPCS would give out that many of those kinds: else a double's
    // single read, or a gap, isn't what it seems, and the doubles alone
    // are taken, as before.)
    // (The longest start that does: a register read later only because
    // a conditional write keeps it otherwise, `vmovcs.f32 s15, s0`, is
    // none.)
    let singles: Vec<u8> = v.iter().enumerate().filter(|(_, x)| x.2 == 4).map(|(k, _)| k as u8).collect();
    let want = arm_vfp_regs(v.len(), &singles);
    let n = want.iter().zip(&v).take_while(|(a, b)| **a == b.1).count();
    v.into_iter()
        .take(n)
        .map(|x| (x.1, if x.2 == 8 { float_width(f, match x.1 { Loc::Reg(r) => r, _ => 0 }) } else { 4 }))
        .collect()
}

/// The single-precision result register beside the double one: MIPS's
/// single $f0 (change 625, `KIRE_MIPS_SINGLE_RESULT_OFF`), 32-bit ARM's
/// s0 (`KIRE_ARM_SINGLE_FLOATS_OFF`).
pub(super) fn single_result(f: &Func) -> Option<Loc> {
    let fret = f.ret_regs.1?;
    match f.conv {
        Conv::O32 if !crate::switches::on("KIRE_MIPS_SINGLE_RESULT_OFF") => Some(Loc::Reg(fret + 32)),
        Conv::Aapcs32 if arm_singles(f.conv) => Some(Loc::Reg(crate::decompile::arm32::S0)),
        _ => None,
    }
}

/// `params` with `regs` integer argument registers, and `entry` the
/// locations read before they are written (for the rest).
pub(super) fn params_with(f: &mut Func, regs: usize, entry: &HashSet<Loc>) {
    let mut params: Vec<(Loc, u8)> = f.arg_regs[..regs]
        .iter()
        .map(|r| (Loc::Reg(*r), f.full))
        .collect();
    // Floating point parameters: vector argument registers read before
    // they are written. Win64 numbers parameters across both kinds; the
    // others count them separately (and they are listed after the
    // integer ones, their order among them not being known).
    let (_, float_regs) = crate::decompile::arg_reg_lists(f.conv);
    let live_f = |k: usize| {
        float_regs
            .get(k)
            .is_some_and(|r| entry.contains(&Loc::Reg(*r)))
    };
    if f.conv == Conv::O32 {
        // o32: $f12 is the first parameter when it is floating point (in
        // a0/a1's place), $f14 the second when the first is too (in
        // a2/a3's); the integer ones after them take the registers left.
        let d = crate::decompile::mips::D0;
        let single = |k: u8| Loc::Reg(crate::decompile::mips::F0 + 12 + 2 * k);
        let fl = |k: u8| -> Option<(Loc, u8)> {
            if entry.contains(&Loc::Reg(d + 6 + k)) {
                Some((Loc::Reg(d + 6 + k), 8))
            } else if entry.contains(&single(k)) {
                Some((single(k), 4))
            } else {
                None
            }
        };
        if let Some(first) = fl(0) {
            let mut p = vec![first];
            match fl(1) {
                Some(second) => p.push(second),
                None => {
                    for k in 2..regs.min(4) {
                        p.push((Loc::Reg(f.arg_regs[k]), f.full));
                    }
                }
            }
            params = p;
        }
    } else if f.conv == Conv::Win64 {
        let last = (0..4).rev().find(|&k| live_f(k) || (k < regs));
        if let Some(last) = last {
            params = (0..=last)
                .map(|k| {
                    if live_f(k) && !entry.contains(&Loc::Reg(f.arg_regs[k])) {
                        (Loc::Reg(float_regs[k]), float_width(f, float_regs[k]))
                    } else {
                        (Loc::Reg(f.arg_regs[k]), f.full)
                    }
                })
                .collect();
        }
    } else if arm_singles(f.conv)
        && arm_vfp_params(f, entry).iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= crate::decompile::arm32::S0))
    {
        params.extend(arm_vfp_params(f, entry));
    } else if let Some(n) = (0..float_regs.len()).rev().find(|&k| live_f(k)) {
        // A variadic function's prologue saves them all (al says how many
        // are used): not parameters.
        let variadic = f.conv == Conv::SysV && al_counts_vectors(f, entry);
        let saved = variadic_saves_vectors(f, entry);
        let n = (0..=n).rev().find(|&k| !saved.contains(&float_regs[k]));
        if !variadic && let Some(n) = n {
            let ws: Vec<(Loc, u8)> = float_regs[..=n]
                .iter()
                .map(|r| (Loc::Reg(*r), float_width(f, *r)))
                .collect();
            params.extend(ws);
        }
    }
    let pair_init = pair_up_params(f, &mut params);
    // Stack parameters.
    let first_stack = match f.conv {
        Conv::Win64 => 0x28,
        Conv::Cdecl32 => 4,
        Conv::SysV | Conv::GoAmd64 => 8,
        Conv::Aapcs64 | Conv::GoArm64 | Conv::Aapcs32 | Conv::RiscV32 | Conv::RiscV64 => 0,
        Conv::O32 => 16,
    };
    let mut stack_params: Vec<(i64, u8)> = entry
        .iter()
        .filter_map(|l| match l {
            Loc::Stack(o, w) if *o >= first_stack => Some((*o, *w)),
            _ => None,
        })
        .collect();
    // ... and those whose address is taken, read from memory (MSVC passes
    // `&param` to a call that writes it: `GetCPUDescriptorHandleForHeapStart
    // (heap, &heap)`): parameters too, their value stored there on entry.
    let mut in_memory: HashSet<i64> = HashSet::default();
    if matches!(f.conv, Conv::Cdecl32 | Conv::Win64 | Conv::SysV) {
        let mut loads: BTreeMap<i64, u8> = BTreeMap::new();
        for b in &f.blocks {
            for s in &b.stmts {
                for e in s.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Load(a, w, _) = x
                            && let Expr::StackAddr(o) = **a
                            && o >= first_stack
                            && f.escaped.contains(&o)
                        {
                            let e = loads.entry(o).or_insert(*w);
                            *e = (*e).max(*w);
                        }
                    });
                }
            }
        }
        for (o, w) in loads {
            if !stack_params
                .iter()
                .any(|&(p, pw)| p < o + w as i64 && o < p + pw as i64)
            {
                stack_params.push((o, w));
                in_memory.insert(o);
            }
        }
    }
    stack_params.sort();
    if f.conv == Conv::Win64 && !stack_params.is_empty() {
        while params.len() < 4 {
            params.push((Loc::Reg(f.arg_regs[params.len()]), f.full));
        }
    }
    for (o, w) in stack_params {
        params.push((Loc::Stack(o, w), w));
    }
    // 32-bit x86, no prototype: two stack parameters the code uses as one
    // 64-bit number (`pair_params`), one parameter; its halves set from it.
    let mut pair_halves: Vec<Stmt> = Vec::new();
    let mut paired: HashSet<i64> = HashSet::default();
    if f.conv == Conv::Cdecl32 && f.proto.is_none() && !f.pairs64.is_empty() {
        let mut out: Vec<(Loc, u8)> = Vec::new();
        let mut k = 0;
        while k < params.len() {
            if f.pairs64.contains(&(k as u8))
                && let (Loc::Stack(a, 4), 4) = params[k]
                && matches!(params.get(k + 1), Some((Loc::Stack(b, 4), 4)) if *b == a + 4)
                && !in_memory.contains(&a)
                && !in_memory.contains(&(a + 4))
            {
                let v = Expr::Param(out.len() as u32, 8);
                let lo = Expr::trunc(v.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, v.clone(), Expr::Const(32, 8), 8), 4);
                // (Never written, its address not taken: each read of a
                // half is that half of the parameter, so `(uint64_t)hi <<
                // 32 | lo` is the parameter again.)
                let written = f.escaped.contains(&a)
                    || f.escaped.contains(&(a + 4))
                    || f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                        matches!(&st.kind, StmtKind::Assign(Loc::Stack(o, _), _) if *o == a || *o == a + 4)
                    });
                if !written {
                    for b in &mut f.blocks {
                        for st in &mut b.stmts {
                            st.map_exprs(&mut |x| x.subst(Loc::Stack(a, 4), &lo).subst(Loc::Stack(a + 4, 4), &hi));
                        }
                    }
                    out.push((Loc::Stack(a, 8), 8));
                    paired.insert(a);
                    k += 2;
                    continue;
                }
                pair_halves.push(Stmt {
                    kind: StmtKind::Assign(Loc::Stack(a, 4), Expr::trunc(v.clone(), 4)),
                    addrs: Vec::new(),
                });
                pair_halves.push(Stmt {
                    kind: StmtKind::Assign(
                        Loc::Stack(a + 4, 4),
                        Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4),
                    ),
                    addrs: Vec::new(),
                });
                out.push((Loc::Stack(a, 8), 8));
                paired.insert(a);
                k += 2;
                continue;
            }
            out.push(params[k]);
            k += 1;
        }
        params = out;
    }
    // Win64 home slots: the callee may spill rcx..r9 to [entry+8..0x20];
    // name them after the parameter.
    let entry_block = &mut f.blocks[0];
    let mut init = Vec::new();
    for (i, (l, w)) in params.iter().enumerate() {
        let kind = match l {
            Loc::Stack(o, _) if in_memory.contains(o) => {
                StmtKind::Store(Expr::StackAddr(*o), Expr::Param(i as u32, *w), *w)
            }
            // (A 64-bit parameter's own slot: its registers are set from
            // it.)
            Loc::Stack(o, _) if *o >= STRUCT_PARAMS => continue,
            // (Two 32-bit x86 stack parameters made one: its halves set
            // from it, below.)
            Loc::Stack(o, 8) if paired.contains(o) => continue,
            _ => StmtKind::Assign(*l, Expr::Param(i as u32, *w)),
        };
        init.push(Stmt {
            kind,
            addrs: Vec::new(),
        });
    }
    init.extend(pair_init);
    init.extend(pair_halves);
    entry_block.stmts.splice(0..0, init);
    f.params = params;
}

/// The parameters `Func::pairs64` says are 64-bit numbers in pairs of
/// registers (32-bit ARM, MIPS, no prototype): each pair one parameter in
/// a slot of its own, as a prototype's (`proto_params`), the padding
/// register before one left out. What sets the registers from the slots
/// is returned, to go after the parameters are set.
pub(super) fn pair_up_params(f: &Func, params: &mut Vec<(Loc, u8)>) -> Vec<Stmt> {
    let mut init = Vec::new();
    if f.pairs64.is_empty() || f.proto.is_some() || !matches!(f.conv, Conv::Aapcs32 | Conv::O32) {
        return init;
    }
    let reg_at = |k: usize| Loc::Reg(f.arg_regs[k]);
    let regs = params
        .iter()
        .enumerate()
        .take_while(|(k, (l, w))| *k < 4 && *w == 4 && *l == reg_at(*k))
        .count();
    if f.pairs64.iter().any(|&k| k as usize + 1 >= regs) {
        return init;
    }
    let mut out: Vec<(Loc, u8)> = Vec::new();
    let mut k = 0;
    while k < params.len() {
        if k < regs && f.pairs64.contains(&(k as u8)) {
            let (r, r2) = (f.arg_regs[k], f.arg_regs[k + 1]);
            let at = struct_param_slot(out.len());
            let v = Expr::Loc(Loc::Stack(at, 8));
            let lo = Expr::trunc(v.clone(), 4);
            let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
            let (a, b) = if f.big_endian { (hi, lo) } else { (lo, hi) };
            for (reg, e) in [(r, a), (r2, b)] {
                init.push(Stmt {
                    kind: StmtKind::Assign(Loc::Reg(reg), e),
                    addrs: Vec::new(),
                });
            }
            out.push((Loc::Stack(at, 8), 8));
            k += 2;
            continue;
        }
        if f.pad && k == 1 && f.pairs64.contains(&2) {
            k += 1;
            continue;
        }
        out.push(params[k]);
        k += 1;
    }
    *params = out;
    init
}

/// Where the bytes of struct parameters passed in registers are (far
/// above the frame, as `slot_webs` are far below it).
pub const STRUCT_PARAMS: i64 = 0x4000_0000;

/// Is `l` read somewhere its value on entry and one the function put there
/// both reach?
pub(super) fn entry_value_joined(f: &Func, l: Loc) -> bool {
    // By block, what reaches its end: the entry's, another.
    let mut out = vec![(false, false); f.blocks.len()];
    let mut again = true;
    let mut met = false;
    while again {
        again = false;
        for (k, b) in f.blocks.iter().enumerate() {
            let mut at = b.preds.iter().fold((k == 0, false), |a, &p| (a.0 || out[p].0, a.1 || out[p].1));
            for s in &b.stmts {
                if at == (true, true) && s.uses().contains(&l) {
                    met = true;
                }
                if s.defs().contains(&l) {
                    at = (false, true);
                } else if let StmtKind::Call { clobbers, .. } = &s.kind
                    && clobbers.contains(&l)
                {
                    at = (false, false);
                }
            }
            if out[k] != at {
                out[k] = at;
                again = true;
            }
        }
    }
    met
}

/// What is at each of `there` (offset, bytes, where to) is there instead.
pub(super) fn stack_moved(f: &mut Func, there: &[(i64, i64, i64)]) {
    let moved = |o: i64| there.iter().find(|x| (x.0..x.0 + x.1).contains(&o)).map_or(o, |x| x.2 + o - x.0);
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        s.map_exprs(&mut |e| {
            e.map(&mut |x| match x {
                Expr::Loc(Loc::Stack(o, w)) => Expr::Loc(Loc::Stack(moved(o), w)),
                Expr::StackAddr(o) => Expr::StackAddr(moved(o)),
                x => x,
            })
        });
        if let StmtKind::Assign(Loc::Stack(o, _), _) = &mut s.kind {
            *o = moved(*o);
        }
    }
    let floats: Vec<i64> = f.float_slots.iter().map(|&o| moved(o)).collect();
    f.float_slots.extend(floats);
}

/// Are the `size` bytes of the stack at `o` written to, and only ever used
/// by words?
pub(super) fn words_written(f: &Func, o: i64, size: i64) -> bool {
    let inside = |x: i64| (o..o + size).contains(&x);
    let (mut written, mut words) = (false, true);
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.defs() {
            if let Loc::Stack(x, w) = l
                && inside(x)
            {
                written = true;
                words &= w == 4;
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| match x {
                Expr::Loc(Loc::Stack(x, w)) if inside(*x) => words &= *w == 4,
                Expr::StackAddr(x) if inside(*x) => words = false,
                _ => {}
            });
        }
    }
    written && words
}

/// Parameters from the prototype: where the calling convention puts each.
pub(super) fn proto_params(f: &mut Func, p: &crate::decompile::proto::Proto) {
    let (int_regs, float_regs) = crate::decompile::arg_reg_lists(f.conv);
    let locs = p.locations(f.conv, &int_regs, &float_regs);
    let mut params: Vec<(Loc, u8)> = Vec::new();
    let mut decls = Vec::new();
    if p.returns_in_memory(f.conv) {
        let r = if f.conv == Conv::Aapcs64 {
            8
        } else if f.conv == Conv::Cdecl32 {
            0
        } else {
            int_regs[0]
        };
        if f.conv != Conv::Cdecl32 {
            params.push((Loc::Reg(r), f.full));
            decls.push(Some((
                p.hidden_result_name().to_string(),
                crate::decompile::proto::pointer_to(p.ret.clone(), f.full as u32),
            )));
        } else if !crate::switches::on("KIRE_X86_RET_MEM_OFF") {
            // (32-bit x86: the first stack argument; change 634.)
            params.push((Loc::Stack(4, 4), 4));
            decls.push(Some((
                p.hidden_result_name().to_string(),
                crate::decompile::proto::pointer_to(p.ret.clone(), 4),
            )));
        }
    }
    let parts = p.part_locations(f.conv, &int_regs, &float_regs);
    let mut part_init: Vec<Stmt> = Vec::new();
    // (32-bit x86: the stack the function writes, where a 64-bit
    // parameter's slots can't be taken for its halves throughout.)
    let written: Vec<(i64, i64)> = if pairs32(f.conv) {
        f.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .flat_map(|s| s.defs())
            .filter_map(|l| match l {
                Loc::Stack(o, w) => Some((o, o + w as i64)),
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    let stack_structs = p.stack_structs(f.conv, &int_regs, &float_regs);
    for (i, (pp, l)) in p.params.iter().zip(locs).enumerate() {
        // A struct copied to the stack on x86-64 (System V, over 16
        // bytes): the parameter where it is, all of it, whatever width it
        // is read at (gcc copies 28 bytes with two overlapping `movdqu`)
        // and where its address is taken. It had been left out of the
        // parameters and its bytes read as `arg_8`, `arg_14`, nothing had
        // set. Change 968, `KIRE_X64_STACK_STRUCT_ARGS_OFF`.
        if l.is_none()
            && crate::decompile::proto::Proto::structs_on_stack(f.conv)
            && let Some(Some(o)) = stack_structs.get(i)
        {
            params.push((Loc::Stack(*o, 16), f.full));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        // A struct copied to the stack (32-bit x86, over 8 bytes): its
        // bytes in a slot of its own, which the stack's words are read
        // from (`guid.data[4]`; MSVC x86 SDL3's `CreateMappingString` had
        // lost its `guid` parameter, its words read as `arg_8`...). Change
        // 638, `KIRE_X86_STACK_STRUCT_ARGS_OFF`.
        if l.is_none()
            && f.conv == Conv::Cdecl32
            && !crate::switches::on("KIRE_X86_STACK_STRUCT_ARGS_OFF")
            && let Some(Some(o)) = stack_structs.get(i)
            && pp.ty.size > 0
            && crate::decompile::proto::Proto::small_structs32()
            && let size = i64::from(pp.ty.size.div_ceil(4) * 4)
            // (One whose words the function writes over, as MSVC does with
            // a parameter's once it's done with it: a copy, as below.)
            && !(size > 8 && pp.ty.size % 4 == 0 && pp.ty.size <= 64 && words_written(f, *o, size))
        {
            // (What reads its place on the stack, at any width (`fld qword
            // ptr [esp+4]`), reads the parameter. Change 1007,
            // `KIRE_X86_SMALL_STRUCTS_OFF`: those over 8 bytes copied word
            // by word, which a `double` read at once wasn't put together
            // from, those of up to 8 a number.)
            let at = struct_param_slot(i);
            stack_moved(f, &[(*o, size, at)]);
            params.push((Loc::Stack(at, pp.ty.size.min(16) as u8), 4));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        if l.is_none()
            && f.conv == Conv::Cdecl32
            && !crate::switches::on("KIRE_X86_STACK_STRUCT_ARGS_OFF")
            && let Some(Some(o)) = stack_structs.get(i)
            && pp.ty.size % 4 == 0
            && (12..=64).contains(&pp.ty.size)
        {
            let at = struct_param_slot(i);
            for k in 0..(pp.ty.size / 4) as i64 {
                part_init.push(Stmt {
                    kind: StmtKind::Assign(Loc::Stack(o + 4 * k, 4), Expr::Loc(Loc::Stack(at + 4 * k, 4))),
                    addrs: Vec::new(),
                });
            }
            params.push((Loc::Stack(at, pp.ty.size.min(16) as u8), 4));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        let Some(l) = l else { continue };
        // A 64-bit number in two stack slots, read apart (32-bit x86's
        // `mov ecx, [esp+4]; mov ebx, [esp+8]`, 32-bit ARM's `ldrd r4, [sp,
        // #16]` of one passed after r0-r3): the parameter in a slot of its
        // own, the slots its halves (and the whole, read at once).
        if (x86_pair64(f.conv, &pp.ty)
            || (crate::decompile::proto::Proto::pair64(f.conv, &pp.ty) && !crate::switches::on("KIRE_STACK_PAIRS64_OFF")))
            && let Loc::Stack(o, _) = l
            // (32-bit ARM, MIPS: the halves' slots written too (a tail call
            // passing the parameter on, Lua's `intarith` on Thumb) are
            // still set from it on entry, which is all the slots are given
            // here: else the high half was an uninitialized `arg_4`. Change
            // 612, `KIRE_STACK_PAIR_WRITTEN_OFF`.)
            && (!written.iter().any(|&(a, b)| a < o + 8 && o < b)
                || (matches!(f.conv, Conv::Aapcs32 | Conv::O32) && !crate::switches::on("KIRE_STACK_PAIR_WRITTEN_OFF")))
        {
            let at = struct_param_slot(i);
            let v = Expr::Loc(Loc::Stack(at, 8));
            let lo = Expr::trunc(v.clone(), 4);
            let hi = Expr::trunc(Expr::bin(BinOp::Shr, v.clone(), Expr::Const(32, 8), 8), 4);
            let (first, second) = if f.big_endian { (hi, lo) } else { (lo, hi) };
            for (dst, e) in [(Loc::Stack(o, 8), v), (Loc::Stack(o, 4), first), (Loc::Stack(o + 4, 4), second)] {
                part_init.push(Stmt {
                    kind: StmtKind::Assign(dst, e),
                    addrs: Vec::new(),
                });
            }
            params.push((Loc::Stack(at, 8), 8));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        // A 64-bit number in two registers (32-bit ARM, MIPS): the
        // parameter in a slot of its own, the registers its halves.
        if crate::decompile::proto::Proto::pair64(f.conv, &pp.ty)
            && let Loc::Reg(r) = l
            && let Some(k) = int_regs.iter().position(|x| *x == r)
            && let Some(&r2) = int_regs.get(k + 1)
        {
            let at = struct_param_slot(i);
            let v = Expr::Loc(Loc::Stack(at, 8));
            let lo = Expr::trunc(v.clone(), 4);
            let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
            let (a, b) = if f.big_endian { (hi, lo) } else { (lo, hi) };
            for (reg, e) in [(r, a), (r2, b)] {
                part_init.push(Stmt {
                    kind: StmtKind::Assign(Loc::Reg(reg), e),
                    addrs: Vec::new(),
                });
            }
            params.push((Loc::Stack(at, 8), 8));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        // A struct passed by its address (Win64's `SDL_GUID guid` in rcx):
        // its bytes in a slot of its own, the register (or stack slot) its
        // address (`guid.data[k]`, not `*(uint8_t*)(rcx + k)`).
        if p.param_by_address(f.conv, i) {
            let at = struct_param_slot(i);
            let dst = match l {
                Loc::Stack(o, _) => Loc::Stack(o, f.full),
                l => l,
            };
            part_init.push(Stmt {
                kind: StmtKind::Assign(dst, Expr::StackAddr(at)),
                addrs: Vec::new(),
            });
            params.push((Loc::Stack(at, pp.ty.size.min(16) as u8), f.full));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        // A struct in registers (`val v` in rdi and rsi): its bytes in a
        // slot of its own, which the registers are read from (`v.size`,
        // not `(int32_t)(rdi >> 32)`).
        if let Some(regs) = parts.get(i).filter(|r| !r.is_empty())
            && let places = crate::decompile::proto::Proto::part_places(f.conv, &p.param_parts[i], pp.ty.size)
            && !places.is_empty()
        {
            let at = struct_param_slot(i);
            // (32-bit ARM: its last words on the stack, read there as they
            // come, a `double` at once: those are the slot's. Change 1004.
            // Win64's past the fourth, a `float` in its low half: 1005.)
            let there: Vec<(i64, i64, i64)> = regs
                .iter()
                .zip(&places)
                .filter_map(|(r, (off, ..))| match r {
                    Loc::Stack(o, w) if !crate::decompile::proto::Proto::is_rust_fat_ptr(&pp.ty) => Some((*o, i64::from(*w), at + off)),
                    _ => None,
                })
                .collect();
            if !there.is_empty() {
                stack_moved(f, &there);
            }
            for (r, (o, w, fl)) in regs.iter().zip(places) {
                if !there.is_empty() && matches!(r, Loc::Stack(..)) {
                    continue;
                }
                let v = Expr::Loc(Loc::Stack(at + o, w));
                if fl {
                    f.float_slots.insert(at + o);
                }
                part_init.push(Stmt {
                    kind: StmtKind::Assign(*r, part_value(v, w, fl, f.full)),
                    addrs: Vec::new(),
                });
            }
            params.push((Loc::Stack(at, pp.ty.size.min(16) as u8), f.full));
            decls.push(Some((
                pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
                pp.ty.clone(),
            )));
            continue;
        }
        let w = match l {
            Loc::Stack(_, sw) => param_width(&pp.ty, f.full).min(sw.max(4)),
            _ if pp.ty.is_quad(f.conv) => crate::decompile::simplify::X87_W,
            _ => param_width(&pp.ty, f.full),
        };
        let l = match l {
            Loc::Stack(o, _) => Loc::Stack(o, w),
            l => l,
        };
        params.push((l, w));
        decls.push(Some((
            pp.name.clone().unwrap_or_else(|| format!("a{}", i + 1)),
            pp.ty.clone(),
        )));
    }
    // (Those read where their entry value and another meet: one variable
    // for both, as wide as the register.)
    let joined: HashSet<Loc> = params
        .iter()
        .map(|p| p.0)
        .filter(|l| matches!(l, Loc::Reg(_)) && matches!(f.conv, Conv::Aapcs32 | Conv::O32) && entry_value_joined(f, *l))
        .collect();
    let entry_block = &mut f.blocks[0];
    let mut init: Vec<Stmt> = params
        .iter()
        .enumerate()
        .filter(|(_, (l, _))| !matches!(l, Loc::Stack(o, _) if *o >= STRUCT_PARAMS))
        .map(|(i, (l, w))| {
            let v = Expr::Param(i as u32, *w);
            // (32-bit ARM's and MIPS's callers widen a `short` to the
            // register, which the code then changes all of (in a loop, on
            // one way to a use): `a += r2 * 200`
            // with an `unsigned short a` is no sum of 16 bits. Change 1004,
            // `KIRE_ARM_NARROW_PARAMS`.)
            let kind = decls.get(i).and_then(|d| d.as_ref()).map(|d| d.1.kind);
            let v = match kind {
                Some(k @ (crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint))
                    if *w < 4
                        && joined.contains(l)
                        && !crate::switches::on("KIRE_ARM_NARROW_PARAMS") =>
                {
                    if k == crate::decompile::proto::TKind::Int { Expr::sext(v, *w, 4) } else { Expr::zext(v, *w, 4) }
                }
                // (RISC-V holds an `unsigned` too widened by its sign.
                // Change 1112, `KIRE_RISCV_UNSIGNED_PARAMS`.)
                Some(crate::decompile::proto::TKind::Uint)
                    if *w == 4
                        && f.conv == Conv::RiscV64
                        && matches!(l, Loc::Reg(0..32))
                        && !crate::switches::on("KIRE_RISCV_UNSIGNED_PARAMS") =>
                {
                    Expr::sext(v, 4, 8)
                }
                _ => v,
            };
            Stmt { kind: StmtKind::Assign(*l, v), addrs: Vec::new() }
        })
        .collect();
    init.extend(part_init);
    entry_block.stmts.splice(0..0, init);
    f.params = params;
    f.param_decls = decls;
}

/// Where the decompiler keeps the 64-bit results of calls that return
/// them in two registers (`pair_results`).
pub const PAIR_LOCALS: i64 = 0x5800_0000;

/// The width a parameter of this type has in its register or slot.
pub(super) fn param_width(t: &crate::decompile::proto::CType, full: u8) -> u8 {
    use crate::decompile::proto::TKind;
    match t.kind {
        TKind::Pointer => full,
        TKind::Float => t.size.clamp(4, 8) as u8,
        _ => match t.size {
            1 | 2 | 4 | 8 => (t.size as u8).min(full.max(4)),
            _ => full,
        },
    }
}

/// The last arguments of a call through a pointer nothing gives the
/// prototype of that are registers nothing on any way to the call sets,
/// nor a parameter: what was left in them, not arguments (the function
/// taking fewer than its code reads, as its callers pass: OpenSSL's
/// `EVP_MAC_CTX_free`, `(*a1->f_0->f_38)(a1->f_8, rsi, rdx)` with rsi and
/// rdx declared and never set). Left out (`KIRE_UNSET_PTR_ARGS_OFF`:
/// kept, as before change 409).
pub fn drop_unset_ptr_args(f: &mut Func) {
    if crate::switches::on("KIRE_UNSET_PTR_ARGS_OFF") {
        return;
    }
    let mut drops: Vec<(usize, usize, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Ptr(_),
                args,
                hints,
                ..
            } = &s.kind
            else {
                continue;
            };
            if hints.by_proto {
                continue;
            }
            let mut keep = args.len();
            while keep > 0 {
                let Expr::Loc(l @ Loc::Reg(_)) = &args[keep - 1] else {
                    break;
                };
                if reaches(f, bi, i, *l) {
                    break;
                }
                keep -= 1;
            }
            if keep < args.len() {
                drops.push((bi, i, keep));
            }
        }
    }
    for (bi, i, keep) in drops {
        if let StmtKind::Call { args, .. } = &mut f.blocks[bi].stmts[i].kind {
            args.truncate(keep);
        }
    }
}

/// The arguments of direct calls in a position the callee never reads
/// (`Summary::unread`) that nothing on the way to the call sets: what
/// came in, left there, not passed (clang leaves an argument no callee
/// reads unset). 0, so that it isn't a read of what came in, which made
/// it a parameter (`ossl_quic_conn_get_net_rbio(a1, a2)`, and `SSL_get_rbio`
/// and its 21 calls the same). `KIRE_UNREAD_ARGS_OFF`: as before change
/// 409.
pub fn unread_args(f: &mut Func, summary: &dyn Fn(u64) -> Option<Summary>, via: &dyn Fn(&Callee) -> Option<u64>) {
    if crate::switches::on("KIRE_UNREAD_ARGS_OFF") {
        return;
    }
    let mut zero: Vec<(usize, usize, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call { callee, args, hints, .. } = &s.kind else {
                continue;
            };
            if hints.by_proto {
                continue;
            }
            let t = match callee {
                Callee::Addr(t) => Some(*t),
                c @ Callee::Ptr(_) => via(c),
                Callee::Named(_) => None,
            };
            let Some(k) = t.and_then(summary) else {
                continue;
            };
            for &u in &k.unread {
                let Some(a) = args.get(u as usize) else { continue };
                let l = match a {
                    Expr::Loc(l @ Loc::Reg(_)) => *l,
                    Expr::Trunc(x, _) => match &**x {
                        Expr::Loc(l @ Loc::Reg(_)) => *l,
                        _ => continue,
                    },
                    _ => continue,
                };
                // (That position's register: not a float's, nor a pair's
                // moving the rest along.)
                if Some(&l) != f.arg_regs.get(u as usize).map(|r| Loc::Reg(*r)).as_ref() {
                    continue;
                }
                if !reaches(f, bi, i, l) {
                    zero.push((bi, i, u as usize));
                }
            }
        }
    }
    for (bi, i, u) in zero {
        if let StmtKind::Call { args, .. } = &mut f.blocks[bi].stmts[i].kind
            && let Some(a) = args.get_mut(u)
        {
            let w = a.width();
            *a = Expr::c(0, w);
        }
    }
}

/// Does a write of `l` reach statement `i` of block `b` (or might one: a
/// landing pad, another entry)?
pub(super) fn reaches(f: &Func, b: usize, i: usize, l: Loc) -> bool {
    if f.blocks[b].stmts[..i].iter().any(|s| s.defs().contains(&l)) {
        return true;
    }
    if !f.entry_seeds.is_empty() || !f.entry_notes.is_empty() {
        return true;
    }
    let mut seen: HashSet<usize> = HashSet::default();
    let mut work: Vec<usize> = f.blocks[b].preds.clone();
    while let Some(p) = work.pop() {
        if !seen.insert(p) {
            continue;
        }
        if f.blocks[p].stmts.iter().any(|s| s.defs().contains(&l)) {
            return true;
        }
        work.extend(f.blocks[p].preds.iter().copied());
    }
    false
}

/// Does some path from the entry to a return never write `l`?
pub(crate) fn unset_on_some_path(f: &Func, l: Loc) -> bool {
    let mut seen = HashSet::default();
    let mut work: Vec<usize> = f
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_))))
        .map(|(i, _)| i)
        .collect();
    while let Some(bi) = work.pop() {
        if !seen.insert(bi) {
            continue;
        }
        let b = &f.blocks[bi];
        if b.stmts.iter().any(|s| s.defs().contains(&l)) {
            continue;
        }
        if bi == 0 {
            return true;
        }
        work.extend(b.preds.iter().copied());
    }
    false
}

/// The width a parameter is used with when every use is of its low bytes
/// (`Trunc`), or it is passed whole for a callee's parameter that narrow
/// (`arg_width`: an `int` parameter, 4): the widest such; `None` when some
/// use takes all of it, or none says.
/// A parameter used only as a floating-point value (converted from a
/// float, `FloatToFloat(a1, 4, 8)`, or in float arithmetic: 32-bit x86
/// passes floats on the stack): its width (4 a `float`, 8 a `double`).
/// Copies and arguments passed on say nothing; any other use, none.
pub fn param_float_width(f: &Func, i: usize) -> Option<u8> {
    let w = f.params.get(i)?.1;
    if w != 4 && w != 8 {
        return None;
    }
    let me = Expr::Param(i as u32, w);
    // (A stack parameter whose address is taken, kept in its slot from
    // the start: its float loads are its uses, `fld qword [esp+8]` of
    // MSVC tinyxml2's `XMLElement::DoubleText(double)`, which passes
    // `&defaultValue` to `sscanf` and returns it. Change 818,
    // `KIRE_X86_PARAM_SLOT_FLOAT_OFF`.)
    let slot = match f.params.get(i)?.0 {
        Loc::Stack(o, _)
            if !crate::switches::on("KIRE_X86_PARAM_SLOT_FLOAT_OFF")
                && f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                    matches!(&st.kind, StmtKind::Store(Expr::StackAddr(a), e, sw)
                        if *a == o && *e == me && *sw == w)
                }) =>
        {
            Some(o)
        }
        _ => None,
    };
    let slot_load = slot.map(|o| Expr::Load(Box::new(Expr::StackAddr(o)), w, true));
    let in_slot = |a: i64| slot.is_some_and(|o| a > o - 8 && a < o + w as i64);
    let (mut float, mut other) = (0usize, 0usize);
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Store(Expr::StackAddr(a), e, sw) = &st.kind
            && in_slot(*a)
            && !(*e == me && *sw == w && Some(*a) == slot)
        {
            other += 1;
        }
    }
    let slot_ = (slot, slot_load.clone());
    fn uses(
        e: &Expr,
        me: &Expr,
        float: &mut usize,
        other: &mut usize,
        sl: &(Option<i64>, Option<Expr>),
    ) {
        let is_me = |x: &Expr| x == me || sl.1.as_ref() == Some(x);
        // (Another read of the slot's bytes: not a float's.)
        if let (Some(o), Expr::Load(a, lw, _)) = (sl.0, e)
            && let Expr::StackAddr(a) = **a
            && a + *lw as i64 > o
            && a < o + me.width() as i64
            && !is_me(e)
        {
            *other += 1;
            return;
        }
        match e {
            Expr::FloatToFloat(x, from, _) | Expr::FloatToInt(x, from, _) if is_me(x) => {
                if *from == me.width() {
                    *float += 1;
                } else {
                    *other += 1;
                }
                return;
            }
            Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, a, b, _)
                if is_me(a) || is_me(b) =>
            {
                *float += 1;
                for x in [a, b] {
                    if !is_me(x) {
                        uses(x, me, float, other, sl);
                    }
                }
                return;
            }
            _ => {}
        }
        for c in e.children() {
            if is_me(c) {
                *other += 1;
            } else {
                uses(c, me, float, other, sl);
            }
        }
    }
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            // (Copied, stored or passed on as it is: says nothing.)
            StmtKind::Assign(_, e) | StmtKind::Store(_, e, _)
                if *e == me || slot_load.as_ref() == Some(e) => {}
            // (The slot's float load returned on the x87 stack: a float.)
            StmtKind::Return(Some(e))
                if slot_load.as_ref() == Some(e)
                    && matches!(f.returns, Some((Loc::Reg(r), _)) if r == crate::decompile::simplify::FPU0) =>
            {
                float += 1;
            }
            StmtKind::Call { args, callee, .. } => {
                if let Callee::Ptr(p) = callee {
                    uses(p, &me, &mut float, &mut other, &slot_);
                }
                for a in args {
                    if *a != me && slot_load.as_ref() != Some(a) {
                        uses(a, &me, &mut float, &mut other, &slot_);
                    }
                }
            }
            _ => {
                for e in st.exprs() {
                    if *e == me {
                        other += 1;
                    } else {
                        uses(e, &me, &mut float, &mut other, &slot_);
                    }
                }
            }
        }
    }
    (float > 0 && other == 0).then_some(w)
}

pub fn param_narrow_width(
    f: &Func,
    i: usize,
    arg_width: &dyn Fn(&Callee, usize) -> Option<u8>,
) -> Option<u8> {
    let (loc, full) = *f.params.get(i)?;
    // (A 32-bit register parameter used only as its low byte or word:
    // Office's character in dl, `mov [ebp-1], dl`.)
    let reg32 = full == 4
        && f.conv == Conv::Cdecl32
        && matches!(loc, Loc::Reg(_))
        && !crate::switches::on("KIRE_BYTE_REG_PARAMS_OFF");
    if full <= 4 && !reg32 {
        return None;
    }
    let me = Expr::Param(i as u32, full);
    let mut narrow: Option<u8> = None;
    let mut wide = false;
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &s.kind {
                if let Callee::Ptr(p) = callee {
                    check_param(p, &me, &mut narrow, &mut wide, arg_width);
                }
                for (k, a) in args.iter().enumerate() {
                    check_arg(callee, k, a, &me, &mut narrow, &mut wide, arg_width);
                }
                continue;
            }
            for e in s.exprs() {
                check_param(e, &me, &mut narrow, &mut wide, arg_width);
            }
        }
    }
    if wide {
        None
    } else if full == 4 {
        narrow.filter(|w| *w < 4)
    } else {
        narrow
    }
}

/// A vector register parameter used only as an argument a callee takes
/// as a `float` (`is4`: SDL3's `SDL_truncf`, `b truncf`): a `float` too.
/// Change 492.
pub fn param_passed_as_float4(f: &Func, i: usize, is4: &dyn Fn(&Callee, usize) -> bool) -> bool {
    let Some(&(Loc::Reg(_), 8)) = f.params.get(i) else {
        return false;
    };
    let me = Expr::Param(i as u32, 8);
    let has = |e: &Expr, me: &Expr| {
        let mut found = false;
        e.walk(&mut |x| {
            if x == me {
                found = true;
            }
        });
        found
    };
    let mut passed = false;
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &s.kind {
                for (k, a) in args.iter().enumerate() {
                    if *a == me {
                        if !is4(callee, k) {
                            return false;
                        }
                        passed = true;
                    } else if has(a, &me) {
                        return false;
                    }
                }
                if let Callee::Ptr(p) = callee
                    && has(p, &me)
                {
                    return false;
                }
                continue;
            }
            if s.exprs().iter().any(|e| has(e, &me)) {
                return false;
            }
        }
    }
    passed
}

/// Parameters only used as 32-bit values are 32-bit parameters (passed
/// for a callee's `int` parameter too: `arg_width`).
pub fn narrow_params(f: &mut Func, arg_width: &dyn Fn(&Callee, usize) -> Option<u8>) {
    for i in 0..f.params.len() {
        let full = f.params[i].1;
        let Some(w) = param_narrow_width(f, i, arg_width) else {
            continue;
        };
        let me = Expr::Param(i as u32, full);
        let new = Expr::Param(i as u32, w);
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Trunc(p, tw) if *p == me => {
                            if tw == w {
                                new.clone()
                            } else {
                                Expr::trunc(new.clone(), tw)
                            }
                        }
                        x => x,
                    })
                });
            }
        }
        // (What is left of it whole: passed for a narrow parameter.)
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| e.map(&mut |x| if x == me { new.clone() } else { x }));
            }
        }
        f.params[i].1 = w;
    }
}

/// A copy of the function whose register reads are the parameter the
/// register may hold: one that some path to the read brings it and no
/// path a different one (`r4 = a3` before a join, a length computed into
/// r4 on the other path, `r4` read after it: `a3`), for `pair_params`.
/// (None: two different parameters.)
pub(super) fn param_copies(f: &Func) -> Func {
    type Held = HashMap<u8, Option<Expr>>;
    let step = |held: &mut Held, s: &Stmt| {
        if let StmtKind::Assign(Loc::Reg(r), e) = &s.kind {
            let v = match e {
                Expr::Param(..) => Some(Some(e.clone())),
                Expr::Loc(Loc::Reg(q)) => held.get(q).cloned(),
                _ => None,
            };
            match v {
                Some(v) => {
                    held.insert(*r, v);
                }
                None => {
                    held.remove(r);
                }
            }
            return;
        }
        for d in s.defs() {
            if let Loc::Reg(r) = d {
                held.remove(&r);
            }
        }
    };
    let join = |a: &mut Held, x: &Held| {
        for (k, v) in x {
            match a.get(k) {
                None => {
                    a.insert(*k, v.clone());
                }
                Some(w) if w != v => {
                    a.insert(*k, None);
                }
                _ => {}
            }
        }
    };
    let n = f.blocks.len();
    if n == 0 {
        return f.clone();
    }
    let order = f.rpo();
    let mut entry: Vec<Option<Held>> = vec![None; n];
    let mut exits: Vec<Option<Held>> = vec![None; n];
    for _ in 0..20 {
        let mut changed = false;
        for &b in &order {
            let mut into = Held::default();
            for &p in &f.blocks[b].preds {
                if let Some(x) = &exits[p] {
                    join(&mut into, x);
                }
            }
            let mut h = into.clone();
            for s in &f.blocks[b].stmts {
                step(&mut h, s);
            }
            if entry[b].as_ref() != Some(&into) || exits[b].as_ref() != Some(&h) {
                entry[b] = Some(into);
                exits[b] = Some(h);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut g = f.clone();
    for (b, block) in g.blocks.iter_mut().enumerate() {
        let Some(mut h) = entry[b].clone() else { continue };
        for s in &mut block.stmts {
            let before = s.clone();
            if h.values().any(Option::is_some) {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Loc(Loc::Reg(r)) if let Some(Some(e)) = h.get(&r) => e.clone(),
                        x => x,
                    })
                });
            }
            step(&mut h, &before);
        }
    }
    g
}

/// 32-bit ARM and MIPS without a prototype: the parameters that are one
/// 64-bit number in an even pair of registers (r2:r3, a0:a1), as the code
/// uses them, by the first register's number. (Run on the parameters
/// `params` found, one per register.) The two put together as one
/// (`(uint64_t)a4 << 32 | a3`, the high half from the second register on
/// a little-endian machine, from the first on a big-endian one, the low
/// half read from its own register alone; a 64-bit subtraction's borrow
/// may go into the high half): in the function's own code, or as an
/// argument for a function found to take such a pair (`pair_call_args`),
/// so that a function passing one on is found too. (Not two registers
/// stored next to each other: `op->p1 = p1; op->p2 = p2` is that too.)
pub fn pair_params(f: &Func, extended: bool) -> Vec<u8> {
    let x86 = f.conv == Conv::Cdecl32;
    if !(matches!(f.conv, Conv::Aapcs32 | Conv::O32) || x86 && !crate::switches::on("KIRE_X86_PAIR_PARAMS_OFF"))
        || crate::switches::on("KIRE_PAIR_PARAMS_OFF")
    {
        return Vec::new();
    }
    // (Each parameter its own register, in order: a0..a3.)
    let regs = f
        .params
        .iter()
        .enumerate()
        .take_while(|(k, (l, w))| *k < 4 && *w == 4 && f.arg_regs.get(*k).is_some_and(|r| *l == Loc::Reg(*r)))
        .count();
    // (The parameters an expression reads as values: not one only read
    // through, an address loaded from, `p->nUsed` in SQLite's `jsonPrintf(N,
    // p, zFormat, ...)` adding the sign-extended `N` to the 64-bit
    // `p->nUsed`, whose high half `Load(p + 20) + (N >> 31) + carry` took
    // `N` and `p` for a pair: the 4 calls "2 of 3" at c763. Change 766,
    // `KIRE_PAIR_LOADED_KEPT`.)
    let loaded_kept = crate::switches::on("KIRE_PAIR_LOADED_KEPT");
    let params_in = |e: &Expr| -> Vec<u32> {
        let mut v = Vec::new();
        let e = if loaded_kept {
            e.clone()
        } else {
            e.clone().map(&mut |x| match x {
                Expr::Load(..) => Expr::Const(0, 4),
                x => x,
            })
        };
        e.walk(&mut |x| {
            if let Expr::Param(i, _) = x
                && !v.contains(i)
            {
                v.push(*i);
            }
        });
        v
    };
    let halves = |e: &Expr| -> Option<(Expr, Expr)> {
        let Expr::Bin(BinOp::Or, a, b, 8) = e else { return None };
        let split = |a: &Expr, b: &Expr| -> Option<(Expr, Expr)> {
            let Expr::Zext(lo, 4, 8) = a else { return None };
            let Expr::Bin(BinOp::Shl, h, c, 8) = b else { return None };
            let Expr::Const(32, _) = **c else { return None };
            let Expr::Zext(hi, 4, 8) = &**h else { return None };
            Some(((**lo).clone(), (**hi).clone()))
        };
        split(a, b).or_else(|| split(b, a))
    };
    // A high half worked with the low half's carry or borrow (`hi + (lo2 <
    // lo)`, `hi != (lo == 0)`: MIPS has no carry flag), or tested beside
    // it (`hi != 0 || x < lo`, `hi == 0 && lo < 0x7fffff00`): the
    // parameters each side reads (`KIRE_PAIR_CARRIES_OFF`: not these).
    let carry = !crate::switches::on("KIRE_PAIR_CARRIES_OFF");
    let carried = |x: &Expr| -> Option<(Vec<u32>, Vec<u32>)> {
        match x {
            Expr::Bin(BinOp::Add | BinOp::Sub, a, b, 4) | Expr::Cmp(CmpOp::Eq | CmpOp::Ne, a, b, 4) => {
                let (a, b) = (&**a, &**b);
                let side = |h: &Expr, c: &Expr| -> Option<(Vec<u32>, Vec<u32>)> {
                    let c = cmp_of(c).filter(|c| unsigned(c))?;
                    Some((params_in(h), params_in(c)))
                };
                side(a, b).or_else(|| side(b, a))
            }
            Expr::LOr(a, b) | Expr::LAnd(a, b) => {
                let side = |h: &Expr, c: &Expr| -> Option<(Vec<u32>, Vec<u32>)> {
                    let Expr::Cmp(CmpOp::Eq | CmpOp::Ne, v, z, 4) = h else { return None };
                    if !matches!(**z, Expr::Const(0, _)) || !matches!(**v, Expr::Param(..)) {
                        return None;
                    }
                    let c @ Expr::Cmp(CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge, ..) = c else {
                        return None;
                    };
                    Some((params_in(v), params_in(c)))
                };
                side(a, b).or_else(|| side(b, a))
            }
            _ => None,
        }
    };
    // (A comparison, possibly widened: `lo < x`, `(uint32_t)(lo + 1) < lo`.)
    fn cmp_of(e: &Expr) -> Option<&Expr> {
        match e {
            Expr::Zext(x, _, _) => cmp_of(x),
            Expr::Cmp(..) => Some(e),
            _ => None,
        }
    }
    fn unsigned(e: &Expr) -> bool {
        matches!(e, Expr::Cmp(CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge | CmpOp::Eq | CmpOp::Ne, ..))
    }
    // The first of each pair that could be one: an even register pair;
    // on 32-bit x86 two stack parameters next to each other (change 543:
    // Lua's `hashint(t, i)` on a 64-bit `lua_Integer`).
    let firsts: Vec<u32> = if x86 {
        (0..f.params.len().saturating_sub(1))
            .filter(|&k| {
                matches!((f.params[k], f.params[k + 1]), ((Loc::Stack(a, 4), 4), (Loc::Stack(b, 4), 4)) if b == a + 4)
            })
            .map(|k| k as u32)
            .collect()
    } else {
        [0u32, 2].into_iter().filter(|&k| (k as usize) + 1 < regs).collect()
    };
    let mut found: BTreeSet<u8> = BTreeSet::new();
    // (Registers read as the parameter they may hold, some path bringing
    // it and none another: SQLite's `sqlite3VdbeMemSetStr(pMem, z, n, enc,
    // xDel)` copies `n`'s low half to r4 and compares `(int64_t)(r10:r7) <
    // (int64_t)(r3:r4)` past a join with the path computing a length
    // there when `n < 0`, its calls "6 of 5" at c769. Change 770,
    // `KIRE_PAIR_COPIES_OFF`: only where `propagate` left them.)
    let held = if x86 || crate::switches::on("KIRE_PAIR_COPIES_OFF") {
        None
    } else {
        Some(param_copies(f))
    };
    let g = held.as_ref().unwrap_or(f);
    for s in g.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            // (lo, hi) put together; (hi, lo) one worked with the other's
            // carry or test.
            let mut pairs = Vec::new();
            let mut carries: Vec<(Vec<u32>, Vec<u32>)> = Vec::new();
            e.walk(&mut |x| {
                if let Some(h) = halves(x) {
                    pairs.push(h);
                }
                if carry && let Some(c) = carried(x) {
                    carries.push(c);
                }
            });
            for (lo, hi) in &pairs {
                let (pl, ph) = (params_in(lo), params_in(hi));
                for &k in &firsts {
                    let (lo_k, hi_k) = if f.big_endian { (k + 1, k) } else { (k, k + 1) };
                    if pl == [lo_k] && ph.contains(&hi_k) && ph.iter().all(|x| *x == lo_k || *x == hi_k) {
                        found.insert(k as u8);
                    }
                }
            }
            for (ph, pl) in &carries {
                for &k in &firsts {
                    let (lo_k, hi_k) = if f.big_endian { (k + 1, k) } else { (k, k + 1) };
                    if *ph == [hi_k] && *pl == [lo_k] {
                        found.insert(k as u8);
                    }
                }
            }
        }
    }
    // (32-bit x86: the low half compared unsigned on the way where the
    // high half was tested, every way into its block: the 64-bit compare
    // MSVC writes, `cmp dword [esp+0x10], 0; ja; jb; cmp dword [esp+0xc],
    // 0x7fffff00; jae` (the high half's test, then the low half's).
    // SQLite's `sqlite3Realloc(pOld, nBytes)` and `sqlite3Malloc(n)`, cl
    // x86 SQLite's calls "3 of 2" and "2 of 1". Change 808,
    // `KIRE_X86_PAIR_CHAIN_OFF`.)
    if x86 && !crate::switches::on("KIRE_X86_PAIR_CHAIN_OFF") {
        // (One side the half itself, the other no parameter's value: a
        // constant, a global, `x >> 31`; not `*pRC == 0` then `pc + sz <=
        // limit`, SQLite's `dropCell(pPage, idx, sz, pRC)`.)
        fn half(side: &Expr, other: &Expr, k: u32) -> bool {
            let mut mine = false;
            if let Expr::Param(i, 4) = side {
                mine = *i == k;
            }
            let mut any = false;
            other.walk(&mut |x| any |= matches!(x, Expr::Param(..)));
            mine && !any
        }
        // (Past a branch that is never taken, the `jb` after `test ecx,
        // ecx`: its block's own ways in.)
        fn tested(g: &Func, b: usize, hi: u32, depth: u32) -> bool {
            let blk = &g.blocks[b];
            match blk.stmts.last().map(|s| &s.kind) {
                Some(StmtKind::Branch(Expr::Const(..), ..)) => {
                    depth < 4
                        && !blk.preds.is_empty()
                        && blk.preds.iter().all(|&p| tested(g, p, hi, depth + 1))
                }
                Some(StmtKind::Branch(c, ..)) => {
                    matches!(cmp_of(c), Some(Expr::Cmp(_, l, r, 4)) if half(l, r, hi) || half(r, l, hi))
                }
                _ => false,
            }
        }
        // (Neither half used as an address: SDL3's `SDL_StepBackUTF8(start,
        // pstr)` tests `pstr != 0`, then `*pstr > start`.)
        let mut addressed: Vec<u32> = Vec::new();
        let mut note = |a: &Expr| {
            a.walk(&mut |x| {
                if let Expr::Param(i, _) = x
                    && !addressed.contains(i)
                {
                    addressed.push(*i);
                }
            })
        };
        for s in g.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Store(a, ..) = &s.kind {
                note(a);
            }
            if let StmtKind::Call { callee: Callee::Ptr(t), .. } = &s.kind {
                note(t);
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, ..) = x {
                        note(a);
                    }
                });
            }
        }
        for b in &g.blocks {
            let Some(StmtKind::Branch(c, ..)) = b.stmts.last().map(|s| &s.kind) else {
                continue;
            };
            let Some(Expr::Cmp(CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge, l, r, 4)) = cmp_of(c) else {
                continue;
            };
            let lo = match (&**l, &**r) {
                (Expr::Param(i, 4), _) | (_, Expr::Param(i, 4)) => *i,
                _ => continue,
            };
            if !(half(l, r, lo) || half(r, l, lo)) {
                continue;
            }
            if !firsts.contains(&lo) || b.preds.is_empty() {
                continue;
            }
            if b.preds.iter().all(|&p| tested(g, p, lo + 1, 0)) && !addressed.contains(&lo) && !addressed.contains(&(lo + 1)) {
                found.insert(lo as u8);
            }
        }
    }
    // A pair after a register the code never reads, stored as one 8-byte
    // number (the third register at an address, the fourth 4 above: the
    // low half first, or on a big-endian machine the high half, which is
    // the third register there), that some caller passes a sign-extended
    // number (`x, x >> 31`, `extended`; `analysis::Facts::ext_pairs`).
    // AAPCS and o32 give a 64-bit parameter an even pair, skipping a
    // register: Lua's `lua_pushinteger(L, n)` (`L->top->value = n`), its
    // callers passing four arguments for two (or three), 166 of c750's
    // 1,612 calls with too many arguments on 32-bit ARM and MIPS. (The skipped register and the stores
    // alone are not enough: `set_op(o, code, p1, p2)` storing `o->p1 =
    // p1; o->p2 = p2`, code unused, called with `argc, argc + 5`.) Change
    // 757, `KIRE_PAIR_STORED_OFF`.
    if !x86 && regs >= 4 && extended && !crate::switches::on("KIRE_PAIR_STORED_OFF") {
        let mut used = false;
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            for e in s.exprs() {
                e.walk(&mut |x| used |= matches!(x, Expr::Param(1, _)));
            }
        }
        if !used {
            let split = |a: &Expr| -> (Expr, i64) {
                match a {
                    Expr::Bin(BinOp::Add, b, c, _) => match **c {
                        Expr::Const(k, _) => ((**b).clone(), k as i64),
                        _ => (a.clone(), 0),
                    },
                    _ => (a.clone(), 0),
                }
            };
            let mut stores: Vec<(Expr, i64, u32)> = Vec::new();
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                if let StmtKind::Store(a, Expr::Param(i, 4), 4) = &s.kind
                    && (*i == 2 || *i == 3)
                {
                    let (b, o) = split(a);
                    stores.push((b, o, *i));
                }
            }
            if stores
                .iter()
                .any(|(b, o, i)| *i == 2 && stores.iter().any(|(b2, o2, i2)| *i2 == 3 && b2 == b && *o2 == o + 4))
            {
                found.insert(2);
            }
        }
    }
    // (Pairs that overlap, k and k + 1 both: neither is sure.)
    let all = found.clone();
    found.retain(|k| !all.contains(&(k + 1)) && (*k == 0 || !all.contains(&(k - 1))));
    found.into_iter().collect()
}
