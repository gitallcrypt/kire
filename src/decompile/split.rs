//! Variables instead of registers: a register that holds unrelated values
//! in different parts of a function (a counter, later a pointer, later a
//! result) becomes one variable per value, each with its own name and type
//! (`rax`, `rax_2`).
//!
//! A value is a web: the definitions of the register that reach the same
//! uses, joined (and a definition computed from the register's own value,
//! `rbx = rbx->next`, joined with what it reads). Run once the passes are
//! done, before the code is structured and printed.

use crate::hmap::HashMap;
use std::collections::{BTreeMap, BTreeSet};

use super::ir::*;
use super::passes::Func;

/// Split every register (except the stack pointer) into its webs. The
/// first web of each register stays `Loc::Reg`; the others become
/// `Loc::Web(r, 1..)`, numbered in the order they are first defined.
pub fn variables(f: &mut Func) {
    if f.blocks.is_empty() {
        return;
    }
    // The registers each statement reads (looked up for every register).
    let mut regs = BTreeSet::new();
    let mut reads: Vec<Vec<RegSet>> = Vec::with_capacity(f.blocks.len());
    for b in &f.blocks {
        let mut v = Vec::with_capacity(b.stmts.len());
        for s in &b.stmts {
            let mut set = RegSet::default();
            for l in s.uses() {
                if let Loc::Reg(r) = l {
                    set.insert(r);
                    regs.insert(r);
                }
            }
            for l in s.defs() {
                if let Loc::Reg(r) = l {
                    regs.insert(r);
                }
            }
            v.push(set);
        }
        reads.push(v);
    }
    // What each statement reads and writes instead (register, variable),
    // put in place at the end in one go.
    let mut uses: Renames = f
        .blocks
        .iter()
        .map(|b| vec![Vec::new(); b.stmts.len()])
        .collect();
    let mut defs = uses.clone();
    for r in regs {
        if r != f.sp {
            split(f, r, &reads, &mut uses, &mut defs);
        }
    }
    // Stack slots too (a local slot that is its own variable: nothing
    // else overlaps it, its address isn't taken): a spill slot or an
    // outgoing argument's slot holds unrelated values in turn. The webs
    // after the first get offsets of their own, far below the frame,
    // that the printer names after the slot (`var_18_2`).
    let mut slots: BTreeSet<(i64, u8)> = BTreeSet::new();
    let mut addressed: Vec<i64> = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Stack(o, w) = l {
                    slots.insert((o, w));
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x {
                        addressed.push(*o);
                    }
                });
            }
        }
    }
    let list: Vec<(i64, u8)> = slots.iter().copied().collect();
    // (And on 32-bit x86 a parameter's own slot, which MSVC reuses for
    // other values once the parameter is dead: `window = esi`, later a
    // float, in x86 SDL3's `ConstrainMousePosition(SDL_Window* window,
    // ...)`, one variable of three types that cl refused. The first web,
    // the parameter as it came in, keeps the name. Change 640,
    // `KIRE_PARAM_SLOT_WEBS_OFF`.)
    let param_slots = f.conv == super::Conv::Cdecl32 && !crate::switches::on("KIRE_PARAM_SLOT_WEBS_OFF");
    let alone = |o: i64, w: u8| {
        (o < 0 || (param_slots && (4..0x1_0000).contains(&o)))
            && !list.iter().any(|&(o2, w2)| {
                (o2, w2) != (o, w) && o2 < o + w as i64 && o < o2 + w2.max(1) as i64
            })
            && !addressed.iter().any(|&a| a >= o && a < o + w as i64)
            && !f.escaped.contains(&o)
    };
    let mut fresh = f.slot_webs.keys().next().copied().unwrap_or(SLOT_WEBS);
    let mut made: Vec<(i64, i64, u16)> = Vec::new();
    for (o, w) in list.iter().copied().filter(|&(o, w)| alone(o, w)) {
        let l = Loc::Stack(o, w);
        let mut new: Vec<(i64, u16)> = Vec::new();
        split_loc_with(
            f,
            l,
            &|bi, si| f.blocks[bi].stmts[si].uses().contains(&l),
            &mut |k| {
                fresh -= 0x100;
                new.push((fresh, k));
                Loc::Stack(fresh, w)
            },
            &mut uses,
            &mut defs,
            o > 0,
        );
        made.extend(new.into_iter().map(|(n, k)| (n, o, k)));
    }
    // (One slot at more than one width from one offset: split by width.)
    if crate::switches::on("KIRE_SLOT_WIDTHS_ON") {
        let mut by_offset: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
        for &(o, w) in &list {
            by_offset.entry(o).or_default().push(w);
        }
        for (o, ws) in by_offset {
            if ws.len() < 2 || o >= 0 || f.escaped.contains(&o) {
                continue;
            }
            let Some(&top) = ws.iter().max() else { continue };
            let clear = !list.iter().any(|&(o2, w2)| o2 != o && o2 < o + top as i64 && o < o2 + w2.max(1) as i64)
                && !addressed.iter().any(|&a| a >= o && a < o + top as i64);
            if !clear {
                continue;
            }
            let mut ws = ws;
            ws.sort_unstable();
            split_slot_widths(
                f,
                o,
                &ws,
                &mut || {
                    fresh -= 0x100;
                    fresh
                },
                &mut made,
                &mut uses,
                &mut defs,
            );
        }
    }
    let to = |v: &[(Loc, Loc)], l: Loc| v.iter().find(|x| x.0 == l).map_or(l, |x| x.1);
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for (si, s) in b.stmts.iter_mut().enumerate() {
            let u = &uses[bi][si];
            if !u.is_empty() {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Loc(l) => Expr::Loc(to(u, l)),
                        x => x,
                    })
                });
                if let StmtKind::Asm { reads, .. } = &mut s.kind {
                    for l in reads.iter_mut() {
                        *l = to(u, *l);
                    }
                }
            }
            let d = &defs[bi][si];
            if !d.is_empty() {
                match &mut s.kind {
                    StmtKind::Assign(l, _) => *l = to(d, *l),
                    StmtKind::Call { ret, ret2, .. } => {
                        for l in ret.iter_mut().chain(ret2.iter_mut()) {
                            *l = to(d, *l);
                        }
                    }
                    StmtKind::Asm { writes, .. } => {
                        for l in writes.iter_mut() {
                            *l = to(d, *l);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if param_slots && !crate::switches::on("KIRE_ADDRESSED_PARAM_WEBS_OFF") {
        addressed_param_webs(f, &mut fresh, &mut made);
    }
    // The slots' webs, and which hold floating point values now (each web
    // by its own values).
    // (After those `slot_values_apart` found in the slot, and of one of
    // those: numbered on, `var_58_3`.)
    let mut last: BTreeMap<i64, u16> = BTreeMap::new();
    for &(slot, k) in f.slot_webs.values() {
        let m = last.entry(slot).or_default();
        *m = (*m).max(k);
    }
    // (And the slot itself read after all, by a call whose prototype has
    // arguments there the compiler left out: its own name is its own.
    // Clang's FreeBSD SQLite's `updateVirtualTable`.)
    let firsts: Vec<i64> = f.slot_webs.iter().filter(|(_, w)| w.1 == 0).map(|(&n, _)| n).collect();
    if !firsts.is_empty() {
        let mut plain: BTreeSet<i64> = BTreeSet::new();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            plain.extend(s.defs().into_iter().chain(s.uses()).filter_map(|l| match l {
                Loc::Stack(o, _) => Some(o),
                _ => None,
            }));
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x {
                        plain.insert(*o);
                    }
                });
            }
        }
        for n in firsts {
            let slot = f.slot_webs[&n].0;
            if plain.contains(&slot) {
                let m = last.entry(slot).or_default();
                *m += 1;
                f.slot_webs.insert(n, (slot, *m));
            }
        }
    }
    for (n, o, k) in made {
        let slot = f.slot_webs.get(&o).map_or(o, |w| w.0);
        let k = match last.get_mut(&slot) {
            Some(m) => {
                *m += 1;
                *m
            }
            None => k,
        };
        f.slot_webs.insert(n, (slot, k));
    }
    let webbed: BTreeSet<i64> = f
        .slot_webs
        .iter()
        .flat_map(|(n, (o, _))| [*n, *o])
        .collect();
    if !webbed.is_empty() {
        let mut floats: BTreeSet<i64> = BTreeSet::new();
        for b in &f.blocks {
            for s in &b.stmts {
                if let StmtKind::Assign(Loc::Stack(o, _), v) = &s.kind
                    && webbed.contains(o)
                    && v.is_float()
                {
                    floats.insert(*o);
                }
            }
        }
        f.float_slots.retain(|o| !webbed.contains(o));
        f.float_slots.extend(floats);
    }
}

/// 32-bit x86: a parameter's slot whose address is taken, which MSVC
/// reuses once the parameter is dead (`float default_value` in x86 SDL3's
/// `SDL_GetFloatProperty`, then `&default_value` passed for a pointer the
/// callee fills and reads as one): what it holds after that a variable of
/// its own (`default_value_2`), where every read sees only the parameter
/// or only what came after (by the paths into it), and the parameter is
/// dead wherever the address is taken (a callee given it can't read the
/// parameter through it). Change 670, `KIRE_ADDRESSED_PARAM_WEBS_OFF`.
fn any_expr(e: &Expr, p: &dyn Fn(&Expr) -> bool) -> bool {
    let mut hit = false;
    e.walk(&mut |x| {
        if p(x) {
            hit = true;
        }
    });
    hit
}

fn addressed_param_webs(f: &mut Func, fresh: &mut i64, made: &mut Vec<(i64, i64, u16)>) {
    // Per slot: the widths it is read and written at (as a location, or
    // through its address in a load or store), and whether its address is
    // used otherwise (passed, kept).
    let mut widths: BTreeMap<i64, BTreeSet<u8>> = BTreeMap::new();
    let mut escapes: BTreeSet<i64> = BTreeSet::new();
    let mut inner: BTreeSet<i64> = BTreeSet::new();
    let count = |e: &Expr, o: i64| -> (usize, usize) {
        // (Addresses of `o`, and those of them a load reads through.)
        let mut all = 0;
        let mut loads = 0;
        e.walk(&mut |x| match x {
            Expr::StackAddr(a) if *a == o => all += 1,
            Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(b) if b == o) => loads += 1,
            _ => {}
        });
        (all, loads)
    };
    let mut addr_slots: BTreeSet<i64> = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Stack(o, w) = l {
                    widths.entry(o).or_default().insert(w);
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::StackAddr(o) => {
                        addr_slots.insert(*o);
                    }
                    Expr::Load(a, w, _) => {
                        if let Expr::StackAddr(o) = **a {
                            widths.entry(o).or_default().insert(*w);
                        }
                    }
                    _ => {}
                });
            }
            if let StmtKind::Store(Expr::StackAddr(o), _, w) = &s.kind {
                widths.entry(*o).or_default().insert(*w);
            }
        }
    }
    for &o in &addr_slots {
        for b in &f.blocks {
            for s in &b.stmts {
                let (mut all, mut loads) = (0, 0);
                for e in s.exprs() {
                    let (a, l) = count(e, o);
                    all += a;
                    loads += l;
                }
                let store = usize::from(matches!(&s.kind, StmtKind::Store(Expr::StackAddr(x), ..) if *x == o));
                if all > loads + store {
                    escapes.insert(o);
                }
            }
        }
        // (An address into its bytes, not at its start: left alone.)
        if addr_slots.iter().any(|&a| a != o && a > o - 8 && a < o + 8) {
            inner.insert(o);
        }
    }
    let starts: Vec<i64> = widths.keys().copied().collect();
    for o in escapes {
        if !(4..0x1_0000).contains(&o) || inner.contains(&o) || f.slot_webs.values().any(|(x, _)| *x == o) {
            continue;
        }
        let Some(ws) = widths.get(&o) else { continue };
        if ws.len() != 1 {
            continue;
        }
        let Some(&w) = ws.iter().next() else { continue };
        if starts.iter().any(|&x| x != o && x < o + w as i64 && o < x + 8) {
            continue;
        }
        let l = Loc::Stack(o, w);
        // (The parameter's value as it came in, read where a later value
        // may be there, or a jump on to another function, whose arguments
        // the slots are: left as it is. cl x86 SQLite's `unicodeFunc`
        // passes the slot on to `vdbeReleaseAndSetInt64` with `jmp`, the
        // call reading the parameter where the later value was.)
        let pidx = f
            .params
            .iter()
            .position(|(pl, _)| matches!(pl, Loc::Stack(x, _) if *x == o))
            .map(|i| i as u32);
        let as_param = |s: &Stmt| {
            pidx.is_some_and(|i| {
                !matches!(&s.kind, StmtKind::Assign(_, Expr::Param(j, _)) if *j == i)
                    && s.exprs().iter().any(|e| any_expr(e, &|x| matches!(x, Expr::Param(j, _) if *j == i)))
            }) || matches!(&s.kind, StmtKind::Call { tail: true, .. })
        };
        let reads = |s: &Stmt| {
            s.uses().contains(&l)
                || s.exprs().iter().any(|e| any_expr(e, &|x| matches!(x, Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(b) if b == o))))
        };
        let writes = |s: &Stmt| {
            s.defs().contains(&l) || matches!(&s.kind, StmtKind::Store(Expr::StackAddr(x), ..) if *x == o)
        };
        let escape = |s: &Stmt| {
            let (mut all, mut loads) = (0, 0);
            for e in s.exprs() {
                let (a, l) = count(e, o);
                all += a;
                loads += l;
            }
            all > loads + usize::from(matches!(&s.kind, StmtKind::Store(Expr::StackAddr(x), ..) if *x == o))
        };
        // (Whether the parameter, and whether a later value, may reach each
        // block's start: from the entry, the parameter alone.)
        let n = f.blocks.len();
        let mut into: Vec<(bool, bool)> = vec![(false, false); n];
        into[0] = (true, false);
        let step = |s: &Stmt, st: (bool, bool)| -> (bool, bool) {
            if escape(s) || writes(s) { (false, true) } else { st }
        };
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 64 {
            changed = false;
            rounds += 1;
            for bi in 0..n {
                let mut st = into[bi];
                for s in &f.blocks[bi].stmts {
                    st = step(s, st);
                }
                for &t in &f.blocks[bi].succs {
                    let e = &mut into[t];
                    let m = (e.0 || st.0, e.1 || st.1);
                    if m != *e {
                        *e = m;
                        changed = true;
                    }
                }
            }
        }
        // A read seeing both, or the address taken while the parameter may
        // live: left as it is.
        // (Each with whether what it reads is the later value: `defaultValue
        // = defaultValue`, the parameter copied into its own slot, reads
        // the parameter and writes the later one; renaming both had read
        // the later one unset, cl x86 tinyxml2's `IntAttribute`.)
        let mut later: Vec<(usize, usize, bool)> = Vec::new();
        let mut ok = true;
        let mut entry_read = false;
        'blocks: for (bi, &start) in into.iter().enumerate().take(n) {
            let mut st = start;
            for (si, s) in f.blocks[bi].stmts.iter().enumerate() {
                let r = reads(s);
                let esc = escape(s);
                if (r && st.0 && st.1) || (esc && st.0) || (st.1 && as_param(s)) {
                    ok = false;
                    break 'blocks;
                }
                if r && st.0 {
                    entry_read = true;
                }
                if (r && st.1) || esc || writes(s) {
                    later.push((bi, si, (r && st.1) || esc));
                }
                st = step(s, st);
            }
        }
        if !ok || later.is_empty() || !entry_read {
            continue;
        }
        *fresh -= 0x100;
        let to = Loc::Stack(*fresh, w);
        let nf = *fresh;
        for (bi, si, uses) in later {
            let s = &mut f.blocks[bi].stmts[si];
            if uses {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Loc(y) if y == l => Expr::Loc(to),
                        Expr::StackAddr(a) if a == o => Expr::StackAddr(nf),
                        x => x,
                    })
                });
            }
            match &mut s.kind {
                StmtKind::Assign(d, _) if *d == l => *d = to,
                StmtKind::Store(Expr::StackAddr(a), ..) if *a == o => *a = nf,
                StmtKind::Call { ret, ret2, .. } => {
                    for r in ret.iter_mut().chain(ret2.iter_mut()) {
                        if *r == l {
                            *r = to;
                        }
                    }
                }
                _ => {}
            }
        }
        if f.escaped.contains(&o) {
            f.escaped.insert(nf);
        }
        made.push((nf, o, 1));
    }
}

/// One stack area holding two objects in two branches: the compiler gave
/// a `WNDCLASSEXA` and, 8 bytes in, a `WNDCLASSA` the same bytes, one for
/// each branch (`if (new) RegisterClassExA(&wc); else
/// RegisterClassA(&wc2);`). Both are passed to callees that say what they
/// are; the second's bytes, where only its own branch reaches them, get
/// offsets of their own (`SHARED_OBJECTS`), so each branch prints as its
/// own struct, not the second's fields as the first's.
pub fn shared_objects(f: &mut Func, ctx: &super::Ctx) {
    if f.blocks.is_empty() || crate::switches::on("KIRE_SHARED_STACK_OFF") {
        return;
    }
    let env = ctx.types.borrow().clone();
    // Objects passed: offset -> (size, the blocks passing it).
    let mut objs: std::collections::BTreeMap<i64, (i64, BTreeSet<usize>)> = Default::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            let mut look = |c: &Callee, args: &[Expr]| {
                let Some(p) = ctx.callee_proto(c) else { return };
                for (a, pp) in args.iter().zip(&p.params) {
                    let Expr::StackAddr(o) = a else { continue };
                    let Some(t) = pp.ty.pointee.as_deref() else {
                        continue;
                    };
                    if let Some(r) = env.record_of(t)
                        && r.size > 0
                    {
                        let e = objs.entry(*o).or_insert((0, BTreeSet::new()));
                        e.0 = e.0.max(r.size as i64);
                        e.1.insert(bi);
                    }
                }
            };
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
    }
    if objs.len() < 2 {
        return;
    }
    // What each block reaches (itself only through a loop).
    let n = f.blocks.len();
    let reach: Vec<BTreeSet<usize>> = (0..n)
        .map(|b| {
            let mut seen = BTreeSet::new();
            let mut todo: Vec<usize> = f.blocks[b].succs.clone();
            while let Some(x) = todo.pop() {
                if x < n && seen.insert(x) {
                    todo.extend(f.blocks[x].succs.iter().copied());
                }
            }
            seen
        })
        .collect();
    // The blocks on an object's paths: those passing it, those before
    // them and those after.
    let own = |passing: &BTreeSet<usize>| -> BTreeSet<usize> {
        (0..n)
            .filter(|&b| {
                passing.contains(&b)
                    || passing
                        .iter()
                        .any(|&p| reach[b].contains(&p) || reach[p].contains(&b))
            })
            .collect()
    };
    // The blocks touching each offset range.
    let touches = |s: &Stmt, lo: i64, hi: i64| -> bool {
        let mut hit = s
            .defs()
            .into_iter()
            .chain(s.uses())
            .any(|l| matches!(l, Loc::Stack(o, w) if o < hi && lo < o + w.max(1) as i64));
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::StackAddr(o) = x
                    && (lo..hi).contains(o)
                {
                    hit = true;
                }
            });
        }
        hit
    };
    let list: Vec<(i64, i64, BTreeSet<usize>)> =
        objs.into_iter().map(|(o, (z, b))| (o, z, b)).collect();
    let mut moved: Vec<(i64, i64, BTreeSet<usize>)> = Vec::new();
    for (i, (o1, z1, b1)) in list.iter().enumerate() {
        for (o2, z2, b2) in &list[i + 1..] {
            // (The second starts inside the first.)
            if *o2 >= o1 + z1 || moved.iter().any(|m| m.0 == *o2 || m.0 == *o1) {
                continue;
            }
            let (own1, own2) = (own(b1), own(b2));
            let (lo, hi) = (*o2, o2 + z2);
            let mut only2 = BTreeSet::new();
            let mut ok = true;
            for (bi, b) in f.blocks.iter().enumerate() {
                if !b.stmts.iter().any(|s| touches(s, lo, hi)) {
                    continue;
                }
                match (own1.contains(&bi), own2.contains(&bi)) {
                    (false, true) => {
                        only2.insert(bi);
                    }
                    (true, false) => {}
                    _ => ok = false,
                }
            }
            // (Each used in a branch of its own, the second's bytes only
            // whole inside its range.)
            if ok && !only2.is_empty() {
                let whole = only2.iter().all(|&bi| {
                    f.blocks[bi].stmts.iter().all(|s| {
                        s.defs().into_iter().chain(s.uses()).all(|l| match l {
                            Loc::Stack(o, w) if o < hi && lo < o + w.max(1) as i64 => {
                                o >= lo && o + w as i64 <= hi
                            }
                            _ => true,
                        })
                    })
                });
                if whole {
                    moved.push((*o2, *z2, only2));
                }
            }
        }
    }
    for (o, z, blocks) in moved {
        let base = SHARED_OBJECTS - 0x1000 * (f.shared_objects.len() as i64 + 1);
        f.shared_objects.insert(base, o);
        let to = |x: i64| {
            if (o..o + z).contains(&x) {
                base + (x - o)
            } else {
                x
            }
        };
        for bi in blocks {
            for s in f.blocks[bi].stmts.iter_mut() {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::StackAddr(a) => Expr::StackAddr(to(a)),
                        Expr::Loc(Loc::Stack(a, w)) => Expr::Loc(Loc::Stack(to(a), w)),
                        x => x,
                    })
                });
                let fix = |l: &mut Loc| {
                    if let Loc::Stack(a, _) = l {
                        *a = to(*a);
                    }
                };
                match &mut s.kind {
                    StmtKind::Assign(l, _) => fix(l),
                    StmtKind::Call { ret, ret2, .. } => {
                        ret.iter_mut().chain(ret2.iter_mut()).for_each(fix);
                    }
                    StmtKind::Asm { reads, writes, .. } => {
                        reads.iter_mut().chain(writes.iter_mut()).for_each(fix);
                    }
                    _ => {}
                }
            }
        }
        if f.escaped.contains(&o) {
            f.escaped.insert(base);
        }
    }
}

/// Where the offsets of objects sharing another's stack bytes start (see
/// `shared_objects`), far below the frame and apart from slots' webs.
pub const SHARED_OBJECTS: i64 = -0x2000_0000;

/// Where the offsets of stack slots' webs start (see `variables`), far
/// below any frame.
pub const SLOT_WEBS: i64 = -0x4000_0000;

/// For each statement of each block: (register, what it becomes).
type Renames = Vec<Vec<Vec<(Loc, Loc)>>>;

/// A set of registers.
#[derive(Default, Clone, Copy)]
struct RegSet([u64; 4]);

impl RegSet {
    fn insert(&mut self, r: u8) {
        self.0[r as usize / 64] |= 1 << (r % 64);
    }
    fn contains(&self, r: u8) -> bool {
        self.0[r as usize / 64] & (1 << (r % 64)) != 0
    }
}

/// How a statement writes the register.
#[derive(Clone, Copy, PartialEq)]
enum Def {
    No,
    /// A value given to it (renamed with its web).
    Value,
    /// Changed by a call it doesn't preserve (left as is).
    Clobber,
}

fn def_kind(s: &Stmt, l: Loc) -> Def {
    match &s.kind {
        StmtKind::Assign(x, _) if *x == l => Def::Value,
        StmtKind::Call {
            ret,
            ret2,
            clobbers,
            ..
        } => {
            if *ret == Some(l) || *ret2 == Some(l) {
                Def::Value
            } else if clobbers.contains(&l) {
                Def::Clobber
            } else {
                Def::No
            }
        }
        StmtKind::Asm { writes, .. } if writes.contains(&l) => Def::Value,
        _ => Def::No,
    }
}

/// Does the statement compute the register's new value from its old one
/// (`rbx = rbx + 8`, a partial write)? Then they are one variable.
fn self_update(s: &Stmt, l: Loc) -> bool {
    match &s.kind {
        // (A byte read through the old value, `mov al, [eax+8]` once its
        // kept bits are found dead: a new value, a byte, not an update of
        // the pointer it was read through; its own variable,
        // `uint8_t al = *(uint8_t*)(eax + 8) & 15`. Change 533,
        // `KIRE_BYTE_THROUGH_SAME`.)
        StmtKind::Assign(x, e)
            if *x == l
                && matches!(e, Expr::Zext(_, 1 | 2, _))
                && only_in_addresses(e, l)
                && !crate::switches::on("KIRE_BYTE_THROUGH_SAME") =>
        {
            false
        }
        // (The `double` there as a `float`, `cvtsd2ss xmm5, xmm5`: a value
        // of another type, whose bits C that compiles took from the
        // `double` it was kept in. Dear ImGui's `ScaleRatioFromValueT<double,
        // double, double>`. Change 1050, `KIRE_CONVERTED_SAME_VARIABLE`.)
        StmtKind::Assign(x, Expr::FloatToFloat(..))
            if *x == l && matches!(l, Loc::Reg(_)) && !crate::switches::on("KIRE_CONVERTED_SAME_VARIABLE") =>
        {
            false
        }
        // (Anything read through the old value, `r3 = r3->pLeft`: another
        // value, often of another type, `r3_2`, unless a loop goes round
        // with it, which joins the two (`p = p->next`). Change 990,
        // `KIRE_LOAD_THROUGH_SAME`.)
        StmtKind::Assign(x, e)
            if *x == l
                && matches!(l, Loc::Reg(_))
                && !matches!(e, Expr::Load(_, _, true))
                && only_in_addresses(e, l)
                && !crate::switches::on("KIRE_LOAD_THROUGH_SAME") =>
        {
            false
        }
        // (A stack slot converted in place between integer and floating
        // point, x87's `fild [slot]; fstp [slot]`: a new value of another
        // type, not an update; `window_3 = (float)window_2`, the int and
        // the float apart, in x86 SDL3's `ConstrainMousePosition`. Change
        // 640, `KIRE_SLOT_CONVERT_SAME`.)
        StmtKind::Assign(x, e)
            if *x == l
                && matches!(l, Loc::Stack(..))
                && converts(e)
                && !crate::switches::on("KIRE_SLOT_CONVERT_SAME") =>
        {
            false
        }
        StmtKind::Assign(x, e) if *x == l => e.count_loc(l) > 0,
        StmtKind::Asm { reads, writes, .. } => reads.contains(&l) && writes.contains(&l),
        _ => false,
    }
}

/// Integer to floating point or back, at the top (past width changes).
fn converts(e: &Expr) -> bool {
    match e {
        Expr::FloatToFloat(a, ..) => converts(a),
        Expr::IntToFloat(..) | Expr::FloatToInt(..) => true,
        _ => false,
    }
}

fn find(p: &mut [u32], mut x: u32) -> u32 {
    while p[x as usize] != x {
        p[x as usize] = p[p[x as usize] as usize];
        x = p[x as usize];
    }
    x
}

fn union(p: &mut [u32], a: u32, b: u32) {
    let (a, b) = (find(p, a), find(p, b));
    // The smaller number is the root: the web keeps its first definition.
    if a < b {
        p[b as usize] = a;
    } else if b < a {
        p[a as usize] = b;
    }
}

fn split(f: &Func, r: u8, reads: &[Vec<RegSet>], uses: &mut Renames, defs_to: &mut Renames) {
    split_loc(
        f,
        Loc::Reg(r),
        &|bi, si| reads[bi][si].contains(r),
        &mut |k| Loc::Web(r, k),
        uses,
        defs_to,
    );
}

/// Split one location (a register, a stack slot) into its webs: the
/// first keeps the location, the others get `web(k)` (k from 1).
fn split_loc(
    f: &Func,
    reg: Loc,
    reads_at: &dyn Fn(usize, usize) -> bool,
    web: &mut dyn FnMut(u16) -> Loc,
    uses: &mut Renames,
    defs_to: &mut Renames,
) -> usize {
    split_loc_with(f, reg, reads_at, web, uses, defs_to, false)
}

/// `split_loc`, the value on entry's web keeping the location when
/// `entry_first` (a parameter's slot: the parameter keeps its name).
fn split_loc_with(
    f: &Func,
    reg: Loc,
    reads_at: &dyn Fn(usize, usize) -> bool,
    web: &mut dyn FnMut(u16) -> Loc,
    uses: &mut Renames,
    defs_to: &mut Renames,
    entry_first: bool,
) -> usize {
    // The definitions: 0 is the value on entry, then each statement that
    // writes the register, in block order.
    let mut defs: Vec<(usize, usize, Def)> = vec![(0, 0, Def::No)];
    let mut last: Vec<Option<u32>> = vec![None; f.blocks.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            let d = def_kind(s, reg);
            if d != Def::No {
                last[bi] = Some(defs.len() as u32);
                defs.push((bi, si, d));
            }
        }
    }
    if defs.len() <= 2 && !(entry_first && defs.len() == 2) {
        // Defined once at most: one value (with the entry's).
        return 1;
    }
    let nd = defs.len();
    let nb = f.blocks.len();
    // Where the register is live on entry to a block (read before it is
    // written, there or after).
    let mut exposed = vec![false; nb];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if reads_at(bi, si) {
                exposed[bi] = true;
                break;
            }
            if def_kind(s, reg) != Def::No {
                break;
            }
        }
    }
    let mut live = exposed.clone();
    loop {
        let mut changed = false;
        for bi in (0..nb).rev() {
            if live[bi] || last[bi].is_some() {
                continue;
            }
            if f.blocks[bi].succs.iter().any(|&t| t < nb && live[t]) {
                live[bi] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // The values: 0 on entry, 1.. the definitions, then the value on entry
    // to each block. A block's value on entry is the value at the end of
    // each block before it, where the register is live; a definition from
    // the register's own value is that value too.
    let n = nd + nb;
    let in_of = |bi: usize| (nd + bi) as u32;
    let mut parent: Vec<u32> = (0..n as u32).collect();
    // (A landing pad is entered from the call it protects, with what the
    // register held there, when the call keeps it: `rbx_2 = p + 8; try {
    // ... } catch (...) { operator delete(r12, rbx); }`, its `rbx` a value
    // nothing had set. Change 1095, `KIRE_PAD_VALUES_APART`.)
    let mut from_call: HashMap<(usize, usize), Vec<usize>> = HashMap::default();
    let mut entered = vec![false; nb];
    // (Not in those the exception itself comes in.)
    if !f.entry_seeds.is_empty()
        && !super::passes::given_to_pad(f.conv, &reg)
        && !crate::switches::on("KIRE_PAD_VALUES_APART")
    {
        for (&pad, &p) in &f.entry_seeds {
            let Some(pi) = f.index_of(pad).filter(|&i| live[i]) else { continue };
            for (bi, b) in f.blocks.iter().enumerate() {
                for (si, s) in b.stmts.iter().enumerate() {
                    if matches!(s.kind, StmtKind::Call { .. }) && s.addrs.contains(&p) && def_kind(s, reg) == Def::No {
                        from_call.entry((bi, si)).or_default().push(pi);
                        entered[pi] = true;
                    }
                }
            }
        }
    }
    // For each statement reading the register: the value it reads.
    let mut use_def: Vec<Vec<Option<u32>>> = Vec::with_capacity(nb);
    let mut ends: Vec<u32> = Vec::with_capacity(nb);
    let mut next = 1u32;
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut cur = in_of(bi);
        if live[bi] && (bi == 0 || b.preds.is_empty() && !entered[bi]) {
            union(&mut parent, cur, 0);
        }
        let mut ud = vec![None; b.stmts.len()];
        for (si, s) in b.stmts.iter().enumerate() {
            if reads_at(bi, si) {
                ud[si] = Some(cur);
            }
            for &pi in from_call.get(&(bi, si)).into_iter().flatten() {
                union(&mut parent, in_of(pi), cur);
            }
            if def_kind(s, reg) != Def::No {
                let d = next;
                next += 1;
                if self_update(s, reg) {
                    union(&mut parent, d, cur);
                }
                cur = d;
            }
        }
        use_def.push(ud);
        ends.push(cur);
    }
    // (Not from code nothing runs into code that runs, as in `ssa`'s graph:
    // after AArch64 Lua's `luaL_typeerror` in `luaB_coresume`, `x19` is
    // the coroutine, and joined with the count returned made that count a
    // `lua_State*`.)
    let runs = super::ssa::ways_in(f);
    for (bi, b) in f.blocks.iter().enumerate() {
        for &t in &b.succs {
            let dead = runs.as_ref().is_some_and(|r| !r[bi] && t < nb && r[t]);
            if t < nb && live[t] && !dead {
                union(&mut parent, ends[bi], in_of(t));
            }
        }
    }
    // Number the webs that appear (by their first definition) and the
    // location each one gets.
    // (Values a call leaves that nothing reads aren't shown, nor counted.)
    let mut seen: Vec<u32> = Vec::new();
    for (d, def) in defs.iter().enumerate().skip(1) {
        if def.2 == Def::Value {
            seen.push(find(&mut parent, d as u32));
        }
    }
    for ud in &use_def {
        for d in ud.iter().flatten() {
            seen.push(find(&mut parent, *d));
        }
    }
    seen.sort_unstable();
    seen.dedup();
    // (A parameter's slot: the parameter, the value on entry, keeps the
    // location, and when nothing reads it from there every value the slot
    // is given is a variable of its own: `window = esi` in x86 SDL3's
    // `ConstrainMousePosition`, the parameter read into ecx before.)
    let mut first = 1;
    if entry_first {
        let e = find(&mut parent, 0);
        if let Some(i) = seen.iter().position(|&r| r == e) {
            let r = seen.remove(i);
            seen.insert(0, r);
        } else if !seen.is_empty() {
            first = 0;
        }
    }
    if seen.len() <= first {
        return 1;
    }
    let mut loc_of = vec![reg; n];
    for (k, root) in seen.iter().enumerate() {
        if k >= first {
            loc_of[*root as usize] = web((k + 1 - first) as u16);
        }
    }
    let mut at = |d: u32| loc_of[find(&mut parent, d) as usize];
    // What changes: the uses, and the definitions.
    let mut d = 1u32;
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Some(u) = use_def[bi][si] {
                let to = at(u);
                if to != reg {
                    uses[bi][si].push((reg, to));
                }
            }
            let kind = def_kind(s, reg);
            if kind == Def::No {
                continue;
            }
            let to = at(d);
            d += 1;
            if kind == Def::Value && to != reg {
                defs_to[bi][si].push((reg, to));
            }
        }
    }
    seen.len()
}

/// One stack slot used at more than one width from the same offset
/// (`*(int32_t*)&var_78 = r9d` here, `var_78 = rax` there: a spill slot
/// holding a 32-bit value, then a 64-bit one), nothing else overlapping it,
/// its address not taken: its values, as `split_loc` finds a location's.
/// `def_of` gives a statement's write of the slot (its width, whether a
/// value), `read_of` the widths it reads. Each value's width, or `None`
/// where it mixes widths (a 4-byte write read as 8 bytes, the value on
/// entry, a call's clobber). Change 582, `KIRE_SLOT_WIDTHS_ON` (off by
/// default since 584).
pub(crate) struct SlotValues {
    parent: Vec<u32>,
    use_def: Vec<Vec<Option<u32>>>,
    /// Per root: its width when one.
    pub width: Vec<Option<u8>>,
    pub roots: Vec<u32>,
}

impl SlotValues {
    pub(crate) fn mixed(&self) -> bool {
        self.roots.iter().any(|&r| self.width[r as usize].is_none())
    }
}

pub(crate) fn slot_values(
    f: &Func,
    def_of: &dyn Fn(&Stmt) -> Option<(u8, bool)>,
    read_of: &dyn Fn(&Stmt) -> Vec<u8>,
) -> Option<SlotValues> {
    let nb = f.blocks.len();
    let mut nd = 1usize;
    let mut last: Vec<Option<u32>> = vec![None; nb];
    for (bi, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            if def_of(s).is_some() {
                last[bi] = Some(nd as u32);
                nd += 1;
            }
        }
    }
    if nd <= 2 {
        return None;
    }
    let mut exposed = vec![false; nb];
    for (bi, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            if !read_of(s).is_empty() {
                exposed[bi] = true;
                break;
            }
            if def_of(s).is_some() {
                break;
            }
        }
    }
    let mut live = exposed.clone();
    loop {
        let mut changed = false;
        for bi in (0..nb).rev() {
            if live[bi] || last[bi].is_some() {
                continue;
            }
            if f.blocks[bi].succs.iter().any(|&t| t < nb && live[t]) {
                live[bi] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let n = nd + nb;
    let in_of = |bi: usize| (nd + bi) as u32;
    let mut parent: Vec<u32> = (0..n as u32).collect();
    let mut use_def: Vec<Vec<Option<u32>>> = Vec::with_capacity(nb);
    let mut ends: Vec<u32> = Vec::with_capacity(nb);
    let mut def_w: Vec<(u32, u8, bool)> = Vec::new();
    let mut next = 1u32;
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut cur = in_of(bi);
        if live[bi] && (bi == 0 || b.preds.is_empty()) {
            union(&mut parent, cur, 0);
        }
        let mut ud = vec![None; b.stmts.len()];
        for (si, s) in b.stmts.iter().enumerate() {
            let reads = read_of(s);
            if !reads.is_empty() {
                ud[si] = Some(cur);
            }
            if let Some((w, value)) = def_of(s) {
                let d = next;
                next += 1;
                // (A write from the slot's own value, or reading it at
                // another width: one value with what it read.)
                if !reads.is_empty() {
                    union(&mut parent, d, cur);
                }
                def_w.push((d, w, value));
                cur = d;
            }
        }
        use_def.push(ud);
        ends.push(cur);
    }
    for (bi, b) in f.blocks.iter().enumerate() {
        for &t in &b.succs {
            if t < nb && live[t] {
                union(&mut parent, ends[bi], in_of(t));
            }
        }
    }
    let mut width: Vec<Option<u8>> = vec![None; n];
    let mut seen = vec![false; n];
    let mut bad = vec![false; n];
    let mut note = |parent: &mut Vec<u32>, d: u32, w: u8, ok: bool| {
        let r = find(parent, d) as usize;
        if !ok {
            bad[r] = true;
        }
        if !seen[r] {
            seen[r] = true;
            width[r] = Some(w);
        } else if width[r] != Some(w) {
            bad[r] = true;
        }
    };
    note(&mut parent, 0, 0, false);
    for &(d, w, value) in &def_w {
        note(&mut parent, d, w, value);
    }
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Some(u) = use_def[bi][si] {
                for w in read_of(s) {
                    note(&mut parent, u, w, true);
                }
            }
        }
    }
    let mut roots: Vec<u32> = Vec::new();
    for d in 0..n as u32 {
        let r = find(&mut parent, d);
        if r == d && seen[r as usize] {
            roots.push(r);
        }
    }
    for &r in &roots {
        if bad[r as usize] {
            width[r as usize] = None;
        }
    }
    // (The value on entry: a web only when something reads it.)
    let r0 = find(&mut parent, 0);
    let read0 = use_def.iter().flatten().flatten().any(|&u| find(&mut parent, u) == r0);
    if !read0 && !def_w.iter().any(|&(d, _, _)| find(&mut parent, d) == r0) {
        roots.retain(|&r| r != r0);
    }
    Some(SlotValues { parent, use_def, width, roots })
}

/// The slot's values (`slot_values`), each of one width, as slots of their
/// own but the first (`var_78_2`).
fn split_slot_widths(
    f: &Func,
    o: i64,
    widths: &[u8],
    fresh: &mut dyn FnMut() -> i64,
    made: &mut Vec<(i64, i64, u16)>,
    uses: &mut Renames,
    defs_to: &mut Renames,
) {
    let locs: Vec<Loc> = widths.iter().map(|&w| Loc::Stack(o, w)).collect();
    let def_of = |s: &Stmt| -> Option<(u8, bool)> {
        locs.iter().find_map(|&l| match def_kind(s, l) {
            Def::No => None,
            d => Some((if let Loc::Stack(_, w) = l { w } else { 0 }, d == Def::Value)),
        })
    };
    let read_of = |s: &Stmt| -> Vec<u8> {
        let u = s.uses();
        widths.iter().copied().filter(|&w| u.contains(&Loc::Stack(o, w))).collect()
    };
    let Some(mut v) = slot_values(f, &def_of, &read_of) else {
        return;
    };
    if v.mixed() {
        return;
    }
    let mut new_of: Vec<Option<i64>> = vec![None; v.parent.len()];
    let mut k = 0u16;
    for &r in v.roots.iter().skip(1) {
        k += 1;
        let at = fresh();
        new_of[r as usize] = Some(at);
        made.push((at, o, k));
    }
    if k == 0 {
        return;
    }
    let mut d = 1u32;
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Some(u) = v.use_def[bi][si]
                && let Some(at) = new_of[find(&mut v.parent, u) as usize]
            {
                for w in read_of(s) {
                    uses[bi][si].push((Loc::Stack(o, w), Loc::Stack(at, w)));
                }
            }
            if let Some((w, value)) = def_of(s) {
                if let Some(at) = new_of[find(&mut v.parent, d) as usize]
                    && value
                {
                    defs_to[bi][si].push((Loc::Stack(o, w), Loc::Stack(at, w)));
                }
                d += 1;
            }
        }
    }
}

/// The slots a register's worth is kept in at one width here and another
/// there (`var_70 = rdx` for a pointer, `*(int32_t*)&var_70 = r8d` for a
/// number later on): each of their values, from its writes to its last
/// reads, in a place of its own from the start, so nothing after this
/// takes the bytes of one for the other's. A value written at 8 bytes and
/// read only at 4 is a 4-byte one. Left alone: a slot anything else
/// overlaps or whose address (or one the bytes may be reached from) is
/// taken, floats, a variable debug information describes, a value some
/// write gives only a part of, and what nothing here reads (an argument
/// for a call). Change 1000, `KIRE_SLOT_VALUES_TOGETHER`.
pub(super) fn slot_values_apart(f: &mut Func) {
    if f.frame_shared || f.big_endian || crate::switches::on("KIRE_SLOT_VALUES_TOGETHER") {
        return;
    }
    // What is read and written, and how.
    let mut access: BTreeMap<i64, BTreeSet<u8>> = BTreeMap::new();
    let mut escaped: BTreeSet<i64> = BTreeSet::new();
    let mut floats: BTreeSet<i64> = BTreeSet::new();
    let mut others: BTreeSet<i64> = BTreeSet::new();
    let mut low = 0;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Store(Expr::StackAddr(o), v, w) = &s.kind {
            access.entry(*o).or_default().insert(*w);
            if v.is_float() {
                floats.insert(*o);
            } else if !matches!(v, Expr::Const(..)) {
                others.insert(*o);
            }
            super::passes::scan(v, &mut access, &mut low, &mut escaped);
        } else {
            for e in s.exprs() {
                super::passes::scan(e, &mut access, &mut low, &mut escaped);
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Load(a, _, true) = x
                    && let Expr::StackAddr(o) = **a
                {
                    floats.insert(o);
                }
            });
        }
        // (A slot already a variable, a call's result: with these.)
        for l in s.defs().into_iter().chain(s.uses()) {
            if let Loc::Stack(o, w) = l {
                escaped.insert(o);
                access.entry(o).or_default().insert(w);
            }
        }
    }
    // The variables debug information gives; the bytes an address taken may
    // be used for: those of the variable it is in, else all above it.
    let locals = f.proto.as_ref().map(|p| &p.locals[..]).unwrap_or_default();
    let spans: Vec<(i64, i64)> = locals
        .iter()
        .filter_map(|l| {
            let o = super::local_place(f, l)?;
            Some((o, o + i64::from(l.ty.size.max(1))))
        })
        .collect();
    if let Some(&low) = escaped.first()
        && access.first_key_value().is_none_or(|(&o, _)| o >= low)
        && !crate::switches::on("KIRE_FRAME_BOTTOM_TAKEN")
        && bottom_only_a_base(f, low, !spans.is_empty() && !spans.iter().any(|&(a, b)| a <= low && low < b))
    {
        escaped.remove(&low);
    }
    let mut reach: Vec<(i64, i64)> = Vec::new();
    for &e in &escaped {
        let own: Vec<(i64, i64)> = spans.iter().copied().filter(|&(a, b)| a <= e && e < b).collect();
        if own.is_empty() {
            reach.push((e, i64::MAX));
        }
        reach.extend(own);
    }
    let meets = |a: i64, b: i64, v: &[(i64, i64)]| v.iter().any(|&(c, d)| c < b && a < d);
    let mut at = f.slot_webs.keys().next().copied().unwrap_or(SLOT_WEBS);
    for (&o, ws) in &access {
        let top = i64::from(ws.iter().copied().max().unwrap_or(0));
        // (One width, but floats and other numbers in turn. Change 1008.)
        let both = floats.contains(&o) && others.contains(&o) && !crate::switches::on("KIRE_FRAME_BOTTOM_TAKEN");
        if ws.len() < 2 && !both
            || o >= 0
            || o <= SHARED_OBJECTS
            || !ws.iter().all(|w| matches!(w, 1 | 2 | 4 | 8))
            // (Floats with x87, whose spills are all `double`s, are one
            // variable still. Since change 1003 elsewhere a `long` and
            // then a `float` are two, `KIRE_FLOAT_VALUES_TOGETHER`.)
            || (floats.contains(&o)
                && (matches!(
                    f.conv,
                    super::Conv::Cdecl32 | super::Conv::Aapcs32 | super::Conv::O32 | super::Conv::RiscV32
                ) || crate::switches::on("KIRE_FLOAT_VALUES_TOGETHER")))
            || access.range(o - 64..o + top).any(|(&o2, ws2)| o2 != o && ws2.iter().any(|&w2| o2 + i64::from(w2) > o))
            || meets(o, o + top, &reach)
            || meets(o, o + top, &spans)
        {
            continue;
        }
        let Some(v) = values_of_slot(f, o) else { continue };
        let mut moved: BTreeMap<u32, (i64, u8)> = BTreeMap::new();
        for (k, (&root, &w)) in v.width.iter().enumerate() {
            at -= 0x100;
            moved.insert(root, (at, w));
            // (The first by the slot's own name, when all of them move.)
            f.slot_webs.insert(at, (o, k as u16 + u16::from(v.others)));
        }
        for (bi, b) in f.blocks.iter_mut().enumerate() {
            for (si, s) in b.stmts.iter_mut().enumerate() {
                if let Some(&(to, w)) = v.read[bi][si].and_then(|r| moved.get(&r)) {
                    s.map_exprs(&mut |e| {
                        e.map(&mut |x| match x {
                            Expr::Load(a, r, fl) if matches!(*a, Expr::StackAddr(o2) if o2 == o) => {
                                let whole = |fl| Expr::Load(Box::new(Expr::StackAddr(to)), w, fl);
                                if r == w {
                                    whole(fl)
                                } else if fl {
                                    Expr::Bits(Box::new(whole(false)), r, true)
                                } else {
                                    Expr::Trunc(Box::new(whole(false)), r)
                                }
                            }
                            x => x,
                        })
                    });
                }
                if let Some(&(to, w)) = v.written[bi][si].and_then(|r| moved.get(&r))
                    && let StmtKind::Store(a, x, sw) = &mut s.kind
                {
                    *a = Expr::StackAddr(to);
                    if *sw != w {
                        let old = std::mem::replace(x, Expr::Const(0, w));
                        *x = match old {
                            Expr::Const(k, _) => Expr::Const(super::ir::mask(k, w), w),
                            // (Two floats, only the first read.)
                            old if old.is_float() => Expr::Bits(Box::new(old), w, true),
                            old => Expr::Trunc(Box::new(old), w),
                        };
                        *sw = w;
                    }
                }
            }
        }
    }
}

/// Whether the frame's lowest address is only one part of others and none
/// of a variable: what an `alloca` counts down from (`sub rcx, rax` with
/// `rcx` the stack pointer: below the frame), and, `indexed` (debug
/// information says no variable is there), a base an index is added to, the
/// array's own place added by a later instruction (`lea rcx, [rsp+rax*8]`,
/// then `[rcx+0xb8]`; clang's Opus' `silk_burg_modified_FLP`). Change 1008,
/// `KIRE_FRAME_BOTTOM_TAKEN`.
fn bottom_only_a_base(f: &Func, low: i64, indexed: bool) -> bool {
    let is_low = |e: &Expr| matches!(e, Expr::StackAddr(o) if *o == low);
    let index = |e: &Expr| {
        let mut any = false;
        e.walk(&mut |x| any |= matches!(x, Expr::Loc(_) | Expr::Load(..)));
        any
    };
    fn count(e: &Expr, p: &dyn Fn(&Expr) -> bool) -> usize {
        let mut n = 0;
        e.walk(&mut |x| n += usize::from(p(x)));
        n
    }
    f.blocks.iter().all(|b| {
        b.stmts.iter().enumerate().all(|(si, s)| {
            if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), v) = &s.kind
                && is_low(v)
            {
                // (Up to the register's next value, in this block.)
                for t in &b.stmts[si + 1..] {
                    let reads: usize = t.exprs().iter().map(|e| count(e, &|x| matches!(x, Expr::Loc(m) if m == l))).sum();
                    let down: usize = t
                        .exprs()
                        .iter()
                        .map(|e| {
                            count(e, &|x| matches!(x, Expr::Bin(BinOp::Sub, a, y, _) if **a == Expr::Loc(*l) && index(y)))
                        })
                        .sum();
                    if reads != down && !matches!(t.kind, StmtKind::Assign(Loc::Flags, _)) {
                        return false;
                    }
                    if t.defs().contains(l) {
                        return true;
                    }
                }
                return false;
            }
            let all: usize = s.exprs().iter().map(|e| count(e, &is_low)).sum();
            let known: usize = s
                .exprs()
                .iter()
                .map(|e| {
                    count(e, &|x| match x {
                        Expr::Load(a, ..) => is_low(a),
                        Expr::Bin(BinOp::Sub, a, y, _) => is_low(a) && index(y),
                        Expr::Bin(BinOp::Add, a, y, _) => {
                            indexed && (is_low(a) && index(y) || is_low(y) && index(a))
                        }
                        Expr::Flags(_, a, y, _) => is_low(a) && index(y) || is_low(y) && index(a),
                        _ => false,
                    })
                })
                .sum();
            let target = usize::from(matches!(&s.kind, StmtKind::Store(a, ..) if is_low(a)));
            all == known + target
        })
    })
}

/// A slot's values (`slot_values_apart`): which each statement reads and
/// writes, and the width of each that can have a place of its own.
struct ValuesOfSlot {
    read: Vec<Vec<Option<u32>>>,
    written: Vec<Vec<Option<u32>>>,
    width: BTreeMap<u32, u8>,
    /// Something of it stays: a value written in parts, or never read.
    others: bool,
}

fn values_of_slot(f: &Func, o: i64) -> Option<ValuesOfSlot> {
    // Per statement: the widest read, and the write.
    let nb = f.blocks.len();
    let mut at: Vec<Vec<(u8, u8)>> = Vec::with_capacity(nb);
    let mut writes = 0u32;
    for b in &f.blocks {
        let mut row = Vec::with_capacity(b.stmts.len());
        for s in &b.stmts {
            let mut r = 0u8;
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, _) = x
                        && matches!(**a, Expr::StackAddr(o2) if o2 == o)
                    {
                        r = r.max(*w);
                    }
                });
            }
            let w = match &s.kind {
                StmtKind::Store(Expr::StackAddr(o2), _, w) if *o2 == o => *w,
                _ => 0,
            };
            writes += u32::from(w > 0);
            row.push((r, w));
        }
        at.push(row);
    }
    // (Code nothing reaches, dropped later on: an `alloca`'s last probe of
    // the stack, `orq $0, -8(%rsp,%rdx)`. Its jump back isn't a way what is
    // in the slot on entry gets anywhere. Not with landing pads. Change
    // 1008.)
    let mut gone = vec![false; nb];
    if f.try_regions.is_empty() && f.entry_seeds.is_empty() && !crate::switches::on("KIRE_FRAME_BOTTOM_TAKEN") {
        gone = vec![true; nb];
        let mut todo = vec![0usize];
        while let Some(b) = todo.pop() {
            if b < nb && gone[b] {
                gone[b] = false;
                todo.extend(&f.blocks[b].succs);
            }
        }
        if at.iter().zip(&gone).any(|(row, &g)| g && row.iter().any(|&(r, w)| r > 0 || w > 0)) {
            return None;
        }
    }
    // 0: what is there on entry; then the writes; then each block's start.
    let n = 1 + writes as usize;
    let mut part = vec![false; n];
    loop {
        // (A write of a part keeps the rest: it doesn't end the value.)
        let mut live = vec![false; nb];
        let mut ends = vec![false; nb];
        let mut d = 1usize;
        for (bi, row) in at.iter().enumerate() {
            let mut open = true;
            for &(r, w) in row {
                live[bi] |= open && r > 0;
                if w > 0 {
                    if part[d] {
                        live[bi] |= open;
                    } else {
                        open = false;
                    }
                    d += 1;
                }
            }
            ends[bi] = !open;
            live[bi] &= !gone[bi];
        }
        loop {
            let mut changed = false;
            for bi in (0..nb).rev() {
                if !live[bi] && !ends[bi] && !gone[bi] && f.blocks[bi].succs.iter().any(|&t| t < nb && live[t]) {
                    live[bi] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut parent: Vec<u32> = (0..(n + nb) as u32).collect();
        let mut read: Vec<Vec<Option<u32>>> = Vec::with_capacity(nb);
        let mut written: Vec<Vec<Option<u32>>> = Vec::with_capacity(nb);
        let mut last: Vec<u32> = Vec::with_capacity(nb);
        let mut width = vec![0u8];
        for (bi, row) in at.iter().enumerate() {
            let mut cur = (n + bi) as u32;
            if live[bi] && (bi == 0 || f.blocks[bi].preds.is_empty()) {
                union(&mut parent, cur, 0);
            }
            let (mut rs, mut ws) = (Vec::with_capacity(row.len()), Vec::with_capacity(row.len()));
            for &(r, w) in row {
                rs.push((r > 0).then_some(cur));
                ws.push((w > 0).then(|| {
                    let d = width.len() as u32;
                    width.push(w);
                    // (Written from itself, `n = n + 1`: one value.)
                    if r > 0 || part[d as usize] {
                        union(&mut parent, d, cur);
                    }
                    cur = d;
                    d
                }));
            }
            read.push(rs);
            written.push(ws);
            last.push(cur);
        }
        for (bi, b) in f.blocks.iter().enumerate() {
            for &t in &b.succs {
                if t < nb && live[t] && !gone[bi] {
                    union(&mut parent, last[bi], (n + t) as u32);
                }
            }
        }
        // The widest read of each value, and the values left where they are.
        let mut widest: BTreeMap<u32, u8> = BTreeMap::new();
        for (row, rs) in at.iter().zip(&mut read) {
            for (&(r, _), x) in row.iter().zip(rs) {
                if let Some(v) = x {
                    *v = find(&mut parent, *v);
                    let m = widest.entry(*v).or_default();
                    *m = (*m).max(r);
                }
            }
        }
        for w in written.iter_mut().flatten().flatten() {
            *w = find(&mut parent, *w);
        }
        let mut again = false;
        let mut stay: BTreeSet<u32> = BTreeSet::from([find(&mut parent, 0)]);
        for d in 1..n {
            let root = find(&mut parent, d as u32);
            if part[d] {
                stay.insert(root);
            } else if widest.get(&root).is_some_and(|&r| r > width[d]) {
                part[d] = true;
                again = true;
            }
        }
        if again {
            continue;
        }
        // (What is there on entry read, or in a landing pad no edge leads
        // to: written some way this doesn't see.)
        // (On entry only, by paths the function never takes: that value stays,
        // the others move. Change 1008.)
        let pad = (1..nb).any(|bi| live[bi] && f.blocks[bi].preds.is_empty());
        if widest.contains_key(&find(&mut parent, 0)) && (pad || crate::switches::on("KIRE_FRAME_BOTTOM_TAKEN")) {
            return None;
        }
        widest.retain(|v, _| !stay.contains(v));
        let others = written.iter().flatten().flatten().any(|v| !widest.contains_key(v));
        return (!widest.is_empty()).then_some(ValuesOfSlot { read, written, width: widest, others });
    }
}

/// A register spilled to a stack slot and loaded back from it, each time
/// into the same variable (`var_88 = rcx; sub_1bde0(...); rcx = var_88;`,
/// caller-saved registers kept over a call): in C the variable keeps its
/// value over the call, so the spills and the reloads go, where every
/// path to each reload passes a spill and nothing gives the variable
/// another value between (gcc Lua's `sub_1fa00`, whose registers are given many
/// values, so 543's joining doesn't take them). The slot given only that,
/// read only by those reloads, its address not taken. Change 583,
/// `KIRE_SPILL_PAIRS_ON` (off by default since 586).
pub fn spill_pairs(f: &mut Func) {
    // (Off unless `KIRE_SPILL_PAIRS_ON`, change 586: two nginx functions
    // of the hold-out differed with it, 585's limit or not; a case outside
    // the hold-out is still to be found.)
    if !crate::switches::on("KIRE_SPILL_PAIRS_ON") || f.blocks.is_empty() {
        return;
    }
    let reg_like = |l: &Loc| matches!(l, Loc::Reg(_) | Loc::Web(..));
    // A slot by its offset and width, as a variable (`Loc::Stack`) or in
    // memory (stored to and loaded from its address: a slot above an
    // address that escapes stays in memory, gcc Lua's `sub_1fa00`).
    // Writes: (block, statement, the variable stored, or None for any
    // other write); reads: (block, statement, the variable loaded into,
    // or None).
    type At = (usize, usize, Option<Loc>);
    type At2 = (i64, u8, Option<Loc>);
    let mut writes: BTreeMap<(i64, u8), Vec<At>> = BTreeMap::new();
    let mut reads: BTreeMap<(i64, u8), Vec<At>> = BTreeMap::new();
    let mut addressed: BTreeSet<i64> = BTreeSet::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            // The writes.
            match &s.kind {
                StmtKind::Assign(Loc::Stack(o, w), e) => {
                    let v = if let Expr::Loc(v) = e { Some(*v) } else { None };
                    writes.entry((*o, *w)).or_default().push((bi, si, v));
                }
                StmtKind::Store(Expr::StackAddr(o), e, w) => {
                    let v = if let Expr::Loc(v) = e { Some(*v) } else { None };
                    writes.entry((*o, *w)).or_default().push((bi, si, v));
                }
                _ => {
                    for l in s.defs() {
                        if let Loc::Stack(o, w) = l {
                            writes.entry((o, w)).or_default().push((bi, si, None));
                        }
                    }
                }
            }
            // The reads, and addresses taken other than to load or store.
            let reload = match &s.kind {
                StmtKind::Assign(v, Expr::Loc(Loc::Stack(o, w))) => Some((*o, *w, *v)),
                StmtKind::Assign(v, Expr::Load(a, w, _)) => match **a {
                    Expr::StackAddr(o) => Some((o, *w, *v)),
                    _ => None,
                },
                _ => None,
            };
            if let Some((o, w, v)) = reload {
                reads.entry((o, w)).or_default().push((bi, si, Some(v)));
                continue;
            }
            let stored_at = match &s.kind {
                StmtKind::Store(Expr::StackAddr(o), _, _) => Some(*o),
                _ => None,
            };
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Loc(Loc::Stack(o, w)) => reads.entry((*o, *w)).or_default().push((bi, si, None)),
                    Expr::Load(a, w, _) => {
                        if let Expr::StackAddr(o) = **a {
                            reads.entry((o, *w)).or_default().push((bi, si, None));
                        }
                    }
                    _ => {}
                });
                // (An address not loaded from: taken.)
                let mut loaded: Vec<i64> = Vec::new();
                e.walk(&mut |x| {
                    if let Expr::Load(a, _, _) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        loaded.push(o);
                    }
                });
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x {
                        if let Some(k) = loaded.iter().position(|l| l == o) {
                            loaded.remove(k);
                        } else if stored_at != Some(*o) {
                            addressed.insert(*o);
                        }
                    }
                });
            }
        }
    }
    // Per statement: the slot bytes it writes (offset, width, the variable
    // stored) and reads (offset, width, the variable loaded into).
    let nb = f.blocks.len();
    let mut w_at: Vec<Vec<Vec<At2>>> = f.blocks.iter().map(|b| vec![Vec::new(); b.stmts.len()]).collect();
    let mut r_at: Vec<Vec<Vec<At2>>> = w_at.clone();
    for (&(o, w), v) in &writes {
        for &(bi, si, x) in v {
            w_at[bi][si].push((o, w, x));
        }
    }
    for (&(o, w), v) in &reads {
        for &(bi, si, x) in v {
            r_at[bi][si].push((o, w, x));
        }
    }
    let meet = |o: i64, w: u8, o2: i64, w2: u8| o2 < o + w as i64 && o < o2 + w2.max(1) as i64;
    // The reloads that go: back from each, on every path, the first write
    // of its bytes is a spill of the same variable at the same place and
    // width, and nothing gives the variable another value before it.
    let mut dropped: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut spills_used: BTreeSet<(usize, usize)> = BTreeSet::new();
    // (A slot kept in memory at or above an address that escapes may be
    // written through that pointer, a callee given a struct or an array
    // below it it lies in: only below the lowest one, as `passes` keeps
    // slots in memory for that. Two nginx functions differed in the
    // hold-out otherwise. Change 585.)
    let lowest_escape = f.escaped.iter().next().copied().into_iter().chain(addressed.iter().next().copied()).min();
    for (&(o, sw), rs) in &reads {
        if o >= 0 || addressed.range(o..o + sw as i64).next().is_some() {
            continue;
        }
        let in_memory = rs.iter().any(|&(bi, si, _)| {
            matches!(&f.blocks[bi].stmts[si].kind, StmtKind::Assign(_, Expr::Load(..)))
        }) || writes.get(&(o, sw)).is_some_and(|w| {
            w.iter().any(|&(bi, si, _)| matches!(&f.blocks[bi].stmts[si].kind, StmtKind::Store(..)))
        });
        if in_memory && lowest_escape.is_some_and(|e| o + sw as i64 > e) {
            continue;
        }
        for &(rb, ri, v) in rs {
            let Some(v) = v else { continue };
            if !reg_like(&v) {
                continue;
            }
            let mut found: Vec<(usize, usize)> = Vec::new();
            let mut seen = vec![false; nb];
            let mut work: Vec<(usize, usize)> = vec![(rb, ri)];
            let mut first = true;
            let mut ok = true;
            'paths: while let Some((bi, upto)) = work.pop() {
                if !first {
                    if seen[bi] {
                        continue;
                    }
                    seen[bi] = true;
                }
                first = false;
                for si in (0..upto).rev() {
                    let ws = &w_at[bi][si];
                    if ws.iter().any(|&(o2, w2, _)| meet(o, sw, o2, w2)) {
                        if ws.len() == 1 && ws[0] == (o, sw, Some(v)) {
                            found.push((bi, si));
                            continue 'paths;
                        }
                        ok = false;
                        break 'paths;
                    }
                    // (A call's result into `v`; not what it may clobber:
                    // C keeps the caller's variables over a call.)
                    let st = &f.blocks[bi].stmts[si];
                    let gives = match &st.kind {
                        StmtKind::Call { .. } => def_kind(st, v) == Def::Value,
                        _ => st.defs().contains(&v),
                    };
                    if gives {
                        ok = false;
                        break 'paths;
                    }
                }
                if bi == 0 || f.blocks[bi].preds.is_empty() {
                    ok = false;
                    break;
                }
                for &p in &f.blocks[bi].preds {
                    work.push((p, f.blocks[p].stmts.len()));
                }
            }
            if ok && !found.is_empty() {
                dropped.insert((rb, ri));
                spills_used.extend(found);
            }
        }
    }
    // The spills that go: every read of their bytes they reach (up to the
    // next write of them) a reload that went.
    let mut gone: Vec<(usize, usize)> = dropped.iter().copied().collect();
    for &(sb, ss) in &spills_used {
        let (o, sw, _) = w_at[sb][ss][0];
        let mut seen = vec![false; nb];
        let mut work: Vec<(usize, usize)> = vec![(sb, ss + 1)];
        let mut first = true;
        let mut ok = true;
        'fwd: while let Some((bi, from)) = work.pop() {
            if !first {
                if seen[bi] {
                    continue;
                }
                seen[bi] = true;
            }
            first = false;
            for si in from..f.blocks[bi].stmts.len() {
                if r_at[bi][si].iter().any(|&(o2, w2, _)| meet(o, sw, o2, w2)) && !dropped.contains(&(bi, si)) {
                    ok = false;
                    break 'fwd;
                }
                if w_at[bi][si].iter().any(|&(o2, w2, _)| meet(o, sw, o2, w2)) {
                    continue 'fwd;
                }
            }
            for &t in &f.blocks[bi].succs {
                if t < nb {
                    work.push((t, 0));
                }
            }
        }
        if ok {
            gone.push((sb, ss));
        }
    }
    for (bi, si) in gone {
        let addrs = std::mem::take(&mut f.blocks[bi].stmts[si].addrs);
        f.blocks[bi].stmts[si] = Stmt { kind: StmtKind::Nop, addrs };
    }
}

/// A call whose result is used once, by the statement right after it, is
/// written where the result is used (`n += count(p)`, `return f(x)`)
/// instead of through a variable (`rax_2 = count(p); n += eax_2`). Only
/// when what else that statement reads from memory or calls depends on the
/// result (`p = f()->next`), so the order things happen in stays the
/// machine code's.
/// A value copied onto itself (`st0_5 = st0_5`: an x87 `fstp st(1)`
/// where both slots hold one variable once they are joined): nothing to
/// do, and an arm holding only that is empty.
pub fn drop_self_copies(f: &mut Func) {
    if crate::switches::on("KIRE_SELF_COPIES_KEEP") {
        return;
    }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Assign(l, Expr::Loc(r)) = &s.kind
                && l == r
                && matches!(l, Loc::Reg(_) | Loc::Web(..))
            {
                s.kind = StmtKind::Nop;
            }
        }
    }
}

/// (Not the calls at addresses `keep` says.)
pub fn fold_calls_keeping(f: &mut Func, keep: &dyn Fn(u64, &Callee) -> bool) {
    // How many times each location is given a value, and appears in
    // reads.
    let mut defs: crate::hmap::HashMap<Loc, usize> = Default::default();
    let mut reads: crate::hmap::HashMap<Loc, usize> = Default::default();
    let count_in = |s: &Stmt, l: Loc| -> usize {
        let mut n = s.exprs().iter().map(|e| e.count_loc(l)).sum::<usize>();
        if let StmtKind::Asm { reads, .. } = &s.kind {
            n += reads.iter().filter(|x| **x == l).count();
        }
        n
    };
    for b in &f.blocks {
        for s in &b.stmts {
            // Values given (what calls change otherwise doesn't matter:
            // the use is right after the call).
            let given: Vec<Loc> = match &s.kind {
                StmtKind::Assign(l, _) => vec![*l],
                StmtKind::Call { ret, ret2, .. } => {
                    ret.iter().chain(ret2.iter()).copied().collect()
                }
                StmtKind::Asm { writes, .. } => writes.clone(),
                _ => Vec::new(),
            };
            for l in given {
                *defs.entry(l).or_default() += 1;
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Loc(l) = x {
                        *reads.entry(*l).or_default() += 1;
                    }
                });
            }
            if let StmtKind::Asm { reads: r, .. } = &s.kind {
                for l in r {
                    *reads.entry(*l).or_default() += 1;
                }
            }
        }
    }
    let mut folded = false;
    for bi in 0..f.blocks.len() {
        let mut i = 0;
        while i < f.blocks[bi].stmts.len() {
            let stmts = &f.blocks[bi].stmts;
            let StmtKind::Call {
                ret: Some(l),
                ret2: None,
                callee,
                args,
                tail: false,
                hints,
                ..
            } = &stmts[i].kind
            else {
                i += 1;
                continue;
            };
            // (Not one returning a struct through memory the caller gives:
            // what it gives back is the pointer, not the call's value,
            // `*(__m128*)SDL_CreateJoystickGUID(...)`; since change 419,
            // `KIRE_RET_MEM_FOLD`: as before.)
            if hints.into.is_some() && !crate::switches::on("KIRE_RET_MEM_FOLD") {
                i += 1;
                continue;
            }
            if stmts[i].addrs.first().is_some_and(|a| keep(*a, callee)) {
                i += 1;
                continue;
            }
            let l = *l;
            let Some(j) = (i + 1..stmts.len()).find(|&j| !matches!(stmts[j].kind, StmtKind::Nop))
            else {
                i += 1;
                continue;
            };
            let next = &stmts[j];
            let ok = l.reg_base().is_some()
                && defs.get(&l) == Some(&1)
                && reads.get(&l) == Some(&1)
                && count_in(next, l) == 1
                && !matches!(next.kind, StmtKind::Asm { .. })
                && !next.defs().contains(&l)
                && next
                    .exprs()
                    .iter()
                    .all(|e| reads_after(e, l) && always_read(e, l));
            if !ok {
                i += 1;
                continue;
            }
            let call = Expr::Call(Box::new(callee.clone()), args.clone());
            // (Not into a call that is already deep in calls: Go's
            // `runtime.callbackasm` is 2,000 calls in a row, each feeding
            // the next, and `f(f(f(...)))` that deep overflows the stack
            // of everything that walks the expression.)
            if call_depth(&call) >= MAX_CALL_DEPTH {
                i += 1;
                continue;
            }
            let blk = &mut f.blocks[bi];
            blk.stmts[j].map_exprs(&mut |e| e.subst(l, &call));
            let addrs = std::mem::take(&mut blk.stmts[i].addrs);
            blk.stmts[i] = Stmt {
                kind: StmtKind::Nop,
                addrs,
            };
            folded = true;
            i += 1;
        }
    }
    if folded {
        renumber(f);
    }
}

/// How deep calls nest in a call's arguments, past which `fold_calls`
/// leaves a call's result in its variable.
const MAX_CALL_DEPTH: usize = 32;

/// How many calls nest in `e`, the outermost counted.
fn call_depth(e: &Expr) -> usize {
    let own = usize::from(matches!(e, Expr::Call(..)));
    let inner = match e {
        Expr::Call(c, args) => {
            let p = match &**c {
                Callee::Ptr(p) => call_depth(p),
                _ => 0,
            };
            args.iter().map(call_depth).max().unwrap_or(0).max(p)
        }
        _ => e
            .children()
            .iter()
            .map(|c| call_depth(c))
            .max()
            .unwrap_or(0),
    };
    own + inner
}

/// Is `l` read wherever `e` is evaluated: not only on the right of a `&&`
/// or `||`, or in an arm of `?:`? (A call made before a branch, its result
/// tested second: `level <= 0 || lua_type(L, 1) != 4` would call it only
/// when `level > 0`; Lua's `luaB_error` calls it first.)
fn always_read(e: &Expr, l: Loc) -> bool {
    match e {
        Expr::LAnd(a, b) | Expr::LOr(a, b) => always_read(a, l) && b.count_loc(l) == 0,
        Expr::Select(c, a, b) => always_read(c, l) && a.count_loc(l) == 0 && b.count_loc(l) == 0,
        _ => e.children().iter().all(|c| always_read(c, l)),
    }
}

/// Does every memory read and call in `e` depend on `l` (so happens
/// after it is computed, in C as in the machine code)?
fn reads_after(e: &Expr, l: Loc) -> bool {
    let mut ok = true;
    e.walk(&mut |x| {
        if matches!(x, Expr::Load(..) | Expr::Call(..) | Expr::Unknown(_)) && x.count_loc(l) == 0 {
            ok = false;
        }
    });
    ok
}

/// Number each register's values again from 2 (`rax_2`, `rax_3`), in the
/// order they appear, once some are gone.
fn renumber(f: &mut Func) {
    let mut order: Vec<(u8, u16)> = Vec::new();
    let mut seen = crate::hmap::HashSet::default();
    let mut note = |l: &Loc, order: &mut Vec<(u8, u16)>| {
        if let Loc::Web(r, n) = l
            && seen.insert((*r, *n))
        {
            order.push((*r, *n));
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.uses().iter().chain(&s.defs()) {
                note(l, &mut order);
            }
        }
    }
    let mut next: crate::hmap::HashMap<u8, u16> = Default::default();
    let mut to: crate::hmap::HashMap<Loc, Loc> = Default::default();
    for (r, n) in order {
        let k = next.entry(r).or_insert(0);
        *k += 1;
        if *k != n {
            to.insert(Loc::Web(r, n), Loc::Web(r, *k));
        }
    }
    if to.is_empty() {
        return;
    }
    let map = |l: &mut Loc| {
        if let Some(x) = to.get(l) {
            *l = *x;
        }
    };
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            s.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Loc(l) => Expr::Loc(to.get(&l).copied().unwrap_or(l)),
                    x => x,
                })
            });
            match &mut s.kind {
                StmtKind::Assign(l, _) => map(l),
                StmtKind::Call { ret, ret2, .. } => {
                    ret.iter_mut().for_each(map);
                    ret2.iter_mut().for_each(map);
                }
                StmtKind::Asm { reads, writes, .. } => {
                    reads.iter_mut().for_each(map);
                    writes.iter_mut().for_each(map);
                }
                _ => {}
            }
        }
    }
}

/// Copies between variables merged (`rax_2 = malloc(40); rbx = rax_2;`
/// becomes `rbx = malloc(40);`): a variable given its value once and
/// copied into another that is given nothing else becomes that other one,
/// when the other isn't needed (live) where the first is given its value.
pub fn coalesce(f: &mut Func) {
    param_copies(f);
    // (A local stack slot too: a register spilled to it and loaded back
    // is one variable.)
    let reg_like = |l: &Loc| {
        matches!(l, Loc::Reg(_) | Loc::Web(..))
            || matches!(l, Loc::Stack(o, _) if *o < 0 && !f.escaped.contains(o))
    };
    let mut merged = false;
    loop {
        // Definitions (given values, and what calls change) and the
        // statement giving each variable its value.
        let mut defs: HashMap<Loc, usize> = HashMap::default();
        let mut at: HashMap<Loc, (usize, usize)> = HashMap::default();
        // What calls change (left as the registers they are).
        let mut clobbered: HashMap<Loc, Vec<(usize, usize)>> = HashMap::default();
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                let given: Vec<Loc> = match &s.kind {
                    StmtKind::Assign(l, _) => vec![*l],
                    StmtKind::Call { ret, ret2, .. } => {
                        ret.iter().chain(ret2.iter()).copied().collect()
                    }
                    StmtKind::Asm { writes, .. } => writes.clone(),
                    _ => Vec::new(),
                };
                for l in s.defs() {
                    if reg_like(&l) && !given.contains(&l) {
                        clobbered.entry(l).or_default().push((bi, si));
                    }
                }
                for l in given.into_iter().filter(|l| reg_like(l)) {
                    *defs.entry(l).or_default() += 1;
                    at.insert(l, (bi, si));
                }
            }
        }
        let mut done = None;
        'find: for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                // (Or a 32-bit move, `mov edx, r12d`: the low half widened
                // with zeros, of a value given as such, which it doesn't
                // change; change 519, `KIRE_PARAM_COPIES_KEEP`.)
                let (to, from) = match &s.kind {
                    StmtKind::Assign(to, Expr::Loc(from)) => (*to, *from),
                    StmtKind::Assign(to, Expr::Zext(x, 4, 8))
                        if !crate::switches::on("KIRE_PARAM_COPIES_KEEP")
                            && let Expr::Trunc(y, 4) = &**x
                            && let Expr::Loc(from) = &**y
                            && at.get(from).is_some_and(|&(db, ds)| {
                                matches!(&f.blocks[db].stmts[ds].kind, StmtKind::Assign(_, Expr::Zext(_, 4, 8)))
                            }) =>
                    {
                        (*to, *from)
                    }
                    _ => continue,
                };
                if !reg_like(&to) || !reg_like(&from) || to == from {
                    continue;
                }
                // Values of their own (not on entry: those are `Reg`s that
                // may hold what the caller left), given once. (`from` also
                // given `to` back, a register spilled to the stack and
                // loaded back from it, `var_4 = eax; ... eax = var_4;`: the
                // same value, one variable. Change 543,
                // `KIRE_SPILL_RELOADS_KEEP`.)
                let back = if crate::switches::on("KIRE_SPILL_RELOADS_KEEP") {
                    0
                } else {
                    f.blocks
                        .iter()
                        .flat_map(|b| &b.stmts)
                        .filter(|st| matches!(&st.kind, StmtKind::Assign(l, Expr::Loc(x)) if *l == from && *x == to))
                        .count()
                };
                if defs.get(&from) != Some(&(1 + back)) || defs.get(&to) != Some(&1) {
                    continue;
                }
                let Some(&(db, ds)) = (if back == 0 {
                    at.get(&from).copied()
                } else {
                    // (The def that isn't a load back.)
                    f.blocks.iter().enumerate().find_map(|(bi, b)| {
                        b.stmts.iter().enumerate().find_map(|(si, st)| {
                            let given = match &st.kind {
                                StmtKind::Assign(l, Expr::Loc(x)) if *l == from && *x == to => false,
                                StmtKind::Assign(l, _) => *l == from,
                                StmtKind::Call { ret, ret2, .. } => *ret == Some(from) || *ret2 == Some(from),
                                _ => false,
                            };
                            given.then_some((bi, si))
                        })
                    })
                })
                .as_ref() else {
                    continue;
                };
                let def = &f.blocks[db].stmts[ds];
                let plain = match &def.kind {
                    StmtKind::Assign(_, e) => !matches!(e, Expr::Param(..)),
                    StmtKind::Call { ret: Some(_), .. } | StmtKind::Call { ret2: Some(_), .. } => {
                        true
                    }
                    _ => false,
                };
                // Not read where a call changed it, and not what `to`
                // holds there either.
                let after_call = |l: Loc| {
                    clobbered
                        .get(&l)
                        .into_iter()
                        .flatten()
                        .any(|&(b, i)| live_after(f, l, b, i))
                };
                if !plain
                    || after_call(from)
                    || after_call(to)
                    || live_after(f, to, db, ds)
                    || (matches!(from, Loc::Reg(_)) && live_on_entry(f, from))
                {
                    continue;
                }
                done = Some((bi, si, from, to));
                break 'find;
            }
        }
        let Some((bi, si, from, to)) = done else {
            break;
        };
        // `to` everywhere `from` was; the copy goes.
        let addrs = std::mem::take(&mut f.blocks[bi].stmts[si].addrs);
        f.blocks[bi].stmts[si] = Stmt {
            kind: StmtKind::Nop,
            addrs,
        };
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| e.subst(from, &Expr::Loc(to)));
                match &mut s.kind {
                    StmtKind::Assign(l, _) if *l == from => *l = to,
                    StmtKind::Call { ret, ret2, .. } => {
                        for l in ret.iter_mut().chain(ret2.iter_mut()) {
                            if *l == from {
                                *l = to;
                            }
                        }
                    }
                    StmtKind::Asm { reads, .. } => {
                        for l in reads.iter_mut().filter(|l| **l == from) {
                            *l = to;
                        }
                    }
                    _ => {}
                }
            }
        }
        // (The loads back, now `to = to`: gone.)
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                if matches!(&s.kind, StmtKind::Assign(l, Expr::Loc(x)) if l == x) {
                    s.kind = StmtKind::Nop;
                }
            }
        }
        merged = true;
    }
    if merged {
        renumber(f);
    }
}

/// A register given a parameter's value once, at the start (`a2_2 = a2`:
/// `mov ebp, esi` to keep it across calls), and nothing else: the parameter
/// wherever it is read (change 519; its value never changes, so the C is
/// the same, with one variable fewer). Only in an entry block nothing
/// jumps back to, the register read nowhere before, changed by no call.
/// `KIRE_PARAM_COPIES_KEEP`.
fn param_copies(f: &mut Func) {
    if crate::switches::on("KIRE_PARAM_COPIES_KEEP") || f.blocks.is_empty() || !f.blocks[0].preds.is_empty() {
        return;
    }
    // (A parameter, perhaps widened: the value it holds.)
    fn of_param(e: &Expr) -> bool {
        match e {
            Expr::Param(..) => true,
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => matches!(**x, Expr::Param(..)),
            _ => false,
        }
    }
    loop {
        let mut defs: HashMap<Loc, usize> = HashMap::default();
        let mut asm_read: crate::hmap::HashSet<Loc> = Default::default();
        for b in &f.blocks {
            for s in &b.stmts {
                for l in s.defs() {
                    *defs.entry(l).or_default() += 1;
                }
                if let StmtKind::Asm { reads, .. } = &s.kind {
                    asm_read.extend(reads.iter().copied());
                }
            }
        }
        let mut found = None;
        // (In any block, not only the first: given once and read nowhere
        // its value on entry would be, every read sees the parameter's
        // value, which never changes; gcc Lua's `a2_2 = a2` after a
        // branch. Change 574, `KIRE_PARAM_COPIES_ENTRY_ONLY`.)
        let any_block = !crate::switches::on("KIRE_PARAM_COPIES_ENTRY_ONLY");
        let places: Vec<(usize, usize)> = f
            .blocks
            .iter()
            .enumerate()
            .take(if any_block { f.blocks.len() } else { 1 })
            .flat_map(|(bi, b)| (0..b.stmts.len()).map(move |si| (bi, si)))
            .collect();
        for (bi, si) in places {
            let s = &f.blocks[bi].stmts[si];
            let StmtKind::Assign(to, e) = &s.kind else { continue };
            if !matches!(to, Loc::Reg(_) | Loc::Web(..))
                || !of_param(e)
                || defs.get(to) != Some(&1)
                || asm_read.contains(to)
                || live_on_entry(f, *to)
                || f.blocks[bi].stmts[..si].iter().any(|p| p.exprs().iter().any(|x| x.count_loc(*to) > 0))
            {
                continue;
            }
            // (Read only as wide as the parameter is, where it is
            // widened: `(uint64_t)(uint64_t)limit` otherwise.)
            if let Expr::Zext(x, pw, _) | Expr::Sext(x, pw, _) = e {
                let _ = x;
                let mut whole = 0usize;
                let mut low = 0usize;
                for b in &f.blocks {
                    for st in &b.stmts {
                        for ex in st.exprs() {
                            whole += ex.count_loc(*to);
                            ex.walk(&mut |y| {
                                if let Expr::Trunc(z, tw) = y
                                    && tw == pw
                                    && matches!(&**z, Expr::Loc(l) if l == to)
                                {
                                    low += 1;
                                }
                            });
                        }
                    }
                }
                if whole != low {
                    continue;
                }
            }
            found = Some((bi, si, *to, e.clone()));
            break;
        }
        let Some((bi, si, to, value)) = found else { break };
        let addrs = std::mem::take(&mut f.blocks[bi].stmts[si].addrs);
        f.blocks[bi].stmts[si] = Stmt { kind: StmtKind::Nop, addrs };
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| {
                    if e.count_loc(to) > 0 {
                        crate::decompile::simplify::simplify(e.subst(to, &value))
                    } else {
                        e
                    }
                });
            }
        }
    }
}

/// Is what `l` holds when the function is entered ever read?
fn live_on_entry(f: &Func, l: Loc) -> bool {
    let live = live_in(f, l);
    f.blocks
        .iter()
        .enumerate()
        .any(|(b, blk)| (b == 0 || blk.preds.is_empty()) && live[b])
}

/// Is `l` needed (read before it is given another value) after statement
/// `si` of block `bi`?
fn live_after(f: &Func, l: Loc, bi: usize, si: usize) -> bool {
    let reads = |s: &Stmt| {
        s.exprs().iter().any(|e| e.count_loc(l) > 0)
            || matches!(&s.kind, StmtKind::Asm { reads, .. } if reads.contains(&l))
    };
    for s in &f.blocks[bi].stmts[si + 1..] {
        if reads(s) {
            return true;
        }
        if s.defs().contains(&l) {
            return false;
        }
    }
    let live = live_in(f, l);
    f.blocks[bi]
        .succs
        .iter()
        .any(|&t| t < live.len() && live[t])
}

/// For each block: is `l` needed on entry to it?
pub(crate) fn live_in(f: &Func, l: Loc) -> Vec<bool> {
    let reads = |s: &Stmt| {
        s.exprs().iter().any(|e| e.count_loc(l) > 0)
            || matches!(&s.kind, StmtKind::Asm { reads, .. } if reads.contains(&l))
    };
    let writes = |s: &Stmt| s.defs().contains(&l);
    // Whether each block reads it before writing it, and whether it
    // writes it.
    let nb = f.blocks.len();
    let mut exposed = vec![false; nb];
    let mut kills = vec![false; nb];
    for (b, blk) in f.blocks.iter().enumerate() {
        for s in &blk.stmts {
            if reads(s) {
                exposed[b] = true;
                break;
            }
            if writes(s) {
                kills[b] = true;
                break;
            }
        }
    }
    let mut live = exposed.clone();
    loop {
        let mut changed = false;
        for b in (0..nb).rev() {
            if live[b] || kills[b] {
                continue;
            }
            if f.blocks[b].succs.iter().any(|&t| t < nb && live[t]) {
                live[b] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    live
}

/// Is `l` read in `e` only inside the addresses of loads (`*(p + 8)`)?
fn only_in_addresses(e: &Expr, l: Loc) -> bool {
    let rest = e.clone().map(&mut |x| match x {
        // (Whatever is under it, a load inside another's address too.)
        Expr::Load(_, w, false) => Expr::Const(0, w),
        Expr::Load(..) => Expr::Const(0, 8),
        x => x,
    });
    e.count_loc(l) > 0 && rest.count_loc(l) == 0
}

/// The readable view: a register given errno's address (`r15 =
/// __errno_location()`) read only as errno (`*r15`, `*r15 = 0`): each read
/// the call itself, which prints as `errno`, and the register gone, not a
/// line giving it a value nothing else shows (change 544,
/// `KIRE_ERRNO_REG_KEEP`). (Calling it again gives the same address.)
pub fn errno_registers(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) {
    if crate::switches::on("KIRE_ERRNO_REG_KEEP") {
        return;
    }
    let errno_fn = |c: &Callee| {
        name(c).is_some_and(|n| {
            matches!(
                n.trim_start_matches("__imp_").split('@').next().unwrap_or(&n),
                "__errno_location" | "__error" | "_errno" | "___errno" | "__errno"
            )
        })
    };
    let mut cands: Vec<(Loc, Callee)> = Vec::new();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Call { callee, ret: Some(l @ (Loc::Reg(_) | Loc::Web(..))), ret2: None, args, tail: false, .. } = &s.kind
            && args.is_empty()
            && errno_fn(callee)
        {
            cands.push((*l, callee.clone()));
        }
    }
    for (l, callee) in cands {
        // Given once, read only through as 4 bytes.
        let mut defs = 0;
        let mut other = false;
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if s.defs().contains(&l) {
                defs += 1;
            }
            let (mut locs, mut loads) = (0usize, 0usize);
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Loc(y) if *y == l => locs += 1,
                    Expr::Load(a, 4, false) if **a == Expr::Loc(l) => loads += 1,
                    _ => {}
                });
            }
            // (A store's address, `*r15 = 0`.)
            if let StmtKind::Store(a, _, 4) = &s.kind
                && *a == Expr::Loc(l)
            {
                loads += 1;
            }
            if locs != loads {
                other = true;
            }
        }
        if defs != 1 || other {
            continue;
        }
        let call = Expr::Call(Box::new(callee.clone()), Vec::new());
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                if let StmtKind::Call { ret: Some(r), .. } = &s.kind
                    && *r == l
                {
                    s.kind = StmtKind::Nop;
                    continue;
                }
                s.map_exprs(&mut |e| e.subst(l, &call));
            }
        }
    }
}


/// The stack arguments of a call that is a jump, stored where the
/// function's own came: the value stored passed as it is, `res(l, t, a, b,
/// r)`, not put in the parameter there first, `e = r; res(l, t, a, b, e)`,
/// which for a wider value isn't the parameter at all (a pointer put in an
/// `enum`: its upper half gone; Lua's `luaT_trybinTM` for Windows). Where
/// nothing between the store and the jump reads the slot or changes what
/// the value is made of. Change 970, `KIRE_TAIL_STACK_ARGS_KEPT`.
pub fn tail_stack_args(f: &mut Func) {
    if crate::switches::on("KIRE_TAIL_STACK_ARGS_KEPT") {
        return;
    }
    // (Registers, parameters and constants: nothing memory or a call can
    // change.)
    fn plain(e: &Expr) -> bool {
        let mut ok = true;
        e.walk(&mut |x| {
            ok &= matches!(
                x,
                Expr::Loc(Loc::Reg(_) | Loc::Web(..))
                    | Expr::Param(..)
                    | Expr::Const(..)
                    | Expr::Global(_)
                    | Expr::Trunc(..)
                    | Expr::Zext(..)
                    | Expr::Sext(..)
            )
        });
        ok
    }
    fn touches(e: &Expr, o: i64, w: u8) -> bool {
        let mut hit = false;
        e.walk(&mut |x| match x {
            Expr::StackAddr(a) => hit |= *a < o + i64::from(w) && *a > o - 16,
            Expr::Loc(Loc::Stack(a, n)) => hit |= *a < o + i64::from(w) && o < *a + i64::from(*n),
            _ => {}
        });
        hit
    }
    for b in &mut f.blocks {
        let Some(at) = b.stmts.iter().position(|s| matches!(s.kind, StmtKind::Call { tail: true, .. })) else {
            continue;
        };
        let StmtKind::Call { args, .. } = &b.stmts[at].kind else { continue };
        let slots: Vec<(usize, i64, u8)> = args
            .iter()
            .enumerate()
            .filter_map(|(k, a)| match a {
                Expr::Loc(Loc::Stack(o, w)) if (0..0x1_0000).contains(o) => Some((k, *o, *w)),
                _ => None,
            })
            .collect();
        for (k, o, w) in slots {
            let Some(from) = b.stmts[..at].iter().rposition(|s| {
                matches!(&s.kind, StmtKind::Store(Expr::StackAddr(a), _, n) if (*a, *n) == (o, w))
                    || matches!(&s.kind, StmtKind::Assign(Loc::Stack(a, n), _) if (*a, *n) == (o, w))
            }) else {
                continue;
            };
            let (StmtKind::Store(_, v, _) | StmtKind::Assign(_, v)) = &b.stmts[from].kind else { continue };
            let v = v.clone();
            if !plain(&v) || v.width() != w {
                continue;
            }
            let mut read = Vec::new();
            v.reads(&mut read);
            let clear = b.stmts[from + 1..at].iter().all(|s| {
                !matches!(s.kind, StmtKind::Call { .. } | StmtKind::Asm { .. })
                    && !s.defs().iter().any(|d| read.contains(d))
                    && !s.exprs().iter().any(|e| touches(e, o, w))
            });
            let StmtKind::Call { args, .. } = &mut b.stmts[at].kind else { continue };
            // (The slot in no other argument.)
            if !clear || args.iter().enumerate().any(|(j, a)| j != k && touches(a, o, w)) {
                continue;
            }
            args[k] = v;
            b.stmts[from].kind = StmtKind::Nop;
        }
    }
}

/// The readable view: gcc's `floor` for SSE2 written out (`t =
/// (double)(int64_t)x; _mm_or_pd(t - _mm_and_pd(t > x ? -1 : 0, 1.0),
/// _mm_andnot_pd(0x7fffffffffffffff, x))`, inside its `fabs(x) < 2^52`
/// test): `floor(x)`; `ceil(x)` with `t + (t < x)`. The truncation and its
/// use in one block, neither `t` nor `x` given another value between.
/// Change 549, `KIRE_FLOOR_IDIOM_OFF`. In C that compiles `__builtin_floor`
/// and `__builtin_ceil`, which gcc writes out the same way again (change
/// 970, `KIRE_FLOOR_COMPILABLE_OFF`). `floorf` and `ceilf` too, `trunc` and
/// `truncf`, and without the test round it (change 1008,
/// `KIRE_FLOORF_IDIOM_OFF`).
pub fn floor_idioms(f: &mut Func, builtin: bool) {
    if crate::switches::on("KIRE_FLOOR_IDIOM_OFF") {
        return;
    }
    fn unbits(e: &Expr) -> &Expr {
        match e {
            Expr::Bits(x, 4 | 8, _) => unbits(x),
            x => x,
        }
    }
    // `(double)(int64_t)x`, `(float)(int32_t)x`: `x`, and its width.
    fn truncated(e: &Expr) -> Option<(&Expr, u8)> {
        let Expr::IntToFloat(i, iw, w) = unbits(e) else { return None };
        let Expr::FloatToInt(x, fw, iw2) = &**i else { return None };
        (iw == iw2 && w == fw && (*w == 8 && *iw == 8 || *w == 4 && *iw == 4)).then(|| (unbits(x), *w))
    }
    fn named<'e>(e: &'e Expr, n: &str) -> Option<&'e [Expr]> {
        match unbits(e) {
            Expr::Call(c, a) if matches!(&**c, Callee::Named(m) if m == n) => Some(a),
            _ => None,
        }
    }
    // `t > x` (floor) or `t < x` (ceil), however written.
    fn order(c: &Expr, t: &Expr, x: &Expr) -> Option<bool> {
        let (op, a, b) = match c {
            Expr::Cmp(op, a, b, _) => (Some(*op), unbits(a), unbits(b)),
            Expr::LNot(inner) => match &**inner {
                Expr::Cmp(op, a, b, _) => (
                    match op {
                        CmpOp::FLe => Some(CmpOp::FGt),
                        CmpOp::FGe => Some(CmpOp::FLt),
                        _ => None,
                    },
                    unbits(a),
                    unbits(b),
                ),
                _ => return None,
            },
            _ => return None,
        };
        match (op?, a == t && b == x, a == x && b == t) {
            (CmpOp::FGt, true, _) | (CmpOp::FLt, _, true) => Some(true),
            (CmpOp::FLt, true, _) | (CmpOp::FGt, _, true) => Some(false),
            _ => None,
        }
    }
    // The name, of a `float`'s or a `double`'s.
    let call_of = |what: &str, w: u8, x: &Expr| {
        let name = format!("{}{what}{}", if builtin { "__builtin_" } else { "" }, if w == 4 { "f" } else { "" });
        Expr::Call(Box::new(Callee::Named(name)), vec![Expr::Bits(Box::new(x.clone()), w, true)])
    };
    let floats_too = !crate::switches::on("KIRE_FLOORF_IDIOM_OFF");
    let rewrite = |e: &Expr, known: &HashMap<Loc, (Expr, u8)>| -> Option<Expr> {
        let (w, or, and, andnot, mask) = if named(e, "_mm_or_pd").is_some() {
            (8, "_mm_or_pd", "_mm_and_pd", "_mm_andnot_pd", 0x7fff_ffff_ffff_ffff)
        } else if floats_too {
            (4, "_mm_or_ps", "_mm_and_ps", "_mm_andnot_ps", 0x7fff_ffff)
        } else {
            return None;
        };
        let [p, q] = named(e, or)? else { return None };
        // (Either way round.)
        let (step, sign) = if named(q, andnot).is_some() { (p, q) } else { (q, p) };
        let [m, x] = named(sign, andnot)? else { return None };
        if !matches!(unbits(m), Expr::Const(k, _) if *k == mask) {
            return None;
        }
        let x = unbits(x);
        let call = |what: &str| {
            // (The number the call gives, seen as the bits it is when the
            // expression was.)
            let call = call_of(what, w, x);
            match e {
                Expr::Bits(_, bw, b) if *bw == w => Expr::Bits(Box::new(call), w, *b),
                _ => call,
            }
        };
        // (`trunc`: the truncation as it is.)
        let whole = match unbits(step) {
            Expr::Loc(t) => known.get(t).is_some_and(|(k, kw)| *kw == w && unbits(k) == x),
            t => truncated(t).is_some_and(|(k, kw)| kw == w && k == x),
        };
        if whole && floats_too {
            return Some(call("trunc"));
        }
        let (op, t, one) = match unbits(step) {
            // (`one + t` too.)
            Expr::Bin(BinOp::FAdd, one, t, _) if named(one, and).is_some() => {
                (BinOp::FAdd, unbits(t), &**one)
            }
            Expr::Bin(op @ (BinOp::FSub | BinOp::FAdd), t, one, _) => (*op, unbits(t), &**one),
            _ => return None,
        };
        let Expr::Loc(tl) = t else { return None };
        if !known.get(tl).is_some_and(|(k, kw)| *kw == w && unbits(k) == x) {
            return None;
        }
        let [sel, k] = named(one, and)? else { return None };
        if !matches!(unbits(k), Expr::FConst(v, _) if *v == 1.0) {
            return None;
        }
        let Expr::Select(c, yes, no) = unbits(sel) else { return None };
        if !matches!(**yes, Expr::Const(..)) || !matches!(**no, Expr::Const(0, _)) {
            return None;
        }
        Some(call(match (op, order(c, t, x)?) {
            (BinOp::FSub, true) => "floor",
            (BinOp::FAdd, false) => "ceil",
            _ => return None,
        }))
    };
    let mut dead: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        // `t` -> `x`, with where `t` was given it.
        let mut known: HashMap<Loc, (Expr, u8)> = HashMap::default();
        let mut at: HashMap<Loc, usize> = HashMap::default();
        for si in 0..b.stmts.len() {
            let mut hit = false;
            b.stmts[si].map_exprs(&mut |e| match rewrite(&e, &known) {
                Some(n) => {
                    hit = true;
                    n
                }
                None => e,
            });
            if hit {
                for (t, &i) in &at {
                    dead.push((bi, i, *t));
                }
            }
            let defs = b.stmts[si].defs();
            known.retain(|t, (x, _)| !defs.contains(t) && !defs.iter().any(|d| x.count_loc(*d) > 0));
            at.retain(|t, _| known.contains_key(t));
            if let StmtKind::Assign(t @ (Loc::Reg(_) | Loc::Web(..)), e) = &b.stmts[si].kind
                && let Some((x, w)) = truncated(e)
                && x.count_loc(*t) == 0
            {
                known.insert(*t, (x.clone(), w));
                at.insert(*t, si);
            }
        }
    }
    // The truncations nothing reads any more: gone.
    for (bi, si, t) in dead {
        if !live_after(f, t, bi, si) && matches!(&f.blocks[bi].stmts[si].kind, StmtKind::Assign(l, _) if *l == t) {
            f.blocks[bi].stmts[si].kind = StmtKind::Nop;
        }
    }
    if floats_too {
        floor_guards(f);
    }
}

/// `if (fabsf(x) < 8388608.0f) y = floorf(x);` with `y` holding `x` before:
/// the test gcc writes round the idiom above, as a larger number has no
/// fraction. The call alone. Change 1008, `KIRE_FLOORF_IDIOM_OFF`.
fn floor_guards(f: &mut Func) {
    fn bare(e: &Expr) -> &Expr {
        match e {
            Expr::Bits(x, 4 | 8, _) => bare(x),
            x => x,
        }
    }
    for b in 0..f.blocks.len() {
        // The block: the call, and nothing else.
        let [a] = f.blocks[b].preds[..] else { continue };
        let [next] = f.blocks[b].succs[..] else { continue };
        let mut own = f.blocks[b].stmts.iter().filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)));
        let (Some(only), None) = (own.next(), own.next()) else { continue };
        let StmtKind::Assign(y, v) = &only.kind else { continue };
        let Expr::Call(c, args) = bare(v) else { continue };
        let (Callee::Named(n), [x]) = (&**c, &args[..]) else { continue };
        let limit = match n.trim_start_matches("__builtin_") {
            "floor" | "ceil" | "trunc" => 4503599627370496.0,
            "floorf" | "ceilf" | "truncf" => 8388608.0,
            _ => continue,
        };
        let (y, x) = (*y, bare(x).clone());
        if a == b || f.blocks[a].succs.len() != 2 || !f.blocks[a].succs.contains(&next) || next == b {
            continue;
        }
        let Some(end) = f.blocks[a].stmts.iter().rposition(|s| matches!(s.kind, StmtKind::Branch(..))) else { continue };
        let StmtKind::Branch(cond, ..) = &f.blocks[a].stmts[end].kind else { continue };
        // The test is of `x`'s size (or of `y`, a copy of it).
        let test = match cond {
            Expr::LNot(c) => &**c,
            c => c,
        };
        let Expr::Cmp(CmpOp::FGt | CmpOp::FLt | CmpOp::FGe | CmpOp::FLe, p, q, _) = test else { continue };
        let size = match (bare(p), bare(q)) {
            (Expr::FConst(k, _), e) | (e, Expr::FConst(k, _)) if *k == limit => e,
            _ => continue,
        };
        let Expr::Call(_, of) = size else { continue };
        if !of.iter().any(|e| *bare(e) == x || *bare(e) == Expr::Loc(y)) || of.iter().any(|e| bare(e).has_call()) {
            continue;
        }
        // `y` is `x` already, or was given it in the block before.
        let mut copy = None;
        if x != Expr::Loc(y) {
            let last = f.blocks[a].stmts[..end].iter().rposition(|s| s.defs().contains(&y));
            let Some(at) = last else { continue };
            let StmtKind::Assign(_, v) = &f.blocks[a].stmts[at].kind else { continue };
            let kept = f.blocks[a].stmts[at..end].iter().all(|s| s.defs().iter().all(|d| x.count_loc(*d) == 0));
            if *bare(v) != x || !kept {
                continue;
            }
            if f.blocks[a].stmts[at + 1..=end].iter().all(|s| !s.uses().contains(&y)) {
                copy = Some(at);
            }
        }
        let to = f.blocks[b].start;
        f.blocks[a].stmts[end].kind = StmtKind::Jump(to);
        f.blocks[a].succs = vec![b];
        f.blocks[next].preds.retain(|&p| p != a);
        if let Some(at) = copy {
            f.blocks[a].stmts[at].kind = StmtKind::Nop;
        }
    }
}
