//! `va_start(args, fmt)`, as the code of a function with a variable number
//! of arguments has it on x86-64 (System V) and AArch64: every argument
//! register it may be given one in saved on entry, and the `va_list` filled
//! in, `args[0].gp_offset = 16; args[0].reg_save_area = &var_b8; ...`. In C
//! only the call says where the arguments are: written out, the registers
//! are variables nothing set, and what C that compiles printed was made of
//! them. Change 1052, `KIRE_VA_START_WRITTEN_OUT`.

use super::ir::*;
use super::Conv;
use super::passes::Func;

/// The name the call has in the IR.
pub const VA_START: &str = "va_start";

/// The place of a `va_list` that is a pointer, which the code only ever has
/// in registers: `ap`.
pub const VA_LIST: i64 = 0x5c00_0000;

/// A write to the stack: where, how wide, what.
fn write(s: &Stmt) -> Option<(i64, u8, &Expr)> {
    match &s.kind {
        StmtKind::Assign(Loc::Stack(o, w), e) | StmtKind::Store(Expr::StackAddr(o), e, w) => Some((*o, *w, e)),
        _ => None,
    }
}

/// The registers' places a `va_list` at `at` was filled in with.
struct Start {
    at: i64,
    size: u32,
    /// The statements that fill it in.
    stmts: Vec<usize>,
    /// Where the registers are kept, from, to.
    saved: Vec<(i64, i64)>,
}

/// The `va_list`s block `b` fills in.
fn starts(b: &Block, conv: Conv) -> Vec<Start> {
    let writes: Vec<(usize, i64, u8, &Expr)> =
        b.stmts.iter().enumerate().filter_map(|(i, s)| write(s).map(|(o, w, e)| (i, o, w, e))).collect();
    // What is last written there before `from`, or first after it.
    let at = |o: i64, w: u8, near: usize| {
        writes.iter().filter(|x| x.1 == o && x.2 == w).min_by_key(|x| x.0.abs_diff(near)).map(|x| (x.0, x.3))
    };
    // A 32-bit number there, alone or with the one after or before it.
    let number = |o: i64, near: usize| -> Option<(usize, i32)> {
        if let Some((i, Expr::Const(v, _))) = at(o, 4, near) {
            return Some((i, *v as i32));
        }
        if let Some((i, Expr::Const(v, _))) = at(o, 8, near) {
            return Some((i, *v as i32));
        }
        match at(o - 4, 8, near) {
            Some((i, Expr::Const(v, _))) => Some((i, (*v >> 32) as i32)),
            _ => None,
        }
    };
    let address = |o: i64, near: usize| match at(o, 8, near) {
        Some((i, Expr::StackAddr(a))) => Some((i, *a)),
        _ => None,
    };
    let mut out = Vec::new();
    for &(i, o, w, e) in &writes {
        let Expr::StackAddr(top) = e else { continue };
        if w != 8 {
            continue;
        }
        let found = match conv {
            // { gp_offset, fp_offset, overflow_arg_area, reg_save_area }
            Conv::SysV => {
                let a = o - 16;
                let (Some((g, gp)), Some((v, fp)), Some((s, stack))) = (number(a, i), number(a + 4, i), address(a + 8, i)) else {
                    continue;
                };
                let good = (0..=48).contains(&gp) && gp % 8 == 0 && (48..=176).contains(&fp) && fp % 16 == 0 && stack >= 8;
                good.then(|| Start { at: a, size: 24, stmts: vec![g, v, s, i], saved: vec![(*top, top + 176)] })
            }
            // { __stack, __gr_top, __vr_top, __gr_offs, __vr_offs }
            Conv::Aapcs64 => {
                let a = o - 8;
                let (Some((s, stack)), Some((v, vtop)), Some((g, gr)), Some((n, vr))) =
                    (address(a, i), address(a + 16, i), number(a + 24, i), number(a + 28, i))
                else {
                    continue;
                };
                let good = (-64..=0).contains(&gr) && gr % 8 == 0 && (-128..=0).contains(&vr) && vr % 16 == 0 && stack >= 0;
                good.then(|| Start {
                    at: a,
                    size: 32,
                    stmts: vec![s, v, g, n, i],
                    saved: vec![(top + i64::from(gr), *top), (vtop + i64::from(vr), vtop)],
                })
            }
            _ => None,
        };
        let Some(mut x) = found else { continue };
        x.stmts.sort_unstable();
        x.stmts.dedup();
        // (Filled in at one go: nothing called meanwhile.)
        let (first, last) = (x.stmts[0], x.stmts[x.stmts.len() - 1]);
        if !b.stmts[first..=last].iter().any(|s| matches!(s.kind, StmtKind::Call { .. } | StmtKind::Asm { .. })) {
            out.push(x);
        }
    }
    out
}

/// A `va_list` found by `spread`: where, its size, the statements that fill
/// it in, the first first, and where the registers are kept.
type Spread = (i64, u32, Vec<(usize, usize)>, Vec<(i64, i64)>);

/// The writes of each place on the stack, its offset and its width: which
/// block's which statement, and what.
type Writes = std::collections::BTreeMap<(i64, u8), Vec<(usize, usize, Expr)>>;

/// The `va_list`s filled in here and there: a compiler moves what only one
/// way on reads there, `if (old) { args.__gr_offs = -48; ... } else {
/// args.__gr_offs = -48; ... }`. Each part always the same, and the first of
/// them on every way to the others.
fn spread(f: &Func, conv: Conv, done: &[(i64, u32)]) -> Vec<Spread> {
    // Each place written on the stack: the constants and addresses put
    // there.
    let mut writes: Writes = Default::default();
    let order = f.rpo();
    for &bi in &order {
        for (si, s) in f.blocks[bi].stmts.iter().enumerate() {
            if let Some((o, w, e @ (Expr::Const(..) | Expr::StackAddr(_)))) = write(s) {
                writes.entry((o, w)).or_default().push((bi, si, e.clone()));
            }
        }
    }
    let same = |o: i64, w: u8| -> Option<(&Expr, Vec<(usize, usize)>)> {
        let v = writes.get(&(o, w))?;
        // (Not one written again further on: started again.)
        let again = v.iter().any(|x| {
            let mut seen = vec![false; f.blocks.len()];
            let mut work = f.blocks[x.0].succs.clone();
            while let Some(b) = work.pop() {
                if b < seen.len() && !std::mem::replace(&mut seen[b], true) {
                    work.extend(&f.blocks[b].succs);
                }
            }
            v.iter().any(|y| seen[y.0] || y.0 == x.0 && y.1 != x.1)
        });
        (!again && v.iter().all(|x| x.2 == v[0].2)).then(|| (&v[0].2, v.iter().map(|x| (x.0, x.1)).collect()))
    };
    let number = |o: i64| -> Option<(i32, Vec<(usize, usize)>)> {
        if let Some((Expr::Const(v, _), p)) = same(o, 4).or_else(|| same(o, 8)) {
            return Some((*v as i32, p));
        }
        match same(o - 4, 8) {
            Some((Expr::Const(v, _), p)) => Some(((*v >> 32) as i32, p)),
            _ => None,
        }
    };
    let address = |o: i64| match same(o, 8) {
        Some((Expr::StackAddr(a), p)) => Some((*a, p)),
        _ => None,
    };
    let mut out = Vec::new();
    for &(o, w) in writes.keys() {
        // (Where its first member would be.)
        if w != 8 && w != 4 || done.iter().any(|d| d.0 == o) {
            continue;
        }
        let found = match conv {
            Conv::SysV => (|| {
                let (gp, a) = number(o)?;
                let (fp, b) = number(o + 4)?;
                let (stack, c) = address(o + 8)?;
                let (top, d) = address(o + 16)?;
                let good = (0..=48).contains(&gp) && gp % 8 == 0 && (48..=176).contains(&fp) && fp % 16 == 0 && stack >= 8;
                good.then(|| (24, [a, b, c, d].concat(), vec![(top, top + 176)]))
            })(),
            _ => (|| {
                let (stack, a) = address(o)?;
                let (top, b) = address(o + 8)?;
                let (vtop, c) = address(o + 16)?;
                let (gr, d) = number(o + 24)?;
                let (vr, e) = number(o + 28)?;
                let good = (-64..=0).contains(&gr) && gr % 8 == 0 && (-128..=0).contains(&vr) && vr % 16 == 0 && stack >= 0;
                good.then(|| (32, [a, b, c, d, e].concat(), vec![(top + i64::from(gr), top), (vtop + i64::from(vr), vtop)]))
            })(),
        };
        let Some((size, mut places, regs)) = found else { continue };
        let at = |b: usize| order.iter().position(|x| *x == b);
        places.sort_by_key(|p| (at(p.0), p.1));
        places.dedup();
        let first = places[0].0;
        // Not reached but through the first.
        let mut seen = vec![false; f.blocks.len()];
        let mut work = vec![0];
        while let Some(b) = work.pop() {
            if b != first && !std::mem::replace(&mut seen[b], true) {
                work.extend(f.blocks[b].succs.iter().copied().filter(|t| *t < f.blocks.len()));
            }
        }
        if places.iter().all(|p| p.0 == first || !seen[p.0]) {
            out.push((o, size, places, regs));
        }
    }
    out
}

fn call(at: i64, named: Expr) -> StmtKind {
    StmtKind::Call {
        ret: None,
        ret2: None,
        callee: Callee::Named(VA_START.into()),
        args: vec![Expr::StackAddr(at), named],
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: CallHints::default(),
    }
}

/// x64 Windows and 32-bit x86, where the arguments are all on the stack, or
/// have a place there the function puts them in, and a `va_list` is a
/// pointer to the first not named: `va_start(ap, fmt)`, and `ap` where the
/// code has that address, `&arg_18`.
fn pointer(f: &mut Func, named: Expr, compiled: bool) {
    let Some(p) = f.proto.as_ref().map(|p| p.variadic).or(Some(f.variadic)) else { return };
    if !p {
        return;
    }
    let n = f.params.len() as i64;
    let (first, homes) = match f.conv {
        Conv::Win64 => (8 + 8 * n, 40),
        // (Each a word: the last one's place says where they end.)
        _ => match f.params.last() {
            Some((Loc::Stack(o, w), _)) if *w <= 4 => (o + 4, 0),
            Some((Loc::Stack(o, 8), _)) => (o + 8, 0),
            _ => return,
        },
    };
    let is_home = |s: &Stmt| {
        write(s).is_some_and(|(o, _, e)| (first..homes).contains(&o) && matches!(e, Expr::Loc(Loc::Reg(_))))
    };
    let (mut taken, mut other) = (false, false);
    for s in f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !is_home(s)) {
        other |= s.defs().iter().chain(&s.uses()).any(|l| matches!(l, Loc::Stack(o, _) if (first..first + 0x1000).contains(o)));
        for e in s.exprs() {
            e.walk(&mut |x| match x {
                Expr::StackAddr(o) if *o == first => taken = true,
                Expr::StackAddr(o) if (first..first + 0x1000).contains(o) => other = true,
                _ => {}
            });
        }
    }
    if !taken || other {
        return;
    }
    let width = f.full;
    // (Put in a variable of its own there, `lea rax, [ebp+16]; mov [ebp-4],
    // rax`: that one, set where the code does.)
    let kept: Vec<Option<i64>> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| s.exprs().iter().any(|e| e.walk_any(&Expr::StackAddr(first))))
        .map(|s| write(s).filter(|w| w.1 == width && *w.2 == Expr::StackAddr(first)).map(|w| w.0))
        .collect();
    let at = match kept[..] {
        [Some(o), ref rest @ ..] if rest.iter().all(|x| *x == Some(o)) => o,
        _ => VA_LIST,
    };
    let ap = Loc::Stack(at, width);
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if is_home(s) {
                s.kind = StmtKind::Nop;
                continue;
            }
            if at != VA_LIST {
                if write(s).is_some_and(|w| w.0 == at && *w.2 == Expr::StackAddr(first)) {
                    s.kind = call(at, named.clone());
                }
                continue;
            }
            s.map_exprs(&mut |e| {
                e.map(&mut |x| if x == Expr::StackAddr(first) { Expr::Loc(ap) } else { x })
            });
        }
    }
    let is_list = |t: &str| matches!(t, "va_list" | "__builtin_va_list" | "__gnuc_va_list");
    let mut name = None;
    if at == VA_LIST {
        let Some(b) = f.blocks.first_mut() else { return };
        let addrs = b.stmts.first().map(|s| s.addrs.clone()).unwrap_or_default();
        b.stmts.insert(0, Stmt { kind: call(VA_LIST, named), addrs });
        // (Debug information's name for it, which has no place either.)
        let theirs = |n: &Option<String>, t: &str| n.clone().filter(|_| is_list(t));
        let gone = f.vars.iter().find_map(|(v, i)| {
            let n = theirs(&i.name, &i.ty.as_ref()?.text)?;
            let used = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
                s.defs().iter().chain(&s.uses()).any(|l| super::typing::Var::of_loc(l, width) == Some(*v))
            });
            (!used).then_some((*v, n))
        });
        if let Some((v, n)) = gone {
            f.vars.remove(&v);
            name = Some(n);
        }
    } else if f.vars.get(&super::typing::Var::Stack(at)).is_some_and(|i| i.ty.is_some()) {
        return;
    } else {
        name = f.vars.get(&super::typing::Var::Stack(at)).and_then(|i| i.name.clone());
    }
    f.vars.insert(
        super::typing::Var::Stack(at),
        super::typing::VarInfo {
            name,
            ty: Some(super::proto::CType {
                text: if compiled { "__builtin_va_list" } else { "va_list" }.into(),
                size: width.into(),
                kind: super::proto::TKind::Pointer,
                ..Default::default()
            }),
            debug: true,
        },
    );
}

/// `va_start` where the code does it, and the saving of the registers left
/// out where nothing else reads them there.
pub fn starting(f: &mut Func, compiled: bool) {
    if crate::switches::on("KIRE_VA_START_WRITTEN_OUT") {
        return;
    }
    let Some(last) = f.params.len().checked_sub(1) else { return };
    let named = Expr::Param(last as u32, f.params[last].1);
    if matches!(f.conv, Conv::Win64 | Conv::Cdecl32) {
        return pointer(f, named, compiled);
    }
    if !matches!(f.conv, Conv::SysV | Conv::Aapcs64) {
        return;
    }
    let mut saved: Vec<(i64, i64)> = Vec::new();
    let conv = f.conv;
    let mut lists = Vec::new();
    for b in &mut f.blocks {
        for x in starts(b, conv) {
            let end = x.stmts[x.stmts.len() - 1];
            for &i in &x.stmts {
                b.stmts[i].kind = StmtKind::Nop;
            }
            b.stmts[end].kind = call(x.at, named.clone());
            saved.extend(&x.saved);
            lists.push((x.at, x.size));
        }
    }
    for (at, size, places, regs) in spread(f, conv, &lists) {
        for &(bi, si) in &places {
            f.blocks[bi].stmts[si].kind = StmtKind::Nop;
        }
        let (bi, si) = places[0];
        f.blocks[bi].stmts[si].kind = call(at, named.clone());
        saved.extend(regs);
        lists.push((at, size));
    }
    if lists.is_empty() {
        return;
    }
    // (Its type, where debug information gives none.)
    for (o, size) in lists {
        let i = f.vars.entry(super::typing::Var::Stack(o)).or_insert(super::typing::VarInfo { name: None, ty: None, debug: true });
        if i.ty.as_ref().is_none_or(|t| t.size != size) {
            i.ty = Some(super::proto::CType {
                text: if compiled { "__builtin_va_list" } else { "va_list" }.into(),
                size,
                kind: super::proto::TKind::Aggregate,
                ..Default::default()
            });
        }
    }
    let within = |o: i64| saved.iter().any(|&(a, b)| a <= o && o < b);
    // The saves: an argument register's, or nothing's.
    let is_save = |s: &Stmt| {
        write(s).is_some_and(|(o, _, e)| {
            let mut e = e;
            while let Expr::Bits(x, ..) | Expr::Trunc(x, _) | Expr::Zext(x, ..) = e {
                e = x;
            }
            within(o) && matches!(e, Expr::Loc(Loc::Reg(_)) | Expr::Param(..))
        })
    };
    let other = f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !is_save(s)).any(|s| {
        let mut hit = s.defs().iter().chain(&s.uses()).any(|l| matches!(l, Loc::Stack(o, _) if within(*o)));
        for e in s.exprs() {
            e.walk(&mut |x| hit |= matches!(x, Expr::StackAddr(o) if within(*o)));
        }
        hit
    });
    if other {
        return;
    }
    let mut emptied: Vec<usize> = Vec::new();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        let mut some = false;
        for s in &mut b.stmts {
            if is_save(s) {
                s.kind = StmtKind::Nop;
                some = true;
            }
        }
        if some && b.stmts.iter().all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_))) && b.succs.len() == 1 {
            emptied.push(bi);
        }
    }
    // (`if (al != 0)` around the vector ones'.)
    for e in emptied {
        let next = f.blocks[e].succs[0];
        let [from] = f.blocks[e].preds[..] else { continue };
        let (skip, after) = (f.blocks[e].start, f.blocks[next].start);
        let b = &mut f.blocks[from];
        if let Some(Stmt { kind, .. }) = b.stmts.last_mut()
            && let StmtKind::Branch(_, t, u) = kind
            && (*t == skip && *u == after || *u == skip && *t == after)
        {
            *kind = StmtKind::Jump(after);
            b.succs = vec![next];
        }
    }
    f.relink();
}
