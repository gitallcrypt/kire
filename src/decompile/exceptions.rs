//! Exception handling put into the function: `try` and `__try` blocks, their
//! filters and handlers, clean-up pieces, 32-bit x86's frames.

use super::*;

/// MSVC's try blocks from its protected ranges: a range's clauses are
/// those of every try block it is in, the innermost first (the tables
/// flatten nested blocks), and one block's code can be in several ranges
/// (clang splits a `__finally`'s around an inner `__try`). Each run of
/// clauses that starts some range's list is a block's; its ranges (a few
/// bytes apart at most) joined are its extent. Cleanups (destructors
/// run while unwinding) aren't clauses; a range with an exception
/// specification isn't written as code.
pub(super) fn try_blocks(
    f: &mut passes::Func,
    regions: &[(u64, u64, Vec<crate::eh::Action>)],
    enclosing: &[Vec<crate::eh::Action>],
    frame: Option<i64>,
    names: &dyn Fn(u64) -> Option<String>,
    // (32-bit: a block's ranges are one block however far apart, the
    // code between them not its handlers'.)
    join_far: bool,
) {
    use crate::eh::Action;
    let key = |a: &Action| (a.target(), a.describe(names));
    // Ranges with only destructors to run (no catch): said in one line.
    if !crate::switches::on("KIRE_CLEANUP_LINES_OFF") {
        for (b, e, acts) in regions {
            if let Some(Action::Cleanup { target }) = acts.first()
                && acts.iter().all(|a| matches!(a, Action::Cleanup { .. }))
            {
                f.try_regions.push(passes::TryRegion {
                    begin: *b,
                    end: *e,
                    seh: false,
                    clauses: vec![("cleanup".into(), *target)],
                    objs: vec![None],
                    pad: None,
                    level: 0,
                });
            }
        }
    }
    let seqs: Vec<(u64, u64, Vec<Action>)> = regions
        .iter()
        .filter(|r| !r.2.iter().any(|a| matches!(a, Action::Spec { .. })))
        .map(|r| {
            (
                r.0,
                r.1,
                r.2.iter()
                    .filter(|a| !matches!(a, Action::Cleanup { .. }))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .filter(|r| !r.2.is_empty())
        .collect();
    // (A catch block's code in the function, in the blocks around its try
    // block: held by them, not a block of its own. 32-bit MSVC.)
    let held: Vec<(u64, u64)> = seqs
        .iter()
        .filter(|r| {
            seqs.iter().any(|q| {
                q.0 != r.0
                    && q.2.len() > r.2.len()
                    && q.2.iter().any(|a| a.target() == r.0)
                    && q.2[q.2.len() - r.2.len()..]
                        .iter()
                        .zip(&r.2)
                        .all(|(x, y)| key(x) == key(y))
            })
        })
        .map(|r| (r.0, r.1))
        .collect();
    for &(b, e) in &held {
        f.held_pads.push((b, e, 0));
    }
    let seqs: Vec<(u64, u64, Vec<Action>)> = seqs
        .iter()
        .filter(|r| {
            !seqs.iter().any(|q| {
                q.0 != r.0
                    && q.2.len() > r.2.len()
                    && q.2.iter().any(|a| a.target() == r.0)
                    && q.2[q.2.len() - r.2.len()..]
                        .iter()
                        .zip(&r.2)
                        .all(|(x, y)| key(x) == key(y))
            })
        })
        .cloned()
        .collect();
    let starts: Vec<(u64, String)> = seqs
        .iter()
        .map(|r| key(&r.2[0]))
        .chain(enclosing.iter().filter_map(|l| {
            l.iter()
                .find(|a| !matches!(a, Action::Cleanup { .. }))
                .map(key)
        }))
        .collect();
    // Block (its clauses) -> its ranges, and how deep it is.
    type Block = (Vec<Action>, Vec<(u64, u64)>, usize);
    let mut blocks: Vec<Block> = Vec::new();
    for (b, e, acts) in &seqs {
        let mut i = 0;
        let mut level = 0;
        while i < acts.len() {
            let mut j = i + 1;
            while j < acts.len() && !starts.contains(&key(&acts[j])) {
                j += 1;
            }
            let group = acts[i..j].to_vec();
            match blocks.iter_mut().find(|x| {
                x.0.len() == group.len() && x.0.iter().zip(&group).all(|(p, q)| key(p) == key(q))
            }) {
                Some(x) => {
                    x.1.push((*b, *e));
                    x.2 = x.2.max(level);
                }
                None => blocks.push((group, vec![(*b, *e)], level)),
            }
            i = j;
            level += 1;
        }
    }
    for (acts, mut ranges, level) in blocks {
        let seh = acts
            .iter()
            .any(|a| matches!(a, Action::Except { .. } | Action::Finally { .. }));
        let ok = if seh {
            acts.len() == 1
        } else {
            acts.iter().all(|a| matches!(a, Action::Catch { .. }))
        };
        if !ok {
            continue;
        }
        ranges.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (b, e) in ranges {
            let far_ok = join_far
                && !crate::switches::on("KIRE_EH32_SPLIT_RANGES")
                && joined
                    .last()
                    .is_some_and(|l| !acts.iter().any(|a| a.target() >= l.1 && a.target() < b));
            match joined.last_mut() {
                Some(l) if b <= l.1 + 16 || far_ok => l.1 = l.1.max(e),
                _ => joined.push((b, e)),
            }
        }
        for (b, e) in joined {
            f.try_regions.push(passes::TryRegion {
                begin: b,
                end: e,
                seh,
                clauses: acts
                    .iter()
                    .map(|a| (a.describe(names), a.target()))
                    .collect(),
                objs: acts
                    .iter()
                    .map(|a| match a {
                        Action::Catch {
                            ty: Some(t),
                            obj: Some(d),
                            ..
                        } => Some((t.clone(), frame? + d)),
                        _ => None,
                    })
                    .collect(),
                pad: None,
                level,
            });
        }
    }
}

/// The registers an ARM64 Windows funclet at `start` is called with its
/// function's frame in, each from its second argument.
pub fn funclet_registers(obj: &Obj, ctx: &Ctx, start: u64) -> Vec<(u8, i64)> {
    if obj.arch != crate::model::Arch::Aarch64 || crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF") {
        return Vec::new();
    }
    // (The function around it, not a funclet around this one.)
    let up = |a: u64| ctx.eh.at_start(a).iter().find_map(|e| e.parent);
    let Some(mut parent) = up(start) else { return Vec::new() };
    for _ in 0..8 {
        match up(parent) {
            Some(p) if p != parent => parent = p,
            _ => break,
        }
    }
    frame_registers(obj, ctx, parent)
}

/// The registers the ARM64 Windows function at `start` keeps its frame in,
/// from what it gives its funclets as their second argument.
pub(super) fn frame_registers(obj: &Obj, ctx: &Ctx, start: u64) -> Vec<(u8, i64)> {
    let Some(frame) = crate::eh::arm64_frame(obj, start) else { return Vec::new() };
    let given = match frame.regs.iter().find(|r| r.0 == 29) {
        Some(r) if seh_tables(ctx, start) => r.1,
        _ => 0,
    };
    frame.regs.iter().map(|r| (r.0, r.1 - given)).collect()
}

/// The frame the funclets of the function at `start` get as their second
/// argument, from the stack pointer at entry. ARM64's with structured
/// exceptions get the function's x29 (`mov x29, x1`), and with C++'s the
/// stack pointer as it came.
pub(super) fn funclet_frame(obj: &Obj, ctx: &Ctx, start: u64) -> Option<i64> {
    let e = crate::eh::establisher_offset(obj, start)?;
    if obj.arch != crate::model::Arch::Aarch64 || !seh_tables(ctx, start) {
        return Some(e);
    }
    let f = crate::eh::arm64_frame(obj, start)?;
    f.regs.iter().find(|r| r.0 == 29).map(|r| r.1 + f.pushed)
}

/// Is the function at `start` a piece the unwinder runs, a `__finally`
/// block or (ARM64) a clean-up? It returns nothing. (x64's tables name
/// destructors themselves as clean-ups.)
pub(super) fn for_the_unwinder(obj: &Obj, ctx: &Ctx, start: u64) -> bool {
    let arm64 = obj.arch == crate::model::Arch::Aarch64;
    !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF")
        && ctx.eh.at_start(start).iter().any(|e| {
            e.parent.is_some()
                && matches!(e.role.as_deref(), Some("__finally" | "cleanup"))
                && arm64
        })
}

/// Are the exception tables of the function at `start` those of `__try`?
pub(super) fn seh_tables(ctx: &Ctx, start: u64) -> bool {
    ctx.eh.at_start(start).iter().any(|e| e.scheme == crate::eh::Scheme::Seh)
}

/// The end of a `__try` block MSVC gives a range of its own, one that only
/// keeps a register in the frame (`return *p;`'s value): nothing there can
/// fail, and as a block of its own it is a second `__try` with the same
/// `__except`. Left out. Change 1065, `KIRE_QUIET_TRY_KEPT`.
pub(super) fn quiet_ends_of_try(f: &mut passes::Func) {
    use ir::{Expr, StmtKind};
    if crate::switches::on("KIRE_QUIET_TRY_KEPT") {
        return;
    }
    let fails = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| hit |= !matches!(x, Expr::Const(..) | Expr::Loc(_) | Expr::Param(..) | Expr::StackAddr(_) | Expr::Global(_)));
        hit
    };
    let quiet = |r: &passes::TryRegion| {
        f.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter(|s| s.addrs.iter().any(|a| (r.begin..r.end).contains(a)))
            .all(|s| match &s.kind {
                StmtKind::Nop | StmtKind::Jump(_) => true,
                StmtKind::Assign(_, e) | StmtKind::Store(Expr::StackAddr(_), e, _) => !fails(e),
                _ => false,
            })
    };
    let out: Vec<usize> = (0..f.try_regions.len())
        .filter(|&i| {
            let r = &f.try_regions[i];
            r.seh
                && quiet(r)
                && f.try_regions.iter().enumerate().any(|(k, o)| k != i && o.clauses == r.clauses && !quiet(o))
        })
        .collect();
    let gone: Vec<(u64, u64)> = out.iter().map(|&i| (f.try_regions[i].begin, f.try_regions[i].end)).collect();
    f.tries.retain(|t| !gone.contains(&(t.0, t.1)));
    let mut i = 0;
    f.try_regions.retain(|_| {
        i += 1;
        !out.contains(&(i - 1))
    });
}

/// What an `__except` block's filter gives: a call of this, no function of
/// the program's, with it.
pub(super) const FILTER: &str = "__except_filter";

/// `__except` filters in code, by the block they are for; 32-bit's are
/// the function's own code, what one leaves in eax its value, whatever the
/// function returns. Change 1065.
pub(super) fn except_filters(f: &mut passes::Func, regions: &[(u64, u64, Vec<crate::eh::Action>)]) {
    for a in regions.iter().flat_map(|r| &r.2) {
        let Some(c) = a.filter_code() else { continue };
        if f.filters.insert(a.target(), c).is_some() || f.conv != Conv::Cdecl32 {
            continue;
        }
        let value = ir::Expr::reg(f.ret_regs.0);
        if let Some(b) = f.blocks.iter_mut().find(|b| b.start == c)
            && matches!(b.stmts.last().map(|s| &s.kind), Some(ir::StmtKind::Return(_)))
            && let Some(last) = b.stmts.pop()
        {
            let at = last.addrs.first().copied().unwrap_or(c);
            b.stmts.push(ir::Stmt::new(filter_value(value), at));
            b.stmts.push(ir::Stmt::new(ir::StmtKind::NoReturn, at));
        }
    }
}

pub(super) fn named_call(n: &str, args: Vec<ir::Expr>) -> ir::Expr {
    ir::Expr::Call(Box::new(ir::Callee::Named(n.into())), args)
}

pub(super) fn filter_value(e: ir::Expr) -> ir::StmtKind {
    ir::StmtKind::Call {
        ret: None,
        ret2: None,
        callee: ir::Callee::Named(FILTER.into()),
        args: vec![e],
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: Default::default(),
    }
}

/// A filter shown at the end, not in the `__except`'s brackets: its value
/// returned, as code of its own says it.
pub(super) fn filter_returned(st: &mut ir::Stmt) {
    if let ir::StmtKind::Call { callee: ir::Callee::Named(n), args, .. } = &mut st.kind
        && n == FILTER
    {
        st.kind = ir::StmtKind::Return(args.pop());
    }
}

/// What statements that do nothing else give: what they return, or what
/// `FILTER` is called with. Variables set on the way are written out.
pub(super) fn only_value<'a>(stmts: impl Iterator<Item = &'a ir::Stmt>) -> Option<ir::Expr> {
    use ir::{Callee, Expr, Loc, StmtKind};
    let calls = |e: &Expr| {
        let mut n = 0;
        e.walk(&mut |x| n += usize::from(matches!(x, Expr::Call(..))));
        n
    };
    let mut set: Vec<(Loc, Expr)> = Vec::new();
    let mut value: Option<Expr> = None;
    // (A call whose result nothing takes: the value, where it is last.)
    let mut last: Option<Expr> = None;
    let mut called = 0;
    for st in stmts {
        let known = |e: &Expr| {
            e.clone().map(&mut |x| match &x {
                Expr::Loc(l) => set.iter().rev().find(|s| s.0 == *l).map_or(x, |s| s.1.clone()),
                _ => x,
            })
        };
        if value.is_some() && !matches!(st.kind, StmtKind::Nop | StmtKind::NoReturn) {
            return None;
        }
        match &st.kind {
            StmtKind::Nop | StmtKind::Jump(_) | StmtKind::NoReturn => {}
            StmtKind::Call { callee: Callee::Named(n), args, .. } if n == FILTER => value = Some(known(args.first()?)),
            StmtKind::Return(Some(e)) => value = Some(known(e)),
            StmtKind::Return(None) => value = Some(last.take()?),
            StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Stack(..)), e) => {
                let e = known(e);
                called += calls(&e);
                set.push((*l, e));
            }
            // (Its own frame's: registers kept, its arguments.)
            StmtKind::Store(Expr::StackAddr(_), e, _) if calls(e) == 0 => {}
            StmtKind::Store(a, Expr::Param(0, _), _) if a.only_param(1) => {}
            StmtKind::Call { ret, ret2: None, callee, args, .. } if last.is_none() => {
                let e = Expr::Call(Box::new(callee.clone()), args.iter().map(known).collect());
                called += calls(&e);
                match ret {
                    Some(l) => set.push((*l, e)),
                    None => last = Some(e),
                }
            }
            _ => return None,
        }
    }
    // (Every call it makes is in it, once.)
    value.filter(|e| last.is_none() && (called == 0 || calls(e) == called))
}

/// x64 and ARM64: the filters, functions of their own given the
/// exception's record and the function's frame, brought into `f` where
/// they are one expression.
pub(super) fn bring_filters(obj: &Obj, ctx: &Ctx, f: &mut passes::Func, frame: i64) {
    use ir::{Expr, Loc, StmtKind};
    let filters: Vec<(u64, u64)> = f.filters.iter().map(|(t, c)| (*t, *c)).collect();
    for (target, c) in filters {
        if f.blocks.iter().any(|b| b.start == c) {
            continue;
        }
        let Some(fe) = ctx.eh.at_start(c).iter().find(|e| e.end > e.start) else { continue };
        let Ok((g, _)) = final_ir(obj, ctx, c, fe.end - fe.start) else { continue };
        let mut e = match only_value(g.rpo_from(0).into_iter().flat_map(|b| &g.blocks[b].stmts)) {
            Some(e) => e,
            None => continue,
        };
        let mut ok = true;
        e.walk(&mut |x| {
            if matches!(x, Expr::Loc(Loc::Stack(..) | Loc::Reg(_)) | Expr::StackAddr(_)) || matches!(x, Expr::Param(k, _) if *k > 1) {
                ok = false;
            }
        });
        if !ok {
            continue;
        }
        e = e.map(&mut |x| match x {
            Expr::Param(0, _) => named_call("_exception_info", Vec::new()),
            Expr::Param(1, _) => Expr::StackAddr(frame),
            x => x,
        });
        f.entry_notes.insert(c, format!("exception filter for {target:#x}"));
        f.blocks.push(ir::Block {
            start: c,
            stmts: vec![ir::Stmt::new(filter_value(e), c), ir::Stmt::new(StmtKind::NoReturn, c)],
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }
}

/// The value of a filter whose code is `body` (`filter_value`), and only
/// that: what `__except` has in its brackets.
pub(super) fn filter_expression(f: &passes::Func, body: &[structure::Node]) -> Option<ir::Expr> {
    use ir::{Callee, Expr, Loc};
    let mut stmts: Vec<&ir::Stmt> = Vec::new();
    for n in body {
        match n {
            structure::Node::Block(b) => stmts.extend(&f.blocks.get(*b)?.stmts),
            structure::Node::Stmt(s) => stmts.push(s),
            structure::Node::Label(_) => {}
            _ => return None,
        }
    }
    // (32-bit: the runtime leaves the exception's record at `[ebp-0x14]`.)
    let x86 = f.conv == Conv::Cdecl32;
    let is_info = |e: &Expr| matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "_exception_info"));
    let e = only_value(stmts.into_iter())?.map(&mut |x| match x {
        Expr::Loc(Loc::Stack(-0x18, 4)) if x86 => named_call("_exception_info", Vec::new()),
        Expr::Load(a, 4, _) if x86 && matches!(*a, Expr::StackAddr(-0x18)) => named_call("_exception_info", Vec::new()),
        x => x,
    });
    Some(e.map(&mut |x| match x {
        Expr::Load(a, 4, _) if matches!(&*a, Expr::Load(b, _, _) if is_info(b)) => named_call("_exception_code", Vec::new()),
        x => x,
    }))
}

/// ARM64 Windows: a funclet is called with the registers its function
/// keeps its frame in as they were there (`add x0, x26, #0x1978`), and with
/// the frame as its second argument, as x64's: those registers worked out
/// from it, so that what it reads through them is the function's variables
/// where it is brought in (`inline_funclets`), and a parameter where it
/// stands alone, not a register nothing sets. Change 1063.
pub(super) fn arm64_funclet_frame(obj: &Obj, ctx: &Ctx, start: u64, f: &mut passes::Func) {
    use ir::{BinOp, Expr, Loc, Stmt, StmtKind};
    if f.conv != Conv::Aapcs64 {
        return;
    }
    for (r, off) in funclet_registers(obj, ctx, start) {
        let l = Loc::Reg(r);
        // (Kept in its own frame, not a use.)
        let saved = |s: &Stmt| matches!(&s.kind, StmtKind::Store(_, Expr::Loc(x), 8) if *x == l);
        let read = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| s.uses().contains(&l) && !saved(s));
        let Some(b) = f.blocks.iter_mut().find(|b| b.start == start) else { return };
        if !read {
            continue;
        }
        let at = b.stmts.iter().position(saved).map_or(0, |k| k + 1);
        let from = b.stmts.get(at).or(b.stmts.last()).and_then(|s| s.addrs.first()).copied().unwrap_or(start);
        let e = Expr::bin(BinOp::Add, Expr::reg(1), Expr::c(off as u64, 8), 8);
        b.stmts.insert(at, Stmt::new(StmtKind::Assign(l, e), from));
    }
}

/// The funclets of `f`'s `try` blocks (MSVC x64: a catch or `__finally`
/// block compiled as a function of its own, given the function's frame as
/// its second argument) brought into `f` as code reached only by an
/// exception, each noted with its clause: their second argument is `f`'s
/// establisher frame, so what they do to `f`'s variables reads as that.
/// Not one that keeps anything of its own on the stack or reads its other
/// arguments (the exception).
pub(super) fn inline_funclets(obj: &Obj, ctx: &Ctx, start: u64, f: &mut passes::Func) {
    let x86 = eh32(obj, ctx, start);
    let Some(frame) = funclet_frame(obj, ctx, start).or_else(|| x86.map(|_| -4)) else {
        return;
    };
    if let Some(fe) = x86 {
        eh32_frame_code(f, fe, ctx);
    }
    // MSVC's slot for the runtime, set to -2 by the prologue: no code of
    // the program's (`var_20 = -2;`).
    if let Some(fe) = ctx.eh.find_start(start)
        && let Some(d) = crate::eh::unwind_help(obj, fe)
        && !crate::switches::on("KIRE_UNWIND_HELP_KEEP")
    {
        let slot = frame + d;
        for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
            let it = match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), ir::Expr::Const(..)) => *o == slot,
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Const(..), _) => *o == slot,
                _ => false,
            };
            if it {
                st.kind = ir::StmtKind::Nop;
            }
        }
    }
    quiet_ends_of_try(f);
    if f.try_regions.is_empty() || crate::switches::on("KIRE_TRY_BLOCKS_OFF") {
        return;
    }
    let names = |a: u64| (ctx.name_at)(a);
    let names: &dyn Fn(u64) -> Option<String> = &names;
    let mut done: crate::hmap::HashSet<u64> = Default::default();
    // (Clause, its funclet, the function whose tables name it.)
    let mut work: Vec<(String, u64, u64)> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|(w, t)| (w.clone(), *t, start)))
        .rev()
        .collect();
    let mut brought = false;
    // Where each catch funclet says the function goes on.
    let mut conts: crate::hmap::HashMap<u64, u64> = Default::default();
    let parent_lists: Vec<Vec<u64>> = ctx
        .eh
        .iter()
        .filter(|e| e.start == start)
        .flat_map(|e| e.regions.iter())
        .map(|r| r.actions.iter().map(|a| a.target()).collect())
        .collect();
    while let Some((what, t, owner)) = work.pop() {
        if !done.insert(t) || f.blocks.iter().any(|b| b.start == t) {
            continue;
        }
        let Some(fe) = ctx.eh.at_start(t).iter().find(|e| {
            // (Or the piece of two functions, folded into one by the
            // linker, which names one of them. Change 1063.)
            e.end > e.start
                && (e.parent == Some(start)
                    || owner != start
                    || what == "cleanup" && !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF"))
        }) else {
            continue;
        };
        // (ARM64: its registers were worked out from the frame of the
        // function its tables name.)
        let frame = match fe.parent {
            Some(p) if p != start && obj.arch == crate::model::Arch::Aarch64 => {
                let theirs = funclet_registers(obj, ctx, t);
                let ours = frame_registers(obj, ctx, start);
                match (theirs.as_slice(), ours.as_slice()) {
                    ([a], [b]) if a.0 == b.0 => frame + b.1 - a.1,
                    (a, b) if a == b => frame,
                    _ => continue,
                }
            }
            _ => frame,
        };
        // Its own try blocks (a try in a catch): the clauses of its ranges
        // the function's own ranges don't end with (FuncInfo lists the
        // blocks around it too; FuncInfo4's funclets list only theirs).
        let mut own: Vec<(u64, u64, Vec<crate::eh::Action>)> = Vec::new();
        for r in &fe.regions {
            let l: Vec<u64> = r.actions.iter().map(|a| a.target()).collect();
            let keep = (0..=l.len())
                .find(|&k| k == l.len() || parent_lists.iter().any(|p| p.ends_with(&l[k..])))
                .unwrap_or(l.len());
            if keep > 0 {
                own.push((r.begin, r.end, r.actions[..keep].to_vec()));
            }
        }
        let own_ok = own.iter().all(|(_, _, a)| {
            a.iter()
                .all(|x| matches!(x, crate::eh::Action::Catch { .. }))
        }) && !crate::switches::on("KIRE_CATCH_TRY_OFF");
        if !own.is_empty() && !own_ok {
            continue;
        }
        let fh4_conts: Vec<u64> = ctx
            .eh
            .iter()
            .filter(|e| e.start == owner)
            .flat_map(|e| e.regions.iter())
            .flat_map(|r| r.actions.iter())
            .find_map(|a| match a {
                crate::eh::Action::Catch { target, conts, .. } if *target == t => {
                    Some(conts.clone())
                }
                _ => None,
            })
            .unwrap_or_default();
        let Ok((mut g, _)) = final_ir(obj, ctx, t, fe.end - fe.start) else {
            continue;
        };
        // (Its arguments kept in its own home area: nothing of the code.)
        for st in g.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
            let home = match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), ir::Expr::Param(..)) => *o > 0,
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Param(..), _) => *o > 0,
                _ => false,
            };
            if home {
                st.kind = ir::StmtKind::Nop;
            }
        }
        let mut ok = true;
        for st in g.blocks.iter().flat_map(|b| &b.stmts) {
            if st
                .defs()
                .into_iter()
                .chain(st.uses())
                .any(|l| matches!(l, ir::Loc::Stack(..)))
            {
                ok = false;
            }
            for e in st.exprs() {
                e.walk(&mut |x| match x {
                    ir::Expr::StackAddr(_) => ok = false,
                    ir::Expr::Param(k, _) if *k != 1 => ok = false,
                    _ => {}
                });
            }
        }
        if !ok || g.blocks.is_empty() {
            continue;
        }
        // (A return shared by paths that each give it a number: FuncInfo4's
        // continuation chosen by the path. Each returns its own.)
        split_returned_numbers(&mut g);
        for b in &mut g.blocks {
            for st in &mut b.stmts {
                st.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        ir::Expr::Param(1, _) => ir::Expr::StackAddr(frame),
                        x => x,
                    })
                });
                // (Where it goes on after a catch is where the `try`
                // statement does.)
                if let ir::StmtKind::Return(r) = &st.kind {
                    fn addr(e: &ir::Expr) -> Option<u64> {
                        match e {
                            ir::Expr::Global(a) | ir::Expr::Const(a, _) => Some(*a),
                            ir::Expr::Bin(ir::BinOp::Add, x, y, _) => {
                                Some(addr(x)?.wrapping_add(addr(y)?))
                            }
                            _ => None,
                        }
                    }
                    if let Some(a) = r.as_ref().and_then(addr) {
                        // (FuncInfo4: the number of the continuation.)
                        let a = match fh4_conts.get(a as usize) {
                            Some(&c) if a < 2 => c,
                            _ => a,
                        };
                        // (Code nothing else reaches, which the clause
                        // alone goes on to: MSVC's own exits for each
                        // clause, `return 2` for `catch (...) { return 2;
                        // }`. Its code, written in the clause.)
                        if a != start
                            && !crate::switches::on("KIRE_CATCH_EXITS_OFF")
                            && f.blocks
                                .iter()
                                .find(|b| b.start == a)
                                .is_some_and(|b| b.preds.is_empty())
                        {
                            st.kind = ir::StmtKind::Jump(a);
                            continue;
                        }
                        conts.insert(t, a);
                    }
                    st.kind = ir::StmtKind::Return(None);
                }
            }
        }
        g.simplify_all();
        passes::propagate(&mut g);
        let base = f.blocks.len();
        for mut b in g.blocks {
            b.succs.iter_mut().for_each(|x| *x += base);
            b.preds.iter_mut().for_each(|x| *x += base);
            f.blocks.push(b);
        }
        f.entry_notes.insert(t, what);
        brought = true;
        for (b, e, acts) in own {
            // (C++'s ranges end a byte past the call's return address.)
            let e = if f
                .blocks
                .iter()
                .flat_map(|x| x.stmts.iter())
                .any(|s| s.addrs.contains(&(e - 1)))
                && e > b + 1
                && !crate::switches::on("KIRE_TRY_END_AS_IS")
            {
                e - 1
            } else {
                e
            };
            let b = f
                .blocks
                .iter()
                .flat_map(|x| x.stmts.iter())
                .flat_map(|s| s.addrs.iter().copied())
                .filter(|&a| a <= b)
                .max()
                .unwrap_or(b);
            for a in acts.iter().rev() {
                work.push((a.describe(names), a.target(), t));
            }
            f.try_regions.push(passes::TryRegion {
                begin: b,
                end: e,
                seh: false,
                clauses: acts
                    .iter()
                    .map(|a| (a.describe(names), a.target()))
                    .collect(),
                objs: acts
                    .iter()
                    .map(|a| match a {
                        crate::eh::Action::Catch {
                            ty: Some(ty),
                            obj: Some(d),
                            ..
                        } => Some((ty.clone(), frame + d)),
                        _ => None,
                    })
                    .collect(),
                pad: None,
                level: 0,
            });
        }
    }
    if x86.is_none() && !f.filters.is_empty() {
        let n = f.blocks.len();
        bring_filters(obj, ctx, f, frame);
        brought |= f.blocks.len() > n;
    }
    // 32-bit MSVC: catch blocks are code of the function's, ending with
    // the address it goes on at (`mov eax, cont; ret`).
    if let Some(fe) = x86
        && fe.scheme == crate::eh::Scheme::Cxx3
    {
        brought |= eh32_catch_exits(f, fe, &mut conts);
    }
    if brought {
        f.link();
        f.simplify_all();
    }
    if brought && !crate::switches::on("KIRE_CATCH_RETURNS_OFF") {
        catch_returns(f, &conts);
    }
    let clause_starts: Vec<u64> = conts.keys().copied().collect();
    // Code between a protected range and where its catches resume that
    // can't throw (no calls: `r += 10` after an inner block): in the block
    // too, as written.
    for i in 0..f.try_regions.len() {
        let r = &f.try_regions[i];
        let Some(c) = r
            .clauses
            .iter()
            .filter_map(|(_, t)| conts.get(t))
            .copied()
            .max()
        else {
            continue;
        };
        if c <= r.end
            || r.clauses
                .iter()
                .any(|(_, t)| conts.get(t).is_some_and(|x| *x != c))
        {
            continue;
        }
        let calls = f
            .blocks
            .iter()
            .filter(|b| !clause_starts.contains(&b.start))
            .flat_map(|b| b.stmts.iter())
            .filter(|s| s.addrs.iter().any(|a| *a >= r.end && *a < c))
            .any(|s| {
                let mut call = matches!(s.kind, ir::StmtKind::Call { .. });
                for e in s.exprs() {
                    e.walk(&mut |x| call |= matches!(x, ir::Expr::Call(..)));
                }
                call
            });
        // (A slot a clause sets that this code sets too: only where the
        // code it goes on to still reads the slot, not a value worked out
        // from this code alone: `return 1` for `var_14 = 1; return
        // var_14;`.)
        let stored = |st: &ir::Stmt| -> Option<i64> {
            match &st.kind {
                ir::StmtKind::Assign(ir::Loc::Stack(o, _), _) => Some(*o),
                ir::StmtKind::Store(ir::Expr::StackAddr(o), ..) => Some(*o),
                _ => None,
            }
        };
        let clause_slots: Vec<i64> = f
            .blocks
            .iter()
            .filter(|b| r.clauses.iter().any(|c| c.1 == b.start))
            .flat_map(|b| b.stmts.iter())
            .filter_map(stored)
            .collect();
        let gap_slots: Vec<i64> = f
            .blocks
            .iter()
            .filter(|b| !clause_starts.contains(&b.start))
            .flat_map(|b| b.stmts.iter())
            .filter(|s| s.addrs.iter().any(|a| *a >= r.end && *a < c))
            .filter_map(stored)
            .filter(|o| clause_slots.contains(o))
            .collect();
        let reads_at_c = |o: i64| {
            f.blocks
                .iter()
                .filter(|b| !clause_starts.contains(&b.start))
                .find_map(|b| {
                    let k = b.stmts.iter().position(|s| {
                        s.addrs.contains(&c) && !matches!(s.kind, ir::StmtKind::Jump(_))
                    })?;
                    b.stmts[k..]
                        .iter()
                        .find(|s| !matches!(s.kind, ir::StmtKind::Nop))
                })
                .is_some_and(|s| {
                    s.uses().contains(&ir::Loc::Stack(o, 4))
                        || s.uses()
                            .iter()
                            .any(|l| matches!(l, ir::Loc::Stack(x, _) if *x == o))
                        || s.exprs().iter().any(|e| {
                            let mut r = false;
                            e.walk(&mut |x| r |= matches!(x, ir::Expr::StackAddr(a) if *a == o));
                            r
                        })
                })
        };
        if !calls && gap_slots.iter().all(|&o| reads_at_c(o)) {
            f.try_regions[i].end = c;
        }
    }
    // A clause that goes on where the code after its block isn't (code
    // between the protected range and where the catch resumes): written
    // as a block, it would run that code; left as it was.
    let resumes = |f: &passes::Func, t: u64| -> bool {
        f.blocks
            .iter()
            .filter(|b| b.start == t)
            .flat_map(|b| b.stmts.iter())
            .any(|s| matches!(s.kind, ir::StmtKind::Return(None)))
    };
    let bad: Vec<usize> = f
        .try_regions
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.clauses.iter().any(|(_, t)| {
                let Some(&c) = conts.get(t) else { return false };
                resumes(f, *t)
                    && f.blocks
                        .iter()
                        .filter(|b| !clause_starts.contains(&b.start))
                        .flat_map(|b| b.stmts.iter())
                        .any(|s| {
                            !matches!(s.kind, ir::StmtKind::Nop)
                                && s.addrs.iter().any(|a| *a >= r.end && *a < c)
                        })
            })
        })
        .map(|(i, _)| i)
        .collect();
    for i in bad.into_iter().rev() {
        f.try_regions.remove(i);
    }
    // With every funclet of the function brought in, what reads its frame
    // is all here: the frame kept in memory for them needn't show.
    let funclets_in = ctx
        .eh
        .iter()
        .filter(|e| e.parent == Some(start))
        .all(|e| f.blocks.iter().any(|b| b.start == e.start));
    if f.frame_shared
        && funclets_in
        && !crate::switches::on("KIRE_FRAME_STORES_KEEP")
        && !crate::switches::on("KIRE_UNWIND_HELP_KEEP")
    {
        frame_stores(f);
        for n in &mut f.notes {
            if n == "funclets use this frame: stack variables are kept in memory" {
                *n = "funclets use this frame (brought in)".into();
            }
        }
    }
}

/// The funclets of the function at `start` (its catch and `__finally`
/// blocks, compiled as functions of their own) store nothing through a
/// pointer: they can't change a slot of its frame (a parameter's home slot
/// stays what the prologue stored there; SEH's `__finally { counter++; }`).
pub(super) fn funclets_leave_frame(obj: &Obj, ctx: &Ctx, start: u64) -> bool {
    use ir::{Loc, StmtKind};
    ctx.eh.children(start).into_iter().all(|e| {
        let Some((mut g, _)) = lifted(obj, ctx, e.start, e.end.saturating_sub(e.start)) else {
            return false;
        };
        passes::propagate(&mut g);
        // (What came in, the establisher frame among it: not stored
        // through, nor passed to a call.)
        let (live_in, _) = passes::liveness(&g);
        let Some(entry) = live_in.first() else { return true };
        let incoming = |e: &ir::Expr| {
            let mut v = Vec::new();
            e.reads(&mut v);
            v.iter().any(|l| matches!(l, Loc::Reg(r) if *r != g.sp) && entry.contains(l))
        };
        g.blocks.iter().flat_map(|b| &b.stmts).all(|st| match &st.kind {
            StmtKind::Store(a, _, _) => !incoming(a),
            StmtKind::Call { args, .. } => !args.iter().any(incoming),
            StmtKind::Asm { .. } => false,
            _ => true,
        })
    })
}

/// A GCC or Clang landing pad's protected range as `try` blocks: its catch
/// clauses (each with its selector value; all at one landing pad in the
/// function), split into the blocks nested there, innermost first, where
/// a clause starts another range's list (the clauses of the blocks around
/// a catch's code, as GCC lists them for a range in it). None for a range
/// not written so (other actions than catches and cleanups, clauses at
/// several pads); none for a range in another's catch code whose clauses
/// are all that other range's outer blocks' (they hold it).
pub(super) fn pad_groups(
    regions: &[crate::eh::Region],
    r: &crate::eh::Region,
    start: u64,
    end: u64,
    names: &dyn Fn(u64) -> Option<String>,
) -> Option<Vec<Vec<crate::eh::Action>>> {
    use crate::eh::Action;
    let catches = |r: &crate::eh::Region| -> Option<Vec<Action>> {
        let mut out = Vec::new();
        for a in &r.actions {
            match a {
                Action::Catch {
                    selector: Some(_), ..
                } => out.push(a.clone()),
                Action::Cleanup { .. } => {}
                _ => return None,
            }
        }
        let t = out.first()?.target();
        (out.iter().all(|a| a.target() == t) && t > start && t < end).then_some(out)
    };
    let mine = catches(r)?;
    // (Cleanups too only where the nested blocks are told apart.)
    let nested = !crate::switches::on("KIRE_PAD_NESTING_OFF");
    if !nested && r.actions.len() != mine.len() {
        return None;
    }
    let others: Vec<(u64, Vec<Action>)> = regions
        .iter()
        .filter(|q| q.begin != r.begin)
        .filter_map(|q| Some((q.begin, catches(q)?)))
        .collect();
    let key = |a: &Action| a.describe(names);
    if nested {
        // In another range's catch code (after its pad), with only clauses
        // of the blocks around it there: the other's blocks hold it.
        let pad_of = |l: &[Action]| l[0].target();
        for (_, q) in &others {
            if r.begin > pad_of(q)
                && q.len() > mine.len()
                && q[q.len() - mine.len()..]
                    .iter()
                    .zip(&mine)
                    .all(|(x, y)| key(x) == key(y))
            {
                return Some(Vec::new());
            }
        }
    }
    let starts: Vec<String> = others.iter().map(|(_, q)| key(&q[0])).collect();
    let mut groups = Vec::new();
    let mut i = 0;
    while i < mine.len() {
        let mut j = i + 1;
        while nested && j < mine.len() && !starts.contains(&key(&mine[j])) {
            j += 1;
        }
        if !nested {
            j = mine.len();
        }
        groups.push(mine[i..j].to_vec());
        i = j;
    }
    Some(groups)
}

/// A 32-bit MSVC function that registers its handler in its prologue
/// (`eh::pe32`): its entry.
pub(super) fn eh32<'c>(obj: &Obj, ctx: &'c Ctx, start: u64) -> Option<&'c crate::eh::FuncEh> {
    if obj.bits64
        || obj.arch != crate::model::Arch::X86
        || crate::switches::on("KIRE_EH32_FRAME_KEEP")
    {
        return None;
    }
    ctx.eh.at_start(start).iter().find(|e| {
        e.handler.is_some()
            && matches!(e.scheme, crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Seh)
    })
}

/// Where a 32-bit MSVC function keeps its stack pointer for its handlers
/// (`mov [ebp-0x10], esp` for C++, `[ebp-0x18]` for `__try`): the
/// instruction, whose stack is the one its catch and `__except` blocks run
/// with.
pub(super) fn eh32_saved_sp(obj: &Obj, start: u64) -> Option<u64> {
    let sec = obj
        .sections
        .iter()
        .find(|s| s.code && start >= s.vma && start < s.vma + s.data.len() as u64)?;
    let off = (start - sec.vma) as usize;
    let d = &sec.data[off..sec.data.len().min(off + 64)];
    (0..d.len().saturating_sub(2))
        .find(|&i| d[i] == 0x89 && d[i + 1] == 0x65 && matches!(d[i + 2], 0xf0 | 0xe8))
        .map(|i| start + i as u64)
}

/// Where FuncInfo's (x64) catch funclets say the function goes on: the
/// address each loads for its return (`lea rax, [rip + ...]`) in the
/// function, with the protected code it is for. Known before the funclets
/// are brought in, so nothing is worked out past it from the code before
/// (`var_14 = 1; return var_14;` isn't `return 1` when a catch stores 2).
pub(super) fn fh3_resumes(obj: &Obj, ctx: &Ctx, start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_FH3_RESUMES_OFF") || !obj.bits64 {
        return out;
    }
    for e in ctx
        .eh
        .iter()
        .filter(|e| e.start == start && e.scheme == crate::eh::Scheme::Cxx3)
    {
        for r in &e.regions {
            for a in &r.actions {
                let crate::eh::Action::Catch { target, .. } = a else {
                    continue;
                };
                let Some(fe) = ctx
                    .eh
                    .iter()
                    .find(|x| x.start == *target && x.parent == Some(start) && x.end > x.start)
                else {
                    continue;
                };
                let Some(sec) = obj
                    .sections
                    .iter()
                    .find(|s| s.code && fe.start >= s.vma && fe.end <= s.vma + s.data.len() as u64)
                else {
                    continue;
                };
                let code = &sec.data[(fe.start - sec.vma) as usize..(fe.end - sec.vma) as usize];
                for i in 0..code.len().saturating_sub(6) {
                    if code[i..i + 3] == [0x48, 0x8d, 0x05] {
                        let d = i32::from_le_bytes([
                            code[i + 3],
                            code[i + 4],
                            code[i + 5],
                            code[i + 6],
                        ]);
                        let to = (fe.start + i as u64 + 7).wrapping_add(d as i64 as u64);
                        if to > start && to < end {
                            out.push((to, r.begin));
                        }
                    }
                }
            }
        }
    }
    out
}

/// A 32-bit MSVC function's handler frame, no code of the program's: the
/// registration on the stack (`var_10[1] = sub_40215d; var_10[0] =
/// __readfsdword(0); __writefsdword(0, var_10);`), its removal before each
/// return, the state or try level stored at `[ebp-4]`, the stack pointer
/// kept for the handlers, an `__except` block's taking it back.
pub(super) fn eh32_frame_code(f: &mut passes::Func, fe: &crate::eh::FuncEh, ctx: &Ctx) {
    use ir::{Callee, Expr, Loc, StmtKind};
    // (Offsets from the stack pointer on entry: ebp is -4.)
    let slots: &[i64] = if fe.scheme == crate::eh::Scheme::Seh {
        &[-8, -0xc, -0x10, -0x14, -0x1c]
    } else if !crate::switches::on("KIRE_EH_PROLOG_OFF")
        && !fe.regions.iter().flat_map(|r| &r.actions).any(|a| matches!(a, crate::eh::Action::Catch { .. }))
    {
        // (Nothing to catch: no stack pointer kept at `[ebp-0x10]`, a
        // variable of the function's there.)
        &[-8, -0xc, -0x10]
    } else {
        &[-8, -0xc, -0x10, -0x14]
    };
    let in_slot = |o: i64| slots.iter().any(|&x| o >= x && o < x + 4);
    let fs = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| {
            if let Expr::Call(c, _) = x
                && matches!(&**c, Callee::Named(n) if n.starts_with("__readfs"))
            {
                hit = true;
            }
        });
        hit
    };
    // (MSVC's shared prologue and epilogue, `__SEH_prolog4` and
    // `__SEH_epilog4`: what they do to the frame is followed already.)
    let shared = |a: u64| {
        let n = (ctx.name_at)(a).unwrap_or_default();
        let n = n.trim_start_matches('_');
        let code = (ctx.read)(a, 12).unwrap_or_default();
        n.starts_with("SEH_prolog4")
            || n.starts_with("SEH_epilog4")
            || (code.len() >= 12
                && code[0] == 0x68
                && code[5..12] == [0x64, 0xff, 0x35, 0, 0, 0, 0])
            || code.starts_with(&[0x8b, 0x4d, 0xf0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x59, 0x5f])
    };
    for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
        let it = match &st.kind {
            StmtKind::Call {
                callee: Callee::Named(n),
                ..
            } => n.starts_with("__writefs"),
            StmtKind::Call {
                callee: Callee::Addr(a),
                tail: false,
                ..
            } => shared(*a),
            StmtKind::Assign(Loc::Stack(o, _), _) => in_slot(*o),
            StmtKind::Store(Expr::StackAddr(o), _, _) => in_slot(*o),
            StmtKind::Assign(Loc::Reg(_), e) => fs(e),
            _ => false,
        };
        if it {
            st.kind = StmtKind::Nop;
        }
    }
    // A `__finally` block is code the function calls on its way out of the
    // block (`call` into itself) and the runtime while unwinding: the block
    // written once, as `__finally`; its return the end of the block. A
    // constant filter (`mov eax, 1; ret`) is said in the `__except`.
    let finals: Vec<u64> = fe
        .regions
        .iter()
        .flat_map(|r| r.actions.iter())
        .filter_map(|a| match a {
            crate::eh::Action::Finally { target } => Some(*target),
            _ => None,
        })
        .collect();
    let mut body: Vec<usize> = Vec::new();
    for t in &finals {
        if let Some(i) = f.index_of(*t) {
            body.extend(f.rpo_from(i));
        }
    }
    let in_body: crate::hmap::HashSet<u64> = body
        .iter()
        .flat_map(|&b| {
            f.blocks[b]
                .stmts
                .iter()
                .flat_map(|s| s.addrs.iter().copied())
        })
        .collect();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for st in &mut b.stmts {
            match &st.kind {
                StmtKind::Call {
                    callee: Callee::Addr(a),
                    ..
                } if in_body.contains(a) => st.kind = StmtKind::Nop,
                StmtKind::Return(_) if body.contains(&bi) => st.kind = StmtKind::Return(None),
                _ => {}
            }
        }
    }
    for &a in &fe.const_filters {
        if let Some(i) = f.index_of(a) {
            for st in &mut f.blocks[i].stmts {
                st.kind = StmtKind::Nop;
            }
        }
    }
}

/// 32-bit MSVC catch blocks (code of the function's) end by returning the
/// address the function goes on at: that address, as for x64's funclets
/// (a jump where only the catch goes, else where the `try` statement goes
/// on). Whether any was found.
pub(super) fn eh32_catch_exits(
    f: &mut passes::Func,
    fe: &crate::eh::FuncEh,
    conts: &mut crate::hmap::HashMap<u64, u64>,
) -> bool {
    use ir::{Expr, StmtKind};
    fn addr(e: &Expr) -> Option<u64> {
        match e {
            Expr::Global(a) | Expr::Const(a, _) => Some(*a),
            Expr::Bin(ir::BinOp::Add, x, y, _) => Some(addr(x)?.wrapping_add(addr(y)?)),
            _ => None,
        }
    }
    let mut found = false;
    let clauses: Vec<(u64, Vec<u64>)> = fe
        .regions
        .iter()
        .flat_map(|r| r.actions.iter())
        .filter_map(|a| match a {
            crate::eh::Action::Catch { target, conts, .. } => Some((*target, conts.clone())),
            _ => None,
        })
        .collect();
    // (A catch block in another goes on in that one's code, which then
    // goes on where it does.)
    let all: Vec<u64> = clauses.iter().flat_map(|c| c.1.iter().copied()).collect();
    let mut again = true;
    let mut rounds = 0;
    while again && rounds < 8 {
        again = false;
        rounds += 1;
        for (t, cs) in &clauses {
            let (t, cs) = (*t, cs);
            let Some(ti) = f.index_of(t) else { continue };
            for b in f.rpo_from(ti) {
                let k = f.blocks[b].stmts.len();
                for j in 0..k {
                    let StmtKind::Return(Some(e)) = &f.blocks[b].stmts[j].kind else {
                        continue;
                    };
                    let Some(a) = addr(e).filter(|a| cs.contains(a) || all.contains(a)) else {
                        continue;
                    };
                    found = true;
                    let only_here = f.index_of(a).is_some_and(|ai| {
                        f.blocks[ai]
                            .preds
                            .iter()
                            .all(|&p| f.rpo_from(ti).contains(&p))
                    });
                    f.blocks[b].stmts[j].kind =
                        if only_here && !crate::switches::on("KIRE_CATCH_EXITS_OFF") {
                            again = true;
                            StmtKind::Jump(a)
                        } else {
                            conts.insert(t, a);
                            StmtKind::Return(None)
                        };
                }
            }
        }
        if again {
            f.link();
        }
    }
    found
}

/// A catch block can't return from the function: the compiler has it
/// store the value in a slot and go on where the function returns that
/// slot (`var_24 = 1;` ... `return var_24;`). Each brought-in clause
/// ending so returns the value itself, and where the slot's only other
/// value is set once before (`var_24 = 0;`), the function returns that.
pub(super) fn catch_returns(f: &mut passes::Func, conts: &crate::hmap::HashMap<u64, u64>) {
    use ir::{Expr, Loc, StmtKind};
    let slot_of = |e: &Expr| -> Option<(i64, u8)> {
        let e = match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => &**x,
            e => e,
        };
        match e {
            Expr::Loc(Loc::Stack(o, w)) => Some((*o, *w)),
            Expr::Load(a, w, _) => match &**a {
                Expr::StackAddr(o) => Some((*o, *w)),
                _ => None,
            },
            _ => None,
        }
    };
    let funclets: Vec<u64> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|c| c.1))
        .filter(|t| f.entry_notes.contains_key(t))
        .collect();
    // Where the clauses go on: the function's return of one slot, with
    // nothing between.
    let mut slot: Option<(i64, u8, usize)> = None;
    for t in &funclets {
        let Some(&c) = conts.get(t) else { return };
        let Some((i, k)) = f.blocks.iter().enumerate().find_map(|(i, b)| {
            (!funclets.contains(&b.start))
                .then(|| {
                    b.stmts
                        .iter()
                        .position(|s| s.addrs.contains(&c) && !matches!(s.kind, StmtKind::Jump(_)))
                        .map(|k| (i, k))
                })
                .flatten()
        }) else {
            return;
        };
        let rest: Vec<&ir::Stmt> = f.blocks[i].stmts[k..]
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        let [r] = rest.as_slice() else { return };
        let StmtKind::Return(Some(v)) = &r.kind else {
            return;
        };
        let Some((o, w)) = slot_of(v) else { return };
        if slot.is_some_and(|x| x.0 != o) {
            return;
        }
        slot = Some((o, w, i));
    }
    let Some((o, w, _)) = slot else { return };
    // (Its address taken, not only read or written through: anything
    // could set it.)
    fn taken(e: &Expr, o: i64) -> bool {
        match e {
            Expr::StackAddr(a) => *a == o,
            Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(_)) => false,
            e => e.children().into_iter().any(|c| taken(c, o)),
        }
    }
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        if exprs.iter().any(|e| taken(e, o)) {
            return;
        }
    }
    let sets = |st: &ir::Stmt| -> Option<Expr> {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(a, aw), v) if *a == o && *aw == w => Some(v.clone()),
            StmtKind::Store(Expr::StackAddr(a), v, aw) if *a == o && *aw == w => Some(v.clone()),
            _ => None,
        }
    };
    // Each clause's code: its last setting of the slot, then its end.
    let starts: Vec<usize> = (0..f.blocks.len())
        .filter(|&i| funclets.contains(&f.blocks[i].start))
        .collect();
    let mut all = !starts.is_empty();
    for i in 0..f.blocks.len() {
        let in_clause = {
            // (A block of a clause: reached from its start.)
            starts
                .iter()
                .any(|&s| s == i || f.blocks[s].succs.contains(&i))
        };
        if !in_clause {
            continue;
        }
        let b = &mut f.blocks[i];
        let Some(k) = b
            .stmts
            .iter()
            .rposition(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            continue;
        };
        if !matches!(b.stmts[k].kind, StmtKind::Return(None)) {
            continue;
        }
        let Some(j) = b.stmts[..k]
            .iter()
            .rposition(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            all = false;
            continue;
        };
        match sets(&b.stmts[j]) {
            Some(v) => {
                b.stmts[j].kind = StmtKind::Nop;
                b.stmts[k].kind = StmtKind::Return(Some(v));
            }
            None => all = false,
        }
    }
    if !all {
        return;
    }
    // The function's own value, set once before (and nowhere else).
    let mut set_at: Vec<(usize, usize, Expr)> = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        for (k, st) in b.stmts.iter().enumerate() {
            if let Some(v) = sets(st) {
                set_at.push((i, k, v));
            }
        }
    }
    if let [(i, k, v)] = set_at.as_slice()
        && matches!(v, Expr::Const(..))
    {
        let (i, k, v) = (*i, *k, v.clone());
        f.blocks[i].stmts[k].kind = StmtKind::Nop;
        for b in &mut f.blocks {
            for st in &mut b.stmts {
                if let StmtKind::Return(Some(r)) = &st.kind
                    && slot_of(r).is_some_and(|x| x.0 == o)
                {
                    st.kind = StmtKind::Return(Some(v.clone()));
                }
            }
        }
    }
}
