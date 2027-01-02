//! Checks compilers add and what is left of them: stack cookies, Control
//! Flow Guard, MinGW's calls in `main`, `errno`.

use super::*;

/// Decompile the function at `start` (`size` bytes; 0 if not known).
/// A bug in the decompiler is reported as an error, not a crash.
/// Control Flow Guard's calls (code compiled /guard:cf), found by the
/// pointers the load configuration names (`Ctx::guard_ptrs`), as what
/// they stand for: a call through the check pointer (it only checks the
/// target, kept in its register: x64 rcx, ARM64 x15, x86 ecx) is left out,
/// and so doesn't wipe the registers a call does; a call through the
/// dispatch pointer is the call through the register holding the target
/// (x64 rax, ARM64 x15). The call through x15 after an ARM64 check had
/// read x15 as never set: the recompiled code called 0 (about half of
/// MSVC's stripped ARM64 functions faulting at 0, c470). Within a block,
/// the pointer read into a register first (ARM64's `adrp x8; ldr x8,
/// [x8, #off]; blr x8`). A tail call through the check pointer is a
/// return. Change 472, `KIRE_GUARD_CALLS_KEPT`.
pub(super) fn guard_calls(blocks: &mut [ir::Block], ptrs: Option<(u64, u64)>, target_reg: Option<u8>) {
    use ir::{BinOp, Callee, Expr, Loc, StmtKind};
    use std::collections::HashMap;
    let Some((check, dispatch)) = ptrs else { return };
    if crate::switches::on("KIRE_GUARD_CALLS_KEPT") {
        return;
    }
    fn eval(e: &Expr, known: &HashMap<u8, u64>) -> Option<u64> {
        match e {
            Expr::Const(c, _) | Expr::Global(c) => Some(*c),
            Expr::Loc(Loc::Reg(r)) => known.get(r).copied(),
            Expr::Bin(BinOp::Add, a, b, _) => Some(eval(a, known)?.wrapping_add(eval(b, known)?)),
            _ => None,
        }
    }
    for b in blocks.iter_mut() {
        // A register's value where known (a constant), and which guard
        // pointer a register was read from.
        let mut known: HashMap<u8, u64> = HashMap::new();
        let mut holds: HashMap<u8, u64> = HashMap::new();
        for s in b.stmts.iter_mut() {
            match &mut s.kind {
                StmtKind::Assign(Loc::Reg(r), e) => {
                    let r = *r;
                    let loaded = match e {
                        Expr::Load(a, _, _) => eval(a, &known).filter(|a| *a == check || *a == dispatch),
                        _ => None,
                    };
                    match eval(e, &known) {
                        Some(v) => known.insert(r, v),
                        None => known.remove(&r),
                    };
                    match loaded {
                        Some(p) => holds.insert(r, p),
                        None => holds.remove(&r),
                    };
                }
                StmtKind::Assign(..) => {}
                StmtKind::Call { callee, tail, .. } => {
                    let via = match callee {
                        Callee::Ptr(Expr::Load(a, _, _)) => eval(a, &known),
                        Callee::Ptr(Expr::Loc(Loc::Reg(r))) => holds.get(r).copied(),
                        _ => None,
                    };
                    match via {
                        Some(p) if p == check && check != 0 && !*tail => s.kind = StmtKind::Nop,
                        // (A tail call to the check, a thunk checking the
                        // target its caller gave: a return, the check
                        // leaving every register as it was.)
                        Some(p) if p == check && check != 0 => s.kind = StmtKind::Return(None),
                        Some(p) if p == dispatch && dispatch != 0 && target_reg.is_some() => {
                            *callee = Callee::Ptr(Expr::reg(target_reg.unwrap_or_default()));
                            known.clear();
                            holds.clear();
                        }
                        _ => {
                            known.clear();
                            holds.clear();
                        }
                    }
                }
                StmtKind::Asm { .. } => {
                    known.clear();
                    holds.clear();
                }
                _ => {}
            }
        }
    }
}

pub(super) fn drop_canary(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Expr, Loc, StmtKind};
    // (Without the check, MSVC's cookie alone: a function that never
    // returns (ends in `ExitProcess`) keeps the prologue's store, `var_28 =
    // g_1400143c8 ^ &var_b08` in t64.exe's `sub_140001728`, which nothing
    // reads; only that exact form, its slot neither read nor its address
    // taken. Change 646, `KIRE_LONE_COOKIE_KEEP`.)
    let checked = f.notes.iter().any(|n| n.contains("added by the compiler"));
    if !checked && (crate::switches::on("KIRE_LONE_COOKIE_KEEP") || f.conv != Conv::Win64 && f.conv != Conv::Cdecl32) {
        return false;
    }
    let msvc_cookie = |e: &Expr| {
        matches!(e, Expr::Bin(ir::BinOp::Xor, a, b, _)
            if matches!(&**a, Expr::Load(g, _, _) if matches!(**g, Expr::Global(_) | Expr::Const(..)))
                && matches!(**b, Expr::StackAddr(_)))
    };
    let guard = |e: &Expr| -> bool {
        let mut hit = false;
        e.walk(&mut |x| match x {
            Expr::Call(c, _) if matches!(&**c, ir::Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")) => hit = true,
            Expr::Load(a, _, _) => {
                if let Expr::Global(g) | Expr::Const(g, _) = **a
                    && (ctx.name_at)(g)
                        .or_else(|| (ctx.slot_name)(g))
                        .is_some_and(|n| n.contains("stack_chk_guard") || n.contains("security_cookie"))
                {
                    hit = true;
                }
            }
            _ => {}
        });
        // MSVC's cookie: a global xor'ed with the stack pointer.
        if let Expr::Bin(ir::BinOp::Xor, a, b, _) = e
            && matches!(**a, Expr::Load(..))
            && matches!(**b, Expr::StackAddr(_))
        {
            hit = true;
        }
        hit
    };
    // The stack slots something reads.
    let mut read: crate::hmap::HashSet<i64> = Default::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for u in s.uses() {
                if let Loc::Stack(o, _) = u {
                    read.insert(o);
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, _, _) = x
                        && let Expr::StackAddr(o) = **a
                    {
                        read.insert(o);
                    }
                });
            }
        }
    }
    // (The slots whose address is taken other than as a store's target.)
    let mut addressed: crate::hmap::HashSet<i64> = Default::default();
    for b in &f.blocks {
        for s in &b.stmts {
            let target = match &s.kind {
                StmtKind::Store(Expr::StackAddr(o), _, _) => Some(*o),
                _ => None,
            };
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::StackAddr(o) = x
                        && Some(*o) != target
                    {
                        addressed.insert(*o);
                    }
                });
            }
        }
    }
    let mut changed = false;
    for b in &mut f.blocks {
        // Track registers holding a cookie expression (`eax = __security_cookie ^ &var_4`)
        // when MSVC stores the same register into two `/GS` + EH3 cookie slots
        // (`var_18 = eax; var_30 = eax;`) so propagation didn't inline it.
        let mut cookie_regs: crate::hmap::HashSet<u8> = Default::default();
        let mut guard_ptr_regs: crate::hmap::HashSet<u8> = Default::default();
        for s in &mut b.stmts {
            let is_cookie_val = |e: &Expr, regs: &crate::hmap::HashSet<u8>, ptr_regs: &crate::hmap::HashSet<u8>| -> bool {
                (guard(e) && (checked || msvc_cookie(e)))
                    || matches!(e, Expr::Loc(Loc::Reg(r)) if regs.contains(r))
                    || (checked && matches!(
                        e,
                        Expr::Load(a, _, _) if matches!(
                            &**a,
                            Expr::Loc(Loc::Reg(r)) if ptr_regs.contains(r)
                        ) || matches!(
                            &**a,
                            Expr::Load(g, _, _) if matches!(&**g, Expr::Global(_) | Expr::Const(..))
                        )
                    ))
            };
            match &s.kind {
                StmtKind::Assign(Loc::Reg(r), e) if guard(e) && (checked || msvc_cookie(e)) => {
                    cookie_regs.insert(*r);
                    guard_ptr_regs.remove(r);
                    continue;
                }
                StmtKind::Assign(Loc::Reg(r), Expr::Load(a, _, _))
                    if checked && matches!(**a, Expr::Global(_) | Expr::Const(..)) =>
                {
                    guard_ptr_regs.insert(*r);
                    cookie_regs.remove(r);
                    continue;
                }
                StmtKind::Assign(Loc::Reg(r), _) => {
                    cookie_regs.remove(r);
                    guard_ptr_regs.remove(r);
                    continue;
                }
                _ => {}
            }
            let o = match &s.kind {
                StmtKind::Assign(Loc::Stack(o, _), e) if is_cookie_val(e, &cookie_regs, &guard_ptr_regs) => *o,
                StmtKind::Store(Expr::StackAddr(o), e, _) if is_cookie_val(e, &cookie_regs, &guard_ptr_regs) => *o,
                _ => continue,
            };
            if !read.contains(&o) && (checked || !addressed.contains(&o)) {
                s.kind = StmtKind::Nop;
                changed = true;
            }
        }
    }
    changed
}

/// GCC for Windows (MinGW, Cygwin) calls `__main` first in every `main` it
/// compiles, to run the constructors: not in the source, and compiled
/// again it would be there twice. Left out (the header says so). Change
/// 970, `KIRE_MINGW_MAIN_KEPT`.
pub(super) fn mingw_main_call(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    if !ctx.pe || crate::switches::on("KIRE_MINGW_MAIN_KEPT") {
        return;
    }
    // (32-bit x86's names have one more underscore.)
    let extra = if f.full == 4 && ctx.x86 { "_" } else { "" };
    let Some(first) = f.blocks.first_mut() else { return };
    if (ctx.name_at)(first.start).as_deref() != Some(&format!("{extra}main")) {
        return;
    }
    let runs_them = |c: &Callee| {
        let n = match c {
            Callee::Named(n) => Some(n.clone()),
            Callee::Addr(t) => (ctx.name_at)(*t),
            Callee::Ptr(_) => None,
        };
        n.as_deref() == Some(&format!("{extra}__main"))
    };
    let mut hit = false;
    for s in &mut first.stmts {
        if let StmtKind::Call { callee, tail: false, .. } = &s.kind
            && runs_them(callee)
        {
            s.kind = StmtKind::Nop;
            hit = true;
        }
    }
    if hit {
        f.notes.push("the call of __main (it runs the constructors) left out: added by the compiler".into());
    }
}

/// Is this (the start of a function's code) the report of a smashed stack:
/// `__fastfail` (`int 0x29`) and the status `overrun`, before its first
/// `ret`, `jmp` or `int3`? What lies after belongs to the next function:
/// MSVC x86's `__security_check_cookie` has `__report_gsfailure` after it,
/// and each branch to an epilogue calling it had been left out as a check
/// (SDL3's `_qsort` lost `if (num >= 2)` and the loop's end, `if (--stkptr
/// < 0) return`). Change 967.
pub(super) fn reports_overrun(code: &[u8], bits: u8, overrun: [u8; 4]) -> bool {
    use iced_x86::{Code, Decoder, DecoderOptions, FlowControl};
    let mut d = Decoder::new(u32::from(bits), code, DecoderOptions::NONE);
    let (mut fast, mut status) = (false, false);
    while d.can_decode() {
        let at = d.position();
        let ins = d.decode();
        if ins.is_invalid()
            || ins.code() == Code::Int3
            || matches!(ins.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch)
        {
            break;
        }
        let own = &code[at..d.position()];
        fast |= own == [0xcd, 0x29];
        status |= own.windows(4).any(|w| w == overrun);
    }
    fast && status
}

/// The call of `fmod` gcc adds after working the remainder out itself, for
/// `errno` alone: its result isn't used. The remainder is written as
/// `fmod` (`x86::remainder_loops`), which sets it. True when one was left
/// out. Change 976.
pub(super) fn errno_calls(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, Expr, StmtKind};
    let mut worked_out = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| {
                worked_out |= matches!(x, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n == "fmod"));
            });
        }
    }
    if !worked_out {
        return false;
    }
    let mut hit = false;
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        if let StmtKind::Call { callee, ret: None, tail: false, .. } = &s.kind {
            let name = match callee {
                Callee::Named(n) => Some(n.clone()),
                Callee::Addr(t) => (ctx.name_at)(*t),
                Callee::Ptr(_) => None,
            };
            if name.is_some_and(|n| n.split('@').next() == Some("fmod")) {
                s.kind = StmtKind::Nop;
                hit = true;
            }
        }
    }
    hit
}

/// Whether what `f` was taken to return is what a stack check left (and not
/// a floating point number, which has a register of its own).
pub(super) fn left_nothing(f: &passes::Func) -> bool {
    f.gives_nothing && f.returns.is_none_or(|(l, _)| l == ir::Loc::Reg(f.ret_regs.0))
}

/// Whether a return of `f` comes right after a check of the stack
/// protector's (`fails`: the blocks it reports in) that leaves the guard,
/// its address or the canary in the result register: `mov rax, [rsp+8];
/// sub rax, fs:0x28; jne`, AArch64's `adrp x0; ldr x0`. A compiler does so
/// only where nothing is returned, and takes another register else. Change
/// 1016, `KIRE_CHECK_LEAVES_NOTHING_OFF`.
pub(super) fn left_by_check(f: &passes::Func, fails: &[u64], guard: &dyn Fn(&ir::Expr) -> bool) -> bool {
    use ir::StmtKind;
    let ret = ir::Loc::Reg(f.ret_regs.0);
    // (The register's last value in a block is the check's:
    // Some(false) another, None not set there.)
    let last = |b: &ir::Block| {
        let mut known: Vec<(ir::Loc, ir::Expr)> = Vec::new();
        let mut found = None;
        for s in &b.stmts {
            if let StmtKind::Assign(l @ ir::Loc::Reg(_), e) = &s.kind {
                let mut v = e.clone();
                for (k, x) in &known {
                    v = v.subst(*k, x);
                }
                let v = simplify::simplify(v);
                known.retain(|(k, _)| k != l);
                if *l == ret {
                    found = Some(guard(e) || guard(&v));
                }
                // (A small one: the guard is a load and a compare. The
                // rounds of a hash in one block, each made of those before,
                // doubled it at every step: Redis's `add` took all memory.
                // Change 1038.)
                if !v.larger_than(64) {
                    known.push((*l, v));
                }
            } else {
                let defs = s.defs();
                if defs.contains(&ret) {
                    found = Some(false);
                }
                known.retain(|(k, _)| !defs.contains(k));
            }
        }
        found
    };
    f.blocks.iter().any(|b| {
        matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_)))
            && last(b).is_none()
            && f.blocks.iter().any(|p| {
                matches!(p.stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(_, t, e))
                    if *t == b.start && fails.contains(e) || *e == b.start && fails.contains(t))
                    && last(p) == Some(true)
            })
    })
}

/// What a stack protector's check that passes says of the flags, for the
/// instructions before its branch that run by the same flags (32-bit ARM's
/// `eors r2, r3, r2; movweq r1, #...; bne fail`): they run. Left as they
/// were, `luaE_setdebt(g, -2000)` in Lua's `luaC_step` was `debt = (var_28 ^
/// __stack_chk_guard) == 0 ? -2000 : debt`. Change 1025.
pub(super) fn flags_of_passed_checks(f: &mut passes::Func, fails: &[u64]) {
    use ir::{Expr, Loc, StmtKind};
    let of_flags = |e: &Expr| match e {
        Expr::Cond(c, x) if **x == Expr::Loc(Loc::Flags) => Some(*c),
        _ => None,
    };
    let sets = |b: &ir::Block| b.stmts.iter().any(|s| s.defs().contains(&Loc::Flags));
    // The condition that holds where each block starts.
    let mut known: crate::hmap::HashMap<u64, ir::Cc> = Default::default();
    let mut seen: crate::hmap::HashSet<usize> = Default::default();
    loop {
        let mut more = Vec::new();
        for (i, b) in f.blocks.iter().enumerate() {
            let Some(last) = b.stmts.last() else { continue };
            let (holds, to) = match &last.kind {
                StmtKind::Branch(c, t, e) => {
                    let Some(c) = of_flags(c) else { continue };
                    if fails.contains(t) {
                        (c.negate(), None)
                    } else if fails.contains(e) {
                        (c, None)
                    } else {
                        let (Some(a), Some(b)) = (known.get(t), known.get(e)) else { continue };
                        if a != b {
                            continue;
                        }
                        if c == *a {
                            (c, Some(*t))
                        } else if c.negate() == *a {
                            (*a, Some(*e))
                        } else {
                            continue;
                        }
                    }
                }
                StmtKind::Jump(t) if let Some(k) = known.get(t) => (*k, None),
                _ => continue,
            };
            let open = !sets(b) && !known.contains_key(&b.start);
            if open || to.is_some() || !seen.contains(&i) {
                seen.insert(i);
                more.push((i, holds, to, open));
            }
        }
        if more.is_empty() {
            break;
        }
        for (i, holds, to, open) in more {
            let b = &mut f.blocks[i];
            if open {
                known.insert(b.start, holds);
            }
            if let (Some(t), Some(s)) = (to, b.stmts.last_mut()) {
                s.kind = StmtKind::Jump(t);
            }
            // The values chosen by them, after they were set.
            let from = b.stmts.iter().rposition(|s| s.defs().contains(&Loc::Flags)).map_or(0, |i| i + 1);
            for s in &mut b.stmts[from..] {
                if !matches!(s.kind, StmtKind::Assign(..) | StmtKind::Store(..)) {
                    continue;
                }
                s.map_exprs(&mut |e| match e {
                    Expr::Select(c, a, b) => match of_flags(&c) {
                        Some(c) if c == holds => *a,
                        Some(c) if c.negate() == holds => *b,
                        _ => Expr::Select(c, a, b),
                    },
                    e => e,
                });
            }
        }
    }
}

/// The checks compilers add against stack overflows, which the source
/// doesn't have: the stack protector's (`if (canary != fs:0x28)
/// __stack_chk_fail();`, GCC and Clang) and MSVC's /GS
/// (`__security_check_cookie(cookie ^ rsp)`). Left out (the header says
/// so); the canary's load then goes as unused. True when something was.
pub(super) fn stack_checks(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, StmtKind};
    let name = |c: &Callee| -> Option<String> {
        match c {
            Callee::Named(n) => Some(n.clone()),
            Callee::Addr(t) => (ctx.name_at)(*t),
            Callee::Ptr(_) => None,
        }
    };
    let is = |c: &Callee, what: &str| {
        name(c).is_some_and(|n| {
            n.trim_start_matches('_')
                .trim_end_matches("@plt")
                .starts_with(what)
        })
    };
    // Stripped statically-linked MinGW `libssp` `__stack_chk_fail` (or MSVC
    // `__report_gsfailure`): invokes `__fastfail` (`int 0x29`) and terminates
    // with `STATUS_STACK_BUFFER_OVERRUN` (`0xc0000409`).
    let overrun_bytes = consts::value_on("STATUS_STACK_BUFFER_OVERRUN", consts::Platform::Windows)
        .map(|v| (v as u32).to_le_bytes());
    let is_stripped_ssp_fail = |c: &Callee| -> bool {
        let Callee::Addr(t) = c else { return false };
        let Some(overrun) = overrun_bytes else {
            return false;
        };
        if !ctx.pe {
            return false;
        }
        let Some(bytes) = (ctx.code_from)(*t, 96) else {
            return false;
        };
        reports_overrun(&bytes, f.full * 8, overrun)
    };
    // Blocks that only report a smashed stack.
    let fails: Vec<u64> = f
        .blocks
        .iter()
        .filter(|b| {
            b.stmts.iter().any(|s| {
                matches!(
                    &s.kind,
                    StmtKind::Call { callee, .. }
                        // (32-bit x86 position-independent code's goes
                        // through one of its own. Change 1053.)
                        if is(callee, "stack_chk_fail") || is(callee, "stack_chk_fail_local") || is_stripped_ssp_fail(callee)
                )
            })
        })
        .map(|b| b.start)
        .collect();
    // (And those that only save registers and go on there: AArch64's GCC
    // shares one call among the function's ends, `stp x21, x22, [sp, #80]`
    // before it where they weren't saved yet; left, it ran on out of the
    // function. Change 1016, `KIRE_STACK_CHECK_SAVES_KEPT`.)
    let mut fails = fails;
    let sp = if ctx.x86 { x86::RSP } else { arm64::SP };
    while !fails.is_empty() && !crate::switches::on("KIRE_STACK_CHECK_SAVES_KEPT") {
        let more: Vec<u64> = f
            .blocks
            .iter()
            .filter(|b| b.start != f.blocks[0].start && !fails.contains(&b.start))
            .filter(|b| {
                b.stmts.split_last().is_some_and(|(last, rest)| {
                    matches!(&last.kind, StmtKind::Jump(t) if fails.contains(t))
                        && rest.iter().all(|s| {
                            match &s.kind {
                                StmtKind::Store(at, ir::Expr::Loc(ir::Loc::Reg(_)), _) => {
                                    let mut read = Vec::new();
                                    at.reads(&mut read);
                                    !read.is_empty() && read.iter().all(|l| *l == ir::Loc::Reg(sp))
                                }
                                StmtKind::Nop => true,
                                _ => false,
                            }
                        })
                })
            })
            .map(|b| b.start)
            .collect();
        if more.is_empty() {
            break;
        }
        fails.extend(more);
    }
    let mut canary = false;
    // (In the block that made the check, a register given the guard's
    // address or value, `x0 = &__stack_chk_guard` (AArch64: `adrp; ldr`),
    // read by nothing but the check: gone too, so it isn't taken for the
    // result (`__kernel_standard_l` returned `&__stack_chk_guard`). Change
    // 626, `KIRE_GUARD_REG_DEAD_OFF`.)
    let guard_named = |g: u64| {
        (ctx.name_at)(g)
            .or_else(|| (ctx.slot_name)(g))
            .or_else(|| (ctx.inside)(g).filter(|x| x.1 == 0).map(|x| x.0))
            .is_some_and(|n| n.contains("stack_chk_guard"))
    };
    let reads_guard = |e: &ir::Expr| {
        let mut hit = false;
        e.walk(&mut |x| match x {
            ir::Expr::Global(g) | ir::Expr::Const(g, _) if guard_named(*g) => hit = true,
            ir::Expr::Load(a, _, _) => {
                // (Or the GOT slot holding its address, relocated.)
                if let ir::Expr::Global(g) | ir::Expr::Const(g, _) = **a
                    && (guard_named(g) || (ctx.constant)(g, ctx.ptr as u8).is_some_and(guard_named))
                {
                    hit = true;
                }
            }
            _ => {}
        });
        hit
    };
    if !fails.is_empty() && !crate::switches::on("KIRE_CHECK_LEAVES_NOTHING_OFF") {
        f.gives_nothing = left_by_check(f, &fails, &|e| {
            let mut hit = reads_guard(e);
            // (x86's: `sub rax, fs:0x28`.)
            e.walk(&mut |x| {
                hit |= matches!(x, ir::Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")));
            });
            hit
        });
    }
    if !fails.is_empty() && !crate::switches::on("KIRE_CHECK_FLAGS_KNOWN_OFF") {
        flags_of_passed_checks(f, &fails);
    }
    let guard_regs = !crate::switches::on("KIRE_GUARD_REG_DEAD_OFF");
    // (The loads through such a register, the guard's value read for the
    // check or for the prologue's copy, `ldr x1, [x2]`: given its address
    // in its place, not left reading what the register held before: a
    // prologue's guard register dropped had made AArch64 Lua's
    // `luaL_loadstring` store `*(int64_t*)x2` with x2 = 0; and a check's
    // `ldr x1, [x0]` left reading what a call before it returned, callers
    // were taken to read results their callees don't give: `lua_load`
    // returned a pair, void `luaK_indexed`, `luaK_posfix` and `luaH_newkey`
    // a leftover x0. Change 628, `KIRE_GUARD_LOADS_SUBST_OFF`.)
    let guard_subst = guard_regs && !crate::switches::on("KIRE_GUARD_LOADS_SUBST_OFF");
    if !fails.is_empty() {
        for b in &mut f.blocks {
            if let Some(s) = b.stmts.last_mut()
                && let StmtKind::Branch(_, t, e) = &s.kind
            {
                let other = if fails.contains(t) {
                    Some(*e)
                } else if fails.contains(e) {
                    Some(*t)
                } else {
                    None
                };
                if let Some(o) = other {
                    s.kind = StmtKind::Jump(o);
                    canary = true;
                    if guard_regs {
                        // (Register values within the block, put in: the
                        // guard's address is built in two steps, `x0 =
                        // 0x9f000; x0 = *(x0 + 0xfe0)`.)
                        let n = b.stmts.len();
                        let mut known: crate::hmap::HashMap<ir::Loc, ir::Expr> = Default::default();
                        let mut drop: Vec<usize> = Vec::new();
                        let mut substs: Vec<(usize, ir::Loc, ir::Expr)> = Vec::new();
                        for i in 0..n {
                            let st = &b.stmts[i];
                            if let ir::StmtKind::Assign(ir::Loc::Reg(r), e) = &st.kind {
                                let r = ir::Loc::Reg(*r);
                                let mut v = e.clone();
                                let mut read = Vec::new();
                                e.reads(&mut read);
                                for (l, x) in &known {
                                    if read.contains(l) {
                                        v = v.subst(*l, x);
                                    }
                                }
                                let v = simplify::simplify(v);
                                if reads_guard(&v) || reads_guard(e) {
                                    // (Read after only by loads through it,
                                    // the check's, until it is set again.)
                                    let mut only_check = true;
                                    for s2 in &b.stmts[i + 1..] {
                                        let reads = s2.uses().contains(&r);
                                        let load = matches!(&s2.kind,
                                            ir::StmtKind::Assign(ir::Loc::Reg(_), ir::Expr::Load(..)));
                                        if reads && !load {
                                            only_check = false;
                                            break;
                                        }
                                        if s2.defs().contains(&r) {
                                            break;
                                        }
                                    }
                                    if only_check {
                                        drop.push(i);
                                        let mut vr = Vec::new();
                                        v.reads(&mut vr);
                                        if guard_subst && vr.is_empty() {
                                            substs.push((i, r, v.clone()));
                                        }
                                        // (And the steps before that only
                                        // built it.)
                                        for j in (0..i).rev() {
                                            let sj = &b.stmts[j];
                                            if sj.defs().contains(&r) {
                                                if matches!(sj.kind, ir::StmtKind::Assign(..))
                                                    && !b.stmts[j + 1..i].iter().any(|x| x.uses().contains(&r))
                                                {
                                                    drop.push(j);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                                // (Only addresses and constants kept: a
                                // value built of others would grow round
                                // after round in a long block.)
                                if matches!(v, ir::Expr::Global(_) | ir::Expr::Const(..)) {
                                    known.insert(r, v);
                                } else {
                                    known.remove(&r);
                                }
                            } else {
                                for d in st.defs() {
                                    known.remove(&d);
                                }
                            }
                        }
                        for (i, r, v) in substs {
                            for k in i + 1..n {
                                let st = &mut b.stmts[k];
                                let reads = st.uses().contains(&r);
                                let defs = st.defs().contains(&r);
                                if reads && let StmtKind::Assign(ir::Loc::Reg(_), e @ ir::Expr::Load(..)) = &mut st.kind {
                                    *e = simplify::simplify(e.clone().subst(r, &v));
                                }
                                if defs {
                                    break;
                                }
                            }
                        }
                        for i in drop {
                            b.stmts[i].kind = StmtKind::Nop;
                        }
                    }
                }
            }
        }
        if canary {
            f.blocks.retain(|b| !fails.contains(&b.start));
            // (What still ran into one, after a call that doesn't return:
            // `__throw_bad_array_new_length()` just before it.)
            if !crate::switches::on("KIRE_STACK_CHECK_SAVES_KEPT") {
                for b in &mut f.blocks {
                    if let Some(s) = b.stmts.last_mut()
                        && matches!(&s.kind, StmtKind::Jump(t) if fails.contains(t))
                    {
                        s.kind = StmtKind::NoReturn;
                    }
                }
            }
            f.notes.push(
                "the stack protector's check (__stack_chk_fail) left out: added by the compiler"
                    .into(),
            );
        }
    }
    // MSVC's /GS on ARM64: `__security_push_cookie` and
    // `__security_pop_cookie` around the body (by name, or by their code:
    // `sub sp, sp, #16; adrp x17; ldr x17; sub x17, sp, x17; str x17,
    // [sp, #8]` and `adrp x17; ldr x16, [sp, #8]; ldr x17; sub x16, sp,
    // x16`).
    let arm_cookie = |c: &Callee| -> bool {
        if is(c, "security_push_cookie") || is(c, "security_pop_cookie") {
            return true;
        }
        let Callee::Addr(t) = c else { return false };
        let Some(b) = (ctx.code_from)(*t, 16) else {
            return false;
        };
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        b.len() >= 16
            && ((w(0) == 0xd10043ff && w(12) == 0xcb3163f1)
                || (w(4) == 0xf94007f0 && w(12) == 0xcb3063f0))
    };
    // MSVC's /GS: the cookie checked before returning.
    let mut cookie = false;
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if f.conv == Conv::Aapcs64
                && let StmtKind::Call {
                    callee,
                    tail: false,
                    ..
                } = &s.kind
                && arm_cookie(callee)
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
            // (ARM64's stack probe before a big frame, `mov x15, #N; bl
            // __chkstk`: the compiler adds it, as for x64 in x86.rs.
            // Since change 427, with `KIRE_MSVC_HELPERS_OFF`: kept.)
            if f.conv == Conv::Aapcs64
                && let StmtKind::Call {
                    callee,
                    tail: false,
                    ..
                } = &s.kind
                && is(callee, "chkstk")
                && !crate::switches::on("KIRE_MSVC_HELPERS_OFF")
            {
                s.kind = StmtKind::Nop;
            }
            if let StmtKind::Call {
                callee,
                tail: false,
                ..
            } = &s.kind
                && is(callee, "security_check_cookie")
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
            // x86: `@__security_check_cookie@4`.
            if let StmtKind::Call {
                callee,
                tail: false,
                ..
            } = &s.kind
                && name(callee).is_some_and(|n| n.contains("__security_check_cookie"))
            {
                s.kind = StmtKind::Nop;
                cookie = true;
            }
        }
    }
    if cookie {
        f.notes.push(
            "the /GS security cookie's check (__security_check_cookie) left out: added by the compiler"
                .into(),
        );
    }
    canary || cookie
}
