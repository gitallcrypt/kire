//! Go's functions: what its runtime's own calls do, stack checks, wrappers,
//! write barriers, results in pairs.

use super::*;

/// Go runtime helpers in assembly with conventions of their own (they save
/// every register they touch), plus core Go runtime & stdlib functions whose
/// argument and return registers are fixed by Go's register ABI (`GoAmd64` /
/// `GoArm64`).
pub(super) fn go_special(obj: &Obj, ctx: &Ctx, t: u64) -> Option<passes::Summary> {
    if !ctx.go_abi || !matches!(obj.arch, Arch::X86_64 | Arch::Aarch64) {
        return None;
    }
    let n = (ctx.name_at)(t)?;
    let r = ir::Loc::Reg;
    let is_arm = obj.arch == Arch::Aarch64;
    let (r0, r1) = if is_arm {
        (r(0), r(1))
    } else {
        (r(x86::RAX), r(x86::RBX))
    };

    // 1. Assembly helpers with special save-all conventions.
    let asm_special: Option<(usize, Vec<ir::Loc>, Option<ir::Loc>)> =
        if n.starts_with("runtime.gcWriteBarrier") {
            let buf = if is_arm { r(25) } else { r(11) };
            Some((0, vec![buf], Some(buf)))
        } else if n == "runtime.duffzero" {
            let clob = if is_arm { vec![r(20)] } else { vec![r(x86::RDI)] };
            Some((0, clob, None))
        } else if n == "runtime.duffcopy" {
            let clob = if is_arm {
                vec![r(20), r(21)]
            } else {
                vec![r(x86::RSI), r(x86::RDI), r(x86::XMM0)]
            };
            Some((0, clob, None))
        } else if n.starts_with("runtime.morestack") {
            Some((0, Vec::new(), None))
        } else {
            None
        };

    let (args, clobbers, ret, ret2, noreturn) = if let Some((a, c, rv)) = asm_special {
        (a, c, rv, None, false)
    } else {
        // 2. Standard Go ABIInternal runtime/stdlib helpers (caller-saved clobbers).
        let (a, rv, rv2, nr): (usize, Option<ir::Loc>, Option<ir::Loc>, bool) = match n.as_str() {
            "runtime.newobject" => (1, Some(r0), None, false),
            "runtime.makeslice" | "runtime.makeslice64" => (3, Some(r0), None, false),
            "runtime.makeslicecopy" => (4, Some(r0), None, false),
            "runtime.growslice" => (5, Some(r0), Some(r1), false),
            "runtime.makemap_small" => (0, Some(r0), None, false),
            "runtime.makemap" | "runtime.makemap64" => (3, Some(r0), None, false),
            "runtime.mapaccess1"
            | "runtime.mapaccess1_fast32"
            | "runtime.mapaccess1_fast64"
            | "runtime.mapassign"
            | "runtime.mapassign_fast32"
            | "runtime.mapassign_fast64" => (3, Some(r0), None, false),
            "runtime.mapaccess1_faststr" | "runtime.mapassign_faststr" => {
                (4, Some(r0), None, false)
            }
            "runtime.mapaccess2"
            | "runtime.mapaccess2_fast32"
            | "runtime.mapaccess2_fast64" => (3, Some(r0), Some(r1), false),
            "runtime.mapaccess2_faststr" => (4, Some(r0), Some(r1), false),
            "runtime.mapdelete"
            | "runtime.mapdelete_fast32"
            | "runtime.mapdelete_fast64"
            | "runtime.mapiterinit" => (3, None, None, false),
            "runtime.mapdelete_faststr" => (4, None, None, false),
            "runtime.mapiternext" | "runtime.closechan" | "runtime.newproc"
            | "runtime.deferproc" | "runtime.deferprocStack" => (1, None, None, false),
            "runtime.deferreturn" | "runtime.printnl" => (0, None, None, false),
            "runtime.makechan" | "runtime.makechan64" => (2, Some(r0), None, false),
            "runtime.chansend1" | "runtime.chanrecv1" => (2, None, None, false),
            "runtime.chanrecv2" => (2, Some(r0), None, false),
            "runtime.convT"
            | "runtime.convTnoptr"
            | "runtime.convTstring"
            | "runtime.assertE2I"
            | "runtime.assertE2I2"
            | "runtime.assertI2I"
            | "runtime.assertI2I2"
            | "runtime.typeAssert" => (2, Some(r0), None, false),
            "runtime.convT16" | "runtime.convT32" | "runtime.convT64" => {
                (1, Some(r0), None, false)
            }
            "runtime.convTslice" | "runtime.memequal" => (3, Some(r0), None, false),
            "runtime.concatstring2" => (5, Some(r0), Some(r1), false),
            "runtime.concatstring3" => (7, Some(r0), Some(r1), false),
            "runtime.concatstring4" => (9, Some(r0), Some(r1), false),
            "runtime.concatstring5" => (11, Some(r0), Some(r1), false),
            "runtime.slicebytetostring" | "runtime.stringtoslicebyte" => {
                (3, Some(r0), Some(r1), false)
            }
            "runtime.intstring" | "runtime.gorecover" => (2, Some(r0), Some(r1), false),
            "runtime.gopanic" => (2, None, None, true),
            "strings.TrimSpace" | "strings.ToLower" | "strings.ToUpper" | "strconv.Atoi"
            | "errors.New" => (2, Some(r0), Some(r1), false),
            "strconv.Itoa" => (1, Some(r0), Some(r1), false),
            "fmt.Sprintf" | "fmt.Errorf" | "fmt.Printf" => (5, Some(r0), Some(r1), false),
            "fmt.Println" => (3, Some(r0), Some(r1), false),
            _ => return None,
        };
        let conv = if is_arm {
            Conv::GoArm64
        } else {
            Conv::GoAmd64
        };
        (a, call_regs(conv).0, rv, rv2, nr)
    };
    Some(passes::Summary {
        args,
        clobbers,
        ret,
        ret2,
        noreturn,
        param_types: Vec::new(),
        ret_type: None,
        callback: None,
        variadic: false,
        stack_args: None,
        regs: Vec::new(),
        fargs: 0,
        wfloats: Vec::new(),
        alloc: None,
        ret_bits: None,
        returned: Vec::new(),
        param_names: Vec::new(),
        this_global: None,
        names_down: Vec::new(),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
        unread: Vec::new(),
        floats4: Vec::new(),
        floats16: Vec::new(),
        stack_whole: Vec::new(),
    })
}

/// Go's functions that never return: the runtime's throws and panics,
/// `os.Exit`, `log.Fatal*`.
pub(super) fn go_noreturn(n: &str) -> bool {
    matches!(
        n,
        "runtime.throw"
            | "runtime.fatal"
            | "runtime.fatalthrow"
            | "runtime.fatalpanic"
            | "runtime.gopanic"
            | "runtime.Goexit"
            | "runtime.goexit0"
            | "runtime.exit"
            | "runtime.abort"
            | "runtime.panicwrap"
            | "os.Exit"
            | "syscall.Exit"
    ) || n.starts_with("runtime.panic")
        || n.starts_with("runtime.goPanic")
        || n.starts_with("log.Fatal")
        || n.starts_with("log.Panic")
}

/// Go functions start by checking the goroutine's stack (`if (rsp <=
/// g->stackguard0) runtime.morestack_noctxt()`, then start again): the
/// runtime's business, not the function's. The check is left out (and the
/// header says so); otherwise the call makes every argument register look
/// used, and the function a loop.
pub(super) fn go_stack_check(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    let calls_morestack = |b: &ir::Block| {
        b.stmts.iter().any(|s| {
            matches!(&s.kind, StmtKind::Call { callee: Callee::Addr(t), .. }
                if (ctx.name_at)(*t).is_some_and(|n| n.starts_with("runtime.morestack")))
        })
    };
    let grow: Vec<u64> = f
        .blocks
        .iter()
        .filter(|b| calls_morestack(b))
        .map(|b| b.start)
        .collect();
    // The stub may lie outside what was decoded (after the function's
    // body, when its size isn't known): a `call runtime.morestack*` in its
    // first bytes.
    let have: crate::hmap::HashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let stub_outside = |t: u64| -> bool {
        if have.contains(&t) {
            return false;
        }
        let Some(code) = (ctx.code_from)(t, 48) else {
            return false;
        };
        (0..code.len().saturating_sub(4)).any(|i| {
            code[i] == 0xe8 && {
                let rel = i32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
                let to = (t as i64 + i as i64 + 5 + rel as i64) as u64;
                (ctx.name_at)(to).is_some_and(|n| n.starts_with("runtime.morestack"))
            }
        })
    };
    let mut redirected = false;
    for b in &mut f.blocks {
        if let Some(s) = b.stmts.last_mut()
            && let StmtKind::Branch(_, t, e) = &s.kind
        {
            let other = if grow.contains(t) || stub_outside(*t) {
                Some(*e)
            } else if grow.contains(e) || stub_outside(*e) {
                Some(*t)
            } else {
                None
            };
            if let Some(o) = other {
                s.kind = StmtKind::Jump(o);
                redirected = true;
            }
        }
    }
    if !redirected {
        return;
    }
    // The blocks that grow the stack, and what only they lead to (the jump
    // back to the start, after the call).
    let start = f.blocks.first().map_or(0, |b| b.start);
    let after: Vec<u64> = f
        .blocks
        .windows(2)
        .filter(|w| grow.contains(&w[0].start))
        .filter(|w| {
            matches!(w[1].stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(t)) if *t == start)
                && w[1]
                    .stmts
                    .iter()
                    .all(|s| !matches!(s.kind, StmtKind::Call { .. } | StmtKind::Store(..)))
        })
        .map(|w| w[1].start)
        .collect();
    f.blocks
        .retain(|b| !grow.contains(&b.start) && !after.contains(&b.start));
    f.notes.push(
        "the goroutine's stack check (runtime.morestack) left out: added by the compiler".into(),
    );
}

/// Go autogenerated pointer-receiver method wrappers start by fixing up
/// `g->_panic->argp` (`r12 = g[4]; if (r12 != 0 && *r12 == &caller_frame) *r12 = &frame;`):
/// compiler-inserted runtime bookkeeping, not the wrapper's logic.
pub(super) fn go_wrapper_prologue(f: &mut passes::Func) {
    use ir::{BinOp, Expr, Loc, StmtKind};
    let g_reg = match f.conv {
        Conv::GoAmd64 => 14u8,
        Conv::GoArm64 => 28u8,
        _ => return,
    };
    let Some(entry_idx) = f.blocks.iter().position(|b| {
        b.stmts.iter().any(|s| {
            matches!(
                &s.kind,
                StmtKind::Assign(Loc::Reg(_), Expr::Load(addr, 8, false))
                    if matches!(
                        &**addr,
                        Expr::Bin(BinOp::Add, a, b, _)
                            if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                                && matches!(&**b, Expr::Const(0x20, _))
                    )
            )
        })
    }) else {
        return;
    };
    let p_reg = f.blocks[entry_idx].stmts.iter().find_map(|s| match &s.kind {
        StmtKind::Assign(Loc::Reg(dst), Expr::Load(addr, 8, false))
            if matches!(
                &**addr,
                Expr::Bin(BinOp::Add, a, b, _)
                    if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                        && matches!(&**b, Expr::Const(0x20, _))
            ) =>
        {
            Some(*dst)
        }
        _ => None,
    });
    let Some(p_reg) = p_reg else { return };
    let Some(StmtKind::Branch(_, t, e)) = f.blocks[entry_idx].stmts.last().map(|s| &s.kind) else {
        return;
    };
    let (t, e) = (*t, *e);
    let blk = |addr: u64| f.blocks.iter().find(|b| b.start == addr);
    let check_fixup = |fixup_addr: u64, body_addr: u64| -> Option<Vec<u64>> {
        let fb = blk(fixup_addr)?;
        if fb.stmts.iter().any(|s| matches!(s.kind, StmtKind::Call { .. })) {
            return None;
        }
        let StmtKind::Branch(_, b1, b2) = fb.stmts.last()?.kind else {
            return None;
        };
        let store_addr = if b1 == body_addr {
            b2
        } else if b2 == body_addr {
            b1
        } else {
            return None;
        };
        let sb = blk(store_addr)?;
        if sb.stmts.iter().any(|s| matches!(s.kind, StmtKind::Call { .. })) {
            return None;
        }
        let writes_p = sb.stmts.iter().any(|s| {
            matches!(
                &s.kind,
                StmtKind::Store(addr, _, 8)
                    if matches!(addr, Expr::Loc(Loc::Reg(r)) if *r == p_reg)
                        || matches!(
                            addr,
                            Expr::Bin(BinOp::Add, a, b, _)
                                if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == p_reg)
                                    && matches!(&**b, Expr::Const(0, _))
                        )
            )
        });
        let jumps_body = matches!(sb.stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(j)) if *j == body_addr);
        (writes_p && jumps_body).then(|| vec![fixup_addr, store_addr])
    };
    let (body, drop_blocks) = if let Some(d) = check_fixup(t, e) {
        (e, d)
    } else if let Some(d) = check_fixup(e, t) {
        (t, d)
    } else {
        return;
    };
    if let Some(last) = f.blocks[entry_idx].stmts.last_mut() {
        last.kind = StmtKind::Jump(body);
    }
    f.blocks[entry_idx].stmts.retain(|s| {
        !matches!(
            &s.kind,
            StmtKind::Assign(Loc::Reg(dst), Expr::Load(addr, 8, false))
                if *dst == p_reg
                    && matches!(
                        &**addr,
                        Expr::Bin(BinOp::Add, a, b, _)
                            if matches!(&**a, Expr::Loc(Loc::Reg(r)) if *r == g_reg)
                                && matches!(&**b, Expr::Const(0x20, _))
                    )
        )
    });
    f.blocks.retain(|b| !drop_blocks.contains(&b.start));
    f.notes.push(
        "the goroutine's panic-frame wrapper prologue left out: added by the compiler".into(),
    );
}

/// Go functions returning a 2-register value (`string` `{ptr, len}`, `error`
/// `{itab, data}`, `(T, error)`, `(T, bool)`) that are called only via an
/// interface `itab` or decompiled standalone: detect when every return path
/// defines the second return register (`rbx` on GoAmd64, `x1` on GoArm64)
/// and at least one return produces an unambiguous Go pair (string literal,
/// `itab`, or tail/final call returning 2 values).
pub(super) fn go_pair_by_code(obj: &Obj, f: &passes::Func, ctx: &Ctx) -> bool {
    use ir::{Callee, Expr, Loc, StmtKind};
    if !matches!(f.conv, Conv::GoAmd64 | Conv::GoArm64)
        || f.proto.is_some()
        || f.returns2.is_some()
    {
        return false;
    }
    let first = Loc::Reg(f.ret_regs.0);
    let second = Loc::Reg(if f.conv == Conv::GoAmd64 {
        x86::RBX
    } else {
        1
    });
    if !matches!(f.returns, Some((l, _)) if l == first)
        || passes::unset_on_some_path(f, second)
    {
        return false;
    }
    let is_ro_string = |addr: u64, len: u64| -> bool {
        if len == 0 || len > 4096 {
            return false;
        }
        let Some(bytes) = (ctx.rodata)(addr, len as usize) else {
            return false;
        };
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return false;
        };
        !s.is_empty()
            && s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    };
    let callee_returns_pair = |c: &Callee| -> bool {
        match c {
            Callee::Addr(a) => {
                ctx.known_ref().get(a).is_some_and(|s| s.ret2.is_some())
                    || go_special(obj, ctx, *a).is_some_and(|s| s.ret2.is_some())
            }
            Callee::Named(_) | Callee::Ptr(_) => false,
        }
    };
    for b in &f.blocks {
        if !matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_))) {
            continue;
        }
        let mut first_val: Option<u64> = None;
        let mut second_val: Option<u64> = None;
        for s in b.stmts.iter().rev() {
            match &s.kind {
                StmtKind::Return(_) => {}
                StmtKind::Assign(l, Expr::Global(a) | Expr::Const(a, _))
                    if *l == second && second_val.is_none() =>
                {
                    if (ctx.go_itab_at)(*a).is_some() {
                        return true;
                    }
                    second_val = Some(*a);
                }
                StmtKind::Assign(l, Expr::Global(a) | Expr::Const(a, _))
                    if *l == first && first_val.is_none() =>
                {
                    first_val = Some(*a);
                }
                StmtKind::Call {
                    callee,
                    ret,
                    ret2,
                    ..
                } if first_val.is_none() && second_val.is_none() => {
                    if (*ret == Some(first) && *ret2 == Some(second))
                        || callee_returns_pair(callee)
                    {
                        return true;
                    }
                    break;
                }
                _ => {}
            }
        }
        if let (Some(a), Some(n)) = (first_val, second_val)
            && is_ro_string(a, n)
        {
            return true;
        }
    }
    false
}

/// Elide compiler-inserted GC write barrier slow paths (`if (runtime.writeBarrier.enabled)
/// { runtime.gcWriteBarrierN(); ... }`) on GoAmd64 and GoArm64, keeping the direct fast path.
pub(super) fn go_write_barrier(f: &mut passes::Func, ctx: &Ctx) {
    use ir::{Callee, StmtKind};
    let is_wb_call = |s: &ir::Stmt| {
        matches!(&s.kind, StmtKind::Call { callee: Callee::Addr(t), .. }
            if (ctx.name_at)(*t).is_some_and(|n| n.starts_with("runtime.gcWriteBarrier")))
    };
    let is_other_call = |s: &ir::Stmt| {
        matches!(&s.kind, StmtKind::Call { .. }) && !is_wb_call(s)
    };
    let wb_blocks: crate::hmap::HashSet<u64> = f
        .blocks
        .iter()
        .filter(|b| {
            b.stmts.iter().any(is_wb_call)
                && !b.stmts.iter().any(is_other_call)
                && matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Jump(_)))
        })
        .map(|b| b.start)
        .collect();
    if wb_blocks.is_empty() {
        return;
    }
    let mut redirected = false;
    for b in &mut f.blocks {
        if let Some(s) = b.stmts.last_mut()
            && let StmtKind::Branch(_, t, e) = &s.kind
        {
            let fast = if wb_blocks.contains(t) && !wb_blocks.contains(e) {
                Some(*e)
            } else if wb_blocks.contains(e) && !wb_blocks.contains(t) {
                Some(*t)
            } else {
                None
            };
            if let Some(target) = fast {
                s.kind = StmtKind::Jump(target);
                redirected = true;
            }
        }
    }
    if !redirected {
        return;
    }
    f.blocks.retain(|b| !wb_blocks.contains(&b.start));
    f.notes.push(
        "GC write barriers (runtime.gcWriteBarrier) left out: added by the compiler".into(),
    );
}

/// On GoAmd64 (`ABIInternal`), `xmm15` is reserved as a permanent zero register
/// used by the compiler to zero-initialize stack slots (`movups [rsp+...], xmm15`).
/// Replace reads of `xmm15` with `0` (splitting 16-byte zero stores into two
/// 8-byte zero stores so dead-store elimination and struct typing work cleanly).
pub(super) fn go_zero_xmm15(f: &mut passes::Func) {
    if f.conv != Conv::GoAmd64 {
        return;
    }
    let x15 = ir::Loc::Reg(x86::XMM0 + 15);
    let writes_x15 = f.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| {
            matches!(&s.kind, ir::StmtKind::Assign(l, v) if *l == x15 && !matches!(v, ir::Expr::Const(0, _)))
        })
    });
    if writes_x15 {
        return;
    }
    let zero = ir::Expr::Const(0, 8);
    for b in &mut f.blocks {
        let mut out = Vec::with_capacity(b.stmts.len());
        for mut s in std::mem::take(&mut b.stmts) {
            if let ir::StmtKind::Store(addr, val, 16) = &s.kind
                && matches!(val, ir::Expr::Loc(l) if *l == x15)
            {
                let a = s.addrs.first().copied().unwrap_or(0);
                let a1 = addr.clone();
                let a2 = ir::Expr::bin(ir::BinOp::Add, addr.clone(), ir::Expr::Const(8, 8), 8);
                out.push(ir::Stmt::new(
                    ir::StmtKind::Store(a1, zero.clone(), 8),
                    a,
                ));
                out.push(ir::Stmt::new(
                    ir::StmtKind::Store(a2, zero.clone(), 8),
                    a,
                ));
                continue;
            }
            s.map_exprs(&mut |e| e.subst(x15, &zero));
            out.push(s);
        }
        b.stmts = out;
    }
}
