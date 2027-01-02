//! What a function takes, gives back and changes, found from its own code
//! (`summarize_with`) for those that call it.

use super::*;

/// The function's calls through a slot of the vtable of the object passed
/// first, by (the slot's byte offset, the number of arguments): each one's
/// address and what its callee takes off (`callee_pops`), when known
/// (`Func::vcall_pops`).
pub(super) fn vcall_pops(f: &passes::Func) -> passes::VcallPops {
    let mut out = passes::VcallPops::default();
    for b in &f.blocks {
        for s in &b.stmts {
            if let ir::StmtKind::Call { callee, args, hints, .. } = &s.kind
                && let Some(k) = vtable_slot_of_first(callee, args)
            {
                out.entry((k, args.len()))
                    .or_default()
                    .push((hints.pops_at.zip(hints.callee_pops), hints.this_ecx));
            }
        }
    }
    out
}

/// A call through a slot of the vtable of the object passed first
/// (`(*(*o + 8))(o, ...)`, 32-bit): the slot's byte offset.
pub(crate) fn vtable_slot_of_first(callee: &ir::Callee, args: &[ir::Expr]) -> Option<i64> {
    let ir::Callee::Ptr(ir::Expr::Load(a, 4, _)) = callee else { return None };
    let (vptr, k) = match &**a {
        ir::Expr::Bin(ir::BinOp::Add, v, k, _) => match **k {
            ir::Expr::Const(k, 4) => (&**v, k as u32 as i32 as i64),
            _ => return None,
        },
        v => (v, 0),
    };
    match vptr {
        ir::Expr::Load(obj, 4, _) if args.first() == Some(&**obj) && k >= 0 && k % 4 == 0 => Some(k),
        _ => None,
    }
}

/// 32-bit x86: the address a call at `at` returns to, the instruction
/// there being a call through a pointer (for the calls C that compiles
/// names in its note, `print::POPS_NOTE`; change 848).
pub fn indirect_call_return(ctx: &Ctx, at: u64) -> Option<u64> {
    let b = (ctx.read)(at, 16)?;
    let ins = iced_x86::Decoder::with_ip(32, &b, at, iced_x86::DecoderOptions::NONE).decode();
    (ins.flow_control() == iced_x86::FlowControl::IndirectCall).then(|| at + ins.len() as u64)
}

/// `summarize`, once per context.
pub(super) fn cached_summary(obj: &Obj, ctx: &Ctx, t: u64, depth: u32) -> Option<passes::Summary> {
    if let Some(s) = go_special(obj, ctx, t) {
        return Some(s);
    }
    if let Some(s) = ctx.known_ref().get(&t) {
        return Some(s.clone());
    }
    if let Some(s) = ctx.summaries.borrow().get(&(t, depth)) {
        return s.clone();
    }
    // Mark as in progress (recursion).
    ctx.summaries.borrow_mut().insert((t, depth), None);
    // (The virtual calls known are another function's: change 1017.)
    let vcalls = ctx.vcalls.take();
    let s = summarize(obj, ctx, t, depth);
    *ctx.vcalls.borrow_mut() = vcalls;
    ctx.summaries.borrow_mut().insert((t, depth), s.clone());
    s
}

/// What a function in the binary takes and changes, for its callers.
pub(super) fn summarize(obj: &Obj, ctx: &Ctx, start: u64, depth: u32) -> Option<passes::Summary> {
    // A stub that jumps to an import nothing describes: not known (its
    // callers pass what they set up, and read what they read), rather
    // than a function that takes and returns nothing.
    if import_stub(ctx, start) && ctx.callee_proto(&ir::Callee::Addr(start)).is_none() {
        return None;
    }
    // The functions it calls, a few levels down.
    let callee = |t: u64| -> Option<passes::Summary> {
        if depth >= 3 || t == start {
            return None;
        }
        cached_summary(obj, ctx, t, depth + 1)
    };
    let s = summarize_with(obj, ctx, start, 0, &callee, false, None, None)?.s;
    if crate::switches::on("KIRE_DECOMPILE_DEBUG") {
        eprintln!("summary {start:#x}: {s:?}");
    }
    Some(s)
}

/// 32-bit x86's position-independent code reaches a table from the GOT,
/// `mov eax, [ebx + eax*4 - 168]`: at its address, `names[k]`, not `(char*)
/// &_GLOBAL_OFFSET_TABLE_ + k * 4 - 168`. (Not any global: `table[i - 1]` is
/// `table + i*4 - 4`.) Change 1053, `KIRE_FROM_GOT_KEPT`.
pub(super) fn got_relative(f: &mut passes::Func, got: &[u64]) {
    use ir::{BinOp, Expr};
    if crate::switches::on("KIRE_FROM_GOT_KEPT") {
        return;
    }
    // The GOT's start in a sum, and the numbers added to it.
    fn split(e: &Expr, got: &[u64], base: &mut Option<u64>, off: &mut u64, rest: &mut Vec<Expr>) {
        match e {
            Expr::Bin(BinOp::Add, a, b, 4) => {
                split(a, got, base, off, rest);
                split(b, got, base, off, rest);
            }
            Expr::Global(g) if base.is_none() && got.contains(g) => *base = Some(*g),
            Expr::Const(c, _) => *off = off.wrapping_add(*c),
            e => rest.push(e.clone()),
        }
    }
    for s in f.all_stmts_mut() {
        s.map_exprs(&mut |e| {
            e.map(&mut |x| {
                if !matches!(x, Expr::Bin(BinOp::Add, .., 4)) {
                    return x;
                }
                let (mut base, mut off, mut rest) = (None, 0u64, Vec::new());
                split(&x, got, &mut base, &mut off, &mut rest);
                let Some(g) = base.filter(|_| off != 0 && !rest.is_empty()) else { return x };
                let at = Expr::Global(g.wrapping_add(off) & 0xffff_ffff);
                rest.into_iter().fold(at, |a, b| Expr::bin(BinOp::Add, a, b, 4))
            })
        });
    }
}

/// Is the code at `a` a stub that jumps through an import slot (a PLT
/// entry: `jmp [rip+x]`, after `endbr64` and `bnd`; AArch64's `adrp, ldr,
/// add, br x17`)?
pub(super) fn import_stub(ctx: &Ctx, a: u64) -> bool {
    if ctx.stub_area.is_some_and(|(from, to)| (from..to).contains(&a)) {
        return true;
    }
    if ctx.arm32 && !crate::switches::on("KIRE_ARM32_PLT_STUB_OFF") {
        return arm32_plt_stub(ctx, a);
    }
    let Some(b) = (ctx.code_from)(a, 16) else {
        return false;
    };
    // RISC-V: `auipc t3, page; ld t3, n(t3); jalr t1, t3`. (Change 1110,
    // `KIRE_RISCV_PLT_AS_CALL`.)
    if ctx.riscv.is_some() {
        return !crate::switches::on("KIRE_RISCV_PLT_AS_CALL")
            && b.len() >= 12
            && b[0] == 0x17
            && b[1] & 0xf == 0xe
            && b[8..12] == [0x67, 0x03, 0x0e, 0x00];
    }
    let mut b: &[u8] = &b;
    if b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) || b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfb]) {
        b = &b[4..];
    }
    // 32-bit x86: the slot by its address, `jmp [0x804c00c]`, or from the
    // GOT's in ebx, `jmp [ebx+12]`, followed by the entry's number (`push
    // 0`) or its padding. (Read as x86-64's, no slot was there, and an
    // entry was a function that returns nothing.) Change 1053,
    // `KIRE_X86_PLT_STUB_OFF`.
    if ctx.x86 && ctx.ptr == 4 && !crate::switches::on("KIRE_X86_PLT_STUB_OFF") {
        if b.starts_with(&[0xff, 0x25]) {
            let slot = b.get(2..6).map(|d| u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
            return slot.is_some_and(|d| (ctx.slot_name)(d.into()).is_some());
        }
        return b.starts_with(&[0xff, 0xa3])
            && b.get(6..).is_some_and(|n| n.starts_with(&[0x68]) || n.starts_with(&[0x66, 0x0f, 0x1f, 0x44]) || n.starts_with(&[0x66, 0x90]));
    }
    if b.first() == Some(&0xf2) {
        b = &b[1..];
    }
    if b.starts_with(&[0xff, 0x25]) {
        let disp = b
            .get(2..6)
            .map(|d| i32::from_le_bytes([d[0], d[1], d[2], d[3]]));
        // The slot: an import's.
        let next = a + (16 - b.len() as u64) + 6;
        return disp.is_some_and(|d| (ctx.slot_name)(next.wrapping_add(d as i64 as u64)).is_some());
    }
    // Windows on ARM: `adrp x16, page; ldr x16, [x16, #n]; br x16`, the
    // slot an import's. (Taken for a function that takes and gives nothing
    // without a prototype: `_seh_filter_exe()`.) Change 1065,
    // `KIRE_ARM64_IMPORT_STUB_OFF`.
    if b.len() >= 12 && b[8..12] == [0x00, 0x02, 0x1f, 0xd6] && !crate::switches::on("KIRE_ARM64_IMPORT_STUB_OFF") {
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let (page, load) = (w(0), w(4));
        if page & 0x9f00_001f == 0x9000_0010 && load & 0xffc0_03ff == 0xf940_0210 {
            let imm = (page >> 5 & 0x7_ffff) << 2 | page >> 29 & 3;
            let pages = i64::from((imm << 11) as i32 >> 11) << 12;
            let slot = (a & !0xfff).wrapping_add_signed(pages) + u64::from(load >> 10 & 0xfff) * 8;
            return (ctx.slot_name)(slot).is_some();
        }
    }
    // AArch64: br x17 as the fourth instruction.
    b.len() >= 16 && b[12..16] == [0x20, 0x02, 0x1f, 0xd6]
}

/// 32-bit ARM: is the code at `a` a PLT entry (`add ip, pc, #x; add ip,
/// ip, #y; ldr pc, [ip, #z]!`, with a third `add` in the long form, or
/// `ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]`), maybe after a
/// Thumb caller's `bx pc` stub? Before change 631 an entry was summarized
/// as a function that takes and returns nothing: Thumb SQLite's calls to
/// its own exports through the PLT lost their arguments and results
/// (`sqlite3_malloc` tested an `r0` nothing had set).
pub(super) fn arm32_plt_stub(ctx: &Ctx, a: u64) -> bool {
    let Some(b) = (ctx.code_from)(a & !1, 24) else {
        return false;
    };
    let w: Vec<u32> = b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
    let w = match w.first() {
        Some(&(0x46c0_4778 | 0xe7fd_4778)) => &w[1..],
        _ => &w[..],
    };
    if w.len() >= 3 && w[0] == 0xe59f_c004 && w[1] == 0xe08c_c00f && w[2] == 0xe59c_f000 {
        return true;
    }
    if w.first().is_none_or(|x| x & 0xffff_f000 != 0xe28f_c000) {
        return false;
    }
    for x in w.iter().skip(1).take(3) {
        match x & 0xffff_f000 {
            0xe28c_c000 => continue,
            0xe5bc_f000 => return true,
            _ => return false,
        }
    }
    false
}

/// What `summarize_with` finds about a function.
pub(crate) struct SumOut {
    pub s: passes::Summary,
    /// For each call with a result: the callee, whether the result is
    /// used, and how many bytes of it are read (see `call_result_uses`).
    pub uses: Vec<(u64, u8, u8)>,
    /// What it passes functions of the binary that says what their
    /// parameters are: (callee, argument, hint). Only with `types`.
    pub hints: Vec<(u64, usize, ArgHint)>,
    /// What it does with results of functions of the binary that says
    /// they are pointers: (callee, type). Only with `types`.
    pub ret_hints: Vec<(u64, proto::CType)>,
    /// The addresses it calls directly.
    pub calls: Vec<u64>,
    /// What it does through its pointers. Only with `types`.
    pub ptrs: structs::PtrFacts,
    /// Functions it reads a second result of (rdx after the call).
    pub pairs: Vec<u64>,
    /// Functions taken to return nothing whose result it reads (or
    /// returns: it tail-calls them and its own result is read).
    pub needs: Vec<u64>,
    /// Function pointers it stores at fixed addresses, and the fixed
    /// addresses it calls through (see `passes::slot_uses`).
    pub slots: (Vec<(u64, u64)>, Vec<u64>),
    /// Globals it passes by address to a library function taking a pointer
    /// to a struct (`stat64(name, &fileMetaInfo)`): (global, the struct).
    /// Only with `types`.
    pub globals: Vec<(u64, String)>,
    /// For each direct call: the callee and the argument registers set
    /// before it (see `passes::args_set_at_calls`).
    pub sets: Vec<(u64, u8)>,
    /// ... counted for saying it takes more (`args_set_at_calls`).
    pub sets_more: Vec<(u64, u8)>,
    /// ... only those nothing reads on the way (`args_set_fresh`).
    pub sets_fresh: Vec<(u64, u8)>,
    /// What it calls the values it passes functions of the binary
    /// (`Facts::arg_names`). Only with `types`.
    pub arg_names: Vec<(u64, u8, analysis::ArgName)>,
    /// The functions it passes a sign-extended number in the third and
    /// fourth argument registers (`passes::sign_extended_pairs`).
    pub ext_pairs: Vec<u64>,
    /// It jumps on through a pointer with what came in: how many
    /// arguments it takes is for its callers to say.
    pub open: bool,
    /// It calls through a pointer (not last): when fewer, too.
    pub open_call: bool,
}

/// x86-64 System V: the structs each call passes by value on the stack
/// (`Func::struct_args`), once the jumps that are calls are known (`return
/// h1(st, copy(v), get(v, p), none())`, the last struct where the
/// function's own came. Change 969).
pub(super) fn stack_struct_args(f: &mut passes::Func, ctx: &Ctx) {
    let x86 = f.conv == Conv::Cdecl32 && proto::Proto::small_structs32();
    if !proto::Proto::structs_on_stack(f.conv) && !x86 {
        return;
    }
    let (ints, floats) = arg_reg_lists(f.conv);
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let ir::StmtKind::Call { callee, .. } = &s.kind
            && let Some(&a) = s.addrs.first()
            && let Some(p) = ctx.callee_proto(callee)
        {
            if x86 && !p.variadic && p.reg_args == 0 {
                let words: i64 = p.params.iter().map(|x| i64::from(x.ty.size.div_ceil(4).max(1) * 4)).sum();
                f.args_end.insert(a, 4 + words + if p.returns_in_memory(f.conv) { 4 } else { 0 });
            }
            if !p.params.iter().any(|x| x.ty.kind == proto::TKind::Aggregate && (x.ty.size > 8 || f.conv == Conv::Aapcs32 || x86))
            {
                continue;
            }
            let v: Vec<(i64, u32)> = p
                .stack_structs(f.conv, &ints, &floats)
                .into_iter()
                .zip(&p.params)
                .filter_map(|(o, x)| Some((o?, x.ty.size)))
                .collect();
            if !v.is_empty() {
                f.struct_args.insert(a, v);
            }
        }
    }
}

/// The function at `start` lifted, its stack worked out: kept (in the
/// analysis) while what it is lifted with is the same.
pub(crate) fn lifted(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Option<(passes::Func, u32)> {
    if let Some(x) = ctx.lifted_mut().get(&start).cloned() {
        return Some(x);
    }
    let (mut f, bits) = prepare(obj, ctx, start, size).ok()?;
    if f.blocks.len() > 2000 {
        return None;
    }
    unflatten::unflatten(&mut f);
    stack_struct_args(&mut f, ctx);
    passes::unset_halves(&mut f);
    passes::stack(&mut f);
    passes::split_stack_arg_copies(&mut f);
    quads::long_doubles(&mut f, &|c| ctx.called_name(c), &|c| ctx.long_doubles_of(c));
    f.simplify_all();
    // Branches the tests on the way to them decide: jumps (or a way the
    // code can't go makes a register it sets on all others a parameter).
    implied::implied_branches_memo(&mut f, start, &ctx.implied);
    passes::resolve_register_callees(&mut f, &|e| code_value(ctx, e));
    passes::fold_slot_callees(&mut f);
    // (PE, and MIPS through its GOT: ELF and Mach-O call imports through
    // their stubs elsewhere. AArch64: the globals given a function looked
    // up by name, loaded into a register and called through it.)
    if ctx.pe || ctx.mips.is_some() {
        if ctx.pe && f.conv == Conv::Aapcs64 {
            passes::import_slot_loads(&mut f, &|g| (ctx.slot_name)(g));
        }
        passes::import_reg_callees(&mut f, &|g| (ctx.slot_name)(g));
    } else if f.conv == Conv::Aapcs64 && !ctx.looked_up.is_empty() {
        passes::import_reg_callees(&mut f, &|g| ctx.looked_up.get(&g).cloned());
    }
    // (Not past the memory budget: then each round lifts them again, and
    // those kept are let go.)
    if ctx.keep_lifted.get() {
        if crate::progress::over_budget() && !crate::switches::on("KIRE_MEMORY_BUDGET_OFF") {
            let mut l = ctx.lifted_mut();
            if !l.is_empty() {
                l.clear();
                l.shrink_to_fit();
            }
        } else {
            ctx.lifted_mut().insert(start, (f.clone(), bits));
        }
    }
    Some((f, bits))
}

/// The function of the binary a pointer in it holds (a GOT slot in
/// position-independent code): called through it, it is that function.
pub(crate) fn code_in_slot(ctx: &Ctx, slot: u64) -> Option<u64> {
    // (Not an import's slot, which holds its PLT entry until bound.)
    let t = *ctx.relocated.get(&slot)?;
    // (Nor a variable of the program's own first given a function's
    // address, which can change: OpenSSL's `free_impl = CRYPTO_free`, in
    // `.data`, set by CRYPTO_set_mem_functions. Read as the function,
    // CRYPTO_free's `if (free_impl != CRYPTO_free)` was always false and
    // its call through free_impl left out.)
    if !(ctx.fixed)(slot) && !crate::switches::on("KIRE_WRITABLE_CODE_SLOTS") {
        return None;
    }
    (ctx.is_code)(t).then_some(t)
}

/// The function a value is: its address, or a pointer to it read from
/// the binary (a GOT slot: `mov r12, [rip+memchr@GOT]`).
pub(super) fn code_value(ctx: &Ctx, e: &ir::Expr) -> Option<u64> {
    match e {
        ir::Expr::Global(g) | ir::Expr::Const(g, 8) if (ctx.is_code)(*g) => Some(*g),
        ir::Expr::Load(a, w, false) if *w as u32 == ctx.ptr => {
            let (ir::Expr::Global(g) | ir::Expr::Const(g, _)) = **a else {
                return None;
            };
            code_in_slot(ctx, g)
        }
        _ => None,
    }
}

/// The addresses a lifted function calls directly.
pub(crate) fn direct_calls(f: &passes::Func) -> Vec<u64> {
    let mut out: Vec<u64> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.kind {
            ir::StmtKind::Call {
                callee: ir::Callee::Addr(t),
                ..
            } => Some(*t),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Is `c` an allocator: the arguments giving the size of what it
/// returns (in bytes; times the second, `calloc`'s count)? The C
/// library's and wrappers' by name, the binary's own by their summaries.
pub(crate) fn alloc_args(
    ctx: &Ctx,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    c: &ir::Callee,
) -> Option<(usize, Option<usize>)> {
    if let ir::Callee::Addr(t) = c
        && let Some((n, m)) = callee(*t).and_then(|s| s.alloc)
    {
        return Some((n as usize, m.map(|m| m as usize)));
    }
    let n = match c {
        ir::Callee::Named(n) => n.clone(),
        ir::Callee::Addr(a) => (ctx.name_at)(*a)?,
        // Through a pointer set once to it (curl's `Curl_cmalloc =
        // malloc`).
        ir::Callee::Ptr(ir::Expr::Load(a, _, false)) => match **a {
            ir::Expr::Global(s) | ir::Expr::Const(s, _) => {
                (ctx.slot_name)(s).or_else(|| ctx.via(c).and_then(|t| (ctx.name_at)(t)))?
            }
            _ => return None,
        },
        _ => return None,
    };
    let n = n.strip_prefix("__imp_").unwrap_or(&n);
    let n = n.split('@').next().unwrap_or(n);
    match n.trim_start_matches('_') {
        "malloc" | "xmalloc" | "xzalloc" | "zalloc" | "g_malloc" | "g_malloc0" => Some((0, None)),
        "calloc" | "xcalloc" | "g_malloc0_n" | "g_malloc_n" => Some((0, Some(1))),
        _ => None,
    }
}

/// Does `f` return memory it allocates, its size one of its parameters
/// (`xmalloc(n)`: `malloc(n)`, and dying when that fails;
/// `CRYPTO_zalloc(n, file, line)`: `CRYPTO_malloc` then `memset`, which
/// gives back its first argument; a header in front, `malloc(n + 8)`
/// returned 8 bytes on)? Each value it returns is what such a call gave
/// (sized by the same parameters), 0, or what a call through a pointer
/// gave (an allocator set at run time, as the program's own may be); one
/// at least the first.
pub(super) fn allocates(
    ctx: &Ctx,
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
) -> Option<(u8, Option<u8>)> {
    use ir::{BinOp, Expr, StmtKind};
    if crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == "allocsum"))
    {
        return None;
    }
    fn param(e: &Expr) -> Option<u32> {
        match e {
            Expr::Param(k, _) => Some(*k),
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => param(x),
            Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => param(x),
            _ => None,
        }
    }
    fn zero(e: &Expr) -> bool {
        match e {
            Expr::Const(0, _) => true,
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => zero(x),
            _ => false,
        }
    }
    let first_back = |c: &ir::Callee| {
        let n = match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) => (ctx.name_at)(*a),
            _ => None,
        };
        n.is_some_and(|n| {
            let n = n.strip_prefix("__imp_").unwrap_or(&n);
            matches!(
                n.split('@').next().unwrap_or(n).trim_start_matches('_'),
                "memset" | "memcpy" | "memmove" | "strcpy" | "strcat"
            )
        })
    };
    // What gives a value back: a statement defining it, or a use of a
    // location (block, statement) to look back from.
    enum Item {
        /// (A definition, of the location if one is given.)
        Def(usize, usize, Option<ir::Loc>),
        Use(usize, usize, ir::Loc),
    }
    // (Only what the entry reaches.)
    let mut reached = vec![false; f.blocks.len()];
    let mut stack = vec![0usize];
    while let Some(b) = stack.pop() {
        if b >= f.blocks.len() || reached[b] {
            continue;
        }
        reached[b] = true;
        stack.extend(f.blocks[b].succs.iter().copied());
    }
    let mut work: Vec<Item> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        if !reached[bi] {
            continue;
        }
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Return(Some(e)) => {
                    let e = match e {
                        Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => &**x,
                        e => e,
                    };
                    match e {
                        e if zero(e) => {}
                        Expr::Loc(l) => work.push(Item::Use(bi, si, *l)),
                        _ => return None,
                    }
                }
                // (A tail call: what it gives back is returned.)
                StmtKind::Call { tail: true, .. } => work.push(Item::Def(bi, si, None)),
                _ => {}
            }
        }
    }
    let ssa = ssa::Ssa::build(f);
    let mut found: Option<(u32, Option<u32>)> = None;
    let mut steps = 0;
    while let Some(item) = work.pop() {
        steps += 1;
        if steps > 256 {
            return None;
        }
        let (b2, s2, l) = match item {
            Item::Def(b, s, l) => (b, s, l),
            Item::Use(bi, si, l) => {
                let v = ssa.var(l)?;
                for d in ssa.reaching(f, bi, si, v, 64)? {
                    let ssa::Def::Stmt(b2, s2) = d else {
                        return None;
                    };
                    work.push(Item::Def(b2, s2, Some(l)));
                }
                // (Each definition checked as an item of its own, against
                // the location it defines.)
                continue;
            }
        };
        let stmt = &f.blocks[b2].stmts[s2].kind;
        // (A call that only changes the location, returning nothing in it.)
        if let (StmtKind::Call { ret, .. }, Some(l)) = (stmt, l)
            && ret.as_ref() != Some(&l)
        {
            return None;
        }
        match stmt {
            StmtKind::Call {
                callee: ir::Callee::Ptr(_),
                ..
            } => {}
            StmtKind::Call {
                callee: ir::Callee::Addr(t),
                ..
            } if *t == start => {}
            // (`memset(p, 0, n)` gives `p` back.)
            StmtKind::Call {
                callee: c, args, ..
            } if first_back(c) => match args.first() {
                Some(Expr::Loc(x)) => work.push(Item::Use(b2, s2, *x)),
                _ => return None,
            },
            StmtKind::Call {
                callee: c, args, ..
            } => {
                let (n, m) = alloc_args(ctx, callee, c)?;
                let n = param(args.get(n)?)?;
                let m = match m {
                    Some(m) => Some(param(args.get(m)?)?),
                    None => None,
                };
                if found.is_some_and(|x| x != (n, m)) {
                    return None;
                }
                found = Some((n, m));
            }
            StmtKind::Assign(_, z) if zero(z) => {}
            StmtKind::Assign(_, Expr::Loc(x)) => work.push(Item::Use(b2, s2, *x)),
            _ => return None,
        }
    }
    let (n, m) = found?;
    Some((u8::try_from(n).ok()?, m.and_then(|m| u8::try_from(m).ok())))
}

/// Does `f` return only a byte: each value it returns a comparison's
/// result, a byte, a register of which only the low byte was written (the
/// rest left as it was: `setne bl; mov eax, ebx`), a small constant, or what
/// a function returning a byte gave; one at least not a constant? Then 8:
/// its result's width in bits (the rest of the register means nothing).
pub(super) fn result_bits(
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    via: &dyn Fn(&ir::Callee) -> Option<u64>,
) -> Option<u8> {
    use ir::{BinOp, Expr, StmtKind};
    if crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == "retbits")) {
        return None;
    }
    let (_, w) = f.returns?;
    if f.returns2.is_some() {
        return None;
    }
    // (Returned in a byte register already: `al`.)
    if w == 1 {
        return Some(8);
    }
    // What a value is: 0 a small constant (any width does), 8 a byte (the
    // rest of the register zero), 9 a byte the rest of whose register is
    // left as it was, None wider or not known; with the locations to look
    // back from. Only where some path leaves the rest (9) is the result a
    // byte: a function zero-extending its comparisons returns an `int`.
    fn kind(e: &Expr, locs: &mut Vec<ir::Loc>, calls: &mut Vec<ir::Callee>) -> Option<u8> {
        match e {
            Expr::Const(c, _) => (*c <= 0xff).then_some(0),
            Expr::Zext(x, 1, _) | Expr::Trunc(x, 1) => {
                let _ = x;
                Some(8)
            }
            Expr::Zext(x, _, _) | Expr::Trunc(x, _) => kind(x, locs, calls),
            Expr::Sext(_, 1, _) => Some(8),
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) => Some(8),
            Expr::Bin(BinOp::And, _, k, _) if matches!(**k, Expr::Const(k, _) if k <= 0xff) => {
                Some(8)
            }
            // (The byte cleared, the rest kept: `xor al, al`. In a 32-bit
            // register too, `and eax, 0xffffff00` (MSVC's x86 CRT, its
            // `bool` results); `KIRE_BYTE_CLEARED_32_OFF`: as before change
            // 441, only all 64 bits.)
            Expr::Bin(BinOp::And, _, k, w)
                if matches!(**k, Expr::Const(k, _) if k & 0xff == 0
                    && (k | 0xff == u64::MAX
                        || (*w == 4 && k | 0xff == 0xffff_ffff
                            && !crate::switches::on("KIRE_BYTE_CLEARED_32_OFF")))) =>
            {
                Some(9)
            }
            // (A byte written into a register the rest of which is kept.)
            Expr::Bin(BinOp::Or, x, y, _) => match &**x {
                Expr::Bin(BinOp::And, _, k, _) if matches!(**k, Expr::Const(k, _) if k & 0xff == 0) => {
                    kind(y, locs, calls).map(|k| k.max(8)).map(|_| 9)
                }
                _ => {
                    let (a, b) = (kind(x, locs, calls)?, kind(y, locs, calls)?);
                    Some(a.max(b))
                }
            },
            Expr::Bin(BinOp::Xor, x, y, _) => {
                let (a, b) = (kind(x, locs, calls)?, kind(y, locs, calls)?);
                Some(a.max(b))
            }
            Expr::Select(_, a, b) => {
                let (a, b) = (kind(a, locs, calls)?, kind(b, locs, calls)?);
                Some(a.max(b))
            }
            Expr::Loc(l) => {
                locs.push(*l);
                Some(0)
            }
            Expr::Call(c, _) => {
                calls.push((**c).clone());
                Some(0)
            }
            _ => None,
        }
    }
    let bits_of = |c: &ir::Callee| -> Option<u8> {
        let t = match c {
            ir::Callee::Addr(t) => *t,
            // (Through a pointer that stands for a function.)
            ir::Callee::Ptr(_) => via(c)?,
            _ => return None,
        };
        if t == start {
            return Some(0);
        }
        match callee(t)?.ret_bits {
            Some(8) => Some(9),
            Some(7) => Some(0),
            _ => None,
        }
    };
    let mut reached = vec![false; f.blocks.len()];
    let mut stack = vec![0usize];
    while let Some(b) = stack.pop() {
        if b >= f.blocks.len() || reached[b] {
            continue;
        }
        reached[b] = true;
        stack.extend(f.blocks[b].succs.iter().copied());
    }
    let ssa = ssa::Ssa::build(f);
    let mut best = 0u8;
    // (One path that leaves the rest of the register and gives 0, 1 or a
    // comparison's result is a `bool`'s, whatever the others give: `mov
    // al, 1` beside `return result;` of a call through a pointer, or
    // `xor al, al` of 0x9800. SDL3's x64 build has 45 such functions, all
    // `bool` in the source. Change 1061, `KIRE_BOOL_RESULT_ALL_PATHS`.)
    let any_path = !crate::switches::on("KIRE_BOOL_RESULT_ALL_PATHS") && f.full == 8;
    let mut merged = false;
    let mut unknown = false;
    fn bool_merge(e: &Expr) -> bool {
        let Expr::Bin(BinOp::Or, x, y, _) = e else { return false };
        let one = |y: &Expr| match y {
            Expr::Const(c, _) => *c <= 1,
            Expr::Zext(c, 1, _) => matches!(**c, Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..)),
            Expr::Cmp(..) | Expr::LNot(_) | Expr::LAnd(..) | Expr::LOr(..) => true,
            _ => false,
        };
        matches!(&**x, Expr::Bin(BinOp::And, _, k, 8)
            if matches!(**k, Expr::Const(k, _) if k == !0xff))
            && one(y)
    }
    macro_rules! know {
        ($e:expr) => {
            match $e {
                Some(x) => x,
                None if any_path => {
                    unknown = true;
                    continue;
                }
                None => return None,
            }
        };
    }
    // (Values to look at: an expression where it is, or a statement
    // defining a location.)
    let mut work: Vec<(usize, usize, Option<Expr>)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        if !reached[bi] {
            continue;
        }
        for (si, s) in b.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Return(Some(e)) => work.push((bi, si, Some(e.clone()))),
                StmtKind::Call {
                    tail: true,
                    callee: c,
                    ..
                } => best = best.max(know!(bits_of(c))),
                _ => {}
            }
        }
    }
    let mut steps = 0;
    let mut seen: crate::hmap::HashSet<(usize, usize)> = Default::default();
    while let Some((bi, si, e)) = work.pop() {
        steps += 1;
        if steps > 256 {
            return None;
        }
        let Some(e) = e else {
            // A definition.
            if !seen.insert((bi, si)) {
                continue;
            }
            match &f.blocks[bi].stmts[si].kind {
                StmtKind::Assign(_, e) => work.push((bi, si, Some(e.clone()))),
                StmtKind::Call { callee: c, .. } => best = best.max(know!(bits_of(c))),
                _ => know!(None),
            }
            continue;
        };
        let (mut locs, mut calls) = (Vec::new(), Vec::new());
        merged |= bool_merge(&e);
        best = best.max(know!(kind(&e, &mut locs, &mut calls)));
        for c in calls {
            best = best.max(know!(bits_of(&c)));
        }
        for l in locs {
            if zero_here(f, bi, si, l) {
                continue;
            }
            let v = know!(ssa.var(l));
            for d in know!(ssa.reaching(f, bi, si, v, 64)) {
                let ssa::Def::Stmt(b2, s2) = d else {
                    know!(None)
                };
                work.push((b2, s2, None));
            }
        }
    }
    if unknown {
        return merged.then_some(8);
    }
    match best {
        9 => Some(8),
        // (Only small constants, on every path: 7, which says nothing of
        // its type but lets a caller returning it with bytes be one, as a
        // `return SDL_SetError(...)` beside `return true`.)
        0 if !crate::switches::on("KIRE_SMALL_RESULT_OFF") => Some(7),
        _ => None,
    }
}

/// `result_bits`, or 32 when the code writes 32 bits of the integer
/// register on every path (an `int`, which callers' `returns_with` take as
/// such).
pub(super) fn own_result_bits(
    f: &passes::Func,
    start: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    via: &dyn Fn(&ir::Callee) -> Option<u64>,
) -> Option<u8> {
    let b = result_bits(f, start, callee, via);
    if b.is_none() && f.returns == Some((ir::Loc::Reg(f.ret_regs.0), 4)) && f.full == 8 {
        return Some(32);
    }
    b
}

/// Is `l` known to be 0 at statement `si` of block `bi`: nothing before it
/// in the block sets it, and the only way in is a branch's on `l == 0`
/// (`if (module == 0) return module;`)?
pub(super) fn zero_here(f: &passes::Func, bi: usize, si: usize, l: ir::Loc) -> bool {
    use ir::{CmpOp, Expr, StmtKind};
    let b = &f.blocks[bi];
    if b.stmts[..si.min(b.stmts.len())]
        .iter()
        .any(|s| s.defs().contains(&l))
    {
        return false;
    }
    let [p] = b.preds.as_slice() else {
        return false;
    };
    let Some(StmtKind::Branch(c, t, e)) = f.blocks[*p].stmts.last().map(|s| &s.kind) else {
        return false;
    };
    // (Only a test of all of it says the whole register is 0.)
    let whole = |x: &Expr| matches!(x, Expr::Loc(m) if *m == l);
    match c {
        Expr::Cmp(CmpOp::Eq, x, z, _) if matches!(**z, Expr::Const(0, _)) && whole(x) => {
            *t == b.start && *e != b.start
        }
        Expr::Cmp(CmpOp::Ne, x, z, _) if matches!(**z, Expr::Const(0, _)) && whole(x) => {
            *e == b.start && *t != b.start
        }
        _ => false,
    }
}

/// A function's summary, with `callee` for the functions it calls; and
/// for each call with a result, whether the result is used. With `types`,
/// its parameters' types (`seeds`: types its callers pass it, used where
/// its own code says less) and what it passes the functions it calls.
#[allow(clippy::too_many_arguments)]
pub(crate) fn summarize_with(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    callee: &dyn Fn(u64) -> Option<passes::Summary>,
    types: bool,
    seeds: Option<&[Option<proto::CType>]>,
    callback: Option<&proto::CType>,
) -> Option<SumOut> {
    if !(ctx.is_code)(start) {
        return None;
    }
    if let Some(s) = go_special(obj, ctx, start) {
        return Some(SumOut {
            s,
            uses: Vec::new(),
            hints: Vec::new(),
            ret_hints: Vec::new(),
            calls: Vec::new(),
            ptrs: Default::default(),
            pairs: Vec::new(),
            needs: Vec::new(),
            slots: Default::default(),
            globals: Vec::new(),
            sets: Vec::new(),
            sets_more: Vec::new(),
            sets_fresh: Vec::new(),
            arg_names: Vec::new(),
            ext_pairs: Vec::new(),
            open: false,
            open_call: false,
        });
    }
    let (mut f, bits) = lifted(obj, ctx, start, size)?;
    let slots = passes::slot_uses(&f, &*ctx.is_code);
    let sets = passes::args_set_at_calls(&f, false);
    let sets_more = passes::args_set_at_calls(&f, true);
    let sets_fresh = passes::args_set_fresh(&f, &|t| callee(t).map(|s| s.args));
    let ext_pairs = passes::sign_extended_pairs(&f);
    // Passed as a callback (to `qsort`, `pthread_create`, ...): the
    // prototype the function pointer's type gives it.
    let callback = callback.filter(|_| f.proto.is_none());
    if let Some(cb) = callback {
        // (What it reads counts registers only: none on 32-bit x86.)
        let used = callee(start)
            .map(|s| s.args)
            .filter(|_| f.conv != Conv::Cdecl32);
        f.proto = callback_proto(ctx, cb, used);
    }
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    let arm = matches!(f.conv, Conv::Aapcs64 | Conv::GoArm64);
    simplify::VEC_BASE.with(|v| {
        v.set(match f.conv {
            Conv::Aapcs64 | Conv::GoArm64 => arm64::V0,
            Conv::Aapcs32 => arm32::D0,
            Conv::O32 => mips::D0,
            Conv::RiscV32 | Conv::RiscV64 => riscv::F0,
            _ => x86::XMM0,
        })
    });
    library_calls(&mut f, ctx);
    super::virtuals::own_methods(&mut f, ctx, start, callee);
    passes::call_args(
        &mut f,
        callee,
        &|c| ctx.callee_proto(c),
        &|c| ctx.via(c),
        &|a| (ctx.string_at)(a).filter(|x| !x.1).map(|x| x.0),
    );
    passes::narrow_call_args(&mut f, callee, &|c| ctx.callee_proto(c), &|c| ctx.via(c));
    passes::unread_args(&mut f, callee, &|c| ctx.via(c));
    passes::choices_branched_on(&mut f);
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    // Callers read a result it seemed not to have: what it tail-calls (a
    // function through a pointer, or one like it) gives it.
    let needed = f.proto.is_none()
        && ctx
            .needs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&start);
    let int_ret = ir::Loc::Reg(f.ret_regs.0);
    passes::returns_with_image(&mut f, &*ctx.in_image, &|c| {
        let given = match c {
            ir::Callee::Addr(t) if *t == start => None,
            ir::Callee::Addr(t) if callee(*t).is_some() => {
                let k = callee(*t)?;
                k.ret.map(|r| (r, ret_width(ctx, c, &k)))
            }
            ir::Callee::Ptr(_)
                if ctx
                    .via(c)
                    .is_some_and(|t| t != start && callee(t).is_some()) =>
            {
                // (Its width as the function's it stands for.)
                let t = ctx.via(c)?;
                let k = callee(t)?;
                k.ret.map(|r| (r, ret_width(ctx, &ir::Callee::Addr(t), &k)))
            }
            c => gives_by_proto(obj, ctx, c),
        };
        given.or(needed.then_some((int_ret, 8)))
    }, &|c| void_by_proto(ctx, c));
    if (left_nothing(&f) || for_the_unwinder(obj, ctx, start)) && f.proto.is_none() {
        passes::make_void(&mut f);
    } else
    // A caller reads a second result: the function returns a pair.
    if f.proto.is_none()
        && ctx
            .pairs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&start)
    {
        passes::second_return(&mut f);
    } else if passes::pair_by_code(&f, &|c| ctx.callee_proto(c).is_some_and(|p| proto::Proto::pair64(f.conv, &p.ret)))
        || go_pair_by_code(obj, &f, ctx)
    {
        // (Or the code gives back a pair, 32-bit ARM and MIPS: change
        // 611, so its callers read the second half too; or Go string /
        // (T, error) / multi-return.)
        passes::second_return(&mut f);
    }
    // A prototype that says `void` (and wasn't found to return after all):
    // nothing, here as when it is decompiled, so its returns don't read
    // what the call before them left (`enterinc(g); return;` isn't a read
    // of enterinc's result).
    if f.proto.as_ref().is_some_and(|p| p.ret.is_void()) {
        passes::make_void(&mut f);
    }
    let pairs = passes::second_result_reads(&f);
    let mut needs = passes::unexpected_result_reads(&f);
    if needed {
        needs.extend(passes::tail_callees(&f));
        needs.sort_unstable();
        needs.dedup();
    }
    let uses = passes::call_result_uses(&f);
    let calls = direct_calls(&f);
    let open = f.proto.is_none()
        && passes::passes_on_through_pointer(&f, &|c| {
            ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
        });
    // (`KIRE_PASSED_ON_CALL_OFF`: only a jump on, as before change 409.)
    let open_call = f.proto.is_none()
        && !crate::switches::on("KIRE_PASSED_ON_CALL_OFF")
        && passes::calls_through_pointer(&f, &|c| {
            ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
        });
    let mut s = passes::summary(&f, callee);
    // (32-bit x86: a function taking its stack arguments off as it returns
    // (`ret 8`: stdcall, thiscall) is no variadic one, which can't; the
    // address of one of its arguments isn't `va_start`'s. MSVC tinyxml2's
    // `XMLElement::IntAttribute(name, defaultValue)` passes `&i`, kept in
    // `defaultValue`'s slot, to `XMLUtil::ToInt`: taken for variadic, it
    // was declared cdecl and run so side by side, `this` on the stack.
    // As many stack arguments as it takes off. Change 813,
    // `KIRE_X86_POPS_NOT_VARIADIC_OFF`.)
    if f.conv == Conv::Cdecl32
        && f.proto.is_none()
        && !crate::switches::on("KIRE_X86_POPS_NOT_VARIADIC_OFF")
        && let Some(n) = x86::ret_pops(ctx, start)
        && n > 0
        && n % 4 == 0
    {
        s.variadic = false;
        s.stack_args = Some(s.stack_args.unwrap_or(0).max(n as usize / 4));
    }
    // What its callers say it takes, when it passes on what came in
    // through a pointer (EVP_PKEY_verify's `jmp r9` with rdi to r8).
    // (And what nine in ten of its calls set beyond what any function's
    // code reads: parameters it never reads; see `analysis::passed_on`.)
    // (Since change 767 also one calling through a pointer, not last:
    // `analysis::passed_on`'s others; those positions kept below, which
    // is how a decompiled function takes them, the vote not being kept.)
    let mut voted: Vec<u8> = Vec::new();
    // (Not one calling through the link register, code decoded in the
    // wrong state: in c767 eight such functions of the stripped ARM-mode
    // Lua and SQLite were given their callers' arguments and differed.
    // Change 768, `KIRE_LR_CALL_VOTES_KEPT`.)
    if (open
        || (f.proto.is_none()
            && (!open_call
                || (!crate::switches::on("KIRE_PASSED_ON_CALLS_OFF")
                    && (crate::switches::on("KIRE_LR_CALL_VOTES_KEPT")
                        || !passes::calls_through_link_register(&f))))
            && !s.variadic))
        && let Some(&n) = ctx.passed_on.read().unwrap_or_else(|e| e.into_inner()).get(&start)
    {
        // (The ones its own code doesn't read: unread, so a call's that
        // nothing sets is 0.)
        if !open {
            s.unread.extend((s.args..n).map(|k| k as u8));
            if open_call {
                voted.extend((s.args..n).map(|k| k as u8));
            }
        }
        s.args = s.args.max(n);
    }
    if (open || open_call)
        && let Some(&n) = ctx.passed_on_less.read().unwrap_or_else(|e| e.into_inner()).get(&start)
    {
        // (Never fewer than its code reads itself, leaving out what it
        // passes on through pointers: BusyBox's `ip_do(func, argv)`
        // moves argv to rdi for `jmp func`, a read, though its callers
        // pass argv on as it came to them.)
        let mut own = f.clone();
        for b in &mut own.blocks {
            for st in &mut b.stmts {
                if let ir::StmtKind::Call { callee: ir::Callee::Ptr(_), args, arg_regs, .. } = &mut st.kind {
                    args.clear();
                    arg_regs.clear();
                }
            }
        }
        let floor = passes::summary(&own, callee).args;
        s.args = s.args.min(n.max(floor));
    }
    // (Positions its callers' say it takes more of, or fewer, than its
    // code reads: not for them to leave unset.)
    if open || open_call {
        s.unread.clear();
        s.unread.extend(voted.iter().copied());
    }
    s.unread.retain(|&k| (k as usize) < s.args);
    s.callback = callback.cloned();
    if !types {
        // (The result's width in every round, so that a caller's goes by
        // its callees' found in the round before: `return
        // WIN_SetErrorFromHRESULT(...)`, a byte as the callee's.)
        if f.proto.is_none() {
            s.ret_bits = own_result_bits(&f, start, callee, &|c| ctx.via(c));
        }
        return Some(SumOut {
            s,
            uses,
            hints: Vec::new(),
            ret_hints: Vec::new(),
            calls,
            ptrs: Default::default(),
            pairs,
            needs,
            slots,
            globals: Vec::new(),
            sets,
            sets_more,
            sets_fresh,
            arg_names: Vec::new(),
            ext_pairs,
            open,
            open_call,
        });
    }
    // The parameters' types, from how the code uses them (strings built
    // in a buffer as the `strcpy` they stand for: a `char*`).
    // 32-bit ARM and MIPS: 64-bit parameters in pairs of registers, as
    // the code uses them (found with a parameter for each register, then
    // made one).
    let x86_two = f.conv == Conv::Cdecl32 && s.stack_args.unwrap_or(0) >= 2;
    if f.proto.is_none() && (s.args >= 2 && matches!(f.conv, Conv::Aapcs32 | Conv::O32) || x86_two) {
        let mut probe = f.clone();
        passes::params(&mut probe);
        passes::propagate(&mut probe);
        let extended = ctx.ext_pairs.read().unwrap_or_else(|e| e.into_inner()).contains(&start);
        let found = passes::pair_params(&probe, extended);
        if !found.is_empty() {
            let (live_in, _) = passes::liveness(&f);
            f.pad = found.contains(&2)
                && f.conv != Conv::Cdecl32
                && live_in
                    .first()
                    .is_some_and(|e| !e.contains(&ir::Loc::Reg(f.arg_regs[1])));
            f.pairs64 = found;
        }
    }
    passes::params(&mut f);
    passes::propagate(&mut f);
    // A frame MSVC keeps in memory for its funclets: a parameter's home
    // slot read as the parameter (as `frame_stores` does when the funclets
    // are brought in), so that what the code passes it to types it.
    if f.frame_shared
        && !crate::switches::on("KIRE_HOME_PARAMS_OFF")
        && funclets_leave_frame(obj, ctx, start)
        && home_params(&mut f)
    {
        passes::propagate(&mut f);
    }
    s.pairs64 = f.pairs64.clone();
    s.pad = f.pad;
    // A struct returned through memory the caller gives.
    s.ret_mem = passes::ret_mem_blind(&f, &|c| {
        if let Some(p) = ctx.callee_proto(c) {
            return p.returns_in_memory(f.conv).then_some(p.ret.size);
        }
        match c {
            ir::Callee::Addr(t) if *t != start => callee(*t)?.ret_mem,
            _ => None,
        }
    });
    let typed = typed_other(&f);
    if !built::rewrite(&mut f.blocks, ctx, f.full, &typed).is_empty() {
        passes::propagate(&mut f);
    }
    let callee_type = |c: &ir::Callee, k: usize| -> Option<proto::CType> {
        if let Some(p) = ctx.callee_proto(c) {
            return p.params.get(k).map(|p| p.ty.clone());
        }
        match c {
            ir::Callee::Addr(t) if *t != start => callee(*t)?.param_types.get(k)?.clone(),
            // (Through a pointer that stands for one of the binary's
            // functions: its.)
            ir::Callee::Ptr(_) => {
                let t = ctx.via(c).filter(|t| *t != start)?;
                if let Some(p) = ctx.protos.borrow().get(&t) {
                    return p.params.get(k).map(|p| p.ty.clone());
                }
                callee(t)?.param_types.get(k)?.clone()
            }
            _ => None,
        }
    };
    // (What a callee returns of what it was given: `ctx =
    // ossl_lib_ctx_get_concrete(a1); ctx->x`, a1 read through.)
    let returns_arg = |c: &ir::Callee| -> Vec<u8> {
        match c {
            ir::Callee::Addr(t) if *t != start => {
                callee(*t).map(|s| s.returned).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    };
    s.param_types = passes::infer_param_types(&f, &callee_type, &returns_arg);
    // A Rust trait method with a fixed signature (`<T as Debug>::fmt`):
    // its parameters are pointers where the code says less (`void*`, which
    // struct recovery may make a struct).
    if f.proto.is_none()
        && let Some(p) = ctx.trait_protos.get(&start)
    {
        for (k, q) in p.params.iter().enumerate().take(f.params.len()) {
            if s.param_types.len() <= k {
                s.param_types.resize(k + 1, None);
            }
            if s.param_types[k].is_none() && f.params[k].1 == f.full {
                s.param_types[k] = Some(q.ty.clone());
            }
        }
    }
    s.returned = passes::returned_params(&f);
    if !crate::switches::on("KIRE_PARAM_NAMES_OFF") {
        // (From prototypes only, a library function's: names carried
        // further down a chain of the binary's functions name what is
        // only passed on, often a register a callee doesn't read.)
        s.param_names =
            passes::param_names(&f, &|c, k| ctx.callee_proto(c)?.params.get(k)?.name.clone());
    }
    // Types callers pass it: kept where its own code says less.
    if let Some(seeds) = seeds
        && f.proto.is_none()
    {
        for (k, t) in s.param_types.iter_mut().enumerate() {
            if let Some(Some(p)) = seeds.get(k)
                && t.as_ref().is_none_or(|t| less_specific(t, p))
            {
                *t = Some(p.clone());
            }
        }
    }
    // Parameters used only as floating-point values (32-bit x86 passes
    // floats on the stack): `float`, `double`.
    if f.proto.is_none() {
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none()
                && let Some(w) = passes::param_float_width(&f, i)
            {
                *t = Some(proto::base_type(
                    if w == 4 { "float" } else { "double" },
                    ctx.ptr,
                ));
            }
        }
    }
    // ... or passed only for another function's `float` (change 492).
    if f.proto.is_none() && !crate::switches::on("KIRE_FLOAT_PARAM_PASSED_OFF") {
        let is4 = |c: &ir::Callee, k: usize| match c {
            // (What the analysis has for the callee: `callee`, not the
            // context's summaries, which it hasn't been given yet.)
            ir::Callee::Addr(t) if *t != start && callee(*t).is_some_and(|q| q.args == 0 && q.floats4.contains(&(k as u8))) => {
                true
            }
            // (A library function's, by its prototype: `return floorf(x);`,
            // a jump. Change 1008.)
            c => {
                !crate::switches::on("KIRE_FLOAT_PARAM_LIBRARY_OFF")
                    && ctx
                        .callee_proto(c)
                        .is_some_and(|p| p.params.get(k).is_some_and(|x| x.ty.is_float() && x.ty.size == 4))
            }
        };
        let (_, float_regs) = arg_reg_lists(f.conv);
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none() && passes::param_passed_as_float4(&f, i, &is4) {
                *t = Some(proto::base_type("float", ctx.ptr));
                // (And its callers pass it so.)
                if let Some((ir::Loc::Reg(r), _)) = f.params.get(i)
                    && let Some(k) = float_regs.iter().position(|x| x == r)
                    && !s.floats4.contains(&(k as u8))
                {
                    s.floats4.push(k as u8);
                    s.floats4.sort_unstable();
                }
            }
        }
    }
    // Integer parameters used only as 32 bits (or passed for another
    // function's `int`): `int32_t`, which callers' parameters passed for
    // them take in turn.
    if f.proto.is_none() && !crate::switches::on("KIRE_PARAM_INT_OFF") {
        let width = |c: &ir::Callee, k: usize| match c {
            ir::Callee::Addr(t) if *t == start => None,
            c => int_param_width(ctx, c, k, callee),
        };
        for (i, t) in s.param_types.iter_mut().enumerate() {
            if t.is_none()
                && let Some(w) = passes::param_narrow_width(&f, i, &width)
            {
                *t = Some(proto::base_type(&format!("int{}_t", w as u32 * 8), ctx.ptr));
            }
        }
    }
    // Parameters passed for a `printf` format's conversions: `%s` a
    // string, `%d` an `int`.
    if f.proto.is_none() {
        for (i, t) in format_param_types(&f, ctx, callee) {
            if let Some(slot) = s.param_types.get_mut(i)
                && slot.is_none()
                && f.params[i].1 == f.full
            {
                *slot = Some(t);
            }
        }
    }
    // A C++ function's parameters as its mangled name declares them
    // (`FormMain::GeneraKey(std::string)`): over what the code's use
    // suggests (a `std::string`'s copy-on-write header read at -12 looked
    // like a virtual base's offset, so a class with virtual bases).
    if f.proto.is_none() && !crate::switches::on("KIRE_SIGNATURE_TYPES_OFF") {
        let mangled = ctx.mangled.get_or_init(|| mangled_names(obj));
        if let Some(sym) = mangled.by_addr.get(&start) {
            let returns_first = passes::returned_params(&f).contains(&0);
            for (k, t) in signature_types(ctx, start, sym, &f, mangled, returns_first) {
                if s.param_types.len() <= k {
                    s.param_types.resize(k + 1, None);
                }
                s.param_types[k] = Some(t);
            }
        }
    }
    s.ret_type = passes::infer_ret_type(&f, &s.param_types);
    // (A `float` in the vector register's low 4 bytes, every return giving
    // the bits of a 4-byte float there: `movss xmm0, [rsp+0x40]` or a
    // `float` parameter as it came, MSVC tinyxml2's
    // `XMLElement::FloatAttribute(name, defaultValue)`, which had been a
    // `double`. Change 816, `KIRE_FLOAT_RESULT_LOW_OFF`.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && !crate::switches::on("KIRE_FLOAT_RESULT_LOW_OFF")
        && matches!(f.conv, Conv::Win64 | Conv::SysV)
        && matches!(f.returns, Some((ir::Loc::Reg(r), 8)) if Some(r) == f.ret_regs.1)
    {
        let mut any = false;
        let mut all = true;
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let ir::StmtKind::Return(Some(e)) = &st.kind {
                any = true;
                let low = match e {
                    ir::Expr::Bits(x, 8, true) => match &**x {
                        ir::Expr::Load(_, 4, true) => true,
                        // (A 4-byte parameter that came in a vector register.)
                        ir::Expr::Param(k, 4) => matches!(f.params.get(*k as usize),
                            Some((ir::Loc::Reg(r), 4)) if simplify::is_vec(*r)),
                        _ => false,
                    },
                    _ => false,
                };
                all &= low;
            }
        }
        if any && all {
            s.ret_type = Some(proto::base_type("float", ctx.ptr));
        }
    }
    // (A `float` in the vector register: change 491.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && matches!(f.returns, Some((ir::Loc::Reg(r), 4))
            if Some(r) == f.ret_regs.1
                || (f.conv == Conv::O32 && f.ret_regs.1.map(|x| x + 32) == Some(r))
                || (passes::arm_singles(f.conv) && r == arm32::S0))
    {
        s.ret_type = Some(proto::base_type("float", ctx.ptr));
    }
    // (AArch64: all 16 bytes of q0, a `long double`: callers' `__m128`.
    // Change 625, `KIRE_FLOAT16_RESULT_OFF`.)
    if s.ret_type.is_none()
        && f.proto.is_none()
        && f.conv == Conv::Aapcs64
        && f.returns == Some((ir::Loc::Reg(arm64::V0), 16))
        && !crate::switches::on("KIRE_FLOAT16_RESULT_OFF")
        && (!matches!(ctx.platform, consts::Platform::Windows | consts::Platform::MacOs)
            || crate::switches::on("KIRE_FLOAT16_EVERYWHERE"))
    {
        s.ret_type = Some(proto::CType {
            text: "__m128".into(),
            size: 16,
            kind: proto::TKind::Float,
            pointee: None,
        });
    }
    // (Or a `long double` known to be one, and those passed: change 1108.)
    if f.proto.is_none() && f.conv == Conv::Aapcs64 {
        if s.ret_type.is_none() && f.returns == Some((ir::Loc::Reg(arm64::V0), simplify::X87_W)) {
            s.ret_type = Some(proto::long_double());
        }
        for (t, (l, w)) in s.param_types.iter_mut().zip(&f.params) {
            if t.is_none() && *w == simplify::X87_W && matches!(l, ir::Loc::Reg(_)) {
                *t = Some(proto::long_double());
            }
        }
    }
    if s.ret_type.is_none() && f.proto.is_none() {
        s.ret_type = own_pointer_result(&f, ctx, start, callee, &s.param_types);
    }
    s.alloc = allocates(ctx, &f, start, callee);
    if f.proto.is_none() {
        s.ret_bits = own_result_bits(&f, start, callee, &|c| ctx.via(c));
    }
    // What it passes functions of the binary: strings, and values of known
    // types (evidence of their parameters' types).
    if f.proto.is_none() && s.param_types.len() == f.params.len() {
        f.param_decls = s
            .param_types
            .iter()
            .enumerate()
            .map(|(i, t)| t.clone().map(|t| (format!("a{}", i + 1), t)))
            .collect();
    }
    let bits_ = bits;
    let conv_ = f.conv;
    let go_abi = ctx.go_abi;
    let reg_name = move |r: u8, w: u8| match conv_ {
        Conv::GoAmd64 if r == 14 => "g".to_string(),
        Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
        Conv::Aapcs32 => arm32::reg_name(r, w),
        Conv::O32 => mips::reg_name(r, w),
        Conv::RiscV32 | Conv::RiscV64 => riscv::reg_name(r, w),
        _ if arm => arm64::reg_name(r, w),
        _ => x86::reg_name(r, bits_, w),
    };
    split::shared_objects(&mut f, ctx);
    split::variables(&mut f);
    let ptrs = {
        let env = ctx.types.borrow().clone();
        let full = f.full as u64;
        let vtable = |a: u64| -> Option<(String, i64, u32)> {
            // One RTTI or debug information doesn't name (a C++ program
            // built without RTTI): a run of functions in read-only data
            // stored at the start of an object, a class of its own.
            let (class, o) = match env.vtables.get(&a) {
                Some(x) => x.clone(),
                None if ctx.cpp
                    && !(ctx.is_code)(a)
                    && (ctx.fixed)(a)
                    && (ctx.read)(a, full as usize)
                        .is_some_and(|b| (ctx.is_code)(read_ptr_endian(&b, full, ctx.is_big_endian()))) =>
                {
                    // (Its symbol names it, in a program built without
                    // RTTI: `_ZTVN7leveldb21InternalKeyComparatorE`, two
                    // pointers before. Change 1043, `KIRE_VTABLE_SYMBOL_OFF`.)
                    let named = (ctx.name_at)(a.wrapping_sub(2 * full))
                        .filter(|n| n.starts_with("_ZTV") && !crate::switches::on("KIRE_VTABLE_SYMBOL_OFF"))
                        .and_then(|n| class_of_symbol(&n))
                        .filter(|c| env.records.contains_key(c));
                    (named.unwrap_or_else(|| unnamed_class(a)), 0)
                }
                None => return None,
            };
            // Its slots: the functions it lists.
            let mut n = 0;
            while n < 1024 {
                if n > 0 && env.vtables.contains_key(&(a + n as u64 * full)) {
                    break;
                }
                let Some(b) = (ctx.read)(a + n as u64 * full, full as usize) else {
                    break;
                };
                if !(ctx.is_code)(read_ptr_endian(&b, full, ctx.is_big_endian())) {
                    break;
                }
                n += 1;
            }
            Some((class, o, n))
        };
        let is_new = |c: &ir::Callee| {
            let n = match c {
                ir::Callee::Named(n) => Some(n.clone()),
                ir::Callee::Addr(a) => (ctx.name_at)(*a),
                _ => None,
            };
            n.is_some_and(|n| is_operator_new(&n))
        };
        // A library function's prototype: called by name, or through a
        // pointer set once to one (curl's `Curl_cfree = free`).
        let lib_proto = |c: &ir::Callee| -> Option<proto::Proto> {
            match c {
                ir::Callee::Named(_) => ctx.callee_proto(c),
                ir::Callee::Ptr(_) => {
                    let t = ctx.via(c)?;
                    let n = (ctx.name_at)(t)?;
                    let n = n.strip_prefix("__imp_").unwrap_or(&n);
                    proto::library(n.split('@').next().unwrap_or(n), ctx.ptr)
                }
                ir::Callee::Addr(_) => None,
            }
        };
        structs::collect(
            &f,
            &structs::Known {
                is_code: &|a| (ctx.is_code)(a),
                is_const: &|a| (ctx.constant)(a, 1).is_some(),
                vtable: &vtable,
                is_new: &is_new,
                alloc_size: &|c, args| {
                    let konst = |e: Option<&ir::Expr>| match e? {
                        ir::Expr::Const(v, _) => Some(*v),
                        ir::Expr::Zext(x, ..) | ir::Expr::Sext(x, ..) => match **x {
                            ir::Expr::Const(v, _) => Some(v),
                            _ => None,
                        },
                        _ => None,
                    };
                    let (n, m) = alloc_args(ctx, callee, c)?;
                    let n = konst(args.get(n))?;
                    match m {
                        Some(m) => n.checked_mul(konst(args.get(m))?),
                        None => Some(n),
                    }
                },
                ptr_arg: &|c, k| match c {
                    // (A function of the binary's: what its own code says
                    // of the parameter, `free`d or read through.)
                    ir::Callee::Addr(_) => {
                        callee_type(c, k).is_some_and(|t| t.kind == proto::TKind::Pointer)
                    }
                    _ => lib_proto(c).is_some_and(|p| {
                        p.params
                            .get(k)
                            .is_some_and(|q| q.ty.kind == proto::TKind::Pointer)
                    }),
                },
                ptr_ret: &|c| lib_proto(c).is_some_and(|p| p.ret.kind == proto::TKind::Pointer),
                via: &|c| ctx.via(c).filter(|t| *t != start),
                arg_name: &|c, k| ctx.callee_proto(c)?.params.get(k)?.name.clone(),
                size: &|a| (ctx.data_size)(a).filter(|&s| s > 0),
                word: &|a| {
                    // (Writable data too, for the functions a table there
                    // holds as it was built: SQLite's `memdb_vfs`, whose
                    // other fields are set when it starts, so not read-only;
                    // its other words read as 0. Change 687,
                    // `KIRE_WRITABLE_TABLES_OFF`.)
                    let fixed = (ctx.fixed)(a);
                    if !fixed && crate::switches::on("KIRE_WRITABLE_TABLES_OFF") {
                        return None;
                    }
                    let b = (ctx.read)(a, full as usize)?;
                    let v = read_ptr_endian(&b, full, ctx.is_big_endian());
                    Some(if fixed || (ctx.is_code)(v) { v } else { 0 })
                },
            },
        )
    };
    user_vars_into(ctx, start, &mut f, &reg_name);
    recheck_float_slots(&mut f);
    let gotos = crate::hmap::HashSet::default();
    let printer = print::Printer::new(&f, ctx, &reg_name, &gotos);
    // What a call calls, by name (an import's, without `__imp_` or `@N`).
    let callee_name = |c: &ir::Callee| -> Option<String> {
        let n = match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(t) => (ctx.name_at)(*t),
            ir::Callee::Ptr(p) => match ctx.via(c) {
                Some(t) => (ctx.name_at)(t),
                None => match p {
                    ir::Expr::Load(a, _, false) => match **a {
                        ir::Expr::Global(g) | ir::Expr::Const(g, _) => (ctx.name_at)(g),
                        _ => None,
                    },
                    _ => None,
                },
            },
        }?;
        let n = n.strip_prefix("__imp_").unwrap_or(&n);
        let n = n.trim_start_matches('_');
        Some(n.split('@').next().unwrap_or(n).to_string())
    };
    let mut hints = Vec::new();
    // (What it calls what it passes: change 932.)
    let mut arg_names = Vec::new();
    let own_names = if crate::switches::on("KIRE_CALLER_NAMES_OFF") {
        None
    } else {
        Some(printer.param_names())
    };
    let ret_hints = result_hints(&f, ctx, &callee_type);
    let mut calls = calls;
    for b in &f.blocks {
        for st in &b.stmts {
            let mut sites: Vec<(ir::Callee, Vec<ir::Expr>)> = Vec::new();
            if let ir::StmtKind::Call { callee, args, .. } = &st.kind {
                sites.push((callee.clone(), args.clone()));
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let ir::Expr::Call(c, args) = x {
                        sites.push(((**c).clone(), args.clone()));
                    }
                });
            }
            for (c, args) in &sites {
                // A window procedure set by `SetWindowLong(Ptr)(hwnd,
                // GWL_WNDPROC, proc)` (subclassing: the value is a number
                // to the prototype): a callback of the window procedure's
                // type.
                if let Some(n) = callee_name(c)
                    && matches!(
                        n.as_str(),
                        "SetWindowLongA"
                            | "SetWindowLongW"
                            | "SetWindowLongPtrA"
                            | "SetWindowLongPtrW"
                    )
                    && let (Some(ir::Expr::Const(idx, _)), Some(v)) = (args.get(1), args.get(2))
                    && *idx as u32 as i32 == -4
                    && let Some(ty) = ctx
                        .named_proto("CallWindowProcA")
                        .and_then(|p| p.params.first().map(|x| x.ty.clone()))
                {
                    for g in code_addresses(ctx, v) {
                        hints.push((g, 2, ArgHint::Callback(ty.clone())));
                        calls.push(g);
                    }
                }
                for (k, a) in args.iter().enumerate() {
                    // A function of the binary passed as a callback: it
                    // gets the prototype the parameter's type says.
                    let gs = code_addresses(ctx, a);
                    if !gs.is_empty()
                        && let Some(ty) = callee_type(c, k).filter(|t| {
                            // (`()` says nothing of the parameters: the
                            // decompiler's own for one it calls through.)
                            t.text
                                .find("(*)(")
                                .is_some_and(|i| !t.text[i + 4..].trim_start().starts_with(')'))
                        })
                    {
                        for g in gs {
                            hints.push((g, k, ArgHint::Callback(ty.clone())));
                            calls.push(g);
                        }
                        continue;
                    }
                    // A call to a function of the binary, or through a table
                    // of them (each may be the one called).
                    let targets = match c {
                        ir::Callee::Addr(t) => vec![*t],
                        ir::Callee::Ptr(p) => code_addresses(ctx, p),
                        _ => Vec::new(),
                    };
                    if targets.is_empty() {
                        continue;
                    }
                    if let Some(h) = arg_hint(ctx, &printer, a) {
                        for t in &targets {
                            hints.push((*t, k, h.clone()));
                        }
                    }
                    if let Some(own) = &own_names
                        && k < 256
                        && let Some(n) = arg_name(&printer, own, a)
                    {
                        for t in &targets {
                            arg_names.push((*t, k as u8, n.clone()));
                        }
                    }
                }
            }
        }
    }
    // (What it gives no name kept only beside a name it gives the same
    // argument at another call: see `analysis::caller_names`. In a fixed
    // order, each once.)
    {
        let named: HashSet<(u64, u8)> = arg_names
            .iter()
            .filter(|x| !matches!(x.2, analysis::ArgName::Other))
            .map(|x| (x.0, x.1))
            .collect();
        arg_names.retain(|x| !matches!(x.2, analysis::ArgName::Other) || named.contains(&(x.0, x.1)));
        let key = |n: &analysis::ArgName| match n {
            analysis::ArgName::Name(s) => (0u8, s.clone()),
            analysis::ArgName::Param(i) => (1, i.to_string()),
            analysis::ArgName::Other => (2, String::new()),
        };
        arg_names.sort_by_key(|x| (x.0, x.1, key(&x.2)));
        arg_names.dedup();
    }
    // A function of the binary stored where a function pointer of a
    // known type goes (`wc.lpfnWndProc = wnd_proc` before
    // `RegisterClassExW(&wc)`): a callback of that type too.
    for b in &f.blocks {
        for st in &b.stmts {
            let ir::StmtKind::Store(a, v, w) = &st.kind else {
                continue;
            };
            let gs = code_addresses(ctx, v);
            if gs.is_empty() {
                continue;
            }
            let path = match a {
                ir::Expr::StackAddr(o) => typing::stack_access(&printer, *o, *w, false),
                a => typing::access(&printer, a, *w, false),
            };
            let Some(ty) = path.map(|p| p.ty).filter(|t| {
                t.text
                    .find("(*)(")
                    .is_some_and(|i| !t.text[i + 4..].trim_start().starts_with(')'))
            }) else {
                continue;
            };
            for g in gs {
                hints.push((g, 0, ArgHint::Callback(ty.clone())));
                calls.push(g);
            }
        }
    }
    // A parameter stored where a function pointer of a known type goes
    // (MSACCESS's RegisterWindowClass: its edx stored in
    // `wc.lpfnWndProc` before `RegisterClassExA(&wc)`): the parameter has
    // that type, so a function its callers pass there is a callback of it.
    if f.proto.is_none() && !crate::switches::on("KIRE_FIELD_PARAM_TYPES_OFF") {
        for b in &f.blocks {
            for st in &b.stmts {
                let ir::StmtKind::Store(ir::Expr::StackAddr(o), ir::Expr::Param(i, pw), w) =
                    &st.kind
                else {
                    continue;
                };
                if *pw != f.full || *w != f.full {
                    continue;
                }
                let Some(ty) = typing::stack_access(&printer, *o, *w, false)
                    .map(|p| p.ty)
                    .filter(|t| {
                        t.text
                            .find("(*)(")
                            .is_some_and(|k| !t.text[k + 4..].trim_start().starts_with(')'))
                    })
                else {
                    continue;
                };
                let i = *i as usize;
                if s.param_types.len() <= i {
                    s.param_types.resize(i + 1, None);
                }
                if s.param_types[i]
                    .as_ref()
                    .is_none_or(|t| t.kind != proto::TKind::Pointer || t.text.ends_with("void*"))
                {
                    s.param_types[i] = Some(ty);
                }
            }
        }
    }
    // Functions called through a table of them.
    for b in &f.blocks {
        for st in &b.stmts {
            if let ir::StmtKind::Call {
                callee: ir::Callee::Ptr(p),
                ..
            } = &st.kind
            {
                calls.extend(code_addresses(ctx, p));
            }
        }
    }
    calls.sort_unstable();
    calls.dedup();
    let globals = struct_globals(ctx, &f);
    // The register positions its callers' votes added (`voted`), untyped,
    // before the types of its stack parameters, which come after all its
    // registers: as a decompiled function takes them (otherwise those
    // types fall one place short and all are dropped: clang OpenSSL's
    // `CRYPTO_cfb128_8_encrypt` with r9 added, all `int64_t`). Change 767.
    let regs_own = f.params.iter().take_while(|(l, _)| matches!(l, ir::Loc::Reg(_))).count();
    if s.param_types.len() > regs_own {
        let mut v = voted.clone();
        v.sort_unstable();
        for k in v {
            let k = k as usize;
            if k >= regs_own && k <= s.param_types.len() {
                s.param_types.insert(k, None);
            }
        }
    }
    Some(SumOut {
        s,
        uses,
        hints,
        ret_hints,
        calls,
        ptrs,
        pairs,
        needs,
        slots,
        globals,
        sets,
        sets_more,
        sets_fresh,
        arg_names,
        ext_pairs,
        open,
        open_call,
    })
}

/// Globals passed by address to a library function whose prototype
/// takes a pointer to a struct there (`stat64(name, &fileMetaInfo)`): the
/// global is one (`struct stat`), as a parameter passed there would be.
pub(super) fn struct_globals(ctx: &Ctx, f: &passes::Func) -> Vec<(u64, String)> {
    if crate::switches::on("KIRE_GLOBAL_TYPES_OFF") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let ir::StmtKind::Call { callee, args, .. } = &st.kind else {
            continue;
        };
        // (A library function's, through its PLT stub or import slot: the
        // program's own functions take what their code says.)
        let Some(p) = ctx.callee_proto(callee) else {
            continue;
        };
        if p.source != "library" {
            continue;
        }
        for (k, a) in args.iter().enumerate() {
            let ir::Expr::Global(g) = a else { continue };
            let Some(t) = p.params.get(k).map(|q| &q.ty) else {
                continue;
            };
            if t.kind != proto::TKind::Pointer || (ctx.is_code)(*g) {
                continue;
            }
            let Some(pointee) = t.pointee.as_deref() else {
                continue;
            };
            let text = pointee.text.trim_start_matches("const ").to_string();
            if pointee.kind == proto::TKind::Aggregate
                && ctx.types.borrow().record_of(pointee).is_some()
                && !out.contains(&(*g, text.clone()))
            {
                out.push((*g, text));
            }
        }
    }
    out
}

/// Where a function returns its value, and its width, by its prototype.
pub(super) fn gives_by_proto(obj: &Obj, ctx: &Ctx, c: &ir::Callee) -> Option<(ir::Loc, u8)> {
    // (What gives back its first argument, `memcpy(d, s, n)`'s `d`: a
    // function that ends copying isn't taken to return the copy; tinyxml2's
    // `StrPair::SetStr`, stripped, was.)
    let name = match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(ir::Expr::Load(a, ..)) => match **a {
            ir::Expr::Global(g) | ir::Expr::Const(g, _) => (ctx.slot_name)(g),
            _ => None,
        },
        _ => None,
    };
    if let Some(n) = name {
        let n = n.split('@').next().unwrap_or(&n);
        let n = n.strip_prefix("__imp_").unwrap_or(n);
        if matches!(
            n,
            "memcpy"
                | "memmove"
                | "memset"
                | "strcpy"
                | "strcat"
                | "strncpy"
                | "strncat"
                | "__memcpy_chk"
                | "__memmove_chk"
                | "__memset_chk"
                | "__strcpy_chk"
                | "__strcat_chk"
                | "wmemcpy"
                | "wmemset"
                | "wcscpy"
        ) {
            return None;
        }
    }
    let p = ctx.callee_proto(c)?;
    Some((proto_ret(obj, &p)?, p.ret.size.clamp(1, 8) as u8))
}

/// A callee its prototype says returns nothing and that returns (not
/// `exit` or `abort`): a jump to it ends a function that returns nothing
/// (change 705, `KIRE_TAIL_VOID_OFF`).
pub(super) fn void_by_proto(ctx: &Ctx, c: &ir::Callee) -> bool {
    if crate::switches::on("KIRE_TAIL_VOID_OFF") || matches!(c, ir::Callee::Ptr(_)) {
        return false;
    }
    let name = match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => None,
    };
    if name.as_deref().is_some_and(is_noreturn) {
        return false;
    }
    ctx.callee_proto(c).is_some_and(|p| p.ret.is_void() && !p.variadic)
}

/// Where a function with this prototype returns its value.
pub(crate) fn proto_ret(obj: &Obj, p: &proto::Proto) -> Option<ir::Loc> {
    if p.ret.is_void() {
        return None;
    }
    let pe = obj
        .file
        .as_ref()
        .is_some_and(|f| {
            matches!(f.format(), object::BinaryFormat::Pe | object::BinaryFormat::Coff)
        });
    match (obj.arch, p.ret.is_float()) {
        // 32-bit x86: on the x87 stack.
        (Arch::X86, true) => Some(ir::Loc::Reg(x86::FPU0)),
        (Arch::Aarch64, true) => Some(ir::Loc::Reg(arm64::V0)),
        (Arch::Aarch64, false) => Some(ir::Loc::Reg(0)),
        // (Hard float: a double in d0, a float in s0.)
        (Arch::Arm, true) if p.ret.size == 4 => Some(ir::Loc::Reg(arm32::S0)),
        (Arch::Arm, true) => Some(ir::Loc::Reg(arm32::D0)),
        (Arch::Arm, false) => Some(ir::Loc::Reg(0)),
        (Arch::Mips, true) if p.ret.size == 4 => Some(ir::Loc::Reg(mips::F0)),
        (Arch::Mips, true) => Some(ir::Loc::Reg(mips::D0)),
        (Arch::Mips, false) => Some(ir::Loc::Reg(2)),
        (Arch::RiscV32 | Arch::RiscV64, true) => Some(ir::Loc::Reg(riscv::FA0)),
        (Arch::RiscV32 | Arch::RiscV64, false) => Some(ir::Loc::Reg(riscv::A0)),
        // (`long double`, on the x87 stack; Windows has it as a `double`.)
        (_, true) if p.ret.is_x87(Conv::SysV) && !pe => Some(ir::Loc::Reg(x86::FPU0)),
        (_, true) => Some(ir::Loc::Reg(x86::XMM0)),
        (_, false) => Some(ir::Loc::Reg(x86::RAX)),
    }
}

/// `analyze` over the functions the function finder found.
pub fn analyze_found(
    obj: &Obj,
    ctx: &Ctx,
    found: &crate::functions::Functions,
) -> analysis::Analysis {
    use crate::functions::{FROM_ENTRY, FROM_EXPORT, FROM_VTABLE};
    let funcs: Vec<(u64, u64)> = found
        .list
        .iter()
        .filter(|f| f.import.is_none())
        .map(|f| (f.address, f.size))
        .collect();
    let keep = found
        .list
        .iter()
        .filter(|f| f.exported || f.sources & (FROM_EXPORT | FROM_ENTRY | FROM_VTABLE) != 0)
        .map(|f| f.address)
        .collect();
    analysis::analyze(obj, ctx, &funcs, &keep)
}

/// `analyze_found` with a context of its own (names from the symbols and
/// the function finder), for storing the results.
/// `types`: what debug information describes; `declarations`: the
/// project's (whose prototypes of the binary's functions, by name, are
/// added to `protos`).
pub fn analyze_binary(
    obj: &Obj,
    found: &crate::functions::Functions,
    protos: &mut HashMap<u64, proto::Proto>,
    types: Option<&crate::types::Types>,
    declarations: &str,
) -> analysis::Analysis {
    let arm_mips = matches!(obj.arch, Arch::Arm | Arch::Mips);
    if !matches!(
        obj.arch,
        Arch::X86 | Arch::X86_64 | Arch::Aarch64 | Arch::Arm | Arch::Mips | Arch::RiscV32 | Arch::RiscV64
    )
        || (arm_mips && crate::switches::on("KIRE_ANALYSIS_ARM32_MIPS_OFF"))
        || obj.file.is_none()
    {
        return Default::default();
    }
    // (Qualified, as the project names them when the analysis runs again
    // after a change: the same structs' names then, and so the same
    // results.)
    let mut names = names_of(obj, found, !crate::switches::on("KIRE_RAW_NAMES_AT_ADD"));
    // (An import the library table knows, by its symbol: as the project
    // names it, and what the table is looked up by. As `operator new` it
    // had no prototype, and a function that only passes on what it
    // allocates returned nothing. Change 1095,
    // `KIRE_IMPORTS_QUALIFIED_AT_ADD`.)
    if !crate::switches::on("KIRE_IMPORTS_QUALIFIED_AT_ADD") {
        for f in &found.list {
            if let Some(i) = &f.import
                && i.name.starts_with("_Z")
                && proto::library(&i.name, 8).is_some()
            {
                names.insert(f.address, i.name.clone());
            }
        }
    }
    let mut sized = sized_symbols(obj);
    sized.extend(found.data.iter().filter(|d| d.1 > 0).cloned());
    sized.extend(found.list.iter().filter(|f| f.size > 0).map(|f| {
        (
            f.address,
            f.size,
            names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
        )
    }));
    let names2 = names.clone();
    let mut ctx = context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized);
    // Direct `call` targets, so basic-block-reordered chunks (jumped to,
    // never called) can be told from the functions a function tail-calls.
    let called: crate::hmap::HashSet<u64> = found
        .calls
        .iter()
        .filter(|c| !c.tail)
        .filter_map(|c| c.target)
        .chain(found.list.iter().filter(|f| f.exported).map(|f| f.address))
        .collect();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = found.list.iter().map(|f| f.address).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    ctx.bbt_falls = false;
    let mut env = match types {
        Some(t) => debug_env_of(t, ctx.abi),
        None => ctypes::TypeEnv::default(),
    };
    if !declarations.trim().is_empty() {
        let (mine, _) = ctypes::parse_header(declarations, ctx.abi, &env);
        env.extend(&mine);
        for f in &found.list {
            let n = names2.get(&f.address).cloned().unwrap_or_else(|| f.label());
            if let Some(p) = mine
                .funcs
                .get(&n)
                .or_else(|| mine.funcs.get(qualified_name(&n)))
            {
                protos.insert(f.address, p.clone());
            }
        }
    }
    ctx.set_types(std::sync::Arc::new(env));
    ctx.set_protos(protos.clone());
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        analyze_found(obj, &ctx, found)
    }));
    r.unwrap_or_default()
}

/// What a project stores about a function: its summary, prototype, and
/// what its code says about the functions it calls (for running the
/// analysis again after a change).
pub fn analysis_json(
    s: Option<&passes::Summary>,
    p: Option<&proto::Proto>,
    f: Option<&analysis::Facts>,
) -> Option<String> {
    if s.is_none() && p.is_none() {
        return None;
    }
    let mut v = s.map(summary_json).unwrap_or_else(|| serde_json::json!({}));
    if let Some(p) = p {
        v["proto"] = p.to_json();
    }
    if let Some(f) = f {
        v["facts"] = f.to_json();
    }
    Some(v.to_string())
}

/// The facts `analysis_json` stored.
pub fn facts_from_json(text: &str) -> Option<analysis::Facts> {
    let v = serde_json::from_str::<serde_json::Value>(text).ok()?;
    analysis::Facts::from_json(v.get("facts")?)
}

/// What `analysis_json` stored.
pub fn analysis_from_json(text: &str) -> (Option<passes::Summary>, Option<proto::Proto>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return (None, None);
    };
    (
        summary_from_json(&v),
        v.get("proto").and_then(proto::Proto::from_json),
    )
}

/// A summary as JSON, to store it in a project.
pub fn summary_json(s: &passes::Summary) -> serde_json::Value {
    let loc = |l: &ir::Loc| match l {
        ir::Loc::Reg(r) => Some(format!("r{r}")),
        ir::Loc::Flags => Some("flags".to_string()),
        _ => None,
    };
    let mut v = serde_json::json!({
        "args": s.args,
        "ret": s.ret.as_ref().and_then(loc),
        "ret2": s.ret2.as_ref().and_then(loc),
        "clobbers": s.clobbers.iter().filter_map(loc).collect::<Vec<_>>(),
        "noreturn": s.noreturn,
    });
    if let Some(t) = &s.ret_type {
        v["ret_type"] = t.to_json();
    }
    if let Some(t) = &s.callback {
        v["callback"] = t.to_json();
    }
    if s.variadic {
        v["variadic"] = serde_json::json!(true);
    }
    if let Some(n) = s.stack_args {
        v["stack_args"] = serde_json::json!(n);
    }
    if !s.regs.is_empty() {
        v["regs"] = serde_json::json!(s.regs);
    }
    if s.fargs > 0 {
        v["fargs"] = serde_json::json!(s.fargs);
    }
    if let Some((n, m)) = s.alloc {
        v["alloc"] = serde_json::json!([n, m]);
    }
    if let Some(b) = s.ret_bits {
        v["ret_bits"] = serde_json::json!(b);
    }
    if !s.returned.is_empty() {
        v["returned"] = serde_json::json!(s.returned);
    }
    if !s.param_names.is_empty() {
        v["pnames"] = serde_json::json!(s.param_names);
    }
    if let Some(g) = s.this_global {
        v["gthis"] = serde_json::json!(g);
    }
    if !s.names_down.is_empty() {
        v["pdown"] = serde_json::json!(s.names_down);
    }
    if let Some(n) = s.ret_mem {
        v["retmem"] = serde_json::json!(n);
    }
    if !s.unread.is_empty() {
        v["unread"] = serde_json::json!(s.unread);
    }
    if !s.floats4.is_empty() {
        v["floats4"] = serde_json::json!(s.floats4);
    }
    if !s.wfloats.is_empty() {
        v["wfloats"] = serde_json::json!(s.wfloats);
    }
    if !s.floats16.is_empty() {
        v["floats16"] = serde_json::json!(s.floats16);
    }
    if !s.stack_whole.is_empty() {
        v["stack_whole"] = serde_json::json!(s.stack_whole);
    }
    if !s.pairs64.is_empty() {
        v["pairs64"] = serde_json::json!(s.pairs64);
        if s.pad {
            v["pad"] = serde_json::json!(true);
        }
    }
    if s.param_types.iter().any(Option::is_some) {
        v["types"] = s
            .param_types
            .iter()
            .map(|t| {
                t.as_ref()
                    .map(|t| t.to_json())
                    .unwrap_or(serde_json::Value::Null)
            })
            .collect();
    }
    v
}

/// A summary stored by `summary_json`.
pub fn summary_from_json(v: &serde_json::Value) -> Option<passes::Summary> {
    let loc = |s: &str| -> Option<ir::Loc> {
        if s == "flags" {
            return Some(ir::Loc::Flags);
        }
        Some(ir::Loc::Reg(s.strip_prefix('r')?.parse().ok()?))
    };
    Some(passes::Summary {
        args: v.get("args")?.as_u64()? as usize,
        ret: v.get("ret").and_then(|r| r.as_str()).and_then(loc),
        ret2: v.get("ret2").and_then(|r| r.as_str()).and_then(loc),
        clobbers: v
            .get("clobbers")?
            .as_array()?
            .iter()
            .filter_map(|c| loc(c.as_str()?))
            .collect(),
        noreturn: v.get("noreturn").and_then(|n| n.as_bool()).unwrap_or(false),
        param_types: v
            .get("types")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().map(proto::CType::from_json).collect())
            .unwrap_or_default(),
        ret_type: v.get("ret_type").and_then(proto::CType::from_json),
        callback: v.get("callback").and_then(proto::CType::from_json),
        variadic: v
            .get("variadic")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        stack_args: v
            .get("stack_args")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as usize),
        regs: v
            .get("regs")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        fargs: v
            .get("fargs")
            .and_then(serde_json::Value::as_u64)
            .map_or(0, |n| n as usize),
        ret_bits: v
            .get("ret_bits")
            .and_then(serde_json::Value::as_u64)
            .map(|n| n as u8),
        alloc: v.get("alloc").and_then(|a| {
            let a = a.as_array()?;
            Some((
                a.first()?.as_u64()? as u8,
                a.get(1)
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as u8),
            ))
        }),
        returned: v
            .get("returned")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        param_names: v
            .get("pnames")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().map(|n| n.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        this_global: v.get("gthis").and_then(serde_json::Value::as_u64),
        names_down: v
            .get("pdown")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().map(|n| n.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        pairs64: v
            .get("pairs64")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|r| Some(r.as_u64()? as u8)).collect())
            .unwrap_or_default(),
        pad: v.get("pad").and_then(serde_json::Value::as_bool).unwrap_or(false),
        ret_mem: v.get("retmem").and_then(serde_json::Value::as_u64).map(|n| n as u32),
        unread: v
            .get("unread")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        wfloats: v
            .get("wfloats")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        floats4: v
            .get("floats4")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        floats16: v
            .get("floats16")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
        stack_whole: v
            .get("stack_whole")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect())
            .unwrap_or_default(),
    })
}

/// The prototype a function passed as a callback of type `cb` has
/// (`int (*)(const void*, const void*)`), down to the `used` parameters its
/// code reads (`main` without `envp`) when that is known.
pub(crate) fn callback_proto(
    ctx: &Ctx,
    cb: &proto::CType,
    used: Option<usize>,
) -> Option<proto::Proto> {
    let env = ctx.types.borrow().clone();
    let parse = |d: &str| ctypes::parse_prototype(d, ctx.abi, &env).ok().map(|x| x.1);
    let mut p = proto::pointed_proto(cb, ctx.ptr, &parse)?;
    p.source = "callback";
    // (A type's text keeps no parameter names: Windows' callbacks by their
    // shape, as the SDK names them: a window procedure's `msg`.)
    if p.params.iter().all(|x| x.name.is_none()) {
        let types: Vec<&str> = p.params.iter().map(|x| x.ty.text.as_str()).collect();
        let names: &[&str] = match types.as_slice() {
            ["HWND", "UINT", "WPARAM", "LPARAM"] => &["hwnd", "msg", "wparam", "lparam"],
            ["HWND", "UINT", "UINT_PTR", "DWORD"] => &["hwnd", "msg", "id", "time"],
            ["int", "WPARAM", "LPARAM"] => &["code", "wparam", "lparam"],
            ["HWND", "LPARAM"] => &["hwnd", "param"],
            // (`__libc_start_main`'s `main`.)
            ["int", "char**", "char**"] | ["int", "char**"]
                if !crate::switches::on("KIRE_MAIN_PROTO_OFF") =>
            {
                &["argc", "argv", "envp"]
            }
            _ => &[],
        };
        for (x, n) in p.params.iter_mut().zip(names) {
            x.name = Some(n.to_string());
        }
    }
    if let Some(n) = used
        && !p.variadic
        && p.params.iter().all(|x| !x.ty.is_float())
    {
        p.params.truncate(n);
    }
    Some(p)
}

/// The width of what a callee returns, as its prototype says (an `int`:
/// 4), else the register's.
pub(super) fn ret_width(ctx: &Ctx, c: &ir::Callee, k: &passes::Summary) -> u8 {
    match ctx.callee_proto(c) {
        Some(p)
            if matches!(p.ret.kind, proto::TKind::Int | proto::TKind::Uint)
                && matches!(p.ret.size, 1..=4) =>
        {
            4
        }
        // (A `float` in a vector register: change 492; not x87's.)
        Some(p)
            if p.ret.kind == proto::TKind::Float
                && p.ret.size == 4
                && !(ctx.x86 && ctx.ptr == 4)
                && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF") =>
        {
            4
        }
        Some(p) if p.ret.is_quad(ctx.conv.unwrap_or(Conv::SysV)) => simplify::X87_W,
        Some(_) => 8,
        // (A `float` its own code gives: change 492.)
        None if k.ret_type.as_ref().is_some_and(|t| t.kind == proto::TKind::Float && t.size == 4)
            && !(ctx.x86 && ctx.ptr == 4)
            && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF") =>
        {
            4
        }
        // (A `long double` in v0: change 1108.)
        None if k.ret == Some(ir::Loc::Reg(arm64::V0))
            && k.ret_type.as_ref().is_some_and(|t| t.text == "long double" && t.is_quad(ctx.conv.unwrap_or(Conv::SysV))) =>
        {
            simplify::X87_W
        }
        // (A 16-byte result in v0, AArch64's `long double` by its own
        // code: change 626, `KIRE_FLOAT16_TAIL_OFF`.)
        None if k.ret == Some(ir::Loc::Reg(arm64::V0))
            && ctx.conv == Some(Conv::Aapcs64)
            && k.ret_type.as_ref().is_some_and(|t| t.size == 16)
            && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") =>
        {
            16
        }
        // (Without one: an `int` by its own code or its callers' reads.)
        None if matches!(k.ret_bits, Some(32) | Some(7))
            && !crate::switches::on("KIRE_RET_INT_OFF") =>
        {
            4
        }
        None => 8,
    }
}

/// Functions that never return: code after a call to one is not part of
/// the function.
pub fn is_noreturn(name: &str) -> bool {
    let n = name.trim_start_matches('_').trim_end_matches("@plt");
    let n = n.split('@').next().unwrap_or(n);
    matches!(
        n,
        "stack_chk_fail"
            | "stack_chk_fail_local"
            | "abort"
            | "exit"
            | "Exit"
            | "_exit"
            | "assert_fail"
            | "assert_rtn"
            | "panic"
            | "fortify_panic"
            | "cxa_throw"
            | "cxa_rethrow"
            | "cxa_bad_cast"
            | "cxa_bad_typeid"
            | "cxa_pure_virtual"
            | "cxa_throw_bad_array_new_length"
            | "longjmp"
            | "siglongjmp"
            | "longjmp_chk"
            | "fortify_fail"
            | "chk_fail"
            | "libc_fatal"
            | "err"
            | "errx"
            | "verr"
            | "verrx"
            | "libc_start1"
            | "ExitProcess"
            | "ExitThread"
            | "FatalExit"
            | "RaiseFailFastException"
            | "report_gsfailure"
            | "report_rangecheckfailure"
            | "invalid_parameter_noinfo_noreturn"
            | "invoke_watson"
            | "CxxThrowException"
            | "std_terminate"
            | "terminate"
            | "pthread_exit"
            | "Unwind_Resume"
    ) || n
        // (libstdc++'s, all of them: by their names' lengths, 28's
        // `std::__throw_bad_array_new_length` wasn't one. Change 1016.)
        .strip_prefix("ZSt")
        .is_some_and(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with("__throw_"))
        || n.starts_with("ZSt9terminate")
        // (Or demangled, as `-C` has them: what came after such a call, the
        // clean-up of an exception, read as the function's own code. Change
        // 1105, `KIRE_DEMANGLED_THROWS_RETURN`.)
        || (n.starts_with("std::__throw_") || n == "std::terminate" || n.starts_with("std::terminate("))
            && !crate::switches::on("KIRE_DEMANGLED_THROWS_RETURN")
        || go_noreturn(name)
        || rust_noreturn(name)
}

/// Rust panic / unwind / bounds-check functions that never return.
pub(super) fn rust_noreturn(name: &str) -> bool {
    let d = crate::symbols::demangle(name);
    let check = |s: &str| {
        s.contains("core::panicking::panic")
            || s.contains("std::panicking::begin_panic")
            || s.contains("std::rt::begin_panic")
            || s.contains("rust_begin_unwind")
            || s.contains("core::result::unwrap_failed")
            || s.contains("core::option::expect_failed")
            || s.contains("core::option::unwrap_failed")
            || s.contains("slice_end_index_len_fail")
            || s.contains("slice_start_index_len_fail")
            || s.contains("slice_index_order_fail")
            || s.contains("slice_error_fail")
            || s.contains("handle_alloc_error")
            || s.contains("__rust_alloc_error_handler")
            || s.contains("alloc::raw_vec::handle_error")
            || s.contains("capacity_overflow")
            || s.contains("panicking5panic")
    };
    check(name) || check(&d)
}
