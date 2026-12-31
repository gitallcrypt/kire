//! The passes that turn lifted statements into something readable.

use crate::hmap::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

use super::Conv;
use super::ir::*;
use super::simplify::simplify;

/// 32-bit x86 on Windows: the calls through a slot of the vtable of the
/// object passed first, by (the slot's byte offset, the number of
/// arguments): each one's address and the bytes its callee takes off, when
/// known, and whether its object is in ecx (`Func::vcall_pops`, change
/// 848; 852).
pub type VcallPops = std::collections::BTreeMap<(i64, usize), Vec<(Option<(u64, u32)>, bool)>>;

/// The function being decompiled.
#[derive(Clone)]
pub struct Func {
    pub blocks: Vec<Block>,
    pub conv: Conv,
    /// Register numbers of the stack and frame pointers.
    pub sp: u8,
    pub fp: Option<u8>,
    /// Width of a general register.
    pub full: u8,
    /// Registers a function must preserve (callee-saved).
    pub preserved: Vec<u8>,
    /// Registers that may hold arguments, in order.
    pub arg_regs: Vec<u8>,
    /// Registers a value is returned in (integer, float).
    pub ret_regs: (u8, Option<u8>),
    /// Found by the passes: the parameters (location, width), what is
    /// returned, saved registers and the frame size.
    pub params: Vec<(Loc, u8)>,
    pub returns: Option<(Loc, u8)>,
    /// A second result (Rust's pairs, a 16-byte struct: rax:rdx).
    pub returns2: Option<(Loc, u8)>,
    pub saved: Vec<u8>,
    pub frame: i64,
    /// Stack slots whose address is taken (kept in memory).
    pub escaped: BTreeSet<i64>,
    /// What debug information calls registers' values (`Loc::Reg` 0, or
    /// the web's number), most fitting first (`register_vars_into`).
    pub debug_names: std::collections::BTreeMap<(u8, u16), String>,
    /// The values a stack slot holds in turn, as variables of their own
    /// (`split::variables`): offset given to each (far below the frame)
    /// -> the slot's offset, and the number of the value (from 1).
    pub slot_webs: std::collections::BTreeMap<i64, (i64, u16)>,
    /// Being decompiled, not only summarized: `stack` gives the values of
    /// different widths a slot holds in turn places of their own
    /// (`split::slot_values_apart`).
    pub values_apart: bool,
    /// The result register is left holding what the stack protector's check
    /// put there: it returns nothing (`left_by_check`).
    pub gives_nothing: bool,
    /// Blocks that jump by the values of a sparse `switch`: by its start,
    /// the value of each of its targets but the last, the others'
    /// (`trees::tree_switches`).
    pub sparse: HashMap<u64, Vec<u64>>,
    /// Objects given their own offsets where they shared another's stack
    /// bytes (`split::shared_objects`): offset given -> the real one.
    pub shared_objects: std::collections::BTreeMap<i64, i64>,
    /// 32-bit x86 on Windows: the calls through a slot of the vtable of
    /// the object passed first, by (the slot's byte offset, the number of
    /// arguments): each one's address and the bytes its callee takes off,
    /// when the caller's code shows it does (taken before the calls fold
    /// into what reads their result, which keeps no hints). For the C's
    /// cast, change 846; only a slot and count called once is cast folded,
    /// its call known (change 848).
    pub vcall_pops: VcallPops,
    /// Stack slots holding floating point values.
    pub float_slots: BTreeSet<i64>,
    /// Notes for the header comment (what the decompiler did or couldn't).
    pub notes: Vec<String>,
    /// Its jump tables: the jump's address, how their size was found, how
    /// many entries.
    pub jump_tables: Vec<(u64, super::TableSize, usize)>,
    /// Code reached only when an exception arrives (landing pads,
    /// handlers): start -> what it is.
    pub entry_notes: HashMap<u64, String>,
    /// Protected ranges: (begin, end, what happens on an exception).
    pub tries: Vec<(u64, u64, String)>,
    /// The same, for writing them as code (`try { ... } catch (int) {
    /// ... }`): each with its clauses.
    pub try_regions: Vec<TryRegion>,
    /// `__except` blocks' code, and the code of their filters.
    pub filters: HashMap<u64, u64>,
    /// GCC's and Clang's ranges in a catch's code that the blocks around
    /// it hold (written there): (begin, end, landing pad).
    pub held_pads: Vec<(u64, u64, u64)>,
    /// 32-bit MSVC: the slot the prologue keeps the stack pointer in for
    /// the handlers (`mov [ebp-0x10], esp`): not a use of what it points at.
    pub eh32_sp_slot: Option<i64>,
    /// Where the frame pointer the prologue sets is (MSVC x64), from the
    /// stack pointer at entry: for debug information's locals relative to
    /// it.
    pub fp_offset: Option<i64>,
    /// What calls decode, run in the emulator (`decoders`): (the call's
    /// address, the text).
    pub decoded: Vec<super::decoders::Decoded>,
    /// Blocks a test that always goes the other way led to
    /// (`fold_branches`): their starts.
    pub folded_away: HashSet<u64>,
    /// Landing pad -> an address it protects: the stack there is as at
    /// that address.
    pub entry_seeds: HashMap<u64, u64>,
    /// Funclets (MSVC catch blocks, __finally) work on this function's
    /// frame: stack slots stay in memory.
    pub frame_shared: bool,
    /// The lowest the stack pointer gets (from its value on entry): where
    /// it is after the prologue, for MSVC's rsp-relative locals.
    pub low_sp: Option<i64>,
    /// At most this many argument words (Go's function table).
    pub max_args: Option<usize>,
    /// At least this many: parameters its code never reads that its
    /// callers set (`analysis::passed_on`, since change 415).
    pub min_args: Option<usize>,
    /// It takes a variable number of arguments after its parameters
    /// (`params` found it saving them for a `va_list`).
    pub variadic: bool,
    /// The function's prototype, from debug information.
    pub proto: Option<super::proto::Proto>,
    /// For each parameter (same order as `params`): its name and type, when
    /// the prototype gives them.
    pub param_decls: Vec<Option<(String, super::proto::CType)>>,
    /// A C++ method's first parameter is `this` (from its mangled name,
    /// when nothing else names its parameters).
    pub this_param: bool,
    /// Parameters named by what the function is (a Rust trait method's
    /// `self` and `f`): (index, name).
    pub named_params: Vec<(u32, String)>,
    /// Parameters named by their callers, where nothing else names them
    /// (`Summary::names_down`): (index, name). Change 932.
    pub caller_names: Vec<(u32, String)>,
    /// The return type, when inferred (no prototype).
    pub ret_decl: Option<super::proto::CType>,
    /// x86-64 System V: calls passing a struct over 16 bytes by value, by
    /// the call's address: where each is from the stack pointer on entry to
    /// the callee, and its size. Change 968.
    pub struct_args: HashMap<u64, Vec<(i64, u32)>>,
    /// 32-bit x86: where the stack arguments of each call whose callee's
    /// prototype is known end, counted as `struct_args`. Change 1007.
    pub args_end: HashMap<u64, i64>,
    /// 32-bit x86: the stack slots of words written for one call where
    /// another is passed a struct (`stack`), each a variable of its own
    /// once the calls' arguments are known (`passed_webs`).
    pub passed: BTreeSet<i64>,
    /// The stack bytes (start, end) of structs passed by value there, the
    /// function's own and those it passes on (`stack` finds them).
    pub stack_structs: Vec<(i64, i64)>,
    /// Names and types people gave the variables.
    pub vars: HashMap<super::typing::Var, super::typing::VarInfo>,
    /// The binary is big-endian (MIPS): a 64-bit number in a pair of
    /// 32-bit registers has its high half in the first.
    pub big_endian: bool,
    /// Its parameters that are one 64-bit number in a pair of registers,
    /// and the padding before them (see `Summary::pairs64`): `params`
    /// makes each pair one parameter.
    pub pairs64: Vec<u8>,
    pub pad: bool,
    /// It returns a struct of this many bytes through memory its caller
    /// gives, as the analysis found (see `Summary::ret_mem`).
    pub ret_mem: Option<u32>,
}

impl Func {
    pub fn index_of(&self, addr: u64) -> Option<usize> {
        self.blocks.iter().position(|b| b.start == addr)
    }

    /// Connect blocks; branches to code outside the function become tail
    /// calls in blocks of their own.
    pub fn link(&mut self) {
        let mut by_start: HashMap<u64, usize> = self
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, i))
            .collect();
        let n = self.blocks.len();
        let mut extra: Vec<Block> = Vec::new();
        let outside = |t: u64,
                       extra: &mut Vec<Block>,
                       by_start: &mut HashMap<u64, usize>,
                       at: u64|
         -> usize {
            if let Some(&i) = by_start.get(&t) {
                return i;
            }
            let i = n + extra.len();
            let (clobbers, arg_regs) = (Vec::new(), Vec::new());
            extra.push(Block {
                start: t,
                stmts: vec![Stmt::new(
                    StmtKind::Call {
                        ret: None,
                        ret2: None,
                        callee: Callee::Addr(t),
                        args: Vec::new(),
                        clobbers,
                        arg_regs,
                        tail: true,
                        hints: Default::default(),
                    },
                    at,
                )],
                succs: Vec::new(),
                preds: Vec::new(),
            });
            by_start.insert(t, i);
            i
        };
        let (clobbers, arg_regs) = super::call_regs(self.conv);
        let ret = Some(Loc::Reg(self.ret_regs.0));
        for i in 0..n {
            // (A jump put in where a block was split has no address: the
            // last statement with one.)
            let at = self.blocks[i]
                .stmts
                .iter()
                .rev()
                .find_map(|s| s.addrs.first().copied())
                .unwrap_or(self.blocks[i].start);
            // A jump out of the function is a tail call.
            if let Some(StmtKind::Jump(t)) = self.blocks[i].stmts.last().map(|s| &s.kind)
                && !by_start.contains_key(t)
            {
                let t = *t;
                self.blocks[i].stmts.last_mut().unwrap().kind = StmtKind::Call {
                    ret,
                    ret2: None,
                    callee: Callee::Addr(t),
                    args: Vec::new(),
                    clobbers: clobbers.clone(),
                    arg_regs: arg_regs.clone(),
                    tail: true,
                    hints: Default::default(),
                };
                self.blocks[i].succs.clear();
                continue;
            }
            let succs: Vec<usize> = match self.blocks[i].stmts.last().map(|s| &s.kind) {
                Some(StmtKind::Jump(t)) => vec![outside(*t, &mut extra, &mut by_start, at)],
                Some(StmtKind::Branch(_, t, f)) => {
                    let (t, f) = (*t, *f);
                    vec![
                        outside(t, &mut extra, &mut by_start, at),
                        outside(f, &mut extra, &mut by_start, at),
                    ]
                }
                Some(StmtKind::IndirectJump(_, ts)) => {
                    let ts = ts.clone();
                    let mut v = Vec::new();
                    for t in ts.into_iter().filter(|t| *t != super::TABLE_HOLE) {
                        let x = outside(t, &mut extra, &mut by_start, at);
                        if !v.contains(&x) {
                            v.push(x);
                        }
                    }
                    v
                }
                _ => Vec::new(),
            };
            self.blocks[i].succs = succs;
        }
        // Tail calls get the calling convention's registers.
        let (clobbers, arg_regs) = super::call_regs(self.conv);
        for mut b in extra {
            if let StmtKind::Call {
                clobbers: c,
                arg_regs: a,
                ret,
                ..
            } = &mut b.stmts[0].kind
            {
                *c = clobbers.clone();
                *a = arg_regs.clone();
                *ret = Some(Loc::Reg(self.ret_regs.0));
            }
            self.blocks.push(b);
        }
        self.relink();
    }

    pub fn relink(&mut self) {
        for b in &mut self.blocks {
            b.preds.clear();
        }
        for i in 0..self.blocks.len() {
            let succs = self.blocks[i].succs.clone();
            for s in succs {
                if !self.blocks[s].preds.contains(&i) {
                    self.blocks[s].preds.push(i);
                }
            }
        }
    }

    /// Blocks in reverse post-order from the entry.
    pub fn rpo(&self) -> Vec<usize> {
        self.rpo_from(0)
    }

    /// Block -> landing pads its protected code may continue at.
    pub fn pad_edges(&self) -> HashMap<usize, Vec<usize>> {
        let mut out: HashMap<usize, Vec<usize>> = HashMap::default();
        for (&pad, &p) in &self.entry_seeds {
            let Some(pi) = self.index_of(pad) else {
                continue;
            };
            for (i, b) in self.blocks.iter().enumerate() {
                if b.stmts.iter().any(|s| s.addrs.contains(&p))
                    || (b.start <= p && self.block_end(i) > p)
                {
                    out.entry(i).or_default().push(pi);
                }
            }
        }
        out
    }

    /// The address after the block's last statement.
    fn block_end(&self, i: usize) -> u64 {
        self.blocks[i]
            .stmts
            .iter()
            .flat_map(|s| s.addrs.iter().copied())
            .max()
            .map(|a| a + 1)
            .unwrap_or(self.blocks[i].start)
    }

    /// Blocks reachable from `from`, in reverse post-order.
    pub fn rpo_from(&self, from: usize) -> Vec<usize> {
        let n = self.blocks.len();
        let mut seen = vec![false; n];
        let mut order = Vec::new();
        let mut stack = vec![(from, 0usize)];
        if n == 0 {
            return order;
        }
        seen[from] = true;
        while let Some((b, i)) = stack.pop() {
            if i < self.blocks[b].succs.len() {
                stack.push((b, i + 1));
                let s = self.blocks[b].succs[i];
                if !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                order.push(b);
            }
        }
        order.reverse();
        order
    }

    pub(crate) fn all_stmts_mut(&mut self) -> impl Iterator<Item = &mut Stmt> {
        self.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut())
    }

    pub fn simplify_all(&mut self) {
        for s in self.all_stmts_mut() {
            s.map_exprs(&mut |e| simplify(stack_fold(e)));
        }
    }
}

/// `StackAddr(o) + c` -> `StackAddr(o + c)`.
/// Constants stored on the stack and read back in the same block (`movlpd
/// [esp+0xc], xmm0` of 0.0, then `mov eax, [esp+0xc]`): the reads get the
/// constant. Stores to the function's incoming argument slots that nothing
/// reads afterwards are then dropped.
fn stack_constants(f: &mut Func) {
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
fn realign_of(k: &Expr) -> Option<u64> {
    let Expr::Const(v, w) = k else { return None };
    let n = sign_extend(*v, *w).checked_neg()? as u64;
    (n.is_power_of_two() && (8..=4096).contains(&n)).then_some(n)
}

fn stack_fold(e: Expr) -> Expr {
    e.map(&mut |e| match e {
        Expr::Bin(BinOp::Add, a, c, w) => match (*a, *c) {
            (Expr::StackAddr(o), Expr::Const(v, cw)) => Expr::StackAddr(o + sign_extend(v, cw)),
            (a, c) => Expr::Bin(BinOp::Add, Box::new(a), Box::new(c), w),
        },
        e => e,
    })
}

// ---------------------------------------------------------------------------
// The stack frame
// ---------------------------------------------------------------------------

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
                        Expr::Loc(l) if l == sp && csp.is_some() => Expr::StackAddr(csp.unwrap()),
                        Expr::Loc(l) if Some(l) == fp && cfp.is_some() => {
                            Expr::StackAddr(cfp.unwrap())
                        }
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
                                if matches!(**a, Expr::StackAddr(_))
                                    && matches!(**k, Expr::Const(..))
                                    && realign_of(k).is_some() =>
                            {
                                let Expr::StackAddr(o) = **a else {
                                    unreachable!()
                                };
                                let n = realign_of(k).unwrap();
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
        super::split::slot_values_apart(f);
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
                if *o > super::split::SHARED_OBJECTS {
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
    if super::proto::Proto::structs_on_stack(f.conv)
        && let Some(p) = &f.proto
    {
        let (ints, floats) = super::arg_reg_lists(f.conv);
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
            let top = *ws.iter().max().unwrap();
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
        && super::proto::Proto::small_structs32()
        && (!f.struct_args.is_empty()
            || f.proto.as_ref().is_some_and(|p| p.params.iter().any(|x| x.ty.kind == super::proto::TKind::Aggregate)));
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
fn reached_below(f: &Func, access: &BTreeMap<i64, BTreeSet<u8>>) -> Option<i64> {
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
fn step_from(e: &Expr, l: Loc) -> Option<i64> {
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
pub(super) fn scan(
    e: &Expr,
    access: &mut BTreeMap<i64, BTreeSet<u8>>,
    low: &mut i64,
    escaped: &mut BTreeSet<i64>,
) {
    match e {
        Expr::Load(a, w, _) if matches!(**a, Expr::StackAddr(_)) => {
            if let Expr::StackAddr(o) = **a {
                access.entry(o).or_default().insert(*w);
                if o > super::split::SHARED_OBJECTS {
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
fn untouched_from_entry(f: &Func, reg: Loc) -> Vec<bool> {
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
pub(super) fn propagate_entry_stack_aliases(f: &mut Func) {
    let saves_only = !crate::switches::on("KIRE_ENTRY_ALIAS_SAVES_ONLY_OFF") && frame_from_entry_alias(f);
    let kept: Vec<u8> = f
        .preserved
        .iter()
        .copied()
        .chain((super::x86::XMM0 + 6)..=(super::x86::XMM0 + 15))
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
fn frame_from_entry_alias(f: &Func) -> bool {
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
fn saved_registers(f: &mut Func) {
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
        for r in (super::x86::XMM0 + 6)..=(super::x86::XMM0 + 15) {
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
fn made_room(f: &mut Func) {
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

// ---------------------------------------------------------------------------
// Calls, parameters and the return value
// ---------------------------------------------------------------------------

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
    pub param_types: Vec<Option<super::proto::CType>>,
    /// What it returns, when that is one of its typed parameters.
    pub ret_type: Option<super::proto::CType>,
    /// Passed as a callback of this function pointer type (to `qsort`,
    /// `pthread_create`): its prototype.
    pub callback: Option<super::proto::CType>,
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
fn read_as_32(b: &Block, si: usize, l: &Loc) -> bool {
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
fn copied_within(b: &Block, si: usize, e: &Expr) -> bool {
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
fn stored_leftover(b: &Block, si: usize, l: &Loc, shared: bool) -> bool {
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

/// Is the pointer just loaded into `l` (statement `si`) only read or
/// written through later in its block (`rax = p->list; if (i < rax->n)`;
/// `p = L->top; p->value = v;`), before a return that doesn't set it
/// again (nor read it on the way: `p = a->b; if (!*p) ...; p->refs++;
/// return p;` returns it)? Then it is a leftover, not a result: SDL3's
/// `VULKAN_BindComputePipeline`, taken to return `pipeline->f_28`. Not
/// if `KIRE_RET_BASE_LEFTOVER_OFF`.
fn base_leftover(b: &Block, si: usize, l: &Loc) -> bool {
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
fn read_width(s: &Stmt, l: &Loc) -> u8 {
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
fn same_code_reaching(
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
fn known(e: &Expr, held: &HashMap<Loc, u64>) -> Option<u64> {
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
fn spill(s: &Stmt, w: u8) -> Option<(i64, Loc)> {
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
fn stack_args_take_all_regs(f: &Func, entry: &HashSet<Loc>) -> bool {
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
fn va_slot(f: &Func) -> u8 {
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
fn escaping_stack_addrs(f: &Func) -> BTreeSet<i64> {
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
fn low_writes_whole(f: &Func) -> Func {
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
fn movehl_writes_whole(g: &mut Func) {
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
fn low_lane_loaded(k: &StmtKind) -> bool {
    matches!(k, StmtKind::Assign(Loc::Reg(r), Expr::Call(c, args))
        if matches!(&**c, Callee::Named(n) if n.starts_with("vld1q_lane_"))
            && matches!(args.as_slice(), [p, Expr::Loc(Loc::Reg(d)), Expr::Const(0, _)]
                if d == r && p.count_loc(Loc::Reg(*r)) == 0))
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
        let (_, float_regs) = super::arg_reg_lists(f.conv);
        let saved = variadic_saves_vectors(f, entry);
        for (k, r) in float_regs.iter().enumerate() {
            if entry.contains(&Loc::Reg(*r)) && !saved.contains(r) {
                fargs = k + 1;
            }
        }
        // (ARM's singles: as many as `params` takes.)
        if arm_singles(f.conv) {
            let v = arm_vfp_params(f, entry);
            if v.iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= super::arm32::S0)) {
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
        let (int_regs, float_regs) = super::arg_reg_lists(f.conv);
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
        let (_, float_regs) = super::arg_reg_lists(f.conv);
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
        let (_, float_regs) = super::arg_reg_lists(f.conv);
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
                    .filter(|(l, _)| matches!(l, Loc::Reg(r) if *r >= super::arm32::D0))
                    .copied()
                    .collect()
            };
            if v.iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= super::arm32::S0)) {
                v.iter()
                    .enumerate()
                    .filter(|(_, (l, w))| *w == 4 || matches!(l, Loc::Reg(r) if *r >= super::arm32::S0))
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
        Conv::Aapcs64 | Conv::GoArm64 => (0, 8),
        Conv::Aapcs32 => (0, 4),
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
    let (abi, _) = super::call_regs(f.conv);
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
                    Callee::Named(n) => !super::is_noreturn(n),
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

/// For each call through a pointer: the argument registers whose value
/// reaching it was only compared (read by flag computations alone, then
/// left as it was): with what each was compared. `mov r9d, [rbx+0x28];
/// test r9d, r9d; je; call [rax+0x30]` (OpenSSL's BIO_puts) and `lea rcx,
/// [my_free]; cmp rax, rcx; jne; jmp rax` leave r9 and rcx set for the
/// test, not as arguments.
type Compared = HashMap<(usize, usize), Vec<(Loc, Vec<Expr>)>>;

fn compared_only(f: &Func) -> Compared {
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
fn compared_back(f: &Func, bi: usize, i: usize, r: Loc) -> Option<Vec<Expr>> {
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
fn only_tested_after(f: &Func, bi: usize, i: usize, l: Loc) -> bool {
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
fn calls_through_globals(f: &Func) -> HashMap<(usize, usize), Callee> {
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
fn frame_locals(f: &Func) -> HashSet<i64> {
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
    proto: &dyn Fn(&Callee) -> Option<super::proto::Proto>,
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
                    && matches!(p.ty.kind, super::proto::TKind::Int | super::proto::TKind::Uint)
                    && matches!(p.ty.size, 1 | 2)
                    && matches!(a, Expr::Loc(Loc::Reg(_)))
                    && super::simplify::width(a) > p.ty.size as u8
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
            if matches!(t.kind, super::proto::TKind::Int | super::proto::TKind::Uint)
                && matches!(t.size, 1 | 2)
                && cut(i)
                && super::simplify::width(a) > t.size as u8
            {
                *a = super::simplify::simplify(Expr::trunc(a.clone(), t.size as u8));
            }
        }
    }
}

/// Is `l` never written, and read as a byte only, but for being passed on
/// (`test dl, dl; je ...; call f`, the `bool` in dl passed on to `f`)?
fn byte_as_it_came(f: &Func, l: Loc) -> bool {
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
fn pair_call_args(
    f: &mut Func,
    summary: &dyn Fn(u64) -> Option<Summary>,
    proto: &dyn Fn(&Callee) -> Option<super::proto::Proto>,
    via: &dyn Fn(&Callee) -> Option<u64>,
) {
    let x86 = f.conv == Conv::Cdecl32;
    if !(matches!(f.conv, Conv::Aapcs32 | Conv::O32) || x86) {
        return;
    }
    let (int_regs, _) = super::arg_reg_lists(f.conv);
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
fn own_stack_args_on(before: &[Stmt], slot: Loc) -> bool {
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
        Conv::SysV | Conv::Win64 | Conv::Aapcs32 | Conv::O32 => int_regs.first().copied(),
        Conv::Cdecl32 | Conv::GoAmd64 | Conv::GoArm64 => None,
    }
}

/// For each block, the stack slots written in the blocks that lead only to
/// it, one after another, since the last call there, the last written
/// first: 783's way, kept for all but 64-bit ARM (changes 804 and 805),
/// which takes `stack_written_on_every_way`.
fn stack_written_leading_only_here(f: &Func) -> Vec<Vec<Loc>> {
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
fn stack_written_on_every_way(f: &Func) -> Vec<Vec<Loc>> {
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
                if let StmtKind::Store(Expr::StackAddr(o), _, w @ super::simplify::X87_W) = &s.kind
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
fn self_arg_regs(f: &Func, int_regs: &[u8]) -> HashMap<(usize, usize), u8> {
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
fn resolve_local_lookups(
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
    proto: &dyn Fn(&Callee) -> Option<super::proto::Proto>,
    via: &dyn Fn(&Callee) -> Option<u64>,
    string_at: &dyn Fn(u64) -> Option<String>,
) {
    let conv = f.conv;
    let full = f.full;
    let big_endian = f.big_endian;
    let sp_reg = f.sp;
    let (int_regs, float_regs) = super::arg_reg_lists(conv);
    let (ret_reg, fret_reg) = f.ret_regs;
    resolve_local_lookups(f, &int_regs, string_at);
    // First what each callee is known to change and return: from the
    // whole-program summary, and from its prototype.
    let mut protos: HashMap<(usize, usize), super::proto::Proto> = HashMap::default();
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
                let x87 = matches!(*ret, Some(Loc::Reg(r)) if super::simplify::is_fpu(r))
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
            if let Some(mut p) = proto(callee).or(looked_up).or(compared) {
                // DWARF's, for a function of the binary that takes
                // arguments in registers.
                if let Some(q) = stand_in.as_ref().and_then(|k| in_registers(&p, &k.regs)) {
                    p = q;
                }
                *ret = if p.ret.is_void() {
                    None
                } else if p.ret.is_x87(conv) {
                    // (Where the stack's depth says.)
                    ret.filter(|l| matches!(l, Loc::Reg(r) if super::simplify::is_fpu(*r)))
                        .or(Some(Loc::Reg(super::simplify::FPU0)))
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
    let float_memory: HashSet<i64> = if conv == Conv::Cdecl32 && super::proto::Proto::small_structs32() {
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
                        Loc::Stack(o, super::simplify::X87_W) => Some(o),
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
                        && p.params.iter().all(|q| q.ty.size <= 4 && q.ty.kind != super::proto::TKind::Aggregate)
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
                    && let Some(Some((ints, _))) = b.stmts[..i].iter().rev().find_map(|x| {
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
                    // had been dropped.)
                    count = (fixed + ints).min(arg_regs.len());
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
            let mut new_args: Vec<Expr> = arg_regs[..count].iter().map(|l| Expr::Loc(*l)).collect();
            // 32-bit x86: what the callee takes in registers (`this` in
            // ecx), or `this` of a virtual call (MSVC's thiscall).
            let mut this_ecx = false;
            if conv == Conv::Cdecl32 && pr.is_none() {
                let regs = match &known {
                    Some(k) => k.regs.clone(),
                    None => {
                        let r: Vec<u8> = this_of_virtual(&b.stmts[..i], &b.stmts[i]).into_iter().collect();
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
                let (_, float_regs) = super::arg_reg_lists(conv);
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
                let (_, float_regs) = super::arg_reg_lists(conv);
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
                let (_, float_regs) = super::arg_reg_lists(conv);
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
                        Conv::Aapcs64 => k.args < 8,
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
                    Conv::SysV | Conv::Aapcs64 | Conv::Aapcs32 | Conv::O32 | Conv::GoAmd64 | Conv::GoArm64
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
                    Conv::Aapcs64 | Conv::GoArm64 => (sp, 8),
                    Conv::Aapcs32 => (sp, 4),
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
                        && super::proto::Proto::pair64(conv, &p.params[pi].ty)
                        && let Some(k) = int_regs.iter().position(|x| *x == r)
                        && let Some(&r2) = int_regs.get(k + 1)
                    {
                        args.push(pair_of(big_endian, Expr::Loc(Loc::Reg(r)), Expr::Loc(Loc::Reg(r2))));
                        continue;
                    }
                    if let Some(regs) = parts.get(pi).filter(|r| !r.is_empty())
                        && let places = super::proto::Proto::part_places(conv, &p.param_parts[pi], p.params[pi].ty.size)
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
                                && !p.params.get(pi).is_some_and(|x| x.ty.kind == super::proto::TKind::Aggregate)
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
                            || super::proto::Proto::structs_on_stack(conv))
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
                    if super::proto::Proto::structs_on_stack(conv)
                        && matches!(l, Some(Loc::Stack(..)))
                        && args.len() == n_args + 1
                        && p.params[pi].ty.kind == super::proto::TKind::Aggregate
                        && let Some(ps) = p.param_parts.get(pi).filter(|v| v.len() == 1)
                        && let [(_, w, fl)] =
                            super::proto::Proto::part_places(conv, ps, p.params[pi].ty.size)[..]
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
                                b.stmts[..i].iter().rev().find_map(|x| {
                                    if !x.defs().contains(l) {
                                        return None;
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
                                || matches!(l, Loc::Stack(_, super::simplify::X87_W))
                                || (conv == Conv::O32 && matches!(l, Loc::Stack(_, 8)));
                            if !vector {
                                if wanted.is_some_and(|(n, _)| ints >= n) {
                                    continue;
                                }
                                ints += 1;
                            }
                            args.push(a.clone());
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
                            let l = Loc::Stack(sp.unwrap_or(0) + at - if tail { 0 } else { 8 }, super::simplify::X87_W);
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
                            let l = Loc::Stack(o, super::simplify::X87_W);
                            b.stmts[since.map_or(0, |k| k + 1)..i].iter().any(|s| s.defs().contains(&l))
                                || since.is_none() && longs.get(bi).is_some_and(|v| v.contains(&o))
                        };
                        let mut o = sp + if tail { 8 } else { 0 };
                        while set(o) {
                            let l = Expr::Loc(Loc::Stack(o, super::simplify::X87_W));
                            if !args.contains(&l) {
                                args.push(l);
                            }
                            o += 16;
                        }
                    }
                    if let Some(classes) = formats.get(&(bi, i)) {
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

/// What the format a variadic callee is given takes after it, by class
/// (`format_classes`), where the block sets it to a string, or to one of
/// several that take the same.
fn variadic_classes(
    f: &Func,
    protos: &HashMap<(usize, usize), super::proto::Proto>,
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
    let (ints, floats) = super::arg_reg_lists(f.conv);
    for (&(bi, i), p) in protos {
        if !p.variadic || !p.params.last().is_some_and(|x| x.ty.text.contains("char")) {
            continue;
        }
        let Some(Some(l)) = p.locations(f.conv, &ints, &floats).last().copied() else { continue };
        let before = &f.blocks[bi].stmts[..i];
        // (`cmovne r8, rax`: one of two registers' strings.)
        let value = |l: &Loc, to: usize| -> Option<(usize, Expr)> {
            let k = before[..to].iter().rposition(|s| s.defs().contains(l))?;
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
fn long_places(p: &super::proto::Proto, classes: &[Class]) -> Vec<i64> {
    let (ints, floats) = super::arg_reg_lists(Conv::SysV);
    let (mut ni, mut nf, mut stack) = (0, 0, 8i64);
    for l in p.locations(Conv::SysV, &ints, &floats) {
        match l {
            Some(Loc::Reg(r)) if floats.contains(&r) => nf += 1,
            Some(Loc::Reg(_)) => ni += 1,
            Some(Loc::Stack(o, w)) => stack = o + if w == super::simplify::X87_W { 16 } else { 8 },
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
fn long_double_args(
    f: &mut Func,
    protos: &HashMap<(usize, usize), super::proto::Proto>,
    formats: &HashMap<(usize, usize), Vec<Class>>,
) {
    const W: u8 = super::simplify::X87_W;
    let (ints, floats) = super::arg_reg_lists(Conv::SysV);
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
                            **y == super::simplify::simplify(Expr::bin(BinOp::Add, (**x).clone(), Expr::Const(8, 8), 8))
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
fn in_format_order(args: &mut Vec<Expr>, fixed: usize, classes: &[Class], float_regs: &[u8]) {
    if args.len() != fixed + classes.len() {
        return;
    }
    let class = |e: &Expr| match e {
        Expr::Loc(Loc::Stack(_, super::simplify::X87_W)) => Class::Long,
        Expr::Bits(_, _, true) => Class::Float,
        Expr::Loc(Loc::Reg(r)) if float_regs.contains(r) => Class::Float,
        _ => Class::Int,
    };
    // (One of a register's kind on the stack: not told apart.)
    if args[fixed..].iter().any(|e| matches!(e, Expr::Loc(Loc::Stack(_, w)) if *w != super::simplify::X87_W)) {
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
fn passed_webs(f: &mut Func) {
    let mut fresh = f.slot_webs.keys().next().copied().unwrap_or(super::split::SLOT_WEBS);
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
fn tail_call(s: &Stmt) -> bool {
    matches!(s.kind, StmtKind::Call { tail: true, .. })
}

/// Addresses held in registers and in stack slots (by offset).
type Held = HashMap<Loc, u64>;

/// The address `e` is, with these held.
fn address_value(e: &Expr, held: &Held) -> Option<u64> {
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
fn hold(s: &Stmt, held: &mut Held) {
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
fn known_addresses(f: &Func) -> Vec<Held> {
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
fn pushed_address(stmts: &[Stmt], at: i64, held: &Held) -> Option<u64> {
    let mut held = held.clone();
    for s in stmts {
        hold(s, &mut held);
    }
    held.get(&Loc::Stack(at, 4)).copied()
}

/// The arguments a `printf`-style format takes after it: (integers and
/// pointers, floating-point ones); none for a format not understood or
/// with no conversion.
pub(super) fn format_counts(fmt: &str) -> Option<(usize, usize)> {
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
pub(super) enum Class {
    Int,
    Float,
    /// A `long double`: on x86-64's stack.
    Long,
}

/// The classes of what a `printf`-style format takes, in order; none for
/// one not understood (`format_counts`).
pub(super) fn format_classes(fmt: &str) -> Option<Vec<Class>> {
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
pub(super) fn format_wide_ints(fmt: &str) -> usize {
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
fn this_of_virtual(before: &[Stmt], call: &Stmt) -> Option<u8> {
    use super::x86::RCX;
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
    let this = value(&Expr::Loc(Loc::Reg(RCX)));
    let Expr::Load(a, _, _) = &target else {
        return None;
    };
    let vptr = match &**a {
        Expr::Bin(BinOp::Add, v, k, _) if matches!(**k, Expr::Const(..)) => &**v,
        v => v,
    };
    match vptr {
        Expr::Load(obj, _, _) if **obj == this => Some(RCX),
        _ => None,
    }
}

/// Liveness: the locations live at the start and end of each block.
pub fn liveness(f: &Func) -> (Vec<HashSet<Loc>>, Vec<HashSet<Loc>>) {
    let n = f.blocks.len();
    let mut live_in = vec![HashSet::default(); n];
    let mut live_out = vec![HashSet::default(); n];
    // Per block: uses before defs, and defs.
    let mut gen_ = vec![HashSet::default(); n];
    let mut kill = vec![HashSet::default(); n];
    for (i, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            for u in stmt_uses(f, s) {
                if !kill[i].contains(&u) {
                    gen_[i].insert(u);
                }
            }
            for d in s.defs() {
                kill[i].insert(d);
            }
        }
    }
    // Every block, those nothing reaches (landing pads) too.
    let mut order: Vec<usize> = f.rpo().into_iter().rev().collect();
    let mut seen = vec![false; n];
    for &i in &order {
        seen[i] = true;
    }
    order.extend((0..n).filter(|&i| !seen[i]));
    // A call in a protected range may continue at its landing pad.
    let pads = f.pad_edges();
    let pad_regs: Vec<Loc> = match f.conv {
        Conv::SysV => vec![Loc::Reg(0), Loc::Reg(2)],
        Conv::Aapcs64 | Conv::GoArm64 => vec![Loc::Reg(0), Loc::Reg(1)],
        _ => Vec::new(),
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &i in &order {
            let mut out: HashSet<Loc> = HashSet::default();
            for &s in &f.blocks[i].succs {
                out.extend(live_in[s].iter().copied());
            }
            // An exception arrives at a landing pad with its own values in
            // the exception registers.
            for &s in pads.get(&i).into_iter().flatten() {
                out.extend(live_in[s].iter().copied().filter(|l| !pad_regs.contains(l)));
            }
            let mut inn: HashSet<Loc> = gen_[i].clone();
            for l in &out {
                if !kill[i].contains(l) {
                    inn.insert(*l);
                }
            }
            if inn != live_in[i] || out != live_out[i] {
                live_in[i] = inn;
                live_out[i] = out;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

/// A partial write whose kept bits nothing reads (`sete cl; ...; test cl,
/// cl`, the rest of rcx never read): the byte alone (`rcx = (uint8_t)(c ==
/// ' ')`, not `rcx = rcx & ~0xff | ...`), so the register isn't read
/// before it is written, and isn't taken for a parameter.
pub fn dead_kept_bits(f: &mut Func) {
    dead_kept_bits_with(f, false);
}

/// `dead_kept_bits` once what the function returns is decided (`decided`):
/// none (a `void` function), or as wide as it is (a byte returned reads no
/// more of the register). Change 530, `KIRE_KEPT_BITS_DECIDED_OFF`.
pub fn dead_kept_bits_decided(f: &mut Func) {
    if !crate::switches::on("KIRE_KEPT_BITS_DECIDED_OFF") {
        dead_kept_bits_with(f, true);
    }
}

fn dead_kept_bits_with(f: &mut Func, decided: bool) {
    if crate::switches::on("KIRE_DEAD_KEPT_BITS_OFF") {
        return;
    }
    // `r = r & ~m | zext(v)`: (block, statement, register, width).
    let mut found: Vec<(usize, usize, Loc, u8)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, st) in b.stmts.iter().enumerate() {
            if let Some((l, w)) = partial_write(st, f.conv == Conv::Cdecl32) {
                found.push((bi, si, l, w));
            }
        }
    }
    let returned: Vec<Loc> = match f.returns {
        // (A byte returned: the byte written is all of it.)
        Some(r) if decided => std::iter::once(r)
            .chain(f.returns2)
            .filter(|&(l, rw)| found.iter().any(|x| x.2 == l && x.3 < rw))
            .map(|r| r.0)
            .collect(),
        Some(r) => std::iter::once(r.0)
            .chain(f.returns2.map(|r| r.0))
            .collect(),
        None if decided => Vec::new(),
        None => std::iter::once(Loc::Reg(f.ret_regs.0))
            .chain(f.ret_regs.1.map(Loc::Reg))
            .collect(),
    };
    // (A register the function returns: its kept bits read where a path
    // reaches the return without writing it again, not wherever it is
    // written, since change 529: eax on 32-bit x86, `mov al, [esi+8]`
    // then `and al, 15`, was `eax = eax & 0xffffff00 | ...` 500 times in
    // Lua x86's readable view. `KIRE_KEPT_BITS_RETURNED`: anywhere.)
    let anywhere = crate::switches::on("KIRE_KEPT_BITS_RETURNED");
    for (bi, si, l, w) in found {
        let ret = returned.contains(&l);
        if (ret && anywhere) || !kept_bits_dead(f, bi, si, l, w, ret) {
            continue;
        }
        if let StmtKind::Assign(_, Expr::Bin(BinOp::Or, _, v, _)) = &mut f.blocks[bi].stmts[si].kind
        {
            let v = std::mem::replace(&mut **v, Expr::c(0, 1));
            f.blocks[bi].stmts[si].kind = StmtKind::Assign(l, v);
        } else if let StmtKind::Assign(_, Expr::Bin(BinOp::And, _, _, w)) = f.blocks[bi].stmts[si].kind {
            // (`xor al, al`.)
            f.blocks[bi].stmts[si].kind = StmtKind::Assign(l, Expr::c(0, w));
        }
    }
}

/// `r = r & ~m | zext(v, w)` or `r = r & ~m | k` (an 8- or 16-bit write
/// keeping the rest). (`bits32`: 32-bit code, whose registers' masks are 32
/// bits wide.)
fn partial_write(st: &Stmt, bits32: bool) -> Option<(Loc, u8)> {
    // (`xor al, al`: `r = r & ~0xff`, 0 where nothing reads the rest, as
    // in SDL3's `return false`s, `return rax & -256` 1,114 times in its
    // stripped x64 build. Change 1062, `KIRE_BYTE_CLEARED_KEPT`.)
    if let StmtKind::Assign(l @ Loc::Reg(_), Expr::Bin(BinOp::And, r, m, 8)) = &st.kind
        && **r == Expr::Loc(*l)
        && matches!(**m, Expr::Const(m, _) if m == !0xff)
        && !crate::switches::on("KIRE_BYTE_CLEARED_KEPT")
    {
        return Some((*l, 1));
    }
    let StmtKind::Assign(l @ Loc::Reg(_), Expr::Bin(BinOp::Or, k, v, _)) = &st.kind else {
        return None;
    };
    let Expr::Bin(BinOp::And, r, m, _) = &**k else {
        return None;
    };
    let (Expr::Loc(r), Expr::Const(m, mw)) = (&**r, &**m) else {
        return None;
    };
    // (The mask at the register's width: 0xffffff00 for a 32-bit one.)
    let all = if *mw >= 8 || !bits32 || crate::switches::on("KIRE_KEPT_BITS32_OFF") {
        u64::MAX
    } else {
        (1u64 << (8 * *mw as u32)) - 1
    };
    let w = match &**v {
        Expr::Zext(_, w, _) if matches!(w, 1 | 2) => *w,
        Expr::Const(c, _) => {
            if *m & all == !0xffu64 & all && *c <= 0xff {
                1
            } else if *m & all == !0xffffu64 & all && *c <= 0xffff {
                2
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if r != l || *m & all != !((1u64 << (8 * w as u32)) - 1) & all {
        return None;
    }
    Some((*l, w))
}

/// Are the reads of `l` that the write at (bi, si) reaches all of its low
/// `w` bytes at most (or kept by another such write)?
fn kept_bits_dead(f: &Func, bi: usize, si: usize, l: Loc, w: u8, returned: bool) -> bool {
    let low = |e: &Expr| -> bool {
        let all = e.count_loc(l);
        let mut ok = 0;
        e.walk(&mut |x| match x {
            Expr::Trunc(a, tw) if **a == Expr::Loc(l) && *tw <= w => ok += 1,
            Expr::Bin(BinOp::And, a, k, _)
                if **a == Expr::Loc(l)
                    && matches!(**k, Expr::Const(k, _) if k < (1u64 << (8 * w as u32))) =>
            {
                ok += 1
            }
            _ => {}
        });
        ok == all
    };
    // Does the path go on after `st`? None: a read of the kept bits.
    let step = |st: &Stmt| -> Option<bool> {
        if let Some((pl, _)) = partial_write(st, f.conv == Conv::Cdecl32)
            && pl == l
        {
            // (Keeps them on: what follows must not read them either. Nor
            // may the value it writes: `or al, ah` after `mov al, ah; shl
            // al, 2` reads them, `ah`, which had been dropped, `eax =
            // (uint8_t)(...)`, in MSVC x86 SQLite's `sqlite3PagerSetFlags`,
            // once the `or`'s flags no longer read `ah` too (the merge of
            // 739-743). Change 753, `KIRE_KEPT_BITS_VALUE_OFF`.)
            if let StmtKind::Assign(_, Expr::Bin(BinOp::Or, _, v, _)) = &st.kind
                && !low(v)
                && !crate::switches::on("KIRE_KEPT_BITS_VALUE_OFF")
            {
                return None;
            }
            return Some(true);
        }
        match &st.kind {
            StmtKind::Asm { reads, .. } if reads.contains(&l) => return None,
            // (Returned: what the caller gets, all of it; if `!returned`,
            // the function returns at most `w` bytes of `l`, so returning
            // `Expr::Loc(l)` does not read the kept upper bits.)
            StmtKind::Return(None) if returned => return None,
            StmtKind::Return(None) => return Some(false),
            StmtKind::Return(Some(e)) if !returned && *e == Expr::Loc(l) => return Some(false),
            _ => {}
        }
        if !st.exprs().iter().all(|e| low(e)) {
            return None;
        }
        Some(!st.defs().contains(&l))
    };
    let blocks = &f.blocks;
    let mut work: Vec<(usize, usize)> = vec![(bi, si + 1)];
    let mut seen: HashSet<usize> = HashSet::default();
    while let Some((b, from)) = work.pop() {
        let blk = &blocks[b];
        let mut open = true;
        for st in &blk.stmts[from.min(blk.stmts.len())..] {
            if let StmtKind::IndirectJump(_, t) = &st.kind
                && t.is_empty()
            {
                return false;
            }
            match step(st) {
                None => return false,
                Some(true) => {}
                Some(false) => {
                    open = false;
                    break;
                }
            }
        }
        if open {
            for &s in &blk.succs {
                if seen.insert(s) {
                    work.push((s, 0));
                }
            }
        }
    }
    true
}

/// What a statement reads, including the value a return gives back.
fn stmt_uses(f: &Func, s: &Stmt) -> Vec<Loc> {
    let mut u = s.uses();
    if let StmtKind::Return(None) = s.kind {
        u.extend(f.returns.iter().chain(f.returns2.iter()).map(|r| r.0));
    }
    u
}

/// 32-bit x86 functions that take arguments in registers: `this` in ecx
/// (MSVC's thiscall), ecx and edx (fastcall), or eax, edx and ecx (GCC's
/// regparm, which GCC also gives functions only called from their own
/// file). The registers it reads before it writes them, where writing part
/// of one (`mov cl, 5`, which keeps the rest) counts as writing it: a
/// compiler only does that to a register whose other bits it doesn't need.
/// What a store to a slot read nowhere reads (`push ecx` to make room) and
/// what a return gives back don't count either.
pub fn x86_reg_params(f: &Func) -> Vec<u8> {
    use super::x86::{RAX, RCX, RDX};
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
pub fn in_registers(p: &super::proto::Proto, regs: &[u8]) -> Option<super::proto::Proto> {
    if regs.is_empty() || p.reg_args > 0 || p.variadic || p.params.len() < regs.len() {
        return None;
    }
    let fits = p.params[..regs.len()]
        .iter()
        .all(|x| x.ty.kind != super::proto::TKind::Aggregate && !x.ty.is_float() && x.ty.size <= 4);
    if !fits {
        return None;
    }
    let mut q = p.clone();
    q.reg_args = regs.len() as u8;
    q.regparm = regs[0] == super::x86::RAX;
    Some(q)
}

/// A write of part of register `r` (`(r & ~0xff) | x`): the part written
/// (`x`), or `None` for any other value.
fn merged_part(e: &Expr, r: u8) -> Option<Expr> {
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
                    .map(|r| super::x86::reg_name(*r, 32, 4))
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
fn float_width(f: &Func, r: u8) -> u8 {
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
            if r >= super::arm64::V0
                && f.ret_regs.1 == Some(super::arm64::V0)
                && !crate::switches::on("KIRE_FMOV_LANE_AS_ASM")
                && matches!(&s.kind, StmtKind::Store(_, v, 16) | StmtKind::Assign(Loc::Stack(_, 16), v) if is(v))
            {
                widths.insert(16);
            }
            step(&mut held, s);
        }
    }
    if widths.contains(&16) {
        16
    } else if widths.len() == 1 && widths.contains(&4) {
        4
    } else {
        8
    }
}

/// As before change 1008: by every read of the register up to its next
/// value in each block, whatever it holds there by then.
fn float_width_by_register(f: &Func, r: u8) -> u8 {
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
            if r >= super::arm64::V0
                && f.ret_regs.1 == Some(super::arm64::V0)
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
    if widths.contains(&16) {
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
fn variadic_saves_vectors(f: &Func, entry: &HashSet<Loc>) -> HashSet<u8> {
    let mut saved = HashSet::default();
    if f.conv != Conv::Aapcs64
        || crate::switches::on("KIRE_AARCH64_VA_VECTORS_OFF")
        || variadic_fixed(f, entry).is_none()
    {
        return saved;
    }
    let (_, float_regs) = super::arg_reg_lists(f.conv);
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

fn al_counts_vectors(f: &Func, entry: &HashSet<Loc>) -> bool {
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
            out.push(Loc::Reg(super::arm32::S0 + i as u8));
        } else {
            let Some(j) = (0..8).find(|&j| !used[2 * j] && !used[2 * j + 1]) else { break };
            used[2 * j] = true;
            used[2 * j + 1] = true;
            out.push(Loc::Reg(super::arm32::D0 + j as u8));
        }
    }
    out
}

/// 32-bit ARM, hard float: the floating-point parameters the code reads
/// on entry (`entry`), in the order of the singles they hold, a single
/// covered by a double read too left out: (register, width).
fn arm_vfp_params(f: &Func, entry: &HashSet<Loc>) -> Vec<(Loc, u8)> {
    let (s0, d0) = (super::arm32::S0, super::arm32::D0);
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
fn single_result(f: &Func) -> Option<Loc> {
    let fret = f.ret_regs.1?;
    match f.conv {
        Conv::O32 if !crate::switches::on("KIRE_MIPS_SINGLE_RESULT_OFF") => Some(Loc::Reg(fret + 32)),
        Conv::Aapcs32 if arm_singles(f.conv) => Some(Loc::Reg(super::arm32::S0)),
        _ => None,
    }
}

/// `params` with `regs` integer argument registers, and `entry` the
/// locations read before they are written (for the rest).
fn params_with(f: &mut Func, regs: usize, entry: &HashSet<Loc>) {
    let mut params: Vec<(Loc, u8)> = f.arg_regs[..regs]
        .iter()
        .map(|r| (Loc::Reg(*r), f.full))
        .collect();
    // Floating point parameters: vector argument registers read before
    // they are written. Win64 numbers parameters across both kinds; the
    // others count them separately (and they are listed after the
    // integer ones, their order among them not being known).
    let (_, float_regs) = super::arg_reg_lists(f.conv);
    let live_f = |k: usize| {
        float_regs
            .get(k)
            .is_some_and(|r| entry.contains(&Loc::Reg(*r)))
    };
    if f.conv == Conv::O32 {
        // o32: $f12 is the first parameter when it is floating point (in
        // a0/a1's place), $f14 the second when the first is too (in
        // a2/a3's); the integer ones after them take the registers left.
        let d = super::mips::D0;
        let single = |k: u8| Loc::Reg(super::mips::F0 + 12 + 2 * k);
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
        && arm_vfp_params(f, entry).iter().any(|(l, _)| matches!(l, Loc::Reg(r) if *r >= super::arm32::S0))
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
        Conv::Aapcs64 | Conv::GoArm64 | Conv::Aapcs32 => 0,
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
fn pair_up_params(f: &Func, params: &mut Vec<(Loc, u8)>) -> Vec<Stmt> {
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

/// The slot of parameter `i`, a struct passed in registers (or by its
/// address: room for a large one).
pub fn struct_param_slot(i: usize) -> i64 {
    STRUCT_PARAMS + 0x10_0000 * i as i64
}

/// Is `l` read somewhere its value on entry and one the function put there
/// both reach?
fn entry_value_joined(f: &Func, l: Loc) -> bool {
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
fn stack_moved(f: &mut Func, there: &[(i64, i64, i64)]) {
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
fn words_written(f: &Func, o: i64, size: i64) -> bool {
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
fn proto_params(f: &mut Func, p: &super::proto::Proto) {
    let (int_regs, float_regs) = super::arg_reg_lists(f.conv);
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
                super::proto::pointer_to(p.ret.clone(), f.full as u32),
            )));
        } else if !crate::switches::on("KIRE_X86_RET_MEM_OFF") {
            // (32-bit x86: the first stack argument; change 634.)
            params.push((Loc::Stack(4, 4), 4));
            decls.push(Some((
                p.hidden_result_name().to_string(),
                super::proto::pointer_to(p.ret.clone(), 4),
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
            && super::proto::Proto::structs_on_stack(f.conv)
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
            && super::proto::Proto::small_structs32()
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
            || (super::proto::Proto::pair64(f.conv, &pp.ty) && !crate::switches::on("KIRE_STACK_PAIRS64_OFF")))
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
        if super::proto::Proto::pair64(f.conv, &pp.ty)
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
            && let places = super::proto::Proto::part_places(f.conv, &p.param_parts[i], pp.ty.size)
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
                    Loc::Stack(o, w) if !super::proto::Proto::is_rust_fat_ptr(&pp.ty) => Some((*o, i64::from(*w), at + off)),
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
                Some(k @ (super::proto::TKind::Int | super::proto::TKind::Uint))
                    if *w < 4
                        && joined.contains(l)
                        && !crate::switches::on("KIRE_ARM_NARROW_PARAMS") =>
                {
                    if k == super::proto::TKind::Int { Expr::sext(v, *w, 4) } else { Expr::zext(v, *w, 4) }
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

/// Decide whether the function returns a value: when, on some path, the
/// last write to the return register before a return is an assignment
/// (not a call that leaves its own result there).
/// `returns`, where a call to a function in `gives(addr)` that is known to
/// return a value counts as setting the return register (a function that
/// returns what it calls returns).
pub fn returns_with(f: &mut Func, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) {
    returns_with_image(f, &|_| false, gives, &|_| false)
}

/// `returns_with`, knowing the binary's addresses: an address in the image
/// (from 0x400000 up) put in the result register's low half, `mov eax,
/// 0x7bcec0` in a binary that isn't position-independent, says the
/// function returns a pointer, not an `int` (change 594).
/// `void_callee`: a callee its prototype says returns nothing (and does
/// return): a path ending in a jump to one returns nothing, and the
/// function nothing (C has no `return free(p);` in a function with a
/// result): OpenSSL's `CRYPTO_free`, `jmp free` on one path and a jump
/// through its hook on the other, had been taken to return the hook's
/// result (change 705).
pub fn returns_with_image(
    f: &mut Func,
    image: &dyn Fn(u64) -> bool,
    gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>,
    void_callee: &dyn Fn(&Callee) -> bool,
) {
    let (ret, fret) = f.ret_regs;
    let frame_shared = f.frame_shared;
    let tail_void = f.blocks.iter().any(|b| {
        matches!(b.stmts.last().map(|s| &s.kind),
            Some(StmtKind::Call { callee, tail: true, .. }) if void_callee(callee))
    });
    if tail_void {
        return;
    }
    // (MIPS: a `float` result is in $f0 as a single, a register of its own
    // beside the double $f0 (`add.s $f0, ...`, a stripped libm's
    // `__acosf_finite`, taken to return the GOT address left in v0):
    // one of the return registers too. Change 625,
    // `KIRE_MIPS_SINGLE_RESULT_OFF`.)
    let single = single_result(f);
    let regs: Vec<Loc> = std::iter::once(Loc::Reg(ret))
        .chain(fret.map(Loc::Reg))
        .chain(single)
        .collect();
    // On the way back from each return: which of the return registers was
    // written last, and was it an assignment (not a call's result)?
    let mut votes: HashMap<Loc, usize> = HashMap::default();
    // Tail calls through a pointer: a vote for the integer register that
    // wins a tie.
    let mut ints: HashMap<Loc, usize> = HashMap::default();
    // Are the writes that reach a return all 32-bit ones? All 8-bit ones
    // (`mov al, 1`: a `bool`, the rest of rax left as it was)?
    let mut all32 = true;
    let mut all8 = true;
    let low_byte = |e: &Expr| {
        matches!(e, Expr::Bin(BinOp::Or, x, _, _)
            if matches!(&**x, Expr::Bin(BinOp::And, r, m, _)
                if **r == Expr::Loc(Loc::Reg(ret))
                    && matches!(**m, Expr::Const(m, _) if m & 0xff == 0 && m | 0xff == u64::MAX)))
    };
    let mut seen = HashSet::default();
    let mut work: Vec<usize> = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(_)) => work.push(i),
            // A tail call to a function that returns a value returns it.
            Some(StmtKind::Call {
                callee, tail: true, ..
            }) => {
                let given = gives(callee).filter(|(l, _)| regs.contains(l));
                if let Callee::Ptr(_) = callee {
                    // Through a pointer: what it returns (or what the
                    // analysis found), most likely in the integer register,
                    // winning a tie (`return vfs->xCurrentTimeInt64(vfs, t)`
                    // beside `*t = 86400000.0 * day`).
                    let l = given.map(|g| g.0).unwrap_or(Loc::Reg(ret));
                    *ints.entry(l).or_default() += 1;
                }
                if let Some((l, w)) = given {
                    *votes.entry(l).or_default() += 1;
                    if w != 4 {
                        all32 = false;
                    }
                    if w != 1 {
                        all8 = false;
                    }
                }
            }
            _ => {}
        }
    }
    // clang's `push rax` that only makes room on the stack: what rax held on
    // entry, back in it before the return (`pop rax`), is no result
    // (`double dot2(...)` that ends in `addsd xmm0, xmm0; pop rax; ret` had
    // returned it as a number). Change 1008, `KIRE_POPPED_ROOM_RETURNED`.
    let room: Option<i64> = f
        .blocks
        .first()
        .filter(|_| matches!(f.conv, Conv::SysV) && !crate::switches::on("KIRE_POPPED_ROOM_RETURNED"))
        .and_then(|b| {
            b.stmts
                .iter()
                .take_while(|s| !s.defs().contains(&Loc::Reg(ret)))
                .find_map(|s| match &s.kind {
                    StmtKind::Store(Expr::StackAddr(o), Expr::Loc(l), 8) | StmtKind::Assign(Loc::Stack(o, 8), Expr::Loc(l))
                        if *l == Loc::Reg(ret) =>
                    {
                        Some(*o)
                    }
                    _ => None,
                })
        })
        .filter(|o| {
            f.blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .filter(|s| {
                    matches!(&s.kind, StmtKind::Store(Expr::StackAddr(p), ..) | StmtKind::Assign(Loc::Stack(p, _), _) if p == o)
                })
                .count()
                == 1
        });
    // Blocks on the way back from a return that read the integer register
    // (`p->refs++` before `return p`).
    let mut read_on_way: HashSet<usize> = HashSet::default();
    let mut steps = 0;
    while let Some(bi) = work.pop() {
        steps += 1;
        if !seen.insert(bi) || steps > 10_000 {
            continue;
        }
        let b = &f.blocks[bi];
        let mut found = false;
        // (The stack protector's check before the return: `rax =
        // canary; rax -= fs:[0x28]`, which isn't the result: `movsd xmm0,
        // ...` before it is.)
        let mut canary = false;
        // (xmm0 stored 16 bytes at a time after it was set, `xorps xmm0,
        // xmm0; movups [rax+0x20], xmm0`: zeroing memory, not the
        // result, which the integer register holds: a stripped Lua's
        // `luaH_new`, taken to return 0.0.)
        let mut vec_stored = false;
        for (si, s) in b.stmts.iter().enumerate().rev() {
            if let StmtKind::Store(_, Expr::Loc(v), 16) = &s.kind
                && fret.map(Loc::Reg) == Some(*v)
            {
                vec_stored = true;
            }
            let defs = s.defs();
            if vec_stored
                && let Some(fr) = fret.map(Loc::Reg)
                && defs.contains(&fr)
                && !defs.contains(&Loc::Reg(ret))
            {
                // (Built in parts, `movq xmm0, rdi; movhps xmm0, [rcx+8]`:
                // stored still, down to the part that starts it.)
                if !matches!(s.kind, StmtKind::Asm { .. }) {
                    vec_stored = false;
                }
                continue;
            }
            // (A call: the register it returns in first, not one it
            // only clobbers: `return jump_table.SDL_fabs(x)`'s d0, the
            // call changing x0 too.)
            let call_ret = match &s.kind {
                StmtKind::Call { ret: Some(r), .. } if regs.contains(r) => Some(r),
                _ => None,
            };
            if let Some(l) = call_ret.or_else(|| regs.iter().find(|l| defs.contains(l))) {
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                    && let Some(o) = room
                    && match e {
                        Expr::Loc(Loc::Stack(p, 8)) => *p == o,
                        Expr::Load(a, 8, _) => **a == Expr::StackAddr(o),
                        _ => false,
                    }
                {
                    continue;
                }
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                {
                    let reads_guard = {
                        let mut hit = false;
                        e.walk(&mut |x| {
                            hit |= matches!(x, Expr::Call(c, _)
                                if matches!(&**c, Callee::Named(n) if n.starts_with("__readfs") || n.starts_with("__readgs")));
                        });
                        hit
                    };
                    if reads_guard {
                        canary = true;
                        continue;
                    }
                    // The canary's copy on the stack, read for the check.
                    if canary && matches!(e, Expr::Loc(Loc::Stack(..)) | Expr::Load(..)) {
                        canary = false;
                        continue;
                    }
                }
                if let StmtKind::Assign(_, e) = &s.kind
                    && *l == Loc::Reg(ret)
                    && !read_on_way.contains(&bi)
                    && ((matches!(e, Expr::Load(..)) && base_leftover(b, si, l))
                        || (stored_leftover(b, si, l, frame_shared) && !copied_within(b, si, e)))
                {
                    found = true;
                    break;
                }
                if let StmtKind::Assign(_, e) = &s.kind {
                    *votes.entry(*l).or_default() += 1;
                    // (A constant that fits in 32 bits says nothing: `mov
                    // eax, 1` folded; with the other paths' 32-bit values,
                    // or alone, the function returns an `int`, as C's
                    // `return 0;` / `return 1;` do.)
                    let small_const = matches!(e, Expr::Const(c, _) if *c <= 0x7fff_ffff
                            && !(*c >= 0x40_0000 && f.full == 8 && image(*c) && !crate::switches::on("KIRE_RET_IMAGE_CONST_INT")))
                        && !crate::switches::on("KIRE_RET_CONST64");
                    // (A narrower value zero-extended too: `movzx eax, bl`.)
                    if *l == Loc::Reg(ret)
                        && !matches!(e, Expr::Zext(_, 1 | 2 | 4, 8))
                        && !small_const
                    {
                        all32 = false;
                    }
                    if *l == Loc::Reg(ret) && !low_byte(e) {
                        all8 = false;
                    }
                } else if let StmtKind::Call {
                    callee,
                    ret: Some(r),
                    ..
                } = &s.kind
                    && r == l
                    // (A library function's too: `return opendir(path)`,
                    // BusyBox's `xopendir`, as its callers read it.)
                    && gives(callee).is_some_and(|g| g.0 == *l)
                {
                    *votes.entry(*l).or_default() += 1;
                    // (An `int` it returns: 32 bits, as the callee's.)
                    if gives(callee).is_none_or(|g| g.1 != 4) {
                        all32 = false;
                    }
                    if gives(callee).is_none_or(|g| g.1 != 1) {
                        all8 = false;
                    }
                } else if *l == Loc::Reg(ret) {
                    // A call's result: its width isn't known. Through a
                    // pointer, what it returns, most likely in the integer
                    // register (`rc = pager->xGet(pager, n, &page)`
                    // returned, beside a vector built on another path).
                    if let StmtKind::Call {
                        callee: Callee::Ptr(_),
                        ..
                    } = &s.kind
                    {
                        *ints.entry(*l).or_default() += 1;
                    }
                    // (Unless the code reads it as 32 bits itself, `if
                    // ((int32_t)hr >= 0)`, before it is returned: an `int`
                    // passed back, Windows' `HRESULT`.)
                    if !read_as_32(b, si, l) {
                        all32 = false;
                    }
                    all8 = false;
                }
                found = true;
                break;
            }
        }
        if !found {
            let r = Loc::Reg(ret);
            if read_on_way.contains(&bi)
                || b.stmts.iter().any(|s| !matches!(s.kind, StmtKind::Return(_)) && s.uses().contains(&r))
            {
                read_on_way.extend(b.preds.iter().copied());
            }
            work.extend(b.preds.iter().copied());
        }
    }
    let tally = |l: &Loc| {
        (
            votes.get(l).copied().unwrap_or(0) + ints.get(l).copied().unwrap_or(0),
            ints.get(l).copied().unwrap_or(0),
        )
    };
    // (The pointer calls' votes only break a tie with what the code
    // writes: alone, a wrapper jumping on through a pointer stays void,
    // `jump_table->close(c)`, as callers then say.)
    let best = regs
        .iter()
        .filter(|l| votes.contains_key(l) || (!votes.is_empty() && ints.contains_key(l)))
        .max_by_key(|l| tally(l))
        .copied();
    let Some(l) = best else { return };
    // A path on which nothing sets the register (and it isn't a
    // parameter) returns no value: the function is void and the writes
    // that were seen are leftovers (`movaps (%rsp),%xmm0` copying a struct).
    let is_param = f.params.iter().any(|(p, _)| *p == l)
        || (f.arg_regs.iter().any(|r| Loc::Reg(*r) == l)
            && liveness(f).0.first().is_some_and(|e| e.contains(&l)));
    if !is_param && !float_as_it_came(f, l) && unset_on_some_path(f, l) {
        return;
    }
    let w = match l {
        _ if Some(l) == single => 4,
        Loc::Reg(r) if Some(r) == fret && float4_result(f, r, gives) => 4,
        Loc::Reg(r) if Some(r) == fret && float16_result(f, r, gives) => 16,
        Loc::Reg(r) if Some(r) == fret => 8,
        Loc::Reg(_) => {
            if all8 && votes.get(&l).is_some_and(|n| *n > 0) {
                1
            } else if all32 && f.full == 8 {
                4
            } else {
                f.full
            }
        }
        _ => f.full,
    };
    set_returns(f, l, w);
}

/// The vector result register, a `float` or `double` parameter's too,
/// given another value on some paths which nothing but the return reads:
/// `if (fabsf(x) < 8388608.0f) x = floorf(x); return x;`. (Read, it was
/// worked out for that, `if (v < 0) v = 0; p->v = v;`, and the function
/// returns nothing.) Such a function had been `void`. Change 1008,
/// `KIRE_FLOAT_AS_IT_CAME_VOID`.
fn float_as_it_came(f: &Func, l: Loc) -> bool {
    if f.ret_regs.1.map(Loc::Reg) != Some(l)
        || crate::switches::on("KIRE_FLOAT_AS_IT_CAME_VOID")
        || !liveness(f).0.first().is_some_and(|e| e.contains(&l))
    {
        return false;
    }
    let mut seen: HashSet<usize> = HashSet::default();
    let mut todo: Vec<(usize, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if s.defs().contains(&l) {
                todo.push((bi, si + 1));
            }
        }
    }
    while let Some((bi, from)) = todo.pop() {
        let b = &f.blocks[bi];
        let mut on = true;
        for s in &b.stmts[from..] {
            if s.uses().contains(&l) {
                return false;
            }
            if s.defs().contains(&l) {
                on = false;
                break;
            }
        }
        if on {
            for &t in b.succs.iter().filter(|&&t| t < f.blocks.len()) {
                if seen.insert(t) {
                    todo.push((t, 0));
                }
            }
        }
    }
    true
}

/// Does every return give a 4-byte `float` in the vector register `r`
/// (set in the returning block to one: `v0 = fabsf(v0:4)`, `s0 = s0 *
/// s1`)? Not if `KIRE_FLOAT_RET_DOUBLE` (change 491: a `float` function
/// had been declared `double`, its callers reading all of d0).
fn float4_result(f: &Func, r: u8, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) -> bool {
    if crate::switches::on("KIRE_FLOAT_RET_DOUBLE") {
        return false;
    }
    let four = |e: &Expr| match e {
        Expr::Call(c, _) => matches!(&**c, Callee::Named(n)
            if matches!(n.as_str(), "fabsf" | "sqrtf" | "__fused_maddf" | "__rsqrtss" | "__rcpss" | "__builtin_fmaxf" | "__builtin_fminf")
                || (n.starts_with("__rnd_") && n.ends_with('f'))),
        e => e.is_float() && e.width() == 4,
    };
    // (A call giving a `float` there, as a tail call or the last write:
    // SDL3's `SDL_truncf`, `b truncf`.)
    let call4 = |c: &Callee| {
        gives(c) == Some((Loc::Reg(r), 4)) && !crate::switches::on("KIRE_FLOAT_CALL_RESULT_OFF")
    };
    // (Where the value returned was given, in whatever block, through
    // copies: the return comes after the stack protector's check. A
    // `float` somewhere and nothing else known anywhere: nothing said of
    // what another function gives, or of what was there on entry. Change
    // 1008, `KIRE_FLOAT_RET_IN_BLOCK`.)
    if !crate::switches::on("KIRE_FLOAT_RET_IN_BLOCK") {
        let mut any = false;
        let mut seen: BTreeSet<(usize, u8)> = BTreeSet::new();
        let mut todo: Vec<(usize, usize, u8)> = Vec::new();
        for (bi, b) in f.blocks.iter().enumerate() {
            match b.stmts.last().map(|s| &s.kind) {
                Some(StmtKind::Return(None)) => todo.push((bi, b.stmts.len(), r)),
                Some(StmtKind::Call { callee, tail: true, .. }) => any |= call4(callee),
                _ => {}
            }
        }
        // (Each place once: a sign changed round a loop.)
        let mut done: BTreeSet<(usize, usize, u8)> = BTreeSet::new();
        while let Some((bi, end, reg)) = todo.pop() {
            if !done.insert((bi, end, reg)) {
                continue;
            }
            let b = &f.blocks[bi];
            let Some(si) = b.stmts[..end].iter().rposition(|s| s.defs().contains(&Loc::Reg(reg))) else {
                for &p in b.preds.iter().filter(|&&p| p < f.blocks.len()) {
                    if seen.insert((p, reg)) {
                        todo.push((p, f.blocks[p].stmts.len(), reg));
                    }
                }
                continue;
            };
            match &b.stmts[si].kind {
                StmtKind::Assign(_, Expr::Loc(Loc::Reg(q))) => todo.push((bi, si, *q)),
                StmtKind::Assign(_, Expr::Const(0, _)) => {}
                StmtKind::Assign(_, Expr::FConst(v, _)) if *v == 0.0 => {}
                StmtKind::Assign(_, e) if four(e) => any = true,
                // (Its sign changed, `xorps`, which compilers use for a
                // `double` too.)
                StmtKind::Assign(_, Expr::Call(c, args))
                    if matches!(&**c, Callee::Named(n) if matches!(n.as_str(),
                        "_mm_xor_ps" | "_mm_and_ps" | "_mm_or_ps" | "_mm_andnot_ps")) =>
                {
                    for a in args {
                        match a {
                            Expr::Loc(Loc::Reg(q)) => todo.push((bi, si, *q)),
                            a => any |= four(a),
                        }
                    }
                }
                StmtKind::Call { callee, ret: Some(l), .. } if *l == Loc::Reg(reg) => match gives(callee) {
                    Some((_, 4)) => any = true,
                    Some(_) => return false,
                    None => {}
                },
                StmtKind::Call { .. } => {}
                _ => return false,
            }
        }
        return any;
    }
    let mut any = false;
    for b in &f.blocks {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(None)) => {}
            Some(StmtKind::Call { callee, tail: true, .. }) => {
                if call4(callee) {
                    any = true;
                    continue;
                }
                return false;
            }
            _ => continue,
        }
        let last = b.stmts.iter().rev().find_map(|s| match &s.kind {
            StmtKind::Assign(Loc::Reg(d), e) if *d == r => Some(Some(Ok(e))),
            StmtKind::Call { callee, ret: Some(Loc::Reg(d)), .. } if *d == r => Some(Some(Err(callee))),
            _ if s.defs().contains(&Loc::Reg(r)) => Some(None),
            _ => None,
        });
        match last {
            Some(Some(Ok(e))) if four(e) => any = true,
            Some(Some(Err(c))) if call4(c) => any = true,
            _ => return false,
        }
    }
    any
}

/// AArch64: every path's result in q0 is all 16 bytes of it (a loaded
/// `long double`, its high half set by `fmov v0.d[1], x1`, a call giving
/// one): the function returns 16 bytes, not a `double` (AArch64 libm's
/// `atanhl` returned its `__m128` as a `double`: 596 of the errors there).
/// Change 625, `KIRE_FLOAT16_RESULT_OFF`.
fn float16_result(f: &Func, r: u8, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>) -> bool {
    if r != super::arm64::V0 || crate::switches::on("KIRE_FLOAT16_RESULT_OFF") {
        return false;
    }
    let sixteen = |e: &Expr| match e {
        Expr::Call(c, _) => matches!(&**c, Callee::Named(n) if n.starts_with("vsetq_lane_")),
        Expr::Load(_, 16, _) | Expr::Loc(Loc::Stack(_, 16)) => true,
        _ => false,
    };
    let mut any = false;
    for b in &f.blocks {
        match b.stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Return(None)) => {}
            // (A call's result passed on says nothing: its callee may be
            // declared otherwise, `__kernel_standard_l`.)
            // (Unless the callee gives 16 bytes there: `asinf128`'s only
            // returns are tail calls to `__asinl_finite`. Change 626,
            // `KIRE_FLOAT16_TAIL_OFF`.)
            Some(StmtKind::Call { tail: true, callee, .. }) => {
                if gives(callee) == Some((Loc::Reg(r), 16)) && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") {
                    any = true;
                }
                continue;
            }
            _ => continue,
        }
        #[allow(clippy::type_complexity)]
        fn find(b: &Block, r: u8) -> Option<Option<Result<&Expr, &Callee>>> {
            b.stmts.iter().rev().find_map(|s| match &s.kind {
                StmtKind::Assign(Loc::Reg(d), e) if *d == r => Some(Some(Ok(e))),
                StmtKind::Call { callee, ret: Some(Loc::Reg(d)), .. } if *d == r => Some(Some(Err(callee))),
                _ if s.defs().contains(&Loc::Reg(r)) => Some(None),
                _ => None,
            })
        }
        // (Nothing sets it in the block: up the blocks that lead to it,
        // all of them 16 bytes, `__extenddftf2`'s lone `ret` after `b.hi`,
        // `__kernel_standard_l`'s five calls meeting at one check. Change
        // 626, `KIRE_FLOAT16_TAIL_OFF`.)
        fn up(f: &Func, bi: usize, r: u8, hops: u32, gives: &dyn Fn(&Callee) -> Option<(Loc, u8)>, seen: &mut Vec<usize>) -> Option<bool> {
            if hops > 8 || seen.contains(&bi) {
                return None;
            }
            seen.push(bi);
            let b = &f.blocks[bi];
            match find(b, r) {
                Some(Some(Ok(e))) => Some(matches!(e, Expr::Load(_, 16, _) | Expr::Loc(Loc::Stack(_, 16)))
                    || matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if n.starts_with("vsetq_lane_")))),
                Some(Some(Err(c))) => Some(gives(c) == Some((Loc::Reg(r), 16))),
                Some(None) => Some(false),
                None => {
                    if b.preds.is_empty() {
                        return None;
                    }
                    let mut all = true;
                    for &p in &b.preds {
                        match up(f, p, r, hops + 1, gives, seen) {
                            Some(true) => {}
                            _ => all = false,
                        }
                    }
                    Some(all)
                }
            }
        }
        let last = find(b, r);
        if last.is_none() && !crate::switches::on("KIRE_FLOAT16_TAIL_OFF") {
            let bi = f.blocks.iter().position(|x| std::ptr::eq(x, b)).unwrap_or(0);
            let mut seen = Vec::new();
            if up(f, bi, r, 0, gives, &mut seen) == Some(true) {
                any = true;
                continue;
            }
            return false;
        }
        match last {
            Some(Some(Ok(e))) if sixteen(e) => any = true,
            Some(Some(Err(c))) if gives(c) == Some((Loc::Reg(r), 16)) => any = true,
            Some(Some(Err(_))) => {}
            _ => return false,
        }
    }
    any
}

/// The function returns a `w`-byte value in `l`.
pub fn set_returns(f: &mut Func, l: Loc, w: u8) {
    let fret = f.ret_regs.1;
    // (MIPS's single $f0, ARM's s0: a float result too.)
    let single = single_result(f);
    f.returns = Some((l, w));
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Return(None) = s.kind {
                let e = if Some(l) == fret.map(Loc::Reg) || Some(l) == single {
                    Expr::Bits(Box::new(Expr::Loc(l)), w, true)
                } else if w < f.full {
                    Expr::trunc(Expr::Loc(l), w)
                } else {
                    Expr::Loc(l)
                };
                s.kind = StmtKind::Return(Some(e));
            }
        }
    }
}

/// A protected range and its clauses, for `try`/`__try` blocks.
#[derive(Clone, Debug, Default)]
pub struct TryRegion {
    pub begin: u64,
    pub end: u64,
    /// Structured exception handling (`__try`), not C++'s `try`.
    pub seh: bool,
    /// Each clause: as written (`catch (int)`, `__except
    /// (EXCEPTION_EXECUTE_HANDLER)`, `__finally`), and where its code is.
    pub clauses: Vec<(String, u64)>,
    /// For each clause, what it catches and where (a stack offset) the
    /// runtime puts it: `catch (eh::Error &var_10)`.
    pub objs: Vec<Option<(String, i64)>>,
    /// GCC's and Clang's: one landing pad for all the clauses, which tests
    /// a selector to choose one (this register), each clause's value.
    pub pad: Option<(u8, Vec<i64>)>,
    /// How many try blocks inside it share its first range (0: none):
    /// the outer of two over the same code opens first.
    pub level: usize,
}

/// Where the decompiler keeps a struct a function returns in two
/// registers (`STRUCT_LOCALS`), and those calls give it (the slots after).
pub const STRUCT_LOCALS: i64 = 0x5000_0000;

/// Each return: the registers' bytes stored in the result variable, which
/// is returned.
fn struct_return(f: &mut Func, regs: &[Loc], places: &[(i64, u8, bool)], size: u8) {
    f.returns = Some((regs[0], places[0].1));
    f.returns2 = regs.get(1).map(|l| (*l, places[1].1));
    f.float_slots.extend(places.iter().filter(|x| x.2).map(|x| STRUCT_LOCALS + x.0));
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Return(None) = blk.stmts[i].kind {
                let addrs = blk.stmts[i].addrs.clone();
                blk.stmts[i].kind =
                    StmtKind::Return(Some(Expr::Loc(Loc::Stack(STRUCT_LOCALS, size))));
                for (l, &(o, w, fl)) in regs.iter().zip(places).rev() {
                    let v = Expr::Loc(*l);
                    blk.stmts.insert(
                        i,
                        Stmt {
                            kind: StmtKind::Assign(
                                Loc::Stack(STRUCT_LOCALS + o, w),
                                if fl {
                                    Expr::Bits(Box::new(v), w, true)
                                } else if w < 8 {
                                    Expr::trunc(v, w)
                                } else {
                                    v
                                },
                            ),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += regs.len();
            }
            i += 1;
        }
    }
}

/// A call that returns a C struct in two registers: the result in a
/// variable of its type, the registers read from it after
/// (`st1 = val_num(c);`).
pub fn struct_results(f: &mut Func, proto: &dyn Fn(&Callee) -> Option<super::proto::Proto>) {
    let mut n = 1;
    let (int, fret) = f.ret_regs;
    let full = f.full;
    let conv = f.conv;
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Call {
                callee,
                ret: ret @ Some(_),
                ret2,
                tail: false,
                hints,
                ..
            } = &mut blk.stmts[i].kind
                && let Some(p) = proto(callee).or_else(|| proto(&Callee::Addr(hints.compared?)))
                && p.ret_struct
                // (Three or four, AArch64's floating point aggregates: change
                // 1004.)
                && let regs = match p.ret_parts.len() {
                    3.. => part_regs(&p.ret_parts, int, fret, conv == Conv::Aapcs32),
                    _ => ret.iter().chain(ret2.iter()).copied().collect::<Vec<Loc>>(),
                }
                && let places = super::proto::Proto::part_places(conv, &p.ret_parts, p.ret.size)
                && places.len() == regs.len()
            {
                // (32-bit ARM's and MIPS's 64-bit products are in the
                // fourth.)
                if n == 4 && full == 4 {
                    n += 1;
                }
                let at = STRUCT_LOCALS + 0x40 * n;
                n += 1;
                // (Two halves, as the registers are read after.)
                *ret = Some(Loc::Stack(at, places[0].1));
                *ret2 = places.get(1).map(|x| Loc::Stack(at + x.0, x.1));
                // (More: two halves that hold them all.)
                if places.len() > 2 {
                    let half = places[0].1 * 2;
                    *ret = Some(Loc::Stack(at, half));
                    *ret2 = Some(Loc::Stack(
                        at + i64::from(half),
                        places[2..].iter().map(|x| x.1).sum(),
                    ));
                }
                f.float_slots.extend(places.iter().filter(|x| x.2).map(|x| at + x.0));
                let addrs = blk.stmts[i].addrs.clone();
                for (k, (l, &(o, w, fl))) in regs.iter().zip(&places).enumerate() {
                    let v = Expr::Loc(Loc::Stack(at + o, w));
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind: StmtKind::Assign(*l, part_value(v, w, fl, full)),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += regs.len();
            }
            i += 1;
        }
    }
}

/// Two floats passed in one register, the first put there by an
/// instruction that keeps the rest of it (`movaps xmm0, [k]; cvtsi2ss
/// xmm0, ebx`: the second from the constant): both. A scalar's lifted form
/// says only the first; where all eight bytes go to a struct, the value the
/// register had before is needed too. Change 1003,
/// `KIRE_KEPT_LANES_OFF`.
pub fn kept_lanes(f: &mut Func) {
    if f.conv != Conv::SysV || crate::switches::on("KIRE_KEPT_LANES_OFF") {
        return;
    }
    // Where all eight bytes of a register go to a struct.
    let mut wanted: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let mut whole = |e: &Expr| {
                if let Expr::Bits(x, 8, true) = e
                    && let Expr::Loc(l @ Loc::Reg(_)) = **x
                {
                    wanted.push((bi, i, l));
                }
            };
            match &s.kind {
                StmtKind::Call { args, .. } => {
                    for a in args {
                        if let Expr::Call(c, parts) = a
                            && matches!(&**c, Callee::Named(n) if n.starts_with(STRUCT_ARG))
                        {
                            parts.iter().for_each(&mut whole);
                        }
                    }
                }
                StmtKind::Assign(Loc::Stack(o, 8), e) if *o >= STRUCT_LOCALS => whole(e),
                _ => {}
            }
        }
    }
    kept_over_packed(f, &wanted);
    // The last writes on the ways there: a scalar's, over what was there.
    let mut found: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (bi, i, l) in wanted {
        let mut seen: HashSet<usize> = HashSet::default();
        let mut work = vec![(bi, i)];
        while let Some((b, end)) = work.pop() {
            let last = |end: usize| (0..end).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l));
            match last(end) {
                Some(j) => {
                    if let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind
                        && e.is_float()
                        && e.width() == 4
                        && !matches!(e, Expr::Load(..) | Expr::FConst(..))
                        // (Not over zeros, `pxor xmm0, xmm0` just before.)
                        && !last(j).is_some_and(|k| {
                            matches!(&f.blocks[b].stmts[k].kind,
                                StmtKind::Assign(_, Expr::Const(0, _)) | StmtKind::Assign(_, Expr::FConst(0.0, _)))
                        })
                    {
                        found.insert((b, j));
                    }
                }
                None => {
                    for &p in &f.blocks[b].preds {
                        if seen.insert(p) {
                            work.push((p, f.blocks[p].stmts.len()));
                        }
                    }
                }
            }
        }
    }
    for (b, j) in found {
        if let StmtKind::Assign(l, e) = &mut f.blocks[b].stmts[j].kind {
            let v = std::mem::replace(e, Expr::Const(0, 4));
            *e = Expr::Call(Box::new(Callee::Named("_mm_move_ss".into())), vec![Expr::Loc(*l), v]);
        }
    }
}

/// The same where the register's other lanes come from work on all of them
/// and go on into more: `addps xmm1, xmm0; ...; addss xmm1, [k]; mulps xmm1,
/// xmm5`, a pair of `float`s one of which is moved, `ImVec2(x + 123, y) *
/// scale` in Dear ImGui's `ImFontAtlasGetMouseCursorTexData`, whose `y` was
/// lost. Change 1050, `KIRE_KEPT_LANES_SCALED_OFF`.
fn kept_over_packed(f: &mut Func, given: &[(usize, usize, Loc)]) {
    if crate::switches::on("KIRE_KEPT_LANES_SCALED_OFF") {
        return;
    }
    fn reg(e: &Expr) -> Option<Loc> {
        match e {
            Expr::Bits(x, 8 | 16, _) => reg(x),
            Expr::Loc(l @ Loc::Reg(_)) => Some(*l),
            _ => None,
        }
    }
    let packed = |e: &Expr| {
        matches!(e, Expr::Call(c, _) if matches!(&**c, Callee::Named(n)
            if ["_mm_add_ps", "_mm_sub_ps", "_mm_mul_ps", "_mm_div_ps", "_mm_min_ps", "_mm_max_ps", "_mm_cvtepi32_ps"].contains(&n.as_str())))
    };
    let mut wanted: Vec<(usize, usize, Loc)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(_, args) = x
                        && packed(x)
                    {
                        wanted.extend(args.iter().filter_map(reg).map(|l| (bi, i, l)));
                    }
                });
            }
            if let StmtKind::Store(_, Expr::Bits(x, 8, true), 8) = &s.kind
                && let Some(l) = reg(x)
            {
                wanted.push((bi, i, l));
            }
        }
    }
    // Is what `l` holds before statement `i` all of a packed value's lanes
    // (in the same block; a scalar's written over it in between)?
    fn whole(f: &Func, packed: &dyn Fn(&Expr) -> bool, b: usize, i: usize, l: Loc, depth: u8) -> bool {
        let Some(j) = (0..i).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l)) else { return false };
        let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind else { return false };
        if packed(e) {
            return true;
        }
        if depth == 0 || matches!(e, Expr::Load(..) | Expr::FConst(..) | Expr::Const(..)) {
            return false;
        }
        match reg(e) {
            Some(m) => whole(f, packed, b, j, m, depth - 1),
            None => e.is_float() && e.width() == 4 && whole(f, packed, b, j, l, depth - 1),
        }
    }
    let mut found: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (b, mut i, mut l) in wanted {
        // (The struct's own are looked at after.)
        if given.contains(&(b, i, l)) {
            continue;
        }
        for _ in 0..8 {
            let Some(j) = (0..i).rev().find(|&j| f.blocks[b].stmts[j].defs().contains(&l)) else { break };
            let StmtKind::Assign(_, e) = &f.blocks[b].stmts[j].kind else { break };
            if let Some(m) = reg(e) {
                (i, l) = (j, m);
                continue;
            }
            if !e.is_float() || e.width() != 4 || matches!(e, Expr::Load(..) | Expr::FConst(..)) || !whole(f, &packed, b, j, l, 8) {
                break;
            }
            found.insert((b, j));
            i = j;
        }
    }
    for (b, j) in found {
        if let StmtKind::Assign(l, e) = &mut f.blocks[b].stmts[j].kind {
            let v = std::mem::replace(e, Expr::Const(0, 4));
            *e = Expr::Call(Box::new(Callee::Named("_mm_move_ss".into())), vec![Expr::Loc(*l), v]);
        }
    }
}

/// A struct's part as the register that brings it holds it.
fn part_value(v: Expr, w: u8, float: bool, full: u8) -> Expr {
    if float {
        Expr::Bits(Box::new(v), w, true)
    } else if w < full {
        Expr::Zext(Box::new(v), w, full)
    } else {
        v
    }
}

/// The callee name of a struct passed in registers, followed by its type:
/// `__struct val` with the registers as arguments.
pub const STRUCT_ARG: &str = "__struct ";

/// The callee name of a struct passed by its address (`Proto::by_address`),
/// followed by its type: `__structref SDL_GUID` with the address as the
/// argument.
pub const STRUCT_REF: &str = "__structref ";

/// Where a result in two registers (`ret_parts`) comes back: integer parts
/// in the integer return registers, floating point ones in the float
/// ones, in order.
pub fn pair_locs(p: &super::proto::Proto, ret_reg: u8, fret_reg: Option<u8>, arm32: bool) -> Option<(Loc, Loc)> {
    match part_regs(&p.ret_parts, ret_reg, fret_reg, arm32)[..] {
        [a, b] => Some((a, b)),
        _ => None,
    }
}

/// The registers a result's parts come back in, in order (none where one
/// can't be told). `arm32`: `float`s in the singles, s0 on.
pub fn part_regs(parts: &[super::proto::CType], ret_reg: u8, fret_reg: Option<u8>, arm32: bool) -> Vec<Loc> {
    let (mut ni, mut nf) = (0u8, 0u8);
    parts
        .iter()
        .map(|t| {
            let (r, n) = if t.is_float() {
                let first = if arm32 && t.size == 4 { super::arm32::S0 } else { fret_reg? };
                (first + nf, &mut nf)
            } else {
                (int_ret_reg(ret_reg, ni, fret_reg), &mut ni)
            };
            *n += 1;
            Some(Loc::Reg(r))
        })
        .collect::<Option<Vec<Loc>>>()
        .unwrap_or_default()
}

/// The `k`th integer result register: rax, rdx (x0, x1 on AArch64).
/// (`fret`: the float result register, which tells AArch64's v0 from
/// x86's: x0 is register 0 as rax is.)
fn int_ret_reg(ret_reg: u8, k: u8, fret: Option<u8>) -> u8 {
    match (ret_reg, k) {
        (_, 0) => ret_reg,
        (r, k) if fret == Some(super::arm64::V0) => r + k,
        // x86: rax (0), then rdx (2).
        (super::x86::RAX, _) => super::x86::RDX,
        (r, k) => r + k,
    }
}

/// The function returns a second value in `l` (`w` bytes): each return
/// gives back both.
pub fn add_second_return(f: &mut Func, l: Loc, w: u8) {
    if f.returns.is_none() || f.returns2.is_some() {
        return;
    }
    let fret = f.ret_regs.1;
    f.returns2 = Some((l, w));
    let float =
        Some(l) == fret.map(Loc::Reg) || matches!(l, Loc::Reg(r) if super::simplify::is_vec(r));
    let second = if float {
        Expr::Bits(Box::new(Expr::Loc(l)), w, true)
    } else if w < f.full {
        Expr::trunc(Expr::Loc(l), w)
    } else {
        Expr::Loc(l)
    };
    // (32-bit ARM and MIPS: r0:r1, v0:v1 are one 64-bit number, as
    // `long long` is returned.)
    let joined = pairs32(f.conv)
        && !float
        && w == 4
        && l == Loc::Reg(pair_second(f.conv, f.ret_regs.0))
        && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF");
    let big = f.big_endian;
    // (A call through a pointer just before the return: both are what it
    // gave, `return iter_->value();`. Change 1042,
    // `KIRE_POINTER_SECOND_RESULT_OFF`.)
    let two = match f.conv {
        Conv::SysV | Conv::Aapcs64 => true,
        // (The halves of one number: change 1046.)
        Conv::Aapcs32 | Conv::O32 => !crate::switches::on("KIRE_PAIR_READ_UNSAID"),
        _ => false,
    };
    if !float && two && !crate::switches::on("KIRE_POINTER_SECOND_RESULT_OFF") {
        for b in &mut f.blocks {
            let Some(r) = b.stmts.iter().rposition(|s| matches!(s.kind, StmtKind::Return(Some(_)))) else { continue };
            for s in b.stmts[..r].iter_mut().rev() {
                if let StmtKind::Call { callee, ret2: ret2 @ None, clobbers, .. } = &mut s.kind {
                    if matches!(callee, Callee::Ptr(_)) && clobbers.contains(&l) {
                        *ret2 = Some(l);
                    }
                    break;
                }
                if s.defs().contains(&l) || matches!(s.kind, StmtKind::Call { .. }) {
                    break;
                }
            }
        }
    }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let StmtKind::Return(Some(e)) = &mut s.kind {
                let first = std::mem::replace(e, Expr::Const(0, 1));
                *e = if joined {
                    pair_of(big, first, second.clone())
                } else {
                    Expr::Call(Box::new(Callee::Named(PAIR.into())), vec![first, second.clone()])
                };
            }
        }
    }
}

/// A function returning a 64-bit number in two registers without a
/// prototype saying so (32-bit ARM, MIPS: what its callers read).
pub fn returns_joined_pair(f: &Func) -> bool {
    pairs32(f.conv)
        && f.proto.is_none()
        && matches!(f.returns2, Some((Loc::Reg(r), 4)) if r == pair_second(f.conv, f.ret_regs.0))
        && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF")
}

/// The function returns a second integer value (rdx after rax, x1 after
/// x0) when every path to a return sets it.
pub fn second_return(f: &mut Func) {
    let Some((Loc::Reg(r), _)) = f.returns else {
        return;
    };
    if Some(r) != Some(f.ret_regs.0) {
        return;
    }
    let l = Loc::Reg(if f.conv == Conv::GoAmd64 && r == super::x86::RAX {
        super::x86::RBX
    } else {
        int_ret_reg(r, 1, f.ret_regs.1)
    });
    if unset_on_some_path(f, l) {
        return;
    }
    let full = f.full;
    add_second_return(f, l, full);
}

/// 32-bit ARM, MIPS without a prototype: the function returns a 64-bit
/// number in r0:r1 (v0:v1) when every path to a return sets the second
/// register and some return gives back a pair it is plainly given: the two
/// words of a load (`ldrd r0, r1, [sp]`), or what a call returning a pair
/// left. Its callers may not read the second (an exported
/// `sqlite3_value_int64`, which had been `int32_t`). Change 611,
/// `KIRE_PAIR_BY_CODE_OFF`.
pub fn pair_by_code(f: &Func, callee_pair: &dyn Fn(&Callee) -> bool) -> bool {
    // (Part of the whole-program analysis's results for these machines:
    // off with it.)
    if !pairs32(f.conv)
        || f.proto.is_some()
        || f.returns2.is_some()
        || crate::switches::on("KIRE_PAIR_BY_CODE_OFF")
        || crate::switches::on("KIRE_ANALYSIS_ARM32_MIPS_OFF")
    {
        return false;
    }
    let first = Loc::Reg(f.ret_regs.0);
    let second = Loc::Reg(pair_second(f.conv, f.ret_regs.0));
    if !matches!(f.returns, Some((l, _)) if l == first) || unset_on_some_path(f, second) {
        return false;
    }
    let next_word = |a: &Expr, b: &Expr| -> bool {
        match (a, b) {
            (Expr::StackAddr(x), Expr::StackAddr(y)) => *y == *x + 4,
            (x, Expr::Bin(BinOp::Add, y, k, _)) if **y == *x && matches!(**k, Expr::Const(4, _)) => true,
            (Expr::Bin(BinOp::Add, x, k, _), Expr::Bin(BinOp::Add, y, m, _)) if x == y => {
                matches!((&**k, &**m), (Expr::Const(i, _), Expr::Const(j, _)) if *j == *i + 4)
            }
            _ => false,
        }
    };
    for b in &f.blocks {
        if !matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_))) {
            continue;
        }
        // (Back through blocks with one way in: the stack protector's
        // check between the load and the return.)
        let mut chain: Vec<&Stmt> = b.stmts.iter().rev().collect();
        let mut at = b;
        for _ in 0..4 {
            match at.preds.as_slice() {
                [p] if *p != 0 || f.blocks[*p].stmts.iter().any(|s| s.defs().contains(&second)) => {
                    at = &f.blocks[*p];
                    chain.extend(at.stmts.iter().rev());
                }
                _ => break,
            }
        }
        let (mut lo, mut hi): (Option<&Expr>, Option<&Expr>) = (None, None);
        // (The two halves of one 64-bit value: `r1 = (int32_t)(x >> 32);
        // r0 = (int32_t)x;`, a pair call's result kept whole.)
        let (mut whole_lo, mut whole_hi): (Option<&Expr>, Option<&Expr>) = (None, None);
        for s in chain {
            // (Read after it is set, before the return: a register used for
            // something else, a value copied through r0 and r1 (Lua's
            // `lua_copy`), not a result.)
            if !matches!(s.kind, StmtKind::Return(_)) {
                let u = s.uses();
                if (hi.is_none() && whole_hi.is_none() && u.contains(&second))
                    || (lo.is_none() && whole_lo.is_none() && u.contains(&first))
                {
                    break;
                }
            }
            if let StmtKind::Assign(l, Expr::Trunc(x, 4)) = &s.kind {
                if *l == second && hi.is_none() && whole_hi.is_none()
                    && let Expr::Bin(BinOp::Shr, y, k, 8) = &**x
                    && matches!(**k, Expr::Const(32, _))
                {
                    whole_hi = Some(&**y);
                    if whole_lo.is_some_and(|a| a == &**y) {
                        return true;
                    }
                    continue;
                }
                if *l == first && lo.is_none() && whole_lo.is_none() {
                    whole_lo = Some(&**x);
                    if whole_hi.is_some_and(|a| a == &**x) {
                        return true;
                    }
                    continue;
                }
            }
            match &s.kind {
                // (A call whose prototype returns a 64-bit number, the
                // last to set both: `__aeabi_d2lz`. Not any second
                // result: `__aeabi_uidivmod`'s remainder is none, and Lua's
                // `skip_sep` had become `int64_t`.)
                StmtKind::Call { callee, .. } if hi.is_none() && lo.is_none() && callee_pair(callee) => return true,
                StmtKind::Assign(l, Expr::Load(a, 4, false)) if *l == second && hi.is_none() => hi = Some(a),
                StmtKind::Assign(l, Expr::Load(a, 4, false)) if *l == first && lo.is_none() => lo = Some(a),
                _ => {
                    let d = s.defs();
                    if (hi.is_none() && d.contains(&second)) || (lo.is_none() && d.contains(&first)) {
                        break;
                    }
                }
            }
            if let (Some(a), Some(h)) = (lo, hi) {
                // (Little-endian: r0 the low word, at the lower address.)
                if (!f.big_endian && next_word(a, h)) || (f.big_endian && next_word(h, a)) {
                    return true;
                }
                break;
            }
        }
    }
    false
}

/// The functions whose second result (rdx after rax, x1 after x0) the
/// code reads after calling them.
pub fn second_result_reads(f: &Func) -> Vec<u64> {
    let second = Loc::Reg(
        if f.conv == Conv::GoAmd64 && f.ret_regs.0 == super::x86::RAX {
            super::x86::RBX
        } else {
            int_ret_reg(f.ret_regs.0, 1, f.ret_regs.1)
        },
    );
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                tail: false,
                clobbers,
                ..
            } = &s.kind
            else {
                continue;
            };
            // Only where the call is taken to change it.
            if !clobbers.contains(&second) {
                continue;
            }
            if read_after(f, bi, i, second) {
                out.push(*t);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The functions taken to return nothing (their calls give no result)
/// whose result the code reads after calling them: rax read before it is
/// written, though the call changes it.
pub fn unexpected_result_reads(f: &Func) -> Vec<u64> {
    let first = Loc::Reg(f.ret_regs.0);
    let mut out = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            let StmtKind::Call {
                callee: Callee::Addr(t),
                tail: false,
                ret: None,
                clobbers,
                ..
            } = &s.kind
            else {
                continue;
            };
            if !clobbers.contains(&first) {
                continue;
            }
            if read_after(f, bi, i, first) {
                out.push(*t);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Is what a call (statement `i` of block `bi`) leaves in `l` read before
/// it is written, on some path? Only plain reads count: another call ends
/// the path.
fn read_after(f: &Func, bi: usize, i: usize, l: Loc) -> bool {
    let mut seen = HashSet::default();
    let mut work = vec![(bi, i + 1)];
    while let Some((b, from)) = work.pop() {
        if seen.len() > 64 {
            return false;
        }
        let blk = &f.blocks[b];
        let mut open = true;
        let start = from.min(blk.stmts.len());
        for (j, x) in blk.stmts[start..].iter().enumerate() {
            // (Two writes on opposite conditions, `ite eq; moveq r1, #0;
            // andne r1, r2, #1`: written on every path, not read. Change
            // 719, `KIRE_OPPOSITE_WRITES_READ`.)
            if written_by_opposite_pair(f, b, start + j, l) {
                open = false;
                break;
            }
            // (What a call takes is a guess when it calls through a
            // pointer itself: all the argument registers.)
            // (One write on a condition that keeps it otherwise, `it ge;
            // movge r1, #0`: not a read; what it keeps goes on, and a read
            // of it after is found there. Change 719.)
            if !crate::switches::on("KIRE_OPPOSITE_WRITES_READ")
                && let StmtKind::Assign(d, Expr::Select(c, a, k)) = &x.kind
                && *d == l
                && **k == Expr::Loc(l)
                && a.count_loc(l) == 0
                && c.count_loc(l) == 0
            {
                continue;
            }
            let reads = match &x.kind {
                StmtKind::Call { .. } => false,
                // A write of its low part (`mov al, 1`: `rax = rax &
                // ~0xff | 1`) keeps the rest, it doesn't use the value.
                StmtKind::Assign(d, e) if *d == l && only_kept(e, l) => false,
                _ => stmt_uses(f, x).contains(&l),
            };
            if reads {
                return true;
            }
            if x.defs().contains(&l) || matches!(x.kind, StmtKind::Call { .. }) {
                open = false;
                break;
            }
        }
        if open {
            for &s in &blk.succs {
                if seen.insert(s) {
                    work.push((s, 0));
                }
            }
        }
    }
    false
}

/// Are statement `j` of block `b` and the next one two writes of `l` on
/// opposite conditions of the same flags, each keeping `l` otherwise (32-bit ARM's
/// `ite eq; moveq r1, #0; andne r1, r2, #1`, lifted `r1 = eq ? 0 : r1;
/// r1 = ne ? r2 & 1 : r1`)? Between them every path writes `l`, and
/// neither reads what was there: Thumb SQLite's `pagerWalFrames` had been
/// taken to read the second result of `walWriteOneFrame`, which became
/// `int64_t`, its high word what r1 held before a call. Change 719,
/// `KIRE_OPPOSITE_WRITES_READ`.
pub fn written_by_opposite_pair(f: &Func, b: usize, j: usize, l: Loc) -> bool {
    if crate::switches::on("KIRE_OPPOSITE_WRITES_READ") {
        return false;
    }
    let cond_write = |s: &Stmt| -> Option<(Cc, Expr)> {
        let StmtKind::Assign(d, Expr::Select(c, a, b)) = &s.kind else {
            return None;
        };
        let Expr::Cond(cc, fl) = &**c else {
            return None;
        };
        (*d == l && **b == Expr::Loc(l) && a.count_loc(l) == 0 && fl.count_loc(l) == 0)
            .then(|| (*cc, (**fl).clone()))
    };
    let stmts = &f.blocks[b].stmts;
    let Some((c1, f1)) = stmts.get(j).and_then(cond_write) else {
        return false;
    };
    // (The second in the same block, or, where the block ends there with
    // a plain jump, first in the one block it goes on to: the instructions
    // of an `ite` split across two (Thumb SQLite's `pagerWalFrames`). The
    // flags are the same on that way.)
    let rest: Vec<&Stmt> = stmts[j + 1..].iter().filter(|s| !matches!(s.kind, StmtKind::Nop)).collect();
    let second = match rest.as_slice() {
        [s, ..] if !matches!(s.kind, StmtKind::Jump(_)) => Some(*s),
        [] | [_] if f.blocks[b].succs.len() == 1 => f.blocks[f.blocks[b].succs[0]]
            .stmts
            .iter()
            .find(|s| !matches!(s.kind, StmtKind::Nop)),
        _ => None,
    };
    second.and_then(cond_write).is_some_and(|(c2, f2)| c2 == c1.negate() && f1 == f2)
}

/// Does `e` read `l` only as the bits a partial write keeps (`l & ~0xff`,
/// with the low bits cleared)?
fn only_kept(e: &Expr, l: Loc) -> bool {
    let all = e.count_loc(l);
    let mut kept = 0;
    e.walk(&mut |x| {
        if let Expr::Bin(BinOp::And, a, m, _) = x
            && **a == Expr::Loc(l)
            && let Expr::Const(m, _) = **m
            && m & 0xff == 0
        {
            kept += 1;
        }
    });
    all > 0 && kept == all
}

/// The names of the parameters passed unchanged to a callee whose
/// parameter has one (`names(callee, k)`): the first call's, each name
/// once.
pub fn param_names(
    f: &Func,
    names: &dyn Fn(&Callee, usize) -> Option<String>,
) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = vec![None; f.params.len()];
    let mut taken: HashSet<String> = HashSet::default();
    let mut visit = |c: &Callee, args: &[Expr], out: &mut Vec<Option<String>>| {
        for (k, a) in args.iter().enumerate() {
            let mut a = a;
            while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = a {
                a = x;
            }
            let Expr::Param(i, _) = a else { continue };
            let i = *i as usize;
            if i >= out.len() || out[i].is_some() {
                continue;
            }
            let Some(n) = names(c, k) else { continue };
            let ok = n.len() >= 2
                && n.len() <= 32
                && n.starts_with(|c: char| c.is_ascii_alphabetic())
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !(n.starts_with('a') && n[1..].chars().all(|c| c.is_ascii_digit()));
            if ok && taken.insert(n.clone()) {
                out[i] = Some(n);
            }
        }
    };
    for b in &f.blocks {
        for st in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &st.kind {
                visit(callee, args, &mut out);
            }
            for e in st.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, args) = x {
                        visit(c, args, &mut out);
                    }
                });
            }
        }
    }
    if out.iter().all(Option::is_none) {
        out.clear();
    }
    out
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
    let (int_regs, _) = super::arg_reg_lists(f.conv);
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

fn args_set(f: &Func, more: bool, fresh: bool, takes: &dyn Fn(u64) -> Option<usize>) -> Vec<(u64, u8)> {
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
        Conv::Aapcs32 => super::arm32::LR,
        Conv::Aapcs64 | Conv::GoArm64 => super::arm64::LR,
        Conv::O32 => super::mips::RA,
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
    matches!(conv, Conv::Aapcs32 | Conv::O32)
        || (conv == Conv::Cdecl32 && !crate::switches::on("KIRE_X86_PAIRS64_OFF"))
}

/// The register holding a 64-bit number's second half after `r` (edx
/// after eax on x86, the next register elsewhere).
pub fn pair_second(conv: Conv, r: u8) -> u8 {
    if conv == Conv::Cdecl32 { super::x86::RDX } else { r + 1 }
}

/// The callee name of a value given back in two registers: printed
/// `{a, b}`.
pub const PAIR: &str = "__pair";

/// 32-bit x86: a 64-bit integer, returned in edx:eax.
pub fn x86_pair64(conv: Conv, t: &super::proto::CType) -> bool {
    conv == Conv::Cdecl32
        && pairs32(conv)
        && t.size == 8
        && !t.is_float()
        && !matches!(t.kind, super::proto::TKind::Aggregate | super::proto::TKind::Pointer)
}

/// What the prototype says the function returns, instead of what
/// `returns` worked out.
pub fn proto_returns(f: &mut Func) {
    use super::proto::TKind;
    let Some(p) = f.proto.clone() else { return };
    make_void(f);
    if p.ret.is_void() {
        return;
    }
    let (ret, fret) = f.ret_regs;
    // ARM's hidden result pointer (x8; r0) comes back nowhere: what is
    // returned is what it points at, whatever the result register holds
    // (`return *a;`, `a` whatever was last in x0). Change 1004,
    // `KIRE_ARM_RESULT_IN_X0`.
    if p.returns_in_memory(f.conv)
        && matches!(f.conv, Conv::Aapcs64 | Conv::Aapcs32)
        && !crate::switches::on("KIRE_ARM_RESULT_IN_X0")
    {
        let full = f.full;
        for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(Expr::Param(0, full)));
            }
        }
        // (A jump on to another that returns so gives its result back.)
        f.returns = Some((Loc::Reg(ret), full));
        return;
    }
    if super::proto::Proto::pair64(f.conv, &p.ret) || x86_pair64(f.conv, &p.ret) {
        pair_return(f);
        return;
    }
    // A C struct in registers (rax:rdx, xmm0, one of each): its bytes
    // written to a variable of its type, which is returned (`result.ptr =
    // p; return result;`).
    if p.ret_struct {
        let regs = part_regs(&p.ret_parts, ret, fret, f.conv == Conv::Aapcs32);
        let places = super::proto::Proto::part_places(f.conv, &p.ret_parts, p.ret.size);
        if !regs.is_empty() && regs.len() == places.len() {
            struct_return(f, &regs, &places, p.ret.size.min(32) as u8);
            return;
        }
    }
    if let Some((a, b)) = pair_locs(&p, ret, fret, f.conv == Conv::Aapcs32) {
        let full = f.full;
        let width = |t: &super::proto::CType| -> u8 {
            match t.size {
                1 | 2 | 4 | 8 => (t.size as u8).min(full),
                _ => full,
            }
        };
        set_returns(f, a, width(&p.ret_parts[0]));
        add_second_return(f, b, width(&p.ret_parts[1]));
        return;
    }
    // (`long double`, on x86-64's x87 stack: change 1045.)
    if p.ret.is_x87(f.conv) {
        let l = Loc::Reg(super::simplify::FPU0);
        f.returns = Some((l, super::simplify::X87_W));
        for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(Expr::Loc(l)));
            }
        }
        return;
    }
    if p.ret.is_float() {
        if let Some(r) = fret {
            // On the x87 stack, a double whatever the type.
            let w = if super::simplify::is_fpu(r) {
                8
            } else {
                p.ret.size.clamp(4, 8) as u8
            };
            set_returns(f, Loc::Reg(r), w);
        }
        return;
    }
    let w = if p.returns_in_memory(f.conv) || p.ret.kind == TKind::Pointer {
        f.full
    } else {
        match p.ret.size {
            1 | 2 | 4 | 8 => (p.ret.size as u8).min(f.full),
            _ => f.full,
        }
    };
    set_returns(f, Loc::Reg(ret), w);
}

/// Two 32-bit halves as one 64-bit number: `first` in the lower register
/// (r0, v0, a2), which holds the high half on a big-endian machine.
pub fn pair_of(big_endian: bool, first: Expr, second: Expr) -> Expr {
    if big_endian {
        Expr::pair(second, first)
    } else {
        Expr::pair(first, second)
    }
}

/// A function returning a 64-bit number in two registers (32-bit ARM's
/// r0:r1, MIPS's v0:v1): each return gives back the two as one.
fn pair_return(f: &mut Func) {
    let r = f.ret_regs.0;
    let (a, b) = (Loc::Reg(r), Loc::Reg(pair_second(f.conv, r)));
    f.returns = Some((a, 4));
    f.returns2 = Some((b, 4));
    let v = pair_of(f.big_endian, Expr::Loc(a), Expr::Loc(b));
    for blk in &mut f.blocks {
        for s in &mut blk.stmts {
            if let StmtKind::Return(None) = s.kind {
                s.kind = StmtKind::Return(Some(v.clone()));
            }
        }
    }
}

/// A call of a function returning a 64-bit number in two registers
/// (32-bit ARM, MIPS): the result in a variable, the registers its
/// halves after (`n = f(); r0 = (int32_t)n; r1 = (int32_t)(n >> 32);`).
pub fn pair_results(f: &mut Func, proto: &dyn Fn(&Callee) -> Option<super::proto::Proto>) {
    if !pairs32(f.conv) {
        return;
    }
    let r = f.ret_regs.0;
    let r2 = pair_second(f.conv, r);
    let big = f.big_endian;
    let mut n = 1;
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            if let StmtKind::Call {
                callee,
                ret: ret @ Some(Loc::Reg(_)),
                ret2,
                tail: false,
                ..
            } = &mut blk.stmts[i].kind
                && *ret == Some(Loc::Reg(r))
                && match proto(callee) {
                    Some(p) => super::proto::Proto::pair64(f.conv, &p.ret) || x86_pair64(f.conv, &p.ret),
                    // (What the analysis found it returns: both, read.)
                    None => {
                        *ret2 == Some(Loc::Reg(r2))
                            && !crate::switches::on("KIRE_PAIR_SUMMARY_OFF")
                    }
                }
            {
                let at = PAIR_LOCALS + 0x10 * n;
                n += 1;
                *ret = Some(Loc::Stack(at, 8));
                *ret2 = None;
                let v = Expr::Loc(Loc::Stack(at, 8));
                let lo = Expr::trunc(v.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
                let (a, b) = if big { (hi, lo) } else { (lo, hi) };
                let addrs = blk.stmts[i].addrs.clone();
                for (k, (reg, e)) in [(r, a), (r2, b)].into_iter().enumerate() {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind: StmtKind::Assign(Loc::Reg(reg), e),
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 2;
            }
            i += 1;
        }
    }
}

/// 32-bit division without a divide instruction (ARMv7-A): the EABI's
/// and libgcc's helpers, the quotient in r0 (and the remainder in r1,
/// `__aeabi_idivmod`), as operators. (Before `pair_results`: what the
/// analysis says of them, r0:r1 read, isn't a 64-bit result.)
pub fn div32_helpers(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) {
    if f.conv != Conv::Aapcs32 || crate::switches::on("KIRE_PAIRS64_OFF") {
        return;
    }
    let words = !crate::switches::on("KIRE_DIV32_HELPERS_OFF");
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            // 32-bit division without a divide instruction (ARMv7-A):
            // the EABI's and libgcc's helpers, the quotient in r0 (and the
            // remainder in r1, `__aeabi_idivmod`), as operators.
            if words
                && let StmtKind::Call {
                    callee,
                    args,
                    tail: false,
                    ..
                } = &blk.stmts[i].kind
                && args.len() == 2
                && args.iter().all(|a| super::simplify::width(a) == 4)
                && let Some(n) = name(callee)
                && let Some((op, rem)) = match n.split('@').next().unwrap_or("") {
                    "__aeabi_idiv" | "__divsi3" => Some((BinOp::SDiv, None)),
                    "__aeabi_uidiv" | "__udivsi3" => Some((BinOp::UDiv, None)),
                    "__modsi3" => Some((BinOp::SRem, None)),
                    "__umodsi3" => Some((BinOp::URem, None)),
                    "__aeabi_idivmod" => Some((BinOp::SDiv, Some(BinOp::SRem))),
                    "__aeabi_uidivmod" => Some((BinOp::UDiv, Some(BinOp::URem))),
                    _ => None,
                }
                && f.conv == Conv::Aapcs32
            {
                let (a, b) = (args[0].clone(), args[1].clone());
                let addrs = blk.stmts[i].addrs.clone();
                // (Both worked out before either register is written: the
                // divisor is r1.)
                let q = Expr::bin(op, a.clone(), b.clone(), 4);
                match rem {
                    None => blk.stmts[i].kind = StmtKind::Assign(Loc::Reg(0), q),
                    Some(rop) => {
                        let tq = Loc::Temp(0x4d30);
                        blk.stmts[i].kind = StmtKind::Assign(tq, q);
                        let new = [
                            StmtKind::Assign(Loc::Reg(1), Expr::bin(rop, a, b, 4)),
                            StmtKind::Assign(Loc::Reg(0), Expr::Loc(tq)),
                        ];
                        for (k, kind) in new.into_iter().enumerate() {
                            blk.stmts.insert(
                                i + 1 + k,
                                Stmt {
                                    kind,
                                    addrs: addrs.clone(),
                                },
                            );
                        }
                        i += 2;
                    }
                }
                i += 1;
                continue;
            }
            i += 1;
        }
    }
}

/// Calls of GCC's 64-bit arithmetic on 32-bit machines (`__divdi3(a,
/// b)`, libgcc's) as the operators they stand for (`a / b`).
pub fn helper_operators(f: &mut Func, name: &dyn Fn(&Callee) -> Option<String>) {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return;
    }
    let big = f.big_endian;
    // (Slots for remainders after those of the calls' results.)
    let mut next = 1 + f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs())
        .filter_map(|l| match l {
            Loc::Stack(o, _) if o >= PAIR_LOCALS => Some((o - PAIR_LOCALS) / 0x10),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    for blk in &mut f.blocks {
        let mut i = 0;
        while i < blk.stmts.len() {
            // MSVC's 64-bit shifts on 32-bit x86 jumped to at the end
            // (`jmp __allshl`): the function's result.
            if let StmtKind::Call {
                callee,
                args,
                tail: true,
                ..
            } = &blk.stmts[i].kind
                && f.conv == Conv::Cdecl32
                && args.is_empty()
                && (f.returns2.is_some()
                    || f.proto.as_ref().is_some_and(|p| x86_pair64(f.conv, &p.ret))
                    || f.proto.is_none() && !crate::switches::on("KIRE_SHIFT_TAIL_BLIND_OFF"))
                && let Some(n) = name(callee)
                && let Some(op) = match n.split('@').next().unwrap_or("").trim_start_matches('_') {
                    "allshl" => Some(BinOp::Shl),
                    "allshr" => Some(BinOp::Sar),
                    "aullshr" => Some(BinOp::Shr),
                    _ => None,
                }
            {
                use super::x86::{RAX, RCX, RDX};
                let v = Expr::bin(
                    op,
                    Expr::pair(Expr::Loc(Loc::Reg(RAX)), Expr::Loc(Loc::Reg(RDX))),
                    Expr::zext(Expr::trunc(Expr::Loc(Loc::Reg(RCX)), 1), 1, 8),
                    8,
                );
                // (Into a slot, the halves in edx:eax for the return, which
                // the prototype's pair makes of them.)
                let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                next += 1;
                let w = Expr::Loc(at);
                let lo = Expr::trunc(w.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, w, Expr::Const(32, 8), 8), 4);
                let addrs = blk.stmts[i].addrs.clone();
                blk.stmts[i].kind = StmtKind::Assign(at, v);
                for (k, kind) in [
                    StmtKind::Assign(Loc::Reg(RAX), lo),
                    StmtKind::Assign(Loc::Reg(RDX), hi),
                    StmtKind::Return(None),
                ]
                .into_iter()
                .enumerate()
                {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind,
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 4;
                continue;
            }
            let StmtKind::Call {
                callee,
                ret: Some(l),
                args,
                tail: false,
                ..
            } = &blk.stmts[i].kind
            else {
                i += 1;
                continue;
            };
            // MSVC's 64-bit shifts on 32-bit x86, edx:eax by cl (no
            // arguments on the stack): `x << k`.
            if f.conv == Conv::Cdecl32
                && args.is_empty()
                && let Some(n) = name(callee)
                && let Some(op) = match n.split('@').next().unwrap_or("").trim_start_matches('_') {
                    "allshl" => Some(BinOp::Shl),
                    "allshr" => Some(BinOp::Sar),
                    "aullshr" => Some(BinOp::Shr),
                    _ => None,
                }
            {
                use super::x86::{RAX, RCX, RDX};
                let l = *l;
                let v = Expr::bin(
                    op,
                    Expr::pair(Expr::Loc(Loc::Reg(RAX)), Expr::Loc(Loc::Reg(RDX))),
                    Expr::zext(Expr::trunc(Expr::Loc(Loc::Reg(RCX)), 1), 1, 8),
                    8,
                );
                let addrs = blk.stmts[i].addrs.clone();
                if matches!(l, Loc::Stack(..)) {
                    // (`pair_results` gave it a slot, the halves after.)
                    blk.stmts[i].kind = StmtKind::Assign(l, v);
                } else {
                    let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                    next += 1;
                    let w = Expr::Loc(at);
                    let lo = Expr::trunc(w.clone(), 4);
                    let hi = Expr::trunc(Expr::bin(BinOp::Shr, w, Expr::Const(32, 8), 8), 4);
                    blk.stmts[i].kind = StmtKind::Assign(at, v);
                    for (k, kind) in [StmtKind::Assign(Loc::Reg(RAX), lo), StmtKind::Assign(Loc::Reg(RDX), hi)]
                        .into_iter()
                        .enumerate()
                    {
                        blk.stmts.insert(
                            i + 1 + k,
                            Stmt {
                                kind,
                                addrs: addrs.clone(),
                            },
                        );
                    }
                    i += 2;
                }
                i += 1;
                continue;
            }
            // (32-bit x86: the two 64-bit operands as the words pushed
            // where they weren't joined, `(a, lo, hi)`; words past them
            // aren't the helper's, which takes 16 bytes off. MSVC's named
            // by their code without a PDB, 439.)
            let joined: Vec<Expr>;
            let args: &Vec<Expr> = if f.conv == Conv::Cdecl32
                && args.len() > 2
                && !crate::switches::on("KIRE_PAIR_WORDS_OFF")
            {
                let mut ops = Vec::new();
                let mut k = 0;
                while ops.len() < 2 && k < args.len() {
                    if super::simplify::width(&args[k]) == 8 {
                        ops.push(args[k].clone());
                        k += 1;
                    } else if k + 1 < args.len()
                        && super::simplify::width(&args[k]) <= 4
                        && super::simplify::width(&args[k + 1]) <= 4
                    {
                        ops.push(Expr::pair(args[k].clone(), args[k + 1].clone()));
                        k += 2;
                    } else {
                        break;
                    }
                }
                joined = ops;
                &joined
            } else {
                args
            };
            if args.len() != 2 || super::simplify::width(&args[0]) != 8 {
                i += 1;
                continue;
            }
            let Some(n) = name(callee) else {
                i += 1;
                continue;
            };
            // (32-bit Windows: MinGW's names keep the C underscore,
            // `___divdi3`.)
            let base = n.split('@').next().unwrap_or("");
            let base = match base.strip_prefix('_') {
                Some(b) if f.conv == Conv::Cdecl32 && b.starts_with("__") => b,
                _ => base,
            };
            // (MSVC's, `__alldiv` or `_alldiv`.)
            let msvc = if f.conv == Conv::Cdecl32 { base.trim_start_matches('_') } else { "" };
            let (op, rem) = match msvc {
                "alldiv" => (BinOp::SDiv, None),
                "aulldiv" => (BinOp::UDiv, None),
                "allrem" => (BinOp::SRem, None),
                "aullrem" => (BinOp::URem, None),
                "allmul" => (BinOp::Mul, None),
                "alldvrm" => (BinOp::SDiv, Some(BinOp::SRem)),
                "aulldvrm" => (BinOp::UDiv, Some(BinOp::URem)),
                _ => match base {
                "__divdi3" => (BinOp::SDiv, None),
                "__moddi3" => (BinOp::SRem, None),
                "__udivdi3" => (BinOp::UDiv, None),
                "__umoddi3" => (BinOp::URem, None),
                "__muldi3" | "__aeabi_lmul" => (BinOp::Mul, None),
                "__ashldi3" | "__aeabi_llsl" => (BinOp::Shl, None),
                "__ashrdi3" | "__aeabi_lasr" => (BinOp::Sar, None),
                "__lshrdi3" | "__aeabi_llsr" => (BinOp::Shr, None),
                // (The remainder in r2:r3, the quotient in r0:r1.)
                "__aeabi_ldivmod" => (BinOp::SDiv, Some(BinOp::SRem)),
                "__aeabi_uldivmod" => (BinOp::UDiv, Some(BinOp::URem)),
                _ => {
                    i += 1;
                    continue;
                }
                },
            };
            let shift = matches!(op, BinOp::Shl | BinOp::Sar | BinOp::Shr);
            if !shift && super::simplify::width(&args[1]) != 8 {
                i += 1;
                continue;
            }
            let (a, b, l) = (args[0].clone(), args[1].clone(), *l);
            let addrs = blk.stmts[i].addrs.clone();
            blk.stmts[i].kind = StmtKind::Assign(l, Expr::bin(op, a.clone(), b.clone(), 8));
            if let Some(rop) = rem {
                // (Into a slot of its own first: the registers it is put in
                // are the divisor's.)
                let at = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
                next += 1;
                let v = Expr::Loc(at);
                let lo = Expr::trunc(v.clone(), 4);
                let hi = Expr::trunc(Expr::bin(BinOp::Shr, v, Expr::Const(32, 8), 8), 4);
                let (x, y) = if big { (hi, lo) } else { (lo, hi) };
                // (The remainder's registers: r2:r3, x86's ebx:ecx.)
                let (rx, ry) = if f.conv == Conv::Cdecl32 {
                    (super::x86::RCX, super::x86::RBX)
                } else {
                    (2, 3)
                };
                let new = [
                    StmtKind::Assign(at, Expr::bin(rop, a, b, 8)),
                    StmtKind::Assign(Loc::Reg(rx), x),
                    StmtKind::Assign(Loc::Reg(ry), y),
                ];
                for (k, kind) in new.into_iter().enumerate() {
                    blk.stmts.insert(
                        i + 1 + k,
                        Stmt {
                            kind,
                            addrs: addrs.clone(),
                        },
                    );
                }
                i += 3;
            }
            i += 1;
        }
    }
}

/// Where the decompiler keeps the 64-bit results of calls that return
/// them in two registers (`pair_results`).
pub const PAIR_LOCALS: i64 = 0x5800_0000;

/// The width a parameter of this type has in its register or slot.
fn param_width(t: &super::proto::CType, full: u8) -> u8 {
    use super::proto::TKind;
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
fn reaches(f: &Func, b: usize, i: usize, l: Loc) -> bool {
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
                    && matches!(f.returns, Some((Loc::Reg(r), _)) if r == super::simplify::FPU0) =>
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

fn check_arg(
    c: &Callee,
    k: usize,
    a: &Expr,
    me: &Expr,
    narrow: &mut Option<u8>,
    wide: &mut bool,
    arg_width: &dyn Fn(&Callee, usize) -> Option<u8>,
) {
    if a == me
        && let Some(w) = arg_width(c, k).filter(|w| *w <= 4)
    {
        *narrow = Some(narrow.map_or(w, |n| n.max(w)));
    } else {
        check_param(a, me, narrow, wide, arg_width);
    }
}

fn check_param(
    e: &Expr,
    me: &Expr,
    narrow: &mut Option<u8>,
    wide: &mut bool,
    arg_width: &dyn Fn(&Callee, usize) -> Option<u8>,
) {
    match e {
        Expr::Trunc(p, w) if **p == *me => {
            *narrow = Some(narrow.map_or(*w, |n| n.max(*w)));
        }
        x if x == me => *wide = true,
        Expr::Call(c, args) => {
            if let Callee::Ptr(p) = &**c {
                check_param(p, me, narrow, wide, arg_width);
            }
            for (k, a) in args.iter().enumerate() {
                check_arg(c, k, a, me, narrow, wide, arg_width);
            }
        }
        _ => {
            for c in e.children() {
                check_param(c, me, narrow, wide, arg_width);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Propagation and dead code
// ---------------------------------------------------------------------------

/// Substitute values into the places they are used and drop what is
/// never used. Repeats until nothing changes.
pub fn propagate(f: &mut Func) {
    for _ in 0..40 {
        let mut changed = false;
        changed |= dead_code(f);
        changed |= forward(f);
        if !crate::switches::on("KIRE_NO_SSA") {
            changed |= super::ssa::forward_across(f);
            changed |= super::ssa::constants_across(f);
        }
        changed |= copies(f);
        changed |= pairs_through_defs(f);
        changed |= pair_vars(f);
        changed |= pair_stores_and_args(f);
        changed |= unaligned_stores(f);
        changed |= flags_across(f);
        changed |= flags_joined(f);
        if !crate::switches::on("KIRE_NO_SSA") {
            changed |= super::ssa::dead_across(f);
        }
        f.simplify_all();
        if !changed {
            break;
        }
    }
    flags_webs(f);
    dead_code(f);
}

/// Blocks something executes (reached from the entry or another entry of
/// the function: landing pads, other entry points), and those entries.
pub(super) fn executed(f: &Func) -> (Vec<bool>, Vec<bool>) {
    let n = f.blocks.len();
    let mut live = vec![false; n];
    let mut roots = vec![false; n];
    let mut from = vec![0];
    from.extend(
        f.entry_notes
            .keys()
            .chain(f.entry_seeds.keys())
            .filter_map(|a| f.index_of(*a)),
    );
    for r in from {
        if r < n {
            roots[r] = true;
            for b in f.rpo_from(r) {
                live[b] = true;
            }
        }
    }
    (live, roots)
}

/// Where the flags statement `sj` of block `bj` reads come from, on every
/// path to it: the statements that set them, and the statements the paths
/// pass over on the way (block, from, to). None when a path starts at an
/// entry of the function without setting them.
type FlagsReach = (Vec<(usize, usize)>, Vec<(usize, usize, usize)>);

fn flags_reach(
    f: &Func,
    live: &[bool],
    roots: &[bool],
    bj: usize,
    sj: usize,
) -> Option<FlagsReach> {
    let sets = |s: &Stmt| s.defs().contains(&Loc::Flags);
    let b = &f.blocks[bj];
    if let Some(k) = b.stmts[..sj].iter().rposition(sets) {
        return Some((vec![(bj, k)], vec![(bj, k + 1, sj)]));
    }
    let mut defs = Vec::new();
    let mut segs = vec![(bj, 0, sj)];
    let mut seen = vec![false; f.blocks.len()];
    let mut work = vec![bj];
    while let Some(x) = work.pop() {
        if roots[x] {
            return None;
        }
        let preds: Vec<usize> = f.blocks[x]
            .preds
            .iter()
            .copied()
            .filter(|&p| live[p])
            .collect();
        if preds.is_empty() {
            return None;
        }
        for p in preds {
            if std::mem::replace(&mut seen[p], true) {
                continue;
            }
            let pb = &f.blocks[p];
            match pb.stmts.iter().rposition(sets) {
                Some(k) => {
                    defs.push((p, k));
                    segs.push((p, k + 1, pb.stmts.len()));
                }
                None => {
                    segs.push((p, 0, pb.stmts.len()));
                    work.push(p);
                }
            }
        }
    }
    Some((defs, segs))
}

/// The same compare on every path to a branch (`flags = esi - 13` before
/// each jump back to the loop's test), with what it compares unchanged
/// since: the compare at the branch.
fn flags_joined(f: &mut Func) -> bool {
    let (live, roots) = executed(f);
    let mut plan: Vec<(usize, usize, Expr)> = Vec::new();
    for bj in 0..f.blocks.len() {
        if !live[bj] {
            continue;
        }
        for sj in 0..f.blocks[bj].stmts.len() {
            let st = &f.blocks[bj].stmts[sj];
            if matches!(st.kind, StmtKind::Asm { .. }) || count_uses(st, Loc::Flags) == 0 {
                continue;
            }
            let Some((defs, segs)) = flags_reach(f, &live, &roots, bj, sj) else {
                continue;
            };
            // (One compare in the same block: `forward`'s.)
            if defs.len() == 1 && defs[0].0 == bj {
                continue;
            }
            let mut e: Option<&Expr> = None;
            let same = defs.iter().all(|&(b, s)| match &f.blocks[b].stmts[s].kind {
                StmtKind::Assign(Loc::Flags, x @ Expr::Flags(..)) => {
                    let ok = e.is_none_or(|y| y == x);
                    e = Some(x);
                    ok
                }
                _ => false,
            });
            let Some(e) = e.filter(|e| same && small_compare(e)) else {
                continue;
            };
            let mut reads = Vec::new();
            e.reads(&mut reads);
            let mem = e.reads_memory();
            let clean = segs.iter().all(|&(b, from, to)| {
                f.blocks[b].stmts[from..to].iter().all(|s| {
                    let d = s.defs();
                    !reads.iter().any(|r| d.contains(r))
                        && !(mem && (s.is_barrier() || s.has_side_effect()) && !store_misses(s, e))
                })
            });
            if clean {
                plan.push((bj, sj, e.clone()));
            }
        }
    }
    let changed = !plan.is_empty();
    for (b, s, e) in plan {
        f.blocks[b].stmts[s].map_exprs(&mut |x| x.subst(Loc::Flags, &e));
    }
    changed
}

/// Flags that stay apart from the branches reading them (the register they
/// test changes in between: `test eax, eax; mov eax, 0; jne`; a compare on
/// each path to a branch; one compare read by two conditional moves) are
/// the condition itself, a boolean (`flags = eax_10 != 0; ... if
/// (flags)`), where every read of them takes the same condition or its
/// opposite (`!flags`). The compares and the reads they reach are joined
/// into webs; each web is changed whole or not at all.
pub fn flags_webs(f: &mut Func) {
    use super::simplify::simplify;
    let (live, roots) = executed(f);
    // Union-find over the compares (by statement) and the reads.
    let mut ids: HashMap<(bool, usize, usize), usize> = HashMap::default();
    let mut parent: Vec<usize> = Vec::new();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let mut id = |k: (bool, usize, usize), parent: &mut Vec<usize>| -> usize {
        *ids.entry(k).or_insert_with(|| {
            parent.push(parent.len());
            parent.len() - 1
        })
    };
    let mut bad: HashSet<usize> = HashSet::default();
    let mut reads: Vec<(usize, usize, usize)> = Vec::new();
    for bj in 0..f.blocks.len() {
        if !live[bj] {
            continue;
        }
        for sj in 0..f.blocks[bj].stmts.len() {
            let st = &f.blocks[bj].stmts[sj];
            if count_uses(st, Loc::Flags) == 0 {
                continue;
            }
            let u = id((false, bj, sj), &mut parent);
            reads.push((u, bj, sj));
            match flags_reach(f, &live, &roots, bj, sj) {
                Some((defs, _)) => {
                    for (b, s) in defs {
                        let d = id((true, b, s), &mut parent);
                        let (x, y) = (find(&mut parent, u), find(&mut parent, d));
                        parent[x] = y;
                    }
                }
                None => {
                    bad.insert(u);
                }
            }
        }
    }
    let n = parent.len();
    // A web: its compares and its reads, by (block, statement).
    type Web = (Vec<(usize, usize)>, Vec<(usize, usize)>);
    let mut webs: HashMap<usize, Web> = HashMap::default();
    let mut is_bad: HashSet<usize> = HashSet::default();
    let keys: Vec<((bool, usize, usize), usize)> = ids.iter().map(|(k, v)| (*k, *v)).collect();
    for ((def, b, s), i) in keys {
        let r = find(&mut parent, i);
        if bad.contains(&i) {
            is_bad.insert(r);
        }
        let w = webs.entry(r).or_default();
        if def {
            w.0.push((b, s))
        } else {
            w.1.push((b, s))
        }
    }
    debug_assert!(n == parent.len());
    // In the order of the code (the first read's condition is the one
    // kept).
    let mut webs: Vec<(usize, Web)> = webs.into_iter().collect();
    for (_, (d, u)) in &mut webs {
        d.sort_unstable();
        u.sort_unstable();
    }
    webs.sort_unstable_by_key(|w| w.1.1.first().copied());
    for (r, (defs, uses)) in webs {
        if is_bad.contains(&r) || defs.is_empty() {
            continue;
        }
        // Every compare a compare of its own (or a choice of two: 32-bit
        // ARM's conditional compare); no read sets flags itself (`adc`).
        let choice = |e: &Expr| {
            matches!(e, Expr::Select(_, x, y)
                if matches!(**x, Expr::Flags(..)) && matches!(**y, Expr::Flags(..)))
                && !crate::switches::on("KIRE_ARM32_COND_FLAGS_OFF")
        };
        if defs.iter().any(|&(b, s)| match &f.blocks[b].stmts[s].kind {
            StmtKind::Assign(Loc::Flags, Expr::Flags(..)) => false,
            StmtKind::Assign(Loc::Flags, e) => !choice(e),
            _ => true,
        }) || uses.iter().any(|&(b, s)| {
            let st = &f.blocks[b].stmts[s];
            // (A call reads its arguments before it changes the flags.)
            matches!(
                st.kind,
                StmtKind::Asm { .. } | StmtKind::Assign(Loc::Flags, _)
            )
        }) {
            continue;
        }
        // The condition every read takes (or its opposite).
        let mut cc: Option<Cc> = None;
        let mut ok = true;
        for &(b, s) in &uses {
            let st = &f.blocks[b].stmts[s];
            let mut conds = 0;
            for x in st.exprs() {
                x.walk(&mut |y| {
                    if let Expr::Cond(c, a) = y
                        && **a == Expr::Loc(Loc::Flags)
                    {
                        conds += 1;
                        match cc {
                            None => cc = Some(*c),
                            Some(k) if k == *c || k.negate() == *c => {}
                            Some(_) => ok = false,
                        }
                    }
                });
            }
            if conds != count_uses(st, Loc::Flags) {
                ok = false;
            }
        }
        // (Or the same conditions of them together, `jne L; jp L` joined:
        // `while (y != z)` of floats, whose compare is before the copy of
        // one to the other. Change 1041, `KIRE_FLAGS_JOINED_KEPT`.)
        if !ok && !crate::switches::on("KIRE_FLAGS_JOINED_KEPT") {
            if let Some((test, bools)) = conditions_together(f, &defs, &uses) {
                for (&(b, s), c) in defs.iter().zip(bools) {
                    f.blocks[b].stmts[s].kind = StmtKind::Assign(Loc::Flags, c);
                }
                for &(b, s) in &uses {
                    f.blocks[b].stmts[s].map_exprs(&mut |x| x.map(&mut |y| if y == test { Expr::Loc(Loc::Flags) } else { y }));
                }
            }
            continue;
        }
        let Some(cc) = cc.filter(|_| ok) else {
            continue;
        };
        let bools: Option<Vec<Expr>> = defs
            .iter()
            .map(|&(b, s)| {
                let StmtKind::Assign(_, e) = &f.blocks[b].stmts[s].kind else {
                    return None;
                };
                let c = simplify(Expr::Cond(cc, Box::new(e.clone())));
                (!matches!(c, Expr::Cond(..))).then_some(c)
            })
            .collect();
        let Some(bools) = bools else {
            continue;
        };
        for (&(b, s), c) in defs.iter().zip(bools) {
            f.blocks[b].stmts[s].kind = StmtKind::Assign(Loc::Flags, c);
        }
        for &(b, s) in &uses {
            f.blocks[b].stmts[s].map_exprs(&mut |x| {
                x.map(&mut |y| match y {
                    Expr::Cond(c, a) if *a == Expr::Loc(Loc::Flags) => {
                        if c == cc {
                            Expr::Loc(Loc::Flags)
                        } else {
                            Expr::LNot(Box::new(Expr::Loc(Loc::Flags)))
                        }
                    }
                    y => y,
                })
            });
        }
    }
}

/// The one condition, made of several read off the flags, that every read
/// of a web of flags takes, and what it is of each compare (`flags_webs`).
fn conditions_together(f: &Func, defs: &[(usize, usize)], uses: &[(usize, usize)]) -> Option<(Expr, Vec<Expr>)> {
    fn only_flags(e: &Expr) -> bool {
        match e {
            Expr::Cond(_, a) => **a == Expr::Loc(Loc::Flags),
            Expr::LNot(x) => only_flags(x),
            Expr::LAnd(x, y) | Expr::LOr(x, y) => only_flags(x) && only_flags(y),
            _ => false,
        }
    }
    // The largest such in an expression; false: the flags read otherwise.
    fn see(e: &Expr, test: &mut Option<Expr>) -> bool {
        if only_flags(e) {
            return match test {
                Some(t) => t == e,
                None => {
                    *test = Some(e.clone());
                    true
                }
            };
        }
        *e != Expr::Loc(Loc::Flags) && e.children().into_iter().all(|c| see(c, test))
    }
    let mut test = None;
    for &(b, s) in uses {
        if !f.blocks[b].stmts[s].exprs().into_iter().all(|e| see(e, &mut test)) {
            return None;
        }
    }
    let test = test?;
    let bools: Option<Vec<Expr>> = defs
        .iter()
        .map(|&(b, s)| {
            let StmtKind::Assign(_, e) = &f.blocks[b].stmts[s].kind else { return None };
            let c = simplify(test.clone().subst(Loc::Flags, e));
            let mut left = false;
            c.walk(&mut |x| left |= matches!(x, Expr::Cond(..) | Expr::Flags(..)));
            (!left && c.is_condition()).then_some(c)
        })
        .collect();
    Some((test, bools?))
}

pub(crate) fn substitutable(l: Loc) -> bool {
    matches!(l, Loc::Reg(_) | Loc::Flags | Loc::Stack(..) | Loc::Temp(_))
}

/// Is `l`, or a stack slot overlapping it, among the live locations?
fn live_overlaps(live: &HashSet<Loc>, l: Loc) -> bool {
    if live.contains(&l) {
        return true;
    }
    let Loc::Stack(o, w) = l else {
        return false;
    };
    let end = o + w.max(1) as i64;
    live.iter()
        .any(|x| matches!(*x, Loc::Stack(p, v) if p < end && o < p + v.max(1) as i64))
}

/// Remove assignments whose value is never read.
fn dead_code(f: &mut Func) -> bool {
    let (live_in, live_out) = liveness(f);
    let mut changed = false;
    let returns = f.returns;
    let returns2 = f.returns2;
    // Calls a landing pad protects: what the pad reads is live there.
    let mut pad_needs: HashMap<u64, HashSet<Loc>> = HashMap::default();
    for (&pad, &p) in &f.entry_seeds {
        if let Some(pi) = f.index_of(pad) {
            pad_needs
                .entry(p)
                .or_default()
                .extend(live_in[pi].iter().copied());
        }
    }
    for (i, b) in f.blocks.iter_mut().enumerate() {
        let mut live: HashSet<Loc> = live_out[i].clone();
        for s in b.stmts.iter_mut().rev() {
            if matches!(s.kind, StmtKind::Call { .. }) {
                for a in &s.addrs {
                    if let Some(n) = pad_needs.get(a) {
                        live.extend(n.iter().copied());
                    }
                }
            }
            let defs = s.defs();
            match &mut s.kind {
                // Drop no-op self-assignments (`x = x`, `*p = *p`).
                StmtKind::Assign(l, Expr::Loc(r)) if l == r => {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                StmtKind::Store(a, Expr::Load(b, lw, _), sw)
                    if *a == **b && lw == sw && !a.has_call() =>
                {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                // (A stack slot is read when any part of it is: `mov dword
                // [rsp], -6` for an argument read as 8 bytes.)
                StmtKind::Assign(l, e) if !live_overlaps(&live, *l) && !e.has_call() => {
                    s.kind = StmtKind::Nop;
                    changed = true;
                    continue;
                }
                StmtKind::Call { ret, ret2, .. } => {
                    // (Three or four numbers of a struct in two halves: any
                    // of them read. Change 1004.)
                    let read = |l: &Loc| match l {
                        Loc::Stack(o, _) if *o >= STRUCT_LOCALS => live_overlaps(&live, *l),
                        l => live.contains(l),
                    };
                    if let Some(r) = *ret
                        && !read(&r)
                    {
                        *ret = None;
                    }
                    if let Some(r) = *ret2
                        && !read(&r)
                    {
                        *ret2 = None;
                    }
                }
                _ => {}
            }
            for d in defs {
                live.remove(&d);
            }
            let mut u = s.uses();
            if let StmtKind::Return(None) = s.kind
                && let Some((l, _)) = returns
            {
                u.push(l);
                u.extend(returns2.map(|r| r.0));
            }
            live.extend(u);
        }
    }
    changed
}

/// Variables only the low byte (or two) of which is read: what is put
/// there is all of them, `r13d = x == 1`, not `r13d & 0xffffff00 |
/// (uint8_t)(x == 1)` (`sete r13b`, whose upper bytes nothing reads: GCC
/// keeps a `bool` so across blocks). Change 1041,
/// `KIRE_LOW_BYTES_INSERTED`.
pub fn low_bytes(f: &mut Func) {
    if crate::switches::on("KIRE_LOW_BYTES_INSERTED") {
        return;
    }
    for n in [1u8, 2] {
        low_bytes_of(f, n);
    }
}

fn low_bytes_of(f: &mut Func, n: u8) {
    let mask = (1u64 << (8 * n)) - 1;
    // `rest | (value of n bytes)`, the rest's low bytes zero: the value.
    fn inserted(e: &Expr, mask: u64) -> Option<&Expr> {
        let Expr::Bin(BinOp::Or, x, y, _) = e else { return None };
        let rest = |e: &Expr| matches!(e, Expr::Bin(BinOp::And, _, m, _) if matches!(**m, Expr::Const(m, _) if m & mask == 0));
        match (rest(x), rest(y)) {
            (true, false) => Some(y),
            (false, true) => Some(x),
            _ => None,
        }
    }
    let mut any = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for e in s.exprs() {
            e.walk(&mut |x| any |= inserted(x, mask).is_some());
        }
    }
    if !any {
        return;
    }
    // The variables read further up than that.
    fn read(e: &Expr, low: bool, n: u8, wide: &mut HashSet<Loc>) {
        match e {
            Expr::Loc(l) => {
                if !low {
                    wide.insert(*l);
                }
            }
            Expr::Trunc(x, w) => read(x, low || *w <= n, n, wide),
            Expr::Zext(x, w, _) | Expr::Sext(x, w, _) if *w <= n => read(x, true, n, wide),
            Expr::Zext(x, ..) | Expr::Sext(x, ..) => read(x, low, n, wide),
            Expr::Bin(BinOp::And, x, m, _) if matches!(**m, Expr::Const(m, _) if m < 1 << (8 * n)) => {
                read(x, true, n, wide)
            }
            Expr::Bin(BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Add | BinOp::Sub | BinOp::Mul, x, y, _) => {
                read(x, low, n, wide);
                read(y, low, n, wide);
            }
            Expr::Bin(BinOp::Shl, x, k, _) => {
                read(x, low, n, wide);
                read(k, false, n, wide);
            }
            Expr::Not(x, _) | Expr::Neg(x, _) => read(x, low, n, wide),
            Expr::Select(c, x, y) => {
                read(c, false, n, wide);
                read(x, low, n, wide);
                read(y, low, n, wide);
            }
            e => {
                for c in e.children() {
                    read(c, false, n, wide);
                }
            }
        }
    }
    let ok = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if !super::simplify::is_vec(*r) && !super::simplify::is_fpu(*r));
    let mut wide: HashSet<Loc> = HashSet::default();
    loop {
        let before = wide.len();
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(l, e) = &s.kind {
                read(e, ok(l) && !wide.contains(l), n, &mut wide);
                continue;
            }
            let exprs = s.exprs();
            let mut said = Vec::new();
            for e in &exprs {
                e.reads(&mut said);
                read(e, false, n, &mut wide);
            }
            // (What an `asm` or a call reads otherwise.)
            wide.extend(s.uses().into_iter().filter(|l| !said.contains(l)));
        }
        if wide.len() == before {
            break;
        }
    }
    let returned: Vec<Loc> = f.returns.iter().chain(&f.returns2).map(|r| r.0).collect();
    let implicit = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s.kind, StmtKind::Return(None)));
    // A value of whose low bytes alone something is made.
    fn low_of(e: Expr, mask: u64) -> Expr {
        if let Some(v) = inserted(&e, mask) {
            return low_of(v.clone(), mask);
        }
        match e {
            Expr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor), x, y, w) => {
                Expr::Bin(op, Box::new(low_of(*x, mask)), Box::new(low_of(*y, mask)), w)
            }
            Expr::Select(c, x, y) => Expr::Select(c, Box::new(low_of(*x, mask)), Box::new(low_of(*y, mask))),
            Expr::Zext(x, w, to) => Expr::Zext(Box::new(low_of(*x, mask)), w, to),
            Expr::Sext(x, w, to) => Expr::Sext(Box::new(low_of(*x, mask)), w, to),
            Expr::Trunc(x, w) => Expr::Trunc(Box::new(low_of(*x, mask)), w),
            e => e,
        }
    }
    for s in f.all_stmts_mut() {
        if let StmtKind::Assign(l, e) = &mut s.kind
            && ok(l)
            && !wide.contains(l)
            && !(implicit && returned.contains(l))
        {
            let mut has = false;
            e.walk(&mut |x| has |= inserted(x, mask).is_some());
            if has {
                let old = std::mem::replace(e, Expr::Const(0, 1));
                *e = simplify(low_of(old, mask));
            }
        }
    }
}

/// Within a block: a value used once is moved into its use; constants and
/// copies go to every use.
fn forward(f: &mut Func) -> bool {
    let (_, live_out) = liveness(f);
    let mut changed = false;
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        let mut i = 0;
        while i < b.stmts.len() {
            let StmtKind::Assign(l, e) = &b.stmts[i].kind else {
                i += 1;
                continue;
            };
            let (l, e) = (*l, e.clone());
            if !substitutable(l) {
                i += 1;
                continue;
            }
            let mut reads = Vec::new();
            e.reads(&mut reads);
            // (Each once: `test r14d, r14d; mov r14, rax; je` with rax =
            // r14 - 1 reads r14 twice, and the step was undone twice below:
            // clang's `while (count--)` ended one turn late, Redis's
            // `sdsfreesplitres`. Change 1040, `KIRE_STEP_UNDONE_TWICE`.)
            if !crate::switches::on("KIRE_STEP_UNDONE_TWICE") {
                reads.sort();
                reads.dedup();
            }
            // Uses after i, up to a redefinition.
            let mut uses = Vec::new();
            let mut redefined = false;
            for (j, s) in b.stmts.iter().enumerate().skip(i + 1) {
                let n = count_uses(s, l);
                if n > 0 {
                    uses.push((j, n));
                }
                if s.defs().contains(&l) {
                    redefined = true;
                    break;
                }
            }
            let escapes = !redefined && live_out[bi].contains(&l);
            let total: usize = uses.iter().map(|u| u.1).sum();
            let copyable = e.is_simple()
                || (matches!(e, Expr::Loc(_)) && !reads.contains(&l))
                || (l == Loc::Flags && small_compare(&e));
            // The value as it reads at `upto`: nothing between changes what
            // it reads, but flags may follow a register stepped by a
            // constant (`cmp byte [rsi+1], 0x2f; lea rsi, [rsi+1]; je`: the
            // compare is on `rsi` as it is now, less one).
            let value_at = |upto: usize| -> Option<Expr> {
                let mut cur = e.clone();
                for s in &b.stmts[i + 1..upto] {
                    let d = s.defs();
                    for r in reads.iter().filter(|r| d.contains(r)) {
                        let stepped = match &s.kind {
                            StmtKind::Assign(
                                x,
                                Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, c, w),
                            ) if x == r
                                && l == Loc::Flags
                                && **a == Expr::Loc(*r)
                                && matches!(**c, Expr::Const(..)) =>
                            {
                                let back = if *op == BinOp::Add {
                                    BinOp::Sub
                                } else {
                                    BinOp::Add
                                };
                                Some(Expr::bin(back, Expr::Loc(*r), (**c).clone(), *w))
                            }
                            _ => None,
                        };
                        let prev = stepped?;
                        cur = super::simplify::simplify(cur.subst(*r, &prev));
                    }
                    if (e.reads_memory() || e.has_call())
                        && s.is_barrier()
                        && !(!e.has_call() && store_misses(s, &e))
                    {
                        return None;
                    }
                    if e.has_call() && s.has_side_effect() {
                        return None;
                    }
                }
                Some(cur)
            };
            let values: Vec<Option<Expr>> = uses.iter().map(|&(j, _)| value_at(j)).collect();
            let oks: Vec<bool> = values.iter().map(Option::is_some).collect();
            if copyable && !uses.is_empty() {
                // Substitute into every use it can reach unchanged.
                let mut done_all = true;
                let mut moved = false;
                for (k, &(j, _)) in uses.iter().enumerate() {
                    if oks[k] && !matches!(b.stmts[j].kind, StmtKind::Asm { .. }) {
                        let with = values[k].clone().unwrap_or_else(|| e.clone());
                        b.stmts[j].map_exprs(&mut |x| x.subst(l, &with));
                        moved = true;
                    } else {
                        done_all = false;
                    }
                }
                if moved {
                    changed = true;
                }
                if done_all && !escapes {
                    let addrs = std::mem::take(&mut b.stmts[i].addrs);
                    if let Some(&(j, _)) = uses.first() {
                        b.stmts[j].addrs.extend(addrs);
                    }
                    b.stmts[i].kind = StmtKind::Nop;
                }
                i += 1;
                continue;
            }
            // `test r, r` after `r = x & 4`: reads `r` twice, but as one
            // value (`x & 4` against itself is `x & 4`).
            let tested = uses.len() == 1
                && total == 2
                && matches!(&b.stmts[uses[0].0].kind,
                    StmtKind::Assign(Loc::Flags, Expr::Flags(FlagOp::Logic, x, y, _))
                        if x == y && x.count_loc(l) == 1 && x.is_simple());
            if (total == 1 || tested) && !escapes {
                let j = uses[0].0;
                if oks[0]
                    && !matches!(b.stmts[j].kind, StmtKind::Asm { .. })
                    && !too_deep(&e, &b.stmts[j])
                {
                    let with = values[0].clone().unwrap_or_else(|| e.clone());
                    b.stmts[j].map_exprs(&mut |x| x.subst(l, &with));
                    let addrs = std::mem::take(&mut b.stmts[i].addrs);
                    b.stmts[j].addrs.splice(0..0, addrs);
                    b.stmts[i].kind = StmtKind::Nop;
                    changed = true;
                }
            }
            i += 1;
        }
    }
    changed
}

/// A store that can't change what `e` reads: every load in `e` and the
/// store at the same base, at offsets that don't overlap (`p->a = 0`
/// between reading `p->b` and testing it).
fn store_misses(s: &Stmt, e: &Expr) -> bool {
    let StmtKind::Store(a, _, w) = &s.kind else {
        return false;
    };
    let split = |a: &Expr| -> (Expr, i64) {
        match a {
            Expr::Bin(BinOp::Add, x, c, _) => match **c {
                Expr::Const(v, cw) => ((**x).clone(), super::ir::sign_extend(v, cw)),
                _ => (a.clone(), 0),
            },
            a => (a.clone(), 0),
        }
    };
    let (sb, so) = split(a);
    // (Globals: at addresses of their own, `g.a = x` between reading
    // `g.b` and testing it.)
    let absolute = |b: &Expr, o: i64| match b {
        Expr::Global(g) => Some(*g as i64 + o),
        _ => None,
    };
    if !matches!(sb, Expr::Loc(_) | Expr::Param(..) | Expr::Global(_)) {
        return false;
    }
    let mut ok = true;
    e.walk(&mut |x| {
        if let Expr::Load(la, lw, _) = x {
            let (lb, lo) = split(la);
            let apart = |x: i64, y: i64| x + *lw as i64 <= y || y + *w as i64 <= x;
            let misses = match (absolute(&lb, lo), absolute(&sb, so)) {
                (Some(x), Some(y)) => apart(x, y),
                (None, None) => lb == sb && apart(lo, so),
                _ => false,
            };
            if !misses {
                ok = false;
            }
        }
    });
    ok
}

/// A compare of small operands (`*a1` with `*a2`): fine to repeat in each
/// condition that reads its flags (`(x < y) - (x > y)`).
pub(crate) fn small_compare(e: &Expr) -> bool {
    if !matches!(e, Expr::Flags(..)) || e.has_call() {
        return false;
    }
    let mut n = 0;
    e.walk(&mut |_| n += 1);
    n <= 9
}

/// How deep an expression may grow by substitution. Every walk over an
/// expression (simplifying, printing) is recursive, so a long chain of
/// single uses (`x1 = a + b; x2 = x1 * c; ...`) folded into one tree could
/// overflow the stack; past this depth the values stay in variables.
pub(crate) const MAX_EXPR_DEPTH: usize = 256;

/// Would putting `with` into `s` make an expression deeper than
/// `MAX_EXPR_DEPTH`?
pub(crate) fn too_deep(with: &Expr, s: &Stmt) -> bool {
    with.depth() + s.depth() > MAX_EXPR_DEPTH
}

pub(super) fn count_uses(s: &Stmt, l: Loc) -> usize {
    let mut n = 0;
    let mut tmp = s.clone();
    tmp.map_exprs(&mut |e| {
        n += e.count_loc(l);
        e
    });
    if let StmtKind::Asm { reads, .. } = &s.kind
        && reads.contains(&l)
    {
        n += 2; // never substitute into asm
    }
    n
}

/// Across blocks: a location written once in the whole function, with a
/// value that can't change (a constant, a parameter, an address), is
/// replaced by that value everywhere.
fn copies(f: &mut Func) -> bool {
    let (live_in, _) = liveness(f);
    let mut defs: HashMap<Loc, Vec<(usize, usize)>> = HashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            for d in s.defs() {
                defs.entry(d).or_default().push((bi, si));
            }
        }
    }
    let mut changed = false;
    for (l, ds) in defs {
        if ds.len() != 1 || !substitutable(l) || live_in.first().is_some_and(|e| e.contains(&l)) {
            continue;
        }
        let (bi, si) = ds[0];
        let StmtKind::Assign(_, e) = &f.blocks[bi].stmts[si].kind else {
            continue;
        };
        // (A half of a 64-bit number kept in a slot of the decompiler's,
        // written once if at all: a parameter's, a call's result.)
        let fixed_half = pairs32(f.conv)
            && match half_of(e) {
                Some(o @ Loc::Stack(x, 8)) if x >= STRUCT_PARAMS => {
                    defs_of(&f.blocks, o) <= 1 && !crate::switches::on("KIRE_PAIRS64_OFF")
                }
                _ => false,
            };
        if !e.is_simple() && !fixed_half {
            continue;
        }
        let e = e.clone();
        let mut any = false;
        for (bj, b) in f.blocks.iter_mut().enumerate() {
            for (sj, s) in b.stmts.iter_mut().enumerate() {
                if (bj, sj) == (bi, si) {
                    continue;
                }
                if count_uses(s, l) > 0 && !matches!(s.kind, StmtKind::Asm { .. }) {
                    s.map_exprs(&mut |x| x.subst(l, &e));
                    any = true;
                }
            }
        }
        if any {
            changed = true;
        }
    }
    changed
}

/// 32-bit code's 64-bit arithmetic in halves whose parts are in registers
/// set just before (`v0 = lo(a) + lo(b); return v0 | (hi(a) + hi(b) +
/// (v0 < lo(a))) << 32;`): looked at through those registers' values
/// (set in the block, nothing they read changed since), the operation
/// it is (`return a + b;`). Only where it is one: the registers stay
/// otherwise.
fn pairs_through_defs(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    fn shaped(e: &Expr) -> bool {
        match e {
            Expr::Bin(BinOp::Or, a, b, 8) => {
                matches!(&**a, Expr::Zext(_, 4, 8))
                    && matches!(&**b, Expr::Bin(BinOp::Shl, _, k, 8) if matches!(**k, Expr::Const(32, _)))
            }
            Expr::Cmp(CmpOp::Eq | CmpOp::Ne, a, z, 4) => {
                matches!(**z, Expr::Const(0, _)) && matches!(&**a, Expr::Bin(BinOp::Or, ..))
            }
            Expr::LOr(a, _) => matches!(&**a, Expr::Cmp(_, _, _, 4)),
            _ => false,
        }
    }
    // The value of `l` before statement `i` of `stmts`, where it was set
    // in the block and what that read is unchanged since. (Not one that
    // read what it set: `r10 = lr > r10 ? lr + 100 : r10` read the r10
    // before it, gone after, which made SQLite's `jsonBlobEdit` pass
    // `sqlite3DbRealloc` that three deep; `KIRE_PAIR_DEFS_SELF_OFF`: as
    // before.)
    fn value_at(stmts: &[Stmt], i: usize, l: Loc) -> Option<Expr> {
        let j = (0..i).rev().find(|&j| stmts[j].defs().contains(&l))?;
        let StmtKind::Assign(_, d) = &stmts[j].kind else {
            return None;
        };
        let mut reads = Vec::new();
        d.reads(&mut reads);
        if reads.contains(&l) && !crate::switches::on("KIRE_PAIR_DEFS_SELF_OFF") {
            return None;
        }
        // (A stack slot whose address a call may have: as memory.)
        let mem = d.reads_memory() || reads.iter().any(|l| matches!(l, Loc::Stack(..)));
        for s in &stmts[j + 1..i] {
            if s.defs().iter().any(|x| reads.contains(x)) {
                return None;
            }
            if mem && matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. }) {
                return None;
            }
        }
        Some(d.clone())
    }
    fn expand(stmts: &[Stmt], i: usize, e: &Expr, depth: u8) -> Expr {
        e.clone().map(&mut |x| match x {
            Expr::Loc(l @ Loc::Reg(_)) if depth > 0 => match value_at(stmts, i, l) {
                Some(d) => expand(stmts, i, &d, depth - 1),
                None => Expr::Loc(l),
            },
            x => x,
        })
    }
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        for i in 0..f.blocks[bi].stmts.len() {
            if !f.blocks[bi].stmts[i].exprs().iter().any(|e| {
                let mut any = false;
                e.walk(&mut |x| any |= shaped(x));
                any
            }) {
                continue;
            }
            // The statements before it on the one path to it: its block's,
            // and those of the blocks before that only lead there (MIPS
            // ends a block at each call).
            let mut chain = vec![bi];
            let mut cur = bi;
            while chain.len() < 8
                && let [p] = f.blocks[cur].preds.as_slice()
                && f.blocks[*p].succs.len() == 1
                && !chain.contains(p)
            {
                cur = *p;
                chain.push(cur);
            }
            let mut trace: Vec<Stmt> = Vec::new();
            for &c in chain[1..].iter().rev() {
                trace.extend(f.blocks[c].stmts.iter().cloned());
            }
            let at = trace.len();
            trace.extend(f.blocks[bi].stmts[..i].iter().cloned());
            let b = &mut f.blocks[bi];
            let mut s = b.stmts[i].clone();
            let mut any = false;
            s.map_exprs(&mut |e| {
                e.map(&mut |x| {
                    if !shaped(&x) {
                        return x;
                    }
                    let wide = simplify(expand(&trace, at + i, &x, 3));
                    if shaped(&wide) {
                        x
                    } else {
                        any = true;
                        wide
                    }
                })
            });
            if any {
                b.stmts[i] = s;
                changed = true;
            }
        }
    }
    changed
}

/// MIPS's `swl`/`swr` pair (lifted as `__swl(p + 3, v)` and `__swr(p, v)`
/// little-endian, the other way big-endian): one store of the four bytes
/// at p, which may not be aligned (`*(int32_t*)p = v`).
fn unaligned_stores(f: &mut Func) -> bool {
    if f.conv != Conv::O32 || crate::switches::on("KIRE_MIPS_UNALIGNED_OFF") {
        return false;
    }
    let big = f.big_endian;
    let half = |s: &Stmt| -> Option<(bool, Expr, Expr)> {
        let StmtKind::Assign(Loc::Temp(_), Expr::Call(c, args)) = &s.kind else {
            return None;
        };
        let Callee::Named(n) = &**c else { return None };
        let [a, v] = args.as_slice() else { return None };
        match n.as_str() {
            "__swl" => Some((true, a.clone(), v.clone())),
            "__swr" => Some((false, a.clone(), v.clone())),
            _ => None,
        }
    };
    let mut changed = false;
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            let Some((left1, a1, v1)) = half(&b.stmts[i]) else {
                i += 1;
                continue;
            };
            let Some(j) = (i + 1..b.stmts.len()).find(|&j| !matches!(b.stmts[j].kind, StmtKind::Nop)) else {
                break;
            };
            let Some((left2, a2, v2)) = half(&b.stmts[j]) else {
                i += 1;
                continue;
            };
            if left1 == left2 || v1 != v2 {
                i += 1;
                continue;
            }
            let (l, r) = if left1 { (a1, a2) } else { (a2, a1) };
            let w = super::simplify::width(&l).max(4);
            let plus3 = |x: &Expr| simplify(Expr::bin(BinOp::Add, x.clone(), Expr::Const(3, w), w));
            let p = if big {
                (plus3(&l) == r).then_some(l)
            } else {
                (plus3(&r) == l).then_some(r)
            };
            if let Some(p) = p {
                let addrs = b.stmts[j].addrs.clone();
                b.stmts[i].kind = StmtKind::Store(p, v1, 4);
                b.stmts[i].addrs.extend(addrs);
                b.stmts[j].kind = StmtKind::Nop;
                changed = true;
            }
            i += 1;
        }
        // Loads into a register kept apart (several in flight:
        // `t1 = __lwl(t1, p + 3); t0 = __lwl(t0, p + 7); t1 = __lwr(t1, p);`).
        for i in 0..b.stmts.len() {
            let StmtKind::Assign(Loc::Reg(r), Expr::Call(c, args)) = &b.stmts[i].kind else {
                continue;
            };
            let (Callee::Named(n2), [Expr::Loc(Loc::Reg(r0)), a2]) = (&**c, args.as_slice()) else {
                continue;
            };
            if r0 != r || !matches!(n2.as_str(), "__lwl" | "__lwr") {
                continue;
            }
            let (r, n2, a2) = (*r, n2.clone(), a2.clone());
            let Some(j) = (0..i).rev().find(|&j| b.stmts[j].defs().contains(&Loc::Reg(r))) else {
                continue;
            };
            let StmtKind::Assign(_, Expr::Call(c1, args1)) = &b.stmts[j].kind else {
                continue;
            };
            let (Callee::Named(n1), [_, a1]) = (&**c1, args1.as_slice()) else {
                continue;
            };
            let (l, rr) = match (n1.as_str(), n2.as_str()) {
                ("__lwl", "__lwr") => (a1.clone(), a2.clone()),
                ("__lwr", "__lwl") => (a2.clone(), a1.clone()),
                _ => continue,
            };
            let mut reads = Vec::new();
            l.reads(&mut reads);
            rr.reads(&mut reads);
            if b.stmts[j + 1..i].iter().any(|s| {
                s.defs().iter().any(|d| reads.contains(d))
                    || matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. })
            }) {
                continue;
            }
            let w = super::simplify::width(&l).max(4);
            let plus3 = |x: &Expr| simplify(Expr::bin(BinOp::Add, x.clone(), Expr::Const(3, w), w));
            let p = if big {
                (plus3(&l) == rr).then_some(l)
            } else {
                (plus3(&rr) == l).then_some(rr)
            };
            if let Some(p) = p {
                b.stmts[i].kind = StmtKind::Assign(Loc::Reg(r), Expr::Load(Box::new(p), 4, false));
                b.stmts[j].kind = StmtKind::Nop;
                changed = true;
            }
        }
    }
    changed
}

/// 32-bit code's 64-bit values stored or passed as halves: one 8-byte
/// store (`top->n = n`), one argument (`printf("%lld", n)`).
fn pair_stores_and_args(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    let mut changed = false;
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            // (Not a call whose arguments a prototype lays out, without
            // `...`: its 64-bit ones are put together already, and two
            // halves of one value are two parameters there: SQLite's
            // `setResultStrOrError(pCtx, z, (int)n, 0, xDel)` on MIPS, the
            // 0 the high half known to be zero; `KIRE_PAIR_ARGS_BY_PROTO_OFF`:
            // as before change 400.)
            if let StmtKind::Call { args, hints, .. } = &mut s.kind
                && (!hints.by_proto || crate::switches::on("KIRE_PAIR_ARGS_BY_PROTO_OFF"))
            {
                changed |= super::pairs::join_args(args);
            }
        }
        let mut i = 0;
        while i + 1 < b.stmts.len() {
            if let StmtKind::Store(p, v1, 4) = &b.stmts[i].kind
                && let Some(j) = (i + 1..b.stmts.len()).find(|&j| !matches!(b.stmts[j].kind, StmtKind::Nop))
                && let StmtKind::Store(q, v2, 4) = &b.stmts[j].kind
            {
                // (Either order of the two.)
                let joined = super::pairs::stores(p, v1, q, v2)
                    .or_else(|| super::pairs::stores(q, v2, p, v1));
                if let Some((a, v)) = joined {
                    let addrs = b.stmts[j].addrs.clone();
                    b.stmts[i].kind = StmtKind::Store(a, v, 8);
                    b.stmts[i].addrs.extend(addrs);
                    b.stmts[j].kind = StmtKind::Nop;
                    changed = true;
                }
            }
            i += 1;
        }
    }
    changed
}

/// Two registers holding the halves of a 64-bit number and only ever
/// used together as it (`s0 = lo; s1 = hi; f(s0 | s1 << 32); g(s0 | s1
/// << 32);`): one 64-bit variable (`n64_1 = v.n; f(n64_1); g(n64_1);`).
fn pair_vars(f: &mut Func) -> bool {
    if !pairs32(f.conv) || crate::switches::on("KIRE_PAIRS64_OFF") {
        return false;
    }
    fn pair_regs(e: &Expr) -> Option<(Loc, Loc)> {
        let Expr::Bin(BinOp::Or, a, b, 8) = e else { return None };
        let Expr::Zext(lo, 4, 8) = &**a else { return None };
        let Expr::Bin(BinOp::Shl, h, k, 8) = &**b else {
            return None;
        };
        if !matches!(**k, Expr::Const(32, _)) {
            return None;
        }
        let Expr::Zext(hi, 4, 8) = &**h else { return None };
        match (&**lo, &**hi) {
            (Expr::Loc(x @ Loc::Reg(_)), Expr::Loc(y @ Loc::Reg(_))) if x != y => Some((*x, *y)),
            _ => None,
        }
    }
    let mut found: HashMap<(Loc, Loc), usize> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Some(p) = pair_regs(x) {
                        *found.entry(p).or_default() += 1;
                    }
                });
            }
        }
    }
    if found.is_empty() {
        return false;
    }
    let mut next = 1 + f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(|s| s.defs())
        .filter_map(|l| match l {
            Loc::Stack(o, _) if o >= PAIR_LOCALS => Some((o - PAIR_LOCALS) / 0x10),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let (live_in, _) = liveness(f);
    let mut changed = false;
    let mut pairs: Vec<((Loc, Loc), usize)> = found.into_iter().collect();
    pairs.sort_by_key(|((a, b), _)| (format!("{a}"), format!("{b}")));
    for ((lo, hi), n) in pairs {
        if live_in.first().is_some_and(|e| e.contains(&lo) || e.contains(&hi)) {
            continue;
        }
        // Each register written once, in one block, by an assignment;
        // read nowhere but in the pair.
        let mut defs = Vec::new();
        let (mut uses_lo, mut uses_hi) = (0, 0);
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                let d = s.defs();
                if d.contains(&lo) || d.contains(&hi) {
                    defs.push((bi, si));
                }
                uses_lo += count_uses(s, lo);
                uses_hi += count_uses(s, hi);
            }
        }
        if uses_lo != n || uses_hi != n || defs.len() != 2 || defs[0].0 != defs[1].0 {
            continue;
        }
        let (bi, first, last) = (defs[0].0, defs[0].1, defs[1].1);
        let blk = &f.blocks[bi];
        let (StmtKind::Assign(l1, e1), StmtKind::Assign(l2, e2)) =
            (&blk.stmts[first].kind, &blk.stmts[last].kind)
        else {
            continue;
        };
        if l1 == l2 {
            continue;
        }
        // The first's value still what it was at the second.
        let mut reads = Vec::new();
        e1.reads(&mut reads);
        let mem = e1.reads_memory() || reads.iter().any(|l| matches!(l, Loc::Stack(..)));
        if blk.stmts[first + 1..last].iter().any(|s| {
            s.defs().iter().any(|x| reads.contains(x) || *x == *l1)
                || mem && matches!(s.kind, StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. })
        }) {
            continue;
        }
        let (vlo, vhi) = if *l1 == lo { (e1.clone(), e2.clone()) } else { (e2.clone(), e1.clone()) };
        let t = Loc::Stack(PAIR_LOCALS + 0x10 * next, 8);
        next += 1;
        let joined = simplify(Expr::pair(vlo, vhi));
        let blk = &mut f.blocks[bi];
        blk.stmts[first].kind = StmtKind::Nop;
        blk.stmts[last].kind = StmtKind::Assign(t, joined);
        for b in &mut f.blocks {
            for s in &mut b.stmts {
                s.map_exprs(&mut |e| {
                    e.map(&mut |x| {
                        if pair_regs(&x) == Some((lo, hi)) {
                            Expr::Loc(t)
                        } else {
                            x
                        }
                    })
                });
            }
        }
        changed = true;
    }
    changed
}

/// `(int32_t)v` or `(int32_t)(v >> 32)` of a 64-bit location: the location.
fn half_of(e: &Expr) -> Option<Loc> {
    let Expr::Trunc(x, 4) = e else { return None };
    match &**x {
        Expr::Loc(l) => Some(*l),
        Expr::Bin(BinOp::Shr, y, k, 8) if matches!(**k, Expr::Const(32, _)) => match &**y {
            Expr::Loc(l) => Some(*l),
            _ => None,
        },
        _ => None,
    }
}

/// How many statements write `l`.
fn defs_of(blocks: &[Block], l: Loc) -> usize {
    blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| s.defs().contains(&l))
        .count()
}

/// A branch on a constant condition is a jump; the block it no longer
/// reaches stays (the printer shows code nothing reaches).
pub fn fold_branches(f: &mut Func) {
    for b in f.blocks.iter_mut() {
        let Some(last) = b.stmts.last_mut() else {
            continue;
        };
        if let StmtKind::Branch(Expr::Const(v, _), t, e) = &last.kind {
            let (target, idx) = if *v != 0 { (*t, 0) } else { (*e, 1) };
            let other = if *v != 0 { *e } else { *t };
            if other != target {
                f.folded_away.insert(other);
            }
            last.kind = StmtKind::Jump(target);
            if b.succs.len() == 2 {
                b.succs = vec![b.succs[idx]];
            }
        }
    }
    f.relink();
}

/// The flags set at the end of a block, read by a branch in a block that
/// only that block leads to (`test esi, esi; jle L; ...; L: jne M`), are
/// substituted there too, so the branch reads as a comparison.
fn flags_across(f: &mut Func) -> bool {
    let mut changed = false;
    // (Blocks nothing reaches, as padding after a return can be (`ret;
    // jmp L`), don't count among a block's predecessors.)
    let mut live = vec![false; f.blocks.len()];
    let mut roots = vec![0];
    roots.extend(
        f.entry_notes
            .keys()
            .chain(f.entry_seeds.keys())
            .filter_map(|a| f.index_of(*a)),
    );
    for r in roots {
        for b in f.rpo_from(r) {
            live[b] = true;
        }
    }
    for bi in 0..f.blocks.len() {
        // The last flags definition in the block, if what it reads isn't
        // changed after it.
        let b = &f.blocks[bi];
        let Some(i) = b.stmts.iter().rposition(|s| s.defs().contains(&Loc::Flags)) else {
            continue;
        };
        let StmtKind::Assign(Loc::Flags, e) = &b.stmts[i].kind else {
            continue;
        };
        // A comparison with memory moves too when nothing in between can
        // write memory.
        let mem = e.reads_memory();
        let may_store = |s: &Stmt| {
            !matches!(
                s.kind,
                StmtKind::Assign(..) | StmtKind::Nop | StmtKind::Branch(..) | StmtKind::Jump(_)
            )
        };
        let e = e.clone();
        let mut reads = Vec::new();
        e.reads(&mut reads);
        let clean = b.stmts[i + 1..].iter().all(|s| {
            let d = s.defs();
            !reads.iter().any(|r| d.contains(r)) && !(mem && may_store(s))
        });
        if !clean {
            continue;
        }
        let succs = b.succs.clone();
        for s in succs {
            if s == bi
                || f.blocks[s]
                    .preds
                    .iter()
                    .any(|&p| p != bi && !(dead_jump(&f.blocks[p]) && !live[p]))
            {
                continue;
            }
            let sb = &mut f.blocks[s];
            for k in 0..sb.stmts.len() {
                let uses = count_uses(&sb.stmts[k], Loc::Flags);
                let defs = sb.stmts[k].defs();
                if uses > 0 && uses < 2 {
                    let blocked = sb.stmts[..k].iter().any(|x| {
                        let d = x.defs();
                        reads.iter().any(|r| d.contains(r)) || (mem && may_store(x))
                    });
                    if !blocked {
                        sb.stmts[k].map_exprs(&mut |x| x.subst(Loc::Flags, &e));
                        changed = true;
                    }
                }
                if defs.contains(&Loc::Flags) || uses > 0 {
                    break;
                }
            }
        }
    }
    changed
}

/// A block that only jumps (`jmp L` as padding after a `ret`).
fn dead_jump(b: &Block) -> bool {
    b.stmts
        .iter()
        .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
}

/// `if (a) goto T; if (b) goto T;` is `if (a || b) goto T;` (and the same
/// for `&&`): a block that is only a branch, reached only from another
/// branch, folds into it.
pub fn merge_conditions(f: &mut Func) {
    use super::simplify::simplify;
    let only_branch = |b: &Block| {
        let n = b.stmts.len();
        n > 0
            && matches!(b.stmts[n - 1].kind, StmtKind::Branch(..))
            && b.stmts[..n - 1]
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop))
    };
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 1000 {
        changed = false;
        rounds += 1;
        for a in 0..f.blocks.len() {
            let Some(StmtKind::Branch(c1, ..)) = f.blocks[a].stmts.last().map(|s| &s.kind) else {
                continue;
            };
            if f.blocks[a].succs.len() != 2 {
                continue;
            }
            let c1 = c1.clone();
            let (t1, f1) = (f.blocks[a].succs[0], f.blocks[a].succs[1]);
            for (b, a_true) in [(f1, false), (t1, true)] {
                if b == a
                    || f.blocks[b].preds != [a]
                    || !only_branch(&f.blocks[b])
                    || f.blocks[b].succs.len() != 2
                {
                    continue;
                }
                let StmtKind::Branch(c2, ..) = &f.blocks[b].stmts.last().unwrap().kind else {
                    continue;
                };
                let c2 = c2.clone();
                let (t2, f2) = (f.blocks[b].succs[0], f.blocks[b].succs[1]);
                let other = if a_true { f1 } else { t1 };
                // (condition, true target, false target)
                let merged = if !a_true && t2 == t1 {
                    Some((Expr::LOr(Box::new(c1.clone()), Box::new(c2)), t1, f2))
                } else if !a_true && f2 == t1 {
                    Some((
                        Expr::LOr(Box::new(c1.clone()), Box::new(Expr::lnot(c2))),
                        t1,
                        t2,
                    ))
                } else if a_true && f2 == other {
                    Some((Expr::LAnd(Box::new(c1.clone()), Box::new(c2)), t2, other))
                } else if a_true && t2 == other {
                    Some((
                        Expr::LAnd(Box::new(c1.clone()), Box::new(Expr::lnot(c2))),
                        f2,
                        other,
                    ))
                } else {
                    None
                };
                let Some((c, t, e)) = merged else { continue };
                if t == e || t == b || e == b {
                    continue;
                }
                let (ta, ea) = (f.blocks[t].start, f.blocks[e].start);
                // Move b's statements (their addresses) into a's branch.
                let moved: Vec<Stmt> = std::mem::take(&mut f.blocks[b].stmts);
                let last = f.blocks[a].stmts.last_mut().unwrap();
                for s in moved {
                    last.addrs.extend(s.addrs);
                }
                last.kind = StmtKind::Branch(simplify(c), ta, ea);
                f.blocks[a].succs = vec![t, e];
                f.blocks[b].succs.clear();
                f.relink();
                changed = true;
                break;
            }
        }
    }
}

/// A decision taken by several tests with nothing between them, however
/// they branch among themselves, that ends in one of two places: one
/// condition (`if (c == 127 || (c > 64 ? !bit : c <= 44)) A; else B;`).
/// The tests after the first are blocks that only branch, entered only
/// from the first and each other; `&&`, `||` and `!` keep each test
/// evaluated on the paths it was (`?:` where neither fits, once at most).
/// Without it the shared target is placed under one test and jumped to
/// from the others.
pub fn merge_condition_regions(f: &mut Func) {
    use super::simplify::simplify;
    enum Val {
        True,
        False,
        E(Expr),
    }
    fn ite(c: Expr, x: Val, y: Val, selects: &mut usize) -> Val {
        let b = Box::new;
        match (x, y) {
            (Val::True, Val::False) => Val::E(c),
            (Val::False, Val::True) => Val::E(Expr::lnot(c)),
            (Val::E(x), Val::False) => Val::E(Expr::LAnd(b(c), b(x))),
            (Val::True, Val::E(y)) => Val::E(Expr::LOr(b(c), b(y))),
            (Val::False, Val::E(y)) => Val::E(Expr::LAnd(b(Expr::lnot(c)), b(y))),
            (Val::E(x), Val::True) => Val::E(Expr::LOr(b(Expr::lnot(c)), b(x))),
            (Val::E(x), Val::E(y)) => {
                *selects += 1;
                Val::E(Expr::Select(b(c), b(x), b(y)))
            }
            (x, _) => x,
        }
    }
    // Through blocks that only jump on.
    fn on(f: &Func, mut x: usize) -> usize {
        for _ in 0..8 {
            let b = &f.blocks[x];
            if x == 0
                || b.succs.len() != 1
                || b.succs[0] == x
                || !b
                    .stmts
                    .iter()
                    .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
            {
                break;
            }
            x = b.succs[0];
        }
        x
    }
    // The condition for reaching `t` from `x`, from the tests in order.
    fn value(
        f: &Func,
        x: usize,
        t: usize,
        e: usize,
        selects: &mut usize,
        tests: &mut usize,
    ) -> Val {
        let x = on(f, x);
        if x == t {
            return Val::True;
        }
        if x == e {
            return Val::False;
        }
        *tests += 1;
        if *tests > 10 {
            return Val::False;
        }
        let (s0, s1) = (f.blocks[x].succs[0], f.blocks[x].succs[1]);
        let v0 = value(f, s0, t, e, selects, tests);
        let v1 = value(f, s1, t, e, selects, tests);
        let StmtKind::Branch(c, ..) = &f.blocks[x].stmts.last().unwrap().kind else {
            unreachable!()
        };
        ite(c.clone(), v0, v1, selects)
    }
    let only_branch = |b: &Block| {
        let n = b.stmts.len();
        n > 0
            && matches!(b.stmts[n - 1].kind, StmtKind::Branch(..))
            && b.stmts[..n - 1]
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop))
            && b.succs.len() == 2
            && b.succs[0] != b.succs[1]
    };
    let pads: HashSet<u64> = f.entry_seeds.keys().copied().collect();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 100 {
        changed = false;
        rounds += 1;
        for a in 0..f.blocks.len() {
            let blk = &f.blocks[a];
            if blk.succs.len() != 2
                || blk.succs[0] == blk.succs[1]
                || blk.succs.contains(&a)
                || !matches!(
                    blk.stmts.last().map(|s| &s.kind),
                    Some(StmtKind::Branch(..))
                )
            {
                continue;
            }
            // Grow the tests from `a`, keeping the largest set with two
            // ways out.
            let mut region: Vec<usize> = Vec::new();
            let mut best: Option<(Vec<usize>, Vec<usize>)> = None;
            loop {
                let mut exits: Vec<usize> = Vec::new();
                for &x in std::iter::once(&a).chain(&region) {
                    for &s in &f.blocks[x].succs {
                        let s = on(f, s);
                        if s != a && !region.contains(&s) && !exits.contains(&s) {
                            exits.push(s);
                        }
                    }
                }
                if exits.len() == 2 && !region.is_empty() {
                    best = Some((region.clone(), exits.clone()));
                }
                if region.len() >= 8 {
                    break;
                }
                let next = exits.iter().copied().find(|&x| {
                    x != 0
                        && x != a
                        && only_branch(&f.blocks[x])
                        && !pads.contains(&f.blocks[x].start)
                        && !f.blocks[x].succs.contains(&a)
                        && f.blocks[x].preds.iter().all(|&p| {
                            p == a
                                || region.contains(&p)
                                || (on(f, p) == x
                                    && f.blocks[p]
                                        .preds
                                        .iter()
                                        .all(|q| *q == a || region.contains(q)))
                        })
                });
                match next {
                    Some(x) => region.push(x),
                    None => break,
                }
            }
            let Some((region, exits)) = best else {
                continue;
            };
            let (t, e) = (exits[0], exits[1]);
            let mut selects = 0;
            let mut tests = 0;
            let Val::E(c) = value(f, a, t, e, &mut selects, &mut tests) else {
                continue;
            };
            // (Shared tests are repeated in the condition: not too many;
            // one `?:` in it at most, counting those of tests merged
            // before.)
            let mut all_selects = 0;
            c.walk(&mut |x| {
                if matches!(x, Expr::Select(..)) {
                    all_selects += 1;
                }
            });
            if selects > 1 || all_selects > 1 || tests > 10 {
                continue;
            }
            let (ta, ea) = (f.blocks[t].start, f.blocks[e].start);
            let mut addrs = Vec::new();
            for &x in &region {
                for s in std::mem::take(&mut f.blocks[x].stmts) {
                    addrs.extend(s.addrs);
                }
                f.blocks[x].succs.clear();
            }
            let last = f.blocks[a].stmts.last_mut().unwrap();
            last.addrs.extend(addrs);
            last.kind = StmtKind::Branch(simplify(c), ta, ea);
            f.blocks[a].succs = vec![t, e];
            f.relink();
            changed = true;
        }
    }
}

/// What the code says about the types of the parameters: a parameter used
/// as an address is a pointer (to `intN_t` or `double` when every access
/// through it is one such element, else `void`); one passed where a
/// prototype expects a pointer (`strlen(a1)`) has that type. `callee`:
/// the type a callee expects for argument k. Run after `propagate`.
pub fn infer_param_types(
    f: &Func,
    callee: &dyn Fn(&Callee, usize) -> Option<super::proto::CType>,
    returns: &dyn Fn(&Callee) -> Vec<u8>,
) -> Vec<Option<super::proto::CType>> {
    use super::proto::{CType, TKind};
    let n = f.params.len();
    // Accesses through each parameter: (width, float, step) where step is
    // the constant offset or the index scale.
    let mut access: Vec<Vec<(u8, bool, i64)>> = vec![Vec::new(); n];
    let mut passed: Vec<Option<CType>> = vec![None; n];
    // Parameters whose member's address is passed on (see below).
    let mut members: Vec<bool> = vec![false; n];
    // Parameters what is read through is itself used as a pointer
    // (`CRYPTO_free(*a1)`, `**a1`): they point at pointers.
    let mut to_ptrs: Vec<bool> = vec![false; n];
    // A register that holds a parameter and is only ever stepped from its
    // own value (a pointer walking an array) is that parameter.
    let mut walking: HashMap<u8, usize> = HashMap::default();
    for (i, (l, _)) in f.params.iter().enumerate() {
        let Loc::Reg(r) = l else { continue };
        let reg = Expr::reg(*r);
        let ok = f
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .all(|s| match &s.kind {
                StmtKind::Assign(Loc::Reg(x), e) if x == r => {
                    matches!(e, Expr::Param(p, _) if *p == i as u32) || e.walk_any(&reg)
                }
                StmtKind::Asm { writes, .. } => !writes.contains(l),
                StmtKind::Call { clobbers, ret, .. } => {
                    !clobbers.contains(l) && ret.as_ref() != Some(l)
                }
                _ => true,
            });
        if ok {
            walking.insert(*r, i);
        }
    }
    // So is another register that only ever holds that parameter: copied
    // from it (`result = a1; ... result++`), stepped from its own value,
    // or chosen between it and a local buffer or a null (`end = a2 == 0 ?
    // buf : a2`).
    let mut held: HashMap<u8, Option<usize>> = HashMap::default();
    let mut lost: HashSet<u8> = HashSet::default();
    let mut copies: Vec<(u8, u8)> = Vec::new();
    let null = |x: &Expr| match x {
        Expr::Const(0, _) => true,
        Expr::Zext(z, ..) => matches!(**z, Expr::Const(0, _)),
        _ => false,
    };
    let one_param = |e: &Expr| -> Option<usize> {
        // (The other choice a local buffer, a null, or a constant or a
        // global: `fmt = a1 == 0 ? "default" : a1`. The type still comes
        // only from how the value is used.)
        let other = |x: &Expr| {
            matches!(x, Expr::StackAddr(_) | Expr::Const(..) | Expr::Global(_)) || null(x)
        };
        match e {
            Expr::Param(p, w) if *w == f.full => Some(*p as usize),
            Expr::Select(_, a, b) => match (&**a, &**b) {
                (Expr::Param(p, w), x) | (x, Expr::Param(p, w)) if *w == f.full && other(x) => {
                    Some(*p as usize)
                }
                _ => None,
            },
            _ => None,
        }
    };
    // A register only ever given values worked out from another (`next =
    // *(p + 216)`, then `p = next`: walking a list): copied back, the other
    // is stepped from its own value.
    let mut assigned: HashMap<u8, Vec<&Expr>> = HashMap::default();
    let mut set_otherwise: HashSet<u8> = HashSet::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Reg(r), e) => assigned.entry(*r).or_default().push(e),
            _ => {
                for d in st.defs() {
                    if let Loc::Reg(r) = d {
                        set_otherwise.insert(r);
                    }
                }
            }
        }
    }
    let steps = |x: u8, r: u8| {
        !set_otherwise.contains(&x)
            && assigned
                .get(&x)
                .is_some_and(|es| es.iter().all(|e| e.walk_any(&Expr::reg(r))))
    };
    // What each register holds since it was last set, in a block and on
    // into a block only it leads to (a copy right after a call, past the
    // test of its result: `rbp = rax`, whatever rax holds later).
    let mut at_end: Vec<Option<HashMap<u8, Option<usize>>>> = vec![None; f.blocks.len()];
    // And the registers each one's value was worked out from (`next = *(p
    // + 216)`: p), the same way.
    type From = HashMap<u8, Vec<u8>>;
    let mut from_at_end: Vec<Option<From>> = vec![None; f.blocks.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut cur: HashMap<u8, Option<usize>> = match b.preds[..] {
            [p] if p < bi => at_end[p].clone().unwrap_or_default(),
            _ => HashMap::default(),
        };
        let mut from: From = match b.preds[..] {
            [p] if p < bi => from_at_end[p].clone().unwrap_or_default(),
            _ => HashMap::default(),
        };
        for st in &b.stmts {
            let stepped =
                |x: &u8, r: &u8| steps(*x, *r) || from.get(x).is_some_and(|v| v.contains(r));
            let is_step = matches!(&st.kind, StmtKind::Assign(Loc::Reg(r), Expr::Loc(Loc::Reg(x))) if stepped(x, r));
            match &st.kind {
                // A callee's result that is a parameter passed to it, as it came
                // (`rbp = ossl_lib_ctx_get_concrete(a1)`): reading through the
                // result reads through the parameter (when the callee returns
                // something else, such as a default, that is a pointer too).
                StmtKind::Call {
                    ret: Some(Loc::Reg(r)),
                    callee: c,
                    args,
                    ..
                } => {
                    let back = returns(c);
                    let given: Vec<usize> = back
                        .iter()
                        .filter_map(|&k| match args.get(k as usize)? {
                            Expr::Param(p, w) if *w == f.full => Some(*p as usize),
                            _ => None,
                        })
                        .collect();
                    match given[..] {
                        [p] if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                        }
                    }
                    for d in st.defs() {
                        if let Loc::Reg(x) = d {
                            if x != *r {
                                lost.insert(x);
                            }
                            cur.insert(x, None);
                        }
                    }
                    if let [p] = given[..] {
                        cur.insert(*r, Some(p));
                    }
                }
                // A copy of a step of itself (`p = next`, `next = *(p +
                // 216)`): still what it held.
                StmtKind::Assign(Loc::Reg(_), Expr::Loc(Loc::Reg(_))) if is_step => {}
                // A copy of a register set earlier in the block: what it held
                // then.
                StmtKind::Assign(Loc::Reg(r), Expr::Loc(Loc::Reg(x))) if cur.contains_key(x) => {
                    match cur[x] {
                        Some(p) if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                            cur.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                            cur.insert(*r, None);
                        }
                    }
                }
                StmtKind::Assign(Loc::Reg(r), e) => {
                    if e.walk_any(&Expr::reg(*r)) {
                        // (Stepped from its own value.)
                        continue;
                    }
                    if null(e) {
                        continue;
                    }
                    // A copy of another register: whatever that one holds.
                    if let Expr::Loc(Loc::Reg(x)) = e {
                        copies.push((*r, *x));
                        continue;
                    }
                    match one_param(e) {
                        Some(p) if held.get(r).is_none_or(|h| *h == Some(p)) => {
                            held.insert(*r, Some(p));
                        }
                        _ => {
                            lost.insert(*r);
                        }
                    }
                }
                _ => {
                    for d in st.defs() {
                        if let Loc::Reg(r) = d {
                            lost.insert(r);
                            cur.insert(r, None);
                        }
                    }
                }
            }
            // (Any other register it sets: not what it was.)
            if !matches!(st.kind, StmtKind::Call { .. }) {
                for d in st.defs() {
                    if let Loc::Reg(x) = d
                        && !held
                            .get(&x)
                            .is_some_and(|h| h.is_some() && !lost.contains(&x))
                    {
                        cur.insert(x, None);
                    }
                }
            }
            // (What each register set here was worked out from.)
            for d in st.defs() {
                if let Loc::Reg(x) = d {
                    from.remove(&x);
                }
            }
            if let StmtKind::Assign(Loc::Reg(x), e) = &st.kind {
                let mut regs: Vec<u8> = Vec::new();
                e.walk(&mut |y| {
                    if let Expr::Loc(Loc::Reg(y)) = y
                        && y != x
                    {
                        regs.push(*y);
                    }
                });
                // (A copy carries what its source came from.)
                if let Expr::Loc(Loc::Reg(y)) = e
                    && let Some(v) = from.get(y).cloned()
                {
                    regs.extend(v);
                }
                if !regs.is_empty() {
                    from.insert(*x, regs);
                }
            }
        }
        at_end[bi] = Some(cur);
        from_at_end[bi] = Some(from);
    }
    copies.retain(|&(r, x)| !steps(x, r));
    // (Copies of copies: a few rounds.)
    for _ in 0..4 {
        for &(r, x) in &copies {
            let from = if lost.contains(&x) {
                None
            } else {
                held.get(&x).copied().flatten()
            };
            match from {
                Some(p) if held.get(&r).is_none_or(|h| *h == Some(p)) => {
                    held.insert(r, Some(p));
                }
                _ if held.contains_key(&x) || lost.contains(&x) => {
                    lost.insert(r);
                }
                // (Not known yet: perhaps next round.)
                _ => {}
            }
        }
    }
    for &(r, x) in &copies {
        if !held.contains_key(&x) {
            lost.insert(r);
        }
    }
    for (r, p) in held {
        if let Some(p) = p
            && !lost.contains(&r)
            && p < n
        {
            walking.entry(r).or_insert(p);
        }
    }
    // A stack slot only ever given a parameter (unoptimized code keeps
    // them there) is that parameter too.
    let mut slot_copies: HashMap<i64, Option<usize>> = HashMap::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(o, w), e) => {
                // Stepped from its own value: still the same pointer.
                if e.walk_any(&Expr::Loc(Loc::Stack(*o, *w))) {
                    continue;
                }
                let v = match e {
                    Expr::Param(i, pw) if pw == w => Some(*i as usize),
                    _ => None,
                };
                let e = slot_copies.entry(*o).or_insert(v);
                if *e != v {
                    *e = None;
                }
            }
            StmtKind::Store(Expr::StackAddr(o), ..) => {
                slot_copies.insert(*o, None);
            }
            _ => {}
        }
    }
    // Parameters whose slot's address is taken stay in memory (`&heap`
    // passed on): read from it, they are the parameter.
    let mut in_memory: HashMap<i64, usize> = f
        .params
        .iter()
        .enumerate()
        .filter_map(|(i, (l, w))| match l {
            Loc::Stack(o, _) if *w == f.full && f.escaped.contains(o) => Some((*o, i)),
            _ => None,
        })
        .collect();
    // So is a slot kept in memory (above one whose address is taken) that
    // is written once, with a whole parameter, and whose own address isn't
    // taken: `var_580 = argv; ... getopt_long(argc, var_580, ...)`.
    let mut memory_copies: HashMap<i64, Option<usize>> = HashMap::default();
    let mut writes: Vec<(i64, u8)> = Vec::new();
    // (A register's value from before the entry, stored there first, is
    // no write of the code's: clang's `push rax` keeping the stack aligned,
    // whose slot then holds `a1`.)
    let mut set: Vec<Loc> = Vec::new();
    let mut called = false;
    for (bi, st) in f
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(bi, b)| b.stmts.iter().map(move |st| (bi, st)))
    {
        if bi == 0 {
            match &st.kind {
                StmtKind::Assign(l, _) => set.push(*l),
                StmtKind::Call { .. } => called = true,
                _ => {}
            }
        }
        if let StmtKind::Store(Expr::StackAddr(_), Expr::Loc(l @ Loc::Reg(_)), _) = &st.kind
            && bi == 0
            && !called
            && !set.contains(l)
            && !f.params.iter().any(|(pl, _)| pl == l)
        {
            continue;
        }
        if let StmtKind::Store(Expr::StackAddr(o), v, w) = &st.kind {
            writes.push((*o, *w));
            let p = match v {
                Expr::Param(i, pw) if *pw == f.full && *w == f.full => Some(*i as usize),
                _ => None,
            };
            memory_copies
                .entry(*o)
                .and_modify(|e| *e = None)
                .or_insert(p);
        }
    }
    // (Escaped or not: a copy whose address is passed on, `var_10 = a1;
    // f(&var_10)`.)
    let held_in: HashMap<i64, usize> = memory_copies
        .iter()
        .filter_map(|(o, p)| Some((*o, (*p)?)))
        .collect();
    for (o, p) in memory_copies {
        let Some(i) = p else { continue };
        let alone = writes
            .iter()
            .all(|&(o2, w2)| o2 == o || o2 + w2 as i64 <= o || o + f.full as i64 <= o2);
        if alone && !f.escaped.contains(&o) {
            in_memory.entry(o).or_insert(i);
        }
    }
    // A register set once to a parameter plus an index (`r14 = (uint64_t)
    // (y * stride) + a8`, the scaled or widened value the index, the
    // parameter the base): read through, the parameter is a pointer.
    let mut derived: HashMap<u8, usize> = HashMap::default();
    if !crate::switches::on("KIRE_DERIVED_PARAM_OFF") {
        let mut defs: HashMap<u8, usize> = HashMap::default();
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            for d in st.defs() {
                if let Loc::Reg(r) = d {
                    *defs.entry(r).or_default() += 1;
                }
            }
        }
        let index_like = |x: &Expr| {
            matches!(
                x,
                Expr::Bin(BinOp::Mul | BinOp::Shl, _, _, 8)
                    | Expr::Zext(_, 4, 8)
                    | Expr::Sext(_, 4, 8)
            )
        };
        for st in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Assign(Loc::Reg(r), Expr::Bin(BinOp::Add, a, b, 8)) = &st.kind
                && defs.get(r) == Some(&1)
                && !walking.contains_key(r)
            {
                let i = match (&**a, &**b) {
                    (Expr::Param(i, 8), x) | (x, Expr::Param(i, 8))
                        if index_like(x) && !x.walk_any_param() =>
                    {
                        *i as usize
                    }
                    _ => continue,
                };
                derived.insert(*r, i);
            }
        }
    }
    // A global given a parameter and read through here (`argv = a2;
    // opt_progname(*argv)`): reading through it reads through the
    // parameter. Only globals given that one parameter here.
    let mut globals: HashMap<u64, Option<usize>> = HashMap::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let StmtKind::Store(Expr::Global(g), v, w) = &st.kind {
            let p = match v {
                Expr::Param(i, pw) if *pw == f.full && *w == f.full => Some(*i as usize),
                _ => None,
            };
            globals.entry(*g).and_modify(|e| *e = None).or_insert(p);
        }
    }
    let param_index = |e: &Expr| -> Option<usize> {
        match e {
            Expr::Param(i, _) => Some(*i as usize),
            Expr::Load(a, w, false) if *w == f.full && matches!(**a, Expr::Global(_)) => {
                let Expr::Global(g) = **a else { return None };
                globals.get(&g).copied().flatten()
            }
            Expr::Loc(Loc::Reg(r)) => walking.get(r).or_else(|| derived.get(r)).copied(),
            Expr::Loc(Loc::Stack(o, w)) if *w == f.full => slot_copies.get(o).copied().flatten(),
            Expr::Load(a, w, false) if *w == f.full => match **a {
                Expr::StackAddr(o) => in_memory.get(&o).copied(),
                _ => None,
            },
            _ => None,
        }
    };
    let param_of = |e: &Expr| -> Option<usize> {
        match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => param_index(x),
            e => param_index(e),
        }
    };
    let base_of = |a: &Expr| -> Option<(usize, i64)> {
        match a {
            Expr::Param(..) | Expr::Loc(_) | Expr::Load(..) => Some((param_index(a)?, 0)),
            // (The index first, the base after: `idx * 4 + a2`.)
            Expr::Bin(BinOp::Add, x, b, 8)
                if matches!(**b, Expr::Param(_, 8))
                    && matches!(
                        **x,
                        Expr::Bin(BinOp::Mul | BinOp::Shl, _, _, 8)
                            | Expr::Zext(_, 4, 8)
                            | Expr::Sext(_, 4, 8)
                    )
                    && !x.walk_any_param()
                    && !crate::switches::on("KIRE_DERIVED_PARAM_OFF") =>
            {
                Some((param_index(b)?, 0))
            }
            Expr::Bin(BinOp::Add, b, rest, _) => {
                let i = param_index(b)?;
                let step = match &**rest {
                    Expr::Const(v, w) => sign_extend(*v, *w),
                    Expr::Bin(BinOp::Mul, _, k, _) => match **k {
                        Expr::Const(k, _) => k as i64,
                        _ => 1,
                    },
                    Expr::Bin(BinOp::Shl, _, k, _) => match **k {
                        Expr::Const(k, _) if k < 6 => 1 << k,
                        _ => 1,
                    },
                    // A byte offset in a register (a pointer walking by
                    // whole elements): says nothing.
                    _ => 0,
                };
                Some((i, step))
            }
            _ => None,
        }
    };
    // Registers stepped from their own value (a pointer walking an array).
    let stepped: HashSet<u8> = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|st| match &st.kind {
            StmtKind::Assign(Loc::Reg(r), e) if e.walk_any(&Expr::reg(*r)) => Some(*r),
            _ => None,
        })
        .collect();
    // Whether every access through a parameter is at a fixed offset from
    // it (not an index, not through a pointer stepped along), and the
    // furthest: a record's fields rather than an array's elements.
    let fixed = |a: &Expr| -> Option<i64> {
        let base = |b: &Expr| !matches!(b, Expr::Loc(Loc::Reg(r)) if stepped.contains(r));
        match a {
            Expr::Bin(BinOp::Add, b, o, _) => match **o {
                Expr::Const(v, w) if base(b) => Some(sign_extend(v, w)),
                _ => None,
            },
            a if base(a) => Some(0),
            _ => None,
        }
    };
    let mut furthest: Vec<Option<i64>> = vec![Some(0); n];
    let note = |a: &Expr,
                w: u8,
                fl: bool,
                access: &mut Vec<Vec<(u8, bool, i64)>>,
                furthest: &mut Vec<Option<i64>>| {
        if let Some((i, step)) = base_of(a)
            && i < n
        {
            access[i].push((w, fl, step));
            furthest[i] = match (furthest[i], fixed(a)) {
                (Some(m), Some(o)) => Some(m.max(o)),
                _ => None,
            };
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Store(a, v, w) = &s.kind {
                note(a, *w, v.is_float(), &mut access, &mut furthest);
            }
            if let StmtKind::Call {
                callee: c, args, ..
            } = &s.kind
            {
                // Called through: a pointer to a function.
                if let Callee::Ptr(pe) = c
                    && let Some(i) = param_index(pe)
                    && i < n
                    && passed[i].is_none()
                    && !crate::switches::on("KIRE_CALLED_PARAM_OFF")
                {
                    passed[i] = Some(CType {
                        text: "int64_t (*)()".into(),
                        size: f.full as u32,
                        kind: TKind::Pointer,
                        pointee: None,
                    });
                }
                // An atomic update (`__atomic_fetch_add(a1 + 192, 1, 5)`, a
                // reference count): its first argument is an address it reads
                // and writes, as wide as the value.
                if let Callee::Named(name) = c
                    && (name.starts_with("__atomic_") || name.starts_with("__sync_"))
                    && let [a, v, ..] = &args[..]
                {
                    note(a, v.width(), false, &mut access, &mut furthest);
                }
                for (k, a) in args.iter().enumerate() {
                    if let Some(i) = param_of(a)
                        && i < n
                        && passed[i].is_none()
                        && let Some(t) = callee(c, k).filter(|t| t.kind == TKind::Pointer)
                    {
                        passed[i] = Some(t);
                    }
                    if let Some(t) = callee(c, k).filter(|t| t.kind == TKind::Pointer) {
                        // What it points at passed as a pointer.
                        if let Expr::Load(x, w, false) = a
                            && *w == f.full
                            && let Some((i, 0)) = base_of(x)
                            && i < n
                        {
                            to_ptrs[i] = true;
                        }
                        // The address of a slot holding it passed as a `T*`:
                        // it is a `T` (`ASN1_item_free(a1, it)` passing
                        // `&var_10` on as an `ASN1_VALUE**`).
                        if let Expr::StackAddr(o) = a
                            && let Some(&i) = held_in.get(o)
                            && i < n
                            && passed[i].is_none()
                            && let Some(p) =
                                t.pointee.as_deref().filter(|p| p.kind == TKind::Pointer)
                        {
                            passed[i] = Some(p.clone());
                        }
                    }
                    // A member's address passed where a pointer is expected
                    // (`X509V3_add1_i2d(a1 + 8, ...)`): the parameter points
                    // at something with that member (of a type not known).
                    if let Expr::Bin(BinOp::Add, b, o, _) = a
                        && let Expr::Const(off, _) = **o
                        && off > 0
                        && off < 1 << 16
                        && let Some(i) = param_index(b)
                        && i < n
                        && callee(c, k).is_some_and(|t| t.kind == TKind::Pointer)
                    {
                        members[i] = true;
                    }
                }
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Load(a, w, fl) => {
                        note(a, *w, *fl, &mut access, &mut furthest);
                        if let Some((Expr::Load(inner, iw, false), _)) = match &**a {
                            Expr::Load(..) => Some((&**a, 0)),
                            Expr::Bin(BinOp::Add, b, o, _) if matches!(**o, Expr::Const(..)) => {
                                Some((&**b, 0))
                            }
                            _ => None,
                        } && *iw == f.full
                            && let Some((i, 0)) = base_of(inner)
                            && i < n
                        {
                            to_ptrs[i] = true;
                        }
                    }
                    // (AArch64's atomics are expressions.)
                    Expr::Call(c, args) => {
                        if let Callee::Named(name) = &**c
                            && (name.starts_with("__atomic_") || name.starts_with("__sync_"))
                            && let [a, v, ..] = &args[..]
                        {
                            note(a, v.width(), false, &mut access, &mut furthest);
                        }
                    }
                    _ => {}
                });
            }
        }
    }
    let ptr = f.full as u32;
    (0..n)
        .map(|i| {
            if f.params[i].1 < f.full
                || matches!(f.params[i].0, Loc::Reg(r) if super::simplify::is_vec(r))
            {
                return None;
            }
            if let Some(t) = passed[i].clone() {
                // (A callee's `int64_t*`, found as here from its reads, is a
                // `void**` where what is read is used as a pointer.)
                let word = t.pointee.as_deref().is_some_and(|p| {
                    matches!(p.kind, TKind::Int | TKind::Uint)
                        && p.size == f.full as u32
                        && p.text.starts_with("int")
                });
                if word && to_ptrs[i] {
                    return Some(void_ptr_ptr(ptr));
                }
                return Some(t);
            }
            let mut acc: Vec<(u8, bool, i64)> = access[i].clone();
            if acc.is_empty() {
                return members[i].then(|| CType {
                    text: "void*".into(),
                    size: ptr,
                    kind: TKind::Pointer,
                    pointee: None,
                });
            }
            // A vectorized loop reads 16 bytes at a time what the rest of
            // the code reads one element at a time: the elements say.
            if acc.iter().any(|a| a.0 <= 8) {
                acc.retain(|a| a.0 <= 8);
            }
            // The most common access; wider ones of the same kind (two
            // floats at a time) go with it.
            let mut counts: BTreeMap<(u8, bool), usize> = BTreeMap::new();
            for a in &acc {
                *counts.entry((a.0, a.1)).or_default() += 1;
            }
            let ((w, fl), most) = counts
                .iter()
                .max_by_key(|(k, c)| (**c, std::cmp::Reverse(k.0)))
                .map(|(k, c)| (*k, *c))
                .unwrap_or(((acc[0].0, acc[0].1), 1));
            // (Read only at fixed offsets, reaching 16 bytes in: a record's
            // fields, `a1[72] & 2` a flag's byte rather than a string's
            // 73rd character. A plain pointer, which struct recovery may
            // make that record.)
            //
            // (And bytes read only at fixed offsets, none at the start,
            // one 4 or more in: a record's byte fields, Lua's `L->status`
            // as `a1[6]`, not a string read at its 7th character; a
            // string is read at its start or along. Since change 525,
            // `KIRE_BYTE_FIELDS_AS_CHARS`: a `char*`, which made Lua's
            // `lua_State*` one in 60 functions, passed up to callers.)
            let byte_fields = !crate::switches::on("KIRE_BYTE_FIELDS_AS_CHARS")
                && furthest[i].is_some_and(|m| m >= 4)
                && acc.iter().all(|a| a.0 == 1 && !a.1 && a.2 != 0);
            let record = furthest[i].is_some_and(|m| m >= 16) || byte_fields;
            let uniform = !record
                && w <= 8
                && most * 3 >= acc.len() * 2
                && acc.iter().all(|&(x, xf, step)| {
                    x % w == 0 && (xf == fl || x > w) && step % w as i64 == 0
                });
            let pointee = if uniform {
                let text = match (fl, w) {
                    (true, 4) => "float".to_string(),
                    (true, _) => "double".to_string(),
                    (false, 1) => "char".to_string(),
                    (false, w) if w == f.full && to_ptrs[i] => "void*".to_string(),
                    (false, w) => format!("int{}_t", w as u32 * 8),
                };
                let kind = match () {
                    _ if fl => TKind::Float,
                    _ if text == "void*" => TKind::Pointer,
                    _ => TKind::Int,
                };
                Some(Box::new(CType {
                    text,
                    size: w as u32,
                    kind,
                    pointee: None,
                }))
            } else {
                None
            };
            Some(CType {
                text: match &pointee {
                    Some(p) => format!("{}*", p.text),
                    None => "void*".into(),
                },
                size: ptr,
                kind: TKind::Pointer,
                pointee,
            })
        })
        .collect()
}

/// The parameters the function returns as they came, on some path
/// (`return a1;`, `return x ? a1 : 0;`): see `Summary::returned`.
pub fn returned_params(f: &Func) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let StmtKind::Return(Some(e)) = &st.kind else {
            continue;
        };
        let p = match e {
            Expr::Param(i, w) if *w == f.full => Some(*i),
            Expr::Select(_, a, b) => match (&**a, &**b) {
                (Expr::Param(i, w), _) | (_, Expr::Param(i, w)) if *w == f.full => Some(*i),
                _ => None,
            },
            _ => None,
        };
        if let Some(i) = p
            && let Ok(i) = u8::try_from(i)
            && !out.contains(&i)
        {
            out.push(i);
        }
    }
    out.sort_unstable();
    out
}

/// `void**`, as `infer_param_types` writes it.
fn void_ptr_ptr(ptr: u32) -> super::proto::CType {
    use super::proto::{CType, TKind};
    CType {
        text: "void**".into(),
        size: ptr,
        kind: TKind::Pointer,
        pointee: Some(Box::new(CType {
            text: "void*".into(),
            size: ptr,
            kind: TKind::Pointer,
            pointee: None,
        })),
    }
}

/// The type of what the function returns, when every return gives back
/// one typed parameter (or 0, a null pointer): `char *strchr(char *s, ...)`.
pub fn infer_ret_type(
    f: &Func,
    types: &[Option<super::proto::CType>],
) -> Option<super::proto::CType> {
    let (rl, _) = f.returns?;
    let mut found: Option<usize> = None;
    for b in &f.blocks {
        for s in &b.stmts {
            let StmtKind::Return(Some(e)) = &s.kind else {
                continue;
            };
            let i =
                match e {
                    Expr::Const(0, _) => continue,
                    Expr::Zext(z, ..) if matches!(**z, Expr::Const(0, _)) => continue,
                    Expr::Param(i, _) => *i as usize,
                    Expr::Loc(l) if *l == rl => return None,
                    // (A parameter's register, still holding what came in or
                    // that stepped (`p++`): not given a value of something else;
                    // OpenSSL's `CRYPTO_strndup` returns its copy in rcx, the
                    // fourth parameter's register, long after.)
                    Expr::Loc(Loc::Reg(r))
                        if crate::switches::on("KIRE_RET_PTR_COPIES_OFF")
                            || !f.blocks.iter().flat_map(|b| &b.stmts).any(|st| {
                                match &st.kind {
                                    StmtKind::Assign(Loc::Reg(d), e) if d == r => {
                                        e.count_loc(Loc::Reg(*r)) == 0
                                    }
                                    StmtKind::Call {
                                        ret: Some(Loc::Reg(d)),
                                        ..
                                    } => d == r,
                                    _ => false,
                                }
                            }) =>
                    {
                        f.params.iter().position(|(p, _)| *p == Loc::Reg(*r))?
                    }
                    _ => return None,
                };
            if found.is_some_and(|x| x != i) {
                return None;
            }
            found = Some(i);
        }
    }
    types.get(found?)?.clone()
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
    let ssa = super::ssa::Ssa::build(f);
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
                let zero_upper = match ssa.before(bi, i, super::ssa::Var::Reg(r)) {
                    Some(super::ssa::Def::Stmt(db, ds)) => {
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

/// A block that only returns a value, jumped to from several places (the
/// compiler's one way out: `result = 10; break; ... return result;`): the
/// return copied onto each jump to it, so each way returns its own value
/// (`return 10;`), as the source most often has it (a `case` that returns,
/// an early `return`). Whether anything was copied.
pub fn copy_value_returns(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_RETURN_COPY_OFF") {
        return false;
    }
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let blk = &f.blocks[b];
        // (Three ways in at least: with two, `if (n > 0) { ... } else s =
        // 0; return s;` is the source's one return as often as not.)
        if b == 0 || blk.preds.len() < 3 || !blk.succs.is_empty() {
            continue;
        }
        let mut real = blk
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop));
        let ret = match (real.next(), real.next()) {
            (Some(s), None) if matches!(s.kind, StmtKind::Return(Some(_))) => s.clone(),
            _ => continue,
        };
        let start = blk.start;
        let preds = blk.preds.clone();
        // (Every way that jumps to it: one left with the block would be
        // where other ways, tests chained with `||`, still go, apart
        // from the copies; nothing left, the block is no longer reached.)
        let skip = usize::from(crate::switches::on("KIRE_RETURN_COPY_KEEP_ONE"));
        for &p in &preds[skip..] {
            let pb = &f.blocks[p];
            if p == b || pb.succs.len() != 1 || pb.succs[0] != b {
                continue;
            }
            let Some(last) = pb
                .stmts
                .iter()
                .rposition(|s| !matches!(s.kind, StmtKind::Nop))
            else {
                continue;
            };
            if !matches!(pb.stmts[last].kind, StmtKind::Jump(a) if a == start) {
                continue;
            }
            // (Not an arm of an `if` whose other way is the return itself,
            // or another block that goes straight on to it: `if (sz != 0)
            // top++; return sz;`, `if (f != 0) r = f(); return r;` and `if
            // (n != 0) t = t / n; else t = 0; return t;` (`return n ? t / n
            // : 0;`) go on to it.)
            let arm_of_if = pb.preds.len() == 1 && {
                let qi = pb.preds[0];
                let q = &f.blocks[qi];
                q.succs.len() == 2
                    && q.succs.iter().all(|&o| {
                        o == p || o == b || f.blocks[o].preds == [qi] && f.blocks[o].succs == [b]
                    })
            };
            if arm_of_if {
                continue;
            }
            let pb = &mut f.blocks[p];
            let mut r = ret.clone();
            r.addrs.extend(pb.stmts[last].addrs.iter().copied());
            pb.stmts[last] = r;
            pb.succs.clear();
            f.blocks[b].preds.retain(|&q| q != p);
            changed = true;
        }
        // (No way left in: the block is gone, every way has its copy.)
        if f.blocks[b].preds.is_empty() {
            f.blocks[b].stmts.clear();
        }
    }
    changed
}

/// A floating-point register given memory by a choice, `d7 = c ? *(int64_t*)p
/// : d7` (32-bit ARM's `vmovne d7, r0, r1` of two registers loaded from
/// it): a `double` there, its bits, where C converted the integer (stripped
/// or not, SQLite's `avgFinalize`). Change 1025.
pub fn floats_chosen(f: &mut Func) {
    if crate::switches::on("KIRE_CHOSEN_FLOATS_OFF") {
        return;
    }
    fn float(e: &mut Expr) {
        match e {
            Expr::Load(_, 4 | 8, fl) => *fl = true,
            Expr::Select(_, a, b) => {
                float(a);
                float(b);
            }
            _ => {}
        }
    }
    for s in f.all_stmts_mut() {
        if let StmtKind::Assign(Loc::Reg(r) | Loc::Web(r, _), e @ Expr::Select(..)) = &mut s.kind
            && super::simplify::is_vec(*r)
        {
            float(e);
        }
    }
}

/// Two or four values put together in a vector register to be stored at
/// once: the stores they are. GCC's `movq xmm0, rax; movq xmm1, rdx;
/// punpcklqdq xmm0, xmm1; movups [rbx+8], xmm0` for `hash->lookup =
/// hash_str_lookup; hash->compare = hash_str_compare;`, which was
/// `*(__m128*)&hash->lookup = _mm_unpacklo_epi64(__bits_double(...),
/// __bits_double(...))`. Change 1028.
pub fn stores_of_built_vectors(f: &mut Func) {
    if crate::switches::on("KIRE_BUILT_VECTOR_STORES_OFF") {
        return;
    }
    let mut uses: HashMap<Loc, usize> = HashMap::default();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in s.uses() {
            *uses.entry(l).or_default() += 1;
        }
    }
    let touches = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| hit |= matches!(x, Expr::Load(..) | Expr::Call(..) | Expr::Unknown(_)));
        hit
    };
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            let StmtKind::Store(addr, v, 16) = &b.stmts[i].kind else {
                i += 1;
                continue;
            };
            // The value where it is stored, or in a variable set above in the
            // block and read by nothing else.
            let (mut parts, from) = match v {
                Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) if uses.get(l) == Some(&1) => {
                    let Some(d) = b.stmts[..i].iter().rposition(|s| s.defs().contains(l)) else {
                        i += 1;
                        continue;
                    };
                    let StmtKind::Assign(_, e) = &b.stmts[d].kind else {
                        i += 1;
                        continue;
                    };
                    (vector_parts(e), Some((d, *l)))
                }
                e => (vector_parts(e), None),
            };
            // (What a part reads is what it read where the vector was made.)
            if let (Some(ps), Some((d, _))) = (&parts, from) {
                let mut reads = Vec::new();
                for p in ps {
                    p.reads(&mut reads);
                }
                if ps.iter().any(touches)
                    || b.stmts[d + 1..i].iter().any(|s| s.defs().iter().any(|x| reads.contains(x)))
                {
                    parts = None;
                }
            }
            let Some(ps) = parts else {
                i += 1;
                continue;
            };
            // (One that reads memory goes first; two might read what the
            // first store changes.)
            let first: Vec<usize> = (0..ps.len()).filter(|&k| touches(&ps[k])).collect();
            if first.len() > 1 || touches(addr) {
                i += 1;
                continue;
            }
            let addr = addr.clone();
            let w = (16 / ps.len()) as u8;
            let old = b.stmts[i].clone();
            let mut order: Vec<usize> = first.clone();
            order.extend((0..ps.len()).filter(|k| !first.contains(k)));
            let new: Vec<Stmt> = order
                .iter()
                .map(|&k| {
                    let at = (k * w as usize) as i64;
                    let a = match (&addr, at) {
                        (_, 0) => addr.clone(),
                        (Expr::StackAddr(o), at) => Expr::StackAddr(o + at),
                        (Expr::Bin(BinOp::Add, p, c, cw), at) if let Expr::Const(c, vw) = **c => {
                            Expr::Bin(BinOp::Add, p.clone(), Box::new(Expr::Const(c.wrapping_add(at as u64), vw)), *cw)
                        }
                        (p, at) => Expr::Bin(
                            BinOp::Add,
                            Box::new(p.clone()),
                            Box::new(Expr::Const(at as u64, f.full)),
                            f.full,
                        ),
                    };
                    let mut s = old.clone();
                    s.kind = StmtKind::Store(a, ps[k].clone(), w);
                    s
                })
                .collect();
            let n = new.len();
            b.stmts.splice(i..=i, new);
            if let Some((d, _)) = from {
                b.stmts[d].kind = StmtKind::Nop;
            }
            i += n;
        }
    }
}

/// The two 8-byte or four 4-byte values a vector is made of.
fn vector_parts(e: &Expr) -> Option<Vec<Expr>> {
    fn made<'a>(e: &'a Expr, names: &[&str]) -> Option<(&'a Expr, &'a Expr)> {
        match e {
            Expr::Call(c, args) => match (&**c, &args[..]) {
                (Callee::Named(n), [a, b]) if names.contains(&n.as_str()) => Some((a, b)),
                _ => None,
            },
            Expr::Bits(x, 16, _) => made(x, names),
            _ => None,
        }
    }
    // The low `w` bytes, where they are a number of its own.
    fn low(e: &Expr, w: u8) -> Option<Expr> {
        match e {
            Expr::Bits(x, bw, _) if *bw >= w => low(x, w),
            Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if super::simplify::is_vec(*r) => None,
            Expr::Load(_, lw, _) => (*lw == w).then(|| e.clone()),
            Expr::Call(..) | Expr::Unknown(_) => None,
            e if super::simplify::width(e) == w => Some(e.clone()),
            _ => None,
        }
    }
    let (a, b) = made(e, &["_mm_unpacklo_epi64", "_mm_unpacklo_pd"])?;
    if let (Some(a), Some(b)) = (low(a, 8), low(b, 8)) {
        return Some(vec![a, b]);
    }
    let four = &["_mm_unpacklo_epi32", "_mm_unpacklo_ps"];
    let (a0, a1) = made(a, four)?;
    let (b0, b1) = made(b, four)?;
    Some(vec![low(a0, 4)?, low(a1, 4)?, low(b0, 4)?, low(b1, 4)?])
}

/// Stack memory taken at run time (`p = &var - n`, an `alloca`) reached
/// again from where the stack pointer was before, `*(&var + -n)`: from
/// `p`, the only one of the two C has a word for (Clang's BusyBox
/// `echo_dg`: `lsa->len = n` was written to `(char*)var_28 + -rcx`, below
/// the function's own variables). Within a block, until `p` or what `n`
/// is worked out from changes. Change 1025.
pub fn alloca_addresses(f: &mut Func) {
    if crate::switches::on("KIRE_ALLOCA_ADDRESS_OFF") {
        return;
    }
    let full = f.full;
    // (Windows x64: what is taken lies above the room every call's
    // arguments get at the stack pointer, `(rsp - n) + 32`, and `alloca`
    // gives its address, not the stack pointer: with the 32 added what is
    // written there ran past its end. x64 SDL3's `RenderPointsWithRects`.
    // Change 1026.)
    if f.conv == super::Conv::Win64 {
        for s in f.all_stmts_mut() {
            s.map_exprs(&mut |e| match e {
                Expr::Bin(BinOp::Add, a, k, _)
                    if matches!(*k, Expr::Const(k, _) if (0x20..=0x100).contains(&k) && k % 16 == 0)
                        && matches!(&*a, Expr::Bin(BinOp::Sub, sp, n, _)
                            if matches!(**sp, Expr::StackAddr(_)) && !matches!(**n, Expr::Const(..))) =>
                {
                    *a
                }
                e => e,
            });
        }
    }
    for b in &mut f.blocks {
        let mut taken: Vec<(Loc, i64, Expr)> = Vec::new();
        for s in &mut b.stmts {
            if !taken.is_empty() {
                s.map_exprs(&mut |e| {
                    let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, n, w) = &e else { return e };
                    let Expr::StackAddr(o) = **a else { return e };
                    let n = match (op, &**n) {
                        (BinOp::Add, Expr::Neg(n, _)) => &**n,
                        (BinOp::Sub, n) => n,
                        _ => return e,
                    };
                    match taken.iter().find(|(_, to, tn)| *to == o && tn == n) {
                        Some((l, ..)) if *w == full => Expr::Loc(*l),
                        _ => e,
                    }
                });
            }
            let defs = s.defs();
            taken.retain(|(l, _, n)| {
                let mut reads = vec![*l];
                n.reads(&mut reads);
                !reads.iter().any(|r| defs.contains(r))
            });
            if let StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Web(..)), Expr::Bin(BinOp::Sub, a, n, _)) = &s.kind
                && let Expr::StackAddr(o) = **a
                && !matches!(**n, Expr::Const(..))
                && {
                    // (Of registers alone: memory may change on the way.)
                    let mut plain = true;
                    n.walk(&mut |x| plain &= !matches!(x, Expr::Load(..) | Expr::Call(..) | Expr::Loc(Loc::Stack(..))));
                    let mut reads = Vec::new();
                    n.reads(&mut reads);
                    plain && !reads.contains(l)
                }
            {
                taken.push((*l, o, (**n).clone()));
            }
        }
    }
}

/// A jump through a table whose address is worked out into the register
/// the index was in (`movzx edx, dl; movsxd rdx, [rcx+rdx*4]; add rdx,
/// rcx; jmp rdx`): the address in a variable of its own, so that the
/// `switch` is on the register's value before (it was printed on the
/// address: `rdx = table + table[(uint8_t)rdx]; switch ((uint8_t)rdx)`).
pub fn split_jump_targets(f: &mut Func) {
    let mut next: HashMap<u8, u16> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Web(r, n) = l {
                    let e = next.entry(r).or_insert(1);
                    *e = (*e).max(n + 1);
                }
            }
        }
    }
    for b in &mut f.blocks {
        let Some(last) = b.stmts.len().checked_sub(1) else {
            continue;
        };
        let StmtKind::IndirectJump(Expr::Loc(l), targets) = &b.stmts[last].kind else {
            continue;
        };
        if targets.is_empty() {
            continue;
        }
        let l = *l;
        let Some(r) = l.reg_base() else { continue };
        let Some(i) = b.stmts[..last].iter().rposition(|s| s.defs().contains(&l)) else {
            continue;
        };
        let StmtKind::Assign(dst, x) = &b.stmts[i].kind else {
            continue;
        };
        let mut reads = Vec::new();
        x.reads(&mut reads);
        // (Only where it reads what it writes, and nothing in between
        // reads the address.)
        if *dst != l
            || !reads.contains(&l)
            || b.stmts[i + 1..last].iter().any(|s| s.uses().contains(&l))
        {
            continue;
        }
        // (From 1: value 0 is the register's own name.)
        let n = next.entry(r).or_insert(1);
        let new = Loc::Web(r, *n);
        *n += 1;
        let x = x.clone();
        b.stmts[i].kind = StmtKind::Assign(new, x);
        if let StmtKind::IndirectJump(e, _) = &mut b.stmts[last].kind {
            *e = Expr::Loc(new);
        }
    }
}

/// Jumps through one table of labels from many places (an interpreter that
/// dispatches again at the end of each opcode's code, GNU C's `goto
/// *table[op]`: qjs's `JS_CallInternal`, gcc Lua's `luaV_execute`): one
/// block does the jump, the others set its index and go there. The
/// handlers then become one `switch` in a loop, not a `switch` at every
/// place that jumps (each with a `goto` per entry: 54,461 in qjs).
/// Only where every place reads the same table the same way, by an index
/// that differs (checked by putting a variable in its place).
pub fn merge_dispatch(f: &mut Func) {
    if crate::switches::on("KIRE_NO_DISPATCH_MERGE") {
        return;
    }
    let mut groups: BTreeMap<Vec<u64>, Vec<usize>> = BTreeMap::new();
    for (i, b) in f.blocks.iter().enumerate() {
        if let Some(StmtKind::IndirectJump(_, ts)) = b.stmts.last().map(|s| &s.kind)
            && ts.len() >= 8
        {
            groups.entry(ts.clone()).or_default().push(i);
        }
    }
    groups.retain(|_, v| v.len() >= 2);
    if groups.is_empty() {
        return;
    }
    let mut next: HashMap<u8, u16> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs().into_iter().chain(s.uses()) {
                if let Loc::Web(r, n) = l {
                    let e = next.entry(r).or_insert(1);
                    *e = (*e).max(n + 1);
                }
            }
        }
    }
    let mut changed = false;
    for (targets, sites) in groups {
        // Each place: the address it jumps to worked out in full, the
        // statement that worked it out (dropped), its index.
        let mut info = Vec::new();
        for &b in &sites {
            let stmts = &f.blocks[b].stmts;
            let last = stmts.len() - 1;
            let StmtKind::IndirectJump(e, _) = &stmts[last].kind else {
                continue;
            };
            let mut x = e.clone();
            let mut def = None;
            if let Expr::Loc(l) = e
                && let Some(i) = stmts[..last].iter().rposition(|s| s.defs().contains(l))
                && let StmtKind::Assign(_, v) = &stmts[i].kind
                && !v.has_call()
            {
                let mut reads = Vec::new();
                v.reads(&mut reads);
                let changed_after = stmts[i + 1..last]
                    .iter()
                    .any(|s| s.defs().iter().any(|d| reads.contains(d)) || s.uses().contains(l));
                if !changed_after {
                    x = v.clone();
                    def = Some(i);
                }
            }
            // (The index the table is read with.)
            let Some(idx) = x.scaled_index() else {
                info.clear();
                break;
            };
            info.push((b, x, idx, def));
        }
        if info.len() != sites.len() {
            continue;
        }
        // The variable for the index: a value of a register some place's
        // index is in (a value of its own whatever the register: only its
        // name comes from it).
        let mut reg = None;
        for (_, _, idx, _) in &info {
            idx.walk(&mut |e| {
                if reg.is_none()
                    && let Expr::Loc(l) = e
                {
                    reg = l.reg_base();
                }
            });
        }
        let reg = reg.unwrap_or(0);
        let n = next.entry(reg).or_insert(1);
        let w = Loc::Web(reg, *n);
        let put = |x: &Expr, idx: &Expr| {
            x.clone()
                .map(&mut |e| if &e == idx { Expr::Loc(w) } else { e })
        };
        let template = put(&info[0].1, &info[0].2);
        if info.iter().any(|(_, x, idx, _)| put(x, idx) != template) {
            continue;
        }
        *n += 1;
        // The block that jumps: at an address no block starts at (the
        // first place's jump, or just past it).
        let first_jump = f.blocks[info[0].0].stmts.last().unwrap().clone();
        let mut at = first_jump
            .addrs
            .first()
            .copied()
            .unwrap_or(f.blocks[info[0].0].start);
        while f.index_of(at).is_some() {
            at += 1;
        }
        for (b, _, idx, def) in &info {
            let stmts = &mut f.blocks[*b].stmts;
            let jump = stmts.pop().unwrap();
            let set = StmtKind::Assign(w, idx.clone());
            match def {
                Some(i) => stmts[*i].kind = set,
                None => stmts.push(Stmt {
                    kind: set,
                    addrs: jump.addrs.clone(),
                }),
            }
            stmts.push(Stmt {
                kind: StmtKind::Jump(at),
                addrs: jump.addrs,
            });
        }
        f.blocks.push(Block {
            start: at,
            stmts: vec![Stmt {
                kind: StmtKind::IndirectJump(template, targets),
                addrs: first_jump.addrs,
            }],
            succs: Vec::new(),
            preds: Vec::new(),
        });
        changed = true;
    }
    if changed {
        f.link();
    }
}

/// A copy of the function whose register reads are the parameter the
/// register may hold: one that some path to the read brings it and no
/// path a different one (`r4 = a3` before a join, a length computed into
/// r4 on the other path, `r4` read after it: `a3`), for `pair_params`.
/// (None: two different parameters.)
fn param_copies(f: &Func) -> Func {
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
                        Expr::Loc(Loc::Reg(r)) if matches!(h.get(&r), Some(Some(_))) => h[&r].clone().unwrap(),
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

/// A function without a prototype that returns a struct through memory
/// its caller gives (x86-64, either convention): the struct's size. The
/// calling convention's contract (run on the parameters `params` found):
/// the first parameter, the hidden pointer, given back as the result on
/// every return; nothing read through it, only stored at fixed offsets
/// (or given on as another such function's hidden pointer, `return
/// g(...)`, or cleared by `memset(p, 0, n)`); and more bytes than the
/// convention returns in registers (16 on x86-64 System V, 8 on Win64).
/// `callee`: another function's size where it returns one so.
pub fn ret_mem_blind(f: &Func, callee: &dyn Fn(&Callee) -> Option<u32>) -> Option<u32> {
    if f.proto.is_some() || crate::switches::on("KIRE_RET_MEM_FIND_OFF") {
        return None;
    }
    let limit = match f.conv {
        Conv::SysV => 16,
        Conv::Win64 => 8,
        _ => return None,
    };
    let (int_regs, _) = super::arg_reg_lists(f.conv);
    if f.params.first().map(|p| p.0) != Some(Loc::Reg(*int_regs.first()?)) {
        return None;
    }
    let p0 = |e: &Expr| matches!(e, Expr::Param(0, w) if *w == f.full);
    let mentions = |e: &Expr| {
        let mut m = false;
        e.walk(&mut |x| m |= matches!(x, Expr::Param(0, _)));
        m
    };
    // The offset from the hidden pointer an address is at.
    let offset = |a: &Expr| -> Option<i64> {
        match a {
            e if p0(e) => Some(0),
            Expr::Bin(BinOp::Add, x, c, _) if p0(x) => match **c {
                Expr::Const(k, _) => Some(k as i64),
                _ => None,
            },
            _ => None,
        }
    };
    let mut end: i64 = 0;
    let mut returns = 0;
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Store(a, v, w) => {
                if mentions(v) {
                    return None;
                }
                if mentions(a) {
                    let o = offset(a)?;
                    if o < 0 {
                        return None;
                    }
                    end = end.max(o + *w as i64);
                }
            }
            StmtKind::Return(Some(e)) => {
                if !p0(e) {
                    return None;
                }
                returns += 1;
            }
            StmtKind::Return(None) => return None,
            // (Copied to a register: what it holds is read as the
            // parameter.)
            StmtKind::Assign(Loc::Reg(_), e) if p0(e) => {}
            StmtKind::Call { callee: c, args, .. } => {
                let mut rest = args.iter();
                if let Some(first) = args.first()
                    && p0(first)
                {
                    rest.next();
                    if let Some(n) = callee(c) {
                        end = end.max(n as i64);
                    } else if let Callee::Named(name) = c
                        && matches!(name.as_str(), "memset" | "__memset_chk")
                        && let Some(Expr::Const(n, _)) = args.get(2)
                        && matches!(args.get(1), Some(Expr::Const(0, _)))
                    {
                        end = end.max(*n as i64);
                    } else {
                        return None;
                    }
                }
                if rest.any(&mentions) {
                    return None;
                }
                if let Callee::Ptr(t) = c
                    && mentions(t)
                {
                    return None;
                }
            }
            _ => {
                for e in st.exprs() {
                    if mentions(e) {
                        return None;
                    }
                }
            }
        }
    }
    (returns > 0 && end > limit && end <= 0x10000).then_some(end as u32)
}

/// The decompiler's own stand-ins for instructions that give no result
/// (`rep movsd` as `__movs4`, `fldcw` as `__x87_setcw`): calls nothing
/// returns from.
pub(crate) fn no_result_stand_in(n: &str) -> bool {
    ["__movs", "__stos", "__back_", "__writefs", "__writegs"]
        .iter()
        .any(|p| n.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())))
        // (AArch64's stores too, `vst2q_u32(p, a, b)`: change 1009.)
        || (n.starts_with("vst")
            && super::neon::helper(n).is_some()
            && !crate::switches::on("KIRE_ARM64_FLOAT_LANES_AS_ASM"))
        || matches!(
            n,
            "__x87_setcw" | "__x87_clex" | "__setmxcsr" | "__writeeflags" | "__fastfail" | "__debugbreak" | "__halt"
        )
}

/// A number times a constant built of its own multiples, as `lea` makes
/// them (`(i + i * 2) * 8`, `(i * 3) << 3`): one multiplication, `i * 24`,
/// which the size of what is indexed says. (Not `i + i * 2` alone.) After the divisions and remainders are
/// read, which are built the same way. Change 993, `KIRE_SCALED_SUMS_KEEP`.
pub fn scaled_sums(f: &mut Func) {
    if crate::switches::on("KIRE_SCALED_SUMS_KEEP") {
        return;
    }
    fn times(e: &Expr) -> (&Expr, u64) {
        match e {
            Expr::Bin(BinOp::Mul, x, k, _) => match **k {
                Expr::Const(k, _) => (&**x, k),
                _ => (e, 1),
            },
            Expr::Bin(BinOp::Shl, x, k, _) => match **k {
                Expr::Const(k, _) if k < 16 => (&**x, 1 << k),
                _ => (e, 1),
            },
            e => (e, 1),
        }
    }
    let full = f.full;
    let one = |e: Expr| -> Expr {
        let Expr::Bin(op, _, _, w) = &e else { return e };
        if *w != full {
            return e;
        }
        let made = |x: &Expr, k: u64| Expr::Bin(BinOp::Mul, Box::new(x.clone()), Box::new(Expr::Const(k, *w)), *w);
        match op {
            BinOp::Mul | BinOp::Shl => {
                let (x, k) = times(&e);
                // (`i + i * 2` under it: three of them.)
                let (y, j) = match x {
                    Expr::Bin(BinOp::Add, p, q, _) => {
                        let ((y, i), (z, j)) = (times(p), times(q));
                        let plain = !matches!(y, Expr::Const(..)) && !y.reads_memory();
                        if y == z && plain && i < 1 << 20 && j < 1 << 20 { (y, i + j) } else { (x, 1) }
                    }
                    x => times(x),
                };
                if k > 1 && j > 1 && !j.is_power_of_two() && j < 1 << 20 && k < 1 << 20 { made(y, j * k) } else { e }
            }
            _ => e,
        }
    };
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        s.map_exprs(&mut |e| e.map(&mut |x| one(x)));
    }
}
