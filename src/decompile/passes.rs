//! The passes that turn lifted statements into something readable.

use crate::hmap::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

use super::Conv;
use super::ir::*;
use super::simplify::simplify;

mod calls;
mod conditions;
mod frame;
mod param_types;
mod params;
mod patterns;
mod propagate;
mod returns;
mod summary;

pub use calls::*;
pub use conditions::*;
pub use frame::*;
pub use param_types::*;
pub use params::*;
pub use patterns::*;
pub use propagate::*;
pub use returns::*;
pub use summary::*;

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
    /// An ELF file's: a variadic call's arguments are where others' are
    /// (Windows on ARM64 passes a `double` as an integer there, Apple all
    /// of them on the stack).
    pub elf: bool,
    /// Sixteen byte slots holding AArch64's `long double`s whose bytes are
    /// read on their own too (`quads`).
    pub quad_slots: BTreeSet<i64>,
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
    /// The arguments the methods of the class its first parameter points
    /// at take, by their slot's offset in the vtable: the width of each
    /// (`virtuals::own_methods`).
    pub own_methods: HashMap<i64, Vec<u8>>,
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
            if let Some(last) = self.blocks[i].stmts.last_mut()
                && let StmtKind::Jump(t) = last.kind
                && !by_start.contains_key(&t)
            {
                last.kind = StmtKind::Call {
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

// ---------------------------------------------------------------------------
// The stack frame
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Calls, parameters and the return value
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Propagation and dead code
// ---------------------------------------------------------------------------
