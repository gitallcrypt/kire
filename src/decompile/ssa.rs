//! Static single assignment, as a view over the statements: which
//! definition each use of a variable reads, whatever path led there.
//!
//! The variables are the registers, the flags, the lifter's temporaries,
//! the stack slots (those whose address is never taken; slots that overlap
//! are one variable, so writing any of them is a new value of all) and
//! memory (written by stores, calls and instructions not translated). Where
//! paths with different values of a variable meet, a φ stands for the
//! value there (placed at the iterated dominance frontier of its
//! definitions, Cytron et al.). The statements aren't rewritten: the view
//! answers "which definition does this point see", which is all the
//! passes need to move a value from one block to another safely.

use crate::hmap::{HashMap, HashSet};
use std::cell::RefCell;

use super::ir::*;
use super::passes::Func;

thread_local! {
    /// Decompiling for the reader (not for the whole-program analysis): a
    /// stack address the same on every path is substituted too. In the
    /// analysis it isn't, because a stack address passed to a call is one
    /// type wherever it goes (`&list`), and compilers reuse a slot for
    /// variables of different types: more such calls joined unrelated
    /// structs (curl's `Curl_easy`).
    pub static FOR_READER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A variable as SSA sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    Reg(u8),
    Web(u8, u16),
    Flags,
    Temp(u32),
    /// A group of overlapping stack slots.
    Slot(u32),
    /// Everything in memory.
    Mem,
}

/// Where a value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Def {
    /// The value the function was entered with.
    Entry,
    /// Written by statement `.1` of block `.0`.
    Stmt(usize, usize),
    /// A φ at the start of the block.
    Phi(usize),
}

pub struct Ssa {
    /// Over the graph with its root (see `graph`).
    idom: Vec<usize>,
    root: usize,
    phis: HashSet<(usize, Var)>,
    /// Per block: the statements (in order) that write each variable.
    defs: Vec<HashMap<Var, Vec<usize>>>,
    slots: HashMap<(i64, u8), u32>,
    entry_memo: RefCell<HashMap<(usize, Var), Option<Def>>>,
    /// Predecessors over the graph with its root (`root` before the blocks
    /// it enters).
    preds: Vec<Vec<usize>>,
}

/// Overlapping stack slots, as groups (`Stack(-8, 8)` and `Stack(-8, 4)`
/// are one variable).
fn slot_groups(f: &Func) -> HashMap<(i64, u8), u32> {
    let mut all: Vec<(i64, u8)> = Vec::new();
    let mut note = |l: &Loc| {
        if let Loc::Stack(o, w) = l {
            all.push((*o, *w));
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            for l in s.defs() {
                note(&l);
            }
            for l in s.uses() {
                note(&l);
            }
        }
    }
    all.sort_unstable();
    all.dedup();
    let mut out = HashMap::default();
    let mut group = 0u32;
    let mut end = i64::MIN;
    for (i, &(o, w)) in all.iter().enumerate() {
        if i > 0 && o >= end {
            group += 1;
        }
        end = if i == 0 {
            o + w.max(1) as i64
        } else {
            end.max(o + w.max(1) as i64)
        };
        out.insert((o, w), group);
    }
    out
}

/// Does the statement write memory?
fn writes_memory(s: &Stmt) -> bool {
    match &s.kind {
        StmtKind::Store(..) | StmtKind::Asm { .. } => true,
        StmtKind::Call { .. } => true,
        StmtKind::Assign(_, e) => e.has_call(),
        _ => false,
    }
}

impl Ssa {
    pub fn var(&self, l: Loc) -> Option<Var> {
        Some(match l {
            Loc::Reg(r) => Var::Reg(r),
            Loc::Web(r, n) => Var::Web(r, n),
            Loc::Flags => Var::Flags,
            Loc::Temp(t) => Var::Temp(t),
            Loc::Stack(o, w) => Var::Slot(*self.slots.get(&(o, w))?),
        })
    }

    /// The variables a statement writes.
    fn written(&self, s: &Stmt) -> Vec<Var> {
        let mut v: Vec<Var> = s.defs().into_iter().filter_map(|l| self.var(l)).collect();
        if writes_memory(s) {
            v.push(Var::Mem);
        }
        v
    }

    pub fn build(f: &Func) -> Ssa {
        let n = f.blocks.len();
        let g = graph(f);
        let idom = dominators(&g);
        let mut ssa = Ssa {
            idom,
            root: n,
            phis: HashSet::default(),
            defs: vec![HashMap::default(); n + 1],
            slots: slot_groups(f),
            entry_memo: RefCell::new(HashMap::default()),
            preds: g.preds.clone(),
        };
        // Where each variable is written.
        let mut def_blocks: HashMap<Var, Vec<usize>> = HashMap::default();
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                for v in ssa.written(s) {
                    let list = ssa.defs[bi].entry(v).or_default();
                    if list.last() != Some(&si) {
                        list.push(si);
                    }
                    let blocks = def_blocks.entry(v).or_default();
                    if blocks.last() != Some(&bi) {
                        blocks.push(bi);
                    }
                }
            }
        }
        // φs at the iterated dominance frontiers (the root counts as a
        // definition of everything).
        let df = frontiers(&g, &ssa.idom);
        for (v, mut blocks) in def_blocks {
            blocks.push(n);
            let mut has: HashSet<usize> = HashSet::default();
            let mut work = blocks.clone();
            let mut seen: HashSet<usize> = blocks.into_iter().collect();
            while let Some(b) = work.pop() {
                for &y in &df[b] {
                    if has.insert(y) {
                        ssa.phis.insert((y, v));
                        if seen.insert(y) {
                            work.push(y);
                        }
                    }
                }
            }
        }
        ssa
    }

    /// The definition of `v` seen at the start of block `b`.
    fn at_entry(&self, b: usize, v: Var) -> Option<Def> {
        if let Some(d) = self.entry_memo.borrow().get(&(b, v)) {
            return *d;
        }
        // Up the dominator tree to the nearest block with a φ for `v` or
        // a write of it.
        let mut path = Vec::new();
        let mut cur = b;
        let found = loop {
            if self.phis.contains(&(cur, v)) {
                break Some(Def::Phi(cur));
            }
            if cur == self.root {
                break Some(Def::Entry);
            }
            let up = self.idom[cur];
            path.push(cur);
            if up == self.root {
                break Some(Def::Entry);
            }
            // The value at the end of the dominator.
            if let Some(&last) = self.defs[up].get(&v).and_then(|l| l.last()) {
                break Some(Def::Stmt(up, last));
            }
            cur = up;
        };
        let mut memo = self.entry_memo.borrow_mut();
        memo.insert((b, v), found);
        for p in path {
            memo.insert((p, v), found);
        }
        found
    }

    /// The definition of `v` seen just before statement `si` of block `bi`.
    /// The statements (and the entry) whose value of `v` reaches
    /// statement `si` of block `bi`, through φs; none if more than
    /// `limit` blocks are looked at.
    pub fn reaching(
        &self,
        f: &Func,
        bi: usize,
        si: usize,
        v: Var,
        limit: usize,
    ) -> Option<Vec<Def>> {
        let mut out = Vec::new();
        let mut seen: HashSet<usize> = HashSet::default();
        let mut work = vec![self.before(bi, si, v)?];
        while let Some(d) = work.pop() {
            match d {
                Def::Phi(b) => {
                    if !seen.insert(b) {
                        continue;
                    }
                    if seen.len() > limit {
                        return None;
                    }
                    for &p in self.preds.get(b)? {
                        if p >= f.blocks.len() {
                            out.push(Def::Entry);
                            continue;
                        }
                        work.push(self.before(p, f.blocks[p].stmts.len(), v)?);
                    }
                }
                d => {
                    if !out.contains(&d) {
                        out.push(d);
                    }
                }
            }
        }
        Some(out)
    }

    pub fn before(&self, bi: usize, si: usize, v: Var) -> Option<Def> {
        if let Some(list) = self.defs[bi].get(&v) {
            let i = list.partition_point(|&x| x < si);
            if i > 0 {
                return Some(Def::Stmt(bi, list[i - 1]));
            }
        }
        self.at_entry(bi, v)
    }
}

/// What a φ's value is known to be: nothing yet (only paths not looked at
/// reach it), one value on every path, or different values.
#[derive(Clone, PartialEq)]
enum Known {
    Top,
    One(Expr),
    Many,
}

impl Ssa {
    /// The value every path gives `v` at each of its φs, where it is the
    /// same simple value (a constant, a parameter, an address) on every
    /// path: a fixed point from "unknown" (a loop's own back edge doesn't
    /// stop a value its entry gives).
    fn phi_values(&self, f: &Func) -> HashMap<(usize, Var), Expr> {
        let mut known: HashMap<(usize, Var), Known> =
            self.phis.iter().map(|&k| (k, Known::Top)).collect();
        // The value a definition gives `v` (the location the use reads).
        let of_stmt = |b: usize, s: usize, v: Var| -> Known {
            match &f.blocks[b].stmts[s].kind {
                StmtKind::Assign(l, e)
                    if self.var(*l) == Some(v)
                        && (e.is_simple() || e.is_param_in_register(f.conv))
                        && (!matches!(e, Expr::StackAddr(..)) || FOR_READER.with(|x| x.get())) =>
                {
                    // (Only a write of the whole slot group's one location.)
                    if matches!(v, Var::Slot(_))
                        && self
                            .slots
                            .iter()
                            .filter(|(_, g)| Var::Slot(**g) == v)
                            .count()
                            != 1
                    {
                        return Known::Many;
                    }
                    Known::One(e.clone())
                }
                _ => Known::Many,
            }
        };
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 50 {
            changed = false;
            rounds += 1;
            let mut keys: Vec<(usize, Var)> = known.keys().copied().collect();
            keys.sort_unstable_by_key(|k| (k.0, format!("{:?}", k.1)));
            for (b, v) in keys {
                if known[&(b, v)] == Known::Many {
                    continue;
                }
                let mut acc = Known::Top;
                for &p in &self.preds[b] {
                    let k = if p == self.root {
                        Known::Many
                    } else {
                        match self.before(p, f.blocks[p].stmts.len(), v) {
                            Some(Def::Stmt(pb, ps)) => of_stmt(pb, ps, v),
                            Some(Def::Phi(q)) => known.get(&(q, v)).cloned().unwrap_or(Known::Many),
                            _ => Known::Many,
                        }
                    };
                    acc = match (acc, k) {
                        (Known::Top, k) | (k, Known::Top) => k,
                        (Known::One(a), Known::One(c)) if a == c => Known::One(a),
                        _ => Known::Many,
                    };
                    if acc == Known::Many {
                        break;
                    }
                }
                if known[&(b, v)] != acc {
                    known.insert((b, v), acc);
                    changed = true;
                }
            }
        }
        known
            .into_iter()
            .filter_map(|(k, x)| match x {
                Known::One(e) => Some((k, e)),
                _ => None,
            })
            .collect()
    }
}

/// Values the same on every path into a block (`eax = 0` on both arms of
/// an `if`, a register a loop never changes after setting it before):
/// what reads them takes the value (constant propagation over φs).
pub fn constants_across(f: &mut Func) -> bool {
    if f.blocks.len() < 2 {
        return false;
    }
    let ssa = Ssa::build(f);
    if ssa.phis.is_empty() {
        return false;
    }
    let values = ssa.phi_values(f);
    if values.is_empty() {
        return false;
    }
    let mut plan: Vec<(usize, usize, Loc, Expr)> = Vec::new();
    for (bj, b) in f.blocks.iter().enumerate() {
        for (sj, s) in b.stmts.iter().enumerate() {
            if matches!(s.kind, StmtKind::Asm { .. }) {
                continue;
            }
            let mut locs = s.uses();
            locs.sort_unstable_by_key(|l| format!("{l:?}"));
            locs.dedup();
            for l in locs {
                if !super::passes::substitutable(l) || l == Loc::Flags {
                    continue;
                }
                let Some(v) = ssa.var(l) else { continue };
                if let Some(Def::Phi(pb)) = ssa.before(bj, sj, v)
                    && let Some(e) = values.get(&(pb, v))
                {
                    plan.push((bj, sj, l, e.clone()));
                }
            }
        }
    }
    let changed = !plan.is_empty();
    for (b, s, l, e) in plan {
        f.blocks[b].stmts[s].map_exprs(&mut |x| x.subst(l, &e));
    }
    changed
}

/// Assignments nothing needs: what statements with an effect (stores,
/// calls, branches, returns) read, the assignments they read from, and so
/// on (through φs); any other assignment goes. Unlike liveness, a value
/// that only feeds itself round a loop (`k += 3` where nothing reads `k`)
/// goes too. Functions an exception can enter, or with other entries, are
/// left to liveness.
pub fn dead_across(f: &mut Func) -> bool {
    if f.blocks.len() < 2
        || !f.entry_seeds.is_empty()
        || !f.entry_notes.is_empty()
        || !f.pad_edges().is_empty()
    {
        return false;
    }
    let ssa = Ssa::build(f);
    // Candidates: plain assignments of variables, without calls.
    let candidate = |s: &Stmt| match &s.kind {
        StmtKind::Assign(l, e) => super::passes::substitutable(*l) && !e.has_call(),
        _ => false,
    };
    let mut marked: HashSet<(usize, usize)> = HashSet::default();
    let mut marked_phi: HashSet<(usize, Var)> = HashSet::default();
    let mut work: Vec<(usize, usize)> = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if !candidate(s) && !matches!(s.kind, StmtKind::Nop) {
                marked.insert((bi, si));
                work.push((bi, si));
            }
        }
    }
    // A definition is needed: it, and for a partial one (another location
    // of the slot group, or a statement that only writes some of it), what
    // it leaves of the one before.
    enum Need {
        At(usize, usize, Var, Loc),
        Phi(usize, Var),
    }
    let mut needs: Vec<Need> = Vec::new();
    loop {
        while let Some((bi, si)) = work.pop() {
            let s = &f.blocks[bi].stmts[si];
            let mut locs = s.uses();
            if let StmtKind::Return(None) = s.kind {
                locs.extend(f.returns.iter().chain(f.returns2.iter()).map(|r| r.0));
            }
            for l in locs {
                if let Some(v) = ssa.var(l) {
                    needs.push(Need::At(bi, si, v, l));
                }
            }
        }
        let Some(n) = needs.pop() else { break };
        match n {
            Need::At(bi, si, v, l) => match ssa.before(bi, si, v) {
                Some(Def::Stmt(b, s)) => {
                    let whole = matches!(&f.blocks[b].stmts[s].kind,
                        StmtKind::Assign(x, _) if *x == l);
                    if marked.insert((b, s)) {
                        work.push((b, s));
                    }
                    if !whole {
                        needs.push(Need::At(b, s, v, l));
                    }
                }
                Some(Def::Phi(b)) => needs.push(Need::Phi(b, v)),
                _ => {}
            },
            Need::Phi(b, v) => {
                if !marked_phi.insert((b, v)) {
                    continue;
                }
                for &p in &ssa.preds[b] {
                    if p == ssa.root {
                        continue;
                    }
                    let end = f.blocks[p].stmts.len();
                    match ssa.before(p, end, v) {
                        Some(Def::Stmt(pb, ps)) => {
                            if marked.insert((pb, ps)) {
                                work.push((pb, ps));
                            }
                            // (Partial: what's before it too, by any
                            // location of the variable.)
                            let whole = matches!(&f.blocks[pb].stmts[ps].kind,
                                StmtKind::Assign(x, _) if ssa.var(*x) == Some(v)
                                    && !matches!(v, Var::Slot(_)));
                            if !whole && let Some(prev) = ssa.before(pb, ps, v) {
                                match prev {
                                    Def::Stmt(qb, qs) => {
                                        if marked.insert((qb, qs)) {
                                            work.push((qb, qs));
                                        }
                                    }
                                    Def::Phi(q) => needs.push(Need::Phi(q, v)),
                                    Def::Entry => {}
                                }
                            }
                        }
                        Some(Def::Phi(q)) => needs.push(Need::Phi(q, v)),
                        _ => {}
                    }
                }
            }
        }
    }
    let mut removed = 0;
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for (si, s) in b.stmts.iter_mut().enumerate() {
            if candidate(s) && !marked.contains(&(bi, si)) {
                s.kind = StmtKind::Nop;
                removed += 1;
            }
        }
    }
    removed > 0
}

/// The control flow graph with a root before everything: the entry, and
/// every block nothing in the function leads to from there (landing pads,
/// which an exception enters; code nothing reaches), so that every block
/// has dominators and a value can't seem to reach where it doesn't. The
/// root is node `n`.
pub(crate) struct Graph {
    pub(crate) succs: Vec<Vec<usize>>,
    pub(crate) preds: Vec<Vec<usize>>,
}

impl Graph {
    /// Build a rooted CFG (with virtual root node `raw_succs.len()`) from a raw
    /// per-block successor list. Entry `0` and any unreachable subgraphs (e.g.
    /// exception handlers / landing pads) are connected from the virtual root.
    pub(crate) fn from_succs(mut succs: Vec<Vec<usize>>) -> Self {
        let n = succs.len();
        succs.push(Vec::new());
        let mut seen = vec![false; n];
        let visit = |from: usize, seen: &mut Vec<bool>, succs: &Vec<Vec<usize>>| {
            let mut work = vec![from];
            seen[from] = true;
            while let Some(b) = work.pop() {
                for &s in &succs[b] {
                    if s < n && !seen[s] {
                        seen[s] = true;
                        work.push(s);
                    }
                }
            }
        };
        if n > 0 {
            succs[n].push(0);
            visit(0, &mut seen, &succs);
        }
        // Blocks entered otherwise: those without predecessors first, then
        // any left (a loop nothing leads into).
        loop {
            let has_pred: Vec<bool> = {
                let mut v = vec![false; n];
                for (b, ss) in succs.iter().enumerate().take(n) {
                    if !seen[b] {
                        for &s in ss {
                            if s < n {
                                v[s] = true;
                            }
                        }
                    }
                }
                v
            };
            let next = (0..n)
                .find(|&b| !seen[b] && !has_pred[b])
                .or_else(|| (0..n).find(|&b| !seen[b]));
            let Some(b) = next else { break };
            succs[n].push(b);
            visit(b, &mut seen, &succs);
        }
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
        for (b, ss) in succs.iter().enumerate() {
            for &s in ss {
                if s <= n && !preds[s].contains(&b) {
                    preds[s].push(b);
                }
            }
        }
        Graph { succs, preds }
    }
}

/// Immediate post-dominator of each block (`None` when the immediate post-dominator
/// is the virtual exit node or the block has no path to exit).
pub(crate) fn post_dominators(raw_succs: &[Vec<usize>]) -> Vec<Option<usize>> {
    let n = raw_succs.len();
    if n == 0 {
        return Vec::new();
    }
    // Reverse CFG: edge `s -> b` for every `b -> s` in `raw_succs`.
    let mut rev_succs: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    let vexit = n;
    for (b, ss) in raw_succs.iter().enumerate() {
        let mut has_in_range = false;
        for &s in ss {
            if s < n {
                has_in_range = true;
                if !rev_succs[s].contains(&b) {
                    rev_succs[s].push(b);
                }
            }
        }
        if !has_in_range {
            rev_succs[vexit].push(b);
        }
    }
    // Connect any infinite-loop / unreachable tail nodes to virtual exit so
    // Cooper-Harvey-Kennedy covers every block.
    let mut seen = vec![false; n + 1];
    let mut work = vec![vexit];
    seen[vexit] = true;
    while let Some(u) = work.pop() {
        for &v in &rev_succs[u] {
            if !seen[v] {
                seen[v] = true;
                work.push(v);
            }
        }
    }
    for b in (0..n).rev() {
        if !seen[b] {
            rev_succs[vexit].push(b);
            seen[b] = true;
            work.push(b);
            while let Some(u) = work.pop() {
                for &v in &rev_succs[u] {
                    if !seen[v] {
                        seen[v] = true;
                        work.push(v);
                    }
                }
            }
        }
    }
    let mut rev_preds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (u, ss) in rev_succs.iter().enumerate() {
        for &v in ss {
            if !rev_preds[v].contains(&u) {
                rev_preds[v].push(u);
            }
        }
    }
    let g = Graph {
        succs: rev_succs,
        preds: rev_preds,
    };
    let idom = dominators(&g);
    (0..n)
        .map(|b| {
            let d = idom[b];
            (d < n && d != b).then_some(d)
        })
        .collect()
}

/// Result of SSA-based register web splitting over an arbitrary register-machine CFG.
pub(crate) struct RegisterWebs {
    /// For each definition site `(block_id, insn_idx, reg)`, its web index (`0, 1, ...`).
    pub(crate) def_web: HashMap<(usize, usize, u16), u16>,
    /// Number of definition sites belonging to `(reg, web_idx)`.
    pub(crate) web_writes: HashMap<(u16, u16), usize>,
    /// Number of use sites belonging to `(reg, web_idx)`.
    pub(crate) web_reads: HashMap<(u16, u16), usize>,
    /// Webs whose value reaches a φ join node (e.g. `if`/`else` merge, loop header, catch).
    pub(crate) web_join_live: HashSet<(u16, u16)>,
}

/// Split registers into disjoint def–use webs using Cytron et al. SSA (dominators +
/// iterated dominance frontiers + reaching definitions + union-find).
///
/// `block_ops[bi]` holds `(defs, uses)` for each instruction in block `bi`.
/// `entry_regs` lists parameter registers defined at function entry (virtual root).
pub(crate) fn split_register_webs(
    g: &Graph,
    block_ops: &[Vec<(Vec<u16>, Vec<u16>)>],
    entry_regs: &[u16],
) -> RegisterWebs {
    let n = block_ops.len();
    let root = n;
    let idom = dominators(g);
    let df = frontiers(g, &idom);

    // Collect per-block ordered def indices per register and the set of all registers.
    let mut defs_in_block: Vec<HashMap<u16, Vec<usize>>> = vec![HashMap::default(); n + 1];
    let mut def_blocks: HashMap<u16, Vec<usize>> = HashMap::default();
    let mut all_regs: HashSet<u16> = HashSet::default();
    for &r in entry_regs {
        all_regs.insert(r);
        def_blocks.entry(r).or_default().push(root);
    }
    for (bi, ops) in block_ops.iter().enumerate() {
        for (si, (defs, uses)) in ops.iter().enumerate() {
            for &r in uses {
                all_regs.insert(r);
            }
            for &r in defs {
                all_regs.insert(r);
                let list = defs_in_block[bi].entry(r).or_default();
                if list.last() != Some(&si) {
                    list.push(si);
                }
                let bs = def_blocks.entry(r).or_default();
                if bs.last() != Some(&bi) {
                    bs.push(bi);
                }
            }
        }
    }

    // Place φ nodes at the iterated dominance frontier for every register.
    let mut phis: HashSet<(usize, u16)> = HashSet::default();
    for (r, mut blocks) in def_blocks {
        if !blocks.contains(&root) {
            blocks.push(root);
        }
        let mut has: HashSet<usize> = HashSet::default();
        let mut work = blocks.clone();
        let mut seen: HashSet<usize> = blocks.into_iter().collect();
        while let Some(b) = work.pop() {
            if let Some(frontier) = df.get(b) {
                for &y in frontier {
                    if has.insert(y) {
                        phis.insert((y, r));
                        if seen.insert(y) {
                            work.push(y);
                        }
                    }
                }
            }
        }
    }

    // Helper: definition of `r` visible at entry of block `b`, walking up `idom`.
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum RegDef {
        Entry,
        Insn(usize, usize),
        Phi(usize),
    }
    let mut entry_cache: HashMap<(usize, u16), RegDef> = HashMap::default();
    let at_entry = |b: usize,
                    r: u16,
                    cache: &mut HashMap<(usize, u16), RegDef>|
     -> RegDef {
        if let Some(&d) = cache.get(&(b, r)) {
            return d;
        }
        let mut path = Vec::new();
        let mut cur = b;
        let found = loop {
            if phis.contains(&(cur, r)) {
                break RegDef::Phi(cur);
            }
            if cur == root {
                break RegDef::Entry;
            }
            let up = idom[cur];
            path.push(cur);
            if up == root {
                break RegDef::Entry;
            }
            if let Some(&last) = defs_in_block[up].get(&r).and_then(|l| l.last()) {
                break RegDef::Insn(up, last);
            }
            cur = up;
        };
        cache.insert((b, r), found);
        for p in path {
            cache.insert((p, r), found);
        }
        found
    };
    let before = |bi: usize,
                  si: usize,
                  r: u16,
                  cache: &mut HashMap<(usize, u16), RegDef>|
     -> RegDef {
        if let Some(list) = defs_in_block[bi].get(&r) {
            let i = list.partition_point(|&x| x < si);
            if i > 0 {
                return RegDef::Insn(bi, list[i - 1]);
            }
        }
        at_entry(bi, r, cache)
    };

    // Index all concrete definitions (Entry + Insn(bi, si)) per register for union-find.
    let mut reg_def_ids: HashMap<(u16, RegDef), usize> = HashMap::default();
    let mut reg_def_list: HashMap<u16, Vec<RegDef>> = HashMap::default();
    for &r in entry_regs {
        let list = reg_def_list.entry(r).or_default();
        let id = list.len();
        list.push(RegDef::Entry);
        reg_def_ids.insert((r, RegDef::Entry), id);
    }
    for (bi, ops) in block_ops.iter().enumerate() {
        for (si, (defs, _)) in ops.iter().enumerate() {
            for &r in defs {
                let d = RegDef::Insn(bi, si);
                reg_def_ids.entry((r, d)).or_insert_with(|| {
                    let list = reg_def_list.entry(r).or_default();
                    let id = list.len();
                    list.push(d);
                    id
                });
            }
        }
    }

    // Union-find per register.
    let mut parent: HashMap<u16, Vec<usize>> = reg_def_list
        .iter()
        .map(|(&r, l)| (r, (0..l.len()).collect()))
        .collect();
    fn uf_find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    fn uf_union(p: &mut [usize], a: usize, b: usize) {
        let ra = uf_find(p, a);
        let rb = uf_find(p, b);
        if ra != rb {
            if ra < rb {
                p[rb] = ra;
            } else {
                p[ra] = rb;
            }
        }
    }

    // Track which concrete defs reach a φ and which concrete defs are used at each use site.
    let mut phi_defs: HashSet<(u16, usize)> = HashSet::default();
    let mut use_sites: Vec<(u16, usize)> = Vec::new(); // (reg, representative def_id)

    for (bi, ops) in block_ops.iter().enumerate() {
        for (si, (defs, uses)) in ops.iter().enumerate() {
            for &r in uses {
                let mut reached: Vec<RegDef> = Vec::new();
                let mut seen_phi: HashSet<usize> = HashSet::default();
                let mut work = vec![before(bi, si, r, &mut entry_cache)];
                let mut hit_phi = false;
                while let Some(d) = work.pop() {
                    match d {
                        RegDef::Phi(pb) => {
                            hit_phi = true;
                            if !seen_phi.insert(pb) || seen_phi.len() > 256 {
                                continue;
                            }
                            for &pred in &g.preds[pb] {
                                if pred >= n {
                                    if !reached.contains(&RegDef::Entry) {
                                        reached.push(RegDef::Entry);
                                    }
                                } else {
                                    let end = block_ops[pred].len();
                                    work.push(before(pred, end, r, &mut entry_cache));
                                }
                            }
                        }
                        other => {
                            if !reached.contains(&other) {
                                reached.push(other);
                            }
                        }
                    }
                }
                if let Some(p) = parent.get_mut(&r) {
                    let mut ids: Vec<usize> = reached
                        .iter()
                        .filter_map(|&d| reg_def_ids.get(&(r, d)).copied())
                        .collect();
                    // If this instruction also defines `r` (e.g. `add-int/2addr v0, v1`),
                    // keep it in the same web if a φ or loop already links them, OR keep
                    // read-modify-write ops like `v0 = v0 + 1` in the same web!
                    if defs.contains(&r)
                        && let Some(&self_id) = reg_def_ids.get(&(r, RegDef::Insn(bi, si)))
                    {
                        ids.push(self_id);
                    }
                    if let Some(&first) = ids.first() {
                        for &other in &ids[1..] {
                            uf_union(p, first, other);
                        }
                        use_sites.push((r, first));
                        if hit_phi {
                            for &id in &ids {
                                phi_defs.insert((r, id));
                            }
                        }
                    }
                }
            }
        }
    }

    // Number each register's webs 0, 1, 2... in definition order (Entry web is always 0).
    let mut def_web: HashMap<(usize, usize, u16), u16> = HashMap::default();
    let mut web_writes: HashMap<(u16, u16), usize> = HashMap::default();
    let mut web_reads: HashMap<(u16, u16), usize> = HashMap::default();
    let mut web_join_live: HashSet<(u16, u16)> = HashSet::default();
    let mut root_to_web: HashMap<(u16, usize), u16> = HashMap::default();

    for (r, list) in &reg_def_list {
        let Some(p) = parent.get_mut(r) else {
            continue;
        };
        let mut next_idx = 0u16;
        for (id, &d) in list.iter().enumerate() {
            let rep = uf_find(p, id);
            let widx = *root_to_web.entry((*r, rep)).or_insert_with(|| {
                let k = next_idx;
                next_idx = next_idx.saturating_add(1);
                k
            });
            if let RegDef::Insn(bi, si) = d {
                def_web.insert((bi, si, *r), widx);
                *web_writes.entry((*r, widx)).or_default() += 1;
            }
            if phi_defs.contains(&(*r, id)) {
                web_join_live.insert((*r, widx));
            }
        }
    }

    for (r, id) in use_sites {
        if let Some(p) = parent.get_mut(&r) {
            let rep = uf_find(p, id);
            if let Some(&widx) = root_to_web.get(&(r, rep)) {
                *web_reads.entry((r, widx)).or_default() += 1;
            }
        }
    }

    RegisterWebs {
        def_web,
        web_writes,
        web_reads,
        web_join_live,
    }
}

/// The blocks that run, when no value comes into them from those that
/// don't; none when that isn't known (a jump whose targets weren't found,
/// assembly).
pub(super) fn ways_in(f: &Func) -> Option<Vec<bool>> {
    if crate::switches::on("KIRE_DEAD_WAYS_IN")
        || f.blocks.iter().any(|b| {
            matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::IndirectJump(_, t)) if t.is_empty())
                || b.stmts.iter().any(|s| matches!(s.kind, StmtKind::Asm { .. }))
        })
    {
        return None;
    }
    Some(super::passes::executed(f).0)
}

fn graph(f: &Func) -> Graph {
    let n = f.blocks.len();
    let mut succs: Vec<Vec<usize>> = f
        .blocks
        .iter()
        .map(|b| b.succs.iter().copied().filter(|&s| s < n).collect())
        .collect();
    // (Not the ways from code nothing runs into code that runs: `b L`
    // after a call that never returns, which the compiler didn't know, as
    // after Lua's `luaL_error`. The value of `x20` it would bring there is
    // nobody's, and AArch64 Lua's `io_close` wrote `"signal" + 2056` for
    // `"FILE*"`. Unless code runs that isn't known: a jump whose targets
    // weren't found. Change 976, `KIRE_DEAD_WAYS_IN`.)
    if let Some(live) = ways_in(f) {
        for (b, ss) in succs.iter_mut().enumerate() {
            if !live[b] {
                ss.retain(|&s| !live[s]);
            }
        }
    }
    Graph::from_succs(succs)
}

/// Immediate dominators (Cooper, Harvey, Kennedy) over the graph from its
/// root (`n`, whose own is itself).
pub(crate) fn dominators(g: &Graph) -> Vec<usize> {
    let total = g.succs.len();
    let root = total - 1;
    // Reverse post-order.
    let mut order = Vec::with_capacity(total);
    let mut seen = vec![false; total];
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    seen[root] = true;
    while let Some((b, i)) = stack.pop() {
        if let Some(&s) = g.succs[b].get(i) {
            stack.push((b, i + 1));
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            order.push(b);
        }
    }
    order.reverse();
    let mut rpo = vec![usize::MAX; total];
    for (i, &b) in order.iter().enumerate() {
        rpo[b] = i;
    }
    let mut idom: Vec<Option<usize>> = vec![None; total];
    idom[root] = Some(root);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().skip(1) {
            let mut new: Option<usize> = None;
            for &p in &g.preds[b] {
                if idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(mut a) => {
                        let mut c = p;
                        while a != c {
                            while rpo[a] > rpo[c] {
                                a = idom[a].unwrap_or(root);
                            }
                            while rpo[c] > rpo[a] {
                                c = idom[c].unwrap_or(root);
                            }
                        }
                        a
                    }
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom.into_iter().map(|d| d.unwrap_or(root)).collect()
}

/// Dominance frontiers.
pub(crate) fn frontiers(g: &Graph, idom: &[usize]) -> Vec<Vec<usize>> {
    let total = g.succs.len();
    let root = total - 1;
    let mut df: Vec<Vec<usize>> = vec![Vec::new(); total];
    for b in 0..total {
        if g.preds[b].len() < 2 {
            continue;
        }
        for &p in &g.preds[b] {
            let mut runner = p;
            while runner != idom[b] {
                if !df[runner].contains(&b) {
                    df[runner].push(b);
                }
                if runner == root {
                    break;
                }
                runner = idom[runner];
            }
        }
    }
    df
}

/// Would putting `e` for `l` in the statement `s` write it out more than
/// once where it isn't small? One statement is one use, but may read it
/// several times: zlib's `crc32_z` reads each step's `crc` three times in
/// the next step's one statement, and the eighth step was a line of 50,000
/// characters. (A value tested against itself, `test r, r`, is read once.)
/// Change 972, `KIRE_REPEATED_VALUES`.
fn repeated(l: Loc, e: &Expr, s: &Stmt) -> bool {
    let times = super::passes::count_uses(s, l);
    if times < 2
        || crate::switches::on("KIRE_REPEATED_VALUES")
        || matches!(&s.kind, StmtKind::Assign(Loc::Flags, Expr::Flags(FlagOp::Logic, x, y, _)) if x == y && x.count_loc(l) == 1)
    {
        return false;
    }
    let (mut size, mut path) = (0, true);
    e.walk(&mut |x| {
        size += 1;
        // (An address, `fs->f->code + pc`, reads better where it is used,
        // and has its type there.)
        path &= matches!(
            x,
            Expr::Loc(_)
                | Expr::Param(..)
                | Expr::Const(..)
                | Expr::Global(_)
                | Expr::StackAddr(_)
                | Expr::Load(..)
                | Expr::Zext(..)
                | Expr::Sext(..)
                | Expr::Trunc(..)
                | Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl, ..)
        );
    });
    if path { size > 16 } else { size * (times - 1) > 8 }
}

/// An element's address worked out once from somewhere on the stack and
/// used at distances from there (`add r3, sp, #112; add r3, r3, r6, lsl #2;
/// str r7, [r3, #-44]; str r4, [r3, #-84]`, gcc's for 32-bit ARM): each use
/// from its own array, `aAfter[i] = r7; aOfst[i] = r4;`, not both from
/// whatever variable the first address is in, which C puts anywhere.
/// SQLite's `pageFreeArray`. Change 976, `KIRE_STACK_ELEMENTS_OFF`.
pub fn stack_elements(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_STACK_ELEMENTS_OFF") {
        return false;
    }
    // `&stack + i * k`.
    let element = |e: &Expr| -> Option<(i64, Expr)> {
        let Expr::Bin(BinOp::Add, b, i, _) = e else { return None };
        let Expr::StackAddr(o) = **b else { return None };
        let scaled = matches!(&**i, Expr::Bin(BinOp::Shl | BinOp::Mul, x, k, _)
            if matches!(**k, Expr::Const(..)) && matches!(**x, Expr::Loc(_) | Expr::Param(..)));
        scaled.then(|| (o, (**i).clone()))
    };
    let has = f.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(&s.kind, StmtKind::Assign(_, e) if element(e).is_some()));
    if !has {
        return false;
    }
    let ssa = Ssa::build(f);
    // Where each is used, and whether each time as an address and a
    // distance from it, some not 0.
    type Uses = (Vec<(usize, usize)>, bool, bool);
    let mut uses: HashMap<(usize, usize), Uses> = HashMap::default();
    for (bj, b) in f.blocks.iter().enumerate() {
        for (sj, s) in b.stmts.iter().enumerate() {
            let mut locs = s.uses();
            locs.sort_unstable_by_key(|l| format!("{l:?}"));
            locs.dedup();
            for l in locs {
                let defs = match ssa.var(l).and_then(|v| ssa.before(bj, sj, v)) {
                    Some(Def::Stmt(bi, si)) => vec![(bi, si)],
                    // (One of several that reach it: not every use.)
                    Some(Def::Phi(_)) => {
                        let Some(d) = ssa.var(l).and_then(|v| ssa.reaching(f, bj, sj, v, 256)) else { return false };
                        d.into_iter()
                            .filter_map(|d| match d {
                                Def::Stmt(b, s) => Some((b, s)),
                                _ => None,
                            })
                            .collect()
                    }
                    _ => continue,
                };
                for d in &defs {
                    let u = uses.entry(*d).or_insert((Vec::new(), true, false));
                    u.0.push((bj, sj));
                    // (Or one of several.)
                    u.1 &= matches!(ssa.var(l).and_then(|v| ssa.before(bj, sj, v)), Some(Def::Stmt(..)));
                    let (mut all, mut addr) = (0, 0);
                    all += super::passes::count_uses(s, l);
                    let mut see = |a: &Expr| {
                        if *a == Expr::Loc(l) {
                            addr += 1;
                        } else if let Expr::Bin(BinOp::Add, x, k, _) = a
                            && **x == Expr::Loc(l)
                            && matches!(**k, Expr::Const(..))
                        {
                            addr += 1;
                            u.2 = true;
                        }
                    };
                    if let StmtKind::Store(a, ..) = &s.kind {
                        see(a);
                    }
                    for e in s.exprs() {
                        e.walk(&mut |x| {
                            if let Expr::Load(a, ..) = x {
                                see(a);
                            }
                        });
                    }
                    u.1 &= all == addr;
                }
            }
        }
    }
    let mut plan = Vec::new();
    for ((bi, si), (at, whole, away)) in uses {
        let StmtKind::Assign(l, e) = &f.blocks[bi].stmts[si].kind else { continue };
        if !whole || !away || !super::passes::substitutable(*l) {
            continue;
        }
        let Some((o, i)) = element(e) else { continue };
        let mut reads = Vec::new();
        i.reads(&mut reads);
        let same = at.iter().all(|&(bj, sj)| {
            !matches!(f.blocks[bj].stmts[sj].kind, StmtKind::Asm { .. })
                && reads.iter().all(|r| {
                    ssa.var(*r).is_some_and(|v| v != ssa.var(*l).unwrap_or(Var::Mem) && ssa.before(bj, sj, v) == ssa.before(bi, si, v))
                })
        });
        if same {
            plan.push((*l, o, i, at));
        }
    }
    let changed = !plan.is_empty();
    let full = f.full;
    for (l, o, i, at) in plan {
        let from = |k: i64| Expr::Bin(BinOp::Add, Box::new(Expr::StackAddr(o + k)), Box::new(i.clone()), full);
        for (bj, sj) in at {
            f.blocks[bj].stmts[sj].map_exprs(&mut |x| {
                x.map(&mut |x| match &x {
                    Expr::Bin(BinOp::Add, a, k, _) if **a == Expr::Loc(l) && let Expr::Const(k, w) = **k => {
                        from(super::ir::sign_extend(k, w))
                    }
                    _ => x,
                })
                .subst(l, &from(0))
            });
        }
    }
    changed
}

/// Values moved to their uses in other blocks: an assignment whose value
/// reaches a use unchanged (every location it reads, and memory if it
/// reads memory, still holding what it held at the assignment, on every
/// path) is substituted there, as `forward` does within a block. A value
/// cheap to repeat goes into every such use; any other into its only use.
/// The assignment goes once nothing reads it (`dead_code`).
pub fn forward_across(f: &mut Func) -> bool {
    if f.blocks.len() < 2 {
        return false;
    }
    let ssa = Ssa::build(f);
    // The uses of each assignment, by where they are.
    let mut uses: HashMap<(usize, usize), Vec<(usize, usize)>> = HashMap::default();
    let mut total: HashMap<(usize, usize), usize> = HashMap::default();
    for (bj, b) in f.blocks.iter().enumerate() {
        for (sj, s) in b.stmts.iter().enumerate() {
            let mut locs = s.uses();
            locs.sort_unstable_by_key(|l| format!("{l:?}"));
            locs.dedup();
            for l in locs {
                let Some(v) = ssa.var(l) else { continue };
                let Some(Def::Stmt(bi, si)) = ssa.before(bj, sj, v) else {
                    continue;
                };
                // Only a whole assignment of this very location.
                if !matches!(&f.blocks[bi].stmts[si].kind, StmtKind::Assign(x, _) if *x == l) {
                    continue;
                }
                *total.entry((bi, si)).or_default() += 1;
                if bi != bj {
                    uses.entry((bi, si)).or_default().push((bj, sj));
                }
            }
        }
    }
    // (location, value, the uses it goes into)
    type Plan = Vec<(Loc, Expr, Vec<(usize, usize)>)>;
    let mut plan: Plan = Vec::new();
    for ((bi, si), at) in uses {
        let StmtKind::Assign(l, e) = &f.blocks[bi].stmts[si].kind else {
            continue;
        };
        if !super::passes::substitutable(*l) || e.has_call() {
            continue;
        }
        let mut reads = Vec::new();
        e.reads(&mut reads);
        let reads: Vec<Var> = match reads
            .iter()
            .map(|r| ssa.var(*r))
            .collect::<Option<Vec<_>>>()
        {
            Some(v) => v,
            None => continue,
        };
        let memory = e.reads_memory();
        let same = |bj: usize, sj: usize| -> bool {
            reads
                .iter()
                .all(|&v| ssa.before(bj, sj, v) == ssa.before(bi, si, v))
                && (!memory || ssa.before(bj, sj, Var::Mem) == ssa.before(bi, si, Var::Mem))
        };
        let ok: Vec<(usize, usize)> = at
            .into_iter()
            .filter(|&(bj, sj)| {
                !matches!(f.blocks[bj].stmts[sj].kind, StmtKind::Asm { .. }) && same(bj, sj)
            })
            .collect();
        if ok.is_empty() {
            continue;
        }
        let copyable = e.is_simple()
            || e.is_param_in_register(f.conv)
            || (matches!(e, Expr::Loc(_)) && !reads.contains(&ssa.var(*l).unwrap_or(Var::Mem)))
            || (*l == Loc::Flags && super::passes::small_compare(e));
        if copyable
            || (total.get(&(bi, si)) == Some(&1)
                && ok.len() == 1
                && !repeated(*l, e, &f.blocks[ok[0].0].stmts[ok[0].1])
                && !super::passes::too_deep(e, &f.blocks[ok[0].0].stmts[ok[0].1]))
        {
            plan.push((*l, e.clone(), ok));
        }
    }
    let changed = !plan.is_empty();
    for (l, e, at) in plan {
        for (bj, sj) in at {
            f.blocks[bj].stmts[sj].map_exprs(&mut |x| x.subst(l, &e));
        }
    }
    changed
}
