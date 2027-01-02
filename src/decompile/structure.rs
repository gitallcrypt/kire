//! From blocks and branches to `if`, `while`, `do … while`, `switch`,
//! `break`, `continue` and, where nothing fits, `goto`.

use crate::hmap::{HashMap, HashSet};

use super::ir::*;
use super::passes::Func;

#[derive(Clone, Debug)]
pub enum LoopKind {
    Forever,
    While(Expr),
    DoWhile(Expr),
    /// `for (; c; step)` (no condition: `for (;; step)`): the statements of
    /// the loop's latch block are the step, which a `continue` runs.
    For(Option<Expr>, usize),
    /// `do { ... } while ((step, c))`: the latch block's statements, then
    /// its test, where a `continue` goes.
    DoStep(Expr, usize),
}

#[derive(Clone, Debug)]
pub enum Node {
    /// The statements of a block, without its terminator.
    Block(usize),
    /// A statement on its own (return, tail call, ...).
    Stmt(Stmt),
    If(Expr, Vec<Node>, Vec<Node>, Vec<u64>),
    Loop(LoopKind, Vec<Node>, Vec<u64>),
    /// switch (value): cases (values, body), each body ends where the
    /// switch's join is.
    Switch(Expr, Vec<(Vec<u64>, Vec<Node>)>, Vec<u64>),
    Break,
    Continue,
    Goto(usize),
    Label(usize),
    Comment(String),
}

/// A landing pad's code for one selector value: its tests of the
/// selector register `reg` decided (`if (rdx == 3)`), what follows them
/// kept. None when a test of it can't be decided.
pub fn select(nodes: &[Node], reg: u8, copies: &[Loc], sel: i64) -> Option<Vec<Node>> {
    let is = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if *r == reg) || copies.contains(l);
    let is_sel = |e: &Expr| match e {
        Expr::Loc(l) => is(l),
        Expr::Trunc(x, _) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => {
            matches!(&**x, Expr::Loc(l) if is(l))
        }
        _ => false,
    };
    let mut out = Vec::new();
    for n in nodes {
        match n {
            Node::If(Expr::Cmp(op, a, b, _), t, e, _)
                if (is_sel(a) && matches!(**b, Expr::Const(..)))
                    || (is_sel(b) && matches!(**a, Expr::Const(..))) =>
            {
                let (k, flip) = match (&**a, &**b) {
                    (_, Expr::Const(k, _)) if is_sel(a) => (*k as i64, false),
                    (Expr::Const(k, _), _) => (*k as i64, true),
                    _ => return None,
                };
                let (x, y) = if flip { (k, sel) } else { (sel, k) };
                let taken = match op {
                    CmpOp::Eq => x == y,
                    CmpOp::Ne => x != y,
                    CmpOp::Lt => x < y,
                    CmpOp::Le => x <= y,
                    CmpOp::Gt => x > y,
                    CmpOp::Ge => x >= y,
                    CmpOp::Ult => (x as u64) < (y as u64),
                    CmpOp::Ule => (x as u64) <= (y as u64),
                    CmpOp::Ugt => (x as u64) > (y as u64),
                    CmpOp::Uge => (x as u64) >= (y as u64),
                    _ => return None,
                };
                let part = select(if taken { t } else { e }, reg, copies, sel)?;
                // (A part that doesn't go on, `_Unwind_Resume` or a
                // return: what follows the test is the other way's.)
                let ends = matches!(
                    part.last(),
                    Some(Node::Stmt(Stmt {
                        kind: StmtKind::Return(_)
                            | StmtKind::NoReturn
                            | StmtKind::Call { tail: true, .. },
                        ..
                    }))
                );
                out.extend(part);
                if ends && !crate::switches::on("KIRE_PAD_NESTING_OFF") {
                    return Some(out);
                }
            }
            Node::If(c, ..)
                if {
                    let mut uses = false;
                    c.walk(&mut |x| uses |= is_sel(x));
                    uses
                } =>
            {
                return None;
            }
            n => out.push(n.clone()),
        }
    }
    Some(out)
}

/// The locations a landing pad's code copies its selector register into
/// (`rax_2 = rdx`, as GCC does for nested blocks), in the blocks it prints.
pub fn selector_copies(nodes: &[Node], f: &Func, reg: u8) -> Vec<Loc> {
    let mut out = Vec::new();
    let mut walk = Vec::from_iter(nodes.iter());
    while let Some(n) = walk.pop() {
        match n {
            Node::Block(b) => {
                for s in &f.blocks[*b].stmts {
                    if let StmtKind::Assign(l, e) = &s.kind {
                        let e = match e {
                            Expr::Trunc(x, _) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => &**x,
                            e => e,
                        };
                        if matches!(e, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if *r == reg) {
                            out.push(*l);
                        }
                    }
                }
            }
            Node::If(_, t, e, _) => walk.extend(t.iter().chain(e.iter())),
            Node::Loop(_, b, _) => walk.extend(b.iter()),
            Node::Switch(_, cases, _) => walk.extend(cases.iter().flat_map(|c| c.1.iter())),
            _ => {}
        }
    }
    out
}

/// Whether the code (the blocks of `f` it prints) reads register `reg`:
/// a landing pad's selector still tested (through a copy) after
/// `select`.
pub fn reads_reg(nodes: &[Node], f: &Func, reg: u8, copies: &[Loc]) -> bool {
    let is = |l: &Loc| matches!(l, Loc::Reg(r) | Loc::Web(r, _) if *r == reg) || copies.contains(l);
    let expr = |e: &Expr| {
        let mut hit = false;
        e.walk(&mut |x| hit |= matches!(x, Expr::Loc(l) if is(l)));
        hit
    };
    nodes.iter().any(|n| match n {
        // (Not the test a block ends with: the structure prints that.)
        // (Nor its copies made: `rax_2 = rdx`.)
        Node::Block(b) => f.blocks[*b]
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Branch(..) | StmtKind::Jump(_)))
            .filter(|s| !matches!(&s.kind, StmtKind::Assign(l, _) if copies.contains(l)))
            .any(|s| s.uses().iter().any(is)),
        Node::Stmt(s) => s.uses().iter().any(is),
        Node::If(c, t, e, _) => {
            expr(c) || reads_reg(t, f, reg, copies) || reads_reg(e, f, reg, copies)
        }
        Node::Loop(_, b, _) => reads_reg(b, f, reg, copies),
        Node::Switch(c, cases, _) => {
            expr(c) || cases.iter().any(|(_, b)| reads_reg(b, f, reg, copies))
        }
        _ => false,
    })
}

/// The code reached only through an exception (handlers, landing pads,
/// funclets brought in), at the end of what `Structurer::run` gives, each
/// after its note: taken out, by where it starts, for `try` blocks to
/// print in their clauses. `targets`: where the clauses' code starts.
pub fn take_handlers(
    nodes: &mut Vec<Node>,
    f: &Func,
    targets: &[u64],
    back: &[u64],
    cleanups: &[u64],
) -> crate::hmap::HashMap<u64, Vec<Node>> {
    let mut out: crate::hmap::HashMap<u64, Vec<Node>> = Default::default();
    // The starts of the blocks the entry reaches.
    let mut main: crate::hmap::HashSet<u64> = Default::default();
    let mut todo = vec![0usize];
    let mut seen = vec![false; f.blocks.len()];
    while let Some(b) = todo.pop() {
        if b >= f.blocks.len() || seen[b] {
            continue;
        }
        seen[b] = true;
        main.insert(f.blocks[b].start);
        todo.extend(f.blocks[b].succs.iter().copied());
    }
    let note_of: crate::hmap::HashMap<String, u64> = f
        .entry_notes
        .iter()
        .filter(|(a, _)| targets.contains(a))
        .map(|(a, n)| (format!("{n}:"), *a))
        .collect();
    let mut i = 0;
    while i < nodes.len() {
        let Node::Comment(c) = &nodes[i] else {
            i += 1;
            continue;
        };
        // (Several of one text, a function's `cleanup`s: each by the block
        // after it; only one was taken out before. Change 1063,
        // `KIRE_ONE_CLEANUP_PLACED`.)
        let own = || {
            let mut b = HashSet::default();
            blocks_in(nodes.get(i + 1..i + 2)?, &mut b);
            let l = nodes[i + 1..].iter().take(2).find_map(|n| match n {
                Node::Label(b) | Node::Block(b) => Some(*b),
                _ => None,
            });
            b.into_iter()
                .chain(l)
                .filter_map(|b| f.blocks.get(b).map(|b| b.start))
                .find(|t| targets.contains(t) && f.entry_notes.get(t).is_some_and(|n| c.strip_suffix(':') == Some(n)))
        };
        let own = if crate::switches::on("KIRE_ONE_CLEANUP_PLACED") { None } else { own() };
        let Some(a) = own.or_else(|| note_of.get(c).copied()) else {
            i += 1;
            continue;
        };
        // Up to the next note of the kind (or the end); a cleanup's (only
        // destructors run, then on), to code the entry reaches placed
        // after it (a block reached by a `goto`): that stays the
        // function's. (A catch's code goes on into the code after its
        // block, which the entry reaches too.)
        let mut j = i + 1;
        let reached = |n: &Node| match n {
            Node::Block(b) | Node::Label(b) => {
                f.blocks.get(*b).is_some_and(|bl| main.contains(&bl.start))
            }
            _ => false,
        };
        // (A catch's code that is over, by a jump or a return: what the
        // entry reaches after that is the function's too, blocks its
        // `goto`s lead to, which had no label then. Change 1022,
        // `KIRE_GOTO_BLOCKS_IN_CATCH`.)
        let over = |n: &Node| match n {
            Node::Goto(_) | Node::Break | Node::Continue => true,
            Node::Stmt(s) => matches!(s.kind, StmtKind::Return(_) | StmtKind::NoReturn | StmtKind::Call { tail: true, .. }),
            Node::Block(b) => f.blocks.get(*b).is_some_and(|b| {
                b.succs.is_empty() && matches!(b.stmts.last().map(|s| &s.kind), Some(StmtKind::Return(_) | StmtKind::NoReturn))
            }),
            _ => false,
        };
        let apart = !crate::switches::on("KIRE_GOTO_BLOCKS_IN_CATCH");
        while j < nodes.len()
            && !matches!(&nodes[j], Node::Comment(c) if c.ends_with(':'))
            && (j == i + 1 || !reached(&nodes[j]) || !cleanups.contains(&a) && !(apart && over(&nodes[j - 1])))
        {
            j += 1;
        }
        let mut body: Vec<Node> = nodes.drain(i..j).skip(1).collect();
        // (An `__except` handler going back into the function's own code,
        // copied to spare a `goto`: the code after the block, not the
        // clause's.)
        if back.contains(&a)
            && let Some(k) = body
                .iter()
                .position(|n| matches!(n, Node::Block(b) if main.contains(&f.blocks[*b].start)))
        {
            body.truncate(k);
        }
        out.insert(a, body);
    }
    out
}

/// Two landing pads that go on alike: the second's code ends in a `goto`
/// into the first's, `goto L_7b147`, whose label isn't where the second is
/// printed (each in its own `catch`), or anywhere. The code from there on is
/// repeated instead. Change 1022, `KIRE_GOTO_BLOCKS_IN_CATCH`.
pub fn repeat_handler_tails(handlers: &mut crate::hmap::HashMap<u64, Vec<Node>>) {
    if crate::switches::on("KIRE_GOTO_BLOCKS_IN_CATCH") {
        return;
    }
    let mut keys: Vec<u64> = handlers.keys().copied().collect();
    keys.sort_unstable();
    // (A tail that ends so itself: once more.)
    for _ in 0..3 {
        let mut changed = false;
        for k in &keys {
            let Some(Node::Goto(t)) = handlers[k].last() else { continue };
            let label = |n: &Node| matches!(n, Node::Label(b) if b == t);
            if handlers[k].iter().any(label) {
                continue;
            }
            let tail = keys.iter().filter(|o| *o != k).find_map(|o| {
                let body = &handlers[o];
                body.iter().position(label).map(|i| &body[i + 1..])
            });
            // (Not one with jumps of its own but the last, whose labels
            // would then be there twice.)
            let Some(tail) = tail.filter(|t| t.len() <= 24) else { continue };
            let inner = match tail.last() {
                Some(Node::Goto(_)) => &tail[..tail.len() - 1],
                Some(Node::Stmt(_)) => tail,
                _ => continue,
            };
            if !goto_targets(inner).is_empty() {
                continue;
            }
            let more: Vec<Node> = tail.iter().filter(|n| !matches!(n, Node::Label(_))).cloned().collect();
            if let Some(body) = handlers.get_mut(k) {
                body.pop();
                body.extend(more);
                changed = true;
            }
        }
        if !changed {
            return;
        }
    }
}

/// How a run of blocks `tail_copy_in` repeats ends.
enum Tail {
    /// Where the construct goes on.
    Stop,
    /// A return (or another statement that ends the function).
    Term(Box<Stmt>),
    /// Round the loop again.
    Continue,
    /// Out of the loop.
    Break,
    /// One way or the other (each a `Continue` or a `Break`).
    Branch(Expr, Box<Tail>, Box<Tail>, Vec<u64>),
}

impl Tail {
    fn nodes(self) -> Vec<Node> {
        match self {
            Tail::Stop => Vec::new(),
            Tail::Term(t) => vec![Node::Stmt(*t)],
            Tail::Continue => vec![Node::Continue],
            Tail::Break => vec![Node::Break],
            // `if (c) break; continue;`
            Tail::Branch(c, t, e, addrs) => {
                let mut out = vec![Node::If(c, t.nodes(), Vec::new(), addrs)];
                out.extend(e.nodes());
                out
            }
        }
    }
}

struct LoopInfo {
    header: usize,
    body: HashSet<usize>,
    follow: Option<usize>,
}

pub struct Structurer<'a> {
    f: &'a Func,
    idom: Vec<Option<usize>>,
    order: Vec<usize>,
    ipdom: Vec<Option<usize>>,
    loops: HashMap<usize, LoopInfo>,
    done: Vec<bool>,
    pub gotos: HashSet<usize>,
    /// How deep in `repeat_region`.
    repeating: usize,
    /// Loops whose latch block is their step (see `step_latch`): header ->
    /// latch.
    latch: HashMap<usize, usize>,
    /// Latches not to make steps of (see `run`).
    banned: HashSet<usize>,
    /// Early returns where they save nesting (941): off by default since
    /// 944 (`KIRE_EARLY_RETURN_ON`), as one hold-out function behaved
    /// differently with them and no case outside the hold-out shows why.
    pub early_returns: bool,
}

/// Immediate dominators (Cooper, Harvey, Kennedy), over `succs`, from
/// `entry`; `order` is a reverse post-order.
fn dominators(
    n: usize,
    entry: usize,
    preds: &dyn Fn(usize) -> Vec<usize>,
    order: &[usize],
) -> Vec<Option<usize>> {
    let mut index = vec![usize::MAX; n];
    for (i, &b) in order.iter().enumerate() {
        index[b] = i;
    }
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[entry] = Some(entry);
    let intersect = |idom: &Vec<Option<usize>>, mut a: usize, mut b: usize| -> usize {
        while a != b {
            // (Both have a dominator, or `intersect` isn't asked; the entry
            // rather than going round for ever.)
            while index[a] > index[b] {
                let Some(up) = idom[a] else { return entry };
                a = up;
            }
            while index[b] > index[a] {
                let Some(up) = idom[b] else { return entry };
                b = up;
            }
        }
        a
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().skip(1) {
            let mut new: Option<usize> = None;
            for p in preds(b) {
                if index[p] == usize::MAX || idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(x) => intersect(&idom, p, x),
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom
}

fn dominates(idom: &[Option<usize>], a: usize, mut b: usize) -> bool {
    loop {
        if a == b {
            return true;
        }
        match idom[b] {
            Some(p) if p != b => b = p,
            _ => return false,
        }
    }
}

impl<'a> Structurer<'a> {
    pub fn new(f: &'a Func) -> Structurer<'a> {
        let n = f.blocks.len();
        let order = f.rpo();
        let idom = dominators(n, 0, &|b| f.blocks[b].preds.clone(), &order);
        // Post-dominators: the reversed graph, from a virtual exit (n).
        let exits: Vec<usize> = (0..n).filter(|&b| f.blocks[b].succs.is_empty()).collect();
        let rsuccs = |b: usize| -> Vec<usize> {
            if b == n {
                exits.clone()
            } else {
                f.blocks[b].preds.clone()
            }
        };
        let rpreds = |b: usize| -> Vec<usize> {
            if b == n {
                return Vec::new();
            }
            let mut v = f.blocks[b].succs.clone();
            if f.blocks[b].succs.is_empty() {
                v.push(n);
            }
            v
        };
        // Reverse post-order of the reversed graph.
        let mut seen = vec![false; n + 1];
        let mut post = Vec::new();
        let mut stack = vec![(n, 0usize)];
        seen[n] = true;
        while let Some((b, i)) = stack.pop() {
            let s = rsuccs(b);
            if i < s.len() {
                stack.push((b, i + 1));
                if !seen[s[i]] {
                    seen[s[i]] = true;
                    stack.push((s[i], 0));
                }
            } else {
                post.push(b);
            }
        }
        post.reverse();
        let pdom = dominators(n + 1, n, &rpreds, &post);
        let ipdom: Vec<Option<usize>> = (0..n)
            .map(|b| match pdom[b] {
                Some(p) if p != n && p != b => Some(p),
                _ => None,
            })
            .collect();

        // Natural loops.
        let mut loops: HashMap<usize, LoopInfo> = HashMap::default();
        for &b in &order {
            for &h in &f.blocks[b].succs {
                if !dominates(&idom, h, b) {
                    continue;
                }
                let l = loops.entry(h).or_insert_with(|| LoopInfo {
                    header: h,
                    body: HashSet::from_iter([h]),
                    follow: None,
                });
                let mut work = vec![b];
                while let Some(x) = work.pop() {
                    if l.body.insert(x) {
                        work.extend(f.blocks[x].preds.iter().copied());
                    }
                }
            }
        }
        let rpo_index: HashMap<usize, usize> =
            order.iter().enumerate().map(|(i, &b)| (b, i)).collect();
        for l in loops.values_mut() {
            let mut exits: HashMap<usize, usize> = HashMap::default();
            for &b in &l.body {
                for &s in &f.blocks[b].succs {
                    if !l.body.contains(&s) {
                        *exits.entry(s).or_default() += 1;
                    }
                }
            }
            l.follow = match ipdom[l.header] {
                Some(p) if !l.body.contains(&p) && exits.contains_key(&p) => Some(p),
                _ => exits
                    .iter()
                    .max_by_key(|(s, c)| {
                        (
                            **c,
                            usize::MAX - rpo_index.get(s).copied().unwrap_or(usize::MAX),
                        )
                    })
                    .map(|(s, _)| *s),
            };
            let _ = l.header;
        }
        let mut s = Structurer {
            f,
            idom,
            order,
            ipdom,
            loops,
            done: vec![false; n],
            gotos: HashSet::default(),
            repeating: 0,
            latch: HashMap::default(),
            banned: HashSet::default(),
            early_returns: crate::switches::on("KIRE_EARLY_RETURN_ON"),
        };
        if !crate::switches::on("KIRE_NO_JOIN_FOLLOW") {
            s.free_follows();
        }
        if !crate::switches::on("KIRE_NO_CONVERGE") {
            s.converge_follows();
        }
        if !crate::switches::on("KIRE_NO_INNER_FOLLOW") {
            s.inner_follows();
        }
        s
    }

    /// Where the few blocks from `x`, an exit of loop `h` entered only
    /// from the loop (or from each other), lead: one block, or none (they
    /// return, go back into the loop, or part ways).
    fn exit_end(&self, h: usize, x: usize) -> Option<usize> {
        let body = &self.loops[&h].body;
        if self.f.blocks[x].preds.iter().any(|p| !body.contains(p)) {
            return Some(x);
        }
        let mut region = vec![x];
        let mut ends = HashSet::default();
        let mut i = 0;
        while i < region.len() {
            let b = region[i];
            i += 1;
            let succs = &self.f.blocks[b].succs;
            if succs.is_empty() {
                return None;
            }
            for &s in succs {
                if body.contains(&s) || s == b {
                    return None;
                }
                if region.contains(&s) {
                    continue;
                }
                let only_ours = self.f.blocks[s]
                    .preds
                    .iter()
                    .all(|p| body.contains(p) || region.contains(p));
                if only_ours && region.len() < 4 {
                    region.push(s);
                } else {
                    ends.insert(s);
                }
            }
        }
        // (A block taken into the region after being seen as an end.)
        ends.retain(|e| !region.contains(e));
        match ends.len() {
            1 => ends.into_iter().next(),
            _ => None,
        }
    }

    /// A loop left for different places that all come, after a few
    /// blocks of their own, to the same block (a search loop: `found:
    /// r = i;` or, at the end, `r = -1;`, then on together): it leaves
    /// for that block, each exit's blocks before its `break`, rather than
    /// for one of them with `goto`s to the other.
    /// (Exits that end the function shortly are repeated where they are
    /// left for anyway, and don't count.)
    /// A loop inside another, left for a place outside both (a `break`
    /// can't say that) and for one inside the outer loop (on to its next
    /// round: `i++` after a mismatch in a search of each entry): it
    /// leaves for the one inside, so the code there stays in the outer
    /// loop, and the way out of both is a `return` repeated or a `goto`.
    fn inner_follows(&mut self) {
        let mut heads: Vec<usize> = self.loops.keys().copied().collect();
        heads.sort_unstable();
        for h in heads {
            let l = &self.loops[&h];
            let Some(f) = l.follow else {
                continue;
            };
            // The innermost loop around it.
            let Some(outer) = self
                .loops
                .values()
                .filter(|o| o.header != h && o.body.contains(&h) && o.body.len() > l.body.len())
                .min_by_key(|o| o.body.len())
            else {
                continue;
            };
            if outer.body.contains(&f) {
                continue;
            }
            let mut exits: HashMap<usize, usize> = HashMap::default();
            for &b in &l.body {
                for &s in &self.f.blocks[b].succs {
                    if !l.body.contains(&s) && outer.body.contains(&s) {
                        *exits.entry(s).or_default() += 1;
                    }
                }
            }
            if let Some((&x, _)) = exits.iter().max_by_key(|(x, c)| (**c, usize::MAX - **x)) {
                self.set_follow(h, x);
            }
        }
    }

    fn set_follow(&mut self, head: usize, follow: usize) {
        if let Some(l) = self.loops.get_mut(&head) {
            l.follow = Some(follow);
        }
    }

    /// A loop left for one place, and for others that are short returns
    /// (repeated wherever they are left for: `if (p->id == id) return
    /// p;`): it leaves for the one place, whichever way out is taken
    /// more.
    fn free_follows(&mut self) {
        let mut heads: Vec<usize> = self.loops.keys().copied().collect();
        heads.sort_unstable();
        for h in heads {
            let l = &self.loops[&h];
            if self.ipdom[h].is_some_and(|p| !l.body.contains(&p)) {
                continue;
            }
            let mut exits: Vec<usize> = Vec::new();
            for &b in &l.body {
                for &s in &self.f.blocks[b].succs {
                    if !l.body.contains(&s) && !exits.contains(&s) {
                        exits.push(s);
                    }
                }
            }
            let rest: Vec<usize> = exits
                .iter()
                .copied()
                .filter(|&x| self.small_exit(x).is_none() && self.return_region(x).is_none())
                .collect();
            if exits.len() >= 2 && rest.len() == 1 && l.follow != Some(rest[0]) {
                self.set_follow(h, rest[0]);
                continue;
            }
            // All of them short returns: the one the loop's test at its
            // bottom leaves for (`do { ... continue; ... } while ((i++, i <
            // n))`, its `continue`s reaching the test), if there is one.
            let back: Vec<usize> = self.f.blocks[h]
                .preds
                .iter()
                .copied()
                .filter(|p| l.body.contains(p))
                .collect();
            if exits.len() >= 2
                && rest.is_empty()
                && let [latch] = back[..]
                && latch != h
                && self.f.blocks[latch].preds.len() >= 2
                && let [a, b] = self.f.blocks[latch].succs[..]
            {
                let x = if a == h { b } else { a };
                if (a == h || b == h) && !l.body.contains(&x) && l.follow != Some(x) {
                    self.set_follow(h, x);
                }
            }
        }
    }

    fn converge_follows(&mut self) {
        let mut heads: Vec<usize> = self.loops.keys().copied().collect();
        heads.sort_unstable();
        for h in heads {
            let l = &self.loops[&h];
            let mut exits: Vec<usize> = Vec::new();
            for &b in &l.body {
                for &s in &self.f.blocks[b].succs {
                    if !l.body.contains(&s) && !exits.contains(&s) {
                        exits.push(s);
                    }
                }
            }
            if exits.len() < 2 {
                continue;
            }
            let mut join = None;
            let mut counted = 0;
            let mut ok = true;
            for &x in &exits {
                if self.small_exit(x).is_some() || self.return_region(x).is_some() {
                    continue;
                }
                match self.exit_end(h, x) {
                    Some(j) if join.is_none_or(|k| k == j) => {
                        join = Some(j);
                        counted += 1;
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok || counted < 2 {
                continue;
            }
            if let Some(j) = join
                && !self.loops[&h].body.contains(&j)
                && self.loops[&h].follow != Some(j)
            {
                self.set_follow(h, j);
            }
        }
    }

    /// What each `goto`'s target is (KIRE_GOTO_STATS): a loop's latch,
    /// header or follow, a block of a loop, how many predecessors, a
    /// short return.
    pub fn goto_report(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &b in &self.gotos {
            let mut k = Vec::new();
            for l in self.loops.values() {
                if l.header == b {
                    k.push("header");
                }
                if l.follow == Some(b) {
                    k.push("follow");
                }
                if l.body.contains(&b) && self.f.blocks[b].succs.contains(&l.header) {
                    k.push("latch");
                }
                if !l.body.contains(&b)
                    && l.body.iter().any(|&x| self.f.blocks[x].succs.contains(&b))
                {
                    k.push("exit");
                }
            }
            if self.f.blocks[b].succs.is_empty() {
                k.push("ret");
            }
            let n = self.f.blocks[b]
                .stmts
                .iter()
                .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
                .count();
            let test = matches!(
                self.f.blocks[b]
                    .stmts
                    .iter()
                    .rev()
                    .find(|s| !matches!(s.kind, StmtKind::Nop))
                    .map(|s| &s.kind),
                Some(StmtKind::Branch(..))
            );
            if test && n == 1 {
                k.push("test-only");
            }
            k.sort();
            k.dedup();
            // Everything reachable from it: statements, or a loop.
            let mut region = vec![b];
            let mut i = 0;
            let mut total = 0;
            let mut looped = false;
            while i < region.len() && region.len() < 200 {
                let x = region[i];
                i += 1;
                if self.loops.contains_key(&x) {
                    looped = true;
                    break;
                }
                total += self.f.blocks[x]
                    .stmts
                    .iter()
                    .filter(|s| {
                        !matches!(
                            s.kind,
                            StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..)
                        )
                    })
                    .count();
                for &s in &self.f.blocks[x].succs {
                    if !region.contains(&s) {
                        region.push(s);
                    }
                }
            }
            let reach = if looped || region.len() >= 200 {
                "loop"
            } else {
                match total {
                    0..=2 => "0-2",
                    3..=5 => "3-5",
                    6..=10 => "6-10",
                    11..=20 => "11-20",
                    _ => "21+",
                }
            };
            out.push(format!("reach={reach} {}", k.join(",")));
        }
        out
    }

    /// The natural loops of the function's control flow graph.
    pub fn loop_count(&self) -> usize {
        self.loops.len()
    }

    /// When a branch has no post-dominator (one side returns), the block
    /// both sides can still meet at: dominated by the branch, entered from
    /// both sides, dominated by neither side alone.
    fn virtual_join(&self, h: usize, t: usize, f: usize) -> Option<usize> {
        let cands = || {
            self.order
                .iter()
                .copied()
                .filter(|&b| b != t && b != f)
                .filter(|&b| dominates(&self.idom, h, b) && b != h)
                .filter(|&b| self.f.blocks[b].preds.len() >= 2)
                .filter(|&b| !dominates(&self.idom, t, b) && !dominates(&self.idom, f, b))
                .filter(|&b| self.reaches(t, b) && self.reaches(f, b))
        };
        // (Not a short return both come to, when there is other code
        // they both come to: the return is repeated in each arm anyway,
        // and the other code would come inside one arm, the other jumping
        // to it.)
        if !crate::switches::on("KIRE_JOIN_SHORT")
            && let Some(b) = cands().find(|&b| self.return_region(b).is_none())
        {
            return Some(b);
        }
        cands().next()
    }

    /// A block both arms of the branch at `h` come to before `j`, where
    /// they meet for good (`j` post-dominates `h`): dominated by the
    /// branch, by neither arm, entered from both (within loop `lp`, not
    /// round it).
    fn meet_before(
        &self,
        h: usize,
        t: usize,
        f: usize,
        j: usize,
        lp: Option<usize>,
    ) -> Option<usize> {
        // (Paths that miss it go on to `j`: that must be a short end of
        // the function, repeated in them, or all that follows would come
        // inside an arm.)
        if self.return_region(j).is_none() && self.small_exit(j).is_none() {
            return None;
        }
        let body = lp.map(|l| &self.loops[&l].body);
        self.order
            .iter()
            .copied()
            .filter(|&b| b != t && b != f && b != j && b != h && Some(b) != lp)
            .filter(|&b| body.is_none_or(|bd| bd.contains(&b)))
            .filter(|&b| dominates(&self.idom, h, b))
            .filter(|&b| self.f.blocks[b].preds.len() >= 2)
            .filter(|&b| !dominates(&self.idom, t, b) && !dominates(&self.idom, f, b))
            .find(|&b| {
                self.reaches_within(t, b, lp)
                    && self.reaches_within(f, b, lp)
                    && self.reaches_within(b, j, lp)
                    && !self.reaches_within(b, t, lp)
                    && !self.reaches_within(b, f, lp)
            })
            // (Not when what is there is a few statements on the way to
            // `j` themselves: those are repeated instead, and the arms
            // meet at `j`, which isn't: `lua_isnumber`'s `o = &nilvalue`,
            // shared by three ways, before the tail every way comes to.)
            // (When `j` is more than a short return itself, and the shared
            // code is up to three statements: SQLite's four-line corruption
            // report is better jumped to than read twice.)
            .filter(|&b| {
                crate::switches::on("KIRE_MEET_BEFORE_SHORT")
                    || self.small_exit(j).is_some()
                    || !self.tail_copy(b, Some(j)).is_some_and(|(chain, term)| {
                        term.is_none()
                            && chain.iter().map(|&x| body_len(self.f, x)).sum::<usize>() <= 3
                    })
            })
    }

    /// Where the arms of a branch at `h` meet when one arm (`t` or `f`)
    /// is code the other arm also comes to: that arm, when the branch
    /// dominates it and it comes before `join` (where they meet anyway).
    fn arm_join(
        &self,
        h: usize,
        t: usize,
        f: usize,
        join: Option<usize>,
        lp: Option<usize>,
    ) -> Option<usize> {
        if t == f || join == Some(t) || join == Some(f) {
            return None;
        }
        // (Within a loop, not round it again.)
        let body = lp.map(|l| &self.loops[&l].body);
        let meets = |x: usize, other: usize| {
            x != h
                && Some(x) != lp
                && body.is_none_or(|b| b.contains(&x))
                && dominates(&self.idom, h, x)
                && !dominates(&self.idom, other, x)
                && self.f.blocks[x].preds.len() >= 2
                && self.reaches_within(other, x, lp)
                && !self.reaches_within(x, other, lp)
                && join.is_none_or(|j| self.reaches_within(x, j, lp))
                // (A few statements on the way to where they meet anyway
                // are repeated instead: `if (a && b) { x } else { y }`
                // without a `goto` back into the `else`.)
                && !join.is_some_and(|j| {
                    self.tail_copy(x, Some(j)).is_some_and(|(_, term)| term.is_none())
                })
                // (Nor when the other arm can go on to where they meet
                // without it, unless what is there is a short end that
                // is repeated: all that follows would come inside that
                // arm.)
                && !join.is_some_and(|j| {
                    self.loops.contains_key(&x)
                        && self.return_region(j).is_none()
                        && self.small_exit(j).is_none()
                        && self.reaches_avoiding(other, j, &[Some(x), lp].into_iter().flatten().collect::<Vec<_>>())
                })
        };
        match (meets(t, f), meets(f, t)) {
            (true, false) => Some(t),
            (false, true) => Some(f),
            _ => None,
        }
    }

    /// Where most cases of the switch at `b` meet (two at least): a block
    /// the switch dominates that no case comes after, within loop `lp`
    /// (not its header or step).
    fn switch_join(
        &self,
        b: usize,
        cases: &[(usize, Vec<u64>)],
        lp: Option<usize>,
    ) -> Option<usize> {
        self.switch_join_in(b, cases, lp, false)
    }

    /// `switch_join`, among code only the switch leads to (`inside`) or
    /// any.
    fn switch_join_in(
        &self,
        b: usize,
        cases: &[(usize, Vec<u64>)],
        lp: Option<usize>,
        inside: bool,
    ) -> Option<usize> {
        let body = lp.map(|l| &self.loops[&l].body);
        let mut best: Option<(usize, usize)> = None;
        for &x in &self.order {
            if inside && !dominates(&self.idom, b, x) {
                continue;
            }
            if x == b
                || Some(x) == lp
                || lp.is_some_and(|h| self.latch.get(&h) == Some(&x))
                || body.is_some_and(|bd| !bd.contains(&x))
                || self.f.blocks[x].preds.len() < 2
                // (A loop's first statement is the `switch`: all of it leads
                // back there, by its end. Change 1049,
                // `KIRE_HEADER_SWITCH_JOIN_OFF`.)
                || (self.reaches_within(x, b, lp)
                    && (lp != Some(b) || crate::switches::on("KIRE_HEADER_SWITCH_JOIN_OFF")))
                || self.loops.contains_key(&x)
            {
                continue;
            }
            // (Not code before a case; with `inside`, a case outside the
            // switch's own code doesn't count: `luaK_exp2K`'s `case 0` is the
            // function's `return 0`.)
            if cases.iter().any(|&(t, _)| {
                t != x && self.reaches_within(x, t, lp) && (!inside || dominates(&self.idom, b, t))
            }) {
                continue;
            }
            let n = cases
                .iter()
                .filter(|&&(t, _)| t == x || self.reaches_within(t, x, lp))
                .count();
            // (Round such a loop, half the cases at least: a piece two of them
            // share isn't what comes after the `switch`.)
            if lp == Some(b) && 2 * n < cases.len() {
                continue;
            }
            if n >= 2 && best.is_none_or(|(_, m)| n > m) {
                best = Some((x, n));
            }
        }
        best.map(|(x, _)| x)
    }

    /// The blocks `b` dominates that end in a two-way branch, loops'
    /// headers and the branches back round a loop aside: the tests in the
    /// code from `b` on.
    fn nested_tests(&self, b: usize) -> usize {
        self.order
            .iter()
            .copied()
            .filter(|&x| dominates(&self.idom, b, x))
            .filter(|&x| !self.loops.contains_key(&x))
            .filter(|&x| {
                let s = &self.f.blocks[x].succs;
                s.len() == 2 && !s.iter().any(|&y| dominates(&self.idom, y, x))
            })
            .count()
    }

    /// A block with a few statements that ends the function (return, tail
    /// call): its terminator.
    fn small_exit(&self, b: usize) -> Option<Stmt> {
        let blk = &self.f.blocks[b];
        if !blk.succs.is_empty() {
            return None;
        }
        let real: Vec<&Stmt> = blk
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        let term = real.last()?;
        let exits = matches!(
            term.kind,
            StmtKind::Return(_) | StmtKind::NoReturn | StmtKind::Call { tail: true, .. }
        );
        (exits && real.len() <= 3).then(|| (*term).clone())
    }

    /// Blocks from `b` with a few statements (four at most, no branch)
    /// that lead straight to `stop` (where the enclosing construct goes
    /// on) or to a short return (then given): to repeat rather than jump
    /// to.
    fn tail_copy(&self, b: usize, stop: Option<usize>) -> Option<(Vec<usize>, Option<Stmt>)> {
        match self.tail_copy_in(b, stop, None)? {
            (chain, Tail::Stop) => Some((chain, None)),
            (chain, Tail::Term(t)) => Some((chain, Some(*t))),
            _ => None,
        }
    }

    /// `tail_copy` inside loop `lp`: the blocks may also end going round
    /// it again (`continue`) or leaving it for its follow (`break`).
    fn tail_copy_in(
        &self,
        b: usize,
        stop: Option<usize>,
        lp: Option<usize>,
    ) -> Option<(Vec<usize>, Tail)> {
        let mut chain = Vec::new();
        let mut count = 0;
        let mut x = b;
        loop {
            if let Some(h) = lp
                && !chain.is_empty()
            {
                // (A loop's step, folded into its header or test, is
                // where `continue` goes.)
                if x == h || self.latch.get(&h) == Some(&x) {
                    return Some((chain, Tail::Continue));
                }
                if self.loops[&h].follow == Some(x) {
                    return Some((chain, Tail::Break));
                }
            }
            if chain.contains(&x) || self.loops.contains_key(&x) || chain.len() > 4 {
                return None;
            }
            if Some(x) == stop {
                return (!chain.is_empty()).then_some((chain, Tail::Stop));
            }
            if let Some(term) = self.small_exit(x) {
                count += self.f.blocks[x]
                    .stmts
                    .iter()
                    .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
                    .count()
                    - 1;
                chain.push(x);
                return (count <= 4).then_some((chain, Tail::Term(Box::new(term))));
            }
            let blk = &self.f.blocks[x];
            // The loop's latch (`p += 16; if (p == end) break;`): both ways
            // round the loop or out of it.
            if let Some(h) = lp
                && blk.succs.len() == 2
                && let Some(term) = blk
                    .stmts
                    .iter()
                    .rev()
                    .find(|s| !matches!(s.kind, StmtKind::Nop))
                && let StmtKind::Branch(c, _, _) = &term.kind
            {
                let side = |y: usize| {
                    if y == h {
                        Some(Tail::Continue)
                    } else if self.loops[&h].follow == Some(y) {
                        Some(Tail::Break)
                    } else {
                        None
                    }
                };
                let n = blk
                    .stmts
                    .iter()
                    .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Branch(..)))
                    .count();
                if let (Some(t), Some(e)) = (side(blk.succs[0]), side(blk.succs[1]))
                    && count + n <= 4
                {
                    chain.push(x);
                    return Some((
                        chain,
                        Tail::Branch(c.clone(), Box::new(t), Box::new(e), term.addrs.clone()),
                    ));
                }
                return None;
            }
            if blk.succs.len() != 1 {
                return None;
            }
            for st in &blk.stmts {
                match st.kind {
                    StmtKind::Nop | StmtKind::Jump(_) => {}
                    StmtKind::Assign(..)
                    | StmtKind::Store(..)
                    | StmtKind::Call { tail: false, .. } => count += 1,
                    _ => return None,
                }
            }
            if count > 4 {
                return None;
            }
            chain.push(x);
            x = blk.succs[0];
        }
    }

    /// Is `b` the start of a few blocks (no loop) that end the function
    /// on every path (`if (x) { f(); return; } g(); return;`), entered from
    /// elsewhere too? Then they are repeated where they are jumped to, as
    /// compilers do with such tails.
    fn return_region(&self, b: usize) -> Option<Vec<usize>> {
        let mut region = vec![b];
        let mut i = 0;
        let mut count = 0;
        while i < region.len() {
            let x = region[i];
            i += 1;
            if self.loops.contains_key(&x) || region.len() > 6 {
                return None;
            }
            let blk = &self.f.blocks[x];
            count += blk
                .stmts
                .iter()
                .filter(|s| {
                    !matches!(
                        s.kind,
                        StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..)
                    )
                })
                .count();
            if count > 8 {
                return None;
            }
            if blk.succs.is_empty() {
                let ends = blk
                    .stmts
                    .iter()
                    .rev()
                    .find(|s| !matches!(s.kind, StmtKind::Nop))
                    .is_some_and(|s| {
                        matches!(
                            s.kind,
                            StmtKind::Return(_)
                                | StmtKind::NoReturn
                                | StmtKind::Call { tail: true, .. }
                        )
                    });
                if !ends {
                    return None;
                }
            }
            if blk.succs.len() > 2 {
                return None;
            }
            for &s in &blk.succs {
                if !region.contains(&s) {
                    region.push(s);
                }
            }
        }
        Some(region)
    }

    /// Is everything reachable from `b` entered only through `b` (and so
    /// never back in the code around: it ends the function, however long
    /// it is), but for short returns it shares (repeated anyway)? Then it
    /// can go where `b` is first reached from.
    fn dead_end(&self, b: usize) -> bool {
        let mut region = vec![b];
        let mut i = 0;
        while i < region.len() {
            let x = region[i];
            i += 1;
            if region.len() > 400 {
                return false;
            }
            if x != b && !dominates(&self.idom, b, x) {
                if self.small_exit(x).is_some()
                    || matches!(self.tail_copy(x, None), Some((_, Some(_))))
                {
                    continue;
                }
                return false;
            }
            if self.done[x] {
                return false;
            }
            for &s in &self.f.blocks[x].succs {
                if !region.contains(&s) {
                    region.push(s);
                }
            }
        }
        true
    }

    /// Is `b`, in loop `h`, the start of a few blocks (no loop inside)
    /// whose every path goes round the loop again, leaves it for its
    /// follow, or returns (`if (x->n >= y->n) break; p = p->next;
    /// continue;`), entered from elsewhere too? Then they are repeated
    /// where they are jumped to, with `continue` and `break`.
    fn loop_region(&self, b: usize, h: usize) -> Option<Vec<usize>> {
        let l = self.loops.get(&h)?;
        let ends = |x: usize| {
            x == h
                || self.latch.get(&h) == Some(&x)
                || l.follow == Some(x)
                || self.small_exit(x).is_some()
        };
        if ends(b) || !l.body.contains(&b) {
            return None;
        }
        let mut region = vec![b];
        let mut i = 0;
        let mut count = 0;
        while i < region.len() {
            let x = region[i];
            i += 1;
            if self.loops.contains_key(&x) || region.len() > 6 {
                return None;
            }
            let blk = &self.f.blocks[x];
            count += blk
                .stmts
                .iter()
                .filter(|s| {
                    !matches!(
                        s.kind,
                        StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..)
                    )
                })
                .count();
            if count > 8 || blk.succs.is_empty() || blk.succs.len() > 2 {
                return None;
            }
            for &s in &blk.succs {
                if ends(s) || region.contains(&s) {
                    continue;
                }
                if !l.body.contains(&s) {
                    return None;
                }
                region.push(s);
            }
        }
        Some(region)
    }

    /// The nodes of `return_region`'s blocks (or, in loop `lp`,
    /// `loop_region`'s), structured again (without their labels); `None`
    /// where that needs a `goto`.
    fn repeat_region(&mut self, b: usize) -> Option<Vec<Node>> {
        self.repeat_region_in(b, None)
    }

    fn repeat_region_in(&mut self, b: usize, lp: Option<usize>) -> Option<Vec<Node>> {
        // (Not within another more than a little: a cycle no loop was
        // found for would go round for ever.)
        if self.repeating >= 2 {
            return None;
        }
        let region = match lp {
            None => self.return_region(b)?,
            Some(h) => self.loop_region(b, h)?,
        };
        let saved: Vec<bool> = region.iter().map(|&x| self.done[x]).collect();
        let gotos = self.gotos.clone();
        for &x in &region {
            self.done[x] = false;
        }
        self.repeating += 1;
        let nodes = self.seq(b, None, lp, false);
        self.repeating -= 1;
        for (&x, d) in region.iter().zip(saved) {
            self.done[x] = d;
        }
        fn has_goto(nodes: &[Node]) -> bool {
            nodes.iter().any(|n| match n {
                Node::Goto(_) => true,
                Node::If(_, t, e, _) => has_goto(t) || has_goto(e),
                Node::Loop(_, body, _) => has_goto(body),
                Node::Switch(_, cases, _) => cases.iter().any(|(_, c)| has_goto(c)),
                _ => false,
            })
        }
        if has_goto(&nodes) || self.gotos != gotos {
            self.gotos = gotos;
            return None;
        }
        fn unlabel(nodes: Vec<Node>) -> Vec<Node> {
            nodes
                .into_iter()
                .filter(|n| !matches!(n, Node::Label(_)))
                .map(|n| match n {
                    Node::If(c, t, e, a) => Node::If(c, unlabel(t), unlabel(e), a),
                    Node::Loop(k, body, a) => Node::Loop(k, unlabel(body), a),
                    Node::Switch(v, cases, a) => Node::Switch(
                        v,
                        cases.into_iter().map(|(k, c)| (k, unlabel(c))).collect(),
                        a,
                    ),
                    n => n,
                })
                .collect()
        }
        Some(unlabel(nodes))
    }

    /// The block a loop goes round through (its only edge back to the
    /// header), when it is a step to put in the loop's head: a few
    /// assignments (`p += 16`, `i++`), then a jump back, or a test of
    /// whether to go round again (`do … while`). Then a `continue` goes
    /// there, as in C, rather than repeating it (or jumping to it) where
    /// the loop goes round from elsewhere in its body. Only where that
    /// helps: the latch is reached from more than one place, or (a jump
    /// back) it steps what the loop's test reads, as a `for` loop's step.
    fn step_latch(&self, h: usize) -> Option<usize> {
        let info = self.loops.get(&h)?;
        let back: Vec<usize> = self.f.blocks[h]
            .preds
            .iter()
            .copied()
            .filter(|p| info.body.contains(p))
            .collect();
        let [l] = back[..] else { return None };
        if l == h || self.loops.contains_key(&l) || self.done[l] || self.banned.contains(&l) {
            return None;
        }
        let blk = &self.f.blocks[l];
        if !blk.preds.iter().all(|p| info.body.contains(p)) {
            return None;
        }
        let mut n = 0;
        for st in &blk.stmts {
            match &st.kind {
                StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..) => {}
                StmtKind::Assign(_, e) if !e.has_call() => n += 1,
                _ => return None,
            }
        }
        if n > 3 {
            return None;
        }
        let several = blk.preds.len() >= 2;
        match blk.succs[..] {
            [s] if s == h => (n > 0 && (several || self.steps_test(h, l))).then_some(l),
            [a, b]
                if several
                    && ((a == h && Some(b) == info.follow)
                        || (b == h && Some(a) == info.follow)) =>
            {
                Some(l)
            }
            _ => None,
        }
    }

    /// Does latch `l` only change what the test at the top of loop `h`
    /// reads (a `for` loop's step)?
    fn steps_test(&self, h: usize, l: usize) -> bool {
        let Some(term) = self.f.blocks[h]
            .stmts
            .iter()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            return false;
        };
        let StmtKind::Branch(c, ..) = &term.kind else {
            return false;
        };
        let mut read = Vec::new();
        c.reads(&mut read);
        // (What the header computes from them counts too: `t = i * 4; if
        // (t < n)`.)
        for st in &self.f.blocks[h].stmts {
            if let StmtKind::Assign(_, e) = &st.kind {
                e.reads(&mut read);
            }
        }
        // Every statement steps something the test reads (not the loop's
        // work done in the same block: `s += a[i]; i++`).
        let mut any = false;
        for st in &self.f.blocks[l].stmts {
            if let StmtKind::Assign(d, _) = &st.kind {
                if *d == Loc::Flags {
                    continue;
                }
                if !read.contains(d) {
                    return false;
                }
                any = true;
            }
        }
        any
    }

    /// The loop of header `h` whose latch `l` is its step: `for (; c;
    /// step)`, `for (;; step)` or `do { … } while ((step, c))`.
    fn make_step_loop(&self, h: usize, l: usize, body: Vec<Node>) -> Node {
        let f = self.f;
        let empty = |x: usize| block_is_empty(f, x);
        let blk = &f.blocks[l];
        let term = blk
            .stmts
            .iter()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop));
        if let Some(Stmt {
            kind: StmtKind::Branch(c, _, _),
            addrs,
        }) = term
        {
            // Round again when the test sends it back to the header.
            let c = if blk.succs[0] == h {
                c.clone()
            } else {
                super::simplify::simplify(Expr::lnot(c.clone()))
            };
            let mut body = body;
            while matches!(body.last(), Some(Node::Continue)) {
                body.pop();
            }
            let mut a = addrs.clone();
            a.extend(blk.stmts.iter().flat_map(|s| s.addrs.iter().copied()));
            return Node::Loop(LoopKind::DoStep(c, l), body, a);
        }
        let plain = {
            let mut b = body.clone();
            while matches!(b.last(), Some(Node::Continue)) {
                b.pop();
            }
            b
        };
        let several = blk.preds.len() >= 2;
        let gotos = self.gotos.clone();
        let jumped_to = |b: usize| gotos.contains(&b);
        match make_loop(body.clone(), &empty, &jumped_to) {
            Node::Loop(LoopKind::While(c), b, a) => Node::Loop(LoopKind::For(Some(c), l), b, a),
            _ if several => Node::Loop(LoopKind::For(None, l), plain, Vec::new()),
            // Reached from one place and not a `for` loop's step after all:
            // where it is.
            _ => make_loop(unfold(body, l), &empty, &jumped_to),
        }
    }

    /// Nodes that print nothing: labels and blocks with only a jump.
    fn blank(&self, nodes: &[Node]) -> bool {
        nodes.iter().all(|n| match n {
            Node::Label(_) => true,
            Node::Block(b) => self.f.blocks[*b]
                .stmts
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_))),
            _ => false,
        })
    }

    /// Is `b` the start of a few blocks, entered only from loop `h`, that
    /// all lead to the loop's follow `fl` (and nowhere else)?
    fn exit_path(&self, h: usize, b: usize, fl: usize) -> bool {
        let body = &self.loops[&h].body;
        let mut region = vec![b];
        let mut i = 0;
        while i < region.len() {
            let x = region[i];
            i += 1;
            if self.done[x] || body.contains(&x) || region.len() > 4 {
                return false;
            }
            let succs = &self.f.blocks[x].succs;
            if succs.is_empty() {
                return false;
            }
            for &s in succs {
                if s != fl && !region.contains(&s) {
                    region.push(s);
                }
            }
        }
        region.iter().all(|&x| {
            self.f.blocks[x]
                .preds
                .iter()
                .all(|p| body.contains(p) || region.contains(p))
        })
    }

    /// Where `b` leads after blocks with nothing in them (padding, jumps).
    fn through_empty(&self, mut b: usize) -> usize {
        for _ in 0..8 {
            let blk = &self.f.blocks[b];
            if blk.succs.len() != 1
                || !blk
                    .stmts
                    .iter()
                    .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
            {
                break;
            }
            b = blk.succs[0];
        }
        b
    }

    /// Can `to` be reached from `from` without going through `avoid` (a
    /// loop's header: not round the loop)?
    fn reaches_within(&self, from: usize, to: usize, avoid: Option<usize>) -> bool {
        let mut seen = vec![false; self.f.blocks.len()];
        let mut work = vec![from];
        while let Some(x) = work.pop() {
            if x == to {
                return true;
            }
            if Some(x) == avoid || std::mem::replace(&mut seen[x], true) {
                continue;
            }
            work.extend(self.f.blocks[x].succs.iter().copied());
        }
        false
    }

    /// Can `to` be reached from `from` without passing through `avoid`?
    fn reaches_avoiding(&self, from: usize, to: usize, avoid: &[usize]) -> bool {
        let mut seen = vec![false; self.f.blocks.len()];
        let mut work = vec![from];
        while let Some(x) = work.pop() {
            if x == to {
                return true;
            }
            if avoid.contains(&x) || std::mem::replace(&mut seen[x], true) {
                continue;
            }
            work.extend(self.f.blocks[x].succs.iter().copied());
        }
        false
    }

    /// Can `to` be reached from `from`?
    fn reaches(&self, from: usize, to: usize) -> bool {
        let mut seen = vec![false; self.f.blocks.len()];
        let mut work = vec![from];
        while let Some(x) = work.pop() {
            if x == to {
                return true;
            }
            if std::mem::replace(&mut seen[x], true) {
                continue;
            }
            work.extend(self.f.blocks[x].succs.iter().copied());
        }
        false
    }

    pub fn run(&mut self) -> Vec<Node> {
        self.run_with(true)
    }

    /// `run`, for counting `goto`s only (`fewest_gotos`): without what
    /// changes no `goto` (loops behind a test of their first round).
    pub fn run_for_gotos(&mut self) -> Vec<Node> {
        self.run_with(false)
    }

    fn run_with(&mut self, all: bool) -> Vec<Node> {
        let out = self.run_loops();
        let out = if !all || crate::switches::on("KIRE_GUARD_FOR_OFF") {
            out
        } else {
            // (Worked out only when a loop is a candidate.)
            let live = std::cell::OnceCell::new();
            self.unguard(out, &live)
        };
        let gotos = self.gotos.clone();
        test_inside(out, &gotos)
    }

    /// Loops the compiler turned round, behind a test of their first round
    /// (`if (n > 0) { i = 0; do { ... i++; } while (i < n); }`): the
    /// loop that tests first, as written (`i = 0; for (; i < n; i++)`,
    /// printed `for (i = 0; i < n; i++)`), where the test before is the
    /// loop's own on its first round: its test with the values set
    /// between them (`0 < n`). Those settings then come before the test:
    /// only plain values, and only of variables not read where the test
    /// sends the other way.
    fn unguard(
        &self,
        nodes: Vec<Node>,
        live: &std::cell::OnceCell<Vec<HashSet<Loc>>>,
    ) -> Vec<Node> {
        let mut out = Vec::with_capacity(nodes.len());
        for n in nodes {
            match n {
                Node::If(c, t, e, a) => {
                    let t = self.unguard(t, live);
                    let e = self.unguard(e, live);
                    match self.unguarded(&c, &t, &e, live) {
                        Some(v) => out.extend(v),
                        None => out.push(Node::If(c, t, e, a)),
                    }
                }
                Node::Loop(k, body, a) => out.push(Node::Loop(k, self.unguard(body, live), a)),
                Node::Switch(v, arms, a) => out.push(Node::Switch(
                    v,
                    arms.into_iter()
                        .map(|(k, b)| (k, self.unguard(b, live)))
                        .collect(),
                    a,
                )),
                n => out.push(n),
            }
        }
        out
    }

    fn unguarded(
        &self,
        c: &Expr,
        t: &[Node],
        e: &[Node],
        live: &std::cell::OnceCell<Vec<HashSet<Loc>>>,
    ) -> Option<Vec<Node>> {
        use super::simplify::simplify;
        if !self.blank(e) || self.has_target_label(e) || c.has_call() {
            return None;
        }
        // `t`: labels nothing jumps to, the blocks setting values, the loop.
        let (last, before) = t.split_last()?;
        let Node::Loop(kind, body, la) = last else {
            return None;
        };
        let (c2, latch) = match kind {
            LoopKind::DoWhile(c2) => (c2, None),
            LoopKind::DoStep(c2, l) => (c2, Some(*l)),
            _ => return None,
        };
        if c2.has_call() {
            return None;
        }
        let mut setting: Vec<usize> = Vec::new();
        for n in before {
            match n {
                Node::Label(b) if !self.gotos.contains(b) => {}
                Node::Block(b) => setting.push(*b),
                _ => return None,
            }
        }
        // Where the test goes the other way: past the `if`, from the block
        // that tests (the one way into the first block after it).
        let first = match before.iter().find(|n| matches!(n, Node::Block(_))) {
            Some(Node::Block(b)) => *b,
            _ => match body.iter().find(|n| !matches!(n, Node::Label(_))) {
                Some(Node::Block(b)) => *b,
                _ => return None,
            },
        };
        // (From outside the loop: a loop entered at its first block has
        // its way back too.)
        let mut inside = HashSet::default();
        blocks_in(body, &mut inside);
        if let Some(l) = latch {
            inside.insert(l);
        }
        let preds: Vec<usize> = self.f.blocks[first]
            .preds
            .iter()
            .copied()
            .filter(|p| !inside.contains(p))
            .collect();
        let guard = *preds.first()?;
        if preds.iter().any(|&p| p != guard) || self.f.blocks[guard].succs.len() != 2 {
            return None;
        }
        let other = *self.f.blocks[guard].succs.iter().find(|&&s| s != first)?;
        // The values set between the tests (plain values: no stores, no
        // calls, no loads), each in terms of what was there at the first
        // test.
        let mut values: Vec<(Loc, Expr)> = Vec::new();
        for &b in &setting {
            for st in &self.f.blocks[b].stmts {
                match &st.kind {
                    StmtKind::Nop | StmtKind::Jump(_) => {}
                    // (No reads of memory but at fixed addresses either:
                    // moved before the test, a load runs where the test
                    // said not to, and may fault: `luaK_finish`'s
                    // `fs->f->code` when `fs->pc` is 0.)
                    StmtKind::Assign(l, v)
                        if !v.has_call() && !may_trap(v) && !matches!(l, Loc::Flags) =>
                    {
                        let mut v = v.clone();
                        for (k, x) in &values {
                            v = v.subst(*k, x);
                        }
                        values.retain(|(k, _)| k != l);
                        values.push((*l, v));
                    }
                    _ => return None,
                }
            }
        }
        // (Not read where the other way goes: set there now too.)
        let live = live.get_or_init(|| super::passes::liveness(self.f).0);
        if values
            .iter()
            .any(|(l, _)| live.get(other).is_some_and(|li| li.contains(l)))
        {
            return None;
        }
        let mut first_round = c2.clone();
        for (k, x) in &values {
            first_round = first_round.subst(*k, x);
        }
        if !same_test(&simplify(first_round.clone()), &simplify(c.clone())) {
            // The loop's variable a copy the block that tests made, still
            // holding what it copied (`rbp = filename` at the entry, the
            // test `*filename == '/'`, the loop `*rbp == '/'`: BusyBox's
            // concat_path_file).
            if crate::switches::on("KIRE_GUARD_COPIES_OFF") {
                return None;
            }
            let mut copies: Vec<(Loc, Expr)> = Vec::new();
            for st in &self.f.blocks[guard].stmts {
                let defs = st.defs();
                copies.retain(|(k, v)| !defs.contains(k) && !defs.iter().any(|d| v.count_loc(*d) > 0));
                if let StmtKind::Assign(l, v) = &st.kind
                    && matches!(l, Loc::Reg(_))
                    && matches!(v, Expr::Param(..) | Expr::Loc(Loc::Reg(_)))
                    && v.count_loc(*l) == 0
                {
                    copies.push((*l, v.clone()));
                }
            }
            if copies.is_empty() {
                return None;
            }
            for (k, x) in &copies {
                first_round = first_round.subst(*k, x);
            }
            if !same_test(&simplify(first_round), &simplify(c.clone())) {
                return None;
            }
        }
        let mut out: Vec<Node> = before.to_vec();
        let kind = match latch {
            Some(l) => LoopKind::For(Some(c2.clone()), l),
            None => LoopKind::While(c2.clone()),
        };
        out.push(Node::Loop(kind, body.clone(), la.clone()));
        Some(out)
    }

    fn run_loops(&mut self) -> Vec<Node> {
        if self.f.blocks.is_empty() {
            return Vec::new();
        }
        // A loop's step jumped to from where no `continue` reaches it
        // can't be (it has no label): again without that one.
        for _ in 0..4 {
            let out = self.run_once();
            let bad: Vec<usize> = self
                .latch
                .values()
                .copied()
                .filter(|l| self.gotos.contains(l))
                .collect();
            if bad.is_empty() {
                return out;
            }
            self.banned.extend(bad);
            self.done.iter_mut().for_each(|d| *d = false);
            self.gotos.clear();
            self.latch.clear();
            self.repeating = 0;
        }
        self.banned.extend(0..self.f.blocks.len());
        self.done.iter_mut().for_each(|d| *d = false);
        self.gotos.clear();
        self.latch.clear();
        self.run_once()
    }

    fn run_once(&mut self) -> Vec<Node> {
        let mut out = self.seq(0, None, None, false);
        // Code reached only when an exception arrives (landing pads,
        // handlers), then blocks nothing reaches: shown too, so nothing is
        // lost.
        let mut order: Vec<usize> = (0..self.f.blocks.len())
            .filter(|&b| self.f.entry_notes.contains_key(&self.f.blocks[b].start))
            .collect();
        let rest: Vec<usize> = (0..self.f.blocks.len())
            .filter(|b| !order.contains(b))
            .collect();
        order.extend(rest);
        // Blocks the entry reaches come first (only through `goto`s), then
        // the rest.
        let reached: Vec<bool> = (0..self.f.blocks.len())
            .map(|b| self.reaches(0, b))
            .collect();
        order.sort_by_key(|&b| {
            (
                !self.f.entry_notes.contains_key(&self.f.blocks[b].start),
                !reached[b],
            )
        });
        // Blocks nothing reaches because a test that always goes the
        // other way led to them (`va_arg`'s read from the stack when the
        // registers always hold the argument), and what only they lead to:
        // said, not shown.
        let mut folded_dead: HashSet<usize> = HashSet::default();
        if !crate::switches::on("KIRE_FOLDED_AWAY_KEEP") {
            let mut work: Vec<usize> = (0..self.f.blocks.len())
                .filter(|&b| !reached[b] && self.f.folded_away.contains(&self.f.blocks[b].start))
                .collect();
            while let Some(b) = work.pop() {
                if !folded_dead.insert(b) {
                    continue;
                }
                for &s in &self.f.blocks[b].succs {
                    if !reached[s] && !folded_dead.contains(&s) {
                        work.push(s);
                    }
                }
            }
            // (Only where nothing else leads in: a block also reached from
            // other code nothing reaches stays, with that code.)
            loop {
                let drop: Vec<usize> = folded_dead
                    .iter()
                    .copied()
                    .filter(|&b| {
                        !self.f.folded_away.contains(&self.f.blocks[b].start)
                            && self.f.blocks[b]
                                .preds
                                .iter()
                                .any(|p| !reached[*p] && !folded_dead.contains(p))
                    })
                    .collect();
                if drop.is_empty() {
                    break;
                }
                for b in drop {
                    folded_dead.remove(&b);
                }
            }
        }
        let mut folded_said = false;
        let mut first = true;
        let mut epilogue = false;
        let mut end_traps: HashSet<usize> = HashSet::default();
        for b in order {
            if folded_dead.contains(&b) && !self.done[b] {
                if !folded_said {
                    let n = folded_dead.len();
                    out.push(Node::Comment(format!(
                        "({n} block{} that only a test always going the other way led to, left out)",
                        if n == 1 { "" } else { "s" }
                    )));
                    folded_said = true;
                }
                continue;
            }
            // Blocks folded into others are empty.
            // (Nor are blocks nothing reaches that only jump: no code of
            // the program's, as a stack clash probe loop left out.)
            let unreached =
                !reached[b] && !self.f.entry_notes.contains_key(&self.f.blocks[b].start);
            let only_jumps = unreached
                && self.f.blocks[b]
                    .stmts
                    .iter()
                    .all(|s| matches!(s.kind, StmtKind::Jump(_) | StmtKind::Nop));
            // Microsoft's ARM64 compiler ends a function that leaves by a
            // jump or a call that doesn't return with a trap nothing
            // reaches (`svc #3`, `brk #0xf000`): it says nothing.
            // Change 1057, `KIRE_TRAP_AFTER_END_KEPT`.
            if unreached
                && self.f.blocks[b].preds.is_empty()
                && !self.f.blocks[b].stmts.is_empty()
                && self.f.blocks[b].stmts.iter().all(|s| match &s.kind {
                    StmtKind::Nop | StmtKind::NoReturn => true,
                    StmtKind::Asm { text, .. } => {
                        text == "svc #0x3" || text.starts_with("/* falls through to ")
                    }
                    StmtKind::Call { callee: super::ir::Callee::Named(n), args, .. } => {
                        n == "__breakpoint" && matches!(args[..], [Expr::Const(0xf000, _)])
                    }
                    _ => false,
                })
                && !crate::switches::on("KIRE_TRAP_AFTER_END_KEPT")
            {
                end_traps.insert(b);
                continue;
            }
            // An epilogue after a jump nothing reaches (`pop ebp; ret` after
            // an AROS library stub's `jmp [eax - 0x14]`): said, not shown.
            if unreached
                && !only_jumps
                && !self.done[b]
                && !crate::switches::on("KIRE_UNREACHED_EPILOGUE_KEEP")
                && self.f.blocks[b].stmts.iter().all(|s| {
                    matches!(
                        s.kind,
                        StmtKind::Jump(_) | StmtKind::Nop | StmtKind::Return(None)
                    )
                })
            {
                if !epilogue {
                    out.push(Node::Comment(
                        "(an epilogue nothing reaches, after the last jump, left out)".into(),
                    ));
                    epilogue = true;
                }
                continue;
            }
            if !self.done[b] && !self.f.blocks[b].stmts.is_empty() && !only_jumps {
                if let Some(note) = self.f.entry_notes.get(&self.f.blocks[b].start) {
                    out.push(Node::Comment(format!("{note}:")));
                } else if !reached[b] && first {
                    out.push(Node::Comment("not reached from the entry:".into()));
                    first = false;
                }
                out.extend(self.seq(b, None, None, false));
            }
        }
        // (Never at the cost of code: should making chains of tests into
        // switches lose a block, they stay tests.)
        let switched = self.switches(out.clone());
        let mut before = HashSet::default();
        let mut after = HashSet::default();
        blocks_in(&out, &mut before);
        blocks_in(&switched, &mut after);
        // (Blocks that are only the test go into the switch.)
        before.retain(|&b| {
            self.f.blocks[b]
                .stmts
                .iter()
                .any(|s| !matches!(s.kind, StmtKind::Nop) && !s.is_terminator())
        });
        let out = if before.is_subset(&after) {
            switched
        } else {
            out
        };
        // Statements no node prints (a bug in the structuring): shown at the
        // end rather than lost.
        let mut out = out;
        let mut have = HashSet::default();
        blocks_in(&out, &mut have);
        let lost: Vec<usize> = (0..self.f.blocks.len())
            .filter(|b| {
                !have.contains(b)
                    && !folded_dead.contains(b)
                    && !end_traps.contains(b)
                    && !self.latch.values().any(|l| l == b)
                    && self.f.blocks[*b]
                        .stmts
                        .iter()
                        .any(|s| !matches!(s.kind, StmtKind::Nop) && !s.is_terminator())
            })
            .collect();
        if !lost.is_empty() {
            out.push(Node::Comment("not placed by the structuring:".into()));
            for b in lost {
                out.push(Node::Label(b));
                out.push(Node::Block(b));
            }
        }
        out
    }

    /// Chains of comparisons of one value with constants (`if (x == 1)
    /// ... else if (x == 10) ...`, and the trees of `<` a compiler makes
    /// of a sparse switch), and a range check before a jump table's
    /// switch, as `switch` statements.
    fn switches(&self, nodes: Vec<Node>) -> Vec<Node> {
        // The outermost chains first (a tree of tests is one switch), then
        // what is inside.
        self.switches_here(nodes)
            .into_iter()
            .map(|n| self.switches_in(n))
            .collect()
    }

    fn switches_here(&self, nodes: Vec<Node>) -> Vec<Node> {
        let mut out: Vec<Node> = Vec::with_capacity(nodes.len());
        let mut i = 0;
        while i < nodes.len() {
            let n = &nodes[i];
            // `if (x > 6) { default } switch (x) { ... }`: the default (what
            // is between them prints nothing).
            if let Node::If(c, t, e, addrs) = n
                && e.is_empty()
                && Self::ends(t)
                && !breaks_out(t)
                && let Some((x, lo, hi)) = range_check(c)
            {
                let gap = nodes[i + 1..].iter().take_while(|m| self.quiet(m)).count();
                if let Some(Node::Switch(v, arms, sw_addrs)) = nodes.get(i + 1 + gap)
                    && !arms.iter().any(|a| a.0.is_empty())
                    && same_value(&x, v)
                    && arms.iter().flat_map(|a| &a.0).all(|&k| k >= lo && k <= hi)
                {
                    out.extend(nodes[i + 1..i + 1 + gap].iter().cloned());
                    let mut arms = arms.clone();
                    // Cases that do what the default does are the default
                    // (a table's entries for the values the source didn't
                    // name: listing them makes a compiler build a table).
                    let dflt = self.code_shape(t);
                    arms.retain(|a| self.code_shape(&a.1) != dflt);
                    arms.push((Vec::new(), t.clone()));
                    let mut a = sw_addrs.clone();
                    a.extend(addrs.iter().copied());
                    out.push(Node::Switch(v.clone(), arms, a));
                    i += gap + 2;
                    continue;
                }
            }
            // `if (x <= 6) { switch (x) { ... } ... } default` (or the
            // default in the `else`): the same, the range check the
            // switch's default (what IDA writes too).
            if let Node::If(c, t, e, addrs) = n
                && !crate::switches::on("KIRE_SWITCH_INRANGE_OFF")
                && let Some((x, lo, hi)) = in_range_check(c)
                && Self::ends(t)
                && !breaks_out(t)
            {
                let gap = t.iter().take_while(|m| self.quiet(m)).count();
                // (The default: the else, or all that follows, which only
                // the test's other way reaches.)
                // (An `else` that prints nothing, a jump to that code, is
                // none.)
                let (dflt, rest_used) =
                    if e.is_empty() || (self.blank(e) && !self.has_target_label(e)) {
                        (nodes[i + 1..].to_vec(), true)
                    } else {
                        (e.clone(), false)
                    };
                if let Some(Node::Switch(v, arms, sw_addrs)) = t.get(gap)
                    && !dflt.is_empty()
                    && Self::ends(&dflt)
                    && !breaks_out(&dflt)
                    && !self.has_target_label(&dflt)
                    && !arms.iter().any(|a| a.0.is_empty())
                    && same_value(&x, v)
                    && arms.iter().flat_map(|a| &a.0).all(|&k| k >= lo && k <= hi)
                {
                    out.extend(t[..gap].iter().cloned());
                    let mut arms = arms.clone();
                    let shape_d = self.code_shape(&dflt);
                    arms.retain(|a| self.code_shape(&a.1) != shape_d);
                    arms.push((Vec::new(), dflt));
                    let mut a = sw_addrs.clone();
                    a.extend(addrs.iter().copied());
                    out.push(Node::Switch(v.clone(), arms, a));
                    out.extend(t[gap + 1..].iter().cloned());
                    if rest_used {
                        break;
                    }
                    i += 1;
                    continue;
                }
            }
            // `if (x <= 6) { switch (x) { ... } } else { d }`, both going
            // on after: `switch (x) { ... default: d }` (with no else, no
            // default: the values out of range do nothing).
            if let Node::If(c, t, e, addrs) = n
                && !crate::switches::on("KIRE_SWITCH_INRANGE_OFF")
                && let Some((x, lo, hi)) = in_range_check(c)
            {
                let gap = t.iter().take_while(|m| self.quiet(m)).count();
                if t.len() == gap + 1
                    && let Some(Node::Switch(v, arms, sw_addrs)) = t.get(gap)
                    && !breaks_out(e)
                    && !self.has_target_label(e)
                    && !arms.iter().any(|a| a.0.is_empty())
                    && same_value(&x, v)
                    && arms.iter().flat_map(|a| &a.0).all(|&k| k >= lo && k <= hi)
                {
                    out.extend(t[..gap].iter().cloned());
                    let mut arms = arms.clone();
                    let mut dflt = e.clone();
                    if !Self::ends(&dflt) {
                        dflt.push(Node::Break);
                    }
                    let shape_d = self.code_shape(&dflt);
                    arms.retain(|a| self.code_shape(&a.1) != shape_d);
                    if !e.is_empty() {
                        arms.push((Vec::new(), dflt));
                    }
                    let mut a = sw_addrs.clone();
                    a.extend(addrs.iter().copied());
                    out.push(Node::Switch(v.clone(), arms, a));
                    i += 1;
                    continue;
                }
            }
            if let Node::If(..) = n
                && let Some((sw, used)) = self.chain_switch(&nodes[i..])
            {
                out.push(sw);
                i += used.max(1);
                continue;
            }
            out.push(n.clone());
            i += 1;
        }
        // `case '3': case '4': ... case 'w': break;`: a table's entries for
        // the values the source didn't name, going where the switch ends.
        // With no default, or a default that does the same (`break`, or
        // what the code after the switch does, ending there too: GCC's
        // range check jumping to a copy of the end), they and the default
        // are left out, as the source has them (print_direc, a dozen
        // switches in BusyBox).
        if !crate::switches::on("KIRE_SWITCH_GAPS_KEEP") {
            for i in 0..out.len() {
                let rest = &out[i + 1..];
                let Node::Switch(v, arms, a) = &out[i] else {
                    continue;
                };
                let only_break = |b: &[Node]| {
                    let mut said = b.iter().filter(|n| !self.quiet(n));
                    matches!((said.next(), said.next()), (Some(Node::Break), None))
                        && !self.has_target_label(b)
                };
                let default_ends_here = match arms.iter().find(|a| a.0.is_empty()) {
                    None => true,
                    Some(d) => {
                        only_break(&d.1)
                            || (Self::ends(&d.1)
                                && !breaks_out(&d.1)
                                && !self.has_target_label(&d.1)
                                && !rest.is_empty()
                                && Self::ends(rest)
                                && !breaks_out(rest)
                                && self.code_shape(&d.1) == self.code_shape(rest))
                    }
                };
                if !default_ends_here || !arms.iter().any(|a| !a.0.is_empty() && only_break(&a.1)) {
                    continue;
                }
                let kept: Vec<(Vec<u64>, Vec<Node>)> = arms
                    .iter()
                    .filter(|a| !a.0.is_empty() && !only_break(&a.1))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    continue;
                }
                out[i] = Node::Switch(v.clone(), kept, a.clone());
            }
        }
        // `switch (x) { ... case 6: case 8: return 0; ... } return 0;`:
        // `default: return 0;`, with the cases that do the same as the code
        // after it (a table's entries for the values the source didn't
        // name), as `lua_rawlen`'s `default: return 0;`. (No case may
        // `break` to that code: it would no longer be there.)
        if !crate::switches::on("KIRE_SWITCH_SAME_END_KEEP") {
            for i in 0..out.len() {
                let rest = &out[i + 1..];
                let Node::Switch(v, arms, a) = &out[i] else {
                    continue;
                };
                if rest.is_empty()
                    || !Self::ends(rest)
                    || breaks_out(rest)
                    || self.has_target_label(rest)
                    || arms.iter().any(|a| a.0.is_empty() || breaks_out(&a.1))
                {
                    continue;
                }
                let r = self.code_shape(rest);
                if !arms.iter().any(|a| self.code_shape(&a.1) == r) {
                    continue;
                }
                let mut kept: Vec<(Vec<u64>, Vec<Node>)> = arms
                    .iter()
                    .filter(|a| self.code_shape(&a.1) != r)
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    continue;
                }
                kept.push((Vec::new(), rest.to_vec()));
                let sw = Node::Switch(v.clone(), kept, a.clone());
                out.truncate(i);
                out.push(sw);
                break;
            }
        }
        // `switch (msg) { case WM_CREATE: SetTimer(...); break; ... }
        // CreateThread(...); return 0;` where every other case returns:
        // the code after the switch is that case's (MSVC shares a case's
        // end with another's), so it goes in it.
        if !crate::switches::on("KIRE_SWITCH_ONE_EXIT_KEEP") {
            for i in 0..out.len() {
                let rest = &out[i + 1..];
                let Node::Switch(v, arms, a) = &out[i] else {
                    continue;
                };
                if rest.is_empty()
                    || !Self::ends(rest)
                    || breaks_out(rest)
                    || self.has_target_label(rest)
                    || !arms.iter().any(|a| a.0.is_empty())
                {
                    continue;
                }
                let reach: Vec<usize> = (0..arms.len())
                    .filter(|&k| !Self::ends(&arms[k].1) || breaks_out(&arms[k].1))
                    .collect();
                // (Not the default: `default: break; } return x;` is
                // how code after a switch is written.)
                let [k] = reach[..] else {
                    continue;
                };
                if arms[k].0.is_empty() {
                    continue;
                }
                let mut body = arms[k].1.clone();
                if matches!(body.last(), Some(Node::Break)) {
                    body.pop();
                }
                if breaks_out(&body) {
                    continue;
                }
                body.extend(rest.iter().cloned());
                let mut arms = arms.clone();
                arms[k].1 = body;
                let sw = Node::Switch(v.clone(), arms, a.clone());
                out.truncate(i);
                out.push(sw);
                break;
            }
        }
        out
    }

    /// `shape`, without the labels nothing jumps to (a case's code and the
    /// default's, the same blocks, reached from the table and from its
    /// range check).
    fn code_shape(&self, nodes: &[Node]) -> String {
        // (Only a return, from whichever block: the return.)
        if let Some(r) = self.only_return(nodes) {
            return r;
        }
        let nodes: Vec<Node> = nodes
            .iter()
            .filter(|n| !matches!(n, Node::Label(b) if !self.gotos.contains(b)))
            .cloned()
            .collect();
        shape(&nodes)
    }

    /// Nodes that do nothing but return (a value with no reads of memory
    /// or calls, or none): that return, as text.
    fn only_return(&self, nodes: &[Node]) -> Option<String> {
        let mut ret: Option<String> = None;
        let mut see = |k: &StmtKind| -> bool {
            match k {
                StmtKind::Nop | StmtKind::Jump(_) => true,
                // (The block's own return, and the node printing it.)
                StmtKind::Return(e) => {
                    if e.as_ref().is_some_and(|e| {
                        let mut bad = false;
                        e.walk(&mut |x| bad |= matches!(x, Expr::Load(..) | Expr::Call(..)));
                        bad
                    }) {
                        return false;
                    }
                    let r = format!("return {e:?}");
                    if ret.as_ref().is_some_and(|x| *x != r) {
                        return false;
                    }
                    ret = Some(r);
                    true
                }
                _ => false,
            }
        };
        for n in nodes {
            let ok = match n {
                Node::Label(b) => !self.gotos.contains(b),
                Node::Block(b) => self.f.blocks[*b].stmts.iter().all(|s| see(&s.kind)),
                Node::Stmt(s) => see(&s.kind),
                _ => false,
            };
            if !ok {
                return None;
            }
        }
        ret
    }

    /// Is a label `goto`s go to among these nodes (at any depth)?
    fn has_target_label(&self, nodes: &[Node]) -> bool {
        nodes.iter().any(|n| match n {
            Node::Label(b) => self.gotos.contains(b),
            Node::If(_, t, e, _) => self.has_target_label(t) || self.has_target_label(e),
            Node::Loop(_, body, _) => self.has_target_label(body),
            Node::Switch(_, arms, _) => arms.iter().any(|a| self.has_target_label(&a.1)),
            _ => false,
        })
    }

    /// Prints nothing but the test or switch after it (its block's last
    /// statement), and nothing jumps to it.
    fn quiet(&self, n: &Node) -> bool {
        match n {
            Node::Label(b) => !self.gotos.contains(b),
            Node::Block(b) => {
                // (Its last statement, if it ends the block, is printed by
                // the structure.)
                let stmts = &self.f.blocks[*b].stmts;
                let last = stmts.iter().rposition(|s| !matches!(s.kind, StmtKind::Nop));
                stmts.iter().enumerate().all(|(i, s)| {
                    matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_))
                        || (Some(i) == last && s.is_terminator())
                })
            }
            _ => false,
        }
    }

    fn switches_in(&self, n: Node) -> Node {
        match n {
            Node::If(c, t, e, a) => Node::If(c, self.switches(t), self.switches(e), a),
            Node::Loop(k, b, a) => Node::Loop(k, self.switches(b), a),
            Node::Switch(v, arms, a) => Node::Switch(
                v,
                arms.into_iter()
                    .map(|(k, b)| (k, self.switches(b)))
                    .collect(),
                a,
            ),
            n => n,
        }
    }

    /// The tests of one value with constants that start `nodes` (each an
    /// `if` whose case ends in a return or the like, or an `if`/`else if`
    /// chain, or a tree of `<` tests), as a switch: the switch, and how
    /// many of the nodes it stands for. At least three cases.
    fn chain_switch(&self, nodes: &[Node]) -> Option<(Node, usize)> {
        let mut c = Chain::default();
        let used = self.chain_seq(nodes, &mut c)?;
        let values: usize = c.cases.iter().map(|x| x.0.len()).sum();
        let v = c.value.clone()?;
        if values < 3 || c.tests < 2 {
            return None;
        }
        // A `break` in a case would leave the switch instead of the loop
        // around it.
        if c.cases.iter().any(|x| breaks_out(&x.1))
            || c.default.as_ref().is_some_and(|d| breaks_out(d))
        {
            return None;
        }
        let mut arms: Vec<(Vec<u64>, Vec<Node>)> = Vec::new();
        // In order of value, as a switch is usually written.
        let mut cases = c.cases;
        for (vals, _) in &mut cases {
            vals.sort_by_key(|&v| v as i64);
        }
        cases.sort_by_key(|(vals, _)| vals.first().map(|&v| v as i64));
        for (vals, mut body) in cases {
            if !Self::ends(&body) {
                body.push(Node::Break);
            }
            arms.push((vals, body));
        }
        if let Some(mut d) = c.default.filter(|d| !d.iter().all(|n| self.quiet(n))) {
            if !Self::ends(&d) {
                d.push(Node::Break);
            }
            arms.push((Vec::new(), d));
        }
        Some((Node::Switch(v, arms, c.addrs), used))
    }

    /// What follows a chain's tests in an arm (`rest`): what runs when no
    /// case matches, unless the chain says that already; then it must be
    /// nothing (or it would be lost), else not a chain.
    fn rest_default(&self, c: &mut Chain, rest: &[Node]) -> Option<()> {
        match &c.default {
            None => {
                c.default = Some(rest.to_vec());
                Some(())
            }
            Some(_) => rest.iter().all(|n| self.quiet(n)).then_some(()),
        }
    }

    /// Read tests from the start of `nodes` into the chain: how many nodes
    /// they take (the chain's default, what runs when no case matches, is
    /// set when the nodes say it). None: not a chain on the value.
    fn chain_seq(&self, nodes: &[Node], c: &mut Chain) -> Option<usize> {
        let mut i = 0;
        let mut any = false;
        while i < nodes.len() {
            if self.quiet(&nodes[i]) {
                i += 1;
                continue;
            }
            match &nodes[i] {
                Node::If(cond, t, e, addrs) => {
                    let Some((x, test)) = chain_test(cond) else {
                        break;
                    };
                    if !c.take(&x) {
                        break;
                    }
                    match test {
                        // `if (x == k) { ...; return; }`, and on.
                        Test::Is(vals) if e.is_empty() && Self::ends(t) => {
                            c.case(vals, t.clone(), addrs);
                        }
                        // `if (x == k) {...} else ...`: the rest is in else.
                        Test::Is(vals) if !e.is_empty() => {
                            c.case(vals, t.clone(), addrs);
                            let mut sub = c.sub();
                            let n = self.chain_seq(e, &mut sub)?;
                            self.rest_default(&mut sub, &e[n..])?;
                            c.join(sub)?;
                            return Some(i + 1);
                        }
                        // `if (x != k) { ...; return; }`: k's case is what
                        // follows; this is what the other values do.
                        Test::IsNot(vals) if e.is_empty() && Self::ends(t) => {
                            c.case(vals, nodes[i + 1..].to_vec(), addrs);
                            c.default = Some(t.clone());
                            return Some(nodes.len());
                        }
                        Test::IsNot(vals) if !e.is_empty() => {
                            c.case(vals, e.clone(), addrs);
                            let mut sub = c.sub();
                            let n = self.chain_seq(t, &mut sub)?;
                            self.rest_default(&mut sub, &t[n..])?;
                            c.join(sub)?;
                            return Some(i + 1);
                        }
                        // A range split (a tree of tests): each side a
                        // chain, the same default on both.
                        Test::Range => {
                            c.tests += 1;
                            c.addrs.extend(addrs.iter().copied());
                            let mut a = c.sub();
                            let n = self.chain_seq(t, &mut a)?;
                            self.rest_default(&mut a, &t[n..])?;
                            if e.is_empty() {
                                // The other side is what follows.
                                if !Self::ends(t) {
                                    return None;
                                }
                                let mut b = c.sub();
                                let m = self.chain_seq(&nodes[i + 1..], &mut b)?;
                                self.rest_default(&mut b, &nodes[i + 1 + m..])?;
                                c.join(a)?;
                                c.join(b)?;
                                return Some(nodes.len());
                            }
                            let mut b = c.sub();
                            let m = self.chain_seq(e, &mut b)?;
                            self.rest_default(&mut b, &e[m..])?;
                            c.join(a)?;
                            c.join(b)?;
                            return Some(i + 1);
                        }
                        _ => break,
                    }
                }
                // `return x == k ? a : b;`
                Node::Stmt(st) => {
                    let StmtKind::Return(Some(Expr::Select(cond, a, b))) = &st.kind else {
                        break;
                    };
                    let Some((x, test)) = chain_test(cond) else {
                        break;
                    };
                    if !c.take(&x) {
                        break;
                    }
                    let ret = |e: &Expr| {
                        Node::Stmt(Stmt {
                            kind: StmtKind::Return(Some(e.clone())),
                            addrs: st.addrs.clone(),
                        })
                    };
                    match test {
                        Test::Is(vals) => {
                            c.case(vals, vec![ret(a)], &[]);
                            c.default = Some(vec![ret(b)]);
                        }
                        Test::IsNot(vals) => {
                            c.case(vals, vec![ret(b)], &[]);
                            c.default = Some(vec![ret(a)]);
                        }
                        Test::Range => return None,
                    }
                    return Some(i + 1);
                }
                _ => break,
            }
            any = true;
            i += 1;
        }
        // The tests read so far, then what the other values do.
        if !any {
            return Some(0);
        }
        Some(i)
    }

    fn ends(nodes: &[Node]) -> bool {
        match nodes.last() {
            Some(Node::Break | Node::Continue | Node::Goto(_)) => true,
            Some(Node::Stmt(s)) => matches!(
                s.kind,
                StmtKind::Return(_) | StmtKind::NoReturn | StmtKind::Call { tail: true, .. }
            ),
            Some(Node::If(_, t, e, _)) => !e.is_empty() && Self::ends(t) && Self::ends(e),
            Some(Node::Switch(_, arms, _)) => {
                arms.iter().any(|a| a.0.is_empty())
                    && arms
                        .iter()
                        .all(|a| Self::ends(&a.1) && !matches!(a.1.last(), Some(Node::Break)))
            }
            _ => false,
        }
    }

    /// The branch that leads to block `b`'s switch alone reads `x` too: a
    /// bound on memory.
    fn bound_reads(&self, b: usize, x: &Expr) -> bool {
        let mut b = b;
        for _ in 0..4 {
            let [p] = self.f.blocks[b].preds[..] else { return false };
            if let Some(StmtKind::Branch(c, ..)) = self.f.blocks[p].stmts.last().map(|s| &s.kind) {
                let mut hit = false;
                c.walk(&mut |e| hit |= e == x);
                return hit && !crate::switches::on("KIRE_MEMORY_BOUND_OFF");
            }
            b = p;
        }
        false
    }

    /// Emit blocks from `start` until `stop` (the join of an enclosing
    /// construct). `lp` is the innermost loop being built.
    fn seq(
        &mut self,
        start: usize,
        stop: Option<usize>,
        lp: Option<usize>,
        in_loop_head: bool,
    ) -> Vec<Node> {
        let mut out = Vec::new();
        let mut cur = Some(start);
        let mut first = true;
        while let Some(b) = cur {
            if Some(b) == stop {
                break;
            }
            if let Some(h) = lp {
                let l = &self.loops[&h];
                if (b == l.header && !(first && in_loop_head)) || self.latch.get(&h) == Some(&b) {
                    out.push(Node::Continue);
                    break;
                }
                if Some(b) == l.follow {
                    out.push(Node::Break);
                    break;
                }
                if !l.body.contains(&b) {
                    // A short path that leaves the loop and joins the
                    // follow: put it before the `break`.
                    if let Some(fl) = l.follow
                        && self.exit_path(h, b, fl)
                    {
                        out.extend(self.seq(b, Some(fl), None, false));
                        out.push(Node::Break);
                        break;
                    }
                    // A block of an assignment or two on the way to the
                    // follow, entered from elsewhere too: repeated here.
                    if let Some(fl) = l.follow
                        && self.f.blocks[b].succs == [fl]
                        && self.f.blocks[b]
                            .stmts
                            .iter()
                            .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
                            .all(|s| matches!(s.kind, StmtKind::Assign(..)))
                        && self.f.blocks[b]
                            .stmts
                            .iter()
                            .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
                            .count()
                            <= 2
                    {
                        out.push(Node::Block(b));
                        out.push(Node::Break);
                        break;
                    }
                    // A short return: repeated here.
                    // (Labelled: where it is now, should a `goto` come to it
                    // later.)
                    if !self.done[b]
                        && let Some(term) = self.small_exit(b)
                    {
                        self.done[b] = true;
                        out.push(Node::Label(b));
                        out.push(Node::Block(b));
                        out.push(Node::Stmt(term));
                        break;
                    }
                    if let Some(term) = self.small_exit(b) {
                        out.push(Node::Block(b));
                        out.push(Node::Stmt(term));
                        break;
                    }
                    // A few statements and a return (`x = y; return x;`):
                    // here too.
                    if let Some((chain, Some(term))) = self.tail_copy(b, None)
                        && chain.iter().all(|&c| !self.done[c])
                    {
                        for &c in &chain {
                            self.done[c] = true;
                            out.push(Node::Label(c));
                            out.push(Node::Block(c));
                        }
                        out.push(Node::Stmt(term));
                        break;
                    }
                    if let Some((chain, Some(term))) = self.tail_copy(b, None) {
                        out.extend(chain.into_iter().map(Node::Block));
                        out.push(Node::Stmt(term));
                        break;
                    }
                    // A few blocks that return: here too (they come where
                    // they are as well).
                    if let Some(nodes) = self.repeat_region(b) {
                        out.extend(nodes);
                        break;
                    }
                    // Code only this way leads to, that ends the function:
                    // here, whatever its size.
                    if !crate::switches::on("KIRE_NO_DEAD_END") && self.dead_end(b) {
                        out.extend(self.seq(b, None, None, false));
                        break;
                    }
                    out.push(Node::Goto(b));
                    self.gotos.insert(b);
                    break;
                }
            }
            let entering_own_loop = first && in_loop_head && lp == Some(b);
            first = false;
            if self.done[b] {
                // A few statements on the way to where this construct
                // continues, or to a short return, or round the loop again
                // or out of it, are repeated rather than jumped to.
                if let Some((chain, tail)) = self.tail_copy_in(b, stop, lp) {
                    out.extend(chain.into_iter().map(Node::Block));
                    out.extend(tail.nodes());
                    break;
                }
                if let Some(nodes) = self.repeat_region(b) {
                    out.extend(nodes);
                    break;
                }
                if !crate::switches::on("KIRE_NO_LOOP_REPEAT")
                    && lp.is_some()
                    && let Some(nodes) = self.repeat_region_in(b, lp)
                {
                    out.extend(nodes);
                    break;
                }
                out.push(Node::Goto(b));
                self.gotos.insert(b);
                break;
            }
            if self.loops.contains_key(&b) && !entering_own_loop {
                // A loop starts here.
                let follow = self.loops[&b].follow;
                let mut latch = self.step_latch(b);
                let saved = (self.done.clone(), self.gotos.clone());
                if let Some(l) = latch {
                    self.latch.insert(b, l);
                    self.done[l] = true;
                }
                let mut body = self.seq(b, None, Some(b), true);
                // Jumped to from where a `continue` doesn't reach it (out of
                // a loop inside): it needs a label, which a loop's step
                // can't have. As it was, then.
                if let Some(l) = latch
                    && self.gotos.contains(&l)
                {
                    self.latch.remove(&b);
                    (self.done, self.gotos) = saved;
                    latch = None;
                    body = self.seq(b, None, Some(b), true);
                }
                let f = self.f;
                let node = match latch {
                    Some(l) => self.make_step_loop(b, l, body),
                    None => {
                        let gotos = self.gotos.clone();
                        make_loop(body, &|x| block_is_empty(f, x), &|b| gotos.contains(&b))
                    }
                };
                // A loop nothing leaves but by `return` (or `goto`), whose
                // follow is placed already (repeated where the loop
                // returns): nothing comes after it here.
                let endless = match &node {
                    Node::Loop(LoopKind::Forever | LoopKind::For(None, _), body, _) => {
                        !breaks_out(body)
                    }
                    _ => false,
                };
                out.push(node);
                if endless
                    && follow.is_some_and(|f| {
                        self.done[f]
                            // (A short return nothing jumps to: written
                            // where the loop's cases leave it.)
                            || (!self.gotos.contains(&f) && self.small_exit(f).is_some())
                    })
                {
                    if let Some(f) = follow {
                        self.done[f] = true;
                    }
                    cur = None;
                    continue;
                }
                // The follow may lie outside the enclosing loop, or be done
                // already: the top of this loop deals with both.
                cur = follow;
                continue;
            }
            self.done[b] = true;
            out.push(Node::Label(b));
            out.push(Node::Block(b));
            let blk = &self.f.blocks[b];
            let Some(term) = blk
                .stmts
                .iter()
                .rev()
                .find(|s| !matches!(s.kind, StmtKind::Nop))
            else {
                cur = blk.succs.first().copied();
                continue;
            };
            let succs = blk.succs.clone();
            match &term.kind {
                StmtKind::Jump(_) => {
                    cur = succs.first().copied();
                }
                StmtKind::Branch(c, _, _) => {
                    let (t, f) = (succs[0], succs[1]);
                    let c = c.clone();
                    let addrs = term.addrs.clone();
                    let mut join = self.ipdom[b].or_else(|| self.virtual_join(b, t, f));
                    // One arm goes straight to code the other arm comes to
                    // as well (`if (x == 0) { L: shared } ... goto L;`):
                    // they meet there, so it comes after the `if`, not in
                    // the arm.
                    if let Some(x) = self.arm_join(b, t, f, join, lp) {
                        join = Some(x);
                    } else if let Some(j) = join
                        && let Some(x) = self.meet_before(b, t, f, j, lp)
                    {
                        // Both arms come to shared code before where they
                        // meet for good (`if (a) { z = x; } else if (b) { z
                        // = y; } else return; use(z)`): there.
                        join = Some(x);
                    }
                    // Both sides meet at a loop before a short return that
                    // only one goes to straight away (a vectorized loop and
                    // its scalar remainder): join at the loop and repeat
                    // the return (`if (x) return y;`) rather than nest.
                    if let Some(j) = join
                        && self.small_exit(j).is_some()
                        && let Some(v) = self.virtual_join(b, t, f)
                        && self.loops.contains_key(&v)
                    {
                        join = Some(v);
                    }
                    // The arms meet only at the function's short return,
                    // one arm a few statements on the way there, the other
                    // the rest of the function (entered only here): that
                    // arm returns (`if (g->gcstp & 2) return -1;`) and the
                    // rest follows the `if`, not inside its `else` (the
                    // compiler merged the returns; 941).
                    if self.early_returns
                        && let Some(j) = join
                        && self
                            .small_exit(j)
                            .is_some_and(|t| matches!(t.kind, StmtKind::Return(_)))
                        // (Only the `return`: other code there would be
                        // repeated in the arm, `sqlite3DbFreeNN`'s
                        // `sqlite3_free(p)` three times.)
                        && self.f.blocks[j]
                            .stmts
                            .iter()
                            .filter(|s| !matches!(s.kind, StmtKind::Nop))
                            .count()
                            == 1
                    {
                        let short = |x: usize| x == j || self.tail_copy(x, Some(j)).is_some();
                        let long = |x: usize| {
                            x != j
                                && self.f.blocks[x].preds.len() == 1
                                && !self.done[x]
                                && self.return_region(x).is_none()
                                && self.tail_copy(x, Some(j)).is_none()
                                && Some(x) != stop
                                // (Rest with tests of its own, two at least
                                // besides loops': what the early return
                                // saves is nesting. A plain rest stays in
                                // the `if`, as `luaS_hashlongstr`'s
                                // `if (ts->extra == 0) { ... }`.)
                                && self.nested_tests(x) >= 2
                                // (Not a loop's test of its first round:
                                // the loop tests first.)
                                && !self.loops.contains_key(&x)
                                && !(self.f.blocks[x].succs.len() == 1
                                    && self.loops.contains_key(&self.f.blocks[x].succs[0]))
                                // (Not a switch's range check: its other
                                // arm is the `default`.)
                                && !self.f.blocks[x].stmts.iter().any(|s| {
                                    matches!(s.kind, StmtKind::IndirectJump(..))
                                })
                        };
                        if short(f) && long(t) {
                            join = Some(t);
                        } else if short(t) && long(f) {
                            join = Some(f);
                        }
                    }
                    // An arm that goes straight to where the enclosing
                    // construct continues.
                    // (Through blocks that are only a jump: where the
                    // construct continues, unless the other arm comes to
                    // them too; else the other arm, going to it straight,
                    // would carry what follows inside it.)
                    if let Some(s) = stop {
                        let at = |x: usize| {
                            if self.f.blocks[x].preds.len() > 1 {
                                x
                            } else {
                                s
                            }
                        };
                        if t == s || f == s {
                            join = Some(s);
                        } else if self.through_empty(t) == s {
                            join = Some(at(t));
                        } else if self.through_empty(f) == s {
                            join = Some(at(f));
                        }
                    }
                    if let Some(h) = lp
                        && join.is_some_and(|j| !self.loops[&h].body.contains(&j))
                    {
                        join = None;
                    }
                    // Where they meet is a short return past where the
                    // enclosing construct goes on: the arms stop there
                    // instead (or the code at the stop would come inside
                    // this `if`), and the return is repeated.
                    if let (Some(s), Some(j)) = (stop, join)
                        && j != s
                        && self.return_region(j).is_some()
                        && self.reaches_within(s, j, lp)
                        && !self.reaches_within(j, s, lp)
                    {
                        join = None;
                    }
                    // They meet only where the loop goes round again
                    // (its step), past where the enclosing construct goes
                    // on, which one arm comes to: the arms stop there too
                    // (the others go round with `continue`), or the code
                    // there would come inside this `if`.
                    if let (Some(s), Some(j), Some(h)) = (stop, join, lp)
                        && j != s
                        && (j == h || self.latch.get(&h) == Some(&j))
                        && self.reaches_within(s, j, lp)
                        && (self.reaches_within(t, s, lp) || self.reaches_within(f, s, lp))
                    {
                        join = Some(s);
                    }
                    if join.is_none() {
                        join = stop.filter(|s| self.reaches(t, *s) && self.reaches(f, *s));
                    }
                    if t == f {
                        cur = Some(t);
                        continue;
                    }
                    match join {
                        Some(j) => {
                            let then_ = if t == j {
                                Vec::new()
                            } else {
                                self.seq(t, Some(j), lp, false)
                            };
                            let else_ = if f == j {
                                Vec::new()
                            } else {
                                self.seq(f, Some(j), lp, false)
                            };
                            // Both arms: the one the branch falls through
                            // to first, as compilers lay out `if (c) A
                            // else B` (a jump on !c to B).
                            // (Unless the other arm is another test: an
                            // `else if` chain reads better.)
                            let chain = matches!(
                                else_.iter().filter(|n| !self.quiet(n)).collect::<Vec<_>>()[..],
                                [Node::If(..)]
                            );
                            if !then_.is_empty()
                                && !else_.is_empty()
                                && !self.blank(&then_)
                                && !self.blank(&else_)
                                && !chain
                            {
                                out.push(Node::If(
                                    super::simplify::simplify(Expr::lnot(c)),
                                    else_,
                                    then_,
                                    addrs,
                                ));
                            } else {
                                out.push(make_if(c, then_, else_, addrs, &|n| self.blank(n)));
                            }
                            // (Both arms left, by `return`s or repeated
                            // tails, and nothing jumps to the join: the
                            // join's code isn't reached from here.)
                            let left = match out.last() {
                                Some(Node::If(_, t, e, _)) => {
                                    !t.is_empty() && !e.is_empty() && Self::ends(t) && Self::ends(e)
                                }
                                _ => false,
                            };
                            if left
                                && Some(j) != stop
                                && !self.done[j]
                                && !self.gotos.contains(&j)
                                && !crate::switches::on("KIRE_KEEP_JOIN")
                            {
                                cur = None;
                                continue;
                            }
                            cur = Some(j);
                        }
                        None => {
                            // No common join: an arm that leaves (return,
                            // break, ...) becomes `if (c) { ...; }` and the
                            // other goes on.
                            // (In a loop, the arm that leaves it first: `if
                            // (i == n) { r = -1; break; }`, then the rest
                            // of the loop.)
                            let (c, t, f) = match lp {
                                Some(h)
                                    if self.loops[&h].body.contains(&t)
                                        && !self.loops[&h].body.contains(&f) =>
                                {
                                    (super::simplify::simplify(Expr::lnot(c)), f, t)
                                }
                                _ => (c, t, f),
                            };
                            let then_ = self.seq(t, stop, lp, false);
                            if Self::ends(&then_) {
                                out.push(make_if(c, then_, Vec::new(), addrs, &|n| self.blank(n)));
                                // The top of this loop turns a jump back to the
                                // loop header into `continue`.
                                cur = Some(f);
                                continue;
                            }
                            let else_ = self.seq(f, stop, lp, false);
                            out.push(make_if(c, then_, else_, addrs, &|n| self.blank(n)));
                            cur = None;
                        }
                    }
                }
                StmtKind::IndirectJump(e, targets) if !targets.is_empty() => {
                    let addrs = term.addrs.clone();
                    // (By values, not places in a table: `trees`.)
                    let sparse = self.f.sparse.get(&self.f.blocks[b].start);
                    let value = match sparse {
                        Some(_) => e.clone(),
                        None => switch_value(&self.jump_target(b, e), &|x| self.bound_reads(b, x)),
                    };
                    let mut join = self.ipdom[b];
                    if let Some(h) = lp
                        && join.is_some_and(|j| !self.loops[&h].body.contains(&j))
                    {
                        join = None;
                    }
                    // Case values by target, in table order.
                    let mut cases: Vec<(usize, Vec<u64>)> = Vec::new();
                    let mut default = None;
                    for (k, t) in targets.iter().enumerate() {
                        let Some(bi) = self.f.index_of(*t) else {
                            continue;
                        };
                        let k = match sparse {
                            Some(v) => match v.get(k) {
                                Some(&v) => v as usize,
                                // The others: last, a list of its own.
                                None => {
                                    default = Some(bi);
                                    continue;
                                }
                            },
                            None => k,
                        };
                        match cases.iter_mut().find(|c| c.0 == bi) {
                            Some(c) => c.1.push(k as u64),
                            None => cases.push((bi, vec![k as u64])),
                        }
                    }
                    if let Some(d) = default {
                        // (Cases that go where the others go: those.)
                        cases.retain(|c| c.0 != d);
                        cases.push((d, Vec::new()));
                    }
                    // Where no one place follows every case (some return,
                    // or go round the loop): where most of them go on to,
                    // past all the cases, or that code comes inside the
                    // first case and the others jump to it.
                    if crate::switches::on("KIRE_SWITCH_DEBUG") {
                        eprintln!(
                            "switch at {:#x}: join {:?} lp {:?} -> {:?}",
                            self.f.blocks[b].start,
                            join.map(|j| self.f.blocks[j].start),
                            lp.map(|j| self.f.blocks[j].start),
                            self.switch_join(b, &cases, lp)
                                .map(|j| self.f.blocks[j].start)
                        );
                    }
                    if join.is_none() && !crate::switches::on("KIRE_NO_SWITCH_JOIN") {
                        join = self.switch_join(b, &cases, lp);
                    } else if let Some(j) = join
                        && !crate::switches::on("KIRE_NO_SWITCH_JOIN")
                        && self.return_region(j).is_some()
                        && let Some(x) = self.switch_join_in(b, &cases, lp, true)
                        && x != j
                        && self.reaches_within(x, j, lp)
                    {
                        // Where they all meet is a short end of the function
                        // (`return 0;`), and most cases meet before it, at
                        // code only the switch leads to (`luaK_exp2K`'s `if
                        // (info <= 255) ...`): there, after the switch; the
                        // cases that miss it repeat the short end.
                        join = Some(x);
                    }
                    // (The loop's follow a short return: written in the
                    // cases that leave the loop, not jumped to.)
                    let short: Option<Vec<Node>> = lp
                        .and_then(|h| self.loops[&h].follow)
                        .filter(|_| !crate::switches::on("KIRE_NO_SHORT_BREAK"))
                        .and_then(|fl| {
                            self.small_exit(fl)
                                .map(|t| vec![Node::Block(fl), Node::Stmt(t)])
                        });
                    let mut arms = Vec::new();
                    for (bi, vals) in cases {
                        // (The others go on after the switch: no `default:
                        // break;`.)
                        if vals.is_empty() && Some(bi) == join {
                            continue;
                        }
                        let body = if Some(bi) == join {
                            vec![Node::Break]
                        } else {
                            let mut v = self.seq(bi, join, lp, false);
                            // A `break` out of the loop around: inside the
                            // switch it would only leave the switch.
                            if let Some(h) = lp
                                && let Some(fl) = self.loops[&h].follow
                                && loop_breaks(&mut v, fl, short.as_deref())
                            {
                                self.gotos.insert(fl);
                            }
                            if !Self::ends(&v) {
                                v.push(Node::Break);
                            }
                            v
                        };
                        arms.push((vals, body));
                    }
                    out.push(Node::Switch(value, arms, addrs));
                    cur = join;
                }
                _ => {
                    // return, tail call, no return, unknown jump
                    out.push(Node::Stmt(term.clone()));
                    cur = None;
                }
            }
        }
        out
    }
}

/// A loop's body with its latch `l` (see `step_latch`) put back where the
/// body goes round: before each `continue` of this loop (not of loops
/// inside), and at the end.
pub fn unfold(body: Vec<Node>, l: usize) -> Vec<Node> {
    fn go(nodes: Vec<Node>, l: usize) -> Vec<Node> {
        let mut out = Vec::with_capacity(nodes.len());
        for n in nodes {
            match n {
                Node::Continue => {
                    out.push(Node::Block(l));
                    out.push(Node::Continue);
                }
                Node::If(c, t, e, a) => out.push(Node::If(c, go(t, l), go(e, l), a)),
                Node::Switch(v, arms, a) => out.push(Node::Switch(
                    v,
                    arms.into_iter().map(|(k, b)| (k, go(b, l))).collect(),
                    a,
                )),
                n => out.push(n),
            }
        }
        out
    }
    let mut out = go(body, l);
    if !Structurer::ends(&out) {
        out.push(Node::Block(l));
        out.push(Node::Continue);
    }
    out
}

/// Turn `break`s that leave the enclosing loop (not one inside: they
/// belong to a loop or switch of their own) into `goto` its follow;
/// whether there were any.
fn loop_breaks(nodes: &mut Vec<Node>, follow: usize, short: Option<&[Node]>) -> bool {
    let mut any = false;
    let mut out = Vec::with_capacity(nodes.len());
    for mut n in std::mem::take(nodes) {
        match &mut n {
            // (The follow a short return: that return, here.)
            Node::Break if let Some(short) = short => {
                out.extend(short.iter().cloned());
                continue;
            }
            Node::Break => {
                n = Node::Goto(follow);
                any = true;
            }
            Node::If(_, t, e, _) => {
                any |= loop_breaks(t, follow, short);
                any |= loop_breaks(e, follow, short);
            }
            _ => {}
        }
        out.push(n);
    }
    *nodes = out;
    any
}

impl Structurer<'_> {
    /// What a jump through a variable jumps to: the table read put in it
    /// earlier in the block (`rax_7 = table[op] + table; goto *rax_7`,
    /// kept apart because something reads `rax` after), where what the
    /// read is indexed with doesn't change in between.
    fn jump_target(&self, b: usize, e: &Expr) -> Expr {
        // (The entry in a variable, the table's address added in the jump:
        // `rax = table[r9b]; result._M_p = ...; goto *(table + rax)`, a store
        // between that might be the table's. LevelDB's `Status::ToString`,
        // whose `switch` was on the address. Change 1042,
        // `KIRE_JUMP_ENTRY_KEPT`.)
        if let Expr::Bin(BinOp::Add, x, y, w) = e
            && !crate::switches::on("KIRE_JUMP_ENTRY_KEPT")
        {
            let base = |e: &Expr| matches!(e, Expr::Global(_) | Expr::Const(..));
            if base(x) && matches!(**y, Expr::Loc(_)) {
                return Expr::Bin(BinOp::Add, x.clone(), Box::new(self.jump_target(b, y)), *w);
            }
            if base(y) && matches!(**x, Expr::Loc(_)) {
                return Expr::Bin(BinOp::Add, Box::new(self.jump_target(b, x)), y.clone(), *w);
            }
        }
        let Expr::Loc(l) = e else {
            return e.clone();
        };
        let stmts = &self.f.blocks[b].stmts;
        let Some(i) = stmts.iter().rposition(|s| s.defs().contains(l)) else {
            return e.clone();
        };
        let StmtKind::Assign(_, x) = &stmts[i].kind else {
            return e.clone();
        };
        let mut reads = Vec::new();
        x.reads(&mut reads);
        let changed = stmts[i + 1..]
            .iter()
            .any(|s| s.defs().iter().any(|d| reads.contains(d)));
        if changed || x.has_call() {
            e.clone()
        } else {
            x.clone()
        }
    }
}

/// The index a jump table is read with: `table[idx]`.
/// A switch on a byte of a value less a constant, set just before (`eax =
/// c - 65; switch ((uint8_t)eax)`): on the byte of the value, less the
/// constant (`(uint8_t)c - 65`, the same for every case when the cases
/// don't wrap past 255), so the cases can be written as the source has
/// them (`case 'A':`). `n`: the table's entries. (When printing, so
/// a range check before still joins the switch as its default.)
pub(super) fn biased_byte(f: &Func, b: usize, v: Expr, n: usize) -> Expr {
    if crate::switches::on("KIRE_SWITCH_BIAS_OFF") {
        return v;
    }
    // A byte of it (`(uint8_t)eax`), or all of a register a 32-bit value
    // was put in.
    let (l, byte_w) = match &v {
        Expr::Zext(t, 1, w) => match &**t {
            Expr::Trunc(l, 1) => match &**l {
                Expr::Loc(l) => (*l, Some(*w)),
                _ => return v,
            },
            _ => return v,
        },
        // (Or a variable of its own, `eax_2`, and on 32-bit x86 a
        // register's whole.)
        Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => (*l, None),
        _ => return v,
    };
    let l = &l;
    // Back through the block and the ones only it follows, while nothing
    // else sets it.
    let mut bi = b;
    let mut skip_last = true;
    // (The blocks walked back through, the switch's first.)
    let mut path: Vec<usize> = Vec::new();
    for _ in 0..4 {
        let stmts = &f.blocks[bi].stmts;
        let upto = if skip_last {
            stmts.len().saturating_sub(1)
        } else {
            stmts.len()
        };
        skip_last = false;
        for (si, st) in stmts[..upto].iter().enumerate().rev() {
            if !st.defs().contains(l) {
                continue;
            }
            let StmtKind::Assign(_, e) = &st.kind else {
                return v;
            };
            // (A 32-bit value: the register's upper half zero.)
            let e = match e {
                Expr::Zext(x, 4, 8) => &**x,
                e if byte_w.is_some() || (f.full == 4 && e.width() == 4) => e,
                _ => return v,
            };
            let (y, c) = match e {
                Expr::Bin(BinOp::Sub, y, k, _) => match **k {
                    Expr::Const(c, _) => (y, c),
                    _ => return v,
                },
                Expr::Bin(BinOp::Add, y, k, _) => match **k {
                    Expr::Const(c, _) => (y, c.wrapping_neg()),
                    _ => return v,
                },
                _ => return v,
            };
            let c = match byte_w {
                Some(_) => c & 0xff,
                None => c & 0xffff_ffff,
            };
            if c == 0
                || (byte_w.is_some() && c as usize + n > 256)
                || (byte_w.is_none() && e.width() != 4)
            {
                return v;
            }
            // (What it was computed from unchanged up to the switch:
            // registers not set again, memory not written.)
            let mut locs = Vec::new();
            let mut reads = false;
            y.walk(&mut |x| {
                if let Expr::Loc(l) = x {
                    locs.push(*l);
                }
                reads |= matches!(x, Expr::Load(..));
                if matches!(x, Expr::Call(..)) {
                    locs.push(Loc::Flags);
                }
            });
            // (Nor by the assignment itself: `r8d = (uint8_t)r8d - 43`.)
            if locs.contains(&Loc::Flags) || st.defs().iter().any(|d| locs.contains(d)) {
                return v;
            }
            let mut later: Vec<&Stmt> = stmts[si + 1..].iter().collect();
            for &k in &path {
                later.extend(f.blocks[k].stmts.iter());
            }
            if later.iter().any(|st| {
                st.defs().iter().any(|d| locs.contains(d))
                    || (reads
                        && matches!(
                            st.kind,
                            StmtKind::Store(..) | StmtKind::Call { .. } | StmtKind::Asm { .. }
                        ))
            }) {
                return v;
            }
            return match byte_w {
                Some(w) => {
                    let byte = Expr::Zext(Box::new(Expr::trunc((**y).clone(), 1)), 1, w);
                    Expr::Bin(BinOp::Sub, Box::new(byte), Box::new(Expr::Const(c, w)), w)
                }
                // (A narrower value, `cl`, at the width it is compared at.)
                None if y.width() < 4 => Expr::Bin(
                    BinOp::Sub,
                    Box::new(Expr::Zext(y.clone(), y.width(), 4)),
                    Box::new(Expr::Const(c, 4)),
                    4,
                ),
                None => Expr::Bin(BinOp::Sub, y.clone(), Box::new(Expr::Const(c, 4)), 4),
            };
        }
        path.push(bi);
        match f.blocks[bi].preds.as_slice() {
            [p] => bi = *p,
            _ => return v,
        }
    }
    v
}

fn switch_value(e: &Expr, bounded: &dyn Fn(&Expr) -> bool) -> Expr {
    let v = e.scaled_index().unwrap_or_else(|| e.clone());
    let v = match v {
        // (A byte widened without its sign is read as unsigned: `movzx
        // eax, r14b` for cases up to 193.)
        Expr::Zext(a, f, _) if f < 4 && !matches!(*a, Expr::Load(..)) => Expr::Zext(a, f, 4),
        Expr::Zext(a, ..) | Expr::Sext(a, ..) => *a,
        v => v,
    };
    // The table's entry itself (AArch64: `base + (table[idx] << 2)`): the
    // index it is read with.
    if let Expr::Load(a, w, _) = &v
        && *w > 1
        && a.scaled_index().is_some()
    {
        return switch_value(a, bounded);
    }
    // Through a table of byte indexes (MSVC: `table[bytes[idx]]`): the
    // index into that, which the cases number.
    // (Not where the bound is on the byte itself, `if (aiClass[*z] <= 30)
    // switch (aiClass[*z])`: the cases number that. Change 1027.)
    if let Expr::Load(a, 1, false) = &v
        && let Expr::Bin(BinOp::Add, x, y, _) = &**a
        && !bounded(&v)
    {
        let parts = [x, y];
        let consts = |e: &Expr| matches!(e, Expr::Const(..) | Expr::Global(_));
        // base + idx + offset, in any grouping.
        let mut rest: Vec<Expr> = Vec::new();
        // (A table's address among them: not a byte read through a
        // pointer less a small number, an interpreter's `*(pc - 1)`.)
        let mut base = false;
        let mut stack: Vec<&Expr> = parts.iter().map(|p| &***p).collect();
        while let Some(t) = stack.pop() {
            match t {
                Expr::Bin(BinOp::Add, p, q, _) => {
                    stack.push(p);
                    stack.push(q);
                }
                t if consts(t) => {
                    base |= match t {
                        Expr::Global(_) => true,
                        Expr::Const(c, _) => (0x1000..1 << 48).contains(c),
                        _ => false,
                    };
                }
                t => rest.push(t.clone()),
            }
        }
        // (The base may be a register holding the image base: the index
        // is then the one widened from 32 bits.)
        let widened: Vec<&Expr> = rest
            .iter()
            .filter(|e| matches!(e, Expr::Zext(..) | Expr::Sext(..)))
            .collect();
        let pick = match (rest.as_slice(), widened.as_slice()) {
            ([i], _) if base => Some(i),
            ([_, _], [w]) => Some(*w),
            _ => None,
        };
        if let Some(i) = pick {
            return match i {
                Expr::Zext(a, ..) | Expr::Sext(a, ..) => (**a).clone(),
                i => i.clone(),
            };
        }
    }
    v
}

fn make_if(
    c: Expr,
    then_: Vec<Node>,
    else_: Vec<Node>,
    addrs: Vec<u64>,
    blank: &dyn Fn(&[Node]) -> bool,
) -> Node {
    // An arm that prints nothing goes second (its blocks still carry
    // addresses for the line map).
    if (then_.is_empty() || blank(&then_)) && !else_.is_empty() && !blank(&else_) {
        return Node::If(
            super::simplify::simplify(Expr::lnot(c)),
            else_,
            then_,
            addrs,
        );
    }
    if then_.is_empty() && !else_.is_empty() {
        return Node::If(
            super::simplify::simplify(Expr::lnot(c)),
            else_,
            Vec::new(),
            addrs,
        );
    }
    Node::If(c, then_, else_, addrs)
}

/// `while (true) { if (!c) break; ... }` -> `while (c) { ... }`, and
/// `while (true) { ...; if (c) continue; break; }` -> `do { ... } while (c)`.
/// A `while (c)` loop a `goto` jumps into at the top of its body, the
/// label in the block of the test (made before the `goto` was): the test
/// inside, after the label (`while (true) { L: if (!c) break; ... }`), so
/// the jump comes to it rather than past it (`unixRandomness`'s `read`).
fn test_inside(nodes: Vec<Node>, gotos: &HashSet<usize>) -> Vec<Node> {
    nodes
        .into_iter()
        .map(|n| match n {
            Node::Loop(LoopKind::While(c), body, addrs)
                if matches!(body.first(), Some(Node::Label(b)) if gotos.contains(b)) =>
            {
                let mut body = test_inside(body, gotos);
                let label = body.remove(0);
                let mut inside = vec![
                    label,
                    Node::If(
                        super::simplify::simplify(Expr::lnot(c)),
                        vec![Node::Break],
                        Vec::new(),
                        addrs.clone(),
                    ),
                ];
                inside.extend(body);
                Node::Loop(LoopKind::Forever, inside, addrs)
            }
            Node::If(c, t, e, a) => Node::If(c, test_inside(t, gotos), test_inside(e, gotos), a),
            Node::Loop(k, body, a) => Node::Loop(k, test_inside(body, gotos), a),
            Node::Switch(v, cases, a) => Node::Switch(
                v,
                cases
                    .into_iter()
                    .map(|(k, c)| (k, test_inside(c, gotos)))
                    .collect(),
                a,
            ),
            n => n,
        })
        .collect()
}

fn make_loop(
    mut body: Vec<Node>,
    empty: &dyn Fn(usize) -> bool,
    jumped_to: &dyn Fn(usize) -> bool,
) -> Node {
    use super::simplify::simplify;
    // Drop a final `continue`.
    while matches!(body.last(), Some(Node::Continue)) {
        body.pop();
    }
    // ...; if (c) continue; x; break;  ->  ...; if (!c) { x; break; }
    if matches!(body.last(), Some(Node::Break))
        && let Some(i) = body.iter().rposition(|n| {
            matches!(n, Node::If(_, t, e, _) if e.is_empty() && matches!(t.as_slice(), [Node::Continue]))
        })
        && i + 2 < body.len()
        && body[i + 1..body.len() - 1]
            .iter()
            .all(|n| matches!(n, Node::Block(_) | Node::Label(_)))
        && let Node::If(c, _, _, addrs) = body[i].clone()
    {
        let tail: Vec<Node> = body.drain(i + 1..).collect();
        body[i] = Node::If(simplify(Expr::lnot(c)), tail, Vec::new(), addrs);
    }
    // The exit test at the top: the first node after the labels, or after
    // a header block with nothing else in it.
    let mut i = body
        .iter()
        .position(|n| !matches!(n, Node::Label(_)))
        .unwrap_or(0);
    if let Some(Node::Block(hb)) = body.get(i)
        && empty(*hb)
        && matches!(body.get(i + 1), Some(Node::If(..)))
    {
        i += 1;
    }
    // (Not with a label before the test, a `goto` coming to it: in
    // `while (c) { L: ... }` the label would be past the test the jump
    // comes to evaluate: `unixRandomness`'s `read` skipped.)
    let labelled = body[..i]
        .iter()
        .any(|n| matches!(n, Node::Label(b) if jumped_to(*b)));
    if !labelled && let Some(Node::If(c, t, e, addrs)) = body.get(i) {
        let (c, t, e, addrs) = (c.clone(), t.clone(), e.clone(), addrs.clone());
        let rest: Vec<Node> = body[i + 1..].to_vec();
        let head: Vec<Node> = body[..i].to_vec();
        let strip = |mut v: Vec<Node>| {
            while matches!(v.last(), Some(Node::Continue)) {
                v.pop();
            }
            v
        };
        // if (c) break; rest  ->  while (!c) { rest }
        if matches!(t.as_slice(), [Node::Break]) {
            let mut b = head;
            b.extend(e);
            b.extend(rest);
            return Node::Loop(LoopKind::While(simplify(Expr::lnot(c))), strip(b), addrs);
        }
        // if (c) { t } else break;  ->  while (c) { t; rest }
        if matches!(e.as_slice(), [Node::Break]) {
            let mut b = head;
            b.extend(t);
            b.extend(rest);
            return Node::Loop(LoopKind::While(c), strip(b), addrs);
        }
        // if (c) { t; continue; } break;  ->  while (c) { t }
        if e.is_empty()
            && matches!(t.last(), Some(Node::Continue))
            && matches!(rest.as_slice(), [Node::Break])
        {
            let mut b = head;
            b.extend(t);
            return Node::Loop(LoopKind::While(c), strip(b), addrs);
        }
    }
    // ...; if (c) break;  ->  do { ... } while (!c);
    let n = body.len();
    if n >= 2
        && let Node::If(c, t, e, addrs) = &body[n - 1]
        && e.is_empty()
        && matches!(t.as_slice(), [Node::Break])
        && !contains_continue(&body[..n - 1])
    {
        let c = simplify(Expr::lnot(c.clone()));
        let addrs = addrs.clone();
        let mut rest = body;
        rest.truncate(n - 1);
        return Node::Loop(LoopKind::DoWhile(c), rest, addrs);
    }
    // ...; if (c) continue; break;  ->  do { ... } while (c);
    // (Not with a `continue` before: in a `do ... while` it would go to
    // the test, not round to the top as the jump does.)
    if n >= 2
        && matches!(body[n - 1], Node::Break)
        && let Node::If(c, t, e, addrs) = &body[n - 2]
        && e.is_empty()
        && matches!(t.as_slice(), [Node::Continue])
        && !contains_continue(&body[..n - 2])
    {
        let c = c.clone();
        let addrs = addrs.clone();
        let mut rest = body;
        rest.truncate(n - 2);
        return Node::Loop(LoopKind::DoWhile(c), rest, addrs);
    }
    Node::Loop(LoopKind::Forever, body, Vec::new())
}

/// What jumps to block `b` jumps to `t` instead.
fn bypass(f: &mut Func, b: usize, t: usize) {
    let (from, to) = (f.blocks[b].start, f.blocks[t].start);
    for p in std::mem::take(&mut f.blocks[b].preds) {
        if p == b {
            continue;
        }
        for s in f.blocks[p].succs.iter_mut() {
            if *s == b {
                *s = t;
            }
        }
        if let Some(st) = f.blocks[p]
            .stmts
            .iter_mut()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop))
        {
            match &mut st.kind {
                StmtKind::Jump(a) if *a == from => *a = to,
                StmtKind::Branch(_, x, y) => {
                    if *x == from {
                        *x = to;
                    }
                    if *y == from {
                        *y = to;
                    }
                }
                // (A `switch`'s: left, the case led to an emptied block,
                // and what it does was lost. Change 1049.)
                StmtKind::IndirectJump(_, ts) => {
                    for a in ts.iter_mut().filter(|a| **a == from) {
                        *a = to;
                    }
                }
                _ => {}
            }
        }
        if !f.blocks[t].preds.contains(&p) {
            f.blocks[t].preds.push(p);
        }
    }
    f.blocks[t].preds.retain(|&p| p != b);
}

/// Is every loop of `f` entered only at its header (each jump back, in a
/// depth-first walk from the entry, to a block that dominates it)?
fn reducible(f: &Func) -> bool {
    let n = f.blocks.len();
    let order = f.rpo();
    let idom = dominators(n, 0, &|b| f.blocks[b].preds.clone(), &order);
    // 0: not seen, 1: on the path, 2: done.
    let mut state = vec![0u8; n];
    let mut stack = vec![(0usize, 0usize)];
    state[0] = 1;
    while let Some((b, i)) = stack.pop() {
        let succs = &f.blocks[b].succs;
        if i < succs.len() {
            stack.push((b, i + 1));
            let s = succs[i];
            match state[s] {
                0 => {
                    state[s] = 1;
                    stack.push((s, 0));
                }
                1 if !dominates(&idom, s, b) => return false,
                _ => {}
            }
        } else {
            state[b] = 2;
        }
    }
    true
}

/// Does a `continue` of this loop (not of a nested one) appear in `nodes`?
/// In a `do … while` it would skip to the test instead of the top.
fn contains_continue(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| match n {
        Node::Continue => true,
        Node::If(_, t, e, _) => contains_continue(t) || contains_continue(e),
        Node::Switch(_, arms, _) => arms.iter().any(|(_, b)| contains_continue(b)),
        _ => false,
    })
}

/// Does a block have nothing to print but its terminator?
fn block_is_empty(f: &Func, b: usize) -> bool {
    let stmts = &f.blocks[b].stmts;
    stmts
        .iter()
        .take(stmts.len().saturating_sub(1))
        .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
}

/// An `if` chain being read as a switch.
#[derive(Default)]
struct Chain {
    value: Option<Expr>,
    cases: Vec<(Vec<u64>, Vec<Node>)>,
    default: Option<Vec<Node>>,
    tests: usize,
    addrs: Vec<u64>,
}

impl Chain {
    /// Is `x` the chain's value (the first test sets it)? (Not a call,
    /// which each test makes again: `op(re) == 11 || op(re) == 12` isn't
    /// `switch (op(re))`, RE2 at -O0, where nothing is put inline. Change
    /// 1095, `KIRE_SWITCH_ON_CALLS`.)
    fn take(&mut self, x: &Expr) -> bool {
        if x.has_call() && !crate::switches::on("KIRE_SWITCH_ON_CALLS") {
            return false;
        }
        match &self.value {
            Some(v) => same_value(v, x),
            None => {
                self.value = Some(x.clone());
                true
            }
        }
    }

    fn case(&mut self, vals: Vec<u64>, body: Vec<Node>, addrs: &[u64]) {
        // (A value tested again later can't be reached there.)
        let vals: Vec<u64> = vals
            .into_iter()
            .filter(|v| !self.cases.iter().any(|c| c.0.contains(v)))
            .collect();
        self.tests += 1;
        self.addrs.extend(addrs.iter().copied());
        if !vals.is_empty() {
            self.cases.push((vals, body));
        }
    }

    /// A chain for one side of a test, on the same value.
    fn sub(&self) -> Chain {
        Chain {
            value: self.value.clone(),
            ..Default::default()
        }
    }

    /// The cases of a side; its default must be this chain's (or this
    /// one has none yet).
    fn join(&mut self, side: Chain) -> Option<()> {
        self.tests += side.tests;
        self.addrs.extend(side.addrs);
        for (vals, body) in side.cases {
            let vals: Vec<u64> = vals
                .into_iter()
                .filter(|v| !self.cases.iter().any(|c| c.0.contains(v)))
                .collect();
            if !vals.is_empty() {
                self.cases.push((vals, body));
            }
        }
        match (&self.default, side.default) {
            (_, None) => {}
            (None, Some(d)) => self.default = Some(d),
            (Some(a), Some(b)) => {
                if shape(a) != shape(&b) {
                    return None;
                }
            }
        }
        Some(())
    }
}

/// Nodes as text without their addresses: two copies of the same code
/// (a default reached from both sides of a test) compare equal.
fn shape(nodes: &[Node]) -> String {
    let text = format!("{nodes:?}");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(i) = rest.find("addrs: [") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let end = after.find(']').map_or(after.len(), |e| e + 1);
        rest = &after[end..];
    }
    out.push_str(rest);
    // Labels and blocks that print nothing aside.
    out
}

/// What a test in a chain says.
enum Test {
    /// The value is one of these.
    Is(Vec<u64>),
    /// The value isn't this.
    IsNot(Vec<u64>),
    /// A comparison that splits the values in two (a tree of tests).
    Range,
}

/// A constant as a case value: sign-extended from its width.
fn case_value(k: u64, w: u8) -> u64 {
    match w {
        1 => k as u8 as i8 as i64 as u64,
        2 => k as u16 as i16 as i64 as u64,
        4 => k as u32 as i32 as i64 as u64,
        _ => k,
    }
}

/// The value compared, without the casts around it.
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Zext(a, ..) | Expr::Sext(a, ..) | Expr::Trunc(a, _) => bare(a),
        e => e,
    }
}

fn same_value(a: &Expr, b: &Expr) -> bool {
    bare(a) == bare(b)
}

/// `x == k`, `x != k`, `x == a || x == b`, or `x < k` (any order): the
/// value and the test.
fn chain_test(c: &Expr) -> Option<(Expr, Test)> {
    match c {
        Expr::Cmp(op, a, b, w) => {
            let (x, k) = match (&**a, &**b) {
                (x, Expr::Const(k, _)) => (x, *k),
                (Expr::Const(k, _), x) => (x, *k),
                _ => return None,
            };
            if matches!(x, Expr::Const(..)) {
                return None;
            }
            let k = case_value(k, *w);
            Some((
                bare(x).clone(),
                match op {
                    CmpOp::Eq => Test::Is(vec![k]),
                    CmpOp::Ne => Test::IsNot(vec![k]),
                    CmpOp::Lt
                    | CmpOp::Le
                    | CmpOp::Gt
                    | CmpOp::Ge
                    | CmpOp::Ult
                    | CmpOp::Ule
                    | CmpOp::Ugt
                    | CmpOp::Uge => Test::Range,
                    _ => return None,
                },
            ))
        }
        Expr::LOr(a, b) => {
            let (x, Test::Is(mut va)) = chain_test(a)? else {
                return None;
            };
            let (y, Test::Is(vb)) = chain_test(b)? else {
                return None;
            };
            if !same_value(&x, &y) {
                return None;
            }
            va.extend(vb);
            Some((x, Test::Is(va)))
        }
        _ => None,
    }
}

/// `x > hi` or `x >= hi + 1` unsigned (the check before a jump table):
/// the value, and the cases it leaves (0..=hi).
fn range_check(c: &Expr) -> Option<(Expr, u64, u64)> {
    let Expr::Cmp(op, a, b, _) = c else {
        return None;
    };
    let Expr::Const(k, _) = **b else {
        return None;
    };
    match op {
        CmpOp::Ugt => Some((bare(a).clone(), 0, k)),
        CmpOp::Uge if k > 0 => Some((bare(a).clone(), 0, k - 1)),
        _ => None,
    }
}

/// `x <= hi` (`x < hi + 1`), unsigned: (x, 0, hi), the values a jump
/// table's range check lets through.
fn in_range_check(c: &Expr) -> Option<(Expr, u64, u64)> {
    let Expr::Cmp(op, a, b, _) = c else {
        return None;
    };
    let Expr::Const(k, _) = **b else {
        return None;
    };
    match op {
        CmpOp::Ule => Some((bare(a).clone(), 0, k)),
        CmpOp::Ult if k > 0 => Some((bare(a).clone(), 0, k - 1)),
        _ => None,
    }
}

/// Does a `break` (one not inside a loop or switch of its own) leave
/// these nodes?
fn breaks_out(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| match n {
        Node::Break => true,
        Node::If(_, t, e, _) => breaks_out(t) || breaks_out(e),
        _ => false,
    })
}

/// The blocks the nodes print.
pub(super) fn blocks_in(nodes: &[Node], out: &mut HashSet<usize>) {
    for n in nodes {
        match n {
            Node::Block(b) => {
                out.insert(*b);
            }
            Node::If(_, t, e, _) => {
                blocks_in(t, out);
                blocks_in(e, out);
            }
            Node::Loop(_, body, _) => blocks_in(body, out),
            Node::Switch(_, arms, _) => arms.iter().for_each(|a| blocks_in(&a.1, out)),
            _ => {}
        }
    }
}

/// Whether working `e` out can trap: an integer division (by zero), a
/// read of memory other than at a fixed address in the image (a global,
/// an import's slot), or what isn't known.
fn may_trap(e: &Expr) -> bool {
    let mut trap = false;
    e.walk(&mut |x| match x {
        Expr::Bin(BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem, ..)
        | Expr::Call(..)
        | Expr::Unknown(_) => trap = true,
        Expr::Load(a, ..) => {
            let fixed = match &**a {
                Expr::Global(_) | Expr::Const(..) => true,
                Expr::Bin(BinOp::Add, g, k, _) => {
                    matches!(**g, Expr::Global(_)) && matches!(**k, Expr::Const(..))
                }
                _ => false,
            };
            trap |= !fixed;
        }
        _ => {}
    });
    trap
}

/// The same test: equal once both are written one way (`norm_test`).
fn same_test(a: &Expr, b: &Expr) -> bool {
    norm_test(a.clone()) == norm_test(b.clone())
}

/// A test written one way, for comparing: a constant on the right (`0 <
/// n` is `n > 0`), `>=`/`<=` against a constant as `>`/`<` (`n >= 1` is
/// `n > 0`), and a difference that is zero only when an extended value is
/// (`p + ((uint64_t)n << 4) != p` is `n != 0`: a 32-bit `n` shifted by 4
/// can't wrap 64 bits).
fn norm_test(e: Expr) -> Expr {
    let Expr::Cmp(op, a, b, w) = e else {
        return e;
    };
    let (mut op, mut a, mut b) = (op, *a, *b);
    if matches!(a, Expr::Const(..)) && !matches!(b, Expr::Const(..)) {
        std::mem::swap(&mut a, &mut b);
        op = op.swap();
    }
    if matches!(op, CmpOp::Eq | CmpOp::Ne) {
        // (Either side the sum.)
        if !matches!(a, Expr::Bin(BinOp::Add, ..)) && matches!(b, Expr::Bin(BinOp::Add, ..)) {
            std::mem::swap(&mut a, &mut b);
        }
        // `a + d == a`: `d == 0`.
        if let Expr::Bin(BinOp::Add, x, y, _) = &a {
            let d = if **x == b {
                Some((**y).clone())
            } else if **y == b {
                Some((**x).clone())
            } else {
                None
            };
            if let Some(d) = d {
                let dw = d.width();
                a = d;
                b = Expr::Const(0, dw);
            }
        }
        // `d == 0` for `d` an extended value, maybe scaled without wrapping.
        if matches!(b, Expr::Const(0, _)) {
            loop {
                let next = match &a {
                    Expr::Zext(x, from, _) | Expr::Sext(x, from, _) => {
                        (x.width() == *from).then(|| (**x).clone())
                    }
                    Expr::Bin(BinOp::Shl, x, k, wd) => match (&**x, &**k) {
                        (Expr::Zext(_, from, _) | Expr::Sext(_, from, _), Expr::Const(k, _))
                            if (*from as u64) * 8 + k <= (*wd as u64) * 8 =>
                        {
                            Some((**x).clone())
                        }
                        _ => None,
                    },
                    Expr::Bin(BinOp::Mul, x, k, wd) => match (&**x, &**k) {
                        (Expr::Zext(_, from, _) | Expr::Sext(_, from, _), Expr::Const(k, _))
                            if k.is_power_of_two()
                                && (*from as u64) * 8 + k.trailing_zeros() as u64
                                    <= (*wd as u64) * 8 =>
                        {
                            Some((**x).clone())
                        }
                        _ => None,
                    },
                    _ => None,
                };
                match next {
                    Some(n) => {
                        let nw = n.width();
                        a = n;
                        b = Expr::Const(0, nw);
                    }
                    None => break,
                }
            }
        }
    }
    // (`a == b` and `b == a` alike.)
    if matches!(op, CmpOp::Eq | CmpOp::Ne)
        && !matches!(b, Expr::Const(..))
        && format!("{a:?}") > format!("{b:?}")
    {
        std::mem::swap(&mut a, &mut b);
    }
    // `>=`/`<=` against a constant: `>`/`<` against its neighbour.
    if let Expr::Const(k, kw) = b {
        let bits = kw as u32 * 8;
        let smin = 1u64 << (bits - 1);
        let max = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        match op {
            CmpOp::Ge if k & max != smin => {
                op = CmpOp::Gt;
                b = Expr::Const(k.wrapping_sub(1) & max, kw);
            }
            CmpOp::Le if k & max != smin - 1 => {
                op = CmpOp::Lt;
                b = Expr::Const(k.wrapping_add(1) & max, kw);
            }
            CmpOp::Uge if k != 0 => {
                op = CmpOp::Ugt;
                b = Expr::Const(k - 1, kw);
            }
            CmpOp::Ule if k & max != max => {
                op = CmpOp::Ult;
                b = Expr::Const(k + 1, kw);
            }
            _ => {}
        }
    }
    Expr::Cmp(op, Box::new(a), Box::new(b), w)
}

/// The condition `c` negated, when that is simple.
fn negated(c: &Expr) -> Option<Expr> {
    match c {
        Expr::LNot(e) => Some((**e).clone()),
        Expr::Cmp(op, a, b, w) => Some(Expr::Cmp(op.negate()?, a.clone(), b.clone(), *w)),
        _ => None,
    }
}

/// Blocks that end in the same test, going the same two ways (`if (p
/// == 0) goto A; else goto B;` at the end of both arms of an `if`: a
/// compiler's copy of a test that follows the `if` in the source) end
/// in a jump to one test of their own instead, so it is shown once after
/// what comes before, without `goto`s into the middle of an arm. The
/// test reads the same locations at the same point either way, so
/// nothing changes but the shape.
pub fn merge_tests(f: &mut Func) {
    struct Test {
        block: usize,
        at: usize,
        cond: Expr,
        // Where it goes, through blocks that only jump on (a compiler's
        // trampolines): a loop's test repeated at its end, its exit through
        // such a block, is the loop's test.
        to: (usize, usize),
        // (Only through such blocks.)
        bounced: bool,
        // `cond` reads the register a parameter is in rather than the
        // parameter.
        held: bool,
        pure: bool,
    }
    // Blocks that end the function the same way (a compiler's copies of
    // `r = a != b; return r + r;`): one, as far as where a test goes.
    type Simple<'a> = (Option<Loc>, &'a Expr, Option<&'a Expr>, u8);
    fn simple(s: &Stmt) -> Option<Option<Simple<'_>>> {
        match &s.kind {
            StmtKind::Nop | StmtKind::Jump(_) => Some(None),
            StmtKind::Assign(l, e) => Some(Some((Some(*l), e, None, 0))),
            StmtKind::Store(a, v, w) => Some(Some((None, a, Some(v), *w))),
            StmtKind::Return(Some(e)) => Some(Some((None, e, None, 1))),
            _ => None,
        }
    }
    fn ret_none(blk: &Block) -> bool {
        blk.stmts
            .iter()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop))
            .is_some_and(|s| matches!(s.kind, StmtKind::Return(None)))
    }
    // What a block does, for comparing (its `return;` left out), when it
    // can be compared: only simple statements, 4 at most, something to
    // compare (a `return` at least). Worked out once per block (blocks
    // copied and compared with each earlier one took minutes in a
    // protector's mutated code of thousands of blocks).
    fn shape(blk: &Block) -> Option<(bool, Vec<Simple<'_>>)> {
        let rn = ret_none(blk);
        let mut stmts = &blk.stmts[..];
        if rn && let Some(i) = stmts.iter().rposition(|s| !matches!(s.kind, StmtKind::Nop)) {
            stmts = &stmts[..i];
        }
        let mut v: Vec<Simple<'_>> = Vec::new();
        for st in stmts {
            if let Some(x) = simple(st)? {
                v.push(x);
                if v.len() > 4 {
                    return None;
                }
            }
        }
        (rn || !v.is_empty()).then_some((rn, v))
    }
    let mut canon: Vec<usize> = (0..f.blocks.len()).collect();
    // (And copies of a few statements before the same block.)
    let exits: Vec<usize> = (1..f.blocks.len())
        .filter(|&b| f.blocks[b].succs.len() <= 1 && !f.blocks[b].preds.is_empty())
        .collect();
    let shapes: Vec<Option<(bool, Vec<Simple<'_>>)>> = exits.iter().map(|&b| shape(&f.blocks[b])).collect();
    for (k, &b) in exits.iter().enumerate() {
        let Some(sb) = &shapes[k] else {
            continue;
        };
        if let Some(j) = (0..k).find(|&j| {
            let a = exits[j];
            canon[a] == a
                && f.blocks[a].succs == f.blocks[b].succs
                && !f.blocks[a].succs.contains(&a)
                && shapes[j].as_ref() == Some(sb)
        }) {
            canon[b] = exits[j];
        }
    }
    let through = |f: &Func, mut b: usize| -> usize {
        for _ in 0..8 {
            let blk = &f.blocks[b];
            let only_jump = blk
                .stmts
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)));
            match blk.succs.as_slice() {
                [s] if only_jump && *s != b && b != 0 => b = *s,
                _ => break,
            }
        }
        canon[b]
    };
    // Parameters the entry puts in a register (`rdi = a1`): a test of
    // the parameter where nothing on the way changes the register is a
    // test of the register (the compiler's copy of a loop's test before
    // it reads the parameter, the loop's own test the register).
    let held: Vec<(Expr, Loc, usize)> = f
        .blocks
        .first()
        .map(|b| {
            b.stmts
                .iter()
                .enumerate()
                .filter_map(|(k, s)| match &s.kind {
                    StmtKind::Assign(l @ Loc::Reg(_), e @ Expr::Param(..)) => {
                        Some((e.clone(), *l, k))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let as_held = |f: &Func, i: usize, at: usize, c: &Expr| -> Expr {
        let mut c = c.clone();
        for (p, l, k) in &held {
            let mut has = false;
            c.clone().map(&mut |e| {
                if &e == p {
                    has = true;
                }
                e
            });
            if !has {
                continue;
            }
            // Every block that comes before the test, and the test's own
            // block up to it.
            let mut seen = vec![false; f.blocks.len()];
            let mut work = f.blocks[i].preds.clone();
            let mut changed = f.blocks[i].stmts[..at].iter().any(|s| s.defs().contains(l));
            while let Some(x) = work.pop() {
                if changed || std::mem::replace(&mut seen[x], true) {
                    continue;
                }
                let from = if x == 0 { k + 1 } else { 0 };
                let stmts = &f.blocks[x].stmts;
                changed |= stmts[from.min(stmts.len())..]
                    .iter()
                    .any(|s| s.defs().contains(l));
                work.extend(f.blocks[x].preds.iter().copied());
            }
            if seen[i] {
                changed |= f.blocks[i].stmts.iter().any(|s| s.defs().contains(l));
            }
            if !changed {
                c = c.map(&mut |e| if &e == p { Expr::Loc(*l) } else { e });
            }
        }
        c
    };
    let mut tests: Vec<Test> = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        let Some(at) = b
            .stmts
            .iter()
            .rposition(|s| !matches!(s.kind, StmtKind::Nop))
        else {
            continue;
        };
        let StmtKind::Branch(c, _, _) = &b.stmts[at].kind else {
            continue;
        };
        if b.succs.len() != 2 || b.succs[0] == b.succs[1] || b.succs.contains(&i) {
            continue;
        }
        let mut reads = Vec::new();
        c.reads(&mut reads);
        if c.has_call() || reads.iter().any(|l| matches!(l, Loc::Temp(_) | Loc::Flags)) {
            continue;
        }
        let to = (through(f, b.succs[0]), through(f, b.succs[1]));
        if to.0 == to.1 {
            continue;
        }
        let cond0 = c;
        let c = as_held(f, i, at, c);
        tests.push(Test {
            block: i,
            at,
            held: &c != cond0,
            cond: c,
            bounced: to != (b.succs[0], b.succs[1]),
            to,
            pure: b.stmts[..at]
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop)),
        });
    }
    if crate::switches::on("KIRE_MERGE_DEBUG") {
        for (i, b) in f.blocks.iter().enumerate() {
            eprintln!(
                "block {i} {:#x} succs {:?} preds {:?} canon {}",
                b.start, b.succs, b.preds, canon[i]
            );
            for s in &b.stmts {
                eprintln!("    {:?}", s.kind);
            }
        }
        for t in &tests {
            eprintln!(
                "test {} to {:?} pure {} bounced {} {:?}",
                t.block, t.to, t.pure, t.bounced, t.cond
            );
        }
    }
    let mut used = vec![false; tests.len()];
    let mut starts: HashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let mut trampolines: Vec<usize> = Vec::new();
    for i in 0..tests.len() {
        if used[i] {
            continue;
        }
        let same = |j: usize| {
            let (a, b) = (&tests[i], &tests[j]);
            (a.to == b.to && a.cond == b.cond)
                || (a.to == (b.to.1, b.to.0) && negated(&b.cond).is_some_and(|n| n == a.cond))
        };
        let group: Vec<usize> = (i..tests.len()).filter(|&j| !used[j] && same(j)).collect();
        if group.len() < 2 {
            continue;
        }
        // Tests alike only through trampolines (a loop's test at its end
        // and its test at the top, or the test that guards it): kept only
        // if no loop gets a second way in.
        let saved = group
            .iter()
            .any(|&j| tests[j].bounced || tests[j].held)
            .then(|| (f.blocks.clone(), starts.clone(), trampolines.len()));
        group.iter().for_each(|&j| used[j] = true);
        let to = tests[i].to;
        // The one test: a block that is only the test, or the first
        // block's test split off (at the test's address).
        let (t, new) = match group.iter().find(|&&j| tests[j].pure && tests[j].to == to) {
            Some(&j) => {
                if tests[j].held {
                    let s = &mut f.blocks[tests[j].block].stmts[tests[j].at];
                    if let StmtKind::Branch(c, _, _) = &mut s.kind {
                        *c = tests[j].cond.clone();
                    }
                }
                (tests[j].block, false)
            }
            None => {
                let s = &f.blocks[tests[i].block].stmts[tests[i].at];
                let Some(&start) = s.addrs.first() else {
                    continue;
                };
                if !starts.insert(start) {
                    continue;
                }
                let mut stmt = s.clone();
                // (Where it goes too, past the blocks that only jump, which
                // are gone after this: linked again by its addresses, the
                // test led to nothing, and the loop after it was left out as
                // not reached: spdlog's `for (auto &sink :
                // sinks_) { try {...} catch (...) {...} catch (...) {...}
                // }`. Change 1104, `KIRE_MERGED_TEST_TARGETS_KEPT`.)
                let starts = (f.blocks[to.0].start, f.blocks[to.1].start);
                if let StmtKind::Branch(c, yes, no) = &mut stmt.kind {
                    *c = tests[i].cond.clone();
                    if !crate::switches::on("KIRE_MERGED_TEST_TARGETS_KEPT") {
                        (*yes, *no) = starts;
                    }
                }
                f.blocks.push(Block {
                    start,
                    stmts: vec![stmt],
                    succs: vec![to.0, to.1],
                    preds: Vec::new(),
                });
                (f.blocks.len() - 1, true)
            }
        };
        let tstart = f.blocks[t].start;
        for &j in &group {
            let b = tests[j].block;
            if b == t {
                continue;
            }
            let at = tests[j].at;
            let addrs = if new && j == i {
                // (Its addresses go with the test.)
                Vec::new()
            } else {
                f.blocks[b].stmts[at].addrs.clone()
            };
            f.blocks[b].stmts[at] = Stmt {
                kind: StmtKind::Jump(tstart),
                addrs,
            };
            for s in std::mem::take(&mut f.blocks[b].succs) {
                f.blocks[s].preds.retain(|&p| p != b);
                trampolines.push(s);
            }
            f.blocks[b].succs = vec![t];
            f.blocks[t].preds.push(b);
            // A block that was only the test is only a jump now: what
            // came to it goes to the test straight away.
            if tests[j].pure && b != 0 {
                bypass(f, b, t);
                trampolines.push(b);
            }
        }
        for s in f.blocks[t].succs.clone() {
            if !f.blocks[s].preds.contains(&t) {
                f.blocks[s].preds.push(t);
            }
        }
        if let Some((blocks, st, tl)) = saved
            && !reducible(f)
        {
            f.blocks = blocks;
            starts = st;
            trampolines.truncate(tl);
        }
    }
    // Jump-only blocks no longer jumped to: gone (nothing in them); and
    // copies of an end no longer jumped to (the end is there still).
    while let Some(b) = trampolines.pop() {
        let blk = &f.blocks[b];
        if b != 0 && blk.preds.is_empty() && canon[b] != b {
            for s in std::mem::take(&mut f.blocks[b].succs) {
                f.blocks[s].preds.retain(|&p| p != b);
            }
            f.blocks[b].stmts.clear();
            continue;
        }
        if b == 0
            || !blk.preds.is_empty()
            || blk.succs.len() != 1
            || !blk
                .stmts
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
        {
            continue;
        }
        let s = blk.succs[0];
        f.blocks[s].preds.retain(|&p| p != b);
        f.blocks[b].succs.clear();
        f.blocks[b].stmts.clear();
        trampolines.push(s);
    }
}

/// How many `goto`s `nodes` has.
pub fn count_gotos(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|n| match n {
            Node::Goto(_) => 1,
            Node::If(_, t, e, _) => count_gotos(t) + count_gotos(e),
            Node::Loop(_, body, _) => count_gotos(body),
            Node::Switch(_, arms, _) => arms.iter().map(|a| count_gotos(&a.1)).sum(),
            _ => 0,
        })
        .sum()
}

/// Statements of block `b` other than its jump (and nothing).
fn body_len(f: &Func, b: usize) -> usize {
    f.blocks[b]
        .stmts
        .iter()
        .filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
        .count()
}

/// Small blocks the compiler shared between paths that were apart in the
/// source (cross-jumping: `fallbackSort(s)` once, jumped to from both
/// places that call it), given a copy for each way in, when one of them
/// is where a `goto` goes or comes before it. `targets`: the blocks
/// gotos go to. Whether anything was copied.
/// What copying block `b` onto each way into it adds: its statements,
/// once for each way in but one.
pub fn copy_cost(f: &Func, b: usize) -> usize {
    body_len(f, b) * f.blocks[b].preds.len().saturating_sub(1)
}

/// What copying the tail `exit_region(f, b)` onto each way into `b`
/// adds (as `copy_cost`).
pub fn region_cost(f: &Func, b: usize) -> usize {
    exit_region(f, b).map_or(usize::MAX, |r| {
        r.iter().map(|&x| body_len(f, x)).sum::<usize>() * f.blocks[b].preds.len().saturating_sub(1)
    })
}

pub fn split_candidates(f: &Func, targets: &HashSet<usize>) -> Vec<usize> {
    let n = f.blocks.len();
    let mut cands: Vec<usize> = Vec::new();
    for &t in targets {
        if t < n {
            cands.push(t);
            cands.extend(f.blocks[t].preds.iter().copied());
        }
    }
    cands.sort_unstable();
    cands.dedup();
    cands
}

/// The blocks from `b` that end the function on every path and are
/// entered only through `b` (a tail the compiler shares, loops and tests
/// in it: `if (p->hasIncrblobCur) { ... for (...) ... } return
/// clearDatabasePage(...);`), if small: `KIRE_SPLIT_REGION` statements
/// at most (0 by default since 941: none, the copies took the code
/// further from the source's shape; 24 in 938), no switch table. With `b`
/// first. Change 938.
pub fn exit_region(f: &Func, b: usize) -> Option<Vec<usize>> {
    let small: usize = crate::switches::var("KIRE_SPLIT_REGION")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    exit_region_upto(f, b, small)
}

/// `exit_region` with at most `small` statements.
pub fn exit_region_upto(f: &Func, b: usize, small: usize) -> Option<Vec<usize>> {
    if small == 0 || b == 0 || b >= f.blocks.len() {
        return None;
    }
    let mut region = vec![b];
    let mut i = 0;
    let mut count = 0;
    while i < region.len() {
        let x = region[i];
        i += 1;
        if region.len() > 16 {
            return None;
        }
        let blk = &f.blocks[x];
        if f.entry_notes.contains_key(&blk.start) {
            return None;
        }
        count += body_len(f, x);
        if count > small {
            return None;
        }
        let last = blk.stmts.iter().rev().find(|s| !matches!(s.kind, StmtKind::Nop));
        match last.map(|s| &s.kind) {
            Some(StmtKind::Jump(_)) if blk.succs.len() == 1 => {}
            Some(StmtKind::Branch(..)) if blk.succs.len() == 2 => {}
            Some(StmtKind::Return(_)) | Some(StmtKind::NoReturn) | Some(StmtKind::Call { tail: true, .. })
                if blk.succs.is_empty() => {}
            _ => return None,
        }
        for &s in &blk.succs {
            if s == b {
                // (A way back to `b`: a loop round it, not a tail.)
                return None;
            }
            if !region.contains(&s) {
                region.push(s);
            }
        }
    }
    // Entered only through `b`.
    for &x in &region[1..] {
        if f.blocks[x].preds.iter().any(|p| !region.contains(p)) {
            return None;
        }
    }
    Some(region)
}

/// The tail `exit_region(f, b)` copied for each way into `b` but the
/// first: no `goto` back into it from the others. Whether it was.
/// Change 938, `KIRE_SPLIT_REGION=0` for none.
pub fn split_region(f: &mut Func, b: usize) -> bool {
    let Some(region) = exit_region(f, b) else {
        return false;
    };
    split_region_of(f, b, region)
}

/// `split_region` with a tail of at most `small` statements.
#[cfg(test)]
pub fn split_region_upto(f: &mut Func, b: usize, small: usize) -> bool {
    let Some(region) = exit_region_upto(f, b, small) else {
        return false;
    };
    split_region_of(f, b, region)
}

fn split_region_of(f: &mut Func, b: usize, region: Vec<usize>) -> bool {
    let preds = f.blocks[b].preds.clone();
    if preds.len() < 2 {
        return false;
    }
    let order = f.rpo();
    let reach: HashSet<usize> = order.iter().copied().collect();
    let plain = preds.iter().all(|&p| {
        reach.contains(&p)
            && !region.contains(&p)
            && matches!(
                f.blocks[p]
                    .stmts
                    .iter()
                    .rev()
                    .find(|s| !matches!(s.kind, StmtKind::Nop))
                    .map(|s| &s.kind),
                Some(StmtKind::Jump(_)) | Some(StmtKind::Branch(..))
            )
            && f.blocks[p].succs.iter().filter(|&&s| s == b).count() == 1
    });
    if !plain {
        return false;
    }
    // Each block of each copy at an address no block starts at (inside
    // its first instruction): (block, its copy, address, the copy's).
    let mut starts: HashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let mut maps: Vec<Vec<(usize, usize, u64, u64)>> = Vec::new();
    let mut next = f.blocks.len();
    for _ in &preds[1..] {
        let mut map = Vec::new();
        for &x in &region {
            let from = f.blocks[x].start;
            let Some(to) = (1..16).map(|k| from + k).find(|a| !starts.contains(a)) else {
                return false;
            };
            starts.insert(to);
            map.push((x, next, from, to));
            next += 1;
        }
        maps.push(map);
    }
    for (&p, map) in preds[1..].iter().zip(maps) {
        let idx = |x: usize| map.iter().find(|m| m.0 == x).map(|m| m.1);
        let addr = |a: u64| map.iter().find(|m| m.2 == a).map(|m| m.3);
        let mut copies = Vec::new();
        for &(x, _, _, to) in &map {
            let mut c = f.blocks[x].clone();
            c.start = to;
            c.succs = c.succs.iter().map(|&s| idx(s).unwrap_or(s)).collect();
            c.preds = c.preds.iter().filter_map(|&q| idx(q)).collect();
            if x == b {
                c.preds = vec![p];
            }
            if let Some(st) = c.stmts.iter_mut().rev().find(|s| !matches!(s.kind, StmtKind::Nop)) {
                match &mut st.kind {
                    StmtKind::Jump(a) => {
                        if let Some(t) = addr(*a) {
                            *a = t;
                        }
                    }
                    StmtKind::Branch(_, y, z) => {
                        if let Some(t) = addr(*y) {
                            *y = t;
                        }
                        if let Some(t) = addr(*z) {
                            *z = t;
                        }
                    }
                    _ => {}
                }
            }
            copies.push(c);
        }
        f.blocks.extend(copies);
        let cb = idx(b).expect("in the region");
        let (from, to) = (f.blocks[b].start, f.blocks[cb].start);
        for s in f.blocks[p].succs.iter_mut() {
            if *s == b {
                *s = cb;
            }
        }
        if let Some(st) = f.blocks[p]
            .stmts
            .iter_mut()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop))
        {
            match &mut st.kind {
                StmtKind::Jump(a) if *a == from => *a = to,
                StmtKind::Branch(_, x, y) => {
                    if *x == from {
                        *x = to;
                    }
                    if *y == from {
                        *y = to;
                    }
                }
                _ => {}
            }
        }
        f.blocks[b].preds.retain(|&q| q != p);
    }
    true
}

/// `split_candidates`' blocks `cands` copied (see there), those that can
/// be. Whether anything was.
pub fn split_shared(f: &mut Func, cands: &[usize]) -> bool {
    let small: usize = crate::switches::var("KIRE_SPLIT_SMALL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let branches = !crate::switches::on("KIRE_SPLIT_NO_BRANCH");
    let n = f.blocks.len();
    if n < 3 {
        return false;
    }
    let order = f.rpo();
    let idom = dominators(n, 0, &|b| f.blocks[b].preds.clone(), &order);
    let reach: HashSet<usize> = order.iter().copied().collect();
    let mut starts: HashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let mut changed = false;
    for &b in cands {
        let blk = &f.blocks[b];
        if b == 0 || !reach.contains(&b) || blk.preds.len() < 2 || body_len(f, b) > small {
            continue;
        }
        if f.entry_notes.contains_key(&blk.start) {
            continue;
        }
        // Ending in a jump on, or leaving the function.
        let last = blk
            .stmts
            .iter()
            .rev()
            .find(|s| !matches!(s.kind, StmtKind::Nop));
        let ok_end = match last.map(|s| &s.kind) {
            Some(StmtKind::Jump(_)) => blk.succs.len() == 1,
            Some(StmtKind::Branch(..)) => branches && blk.succs.len() == 2,
            Some(StmtKind::IndirectJump(..)) => false,
            _ => blk.succs.is_empty(),
        };
        if !ok_end || blk.succs.contains(&b) {
            continue;
        }
        // Not a loop's header (a way back into it), and every way in an
        // ordinary jump or branch.
        let preds = blk.preds.clone();
        if preds
            .iter()
            .any(|&p| !reach.contains(&p) || dominates(&idom, b, p))
        {
            continue;
        }
        let plain = preds.iter().all(|&p| {
            matches!(
                f.blocks[p]
                    .stmts
                    .iter()
                    .rev()
                    .find(|s| !matches!(s.kind, StmtKind::Nop))
                    .map(|s| &s.kind),
                Some(StmtKind::Jump(_)) | Some(StmtKind::Branch(..))
            ) && f.blocks[p].succs.iter().filter(|&&s| s == b).count() == 1
        });
        if !plain {
            continue;
        }
        let from = f.blocks[b].start;
        for &p in &preds[1..] {
            // An address no block starts at (inside the block's first
            // instruction) for the copy.
            let Some(start) = (1..16).map(|k| from + k).find(|a| !starts.contains(a)) else {
                break;
            };
            starts.insert(start);
            let mut copy = f.blocks[b].clone();
            copy.start = start;
            copy.preds = vec![p];
            let c = f.blocks.len();
            for &s in &copy.succs {
                f.blocks[s].preds.push(c);
            }
            f.blocks.push(copy);
            for s in f.blocks[p].succs.iter_mut() {
                if *s == b {
                    *s = c;
                }
            }
            if let Some(st) = f.blocks[p]
                .stmts
                .iter_mut()
                .rev()
                .find(|s| !matches!(s.kind, StmtKind::Nop))
            {
                match &mut st.kind {
                    StmtKind::Jump(a) if *a == from => *a = start,
                    StmtKind::Branch(_, x, y) => {
                        if *x == from {
                            *x = start;
                        }
                        if *y == from {
                            *y = start;
                        }
                    }
                    _ => {}
                }
            }
            f.blocks[b].preds.retain(|&q| q != p);
            changed = true;
        }
    }
    changed
}

/// Where control goes after the node at `path` (indices from the top
/// sequence down: into an `If`'s arms 0 and 1, a loop's body, a switch's
/// arms): the next node of its sequence, or out of the construct around
/// it (an `if`'s end is the `if`'s own continuation; a loop's body's end
/// is the loop going round, a switch arm's the switch's continuation).
#[derive(Clone, Debug, PartialEq)]
enum Cont {
    /// The node at this path.
    At(Vec<usize>),
    /// The loop at this path, round again.
    Round(Vec<usize>),
    /// The end of the function.
    End,
}

/// A step down from a node into one of its sequences: (node index, which
/// sequence: 0 then-arm or loop body or switch arm k, 1 else-arm).
type Step = (usize, usize);

fn seq_at<'a>(nodes: &'a [Node], path: &[Step]) -> Option<&'a [Node]> {
    let mut cur = nodes;
    for &(i, k) in path {
        cur = match cur.get(i)? {
            Node::If(_, t, e, _) => {
                if k == 0 {
                    t
                } else {
                    e
                }
            }
            Node::Loop(_, body, _) if k == 0 => body,
            Node::Switch(_, arms, _) => &arms.get(k)?.1,
            _ => return None,
        };
    }
    Some(cur)
}

fn seq_at_mut<'a>(nodes: &'a mut Vec<Node>, path: &[Step]) -> Option<&'a mut Vec<Node>> {
    let mut cur = nodes;
    for &(i, k) in path {
        cur = match cur.get_mut(i)? {
            Node::If(_, t, e, _) => {
                if k == 0 {
                    t
                } else {
                    e
                }
            }
            Node::Loop(_, body, _) if k == 0 => body,
            Node::Switch(_, arms, _) => &mut arms.get_mut(k)?.1,
            _ => return None,
        };
    }
    Some(cur)
}

/// Where control goes after node `i` of the sequence at `path`.
fn cont_after(nodes: &[Node], path: &[Step], i: usize) -> Cont {
    let Some(seq) = seq_at(nodes, path) else {
        return Cont::End;
    };
    if i + 1 < seq.len() {
        let mut p: Vec<usize> = path.iter().flat_map(|&(a, b)| [a, b]).collect();
        p.push(i + 1);
        return Cont::At(p);
    }
    let Some((&(pi, _), up)) = path.split_last() else {
        return Cont::End;
    };
    match seq_at(nodes, up).and_then(|s| s.get(pi)) {
        Some(Node::Loop(..)) => Cont::Round(up.iter().flat_map(|&(a, b)| [a, b]).chain([pi]).collect()),
        _ => cont_after(nodes, up, pi),
    }
}

/// Every `goto` and label: (target, path of its sequence, index).
/// The blocks `goto`s in `nodes` go to.
pub fn goto_targets(nodes: &[Node]) -> HashSet<usize> {
    let (mut gotos, mut labels) = (Vec::new(), Vec::new());
    gotos_and_labels(nodes, &mut Vec::new(), &mut gotos, &mut labels);
    gotos.iter().map(|g| g.0).collect()
}

fn gotos_and_labels(nodes: &[Node], path: &mut Vec<Step>, gotos: &mut Vec<(usize, Vec<Step>, usize)>, labels: &mut Vec<(usize, Vec<Step>, usize)>) {
    for (i, n) in nodes.iter().enumerate() {
        match n {
            Node::Goto(b) => gotos.push((*b, path.clone(), i)),
            Node::Label(b) => labels.push((*b, path.clone(), i)),
            Node::If(_, t, e, _) => {
                path.push((i, 0));
                gotos_and_labels(t, path, gotos, labels);
                path.pop();
                path.push((i, 1));
                gotos_and_labels(e, path, gotos, labels);
                path.pop();
            }
            Node::Loop(_, body, _) => {
                path.push((i, 0));
                gotos_and_labels(body, path, gotos, labels);
                path.pop();
            }
            Node::Switch(_, arms, _) => {
                for (k, a) in arms.iter().enumerate() {
                    path.push((i, k));
                    gotos_and_labels(&a.1, path, gotos, labels);
                    path.pop();
                }
            }
            _ => {}
        }
    }
}

/// Statements in `nodes` (a construct counts one, with its parts).
fn size_of(nodes: &[Node], f: &Func) -> usize {
    nodes
        .iter()
        .map(|n| match n {
            Node::Block(b) => body_len(f, *b).max(1),
            Node::Stmt(_) | Node::Break | Node::Continue | Node::Goto(_) => 1,
            Node::If(_, t, e, _) => 1 + size_of(t, f) + size_of(e, f),
            Node::Loop(_, body, _) => 1 + size_of(body, f),
            Node::Switch(_, arms, _) => 1 + arms.iter().map(|a| size_of(&a.1, f)).sum::<usize>(),
            Node::Label(_) | Node::Comment(_) => 0,
        })
        .sum()
}

/// A `break` or `continue` of the loop (or switch) around `nodes`, not of
/// one inside them.
fn leaves_around(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| match n {
        Node::Break | Node::Continue => true,
        Node::If(_, t, e, _) => leaves_around(t) || leaves_around(e),
        // (A `continue` in a switch is the loop's around it.)
        Node::Switch(_, arms, _) => arms.iter().any(|a| continues_around(&a.1)),
        _ => false,
    })
}

fn continues_around(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| match n {
        Node::Continue => true,
        Node::If(_, t, e, _) => continues_around(t) || continues_around(e),
        Node::Switch(_, arms, _) => arms.iter().any(|a| continues_around(&a.1)),
        _ => false,
    })
}

/// The loop or switch around the sequence at `path`, innermost: its path.
fn breakable(nodes: &[Node], path: &[Step]) -> Option<Vec<Step>> {
    let mut best = None;
    for j in 0..path.len() {
        let up = &path[..j];
        if matches!(
            seq_at(nodes, up).and_then(|s| s.get(path[j].0)),
            Some(Node::Loop(..) | Node::Switch(..))
        ) {
            best = Some(path[..=j].to_vec());
        }
    }
    best
}

fn without_labels(nodes: &[Node]) -> Vec<Node> {
    nodes
        .iter()
        .filter(|n| !matches!(n, Node::Label(_)))
        .map(|n| match n {
            Node::If(c, t, e, a) => Node::If(c.clone(), without_labels(t), without_labels(e), a.clone()),
            Node::Loop(k, body, a) => Node::Loop(k.clone(), without_labels(body), a.clone()),
            Node::Switch(v, arms, a) => Node::Switch(
                v.clone(),
                arms.iter().map(|(k, b)| (k.clone(), without_labels(b))).collect(),
                a.clone(),
            ),
            n => n.clone(),
        })
        .collect()
}

/// `goto L` where the code from `L:` to the end of its sequence is short
/// and goes on to where the code after the `goto` would (or doesn't go
/// on: it returns): that code, repeated in its place (`if (rbx != 0) goto
/// L; ... else { L: x; y; }` and both go on after the `if`). Up to
/// `KIRE_GOTO_COPY` statements (0 by default since 941: none, the copies
/// took the code further from the source's shape; 8 in 938). The targets
/// of the `goto`s left. Change 938.
pub fn copy_goto_tails(nodes: &mut Vec<Node>, f: &Func) -> HashSet<usize> {
    let limit: usize = crate::switches::var("KIRE_GOTO_COPY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    copy_goto_tails_upto(nodes, f, limit)
}

/// `copy_goto_tails` with code of at most `limit` statements.
pub fn copy_goto_tails_upto(nodes: &mut Vec<Node>, f: &Func, limit: usize) -> HashSet<usize> {
    for _ in 0..64 {
        if limit == 0 {
            break;
        }
        let (mut gotos, mut labels) = (Vec::new(), Vec::new());
        gotos_and_labels(nodes, &mut Vec::new(), &mut gotos, &mut labels);
        let mut done = false;
        for (b, gpath, gi) in &gotos {
            let Some((_, lpath, li)) = labels.iter().find(|l| l.0 == *b) else {
                continue;
            };
            let Some(seq) = seq_at(nodes, lpath) else { continue };
            let region = &seq[li + 1..];
            // (Nor one with `goto`s of its own: they would be more.)
            if region.is_empty() || size_of(region, f) > limit || count_gotos(region) > 0 {
                continue;
            }
            // (Not a `goto` inside the code it would repeat: a loop.)
            let flat = |p: &[Step], i: usize| -> Vec<usize> {
                p.iter().flat_map(|&(a, b)| [a, b]).chain([i]).collect()
            };
            let (gflat, lflat) = (flat(gpath, *gi), flat(lpath, *li));
            if gflat.len() > lflat.len() && gflat[..lflat.len() - 1] == lflat[..lflat.len() - 1] && gflat[lflat.len() - 1] > lflat[lflat.len() - 1] {
                continue;
            }
            let ends = Structurer::ends(region);
            if !ends && cont_after(nodes, gpath, *gi) != cont_after(nodes, lpath, seq.len() - 1) {
                continue;
            }
            // A `break` or `continue` in it: the same loop (or switch)
            // around both.
            if leaves_around(region) && breakable(nodes, gpath) != breakable(nodes, lpath) {
                continue;
            }
            let copy = without_labels(region);
            let (gpath, gi) = (gpath.clone(), *gi);
            if let Some(s) = seq_at_mut(nodes, &gpath) {
                s.splice(gi..gi + 1, copy);
                done = true;
                break;
            }
        }
        if !done {
            break;
        }
    }
    let (mut gotos, mut labels) = (Vec::new(), Vec::new());
    gotos_and_labels(nodes, &mut Vec::new(), &mut gotos, &mut labels);
    gotos.into_iter().map(|g| g.0).collect()
}

/// Code after a node that doesn't go on (a `goto`, `return`, `break`,
/// `continue`, a call that doesn't return, an `if` whose arms all end),
/// up to a label a `goto` still goes to: nothing reaches it. Left there
/// when the structurer wrote a block's copy everywhere it was entered
/// (`sqlite3ExprCollSeq`'s `TK_COLLATE` case after `goto L_39460;`,
/// `luaH_next`'s end after `goto L_1bb5a;`). Again until none: a `goto`
/// in such code goes with it. A comment ends such code (a landing pad,
/// the code not reached from the entry the printer shows apart). Not
/// called where the function has `try` regions or other ways in. How
/// many nodes. Change 943, `KIRE_DEAD_CODE_KEEP`.
pub fn drop_unreached(nodes: &mut Vec<Node>) -> usize {
    if crate::switches::on("KIRE_DEAD_CODE_KEEP") {
        return 0;
    }
    fn walk(nodes: &mut Vec<Node>, targets: &HashSet<usize>) -> usize {
        let mut n = 0;
        let mut i = 0;
        let mut dead = false;
        while i < nodes.len() {
            if dead {
                // (A label still jumped to; or a comment, which can open
                // another way in (a landing pad) or the code the printer
                // shows, or leaves out with a note, as not reached from
                // the entry.)
                if matches!(&nodes[i], Node::Label(b) if targets.contains(b))
                    || matches!(&nodes[i], Node::Comment(_))
                    // (A construct with such a label inside, jumped into:
                    // `sqlite3CreateIndex`'s loop.)
                    || holds_target(std::slice::from_ref(&nodes[i]), targets)
                {
                    dead = false;
                } else {
                    nodes.remove(i);
                    n += 1;
                    continue;
                }
            }
            match &mut nodes[i] {
                Node::If(_, t, e, _) => n += walk(t, targets) + walk(e, targets),
                Node::Loop(_, body, _) => n += walk(body, targets),
                Node::Switch(_, arms, _) => {
                    for a in arms.iter_mut() {
                        n += walk(&mut a.1, targets);
                    }
                }
                _ => {}
            }
            if Structurer::ends(std::slice::from_ref(&nodes[i])) {
                dead = true;
            }
            i += 1;
        }
        n
    }
    fn holds_target(nodes: &[Node], targets: &HashSet<usize>) -> bool {
        nodes.iter().any(|n| match n {
            Node::Label(b) => targets.contains(b),
            Node::If(_, t, e, _) => holds_target(t, targets) || holds_target(e, targets),
            Node::Loop(_, body, _) => holds_target(body, targets),
            Node::Switch(_, arms, _) => arms.iter().any(|a| holds_target(&a.1, targets)),
            _ => false,
        })
    }
    let mut all = 0;
    for _ in 0..16 {
        let (mut gotos, mut labels) = (Vec::new(), Vec::new());
        gotos_and_labels(nodes, &mut Vec::new(), &mut gotos, &mut labels);
        let targets: HashSet<usize> = gotos.iter().map(|g| g.0).collect();
        let n = walk(nodes, &targets);
        if n == 0 {
            break;
        }
        all += n;
    }
    all
}

/// Code reached only by one `goto` (its label after code that doesn't go
/// on, its own end not going on either: a return, a `goto`), moved into
/// that `goto`'s place, when every `goto` of its own then only leaves
/// blocks (to a label around it) and a `break` or `continue` in it is the
/// same loop's: `matchbracketclass`'s `%` case back inside the loop,
/// going round with `goto` the outer loop's start, not after the
/// function's `return` jumping back into the loop. Nothing is repeated.
/// How many. Change 942, `KIRE_GOTO_MOVE_OFF`.
pub fn move_goto_tails(nodes: &mut Vec<Node>) -> usize {
    if crate::switches::on("KIRE_GOTO_MOVE_OFF") {
        return 0;
    }
    let flat = |p: &[Step]| -> Vec<usize> { p.iter().flat_map(|&(a, b)| [a, b]).collect() };
    let mut n = 0;
    for _ in 0..64 {
        let (mut gotos, mut labels) = (Vec::new(), Vec::new());
        gotos_and_labels(nodes, &mut Vec::new(), &mut gotos, &mut labels);
        let mut hit = None;
        for (l, lpath, li) in &labels {
            let to: Vec<&(usize, Vec<Step>, usize)> = gotos.iter().filter(|g| g.0 == *l).collect();
            let [(_, gpath, gi)] = to[..] else { continue };
            let Some(seq) = seq_at(nodes, lpath) else { continue };
            // (Not entered but by the `goto`: the code before it doesn't go
            // on; and its own end doesn't either.)
            // (Labels nothing jumps to aside: every block has one.)
            let target = |x: &Node| matches!(x, Node::Label(m) if gotos.iter().any(|g| g.0 == *m));
            let before: Vec<Node> = seq[..*li]
                .iter()
                .filter(|x| !matches!(x, Node::Comment(_)) && !(matches!(x, Node::Label(_)) && !target(x)))
                .cloned()
                .collect();
            if before.is_empty() || matches!(before.last(), Some(Node::Label(_))) || !Structurer::ends(&before) {
                continue;
            }
            let region = &seq[li + 1..];
            let last: Vec<Node> = region.iter().filter(|x| !matches!(x, Node::Label(_) | Node::Comment(_))).cloned().collect();
            if last.is_empty() || !Structurer::ends(&last) {
                continue;
            }
            // (Not a `goto` inside the code itself.)
            let (gf, lf) = (flat(gpath), flat(lpath));
            if gf.len() > lf.len() && gf[..lf.len()] == lf[..] && gf[lf.len()] > *li {
                continue;
            }
            if gf == lf && *gi > *li {
                continue;
            }
            if leaves_around(region) && breakable(nodes, gpath) != breakable(nodes, lpath) {
                continue;
            }
            // (No label in it that code outside jumps to.)
            let (mut rg, mut rl) = (Vec::new(), Vec::new());
            gotos_and_labels(region, &mut Vec::new(), &mut rg, &mut rl);
            let inside = |m: usize| rg.iter().filter(|g| g.0 == m).count();
            if rl.iter().any(|x| gotos.iter().filter(|g| g.0 == x.0).count() > inside(x.0)) {
                continue;
            }
            // Its own `goto`s, from the `goto`'s place: to a label in a
            // sequence around it (leaving blocks), or within the code.
            let leaves = rg.iter().all(|(m, ..)| {
                rl.iter().any(|x| x.0 == *m)
                    || labels.iter().find(|x| x.0 == *m).is_some_and(|(_, mp, _)| {
                        let mf = flat(mp);
                        gf.len() >= mf.len() && gf[..mf.len()] == mf[..]
                    })
            });
            if !leaves {
                continue;
            }
            hit = Some((lpath.clone(), *li, gpath.clone(), *gi));
            break;
        }
        let Some((lpath, li, gpath, gi)) = hit else { break };
        let Some(seq) = seq_at_mut(nodes, &lpath) else { break };
        let code: Vec<Node> = seq.drain(li..).skip(1).collect();
        let Some(s) = seq_at_mut(nodes, &gpath) else { break };
        s.splice(gi..gi + 1, code);
        n += 1;
    }
    n
}

/// A `case` whose body is only `goto L`, `L:` where another case of the
/// same switch starts: one case with both values (`case 1: case 7:`), or
/// none when that is the `default`, or that case the `default` when the
/// `default` jumps there. How many. Change 939,
/// `KIRE_GOTO_CASES_OFF`.
pub fn merge_goto_cases(nodes: &mut [Node]) -> usize {
    if crate::switches::on("KIRE_GOTO_CASES_OFF") {
        return 0;
    }
    let mut n = 0;
    for node in nodes.iter_mut() {
        match node {
            Node::If(_, t, e, _) => n += merge_goto_cases(t) + merge_goto_cases(e),
            Node::Loop(_, body, _) => n += merge_goto_cases(body),
            Node::Switch(_, arms, _) => {
                for a in arms.iter_mut() {
                    n += merge_goto_cases(&mut a.1);
                }
                loop {
                    let real = |b: &[Node]| -> Vec<usize> {
                        (0..b.len()).filter(|&i| !matches!(b[i], Node::Comment(_))).collect()
                    };
                    let mut hit = None;
                    'arms: for (i, a) in arms.iter().enumerate() {
                        let r = real(&a.1);
                        let [k] = &r[..] else { continue };
                        let Node::Goto(l) = a.1[*k] else { continue };
                        for (j, b) in arms.iter().enumerate() {
                            if j == i {
                                continue;
                            }
                            // (Its labels first, `L` among them.)
                            let starts = b
                                .1
                                .iter()
                                .take_while(|x| matches!(x, Node::Label(_) | Node::Comment(_)))
                                .any(|x| matches!(x, Node::Label(m) if *m == l));
                            if starts {
                                hit = Some((i, j));
                                break 'arms;
                            }
                        }
                    }
                    let Some((i, j)) = hit else { break };
                    // (The `default` jumping to a case: that case is the
                    // `default`, its own values among those it takes.)
                    let vals = arms[i].0.clone();
                    if vals.is_empty() {
                        arms[j].0.clear();
                    } else if !arms[j].0.is_empty() {
                        arms[j].0.extend(vals);
                    }
                    arms.remove(i);
                    n += 1;
                }
            }
            _ => {}
        }
    }
    n
}

/// The cases of a `switch` with the same code, statement for statement (the
/// end they shared written in each of them): one, with the values of them
/// all, as the source has it (`case META_ATOMIC: case META_CAPTURE: ...
/// nestlevel++; break;`, PCRE2's `parsed_skip`). The `default` stays its
/// own. Change 1049, `KIRE_SAME_CASES_APART`.
pub fn merge_same_cases(nodes: &mut [Node], f: &Func, targets: &HashSet<usize>) {
    if crate::switches::on("KIRE_SAME_CASES_APART") {
        return;
    }
    // What the code is, without its places; None: a label something jumps
    // to, a loop, a `switch`, long code.
    fn code(nodes: &[Node], f: &Func, targets: &HashSet<usize>, out: &mut Vec<String>) -> Option<()> {
        for n in nodes {
            let own: &[Stmt] = match n {
                Node::Block(b) => &f.blocks[*b].stmts,
                Node::Stmt(s) => std::slice::from_ref(s),
                _ => &[],
            };
            for s in own {
                if !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..)) {
                    out.push(format!("{:?}", s.kind));
                }
            }
            match n {
                Node::Block(_) | Node::Stmt(_) => {}
                Node::Break | Node::Continue => out.push(format!("{n:?}")),
                Node::Goto(b) => out.push(format!("goto {b}")),
                Node::Label(b) if !targets.contains(b) => {}
                Node::If(c, t, e, _) => {
                    out.push(format!("if {c:?}"));
                    code(t, f, targets, out)?;
                    out.push("else".into());
                    code(e, f, targets, out)?;
                    out.push("end".into());
                }
                _ => return None,
            }
            if out.len() > 40 {
                return None;
            }
        }
        Some(())
    }
    for n in nodes.iter_mut() {
        match n {
            Node::If(_, t, e, _) => {
                merge_same_cases(t, f, targets);
                merge_same_cases(e, f, targets);
            }
            Node::Loop(_, body, _) => merge_same_cases(body, f, targets),
            Node::Switch(_, arms, _) => {
                for a in arms.iter_mut() {
                    merge_same_cases(&mut a.1, f, targets);
                }
                let mut first: HashMap<Vec<String>, usize> = HashMap::default();
                let mut into: Vec<(usize, usize)> = Vec::new();
                for (i, a) in arms.iter().enumerate() {
                    let mut c = Vec::new();
                    if a.0.is_empty() || code(&a.1, f, targets, &mut c).is_none() {
                        continue;
                    }
                    match first.get(&c) {
                        Some(&j) => into.push((i, j)),
                        None => {
                            first.insert(c, i);
                        }
                    }
                }
                for (i, j) in into.into_iter().rev() {
                    let (vals, _) = arms.remove(i);
                    arms[j].0.extend(vals);
                    arms[j].0.sort_by_key(|v| *v as i64);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod handler_tests {
    use super::*;

    #[test]
    fn a_catch_that_goes_on_in_anothers_code_repeats_it() {
        let end = || Node::Stmt(Stmt::new(StmtKind::NoReturn, 9));
        let mut h: crate::hmap::HashMap<u64, Vec<Node>> = Default::default();
        h.insert(1, vec![Node::Label(1), Node::Block(1), Node::Label(3), Node::Block(3), end()]);
        h.insert(2, vec![Node::Block(2), Node::Goto(3)]);
        // (One whose code there has a jump of its own: as it was.)
        h.insert(4, vec![Node::Label(5), Node::Goto(5), Node::Block(5), end()]);
        h.insert(6, vec![Node::Block(6), Node::Goto(5)]);
        repeat_handler_tails(&mut h);
        assert!(matches!(&h[&2][..], [Node::Block(2), Node::Block(3), Node::Stmt(_)]));
        assert!(matches!(&h[&6][..], [Node::Block(6), Node::Goto(5)]));
        assert_eq!(h[&1].len(), 5);
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;

    #[test]
    fn a_call_is_no_value_of_a_switch() {
        // `op(re) == 11 || op(re) == 12`: two calls (change 1095).
        let call = Expr::Call(Box::new(Callee::Named("op".into())), Vec::new());
        assert!(!Chain::default().take(&call));
        let mut c = Chain::default();
        assert!(c.take(&Expr::Loc(Loc::Reg(0))) && c.take(&Expr::Loc(Loc::Reg(0))));
        assert!(!c.take(&Expr::Loc(Loc::Reg(3))));
    }
}
