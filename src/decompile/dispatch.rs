//! What a window or dialog procedure does for each message (and, for
//! `WM_COMMAND`, each command id): the code run for it, found by running
//! the procedure's tests with the message (and `wparam`) known. A test on
//! anything else goes both ways. What every message reaches (the default
//! procedure, the epilogue) is left out, so what is left is the message's
//! own. This reads the message however the compiler tests it: a `switch`
//! and its jump table (also through a byte table), a tree of range tests
//! (`msg <= 5`, `msg > 15`), a chain of subtractions, a copy in another
//! register or a flag (`flags = msg == WM_DESTROY`), and code two cases
//! share after the switch.

use std::collections::{HashMap, HashSet, VecDeque};

use super::ir::{BinOp, CmpOp, Expr, Loc, StmtKind, mask};
use super::passes::Func;

/// The code one message (and command) runs: the addresses of its
/// statements.
#[derive(Clone, Debug, PartialEq)]
pub struct Handler {
    pub msg: u64,
    pub cmd: Option<u64>,
    pub addrs: Vec<u64>,
    /// The functions its code calls, in address order.
    pub calls: Vec<String>,
}

pub const WM_COMMAND: u64 = 0x111;

/// The messages whose `wparam` picks code: (message, the values' range,
/// whether the resources' command ids are among them). WM_COMMAND's ids,
/// the keys of WM_KEYDOWN, WM_KEYUP and WM_SYSKEYDOWN, WM_CHAR's
/// characters, WM_SYSCOMMAND's commands.
const SUBS: &[(u64, u64, u64, bool)] = &[
    (WM_COMMAND, 1, 0xffff, true),
    (0x100, 1, 0xfe, false),
    (0x101, 1, 0xfe, false),
    (0x104, 1, 0xfe, false),
    (0x102, 1, 0xff, false),
    (0x112, 0xf000, 0xf1ff, false),
];

type Env = HashMap<Loc, u64>;

struct Run<'a> {
    f: &'a Func,
    by_start: HashMap<u64, usize>,
    read: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
    msg: u32,
    wparam: u32,
}

impl Run<'_> {
    /// The value `e` has, with the parameters given (`params`) and the
    /// locations known (`env`); a load from the image only through a
    /// value worked out from them (a jump or byte table's entry).
    fn eval(&self, e: &Expr, env: &Env, params: &[(u32, u64)]) -> Option<u64> {
        // Conditions in three values: `msg == 513 || msg == 528 && x` is
        // false for another message, whatever `x` is.
        match e {
            Expr::LAnd(a, b) => {
                let (x, y) = (self.eval(a, env, params), self.eval(b, env, params));
                return match (x, y) {
                    (Some(0), _) | (_, Some(0)) => Some(0),
                    (Some(_), Some(_)) => Some(1),
                    _ => None,
                };
            }
            Expr::LOr(a, b) => {
                let (x, y) = (self.eval(a, env, params), self.eval(b, env, params));
                return match (x, y) {
                    (Some(v), _) | (_, Some(v)) if v != 0 => Some(1),
                    (Some(_), Some(_)) => Some(0),
                    _ => None,
                };
            }
            Expr::LNot(a) => return self.eval(a, env, params).map(|v| (v == 0) as u64),
            _ => {}
        }
        let mut derived = false;
        let read = self.read;
        let subst = e.clone().map(&mut |x| match x {
            Expr::Param(i, w) => match params.iter().find(|p| p.0 == i) {
                Some(&(_, v)) => {
                    derived = true;
                    Expr::Const(mask(v, w), w)
                }
                None => Expr::Param(i, w),
            },
            Expr::Loc(l) => match known(env, l) {
                Some(v) => {
                    derived = true;
                    Expr::Const(v, self.width(l))
                }
                None => Expr::Loc(l),
            },
            // A stack slot read through its address (`*(int16_t*)&wparam`).
            Expr::Load(a, w, false)
                if let Expr::StackAddr(o) = *a
                    && let Some(v) = known(env, Loc::Stack(o, w)) =>
            {
                derived = true;
                Expr::Const(v, w)
            }
            Expr::Load(a, w, false) if derived => {
                let a = super::simplify::simplify(*a);
                match a {
                    Expr::Const(addr, _) => match read(addr, w as usize) {
                        Some(b) if b.len() >= w as usize => {
                            let mut v = 0u64;
                            for (k, byte) in b.iter().take(w as usize).enumerate() {
                                v |= (*byte as u64) << (8 * k);
                            }
                            Expr::Const(v, w)
                        }
                        _ => Expr::Load(Box::new(a), w, false),
                    },
                    a => Expr::Load(Box::new(a), w, false),
                }
            }
            x => x,
        });
        if !derived {
            return None;
        }
        match super::simplify::simplify(subst) {
            Expr::Const(v, _) => Some(v),
            _ => None,
        }
    }

    /// The blocks the procedure runs with these parameters (a test that
    /// doesn't follow from them goes both ways).
    fn reach(&self, params: &[(u32, u64)]) -> HashSet<usize> {
        let n = self.f.blocks.len();
        let mut ins: Vec<Option<Env>> = vec![None; n];
        let mut queue: VecDeque<usize> = VecDeque::new();
        if n == 0 {
            return HashSet::new();
        }
        // (A parameter read where it came in, its stack slot or register,
        // as well as by its number.)
        let mut start = Env::new();
        for &(i, v) in params {
            if let Some(&(l, w)) = self.f.params.get(i as usize) {
                start.insert(l, mask(v, w.max(1)));
            }
        }
        ins[0] = Some(start);
        queue.push_back(0);
        let mut visits = 0usize;
        while let Some(b) = queue.pop_front() {
            visits += 1;
            if visits > 50 * n + 1000 {
                break;
            }
            let mut env = ins[b].clone().unwrap_or_default();
            let mut next: Vec<usize> = Vec::new();
            let mut ended = false;
            for s in &self.f.blocks[b].stmts {
                match &s.kind {
                    StmtKind::Assign(l, e) => {
                        let v = self.eval(e, &env, params);
                        forget(&mut env, *l);
                        if let Some(v) = v {
                            env.insert(*l, mask(v, self.width(*l)));
                        }
                    }
                    StmtKind::Store(Expr::StackAddr(o), e, w) => {
                        let v = self.eval(e, &env, params);
                        let l = Loc::Stack(*o, *w);
                        forget(&mut env, l);
                        if let Some(v) = v {
                            env.insert(l, mask(v, *w));
                        }
                    }
                    StmtKind::Branch(c, t, e) => {
                        ended = true;
                        match self.eval(c, &env, params) {
                            Some(v) => next.extend(self.block_at(if v != 0 { *t } else { *e })),
                            None => {
                                next.extend(self.block_at(*t));
                                next.extend(self.block_at(*e));
                            }
                        }
                    }
                    StmtKind::IndirectJump(e, targets) => {
                        ended = true;
                        match self.eval(e, &env, params).and_then(|a| self.block_at(a)) {
                            Some(k) => next.push(k),
                            None => {
                                for t in targets {
                                    next.extend(self.block_at(*t));
                                }
                                if targets.is_empty() {
                                    next.extend(self.f.blocks[b].succs.iter().copied());
                                }
                            }
                        }
                    }
                    StmtKind::Return(_) | StmtKind::NoReturn => {
                        ended = true;
                    }
                    other => {
                        let defs = s.defs();
                        for d in defs {
                            forget(&mut env, d);
                        }
                        let _ = other;
                    }
                }
            }
            if !ended {
                next.extend(self.f.blocks[b].succs.iter().copied());
            }
            for k in next {
                if k >= n {
                    continue;
                }
                match &mut ins[k] {
                    None => {
                        ins[k] = Some(env.clone());
                        queue.push_back(k);
                    }
                    Some(old) => {
                        // What both paths agree on.
                        let before = old.len();
                        old.retain(|l, v| env.get(l) == Some(v));
                        if old.len() != before {
                            queue.push_back(k);
                        }
                    }
                }
            }
        }
        (0..n).filter(|&b| ins[b].is_some()).collect()
    }

    fn width(&self, l: Loc) -> u8 {
        match l {
            Loc::Stack(_, w) => w,
            _ => self.f.full,
        }
    }

    fn block_at(&self, a: u64) -> Option<usize> {
        self.by_start.get(&a).copied()
    }
}

/// A location's value, a stack slot's narrower read of a wider one too.
fn known(env: &Env, l: Loc) -> Option<u64> {
    if let Some(&v) = env.get(&l) {
        return Some(v);
    }
    if let Loc::Stack(o, w) = l {
        return env.iter().find_map(|(k, &v)| match *k {
            Loc::Stack(o2, w2) if o2 == o && w2 >= w => Some(mask(v, w)),
            _ => None,
        });
    }
    None
}

fn forget(env: &mut Env, l: Loc) {
    env.remove(&l);
    if let Loc::Stack(o, w) = l {
        env.retain(|k, _| match *k {
            Loc::Stack(o2, w2) => o2 + w2 as i64 <= o || o + w as i64 <= o2,
            _ => true,
        });
    }
}

/// The constants the procedure compares with or adds (a jump table's
/// base, `msg - 0x111`), as values a message or command may have.
fn constants(f: &Func, wparam: u32) -> HashSet<u64> {
    // (Not those `wparam` is compared with: `wparam != 0xf100`.)
    let wp_loc = f.params.get(wparam as usize).map(|p| p.0);
    let of_wparam = |e: &Expr| {
        let mut yes = false;
        e.walk(&mut |x| match x {
            Expr::Param(i, _) if *i == wparam => yes = true,
            Expr::Loc(l) if Some(*l) == wp_loc => yes = true,
            Expr::Loc(Loc::Stack(o, _)) | Expr::StackAddr(o)
                if matches!(wp_loc, Some(Loc::Stack(p, _)) if p == *o) =>
            {
                yes = true
            }
            _ => {}
        });
        yes
    };
    let mut out = HashSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Cmp(_, a, c, w) => {
                        for (side, other) in [(a, c), (c, a)] {
                            if let Expr::Const(v, _) = **side
                                && !of_wparam(other)
                            {
                                out.insert(mask(v, *w));
                                out.insert(mask(v.wrapping_add(1), *w));
                            }
                        }
                    }
                    Expr::Bin(BinOp::Add | BinOp::Sub, a, c, w) if !of_wparam(a) => {
                        if let Expr::Const(v, _) = **c {
                            let base = if matches!(x, Expr::Bin(BinOp::Add, ..)) {
                                mask(v.wrapping_neg(), *w)
                            } else {
                                mask(v, *w)
                            };
                            // A table from there: its first entries.
                            if base < 0x10000 {
                                for k in 0..64 {
                                    out.insert(base + k);
                                }
                            }
                        }
                    }
                    _ => {}
                });
            }
        }
    }
    let _ = CmpOp::Eq;
    out
}

/// The addresses of some blocks' statements (not their jumps and tests,
/// which print as the `if` or `switch` they belong to).
fn addrs_of(f: &Func, blocks: &HashSet<usize>) -> Vec<u64> {
    // (Nor its returns, whose epilogue the compiler shares between them,
    // unless that is all it has.)
    let pick = |returns: bool| -> Vec<u64> {
        blocks
            .iter()
            .flat_map(|&b| {
                f.blocks[b]
                    .stmts
                    .iter()
                    .filter(move |s| match s.kind {
                        StmtKind::Branch(..)
                        | StmtKind::IndirectJump(..)
                        | StmtKind::Jump(_)
                        | StmtKind::Nop => false,
                        StmtKind::Return(_) => returns,
                        _ => true,
                    })
                    .flat_map(|s| s.addrs.iter().copied())
            })
            .collect()
    };
    let mut v = pick(false);
    if v.is_empty() {
        v = pick(true);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Blocks any of `runs` reaches: what values compared with nothing run
/// (the default procedure, the epilogue, the range tests on the way).
fn common(runs: &[HashSet<usize>]) -> HashSet<usize> {
    runs.iter().flatten().copied().collect()
}

/// Each message's (and `WM_COMMAND`'s commands') own code. `msg` and
/// `wparam` are the parameters' numbers; `ids` the command ids the
/// binary's resources have (menu items, dialog controls).
pub fn handlers(
    f: &Func,
    msg: u32,
    wparam: u32,
    ids: &[u64],
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    callee_name: &dyn Fn(&super::ir::Callee) -> Option<String>,
) -> Vec<Handler> {
    if crate::switches::on("KIRE_DISPATCH_OFF") || f.blocks.is_empty() || f.blocks.len() > 4000 {
        return Vec::new();
    }
    let run = Run {
        f,
        by_start: f
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, i))
            .collect(),
        read,
        msg,
        wparam,
    };
    let consts = constants(f, wparam);
    // Messages: the system's (below WM_USER) and those compared with.
    let mut msgs: Vec<u64> = (0..0x400).collect();
    msgs.extend(
        consts
            .iter()
            .copied()
            // (Not 0xffff: a 16-bit -1, what a word is tested against,
            // no message anyone sends.)
            .filter(|&c| (0x400..0xffff).contains(&c)),
    );
    msgs.sort_unstable();
    msgs.dedup();
    // (`wparam` not known: a message's code tests it, a key's code, a
    // command's id.)
    let reached: Vec<(u64, HashSet<usize>)> = msgs
        .iter()
        .map(|&m| (m, run.reach(&[(run.msg, m)])))
        .collect();
    let compared: HashSet<u64> = consts;
    let baseline: Vec<HashSet<usize>> = reached
        .iter()
        .filter(|(m, _)| !compared.contains(m))
        .map(|(_, r)| r.clone())
        .collect();
    if baseline.is_empty() {
        return Vec::new();
    }
    let usual = common(&baseline);
    let mut own_of: Vec<(u64, Option<u64>, HashSet<usize>)> = Vec::new();
    // (A message compared with that takes a way of its own through code
    // others run too, as `WM_INITDIALOG` skipping what sets the result
    // to FALSE: handled, with no code of its own.)
    let mut bare: Vec<u64> = Vec::new();
    for (m, r) in &reached {
        let own: HashSet<usize> = r.difference(&usual).copied().collect();
        if !own.is_empty() {
            own_of.push((*m, None, own));
        } else if compared.contains(m)
            && *m < 0x400
            && super::consts::named("window_message", *m, 4, super::consts::Platform::Windows)
                .is_some()
            && !baseline.iter().any(|b| b == r)
        {
            bare.push(*m);
        }
    }
    // What `wparam` picks within a message (WM_COMMAND's command ids, the
    // keys of WM_KEYDOWN, ...), where the message has code of its own:
    // each value's out of the message's.
    let compared_wp = compared_constants(f);
    for &(m, lo, hi, extra) in SUBS {
        let Some(k) = own_of.iter().position(|h| h.0 == m && h.1.is_none()) else {
            continue;
        };
        let mut vals: Vec<u64> = if extra { ids.to_vec() } else { Vec::new() };
        vals.extend(
            compared_wp
                .iter()
                .copied()
                .filter(|&c| (lo..=hi).contains(&c)),
        );
        vals.sort_unstable();
        vals.dedup();
        if vals.is_empty() {
            continue;
        }
        let set: HashSet<u64> = vals.iter().copied().collect();
        // Values nothing is about, for what any of them does.
        let others: Vec<u64> = (0..64u64)
            .map(|k| lo + (0x9000 + 0x13 * k) % (hi - lo + 1))
            .filter(|c| !set.contains(c))
            .collect();
        let base_runs: Vec<HashSet<usize>> = others
            .iter()
            .map(|&c| run.reach(&[(run.msg, m), (run.wparam, c)]))
            .collect();
        let usual_sub = common(&base_runs);
        let mut taken: HashSet<usize> = HashSet::new();
        for c in vals {
            let r = run.reach(&[(run.msg, m), (run.wparam, c)]);
            let own: HashSet<usize> = r.difference(&usual_sub).copied().collect();
            if !own.is_empty() {
                taken.extend(own.iter().copied());
                own_of.push((m, Some(c), own));
            }
        }
        own_of[k].2.retain(|b| !taken.contains(b));
        // (All of its code a value's: still listed, with them under it.)
        if own_of[k].2.is_empty() {
            bare.push(m);
        }
    }
    let mut out: Vec<Handler> = own_of
        .into_iter()
        .filter(|h| !h.2.is_empty())
        .map(|(msg, cmd, own)| Handler {
            msg,
            cmd,
            addrs: addrs_of(f, &own),
            calls: Vec::new(),
        })
        .collect();
    out.extend(bare.into_iter().map(|msg| Handler {
        msg,
        cmd: None,
        addrs: Vec::new(),
        calls: Vec::new(),
    }));
    // What most handled messages run (a common prologue and epilogue the
    // default doesn't take: Access's window procedures), by address (the
    // compiler's shared code may be copied into each): by itself, as
    // message u64::MAX, not in each.
    // (Counted over the messages' different codes: a table's fifty
    // entries for one `break` count once.)
    let mut codes: Vec<&Vec<u64>> = out
        .iter()
        .filter(|h| h.cmd.is_none())
        .map(|h| &h.addrs)
        .collect();
    codes.sort();
    codes.dedup();
    if codes.len() >= 8 {
        let mut count: HashMap<u64, usize> = HashMap::new();
        for c in &codes {
            for &a in c.iter() {
                *count.entry(a).or_default() += 1;
            }
        }
        let n = codes.len();
        let shared: HashSet<u64> = count
            .into_iter()
            .filter(|&(_, c)| 2 * c > n)
            .map(|(a, _)| a)
            .collect();
        if !shared.is_empty() {
            // (A message that runs only that keeps it: it is its code.)
            for h in out.iter_mut() {
                let rest: Vec<u64> = h
                    .addrs
                    .iter()
                    .copied()
                    .filter(|a| !shared.contains(a))
                    .collect();
                if !rest.is_empty() {
                    h.addrs = rest;
                }
            }
            let mut all: Vec<u64> = shared.into_iter().collect();
            all.sort_unstable();
            out.push(Handler {
                msg: u64::MAX,
                cmd: None,
                addrs: all,
                calls: Vec::new(),
            });
        }
    }
    // The calls of each one's code (by the call's address: the code the
    // compiler shares may be copied into several places).
    // (A call folded into another's arguments or an assignment, as C
    // writes it: `CloseHandle(CreateThread(...))`, `dc = BeginPaint(...)`,
    // in the order it runs: the inner ones first.)
    let mut calls_at: Vec<(u64, usize, String)> = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            let Some(&a) = s.addrs.iter().max() else {
                continue;
            };
            let mut names: Vec<String> = Vec::new();
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, _) = x
                        && let Some(n) = callee_name(c)
                    {
                        names.push(n);
                    }
                });
            }
            // (`walk` goes from the outside in: the inner calls run first.)
            names.reverse();
            if let StmtKind::Call { callee, .. } = &s.kind
                && let Some(n) = callee_name(callee)
            {
                names.push(n);
            }
            for (k, n) in names.into_iter().enumerate() {
                calls_at.push((a, k, n));
            }
        }
    }
    calls_at.sort();
    calls_at.dedup();
    for h in out.iter_mut() {
        let set: HashSet<u64> = h.addrs.iter().copied().collect();
        for (a, _, n) in &calls_at {
            if set.contains(a) && !h.calls.contains(n) {
                h.calls.push(n.clone());
            }
        }
    }
    out
}

/// The constants compared with (not those added).
fn compared_constants(f: &Func) -> HashSet<u64> {
    let mut out = HashSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Cmp(_, a, c, w) = x {
                        for side in [a, c] {
                            if let Expr::Const(v, _) = **side {
                                out.insert(mask(v, *w));
                            }
                        }
                    }
                    if let Expr::Bin(BinOp::Add | BinOp::Sub, _, c, w) = x
                        && let Expr::Const(v, _) = **c
                    {
                        let base = if matches!(x, Expr::Bin(BinOp::Add, ..)) {
                            mask(v.wrapping_neg(), *w)
                        } else {
                            mask(v, *w)
                        };
                        if base < 0x10000 {
                            for k in 0..64 {
                                out.insert(base + k);
                            }
                        }
                    }
                });
            }
        }
    }
    out
}
