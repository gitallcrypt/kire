//! Tests of a value by a chain of subtractions: MSVC's way with a sparse
//! `switch` (a window or dialog procedure's message):
//!
//! ```text
//! mov eax, msg; sub eax, 0x86; je A; sub eax, 0x8a; je B; dec eax; jne C
//! ```
//!
//! read as `eax = msg - 134; if (eax != 0) { eax -= 138; if (eax == 0)`
//! where `msg == WM_NCACTIVATE`, `msg == WM_INITDIALOG`, `msg ==
//! WM_COMMAND` is meant. Where a variable holds such a value (`x + K`)
//! and is only compared with constants and taken on down the chain, the
//! comparisons are of `x` (`x == v - K`) and the variable goes.

use std::collections::HashMap;

use super::ir::{BinOp, CmpOp, Expr, Loc, StmtKind, mask};
use super::passes::Func;

/// What a variable holds: `base + k` (at width `w`).
#[derive(Clone, PartialEq)]
struct Held {
    base: Expr,
    k: u64,
    w: u8,
}

fn variable(l: &Loc) -> bool {
    matches!(l, Loc::Reg(_) | Loc::Web(..))
}

/// `l = base + k` or `l = l + k` (`l` holding something already), as
/// what `l` holds after.
fn chain_step(
    l: Loc,
    e: &Expr,
    known: &HashMap<Loc, Held>,
    copies: &HashMap<Loc, Loc>,
) -> Option<Held> {
    let (op, a, c, w) = match e {
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, c, w) => (*op, a, c, *w),
        _ => return None,
    };
    let Expr::Const(c, _) = **c else {
        return None;
    };
    let c = if op == BinOp::Sub {
        mask(c.wrapping_neg(), w)
    } else {
        mask(c, w)
    };
    match &**a {
        Expr::Loc(x) if *x == l => match known.get(&l) {
            Some(h) => (h.w == w).then(|| Held {
                base: h.base.clone(),
                k: mask(h.k.wrapping_add(c), w),
                w,
            }),
            // (A value it holds that another variable keeps a copy of
            // (`result = eax; eax -= 2052`): that copy's, taken on.)
            None if c != 0 && !crate::switches::on("KIRE_CHAIN_COPIES_OFF") => {
                copies.get(&l).map(|v| Held {
                    base: Expr::Loc(*v),
                    k: c,
                    w,
                })
            }
            None => None,
        },
        // A value of parameters as they came in and variables (that
        // aren't changed while this holds: see `kill`), with nothing read
        // from memory: `(uint16_t)wparam - 1`.
        b if c != 0 && stable(b, l) => Some(Held {
            base: b.clone(),
            k: c,
            w,
        }),
        _ => None,
    }
}

/// Whether `e` reads a stack slot.
fn reads_stack(e: &Expr) -> bool {
    let mut any = false;
    e.walk(&mut |x| any |= matches!(x, Expr::Loc(Loc::Stack(..))));
    any
}

/// Whether `e` is made of parameters, variables other than `l`, constants
/// and arithmetic on them (nothing read from memory, no call).
fn stable(e: &Expr, l: Loc) -> bool {
    let mut ok = true;
    let mut any = false;
    e.walk(&mut |x| match x {
        Expr::Param(..) => any = true,
        Expr::Loc(v) if variable(v) && *v != l => any = true,
        // (A stack slot, a parameter's: forgotten at the next store or
        // call, which may write it through its address.)
        Expr::Loc(Loc::Stack(..)) => any = true,
        Expr::Const(..)
        | Expr::Trunc(..)
        | Expr::Zext(..)
        | Expr::Sext(..)
        | Expr::Bin(..)
        | Expr::Neg(..)
        | Expr::Not(..) => {}
        _ => ok = false,
    });
    ok && any
}

/// Comparisons of a held variable with a constant, rewritten as of its
/// base; how many, by variable.
fn rewrite(e: Expr, known: &HashMap<Loc, Held>, n: &mut HashMap<Loc, usize>) -> Expr {
    e.map(&mut |x| match x {
        Expr::Cmp(op @ (CmpOp::Eq | CmpOp::Ne), a, b, w) => match (&*a, &*b) {
            (Expr::Loc(l), Expr::Const(v, cw))
                if let Some(h) = known.get(l).filter(|h| h.w == w && *cw == w) =>
            {
                *n.entry(*l).or_default() += 1;
                Expr::Cmp(
                    op,
                    Box::new(h.base.clone()),
                    Box::new(Expr::Const(mask(v.wrapping_sub(h.k), w), w)),
                    w,
                )
            }
            _ => Expr::Cmp(op, a, b, w),
        },
        other => other,
    })
}

/// Forget what is held where a statement writes the variable or its base.
fn kill(known: &mut HashMap<Loc, Held>, defs: &[Loc]) {
    known.retain(|l, h| !defs.contains(l) && !defs.iter().any(|d| h.base.count_loc(*d) > 0));
}

/// Track `v = l` copies (l's value kept in v), forgetting those whose
/// either side a statement writes.
fn track_copies(copies: &mut HashMap<Loc, Loc>, kind: &StmtKind, defs: &[Loc]) {
    copies.retain(|l, v| !defs.contains(l) && !defs.contains(v));
    if let StmtKind::Assign(v, Expr::Loc(l)) = kind
        && variable(v)
        && variable(l)
        && v != l
    {
        copies.insert(*l, *v);
    }
}

/// The pass. Whether it changed anything.
pub fn subtraction_chains(f: &mut Func) -> bool {
    if crate::switches::on("KIRE_SUBTRACTION_CHAINS_OFF") || f.blocks.is_empty() {
        return false;
    }
    // Blocks in an order where a block's only predecessor comes first.
    let n = f.blocks.len();
    let mut order = Vec::with_capacity(n);
    let mut seen = vec![false; n];
    let mut stack = vec![0usize];
    while let Some(b) = stack.pop() {
        if b >= n || seen[b] {
            continue;
        }
        seen[b] = true;
        order.push(b);
        for &s in f.blocks[b].succs.iter().rev() {
            stack.push(s);
        }
    }
    // First, without changing anything: what each variable's uses would
    // become, so only variables all of whose uses go are rewritten.
    let mut out: Vec<Option<HashMap<Loc, Held>>> = vec![None; n];
    // Per variable: uses rewritten, uses taking the chain on, and the
    // statements making it (block, index).
    let mut rewritten: HashMap<Loc, usize> = HashMap::new();
    let mut stepped: HashMap<Loc, usize> = HashMap::new();
    let mut steps: HashMap<Loc, Vec<(usize, usize)>> = HashMap::new();
    let mut ins: Vec<HashMap<Loc, Held>> = vec![HashMap::new(); n];
    let mut out_copies: Vec<Option<HashMap<Loc, Loc>>> = vec![None; n];
    let mut ins_copies: Vec<HashMap<Loc, Loc>> = vec![HashMap::new(); n];
    // Uses of each variable while it holds a chain's value (or by a step),
    // and the others, by place (block, index).
    let mut held_uses: HashMap<Loc, usize> = HashMap::new();
    let mut other_uses: HashMap<Loc, Vec<(usize, usize)>> = HashMap::new();
    for &b in &order {
        let (mut known, mut copies) = match f.blocks[b].preds.as_slice() {
            [p] => (
                out[*p].clone().unwrap_or_default(),
                out_copies[*p].clone().unwrap_or_default(),
            ),
            _ => (HashMap::new(), HashMap::new()),
        };
        ins[b] = known.clone();
        ins_copies[b] = copies.clone();
        for (si, s) in f.blocks[b].stmts.iter().enumerate() {
            if !known.is_empty() {
                for e in s.exprs() {
                    let _ = rewrite(e.clone(), &known, &mut rewritten);
                }
            }
            let step = match &s.kind {
                StmtKind::Assign(l, e) if variable(l) => chain_step(*l, e, &known, &copies),
                _ => None,
            };
            for u in s.uses() {
                if known.contains_key(&u)
                    || matches!((&step, &s.kind), (Some(_), StmtKind::Assign(l, _)) if *l == u)
                {
                    *held_uses.entry(u).or_default() += 1;
                } else {
                    other_uses.entry(u).or_default().push((b, si));
                }
            }
            if let (Some(h), StmtKind::Assign(l, e)) = (&step, &s.kind) {
                if e.count_loc(*l) > 0 {
                    *stepped.entry(*l).or_default() += 1;
                }
                steps.entry(*l).or_default().push((b, si));
                let l = *l;
                kill(&mut known, &[l]);
                known.insert(l, h.clone());
                copies.retain(|x, v| *x != l && *v != l);
            } else {
                kill(&mut known, &s.defs());
                track_copies(&mut copies, &s.kind, &s.defs());
                if s.is_barrier() {
                    known.retain(|_, h| !reads_stack(&h.base));
                }
            }
        }
        out[b] = Some(known);
        out_copies[b] = Some(copies);
    }
    // Where each step's value may go: the blocks after a step's.
    let reach_from = |starts: &[(usize, usize)]| -> Vec<bool> {
        let mut seen = vec![false; n];
        let mut work: Vec<usize> = starts
            .iter()
            .flat_map(|&(b, _)| f.blocks[b].succs.iter().copied())
            .collect();
        while let Some(x) = work.pop() {
            if x >= n || seen[x] {
                continue;
            }
            seen[x] = true;
            work.extend(f.blocks[x].succs.iter().copied());
        }
        seen
    };
    // The variables whose every use is a comparison rewritten or the
    // chain going on.
    // (Its uses where it holds no chain's value: before any step, which
    // dropping the steps leaves alone; none a step's value reaches.)
    let gone: Vec<Loc> = steps
        .iter()
        .filter(|(l, at)| {
            let r = rewritten.get(l).copied().unwrap_or(0);
            if r == 0
                || held_uses.get(l).copied().unwrap_or(0)
                    != r + stepped.get(l).copied().unwrap_or(0)
            {
                return false;
            }
            let reach = reach_from(at);
            other_uses
                .get(l)
                .into_iter()
                .flatten()
                .all(|&(b, si)| !reach[b] && !at.iter().any(|&(sb, ssi)| sb == b && ssi < si))
        })
        .map(|(l, _)| *l)
        .collect();
    if gone.is_empty() {
        return false;
    }
    // Then the rewrite, block by block as before, of those variables only.
    for &b in &order {
        let mut known: HashMap<Loc, Held> = ins[b]
            .iter()
            .filter(|(l, _)| gone.contains(l))
            .map(|(l, h)| (*l, h.clone()))
            .collect();
        let mut copies = ins_copies[b].clone();
        for si in 0..f.blocks[b].stmts.len() {
            let s = &mut f.blocks[b].stmts[si];
            if !known.is_empty() {
                let mut k = HashMap::new();
                s.map_exprs(&mut |e| rewrite(e, &known, &mut k));
            }
            let step = match &s.kind {
                StmtKind::Assign(l, e) if gone.contains(l) => chain_step(*l, e, &known, &copies),
                _ => None,
            };
            if let (Some(h), StmtKind::Assign(l, _)) = (step, &s.kind) {
                let l = *l;
                kill(&mut known, &[l]);
                known.insert(l, h);
                copies.retain(|x, v| *x != l && *v != l);
                s.kind = StmtKind::Nop;
            } else {
                let defs = s.defs();
                kill(&mut known, &defs);
                track_copies(&mut copies, &s.kind, &defs);
                if s.is_barrier() {
                    known.retain(|_, h| !reads_stack(&h.base));
                }
            }
        }
    }
    true
}
