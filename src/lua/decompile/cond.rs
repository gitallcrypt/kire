//! Boolean condition graph (`a and b or c`) and conditional-value tree recovery.

use std::collections::{HashMap, HashSet};

use super::super::bytecode::{self, Insn, Op};
use super::super::{LuaProto, LuaVersion};
use super::emit::{EmitBuf, NO_NAMES, ProtoView, RegState, decode_cond, emit_range, read_later, read_reg};
use super::{
    ATOM_PREC, UNARY_PREC, bin_prec, binop, expr_prec, label_wanted, local_name_at, top_words,
    unop,
};

pub(super) struct CondEnv<'a> {
    pub proto: &'a LuaProto,
    pub version: LuaVersion,
    pub insns: &'a [Insn],
    pub materialized: &'a HashSet<u8>,
    pub declared: &'a HashSet<String>,
}

// ---------------------------------------------------------------------------
// Conditions of several tests (`a and b or c`)
// ---------------------------------------------------------------------------

/// A condition built from tests: each test's "enter" condition (what
/// `decode_cond` gives: its `JMP` not taken), joined.
#[derive(Clone, Debug)]
pub(super) enum Cond {
    Atom(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    Const(bool),
}

/// A condition's text negated: `not x` -> `x`, `a == b` -> `a ~= b`, the
/// rest `not (...)`.
pub(super) fn negate_text(s: &str) -> String {
    if let Some(words) = top_words(s) {
        // One `==` or `~=` at the top (`b + 5 ~= b`): the other.
        let cmps: Vec<&&str> = words.iter().filter(|w| bin_prec(w) == Some(3)).collect();
        if expr_prec(s) == 3
            && cmps.len() == 1
            && (*cmps[0] == "==" || *cmps[0] == "~=")
        {
            let at = cmps[0].as_ptr() as usize - s.as_ptr() as usize;
            let op = if *cmps[0] == "==" { "~=" } else { "==" };
            return format!("{}{op}{}", &s[..at], &s[at + 2..]);
        }
        if words.first() == Some(&"not") && expr_prec(s) == UNARY_PREC {
            let rest = s["not ".len()..].trim_start();
            // `not (a < b)` -> `a < b`; `not x` -> `x`.
            if rest.starts_with('(') && rest.ends_with(')') && top_words(&rest[1..rest.len() - 1]).is_some() {
                let inner = &rest[1..rest.len() - 1];
                if balanced(inner) {
                    return inner.to_string();
                }
            }
            return rest.to_string();
        }
    }
    unop("not ", s)
}

/// Whether `s`'s brackets pair up on their own (so `(s)`'s outer pair is
/// one).
pub(super) fn balanced(s: &str) -> bool {
    let mut depth = 0i32;
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' | b'\'' => {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    depth == 0
}

impl Cond {
    fn not(self) -> Cond {
        match self {
            Cond::Const(b) => Cond::Const(!b),
            Cond::Not(c) => *c,
            Cond::And(a, b) => Cond::Or(Box::new(a.not()), Box::new(b.not())),
            Cond::Or(a, b) => Cond::And(Box::new(a.not()), Box::new(b.not())),
            c => Cond::Not(Box::new(c)),
        }
    }

    pub(super) fn text(&self) -> String {
        match self {
            Cond::Atom(s) => s.clone(),
            Cond::Not(c) => negate_text(&c.text()),
            Cond::And(a, b) => binop(&a.text(), "and", &b.text()),
            Cond::Or(a, b) => binop(&a.text(), "or", &b.text()),
            Cond::Const(b) => b.to_string(),
        }
    }
}

/// One test of a condition: the instructions from `start` to `test` work
/// out its operands, `test` and the `JMP` after it decide.
struct CondNode {
    start: usize,
    test: usize,
    taken: usize,
}

/// The instructions a condition's operands may take (they write registers
/// only, nothing a statement shows).
pub(super) fn is_operand_insn(i: &Insn, version: LuaVersion) -> bool {
    matches!(
        i.op,
        Op::Move
            | Op::LoadI
            | Op::LoadF
            | Op::LoadK
            | Op::LoadNil
            | Op::GetUpval
            | Op::GetTabUp
            | Op::GetTable
            | Op::GetI
            | Op::GetField
            | Op::GetGlobal
            | Op::Self_
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Mod
            | Op::Pow
            | Op::Div
            | Op::IDiv
            | Op::BAnd
            | Op::BOr
            | Op::BXor
            | Op::Shl
            | Op::Shr
            | Op::AddI
            | Op::ShrI
            | Op::ShlI
            | Op::AddK
            | Op::SubK
            | Op::MulK
            | Op::ModK
            | Op::PowK
            | Op::DivK
            | Op::IDivK
            | Op::BAndK
            | Op::BOrK
            | Op::BXorK
            | Op::Unm
            | Op::BNot
            | Op::Not
            | Op::Len
            | Op::Concat
            | Op::MmBin
            | Op::MmBinI
            | Op::MmBinK
            // (An empty table, `type{}`; 5.4's `EXTRAARG` after it.)
            | Op::NewTable
            | Op::ExtraArg
    ) || (i.op == Op::Call && matches!(i.c, 0 | 2))
        || (i.op == Op::LoadBool && i.c == 0 && version != LuaVersion::V54)
        || (matches!(i.op, Op::LoadTrue | Op::LoadFalse) && version == LuaVersion::V54)
}

/// What a condition of several tests leads to.
pub(super) enum CondUse {
    /// `if`/`while`: the body starts at `body`, the rest at `other`.
    Branch { body: usize, other: usize },
    /// A value: `reg` gets `false` at `at` and `true` at `at + 1`
    /// (`LFALSESKIP`/`LOADTRUE`, or `LOADBOOL r 0 1`/`LOADBOOL r 1 0`).
    Value { reg: u8, at: usize },
}

pub(super) struct Condition {
    /// To the body (`Branch`) or to `true` (`Value`).
    pub(super) cond: Cond,
    /// To `other` (`Branch`) or to `false` (`Value`).
    pub(super) cond_other: Cond,
    pub(super) used: CondUse,
    /// The nodes' operands worked out (temporaries).
    pub(super) regs: HashMap<u8, RegState>,
}

/// The tests from `pc` on that form one condition (`a and b or c`), and
/// what it leads to; the longest that holds together. A single test is
/// one too (its body right after its `JMP`).
pub(super) fn condition_at(
    env: &CondEnv,
    pc: usize,
    end: usize,
    regs: &HashMap<u8, RegState>,
) -> Option<Condition> {
    let CondEnv {
        proto,
        version,
        insns,
        materialized,
        declared,
    } = *env;
    // The candidates: tests one after another, each perhaps after
    // instructions that work out its operands.
    let mut nodes: Vec<CondNode> = Vec::new();
    let mut start = pc;
    loop {
        let mut q = start;
        while q < end && q - start < 24 {
            if is_operand_insn(&insns[q], version) || (!nodes.is_empty() && insns[q].op == Op::Closure) {
                // (An operand given to a named local is a statement; a
                // metamethod's fallback names its operand, writes nothing.)
                if !matches!(insns[q].op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg)
                    && local_name_at(proto, insns[q].a, q + 1).is_some()
                {
                    break;
                }
                q += 1;
                continue;
            }
            // Inline 3-insn `and`/`or` operand value: `TEST/TESTSET r; JMP +1; rhs -> r`.
            if !nodes.is_empty()
                && q + 2 < end
                && matches!(insns[q].op, Op::Test | Op::TestSet)
                && insns[q + 1].op == Op::Jmp
                && bytecode::jump_target(&insns[q + 1], version) == Some(q + 3)
                && is_operand_insn(&insns[q + 2], version)
                && insns[q + 2].a == insns[q].a
            {
                q += 3;
                continue;
            }
            // Inline 4-insn boolean operand value (e.g. `(b < a) ~= true`, `a[2 < 1] == 10`):
            // `cmp; JMP +1; LOADBOOL/LFALSESKIP; LOADBOOL/LOADTRUE` followed by an operand/test.
            if !nodes.is_empty()
                && q + 4 < end
                && matches!(
                    insns[q].op,
                    Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test
                )
                && insns[q + 1].op == Op::Jmp
                && bytecode::jump_target(&insns[q + 1], version) == Some(q + 3)
                && (insns[q + 2].op == Op::LFalseSkip || (insns[q + 2].op == Op::LoadBool && insns[q + 2].b == 0 && insns[q + 2].c != 0))
                && (insns[q + 3].op == Op::LoadTrue || (insns[q + 3].op == Op::LoadBool && insns[q + 3].b != 0 && insns[q + 3].c == 0))
                && insns[q + 2].a == insns[q + 3].a
                && matches!(
                    insns[q + 4].op,
                    Op::Eq | Op::EqK | Op::EqI | Op::Lt | Op::Le | Op::Not | Op::GetTable | Op::GetField | Op::GetI
                )
            {
                q += 4;
                continue;
            }
            // Inline 6-insn `(cmp and/or K)` operand value (e.g. `(2 < 3 and 4) == 4` in Lua 5.1):
            // `cmp; JMP +2; LOADK/operand; JMP +2; LOADBOOL(0,1); LOADBOOL(1,0)` followed by cmp.
            if !nodes.is_empty()
                && q + 6 < end
                && matches!(insns[q].op, Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI)
                && insns[q + 1].op == Op::Jmp
                && bytecode::jump_target(&insns[q + 1], version) == Some(q + 4)
                && is_operand_insn(&insns[q + 2], version)
                && insns[q + 3].op == Op::Jmp
                && bytecode::jump_target(&insns[q + 3], version) == Some(q + 6)
                && (insns[q + 4].op == Op::LFalseSkip || (insns[q + 4].op == Op::LoadBool && insns[q + 4].b == 0 && insns[q + 4].c != 0))
                && (insns[q + 5].op == Op::LoadTrue || (insns[q + 5].op == Op::LoadBool && insns[q + 5].b != 0 && insns[q + 5].c == 0))
                && insns[q + 4].a == insns[q + 5].a
                && matches!(
                    insns[q + 6].op,
                    Op::Eq | Op::EqK | Op::EqI | Op::Lt | Op::Le | Op::Not | Op::GetTable | Op::GetField | Op::GetI
                )
            {
                q += 6;
                continue;
            }
            // Inline 3-insn `cmp; JMP +1; rhs` (e.g. `(2 < 3 and 4) == 4` in Lua 5.1).
            if !nodes.is_empty()
                && q + 3 < end
                && matches!(insns[q].op, Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI)
                && insns[q + 1].op == Op::Jmp
                && bytecode::jump_target(&insns[q + 1], version) == Some(q + 3)
                && is_operand_insn(&insns[q + 2], version)
                && matches!(insns[q + 3].op, Op::Eq | Op::EqK | Op::EqI | Op::Lt | Op::Le | Op::Not | Op::GetTable | Op::Add | Op::Sub)
            {
                q += 3;
                continue;
            }
            break;
        }
        if q + 1 >= end
            || insns[q + 1].op != Op::Jmp
            || !matches!(
                insns[q].op,
                Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test
            )
        {
            break;
        }
        let Some(taken) = bytecode::jump_target(&insns[q + 1], version) else {
            break;
        };
        nodes.push(CondNode { start, test: q, taken });
        start = q + 2;
        if nodes.len() >= 64 {
            break;
        }
    }
    if nodes.is_empty() || nodes[0].test != pc {
        return None;
    }
    // The longest run of them that leads to exactly two places.
    for k in (1..=nodes.len()).rev() {
        let run = &nodes[..k];
        let fall_last = run[k - 1].test + 2;
        let starts: HashSet<usize> = run[1..].iter().map(|n| n.start).collect();
        let mut exits: Vec<usize> = Vec::new();
        let mut backward = false;
        for (i, n) in run.iter().enumerate() {
            let fall = if i + 1 < k { run[i + 1].start } else { fall_last };
            for t in [fall, n.taken] {
                if starts.contains(&t) {
                    // (Into the condition only forward, to a later test.)
                    backward |= t <= n.test;
                } else if !exits.contains(&t) {
                    exits.push(t);
                }
            }
        }
        if backward || exits.len() != 2 {
            continue;
        }
        // Reject if any proper prefix `run[..m]` reconverges completely at
        // `run[m].start` (every path through `run[..m]` lands at `run[m].start`),
        // meaning `run[..m]` is a separate degenerate expression before `run[m..]`.
        let mut splits = false;
        for m in 1..k {
            let next_start = run[m].start;
            let prefix_reconverges = run[..m].iter().enumerate().all(|(idx, n)| {
                let fall = if idx + 1 < m { run[idx + 1].start } else { next_start };
                let ok_t = |t: usize| t == next_start || (idx + 1..m).any(|p| run[p].start == t);
                ok_t(fall) && ok_t(n.taken)
            });
            if prefix_reconverges {
                splits = true;
                break;
            }
        }
        if splits {
            continue;
        }
        exits.sort_unstable();
        let (lo, hi) = (exits[0], exits[1]);
        // A value: `false` then `true` into one register.
        let is_false = |i: &Insn| match i.op {
            Op::LFalseSkip => true,
            Op::LoadBool => i.b == 0 && i.c != 0,
            _ => false,
        };
        let is_true = |i: &Insn| match i.op {
            Op::LoadTrue => true,
            Op::LoadBool => i.b != 0 && i.c == 0,
            _ => false,
        };
        let used = if hi == lo + 1
            && hi < end
            && is_false(&insns[lo])
            && is_true(&insns[hi])
            && insns[lo].a == insns[hi].a
            && !label_wanted(lo)
            && !label_wanted(hi)
        {
            CondUse::Value { reg: insns[lo].a, at: lo }
        } else if exits.contains(&fall_last) {
            let other = if lo == fall_last { hi } else { lo };
            CondUse::Branch { body: fall_last, other }
        } else {
            continue;
        };
        // The operands of each test after the first, worked out in order;
        // none may write a statement.
        let mut cregs = regs.clone();
        let mut cdecl = declared.clone();
        let mut atoms: Vec<String> = Vec::new();
        let mut ok = true;
        // A value's operands written from its register on are its
        // temporaries (Lua gives an expression's the registers above the
        // locals), though a stripped chunk's reuse of them makes them
        // variables elsewhere.
        let temps = match used {
            CondUse::Value { reg, .. } => run[1..].iter().all(|n| {
                (n.start..n.test).all(|q| {
                    matches!(insns[q].op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg | Op::Jmp | Op::Eq | Op::Lt | Op::Le)
                        || insns[q].a >= reg
                })
            }),
            CondUse::Branch { .. } => false,
        };
        for (i, n) in run.iter().enumerate() {
            if i > 0 {
                if (n.start..=n.test + 1).any(label_wanted) {
                    ok = false;
                    break;
                }
                let mut scratch = Vec::new();
                let was = NO_NAMES.with(|f| f.replace(temps || f.get()));
                emit_range(
                    &ProtoView {
                        proto,
                        version,
                        insns,
                        materialized,
                    },
                    n.start,
                    n.test,
                    None,
                    &mut EmitBuf {
                        proto,
                        regs: &mut cregs,
                        declared: &mut cdecl,
                        out: &mut scratch,
                        indent: "",
                    },
                );
                NO_NAMES.with(|f| f.set(was));
                if !scratch.is_empty() {
                    ok = false;
                    break;
                }
            }
            match decode_cond(proto, version, &insns[n.test], &cregs, n.test) {
                Some(c) => atoms.push(c),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let (to, other) = match used {
            CondUse::Branch { body, other } => (body, other),
            CondUse::Value { at, .. } => (at + 1, at),
        };
        let cond = reach_cond(run, &atoms, 0, fall_last, to, other)?;
        let cond_other = reach_cond(run, &atoms, 0, fall_last, other, to)?;
        return Some(Condition { cond, cond_other, used, regs: cregs });
    }
    None
}

/// The condition under which the tests from `nodes[i]` on lead to `to`
/// rather than `other` (each test's atom holds when its `JMP` isn't taken).
fn reach_cond(nodes: &[CondNode], atoms: &[String], i: usize, fall_last: usize, to: usize, other: usize) -> Option<Cond> {
    let at = |pos: usize| -> Option<Cond> {
        if pos == to {
            Some(Cond::Const(true))
        } else if pos == other {
            Some(Cond::Const(false))
        } else {
            let j = nodes.iter().position(|n| n.start == pos)?;
            if j <= i {
                return None;
            }
            reach_cond(nodes, atoms, j, fall_last, to, other)
        }
    };
    let fall = if i + 1 < nodes.len() { nodes[i + 1].start } else { fall_last };
    let f = at(fall)?;
    let t = at(nodes[i].taken)?;
    let c = Cond::Atom(atoms[i].clone());
    Some(match (f, t) {
        (Cond::Const(true), Cond::Const(false)) => c,
        (Cond::Const(false), Cond::Const(true)) => c.not(),
        (Cond::Const(true), Cond::Const(true)) => Cond::Const(true),
        (Cond::Const(false), Cond::Const(false)) => Cond::Const(false),
        (f, Cond::Const(false)) => Cond::And(Box::new(c), Box::new(f)),
        (Cond::Const(true), t) => Cond::Or(Box::new(c), Box::new(t)),
        (Cond::Const(false), t) => Cond::And(Box::new(c.not()), Box::new(t)),
        (f, Cond::Const(true)) => Cond::Or(Box::new(c.not()), Box::new(f)),
        (f, t) => Cond::Or(
            Box::new(Cond::And(Box::new(c.clone()), Box::new(f))),
            Box::new(Cond::And(Box::new(c.not()), Box::new(t))),
        ),
    })
}

// ---------------------------------------------------------------------------
// Values chosen by tests (`x > 1 and "a" or "b"`, `a or b or c`)
// ---------------------------------------------------------------------------

/// A register's value at the end of a region of tests: on each path, a
/// value, chosen by conditions (each test's condition: its `JMP` not taken).
#[derive(Clone, Debug, PartialEq)]
enum VTree {
    Leaf(String),
    Ite(Cond, Box<VTree>, Box<VTree>),
}

impl PartialEq for Cond {
    fn eq(&self, other: &Cond) -> bool {
        self.text() == other.text()
    }
}

/// Whether `c`'s value is `true` or `false` (a comparison, a `not`, or
/// those joined), so `c and x` is `false` when `c` doesn't hold.
fn is_boolean(c: &Cond) -> bool {
    match c {
        Cond::Atom(s) => {
            let p = expr_prec(s);
            p == 3 || (p == UNARY_PREC && s.starts_with("not ")) || s == "true" || s == "false"
        }
        Cond::Not(_) | Cond::Const(_) => true,
        Cond::And(a, b) | Cond::Or(a, b) => is_boolean(a) && is_boolean(b),
    }
}

/// Whether a value is never `nil` or `false` (a literal, a table, a
/// function).
fn always_truthy(s: &str) -> bool {
    expr_prec(s) == ATOM_PREC
        && (s.starts_with(['"', '{'])
            || s.starts_with(|c: char| c.is_ascii_digit())
            || s == "true"
            || s.starts_with("function"))
}

/// An `Ite` with its condition the plain way round: `not x` becomes `x`
/// with the branches swapped.
fn ite(c: Cond, then: VTree, other: VTree) -> VTree {
    if let Cond::Atom(s) = &c
        && s.starts_with("not ")
        && expr_prec(s) == UNARY_PREC
    {
        return VTree::Ite(Cond::Atom(negate_text(s)), Box::new(other), Box::new(then));
    }
    VTree::Ite(c, Box::new(then), Box::new(other))
}

/// A value tree as one Lua expression, or `None` when `and`/`or` can't say
/// it.
fn vtree_text(t: &VTree) -> Option<String> {
    let (c, a, b) = match t {
        VTree::Leaf(s) => return Some(s.clone()),
        VTree::Ite(c, a, b) => (c, a, b),
    };
    // `c1 ? (c2 ? x : y) : y` is `(c1 and c2) ? x : y`; `c1 ? x : (c2 ? x : y)`
    // is `(c1 or c2) ? x : y`; and the two mirror cases with `c1` negated:
    // `c1 ? (c2 ? x : y) : x` is `(not c1 or c2) ? x : y`;
    // `c1 ? y : (c2 ? x : y)` is `(not c1 and c2) ? x : y`.
    if let VTree::Ite(c2, a2, b2) = &**a {
        if **b2 == **b {
            return vtree_text(&VTree::Ite(
                Cond::And(Box::new(c.clone()), Box::new(c2.clone())),
                a2.clone(),
                b.clone(),
            ));
        }
        if **a2 == **b {
            return vtree_text(&VTree::Ite(
                Cond::Or(Box::new(c.clone().not()), Box::new(c2.clone())),
                a2.clone(),
                b2.clone(),
            ));
        }
    }
    if let VTree::Ite(c2, a2, b2) = &**b {
        if **a2 == **a {
            return vtree_text(&VTree::Ite(
                Cond::Or(Box::new(c.clone()), Box::new(c2.clone())),
                a.clone(),
                b2.clone(),
            ));
        }
        if **b2 == **a {
            return vtree_text(&VTree::Ite(
                Cond::And(Box::new(c.clone().not()), Box::new(c2.clone())),
                a2.clone(),
                b2.clone(),
            ));
        }
    }
    let x = vtree_text(a)?;
    let y = vtree_text(b)?;
    if x == y {
        return Some(x);
    }
    let atom = |c: &Cond| match c {
        Cond::Atom(s) => Some(s.clone()),
        _ => None,
    };
    fn cond_ends_with_or_atom(c: &Cond, name: &str) -> bool {
        match c {
            Cond::Atom(s) => s == name,
            Cond::Or(_, r) => cond_ends_with_or_atom(r, name),
            _ => false,
        }
    }
    fn cond_ends_with_and_atom(c: &Cond, name: &str) -> bool {
        match c {
            Cond::Atom(s) => s == name,
            Cond::And(_, r) => cond_ends_with_and_atom(r, name),
            _ => false,
        }
    }
    // `x ? x : y` is `x or y`; `(c1 and x) ? x : y` is `(c1 and x) or y`.
    // `x ? y : x` is `x and y`; `(c1 or y) ? x : y` is `(c1 or y) and x`.
    if atom(c).as_deref() == Some(x.as_str()) {
        return Some(binop(&x, "or", &y));
    }
    if atom(c).as_deref() == Some(y.as_str()) {
        return Some(binop(&y, "and", &x));
    }
    if cond_ends_with_and_atom(c, &x) {
        return Some(binop(&c.text(), "or", &y));
    }
    if cond_ends_with_or_atom(c, &y) {
        return Some(binop(&c.text(), "and", &x));
    }
    // `(c and x) ? x : y` is `c and x or y`.
    if let Cond::And(c1, c2) = c
        && atom(c2).as_deref() == Some(x.as_str())
    {
        return Some(binop(&binop(&c1.text(), "and", &x), "or", &y));
    }
    // (`not c` is `true` or `false` whatever `c` is; `c` itself only when
    // it is a comparison or such.)
    let not_c = || c.clone().not().text();
    match (x.as_str(), y.as_str()) {
        ("false", "true") => return Some(not_c()),
        (_, "true") => return Some(binop(&not_c(), "or", &x)),
        ("false", _) => return Some(binop(&not_c(), "and", &y)),
        _ => {}
    }
    if is_boolean(c) {
        let t = c.text();
        return Some(match (x.as_str(), y.as_str()) {
            ("true", "false") => t,
            (_, "false") => binop(&t, "and", &x),
            ("true", _) => binop(&t, "or", &y),
            _ if always_truthy(&x) => binop(&binop(&t, "and", &x), "or", &y),
            _ => return None,
        });
    }
    if always_truthy(&x) {
        return Some(binop(&binop(&c.text(), "and", &x), "or", &y));
    }
    None
}

/// The instructions a value chosen by tests may take: tests, jumps,
/// `TESTSET`, `true`/`false` loads, and the operands' (`is_operand_insn`),
/// tables built.
fn is_value_insn(i: &Insn, version: LuaVersion) -> bool {
    is_operand_insn(i, version)
        || matches!(
            i.op,
            Op::Eq
                | Op::Lt
                | Op::Le
                | Op::EqK
                | Op::EqI
                | Op::LtI
                | Op::LeI
                | Op::GtI
                | Op::GeI
                | Op::Test
                | Op::TestSet
                | Op::Jmp
                | Op::LFalseSkip
                | Op::LoadTrue
                | Op::LoadFalse
                | Op::LoadBool
                | Op::NewTable
                | Op::ExtraArg
                | Op::SetList
                | Op::SetField
                | Op::SetI
                | Op::SetTable
        )
}

/// A value chosen by the tests from `pc` (`TEST`, `TESTSET` or a comparison
/// before a `JMP`): the register it ends in, the expression, and where the
/// code goes on.
pub(super) fn value_at(
    env: &CondEnv,
    pc: usize,
    end: usize,
    regs: &HashMap<u8, RegState>,
) -> Option<(u8, String, usize)> {
    let CondEnv {
        proto,
        version,
        insns,
        materialized,
        declared,
    } = *env;
    // The region: from `pc` to the furthest place a jump in it goes.
    let mut hi = pc + 2;
    let mut q = pc;
    while q < hi {
        if q >= end || !is_value_insn(&insns[q], version) {
            return None;
        }
        if insns[q].op == Op::Jmp {
            let t = bytecode::jump_target(&insns[q], version)?;
            if t <= q {
                return None;
            }
            hi = hi.max(t);
        }
        hi = hi.max(q + 1);
        q += 1;
    }
    let p = hi;
    if p > end || p < pc + 3 {
        return None;
    }
    // Its register: the one the last instruction before `p` gives a value,
    // or a `TESTSET` there gives one (`max = c and math.max(max, k) or max`:
    // `TESTSET max r; JMP p`).
    let last = if matches!(insns[p - 1].op, Op::ExtraArg | Op::MmBin | Op::MmBinI | Op::MmBinK) {
        p.checked_sub(2)?
    } else {
        p - 1
    };
    let li = &insns[last];
    let testset_last = li.op == Op::Jmp
        && bytecode::jump_target(li, version) == Some(p)
        && last >= 1
        && insns[last - 1].op == Op::TestSet;
    let reg = if testset_last {
        insns[last - 1].a
    } else if matches!(li.op, Op::Jmp | Op::Test | Op::TestSet | Op::SetList | Op::SetField | Op::SetI | Op::SetTable)
        || bytecode::jump_target(li, version).is_some()
    {
        return None;
    } else {
        li.a
    };
    // (A named local — or in stripped code, any live register `!= reg` read
    // after `p` — written inside `pc..p` means this is a statement block,
    // not a single-value expression for `reg`.)
    for (k, i) in insns.iter().enumerate().take(p).skip(pc) {
        let writes_a = !matches!(
            i.op,
            Op::Jmp
                | Op::ExtraArg
                | Op::Eq
                | Op::Lt
                | Op::Le
                | Op::EqK
                | Op::EqI
                | Op::LtI
                | Op::LeI
                | Op::GtI
                | Op::GeI
                | Op::Test
                | Op::SetList
                | Op::SetField
                | Op::SetI
                | Op::SetTable
                | Op::MmBin
                | Op::MmBinI
                | Op::MmBinK
        );
        if writes_a
            && i.a != reg
            && (local_name_at(proto, i.a, k + 1).is_some()
                || (proto.local_vars.is_empty() && read_later(proto, version, p - 1, i.a)))
        {
            return None;
        }
    }
    if (pc..p).any(label_wanted) {
        return None;
    }
    // Its value before (`(Message or print)(...)`: `Message` was loaded
    // before the test), unless it is a named local (`if c then x = 1 end`
    // stays a statement).
    let named = local_name_at(proto, reg, pc).is_some();
    let testset_to_reg = insns[pc..p].iter().any(|i| i.op == Op::TestSet && i.a == reg);
    let before = if (!named || testset_to_reg) && (regs.contains_key(&reg) || named) {
        Some(read_reg(proto, regs, reg, pc))
    } else {
        None
    };
    let mut budget = 400usize;
    let mut val_mat = materialized.clone();
    val_mat.remove(&reg);
    let tree_env = CondEnv {
        proto,
        version,
        insns,
        materialized: &val_mat,
        declared,
    };
    let tree = value_tree(&tree_env, pc, p, reg, before, regs.clone(), &mut budget)?;
    if !matches!(tree, VTree::Ite(..)) {
        return None;
    }
    Some((reg, vtree_text(&tree)?, p))
}

/// The value `reg` has at `p` on the paths from `pos` (`cur`: its value so
/// far on this path).
fn value_tree(
    env: &CondEnv,
    mut pos: usize,
    p: usize,
    reg: u8,
    mut cur: Option<String>,
    mut regs: HashMap<u8, RegState>,
    budget: &mut usize,
) -> Option<VTree> {
    let CondEnv {
        proto,
        version,
        insns,
        materialized,
        declared,
    } = *env;
    loop {
        *budget = budget.checked_sub(1)?;
        if pos == p {
            return cur.map(VTree::Leaf);
        }
        if pos > p {
            return None;
        }
        let i = &insns[pos];
        let next_jmp = insns.get(pos + 1).filter(|n| n.op == Op::Jmp);
        match i.op {
            Op::Jmp => {
                pos = bytecode::jump_target(i, version)?;
                continue;
            }
            Op::TestSet => {
                if i.a != reg {
                    return None;
                }
                let t = bytecode::jump_target(next_jmp?, version)?;
                let b = read_reg(proto, &regs, i.b as u8, pos);
                // The `JMP` (with `R[A] := R[B]`) is taken when `R[B]`'s
                // truth is `k` (5.4) or `C`.
                let k = if version == LuaVersion::V54 { i.k } else { i.c != 0 };
                let taken = value_tree(env, t, p, reg, Some(b.clone()), regs.clone(), budget)?;
                let fall = value_tree(env, pos + 2, p, reg, cur, regs, budget)?;
                return Some(if k { ite(Cond::Atom(b), taken, fall) } else { ite(Cond::Atom(b), fall, taken) });
            }
            Op::LFalseSkip if i.a == reg => {
                cur = Some("false".into());
                pos += 2;
                continue;
            }
            Op::LoadBool if i.a == reg && version != LuaVersion::V54 => {
                cur = Some(if i.b != 0 { "true" } else { "false" }.into());
                pos += if i.c != 0 { 2 } else { 1 };
                continue;
            }
            Op::LoadTrue if i.a == reg => {
                cur = Some("true".into());
                pos += 1;
                continue;
            }
            Op::LoadFalse if i.a == reg => {
                cur = Some("false".into());
                pos += 1;
                continue;
            }
            _ => {}
        }
        if let Some(j) = next_jmp
            && i.op != Op::TestSet
            && let Some(c) = decode_cond(proto, version, i, &regs, pos)
        {
            let t = bytecode::jump_target(j, version)?;
            let fall = value_tree(env, pos + 2, p, reg, cur.clone(), regs.clone(), budget)?;
            let taken = value_tree(env, t, p, reg, cur, regs, budget)?;
            return Some(ite(Cond::Atom(c), fall, taken));
        }
        // An operand: worked out as the emitter would, writing nothing.
        let mut n = if insns.get(pos + 1).is_some_and(|n| n.op == Op::ExtraArg) { 2 } else { 1 };
        // A call's every value (`C` 0) goes to the call or table after it
        // that takes them all (`B` 0): worked out together, as the
        // emitter knows the stack's top only within one run.
        while insns[pos + n - 1].op == Op::Call && insns[pos + n - 1].c == 0 {
            let k = (pos + n..p).find(|&k| matches!(insns[k].op, Op::Call | Op::SetList) && insns[k].b == 0)?;
            if !(pos + n..k).all(|k| is_operand_insn(&insns[k], version)) || (pos..k).any(|k| insns[k].a == reg) {
                return None;
            }
            n = k + 1 - pos;
        }
        // (The instruction that gives the value: the last, not its `EXTRAARG`.)
        let last = if insns[pos + n - 1].op == Op::ExtraArg { pos + n - 2 } else { pos + n - 1 };
        let i = &insns[last];
        let mut scratch = Vec::new();
        let mut decl = declared.clone();
        let was = NO_NAMES.with(|f| f.replace(true));
        emit_range(
            &ProtoView {
                proto,
                version,
                insns,
                materialized,
            },
            pos,
            pos + n,
            None,
            &mut EmitBuf {
                proto,
                regs: &mut regs,
                declared: &mut decl,
                out: &mut scratch,
                indent: "",
            },
        );
        NO_NAMES.with(|f| f.set(was));
        if !scratch.is_empty() {
            return None;
        }
        if i.a == reg && !matches!(i.op, Op::SetList | Op::SetField | Op::SetI | Op::SetTable) {
            cur = Some(read_reg(proto, &regs, reg, pos + n));
        }
        pos += n;
    }
}

