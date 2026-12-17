//! Register-based Lua 5.1–5.4 bytecode decompiler.
//!
//! Lifts decoded Lua VM instructions into readable Lua source code:
//! - recovers local/parameter/upvalue names (falling back to `a0`/`v0` on stripped chunks)
//! - folds temporary register values into inline expressions (`print(add(10, 32))`)
//! - reconstructs table constructors, method calls (`obj:m(...)`), closures,
//!   numeric & generic `for` loops, `while` loops, and `if`/`elseif`/`else` blocks.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::bytecode::{self, Insn, Op};
use super::{LuaChunk, LuaConst, LuaProto, LuaVersion, is_lua_ident};

/// Decompile an entire Lua chunk (header comment + main body with nested functions).
pub fn decompile_chunk(chunk: &LuaChunk) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "-- Decompiled by Kire ({}{})\n",
        chunk.version.label(),
        if chunk.main.source.is_empty() {
            String::new()
        } else {
            format!(", {}", chunk.main.source)
        }
    ));
    let body = decompile_proto_lines(&chunk.main, chunk.version, "");
    for line in body {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Decompile a single Lua function prototype (used by Kire's DB/viewer).
pub fn decompile_proto(proto: &LuaProto, version: LuaVersion) -> String {
    let mut out = String::new();
    let params = format_params(proto);
    if proto.name == "<main>" {
        out.push_str(&format!("-- <main> ({})\n", version.label()));
        for line in decompile_proto_lines(proto, version, "") {
            out.push_str(&line);
            out.push('\n');
        }
    } else {
        out.push_str(&format!("function {}({params})\n", proto.name));
        for line in decompile_proto_lines(proto, version, "    ") {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("end\n");
    }
    out
}

fn format_params(proto: &LuaProto) -> String {
    let mut ps = Vec::new();
    for i in 0..proto.num_params {
        let name = proto
            .local_vars
            .get(i as usize)
            .filter(|lv| lv.start_pc == 0 && !lv.name.starts_with('('))
            .map(|lv| lv.name.clone())
            .unwrap_or_else(|| format!("a{i}"));
        ps.push(name);
    }
    if proto.is_vararg {
        ps.push("...".into());
    }
    ps.join(", ")
}

/// Map `(reg)` to local variable name active at `pc` (if debug info is present).
fn local_name_at(proto: &LuaProto, reg: u8, pc: usize) -> Option<String> {
    // In Lua debug info, `local_vars` are listed in declaration order; active
    // locals at `pc` occupy consecutive registers starting from 0.
    let mut slot = 0u8;
    for (k, lv) in proto.local_vars.iter().enumerate() {
        if (lv.start_pc as usize) <= pc && pc < (lv.end_pc as usize) {
            if slot == reg {
                if !lv.name.starts_with('(') {
                    return Some(display_name(proto, k));
                }
                return None;
            }
            slot = slot.saturating_add(1);
        }
    }
    None
}

/// Local `k`'s name, made its own when it shadows another of the same name
/// still in scope (`local i` in a `do` block inside one with `local i`):
/// `i_2`, since the text has no `do ... end` to end its scope.
fn display_name(proto: &LuaProto, k: usize) -> String {
    let lv = &proto.local_vars[k];
    let outer = proto.local_vars[..k]
        .iter()
        .filter(|o| o.name == lv.name && o.start_pc <= lv.start_pc && lv.start_pc < o.end_pc)
        .count();
    if outer == 0 {
        lv.name.clone()
    } else {
        format!("{}_{}", lv.name, outer + 1)
    }
}

/// The locals that become active at `pc` (named, not Lua's own), with
/// their registers.
fn locals_starting_at(proto: &LuaProto, pc: usize) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    let mut slot = 0u8;
    for (k, lv) in proto.local_vars.iter().enumerate() {
        if (lv.start_pc as usize) <= pc && pc < (lv.end_pc as usize) {
            if lv.start_pc as usize == pc && !lv.name.starts_with('(') {
                out.push((slot, display_name(proto, k)));
            }
            slot = slot.saturating_add(1);
        }
    }
    out
}

thread_local! {
    /// The names a closure's upvalues have in the function that makes it
    /// (a local there renamed by `display_name`: `b_2`), by the closure's
    /// prototype and upvalue.
    static UPNAMES: std::cell::RefCell<HashMap<(usize, usize), String>> =
        std::cell::RefCell::new(HashMap::new());
}

fn upval_name(proto: &LuaProto, idx: usize) -> String {
    if let Some(n) = UPNAMES.with(|u| u.borrow().get(&(proto as *const LuaProto as usize, idx)).cloned()) {
        return n;
    }
    proto
        .upvalues
        .get(idx)
        .and_then(|u| u.name.clone())
        .unwrap_or_else(|| {
            if idx == 0 {
                "_ENV".into()
            } else {
                format!("upval_{idx}")
            }
        })
}

fn format_index(table: &str, key_const: &LuaConst) -> String {
    if let LuaConst::Str(s) = key_const
        && is_lua_ident(s)
    {
        if table == "_ENV" {
            return s.clone();
        }
        return format!("{}.{s}", prefix_expr(table));
    }
    if table == "_ENV" {
        return format!("_G[{}]", key_const.format_lua());
    }
    format!("{}[{}]", prefix_expr(table), key_const.format_lua())
}

fn format_index_expr(table: &str, key_expr: &str) -> String {
    // Strip quotes if key_expr is a simple string identifier literal
    if let Some(inner) = key_expr.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        && is_lua_ident(inner)
    {
        if table == "_ENV" {
            return inner.to_string();
        }
        return format!("{}.{inner}", prefix_expr(table));
    }
    format!("{}[{key_expr}]", prefix_expr(table))
}

// ---------------------------------------------------------------------------
// Expressions as text: precedence and parentheses
// ---------------------------------------------------------------------------

/// Lua's binary operators and their precedence (higher binds tighter).
fn bin_prec(op: &str) -> Option<u8> {
    Some(match op {
        "or" => 1,
        "and" => 2,
        "<" | ">" | "<=" | ">=" | "~=" | "==" => 3,
        "|" => 4,
        "~" => 5,
        "&" => 6,
        "<<" | ">>" => 7,
        ".." => 9,
        "+" | "-" => 10,
        "*" | "/" | "//" | "%" => 11,
        "^" => 14,
        _ => return None,
    })
}

/// Unary operators (`not`, `-`, `#`, `~`).
const UNARY_PREC: u8 = 12;
/// A name, a call, an index, a literal, a parenthesised expression.
const ATOM_PREC: u8 = 255;

/// The words of `e` outside brackets and string literals (split at spaces
/// and newlines), or `None` for a function literal (`function(...) ... end`,
/// whose body's words aren't its own).
fn top_words(e: &str) -> Option<Vec<&str>> {
    if e.starts_with("function") && e[8..].starts_with(['(', ' ']) {
        return None;
    }
    let b = e.as_bytes();
    let mut words = Vec::new();
    let (mut depth, mut start, mut i) = (0i32, 0usize, 0usize);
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
            b')' | b']' | b'}' => depth -= 1,
            b' ' | b'\n' if depth == 0 => {
                if i > start {
                    words.push(&e[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < e.len() {
        words.push(&e[start..]);
    }
    Some(words)
}

/// The precedence of `e` as printed: that of its loosest operator outside
/// brackets, `UNARY_PREC` for a unary operator's expression, `ATOM_PREC`
/// for the rest.
fn expr_prec(e: &str) -> u8 {
    let Some(words) = top_words(e) else {
        return ATOM_PREC;
    };
    let mut p = ATOM_PREC;
    // Words at odd places after an operand are binary operators; a word
    // that is an operator where an operand is due is unary (`not`).
    let mut want_operand = true;
    for w in &words {
        if want_operand {
            if *w == "not" {
                p = p.min(UNARY_PREC);
                continue;
            }
            want_operand = false;
        } else if let Some(bp) = bin_prec(w) {
            p = p.min(bp);
            want_operand = true;
        }
    }
    if p == ATOM_PREC && e.starts_with(['-', '#', '~']) {
        return UNARY_PREC;
    }
    p
}

/// `e` as an operand of a binary operator of precedence `parent`, on its
/// right side when `right`; `right_assoc` for `..` and `^`.
fn operand(e: &str, parent: u8, right: bool, right_assoc: bool) -> String {
    let p = expr_prec(e);
    if p < parent || (p == parent && right != right_assoc) {
        format!("({e})")
    } else {
        e.to_string()
    }
}

/// `lhs op rhs` with the parentheses Lua's precedence needs.
fn binop(lhs: &str, op: &str, rhs: &str) -> String {
    let Some(p) = bin_prec(op) else {
        return format!("{lhs} {op} {rhs}");
    };
    if op == "and" || op == "or" {
        // (Either side of the same: `a and b and c` either way.)
        return format!("{} {op} {}", operand(lhs, p, false, false), operand(rhs, p, false, false));
    }
    let ra = op == ".." || op == "^";
    format!("{} {op} {}", operand(lhs, p, false, ra), operand(rhs, p, true, ra))
}

/// A unary operator (`"-"`, `"~"`, `"#"`, `"not "`) on `e`.
fn unop(op: &str, e: &str) -> String {
    let first = op.trim_end().chars().next();
    if expr_prec(e) < UNARY_PREC
        || (first == Some('-') && e.starts_with('-'))
        || (first == Some('~') && e.starts_with('~'))
    {
        format!("{op}({e})")
    } else {
        format!("{op}{e}")
    }
}

/// `e` where Lua's grammar wants a prefix expression (a call's function, a
/// table indexed, a method's object): names, indexes, calls and
/// parenthesised expressions stay, the rest (literals, operators, function
/// literals, `...`) get parentheses.
fn prefix_expr(e: &str) -> String {
    let starts_ok = e.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '(');
    let keyword = ["nil", "true", "false", "not", "function"]
        .iter()
        .any(|k| e == *k || e.starts_with(&format!("{k} ")) || e.starts_with(&format!("{k}(")));
    if starts_ok && !keyword && expr_prec(e) == ATOM_PREC {
        e.to_string()
    } else {
        format!("({e})")
    }
}

/// A constant as Lua source of `version`: from 5.3 on a float keeps its
/// decimal point (`3.0` is not the integer `3`), and the smallest integer is
/// written as an expression (its digits alone would read as a float).
fn konst(c: &LuaConst, version: LuaVersion) -> String {
    let modern = matches!(version, LuaVersion::V53 | LuaVersion::V54);
    match c {
        LuaConst::Float(f) if modern && f.is_finite() => {
            if *f == 0.0 && f.is_sign_negative() {
                "-0.0".into()
            } else if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{}.0", *f as i64)
            } else if f.fract() == 0.0 {
                // (`1e16`: Lua reads an exponent as a float.)
                format!("{f:e}")
            } else {
                format!("{f}")
            }
        }
        LuaConst::Float(f) if f.is_nan() => "(0/0)".into(),
        LuaConst::Float(f) if f.is_infinite() => {
            if *f > 0.0 { "(1/0)".into() } else { "(-1/0)".into() }
        }
        LuaConst::Int(i) if *i == i64::MIN => "(-9223372036854775807 - 1)".into(),
        _ => c.format_lua(),
    }
}

/// A function's name as Lua's `function NAME(...)` takes it: names
/// separated by dots, the last perhaps after a colon.
fn is_funcname(name: &str) -> bool {
    let (path, method) = match name.split_once(':') {
        Some((p, m)) => (p, Some(m)),
        None => (name, None),
    };
    path.split('.').all(is_lua_ident) && method.is_none_or(is_lua_ident)
}

// Labels for the `goto`s a function's text has: its first pass notes the
// targets, a second pass writes `::L_n::` there (a stack, one frame per
// function being decompiled; closures are decompiled inside their parent).
struct LabelFrame {
    wanted: HashSet<usize>,
    used: HashSet<usize>,
    written: HashSet<usize>,
}

thread_local! {
    static LABELS: std::cell::RefCell<Vec<LabelFrame>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A `goto` to `pc` written in the current function.
fn note_goto(pc: usize) {
    LABELS.with(|l| {
        if let Some(f) = l.borrow_mut().last_mut() {
            f.used.insert(pc);
        }
    });
}

/// Whether the current function wants a label at `pc` not yet written.
fn label_wanted(pc: usize) -> bool {
    LABELS.with(|l| l.borrow().last().is_some_and(|f| f.wanted.contains(&pc) && !f.written.contains(&pc)))
}

// ---------------------------------------------------------------------------
// Conditions of several tests (`a and b or c`)
// ---------------------------------------------------------------------------

/// A condition built from tests: each test's "enter" condition (what
/// `decode_cond` gives: its `JMP` not taken), joined.
#[derive(Clone, Debug)]
enum Cond {
    Atom(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    Const(bool),
}

/// A condition's text negated: `not x` -> `x`, `a == b` -> `a ~= b`, the
/// rest `not (...)`.
fn negate_text(s: &str) -> String {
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
fn balanced(s: &str) -> bool {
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

    fn text(&self) -> String {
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
fn is_operand_insn(i: &Insn, version: LuaVersion) -> bool {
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
    ) || (i.op == Op::Call && i.c == 2)
        || (i.op == Op::LoadBool && i.c == 0 && version != LuaVersion::V54)
        || (matches!(i.op, Op::LoadTrue | Op::LoadFalse) && version == LuaVersion::V54)
}

/// What a condition of several tests leads to.
enum CondUse {
    /// `if`/`while`: the body starts at `body`, the rest at `other`.
    Branch { body: usize, other: usize },
    /// A value: `reg` gets `false` at `at` and `true` at `at + 1`
    /// (`LFALSESKIP`/`LOADTRUE`, or `LOADBOOL r 0 1`/`LOADBOOL r 1 0`).
    Value { reg: u8, at: usize },
}

struct Condition {
    /// To the body (`Branch`) or to `true` (`Value`).
    cond: Cond,
    /// To `other` (`Branch`) or to `false` (`Value`).
    cond_other: Cond,
    used: CondUse,
    /// The nodes' operands worked out (temporaries).
    regs: HashMap<u8, RegState>,
}

/// The tests from `pc` on that form one condition (`a and b or c`), and
/// what it leads to; the longest that holds together. A single test is
/// one too (its body right after its `JMP`).
#[allow(clippy::too_many_arguments)]
fn condition_at(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    pc: usize,
    end: usize,
    materialized: &HashSet<u8>,
    regs: &HashMap<u8, RegState>,
    declared: &HashSet<String>,
) -> Option<Condition> {
    // The candidates: tests one after another, each perhaps after
    // instructions that work out its operands.
    let mut nodes: Vec<CondNode> = Vec::new();
    let mut start = pc;
    loop {
        let mut q = start;
        while q < end && q - start < 24 && is_operand_insn(&insns[q], version) {
            // (An operand given to a named local is a statement.)
            if local_name_at(proto, insns[q].a, q + 1).is_some() {
                break;
            }
            q += 1;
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
        for (i, n) in run.iter().enumerate() {
            if i > 0 {
                if (n.start..n.test).any(label_wanted) {
                    ok = false;
                    break;
                }
                let mut scratch = Vec::new();
                emit_range(
                    proto,
                    version,
                    insns,
                    n.start,
                    n.test,
                    "",
                    None,
                    materialized,
                    &mut cregs,
                    &mut cdecl,
                    &mut scratch,
                );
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
    // is `(c1 or c2) ? x : y`.
    if let VTree::Ite(c2, a2, b2) = &**a
        && **b2 == **b
    {
        return vtree_text(&VTree::Ite(Cond::And(Box::new(c.clone()), Box::new(c2.clone())), a2.clone(), b.clone()));
    }
    if let VTree::Ite(c2, a2, b2) = &**b
        && **a2 == **a
    {
        return vtree_text(&VTree::Ite(Cond::Or(Box::new(c.clone()), Box::new(c2.clone())), a.clone(), b2.clone()));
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
    // `x ? x : y` is `x or y`; `x ? y : x` is `x and y`.
    if atom(c).as_deref() == Some(x.as_str()) {
        return Some(binop(&x, "or", &y));
    }
    if atom(c).as_deref() == Some(y.as_str()) {
        return Some(binop(&y, "and", &x));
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
#[allow(clippy::too_many_arguments)]
fn value_at(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    pc: usize,
    end: usize,
    materialized: &HashSet<u8>,
    regs: &HashMap<u8, RegState>,
    declared: &HashSet<String>,
) -> Option<(u8, String, usize)> {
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
    let last = if insns[p - 1].op == Op::ExtraArg { p.checked_sub(2)? } else { p - 1 };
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
    // (A named local written in it is a statement, not a value.)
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
        if writes_a && local_name_at(proto, i.a, k + 1).is_some() && i.a != reg {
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
    let tree = value_tree(proto, version, insns, pc, p, reg, before, regs.clone(), declared, materialized, &mut budget)?;
    if !matches!(tree, VTree::Ite(..)) {
        return None;
    }
    Some((reg, vtree_text(&tree)?, p))
}

/// The value `reg` has at `p` on the paths from `pos` (`cur`: its value so
/// far on this path).
#[allow(clippy::too_many_arguments)]
fn value_tree(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    mut pos: usize,
    p: usize,
    reg: u8,
    mut cur: Option<String>,
    mut regs: HashMap<u8, RegState>,
    declared: &HashSet<String>,
    materialized: &HashSet<u8>,
    budget: &mut usize,
) -> Option<VTree> {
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
                let taken = value_tree(proto, version, insns, t, p, reg, Some(b.clone()), regs.clone(), declared, materialized, budget)?;
                let fall = value_tree(proto, version, insns, pos + 2, p, reg, cur, regs, declared, materialized, budget)?;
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
            let fall = value_tree(proto, version, insns, pos + 2, p, reg, cur.clone(), regs.clone(), declared, materialized, budget)?;
            let taken = value_tree(proto, version, insns, t, p, reg, cur, regs, declared, materialized, budget)?;
            return Some(ite(Cond::Atom(c), fall, taken));
        }
        // An operand: worked out as the emitter would, writing nothing.
        let n = if insns.get(pos + 1).is_some_and(|n| n.op == Op::ExtraArg) { 2 } else { 1 };
        let mut scratch = Vec::new();
        let mut decl = declared.clone();
        let was = NO_NAMES.with(|f| f.replace(true));
        emit_range(proto, version, insns, pos, pos + n, "", None, materialized, &mut regs, &mut decl, &mut scratch);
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

/// Whether to write the label of `pc` here (once per function).
fn label_here(pc: usize) -> bool {
    LABELS.with(|l| {
        l.borrow_mut()
            .last_mut()
            .is_some_and(|f| f.wanted.contains(&pc) && f.written.insert(pc))
    })
}

/// State of a register during symbolic lifting.
#[derive(Debug, Clone)]
struct RegState {
    expr: String,
    /// If this register holds a `SELF` method receiver + name: `(obj, method)`.
    method_self: Option<(String, String)>,
    /// If this register holds a newly constructed table `{ ... }`: collected elements.
    table_elems: Option<Vec<String>>,
    /// If this register holds a closure prototype index.
    closure_proto: Option<usize>,
}

impl RegState {
    fn temp(expr: String) -> Self {
        Self {
            expr,
            method_self: None,
            table_elems: None,
            closure_proto: None,
        }
    }
    fn local(name: String) -> Self {
        Self {
            expr: name,
            method_self: None,
            table_elems: None,
            closure_proto: None,
        }
    }
}

/// Pre-scan instructions to find registers that must be materialized as
/// local variables (written more than once, or read more than once) so
/// stripped chunks still emit loop accumulators and reused call results.
fn find_materialized_regs(insns: &[Insn], version: LuaVersion) -> HashSet<u8> {
    let mut writes: HashMap<u8, usize> = HashMap::new();
    let mut reads: HashMap<u8, usize> = HashMap::new();
    let mut skip_next = 0usize;
    for insn in insns {
        if skip_next > 0 {
            skip_next -= 1;
            continue;
        }
        let mut w = |r: u8| *writes.entry(r).or_default() += 1;
        let mut r = |reg: u8| *reads.entry(reg).or_default() += 1;
        let is_reg = |val: u16| version == LuaVersion::V54 || val < 256;
        match insn.op {
            Op::Move | Op::Unm | Op::BNot | Op::Not | Op::Len => {
                w(insn.a);
                r(insn.b as u8);
            }
            Op::LoadI
            | Op::LoadF
            | Op::LoadK
            | Op::LoadKX
            | Op::LoadFalse
            | Op::LFalseSkip
            | Op::LoadTrue
            | Op::LoadBool
            | Op::GetUpval
            | Op::GetGlobal
            | Op::GetTabUp
            | Op::NewTable
            | Op::VarArg => {
                w(insn.a);
            }
            Op::Closure => {
                w(insn.a);
            }
            Op::LoadNil => {
                let end_r = if version == LuaVersion::V51 {
                    insn.b as u8
                } else {
                    insn.a.saturating_add(insn.b as u8)
                };
                for reg in insn.a..=end_r {
                    w(reg);
                }
            }
            Op::SetUpval | Op::SetGlobal => r(insn.a),
            Op::SetTabUp => {
                if (version != LuaVersion::V54 || !insn.k) && is_reg(insn.c) {
                    r(insn.c as u8);
                }
            }
            Op::GetTable => {
                w(insn.a);
                r(insn.b as u8);
                if is_reg(insn.c) {
                    r(insn.c as u8);
                }
            }
            Op::GetI | Op::GetField => {
                w(insn.a);
                r(insn.b as u8);
            }
            Op::SetTable => {
                r(insn.a);
                if is_reg(insn.b) {
                    r(insn.b as u8);
                }
                if (version != LuaVersion::V54 || !insn.k) && is_reg(insn.c) {
                    r(insn.c as u8);
                }
            }
            Op::SetI | Op::SetField => {
                r(insn.a);
                if !insn.k {
                    r(insn.c as u8);
                }
            }
            Op::Self_ => {
                r(insn.b as u8);
            }
            Op::Add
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
            | Op::Shr => {
                w(insn.a);
                if is_reg(insn.b) {
                    r(insn.b as u8);
                }
                if is_reg(insn.c) {
                    r(insn.c as u8);
                }
            }
            Op::AddI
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
            | Op::BXorK => {
                w(insn.a);
                r(insn.b as u8);
            }
            Op::Eq | Op::Lt | Op::Le => {
                if version == LuaVersion::V54 {
                    r(insn.a);
                    r(insn.b as u8);
                } else {
                    if is_reg(insn.b) {
                        r(insn.b as u8);
                    }
                    if is_reg(insn.c) {
                        r(insn.c as u8);
                    }
                }
            }
            Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test | Op::TestSet => {
                r(insn.a);
            }
            Op::Call | Op::TailCall => {
                r(insn.a);
                if insn.b > 1 {
                    for k in 1..insn.b as u8 {
                        r(insn.a + k);
                    }
                }
                if insn.op == Op::Call && insn.c >= 2 {
                    for k in 0..(insn.c - 1) as u8 {
                        w(insn.a + k);
                    }
                }
            }
            Op::Return1 => r(insn.a),
            Op::Return if insn.b > 1 => {
                for k in 0..(insn.b - 1) as u8 {
                    r(insn.a + k);
                }
            }
            Op::Concat => {
                w(insn.a);
                if version == LuaVersion::V54 {
                    for k in 0..insn.b as u8 {
                        r(insn.a + k);
                    }
                } else {
                    for reg in insn.b as u8..=insn.c as u8 {
                        r(reg);
                    }
                }
            }
            _ => {}
        }
    }
    let mut mat = HashSet::new();
    for (&reg, &cnt) in &writes {
        if cnt >= 2 || reads.get(&reg).copied().unwrap_or(0) >= 2 {
            mat.insert(reg);
        }
    }
    mat
}

thread_local! {
    /// Functions already decompiled (by address and indent) during one
    /// top-level call: the label pass decompiles each function twice, and
    /// its closures with it.
    static DONE: std::cell::RefCell<HashMap<(usize, String), Vec<String>>> =
        std::cell::RefCell::new(HashMap::new());
}

fn decompile_proto_lines(proto: &LuaProto, version: LuaVersion, indent: &str) -> Vec<String> {
    let key = (proto as *const LuaProto as usize, indent.to_string());
    let top = LABELS.with(|l| l.borrow().is_empty());
    if top {
        DONE.with(|d| d.borrow_mut().clear());
        UPNAMES.with(|u| u.borrow_mut().clear());
    } else if let Some(lines) = DONE.with(|d| d.borrow().get(&key).cloned()) {
        return lines;
    }
    let pass = |wanted: HashSet<usize>| {
        LABELS.with(|l| {
            l.borrow_mut().push(LabelFrame { wanted, used: HashSet::new(), written: HashSet::new() })
        });
        let lines = decompile_proto_lines_once(proto, version, indent);
        let f = LABELS.with(|l| l.borrow_mut().pop()).expect("label frame");
        (lines, f.used)
    };
    let (mut lines, used) = pass(HashSet::new());
    if !used.is_empty() {
        lines = pass(used).0;
    }
    if top {
        DONE.with(|d| d.borrow_mut().clear());
    } else {
        DONE.with(|d| d.borrow_mut().insert(key, lines.clone()));
    }
    lines
}

fn decompile_proto_lines_once(proto: &LuaProto, version: LuaVersion, indent: &str) -> Vec<String> {
    let insns = bytecode::decode_proto(proto, version);
    if insns.is_empty() {
        return Vec::new();
    }

    let materialized = find_materialized_regs(&insns, version);

    // Initialize parameter registers.
    let mut regs: HashMap<u8, RegState> = HashMap::new();
    let mut declared_locals: HashSet<String> = HashSet::new();
    for i in 0..proto.num_params {
        let name = local_name_at(proto, i, 0).unwrap_or_else(|| format!("a{i}"));
        declared_locals.insert(name.clone());
        regs.insert(i, RegState::local(name));
    }

    let mut out = Vec::new();
    emit_range(
        proto,
        version,
        &insns,
        0,
        insns.len(),
        indent,
        None,
        &materialized,
        &mut regs,
        &mut declared_locals,
        &mut out,
    );

    // Drop trailing bare `return` at the end of a function/chunk.
    if out.last().map(|l| l.trim()) == Some("return") {
        out.pop();
    }
    return_last_in_block(collapse_elseif(out))
}

/// A `return` with more of its block after it (unreachable code, a label)
/// written `do return ... end`: Lua takes `return` only as a block's last
/// statement.
fn return_last_in_block(mut lines: Vec<String>) -> Vec<String> {
    let indent_of = |l: &str| l.len() - l.trim_start().len();
    for i in 0..lines.len() {
        let t = lines[i].trim_start();
        if !(t == "return" || t.starts_with("return ")) || !balanced(t) || t.ends_with(')') && t.contains("function(") {
            continue;
        }
        let ind = indent_of(&lines[i]);
        let Some(next) = lines[i + 1..].iter().find(|l| !l.trim().is_empty()) else {
            continue;
        };
        let nt = next.trim_start();
        let ends_block = nt == "end"
            || nt == "else"
            || nt.starts_with("elseif ")
            || nt.starts_with("until ")
            || nt.starts_with("end)")
            || nt.starts_with("end,")
            || nt.starts_with("end ");
        if indent_of(next) == ind && !ends_block {
            lines[i] = format!("{}do {t} end", &lines[i][..ind]);
        }
    }
    // A statement that starts with `(` (`(Message or print)("x")`) would
    // continue the one before as a call: `;` first.
    for l in &mut lines {
        let ind = indent_of(l);
        if l[ind..].starts_with('(') {
            l.insert(ind, ';');
        }
    }
    lines
}

/// Collapse `else` containing a single `if ... then ... end` into `elseif ... then`.
fn collapse_elseif(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "else" && i + 1 < lines.len() {
            let indent = &lines[i][..lines[i].len() - "else".len()];
            let inner_indent = format!("{indent}    ");
            if let Some(cond_then) = lines[i + 1].strip_prefix(&format!("{inner_indent}if ")) {
                // Find the matching `end` for the outer `else`
                let end_line = format!("{indent}end");
                let inner_end_line = format!("{inner_indent}end");
                if let Some(rel_end) = lines[i + 2..].iter().position(|l| l == &end_line) {
                    let outer_end = i + 2 + rel_end;
                    if outer_end > i + 2 && lines[outer_end - 1] == inner_end_line {
                        out.push(format!("{indent}elseif {cond_then}"));
                        // Dedent inner lines by 4 spaces and recurse
                        let mut inner: Vec<String> = lines[i + 2..outer_end - 1]
                            .iter()
                            .map(|l| l.strip_prefix("    ").unwrap_or(l).to_string())
                            .collect();
                        inner.push(end_line);
                        out.extend(collapse_elseif(inner));
                        i = outer_end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

fn read_reg(proto: &LuaProto, regs: &HashMap<u8, RegState>, r: u8, pc: usize) -> String {
    if let Some(st) = regs.get(&r) {
        if let Some(elems) = &st.table_elems {
            return format!("{{ {} }}", elems.join(", "));
        }
        return st.expr.clone();
    }
    local_name_at(proto, r, pc).unwrap_or_else(|| format!("v{r}"))
}

fn read_rk(proto: &LuaProto, regs: &HashMap<u8, RegState>, val: u16, version: LuaVersion, pc: usize) -> String {
    if version != LuaVersion::V54 && val >= 256 {
        let ki = (val - 256) as usize;
        proto
            .constants
            .get(ki)
            .map(|c| konst(c, version))
            .unwrap_or_else(|| format!("K[{ki}]"))
    } else {
        read_reg(proto, regs, val as u8, pc)
    }
}

thread_local! {
    /// While a value chosen by tests is worked out (`value_tree`): every
    /// register a temporary, so its value comes back as an expression.
    static NO_NAMES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[allow(clippy::too_many_arguments)]
fn assign_reg(
    proto: &LuaProto,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
    reg: u8,
    expr: String,
    pc: usize,
    force_emit: bool,
) {
    if NO_NAMES.with(|n| n.get()) {
        regs.insert(reg, RegState::temp(expr));
        return;
    }
    if let Some(lname) = local_name_at(proto, reg, pc + 1).or_else(|| local_name_at(proto, reg, pc)) {
        if declared.insert(lname.clone()) {
            out.push(format!("{indent}local {lname} = {expr}"));
        } else {
            out.push(format!("{indent}{lname} = {expr}"));
        }
        regs.insert(reg, RegState::local(lname));
    } else if force_emit {
        let vname = format!("v{reg}");
        if declared.insert(vname.clone()) {
            out.push(format!("{indent}local {vname} = {expr}"));
        } else {
            out.push(format!("{indent}{vname} = {expr}"));
        }
        regs.insert(reg, RegState::local(vname));
    } else {
        regs.insert(reg, RegState::temp(expr));
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_range(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    start: usize,
    end: usize,
    indent: &str,
    break_target: Option<usize>,
    materialized: &HashSet<u8>,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    let mut pc = start;
    let mut last_vararg_reg: Option<u8> = None;
    while pc < end {
        let insn = &insns[pc];
        if label_here(pc) {
            out.push(format!("{indent}::L_{pc}::"));
        }
        // A local that starts here whose value was built as a temporary (a
        // table constructor finished by `SETLIST`/`SETFIELD`, a value from
        // several instructions): `local name = <value>`.
        if !NO_NAMES.with(|n| n.get()) {
            for (reg, name) in locals_starting_at(proto, pc) {
                if let Some(st) = regs.get(&reg)
                    && st.expr != name
                {
                    let v = read_reg(proto, regs, reg, pc);
                    let kw = if declared.insert(name.clone()) { "local " } else { "" };
                    out.push(format!("{indent}{kw}{name} = {v}"));
                    regs.insert(reg, RegState::local(name));
                }
            }
        }

        // 1. Numeric `for` loop (`FORPREP` ... `FORLOOP`)
        if insn.op == Op::ForPrep
            && let Some(loop_pc) = bytecode::jump_target(insn, version)
        {
            // In 5.1-5.3, FORPREP jumps to FORLOOP (`loop_pc`); in 5.4, FORPREP jumps past FORLOOP (`loop_pc == forloop_pc + 1`).
            let (forloop_pc, body_end, after_loop) = if version == LuaVersion::V54 {
                let fl = loop_pc.saturating_sub(1);
                (fl, fl, loop_pc.min(end))
            } else {
                (loop_pc, loop_pc, (loop_pc + 1).min(end))
            };
            if forloop_pc > pc && forloop_pc < end && insns[forloop_pc].op == Op::ForLoop {
                let a = insn.a;
                let init = read_reg(proto, regs, a, pc);
                let limit = read_reg(proto, regs, a + 1, pc);
                let step = read_reg(proto, regs, a + 2, pc);
                let ivar = local_name_at(proto, a + 3, pc + 1)
                    .or_else(|| local_name_at(proto, a, pc + 1))
                    .unwrap_or_else(|| format!("i{}", a + 3));
                let step_str = if step == "1" || step == "1.0" {
                    String::new()
                } else {
                    format!(", {step}")
                };
                out.push(format!("{indent}for {ivar} = {init}, {limit}{step_str} do"));
                let mut body_regs = regs.clone();
                body_regs.insert(a + 3, RegState::local(ivar.clone()));
                let mut body_decl = declared.clone();
                body_decl.insert(ivar);
                emit_range(
                    proto,
                    version,
                    insns,
                    pc + 1,
                    body_end,
                    &format!("{indent}    "),
                    Some(after_loop),
                    materialized,
                    &mut body_regs,
                    &mut body_decl,
                    out,
                );
                out.push(format!("{indent}end"));
                pc = after_loop;
                continue;
            }
        }

        // 2. Generic `for` loop (`TFORPREP` in 5.4 or `JMP` -> `TFORCALL`/`TFORLOOP` in 5.1-5.3)
        let gen_for = if insn.op == Op::TForPrep
            && let Some(tfor_pc) = bytecode::jump_target(insn, version)
            && tfor_pc > pc
            && tfor_pc + 1 < end
            && insns[tfor_pc].op == Op::TForCall
        {
            Some((insn.a, tfor_pc, insns[tfor_pc].c.max(1) as u8, tfor_pc + 2))
        } else if insn.op == Op::Jmp
            && let Some(tfor_pc) = bytecode::jump_target(insn, version)
            && tfor_pc > pc
            && tfor_pc < end
            && matches!(insns[tfor_pc].op, Op::TForCall | Op::TForLoop)
        {
            let after = if insns[tfor_pc].op == Op::TForCall || (version == LuaVersion::V51 && tfor_pc + 1 < end && insns[tfor_pc + 1].op == Op::Jmp) {
                tfor_pc + 2
            } else {
                tfor_pc + 1
            };
            Some((insns[tfor_pc].a, tfor_pc, insns[tfor_pc].c.max(1) as u8, after))
        } else {
            None
        };
        if let Some((a, tfor_pc, nvars, after_loop)) = gen_for {
            let iter_expr = read_reg(proto, regs, a, pc);
            let base_var = if version == LuaVersion::V54 { a + 4 } else { a + 3 };
            let mut vars = Vec::new();
            let mut body_regs = regs.clone();
            let mut body_decl = declared.clone();
            for k in 0..nvars {
                let vn = local_name_at(proto, base_var + k, pc + 1)
                    .unwrap_or_else(|| format!("v{}", base_var + k));
                body_regs.insert(base_var + k, RegState::local(vn.clone()));
                body_decl.insert(vn.clone());
                vars.push(vn);
            }
            let after_loop = after_loop.min(end);
            out.push(format!("{indent}for {} in {iter_expr} do", vars.join(", ")));
            emit_range(
                proto,
                version,
                insns,
                pc + 1,
                tfor_pc,
                &format!("{indent}    "),
                Some(after_loop),
                materialized,
                &mut body_regs,
                &mut body_decl,
                out,
            );
            out.push(format!("{indent}end"));
            pc = after_loop;
            continue;
        }

        // 2a. A value chosen by tests (`x > 1 and "a" or "b"`, `a or b or c`,
        // `a == b or c`): `value_at`.
        if matches!(
            insn.op,
            Op::Test | Op::TestSet | Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI
        ) && pc + 1 < end
            && insns[pc + 1].op == Op::Jmp
            && let Some((reg, expr, p)) = value_at(proto, version, insns, pc, end, materialized, regs, declared)
        {
            let at = if insns[p - 1].op == Op::ExtraArg { p - 2 } else { p - 1 };
            assign_reg(proto, regs, declared, out, indent, reg, expr, at, false);
            pc = p;
            continue;
        }

        // 2b. Short-circuit `or` / `and` via `TESTSET A B k; JMP skip; <load rhs into A>`
        // or `TEST A k; JMP skip; <load rhs into A>` (e.g. `step or 1`, `self.items[name] or 0`).
        if matches!(insn.op, Op::TestSet | Op::Test)
            && pc + 2 < end
            && insns[pc + 1].op == Op::Jmp
            && let Some(skip_pc) = bytecode::jump_target(&insns[pc + 1], version)
            && skip_pc == pc + 3
        {
            let rhs_insn = &insns[pc + 2];
            let dst = insn.a;
            let lhs_reg = if insn.op == Op::TestSet {
                insn.b as u8
            } else {
                insn.a
            };
            let is_or = if version == LuaVersion::V54 {
                insn.k
            } else {
                insn.c != 0
            };
            let rhs_opt = if rhs_insn.a == dst {
                match rhs_insn.op {
                    Op::LoadI => Some(rhs_insn.sbx.to_string()),
                    Op::LoadF => Some(format!("{:.1}", rhs_insn.sbx as f64)),
                    Op::LoadK => proto
                        .constants
                        .get(rhs_insn.bx as usize)
                        .map(|c| konst(c, version)),
                    Op::LoadTrue => Some("true".into()),
                    Op::LoadFalse | Op::LFalseSkip => Some("false".into()),
                    Op::LoadBool => Some(if rhs_insn.b != 0 { "true" } else { "false" }.into()),
                    Op::LoadNil => Some("nil".into()),
                    Op::Move => Some(read_reg(proto, regs, rhs_insn.b as u8, pc + 2)),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(rhs) = rhs_opt {
                let lhs = read_reg(proto, regs, lhs_reg, pc);
                let op_word = if is_or { "or" } else { "and" };
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    dst,
                    format!("({lhs} {op_word} {rhs})"),
                    pc + 2,
                    false,
                );
                pc = skip_pc;
                continue;
            }
        }

        // 3. Conditional branch (`EQ`/`LT`/`LE`/`EQK`/`EQI`/`LTI`/`LEI`/`GTI`/`GEI`/`TEST` followed by `JMP`),
        // perhaps the first of several tests joined by `and`/`or` (`condition_at`).
        if pc + 1 < end
            && insns[pc + 1].op == Op::Jmp
            && let Some(cl) = condition_at(proto, version, insns, pc, end, materialized, regs, declared)
        {
            *regs = cl.regs;
            let (body, skip_pc) = match cl.used {
                CondUse::Value { reg, at } => {
                    // `r = <tests>` (`LFALSESKIP r`, `LOADTRUE r`).
                    assign_reg(proto, regs, declared, out, indent, reg, cl.cond.text(), at + 1, false);
                    pc = at + 2;
                    continue;
                }
                CondUse::Branch { body, other } => (body, other),
            };
            let cond = cl.cond.text();
            // Check for `while (cond) do ... end`: `insns[skip_pc - 1]` is `JMP` back to `pc` (or near `pc`).
            if skip_pc > body
                && skip_pc <= end
                && insns[skip_pc - 1].op == Op::Jmp
                && let Some(back) = bytecode::jump_target(&insns[skip_pc - 1], version)
                && back <= pc
                && back >= start
            {
                out.push(format!("{indent}while {cond} do"));
                let mut body_regs = regs.clone();
                let mut body_decl = declared.clone();
                emit_range(
                    proto,
                    version,
                    insns,
                    body,
                    skip_pc - 1,
                    &format!("{indent}    "),
                    Some(skip_pc),
                    materialized,
                    &mut body_regs,
                    &mut body_decl,
                    out,
                );
                out.push(format!("{indent}end"));
                pc = skip_pc;
                continue;
            }

            // Check for `if cond then ... [else ...] end`
            if skip_pc > body && skip_pc <= end {
                // Check if `insns[skip_pc - 1]` is a forward `JMP` to `else_end` (`if/else`).
                let else_end = if insns[skip_pc - 1].op == Op::Jmp
                    && let Some(ee) = bytecode::jump_target(&insns[skip_pc - 1], version)
                    && ee > skip_pc
                    && ee <= end
                {
                    Some(ee)
                } else {
                    None
                };

                out.push(format!("{indent}if {cond} then"));
                let then_end = if else_end.is_some() {
                    skip_pc - 1
                } else {
                    skip_pc
                };
                let mut then_regs = regs.clone();
                let mut then_decl = declared.clone();
                emit_range(
                    proto,
                    version,
                    insns,
                    body,
                    then_end,
                    &format!("{indent}    "),
                    break_target,
                    materialized,
                    &mut then_regs,
                    &mut then_decl,
                    out,
                );
                if let Some(ee) = else_end {
                    out.push(format!("{indent}else"));
                    let mut else_regs = regs.clone();
                    let mut else_decl = declared.clone();
                    emit_range(
                        proto,
                        version,
                        insns,
                        skip_pc,
                        ee,
                        &format!("{indent}    "),
                        break_target,
                        materialized,
                        &mut else_regs,
                        &mut else_decl,
                        out,
                    );
                    out.push(format!("{indent}end"));
                    pc = ee;
                    continue;
                } else {
                    out.push(format!("{indent}end"));
                    pc = skip_pc;
                    continue;
                }
            }
            // Fallback: single-line `if <to the other> then break / goto end`
            let other_cond = cl.cond_other.text();
            if Some(skip_pc) == break_target {
                out.push(format!("{indent}if {other_cond} then break end"));
                pc = body;
                continue;
            }
            if skip_pc != body {
                note_goto(skip_pc);
                out.push(format!("{indent}if {other_cond} then goto L_{skip_pc} end"));
                pc = body;
                continue;
            }
        }

        // 4. Unconditional `JMP`
        if insn.op == Op::Jmp {
            if let Some(tgt) = bytecode::jump_target(insn, version) {
                if Some(tgt) == break_target {
                    out.push(format!("{indent}break"));
                } else if tgt != pc + 1 && tgt != end {
                    note_goto(tgt);
                    out.push(format!("{indent}goto L_{tgt}"));
                }
            }
            pc += 1;
            continue;
        }

        // 5. Regular instructions
        let force_mat = proto.local_vars.is_empty() && materialized.contains(&insn.a);
        match insn.op {
            Op::Move => {
                let src = read_reg(proto, regs, insn.b as u8, pc);
                assign_reg(proto, regs, declared, out, indent, insn.a, src, pc, force_mat);
            }
            Op::LoadI => {
                // Skip materializing FORPREP init/limit/step registers right before FORPREP
                let before_forprep = insns
                    .get(pc + 1..=(pc + 3).min(end.saturating_sub(1)))
                    .is_some_and(|s| s.iter().any(|n| n.op == Op::ForPrep));
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    insn.a,
                    insn.sbx.to_string(),
                    pc,
                    force_mat && !before_forprep,
                );
            }
            Op::LoadF => {
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    insn.a,
                    format!("{:.1}", insn.sbx as f64),
                    pc,
                    force_mat,
                );
            }
            Op::LoadK => {
                let before_forprep = insns
                    .get(pc + 1..=(pc + 3).min(end.saturating_sub(1)))
                    .is_some_and(|s| s.iter().any(|n| n.op == Op::ForPrep));
                let val = proto
                    .constants
                    .get(insn.bx as usize)
                    .map(|c| konst(c, version))
                    .unwrap_or_else(|| format!("K[{}]", insn.bx));
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    insn.a,
                    val,
                    pc,
                    force_mat && !before_forprep,
                );
            }
            Op::LoadKX => {
                let ki = insns
                    .get(pc + 1)
                    .filter(|n| n.op == Op::ExtraArg)
                    .map(|n| n.ax as usize)
                    .unwrap_or(0);
                let val = proto
                    .constants
                    .get(ki)
                    .map(|c| konst(c, version))
                    .unwrap_or_else(|| format!("K[{ki}]"));
                assign_reg(proto, regs, declared, out, indent, insn.a, val, pc, false);
                if insns.get(pc + 1).is_some_and(|n| n.op == Op::ExtraArg) {
                    pc += 1;
                }
            }
            Op::LoadFalse | Op::LFalseSkip => {
                assign_reg(proto, regs, declared, out, indent, insn.a, "false".into(), pc, false);
            }
            Op::LoadTrue => {
                assign_reg(proto, regs, declared, out, indent, insn.a, "true".into(), pc, false);
            }
            Op::LoadBool => {
                let v = if insn.b != 0 { "true" } else { "false" };
                assign_reg(proto, regs, declared, out, indent, insn.a, v.into(), pc, false);
            }
            Op::LoadNil => {
                let end_r = if version == LuaVersion::V51 {
                    insn.b as u8
                } else {
                    insn.a.saturating_add(insn.b as u8)
                };
                for r in insn.a..=end_r {
                    assign_reg(proto, regs, declared, out, indent, r, "nil".into(), pc, false);
                }
            }
            Op::GetUpval => {
                let uv = upval_name(proto, insn.b as usize);
                assign_reg(proto, regs, declared, out, indent, insn.a, uv, pc, false);
            }
            Op::SetUpval => {
                let uv = upval_name(proto, insn.b as usize);
                let val = read_reg(proto, regs, insn.a, pc);
                out.push(format!("{indent}{uv} = {val}"));
            }
            Op::GetGlobal => {
                let name = proto
                    .constants
                    .get(insn.bx as usize)
                    .map(|c| match c {
                        LuaConst::Str(s) => s.clone(),
                        _ => c.format_lua(),
                    })
                    .unwrap_or_else(|| format!("G[{}]", insn.bx));
                assign_reg(proto, regs, declared, out, indent, insn.a, name, pc, false);
            }
            Op::SetGlobal => {
                let name = proto
                    .constants
                    .get(insn.bx as usize)
                    .map(|c| match c {
                        LuaConst::Str(s) => s.clone(),
                        _ => c.format_lua(),
                    })
                    .unwrap_or_else(|| format!("G[{}]", insn.bx));
                if let Some(st) = regs.get(&insn.a)
                    && let Some(pidx) = st.closure_proto
                    && let Some(child) = proto.protos.get(pidx)
                {
                    emit_named_function(child, version, &name, indent, false, out);
                } else {
                    let val = read_reg(proto, regs, insn.a, pc);
                    out.push(format!("{indent}{name} = {val}"));
                }
            }
            Op::GetTabUp => {
                let uv = upval_name(proto, insn.b as usize);
                let expr = match version {
                    LuaVersion::V54 => proto
                        .constants
                        .get(insn.c as usize)
                        .map(|c| format_index(&uv, c))
                        .unwrap_or_else(|| format!("{uv}[K[{}]]", insn.c)),
                    _ if insn.c >= 256 => proto
                        .constants
                        .get((insn.c - 256) as usize)
                        .map(|c| format_index(&uv, c))
                        .unwrap_or_else(|| format!("{uv}[K[{}]]", insn.c - 256)),
                    _ => format_index_expr(&uv, &read_reg(proto, regs, insn.c as u8, pc)),
                };
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, false);
            }
            Op::SetTabUp => {
                let uv = upval_name(proto, insn.a as usize);
                let lhs = match version {
                    LuaVersion::V54 => proto
                        .constants
                        .get(insn.b as usize)
                        .map(|c| format_index(&uv, c))
                        .unwrap_or_else(|| format!("{uv}[K[{}]]", insn.b)),
                    _ if insn.b >= 256 => proto
                        .constants
                        .get((insn.b - 256) as usize)
                        .map(|c| format_index(&uv, c))
                        .unwrap_or_else(|| format!("{uv}[K[{}]]", insn.b - 256)),
                    _ => format_index_expr(&uv, &read_reg(proto, regs, insn.b as u8, pc)),
                };
                let is_const_val = match version {
                    LuaVersion::V54 => insn.k,
                    _ => insn.c >= 256,
                };
                if !is_const_val
                    && let Some(st) = regs.get(&(insn.c as u8))
                    && let Some(pidx) = st.closure_proto
                    && let Some(child) = proto.protos.get(pidx)
                {
                    emit_named_function(child, version, &lhs, indent, false, out);
                } else {
                    let val = if is_const_val {
                        let ki = if version == LuaVersion::V54 {
                            insn.c as usize
                        } else {
                            (insn.c - 256) as usize
                        };
                        proto
                            .constants
                            .get(ki)
                            .map(|c| konst(c, version))
                            .unwrap_or_else(|| format!("K[{ki}]"))
                    } else {
                        read_reg(proto, regs, insn.c as u8, pc)
                    };
                    out.push(format!("{indent}{lhs} = {val}"));
                }
            }
            Op::GetTable => {
                let tbl = read_reg(proto, regs, insn.b as u8, pc);
                let key = read_rk(proto, regs, insn.c, version, pc);
                let expr = format_index_expr(&tbl, &key);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, false);
            }
            Op::GetI => {
                let tbl = read_reg(proto, regs, insn.b as u8, pc);
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    insn.a,
                    format!("{}[{}]", prefix_expr(&tbl), insn.c),
                    pc,
                    false,
                );
            }
            Op::GetField => {
                let tbl = read_reg(proto, regs, insn.b as u8, pc);
                let expr = proto
                    .constants
                    .get(insn.c as usize)
                    .map(|c| format_index(&tbl, c))
                    .unwrap_or_else(|| format!("{}[K[{}]]", prefix_expr(&tbl), insn.c));
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, false);
            }
            Op::SetTable => {
                let key = read_rk(proto, regs, insn.b, version, pc);
                let val = if version == LuaVersion::V54 && insn.k {
                    proto
                        .constants
                        .get(insn.c as usize)
                        .map(|c| konst(c, version))
                        .unwrap_or_else(|| format!("K[{}]", insn.c))
                } else {
                    read_rk(proto, regs, insn.c, version, pc)
                };
                let is_const_val = match version {
                    LuaVersion::V54 => insn.k,
                    _ => insn.c >= 256,
                };
                if !is_const_val
                    && let Some(st) = regs.get(&(insn.c as u8))
                    && let Some(pidx) = st.closure_proto
                    && let Some(child) = proto.protos.get(pidx)
                    && regs.get(&insn.a).is_none_or(|s| s.table_elems.is_none())
                {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    let lhs = format_index_expr(&tbl, &key);
                    emit_named_function(child, version, &lhs, indent, false, out);
                } else if let Some(st) = regs.get_mut(&insn.a)
                    && let Some(elems) = &mut st.table_elems
                {
                    if let Some(inner) = key.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                        && is_lua_ident(inner)
                    {
                        elems.push(format!("{inner} = {val}"));
                    } else {
                        elems.push(format!("[{key}] = {val}"));
                    }
                } else {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    out.push(format!("{indent}{} = {val}", format_index_expr(&tbl, &key)));
                }
            }
            Op::SetI => {
                let val = if insn.k {
                    proto
                        .constants
                        .get(insn.c as usize)
                        .map(|c| konst(c, version))
                        .unwrap_or_else(|| format!("K[{}]", insn.c))
                } else {
                    read_reg(proto, regs, insn.c as u8, pc)
                };
                if let Some(st) = regs.get_mut(&insn.a)
                    && let Some(elems) = &mut st.table_elems
                {
                    // (`{ [0] = 10, ... }`: a constructor's integer key.)
                    elems.push(format!("[{}] = {val}", insn.b));
                } else {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    out.push(format!("{indent}{}[{}] = {val}", prefix_expr(&tbl), insn.b));
                }
            }
            Op::SetField => {
                let val = if insn.k {
                    proto
                        .constants
                        .get(insn.c as usize)
                        .map(|c| konst(c, version))
                        .unwrap_or_else(|| format!("K[{}]", insn.c))
                } else {
                    read_reg(proto, regs, insn.c as u8, pc)
                };
                if !insn.k
                    && let Some(st) = regs.get(&(insn.c as u8))
                    && let Some(pidx) = st.closure_proto
                    && let Some(child) = proto.protos.get(pidx)
                    && regs.get(&insn.a).is_none_or(|s| s.table_elems.is_none())
                {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    let lhs = proto
                        .constants
                        .get(insn.b as usize)
                        .map(|c| format_index(&tbl, c))
                        .unwrap_or_else(|| format!("{}[K[{}]]", prefix_expr(&tbl), insn.b));
                    emit_named_function(child, version, &lhs, indent, false, out);
                } else if let Some(st) = regs.get_mut(&insn.a)
                    && let Some(elems) = &mut st.table_elems
                    && let Some(LuaConst::Str(k)) = proto.constants.get(insn.b as usize)
                {
                    if is_lua_ident(k) {
                        elems.push(format!("{k} = {val}"));
                    } else {
                        elems.push(format!("[{}] = {val}", super::format_lua_string(k)));
                    }
                } else {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    let lhs = proto
                        .constants
                        .get(insn.b as usize)
                        .map(|c| format_index(&tbl, c))
                        .unwrap_or_else(|| format!("{}[K[{}]]", prefix_expr(&tbl), insn.b));
                    out.push(format!("{indent}{lhs} = {val}"));
                }
            }
            Op::NewTable => {
                // In Lua 5.4, `NEWTABLE` is followed by `EXTRAARG`.
                let extra = usize::from(
                    version == LuaVersion::V54
                        && insns.get(pc + 1).is_some_and(|n| n.op == Op::ExtraArg),
                );
                let next_is_setlist = insns
                    .get(pc + 1 + extra..=(pc + 8 + extra).min(end.saturating_sub(1)))
                    .is_some_and(|s| s.iter().any(|n| n.op == Op::SetList && n.a == insn.a));
                let has_local = local_name_at(proto, insn.a, pc + 1 + extra).is_some();
                if !next_is_setlist && (has_local || force_mat) {
                    assign_reg(
                        proto,
                        regs,
                        declared,
                        out,
                        indent,
                        insn.a,
                        "{}".into(),
                        pc + extra,
                        true,
                    );
                } else {
                    let mut st = RegState::temp("{}".into());
                    st.table_elems = Some(Vec::new());
                    regs.insert(insn.a, st);
                }
                pc += extra;
            }
            Op::SetList => {
                // `B` values from `A + 1`; 0: up to the stack's top (the last
                // call's or `...`'s values).
                let count = if insn.b == 0 {
                    last_vararg_reg.filter(|&t| t > insn.a).map_or(0, |t| (t - insn.a) as usize)
                } else {
                    insn.b as usize
                };
                if insn.b == 0 {
                    last_vararg_reg = None;
                }
                let mut items = Vec::new();
                for k in 1..=count {
                    items.push(read_reg(proto, regs, insn.a + k as u8, pc));
                }
                if let Some(st) = regs.get_mut(&insn.a)
                    && let Some(elems) = &mut st.table_elems
                {
                    elems.extend(items);
                }
            }
            Op::Self_ => {
                let obj = read_reg(proto, regs, insn.b as u8, pc);
                let method = match version {
                    LuaVersion::V54 if insn.k => proto
                        .constants
                        .get(insn.c as usize)
                        .map(|c| match c {
                            LuaConst::Str(s) => s.clone(),
                            _ => c.format_lua(),
                        })
                        .unwrap_or_else(|| format!("K[{}]", insn.c)),
                    _ if insn.c >= 256 => proto
                        .constants
                        .get((insn.c - 256) as usize)
                        .map(|c| match c {
                            LuaConst::Str(s) => s.clone(),
                            _ => c.format_lua(),
                        })
                        .unwrap_or_else(|| format!("K[{}]", insn.c - 256)),
                    _ => read_reg(proto, regs, insn.c as u8, pc),
                };
                // (A name read from a register is a string constant there.)
                let method = match method.strip_prefix('"').and_then(|m| m.strip_suffix('"')) {
                    Some(m) if is_lua_ident(m) => m.to_string(),
                    _ => method,
                };
                regs.insert(insn.a + 1, RegState::temp(obj.clone()));
                let mut st = RegState::temp(format!("{}:{method}", prefix_expr(&obj)));
                st.method_self = Some((obj, method));
                regs.insert(insn.a, st);
            }
            Op::Add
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
            | Op::Shr => {
                let sym = bin_op_str(insn.op);
                let lhs = read_rk(proto, regs, insn.b, version, pc);
                let rhs = read_rk(proto, regs, insn.c, version, pc);
                assign_reg(proto, regs, declared, out, indent, insn.a, binop(&lhs, sym, &rhs), pc, force_mat);
            }
            Op::AddI | Op::ShrI | Op::ShlI => {
                let sym = match insn.op {
                    Op::AddI => "+",
                    Op::ShrI => ">>",
                    _ => "<<",
                };
                let lhs = read_reg(proto, regs, insn.b as u8, pc);
                let imm = insn.sc().to_string();
                // The `MMBINI` after it names the operator the source has
                // (`x - 1` is `ADDI x -1` with `__sub`; `x << 1` is `SHRI
                // x -1` with `__shl`) and says the operands were flipped
                // (`5 + x`).
                let mm = insns.get(pc + 1).filter(|n| n.op == Op::MmBinI);
                let event = mm.map(|n| n.c);
                let flip = mm.is_some_and(|n| n.k);
                let neg_imm = (-i64::from(insn.sc())).to_string();
                let expr = match insn.op {
                    // `SHLI A B sC` is `sC << R[B]`: the immediate on the left.
                    Op::ShlI => binop(&imm, sym, &lhs),
                    Op::AddI if event == Some(MM_SUB) => binop(&lhs, "-", &neg_imm),
                    Op::ShrI if event == Some(MM_SHL) => binop(&lhs, "<<", &neg_imm),
                    _ if flip => binop(&imm, sym, &lhs),
                    _ => binop(&lhs, sym, &imm),
                };
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, force_mat);
            }
            Op::AddK
            | Op::SubK
            | Op::MulK
            | Op::ModK
            | Op::PowK
            | Op::DivK
            | Op::IDivK
            | Op::BAndK
            | Op::BOrK
            | Op::BXorK => {
                let sym = bin_op_str(insn.op);
                let lhs = read_reg(proto, regs, insn.b as u8, pc);
                let rhs = proto
                    .constants
                    .get(insn.c as usize)
                    .map(|c| konst(c, version))
                    .unwrap_or_else(|| format!("K[{}]", insn.c));
                // (`MMBINK ... k`: the constant was on the left, `5.2 + b`.)
                let flip = insns.get(pc + 1).is_some_and(|n| n.op == Op::MmBinK && n.k);
                let expr = if flip { binop(&rhs, sym, &lhs) } else { binop(&lhs, sym, &rhs) };
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, force_mat);
            }
            Op::Unm | Op::BNot | Op::Not | Op::Len => {
                let prefix = match insn.op {
                    Op::Unm => "-",
                    Op::BNot => "~",
                    Op::Not => "not ",
                    _ => "#",
                };
                let v = read_reg(proto, regs, insn.b as u8, pc);
                assign_reg(proto, regs, declared, out, indent, insn.a, unop(prefix, &v), pc, force_mat);
            }
            Op::Concat => {
                let parts: Vec<String> = if version == LuaVersion::V54 {
                    (0..insn.b as u8)
                        .map(|k| read_reg(proto, regs, insn.a + k, pc))
                        .collect()
                } else {
                    (insn.b as u8..=insn.c as u8)
                        .map(|r| read_reg(proto, regs, r, pc))
                        .collect()
                };
                let parts: Vec<String> = parts
                    .iter()
                    .map(|e| operand(e, bin_prec("..").unwrap_or(9), false, false))
                    .collect();
                assign_reg(proto, regs, declared, out, indent, insn.a, parts.join(" .. "), pc, force_mat);
            }
            Op::Closure => {
                let pidx = insn.bx as usize;
                let upval_skip = if version == LuaVersion::V51 {
                    proto.protos.get(pidx).map(|p| p.upvalues.len()).unwrap_or(0)
                } else {
                    0
                };
                // Its upvalues by the names they have here.
                if version != LuaVersion::V51
                    && let Some(child) = proto.protos.get(pidx)
                {
                    for (i, uv) in child.upvalues.iter().enumerate() {
                        let name = if uv.instack {
                            local_name_at(proto, uv.idx, pc + 1).or_else(|| local_name_at(proto, uv.idx, pc))
                        } else {
                            Some(upval_name(proto, uv.idx as usize))
                        };
                        if let Some(name) = name {
                            UPNAMES.with(|u| u.borrow_mut().insert((child as *const LuaProto as usize, i), name));
                        }
                    }
                }
                let expr = if let Some(child) = proto.protos.get(pidx) {
                    format_inline_closure(child, version, indent)
                } else {
                    format!("closure({pidx})")
                };
                let mut st = RegState::temp(expr);
                st.closure_proto = Some(pidx);
                // If this closure is bound directly to a local variable, emit `local function name(...)`
                let next_pc = pc + 1 + upval_skip;
                let next_is_set = insns.get(next_pc).is_some_and(|n| {
                    matches!(n.op, Op::SetGlobal | Op::SetTabUp | Op::SetField | Op::SetTable)
                });
                if !next_is_set
                    && let Some(lname) = local_name_at(proto, insn.a, next_pc)
                    && let Some(child) = proto.protos.get(pidx)
                {
                    declared.insert(lname.clone());
                    emit_named_function(child, version, &lname, indent, true, out);
                    regs.insert(insn.a, RegState::local(lname));
                } else {
                    regs.insert(insn.a, st);
                }
                pc += upval_skip;
            }
            Op::Call | Op::TailCall => {
                let call_expr = format_call(proto, regs, insn, pc, last_vararg_reg);
                last_vararg_reg = None;
                let next_is_tfor = insns.get(pc + 1).is_some_and(|n| {
                    n.op == Op::TForPrep
                        || (n.op == Op::Jmp
                            && bytecode::jump_target(n, version).is_some_and(|t| {
                                insns
                                    .get(t)
                                    .is_some_and(|ti| matches!(ti.op, Op::TForCall | Op::TForLoop))
                            }))
                });
                if insn.op == Op::TailCall {
                    out.push(format!("{indent}return {call_expr}"));
                    // Skip the dead verifier `RETURN` immediately following `TAILCALL`.
                    if insns
                        .get(pc + 1)
                        .is_some_and(|n| matches!(n.op, Op::Return | Op::Return0 | Op::Return1))
                    {
                        pc += 1;
                    }
                } else if next_is_tfor {
                    // Iterator call right before `TFORPREP` / generic `for`: keep as temp in `insn.a`.
                    regs.insert(insn.a, RegState::temp(call_expr));
                } else if insn.c == 1 {
                    // 0 return values -> statement call
                    out.push(format!("{indent}{call_expr}"));
                } else if insn.c == 2 {
                    // 1 return value
                    assign_reg(proto, regs, declared, out, indent, insn.a, call_expr, pc, force_mat);
                } else if insn.c == 0 {
                    // Variable return values passed into an enclosing CALL/RETURN
                    regs.insert(insn.a, RegState::temp(call_expr));
                    last_vararg_reg = Some(insn.a);
                } else {
                    // Multiple return values: `local x, y = f(...)`
                    let nret = (insn.c - 1) as u8;
                    let mut lhs_names = Vec::new();
                    let mut any_new = false;
                    for k in 0..nret {
                        let r = insn.a + k;
                        let name = local_name_at(proto, r, pc + 1)
                            .unwrap_or_else(|| format!("v{r}"));
                        if declared.insert(name.clone()) {
                            any_new = true;
                        }
                        regs.insert(r, RegState::local(name.clone()));
                        lhs_names.push(name);
                    }
                    let kw = if any_new { "local " } else { "" };
                    out.push(format!("{indent}{kw}{} = {call_expr}", lhs_names.join(", ")));
                }
            }
            Op::Return0 => {
                out.push(format!("{indent}return"));
            }
            Op::Return1 => {
                let v = read_reg(proto, regs, insn.a, pc);
                out.push(format!("{indent}return {v}"));
            }
            Op::Return => {
                if insn.b == 1 {
                    out.push(format!("{indent}return"));
                } else if insn.b == 0 {
                    // From `A` up to the stack's top: the last a call's or
                    // `...`'s values.
                    let top = last_vararg_reg.filter(|&t| t >= insn.a).unwrap_or(insn.a);
                    let vals: Vec<String> = (insn.a..=top).map(|r| read_reg(proto, regs, r, pc)).collect();
                    out.push(format!("{indent}return {}", vals.join(", ")));
                } else {
                    let n = (insn.b - 1) as u8;
                    let vals: Vec<String> = (0..n)
                        .map(|k| read_reg(proto, regs, insn.a + k, pc))
                        .collect();
                    out.push(format!("{indent}return {}", vals.join(", ")));
                }
            }
            Op::VarArg => {
                // Values wanted plus one (0: all of them, up to the stack's
                // top): `C` in 5.4, `B` before.
                let want = if version == LuaVersion::V54 { insn.c } else { insn.b };
                if want == 0 {
                    regs.insert(insn.a, RegState::temp("...".into()));
                    last_vararg_reg = Some(insn.a);
                } else if want <= 2 {
                    assign_reg(proto, regs, declared, out, indent, insn.a, "...".into(), pc, false);
                } else {
                    // `local a, b = ...`
                    let mut names = Vec::new();
                    let mut any_new = false;
                    for k in 0..(want - 1) as u8 {
                        let r = insn.a + k;
                        let name = local_name_at(proto, r, pc + 1).unwrap_or_else(|| format!("v{r}"));
                        any_new |= declared.insert(name.clone());
                        regs.insert(r, RegState::local(name.clone()));
                        names.push(name);
                    }
                    let kw = if any_new { "local " } else { "" };
                    out.push(format!("{indent}{kw}{} = ...", names.join(", ")));
                }
            }
            Op::MmBin | Op::MmBinI | Op::MmBinK | Op::VarArgPrep | Op::Close | Op::Tbc | Op::ExtraArg => {
                // Metadata / metamethod / upvalue-closing hints — no direct Lua statement.
            }
            _ => {}
        }

        pc += 1;
    }
}

fn emit_named_function(
    child: &LuaProto,
    version: LuaVersion,
    name: &str,
    indent: &str,
    is_local: bool,
    out: &mut Vec<String>,
) {
    let kw = if is_local { "local function" } else { "function" };
    let params = format_params(child);
    if is_local || is_funcname(name) {
        out.push(format!("{indent}{kw} {name}({params})"));
    } else {
        // (`a[i]`, `_G["x y"]`: not a name `function NAME()` takes.)
        out.push(format!("{indent}{name} = function({params})"));
    }
    let body = decompile_proto_lines(child, version, &format!("{indent}    "));
    out.extend(body);
    out.push(format!("{indent}end"));
}

fn format_inline_closure(child: &LuaProto, version: LuaVersion, indent: &str) -> String {
    let params = format_params(child);
    let body = decompile_proto_lines(child, version, &format!("{indent}    "));
    if body.is_empty() {
        format!("function({params}) end")
    } else {
        format!("function({params})\n{}\n{indent}end", body.join("\n"))
    }
}

fn format_call(
    proto: &LuaProto,
    regs: &HashMap<u8, RegState>,
    insn: &Insn,
    pc: usize,
    last_vararg_reg: Option<u8>,
) -> String {
    let is_method = regs
        .get(&insn.a)
        .and_then(|s| s.method_self.as_ref())
        .is_some();
    let callee = read_reg(proto, regs, insn.a, pc);
    let arg_start = if is_method { 2u8 } else { 1u8 };
    let mut args = Vec::new();
    if insn.b == 0 {
        // Variable number of arguments from `a + arg_start` up to `last_vararg_reg`
        let start_r = insn.a + arg_start;
        let top_r = last_vararg_reg.filter(|&t| t >= start_r).unwrap_or(start_r);
        for r in start_r..=top_r {
            if let Some(st) = regs.get(&r) {
                args.push(st.expr.clone());
            } else {
                args.push("...".into());
            }
        }
    } else if insn.b > arg_start as u16 {
        let count = insn.b as u8 - arg_start;
        for k in 0..count {
            args.push(read_reg(proto, regs, insn.a + arg_start + k, pc));
        }
    }
    let callee = if is_method { callee } else { prefix_expr(&callee) };
    format!("{callee}({})", args.join(", "))
}

/// Lua 5.4's metamethod events in `MMBIN*`'s `C` (ltm.h's `TMS`).
const MM_SUB: u16 = 7;
const MM_SHL: u16 = 16;

fn bin_op_str(op: Op) -> &'static str {
    match op {
        Op::Add | Op::AddK => "+",
        Op::Sub | Op::SubK => "-",
        Op::Mul | Op::MulK => "*",
        Op::Mod | Op::ModK => "%",
        Op::Pow | Op::PowK => "^",
        Op::Div | Op::DivK => "/",
        Op::IDiv | Op::IDivK => "//",
        Op::BAnd | Op::BAndK => "&",
        Op::BOr | Op::BOrK => "|",
        Op::BXor | Op::BXorK => "~",
        Op::Shl => "<<",
        Op::Shr => ">>",
        _ => "?",
    }
}

/// Decode a Lua comparison/test instruction into the condition that *enters*
/// the body (i.e., when the following `JMP` is NOT taken).
fn decode_cond(
    proto: &LuaProto,
    version: LuaVersion,
    insn: &Insn,
    regs: &HashMap<u8, RegState>,
    pc: usize,
) -> Option<String> {
    // In Lua, a comparison `if (lhs op rhs) ~= k then pc++` skips the following JMP
    // when `(lhs op rhs) == k`! Wait:
    // - Lua 5.1-5.3: `if ((RK(B) op RK(C)) ~= A) then pc++` -> JMP is TAKEN when `(B op C) == A`,
    //   so the body (JMP NOT taken) runs when `(B op C) != A`!
    //   Wait: actually in Lua 5.1-5.3: `if ((RK(B) == RK(C)) ~= A) then pc++` -> when A==0,
    //   if B==C is true, `true ~= false` is TRUE -> skips JMP -> enters body (`B == C`)!
    //   When A==1, if B==C is false, `false ~= true` is TRUE -> skips JMP -> enters body (`B ~= C`)!
    // - Lua 5.4: `if ((R[A] op R[B]) ~= k) then pc++` -> when k==false, enters body if `R[A] op R[B]`;
    //   when k==true, enters body if `not (R[A] op R[B])`!
    match version {
        LuaVersion::V54 => {
            let neg = insn.k;
            match insn.op {
                Op::Eq => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let b = read_reg(proto, regs, insn.b as u8, pc);
                    Some(binop(&a, if neg { "~=" } else { "==" }, &b))
                }
                Op::Lt => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let b = read_reg(proto, regs, insn.b as u8, pc);
                    Some(if neg { unop("not ", &binop(&a, "<", &b)) } else { binop(&a, "<", &b) })
                }
                Op::Le => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let b = read_reg(proto, regs, insn.b as u8, pc);
                    Some(if neg { unop("not ", &binop(&a, "<=", &b)) } else { binop(&a, "<=", &b) })
                }
                Op::EqK => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let k = proto
                        .constants
                        .get(insn.b as usize)
                        .map(|c| konst(c, version))
                        .unwrap_or_else(|| format!("K[{}]", insn.b));
                    Some(binop(&a, if neg { "~=" } else { "==" }, &k))
                }
                Op::EqI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = insn.sb().to_string();
                    Some(binop(&a, if neg { "~=" } else { "==" }, &imm))
                }
                Op::LtI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = insn.sb().to_string();
                    Some(if neg { unop("not ", &binop(&a, "<", &imm)) } else { binop(&a, "<", &imm) })
                }
                Op::LeI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = insn.sb().to_string();
                    Some(if neg { unop("not ", &binop(&a, "<=", &imm)) } else { binop(&a, "<=", &imm) })
                }
                Op::GtI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = insn.sb().to_string();
                    Some(if neg { unop("not ", &binop(&a, ">", &imm)) } else { binop(&a, ">", &imm) })
                }
                Op::GeI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = insn.sb().to_string();
                    Some(if neg { unop("not ", &binop(&a, ">=", &imm)) } else { binop(&a, ">=", &imm) })
                }
                Op::Test => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    // `TEST A k`: the `JMP` is taken when `R[A]`'s truth is
                    // `k`, so the body runs when it isn't.
                    Some(if neg { unop("not ", &a) } else { a })
                }
                _ => None,
            }
        }
        _ => {
            let neg = insn.a != 0;
            match insn.op {
                Op::Eq => {
                    let b = read_rk(proto, regs, insn.b, version, pc);
                    let c = read_rk(proto, regs, insn.c, version, pc);
                    Some(binop(&b, if neg { "~=" } else { "==" }, &c))
                }
                Op::Lt => {
                    let b = read_rk(proto, regs, insn.b, version, pc);
                    let c = read_rk(proto, regs, insn.c, version, pc);
                    Some(if neg { unop("not ", &binop(&b, "<", &c)) } else { binop(&b, "<", &c) })
                }
                Op::Le => {
                    let b = read_rk(proto, regs, insn.b, version, pc);
                    let c = read_rk(proto, regs, insn.c, version, pc);
                    Some(if neg { unop("not ", &binop(&b, "<=", &c)) } else { binop(&b, "<=", &c) })
                }
                Op::Test => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    // `TEST A C`: the `JMP` is taken when `R(A)`'s truth is
                    // `C`, so the body runs when it isn't.
                    Some(if insn.c != 0 { unop("not ", &a) } else { a })
                }
                _ => None,
            }
        }
    }
}

/// Collect all string constants across a Lua chunk (for Kire's DB string table).
pub fn collect_strings(chunk: &LuaChunk) -> Vec<(u64, String)> {
    let mut seen: BTreeMap<u64, String> = BTreeMap::new();
    for proto in chunk.all_protos() {
        for (idx, c) in proto.constants.iter().enumerate() {
            if let LuaConst::Str(s) = c
                && s.len() >= 2
            {
                let va = proto.code_offset + 0x8000_0000 + (idx as u64);
                seen.entry(va).or_insert_with(|| s.clone());
            }
        }
    }
    seen.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decompiled(bytes: &[u8]) -> String {
        let chunk = crate::lua::parse(bytes).expect("a Lua chunk");
        decompile_chunk(&chunk)
    }

    #[test]
    fn operands_get_the_parentheses_lua_needs() {
        assert_eq!(binop("x + 1", "*", "2"), "(x + 1) * 2");
        assert_eq!(binop("x", "-", "x - 1"), "x - (x - 1)");
        assert_eq!(binop("x * 2", "+", "1"), "x * 2 + 1");
        assert_eq!(binop("-x", "^", "2"), "(-x) ^ 2");
        assert_eq!(binop("a .. b", "..", "c"), "(a .. b) .. c");
        assert_eq!(binop("a and b", "and", "c and d"), "a and b and c and d");
        assert_eq!(binop("a or b", "and", "c"), "(a or b) and c");
        assert_eq!(unop("-", "-1"), "-(-1)");
        assert_eq!(unop("not ", "a == b"), "not (a == b)");
        assert_eq!(prefix_expr("{ 10, 20 }"), "({ 10, 20 })");
        assert_eq!(prefix_expr("\"abc\""), "(\"abc\")");
        assert_eq!(prefix_expr("t.x[1](2)"), "t.x[1](2)");
        assert_eq!(prefix_expr("function(a) end"), "(function(a) end)");
        assert_eq!(negate_text("a == \"x y\""), "a ~= \"x y\"");
        assert_eq!(negate_text("not (a < b)"), "a < b");
        assert_eq!(negate_text("not x"), "x");
        assert_eq!(negate_text("a < b"), "not (a < b)");
        assert_eq!(negate_text("b + 5 ~= b"), "b + 5 == b");
        assert_eq!(negate_text("a == b and c"), "not (a == b and c)");
    }

    #[test]
    fn numbers_keep_their_type() {
        let v = LuaVersion::V54;
        assert_eq!(konst(&LuaConst::Float(3.0), v), "3.0");
        assert_eq!(konst(&LuaConst::Float(1e16), v), "1e16");
        assert_eq!(konst(&LuaConst::Float(0.5), v), "0.5");
        assert_eq!(konst(&LuaConst::Int(i64::MIN), v), "(-9223372036854775807 - 1)");
        // (5.1's numbers are all floats: written as integers.)
        assert_eq!(konst(&LuaConst::Float(3.0), LuaVersion::V51), "3");
        assert_eq!(crate::lua::format_lua_string(&crate::lua::lua_bytes(b"a\x01\xff2")), "\"a\\001\\2552\"");
    }

    #[test]
    fn a_lua_chunk_decompiles_to_lua_that_says_the_same() {
        // tests/fixtures/src/lua/exprs.lua, `luac5.4`.
        let dec = decompiled(include_bytes!("../../tests/fixtures/lua/exprs54.luac"));
        for want in [
            "local x, t = ...",
            "print((x + 1) * 2, x - (x - 1), 2 ^ (-x), (-x) ^ 2, 1 << x, x >> 1)",
            "print(3.0, 1e16, -0.0, \"a\\001\" .. \"2\", \"\\255\\000z\")",
            "print(({ 10, 20 })[2], (\"abc\"):upper(), #t .. \"\")",
            "print(5 + x, 5.2 + x, 2 - x, x << 1, x >> 2, 3 << x, x - 1 == x)",
        ] {
            assert!(dec.contains(want), "{want}\n{dec}");
        }
    }

    #[test]
    fn values_chosen_by_tests_and_tables_and_scopes() {
        // tests/fixtures/src/lua/values.lua, `luac5.4`.
        let dec = decompiled(include_bytes!("../../tests/fixtures/lua/values54.luac"));
        for want in [
            "local z = x > 1 and \"a\" or \"b\"",
            "local y = a and b.c or c(x)",
            "local w = a == b or c",
            "local u = a or b or c",
            "local mt = getmetatable(_G) or {}",
            "local s = not a and string.find(b, \"x\")",
            ";(Message or print)(\"message\")",
            "local t = { [0] = 10, n = select(\"#\", ...), 20, 30, ... }",
            "local i_2 = 100",
            "assert(i == 10)",
            "do return -n end",
            "(\"%d\"):format(3)",
        ] {
            assert!(dec.contains(want), "{want}\n{dec}");
        }
    }

    #[test]
    fn conditions_of_several_tests_are_one_condition() {
        // tests/fixtures/src/lua/conds.lua, `luac5.4` and `luac5.3` (whose
        // `TEST` and comparisons are coded differently).
        for bytes in [
            &include_bytes!("../../tests/fixtures/lua/conds54.luac")[..],
            &include_bytes!("../../tests/fixtures/lua/conds53.luac")[..],
        ] {
            let dec = decompiled(bytes);
            for want in [
                "local st, msg, x = ...",
                "assert(not st and not msg and x == 1)",
                "local ok = x ~= nil and x < 10",
                "if st and (msg or x) then",
                " and not st do",
                "if x == 5 or msg then break end",
            ] {
                assert!(dec.contains(want), "{want}\n{dec}");
            }
            assert!(!dec.contains("goto"), "{dec}");
        }
    }
}
