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

/// A name made for a function's own register or parameter (`v3`, `a0`,
/// `i5`), or another (`v3_2`) where one of its upvalues has it: a stripped
/// chunk's names come from registers, and the function that makes this
/// one may call its own `v3`.
fn own_name(proto: &LuaProto, base: String) -> String {
    let key = proto as *const LuaProto as usize;
    let taken = |n: &str| UPNAMES.with(|u| u.borrow().iter().any(|(&(p, _), v)| p == key && v == n));
    if !taken(&base) {
        return base;
    }
    (2..).map(|k| format!("{base}_{k}")).find(|n| !taken(n)).unwrap_or(base)
}

/// The variable a stripped chunk's register is: its parameter's (`a1`)
/// for a parameter's, else `v3` (`own_name`).
fn reg_var(proto: &LuaProto, r: u8) -> String {
    if r < proto.num_params {
        own_name(proto, format!("a{r}"))
    } else {
        own_name(proto, format!("v{r}"))
    }
}

fn format_params(proto: &LuaProto) -> String {
    let mut ps = Vec::new();
    for i in 0..proto.num_params {
        let name = proto
            .local_vars
            .get(i as usize)
            .filter(|lv| lv.start_pc == 0 && !lv.name.starts_with('('))
            .map(|lv| lv.name.clone())
            .unwrap_or_else(|| own_name(proto, format!("a{i}")));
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

/// The `do ... end` blocks of a function, from its locals' scopes: the
/// first instruction of the first declaration of locals whose scopes end
/// together, and that end (after the block's `CLOSE`, if one). Not a
/// loop's own locals, which their loop ends.
fn do_blocks(proto: &LuaProto, version: LuaVersion, insns: &[Insn]) -> HashMap<usize, Vec<usize>> {
    let mut groups: HashMap<usize, (usize, u8)> = HashMap::new(); // end -> (first start, its register)
    for (k, lv) in proto.local_vars.iter().enumerate() {
        let (s, e) = (lv.start_pc as usize, lv.end_pc as usize);
        if lv.name.starts_with('(') || s == 0 || e <= s || e > insns.len() {
            continue;
        }
        // (A loop's variables start at its body.)
        if let Some(prev) = insns.get(s - 1)
            && (matches!(prev.op, Op::ForPrep | Op::TForPrep)
                || (prev.op == Op::Jmp && bytecode::jump_target(prev, version).is_some_and(|t| insns.get(t).is_some_and(|i| i.op == Op::TForCall))))
        {
            continue;
        }
        let reg = proto.local_vars[..k]
            .iter()
            .filter(|o| (o.start_pc as usize) <= s && s < o.end_pc as usize)
            .count() as u8;
        let g = groups.entry(e).or_insert((s, reg));
        if s < g.0 {
            *g = (s, reg);
        }
    }
    let mut starts: HashMap<usize, Vec<usize>> = HashMap::new();
    for (e, (s, reg)) in groups {
        // Back over the instructions that work out the first one's value:
        // they write its register or those above.
        let mut b = s;
        while b > 0 {
            let i = &insns[b - 1];
            let part = match i.op {
                Op::ExtraArg | Op::MmBin | Op::MmBinI | Op::MmBinK => true,
                Op::Call => i.c != 1 && i.a >= reg,
                Op::Jmp => bytecode::jump_target(i, version).is_some_and(|t| t > b - 1 && t <= s),
                Op::Test | Op::TestSet | Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI => {
                    b - 1 + 1 < s
                }
                _ => is_operand_insn(i, version) && i.a >= reg || matches!(i.op, Op::NewTable | Op::Closure | Op::LoadNil | Op::VarArg) && i.a >= reg,
            };
            if !part {
                break;
            }
            b -= 1;
        }
        let end = if insns.get(e).is_some_and(|i| i.op == Op::Close && i.a >= reg) { e + 1 } else { e };
        // (A jump from outside into it would go to a label the block
        // hides: no block. Its first instruction is labelled before `do`.)
        let jumps_in = insns.iter().enumerate().any(|(k, i)| {
            (k < b || k >= end) && bytecode::jump_target(i, version).is_some_and(|t| t > b && t < end)
        });
        if !jumps_in {
            starts.entry(b).or_default().push(end);
        }
    }
    starts
}

/// Whether `insns[head..=last]` is a loop nested in the code: every jump
/// in it lands in it or just after it (a `break`), and none from outside
/// lands inside it after its start.
fn loop_nested(insns: &[Insn], version: LuaVersion, head: usize, last: usize) -> bool {
    insns.iter().enumerate().all(|(k, i)| {
        let Some(t) = bytecode::jump_target(i, version) else {
            return true;
        };
        if (head..=last).contains(&k) { (head..=last + 1).contains(&t) } else { !(head < t && t <= last) }
    })
}

/// Whether the loop at `head` starts with its condition: operands, then a
/// test whose jump leaves the loop (a `while` with a `goto` back to its
/// start too, which stays a `while`).
fn while_like(
    proto: &LuaProto,
    insns: &[Insn],
    version: LuaVersion,
    head: usize,
    last: usize,
    materialized: &HashSet<u8>,
) -> bool {
    let mut k = head;
    while k < last && is_operand_insn(&insns[k], version) {
        // (Not where an operand is a statement: given to a local, or
        // stripped, to a register used again.)
        let i = &insns[k];
        let writes = !matches!(i.op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg);
        if writes
            && (local_name_at(proto, i.a, k + 1).is_some() || (proto.local_vars.is_empty() && materialized.contains(&i.a)))
        {
            return false;
        }
        k += 1;
    }
    k < last
        && is_test_op(insns[k].op)
        && insns.get(k + 1).is_some_and(|j| j.op == Op::Jmp && bytecode::jump_target(j, version) == Some(last + 1))
}

/// Whether an instruction is a test (its next, a `JMP`, taken or skipped).
fn is_test_op(op: Op) -> bool {
    matches!(
        op,
        Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test | Op::TestSet
    )
}

/// At the end of a loop's body (`indent` the loop's): the label of its
/// end, where a `goto` goes on with the next time round (`continue`).
fn loop_end_label(out: &mut Vec<String>, indent: &str, end: usize) {
    if label_here(end) {
        out.push(format!("{indent}    ::L_{end}::"));
    }
}

/// Whether nothing but a return of no values, a jump or a `CLOSE` is left
/// in `insns[from..to]`: no statement for a block's locals to be hidden
/// from.
fn trailing_only(insns: &[Insn], from: usize, to: usize) -> bool {
    insns[from..to.min(insns.len())].iter().all(|i| {
        matches!(i.op, Op::Return0 | Op::Jmp | Op::Close | Op::ForLoop | Op::TForLoop)
            || (i.op == Op::Return && i.b == 1)
    })
}

/// The lowest register of the locals that start in `insns[from..to]`.
fn local_regs_from(proto: &LuaProto, from: usize, to: usize) -> Option<u8> {
    proto
        .local_vars
        .iter()
        .enumerate()
        .filter(|(_, lv)| (lv.start_pc as usize) >= from && (lv.start_pc as usize) < to)
        .map(|(k, lv)| {
            proto.local_vars[..k]
                .iter()
                .filter(|o| o.start_pc <= lv.start_pc && lv.start_pc < o.end_pc)
                .count() as u8
        })
        .min()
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
            if idx == 0 && VERSION.with(|v| v.get()) != Some(LuaVersion::V51) {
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
            // (An empty table, `type{}`; 5.4's `EXTRAARG` after it.)
            | Op::NewTable
            | Op::ExtraArg
    ) || (i.op == Op::Call && matches!(i.c, 0 | 2))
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
            // (An operand given to a named local is a statement; a
            // metamethod's fallback names its operand, writes nothing.)
            if !matches!(insns[q].op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg)
                && local_name_at(proto, insns[q].a, q + 1).is_some()
            {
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
        // A value's operands written from its register on are its
        // temporaries (Lua gives an expression's the registers above the
        // locals), though a stripped chunk's reuse of them makes them
        // variables elsewhere.
        let temps = match used {
            CondUse::Value { reg, .. } => run[1..].iter().all(|n| {
                (n.start..n.test).all(|q| matches!(insns[q].op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg) || insns[q].a >= reg)
            }),
            CondUse::Branch { .. } => false,
        };
        for (i, n) in run.iter().enumerate() {
            if i > 0 {
                if (n.start..n.test).any(label_wanted) {
                    ok = false;
                    break;
                }
                let mut scratch = Vec::new();
                let was = NO_NAMES.with(|f| f.replace(temps || f.get()));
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
    if matches!(version, LuaVersion::LJ20 | LuaVersion::LJ21) {
        let mut lines = super::luajit::decompile_proto_lines(proto, version, indent);
        polish_lua_lines(&mut lines);
        return lines;
    }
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
    polish_lua_lines(&mut lines);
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
        let name = local_name_at(proto, i, 0).unwrap_or_else(|| own_name(proto, format!("a{i}")));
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
            if elems.is_empty() {
                return "{}".into();
            }
            return format!("{{ {} }}", elems.join(", "));
        }
        return st.expr.clone();
    }
    local_name_at(proto, r, pc).unwrap_or_else(|| reg_var(proto, r))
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
    /// The ends of the `do` blocks being written, innermost last.
    static DO_ENDS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The chunk's version, for `assign_reg`'s look ahead (set by `emit_range`).
    static VERSION: std::cell::Cell<Option<LuaVersion>> = const { std::cell::Cell::new(None) };
}

/// What an instruction does with register `r`.
#[derive(PartialEq)]
enum RegUse {
    Reads,
    Writes,
    Neither,
    /// A jump, test or return: the look ahead ends here.
    Stops,
}

fn reg_use(i: &Insn, r: u8, version: LuaVersion) -> RegUse {
    let v54 = version == LuaVersion::V54;
    let r16 = u16::from(r);
    // A 5.1-5.3 `RK` operand (a constant from 256 on); a 5.4 register.
    let rk = |x: u16| if v54 { x == r16 } else { x < 256 && x == r16 };
    let from = |a: u8, n: u16| n == 0 && r >= a || r16 >= u16::from(a) && r16 < u16::from(a) + n;
    let reads = match i.op {
        Op::Move | Op::GetI | Op::GetField | Op::Unm | Op::BNot | Op::Not | Op::Len => i.b == r16,
        Op::AddI | Op::ShrI | Op::ShlI | Op::AddK | Op::SubK | Op::MulK | Op::ModK | Op::PowK => i.b == r16,
        Op::DivK | Op::IDivK | Op::BAndK | Op::BOrK | Op::BXorK => i.b == r16,
        Op::SetUpval | Op::SetGlobal | Op::Tbc | Op::Return1 => i.a == r,
        Op::GetTabUp => !v54 && rk(i.c),
        Op::GetTable => i.b == r16 || rk(i.c),
        Op::SetTabUp => (!v54 && rk(i.b)) || (!i.k || !v54) && rk(i.c),
        Op::SetTable => i.a == r || rk(i.b) || (!i.k || !v54) && rk(i.c),
        Op::SetI | Op::SetField => i.a == r || (!i.k || !v54) && rk(i.c),
        Op::Self_ => i.b == r16 || (!i.k || !v54) && rk(i.c),
        Op::Add | Op::Sub | Op::Mul | Op::Mod | Op::Pow | Op::Div | Op::IDiv => rk(i.b) || rk(i.c),
        Op::BAnd | Op::BOr | Op::BXor | Op::Shl | Op::Shr => rk(i.b) || rk(i.c),
        // (A metamethod's fallback names the operands its operation read
        // already: no read of its own.)
        Op::Concat if v54 => from(i.a, i.b.max(1)),
        Op::Concat => r16 >= i.b && r16 <= i.c,
        Op::Eq | Op::Lt | Op::Le if v54 => i.a == r || i.b == r16,
        Op::Eq | Op::Lt | Op::Le => rk(i.b) || rk(i.c),
        Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test => i.a == r,
        Op::TestSet => i.b == r16,
        Op::Call | Op::TailCall => from(i.a, i.b),
        Op::Return => from(i.a, i.b.saturating_sub(1)) && i.b != 1,
        Op::SetList => from(i.a, if i.b == 0 { 0 } else { i.b + 1 }),
        _ => false,
    };
    if reads {
        return RegUse::Reads;
    }
    match i.op {
        Op::Jmp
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
        | Op::TestSet
        | Op::TailCall
        | Op::Return
        | Op::Return0
        | Op::Return1
        | Op::ForLoop
        | Op::ForPrep
        | Op::TForPrep
        | Op::TForCall
        | Op::TForLoop
        | Op::LoadBool
        | Op::LFalseSkip
        | Op::Unknown(_) => RegUse::Stops,
        Op::LoadNil if version == LuaVersion::V51 => {
            if r16 >= u16::from(i.a) && r16 <= i.b { RegUse::Writes } else { RegUse::Neither }
        }
        Op::LoadNil => {
            if from(i.a, i.b + 1) { RegUse::Writes } else { RegUse::Neither }
        }
        Op::Call => {
            if from(i.a, i.c.saturating_sub(1)) && i.c != 1 { RegUse::Writes } else { RegUse::Neither }
        }
        Op::VarArg => {
            let n = if v54 { i.c } else { i.b };
            if from(i.a, n.saturating_sub(1)) && n != 1 { RegUse::Writes } else { RegUse::Neither }
        }
        Op::Self_ => {
            if r == i.a || r16 == u16::from(i.a) + 1 { RegUse::Writes } else { RegUse::Neither }
        }
        Op::SetUpval
        | Op::SetGlobal
        | Op::SetTabUp
        | Op::SetTable
        | Op::SetI
        | Op::SetField
        | Op::SetList
        | Op::MmBin
        | Op::MmBinI
        | Op::MmBinK
        | Op::Close
        | Op::Tbc
        | Op::VarArgPrep
        | Op::ExtraArg => RegUse::Neither,
        _ => {
            if i.a == r { RegUse::Writes } else { RegUse::Neither }
        }
    }
}

/// `reg_use`, and a closure made reads the registers it takes as upvalues.
fn reg_use_in(proto: &LuaProto, i: &Insn, r: u8, version: LuaVersion) -> RegUse {
    if i.op == Op::Closure
        && let Some(child) = proto.protos.get(i.bx as usize)
        && version != LuaVersion::V51
        && child.upvalues.iter().any(|u| u.instack && u.idx == r)
    {
        return RegUse::Reads;
    }
    reg_use(i, r, version)
}

/// Whether register `r` is read after `pc` before it's written again, as
/// far as the code runs straight on (a jump or test ends the look: not
/// known, taken as not read).
fn read_later(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    for k in pc + 1..proto.code.len().min(pc + 256) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        match reg_use_in(proto, &i, r, version) {
            RegUse::Reads => return true,
            RegUse::Writes | RegUse::Stops => return false,
            RegUse::Neither => {}
        }
    }
    false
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
    let indent_multiline = |val: &str, ind: &str| -> String {
        if !ind.is_empty() && val.contains('\n') && val.ends_with("\nend") {
            let mut lines_iter = val.split('\n');
            let first = lines_iter.next().unwrap_or("");
            let mut res = String::from(first);
            for l in lines_iter {
                res.push('\n');
                res.push_str(ind);
                res.push_str(l);
            }
            res
        } else {
            val.to_string()
        }
    };
    if let Some(lname) = local_name_at(proto, reg, pc + 1).or_else(|| local_name_at(proto, reg, pc)) {
        write_first(proto, regs, declared, out, indent, &lname, pc, Some(reg));
        let e = indent_multiline(&expr, indent);
        if declared.insert(lname.clone()) {
            out.push(format!("{indent}local {lname} = {e}"));
        } else {
            out.push(format!("{indent}{lname} = {e}"));
        }
        regs.insert(reg, RegState::local(lname));
    } else if force_emit || (has_call(&expr) && call_would_move(proto, pc, reg)) {
        let vname = reg_var(proto, reg);
        write_first(proto, regs, declared, out, indent, &vname, pc, Some(reg));
        let e = indent_multiline(&expr, indent);
        if declared.insert(vname.clone()) {
            out.push(format!("{indent}local {vname} = {e}"));
        } else {
            out.push(format!("{indent}{vname} = {e}"));
        }
        regs.insert(reg, RegState::local(vname));
    } else {
        regs.insert(reg, RegState::temp(expr));
    }
}

/// Before a variable is given a new value: the temporaries still to be
/// written that read its value now (`i, a[i], a = j, i, i` keeps the
/// table `a` was before) are written first, to `local vN`, or they'd read
/// the new one. (`except`: the register being written.)
#[allow(clippy::too_many_arguments)]
fn write_first(
    proto: &LuaProto,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
    name: &str,
    pc: usize,
    except: Option<u8>,
) {
    let Some(version) = VERSION.with(|v| v.get()) else {
        return;
    };
    if NO_NAMES.with(|n| n.get()) {
        return;
    }
    let mut stale: Vec<u8> = regs
        .iter()
        .filter(|(r, st)| {
            Some(**r) != except
                && st.closure_proto.is_none()
                && st.method_self.is_none()
                && st.expr != reg_var(proto, **r)
                && local_name_at(proto, **r, pc).is_none()
                // (`_ENV` given another table: every global read so far,
                // written as a bare name, reads it.)
                && (name == "_ENV" || reads_name(&read_reg(proto, regs, **r, pc), name))
                && read_later(proto, version, pc, **r)
                && (st.table_elems.is_none() || !still_built(proto, version, pc, **r))
        })
        .map(|(r, _)| *r)
        .collect();
    stale.sort_unstable();
    for r in stale {
        let vname = reg_var(proto, r);
        if regs.get(&r).is_some_and(|st| st.expr == vname) {
            // (Written already, by the step for one written before it.)
            continue;
        }
        // (A table being built: as far as it is, its later elements set
        // on the variable.)
        let v = read_reg(proto, regs, r, pc);
        // (Written to its variable, that variable changes too: what reads
        // it goes first, `v10[v11]` before `v11 = { ... }`.)
        write_first_nested(proto, regs, declared, out, indent, &vname, pc, Some(r));
        let kw = if declared.insert(vname.clone()) { "local " } else { "" };
        out.push(format!("{indent}{kw}{vname} = {v}"));
        regs.insert(r, RegState::local(vname));
    }
}

thread_local! {
    /// How deep `write_first` is in itself (a value reading another that
    /// reads it back would go round for ever).
    static WRITE_FIRST_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// `write_first` for a variable about to be given a value it is written
/// to, as deep as 8.
#[allow(clippy::too_many_arguments)]
fn write_first_nested(
    proto: &LuaProto,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
    name: &str,
    pc: usize,
    except: Option<u8>,
) {
    let depth = WRITE_FIRST_DEPTH.with(|d| d.get());
    if depth >= 8 {
        return;
    }
    WRITE_FIRST_DEPTH.with(|d| d.set(depth + 1));
    write_first(proto, regs, declared, out, indent, name, pc, except);
    WRITE_FIRST_DEPTH.with(|d| d.set(depth));
}

/// Whether the Lua expression `e` calls a function (`f(`, `o:m(`,
/// `f "s"` aside).
fn has_call(e: &str) -> bool {
    let b = e.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut last = b' ';
    for (k, &c) in b.iter().enumerate() {
        if let Some(q) = in_str {
            if c == b'\\' {
                continue;
            }
            if c == q && (k == 0 || b[k - 1] != b'\\') {
                in_str = None;
            }
            continue;
        }
        match c {
            b'"' | b'\'' => in_str = Some(c),
            b'(' if last.is_ascii_alphanumeric() || matches!(last, b'_' | b')' | b']') => return true,
            _ => {}
        }
        if c != b' ' {
            last = c;
        }
    }
    false
}

/// Whether a call's value put in register `reg` at `pc`, left for where
/// it's read, would run after something it runs before: a store, a jump
/// or test, its register written first, or another call, unless that
/// call's value goes (through other such calls) into the instruction
/// that reads `reg`, after it (Lua reads a call's arguments, a table's
/// elements, a concatenation's parts in register order).
fn call_would_move(proto: &LuaProto, pc: usize, reg: u8) -> bool {
    let Some(version) = VERSION.with(|v| v.get()) else {
        return false;
    };
    let top = proto.max_stack_size.max(reg + 1);
    let reads = |x: &Insn, r: u8| reg_use_in(proto, x, r, version) == RegUse::Reads;
    // Tables built after it: stores into them aren't seen elsewhere.
    let mut fresh: HashSet<u8> = HashSet::new();
    let mut between: Vec<Insn> = Vec::new();
    let mut targets: Vec<usize> = Vec::new();
    for k in pc + 1..proto.code.len().min(pc + 256) {
        // (A local starting here is the value, written where it starts.)
        if local_name_at(proto, reg, k).is_some() && local_name_at(proto, reg, pc + 1).is_none() {
            return between.iter().any(|i| i.op == Op::Call) || targets.iter().any(|&t| t <= pc || t > k);
        }
        let i = bytecode::decode_insn(k, proto.code[k], version);
        let read_here = match i.op {
            // (A loop's start reads its start, limit and step.)
            Op::ForPrep => reg >= i.a && reg <= i.a.saturating_add(2),
            _ => reads(&i, reg),
        };
        if read_here {
            // Every jump between lands between, or here: each way from
            // the call comes here (a value chosen by tests, `a == (b ~= 0)`).
            if targets.iter().any(|&t| t <= pc || t > k) {
                return true;
            }
            // The values that go into this instruction, back through the
            // instructions between: each call between must be one.
            let mut into: HashSet<u8> = (0..top).filter(|&r| reads(&i, r)).collect();
            for b in between.iter().rev() {
                let gives = b.op == Op::Call || is_operand_insn(b, version) || b.op == Op::NewTable;
                if gives && into.contains(&b.a) {
                    into.extend((0..top).filter(|&r| reads(b, r)));
                } else if b.op == Op::Call {
                    return true;
                }
            }
            return false;
        }
        match reg_use_in(proto, &i, reg, version) {
            RegUse::Writes => return true,
            RegUse::Stops => match i.op {
                Op::Jmp => match bytecode::jump_target(&i, version) {
                    Some(t) => targets.push(t),
                    None => return true,
                },
                // (Each followed by its `JMP`.)
                Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test => {}
                Op::TestSet | Op::LFalseSkip if i.a != reg => {}
                Op::LoadBool if i.a != reg => {
                    if i.c != 0 {
                        targets.push(k + 2);
                    }
                }
                _ => return true,
            },
            _ => {}
        }
        match i.op {
            Op::NewTable => {
                fresh.insert(i.a);
            }
            Op::SetTable | Op::SetI | Op::SetField | Op::SetList if fresh.contains(&i.a) => {}
            Op::SetTabUp
            | Op::SetTable
            | Op::SetI
            | Op::SetField
            | Op::SetList
            | Op::SetUpval
            | Op::SetGlobal
            | Op::Close
            | Op::Tbc => return true,
            _ => {}
        }
        between.push(i);
    }
    true
}

/// Whether an instruction writes its `A` register (or some from it).
fn writes_reg(i: &Insn, r: u8, version: LuaVersion) -> bool {
    // (A loop's own: its counter and variable, the generic loop's values.)
    match i.op {
        Op::ForPrep | Op::ForLoop => return r >= i.a && r <= i.a.saturating_add(3),
        Op::TForCall => return r > i.a.saturating_add(2),
        _ => {}
    }
    match reg_use(i, r, version) {
        RegUse::Writes => true,
        _ => {
            i.a == r
                && !matches!(
                    i.op,
                    Op::Jmp
                        | Op::ExtraArg
                        | Op::VarArgPrep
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
                        | Op::SetTabUp
                        | Op::SetUpval
                        | Op::SetGlobal
                        | Op::MmBin
                        | Op::MmBinI
                        | Op::MmBinK
                        | Op::Return
                        | Op::Return0
                        | Op::Return1
                        | Op::TailCall
                        | Op::Close
                        | Op::Tbc
                        | Op::ForPrep
                        | Op::ForLoop
                        | Op::TForPrep
                        | Op::TForCall
                        | Op::TForLoop
                        | Op::Unknown(_)
                )
        }
    }
}

/// Before a loop (`insns[from..=to]`): a register it reads before it
/// writes it, and writes, holds one value each time round, so a value
/// from before the loop kept as text (`nil`, a stripped chunk's register
/// used again) is written to its variable first: `while not nil do`
/// read the loop's `a = nil` each time. (`below`: only registers under
/// it, a `for` loop's own being from it on.)
#[allow(clippy::too_many_arguments)]
fn loop_values_first(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    from: usize,
    to: usize,
    below: Option<u8>,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
) {
    if NO_NAMES.with(|n| n.get()) || to >= insns.len() || from > to {
        return;
    }
    let mut keys: Vec<u8> = regs
        .iter()
        .filter(|(r, st)| {
            below.is_none_or(|b| **r < b)
                && st.closure_proto.is_none()
                && st.method_self.is_none()
                && st.table_elems.is_none()
                && st.expr != reg_var(proto, **r)
                && local_name_at(proto, **r, from).is_none()
        })
        .map(|(r, _)| *r)
        .collect();
    keys.sort_unstable();
    for r in keys {
        let range = &insns[from..=to];
        let written = range.iter().any(|i| writes_reg(i, r, version));
        let read_first = range
            .iter()
            .find_map(|i| match reg_use_in(proto, i, r, version) {
                // (Up to the stack's top: values just put there.)
                RegUse::Reads
                    if matches!(i.op, Op::Call | Op::TailCall | Op::Return | Op::SetList) && i.b == 0 && r > i.a =>
                {
                    None
                }
                RegUse::Reads => Some(true),
                RegUse::Writes => Some(false),
                _ if writes_reg(i, r, version) => Some(false),
                _ => None,
            })
            .unwrap_or(false);
        // (Or written in it and read after it: the value it leaves.)
        let read_after = written && !read_first && read_later(proto, version, to, r);
        if written && (read_first || read_after) {
            let vname = reg_var(proto, r);
            if regs.get(&r).is_some_and(|st| st.expr == vname) {
                continue;
            }
            let v = read_reg(proto, regs, r, from);
            write_first_nested(proto, regs, declared, out, indent, &vname, from, Some(r));
            let kw = if declared.insert(vname.clone()) { "local " } else { "" };
            out.push(format!("{indent}{kw}{vname} = {v}"));
            regs.insert(r, RegState::local(vname));
        }
    }
}

/// A store into the table being built in register `t` (`SETTABLE`,
/// `SETFIELD`, `SETI` at `pc`) whose key or value is read from one of
/// `operands`, a variable written again before the table is used: put in
/// the constructor, the variable would be read when it has its later
/// value (stripped sort.lua's `{[v15] = 1, [v15] = 2}` with `v15` set to
/// -10, -9, ... between). Not when a `SETLIST` follows, which a table
/// written out would lose.
fn store_reads_changed(
    proto: &LuaProto,
    regs: &HashMap<u8, RegState>,
    version: LuaVersion,
    pc: usize,
    t: u8,
    operands: &[u8],
) -> bool {
    if NO_NAMES.with(|n| n.get()) {
        return false;
    }
    // Never fold a self-referential store (e.g. `Vec.__index = Vec`) into the
    // table constructor, or `Vec` would evaluate to a second empty `{}`.
    if operands.contains(&t) {
        return true;
    }
    let vars: Vec<u8> = operands
        .iter()
        .copied()
        .filter(|&r| r != t && regs.get(&r).is_some_and(|st| declared_var(proto, r, &st.expr)))
        .collect();
    if vars.is_empty() {
        return false;
    }
    let mut changed = false;
    for k in pc + 1..proto.code.len().min(pc + 256) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if i.a == t && i.op == Op::SetList {
            return false;
        }
        if vars.iter().any(|&r| writes_reg(&i, r, version)) {
            changed = true;
        }
        let tu = reg_use_in(proto, &i, t, version);
        let into_t = i.a == t && matches!(i.op, Op::SetTable | Op::SetField | Op::SetI);
        if !into_t && tu != RegUse::Neither {
            return changed;
        }
    }
    changed
}

/// Whether `expr`, held by register `r`, is that register's own variable
/// (`v15`): a stripped chunk's register used again.
fn declared_var(proto: &LuaProto, r: u8, expr: &str) -> bool {
    expr == reg_var(proto, r)
}

/// The table being built in register `t` written out to its variable
/// (`local v13 = { ... }`), so what follows stores into it.
#[allow(clippy::too_many_arguments)]
fn table_written_out(
    proto: &LuaProto,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
    t: u8,
    pc: usize,
) {
    let vname = reg_var(proto, t);
    let v = read_reg(proto, regs, t, pc);
    write_first_nested(proto, regs, declared, out, indent, &vname, pc, Some(t));
    let kw = if declared.insert(vname.clone()) { "local " } else { "" };
    out.push(format!("{indent}{kw}{vname} = {v}"));
    regs.insert(t, RegState::local(vname));
}

/// Whether the value put in register `r` at `pc` needs its variable (a
/// stripped chunk's register used again): unless it is read once, the
/// first read reached with no jump or test before (where branches join, a
/// value left in one branch is lost) and no second read on any way on
/// from it. Then a table, function or constant stands in its reader, not
/// built or written again where each reads it.
fn read_again(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    let open = |i: &Insn| matches!(i.op, Op::Call | Op::TailCall | Op::Return | Op::SetList) && i.b == 0 && r > i.a;
    // The first read, straight on.
    let mut first = None;
    for k in pc + 1..proto.code.len().min(pc + 256) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        match reg_use_in(proto, &i, r, version) {
            RegUse::Reads if !open(&i) => {
                first = Some(i);
                break;
            }
            RegUse::Stops => return !matches!(i.op, Op::Return0 | Op::Return | Op::Return1 | Op::TailCall),
            _ if writes_reg(&i, r, version) => return false,
            _ => {}
        }
    }
    let Some(first) = first else {
        return true;
    };
    if writes_reg(&first, r, version) {
        return false;
    }
    // Every way on from it: another read.
    let mut todo: Vec<usize> = successors(&first, version);
    let mut seen: HashSet<usize> = HashSet::new();
    while let Some(k) = todo.pop() {
        if k >= proto.code.len() || !seen.insert(k) {
            continue;
        }
        if seen.len() > 4096 {
            return true;
        }
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if !open(&i) && reg_use_in(proto, &i, r, version) == RegUse::Reads {
            return true;
        }
        if writes_reg(&i, r, version) {
            continue;
        }
        todo.extend(successors(&i, version));
    }
    false
}

/// Where the code goes on from an instruction.
fn successors(i: &Insn, version: LuaVersion) -> Vec<usize> {
    let next = i.pc + 1;
    let target = bytecode::jump_target(i, version);
    match i.op {
        Op::Return | Op::Return0 | Op::Return1 | Op::TailCall => vec![],
        Op::Jmp => target.into_iter().collect(),
        Op::ForPrep if version != LuaVersion::V54 => target.into_iter().collect(),
        Op::TForPrep => target.into_iter().collect(),
        Op::ForPrep | Op::ForLoop | Op::TForLoop => {
            let mut v = vec![next];
            v.extend(target);
            v
        }
        Op::Eq | Op::Lt | Op::Le | Op::EqK | Op::EqI | Op::LtI | Op::LeI | Op::GtI | Op::GeI | Op::Test | Op::TestSet => {
            vec![next, next + 1]
        }
        Op::LFalseSkip => vec![next + 1],
        Op::LoadBool if i.c != 0 => vec![next + 1],
        _ => vec![next],
    }
}

/// Whether a constant loaded into a stripped chunk's register used again
/// goes to its variable: unless it is read at most once, with no jump or
/// test before (`read_again`), where it can stand in its reader. A
/// constructor of more than 50 values loads each batch into the same
/// registers: as variables, every batch read the last one's values.
fn const_kept(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    read_again(proto, version, pc, r)
}

/// Whether the table being built in register `r` gets more of its
/// constructor after `pc` (a `SETLIST` or `SETFIELD` into it before it is
/// read): written out now, those would be lost.
fn still_built(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    for k in pc + 1..proto.code.len().min(pc + 256) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if i.a == r && matches!(i.op, Op::SetList | Op::SetField | Op::SetI | Op::SetTable) {
            return true;
        }
        match reg_use_in(proto, &i, r, version) {
            RegUse::Neither => {}
            _ => return false,
        }
    }
    false
}

/// Whether the Lua expression `e` reads the variable `name` (not a field
/// of that name, `t.name`).
fn reads_name(e: &str, name: &str) -> bool {
    let b = e.as_bytes();
    let mut from = 0;
    while let Some(k) = e[from..].find(name) {
        let at = from + k;
        let end = at + name.len();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let field = at >= 1 && (b[at - 1] == b':' || (b[at - 1] == b'.' && !(at >= 2 && b[at - 2] == b'.')));
        let before = at == 0 || !word(b[at - 1]);
        let after = !b.get(end).is_some_and(|&d| word(d));
        if before && after && !field {
            return true;
        }
        from = end;
    }
    false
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
    VERSION.with(|v| v.set(Some(version)));
    // The `<close>` variables open here: register and line.
    let mut tbcs: Vec<(u8, usize)> = Vec::new();
    // The lines written by the time each instruction was reached (after
    // its label): a loop back to it must run them all again.
    let mut out_at: HashMap<usize, usize> = HashMap::new();
    // Loops by a jump back (`while`, `repeat`, `goto`): from their start
    // to the last jump back to it.
    let mut back_to: HashMap<usize, usize> = HashMap::new();
    for (k, i) in insns.iter().enumerate().take(end).skip(start) {
        if i.op == Op::Jmp
            && let Some(t) = bytecode::jump_target(i, version)
            && t <= k
            && t >= start
        {
            let e = back_to.entry(t).or_insert(k);
            *e = (*e).max(k);
        }
    }
    let do_starts = if NO_NAMES.with(|n| n.get()) { HashMap::new() } else { do_blocks(proto, version, insns) };
    while pc < end {
        // A block whose locals' scope ends before this range does, with
        // statements after it: `do ... end` (or a later `f = print` would
        // be the block's `local function f`).
        if let Some(e) = do_starts
            .get(&pc)
            .and_then(|ends| ends.iter().copied().filter(|&e| e > pc && e < end && !trailing_only(insns, e, end)).max())
        {
            if label_here(pc) {
                out.push(format!("{indent}::L_{pc}::"));
            }
            out.push(format!("{indent}do"));
            let inner = format!("{indent}    ");
            let mut dregs = regs.clone();
            let mut ddecl = declared.clone();
            DO_ENDS.with(|d| d.borrow_mut().push(e));
            emit_range(proto, version, insns, pc, e, &inner, break_target, materialized, &mut dregs, &mut ddecl, out);
            DO_ENDS.with(|d| d.borrow_mut().pop());
            out.push(format!("{indent}end"));
            // (Its locals' registers are free again; the others' values
            // are as the block left them.)
            let first = local_regs_from(proto, pc, e);
            *regs = dregs.into_iter().filter(|(r, _)| first.is_none_or(|f| *r < f)).collect();
            pc = e;
            continue;
        }
        let insn = &insns[pc];
        // A local that starts here whose value was built as a temporary (a
        // table constructor finished by `SETLIST`/`SETFIELD`, a value from
        // several instructions): `local name = <value>`. (Before a label
        // here: the value was worked out before it, and a `goto` back to
        // the label mustn't set it again.)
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
        if let Some(&last) = back_to.get(&pc) {
            loop_values_first(proto, version, insns, pc, last, None, regs, declared, out, indent);
        }
        if label_here(pc) {
            // A loop by a `goto` back, its jump back not a test's: `while
            // true do ... end`, a jump out of it `break` (the label kept for
            // other jumps to its start).
            if let Some(&last) = back_to.get(&pc)
                && last > pc
                && last < end
                && !(last > 0 && is_test_op(insns[last - 1].op))
                && loop_nested(insns, version, pc, last)
                && !while_like(proto, insns, version, pc, last, materialized)
            {
                let others = insns
                    .iter()
                    .enumerate()
                    .any(|(k, i)| k != last && i.op == Op::Jmp && bytecode::jump_target(i, version) == Some(pc));
                if others {
                    out.push(format!("{indent}::L_{pc}::"));
                }
                out_at.entry(pc).or_insert(out.len());
                out.push(format!("{indent}while true do"));
                let mut bregs = regs.clone();
                let mut bdecl = declared.clone();
                emit_range(
                    proto,
                    version,
                    insns,
                    pc,
                    last,
                    &format!("{indent}    "),
                    Some(last + 1),
                    materialized,
                    &mut bregs,
                    &mut bdecl,
                    out,
                );
                out.push(format!("{indent}end"));
                pc = last + 1;
                continue;
            }
            out.push(format!("{indent}::L_{pc}::"));
        }
        out_at.entry(pc).or_insert(out.len());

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
                    .unwrap_or_else(|| own_name(proto, format!("i{}", a + 3)));
                let step_str = if step == "1" || step == "1.0" {
                    String::new()
                } else {
                    format!(", {step}")
                };
                loop_values_first(proto, version, insns, pc + 1, forloop_pc, Some(a), regs, declared, out, indent);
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
                loop_end_label(out, indent, body_end);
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
            loop_values_first(proto, version, insns, pc + 1, after_loop.min(end).saturating_sub(1), Some(a), regs, declared, out, indent);
            let iter_expr = read_reg(proto, regs, a, pc);
            let base_var = if version == LuaVersion::V54 { a + 4 } else { a + 3 };
            let mut vars = Vec::new();
            let mut body_regs = regs.clone();
            let mut body_decl = declared.clone();
            for k in 0..nvars {
                let vn = local_name_at(proto, base_var + k, pc + 1)
                    .unwrap_or_else(|| reg_var(proto, base_var + k));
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
            loop_end_label(out, indent, tfor_pc);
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
            // Check for `while (cond) do ... end`: `insns[skip_pc - 1]` is
            // `JMP` back to where the condition starts being worked out:
            // nothing written since (`goto doagain` to a loop's start
            // further up is no `while`).
            if skip_pc > body
                && skip_pc <= end
                && insns[skip_pc - 1].op == Op::Jmp
                && let Some(back) = bytecode::jump_target(&insns[skip_pc - 1], version)
                && back <= pc
                && back >= start
                && out_at.get(&back) == Some(&out.len())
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
                loop_end_label(out, indent, skip_pc - 1);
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
                // (To a `do` block's end with statements still before it:
                // `goto` the label after the block.)
                let out_of_do = tgt == end && !trailing_only(insns, pc + 1, end);
                if Some(tgt) == break_target {
                    out.push(format!("{indent}break"));
                } else if tgt != pc + 1 && (tgt != end || out_of_do) {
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
                let mat = if force_mat
                    && !read_again(proto, version, pc, insn.a)
                    && is_lua_ident(&src)
                    && !move_src_clobbered(proto, version, pc, insn.a, insn.b as u8)
                {
                    false
                } else {
                    force_mat
                };
                assign_reg(proto, regs, declared, out, indent, insn.a, src, pc, mat);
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
                    force_mat && !before_forprep && const_kept(proto, version, pc, insn.a),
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
                    force_mat && const_kept(proto, version, pc, insn.a),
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
                    force_mat && !before_forprep && const_kept(proto, version, pc, insn.a),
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
                let keep = force_mat && const_kept(proto, version, pc, insn.a);
                assign_reg(proto, regs, declared, out, indent, insn.a, val, pc, keep);
                if insns.get(pc + 1).is_some_and(|n| n.op == Op::ExtraArg) {
                    pc += 1;
                }
            }
            Op::LoadFalse | Op::LFalseSkip => {
                let keep = insn.op == Op::LoadFalse && force_mat && const_kept(proto, version, pc, insn.a);
                assign_reg(proto, regs, declared, out, indent, insn.a, "false".into(), pc, keep);
            }
            Op::LoadTrue => {
                let keep = force_mat && const_kept(proto, version, pc, insn.a);
                assign_reg(proto, regs, declared, out, indent, insn.a, "true".into(), pc, keep);
            }
            Op::LoadBool => {
                let v = if insn.b != 0 { "true" } else { "false" };
                let keep = insn.c == 0 && force_mat && const_kept(proto, version, pc, insn.a);
                assign_reg(proto, regs, declared, out, indent, insn.a, v.into(), pc, keep);
            }
            Op::LoadNil => {
                let end_r = if version == LuaVersion::V51 {
                    insn.b as u8
                } else {
                    insn.a.saturating_add(insn.b as u8)
                };
                for r in insn.a..=end_r {
                    // (A stripped chunk's register used again: as a constant.)
                    let keep = proto.local_vars.is_empty() && materialized.contains(&r) && const_kept(proto, version, pc, r);
                    assign_reg(proto, regs, declared, out, indent, r, "nil".into(), pc, keep);
                }
            }
            Op::GetUpval => {
                let uv = upval_name(proto, insn.b as usize);
                assign_reg(proto, regs, declared, out, indent, insn.a, uv, pc, false);
            }
            Op::SetUpval => {
                let uv = upval_name(proto, insn.b as usize);
                write_first(proto, regs, declared, out, indent, &uv, pc, None);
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
                write_first(proto, regs, declared, out, indent, &name, pc, None);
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
                if lhs.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    // (A global by its name.)
                    write_first(proto, regs, declared, out, indent, &lhs, pc, None);
                }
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
                let mat = force_mat && read_again(proto, version, pc, insn.a);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                if regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some()) {
                    let mut ops = Vec::new();
                    if version == LuaVersion::V54 || insn.b < 256 {
                        ops.push(insn.b as u8);
                    }
                    if !(version == LuaVersion::V54 && insn.k) && insn.c < 256 {
                        ops.push(insn.c as u8);
                    }
                    if store_reads_changed(proto, regs, version, pc, insn.a, &ops) {
                        table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                    }
                }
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
                    // Spill any deferred reads from `tbl` (e.g. `a[i], a[j] = a[j], a[i]`)
                    // before mutating `tbl[key]`.
                    let tbl_base = tbl.split(&['.', '['][..]).next().unwrap_or(&tbl);
                    write_first(proto, regs, declared, out, indent, tbl_base, pc, Some(insn.a));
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
                    out.push(format!("{indent}{} = {val}", format_index_expr(&tbl, &key)));
                }
                if force_mat
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && read_again(proto, version, pc, insn.a)
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                }
            }
            Op::SetI => {
                if !insn.k
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && store_reads_changed(proto, regs, version, pc, insn.a, &[insn.c as u8])
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                }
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
                    let tbl_base = tbl.split(&['.', '['][..]).next().unwrap_or(&tbl);
                    write_first(proto, regs, declared, out, indent, tbl_base, pc, Some(insn.a));
                    let val = if insn.k {
                        proto
                            .constants
                            .get(insn.c as usize)
                            .map(|c| konst(c, version))
                            .unwrap_or_else(|| format!("K[{}]", insn.c))
                    } else {
                        read_reg(proto, regs, insn.c as u8, pc)
                    };
                    out.push(format!("{indent}{}[{}] = {val}", prefix_expr(&tbl), insn.b));
                }
                if force_mat
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && read_again(proto, version, pc, insn.a)
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                }
            }
            Op::SetField => {
                if !insn.k
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && store_reads_changed(proto, regs, version, pc, insn.a, &[insn.c as u8])
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                }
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
                    let tbl_base = tbl.split(&['.', '['][..]).next().unwrap_or(&tbl);
                    write_first(proto, regs, declared, out, indent, tbl_base, pc, Some(insn.a));
                    let val = if insn.k {
                        proto
                            .constants
                            .get(insn.c as usize)
                            .map(|c| konst(c, version))
                            .unwrap_or_else(|| format!("K[{}]", insn.c))
                    } else {
                        read_reg(proto, regs, insn.c as u8, pc)
                    };
                    let lhs = proto
                        .constants
                        .get(insn.b as usize)
                        .map(|c| format_index(&tbl, c))
                        .unwrap_or_else(|| format!("{}[K[{}]]", prefix_expr(&tbl), insn.b));
                    out.push(format!("{indent}{lhs} = {val}"));
                }
                if force_mat
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && read_again(proto, version, pc, insn.a)
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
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
                // (A register used again, stripped: a variable, unless its
                // constructor goes on, `SETLIST` after many values; written
                // out first, those would be lost.)
                if !next_is_setlist && (has_local || (force_mat && !still_built(proto, version, pc + extra, insn.a))) {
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
                    // (Stripped, a register read more than once: the table
                    // built, written to its variable, not built again
                    // where each reads it.)
                    if force_mat && !still_built(proto, version, pc, insn.a) && read_again(proto, version, pc, insn.a) {
                        table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                    }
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
                let mut self_named = false;
                if let Some(child) = proto.protos.get(pidx) {
                    for (i, uv) in child.upvalues.iter().enumerate() {
                        // In Lua 5.1, upvalue descriptors live in the pseudo-instructions
                        // immediately after `CLOSURE` (`MOVE 0 reg` / `GETUPVAL 0 uv`).
                        let (instack, uv_idx) = if version == LuaVersion::V51 {
                            match insns.get(pc + 1 + i) {
                                Some(p) if p.op == Op::Move => (true, p.b as u8),
                                Some(p) if p.op == Op::GetUpval => (false, p.b as u8),
                                _ => (uv.instack, uv.idx),
                            }
                        } else {
                            (uv.instack, uv.idx)
                        };
                        let name = if instack {
                            local_name_at(proto, uv_idx, pc + 1).or_else(|| local_name_at(proto, uv_idx, pc)).or_else(|| {
                                // Stripped: the variable the register is here;
                                // a value kept as text written to it first (a
                                // register a closure takes is a variable).
                                if NO_NAMES.with(|n| n.get()) || uv.name.is_some() {
                                    return None;
                                }
                                let r = uv_idx;
                                let vname = reg_var(proto, r);
                                match regs.get(&r) {
                                    // (The function made here, which takes itself.)
                                    _ if r == insn.a => {
                                        self_named = true;
                                        Some(vname)
                                    }
                                    Some(st) if declared.contains(&st.expr) && st.table_elems.is_none() && st.closure_proto.is_none() => {
                                        Some(st.expr.clone())
                                    }
                                    // (A function: `local function vN`.)
                                    Some(st)
                                        if r != insn.a
                                            && let Some(cp) = st.closure_proto
                                            && let Some(f) = proto.protos.get(cp) =>
                                    {
                                        let first = declared.insert(vname.clone());
                                        emit_named_function(f, version, &vname, indent, first, out);
                                        regs.insert(r, RegState::local(vname.clone()));
                                        Some(vname)
                                    }
                                    Some(st) if st.closure_proto.is_none() && st.method_self.is_none() => {
                                        let v = read_reg(proto, regs, r, pc);
                                        write_first_nested(proto, regs, declared, out, indent, &vname, pc, Some(r));
                                        let kw = if declared.insert(vname.clone()) { "local " } else { "" };
                                        out.push(format!("{indent}{kw}{vname} = {v}"));
                                        regs.insert(r, RegState::local(vname.clone()));
                                        Some(vname)
                                    }
                                    Some(_) => None,
                                    None => Some(vname),
                                }
                            })
                        } else {
                            Some(upval_name(proto, uv_idx as usize))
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
                } else if (self_named || (force_mat && !next_is_set && read_again(proto, version, pc + upval_skip, insn.a)))
                    && let Some(child) = proto.protos.get(pidx)
                {
                    // (Stripped, a function that calls itself: its variable.)
                    let vname = reg_var(proto, insn.a);
                    let first = declared.insert(vname.clone());
                    emit_named_function(child, version, &vname, indent, first, out);
                    regs.insert(insn.a, RegState::local(vname));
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
                            .unwrap_or_else(|| reg_var(proto, r));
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
                        let name = local_name_at(proto, r, pc + 1).unwrap_or_else(|| reg_var(proto, r));
                        any_new |= declared.insert(name.clone());
                        regs.insert(r, RegState::local(name.clone()));
                        names.push(name);
                    }
                    let kw = if any_new { "local " } else { "" };
                    out.push(format!("{indent}{kw}{} = ...", names.join(", ")));
                }
            }
            Op::Tbc => {
                // Lua 5.4 `<close>` to-be-closed variable marker on `R(A)`.
                let vname = local_name_at(proto, insn.a, pc + 1)
                    .or_else(|| local_name_at(proto, insn.a, pc))
                    .unwrap_or_else(|| reg_var(proto, insn.a));
                // The value was given just before: `local v0 = f()`, or
                // `v0 = f()` where the register held another local. (Not
                // an earlier line that is `local v0 = ...` too.)
                let needles = [format!("{indent}local {vname} = "), format!("{indent}{vname} = ")];
                let given = out
                    .last()
                    .and_then(|l| needles.iter().find_map(|n| l.strip_prefix(n.as_str())))
                    .map(str::to_string);
                if let Some(rest) = given {
                    let k = out.len() - 1;
                    out[k] = format!("{indent}local {vname} <close> = {rest}");
                    tbcs.push((insn.a, k));
                } else {
                    let val = read_reg(proto, regs, insn.a, pc);
                    tbcs.push((insn.a, out.len()));
                    out.push(format!("{indent}local {vname} <close> = {val}"));
                }
                declared.insert(vname.clone());
                regs.insert(insn.a, RegState::local(vname));
            }
            // Without names, the end of a `<close>` variable's block: `do
            // ... end` around it from its line on. (It is closed there, and
            // the register is another variable's after it.)
            Op::Close if proto.local_vars.is_empty() && tbcs.iter().any(|t| t.0 >= insn.a) => {
                let k = tbcs.iter().position(|t| t.0 >= insn.a).unwrap_or(0);
                let (first, at) = tbcs[k];
                tbcs.truncate(k);
                // (Not where a `goto` may come in from outside.)
                if !out[at..].iter().any(|l| l.lines().any(|l| l.trim_start().starts_with("::"))) {
                    for l in &mut out[at..] {
                        *l = l.lines().map(|l| if l.is_empty() { String::new() } else { format!("    {l}") }).collect::<Vec<_>>().join("\n");
                    }
                    out.insert(at, format!("{indent}do"));
                    out.push(format!("{indent}end"));
                    for n in out_at.values_mut().filter(|n| **n > at) {
                        *n += 1;
                    }
                    for r in first..=proto.max_stack_size {
                        regs.remove(&r);
                        declared.remove(&reg_var(proto, r));
                    }
                }
            }
            Op::MmBin | Op::MmBinI | Op::MmBinK | Op::VarArgPrep | Op::Close | Op::ExtraArg => {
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
                && !s.starts_with("\x00TABLE:")
            {
                let va = proto.code_offset + 0x8000_0000 + (idx as u64);
                seen.entry(va).or_insert_with(|| s.clone());
            }
        }
    }
    seen.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Post-pass control-flow polish (empty `then`, `while` back-jump `if/else`,
// and `repeat ... until` recovery)
// ---------------------------------------------------------------------------

fn lua_leading_spaces(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| b == b' ').count();
    &s[..n]
}

fn lua_count_goto(lines: &[String], label: &str) -> usize {
    let needle = format!("goto {label}");
    lines
        .iter()
        .filter(|l| {
            let mut s = l.as_str();
            while let Some(pos) = s.find(&needle) {
                let after = &s[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    return true;
                }
                s = after;
            }
            false
        })
        .count()
}

fn lua_block_delta(trimmed: &str) -> i32 {
    let mut d = 0i32;
    if (trimmed.starts_with("if ") && trimmed.ends_with(" then"))
        || (trimmed.starts_with("while ") && trimmed.ends_with(" do"))
        || (trimmed.starts_with("for ") && trimmed.ends_with(" do"))
        || trimmed == "do"
        || trimmed == "repeat"
        || (trimmed.starts_with("function ") && !trimmed.ends_with(" end"))
        || (trimmed.starts_with("local function ") && !trimmed.ends_with(" end"))
        || (trimmed.contains("= function(") && !trimmed.ends_with(" end"))
        || (trimmed.ends_with("function()") || trimmed.contains("function(") && !trimmed.ends_with(" end") && !trimmed.ends_with(" end)"))
    {
        // Note: inline `if c then ... end` on one line has delta 0.
        if !(trimmed.starts_with("if ") && trimmed.ends_with(" end"))
            && !(trimmed.starts_with("do ") && trimmed.ends_with(" end"))
        {
            d += 1;
        }
    }
    if trimmed == "end" || trimmed == "end)" || trimmed.starts_with("until ") {
        d -= 1;
    }
    d
}

fn negate_lua_cond(cond: &str) -> String {
    let c = cond.trim();
    if let Some(rest) = c.strip_prefix("not ") {
        let rest = rest.trim();
        if rest.starts_with('(') && rest.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps = true;
            for (i, b) in rest.bytes().enumerate() {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 && i + 1 < rest.len() {
                            wraps = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps {
                return rest[1..rest.len() - 1].to_string();
            }
        }
        return rest.to_string();
    }
    // Single top-level comparison (no top-level `and` / `or`).
    let bytes = c.as_bytes();
    let mut depth = 0i32;
    let mut cmp: Option<(usize, usize, &'static str)> = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                if bytes[i..].starts_with(b" and ") || bytes[i..].starts_with(b" or ") {
                    cmp = None;
                    break;
                }
                let m = if bytes[i..].starts_with(b" == ") {
                    Some((i, 4, " ~= "))
                } else if bytes[i..].starts_with(b" ~= ") {
                    Some((i, 4, " == "))
                } else {
                    None
                };
                if let Some(hit) = m {
                    if cmp.is_some() {
                        cmp = None;
                        break;
                    }
                    cmp = Some(hit);
                    i += hit.1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some((pos, len, inv)) = cmp {
        return format!("{}{}{}", &c[..pos], inv, &c[pos + len..]);
    }
    unop("not ", c)
}

fn polish_lua_lines(lines: &mut Vec<String>) {
    polish_empty_then(lines);
    for _ in 0..16 {
        let mut changed = false;
        if polish_while_gotos(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_else_if(lines) {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    polish_empty_then(lines);
    polish_do_return(lines);
    fold_lua_string_char(lines);
    fold_lua_const_concat(lines);
}

/// Whether `R(src)` may be overwritten or mutated before `R(dst)`'s single read.
fn move_src_clobbered(proto: &LuaProto, version: LuaVersion, pc: usize, dst: u8, src: u8) -> bool {
    for k in pc + 1..proto.code.len().min(pc + 64) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if writes_reg(&i, src, version) || matches!(i.op, Op::SetUpval | Op::SetTabUp | Op::SetGlobal | Op::SetTable | Op::SetField | Op::SetI) {
            return true;
        }
        match reg_use_in(proto, &i, dst, version) {
            RegUse::Reads => return false,
            RegUse::Writes | RegUse::Stops => return true,
            RegUse::Neither => {}
        }
        if matches!(i.op, Op::Call | Op::TailCall) {
            return true;
        }
    }
    true
}

/// Simplify `do return ... end` to `return ...` when it is the last statement
/// in its enclosing block (immediately followed by `end`, `else`, or `elseif`).
fn polish_do_return(lines: &mut [String]) {
    for i in 0..lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = &lines[i][ind.len()..];
        if let Some(inner) = t.strip_prefix("do ").and_then(|s| s.strip_suffix(" end"))
            && (inner == "return" || inner.starts_with("return "))
        {
            let at_block_end = match lines.get(i + 1) {
                None => true,
                Some(next) => {
                    let nind = lua_leading_spaces(next);
                    let nt = next.trim();
                    nind.len() < ind.len()
                        && (nt == "end" || nt == "else" || nt.starts_with("elseif ") || nt.starts_with("until "))
                }
            };
            if at_block_end {
                lines[i] = format!("{ind}{inner}");
            }
        }
    }
}

/// Fold adjacent plain printable-ASCII string literal concatenations (`"Sec" .. "ret"` -> `"Secret"`),
/// leaving escaped byte strings like `"a\001" .. "2"` intact.
fn fold_lua_const_concat(lines: &mut [String]) {
    for line in lines.iter_mut() {
        loop {
            let mut replaced = false;
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    let mut j = i + 1;
                    let mut clean1 = true;
                    while j < bytes.len() && bytes[j] != b'"' {
                        if bytes[j] == b'\\' {
                            clean1 = false;
                            j += 2;
                        } else {
                            j += 1;
                        }
                    }
                    if j < bytes.len()
                        && clean1
                        && line[j + 1..].starts_with(" .. \"")
                    {
                        let s2_start = j + 1 + " .. \"".len();
                        let mut k = s2_start;
                        let mut clean2 = true;
                        while k < bytes.len() && bytes[k] != b'"' {
                            if bytes[k] == b'\\' {
                                clean2 = false;
                                k += 2;
                            } else {
                                k += 1;
                            }
                        }
                        if k < bytes.len() && clean2 {
                            let merged = format!("\"{}{}\"", &line[i + 1..j], &line[s2_start..k]);
                            line.replace_range(i..=k, &merged);
                            replaced = true;
                            break;
                        }
                    }
                    i = j + 1;
                } else {
                    i += 1;
                }
            }
            if !replaced {
                break;
            }
        }
    }
}

/// Collapse `else\n    if COND then ... end\nend` into `elseif COND then ... end`.
fn polish_else_if(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if lines[i] != format!("{ind}else") {
            i += 1;
            continue;
        }
        let inner_ind = format!("{ind}    ");
        if !lines[i + 1].starts_with(&format!("{inner_ind}if "))
            || !lines[i + 1].ends_with(" then")
        {
            i += 1;
            continue;
        }
        // Find matching `{inner_ind}end` for the inner `if`.
        let mut d = 1i32;
        let mut inner_end = None;
        for (j, l) in lines.iter().enumerate().skip(i + 2) {
            d += lua_block_delta(l.trim());
            if d == 0 && l == &format!("{inner_ind}end") {
                inner_end = Some(j);
                break;
            }
        }
        if let Some(ie) = inner_end
            && lines.get(ie + 1).is_some_and(|l| l == &format!("{ind}end"))
        {
            let rest = lines[i + 1].strip_prefix(&format!("{inner_ind}if ")).unwrap().to_string();
            let mut rep = Vec::with_capacity(ie - i);
            rep.push(format!("{ind}elseif {rest}"));
            for l in &lines[i + 2..ie] {
                rep.push(l.strip_prefix("    ").unwrap_or(l).to_string());
            }
            lines.splice(i..=ie, rep);
            return true;
        }
        i += 1;
    }
    false
}

/// Fold `string.char(b1, b2, ...)` calls with all-printable ASCII byte literals
/// into a single Lua string literal (common in obfuscated Lua scripts).
fn fold_lua_string_char(lines: &mut [String]) {
    for line in lines.iter_mut() {
        while let Some(pos) = line.find("string.char(") {
            let args_start = pos + "string.char(".len();
            let Some(rel_end) = line[args_start..].find(')') else {
                break;
            };
            let args_str = &line[args_start..args_start + rel_end];
            if args_str.is_empty() {
                break;
            }
            let mut bytes = Vec::new();
            let mut ok = true;
            for part in args_str.split(',') {
                let p = part.trim();
                if let Ok(b) = p.parse::<u8>()
                    && (0x20..=0x7e).contains(&b)
                {
                    bytes.push(b);
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok || bytes.len() < 2 {
                break;
            }
            let s = String::from_utf8(bytes).unwrap();
            let lit = super::format_lua_string(&s);
            line.replace_range(pos..=args_start + rel_end, &lit);
        }
    }
}

fn polish_empty_then(lines: &mut Vec<String>) {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = &lines[i][ind.len()..];
        if let Some(rest) = t.strip_prefix("if ")
            && let Some(cond) = rest.strip_suffix(" then")
            && lines[i + 1] == format!("{ind}else")
        {
            let neg = negate_lua_cond(cond);
            lines[i] = format!("{ind}if {neg} then");
            lines.remove(i + 1);
            continue;
        }
        i += 1;
    }
}

fn polish_while_gotos(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let next_t = lines[i + 1].strip_prefix(&ind).unwrap_or("");
        if !(next_t.starts_with("while ") && next_t.ends_with(" do")) {
            i += 1;
            continue;
        }
        // Find matching `{ind}end` for this `while`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (j, l) in lines.iter().enumerate().skip(i + 2) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(j);
                break;
            }
        }
        let Some(mut w_end) = end_idx else {
            i += 1;
            continue;
        };
        let body_ind = format!("{ind}    ");
        let goto_stmt = format!("goto {lbl}");

        // 1. Remove dead `goto L_H` right after `return` / `do return ... end` / `break`.
        let mut k = i + 2;
        while k < w_end {
            if lines[k].trim() == goto_stmt && k > i + 2 {
                let prev = lines[k - 1].trim();
                if prev == "return"
                    || prev.starts_with("return ")
                    || prev.starts_with("do return")
                    || prev == "break"
                {
                    lines.remove(k);
                    w_end -= 1;
                    changed = true;
                    continue;
                }
            }
            k += 1;
        }

        // 2. Rewrite `if C then goto L_H end` or `if C then ... goto L_H end`
        // in any tail-positioned block inside the while body (top-level or nested `else`).
        let mut k = i + 2;
        while k < w_end {
            let line = &lines[k];
            let k_ind = lua_leading_spaces(line).to_string();
            if k_ind.len() < body_ind.len() {
                k += 1;
                continue;
            }
            // Find the end of the block enclosing `k` at indent `k_ind`.
            let mut blk_end = w_end;
            if k_ind.len() > body_ind.len() {
                let mut d = 0i32;
                let mut found = None;
                for (m, l) in lines.iter().enumerate().skip(k) {
                    if m >= w_end {
                        break;
                    }
                    let lt = l.trim();
                    if d == 0 && (lt == "end" || lt == "else" || lt.starts_with("elseif ")) && lua_leading_spaces(l).len() < k_ind.len() {
                        found = Some(m);
                        break;
                    }
                    d += lua_block_delta(lt);
                }
                let Some(fe) = found else {
                    k += 1;
                    continue;
                };
                // Only valid if `fe..w_end` is purely closing `end` lines (tail position of `while`).
                if !lines[fe..w_end].iter().all(|l| l.trim() == "end") {
                    k += 1;
                    continue;
                }
                blk_end = fe;
            }
            // Single-line `if C then goto L_H end`
            if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                && let Some(cond) = rest.strip_suffix(&format!(" then {goto_stmt} end"))
                && k + 1 < blk_end
            {
                let neg = negate_lua_cond(cond);
                let tail: Vec<String> = lines[k + 1..blk_end].iter().map(|s| format!("    {s}")).collect();
                let mut rep = Vec::with_capacity(tail.len() + 2);
                rep.push(format!("{k_ind}if {neg} then"));
                rep.extend(tail);
                rep.push(format!("{k_ind}end"));
                lines.splice(k..blk_end, rep);
                changed = true;
                break;
            }
            // Multi-line `if C then\n...\n    goto L_H\nend`
            if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                && rest.ends_with(" then")
            {
                let mut d = 1i32;
                let mut if_end = None;
                let mut has_else = false;
                for (m, l) in lines.iter().enumerate().skip(k + 1) {
                    if m >= blk_end {
                        break;
                    }
                    if d == 1 && (l == &format!("{k_ind}else") || l.starts_with(&format!("{k_ind}elseif "))) {
                        has_else = true;
                    }
                    d += lua_block_delta(l.trim());
                    if d == 0 && l == &format!("{k_ind}end") {
                        if_end = Some(m);
                        break;
                    }
                }
                if !has_else
                    && let Some(ie) = if_end
                    && ie >= k + 2
                    && lines[ie - 1] == format!("{k_ind}    {goto_stmt}")
                    && ie + 1 < blk_end
                {
                    // Remove trailing `goto L_H`, turn `end` into `else`, indent tail, add `end`.
                    let tail: Vec<String> = lines[ie + 1..blk_end].iter().map(|s| format!("    {s}")).collect();
                    let mut rep = Vec::with_capacity(tail.len() + 2);
                    rep.push(format!("{k_ind}else"));
                    rep.extend(tail);
                    rep.push(format!("{k_ind}end"));
                    lines.splice(ie - 1..blk_end, rep);
                    changed = true;
                    break;
                }
            }
            k += 1;
        }

        // 3. Drop `::L_H::` if no `goto L_H` remains anywhere.
        if lua_count_goto(lines, &lbl) == 0 {
            lines.remove(i);
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

fn polish_repeat_until(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let target_suffix = format!(" then goto {lbl} end");
        // Find `{ind}if COND then goto L_N end` at same block depth.
        let mut depth = 0i32;
        let mut end_idx = None;
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 0
                && let Some(rest) = l.strip_prefix(&format!("{ind}if "))
                && rest.ends_with(&target_suffix)
            {
                end_idx = Some(j);
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth < 0 {
                break;
            }
        }
        let Some(j) = end_idx else {
            i += 1;
            continue;
        };
        if j <= i + 1 {
            i += 1;
            continue;
        }
        // Safety: make sure no `local X` declared at `{ind}` inside `i+1..j` is read after `j`.
        let mut local_leaks = false;
        for l in &lines[i + 1..j] {
            if let Some(rest) = l.strip_prefix(&format!("{ind}local ")) {
                let lhs = rest.split('=').next().unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn)
                        && lines[j + 1..].iter().any(|after| reads_name(after, vn))
                    {
                        local_leaks = true;
                        break;
                    }
                }
            }
            if local_leaks {
                break;
            }
        }
        if local_leaks {
            i += 1;
            continue;
        }
        let cond = lines[j]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.strip_suffix(&target_suffix))
            .unwrap()
            .to_string();
        let until_cond = negate_lua_cond(&cond);
        let mut rep = Vec::with_capacity(j - i + 1);
        rep.push(format!("{ind}repeat"));
        for l in &lines[i + 1..j] {
            rep.push(format!("    {l}"));
        }
        rep.push(format!("{ind}until {until_cond}"));
        lines.splice(i..=j, rep);
        return true;
    }
    false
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
    fn close_variables_without_names_keep_their_blocks() {
        // tests/fixtures/src/lua/close.lua, `luac5.4 -s`: the first closed
        // where its block ends, its register another variable's after it,
        // and the second not taken for it.
        let dec = decompiled(include_bytes!("../../tests/fixtures/lua/close54s.luac"));
        for want in [
            "    do\n        local v0_2 <close> = v1(\"z\")\n    end\n    local v0_2 = #v0\n",
            "    local v0_2 <close> = v1(\"y\")\n    return 10\n",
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
            "assert(select(n, table.unpack(t)) == n and select(\"#\", table.unpack(t)) == n)",
            "assert(#t == 3 and t[1] == n - 2)",
            "assert(not s and string.find(z, string.rep(\"a\", 2)))",
            // (The loop's `if ... else` structured without a back-jump label.)
            "local lo = 0\n    while lo < hi do",
            "        else\n            hi = m\n        end",
            // (The table and the upvalue as they were before.)
            "local v17 = p\n    p = q\n    v17[q] = q\n    q = 2",
            "local v0 = r\n        r = 20\n        v0.x = 10",
            // (A block whose local ends before the code after it.)
            "do\n    local function fd(n)\n        return n\n    end\n    print(fd(2))\nend\nfd = print\n",
            // (`goto` out of a `do` block, to the label after it.)
            "    xd = xd + 1\n    goto L_398\n",
            "    goto L_393\nend\n::L_398::\n",
            // (A new table among a condition's operands.)
            "assert(type(nil) == \"nil\" and type({}) == \"table\" and type(type) == \"function\")",
            // (Loops left by `break` only: `while true`, not a label and a
            // `goto` back.)
            "while true do\n    local v = side(#acc)\n    if v > 2 then break end\n    acc[#acc + 1] = v\nend\n",
            "while true do\n    wn = wn + 1\n    if wn > 3 then break end\nend\n",
            // (A loop by a `goto` back to its start: not an empty `while`.)
            "while true do\n    tries = tries + 1\n    local r3 = tries * 3\n    if r3 > 7 and tries > 2 then break end\nend\n",
            // (The calls of a multiple assignment in their order.)
            "local v20 = side(1)\ng2 = side(2)\ng1 = v20",
        ] {
            assert!(dec.contains(want), "{want}\n{dec}");
        }
        // Stripped: the registers are used again, so variables (`v13`),
        // though an expression's temporaries; a table built is written
        // before its elements' variables are given others.
        let dec = decompiled(include_bytes!("../../tests/fixtures/lua/values54s.luac"));
        for want in [
            "assert(v15 == v13 and select(\"#\", table.unpack(v10)) == v13)",
            "assert(v15 == 3 and v10[1] == v13 - 2)",
            "table.move({ 10, 20, 30 }, 1, 3, 2)",
            // (A call's value read only further on, where it is made.)
            "local v0, v1, v2, v3 = ...\nlocal v5 = v1 and v2.c or v3(v0)\n",
            // (A loop's variable set before it, not `while not nil do`.)
            "v20 = nil\nwhile not v20 do\n    v20 = 0\nend",
            // (A function's upvalue by the name its maker gives it.)
            "    local v0 = v21 + 1\n    v21 = v0\n    return v21\n",
            // (A table of more than 8 values keeps them.)
            "#{ nil, nil, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }",
            // (Constants in their readers.)
            "print(({ [-10] = 1, [-9] = 2, [-8] = 3 })[-9], v28())",
            // (A constructor's key from a variable set again within it:
            // stores, not `{ [v29] = "a", [v29] = "b" }`.)
            "v28 = {}\nv28[v29] = \"a\"\nv29 = v17(4)\nv28[v29] = \"b\"",
            // (A parameter given a value, not a new local.)
            "    if not a0 then\n        a0 = function(a0)",
            // (A function and a table read more than once: their variables,
            // not one made again where each reads it.)
            "    local v1 = { n = v2, ... }\n    local v3 = #v1\n    v2 = v1.n + v3\n",
            "print(v26({ v26 }, v26, 2))",
            // (60 values in two batches in the same registers: each value,
            // not the variable the next batch gives another.)
            "\"s49\", \"s50\", \"s51\", \"s52\",",
            // (`nil` set before a loop that sets the variable: the variable
            // after it, not `nil`.)
            "v29 = nil\nfor i33 = 1, 3 do\n    v29 = function()",
            "print(v29())",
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

    #[test]
    fn polish_nested_while_elseif_repeat_and_string_char() {
        let mut lines: Vec<String> = vec![
            "local s = string.char(72, 101, 108, 108, 111)".into(),
            "::L_2::".into(),
            "while v2 ~= 4 do".into(),
            "    if v2 == 1 then".into(),
            "        v3 = a0 + a1".into(),
            "        v2 = 2".into(),
            "        goto L_2".into(),
            "    end".into(),
            "    if v2 == 2 then".into(),
            "        v3 = v3 * 3".into(),
            "        v2 = 3".into(),
            "        goto L_2".into(),
            "    end".into(),
            "    if v2 ~= 3 then goto L_2 end".into(),
            "    v3 = v3 - 5".into(),
            "    v2 = 4".into(),
            "end".into(),
            "::L_10::".into(),
            "n = n + 1".into(),
            "if not (n > 10) then goto L_10 end".into(),
        ];
        polish_lua_lines(&mut lines);
        let text = lines.join("\n");
        assert!(text.contains("local s = \"Hello\""), "{text}");
        assert!(text.contains("elseif v2 == 2 then"), "{text}");
        assert!(text.contains("elseif v2 == 3 then"), "{text}");
        assert!(text.contains("repeat\n    n = n + 1\nuntil n > 10"), "{text}");
        assert!(!text.contains("goto"), "{text}");
    }

    #[test]
    fn polish_do_return_and_const_concat() {
        let mut lines: Vec<String> = vec![
            "local s = \"Sec\" .. \"ret\" .. \"Key\"".into(),
            "local raw = \"a\\001\" .. \"2\"".into(),
            "if x == 1 then".into(),
            "    do return 42 end".into(),
            "end".into(),
        ];
        polish_lua_lines(&mut lines);
        let text = lines.join("\n");
        assert!(text.contains("local s = \"SecretKey\""), "{text}");
        assert!(text.contains("local raw = \"a\\001\" .. \"2\""), "{text}");
        assert!(text.contains("if x == 1 then\n    return 42\nend"), "{text}");
    }

    #[test]
    fn parse_disasm_and_decompile_luajit_21() {
        // Synthetic LuaJIT 2.1 stripped chunk:
        //   GGET v0, "print"
        //   KSTR v1, "Hello LuaJIT"
        //   CALL v0(v1)
        //   RET0
        let insns: Vec<u32> = vec![
            0x0001_0036, // GGET a=0, d=1 ("print", after reverse)
            0x0000_0127, // KSTR a=1, d=0 ("Hello LuaJIT", after reverse)
            0x0201_0042, // CALL a=0, b=1 (0 results), c=2 (1 arg) (LJ 2.1 op 0x42)
            0x0001_004b, // RET0 a=0, d=1 (LJ 2.1 op 0x4b)
        ];
        let mut proto_bytes = vec![
            0x02, // flags = PROTO_VARARG
            0,    // numparams
            4,    // framesize
            0,    // sizeuv
            2,    // sizekgc = 2
            0,    // sizekn = 0
            insns.len() as u8, // sizebc
        ];
        for w in &insns {
            proto_bytes.extend_from_slice(&w.to_le_bytes());
        }
        // GC constants in reverse order (highest index first):
        // KGC[1] = "print" (len 5 -> tp = 5 + 5 = 10)
        proto_bytes.push(5 + 5);
        proto_bytes.extend_from_slice(b"print");
        // KGC[0] = "Hello LuaJIT" (len 12 -> tp = 5 + 12 = 17)
        proto_bytes.push(5 + 12);
        proto_bytes.extend_from_slice(b"Hello LuaJIT");

        let mut chunk = Vec::new();
        chunk.extend_from_slice(b"\x1bLJ");
        chunk.push(2); // LuaJIT 2.1
        chunk.push(0x02); // BCDUMP_F_STRIP
        chunk.push(proto_bytes.len() as u8);
        chunk.extend_from_slice(&proto_bytes);
        chunk.push(0); // end of prototypes

        assert!(crate::lua::is_luac_file(&chunk));
        let parsed = crate::lua::parse(&chunk).expect("parse LuaJIT 2.1");
        assert_eq!(parsed.version, LuaVersion::LJ21);
        let dis = crate::lua::bytecode::disassemble_proto(&parsed.main, parsed.version);
        assert!(dis.contains("GGET") && dis.contains("\"print\"") && dis.contains("\"Hello LuaJIT\""), "{dis}");
        let calls = crate::lua::bytecode::proto_calls(&parsed.main, parsed.version);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].import_name.as_deref(), Some("print"));
        let dec = decompile_chunk(&parsed);
        assert!(dec.contains("LuaJIT 2.1"), "{dec}");
        assert!(dec.contains("print") && dec.contains("\"Hello LuaJIT\""), "{dec}");
    }
}
