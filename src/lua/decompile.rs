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
    } else if proto.needs_arg && r == proto.num_params {
        "arg".to_string()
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
            if k >= b && k < end {
                return false;
            }
            let tgt = bytecode::jump_target(i, version).or_else(|| {
                if i.op == Op::LFalseSkip || (i.op == Op::LoadBool && i.c != 0) {
                    Some(k + 2)
                } else {
                    None
                }
            });
            tgt.is_some_and(|t| t > b && t < end)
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
    let tree = value_tree(proto, version, insns, pc, p, reg, before, regs.clone(), declared, &val_mat, &mut budget)?;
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
        let (lines2, used2) = pass(used.clone());
        if used2.is_subset(&used) {
            lines = lines2;
        } else {
            let all: HashSet<usize> = used.union(&used2).copied().collect();
            lines = pass(all).0;
        }
    }
    polish_lua_lines(&mut lines);
    if version == LuaVersion::V51 {
        polish_lua51_forward_gotos(&mut lines);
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
        let name = local_name_at(proto, i, 0).unwrap_or_else(|| own_name(proto, format!("a{i}")));
        declared_locals.insert(name.clone());
        regs.insert(i, RegState::local(name));
    }

    let mut out = Vec::new();
    // In Lua 5.1, `local a, b` at the start of a function omits `LOADNIL`
    // because the VM zero-initializes stack slots on entry (`start_pc == 0`).
    if version == LuaVersion::V51 {
        let first_reg = if proto.needs_arg { proto.num_params + 1 } else { proto.num_params };
        if !proto.local_vars.is_empty() {
            for r in first_reg..proto.max_stack_size {
                if let Some(name) = local_name_at(proto, r, 0)
                    && declared_locals.insert(name.clone())
                {
                    out.push(format!("{indent}local {name} = nil"));
                    regs.insert(r, RegState::local(name));
                }
            }
        } else {
            // Stripped Lua 5.1: any register >= `first_reg` that is read before
            // being written starts as an uninitialized `local vR = nil` (otherwise
            // it would accidentally resolve to an outer chunk's local or global).
            for r in first_reg..proto.max_stack_size {
                let mut read_before_write = false;
                for ins in &insns {
                    if reg_use_in(proto, ins, r, version) == RegUse::Reads {
                        read_before_write = true;
                        break;
                    }
                    if writes_reg(ins, r, version) {
                        break;
                    }
                }
                if read_before_write {
                    let vname = reg_var(proto, r);
                    if declared_locals.insert(vname.clone()) {
                        out.push(format!("{indent}local {vname} = nil"));
                        regs.insert(r, RegState::local(vname));
                    }
                }
            }
        }
    }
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
    // continue the one before as a call: `;` first (5.2+), or `;` at the end
    // of the previous statement in Lua 5.1 (which has no empty `;` statement).
    let is_v51 = VERSION.with(|v| v.get()) == Some(LuaVersion::V51);
    for i in 0..lines.len() {
        let ind = indent_of(&lines[i]);
        if lines[i][ind..].starts_with('(') {
            if is_v51 {
                if i > 0 {
                    let prev = lines[i - 1].trim();
                    let needs_semi = !prev.is_empty()
                        && !prev.starts_with("--")
                        && !prev.ends_with(';')
                        && !prev.ends_with("::")
                        && !prev.ends_with(" then")
                        && !prev.ends_with(" do")
                        && prev != "do"
                        && prev != "else"
                        && prev != "repeat"
                        && !prev.ends_with("function()");
                    if needs_semi {
                        lines[i - 1].push(';');
                    }
                }
            } else {
                lines[i].insert(ind, ';');
            }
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
                        // Verify `lines[outer_end - 1]` actually closes `lines[i + 1]`
                        // (not a later statement such as `K[#K + 1] = function() end`).
                        let mut d = 1i32;
                        let mut single_if = true;
                        for (k, l) in lines.iter().enumerate().take(outer_end - 1).skip(i + 2) {
                            d += lua_block_delta(l.trim());
                            if d <= 0 {
                                let _ = k;
                                single_if = false;
                                break;
                            }
                        }
                        if single_if && d == 1 {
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

/// Whether register `r` is read on any reachable path after `pc` before it
/// is overwritten (bounded DFS over `successors`).
fn read_later(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    let mut todo: Vec<usize> = vec![pc + 1];
    let mut seen: HashSet<usize> = HashSet::new();
    while let Some(k) = todo.pop() {
        if k >= proto.code.len() || !seen.insert(k) {
            continue;
        }
        if seen.len() > 2048 {
            return true;
        }
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if reg_use_in(proto, &i, r, version) == RegUse::Reads {
            return true;
        }
        if writes_reg(&i, r, version) {
            continue;
        }
        todo.extend(successors(&i, version));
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
    let existing_loop_var = regs
        .get(&reg)
        .filter(|st| st.expr == format!("i{reg}") && declared.contains(&st.expr))
        .map(|st| st.expr.clone());
    if let Some(lname) = local_name_at(proto, reg, pc + 1)
        .or_else(|| local_name_at(proto, reg, pc))
        .or(existing_loop_var)
    {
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
            let undeclared_local = local_name_at(proto, **r, pc).is_none_or(|n| !declared.contains(&n));
            Some(**r) != except
                && st.closure_proto.is_none()
                && st.method_self.is_none()
                && st.expr != reg_var(proto, **r)
                && undeclared_local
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
        let vname = local_name_at(proto, r, pc).unwrap_or_else(|| reg_var(proto, r));
        if regs.get(&r).is_some_and(|st| st.expr == vname) && declared.contains(&vname) {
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
        Op::TForLoop if version == LuaVersion::V51 => return r > i.a.saturating_add(2),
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

/// Wrap a stripped `do ... end` block for upvalue-captured registers `>= close_a`
/// when `Op::Close` (Lua 5.4) or `Op::Jmp A>0, 0` (Lua 5.3) closes them, so later
/// reuse of those registers in the outer scope doesn't overwrite captured upvalues.
#[allow(clippy::too_many_arguments)]
fn close_upval_block(
    proto: &LuaProto,
    close_a: u8,
    indent: &str,
    open_upvals: &mut Vec<(u8, usize)>,
    out_at: &mut HashMap<usize, usize>,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    let closed: Vec<(u8, usize)> = open_upvals
        .iter()
        .copied()
        .filter(|(r, at)| *r >= close_a && *at < out.len())
        .collect();
    open_upvals.retain(|(r, _)| *r < close_a);
    let Some(mut at) = closed.iter().map(|(_, a)| *a).min() else {
        return;
    };
    if out[at..].iter().any(|l| l.lines().any(|l| l.trim_start().starts_with("::"))) {
        return;
    }
    // Verify `out[at..]` is block-balanced at `indent` (never crosses an `else`/`elseif`
    // or leaves an unclosed block before `end`).
    {
        let mut d = 0i32;
        for line in &out[at..] {
            for sub in line.lines() {
                let st = sub.trim();
                if d == 0 && (st == "else" || st.starts_with("elseif ")) {
                    return;
                }
                d += lua_block_delta(st);
                if d < 0 {
                    return;
                }
            }
        }
        if d != 0 {
            return;
        }
    }
    // Ensure every closed upvalue register's defining line inside `out[at..]`
    // starts with `local ` so it shadows any earlier outer declaration.
    for &(r, r_at) in &closed {
        let vname = reg_var(proto, r);
        let plain = format!("{indent}{vname} = ");
        if let Some(rest) = out[r_at].strip_prefix(&plain) {
            out[r_at] = format!("{indent}local {vname} = {rest}");
        }
    }
    // Hoist any `local vK = ...` or bare `local vK` (e.g. hoisted from a nested
    // `do ... end`) for outer registers `K < close_a` out of the `do ... end`
    // block so they stay visible after `end`.
    let mut hoisted: Vec<String> = Vec::new();
    let mut remove_idxs: Vec<usize> = Vec::new();
    let local_prefix = format!("{indent}local ");
    for (idx, l) in out.iter_mut().enumerate().skip(at) {
        if let Some(rest) = l.strip_prefix(&local_prefix) {
            if let Some((lhs, rhs)) = rest.split_once(" = ") {
                let lhs_trim = lhs.trim();
                let outer_reg = lhs_trim
                    .strip_prefix('v')
                    .and_then(|d| d.parse::<u8>().ok())
                    .is_some_and(|r| r < close_a);
                if outer_reg {
                    hoisted.push(format!("{indent}local {lhs_trim}"));
                    *l = format!("{indent}{lhs_trim} = {rhs}");
                }
            } else {
                let lhs_trim = rest.trim();
                let outer_reg = lhs_trim
                    .strip_prefix('v')
                    .and_then(|d| d.parse::<u8>().ok())
                    .is_some_and(|r| r < close_a);
                if outer_reg {
                    hoisted.push(format!("{indent}local {lhs_trim}"));
                    remove_idxs.push(idx);
                }
            }
        }
    }
    for idx in remove_idxs.into_iter().rev() {
        out.remove(idx);
    }
    for l in &mut out[at..] {
        *l = l
            .lines()
            .map(|l| if l.is_empty() { String::new() } else { format!("    {l}") })
            .collect::<Vec<_>>()
            .join("\n");
    }
    let shift = hoisted.len() + 1;
    if !hoisted.is_empty() {
        let n = hoisted.len();
        out.splice(at..at, hoisted);
        at += n;
    }
    out.insert(at, format!("{indent}do"));
    out.push(format!("{indent}end"));
    for n in out_at.values_mut().filter(|n| **n > at.saturating_sub(shift - 1)) {
        *n += shift;
    }
    // Bump any surviving outer `open_upvals` indices that were at or after `at`.
    for (_, u_at) in open_upvals.iter_mut() {
        if *u_at >= at.saturating_sub(shift - 1) {
            *u_at += shift;
        }
    }
    for r in close_a..=proto.max_stack_size {
        regs.remove(&r);
        declared.remove(&reg_var(proto, r));
    }
}

/// In stripped bytecode, a register closed by `CLOSE` (or Lua 5.3 `JMP` with
/// `A > 0`) inside a loop and captured as an `instack` upvalue by a `CLOSURE`
/// inside that loop is a per-iteration `local` variable. Removing it from
/// `declared` ensures its first assignment inside the loop emits `local vR = ...`
/// so each iteration gets a fresh upvalue cell instead of mutating an outer one.
fn unscope_closed_loop_upvalues(
    proto: &LuaProto,
    version: LuaVersion,
    insns: &[Insn],
    from: usize,
    to: usize,
    declared: &mut HashSet<String>,
) {
    if !proto.local_vars.is_empty() || version == LuaVersion::V51 || from > to {
        return;
    }
    let slice = &insns[from..=to.min(insns.len().saturating_sub(1))];
    let min_close = slice
        .iter()
        .filter_map(|i| {
            if i.op == Op::Close {
                Some(i.a)
            } else if version == LuaVersion::V53 && i.op == Op::Jmp && i.a > 0 {
                Some(i.a - 1)
            } else {
                None
            }
        })
        .min();
    let Some(min_close) = min_close else {
        return;
    };
    let mut captured: HashSet<u8> = HashSet::new();
    for i in slice {
        if i.op == Op::Closure
            && let Some(child) = proto.protos.get(i.bx as usize)
        {
            for u in &child.upvalues {
                if u.instack && u.idx >= min_close {
                    captured.insert(u.idx);
                }
            }
        }
    }
    for r in captured {
        // Only unscope if `r` is written before it is read in this loop body
        // (and not read after the loop).
        let mut written_first = false;
        for i in slice {
            if reg_use_in(proto, i, r, version) == RegUse::Reads {
                break;
            }
            if writes_reg(i, r, version) {
                written_first = true;
                break;
            }
        }
        if written_first && !read_later(proto, version, to, r) {
            declared.remove(&reg_var(proto, r));
        }
    }
}

/// Flush any register holding a deferred table constructor (`table_elems.is_some()`)
/// before entering a loop, so table mutations inside the loop aren't folded into
/// the loop's cloned `body_regs` and discarded on loop exit.
fn flush_deferred_tables(
    proto: &LuaProto,
    version: LuaVersion,
    regs: &mut HashMap<u8, RegState>,
    declared: &mut HashSet<String>,
    out: &mut Vec<String>,
    indent: &str,
    pc: usize,
) {
    if NO_NAMES.with(|n| n.get()) {
        return;
    }
    let cur_insn = proto.code.get(pc).map(|&w| bytecode::decode_insn(pc, w, version));
    let mut pending: Vec<u8> = regs
        .iter()
        .filter(|(r, st)| {
            st.table_elems.is_some()
                && cur_insn.as_ref().is_none_or(|ci| !writes_reg(ci, **r, version))
                && read_later(proto, version, pc, **r)
        })
        .map(|(&r, _)| r)
        .collect();
    pending.sort_unstable();
    for r in pending {
        table_written_out(proto, regs, declared, out, indent, r, pc);
    }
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
        Op::TForLoop if version == LuaVersion::V51 => vec![next, next + 1],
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
/// Whether the `CLOSURE` instruction at `closure_pc` captures register `r` as
/// an `instack` upvalue (works for Lua 5.1 pseudo-`MOVE` upvals and 5.2–5.4).
fn closure_captures_reg(proto: &LuaProto, version: LuaVersion, closure_pc: usize, r: u8) -> bool {
    let ci = bytecode::decode_insn(closure_pc, proto.code[closure_pc], version);
    if ci.op != Op::Closure {
        return false;
    }
    let Some(child) = proto.protos.get(ci.bx as usize) else {
        return false;
    };
    if version == LuaVersion::V51 {
        let nups = child.upvalues.len();
        (1..=nups).any(|k| {
            proto.code.get(closure_pc + k).is_some_and(|&w| {
                let pi = bytecode::decode_insn(closure_pc + k, w, version);
                pi.op == Op::Move && pi.b == r as u16
            })
        })
    } else {
        child.upvalues.iter().any(|u| u.instack && u.idx == r)
    }
}

fn const_kept(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
    if read_again(proto, version, pc, r) {
        return true;
    }
    let ever_captured = if version == LuaVersion::V51 {
        (0..proto.code.len()).any(|k| closure_captures_reg(proto, version, k, r))
    } else {
        proto
            .protos
            .iter()
            .any(|p| p.upvalues.iter().any(|u| u.instack && u.idx == r))
    };
    if !ever_captured {
        return false;
    }
    // Check if an earlier CLOSURE already captured `r` as an upvalue.
    let captured_earlier = (0..pc).any(|k| closure_captures_reg(proto, version, k, r));
    // Scan forward to the first read or write of `r`:
    // - If a CLOSURE captures `r`, the constant cannot be inlined into it.
    // - If `r` was already captured by an earlier closure and a side-effecting
    //   instruction (call, table/global access) runs before `r` is read, that
    //   closure may mutate `r`, so `r` must be materialized as a variable.
    let mut saw_effect = false;
    for k in pc + 1..proto.code.len().min(pc + 256) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if i.op == Op::Closure && closure_captures_reg(proto, version, k, r) {
            return true;
        }
        match reg_use_in(proto, &i, r, version) {
            RegUse::Reads => {
                if i.op == Op::Closure {
                    return true;
                }
                return captured_earlier && saw_effect;
            }
            RegUse::Writes | RegUse::Stops => return false,
            RegUse::Neither => {
                if matches!(
                    i.op,
                    Op::Call
                        | Op::TailCall
                        | Op::SetTable
                        | Op::SetField
                        | Op::SetI
                        | Op::SetTabUp
                        | Op::SetGlobal
                        | Op::GetTable
                        | Op::GetField
                        | Op::GetI
                        | Op::GetTabUp
                        | Op::GetGlobal
                ) {
                    saw_effect = true;
                }
            }
        }
    }
    false
}

/// Whether a `GETTABUP` / `GETGLOBAL` / `GETUPVAL` into register `r` at `pc`
/// (within `emit_range`'s current `..end` slice) should materialize as a
/// variable assignment rather than staying an inline temporary expression.
fn global_load_kept(
    proto: &LuaProto,
    version: LuaVersion,
    pc: usize,
    end: usize,
    r: u8,
    already_var: bool,
) -> bool {
    let open = |i: &Insn| {
        matches!(i.op, Op::Call | Op::TailCall | Op::Return | Op::SetList) && i.b == 0 && r > i.a
    };
    let mut todo: Vec<usize> = vec![pc + 1];
    let mut seen: HashSet<usize> = HashSet::new();
    let mut reader: Option<usize> = None;
    let mut saw_effect_before_read = false;
    while let Some(k) = todo.pop() {
        if k >= proto.code.len() || !seen.insert(k) {
            continue;
        }
        if seen.len() > 2048 {
            return true;
        }
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if i.op == Op::Closure && closure_captures_reg(proto, version, k, r) {
            return true;
        }
        if !open(&i) && reg_use_in(proto, &i, r, version) == RegUse::Reads {
            // Read outside the current structured block (`pc + 1 .. end`) means
            // the value escapes a branch/loop and must be materialized before
            // the branch's local `regs` map is discarded.
            if k < pc || k >= end {
                return true;
            }
            if let Some(prev) = reader {
                if prev != k {
                    return true;
                }
            } else {
                reader = Some(k);
            }
            if writes_reg(&i, r, version) {
                continue;
            }
        } else if writes_reg(&i, r, version) {
            continue;
        } else if reader.is_none()
            && matches!(
                i.op,
                Op::Call
                    | Op::TailCall
                    | Op::SetTable
                    | Op::SetField
                    | Op::SetI
                    | Op::SetTabUp
                    | Op::SetGlobal
            )
        {
            saw_effect_before_read = true;
        }
        todo.extend(successors(&i, version));
    }
    if already_var && (reader.is_none() || saw_effect_before_read) {
        let captured_earlier = (0..pc).any(|k| closure_captures_reg(proto, version, k, r));
        if captured_earlier {
            return true;
        }
    }
    false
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
    // Stripped mode: registers captured as `instack` upvalues by a `CLOSURE`
    // here, paired with the `out` line index where each was assigned. Closed
    // into a `do ... end` block on `Op::Close` (5.4) or `Op::Jmp A>0,0` (5.3).
    let mut open_upvals: Vec<(u8, usize)> = Vec::new();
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
                    && (st.expr != name || !declared.contains(&name))
                {
                    let v = read_reg(proto, regs, reg, pc);
                    let kw = if declared.insert(name.clone()) { "local " } else { "" };
                    out.push(format!("{indent}{kw}{name} = {v}"));
                    regs.insert(reg, RegState::local(name));
                }
            }
        }
        if let Some(&last) = back_to.get(&pc) {
            flush_deferred_tables(proto, version, regs, declared, out, indent, pc);
            loop_values_first(proto, version, insns, pc, last, None, regs, declared, out, indent);
            unscope_closed_loop_upvalues(proto, version, insns, pc, last, declared);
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
                flush_deferred_tables(proto, version, regs, declared, out, indent, pc);
                out.push(format!("{indent}for {ivar} = {init}, {limit}{step_str} do"));
                let mut body_regs = regs.clone();
                body_regs.insert(a + 3, RegState::local(ivar.clone()));
                let mut body_decl = declared.clone();
                body_decl.insert(ivar);
                unscope_closed_loop_upvalues(proto, version, insns, pc + 1, body_end.saturating_sub(1), &mut body_decl);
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
            let iter_first = read_reg(proto, regs, a, pc);
            let iter_expr = if !iter_first.is_empty()
                && iter_first.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && (regs.contains_key(&(a + 1)) || regs.contains_key(&(a + 2)))
            {
                let n_ctrl = if version == LuaVersion::V54 { 4 } else { 3 };
                let mut parts = vec![iter_first];
                for k in 1..n_ctrl {
                    if regs.contains_key(&(a + k)) {
                        parts.push(read_reg(proto, regs, a + k, pc));
                    } else {
                        parts.push("nil".into());
                    }
                }
                while parts.len() > 1 && parts.last().is_some_and(|s| s == "nil") {
                    parts.pop();
                }
                parts.join(", ")
            } else {
                iter_first
            };
            let base_var = if version == LuaVersion::V54 { a + 4 } else { a + 3 };
            flush_deferred_tables(proto, version, regs, declared, out, indent, pc);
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
            unscope_closed_loop_upvalues(proto, version, insns, pc + 1, tfor_pc.saturating_sub(1), &mut body_decl);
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
            let at = if matches!(insns[p - 1].op, Op::ExtraArg | Op::MmBin | Op::MmBinI | Op::MmBinK) {
                p - 2
            } else {
                p - 1
            };
            let already_var = regs
                .get(&reg)
                .is_some_and(|st| st.expr == reg_var(proto, reg) && declared.contains(&st.expr));
            let mat = proto.local_vars.is_empty()
                && materialized.contains(&reg)
                && (already_var || (has_call(&expr) && read_again(proto, version, at, reg)));
            assign_reg(proto, regs, declared, out, indent, reg, expr, at, mat);
            pc = p;
            continue;
        }

        // 2b. Short-circuit `or` / `and` via `TESTSET A B k; JMP skip; <load rhs into A>`
        // or `TEST A k; JMP skip; <load rhs into A>` (e.g. `step or 1`, `self.items[name] or 0`).
        // Do not swallow `pc + 2` if a jump targets it directly (`label_wanted(pc + 2)`).
        if matches!(insn.op, Op::TestSet | Op::Test)
            && pc + 2 < end
            && insns[pc + 1].op == Op::Jmp
            && let Some(skip_pc) = bytecode::jump_target(&insns[pc + 1], version)
            && skip_pc == pc + 3
            && !label_wanted(pc + 2)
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
                let chained_test = insns
                    .get(skip_pc)
                    .is_some_and(|n| matches!(n.op, Op::Test | Op::TestSet) && n.a == dst);
                let mat = !chained_test
                    && proto.local_vars.is_empty()
                    && materialized.contains(&dst)
                    && read_again(proto, version, pc + 2, dst);
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    dst,
                    format!("({lhs} {op_word} {rhs})"),
                    pc + 2,
                    mat,
                );
                pc = skip_pc;
                continue;
            }
        }

        // 2c. Standalone `TESTSET A B k; JMP target`: when `R[B]`'s truthiness
        // matches `k`, assign `R[A] = R[B]` and jump to `target` (never drop
        // the assignment even if fallthrough also jumps to `target`, e.g.
        // `v = k and k .. v or v` in a loop).
        if insn.op == Op::TestSet
            && insn.a != insn.b as u8
            && pc + 1 < end
            && insns[pc + 1].op == Op::Jmp
            && let Some(tgt) = bytecode::jump_target(&insns[pc + 1], version)
        {
            let dst = local_name_at(proto, insn.a, pc + 2)
                .unwrap_or_else(|| reg_var(proto, insn.a));
            // Flush any deferred expression/call reading `dst` before `TestSet` mutates it.
            write_first(proto, regs, declared, out, indent, &dst, pc, Some(insn.a));
            let src = read_reg(proto, regs, insn.b as u8, pc);
            let k = if version == LuaVersion::V54 { insn.k } else { insn.c != 0 };
            let cond = if k { src.clone() } else { format!("not ({src})") };
            if Some(tgt) == break_target {
                out.push(format!("{indent}if {cond} then {dst} = {src}; break end"));
            } else if tgt != pc + 2 {
                note_goto(tgt);
                out.push(format!("{indent}if {cond} then {dst} = {src}; goto L_{tgt} end"));
            } else {
                out.push(format!("{indent}if {cond} then {dst} = {src} end"));
            }
            pc += 2;
            continue;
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
                    let mat = proto.local_vars.is_empty()
                        && materialized.contains(&reg)
                        && read_again(proto, version, at + 1, reg);
                    assign_reg(proto, regs, declared, out, indent, reg, cl.cond.text(), at + 1, mat);
                    pc = at + 2;
                    continue;
                }
                CondUse::Branch { body, other } => (body, other),
            };
            let cond = cl.cond.text();
            let is_uncond_jmp_at = |idx: usize| -> bool {
                insns[idx].op == Op::Jmp
                    && !(idx > body
                        && matches!(
                            insns[idx - 1].op,
                            Op::Test
                                | Op::TestSet
                                | Op::Eq
                                | Op::Lt
                                | Op::Le
                                | Op::EqK
                                | Op::EqI
                                | Op::LtI
                                | Op::LeI
                                | Op::GtI
                                | Op::GeI
                        ))
            };
            // Check for `while (cond) do ... end`: `insns[skip_pc - 1]` is
            // `JMP` back to where the condition starts being worked out:
            // nothing written since (`goto doagain` to a loop's start
            // further up is no `while`).
            if skip_pc > body
                && skip_pc <= end
                && is_uncond_jmp_at(skip_pc - 1)
                && let Some(back) = bytecode::jump_target(&insns[skip_pc - 1], version)
                && back <= pc
                && back >= start
                && out_at.get(&back) == Some(&out.len())
            {
                flush_deferred_tables(proto, version, regs, declared, out, indent, pc);
                out.push(format!("{indent}while {cond} do"));
                let mut body_regs = regs.clone();
                let mut body_decl = declared.clone();
                unscope_closed_loop_upvalues(proto, version, insns, body, skip_pc.saturating_sub(1), &mut body_decl);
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
            // Never form a block that traps a label jumped to from outside
            // that block (Lua forbids `goto` into a nested block).
            // Jumps inside `pc..body` targeting `lo` are the condition itself
            // entering this block, not external jumps into the middle of it.
            let has_ext_entry = |lo: usize, hi: usize| -> bool {
                for (q, ins) in insns.iter().enumerate() {
                    if q >= lo && q < hi {
                        continue;
                    }
                    let tgt = bytecode::jump_target(ins, version).or_else(|| {
                        if ins.op == Op::LFalseSkip || (ins.op == Op::LoadBool && ins.c != 0) {
                            Some(q + 2)
                        } else {
                            None
                        }
                    });
                    if let Some(t) = tgt
                        && t >= lo
                        && t < hi
                    {
                        if q >= pc && q < body && t == lo {
                            continue;
                        }
                        return true;
                    }
                }
                false
            };
            if skip_pc > body
                && skip_pc <= end
                && !has_ext_entry(body, skip_pc)
                && !(insn.op == Op::TestSet && body == pc + 2 && insn.a != insn.b as u8)
            {
                // Check if `insns[skip_pc - 1]` is an unconditional forward `JMP`
                // to `else_end` (`if/else`), not a conditional jump's JMP half and
                // not jumping solely over outer `CLOSE` instructions.
                let else_end = if is_uncond_jmp_at(skip_pc - 1)
                    && let Some(ee) = bytecode::jump_target(&insns[skip_pc - 1], version)
                    && ee > skip_pc
                    && ee <= end
                    && !insns[skip_pc..ee].iter().all(|i| i.op == Op::Close)
                    && !has_ext_entry(skip_pc, ee)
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
                    if label_here(skip_pc - 1) {
                        out.push(format!("{indent}    ::L_{}::", skip_pc - 1));
                    }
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
            // Fallback: single-line `if <to the other> then [dst = src;] break / goto end`
            let other_cond = cl.cond_other.text();
            let ts_assign = if insn.op == Op::TestSet && body == pc + 2 && insn.a != insn.b as u8 {
                let dst = local_name_at(proto, insn.a, pc + 2)
                    .unwrap_or_else(|| reg_var(proto, insn.a));
                // Flush any deferred expression/call reading `dst` before `TestSet` mutates it.
                write_first(proto, regs, declared, out, indent, &dst, pc, Some(insn.a));
                let src = read_reg(proto, regs, insn.b as u8, pc);
                format!("{dst} = {src}; ")
            } else {
                String::new()
            };
            if Some(skip_pc) == break_target {
                out.push(format!("{indent}if {other_cond} then {ts_assign}break end"));
                pc = body;
                continue;
            }
            if skip_pc != body {
                note_goto(skip_pc);
                out.push(format!("{indent}if {other_cond} then {ts_assign}goto L_{skip_pc} end"));
                pc = body;
                continue;
            }
        }

        // 4. Unconditional `JMP`
        if insn.op == Op::Jmp {
            if let Some(tgt) = bytecode::jump_target(insn, version) {
                // Lua 5.3 encodes `CLOSE (A - 1)` as `JMP A, 0` (`tgt == pc + 1`).
                if version == LuaVersion::V53
                    && insn.a > 0
                    && tgt == pc + 1
                    && proto.local_vars.is_empty()
                    && !NO_NAMES.with(|n| n.get())
                {
                    close_upval_block(
                        proto,
                        insn.a - 1,
                        indent,
                        &mut open_upvals,
                        &mut out_at,
                        regs,
                        declared,
                        out,
                    );
                }
                // (To a `do` block's end with statements still before it:
                // `goto` the label after the block.)
                let out_of_do = tgt == end && !trailing_only(insns, pc + 1, end);
                if Some(tgt) == break_target {
                    out.push(format!("{indent}break"));
                } else if tgt != pc + 1 && (tgt != end || out_of_do) {
                    note_goto(tgt);
                    out.push(format!("{indent}goto L_{tgt}"));
                } else if tgt == end && pc + 1 < end {
                    // Skipping to `end` over trailing-only instructions (e.g. an
                    // unreachable `break` from `if nil then break end`): advance
                    // directly to `end` instead of falling through into them.
                    let any_target = (pc + 1..end).any(|k| {
                        label_wanted(k) || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(k))
                    });
                    if any_target {
                        note_goto(tgt);
                        out.push(format!("{indent}goto L_{tgt}"));
                    } else {
                        pc = end;
                        continue;
                    }
                }
            }
            pc += 1;
            continue;
        }

        // 5. Regular instructions
        let force_mat = proto.local_vars.is_empty() && materialized.contains(&insn.a);
        match insn.op {
            Op::Move => {
                // If `insn.a` is a named local (or loop var), flush any deferred
                // expression reading it BEFORE reading `insn.b`, so if `write_first`
                // materializes `insn.b` we read its variable name rather than
                // duplicating a call expression.
                if insn.a != insn.b as u8
                    && !NO_NAMES.with(|n| n.get())
                    && let Some(lname) = local_name_at(proto, insn.a, pc + 1)
                        .or_else(|| local_name_at(proto, insn.a, pc))
                        .or_else(|| {
                            regs.get(&insn.a)
                                .filter(|st| st.expr == format!("i{}", insn.a) && declared.contains(&st.expr))
                                .map(|st| st.expr.clone())
                        })
                {
                    write_first(proto, regs, declared, out, indent, &lname, pc, Some(insn.a));
                }
                let src = read_reg(proto, regs, insn.b as u8, pc);
                let captured_dst = version != LuaVersion::V51
                    && proto
                        .protos
                        .iter()
                        .any(|p| p.upvalues.iter().any(|u| u.instack && u.idx == insn.a));
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let merge_edge = already_var
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let is_simple_ref = src.split('.').all(is_lua_ident);
                let mat = if force_mat
                    && !captured_dst
                    && !merge_edge
                    && !read_again(proto, version, pc, insn.a)
                    && is_simple_ref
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
                let next_targeted = insn.op == Op::LFalseSkip
                    && pc + 1 < end
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let keep = next_targeted || (insn.op == Op::LoadFalse && force_mat && const_kept(proto, version, pc, insn.a));
                assign_reg(proto, regs, declared, out, indent, insn.a, "false".into(), pc, keep);
                if insn.op == Op::LFalseSkip && pc + 1 < end {
                    if next_targeted {
                        note_goto(pc + 2);
                        out.push(format!("{indent}goto L_{}", pc + 2));
                    } else {
                        pc += 2;
                        continue;
                    }
                }
            }
            Op::LoadTrue => {
                let after_skip = pc > 0
                    && insns[pc - 1].op == Op::LFalseSkip
                    && insns[pc - 1].a == insn.a;
                let keep = after_skip || (force_mat && const_kept(proto, version, pc, insn.a));
                assign_reg(proto, regs, declared, out, indent, insn.a, "true".into(), pc, keep);
            }
            Op::LoadBool => {
                let v = if insn.b != 0 { "true" } else { "false" };
                let next_targeted = insn.c != 0
                    && pc + 1 < end
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let after_skip = insn.c == 0
                    && pc > 0
                    && insns[pc - 1].op == Op::LoadBool
                    && insns[pc - 1].c != 0
                    && insns[pc - 1].a == insn.a;
                let keep = next_targeted
                    || after_skip
                    || (insn.c == 0 && force_mat && const_kept(proto, version, pc, insn.a));
                assign_reg(proto, regs, declared, out, indent, insn.a, v.into(), pc, keep);
                if insn.c != 0 && pc + 1 < end {
                    if next_targeted {
                        note_goto(pc + 2);
                        out.push(format!("{indent}goto L_{}", pc + 2));
                    } else {
                        pc += 2;
                        continue;
                    }
                }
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
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let merge_edge = already_var
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let mat = force_mat
                    && (merge_edge || global_load_kept(proto, version, pc, end, insn.a, already_var));
                assign_reg(proto, regs, declared, out, indent, insn.a, uv, pc, mat);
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
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let merge_edge = already_var
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let mat = force_mat
                    && (merge_edge || global_load_kept(proto, version, pc, end, insn.a, already_var));
                assign_reg(proto, regs, declared, out, indent, insn.a, name, pc, mat);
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
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let merge_edge = already_var
                    && (label_wanted(pc + 1)
                        || insns.iter().any(|i| bytecode::jump_target(i, version) == Some(pc + 1)));
                let mat = force_mat
                    && (insn.a < proto.num_params
                        || merge_edge
                        || global_load_kept(proto, version, pc, end, insn.a, already_var));
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                let mat = force_mat && (insn.a < proto.num_params || read_again(proto, version, pc, insn.a));
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
            }
            Op::GetI => {
                let tbl = read_reg(proto, regs, insn.b as u8, pc);
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let mat = force_mat
                    && (insn.a < proto.num_params
                        || (insn.a == insn.b as u8
                            && regs.get(&insn.a).is_some_and(|s| s.expr == reg_var(proto, insn.a)))
                        || global_load_kept(proto, version, pc, end, insn.a, already_var));
                assign_reg(
                    proto,
                    regs,
                    declared,
                    out,
                    indent,
                    insn.a,
                    format!("{}[{}]", prefix_expr(&tbl), insn.c),
                    pc,
                    mat,
                );
            }
            Op::GetField => {
                let tbl = read_reg(proto, regs, insn.b as u8, pc);
                let expr = proto
                    .constants
                    .get(insn.c as usize)
                    .map(|c| format_index(&tbl, c))
                    .unwrap_or_else(|| format!("{}[K[{}]]", prefix_expr(&tbl), insn.c));
                let already_var = regs
                    .get(&insn.a)
                    .is_some_and(|st| st.expr == reg_var(proto, insn.a) && declared.contains(&st.expr));
                let mat = force_mat
                    && (insn.a < proto.num_params
                        || (insn.a == insn.b as u8
                            && regs.get(&insn.a).is_some_and(|s| s.expr == reg_var(proto, insn.a)))
                        || global_load_kept(proto, version, pc, end, insn.a, already_var));
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                if regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && ((force_mat && read_again(proto, version, pc, insn.a))
                        || !read_later(proto, version, pc, insn.a))
                {
                    table_written_out(proto, regs, declared, out, indent, insn.a, pc);
                }
            }
            Op::SetI => {
                // If the table constructor already has positional array elements
                // (from SETLIST), folding `[1] = v` into it would be overwritten
                // by SETLIST in Lua's evaluation order: flush the table first.
                let collides_array = insn.b >= 1
                    && regs.get(&insn.a).is_some_and(|s| {
                        s.table_elems
                            .as_ref()
                            .is_some_and(|el| el.iter().any(|e| !e.contains(" = ")))
                    });
                if collides_array
                    || (!insn.k
                        && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                        && store_reads_changed(proto, regs, version, pc, insn.a, &[insn.c as u8]))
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
                if regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && ((force_mat && read_again(proto, version, pc, insn.a))
                        || !read_later(proto, version, pc, insn.a))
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
                if regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && !still_built(proto, version, pc, insn.a)
                    && ((force_mat && read_again(proto, version, pc, insn.a))
                        || !read_later(proto, version, pc, insn.a))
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
                let next_is_setlist = {
                    let lo = pc + 1 + extra;
                    let hi = (lo + 64).min(end);
                    let mut found = false;
                    for n in &insns[lo..hi] {
                        if n.op == Op::SetList && n.a == insn.a {
                            found = true;
                            break;
                        }
                        if writes_reg(n, insn.a, version)
                            || matches!(n.op, Op::Jmp | Op::Return | Op::Return0 | Op::Return1 | Op::TailCall)
                        {
                            break;
                        }
                    }
                    found
                };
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
                    let r = insn.a + k as u8;
                    items.push(read_reg(proto, regs, r, pc));
                    if regs.get(&r).is_some_and(|st| st.table_elems.is_some()) {
                        regs.remove(&r);
                    }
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
                } else if !items.is_empty() {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    let base: usize = match version {
                        LuaVersion::V54 => {
                            if insn.k {
                                insns
                                    .get(pc + 1)
                                    .filter(|n| n.op == Op::ExtraArg)
                                    .map_or(insn.c as usize, |n| n.ax as usize)
                            } else {
                                insn.c as usize
                            }
                        }
                        _ => {
                            let batch = if insn.c == 0 {
                                insns
                                    .get(pc + 1)
                                    .filter(|n| n.op == Op::ExtraArg)
                                    .map_or(1, |n| n.ax as usize)
                            } else {
                                insn.c as usize
                            };
                            batch.saturating_sub(1) * 50
                        }
                    };
                    let n_items = items.len();
                    for (idx, item) in items.into_iter().enumerate() {
                        if insn.b == 0 && idx + 1 == n_items {
                            let start_pos = base + idx + 1;
                            out.push(format!(
                                "{indent}do (function(...) for _i = 1, select(\"#\", ...) do {tbl}[{start_pos} + _i - 1] = select(_i, ...) end end)({item}) end"
                            ));
                        } else {
                            out.push(format!("{indent}{tbl}[{}] = {item}", base + idx + 1));
                        }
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
                let expr = binop(&lhs, sym, &rhs);
                let mat = force_mat && !can_defer_expr(proto, version, pc, end, insn.a, &expr);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                let mat = force_mat && !can_defer_expr(proto, version, pc, end, insn.a, &expr);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                let mat = force_mat && !can_defer_expr(proto, version, pc, end, insn.a, &expr);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
            }
            Op::Unm | Op::BNot | Op::Not | Op::Len => {
                let prefix = match insn.op {
                    Op::Unm => "-",
                    Op::BNot => "~",
                    Op::Not => "not ",
                    _ => "#",
                };
                let v = read_reg(proto, regs, insn.b as u8, pc);
                let expr = unop(prefix, &v);
                let mat = force_mat && !can_defer_expr(proto, version, pc, end, insn.a, &expr);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
            }
            Op::Concat => {
                let parts: Vec<String> = if version == LuaVersion::V54 {
                    (0..insn.b as u8)
                        .map(|k| {
                            let r = insn.a + k;
                            let v = read_reg(proto, regs, r, pc);
                            if regs.get(&r).is_some_and(|st| st.table_elems.is_some()) {
                                regs.remove(&r);
                            }
                            v
                        })
                        .collect()
                } else {
                    (insn.b as u8..=insn.c as u8)
                        .map(|r| {
                            let v = read_reg(proto, regs, r, pc);
                            if regs.get(&r).is_some_and(|st| st.table_elems.is_some()) {
                                regs.remove(&r);
                            }
                            v
                        })
                        .collect()
                };
                let parts: Vec<String> = parts
                    .iter()
                    .map(|e| operand(e, bin_prec("..").unwrap_or(9), false, false))
                    .collect();
                let expr = parts.join(" .. ");
                let mat = force_mat && !can_defer_expr(proto, version, pc, end, insn.a, &expr);
                assign_reg(proto, regs, declared, out, indent, insn.a, expr, pc, mat);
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
                        if instack
                            && proto.local_vars.is_empty()
                            && !NO_NAMES.with(|n| n.get())
                            && !open_upvals.iter().any(|(r, _)| *r == uv_idx)
                        {
                            let vname = reg_var(proto, uv_idx);
                            let p1 = format!("{indent}local {vname} = ");
                            let p2 = format!("{indent}{vname} = ");
                            for idx in (0..out.len()).rev() {
                                let l = &out[idx];
                                if l.starts_with(&p1) || l.starts_with(&p2) {
                                    open_upvals.push((uv_idx, idx));
                                    break;
                                }
                                let t = l.trim_start();
                                if t.starts_with("::") {
                                    break;
                                }
                            }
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
                    let first = declared.insert(lname.clone());
                    if first {
                        emit_named_function(child, version, &lname, indent, true, out);
                    } else {
                        out.push(format!("{indent}{lname} = {}", format_inline_closure(child, version, indent)));
                    }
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
                // Clear deferred table constructors in argument registers consumed by
                // this call so they cannot be flushed a second time later.
                let arg_end = if insn.b == 0 {
                    last_vararg_reg.filter(|&t| t > insn.a).map_or(insn.a + 1, |t| t + 1)
                } else {
                    insn.a.saturating_add(insn.b as u8)
                };
                for r in insn.a.saturating_add(1)..arg_end {
                    if regs.get(&r).is_some_and(|st| st.table_elems.is_some()) {
                        regs.remove(&r);
                    }
                }
                last_vararg_reg = None;
                let next_is_tfor = insn.c != 1
                    && insns.get(pc + 1).is_some_and(|n| {
                        (n.op == Op::TForPrep && n.a == insn.a)
                            || (n.op == Op::Jmp
                                && bytecode::jump_target(n, version).is_some_and(|t| {
                                    insns
                                        .get(t)
                                        .is_some_and(|ti| matches!(ti.op, Op::TForCall | Op::TForLoop) && ti.a == insn.a)
                                }))
                    });
                if version == LuaVersion::V51
                    && (call_expr.starts_with("module(") || call_expr.starts_with("setfenv("))
                {
                    write_first(proto, regs, declared, out, indent, "_ENV", pc, None);
                }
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
                    // 1 return value: if the very next instruction (inside this block)
                    // immediately moves this register and it isn't read again, defer by
                    // 1 step to avoid `v10 = f(x); v4 = v10`. (Do NOT forward into
                    // `Return1`, since `return f()` is multi-return whereas `CALL c=2`
                    // + `RETURN1` adjusts to 1 result.)
                    let imm_forward = force_mat
                        && pc + 1 < end
                        && insn.a >= proto.num_params
                        && !read_again(proto, version, pc, insn.a)
                        && (version == LuaVersion::V51
                            || !proto
                                .protos
                                .iter()
                                .any(|p| p.upvalues.iter().any(|u| u.instack && u.idx == insn.a)))
                        && insns.get(pc + 1).is_some_and(|n| {
                            n.op == Op::Move && n.b == insn.a as u16 && n.a != insn.a
                        });
                    assign_reg(proto, regs, declared, out, indent, insn.a, call_expr, pc, force_mat && !imm_forward);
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
                let mut v = read_reg(proto, regs, insn.a, pc);
                if v == "..." || (v.ends_with(')') && !v.starts_with('(') && expr_prec(&v) == ATOM_PREC) {
                    v = format!("({v})");
                }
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
                    let mut vals: Vec<String> = (0..n)
                        .map(|k| read_reg(proto, regs, insn.a + k, pc))
                        .collect();
                    if let Some(last) = vals.last_mut()
                        && (last == "..." || (last.ends_with(')') && !last.starts_with('(') && expr_prec(last) == ATOM_PREC))
                    {
                        *last = format!("({last})");
                    }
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
                open_upvals.retain(|(r, _)| *r < insn.a);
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
                } else {
                    // Even when a label prevented wrapping in `do ... end`, `<close>`
                    // variables are const in Lua 5.4: remove them from `declared` so
                    // any subsequent reuse of the register emits a fresh `local vN = ...`
                    // instead of an illegal assignment to a const variable.
                    for r in first..=proto.max_stack_size {
                        regs.remove(&r);
                        declared.remove(&reg_var(proto, r));
                    }
                }
            }
            Op::Close
                if version == LuaVersion::V54
                    && proto.local_vars.is_empty()
                    && !NO_NAMES.with(|n| n.get())
                    && (open_upvals.iter().any(|(r, _)| *r >= insn.a)
                        || insns[..pc].iter().any(|ci| {
                            ci.op == Op::Closure
                                && proto
                                    .protos
                                    .get(ci.bx as usize)
                                    .is_some_and(|p| p.upvalues.iter().any(|u| u.instack && u.idx >= insn.a))
                        })) =>
            {
                // Also detect registers `>= insn.a` captured as `instack` upvalues by
                // closures emitted inside nested blocks (`for`/`while`/`if`) before `pc`
                // whose `emit_range` had its own local `open_upvals`.
                for ci in &insns[..pc] {
                    if ci.op != Op::Closure {
                        continue;
                    }
                    let Some(child) = proto.protos.get(ci.bx as usize) else {
                        continue;
                    };
                    for u in &child.upvalues {
                        if u.instack
                            && u.idx >= insn.a
                            && !open_upvals.iter().any(|(r, _)| *r == u.idx)
                        {
                            let vname = reg_var(proto, u.idx);
                            let p1 = format!("{indent}local {vname} = ");
                            let p2 = format!("{indent}{vname} = ");
                            for idx in (0..out.len()).rev() {
                                let l = &out[idx];
                                if let Some(rhs) = l.strip_prefix(&p1).or_else(|| l.strip_prefix(&p2)) {
                                    // Only close a fresh binding (`!reads_name(rhs, &vname)`),
                                    // never a loop-counter update like `v1 = v1 + 1`, and verify
                                    // `vname` is actually referenced inside a `function(...)` body
                                    // emitted in `out[idx + 1..]`.
                                    let mut in_fn = 0i32;
                                    let mut read_in_fn = false;
                                    for al in &out[idx + 1..] {
                                        if al.contains("function(") && al.contains('\n') {
                                            if reads_name(al, &vname) {
                                                read_in_fn = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        let at = al.trim();
                                        if in_fn > 0 && reads_name(al, &vname) {
                                            read_in_fn = true;
                                            break;
                                        }
                                        let is_fn_open = !at.ends_with(" end")
                                            && (at.contains("function(")
                                                || at.starts_with("function ")
                                                || at.starts_with("local function "));
                                        if is_fn_open {
                                            in_fn += 1;
                                        } else if in_fn > 0 {
                                            in_fn += lua_block_delta(at);
                                        }
                                    }
                                    if !reads_name(rhs, &vname) && read_in_fn {
                                        open_upvals.push((u.idx, idx));
                                    }
                                    break;
                                }
                                if l.trim_start().starts_with("::") {
                                    break;
                                }
                            }
                        }
                    }
                }
                close_upval_block(
                    proto,
                    insn.a,
                    indent,
                    &mut open_upvals,
                    &mut out_at,
                    regs,
                    declared,
                    out,
                );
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
            let mut arg = read_reg(proto, regs, insn.a + arg_start + k, pc);
            // Fixed argument count (`insn.b != 0`): if the last argument is a
            // bare call or `...`, wrap in `(...)` so Lua adjusts it to 1 value
            // instead of expanding multiple return values.
            if k + 1 == count && is_bare_call(&arg) {
                arg = format!("({arg})");
            }
            args.push(arg);
        }
    }
    let callee = if is_method { callee } else { prefix_expr(&callee) };
    format!("{callee}({})", args.join(", "))
}

/// Whether `s` is a bare multi-return expression (`f(...)`, `t.f(...)`, `t:m(...)`,
/// or `...`) with no top-level operator (which would already adjust to 1 value).
fn is_bare_call(s: &str) -> bool {
    let s = s.trim();
    if s == "..." {
        return true;
    }
    if !s.ends_with(')') || s.starts_with('(') || s.starts_with('#') || s.starts_with('-') || s.starts_with("not ") {
        return false;
    }
    let mut depth = 0i32;
    let mut saw_call_paren = false;
    for b in s.bytes() {
        match b {
            b'(' | b'[' | b'{' => {
                if depth == 0 && b == b'(' {
                    saw_call_paren = true;
                }
                depth += 1;
            }
            b')' | b']' | b'}' => depth -= 1,
            b' ' | b'\t' if depth == 0 => return false,
            _ => {}
        }
    }
    saw_call_paren && depth == 0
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
                    let imm = if insn.c != 0 { format!("{}.0", insn.sb()) } else { insn.sb().to_string() };
                    Some(binop(&a, if neg { "~=" } else { "==" }, &imm))
                }
                Op::LtI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = if insn.c != 0 { format!("{}.0", insn.sb()) } else { insn.sb().to_string() };
                    Some(if neg { unop("not ", &binop(&a, "<", &imm)) } else { binop(&a, "<", &imm) })
                }
                Op::LeI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = if insn.c != 0 { format!("{}.0", insn.sb()) } else { insn.sb().to_string() };
                    Some(if neg { unop("not ", &binop(&a, "<=", &imm)) } else { binop(&a, "<=", &imm) })
                }
                Op::GtI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = if insn.c != 0 { format!("{}.0", insn.sb()) } else { insn.sb().to_string() };
                    Some(if neg { unop("not ", &binop(&a, ">", &imm)) } else { binop(&a, ">", &imm) })
                }
                Op::GeI => {
                    let a = read_reg(proto, regs, insn.a, pc);
                    let imm = if insn.c != 0 { format!("{}.0", insn.sb()) } else { insn.sb().to_string() };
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

/// True if any `::L_N::` label inside `lines[lo..hi]` is targeted by a `goto L_N`
/// outside `lines[lo..hi]`. Used to prevent polish passes from wrapping a slice
/// in a new `if`/`else`/`repeat` block that would make an outer `goto` illegal.
fn lua_slice_has_external_label(lines: &[String], lo: usize, hi: usize) -> bool {
    for l in &lines[lo..hi] {
        if let Some(lbl) = l
            .trim()
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            && (lua_count_goto(&lines[..lo], lbl) > 0 || lua_count_goto(&lines[hi..], lbl) > 0)
        {
            return true;
        }
    }
    false
}

fn lua_block_delta(trimmed: &str) -> i32 {
    if trimmed.contains('\n') {
        return trimmed.lines().map(|l| lua_block_delta(l.trim())).sum();
    }
    let mut d = 0i32;
    if (trimmed.starts_with("if ") && trimmed.ends_with(" then"))
        || (trimmed.starts_with("while ") && trimmed.ends_with(" do"))
        || (trimmed.starts_with("for ") && trimmed.ends_with(" do"))
        || trimmed == "do"
        || trimmed == "repeat"
        || (trimmed.starts_with("function ") && !trimmed.ends_with(" end"))
        || (trimmed.starts_with("local function ") && !trimmed.ends_with(" end"))
        || (trimmed.contains("= function(") && !trimmed.ends_with(" end"))
        || (trimmed.ends_with("function()")
            || trimmed.contains("function(")
                && !trimmed.ends_with(" end")
                && !trimmed.ends_with(" end)")
                && !trimmed.contains(" end,")
                && !trimmed.contains(" end)"))
    {
        // Note: inline `if c then ... end` on one line has delta 0.
        if !(trimmed.starts_with("if ") && trimmed.ends_with(" end"))
            && !(trimmed.starts_with("do ") && trimmed.ends_with(" end"))
        {
            d += 1;
        }
    }
    if trimmed == "end"
        || trimmed.starts_with("end)")
        || trimmed.starts_with("end,")
        || trimmed.starts_with("end ")
        || trimmed.starts_with("end}")
        || trimmed.starts_with("until ")
    {
        d -= 1;
    }
    d
}

fn has_top_level_and_or(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            _ if depth == 0 && (bytes[i..].starts_with(b" and ") || bytes[i..].starts_with(b" or ")) => {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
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
        if !has_top_level_and_or(rest) {
            return rest.to_string();
        }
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

/// Fold `::L_X:: do ... end goto L_X` into `while true do ... end`, and
/// `::L_X:: do ... if <cond> then goto L_X end end` into `repeat ... until <not cond>`.
/// Especially important for Lua 5.1 (which has no `goto` / `::label::`), and
/// cleans up `do`-wrapped loops in all Lua versions.
fn polish_do_loop_gotos(lines: &mut Vec<String>) -> bool {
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
        // Allow prefix statements (including balanced nested blocks, even earlier
        // unrelated `do ... end` blocks) between `::L_X::` and the `{ind}do ... {ind}end`
        // that actually ends with `goto L_X`.
        let back_goto = format!("goto {lbl}");
        let mut do_idx = None;
        let mut pre_depth = 0i32;
        let mut pre_stack: Vec<bool> = Vec::new();
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let lind = lua_leading_spaces(l).len();
            if lind < ind.len() {
                break;
            }
            let t = l.trim();
            if pre_depth == 0 {
                if l == &format!("{ind}do") {
                    // Check whether this `do ... end` (or the line right after it)
                    // carries `goto L_X`; if not, skip over it as part of the prefix.
                    let mut dd = 1i32;
                    let mut de = None;
                    for (m, ml) in lines.iter().enumerate().skip(k + 1) {
                        dd += lua_block_delta(ml.trim());
                        if dd == 0 && ml == &format!("{ind}end") {
                            de = Some(m);
                            break;
                        }
                    }
                    if let Some(m) = de {
                        let has_back = lines.get(m + 1).is_some_and(|nl| nl == &format!("{ind}{back_goto}"))
                            || (m > k + 1 && lines[m - 1].ends_with(&format!(" then {back_goto} end")));
                        if has_back {
                            do_idx = Some(k);
                            break;
                        }
                    }
                }
                if t.starts_with("::") || t == "else" || t.starts_with("elseif ") || t == "end" || t.starts_with("until ") {
                    break;
                }
            }
            if !pre_stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                break;
            }
            pre_depth += lua_block_delta(t);
            if pre_depth < 0 {
                break;
            }
            update_loop_stack(&mut pre_stack, t);
        }
        let Some(di) = do_idx else {
            i += 1;
            continue;
        };
        // Find matching `{ind}end` for `{ind}do` at `di`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(di + 1) {
            let t = l.trim();
            depth += lua_block_delta(t);
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        let back_goto = format!("goto {lbl}");
        // Case 1: `::L_X:: [prefix...] do ... if <cond> then goto L_X end end` -> `repeat ... until <not cond>`
        let inner_ind = format!("{ind}    ");
        if e > di + 1
            && let Some(cond) = lines[e - 1]
                .strip_prefix(&format!("{inner_ind}if "))
                .and_then(|s| s.strip_suffix(&format!(" then {back_goto} end")))
                .map(str::to_string)
            && lua_count_goto(lines, &lbl) == 1
            && !lua_slice_has_external_label(lines, i + 1, di)
        {
            let exit_lbl = lines.get(e + 1).and_then(|l| {
                l.strip_prefix(&format!("{ind}::"))
                    .and_then(|s| s.strip_suffix("::"))
                    .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                    .map(str::to_string)
            });
            let until_cond = negate_lua_cond(&cond);
            let mut rep = Vec::with_capacity(e - i + 1);
            rep.push(format!("{ind}repeat"));
            for l in &lines[i + 1..di] {
                rep.push(format!("    {l}"));
            }
            let mut inner_loop = 0i32;
            for l in &lines[di + 1..e - 1] {
                let mut line = l.clone();
                if let Some(ref elbl) = exit_lbl {
                    let exit_goto = format!("goto {elbl}");
                    let t = line.trim().to_string();
                    if (t.starts_with("while ") && t.ends_with(" do"))
                        || (t.starts_with("for ") && t.ends_with(" do"))
                        || t == "repeat"
                    {
                        inner_loop += 1;
                    }
                    if inner_loop == 0 {
                        if t == exit_goto {
                            let li = lua_leading_spaces(&line).to_string();
                            line = format!("{li}break");
                        } else if line.contains(&format!(" then {exit_goto} end")) {
                            line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                        }
                    }
                    if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                        inner_loop -= 1;
                    }
                }
                rep.push(line);
            }
            rep.push(format!("{ind}until {until_cond}"));
            lines.splice(i..=e, rep);
            if let Some(elbl) = exit_lbl
                && lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
            {
                lines.remove(pos);
            }
            return true;
        }
        // Case 2: `::L_X:: do ... end goto L_X [::L_Y::]` -> `while true do ... end`
        if di == i + 1
            && e + 1 < lines.len()
            && lines[e + 1] == format!("{ind}{back_goto}")
            && lua_count_goto(lines, &lbl) == 1
            && !lua_slice_has_external_label(lines, i + 1, di)
        {
            // If an exit label `::L_Y::` immediately follows `goto L_X`, turn
            // any `goto L_Y` directly inside this loop (at depth 0 relative to
            // the loop body) into `break`.
            let exit_lbl = lines.get(e + 2).and_then(|l| {
                l.strip_prefix(&format!("{ind}::"))
                    .and_then(|s| s.strip_suffix("::"))
                    .filter(|s| s.starts_with("L_"))
                    .map(str::to_string)
            });
            lines[i + 1] = format!("{ind}while true do");
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let mut inner_loop = 0i32;
                for l in lines.iter_mut().take(e).skip(i + 2) {
                    let t = l.trim().to_string();
                    if (t.starts_with("while ") && t.ends_with(" do"))
                        || (t.starts_with("for ") && t.ends_with(" do"))
                        || t == "repeat"
                    {
                        inner_loop += 1;
                    }
                    if inner_loop == 0 {
                        if t == exit_goto {
                            let li = lua_leading_spaces(l).to_string();
                            *l = format!("{li}break");
                        } else if l.contains(&format!(" then {exit_goto} end")) {
                            *l = l.replace(&format!(" then {exit_goto} end"), " then break end");
                        }
                    }
                    if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                        inner_loop -= 1;
                    }
                }
            }
            lines.remove(e + 1);
            lines.remove(i);
            // If the exit label is now unreferenced, remove it too.
            if let Some(elbl) = exit_lbl
                && lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
            {
                lines.remove(pos);
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Update a block-nesting stack (`true` = loop block, `false` = non-loop block)
/// for a single trimmed Lua statement line.
fn update_loop_stack(stack: &mut Vec<bool>, t: &str) {
    let delta = lua_block_delta(t);
    if delta > 0 {
        let is_loop = (t.starts_with("while ") && t.ends_with(" do"))
            || (t.starts_with("for ") && t.ends_with(" do"))
            || t == "repeat";
        for _ in 0..delta {
            stack.push(is_loop);
        }
    } else if delta < 0 {
        for _ in 0..(-delta) {
            stack.pop();
        }
    }
}

/// Returns true if the `end` at `end_pos` closes an `if` or `do` block
/// (so falling through past `end` reaches `end_pos + 1`), and false for
/// `while`/`for`/`function` blocks.
fn lua_end_falls_through(lines: &[String], end_pos: usize) -> bool {
    let mut d = 1i32;
    let mut k = end_pos;
    while k > 0 {
        k -= 1;
        let t = lines[k].trim();
        d -= lua_block_delta(t);
        if d == 0 {
            return t == "do" || (t.starts_with("if ") && t.ends_with(" then"));
        }
    }
    false
}

/// Starting at `pos` (just after a block or branch body), walk past any closing
/// `end` lines (of `if`/`do` blocks), `until true` lines, or remaining
/// `else`/`elseif` branches of enclosing `if` chains.
/// If the first statement reached is a `::L_N::` label, return its name.
fn lua_tail_label_after(lines: &[String], mut pos: usize) -> Option<String> {
    while pos < lines.len() {
        let l = &lines[pos];
        let t = l.trim();
        if t.is_empty() {
            pos += 1;
            continue;
        }
        if t == "end" {
            if !lua_end_falls_through(lines, pos) {
                return None;
            }
            pos += 1;
            continue;
        }
        if t == "until true" {
            pos += 1;
            continue;
        }
        if t == "else" || t.starts_with("elseif ") {
            let mut d = 1i32;
            let mut k = pos + 1;
            let mut found_end = None;
            while k < lines.len() {
                let kt = lines[k].trim();
                if !(d == 1 && (kt == "else" || kt.starts_with("elseif "))) {
                    d += lua_block_delta(kt);
                    if d == 0 && kt == "end" {
                        found_end = Some(k);
                        break;
                    }
                    if d < 0 {
                        return None;
                    }
                }
                k += 1;
            }
            if let Some(e) = found_end {
                pos = e + 1;
                continue;
            }
            return None;
        }
        return t
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string);
    }
    None
}

/// Rewrite `goto L_exit` inside a `repeat ... until`, `while ... do ... end`, or
/// `for ... do ... end` loop into `break` when `::L_exit::` immediately follows
/// the loop (or the closing `else`/`end` lines of enclosing `if` blocks).
fn polish_loop_exit_gotos(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        let is_repeat = t == "repeat";
        let is_do_loop = (t.starts_with("while ") || t.starts_with("for ")) && t.ends_with(" do");
        if !is_repeat && !is_do_loop {
            i += 1;
            continue;
        }
        // Find matching `until ...` or `end` at `ind`.
        let mut depth = 1i32;
        let mut loop_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && lua_leading_spaces(l).len() == ind.len() {
                loop_end = Some(k);
                break;
            }
        }
        let Some(le) = loop_end else {
            i += 1;
            continue;
        };
        let Some(elbl) = lua_tail_label_after(lines, le + 1) else {
            i += 1;
            continue;
        };
        let exit_goto = format!("goto {elbl}");
        let mut stack: Vec<bool> = Vec::new();
        let mut did = false;
        for line in &mut lines[i + 1..le] {
            let lt = line.trim().to_string();
            let in_inner_loop = stack.iter().any(|&b| b);
            if !in_inner_loop {
                if lt == exit_goto {
                    let li = lua_leading_spaces(line).to_string();
                    *line = format!("{li}break");
                    did = true;
                } else if line.contains(&format!(" then {exit_goto} end")) {
                    *line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    did = true;
                } else if line.contains(&format!("; {exit_goto} end")) {
                    *line = line.replace(&format!("; {exit_goto} end"), "; break end");
                    did = true;
                }
            }
            update_loop_stack(&mut stack, &lt);
        }
        if did {
            changed = true;
            if lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{elbl}::"))
            {
                lines.remove(pos);
            }
        }
        i += 1;
    }
    changed
}

/// Rewrite `::L_X::; <body...>; if C1 then <pre1>; if C2 then ... if Ck then goto L_X end ... end end`
/// (a `repeat ... until` with short-circuiting `or` conditions that contain calls or
/// temporaries) into a flat `while true do <body>; if not C1 then break end; <pre1>; ... end`.
fn polish_nested_if_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let total_gotos = lua_count_goto(lines, &lbl);
        if total_gotos == 0 {
            i += 1;
            continue;
        }
        let target_suffix = format!(" then goto {lbl} end");
        // Find the LAST `if Ck then goto L_X end` after `i` within this block.
        let mut goto_line = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            if kind < ind.len() {
                break;
            }
            if l.ends_with(&target_suffix) && l[kind..].starts_with("if ") {
                goto_line = Some(k);
            }
        }
        let Some(g) = goto_line else {
            i += 1;
            continue;
        };
        let leaf_ind_len = lua_leading_spaces(&lines[g]).len();
        if leaf_ind_len <= ind.len() || !(leaf_ind_len - ind.len()).is_multiple_of(4) {
            i += 1;
            continue;
        }
        let nesting = (leaf_ind_len - ind.len()) / 4;
        if g + nesting >= lines.len() {
            i += 1;
            continue;
        }
        // Verify lines[g+1..=g+nesting] are purely closing `end` lines stepping out to `ind`.
        let mut ends_ok = true;
        for step in 1..=nesting {
            let expected_ind = leaf_ind_len - step * 4;
            if lines[g + step] != format!("{}end", " ".repeat(expected_ind)) {
                ends_ok = false;
                break;
            }
        }
        if !ends_ok {
            i += 1;
            continue;
        }
        let e = g + nesting;

        // Walk backwards from `g` tracking block depth to find the exact `nesting`
        // enclosing `if <cond> then` headers (skipping any closed sibling blocks).
        let mut if_headers: Vec<(usize, String)> = Vec::with_capacity(nesting);
        let mut target_ind = leaf_ind_len - 4;
        let mut cur = g;
        let mut bdepth = 0i32;
        let mut headers_ok = true;
        while cur > i + 1 {
            cur -= 1;
            let l = &lines[cur];
            let lind = lua_leading_spaces(l).len();
            let t = l[lind..].trim();
            if lind < target_ind {
                headers_ok = false;
                break;
            }
            if bdepth == 0 && lind == target_ind {
                if t == "else" || t.starts_with("elseif ") {
                    headers_ok = false;
                    break;
                }
                if let Some(cond) = t.strip_prefix("if ").and_then(|s| s.strip_suffix(" then")) {
                    if_headers.push((cur, cond.to_string()));
                    if if_headers.len() == nesting {
                        break;
                    }
                    target_ind -= 4;
                    continue;
                }
                headers_ok = false;
                break;
            }
            // Going backwards: `end`/`until` increases depth, openers decrease depth.
            bdepth -= lua_block_delta(t);
            if bdepth < 0 {
                headers_ok = false;
                break;
            }
        }
        if !headers_ok || if_headers.len() != nesting {
            i += 1;
            continue;
        }
        if_headers.reverse();
        let if_start = if_headers[0].0;
        // All `goto L_X` in the function must lie inside `i+1..=g`.
        if lua_count_goto(&lines[i + 1..=g], &lbl) != total_gotos {
            i += 1;
            continue;
        }

        // Ensure no `break` at loop depth 0 inside `i+1..=e`, and no external labels.
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 1..=e] {
            let t = l.trim();
            let in_inner_loop = stack.iter().any(|&b| b);
            if !in_inner_loop
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if has_outer_break || lua_slice_has_external_label(lines, i + 1, e + 1) {
            i += 1;
            continue;
        }

        // Hoist any top-level `local` declared in `i+1..if_start` that is read
        // after `e` (before being overwritten) to right above `while true do`.
        // Reject only if a `local function` or `<close>` variable leaks.
        let mut local_leaks_unhoistable = false;
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(e + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut loop_locals: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..if_start] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l[ind.len()..].strip_prefix("local ")
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) {
                        loop_locals.insert(v.to_string());
                    }
                }
            }
        }
        let mut leaking_vars: HashSet<String> = HashSet::new();
        let mut redeclare_after_lines: Vec<usize> = Vec::new();
        for l in &lines[i + 1..if_start] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l[ind.len()..].strip_prefix("local ")
            {
                let is_unhoistable = rest.starts_with("function ") || rest.contains(" <close>");
                let lhs = rest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| rest.split('=').next())
                    .unwrap_or("");
                for var in lhs.split(',') {
                    let vn = var.trim();
                    if is_lua_ident(vn) {
                        for (off, after) in lines[e + 1..scope_end].iter().enumerate() {
                            let at = after.trim();
                            if lua_leading_spaces(after).len() == ind.len() {
                                if let Some(lrest) = at.strip_prefix("local ")
                                    && !lrest.starts_with("function ")
                                {
                                    let (alhs, arhs) = lrest.split_once(" = ").unwrap_or((lrest, ""));
                                    if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                        break;
                                    }
                                }
                                // If `vn` is purely overwritten on the LHS of an assignment at `{ind}`
                                // whose LHS vars are all loop-locals (not read on RHS), re-declare
                                // that assignment with `local ` instead of hoisting `vn` out of the
                                // loop (which would break per-iteration upvalue capture and/or leak
                                // into outer-scope variables of the same name).
                                if !at.starts_with("local ")
                                    && let Some((alhs, arhs)) = at.split_once(" = ")
                                    && alhs.split(',').all(|av| {
                                        let t = av.trim();
                                        is_lua_ident(t) && loop_locals.contains(t) && !reads_name(arhs, t)
                                    })
                                    && alhs.split(',').any(|av| av.trim() == vn)
                                {
                                    let line_idx = e + 1 + off;
                                    if !redeclare_after_lines.contains(&line_idx) {
                                        redeclare_after_lines.push(line_idx);
                                    }
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    local_leaks_unhoistable = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if local_leaks_unhoistable {
            i += 1;
            continue;
        }
        // Apply `local ` prefix to pure post-loop overwrite lines (whose LHS are all loop-locals).
        for &ridx in &redeclare_after_lines {
            if !lines[ridx].starts_with(&format!("{ind}local ")) {
                let body = &lines[ridx][ind.len()..];
                lines[ridx] = format!("{ind}local {body}");
            }
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }

        let leaf_cond = lines[g][leaf_ind_len..]
            .strip_prefix("if ")
            .and_then(|s| s.strip_suffix(&target_suffix))
            .unwrap()
            .to_string();
        let exit_lbl = lua_tail_label_after(lines, e + 1);

        let rewrite_exit = |mut line: String, stack: &mut Vec<bool>| -> String {
            let t = line.trim().to_string();
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let in_inner_loop = stack.iter().any(|&b| b);
                if !in_inner_loop {
                    if t == exit_goto {
                        let li = lua_leading_spaces(&line).to_string();
                        line = format!("{li}break");
                    } else if line.contains(&format!(" then {exit_goto} end")) {
                        line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    } else if line.contains(&format!("; {exit_goto} end")) {
                        line = line.replace(&format!("; {exit_goto} end"), "; break end");
                    }
                }
            }
            update_loop_stack(stack, &t);
            line
        };

        let mut hoisted: Vec<String> = Vec::new();
        let mut pre_body: Vec<String> = Vec::with_capacity(if_start - (i + 1));
        for l in &lines[i + 1..if_start] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        pre_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            pre_body.push(l.clone());
        }

        let mut rep = Vec::with_capacity(hoisted.len() + e - i + 3);
        rep.extend(hoisted);
        if total_gotos > 1 {
            // Keep `::L_X::` right before `while true do` so `polish_while_gotos`
            // can eliminate the remaining `if C then goto L_X end` continue jumps.
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while true do"));
        let mut rstack: Vec<bool> = Vec::new();
        for l in pre_body {
            rep.push(rewrite_exit(format!("    {l}"), &mut rstack));
        }
        for (idx, (hdr_line, cond)) in if_headers.iter().enumerate() {
            let neg = negate_lua_cond(cond);
            rep.push(format!("{ind}    if {neg} then break end"));
            let seg_end = if idx + 1 < if_headers.len() {
                if_headers[idx + 1].0
            } else {
                g
            };
            let strip_spaces = idx * 4;
            for l in &lines[*hdr_line + 1..seg_end] {
                let reindented = if l.len() >= strip_spaces && l.as_bytes()[..strip_spaces].iter().all(|&b| b == b' ') {
                    l[strip_spaces..].to_string()
                } else {
                    l.clone()
                };
                rep.push(rewrite_exit(reindented, &mut rstack));
            }
        }
        let neg_leaf = negate_lua_cond(&leaf_cond);
        rep.push(format!("{ind}    if {neg_leaf} then break end"));
        rep.push(format!("{ind}end"));

        lines.splice(i..=e, rep);
        if let Some(elbl) = exit_lbl
            && lua_count_goto(lines, &elbl) == 0
            && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{elbl}::"))
        {
            lines.remove(pos);
        }
        return true;
    }
    false
}

/// Lua 5.1 does not support `goto` / `::label::`. For any remaining forward
/// `goto L_X ... ::L_X::` where all jumps to `L_X` are at loop-nesting depth 0
/// inside the same enclosing block (and no outer `break` would be captured),
/// wrap the span in `repeat ... until true` and replace `goto L_X` with `break`.
fn polish_lua51_forward_gotos(lines: &mut Vec<String>) {
    for _ in 0..64 {
        let mut changed = polish_lua51_one_forward_goto(lines);
        if !changed && polish_lua51_top_if_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_lift_loop_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_lift_if_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_back_goto_to_while(lines) {
            changed = true;
        }
        if !changed && polish_lua51_repeat_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_while_gotos(lines) {
            changed = true;
        }
        if polish_do_loop_gotos(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_loop_exit_gotos(lines) {
            changed = true;
        }
        if polish_if_tail_goto_to_else(lines) {
            changed = true;
        }
        if polish_if_goto_skip(lines) {
            changed = true;
        }
        if polish_merge_consecutive_if_gotos(lines) {
            changed = true;
        }
        let before_dead = lines.len();
        polish_dead_after_goto(lines);
        if lines.len() != before_dead {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    polish_dead_after_goto(lines);
    polish_nonfinal_break(lines);
    polish_unused_labels(lines);
}

/// Lua 5.1 helper: lower a direct `{ind}if C then goto L_X end` followed by a
/// balanced span ending at `{ind}::L_X::` (even if the span contains outer `break`
/// statements or additional `goto L_X`s, which block `repeat ... until true`) into:
/// ```lua
/// <hoisted locals if read after ::L_X::>
/// if not (C) then
///     <span...>
/// end
/// ```
fn polish_lua51_top_if_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let rest_line = &lines[i][ind.len()..];
        // Drop a bare `goto L_X` immediately before `::L_X::`.
        if let Some(lbl) = rest_line
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            && lines[i + 1] == format!("{ind}::{lbl}::")
        {
            lines.remove(i);
            return true;
        }
        let Some(rest) = rest_line.strip_prefix("if ") else {
            i += 1;
            continue;
        };
        let Some((cond, lbl)) = rest
            .split_once(" then goto ")
            .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
        else {
            i += 1;
            continue;
        };
        if !lbl.starts_with("L_") || !lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let lbl_line = format!("{ind}::{lbl}::");
        // Scan forward at block depth 0 for `{ind}::{lbl}::` within the same enclosing block.
        let mut depth = 0i32;
        let mut target = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if depth == 0 {
                if l == &lbl_line {
                    target = Some(k);
                    break;
                }
                if kind < ind.len() {
                    break;
                }
                if kind == ind.len()
                    && (t == "end" || t == "else" || t.starts_with("elseif ") || t.starts_with("until "))
                {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(end_k) = target else {
            i += 1;
            continue;
        };
        if end_k == i + 1 {
            lines[i] = format!("{ind}if {cond} then end");
            if lua_count_goto(lines, &lbl) == 0 {
                lines.remove(end_k);
            }
            return true;
        }
        if lua_slice_has_external_label(lines, i + 1, end_k) {
            i += 1;
            continue;
        }
        // Check which top-level `local` declarations at `{ind}` in `i+1..end_k`
        // are read after `end_k` (within the enclosing scope) so we only hoist what leaks.
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(end_k + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut unhoistable_leak = false;
        let mut leaking_vars: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..end_k] {
            if let Some(lrest) = l.strip_prefix(&format!("{ind}local ")) {
                let is_unhoistable = lrest.starts_with("function ") || lrest.contains(" <close>");
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) {
                        for after in &lines[end_k + 1..scope_end] {
                            let at = after.trim();
                            if lua_leading_spaces(after).len() == ind.len()
                                && let Some(alrest) = at.strip_prefix("local ")
                                && !alrest.starts_with("function ")
                            {
                                let (alhs, arhs) = alrest.split_once(" = ").unwrap_or((alrest, ""));
                                if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    unhoistable_leak = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if unhoistable_leak {
            i += 1;
            continue;
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(lrest) = ml.strip_prefix(&format!("{ind}local "))
                    && !lrest.starts_with("function ")
                {
                    let lhs = lrest.split_once(" = ").map_or(lrest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }
        let mut hoisted: Vec<String> = Vec::new();
        let mut body: Vec<String> = Vec::with_capacity(end_k - (i + 1));
        for l in &lines[i + 1..end_k] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l.strip_prefix(&format!("{ind}local "))
                && !lrest.starts_with("function ")
                && !lrest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = lrest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = lrest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body.push(l.clone());
        }
        let neg = negate_lua_cond(&cond);
        let mut rep = Vec::with_capacity(hoisted.len() + body.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}if {neg} then"));
        for l in body {
            if l.contains('\n') {
                rep.push(format!("    {}", l.replace('\n', "\n    ")));
            } else {
                rep.push(format!("    {l}"));
            }
        }
        rep.push(format!("{ind}end"));
        lines.splice(i..end_k, rep);
        if lua_count_goto(lines, &lbl) == 0
            && let Some(pos) = lines.iter().position(|l| l == &lbl_line)
        {
            lines.remove(pos);
        }
        return true;
    }
    false
}

/// Lua 5.1 helper: lift a forward `goto L_X` that sits inside a loop
/// (`for`/`while`/`repeat ... until <cond>`) one loop level outward when
/// `::L_X::` lies strictly after the loop's end:
/// ```lua
/// local _b = false
/// <loop with `goto L_X` -> `_b = true; break`>
/// if _b then goto L_X end
/// ```
/// Subsequent fixpoint passes then turn `if _b then goto L_X end` into `break`
/// (if exiting an outer loop) or `if not _b then <rest> end` (if exiting an `if`).
fn polish_lua51_lift_loop_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        let is_loop = (t.starts_with("while ") && t.ends_with(" do"))
            || (t.starts_with("for ") && t.ends_with(" do"))
            || t == "repeat";
        if !is_loop {
            i += 1;
            continue;
        }
        // Find matching `end` / `until ...` at `ind`.
        let mut depth = 1i32;
        let mut loop_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && lua_leading_spaces(l).len() == ind.len() {
                loop_end = Some(k);
                break;
            }
        }
        let Some(le) = loop_end else {
            i += 1;
            continue;
        };
        // Find a `goto L_X` at loop depth 0 inside `i+1..le` whose `::L_X::` is after `le`.
        let mut stack: Vec<bool> = Vec::new();
        let mut found_lbl: Option<String> = None;
        for l in &lines[i + 1..le] {
            let lt = l.trim();
            if !stack.iter().any(|&b| b)
                && let Some(pos) = l.find("goto L_")
            {
                let rest = &l[pos + 5..];
                let lbl: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if lbl.starts_with("L_")
                    && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                    && !(i > 0 && lines[i - 1].trim() == format!("::{lbl}::"))
                    && lines[..i]
                        .iter()
                        .chain(&lines[le + 1..])
                        .any(|al| al.trim() == format!("::{lbl}::"))
                {
                    found_lbl = Some(lbl);
                    break;
                }
            }
            update_loop_stack(&mut stack, lt);
        }
        let Some(lbl) = found_lbl else {
            i += 1;
            continue;
        };
        let needle = format!("goto {lbl}");
        let mut flag = "_b".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_b{n}");
            n += 1;
        }
        let mut stack2: Vec<bool> = Vec::new();
        let mut rep: Vec<String> = Vec::with_capacity(le - i + 4);
        rep.push(format!("{ind}local {flag} = false"));
        rep.push(lines[i].clone());
        let mut did = false;
        for l in &lines[i + 1..le] {
            let lt = l.trim();
            if !stack2.iter().any(|&b| b) {
                if lt == needle {
                    let li = lua_leading_spaces(l);
                    rep.push(format!("{li}{flag} = true"));
                    rep.push(format!("{li}break"));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                } else if l.contains(&format!(" then {needle} end")) {
                    rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end")));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                } else if l.contains(&format!("; {needle} end")) {
                    rep.push(l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end")));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                }
            }
            rep.push(l.clone());
            update_loop_stack(&mut stack2, lt);
        }
        if !did {
            i += 1;
            continue;
        }
        rep.push(lines[le].clone());
        rep.push(format!("{ind}if {flag} then {needle} end"));
        lines.splice(i..=le, rep);
        return true;
    }
    false
}

/// Merge consecutive `{ind}if C1 then goto L_X end` and
/// `{ind}if C2 then goto L_X end` targeting the same label into
/// `{ind}if C1 or C2 then goto L_X end`.
fn polish_merge_consecutive_if_gotos(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if lua_leading_spaces(&lines[i + 1]).len() == ind.len()
            && let Some(r1) = lines[i][ind.len()..].strip_prefix("if ")
            && let Some((c1, l1)) = r1
                .split_once(" then goto ")
                .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c, l)))
            && let Some(r2) = lines[i + 1][ind.len()..].strip_prefix("if ")
            && let Some((c2, l2)) = r2
                .split_once(" then goto ")
                .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c, l)))
            && l1 == l2
            && l1.starts_with("L_")
            && l1[2..].bytes().all(|b| b.is_ascii_digit())
        {
            let combined = format!("{ind}if {} or {} then goto {l1} end", c1, c2);
            lines[i] = combined;
            lines.remove(i + 1);
            return true;
        }
        i += 1;
    }
    false
}

/// Lua 5.1 helper: turn a balanced `{ind}::L_X:: ... {ind}goto L_X` (when `L_X`
/// has no other jumps) into `while true do ... end`. If the body contains any
/// loop-depth-0 `break` (targeting an enclosing loop), preserve it via a boolean
/// flag (`local _b = false; while true do ... _b = true; break ... end; if _b then break end`).
fn polish_lua51_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let back_line = format!("{ind}goto {lbl}");
        let mut depth = 0i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let t = l.trim();
            if depth == 0 {
                if l == &back_line {
                    end_idx = Some(k);
                    break;
                }
                if lua_leading_spaces(l).len() < ind.len() {
                    break;
                }
                if lua_leading_spaces(l).len() == ind.len()
                    && (t == "end" || t == "else" || t.starts_with("elseif ") || t.starts_with("until "))
                {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(j) = end_idx else {
            i += 1;
            continue;
        };
        if lua_slice_has_external_label(lines, i + 1, j) {
            i += 1;
            continue;
        }
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 1..j] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        // Hoist any top-level `local` in `i+1..j` that is read after `j`.
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(j + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut unhoistable = false;
        let mut leaking: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..j] {
            if let Some(lrest) = l.strip_prefix(&format!("{ind}local ")) {
                let bad = lrest.starts_with("function ") || lrest.contains(" <close>");
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) && lines[j + 1..scope_end].iter().any(|a| reads_name(a, v)) {
                        if bad {
                            unhoistable = true;
                        } else {
                            leaking.insert(v.to_string());
                        }
                    }
                }
            }
        }
        if unhoistable {
            i += 1;
            continue;
        }
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_src: Vec<String> = Vec::with_capacity(j - (i + 1));
        for l in &lines[i + 1..j] {
            if !leaking.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l.strip_prefix(&format!("{ind}local "))
                && !lrest.starts_with("function ")
                && !lrest.contains(" <close>")
                && let Some((lhs, rhs)) = lrest.split_once(" = ")
            {
                let lt = lhs.trim();
                if lt.split(',').all(|v| is_lua_ident(v.trim())) && lt.split(',').any(|v| leaking.contains(v.trim())) {
                    hoisted.push(format!("{ind}local {lt}"));
                    body_src.push(format!("{ind}{lt} = {rhs}"));
                    continue;
                }
            }
            body_src.push(l.clone());
        }
        let mut rep = Vec::with_capacity(hoisted.len() + body_src.len() + 4);
        rep.extend(hoisted);
        let flag = if has_outer_break {
            let mut f = "_b".to_string();
            let mut n = 1usize;
            while lines.iter().any(|l| reads_name(l, &f)) {
                f = format!("_b{n}");
                n += 1;
            }
            rep.push(format!("{ind}local {f} = false"));
            Some(f)
        } else {
            None
        };
        rep.push(format!("{ind}while true do"));
        let mut stack2: Vec<bool> = Vec::new();
        for l in body_src {
            let t = l.trim().to_string();
            if let Some(ref f) = flag
                && !stack2.iter().any(|&b| b)
            {
                if t == "break" || t == "do break end" {
                    let li = lua_leading_spaces(&l);
                    rep.push(format!("    {li}{f} = true"));
                    rep.push(format!("    {li}break"));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                } else if l.contains(" then break end") {
                    rep.push(format!("    {}", l.replace(" then break end", &format!(" then {f} = true; break end"))));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                } else if l.contains("; break end") {
                    rep.push(format!("    {}", l.replace("; break end", &format!("; {f} = true; break end"))));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                }
            }
            if l.contains('\n') {
                rep.push(format!("    {}", l.replace('\n', "\n    ")));
            } else {
                rep.push(format!("    {l}"));
            }
            update_loop_stack(&mut stack2, &t);
        }
        rep.push(format!("{ind}end"));
        if let Some(f) = flag {
            rep.push(format!("{ind}if {f} then break end"));
        }
        lines.splice(i..=j, rep);
        return true;
    }
    false
}

/// Lua 5.1 helper: turn `{ind}::L_X::; {ind}repeat <body...>; {ind}    goto L_X; {ind}until true`
/// into `{ind}[::L_X::;] {ind}while true do <body...> {ind}end`. Because `break`
/// exits both `repeat ... until true` and `while true do ... end` to the exact same
/// target, this is semantically identical and lets `polish_while_gotos` eliminate
/// any remaining `goto L_X` inside the loop.
fn polish_lua51_repeat_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lines[i + 1] != format!("{ind}repeat") {
            i += 1;
            continue;
        }
        let mut depth = 1i32;
        let mut rep_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}until true") {
                rep_end = Some(k);
                break;
            }
            if depth < 0 {
                break;
            }
        }
        let Some(re) = rep_end else {
            i += 1;
            continue;
        };
        if re > i + 2 && lines[re - 1] == format!("{ind}    goto {lbl}") {
            lines[i + 1] = format!("{ind}while true do");
            lines[re] = format!("{ind}end");
            lines.remove(re - 1);
            if lua_count_goto(lines, &lbl) == 0 {
                lines.remove(i);
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Lua 5.1 helper: lift a forward `goto L_X` inside an `if ... then ... end`
/// block (when that block couldn't be wrapped in `repeat ... until true`, e.g.
/// because it contains an outer `break`) one `if`-level outward:
/// ```lua
/// local _b = false
/// if ... then
///     ...
///     if C then
///         _b = true
///     else
///         <rest of branch>
///     end
/// end
/// if _b then goto L_X end
/// ```
fn polish_lua51_lift_if_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        if !(t == "do" || (t.starts_with("if ") && t.ends_with(" then"))) {
            i += 1;
            continue;
        }
        // Find matching `end` at `ind`.
        let mut depth = 1i32;
        let mut if_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        let branch_ind = format!("{ind}    ");
        // Find a direct child line at `branch_ind` inside `i+1..ie` that is
        // `if C then [assign; ]goto L_X end` (or bare `goto L_X`) whose `::L_X::` is outside `i..=ie`.
        struct LiftHit {
            line: usize,
            lbl: String,
            cond: Option<(String, Option<String>)>,
        }
        let mut hit: Option<LiftHit> = None;
        for (k, l) in lines.iter().enumerate().take(ie).skip(i + 1) {
            if lua_leading_spaces(l).len() != branch_ind.len() {
                continue;
            }
            let lt = &l[branch_ind.len()..];
            if let Some(rest) = lt.strip_prefix("if ")
                && let Some((cond, lbl)) = rest
                    .split_once(" then goto ")
                    .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
                && lbl.starts_with("L_")
                && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit { line: k, lbl, cond: Some((cond, None)) });
                break;
            }
            if let Some(rest) = lt.strip_prefix("if ")
                && let Some((head, lbl)) = rest
                    .rsplit_once("; goto ")
                    .and_then(|(h, r)| r.strip_suffix(" end").map(|l| (h, l.to_string())))
                && let Some((cond, assign)) = head.split_once(" then ")
                && lbl.starts_with("L_")
                && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit {
                    line: k,
                    lbl,
                    cond: Some((cond.to_string(), Some(assign.to_string()))),
                });
                break;
            }
            if let Some(lbl) = lt
                .strip_prefix("goto ")
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit { line: k, lbl, cond: None });
                break;
            }
        }
        let Some(LiftHit { line: g, lbl, cond: cond_opt }) = hit else {
            i += 1;
            continue;
        };
        // Find where the branch containing `g` ends (next line at `ind` that is `else`/`elseif`/`end`).
        let mut branch_end = ie;
        for (k, l) in lines.iter().enumerate().take(ie + 1).skip(g + 1) {
            if lua_leading_spaces(l).len() == ind.len() {
                let lt = l.trim();
                if lt == "end" || lt == "else" || lt.starts_with("elseif ") {
                    branch_end = k;
                    break;
                }
            }
        }
        if lua_slice_has_external_label(lines, g + 1, branch_end) {
            i += 1;
            continue;
        }
        let mut flag = "_b".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_b{n}");
            n += 1;
        }
        let mut rep: Vec<String> = Vec::with_capacity(ie - i + 6);
        rep.push(format!("{ind}local {flag} = false"));
        rep.extend_from_slice(&lines[i..g]);
        if let Some((cond, assign_opt)) = cond_opt {
            if g + 1 == branch_end {
                if let Some(assign) = assign_opt {
                    rep.push(format!("{branch_ind}if {cond} then {assign}; {flag} = true end"));
                } else {
                    rep.push(format!("{branch_ind}if {cond} then {flag} = true end"));
                }
            } else {
                rep.push(format!("{branch_ind}if {cond} then"));
                if let Some(assign) = assign_opt {
                    rep.push(format!("{branch_ind}    {assign}"));
                }
                rep.push(format!("{branch_ind}    {flag} = true"));
                rep.push(format!("{branch_ind}else"));
                for l in &lines[g + 1..branch_end] {
                    rep.push(format!("    {l}"));
                }
                rep.push(format!("{branch_ind}end"));
            }
        } else {
            rep.push(format!("{branch_ind}{flag} = true"));
        }
        rep.extend_from_slice(&lines[branch_end..=ie]);
        rep.push(format!("{ind}if {flag} then goto {lbl} end"));
        lines.splice(i..=ie, rep);
        return true;
    }
    false
}

fn polish_lua51_one_forward_goto(lines: &mut Vec<String>) -> bool {
    for cur_j in 0..lines.len() {
        let j = cur_j;
        let ind = lua_leading_spaces(&lines[j]).to_string();
        let Some(lbl) = lines[j][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            continue;
        };
        let needle = format!("goto {lbl}");
        let mut goto_indices = Vec::new();
        for (k, l) in lines.iter().enumerate() {
            let mut s = l.as_str();
            while let Some(pos) = s.find(&needle) {
                let after = &s[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    goto_indices.push(k);
                    break;
                }
                s = after;
            }
        }
        if goto_indices.is_empty() {
            lines.remove(j);
            return true;
        }
        // Only handle strictly forward jumps to `::L_X::`.
        if goto_indices.iter().any(|&k| k >= j) {
            continue;
        }
        let earliest = goto_indices[0];
        // If every `goto L_X` lives inside an `if`/`elseif`/`else` branch whose
        // closing `end`/`else`/`elseif` reaches `::L_X::` directly via
        // `lua_tail_label_after`, lower inside that inner branch (`eff_ind`,
        // `eff_end`) instead of walking out to `::L_X::`'s outer indent!
        let mut eff_ind = ind.clone();
        let mut eff_end = j;
        let mut drop_label_at_end = true;
        {
            let mut try_ind_len = lua_leading_spaces(&lines[earliest]).len();
            while try_ind_len > ind.len() {
                let try_ind = " ".repeat(try_ind_len);
                // Walk back from `earliest` to the start of the enclosing statement at `try_ind`.
                let mut s = earliest;
                while s > 0 {
                    let hl = &lines[s];
                    let hind = lua_leading_spaces(hl);
                    if hind.len() > try_ind_len {
                        s -= 1;
                        continue;
                    }
                    if hind.len() == try_ind_len && (hl.trim() == "else" || hl.trim().starts_with("elseif ")) {
                        s -= 1;
                        continue;
                    }
                    break;
                }
                if lua_leading_spaces(&lines[s]).len() == try_ind_len {
                    // Find where the branch containing `s` (at indent `try_ind_len`) ends.
                    let mut be = None;
                    for (k, l) in lines.iter().enumerate().take(j + 1).skip(s) {
                        let kl = lua_leading_spaces(l).len();
                        if kl < try_ind_len {
                            be = Some(k);
                            break;
                        }
                    }
                    if let Some(b_end) = be
                        && goto_indices.iter().all(|&gk| gk >= s && gk < b_end)
                        && lua_tail_label_after(lines, b_end).as_deref() == Some(lbl.as_str())
                    {
                        eff_ind = try_ind;
                        eff_end = b_end;
                        drop_label_at_end = false;
                        break;
                    }
                }
                if try_ind_len < 4 {
                    break;
                }
                try_ind_len -= 4;
            }
        }
        // All lines between `earliest` and `eff_end` must stay inside the same enclosing block.
        if lines[earliest..eff_end].iter().any(|l| lua_leading_spaces(l).len() < eff_ind.len()) {
            continue;
        }
        // Walk `start_stmt` back to the enclosing statement at `{eff_ind}`.
        let mut start_stmt = earliest;
        while start_stmt > 0 {
            let hl = &lines[start_stmt];
            let hind = lua_leading_spaces(hl);
            if hind.len() > eff_ind.len() {
                start_stmt -= 1;
                continue;
            }
            if hind.len() == eff_ind.len() {
                let ht = hl.trim();
                if ht == "else" || ht.starts_with("elseif ") {
                    start_stmt -= 1;
                    continue;
                }
            }
            break;
        }
        if lua_leading_spaces(&lines[start_stmt]).len() != eff_ind.len() {
            continue;
        }
        if lua_slice_has_external_label(lines, start_stmt, eff_end) {
            continue;
        }
        // Verify `lines[start_stmt..eff_end]` is block-balanced so wrapping it in
        // `repeat ... until true` (or splitting at `guard_end`) never crosses an
        // unclosed `if`/`for`/`while`/`do` block.
        {
            let mut bd = 0i32;
            let mut balanced_span = true;
            for l in &lines[start_stmt..eff_end] {
                let lt = l.trim();
                if bd == 0 && (lt == "else" || lt.starts_with("elseif ")) {
                    balanced_span = false;
                    break;
                }
                bd += lua_block_delta(lt);
                if bd < 0 {
                    balanced_span = false;
                    break;
                }
            }
            if !balanced_span || bd != 0 {
                continue;
            }
        }
        let ind = eff_ind;
        let j = eff_end;
        // Check that every `goto L_X` in `start_stmt..j` is at loop depth 0
        // and no `break` at loop depth 0 would be captured by `repeat ... until true`.
        let mut stack: Vec<bool> = Vec::new();
        let mut safe = true;
        for (k, l) in lines.iter().enumerate().take(j).skip(start_stmt) {
            let t = l.trim();
            let in_inner_loop = stack.iter().any(|&b| b);
            if goto_indices.contains(&k) && in_inner_loop {
                safe = false;
                break;
            }
            if !in_inner_loop
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                safe = false;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        // If `repeat ... until true` was blocked ONLY by an outer `break` in the
        // tail `guard_end+1..j` (not by `goto L_X` inside an inner loop or a `break`
        // inside `start_stmt..=guard_end`), split at `guard_end` (the end of the
        // top-level statement containing the last `goto L_X`):
        //   local _j = false
        //   repeat <start_stmt..=guard_end with `goto L_X` -> `_j = true; break`> until true
        //   if not _j then <guard_end+1..j> end
        // When there is a single tail `if C then goto L_X end`, skip the `repeat` wrapper.
        if !safe {
            let last_g = *goto_indices.last().unwrap();
            // Walk forward from `start_stmt` over top-level statements until we pass `last_g`.
            let mut guard_end = start_stmt;
            let mut gd = lua_block_delta(lines[start_stmt].trim());
            while (gd > 0 || guard_end < last_g) && guard_end + 1 < j {
                guard_end += 1;
                gd += lua_block_delta(lines[guard_end].trim());
            }
            if gd == 0 && guard_end >= last_g && guard_end + 1 < j && !lua_slice_has_external_label(lines, guard_end + 1, j) {
                let mut gstack: Vec<bool> = Vec::new();
                let mut guard_ok = true;
                for (k, l) in lines.iter().enumerate().take(guard_end + 1).skip(start_stmt) {
                    let t = l.trim();
                    let in_loop = gstack.iter().any(|&b| b);
                    if goto_indices.contains(&k) && in_loop {
                        guard_ok = false;
                        break;
                    }
                    if !in_loop
                        && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
                    {
                        guard_ok = false;
                        break;
                    }
                    update_loop_stack(&mut gstack, t);
                }
                if guard_ok && !lua_slice_has_external_label(lines, start_stmt, guard_end + 1) {
                    let single_tail = goto_indices.len() == 1
                        && lines[last_g + 1..=guard_end].iter().all(|l| l.trim() == "end")
                        && lines[last_g].trim().starts_with("if ")
                        && lines[last_g].ends_with(&format!(" then {needle} end"));
                    let mut already_decl: HashSet<String> = HashSet::new();
                    let mut m = start_stmt;
                    while m > 0 {
                        m -= 1;
                        let ml = &lines[m];
                        let mind = lua_leading_spaces(ml);
                        if mind.len() < ind.len() {
                            break;
                        }
                        if mind.len() == ind.len()
                            && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                            && !rest.starts_with("function ")
                        {
                            let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                            for v in lhs.split(',').map(str::trim) {
                                if is_lua_ident(v) {
                                    already_decl.insert(v.to_string());
                                }
                            }
                        }
                    }
                    let hoist_locals_from = |slice: &[String], already: &mut HashSet<String>, hoisted: &mut Vec<String>| -> Vec<String> {
                        let mut out_body = Vec::with_capacity(slice.len());
                        for l in slice {
                            if lua_leading_spaces(l).len() == ind.len()
                                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                                && !rest.contains(" <close>")
                            {
                                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                                    let lhs_trim = lhs.trim();
                                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        out_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                                        continue;
                                    }
                                } else {
                                    let lhs_trim = rest.trim();
                                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        continue;
                                    }
                                }
                            }
                            out_body.push(l.clone());
                        }
                        out_body
                    };
                    let mut hoisted: Vec<String> = Vec::new();
                    let guard_body = if single_tail {
                        lines[start_stmt..=guard_end].to_vec()
                    } else {
                        hoist_locals_from(&lines[start_stmt..=guard_end], &mut already_decl, &mut hoisted)
                    };
                    let tail_body = hoist_locals_from(&lines[guard_end + 1..j], &mut already_decl, &mut hoisted);
                    let mut flag = "_j".to_string();
                    let mut n = 1usize;
                    while lines.iter().any(|l| reads_name(l, &flag)) {
                        flag = format!("_j{n}");
                        n += 1;
                    }
                    let mut rep = Vec::with_capacity(hoisted.len() + j - start_stmt + 6);
                    rep.extend(hoisted);
                    rep.push(format!("{ind}local {flag} = false"));
                    if single_tail {
                        for (off, l) in guard_body.into_iter().enumerate() {
                            if start_stmt + off == last_g {
                                rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true end")));
                            } else {
                                rep.push(l);
                            }
                        }
                    } else {
                        rep.push(format!("{ind}repeat"));
                        for l in guard_body {
                            let t = l.trim();
                            if t == needle {
                                let li = lua_leading_spaces(&l);
                                rep.push(format!("    {li}{flag} = true"));
                                rep.push(format!("    {li}break"));
                            } else if l.contains(&format!(" then {needle} end")) {
                                rep.push(format!("    {}", l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end"))));
                            } else if l.contains(&format!("; {needle} end")) {
                                rep.push(format!("    {}", l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end"))));
                            } else {
                                rep.push(format!("    {l}"));
                            }
                        }
                        rep.push(format!("{ind}until true"));
                    }
                    rep.push(format!("{ind}if not {flag} then"));
                    for l in tail_body {
                        rep.push(format!("    {l}"));
                    }
                    rep.push(format!("{ind}end"));
                    if drop_label_at_end {
                        lines.splice(start_stmt..=j, rep);
                    } else {
                        lines.splice(start_stmt..j, rep);
                        if lua_count_goto(lines, &lbl) == 0
                            && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
                        {
                            lines.remove(pos);
                        }
                    }
                    return true;
                }
            }
            // General flag-break out of a single-shot `repeat ... until true` block:
            // when all `goto L_X` sit inside a `{ind}repeat ... {ind}until true` at
            // `start_stmt..=rep_end` (not inside any deeper loop inside that `repeat`),
            // rewrite each `goto L_X` to `_j = true; break` and guard `rep_end+1..j`
            // with `if not _j then ... end`.
            if lines[start_stmt] == format!("{ind}repeat") {
                let mut rd = 1i32;
                let mut rep_end = None;
                for (k, l) in lines.iter().enumerate().take(j).skip(start_stmt + 1) {
                    rd += lua_block_delta(l.trim());
                    if rd == 0 && l == &format!("{ind}until true") {
                        rep_end = Some(k);
                        break;
                    }
                }
                if let Some(re) = rep_end
                    && re + 1 < j
                    && goto_indices.iter().all(|&gk| gk > start_stmt && gk < re)
                    && !lua_slice_has_external_label(lines, re + 1, j)
                {
                    let mut rstack: Vec<bool> = Vec::new();
                    let mut all_top_of_rep = true;
                    for (k, l) in lines.iter().enumerate().take(re).skip(start_stmt + 1) {
                        if goto_indices.contains(&k) && rstack.iter().any(|&b| b) {
                            all_top_of_rep = false;
                            break;
                        }
                        update_loop_stack(&mut rstack, l.trim());
                    }
                    if all_top_of_rep {
                        let mut already_decl: HashSet<String> = HashSet::new();
                        let mut m = start_stmt;
                        while m > 0 {
                            m -= 1;
                            let ml = &lines[m];
                            let mind = lua_leading_spaces(ml);
                            if mind.len() < ind.len() {
                                break;
                            }
                            if mind.len() == ind.len()
                                && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                            {
                                let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                                for v in lhs.split(',').map(str::trim) {
                                    if is_lua_ident(v) {
                                        already_decl.insert(v.to_string());
                                    }
                                }
                            }
                        }
                        let mut hoisted: Vec<String> = Vec::new();
                        let mut tail_body: Vec<String> = Vec::with_capacity(j - (re + 1));
                        for l in &lines[re + 1..j] {
                            if lua_leading_spaces(l).len() == ind.len()
                                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                                && !rest.contains(" <close>")
                            {
                                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                                    let lhs_trim = lhs.trim();
                                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already_decl.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        tail_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                                        continue;
                                    }
                                } else {
                                    let lhs_trim = rest.trim();
                                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already_decl.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        continue;
                                    }
                                }
                            }
                            tail_body.push(l.clone());
                        }
                        let mut flag = "_j".to_string();
                        let mut n = 1usize;
                        while lines.iter().any(|l| reads_name(l, &flag)) {
                            flag = format!("_j{n}");
                            n += 1;
                        }
                        let mut rep = Vec::with_capacity(hoisted.len() + j - start_stmt + 4);
                        rep.extend(hoisted);
                        rep.push(format!("{ind}local {flag} = false"));
                        for (idx, l) in lines.iter().enumerate().take(re + 1).skip(start_stmt) {
                            if goto_indices.contains(&idx) {
                                let t = l.trim();
                                if t == needle {
                                    let li = lua_leading_spaces(l);
                                    rep.push(format!("{li}{flag} = true"));
                                    rep.push(format!("{li}break"));
                                } else if l.contains(&format!(" then {needle} end")) {
                                    rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end")));
                                } else if l.contains(&format!("; {needle} end")) {
                                    rep.push(l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end")));
                                } else {
                                    rep.push(l.clone());
                                }
                            } else {
                                rep.push(l.clone());
                            }
                        }
                        rep.push(format!("{ind}if not {flag} then"));
                        for l in tail_body {
                            rep.push(format!("    {l}"));
                        }
                        rep.push(format!("{ind}end"));
                        if drop_label_at_end {
                            lines.splice(start_stmt..=j, rep);
                        } else {
                            lines.splice(start_stmt..j, rep);
                            if lua_count_goto(lines, &lbl) == 0
                                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
                            {
                                lines.remove(pos);
                            }
                        }
                        return true;
                    }
                }
            }
            continue;
        }

        // Collect already-declared locals at `{ind}` before `start_stmt` in this block.
        let mut already_decl: HashSet<String> = HashSet::new();
        {
            let mut m = start_stmt;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',') {
                        let vt = v.trim();
                        if is_lua_ident(vt) {
                            already_decl.insert(vt.to_string());
                        }
                    }
                }
            }
        }

        // Hoist top-level `local` declarations inside `start_stmt..j` above `repeat`
        // so they remain visible after `until true`.
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_lines: Vec<String> = Vec::with_capacity(j - start_stmt);
        for l in &lines[start_stmt..j] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body_lines.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body_lines.push(l.clone());
        }

        let mut rep = Vec::with_capacity(hoisted.len() + body_lines.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}repeat"));
        for mut line in body_lines {
            let t = line.trim();
            if t == needle {
                let li = lua_leading_spaces(&line).to_string();
                line = format!("{li}break");
            } else if line.contains(&format!(" then {needle} end")) {
                line = line.replace(&format!(" then {needle} end"), " then break end");
            } else if line.contains(&format!("; {needle} end")) {
                line = line.replace(&format!("; {needle} end"), "; break end");
            }
            rep.push(format!("    {line}"));
        }
        rep.push(format!("{ind}until true"));
        if drop_label_at_end {
            lines.splice(start_stmt..=j, rep);
        } else {
            lines.splice(start_stmt..j, rep);
            if lua_count_goto(lines, &lbl) == 0
                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
            {
                lines.remove(pos);
            }
        }
        return true;
    }
    false
}

/// Rewrite `::L_X::; if C1 then <pre1>; [if C2 then ...;] <body>; goto L_X; end ... end`
/// (1 or more nested plain `if`s with no `else`/`elseif` and no outer `break` at loop
/// depth 0) into `while C1 do <pre1>; [if not C2 then break end; ...] <body> end`.
fn polish_if_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if !lines[i + 1].starts_with(&format!("{ind}if ")) || !lines[i + 1].ends_with(" then") {
            i += 1;
            continue;
        }
        // Find matching `{ind}end` for `{ind}if C1 then`.
        let mut depth = 1i32;
        let mut if_end = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        if has_else || ie <= i + 2 {
            i += 1;
            continue;
        }
        // Walk backwards from `ie` over closing `end` lines to find the leaf `goto L_X`.
        let mut g = ie - 1;
        while g > i + 1 && lines[g].trim() == "end" {
            g -= 1;
        }
        let leaf_ind_len = lua_leading_spaces(&lines[g]).len();
        if lines[g].trim() != format!("goto {lbl}")
            || leaf_ind_len <= ind.len()
            || !(leaf_ind_len - ind.len()).is_multiple_of(4)
        {
            i += 1;
            continue;
        }
        let nesting = (leaf_ind_len - ind.len()) / 4;
        if g + nesting != ie {
            i += 1;
            continue;
        }
        // Verify lines[g+1..=ie] are purely closing `end` lines stepping out to `ind`.
        let mut ends_ok = true;
        for step in 1..=nesting {
            let expected_ind = leaf_ind_len - step * 4;
            if lines[g + step] != format!("{}end", " ".repeat(expected_ind)) {
                ends_ok = false;
                break;
            }
        }
        if !ends_ok {
            i += 1;
            continue;
        }
        // Walk backwards from `g` tracking block depth to find the exact `nesting`
        // enclosing `if <cond> then` headers (all plain `if`, no `else`/`elseif`).
        let mut if_headers: Vec<(usize, String)> = Vec::with_capacity(nesting);
        let mut target_ind = leaf_ind_len - 4;
        let mut cur = g;
        let mut bdepth = 0i32;
        let mut headers_ok = true;
        while cur > i {
            cur -= 1;
            let l = &lines[cur];
            let lind = lua_leading_spaces(l).len();
            let t = l[lind..].trim();
            if lind < target_ind {
                headers_ok = false;
                break;
            }
            if bdepth == 0 && lind == target_ind {
                if t == "else" || t.starts_with("elseif ") {
                    headers_ok = false;
                    break;
                }
                if let Some(cond) = t.strip_prefix("if ").and_then(|s| s.strip_suffix(" then")) {
                    if_headers.push((cur, cond.to_string()));
                    if if_headers.len() == nesting {
                        break;
                    }
                    target_ind -= 4;
                    continue;
                }
                headers_ok = false;
                break;
            }
            bdepth -= lua_block_delta(t);
            if bdepth < 0 {
                headers_ok = false;
                break;
            }
        }
        if !headers_ok || if_headers.len() != nesting || if_headers.last().unwrap().0 != i + 1 {
            i += 1;
            continue;
        }
        if_headers.reverse();

        // Ensure no outer `break` at loop depth 0 inside `i+2..g`.
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 2..g] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if has_outer_break || lua_slice_has_external_label(lines, i + 2, ie) {
            i += 1;
            continue;
        }

        let total_gotos = lua_count_goto(lines, &lbl);
        let mut rep: Vec<String> = Vec::with_capacity(ie - i + 2);
        if total_gotos > 1 {
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while {} do", if_headers[0].1));
        for (idx, (hdr_line, _)) in if_headers.iter().enumerate() {
            if idx > 0 {
                let neg = negate_lua_cond(&if_headers[idx].1);
                rep.push(format!("{ind}    if {neg} then break end"));
            }
            let seg_end = if idx + 1 < if_headers.len() {
                if_headers[idx + 1].0
            } else {
                g
            };
            let strip_spaces = idx * 4;
            for l in &lines[*hdr_line + 1..seg_end] {
                if l.len() >= strip_spaces && l.as_bytes()[..strip_spaces].iter().all(|&b| b == b' ') {
                    rep.push(l[strip_spaces..].to_string());
                } else {
                    rep.push(l.clone());
                }
            }
        }
        rep.push(format!("{ind}end"));
        lines.splice(i..=ie, rep);
        return true;
    }
    false
}

/// Rewrite `::L_X::; if C then (break | goto L_OUT) end; <body...>; goto L_X`
/// into `while not C do <body...> end; (break | goto L_OUT)` when no outer
/// `break` or leaking local sits in `<body>`.
fn polish_goto_while_loop(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let Some(rest) = lines[i + 1].strip_prefix(&format!("{ind}if ")) else {
            i += 1;
            continue;
        };
        let exit_action = if let Some(c) = rest.strip_suffix(" then break end") {
            Some((c.to_string(), "break".to_string()))
        } else if let Some((c, out_lbl)) = rest
            .split_once(" then goto ")
            .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            && out_lbl.starts_with("L_")
            && out_lbl[2..].bytes().all(|b| b.is_ascii_digit())
            && out_lbl != lbl
        {
            Some((c, format!("goto {out_lbl}")))
        } else {
            None
        };
        let Some((cond, exit_stmt)) = exit_action else {
            i += 1;
            continue;
        };
        // Find matching `{ind}goto L_X` at the same block depth after `i + 1`.
        let mut depth = 0i32;
        let mut back_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            if depth == 0 && l == &format!("{ind}goto {lbl}") {
                back_idx = Some(k);
                break;
            }
            if lua_leading_spaces(l).len() < ind.len() {
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth < 0 {
                break;
            }
        }
        let Some(bi) = back_idx else {
            i += 1;
            continue;
        };
        if bi <= i + 2 || lua_slice_has_external_label(lines, i + 2, bi) {
            i += 1;
            continue;
        }
        // Ensure no outer `break` at loop depth 0 in `i+2..bi`, and no leaking local.
        let mut stack: Vec<bool> = Vec::new();
        let mut ok = true;
        for l in &lines[i + 2..bi] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                ok = false;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if !ok {
            i += 1;
            continue;
        }
        let mut leaks = false;
        for l in &lines[i + 2..bi] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
            {
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) && lines[bi + 1..].iter().any(|al| reads_name(al, v)) {
                        leaks = true;
                        break;
                    }
                }
            }
            if leaks {
                break;
            }
        }
        if leaks {
            i += 1;
            continue;
        }
        let total_gotos = lua_count_goto(lines, &lbl);
        let neg = negate_lua_cond(&cond);
        let mut rep = Vec::with_capacity(bi - i + 2);
        if total_gotos > 1 {
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while {neg} do"));
        for l in &lines[i + 2..bi] {
            rep.push(format!("    {l}"));
        }
        rep.push(format!("{ind}end"));
        rep.push(format!("{ind}{exit_stmt}"));
        lines.splice(i..=bi, rep);
        return true;
    }
    false
}

fn polish_lua_lines(lines: &mut Vec<String>) {
    polish_empty_then(lines);
    polish_dead_after_goto(lines);
    for _ in 0..16 {
        let mut changed = false;
        if polish_while_gotos(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_do_loop_gotos(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_loop_exit_gotos(lines) {
            changed = true;
        }
        if polish_else_if(lines) {
            changed = true;
        }
        if polish_if_goto_skip(lines) {
            changed = true;
        }
        if polish_merge_consecutive_if_gotos(lines) {
            changed = true;
        }
        if polish_if_tail_goto_to_else(lines) {
            changed = true;
        }
        if polish_or_guard_goto(lines) {
            changed = true;
        }
        if polish_or_cond_flag(lines) {
            changed = true;
        }
        if polish_continue_break_goto(lines) {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    polish_empty_then(lines);
    polish_dead_after_goto(lines);
    polish_do_return(lines);
    polish_unused_labels(lines);
    for _ in 0..6 {
        if !polish_goto_over_local(lines) {
            break;
        }
    }
    polish_nonfinal_break(lines);
    fold_lua_string_char(lines);
    fold_lua_const_concat(lines);
}

/// Lua 5.1 and LuaJIT require `break` to be the last statement of its block.
/// When another statement follows `break` in the same block, wrap it as
/// `do break end` (valid in Lua 5.1 through 5.4 and LuaJIT).
fn polish_nonfinal_break(lines: &mut [String]) {
    for i in 0..lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if &lines[i][ind.len()..] != "break" {
            continue;
        }
        let next = lines[i + 1..].iter().find(|l| !l.trim().is_empty());
        let is_end = next.is_none_or(|nl| {
            let nind = lua_leading_spaces(nl);
            let nt = nl.trim();
            nind.len() < ind.len()
                && (nt == "end"
                    || nt == "else"
                    || nt.starts_with("elseif ")
                    || nt.starts_with("until "))
        });
        if !is_end {
            lines[i] = format!("{ind}do break end");
        }
    }
}

/// Rewrite `if <cond> then goto L_X end; <rest of branch>` into
/// `if <not cond> then <rest of branch> end` when `::L_X::` is immediately
/// after the enclosing `if/elseif/else ... end` chain.
fn polish_if_goto_skip(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if ind.len() < 4 {
            i += 1;
            continue;
        }
        // Also handle bare `{ind}goto L_X` at the very end of an `if`/`elseif`/`else`
        // branch when `::L_X::` is reached immediately after the enclosing `if` chain(s).
        if let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        {
            let outer_ind = &ind[..ind.len() - 4];
            if let Some(next) = lines.get(i + 1)
                && lua_leading_spaces(next).len() == outer_ind.len()
                && (next.trim() == "end"
                    || next.trim() == "else"
                    || next.trim().starts_with("elseif ")
                    || next.trim() == "until true")
                && lua_tail_label_after(lines, i + 1).as_deref() == Some(lbl.as_str())
            {
                lines.remove(i);
                return true;
            }
            i += 1;
            continue;
        }
        // Handle `{ind}if <cond> then <assign>; goto L_X end` at the very end of an
        // `if`/`elseif`/`else` branch when `::L_X::` is reached immediately after.
        if let Some(rest) = lines[i].strip_prefix(&format!("{ind}if "))
            && let Some((head, lbl)) = rest
                .rsplit_once("; goto ")
                .and_then(|(h, l)| l.strip_suffix(" end").map(|l| (h.to_string(), l.to_string())))
            && lbl.starts_with("L_")
            && lbl[2..].bytes().all(|b| b.is_ascii_digit())
        {
            let outer_ind = &ind[..ind.len() - 4];
            if let Some(next) = lines.get(i + 1)
                && lua_leading_spaces(next).len() == outer_ind.len()
                && (next.trim() == "end"
                    || next.trim() == "else"
                    || next.trim().starts_with("elseif ")
                    || next.trim() == "until true")
                && lua_tail_label_after(lines, i + 1).as_deref() == Some(lbl.as_str())
            {
                lines[i] = format!("{ind}if {head} end");
                return true;
            }
        }
        let Some(rest) = lines[i].strip_prefix(&format!("{ind}if ")) else {
            i += 1;
            continue;
        };
        let Some((cond, after_then)) = rest.split_once(" then goto ") else {
            i += 1;
            continue;
        };
        let Some(lbl) = after_then.strip_suffix(" end") else {
            i += 1;
            continue;
        };
        if !lbl.starts_with("L_") || !lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let cond = cond.to_string();
        let lbl = lbl.to_string();
        let outer_ind = &ind[..ind.len() - 4];
        // Find where this branch ends (first line at `outer_ind` that closes the
        // enclosing block: `elseif`/`else`/`end`/`until true`, stopping on any other `until`).
        let mut branch_end = None;
        let mut depth = 0i32;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if depth == 0 && kind < outer_ind.len() {
                break;
            }
            if depth == 0 && kind == outer_ind.len() {
                if t == "end" || t == "else" || t.starts_with("elseif ") || t == "until true" {
                    branch_end = Some(k);
                    break;
                }
                if t.starts_with("until ") {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(be) = branch_end else {
            i += 1;
            continue;
        };
        // Check if `::L_X::` is reached directly after the enclosing `if/elseif/else` chain(s).
        if lua_tail_label_after(lines, be).as_deref() == Some(lbl.as_str()) {
            if be == i + 1 {
                // Tail `if C then goto L_X end` jumping right past the enclosing `end`
                // is a no-op; keep `if C then end` to preserve any side effects in `C`.
                lines[i] = format!("{ind}if {cond} then end");
                return true;
            }
            if !lua_slice_has_external_label(lines, i + 1, be) {
                let neg = negate_lua_cond(&cond);
                let mut replacement = Vec::with_capacity(be - i + 2);
                replacement.push(format!("{ind}if {neg} then"));
                for l in &lines[i + 1..be] {
                    replacement.push(format!("    {l}"));
                }
                replacement.push(format!("{ind}end"));
                lines.splice(i..be, replacement);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Rewrite `if C then <body...>; goto L_X end; <tail...>; ::L_X::` (where `::L_X::`
/// is reached right after `<tail...>` and any closing `else`/`end` lines) into
/// `if C then <body...> else <tail...> end`.
fn polish_if_tail_goto_to_else(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(rest) = lines[i][ind.len()..].strip_prefix("if ") else {
            i += 1;
            continue;
        };
        if !rest.ends_with(" then") {
            i += 1;
            continue;
        }
        let mut depth = 1i32;
        let mut if_end = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        if has_else || ie < i + 2 {
            i += 1;
            continue;
        }
        let Some(lbl) = lines[ie - 1]
            .strip_prefix(&format!("{ind}    goto "))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        // Find the end of the block containing `i` at indent `ind` (or `::L_X::` at `ind`).
        let mut blk_end = None;
        let mut d = 0i32;
        for (k, l) in lines.iter().enumerate().skip(ie + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if d == 0 && kind < ind.len() {
                blk_end = Some(k);
                break;
            }
            if d == 0
                && kind == ind.len()
                && (t == format!("::{lbl}::")
                    || t == "end"
                    || t == "else"
                    || t.starts_with("elseif ")
                    || t.starts_with("until "))
            {
                blk_end = Some(k);
                break;
            }
            d += lua_block_delta(t);
            if d < 0 {
                blk_end = Some(k);
                break;
            }
        }
        let Some(be) = blk_end else {
            i += 1;
            continue;
        };
        if be <= ie + 1 {
            i += 1;
            continue;
        }
        if lua_tail_label_after(lines, be).as_deref() == Some(lbl.as_str())
            && !lua_slice_has_external_label(lines, ie + 1, be)
        {
            // Also make sure no `local` declared at `{ind}` in `ie+1..be` is read after `be`.
            let mut leaks = false;
            for l in &lines[ie + 1..be] {
                if lua_leading_spaces(l).len() == ind.len()
                    && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
                {
                    let lhs = lrest
                        .strip_prefix("function ")
                        .and_then(|s| s.split('(').next())
                        .or_else(|| lrest.split('=').next())
                        .unwrap_or("");
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) && lines[be..].iter().any(|al| reads_name(al, v)) {
                            leaks = true;
                            break;
                        }
                    }
                }
                if leaks {
                    break;
                }
            }
            if !leaks {
                let tail: Vec<String> = lines[ie + 1..be].iter().map(|s| format!("    {s}")).collect();
                let mut rep = Vec::with_capacity(tail.len() + 2);
                rep.push(format!("{ind}else"));
                rep.extend(tail);
                rep.push(format!("{ind}end"));
                lines.splice(ie - 1..be, rep);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Rewrite short-circuit `or` condition diamonds with calls/setup:
/// ```lua
/// if C1 then
///     <setup>
///     if C2 then goto L_T end
/// end
/// [<more-setup...>]
/// if C3 then goto L_E end
/// ::L_T::
/// <then-body>
/// [goto L_END]
/// ::L_E::
/// [<else-body>
/// ::L_END::]
/// ```
/// into clean `if _c [or not C3] then <then-body> [else <else-body>] end` with zero `goto`s.
fn polish_or_cond_flag(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(rest) = lines[i][ind.len()..].strip_prefix("if ") else {
            i += 1;
            continue;
        };
        if !rest.ends_with(" then") {
            i += 1;
            continue;
        }
        let inner = format!("{ind}    ");
        // Find matching `{ind}end` for `{ind}if C1 then`.
        let mut depth = 1i32;
        let mut end_idx = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if has_else || e <= i + 2 {
            i += 1;
            continue;
        }
        // Check that `lines[e - 1]` is `{inner}if C2 then goto L_T end`.
        let Some((c2, lbl_t)) = lines[e - 1]
            .strip_prefix(&format!("{inner}if "))
            .and_then(|s| s.split_once(" then goto "))
            .and_then(|(c, l)| l.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            .filter(|(_, l)| l.starts_with("L_") && l[2..].bytes().all(|b| b.is_ascii_digit()))
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl_t) != 1 {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl_t}::` shortly after `e` at the same block depth.
        let mut lt = None;
        let mut d = 0i32;
        for (k, l) in lines.iter().enumerate().skip(e + 1) {
            if d == 0 && l == &format!("{ind}::{lbl_t}::") {
                lt = Some(k);
                break;
            }
            d += lua_block_delta(l.trim());
            if d < 0 || lua_leading_spaces(l).len() < ind.len() {
                break;
            }
        }
        let Some(lt) = lt else {
            i += 1;
            continue;
        };
        if lt <= e + 1 {
            i += 1;
            continue;
        }
        // `lines[lt - 1]` must be `{ind}if C3 then goto L_E end`.
        let Some((c3, lbl_e)) = lines[lt - 1]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.split_once(" then goto "))
            .and_then(|(c, l)| l.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            .filter(|(_, l)| l.starts_with("L_") && l[2..].bytes().all(|b| b.is_ascii_digit()))
        else {
            i += 1;
            continue;
        };
        // All `goto L_E` in the function must be inside `e+1..lt` (and at `{ind}` as
        // `if ... then goto L_E end` with no labels inside `e+1..lt`).
        if lua_slice_has_external_label(lines, e + 1, lt) {
            i += 1;
            continue;
        }
        let mut mid_gotos = 0usize;
        let mut mid_ok = true;
        for l in &lines[e + 1..lt] {
            if l.contains(&format!("goto {lbl_e}")) {
                if l.starts_with(&format!("{ind}if ")) && l.ends_with(&format!(" then goto {lbl_e} end")) {
                    mid_gotos += 1;
                } else {
                    mid_ok = false;
                    break;
                }
            } else if l.contains("goto ") || l.trim().starts_with("::") {
                mid_ok = false;
                break;
            }
        }
        if !mid_ok || mid_gotos == 0 || mid_gotos != lua_count_goto(lines, &lbl_e) {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl_e}::` after `lt` at the same block depth.
        let mut le = None;
        let mut d2 = 0i32;
        for (k, l) in lines.iter().enumerate().skip(lt + 1) {
            if d2 == 0 && l == &format!("{ind}::{lbl_e}::") {
                le = Some(k);
                break;
            }
            d2 += lua_block_delta(l.trim());
            if d2 < 0 || lua_leading_spaces(l).len() < ind.len() {
                break;
            }
        }
        let Some(le) = le else {
            i += 1;
            continue;
        };
        // Check for optional `else` block (`{ind}goto L_END` at `le - 1` and `{ind}::L_END::` later).
        let mut else_end: Option<usize> = None;
        if le > lt + 1
            && let Some(elbl) = lines[le - 1]
                .strip_prefix(&format!("{ind}goto "))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
            && lua_count_goto(lines, &elbl) == 1
        {
            let mut ed = 0i32;
            for (k, l) in lines.iter().enumerate().skip(le + 1) {
                if ed == 0 && l == &format!("{ind}::{elbl}::") {
                    if !lua_slice_has_external_label(lines, le + 1, k) {
                        else_end = Some(k);
                    }
                    break;
                }
                ed += lua_block_delta(l.trim());
                if ed < 0 || lua_leading_spaces(l).len() < ind.len() {
                    break;
                }
            }
        }
        let then_end = if else_end.is_some() { le - 1 } else { le };
        if lua_slice_has_external_label(lines, lt + 1, then_end) {
            i += 1;
            continue;
        }
        let after_all = else_end.map_or(le + 1, |ee| ee + 1);
        // Ensure no top-level `local` inside `e+1..lt`, `lt+1..then_end`, or `else` leaks past `after_all`.
        let mut leaks = false;
        let check_leaks = |slice: &[String], after: &[String]| -> bool {
            for l in slice {
                if lua_leading_spaces(l).len() == ind.len()
                    && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
                {
                    let lhs = lrest
                        .strip_prefix("function ")
                        .and_then(|s| s.split('(').next())
                        .or_else(|| lrest.split('=').next())
                        .unwrap_or("");
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) && after.iter().any(|al| reads_name(al, v)) {
                            return true;
                        }
                    }
                }
            }
            false
        };
        if check_leaks(&lines[e + 1..lt], &lines[lt + 1..])
            || check_leaks(&lines[lt + 1..then_end], &lines[after_all..])
            || else_end.is_some_and(|ee| check_leaks(&lines[le + 1..ee], &lines[after_all..]))
        {
            leaks = true;
        }
        if leaks {
            i += 1;
            continue;
        }

        // Pick a fresh boolean flag name.
        let mut flag = "_c".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_c{n}");
            n += 1;
        }

        let mut rep = Vec::with_capacity(after_all - i + 4);
        rep.push(format!("{ind}local {flag} = false"));
        rep.push(lines[i].clone());
        rep.extend_from_slice(&lines[i + 1..e - 1]);
        rep.push(format!("{inner}if {c2} then {flag} = true end"));
        rep.push(format!("{ind}end"));

        if lt == e + 2 {
            // Simple case: single `if C3 then goto L_E end` between `end` and `::L_T::`.
            let neg_c3 = negate_lua_cond(&c3);
            let rhs = if has_top_level_and_or(&neg_c3) {
                format!("({neg_c3})")
            } else {
                neg_c3
            };
            rep.push(format!("{ind}if {flag} or {rhs} then"));
        } else {
            // Multi-statement fallback between `end` and `::L_T::`: wrap in `if not _c then ... end`.
            // Convert each `if Cm then goto L_E end` into nested `if not Cm then ... end` setting `_c = true` at the leaf.
            rep.push(format!("{ind}if not {flag} then"));
            let mut open_ifs = 0usize;
            for l in &lines[e + 1..lt] {
                let pad = "    ".repeat(open_ifs + 1);
                if let Some(cm) = l
                    .strip_prefix(&format!("{ind}if "))
                    .and_then(|s| s.strip_suffix(&format!(" then goto {lbl_e} end")))
                {
                    let neg_cm = negate_lua_cond(cm);
                    rep.push(format!("{ind}{pad}if {neg_cm} then"));
                    open_ifs += 1;
                } else {
                    rep.push(format!("{pad}{l}"));
                }
            }
            let leaf_pad = "    ".repeat(open_ifs + 1);
            rep.push(format!("{ind}{leaf_pad}{flag} = true"));
            for d_close in (1..=open_ifs).rev() {
                let pad = "    ".repeat(d_close);
                rep.push(format!("{ind}{pad}end"));
            }
            rep.push(format!("{ind}end"));
            rep.push(format!("{ind}if {flag} then"));
        }

        for l in &lines[lt + 1..then_end] {
            rep.push(format!("    {l}"));
        }
        if let Some(ee) = else_end {
            rep.push(format!("{ind}else"));
            for l in &lines[le + 1..ee] {
                rep.push(format!("    {l}"));
            }
            rep.push(format!("{ind}end"));
            lines.splice(i..=ee, rep);
        } else {
            rep.push(format!("{ind}end"));
            lines.splice(i..=le, rep);
        }
        return true;
    }
    false
}

/// Rewrite `if <C> then <setup>; if <C> then goto L_X end end; <body...>; ::L_X::`
/// (e.g. `if os.setlocale("a") or os.setlocale("b") then <body> end` in stripped
/// bytecode) into `if <C> then <setup> end; if <not C> then <body...> end` when
/// `L_X` has only that single goto reference and no local in `<body>` leaks past `::L_X::`.
fn polish_or_guard_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(cond) = lines[i]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.strip_suffix(" then"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let inner = format!("{ind}    ");
        // Find matching `{ind}end` for `{ind}if <cond> then`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if e <= i + 2 {
            i += 1;
            continue;
        }
        // Check that `lines[e - 1]` is `{inner}if <cond> then goto L_X end`.
        let Some(lbl) = lines[e - 1]
            .strip_prefix(&format!("{inner}if {cond} then goto "))
            .and_then(|s| s.strip_suffix(" end"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl}::` at the same block depth after `e`.
        let mut bdepth = 0i32;
        let mut lbl_idx = None;
        for (k, l) in lines.iter().enumerate().skip(e + 1) {
            if bdepth == 0 && l == &format!("{ind}::{lbl}::") {
                lbl_idx = Some(k);
                break;
            }
            bdepth += lua_block_delta(l.trim());
            if bdepth < 0 {
                break;
            }
        }
        let Some(li) = lbl_idx else {
            i += 1;
            continue;
        };
        if li == e + 1 {
            i += 1;
            continue;
        }
        // Don't wrap `e+1..li` if a `local` declared there is read after `li`.
        let mut leaks = false;
        for l in &lines[e + 1..li] {
            if let Some(rest) = l.strip_prefix(&format!("{ind}local ")) {
                let lhs = rest.split('=').next().unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) && lines[li + 1..].iter().any(|after| reads_name(after, vn)) {
                        leaks = true;
                        break;
                    }
                }
            }
            if leaks {
                break;
            }
        }
        if leaks {
            i += 1;
            continue;
        }
        // Check for optional `else` block: `lines[li - 1]` is `{ind}goto L_Y` and
        // `{ind}::L_Y::` appears later at the same block depth.
        let mut else_end: Option<(usize, String)> = None;
        if li > e + 1
            && let Some(elbl) = lines[li - 1]
                .strip_prefix(&format!("{ind}goto "))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
            && lua_count_goto(lines, &elbl) == 1
        {
            let mut edepth = 0i32;
            for (k, l) in lines.iter().enumerate().skip(li + 1) {
                if edepth == 0 && l == &format!("{ind}::{elbl}::") {
                    if !lua_slice_has_external_label(lines, li + 1, k) {
                        else_end = Some((k, elbl));
                    }
                    break;
                }
                edepth += lua_block_delta(l.trim());
                if edepth < 0 {
                    break;
                }
            }
        }
        let neg = negate_lua_cond(&cond);
        let body_end = if else_end.is_some() { li - 1 } else { li };
        if lua_slice_has_external_label(lines, e + 1, body_end) {
            i += 1;
            continue;
        }
        let mut replacement = Vec::with_capacity(li - i + 4);
        replacement.push(lines[i].clone());
        replacement.extend_from_slice(&lines[i + 1..e - 1]);
        replacement.push(format!("{ind}end"));
        replacement.push(format!("{ind}if {neg} then"));
        for l in &lines[e + 1..body_end] {
            replacement.push(format!("    {l}"));
        }
        if let Some((ee, _)) = else_end {
            replacement.push(format!("{ind}else"));
            for l in &lines[li + 1..ee] {
                replacement.push(format!("    {l}"));
            }
            replacement.push(format!("{ind}end"));
            lines.splice(i..=ee, replacement);
        } else {
            replacement.push(format!("{ind}end"));
            lines.splice(i..=li, replacement);
        }
        return true;
    }
    false
}

/// Rewrite `if C1 then <pre>; if C2 then goto L_X end end; [end;] break; ::L_X::`
/// (a `repeat ... until` continue-guard inside a `while true do` loop) into
/// `if C1 then <pre>; if not C2 then break end else break end` and drop `break; ::L_X::`.
fn polish_continue_break_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if !lines[i].starts_with(&format!("{ind}if ")) || !lines[i].ends_with(" then") {
            i += 1;
            continue;
        }
        let inner = format!("{ind}    ");
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if e <= i + 1 {
            i += 1;
            continue;
        }
        let Some(rest) = lines[e - 1].strip_prefix(&format!("{inner}if ")) else {
            i += 1;
            continue;
        };
        let Some((c2, after)) = rest.split_once(" then goto ") else {
            i += 1;
            continue;
        };
        let Some(lbl) = after
            .strip_suffix(" end")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let c2 = c2.to_string();
        // Check either `{ind}break; {ind}::{lbl}::` at `e + 1, e + 2` OR
        // `{outer}end; {outer}break; {outer}::{lbl}::` at `e + 1, e + 2, e + 3`.
        if e + 2 < lines.len()
            && lines[e + 1] == format!("{ind}break")
            && lines[e + 2] == format!("{ind}::{lbl}::")
        {
            let neg_c2 = negate_lua_cond(&c2);
            lines.remove(e + 2);
            lines.remove(e + 1);
            lines[e - 1] = format!("{inner}if {neg_c2} then break end");
            lines.splice(e..e, [format!("{ind}else"), format!("{inner}break")]);
            return true;
        } else if ind.len() >= 4
            && e + 3 < lines.len()
            && lines[e + 1] == format!("{}end", &ind[..ind.len() - 4])
            && lines[e + 2] == format!("{}break", &ind[..ind.len() - 4])
            && lines[e + 3] == format!("{}::{lbl}::", &ind[..ind.len() - 4])
        {
            // Verify the outer block ending at `e + 1` is a plain `if ... then`
            // without `else`/`elseif` so we can preserve the outer `break` as `else break`.
            let outer_ind = &ind[..ind.len() - 4];
            let mut od = 0i32;
            let mut outer_is_plain_if = false;
            let mut k = i;
            while k > 0 {
                k -= 1;
                let kl = &lines[k];
                let kind = lua_leading_spaces(kl).len();
                let kt = kl.trim();
                if od == 0 && kind == outer_ind.len() {
                    if kt == "else" || kt.starts_with("elseif ") {
                        break;
                    }
                    if kt.starts_with("if ") && kt.ends_with(" then") {
                        outer_is_plain_if = true;
                    }
                    break;
                }
                od -= lua_block_delta(kt);
                if od < 0 {
                    break;
                }
            }
            if outer_is_plain_if {
                let neg_c2 = negate_lua_cond(&c2);
                let outer_else = format!("{outer_ind}else");
                let outer_brk = format!("{ind}break");
                lines.remove(e + 3);
                lines.remove(e + 2);
                lines.splice(e + 1..e + 1, [outer_else, outer_brk]);
                lines[e - 1] = format!("{inner}if {neg_c2} then break end");
                lines.splice(e..e, [format!("{ind}else"), format!("{inner}break")]);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Remove no-op `goto L_X` immediately followed by `::L_X::` at the same indent,
/// trailing `goto L_X` at the end of an `if`/`elseif`/`else` branch jumping to
/// `::L_X::` right after that chain's `end`, and any unreferenced `::L_X::` labels.
fn polish_unused_labels(lines: &mut Vec<String>) {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        {
            if lines[i + 1] == format!("{ind}::{lbl}::") {
                lines.remove(i);
                continue;
            }
            // Trailing `goto L_X` right before `elseif`/`else`/`end` of an enclosing
            // `if/elseif/else` chain whose `end` is immediately followed by `::L_X::`.
            if ind.len() >= 4 {
                let outer_ind = &ind[..ind.len() - 4];
                let next_t = lines[i + 1].trim();
                if lua_leading_spaces(&lines[i + 1]).len() == outer_ind.len()
                    && (next_t == "end" || next_t == "else" || next_t.starts_with("elseif "))
                {
                    let mut chain_end = i + 1;
                    while chain_end < lines.len() {
                        if lua_leading_spaces(&lines[chain_end]).len() == outer_ind.len()
                            && lines[chain_end].trim() == "end"
                        {
                            break;
                        }
                        chain_end += 1;
                    }
                    if lines.get(chain_end + 1).is_some_and(|l| l == &format!("{outer_ind}::{lbl}::")) {
                        lines.remove(i);
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    let mut k = 0;
    while k < lines.len() {
        let t = lines[k].trim();
        if let Some(lbl) = t
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
            && lua_count_goto(lines, &lbl) == 0
        {
            lines.remove(k);
            continue;
        }
        k += 1;
    }
}

/// Post-process LuaJIT decompiled lines: wrap non-terminal `return` statements
/// in `do return ... end`, drop dead jumps after `goto`, and hoist `local`
/// declarations above forward `goto` targets so LuaJIT parses cleanly.
pub(super) fn polish_luajit_lines(lines: &mut Vec<String>) {
    for i in 0..lines.len().saturating_sub(1) {
        let ind = lua_leading_spaces(&lines[i]).len();
        let t = lines[i][ind..].trim();
        if t == "return" || t.starts_with("return ") {
            let next = &lines[i + 1];
            let nt = next.trim();
            let ends_block = nt == "end"
                || nt == "else"
                || nt.starts_with("elseif ")
                || nt.starts_with("until ")
                || nt.starts_with("end)")
                || nt.starts_with("end,")
                || nt.starts_with("end ");
            if lua_leading_spaces(next).len() == ind && !ends_block {
                lines[i] = format!("{}do {t} end", &lines[i][..ind]);
            }
        }
    }
    polish_dead_after_goto(lines);
    for _ in 0..8 {
        if !polish_goto_over_local(lines) {
            break;
        }
    }
}

/// Remove unreachable single-line `goto L_...` or `break` statements after an
/// unconditional `goto L_...` at the same indent (including across unreachable
/// straight-line statements like `error(...)`, stopping at labels or block
/// boundaries). Dead jumps emitted by Lua around `goto`/block exits can
/// otherwise trigger "jumps into the scope of local" or "no visible label".
fn polish_dead_after_goto(lines: &mut Vec<String>) {
    let is_uncond_goto = |s: &str| {
        s.strip_prefix("goto L_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind_len = lua_leading_spaces(&lines[i]).len();
        let trimmed = lines[i][ind_len..].trim();
        let is_terminator = is_uncond_goto(trimmed)
            || trimmed == "return"
            || trimmed.starts_with("return ")
            || (trimmed.starts_with("do return") && trimmed.ends_with(" end"))
            || trimmed == "break"
            || trimmed == "do break end";
        if is_terminator {
            // If `lines[i]` is an unconditional `goto L_N` and the entire remainder
            // of this block up to its closing `end`/`else`/`elseif`/`until` contains
            // no `::L_::` labels and is block-balanced, all those trailing statements
            // are unreachable dead code (and their locals cannot escape past the closer).
            if is_uncond_goto(trimmed) {
                let mut d = 0i32;
                let mut has_lbl = false;
                let mut blk_end = None;
                for (k, l) in lines.iter().enumerate().skip(i + 1) {
                    let kind = lua_leading_spaces(l).len();
                    let kt = l.trim();
                    if kt.starts_with("::") {
                        has_lbl = true;
                        break;
                    }
                    if d == 0
                        && (kind < ind_len
                            || (kind == ind_len
                                && (kt == "end" || kt == "else" || kt.starts_with("elseif ") || kt.starts_with("until "))))
                    {
                        blk_end = Some(k);
                        break;
                    }
                    d += lua_block_delta(kt);
                    if d < 0 {
                        break;
                    }
                }
                if !has_lbl && d == 0 && let Some(be) = blk_end && be > i + 1 {
                    lines.drain(i + 1..be);
                    i += 1;
                    continue;
                }
            }
            let mut j = i + 1;
            while j < lines.len() {
                let nind_len = lua_leading_spaces(&lines[j]).len();
                if nind_len != ind_len {
                    break;
                }
                let nt = lines[j][nind_len..].trim();
                if nt.starts_with("::")
                    || nt == "end"
                    || nt == "else"
                    || nt.starts_with("elseif ")
                    || nt.starts_with("until ")
                {
                    break;
                }
                if nt == "break"
                    || nt == "do break end"
                    || is_uncond_goto(nt)
                    || (nt.starts_with("if ") && nt.ends_with(" end"))
                {
                    lines.remove(j);
                    continue;
                }
                // Drop unreachable balanced nested blocks (`if`/`do`/`for`/`while`/`repeat`)
                // after an unconditional terminator if they contain no `::L_N::` labels.
                let is_stmt_block = nt == "do"
                    || nt == "repeat"
                    || (nt.starts_with("if ") && nt.ends_with(" then"))
                    || ((nt.starts_with("while ") || nt.starts_with("for ")) && nt.ends_with(" do"));
                if is_stmt_block {
                    let mut d = 1i32;
                    let mut k = j + 1;
                    let mut has_label = false;
                    while k < lines.len() && d > 0 {
                        let kt = lines[k].trim();
                        if kt.starts_with("::") {
                            has_label = true;
                            break;
                        }
                        d += lua_block_delta(kt);
                        k += 1;
                    }
                    if !has_label
                        && d == 0
                        && k > j + 1
                        && lua_leading_spaces(&lines[k - 1]).len() == ind_len
                        && (lines[k - 1].trim() == "end" || lines[k - 1].trim().starts_with("until "))
                    {
                        lines.drain(j..k);
                        continue;
                    }
                    break;
                }
                if nt.starts_with("if ")
                    || nt.starts_with("for ")
                    || nt.starts_with("while ")
                    || nt == "do"
                    || nt == "repeat"
                    || nt.starts_with("function ")
                    || nt.starts_with("local function ")
                {
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
}

/// Lua rejects any `goto L_X` (whether at the same block level or inside a
/// nested `if`/`while`/`for` block) that jumps forward over a `local v = ...`
/// whose scope continues past `::L_X::`. For every `::L_X::`, find the earliest
/// forward `goto L_X` in the same enclosing block and hoist any `local`
/// declarations between them above that statement.
fn polish_goto_over_local(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut j = 0;
    while j < lines.len() {
        let ind = lua_leading_spaces(&lines[j]).to_string();
        let Some(lbl) = lines[j][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            j += 1;
            continue;
        };
        let needle = format!("goto {lbl}");
        // Walk backwards within the enclosing block (indent >= ind.len()) to find
        // the earliest line containing `goto L_X`.
        let mut earliest_goto: Option<usize> = None;
        let mut k = j;
        while k > 0 {
            k -= 1;
            let l = &lines[k];
            let lind = lua_leading_spaces(l);
            if lind.len() < ind.len() {
                break;
            }
            if let Some(pos) = l.find(&needle) {
                let after = &l[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    earliest_goto = Some(k);
                }
            }
        }
        let Some(mut hoist_at) = earliest_goto else {
            j += 1;
            continue;
        };
        // If `earliest_goto` is inside a nested block, walk back to the top-level
        // statement at `{ind}` that starts that block (never stopping on `else`/`elseif`).
        while hoist_at > 0 {
            let hl = &lines[hoist_at];
            let hind = lua_leading_spaces(hl);
            if hind.len() > ind.len() {
                hoist_at -= 1;
                continue;
            }
            if hind.len() == ind.len() {
                let ht = hl.trim();
                if ht == "else" || ht.starts_with("elseif ") {
                    hoist_at -= 1;
                    continue;
                }
            }
            break;
        }
        if lua_leading_spaces(&lines[hoist_at]).len() != ind.len() {
            j += 1;
            continue;
        }
        // Collect local names already declared at `{ind}` earlier in this block
        // so hoisting a `local a, b = ...` never shadows an existing local.
        let mut already_decl: HashSet<String> = HashSet::new();
        {
            let mut m = hoist_at;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',') {
                        let vt = v.trim();
                        if is_lua_ident(vt) {
                            already_decl.insert(vt.to_string());
                        }
                    }
                }
            }
        }
        // Scan top-level lines at `{ind}` strictly between `hoist_at` and `j`.
        let mut hoisted: Vec<String> = Vec::new();
        let mut remove_idxs: Vec<usize> = Vec::new();
        let mut any_rewritten = false;
        for (idx, l) in lines.iter_mut().enumerate().take(j).skip(hoist_at + 1) {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        *l = format!("{ind}{lhs_trim} = {rhs}");
                        any_rewritten = true;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        remove_idxs.push(idx);
                        any_rewritten = true;
                    }
                }
            }
        }
        if any_rewritten {
            for idx in remove_idxs.into_iter().rev() {
                lines.remove(idx);
                j -= 1;
            }
            let n = hoisted.len();
            if n > 0 {
                lines.splice(hoist_at..hoist_at, hoisted);
            }
            j += n + 1;
            changed = true;
            continue;
        }
        j += 1;
    }
    changed
}

/// Whether a pure arithmetic/unary/concat expression assigned to `dst` in
/// stripped mode can be safely deferred into its single immediate reader
/// without changing evaluation order or clobbering any referenced variable.
fn can_defer_expr(proto: &LuaProto, version: LuaVersion, pc: usize, end: usize, dst: u8, expr: &str) -> bool {
    if dst < proto.num_params || expr.len() > 80 || expr.contains('\n') || expr.contains('(') {
        return false;
    }
    if version != LuaVersion::V51
        && proto
            .protos
            .iter()
            .any(|p| p.upvalues.iter().any(|u| u.instack && u.idx == dst))
    {
        return false;
    }
    if read_again(proto, version, pc, dst) {
        return false;
    }
    for k in pc + 1..end.min(proto.code.len()).min(pc + 32) {
        let i = bytecode::decode_insn(k, proto.code[k], version);
        if matches!(i.op, Op::MmBin | Op::MmBinI | Op::MmBinK | Op::ExtraArg) {
            continue;
        }
        match reg_use_in(proto, &i, dst, version) {
            RegUse::Reads => return true,
            RegUse::Writes | RegUse::Stops => return false,
            RegUse::Neither => {}
        }
        // Any side effect or write to a variable referenced in `expr` blocks deferral.
        if matches!(
            i.op,
            Op::Call
                | Op::TailCall
                | Op::SetUpval
                | Op::SetTabUp
                | Op::SetGlobal
                | Op::SetTable
                | Op::SetField
                | Op::SetI
                | Op::Close
                | Op::Tbc
        ) {
            return false;
        }
        if writes_reg(&i, i.a, version) && reads_name(expr, &reg_var(proto, i.a)) {
            return false;
        }
    }
    false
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

        // 1b. If a `repeat ... until true` block sits in tail position of `while ... end`,
        // any `goto L_H` at loop depth 0 inside it can become `break` (exiting `repeat`
        // immediately reaches `while`'s `end` and loops back to `L_H`).
        if w_end > i + 2 && lines[w_end - 1] == format!("{body_ind}until true") {
            let mut d = 1i32;
            let mut rep_start = None;
            let mut r = w_end - 1;
            while r > i + 1 {
                r -= 1;
                let t = lines[r].trim();
                d -= lua_block_delta(t);
                if d == 0 && lines[r] == format!("{body_ind}repeat") {
                    rep_start = Some(r);
                    break;
                }
            }
            if let Some(rs) = rep_start {
                let mut stack: Vec<bool> = Vec::new();
                let mut did = false;
                for line in &mut lines[rs + 1..w_end - 1] {
                    let lt = line.trim().to_string();
                    if !stack.iter().any(|&b| b) {
                        if lt == goto_stmt {
                            let li = lua_leading_spaces(line).to_string();
                            *line = format!("{li}break");
                            did = true;
                        } else if line.contains(&format!(" then {goto_stmt} end")) {
                            *line = line.replace(&format!(" then {goto_stmt} end"), " then break end");
                            did = true;
                        } else if line.contains(&format!("; {goto_stmt} end")) {
                            *line = line.replace(&format!("; {goto_stmt} end"), "; break end");
                            did = true;
                        }
                    }
                    update_loop_stack(&mut stack, &lt);
                }
                if did {
                    changed = true;
                }
            }
        }

        // 2. Rewrite `if C then goto L_H end` or `if C then ... goto L_H end`
        // in any tail-positioned block inside the while body (top-level or nested `else`,
        // never inside a nested inner loop).
        let mut wstack: Vec<bool> = Vec::new();
        let mut k = i + 2;
        while k < w_end {
            let line = &lines[k];
            let k_ind = lua_leading_spaces(line).to_string();
            let in_inner_loop = wstack.iter().any(|&b| b);
            update_loop_stack(&mut wstack, line.trim());
            if in_inner_loop || k_ind.len() < body_ind.len() {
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
            // Tail `goto L_H` or `if C then goto L_H end` at the very end of the
            // `while` body is a no-op (falling off the end already loops back to `L_H`).
            if k + 1 == blk_end {
                if line == &format!("{k_ind}{goto_stmt}") {
                    lines.remove(k);
                    changed = true;
                    break;
                }
                if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                    && let Some(cond) = rest.strip_suffix(&format!(" then {goto_stmt} end"))
                {
                    lines[k] = format!("{k_ind}if {cond} then end");
                    changed = true;
                    break;
                }
            }
            // Single-line `if C then goto L_H end`
            if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                && let Some(cond) = rest.strip_suffix(&format!(" then {goto_stmt} end"))
                && k + 1 < blk_end
                && !lua_slice_has_external_label(lines, k + 1, blk_end)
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
                    && !lua_slice_has_external_label(lines, ie + 1, blk_end)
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
        if j < i + 1 {
            i += 1;
            continue;
        }
        // Safety: hoist any top-level `local X` declared at `{ind}` inside `i+1..j`
        // that is read after `j` (before being overwritten) to right above `repeat`.
        // Reject only if a `local function` or `<close>` variable leaks.
        let mut unhoistable_leak = false;
        let mut leaking_vars: HashSet<String> = HashSet::new();
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(j + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len() && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        for l in &lines[i + 1..j] {
            if let Some(rest) = l.strip_prefix(&format!("{ind}local ")) {
                let is_unhoistable = rest.starts_with("function ") || rest.contains(" <close>");
                let lhs = rest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| rest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) {
                        for after in &lines[j + 1..scope_end] {
                            let at = after.trim();
                            // If `vn` is cleanly redeclared or reassigned at `{ind}` before being read, it doesn't leak.
                            if lua_leading_spaces(after).len() == ind.len()
                                && let Some(lrest) = at.strip_prefix("local ")
                                && !lrest.starts_with("function ")
                            {
                                let (alhs, arhs) = lrest.split_once(" = ").unwrap_or((lrest, ""));
                                if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    unhoistable_leak = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if unhoistable_leak || lua_slice_has_external_label(lines, i + 1, j) {
            i += 1;
            continue;
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }
        let cond = lines[j]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.strip_suffix(&target_suffix))
            .unwrap()
            .to_string();
        let until_cond = negate_lua_cond(&cond);
        // If `::L_exit::` immediately follows `j` at `{ind}`, rewrite any
        // `goto L_exit` inside this `repeat` body (outside nested loops) to `break`.
        let exit_lbl = lines.get(j + 1).and_then(|l| {
            l.strip_prefix(&format!("{ind}::"))
                .and_then(|s| s.strip_suffix("::"))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
        });
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_src: Vec<String> = Vec::with_capacity(j - (i + 1));
        for l in &lines[i + 1..j] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body_src.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body_src.push(l.clone());
        }
        let mut rep = Vec::with_capacity(hoisted.len() + body_src.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}repeat"));
        let mut inner_loop = 0i32;
        for l in &body_src {
            let mut line = format!("    {l}");
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let t = line.trim().to_string();
                if (t.starts_with("while ") && t.ends_with(" do"))
                    || (t.starts_with("for ") && t.ends_with(" do"))
                    || t == "repeat"
                {
                    inner_loop += 1;
                }
                if inner_loop == 0 {
                    if t == exit_goto {
                        let li = lua_leading_spaces(&line).to_string();
                        line = format!("{li}break");
                    } else if line.contains(&format!(" then {exit_goto} end")) {
                        line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    }
                }
                if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                    inner_loop -= 1;
                }
            }
            rep.push(line);
        }
        rep.push(format!("{ind}until {until_cond}"));
        lines.splice(i..=j, rep);
        if let Some(elbl) = exit_lbl
            && lua_count_goto(lines, &elbl) == 0
            && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
        {
            lines.remove(pos);
        }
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
            "    do\n        local v0_2 <close> = v1(\"z\")\n    end\n    v0[#v0 + 1] = \"between\"\n",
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
            "assert(#v10 == 3 and v10[1] == v13 - 2)",
            "table.move({ 10, 20, 30 }, 1, 3, 2)",
            // (A call's value read only further on, where it is made.)
            "local v0, v1, v2, v3 = ...\nlocal v5 = v1 and v2.c or v3(v0)\n",
            // (A loop's variable set before it, not `while not nil do`.)
            "v20 = nil\nwhile not v20 do\n    v20 = 0\nend",
            // (A function's upvalue by the name its maker gives it.)
            "    v21 = v21 + 1\n    return v21\n",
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
            "    local v1 = { n = v2, ... }\n    return v1.n + #v1\n",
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

    #[test]
    fn polish_dead_after_goto_removes_unreachable_jumps() {
        let mut lines = vec![
            "goto L_382".to_string(),
            "goto L_402".to_string(),
            "::L_382::".to_string(),
            "local v8 <close> = x".to_string(),
            "if not v8 then goto L_402 end".to_string(),
            "::L_402::".to_string(),
        ];
        polish_dead_after_goto(&mut lines);
        assert_eq!(
            lines,
            vec![
                "goto L_382",
                "::L_382::",
                "local v8 <close> = x",
                "if not v8 then goto L_402 end",
                "::L_402::",
            ]
        );
    }

    #[test]
    fn luafuzz_regression_polish_guards() {
        // 1. negate_lua_cond must not strip `not ` from `not a and b`.
        assert_eq!(negate_lua_cond("not a and b"), "not (not a and b)");
        assert_eq!(negate_lua_cond("not a"), "a");
        assert_eq!(negate_lua_cond("not (a and b)"), "a and b");

        // 2. polish_nonfinal_break wraps non-terminal `break` in `do break end`.
        let mut brk = vec![
            "repeat".to_string(),
            "    break".to_string(),
            "    local x = 1".to_string(),
            "until x == 1".to_string(),
            "while true do".to_string(),
            "    break".to_string(),
            "end".to_string(),
        ];
        polish_nonfinal_break(&mut brk);
        assert_eq!(brk[1], "    do break end");
        assert_eq!(brk[5], "    break");

        // 3. polish_goto_over_local scans past sibling `if/else/end` and never shadows
        //    already-declared locals when hoisting multi-var declarations.
        let mut hoisted = vec![
            "local v1 = 2".to_string(),
            "if not (v0 < v1) then goto L_52 end".to_string(),
            "if cond then".to_string(),
            "    return".to_string(),
            "else".to_string(),
            "    v0 = 1".to_string(),
            "end".to_string(),
            "local v1, v2 = f()".to_string(),
            "::L_52::".to_string(),
        ];
        assert!(polish_goto_over_local(&mut hoisted));
        assert!(hoisted.contains(&"local v2".to_string()), "{hoisted:?}");
        assert!(!hoisted.contains(&"local v1, v2".to_string()), "{hoisted:?}");
        assert!(hoisted.contains(&"v1, v2 = f()".to_string()), "{hoisted:?}");

        // 4. lua_slice_has_external_label distinguishes internal vs external jumps.
        let lbls = vec![
            "goto L_10".to_string(),
            "::L_10::".to_string(),
            "::L_20::".to_string(),
            "goto L_20".to_string(),
        ];
        assert!(lua_slice_has_external_label(&lbls, 1, 4));
        assert!(!lua_slice_has_external_label(&lbls, 2, 4));

        // 5. polish_or_cond_flag turns short-circuit `or` diamonds into flag-based `if/else`.
        let mut or_diamond = vec![
            "if v3 < 1 then".to_string(),
            "    v3 = f(a1)".to_string(),
            "    if v3 == 2 then goto L_16 end".to_string(),
            "end".to_string(),
            "if not a2 then goto L_20 end".to_string(),
            "::L_16::".to_string(),
            "print(\"yes\")".to_string(),
            "goto L_23".to_string(),
            "::L_20::".to_string(),
            "print(\"no\")".to_string(),
            "::L_23::".to_string(),
        ];
        assert!(polish_or_cond_flag(&mut or_diamond));
        let joined = or_diamond.join("\n");
        assert!(!joined.contains("goto"), "{joined}");
        assert!(joined.contains("if _c or a2 then"), "{joined}");
        assert!(joined.contains("else"), "{joined}");

        // 6. polish_nested_if_back_goto_to_while flattens nested `repeat ... until A or B` loops.
        let mut nested_loop = vec![
            "::L_0::".to_string(),
            "if not (2 <= x2) then".to_string(),
            "    local v0 = n(x3)".to_string(),
            "    if not (v0 <= 1) then goto L_0 end".to_string(),
            "end".to_string(),
        ];
        assert!(polish_nested_if_back_goto_to_while(&mut nested_loop));
        let loop_text = nested_loop.join("\n");
        assert!(!loop_text.contains("goto"), "{loop_text}");
        assert!(loop_text.contains("while true do"), "{loop_text}");

        // 7. lua_block_delta stays 0 on multi-line inline closures so polish_repeat_until matches.
        assert_eq!(lua_block_delta("local f = function(a)\n    return a\nend"), 0);
        let mut rep_closure = vec![
            "::L_1::".to_string(),
            "local f = function(a)\n    return a\nend".to_string(),
            "if a < 1 then goto L_1 end".to_string(),
        ];
        assert!(polish_repeat_until(&mut rep_closure));
        assert!(rep_closure.join("\n").contains("repeat"), "{rep_closure:?}");

        // 8. lua_tail_label_after does not walk past a `while`/`for` `end`, and
        // polish_if_goto_skip stops at `until true` instead of wrapping it inside `if`.
        let loop_tail = vec![
            "while c do".to_string(),
            "    for i = 1, 3 do".to_string(),
            "    end".to_string(),
            "end".to_string(),
            "::L_9::".to_string(),
        ];
        assert_eq!(lua_tail_label_after(&loop_tail, 3), None);
        let mut until_guard = vec![
            "repeat".to_string(),
            "    if a then goto L_41 end".to_string(),
            "    x = 1".to_string(),
            "until true".to_string(),
            "if b then".to_string(),
            "    y = 2".to_string(),
            "end".to_string(),
            "::L_41::".to_string(),
        ];
        assert!(!polish_if_goto_skip(&mut until_guard));

        // 9. Lua 5.1 top-level `if C then goto L end` lowers around outer `break`,
        // `polish_lua51_back_goto_to_while` preserves outer `break` with a flag, and
        // `polish_lua51_lift_if_goto` lifts `if C then assign; goto L end`.
        let mut top_if = vec![
            "    if a then goto L_10 end".to_string(),
            "    if b then break end".to_string(),
            "    ::L_10::".to_string(),
        ];
        assert!(polish_lua51_top_if_goto(&mut top_if));
        let top_if_s = top_if.join("\n");
        assert!(!top_if_s.contains("goto"), "{top_if_s}");
        assert!(top_if_s.contains("if not a then"), "{top_if_s}");

        let mut back_brk = vec![
            "    ::L_5::".to_string(),
            "    if done then break end".to_string(),
            "    x = x + 1".to_string(),
            "    goto L_5".to_string(),
        ];
        assert!(polish_lua51_back_goto_to_while(&mut back_brk));
        let back_s = back_brk.join("\n");
        assert!(!back_s.contains("goto"), "{back_s}");
        assert!(back_s.contains("while true do"), "{back_s}");
        assert!(back_s.contains("if _b then break end"), "{back_s}");

        let mut lift_assign = vec![
            "if a then".to_string(),
            "    if x then v = x; goto L_20 end".to_string(),
            "end".to_string(),
            "y = 1".to_string(),
            "::L_20::".to_string(),
        ];
        assert!(polish_lua51_lift_if_goto(&mut lift_assign));
        let lift_s = lift_assign.join("\n");
        assert!(lift_s.contains("v = x; _b = true end"), "{lift_s}");
        assert!(lift_s.contains("if _b then goto L_20 end"), "{lift_s}");

        // 10. polish_lua51_repeat_back_goto_to_while turns `::L:: repeat ... goto L until true`
        // into `while true do ... end`.
        let mut rep_while = vec![
            "    ::L_3::".to_string(),
            "    repeat".to_string(),
            "        if done then break end".to_string(),
            "        goto L_3".to_string(),
            "    until true".to_string(),
        ];
        assert!(polish_lua51_repeat_back_goto_to_while(&mut rep_while));
        let rw_s = rep_while.join("\n");
        assert!(!rw_s.contains("goto"), "{rw_s}");
        assert!(rw_s.contains("while true do"), "{rw_s}");
    }
}
