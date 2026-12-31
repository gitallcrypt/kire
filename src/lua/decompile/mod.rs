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

mod cond;
mod emit;
mod polish;

pub(super) use polish::polish_luajit_lines;
use cond::{balanced, is_operand_insn};
use emit::{
    EmitBuf, ProtoView, RegState, RegUse, VERSION, emit_range, find_materialized_regs, reg_use_in,
    writes_reg,
};
use polish::{lua_block_delta, polish_lua51_forward_gotos, polish_lua_lines};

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


/// Whether to write the label of `pc` here (once per function).
fn label_here(pc: usize) -> bool {
    LABELS.with(|l| {
        l.borrow_mut()
            .last_mut()
            .is_some_and(|f| f.wanted.contains(&pc) && f.written.insert(pc))
    })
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
        &ProtoView {
            proto,
            version,
            insns: &insns,
            materialized: &materialized,
        },
        0,
        insns.len(),
        None,
        &mut EmitBuf {
            proto,
            regs: &mut regs,
            declared: &mut declared_locals,
            out: &mut out,
            indent,
        },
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


#[cfg(test)]
mod tests {
    use super::*;
    use super::cond::negate_text;
    use super::polish::{
        lua_block_delta, lua_slice_has_external_label, lua_tail_label_after, negate_lua_cond,
        polish_dead_after_goto, polish_goto_over_local, polish_if_goto_skip,
        polish_lua51_back_goto_to_while, polish_lua51_lift_if_goto,
        polish_lua51_repeat_back_goto_to_while, polish_lua51_top_if_goto,
        polish_nested_if_back_goto_to_while, polish_nonfinal_break, polish_or_cond_flag,
        polish_repeat_until,
    };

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
        let dec = decompiled(include_bytes!("../../../tests/fixtures/lua/exprs54.luac"));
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
        let dec = decompiled(include_bytes!("../../../tests/fixtures/lua/close54s.luac"));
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
        let dec = decompiled(include_bytes!("../../../tests/fixtures/lua/values54.luac"));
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
        let dec = decompiled(include_bytes!("../../../tests/fixtures/lua/values54s.luac"));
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
            &include_bytes!("../../../tests/fixtures/lua/conds54.luac")[..],
            &include_bytes!("../../../tests/fixtures/lua/conds53.luac")[..],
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
