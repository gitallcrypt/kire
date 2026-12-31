//! Symbolic register lifting, liveness tracking, and statement/expression emission.

use std::collections::{HashMap, HashSet};

use super::super::bytecode::{self, Insn, Op};
use super::super::{LuaConst, LuaProto, LuaVersion, is_lua_ident};
use super::cond::{CondEnv, CondUse, condition_at, is_operand_insn, value_at};
use super::polish::lua_block_delta;
use super::{
    ATOM_PREC, UPNAMES, bin_prec, binop, decompile_proto_lines, do_blocks, expr_prec, format_index,
    format_index_expr, format_params, is_funcname, is_test_op, konst, label_here, label_wanted,
    local_name_at, local_regs_from, locals_starting_at, loop_end_label, loop_nested, note_goto,
    operand, own_name, prefix_expr, reg_var, trailing_only, unop, upval_name, while_like,
};

pub(super) struct ProtoView<'a> {
    pub proto: &'a LuaProto,
    pub version: LuaVersion,
    pub insns: &'a [Insn],
    pub materialized: &'a HashSet<u8>,
}

pub(super) struct EmitBuf<'a> {
    pub proto: &'a LuaProto,
    pub regs: &'a mut HashMap<u8, RegState>,
    pub declared: &'a mut HashSet<String>,
    pub out: &'a mut Vec<String>,
    pub indent: &'a str,
}

#[derive(Debug, Clone)]
pub(super) struct RegState {
    pub(super) expr: String,
    /// If this register holds a `SELF` method receiver + name: `(obj, method)`.
    pub(super) method_self: Option<(String, String)>,
    /// If this register holds a newly constructed table `{ ... }`: collected elements.
    pub(super) table_elems: Option<Vec<String>>,
    /// If this register holds a closure prototype index.
    pub(super) closure_proto: Option<usize>,
}

impl RegState {
    pub(super) fn temp(expr: String) -> Self {
        Self {
            expr,
            method_self: None,
            table_elems: None,
            closure_proto: None,
        }
    }
    pub(super) fn local(name: String) -> Self {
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
pub(super) fn find_materialized_regs(insns: &[Insn], version: LuaVersion) -> HashSet<u8> {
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


pub(super) fn read_reg(proto: &LuaProto, regs: &HashMap<u8, RegState>, r: u8, pc: usize) -> String {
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

pub(super) fn read_rk(proto: &LuaProto, regs: &HashMap<u8, RegState>, val: u16, version: LuaVersion, pc: usize) -> String {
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
    pub(super) static NO_NAMES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The ends of the `do` blocks being written, innermost last.
    static DO_ENDS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The chunk's version, for `assign_reg`'s look ahead (set by `emit_range`).
    pub(super) static VERSION: std::cell::Cell<Option<LuaVersion>> = const { std::cell::Cell::new(None) };
}

/// What an instruction does with register `r`.
#[derive(PartialEq)]
pub(super) enum RegUse {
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
pub(super) fn reg_use_in(proto: &LuaProto, i: &Insn, r: u8, version: LuaVersion) -> RegUse {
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
pub(super) fn read_later(proto: &LuaProto, version: LuaVersion, pc: usize, r: u8) -> bool {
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

fn assign_reg(
    buf: &mut EmitBuf,
    reg: u8,
    expr: String,
    pc: usize,
    force_emit: bool,
) {
    let EmitBuf {
        proto,
        regs,
        declared,
        out,
        indent,
    } = buf;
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
        write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &lname, pc, Some(reg));
        let e = indent_multiline(&expr, indent);
        if declared.insert(lname.clone()) {
            out.push(format!("{indent}local {lname} = {e}"));
        } else {
            out.push(format!("{indent}{lname} = {e}"));
        }
        regs.insert(reg, RegState::local(lname));
    } else if force_emit || (has_call(&expr) && call_would_move(proto, pc, reg)) {
        let vname = reg_var(proto, reg);
        write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &vname, pc, Some(reg));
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
fn write_first(
    buf: &mut EmitBuf,
    name: &str,
    pc: usize,
    except: Option<u8>,
) {
    let EmitBuf {
        proto,
        regs,
        declared,
        out,
        indent,
    } = buf;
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
        write_first_nested(&mut EmitBuf { proto, regs, declared, out, indent }, &vname, pc, Some(r));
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
fn write_first_nested(
    buf: &mut EmitBuf,
    name: &str,
    pc: usize,
    except: Option<u8>,
) {
    let depth = WRITE_FIRST_DEPTH.with(|d| d.get());
    if depth >= 8 {
        return;
    }
    WRITE_FIRST_DEPTH.with(|d| d.set(depth + 1));
    write_first(buf, name, pc, except);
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
pub(super) fn writes_reg(i: &Insn, r: u8, version: LuaVersion) -> bool {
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
fn loop_values_first(
    view: &ProtoView,
    from: usize,
    to: usize,
    below: Option<u8>,
    buf: &mut EmitBuf,
) {
    let ProtoView {
        proto,
        version,
        insns,
        ..
    } = *view;
    let regs = &mut *buf.regs;
    let declared = &mut *buf.declared;
    let out = &mut *buf.out;
    let indent = buf.indent;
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
            write_first_nested(&mut EmitBuf { proto, regs, declared, out, indent }, &vname, from, Some(r));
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
fn close_upval_block(
    close_a: u8,
    open_upvals: &mut Vec<(u8, usize)>,
    out_at: &mut HashMap<usize, usize>,
    buf: &mut EmitBuf,
) {
    let EmitBuf {
        proto,
        regs,
        declared,
        out,
        indent,
    } = buf;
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
        table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, r, pc);
    }
}

/// The table being built in register `t` written out to its variable
/// (`local v13 = { ... }`), so what follows stores into it.
fn table_written_out(
    buf: &mut EmitBuf,
    t: u8,
    pc: usize,
) {
    let EmitBuf {
        proto,
        regs,
        declared,
        out,
        indent,
    } = buf;
    let vname = reg_var(proto, t);
    let v = read_reg(proto, regs, t, pc);
    write_first_nested(&mut EmitBuf { proto, regs, declared, out, indent }, &vname, pc, Some(t));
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
pub(super) fn reads_name(e: &str, name: &str) -> bool {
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

pub(super) fn emit_range(
    view: &ProtoView,
    start: usize,
    end: usize,
    break_target: Option<usize>,
    buf: &mut EmitBuf,
) {
    let ProtoView {
        proto,
        version,
        insns,
        materialized,
    } = *view;
    let regs = &mut *buf.regs;
    let declared = &mut *buf.declared;
    let out = &mut *buf.out;
    let indent = buf.indent;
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
            emit_range(view, pc, e, break_target, &mut EmitBuf { proto, regs: &mut dregs, declared: &mut ddecl, out, indent: &inner });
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
            loop_values_first(view, pc, last, None, &mut EmitBuf { proto, regs, declared, out, indent });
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
                    view,
                    pc,
                    last,
                    Some(last + 1),
                    &mut EmitBuf {
                        proto,
                        regs: &mut bregs,
                        declared: &mut bdecl,
                        out,
                        indent: &format!("{indent}    "),
                    },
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
                loop_values_first(view, pc + 1, forloop_pc, Some(a), &mut EmitBuf { proto, regs, declared, out, indent });
                flush_deferred_tables(proto, version, regs, declared, out, indent, pc);
                out.push(format!("{indent}for {ivar} = {init}, {limit}{step_str} do"));
                let mut body_regs = regs.clone();
                body_regs.insert(a + 3, RegState::local(ivar.clone()));
                let mut body_decl = declared.clone();
                body_decl.insert(ivar);
                unscope_closed_loop_upvalues(proto, version, insns, pc + 1, body_end.saturating_sub(1), &mut body_decl);
                emit_range(
                    view,
                    pc + 1,
                    body_end,
                    Some(after_loop),
                    &mut EmitBuf {
                        proto,
                        regs: &mut body_regs,
                        declared: &mut body_decl,
                        out,
                        indent: &format!("{indent}    "),
                    },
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
            loop_values_first(view, pc + 1, after_loop.min(end).saturating_sub(1), Some(a), &mut EmitBuf { proto, regs, declared, out, indent });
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
                view,
                pc + 1,
                tfor_pc,
                Some(after_loop),
                &mut EmitBuf {
                    proto,
                    regs: &mut body_regs,
                    declared: &mut body_decl,
                    out,
                    indent: &format!("{indent}    "),
                },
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
            && let Some((reg, expr, p)) = value_at(
                &CondEnv {
                    proto,
                    version,
                    insns,
                    materialized,
                    declared,
                },
                pc,
                end,
                regs,
            )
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
            assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, reg, expr, at, mat);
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
                    &mut EmitBuf { proto, regs, declared, out, indent },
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
            write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &dst, pc, Some(insn.a));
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
            && let Some(cl) = condition_at(
                &CondEnv {
                    proto,
                    version,
                    insns,
                    materialized,
                    declared,
                },
                pc,
                end,
                regs,
            )
        {
            *regs = cl.regs;
            let (body, skip_pc) = match cl.used {
                CondUse::Value { reg, at } => {
                    // `r = <tests>` (`LFALSESKIP r`, `LOADTRUE r`).
                    let mat = proto.local_vars.is_empty()
                        && materialized.contains(&reg)
                        && read_again(proto, version, at + 1, reg);
                    assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, reg, cl.cond.text(), at + 1, mat);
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
                    view,
                    body,
                    skip_pc - 1,
                    Some(skip_pc),
                    &mut EmitBuf {
                        proto,
                        regs: &mut body_regs,
                        declared: &mut body_decl,
                        out,
                        indent: &format!("{indent}    "),
                    },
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
                    view,
                    body,
                    then_end,
                    break_target,
                    &mut EmitBuf {
                        proto,
                        regs: &mut then_regs,
                        declared: &mut then_decl,
                        out,
                        indent: &format!("{indent}    "),
                    },
                );
                if let Some(ee) = else_end {
                    if label_here(skip_pc - 1) {
                        out.push(format!("{indent}    ::L_{}::", skip_pc - 1));
                    }
                    out.push(format!("{indent}else"));
                    let mut else_regs = regs.clone();
                    let mut else_decl = declared.clone();
                    emit_range(
                        view,
                        skip_pc,
                        ee,
                        break_target,
                        &mut EmitBuf {
                            proto,
                            regs: &mut else_regs,
                            declared: &mut else_decl,
                            out,
                            indent: &format!("{indent}    "),
                        },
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
                write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &dst, pc, Some(insn.a));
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
                        insn.a - 1,
                        &mut open_upvals,
                        &mut out_at,
                        &mut EmitBuf {
                            proto,
                            regs,
                            declared,
                            out,
                            indent,
                        },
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
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &lname, pc, Some(insn.a));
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, src, pc, mat);
            }
            Op::LoadI => {
                // Skip materializing FORPREP init/limit/step registers right before FORPREP
                let before_forprep = insns
                    .get(pc + 1..=(pc + 3).min(end.saturating_sub(1)))
                    .is_some_and(|s| s.iter().any(|n| n.op == Op::ForPrep));
                assign_reg(
                    &mut EmitBuf { proto, regs, declared, out, indent },
                    insn.a,
                    insn.sbx.to_string(),
                    pc,
                    force_mat && !before_forprep && const_kept(proto, version, pc, insn.a),
                );
            }
            Op::LoadF => {
                assign_reg(
                    &mut EmitBuf { proto, regs, declared, out, indent },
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
                    &mut EmitBuf { proto, regs, declared, out, indent },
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, val, pc, keep);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, "false".into(), pc, keep);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, "true".into(), pc, keep);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, v.into(), pc, keep);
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
                    assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, r, "nil".into(), pc, keep);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, uv, pc, mat);
            }
            Op::SetUpval => {
                let uv = upval_name(proto, insn.b as usize);
                write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &uv, pc, None);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, name, pc, mat);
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
                write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &name, pc, None);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, &lhs, pc, None);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                    &mut EmitBuf { proto, regs, declared, out, indent },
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                        table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, tbl_base, pc, Some(insn.a));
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
                    table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                    table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, tbl_base, pc, Some(insn.a));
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
                    table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
                }
            }
            Op::SetField => {
                if !insn.k
                    && regs.get(&insn.a).is_some_and(|s| s.table_elems.is_some())
                    && store_reads_changed(proto, regs, version, pc, insn.a, &[insn.c as u8])
                {
                    table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                        elems.push(format!("[{}] = {val}", super::super::format_lua_string(k)));
                    }
                } else {
                    let tbl = read_reg(proto, regs, insn.a, pc);
                    let tbl_base = tbl.split(&['.', '['][..]).next().unwrap_or(&tbl);
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, tbl_base, pc, Some(insn.a));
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
                    table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                        &mut EmitBuf { proto, regs, declared, out, indent },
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
                        table_written_out(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, pc);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, expr, pc, mat);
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
                                        write_first_nested(&mut EmitBuf { proto, regs, declared, out, indent }, &vname, pc, Some(r));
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
                    write_first(&mut EmitBuf { proto, regs, declared, out, indent }, "_ENV", pc, None);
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
                    assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, call_expr, pc, force_mat && !imm_forward);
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
                    assign_reg(&mut EmitBuf { proto, regs, declared, out, indent }, insn.a, "...".into(), pc, false);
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
                    insn.a,
                    &mut open_upvals,
                    &mut out_at,
                    &mut EmitBuf {
                        proto,
                        regs,
                        declared,
                        out,
                        indent,
                    },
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
pub(super) fn decode_cond(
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

