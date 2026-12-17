//! JVM bytecode → Java source decompiler.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

use super::bytecode::{Insn, Operand, decode, newarray_type_name};
use super::{
    ACC_ABSTRACT, ACC_NATIVE, ACC_STATIC, ClassFile, CpEntry, MethodInfo, cp_class, cp_member_ref,
    cp_name_and_type, cp_utf8, format_class_modifiers, format_member_modifiers, java_type_slots,
    parse_field_type, parse_method_descriptor, quote_java_string, short_class_name,
};

/// Decompile an entire `.class` file to Java source.
pub fn decompile_class(cf: &ClassFile) -> String {
    let mut out = String::new();
    let (pkg, simple) = cf.package_and_simple_name();
    let _ = writeln!(
        out,
        "// Decompiled by Kire ({}, major {}){}",
        cf.java_version(),
        cf.major_version,
        cf.source_file
            .as_deref()
            .map(|s| format!(", source: {s}"))
            .unwrap_or_default()
    );
    if let Some(pkg) = pkg {
        let _ = writeln!(out, "package {pkg};\n");
    }

    if !cf.record_components.is_empty() {
        let mut rmods = Vec::new();
        if cf.access_flags & super::ACC_PUBLIC != 0 {
            rmods.push("public");
        } else if cf.access_flags & super::ACC_PRIVATE != 0 {
            rmods.push("private");
        } else if cf.access_flags & super::ACC_PROTECTED != 0 {
            rmods.push("protected");
        }
        if cf.access_flags & super::ACC_STATIC != 0 {
            rmods.push("static");
        }
        let comps: Vec<String> = cf
            .record_components
            .iter()
            .map(|rc| format!("{} {}", parse_field_type(&rc.descriptor).0, rc.name))
            .collect();
        let prefix = if rmods.is_empty() {
            String::new()
        } else {
            format!("{} ", rmods.join(" "))
        };
        let _ = write!(out, "{prefix}record {simple}({})", comps.join(", "));
    } else {
        let mods = format_class_modifiers(cf.access_flags);
        let _ = write!(out, "{mods} {simple}");
    }
    if let Some(sup) = &cf.super_class
        && sup != "java/lang/Object"
        && sup != "java/lang/Enum"
        && sup != "java/lang/Record"
    {
        let _ = write!(out, " extends {}", short_class_name(sup));
    }
    if !cf.interfaces.is_empty() {
        let kw = if cf.access_flags & super::ACC_INTERFACE != 0 {
            "extends"
        } else {
            "implements"
        };
        let ifs: Vec<String> = cf.interfaces.iter().map(|i| short_class_name(i)).collect();
        let _ = write!(out, " {kw} {}", ifs.join(", "));
    }
    out.push_str(" {\n");

    // Fields
    for f in &cf.fields {
        let fmods = format_member_modifiers(f.access_flags, false);
        let (fty, _) = parse_field_type(&f.descriptor);
        let _ = write!(out, "    ");
        if !fmods.is_empty() {
            let _ = write!(out, "{fmods} ");
        }
        let _ = write!(out, "{fty} {}", f.name);
        if let Some(cv) = f.constant_value {
            let _ = write!(out, " = {}", cf.format_cp_literal(cv));
        }
        out.push_str(";\n");
    }
    if !cf.fields.is_empty() && !cf.methods.is_empty() {
        out.push('\n');
    }

    // Methods
    for (idx, m) in cf.methods.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&decompile_method_indented(cf, m, "    "));
    }

    out.push_str("}\n");
    out
}

/// Decompile a single method to Java source (for `--decompile=<name>`, viewer, API, MCP).
pub fn decompile_method(cf: &ClassFile, m: &MethodInfo) -> String {
    let (_, simple) = cf.package_and_simple_name();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// {}.{} ({})",
        cf.this_class.replace('/', "."),
        if m.name == "<init>" { &simple } else { &m.name },
        cf.java_version()
    );
    out.push_str(&decompile_method_indented(cf, m, ""));
    out
}

fn decompile_method_indented(cf: &ClassFile, m: &MethodInfo, indent: &str) -> String {
    let mut out = String::new();
    let (_, simple) = cf.package_and_simple_name();
    let is_static = (m.access_flags & ACC_STATIC) != 0;
    let is_ctor = m.name == "<init>";
    let is_clinit = m.name == "<clinit>";
    let (param_types, ret_type) = parse_method_descriptor(&m.descriptor);

    // Map local slots -> names
    let mut slot_names: HashMap<u16, String> = HashMap::new();
    let mut slot_types: HashMap<u16, String> = HashMap::new();
    if let Some(code) = &m.code {
        for lv in &code.local_vars {
            slot_names.entry(lv.index).or_insert_with(|| lv.name.clone());
            let (ty, _) = parse_field_type(&lv.descriptor);
            slot_types.entry(lv.index).or_insert(ty);
        }
    }

    let mut param_slots = Vec::new();
    let mut slot: u16 = 0;
    if !is_static {
        slot_names.entry(0).or_insert_with(|| "this".into());
        slot_types.entry(0).or_insert_with(|| simple.clone());
        slot = 1;
    }
    let mut param_decls = Vec::new();
    for (i, pty) in param_types.iter().enumerate() {
        let pname = slot_names
            .entry(slot)
            .or_insert_with(|| format!("arg{i}"))
            .clone();
        slot_types.entry(slot).or_insert_with(|| pty.clone());
        param_slots.push(slot);
        param_decls.push(format!("{pty} {pname}"));
        slot += java_type_slots(pty);
    }

    // Signature header
    let _ = write!(out, "{indent}");
    if is_clinit {
        out.push_str("static");
    } else {
        let mods = format_member_modifiers(m.access_flags, true);
        if !mods.is_empty() {
            let _ = write!(out, "{mods} ");
        }
        if is_ctor {
            let _ = write!(out, "{simple}({})", param_decls.join(", "));
        } else {
            let _ = write!(out, "{ret_type} {}({})", m.name, param_decls.join(", "));
        }
        if !m.exceptions.is_empty() {
            let exs: Vec<String> = m.exceptions.iter().map(|e| short_class_name(e)).collect();
            let _ = write!(out, " throws {}", exs.join(", "));
        }
    }

    let Some(code) = &m.code else {
        if m.access_flags & (ACC_ABSTRACT | ACC_NATIVE) != 0 {
            out.push_str(";\n");
        } else {
            out.push_str(" {}\n");
        }
        return out;
    };

    out.push_str(" {\n");
    let insns = decode(&code.code);
    let body = decompile_body(cf, m, &insns, &mut slot_names, &mut slot_types, &param_slots);
    let inner_indent = format!("{indent}    ");
    for line in body {
        let _ = writeln!(out, "{inner_indent}{line}");
    }
    let _ = writeln!(out, "{indent}}}");
    out
}

/// High-level statement emitted by the stack evaluator before control-flow structuring.
#[derive(Clone, Debug)]
enum Stmt {
    Line(String),
    IfBranch {
        cond: String,
        target: u32,
    },
    Goto(u32),
    Return(Option<String>),
    Throw(String),
    Switch {
        expr: String,
        cases: Vec<(i32, u32)>,
        default_pc: u32,
    },
}

#[derive(Clone, Debug)]
struct BasicBlock {
    start: u32,
    stmts: Vec<Stmt>,
    fallthrough: Option<u32>,
    out_stack: Vec<String>,
}

fn decompile_body(
    cf: &ClassFile,
    m: &MethodInfo,
    insns: &[Insn],
    slot_names: &mut HashMap<u16, String>,
    slot_types: &mut HashMap<u16, String>,
    param_slots: &[u16],
) -> Vec<String> {
    if insns.is_empty() {
        return Vec::new();
    }

    // 1. Find basic block leaders.
    let mut leaders: BTreeSet<u32> = BTreeSet::new();
    leaders.insert(insns[0].pc);
    let code_ex = m.code.as_ref().map(|c| c.exception_table.as_slice()).unwrap_or(&[]);
    for ex in code_ex {
        leaders.insert(ex.start_pc as u32);
        leaders.insert(ex.end_pc as u32);
        leaders.insert(ex.handler_pc as u32);
    }
    for (idx, insn) in insns.iter().enumerate() {
        let next_pc = insns.get(idx + 1).map(|n| n.pc);
        match &insn.operand {
            Operand::Branch(t) => {
                leaders.insert(*t);
                if let Some(np) = next_pc {
                    leaders.insert(np);
                }
            }
            Operand::TableSwitch {
                default_pc,
                targets,
                ..
            } => {
                leaders.insert(*default_pc);
                for &t in targets {
                    leaders.insert(t);
                }
                if let Some(np) = next_pc {
                    leaders.insert(np);
                }
            }
            Operand::LookupSwitch { default_pc, pairs } => {
                leaders.insert(*default_pc);
                for &(_, t) in pairs {
                    leaders.insert(t);
                }
                if let Some(np) = next_pc {
                    leaders.insert(np);
                }
            }
            _ if matches!(insn.opcode, 0xac..=0xb1 | 0xbf | 0xa9) => {
                if let Some(np) = next_pc {
                    leaders.insert(np);
                }
            }
            _ => {}
        }
    }

    // 2. Partition instructions into basic blocks and symbolically evaluate each block.
    let handler_pcs: HashSet<u32> = code_ex.iter().map(|e| e.handler_pc as u32).collect();
    let mut declared_locals: HashSet<u16> = param_slots.iter().copied().collect();
    if (m.access_flags & ACC_STATIC) == 0 {
        declared_locals.insert(0);
    }

    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut in_stacks: HashMap<u32, Vec<String>> = HashMap::new();
    let mut i = 0;
    while i < insns.len() {
        let start = insns[i].pc;
        let mut end = i + 1;
        while end < insns.len() && !leaders.contains(&insns[end].pc) {
            end += 1;
        }
        let slice = &insns[i..end];
        let next_block_pc = insns.get(end).map(|n| n.pc);

        let mut stack: Vec<String> = if handler_pcs.contains(&start) {
            vec!["ex".to_string()]
        } else {
            // Check if the previous 3 blocks form a ternary diamond `A (if -> C), B (push v1; goto start), C (push v2 -> start)`:
            // if so, fold them into `(cond ? v1 : v2)` on top of A's preserved outer stack!
            let folded = if blocks.len() >= 3 {
                let n = blocks.len();
                let (a_cond, a_target) = match blocks[n - 3].stmts.last() {
                    Some(Stmt::IfBranch { cond, target }) => (Some(cond.clone()), Some(*target)),
                    _ => (None, None),
                };
                let a_depth = blocks[n - 3].out_stack.len();
                let b_ok = blocks[n - 2].stmts.len() == 1
                    && matches!(blocks[n - 2].stmts.first(), Some(Stmt::Goto(g)) if *g == start)
                    && blocks[n - 2].out_stack.len() == a_depth + 1;
                let c_ok = a_target == Some(blocks[n - 1].start)
                    && blocks[n - 1].stmts.is_empty()
                    && blocks[n - 1].fallthrough == Some(start)
                    && blocks[n - 1].out_stack.len() == a_depth + 1;
                // Also handle Kotlin null-safe ternary (`dup; ifnull C; [uses dup]; goto start; C: pop; push v2`)
                // where B consumed 1 item from A's stack and pushed 1 (depth == a_depth), and C popped 1 and pushed 1 (depth == a_depth)!
                let kotlin_ok = a_depth >= 1
                    && blocks[n - 2].stmts.len() == 1
                    && matches!(blocks[n - 2].stmts.first(), Some(Stmt::Goto(g)) if *g == start)
                    && blocks[n - 2].out_stack.len() == a_depth
                    && a_target == Some(blocks[n - 1].start)
                    && blocks[n - 1].stmts.is_empty()
                    && blocks[n - 1].fallthrough == Some(start)
                    && blocks[n - 1].out_stack.len() == a_depth;
                if let Some(cond) = a_cond
                    && (b_ok && c_ok || kotlin_ok)
                {
                    let mut c_blk = blocks.pop().unwrap();
                    let mut b_blk = blocks.pop().unwrap();
                    let b_start = b_blk.start;
                    let c_start = c_blk.start;
                    let a_blk = blocks.last_mut().unwrap();
                    a_blk.stmts.pop(); // remove IfBranch
                    let mut st = std::mem::take(&mut a_blk.out_stack);
                    if kotlin_ok {
                        st.pop(); // the extra dup'd value consumed by both branches
                    }
                    let then_v = strip_outer_parens(&b_blk.out_stack.pop().unwrap_or_default());
                    let else_v = strip_outer_parens(&c_blk.out_stack.pop().unwrap_or_default());
                    let mut expr_cond = simplify_bool_cond(&negate_cond(&cond));
                    // Absorb preceding short-circuit `if (p_cond) goto b_start|c_start` blocks
                    // into the same boolean condition (`A || B || C`, `A && B`, etc.).
                    if !kotlin_ok {
                        while blocks.len() >= 2 && blocks.last().unwrap().stmts.is_empty() {
                            let prev_idx = blocks.len() - 2;
                            let prev_match = match blocks[prev_idx].stmts.last() {
                                Some(Stmt::IfBranch { cond: p_cond, target })
                                    if (*target == b_start || *target == c_start)
                                        && blocks[prev_idx].out_stack.len() == a_depth =>
                                {
                                    Some((p_cond.clone(), *target == b_start))
                                }
                                _ => None,
                            };
                            let Some((p_cond, to_then)) = prev_match else {
                                break;
                            };
                            blocks.pop(); // drop empty intermediate block
                            let prev = blocks.last_mut().unwrap();
                            prev.stmts.pop(); // remove absorbed IfBranch
                            let rhs = if expr_cond.contains(" || ") || expr_cond.contains(" && ") {
                                format!("({expr_cond})")
                            } else {
                                expr_cond
                            };
                            expr_cond = if to_then {
                                format!("{} || {rhs}", simplify_bool_cond(&p_cond))
                            } else {
                                format!("{} && {rhs}", simplify_bool_cond(&negate_cond(&p_cond)))
                            };
                        }
                    }
                    let a_blk = blocks.last_mut().unwrap();
                    st.push(format!("({expr_cond} ? {then_v} : {else_v})"));
                    a_blk.fallthrough = Some(start);
                    Some(st)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(st) = folded {
                in_stacks.remove(&start);
                st
            } else {
                in_stacks.remove(&start).unwrap_or_default()
            }
        };
        let mut stmts = Vec::new();
        let mut ends_uncond = false;

        let mut j = 0;
        while j < slice.len() {
            let insn = &slice[j];
            // Pattern: `new Foo; dup; [args...]; invokespecial Foo.<init>` -> handled via pending `new` marker!
            match insn.opcode {
                0x00 => {} // nop
                0x01 => stack.push("null".into()),
                0x02 => stack.push("-1".into()),
                0x03 => stack.push("0".into()),
                0x04 => stack.push("1".into()),
                0x05 => stack.push("2".into()),
                0x06 => stack.push("3".into()),
                0x07 => stack.push("4".into()),
                0x08 => stack.push("5".into()),
                0x09 => stack.push("0L".into()),
                0x0a => stack.push("1L".into()),
                0x0b => stack.push("0.0f".into()),
                0x0c => stack.push("1.0f".into()),
                0x0d => stack.push("2.0f".into()),
                0x0e => stack.push("0.0".into()),
                0x0f => stack.push("1.0".into()),
                0x10 | 0x11 => {
                    if let Operand::Int(v) = insn.operand {
                        stack.push(v.to_string());
                    }
                }
                0x12..=0x14 => {
                    if let Operand::Cp(idx) = insn.operand {
                        stack.push(cf.format_cp_literal(idx));
                    }
                }
                0x15..=0x19 => {
                    if let Operand::Local(slot) = insn.operand {
                        stack.push(local_name(slot, slot_names));
                    }
                }
                0x1a..=0x2d => {
                    let slot = ((insn.opcode - 0x1a) % 4) as u16;
                    stack.push(local_name(slot, slot_names));
                }
                0x2e..=0x35 => {
                    let idx_e = pop(&mut stack);
                    let arr_e = pop(&mut stack);
                    stack.push(format!("{arr_e}[{idx_e}]"));
                }
                0x36..=0x4e => {
                    let (slot, inferred_ty) = if insn.opcode <= 0x3a {
                        let s = match insn.operand {
                            Operand::Local(l) => l,
                            _ => 0,
                        };
                        let ty = match insn.opcode {
                            0x36 => "int",
                            0x37 => "long",
                            0x38 => "float",
                            0x39 => "double",
                            _ => "Object",
                        };
                        (s, ty)
                    } else {
                        let off = insn.opcode - 0x3b;
                        let s = (off % 4) as u16;
                        let ty = match off / 4 {
                            0 => "int",
                            1 => "long",
                            2 => "float",
                            3 => "double",
                            _ => "Object",
                        };
                        (s, ty)
                    };
                    let val = strip_outer_parens(&pop(&mut stack));
                    let name = local_name(slot, slot_names);
                    if declared_locals.insert(slot) {
                        let ty = slot_types
                            .get(&slot)
                            .cloned()
                            .unwrap_or_else(|| inferred_ty.to_string());
                        stmts.push(Stmt::Line(format!("{ty} {name} = {val};")));
                    } else if let Some(rhs) = val.strip_prefix(&format!("{name} + ")) {
                        stmts.push(Stmt::Line(format!("{name} += {rhs};")));
                    } else if let Some(rhs) = val.strip_prefix(&format!("{name} - ")) {
                        stmts.push(Stmt::Line(format!("{name} -= {rhs};")));
                    } else {
                        stmts.push(Stmt::Line(format!("{name} = {val};")));
                    }
                }
                0x4f..=0x56 => {
                    let val = strip_outer_parens(&pop(&mut stack));
                    let idx_e = pop(&mut stack);
                    let arr_e = pop(&mut stack);
                    let lhs = format!("{arr_e}[{idx_e}]");
                    if val == format!("{lhs} + 1") {
                        stmts.push(Stmt::Line(format!("{lhs}++;")));
                    } else if val == format!("{lhs} - 1") {
                        stmts.push(Stmt::Line(format!("{lhs}--;")));
                    } else if let Some(rhs) = val.strip_prefix(&format!("{lhs} + ")) {
                        stmts.push(Stmt::Line(format!("{lhs} += {rhs};")));
                    } else {
                        stmts.push(Stmt::Line(format!("{lhs} = {val};")));
                    }
                }
                0x57 => {
                    // pop: if it looks like a call with side effects, keep it as a statement
                    let v = pop(&mut stack);
                    if v.contains('(') {
                        stmts.push(Stmt::Line(format!("{v};")));
                    }
                }
                0x58 => {
                    let v = pop(&mut stack);
                    if v.contains('(') {
                        stmts.push(Stmt::Line(format!("{v};")));
                    }
                }
                0x59 => {
                    if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5a => {
                    // dup_x1: [..., a, b] -> [..., b, a, b]
                    if stack.len() >= 2 {
                        let b = stack.last().unwrap().clone();
                        let pos = stack.len() - 2;
                        stack.insert(pos, b);
                    } else if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5b => {
                    // dup_x2: [..., a, b, c] -> [..., c, a, b, c]
                    if stack.len() >= 3 {
                        let c = stack.last().unwrap().clone();
                        let pos = stack.len() - 3;
                        stack.insert(pos, c);
                    } else if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5c => {
                    // dup2: duplicate top 2 category-1 items (e.g. `arr[i]++`), or top 1 if long/double
                    let is_cat2 = stack
                        .last()
                        .is_some_and(|s| s.ends_with('L') || s.starts_with("(long)") || s.starts_with("(double)"));
                    if !is_cat2 && stack.len() >= 2 {
                        let a = stack[stack.len() - 2].clone();
                        let b = stack[stack.len() - 1].clone();
                        stack.push(a);
                        stack.push(b);
                    } else if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5d | 0x5e => {
                    if stack.len() >= 2 {
                        let a = stack[stack.len() - 2].clone();
                        let b = stack[stack.len() - 1].clone();
                        let back = if insn.opcode == 0x5d { 3 } else { 4 };
                        if stack.len() >= back {
                            let pos = stack.len() - back;
                            stack.insert(pos, b);
                            stack.insert(pos, a);
                        } else {
                            stack.push(a);
                            stack.push(b);
                        }
                    } else if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5f => {
                    if stack.len() >= 2 {
                        let n = stack.len();
                        stack.swap(n - 1, n - 2);
                    }
                }
                // Binary arithmetic & bitwise
                0x60..=0x73 | 0x78..=0x83 => {
                    let b = pop(&mut stack);
                    let a = pop(&mut stack);
                    let op = match insn.opcode {
                        0x60..=0x63 => "+",
                        0x64..=0x67 => "-",
                        0x68..=0x6b => "*",
                        0x6c..=0x6f => "/",
                        0x70..=0x73 => "%",
                        0x78 | 0x79 => "<<",
                        0x7a | 0x7b => ">>",
                        0x7c | 0x7d => ">>>",
                        0x7e | 0x7f => "&",
                        0x80 | 0x81 => "|",
                        _ => "^",
                    };
                    stack.push(format!("({a} {op} {b})"));
                }
                0x74..=0x77 => {
                    let a = pop(&mut stack);
                    stack.push(format!("-{a}"));
                }
                0x84 => {
                    if let Operand::Iinc(slot, delta) = insn.operand {
                        let name = local_name(slot, slot_names);
                        let line = match delta {
                            1 => format!("{name}++;"),
                            -1 => format!("{name}--;"),
                            d if d > 0 => format!("{name} += {d};"),
                            d => format!("{name} -= {};", -d),
                        };
                        stmts.push(Stmt::Line(line));
                    }
                }
                0x85..=0x93 => {
                    let a = pop(&mut stack);
                    let ty = match insn.opcode {
                        0x85 | 0x8c | 0x8f => "long",
                        0x86 | 0x89 | 0x90 => "float",
                        0x87 | 0x8a | 0x8d => "double",
                        0x88 | 0x8b | 0x8e => "int",
                        0x91 => "byte",
                        0x92 => "char",
                        _ => "short",
                    };
                    stack.push(format!("({ty}) {a}"));
                }
                // lcmp / fcmpl / fcmpg / dcmpl / dcmpg fused with following ifXX
                0x94..=0x98 => {
                    let b = pop(&mut stack);
                    let a = pop(&mut stack);
                    if let Some(next) = slice.get(j + 1)
                        && (0x99..=0x9e).contains(&next.opcode)
                        && let Operand::Branch(target) = next.operand
                    {
                        let cmp = match next.opcode {
                            0x99 => "==",
                            0x9a => "!=",
                            0x9b => "<",
                            0x9c => ">=",
                            0x9d => ">",
                            _ => "<=",
                        };
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} {cmp} {b}"),
                            target,
                        });
                        j += 2;
                        continue;
                    }
                    stack.push(format!("Long.compare({a}, {b})"));
                }
                // Single-operand branches against 0
                0x99..=0x9e => {
                    let a = pop(&mut stack);
                    let cmp = match insn.opcode {
                        0x99 => "==",
                        0x9a => "!=",
                        0x9b => "<",
                        0x9c => ">=",
                        0x9d => ">",
                        _ => "<=",
                    };
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} {cmp} 0"),
                            target,
                        });
                    }
                }
                // Two-operand branches
                0x9f..=0xa6 => {
                    let b = pop(&mut stack);
                    let a = pop(&mut stack);
                    let cmp = match insn.opcode {
                        0x9f | 0xa5 => "==",
                        0xa0 | 0xa6 => "!=",
                        0xa1 => "<",
                        0xa2 => ">=",
                        0xa3 => ">",
                        _ => "<=",
                    };
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} {cmp} {b}"),
                            target,
                        });
                    }
                }
                0xa7 | 0xc8 => {
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::Goto(target));
                        ends_uncond = true;
                    }
                }
                0xaa => {
                    let expr = pop(&mut stack);
                    if let Operand::TableSwitch {
                        default_pc,
                        low,
                        targets,
                        ..
                    } = &insn.operand
                    {
                        let cases = targets
                            .iter()
                            .enumerate()
                            .map(|(k, &t)| (low + k as i32, t))
                            .collect();
                        stmts.push(Stmt::Switch {
                            expr,
                            cases,
                            default_pc: *default_pc,
                        });
                        ends_uncond = true;
                    }
                }
                0xab => {
                    let expr = pop(&mut stack);
                    if let Operand::LookupSwitch { default_pc, pairs } = &insn.operand {
                        stmts.push(Stmt::Switch {
                            expr,
                            cases: pairs.clone(),
                            default_pc: *default_pc,
                        });
                        ends_uncond = true;
                    }
                }
                0xac..=0xb0 => {
                    let mut v = strip_outer_parens(&pop(&mut stack));
                    if insn.opcode == 0xac && parse_method_descriptor(&m.descriptor).1 == "boolean" {
                        if v == "0" {
                            v = "false".into();
                        } else if v == "1" {
                            v = "true".into();
                        }
                    }
                    stmts.push(Stmt::Return(Some(v)));
                    ends_uncond = true;
                }
                0xb1 => {
                    stmts.push(Stmt::Return(None));
                    ends_uncond = true;
                }
                0xb2 => {
                    // getstatic
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((owner, name, _)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        if owner == cf.this_class {
                            stack.push(name);
                        } else {
                            stack.push(format!("{}.{name}", short_class_name(&owner)));
                        }
                    }
                }
                0xb3 => {
                    // putstatic
                    let val = strip_outer_parens(&pop(&mut stack));
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((owner, name, _)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        if owner == cf.this_class {
                            stmts.push(Stmt::Line(format!("{name} = {val};")));
                        } else {
                            stmts.push(Stmt::Line(format!(
                                "{}.{name} = {val};",
                                short_class_name(&owner)
                            )));
                        }
                    }
                }
                0xb4 => {
                    // getfield
                    let obj = pop(&mut stack);
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((_, name, _)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        stack.push(format!("{obj}.{name}"));
                    }
                }
                0xb5 => {
                    // putfield
                    let val = strip_outer_parens(&pop(&mut stack));
                    let obj = pop(&mut stack);
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((_, name, _)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        stmts.push(Stmt::Line(format!("{obj}.{name} = {val};")));
                    }
                }
                0xb6..=0xb9 => {
                    // invokevirtual, invokespecial, invokestatic, invokeinterface
                    let cp_idx = match insn.operand {
                        Operand::Cp(idx) => idx,
                        Operand::InvokeInterface(idx, _) => idx,
                        _ => 0,
                    };
                    if let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, cp_idx) {
                        let (ptys, rty) = parse_method_descriptor(&desc);
                        let mut args: Vec<String> = (0..ptys.len())
                            .map(|_| strip_outer_parens(&pop(&mut stack)))
                            .collect();
                        args.reverse();
                        for (arg, pty) in args.iter_mut().zip(ptys.iter()) {
                            if pty == "boolean" {
                                if arg == "0" {
                                    *arg = "false".into();
                                } else if arg == "1" {
                                    *arg = "true".into();
                                }
                            }
                        }

                        if insn.opcode == 0xb8 {
                            // invokestatic
                            let call = if owner == cf.this_class {
                                format!("{name}({})", args.join(", "))
                            } else {
                                format!("{}.{name}({})", short_class_name(&owner), args.join(", "))
                            };
                            if rty == "void" {
                                stmts.push(Stmt::Line(format!("{call};")));
                            } else {
                                stack.push(call);
                            }
                        } else {
                            let recv = pop(&mut stack);
                            if insn.opcode == 0xb7 && name == "<init>" {
                                // Collapse `new Foo` + `dup` + `<init>` -> `new Foo(args)`
                                if let Some(new_cls) = recv.strip_prefix("/*new*/") {
                                    // Pop the duplicated `/*new*/Cls` if present on top of stack
                                    if stack.last().is_some_and(|s| s == &recv) {
                                        stack.pop();
                                        stack.push(format!(
                                            "new {}({})",
                                            short_class_name(new_cls),
                                            args.join(", ")
                                        ));
                                    } else {
                                        stmts.push(Stmt::Line(format!(
                                            "new {}({});",
                                            short_class_name(new_cls),
                                            args.join(", ")
                                        )));
                                    }
                                } else if recv == "this" {
                                    if owner == cf.this_class {
                                        stmts.push(Stmt::Line(format!(
                                            "this({});",
                                            args.join(", ")
                                        )));
                                    } else if !args.is_empty()
                                        || owner != "java/lang/Object"
                                    {
                                        stmts.push(Stmt::Line(format!(
                                            "super({});",
                                            args.join(", ")
                                        )));
                                    }
                                } else {
                                    stmts.push(Stmt::Line(format!(
                                        "{recv}.<init>({});",
                                        args.join(", ")
                                    )));
                                }
                            } else {
                                // Collapse `new StringBuilder().append(a).append(b).toString()` -> `a + b`
                                // only at `.toString()` so stored `StringBuilder` locals never leak a marker!
                                if owner == "java/lang/StringBuilder"
                                    && name == "toString"
                                    && args.is_empty()
                                    && let Some(concat) = collapse_string_builder(&recv)
                                {
                                    stack.push(concat);
                                } else {
                                    let call = if insn.opcode == 0xb7
                                        && recv == "this"
                                        && cf.super_class.as_deref() == Some(owner.as_str())
                                    {
                                        format!("super.{name}({})", args.join(", "))
                                    } else {
                                        format!("{recv}.{name}({})", args.join(", "))
                                    };
                                    if rty == "void" {
                                        stmts.push(Stmt::Line(format!("{call};")));
                                    } else {
                                        stack.push(call);
                                    }
                                }
                            }
                        }
                    }
                }
                0xba => {
                    // invokedynamic (StringConcatFactory / LambdaMetafactory)
                    if let Operand::InvokeDynamic(idx) = insn.operand
                        && let Some(CpEntry::InvokeDynamic(bsm_idx, nti)) =
                            cf.constant_pool.get(idx as usize)
                        && let Some((name, desc)) = cp_name_and_type(&cf.constant_pool, *nti)
                    {
                        let (ptys, rty) = parse_method_descriptor(desc);
                        let mut args: Vec<String> = (0..ptys.len())
                            .map(|_| strip_outer_parens(&pop(&mut stack)))
                            .collect();
                        args.reverse();
                        let expr = format_invokedynamic(cf, *bsm_idx, name, &args);
                        if rty == "void" {
                            stmts.push(Stmt::Line(format!("{expr};")));
                        } else {
                            stack.push(expr);
                        }
                    }
                }
                0xbb => {
                    // new
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push(format!("/*new*/{cls}"));
                    }
                }
                0xbc => {
                    let count = strip_outer_parens(&pop(&mut stack));
                    if let Operand::NewArray(atype) = insn.operand {
                        stack.push(format!("new {}[{count}]", newarray_type_name(atype)));
                    }
                }
                0xbd => {
                    let count = strip_outer_parens(&pop(&mut stack));
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push(format!("new {}[{count}]", short_class_name(&cls)));
                    }
                }
                0xbe => {
                    let arr = pop(&mut stack);
                    stack.push(format!("{arr}.length"));
                }
                0xbf => {
                    let ex = strip_outer_parens(&pop(&mut stack));
                    stmts.push(Stmt::Throw(ex));
                    ends_uncond = true;
                }
                0xc0 => {
                    let val = pop(&mut stack);
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push(format!("({}) {val}", short_class_name(&cls)));
                    }
                }
                0xc1 => {
                    let val = pop(&mut stack);
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push(format!("({val} instanceof {})", short_class_name(&cls)));
                    }
                }
                0xc2 => {
                    let obj = pop(&mut stack);
                    stmts.push(Stmt::Line(format!("/* monitorenter({obj}) */")));
                }
                0xc3 => {
                    let obj = pop(&mut stack);
                    stmts.push(Stmt::Line(format!("/* monitorexit({obj}) */")));
                }
                0xc5 => {
                    if let Operand::MultiANewArray(idx, dims) = insn.operand {
                        let mut ds: Vec<String> = (0..dims)
                            .map(|_| strip_outer_parens(&pop(&mut stack)))
                            .collect();
                        ds.reverse();
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        let base = short_class_name(&cls).trim_end_matches("[]").to_string();
                        let brackets: String = ds.iter().map(|d| format!("[{d}]")).collect();
                        stack.push(format!("new {base}{brackets}"));
                    }
                }
                0xc6 => {
                    let a = pop(&mut stack);
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} == null"),
                            target,
                        });
                    }
                }
                0xc7 => {
                    let a = pop(&mut stack);
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} != null"),
                            target,
                        });
                    }
                }
                _ => {}
            }
            j += 1;
        }

        let out_stack = stack;
        // Propagate remaining symbolic stack to fallthrough and branch targets
        // (essential for Kotlin null-safe ternaries, coroutines, and ASM short-circuit chains).
        if !out_stack.is_empty() {
            if !ends_uncond
                && let Some(np) = next_block_pc
                && !handler_pcs.contains(&np)
            {
                in_stacks.entry(np).or_insert_with(|| out_stack.clone());
            }
            match stmts.last() {
                Some(Stmt::IfBranch { target, .. } | Stmt::Goto(target))
                    if !handler_pcs.contains(target) =>
                {
                    in_stacks.entry(*target).or_insert_with(|| out_stack.clone());
                }
                Some(Stmt::Switch {
                    cases, default_pc, ..
                }) => {
                    if !handler_pcs.contains(default_pc) {
                        in_stacks
                            .entry(*default_pc)
                            .or_insert_with(|| out_stack.clone());
                    }
                    for &(_, t) in cases {
                        if !handler_pcs.contains(&t) {
                            in_stacks.entry(t).or_insert_with(|| out_stack.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        blocks.push(BasicBlock {
            start,
            stmts,
            fallthrough: if ends_uncond { None } else { next_block_pc },
            out_stack,
        });
        i = end;
    }

    // 3. Structure basic blocks into readable Java statements (if/else, while, switch, try/catch).
    structure_blocks(&blocks, code_ex)
}

fn format_invokedynamic(cf: &ClassFile, bsm_idx: u16, name: &str, args: &[String]) -> String {
    if let Some(bsm) = cf.bootstrap_methods.get(bsm_idx as usize)
        && let Some(CpEntry::MethodHandle(_, mref)) = cf.constant_pool.get(bsm.method_ref as usize)
        && let Some((owner, bname, _)) = cp_member_ref(&cf.constant_pool, *mref)
    {
        // Java 9+ StringConcatFactory.makeConcatWithConstants
        if owner == "java/lang/invoke/StringConcatFactory"
            && bname == "makeConcatWithConstants"
            && let Some(&recipe_idx) = bsm.args.first()
            && let Some(CpEntry::String(si)) = cf.constant_pool.get(recipe_idx as usize)
            && let Some(recipe) = cp_utf8(&cf.constant_pool, *si)
        {
            let mut parts = Vec::new();
            let mut lit = String::new();
            let mut arg_i = 0usize;
            for ch in recipe.chars() {
                if ch == '\x01' {
                    if !lit.is_empty() {
                        parts.push(quote_java_string(&lit));
                        lit.clear();
                    }
                    if let Some(a) = args.get(arg_i) {
                        parts.push(a.clone());
                        arg_i += 1;
                    }
                } else {
                    lit.push(ch);
                }
            }
            if !lit.is_empty() {
                parts.push(quote_java_string(&lit));
            }
            if !parts.is_empty() {
                return parts.join(" + ");
            }
        }
        // Java 8+ LambdaMetafactory
        if owner == "java/lang/invoke/LambdaMetafactory"
            && let Some(&target_idx) = bsm.args.get(1)
            && let Some(CpEntry::MethodHandle(_, tmref)) =
                cf.constant_pool.get(target_idx as usize)
            && let Some((towner, tname, tdesc)) = cp_member_ref(&cf.constant_pool, *tmref)
        {
            if towner == cf.this_class
                && tname.starts_with("lambda$")
                && let Some(lm) = cf
                    .methods
                    .iter()
                    .find(|m| m.name == tname && m.descriptor == tdesc)
                && let Some(code) = &lm.code
            {
                let (ptys, _) = parse_method_descriptor(&lm.descriptor);
                let is_static = (lm.access_flags & ACC_STATIC) != 0;
                let mut lnames = HashMap::new();
                let mut ltypes = HashMap::new();
                for lv in &code.local_vars {
                    lnames.entry(lv.index).or_insert_with(|| lv.name.clone());
                    ltypes
                        .entry(lv.index)
                        .or_insert_with(|| parse_field_type(&lv.descriptor).0);
                }
                let mut pslots = Vec::new();
                let mut slot: u16 = if is_static { 0 } else { 1 };
                if !is_static {
                    lnames.entry(0).or_insert_with(|| "this".into());
                }
                // Bind captured arguments first, remaining params are lambda parameters.
                let captured = args.len().saturating_sub(usize::from(!is_static));
                let mut lambda_params = Vec::new();
                for (pi, pty) in ptys.iter().enumerate() {
                    if pi < captured {
                        lnames.insert(slot, args[pi + usize::from(!is_static)].clone());
                    } else {
                        let pn = lnames
                            .entry(slot)
                            .or_insert_with(|| format!("p{}", pi - captured))
                            .clone();
                        lambda_params.push(pn);
                    }
                    pslots.push(slot);
                    slot += java_type_slots(pty);
                }
                let linsns = decode(&code.code);
                let lbody = decompile_body(cf, lm, &linsns, &mut lnames, &mut ltypes, &pslots);
                if lbody.len() == 1 {
                    let line = lbody[0].trim();
                    let body_expr = line
                        .strip_prefix("return ")
                        .and_then(|s| s.strip_suffix(';'))
                        .or_else(|| line.strip_suffix(';'))
                        .unwrap_or(line);
                    let params_str = if lambda_params.len() == 1 {
                        lambda_params[0].clone()
                    } else {
                        format!("({})", lambda_params.join(", "))
                    };
                    return format!("{params_str} -> {body_expr}");
                }
            }
            if args.len() == 1 {
                return format!("{}::{tname}", args[0]);
            }
            return format!("{}::{tname}", short_class_name(&towner));
        }
    }
    format!("/* invokedynamic */ {name}({})", args.join(", "))
}

fn structure_blocks(blocks: &[BasicBlock], ex_table: &[super::ExceptionEntry]) -> Vec<String> {
    let pc_to_idx: BTreeMap<u32, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();

    // Determine which block starts are jumped to as labels if not structured away.
    let mut out = Vec::new();
    let mut emitted = vec![false; blocks.len()];

    // Emit try/catch header comments for exception table entries if present.
    let mut try_starts: HashMap<u32, Vec<&super::ExceptionEntry>> = HashMap::new();
    let mut handler_starts: HashMap<u32, Vec<&super::ExceptionEntry>> = HashMap::new();
    for ex in ex_table {
        try_starts.entry(ex.start_pc as u32).or_default().push(ex);
        handler_starts
            .entry(ex.handler_pc as u32)
            .or_default()
            .push(ex);
    }

    let mut idx = 0;
    while idx < blocks.len() {
        if emitted[idx] {
            idx += 1;
            continue;
        }
        emit_region(
            blocks,
            &pc_to_idx,
            &mut emitted,
            idx,
            blocks.len(),
            "",
            None,
            None,
            None,
            &try_starts,
            &handler_starts,
            &mut out,
        );
        idx += 1;
    }

    // Drop trailing bare `return;` in void methods.
    if out.last().map(String::as_str) == Some("return;") {
        out.pop();
    }
    lower_java_lines(out)
}

/// Post-pass lowerings on structured Java lines:
/// - `Object lockVar = LOCK; /* monitorenter(LOCK) */ try { BODY /* monitorexit(lockVar) */ } finally { /* monitorexit(lockVar) */ }` -> `synchronized (LOCK) { BODY }`
/// - `Iterator it = xs.iterator(); while (it.hasNext()) { T x = (T) it.next(); ... }` -> `for (T x : xs)`
/// - `int i = 0; while (i < N) { ... i++; }` -> `for (int i = 0; i < N; i++)`
fn lower_java_lines(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        // 0. `synchronized (LOCK) { ... }` block
        if i + 2 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let l2 = lines[i + 2].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some(lock_expr) = l1
                .strip_prefix("/* monitorenter(")
                .and_then(|s| s.strip_suffix(") */"))
                && l0.ends_with(&format!(" = {lock_expr};"))
                && let Some(lock_var) = l0
                    .split_once(" = ")
                    .and_then(|(lhs, _)| lhs.split_whitespace().last())
                && l2 == "try {"
            {
                let fin_line = format!("{indent}}} finally {{");
                if let Some(rel_fin) = lines[i + 3..].iter().position(|l| l == &fin_line) {
                    let fin_idx = i + 3 + rel_fin;
                    let close_line = format!("{indent}}}");
                    if let Some(rel_close) = lines[fin_idx + 1..].iter().position(|l| l == &close_line)
                    {
                        let close_idx = fin_idx + 1 + rel_close;
                        let exit_comment = format!("/* monitorexit({lock_var}) */");
                        let fin_has_exit = lines[fin_idx + 1..close_idx]
                            .iter()
                            .any(|l| l.trim() == exit_comment);
                        if fin_has_exit {
                            out.push(format!("{indent}synchronized ({lock_expr}) {{"));
                            let body_lines: Vec<String> = lines[i + 3..fin_idx]
                                .iter()
                                .filter(|l| {
                                    let t = l.trim();
                                    t != exit_comment && !t.starts_with("goto L_")
                                })
                                .cloned()
                                .collect();
                            out.extend(lower_java_lines(body_lines));
                            out.push(close_line);
                            i = close_idx + 1;
                            // Skip trailing synthetic `throw varN;` emitted after synchronized's finally
                            if i < lines.len() && lines[i].trim().starts_with("throw ") {
                                i += 1;
                            }
                            continue;
                        }
                    }
                }
            }
        }
        // 1. Enhanced `for`-each over `Iterator`:
        if i + 2 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let l2 = lines[i + 2].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some(lhs_rhs) = l0.strip_suffix(".iterator();")
                && let Some((decl, coll)) = lhs_rhs.split_once(" = ")
                && let Some(it_var) = decl.split_whitespace().last()
                && (l1 == format!("while ({it_var}.hasNext()) {{")
                    || l1 == format!("while ({it_var}.hasNext() != 0) {{"))
                && let Some(next_lhs) = l2
                    .strip_suffix(&format!("{it_var}.next();"))
                    .and_then(|s| s.split_once(" = ").map(|(a, _)| a))
            {
                out.push(format!("{indent}for ({next_lhs} : {coll}) {{"));
                i += 3;
                continue;
            }
        }
        // 2. Classic `for` loop: `int i = ...; while (i < ...) { ... i++; }`
        if i + 1 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some(init) = l0.strip_suffix(';')
                && (init.starts_with("int ") || init.starts_with("long "))
                && let Some((decl_lhs, _)) = init.split_once(" = ")
                && let Some(var) = decl_lhs.split_whitespace().last()
                && let Some(cond) = l1
                    .strip_prefix("while (")
                    .and_then(|s| s.strip_suffix(") {"))
                && cond.contains(var)
            {
                // Find matching closing `}` at the same indent
                let close_line = format!("{indent}}}");
                if let Some(rel_close) = lines[i + 2..].iter().position(|l| l == &close_line) {
                    let close_idx = i + 2 + rel_close;
                    if close_idx > i + 2 {
                        let step_trim = lines[close_idx - 1].trim();
                        if let Some(step) = step_trim.strip_suffix(';')
                            && (step == format!("{var}++")
                                || step == format!("{var}--")
                                || step.starts_with(&format!("{var} += "))
                                || step.starts_with(&format!("{var} -= ")))
                        {
                            out.push(format!("{indent}for ({init}; {cond}; {step}) {{"));
                            let inner = lower_java_lines(lines[i + 2..close_idx - 1].to_vec());
                            out.extend(inner);
                            out.push(close_line);
                            i = close_idx + 1;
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

#[allow(clippy::too_many_arguments)]
fn emit_region(
    blocks: &[BasicBlock],
    pc_to_idx: &BTreeMap<u32, usize>,
    emitted: &mut [bool],
    start_idx: usize,
    end_idx: usize,
    indent: &str,
    skip_goto: Option<u32>,
    skip_try_pc: Option<u32>,
    loop_ctx: Option<(u32, u32)>,
    try_starts: &HashMap<u32, Vec<&super::ExceptionEntry>>,
    handler_starts: &HashMap<u32, Vec<&super::ExceptionEntry>>,
    out: &mut Vec<String>,
) {
    let mut i = start_idx;
    while i < end_idx {
        if emitted[i] {
            i += 1;
            continue;
        }
        let b = &blocks[i];

        // Structured `try { ... } catch (ExType e) { ... }` when a try block's
        // handler sits cleanly after the try region (supports nested `try` blocks!).
        if skip_try_pc != Some(b.start)
            && let Some(tries) = try_starts.get(&b.start)
            && let Some(first_ex) = tries.first()
            && let Some(&handler_idx) = pc_to_idx.get(&(first_ex.handler_pc as u32))
            && handler_idx > i
            && handler_idx < end_idx
            && !emitted[handler_idx]
        {
            // Collect distinct handler start indices in ascending order.
            let mut h_entries: Vec<(usize, &super::ExceptionEntry)> = Vec::new();
            let mut seen_h = std::collections::HashSet::new();
            for h in tries {
                if let Some(&h_idx) = pc_to_idx.get(&(h.handler_pc as u32))
                    && h_idx >= handler_idx
                    && h_idx < end_idx
                    && !emitted[h_idx]
                    && seen_h.insert(h_idx)
                {
                    h_entries.push((h_idx, h));
                }
            }
            h_entries.sort_by_key(|(idx, _)| *idx);
            let max_h_idx = h_entries.last().map(|(idx, _)| *idx).unwrap_or(handler_idx);
            // Determine the real PC after the try/catch/finally chain: javac emits
            // `goto after_try` at the end of the try body (block `handler_idx - 1`).
            let try_exit_pc = match blocks[handler_idx - 1].stmts.last() {
                Some(Stmt::Goto(t)) if *t >= blocks[max_h_idx].start => Some(*t),
                _ => None,
            };
            let after_try_idx = try_exit_pc
                .and_then(|pc| pc_to_idx.get(&pc).copied())
                .filter(|&idx| idx > max_h_idx && idx <= end_idx);
            let after_try_pc = try_exit_pc
                .or_else(|| blocks.get(max_h_idx + 1).map(|nb| nb.start));
            let inner_skip = after_try_pc.or(skip_goto);

            out.push(format!("{indent}try {{"));
            emit_region(
                blocks,
                pc_to_idx,
                emitted,
                i,
                handler_idx,
                &format!("{indent}    "),
                inner_skip,
                Some(b.start),
                loop_ctx,
                try_starts,
                handler_starts,
                out,
            );
            for (pos, &(h_idx, h)) in h_entries.iter().enumerate() {
                if emitted[h_idx] {
                    continue;
                }
                let h_end = h_entries
                    .get(pos + 1)
                    .map(|(next_idx, _)| *next_idx)
                    .or(after_try_idx)
                    .unwrap_or(h_idx + 1)
                    .min(end_idx);
                // Check if the handler's first statement stores `ex` into a named local (`Type e = ex;`)
                let mut ex_name = "ex".to_string();
                let mut skip_first = false;
                if let Some(Stmt::Line(l)) = blocks[h_idx].stmts.first()
                    && let Some(lhs) = l.strip_suffix(" = ex;")
                    && let Some(vname) = lhs.split_whitespace().last()
                {
                    ex_name = vname.to_string();
                    skip_first = true;
                }
                if let Some(ct) = h.catch_type.as_deref() {
                    out.push(format!("{indent}}} catch ({} {ex_name}) {{", short_class_name(ct)));
                } else {
                    out.push(format!("{indent}}} finally {{"));
                }
                emitted[h_idx] = true;
                let hb = &blocks[h_idx];
                let start_st = usize::from(skip_first);
                let h_last = hb.stmts.last();
                let h_prefix = if matches!(
                    h_last,
                    Some(Stmt::IfBranch { .. } | Stmt::Goto(_) | Stmt::Return(_) | Stmt::Throw(_) | Stmt::Switch { .. })
                ) {
                    hb.stmts.len().saturating_sub(1)
                } else {
                    hb.stmts.len()
                };
                for st in &hb.stmts[start_st..h_prefix.max(start_st)] {
                    if let Stmt::Line(l) = st {
                        out.push(format!("{indent}    {l}"));
                    }
                }
                match h_last {
                    Some(Stmt::Return(Some(v))) => out.push(format!("{indent}    return {v};")),
                    Some(Stmt::Return(None)) => out.push(format!("{indent}    return;")),
                    Some(Stmt::Throw(ex)) if h.catch_type.is_some() => {
                        out.push(format!("{indent}    throw {ex};"));
                    }
                    Some(Stmt::Goto(t)) if inner_skip != Some(*t) && hb.fallthrough != Some(*t) && pc_to_idx.get(t).copied() != Some(h_idx + 1) => {
                        if let Some((hdr_pc, exit_pc)) = loop_ctx {
                            if *t == exit_pc {
                                out.push(format!("{indent}    break;"));
                            } else if *t == hdr_pc {
                                out.push(format!("{indent}    continue;"));
                            } else {
                                out.push(format!("{indent}    goto L_{t};"));
                            }
                        } else {
                            out.push(format!("{indent}    goto L_{t};"));
                        }
                    }
                    _ => {}
                }
                if h_idx + 1 < h_end {
                    emit_region(
                        blocks,
                        pc_to_idx,
                        emitted,
                        h_idx + 1,
                        h_end,
                        &format!("{indent}    "),
                        inner_skip,
                        None,
                        loop_ctx,
                        try_starts,
                        handler_starts,
                        out,
                    );
                }
            }
            out.push(format!("{indent}}}"));
            i = after_try_idx.unwrap_or(max_h_idx + 1);
            continue;
        }

        // General `do { ... } while (cond);` / `while (true) { ... }` loop detection
        // when a later block in this region jumps back to `b.start` (and `b` is not
        // already a `while (cond)` header).
        if loop_ctx.map(|(h, _)| h) != Some(b.start) {
            let is_top_while = matches!(
                b.stmts.last(),
                Some(Stmt::IfBranch { target, .. })
                    if pc_to_idx.get(target).copied().is_some_and(|ti| {
                        ti > i + 1
                            && ti <= end_idx
                            && matches!(blocks[ti - 1].stmts.last(), Some(Stmt::Goto(g)) if *g == b.start)
                    })
            );
            if !is_top_while {
                let back_idx = (i..end_idx).rev().find(|&k| {
                    !emitted[k]
                        && match blocks[k].stmts.last() {
                            Some(Stmt::Goto(t)) => *t == b.start,
                            Some(Stmt::IfBranch { target, .. }) => *target == b.start && k > i,
                            _ => false,
                        }
                });
                if let Some(bk) = back_idx {
                    let exit_pc = if bk + 1 == end_idx {
                        skip_goto
                            .or_else(|| blocks.get(bk + 1).map(|nb| nb.start))
                            .unwrap_or(u32::MAX)
                    } else {
                        blocks.get(bk + 1).map(|nb| nb.start).unwrap_or(u32::MAX)
                    };
                    if let Some(Stmt::IfBranch { cond, .. }) = blocks[bk].stmts.last() {
                        let cond = simplify_bool_cond(cond);
                        out.push(format!("{indent}do {{"));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            i,
                            bk,
                            &format!("{indent}    "),
                            None,
                            skip_try_pc,
                            Some((b.start, exit_pc)),
                            try_starts,
                            handler_starts,
                            out,
                        );
                        if !emitted[bk] {
                            emitted[bk] = true;
                            for st in &blocks[bk].stmts[..blocks[bk].stmts.len().saturating_sub(1)] {
                                if let Stmt::Line(l) = st {
                                    out.push(format!("{indent}    {l}"));
                                }
                            }
                        }
                        out.push(format!("{indent}}} while ({cond});"));
                        i = bk + 1;
                        continue;
                    } else if matches!(blocks[bk].stmts.last(), Some(Stmt::Goto(_))) {
                        out.push(format!("{indent}while (true) {{"));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            i,
                            bk + 1,
                            &format!("{indent}    "),
                            Some(b.start),
                            skip_try_pc,
                            Some((b.start, exit_pc)),
                            try_starts,
                            handler_starts,
                            out,
                        );
                        out.push(format!("{indent}}}"));
                        i = bk + 1;
                        continue;
                    }
                }
            }
        }

        emitted[i] = true;

        if let Some(handlers) = handler_starts.get(&b.start) {
            for h in handlers {
                let ty = h
                    .catch_type
                    .as_deref()
                    .map(short_class_name)
                    .unwrap_or_else(|| "Throwable".into());
                out.push(format!("{indent}// catch ({ty} ex) for try pc {}..{}", h.start_pc, h.end_pc));
            }
        }

        let last = b.stmts.last();
        let prefix_len = if matches!(
            last,
            Some(Stmt::IfBranch { .. } | Stmt::Goto(_) | Stmt::Return(_) | Stmt::Throw(_) | Stmt::Switch { .. })
        ) {
            b.stmts.len() - 1
        } else {
            b.stmts.len()
        };

        for st in &b.stmts[..prefix_len] {
            if let Stmt::Line(l) = st {
                out.push(format!("{indent}{l}"));
            }
        }

        match last {
            Some(Stmt::IfBranch { cond, target }) => {
                // Loop `break` / `continue` when jumping directly to loop exit or header
                if let Some((hdr_pc, exit_pc)) = loop_ctx {
                    if *target == exit_pc && pc_to_idx.get(target).copied().is_none_or(|ti| ti >= end_idx) {
                        out.push(format!("{indent}if ({}) break;", simplify_bool_cond(cond)));
                        i += 1;
                        continue;
                    }
                    if *target == hdr_pc {
                        out.push(format!("{indent}if ({}) continue;", simplify_bool_cond(cond)));
                        i += 1;
                        continue;
                    }
                }

                // Multi-way short-circuit `||`: blocks `i .. t_idx - 1` all jump to `t_idx`,
                // and block `t_idx - 1` has only `IfBranch { cond: c_last, target: skip_pc }`
                // where `skip_idx > t_idx`.
                if let Some(&t_idx) = pc_to_idx.get(target)
                    && t_idx >= i + 2
                    && t_idx < end_idx
                    && (i + 1..t_idx - 1).all(|k| {
                        !emitted[k]
                            && blocks[k].stmts.len() == 1
                            && matches!(blocks[k].stmts.first(), Some(Stmt::IfBranch { target: t2, .. }) if *t2 == *target)
                    })
                    && !emitted[t_idx - 1]
                    && blocks[t_idx - 1].stmts.len() == 1
                    && let Some(Stmt::IfBranch {
                        cond: c_last,
                        target: skip_pc,
                    }) = blocks[t_idx - 1].stmts.first()
                    && let Some(&skip_idx) = pc_to_idx.get(skip_pc)
                    && skip_idx > t_idx
                    && skip_idx <= end_idx
                {
                    let mut or_parts = vec![simplify_bool_cond(cond)];
                    for k in i + 1..t_idx - 1 {
                        emitted[k] = true;
                        if let Some(Stmt::IfBranch { cond: ck, .. }) = blocks[k].stmts.first() {
                            or_parts.push(simplify_bool_cond(ck));
                        }
                    }
                    emitted[t_idx - 1] = true;
                    or_parts.push(simplify_bool_cond(&negate_cond(c_last)));
                    let or_cond = or_parts.join(" || ");
                    out.push(format!("{indent}if ({or_cond}) {{"));
                    emit_region(
                        blocks,
                        pc_to_idx,
                        emitted,
                        t_idx,
                        skip_idx,
                        &format!("{indent}    "),
                        skip_goto,
                        None,
                        loop_ctx,
                        try_starts,
                        handler_starts,
                        out,
                    );
                    out.push(format!("{indent}}}"));
                    i = skip_idx;
                    continue;
                }

                if let Some(&t_idx) = pc_to_idx.get(target)
                    && t_idx > i
                    && t_idx <= end_idx
                {
                    // Short-circuit `&&`: consecutive single-IfBranch blocks targeting the same `target`.
                    let mut cond_parts = vec![simplify_bool_cond(&negate_cond(cond))];
                    let mut body_start = i + 1;
                    while body_start < t_idx
                        && !emitted[body_start]
                        && blocks[body_start].stmts.len() == 1
                        && let Some(Stmt::IfBranch {
                            cond: c2,
                            target: t2,
                        }) = blocks[body_start].stmts.first()
                        && *t2 == *target
                    {
                        emitted[body_start] = true;
                        cond_parts.push(simplify_bool_cond(&negate_cond(c2)));
                        body_start += 1;
                    }
                    let combined_cond = cond_parts.join(" && ");

                    // Check for `while` loop: last block before `t_idx` has `Goto(b.start)`.
                    let is_while = t_idx > body_start
                        && matches!(
                            blocks[t_idx - 1].stmts.last(),
                            Some(Stmt::Goto(g)) if *g == b.start
                        );
                    if is_while {
                        let exit_pc = blocks.get(t_idx).map(|eb| eb.start).unwrap_or(*target);
                        out.push(format!("{indent}while ({combined_cond}) {{"));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            body_start,
                            t_idx,
                            &format!("{indent}    "),
                            Some(b.start),
                            None,
                            Some((b.start, exit_pc)),
                            try_starts,
                            handler_starts,
                            out,
                        );
                        out.push(format!("{indent}}}"));
                        i = t_idx;
                        continue;
                    }

                    // Check for `if (cond) { then } else { else }`: block `t_idx - 1` ends with `Goto(join)` where `join > t_idx`.
                    let else_join = if t_idx > body_start {
                        if let Some(Stmt::Goto(join_pc)) = blocks[t_idx - 1].stmts.last() {
                            pc_to_idx.get(join_pc).copied().filter(|&j| j > t_idx && j <= end_idx)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(join_idx) = else_join {
                        let join_pc = blocks[join_idx].start;
                        out.push(format!("{indent}if ({combined_cond}) {{"));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            body_start,
                            t_idx,
                            &format!("{indent}    "),
                            Some(join_pc),
                            None,
                            loop_ctx,
                            try_starts,
                            handler_starts,
                            out,
                        );
                        out.push(format!("{indent}}} else {{"));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            t_idx,
                            join_idx,
                            &format!("{indent}    "),
                            skip_goto,
                            None,
                            loop_ctx,
                            try_starts,
                            handler_starts,
                            out,
                        );
                        out.push(format!("{indent}}}"));
                        i = join_idx;
                        continue;
                    }

                    // Simple `if (cond) { then }`
                    out.push(format!("{indent}if ({combined_cond}) {{"));
                    emit_region(
                        blocks,
                        pc_to_idx,
                        emitted,
                        body_start,
                        t_idx,
                        &format!("{indent}    "),
                        skip_goto,
                        None,
                        loop_ctx,
                        try_starts,
                        handler_starts,
                        out,
                    );
                    out.push(format!("{indent}}}"));
                    i = t_idx;
                    continue;
                } else if skip_goto == Some(*target) && i + 1 < end_idx {
                    // Branch skips the remainder of this region to the enclosing
                    // `if`/`else`/`try`/`switch` exit (`skip_goto`).
                    let mut cond_parts = vec![simplify_bool_cond(&negate_cond(cond))];
                    let mut body_start = i + 1;
                    while body_start < end_idx
                        && !emitted[body_start]
                        && blocks[body_start].stmts.len() == 1
                        && let Some(Stmt::IfBranch {
                            cond: c2,
                            target: t2,
                        }) = blocks[body_start].stmts.first()
                        && *t2 == *target
                    {
                        emitted[body_start] = true;
                        cond_parts.push(simplify_bool_cond(&negate_cond(c2)));
                        body_start += 1;
                    }
                    if body_start < end_idx {
                        out.push(format!("{indent}if ({}) {{", cond_parts.join(" && ")));
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            body_start,
                            end_idx,
                            &format!("{indent}    "),
                            skip_goto,
                            None,
                            loop_ctx,
                            try_starts,
                            handler_starts,
                            out,
                        );
                        out.push(format!("{indent}}}"));
                    }
                    i = end_idx;
                    continue;
                } else if let Some(&t_idx) = pc_to_idx.get(target)
                    && blocks[t_idx].stmts.len() == 1
                {
                    let c = simplify_bool_cond(cond);
                    match blocks[t_idx].stmts.first() {
                        Some(Stmt::Return(Some(v))) => out.push(format!("{indent}if ({c}) return {v};")),
                        Some(Stmt::Return(None)) => out.push(format!("{indent}if ({c}) return;")),
                        Some(Stmt::Throw(ex)) => out.push(format!("{indent}if ({c}) throw {ex};")),
                        _ => out.push(format!("{indent}if ({c}) goto L_{target};")),
                    }
                } else {
                    out.push(format!("{indent}if ({}) goto L_{target};", simplify_bool_cond(cond)));
                }
            }
            Some(Stmt::Goto(target)) => {
                if let Some((hdr_pc, exit_pc)) = loop_ctx {
                    if *target == exit_pc {
                        out.push(format!("{indent}break;"));
                        i += 1;
                        continue;
                    }
                    if *target == hdr_pc && i + 1 < end_idx {
                        out.push(format!("{indent}continue;"));
                        i += 1;
                        continue;
                    }
                }
                // Suppress redundant fallthrough goto or structured loop/else/try/switch exit goto
                if skip_goto != Some(*target)
                    && b.fallthrough != Some(*target)
                    && pc_to_idx.get(target).copied() != Some(i + 1)
                {
                    if let Some(&t_idx) = pc_to_idx.get(target)
                        && blocks[t_idx].stmts.len() == 1
                    {
                        match blocks[t_idx].stmts.first() {
                            Some(Stmt::Return(Some(v))) => out.push(format!("{indent}return {v};")),
                            Some(Stmt::Return(None)) => out.push(format!("{indent}return;")),
                            Some(Stmt::Throw(ex)) => out.push(format!("{indent}throw {ex};")),
                            _ => out.push(format!("{indent}goto L_{target};")),
                        }
                    } else {
                        out.push(format!("{indent}goto L_{target};"));
                    }
                }
            }
            Some(Stmt::Return(Some(v))) => {
                out.push(format!("{indent}return {v};"));
            }
            Some(Stmt::Return(None)) => {
                out.push(format!("{indent}return;"));
            }
            Some(Stmt::Throw(ex)) => {
                out.push(format!("{indent}throw {ex};"));
            }
            Some(Stmt::Switch {
                expr,
                cases,
                default_pc,
            }) => {
                out.push(format!("{indent}switch ({expr}) {{"));
                let mut by_target: BTreeMap<u32, Vec<i32>> = BTreeMap::new();
                for &(val, t) in cases {
                    by_target.entry(t).or_default().push(val);
                }
                // Sorted case target block indices (within `i+1..end_idx`) to compute
                // each case's block span and detect the switch's shared exit PC.
                let mut target_idxs: Vec<usize> = by_target
                    .keys()
                    .filter_map(|t| pc_to_idx.get(t).copied())
                    .filter(|&ti| ti > i && ti < end_idx)
                    .collect();
                if let Some(&di) = pc_to_idx.get(default_pc)
                    && di > i
                    && di < end_idx
                {
                    target_idxs.push(di);
                }
                target_idxs.sort_unstable();
                target_idxs.dedup();
                let max_case_pc = by_target.keys().copied().max().unwrap_or(b.start);
                // The switch exit PC is the most common forward `Goto(t)` target
                // from case blocks that lands at or past all case starts (or `default_pc`
                // if `default_pc` is past all case starts and no case jumps further).
                let mut exit_counts: HashMap<u32, usize> = HashMap::new();
                for (pos, &ti) in target_idxs.iter().enumerate() {
                    let c_end = target_idxs.get(pos + 1).copied().unwrap_or(ti + 1).min(end_idx);
                    if c_end > ti
                        && let Some(Stmt::Goto(g)) = blocks[c_end - 1].stmts.last()
                        && *g > max_case_pc
                    {
                        *exit_counts.entry(*g).or_default() += 1;
                    }
                }
                let switch_exit_pc = exit_counts
                    .into_iter()
                    .max_by_key(|&(_, cnt)| cnt)
                    .map(|(pc, _)| pc)
                    .or_else(|| (*default_pc > max_case_pc).then_some(*default_pc));
                let switch_exit_idx = switch_exit_pc
                    .and_then(|pc| pc_to_idx.get(&pc).copied())
                    .filter(|&ei| ei > i && ei <= end_idx);
                let case_skip = switch_exit_pc.or(skip_goto);

                for (t, vals) in &by_target {
                    for v in vals {
                        out.push(format!("{indent}    case {v}:"));
                    }
                    let before_len = out.len();
                    if let Some(&ti) = pc_to_idx.get(t)
                        && !emitted[ti]
                    {
                        let next_t = target_idxs
                            .iter()
                            .copied()
                            .find(|&x| x > ti)
                            .unwrap_or_else(|| switch_exit_idx.unwrap_or(ti + 1));
                        let c_end = next_t
                            .min(switch_exit_idx.unwrap_or(end_idx))
                            .min(end_idx)
                            .max(ti + 1);
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            ti,
                            c_end,
                            &format!("{indent}        "),
                            case_skip,
                            None,
                            loop_ctx,
                            try_starts,
                            handler_starts,
                            out,
                        );
                    }
                    let ends_term = out.len() > before_len
                        && out.last().is_some_and(|l| {
                            let tr = l.trim();
                            tr.starts_with("return ")
                                || tr == "return;"
                                || tr.starts_with("throw ")
                                || tr == "break;"
                                || tr == "continue;"
                        });
                    if !ends_term {
                        out.push(format!("{indent}        break;"));
                    }
                }
                if switch_exit_pc != Some(*default_pc) {
                    out.push(format!("{indent}    default:"));
                    if let Some(&di) = pc_to_idx.get(default_pc)
                        && !emitted[di]
                    {
                        let next_t = target_idxs
                            .iter()
                            .copied()
                            .find(|&x| x > di)
                            .unwrap_or_else(|| switch_exit_idx.unwrap_or(di + 1));
                        let d_end = next_t
                            .min(switch_exit_idx.unwrap_or(end_idx))
                            .min(end_idx)
                            .max(di + 1);
                        emit_region(
                            blocks,
                            pc_to_idx,
                            emitted,
                            di,
                            d_end,
                            &format!("{indent}        "),
                            case_skip,
                            None,
                            loop_ctx,
                            try_starts,
                            handler_starts,
                            out,
                        );
                    }
                }
                out.push(format!("{indent}}}"));
                if let Some(ei) = switch_exit_idx {
                    i = ei;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// Simplify boolean comparisons like `x.equals("a") == 0` -> `!x.equals("a")`
/// and `(x instanceof Foo) != 0` -> `x instanceof Foo`.
fn simplify_bool_cond(cond: &str) -> String {
    let looks_bool = |lhs: &str| -> bool {
        lhs.contains(" instanceof ")
            || lhs.contains(".equals(")
            || lhs.contains(".equalsIgnoreCase(")
            || lhs.contains(".isEmpty()")
            || lhs.contains(".hasNext()")
            || lhs.contains(".contains(")
            || lhs.contains(".startsWith(")
            || lhs.contains(".endsWith(")
            || lhs.contains(".matches(")
            || lhs.contains(".is")
            || lhs.contains(".has")
            || lhs.contains(".can")
            || lhs.contains(".openProgram(")
    };
    if let Some(lhs) = cond.strip_suffix(" != 0")
        && looks_bool(lhs)
    {
        return strip_outer_parens(lhs);
    }
    if let Some(lhs) = cond.strip_suffix(" == 0")
        && looks_bool(lhs)
    {
        let inner = strip_outer_parens(lhs);
        return format!("!{inner}");
    }
    cond.to_string()
}

fn local_name(slot: u16, names: &mut HashMap<u16, String>) -> String {
    names
        .entry(slot)
        .or_insert_with(|| format!("var{slot}"))
        .clone()
}

fn pop(stack: &mut Vec<String>) -> String {
    stack.pop().unwrap_or_else(|| "/*stack*/".into())
}

fn strip_outer_parens(s: &str) -> String {
    if s.starts_with('(') && s.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (i, ch) in s.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && i < s.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all {
            return s[1..s.len() - 1].to_string();
        }
    }
    s.to_string()
}

/// Collapse `new StringBuilder().append(a).append(b)` (or `new StringBuilder(a).append(b)`)
/// into `a + b` when `.toString()` is invoked on the chain.
fn collapse_string_builder(expr: &str) -> Option<String> {
    let rest = expr.strip_prefix("new StringBuilder(")?;
    let mut parts: Vec<String> = Vec::new();
    // Parse constructor arg (empty or initial string)
    let mut depth = 1i32;
    let mut in_str = false;
    let mut esc = false;
    let mut close = None;
    for (i, ch) in rest.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let init = rest[..close].trim();
    if !init.is_empty() {
        // Skip numeric initial capacity like `new StringBuilder(32)`
        if init.parse::<i64>().is_err() {
            parts.push(init.to_string());
        }
    }
    let mut cur = &rest[close + 1..];
    while !cur.is_empty() {
        let after = cur.strip_prefix(".append(")?;
        let mut d = 1i32;
        let mut istr = false;
        let mut iesc = false;
        let mut cpos = None;
        for (i, ch) in after.char_indices() {
            if istr {
                if iesc {
                    iesc = false;
                } else if ch == '\\' {
                    iesc = true;
                } else if ch == '"' {
                    istr = false;
                }
                continue;
            }
            match ch {
                '"' => istr = true,
                '(' => d += 1,
                ')' => {
                    d -= 1;
                    if d == 0 {
                        cpos = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let cpos = cpos?;
        parts.push(after[..cpos].trim().to_string());
        cur = &after[cpos + 1..];
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" + "))
    }
}

fn negate_cond(cond: &str) -> String {
    for (op, inv) in [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " > "),
        (" >= ", " < "),
        (" < ", " >= "),
        (" > ", " <= "),
    ] {
        if let Some((l, r)) = cond.split_once(op) {
            return format!("{l}{inv}{r}");
        }
    }
    format!("!({cond})")
}
