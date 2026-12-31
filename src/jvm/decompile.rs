//! JVM bytecode → Java source decompiler.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

use super::bytecode::{Insn, Operand, decode, newarray_type_name};
use super::{
    ACC_ABSTRACT, ACC_NATIVE, ACC_STATIC, ClassFile, CpEntry, LocalVarEntry, MethodInfo, cp_class,
    cp_member_ref, cp_name_and_type, cp_utf8, format_class_modifiers, format_member_modifiers,
    java_type_slots, parse_field_type, parse_method_descriptor, quote_java_string,
    short_class_name,
};

/// Decompile an entire `.class` file to Java source.
pub fn decompile_class(cf: &ClassFile) -> String {
    decompile_class_with_pool(cf, None)
}

/// Decompile an entire `.class` file to Java source, with an optional map of sibling
/// classes (`internal/ClassName` → `&ClassFile`) from the same JAR/project so cross-class
/// static string decoders (e.g. `Decryptor.d(...)`) can be evaluated statically.
pub fn decompile_class_with_pool(
    cf: &ClassFile,
    pool: Option<&HashMap<String, &ClassFile>>,
) -> String {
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
    if let Some(ref pkg) = pkg {
        let _ = writeln!(out, "package {pkg};\n");
    }

    let mut body_out = String::new();
    let is_record = !cf.record_components.is_empty();
    let is_enum = (cf.access_flags & super::ACC_ENUM) != 0;
    let hints = super::deobf::recover_stripped_names(cf);
    if let Some(ref ch) = hints.class_hint {
        let _ = writeln!(body_out, "// inferred class: {ch}");
    }

    // Class-level annotations (omitting Kotlin's binary `@kotlin.Metadata` blob)
    for ann in &cf.annotations {
        if ann.type_desc == "Lkotlin/Metadata;" {
            continue;
        }
        let _ = writeln!(body_out, "{}", super::format_annotation(ann));
    }

    if is_record {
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
        let _ = write!(body_out, "{prefix}record {simple}({})", comps.join(", "));
    } else {
        let mods = format_class_modifiers(cf.access_flags);
        let class_tparams = cf
            .signature
            .as_deref()
            .and_then(parse_type_params)
            .map(|(tp, _)| tp)
            .unwrap_or_default();
        let _ = write!(body_out, "{mods} {simple}{class_tparams}");
    }
    let (gen_super, gen_ifaces): (Option<String>, Vec<String>) = cf
        .signature
        .as_deref()
        .and_then(|sig| {
            let mut s = if sig.starts_with('<') {
                parse_type_params(sig)?.1
            } else {
                sig
            };
            let (sup_ty, rest) = parse_generic_type(s)?;
            s = rest;
            let mut ifaces = Vec::new();
            while !s.is_empty() {
                let (ity, r) = parse_generic_type(s)?;
                ifaces.push(ity);
                s = r;
            }
            Some((Some(sup_ty), ifaces))
        })
        .unwrap_or((None, Vec::new()));
    if let Some(sup) = &cf.super_class
        && sup != "java/lang/Object"
        && sup != "java/lang/Enum"
        && sup != "java/lang/Record"
    {
        let sup_str = gen_super.unwrap_or_else(|| short_class_name(sup));
        let _ = write!(body_out, " extends {sup_str}");
    }
    if !cf.interfaces.is_empty() {
        let kw = if cf.access_flags & super::ACC_INTERFACE != 0 {
            "extends"
        } else {
            "implements"
        };
        let ifs: Vec<String> = if gen_ifaces.len() == cf.interfaces.len() {
            gen_ifaces
        } else {
            cf.interfaces.iter().map(|i| short_class_name(i)).collect()
        };
        let _ = write!(body_out, " {kw} {}", ifs.join(", "));
    }
    body_out.push_str(" {\n");

    // Enum constants header (`RED(1, "r"), GREEN(2, "g"), BLUE(4, "b");`)
    let mut enum_consts: Vec<String> = Vec::new();
    if is_enum {
        let mut enum_init_args: HashMap<String, String> = HashMap::new();
        if let Some(clinit) = cf.methods.iter().find(|m| m.name == "<clinit>")
            && let Some(code) = &clinit.code
        {
            let mut s_names = HashMap::new();
            let mut s_types = HashMap::new();
            let insns = decode(&code.code);
            let clines = decompile_body(cf, clinit, &insns, &mut s_names, &mut s_types, &[], pool);
            for ln in &clines {
                let t = ln.trim();
                if let Some((lhs, rhs)) = t.strip_suffix(';').and_then(|s| s.split_once(" = "))
                    && let Some(lp) = rhs.find('(')
                    && let Some(rp) = rhs.rfind(')')
                    && rhs.starts_with("new ")
                {
                    let inner = &rhs[lp + 1..rp];
                    // Strip the first 2 synthetic enum args (`"NAME", ordinal`)
                    let parts = split_java_args(inner);
                    if parts.len() > 2 {
                        enum_init_args.insert(lhs.to_string(), parts[2..].join(", "));
                    }
                }
            }
        }
        for f in &cf.fields {
            if (f.access_flags & super::ACC_ENUM) != 0 {
                if let Some(args) = enum_init_args.get(&f.name) {
                    enum_consts.push(format!("{}({args})", f.name));
                } else {
                    enum_consts.push(f.name.clone());
                }
            }
        }
        if !enum_consts.is_empty() {
            let _ = writeln!(body_out, "    {};", enum_consts.join(", "));
        }
    }

    // If `<clinit>` consists solely of simple `FIELD = expr;` assignments to static fields of
    // this class, fold them onto the field declarations and omit the empty `static { }` block.
    let mut static_field_inits: HashMap<String, String> = HashMap::new();
    let mut folded_clinit = false;
    if !is_enum
        && let Some(clinit) = cf.methods.iter().find(|m| m.name == "<clinit>")
        && let Some(code) = &clinit.code
    {
        let mut s_names = HashMap::new();
        let mut s_types = HashMap::new();
        let insns = decode(&code.code);
        let clines = decompile_body(cf, clinit, &insns, &mut s_names, &mut s_types, &[], pool);
        let static_field_names: HashSet<&str> = cf
            .fields
            .iter()
            .filter(|f| (f.access_flags & ACC_STATIC) != 0 && f.constant_value.is_none())
            .map(|f| f.name.as_str())
            .collect();
        let mut candidate: HashMap<String, String> = HashMap::new();
        let mut all_simple = !clines.is_empty();
        for ln in &clines {
            let t = ln.trim();
            if let Some((lhs, rhs)) = t.strip_suffix(';').and_then(|s| s.split_once(" = "))
                && static_field_names.contains(lhs)
                && !candidate.contains_key(lhs)
            {
                candidate.insert(lhs.to_string(), rhs.to_string());
            } else {
                all_simple = false;
                break;
            }
        }
        if all_simple {
            static_field_inits = candidate;
            folded_clinit = true;
        }
    }

    // Fields (skipping record component backing fields, enum constants, and synthetic `$VALUES`)
    let mut emitted_fields = !enum_consts.is_empty();
    for f in &cf.fields {
        if is_record && cf.record_components.iter().any(|rc| rc.name == f.name) {
            continue;
        }
        if is_enum && ((f.access_flags & super::ACC_ENUM) != 0 || f.name == "$VALUES") {
            continue;
        }
        let fmods = format_member_modifiers(f.access_flags, false);
        let fty = f
            .signature
            .as_deref()
            .and_then(parse_generic_type)
            .map(|(t, _)| t)
            .unwrap_or_else(|| parse_field_type(&f.descriptor).0);
        for ann in &f.annotations {
            let _ = writeln!(body_out, "    {}", super::format_annotation(ann));
        }
        let _ = write!(body_out, "    ");
        if !fmods.is_empty() {
            let _ = write!(body_out, "{fmods} ");
        }
        let (fname, renamed) = sanitize_java_ident(&f.name, "f");
        if renamed {
            let _ = write!(body_out, "/* orig: {} */ ", f.name);
        }
        let _ = write!(body_out, "{fty} {fname}");
        if let Some(cv) = f.constant_value {
            let _ = write!(body_out, " = {}", cf.format_cp_literal(cv));
        } else if let Some(init_expr) = static_field_inits.get(&f.name) {
            let _ = write!(body_out, " = {init_expr}");
        }
        if let Some(fh) = hints.field_hints.get(&f.name) {
            let _ = writeln!(body_out, "; /* inferred: {fh} */");
        } else {
            body_out.push_str(";\n");
        }
        emitted_fields = true;
    }

    // Methods (skipping compiler-generated synthetic/bridge methods, record/enum boilerplate, empty default ctor, and folded `<clinit>`)
    let ctor_count = cf
        .methods
        .iter()
        .filter(|m| m.name == "<init>" && (m.access_flags & super::ACC_SYNTHETIC) == 0)
        .count();
    let mut visible_methods: Vec<&MethodInfo> = Vec::new();
    for m in &cf.methods {
        if (m.access_flags & (super::ACC_SYNTHETIC | super::ACC_BRIDGE)) != 0 {
            continue;
        }
        if folded_clinit && m.name == "<clinit>" {
            continue;
        }
        if is_record && is_synthetic_record_method(cf, m) {
            continue;
        }
        if is_enum && is_synthetic_enum_method(m) {
            continue;
        }
        if !is_record
            && !is_enum
            && ctor_count == 1
            && is_trivial_default_ctor(cf, m)
        {
            continue;
        }
        visible_methods.push(m);
    }
    if emitted_fields && !visible_methods.is_empty() {
        body_out.push('\n');
    }
    for (idx, m) in visible_methods.iter().enumerate() {
        if idx > 0 {
            body_out.push('\n');
        }
        if let Some(mh) = hints.method_hints.get(&m.name) {
            let _ = writeln!(body_out, "    // inferred method: {mh}");
        }
        body_out.push_str(&decompile_method_indented(cf, m, "    ", pool));
    }

    // Nest direct named member inner classes from the JAR/project class pool.
    let mut nested_imports: BTreeSet<String> = BTreeSet::new();
    if let Some(p) = pool {
        let mut nested_seen: HashSet<&str> = HashSet::new();
        for ic in &cf.inner_classes {
            if ic.outer.as_deref() == Some(cf.this_class.as_str())
                && ic.inner != cf.this_class
                && let Some(ref iname) = ic.inner_name
                && nested_seen.insert(ic.inner.as_str())
                && let Some(&inner_cf) = p.get(ic.inner.as_str())
                && !is_synthetic_switchmap_class(inner_cf)
            {
                body_out.push('\n');
                let inner_src = decompile_class_with_pool(inner_cf, pool);
                // Strip the `// Decompiled...`, `package ...;`, and `import ...;` header from the nested class
                // (preserving its imports on the enclosing outer class), apply `static` from `InnerClasses`,
                // and replace `Outer$Inner` in both the class header and constructor signatures with `iname`.
                let full_simple = inner_cf.package_and_simple_name().1;
                let inner_is_static = (ic.access_flags & ACC_STATIC) != 0
                    && (inner_cf.access_flags & (super::ACC_INTERFACE | super::ACC_ENUM)) == 0
                    && inner_cf.record_components.is_empty();
                let ctor_pat = format!("{full_simple}(");
                let ctor_rep = format!("{iname}(");
                let mut started = false;
                for ln in inner_src.lines() {
                    if !started {
                        if let Some(imp) = ln.strip_prefix("import ").and_then(|s| s.strip_suffix(';')) {
                            nested_imports.insert(imp.to_string());
                            continue;
                        }
                        if ln.starts_with("// Decompiled")
                            || ln.starts_with("package ")
                            || ln.trim().is_empty()
                        {
                            continue;
                        }
                        started = true;
                        let mut fixed = if ln.contains(&full_simple) {
                            ln.replacen(&full_simple, iname, 1)
                        } else {
                            ln.to_string()
                        };
                        if inner_is_static && !fixed.split_whitespace().any(|w| w == "static") {
                            for kw in ["abstract class ", "final class ", "class "] {
                                if let Some(pos) = fixed.find(kw) {
                                    fixed.insert_str(pos, "static ");
                                    break;
                                }
                            }
                        }
                        let _ = writeln!(body_out, "    {fixed}");
                    } else if ln.trim().is_empty() {
                        body_out.push('\n');
                    } else {
                        let fixed = if ln.contains(&ctor_pat) {
                            ln.replace(&ctor_pat, &ctor_rep)
                        } else {
                            ln.to_string()
                        };
                        let _ = writeln!(body_out, "    {fixed}");
                    }
                }
            }
        }
    }

    body_out.push_str("}\n");

    let (mut imports, shortened_body) = lift_java_imports(pkg.as_deref(), &simple, &body_out);
    for imp in nested_imports {
        if !imports.contains(&imp) {
            imports.push(imp);
        }
    }
    imports.sort();
    if !imports.is_empty() {
        for imp in &imports {
            let _ = writeln!(out, "import {imp};");
        }
        out.push('\n');
    }
    out.push_str(&shortened_body);
    out
}

/// Decompile a single method to Java source (for `--decompile=<name>`, viewer, API, MCP).
pub fn decompile_method(cf: &ClassFile, m: &MethodInfo) -> String {
    decompile_method_with_pool(cf, m, None)
}

/// Decompile a single method to Java source with an optional pool of sibling classes
/// (`internal/ClassName` -> `&ClassFile`) for cross-class string decryption,
/// anonymous-class inlining, and enum `$SwitchMap$` folding.
pub fn decompile_method_with_pool(
    cf: &ClassFile,
    m: &MethodInfo,
    pool: Option<&HashMap<String, &ClassFile>>,
) -> String {
    let (_, simple) = cf.package_and_simple_name();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// {}.{} ({})",
        cf.this_class.replace('/', "."),
        if m.name == "<init>" { &simple } else { &m.name },
        cf.java_version()
    );
    out.push_str(&decompile_method_indented(cf, m, "", pool));
    out
}

/// Return the internal names (e.g. `"com/example/Decryptor"`) of non-JDK classes
/// referenced in `cf`'s constant pool (excluding `cf.this_class` itself and array types).
pub fn referenced_class_names(cf: &ClassFile) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for entry in &cf.constant_pool {
        let super::CpEntry::Class(ni) = entry else {
            continue;
        };
        let Some(name) = super::cp_utf8(&cf.constant_pool, *ni) else {
            continue;
        };
        if name.is_empty()
            || name.starts_with('[')
            || name == cf.this_class
            || name.starts_with("java/")
            || name.starts_with("javax/")
            || name.starts_with("sun/")
            || name.starts_with("jdk/")
            || name.starts_with("org/w3c/")
            || name.starts_with("org/xml/")
            || name.starts_with("org/ietf/")
            || name.starts_with("org/omg/")
        {
            continue;
        }
        if seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

fn decompile_method_indented(
    cf: &ClassFile,
    m: &MethodInfo,
    indent: &str,
    pool: Option<&HashMap<String, &ClassFile>>,
) -> String {
    let mut out = String::new();
    let (_, simple) = cf.package_and_simple_name();
    let is_static = (m.access_flags & ACC_STATIC) != 0;
    let is_ctor = m.name == "<init>";
    let is_clinit = m.name == "<clinit>";
    let is_enum_ctor = is_ctor && (cf.access_flags & super::ACC_ENUM) != 0;
    let (method_tparams, param_types, ret_type) = m
        .signature
        .as_deref()
        .and_then(parse_generic_method_signature)
        .unwrap_or_else(|| {
            let (ps, r) = parse_method_descriptor(&m.descriptor);
            (None, ps, r)
        });
    // For enum constructors, `javac` prepends synthetic `(String $enum$name, int $enum$ordinal)`
    // in the JVM descriptor even when `m.signature` omits them!
    let desc_param_types = parse_method_descriptor(&m.descriptor).0;
    let raw_param_types = if is_enum_ctor && param_types.len() + 2 == desc_param_types.len() {
        let mut full = desc_param_types[..2].to_vec();
        full.extend(param_types);
        full
    } else {
        param_types
    };

    // Map local slots -> names (only for parameters / slot 0; body locals use PC-scoped LVT)
    let mut slot_names: HashMap<u16, String> = HashMap::new();
    let mut slot_types: HashMap<u16, String> = HashMap::new();
    let code_len = m.code.as_ref().map(|c| c.code.len() as u32).unwrap_or(0);
    if let Some(code) = &m.code {
        for lv in &code.local_vars {
            if lv.start_pc == 0 && (lv.start_pc as u32) <= code_len && is_valid_java_ident(&lv.name) {
                slot_names.entry(lv.index).or_insert_with(|| lv.name.clone());
                let (ty, _) = parse_field_type(&lv.descriptor);
                slot_types.entry(lv.index).or_insert(ty);
            }
        }
        // Prefer generic types from `LocalVariableTypeTable` (e.g. `List<Integer>` over raw `List`).
        for lvt in &code.local_var_types {
            if lvt.start_pc == 0
                && let Some((gty, _)) = parse_generic_type(&lvt.descriptor)
            {
                slot_types.insert(lvt.index, gty);
            }
        }
    }

    let mut used_names: HashSet<String> = slot_names.values().cloned().collect();
    used_names.insert("this".into());
    let mut param_slots = Vec::new();
    let mut slot: u16 = 0;
    if !is_static {
        slot_names.entry(0).or_insert_with(|| "this".into());
        slot_types.entry(0).or_insert_with(|| simple.clone());
        slot = 1;
    }
    let mut param_decls = Vec::new();
    for (pidx, pty) in raw_param_types.iter().enumerate() {
        let pname = slot_names
            .entry(slot)
            .or_insert_with(|| {
                let n = type_based_var_name(pty, &used_names);
                used_names.insert(n.clone());
                n
            })
            .clone();
        slot_types.entry(slot).or_insert_with(|| pty.clone());
        param_slots.push(slot);
        if !(is_enum_ctor && pidx < 2) {
            param_decls.push(format!("{pty} {pname}"));
        }
        slot += java_type_slots(pty);
    }

    // Method-level annotations
    if !is_clinit {
        for ann in &m.annotations {
            let _ = writeln!(out, "{indent}{}", super::format_annotation(ann));
        }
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
        if let Some(ref tp) = method_tparams {
            let _ = write!(out, "{tp} ");
        }
        if is_ctor {
            let (cname, _) = sanitize_java_ident(&simple, "Cls");
            let _ = write!(out, "{cname}({})", param_decls.join(", "));
        } else {
            let (mname, renamed) = sanitize_java_ident(&m.name, "m");
            if renamed {
                let _ = write!(out, "/* orig: {} */ ", m.name);
            }
            let _ = write!(out, "{ret_type} {mname}({})", param_decls.join(", "));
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
    let body = decompile_body(cf, m, &insns, &mut slot_names, &mut slot_types, &param_slots, pool);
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
    out_stack: Vec<(String, Option<String>)>,
}

fn decompile_body(
    cf: &ClassFile,
    m: &MethodInfo,
    insns: &[Insn],
    slot_names: &mut HashMap<u16, String>,
    slot_types: &mut HashMap<u16, String>,
    param_slots: &[u16],
    pool: Option<&HashMap<String, &ClassFile>>,
) -> Vec<String> {
    if insns.is_empty() {
        return Vec::new();
    }

    // 1. Find basic block leaders.
    let mut leaders: BTreeSet<u32> = BTreeSet::new();
    leaders.insert(insns[0].pc);
    let code_ex = m.code.as_ref().map(|c| c.exception_table.as_slice()).unwrap_or(&[]);
    let lvt = m.code.as_ref().map(|c| c.local_vars.as_slice()).unwrap_or(&[]);
    let lvtt = m.code.as_ref().map(|c| c.local_var_types.as_slice()).unwrap_or(&[]);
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
    let mut active_names: HashMap<u16, String> = slot_names.clone();
    let mut active_types: HashMap<u16, String> = slot_types.clone();
    let mut all_var_types: HashMap<String, String> = HashMap::new();
    let mut null_object_vars: HashSet<String> = HashSet::new();
    let mut inferred_null_types: HashMap<String, String> = HashMap::new();
    let mut declared_names: HashSet<String> = HashSet::new();
    for &ps in param_slots {
        if let Some(n) = slot_names.get(&ps) {
            declared_names.insert(n.clone());
            if let Some(t) = slot_types.get(&ps) {
                all_var_types.insert(n.clone(), t.clone());
            }
        }
    }
    let param_names: HashSet<String> = declared_names.clone();
    if (m.access_flags & ACC_STATIC) == 0 {
        declared_names.insert("this".into());
    }
    let mut used_names: HashSet<String> = declared_names.clone();
    for e in lvt {
        if is_valid_java_ident(&e.name) {
            used_names.insert(e.name.clone());
        }
    }
    let lvt_at = |slot: u16, pc: u32| -> Option<&LocalVarEntry> {
        lvt.iter()
            .filter(|e| {
                e.index == slot
                    && pc >= e.start_pc as u32
                    && pc < (e.start_pc as u32) + (e.length as u32)
                    && is_valid_java_ident(&e.name)
            })
            .max_by_key(|e| e.start_pc)
    };
    let lvt_type_at = |slot: u16, pc: u32| -> Option<String> {
        if let Some(gt) = lvtt
            .iter()
            .filter(|e| {
                e.index == slot
                    && pc >= e.start_pc as u32
                    && pc < (e.start_pc as u32) + (e.length as u32)
            })
            .max_by_key(|e| e.start_pc)
            .and_then(|e| parse_generic_type(&e.descriptor))
            .map(|(t, _)| t)
        {
            return Some(gt);
        }
        lvt_at(slot, pc).map(|e| parse_field_type(&e.descriptor).0)
    };
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut in_stacks: HashMap<u32, Vec<(String, Option<String>)>> = HashMap::new();
    let mut i = 0;
    while i < insns.len() {
        let start = insns[i].pc;
        let mut end = i + 1;
        while end < insns.len() && !leaders.contains(&insns[end].pc) {
            end += 1;
        }
        let slice = &insns[i..end];
        let next_block_pc = insns.get(end).map(|n| n.pc);

        let mut stack: Vec<(String, Option<String>)> = if handler_pcs.contains(&start) {
            let ex_ty = code_ex
                .iter()
                .find(|e| e.handler_pc as u32 == start)
                .and_then(|e| e.catch_type.as_deref())
                .map(short_class_name)
                .unwrap_or_else(|| "Throwable".into());
            vec![("ex".to_string(), Some(ex_ty))]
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
                    let (Some(mut c_blk), Some(mut b_blk)) = (blocks.pop(), blocks.pop()) else {
                        unreachable!();
                    };
                    let b_start = b_blk.start;
                    let c_start = c_blk.start;
                    let Some(a_blk) = blocks.last_mut() else {
                        unreachable!();
                    };
                    a_blk.stmts.pop(); // remove IfBranch
                    let mut st = std::mem::take(&mut a_blk.out_stack);
                    if kotlin_ok {
                        st.pop(); // the extra dup'd value consumed by both branches
                    }
                    let (then_raw, then_ty) = b_blk.out_stack.pop().unwrap_or_default();
                    let (else_raw, else_ty) = c_blk.out_stack.pop().unwrap_or_default();
                    let then_v = strip_outer_parens(&then_raw);
                    let else_v = strip_outer_parens(&else_raw);
                    let mut expr_cond = simplify_bool_cond(&negate_cond(&cond));
                    // Absorb preceding short-circuit `if (p_cond) goto b_start|c_start` blocks
                    // (and 2-block `&&` clauses `if (!c1) goto cur; if (c2) goto b_start`)
                    // into the same boolean condition (`A || B || C`, `(A && B) || (C && D)`, etc.).
                    if !kotlin_ok {
                        while blocks.len() >= 2
                            && let Some(cur_last) = blocks.last()
                            && cur_last.stmts.is_empty()
                        {
                            let cur_start = cur_last.start;
                            let prev_idx = blocks.len() - 2;
                            // Case 1: 2-block `&&` clause `(c1 && c2) || expr_cond` where
                            // `blocks[prev_idx - 1]` jumps to `cur_start` and `blocks[prev_idx]`
                            // jumps to `b_start` (or `c_start`).
                            if blocks.len() >= 3
                                && blocks[prev_idx].stmts.len() == 1
                                && let Some(Stmt::IfBranch {
                                    cond: c2,
                                    target: t2,
                                }) = blocks[prev_idx].stmts.first()
                                && (*t2 == b_start || *t2 == c_start)
                                && blocks[prev_idx].out_stack.len() == a_depth
                                && let Some(Stmt::IfBranch {
                                    cond: c1,
                                    target: t1,
                                }) = blocks[prev_idx - 1].stmts.last()
                                && *t1 == cur_start
                                && blocks[prev_idx - 1].out_stack.len() == a_depth
                            {
                                let to_then = *t2 == b_start;
                                let c1_s = simplify_bool_cond(&negate_cond(c1));
                                let c2_s = simplify_bool_cond(c2);
                                blocks.pop(); // drop empty intermediate block
                                blocks.pop(); // drop `c2` block
                                if let Some(b) = blocks.last_mut() {
                                    b.stmts.pop(); // remove `c1` IfBranch
                                }
                                let rhs = if expr_cond.contains(" || ") || expr_cond.contains(" && ") {
                                    format!("({expr_cond})")
                                } else {
                                    expr_cond
                                };
                                expr_cond = if to_then {
                                    format!("({c1_s} && {c2_s}) || {rhs}")
                                } else {
                                    format!("(!({c1_s} && {c2_s})) && {rhs}")
                                };
                                continue;
                            }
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
                            if let Some(prev) = blocks.last_mut() {
                                prev.stmts.pop(); // remove absorbed IfBranch
                            }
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
                    if let Some(a_blk) = blocks.last_mut() {
                        let res_ty = then_ty.or(else_ty);
                        st.push((format!("({expr_cond} ? {then_v} : {else_v})"), res_ty));
                        a_blk.fallthrough = Some(start);
                        Some(st)
                    } else {
                        None
                    }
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
                0x01 => stack.push(("null".into(), None)),
                0x02 => stack.push(("-1".into(), Some("int".into()))),
                0x03 => stack.push(("0".into(), Some("int".into()))),
                0x04 => stack.push(("1".into(), Some("int".into()))),
                0x05 => stack.push(("2".into(), Some("int".into()))),
                0x06 => stack.push(("3".into(), Some("int".into()))),
                0x07 => stack.push(("4".into(), Some("int".into()))),
                0x08 => stack.push(("5".into(), Some("int".into()))),
                0x09 => stack.push(("0L".into(), Some("long".into()))),
                0x0a => stack.push(("1L".into(), Some("long".into()))),
                0x0b => stack.push(("0.0f".into(), Some("float".into()))),
                0x0c => stack.push(("1.0f".into(), Some("float".into()))),
                0x0d => stack.push(("2.0f".into(), Some("float".into()))),
                0x0e => stack.push(("0.0".into(), Some("double".into()))),
                0x0f => stack.push(("1.0".into(), Some("double".into()))),
                0x10 | 0x11 => {
                    if let Operand::Int(v) = insn.operand {
                        stack.push((v.to_string(), Some("int".into())));
                    }
                }
                0x12..=0x14 => {
                    if let Operand::Cp(idx) = insn.operand {
                        let cty = match cf.constant_pool.get(idx as usize) {
                            Some(CpEntry::Integer(_)) => Some("int".into()),
                            Some(CpEntry::Float(_)) => Some("float".into()),
                            Some(CpEntry::Long(_)) => Some("long".into()),
                            Some(CpEntry::Double(_)) => Some("double".into()),
                            Some(CpEntry::String(_)) => Some("String".into()),
                            Some(CpEntry::Class(_)) => Some("Class<?>".into()),
                            _ => None,
                        };
                        stack.push((cf.format_cp_literal(idx), cty));
                    }
                }
                0x15..=0x2d => {
                    let slot = if insn.opcode <= 0x19 {
                        match insn.operand {
                            Operand::Local(s) => s,
                            _ => 0,
                        }
                    } else {
                        ((insn.opcode - 0x1a) % 4) as u16
                    };
                    let (lname, lty) = if let Some(e) = lvt_at(slot, insn.pc) {
                        (e.name.clone(), lvt_type_at(slot, insn.pc))
                    } else if let Some(an) = active_names.get(&slot) {
                        (an.clone(), active_types.get(&slot).cloned())
                    } else {
                        (
                            local_name_at(slot, insn.pc, lvt, slot_names),
                            slot_types.get(&slot).cloned(),
                        )
                    };
                    stack.push((lname, lty));
                }
                0x2e..=0x35 => {
                    let idx_e = pop_e(&mut stack);
                    let (arr_e, arr_ty) = pop_s(&mut stack);
                    let elem_ty = match insn.opcode {
                        0x2e => Some("int".into()),
                        0x2f => Some("long".into()),
                        0x30 => Some("float".into()),
                        0x31 => Some("double".into()),
                        0x32 => arr_ty
                            .as_deref()
                            .and_then(|t| t.strip_suffix("[]"))
                            .map(str::to_string),
                        0x33 => {
                            if arr_ty.as_deref() == Some("boolean[]") {
                                Some("boolean".into())
                            } else {
                                Some("byte".into())
                            }
                        }
                        0x34 => Some("char".into()),
                        _ => Some("short".into()),
                    };
                    stack.push((format!("{arr_e}[{idx_e}]"), elem_ty));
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
                    let (val_raw, val_ty) = pop_s(&mut stack);
                    let val = strip_outer_parens(&val_raw);
                    let store_end_pc = slice
                        .get(j + 1)
                        .map(|n| n.pc)
                        .or(next_block_pc)
                        .unwrap_or(insn.pc + 2);
                    let (name, ty_owned) = if let Some(e) = lvt_at(slot, store_end_pc) {
                        let ty = lvt_type_at(slot, store_end_pc)
                            .unwrap_or_else(|| inferred_ty.to_string());
                        (e.name.clone(), ty)
                    } else {
                        let inferred_final = if inferred_ty == "Object" {
                            val_ty
                                .as_deref()
                                .filter(|t| *t != "void" && *t != "null")
                                .unwrap_or("Object")
                                .to_string()
                        } else if inferred_ty == "int"
                            && let Some(vt) = val_ty.as_deref()
                            && matches!(vt, "boolean" | "byte" | "char" | "short")
                        {
                            vt.to_string()
                        } else {
                            inferred_ty.to_string()
                        };
                        // Reuse the slot's active synthetic variable only when its type matches
                        // (so loop accumulators like `n2 = n2 + n3` stay one variable while a
                        // reused slot holding a different type gets its own clean declaration).
                        let reuse_existing = active_names.get(&slot).and_then(|an| {
                            let same_ty = active_types
                                .get(&slot)
                                .is_some_and(|at| at == &inferred_final);
                            if same_ty && !lvt.iter().any(|e| e.name == *an) {
                                Some(an.clone())
                            } else {
                                None
                            }
                        });
                        let nm = if let Some(existing) = reuse_existing {
                            existing
                        } else {
                            let tname = type_based_var_name(&inferred_final, &used_names);
                            used_names.insert(tname.clone());
                            tname
                        };
                        (nm, inferred_final)
                    };
                    active_names.insert(slot, name.clone());
                    active_types.insert(slot, ty_owned.clone());
                    all_var_types.entry(name.clone()).or_insert_with(|| ty_owned.clone());
                    let val = coerce_java_arg(&val, &ty_owned);
                    if declared_names.insert(name.clone()) {
                        if ty_owned == "Object" && val == "null" {
                            null_object_vars.insert(name.clone());
                        }
                        stmts.push(Stmt::Line(format!("{ty_owned} {name} = {val};")));
                    } else if let Some(rhs) = val.strip_prefix(&format!("{name} + ")) {
                        stmts.push(Stmt::Line(format!("{name} += {rhs};")));
                    } else if let Some(rhs) = val.strip_prefix(&format!("{name} - ")) {
                        stmts.push(Stmt::Line(format!("{name} -= {rhs};")));
                    } else {
                        stmts.push(Stmt::Line(format!("{name} = {val};")));
                    }
                }
                0x4f..=0x56 => {
                    let val = strip_outer_parens(&pop_e(&mut stack));
                    let idx_e = pop_e(&mut stack);
                    let arr_e = pop_e(&mut stack);
                    // Fold inline array initializer: `new T[N]; dup; iconst_0; v0; *astore; dup; iconst_1; v1; *astore ...`
                    if arr_e.starts_with("new ")
                        && (arr_e.ends_with(']') || arr_e.ends_with('}'))
                        && stack.last().is_some_and(|(s, _)| s == &arr_e)
                        && idx_e.parse::<usize>().is_ok()
                    {
                        let elem = if insn.opcode == 0x55 {
                            coerce_java_arg(&val, "char")
                        } else if insn.opcode == 0x54 && arr_e.starts_with("new boolean[") {
                            coerce_java_arg(&val, "boolean")
                        } else {
                            val
                        };
                        let updated = if arr_e.ends_with(']')
                            && let Some(br) = arr_e.rfind('[')
                        {
                            format!("{}[]{{{elem}}}", &arr_e[..br])
                        } else {
                            format!("{}, {elem}}}", &arr_e[..arr_e.len() - 1])
                        };
                        if let Some((top, _)) = stack.last_mut() {
                            *top = updated;
                        }
                    } else {
                        let elem = if insn.opcode == 0x55 {
                            coerce_java_arg(&val, "char")
                        } else {
                            val
                        };
                        let lhs = format!("{arr_e}[{idx_e}]");
                        if elem == format!("{lhs} + 1") {
                            stmts.push(Stmt::Line(format!("{lhs}++;")));
                        } else if elem == format!("{lhs} - 1") {
                            stmts.push(Stmt::Line(format!("{lhs}--;")));
                        } else if let Some(rhs) = elem.strip_prefix(&format!("{lhs} + ")) {
                            stmts.push(Stmt::Line(format!("{lhs} += {rhs};")));
                        } else {
                            stmts.push(Stmt::Line(format!("{lhs} = {elem};")));
                        }
                    }
                }
                0x57 => {
                    // pop: if it looks like a call with side effects, keep it as a statement
                    let v = pop_e(&mut stack);
                    if v.contains('(') {
                        stmts.push(Stmt::Line(format!("{v};")));
                    }
                }
                0x58 => {
                    let v = pop_e(&mut stack);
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
                    if let Some(b) = stack.last().cloned() {
                        if stack.len() >= 2 {
                            let pos = stack.len() - 2;
                            stack.insert(pos, b);
                        } else {
                            stack.push(b);
                        }
                    }
                }
                0x5b => {
                    // dup_x2: [..., a, b, c] -> [..., c, a, b, c]
                    if let Some(c) = stack.last().cloned() {
                        if stack.len() >= 3 {
                            let pos = stack.len() - 3;
                            stack.insert(pos, c);
                        } else {
                            stack.push(c);
                        }
                    }
                }
                0x5c => {
                    // dup2: duplicate top 2 category-1 items (e.g. `arr[i]++`), or top 1 if long/double
                    let is_cat2 = stack.last().is_some_and(|(s, ty)| {
                        matches!(ty.as_deref(), Some("long" | "double"))
                            || s.ends_with('L')
                            || s.starts_with("(long)")
                            || s.starts_with("(double)")
                    });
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
                // Binary arithmetic & bitwise (with constant folding for obfuscated integer expressions)
                0x60..=0x73 | 0x78..=0x83 => {
                    let b = pop_e(&mut stack);
                    let a = pop_e(&mut stack);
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
                    let is_long = matches!(
                        insn.opcode,
                        0x61 | 0x65 | 0x69 | 0x6d | 0x71 | 0x79 | 0x7b | 0x7d | 0x7f | 0x81 | 0x83
                    );
                    let res_ty = if is_long {
                        "long"
                    } else if matches!(insn.opcode, 0x62 | 0x66 | 0x6a | 0x6e | 0x72) {
                        "float"
                    } else if matches!(insn.opcode, 0x63 | 0x67 | 0x6b | 0x6f | 0x73) {
                        "double"
                    } else {
                        "int"
                    };
                    if let Some(folded) = fold_const_binop(&a, op, &b, is_long) {
                        stack.push((folded, Some(res_ty.into())));
                    } else {
                        stack.push((format!("({a} {op} {b})"), Some(res_ty.into())));
                    }
                }
                0x74..=0x77 => {
                    let (a, a_ty) = pop_s(&mut stack);
                    if insn.opcode == 0x74
                        && let Ok(n) = strip_outer_parens(&a).parse::<i32>()
                    {
                        stack.push((n.wrapping_neg().to_string(), Some("int".into())));
                    } else if insn.opcode == 0x75
                        && let Some(s) = strip_outer_parens(&a).strip_suffix('L')
                        && let Ok(n) = s.parse::<i64>()
                    {
                        stack.push((format!("{}L", n.wrapping_neg()), Some("long".into())));
                    } else {
                        stack.push((format!("-{a}"), a_ty));
                    }
                }
                0x84 => {
                    if let Operand::Iinc(slot, delta) = insn.operand {
                        let name = lvt_at(slot, insn.pc)
                            .map(|e| e.name.clone())
                            .or_else(|| active_names.get(&slot).cloned())
                            .unwrap_or_else(|| local_name_at(slot, insn.pc, lvt, slot_names));
                        if (delta == 1 || delta == -1)
                            && let Some((top, _)) = stack.last_mut()
                            && strip_outer_parens(top) == name
                        {
                            *top = if delta == 1 {
                                format!("{name}++")
                            } else {
                                format!("{name}--")
                            };
                        } else {
                            let line = match delta {
                                1 => format!("{name}++;"),
                                -1 => format!("{name}--;"),
                                d if d > 0 => format!("{name} += {d};"),
                                d => format!("{name} -= {};", -d),
                            };
                            stmts.push(Stmt::Line(line));
                        }
                    }
                }
                0x85..=0x93 => {
                    let a = pop_e(&mut stack);
                    let ty = match insn.opcode {
                        0x85 | 0x8c | 0x8f => "long",
                        0x86 | 0x89 | 0x90 => "float",
                        0x87 | 0x8a | 0x8d => "double",
                        0x88 | 0x8b | 0x8e => "int",
                        0x91 => "byte",
                        0x92 => "char",
                        _ => "short",
                    };
                    stack.push((format!("({ty}) {a}"), Some(ty.into())));
                }
                // lcmp / fcmpl / fcmpg / dcmpl / dcmpg fused with following ifXX
                0x94..=0x98 => {
                    let b = pop_e(&mut stack);
                    let a = pop_e(&mut stack);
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
                    stack.push((format!("Long.compare({a}, {b})"), Some("int".into())));
                }
                // Single-operand branches against 0
                0x99..=0x9e => {
                    let (a, a_ty) = pop_s(&mut stack);
                    let cmp = match insn.opcode {
                        0x99 => "==",
                        0x9a => "!=",
                        0x9b => "<",
                        0x9c => ">=",
                        0x9d => ">",
                        _ => "<=",
                    };
                    if let Operand::Branch(target) = insn.operand {
                        let cond = if a_ty.as_deref() == Some("boolean") && insn.opcode == 0x99 {
                            negate_cond(&strip_outer_parens(&a))
                        } else if a_ty.as_deref() == Some("boolean") && insn.opcode == 0x9a {
                            strip_outer_parens(&a)
                        } else {
                            format!("{a} {cmp} 0")
                        };
                        stmts.push(Stmt::IfBranch { cond, target });
                    }
                }
                // Two-operand branches
                0x9f..=0xa6 => {
                    let b = pop_e(&mut stack);
                    let a = pop_e(&mut stack);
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
                    let expr = pop_e(&mut stack);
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
                    let expr = pop_e(&mut stack);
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
                    let v = strip_outer_parens(&pop_e(&mut stack));
                    let v = if insn.opcode == 0xac {
                        let rty = parse_method_descriptor(&m.descriptor).1;
                        coerce_java_arg(&v, &rty)
                    } else {
                        v
                    };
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
                        && let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        let fty = Some(parse_field_type(&desc).0);
                        if owner == cf.this_class {
                            stack.push((name, fty));
                        } else {
                            stack.push((format!("{}.{name}", short_class_name(&owner)), fty));
                        }
                    }
                }
                0xb3 => {
                    // putstatic
                    let val = strip_outer_parens(&pop_e(&mut stack));
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        let fty = parse_field_type(&desc).0;
                        let val = coerce_java_arg(&val, &fty);
                        let lhs = if owner == cf.this_class {
                            name
                        } else {
                            format!("{}.{name}", short_class_name(&owner))
                        };
                        if !fold_stack_inc_dec(&mut stack, &lhs, &val) {
                            stmts.push(Stmt::Line(format_assign(&lhs, &val)));
                        }
                    }
                }
                0xb4 => {
                    // getfield
                    let raw_obj = pop_e(&mut stack);
                    let obj = wrap_receiver(&raw_obj);
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        if owner != "java/lang/Object" && null_object_vars.contains(&raw_obj) {
                            inferred_null_types
                                .entry(raw_obj)
                                .or_insert_with(|| short_class_name(&owner));
                        }
                        let fty = Some(parse_field_type(&desc).0);
                        stack.push((format!("{obj}.{name}"), fty));
                    }
                }
                0xb5 => {
                    // putfield
                    let (val_raw, val_ty) = pop_s(&mut stack);
                    let val = strip_outer_parens(&val_raw);
                    let raw_obj = pop_e(&mut stack);
                    let obj = wrap_receiver(&raw_obj);
                    if let Operand::Cp(idx) = insn.operand
                        && let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, idx)
                    {
                        if owner != "java/lang/Object" && null_object_vars.contains(&raw_obj) {
                            inferred_null_types
                                .entry(raw_obj)
                                .or_insert_with(|| short_class_name(&owner));
                        }
                        let fty = parse_field_type(&desc).0;
                        let mut val = coerce_java_arg(&val, &fty);
                        // Restore erased unchecked generic casts (e.g. `JsonHandler<?, ?>` -> `JsonHandler<Object, Object>`)
                        if owner == cf.this_class
                            && let Some(vt) = val_ty.as_deref()
                            && vt.contains('<')
                            && let Some(fgty) = cf
                                .fields
                                .iter()
                                .find(|f| f.name == name)
                                .and_then(|f| f.signature.as_deref())
                                .and_then(parse_generic_type)
                                .map(|(t, _)| t)
                            && fgty.contains('<')
                            && fgty != vt
                            && fgty.split('<').next() == vt.split('<').next()
                        {
                            val = format!("({fgty}) {val}");
                        }
                        let lhs = format!("{obj}.{name}");
                        if !fold_stack_inc_dec(&mut stack, &lhs, &val) {
                            stmts.push(Stmt::Line(format_assign(&lhs, &val)));
                        }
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
                        let (ptys, mut rty) = parse_method_descriptor(&desc);
                        let mut arg_pairs: Vec<(String, Option<String>)> = (0..ptys.len())
                            .map(|_| {
                                let (e, t) = pop_s(&mut stack);
                                (strip_outer_parens(&e), t)
                            })
                            .collect();
                        arg_pairs.reverse();
                        let args: Vec<String> = arg_pairs
                            .iter()
                            .zip(ptys.iter())
                            .map(|((a, _), pty)| coerce_java_arg(a, pty))
                            .collect();
                        // Preserve generic element type for `Arrays.asList(new T[]{...})` in stripped chunks.
                        if insn.opcode == 0xb8
                            && owner == "java/util/Arrays"
                            && name == "asList"
                            && let Some((_, Some(arg0_ty))) = arg_pairs.first()
                            && let Some(elem_ty) = arg0_ty.strip_suffix("[]")
                        {
                            rty = format!("List<{elem_ty}>");
                        }

                        if insn.opcode == 0xb8 {
                            // Inline Java 8 synthetic `access$NNN` field-accessor bridge methods
                            // (e.g. `Member.access$000(member)` -> `member.name`).
                            if name.starts_with("access$")
                                && let Some(tcf) = if owner == cf.this_class {
                                    Some(cf)
                                } else {
                                    pool.and_then(|p| p.get(owner.as_str()).copied())
                                }
                                && let Some(am) = tcf
                                    .methods
                                    .iter()
                                    .find(|am| am.name == name && am.descriptor == desc)
                                && let Some(acode) = &am.code
                            {
                                let ainsns = decode(&acode.code);
                                // Instance field getter: `aload_0; getfield F; *return`
                                if args.len() == 1
                                    && ainsns.len() == 3
                                    && ainsns[0].opcode == 0x2a
                                    && ainsns[1].opcode == 0xb4
                                    && matches!(ainsns[2].opcode, 0xac..=0xb0)
                                    && let Operand::Cp(fidx) = ainsns[1].operand
                                    && let Some((_, fname, _)) =
                                        cp_member_ref(&tcf.constant_pool, fidx)
                                {
                                    stack.push((
                                        format!("{}.{fname}", wrap_receiver(&args[0])),
                                        Some(rty),
                                    ));
                                    j += 1;
                                    continue;
                                }
                                // Static field getter: `getstatic F; *return`
                                if args.is_empty()
                                    && ainsns.len() == 2
                                    && ainsns[0].opcode == 0xb2
                                    && matches!(ainsns[1].opcode, 0xac..=0xb0)
                                    && let Operand::Cp(fidx) = ainsns[0].operand
                                    && let Some((fowner, fname, _)) =
                                        cp_member_ref(&tcf.constant_pool, fidx)
                                {
                                    let expr = if fowner == cf.this_class {
                                        fname
                                    } else {
                                        format!("{}.{fname}", short_class_name(&fowner))
                                    };
                                    stack.push((expr, Some(rty)));
                                    j += 1;
                                    continue;
                                }
                            }
                            // invokestatic — check if this is an obfuscated string decoder
                            // (either in the same class or a sibling class in the same JAR/project)
                            let target_cf = if owner == cf.this_class && name != m.name {
                                Some(cf)
                            } else if owner != cf.this_class {
                                pool.and_then(|p| p.get(owner.as_str()).copied())
                            } else {
                                None
                            };
                            if rty == "String"
                                && let Some(tcf) = target_cf
                                && let Some(decrypted) = super::deobf::try_eval_string_decoder(
                                    tcf,
                                    &name,
                                    &desc,
                                    &args,
                                    &cf.this_class,
                                    &m.name,
                                )
                            {
                                stack.push((decrypted, Some("String".into())));
                                j += 1;
                                continue;
                            }
                            let call = if owner == cf.this_class {
                                format!("{name}({})", args.join(", "))
                            } else {
                                format!("{}.{name}({})", short_class_name(&owner), args.join(", "))
                            };
                            if rty == "void" {
                                stmts.push(Stmt::Line(format!("{call};")));
                            } else {
                                stack.push((call, Some(rty)));
                            }
                        } else {
                            let recv = pop_e(&mut stack);
                            if insn.opcode == 0xb7 && name == "<init>" {
                                // Collapse `new Foo` + `dup` + `<init>` -> `new Foo(args)`
                                if let Some(new_cls) = recv.strip_prefix("/*new*/") {
                                    // Pop the duplicated `/*new*/Cls` if present on top of stack
                                    if stack.last().is_some_and(|(s, _)| s == &recv) {
                                        stack.pop();
                                        let short_cls = short_class_name(new_cls);
                                        if let Some(anon_cf) =
                                            pool.and_then(|p| p.get(new_cls).copied())
                                            && is_anonymous_class(anon_cf)
                                            && let Some(inlined) =
                                                format_anonymous_class(anon_cf, &args, pool)
                                        {
                                            let anon_ty = anon_cf
                                                .interfaces
                                                .first()
                                                .or(anon_cf.super_class.as_ref())
                                                .map(|s| short_class_name(s))
                                                .unwrap_or(short_cls);
                                            stack.push((inlined, Some(anon_ty)));
                                        } else {
                                            // Strip trailing synthetic `null` marker arg added by javac for private nested-class bridge ctors.
                                            let ctor_args: Vec<&str> = if args.last().map(String::as_str) == Some("null")
                                                && ptys.last().is_some_and(|t| {
                                                    t.rsplit_once('.').is_some_and(|(_, s)| {
                                                        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
                                                    })
                                                })
                                            {
                                                args[..args.len() - 1].iter().map(String::as_str).collect()
                                            } else {
                                                args.iter().map(String::as_str).collect()
                                            };
                                            let is_generic_cls = (new_cls == cf.this_class
                                                && cf.signature.as_deref().is_some_and(|s| s.starts_with('<')))
                                                || pool
                                                    .and_then(|p| p.get(new_cls).copied())
                                                    .is_some_and(|ncf| {
                                                        ncf.signature
                                                            .as_deref()
                                                            .is_some_and(|s| s.starts_with('<'))
                                                    });
                                            let diamond = if is_generic_cls { "<>" } else { "" };
                                            stack.push((
                                                format!("new {short_cls}{diamond}({})", ctor_args.join(", ")),
                                                Some(short_cls),
                                            ));
                                        }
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
                                    } else if owner != "java/lang/Enum"
                                        && (!args.is_empty() || owner != "java/lang/Object")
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
                                // Collapse auto-unboxing (`n.intValue()` -> `n`) on plain local/field receivers
                                // (keep explicit casts like `((Boolean) o).booleanValue()` untouched).
                                if args.is_empty()
                                    && is_unbox_call(&owner, &name)
                                    && is_plain_ident(&recv)
                                {
                                    stack.push((recv, Some(rty)));
                                } else if owner == "java/lang/StringBuilder"
                                    && name == "toString"
                                    && args.is_empty()
                                    && let Some(concat) = collapse_string_builder(&recv)
                                {
                                    stack.push((concat, Some("String".into())));
                                } else {
                                    if owner != "java/lang/Object"
                                        && null_object_vars.contains(&recv)
                                    {
                                        inferred_null_types
                                            .entry(recv.clone())
                                            .or_insert_with(|| short_class_name(&owner));
                                    }
                                    let recv_w = wrap_receiver(&recv);
                                    let call = if insn.opcode == 0xb7
                                        && recv == "this"
                                        && cf.super_class.as_deref() == Some(owner.as_str())
                                    {
                                        format!("super.{name}({})", args.join(", "))
                                    } else {
                                        format!("{recv_w}.{name}({})", args.join(", "))
                                    };
                                    if rty == "void" {
                                        stmts.push(Stmt::Line(format!("{call};")));
                                    } else {
                                        stack.push((call, Some(rty)));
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
                            .map(|_| strip_outer_parens(&pop_e(&mut stack)))
                            .collect();
                        args.reverse();
                        let expr = format_invokedynamic(cf, *bsm_idx, name, &args, &ptys);
                        if rty == "void" {
                            stmts.push(Stmt::Line(format!("{expr};")));
                        } else {
                            stack.push((expr, Some(rty)));
                        }
                    }
                }
                0xbb => {
                    // new
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push((format!("/*new*/{cls}"), Some(short_class_name(&cls))));
                    }
                }
                0xbc => {
                    let count = strip_outer_parens(&pop_e(&mut stack));
                    if let Operand::NewArray(atype) = insn.operand {
                        let ty = newarray_type_name(atype);
                        stack.push((format!("new {ty}[{count}]"), Some(format!("{ty}[]"))));
                    }
                }
                0xbd => {
                    let count = strip_outer_parens(&pop_e(&mut stack));
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        let short = short_class_name(&cls);
                        stack.push((format!("new {short}[{count}]"), Some(format!("{short}[]"))));
                    }
                }
                0xbe => {
                    let arr = wrap_receiver(&pop_e(&mut stack));
                    stack.push((format!("{arr}.length"), Some("int".into())));
                }
                0xbf => {
                    let ex = strip_outer_parens(&pop_e(&mut stack));
                    stmts.push(Stmt::Throw(ex));
                    ends_uncond = true;
                }
                0xc0 => {
                    let val = pop_e(&mut stack);
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        let short = short_class_name(&cls);
                        stack.push((format!("({short}) {val}"), Some(short)));
                    }
                }
                0xc1 => {
                    let val = pop_e(&mut stack);
                    if let Operand::Cp(idx) = insn.operand {
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        stack.push((
                            format!("({val} instanceof {})", short_class_name(&cls)),
                            Some("boolean".into()),
                        ));
                    }
                }
                0xc2 => {
                    let obj = pop_e(&mut stack);
                    stmts.push(Stmt::Line(format!("/* monitorenter({obj}) */")));
                }
                0xc3 => {
                    let obj = pop_e(&mut stack);
                    stmts.push(Stmt::Line(format!("/* monitorexit({obj}) */")));
                }
                0xc5 => {
                    if let Operand::MultiANewArray(idx, dims) = insn.operand {
                        let mut ds: Vec<String> = (0..dims)
                            .map(|_| strip_outer_parens(&pop_e(&mut stack)))
                            .collect();
                        ds.reverse();
                        let cls = cp_class(&cf.constant_pool, idx).unwrap_or_else(|| "Object".into());
                        let full = short_class_name(&cls);
                        let base = full.trim_end_matches("[]").to_string();
                        let brackets: String = ds.iter().map(|d| format!("[{d}]")).collect();
                        stack.push((format!("new {base}{brackets}"), Some(full)));
                    }
                }
                0xc6 => {
                    let a = pop_e(&mut stack);
                    if let Operand::Branch(target) = insn.operand {
                        stmts.push(Stmt::IfBranch {
                            cond: format!("{a} == null"),
                            target,
                        });
                    }
                }
                0xc7 => {
                    let a = pop_e(&mut stack);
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

    // Backpatch `Object x = null;` declarations whose static type was revealed by a member access.
    if !inferred_null_types.is_empty() {
        for b in &mut blocks {
            for st in &mut b.stmts {
                if let Stmt::Line(line) = st
                    && let Some(rest) = line.strip_prefix("Object ")
                    && let Some(vname_s) = rest.strip_suffix(" = null;")
                    && let Some(ty) = inferred_null_types.get(vname_s)
                {
                    let vname = vname_s.to_string();
                    *line = format!("{ty} {vname} = null;");
                    all_var_types.insert(vname, ty.clone());
                }
            }
        }
    }

    // 3. Structure basic blocks into readable Java statements (if/else, while, switch, try/catch).
    let lines = structure_blocks(&blocks, code_ex, &param_names, &all_var_types);
    if let Some(p) = pool {
        fold_enum_switch_maps(lines, p)
    } else {
        lines
    }
}

fn format_invokedynamic(
    cf: &ClassFile,
    bsm_idx: u16,
    name: &str,
    args: &[String],
    ptys: &[String],
) -> String {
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
                        let pty = ptys.get(arg_i).map(String::as_str).unwrap_or("Object");
                        let coerced = coerce_java_arg(a, pty);
                        parts.push(coerced);
                        arg_i += 1;
                    }
                } else {
                    lit.push(ch);
                }
            }
            if !lit.is_empty() {
                parts.push(quote_java_string(&lit));
            }
            if parts.len() == 1 {
                let is_str = parts[0].starts_with('"')
                    || ptys.first().map(String::as_str) == Some("String");
                return if is_str {
                    parts[0].clone()
                } else {
                    format!("String.valueOf({})", parts[0])
                };
            }
            if !parts.is_empty() {
                let wrapped: Vec<String> = parts
                    .into_iter()
                    .map(|p| {
                        if !p.starts_with('"')
                            && (p.contains(" ? ")
                                || p.contains(" == ")
                                || p.contains(" != ")
                                || p.contains(" && ")
                                || p.contains(" || "))
                        {
                            format!("({p})")
                        } else {
                            p
                        }
                    })
                    .collect();
                return wrapped.join(" + ");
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
                let lbody = decompile_body(cf, lm, &linsns, &mut lnames, &mut ltypes, &pslots, None);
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

fn structure_blocks(
    blocks: &[BasicBlock],
    ex_table: &[super::ExceptionEntry],
    param_names: &HashSet<String>,
    var_types: &HashMap<String, String>,
) -> Vec<String> {
    let pc_to_idx: BTreeMap<u32, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();

    // Determine which block starts are jumped to as labels if not structured away.
    let mut out: Vec<String> = Vec::new();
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
        // Stop if the method already ended with a top-level unconditional `return`/`throw`
        // (remaining unemitted blocks were already inlined into earlier conditional returns).
        if out
            .last()
            .is_some_and(|l| l.starts_with("return ") || l == "return;" || l.starts_with("throw "))
        {
            break;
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
    let scoped = fix_java_local_scopes(out, param_names, var_types);
    // Two passes so `while -> for` runs first and array `for`-each / nested loops fold cleanly on pass 2.
    let pass1 = lower_java_lines(scoped);
    let pass2 = lower_java_lines(pass1);
    fix_java_local_scopes(pass2, param_names, var_types)
}

/// Repair brace-scoped local variable declarations: when linear block emission declared
/// a local inside an earlier `{ ... }` block (e.g. a loop body) and a later block outside
/// that scope reuses the variable with `name = expr;`, restore its type declaration.
fn fix_java_local_scopes(
    lines: Vec<String>,
    param_names: &HashSet<String>,
    var_types: &HashMap<String, String>,
) -> Vec<String> {
    let mut scopes: Vec<HashSet<String>> = vec![param_names.clone()];
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let t = line.trim();
        let indent = &line[..line.len() - t.len()];
        if t.starts_with('}') && scopes.len() > 1 {
            scopes.pop();
        }
        let in_scope = |name: &str, sc: &[HashSet<String>]| sc.iter().any(|s| s.contains(name));
        let mut emitted = line.clone();
        if !t.ends_with('{')
            && let Some(no_semi) = t.strip_suffix(';')
            && let Some((lhs, rhs)) = no_semi.split_once(" = ")
        {
            let lhs_t = lhs.trim();
            if is_plain_ident(lhs_t) {
                if !in_scope(lhs_t, &scopes)
                    && let Some(ty) = var_types.get(lhs_t)
                {
                    emitted = format!("{indent}{ty} {lhs_t} = {rhs};");
                    if let Some(cur) = scopes.last_mut() {
                        cur.insert(lhs_t.to_string());
                    }
                }
            } else if let Some(vname) = lhs_t.split_whitespace().last()
                && is_plain_ident(vname)
                && !lhs_t.contains('.')
                && !lhs_t.contains('[')
                && let Some(cur) = scopes.last_mut()
            {
                cur.insert(vname.to_string());
            }
        }
        out.push(emitted);
        if t.ends_with('{') {
            let mut inner = HashSet::new();
            // Register variables declared in `for (T v = ...)` / `for (T v : ...)` / `catch (T e)`
            if let Some(rest) = t.strip_prefix("for (") {
                let head = rest.split([';', ':']).next().unwrap_or("");
                if let Some((lhs, _)) = head.split_once(" = ") {
                    if let Some(v) = lhs.split_whitespace().last()
                        && is_plain_ident(v)
                    {
                        inner.insert(v.to_string());
                    }
                } else if let Some(v) = head.split_whitespace().last()
                    && is_plain_ident(v)
                {
                    inner.insert(v.to_string());
                }
            } else if let Some(pos) = t.find("catch (")
                && let Some(end) = t[pos + 7..].find(')')
            {
                let decl = &t[pos + 7..pos + 7 + end];
                if let Some(v) = decl.split_whitespace().last()
                    && is_plain_ident(v)
                {
                    inner.insert(v.to_string());
                }
            }
            scopes.push(inner);
        }
    }
    out
}

/// Post-pass lowerings on structured Java lines:
/// - `Object lockVar = LOCK; /* monitorenter(LOCK) */ try { BODY /* monitorexit(lockVar) */ } finally { /* monitorexit(lockVar) */ }` -> `synchronized (LOCK) { BODY }`
/// - `Iterator it = xs.iterator(); while (it.hasNext()) { T x = (T) it.next(); ... }` -> `for (T x : xs)`
/// - `int i = 0; while (i < N) { ... i++; }` -> `for (int i = 0; i < N; i++)`
fn lower_java_lines(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        // -3. Invert empty `if (COND) { } else { BODY }` -> `if (!COND) { BODY }`
        if i + 2 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some(cond) = l0.strip_prefix("if (").and_then(|s| s.strip_suffix(") {"))
                && l1 == "} else {"
            {
                let close_if = format!("{indent}}}");
                if let Some(rel_end) = lines[i + 2..].iter().position(|l| l == &close_if) {
                    let end_idx = i + 2 + rel_end;
                    out.push(format!("{indent}if ({}) {{", negate_cond(cond)));
                    out.extend(lines[i + 2..=end_idx].iter().cloned());
                    i = end_idx + 1;
                    continue;
                }
            }
        }

        // -2. 2-stage `switch (str)` (javac hashCode + equals + int switch):
        //     `T s = expr; int idx = -1; switch (s.hashCode()) { case H: if (s.equals("foo")) { idx = 0; } break; ... } switch (idx) { case 0: ... }`
        if i + 4 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let l2 = lines[i + 2].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some((lhs0, orig_expr)) =
                l0.strip_suffix(';').and_then(|s| s.split_once(" = "))
                && let Some(svar) = lhs0.split_whitespace().last()
                && let Some(idx_var) = l1
                    .strip_prefix("int ")
                    .and_then(|s| s.strip_suffix(" = -1;"))
                && l2 == format!("switch ({svar}.hashCode()) {{")
            {
                let close_sw = format!("{indent}}}");
                if let Some(rel_end1) = lines[i + 3..].iter().position(|l| l == &close_sw) {
                    let end1 = i + 3 + rel_end1;
                    let sw2_hdr = format!("{indent}switch ({idx_var}) {{");
                    if end1 + 1 < lines.len()
                        && lines[end1 + 1] == sw2_hdr
                        && let Some(rel_end2) =
                            lines[end1 + 2..].iter().position(|l| l == &close_sw)
                    {
                        let end2 = end1 + 2 + rel_end2;
                        let mut idx_to_str: BTreeMap<i32, Vec<String>> = BTreeMap::new();
                        let eq_pat = format!("if ({svar}.equals(\"");
                        let assign_pat = format!("{idx_var} = ");
                        let mut k = i + 3;
                        while k < end1 {
                            let lt = lines[k].trim();
                            if let Some(rest) = lt.strip_prefix(&eq_pat)
                                && let Some(str_lit_end) = rest.find("\")) {")
                            {
                                let lit = format!("\"{}\"", &rest[..str_lit_end]);
                                if k + 1 < end1
                                    && let Some(num_s) = lines[k + 1]
                                        .trim()
                                        .strip_prefix(&assign_pat)
                                        .and_then(|s| s.strip_suffix(';'))
                                    && let Ok(num) = num_s.parse::<i32>()
                                {
                                    idx_to_str.entry(num).or_default().push(lit);
                                }
                            }
                            k += 1;
                        }
                        if !idx_to_str.is_empty() {
                            out.push(format!("{indent}switch ({orig_expr}) {{"));
                            for ln in &lines[end1 + 2..end2] {
                                let lt = ln.trim();
                                let ln_ind = &ln[..ln.len() - lt.len()];
                                if let Some(num_s) =
                                    lt.strip_prefix("case ").and_then(|s| s.strip_suffix(':'))
                                    && let Ok(num) = num_s.parse::<i32>()
                                    && let Some(lits) = idx_to_str.get(&num)
                                {
                                    for lit in lits {
                                        out.push(format!("{ln_ind}case {lit}:"));
                                    }
                                    continue;
                                }
                                out.push(ln.clone());
                            }
                            out.push(close_sw);
                            i = end2 + 1;
                            continue;
                        }
                    }
                }
            }
        }

        // -1.5. Array `for (T x : arrExpr)` (javac array for-each lowering):
        //       `T[] arr = arrExpr; int len = arr.length; for (int idx = 0; idx < len; idx++) { T x = arr[idx]; ... }`
        if i + 4 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let l2 = lines[i + 2].trim();
            let l3 = lines[i + 3].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if let Some((lhs0, arr_init)) = l0.strip_suffix(';').and_then(|s| s.split_once(" = "))
                && lhs0.contains("[] ")
                && let Some(arr_var) = lhs0.split_whitespace().last()
                && let Some(len_var) = l1
                    .strip_prefix("int ")
                    .and_then(|s| s.strip_suffix(&format!(" = {arr_var}.length;")))
                && let Some(rest_for) = l2.strip_prefix("for (int ")
                && let Some((idx_var, for_tail)) = rest_for.split_once(" = 0; ")
                && for_tail == format!("{idx_var} < {len_var}; {idx_var}++) {{")
                && let Some(elem_decl) = l3.strip_suffix(&format!(" = {arr_var}[{idx_var}];"))
            {
                let close_for = format!("{indent}}}");
                if let Some(rel_end) = lines[i + 4..].iter().position(|l| l == &close_for) {
                    let end_idx = i + 4 + rel_end;
                    let used_in_body = lines[i + 4..end_idx].iter().any(|l| {
                        contains_ident(l, arr_var)
                            || contains_ident(l, idx_var)
                            || contains_ident(l, len_var)
                    });
                    if !used_in_body {
                        out.push(format!("{indent}for ({elem_decl} : {arr_init}) {{"));
                        out.extend(lines[i + 4..=end_idx].iter().cloned());
                        i = end_idx + 1;
                        continue;
                    }
                }
            }
        }

        // -1. `try (Type res = init) { BODY }` (javac try-with-resources lowering):
        //     `Type res = init;`
        //     `try { BODY; res.close(); [return X;] } catch (Throwable t1) { }`
        //     `try { res.close(); } catch (Throwable t2) { t1.addSuppressed(t2); } throw t1;`
        if i + 5 < lines.len() {
            let l0 = lines[i].trim();
            let l1 = lines[i + 1].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if l1 == "try {"
                && let Some(decl_no_semi) = l0.strip_suffix(';')
                && let Some((lhs, _rhs)) = decl_no_semi.split_once(" = ")
                && let Some(res_var) = lhs.split_whitespace().last()
                && lhs.split_whitespace().count() >= 2
            {
                let catch_prefix = format!("{indent}}} catch (Throwable ");
                if let Some(rel_catch) = lines[i + 2..].iter().position(|l| l.starts_with(&catch_prefix)) {
                    let catch_idx = i + 2 + rel_catch;
                    if let Some(ex1) = lines[catch_idx]
                        .strip_prefix(&catch_prefix)
                        .and_then(|s| s.strip_suffix(") {"))
                    {
                        let throw_line = format!("{indent}throw {ex1};");
                        let close_stmt = format!("{res_var}.close();");
                        let suppressed_pat = format!("{ex1}.addSuppressed(");
                        if let Some(rel_throw) = lines[catch_idx + 1..].iter().position(|l| l == &throw_line) {
                            let throw_idx = catch_idx + 1 + rel_throw;
                            let has_suppressed = lines[catch_idx + 1..throw_idx]
                                .iter()
                                .any(|l| l.contains(&suppressed_pat));
                            if has_suppressed {
                                out.push(format!("{indent}try ({decl_no_semi}) {{"));
                                let mut body: Vec<String> = lines[i + 2..catch_idx]
                                    .iter()
                                    .filter(|l| l.trim() != close_stmt)
                                    .cloned()
                                    .collect();
                                // Simplify `Type tmp = EXPR; return tmp;` -> `return EXPR;`
                                if body.len() >= 2
                                    && let Some(ret_var) = body
                                        .last()
                                        .and_then(|l| l.trim().strip_prefix("return "))
                                        .and_then(|s| s.strip_suffix(';'))
                                {
                                    let prev_t = body[body.len() - 2].trim().to_string();
                                    let prev_ind = &body[body.len() - 2]
                                        [..body[body.len() - 2].len() - prev_t.len()];
                                    if let Some((plhs, prhs)) =
                                        prev_t.strip_suffix(';').and_then(|s| s.split_once(" = "))
                                        && plhs.split_whitespace().last() == Some(ret_var)
                                    {
                                        let ret_line = format!("{prev_ind}return {prhs};");
                                        body.pop();
                                        body.pop();
                                        body.push(ret_line);
                                    }
                                }
                                out.extend(body);
                                out.push(format!("{indent}}}"));
                                i = throw_idx + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 0.5. Fold `while (true) { if (COND) break; ... }` -> `while (!COND) { ... }`
        if i + 2 < lines.len() {
            let l0 = lines[i].trim();
            let indent = &lines[i][..lines[i].len() - l0.len()];
            if l0 == "while (true) {" {
                let close_line = format!("{indent}}}");
                if let Some(rel_close) = lines[i + 1..].iter().position(|l| l == &close_line) {
                    let close_idx = i + 1 + rel_close;
                    let first_t = lines[i + 1].trim();
                    let folded_cond = if let Some(c) = first_t
                        .strip_prefix("if (")
                        .and_then(|s| s.strip_suffix(") break;"))
                    {
                        Some((negate_cond(c), i + 2))
                    } else if i + 3 < close_idx
                        && let Some(c) = first_t
                            .strip_prefix("if (")
                            .and_then(|s| s.strip_suffix(") {"))
                        && lines[i + 2].trim() == "break;"
                        && lines[i + 3].trim() == "}"
                    {
                        Some((negate_cond(c), i + 4))
                    } else {
                        None
                    };
                    if let Some((wcond, body_start)) = folded_cond {
                        out.push(format!("{indent}while ({wcond}) {{"));
                        out.extend(lines[body_start..=close_idx].iter().cloned());
                        i = close_idx + 1;
                        continue;
                    }
                }
            }
        }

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
                            let used_after = lines[close_idx + 1..]
                                .iter()
                                .any(|l| contains_ident(l, var));
                            let body_has_continue = {
                                let mut nested = 0usize;
                                let mut found = false;
                                for bl in &lines[i + 2..close_idx - 1] {
                                    let bt = bl.trim();
                                    if bt.starts_with("for (")
                                        || bt.starts_with("while (")
                                        || bt == "do {"
                                    {
                                        nested += 1;
                                    } else if bt == "}" || bt.starts_with("} while (") {
                                        nested = nested.saturating_sub(1);
                                    } else if nested == 0
                                        && (bt == "continue;" || bt.ends_with(" continue;"))
                                    {
                                        found = true;
                                        break;
                                    }
                                }
                                found
                            };
                            if !used_after && !body_has_continue {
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
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

/// Fold `javac` synthetic enum switches (`switch (Outer$1.$SwitchMap$pkg$Enum[x.ordinal()]) { case 1: ... }`)
/// into clean `switch (x) { case RED: ... }` by reading the `$SwitchMap$` table from `<clinit>` in `pool`.
fn fold_enum_switch_maps(
    lines: Vec<String>,
    pool: &HashMap<String, &ClassFile>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let lt = lines[i].trim();
        let indent = &lines[i][..lines[i].len() - lt.len()];
        if let Some(inner) = lt.strip_prefix("switch (").and_then(|s| s.strip_suffix(") {"))
            && let Some((arr_part, idx_part)) = inner.split_once('[')
            && arr_part.contains("$SwitchMap$")
            && let Some(enum_expr) = idx_part.strip_suffix(".ordinal()]")
            && let Some(case_map) = resolve_switch_map(arr_part, pool)
        {
            let close_sw = format!("{indent}}}");
            if let Some(rel_end) = lines[i + 1..].iter().position(|l| l == &close_sw) {
                let end_idx = i + 1 + rel_end;
                out.push(format!("{indent}switch ({enum_expr}) {{"));
                for ln in &lines[i + 1..end_idx] {
                    let t = ln.trim();
                    let ln_ind = &ln[..ln.len() - t.len()];
                    if let Some(num_s) = t.strip_prefix("case ").and_then(|s| s.strip_suffix(':'))
                        && let Ok(num) = num_s.parse::<i32>()
                        && let Some(cname) = case_map.get(&num)
                    {
                        out.push(format!("{ln_ind}case {cname}:"));
                        continue;
                    }
                    out.push(ln.clone());
                }
                out.push(close_sw);
                i = end_idx + 1;
                continue;
            }
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out
}

/// Scan the synthetic switch-map helper class's `<clinit>` for `field[Enum.CONST.ordinal()] = K`.
fn resolve_switch_map(
    arr_expr: &str,
    pool: &HashMap<String, &ClassFile>,
) -> Option<BTreeMap<i32, String>> {
    let (owner_hint, field_name) = arr_expr.rsplit_once('.')?;
    let helper_cf = pool
        .iter()
        .find(|(k, _)| {
            let dot = k.replace(['/', '$'], ".");
            dot == owner_hint || dot.ends_with(&format!(".{owner_hint}"))
        })
        .map(|(_, v)| *v)?;
    let clinit = helper_cf.methods.iter().find(|m| m.name == "<clinit>")?;
    let code = clinit.code.as_ref()?;
    let insns = decode(&code.code);
    let mut map = BTreeMap::new();
    let mut in_target_field = false;
    let mut last_enum_const: Option<String> = None;
    let mut last_int: Option<i32> = None;
    for ins in &insns {
        match ins.opcode {
            0xb2 => {
                // getstatic
                if let Operand::Cp(idx) = ins.operand
                    && let Some((_, fname, _)) = cp_member_ref(&helper_cf.constant_pool, idx)
                {
                    if fname == field_name {
                        in_target_field = true;
                        last_enum_const = None;
                        last_int = None;
                    } else if in_target_field {
                        last_enum_const = Some(fname);
                    }
                }
            }
            0x02..=0x08 => last_int = Some((ins.opcode as i32) - 3),
            0x10 | 0x11 => {
                if let Operand::Int(v) = ins.operand {
                    last_int = Some(v);
                }
            }
            0x4f => {
                // iastore
                if in_target_field
                    && let (Some(cname), Some(k)) = (last_enum_const.take(), last_int.take())
                {
                    map.insert(k, cname);
                }
                in_target_field = false;
            }
            _ => {}
        }
    }
    if map.is_empty() { None } else { Some(map) }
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
            // Collect distinct handler start indices in ascending order, grouping
            // multi-catch entries that share the same handler PC.
            let mut h_grouped: BTreeMap<usize, Vec<&super::ExceptionEntry>> = BTreeMap::new();
            for h in tries {
                if let Some(&h_idx) = pc_to_idx.get(&(h.handler_pc as u32))
                    && h_idx >= handler_idx
                    && h_idx < end_idx
                    && !emitted[h_idx]
                {
                    h_grouped.entry(h_idx).or_default().push(h);
                }
            }
            let h_entries: Vec<(usize, Vec<&super::ExceptionEntry>)> = h_grouped.into_iter().collect();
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
            let try_body_start = out.len();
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
            let mut branch_ranges: Vec<(usize, usize)> = vec![(try_body_start, out.len())];
            for (pos, (h_idx, hs)) in h_entries.iter().enumerate() {
                let h_idx = *h_idx;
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
                let catch_types: Vec<String> = hs
                    .iter()
                    .filter_map(|h| h.catch_type.as_deref().map(short_class_name))
                    .collect();
                let is_finally = catch_types.is_empty();
                if !is_finally {
                    let mut deduped = Vec::new();
                    for ct in catch_types {
                        if !deduped.contains(&ct) {
                            deduped.push(ct);
                        }
                    }
                    out.push(format!("{indent}}} catch ({} {ex_name}) {{", deduped.join(" | ")));
                } else {
                    out.push(format!("{indent}}} finally {{"));
                }
                let clause_body_start = out.len();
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
                    Some(Stmt::Throw(ex)) if !is_finally => {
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
                if is_finally {
                    // Strip trailing compiler-generated `throw <ex_name>;` at the end of `finally`.
                    let throw_pat = format!("throw {ex_name};");
                    while out.len() > clause_body_start
                        && out.last().is_some_and(|l| l.trim() == throw_pat)
                    {
                        out.pop();
                    }
                    // Deduplicate identical trailing `finally` lines from the `try` and `catch` blocks.
                    let fin_lines: Vec<String> = out[clause_body_start..]
                        .iter()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                    if !fin_lines.is_empty() {
                        let mut to_remove: Vec<usize> = Vec::new();
                        for &(bs, be) in &branch_ranges {
                            let body_slice = &out[bs..be];
                            if body_slice.len() >= fin_lines.len() {
                                let tail_start = be - fin_lines.len();
                                let matches_fin = out[tail_start..be]
                                    .iter()
                                    .zip(fin_lines.iter())
                                    .all(|(a, b)| a.trim() == b);
                                if matches_fin {
                                    for idx_rm in tail_start..be {
                                        to_remove.push(idx_rm);
                                    }
                                }
                            }
                        }
                        for idx_rm in to_remove.into_iter().rev() {
                            out.remove(idx_rm);
                        }
                    }
                } else {
                    branch_ranges.push((clause_body_start, out.len()));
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
                            Some(Stmt::IfBranch { target, .. }) => *target == b.start && k >= i,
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
                        if skip_idx < end_idx { None } else { skip_goto },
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
                    // Short-circuit `&&`: consecutive single-IfBranch blocks targeting the same `target`
                    // (never absorbing a block that is itself a loop header jumped back to inside `body_start..t_idx`).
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
                        let hdr_pc = blocks[body_start].start;
                        let is_inner_loop_hdr = (body_start + 1..t_idx).any(|k| {
                            matches!(
                                blocks[k].stmts.last(),
                                Some(Stmt::Goto(g) | Stmt::IfBranch { target: g, .. }) if *g == hdr_pc
                            )
                        });
                        if is_inner_loop_hdr {
                            break;
                        }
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
                        if t_idx < end_idx { None } else { skip_goto },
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
                    if *target == hdr_pc && (i + 1 < end_idx || skip_goto != Some(hdr_pc)) {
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
                break;
            }
            Some(Stmt::Return(None)) => {
                out.push(format!("{indent}return;"));
                break;
            }
            Some(Stmt::Throw(ex)) => {
                out.push(format!("{indent}throw {ex};"));
                break;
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
    let c = strip_outer_parens(cond);
    if let Some(inner) = c.strip_suffix(" ? 1 : 0") {
        return simplify_bool_cond(inner);
    }
    if let Some(inner) = c.strip_suffix(" ? 0 : 1") {
        return negate_cond(&simplify_bool_cond(inner));
    }
    let looks_bool = |lhs: &str| -> bool {
        lhs.contains(" instanceof ")
            || lhs.contains(".equals(")
            || lhs.contains(".equalsIgnoreCase(")
            || lhs.contains(".areEqual(")
            || lhs.contains(".booleanValue()")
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
    if let Some(lhs) = c.strip_suffix(" != 0")
        && looks_bool(lhs)
    {
        return strip_outer_parens(lhs);
    }
    if let Some(lhs) = c.strip_suffix(" == 0")
        && looks_bool(lhs)
    {
        let inner = strip_outer_parens(lhs);
        return format!("!{inner}");
    }
    c
}

fn local_name(slot: u16, names: &mut HashMap<u16, String>) -> String {
    names
        .entry(slot)
        .or_insert_with(|| format!("var{slot}"))
        .clone()
}

/// PC-scoped local variable lookup using `LocalVariableTable` ranges so reused slots
/// (such as `catch` variables) don't pick up stale names from an earlier PC range,
/// while ignoring poisoned/illegal obfuscator LVT names.
fn local_name_at(
    slot: u16,
    pc: u32,
    lvt: &[LocalVarEntry],
    names: &mut HashMap<u16, String>,
) -> String {
    // Prefer an exact range match first; fall back to `start_pc` right after `astore` (pc + 1..=2).
    if let Some(e) = lvt.iter().find(|e| {
        e.index == slot
            && pc >= e.start_pc as u32
            && pc < (e.start_pc as u32) + (e.length as u32)
            && is_valid_java_ident(&e.name)
    }) {
        return e.name.clone();
    }
    if let Some(e) = lvt.iter().find(|e| {
        e.index == slot
            && pc + 2 >= e.start_pc as u32
            && pc < (e.start_pc as u32) + (e.length as u32)
            && is_valid_java_ident(&e.name)
    }) {
        return e.name.clone();
    }
    local_name(slot, names)
}

fn is_java_keyword(s: &str) -> bool {
    matches!(
        s,
        "abstract"
            | "assert"
            | "boolean"
            | "break"
            | "byte"
            | "case"
            | "catch"
            | "char"
            | "class"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extends"
            | "final"
            | "finally"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "implements"
            | "import"
            | "instanceof"
            | "int"
            | "interface"
            | "long"
            | "native"
            | "new"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "return"
            | "short"
            | "static"
            | "strictfp"
            | "super"
            | "switch"
            | "synchronized"
            | "this"
            | "throw"
            | "throws"
            | "transient"
            | "try"
            | "void"
            | "volatile"
            | "while"
            | "true"
            | "false"
            | "null"
            | "_"
    )
}

fn is_valid_java_ident(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || is_java_keyword(s) {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$')
}

/// Sanitize obfuscated/keyword/Unicode identifiers into valid Java identifiers.
/// Returns `(sanitized_name, was_renamed)`.
fn sanitize_java_ident(s: &str, prefix: &str) -> (String, bool) {
    if is_valid_java_ident(s) {
        return (s.to_string(), false);
    }
    if is_java_keyword(s) {
        return (format!("{prefix}_{s}"), true);
    }
    // Deterministic 16-bit FNV-1a hash for invisible/Unicode/illegal names.
    let mut h: u32 = 0x811c_9dc5;
    for &b in s.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    (format!("{prefix}_{:04x}", h & 0xffff), true)
}

/// Generate a readable variable name from a Java type when `LocalVariableTable` is stripped.
fn type_based_var_name(ty: &str, used: &HashSet<String>) -> String {
    let base_no_gen = ty.split('<').next().unwrap_or(ty).trim();
    let is_arr = base_no_gen.ends_with("[]");
    let elem = base_no_gen.trim_end_matches("[]").trim();
    let simple = elem.rsplit('.').next().unwrap_or(elem);

    let stem: String = if is_arr {
        match simple {
            "byte" => "bytes".into(),
            "char" => "chars".into(),
            "int" => "ints".into(),
            "long" => "longs".into(),
            "String" => "strs".into(),
            "Object" => "arr".into(),
            other => {
                let mut s = lower_camel(other);
                if !s.ends_with('s') {
                    s.push('s');
                }
                s
            }
        }
    } else {
        match simple {
            "String" => "str".into(),
            "StringBuilder" | "StringBuffer" => "sb".into(),
            "Iterator" | "ListIterator" => "it".into(),
            "List" | "ArrayList" | "LinkedList" => "list".into(),
            "Map" | "HashMap" | "TreeMap" | "LinkedHashMap" => "map".into(),
            "Set" | "HashSet" | "TreeSet" => "set".into(),
            "BufferedReader" | "Reader" => "reader".into(),
            "BufferedWriter" | "Writer" => "writer".into(),
            "InputStream" => "inStream".into(),
            "OutputStream" => "outStream".into(),
            "Throwable" | "Exception" | "RuntimeException" | "IOException" => "ex".into(),
            "Class" => "cls".into(),
            "Object" => "obj".into(),
            "boolean" => "flag".into(),
            "char" => "ch".into(),
            "int" => "n".into(),
            "long" => "l".into(),
            "double" => "d".into(),
            "float" => "f".into(),
            "byte" => "b".into(),
            "short" => "s".into(),
            other => lower_camel(other),
        }
    };
    let stem = if is_valid_java_ident(&stem) {
        stem
    } else {
        "v".into()
    };
    if !used.contains(&stem) {
        return stem;
    }
    for n in 2..=999 {
        let cand = format!("{stem}{n}");
        if !used.contains(&cand) {
            return cand;
        }
    }
    format!("{stem}_x")
}

fn lower_camel(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_ascii_lowercase(), chars.as_str()),
        None => "v".into(),
    }
}

/// Fold constant integer/long binary expressions (defeats XOR/arithmetic constant obfuscation).
fn fold_const_binop(a: &str, op: &str, b: &str, is_long: bool) -> Option<String> {
    let a = strip_outer_parens(a);
    let b = strip_outer_parens(b);
    if is_long {
        let av = a.strip_suffix('L').unwrap_or(&a).parse::<i64>().ok()?;
        let bv = b.strip_suffix('L').unwrap_or(&b).parse::<i64>().ok()?;
        let res = match op {
            "+" => av.wrapping_add(bv),
            "-" => av.wrapping_sub(bv),
            "*" => av.wrapping_mul(bv),
            "/" => av.checked_div(bv)?,
            "%" => av.checked_rem(bv)?,
            "<<" => av.wrapping_shl((bv & 63) as u32),
            ">>" => av.wrapping_shr((bv & 63) as u32),
            ">>>" => ((av as u64).wrapping_shr((bv & 63) as u32)) as i64,
            "&" => av & bv,
            "|" => av | bv,
            "^" => av ^ bv,
            _ => return None,
        };
        Some(format!("{res}L"))
    } else {
        let av = a.parse::<i32>().ok()?;
        let bv = b.parse::<i32>().ok()?;
        let res = match op {
            "+" => av.wrapping_add(bv),
            "-" => av.wrapping_sub(bv),
            "*" => av.wrapping_mul(bv),
            "/" => av.checked_div(bv)?,
            "%" => av.checked_rem(bv)?,
            "<<" => av.wrapping_shl((bv & 31) as u32),
            ">>" => av.wrapping_shr((bv & 31) as u32),
            ">>>" => ((av as u32).wrapping_shr((bv & 31) as u32)) as i32,
            "&" => av & bv,
            "|" => av | bv,
            "^" => av ^ bv,
            _ => return None,
        };
        Some(res.to_string())
    }
}

/// Coerce integer/ternary expressions into valid Java `boolean` or `char` literals
/// when the target descriptor type is `boolean` (`Z`) or `char` (`C`).
fn coerce_java_arg(val: &str, ty: &str) -> String {
    let v = strip_outer_parens(val);
    if ty == "boolean" {
        if v == "0" {
            return "false".into();
        }
        if v == "1" {
            return "true".into();
        }
        if let Some(cond) = v.strip_suffix(" ? 1 : 0") {
            return strip_outer_parens(cond);
        }
        if let Some(cond) = v.strip_suffix(" ? 0 : 1") {
            return negate_cond(&strip_outer_parens(cond));
        }
        if let Some(lhs) = v.strip_suffix(" == 0") {
            return negate_cond(&strip_outer_parens(lhs));
        }
        if let Some(lhs) = v.strip_suffix(" != 0") {
            return strip_outer_parens(lhs);
        }
    } else if ty == "char"
        && let Ok(code) = v.parse::<u16>()
    {
        return match code {
            0 => "'\\0'".into(),
            9 => "'\\t'".into(),
            10 => "'\\n'".into(),
            13 => "'\\r'".into(),
            39 => "'\\''".into(),
            92 => "'\\\\'".into(),
            32..=126 => format!("'{}'", code as u8 as char),
            _ => format!("(char) {code}"),
        };
    } else if ty == "Object" {
        // Auto-boxing: unwrap `Integer.valueOf(10)` -> `10` when passed to an `Object` / generic parameter.
        for prefix in [
            "Integer.valueOf(",
            "Long.valueOf(",
            "Double.valueOf(",
            "Float.valueOf(",
            "Boolean.valueOf(",
            "Character.valueOf(",
            "Byte.valueOf(",
            "Short.valueOf(",
        ] {
            if let Some(inner) = v.strip_prefix(prefix).and_then(|s| s.strip_suffix(')'))
                && !inner.starts_with('"')
                && !inner.contains(',')
            {
                return inner.to_string();
            }
        }
    }
    v
}

/// Fold JVM `dup_x1` pre/post-increment field writes (`this.index++`, `++this.nestingLevel`)
/// directly into the saved expression on top of the stack so the mutation happens in exact
/// evaluation order instead of as a separate preceding statement.
fn fold_stack_inc_dec(stack: &mut [(String, Option<String>)], lhs: &str, val: &str) -> bool {
    let Some((top, _)) = stack.last_mut() else {
        return false;
    };
    let top_s = strip_outer_parens(top);
    if val == format!("{lhs} + 1") {
        if top_s == lhs {
            *top = format!("{lhs}++");
            return true;
        }
        if top_s == val {
            *top = format!("++{lhs}");
            return true;
        }
    } else if val == format!("{lhs} - 1") {
        if top_s == lhs {
            *top = format!("{lhs}--");
            return true;
        }
        if top_s == val {
            *top = format!("--{lhs}");
            return true;
        }
    }
    false
}

fn format_assign(lhs: &str, val: &str) -> String {
    if val == format!("{lhs} + 1") {
        format!("{lhs}++;")
    } else if val == format!("{lhs} - 1") {
        format!("{lhs}--;")
    } else if let Some(rhs) = val.strip_prefix(&format!("{lhs} + ")) {
        format!("{lhs} += {rhs};")
    } else if let Some(rhs) = val.strip_prefix(&format!("{lhs} - ")) {
        format!("{lhs} -= {rhs};")
    } else {
        format!("{lhs} = {val};")
    }
}

fn is_unbox_call(owner: &str, name: &str) -> bool {
    matches!(
        (owner, name),
        ("java/lang/Integer", "intValue")
            | ("java/lang/Long", "longValue")
            | ("java/lang/Short", "shortValue")
            | ("java/lang/Byte", "byteValue")
            | ("java/lang/Double", "doubleValue")
            | ("java/lang/Float", "floatValue")
            | ("java/lang/Boolean", "booleanValue")
            | ("java/lang/Character", "charValue")
    )
}

fn is_plain_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let hb = haystack.as_bytes();
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let end = abs + ident.len();
        let left_ok = abs == 0 || !is_id(hb[abs - 1]);
        let right_ok = end >= hb.len() || !is_id(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Wrap a cast expression like `(Boolean) o` in parentheses when used as a `.member` receiver
/// (`((Boolean) o).booleanValue()`).
fn wrap_receiver(s: &str) -> String {
    if s.starts_with('(') && s.contains(") ") && strip_outer_parens(s) == s {
        format!("({s})")
    } else {
        s.to_string()
    }
}

/// True for compiler-generated `javac` enum switch-map helper classes (e.g. `Outer$1`
/// containing only `$SwitchMap$*` fields and `<clinit>`).
fn is_synthetic_switchmap_class(cf: &ClassFile) -> bool {
    !cf.fields.is_empty()
        && cf.fields.iter().all(|f| f.name.starts_with("$SwitchMap$"))
        && cf.methods.iter().all(|m| m.name == "<clinit>")
}

/// True if `cf` is an anonymous inner class (`Outer$1`, `Outer$2`, ...) with purely numeric
/// suffix after the last `$`.
fn is_anonymous_class(cf: &ClassFile) -> bool {
    if is_synthetic_switchmap_class(cf) {
        return false;
    }
    if let Some((_, suffix)) = cf.this_class.rsplit_once('$') {
        !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

/// True for empty compiler-synthesized access-bridge marker classes (e.g. `Outer$1`
/// with no fields and no methods, generated by Java 8 for private nested-class constructors).
fn is_empty_synthetic_marker_class(cf: &ClassFile) -> bool {
    is_anonymous_class(cf) && cf.fields.is_empty() && cf.methods.is_empty()
}

/// True if `cf` should be omitted as a standalone top-level file during JAR/project export
/// because it is either a synthetic `$SwitchMap$` / marker helper, an inlined anonymous class,
/// or a named member inner class whose enclosing outer class is present in `pool`.
pub fn is_nested_or_synthetic_inner(
    cf: &ClassFile,
    pool: &HashMap<String, &ClassFile>,
) -> bool {
    if is_synthetic_switchmap_class(cf) || is_empty_synthetic_marker_class(cf) {
        return true;
    }
    if is_anonymous_class(cf)
        && let Some((outer, _)) = cf.this_class.rsplit_once('$')
        && pool.contains_key(outer)
        && format_anonymous_class(cf, &[], Some(pool)).is_some()
    {
        return true;
    }
    cf.inner_classes.iter().any(|ic| {
        ic.inner == cf.this_class
            && ic.inner_name.is_some()
            && ic
                .outer
                .as_deref()
                .is_some_and(|o| o != cf.this_class && pool.contains_key(o))
    })
}

/// Inline a small anonymous inner class (`new Outer$1(args)`) as `new SuperType(args) { ... }`.
fn format_anonymous_class(
    anon_cf: &ClassFile,
    args: &[String],
    pool: Option<&HashMap<String, &ClassFile>>,
) -> Option<String> {
    let visible: Vec<&MethodInfo> = anon_cf
        .methods
        .iter()
        .filter(|m| {
            m.name != "<init>"
                && m.name != "<clinit>"
                && (m.access_flags & (super::ACC_SYNTHETIC | super::ACC_BRIDGE)) == 0
        })
        .collect();
    if visible.is_empty() || visible.len() > 6 {
        return None;
    }
    // Prefer generic supertype/interface from class Signature (e.g. `Iterator<JsonValue>`).
    let generic_super = anon_cf.signature.as_deref().and_then(|sig| {
        let mut s = if sig.starts_with('<') {
            parse_type_params(sig)?.1
        } else {
            sig
        };
        let mut types = Vec::new();
        while !s.is_empty() {
            let (ty, rest) = parse_generic_type(s)?;
            types.push(ty);
            s = rest;
        }
        types.get(1).or_else(|| types.first()).cloned()
    });
    let super_ty = generic_super.or_else(|| {
        anon_cf
            .interfaces
            .first()
            .or(anon_cf.super_class.as_ref())
            .map(|s| short_class_name(s))
    })?;
    // Map synthetic captured fields (`this$0`, `val$foo`) from `<init>` constructor params to caller `args`.
    let mut field_subst: Vec<(String, String)> = Vec::new();
    let mut captured_arg_idxs: HashSet<usize> = HashSet::new();
    if let Some(ctor) = anon_cf.methods.iter().find(|m| m.name == "<init>")
        && let Some(code) = &ctor.code
    {
        let (ptys, _) = parse_method_descriptor(&ctor.descriptor);
        let mut slot_to_arg_idx: HashMap<u16, usize> = HashMap::new();
        let mut sl = 1u16;
        for (idx, pty) in ptys.iter().enumerate() {
            slot_to_arg_idx.insert(sl, idx);
            sl += java_type_slots(pty);
        }
        let cinsns = decode(&code.code);
        for w in cinsns.windows(3) {
            if w[0].opcode == 0x2a && w[2].opcode == 0xb5 {
                let loaded_slot = match w[1].opcode {
                    0x15..=0x19 => match w[1].operand {
                        Operand::Local(l) => Some(l),
                        _ => None,
                    },
                    0x1a..=0x2d => Some(((w[1].opcode - 0x1a) % 4) as u16),
                    _ => None,
                };
                if let Some(ls) = loaded_slot
                    && let Some(&aidx) = slot_to_arg_idx.get(&ls)
                    && let Operand::Cp(cp_idx) = w[2].operand
                    && let Some((_, fname, _)) = cp_member_ref(&anon_cf.constant_pool, cp_idx)
                    && (fname.starts_with("this$") || fname.starts_with("val$"))
                {
                    captured_arg_idxs.insert(aidx);
                    if let Some(arg_expr) = args.get(aidx) {
                        field_subst.push((format!("this.{fname}"), arg_expr.clone()));
                        field_subst.push((fname, arg_expr.clone()));
                    }
                }
            }
        }
    }
    let clean_args: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|&(idx, a)| !captured_arg_idxs.contains(&idx) && !(idx == 0 && a == "this"))
        .map(|(_, a)| a.as_str())
        .collect();
    let mut parts = Vec::new();
    for m in visible {
        let mut rendered = decompile_method_indented(anon_cf, m, "", pool);
        for (pat, rep) in &field_subst {
            rendered = rendered.replace(pat, rep);
        }
        let one_line: Vec<&str> = rendered.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        if one_line.len() > 15 {
            return None;
        }
        parts.push(one_line.join(" "));
    }
    Some(format!(
        "new {super_ty}({}) {{ {} }}",
        clean_args.join(", "),
        parts.join(" ")
    ))
}

/// True when `m` is the compiler-synthesized empty default constructor
/// (`public Foo() { super(); }`) of a class extending `java.lang.Object`.
fn is_trivial_default_ctor(cf: &ClassFile, m: &MethodInfo) -> bool {
    if m.name != "<init>" || m.descriptor != "()V" {
        return false;
    }
    if cf.super_class.as_deref() != Some("java/lang/Object") {
        return false;
    }
    if let Some(code) = &m.code {
        let insns = decode(&code.code);
        return insns.len() == 3
            && insns[0].opcode == 0x2a
            && insns[1].opcode == 0xb7
            && insns[2].opcode == 0xb1;
    }
    false
}

/// Extract fully-qualified class references (e.g. `java.io.BufferedReader`) from `body`,
/// shorten non-colliding ones to simple names, and return sorted `import` lines (skipping
/// `java.lang.*` and same-package types).
fn lift_java_imports(
    this_pkg: Option<&str>,
    this_simple: &str,
    body: &str,
) -> (Vec<String>, String) {
    const JAVA_LANG_RESERVED: &[&str] = &[
        "Object", "String", "System", "Integer", "Long", "Short", "Byte", "Boolean",
        "Character", "Float", "Double", "Number", "Math", "Class", "Enum", "Record",
        "Throwable", "Exception", "RuntimeException", "Error", "Thread", "Runnable",
        "StringBuilder", "StringBuffer", "CharSequence", "Comparable", "Iterable",
        "AutoCloseable", "Override", "SuppressWarnings", "Deprecated", "Void",
    ];

    // 1. Collect all candidate FQNs outside string/char literals and `//` comments.
    let mut simple_to_fqns: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let q = ch;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch.is_ascii_lowercase() {
            let start = i;
            let prev_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric()
                    || bytes[start - 1] == b'_'
                    || bytes[start - 1] == b'$'
                    || bytes[start - 1] == b'.');
            if prev_ok {
                let mut cur = start;
                let mut pkg_segs = 0usize;
                let mut found_cls: Option<(usize, usize)> = None;
                loop {
                    let seg_start = cur;
                    while cur < bytes.len()
                        && (bytes[cur].is_ascii_alphanumeric() || bytes[cur] == b'_')
                    {
                        cur += 1;
                    }
                    if cur == seg_start {
                        break;
                    }
                    let seg = &body[seg_start..cur];
                    if seg.as_bytes()[0].is_ascii_lowercase() {
                        pkg_segs += 1;
                        if cur < bytes.len() && bytes[cur] == b'.' {
                            cur += 1;
                            continue;
                        }
                        break;
                    } else if seg.as_bytes()[0].is_ascii_uppercase() && pkg_segs >= 2 {
                        found_cls = Some((seg_start, cur));
                        break;
                    } else {
                        break;
                    }
                }
                if let Some((cls_start, cls_end)) = found_cls {
                    let next_ok = cls_end >= bytes.len()
                        || !(bytes[cls_end].is_ascii_alphanumeric()
                            || bytes[cls_end] == b'_'
                            || bytes[cls_end] == b'$');
                    if next_ok {
                        let fqn = &body[start..cls_end];
                        let simp = &body[cls_start..cls_end];
                        simple_to_fqns
                            .entry(simp.to_string())
                            .or_default()
                            .insert(fqn.to_string());
                        i = cls_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // 2. Keep only unambiguous simple names that don't clash with `this_simple` or `java.lang`.
    let mut replace_map: HashMap<String, String> = HashMap::new();
    let mut imports: BTreeSet<String> = BTreeSet::new();
    for (simp, fqns) in &simple_to_fqns {
        if fqns.len() != 1 {
            continue;
        }
        let Some(fqn) = fqns.iter().next() else {
            continue;
        };
        let pkg = fqn.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
        if (simp == this_simple && this_pkg != Some(pkg))
            || (JAVA_LANG_RESERVED.contains(&simp.as_str()) && pkg != "java.lang")
        {
            continue;
        }
        replace_map.insert(fqn.clone(), simp.clone());
        if pkg != "java.lang" && this_pkg != Some(pkg) {
            imports.insert(fqn.clone());
        }
    }
    if replace_map.is_empty() {
        return (Vec::new(), body.to_string());
    }

    // 3. Rewrite occurrences outside strings/comments.
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let st = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&body[st..i]);
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let st = i;
            let q = ch;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&body[st..i]);
            continue;
        }
        if ch.is_ascii_lowercase() {
            let start = i;
            let prev_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric()
                    || bytes[start - 1] == b'_'
                    || bytes[start - 1] == b'$'
                    || bytes[start - 1] == b'.');
            if prev_ok {
                let mut cur = start;
                let mut pkg_segs = 0usize;
                let mut found_end = None;
                loop {
                    let seg_start = cur;
                    while cur < bytes.len()
                        && (bytes[cur].is_ascii_alphanumeric() || bytes[cur] == b'_')
                    {
                        cur += 1;
                    }
                    if cur == seg_start {
                        break;
                    }
                    let seg = &body[seg_start..cur];
                    if seg.as_bytes()[0].is_ascii_lowercase() {
                        pkg_segs += 1;
                        if cur < bytes.len() && bytes[cur] == b'.' {
                            cur += 1;
                            continue;
                        }
                        break;
                    } else if seg.as_bytes()[0].is_ascii_uppercase() && pkg_segs >= 2 {
                        found_end = Some(cur);
                        break;
                    } else {
                        break;
                    }
                }
                if let Some(end) = found_end {
                    let fqn = &body[start..end];
                    if let Some(simp) = replace_map.get(fqn) {
                        out.push_str(simp);
                        i = end;
                        continue;
                    }
                }
            }
        }
        let Some(ch_char) = body[i..].chars().next() else {
            break;
        };
        out.push(ch_char);
        i += ch_char.len_utf8();
    }

    (imports.into_iter().collect(), out)
}

/// True for compiler-generated `record` methods (`toString`/`hashCode`/`equals` via
/// `ObjectMethods.bootstrap`, trivial component accessors, and the default canonical constructor).
fn is_synthetic_record_method(cf: &ClassFile, m: &MethodInfo) -> bool {
    let (ptys, _) = parse_method_descriptor(&m.descriptor);
    // Record `toString`, `hashCode`, `equals` using `invokedynamic` (0xba)
    if matches!(m.name.as_str(), "toString" | "hashCode" | "equals")
        && let Some(code) = &m.code
        && decode(&code.code).iter().any(|ins| ins.opcode == 0xba)
    {
        return true;
    }
    // Trivial component accessor (`public T x() { return this.x; }`)
    if ptys.is_empty()
        && cf.record_components.iter().any(|rc| rc.name == m.name)
        && let Some(code) = &m.code
        && decode(&code.code).len() <= 3
    {
        return true;
    }
    // Default canonical constructor (`aload_0; invokespecial Record.<init>; (aload_i; putfield)*; return`)
    if m.name == "<init>"
        && ptys.len() == cf.record_components.len()
        && let Some(code) = &m.code
    {
        let insns = decode(&code.code);
        // Only suppress when every instruction is a standard load / super.<init> / putfield / return
        let trivial = insns.iter().all(|ins| {
            matches!(
                ins.opcode,
                0x15..=0x2d | 0xb7 | 0xb5 | 0xb1
            )
        });
        if trivial {
            return true;
        }
    }
    false
}

/// True for compiler-generated `enum` boilerplate (`values()`, `valueOf(String)`, `$values()`,
/// default `private Enum(String, int)`, and enum-constant-only `<clinit>`).
fn is_synthetic_enum_method(m: &MethodInfo) -> bool {
    if m.name == "values" && m.descriptor.starts_with("()") {
        return true;
    }
    if m.name == "valueOf" && m.descriptor.starts_with("(Ljava/lang/String;)") {
        return true;
    }
    if m.name == "$values" && (m.access_flags & super::ACC_SYNTHETIC) != 0 {
        return true;
    }
    if m.name == "<init>" && m.descriptor == "(Ljava/lang/String;I)V" {
        return true;
    }
    if m.name == "<clinit>" {
        return true;
    }
    false
}

/// Parse a JVM generic method `Signature` attribute (e.g. `(Ljava/util/List<Ljava/lang/Integer;>;)I`)
/// Parse JVMS formal type parameters `<T:Ljava/lang/Object;U:Ljava/lang/Comparable<TU;>;>`
/// into `("<T, U extends Comparable<U>>", rest)`.
fn parse_type_params(sig: &str) -> Option<(String, &str)> {
    let mut s = sig.strip_prefix('<')?;
    let mut params = Vec::new();
    while !s.starts_with('>') {
        let colon = s.find(':')?;
        let name = &s[..colon];
        s = &s[colon + 1..];
        let mut bounds = Vec::new();
        // Class bound (may be empty if immediately followed by `:`)
        if !s.starts_with(':') {
            let (bt, rest) = parse_generic_type(s)?;
            if bt != "Object" {
                bounds.push(bt);
            }
            s = rest;
        }
        // Interface bounds (each preceded by `:`)
        while let Some(r) = s.strip_prefix(':') {
            let (bt, rest) = parse_generic_type(r)?;
            if bt != "Object" {
                bounds.push(bt);
            }
            s = rest;
        }
        if bounds.is_empty() {
            params.push(name.to_string());
        } else {
            params.push(format!("{name} extends {}", bounds.join(" & ")));
        }
    }
    let rest = s.strip_prefix('>')?;
    Some((format!("<{}>", params.join(", ")), rest))
}

/// Split a comma-separated Java argument list respecting nested `(...)`, `...`, and string/char literals.
fn split_java_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut in_chr = false;
    let mut esc = false;
    for ch in s.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if (in_str || in_chr) && ch == '\\' {
            cur.push(ch);
            esc = true;
            continue;
        }
        if in_str {
            cur.push(ch);
            if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if in_chr {
            cur.push(ch);
            if ch == '\'' {
                in_chr = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '\'' => {
                in_chr = true;
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Parse a JVMS generic method signature into `(optional_type_params, param_types, return_type)`.
fn parse_generic_method_signature(sig: &str) -> Option<(Option<String>, Vec<String>, String)> {
    let (tparams, after_tp) = if sig.starts_with('<') {
        let (tp, rest) = parse_type_params(sig)?;
        (Some(tp), rest)
    } else {
        (None, sig)
    };
    let mut s = after_tp.strip_prefix('(')?;
    let mut params = Vec::new();
    while !s.starts_with(')') {
        let (ty, rest) = parse_generic_type(s)?;
        params.push(ty);
        s = rest;
    }
    let rest = s.strip_prefix(')')?;
    let (ret, _) = if let Some(r) = rest.strip_prefix('V') {
        ("void".to_string(), r)
    } else {
        parse_generic_type(rest)?
    };
    Some((tparams, params, ret))
}

fn parse_generic_type(s: &str) -> Option<(String, &str)> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    match b[0] {
        b'B' => Some(("byte".into(), &s[1..])),
        b'C' => Some(("char".into(), &s[1..])),
        b'D' => Some(("double".into(), &s[1..])),
        b'F' => Some(("float".into(), &s[1..])),
        b'I' => Some(("int".into(), &s[1..])),
        b'J' => Some(("long".into(), &s[1..])),
        b'S' => Some(("short".into(), &s[1..])),
        b'Z' => Some(("boolean".into(), &s[1..])),
        b'T' => {
            let semi = s.find(';')?;
            Some((s[1..semi].to_string(), &s[semi + 1..]))
        }
        b'[' => {
            let (inner, rest) = parse_generic_type(&s[1..])?;
            Some((format!("{inner}[]"), rest))
        }
        b'L' => {
            let mut cur = &s[1..];
            let mut name_end = 0;
            let bytes = cur.as_bytes();
            while name_end < bytes.len() && bytes[name_end] != b';' && bytes[name_end] != b'<' {
                name_end += 1;
            }
            if name_end >= bytes.len() {
                return None;
            }
            let base = short_class_name(&cur[..name_end]);
            cur = &cur[name_end..];
            if let Some(mut g) = cur.strip_prefix('<') {
                let mut targs = Vec::new();
                while !g.starts_with('>') {
                    if let Some(r) = g.strip_prefix('*') {
                        targs.push("?".into());
                        g = r;
                    } else if let Some(r) = g.strip_prefix('+') {
                        let (t, rest) = parse_generic_type(r)?;
                        targs.push(format!("? extends {t}"));
                        g = rest;
                    } else if let Some(r) = g.strip_prefix('-') {
                        let (t, rest) = parse_generic_type(r)?;
                        targs.push(format!("? super {t}"));
                        g = rest;
                    } else {
                        let (t, rest) = parse_generic_type(g)?;
                        targs.push(t);
                        g = rest;
                    }
                }
                let after = g.strip_prefix('>')?.strip_prefix(';')?;
                Some((format!("{base}<{}>", targs.join(", ")), after))
            } else {
                let after = cur.strip_prefix(';')?;
                Some((base, after))
            }
        }
        _ => None,
    }
}

fn pop_s(stack: &mut Vec<(String, Option<String>)>) -> (String, Option<String>) {
    stack.pop().unwrap_or_else(|| ("/*stack*/".into(), None))
}

fn pop_e(stack: &mut Vec<(String, Option<String>)>) -> String {
    pop_s(stack).0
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
    } else if parts.len() == 1 && !parts[0].starts_with('"') {
        Some(format!("String.valueOf({})", parts[0]))
    } else {
        let wrapped: Vec<String> = parts
            .into_iter()
            .map(|p| {
                if !p.starts_with('"')
                    && (p.contains(" ? ")
                        || p.contains(" == ")
                        || p.contains(" != ")
                        || p.contains(" < ")
                        || p.contains(" > ")
                        || p.contains(" <= ")
                        || p.contains(" >= ")
                        || p.contains(" && ")
                        || p.contains(" || ")
                        || p.contains(" & ")
                        || p.contains(" | ")
                        || p.contains(" ^ "))
                {
                    format!("({p})")
                } else {
                    p
                }
            })
            .collect();
        Some(wrapped.join(" + "))
    }
}

fn negate_cond(cond: &str) -> String {
    let c = strip_outer_parens(cond);
    if let Some(inner) = c.strip_prefix('!') {
        return strip_outer_parens(inner);
    }
    if !c.contains(" && ") && !c.contains(" || ") {
        for (op, inv) in [
            (" == ", " != "),
            (" != ", " == "),
            (" <= ", " > "),
            (" >= ", " < "),
            (" < ", " >= "),
            (" > ", " <= "),
        ] {
            if let Some((l, r)) = c.split_once(op) {
                return format!("{l}{inv}{r}");
            }
        }
    }
    if is_plain_ident(&c) || (!c.contains(' ') && c.contains('(')) {
        format!("!{c}")
    } else {
        format!("!({c})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::{ACC_PUBLIC, ACC_STATIC, CodeAttr, ExceptionEntry, MethodInfo};

    fn synthetic_class(cp: Vec<CpEntry>, methods: Vec<MethodInfo>) -> ClassFile {
        ClassFile {
            minor_version: 0,
            major_version: 61,
            constant_pool: cp,
            access_flags: ACC_PUBLIC,
            this_class: "demo/Flow".to_string(),
            super_class: Some("java/lang/Object".to_string()),
            interfaces: Vec::new(),
            fields: Vec::new(),
            methods,
            source_file: None,
            signature: None,
            bootstrap_methods: Vec::new(),
            inner_classes: Vec::new(),
            record_components: Vec::new(),
            annotations: Vec::new(),
        }
    }

    #[test]
    fn structures_try_catch_and_tableswitch_methods() {
        // Constant pool: 1 = "java/lang/ArithmeticException", 2 = Class(1)
        let cp = vec![
            CpEntry::Empty,
            CpEntry::Utf8("java/lang/ArithmeticException".into()),
            CpEntry::Class(1),
        ];

        // Method 1: static int safeDiv(int a, int b) { try { return a / b; } catch (ArithmeticException e) { return -1; } }
        // 0: iload_0 (1)
        // 1: iload_1 (1)
        // 2: idiv    (1)
        // 3: ireturn (1)
        // 4: astore_2 (1)
        // 5: iconst_m1 (1)
        // 6: ireturn (1)
        let try_method = MethodInfo {
            access_flags: ACC_PUBLIC | ACC_STATIC,
            name: "safeDiv".into(),
            descriptor: "(II)I".into(),
            signature: None,
            code: Some(CodeAttr {
                max_stack: 2,
                max_locals: 3,
                code_offset: 0,
                code: vec![0x1a, 0x1b, 0x6c, 0xac, 0x4d, 0x02, 0xac],
                exception_table: vec![ExceptionEntry {
                    start_pc: 0,
                    end_pc: 4,
                    handler_pc: 4,
                    catch_type: Some("java/lang/ArithmeticException".into()),
                }],
                line_numbers: Vec::new(),
                local_vars: Vec::new(),
                local_var_types: Vec::new(),
            }),
            exceptions: Vec::new(),
            annotations: Vec::new(),
        };

        // Method 2: static int pick(int x) with tableswitch (0..1)
        // 0: iload_0 (1)
        // 1: tableswitch (1) + 2 pad bytes -> offset 4
        //    4..8:   default = +27 (1 + 27 = 28)
        //    8..12:  low = 0
        //    12..16: high = 1
        //    16..20: case 0 = +23 (1 + 23 = 24)
        //    20..24: case 1 = +25 (1 + 25 = 26)
        // 24: bipush 10 -> iconst_1 (0x04), ireturn (0xac)
        // 26: iconst_2 (0x05), ireturn (0xac)
        // 28: iconst_0 (0x03), ireturn (0xac)
        let mut sw_code = vec![0x1a, 0xaa, 0x00, 0x00];
        sw_code.extend_from_slice(&27i32.to_be_bytes());
        sw_code.extend_from_slice(&0i32.to_be_bytes());
        sw_code.extend_from_slice(&1i32.to_be_bytes());
        sw_code.extend_from_slice(&23i32.to_be_bytes());
        sw_code.extend_from_slice(&25i32.to_be_bytes());
        sw_code.extend_from_slice(&[0x04, 0xac, 0x05, 0xac, 0x03, 0xac]);

        let sw_method = MethodInfo {
            access_flags: ACC_PUBLIC | ACC_STATIC,
            name: "pick".into(),
            descriptor: "(I)I".into(),
            signature: None,
            code: Some(CodeAttr {
                max_stack: 2,
                max_locals: 1,
                code_offset: 0,
                code: sw_code,
                exception_table: Vec::new(),
                line_numbers: Vec::new(),
                local_vars: Vec::new(),
                local_var_types: Vec::new(),
            }),
            exceptions: Vec::new(),
            annotations: Vec::new(),
        };

        let cf = synthetic_class(cp, vec![try_method, sw_method]);
        let java = decompile_class(&cf);
        assert!(java.contains("try {"), "{java}");
        assert!(java.contains("catch (ArithmeticException"), "{java}");
        assert!(java.contains("return -1;"), "{java}");
        assert!(java.contains("switch ("), "{java}");
        assert!(java.contains("case 0:"), "{java}");
        assert!(java.contains("case 1:"), "{java}");
    }

    #[test]
    fn negate_cond_inverts_relational_and_boolean_expressions() {
        assert_eq!(negate_cond("a == b"), "a != b");
        assert_eq!(negate_cond("x < 10"), "x >= 10");
        assert_eq!(negate_cond("!flag"), "flag");
        assert_eq!(negate_cond("flag"), "!flag");
    }
}
