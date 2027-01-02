//! Register-based Dalvik (`.dex`) to Java decompiler.
//!
//! Lifts Dalvik virtual registers and bytecode into readable Java source:
//! - recovers parameter & local names from `debug_info_item`
//! - infers `boolean` / `null` / `float` / `double` / `char` literal types from uses
//! - pairs `new-instance` + `invoke-direct <init>` into `new T(...)`
//! - pairs `new-array` + `fill-array-data` into `new T[] { ... }`
//! - folds `StringBuilder` `.append(...).toString()` chains into `+`
//! - structures `if`/`else`, `while`, `switch` (`packed`/`sparse`), and `try`/`catch`/`finally`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use super::bytecode::{
    self, Instr, Operand, decode_fill_array_data, decode_packed_switch, decode_sparse_switch,
};
use super::{
    ACC_ABSTRACT, ACC_CONSTRUCTOR, ACC_ENUM, ACC_INTERFACE, ACC_NATIVE, ACC_STATIC, ClassDef,
    CodeItem, DexFile, EncodedMethod, format_class_modifiers, format_class_name,
    format_field_modifiers, format_java_char, format_java_double, format_java_float,
    format_java_string, format_method_modifiers, short_class_name,
    short_type_name, type_reg_width,
};

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Decompile every class in a `.dex` file to Java source.
pub fn decompile_dex(dex: &DexFile) -> String {
    decompile_dex_with_resources(dex, None)
}

/// Decompile every class in a `.dex` file with optional `resources.arsc` ID annotations.
pub fn decompile_dex_with_resources(
    dex: &DexFile,
    resources: Option<&super::arsc::ResourceTable>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Decompiled by Kire (Dalvik DEX v{}, {} classes, {} methods)\n",
        dex.version,
        dex.classes.len(),
        dex.total_code_methods()
    );
    for (i, cls) in dex.classes.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&decompile_class_with_resources(dex, cls, resources));
    }
    out
}

/// Decompile a single `ClassDef` to Java source.
pub fn decompile_class(dex: &DexFile, cls: &ClassDef) -> String {
    decompile_class_with_resources(dex, cls, None)
}

/// Optional context passed to Dalvik decompilation (`resources.arsc` + user renames).
#[derive(Default, Clone, Copy)]
pub struct DecompileOpts<'a> {
    pub resources: Option<&'a super::arsc::ResourceTable>,
    /// Map from DEX method VA (`code_offset`) to user-assigned display name
    /// (e.g. `"Argon2Kdf.deriveKey"` or `"deriveKey"`).
    pub user_names: Option<&'a HashMap<u64, String>>,
}

/// Precomputed map of `method_idx -> (optional_custom_class, custom_method_name)` for
/// methods whose user-assigned name in the project DB differs from the DEX metadata name.
type RenamedMethods = HashMap<usize, (Option<String>, String)>;

fn build_renamed_methods(dex: &DexFile, user_names: Option<&HashMap<u64, String>>) -> RenamedMethods {
    let mut out = RenamedMethods::new();
    let Some(names) = user_names else {
        return out;
    };
    if names.is_empty() {
        return out;
    }
    for cls in &dex.classes {
        let (_, simple_cls) = cls.package_and_simple_name();
        for m in cls.all_methods() {
            let Some(code) = &m.code else {
                continue;
            };
            let Some(un) = names.get(&code.code_offset) else {
                continue;
            };
            let un = un.trim();
            if un.is_empty() {
                continue;
            }
            let orig_mname = dex
                .method_id(m)
                .map(|mid| mid.name.as_str())
                .unwrap_or("");
            if orig_mname == "<init>" || orig_mname == "<clinit>" {
                continue;
            }
            let default_name = format!("{simple_cls}.{orig_mname}");
            if un == default_name || un == orig_mname {
                continue;
            }
            let (custom_cls, custom_m) = match un.rsplit_once('.') {
                Some((c, mpart)) if !mpart.is_empty() => {
                    let c_opt = (!c.is_empty() && c != simple_cls).then(|| c.to_string());
                    (c_opt, mpart.to_string())
                }
                _ => (None, un.to_string()),
            };
            out.insert(m.method_idx, (custom_cls, custom_m));
        }
    }
    out
}

/// Decompile a single `ClassDef` with optional `resources.arsc` ID annotations.
pub fn decompile_class_with_resources(
    dex: &DexFile,
    cls: &ClassDef,
    resources: Option<&super::arsc::ResourceTable>,
) -> String {
    decompile_class_with_opts(
        dex,
        cls,
        DecompileOpts {
            resources,
            user_names: None,
        },
    )
}

/// Decompile a single `ClassDef` with `resources.arsc` and optional user renames.
pub fn decompile_class_with_opts(
    dex: &DexFile,
    cls: &ClassDef,
    opts: DecompileOpts<'_>,
) -> String {
    let renamed = build_renamed_methods(dex, opts.user_names);
    let mut out = String::new();
    let (pkg, simple) = cls.package_and_simple_name();
    if !pkg.is_empty() {
        let _ = writeln!(out, "package {pkg};\n");
    }
    if let Some(src) = &cls.source_file {
        let _ = writeln!(out, "// Source: {src}");
    }
    for ann in &cls.annotations {
        let _ = writeln!(out, "@{ann}");
    }

    let is_iface = (cls.access_flags & ACC_INTERFACE) != 0;
    let is_enum = (cls.access_flags & ACC_ENUM) != 0;
    let mods = format_class_modifiers(cls.access_flags);
    let _ = write!(out, "{mods} {simple}");
    if !is_iface
        && !is_enum
        && let Some(sup) = &cls.superclass_desc
        && sup != "Ljava/lang/Object;"
        && sup != "Ljava/lang/Enum;"
    {
        let _ = write!(out, " extends {}", format_class_name(sup));
    }
    if !cls.interfaces.is_empty() {
        let kw = if is_iface { "extends" } else { "implements" };
        let ifaces: Vec<String> = cls.interfaces.iter().map(|i| format_class_name(i)).collect();
        let _ = write!(out, " {kw} {}", ifaces.join(", "));
    }
    out.push_str(" {\n");

    // Static fields (paired with `static_values` initializers)
    let mut has_fields = false;
    for (i, fld) in cls.static_fields.iter().enumerate() {
        let Some(fid) = dex.field_id(fld) else {
            continue;
        };
        has_fields = true;
        for ann in &fld.annotations {
            let _ = writeln!(out, "    @{ann}");
        }
        let fm = format_field_modifiers(fld.access_flags);
        let fp = if fm.is_empty() { String::new() } else { format!("{fm} ") };
        let ty = short_type_name(&fid.type_desc);
        if let Some(init) = cls.static_values.get(i) {
            let _ = writeln!(out, "    {fp}{ty} {} = {};", fid.name, init.format_java());
        } else {
            let _ = writeln!(out, "    {fp}{ty} {};", fid.name);
        }
    }
    for fld in &cls.instance_fields {
        let Some(fid) = dex.field_id(fld) else {
            continue;
        };
        has_fields = true;
        for ann in &fld.annotations {
            let _ = writeln!(out, "    @{ann}");
        }
        let fm = format_field_modifiers(fld.access_flags);
        let fp = if fm.is_empty() { String::new() } else { format!("{fm} ") };
        let ty = short_type_name(&fid.type_desc);
        let _ = writeln!(out, "    {fp}{ty} {};", fid.name);
    }

    for (mi, m) in cls.all_methods().enumerate() {
        if has_fields || mi > 0 {
            out.push('\n');
        }
        out.push_str(&decompile_method_indented(
            dex,
            cls,
            m,
            "    ",
            opts.resources,
            &renamed,
        ));
    }

    out.push_str("}\n");
    out
}

/// Decompile a single method (for Kire's function decompilation view).
pub fn decompile_method(dex: &DexFile, cls: &ClassDef, method: &EncodedMethod) -> String {
    decompile_method_with_resources(dex, cls, method, None)
}

/// Decompile a single method with optional `resources.arsc` ID annotations.
pub fn decompile_method_with_resources(
    dex: &DexFile,
    cls: &ClassDef,
    method: &EncodedMethod,
    resources: Option<&super::arsc::ResourceTable>,
) -> String {
    decompile_method_with_opts(
        dex,
        cls,
        method,
        DecompileOpts {
            resources,
            user_names: None,
        },
    )
}

/// Decompile a single method with `resources.arsc` and optional user renames.
pub fn decompile_method_with_opts(
    dex: &DexFile,
    cls: &ClassDef,
    method: &EncodedMethod,
    opts: DecompileOpts<'_>,
) -> String {
    let renamed = build_renamed_methods(dex, opts.user_names);
    let mut out = String::new();
    let _ = writeln!(out, "// Class: {}", cls.full_java_name());
    out.push_str(&decompile_method_indented(
        dex,
        cls,
        method,
        "",
        opts.resources,
        &renamed,
    ));
    out
}

// ---------------------------------------------------------------------------
// Method signature & body lifting
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum ValTy {
    Unknown,
    Int,
    Long,
    Float,
    Double,
    Bool,
    Char,
    Byte,
    Short,
    Object(String),
}

impl ValTy {
    fn from_desc(desc: &str) -> Self {
        match desc {
            "Z" => ValTy::Bool,
            "B" => ValTy::Byte,
            "S" => ValTy::Short,
            "C" => ValTy::Char,
            "I" => ValTy::Int,
            "J" => ValTy::Long,
            "F" => ValTy::Float,
            "D" => ValTy::Double,
            "V" => ValTy::Unknown,
            other => ValTy::Object(other.to_string()),
        }
    }

    fn is_object(&self) -> bool {
        matches!(self, ValTy::Object(_))
    }

    fn java_name(&self) -> String {
        match self {
            ValTy::Unknown | ValTy::Int => "int".to_string(),
            ValTy::Long => "long".to_string(),
            ValTy::Float => "float".to_string(),
            ValTy::Double => "double".to_string(),
            ValTy::Bool => "boolean".to_string(),
            ValTy::Char => "char".to_string(),
            ValTy::Byte => "byte".to_string(),
            ValTy::Short => "short".to_string(),
            ValTy::Object(d) => short_type_name(d),
        }
    }
}

#[derive(Clone, Debug)]
struct RegVal {
    expr: String,
    ty: ValTy,
    raw_lit: Option<i64>,
    /// True if `expr` is a simple variable/literal that doesn't need extra parens.
    is_simple: bool,
    /// True only for immutable compile-time constants (`const*`, `const-string`, `const-class`).
    is_const: bool,
    /// Snapshot of literal text if this register (even after materialization) currently holds a constant.
    const_val: Option<String>,
    /// When set, this register holds an uninitialized `new-instance` awaiting `<init>`.
    uninit_type: Option<String>,
    /// When set, this register holds a `StringBuilder` accumulator of parts.
    sb_parts: Option<Vec<String>>,
    /// When set, this register holds a freshly created `new T[len]` (elem type desc).
    new_array_elem: Option<String>,
}

impl RegVal {
    fn var(name: String, ty: ValTy) -> Self {
        Self {
            expr: name,
            ty,
            raw_lit: None,
            is_simple: true,
            is_const: false,
            const_val: None,
            uninit_type: None,
            sb_parts: None,
            new_array_elem: None,
        }
    }

    fn lit(val: i64, ty: ValTy) -> Self {
        let expr = match ty {
            ValTy::Long => format!("{val}L"),
            _ => format!("{val}"),
        };
        Self {
            const_val: Some(expr.clone()),
            expr,
            ty,
            raw_lit: Some(val),
            is_simple: true,
            is_const: true,
            uninit_type: None,
            sb_parts: None,
            new_array_elem: None,
        }
    }

    fn const_expr(expr: String, ty: ValTy) -> Self {
        Self {
            const_val: Some(expr.clone()),
            expr,
            ty,
            raw_lit: None,
            is_simple: true,
            is_const: true,
            uninit_type: None,
            sb_parts: None,
            new_array_elem: None,
        }
    }

    fn expr(expr: String, ty: ValTy, is_simple: bool) -> Self {
        Self {
            expr,
            ty,
            raw_lit: None,
            is_simple,
            is_const: false,
            const_val: None,
            uninit_type: None,
            sb_parts: None,
            new_array_elem: None,
        }
    }

    fn render_as(&self, hint: &ValTy) -> String {
        if let Some(v) = self.raw_lit {
            match hint {
                ValTy::Bool => return if v == 0 { "false" } else { "true" }.to_string(),
                ValTy::Object(_) if v == 0 => return "null".to_string(),
                ValTy::Float => return format_java_float(f32::from_bits(v as u32)),
                ValTy::Double => return format_java_double(f64::from_bits(v as u64)),
                ValTy::Char => return format_java_char(v as u16),
                ValTy::Long => return format!("{v}L"),
                _ => {}
            }
        }
        self.expr.clone()
    }
}

fn decompile_method_indented(
    dex: &DexFile,
    cls: &ClassDef,
    method: &EncodedMethod,
    indent: &str,
    resources: Option<&super::arsc::ResourceTable>,
    renamed: &RenamedMethods,
) -> String {
    let mut out = String::new();
    for ann in &method.annotations {
        let _ = writeln!(out, "{indent}@{ann}");
    }
    let mid = dex.method_id(method);
    let mname = mid.map(|m| m.name.as_str()).unwrap_or("unknown");
    let proto = mid.and_then(|m| dex.method_proto(m));
    let is_static = (method.access_flags & ACC_STATIC) != 0;
    let is_ctor = (method.access_flags & ACC_CONSTRUCTOR) != 0 || mname == "<init>";
    let is_clinit = mname == "<clinit>";
    let is_iface = (cls.access_flags & ACC_INTERFACE) != 0;
    let (_, simple_cls) = cls.package_and_simple_name();

    // Build parameter list (using debug_info names when available)
    let param_descs: Vec<String> = proto.map(|p| p.params.clone()).unwrap_or_default();
    let dbg_param_names: Vec<Option<String>> = method
        .code
        .as_ref()
        .and_then(|c| c.debug_info.as_ref())
        .map(|d| d.param_names.clone())
        .unwrap_or_default();

    let mut param_names: Vec<String> = Vec::with_capacity(param_descs.len());
    let mut param_sig_parts: Vec<String> = Vec::with_capacity(param_descs.len());
    for (i, desc) in param_descs.iter().enumerate() {
        let pname = dbg_param_names
            .get(i)
            .and_then(|o| o.clone())
            .filter(|s| is_valid_java_ident(s))
            .unwrap_or_else(|| format!("arg{i}"));
        param_sig_parts.push(format!("{} {pname}", short_type_name(desc)));
        param_names.push(pname);
    }

    let ret_desc = proto
        .map(|p| p.return_type.as_str())
        .unwrap_or("V");
    let ret_ty = ValTy::from_desc(ret_desc);

    // Header
    if is_clinit {
        let _ = write!(out, "{indent}static");
    } else {
        let mods = format_method_modifiers(method.access_flags, is_iface);
        let mp = if mods.is_empty() { String::new() } else { format!("{mods} ") };
        if is_ctor {
            let _ = write!(out, "{indent}{mp}{simple_cls}({})", param_sig_parts.join(", "));
        } else {
            let display_name = renamed
                .get(&method.method_idx)
                .map(|(_, custom)| custom.as_str())
                .unwrap_or(mname);
            let _ = write!(
                out,
                "{indent}{mp}{} {display_name}({})",
                short_type_name(ret_desc),
                param_sig_parts.join(", ")
            );
        }
    }

    let Some(code) = &method.code else {
        if (method.access_flags & ACC_NATIVE) != 0 {
            let jni = super::jni_export_name(&cls.class_desc, mname, None);
            let _ = writeln!(out, "; // JNI: {jni}");
        } else if (method.access_flags & ACC_ABSTRACT) != 0 || is_iface {
            out.push_str(";\n");
        } else {
            out.push_str(" {}\n");
        }
        return out;
    };

    out.push_str(" {\n");

    let mut initial_regs: HashMap<u16, RegVal> = HashMap::new();
    let mut reg_names: HashMap<u16, String> = HashMap::new();
    let first_param = code.registers_size.saturating_sub(code.ins_size);
    let mut cur_reg = first_param;
    if !is_static {
        initial_regs.insert(
            cur_reg,
            RegVal::var("this".to_string(), ValTy::Object(cls.class_desc.clone())),
        );
        reg_names.insert(cur_reg, "this".to_string());
        cur_reg = cur_reg.saturating_add(1);
    }
    for (desc, pname) in param_descs.iter().zip(param_names.iter()) {
        initial_regs.insert(cur_reg, RegVal::var(pname.clone(), ValTy::from_desc(desc)));
        reg_names.insert(cur_reg, pname.clone());
        cur_reg = cur_reg.saturating_add(type_reg_width(desc));
    }

    let insns = bytecode::decode(&code.insns);
    if !insns.is_empty() {
        let mut lifter = MethodLifter {
            dex,
            cls,
            code,
            insns: &insns,
            ret_ty,
            resources,
            renamed,
            initial_regs,
            reg_names,
        };
        let body = flatten_else_if(&lifter.decompile(&format!("{indent}    ")));
        out.push_str(&body);
    }

    let _ = writeln!(out, "{indent}}}");
    out
}

fn is_valid_java_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

// ---------------------------------------------------------------------------
// CFG construction & structured lifting
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Term {
    Fallthrough(usize),
    Goto(usize),
    Cond {
        cond: String,
        then_pc: usize,
        else_pc: usize,
    },
    Switch {
        expr: String,
        cases: Vec<(i32, usize)>,
        default_pc: usize,
    },
    Return,
    Throw,
    End,
}

struct MethodLifter<'a> {
    dex: &'a DexFile,
    cls: &'a ClassDef,
    code: &'a CodeItem,
    insns: &'a [Instr],
    ret_ty: ValTy,
    resources: Option<&'a super::arsc::ResourceTable>,
    renamed: &'a RenamedMethods,
    initial_regs: HashMap<u16, RegVal>,
    reg_names: HashMap<u16, String>,
}

impl<'a> MethodLifter<'a> {
    fn decompile(&mut self, base_indent: &str) -> String {
        let mut pc_to_idx: HashMap<usize, usize> = HashMap::new();
        for (i, ins) in self.insns.iter().enumerate() {
            pc_to_idx.insert(ins.pc, i);
        }

        // Collect all branch/switch/try/catch targets as block leaders.
        let mut leaders: BTreeSet<usize> = BTreeSet::new();
        leaders.insert(self.insns[0].pc);
        let mut back_targets: HashSet<usize> = HashSet::new();
        let mut try_starts: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut catch_pcs: HashSet<usize> = HashSet::new();

        for (ti, t) in self.code.tries.iter().enumerate() {
            let start = t.start_addr as usize;
            let end = start.saturating_add(t.insn_count as usize);
            leaders.insert(start);
            leaders.insert(end);
            try_starts.entry(start).or_default().push(ti);
            for h in &t.handlers {
                leaders.insert(h.addr as usize);
                catch_pcs.insert(h.addr as usize);
            }
            if let Some(ca) = t.catch_all_addr {
                leaders.insert(ca as usize);
                catch_pcs.insert(ca as usize);
            }
        }

        for ins in self.insns {
            let next_pc = ins.pc + ins.len;
            match ins.operand {
                Operand::Branch(tgt) => {
                    let tgt = tgt as usize;
                    leaders.insert(tgt);
                    leaders.insert(next_pc);
                    if tgt <= ins.pc {
                        back_targets.insert(tgt);
                    }
                }
                Operand::Payload(p) if matches!(ins.opcode, 0x2b | 0x2c) => {
                    leaders.insert(next_pc);
                    let pairs = if ins.opcode == 0x2b {
                        decode_packed_switch(&self.code.insns, ins.pc, p as usize)
                    } else {
                        decode_sparse_switch(&self.code.insns, ins.pc, p as usize)
                    };
                    if let Some(pairs) = pairs {
                        for (_, tgt) in pairs {
                            leaders.insert(tgt as usize);
                        }
                    }
                }
                _ if matches!(ins.opcode, 0x0e..=0x11 | 0x27) => {
                    leaders.insert(next_pc);
                }
                _ => {}
            }
        }

        // Build the basic-block CFG once and run Kire's shared SSA dominators,
        // post-dominators, and def-use register web-splitting (`decompile::ssa`).
        let ssa_info = self.analyze_cfg_ssa(&pc_to_idx, &leaders);

        let mut out = String::new();
        let mut regs = self.initial_regs.clone();
        let mut declared: HashSet<String> = self.reg_names.values().cloned().collect();
        let mut walk = WalkState {
            visited: HashSet::new(),
            used_labels: HashSet::new(),
            emitted_tries: HashSet::new(),
            fuel: 4000,
        };

        let ctx = EmitState {
            pc_to_idx: &pc_to_idx,
            leaders: &leaders,
            back_targets: &back_targets,
            try_starts: &try_starts,
            catch_pcs: &catch_pcs,
            def_web_at_pc: &ssa_info.def_web_at_pc,
            web_writes: &ssa_info.web_writes,
            web_reads: &ssa_info.web_reads,
            web_join_live: &ssa_info.web_join_live,
            ipdom_pc: &ssa_info.ipdom_pc,
        };

        let mut stmts_out = String::new();
        self.emit_region(
            &ctx,
            RegionBounds {
                start_pc: self.insns[0].pc,
                stop_pc: None,
                loop_break_pc: None,
                indent: base_indent,
            },
            &mut regs,
            &mut declared,
            &mut walk,
            &mut stmts_out,
        );

        // Trim redundant trailing `return;` on void methods / constructors
        let trimmed = stmts_out.trim_end();
        let bare_ret = format!("{base_indent}return;");
        if self.ret_ty == ValTy::Unknown && trimmed.ends_with(&bare_ret) {
            let cut = trimmed.len() - bare_ret.len();
            out.push_str(&trimmed[..cut]);
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(&stmts_out);
        }
        out
    }

    /// Build the method's basic-block CFG and run Kire's shared SSA dominators,
    /// post-dominators, and def-use register web-splitting (`crate::decompile::ssa`).
    fn analyze_cfg_ssa(
        &self,
        pc_to_idx: &HashMap<usize, usize>,
        leaders: &BTreeSet<usize>,
    ) -> DexSsaInfo {
        let block_pcs: Vec<usize> = leaders
            .iter()
            .copied()
            .filter(|pc| pc_to_idx.contains_key(pc))
            .collect();
        let pc_to_bid: HashMap<usize, usize> = block_pcs
            .iter()
            .enumerate()
            .map(|(i, &pc)| (pc, i))
            .collect();
        let n = block_pcs.len();
        let mut normal_succs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut block_ops: Vec<Vec<(Vec<u16>, Vec<u16>)>> = vec![Vec::new(); n];
        let mut slot_pcs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut block_ranges: Vec<(usize, usize)> = vec![(0, 0); n];

        for (bid, &bpc) in block_pcs.iter().enumerate() {
            let Some(&start_idx) = pc_to_idx.get(&bpc) else {
                continue;
            };
            let mut end_pc = bpc;
            for ins in &self.insns[start_idx..] {
                if ins.pc != bpc && leaders.contains(&ins.pc) {
                    if let Some(&sbid) = pc_to_bid.get(&ins.pc)
                        && !normal_succs[bid].contains(&sbid)
                    {
                        normal_succs[bid].push(sbid);
                    }
                    break;
                }
                if matches!(ins.operand, Operand::PseudoPayload(_)) {
                    break;
                }
                end_pc = ins.pc + ins.len;

                // Classify per-instruction register defs and uses for SSA web-splitting.
                let is_init_call = matches!(ins.opcode, 0x70 | 0x76)
                    && match ins.operand {
                        Operand::Method(m) | Operand::MethodProto(m, _) => self
                            .dex
                            .methods
                            .get(m as usize)
                            .is_some_and(|mid| mid.name == "<init>"),
                        _ => false,
                    };
                let (defs, uses) = if is_init_call && let Some(&r0) = ins.regs.first() {
                    // `new-instance r0; invoke-direct {r0, ...}, <init>` mutates `r0` in place.
                    (vec![r0], ins.regs.clone())
                } else if ins_writes_r0(ins.opcode) && let Some(&r0) = ins.regs.first() {
                    let mut u = ins.regs[1..].to_vec();
                    if matches!(ins.opcode, 0xb0..=0xcf) {
                        u.push(r0);
                    }
                    (vec![r0], u)
                } else {
                    (Vec::new(), ins.regs.clone())
                };
                block_ops[bid].push((defs, uses));
                slot_pcs[bid].push(ins.pc);

                let next_pc = ins.pc + ins.len;
                match ins.operand {
                    Operand::Branch(t) => {
                        if let Some(&sbid) = pc_to_bid.get(&(t as usize))
                            && !normal_succs[bid].contains(&sbid)
                        {
                            normal_succs[bid].push(sbid);
                        }
                        if !matches!(ins.opcode, 0x28..=0x2a)
                            && let Some(&sbid) = pc_to_bid.get(&next_pc)
                            && !normal_succs[bid].contains(&sbid)
                        {
                            normal_succs[bid].push(sbid);
                        }
                        break;
                    }
                    Operand::Payload(p) if matches!(ins.opcode, 0x2b | 0x2c) => {
                        let pairs = if ins.opcode == 0x2b {
                            decode_packed_switch(&self.code.insns, ins.pc, p as usize)
                        } else {
                            decode_sparse_switch(&self.code.insns, ins.pc, p as usize)
                        };
                        if let Some(pairs) = pairs {
                            for (_, tgt) in pairs {
                                if let Some(&sbid) = pc_to_bid.get(&(tgt as usize))
                                    && !normal_succs[bid].contains(&sbid)
                                {
                                    normal_succs[bid].push(sbid);
                                }
                            }
                        }
                        if let Some(&sbid) = pc_to_bid.get(&next_pc)
                            && !normal_succs[bid].contains(&sbid)
                        {
                            normal_succs[bid].push(sbid);
                        }
                        break;
                    }
                    _ if matches!(ins.opcode, 0x0e..=0x11 | 0x27) => break,
                    _ => {}
                }
            }
            block_ranges[bid] = (bpc, end_pc);
        }

        // For SSA web-splitting, include exception edges (`try` block -> `catch` handlers)
        // so live values flowing from `try` into `catch` stay in the same web.
        let mut ssa_succs = normal_succs.clone();
        for tr in &self.code.tries {
            let t_start = tr.start_addr as usize;
            let t_end = t_start.saturating_add(tr.insn_count as usize);
            let mut handlers: Vec<usize> = tr
                .handlers
                .iter()
                .filter_map(|h| pc_to_bid.get(&(h.addr as usize)).copied())
                .collect();
            if let Some(ca) = tr.catch_all_addr
                && let Some(&cbid) = pc_to_bid.get(&(ca as usize))
            {
                handlers.push(cbid);
            }
            if handlers.is_empty() {
                continue;
            }
            for (bid, &(b_start, b_end)) in block_ranges.iter().enumerate() {
                if b_start < t_end && b_end > t_start {
                    for &hbid in &handlers {
                        if !ssa_succs[bid].contains(&hbid) {
                            ssa_succs[bid].push(hbid);
                        }
                    }
                }
            }
        }

        let ssa_graph = crate::decompile::ssa::Graph::from_succs(ssa_succs);
        let entry_regs: Vec<u16> = self.initial_regs.keys().copied().collect();
        let webs = crate::decompile::ssa::split_register_webs(&ssa_graph, &block_ops, &entry_regs);

        let mut def_web_at_pc: HashMap<(usize, u16), u16> = HashMap::new();
        for ((bi, si, reg), widx) in webs.def_web {
            if let Some(&pc) = slot_pcs.get(bi).and_then(|v| v.get(si)) {
                def_web_at_pc.insert((pc, reg), widx);
            }
        }
        let web_writes: HashMap<(u16, u16), usize> = webs.web_writes.into_iter().collect();
        let web_reads: HashMap<(u16, u16), usize> = webs.web_reads.into_iter().collect();
        let web_join_live: HashSet<(u16, u16)> = webs.web_join_live.into_iter().collect();

        // Post-dominators over the non-exception CFG give exact `if`/`else` merge points.
        let ipdom = crate::decompile::ssa::post_dominators(&normal_succs);
        let mut ipdom_pc: HashMap<usize, usize> = HashMap::new();
        for (bid, p) in ipdom.into_iter().enumerate() {
            if let Some(pbid) = p {
                ipdom_pc.insert(block_pcs[bid], block_pcs[pbid]);
            }
        }

        DexSsaInfo {
            def_web_at_pc,
            web_writes,
            web_reads,
            web_join_live,
            ipdom_pc,
        }
    }

    fn web_name_for(&self, ctx: &EmitState, reg: u16, pc: usize) -> String {
        let base = self.local_name_for(reg, pc);
        let web_idx = ctx.def_web_at_pc.get(&(pc, reg)).copied().unwrap_or(0);
        if web_idx == 0 {
            if base == "this" {
                format!("v{reg}")
            } else {
                base
            }
        } else if base == "this" || self.reg_names.contains_key(&reg) {
            // Parameter register reused for a brand-new unrelated local web:
            // give it a fresh `v{reg}` name instead of clobbering `this` or `arg0`.
            if web_idx == 1 {
                format!("v{reg}")
            } else {
                format!("v{reg}_{web_idx}")
            }
        } else {
            format!("{base}_{}", web_idx + 1)
        }
    }

    /// True if `reg` (written at `def_idx`) is consumed in the same basic block before
    /// any intervening instruction with side effects (`invoke`, field/array store, `throw`,
    /// `monitor`, `new-instance`), allowing safe inline folding of single-use expressions.
    fn is_consumed_before_side_effect(&self, ctx: &EmitState, def_idx: usize, reg: u16) -> bool {
        let mut saw_cast = false;
        for ins in self.insns.get(def_idx + 1..).unwrap_or(&[]) {
            if ctx.leaders.contains(&ins.pc) || matches!(ins.operand, Operand::PseudoPayload(_)) {
                return false;
            }
            // `check-cast reg, T` refines `reg` in place; allow one cast before the consumer.
            if ins.opcode == 0x1f && ins.regs.first() == Some(&reg) {
                if saw_cast {
                    return false;
                }
                saw_cast = true;
                continue;
            }
            // Pure literals written to other registers have no side effects.
            if matches!(ins.opcode, 0x12..=0x1c) && ins.regs.first() != Some(&reg) {
                continue;
            }
            // Check if this instruction reads `reg` (including `/2addr` ops).
            let reads_reg = if ins_writes_r0(ins.opcode) && ins.regs.first() == Some(&reg) {
                matches!(ins.opcode, 0xb0..=0xcf) || ins.regs[1..].contains(&reg)
            } else {
                ins.regs.contains(&reg)
            };
            if reads_reg {
                return !self.reg_read_later_in_block(ctx, def_idx + 1, reg)
                    || (saw_cast
                        && !self.reg_read_later_in_block(
                            ctx,
                            ctx.pc_to_idx.get(&ins.pc).copied().unwrap_or(def_idx + 1) + 1,
                            reg,
                        ));
            }
            // Any side-effecting or control-flow instruction blocks folding across it.
            if matches!(
                ins.opcode,
                0x0e..=0x11
                    | 0x1d..=0x1e
                    | 0x22
                    | 0x24..=0x2c
                    | 0x32..=0x3d
                    | 0x4b..=0x51
                    | 0x59..=0x5f
                    | 0x67..=0x78
                    | 0xfa..=0xfb
            ) {
                return false;
            }
            // Rewriting `reg` before reading it means dead value.
            if ins_writes_r0(ins.opcode) && ins.regs.first() == Some(&reg) {
                return false;
            }
        }
        false
    }

    fn local_name_for(&self, reg: u16, pc: usize) -> String {
        if let Some(n) = self.reg_names.get(&reg) {
            return n.clone();
        }
        if let Some(dbg) = &self.code.debug_info {
            for lv in &dbg.local_vars {
                if lv.reg == reg
                    && (pc as u32) >= lv.start_pc
                    && (pc as u32) <= lv.end_pc
                    && is_valid_java_ident(&lv.name)
                {
                    return lv.name.clone();
                }
            }
        }
        format!("v{reg}")
    }

    fn local_type_for(&self, reg: u16, pc: usize) -> Option<ValTy> {
        if let Some(dbg) = &self.code.debug_info {
            for lv in &dbg.local_vars {
                if lv.reg == reg && (pc as u32) >= lv.start_pc && (pc as u32) <= lv.end_pc {
                    return Some(ValTy::from_desc(&lv.type_desc));
                }
            }
        }
        None
    }

    fn read_reg(&self, regs: &HashMap<u16, RegVal>, reg: u16, pc: usize) -> RegVal {
        regs.get(&reg)
            .cloned()
            .unwrap_or_else(|| RegVal::var(self.local_name_for(reg, pc), ValTy::Unknown))
    }

    fn assign_reg(
        &self,
        ctx: &EmitState,
        dst: &mut AssignBuf<'_>,
        reg: u16,
        mut val: RegVal,
        pc: usize,
        cur_idx: Option<usize>,
    ) {
        let regs = &mut *dst.regs;
        let declared = &mut *dst.declared;
        let indent = dst.indent;
        let out = &mut *dst.out;
        if val.ty == ValTy::Unknown
            && let Some(dbg_ty) = self.local_type_for(reg, pc)
        {
            val.ty = dbg_ty;
        }
        // Keep uninitialized `new-instance` and `StringBuilder` chains deferred until consumed.
        if val.uninit_type.is_some() || val.sb_parts.is_some() {
            regs.insert(reg, val);
            return;
        }
        let has_debug_name = self.code.debug_info.as_ref().is_some_and(|d| {
            d.local_vars
                .iter()
                .any(|lv| lv.reg == reg && (pc as u32) >= lv.start_pc && (pc as u32) <= lv.end_pc)
        });
        let web_idx = ctx.def_web_at_pc.get(&(pc, reg)).copied().unwrap_or(0);
        let web_key = (reg, web_idx);
        let w_writes = ctx.web_writes.get(&web_key).copied().unwrap_or(1);
        let w_reads = ctx.web_reads.get(&web_key).copied().unwrap_or(1);
        let is_join_live = ctx.web_join_live.contains(&web_key);

        // Pure literals (const*, const-string, const-class) stay inline unless this web
        // reaches a CFG join (φ node).
        if val.is_const && !has_debug_name && !is_join_live {
            regs.insert(reg, val);
            return;
        }

        // Single-def, single-use (or cast+single-use) webs fold inline when safe and compact
        // so chains like `((CheckBox) this.findViewById(R.id.cb)).isChecked()` stay crisp.
        let single_def_local = w_writes == 1 && !is_join_live && !has_debug_name;
        if single_def_local && w_reads <= 2 {
            let has_call = val.expr.contains('(');
            let compact = val.expr.len() <= if has_call { 96 } else { 80 };
            if compact {
                let safe_to_fold = if !has_call {
                    w_reads == 1
                } else {
                    cur_idx.is_some_and(|idx| self.is_consumed_before_side_effect(ctx, idx, reg))
                };
                if safe_to_fold {
                    regs.insert(reg, val);
                    return;
                }
            }
        }

        let is_materialized = w_writes > 1 || w_reads > 1 || is_join_live;
        let should_emit = !val.is_simple || is_materialized || has_debug_name;
        if should_emit && (is_materialized || has_debug_name || val.expr.contains('(')) {
            let name = self.web_name_for(ctx, reg, pc);
            let rhs = val.render_as(&val.ty);
            if rhs != name {
                // If an active `StringBuilder` chain in another register references `name`,
                // snapshot `name` before overwriting it so `.toString()` doesn't read the new value.
                let sb_refs_name = regs.iter().any(|(&r, rv)| {
                    r != reg
                        && rv
                            .sb_parts
                            .as_ref()
                            .is_some_and(|parts| parts.iter().any(|p| p == &name))
                });
                if sb_refs_name {
                    let mut snap = format!("{name}_sb");
                    let mut k = 1usize;
                    while declared.contains(&snap) {
                        snap = format!("{name}_sb{k}");
                        k += 1;
                    }
                    let old_ty = regs
                        .get(&reg)
                        .map(|rv| rv.ty.java_name())
                        .unwrap_or_else(|| "Object".to_string());
                    declared.insert(snap.clone());
                    let _ = writeln!(out, "{indent}{old_ty} {snap} = {name};");
                    for (&r, rv) in regs.iter_mut() {
                        if r != reg
                            && let Some(parts) = rv.sb_parts.as_mut()
                        {
                            for p in parts.iter_mut() {
                                if p == &name {
                                    *p = snap.clone();
                                }
                            }
                        }
                    }
                }
                if declared.insert(name.clone()) {
                    let ty_s = val.ty.java_name();
                    let _ = writeln!(out, "{indent}{ty_s} {name} = {rhs};");
                } else {
                    let _ = writeln!(out, "{indent}{name} = {rhs};");
                }
            }
            let mut stored = RegVal::var(name, val.ty);
            stored.const_val = val.const_val;
            stored.raw_lit = val.raw_lit;
            stored.new_array_elem = val.new_array_elem;
            regs.insert(reg, stored);
        } else {
            regs.insert(reg, val);
        }
    }

    fn emit_region(
        &self,
        ctx: &EmitState,
        bounds: RegionBounds<'_>,
        regs: &mut HashMap<u16, RegVal>,
        declared: &mut HashSet<String>,
        walk: &mut WalkState,
        out: &mut String,
    ) {
        let RegionBounds {
            start_pc,
            stop_pc,
            loop_break_pc,
            indent,
        } = bounds;
        let mut pc = start_pc;
        while walk.fuel > 0 {
            walk.fuel -= 1;
            if stop_pc.is_some_and(|s| pc == s) {
                return;
            }
            if !ctx.pc_to_idx.contains_key(&pc) {
                return;
            }

            // Check if a try block begins at `pc` (and hasn't been wrapped yet).
            if let Some(t_indices) = ctx.try_starts.get(&pc)
                && let Some(&ti) = t_indices.iter().find(|ti| !walk.emitted_tries.contains(ti))
            {
                walk.emitted_tries.insert(ti);
                let tr = &self.code.tries[ti];
                let try_end = (tr.start_addr as usize).saturating_add(tr.insn_count as usize);
                let try_merge = self.find_try_merge_pc(ctx, tr, try_end, stop_pc);
                let catch_stop = try_merge.or(stop_pc);
                let inner_indent = format!("{indent}    ");

                // Pattern: `monitor-enter lock` immediately before a catch-all try whose
                // handler only does `[move-exception?, monitor-exit, throw]` ->
                // emit clean `synchronized (lock) { ... }`.
                if let Some(lock_reg) = self.sync_try_lock_reg(ctx, tr) {
                    let lock_expr = self.read_reg(regs, lock_reg, pc).expr;
                    let _ = writeln!(out, "{indent}synchronized ({lock_expr}) {{");
                    let mut tregs = regs.clone();
                    let mut tdecl = declared.clone();
                    let mut try_body = String::new();
                    self.emit_region(
                        ctx,
                        RegionBounds {
                            start_pc: pc,
                            stop_pc: Some(try_end),
                            loop_break_pc,
                            indent: &inner_indent,
                        },
                        &mut tregs,
                        &mut tdecl,
                        walk,
                        &mut try_body,
                    );
                    out.push_str(&try_body);
                    let _ = writeln!(out, "{indent}}}");
                    if let Some(m) = try_merge
                        && stop_pc != Some(m)
                        && !walk.visited.contains(&m)
                    {
                        if !ends_with_unconditional_exit(&try_body) {
                            *regs = tregs;
                        }
                        pc = m;
                        continue;
                    }
                    return;
                }

                let _ = writeln!(out, "{indent}try {{");
                let mut tregs = regs.clone();
                let mut tdecl = declared.clone();
                let mut try_body = String::new();
                self.emit_region(
                    ctx,
                    RegionBounds {
                        start_pc: pc,
                        stop_pc: Some(try_end),
                        loop_break_pc,
                        indent: &inner_indent,
                    },
                    &mut tregs,
                    &mut tdecl,
                    walk,
                    &mut try_body,
                );
                out.push_str(&try_body);
                let mut merge_branches: Vec<HashMap<u16, RegVal>> = Vec::new();
                if !ends_with_unconditional_exit(&try_body) {
                    merge_branches.push(tregs);
                }
                // Emit catch handlers
                for h in &tr.handlers {
                    let hpc = h.addr as usize;
                    let ex_ty = short_class_name(&h.type_desc);
                    let mut hregs = regs.clone();
                    let mut hdecl = declared.clone();
                    let ex_var = self.peek_move_exception(ctx, hpc).unwrap_or_else(|| "e".to_string());
                    let _ = writeln!(out, "{indent}}} catch ({ex_ty} {ex_var}) {{");
                    if Some(hpc) != try_merge {
                        let start = if let Some((ex_reg, next_hpc)) = self.consume_move_exception(ctx, hpc) {
                            hregs.insert(
                                ex_reg,
                                RegVal::var(ex_var.clone(), ValTy::Object(h.type_desc.clone())),
                            );
                            hdecl.insert(ex_var);
                            next_hpc
                        } else {
                            hpc
                        };
                        let mut catch_body = String::new();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: start,
                                stop_pc: catch_stop,
                                loop_break_pc,
                                indent: &inner_indent,
                            },
                            &mut hregs,
                            &mut hdecl,
                            walk,
                            &mut catch_body,
                        );
                        out.push_str(&catch_body);
                        if !ends_with_unconditional_exit(&catch_body) {
                            merge_branches.push(hregs);
                        }
                    } else {
                        merge_branches.push(hregs);
                    }
                }
                if let Some(ca) = tr.catch_all_addr {
                    let capc = ca as usize;
                    let mut hregs = regs.clone();
                    let mut hdecl = declared.clone();
                    let ex_var = self.peek_move_exception(ctx, capc).unwrap_or_else(|| "th".to_string());
                    let mut catch_body = String::new();
                    if Some(capc) != try_merge {
                        let start = if let Some((ex_reg, next_pc)) = self.consume_move_exception(ctx, capc) {
                            hregs.insert(
                                ex_reg,
                                RegVal::var(ex_var.clone(), ValTy::Object("Ljava/lang/Throwable;".into())),
                            );
                            hdecl.insert(ex_var.clone());
                            next_pc
                        } else {
                            capc
                        };
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: start,
                                stop_pc: catch_stop,
                                loop_break_pc,
                                indent: &inner_indent,
                            },
                            &mut hregs,
                            &mut hdecl,
                            walk,
                            &mut catch_body,
                        );
                        if !ends_with_unconditional_exit(&catch_body) {
                            merge_branches.push(hregs);
                        }
                    } else {
                        merge_branches.push(hregs);
                    }
                    // Pattern: catch-all handler whose body is `<cleanup>; throw ex;`
                    // without otherwise referencing `ex` -> Java `finally { <cleanup> }`.
                    let rethrow_line = format!("{inner_indent}throw {ex_var};\n");
                    if let Some(cleanup) = catch_body.strip_suffix(&rethrow_line)
                        && !cleanup.trim().is_empty()
                        && !contains_ident(cleanup, &ex_var)
                    {
                        let _ = writeln!(out, "{indent}}} finally {{");
                        out.push_str(cleanup);
                    } else {
                        let _ = writeln!(out, "{indent}}} catch (Throwable {ex_var}) {{");
                        out.push_str(&catch_body);
                    }
                }
                let _ = writeln!(out, "{indent}}}");
                if let Some(m) = try_merge
                    && stop_pc != Some(m)
                    && !walk.visited.contains(&m)
                {
                    merge_branch_regs(regs, &merge_branches);
                    pc = m;
                    continue;
                }
                return;
            }

            if !walk.visited.insert(pc) {
                if loop_break_pc == Some(pc) {
                    let _ = writeln!(out, "{indent}break;");
                } else if self.is_small_exit_tail(ctx, pc) {
                    let mut tail_walk = WalkState {
                        visited: HashSet::new(),
                        used_labels: HashSet::new(),
                        emitted_tries: walk.emitted_tries.clone(),
                        fuel: walk.fuel.min(64),
                    };
                    self.emit_region(
                        ctx,
                        RegionBounds {
                            start_pc: pc,
                            stop_pc,
                            loop_break_pc,
                            indent,
                        },
                        regs,
                        declared,
                        &mut tail_walk,
                        out,
                    );
                    walk.fuel = walk.fuel.saturating_sub(64usize.saturating_sub(tail_walk.fuel));
                } else if walk.used_labels.insert(pc) {
                    let _ = writeln!(out, "{indent}// goto L_{pc:04x};");
                }
                return;
            }

            // Detect simple `while (cond) { body }` loop header (back-edge target whose
            // block ends with a conditional branch jumping forward out of the loop).
            let is_loop_head = ctx.back_targets.contains(&pc);
            let inner_indent = format!("{indent}    ");
            let mut block_out = String::new();
            let mut loop_regs = regs.clone();
            let mut loop_decl = declared.clone();
            let term = self.lift_block(
                ctx,
                pc,
                if is_loop_head { &inner_indent } else { indent },
                if is_loop_head { &mut loop_regs } else { regs },
                if is_loop_head { &mut loop_decl } else { declared },
                &mut block_out,
            );

            if is_loop_head
                && let Term::Cond {
                    cond,
                    then_pc,
                    else_pc,
                } = &term
            {
                let (exit_pc, body_pc, loop_cond) = if *then_pc > *else_pc && self.reaches_back(ctx, *else_pc, pc) {
                    (*then_pc, *else_pc, negate_java_cond(cond))
                } else if *else_pc > *then_pc && self.reaches_back(ctx, *then_pc, pc) {
                    (*else_pc, *then_pc, cond.clone())
                } else {
                    (usize::MAX, 0, String::new())
                };
                if exit_pc != usize::MAX {
                    let pre = block_out.trim();
                    if pre.is_empty() {
                        let _ = writeln!(out, "{indent}while ({loop_cond}) {{");
                    } else {
                        let _ = writeln!(out, "{indent}while (true) {{");
                        out.push_str(&block_out);
                        let _ = writeln!(
                            out,
                            "{indent}    if ({}) break;",
                            negate_java_cond(&loop_cond)
                        );
                    }
                    let mut bregs = loop_regs.clone();
                    let mut bdecl = loop_decl.clone();
                    self.emit_region(
                        ctx,
                        RegionBounds {
                            start_pc: body_pc,
                            stop_pc: Some(pc),
                            loop_break_pc: Some(exit_pc),
                            indent: &inner_indent,
                        },
                        &mut bregs,
                        &mut bdecl,
                        walk,
                        out,
                    );
                    let _ = writeln!(out, "{indent}}}");
                    pc = exit_pc;
                    continue;
                }
            }

            if is_loop_head {
                *regs = loop_regs;
                *declared = loop_decl;
                for line in block_out.lines() {
                    let _ = writeln!(out, "{}", line.strip_prefix("    ").unwrap_or(line));
                }
            } else {
                out.push_str(&block_out);
            }

            match term {
                Term::Fallthrough(next) => {
                    pc = next;
                }
                Term::Goto(tgt) => {
                    if stop_pc == Some(tgt) {
                        return;
                    }
                    if loop_break_pc == Some(tgt) {
                        let _ = writeln!(out, "{indent}break;");
                        return;
                    }
                    if tgt <= pc {
                        // A backward `goto` to a non-loop shared exit tail (e.g. R8 merging
                        // `return foo(...)` across branches): emit the tail cleanly instead of dropping it.
                        if !self.reaches_back(ctx, tgt, pc) && self.is_small_exit_tail(ctx, tgt) {
                            let mut tail_walk = WalkState {
                                visited: HashSet::new(),
                                used_labels: HashSet::new(),
                                emitted_tries: walk.emitted_tries.clone(),
                                fuel: walk.fuel.min(64),
                            };
                            self.emit_region(
                                ctx,
                                RegionBounds {
                                    start_pc: tgt,
                                    stop_pc,
                                    loop_break_pc,
                                    indent,
                                },
                                regs,
                                declared,
                                &mut tail_walk,
                                out,
                            );
                            walk.fuel =
                                walk.fuel.saturating_sub(64usize.saturating_sub(tail_walk.fuel));
                        }
                        return;
                    }
                    pc = tgt;
                }
                Term::Cond {
                    cond,
                    then_pc,
                    else_pc,
                } => {
                    let merge_pc = self.find_merge_pc(ctx, pc, then_pc, else_pc, stop_pc);
                    let mut cond_branches: Vec<HashMap<u16, RegVal>> = Vec::new();
                    if Some(then_pc) == merge_pc {
                        let _ = writeln!(out, "{indent}if ({}) {{", negate_java_cond(&cond));
                        let mut bregs = regs.clone();
                        let mut bdecl = declared.clone();
                        let mut body = String::new();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: else_pc,
                                stop_pc: merge_pc,
                                loop_break_pc,
                                indent: &inner_indent,
                            },
                            &mut bregs,
                            &mut bdecl,
                            walk,
                            &mut body,
                        );
                        out.push_str(&body);
                        let _ = writeln!(out, "{indent}}}");
                        if !ends_with_unconditional_exit(&body) {
                            cond_branches.push(bregs);
                        }
                        cond_branches.push(regs.clone());
                    } else if Some(else_pc) == merge_pc {
                        let _ = writeln!(out, "{indent}if ({cond}) {{");
                        let mut bregs = regs.clone();
                        let mut bdecl = declared.clone();
                        let mut body = String::new();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: then_pc,
                                stop_pc: merge_pc,
                                loop_break_pc,
                                indent: &inner_indent,
                            },
                            &mut bregs,
                            &mut bdecl,
                            walk,
                            &mut body,
                        );
                        out.push_str(&body);
                        let _ = writeln!(out, "{indent}}}");
                        if !ends_with_unconditional_exit(&body) {
                            cond_branches.push(bregs);
                        }
                        cond_branches.push(regs.clone());
                    } else {
                        let (if_cond, first_pc, second_pc) = if else_pc < then_pc {
                            (negate_java_cond(&cond), else_pc, then_pc)
                        } else {
                            (cond, then_pc, else_pc)
                        };
                        let mut r1 = regs.clone();
                        let mut d1 = declared.clone();
                        let mut first_body = String::new();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: first_pc,
                                stop_pc: merge_pc,
                                loop_break_pc,
                                indent: &inner_indent,
                            },
                            &mut r1,
                            &mut d1,
                            walk,
                            &mut first_body,
                        );
                        let _ = writeln!(out, "{indent}if ({if_cond}) {{");
                        out.push_str(&first_body);
                        if ends_with_unconditional_exit(&first_body) {
                            let _ = writeln!(out, "{indent}}}");
                            let mut r2 = regs.clone();
                            let mut d2 = declared.clone();
                            let mut second_body = String::new();
                            self.emit_region(
                                ctx,
                                RegionBounds {
                                    start_pc: second_pc,
                                    stop_pc: merge_pc,
                                    loop_break_pc,
                                    indent,
                                },
                                &mut r2,
                                &mut d2,
                                walk,
                                &mut second_body,
                            );
                            out.push_str(&second_body);
                            if !ends_with_unconditional_exit(&second_body) {
                                *regs = r2;
                                *declared = d2;
                            }
                        } else {
                            let _ = writeln!(out, "{indent}}} else {{");
                            let mut r2 = regs.clone();
                            let mut d2 = declared.clone();
                            let mut second_body = String::new();
                            self.emit_region(
                                ctx,
                                RegionBounds {
                                    start_pc: second_pc,
                                    stop_pc: merge_pc,
                                    loop_break_pc,
                                    indent: &inner_indent,
                                },
                                &mut r2,
                                &mut d2,
                                walk,
                                &mut second_body,
                            );
                            out.push_str(&second_body);
                            let _ = writeln!(out, "{indent}}}");
                            cond_branches.push(r1);
                            if !ends_with_unconditional_exit(&second_body) {
                                cond_branches.push(r2);
                            }
                        }
                    }
                    match merge_pc {
                        Some(m) if stop_pc != Some(m) => {
                            merge_branch_regs(regs, &cond_branches);
                            pc = m;
                        }
                        _ => return,
                    }
                }
                Term::Switch {
                    expr,
                    cases,
                    default_pc,
                } => {
                    let mut by_target: BTreeMap<usize, Vec<i32>> = BTreeMap::new();
                    for (k, t) in cases {
                        by_target.entry(t).or_default().push(k);
                    }
                    let merge_pc = self.find_switch_merge(ctx, &by_target, default_pc, stop_pc);
                    let case_indent = format!("{indent}        ");
                    let _ = writeln!(out, "{indent}switch ({expr}) {{");
                    for (&tgt, keys) in &by_target {
                        for k in keys {
                            let _ = writeln!(out, "{indent}    case {k}:");
                        }
                        let mut cregs = regs.clone();
                        let mut cdecl = declared.clone();
                        let mut case_body = String::new();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: tgt,
                                stop_pc: merge_pc,
                                loop_break_pc: merge_pc,
                                indent: &case_indent,
                            },
                            &mut cregs,
                            &mut cdecl,
                            walk,
                            &mut case_body,
                        );
                        out.push_str(&case_body);
                        let last = case_body.trim_end();
                        if !last.ends_with("return;")
                            && !last.contains("return ")
                            && !last.ends_with("break;")
                            && !last.ends_with("throw ")
                        {
                            let _ = writeln!(out, "{indent}        break;");
                        }
                    }
                    if Some(default_pc) != merge_pc && !by_target.contains_key(&default_pc) {
                        let _ = writeln!(out, "{indent}    default:");
                        let mut dregs = regs.clone();
                        let mut ddecl = declared.clone();
                        self.emit_region(
                            ctx,
                            RegionBounds {
                                start_pc: default_pc,
                                stop_pc: merge_pc,
                                loop_break_pc: merge_pc,
                                indent: &case_indent,
                            },
                            &mut dregs,
                            &mut ddecl,
                            walk,
                            out,
                        );
                    }
                    let _ = writeln!(out, "{indent}}}");
                    match merge_pc {
                        Some(m) if stop_pc != Some(m) => pc = m,
                        _ => return,
                    }
                }
                Term::Return | Term::Throw | Term::End => return,
            }
        }
    }

    /// If `tr` is the synthetic catch-all try block emitted by `javac`/`d8` for a
    /// Java `synchronized (lock) { ... }` block (`monitor-enter lock` right before
    /// `tr.start_addr`, no typed catches, and a catch-all handler that only executes
    /// `move-exception? ; monitor-exit ; throw`), return `Some(lock_reg)`.
    fn sync_try_lock_reg(&self, ctx: &EmitState, tr: &super::TryItem) -> Option<u16> {
        if !tr.handlers.is_empty() {
            return None;
        }
        let ca = tr.catch_all_addr? as usize;
        let &t_idx = ctx.pc_to_idx.get(&(tr.start_addr as usize))?;
        if t_idx == 0 {
            return None;
        }
        let prev = self.insns.get(t_idx - 1)?;
        if prev.opcode != 0x1d {
            return None;
        }
        let &lock_reg = prev.regs.first()?;
        let &c_idx = ctx.pc_to_idx.get(&ca)?;
        let mut saw_exit = false;
        for ins in self.insns.get(c_idx..)?.iter().take(4) {
            match ins.opcode {
                0x0d => {}               // move-exception
                0x1e => saw_exit = true, // monitor-exit
                0x27 => return saw_exit.then_some(lock_reg),
                _ => return None,
            }
        }
        None
    }

    fn peek_move_exception(&self, ctx: &EmitState, pc: usize) -> Option<String> {
        let &idx = ctx.pc_to_idx.get(&pc)?;
        let ins = &self.insns[idx];
        if ins.opcode == 0x0d && let Some(&r) = ins.regs.first() {
            return Some(self.local_name_for(r, pc));
        }
        None
    }

    fn consume_move_exception(&self, ctx: &EmitState, pc: usize) -> Option<(u16, usize)> {
        let &idx = ctx.pc_to_idx.get(&pc)?;
        let ins = &self.insns[idx];
        if ins.opcode == 0x0d && let Some(&r) = ins.regs.first() {
            return Some((r, ins.pc + ins.len));
        }
        None
    }

    fn reaches_back(&self, ctx: &EmitState, start: usize, target: usize) -> bool {
        let mut seen = HashSet::new();
        let mut stack = vec![start];
        while let Some(p) = stack.pop() {
            if !seen.insert(p) || seen.len() > 64 {
                continue;
            }
            let Some(&idx) = ctx.pc_to_idx.get(&p) else {
                continue;
            };
            for ins in &self.insns[idx..] {
                if ins.pc != p && ctx.leaders.contains(&ins.pc) {
                    stack.push(ins.pc);
                    break;
                }
                match ins.operand {
                    Operand::Branch(t) => {
                        let t = t as usize;
                        if t == target {
                            return true;
                        }
                        if t > target {
                            stack.push(t);
                        }
                        if ins.opcode != 0x28 && ins.opcode != 0x29 && ins.opcode != 0x2a {
                            stack.push(ins.pc + ins.len);
                        }
                        break;
                    }
                    _ if matches!(ins.opcode, 0x0e..=0x11 | 0x27) => break,
                    _ => {}
                }
            }
        }
        false
    }

    fn reachable_set(&self, ctx: &EmitState, start: usize, stop: Option<usize>) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(p) = stack.pop() {
            if stop == Some(p) || !seen.insert(p) || seen.len() > 128 {
                continue;
            }
            let Some(&idx) = ctx.pc_to_idx.get(&p) else {
                continue;
            };
            for ins in &self.insns[idx..] {
                if ins.pc != p && ctx.leaders.contains(&ins.pc) {
                    stack.push(ins.pc);
                    break;
                }
                match ins.operand {
                    Operand::Branch(t) => {
                        let t = t as usize;
                        if t > p {
                            stack.push(t);
                        }
                        if !matches!(ins.opcode, 0x28..=0x2a) {
                            stack.push(ins.pc + ins.len);
                        }
                        break;
                    }
                    _ if matches!(ins.opcode, 0x0e..=0x11 | 0x27) => break,
                    _ => {}
                }
            }
        }
        seen
    }

    fn find_merge_pc(
        &self,
        ctx: &EmitState,
        branch_pc: usize,
        a: usize,
        b: usize,
        stop: Option<usize>,
    ) -> Option<usize> {
        let ra = self.reachable_set(ctx, a, stop);
        let rb = self.reachable_set(ctx, b, stop);
        if let Some(&pdom) = ctx.ipdom_pc.get(&branch_pc)
            && pdom != branch_pc
            && (pdom == a || pdom == b || (ra.contains(&pdom) && rb.contains(&pdom)))
            && stop.is_none_or(|s| pdom <= s)
        {
            return Some(pdom);
        }
        ra.intersection(&rb).next().copied().or(stop)
    }

    /// Determine where control flow reconverges after a `try { ... } catch (...) { ... }` block.
    fn find_try_merge_pc(
        &self,
        ctx: &EmitState,
        tr: &super::TryItem,
        try_end: usize,
        stop: Option<usize>,
    ) -> Option<usize> {
        // 1. Empty catch pattern (`catch_pc == try_end`): e.g. `try { ... } catch (Exception e) {}`
        if tr.handlers.iter().any(|h| h.addr as usize == try_end)
            || tr.catch_all_addr.is_some_and(|ca| ca as usize == try_end)
        {
            return Some(try_end);
        }
        // 2. If the last instruction inside `try` (or right at `try_end`) is a forward `goto`,
        // its target is the post-try/catch continuation.
        if let Some(last_in_try) = self
            .insns
            .iter()
            .rev()
            .find(|ins| ins.pc >= tr.start_addr as usize && ins.pc < try_end)
            && matches!(last_in_try.opcode, 0x28..=0x2a)
            && let Operand::Branch(tgt) = last_in_try.operand
            && (tgt as usize) >= try_end
        {
            return Some(tgt as usize);
        }
        if let Some(&idx) = ctx.pc_to_idx.get(&try_end)
            && let Some(ins) = self.insns.get(idx)
            && matches!(ins.opcode, 0x28..=0x2a)
            && let Operand::Branch(tgt) = ins.operand
            && (tgt as usize) > try_end
        {
            return Some(tgt as usize);
        }
        // 3. Otherwise, intersect reachable PCs of `try_end` and the catch handlers.
        if !ctx.catch_pcs.contains(&try_end) && ctx.pc_to_idx.contains_key(&try_end) {
            return Some(try_end);
        }
        let mut common: Option<BTreeSet<usize>> = None;
        for h in &tr.handlers {
            let r = self.reachable_set(ctx, h.addr as usize, stop);
            common = Some(match common {
                None => r,
                Some(prev) => prev.intersection(&r).copied().collect(),
            });
        }
        common.and_then(|s| s.into_iter().next()).or(stop)
    }

    /// True if `start_pc` is a small acyclic exit tail (<= 20 instructions, no branches/loops)
    /// terminating in `return` or `throw` — safe to duplicate inline across branches.
    fn is_small_exit_tail(&self, ctx: &EmitState, start_pc: usize) -> bool {
        let mut cur = start_pc;
        let mut seen = HashSet::new();
        let mut count = 0usize;
        while seen.insert(cur) && count < 20 {
            let Some(&idx) = ctx.pc_to_idx.get(&cur) else {
                return false;
            };
            for ins in &self.insns[idx..] {
                if ins.pc != cur && ctx.leaders.contains(&ins.pc) {
                    cur = ins.pc;
                    break;
                }
                count += 1;
                if count > 20 || matches!(ins.operand, Operand::PseudoPayload(_)) {
                    return false;
                }
                match ins.opcode {
                    0x0e..=0x11 | 0x27 => return true,
                    0x28..=0x2a => {
                        if let Operand::Branch(t) = ins.operand {
                            cur = t as usize;
                            break;
                        }
                        return false;
                    }
                    0x2b | 0x2c | 0x32..=0x3d => return false,
                    _ => {}
                }
            }
        }
        false
    }

    fn find_switch_merge(
        &self,
        ctx: &EmitState,
        by_target: &BTreeMap<usize, Vec<i32>>,
        default_pc: usize,
        stop: Option<usize>,
    ) -> Option<usize> {
        // Look for forward `goto` targets out of case bodies (typical switch break target).
        let mut exit_counts: BTreeMap<usize, usize> = BTreeMap::new();
        let targets: Vec<usize> = by_target
            .keys()
            .copied()
            .chain(std::iter::once(default_pc))
            .collect();
        let max_case = targets.iter().copied().max().unwrap_or(0);
        for &t in &targets {
            let reach = self.reachable_set(ctx, t, stop);
            for p in reach {
                if p > max_case && !by_target.contains_key(&p) && p != default_pc {
                    *exit_counts.entry(p).or_default() += 1;
                }
            }
        }
        exit_counts
            .into_iter()
            .max_by_key(|&(_, cnt)| cnt)
            .map(|(pc, _)| pc)
            .or(stop)
    }

    /// Lift one basic block starting at `start_pc`, returning its terminator.
    fn lift_block(
        &self,
        ctx: &EmitState,
        start_pc: usize,
        indent: &str,
        regs: &mut HashMap<u16, RegVal>,
        declared: &mut HashSet<String>,
        out: &mut String,
    ) -> Term {
        let Some(&start_idx) = ctx.pc_to_idx.get(&start_pc) else {
            return Term::End;
        };
        let mut pending_call: Option<(String, ValTy)> = None;

        let flush_pending = |pending: &mut Option<(String, ValTy)>, out: &mut String| {
            if let Some((call_expr, _)) = pending.take()
                && !call_expr.starts_with("__SB__(")
                && !is_kotlin_nullcheck_noise(&call_expr)
            {
                let _ = writeln!(out, "{indent}{call_expr};");
            }
        };

        let assign = |regs: &mut HashMap<u16, RegVal>,
                          declared: &mut HashSet<String>,
                          out: &mut String,
                          reg: u16,
                          val: RegVal,
                          cur_idx: usize| {
            let imm_return = self.insns.get(cur_idx + 1).is_some_and(|n| {
                !ctx.leaders.contains(&n.pc)
                    && matches!(n.opcode, 0x0f..=0x11 | 0x27)
                    && n.regs.first() == Some(&reg)
            });
            let cur_pc = self.insns[cur_idx].pc;
            let web_idx = ctx.def_web_at_pc.get(&(cur_pc, reg)).copied().unwrap_or(0);
            let imm_field_put = !ctx.web_join_live.contains(&(reg, web_idx))
                && self.insns.get(cur_idx + 1).is_some_and(|n| {
                    !ctx.leaders.contains(&n.pc)
                        && matches!(n.opcode, 0x59..=0x5f | 0x67..=0x6d)
                        && n.regs.first() == Some(&reg)
                        && n.regs.get(1) != Some(&reg)
                        && !self.reg_read_later_in_block(ctx, cur_idx + 2, reg)
                });
            if (imm_return || imm_field_put) && val.uninit_type.is_none() && val.sb_parts.is_none() {
                regs.insert(reg, val);
            } else {
                self.assign_reg(
                    ctx,
                    &mut AssignBuf {
                        regs,
                        declared,
                        indent,
                        out,
                    },
                    reg,
                    val,
                    self.insns[cur_idx].pc,
                    Some(cur_idx),
                );
            }
        };

        for idx in start_idx..self.insns.len() {
            let ins = &self.insns[idx];
            if ins.pc != start_pc && ctx.leaders.contains(&ins.pc) {
                flush_pending(&mut pending_call, out);
                return Term::Fallthrough(ins.pc);
            }
            if matches!(ins.operand, Operand::PseudoPayload(_)) {
                flush_pending(&mut pending_call, out);
                return Term::End;
            }

            // If this instruction is NOT `move-result*`, flush any pending call as a statement.
            if !matches!(ins.opcode, 0x0a..=0x0c) {
                flush_pending(&mut pending_call, out);
            }

            let pc = ins.pc;
            let next_pc = pc + ins.len;

            match ins.opcode {
                0x00 => {} // nop
                // move / move-wide / move-object
                0x01..=0x09 => {
                    if let (Some(&dst), Some(&src)) = (ins.regs.first(), ins.regs.get(1)) {
                        let v = self.read_reg(regs, src, pc);
                        assign(regs, declared, out, dst, v, idx);
                    }
                }
                // move-result / move-result-wide / move-result-object
                0x0a..=0x0c => {
                    if let Some(&dst) = ins.regs.first() {
                        let (expr, ty) = pending_call
                            .take()
                            .unwrap_or_else(|| ("/* result */".to_string(), ValTy::Unknown));
                        let mut rv = RegVal::expr(expr.clone(), ty, false);
                        // Preserve StringBuilder chain if this came from `StringBuilder.append`
                        if let Some(parts) = extract_sb_parts_from_call(&expr) {
                            rv.sb_parts = Some(parts);
                        }
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // move-exception
                0x0d => {
                    if let Some(&dst) = ins.regs.first() {
                        let name = self.local_name_for(dst, pc);
                        regs.insert(
                            dst,
                            RegVal::var(name, ValTy::Object("Ljava/lang/Throwable;".into())),
                        );
                    }
                }
                // return-void
                0x0e => {
                    let _ = writeln!(out, "{indent}return;");
                    return Term::Return;
                }
                // return / return-wide / return-object
                0x0f..=0x11 => {
                    if let Some(&r) = ins.regs.first() {
                        let v = self.read_reg(regs, r, pc);
                        let hint = if ins.opcode == 0x11 && self.ret_ty == ValTy::Unknown {
                            ValTy::Object("Ljava/lang/Object;".into())
                        } else {
                            self.ret_ty.clone()
                        };
                        let _ = writeln!(out, "{indent}return {};", v.render_as(&hint));
                    } else {
                        let _ = writeln!(out, "{indent}return;");
                    }
                    return Term::Return;
                }
                // const/4, const/16, const, const/high16
                0x12..=0x15 => {
                    if let (Some(&dst), Operand::Lit(v)) = (ins.regs.first(), &ins.operand) {
                        let rv = if let Some(rt) = self.resources
                            && (*v as u32) >= 0x7f00_0000
                            && let Some(rc) = rt.format_java_comment(*v as u32)
                        {
                            RegVal::const_expr(format!("0x{:08x} /* {rc} */", *v as u32), ValTy::Int)
                        } else {
                            RegVal::lit(*v, ValTy::Int)
                        };
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // const-wide/16, const-wide/32, const-wide, const-wide/high16
                0x16..=0x19 => {
                    if let (Some(&dst), Operand::Lit(v)) = (ins.regs.first(), &ins.operand) {
                        let rv = RegVal::lit(*v, ValTy::Long);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // const-string / const-string/jumbo
                0x1a | 0x1b => {
                    if let (Some(&dst), Operand::String(sidx)) = (ins.regs.first(), &ins.operand) {
                        let text = self
                            .dex
                            .strings
                            .get(*sidx as usize)
                            .map(|s| format_java_string(s))
                            .unwrap_or_else(|| "\"\"".to_string());
                        let rv = RegVal::const_expr(text, ValTy::Object("Ljava/lang/String;".into()));
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // const-class
                0x1c => {
                    if let (Some(&dst), Operand::Type(tidx)) = (ins.regs.first(), &ins.operand) {
                        let tname = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .map(|t| short_type_name(t))
                            .unwrap_or_else(|| "Object".to_string());
                        let rv = RegVal::const_expr(
                            format!("{tname}.class"),
                            ValTy::Object("Ljava/lang/Class;".into()),
                        );
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // monitor-enter / monitor-exit
                0x1d => {
                    if let Some(&r) = ins.regs.first() {
                        let next_pc = ins.pc + ins.len;
                        let starts_sync_block = ctx.try_starts.get(&next_pc).is_some_and(|tis| {
                            tis.iter().any(|&ti| {
                                self.sync_try_lock_reg(ctx, &self.code.tries[ti]).is_some()
                            })
                        });
                        if !starts_sync_block {
                            let obj = self.read_reg(regs, r, pc).expr;
                            let _ = writeln!(out, "{indent}/* synchronized ({obj}) */");
                        }
                    }
                }
                0x1e => {} // monitor-exit
                // check-cast
                0x1f => {
                    if let (Some(&r), Operand::Type(tidx)) = (ins.regs.first(), &ins.operand) {
                        let desc = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .cloned()
                            .unwrap_or_else(|| "Ljava/lang/Object;".into());
                        let tname = short_type_name(&desc);
                        let cur = self.read_reg(regs, r, pc);
                        let cast_expr = if cur.expr == "null" || cur.raw_lit == Some(0) {
                            "null".to_string()
                        } else {
                            format!("({tname}) {}", paren_if_needed(&cur))
                        };
                        let rv = RegVal::expr(cast_expr, ValTy::Object(desc), false);
                        regs.insert(r, rv);
                    }
                }
                // instance-of vA, vB, type@CCCC
                0x20 => {
                    if let (Some(&dst), Some(&src), Operand::Type(tidx)) =
                        (ins.regs.first(), ins.regs.get(1), &ins.operand)
                    {
                        let tname = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .map(|t| short_type_name(t))
                            .unwrap_or_else(|| "Object".to_string());
                        let sv = self.read_reg(regs, src, pc);
                        let rv = RegVal::expr(
                            format!("{} instanceof {tname}", paren_if_needed(&sv)),
                            ValTy::Bool,
                            false,
                        );
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // array-length vA, vB
                0x21 => {
                    if let (Some(&dst), Some(&arr)) = (ins.regs.first(), ins.regs.get(1)) {
                        let av = self.read_reg(regs, arr, pc);
                        let rv = RegVal::expr(
                            format!("{}.length", paren_if_needed(&av)),
                            ValTy::Int,
                            true,
                        );
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // new-instance vAA, type@BBBB
                0x22 => {
                    if let (Some(&dst), Operand::Type(tidx)) = (ins.regs.first(), &ins.operand) {
                        let desc = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .cloned()
                            .unwrap_or_else(|| "Ljava/lang/Object;".into());
                        let tname = short_type_name(&desc);
                        let mut rv = RegVal::expr(format!("new {tname}()"), ValTy::Object(desc), false);
                        rv.uninit_type = Some(tname);
                        regs.insert(dst, rv);
                    }
                }
                // new-array vA, vB, type@CCCC
                0x23 => {
                    if let (Some(&dst), Some(&len_r), Operand::Type(tidx)) =
                        (ins.regs.first(), ins.regs.get(1), &ins.operand)
                    {
                        let desc = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .cloned()
                            .unwrap_or_else(|| "[I".into());
                        let elem_desc = desc.strip_prefix('[').unwrap_or("I").to_string();
                        let len_e = self.read_reg(regs, len_r, pc).render_as(&ValTy::Int);
                        let expr = format!("new {}[{len_e}]", short_type_name(&elem_desc));
                        let mut rv = RegVal::expr(expr, ValTy::Object(desc), false);
                        rv.new_array_elem = Some(elem_desc);
                        // Check if the next instruction is `fill-array-data` on `dst`
                        let next_fills = self.insns.get(idx + 1).is_some_and(|n| {
                            n.opcode == 0x26 && n.regs.first() == Some(&dst)
                        });
                        if next_fills {
                            regs.insert(dst, rv);
                        } else {
                            assign(regs, declared, out, dst, rv, idx);
                        }
                    }
                }
                // filled-new-array / filled-new-array/range
                0x24 | 0x25 => {
                    if let Operand::Type(tidx) = &ins.operand {
                        let desc = self
                            .dex
                            .types
                            .get(*tidx as usize)
                            .cloned()
                            .unwrap_or_else(|| "[I".into());
                        let elem_desc = desc.strip_prefix('[').unwrap_or("I");
                        let elem_ty = ValTy::from_desc(elem_desc);
                        let items: Vec<String> = ins
                            .regs
                            .iter()
                            .map(|&r| self.read_reg(regs, r, pc).render_as(&elem_ty))
                            .collect();
                        let expr = format!("new {}[] {{ {} }}", short_type_name(elem_desc), items.join(", "));
                        pending_call = Some((expr, ValTy::Object(desc)));
                    }
                }
                // fill-array-data vAA, +BBBBBBBB
                0x26 => {
                    if let (Some(&arr_r), Operand::Payload(p)) = (ins.regs.first(), &ins.operand)
                        && let Some((width, raw)) = decode_fill_array_data(&self.code.insns, *p as usize)
                    {
                        let cur = self.read_reg(regs, arr_r, pc);
                        let elem_desc = cur
                            .new_array_elem
                            .clone()
                            .unwrap_or_else(|| match width {
                                1 => "B".into(),
                                2 => "S".into(),
                                8 => "J".into(),
                                _ => "I".into(),
                            });
                        let elems = format_array_payload(&elem_desc, width, &raw);
                        let init_expr = format!("new {}[] {{ {} }}", short_type_name(&elem_desc), elems);
                        let rv = RegVal::expr(init_expr, cur.ty.clone(), false);
                        assign(regs, declared, out, arr_r, rv, idx);
                    }
                }
                // throw vAA
                0x27 => {
                    if let Some(&r) = ins.regs.first() {
                        let ex = self
                            .read_reg(regs, r, pc)
                            .render_as(&ValTy::Object("Ljava/lang/Throwable;".into()));
                        let _ = writeln!(out, "{indent}throw {ex};");
                    }
                    return Term::Throw;
                }
                // goto / goto/16 / goto/32
                0x28..=0x2a => {
                    if let Operand::Branch(tgt) = ins.operand {
                        return Term::Goto(tgt as usize);
                    }
                }
                // packed-switch / sparse-switch
                0x2b | 0x2c => {
                    if let (Some(&r), Operand::Payload(p)) = (ins.regs.first(), &ins.operand) {
                        let expr = self.read_reg(regs, r, pc).render_as(&ValTy::Int);
                        let pairs = if ins.opcode == 0x2b {
                            decode_packed_switch(&self.code.insns, pc, *p as usize)
                        } else {
                            decode_sparse_switch(&self.code.insns, pc, *p as usize)
                        };
                        let cases: Vec<(i32, usize)> = pairs
                            .unwrap_or_default()
                            .into_iter()
                            .map(|(k, t)| (k, t as usize))
                            .collect();
                        return Term::Switch {
                            expr,
                            cases,
                            default_pc: next_pc,
                        };
                    }
                }
                // cmpl-float, cmpg-float, cmpl-double, cmpg-double, cmp-long
                0x2d..=0x31 => {
                    if let (Some(&dst), Some(&r1), Some(&r2)) =
                        (ins.regs.first(), ins.regs.get(1), ins.regs.get(2))
                    {
                        let (hint, helper) = match ins.opcode {
                            0x2d | 0x2e => (ValTy::Float, "Float.compare"),
                            0x2f | 0x30 => (ValTy::Double, "Double.compare"),
                            _ => (ValTy::Long, "Long.compare"),
                        };
                        let a = self.read_reg(regs, r1, pc).render_as(&hint);
                        let b = self.read_reg(regs, r2, pc).render_as(&hint);
                        let rv = RegVal::expr(format!("{helper}({a}, {b})"), ValTy::Int, false);
                        regs.insert(dst, rv);
                    }
                }
                // if-eq..if-le (two-register conditional branch)
                0x32..=0x37 => {
                    if let (Some(&r1), Some(&r2), Operand::Branch(tgt)) =
                        (ins.regs.first(), ins.regs.get(1), ins.operand.clone())
                    {
                        let op = match ins.opcode {
                            0x32 => "==",
                            0x33 => "!=",
                            0x34 => "<",
                            0x35 => ">=",
                            0x36 => ">",
                            _ => "<=",
                        };
                        let v1 = self.read_reg(regs, r1, pc);
                        let v2 = self.read_reg(regs, r2, pc);
                        let hint = if v1.ty.is_object() || v2.ty.is_object() {
                            ValTy::Object("Ljava/lang/Object;".into())
                        } else if v1.ty != ValTy::Unknown {
                            v1.ty.clone()
                        } else {
                            v2.ty.clone()
                        };
                        let cond = format!("{} {op} {}", v1.render_as(&hint), v2.render_as(&hint));
                        return Term::Cond {
                            cond,
                            then_pc: tgt as usize,
                            else_pc: next_pc,
                        };
                    }
                }
                // if-eqz..if-lez (zero conditional branch)
                0x38..=0x3d => {
                    if let (Some(&r1), Operand::Branch(tgt)) = (ins.regs.first(), ins.operand.clone())
                    {
                        let v1 = self.read_reg(regs, r1, pc);
                        let cond = format_zero_cond(&v1, ins.opcode);
                        return Term::Cond {
                            cond,
                            then_pc: tgt as usize,
                            else_pc: next_pc,
                        };
                    }
                }
                // aget*
                0x44..=0x4a => {
                    if let (Some(&dst), Some(&arr), Some(&ix)) =
                        (ins.regs.first(), ins.regs.get(1), ins.regs.get(2))
                    {
                        let av = self.read_reg(regs, arr, pc);
                        let iv = self.read_reg(regs, ix, pc).render_as(&ValTy::Int);
                        let ty = match ins.opcode {
                            0x45 => ValTy::Long,
                            0x46 => ValTy::Object("Ljava/lang/Object;".into()),
                            0x47 => ValTy::Bool,
                            0x48 => ValTy::Byte,
                            0x49 => ValTy::Char,
                            0x4a => ValTy::Short,
                            _ => ValTy::Int,
                        };
                        let rv = RegVal::expr(format!("{}[{iv}]", paren_if_needed(&av)), ty, true);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // aput*
                0x4b..=0x51 => {
                    if let (Some(&val_r), Some(&arr), Some(&ix)) =
                        (ins.regs.first(), ins.regs.get(1), ins.regs.get(2))
                    {
                        let hint = match ins.opcode {
                            0x4c => ValTy::Long,
                            0x4d => ValTy::Object("Ljava/lang/Object;".into()),
                            0x4e => ValTy::Bool,
                            0x4f => ValTy::Byte,
                            0x50 => ValTy::Char,
                            0x51 => ValTy::Short,
                            _ => ValTy::Int,
                        };
                        let av = self.read_reg(regs, arr, pc);
                        let iv = self.read_reg(regs, ix, pc).render_as(&ValTy::Int);
                        let vv = self.read_reg(regs, val_r, pc).render_as(&hint);
                        let _ = writeln!(out, "{indent}{}[{iv}] = {vv};", paren_if_needed(&av));
                    }
                }
                // iget*
                0x52..=0x58 => {
                    if let (Some(&dst), Some(&obj_r), Operand::Field(fidx)) =
                        (ins.regs.first(), ins.regs.get(1), &ins.operand)
                    {
                        let ov = self.read_reg(regs, obj_r, pc);
                        let (fname, ty) = self
                            .dex
                            .fields
                            .get(*fidx as usize)
                            .map(|f| (f.name.clone(), ValTy::from_desc(&f.type_desc)))
                            .unwrap_or_else(|| (format!("field_{fidx}"), ValTy::Unknown));
                        let expr = format!("{}.{fname}", paren_if_needed(&ov));
                        let rv = RegVal::expr(expr, ty, true);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // iput*
                0x59..=0x5f => {
                    if let (Some(&val_r), Some(&obj_r), Operand::Field(fidx)) =
                        (ins.regs.first(), ins.regs.get(1), &ins.operand)
                    {
                        let ov = self.read_reg(regs, obj_r, pc);
                        let (fname, ty) = self
                            .dex
                            .fields
                            .get(*fidx as usize)
                            .map(|f| (f.name.clone(), ValTy::from_desc(&f.type_desc)))
                            .unwrap_or_else(|| (format!("field_{fidx}"), ValTy::Unknown));
                        let vv = self.read_reg(regs, val_r, pc).render_as(&ty);
                        let _ = writeln!(out, "{indent}{}.{fname} = {vv};", paren_if_needed(&ov));
                    }
                }
                // sget*
                0x60..=0x66 => {
                    if let (Some(&dst), Operand::Field(fidx)) = (ins.regs.first(), &ins.operand) {
                        let (expr, ty) = if let Some(f) = self.dex.fields.get(*fidx as usize) {
                            let e = if f.class_desc == self.cls.class_desc {
                                f.name.clone()
                            } else {
                                format!("{}.{}", short_class_name(&f.class_desc), f.name)
                            };
                            (e, ValTy::from_desc(&f.type_desc))
                        } else {
                            (format!("field_{fidx}"), ValTy::Unknown)
                        };
                        let rv = RegVal::expr(expr, ty, true);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // sput*
                0x67..=0x6d => {
                    if let (Some(&val_r), Operand::Field(fidx)) = (ins.regs.first(), &ins.operand) {
                        let (lhs, ty) = if let Some(f) = self.dex.fields.get(*fidx as usize) {
                            let l = if f.class_desc == self.cls.class_desc {
                                f.name.clone()
                            } else {
                                format!("{}.{}", short_class_name(&f.class_desc), f.name)
                            };
                            (l, ValTy::from_desc(&f.type_desc))
                        } else {
                            (format!("field_{fidx}"), ValTy::Unknown)
                        };
                        let vv = self.read_reg(regs, val_r, pc).render_as(&ty);
                        let _ = writeln!(out, "{indent}{lhs} = {vv};");
                    }
                }
                // invoke-* & invoke-*/range & invoke-polymorphic*
                0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => {
                    self.lift_invoke(
                        ins,
                        ctx,
                        indent,
                        &mut LiftBuf {
                            regs,
                            declared,
                            pending_call: &mut pending_call,
                            out,
                        },
                    );
                }
                // Unary ops (neg/not/casts)
                0x7b..=0x8f => {
                    if let (Some(&dst), Some(&src)) = (ins.regs.first(), ins.regs.get(1)) {
                        let (prefix, src_hint, dst_ty) = match ins.opcode {
                            0x7b => ("-", ValTy::Int, ValTy::Int),
                            0x7c => ("~", ValTy::Int, ValTy::Int),
                            0x7d => ("-", ValTy::Long, ValTy::Long),
                            0x7e => ("~", ValTy::Long, ValTy::Long),
                            0x7f => ("-", ValTy::Float, ValTy::Float),
                            0x80 => ("-", ValTy::Double, ValTy::Double),
                            0x81 => ("(long) ", ValTy::Int, ValTy::Long),
                            0x82 => ("(float) ", ValTy::Int, ValTy::Float),
                            0x83 => ("(double) ", ValTy::Int, ValTy::Double),
                            0x84 => ("(int) ", ValTy::Long, ValTy::Int),
                            0x85 => ("(float) ", ValTy::Long, ValTy::Float),
                            0x86 => ("(double) ", ValTy::Long, ValTy::Double),
                            0x87 => ("(int) ", ValTy::Float, ValTy::Int),
                            0x88 => ("(long) ", ValTy::Float, ValTy::Long),
                            0x89 => ("(double) ", ValTy::Float, ValTy::Double),
                            0x8a => ("(int) ", ValTy::Double, ValTy::Int),
                            0x8b => ("(long) ", ValTy::Double, ValTy::Long),
                            0x8c => ("(float) ", ValTy::Double, ValTy::Float),
                            0x8d => ("(byte) ", ValTy::Int, ValTy::Byte),
                            0x8e => ("(char) ", ValTy::Int, ValTy::Char),
                            _ => ("(short) ", ValTy::Int, ValTy::Short),
                        };
                        let sv = self.read_reg(regs, src, pc);
                        let s = if sv.is_simple {
                            sv.render_as(&src_hint)
                        } else {
                            format!("({})", sv.render_as(&src_hint))
                        };
                        let rv = RegVal::expr(format!("{prefix}{s}"), dst_ty, false);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                // Binary 3-reg ops (0x90..=0xaf) & 2addr ops (0xb0..=0xcf)
                0x90..=0xcf => {
                    let is_2addr = ins.opcode >= 0xb0;
                    let (dst, r1, r2) = if is_2addr {
                        let (Some(&a), Some(&b)) = (ins.regs.first(), ins.regs.get(1)) else {
                            continue;
                        };
                        (a, a, b)
                    } else {
                        let (Some(&a), Some(&b), Some(&c)) =
                            (ins.regs.first(), ins.regs.get(1), ins.regs.get(2))
                        else {
                            continue;
                        };
                        (a, b, c)
                    };
                    let (op, ty) = binop_info(ins.opcode);
                    let v1 = self.read_reg(regs, r1, pc);
                    let v2 = self.read_reg(regs, r2, pc);
                    if matches!(ins.opcode, 0x97 | 0xb7)
                        && v1.ty == ValTy::Bool
                        && v2.raw_lit == Some(1)
                    {
                        let rv = RegVal::expr(negate_java_cond(&v1.expr), ValTy::Bool, false);
                        assign(regs, declared, out, dst, rv, idx);
                        continue;
                    }
                    let lhs = if v1.is_simple {
                        v1.render_as(&ty)
                    } else {
                        format!("({})", v1.render_as(&ty))
                    };
                    let rhs = if v2.is_simple {
                        v2.render_as(&ty)
                    } else {
                        format!("({})", v2.render_as(&ty))
                    };
                    let rv = RegVal::expr(format!("{lhs} {op} {rhs}"), ty, false);
                    assign(regs, declared, out, dst, rv, idx);
                }
                // Binary lit16 (0xd0..=0xd7) & lit8 (0xd8..=0xe2)
                0xd0..=0xe2 => {
                    if let (Some(&dst), Some(&src), Operand::Lit(lit)) =
                        (ins.regs.first(), ins.regs.get(1), &ins.operand)
                    {
                        let sv = self.read_reg(regs, src, pc);
                        if matches!(ins.opcode, 0xd7 | 0xdf) && sv.ty == ValTy::Bool && *lit == 1 {
                            let rv = RegVal::expr(negate_java_cond(&sv.expr), ValTy::Bool, false);
                            assign(regs, declared, out, dst, rv, idx);
                            continue;
                        }
                        let lhs = if sv.is_simple {
                            sv.render_as(&ValTy::Int)
                        } else {
                            format!("({})", sv.render_as(&ValTy::Int))
                        };
                        let expr = match ins.opcode {
                            0xd1 | 0xd9 => format!("{lit} - {lhs}"),
                            _ => {
                                let op = lit_binop_str(ins.opcode);
                                format!("{lhs} {op} {lit}")
                            }
                        };
                        let rv = RegVal::expr(expr, ValTy::Int, false);
                        assign(regs, declared, out, dst, rv, idx);
                    }
                }
                _ => {}
            }
        }
        flush_pending(&mut pending_call, out);
        Term::End
    }

    fn reg_read_later_in_block(&self, ctx: &EmitState, start_idx: usize, reg: u16) -> bool {
        for ins in self.insns.get(start_idx..).unwrap_or(&[]) {
            if ctx.leaders.contains(&ins.pc) || matches!(ins.operand, Operand::PseudoPayload(_)) {
                return false;
            }
            if ins_writes_r0(ins.opcode) && ins.regs.first() == Some(&reg) {
                return matches!(ins.opcode, 0xb0..=0xcf) || ins.regs[1..].contains(&reg);
            }
            if ins.regs.contains(&reg) {
                return true;
            }
            if matches!(ins.opcode, 0x0e..=0x11 | 0x27 | 0x28..=0x2c) {
                return false;
            }
        }
        false
    }

    fn lift_invoke(
        &self,
        ins: &Instr,
        ctx: &EmitState,
        indent: &str,
        buf: &mut LiftBuf<'_>,
    ) {
        let regs = &mut *buf.regs;
        let declared = &mut *buf.declared;
        let pending_call = &mut *buf.pending_call;
        let out = &mut *buf.out;
        let midx = match ins.operand {
            Operand::Method(i) | Operand::MethodProto(i, _) => i as usize,
            _ => return,
        };
        let Some(mid) = self.dex.methods.get(midx) else {
            return;
        };
        let proto = self.dex.method_proto(mid);
        let is_static = matches!(ins.opcode, 0x71 | 0x77);
        let is_super = matches!(ins.opcode, 0x6f | 0x75);
        let pc = ins.pc;

        // Collect argument expressions using the callee's prototype types (skipping wide reg second halves!)
        let mut arg_exprs: Vec<String> = Vec::new();
        let mut reg_pos = if is_static { 0usize } else { 1usize };
        if let Some(p) = proto {
            for pdesc in &p.params {
                if let Some(&r) = ins.regs.get(reg_pos) {
                    let hint = ValTy::from_desc(pdesc);
                    arg_exprs.push(self.read_reg(regs, r, pc).render_as(&hint));
                }
                reg_pos += type_reg_width(pdesc) as usize;
            }
        } else {
            for &r in ins.regs.get(reg_pos..).unwrap_or(&[]) {
                arg_exprs.push(self.read_reg(regs, r, pc).expr);
            }
        }

        let ret_ty = proto
            .map(|p| ValTy::from_desc(&p.return_type))
            .unwrap_or(ValTy::Unknown);

        // 1. Constructor call `<init>`
        if !is_static && mid.name == "<init>" && let Some(&recv_r) = ins.regs.first() {
            let cur = self.read_reg(regs, recv_r, pc);
            if cur.expr == "this" {
                let target = if mid.class_desc == self.cls.class_desc {
                    "this"
                } else {
                    "super"
                };
                // Omit empty `super();` boilerplate unless arguments are passed
                if target != "super" || !arg_exprs.is_empty() {
                    let _ = writeln!(out, "{indent}{target}({});", arg_exprs.join(", "));
                }
                return;
            }
            if let Some(tname) = cur.uninit_type.clone() {
                // StringBuilder chain initialization
                if mid.class_desc == "Ljava/lang/StringBuilder;" {
                    let sb_init_parts: Vec<String> = if arg_exprs.len() == 1 {
                        let p = ins
                            .regs
                            .get(1)
                            .and_then(|&ar| regs.get(&ar))
                            .and_then(|rv| rv.const_val.clone())
                            .unwrap_or_else(|| arg_exprs[0].clone());
                        vec![p]
                    } else {
                        arg_exprs.clone()
                    };
                    let mut rv = RegVal::expr(
                        format!("new StringBuilder({})", sb_init_parts.join(", ")),
                        ValTy::Object(mid.class_desc.clone()),
                        false,
                    );
                    rv.sb_parts = Some(sb_init_parts);
                    regs.insert(recv_r, rv);
                    return;
                }
                let new_expr = format!("new {tname}({})", arg_exprs.join(", "));
                let rv = RegVal::expr(new_expr, ValTy::Object(mid.class_desc.clone()), false);
                let cur_idx = ctx.pc_to_idx.get(&pc).copied();
                self.assign_reg(
                    ctx,
                    &mut AssignBuf {
                        regs,
                        declared,
                        indent,
                        out,
                    },
                    recv_r,
                    rv,
                    pc,
                    cur_idx,
                );
                return;
            }
        }

        // 2. StringBuilder `.append(x)` / `.toString()` folding
        if !is_static
            && mid.class_desc == "Ljava/lang/StringBuilder;"
            && let Some(&recv_r) = ins.regs.first()
            && let Some(cur) = regs.get(&recv_r)
            && let Some(parts) = &cur.sb_parts
        {
            if mid.name == "append" && arg_exprs.len() == 1 {
                // Prefer literal snapshot if the argument register holds a constant
                // (prevents later register reuse from clobbering earlier `.append` parts).
                let part = ins
                    .regs
                    .get(1)
                    .and_then(|&ar| regs.get(&ar))
                    .and_then(|rv| rv.const_val.clone())
                    .unwrap_or_else(|| arg_exprs[0].clone());
                let mut next_parts = parts.clone();
                next_parts.push(part);
                let joined = format!("__SB__({})", next_parts.join("\x1f"));
                let mut updated = cur.clone();
                updated.sb_parts = Some(next_parts);
                regs.insert(recv_r, updated);
                *pending_call = Some((joined, ValTy::Object(mid.class_desc.clone())));
                return;
            }
            if mid.name == "toString" && arg_exprs.is_empty() && !parts.is_empty() {
                let concat = parts.join(" + ");
                *pending_call = Some((concat, ValTy::Object("Ljava/lang/String;".into())));
                return;
            }
        }

        // 3. Regular static / virtual / super / interface call
        let (custom_cls, callee_name) = match self.renamed.get(&midx) {
            Some((cc, cm)) => (cc.as_deref(), cm.as_str()),
            None => (None, mid.name.as_str()),
        };
        let call_expr = if is_static {
            if let Some(cc) = custom_cls {
                format!("{cc}.{callee_name}({})", arg_exprs.join(", "))
            } else if mid.class_desc == self.cls.class_desc {
                format!("{callee_name}({})", arg_exprs.join(", "))
            } else {
                format!(
                    "{}.{callee_name}({})",
                    short_class_name(&mid.class_desc),
                    arg_exprs.join(", ")
                )
            }
        } else {
            let recv = ins
                .regs
                .first()
                .map(|&r| self.read_reg(regs, r, pc))
                .unwrap_or_else(|| RegVal::var("this".into(), ValTy::Unknown));
            let recv_s = if is_super {
                "super".to_string()
            } else {
                paren_if_needed(&recv)
            };
            format!("{recv_s}.{callee_name}({})", arg_exprs.join(", "))
        };

        if ret_ty == ValTy::Unknown {
            if !is_kotlin_nullcheck_noise(&call_expr) {
                let _ = writeln!(out, "{indent}{call_expr};");
            }
        } else {
            *pending_call = Some((call_expr, ret_ty));
        }
    }
}

struct DexSsaInfo {
    def_web_at_pc: HashMap<(usize, u16), u16>,
    web_writes: HashMap<(u16, u16), usize>,
    web_reads: HashMap<(u16, u16), usize>,
    web_join_live: HashSet<(u16, u16)>,
    ipdom_pc: HashMap<usize, usize>,
}

struct EmitState<'a> {
    pc_to_idx: &'a HashMap<usize, usize>,
    leaders: &'a BTreeSet<usize>,
    back_targets: &'a HashSet<usize>,
    try_starts: &'a HashMap<usize, Vec<usize>>,
    catch_pcs: &'a HashSet<usize>,
    def_web_at_pc: &'a HashMap<(usize, u16), u16>,
    web_writes: &'a HashMap<(u16, u16), usize>,
    web_reads: &'a HashMap<(u16, u16), usize>,
    web_join_live: &'a HashSet<(u16, u16)>,
    ipdom_pc: &'a HashMap<usize, usize>,
}

struct RegionBounds<'a> {
    start_pc: usize,
    stop_pc: Option<usize>,
    loop_break_pc: Option<usize>,
    indent: &'a str,
}

struct WalkState {
    visited: HashSet<usize>,
    used_labels: HashSet<usize>,
    emitted_tries: HashSet<usize>,
    fuel: usize,
}

struct AssignBuf<'a> {
    regs: &'a mut HashMap<u16, RegVal>,
    declared: &'a mut HashSet<String>,
    indent: &'a str,
    out: &'a mut String,
}

fn ins_writes_r0(opcode: u8) -> bool {
    matches!(
        opcode,
        0x01..=0x0d
            | 0x12..=0x1c
            | 0x20..=0x23
            | 0x2d..=0x31
            | 0x44..=0x4a
            | 0x52..=0x58
            | 0x60..=0x66
            | 0x7b..=0xe2
            | 0xfe..=0xff
    )
}

fn ends_with_unconditional_exit(body: &str) -> bool {
    let Some(last) = body.lines().rev().map(str::trim).find(|l| !l.is_empty()) else {
        return false;
    };
    last == "return;"
        || (last.starts_with("return ") && last.ends_with(';'))
        || (last.starts_with("throw ") && last.ends_with(';'))
}

/// True if `ident` appears in `text` as a standalone Java identifier (not part of a larger word).
fn contains_ident(text: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(rel) = text[from..].find(ident) {
        let start = from + rel;
        let end = start + ident.len();
        let left_ok = start == 0 || !is_id(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_id(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Merge register bindings from non-exiting `try`/`catch` paths into `regs` before
/// continuing at the post-`try`/`catch` merge point.
///
/// Prevents a register that was reassigned inside `try`/`catch` (for example a `p0`/`this`
/// slot reused for a `String` result) from falling back to its stale pre-`try` binding or
/// leaking a branch-only constant past the merge.
fn merge_branch_regs(regs: &mut HashMap<u16, RegVal>, branches: &[HashMap<u16, RegVal>]) {
    if branches.is_empty() {
        return;
    }
    let mut touched: BTreeSet<u16> = BTreeSet::new();
    for b in branches {
        touched.extend(b.keys().copied());
    }
    for r in touched {
        let pre = regs.get(&r);
        let mut changed_val: Option<&RegVal> = None;
        let mut all_same_const = true;
        let mut first_const: Option<&Option<String>> = None;
        let mut any_diff = false;
        for b in branches {
            if let Some(rv) = b.get(&r) {
                if let Some(fc) = first_const {
                    if fc != &rv.const_val {
                        all_same_const = false;
                    }
                } else {
                    first_const = Some(&rv.const_val);
                }
                let differs = pre.is_none_or(|p| {
                    p.expr != rv.expr || p.const_val != rv.const_val || p.raw_lit != rv.raw_lit
                });
                if differs {
                    any_diff = true;
                    if changed_val.is_none() && rv.is_simple {
                        changed_val = Some(rv);
                    }
                }
            } else {
                all_same_const = false;
            }
        }
        if !any_diff {
            continue;
        }
        if let Some(rv) = changed_val {
            let mut merged = RegVal::var(rv.expr.clone(), rv.ty.clone());
            if all_same_const {
                merged.const_val = rv.const_val.clone();
                merged.raw_lit = rv.raw_lit;
            }
            regs.insert(r, merged);
        } else if let Some(cur) = regs.get_mut(&r) {
            cur.const_val = None;
            cur.raw_lit = None;
        }
    }
}

struct LiftBuf<'a> {
    regs: &'a mut HashMap<u16, RegVal>,
    declared: &'a mut HashSet<String>,
    pending_call: &'a mut Option<(String, ValTy)>,
    out: &'a mut String,
}

fn paren_if_needed(v: &RegVal) -> String {
    if v.is_simple {
        v.expr.clone()
    } else {
        format!("({})", v.expr)
    }
}

fn extract_sb_parts_from_call(s: &str) -> Option<Vec<String>> {
    let inner = s.strip_prefix("__SB__(")?.strip_suffix(')')?;
    Some(inner.split('\x1f').map(str::to_string).collect())
}

fn is_kotlin_nullcheck_noise(call_expr: &str) -> bool {
    call_expr.starts_with("Intrinsics.checkNotNullParameter(")
        || call_expr.starts_with("Intrinsics.checkParameterIsNotNull(")
        || call_expr.starts_with("Intrinsics.checkNotNullExpressionValue(")
        || call_expr.starts_with("Intrinsics.checkExpressionValueIsNotNull(")
}

/// Flatten `} else {\n    if (...) {\n        ...\n    }\n}` into `} else if (...) {`.
fn flatten_else_if(src: &str) -> String {
    let mut lines: Vec<String> = src.lines().map(str::to_string).collect();
    let mut changed = true;
    let mut guard = 0;
    while changed && guard < 64 {
        changed = false;
        guard += 1;
        let mut i = 0;
        while i + 2 < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed == "} else {" {
                let indent_len = lines[i].len() - lines[i].trim_start().len();
                let next_trimmed = lines[i + 1].trim();
                let next_indent = lines[i + 1].len() - lines[i + 1].trim_start().len();
                if next_indent == indent_len + 4 && next_trimmed.starts_with("if (") && next_trimmed.ends_with('{') {
                    // Find matching `}` for the `else` block
                    let mut depth = 1i32;
                    let mut else_end = None;
                    for (j, line) in lines.iter().enumerate().skip(i + 1) {
                        for ch in line.chars() {
                            if ch == '{' {
                                depth += 1;
                            } else if ch == '}' {
                                depth -= 1;
                            }
                        }
                        if depth == 0 {
                            else_end = Some(j);
                            break;
                        }
                    }
                    if let Some(end_idx) = else_end
                        && end_idx >= i + 3
                        && lines[end_idx].trim() == "}"
                        && lines[end_idx - 1].trim() == "}"
                        && (lines[end_idx - 1].len() - lines[end_idx - 1].trim_start().len()) == indent_len + 4
                    {
                        let ind = &lines[i][..indent_len];
                        lines[i] = format!("{ind}}} else {next_trimmed}");
                        lines.remove(i + 1);
                        // Dedent inner lines between i+1 .. end_idx-2 by 4 spaces
                        for line in &mut lines[i + 1..end_idx - 1] {
                            if let Some(stripped) = line.strip_prefix("    ") {
                                *line = stripped.to_string();
                            }
                        }
                        lines.remove(end_idx - 1);
                        changed = true;
                        break;
                    }
                }
            }
            i += 1;
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn format_zero_cond(v: &RegVal, op: u8) -> String {
    // Simplify `Float.compare(a, b) < 0` -> `a < b`, etc.
    for prefix in ["Float.compare(", "Double.compare(", "Long.compare("] {
        if let Some(inner) = v.expr.strip_prefix(prefix).and_then(|s| s.strip_suffix(')'))
            && let Some((a, b)) = split_top_comma(inner)
        {
            let cmp = match op {
                0x38 => "==",
                0x39 => "!=",
                0x3a => "<",
                0x3b => ">=",
                0x3c => ">",
                _ => "<=",
            };
            return format!("{a} {cmp} {b}");
        }
    }
    if v.ty == ValTy::Bool {
        return match op {
            0x38 => negate_java_cond(&v.expr),
            0x39 => v.expr.clone(),
            _ => format!("{} {} 0", v.expr, zero_op_str(op)),
        };
    }
    if v.ty.is_object() {
        return match op {
            0x38 => format!("{} == null", v.expr),
            0x39 => format!("{} != null", v.expr),
            _ => format!("{} {} 0", v.expr, zero_op_str(op)),
        };
    }
    format!("{} {} 0", v.expr, zero_op_str(op))
}

fn zero_op_str(op: u8) -> &'static str {
    match op {
        0x38 => "==",
        0x39 => "!=",
        0x3a => "<",
        0x3b => ">=",
        0x3c => ">",
        _ => "<=",
    }
}

fn split_top_comma(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return Some((s[..i].trim(), s[i + 1..].trim())),
            _ => {}
        }
    }
    None
}

fn negate_java_cond(c: &str) -> String {
    let t = c.trim();
    if let Some(inner) = t.strip_prefix('!') {
        let inner = inner.trim();
        if inner.starts_with('(') && inner.ends_with(')') {
            return inner[1..inner.len() - 1].to_string();
        }
        return inner.to_string();
    }
    // Invert top-level relational operator if present
    let ops = [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " > "),
        (" >= ", " < "),
        (" < ", " >= "),
        (" > ", " <= "),
    ];
    let mut depth = 0i32;
    let b = t.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                let rest = &t[i..];
                for &(from, to) in &ops {
                    if rest.starts_with(from) {
                        return format!("{}{to}{}", &t[..i], &t[i + from.len()..]);
                    }
                }
            }
            _ => {}
        }
    }
    if !t.is_empty() && !t.chars().any(char::is_whitespace) {
        return format!("!{t}");
    }
    format!("!({t})")
}

fn binop_info(op: u8) -> (&'static str, ValTy) {
    let (idx, ty) = match op {
        0x90..=0x9a => (op - 0x90, ValTy::Int),
        0x9b..=0xa5 => (op - 0x9b, ValTy::Long),
        0xa6..=0xaa => (op - 0xa6, ValTy::Float),
        0xab..=0xaf => (op - 0xab, ValTy::Double),
        0xb0..=0xba => (op - 0xb0, ValTy::Int),
        0xbb..=0xc5 => (op - 0xbb, ValTy::Long),
        0xc6..=0xca => (op - 0xc6, ValTy::Float),
        0xcb..=0xcf => (op - 0xcb, ValTy::Double),
        _ => (0, ValTy::Int),
    };
    let s = match idx {
        0 => "+",
        1 => "-",
        2 => "*",
        3 => "/",
        4 => "%",
        5 => "&",
        6 => "|",
        7 => "^",
        8 => "<<",
        9 => ">>",
        _ => ">>>",
    };
    (s, ty)
}

fn lit_binop_str(op: u8) -> &'static str {
    match op {
        0xd0 | 0xd8 => "+",
        0xd2 | 0xda => "*",
        0xd3 | 0xdb => "/",
        0xd4 | 0xdc => "%",
        0xd5 | 0xdd => "&",
        0xd6 | 0xde => "|",
        0xd7 | 0xdf => "^",
        0xe0 => "<<",
        0xe1 => ">>",
        _ => ">>>",
    }
}

fn format_array_payload(elem_desc: &str, width: u16, raw: &[u8]) -> String {
    let w = width as usize;
    let count = (raw.len() / w).min(64);
    let mut parts = Vec::with_capacity(count);
    for i in 0..count {
        let off = i * w;
        let s = match (elem_desc, width) {
            ("Z", 1) => if raw[off] != 0 { "true" } else { "false" }.to_string(),
            ("B", 1) => format!("{}", raw[off] as i8),
            ("C", 2) => format_java_char(u16::from_le_bytes([raw[off], raw[off + 1]])),
            ("S", 2) => format!("{}", i16::from_le_bytes([raw[off], raw[off + 1]])),
            ("F", 4) => format_java_float(f32::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
            ])),
            ("D", 8) => format_java_double(f64::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ])),
            ("J", 8) => format!(
                "{}L",
                i64::from_le_bytes([
                    raw[off],
                    raw[off + 1],
                    raw[off + 2],
                    raw[off + 3],
                    raw[off + 4],
                    raw[off + 5],
                    raw[off + 6],
                    raw[off + 7],
                ])
            ),
            (_, 4) => format!(
                "{}",
                i32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
            ),
            (_, 2) => format!("{}", i16::from_le_bytes([raw[off], raw[off + 1]])),
            _ => format!("{}", raw[off]),
        };
        parts.push(s);
    }
    if raw.len() / w > count {
        parts.push(format!("/* +{} more */", raw.len() / w - count));
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::test_builder::{SynthDex, SynthMethod};
    use crate::dex::{ACC_PUBLIC, ACC_STATIC};

    #[test]
    fn decompiles_synthetic_dex_class_with_if_else_and_try_catch() {
        // Strings:
        // 0: "Lcom/example/Calc;"
        // 1: "Ljava/lang/Object;"
        // 2: "Ljava/lang/ArithmeticException;"
        // 3: "I"
        // 4: "III"
        // 5: "safeDiv"
        // 6: "max2"
        // 7: "a"
        // 8: "b"
        // 9: "Calc.java"
        let strings: Vec<String> = [
            "Lcom/example/Calc;",
            "Ljava/lang/Object;",
            "Ljava/lang/ArithmeticException;",
            "I",
            "III",
            "safeDiv",
            "max2",
            "a",
            "b",
            "Calc.java",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Calc, 1=Object, 2=ArithmeticException, 3=I
        let types = vec![0, 1, 2, 3];
        // Proto 0: (II)I
        let protos = vec![(4, 3, vec![3, 3])];

        // Method 0: static int max2(int a, int b)
        // registers=2, ins=2 -> p0=v0 (a), p1=v1 (b)
        // 0: if-le v0, v1, +3 (pc 3)   [0x1037, 0x0003]
        // 2: return v0                 [0x000f]
        // 3: return v1                 [0x010f]
        let max2 = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 6,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 2,
            ins_size: 2,
            outs_size: 0,
            insns: vec![0x1037, 0x0003, 0x000f, 0x010f],
            tries: Vec::new(),
            param_names: vec![Some(7), Some(8)],
        };

        // Method 1: static int safeDiv(int a, int b)
        // registers=3, ins=2 -> v0=local, v1=a, v2=b
        // 0: div-int v0, v1, v2        [0x0093, 0x0201]
        // 2: return v0                 [0x000f]
        // 3: move-exception v0         [0x000d]
        // 4: const/4 v0, -1            [0xf012]
        // 5: return v0                 [0x000f]
        let safe_div = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 5,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 3,
            ins_size: 2,
            outs_size: 0,
            insns: vec![0x0093, 0x0201, 0x000f, 0x000d, 0xf012, 0x000f],
            tries: vec![(0, 3, vec![(2, 3)], None)],
            param_names: vec![Some(7), Some(8)],
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![max2, safe_div],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: Some(9),
        }
        .build();

        let dex = crate::dex::parse(&dex_bytes).expect("parse synthetic dex");
        assert_eq!(dex.classes.len(), 1);
        let java = decompile_dex(&dex);
        assert!(java.contains("package com.example;"), "{java}");
        assert!(java.contains("public class Calc"), "{java}");
        assert!(java.contains("public static int max2(int a, int b)"), "{java}");
        assert!(java.contains("if (a > b)"), "{java}");
        assert!(java.contains("return a;"), "{java}");
        assert!(java.contains("return b;"), "{java}");
        assert!(java.contains("public static int safeDiv(int a, int b)"), "{java}");
        assert!(java.contains("try {"), "{java}");
        assert!(java.contains("catch (ArithmeticException"), "{java}");
        assert!(java.contains("return -1;"), "{java}");

        // End-to-end Kire Obj / functions / types / disasm / decompile_bytes check
        let obj = crate::model::Obj::parse("classes.dex", &dex_bytes).expect("Obj::parse dex");
        assert_eq!(obj.format_name, "dalvik-dex-035");
        assert_eq!(obj.arch_name, "dalvik");
        let fx = crate::functions::find(&obj, true, None);
        assert_eq!(fx.list.len(), 2);
        let tys = crate::types::find(&obj, None);
        assert_eq!(tys.list.len(), 1);
        assert_eq!(tys.list[0].name, "com.example.Calc");
        let dec = crate::decompile_bytes("classes.dex", &dex_bytes).expect("decompile_bytes");
        assert!(dec.contains("public class Calc"), "{dec}");
        let dis = crate::disassemble_bytes("classes.dex", &dex_bytes).expect("disassemble_bytes");
        assert!(dis.contains("div-int"), "{dis}");
    }

    #[test]
    fn decompiles_switch_loop_and_array_init_and_stringbuilder() {
        // Strings:
        // 0: "Lcom/example/Demo;"
        // 1: "Ljava/lang/Object;"
        // 2: "Ljava/lang/StringBuilder;"
        // 3: "Ljava/lang/String;"
        // 4: "[I"
        // 5: "I"
        // 6: "V"
        // 7: "L"
        // 8: "LL"
        // 9: "II"
        // 10: "<init>"
        // 11: "append"
        // 12: "toString"
        // 13: "greet"
        // 14: "pick"
        // 15: "Hello, "
        // 16: "name"
        // 17: "x"
        let strings: Vec<String> = [
            "Lcom/example/Demo;",
            "Ljava/lang/Object;",
            "Ljava/lang/StringBuilder;",
            "Ljava/lang/String;",
            "[I",
            "I",
            "V",
            "L",
            "LL",
            "II",
            "<init>",
            "append",
            "toString",
            "greet",
            "pick",
            "Hello, ",
            "name",
            "x",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Demo, 1=Object, 2=StringBuilder, 3=String, 4=[I, 5=I, 6=V
        let types = vec![0, 1, 2, 3, 4, 5, 6];
        // Protos:
        // 0: ()V
        // 1: (Ljava/lang/String;)Ljava/lang/StringBuilder;
        // 2: ()Ljava/lang/String;
        // 3: (Ljava/lang/String;)Ljava/lang/String;
        // 4: (I)I
        let protos = vec![
            (6, 6, vec![]),
            (8, 2, vec![3]),
            (7, 3, vec![]),
            (8, 3, vec![3]),
            (9, 5, vec![5]),
        ];

        // Methods:
        // 0: StringBuilder.<init>()V (external)
        // 1: StringBuilder.append(String)StringBuilder (external)
        // 2: StringBuilder.toString()String (external)
        // 3: Demo.greet(String name) -> "Hello, " + name
        // 4: Demo.pick(int x) -> packed-switch
        let ext_sb_init = SynthMethod {
            class_idx: 2, proto_idx: 0, name_idx: 10, access_flags: ACC_PUBLIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };
        let ext_sb_append = SynthMethod {
            class_idx: 2, proto_idx: 1, name_idx: 11, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };
        let ext_sb_tostr = SynthMethod {
            class_idx: 2, proto_idx: 2, name_idx: 12, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };

        // Demo.greet(String name): registers=3, ins=1 -> v2=name
        // 0: new-instance v0, StringBuilder(2)        [0x0022, 2]
        // 2: invoke-direct {v0}, method@0 (<init>)    [0x1070, 0, 0x0000]
        // 5: const-string v1, "Hello, "(15)           [0x011a, 15]
        // 7: invoke-virtual {v0, v1}, method@1        [0x206e, 1, 0x0010]
        // 10: invoke-virtual {v0, v2}, method@1       [0x206e, 1, 0x0020]
        // 13: invoke-virtual {v0}, method@2           [0x106e, 2, 0x0000]
        // 16: move-result-object v0                   [0x000c]
        // 17: return-object v0                        [0x0011]
        let greet = SynthMethod {
            class_idx: 0,
            proto_idx: 3,
            name_idx: 13,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 3,
            ins_size: 1,
            outs_size: 2,
            insns: vec![
                0x0022, 2,
                0x1070, 0, 0x0000,
                0x011a, 15,
                0x206e, 1, 0x0010,
                0x206e, 1, 0x0020,
                0x106e, 2, 0x0000,
                0x000c,
                0x0011,
            ],
            tries: Vec::new(),
            param_names: vec![Some(16)],
        };

        // Demo.pick(int x): registers=2, ins=1 -> v1=x
        // 0: packed-switch v1, +9 (pc 9)              [0x012b, 9, 0]
        // 3: const/4 v0, 0                            [0x0012]
        // 4: return v0                                [0x000f]
        // 5: const/4 v0, 7                            [0x7012]
        // 6: return v0                                [0x000f]
        // 7: const/4 v0, 3                            [0x3012]
        // 8: return v0                                [0x000f]
        // 9: packed-switch-payload: size=2, first_key=1, targets=[+5, +7]
        let pick = SynthMethod {
            class_idx: 0,
            proto_idx: 4,
            name_idx: 14,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 2,
            ins_size: 1,
            outs_size: 0,
            insns: vec![
                0x012b, 9, 0,
                0x0012, 0x000f,
                0x7012, 0x000f,
                0x3012, 0x000f,
                0x0100, 2, 1, 0, 5, 0, 7, 0,
            ],
            tries: Vec::new(),
            param_names: vec![Some(17)],
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![ext_sb_init, ext_sb_append, ext_sb_tostr, greet, pick],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let dex = crate::dex::parse(&dex_bytes).expect("parse demo dex");
        let java = decompile_dex(&dex);
        assert!(java.contains("return \"Hello, \" + name;"), "{java}");
        assert!(!java.contains("__SB__"), "{java}");
        assert!(java.contains("switch (x)"), "{java}");
        assert!(java.contains("case 1:"), "{java}");
        assert!(java.contains("case 2:"), "{java}");
        assert!(java.contains("return 7;"), "{java}");
        assert!(java.contains("return 3;"), "{java}");
    }

    #[test]
    fn annotates_resources_jni_and_flattens_else_if() {
        use crate::dex::ACC_NATIVE;
        use crate::dex::arsc::{ResourceEntry, ResourceTable};

        let strings: Vec<String> = [
            "Lcom/example/Ui;",
            "Ljava/lang/Object;",
            "I",
            "getTitleRes",
            "nativeInit",
            "V",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Ui, 1=Object, 2=I, 3=V
        let types = vec![0, 1, 2, 5];
        // Protos: 0=()I, 1=()V
        let protos = vec![(2, 2, vec![]), (5, 3, vec![])];

        // Method 0: static int getTitleRes() { return 0x7f010000; }
        // const v0, 0x7f010000 -> [0x0014, 0x0000, 0x7f01]; return v0 -> [0x000f]
        let get_res = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 3,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            insns: vec![0x0014, 0x0000, 0x7f01, 0x000f],
            tries: Vec::new(),
            param_names: Vec::new(),
        };
        // Method 1: static native void nativeInit();
        let native_init = SynthMethod {
            class_idx: 0,
            proto_idx: 1,
            name_idx: 4,
            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_NATIVE,
            is_virtual: false,
            registers_size: 0,
            ins_size: 0,
            outs_size: 0,
            insns: Vec::new(),
            tries: Vec::new(),
            param_names: Vec::new(),
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![get_res, native_init],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();
        let dex = crate::dex::parse(&dex_bytes).expect("parse ui dex");

        let mut res = ResourceTable::default();
        res.entries.insert(
            0x7f01_0000,
            ResourceEntry {
                type_name: "string".into(),
                name: "app_name".into(),
                value: Some("\"DemoApp\"".into()),
                is_default: true,
            },
        );
        let java = decompile_dex_with_resources(&dex, Some(&res));
        assert!(java.contains("/* R.string.app_name = \"DemoApp\" */"), "{java}");
        assert!(java.contains("// JNI: Java_com_example_Ui_nativeInit"), "{java}");

        let nested = "        if (a) {\n            x();\n        } else {\n            if (b) {\n                y();\n            } else {\n                z();\n            }\n        }\n";
        let flat = flatten_else_if(nested);
        assert!(flat.contains("} else if (b) {"), "{flat}");
        assert!(!flat.contains("} else {\n            if (b)"), "{flat}");
    }

    #[test]
    fn handles_try_merge_sb_aliasing_tail_goto_and_bool_xor() {
        // Test:
        // 1. Empty catch merging cleanly into post-try code (App.onCreate pattern)
        // 2. StringBuilder register reuse without clobbering earlier append parts
        // 3. Backward goto to shared exit tail + `throw null;`
        // 4. Boolean `xor-int/lit8 dst, src, 1` -> `!src`
        let strings: Vec<String> = [
            "Lcom/example/Edge;",       // 0
            "Ljava/lang/Object;",       // 1
            "Ljava/lang/StringBuilder;",// 2
            "Ljava/lang/String;",       // 3
            "Ljava/lang/Exception;",    // 4
            "V",                        // 5
            "I",                        // 6
            "Z",                        // 7
            "L",                        // 8
            "LL",                       // 9
            "<init>",                   // 10
            "append",                   // 11
            "toString",                 // 12
            "emptyCatch",               // 13
            "sbAlias",                  // 14
            "tailGoto",                 // 15
            "flipBool",                 // 16
            "ping",                     // 17
            "prefix:",                  // 18
            ":suffix",                  // 19
            "II",                       // 20
            "ZZ",                       // 21
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Edge, 1=Object, 2=StringBuilder, 3=String, 4=Exception, 5=V, 6=I, 7=Z
        let types = vec![0, 1, 2, 3, 4, 5, 6, 7];
        // Protos:
        // 0: ()V
        // 1: (String)StringBuilder
        // 2: ()String
        // 3: (String)String
        // 4: (int)int
        // 5: (boolean)boolean
        let protos = vec![
            (5, 5, vec![]),
            (9, 2, vec![3]),
            (8, 3, vec![]),
            (9, 3, vec![3]),
            (20, 6, vec![6]),
            (21, 7, vec![7]),
        ];

        // External StringBuilder methods (0..=2)
        let ext_sb_init = SynthMethod {
            class_idx: 2, proto_idx: 0, name_idx: 10, access_flags: ACC_PUBLIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };
        let ext_sb_append = SynthMethod {
            class_idx: 2, proto_idx: 1, name_idx: 11, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };
        let ext_sb_tostr = SynthMethod {
            class_idx: 2, proto_idx: 2, name_idx: 12, access_flags: ACC_PUBLIC,
            is_virtual: true, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: Vec::new(), tries: Vec::new(), param_names: Vec::new(),
        };
        // Method 3: static void ping() {}
        let ping = SynthMethod {
            class_idx: 0, proto_idx: 0, name_idx: 17, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![0x000e], tries: Vec::new(), param_names: Vec::new(),
        };

        // Method 4: static void emptyCatch()
        //   0: invoke-static {}, ping (3)   [0x0071, 3, 0x0000]  (try: 0..3, catch Exception -> 3)
        //   3: invoke-static {}, ping (3)   [0x0071, 3, 0x0000]  (post-try code!)
        //   6: return-void                  [0x000e]
        let empty_catch = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 13,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            insns: vec![0x0071, 3, 0x0000, 0x0071, 3, 0x0000, 0x000e],
            tries: vec![(0, 3, vec![(4, 3)], None)],
            param_names: Vec::new(),
        };

        // Method 5: static String sbAlias(String a) — reuses v1 for both prefix and suffix!
        //   registers=3, ins=1 -> v2=a
        //   0: new-instance v0, StringBuilder(2)  [0x0022, 2]
        //   2: invoke-direct {v0}, <init>(0)      [0x1070, 0, 0x0000]
        //   5: const-string v1, "prefix:"(18)     [0x011a, 18]
        //   7: invoke-virtual {v0, v1}, append(1) [0x206e, 1, 0x0010]
        //  10: invoke-virtual {v0, v2}, append(1) [0x206e, 1, 0x0020]
        //  13: const-string v1, ":suffix"(19)     [0x011a, 19]
        //  15: invoke-virtual {v0, v1}, append(1) [0x206e, 1, 0x0010]
        //  18: invoke-virtual {v0}, toString(2)   [0x106e, 2, 0x0000]
        //  21: move-result-object v0              [0x000c]
        //  22: return-object v0                   [0x0011]
        let sb_alias = SynthMethod {
            class_idx: 0,
            proto_idx: 3,
            name_idx: 14,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 3,
            ins_size: 1,
            outs_size: 2,
            insns: vec![
                0x0022, 2,
                0x1070, 0, 0x0000,
                0x011a, 18,
                0x206e, 1, 0x0010,
                0x206e, 1, 0x0020,
                0x011a, 19,
                0x206e, 1, 0x0010,
                0x106e, 2, 0x0000,
                0x000c,
                0x0011,
            ],
            tries: Vec::new(),
            param_names: Vec::new(),
        };

        // Method 6: static int tailGoto(int x)
        //   registers=2, ins=1 -> v1=x
        //   0: if-eqz v1, +3 (pc 3)        [0x0138, 3]
        //   2: return v1                   [0x010f]      <- shared exit tail at pc 2!
        //   3: const/4 v0, 0               [0x0012]
        //   4: if-ltz v1, +4 (pc 8)        [0x013a, 4]
        //   6: const/4 v1, 5               [0x5112]
        //   7: goto -5 (pc 2)              [0xfb28]      <- backward goto to shared return!
        //   8: throw v0                    [0x0027]      <- `throw null;`
        let tail_goto = SynthMethod {
            class_idx: 0,
            proto_idx: 4,
            name_idx: 15,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 2,
            ins_size: 1,
            outs_size: 0,
            insns: vec![
                0x0138, 3,
                0x010f,
                0x0012,
                0x013a, 4, // pc 4: if x < 0 -> pc 8 (throw null)
                0x5112,    // pc 6: v1 = 5
                0xfb28,    // pc 7: goto -5 -> pc 2 (return v1)
                0x0027,    // pc 8: throw v0
            ],
            tries: Vec::new(),
            param_names: Vec::new(),
        };

        // Method 7: static boolean flipBool(boolean b)
        //   registers=2, ins=1 -> v1=b
        //   0: xor-int/lit8 v0, v1, 1      [0x00df, 0x0101]
        //   2: return v0                   [0x000f]
        let flip_bool = SynthMethod {
            class_idx: 0,
            proto_idx: 5,
            name_idx: 16,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 2,
            ins_size: 1,
            outs_size: 0,
            insns: vec![0x00df, 0x0101, 0x000f],
            tries: Vec::new(),
            param_names: Vec::new(),
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![
                ext_sb_init,
                ext_sb_append,
                ext_sb_tostr,
                ping,
                empty_catch,
                sb_alias,
                tail_goto,
                flip_bool,
            ],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let dex = crate::dex::parse(&dex_bytes).expect("parse edge dex");
        let java = decompile_dex(&dex);

        // 1. Empty catch: second ping() must appear AFTER `} catch (Exception e) {}`
        assert!(
            java.contains("} catch (Exception e) {\n        }\n        ping();"),
            "empty catch should continue after catch block:\n{java}"
        );
        // 2. StringBuilder aliasing: both literals preserved, not overwritten
        assert!(
            java.contains("\"prefix:\" + arg0 + \":suffix\""),
            "StringBuilder should preserve literal parts across register reuse:\n{java}"
        );
        // 3. Backward goto to exit tail + throw null
        assert!(java.contains("throw null;"), "throw 0 should be throw null:\n{java}");
        assert!(
            java.matches("return arg0;").count() >= 2,
            "backward goto to return tail should emit return:\n{java}"
        );
        // 4. Boolean XOR negation
        assert!(java.contains("return !arg0;"), "xor-int/lit 1 on boolean should be !arg0:\n{java}");

        // 5. Phase B: user rename propagation into both signature and caller invoke sites
        let ping_va = dex.classes[0]
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "ping"))
            .and_then(|m| m.code.as_ref().map(|c| c.code_offset))
            .expect("ping va");
        let mut renames = HashMap::new();
        renames.insert(ping_va, "Edge.heartbeat".to_string());
        let renamed_java = decompile_class_with_opts(
            &dex,
            &dex.classes[0],
            DecompileOpts {
                resources: None,
                user_names: Some(&renames),
            },
        );
        assert!(
            renamed_java.contains("public static void heartbeat()"),
            "renamed method signature should use heartbeat:\n{renamed_java}"
        );
        assert!(
            renamed_java.contains("heartbeat();"),
            "caller invoke sites should propagate renamed heartbeat():\n{renamed_java}"
        );
    }

    #[test]
    fn decompiles_synchronized_and_try_finally_sugar() {
        use super::super::test_builder::{SynthDex, SynthMethod};
        use super::super::{ACC_PUBLIC, ACC_STATIC};

        let strings: Vec<String> = [
            "Lcom/example/SyncTest;", // 0
            "Ljava/lang/Object;",     // 1
            "Ljava/lang/Throwable;",  // 2
            "V",                      // 3
            "VL",                     // 4
            "ping",                   // 5
            "cleanup",                // 6
            "logErr",                 // 7
            "syncWork",               // 8
            "withFinally",            // 9
            "catchLogRethrow",        // 10
            "lock",                   // 11
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=SyncTest, 1=Object, 2=Throwable, 3=V
        let types = vec![0, 1, 2, 3];
        // Protos: 0=()V, 1=(Object)V, 2=(Throwable)V
        let protos = vec![(3, 3, vec![]), (4, 3, vec![1]), (4, 3, vec![2])];

        // 0: static void ping() {}
        let ping = SynthMethod {
            class_idx: 0, proto_idx: 0, name_idx: 5, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![0x000e], tries: Vec::new(), param_names: Vec::new(),
        };
        // 1: static void cleanup() {}
        let cleanup = SynthMethod {
            class_idx: 0, proto_idx: 0, name_idx: 6, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![0x000e], tries: Vec::new(), param_names: Vec::new(),
        };
        // 2: static void logErr(Throwable t) {}
        let log_err = SynthMethod {
            class_idx: 0, proto_idx: 2, name_idx: 7, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 1, outs_size: 0,
            insns: vec![0x000e], tries: Vec::new(), param_names: Vec::new(),
        };
        // 3: static void syncWork(Object lock [v1])
        //   0: monitor-enter v1             [0x011d]
        //   1: invoke-static {}, ping (0)   [0x0071, 0, 0x0000]  (try: 1..5, catch-all -> 6)
        //   4: monitor-exit v1              [0x011e]
        //   5: return-void                  [0x000e]
        //   6: move-exception v0            [0x000d]
        //   7: monitor-exit v1              [0x011e]
        //   8: throw v0                     [0x0027]
        let sync_work = SynthMethod {
            class_idx: 0, proto_idx: 1, name_idx: 8, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 2, ins_size: 1, outs_size: 0,
            insns: vec![
                0x011d,
                0x0071, 0, 0x0000,
                0x011e,
                0x000e,
                0x000d,
                0x011e,
                0x0027,
            ],
            tries: vec![(1, 4, vec![], Some(6))],
            param_names: vec![Some(11)],
        };
        // 4: static void withFinally()
        //   0: invoke-static {}, ping (0)     [0x0071, 0, 0x0000] (try: 0..3, catch-all -> 4)
        //   3: return-void                    [0x000e]
        //   4: move-exception v0              [0x000d]
        //   5: invoke-static {}, cleanup (1)  [0x0071, 1, 0x0000]
        //   8: throw v0                       [0x0027]
        let with_finally = SynthMethod {
            class_idx: 0, proto_idx: 0, name_idx: 9, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 0, outs_size: 0,
            insns: vec![
                0x0071, 0, 0x0000,
                0x000e,
                0x000d,
                0x0071, 1, 0x0000,
                0x0027,
            ],
            tries: vec![(0, 3, vec![], Some(4))],
            param_names: Vec::new(),
        };
        // 5: static void catchLogRethrow() — catch-all USES exception before rethrowing -> stays catch!
        //   0: invoke-static {}, ping (0)       [0x0071, 0, 0x0000] (try: 0..3, catch-all -> 4)
        //   3: return-void                      [0x000e]
        //   4: move-exception v0                [0x000d]
        //   5: invoke-static {v0}, logErr (2)   [0x1071, 2, 0x0000]
        //   8: throw v0                         [0x0027]
        let catch_log_rethrow = SynthMethod {
            class_idx: 0, proto_idx: 0, name_idx: 10, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 1, ins_size: 0, outs_size: 1,
            insns: vec![
                0x0071, 0, 0x0000,
                0x000e,
                0x000d,
                0x1071, 2, 0x0000,
                0x0027,
            ],
            tries: vec![(0, 3, vec![], Some(4))],
            param_names: Vec::new(),
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![ping, cleanup, log_err, sync_work, with_finally, catch_log_rethrow],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let dex = crate::dex::parse(&dex_bytes).expect("parse sync dex");
        let cls = &dex.classes[0];
        let sync_m = cls
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "syncWork"))
            .expect("syncWork");
        let sync_java = decompile_method(&dex, cls, sync_m);
        assert!(
            sync_java.contains("synchronized (lock) {\n        ping();"),
            "monitor-enter + catch-all monitor-exit should emit synchronized (lock):\n{sync_java}"
        );
        assert!(
            !sync_java.contains("/* synchronized") && !sync_java.contains("catch (Throwable"),
            "synchronized block should not leave comment or catch-all:\n{sync_java}"
        );

        let fin_m = cls
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "withFinally"))
            .expect("withFinally");
        let fin_java = decompile_method(&dex, cls, fin_m);
        assert!(
            fin_java.contains("} finally {\n        cleanup();\n    }"),
            "catch-all cleanup+rethrow should emit finally:\n{fin_java}"
        );
        assert!(
            !fin_java.contains("catch (Throwable"),
            "finally block should replace catch (Throwable):\n{fin_java}"
        );

        let log_m = cls
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "catchLogRethrow"))
            .expect("catchLogRethrow");
        let log_java = decompile_method(&dex, cls, log_m);
        assert!(
            log_java.contains("} catch (Throwable ") && log_java.contains("logErr("),
            "catch-all that uses exception variable must remain catch (Throwable):\n{log_java}"
        );
    }
}
