//! CIL-to-C# decompiler: lifts CIL bytecode + ECMA-335 exception regions into
//! a typed C# AST, recovers structured control flow (`if`/`else`, `while`,
//! `for`, `do`/`while`, `switch`, `try`/`catch`/`finally`), runs C# compiler
//! lowering recovery (`lowerings`), and prints idiomatic C# with line-to-VA
//! mapping.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use crate::model::Obj;

use super::cil::{self, EhClause, EhKind, MethodBody, Operand};
use super::sig::{self, TypeSig};
use super::{
    Assembly, FD_ACCESS_MASK, FD_ASSEM, FD_FAM_OR_ASSEM, FD_FAMILY, FD_INIT_ONLY, FD_LITERAL,
    FD_PRIVATE, FD_PUBLIC, FD_STATIC, MD_ABSTRACT, MD_ACCESS_MASK, MD_ASSEM, MD_FAM_OR_ASSEM,
    MD_FAMILY, MD_FINAL, MD_PRIVATE, MD_PUBLIC, MD_STATIC, MD_VIRTUAL, MethodDef, TD_ABSTRACT,
    TD_INTERFACE, TD_NESTED_ASSEMBLY, TD_NESTED_FAM_OR_ASSEM, TD_NESTED_FAMILY, TD_NESTED_PRIVATE,
    TD_NESTED_PUBLIC, TD_PUBLIC, TD_SEALED, TD_VISIBILITY_MASK, Token, TypeDef,
};

pub mod lowerings;

/// Binary operators in C# expressions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LogAnd,
    LogOr,
    Coalesce,
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Rem => "%",
            BinOp::BitAnd => "&",
            BinOp::BitOr => "|",
            BinOp::BitXor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::LogAnd => "&&",
            BinOp::LogOr => "||",
            BinOp::Coalesce => "??",
        }
    }

    pub fn prec(self) -> u8 {
        match self {
            BinOp::Coalesce => 2,
            BinOp::LogOr => 3,
            BinOp::LogAnd => 4,
            BinOp::BitOr => 5,
            BinOp::BitXor => 6,
            BinOp::BitAnd => 7,
            BinOp::Eq | BinOp::Ne => 8,
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 9,
            BinOp::Shl | BinOp::Shr => 10,
            BinOp::Add | BinOp::Sub => 11,
            BinOp::Mul | BinOp::Div | BinOp::Rem => 12,
        }
    }

    pub fn negate(self) -> Option<BinOp> {
        Some(match self {
            BinOp::Eq => BinOp::Ne,
            BinOp::Ne => BinOp::Eq,
            BinOp::Lt => BinOp::Ge,
            BinOp::Le => BinOp::Gt,
            BinOp::Gt => BinOp::Le,
            BinOp::Ge => BinOp::Lt,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnOp {
    Neg,
    BitNot,
    LogNot,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InterpPart {
    Literal(String),
    Expr(Expr),
    Formatted(Expr, String),
}

/// A C# expression node.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Int(i64),
    Float(f64),
    Bool(bool),
    Char(char),
    Str(String),
    Null,
    This,
    Arg(u16, String),
    Local(u16, String),
    Temp(String),
    Ref(Box<Expr>),
    Out(Box<Expr>),
    Deref(Box<Expr>),
    Field(Box<Expr>, String),
    StaticField(String, String),
    Index(Box<Expr>, Box<Expr>),
    ArrayLen(Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Unary(UnOp, Box<Expr>),
    Cast(String, Box<Expr>),
    As(Box<Expr>, String),
    Is(Box<Expr>, String),
    Call {
        target: Option<Box<Expr>>,
        owner: String,
        name: String,
        generic_args: Vec<String>,
        args: Vec<Expr>,
        is_static: bool,
    },
    NewObj {
        ty: String,
        args: Vec<Expr>,
    },
    NewArr {
        elem_ty: String,
        len: Box<Expr>,
    },
    ArrayInit {
        elem_ty: String,
        elems: Vec<Expr>,
    },
    ObjInit {
        ty: String,
        args: Vec<Expr>,
        inits: Vec<(String, Expr)>,
    },
    CollInit {
        ty: String,
        args: Vec<Expr>,
        elems: Vec<Expr>,
    },
    NullCond(Box<Expr>, String),
    NullCondCall {
        target: Box<Expr>,
        name: String,
        generic_args: Vec<String>,
        args: Vec<Expr>,
    },
    IsPattern(Box<Expr>, String, String),
    Interpolated(Vec<InterpPart>),
    FieldToken(Token),
    TypeOf(String),
    SizeOf(String),
    Default(String),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Await(Box<Expr>),
    Delegate {
        target: Option<Box<Expr>>,
        method_tok: Token,
        method_name: String,
    },
    Lambda {
        params: Vec<String>,
        body: Vec<Stmt>,
        expr: Option<Box<Expr>>,
    },
    Raw(String),
}

impl Expr {
    pub fn is_pure_atom(&self) -> bool {
        matches!(
            self,
            Expr::Int(_)
                | Expr::Float(_)
                | Expr::Bool(_)
                | Expr::Char(_)
                | Expr::Str(_)
                | Expr::Null
                | Expr::This
                | Expr::Arg(_, _)
                | Expr::Local(_, _)
                | Expr::Temp(_)
        )
    }

    pub fn negate(self) -> Expr {
        match self {
            Expr::Bool(b) => Expr::Bool(!b),
            Expr::Unary(UnOp::LogNot, inner) => *inner,
            Expr::Binary(op, a, b) => {
                if let Some(inv) = op.negate() {
                    Expr::Binary(inv, a, b)
                } else if op == BinOp::LogAnd {
                    Expr::Binary(BinOp::LogOr, Box::new(a.negate()), Box::new(b.negate()))
                } else if op == BinOp::LogOr {
                    Expr::Binary(BinOp::LogAnd, Box::new(a.negate()), Box::new(b.negate()))
                } else {
                    Expr::Unary(UnOp::LogNot, Box::new(Expr::Binary(op, a, b)))
                }
            }
            other => Expr::Unary(UnOp::LogNot, Box::new(other)),
        }
    }
}

/// One `catch` clause: `(type_name, var_name, optional_when_filter, handler_body)`.
pub type CatchClause = (String, Option<String>, Option<Expr>, Vec<Stmt>);

/// A C# statement node.
#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    Assign {
        lhs: Expr,
        rhs: Expr,
        offset: u32,
    },
    Expr {
        expr: Expr,
        offset: u32,
    },
    Return {
        val: Option<Expr>,
        offset: u32,
    },
    Throw {
        val: Option<Expr>,
        offset: u32,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        offset: u32,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
        offset: u32,
    },
    DoWhile {
        body: Vec<Stmt>,
        cond: Expr,
        offset: u32,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Expr,
        step: Option<Box<Stmt>>,
        body: Vec<Stmt>,
        offset: u32,
    },
    ForEach {
        var_ty: String,
        var_name: String,
        iterable: Expr,
        body: Vec<Stmt>,
        offset: u32,
    },
    Using {
        var_decl: Option<(String, String)>,
        resource: Expr,
        body: Vec<Stmt>,
        offset: u32,
    },
    Lock {
        obj: Expr,
        body: Vec<Stmt>,
        offset: u32,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Vec<String>, Vec<Stmt>)>,
        default: Vec<Stmt>,
        offset: u32,
    },
    Try {
        body: Vec<Stmt>,
        catches: Vec<CatchClause>,
        finally_body: Vec<Stmt>,
        fault_body: Vec<Stmt>,
        offset: u32,
    },
    YieldReturn {
        val: Expr,
        offset: u32,
    },
    YieldBreak {
        offset: u32,
    },
    Break {
        offset: u32,
    },
    Continue {
        offset: u32,
    },
    Label(u32),
    Goto {
        target: u32,
        offset: u32,
    },
    Comment(String),
}

/// Output of decompiling one .NET method to C#.
#[derive(Clone, Debug)]
pub struct DecompiledCs {
    pub code: String,
    /// `(1-based line number, VA)` pairs for UI/disasm sync.
    pub line_addrs: Vec<(usize, u64)>,
}

/// Decompile a single .NET `MethodDef` to C# (standalone view, includes `Type.` prefix).
pub fn decompile_method(obj: &Obj, asm: &Assembly, method: &MethodDef) -> DecompiledCs {
    decompile_method_inner(obj, asm, method, true)
}

/// Decompile a single .NET `MethodDef` for inclusion inside its enclosing `class`/`struct`.
pub fn decompile_method_in_class(obj: &Obj, asm: &Assembly, method: &MethodDef) -> DecompiledCs {
    decompile_method_inner(obj, asm, method, false)
}

fn decompile_method_inner(
    obj: &Obj,
    asm: &Assembly,
    method: &MethodDef,
    qualify_name: bool,
) -> DecompiledCs {
    let owner_gen = asm.generic_param_names(method.owner_type);
    let method_gen = asm.generic_param_names(method.token);

    // Check for async or iterator state machine attribute first!
    if let Some(sm) = lowerings::try_decompile_state_machine(obj, asm, method, qualify_name) {
        return sm;
    }

    let sig_header =
        format_method_signature(asm, method, &owner_gen, &method_gen, false, qualify_name);

    // P/Invoke method: emit `[DllImport(...)] extern` declaration.
    if let Some(pi) = asm.pinvoke_for(method.token) {
        let mut code = String::new();
        let _ = writeln!(
            code,
            "[DllImport(\"{}\", EntryPoint = \"{}\")]",
            pi.module_name, pi.import_name
        );
        let _ = writeln!(code, "{sig_header};");
        return DecompiledCs {
            code,
            line_addrs: Vec::new(),
        };
    }

    let Some(body) = cil::parse_method_body(obj, asm, method) else {
        let mut code = format!("{sig_header};\n");
        if (method.flags & MD_ABSTRACT) == 0 {
            code.push_str("// (extern or runtime-implemented method)\n");
        }
        return DecompiledCs {
            code,
            line_addrs: Vec::new(),
        };
    };

    let (mut stmts, local_names, local_types) =
        lift_and_structure(obj, asm, method, &body, &owner_gen, &method_gen);

    // Run Stage 4 C# compiler lowering recovery passes, then static deobfuscation.
    lowerings::apply_all(
        obj,
        asm,
        method,
        &mut stmts,
        &local_names,
        &local_types,
    );
    super::deobf::deobfuscate_stmts(obj, asm, &mut stmts);
    simplify_stmts(&mut stmts);
    coerce_bool_assigns(asm, method, &body, &mut stmts);
    inline_single_use_bool_temps(&mut stmts, &local_types);
    polish_ifs(&mut stmts);
    simplify_stmts(&mut stmts);
    prune_unused_labels(&mut stmts);
    if !qualify_name {
        let cur_owner = sig::strip_generic_arity(&asm.short_type_name(method.owner_type)).to_string();
        let mut shadowed: HashSet<String> = local_names.iter().cloned().collect();
        for pname in asm.method_param_names(method).values() {
            shadowed.insert(pname.clone());
        }
        strip_same_owner_prefix(&mut stmts, &cur_owner, &shadowed);
    }

    render_method(
        &sig_header,
        &stmts,
        &local_names,
        &local_types,
        body.code_va,
    )
}

/// Decompile an entire `.NET` assembly into a single recompilable C# source file.
pub fn decompile_assembly(obj: &Obj, asm: &Assembly) -> String {
    let mut out = String::new();
    out.push_str("using System;\n");
    out.push_str("using System.Collections.Generic;\n");
    out.push_str("using System.IO;\n");
    out.push_str("using System.Linq;\n");
    out.push_str("using System.Runtime.CompilerServices;\n");
    out.push_str("using System.Runtime.InteropServices;\n");
    out.push_str("using System.Text;\n");
    out.push_str("using System.Threading;\n");
    out.push_str("using System.Threading.Tasks;\n\n");

    for td in &asm.type_defs {
        if td.name == "<Module>"
            || td.name.starts_with("<PrivateImplementationDetails>")
            || td.name.starts_with("<>")
            || td.name.contains(">d__")
            || asm.nested_enclosing.contains_key(&td.token)
        {
            continue;
        }
        out.push_str(&decompile_type(obj, asm, td));
        out.push('\n');
    }
    out
}

/// Decompile an entire `TypeDef` (class/struct/interface/enum) to C#.
pub fn decompile_type(obj: &Obj, asm: &Assembly, td: &TypeDef) -> String {
    let mut out = String::new();
    let type_gen = asm.generic_param_names(td.token);
    if !td.namespace.is_empty() && !asm.nested_enclosing.contains_key(&td.token) {
        let _ = writeln!(out, "namespace {}", td.namespace);
        let _ = writeln!(out, "{{");
    }
    let indent = if !td.namespace.is_empty() && !asm.nested_enclosing.contains_key(&td.token) {
        "    "
    } else {
        ""
    };

    let vis = type_visibility(td.flags);
    let extends_full = if td.extends.is_null() {
        String::new()
    } else {
        asm.full_type_name(td.extends)
    };
    let is_enum = extends_full == "System.Enum";
    let is_struct = extends_full == "System.ValueType";
    let is_iface = (td.flags & TD_INTERFACE) != 0;
    let is_record = !is_enum
        && !is_iface
        && asm.properties.iter().any(|p| p.owner_type == td.token && p.name == "EqualityContract");

    // Emit notable parameterless custom attributes on the type.
    for ca in &asm.custom_attrs {
        if ca.parent != td.token {
            continue;
        }
        let (attr, _, msig, _) = asm.resolve_method_token(ca.ctor);
        if msig.as_ref().is_some_and(|s| !s.params.is_empty()) {
            continue;
        }
        if let Some(short) = printable_attr_name(&attr) {
            let _ = writeln!(out, "{indent}[{short}]");
        }
    }

    let kind_kw = if is_iface {
        "interface"
    } else if is_enum {
        "enum"
    } else if is_record && is_struct {
        "record struct"
    } else if is_record {
        "record"
    } else if is_struct {
        "struct"
    } else {
        let is_abs = (td.flags & TD_ABSTRACT) != 0;
        let is_sealed = (td.flags & TD_SEALED) != 0;
        if is_abs && is_sealed {
            "static class"
        } else if is_abs {
            "abstract class"
        } else if is_sealed {
            "sealed class"
        } else {
            "class"
        }
    };

    let base_name = sig::strip_generic_arity(&td.name);
    let gen_str = if type_gen.is_empty() {
        String::new()
    } else {
        format!("<{}>", type_gen.join(", "))
    };

    let mut bases = Vec::new();
    if !is_enum
        && !is_struct
        && !is_iface
        && !extends_full.is_empty()
        && extends_full != "System.Object"
    {
        bases.push(asm.short_type_name(td.extends));
    }
    for &(cls, iface) in &asm.interfaces {
        if cls == td.token {
            bases.push(asm.short_type_name(iface));
        }
    }
    let base_clause = if bases.is_empty() {
        String::new()
    } else {
        format!(" : {}", bases.join(", "))
    };
    let where_clause = asm.format_generic_constraints(td.token, &type_gen, &[]);

    let _ = writeln!(
        out,
        "{indent}{vis}{kind_kw} {base_name}{gen_str}{base_clause}{where_clause}"
    );
    let _ = writeln!(out, "{indent}{{");

    let fs = td.field_start.saturating_sub(1) as usize;
    let fe = td.field_end.saturating_sub(1).min(asm.fields.len() as u32) as usize;
    if is_enum {
        for f in asm.fields.get(fs..fe).into_iter().flatten() {
            if (f.flags & FD_LITERAL) != 0 {
                let val = asm
                    .constant_for(f.token)
                    .map(Assembly::format_constant)
                    .unwrap_or_else(|| "0".into());
                let _ = writeln!(out, "{indent}    {} = {val},", f.name);
            }
        }
    } else {
        for f in asm.fields.get(fs..fe).into_iter().flatten() {
            // Skip compiler-generated backing fields and cached anonymous delegate fields
            if f.name.ends_with(">k__BackingField")
                || f.name.starts_with("CS$<>9__")
                || f.name.contains("<>9__")
            {
                continue;
            }
            let fvis = field_visibility(f.flags);
            let mods = field_modifiers(f.flags);
            let fty = f
                .field_type
                .as_ref()
                .map(|t| t.format_cs(asm, &type_gen, &[]))
                .unwrap_or_else(|| "object".into());
            if let Some(c) = asm.constant_for(f.token) {
                let _ = writeln!(
                    out,
                    "{indent}    {fvis}{mods}{fty} {} = {};",
                    f.name,
                    Assembly::format_constant(c)
                );
            } else {
                let _ = writeln!(out, "{indent}    {fvis}{mods}{fty} {};", f.name);
            }
        }

        // Properties
        let mut prop_methods = HashSet::new();
        for p in &asm.properties {
            if p.owner_type != td.token {
                continue;
            }
            if is_record && p.name == "EqualityContract" {
                if let Some(g) = p.getter {
                    prop_methods.insert(g);
                }
                continue;
            }
            if let Some(g) = p.getter {
                prop_methods.insert(g);
            }
            if let Some(s) = p.setter {
                prop_methods.insert(s);
            }
            let (has_this, pty) = sig::parse_property_sig(&p.signature)
                .map(|(ht, t, _)| (ht, t.format_cs(asm, &type_gen, &[])))
                .unwrap_or_else(|| (true, "object".into()));
            let stat_kw = if has_this { "" } else { "static " };
            let getter_m = p.getter.and_then(|t| asm.method_by_tok(t));
            let setter_m = p.setter.and_then(|t| asm.method_by_tok(t));
            let getter_auto = getter_m.is_some_and(|m| is_trivial_backing_accessor(obj, asm, m));
            let setter_auto = setter_m.is_some_and(|m| is_trivial_backing_accessor(obj, asm, m));
            let is_auto = getter_auto && (setter_m.is_none() || setter_auto);
            let is_override = getter_m
                .or(setter_m)
                .is_some_and(|m| (m.flags & MD_VIRTUAL) != 0 && (m.flags & 0x0100) == 0);
            let virt_kw = if is_override { "override " } else { "" };
            let pvis = getter_m
                .or(setter_m)
                .map(|m| method_visibility(m.flags))
                .unwrap_or("public ");
            if is_auto {
                let accessors = if let Some(sm) = setter_m {
                    let svis = method_visibility(sm.flags);
                    if svis != pvis {
                        format!("get; {svis}set;")
                    } else {
                        "get; set;".into()
                    }
                } else {
                    "get;".into()
                };
                let _ = writeln!(
                    out,
                    "{indent}    {pvis}{stat_kw}{virt_kw}{pty} {} {{ {accessors} }}",
                    p.name
                );
            } else {
                let _ = writeln!(out, "{indent}    {pvis}{stat_kw}{virt_kw}{pty} {}", p.name);
                let _ = writeln!(out, "{indent}    {{");
                if let Some(gm) = getter_m {
                    let dec = decompile_method_in_class(obj, asm, gm);
                    let _ = writeln!(out, "{indent}        get");
                    for line in dec.code.lines().skip(1) {
                        let _ = writeln!(out, "{indent}        {line}");
                    }
                }
                if let Some(sm) = setter_m {
                    let dec = decompile_method_in_class(obj, asm, sm);
                    let _ = writeln!(out, "{indent}        set");
                    for line in dec.code.lines().skip(1) {
                        let _ = writeln!(out, "{indent}        {line}");
                    }
                }
                let _ = writeln!(out, "{indent}    }}");
            }
        }

        // Events
        let mut event_methods = HashSet::new();
        for ev in &asm.events {
            if ev.owner_type != td.token {
                continue;
            }
            if let Some(a) = ev.adder {
                event_methods.insert(a);
            }
            if let Some(r) = ev.remover {
                event_methods.insert(r);
            }
            let ety = asm.short_type_name(ev.event_type);
            let _ = writeln!(out, "{indent}    public event {ety} {};", ev.name);
        }

        // Methods
        let ms = td.method_start.saturating_sub(1) as usize;
        let me = td.method_end.saturating_sub(1).min(asm.methods.len() as u32) as usize;
        let ctor_count = asm
            .methods
            .get(ms..me)
            .into_iter()
            .flatten()
            .filter(|m| m.name == ".ctor")
            .count();
        for m in asm.methods.get(ms..me).into_iter().flatten() {
            if is_record
                && matches!(
                    m.name.as_str(),
                    "get_EqualityContract"
                        | "PrintMembers"
                        | "<Clone>$"
                        | "op_Equality"
                        | "op_Inequality"
                        | "ToString"
                        | "GetHashCode"
                        | "Equals"
                )
            {
                continue;
            }
            if event_methods.contains(&m.token)
                || prop_methods.contains(&m.token)
                || m.name.contains(">b__")
            {
                continue;
            }
            let dec = decompile_method_in_class(obj, asm, m);
            // Omit compiler-synthesized empty public parameterless default constructor.
            if ctor_count == 1
                && m.name == ".ctor"
                && m.signature.params.is_empty()
                && (m.flags & 0x0007) == 0x0006
                && dec.code.lines().count() <= 3
                && dec.code.ends_with("{\n}\n")
            {
                continue;
            }
            let _ = writeln!(out);
            for line in dec.code.lines() {
                let _ = writeln!(out, "{indent}    {line}");
            }
        }
    }

    let _ = writeln!(out, "{indent}}}");
    if !td.namespace.is_empty() && !asm.nested_enclosing.contains_key(&td.token) {
        let _ = writeln!(out, "}}");
    }
    out
}

fn printable_attr_name(attr: &str) -> Option<String> {
    let short = attr.rsplit('.').next().unwrap_or(attr);
    // Skip noisy compiler-internal attributes.
    if matches!(
        short,
        "CompilerGeneratedAttribute"
            | "AsyncStateMachineAttribute"
            | "IteratorStateMachineAttribute"
            | "NullableAttribute"
            | "NullableContextAttribute"
            | "RefSafetyRulesAttribute"
            | "EmbeddedAttribute"
            | "DebuggerBrowsableAttribute"
            | "DebuggerDisplayAttribute"
            | "ExtensionAttribute"
    ) {
        return None;
    }
    Some(short.strip_suffix("Attribute").unwrap_or(short).to_string())
}

fn is_trivial_backing_accessor(obj: &Obj, asm: &Assembly, m: &MethodDef) -> bool {
    let Some(body) = cil::parse_method_body(obj, asm, m) else {
        return false;
    };
    body.instrs.len() <= 5
        && body.instrs.iter().any(|i| {
            if let Operand::Token(t) = i.operand {
                let (_, fname, _) = asm.resolve_field_token(t);
                fname.ends_with(">k__BackingField")
            } else {
                false
            }
        })
}

pub(crate) fn format_method_signature(
    asm: &Assembly,
    method: &MethodDef,
    owner_gen: &[String],
    method_gen: &[String],
    is_async: bool,
    qualify_name: bool,
) -> String {
    let owner_is_iface = asm
        .type_def(method.owner_type)
        .is_some_and(|t| (t.flags & TD_INTERFACE) != 0);
    let vis = if owner_is_iface {
        ""
    } else {
        method_visibility(method.flags)
    };
    let mut mods = String::new();
    if (method.flags & MD_STATIC) != 0 {
        mods.push_str("static ");
    }
    if !owner_is_iface {
        if (method.flags & MD_ABSTRACT) != 0 {
            mods.push_str("abstract ");
        } else if (method.flags & MD_VIRTUAL) != 0 {
            // ECMA-335 VtableLayoutMask: `0x0100` (NewSlot) = new `virtual`; without NewSlot = `override`.
            if (method.flags & 0x0100) == 0 {
                mods.push_str("override ");
            } else if (method.flags & MD_FINAL) == 0 {
                mods.push_str("virtual ");
            }
        }
    }
    if asm.pinvoke_for(method.token).is_some() {
        mods.push_str("extern ");
    }
    if is_async {
        mods.push_str("async ");
    }

    let is_extension = (method.flags & MD_STATIC) != 0
        && asm.custom_attrs.iter().any(|ca| {
            ca.parent == method.token
                && asm
                    .resolve_method_token(ca.ctor)
                    .0
                    .rsplit('.')
                    .next()
                    == Some("ExtensionAttribute")
        });
    let param_names = asm.method_param_names(method);
    let param_flags = asm.method_param_flags(method);
    let params: Vec<String> = method
        .signature
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let seq = i as u16 + 1;
            let pflags = param_flags.get(&seq).copied().unwrap_or(0);
            let pname = param_names
                .get(&seq)
                .cloned()
                .unwrap_or_else(|| format!("arg{i}"));
            let ty_str = if let TypeSig::ByRef(inner) = p {
                let dir = if (pflags & 0x0002) != 0 && (pflags & 0x0001) == 0 {
                    "out"
                } else if (pflags & 0x0001) != 0 && (pflags & 0x0002) == 0 {
                    "in"
                } else {
                    "ref"
                };
                format!("{dir} {}", inner.format_cs(asm, owner_gen, method_gen))
            } else {
                p.format_cs(asm, owner_gen, method_gen)
            };
            let ext_kw = if is_extension && i == 0 { "this " } else { "" };
            format!("{ext_kw}{ty_str} {pname}")
        })
        .collect();

    let gen_str = if method_gen.is_empty() {
        String::new()
    } else {
        format!("<{}>", method_gen.join(", "))
    };

    if method.name == ".ctor" || method.name == ".cctor" {
        let owner_name = asm
            .type_def(method.owner_type)
            .map(|t| sig::strip_generic_arity(&t.name).to_string())
            .unwrap_or_else(|| "Type".into());
        if method.name == ".cctor" {
            format!("static {owner_name}()")
        } else {
            format!("{vis}{owner_name}({})", params.join(", "))
        }
    } else {
        let ret = method.signature.ret.format_cs(asm, owner_gen, method_gen);
        let owner = asm
            .type_def(method.owner_type)
            .map(|t| sig::strip_generic_arity(&t.name).to_string())
            .unwrap_or_default();
        let qual = if !qualify_name || owner.is_empty() || owner == "<Module>" {
            method.name.clone()
        } else {
            format!("{owner}.{}", method.name)
        };
        let is_override = !owner_is_iface
            && (method.flags & MD_VIRTUAL) != 0
            && (method.flags & 0x0100) == 0;
        let where_clause = if is_override {
            String::new()
        } else {
            asm.format_generic_constraints(method.token, owner_gen, method_gen)
        };
        format!(
            "{vis}{mods}{ret} {qual}{gen_str}({}){where_clause}",
            params.join(", ")
        )
    }
}

fn type_visibility(flags: u32) -> &'static str {
    match flags & TD_VISIBILITY_MASK {
        TD_PUBLIC | TD_NESTED_PUBLIC => "public ",
        TD_NESTED_PRIVATE => "private ",
        TD_NESTED_FAMILY => "protected ",
        TD_NESTED_ASSEMBLY => "internal ",
        TD_NESTED_FAM_OR_ASSEM => "protected internal ",
        _ => "internal ",
    }
}

fn method_visibility(flags: u16) -> &'static str {
    match flags & MD_ACCESS_MASK {
        MD_PUBLIC => "public ",
        MD_PRIVATE => "private ",
        MD_FAMILY => "protected ",
        MD_ASSEM => "internal ",
        MD_FAM_OR_ASSEM => "protected internal ",
        _ => "",
    }
}

fn field_visibility(flags: u16) -> &'static str {
    match flags & FD_ACCESS_MASK {
        FD_PUBLIC => "public ",
        FD_PRIVATE => "private ",
        FD_FAMILY => "protected ",
        FD_ASSEM => "internal ",
        FD_FAM_OR_ASSEM => "protected internal ",
        _ => "",
    }
}

fn field_modifiers(flags: u16) -> &'static str {
    if (flags & FD_LITERAL) != 0 {
        "const "
    } else if (flags & FD_STATIC) != 0 && (flags & FD_INIT_ONLY) != 0 {
        "static readonly "
    } else if (flags & FD_STATIC) != 0 {
        "static "
    } else if (flags & FD_INIT_ONLY) != 0 {
        "readonly "
    } else {
        ""
    }
}

// ---------------------------------------------------------------------------
// Basic-block CFG & symbolic stack lifter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Term {
    Fallthrough(u32),
    Goto(u32),
    Branch {
        cond: Expr,
        true_target: u32,
        false_target: u32,
        offset: u32,
    },
    Switch {
        expr: Expr,
        targets: Vec<u32>,
        default_target: u32,
        offset: u32,
    },
    Leave(u32),
    Return(Option<Expr>, u32),
    Throw(Option<Expr>, u32),
    EndFinally,
    EndFilter(Option<Expr>),
    None,
}

#[derive(Clone, Debug)]
struct BasicBlock {
    start: u32,
    end: u32,
    stmts: Vec<Stmt>,
    term: Term,
}

impl BasicBlock {
    fn succs(&self) -> Vec<u32> {
        match &self.term {
            Term::Fallthrough(t) | Term::Goto(t) | Term::Leave(t) => vec![*t],
            Term::Branch {
                true_target,
                false_target,
                ..
            } => vec![*true_target, *false_target],
            Term::Switch {
                targets,
                default_target,
                ..
            } => {
                let mut v = targets.clone();
                v.push(*default_target);
                v
            }
            _ => Vec::new(),
        }
    }
}

pub(crate) fn lift_and_structure(
    obj: &Obj,
    asm: &Assembly,
    method: &MethodDef,
    body: &MethodBody,
    owner_gen: &[String],
    method_gen: &[String],
) -> (Vec<Stmt>, Vec<String>, Vec<String>) {
    let local_types: Vec<String> = body
        .locals
        .iter()
        .map(|t| t.format_cs(asm, owner_gen, method_gen))
        .collect();
    let pdb_locals = asm.local_names.get(&method.token.row());
    let mut used_names: HashSet<String> = HashSet::new();
    for pname in asm.method_param_names(method).values() {
        used_names.insert(pname.clone());
    }
    let local_names: Vec<String> = (0..body.locals.len())
        .map(|i| {
            let base = pdb_locals
                .and_then(|m| m.get(&(i as u16)))
                .cloned()
                .unwrap_or_else(|| format!("v{i}"));
            if used_names.insert(base.clone()) {
                base
            } else {
                let mut suffix = 2u32;
                loop {
                    let cand = format!("{base}{suffix}");
                    if used_names.insert(cand.clone()) {
                        break cand;
                    }
                    suffix += 1;
                }
            }
        })
        .collect();

    if body.instrs.is_empty() {
        return (Vec::new(), local_names, local_types);
    }

    // 1. Find basic block leaders.
    let mut leaders: BTreeSet<u32> = BTreeSet::new();
    leaders.insert(body.instrs[0].offset);
    for eh in &body.eh_clauses {
        leaders.insert(eh.try_offset);
        leaders.insert(eh.try_offset + eh.try_length);
        leaders.insert(eh.handler_offset);
        leaders.insert(eh.handler_offset + eh.handler_length);
        if eh.kind == EhKind::Filter {
            leaders.insert(eh.class_token_or_filter);
        }
    }
    for (idx, ins) in body.instrs.iter().enumerate() {
        let next_off = body
            .instrs
            .get(idx + 1)
            .map(|n| n.offset)
            .unwrap_or(body.code_size);
        match &ins.operand {
            Operand::Branch(t) => {
                leaders.insert(*t);
                leaders.insert(next_off);
            }
            Operand::Switch(ts) => {
                for &t in ts {
                    leaders.insert(t);
                }
                leaders.insert(next_off);
            }
            _ => {
                if matches!(ins.opcode, 0x2A | 0x7A | 0xDC | 0xFE11 | 0xFE1A) {
                    leaders.insert(next_off);
                }
            }
        }
    }

    let instr_offsets: HashSet<u32> = body.instrs.iter().map(|i| i.offset).collect();
    let block_starts: Vec<u32> = leaders
        .into_iter()
        .filter(|o| instr_offsets.contains(o))
        .collect();
    let leader_set: HashSet<u32> = block_starts.iter().copied().collect();

    // Map catch/filter handler start offsets -> exception variable name
    let mut catch_entry_var: HashMap<u32, String> = HashMap::new();
    for (i, eh) in body.eh_clauses.iter().enumerate() {
        if matches!(eh.kind, EhKind::Catch | EhKind::Filter) {
            let ex_name = format!("ex{i}");
            catch_entry_var
                .entry(eh.handler_offset)
                .or_insert_with(|| ex_name.clone());
            if eh.kind == EhKind::Filter {
                catch_entry_var
                    .entry(eh.class_token_or_filter)
                    .or_insert(ex_name);
            }
        }
    }

    // 2. Lift each basic block symbolically, propagating non-empty stacks across
    //    block edges via named `stack_<target>_<i>` temporaries.
    let mut blocks: BTreeMap<u32, BasicBlock> = BTreeMap::new();
    let mut entry_stacks: HashMap<u32, Vec<Expr>> = HashMap::new();
    for (&off, ex_name) in &catch_entry_var {
        entry_stacks.insert(off, vec![Expr::Temp(ex_name.clone())]);
    }
    let mut visited = HashSet::new();
    let mut worklist = VecDeque::new();
    worklist.push_back(block_starts[0]);
    for &off in catch_entry_var.keys() {
        worklist.push_back(off);
    }
    for eh in &body.eh_clauses {
        if matches!(eh.kind, EhKind::Finally | EhKind::Fault) {
            worklist.push_back(eh.handler_offset);
        }
    }

    let param_names = asm.method_param_names(method);
    let mut tmp_counter = 0u32;

    // Index instructions by offset for quick slicing.
    let mut idx_by_off: HashMap<u32, usize> = HashMap::new();
    for (i, ins) in body.instrs.iter().enumerate() {
        idx_by_off.insert(ins.offset, i);
    }

    while let Some(start) = worklist.pop_front() {
        if !visited.insert(start) {
            continue;
        }
        let Some(&start_idx) = idx_by_off.get(&start) else {
            continue;
        };
        let mut end_idx = start_idx + 1;
        while end_idx < body.instrs.len() && !leader_set.contains(&body.instrs[end_idx].offset) {
            end_idx += 1;
        }
        let end_off = body
            .instrs
            .get(end_idx)
            .map(|i| i.offset)
            .unwrap_or(body.code_size);

        let mut stack = entry_stacks.get(&start).cloned().unwrap_or_default();
        let mut stmts = Vec::new();
        let mut term = Term::Fallthrough(end_off);
        let mut constrained: Option<Token> = None;

        for ins in &body.instrs[start_idx..end_idx] {
            let off = ins.offset;
            match ins.opcode {
                0x00 => {} // nop
                0x01 => stmts.push(Stmt::Comment("break".into())),
                // ldarg.0 .. ldarg.3, ldarg.s, ldarg
                0x02..=0x05 => {
                    let idx = ins.opcode - 0x02;
                    stack.push(arg_expr(method, &param_names, idx));
                }
                0x0E | 0xFE09 => {
                    if let Operand::Var(idx) = ins.operand {
                        stack.push(arg_expr(method, &param_names, idx));
                    }
                }
                0x0F | 0xFE0A => {
                    if let Operand::Var(idx) = ins.operand {
                        stack.push(Expr::Ref(Box::new(arg_expr(method, &param_names, idx))));
                    }
                }
                0x10 | 0xFE0B => {
                    if let Operand::Var(idx) = ins.operand {
                        let v = pop(&mut stack);
                        let lhs = arg_expr(method, &param_names, idx);
                        spill_stack_referencing(&mut stack, &mut stmts, &lhs, &mut tmp_counter, off);
                        stmts.push(Stmt::Assign {
                            lhs,
                            rhs: v,
                            offset: off,
                        });
                    }
                }
                // ldloc.0 .. ldloc.3, ldloc.s, ldloc
                0x06..=0x09 => {
                    let idx = ins.opcode - 0x06;
                    stack.push(local_expr(&local_names, idx));
                }
                0x11 | 0xFE0C => {
                    if let Operand::Var(idx) = ins.operand {
                        stack.push(local_expr(&local_names, idx));
                    }
                }
                0x12 | 0xFE0D => {
                    if let Operand::Var(idx) = ins.operand {
                        stack.push(Expr::Ref(Box::new(local_expr(&local_names, idx))));
                    }
                }
                // stloc.0 .. stloc.3, stloc.s, stloc
                0x0A..=0x0D => {
                    let idx = ins.opcode - 0x0A;
                    let v = pop(&mut stack);
                    let rhs = coerce_literal_if_needed(asm, v, body.locals.get(idx as usize));
                    let lhs = local_expr(&local_names, idx);
                    spill_stack_referencing(&mut stack, &mut stmts, &lhs, &mut tmp_counter, off);
                    stmts.push(Stmt::Assign {
                        lhs,
                        rhs,
                        offset: off,
                    });
                }
                0x13 | 0xFE0E => {
                    if let Operand::Var(idx) = ins.operand {
                        let v = pop(&mut stack);
                        let rhs = coerce_literal_if_needed(asm, v, body.locals.get(idx as usize));
                        let lhs = local_expr(&local_names, idx);
                        spill_stack_referencing(&mut stack, &mut stmts, &lhs, &mut tmp_counter, off);
                        stmts.push(Stmt::Assign {
                            lhs,
                            rhs,
                            offset: off,
                        });
                    }
                }
                0x14 => stack.push(Expr::Null),
                0x15 => stack.push(Expr::Int(-1)),
                0x16..=0x1E => stack.push(Expr::Int((ins.opcode - 0x16) as i64)),
                0x1F => {
                    if let Operand::I8(v) = ins.operand {
                        stack.push(Expr::Int(v as i64));
                    }
                }
                0x20 => {
                    if let Operand::I32(v) = ins.operand {
                        stack.push(Expr::Int(v as i64));
                    }
                }
                0x21 => {
                    if let Operand::I64(v) = ins.operand {
                        stack.push(Expr::Int(v));
                    }
                }
                0x22 => {
                    if let Operand::F32(v) = ins.operand {
                        stack.push(Expr::Float(v as f64));
                    }
                }
                0x23 => {
                    if let Operand::F64(v) = ins.operand {
                        stack.push(Expr::Float(v));
                    }
                }
                0x25 => {
                    // dup
                    let top = pop(&mut stack);
                    if top.is_pure_atom() {
                        stack.push(top.clone());
                        stack.push(top);
                    } else {
                        let t = format!("dup{tmp_counter}");
                        tmp_counter += 1;
                        stmts.push(Stmt::Assign {
                            lhs: Expr::Temp(t.clone()),
                            rhs: top,
                            offset: off,
                        });
                        stack.push(Expr::Temp(t.clone()));
                        stack.push(Expr::Temp(t));
                    }
                }
                0x26 => {
                    // pop
                    let v = pop(&mut stack);
                    if !v.is_pure_atom() {
                        stmts.push(Stmt::Expr {
                            expr: v,
                            offset: off,
                        });
                    }
                }
                // call / callvirt
                0x28 | 0x6F => {
                    let _c = constrained.take();
                    if let Operand::Token(mut tok) = ins.operand {
                        let mut proxy_newobj = false;
                        if let Some((real_tok, is_new)) = super::deobf::resolve_proxy_call(obj, asm, tok) {
                            tok = real_tok;
                            proxy_newobj = is_new;
                        }
                        if proxy_newobj {
                            let (owner, _, msig, _) =
                                asm.resolve_method_token_with_gen(tok, owner_gen, method_gen);
                            let argc = msig.as_ref().map(|s| s.params.len()).unwrap_or(0);
                            let args = pop_n(&mut stack, argc);
                            stack.push(Expr::NewObj { ty: owner, args });
                        } else {
                            lift_call(
                                asm,
                                owner_gen,
                                method_gen,
                                tok,
                                &mut stack,
                                &mut stmts,
                                off,
                            );
                        }
                    }
                }
                // newobj
                0x73 => {
                    if let Operand::Token(tok) = ins.operand {
                        let (owner, _, msig, gargs) =
                            asm.resolve_method_token_with_gen(tok, owner_gen, method_gen);
                        let argc = msig.as_ref().map(|s| s.params.len()).unwrap_or(0);
                        let mut args = pop_n(&mut stack, argc);
                        if let Some(ref s) = msig {
                            for (a, pt) in args.iter_mut().zip(s.params.iter()) {
                                *a = coerce_literal_if_needed(asm, a.clone(), Some(pt));
                            }
                        }
                        let ty = if gargs.is_empty() {
                            owner
                        } else {
                            let gs: Vec<String> = gargs
                                .iter()
                                .map(|g| g.format_cs(asm, owner_gen, method_gen))
                                .collect();
                            sig::format_generic_type_name(&owner, &gs)
                        };
                        // Recognize delegate construction: `new Func<...>(target, ldftn ...)`
                        if args.len() == 2
                            && matches!(args[1], Expr::Delegate { .. })
                        {
                            if let Expr::Delegate {
                                method_tok,
                                method_name,
                                ..
                            } = args.remove(1)
                            {
                                let target = if matches!(args[0], Expr::Null) {
                                    None
                                } else {
                                    Some(Box::new(args.remove(0)))
                                };
                                stack.push(Expr::Delegate {
                                    target,
                                    method_tok,
                                    method_name,
                                });
                            }
                        } else {
                            stack.push(Expr::NewObj { ty, args });
                        }
                    }
                }
                // ret
                0x2A => {
                    let val = if method.signature.ret.is_void() {
                        None
                    } else {
                        Some(coerce_literal_if_needed(
                            asm,
                            pop(&mut stack),
                            Some(&method.signature.ret),
                        ))
                    };
                    term = Term::Return(val, off);
                }
                // unconditional branch
                0x2B | 0x38 => {
                    if let Operand::Branch(t) = ins.operand {
                        term = Term::Goto(t);
                    }
                }
                // conditional branches
                0x2C | 0x39 => {
                    if let Operand::Branch(t) = ins.operand {
                        let v = pop(&mut stack);
                        let cond = make_false_cond_typed(v, asm, method, body);
                        term = Term::Branch {
                            cond,
                            true_target: t,
                            false_target: end_off,
                            offset: off,
                        };
                    }
                }
                0x2D | 0x3A => {
                    if let Operand::Branch(t) = ins.operand {
                        let v = pop(&mut stack);
                        let cond = make_true_cond_typed(v, asm, method, body);
                        term = Term::Branch {
                            cond,
                            true_target: t,
                            false_target: end_off,
                            offset: off,
                        };
                    }
                }
                0x2E..=0x37 | 0x3B..=0x44 => {
                    if let Operand::Branch(t) = ins.operand {
                        let mut b = pop(&mut stack);
                        let mut a = pop(&mut stack);
                        if matches!(b, Expr::Int(_))
                            && let Some(ty) = expr_type_sig(&a, method, body)
                        {
                            b = coerce_literal_if_needed(asm, b, Some(ty));
                        } else if matches!(a, Expr::Int(_))
                            && let Some(ty) = expr_type_sig(&b, method, body)
                        {
                            a = coerce_literal_if_needed(asm, a, Some(ty));
                        }
                        let op = match ins.opcode {
                            0x2E | 0x3B => BinOp::Eq,
                            0x2F | 0x3C | 0x34 | 0x41 => BinOp::Ge,
                            0x30 | 0x3D | 0x35 | 0x42 => BinOp::Gt,
                            0x31 | 0x3E | 0x36 | 0x43 => BinOp::Le,
                            0x32 | 0x3F | 0x37 | 0x44 => BinOp::Lt,
                            _ => BinOp::Ne,
                        };
                        term = Term::Branch {
                            cond: Expr::Binary(op, Box::new(a), Box::new(b)),
                            true_target: t,
                            false_target: end_off,
                            offset: off,
                        };
                    }
                }
                // switch
                0x45 => {
                    if let Operand::Switch(ref targets) = ins.operand {
                        let v = pop(&mut stack);
                        term = Term::Switch {
                            expr: v,
                            targets: targets.clone(),
                            default_target: end_off,
                            offset: off,
                        };
                    }
                }
                // indirect loads/stores
                0x46..=0x50 | 0x71 => {
                    let addr = pop(&mut stack);
                    let e = match addr {
                        Expr::Ref(inner) => *inner,
                        Expr::Arg(idx, name)
                            if expr_type_sig(&Expr::Arg(idx, name.clone()), method, body)
                                .is_some_and(|t| t.is_byref()) =>
                        {
                            Expr::Arg(idx, name)
                        }
                        other => Expr::Deref(Box::new(other)),
                    };
                    stack.push(e);
                }
                0x51..=0x57 | 0x81 | 0xDF => {
                    let val = pop(&mut stack);
                    let addr = pop(&mut stack);
                    let (lhs, val) = match addr {
                        Expr::Ref(inner) => (*inner, val),
                        Expr::Arg(idx, name)
                            if expr_type_sig(&Expr::Arg(idx, name.clone()), method, body)
                                .is_some_and(|t| t.is_byref()) =>
                        {
                            let inner_ty = match expr_type_sig(&Expr::Arg(idx, name.clone()), method, body) {
                                Some(TypeSig::ByRef(inner)) => Some(inner.as_ref()),
                                _ => None,
                            };
                            (
                                Expr::Arg(idx, name),
                                coerce_literal_if_needed(asm, val, inner_ty),
                            )
                        }
                        other => (Expr::Deref(Box::new(other)), val),
                    };
                    stmts.push(Stmt::Assign {
                        lhs,
                        rhs: val,
                        offset: off,
                    });
                }
                // arithmetic & bitwise
                0x58 | 0xD6 | 0xD7 => binop(&mut stack, BinOp::Add),
                0x59 | 0xDA | 0xDB => binop(&mut stack, BinOp::Sub),
                0x5A | 0xD8 | 0xD9 => binop(&mut stack, BinOp::Mul),
                0x5B | 0x5C => binop(&mut stack, BinOp::Div),
                0x5D | 0x5E => binop(&mut stack, BinOp::Rem),
                0x5F => binop_typed(&mut stack, BinOp::BitAnd, asm, method, body),
                0x60 => binop_typed(&mut stack, BinOp::BitOr, asm, method, body),
                0x61 => binop_typed(&mut stack, BinOp::BitXor, asm, method, body),
                0x62 => binop(&mut stack, BinOp::Shl),
                0x63 | 0x64 => binop(&mut stack, BinOp::Shr),
                0x65 => {
                    let v = pop(&mut stack);
                    stack.push(Expr::Unary(UnOp::Neg, Box::new(v)));
                }
                0x66 => {
                    let v = pop(&mut stack);
                    stack.push(Expr::Unary(UnOp::BitNot, Box::new(v)));
                }
                // conversions
                0x67 | 0x82 | 0xB3 => cast_top(&mut stack, "sbyte"),
                0x68 | 0x83 | 0xB5 => cast_top(&mut stack, "short"),
                0x69 | 0x84 | 0xB7 => cast_top(&mut stack, "int"),
                0x6A | 0x85 | 0xB9 => cast_top(&mut stack, "long"),
                0x6B => cast_top(&mut stack, "float"),
                0x6C | 0x76 => cast_top(&mut stack, "double"),
                0x6D | 0x88 | 0xB8 => cast_top(&mut stack, "uint"),
                0x6E | 0x89 | 0xBA => cast_top(&mut stack, "ulong"),
                0xD1 | 0x87 | 0xB6 => cast_top(&mut stack, "ushort"),
                0xD2 | 0x86 | 0xB4 => cast_top(&mut stack, "byte"),
                0xD3 | 0x8A | 0xD4 => cast_top(&mut stack, "nint"),
                0xE0 | 0x8B | 0xD5 => cast_top(&mut stack, "nuint"),
                // ldstr
                0x72 => {
                    if let Operand::Token(tok) = ins.operand {
                        let s = asm.user_string(tok.0).unwrap_or_default();
                        stack.push(Expr::Str(s));
                    }
                }
                // castclass / isinst / unbox / unbox.any
                0x74 | 0x79 | 0xA5 => {
                    if let Operand::Token(tok) = ins.operand {
                        let ty = asm.short_type_name_with_gen(tok, owner_gen, method_gen);
                        let v = pop(&mut stack);
                        stack.push(Expr::Cast(ty, Box::new(v)));
                    }
                }
                0x75 => {
                    if let Operand::Token(tok) = ins.operand {
                        let ty = asm.short_type_name_with_gen(tok, owner_gen, method_gen);
                        let v = pop(&mut stack);
                        stack.push(Expr::As(Box::new(v), ty));
                    }
                }
                0x8C => {
                    // box — preserve runtime type for boxed primitive/enum literals
                    // (e.g. `ldc.i4.1; box System.Boolean` -> `true`, not `1`).
                    if let Operand::Token(tok) = ins.operand
                        && let Some(top) = stack.last_mut()
                        && let Expr::Int(v) = *top
                    {
                        let ty = asm.short_type_name_with_gen(tok, owner_gen, method_gen);
                        match ty.as_str() {
                            "bool" | "Boolean" => *top = Expr::Bool(v != 0),
                            "char" | "Char" if (0..=0xFFFF).contains(&v) => {
                                if let Some(ch) = char::from_u32(v as u32) {
                                    *top = Expr::Char(ch);
                                }
                            }
                            "uint" | "UInt32" => *top = Expr::Raw(format!("{}u", v as u32)),
                            "ulong" | "UInt64" => *top = Expr::Raw(format!("{}ul", v as u64)),
                            "byte" | "Byte" | "sbyte" | "SByte" | "short" | "Int16" | "ushort"
                            | "UInt16" => {
                                *top = Expr::Cast(ty, Box::new(Expr::Int(v)));
                            }
                            _ => {
                                if let Some(ev) = asm.format_enum_value(tok, v) {
                                    *top = Expr::Raw(ev);
                                }
                            }
                        }
                    }
                }
                // throw / rethrow
                0x7A => {
                    let v = pop(&mut stack);
                    term = Term::Throw(Some(v), off);
                }
                0xFE1A => {
                    term = Term::Throw(None, off);
                }
                // fields
                0x7B => {
                    if let Operand::Token(tok) = ins.operand {
                        let (_, fname, _) = asm.resolve_field_token(tok);
                        let fname = clean_backing_field(&fname);
                        let obj_e = pop(&mut stack);
                        stack.push(Expr::Field(Box::new(obj_e), fname));
                    }
                }
                0x7C => {
                    if let Operand::Token(tok) = ins.operand {
                        let (_, fname, _) = asm.resolve_field_token(tok);
                        let fname = clean_backing_field(&fname);
                        let obj_e = pop(&mut stack);
                        stack.push(Expr::Ref(Box::new(Expr::Field(Box::new(obj_e), fname))));
                    }
                }
                0x7D => {
                    if let Operand::Token(tok) = ins.operand {
                        let (_, fname, ft) = asm.resolve_field_token(tok);
                        let fname = clean_backing_field(&fname);
                        let val = coerce_literal_if_needed(asm, pop(&mut stack), ft.as_ref());
                        let obj_e = pop(&mut stack);
                        stmts.push(Stmt::Assign {
                            lhs: Expr::Field(Box::new(obj_e), fname),
                            rhs: val,
                            offset: off,
                        });
                    }
                }
                0x7E => {
                    if let Operand::Token(tok) = ins.operand {
                        let (owner, fname, _) =
                            asm.resolve_field_token_with_gen(tok, owner_gen, method_gen);
                        stack.push(Expr::StaticField(owner, fname));
                    }
                }
                0x7F => {
                    if let Operand::Token(tok) = ins.operand {
                        let (owner, fname, _) =
                            asm.resolve_field_token_with_gen(tok, owner_gen, method_gen);
                        stack.push(Expr::Ref(Box::new(Expr::StaticField(owner, fname))));
                    }
                }
                0x80 => {
                    if let Operand::Token(tok) = ins.operand {
                        let (owner, fname, ft) =
                            asm.resolve_field_token_with_gen(tok, owner_gen, method_gen);
                        let val = coerce_literal_if_needed(asm, pop(&mut stack), ft.as_ref());
                        stmts.push(Stmt::Assign {
                            lhs: Expr::StaticField(owner, fname),
                            rhs: val,
                            offset: off,
                        });
                    }
                }
                // arrays
                0x8D => {
                    if let Operand::Token(tok) = ins.operand {
                        let ty = asm.short_type_name_with_gen(tok, owner_gen, method_gen);
                        let len = pop(&mut stack);
                        stack.push(Expr::NewArr {
                            elem_ty: ty,
                            len: Box::new(len),
                        });
                    }
                }
                0x8E => {
                    let arr = pop(&mut stack);
                    stack.push(Expr::ArrayLen(Box::new(arr)));
                }
                0x8F => {
                    let idx = pop(&mut stack);
                    let arr = pop(&mut stack);
                    stack.push(Expr::Ref(Box::new(Expr::Index(
                        Box::new(arr),
                        Box::new(idx),
                    ))));
                }
                0x90..=0x9A | 0xA3 => {
                    let idx = pop(&mut stack);
                    let arr = pop(&mut stack);
                    stack.push(Expr::Index(Box::new(arr), Box::new(idx)));
                }
                0x9B..=0xA2 | 0xA4 => {
                    let mut val = pop(&mut stack);
                    let idx = pop(&mut stack);
                    let arr = pop(&mut stack);
                    if let Some(TypeSig::SzArray(elem_ty) | TypeSig::Array(elem_ty, _)) =
                        expr_type_sig(&arr, method, body)
                    {
                        if matches!(elem_ty.as_ref(), TypeSig::Char)
                            && let Expr::Cast(ref mut ty, _) = val
                            && ty == "ushort"
                        {
                            *ty = "char".into();
                        } else {
                            val = coerce_literal_if_needed(asm, val, Some(elem_ty));
                        }
                    }
                    stmts.push(Stmt::Assign {
                        lhs: Expr::Index(Box::new(arr), Box::new(idx)),
                        rhs: val,
                        offset: off,
                    });
                }
                // ldtoken
                0xD0 => {
                    if let Operand::Token(tok) = ins.operand {
                        match tok.table() {
                            super::TBL_TYPE_DEF | super::TBL_TYPE_REF | super::TBL_TYPE_SPEC => {
                                stack.push(Expr::TypeOf(
                                    asm.short_type_name_with_gen(tok, owner_gen, method_gen),
                                ));
                            }
                            super::TBL_FIELD => {
                                stack.push(Expr::FieldToken(tok));
                            }
                            _ => {
                                stack.push(Expr::TypeOf(format!("0x{:08x}", tok.0)));
                            }
                        }
                    }
                }
                // leave / endfinally / endfilter
                0xDD | 0xDE => {
                    stack.clear();
                    if let Operand::Branch(t) = ins.operand {
                        term = Term::Leave(t);
                    }
                }
                0xDC => {
                    stack.clear();
                    term = Term::EndFinally;
                }
                0xFE11 => {
                    let fexpr = stack.pop();
                    stack.clear();
                    term = Term::EndFilter(fexpr);
                }
                // comparisons
                0xFE01 => binop_eq_typed(&mut stack, asm, method, body),
                0xFE02 => binop_typed(&mut stack, BinOp::Gt, asm, method, body),
                0xFE03 => {
                    // `cgt.un` against `null` is Roslyn's idiom for `x != null`.
                    let b = pop(&mut stack);
                    let a = pop(&mut stack);
                    if matches!(b, Expr::Null) {
                        stack.push(Expr::Binary(BinOp::Ne, Box::new(a), Box::new(b)));
                    } else {
                        stack.push(a);
                        stack.push(b);
                        binop_typed(&mut stack, BinOp::Gt, asm, method, body);
                    }
                }
                0xFE04 | 0xFE05 => binop_typed(&mut stack, BinOp::Lt, asm, method, body),
                // ldftn / ldvirtftn
                0xFE06 => {
                    if let Operand::Token(tok) = ins.operand {
                        let (_, name, _, _) = asm.resolve_method_token(tok);
                        stack.push(Expr::Delegate {
                            target: None,
                            method_tok: tok,
                            method_name: name,
                        });
                    }
                }
                0xFE07 => {
                    let obj_e = pop(&mut stack);
                    if let Operand::Token(tok) = ins.operand {
                        let (_, name, _, _) = asm.resolve_method_token(tok);
                        stack.push(Expr::Delegate {
                            target: Some(Box::new(obj_e)),
                            method_tok: tok,
                            method_name: name,
                        });
                    }
                }
                0xFE0F => {
                    // localloc -> stackalloc byte[n]
                    let sz = pop(&mut stack);
                    stack.push(Expr::Raw(format!("stackalloc byte[{}]", format_expr(&sz, 0))));
                }
                // initobj
                0xFE15 => {
                    if let Operand::Token(tok) = ins.operand {
                        let ty = asm.short_type_name_with_gen(tok, owner_gen, method_gen);
                        let addr = pop(&mut stack);
                        let lhs = match addr {
                            Expr::Ref(inner) => *inner,
                            other => Expr::Deref(Box::new(other)),
                        };
                        stmts.push(Stmt::Assign {
                            lhs,
                            rhs: Expr::Default(ty),
                            offset: off,
                        });
                    }
                }
                0xFE16 => {
                    if let Operand::Token(tok) = ins.operand {
                        constrained = Some(tok);
                    }
                }
                0xFE1C => {
                    if let Operand::Token(tok) = ins.operand {
                        stack.push(Expr::SizeOf(
                            asm.short_type_name_with_gen(tok, owner_gen, method_gen),
                        ));
                    }
                }
                // prefixes (unaligned, volatile, tail, readonly, no)
                0xFE12 | 0xFE13 | 0xFE14 | 0xFE19 | 0xFE1E => {}
                _ => {
                    stmts.push(Stmt::Comment(format!("IL_{off:04x}: {}", ins.mnemonic)));
                }
            }
        }

        // If the block exits with values still on the stack (e.g. ternary/short-circuit),
        // spill them to `stack_<succ>_<i>` temporaries so successors see them.
        let succs = match &term {
            Term::Fallthrough(t) if !leader_set.contains(t) => Vec::new(),
            _ => {
                let bb_tmp = BasicBlock {
                    start,
                    end: end_off,
                    stmts: Vec::new(),
                    term: term.clone(),
                };
                bb_tmp.succs()
            }
        };
        if !stack.is_empty() && !succs.is_empty() {
            // Spill to a shared temp per stack depth for the target(s).
            // Use the first target's name when single target, or a shared spill when branching.
            let target_key = succs[0];
            let mut next_stack = Vec::with_capacity(stack.len());
            for (i, val) in stack.into_iter().enumerate() {
                let name = format!("s_{target_key:x}_{i}");
                stmts.push(Stmt::Assign {
                    lhs: Expr::Temp(name.clone()),
                    rhs: val,
                    offset: end_off,
                });
                next_stack.push(Expr::Temp(name));
            }
            for &s in &succs {
                entry_stacks.entry(s).or_insert_with(|| next_stack.clone());
            }
        }

        for &s in &succs {
            if leader_set.contains(&s) && !visited.contains(&s) {
                worklist.push_back(s);
            }
        }

        blocks.insert(
            start,
            BasicBlock {
                start,
                end: end_off,
                stmts,
                term,
            },
        );
    }

    // 3. Structure control flow & exception handling regions.
    let mut structurer = Structurer {
        blocks: &blocks,
        eh_clauses: &body.eh_clauses,
        asm,
        method,
        body,
        catch_entry_var: &catch_entry_var,
        emitted: HashSet::new(),
    };
    let mut stmts = structurer.structure_range(block_starts[0], body.code_size, None, None, None);
    let top_guard = if method.signature.ret.is_void() {
        Some(Stmt::Return {
            val: None,
            offset: body.code_size,
        })
    } else {
        None
    };
    structurer.drain_unemitted_gotos(
        &mut stmts,
        0,
        body.code_size,
        None,
        None,
        None,
        top_guard,
    );
    prune_unused_labels(&mut stmts);

    // 4. Clean up single-use stack temporaries (`if (c) s = a; else s = b;` -> `a ? b : c`, `&&`, `||`).
    simplify_stmts(&mut stmts);
    coerce_bool_assigns(asm, method, body, &mut stmts);
    prune_unused_labels(&mut stmts);

    (stmts, local_names, local_types)
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or_else(|| Expr::Raw("/*stack*/".into()))
}

fn pop_n(stack: &mut Vec<Expr>, n: usize) -> Vec<Expr> {
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        args.push(pop(stack));
    }
    args.reverse();
    args
}

fn binop(stack: &mut Vec<Expr>, op: BinOp) {
    let b = pop(stack);
    let a = pop(stack);
    // Simplify `((x == 0) == 0)` -> `x != 0` and `((x != 0) == 0)` -> `x == 0`.
    if op == BinOp::Eq
        && matches!(b, Expr::Int(0) | Expr::Bool(false))
        && let Expr::Binary(inner_op @ (BinOp::Eq | BinOp::Ne), lhs, rhs) = a
    {
        let flipped = if inner_op == BinOp::Eq {
            BinOp::Ne
        } else {
            BinOp::Eq
        };
        stack.push(Expr::Binary(flipped, lhs, rhs));
        return;
    }
    stack.push(Expr::Binary(op, Box::new(a), Box::new(b)));
}

fn binop_eq_typed(
    stack: &mut Vec<Expr>,
    asm: &Assembly,
    method: &MethodDef,
    body: &MethodBody,
) {
    let b = pop(stack);
    let a = pop(stack);
    // Roslyn Debug builds emit `ceq` against 0 for logical negation of comparisons and bools:
    // `(x < 10) == 0` -> `x >= 10`, `flag == 0` -> `!flag`, `flag == 1` -> `flag`.
    if matches!(b, Expr::Int(0) | Expr::Bool(false)) {
        if let Expr::Binary(inner_op, lhs, rhs) = &a
            && let Some(flipped) = inner_op.negate()
        {
            stack.push(Expr::Binary(flipped, lhs.clone(), rhs.clone()));
            return;
        }
        if expr_is_bool(asm, &a, method, body) {
            stack.push(Expr::Unary(UnOp::LogNot, Box::new(a)));
            return;
        }
    } else if matches!(b, Expr::Int(1) | Expr::Bool(true))
        && expr_is_bool(asm, &a, method, body)
    {
        stack.push(a);
        return;
    }
    stack.push(a);
    stack.push(b);
    binop_typed(stack, BinOp::Eq, asm, method, body);
}

fn binop_typed(
    stack: &mut Vec<Expr>,
    op: BinOp,
    asm: &Assembly,
    method: &MethodDef,
    body: &MethodBody,
) {
    let mut b = pop(stack);
    let mut a = pop(stack);
    if matches!(b, Expr::Int(_) | Expr::Cast(_, _))
        && let Some(ty) = expr_type_sig(&a, method, body)
    {
        b = coerce_literal_if_needed(asm, b, Some(ty));
    } else if matches!(a, Expr::Int(_) | Expr::Cast(_, _))
        && let Some(ty) = expr_type_sig(&b, method, body)
    {
        a = coerce_literal_if_needed(asm, a, Some(ty));
    }
    stack.push(Expr::Binary(op, Box::new(a), Box::new(b)));
}

fn cast_top(stack: &mut Vec<Expr>, ty: &str) {
    let v = pop(stack);
    // `ldlen; conv.i4` -> `arr.Length` is already `int` in C#.
    if ty == "int" && matches!(v, Expr::ArrayLen(_)) {
        stack.push(v);
        return;
    }
    stack.push(Expr::Cast(ty.into(), Box::new(v)));
}

/// Strip `<Prop>k__BackingField` -> `Prop`.
fn clean_backing_field(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('<')
        && let Some(prop) = rest.strip_suffix(">k__BackingField")
        && !prop.is_empty()
    {
        return prop.to_string();
    }
    name.to_string()
}

/// Before overwriting `target` (`stloc`/`starg`), spill any pending stack entries
/// that read `target` so lazy stack expressions keep the pre-overwrite value.
fn spill_stack_referencing(
    stack: &mut [Expr],
    stmts: &mut Vec<Stmt>,
    target: &Expr,
    counter: &mut u32,
    off: u32,
) {
    for slot in stack.iter_mut() {
        if expr_mentions_target(slot, target) {
            let tmp_name = format!("t{}", *counter);
            *counter += 1;
            let rhs = std::mem::replace(slot, Expr::Temp(tmp_name.clone()));
            stmts.push(Stmt::Assign {
                lhs: Expr::Temp(tmp_name),
                rhs,
                offset: off,
            });
        }
    }
}

fn expr_mentions_target(e: &Expr, target: &Expr) -> bool {
    if e == target {
        return true;
    }
    match e {
        Expr::Ref(x)
        | Expr::Out(x)
        | Expr::Deref(x)
        | Expr::Field(x, _)
        | Expr::ArrayLen(x)
        | Expr::Unary(_, x)
        | Expr::Cast(_, x)
        | Expr::As(x, _)
        | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. }
        | Expr::Await(x)
        | Expr::IsPattern(x, _, _) => expr_mentions_target(x, target),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            expr_mentions_target(a, target) || expr_mentions_target(b, target)
        }
        Expr::Ternary(c, a, b) => {
            expr_mentions_target(c, target)
                || expr_mentions_target(a, target)
                || expr_mentions_target(b, target)
        }
        Expr::Call { target: t, args, .. } => {
            t.as_deref().is_some_and(|x| expr_mentions_target(x, target))
                || args.iter().any(|a| expr_mentions_target(a, target))
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            args.iter().any(|a| expr_mentions_target(a, target))
        }
        _ => false,
    }
}

fn arg_expr(method: &MethodDef, names: &HashMap<u16, String>, idx: u16) -> Expr {
    if method.signature.has_this {
        if idx == 0 {
            return Expr::This;
        }
        let name = names
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("arg{}", idx - 1));
        Expr::Arg(idx, name)
    } else {
        let name = names
            .get(&(idx + 1))
            .cloned()
            .unwrap_or_else(|| format!("arg{idx}"));
        Expr::Arg(idx, name)
    }
}

fn local_expr(names: &[String], idx: u16) -> Expr {
    let name = names
        .get(idx as usize)
        .cloned()
        .unwrap_or_else(|| format!("v{idx}"));
    Expr::Local(idx, name)
}

fn coerce_literal_if_needed(asm: &Assembly, e: Expr, ty: Option<&TypeSig>) -> Expr {
    let Some(ty) = ty else {
        return e;
    };
    if let Expr::Ternary(cond, t_br, f_br) = e {
        let t2 = coerce_literal_if_needed(asm, *t_br, Some(ty));
        let f2 = coerce_literal_if_needed(asm, *f_br, Some(ty));
        if matches!(ty, TypeSig::Boolean) {
            return match (t2, f2) {
                (Expr::Bool(true), b) => Expr::Binary(BinOp::LogOr, cond, Box::new(b)),
                (a, Expr::Bool(true)) => {
                    Expr::Binary(BinOp::LogOr, Box::new(cond.negate()), Box::new(a))
                }
                (Expr::Bool(false), b) => {
                    Expr::Binary(BinOp::LogAnd, Box::new(cond.negate()), Box::new(b))
                }
                (a, Expr::Bool(false)) => Expr::Binary(BinOp::LogAnd, cond, Box::new(a)),
                (a, b) => Expr::Ternary(cond, Box::new(a), Box::new(b)),
            };
        }
        return Expr::Ternary(cond, Box::new(t2), Box::new(f2));
    }
    match (ty, &e) {
        (TypeSig::Boolean, Expr::Int(0)) => Expr::Bool(false),
        (TypeSig::Boolean, Expr::Int(1)) => Expr::Bool(true),
        (TypeSig::Char, Expr::Int(v)) if (0..=0xFFFF).contains(v) => {
            char::from_u32(*v as u32).map(Expr::Char).unwrap_or(e)
        }
        (TypeSig::U4, Expr::Int(v)) if *v < 0 => Expr::Raw(format!("{}u", *v as u32)),
        (TypeSig::U8, Expr::Int(v)) if *v < 0 => Expr::Raw(format!("{}ul", *v as u64)),
        (TypeSig::U8, Expr::Cast(cty, inner)) if cty == "long" => {
            if let Expr::Int(v) = inner.as_ref() {
                Expr::Raw(format!("{}ul", *v as u64))
            } else {
                Expr::Cast("ulong".into(), inner.clone())
            }
        }
        (TypeSig::U4, Expr::Cast(cty, inner)) if cty == "int" => {
            if let Expr::Int(v) = inner.as_ref() {
                Expr::Raw(format!("{}u", *v as u32))
            } else {
                Expr::Cast("uint".into(), inner.clone())
            }
        }
        (TypeSig::ValueType(tok) | TypeSig::Class(tok), Expr::Int(v)) => {
            if let Some(ev) = asm.format_enum_value(*tok, *v) {
                Expr::Raw(ev)
            } else if asm.short_type_name(*tok) == "StringSplitOptions" {
                match *v {
                    0 => Expr::Raw("StringSplitOptions.None".into()),
                    1 => Expr::Raw("StringSplitOptions.RemoveEmptyEntries".into()),
                    2 => Expr::Raw("StringSplitOptions.TrimEntries".into()),
                    other => Expr::Raw(format!("(StringSplitOptions){other}")),
                }
            } else if matches!(ty, TypeSig::ValueType(_)) {
                let tn = asm.short_type_name(*tok);
                if !tn.is_empty() && tn != "object" {
                    if *v < 0 {
                        Expr::Raw(format!("({tn})({v})"))
                    } else {
                        Expr::Raw(format!("({tn}){v}"))
                    }
                } else {
                    e
                }
            } else {
                e
            }
        }
        _ => e,
    }
}

/// True when `e` is known to evaluate to `System.Boolean` (locals, params,
/// comparisons, bool-returning method calls, or bool properties/fields).
fn expr_is_bool(asm: &Assembly, e: &Expr, method: &MethodDef, body: &MethodBody) -> bool {
    if matches!(
        e,
        Expr::Bool(_)
            | Expr::Unary(UnOp::LogNot, _)
            | Expr::Is(_, _)
            | Expr::IsPattern(_, _, _)
            | Expr::Binary(
                BinOp::Eq
                    | BinOp::Ne
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::LogAnd
                    | BinOp::LogOr,
                _,
                _
            )
    ) {
        return true;
    }
    if matches!(expr_type_sig(e, method, body), Some(TypeSig::Boolean)) {
        return true;
    }
    match e {
        Expr::Call { name, .. } => {
            let mut saw_bool = false;
            let mut saw_non_bool = false;
            for m in &asm.methods {
                if m.name == *name {
                    if matches!(m.signature.ret, TypeSig::Boolean) {
                        saw_bool = true;
                    } else {
                        saw_non_bool = true;
                    }
                }
            }
            for mr in &asm.member_refs {
                if mr.name == *name
                    && let Some(ms) = sig::parse_method_sig(&mr.signature)
                {
                    if matches!(ms.ret, TypeSig::Boolean) {
                        saw_bool = true;
                    } else {
                        saw_non_bool = true;
                    }
                }
            }
            saw_bool && !saw_non_bool
        }
        Expr::Field(_, fname) | Expr::StaticField(_, fname) => {
            let getter = format!("get_{fname}");
            let mut saw_bool = false;
            let mut saw_non_bool = false;
            for f in &asm.fields {
                if f.name == *fname
                    && let Some(ref ts) = f.field_type
                {
                    if matches!(ts, TypeSig::Boolean) {
                        saw_bool = true;
                    } else {
                        saw_non_bool = true;
                    }
                }
            }
            for mr in &asm.member_refs {
                if mr.name == getter
                    && let Some(ms) = sig::parse_method_sig(&mr.signature)
                {
                    if matches!(ms.ret, TypeSig::Boolean) {
                        saw_bool = true;
                    } else {
                        saw_non_bool = true;
                    }
                }
            }
            for m in &asm.methods {
                if m.name == getter {
                    if matches!(m.signature.ret, TypeSig::Boolean) {
                        saw_bool = true;
                    } else {
                        saw_non_bool = true;
                    }
                }
            }
            saw_bool && !saw_non_bool
        }
        _ => false,
    }
}

/// Coerce integer literals inside ternaries/assignments targeting `bool` locals or params
/// (e.g. `bool v = !a ? 1 : b;` -> `bool v = !a || b;`).
fn coerce_bool_assigns(asm: &Assembly, method: &MethodDef, body: &MethodBody, stmts: &mut [Stmt]) {
    for s in stmts.iter_mut() {
        match s {
            Stmt::Assign { lhs, rhs, .. } => {
                if matches!(expr_type_sig(lhs, method, body), Some(TypeSig::Boolean)) {
                    let old = std::mem::replace(rhs, Expr::Bool(false));
                    *rhs = coerce_literal_if_needed(asm, old, Some(&TypeSig::Boolean));
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                coerce_bool_assigns(asm, method, body, then_body);
                coerce_bool_assigns(asm, method, body, else_body);
            }
            Stmt::While { body: b, .. }
            | Stmt::DoWhile { body: b, .. }
            | Stmt::For { body: b, .. }
            | Stmt::ForEach { body: b, .. }
            | Stmt::Using { body: b, .. }
            | Stmt::Lock { body: b, .. } => coerce_bool_assigns(asm, method, body, b),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    coerce_bool_assigns(asm, method, body, b);
                }
                coerce_bool_assigns(asm, method, body, default);
            }
            Stmt::Try {
                body: b,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                coerce_bool_assigns(asm, method, body, b);
                for (_, _, _, cb) in catches {
                    coerce_bool_assigns(asm, method, body, cb);
                }
                coerce_bool_assigns(asm, method, body, finally_body);
                coerce_bool_assigns(asm, method, body, fault_body);
            }
            _ => {}
        }
    }
}

fn expr_type_sig<'a>(e: &Expr, method: &'a MethodDef, body: &'a MethodBody) -> Option<&'a TypeSig> {
    static CHAR_SIG: TypeSig = TypeSig::Char;
    match e {
        Expr::Local(idx, _) => body.locals.get(*idx as usize),
        Expr::Arg(idx, _) => {
            let p_idx = if method.signature.has_this {
                idx.checked_sub(1)? as usize
            } else {
                *idx as usize
            };
            method.signature.params.get(p_idx)
        }
        Expr::Index(arr, _) => match expr_type_sig(arr, method, body) {
            Some(TypeSig::String) => Some(&CHAR_SIG),
            Some(TypeSig::SzArray(elem) | TypeSig::Array(elem, _)) => Some(elem.as_ref()),
            _ => None,
        },
        Expr::Binary(
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::Rem
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor
            | BinOp::Shl
            | BinOp::Shr,
            a,
            b,
        ) => expr_type_sig(a, method, body).or_else(|| expr_type_sig(b, method, body)),
        Expr::Unary(UnOp::Neg | UnOp::BitNot, inner) => expr_type_sig(inner, method, body),
        _ => None,
    }
}

fn is_ref_type_sig(t: &TypeSig) -> bool {
    matches!(
        t,
        TypeSig::String
            | TypeSig::Object
            | TypeSig::Class(_)
            | TypeSig::SzArray(_)
            | TypeSig::Array(_, _)
            | TypeSig::GenericInst {
                is_value_type: false,
                ..
            }
    )
}

fn is_int_type_sig(t: &TypeSig) -> bool {
    matches!(
        t,
        TypeSig::I1
            | TypeSig::U1
            | TypeSig::I2
            | TypeSig::U2
            | TypeSig::I4
            | TypeSig::U4
            | TypeSig::I8
            | TypeSig::U8
            | TypeSig::Char
            | TypeSig::IntPtr
            | TypeSig::UIntPtr
    )
}

fn field_or_prop_sig_kind(asm: &Assembly, fname: &str) -> Option<bool> {
    // Returns Some(true) for int/numeric, Some(false) for reference type, None if unknown/bool.
    if matches!(fname, "Count" | "Length" | "Capacity") {
        return Some(true);
    }
    let mut saw_int = false;
    let mut saw_ref = false;
    let mut saw_other = false;
    for f in &asm.fields {
        if f.name == fname
            && let Some(ref ts) = f.field_type
        {
            if is_int_type_sig(ts) {
                saw_int = true;
            } else if is_ref_type_sig(ts) {
                saw_ref = true;
            } else {
                saw_other = true;
            }
        }
    }
    for p in &asm.properties {
        if p.name == fname
            && let Some((_, ts, _)) = sig::parse_property_sig(&p.signature)
        {
            if is_int_type_sig(&ts) {
                saw_int = true;
            } else if is_ref_type_sig(&ts) {
                saw_ref = true;
            } else {
                saw_other = true;
            }
        }
    }
    if saw_int && !saw_ref && !saw_other {
        Some(true)
    } else if saw_ref && !saw_int && !saw_other {
        Some(false)
    } else {
        None
    }
}

fn make_true_cond_typed(v: Expr, asm: &Assembly, method: &MethodDef, body: &MethodBody) -> Expr {
    if matches!(v, Expr::ArrayLen(_)) {
        return Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Int(0)));
    }
    if let Expr::Field(_, ref fname) = v
        && let Some(is_int) = field_or_prop_sig_kind(asm, fname)
    {
        return Expr::Binary(
            BinOp::Ne,
            Box::new(v),
            Box::new(if is_int { Expr::Int(0) } else { Expr::Null }),
        );
    }
    if let Expr::StaticField(ref owner, ref fname) = v
        && let Some(f) = asm.fields.iter().find(|f| {
            f.name == *fname
                && (asm.short_type_name(f.owner_type) == *owner
                    || asm.full_type_name(f.owner_type) == *owner)
        })
        && let Some(ref ts) = f.field_type
    {
        if is_ref_type_sig(ts) {
            return Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Null));
        }
        if is_int_type_sig(ts) {
            return Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Int(0)));
        }
    }
    if let Some(ts) = expr_type_sig(&v, method, body) {
        if is_ref_type_sig(ts) {
            return Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Null));
        }
        if is_int_type_sig(ts) {
            return Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Int(0)));
        }
    }
    make_true_cond(v)
}

fn make_false_cond_typed(v: Expr, asm: &Assembly, method: &MethodDef, body: &MethodBody) -> Expr {
    if matches!(v, Expr::ArrayLen(_)) {
        return Expr::Binary(BinOp::Eq, Box::new(v), Box::new(Expr::Int(0)));
    }
    if let Expr::Field(_, ref fname) = v
        && let Some(is_int) = field_or_prop_sig_kind(asm, fname)
    {
        return Expr::Binary(
            BinOp::Eq,
            Box::new(v),
            Box::new(if is_int { Expr::Int(0) } else { Expr::Null }),
        );
    }
    if let Expr::StaticField(ref owner, ref fname) = v
        && let Some(f) = asm.fields.iter().find(|f| {
            f.name == *fname
                && (asm.short_type_name(f.owner_type) == *owner
                    || asm.full_type_name(f.owner_type) == *owner)
        })
        && let Some(ref ts) = f.field_type
    {
        if is_ref_type_sig(ts) {
            return Expr::Binary(BinOp::Eq, Box::new(v), Box::new(Expr::Null));
        }
        if is_int_type_sig(ts) {
            return Expr::Binary(BinOp::Eq, Box::new(v), Box::new(Expr::Int(0)));
        }
    }
    if let Some(ts) = expr_type_sig(&v, method, body) {
        if is_ref_type_sig(ts) {
            return Expr::Binary(BinOp::Eq, Box::new(v), Box::new(Expr::Null));
        }
        if is_int_type_sig(ts) {
            return Expr::Binary(BinOp::Eq, Box::new(v), Box::new(Expr::Int(0)));
        }
    }
    make_false_cond(v)
}

fn make_true_cond(v: Expr) -> Expr {
    match v {
        Expr::Binary(
            BinOp::Eq
            | BinOp::Ne
            | BinOp::Lt
            | BinOp::Le
            | BinOp::Gt
            | BinOp::Ge
            | BinOp::LogAnd
            | BinOp::LogOr,
            _,
            _,
        )
        | Expr::Unary(UnOp::LogNot, _)
        | Expr::Bool(_)
        | Expr::Is(_, _) => v,
        Expr::As(inner, ty) => Expr::Is(inner, ty),
        Expr::Binary(
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::Rem
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor
            | BinOp::Shl
            | BinOp::Shr,
            _,
            _,
        ) => Expr::Binary(BinOp::Ne, Box::new(v), Box::new(Expr::Int(0))),
        other => other,
    }
}

fn make_false_cond(v: Expr) -> Expr {
    match v {
        Expr::Binary(op, a, b) => {
            if let Some(inv) = op.negate() {
                Expr::Binary(inv, a, b)
            } else {
                Expr::Binary(
                    BinOp::Eq,
                    Box::new(Expr::Binary(op, a, b)),
                    Box::new(Expr::Int(0)),
                )
            }
        }
        Expr::Unary(UnOp::LogNot, inner) => *inner,
        Expr::As(inner, ty) => Expr::Unary(UnOp::LogNot, Box::new(Expr::Is(inner, ty))),
        other => Expr::Unary(UnOp::LogNot, Box::new(other)),
    }
}

fn lift_call(
    asm: &Assembly,
    owner_gen: &[String],
    method_gen: &[String],
    tok: Token,
    stack: &mut Vec<Expr>,
    stmts: &mut Vec<Stmt>,
    off: u32,
) {
    let (owner, name, msig, gargs) = asm.resolve_method_token_with_gen(tok, owner_gen, method_gen);
    let has_this = msig.as_ref().is_some_and(|s| s.has_this);
    let argc = msig.as_ref().map(|s| s.params.len()).unwrap_or(0);
    let mut args = pop_n(stack, argc);
    if let Some(ref s) = msig {
        let total_params = s.params.len();
        for (pi, (a, pt)) in args.iter_mut().zip(s.params.iter()).enumerate() {
            if matches!(pt, TypeSig::ByRef(_))
                && asm.method_param_is_out(tok, pi, total_params)
                && let Expr::Ref(inner) = a.clone()
            {
                *a = Expr::Out(inner);
            } else {
                *a = coerce_literal_if_needed(asm, a.clone(), Some(pt));
            }
        }
    }
    let target = if has_this {
        let t = pop(stack);
        // Unwrap `ref x` on value-type method receiver (`ldloca v; call Foo.Bar()`)
        let t = match t {
            Expr::Ref(inner) => *inner,
            other => other,
        };
        Some(Box::new(t))
    } else {
        None
    };

    // Recognise `Type.GetTypeFromHandle(typeof(T))` -> `typeof(T)`.
    if !has_this
        && owner == "Type"
        && name == "GetTypeFromHandle"
        && args.len() == 1
        && matches!(args[0], Expr::TypeOf(_))
    {
        stack.push(args.remove(0));
        return;
    }

    // Recognise binary operator overloads (`op_Equality`, `op_Inequality`, etc.).
    if !has_this && args.len() == 2 {
        let bin = match name.as_str() {
            "op_Equality" => Some(BinOp::Eq),
            "op_Inequality" => Some(BinOp::Ne),
            "op_Addition" => Some(BinOp::Add),
            "op_Subtraction" => Some(BinOp::Sub),
            "op_Multiply" => Some(BinOp::Mul),
            "op_Division" => Some(BinOp::Div),
            "op_LessThan" => Some(BinOp::Lt),
            "op_LessThanOrEqual" => Some(BinOp::Le),
            "op_GreaterThan" => Some(BinOp::Gt),
            "op_GreaterThanOrEqual" => Some(BinOp::Ge),
            _ => None,
        };
        if let Some(op) = bin {
            let b = args.pop().unwrap();
            let a = args.pop().unwrap();
            stack.push(Expr::Binary(op, Box::new(a), Box::new(b)));
            return;
        }
    }

    // Recognise property getters (`get_Foo()`) & setters (`set_Foo(val)`), and indexers (`get_Item` / `set_Item`).
    if has_this
        && let Some(ref recv) = target
    {
        if (name == "get_Item" || (name == "get_Chars" && owner == "string")) && args.len() == 1 {
            stack.push(Expr::Index(recv.clone(), Box::new(args.remove(0))));
            return;
        }
        if name == "set_Item" && args.len() == 2 {
            let val = args.pop().unwrap();
            let idx = args.pop().unwrap();
            stmts.push(Stmt::Assign {
                lhs: Expr::Index(recv.clone(), Box::new(idx)),
                rhs: val,
                offset: off,
            });
            return;
        }
        if let Some(prop) = name.strip_prefix("get_")
            && args.is_empty()
        {
            stack.push(Expr::Field(recv.clone(), prop.to_string()));
            return;
        }
        if let Some(prop) = name.strip_prefix("set_")
            && args.len() == 1
        {
            stmts.push(Stmt::Assign {
                lhs: Expr::Field(recv.clone(), prop.to_string()),
                rhs: args.remove(0),
                offset: off,
            });
            return;
        }
    } else if !has_this {
        if let Some(prop) = name.strip_prefix("get_")
            && args.is_empty()
        {
            stack.push(Expr::StaticField(owner, prop.to_string()));
            return;
        }
        if let Some(prop) = name.strip_prefix("set_")
            && args.len() == 1
        {
            stmts.push(Stmt::Assign {
                lhs: Expr::StaticField(owner, prop.to_string()),
                rhs: args.remove(0),
                offset: off,
            });
            return;
        }
    }

    // Skip trivial `object..ctor()` calls in constructors.
    if name == ".ctor" && owner == "object" && args.is_empty() {
        return;
    }

    // Value-type constructor call (`ldloca v0; call Guid::.ctor(...)`) -> `v0 = new Guid(...)`.
    if name == ".ctor" && target.as_deref().is_some_and(|t| !matches!(t, Expr::This)) {
        let lhs = *target.unwrap();
        let ty = if gargs.is_empty() {
            owner
        } else {
            let gs: Vec<String> = gargs
                .iter()
                .map(|g| g.format_cs(asm, owner_gen, method_gen))
                .collect();
            sig::format_generic_type_name(&owner, &gs)
        };
        stmts.push(Stmt::Assign {
            lhs,
            rhs: Expr::NewObj { ty, args },
            offset: off,
        });
        return;
    }

    let generic_args: Vec<String> = gargs
        .iter()
        .map(|g| g.format_cs(asm, owner_gen, method_gen))
        .collect();
    let is_void = msig.as_ref().is_some_and(|s| s.ret.is_void());
    let call_expr = Expr::Call {
        target,
        owner,
        name,
        generic_args,
        args,
        is_static: !has_this,
    };
    if is_void {
        stmts.push(Stmt::Expr {
            expr: call_expr,
            offset: off,
        });
    } else {
        stack.push(call_expr);
    }
}

// ---------------------------------------------------------------------------
// Structured Control Flow + EH Regions
// ---------------------------------------------------------------------------

struct Structurer<'a> {
    blocks: &'a BTreeMap<u32, BasicBlock>,
    eh_clauses: &'a [EhClause],
    asm: &'a Assembly,
    method: &'a MethodDef,
    body: &'a MethodBody,
    catch_entry_var: &'a HashMap<u32, String>,
    emitted: HashSet<u32>,
}

impl<'a> Structurer<'a> {
    fn structure_range(
        &mut self,
        start: u32,
        stop: u32,
        loop_break: Option<u32>,
        loop_continue: Option<u32>,
        try_cont: Option<u32>,
    ) -> Vec<Stmt> {
        let mut out = Vec::new();
        let mut cur = start;
        let mut guard = 0usize;

        while cur < stop && guard < 4096 {
            guard += 1;
            if let Some(brk) = loop_break
                && cur == brk
            {
                break;
            }

            // Check if one or more EH clauses start at `cur` and fit within `..=stop`.
            let matching_ehs: Vec<&EhClause> = self
                .eh_clauses
                .iter()
                .filter(|eh| {
                    eh.try_offset == cur
                        && eh.try_offset + eh.try_length <= stop
                        && eh.handler_offset + eh.handler_length <= stop
                })
                .collect();
            if !matching_ehs.is_empty() {
                // Pick the outermost try block starting at `cur` (largest try_length).
                let max_try_len = matching_ehs.iter().map(|e| e.try_length).max().unwrap_or(0);
                let try_end = cur + max_try_len;
                let group: Vec<&EhClause> = matching_ehs
                    .into_iter()
                    .filter(|e| e.try_length == max_try_len)
                    .collect();
                let region_end = group
                    .iter()
                    .map(|e| e.handler_offset + e.handler_length)
                    .max()
                    .unwrap_or(try_end);

                // Avoid infinite recursion if this exact try was already emitted.
                if !self.emitted.contains(&cur) {
                    // Determine the continuation after the `try`/`catch`/`finally` BEFORE
                    // structuring the handlers so `Term::Leave(t)` inside `try`/`catch`
                    // knows whether `t` is the normal continuation or an early-return block.
                    let leave_target = self
                        .blocks
                        .range(cur..try_end)
                        .next_back()
                        .and_then(|(_, b)| match b.term {
                            Term::Leave(t) if t >= region_end => Some(t),
                            _ => None,
                        });
                    let catches_agree = group
                        .iter()
                        .filter(|eh| matches!(eh.kind, EhKind::Catch | EhKind::Filter))
                        .all(|eh| {
                            self.blocks
                                .range(eh.handler_offset..eh.handler_offset + eh.handler_length)
                                .next_back()
                                .is_none_or(|(_, b)| match b.term {
                                    Term::Leave(t) => Some(t) == leave_target || t >= stop,
                                    Term::Return(..) | Term::Throw(..) => true,
                                    _ => false,
                                })
                        });
                    let next_after = if catches_agree {
                        leave_target.unwrap_or(region_end)
                    } else {
                        region_end
                    };
                    let inner_try_cont = Some(next_after);

                    out.push(Stmt::Label(cur));
                    let mut try_body = self.structure_range(
                        cur,
                        try_end,
                        loop_break,
                        loop_continue,
                        inner_try_cont,
                    );
                    self.drain_unemitted_gotos(
                        &mut try_body,
                        cur,
                        try_end,
                        loop_break,
                        loop_continue,
                        inner_try_cont,
                        Some(Stmt::Goto {
                            target: next_after,
                            offset: try_end,
                        }),
                    );
                    let mut catches = Vec::new();
                    let mut finally_body = Vec::new();
                    let mut fault_body = Vec::new();
                    for eh in &group {
                        let h_start = eh.handler_offset;
                        let h_end = eh.handler_offset + eh.handler_length;
                        let mut h_stmts = self.structure_range(
                            h_start,
                            h_end,
                            loop_break,
                            loop_continue,
                            inner_try_cont,
                        );
                        self.drain_unemitted_gotos(
                            &mut h_stmts,
                            h_start,
                            h_end,
                            loop_break,
                            loop_continue,
                            inner_try_cont,
                            if matches!(eh.kind, EhKind::Catch | EhKind::Filter) {
                                Some(Stmt::Goto {
                                    target: next_after,
                                    offset: h_end,
                                })
                            } else {
                                None
                            },
                        );
                        match eh.kind {
                            EhKind::Catch => {
                                let ty = self.asm.short_type_name(Token(eh.class_token_or_filter));
                                let var = self.catch_entry_var.get(&h_start).cloned();
                                catches.push((ty, var, None, h_stmts));
                            }
                            EhKind::Filter => {
                                let var = self.catch_entry_var.get(&h_start).cloned();
                                let (ty, when_expr) = self.extract_filter_clause(
                                    eh.class_token_or_filter,
                                    h_start,
                                );
                                catches.push((ty, var, when_expr, h_stmts));
                            }
                            EhKind::Finally => finally_body = h_stmts,
                            EhKind::Fault => fault_body = h_stmts,
                        }
                    }
                    out.push(Stmt::Try {
                        body: try_body,
                        catches,
                        finally_body,
                        fault_body,
                        offset: cur,
                    });
                    cur = next_after;
                    continue;
                }
            }

            if !self.emitted.insert(cur) {
                if Some(cur) == loop_break {
                    out.push(Stmt::Break { offset: cur });
                } else if Some(cur) == loop_continue {
                    out.push(Stmt::Continue { offset: cur });
                } else if let Some(inlined) = self.inline_terminal(cur) {
                    out.extend(inlined);
                } else {
                    out.push(Stmt::Goto {
                        target: cur,
                        offset: cur,
                    });
                }
                break;
            }

            let Some(bb) = self.blocks.get(&cur) else {
                break;
            };

            // Detect Roslyn/csc bottom-tested `while` loop:
            //   cur: block ending in `Goto(cond_off)` where `cond_off` is later in [cur, stop)
            //   and `cond_off` has `Branch { cond, true_target: body_start, false_target: exit }`
            //   with `body_start == bb.end` and `cond_off > body_start`.
            if let Term::Goto(cond_off) = bb.term
                && cond_off > bb.end
                && cond_off < stop
                && let Some(cond_bb) = self.blocks.get(&cond_off)
                && let Term::Branch {
                    ref cond,
                    true_target,
                    false_target,
                    offset: c_off,
                } = cond_bb.term
                && true_target == bb.end
                && false_target >= cond_bb.end
                && false_target <= stop
            {
                out.push(Stmt::Label(cur));
                // Emit any loop-init statements from `bb` before the `while`!
                out.extend(bb.stmts.clone());
                // Mark cond_bb emitted and structure body `[bb.end, cond_off)`.
                self.emitted.insert(cond_off);
                let mut body_stmts = self.structure_range(
                    bb.end,
                    cond_off,
                    Some(false_target),
                    Some(cond_off),
                    try_cont,
                );
                // `cond_bb.stmts` execute BEFORE every condition test (including the very first
                // entry). If the last statement computes the condition local (`v = expr; if (v)`),
                // inline `expr` into `loop_cond`; if any setup statements remain, emit them before
                // the `while` AND at the end of `body_stmts` so the first test sees them too.
                let mut loop_cond = cond.clone();
                let mut setup_stmts = cond_bb.stmts.clone();
                if let Some(Stmt::Assign {
                    lhs: Expr::Local(lidx, _),
                    rhs,
                    ..
                }) = setup_stmts.last()
                {
                    if matches!(&loop_cond, Expr::Local(cidx, _) if cidx == lidx) {
                        loop_cond = rhs.clone();
                        setup_stmts.pop();
                    } else if let Expr::Unary(UnOp::LogNot, inner) = &loop_cond
                        && matches!(inner.as_ref(), Expr::Local(cidx, _) if cidx == lidx)
                    {
                        loop_cond = rhs.clone().negate();
                        setup_stmts.pop();
                    }
                }
                if !setup_stmts.is_empty() {
                    out.extend(setup_stmts.clone());
                    body_stmts.extend(setup_stmts);
                }
                out.push(Stmt::While {
                    cond: loop_cond,
                    body: body_stmts,
                    offset: c_off,
                });
                cur = false_target;
                continue;
            }

            // Detect Roslyn jump-threaded bottom-tested `while` loop whose body sits
            // BEFORE `cur` (e.g. `IL_0013: i++; IL_0017: if (a[i] < pivot) goto IL_0013;`):
            // `cur` is the condition block, `true_target < cur` (or `false_target < cur`)
            // is un-emitted and flows directly back to `cur`, and the other arm exits forward.
            if let Term::Branch {
                ref cond,
                true_target,
                false_target,
                offset: b_off,
            } = bb.term
                && bb.stmts.is_empty()
            {
                let backward_while = if true_target < cur
                    && false_target >= bb.end
                    && false_target <= stop
                    && self.blocks.range(true_target..cur).all(|(o, _)| !self.emitted.contains(o))
                    && self.has_back_edge_to(cur, true_target, cur)
                {
                    Some((cond.clone(), true_target, false_target))
                } else if false_target < cur
                    && true_target >= bb.end
                    && true_target <= stop
                    && self.blocks.range(false_target..cur).all(|(o, _)| !self.emitted.contains(o))
                    && self.has_back_edge_to(cur, false_target, cur)
                {
                    Some((cond.clone().negate(), false_target, true_target))
                } else {
                    None
                };
                if let Some((loop_cond, body_start, exit)) = backward_while {
                    out.push(Stmt::Label(cur));
                    out.extend(bb.stmts.clone());
                    let body_stmts =
                        self.structure_range(body_start, cur, Some(exit), Some(cur), try_cont);
                    out.push(Stmt::While {
                        cond: loop_cond,
                        body: body_stmts,
                        offset: b_off,
                    });
                    cur = exit;
                    continue;
                }
            }

            // Detect top-tested `while` loop: a later block in `[bb.end, stop)` jumps back to `cur`.
            if let Term::Branch {
                ref cond,
                true_target,
                false_target,
                offset: b_off,
            } = bb.term
                && self.has_back_edge_to(cur, bb.end, stop)
                && ((true_target == bb.end && false_target > cur)
                    || (false_target == bb.end && true_target > cur))
            {
                let (loop_cond, body_start, exit) = if true_target == bb.end {
                    (cond.clone(), true_target, false_target.min(stop))
                } else {
                    (cond.clone().negate(), false_target, true_target.min(stop))
                };
                out.push(Stmt::Label(cur));
                out.extend(bb.stmts.clone());
                let body_stmts =
                    self.structure_range(body_start, exit, Some(exit), Some(cur), try_cont);
                out.push(Stmt::While {
                    cond: loop_cond,
                    body: body_stmts,
                    offset: b_off,
                });
                cur = exit;
                continue;
            }

            // Detect single-block `do { ... } while (cond);` loop:
            // `bb` branches back to `cur` on one arm and exits forward on the other.
            if let Term::Branch {
                ref cond,
                true_target,
                false_target,
                offset: b_off,
            } = bb.term
                && ((true_target == cur && false_target >= bb.end && false_target <= stop)
                    || (false_target == cur && true_target >= bb.end && true_target <= stop))
            {
                let (loop_cond, exit) = if true_target == cur {
                    (cond.clone(), false_target)
                } else {
                    (cond.clone().negate(), true_target)
                };
                out.push(Stmt::Label(cur));
                out.push(Stmt::DoWhile {
                    body: bb.stmts.clone(),
                    cond: loop_cond,
                    offset: b_off,
                });
                cur = exit;
                continue;
            }

            // Detect multi-block `do { ... } while (cond);` loop:
            // a later un-emitted block `tail_off` in `(cur, stop)` branches back to `cur`
            // and exits at `exit >= tail.end`.
            if let Some((tail_off, loop_cond, exit, b_off)) =
                self.find_dowhile_tail(cur, bb.end, stop)
                && !self.emitted.contains(&tail_off)
            {
                let tail_stmts = self
                    .blocks
                    .get(&tail_off)
                    .map(|b| b.stmts.clone())
                    .unwrap_or_default();
                self.emitted.insert(tail_off);
                let mut body_stmts = bb.stmts.clone();
                match &bb.term {
                    Term::Fallthrough(next) | Term::Goto(next) if *next < tail_off => {
                        body_stmts.extend(self.structure_range(
                            *next,
                            tail_off,
                            Some(exit),
                            Some(tail_off),
                            try_cont,
                        ));
                    }
                    Term::Branch {
                        cond,
                        true_target,
                        false_target,
                        offset,
                    } => {
                        let merge = self.find_merge(*true_target, *false_target, tail_off);
                        if *true_target == merge {
                            let then_body = self.structure_range(
                                *false_target,
                                merge,
                                Some(exit),
                                Some(tail_off),
                                try_cont,
                            );
                            body_stmts.push(Stmt::If {
                                cond: cond.clone().negate(),
                                then_body,
                                else_body: Vec::new(),
                                offset: *offset,
                            });
                        } else if *false_target == merge {
                            let then_body = self.structure_range(
                                *true_target,
                                merge,
                                Some(exit),
                                Some(tail_off),
                                try_cont,
                            );
                            body_stmts.push(Stmt::If {
                                cond: cond.clone(),
                                then_body,
                                else_body: Vec::new(),
                                offset: *offset,
                            });
                        } else {
                            let then_body = self.structure_range(
                                *true_target,
                                merge,
                                Some(exit),
                                Some(tail_off),
                                try_cont,
                            );
                            let else_body = self.structure_range(
                                *false_target,
                                merge,
                                Some(exit),
                                Some(tail_off),
                                try_cont,
                            );
                            body_stmts.push(Stmt::If {
                                cond: cond.clone(),
                                then_body,
                                else_body,
                                offset: *offset,
                            });
                        }
                        if merge < tail_off {
                            body_stmts.extend(self.structure_range(
                                merge,
                                tail_off,
                                Some(exit),
                                Some(tail_off),
                                try_cont,
                            ));
                        }
                    }
                    _ => {}
                }
                body_stmts.extend(tail_stmts);
                out.push(Stmt::Label(cur));
                out.push(Stmt::DoWhile {
                    body: body_stmts,
                    cond: loop_cond,
                    offset: b_off,
                });
                cur = exit;
                continue;
            }

            out.push(Stmt::Label(cur));
            out.extend(bb.stmts.clone());

            match &bb.term {
                Term::Fallthrough(next) => {
                    if Some(*next) == loop_continue {
                        break;
                    }
                    cur = *next;
                }
                Term::Goto(t) => {
                    if Some(*t) == loop_break {
                        out.push(Stmt::Break { offset: bb.end });
                        break;
                    } else if Some(*t) == loop_continue {
                        out.push(Stmt::Continue { offset: bb.end });
                        break;
                    } else if *t == stop {
                        break;
                    } else if *t > bb.start && *t < stop && !self.emitted.contains(t) {
                        cur = *t;
                    } else if let Some(inlined) = self.inline_terminal(*t) {
                        out.extend(inlined);
                        break;
                    } else {
                        out.push(Stmt::Goto {
                            target: *t,
                            offset: bb.end,
                        });
                        break;
                    }
                }
                Term::Leave(t) => {
                    if Some(*t) == loop_break {
                        out.push(Stmt::Break { offset: bb.end });
                        break;
                    }
                    if *t >= stop {
                        if Some(*t) != try_cont
                            && let Some(inlined) = self.inline_terminal(*t)
                        {
                            out.extend(inlined);
                        }
                        break;
                    }
                    cur = *t;
                }
                Term::Return(val, off) => {
                    out.push(Stmt::Return {
                        val: val.clone(),
                        offset: *off,
                    });
                    break;
                }
                Term::Throw(val, off) => {
                    out.push(Stmt::Throw {
                        val: val.clone(),
                        offset: *off,
                    });
                    break;
                }
                Term::EndFinally | Term::EndFilter(_) | Term::None => {
                    break;
                }
                Term::Branch {
                    cond,
                    true_target,
                    false_target,
                    offset,
                } => {
                    // Check for `do { ... } while (cond);` back-edge to earlier block? Handled via goto if not structured above.
                    let merge = self.find_merge(*true_target, *false_target, stop);
                    if *true_target == merge && Some(*true_target) != loop_break {
                        // `if (!cond) { false_branch }`
                        let then_body = self.structure_branch_arm(
                            *false_target,
                            merge,
                            loop_break,
                            loop_continue,
                            try_cont,
                            *offset,
                        );
                        out.push(Stmt::If {
                            cond: cond.clone().negate(),
                            then_body,
                            else_body: Vec::new(),
                            offset: *offset,
                        });
                    } else if *false_target == merge && Some(*false_target) != loop_break {
                        let then_body = self.structure_branch_arm(
                            *true_target,
                            merge,
                            loop_break,
                            loop_continue,
                            try_cont,
                            *offset,
                        );
                        out.push(Stmt::If {
                            cond: cond.clone(),
                            then_body,
                            else_body: Vec::new(),
                            offset: *offset,
                        });
                    } else if Some(*true_target) == loop_break {
                        out.push(Stmt::If {
                            cond: cond.clone(),
                            then_body: vec![Stmt::Break { offset: *offset }],
                            else_body: Vec::new(),
                            offset: *offset,
                        });
                        cur = *false_target;
                        continue;
                    } else if Some(*false_target) == loop_break {
                        out.push(Stmt::If {
                            cond: cond.clone().negate(),
                            then_body: vec![Stmt::Break { offset: *offset }],
                            else_body: Vec::new(),
                            offset: *offset,
                        });
                        cur = *true_target;
                        continue;
                    } else {
                        let then_body = self.structure_branch_arm(
                            *true_target,
                            merge,
                            loop_break,
                            loop_continue,
                            try_cont,
                            *offset,
                        );
                        let else_body = self.structure_branch_arm(
                            *false_target,
                            merge,
                            loop_break,
                            loop_continue,
                            try_cont,
                            *offset,
                        );
                        out.push(Stmt::If {
                            cond: cond.clone(),
                            then_body,
                            else_body,
                            offset: *offset,
                        });
                    }
                    cur = merge;
                }
                Term::Switch {
                    expr,
                    targets,
                    default_target,
                    offset,
                } => {
                    // Find common exit (merge) after switch arms.
                    let all_targets: BTreeSet<u32> = targets
                        .iter()
                        .copied()
                        .chain(std::iter::once(*default_target))
                        .filter(|&t| t <= stop)
                        .collect();
                    let exit = self.find_switch_exit(&all_targets, stop);
                    // Normalize `switch (x - K)` by shifting case labels by `+ K`,
                    // and format enum case labels (`Color.Red`, `(Color)3`, ...).
                    let (sw_expr, label_shift) = match expr {
                        Expr::Binary(BinOp::Sub, inner, k) if matches!(k.as_ref(), Expr::Int(_)) => {
                            let Expr::Int(shift) = k.as_ref() else { unreachable!() };
                            ((**inner).clone(), *shift)
                        }
                        Expr::Binary(BinOp::Add, inner, k) if matches!(k.as_ref(), Expr::Int(_)) => {
                            let Expr::Int(shift) = k.as_ref() else { unreachable!() };
                            ((**inner).clone(), -*shift)
                        }
                        _ => (expr.clone(), 0),
                    };
                    let enum_tok = match expr_type_sig(&sw_expr, self.method, self.body) {
                        Some(TypeSig::ValueType(tok) | TypeSig::Class(tok))
                            if self.asm.is_enum_type(*tok) =>
                        {
                            Some(*tok)
                        }
                        _ => None,
                    };
                    // Group case values by target offset.
                    let mut by_target: BTreeMap<u32, Vec<String>> = BTreeMap::new();
                    for (i, &t) in targets.iter().enumerate() {
                        if t != *default_target {
                            let val = i as i64 + label_shift;
                            let lbl = enum_tok
                                .and_then(|tok| self.asm.format_enum_value(tok, val))
                                .unwrap_or_else(|| val.to_string());
                            by_target.entry(t).or_default().push(lbl);
                        }
                    }
                    let sorted_starts: Vec<u32> = by_target
                        .keys()
                        .copied()
                        .chain((*default_target < exit).then_some(*default_target))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let next_bound = |t: u32| -> u32 {
                        sorted_starts
                            .iter()
                            .copied()
                            .find(|&x| x > t)
                            .unwrap_or(exit)
                            .min(exit)
                    };
                    let mut cases = Vec::new();
                    for (&t, labels) in &by_target {
                        let bound = next_bound(t);
                        let body =
                            self.structure_range(t, bound, Some(exit), loop_continue, try_cont);
                        cases.push((labels.clone(), body));
                    }
                    let default = if let Some(dbb) = self.blocks.get(default_target)
                        && dbb.stmts.is_empty()
                        && let Term::Goto(real_def) = dbb.term
                    {
                        self.emitted.insert(*default_target);
                        if real_def == exit || real_def == stop {
                            Vec::new()
                        } else if real_def < exit && !self.emitted.contains(&real_def) {
                            let bound = next_bound(real_def);
                            self.structure_range(
                                real_def,
                                bound,
                                Some(exit),
                                loop_continue,
                                try_cont,
                            )
                        } else {
                            self.inline_terminal(real_def).unwrap_or_default()
                        }
                    } else if *default_target < exit {
                        let bound = next_bound(*default_target);
                        self.structure_range(
                            *default_target,
                            bound,
                            Some(exit),
                            loop_continue,
                            try_cont,
                        )
                    } else {
                        Vec::new()
                    };
                    out.push(Stmt::Switch {
                        expr: sw_expr,
                        cases,
                        default,
                        offset: *offset,
                    });
                    cur = exit;
                }
            }
        }
        out
    }

    fn extract_filter_clause(&self, filter_start: u32, handler_start: u32) -> (String, Option<Expr>) {
        let mut catch_ty = "Exception".to_string();
        let mut cond_expr: Option<Expr> = None;
        for (&_off, bb) in self.blocks.range(filter_start..handler_start) {
            for st in &bb.stmts {
                if let Stmt::Assign {
                    rhs: Expr::As(_, ty),
                    ..
                } = st
                {
                    catch_ty = ty.clone();
                }
            }
            if let Term::Branch { cond, .. } = &bb.term {
                // Skip the `ex is TargetType` check; keep the actual user `when (...)` condition.
                if !matches!(cond, Expr::Is(_, _) | Expr::Unary(UnOp::LogNot, _))
                    && cond_expr.is_none()
                {
                    cond_expr = Some(cond.clone());
                } else if let Expr::Is(_, ty) = cond {
                    catch_ty = ty.clone();
                }
            }
            if let Term::EndFilter(Some(e)) = &bb.term
                && !matches!(e, Expr::Int(0) | Expr::Int(1) | Expr::Bool(_))
            {
                cond_expr = Some(e.clone());
            }
        }
        (catch_ty, cond_expr)
    }

    fn structure_branch_arm(
        &mut self,
        target: u32,
        merge: u32,
        loop_break: Option<u32>,
        loop_continue: Option<u32>,
        try_cont: Option<u32>,
        offset: u32,
    ) -> Vec<Stmt> {
        if Some(target) == loop_break {
            return vec![Stmt::Break { offset }];
        }
        if Some(target) == loop_continue {
            return vec![Stmt::Continue { offset }];
        }
        if target >= merge {
            if let Some(inlined) = self.inline_terminal(target) {
                return inlined;
            }
            // Small fallthrough/goto trampoline block outside `[start, merge)` (e.g.
            // short-circuit `||` pushing `1` and falling through to the join block).
            if let Some(bb) = self.blocks.get(&target)
                && bb.stmts.len() <= 2
                && let Term::Fallthrough(next) | Term::Goto(next) = bb.term
            {
                let mut v = bb.stmts.clone();
                if let Some(inlined) = self.inline_terminal(next) {
                    v.extend(inlined);
                } else {
                    v.push(Stmt::Goto {
                        target: next,
                        offset: bb.end,
                    });
                }
                return v;
            }
            // Small branch-to-terminal block outside `[start, merge)` (e.g. Roslyn
            // string-switch leaf `if (s == "alpha") return 1; else break;` placed after
            // sibling switch cases).
            if let Some(bb) = self.blocks.get(&target)
                && bb.stmts.len() <= 2
                && let Term::Branch {
                    ref cond,
                    true_target,
                    false_target,
                    offset: b_off,
                } = bb.term
            {
                let resolve_leaf = |mut t: u32| -> Option<Vec<Stmt>> {
                    // Follow a 0-statement `Goto(next)` trampoline (e.g. Roslyn switch `br.s exit`).
                    if let Some(tbb) = self.blocks.get(&t)
                        && tbb.stmts.is_empty()
                        && let Term::Goto(next) = tbb.term
                    {
                        t = next;
                    }
                    if Some(t) == loop_break {
                        Some(vec![Stmt::Break { offset: b_off }])
                    } else if Some(t) == loop_continue {
                        Some(vec![Stmt::Continue { offset: b_off }])
                    } else {
                        self.inline_terminal(t)
                    }
                };
                if let (Some(tb), Some(fb)) =
                    (resolve_leaf(true_target), resolve_leaf(false_target))
                {
                    let mut v = bb.stmts.clone();
                    v.push(Stmt::If {
                        cond: cond.clone(),
                        then_body: tb,
                        else_body: fb,
                        offset: b_off,
                    });
                    return v;
                }
            }
            return vec![Stmt::Goto { target, offset }];
        }
        self.structure_range(target, merge, loop_break, loop_continue, try_cont)
    }

    fn inline_terminal(&self, target: u32) -> Option<Vec<Stmt>> {
        let bb = self.blocks.get(&target)?;
        if bb.stmts.len() > 1 {
            return None;
        }
        match &bb.term {
            Term::Return(val, off) => {
                let mut v = bb.stmts.clone();
                v.push(Stmt::Return {
                    val: val.clone(),
                    offset: *off,
                });
                Some(v)
            }
            Term::Throw(val, off) => {
                let mut v = bb.stmts.clone();
                v.push(Stmt::Throw {
                    val: val.clone(),
                    offset: *off,
                });
                Some(v)
            }
            Term::EndFinally | Term::EndFilter(_) | Term::None if bb.stmts.is_empty() => {
                Some(Vec::new())
            }
            _ => None,
        }
    }

    fn has_back_edge_to(&self, header: u32, from: u32, stop: u32) -> bool {
        for (&off, bb) in self.blocks.range(from..stop) {
            let _ = off;
            if bb.succs().contains(&header) {
                return true;
            }
        }
        false
    }

    fn find_dowhile_tail(&self, header: u32, from: u32, stop: u32) -> Option<(u32, Expr, u32, u32)> {
        for (&off, bb) in self.blocks.range(from..stop).rev() {
            if let Term::Branch {
                ref cond,
                true_target,
                false_target,
                offset,
            } = bb.term
            {
                if true_target == header && false_target >= bb.end && false_target <= stop {
                    return Some((off, cond.clone(), false_target, offset));
                }
                if false_target == header && true_target >= bb.end && true_target <= stop {
                    return Some((off, cond.clone().negate(), true_target, offset));
                }
            }
        }
        None
    }

    fn find_merge(&self, a: u32, b: u32, stop: u32) -> u32 {
        if a == b {
            return a.min(stop);
        }
        let reach_a = self.reachable_in(a, stop);
        let reach_b = self.reachable_in(b, stop);
        for &x in &reach_a {
            if reach_b.contains(&x) && x <= stop {
                return x;
            }
        }
        stop
    }

    fn find_switch_exit(&self, targets: &BTreeSet<u32>, stop: u32) -> u32 {
        let max_target = targets.iter().copied().max().unwrap_or(0);
        let mut exit_candidates: HashMap<u32, usize> = HashMap::new();
        for &t in targets {
            if let Some(bb) = self.blocks.get(&t) {
                for s in bb.succs() {
                    if s > max_target && s <= stop && !targets.contains(&s) {
                        *exit_candidates.entry(s).or_default() += 1;
                    }
                }
            }
        }
        exit_candidates
            .into_iter()
            .max_by_key(|&(off, cnt)| (cnt, std::cmp::Reverse(off)))
            .map(|(off, _)| off)
            .unwrap_or(stop)
    }

    fn reachable_in(&self, start: u32, stop: u32) -> BTreeSet<u32> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        if start <= stop {
            q.push_back(start);
        }
        while let Some(x) = q.pop_front() {
            if x > stop || !seen.insert(x) {
                continue;
            }
            if let Some(bb) = self.blocks.get(&x) {
                for s in bb.succs() {
                    if s > x && s <= stop && !seen.contains(&s) {
                        q.push_back(s);
                    }
                }
            }
        }
        seen
    }

    /// Emit any basic blocks within `[range_start, range_stop)` that are targeted by a
    /// `Stmt::Goto` inside `stmts` but were never emitted during normal structuring
    /// (for example, when an `if` branch jumped past an early-returning merge block).
    #[allow(clippy::too_many_arguments)]
    fn drain_unemitted_gotos(
        &mut self,
        stmts: &mut Vec<Stmt>,
        range_start: u32,
        range_stop: u32,
        loop_break: Option<u32>,
        loop_continue: Option<u32>,
        try_cont: Option<u32>,
        fallthrough_guard: Option<Stmt>,
    ) {
        fn collect(stmts: &[Stmt], out: &mut BTreeSet<u32>) {
            for s in stmts {
                match s {
                    Stmt::Goto { target, .. } => {
                        out.insert(*target);
                    }
                    Stmt::If {
                        then_body,
                        else_body,
                        ..
                    } => {
                        collect(then_body, out);
                        collect(else_body, out);
                    }
                    Stmt::While { body, .. }
                    | Stmt::DoWhile { body, .. }
                    | Stmt::For { body, .. }
                    | Stmt::ForEach { body, .. }
                    | Stmt::Using { body, .. }
                    | Stmt::Lock { body, .. } => collect(body, out),
                    Stmt::Switch { cases, default, .. } => {
                        for (_, b) in cases {
                            collect(b, out);
                        }
                        collect(default, out);
                    }
                    Stmt::Try {
                        body,
                        catches,
                        finally_body,
                        fault_body,
                        ..
                    } => {
                        collect(body, out);
                        for (_, _, _, b) in catches {
                            collect(b, out);
                        }
                        collect(finally_body, out);
                        collect(fault_body, out);
                    }
                    _ => {}
                }
            }
        }

        let mut guard = 0usize;
        while guard < 256 {
            guard += 1;
            let mut targets = BTreeSet::new();
            collect(stmts, &mut targets);
            let Some(next) = targets
                .into_iter()
                .find(|&t| {
                    t >= range_start
                        && t < range_stop
                        && self.blocks.contains_key(&t)
                        && !self.emitted.contains(&t)
                })
            else {
                break;
            };
            if !always_terminates(stmts)
                && let Some(ref fg) = fallthrough_guard
            {
                stmts.push(fg.clone());
            }
            let more = self.structure_range(
                next,
                range_stop,
                loop_break,
                loop_continue,
                try_cont,
            );
            stmts.extend(more);
        }
    }
}

/// Remove every `Stmt::Label` that is not targeted by any `Stmt::Goto` in `stmts`.
fn prune_unused_labels(stmts: &mut Vec<Stmt>) {
    fn collect_gotos(stmts: &[Stmt], used: &mut HashSet<u32>) {
        for s in stmts {
            match s {
                Stmt::Goto { target, .. } => {
                    used.insert(*target);
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    collect_gotos(then_body, used);
                    collect_gotos(else_body, used);
                }
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::ForEach { body, .. }
                | Stmt::Using { body, .. }
                | Stmt::Lock { body, .. } => collect_gotos(body, used),
                Stmt::Switch { cases, default, .. } => {
                    for (_, b) in cases {
                        collect_gotos(b, used);
                    }
                    collect_gotos(default, used);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    collect_gotos(body, used);
                    for (_, _, _, cb) in catches {
                        collect_gotos(cb, used);
                    }
                    collect_gotos(finally_body, used);
                    collect_gotos(fault_body, used);
                }
                _ => {}
            }
        }
    }

    fn strip(stmts: &mut Vec<Stmt>, used: &HashSet<u32>) {
        stmts.retain(|s| !matches!(s, Stmt::Label(offset) if !used.contains(offset)));
        for s in stmts.iter_mut() {
            match s {
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    strip(then_body, used);
                    strip(else_body, used);
                }
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::ForEach { body, .. }
                | Stmt::Using { body, .. }
                | Stmt::Lock { body, .. } => strip(body, used),
                Stmt::Switch { cases, default, .. } => {
                    for (_, b) in cases {
                        strip(b, used);
                    }
                    strip(default, used);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    strip(body, used);
                    for (_, _, _, cb) in catches {
                        strip(cb, used);
                    }
                    strip(finally_body, used);
                    strip(fault_body, used);
                }
                _ => {}
            }
        }
    }

    let mut used = HashSet::new();
    collect_gotos(stmts, &mut used);
    strip(stmts, &used);
}

/// Remove redundant `CurrentClass.` prefix on static calls and static fields inside `CurrentClass`.
fn strip_same_owner_prefix(stmts: &mut [Stmt], owner: &str, shadowed: &HashSet<String>) {
    if owner.is_empty() {
        return;
    }
    fn walk_expr(e: &mut Expr, cur_owner: &str, shadowed: &HashSet<String>) {
        match e {
            Expr::Call {
                target,
                owner,
                args,
                is_static,
                ..
            } => {
                if *is_static && owner == cur_owner {
                    owner.clear();
                }
                if let Some(t) = target {
                    walk_expr(t, cur_owner, shadowed);
                }
                for a in args {
                    walk_expr(a, cur_owner, shadowed);
                }
            }
            Expr::StaticField(owner, fname) => {
                if owner == cur_owner && !shadowed.contains(fname.as_str()) {
                    owner.clear();
                }
            }
            Expr::Ref(x)
            | Expr::Out(x)
            | Expr::Deref(x)
            | Expr::Field(x, _)
            | Expr::ArrayLen(x)
            | Expr::Unary(_, x)
            | Expr::Cast(_, x)
            | Expr::As(x, _)
            | Expr::Is(x, _)
            | Expr::NewArr { len: x, .. }
            | Expr::Await(x)
            | Expr::IsPattern(x, _, _) => walk_expr(x, cur_owner, shadowed),
            Expr::Index(a, b) | Expr::Binary(_, a, b) => {
                walk_expr(a, cur_owner, shadowed);
                walk_expr(b, cur_owner, shadowed);
            }
            Expr::Ternary(c, a, b) => {
                walk_expr(c, cur_owner, shadowed);
                walk_expr(a, cur_owner, shadowed);
                walk_expr(b, cur_owner, shadowed);
            }
            Expr::NullCondCall { target, args, .. } => {
                walk_expr(target, cur_owner, shadowed);
                for a in args {
                    walk_expr(a, cur_owner, shadowed);
                }
            }
            Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
                for a in args {
                    walk_expr(a, cur_owner, shadowed);
                }
            }
            Expr::ObjInit { args, inits, .. } => {
                for a in args {
                    walk_expr(a, cur_owner, shadowed);
                }
                for (_, v) in inits {
                    walk_expr(v, cur_owner, shadowed);
                }
            }
            Expr::CollInit { args, elems, .. } => {
                for a in args {
                    walk_expr(a, cur_owner, shadowed);
                }
                for el in elems {
                    walk_expr(el, cur_owner, shadowed);
                }
            }
            Expr::Lambda { expr, body, .. } => {
                if let Some(ex) = expr {
                    walk_expr(ex, cur_owner, shadowed);
                }
                strip_same_owner_prefix(body, cur_owner, shadowed);
            }
            _ => {}
        }
    }
    for s in stmts {
        match s {
            Stmt::Assign { lhs, rhs, .. } => {
                walk_expr(lhs, owner, shadowed);
                walk_expr(rhs, owner, shadowed);
            }
            Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                walk_expr(expr, owner, shadowed);
            }
            Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
                walk_expr(e, owner, shadowed);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                walk_expr(cond, owner, shadowed);
                strip_same_owner_prefix(then_body, owner, shadowed);
                strip_same_owner_prefix(else_body, owner, shadowed);
            }
            Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
                walk_expr(cond, owner, shadowed);
                strip_same_owner_prefix(body, owner, shadowed);
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
                ..
            } => {
                if let Some(i) = init {
                    strip_same_owner_prefix(std::slice::from_mut(i.as_mut()), owner, shadowed);
                }
                walk_expr(cond, owner, shadowed);
                if let Some(st) = step {
                    strip_same_owner_prefix(std::slice::from_mut(st.as_mut()), owner, shadowed);
                }
                strip_same_owner_prefix(body, owner, shadowed);
            }
            Stmt::ForEach { iterable, body, .. } => {
                walk_expr(iterable, owner, shadowed);
                strip_same_owner_prefix(body, owner, shadowed);
            }
            Stmt::Using { resource, body, .. } => {
                walk_expr(resource, owner, shadowed);
                strip_same_owner_prefix(body, owner, shadowed);
            }
            Stmt::Lock { obj, body, .. } => {
                walk_expr(obj, owner, shadowed);
                strip_same_owner_prefix(body, owner, shadowed);
            }
            Stmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                walk_expr(expr, owner, shadowed);
                for (_, b) in cases {
                    strip_same_owner_prefix(b, owner, shadowed);
                }
                strip_same_owner_prefix(default, owner, shadowed);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                strip_same_owner_prefix(body, owner, shadowed);
                for (_, _, _, cb) in catches {
                    strip_same_owner_prefix(cb, owner, shadowed);
                }
                strip_same_owner_prefix(finally_body, owner, shadowed);
                strip_same_owner_prefix(fault_body, owner, shadowed);
            }
            _ => {}
        }
    }
}

/// Inline Roslyn Debug's single-use unnamed `bool` locals (`bool v4 = expr; if (!v4)` -> `if (!expr)`).
fn inline_single_use_bool_temps(stmts: &mut Vec<Stmt>, local_types: &[String]) {
    fn is_unnamed_v(name: &str) -> bool {
        name.strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    }
    fn count_expr(e: &Expr, reads: &mut HashMap<u16, usize>, addr_taken: &mut HashSet<u16>) {
        match e {
            Expr::Local(idx, _) => *reads.entry(*idx).or_default() += 1,
            Expr::Ref(inner) | Expr::Out(inner) => {
                if let Expr::Local(idx, _) = inner.as_ref() {
                    addr_taken.insert(*idx);
                }
                count_expr(inner, reads, addr_taken);
            }
            Expr::Deref(x)
            | Expr::Field(x, _)
            | Expr::ArrayLen(x)
            | Expr::Unary(_, x)
            | Expr::Cast(_, x)
            | Expr::As(x, _)
            | Expr::Is(x, _)
            | Expr::NewArr { len: x, .. }
            | Expr::Await(x)
            | Expr::IsPattern(x, _, _) => count_expr(x, reads, addr_taken),
            Expr::Index(a, b) | Expr::Binary(_, a, b) => {
                count_expr(a, reads, addr_taken);
                count_expr(b, reads, addr_taken);
            }
            Expr::Ternary(c, a, b) => {
                count_expr(c, reads, addr_taken);
                count_expr(a, reads, addr_taken);
                count_expr(b, reads, addr_taken);
            }
            Expr::Call { target, args, .. } => {
                if let Some(t) = target {
                    count_expr(t, reads, addr_taken);
                }
                for a in args {
                    count_expr(a, reads, addr_taken);
                }
            }
            Expr::NullCondCall { target, args, .. } => {
                count_expr(target, reads, addr_taken);
                for a in args {
                    count_expr(a, reads, addr_taken);
                }
            }
            Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
                for a in args {
                    count_expr(a, reads, addr_taken);
                }
            }
            Expr::ObjInit { args, inits, .. } => {
                for a in args {
                    count_expr(a, reads, addr_taken);
                }
                for (_, v) in inits {
                    count_expr(v, reads, addr_taken);
                }
            }
            Expr::CollInit { args, elems, .. } => {
                for a in args {
                    count_expr(a, reads, addr_taken);
                }
                for el in elems {
                    count_expr(el, reads, addr_taken);
                }
            }
            Expr::Lambda { expr, body, .. } => {
                if let Some(ex) = expr {
                    count_expr(ex, reads, addr_taken);
                }
                let mut dummy_w = HashMap::new();
                count_stmts(body, &mut dummy_w, reads, addr_taken);
            }
            _ => {}
        }
    }
    fn count_stmts(
        stmts: &[Stmt],
        writes: &mut HashMap<u16, usize>,
        reads: &mut HashMap<u16, usize>,
        addr_taken: &mut HashSet<u16>,
    ) {
        for s in stmts {
            match s {
                Stmt::Assign { lhs, rhs, .. } => {
                    if let Expr::Local(idx, _) = lhs {
                        *writes.entry(*idx).or_default() += 1;
                    } else {
                        count_expr(lhs, reads, addr_taken);
                    }
                    count_expr(rhs, reads, addr_taken);
                }
                Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                    count_expr(expr, reads, addr_taken);
                }
                Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
                    count_expr(e, reads, addr_taken);
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    count_expr(cond, reads, addr_taken);
                    count_stmts(then_body, writes, reads, addr_taken);
                    count_stmts(else_body, writes, reads, addr_taken);
                }
                Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
                    count_expr(cond, reads, addr_taken);
                    count_stmts(body, writes, reads, addr_taken);
                }
                Stmt::For {
                    init,
                    cond,
                    step,
                    body,
                    ..
                } => {
                    if let Some(i) = init {
                        count_stmts(std::slice::from_ref(i.as_ref()), writes, reads, addr_taken);
                    }
                    count_expr(cond, reads, addr_taken);
                    if let Some(st) = step {
                        count_stmts(std::slice::from_ref(st.as_ref()), writes, reads, addr_taken);
                    }
                    count_stmts(body, writes, reads, addr_taken);
                }
                Stmt::ForEach { iterable, body, .. } => {
                    count_expr(iterable, reads, addr_taken);
                    count_stmts(body, writes, reads, addr_taken);
                }
                Stmt::Using { resource, body, .. } => {
                    count_expr(resource, reads, addr_taken);
                    count_stmts(body, writes, reads, addr_taken);
                }
                Stmt::Lock { obj, body, .. } => {
                    count_expr(obj, reads, addr_taken);
                    count_stmts(body, writes, reads, addr_taken);
                }
                Stmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    count_expr(expr, reads, addr_taken);
                    for (_, b) in cases {
                        count_stmts(b, writes, reads, addr_taken);
                    }
                    count_stmts(default, writes, reads, addr_taken);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    count_stmts(body, writes, reads, addr_taken);
                    for (_, _, _, cb) in catches {
                        count_stmts(cb, writes, reads, addr_taken);
                    }
                    count_stmts(finally_body, writes, reads, addr_taken);
                    count_stmts(fault_body, writes, reads, addr_taken);
                }
                _ => {}
            }
        }
    }
    fn rewrite_list(
        stmts: &mut Vec<Stmt>,
        local_types: &[String],
        writes: &HashMap<u16, usize>,
        reads: &HashMap<u16, usize>,
        addr_taken: &HashSet<u16>,
    ) {
        for s in stmts.iter_mut() {
            match s {
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    rewrite_list(then_body, local_types, writes, reads, addr_taken);
                    rewrite_list(else_body, local_types, writes, reads, addr_taken);
                }
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::ForEach { body, .. }
                | Stmt::Using { body, .. }
                | Stmt::Lock { body, .. } => {
                    rewrite_list(body, local_types, writes, reads, addr_taken);
                }
                Stmt::Switch { cases, default, .. } => {
                    for (_, b) in cases {
                        rewrite_list(b, local_types, writes, reads, addr_taken);
                    }
                    rewrite_list(default, local_types, writes, reads, addr_taken);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    rewrite_list(body, local_types, writes, reads, addr_taken);
                    for (_, _, _, cb) in catches {
                        rewrite_list(cb, local_types, writes, reads, addr_taken);
                    }
                    rewrite_list(finally_body, local_types, writes, reads, addr_taken);
                    rewrite_list(fault_body, local_types, writes, reads, addr_taken);
                }
                _ => {}
            }
        }
        let mut i = 0;
        while i + 1 < stmts.len() {
            let inline_neg = if let (
                Stmt::Assign {
                    lhs: Expr::Local(idx, name),
                    ..
                },
                Stmt::If { cond, .. },
            ) = (&stmts[i], &stmts[i + 1])
                && is_unnamed_v(name)
                && local_types.get(*idx as usize).map(String::as_str) == Some("bool")
                && writes.get(idx).copied() == Some(1)
                && reads.get(idx).copied() == Some(1)
                && !addr_taken.contains(idx)
            {
                if matches!(cond, Expr::Local(cidx, _) if cidx == idx) {
                    Some(false)
                } else if let Expr::Unary(UnOp::LogNot, inner) = cond
                    && matches!(inner.as_ref(), Expr::Local(cidx, _) if cidx == idx)
                {
                    Some(true)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(neg) = inline_neg {
                let Stmt::Assign { rhs, .. } = stmts.remove(i) else {
                    unreachable!()
                };
                if let Stmt::If { cond, .. } = &mut stmts[i] {
                    *cond = if neg { rhs.negate() } else { rhs };
                }
            } else {
                i += 1;
            }
        }
    }

    let mut writes = HashMap::new();
    let mut reads = HashMap::new();
    let mut addr_taken = HashSet::new();
    count_stmts(stmts, &mut writes, &mut reads, &mut addr_taken);
    rewrite_list(stmts, local_types, &writes, &reads, &addr_taken);
}

// ---------------------------------------------------------------------------
// Statement simplification (ternary, short-circuit, for-loops, dead returns)
// ---------------------------------------------------------------------------

fn simplify_stmts(stmts: &mut Vec<Stmt>) {
    // Recurse into children first.
    for s in stmts.iter_mut() {
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                simplify_stmts(then_body);
                simplify_stmts(else_body);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. }
            | Stmt::Lock { body, .. } => simplify_stmts(body),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    simplify_stmts(b);
                }
                simplify_stmts(default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                simplify_stmts(body);
                for (_, _, _, b) in catches {
                    simplify_stmts(b);
                }
                simplify_stmts(finally_body);
                simplify_stmts(fault_body);
            }
            _ => {}
        }
    }

    // Fold `if (c) tmp = a; else tmp = b;` -> `tmp = c ? a : b;` (or `c && b` / `c || b`)
    for s in stmts.iter_mut() {
        if let Stmt::If {
            cond,
            then_body,
            else_body,
            offset,
        } = s
            && then_body.len() == 1
            && else_body.len() == 1
            && let (
                Stmt::Assign {
                    lhs: l1, rhs: r1, ..
                },
                Stmt::Assign {
                    lhs: l2, rhs: r2, ..
                },
            ) = (&then_body[0], &else_body[0])
            && l1 == l2
        {
            let is_bool_like = |e: &Expr| {
                matches!(
                    e,
                    Expr::Bool(_)
                        | Expr::Binary(
                            BinOp::Eq
                                | BinOp::Ne
                                | BinOp::Lt
                                | BinOp::Le
                                | BinOp::Gt
                                | BinOp::Ge
                                | BinOp::LogAnd
                                | BinOp::LogOr,
                            _,
                            _
                        )
                        | Expr::Unary(UnOp::LogNot, _)
                        | Expr::Is(_, _)
                )
            };
            let rhs = match (r1, r2) {
                (Expr::Bool(false), b) | (Expr::Int(0), b) if is_bool_like(b) => {
                    Expr::Binary(BinOp::LogAnd, Box::new(cond.clone().negate()), Box::new(b.clone()))
                }
                (a, Expr::Bool(false)) | (a, Expr::Int(0)) if is_bool_like(a) => {
                    Expr::Binary(BinOp::LogAnd, Box::new(cond.clone()), Box::new(a.clone()))
                }
                (Expr::Bool(true), b) | (Expr::Int(1), b) if is_bool_like(b) => {
                    Expr::Binary(BinOp::LogOr, Box::new(cond.clone()), Box::new(b.clone()))
                }
                (a, Expr::Bool(true)) | (a, Expr::Int(1)) if is_bool_like(a) => {
                    Expr::Binary(BinOp::LogOr, Box::new(cond.clone().negate()), Box::new(a.clone()))
                }
                _ => Expr::Ternary(
                    Box::new(cond.clone()),
                    Box::new(r1.clone()),
                    Box::new(r2.clone()),
                ),
            };
            *s = Stmt::Assign {
                lhs: l1.clone(),
                rhs,
                offset: *offset,
            };
        }
    }

    // Collapse multi-assignment `if (c) { s0 = a; s1 = b; } else { s0 = a; s1 = d; }`
    // (common when two ternaries share a stack spill) into `s0 = a; s1 = c ? b : d;`.
    let mut k = 0;
    while k < stmts.len() {
        let replacement = if let Stmt::If {
            cond,
            then_body,
            else_body,
            offset,
        } = &stmts[k]
            && then_body.len() >= 2
            && then_body.len() == else_body.len()
            && then_body.iter().zip(else_body.iter()).all(|(a, b)| {
                matches!(
                    (a, b),
                    (
                        Stmt::Assign { lhs: l1, .. },
                        Stmt::Assign { lhs: l2, .. }
                    ) if l1 == l2 && matches!(l1, Expr::Temp(_) | Expr::Local(_, _))
                )
            }) {
            let mut folded = Vec::with_capacity(then_body.len());
            for (a, b) in then_body.iter().zip(else_body.iter()) {
                let (
                    Stmt::Assign { lhs: l1, rhs: r1, .. },
                    Stmt::Assign { rhs: r2, .. },
                ) = (a, b)
                else {
                    unreachable!()
                };
                let rhs = if r1 == r2 {
                    r1.clone()
                } else {
                    Expr::Ternary(
                        Box::new(cond.clone()),
                        Box::new(r1.clone()),
                        Box::new(r2.clone()),
                    )
                };
                folded.push(Stmt::Assign {
                    lhs: l1.clone(),
                    rhs,
                    offset: *offset,
                });
            }
            Some(folded)
        } else {
            None
        };
        if let Some(folded) = replacement {
            let n = folded.len();
            stmts.splice(k..=k, folded);
            k += n;
        } else {
            k += 1;
        }
    }

    // Collapse `if (c1) { if (c2) { body } }` (no else) -> `if (c1 && c2) { body }`,
    // then `if (c) { s = val; goto L; } s = rhs; L:` -> `s = (c || rhs)` / `(!c && rhs)` / `(c ? val : rhs)`.
    for s in stmts.iter_mut() {
        while let Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = s
            && else_body.is_empty()
            && then_body.len() == 1
            && matches!(&then_body[0], Stmt::If { else_body: eb, .. } if eb.is_empty())
        {
            let Stmt::If {
                cond: inner_c,
                then_body: inner_b,
                ..
            } = then_body.remove(0)
            else {
                unreachable!()
            };
            let outer_c = std::mem::replace(cond, Expr::Bool(true));
            *cond = Expr::Binary(BinOp::LogAnd, Box::new(outer_c), Box::new(inner_c));
            *then_body = inner_b;
        }
    }
    let mut j = 0;
    while j + 2 < stmts.len() {
        let collapsed = if let Stmt::If {
            cond,
            then_body,
            else_body,
            offset,
        } = &stmts[j]
            && else_body.is_empty()
            && then_body.len() == 2
            && let Stmt::Assign {
                lhs: l1,
                rhs: r1,
                ..
            } = &then_body[0]
            && let Stmt::Goto { target: tgt, .. } = &then_body[1]
            && let Stmt::Assign {
                lhs: l2,
                rhs: r2,
                ..
            } = &stmts[j + 1]
            && l1 == l2
            && matches!(&stmts[j + 2], Stmt::Label(lbl) if lbl == tgt)
        {
            let is_bool_like = |e: &Expr| {
                matches!(
                    e,
                    Expr::Bool(_)
                        | Expr::Binary(
                            BinOp::Eq
                                | BinOp::Ne
                                | BinOp::Lt
                                | BinOp::Le
                                | BinOp::Gt
                                | BinOp::Ge
                                | BinOp::LogAnd
                                | BinOp::LogOr,
                            _,
                            _
                        )
                        | Expr::Unary(UnOp::LogNot, _)
                        | Expr::Is(_, _)
                )
            };
            let rhs = match r1 {
                Expr::Bool(true) | Expr::Int(1) if is_bool_like(r2) => {
                    Expr::Binary(BinOp::LogOr, Box::new(cond.clone()), Box::new(r2.clone()))
                }
                Expr::Bool(false) | Expr::Int(0) if is_bool_like(r2) => Expr::Binary(
                    BinOp::LogAnd,
                    Box::new(cond.clone().negate()),
                    Box::new(r2.clone()),
                ),
                _ => Expr::Ternary(
                    Box::new(cond.clone()),
                    Box::new(r1.clone()),
                    Box::new(r2.clone()),
                ),
            };
            Some(Stmt::Assign {
                lhs: l1.clone(),
                rhs,
                offset: *offset,
            })
        } else {
            None
        };
        if let Some(new_stmt) = collapsed {
            stmts.remove(j + 1);
            stmts[j] = new_stmt;
        } else {
            j += 1;
        }
    }

    // Drop redundant self-assignments (`x = x;`).
    stmts.retain(|s| !matches!(s, Stmt::Assign { lhs, rhs, .. } if lhs == rhs));

    // Fold `v = x; x = v + 1;` (common Roslyn post-increment copy in iterators) -> `x = x + 1;` (`x++`).
    let mut p = 0;
    while p + 1 < stmts.len() {
        let folded = if let (
            Stmt::Assign {
                lhs: Expr::Local(_, tmp_n),
                rhs: src,
                ..
            },
            Stmt::Assign {
                lhs: dst,
                rhs: Expr::Binary(op @ (BinOp::Add | BinOp::Sub), b_lhs, b_rhs),
                offset,
            },
        ) = (&stmts[p], &stmts[p + 1])
            && dst == src
            && matches!(b_lhs.as_ref(), Expr::Local(_, n) if n == tmp_n)
            && matches!(b_rhs.as_ref(), Expr::Int(1))
        {
            Some(Stmt::Assign {
                lhs: dst.clone(),
                rhs: Expr::Binary(*op, Box::new(src.clone()), b_rhs.clone()),
                offset: *offset,
            })
        } else {
            None
        };
        if let Some(new_st) = folded {
            stmts.remove(p + 1);
            stmts[p] = new_st;
        } else {
            p += 1;
        }
    }

    // Fold `v = expr; return v;` -> `return expr;` when `v` is a local.
    let mut r = 0;
    while r + 1 < stmts.len() {
        let ret_fold = if let (
            Stmt::Assign {
                lhs: Expr::Local(_, vname),
                rhs,
                offset,
            },
            Stmt::Return {
                val: Some(Expr::Local(_, rname)),
                ..
            },
        ) = (&stmts[r], &stmts[r + 1])
            && vname == rname
        {
            Some(Stmt::Return {
                val: Some(rhs.clone()),
                offset: *offset,
            })
        } else {
            None
        };
        if let Some(new_ret) = ret_fold {
            stmts.remove(r + 1);
            stmts[r] = new_ret;
        } else {
            r += 1;
        }
    }

    // Promote `i = init; while (cond) { ...; i = i + 1; }` -> `for (i = init; cond; i++) { ... }`
    let mut i = 0;
    while i + 1 < stmts.len() {
        let is_for = matches!(
            (&stmts[i], &stmts[i + 1]),
            (
                Stmt::Assign {
                    lhs: Expr::Local(l1, _),
                    ..
                },
                Stmt::While { body, .. }
            ) if matches!(
                body.last(),
                Some(Stmt::Assign {
                    lhs: Expr::Local(l2, _),
                    ..
                }) if l1 == l2
            )
        );
        if is_for {
            let init = stmts.remove(i);
            if let Stmt::While {
                cond,
                mut body,
                offset,
            } = stmts.remove(i)
            {
                let step = body.pop().map(Box::new);
                stmts.insert(
                    i,
                    Stmt::For {
                        init: Some(Box::new(init)),
                        cond,
                        step,
                        body,
                        offset,
                    },
                );
            }
        }
        i += 1;
    }

    // Inline single-use `s_...` stack temporaries into the immediately following statement.
    let mut j = 0;
    while j + 1 < stmts.len() {
        if let Stmt::Assign {
            lhs: Expr::Temp(tname),
            rhs,
            ..
        } = &stmts[j]
            && (tname.starts_with("s_") || tname.starts_with("dup"))
        {
            let tname = tname.clone();
            let rhs = rhs.clone();
            if count_temp_uses_stmt(&stmts[j + 1], &tname) == 1
                && stmts[j + 2..]
                    .iter()
                    .all(|s| count_temp_uses_stmt(s, &tname) == 0)
            {
                replace_temp_stmt(&mut stmts[j + 1], &tname, &rhs);
                stmts.remove(j);
                continue;
            }
        }
        j += 1;
    }
}

/// Flatten inverted `if`/`else` pyramids and early-return `else` blocks after
/// compiler lowering recovery (so state-machine dispatch patterns stay intact).
fn polish_ifs(stmts: &mut Vec<Stmt>) {
    fn stmt_weight(stmts: &[Stmt]) -> usize {
        let mut total = 0usize;
        for s in stmts {
            total += 1;
            match s {
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => total += stmt_weight(then_body) + stmt_weight(else_body),
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::ForEach { body, .. }
                | Stmt::Using { body, .. }
                | Stmt::Lock { body, .. } => total += stmt_weight(body),
                Stmt::Switch { cases, default, .. } => {
                    for (_, b) in cases {
                        total += stmt_weight(b);
                    }
                    total += stmt_weight(default);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    total += stmt_weight(body) + stmt_weight(finally_body) + stmt_weight(fault_body);
                    for (_, _, _, b) in catches {
                        total += stmt_weight(b);
                    }
                }
                _ => {}
            }
        }
        total
    }

    for s in stmts.iter_mut() {
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                polish_ifs(then_body);
                polish_ifs(else_body);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. }
            | Stmt::Lock { body, .. } => polish_ifs(body),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    polish_ifs(b);
                }
                polish_ifs(default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                polish_ifs(body);
                for (_, _, _, b) in catches {
                    polish_ifs(b);
                }
                polish_ifs(finally_body);
                polish_ifs(fault_body);
            }
            _ => {}
        }
    }

    let mut fi = 0;
    while fi < stmts.len() {
        let mut unnested: Option<Vec<Stmt>> = None;
        if let Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = &mut stmts[fi]
            && !else_body.is_empty()
        {
            let then_is_single_if =
                then_body.len() == 1 && matches!(then_body[0], Stmt::If { .. });
            let else_is_single_if =
                else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. });
            let then_term = always_terminates(then_body);
            let else_term = always_terminates(else_body);

            let should_flip = (then_is_single_if && !else_is_single_if)
                || (else_term && !then_term)
                || (else_term
                    && then_term
                    && !else_is_single_if
                    && stmt_weight(then_body) > stmt_weight(else_body));
            if should_flip {
                let c = std::mem::replace(cond, Expr::Bool(true));
                *cond = c.negate();
                std::mem::swap(then_body, else_body);
            }

            let now_else_is_single_if =
                else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. });
            if always_terminates(then_body) && !else_body.is_empty() && !now_else_is_single_if {
                unnested = Some(std::mem::take(else_body));
            }
        }
        if let Some(tail) = unnested {
            stmts.splice((fi + 1)..(fi + 1), tail);
        }
        fi += 1;
    }
}

fn count_temp_uses_expr(e: &Expr, name: &str) -> usize {
    match e {
        Expr::Temp(n) if n == name => 1,
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => count_temp_uses_expr(x, name),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            count_temp_uses_expr(a, name) + count_temp_uses_expr(b, name)
        }
        Expr::Ternary(c, a, b) => {
            count_temp_uses_expr(c, name)
                + count_temp_uses_expr(a, name)
                + count_temp_uses_expr(b, name)
        }
        Expr::Call { target, args, .. } => {
            target.as_ref().map_or(0, |t| count_temp_uses_expr(t, name))
                + args.iter().map(|a| count_temp_uses_expr(a, name)).sum::<usize>()
        }
        Expr::NewObj { args, .. } => args.iter().map(|a| count_temp_uses_expr(a, name)).sum(),
        _ => 0,
    }
}

fn count_temp_uses_stmt(s: &Stmt, name: &str) -> usize {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            count_temp_uses_expr(lhs, name) + count_temp_uses_expr(rhs, name)
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            count_temp_uses_expr(expr, name)
        }
        Stmt::Return { val, .. } | Stmt::Throw { val, .. } => {
            val.as_ref().map_or(0, |v| count_temp_uses_expr(v, name))
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_temp_uses_expr(cond, name)
                + then_body.iter().map(|x| count_temp_uses_stmt(x, name)).sum::<usize>()
                + else_body.iter().map(|x| count_temp_uses_stmt(x, name)).sum::<usize>()
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
            count_temp_uses_expr(cond, name)
                + body.iter().map(|x| count_temp_uses_stmt(x, name)).sum::<usize>()
        }
        _ => 0,
    }
}

fn replace_temp_expr(e: &mut Expr, name: &str, val: &Expr) {
    if let Expr::Temp(n) = e
        && n == name
    {
        *e = val.clone();
        return;
    }
    match e {
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => replace_temp_expr(x, name, val),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            replace_temp_expr(a, name, val);
            replace_temp_expr(b, name, val);
        }
        Expr::Ternary(c, a, b) => {
            replace_temp_expr(c, name, val);
            replace_temp_expr(a, name, val);
            replace_temp_expr(b, name, val);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                replace_temp_expr(t, name, val);
            }
            for a in args {
                replace_temp_expr(a, name, val);
            }
        }
        Expr::NewObj { args, .. } => {
            for a in args {
                replace_temp_expr(a, name, val);
            }
        }
        _ => {}
    }
}

fn replace_temp_stmt(s: &mut Stmt, name: &str, val: &Expr) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            replace_temp_expr(lhs, name, val);
            replace_temp_expr(rhs, name, val);
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            replace_temp_expr(expr, name, val);
        }
        Stmt::Return { val: v, .. } | Stmt::Throw { val: v, .. } => {
            if let Some(e) = v {
                replace_temp_expr(e, name, val);
            }
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            replace_temp_expr(cond, name, val);
            for x in then_body {
                replace_temp_stmt(x, name, val);
            }
            for x in else_body {
                replace_temp_stmt(x, name, val);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
            replace_temp_expr(cond, name, val);
            for x in body {
                replace_temp_stmt(x, name, val);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// C# Pretty Printer
// ---------------------------------------------------------------------------

pub(crate) fn render_method(
    sig_header: &str,
    stmts: &[Stmt],
    local_names: &[String],
    local_types: &[String],
    code_va: u64,
) -> DecompiledCs {
    let mut p = Printer {
        out: String::new(),
        line: 1,
        line_addrs: Vec::new(),
        code_va,
        declared_locals: HashSet::new(),
        local_types: local_names
            .iter()
            .zip(local_types.iter())
            .map(|(n, t)| (n.clone(), t.clone()))
            .collect(),
    };
    // Lift leading `this..ctor(args)` in a constructor into `: base(args)` / `: this(args)`!
    let mut header = sig_header.to_string();
    let mut start_idx = 0usize;
    if let Some(Stmt::Expr {
        expr:
            Expr::Call {
                target: Some(t),
                owner,
                name,
                args,
                ..
            },
        ..
    }) = stmts.first()
        && matches!(t.as_ref(), Expr::This)
        && name == ".ctor"
    {
        let a_str: Vec<String> = args.iter().map(|a| format_expr(a, 0)).collect();
        let kw = if header.contains(&format!(" {owner}(")) {
            "this"
        } else {
            "base"
        };
        header = format!("{header} : {kw}({})", a_str.join(", "));
        start_idx = 1;
    }

    p.writeln(&header, None);
    p.writeln("{", None);

    // Strip redundant trailing `return;` in void methods.
    let end_idx = if matches!(stmts.last(), Some(Stmt::Return { val: None, .. })) {
        stmts.len() - 1
    } else {
        stmts.len()
    };
    let slice = &stmts[start_idx..end_idx.max(start_idx)];
    // Hoist declarations for locals that are first assigned inside a nested block
    // (like `try`, `using`, `if`) and read later in an outer scope.
    let hoisted = find_hoisted_locals(slice);
    for name in &hoisted {
        if let Some(ty) = p.local_types.get(name).cloned() {
            p.declared_locals.insert(name.clone());
            p.writeln(&format!("    {ty} {name} = default({ty});"), None);
        }
    }
    p.print_stmts(slice, 1);
    p.writeln("}", None);
    DecompiledCs {
        code: p.out,
        line_addrs: p.line_addrs,
    }
}

fn find_hoisted_locals(stmts: &[Stmt]) -> Vec<String> {
    fn has_goto_or_label(stmts: &[Stmt]) -> bool {
        for s in stmts {
            match s {
                Stmt::Goto { .. } | Stmt::Label(_) => return true,
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    if has_goto_or_label(then_body) || has_goto_or_label(else_body) {
                        return true;
                    }
                }
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::ForEach { body, .. }
                | Stmt::Using { body, .. }
                | Stmt::Lock { body, .. } => {
                    if has_goto_or_label(body) {
                        return true;
                    }
                }
                Stmt::Switch { cases, default, .. } => {
                    if cases.iter().any(|(_, b)| has_goto_or_label(b))
                        || has_goto_or_label(default)
                    {
                        return true;
                    }
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } if has_goto_or_label(body)
                    || catches.iter().any(|(_, _, _, b)| has_goto_or_label(b))
                    || has_goto_or_label(finally_body)
                    || has_goto_or_label(fault_body) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    fn collect_all_mentions_stmt(s: &Stmt, out: &mut HashSet<String>) {
        let mut w_vec = Vec::new();
        let mut w_set = HashSet::new();
        collect_local_writes_stmt(s, &mut w_vec, &mut w_set);
        out.extend(w_set);
        collect_local_reads_stmt(s, out);
    }

    fn collect_all_mentions_slice(stmts: &[Stmt], out: &mut HashSet<String>) {
        for s in stmts {
            collect_all_mentions_stmt(s, out);
        }
    }

    fn record_hoist(
        name: &str,
        top_assigned: &HashSet<String>,
        out: &mut Vec<String>,
        seen: &mut HashSet<String>,
    ) {
        if !top_assigned.contains(name) && seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }

    fn scan_block(
        block: &[Stmt],
        top_assigned: &HashSet<String>,
        has_gotos: bool,
        out: &mut Vec<String>,
        seen: &mut HashSet<String>,
    ) {
        let mut local_top = top_assigned.clone();
        // Precompute all mentions per statement in `block`.
        let stmt_mentions: Vec<HashSet<String>> = block
            .iter()
            .map(|s| {
                let mut m = HashSet::new();
                collect_all_mentions_stmt(s, &mut m);
                m
            })
            .collect();

        for (idx, s) in block.iter().enumerate() {
            // 1. Check locals written inside nested sub-blocks of `s` that are ALSO mentioned
            //    in another statement `j != idx` of `block` (or if unstructured gotos exist).
            let mut nested_writes = Vec::new();
            let mut nested_wset = HashSet::new();
            match s {
                Stmt::Assign {
                    lhs: Expr::Local(_, name),
                    ..
                } => {
                    local_top.insert(name.clone());
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    for x in then_body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    for x in else_body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    scan_block(then_body, &local_top, has_gotos, out, seen);
                    scan_block(else_body, &local_top, has_gotos, out, seen);
                }
                Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    let mut cond_r = HashSet::new();
                    collect_local_reads_expr(cond, &mut cond_r);
                    for n in &nested_writes {
                        if cond_r.contains(n) {
                            record_hoist(n, &local_top, out, seen);
                        }
                    }
                    scan_block(body, &local_top, has_gotos, out, seen);
                }
                Stmt::For {
                    init,
                    step,
                    body,
                    ..
                } => {
                    let mut for_local_top = local_top.clone();
                    if let Some(i) = init {
                        collect_local_writes_stmt(i, &mut nested_writes, &mut nested_wset);
                        if let Stmt::Assign {
                            lhs: Expr::Local(_, n),
                            ..
                        } = i.as_ref()
                        {
                            for_local_top.insert(n.clone());
                        }
                    }
                    if let Some(st) = step {
                        collect_local_writes_stmt(st, &mut nested_writes, &mut nested_wset);
                    }
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    scan_block(body, &for_local_top, has_gotos, out, seen);
                }
                Stmt::ForEach { var_name, body, .. } => {
                    let mut fe_top = local_top.clone();
                    fe_top.insert(var_name.clone());
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    scan_block(body, &fe_top, has_gotos, out, seen);
                }
                Stmt::Using { var_decl, body, .. } => {
                    let mut u_top = local_top.clone();
                    if let Some((_, vn)) = var_decl {
                        u_top.insert(vn.clone());
                    }
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    scan_block(body, &u_top, has_gotos, out, seen);
                }
                Stmt::Lock { body, .. } => {
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    scan_block(body, &local_top, has_gotos, out, seen);
                }
                Stmt::Switch { cases, default, .. } => {
                    let mut branch_mentions: Vec<HashSet<String>> = Vec::new();
                    for (_, b) in cases {
                        for x in b {
                            collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                        }
                        let mut m = HashSet::new();
                        collect_all_mentions_slice(b, &mut m);
                        branch_mentions.push(m);
                        scan_block(b, &local_top, has_gotos, out, seen);
                    }
                    for x in default {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    let mut dm = HashSet::new();
                    collect_all_mentions_slice(default, &mut dm);
                    branch_mentions.push(dm);
                    scan_block(default, &local_top, has_gotos, out, seen);
                    for n in &nested_writes {
                        let branches_with_n =
                            branch_mentions.iter().filter(|m| m.contains(n)).count();
                        if branches_with_n >= 2 {
                            record_hoist(n, &local_top, out, seen);
                        }
                    }
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    ..
                } => {
                    let mut part_mentions: Vec<HashSet<String>> = Vec::new();
                    for x in body {
                        collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                    }
                    let mut bm = HashSet::new();
                    collect_all_mentions_slice(body, &mut bm);
                    part_mentions.push(bm);
                    scan_block(body, &local_top, has_gotos, out, seen);
                    for (_, _, _, cb) in catches {
                        for x in cb {
                            collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                        }
                        let mut cm = HashSet::new();
                        collect_all_mentions_slice(cb, &mut cm);
                        part_mentions.push(cm);
                        scan_block(cb, &local_top, has_gotos, out, seen);
                    }
                    for extra in [finally_body, fault_body] {
                        for x in extra {
                            collect_local_writes_stmt(x, &mut nested_writes, &mut nested_wset);
                        }
                        let mut em = HashSet::new();
                        collect_all_mentions_slice(extra, &mut em);
                        part_mentions.push(em);
                        scan_block(extra, &local_top, has_gotos, out, seen);
                    }
                    for n in &nested_writes {
                        let parts_with_n = part_mentions.iter().filter(|m| m.contains(n)).count();
                        if parts_with_n >= 2 {
                            record_hoist(n, &local_top, out, seen);
                        }
                    }
                }
                _ => {}
            }

            if !nested_writes.is_empty() {
                let is_for = matches!(s, Stmt::For { .. });
                for n in &nested_writes {
                    let mentioned_elsewhere = stmt_mentions
                        .iter()
                        .enumerate()
                        .any(|(j, m)| j != idx && m.contains(n));
                    if mentioned_elsewhere || (has_gotos && !is_for) {
                        record_hoist(n, &local_top, out, seen);
                    }
                }
            }
        }
    }

    let mut top_assigned = HashSet::new();
    let mut ref_locals = Vec::new();
    let mut ref_set = HashSet::new();
    for s in stmts {
        collect_ref_locals_stmt(s, &top_assigned, &mut ref_locals, &mut ref_set);
        if let Stmt::Assign {
            lhs: Expr::Local(_, name),
            ..
        } = s
        {
            top_assigned.insert(name.clone());
        }
    }

    let has_gotos = has_goto_or_label(stmts);
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    scan_block(stmts, &HashSet::new(), has_gotos, &mut result, &mut seen);
    for n in ref_locals {
        if seen.insert(n.clone()) {
            result.push(n);
        }
    }
    result
}

fn collect_ref_locals_stmt(
    s: &Stmt,
    already: &HashSet<String>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            collect_ref_locals_expr(lhs, already, out, seen);
            collect_ref_locals_expr(rhs, already, out, seen);
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            collect_ref_locals_expr(expr, already, out, seen);
        }
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            collect_ref_locals_expr(e, already, out, seen);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_ref_locals_expr(cond, already, out, seen);
            for x in then_body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
            for x in else_body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            collect_ref_locals_expr(cond, already, out, seen);
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            if let Some(i) = init {
                collect_ref_locals_stmt(i, already, out, seen);
            }
            collect_ref_locals_expr(cond, already, out, seen);
            if let Some(st) = step {
                collect_ref_locals_stmt(st, already, out, seen);
            }
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            collect_ref_locals_expr(iterable, already, out, seen);
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::Using { resource, body, .. } => {
            collect_ref_locals_expr(resource, already, out, seen);
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::Lock { obj, body, .. } => {
            collect_ref_locals_expr(obj, already, out, seen);
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_ref_locals_expr(expr, already, out, seen);
            for (_, b) in cases {
                for x in b {
                    collect_ref_locals_stmt(x, already, out, seen);
                }
            }
            for x in default {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            for x in body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
            for (_, _, _, cb) in catches {
                for x in cb {
                    collect_ref_locals_stmt(x, already, out, seen);
                }
            }
            for x in finally_body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
            for x in fault_body {
                collect_ref_locals_stmt(x, already, out, seen);
            }
        }
        _ => {}
    }
}

fn collect_ref_locals_expr(
    e: &Expr,
    already: &HashSet<String>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    match e {
        Expr::Ref(inner) | Expr::Out(inner) => {
            if let Expr::Local(_, n) = inner.as_ref()
                && !already.contains(n)
                && seen.insert(n.clone())
            {
                out.push(n.clone());
            } else {
                collect_ref_locals_expr(inner, already, out, seen);
            }
        }
        Expr::Deref(x)
        | Expr::Field(x, _)
        | Expr::ArrayLen(x)
        | Expr::Unary(_, x)
        | Expr::Cast(_, x)
        | Expr::As(x, _)
        | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. }
        | Expr::Await(x)
        | Expr::IsPattern(x, _, _) => collect_ref_locals_expr(x, already, out, seen),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            collect_ref_locals_expr(a, already, out, seen);
            collect_ref_locals_expr(b, already, out, seen);
        }
        Expr::Ternary(c, a, b) => {
            collect_ref_locals_expr(c, already, out, seen);
            collect_ref_locals_expr(a, already, out, seen);
            collect_ref_locals_expr(b, already, out, seen);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                collect_ref_locals_expr(t, already, out, seen);
            }
            for a in args {
                collect_ref_locals_expr(a, already, out, seen);
            }
        }
        Expr::NullCondCall { target, args, .. } => {
            collect_ref_locals_expr(target, already, out, seen);
            for a in args {
                collect_ref_locals_expr(a, already, out, seen);
            }
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            for a in args {
                collect_ref_locals_expr(a, already, out, seen);
            }
        }
        Expr::ObjInit { args, inits, .. } => {
            for a in args {
                collect_ref_locals_expr(a, already, out, seen);
            }
            for (_, v) in inits {
                collect_ref_locals_expr(v, already, out, seen);
            }
        }
        Expr::CollInit { args, elems, .. } => {
            for a in args {
                collect_ref_locals_expr(a, already, out, seen);
            }
            for el in elems {
                collect_ref_locals_expr(el, already, out, seen);
            }
        }
        _ => {}
    }
}

fn collect_local_writes_stmt(s: &Stmt, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    match s {
        Stmt::Assign {
            lhs: Expr::Local(_, n),
            ..
        } => {
            if seen.insert(n.clone()) {
                out.push(n.clone());
            }
        }
        Stmt::If {
            then_body,
            else_body,
            ..
        } => {
            for x in then_body {
                collect_local_writes_stmt(x, out, seen);
            }
            for x in else_body {
                collect_local_writes_stmt(x, out, seen);
            }
        }
        Stmt::While { body, .. }
        | Stmt::DoWhile { body, .. }
        | Stmt::For { body, .. }
        | Stmt::ForEach { body, .. }
        | Stmt::Using { body, .. }
        | Stmt::Lock { body, .. } => {
            for x in body {
                collect_local_writes_stmt(x, out, seen);
            }
        }
        Stmt::Switch { cases, default, .. } => {
            for (_, b) in cases {
                for x in b {
                    collect_local_writes_stmt(x, out, seen);
                }
            }
            for x in default {
                collect_local_writes_stmt(x, out, seen);
            }
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            for x in body {
                collect_local_writes_stmt(x, out, seen);
            }
            for (_, _, _, b) in catches {
                for x in b {
                    collect_local_writes_stmt(x, out, seen);
                }
            }
            for x in finally_body {
                collect_local_writes_stmt(x, out, seen);
            }
            for x in fault_body {
                collect_local_writes_stmt(x, out, seen);
            }
        }
        _ => {}
    }
}

fn collect_local_reads_stmt(s: &Stmt, out: &mut HashSet<String>) {
    match s {
        Stmt::Assign { rhs, .. } => collect_local_reads_expr(rhs, out),
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            collect_local_reads_expr(expr, out)
        }
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            collect_local_reads_expr(e, out)
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_local_reads_expr(cond, out);
            for x in then_body {
                collect_local_reads_stmt(x, out);
            }
            for x in else_body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            collect_local_reads_expr(cond, out);
            for x in body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            if let Some(i) = init {
                collect_local_reads_stmt(i, out);
            }
            collect_local_reads_expr(cond, out);
            if let Some(st) = step {
                collect_local_reads_stmt(st, out);
            }
            for x in body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            collect_local_reads_expr(iterable, out);
            for x in body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::Using { resource, body, .. } => {
            collect_local_reads_expr(resource, out);
            for x in body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::Lock { obj, body, .. } => {
            collect_local_reads_expr(obj, out);
            for x in body {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_local_reads_expr(expr, out);
            for (_, b) in cases {
                for x in b {
                    collect_local_reads_stmt(x, out);
                }
            }
            for x in default {
                collect_local_reads_stmt(x, out);
            }
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            for x in body {
                collect_local_reads_stmt(x, out);
            }
            for (_, _, _, cb) in catches {
                for x in cb {
                    collect_local_reads_stmt(x, out);
                }
            }
            for x in finally_body {
                collect_local_reads_stmt(x, out);
            }
            for x in fault_body {
                collect_local_reads_stmt(x, out);
            }
        }
        _ => {}
    }
}

fn collect_local_reads_expr(e: &Expr, out: &mut HashSet<String>) {
    match e {
        Expr::Local(_, n) => {
            out.insert(n.clone());
        }
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => collect_local_reads_expr(x, out),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            collect_local_reads_expr(a, out);
            collect_local_reads_expr(b, out);
        }
        Expr::Ternary(c, a, b) => {
            collect_local_reads_expr(c, out);
            collect_local_reads_expr(a, out);
            collect_local_reads_expr(b, out);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                collect_local_reads_expr(t, out);
            }
            for a in args {
                collect_local_reads_expr(a, out);
            }
        }
        Expr::NewObj { args, .. } => {
            for a in args {
                collect_local_reads_expr(a, out);
            }
        }
        _ => {}
    }
}

struct Printer {
    out: String,
    line: usize,
    line_addrs: Vec<(usize, u64)>,
    code_va: u64,
    declared_locals: HashSet<String>,
    local_types: HashMap<String, String>,
}

impl Printer {
    fn writeln(&mut self, text: &str, il_off: Option<u32>) {
        if let Some(off) = il_off {
            self.line_addrs.push((self.line, self.code_va + off as u64));
        }
        self.out.push_str(text);
        self.out.push('\n');
        self.line += 1;
    }

    fn indent(depth: usize) -> String {
        "    ".repeat(depth)
    }

    fn print_stmts(&mut self, stmts: &[Stmt], depth: usize) {
        let saved_declared = self.declared_locals.clone();
        let ind = Self::indent(depth);
        for (s_idx, s) in stmts.iter().enumerate() {
            match s {
                Stmt::Assign { lhs, rhs, offset } => {
                    let text = self.format_assign(lhs, rhs);
                    self.writeln(&format!("{ind}{text};"), Some(*offset));
                }
                Stmt::Expr { expr, offset } => {
                    self.writeln(&format!("{ind}{};", format_expr(expr, 0)), Some(*offset));
                }
                Stmt::Return { val: None, offset } => {
                    self.writeln(&format!("{ind}return;"), Some(*offset));
                }
                Stmt::Return {
                    val: Some(v),
                    offset,
                } => {
                    self.writeln(&format!("{ind}return {};", format_expr(v, 0)), Some(*offset));
                }
                Stmt::Throw { val: None, offset } => {
                    self.writeln(&format!("{ind}throw;"), Some(*offset));
                }
                Stmt::Throw {
                    val: Some(v),
                    offset,
                } => {
                    self.writeln(&format!("{ind}throw {};", format_expr(v, 0)), Some(*offset));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    offset,
                } => {
                    self.writeln(
                        &format!("{ind}if ({})", format_expr(cond, 0)),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(then_body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                    if !else_body.is_empty() {
                        if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
                            self.print_else_if(&else_body[0], depth);
                        } else {
                            self.writeln(&format!("{ind}else"), None);
                            self.writeln(&format!("{ind}{{"), None);
                            self.print_stmts(else_body, depth + 1);
                            self.writeln(&format!("{ind}}}"), None);
                        }
                    }
                }
                Stmt::While { cond, body, offset } => {
                    self.writeln(
                        &format!("{ind}while ({})", format_expr(cond, 0)),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::DoWhile { body, cond, offset } => {
                    self.writeln(&format!("{ind}do"), Some(*offset));
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(
                        &format!("{ind}}} while ({});", format_expr(cond, 0)),
                        Some(*offset),
                    );
                }
                Stmt::For {
                    init,
                    cond,
                    step,
                    body,
                    offset,
                } => {
                    let init_s = match init.as_deref() {
                        Some(Stmt::Assign { lhs, rhs, .. }) => self.format_assign(lhs, rhs),
                        _ => String::new(),
                    };
                    let step_s = match step.as_deref() {
                        Some(Stmt::Assign { lhs, rhs, .. }) => self.format_assign(lhs, rhs),
                        Some(Stmt::Expr { expr, .. }) => format_expr(expr, 0),
                        _ => String::new(),
                    };
                    self.writeln(
                        &format!("{ind}for ({init_s}; {}; {step_s})", format_expr(cond, 0)),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::ForEach {
                    var_ty,
                    var_name,
                    iterable,
                    body,
                    offset,
                } => {
                    self.declared_locals.insert(var_name.clone());
                    self.writeln(
                        &format!(
                            "{ind}foreach ({var_ty} {var_name} in {})",
                            format_expr(iterable, 0)
                        ),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::Using {
                    var_decl,
                    resource,
                    body,
                    offset,
                } => {
                    let head = match var_decl {
                        Some((ty, name)) => {
                            self.declared_locals.insert(name.clone());
                            format!("{ty} {name} = {}", format_expr(resource, 0))
                        }
                        None => format_expr(resource, 0),
                    };
                    self.writeln(&format!("{ind}using ({head})"), Some(*offset));
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::Lock { obj, body, offset } => {
                    self.writeln(
                        &format!("{ind}lock ({})", format_expr(obj, 0)),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::Switch {
                    expr,
                    cases,
                    default,
                    offset,
                } => {
                    self.writeln(
                        &format!("{ind}switch ({})", format_expr(expr, 0)),
                        Some(*offset),
                    );
                    self.writeln(&format!("{ind}{{"), None);
                    let cind = Self::indent(depth + 1);
                    for (labels, body) in cases {
                        for l in labels {
                            self.writeln(&format!("{cind}case {l}:"), None);
                        }
                        self.print_stmts(body, depth + 2);
                        if !ends_with_terminator(body) {
                            self.writeln(&format!("{}break;", Self::indent(depth + 2)), None);
                        }
                    }
                    if !default.is_empty() {
                        self.writeln(&format!("{cind}default:"), None);
                        self.print_stmts(default, depth + 2);
                        if !ends_with_terminator(default) {
                            self.writeln(&format!("{}break;", Self::indent(depth + 2)), None);
                        }
                    }
                    self.writeln(&format!("{ind}}}"), None);
                }
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    fault_body,
                    offset,
                } => {
                    self.writeln(&format!("{ind}try"), Some(*offset));
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                    for (ty, var, filter, cbody) in catches {
                        let base = if ty == "object" || ty == "System.Object" {
                            let used_var = var
                                .as_deref()
                                .is_some_and(|v| stmts_mention_temp_or_var(cbody, v));
                            if filter.is_none() && !used_var {
                                "catch".to_string()
                            } else if let Some(v) = var {
                                format!("catch (Exception {v})")
                            } else {
                                "catch (Exception)".to_string()
                            }
                        } else {
                            match var {
                                Some(v) => format!("catch ({ty} {v})"),
                                None => format!("catch ({ty})"),
                            }
                        };
                        let head = match filter {
                            Some(cond) => format!("{base} when ({})", format_expr(cond, 0)),
                            None => base,
                        };
                        self.writeln(&format!("{ind}{head}"), None);
                        self.writeln(&format!("{ind}{{"), None);
                        self.print_stmts(cbody, depth + 1);
                        self.writeln(&format!("{ind}}}"), None);
                    }
                    if !finally_body.is_empty() {
                        self.writeln(&format!("{ind}finally"), None);
                        self.writeln(&format!("{ind}{{"), None);
                        self.print_stmts(finally_body, depth + 1);
                        self.writeln(&format!("{ind}}}"), None);
                    }
                    if !fault_body.is_empty() {
                        self.writeln(&format!("{ind}fault"), None);
                        self.writeln(&format!("{ind}{{"), None);
                        self.print_stmts(fault_body, depth + 1);
                        self.writeln(&format!("{ind}}}"), None);
                    }
                }
                Stmt::YieldReturn { val, offset } => {
                    self.writeln(
                        &format!("{ind}yield return {};", format_expr(val, 0)),
                        Some(*offset),
                    );
                }
                Stmt::YieldBreak { offset } => {
                    self.writeln(&format!("{ind}yield break;"), Some(*offset));
                }
                Stmt::Break { offset } => {
                    self.writeln(&format!("{ind}break;"), Some(*offset));
                }
                Stmt::Continue { offset } => {
                    self.writeln(&format!("{ind}continue;"), Some(*offset));
                }
                Stmt::Label(off) => {
                    // C# requires a statement after a label; emit an empty `;` if the label
                    // is the final item before a closing `}` (or followed only by comments).
                    let trailing = stmts[s_idx + 1..]
                        .iter()
                        .all(|next| matches!(next, Stmt::Comment(_) | Stmt::Label(_)));
                    if trailing {
                        self.writeln(&format!("IL_{off:04x}: ;"), Some(*off));
                    } else {
                        self.writeln(&format!("IL_{off:04x}:"), Some(*off));
                    }
                }
                Stmt::Goto { target, offset } => {
                    self.writeln(&format!("{ind}goto IL_{target:04x};"), Some(*offset));
                }
                Stmt::Comment(c) => {
                    self.writeln(&format!("{ind}// {c}"), None);
                }
            }
        }
        self.declared_locals = saved_declared;
    }

    fn print_else_if(&mut self, s: &Stmt, depth: usize) {
        let ind = Self::indent(depth);
        if let Stmt::If {
            cond,
            then_body,
            else_body,
            offset,
        } = s
        {
            self.writeln(
                &format!("{ind}else if ({})", format_expr(cond, 0)),
                Some(*offset),
            );
            self.writeln(&format!("{ind}{{"), None);
            self.print_stmts(then_body, depth + 1);
            self.writeln(&format!("{ind}}}"), None);
            if !else_body.is_empty() {
                if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
                    self.print_else_if(&else_body[0], depth);
                } else {
                    self.writeln(&format!("{ind}else"), None);
                    self.writeln(&format!("{ind}{{"), None);
                    self.print_stmts(else_body, depth + 1);
                    self.writeln(&format!("{ind}}}"), None);
                }
            }
        }
    }

    fn format_assign(&mut self, lhs: &Expr, rhs: &Expr) -> String {
        // Compound assignment (`x = x + 1` -> `x++`, `x = x + y` -> `x += y`)
        if let Expr::Binary(op, a, b) = rhs
            && a.as_ref() == lhs
        {
            match (op, b.as_ref()) {
                (BinOp::Add, Expr::Int(1)) => return format!("{}++", format_expr(lhs, 0)),
                (BinOp::Sub, Expr::Int(1)) => return format!("{}--", format_expr(lhs, 0)),
                (BinOp::Add, _) => {
                    return format!("{} += {}", format_expr(lhs, 0), format_expr(b, 0));
                }
                (BinOp::Sub, _) => {
                    return format!("{} -= {}", format_expr(lhs, 0), format_expr(b, 0));
                }
                _ => {}
            }
        }
        // First assignment to a local variable -> emit its type declaration.
        if let Expr::Local(_, name) = lhs
            && self.declared_locals.insert(name.clone())
        {
            let ty = self
                .local_types
                .get(name)
                .map(|s| s.as_str())
                .unwrap_or("var");
            return format!("{ty} {name} = {}", format_expr(rhs, 0));
        }
        if let Expr::Temp(name) = lhs
            && self.declared_locals.insert(name.clone())
        {
            return format!("var {name} = {}", format_expr(rhs, 0));
        }
        format!("{} = {}", format_expr(lhs, 0), format_expr(rhs, 0))
    }
}

fn ends_with_terminator(stmts: &[Stmt]) -> bool {
    matches!(
        stmts.last(),
        Some(
            Stmt::Return { .. }
                | Stmt::Throw { .. }
                | Stmt::Break { .. }
                | Stmt::Continue { .. }
                | Stmt::Goto { .. }
                | Stmt::YieldBreak { .. }
        )
    )
}

fn always_terminates(stmts: &[Stmt]) -> bool {
    match stmts.last() {
        Some(
            Stmt::Return { .. }
            | Stmt::Throw { .. }
            | Stmt::Break { .. }
            | Stmt::Continue { .. }
            | Stmt::Goto { .. }
            | Stmt::YieldBreak { .. },
        ) => true,
        Some(Stmt::If {
            then_body,
            else_body,
            ..
        }) => !else_body.is_empty() && always_terminates(then_body) && always_terminates(else_body),
        _ => false,
    }
}

fn stmts_mention_temp_or_var(stmts: &[Stmt], name: &str) -> bool {
    let target_temp = Expr::Temp(name.to_string());
    fn expr_has_name(e: &Expr, target_temp: &Expr, name: &str) -> bool {
        if e == target_temp {
            return true;
        }
        match e {
            Expr::Local(_, n) | Expr::Arg(_, n) | Expr::Raw(n) => n == name,
            Expr::Ref(x)
            | Expr::Out(x)
            | Expr::Deref(x)
            | Expr::Field(x, _)
            | Expr::ArrayLen(x)
            | Expr::Unary(_, x)
            | Expr::Cast(_, x)
            | Expr::As(x, _)
            | Expr::Is(x, _)
            | Expr::Await(x)
            | Expr::IsPattern(x, _, _)
            | Expr::NewArr { len: x, .. } => expr_has_name(x, target_temp, name),
            Expr::Index(a, b) | Expr::Binary(_, a, b) => {
                expr_has_name(a, target_temp, name) || expr_has_name(b, target_temp, name)
            }
            Expr::Ternary(c, a, b) => {
                expr_has_name(c, target_temp, name)
                    || expr_has_name(a, target_temp, name)
                    || expr_has_name(b, target_temp, name)
            }
            Expr::Call { target: t, args, .. } => {
                t.as_deref().is_some_and(|x| expr_has_name(x, target_temp, name))
                    || args.iter().any(|a| expr_has_name(a, target_temp, name))
            }
            Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
                args.iter().any(|a| expr_has_name(a, target_temp, name))
            }
            _ => false,
        }
    }
    for s in stmts {
        let hit = match s {
            Stmt::Assign { lhs, rhs, .. } => {
                expr_has_name(lhs, &target_temp, name) || expr_has_name(rhs, &target_temp, name)
            }
            Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                expr_has_name(expr, &target_temp, name)
            }
            Stmt::Return { val, .. } | Stmt::Throw { val, .. } => val
                .as_ref()
                .is_some_and(|e| expr_has_name(e, &target_temp, name)),
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                expr_has_name(cond, &target_temp, name)
                    || stmts_mention_temp_or_var(then_body, name)
                    || stmts_mention_temp_or_var(else_body, name)
            }
            Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
                expr_has_name(cond, &target_temp, name) || stmts_mention_temp_or_var(body, name)
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
                ..
            } => {
                init.as_deref()
                    .is_some_and(|st| stmts_mention_temp_or_var(std::slice::from_ref(st), name))
                    || expr_has_name(cond, &target_temp, name)
                    || step
                        .as_deref()
                        .is_some_and(|st| stmts_mention_temp_or_var(std::slice::from_ref(st), name))
                    || stmts_mention_temp_or_var(body, name)
            }
            Stmt::ForEach { iterable, body, .. } => {
                expr_has_name(iterable, &target_temp, name) || stmts_mention_temp_or_var(body, name)
            }
            Stmt::Using { resource, body, .. } => {
                expr_has_name(resource, &target_temp, name) || stmts_mention_temp_or_var(body, name)
            }
            Stmt::Lock { obj, body, .. } => {
                expr_has_name(obj, &target_temp, name) || stmts_mention_temp_or_var(body, name)
            }
            Stmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                expr_has_name(expr, &target_temp, name)
                    || cases.iter().any(|(_, b)| stmts_mention_temp_or_var(b, name))
                    || stmts_mention_temp_or_var(default, name)
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                stmts_mention_temp_or_var(body, name)
                    || catches
                        .iter()
                        .any(|(_, _, _, b)| stmts_mention_temp_or_var(b, name))
                    || stmts_mention_temp_or_var(finally_body, name)
                    || stmts_mention_temp_or_var(fault_body, name)
            }
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

fn format_cs_char(c: char) -> String {
    match c {
        '\\' => "'\\\\'".into(),
        '\'' => "'\\''".into(),
        '\0' => "'\\0'".into(),
        '\x07' => "'\\a'".into(),
        '\x08' => "'\\b'".into(),
        '\x0c' => "'\\f'".into(),
        '\n' => "'\\n'".into(),
        '\r' => "'\\r'".into(),
        '\t' => "'\\t'".into(),
        '\x0b' => "'\\v'".into(),
        ch if ch.is_control() => format!("'\\u{:04X}'", ch as u32),
        ch => format!("'{ch}'"),
    }
}

fn format_cs_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' => out.push_str("\\0"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Convert open-generic CLR metadata names like ``List`1`` / ``Dictionary`2`` into
/// valid C# `typeof(List<>)` / `typeof(Dictionary<,>)` syntax.
fn format_typeof_name(ty: &str) -> String {
    if let Some((base, arity_s)) = ty.rsplit_once('`')
        && let Ok(arity) = arity_s.parse::<usize>()
        && arity >= 1
    {
        return format!("{base}<{}>", ",".repeat(arity - 1));
    }
    ty.to_string()
}

pub(crate) fn format_expr(e: &Expr, parent_prec: u8) -> String {
    match e {
        Expr::Int(v) => format!("{v}"),
        Expr::Float(v) => format!("{v}"),
        Expr::Bool(b) => if *b { "true" } else { "false" }.into(),
        Expr::Char(c) => format_cs_char(*c),
        Expr::Str(s) => format_cs_string(s),
        Expr::Null => "null".into(),
        Expr::This => "this".into(),
        Expr::Arg(_, n) | Expr::Local(_, n) | Expr::Temp(n) => n.clone(),
        Expr::Ref(inner) => format!("ref {}", format_expr(inner, 0)),
        Expr::Out(inner) => format!("out {}", format_expr(inner, 0)),
        Expr::Deref(inner) => format!("*{}", format_expr(inner, 14)),
        Expr::Field(obj, f) => {
            if matches!(obj.as_ref(), Expr::This) {
                format!("this.{f}")
            } else {
                format!("{}.{f}", format_expr(obj, 15))
            }
        }
        Expr::StaticField(owner, f) => {
            if owner.is_empty() {
                f.clone()
            } else {
                format!("{owner}.{f}")
            }
        }
        Expr::Index(arr, idx) => format!("{}[{}]", format_expr(arr, 15), format_expr(idx, 0)),
        Expr::ArrayLen(arr) => format!("{}.Length", format_expr(arr, 15)),
        Expr::Binary(op, a, b) => {
            let p = op.prec();
            let s = format!(
                "{} {} {}",
                format_expr(a, p),
                op.symbol(),
                format_expr(b, p + 1)
            );
            if p < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::Unary(op, inner) => {
            let sym = match op {
                UnOp::Neg => "-",
                UnOp::BitNot => "~",
                UnOp::LogNot => "!",
            };
            let s = format!("{sym}{}", format_expr(inner, 13));
            if 13 < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::Cast(ty, inner) => {
            let s = format!("({ty}){}", format_expr(inner, 13));
            if 13 < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::As(inner, ty) => {
            let s = format!("{} as {ty}", format_expr(inner, 9));
            if 9 < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::Is(inner, ty) => {
            let s = format!("{} is {ty}", format_expr(inner, 9));
            if 9 < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::Call {
            target,
            owner,
            name,
            generic_args,
            args,
            is_static,
        } => {
            let g = if generic_args.is_empty() {
                String::new()
            } else {
                format!("<{}>", generic_args.join(", "))
            };
            let arg_str: Vec<String> = args.iter().map(|a| format_expr(a, 0)).collect();
            if !*is_static
                && let Some(t) = target
                && name == "Invoke"
                && (owner.starts_with("Func")
                    || owner.starts_with("Action")
                    || owner.starts_with("Predicate")
                    || owner.starts_with("Comparison")
                    || owner.starts_with("Converter"))
            {
                if matches!(t.as_ref(), Expr::Lambda { .. }) {
                    return format!("(({owner})({}))({})", format_expr(t, 0), arg_str.join(", "));
                }
                return format!("{}({})", format_expr(t, 15), arg_str.join(", "));
            }
            if *is_static
                && owner == "Enumerable"
                && !args.is_empty()
                && matches!(
                    name.as_str(),
                    "Where"
                        | "Select"
                        | "SelectMany"
                        | "Sum"
                        | "Count"
                        | "Any"
                        | "All"
                        | "First"
                        | "FirstOrDefault"
                        | "Single"
                        | "SingleOrDefault"
                        | "ToArray"
                        | "ToList"
                        | "OrderBy"
                        | "OrderByDescending"
                        | "Distinct"
                        | "Take"
                        | "Skip"
                )
            {
                let seq = format_expr(&args[0], 15);
                let rest: Vec<String> = args[1..].iter().map(|a| format_expr(a, 0)).collect();
                return format!("{seq}.{name}({})", rest.join(", "));
            }
            let recv = if *is_static {
                if owner.is_empty() {
                    String::new()
                } else {
                    format!("{owner}.")
                }
            } else if let Some(t) = target {
                format!("{}.", format_expr(t, 15))
            } else {
                String::new()
            };
            format!("{recv}{name}{g}({})", arg_str.join(", "))
        }
        Expr::NewObj { ty, args } => {
            let arg_str: Vec<String> = args.iter().map(|a| format_expr(a, 0)).collect();
            format!("new {ty}({})", arg_str.join(", "))
        }
        Expr::NewArr { elem_ty, len } => {
            let l = format_expr(len, 0);
            if let Some(pos) = elem_ty.find('[') {
                format!("new {}[{l}]{}", &elem_ty[..pos], &elem_ty[pos..])
            } else {
                format!("new {elem_ty}[{l}]")
            }
        }
        Expr::ArrayInit { elem_ty, elems } => {
            let es: Vec<String> = elems.iter().map(|x| format_expr(x, 0)).collect();
            format!("new {elem_ty}[] {{ {} }}", es.join(", "))
        }
        Expr::ObjInit { ty, args, inits } => {
            let arg_str = if args.is_empty() {
                String::new()
            } else {
                let a: Vec<String> = args.iter().map(|x| format_expr(x, 0)).collect();
                format!("({})", a.join(", "))
            };
            let props: Vec<String> = inits
                .iter()
                .map(|(k, v)| format!("{k} = {}", format_expr(v, 0)))
                .collect();
            format!("new {ty}{arg_str} {{ {} }}", props.join(", "))
        }
        Expr::CollInit { ty, args, elems } => {
            let arg_str = if args.is_empty() {
                String::new()
            } else {
                let a: Vec<String> = args.iter().map(|x| format_expr(x, 0)).collect();
                format!("({})", a.join(", "))
            };
            let es: Vec<String> = elems.iter().map(|x| format_expr(x, 0)).collect();
            format!("new {ty}{arg_str} {{ {} }}", es.join(", "))
        }
        Expr::NullCond(obj, prop) => format!("{}?.{prop}", format_expr(obj, 15)),
        Expr::NullCondCall {
            target,
            name,
            generic_args,
            args,
        } => {
            let g = if generic_args.is_empty() {
                String::new()
            } else {
                format!("<{}>", generic_args.join(", "))
            };
            let a: Vec<String> = args.iter().map(|x| format_expr(x, 0)).collect();
            format!("{}?.{name}{g}({})", format_expr(target, 15), a.join(", "))
        }
        Expr::IsPattern(expr, ty, var) => {
            let s = format!("{} is {ty} {var}", format_expr(expr, 9));
            if 9 < parent_prec { format!("({s})") } else { s }
        }
        Expr::Interpolated(parts) => {
            let mut s = String::from("$\"");
            for part in parts {
                match part {
                    InterpPart::Literal(lit) => {
                        for ch in lit.chars() {
                            match ch {
                                '"' => s.push_str("\\\""),
                                '\\' => s.push_str("\\\\"),
                                '\n' => s.push_str("\\n"),
                                '\r' => s.push_str("\\r"),
                                '\t' => s.push_str("\\t"),
                                '{' => s.push_str("{{"),
                                '}' => s.push_str("}}"),
                                c => s.push(c),
                            }
                        }
                    }
                    InterpPart::Expr(ex) => {
                        let _ = write!(s, "{{{}}}", format_expr(ex, 0));
                    }
                    InterpPart::Formatted(ex, fmt) => {
                        let _ = write!(s, "{{{}:{fmt}}}", format_expr(ex, 0));
                    }
                }
            }
            s.push('"');
            s
        }
        Expr::FieldToken(tok) => format!("fieldof(0x{:08x})", tok.0),
        Expr::TypeOf(ty) => format!("typeof({})", format_typeof_name(ty)),
        Expr::SizeOf(ty) => format!("sizeof({ty})"),
        Expr::Default(ty) => format!("default({ty})"),
        Expr::Ternary(c, a, b) => {
            let s = format!(
                "{} ? {} : {}",
                format_expr(c, 2),
                format_expr(a, 2),
                format_expr(b, 2)
            );
            if 1 < parent_prec {
                format!("({s})")
            } else {
                s
            }
        }
        Expr::Await(inner) => format!("await {}", format_expr(inner, 13)),
        Expr::Delegate {
            target,
            method_name,
            ..
        } => match target {
            Some(t) => format!("{}.{method_name}", format_expr(t, 15)),
            None => method_name.clone(),
        },
        Expr::Lambda { params, expr, body } => {
            let p = if params.len() == 1 {
                params[0].clone()
            } else {
                format!("({})", params.join(", "))
            };
            if let Some(e) = expr {
                format!("{p} => {}", format_expr(e, 0))
            } else {
                let mut b_str = String::new();
                for st in body {
                    if let Stmt::Return { val: Some(v), .. } = st {
                        let _ = write!(b_str, " return {};", format_expr(v, 0));
                    } else if let Stmt::Expr { expr, .. } = st {
                        let _ = write!(b_str, " {};", format_expr(expr, 0));
                    }
                }
                format!("{p} => {{{b_str} }}")
            }
        }
        Expr::Raw(s) => s.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jagged_array_linq_out_and_backing_field_formatting() {
        assert_eq!(clean_backing_field("<Name>k__BackingField"), "Name");
        assert_eq!(clean_backing_field("_value"), "_value");

        let jagged = Expr::NewArr {
            elem_ty: "int[]".into(),
            len: Box::new(Expr::Int(2)),
        };
        assert_eq!(format_expr(&jagged, 0), "new int[2][]");

        let out_arg = Expr::Out(Box::new(Expr::Local(0, "v0".into())));
        assert_eq!(format_expr(&out_arg, 0), "out v0");

        let linq = Expr::Call {
            target: None,
            owner: "Enumerable".into(),
            name: "Where".into(),
            generic_args: vec!["int".into()],
            args: vec![
                Expr::Arg(0, "nums".into()),
                Expr::Lambda {
                    params: vec!["x".into()],
                    body: Vec::new(),
                    expr: Some(Box::new(Expr::Binary(
                        BinOp::Gt,
                        Box::new(Expr::Temp("x".into())),
                        Box::new(Expr::Int(2)),
                    ))),
                },
            ],
            is_static: true,
        };
        assert_eq!(format_expr(&linq, 0), "nums.Where(x => x > 2)");

        let invoke = Expr::Call {
            target: Some(Box::new(Expr::Arg(1, "fn".into()))),
            owner: "Func<int, int>".into(),
            name: "Invoke".into(),
            generic_args: Vec::new(),
            args: vec![Expr::Arg(0, "x".into())],
            is_static: false,
        };
        assert_eq!(format_expr(&invoke, 0), "fn(x)");
    }

    #[test]
    fn stale_local_spill_preserves_pre_overwrite_value() {
        let v0 = Expr::Local(0, "v0".into());
        let mut stack = vec![
            Expr::Call {
                target: Some(Box::new(v0.clone())),
                owner: "int".into(),
                name: "ToString".into(),
                generic_args: Vec::new(),
                args: Vec::new(),
                is_static: false,
            },
            Expr::Str(",".into()),
        ];
        let mut stmts = Vec::new();
        let mut counter = 0u32;
        spill_stack_referencing(&mut stack, &mut stmts, &v0, &mut counter, 0x10);
        assert_eq!(stmts.len(), 1);
        assert_eq!(stack[0], Expr::Temp("t0".into()));
        assert_eq!(stack[1], Expr::Str(",".into()));
    }

    #[test]
    fn printer_scopes_declared_locals_across_sibling_branches() {
        let stmts = vec![Stmt::If {
            cond: Expr::Arg(0, "flag".into()),
            then_body: vec![Stmt::Assign {
                lhs: Expr::Local(1, "v1".into()),
                rhs: Expr::Int(1),
                offset: 0,
            }],
            else_body: vec![Stmt::Assign {
                lhs: Expr::Local(1, "v1".into()),
                rhs: Expr::Int(2),
                offset: 4,
            }],
            offset: 0,
        }];
        let rendered = render_method(
            "void Test(bool flag)",
            &stmts,
            &["v0".into(), "v1".into()],
            &["int".into(), "int".into()],
            0,
        );
        assert!(
            rendered.code.contains("int v1 = 1;"),
            "then branch should declare v1:\n{}",
            rendered.code
        );
        assert!(
            rendered.code.contains("int v1 = 2;"),
            "else branch should also declare v1 (not leak from then):\n{}",
            rendered.code
        );
    }

    #[test]
    fn prune_unused_labels_keeps_only_goto_targets() {
        let mut stmts = vec![
            Stmt::Label(0x00),
            Stmt::Goto {
                target: 0x10,
                offset: 0x02,
            },
            Stmt::Label(0x08),
            Stmt::Label(0x10),
            Stmt::Return {
                val: None,
                offset: 0x10,
            },
        ];
        prune_unused_labels(&mut stmts);
        assert!(stmts.contains(&Stmt::Label(0x10)));
        assert!(!stmts.contains(&Stmt::Label(0x00)));
        assert!(!stmts.contains(&Stmt::Label(0x08)));
    }
}
