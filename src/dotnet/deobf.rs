//! Static `.NET` deobfuscation passes (no execution, 100% static):
//! - Obfuscator fingerprinting (ConfuserEx, Dotfuscator, SmartAssembly, Babel, etc.)
//! - Unprintable / keyword identifier sanitization
//! - Constant folding & opaque-predicate dead-branch elimination
//! - Proxy-call forwarding inlining (`ref proxy` wrappers)
//! - Switch-dispatcher control-flow unflattening (`while (...) { switch (state) { ... } }`)
//! - Static string decryption folding (`Convert.FromBase64String` + pure XOR/add decryptors)

use std::collections::{HashMap, HashSet};

use crate::model::Obj;

use super::cil::{self, Operand};
use super::decompile::{BinOp, Expr, Stmt, UnOp};
use super::{Assembly, MD_STATIC, MethodDef, TBL_METHOD_DEF, Token};

/// Fingerprint common `.NET` obfuscators/protectors from metadata.
pub fn detect_obfuscators(asm: &Assembly) -> Vec<String> {
    let mut found = Vec::new();
    let mut add = |label: &str| {
        if !found.iter().any(|x| x == label) {
            found.push(label.to_string());
        }
    };

    for ca in &asm.custom_attrs {
        let (owner, _) = {
            let (o, _, _, _) = asm.resolve_method_token(ca.ctor);
            (o, ())
        };
        let low = owner.to_ascii_lowercase();
        if low.contains("confusedby") || low.contains("confuser") {
            add("ConfuserEx");
        } else if low.contains("dotfuscator") {
            add("Dotfuscator");
        } else if low.contains("poweredby") || low.contains("smartassembly") {
            add("SmartAssembly");
        } else if low.contains("babel") {
            add("Babel Obfuscator");
        } else if low.contains("xenocode") {
            add("Xenocode");
        } else if low.contains("cryptoobfuscator") {
            add("Crypto Obfuscator");
        } else if low.contains("eazfuscator") {
            add("Eazfuscator.NET");
        } else if low.contains("armdot") {
            add("ArmDot");
        } else if low.contains("reactor") {
            add(".NET Reactor");
        }
    }

    // Count unprintable / obfuscated identifiers across TypeDefs & MethodDefs.
    let mut weird = 0usize;
    for td in &asm.type_defs {
        if is_obfuscated_ident(&td.name) {
            weird += 1;
        }
    }
    for m in &asm.methods {
        if is_obfuscated_ident(&m.name) {
            weird += 1;
        }
    }
    if weird >= 3 {
        add("symbol renaming (obfuscated identifiers)");
    }

    found
}

/// True when an identifier contains control chars, non-ASCII invisible glyphs,
/// or invalid characters (excluding standard compiler-generated names like
/// `<Module>`, `.ctor`, `.cctor`, `<Name>d__1`, `<Method>b__0`, `<Prop>k__BackingField`).
pub fn is_obfuscated_ident(name: &str) -> bool {
    if name.is_empty()
        || name == "<Module>"
        || name == ".ctor"
        || name == ".cctor"
        || name.contains(">d__")
        || name.contains(">b__")
        || name.contains(">k__")
        || name.contains(">c__")
        || name.starts_with("<>")
        || name == "<Clone>$"
        || name == "<PrivateImplementationDetails>"
    {
        return false;
    }
    name.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{FEFF}' | '\u{00AD}'
            )
            || (!c.is_ascii() && !c.is_alphabetic())
    })
}

/// Sanitize an obfuscated identifier into a valid, deterministic C# name.
pub fn sanitize_ident(name: &str, prefix: &str, tok: Token) -> String {
    if is_obfuscated_ident(name) {
        return format!("{prefix}_{:08x}", tok.0);
    }
    if is_cs_keyword(name) {
        return format!("@{name}");
    }
    name.to_string()
}

fn is_cs_keyword(s: &str) -> bool {
    matches!(
        s,
        "abstract"
            | "as"
            | "base"
            | "bool"
            | "break"
            | "byte"
            | "case"
            | "catch"
            | "char"
            | "checked"
            | "class"
            | "const"
            | "continue"
            | "decimal"
            | "default"
            | "delegate"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "event"
            | "explicit"
            | "extern"
            | "false"
            | "finally"
            | "fixed"
            | "float"
            | "for"
            | "foreach"
            | "goto"
            | "if"
            | "implicit"
            | "in"
            | "int"
            | "interface"
            | "internal"
            | "is"
            | "lock"
            | "long"
            | "namespace"
            | "new"
            | "null"
            | "object"
            | "operator"
            | "out"
            | "override"
            | "params"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "ref"
            | "return"
            | "sbyte"
            | "sealed"
            | "short"
            | "sizeof"
            | "stackalloc"
            | "static"
            | "string"
            | "struct"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "uint"
            | "ulong"
            | "unchecked"
            | "unsafe"
            | "ushort"
            | "using"
            | "virtual"
            | "void"
            | "volatile"
            | "while"
    )
}

/// Run all static deobfuscation passes on a lifted & structured statement list.
pub(crate) fn deobfuscate_stmts(obj: &Obj, asm: &Assembly, stmts: &mut Vec<Stmt>) {
    // 1. Fold constant arithmetic/bitwise expressions & Base64/XOR string decryptors.
    fold_block(obj, asm, stmts);
    // 2. Unflatten switch-based control-flow flattening loops (`state = K; while (...) { switch (state) ... }`).
    unflatten_block(stmts);
    // 3. Fold again after unflattening to clean up any exposed opaque predicates.
    fold_block(obj, asm, stmts);
    // 4. Inline single-use `dupN` temporaries and remove dead pure array initializers.
    cleanup_dup_and_dead_arrays(stmts);
}

// ---------------------------------------------------------------------------
// 1. Constant folding, opaque predicate removal & static string decryption
// ---------------------------------------------------------------------------

fn fold_block(obj: &Obj, asm: &Assembly, stmts: &mut Vec<Stmt>) {
    let mut const_arrays: HashMap<String, Vec<Expr>> = HashMap::new();
    let mut i = 0;
    while i < stmts.len() {
        match &mut stmts[i] {
            Stmt::Assign { lhs, rhs, .. } => {
                fold_expr(obj, asm, lhs, &const_arrays);
                fold_expr(obj, asm, rhs, &const_arrays);
                if let Expr::Local(_, n) | Expr::Temp(n) = lhs {
                    match rhs {
                        Expr::ArrayInit { elems, .. } => {
                            const_arrays.insert(n.clone(), elems.clone());
                        }
                        Expr::Local(_, src) | Expr::Temp(src) => {
                            if let Some(elems) = const_arrays.get(src).cloned() {
                                const_arrays.insert(n.clone(), elems);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                fold_expr(obj, asm, expr, &const_arrays);
            }
            Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
                fold_expr(obj, asm, e, &const_arrays);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                fold_expr(obj, asm, cond, &const_arrays);
                fold_block(obj, asm, then_body);
                fold_block(obj, asm, else_body);
                // Eliminate opaque predicates: `if (true) { A } else { B }` -> `A`
                match cond {
                    Expr::Bool(true) | Expr::Int(1) => {
                        let body = std::mem::take(then_body);
                        stmts.splice(i..=i, body);
                        continue;
                    }
                    Expr::Bool(false) | Expr::Int(0) => {
                        let body = std::mem::take(else_body);
                        stmts.splice(i..=i, body);
                        continue;
                    }
                    _ => {}
                }
            }
            Stmt::While { cond, body, .. } => {
                fold_expr(obj, asm, cond, &const_arrays);
                fold_block(obj, asm, body);
                if matches!(cond, Expr::Bool(false) | Expr::Int(0)) {
                    stmts.remove(i);
                    continue;
                }
            }
            Stmt::DoWhile { body, cond, .. } => {
                fold_expr(obj, asm, cond, &const_arrays);
                fold_block(obj, asm, body);
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
                ..
            } => {
                if let Some(st) = init {
                    fold_single_stmt(obj, asm, st.as_mut(), &const_arrays);
                }
                fold_expr(obj, asm, cond, &const_arrays);
                if let Some(st) = step {
                    fold_single_stmt(obj, asm, st.as_mut(), &const_arrays);
                }
                fold_block(obj, asm, body);
            }
            Stmt::ForEach { iterable, body, .. } => {
                fold_expr(obj, asm, iterable, &const_arrays);
                fold_block(obj, asm, body);
            }
            Stmt::Using { resource, body, .. } => {
                fold_expr(obj, asm, resource, &const_arrays);
                fold_block(obj, asm, body);
            }
            Stmt::Lock { obj: lo, body, .. } => {
                fold_expr(obj, asm, lo, &const_arrays);
                fold_block(obj, asm, body);
            }
            Stmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                fold_expr(obj, asm, expr, &const_arrays);
                for (_, b) in cases {
                    fold_block(obj, asm, b);
                }
                fold_block(obj, asm, default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                fold_block(obj, asm, body);
                for (_, _, flt, b) in catches {
                    if let Some(fe) = flt {
                        fold_expr(obj, asm, fe, &const_arrays);
                    }
                    fold_block(obj, asm, b);
                }
                fold_block(obj, asm, finally_body);
                fold_block(obj, asm, fault_body);
            }
            _ => {}
        }
        i += 1;
    }
}

fn fold_single_stmt(
    obj: &Obj,
    asm: &Assembly,
    s: &mut Stmt,
    const_arrays: &HashMap<String, Vec<Expr>>,
) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            fold_expr(obj, asm, lhs, const_arrays);
            fold_expr(obj, asm, rhs, const_arrays);
        }
        Stmt::Expr { expr, .. } => fold_expr(obj, asm, expr, const_arrays),
        _ => {}
    }
}

fn fold_expr(
    obj: &Obj,
    asm: &Assembly,
    e: &mut Expr,
    const_arrays: &HashMap<String, Vec<Expr>>,
) {
    // Bottom-up recursion.
    match e {
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) | Expr::NullCond(x, _)
        | Expr::IsPattern(x, _, _) => fold_expr(obj, asm, x, const_arrays),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            fold_expr(obj, asm, a, const_arrays);
            fold_expr(obj, asm, b, const_arrays);
        }
        Expr::Ternary(c, a, b) => {
            fold_expr(obj, asm, c, const_arrays);
            fold_expr(obj, asm, a, const_arrays);
            fold_expr(obj, asm, b, const_arrays);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                fold_expr(obj, asm, t, const_arrays);
            }
            for a in args {
                fold_expr(obj, asm, a, const_arrays);
            }
        }
        Expr::NullCondCall { target, args, .. } => {
            fold_expr(obj, asm, target, const_arrays);
            for a in args {
                fold_expr(obj, asm, a, const_arrays);
            }
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            for a in args {
                fold_expr(obj, asm, a, const_arrays);
            }
        }
        Expr::ObjInit { args, inits, .. } => {
            for a in args {
                fold_expr(obj, asm, a, const_arrays);
            }
            for (_, v) in inits {
                fold_expr(obj, asm, v, const_arrays);
            }
        }
        Expr::CollInit { args, elems, .. } => {
            for a in args {
                fold_expr(obj, asm, a, const_arrays);
            }
            for el in elems {
                fold_expr(obj, asm, el, const_arrays);
            }
        }
        _ => {}
    }

    // Unary constant folding
    if let Expr::Unary(op, inner) = e {
        match (op, inner.as_ref()) {
            (UnOp::Neg, Expr::Int(v)) => {
                *e = Expr::Int(v.wrapping_neg());
                return;
            }
            (UnOp::BitNot, Expr::Int(v)) => {
                *e = Expr::Int(!v);
                return;
            }
            (UnOp::LogNot, Expr::Bool(b)) => {
                *e = Expr::Bool(!b);
                return;
            }
            (UnOp::LogNot, Expr::Int(v)) => {
                *e = Expr::Bool(*v == 0);
                return;
            }
            _ => {}
        }
    }

    // Binary constant folding & algebraic identities (`x ^ x == 0`, `x + 0 == x`, etc.)
    if let Expr::Binary(op, a, b) = e {
        if let (Expr::Int(x), Expr::Int(y)) = (a.as_ref(), b.as_ref()) {
            let folded = match op {
                BinOp::Add => Some(Expr::Int(x.wrapping_add(*y))),
                BinOp::Sub => Some(Expr::Int(x.wrapping_sub(*y))),
                BinOp::Mul => Some(Expr::Int(x.wrapping_mul(*y))),
                BinOp::Div if *y != 0 => Some(Expr::Int(x.wrapping_div(*y))),
                BinOp::Rem if *y != 0 => Some(Expr::Int(x.wrapping_rem(*y))),
                BinOp::BitAnd => Some(Expr::Int(x & y)),
                BinOp::BitOr => Some(Expr::Int(x | y)),
                BinOp::BitXor => Some(Expr::Int(x ^ y)),
                BinOp::Shl => Some(Expr::Int(x.wrapping_shl(*y as u32))),
                BinOp::Shr => Some(Expr::Int(x.wrapping_shr(*y as u32))),
                BinOp::Eq => Some(Expr::Bool(x == y)),
                BinOp::Ne => Some(Expr::Bool(x != y)),
                BinOp::Lt => Some(Expr::Bool(x < y)),
                BinOp::Le => Some(Expr::Bool(x <= y)),
                BinOp::Gt => Some(Expr::Bool(x > y)),
                BinOp::Ge => Some(Expr::Bool(x >= y)),
                _ => None,
            };
            if let Some(f) = folded {
                *e = f;
                return;
            }
        }
        if a == b {
            match op {
                BinOp::BitXor | BinOp::Sub => {
                    *e = Expr::Int(0);
                    return;
                }
                BinOp::Eq | BinOp::Le | BinOp::Ge => {
                    *e = Expr::Bool(true);
                    return;
                }
                BinOp::Ne | BinOp::Lt | BinOp::Gt => {
                    *e = Expr::Bool(false);
                    return;
                }
                _ => {}
            }
        }
        if matches!(b.as_ref(), Expr::Int(0))
            && matches!(op, BinOp::Add | BinOp::Sub | BinOp::BitXor | BinOp::BitOr)
        {
            *e = (**a).clone();
            return;
        }
    }

    // Ternary with constant condition
    if let Expr::Ternary(c, t, f) = e {
        if matches!(c.as_ref(), Expr::Bool(true) | Expr::Int(1)) {
            *e = (**t).clone();
            return;
        }
        if matches!(c.as_ref(), Expr::Bool(false) | Expr::Int(0)) {
            *e = (**f).clone();
            return;
        }
    }

    // Constant `sizeof(primitive)` folding (ConfuserEx constant mutation).
    if let Expr::SizeOf(ty) = e {
        let sz = match ty.as_str() {
            "bool" | "byte" | "sbyte" => Some(1i64),
            "short" | "ushort" | "char" => Some(2),
            "int" | "uint" | "float" => Some(4),
            "long" | "ulong" | "double" => Some(8),
            "decimal" => Some(16),
            _ => None,
        };
        if let Some(n) = sz {
            *e = Expr::Int(n);
            return;
        }
    }

    // Static Base64 string decryption:
    // `Encoding.UTF8.GetString(Convert.FromBase64String("..."))`
    // `Encoding.ASCII.GetString(Convert.FromBase64String("..."))`
    // `Encoding.Unicode.GetString(Convert.FromBase64String("..."))`
    if let Expr::Call {
        target: Some(recv),
        name,
        args,
        ..
    } = e
        && name == "GetString"
        && args.len() == 1
        && let Expr::Call {
            owner: c_owner,
            name: c_name,
            args: c_args,
            ..
        } = &args[0]
        && (c_owner == "Convert" || c_owner.ends_with(".Convert"))
        && c_name == "FromBase64String"
        && c_args.len() == 1
        && let Expr::Str(b64) = &c_args[0]
        && let Some(raw) = decode_base64(b64)
    {
        let enc_kind = match recv.as_ref() {
            Expr::StaticField(_, f) | Expr::Field(_, f) => f.as_str(),
            _ => "",
        };
        if matches!(enc_kind, "UTF8" | "ASCII") {
            if let Ok(s) = String::from_utf8(raw) {
                *e = Expr::Str(s);
                return;
            }
        } else if enc_kind == "Unicode" {
            let u16s: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            *e = Expr::Str(String::from_utf16_lossy(&u16s));
            return;
        }
    }

    // Static pure CIL string decryptor call (XOR, position-dependent, FieldRVA byte[] table,
    // Base64, string.Intern, etc.) evaluated via a bounded, 100% static CIL micro-VM.
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && !args.is_empty()
        && args.len() <= 4
        && let Some(callee) = find_static_method(asm, owner, name)
        && callee.signature.ret == super::sig::TypeSig::String
        && callee.signature.params.len() == args.len()
        && let Some((eval_args, init_heap)) = extract_const_cil_args(args, const_arrays)
        && let Some(decrypted) = eval_static_string_method(obj, asm, callee, &eval_args, init_heap)
    {
        *e = Expr::Str(decrypted);
    }
}

fn find_static_method<'a>(asm: &'a Assembly, owner: &str, name: &str) -> Option<&'a MethodDef> {
    asm.methods.iter().find(|m| {
        (m.flags & MD_STATIC) != 0
            && m.name == name
            && (owner.is_empty()
                || asm.short_type_name(m.owner_type) == owner
                || asm.full_type_name(m.owner_type) == owner)
    })
}

/// Heap-allocated array in the static CIL micro-evaluator.
#[derive(Clone, Debug)]
enum CilArr {
    Bytes(Vec<u8>),
    Chars(Vec<u16>),
    Ints(Vec<i32>),
}

/// Values in the bounded static CIL micro-evaluator for pure string decryptors.
#[derive(Clone, Debug)]
enum CilVal {
    Int(i64),
    Str(String),
    Arr(usize),
    Encoding(&'static str),
    Null,
}

impl CilVal {
    fn as_i64(&self) -> Option<i64> {
        match self {
            CilVal::Int(v) => Some(*v),
            _ => None,
        }
    }
}

fn extract_const_cil_args(
    args: &[Expr],
    const_arrays: &HashMap<String, Vec<Expr>>,
) -> Option<(Vec<CilVal>, Vec<CilArr>)> {
    let mut out = Vec::with_capacity(args.len());
    let mut heap = Vec::new();
    for a in args {
        match a {
            Expr::Int(v) => out.push(CilVal::Int(*v)),
            Expr::Char(c) => out.push(CilVal::Int(*c as i64)),
            Expr::Bool(b) => out.push(CilVal::Int(i64::from(*b))),
            Expr::Str(s) => out.push(CilVal::Str(s.clone())),
            Expr::ArrayInit { elem_ty, elems } => {
                let id = heap.len();
                heap.push(exprs_to_cil_array(elem_ty, elems)?);
                out.push(CilVal::Arr(id));
            }
            Expr::Local(_, n) | Expr::Temp(n) => {
                let elems = const_arrays.get(n)?;
                let id = heap.len();
                heap.push(exprs_to_cil_array("byte", elems)?);
                out.push(CilVal::Arr(id));
            }
            _ => return None,
        }
    }
    Some((out, heap))
}

fn exprs_to_cil_array(elem_ty: &str, elems: &[Expr]) -> Option<CilArr> {
    if elem_ty == "char" {
        let mut v = Vec::with_capacity(elems.len());
        for el in elems {
            match el {
                Expr::Int(x) => v.push(*x as u16),
                Expr::Char(c) => v.push(*c as u16),
                _ => return None,
            }
        }
        Some(CilArr::Chars(v))
    } else if elem_ty == "int" {
        let mut v = Vec::with_capacity(elems.len());
        for el in elems {
            match el {
                Expr::Int(x) => v.push(*x as i32),
                _ => return None,
            }
        }
        Some(CilArr::Ints(v))
    } else {
        let mut v = Vec::with_capacity(elems.len());
        for el in elems {
            match el {
                Expr::Int(x) => v.push(*x as u8),
                _ => return None,
            }
        }
        Some(CilArr::Bytes(v))
    }
}

/// Look up a static `byte[]` field initialized in the declaring type's `.cctor` via
/// `RuntimeHelpers.InitializeArray` (`FieldRVA`).
fn load_static_byte_array(obj: &Obj, asm: &Assembly, field_tok: Token) -> Option<Vec<u8>> {
    let f = asm.field_def(field_tok)?;
    let cctor = asm
        .methods
        .iter()
        .find(|m| m.owner_type == f.owner_type && m.name == ".cctor")?;
    let body = cil::parse_method_body(obj, asm, cctor)?;
    let ins = &body.instrs;
    for i in 0..ins.len() {
        if ins[i].opcode == 0x80 // stsfld
            && let Operand::Token(st_tok) = ins[i].operand
            && st_tok == field_tok
        {
            let start = i.saturating_sub(8);
            let mut rva_field: Option<Token> = None;
            let mut arr_len: Option<usize> = None;
            for k in start..i {
                if ins[k].opcode == 0xD0
                    && let Operand::Token(ft) = ins[k].operand
                {
                    rva_field = Some(ft);
                } else if ins[k].opcode == 0x8D && k > 0 {
                    arr_len = decode_ldc_i4(&ins[k - 1]).map(|n| n as usize);
                }
            }
            if let (Some(rf), Some(len)) = (rva_field, arr_len)
                && len <= 65_536
                && let Some(&rva) = asm.field_rvas.get(&rf)
                && let Some(bytes) = asm.rva_slice(obj, rva)
                && bytes.len() >= len
            {
                return Some(bytes[..len].to_vec());
            }
        }
    }
    None
}

fn decode_ldc_i4(ins: &cil::Instr) -> Option<i64> {
    match ins.opcode {
        0x15 => Some(-1),
        0x16..=0x1E => Some((ins.opcode - 0x16) as i64),
        0x1F => match ins.operand {
            Operand::I8(v) => Some(v as i64),
            _ => None,
        },
        0x20 => match ins.operand {
            Operand::I32(v) => Some(v as i64),
            _ => None,
        },
        _ => None,
    }
}

/// Pure, bounded static CIL micro-evaluator for string-decryption helper methods.
/// Never performs I/O or host execution; bails out (`None`) on any unsupported opcode or call.
fn eval_static_string_method(
    obj: &Obj,
    asm: &Assembly,
    m: &MethodDef,
    args: &[CilVal],
    mut heap: Vec<CilArr>,
) -> Option<String> {
    let body = cil::parse_method_body(obj, asm, m)?;
    if body.instrs.is_empty() || body.instrs.len() > 256 {
        return None;
    }
    let off_to_idx: HashMap<u32, usize> = body
        .instrs
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.offset, i))
        .collect();
    let mut locals: Vec<CilVal> = vec![CilVal::Int(0); body.locals.len().max(16)];
    let mut stack: Vec<CilVal> = Vec::with_capacity(16);
    let mut static_cache: HashMap<Token, usize> = HashMap::new();
    let mut pc: usize = 0;
    let mut steps: usize = 0;
    const MAX_STEPS: usize = 20_000;

    while pc < body.instrs.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return None;
        }
        let ins = &body.instrs[pc];
        pc += 1;
        match ins.opcode {
            0x00 => {}
            0x02..=0x05 => {
                let idx = (ins.opcode - 0x02) as usize;
                stack.push(args.get(idx)?.clone());
            }
            0x0E | 0xFE09 => {
                let Operand::Var(idx) = ins.operand else { return None };
                stack.push(args.get(idx as usize)?.clone());
            }
            0x06..=0x09 => {
                let idx = (ins.opcode - 0x06) as usize;
                stack.push(locals.get(idx)?.clone());
            }
            0x11 | 0xFE0C => {
                let Operand::Var(idx) = ins.operand else { return None };
                stack.push(locals.get(idx as usize)?.clone());
            }
            0x0A..=0x0D => {
                let idx = (ins.opcode - 0x0A) as usize;
                let v = stack.pop()?;
                if idx >= locals.len() {
                    locals.resize(idx + 1, CilVal::Int(0));
                }
                locals[idx] = v;
            }
            0x13 | 0xFE0E => {
                let Operand::Var(idx) = ins.operand else { return None };
                let idx = idx as usize;
                let v = stack.pop()?;
                if idx >= locals.len() {
                    locals.resize(idx + 1, CilVal::Int(0));
                }
                locals[idx] = v;
            }
            0x14 => stack.push(CilVal::Null),
            0x15..=0x20 => stack.push(CilVal::Int(decode_ldc_i4(ins)?)),
            0x21 => {
                let Operand::I64(v) = ins.operand else { return None };
                stack.push(CilVal::Int(v));
            }
            0x25 => {
                let top = stack.last()?.clone();
                stack.push(top);
            }
            0x26 => {
                stack.pop()?;
            }
            0x72 => {
                let Operand::Token(tok) = ins.operand else { return None };
                stack.push(CilVal::Str(asm.user_string(tok.0)?));
            }
            0x2A => {
                return match stack.pop()? {
                    CilVal::Str(s) => Some(s),
                    _ => None,
                };
            }
            0x2B | 0x38 => {
                let Operand::Branch(t) = ins.operand else { return None };
                pc = *off_to_idx.get(&t)?;
            }
            0x2C | 0x39 => {
                let Operand::Branch(t) = ins.operand else { return None };
                let v = stack.pop()?;
                if matches!(v, CilVal::Int(0) | CilVal::Null) {
                    pc = *off_to_idx.get(&t)?;
                }
            }
            0x2D | 0x3A => {
                let Operand::Branch(t) = ins.operand else { return None };
                let v = stack.pop()?;
                if !matches!(v, CilVal::Int(0) | CilVal::Null) {
                    pc = *off_to_idx.get(&t)?;
                }
            }
            0x2E..=0x37 | 0x3B..=0x44 => {
                let Operand::Branch(t) = ins.operand else { return None };
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                let taken = match ins.opcode {
                    0x2E | 0x3B => a == b,
                    0x2F | 0x3C => a >= b,
                    0x30 | 0x3D => a > b,
                    0x31 | 0x3E => a <= b,
                    0x32 | 0x3F => a < b,
                    0x33 | 0x40 => a != b,
                    0x34 | 0x41 => (a as u64) >= (b as u64),
                    0x35 | 0x42 => (a as u64) > (b as u64),
                    0x36 | 0x43 => (a as u64) <= (b as u64),
                    0x37 | 0x44 => (a as u64) < (b as u64),
                    _ => false,
                };
                if taken {
                    pc = *off_to_idx.get(&t)?;
                }
            }
            0x58 | 0xD6 | 0xD7 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_add(b)));
            }
            0x59 | 0xDA | 0xDB => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_sub(b)));
            }
            0x5A | 0xD8 | 0xD9 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_mul(b)));
            }
            0x5B => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                if b == 0 {
                    return None;
                }
                stack.push(CilVal::Int(a.wrapping_div(b)));
            }
            0x5D => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                if b == 0 {
                    return None;
                }
                stack.push(CilVal::Int(a.wrapping_rem(b)));
            }
            0x5F => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a & b));
            }
            0x60 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a | b));
            }
            0x61 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a ^ b));
            }
            0x62 => {
                let b = stack.pop()?.as_i64()? as u32;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_shl(b & 31)));
            }
            0x63 => {
                let b = stack.pop()?.as_i64()? as u32;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_shr(b & 31)));
            }
            0x64 => {
                let b = stack.pop()?.as_i64()? as u32;
                let a = stack.pop()?.as_i64()? as u32;
                stack.push(CilVal::Int((a >> (b & 31)) as i64));
            }
            0x65 => {
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(a.wrapping_neg()));
            }
            0x66 => {
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(!a));
            }
            0x67 | 0x82 | 0xB3 => {
                let v = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(v as i8 as i64));
            }
            0x68 | 0x83 | 0xB5 => {
                let v = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(v as i16 as i64));
            }
            0x69 | 0x84 | 0xB7 => {
                let v = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(v as i32 as i64));
            }
            0x6A | 0x85 | 0xB9 => {}
            0xD1 | 0x87 | 0xB6 => {
                let v = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(v as u16 as i64));
            }
            0xD2 | 0x86 | 0xB4 => {
                let v = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(v as u8 as i64));
            }
            0xFE01 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(i64::from(a == b)));
            }
            0xFE02 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(i64::from(a > b)));
            }
            0xFE03 => {
                let b = stack.pop()?.as_i64()? as u64;
                let a = stack.pop()?.as_i64()? as u64;
                stack.push(CilVal::Int(i64::from(a > b)));
            }
            0xFE04 => {
                let b = stack.pop()?.as_i64()?;
                let a = stack.pop()?.as_i64()?;
                stack.push(CilVal::Int(i64::from(a < b)));
            }
            0xFE05 => {
                let b = stack.pop()?.as_i64()? as u64;
                let a = stack.pop()?.as_i64()? as u64;
                stack.push(CilVal::Int(i64::from(a < b)));
            }
            // ldsfld (static byte[] table from `.cctor` FieldRVA)
            0x7E => {
                let Operand::Token(tok) = ins.operand else { return None };
                let id = if let Some(&cached) = static_cache.get(&tok) {
                    cached
                } else {
                    let b = load_static_byte_array(obj, asm, tok)?;
                    let id = heap.len();
                    heap.push(CilArr::Bytes(b));
                    static_cache.insert(tok, id);
                    id
                };
                stack.push(CilVal::Arr(id));
            }
            0x8D => {
                let Operand::Token(tok) = ins.operand else { return None };
                let len = stack.pop()?.as_i64()?;
                if !(0..=16_384).contains(&len) {
                    return None;
                }
                let ty = asm.short_type_name(tok);
                let arr = match ty.as_str() {
                    "char" => CilArr::Chars(vec![0u16; len as usize]),
                    "byte" => CilArr::Bytes(vec![0u8; len as usize]),
                    "int" => CilArr::Ints(vec![0i32; len as usize]),
                    _ => return None,
                };
                let id = heap.len();
                heap.push(arr);
                stack.push(CilVal::Arr(id));
            }
            0x8E => {
                let CilVal::Arr(id) = stack.pop()? else { return None };
                let len = match heap.get(id)? {
                    CilArr::Bytes(v) => v.len(),
                    CilArr::Chars(v) => v.len(),
                    CilArr::Ints(v) => v.len(),
                };
                stack.push(CilVal::Int(len as i64));
            }
            0x90..=0x9A => {
                let idx = stack.pop()?.as_i64()? as usize;
                let CilVal::Arr(id) = stack.pop()? else { return None };
                let val = match heap.get(id)? {
                    CilArr::Bytes(v) => *v.get(idx)? as i64,
                    CilArr::Chars(v) => *v.get(idx)? as i64,
                    CilArr::Ints(v) => *v.get(idx)? as i64,
                };
                stack.push(CilVal::Int(val));
            }
            0x9B..=0xA2 => {
                let val = stack.pop()?.as_i64()?;
                let idx = stack.pop()?.as_i64()? as usize;
                let CilVal::Arr(id) = stack.pop()? else { return None };
                match heap.get_mut(id)? {
                    CilArr::Bytes(v) => *v.get_mut(idx)? = val as u8,
                    CilArr::Chars(v) => *v.get_mut(idx)? = val as u16,
                    CilArr::Ints(v) => *v.get_mut(idx)? = val as i32,
                }
            }
            0x73 => {
                let Operand::Token(tok) = ins.operand else { return None };
                let (owner, _, msig, _) = asm.resolve_method_token(tok);
                let argc = msig.as_ref().map(|s| s.params.len()).unwrap_or(0);
                if stack.len() < argc {
                    return None;
                }
                let cargs: Vec<CilVal> = stack.drain(stack.len() - argc..).collect();
                if owner == "string" && cargs.len() == 1 {
                    let CilVal::Arr(id) = cargs[0] else { return None };
                    let CilArr::Chars(cs) = heap.get(id)? else { return None };
                    stack.push(CilVal::Str(String::from_utf16_lossy(cs)));
                } else {
                    return None;
                }
            }
            0x28 | 0x6F => {
                let Operand::Token(tok) = ins.operand else { return None };
                let (owner, name, msig, _) = asm.resolve_method_token(tok);
                let has_this = msig.as_ref().is_some_and(|s| s.has_this);
                let argc = msig.as_ref().map(|s| s.params.len()).unwrap_or(0);
                let total = argc + usize::from(has_this);
                if stack.len() < total {
                    return None;
                }
                let mut cargs: Vec<CilVal> = stack.drain(stack.len() - total..).collect();
                match (owner.as_str(), name.as_str()) {
                    ("string", "get_Length") if cargs.len() == 1 => {
                        let CilVal::Str(s) = &cargs[0] else { return None };
                        stack.push(CilVal::Int(s.encode_utf16().count() as i64));
                    }
                    ("string", "get_Chars") if cargs.len() == 2 => {
                        let CilVal::Str(s) = &cargs[0] else { return None };
                        let idx = cargs[1].as_i64()? as usize;
                        let ch = s.encode_utf16().nth(idx)?;
                        stack.push(CilVal::Int(ch as i64));
                    }
                    ("string", "Intern") if cargs.len() == 1 => {
                        stack.push(cargs.remove(0));
                    }
                    (o, "FromBase64String")
                        if (o == "Convert" || o.ends_with(".Convert")) && cargs.len() == 1 =>
                    {
                        let CilVal::Str(s) = &cargs[0] else { return None };
                        let id = heap.len();
                        heap.push(CilArr::Bytes(decode_base64(s)?));
                        stack.push(CilVal::Arr(id));
                    }
                    (o, "get_UTF8") if o == "Encoding" || o.ends_with(".Encoding") => {
                        stack.push(CilVal::Encoding("UTF8"));
                    }
                    (o, "get_ASCII") if o == "Encoding" || o.ends_with(".Encoding") => {
                        stack.push(CilVal::Encoding("ASCII"));
                    }
                    (o, "get_Unicode") if o == "Encoding" || o.ends_with(".Encoding") => {
                        stack.push(CilVal::Encoding("Unicode"));
                    }
                    (o, "GetString")
                        if (o == "Encoding" || o.ends_with(".Encoding")) && cargs.len() == 2 =>
                    {
                        let CilVal::Encoding(enc) = cargs[0] else { return None };
                        let CilVal::Arr(id) = cargs[1] else { return None };
                        let CilArr::Bytes(raw) = heap.get(id)? else { return None };
                        let s = match enc {
                            "UTF8" | "ASCII" => String::from_utf8(raw.clone()).ok()?,
                            "Unicode" => {
                                let u16s: Vec<u16> = raw
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|&c| u16::from_le_bytes(c))
                                    .collect();
                                String::from_utf16_lossy(&u16s)
                            }
                            _ => return None,
                        };
                        stack.push(CilVal::Str(s));
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    None
}

/// Standard RFC 4648 Base64 decoder (zero external crate dependency).
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let b0 = vals[i];
        let b1 = vals[i + 1];
        out.push((b0 << 2) | (b1 >> 4));
        if i + 2 < vals.len() {
            let b2 = vals[i + 2];
            out.push((b1 << 4) | (b2 >> 2));
            if i + 3 < vals.len() {
                let b3 = vals[i + 3];
                out.push((b2 << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// 2. Proxy-call forwarding resolution (at CIL lift time)
// ---------------------------------------------------------------------------

/// If `tok` points to a tiny static forwarding wrapper (`ldarg.0 .. ldarg.N; call/callvirt/newobj Target; ret`),
/// return `(resolved_token, is_newobj)`.
pub(crate) fn resolve_proxy_call(obj: &Obj, asm: &Assembly, tok: Token) -> Option<(Token, bool)> {
    if tok.table() != TBL_METHOD_DEF {
        return None;
    }
    let m = asm.method_by_tok(tok)?;
    if (m.flags & MD_STATIC) == 0 || m.rva == 0 {
        return None;
    }
    let body = cil::parse_method_body(obj, asm, m)?;
    if body.instrs.len() < 2 || body.instrs.len() > 12 || !body.eh_clauses.is_empty() {
        return None;
    }
    // Check that all instructions before the last two are sequential `ldarg.0..N`.
    let n = body.instrs.len();
    if body.instrs[n - 1].opcode != 0x2A {
        return None; // must end with `ret`
    }
    let call_ins = &body.instrs[n - 2];
    let is_newobj = match call_ins.opcode {
        0x28 | 0x6F => false,
        0x73 => true,
        _ => return None,
    };
    let Operand::Token(target_tok) = call_ins.operand else {
        return None;
    };
    if target_tok == tok {
        return None;
    }
    // Verify every preceding instruction is `ldarg.k` in order 0, 1, ..., n-3.
    for (k, ins) in body.instrs[..n - 2].iter().enumerate() {
        let arg_idx = match ins.opcode {
            0x02..=0x05 => Some((ins.opcode - 0x02) as usize),
            0x0E | 0xFE09 => match ins.operand {
                Operand::Var(v) => Some(v as usize),
                _ => None,
            },
            _ => None,
        };
        if arg_idx != Some(k) {
            return None;
        }
    }
    // Ensure argument count matches wrapper parameter count (so we don't inline partial/reordered wrappers).
    let expected_args = n - 2;
    if m.signature.params.len() != expected_args {
        return None;
    }
    Some((target_tok, is_newobj))
}

// ---------------------------------------------------------------------------
// 3. Control-flow unflattening (`state = K0; while (...) { switch (state) { ... } }`)
// ---------------------------------------------------------------------------

fn unflatten_block(stmts: &mut Vec<Stmt>) {
    // Recurse into child blocks first.
    for s in stmts.iter_mut() {
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                unflatten_block(then_body);
                unflatten_block(else_body);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. }
            | Stmt::Lock { body, .. } => unflatten_block(body),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    unflatten_block(b);
                }
                unflatten_block(default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                unflatten_block(body);
                for (_, _, _, b) in catches {
                    unflatten_block(b);
                }
                unflatten_block(finally_body);
                unflatten_block(fault_body);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        // Match `while (state != EXIT | true) { [tmp = state;] switch (state|tmp) { ... } }`
        let Some((state_var, exit_val, cases)) = (match &stmts[i] {
            Stmt::While { cond, body, .. } => {
                let sw_info = if body.len() == 1 {
                    if let Stmt::Switch {
                        expr: Expr::Local(_, sw_var),
                        cases,
                        ..
                    } = &body[0]
                    {
                        Some((sw_var.clone(), cases.clone()))
                    } else {
                        extract_if_state_chain(&body[0])
                    }
                } else if body.len() == 2 {
                    if let (
                        Stmt::Assign {
                            lhs: Expr::Local(_, tmp),
                            rhs: Expr::Local(_, orig),
                            ..
                        },
                        Stmt::Switch {
                            expr: Expr::Local(_, sw_var),
                            cases,
                            ..
                        },
                    ) = (&body[0], &body[1])
                        && tmp == sw_var
                    {
                        Some((orig.clone(), cases.clone()))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((sv, cases)) = sw_info
                    && cases.len() >= 2
                {
                    let exit = match cond {
                        Expr::Bool(true) | Expr::Int(1) => Some(None),
                        Expr::Binary(BinOp::Ne, a, b)
                            if matches!(a.as_ref(), Expr::Local(_, n) if n == &sv)
                                && matches!(b.as_ref(), Expr::Int(_)) =>
                        {
                            if let Expr::Int(ev) = b.as_ref() {
                                Some(Some(*ev))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    exit.map(|ev| (sv, ev, cases))
                } else {
                    None
                }
            }
            _ => None,
        }) else {
            i += 1;
            continue;
        };

        // Find the most recent initialization `state_var = INIT;` before this `while`.
        let init_pos = stmts[..i].iter().rposition(|s| {
            matches!(
                s,
                Stmt::Assign {
                    lhs: Expr::Local(_, n),
                    rhs: Expr::Int(_),
                    ..
                } if n == &state_var
            )
        });
        let Some(init_idx) = init_pos else {
            i += 1;
            continue;
        };
        let Stmt::Assign {
            rhs: Expr::Int(init_val),
            ..
        } = &stmts[init_idx]
        else {
            i += 1;
            continue;
        };
        let init_val = *init_val;

        // Build map: state_id -> case body
        let mut case_map: HashMap<i64, Vec<Stmt>> = HashMap::new();
        for (labels, body) in &cases {
            for l in labels {
                if let Ok(v) = l.parse::<i64>() {
                    case_map.insert(v, body.clone());
                }
            }
        }
        if !case_map.contains_key(&init_val) {
            i += 1;
            continue;
        }

        let mut visited = HashSet::new();
        if let Some(unflattened) = trace_state_machine(
            init_val,
            exit_val,
            &state_var,
            &case_map,
            &mut visited,
            0,
        ) {
            stmts.splice(i..=i, unflattened);
            stmts.remove(init_idx);
            continue;
        }
        i += 1;
    }
}

fn trace_state_machine(
    cur: i64,
    exit_val: Option<i64>,
    state_var: &str,
    cases: &HashMap<i64, Vec<Stmt>>,
    visited: &mut HashSet<i64>,
    depth: usize,
) -> Option<Vec<Stmt>> {
    if depth > 64 || Some(cur) == exit_val {
        return Some(Vec::new());
    }
    if !visited.insert(cur) {
        return None; // cycle — abort unflattening to stay sound
    }
    let body = cases.get(&cur)?;
    let mut out = Vec::new();
    let mut next_state: Option<i64> = None;

    for s in body {
        match s {
            Stmt::Break { .. } => break,
            // `state = NEXT;`
            Stmt::Assign {
                lhs: Expr::Local(_, n),
                rhs: Expr::Int(next),
                ..
            } if n == state_var => {
                next_state = Some(*next);
            }
            // `state = cond ? T : F;`
            Stmt::Assign {
                lhs: Expr::Local(_, n),
                rhs: Expr::Ternary(cond, t_e, f_e),
                offset,
            } if n == state_var
                && matches!(t_e.as_ref(), Expr::Int(_))
                && matches!(f_e.as_ref(), Expr::Int(_)) =>
            {
                let (Expr::Int(t_st), Expr::Int(f_st)) = (t_e.as_ref(), f_e.as_ref()) else {
                    return None;
                };
                let mut v_t = visited.clone();
                let mut v_f = visited.clone();
                let then_body =
                    trace_state_machine(*t_st, exit_val, state_var, cases, &mut v_t, depth + 1)?;
                let else_body =
                    trace_state_machine(*f_st, exit_val, state_var, cases, &mut v_f, depth + 1)?;
                out.push(Stmt::If {
                    cond: (**cond).clone(),
                    then_body,
                    else_body,
                    offset: *offset,
                });
                return Some(out);
            }
            // `if (cond) { state = T; } else { state = F; }`
            Stmt::If {
                cond,
                then_body,
                else_body,
                offset,
            } if extract_state_assign(then_body, state_var).is_some()
                && extract_state_assign(else_body, state_var).is_some() =>
            {
                let (t_prefix, t_st) = extract_state_assign(then_body, state_var)?;
                let (f_prefix, f_st) = extract_state_assign(else_body, state_var)?;
                let mut v_t = visited.clone();
                let mut v_f = visited.clone();
                let mut tb = t_prefix;
                tb.extend(trace_state_machine(
                    t_st,
                    exit_val,
                    state_var,
                    cases,
                    &mut v_t,
                    depth + 1,
                )?);
                let mut eb = f_prefix;
                eb.extend(trace_state_machine(
                    f_st,
                    exit_val,
                    state_var,
                    cases,
                    &mut v_f,
                    depth + 1,
                )?);
                out.push(Stmt::If {
                    cond: cond.clone(),
                    then_body: tb,
                    else_body: eb,
                    offset: *offset,
                });
                return Some(out);
            }
            Stmt::Return { .. } | Stmt::Throw { .. } => {
                out.push(s.clone());
                return Some(out);
            }
            other => out.push(other.clone()),
        }
    }

    if let Some(ns) = next_state {
        out.extend(trace_state_machine(
            ns,
            exit_val,
            state_var,
            cases,
            visited,
            depth + 1,
        )?);
    }
    Some(out)
}

fn extract_state_assign(body: &[Stmt], state_var: &str) -> Option<(Vec<Stmt>, i64)> {
    let last = body.last()?;
    if let Stmt::Assign {
        lhs: Expr::Local(_, n),
        rhs: Expr::Int(v),
        ..
    } = last
        && n == state_var
    {
        return Some((body[..body.len() - 1].to_vec(), *v));
    }
    None
}

// ---------------------------------------------------------------------------
// 4. Inline single-use `dupN` temps & remove dead pure array initializers
// ---------------------------------------------------------------------------

fn cleanup_dup_and_dead_arrays(stmts: &mut Vec<Stmt>) {
    for s in stmts.iter_mut() {
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                cleanup_dup_and_dead_arrays(then_body);
                cleanup_dup_and_dead_arrays(else_body);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. }
            | Stmt::Lock { body, .. } => cleanup_dup_and_dead_arrays(body),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    cleanup_dup_and_dead_arrays(b);
                }
                cleanup_dup_and_dead_arrays(default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                cleanup_dup_and_dead_arrays(body);
                for (_, _, _, b) in catches {
                    cleanup_dup_and_dead_arrays(b);
                }
                cleanup_dup_and_dead_arrays(finally_body);
                cleanup_dup_and_dead_arrays(fault_body);
            }
            _ => {}
        }
    }

    // Pass A: collapse `var dupN = expr; dst = dupN;` when `dupN` isn't used afterwards.
    let mut i = 0;
    while i + 1 < stmts.len() {
        if let Stmt::Assign {
            lhs: Expr::Temp(dname),
            rhs,
            offset,
        } = &stmts[i]
            && dname.starts_with("dup")
            && let Stmt::Assign {
                lhs: dst,
                rhs: Expr::Temp(d2),
                ..
            } = &stmts[i + 1]
            && d2 == dname
            && !stmts[i + 2..].iter().any(|s| stmt_mentions_var(s, dname))
        {
            let dst = dst.clone();
            let rhs = rhs.clone();
            let off = *offset;
            stmts.remove(i + 1);
            stmts[i] = Stmt::Assign {
                lhs: dst,
                rhs,
                offset: off,
            };
            continue;
        }
        i += 1;
    }

    // Pass B: drop dead `var v = new T[] { ... };` when `v` is never read afterwards
    // (e.g. after a static XOR string decryptor folded its only use into a string literal).
    let mut j = 0;
    while j < stmts.len() {
        if let Stmt::Assign {
            lhs: Expr::Local(_, vname) | Expr::Temp(vname),
            rhs: Expr::ArrayInit { .. },
            ..
        } = &stmts[j]
            && !stmts[j + 1..].iter().any(|s| stmt_mentions_var(s, vname))
        {
            stmts.remove(j);
            continue;
        }
        j += 1;
    }
}

fn stmt_mentions_var(s: &Stmt, name: &str) -> bool {
    match s {
        Stmt::Assign { lhs, rhs, .. } => expr_mentions_var(lhs, name) || expr_mentions_var(rhs, name),
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            expr_mentions_var(expr, name)
        }
        Stmt::Return { val, .. } | Stmt::Throw { val, .. } => {
            val.as_ref().is_some_and(|e| expr_mentions_var(e, name))
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_mentions_var(cond, name)
                || then_body.iter().any(|x| stmt_mentions_var(x, name))
                || else_body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
            expr_mentions_var(cond, name) || body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            init.as_deref().is_some_and(|x| stmt_mentions_var(x, name))
                || expr_mentions_var(cond, name)
                || step.as_deref().is_some_and(|x| stmt_mentions_var(x, name))
                || body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::ForEach { iterable, body, .. } => {
            expr_mentions_var(iterable, name) || body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::Using { resource, body, .. } => {
            expr_mentions_var(resource, name) || body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::Lock { obj, body, .. } => {
            expr_mentions_var(obj, name) || body.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_mentions_var(expr, name)
                || cases
                    .iter()
                    .any(|(_, b)| b.iter().any(|x| stmt_mentions_var(x, name)))
                || default.iter().any(|x| stmt_mentions_var(x, name))
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            body.iter().any(|x| stmt_mentions_var(x, name))
                || catches.iter().any(|(_, _, f, b)| {
                    f.as_ref().is_some_and(|e| expr_mentions_var(e, name))
                        || b.iter().any(|x| stmt_mentions_var(x, name))
                })
                || finally_body.iter().any(|x| stmt_mentions_var(x, name))
                || fault_body.iter().any(|x| stmt_mentions_var(x, name))
        }
        _ => false,
    }
}

fn expr_mentions_var(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Local(_, n) | Expr::Temp(n) => n == name,
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) | Expr::NullCond(x, _)
        | Expr::IsPattern(x, _, _) => expr_mentions_var(x, name),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            expr_mentions_var(a, name) || expr_mentions_var(b, name)
        }
        Expr::Ternary(c, a, b) => {
            expr_mentions_var(c, name)
                || expr_mentions_var(a, name)
                || expr_mentions_var(b, name)
        }
        Expr::Call { target, args, .. } => {
            target.as_deref().is_some_and(|t| expr_mentions_var(t, name))
                || args.iter().any(|a| expr_mentions_var(a, name))
        }
        Expr::NullCondCall { target, args, .. } => {
            expr_mentions_var(target, name) || args.iter().any(|a| expr_mentions_var(a, name))
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            args.iter().any(|a| expr_mentions_var(a, name))
        }
        Expr::ObjInit { args, inits, .. } => {
            args.iter().any(|a| expr_mentions_var(a, name))
                || inits.iter().any(|(_, v)| expr_mentions_var(v, name))
        }
        Expr::CollInit { args, elems, .. } => {
            args.iter().any(|a| expr_mentions_var(a, name))
                || elems.iter().any(|el| expr_mentions_var(el, name))
        }
        Expr::Interpolated(parts) => parts.iter().any(|p| match p {
            super::decompile::InterpPart::Expr(ex)
            | super::decompile::InterpPart::Formatted(ex, _) => expr_mentions_var(ex, name),
            super::decompile::InterpPart::Literal(_) => false,
        }),
        _ => false,
    }
}

type StateCase = (Vec<String>, Vec<Stmt>);

/// Extract `(state_var, cases)` from a sparse `if (s == K1) { ... } else if (s == K2) { ... }`
/// chain (emitted by Roslyn for small sparse `switch (state)` dispatchers).
fn extract_if_state_chain(stmt: &Stmt) -> Option<(String, Vec<StateCase>)> {
    let mut state_var: Option<String> = None;
    let mut cases: Vec<(Vec<String>, Vec<Stmt>)> = Vec::new();
    let mut cur = stmt;
    loop {
        let Stmt::If {
            cond: Expr::Binary(BinOp::Eq, lhs, rhs),
            then_body,
            else_body,
            ..
        } = cur
        else {
            return None;
        };
        let (Expr::Local(_, sv), Expr::Int(val)) = (lhs.as_ref(), rhs.as_ref()) else {
            return None;
        };
        if let Some(ref existing) = state_var {
            if existing != sv {
                return None;
            }
        } else {
            state_var = Some(sv.clone());
        }
        // Strip trailing `continue;`/`break;` from each arm.
        let mut arm = then_body.clone();
        while matches!(arm.last(), Some(Stmt::Continue { .. } | Stmt::Break { .. })) {
            arm.pop();
        }
        cases.push((vec![val.to_string()], arm));
        if else_body.is_empty()
            || else_body
                .iter()
                .all(|s| matches!(s, Stmt::Continue { .. } | Stmt::Break { .. }))
        {
            break;
        }
        if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
            cur = &else_body[0];
        } else {
            return None;
        }
    }
    Some((state_var?, cases))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decode_known_vectors() {
        assert_eq!(decode_base64("SGVsbG8gRG90TmV0"), Some(b"Hello DotNet".to_vec()));
        assert_eq!(decode_base64("YQ=="), Some(b"a".to_vec()));
        assert_eq!(decode_base64("YWI="), Some(b"ab".to_vec()));
    }

    #[test]
    fn unflatten_if_else_state_machine() {
        let mut stmts = vec![
            Stmt::Assign {
                lhs: Expr::Local(0, "v0".into()),
                rhs: Expr::Int(0),
                offset: 0,
            },
            Stmt::Assign {
                lhs: Expr::Local(1, "v1".into()),
                rhs: Expr::Int(10),
                offset: 2,
            },
            Stmt::While {
                cond: Expr::Binary(
                    BinOp::Ne,
                    Box::new(Expr::Local(1, "v1".into())),
                    Box::new(Expr::Int(99)),
                ),
                body: vec![Stmt::If {
                    cond: Expr::Binary(
                        BinOp::Eq,
                        Box::new(Expr::Local(1, "v1".into())),
                        Box::new(Expr::Int(10)),
                    ),
                    then_body: vec![
                        Stmt::Assign {
                            lhs: Expr::Local(0, "v0".into()),
                            rhs: Expr::Int(1),
                            offset: 10,
                        },
                        Stmt::Assign {
                            lhs: Expr::Local(1, "v1".into()),
                            rhs: Expr::Int(20),
                            offset: 12,
                        },
                        Stmt::Continue { offset: 14 },
                    ],
                    else_body: vec![Stmt::If {
                        cond: Expr::Binary(
                            BinOp::Eq,
                            Box::new(Expr::Local(1, "v1".into())),
                            Box::new(Expr::Int(20)),
                        ),
                        then_body: vec![
                            Stmt::Assign {
                                lhs: Expr::Local(0, "v0".into()),
                                rhs: Expr::Int(2),
                                offset: 20,
                            },
                            Stmt::Assign {
                                lhs: Expr::Local(1, "v1".into()),
                                rhs: Expr::Int(99),
                                offset: 22,
                            },
                        ],
                        else_body: Vec::new(),
                        offset: 20,
                    }],
                    offset: 10,
                }],
                offset: 6,
            },
            Stmt::Return {
                val: Some(Expr::Local(0, "v0".into())),
                offset: 30,
            },
        ];
        unflatten_block(&mut stmts);
        assert!(
            !stmts.iter().any(|s| matches!(s, Stmt::While { .. })),
            "expected state-machine while loop to be unflattened: {stmts:?}"
        );
    }
}
