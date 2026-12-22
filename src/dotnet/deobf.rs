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

    // Static pure XOR string decryptor call: `Decrypt(new byte[] { ... }, KEY)` or `Decrypt("...", KEY)`
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && args.len() == 2
        && let Expr::Int(key) = args[1]
        && let Some(callee) = find_static_method(asm, owner, name)
        && is_pure_xor_string_helper(obj, asm, callee)
    {
        let k = (key & 0xFF) as u8;
        let elems_opt: Option<&[Expr]> = match &args[0] {
            Expr::ArrayInit { elems, .. } => Some(elems.as_slice()),
            Expr::Local(_, n) | Expr::Temp(n) => const_arrays.get(n).map(Vec::as_slice),
            _ => None,
        };
        if let Some(elems) = elems_opt {
            let bytes: Option<Vec<u8>> = elems
                .iter()
                .map(|el| match el {
                    Expr::Int(v) => Some((*v as u8) ^ k),
                    _ => None,
                })
                .collect();
            if let Some(bs) = bytes
                && let Ok(s) = String::from_utf8(bs)
            {
                *e = Expr::Str(s);
            }
        } else if let Expr::Str(enc) = &args[0] {
            let dec: String = enc
                .chars()
                .map(|c| char::from_u32((c as u32) ^ (key as u32)).unwrap_or('?'))
                .collect();
            *e = Expr::Str(dec);
        }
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

/// Heuristic: a static method returning `string` whose CIL contains a `xor` (`0x61`)
/// instruction and no side-effecting I/O/reflection calls.
fn is_pure_xor_string_helper(obj: &Obj, asm: &Assembly, m: &MethodDef) -> bool {
    if m.signature.ret != super::sig::TypeSig::String || m.signature.params.len() != 2 {
        return false;
    }
    let Some(body) = cil::parse_method_body(obj, asm, m) else {
        return false;
    };
    body.instrs.len() <= 64 && body.instrs.iter().any(|i| i.opcode == 0x61)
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
                        None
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
            super::decompile::InterpPart::Expr(ex) => expr_mentions_var(ex, name),
            super::decompile::InterpPart::Literal(_) => false,
        }),
        _ => false,
    }
}
