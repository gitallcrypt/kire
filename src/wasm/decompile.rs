//! Structured WebAssembly-to-C-like decompiler.
//!
//! Because WebAssembly bytecode already encodes structured control flow
//! (`block`/`loop`/`if`/`else`/`end`/`br`/`br_if`/`br_table`), we lift it
//! directly into readable C-like source with stack-to-expression folding,
//! typed locals/params/globals, and `memcpy`/`memset`/typed memory derefs.

use std::fmt::Write;

use super::bytecode::{self, BlockType, MemArg, Op};
use super::{ValType, WasmFunc, WasmModule};

/// Decompile an entire WASM module (imports + globals + all defined functions).
pub fn decompile_module(m: &WasmModule) -> String {
    let names = c_names(m);
    let mut out = String::new();
    let title = m.module_name.as_deref().unwrap_or("module");
    let _ = writeln!(out, "// Decompiled by Kire (WebAssembly: {title})");
    if !m.imported_funcs.is_empty() {
        out.push('\n');
        for (idx, (mod_name, name, tidx)) in m.imported_funcs.iter().enumerate() {
            let sig = m.types.get(*tidx as usize);
            let ret = sig
                .and_then(|s| s.results.first())
                .map(|t| t.c_name())
                .unwrap_or("void");
            let params = sig
                .map(|s| {
                    s.params
                        .iter()
                        .enumerate()
                        .map(|(i, t)| format!("{} p{i}", t.c_name()))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let params = if params.is_empty() { "void".to_string() } else { params };
            // (The attributes make clang for wasm32 import it from where the
            // module does.)
            let _ = writeln!(
                out,
                "__attribute__((import_module(\"{mod_name}\"), import_name(\"{name}\"))) extern {ret} {}({params}); // func {idx}",
                names[idx]
            );
        }
    }
    for (i, g) in m.globals.iter().enumerate() {
        let kw = if g.mutable { "" } else { "const " };
        let init = g
            .init_val
            .map(|v| format!(" = {v}"))
            .unwrap_or_default();
        let _ = writeln!(out, "{kw}{} g{i}{init};", g.val_type.c_name());
    }
    let bodies: Vec<String> = m.funcs.iter().map(|f| decompile_func_named(m, f, &names)).collect();
    // The memory the code reads and writes at fixed addresses (`g_3da8`,
    // `g_e40_u8`): where they are, as C says it.
    let mut fixed: std::collections::BTreeMap<String, (u32, &'static str)> = std::collections::BTreeMap::new();
    for b in &bodies {
        for (name, addr, cty) in fixed_names_in(b) {
            fixed.entry(name).or_insert((addr, cty));
        }
    }
    // The instructions C has no operator for, as small functions
    // (`__wasm_i32_rotl`), those the code uses.
    let used: Vec<&(&str, &str)> = WASM_HELPERS
        .iter()
        .filter(|(name, _)| bodies.iter().any(|b| b.contains(&format!("{name}("))))
        .collect();
    if !used.is_empty() {
        out.push('\n');
        for (_, def) in used {
            let _ = writeln!(out, "{def}");
        }
    }
    if !fixed.is_empty() {
        out.push('\n');
        for (name, (addr, cty)) in &fixed {
            let _ = writeln!(out, "#define {name} (*({cty} *)0x{addr:x})");
        }
    }
    // Each function declared before any calls it.
    if !m.funcs.is_empty() {
        out.push('\n');
        for (i, f) in m.funcs.iter().enumerate() {
            let sig = m.types.get(f.type_idx as usize);
            let ret = sig.and_then(|s| s.results.first()).map(|t| t.c_name()).unwrap_or("void");
            let params = sig
                .map(|s| s.params.iter().map(|t| t.c_name()).collect::<Vec<_>>().join(", "))
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "void".into());
            let _ = writeln!(out, "{ret} {}({params});", names[m.imported_funcs.len() + i]);
        }
    }
    // The table calls through a pointer go by: slot -> function, as the
    // module's elements fill it (a pointer in the code is a slot number).
    if let Some(&last) = m.table_funcs.keys().max() {
        let mut slots: Vec<(&u32, &u32)> = m.table_funcs.iter().collect();
        slots.sort();
        out.push('\n');
        let _ = writeln!(out, "static void *const __wasm_table[{}] = {{", last as u64 + 1);
        for (slot, fidx) in slots {
            if let Some(n) = names.get(*fidx as usize) {
                let _ = writeln!(out, "    [{slot}] = (void *){n},");
            }
        }
        out.push_str("};\n");
    }
    for b in bodies {
        out.push('\n');
        out.push_str(&b);
    }
    out
}

/// Each function's name in C (imports first, by the module's function
/// index): its own name with what C doesn't take made `_`, and made unique
/// (`dummy`, `dummy_12`).
fn c_names(m: &WasmModule) -> Vec<String> {
    let total = m.imported_funcs.len() + m.funcs.len();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(total);
    for idx in 0..total {
        let raw = if idx < m.imported_funcs.len() {
            m.imported_funcs[idx].1.clone()
        } else {
            m.funcs[idx - m.imported_funcs.len()].name.clone()
        };
        let mut name: String = raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            name.insert_str(0, "f_");
        }
        let n = seen.entry(name.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            name = format!("{name}_{idx}");
        }
        out.push(name);
    }
    out
}

/// The fixed-address names (`g_ADDR`, `g_ADDR_TYPE`) a function's text
/// uses, with their addresses and C types.
fn fixed_names_in(text: &str) -> Vec<(String, u32, &'static str)> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while let Some(k) = text[i..].find("g_") {
        let at = i + k;
        i = at + 2;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        let rest = &text[at + 2..];
        let hex_len = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
        let Ok(addr) = u32::from_str_radix(&rest[..hex_len], 16) else { continue };
        let after = &rest[hex_len..];
        let (suffix, cty) = FIXED_TYPES
            .iter()
            .find(|(s, _)| !s.is_empty() && after.starts_with(&format!("_{s}")) && !after[s.len() + 1..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            .map(|(s, t)| (*s, *t))
            .unwrap_or(("", "int32_t"));
        if suffix.is_empty() && after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let name = if suffix.is_empty() { format!("g_{:x}", addr) } else { format!("g_{addr:x}_{suffix}") };
        out.push((name, addr, cty));
    }
    out
}

/// WebAssembly's instructions without a C operator, as C (`format_unary`
/// and `format_binary` call them `__wasm_<instruction>`).
const WASM_HELPERS: [(&str, &str); 30] = [
    ("__wasm_i32_clz", "static inline int32_t __wasm_i32_clz(uint32_t x) { return x ? __builtin_clz(x) : 32; }"),
    ("__wasm_i32_ctz", "static inline int32_t __wasm_i32_ctz(uint32_t x) { return x ? __builtin_ctz(x) : 32; }"),
    ("__wasm_i32_popcnt", "static inline int32_t __wasm_i32_popcnt(uint32_t x) { return __builtin_popcount(x); }"),
    ("__wasm_i64_clz", "static inline int64_t __wasm_i64_clz(uint64_t x) { return x ? __builtin_clzll(x) : 64; }"),
    ("__wasm_i64_ctz", "static inline int64_t __wasm_i64_ctz(uint64_t x) { return x ? __builtin_ctzll(x) : 64; }"),
    ("__wasm_i64_popcnt", "static inline int64_t __wasm_i64_popcnt(uint64_t x) { return __builtin_popcountll(x); }"),
    ("__wasm_i32_rotl", "static inline int32_t __wasm_i32_rotl(uint32_t x, uint32_t n) { return __builtin_rotateleft32(x, n); }"),
    ("__wasm_i32_rotr", "static inline int32_t __wasm_i32_rotr(uint32_t x, uint32_t n) { return __builtin_rotateright32(x, n); }"),
    ("__wasm_i64_rotl", "static inline int64_t __wasm_i64_rotl(uint64_t x, uint64_t n) { return __builtin_rotateleft64(x, n); }"),
    ("__wasm_i64_rotr", "static inline int64_t __wasm_i64_rotr(uint64_t x, uint64_t n) { return __builtin_rotateright64(x, n); }"),
    ("__wasm_f32_min", "static inline float __wasm_f32_min(float a, float b) { return __builtin_fminf(a, b); }"),
    ("__wasm_f32_max", "static inline float __wasm_f32_max(float a, float b) { return __builtin_fmaxf(a, b); }"),
    ("__wasm_f64_min", "static inline double __wasm_f64_min(double a, double b) { return __builtin_fmin(a, b); }"),
    ("__wasm_f64_max", "static inline double __wasm_f64_max(double a, double b) { return __builtin_fmax(a, b); }"),
    ("__wasm_f32_copysign", "static inline float __wasm_f32_copysign(float a, float b) { return __builtin_copysignf(a, b); }"),
    ("__wasm_f64_copysign", "static inline double __wasm_f64_copysign(double a, double b) { return __builtin_copysign(a, b); }"),
    ("__wasm_f32_nearest", "static inline float __wasm_f32_nearest(float a) { return __builtin_nearbyintf(a); }"),
    ("__wasm_f64_nearest", "static inline double __wasm_f64_nearest(double a) { return __builtin_nearbyint(a); }"),
    ("__wasm_f32_convert_i32_u", "static inline float __wasm_f32_convert_i32_u(uint32_t x) { return (float)x; }"),
    ("__wasm_f32_convert_i64_u", "static inline float __wasm_f32_convert_i64_u(uint64_t x) { return (float)x; }"),
    ("__wasm_f64_convert_i32_u", "static inline double __wasm_f64_convert_i32_u(uint32_t x) { return (double)x; }"),
    ("__wasm_f64_convert_i64_u", "static inline double __wasm_f64_convert_i64_u(uint64_t x) { return (double)x; }"),
    ("__wasm_i32_trunc_f32_u", "static inline int32_t __wasm_i32_trunc_f32_u(float x) { return (int32_t)(uint32_t)x; }"),
    ("__wasm_i32_trunc_f64_u", "static inline int32_t __wasm_i32_trunc_f64_u(double x) { return (int32_t)(uint32_t)x; }"),
    ("__wasm_i64_trunc_f32_u", "static inline int64_t __wasm_i64_trunc_f32_u(float x) { return (int64_t)(uint64_t)x; }"),
    ("__wasm_i64_trunc_f64_u", "static inline int64_t __wasm_i64_trunc_f64_u(double x) { return (int64_t)(uint64_t)x; }"),
    ("__wasm_i32_reinterpret_f32", "static inline int32_t __wasm_i32_reinterpret_f32(float x) { return __builtin_bit_cast(int32_t, x); }"),
    ("__wasm_i64_reinterpret_f64", "static inline int64_t __wasm_i64_reinterpret_f64(double x) { return __builtin_bit_cast(int64_t, x); }"),
    ("__wasm_f32_reinterpret_i32", "static inline float __wasm_f32_reinterpret_i32(int32_t x) { return __builtin_bit_cast(float, x); }"),
    ("__wasm_f64_reinterpret_i64", "static inline double __wasm_f64_reinterpret_i64(int64_t x) { return __builtin_bit_cast(double, x); }"),
];

/// The C types of memory read or written at a fixed address, and the
/// suffix their name takes (`int32_t`, the usual, none).
const FIXED_TYPES: [(&str, &str); 9] = [
    ("", "int32_t"),
    ("u32", "uint32_t"),
    ("i64", "int64_t"),
    ("f32", "float"),
    ("f64", "double"),
    ("i8", "int8_t"),
    ("u8", "uint8_t"),
    ("i16", "int16_t"),
    ("u16", "uint16_t"),
];

/// A fixed address's name for memory of C type `cty`.
fn fixed_name(addr: u32, cty: &str) -> String {
    match FIXED_TYPES.iter().find(|(_, t)| *t == cty) {
        Some((s, _)) if !s.is_empty() => format!("g_{addr:x}_{s}"),
        _ => format!("g_{addr:x}"),
    }
}

/// Whether a value on the operand stack, as text, may change when memory,
/// a global or a call does: it reads memory (`*(`, `g_`), a global
/// (`g0`), or calls something (other than the helpers and builtins, which
/// change nothing).
fn reads_state(e: &str) -> bool {
    if e.contains("*(") || e.contains("g_") {
        return true;
    }
    let b = e.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        let start = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if !start {
            continue;
        }
        // A global, `g<digits>`.
        if c == b'g' && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
            let end = b[i + 1..].iter().position(|d| !d.is_ascii_digit()).map_or(b.len(), |k| i + 1 + k);
            if !b.get(end).is_some_and(|d| d.is_ascii_alphanumeric() || *d == b'_') {
                return true;
            }
        }
        // A call: a name, then `(`.
        if c.is_ascii_alphabetic() || c == b'_' {
            let end = b[i..].iter().position(|d| !(d.is_ascii_alphanumeric() || *d == b'_')).map_or(b.len(), |k| i + k);
            let name = &e[i..end];
            if b.get(end) == Some(&b'(')
                && !name.starts_with("__wasm_")
                && !name.starts_with("__builtin_")
                && !matches!(name, "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "int32_t" | "uint32_t" | "int64_t" | "uint64_t" | "float" | "double")
            {
                return true;
            }
        }
    }
    false
}

/// Whether `e` uses the local `name`.
fn uses_name(e: &str, name: &str) -> bool {
    let b = e.as_bytes();
    let mut from = 0;
    while let Some(k) = e[from..].find(name) {
        let at = from + k;
        let end = at + name.len();
        let before = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
        let after = !b.get(end).is_some_and(|d| d.is_ascii_alphanumeric() || *d == b'_');
        if before && after {
            return true;
        }
        from = end;
    }
    false
}

/// The values on the operand stack `stale` would change, written to
/// temporaries first (`__auto_type t3 = *(int32_t*)(p0);`): WebAssembly
/// read them already, the text would read them where it uses them, after
/// the store, call or assignment about to be written.
fn spill(stack: &mut [String], lines: &mut Vec<String>, tmp: &mut usize, ind: &str, stale: impl Fn(&str) -> bool) {
    for e in stack.iter_mut() {
        if stale(e) {
            *tmp += 1;
            let t = format!("t{tmp}");
            lines.push(format!("{ind}__auto_type {t} = {e};"));
            *e = t;
        }
    }
}

/// `e` as an operand: in parentheses unless it is one term (a name, a
/// number, a call, a dereference, something already bracketed: nothing
/// outside brackets but its comment is spaced out).
fn paren(e: &str) -> String {
    // (Comments, `0x436 /* "%d\n" */`, left out of the look.)
    let mut bare = String::with_capacity(e.len());
    let mut rest = e;
    while let Some(k) = rest.find("/*") {
        bare.push_str(&rest[..k]);
        rest = rest[k..].find("*/").map_or("", |j| &rest[k + j + 2..]);
    }
    bare.push_str(rest);
    let bare = bare.trim();
    let mut depth = 0i32;
    for c in bare.bytes() {
        match c {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b' ' if depth == 0 => return format!("({e})"),
            _ => {}
        }
    }
    e.to_string()
}

#[derive(Clone)]
struct Frame {
    kind: FrameKind,
    label_id: usize,
    label_used: bool,
    result_var: Option<String>,
    stack_height: usize,
    /// True if this `Block` immediately wraps a `Loop` (LLVM/Rust `while` idiom),
    /// so `br` to this block can emit `break;` directly without a `do { ... } while (0)`.
    is_loop_exit_block: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Func,
    Block,
    Loop,
    If,
}

/// Decompile a single WASM function to readable C-like code.
pub fn decompile_func(m: &WasmModule, f: &WasmFunc) -> String {
    decompile_func_named(m, f, &c_names(m))
}

/// `decompile_func` with the module's function names in C (`c_names`).
fn decompile_func_named(m: &WasmModule, f: &WasmFunc, names: &[String]) -> String {
    let own_name = names
        .get(m.imported_funcs.len() + m.funcs.iter().position(|g| std::ptr::eq(g, f)).unwrap_or(usize::MAX - m.imported_funcs.len()))
        .cloned()
        .unwrap_or_else(|| f.name.clone());
    let sig = m.types.get(f.type_idx as usize);
    let num_params = sig.map(|s| s.params.len()).unwrap_or(0);
    let ret_ty = sig
        .and_then(|s| s.results.first())
        .map(|t| t.c_name())
        .unwrap_or("void");
    let has_result = sig.is_some_and(|s| !s.results.is_empty());

    let local_name = |idx: u32| -> String {
        if let Some(n) = f.local_names.get(&idx)
            && !n.is_empty()
        {
            return n.clone();
        }
        if (idx as usize) < num_params {
            format!("p{idx}")
        } else {
            format!("v{}", idx as usize - num_params)
        }
    };

    let params_str = sig
        .map(|s| {
            s.params
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{} {}", t.c_name(), local_name(i as u32)))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();

    let mut out = String::new();
    let exp_prefix = if f.exported { "/* export */ " } else { "" };
    let params_str = if params_str.is_empty() { "void".to_string() } else { params_str };
    let _ = writeln!(out, "{exp_prefix}{ret_ty} {own_name}({params_str}) {{");

    // Declare locals (zero-initialized as per WASM spec).
    for (i, vt) in f.locals.iter().enumerate() {
        let lname = local_name((num_params + i) as u32);
        let _ = writeln!(out, "    {} {lname} = 0;", vt.c_name());
    }

    let insns = bytecode::decode(&f.body);
    let mut stack: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut label_counter = 0usize;
    let mut tmp_counter = 0usize;
    // Where each loop's body starts (its label goes there when a branch
    // from deeper in needs it), and the labels to put in.
    let mut loop_heads: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut label_inserts: Vec<(usize, String)> = Vec::new();

    let mut frames: Vec<Frame> = vec![Frame {
        kind: FrameKind::Func,
        label_id: 0,
        label_used: false,
        result_var: None,
        stack_height: 0,
        is_loop_exit_block: false,
    }];

    let indent_of = |frames: &[Frame]| -> String {
        let depth = frames
            .iter()
            .filter(|fr| matches!(fr.kind, FrameKind::Func | FrameKind::Loop | FrameKind::If))
            .count();
        "    ".repeat(depth)
    };

    for (idx, insn) in insns.iter().enumerate() {
        let ind = indent_of(&frames);
        match &insn.op {
            Op::Nop => {}
            Op::Unreachable => {
                lines.push(format!("{ind}__builtin_trap();"));
            }
            Op::Block(bt) => {
                label_counter += 1;
                // A block that holds a loop and nothing after it: a branch
                // out of it is the loop's `break` (with code after the loop
                // in the block, `break` would run that code: a label).
                let next_is_loop = insns
                    .get(idx + 1)
                    .is_some_and(|n| matches!(n.op, Op::Loop(_)))
                    && {
                        let mut depth = 0usize;
                        let mut loop_end = None;
                        for (k, n) in insns.iter().enumerate().skip(idx + 1) {
                            match n.op {
                                Op::Block(_) | Op::Loop(_) | Op::If(_) => depth += 1,
                                Op::End => {
                                    depth -= 1;
                                    if depth == 0 {
                                        loop_end = Some(k);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        loop_end.is_some_and(|k| insns.get(k + 1).is_some_and(|n| matches!(n.op, Op::End)))
                    };
                let result_var = block_result_type(m, *bt).map(|vt| {
                    tmp_counter += 1;
                    let tv = format!("t{tmp_counter}");
                    lines.push(format!("{ind}{} {tv};", vt.c_name()));
                    tv
                });
                frames.push(Frame {
                    kind: FrameKind::Block,
                    label_id: label_counter,
                    label_used: false,
                    result_var,
                    stack_height: stack.len(),
                    is_loop_exit_block: next_is_loop,
                });
            }
            Op::Loop(bt) => {
                label_counter += 1;
                let result_var = block_result_type(m, *bt).map(|vt| {
                    tmp_counter += 1;
                    let tv = format!("t{tmp_counter}");
                    lines.push(format!("{ind}{} {tv};", vt.c_name()));
                    tv
                });
                lines.push(format!("{ind}while (1) {{"));
                loop_heads.insert(label_counter, lines.len());
                frames.push(Frame {
                    kind: FrameKind::Loop,
                    label_id: label_counter,
                    label_used: false,
                    result_var,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
            }
            Op::If(bt) => {
                label_counter += 1;
                let cond = pop(&mut stack);
                let result_var = block_result_type(m, *bt).map(|vt| {
                    tmp_counter += 1;
                    let tv = format!("t{tmp_counter}");
                    lines.push(format!("{ind}{} {tv};", vt.c_name()));
                    tv
                });
                lines.push(format!("{ind}if ({cond}) {{"));
                frames.push(Frame {
                    kind: FrameKind::If,
                    label_id: label_counter,
                    label_used: false,
                    result_var,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
            }
            Op::Else => {
                if let Some(fr) = frames.last() {
                    if let Some(tv) = &fr.result_var
                        && stack.len() > fr.stack_height
                    {
                        let v = pop(&mut stack);
                        lines.push(format!("{ind}{tv} = {v};"));
                    }
                    stack.truncate(fr.stack_height);
                }
                let outer_ind = "    ".repeat(
                    frames
                        .iter()
                        .filter(|fr| matches!(fr.kind, FrameKind::Func | FrameKind::Loop | FrameKind::If))
                        .count()
                        .saturating_sub(1),
                );
                lines.push(format!("{outer_ind}}} else {{"));
            }
            Op::End => {
                let Some(fr) = frames.pop() else { break };
                if fr.kind == FrameKind::Func {
                    if has_result && !stack.is_empty() {
                        let v = pop(&mut stack);
                        lines.push(format!("    return {v};"));
                    }
                    break;
                }
                if let Some(tv) = &fr.result_var {
                    if stack.len() > fr.stack_height {
                        let v = pop(&mut stack);
                        lines.push(format!("{ind}{tv} = {v};"));
                    }
                    stack.truncate(fr.stack_height);
                    stack.push(tv.clone());
                } else {
                    stack.truncate(fr.stack_height);
                }
                let close_ind = indent_of(&frames);
                match fr.kind {
                    // A branch to a loop goes to its start; to an `if`, past
                    // its end.
                    FrameKind::Loop => {
                        if fr.label_used
                            && let Some(&at) = loop_heads.get(&fr.label_id)
                        {
                            label_inserts.push((at, format!("{close_ind}    L_{}:;", fr.label_id)));
                        }
                        // A `loop` that reaches its `end` is left (only a
                        // branch to it goes round again): `break;` unless
                        // the last instruction went elsewhere already.
                        let went = idx > 0
                            && matches!(
                                insns[idx - 1].op,
                                Op::Br(_) | Op::BrTable(..) | Op::Return | Op::Unreachable
                            );
                        if !went {
                            lines.push(format!("{close_ind}    break;"));
                        }
                        lines.push(format!("{close_ind}}}"));
                    }
                    FrameKind::If => {
                        lines.push(format!("{close_ind}}}"));
                        if fr.label_used {
                            lines.push(format!("{close_ind}L_{}:;", fr.label_id));
                        }
                    }
                    FrameKind::Block => {
                        if fr.label_used {
                            lines.push(format!("{close_ind}L_{}:;", fr.label_id));
                        }
                    }
                    FrameKind::Func => {}
                }
            }
            Op::Br(depth) => {
                let stmt = emit_branch(
                    &mut frames,
                    *depth,
                    &mut stack,
                    has_result,
                    insns.get(idx + 1).is_some_and(|n| matches!(n.op, Op::End)),
                );
                if let Some(s) = stmt {
                    lines.push(format!("{ind}{s}"));
                }
            }
            Op::BrIf(depth) => {
                let cond = pop(&mut stack);
                if let Some(s) = emit_branch(&mut frames, *depth, &mut stack, has_result, false) {
                    lines.push(format!("{ind}if ({cond}) {s}"));
                }
            }
            Op::BrTable(targets, def) => {
                let selector = pop(&mut stack);
                lines.push(format!("{ind}switch ({selector}) {{"));
                for (ci, &d) in targets.iter().enumerate() {
                    if let Some(s) = emit_branch_as(&mut frames, d, &mut stack, has_result, false, true) {
                        lines.push(format!("{ind}    case {ci}: {s}"));
                    }
                }
                if let Some(s) = emit_branch_as(&mut frames, *def, &mut stack, has_result, false, true) {
                    lines.push(format!("{ind}    default: {s}"));
                }
                lines.push(format!("{ind}}}"));
            }
            Op::Return => {
                if has_result && !stack.is_empty() {
                    let v = pop(&mut stack);
                    lines.push(format!("{ind}return {v};"));
                } else {
                    lines.push(format!("{ind}return;"));
                }
            }
            Op::Call(fidx) => {
                let callee = names.get(*fidx as usize).cloned().unwrap_or_else(|| m.func_name(*fidx));
                let ft = m.func_type(*fidx);
                let np = ft.map(|s| s.params.len()).unwrap_or(0);
                let nr = ft.map(|s| s.results.len()).unwrap_or(0);
                let mut args = Vec::with_capacity(np);
                for _ in 0..np {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let call = format!("{callee}({})", args.join(", "));
                if nr == 0 {
                    spill(&mut stack, &mut lines, &mut tmp_counter, &ind, reads_state);
                    lines.push(format!("{ind}{call};"));
                } else {
                    stack.push(call);
                }
            }
            Op::CallIndirect(tidx, _tbl) => {
                let fn_idx = pop(&mut stack);
                let ft = m.types.get(*tidx as usize);
                let np = ft.map(|s| s.params.len()).unwrap_or(0);
                let nr = ft.map(|s| s.results.len()).unwrap_or(0);
                let mut args = Vec::with_capacity(np);
                for _ in 0..np {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                // A constant table index is the function in that slot (the
                // table's elements, Section 9); any other is a function
                // pointer of the call's type (a table index, in C for wasm32).
                let ret = ft.and_then(|s| s.results.first()).map(|t| t.c_name()).unwrap_or("void");
                let ptypes = ft
                    .map(|s| s.params.iter().map(|t| t.c_name()).collect::<Vec<_>>().join(", "))
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "void".into());
                let fptr = format!("(({ret} (*)({ptypes}))__wasm_table[{fn_idx}])");
                let callee = if let Ok(slot) = fn_idx.parse::<u32>()
                    && let Some(fname) = m.table_func_name(slot)
                {
                    fname
                } else if let Some(hex) = fn_idx.strip_prefix("g_")
                    && let Ok(addr) = u32::from_str_radix(hex, 16)
                    && let Some(slot) = m.read_u32(addr)
                    && let Some(fname) = m.table_func_name(slot)
                {
                    format!("{fptr} /* {fname} */")
                } else {
                    fptr
                };
                let call = format!("{callee}({})", args.join(", "));
                if nr == 0 {
                    spill(&mut stack, &mut lines, &mut tmp_counter, &ind, reads_state);
                    lines.push(format!("{ind}{call};"));
                } else {
                    stack.push(call);
                }
            }
            Op::Drop => {
                let v = pop(&mut stack);
                // Keep side-effecting call expressions when dropped
                if v.contains('(') {
                    lines.push(format!("{ind}{v};"));
                }
            }
            Op::Select => {
                let cond = pop(&mut stack);
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                stack.push(format!("({cond} ? {a} : {b})"));
            }
            Op::LocalGet(i) => {
                stack.push(local_name(*i));
            }
            Op::LocalSet(i) => {
                let v = pop(&mut stack);
                let lhs = local_name(*i);
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, |e| uses_name(e, &lhs));
                lines.push(format!("{ind}{}", format_assign(&lhs, &v)));
            }
            Op::LocalTee(i) => {
                let v = pop(&mut stack);
                let name = local_name(*i);
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, |e| uses_name(e, &name));
                lines.push(format!("{ind}{}", format_assign(&name, &v)));
                stack.push(name);
            }
            Op::GlobalGet(i) => {
                stack.push(format!("g{i}"));
            }
            Op::GlobalSet(i) => {
                let v = pop(&mut stack);
                let lhs = format!("g{i}");
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, |e| uses_name(e, &lhs));
                lines.push(format!("{ind}{}", format_assign(&lhs, &v)));
            }
            Op::I32Const(v) => {
                if *v > 0
                    && let Some(s) = m.read_cstr(*v as u32)
                {
                    stack.push(format!("0x{v:x} /* {:?} */", s));
                } else {
                    stack.push(v.to_string());
                }
            }
            Op::I64Const(v) => {
                // (The smallest's digits alone don't fit a `long long`.)
                stack.push(if *v == i64::MIN { "(-9223372036854775807LL - 1)".into() } else { format!("{v}LL") });
            }
            // Floats as C writes them: a decimal point or an exponent, and
            // infinities and NaNs by the compiler's builtins.
            Op::F32Const(v) => {
                stack.push(if v.is_nan() {
                    "__builtin_nanf(\"\")".into()
                } else if v.is_infinite() {
                    if *v > 0.0 { "__builtin_inff()".into() } else { "-__builtin_inff()".into() }
                } else {
                    format!("{v:?}f")
                });
            }
            Op::F64Const(v) => {
                stack.push(if v.is_nan() {
                    "__builtin_nan(\"\")".into()
                } else if v.is_infinite() {
                    if *v > 0.0 { "__builtin_inf()".into() } else { "-__builtin_inf()".into() }
                } else {
                    format!("{v:?}")
                });
            }
            Op::Load(name, ma) => {
                let addr = pop(&mut stack);
                if let Some(const_addr) = const_mem_addr(&addr, *ma) {
                    let v = fixed_name(const_addr, load_c_type(name));
                    stack.push(if name.starts_with("i64.load") && *name != "i64.load" { format!("(int64_t){v}") } else { v });
                } else {
                    let cty = load_c_type(name);
                    let ptr = format_mem_addr(&addr, *ma);
                    // (A 64-bit value loaded from fewer bytes: 64 bits in C
                    // too, or a shift or a sum of two keeps 32.)
                    if name.starts_with("i64.load") && *name != "i64.load" {
                        stack.push(format!("(int64_t)*({cty}*)({ptr})"));
                    } else {
                        stack.push(format!("*({cty}*)({ptr})"));
                    }
                }
            }
            Op::Store(name, ma) => {
                let val = pop(&mut stack);
                let addr = pop(&mut stack);
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, reads_state);
                let lhs = if let Some(const_addr) = const_mem_addr(&addr, *ma) {
                    fixed_name(const_addr, store_c_type(name))
                } else {
                    let cty = store_c_type(name);
                    let ptr = format_mem_addr(&addr, *ma);
                    format!("*({cty}*)({ptr})")
                };
                lines.push(format!("{ind}{}", format_assign(&lhs, &val)));
            }
            Op::MemorySize => {
                stack.push("__builtin_wasm_memory_size(0)".into());
            }
            Op::MemoryGrow => {
                let delta = pop(&mut stack);
                stack.push(format!("__builtin_wasm_memory_grow(0, {delta})"));
            }
            Op::MemoryCopy => {
                let n = pop(&mut stack);
                let src = pop(&mut stack);
                let dst = pop(&mut stack);
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, reads_state);
                lines.push(format!("{ind}__builtin_memmove((void *)({dst}), (const void *)({src}), {n});"));
            }
            Op::MemoryFill => {
                let n = pop(&mut stack);
                let val = pop(&mut stack);
                let dst = pop(&mut stack);
                spill(&mut stack, &mut lines, &mut tmp_counter, &ind, reads_state);
                lines.push(format!("{ind}__builtin_memset((void *)({dst}), {val}, {n});"));
            }
            Op::Unary(name) => {
                let a = pop(&mut stack);
                stack.push(format_unary(name, &a));
            }
            Op::Binary(name) => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                stack.push(format_binary(name, &a, &b));
            }
            Op::Other(s) => {
                lines.push(format!("{ind}/* {s} */"));
            }
        }
    }

    label_inserts.sort_by_key(|l| std::cmp::Reverse(l.0));
    for (at, l) in label_inserts {
        lines.insert(at.min(lines.len()), l);
    }
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn pop(stack: &mut Vec<String>) -> String {
    stack.pop().unwrap_or_else(|| "0".into())
}

fn block_result_type(m: &WasmModule, bt: BlockType) -> Option<ValType> {
    match bt {
        BlockType::Empty => None,
        BlockType::Val(vt) => Some(vt),
        BlockType::TypeIdx(t) => m.types.get(t as usize).and_then(|ft| ft.results.first().copied()),
    }
}

fn emit_branch(
    frames: &mut [Frame],
    depth: u32,
    stack: &mut Vec<String>,
    has_result: bool,
    at_end: bool,
) -> Option<String> {
    emit_branch_as(frames, depth, stack, has_result, at_end, false)
}

/// `emit_branch`, with `labels_only` for a branch inside a `switch`, where
/// `break` would leave the switch and not the block (`goto` instead).
fn emit_branch_as(
    frames: &mut [Frame],
    depth: u32,
    stack: &mut Vec<String>,
    has_result: bool,
    at_end: bool,
    labels_only: bool,
) -> Option<String> {
    let d = depth as usize;
    if d >= frames.len() {
        return Some(format!("/* br {depth} */;"));
    }
    let target_idx = frames.len() - 1 - d;
    let is_innermost_loop = target_idx == frames.len() - 1 && frames[target_idx].kind == FrameKind::Loop;
    let is_loop_exit = frames[target_idx].is_loop_exit_block
        && target_idx + 1 < frames.len()
        && frames[target_idx + 1].kind == FrameKind::Loop;

    if frames[target_idx].kind == FrameKind::Func {
        if has_result && !stack.is_empty() {
            let v = pop(stack);
            return Some(format!("return {v};"));
        }
        return Some("return;".into());
    }
    if is_innermost_loop && !labels_only {
        // Suppress redundant trailing `continue;` right at the end of a `while (1)` loop
        return if at_end { None } else { Some("continue;".into()) };
    }
    if is_loop_exit && !labels_only {
        // Only emit `break;` if there is no intervening inner loop between us and `target_idx + 1`
        let inner_loops = frames[target_idx + 2..]
            .iter()
            .filter(|fr| fr.kind == FrameKind::Loop)
            .count();
        if inner_loops == 0 {
            return Some("break;".into());
        }
    }
    frames[target_idx].label_used = true;
    Some(format!("goto L_{};", frames[target_idx].label_id))
}

/// If `base + ma.offset` is a non-zero constant linear-memory address, return it.
fn const_mem_addr(base: &str, ma: MemArg) -> Option<u32> {
    let b: u32 = base.parse().ok()?;
    let addr = b.checked_add(ma.offset)?;
    (addr > 0).then_some(addr)
}

/// Format an assignment with compound-operator and `++`/`--` folding.
fn format_assign(lhs: &str, rhs: &str) -> String {
    if let Some(rest) = rhs.strip_prefix(lhs) {
        // (`++*(int32_t *)(p)`: `*(...)(p)++` would step the pointer.)
        if rest == " + 1" {
            return if lhs.starts_with('*') { format!("++{lhs};") } else { format!("{lhs}++;") };
        }
        if rest == " - 1" {
            return if lhs.starts_with('*') { format!("--{lhs};") } else { format!("{lhs}--;") };
        }
        for op in [" + ", " - ", " * ", " & ", " | ", " ^ ", " << ", " >> "] {
            if let Some(val) = rest.strip_prefix(op) {
                return format!("{lhs} {}= {val};", op.trim());
            }
        }
    }
    format!("{lhs} = {rhs};")
}

fn format_mem_addr(base: &str, ma: MemArg) -> String {
    if ma.offset == 0 {
        base.to_string()
    } else if base == "0" {
        format!("0x{:x}", ma.offset)
    } else {
        format!("{base} + {}", ma.offset)
    }
}

fn load_c_type(op: &str) -> &'static str {
    match op {
        "i32.load" => "int32_t",
        "i64.load" => "int64_t",
        "f32.load" => "float",
        "f64.load" => "double",
        "i32.load8_s" | "i64.load8_s" => "int8_t",
        "i32.load8_u" | "i64.load8_u" => "uint8_t",
        "i32.load16_s" | "i64.load16_s" => "int16_t",
        "i32.load16_u" | "i64.load16_u" => "uint16_t",
        "i64.load32_s" => "int32_t",
        "i64.load32_u" => "uint32_t",
        _ => "int32_t",
    }
}

fn store_c_type(op: &str) -> &'static str {
    match op {
        "i32.store" | "i64.store32" => "int32_t",
        "i64.store" => "int64_t",
        "f32.store" => "float",
        "f64.store" => "double",
        "i32.store8" | "i64.store8" => "uint8_t",
        "i32.store16" | "i64.store16" => "uint16_t",
        _ => "int32_t",
    }
}

fn format_unary(op: &str, a: &str) -> String {
    let a = &paren(a);
    match op {
        "i32.eqz" | "i64.eqz" => format!("{a} == 0"),
        "f32.neg" | "f64.neg" => format!("-{a}"),
        "f32.abs" => format!("__builtin_fabsf({a})"),
        "f64.abs" => format!("__builtin_fabs({a})"),
        "f32.sqrt" => format!("__builtin_sqrtf({a})"),
        "f64.sqrt" => format!("__builtin_sqrt({a})"),
        "f32.ceil" => format!("__builtin_ceilf({a})"),
        "f64.ceil" => format!("__builtin_ceil({a})"),
        "f32.floor" => format!("__builtin_floorf({a})"),
        "f64.floor" => format!("__builtin_floor({a})"),
        "f32.trunc" => format!("__builtin_truncf({a})"),
        "f64.trunc" => format!("__builtin_trunc({a})"),
        "i32.wrap_i64" => format!("(int32_t)({a})"),
        "i64.extend_i32_s" => format!("(int64_t)({a})"),
        // (Signed in C: a signed comparison with it stays signed.)
        "i64.extend_i32_u" => format!("(int64_t)(uint32_t)({a})"),
        "f32.convert_i32_s" | "f32.convert_i64_s" | "f32.demote_f64" => format!("(float)({a})"),
        "f64.convert_i32_s" | "f64.convert_i64_s" | "f64.promote_f32" => format!("(double)({a})"),
        "i32.trunc_f32_s" | "i32.trunc_f64_s" | "i32.trunc_sat_f32_s" | "i32.trunc_sat_f64_s" => {
            format!("(int32_t)({a})")
        }
        "i64.trunc_f32_s" | "i64.trunc_f64_s" | "i64.trunc_sat_f32_s" | "i64.trunc_sat_f64_s" => {
            format!("(int64_t)({a})")
        }
        "i32.extend8_s" => format!("(int8_t)({a})"),
        "i32.extend16_s" => format!("(int16_t)({a})"),
        "i64.extend8_s" => format!("(int64_t)(int8_t)({a})"),
        "i64.extend16_s" => format!("(int64_t)(int16_t)({a})"),
        "i64.extend32_s" => format!("(int64_t)(int32_t)({a})"),
        other => format!("__wasm_{}({a})", other.replace('.', "_")),
    }
}

fn format_binary(op: &str, a: &str, b: &str) -> String {
    let (a, b) = (&paren(a), &paren(b));
    let sym = match op {
        "i32.add" | "i64.add" | "f32.add" | "f64.add" => "+",
        "i32.sub" | "i64.sub" | "f32.sub" | "f64.sub" => "-",
        "i32.mul" | "i64.mul" | "f32.mul" | "f64.mul" => "*",
        "i32.div_s" | "i64.div_s" | "f32.div" | "f64.div" => "/",
        // (The results of unsigned operations signed again: what reads
        // them, a signed comparison or shift, an `__auto_type`, gets the
        // type the value has in WebAssembly.)
        "i32.div_u" => return format!("(int32_t)((uint32_t){a} / (uint32_t){b})"),
        "i64.div_u" => return format!("(int64_t)((uint64_t){a} / (uint64_t){b})"),
        "i32.rem_s" | "i64.rem_s" => "%",
        "i32.rem_u" => return format!("(int32_t)((uint32_t){a} % (uint32_t){b})"),
        "i64.rem_u" => return format!("(int64_t)((uint64_t){a} % (uint64_t){b})"),
        "i32.and" | "i64.and" => "&",
        "i32.or" | "i64.or" => "|",
        "i32.xor" | "i64.xor" => "^",
        "i32.shl" | "i64.shl" => "<<",
        "i32.shr_s" | "i64.shr_s" => ">>",
        "i32.shr_u" => return format!("(int32_t)((uint32_t){a} >> {b})"),
        "i64.shr_u" => return format!("(int64_t)((uint64_t){a} >> {b})"),
        "i32.eq" | "i64.eq" | "f32.eq" | "f64.eq" => "==",
        "i32.ne" | "i64.ne" | "f32.ne" | "f64.ne" => "!=",
        "i32.lt_s" | "i64.lt_s" | "f32.lt" | "f64.lt" => "<",
        "i32.gt_s" | "i64.gt_s" | "f32.gt" | "f64.gt" => ">",
        "i32.le_s" | "i64.le_s" | "f32.le" | "f64.le" => "<=",
        "i32.ge_s" | "i64.ge_s" | "f32.ge" | "f64.ge" => ">=",
        "i32.lt_u" => return format!("(uint32_t){a} < (uint32_t){b}"),
        "i32.gt_u" => return format!("(uint32_t){a} > (uint32_t){b}"),
        "i32.le_u" => return format!("(uint32_t){a} <= (uint32_t){b}"),
        "i32.ge_u" => return format!("(uint32_t){a} >= (uint32_t){b}"),
        "i64.lt_u" => return format!("(uint64_t){a} < (uint64_t){b}"),
        "i64.gt_u" => return format!("(uint64_t){a} > (uint64_t){b}"),
        "i64.le_u" => return format!("(uint64_t){a} <= (uint64_t){b}"),
        "i64.ge_u" => return format!("(uint64_t){a} >= (uint64_t){b}"),
        other => return format!("__wasm_{}({a}, {b})", other.replace('.', "_")),
    };
    format!("{a} {sym} {b}")
}

/// Extract printable ASCII strings from WASM linear memory `DataSegment`s.
pub fn collect_strings(m: &WasmModule) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for seg in &m.data_segments {
        let base = seg.offset.unwrap_or(0) as u64;
        let mut i = 0;
        while i < seg.data.len() {
            if (0x20..=0x7e).contains(&seg.data[i]) {
                let start = i;
                while i < seg.data.len()
                    && ((0x20..=0x7e).contains(&seg.data[i]) || seg.data[i] == b'\n' || seg.data[i] == b'\t')
                {
                    i += 1;
                }
                if i - start >= 4 {
                    let s = String::from_utf8_lossy(&seg.data[start..i]).into_owned();
                    out.push((base + start as u64, s));
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_module_decompiles_to_c_its_target_compiles() {
        // tests/fixtures/src/wasm/ops.c, clang for wasm32 (build.sh).
        let m = crate::wasm::parse(include_bytes!("../../tests/fixtures/wasm/ops.wasm")).expect("a module");
        let c = decompile_module(&m);
        for want in [
            // Helpers for what C has no operator for, declared before use.
            "static inline int32_t __wasm_i32_rotl(uint32_t x, uint32_t n)",
            "return __wasm_i32_rotl(p0, p1);",
            "return __wasm_i32_clz((p0 | 1));",
            // Unsigned 32-bit division as 32-bit.
            // (An unsigned operation's result signed again.)
            "v0 = (int32_t)((uint32_t)p0 / (uint32_t)p1);",
            // (A 32-bit value widened and shifted as 64 bits.)
            "return ((int64_t)*(uint32_t*)(p0) << (int64_t)(uint32_t)(p1)) + (int64_t)*(uint32_t*)(p0 + 4);",
            // A counter in memory stepped, not the pointer to it.
            "++*(int32_t*)(p0);",
            // A variable at a fixed address, said where it is.
            "#define g_400 (*(int32_t *)0x400)",
            // A call through a pointer, of the call's type.
            "return ((int32_t (*)(int32_t))__wasm_table[g_404])(p0) + 1;",
            "(p0 < __builtin_inf() ? p0 : -1.0)",
            "(p0 == (-9223372036854775807LL - 1) ? 0LL : p0)",
            "return (p1 + p0) * p2;",
            // Each function declared first; imports from where they come.
            "int32_t rot(int32_t, int32_t);",
            // A value on the stack kept past a change of what it read: a
            // temporary first (adler32's `b += a`).
            "__auto_type t1 = p1 + p2;",
            "return (((t2 + p1) + p0) << 16) | p0;",
            // A loop left at its end unless it branches back.
            "if (v3 != v2) continue;\n        break;\n    }",
            // A switch's cases go by label (`break` would leave the switch).
            "case 0: goto L_5;",
        ] {
            assert!(c.contains(want), "{want}\n{c}");
        }
    }
}
