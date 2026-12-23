//! Structured WebAssembly-to-C-like decompiler.
//!
//! Because WebAssembly bytecode already encodes structured control flow
//! (`block`/`loop`/`if`/`else`/`end`/`br`/`br_if`/`br_table`), we lift it
//! directly into readable C-like source with stack-to-expression folding,
//! typed locals/params/globals, and `memcpy`/`memset`/typed memory derefs.

use std::fmt::Write;

use super::bytecode::{self, BlockType, CatchClause, MemArg, Op};
use super::{ValType, WasmFunc, WasmModule};

/// Decompile an entire WASM module (imports + globals + all defined functions).
pub fn decompile_module(m: &WasmModule) -> String {
    let names = c_names(m);
    let mut out = String::new();
    let title = m.module_name.as_deref().unwrap_or("module");
    let _ = writeln!(out, "// Decompiled by Kire (WebAssembly: {title})");
    let _ = writeln!(out, "#include <stdint.h>");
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
    let has_active_data = m
        .data_segments
        .iter()
        .any(|s| s.offset.is_some() && !s.data.is_empty());
    let total_active_bytes: usize = m
        .data_segments
        .iter()
        .filter(|s| s.offset.is_some())
        .map(|s| s.data.len())
        .sum();
    let emit_data_init = has_active_data && total_active_bytes <= 65536;
    let bodies: Vec<String> = m
        .funcs
        .iter()
        .map(|f| decompile_func_named(m, f, &names, emit_data_init))
        .collect();
    for (i, g) in m.globals.iter().enumerate() {
        let gname = format!("g{i}");
        if !bodies.iter().any(|b| uses_name(b, &gname)) {
            continue;
        }
        let kw = if g.mutable { "" } else { "const " };
        let init = g
            .init_val
            .map(|v| format!(" = {v}"))
            .unwrap_or_default();
        let sp_note = if i == 0 && g.mutable && g.val_type == ValType::I32 && g.init_val.is_some_and(|v| v >= 4096 && v % 16 == 0) {
            " /* __stack_pointer */"
        } else {
            ""
        };
        let _ = writeln!(out, "{kw}{} {gname}{init};{sp_note}", g.val_type.c_name());
    }
    if emit_data_init {
        out.push_str("\nstatic int __wasm_data_ready = 0;\n");
        out.push_str("static void __wasm_init_data(void) {\n");
        out.push_str("    if (__wasm_data_ready) return;\n");
        out.push_str("    __wasm_data_ready = 1;\n");
        for (si, seg) in m.data_segments.iter().enumerate() {
            let Some(off) = seg.offset else { continue };
            if seg.data.is_empty() {
                continue;
            }
            let bytes = seg
                .data
                .iter()
                .map(|b| format!("{b}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "    static const uint8_t s{si}[{}] = {{ {bytes} }};", seg.data.len());
            let _ = writeln!(out, "    __builtin_memcpy((void *)0x{off:x}, s{si}, sizeof(s{si}));");
        }
        out.push_str("}\n");
    }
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

/// Strip trailing C++ parameter list `(args...)` (and `const`/`noexcept`
/// qualifiers) from a demangled symbol name, preserving template args `<...>`.
fn strip_demangled_params(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut angle = 0i32;
    let mut paren = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => angle += 1,
            b'>' => angle = (angle - 1).max(0),
            b'(' if angle == 0 && paren == 0 => return s[..i].trim(),
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            _ => {}
        }
    }
    s.trim()
}

/// Convert a raw or demangled Wasm symbol into a clean, valid C identifier.
fn sanitize_c_ident(raw: &str) -> String {
    let demangled = crate::symbols::demangle_any(raw);
    let base = if demangled != raw {
        strip_demangled_params(&demangled)
    } else {
        raw
    };
    // Convert `::` to `__`, other non-identifier chars to `_`, and collapse 3+ `_`.
    let mut name = String::with_capacity(base.len());
    let chars: Vec<char> = base.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphanumeric() || c == '_' {
            name.push(c);
            i += 1;
        } else if c == ':' && chars.get(i + 1) == Some(&':') {
            if !name.ends_with("__") {
                name.push_str("__");
            }
            i += 2;
        } else {
            if !name.ends_with('_') {
                name.push('_');
            }
            i += 1;
        }
    }
    if demangled != raw {
        while name.starts_with('_') {
            name.remove(0);
        }
        while name.ends_with('_') {
            name.pop();
        }
    }
    // Avoid LLD linker-reserved names that cause duplicate-symbol errors on recompile.
    if matches!(name.as_str(), "__wasm_call_ctors" | "__wasm_apply_data_relocs") {
        name = name.trim_start_matches('_').to_string();
    }
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert_str(0, "f_");
    }
    if matches!(
        name.as_str(),
        "auto" | "break" | "case" | "char" | "const" | "continue" | "default" | "do"
            | "double" | "else" | "enum" | "extern" | "float" | "for" | "goto" | "if"
            | "int" | "long" | "register" | "return" | "short" | "signed" | "sizeof"
            | "static" | "struct" | "switch" | "typedef" | "union" | "unsigned" | "void"
            | "volatile" | "while"
    ) {
        name.push_str("_fn");
    }
    name
}

/// Each function's name in C (imports first, by the module's function
/// index): demangled if C++/Rust-mangled, sanitized to a valid C identifier,
/// and made unique (`dummy`, `dummy_12`).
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
        let mut name = sanitize_c_ident(&raw);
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
    result_vars: Vec<String>,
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
    Try,
    TryTable,
}

/// Decompile a single WASM function to readable C-like code.
pub fn decompile_func(m: &WasmModule, f: &WasmFunc) -> String {
    decompile_func_named(m, f, &c_names(m), false)
}

/// `decompile_func` with the module's function names in C (`c_names`).
fn decompile_func_named(m: &WasmModule, f: &WasmFunc, names: &[String], emit_data_init: bool) -> String {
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
    let exp_prefix = if f.exported {
        if own_name != f.name && !matches!(f.name.as_str(), "__wasm_call_ctors" | "__wasm_apply_data_relocs") {
            format!("__attribute__((export_name(\"{}\"))) ", f.name)
        } else {
            "/* export */ ".to_string()
        }
    } else {
        String::new()
    };
    let params_str = if params_str.is_empty() { "void".to_string() } else { params_str };
    let _ = writeln!(out, "{exp_prefix}{ret_ty} {own_name}({params_str}) {{");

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
        result_vars: Vec::new(),
        stack_height: 0,
        is_loop_exit_block: false,
    }];

    let indent_of = |frames: &[Frame]| -> String {
        let depth = frames
            .iter()
            .filter(|fr| {
                matches!(
                    fr.kind,
                    FrameKind::Func | FrameKind::Loop | FrameKind::If | FrameKind::Try | FrameKind::TryTable
                )
            })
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
                                Op::Block(_) | Op::Loop(_) | Op::If(_) | Op::Try(_) | Op::TryTable(..) => depth += 1,
                                Op::End | Op::Delegate(_) => {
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
                let result_vars = alloc_result_vars(m, *bt, &mut tmp_counter, &mut lines, &ind);
                frames.push(Frame {
                    kind: FrameKind::Block,
                    label_id: label_counter,
                    label_used: false,
                    result_vars,
                    stack_height: stack.len(),
                    is_loop_exit_block: next_is_loop,
                });
            }
            Op::Loop(bt) => {
                label_counter += 1;
                let result_vars = alloc_result_vars(m, *bt, &mut tmp_counter, &mut lines, &ind);
                lines.push(format!("{ind}while (1) {{"));
                loop_heads.insert(label_counter, lines.len());
                frames.push(Frame {
                    kind: FrameKind::Loop,
                    label_id: label_counter,
                    label_used: false,
                    result_vars,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
            }
            Op::If(bt) => {
                label_counter += 1;
                let cond = pop(&mut stack);
                let result_vars = alloc_result_vars(m, *bt, &mut tmp_counter, &mut lines, &ind);
                lines.push(format!("{ind}if ({cond}) {{"));
                frames.push(Frame {
                    kind: FrameKind::If,
                    label_id: label_counter,
                    label_used: false,
                    result_vars,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
            }
            Op::Else => {
                if let Some(fr) = frames.last() {
                    assign_frame_results(fr, &mut stack, &mut lines, &ind);
                    stack.truncate(fr.stack_height);
                }
                let outer_ind = "    ".repeat(
                    frames
                        .iter()
                        .filter(|fr| {
                            matches!(
                                fr.kind,
                                FrameKind::Func | FrameKind::Loop | FrameKind::If | FrameKind::Try | FrameKind::TryTable
                            )
                        })
                        .count()
                        .saturating_sub(1),
                );
                lines.push(format!("{outer_ind}}} else {{"));
            }
            Op::Try(bt) => {
                label_counter += 1;
                let result_vars = alloc_result_vars(m, *bt, &mut tmp_counter, &mut lines, &ind);
                lines.push(format!("{ind}try {{"));
                frames.push(Frame {
                    kind: FrameKind::Try,
                    label_id: label_counter,
                    label_used: false,
                    result_vars,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
            }
            Op::Catch(tag_idx) => {
                if let Some(fr) = frames.last() {
                    assign_frame_results(fr, &mut stack, &mut lines, &ind);
                    stack.truncate(fr.stack_height);
                }
                let outer_ind = "    ".repeat(
                    frames
                        .iter()
                        .filter(|fr| {
                            matches!(
                                fr.kind,
                                FrameKind::Func | FrameKind::Loop | FrameKind::If | FrameKind::Try | FrameKind::TryTable
                            )
                        })
                        .count()
                        .saturating_sub(1),
                );
                let tag_name = m.tag_name(*tag_idx);
                let params = m
                    .tag_type(*tag_idx)
                    .map(|ft| ft.params.clone())
                    .unwrap_or_default();
                let mut decls = Vec::with_capacity(params.len());
                for vt in params {
                    tmp_counter += 1;
                    let ev = format!("exn{tmp_counter}");
                    decls.push(format!("{} {ev}", vt.c_name()));
                    stack.push(ev);
                }
                if decls.is_empty() {
                    lines.push(format!("{outer_ind}}} catch (...) /* {tag_name} */ {{"));
                } else {
                    lines.push(format!("{outer_ind}}} catch ({} /* {tag_name} */) {{", decls.join(", ")));
                }
            }
            Op::CatchAll => {
                if let Some(fr) = frames.last() {
                    assign_frame_results(fr, &mut stack, &mut lines, &ind);
                    stack.truncate(fr.stack_height);
                }
                let outer_ind = "    ".repeat(
                    frames
                        .iter()
                        .filter(|fr| {
                            matches!(
                                fr.kind,
                                FrameKind::Func | FrameKind::Loop | FrameKind::If | FrameKind::Try | FrameKind::TryTable
                            )
                        })
                        .count()
                        .saturating_sub(1),
                );
                lines.push(format!("{outer_ind}}} catch (...) {{"));
            }
            Op::Delegate(depth) => {
                let Some(fr) = frames.pop() else { break };
                assign_frame_results(&fr, &mut stack, &mut lines, &ind);
                stack.truncate(fr.stack_height);
                for tv in &fr.result_vars {
                    stack.push(tv.clone());
                }
                let close_ind = indent_of(&frames);
                let target_note = if (*depth as usize) < frames.len() {
                    let tidx = frames.len() - 1 - (*depth as usize);
                    if frames[tidx].kind == FrameKind::Func {
                        "caller".to_string()
                    } else {
                        frames[tidx].label_used = true;
                        format!("L_{}", frames[tidx].label_id)
                    }
                } else {
                    format!("depth {depth}")
                };
                lines.push(format!("{close_ind}}} /* delegate {target_note} */"));
                if fr.label_used {
                    lines.push(format!("{close_ind}L_{}:;", fr.label_id));
                }
            }
            Op::Throw(tag_idx) => {
                let tag_name = m.tag_name(*tag_idx);
                let np = m.tag_type(*tag_idx).map(|ft| ft.params.len()).unwrap_or(0);
                let mut args = Vec::with_capacity(np);
                for _ in 0..np {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                lines.push(format!("{ind}throw {tag_name}({});", args.join(", ")));
            }
            Op::Rethrow(_) => {
                lines.push(format!("{ind}throw;"));
            }
            Op::ThrowRef => {
                let exn = pop(&mut stack);
                lines.push(format!("{ind}throw {exn};"));
            }
            Op::TryTable(bt, clauses) => {
                label_counter += 1;
                let result_vars = alloc_result_vars(m, *bt, &mut tmp_counter, &mut lines, &ind);
                let mut desc = Vec::with_capacity(clauses.len());
                for cl in clauses {
                    let (kind_s, d) = match cl {
                        CatchClause::Catch(t, l) => (format!("catch {}", m.tag_name(*t)), *l as usize),
                        CatchClause::CatchRef(t, l) => (format!("catch_ref {}", m.tag_name(*t)), *l as usize),
                        CatchClause::CatchAll(l) => ("catch_all".to_string(), *l as usize),
                        CatchClause::CatchAllRef(l) => ("catch_all_ref".to_string(), *l as usize),
                    };
                    let tgt = if d < frames.len() {
                        let tidx = frames.len() - 1 - d;
                        if frames[tidx].kind == FrameKind::Func {
                            "return".to_string()
                        } else {
                            frames[tidx].label_used = true;
                            format!("L_{}", frames[tidx].label_id)
                        }
                    } else {
                        format!("depth {d}")
                    };
                    desc.push(format!("{kind_s} -> {tgt}"));
                }
                if desc.is_empty() {
                    lines.push(format!("{ind}try {{"));
                } else {
                    lines.push(format!("{ind}try /* {} */ {{", desc.join(", ")));
                }
                frames.push(Frame {
                    kind: FrameKind::TryTable,
                    label_id: label_counter,
                    label_used: false,
                    result_vars,
                    stack_height: stack.len(),
                    is_loop_exit_block: false,
                });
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
                assign_frame_results(&fr, &mut stack, &mut lines, &ind);
                stack.truncate(fr.stack_height);
                for tv in &fr.result_vars {
                    stack.push(tv.clone());
                }
                let close_ind = indent_of(&frames);
                match fr.kind {
                    // A branch to a loop goes to its start; to an `if`/`try`, past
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
                                Op::Br(_)
                                    | Op::BrTable(..)
                                    | Op::Return
                                    | Op::ReturnCall(_)
                                    | Op::ReturnCallIndirect(..)
                                    | Op::Throw(_)
                                    | Op::Rethrow(_)
                                    | Op::ThrowRef
                                    | Op::Unreachable
                            );
                        if !went {
                            lines.push(format!("{close_ind}    break;"));
                        }
                        lines.push(format!("{close_ind}}}"));
                    }
                    FrameKind::If | FrameKind::Try | FrameKind::TryTable => {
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
                    false,
                );
                if let Some(s) = stmt {
                    lines.push(format!("{ind}{s}"));
                }
            }
            Op::BrIf(depth) => {
                let cond = pop(&mut stack);
                if let Some(s) = emit_branch(&mut frames, *depth, &mut stack, has_result, false, true) {
                    lines.push(format!("{ind}if ({cond}) {s}"));
                }
            }
            Op::BrTable(targets, def) => {
                let selector = pop(&mut stack);
                lines.push(format!("{ind}switch ({selector}) {{"));
                for (ci, &d) in targets.iter().enumerate() {
                    if let Some(s) = emit_branch_as(&mut frames, d, &mut stack, has_result, false, true, true) {
                        lines.push(format!("{ind}    case {ci}: {s}"));
                    }
                }
                if let Some(s) = emit_branch_as(&mut frames, *def, &mut stack, has_result, false, true, true) {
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
            Op::ReturnCall(fidx) => {
                let callee = names.get(*fidx as usize).cloned().unwrap_or_else(|| m.func_name(*fidx));
                let ft = m.func_type(*fidx);
                let np = ft.map(|s| s.params.len()).unwrap_or(0);
                let mut args = Vec::with_capacity(np);
                for _ in 0..np {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let call = format!("{callee}({})", args.join(", "));
                if has_result {
                    lines.push(format!("{ind}return {call};"));
                } else {
                    lines.push(format!("{ind}{call};"));
                    lines.push(format!("{ind}return;"));
                }
            }
            Op::ReturnCallIndirect(tidx, _tbl) => {
                let fn_idx = pop(&mut stack);
                let ft = m.types.get(*tidx as usize);
                let np = ft.map(|s| s.params.len()).unwrap_or(0);
                let mut args = Vec::with_capacity(np);
                for _ in 0..np {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let ret = ft.and_then(|s| s.results.first()).map(|t| t.c_name()).unwrap_or("void");
                let ptypes = ft
                    .map(|s| s.params.iter().map(|t| t.c_name()).collect::<Vec<_>>().join(", "))
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "void".into());
                let fptr = format!("(({ret} (*)({ptypes}))__wasm_table[{fn_idx}])");
                let call = format!("{fptr}({})", args.join(", "));
                if has_result {
                    lines.push(format!("{ind}return {call};"));
                } else {
                    lines.push(format!("{ind}{call};"));
                    lines.push(format!("{ind}return;"));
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
    structure_lines(&mut lines);
    // Merge leading `vK = expr;` assignments into the local declarations to avoid
    // redundant `int32_t v0 = 0;\n    v0 = expr;`.
    let mut local_decls: Vec<(String, &'static str, String)> = f
        .locals
        .iter()
        .enumerate()
        .map(|(i, vt)| (local_name((num_params + i) as u32), vt.c_name(), "0".to_string()))
        .collect();
    let mut skip_leading = 0usize;
    while skip_leading < lines.len() {
        let l = &lines[skip_leading];
        if let Some(rest) = l.strip_prefix("    ")
            && let Some((lhs, rhs_semi)) = rest.split_once(" = ")
            && let Some(rhs) = rhs_semi.strip_suffix(';')
            && let Some(pos) = local_decls.iter().position(|(n, _, _)| n == lhs)
            && !uses_name(rhs, lhs)
            // Don't reorder past another local that `rhs` reads if that local wasn't declared yet
            && local_decls[pos + 1..].iter().all(|(n, _, _)| !uses_name(rhs, n))
            && !reads_state(rhs)
        {
            local_decls[pos].2 = rhs.to_string();
            skip_leading += 1;
        } else {
            break;
        }
    }
    if emit_data_init
        && f.exported
        && insns.iter().any(|ins| matches!(ins.op, Op::Load(..) | Op::Store(..) | Op::MemoryCopy | Op::MemoryFill))
    {
        out.push_str("    __wasm_init_data();\n");
    }
    for (lname, cty, init) in &local_decls {
        let _ = writeln!(out, "    {cty} {lname} = {init};");
    }
    for l in lines.into_iter().skip(skip_leading) {
        out.push_str(&l);
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn pop(stack: &mut Vec<String>) -> String {
    stack.pop().unwrap_or_else(|| "0".into())
}

fn block_result_types(m: &WasmModule, bt: BlockType) -> Vec<ValType> {
    match bt {
        BlockType::Empty => Vec::new(),
        BlockType::Val(vt) => vec![vt],
        BlockType::TypeIdx(t) => m
            .types
            .get(t as usize)
            .map(|ft| ft.results.clone())
            .unwrap_or_default(),
    }
}

fn alloc_result_vars(
    m: &WasmModule,
    bt: BlockType,
    tmp_counter: &mut usize,
    lines: &mut Vec<String>,
    ind: &str,
) -> Vec<String> {
    block_result_types(m, bt)
        .into_iter()
        .map(|vt| {
            *tmp_counter += 1;
            let tv = format!("t{tmp_counter}");
            lines.push(format!("{ind}{} {tv};", vt.c_name()));
            tv
        })
        .collect()
}

fn assign_frame_results(
    fr: &Frame,
    stack: &mut Vec<String>,
    lines: &mut Vec<String>,
    ind: &str,
) {
    let n = fr.result_vars.len();
    if n > 0 && stack.len() >= fr.stack_height + n {
        let mut vals = Vec::with_capacity(n);
        for _ in 0..n {
            vals.push(pop(stack));
        }
        vals.reverse();
        for (tv, v) in fr.result_vars.iter().zip(vals) {
            lines.push(format!("{ind}{tv} = {v};"));
        }
    }
}

fn emit_branch(
    frames: &mut [Frame],
    depth: u32,
    stack: &mut Vec<String>,
    has_result: bool,
    at_end: bool,
    is_cond: bool,
) -> Option<String> {
    emit_branch_as(frames, depth, stack, has_result, at_end, false, is_cond)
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
    is_cond: bool,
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
            let v = if is_cond { stack.last().cloned().unwrap_or_else(|| "0".into()) } else { pop(stack) };
            return Some(format!("return {v};"));
        }
        return Some("return;".into());
    }
    // If branching out of a value-producing Block/If/Try, assign its result_vars first.
    let assign_prefix = if frames[target_idx].kind != FrameKind::Loop
        && !frames[target_idx].result_vars.is_empty()
        && stack.len() >= frames[target_idx].stack_height + frames[target_idx].result_vars.len()
    {
        let n = frames[target_idx].result_vars.len();
        let vals: Vec<String> = if is_cond {
            stack[stack.len() - n..].to_vec()
        } else {
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(pop(stack));
            }
            v.reverse();
            v
        };
        let mut s = String::new();
        for (tv, val) in frames[target_idx].result_vars.iter().zip(vals) {
            s.push_str(&format!("{tv} = {val}; "));
        }
        Some(s)
    } else {
        None
    };
    let wrap = |jump: String| -> String {
        match assign_prefix {
            Some(ref p) if is_cond && !labels_only => format!("{{ {p}{jump} }}"),
            Some(ref p) => format!("{p}{jump}"),
            None => jump,
        }
    };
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
            return Some(wrap("break;".into()));
        }
    }
    frames[target_idx].label_used = true;
    Some(wrap(format!("goto L_{};", frames[target_idx].label_id)))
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
        if rest == " - 1" || rest == " + -1" {
            return if lhs.starts_with('*') { format!("--{lhs};") } else { format!("{lhs}--;") };
        }
        if let Some(neg) = rest.strip_prefix(" + -")
            && neg.bytes().all(|b| b.is_ascii_digit() || b == b'L')
        {
            return format!("{lhs} -= {neg};");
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
        format!("{} + {}", paren(base), ma.offset)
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

fn is_nonneg_int_lit(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || b == b'L')
}

fn format_u32_cmp(op: &str, a: &str, b: &str) -> String {
    let lhs = if is_nonneg_int_lit(a) { a.to_string() } else { format!("(uint32_t){a}") };
    let rhs = if is_nonneg_int_lit(b) { b.to_string() } else { format!("(uint32_t){b}") };
    format!("{lhs} {op} {rhs}")
}

fn format_u64_cmp(op: &str, a: &str, b: &str) -> String {
    let lhs = if is_nonneg_int_lit(a) { a.to_string() } else { format!("(uint64_t){a}") };
    let rhs = if is_nonneg_int_lit(b) { b.to_string() } else { format!("(uint64_t){b}") };
    format!("{lhs} {op} {rhs}")
}

fn format_binary(op: &str, a: &str, b: &str) -> String {
    let (a, b) = (&paren(a), &paren(b));
    if matches!(op, "i32.add" | "i64.add")
        && let Some(pos) = b.strip_prefix('-')
        && is_nonneg_int_lit(pos)
    {
        return format!("{a} - {pos}");
    }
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
        "i32.lt_u" => return format_u32_cmp("<", a, b),
        "i32.gt_u" => return format_u32_cmp(">", a, b),
        "i32.le_u" => return format_u32_cmp("<=", a, b),
        "i32.ge_u" => return format_u32_cmp(">=", a, b),
        "i64.lt_u" => return format_u64_cmp("<", a, b),
        "i64.gt_u" => return format_u64_cmp(">", a, b),
        "i64.le_u" => return format_u64_cmp("<=", a, b),
        "i64.ge_u" => return format_u64_cmp(">=", a, b),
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

// ---------------------------------------------------------------------------
// Post-pass control-flow structuring
// ---------------------------------------------------------------------------

/// Structure raw Wasm `while (1) { ... if (c) continue; break; }`,
/// `switch (...) { case N: goto L_k; }` jump tables, and forward
/// `if (c) goto L_k; ... L_k:;` blocks into idiomatic C `do-while`,
/// `switch`, and `if`/`else`.
fn structure_lines(lines: &mut Vec<String>) {
    // 1. Structure `do { ... } while (cond);` first so loop bodies are clean.
    structure_do_while(lines);
    // 2. Inline `br_table` switch cases where all case targets follow immediately.
    structure_switches(lines);
    // 3. Iteratively structure forward `if (c) goto L_a;` into `if`/`else`.
    for _ in 0..32 {
        if !structure_forward_ifs_once(lines) {
            break;
        }
    }
    // 4. Re-run switch structuring now that inner `if (c) goto L_x;` blocks
    // inside switch cases have been structured, then one more `do-while` pass.
    structure_switches(lines);
    for _ in 0..16 {
        if !structure_forward_ifs_once(lines) {
            break;
        }
    }
    structure_do_while(lines);
}

fn leading_spaces(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| b == b' ').count();
    &s[..n]
}

fn parse_label_def(line: &str) -> Option<(&str, &str)> {
    let ind = leading_spaces(line);
    let rest = &line[ind.len()..];
    let lbl = rest.strip_suffix(":;")?;
    if lbl.starts_with("L_") && lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
        Some((ind, lbl))
    } else {
        None
    }
}

fn count_goto_refs(lines: &[String]) -> std::collections::HashMap<String, usize> {
    let mut counts = std::collections::HashMap::new();
    for line in lines {
        let mut s = line.as_str();
        while let Some(pos) = s.find("goto L_") {
            let after = &s[pos + 5..];
            let end = after.find(';').unwrap_or(after.len());
            let lbl = &after[..end];
            if lbl.starts_with("L_") && lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
                *counts.entry(lbl.to_string()).or_insert(0) += 1;
            }
            s = &after[end..];
        }
    }
    counts
}

fn negate_cond(cond: &str) -> String {
    let c = cond.trim();
    // Strip matching outer parens if they wrap the entire expression.
    let inner = if c.starts_with('(') && c.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (i, b) in c.bytes().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 && i + 1 < c.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all { &c[1..c.len() - 1] } else { c }
    } else {
        c
    };

    // If it already starts with `!`, unwrap it.
    if let Some(rest) = inner.strip_prefix('!') {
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
        return rest.to_string();
    }

    // Look for a single top-level comparison operator (no `&&` or `||` at depth 0).
    let bytes = inner.as_bytes();
    let mut depth = 0i32;
    let mut cmp_pos: Option<(usize, usize, &'static str)> = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ if depth == 0 => {
                if bytes[i..].starts_with(b"&&") || bytes[i..].starts_with(b"||") {
                    cmp_pos = None;
                    break;
                }
                let matched = if bytes[i..].starts_with(b" == ") {
                    Some((i, 4, " != "))
                } else if bytes[i..].starts_with(b" != ") {
                    Some((i, 4, " == "))
                } else if bytes[i..].starts_with(b" <= ") {
                    Some((i, 4, " > "))
                } else if bytes[i..].starts_with(b" >= ") {
                    Some((i, 4, " < "))
                } else if bytes[i..].starts_with(b" < ") {
                    Some((i, 3, " >= "))
                } else if bytes[i..].starts_with(b" > ") {
                    Some((i, 3, " <= "))
                } else {
                    None
                };
                if let Some(m) = matched {
                    if cmp_pos.is_some() {
                        cmp_pos = None;
                        break;
                    }
                    cmp_pos = Some(m);
                    i += m.1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some((pos, len, inv)) = cmp_pos {
        return format!("{}{}{}", &inner[..pos], inv, &inner[pos + len..]);
    }

    // Simple identifier or dereference: `!x` or `!(expr)`.
    if inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        format!("!{inner}")
    } else {
        format!("!({inner})")
    }
}

/// Rewrite `while (1) { ... if (COND) continue; break; }` to `do { ... } while (COND);`
/// when there is no other `continue;` targeting this loop inside its body.
fn structure_do_while(lines: &mut Vec<String>) {
    let mut i = 0;
    while i < lines.len() {
        let ind = leading_spaces(&lines[i]).to_string();
        if lines[i][ind.len()..] != *"while (1) {" {
            i += 1;
            continue;
        }
        // Find matching closing brace at `ind`.
        let mut depth = 1usize;
        let mut end = None;
        let mut inner_loop_depth = 0usize;
        let mut other_continue = false;
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            let t = l.trim();
            if t.ends_with('{') {
                depth += 1;
                if t.starts_with("while ") || t.starts_with("do {") || t.starts_with("for ") {
                    inner_loop_depth += 1;
                }
            }
            if t == "}" || t.starts_with("} ") {
                if depth == 1 {
                    end = Some(j);
                    break;
                }
                depth -= 1;
                if inner_loop_depth > 0 && (t == "}" || t.starts_with("} while")) {
                    // Conservative: don't under-count inner loops.
                    inner_loop_depth = inner_loop_depth.saturating_sub(1);
                }
            }
            // Check for an earlier `continue;` belonging to this loop.
            if inner_loop_depth == 0 && t.contains("continue;") {
                // Allowed only if it's the penultimate line (`end - 2`).
                // We check exact position below once `end` is known.
                other_continue = true;
            }
        }
        let Some(end_idx) = end else {
            i += 1;
            continue;
        };
        if end_idx >= i + 3 {
            let body_ind = format!("{ind}    ");
            let penult = &lines[end_idx - 2];
            let last = &lines[end_idx - 1];
            if last == &format!("{body_ind}break;")
                && let Some(rest) = penult.strip_prefix(&format!("{body_ind}if ("))
                && let Some(cond) = rest.strip_suffix(") continue;")
            {
                // Verify no OTHER `continue;` exists in `i+1 .. end_idx-2` at inner_loop_depth == 0.
                let mut safe = true;
                if other_continue {
                    let mut ldepth = 0usize;
                    for l in &lines[i + 1..end_idx - 2] {
                        let t = l.trim();
                        if t.starts_with("while ") || t.starts_with("do {") || t.starts_with("for ") {
                            ldepth += 1;
                        }
                        if ldepth == 0 && t.contains("continue;") {
                            safe = false;
                            break;
                        }
                        if ldepth > 0 && (t == "}" || t.starts_with("} while")) {
                            ldepth -= 1;
                        }
                    }
                }
                if safe {
                    let cond_owned = cond.to_string();
                    lines[i] = format!("{ind}do {{");
                    lines[end_idx] = format!("{ind}}} while ({cond_owned});");
                    lines.drain(end_idx - 2..end_idx);
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Inline `switch (SEL) { case N: goto L_x; ... default: goto L_d; }` followed
/// immediately by contiguous `L_x:; ...` blocks into a structured `switch`.
fn structure_switches(lines: &mut Vec<String>) {
    let mut i = 0;
    while i < lines.len() {
        let ind = leading_spaces(&lines[i]).to_string();
        let trimmed = &lines[i][ind.len()..];
        let Some(sel_rest) = trimmed.strip_prefix("switch (") else {
            i += 1;
            continue;
        };
        let Some(sel) = sel_rest.strip_suffix(") {") else {
            i += 1;
            continue;
        };
        let sel = sel.to_string();

        // Parse `case N: goto L_x;` and `default: goto L_d;` lines until `{ind}}`.
        let case_ind = format!("{ind}    ");
        let mut entries: Vec<(Option<usize>, String)> = Vec::new();
        let mut sw_end = None;
        let mut valid = true;
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            if l == &format!("{ind}}}") {
                sw_end = Some(j);
                break;
            }
            let Some(rest) = l.strip_prefix(&case_ind) else {
                valid = false;
                break;
            };
            if let Some(c_rest) = rest.strip_prefix("case ")
                && let Some((num_s, tgt)) = c_rest.split_once(": goto ")
                && let Ok(num) = num_s.parse::<usize>()
                && let Some(lbl) = tgt.strip_suffix(';')
                && lbl.starts_with("L_")
            {
                entries.push((Some(num), lbl.to_string()));
            } else if let Some(tgt) = rest.strip_prefix("default: goto ")
                && let Some(lbl) = tgt.strip_suffix(';')
                && lbl.starts_with("L_")
            {
                entries.push((None, lbl.to_string()));
            } else {
                valid = false;
                break;
            }
        }
        let Some(sw_end_idx) = sw_end else {
            i += 1;
            continue;
        };
        if !valid || entries.is_empty() {
            i += 1;
            continue;
        }

        // Collect all unique target labels referenced by this switch.
        let mut sw_targets: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut sw_ref_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (_, lbl) in &entries {
            sw_targets.insert(lbl.clone());
            *sw_ref_counts.entry(lbl.clone()).or_insert(0) += 1;
        }

        // Scan contiguous labeled blocks immediately after `sw_end_idx` at indent `ind`.
        let mut blocks: Vec<(String, Vec<String>)> = Vec::new();
        let mut scan = sw_end_idx + 1;
        let mut exit_label: Option<String> = None;
        let mut exit_label_line: Option<usize> = None;
        let mut block_region_end = scan;
        let mut brace_depth = 0i32;

        // First line after switch must be a target label at indent `ind`.
        if scan >= lines.len() {
            i += 1;
            continue;
        }
        let Some((first_ind, first_lbl)) = parse_label_def(&lines[scan]) else {
            i += 1;
            continue;
        };
        if first_ind != ind || !sw_targets.contains(first_lbl) {
            i += 1;
            continue;
        }

        // Default target is a strong candidate for exit_label if it appears at the end.
        let default_lbl = entries.iter().find(|(k, _)| k.is_none()).map(|(_, l)| l.clone());

        let mut cur_lbl = first_lbl.to_string();
        let mut cur_body: Vec<String> = Vec::new();
        scan += 1;
        while scan < lines.len() {
            let l = &lines[scan];
            if brace_depth == 0
                && let Some((lind, lbl)) = parse_label_def(l)
                && lind == ind
            {
                // Save previous block.
                blocks.push((cur_lbl.clone(), std::mem::take(&mut cur_body)));
                // Is this label the common exit label?
                // It is the exit label if it's NOT one of the remaining case bodies
                // OR if any previous block jumped to it via `goto L_lbl;`,
                // OR if it is the default label and all other sw_targets have been seen.
                let jumped_from_prev = blocks.iter().any(|(_, b)| {
                    b.iter().any(|bl| bl.contains(&format!("goto {lbl};")))
                });
                let seen_set: std::collections::HashSet<&str> =
                    blocks.iter().map(|(k, _)| k.as_str()).collect();
                let all_other_seen = sw_targets
                    .iter()
                    .all(|t| t == lbl || seen_set.contains(t.as_str()));
                if jumped_from_prev || (!sw_targets.contains(lbl)) || (default_lbl.as_deref() == Some(lbl) && all_other_seen) {
                    exit_label = Some(lbl.to_string());
                    exit_label_line = Some(scan);
                    block_region_end = scan + 1;
                    break;
                }
                cur_lbl = lbl.to_string();
                scan += 1;
                continue;
            }
            // Track braces; if we hit a closing brace at indent < `ind`, stop!
            let t = l.trim();
            if brace_depth == 0 && (t == "}" || t.starts_with("} ")) && leading_spaces(l).len() < ind.len() {
                blocks.push((cur_lbl.clone(), std::mem::take(&mut cur_body)));
                block_region_end = scan;
                break;
            }
            if t.ends_with('{') {
                brace_depth += 1;
            }
            if t == "}" || t.starts_with("} ") {
                brace_depth -= 1;
            }
            cur_body.push(l.clone());
            scan += 1;
        }
        if scan == lines.len() && !cur_body.is_empty() && exit_label.is_none() {
            blocks.push((cur_lbl, cur_body));
            block_region_end = scan;
        }

        // Verify every switch target (except `exit_label`) is present in `blocks`,
        // and no code outside `i..block_region_end` jumps to any inlined case label.
        let block_map: std::collections::HashMap<String, Vec<String>> =
            blocks.iter().cloned().collect();
        let all_covered = sw_targets
            .iter()
            .all(|t| exit_label.as_deref() == Some(t.as_str()) || block_map.contains_key(t));
        if !all_covered || blocks.is_empty() {
            i += 1;
            continue;
        }
        let total_refs = count_goto_refs(lines);
        let safe_labels = blocks.iter().all(|(lbl, _)| {
            let sw_c = sw_ref_counts.get(lbl).copied().unwrap_or(0);
            let tot_c = total_refs.get(lbl).copied().unwrap_or(0);
            sw_c == tot_c
        });
        if !safe_labels {
            i += 1;
            continue;
        }
        // Verify no case block contains a top-level `break;` (which targets an
        // enclosing loop — inlining it into `switch` would hijack it to exit
        // the switch instead of the loop!).
        let has_outer_break = blocks.iter().any(|(_, body)| {
            let mut nested = 0usize;
            for bl in body {
                let t = bl.trim();
                if t.starts_with("while ") || t.starts_with("do {") || t.starts_with("for ") || t.starts_with("switch ") {
                    nested += 1;
                } else if nested > 0 && (t == "}" || t.starts_with("} while")) {
                    nested -= 1;
                } else if nested == 0 && (t == "break;" || t.ends_with(" break;")) {
                    return true;
                }
            }
            false
        });
        if has_outer_break {
            i += 1;
            continue;
        }

        // Verify each block (except the last one before exit_label) ends with a terminator
        // so we don't accidentally drop fallthrough between different case blocks.
        let ends_cleanly = blocks.iter().enumerate().all(|(bi, (_, body))| {
            let Some(last) = body.last().map(|s| s.trim()) else {
                return bi + 1 == blocks.len();
            };
            let is_term = last.starts_with("return")
                || last.starts_with("goto ")
                || last == "break;"
                || last == "continue;"
                || last == "__builtin_trap();";
            is_term || bi + 1 == blocks.len()
        });
        if !ends_cleanly {
            i += 1;
            continue;
        }

        // Group switch entries by target label, preserving order of first appearance.
        let mut groups: Vec<(Vec<Option<usize>>, String)> = Vec::new();
        for (case_num, lbl) in &entries {
            if let Some(g) = groups.iter_mut().find(|(_, l)| l == lbl) {
                g.0.push(*case_num);
            } else {
                groups.push((vec![*case_num], lbl.clone()));
            }
        }

        let mut new_lines: Vec<String> = Vec::new();
        new_lines.push(format!("{ind}switch ({sel}) {{"));
        let mut exit_still_used_inside = false;
        let exit_goto = exit_label.as_ref().map(|l| format!("goto {l};"));

        for (case_nums, lbl) in &groups {
            if exit_label.as_deref() == Some(lbl.as_str()) {
                // Only emit empty `default: break;` if there are also explicit cases going to exit,
                // or skip if it's purely `default: goto exit;`.
                let non_default: Vec<usize> = case_nums.iter().filter_map(|c| *c).collect();
                if non_default.is_empty() {
                    continue;
                }
                for cn in non_default {
                    new_lines.push(format!("{ind}    case {cn}:"));
                }
                if case_nums.iter().any(|c| c.is_none()) {
                    new_lines.push(format!("{ind}    default:"));
                }
                new_lines.push(format!("{ind}        break;"));
                continue;
            }
            for cn in case_nums {
                match cn {
                    Some(n) => new_lines.push(format!("{ind}    case {n}:")),
                    None => new_lines.push(format!("{ind}    default:")),
                }
            }
            let body = &block_map[lbl];
            // Track nested loop/switch depth so we only replace top-level `goto L_exit;` with `break;`.
            let mut nested = 0usize;
            let mut ended_with_term = false;
            for bl in body {
                let t = bl.trim();
                let is_exit_goto = exit_goto.as_deref() == Some(t);
                if is_exit_goto && nested == 0 {
                    let sub_ind = leading_spaces(bl);
                    new_lines.push(format!("{sub_ind}        break;"));
                    ended_with_term = true;
                    continue;
                }
                if exit_goto.as_deref().is_some_and(|eg| t.contains(eg)) {
                    exit_still_used_inside = true;
                }
                if t.starts_with("while ") || t.starts_with("do {") || t.starts_with("for ") || t.starts_with("switch ") {
                    nested += 1;
                } else if nested > 0 && (t == "}" || t.starts_with("} while")) {
                    nested -= 1;
                }
                new_lines.push(format!("        {bl}"));
                ended_with_term = t.starts_with("return")
                    || t.starts_with("goto ")
                    || t == "break;"
                    || t == "continue;"
                    || t == "__builtin_trap();";
            }
            if !ended_with_term {
                new_lines.push(format!("{ind}        break;"));
            }
        }
        new_lines.push(format!("{ind}}}"));

        // Keep `L_exit:;` only if something outside (or nested inside) still jumps to it.
        if let (Some(elbl), Some(_)) = (&exit_label, exit_label_line) {
            let outside_refs = lines[..i]
                .iter()
                .chain(lines[block_region_end..].iter())
                .filter(|l| l.contains(&format!("goto {elbl};")))
                .count();
            if outside_refs > 0 || exit_still_used_inside {
                new_lines.push(format!("{ind}{elbl}:;"));
            }
        }

        let new_len = new_lines.len();
        lines.splice(i..block_region_end, new_lines);
        i += new_len;
    }
}

/// Perform one pass of forward `if (COND) goto L_a; ... L_a:;` (and `if`/`else`)
/// structuring. Returns `true` if any transformation was made.
fn structure_forward_ifs_once(lines: &mut Vec<String>) -> bool {
    let refs = count_goto_refs(lines);
    for i in 0..lines.len() {
        let ind = leading_spaces(&lines[i]).to_string();
        let trimmed = &lines[i][ind.len()..];
        let Some(rest) = trimmed.strip_prefix("if (") else {
            continue;
        };
        let Some((cond, lbl_part)) = rest.rsplit_once(") goto ") else {
            continue;
        };
        let Some(lbl_a) = lbl_part.strip_suffix(';') else {
            continue;
        };
        if !lbl_a.starts_with("L_") || refs.get(lbl_a).copied().unwrap_or(0) != 1 {
            continue;
        }

        // Find `{ind}L_a:;` forward at the same brace depth (never crossing an outer `}`).
        let mut depth = 0i32;
        let mut pos_a = None;
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            let t = l.trim();
            if depth == 0
                && let Some((lind, lbl)) = parse_label_def(l)
                && lind == ind
                && lbl == lbl_a
            {
                pos_a = Some(j);
                break;
            }
            if depth == 0 && (t == "}" || t.starts_with("} ")) && leading_spaces(l).len() < ind.len() {
                break;
            }
            if t.ends_with('{') {
                depth += 1;
            }
            if t == "}" || t.starts_with("} ") {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
        }
        let Some(j) = pos_a else {
            continue;
        };
        if j <= i + 1 {
            continue;
        }

        // Check for `if`/`else`: line `j - 1` is `{ind}goto L_b;` with refcount == 1,
        // and `{ind}L_b:;` follows at the same brace depth.
        let mut else_end = None;
        if j >= i + 2
            && let Some(goto_b) = lines[j - 1].strip_prefix(&format!("{ind}goto "))
            && let Some(lbl_b) = goto_b.strip_suffix(';')
            && lbl_b.starts_with("L_")
            && refs.get(lbl_b).copied().unwrap_or(0) == 1
        {
            let mut d2 = 0i32;
            for (k, l) in lines.iter().enumerate().skip(j + 1) {
                let t = l.trim();
                if d2 == 0
                    && let Some((lind, lbl)) = parse_label_def(l)
                    && lind == ind
                    && lbl == lbl_b
                {
                    if k > j + 1 {
                        else_end = Some(k);
                    }
                    break;
                }
                if d2 == 0 && (t == "}" || t.starts_with("} ")) && leading_spaces(l).len() < ind.len() {
                    break;
                }
                if t.ends_with('{') {
                    d2 += 1;
                }
                if t == "}" || t.starts_with("} ") {
                    d2 -= 1;
                    if d2 < 0 {
                        break;
                    }
                }
            }
        }

        let neg = negate_cond(cond);
        if let Some(k) = else_end {
            let mut rep = Vec::with_capacity(k - i + 2);
            rep.push(format!("{ind}if ({neg}) {{"));
            for l in &lines[i + 1..j - 1] {
                rep.push(format!("    {l}"));
            }
            rep.push(format!("{ind}}} else {{"));
            for l in &lines[j + 1..k] {
                rep.push(format!("    {l}"));
            }
            rep.push(format!("{ind}}}"));
            lines.splice(i..=k, rep);
            return true;
        } else {
            let mut rep = Vec::with_capacity(j - i + 1);
            rep.push(format!("{ind}if ({neg}) {{"));
            for l in &lines[i + 1..j] {
                rep.push(format!("    {l}"));
            }
            rep.push(format!("{ind}}}"));
            lines.splice(i..=j, rep);
            return true;
        }
    }
    false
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
            // A loop structured as `do { ... } while (cond);`.
            "} while (v3 != v2);",
            // A switch's cases structured directly inside `switch (p0)`.
            "case 0:\n            return p1 + 1;",
        ] {
            assert!(c.contains(want), "{want}\n{c}");
        }
    }

    #[test]
    fn structure_if_else_do_while_and_switch() {
        let mut lines: Vec<String> = vec![
            "    if (p0 >= 0) goto L_1;".into(),
            "    return -1;".into(),
            "    L_1:;".into(),
            "    switch (p0) {".into(),
            "        case 0: goto L_3;".into(),
            "        case 1: goto L_2;".into(),
            "        default: goto L_4;".into(),
            "    }".into(),
            "    L_3:;".into(),
            "    if (p1) goto L_5;".into(),
            "    return 0;".into(),
            "    L_5:;".into(),
            "    return p0 / p1;".into(),
            "    L_2:;".into(),
            "    while (1) {".into(),
            "        p0--;".into(),
            "        if (p0 > 0) continue;".into(),
            "        break;".into(),
            "    }".into(),
            "    goto L_4;".into(),
            "    L_4:;".into(),
            "    return p0;".into(),
        ];
        structure_lines(&mut lines);
        let text = lines.join("\n");
        assert!(text.contains("if (p0 < 0) {\n        return -1;\n    }"), "{text}");
        assert!(text.contains("case 0:\n            if (!p1) {\n                return 0;\n            }\n            return p0 / p1;"), "{text}");
        assert!(text.contains("case 1:\n            do {\n                p0--;\n            } while (p0 > 0);\n            break;"), "{text}");
        assert!(!text.contains("goto L_"), "{text}");
    }

    #[test]
    fn decode_modern_opcodes_stay_aligned() {
        // return_call 0; ref.null 0x70; ref.func 1; v128.const <16 bytes>;
        // v128.load align=4 offset=8; i32.const 42; end
        let mut body = vec![
            0x12, 0x00, // return_call 0
            0xd0, 0x70, // ref.null funcref
            0xd2, 0x01, // ref.func 1
            0xfd, 0x0c, // v128.const
        ];
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&[
            0xfd, 0x00, 0x04, 0x08, // v128.load align=4 offset=8
            0x41, 0x2a, // i32.const 42
            0x0b, // end
        ]);
        let insns = bytecode::decode(&body);
        assert!(matches!(insns[0].op, Op::ReturnCall(0)));
        assert!(matches!(insns[insns.len() - 2].op, Op::I32Const(42)));
        assert!(matches!(insns[insns.len() - 1].op, Op::End));
    }

    #[test]
    fn mem_addr_parenthesizes_lower_precedence_base() {
        let ma = MemArg { align: 1, offset: 1053252 };
        assert_eq!(format_mem_addr("v16 << 1", ma), "(v16 << 1) + 1053252");
        assert_eq!(format_mem_addr("p0", ma), "p0 + 1053252");
    }

    #[test]
    fn switch_structuring_does_not_hijack_outer_loop_break() {
        let mut lines: Vec<String> = vec![
            "    while (1) {".into(),
            "        switch (v0) {".into(),
            "            case 0: goto L_2;".into(),
            "            default: goto L_1;".into(),
            "        }".into(),
            "        L_2:;".into(),
            "        v1 = 12;".into(),
            "        break;".into(),
            "        L_1:;".into(),
            "        v0--;".into(),
            "    }".into(),
        ];
        structure_lines(&mut lines);
        let text = lines.join("\n");
        // Must NOT inline `break;` into `switch (v0)` (which would exit the switch, not the loop).
        assert!(text.contains("case 0: goto L_2;"), "{text}");
    }

    #[test]
    fn legacy_and_modern_wasm_eh_decode_and_decompile() {
        // Minimal valid Wasm module with:
        // - Type 0: (i32) -> ()   (for tag 0)
        // - Type 1: (i32) -> (i32) (for functions)
        // - Type 2: () -> (i32, exnref) (for try_table catch_ref block)
        // - Tag 0: type 0, exported as "__cpp_exception"
        // - Func 0 (legacy EH): try { local.get 0; throw 0; } catch 0 { } end
        // - Func 1 (modern try_table): block (type 2) { try_table (catch_ref 0 0) { local.get 0; throw 0; } end; unreachable } end; throw_ref
        let mut wasm = Vec::new();
        wasm.extend_from_slice(crate::wasm::WASM_MAGIC);
        // Section 1 (Type): 3 types
        let sec1 = vec![
            3,
            0x60, 1, 0x7f, 0, // type 0: (i32) -> ()
            0x60, 1, 0x7f, 1, 0x7f, // type 1: (i32) -> (i32)
            0x60, 0, 2, 0x7f, 0x69, // type 2: () -> (i32, exnref)
        ];
        wasm.push(1);
        wasm.push(sec1.len() as u8);
        wasm.extend_from_slice(&sec1);
        // Section 3 (Function): 2 funcs of type 1
        wasm.extend_from_slice(&[3, 3, 2, 1, 1]);
        // Section 13 (Tag): 1 tag (attr=0, type_idx=0)
        wasm.extend_from_slice(&[13, 3, 1, 0, 0]);
        // Section 7 (Export): export tag 0 as "__cpp_exception", func 0 as "legacy_eh", func 1 as "modern_eh"
        let mut sec7 = vec![3u8];
        for (name, kind, idx) in [
            ("__cpp_exception", 0x04u8, 0u8),
            ("legacy_eh", 0x00, 0),
            ("modern_eh", 0x00, 1),
        ] {
            sec7.push(name.len() as u8);
            sec7.extend_from_slice(name.as_bytes());
            sec7.push(kind);
            sec7.push(idx);
        }
        wasm.push(7);
        wasm.push(sec7.len() as u8);
        wasm.extend_from_slice(&sec7);
        // Section 10 (Code): 2 bodies
        // Body 0 (legacy_eh): 0 locals; try (result i32) local.get 0; throw 0; catch 0; end; end
        let b0 = vec![0, 0x06, 0x7f, 0x20, 0x00, 0x08, 0x00, 0x07, 0x00, 0x0b, 0x0b];
        // Body 1 (modern_eh): 0 locals; block (type 2) try_table empty [catch_ref 0 0] local.get 0; throw 0; end; unreachable; end; throw_ref; end
        let b1 = vec![
            0, 0x02, 0x02, 0x1f, 0x40, 1, 0x01, 0x00, 0x00, 0x20, 0x00, 0x08, 0x00, 0x0b, 0x00,
            0x0b, 0x0a, 0x0b,
        ];
        let mut sec10 = vec![2u8];
        sec10.push(b0.len() as u8);
        sec10.extend_from_slice(&b0);
        sec10.push(b1.len() as u8);
        sec10.extend_from_slice(&b1);
        wasm.push(10);
        wasm.push(sec10.len() as u8);
        wasm.extend_from_slice(&sec10);

        let m = crate::wasm::parse(&wasm).expect("parse EH wasm");
        assert_eq!(m.tag_name(0), "__cpp_exception");
        let c = decompile_module(&m);
        assert!(c.contains("try {"), "{c}");
        assert!(c.contains("throw __cpp_exception(p0);"), "{c}");
        assert!(c.contains("} catch (int32_t exn"), "{c}");
        assert!(c.contains("/* __cpp_exception */) {"), "{c}");
        assert!(c.contains("try /* catch_ref __cpp_exception -> L_"), "{c}");
        assert!(c.contains("throw t"), "{c}");
    }

    #[test]
    fn demangles_cpp_and_rust_wasm_names() {
        assert_eq!(sanitize_c_ident("_Z8may_faili"), "may_fail");
        assert_eq!(
            sanitize_c_ident("_RNvNtNtCsdhEONVy0Hpr_11miniz_oxide7inflate4core9init_tree"),
            "miniz_oxide__inflate__core__init_tree"
        );
        assert_eq!(sanitize_c_ident("plain_func"), "plain_func");
    }
}
