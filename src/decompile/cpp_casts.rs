//! C++ units (`emit::is_cpp`: a function with a `catch`): the conversions C
//! makes by itself and C++ refuses, written out. A `void*` or a number goes
//! into any pointer in C (`encoder = param;`), a pointer into a number; the
//! rest of the unit is the C it always was. By the text, with the types its
//! declarations give. Change 1010, `KIRE_CPP_CASTS_OFF`.

use std::collections::HashMap;

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The matching close of the bracket at `open`.
fn close(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `a, f(b, c)` at its commas outside brackets.
fn commas(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => i = close(b, i).unwrap_or(b.len()),
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b',' => {
                out.push(s[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if !s.trim().is_empty() {
        out.push(s[from..].trim());
    }
    out
}

/// A declaration's type without its name (`struct T* p` is `struct T*`);
/// None for an array, a function pointer, `...`.
fn type_of(decl: &str) -> Option<String> {
    let d = decl.trim();
    if d.is_empty() || d.contains(['(', '[', '&', '.', ':']) || d.contains("->") {
        return None;
    }
    const WORDS: &[&str] = &["int", "char", "short", "long", "unsigned", "signed", "float", "double", "void", "bool", "__int64"];
    let name = d.rfind(|c| !word(c)).map_or(0, |i| i + 1);
    let head = d[..name].trim_end();
    let bare = ["const", "volatile", "struct", "union", "enum"].iter().any(|w| head == *w || head.ends_with(&format!(" {w}")));
    let t = if name == d.len() || head.is_empty() || bare || WORDS.contains(&&d[name..]) { d } else { head };
    Some(t.split_whitespace().collect::<Vec<_>>().join(" ").replace(" *", "*"))
}

/// The type of a parameter that points to a function: `void (*fn)(void*)`'s
/// `void (*)(void*)`.
fn pointed_function(p: &str) -> Option<String> {
    let (ret, rest) = p.trim().split_once("(*")?;
    let (name, args) = rest.split_once(")(")?;
    (name.chars().all(word) && !name.is_empty() && !args.contains("(*") && !crate::switches::on("KIRE_CPP_FUNCTIONS_UNCAST"))
        .then(|| format!("{ret}(*)({args}"))
}

/// A number's type: one goes into another by itself, in C++ too.
fn number(t: &str) -> bool {
    const NAMES: &[&str] = &[
        "bool", "float", "double", "size_t", "ssize_t", "HRESULT", "BOOL", "BYTE", "WORD", "DWORD", "LONG", "ULONG", "INT", "UINT",
        "NTSTATUS",
    ];
    const BUILT_IN: &[&str] = &["int", "char", "short", "long", "unsigned", "signed", "__int64"];
    let sized = t
        .strip_suffix("_t")
        .map(|t| t.strip_prefix('u').unwrap_or(t))
        .and_then(|t| t.strip_prefix("int"))
        .is_some_and(|n| matches!(n, "8" | "16" | "32" | "64" | "ptr"));
    sized || NAMES.contains(&t) || t.split(' ').all(|w| BUILT_IN.contains(&w))
}

fn same(a: &str, b: &str) -> bool {
    let bare = |t: &str| t.trim_start_matches("struct ").trim_start_matches("union ").to_string();
    bare(a) == bare(b)
}

/// A function's name, its result, its parameters' types (None: not to cast
/// to) and their declarations.
type Head = (String, Option<String>, Vec<Option<String>>, Vec<String>);

/// Whether an `a` goes into a `b` by itself.
fn goes(a: &str, b: &str) -> bool {
    number(a) && number(b) || same(a, b)
}

struct Unit {
    /// The functions declared: result, parameters (None: not to cast to).
    protos: HashMap<String, (Option<String>, Vec<Option<String>>)>,
    vars: HashMap<String, String>,
    /// Typedefs of pointers.
    pointers: std::collections::HashSet<String>,
    /// The structs' members by name: is one of that name a pointer?
    members: HashMap<String, bool>,
    /// What the function takes that a member of this name points to (None:
    /// not the same for all of that name).
    pointing: HashMap<String, Option<Vec<Option<String>>>>,
    /// Typedefs of pointers to functions, and what those take.
    functions: HashMap<String, Vec<Option<String>>>,
    /// Members that are arrays.
    arrays: std::collections::HashSet<String>,
}

impl Unit {
    fn is_pointer(&self, t: &str) -> bool {
        t.ends_with('*') || self.pointers.contains(t)
    }

    /// Whether `e` goes into a `t` without being told to.
    fn fits(&self, t: &str, e: &str) -> bool {
        let e = e.trim();
        if e.starts_with('{') || e.is_empty() {
            return true;
        }
        if e.contains(" ? ") && choice(e).is_some() {
            return false;
        }
        let number = e.trim_start_matches('-').starts_with(|c: char| c.is_ascii_digit())
            && e.trim_start_matches('-').chars().all(|c| word(c) || c == '.');
        if number {
            return !t.starts_with("enum ") && (e == "0" || !t.ends_with('*'));
        }
        if e.chars().all(word) {
            return self.vars.get(e).is_some_and(|v| goes(v, t));
        }
        if let Some(n) = e.strip_prefix('&')
            && n.chars().all(word)
        {
            return t.strip_suffix('*').is_some_and(|t| self.vars.get(n).is_some_and(|v| same(v, t)));
        }
        // A cast to it, a call returning it, of all of `e`.
        if let Some(i) = e.find('(')
            && let Some(end) = close(e.as_bytes(), i)
        {
            if i == 0 && same(&e[1..end], t) {
                let r = &e[end + 1..];
                return r.chars().all(word) || r.starts_with('(') && close(r.as_bytes(), 0) == Some(r.len() - 1);
            }
            if end == e.len() - 1 && let Some((Some(r), _)) = self.protos.get(&e[..i]) {
                return goes(r, t);
            }
        }
        false
    }

    fn cast(&self, t: &str, e: &str) -> String {
        if self.fits(t, e) {
            return e.to_string();
        }
        // (A choice of a pointer and a number: each of them.)
        if let Some((c, a, b)) = choice(e) {
            return format!("{c} ? {} : {}", self.cast(t, a), self.cast(t, b));
        }
        if e == "-1" {
            return format!("({t}){e}");
        }
        if e.chars().all(word) { format!("({t}){e}") } else { format!("({t})({e})") }
    }

    /// The parameters of the function a member points to, `head` up to the
    /// call's arguments: `(*cb->_M_invoker)`, `std::function`'s, which takes
    /// its `_Any_data*` where the source gives the whole. Change 1074,
    /// `KIRE_CPP_MEMBER_CALLS_OFF`.
    fn through_member(&self, head: &str) -> Option<Vec<Option<String>>> {
        let e = head[head.rfind("(*")? + 2..].strip_suffix(')')?;
        // (Or a variable: `(*invoker)(cb, &ns)`.)
        if let Some(t) = self.vars.get(e) {
            return self.functions.get(t).filter(|_| !crate::switches::on("KIRE_CPP_MEMBER_CALLS_OFF")).cloned();
        }
        let at = e.rfind(|c| !word(c))?;
        if !matches!(e.as_bytes()[at], b'.' | b'>') || crate::switches::on("KIRE_CPP_MEMBER_CALLS_OFF") {
            return None;
        }
        self.pointing.get(&e[at + 1..])?.clone()
    }

    /// Whether `e` is a pointer: Some(its type), a function's name `""`.
    fn pointer<'a>(&'a self, e: &str) -> Option<&'a str> {
        let e = e.trim();
        // (Stepped: `++p`.)
        let e = e.strip_prefix("++").or_else(|| e.strip_prefix("--")).unwrap_or(e);
        if e.starts_with('&') && e.len() > 1 {
            return Some("&");
        }
        // (A cast to one: `(char*)&s`, and a step from it.)
        if e.starts_with('(')
            && let Some(end) = close(e.as_bytes(), 0)
            && e[1..end].ends_with('*')
            && !e[1..end].contains('(')
            && e[end + 1..].starts_with(|c| word(c) || c == '&')
        {
            return Some("&");
        }
        if !e.chars().all(word) {
            // (A step from one, and a member: change 1012,
            // `KIRE_CPP_MEMBERS_UNCOMPARED`.)
            if crate::switches::on("KIRE_CPP_MEMBERS_UNCOMPARED") {
                return None;
            }
            if let Some((p, n)) = e.split_once(" + ").or_else(|| e.split_once(" - "))
                && n.chars().all(|c| word(c) || c == ' ' || c == '*')
            {
                return self.pointer(p);
            }
            let (of, m) = match e.rfind(['>', '.']) {
                Some(i) if e.as_bytes()[i] == b'.' => (&e[..i], &e[i + 1..]),
                _ => e.rsplit_once("->")?,
            };
            return (m.chars().all(word)
                && of.chars().all(|c| word(c) || matches!(c, '.' | '-' | '>' | '[' | ']'))
                && (self.members.get(m) == Some(&true) || !self.members.contains_key(m) && self.arrays.contains(m)))
            .then_some("->");
        }
        match self.vars.get(e) {
            Some(t) => self.is_pointer(t).then_some(t.as_str()),
            None => self.protos.contains_key(e).then_some(""),
        }
    }

    /// The low part of a pointer, `(int32_t)a3`: by way of a number as wide,
    /// which clang's C++ wants. Change 1107, `KIRE_CPP_POINTER_PARTS`.
    fn narrowed<'a>(&self, s: &'a str) -> std::borrow::Cow<'a, str> {
        const TYPES: [&str; 6] = ["(int32_t)", "(uint32_t)", "(int16_t)", "(uint16_t)", "(int8_t)", "(uint8_t)"];
        if !TYPES.iter().any(|t| s.contains(t)) || crate::switches::on("KIRE_CPP_POINTER_PARTS") {
            return s.into();
        }
        let mut out = String::with_capacity(s.len() + 16);
        let mut done = 0;
        for (i, _) in s.match_indices("(") {
            let Some(t) = TYPES.iter().find(|t| s[i..].starts_with(**t)) else { continue };
            let at = i + t.len();
            let name = s[at..].split(|c| !word(c)).next().unwrap_or("");
            let after = &s[at + name.len()..];
            if self.vars.get(name).is_some_and(|v| self.is_pointer(v)) && !["->", "[", "(", "."].iter().any(|x| after.starts_with(x)) {
                out.push_str(&s[done..at]);
                out.push_str("(intptr_t)");
                done = at;
            }
        }
        out.push_str(&s[done..]);
        out.into()
    }

    /// A comparison of a pointer and something else, both as numbers:
    /// `rax == (uintptr_t)f`. `s` between brackets, or its parts between
    /// `&&` and `||`.
    fn compared(&self, s: &str) -> String {
        let parts = split(s, &[" && ", " || ", "; "]);
        if parts.len() > 1 {
            return parts.iter().map(|(t, sep)| format!("{}{sep}", self.compared(t))).collect();
        }
        // (`p != 0 | q == r.second`: comparisons bind tighter. Change 1074, as `bare`,
        // `KIRE_CPP_BITS_UNCOMPARED`.)
        let bits = split(s, &[" | ", " ^ ", " & "]);
        if bits.len() > 1 && !crate::switches::on("KIRE_CPP_BITS_UNCOMPARED") {
            return bits.iter().map(|(t, sep)| format!("{}{sep}", self.compared(t))).collect();
        }
        for op in [" == ", " != ", " < ", " > ", " <= ", " >= "] {
            let two = split(s, &[op]);
            if let [(a, _), (b, _)] = &two[..] {
                if a.trim() == "0" || b.trim() == "0" || a.contains(['=', '?', ',', ';']) || b.contains(['?', ',', ';']) {
                    return s.to_string();
                }
                return match (self.pointer(a), self.pointer(b)) {
                    (None, None) => s.to_string(),
                    (Some(x), Some(y)) if x == y && !matches!(x, "&" | "->") => s.to_string(),
                    _ => format!("(uintptr_t)({a}){op}(uintptr_t)({b})"),
                };
            }
        }
        s.to_string()
    }

    /// `compared`, of what is assigned or returned without brackets.
    fn bare(&self, s: &str) -> String {
        if crate::switches::on("KIRE_CPP_BITS_UNCOMPARED") { s.to_string() } else { self.compared(s) }
    }

    /// The calls in `s`, their arguments as the types the callee takes.
    fn calls(&self, s: &str) -> String {
        let b = s.as_bytes();
        let mut out = String::with_capacity(s.len() + 16);
        let (mut i, mut from) = (0, 0);
        while i < b.len() {
            match b[i] {
                q @ (b'"' | b'\'') => {
                    i += 1;
                    while i < b.len() && b[i] != q {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    i += 1;
                }
                b'(' => {
                    let Some(end) = close(b, i) else { break };
                    let name = s[..i].rfind(|c| !word(c)).map_or(0, |k| k + 1);
                    let name = &s[name..i];
                    out.push_str(&s[from..=i]);
                    let types = if name.is_empty() {
                        // (`((int64_t (*)(void*, int))p)(a, b)`.)
                        let at = out.len() - 1;
                        out[..at].ends_with(')').then(|| through(&out[..at]).or_else(|| self.through_member(&out[..at]))).flatten()
                    } else {
                        self.protos.get(name).map(|p| p.1.clone())
                    };
                    let inner = &s[i + 1..end];
                    match types {
                        Some(ts) => {
                            let args: Vec<String> = commas(inner)
                                .iter()
                                .enumerate()
                                .map(|(k, a)| {
                                    let a = self.calls(a);
                                    match ts.get(k) {
                                        // (A function for a pointer to one of
                                        // another kind: `__cxa_atexit`'s.)
                                        Some(Some(t)) if t.contains("(*)") => {
                                            if self.protos.contains_key(a.trim()) { format!("({t}){}", a.trim()) } else { a }
                                        }
                                        Some(Some(t)) => self.cast(t, &a),
                                        _ => a,
                                    }
                                })
                                .collect();
                            out.push_str(&args.join(", "));
                        }
                        None => {
                            let t = self.calls(inner);
                            out.push_str(&if t.starts_with('(') && close(t.as_bytes(), 0) == Some(t.len() - 1) { t } else { self.compared(&t) });
                        }
                    }
                    from = end;
                    i = end + 1;
                }
                _ => i += 1,
            }
        }
        out.push_str(&s[from..]);
        out
    }
}

/// The parameters of the function pointer type a call goes through, `head`
/// up to its arguments: `((int64_t (*)(void*, int))p)`.
fn through(head: &str) -> Option<Vec<Option<String>>> {
    let b = head.as_bytes();
    let open = (0..head.len()).rev().find(|&k| b[k] == b'(' && close(b, k) == Some(head.len() - 1))?;
    let cast = head[open + 1..].strip_prefix('(')?;
    let cast = &cast[..close(b, open + 1)?.checked_sub(open + 2)?];
    let params = cast.find("*)(").map(|k| &cast[k + 3..])?.strip_suffix(')')?;
    Some(if params == "..." { Vec::new() } else { commas(params).into_iter().map(type_of).collect() })
}

/// `s` at the operators `ops` outside brackets, each part with the one
/// after it.
fn split<'a>(s: &'a str, ops: &[&'static str]) -> Vec<(&'a str, &'static str)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => i = close(b, i).unwrap_or(b.len()),
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b' ' | b';' => {
                if let Some(op) = ops.iter().find(|o| s[i..].starts_with(**o)) {
                    out.push((&s[from..i], *op));
                    i += op.len();
                    from = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push((&s[from..], ""));
    out
}

/// `c ? a : b` of all of `e`, which may be in brackets.
fn choice(e: &str) -> Option<(&str, &str, &str)> {
    let q = split(e, &[" ? "]);
    if q.len() < 2 {
        return None;
    }
    let c = q[0].0;
    let rest = &e[c.len() + 3..];
    // (Another in the middle has its own ` : `.)
    let mut depth = 0;
    let mut at = 0;
    for (t, op) in split(rest, &[" ? ", " : "]) {
        at += t.len();
        match op {
            " ? " => depth += 1,
            " : " if depth == 0 => return Some((c, &rest[..at], &rest[at + 3..])),
            " : " => depth -= 1,
            _ => {}
        }
        at += op.len();
    }
    None
}

/// The top-level ` = ` of a statement.
fn assign(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => i = close(b, i)?,
            b'"' | b'\'' => return None,
            b'=' if i > 0 && b[i - 1] == b' ' && b.get(i + 1) == Some(&b' ') => return Some(i - 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// `*(T*)(uint64_t[2]){a, b}`, a struct of the registers that hold it, as
/// a block with the array: C++ has no compound literal whose address may be
/// taken, and narrows nothing in braces. Change 1012,
/// `KIRE_CPP_PARTS_AS_LITERAL`.
fn parts(text: &str) -> std::borrow::Cow<'_, str> {
    const LITERAL: &str = ")(uint64_t[";
    if text.contains(")(uint32_t[") && !crate::switches::on("KIRE_CPP_PARTS_AS_LITERAL") {
        // (32-bit code's: the same with its registers' width.)
        let wide = parts_of(text, ")(uint32_t[", "uint32_t").into_owned();
        return std::borrow::Cow::Owned(parts_of(&wide, LITERAL, "uint64_t").into_owned());
    }
    parts_of(text, LITERAL, "uint64_t")
}

fn parts_of<'a>(text: &'a str, literal: &str, unit: &str) -> std::borrow::Cow<'a, str> {
    if !text.contains(literal) || crate::switches::on("KIRE_CPP_PARTS_AS_LITERAL") {
        return std::borrow::Cow::Borrowed(text);
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 256);
    let mut from = 0;
    while let Some(k) = text[from..].find(literal).map(|k| from + k) {
        let found = (|| {
            let star = text[from..k].rfind("*(").map(|i| from + i)?;
            let ty = text[star + 2..k].strip_suffix('*')?;
            let count = &text[k + literal.len()..];
            let count = &count[..count.find(']')?];
            let brace = k + literal.len() + count.len() + 2;
            (!ty.contains(['(', ')', ';']) && count.bytes().all(|c| c.is_ascii_digit()) && b.get(brace) == Some(&b'{')).then_some(())?;
            let end = close(b, brace)?;
            Some((star, ty, count, brace, end))
        })();
        let Some((star, ty, count, brace, end)) = found else {
            let next = k + literal.len();
            out.push_str(&text[from..next]);
            from = next;
            continue;
        };
        let values: Vec<String> = commas(&text[brace + 1..end]).iter().map(|v| format!("({unit})({})", parts_of(v.trim(), literal, unit))).collect();
        out.push_str(&text[from..star]);
        out.push_str(&format!("({{ {unit} parts_[{count}] = {{ {} }}; *({ty}*)parts_; }})", values.join(", ")));
        from = end + 1;
    }
    out.push_str(&text[from..]);
    std::borrow::Cow::Owned(out)
}

/// `((union { T s_; uint64_t i_; }){ f() }).i_`, a struct as the number its
/// register holds, as a block: C++ defines no type in a cast. Change 1016,
/// with `KIRE_CPP_PARTS_AS_LITERAL`.
fn unions(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("(union { ") || crate::switches::on("KIRE_CPP_PARTS_AS_LITERAL") {
        return std::borrow::Cow::Borrowed(text);
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 64);
    let mut from = 0;
    while let Some(k) = text[from..].find("(union { ").map(|k| from + k) {
        let found = (|| {
            let ty = close(b, k)?;
            let end = (b.get(ty + 1) == Some(&b'{')).then(|| close(b, ty + 1))??;
            Some((ty, end, text[end + 1..].strip_prefix(".i_")?))
        })();
        let Some((ty, end, _)) = found else {
            out.push_str(&text[from..k + 9]);
            from = k + 9;
            continue;
        };
        out.push_str(&text[from..k]);
        out.push_str(&format!("({{ {} u_ = {{ {} }}; u_.i_; }})", &text[k + 1..ty], unions(text[ty + 2..end].trim())));
        from = end + 4;
    }
    out.push_str(&text[from..]);
    std::borrow::Cow::Owned(out)
}

/// A macro choosing by its argument's type, `#define __nv(x)
/// _Generic((x), __m128: __nv_id, ..., default: __nv_i)(x)`, which C++
/// doesn't have, as functions of one name. Change 1016,
/// `KIRE_CPP_GENERIC_KEPT`.
fn generics(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains(" _Generic((x), ") || crate::switches::on("KIRE_CPP_GENERIC_KEPT") {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 1024);
    for l in text.split_inclusive('\n') {
        let parts = (|| {
            let (name, of) = l.strip_prefix("#define ")?.trim_end().strip_suffix(")(x)")?.split_once("(x) _Generic((x), ")?;
            let to = if name.contains("256") {
                "__m256"
            } else if name.contains("pair128") {
                "__pair128"
            } else {
                "__m128"
            };
            Some((name, to, of.split(", ").map(|c| c.split_once(": ")).collect::<Option<Vec<_>>>()?))
        })();
        let Some((name, to, cases)) = parts else {
            out.push_str(l);
            continue;
        };
        for (t, f) in cases {
            out.push_str(&match t {
                "default" => format!("template <class T> static __inline {to} {name}_any(T x) {{ return {f}((int64_t)x); }}\n"),
                _ => format!("static __inline {to} {name}_any({t} x) {{ return {f}(x); }}\n"),
            });
        }
        out.push_str(&format!("#define {name}(x) {name}_any(x)\n"));
    }
    std::borrow::Cow::Owned(out)
}

/// `(struct T){a, 8}`, a struct of what its registers hold: each value cast
/// to its member's type, which C++ converts nothing to in braces. Change
/// 1016, with `KIRE_CPP_PARTS_AS_LITERAL`.
fn members_cast(text: &str) -> std::borrow::Cow<'_, str> {
    if crate::switches::on("KIRE_CPP_PARTS_AS_LITERAL") {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut records: HashMap<&str, Vec<Option<String>>> = HashMap::new();
    let mut open: Option<(&str, Vec<Option<String>>)> = None;
    // (By a typedef too.)
    let mut names: HashMap<&str, &str> = HashMap::new();
    for l in text.lines() {
        if let Some((t, n)) = l.strip_prefix("typedef ").and_then(|t| t.strip_suffix(';')).and_then(|t| t.rsplit_once(' ')) {
            let t = t.strip_prefix("struct ").unwrap_or(t);
            if t != n && t.chars().all(word) {
                names.insert(n, t);
            }
        }
        if let Some(n) = l.strip_prefix("struct ").and_then(|n| n.strip_suffix(" {")) {
            open = Some((n, Vec::new()));
        } else if l.starts_with('}') {
            if let Some((n, m)) = open.take() {
                records.insert(n, m);
            }
        } else if let Some((_, m)) = &mut open
            && let Some(d) = l.trim_start().strip_suffix(';')
        {
            // (An array, a function pointer: not a register's.)
            m.push(if d.contains(['[', '(', ':']) { None } else { type_of(d) });
        }
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 256);
    let mut from = 0;
    let mut at = 0;
    while let Some(k) = text[at..].find("){").map(|k| at + k) {
        at = k + 2;
        let found = (|| {
            let start = text[..k].rfind('(')?;
            let ty = &text[start + 1..k];
            let mut ty = ty.strip_prefix("struct ").unwrap_or(ty);
            for _ in 0..8 {
                match names.get(ty) {
                    Some(t) if !records.contains_key(ty) => ty = t,
                    _ => break,
                }
            }
            let members = records.get(ty)?;
            let end = close(b, k + 1)?;
            let values = commas(&text[k + 2..end]);
            (start >= from && values.len() == members.len()).then_some((end, members, values))
        })();
        let Some((end, members, values)) = found else { continue };
        let cast: Vec<String> = values
            .iter()
            .zip(members)
            .map(|(v, t)| match t {
                Some(t) => format!("({t})({})", members_cast(v.trim())),
                None => v.trim().to_string(),
            })
            .collect();
        out.push_str(&text[from..k + 2]);
        out.push_str(&cast.join(", "));
        out.push('}');
        from = end + 1;
        at = from;
    }
    if from == 0 {
        return std::borrow::Cow::Borrowed(text);
    }
    out.push_str(&text[from..]);
    std::borrow::Cow::Owned(out)
}

pub fn cpp_casts(text: &str) -> String {
    if crate::switches::on("KIRE_CPP_CASTS_OFF") {
        return text.to_string();
    }
    let text = &*unions(text);
    let text = &*generics(text);
    let text = &*parts(text);
    let text = &*members_cast(text);
    let mut u = Unit { protos: HashMap::new(), vars: HashMap::new(), pointers: Default::default(), members: HashMap::new(), pointing: HashMap::new(), functions: HashMap::new(), arrays: Default::default() };
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    // (A number any member takes, but for a pointer's unlikely ones.)
    let plain = |e: &str| {
        let d = e.strip_prefix("0x").map_or_else(|| e.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok());
        d.is_some_and(|v| v <= 0xffff)
    };
    let head = |l: &str| -> Option<Head> {
        // (Without its attributes, `__attribute__((fastcall))`.)
        let mut bare = l.to_string();
        while let Some(i) = bare.find("__attribute__(") {
            let end = close(bare.as_bytes(), i + 13)?;
            bare.replace_range(i..=end, "");
        }
        let l = bare.trim_start();
        let open = l.find('(')?;
        let end = close(l.as_bytes(), open)?;
        let name = l[..open].rfind(|c| !word(c)).map_or(0, |i| i + 1);
        if name == open || name == 0 {
            return None;
        }
        // (Its result, without a convention.)
        let mut ret = l[..name].trim();
        for w in ["__fastcall", "__stdcall", "__cdecl", "__thiscall"] {
            ret = ret.trim_end_matches(w).trim_end();
        }
        let params = &l[open + 1..end];
        let list = commas(params);
        let types = if params == "void" { Vec::new() } else { list.iter().map(|p| type_of(p).or_else(|| pointed_function(p))).collect() };
        let ret = (!ret.contains('(')).then(|| ret.replace(" *", "*")).filter(|r| !r.starts_with("static"));
        Some((l[name..open].to_string(), ret, types, list.iter().map(|s| s.to_string()).collect()))
    };
    let code = |l: &str| !l.starts_with([' ', '\t', '#', '/', '}', '{', '*', '\n']) && !l.starts_with("typedef");
    for l in &lines {
        let t = l.trim_end();
        if code(l) && t.ends_with(");") && let Some((n, r, p, _)) = head(t) {
            u.protos.insert(n, (r, p));
        }
    }
    let mut record = false;
    let function = |d: &str| -> Option<(String, Vec<Option<String>>)> {
        let (_, d) = d.split_once("(*")?;
        let (n, params) = d.split_once(")(")?;
        let params = params.strip_suffix(')')?;
        let types = if params == "void" { Vec::new() } else { commas(params).into_iter().map(type_of).collect() };
        n.chars().all(word).then(|| (n.to_string(), types))
    };
    for l in &lines {
        let t = l.trim_end();
        if let Some(f) = t.strip_prefix("typedef ").and_then(|d| d.strip_suffix(';')).and_then(function) {
            u.functions.insert(f.0, f.1);
        }
        if record && let Some(d) = t.trim_start().strip_suffix(';') {
            let of_type = || {
                let (ty, n) = d.rsplit_once(' ')?;
                Some((n.to_string(), u.functions.get(ty)?.clone()))
            };
            if let Some((n, p)) = function(d).or_else(of_type) {
                u.pointing
                    .entry(n)
                    .and_modify(|x| {
                        if x.as_ref() != Some(&p) {
                            *x = None;
                        }
                    })
                    .or_insert(Some(p));
            }
        }
        if let Some((ty, n)) = t.strip_prefix("typedef ").and_then(|d| d.strip_suffix(';')).and_then(|d| d.rsplit_once(' '))
            && n.chars().all(word)
            && u.is_pointer(ty)
        {
            u.pointers.insert(n.to_string());
        }
        if (t.starts_with("struct ") || t.starts_with("union ")) && t.ends_with('{') {
            record = true;
        } else if t.starts_with('}') || t == "{" {
            record = false;
        } else if record
            && let Some(d) = t.trim_start().strip_suffix(';')
            && let Some(i) = d.find('[')
            && !d.contains('(')
        {
            // (An array is one where it is compared.)
            let n = &d[d[..i].rfind(|c| !word(c)).map_or(0, |i| i + 1)..i];
            u.arrays.insert(n.to_string());
        } else if record
            && let Some(d) = t.trim_start().strip_suffix(';')
            && let Some(ty) = type_of(d)
        {
            let n = &d[d.rfind(|c| !word(c)).map_or(0, |i| i + 1)..];
            let p = u.is_pointer(&ty);
            u.members.entry(n.to_string()).and_modify(|x| *x |= p).or_insert(p);
        }
    }
    let mut out = String::with_capacity(text.len() + text.len() / 16);
    let mut ret: Option<String> = None;
    let mut body = false;
    let mut decls = false;
    for (k, l) in lines.iter().enumerate() {
        let t = l.trim_end();
        if !body {
            if t == "{" && k > 0 && code(lines[k - 1]) && let Some((_, r, types, list)) = head(lines[k - 1].trim_end()) {
                body = true;
                decls = true;
                ret = r;
                u.vars.clear();
                for (d, ty) in list.iter().zip(types) {
                    if let Some(ty) = ty {
                        let n = d.rfind(|c| !word(c)).map_or(0, |i| i + 1);
                        u.vars.insert(d[n..].to_string(), ty);
                    }
                }
            }
            out.push_str(l);
            continue;
        }
        if t == "}" {
            body = false;
            out.push_str(l);
            continue;
        }
        if t.is_empty() {
            decls = false;
            out.push_str(l);
            continue;
        }
        let trimmed = t.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('#') {
            out.push_str(l);
            continue;
        }
        let indent = &t[..t.len() - trimmed.len()];
        // (A declaration's comment, `// [sp-0x18]`.)
        let (stmt, after) = match t.rfind("; ") {
            Some(i) if t[i + 1..].trim_start().starts_with("//") && !t.starts_with("for (") => {
                (&t[indent.len()..i], &t[i..])
            }
            _ => match trimmed.strip_suffix(';') {
                Some(s) => (s, ";"),
                None => (trimmed, ""),
            },
        };
        let stmt = u.narrowed(stmt);
        let stmt = &*stmt;
        let flow = ["if (", "for (", "while (", "switch (", "else ", "do ", "}", "case ", "goto ", "try {", "catch ("];
        // (A function that declares nothing has no empty line after its
        // declarations: 7-Zip's `CMultiOutStream::SetSize`, by MSVC for
        // ARM64, `this_->_length = (this_->)newSize;`. Change 1063.)
        decls &= !(flow.iter().any(|w| stmt.starts_with(w)) || stmt.split(" = ").next().is_some_and(|l| l.contains("->")));
        // (Nor is `*_Mid1 = x;` or `count = x;` one there: no type before a
        // name. They were `(*)x` and `(count)x`. Change 1087.)
        decls &= !stmt
            .split_once(" = ")
            .is_some_and(|(l, _)| l.starts_with(['*', '(']) || !l.contains([' ', '*']));
        let new = if after.is_empty() || flow.iter().any(|w| stmt.starts_with(w)) {
            u.calls(stmt)
        } else if let Some(e) = stmt.strip_prefix("return ") {
            let e = u.bare(&u.calls(e));
            match &ret {
                Some(r) if r != "void" => format!("return {}", u.cast(r, &e)),
                _ => format!("return {e}"),
            }
        } else if decls && !stmt.contains(" = ") {
            if let Some(ty) = type_of(stmt) {
                let n = stmt.rfind(|c| !word(c)).map_or(0, |i| i + 1);
                u.vars.insert(stmt[n..].to_string(), ty);
            } else if let Some((d, n)) = stmt.split_once('[')
                && !n.contains(['[', '('])
                && let Some(ty) = type_of(d)
            {
                // (An array goes as a pointer.)
                let n = d.rfind(|c| !word(c)).map_or(0, |i| i + 1);
                u.vars.insert(d[n..].to_string(), format!("{ty}*"));
            }
            stmt.to_string()
        } else if let Some(at) = assign(stmt) {
            let (lhs, e) = (&stmt[..at], u.bare(&u.calls(&stmt[at + 3..])));
            let known = if decls { type_of(lhs) } else { None };
            if decls && let Some(ty) = &known {
                let n = lhs.rfind(|c| !word(c)).map_or(0, |i| i + 1);
                u.vars.insert(lhs[n..].to_string(), ty.clone());
            }
            let simple = lhs.chars().all(word);
            match known.or_else(|| simple.then(|| u.vars.get(lhs).cloned()).flatten()) {
                Some(ty) => format!("{lhs} = {}", u.cast(&ty, &e)),
                // (A chain's, and what a type isn't known of: as they are;
                // a member's by asking for it.)
                None if decls
                    || simple
                    || assign(&e).is_some()
                    || plain(&e)
                        && (e == "0" || u.members.get(&lhs[lhs.rfind(|c| !word(c)).map_or(0, |i| i + 1)..]) != Some(&true)) =>
                {
                    format!("{lhs} = {e}")
                }
                None => {
                    let lhs = u.calls(lhs);
                    // (`*(int32_t*)p = x;`: its type is there to read.)
                    let said = lhs.strip_prefix("*(").and_then(|x| x.split_once("*)")).map(|x| x.0);
                    let said = said.filter(|t| t.chars().all(|c| word(c) || matches!(c, ' ' | '*')));
                    match said {
                        Some(t) => format!("{lhs} = ({t})({e})"),
                        None => format!("{lhs} = (__typeof__({lhs}))({e})"),
                    }
                }
            }
        } else {
            u.calls(stmt)
        };
        out.push_str(indent);
        out.push_str(&new);
        out.push_str(after);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_struct_of_registers_is_a_block() {
        assert_eq!(
            super::parts("f(*(struct T*)(uint64_t[2]){a, g(b, 1)}, 2)"),
            "f(({ uint64_t parts_[2] = { (uint64_t)(a), (uint64_t)(g(b, 1)) }; *(struct T*)parts_; }), 2)"
        );
        assert_eq!(super::parts("x = (int)(uint64_t[1]){a};"), "x = (int)(uint64_t[1]){a};");
    }

    #[test]
    fn a_struct_as_a_number_is_a_block() {
        assert_eq!(
            super::unions("x = (int64_t)((union { T s_; uint64_t i_; }){ f(1) }.i_);"),
            "x = (int64_t)(({ union { T s_; uint64_t i_; } u_ = { f(1) }; u_.i_; }));"
        );
    }

    #[test]
    fn a_choice_by_type_is_functions() {
        assert_eq!(
            super::generics("#define __nv(x) _Generic((x), double: __nv_d, default: __nv_i)(x)\n"),
            "static __inline __m128 __nv_any(double x) { return __nv_d(x); }\ntemplate <class T> static __inline __m128 __nv_any(T x) { return __nv_i((int64_t)x); }\n#define __nv(x) __nv_any(x)\n"
        );
    }

    #[test]
    fn a_struct_of_members_has_them_cast() {
        let u = "struct S {\n    char* p;\n    unsigned long n;\n};\n    f((struct S){\"a, b\", 4}, (int){3});\n";
        assert!(super::members_cast(u).contains("f((struct S){(char*)(\"a, b\"), (unsigned long)(4)}, (int){3});"), "{}", super::members_cast(u));
    }

    #[test]
    fn members_and_steps_that_are_pointers_compare_as_numbers() {
        let u = "typedef char* chars;\nstruct S {\n    chars at;\n    int n;\n};\nint h(struct S* s, long k)\n{\n    char* c;\n    int* i;\n\n    if (k != s->at) {\n    }\n    if (c - 24 != i) {\n    }\n    if (k != s->n) {\n    }\n    return 0;\n}\n";
        let c = super::cpp_casts(u);
        assert!(c.contains("if ((uintptr_t)(k) != (uintptr_t)(s->at)) {"), "{c}");
        assert!(c.contains("if ((uintptr_t)(c - 24) != (uintptr_t)(i)) {"), "{c}");
        assert!(c.contains("if (k != s->n) {"), "{c}");
    }

    #[test]
    fn a_call_through_a_member_takes_what_it_points_to() {
        let u = "typedef void (*invoker)(union A*, int*);\nstruct F {\n    union A a;\n    invoker call;\n    int (*own)(char*);\n};\nvoid g(struct F* f, int* i, long k)\n{\n    char* c;\n    invoker v;\n\n    (*f->call)(f, i);\n    (*v)(f, i);\n    do {\n    } while (k != ++i);\n    c = (*f->own)(k);\n    k = k != 0 | c == i;\n    return c == i;\n}\n";
        let c = super::cpp_casts(u);
        assert!(c.contains("(*f->call)((union A*)f, i);"), "{c}");
        assert!(c.contains("(*f->own)((char*)k)"), "{c}");
        assert!(c.contains("(*v)((union A*)f, i);"), "{c}");
        assert!(c.contains("while ((uintptr_t)(k) != (uintptr_t)(++i));"), "{c}");
        assert!(c.contains("k != 0 | (uintptr_t)(c) == (uintptr_t)(i)"), "{c}");
        assert!(c.contains("return (uintptr_t)(c) == (uintptr_t)(i);"), "{c}");
    }

    #[test]
    fn a_loops_test_compares_as_an_ifs() {
        let u = "int h(char* a, struct T* b)\n{\n    int k;\n\n    for (; a != b; a += 4) {\n    }\n    return 0;\n}\n";
        let c = super::cpp_casts(u);
        assert!(c.contains("for (; (uintptr_t)(a) != (uintptr_t)(b); a += 4) {"), "{c}");
    }

    #[test]
    fn a_function_that_declares_nothing() {
        let c = super::cpp_casts("struct S {\n    unsigned long long n;\n};\nvoid f(struct S* s, uint64_t v)\n{\n    s->n = v;\n    if (v == 0) {\n        s->n = v;\n    }\n}\n");
        assert!(!c.contains("(s->)"), "{c}");
        let c = super::cpp_casts("void f(char** mid, char* first)\n{\n    *mid = first;\n    total = first;\n    return;\n}\n");
        assert!(!c.contains("(*)first") && !c.contains("(total)first"), "{c}");
    }

    #[test]
    fn what_c_converts_by_itself_is_said() {
        let u = "int __attribute__((fastcall)) f(struct T* p, int n);\nvoid* g(...);\n\nint h(void* a, long k)\n{\n    struct T* t;             // [sp-0x8]\n    long v;\n    char* s = \"a = b\";\n\n    t = a;\n    v = t;\n    v = k;\n    t->next = g(a, 1);\n    t->n = 5;\n    if (f(a, k) != 0) {\n        return ((int64_t (*)(void*, int32_t))v)(v, 2);\n    }\n    t = c ? v : t;\n    if (t == v && k != 3) {\n    }\n    return f(t, 0);\n}\n";
        let c = super::cpp_casts(u);
        for l in [
            "    struct T* t;             // [sp-0x8]\n",
            "    char* s = (char*)(\"a = b\");\n",
            "    t = (struct T*)a;\n",
            "    v = (long)t;\n",
            "    v = k;\n",
            "    t->next = (__typeof__(t->next))(g(a, 1));\n",
            "    t->n = 5;\n",
            "    if (f((struct T*)a, k) != 0) {\n",
            "        return (int)(((int64_t (*)(void*, int32_t))v)((void*)v, 2));\n",
            "    return f(t, 0);\n",
            "    t = c ? (struct T*)v : t;\n",
            "    if ((uintptr_t)(t) == (uintptr_t)(v) && k != 3) {\n",
        ] {
            assert!(c.contains(l), "{l}{c}");
        }
    }

    #[test]
    fn a_pointers_low_part() {
        let t = "void f(void* p, int64_t n)\n{\n    int64_t r;\n\n    r = (uint32_t)(int32_t)p % (int32_t)n;\n}\n";
        let c = super::cpp_casts(t);
        assert!(c.contains("(uint32_t)(int32_t)(intptr_t)p % (int32_t)n"), "{c}");
    }
}
