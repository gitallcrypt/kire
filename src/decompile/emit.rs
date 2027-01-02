//! Decompiled functions as C that compiles: a preamble declaring what
//! they use (the types, from debug information, the project's
//! declarations and headers; prototypes of the functions they call;
//! the globals they read and write), then the functions. For pasting into
//! Compiler Explorer and comparing the assembly with the binary's.

use crate::hmap::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::ctypes::{Record, TypeEnv};
use super::proto::{CType, Proto, TKind};

/// How a struct is written that C lays out as the binary does without
/// `packed`: as any other, with its alignment (32-bit ARM), or plain (32-bit
/// x86).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Natural {
    No,
    Aligned,
    Plain,
}

/// What the emitter is told about the names the functions use.
pub struct Names<'a> {
    /// The binary's platform: a library constant the readable view names
    /// is defined with its value there (`RTLD_GLOBAL`). (Change 540.)
    pub platform: Option<super::consts::Platform>,
    /// A function the binary takes from a library, and whether weakly.
    pub lib_function: &'a dyn Fn(&str) -> Option<bool>,
    /// A function's prototype by name (the project's headers and
    /// declarations, debug information, the library table).
    pub proto: &'a dyn Fn(&str) -> Option<Proto>,
    /// A function of the binary without one: whether it returns a value
    /// (none: not a function of the binary).
    pub returns: &'a dyn Fn(&str) -> Option<bool>,
    /// ... and whether what it returns is a floating-point number (in
    /// xmm0, v0): `double`, not `int64_t`.
    /// A function of the binary returning floating point: its type.
    pub float_ret: &'a dyn Fn(&str) -> Option<&'static str>,
    /// A function taking only floats, some `float`s: its result and
    /// parameters (`float_sig_of`).
    pub float_sig: &'a dyn Fn(&str) -> Option<(String, String)>,
    /// ... and the struct it returns through memory its caller gives, as
    /// the analysis found (the call is `x = f(...)`, the hidden pointer no
    /// argument).
    pub ret_struct: &'a dyn Fn(&str) -> Option<CType>,
    /// Structs C lays out the same without `packed` written so.
    pub natural: Natural,
    /// A function returning a struct through memory its caller gives (a
    /// hidden pointer before its arguments): the struct's size, said in a
    /// comment the side-by-side runs read (`/* returned in memory: f 40
    /// */`).
    pub in_memory: &'a dyn Fn(&str) -> Option<u32>,
    /// A data symbol's size (none: not one).
    pub global: &'a dyn Fn(&str) -> Option<u64>,
    /// A data symbol's type, when known.
    pub global_type: &'a dyn Fn(&str) -> Option<CType>,
    /// A function that doesn't return (`exit`, one of the binary's the
    /// analysis found never returns).
    pub noreturn: &'a dyn Fn(&str) -> bool,
    /// 32-bit x86: the calling convention of a function of the binary
    /// without a prototype, as `conv_attr` writes it, and how many 4-byte
    /// arguments it takes (`Ctx::guessed_conv`); none: cdecl.
    pub conv: &'a dyn Fn(&str) -> Option<(String, usize)>,
    /// 32-bit Windows: how many 4-byte arguments a Windows API function
    /// without a prototype takes off the stack (stdcall), by the table of
    /// import libraries (change 501); none: not one.
    pub api_conv: &'a dyn Fn(&str) -> Option<usize>,
}

/// What a C token is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum K {
    Ident,
    Punct,
    Other,
}

struct Tok<'t> {
    k: K,
    t: &'t str,
}

/// The tokens of a piece of C, without comments, strings and characters.
fn tokens(text: &str) -> Vec<Tok<'_>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if text[i..].starts_with("//") {
            i = text[i..].find('\n').map_or(b.len(), |e| i + e);
        } else if text[i..].starts_with("/*") {
            i = text[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2);
        } else if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push(Tok {
                k: K::Other,
                t: "\"\"",
            });
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok {
                k: K::Ident,
                t: &text[s..i],
            });
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.') {
                i += 1;
            }
            out.push(Tok {
                k: K::Other,
                t: &text[s..i],
            });
        } else {
            let two = text.get(i..i + 2).unwrap_or("");
            let n = if matches!(two, "->" | "::") { 2 } else { 1 };
            out.push(Tok {
                k: K::Punct,
                t: &text[i..(i + n).min(b.len())],
            });
            i += n;
        }
    }
    out
}

/// C++'s keywords, keywords only in a unit compiled as C++ (`is_cpp`,
/// change 508; change 513: in C, BusyBox's `nc_main` has a variable
/// `catch`, and a rethrow outside a `try` is `throw;` declared as a name).
const CPP_KEYWORDS: &[&str] = &["try", "catch", "throw"];

thread_local! {
    /// Whether the unit `unit_prepared` writes is C++ (`is_cpp`).
    static CPP_UNIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A word C (or, in a C++ unit, C++) keeps for itself.
pub(crate) fn keyword(t: &str) -> bool {
    KEYWORDS.contains(&t) || (CPP_KEYWORDS.contains(&t) && CPP_UNIT.with(|c| c.get()))
}

const KEYWORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Bool",
    "bool",
    "true",
    "false",
    "NULL",
    "__asm",
    "__asm__",
    // (MSVC's structured exception handling.)
    "__try",
    "__except",
    "__finally",
    "__leave",
    // (In a `__finally` block: whether an exception goes through, change
    // 840. A built-in of clang's and cl's, declared by neither.)
    "_abnormal_termination",
    // (Conventions in a cast of a pointer called, change 846.)
    "__stdcall",
    "__fastcall",
    "__builtin_trap",
    "__builtin_unreachable",
    "__attribute__",
    "__int128",
    "_Complex",
    // (Two results taken apart at a call, `print::pair_type`: the
    // block's own `pair_`.)
    "__typeof__",
    "__real__",
    "__imag__",
    "__builtin_complex",
    "pair_",
    // (32-bit ARM's system call, its registers bound: change 597.)
    "register",
    "volatile",
    "a0_",
    "a1_",
    "a2_",
    "a3_",
    "a4_",
    "a5_",
    "a6_",
    "a7_",
    "__pair128",
    "__m128",
    "__m256",
    "wchar_t",
    "size_t",
    "ptrdiff_t",
    "intptr_t",
    "uintptr_t",
];

fn stdint(t: &str) -> bool {
    matches!(
        t,
        "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
    )
}

/// A name as a C identifier (`uInt64_toAscii.isra.0` →
/// `uInt64_toAscii_isra_0`, `zoo::Dog` → `zoo__Dog`).
pub fn ident(n: &str) -> String {
    // (An operator by its name, `UString::operator+=` as
    // `UString__operator_add_assign`: by its signs' `_` all of a class's
    // were one name, `operator`. Change 1010, `KIRE_OPERATORS_UNNAMED`.)
    if let Some(i) = n.rfind("operator")
        && !n[..i].ends_with(word_char)
        && !crate::switches::on("KIRE_OPERATORS_UNNAMED")
    {
        let rest = &n[i + 8..];
        let end = rest.find(|c: char| !"+-*/%^&|~!=<>,".contains(c)).unwrap_or(rest.len());
        // (Then a template's arguments: `operator+<char>` is `+`, and
        // `operator<< <char>` has a space. Change 1012,
        // `KIRE_TEMPLATE_OPERATORS_UNNAMED`.)
        let end = if end > 1
            && end < rest.len()
            && rest[..end].ends_with('<')
            && rest[end..].starts_with(|c: char| word_char(c) || c == ':')
            && rest[end..].contains('>')
            && !crate::switches::on("KIRE_TEMPLATE_OPERATORS_UNNAMED")
        {
            end - 1
        } else {
            end
        };
        let word = match &rest[..end] {
            "+" => "add",
            "-" => "sub",
            "*" => "mul",
            "/" => "div",
            "%" => "mod",
            "^" => "xor",
            "&" => "and",
            "|" => "or",
            "~" => "compl",
            "!" => "not",
            "=" => "assign",
            "<" => "lt",
            ">" => "gt",
            "+=" => "add_assign",
            "-=" => "sub_assign",
            "*=" => "mul_assign",
            "/=" => "div_assign",
            "%=" => "mod_assign",
            "^=" => "xor_assign",
            "&=" => "and_assign",
            "|=" => "or_assign",
            "<<" => "shl",
            ">>" => "shr",
            "<<=" => "shl_assign",
            ">>=" => "shr_assign",
            "==" => "eq",
            "!=" => "ne",
            "<=" => "le",
            ">=" => "ge",
            "<=>" => "cmp",
            "&&" => "both",
            "||" => "either",
            "++" => "inc",
            "--" => "dec",
            "," => "comma",
            "->" => "arrow",
            "->*" => "arrow_mul",
            _ => "",
        };
        // (Then a template's arguments, a clone's number: as they are.)
        // (Or the address that tells two of one name apart, `operator<<_add0`.)
        if !word.is_empty() && !rest[end..].starts_with(|c| word_char(c) && c != '_') {
            let tail = &rest[end..];
            let head = format!("{}operator_{word}", &n[..i]);
            return if tail.is_empty() { ident(&head) } else { format!("{}_{}", ident(&head), ident(tail).trim_start_matches('_')) };
        }
    }
    let mut o = String::new();
    let mut prev = ' ';
    // (A template's pointers and references are said: `vector<Token>` and
    // `vector<Token*>` were one name, and the members of the one had the
    // other's types. Change 1012, `KIRE_TEMPLATE_POINTERS_UNSAID`.)
    let mut angles = 0u32;
    let said = n.contains('<') && n.contains(['*', '&']) && !crate::switches::on("KIRE_TEMPLATE_POINTERS_UNSAID");
    for c in n.chars() {
        let after = std::mem::replace(&mut prev, c);
        match c {
            '<' => angles += 1,
            '>' if after != '-' => angles = angles.saturating_sub(1),
            _ => {}
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            o.push(c);
        } else if said && angles > 0 && matches!(c, '*' | '&') {
            if !o.ends_with('_') {
                o.push('_');
            }
            o.push_str(if c == '*' { "ptr" } else { "ref" });
        } else if c == ']' && after == '[' {
            // `operator delete[]` (as `delete[]`) isn't `delete`: MinGW's
            // tinyxml2 destructors linked to the wrong one.
            o.push_str("array");
        } else if c == '~' {
            // A destructor isn't its class's constructor
            // (`X::~X` is `X__dtor_X`).
            if !o.is_empty() && !o.ends_with('_') {
                o.push('_');
            }
            o.push_str("dtor_");
        } else if c == ':' || !o.ends_with('_') {
            // (`::` is `__`.)
            o.push('_');
        }
    }
    // (Only the `_` put for what wasn't a letter: `tt_` stays.)
    let o = if n.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        o
    } else {
        o.trim_end_matches('_').to_string()
    };
    if o.is_empty() || o.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{o}")
    } else {
        o
    }
}

/// A method's name as a member of a vtable struct (`~XMLNode` as
/// `dtor_XMLNode`; a keyword with `_` after it). Change 850.
pub fn member_ident(n: &str) -> String {
    // (`zoo::Dog::legs() const`: the method's own name.)
    let head = n.split('(').next().unwrap_or(n);
    let head = head.rsplit_once("::").map_or(head, |(_, m)| m);
    let m = ident(head.trim());
    if KEYWORDS.contains(&m.as_str()) || CPP_KEYWORDS.contains(&m.as_str()) {
        format!("{m}_")
    } else {
        m
    }
}

/// The vtable structs the units' calls name (`print::VSLOT_MARK`): the
/// texts with the marks taken out and each call through its class's
/// struct's member; by class (its name as the types have it) the struct's
/// name and its C; and the classes whose `vptr` gets a second name,
/// `vtbl`, of the struct's type (`vptr_union`; the calls of the others
/// cast the pointer). A slot called with two member types holds them as
/// an anonymous union, the second named `Name_2`; a name a lower slot has
/// is `Name_7` in slot 7. Change 850.
fn vtable_structs(texts: &[String], env: &TypeEnv, odd: &Renames) -> VtableStructs {
    use super::print::VSLOT_MARK;
    // A call: (class, slot, the member type's result, convention and parameters,
    // the method's name, its name as a const method's or none), and where
    // the vtable pointer's text is.
    type Key = (String, i64, (String, String), String, String, String);
    struct Call {
        key: Key,
        vp: (usize, usize),
        end: usize,
    }
    let parse = |t: &str, i: usize| -> Option<Call> {
        let body = i + VSLOT_MARK.len();
        let close = body + t[body..].find("*/")?;
        let mut it = t[body..close].split('|');
        let class = it.next()?.to_string();
        let slot: i64 = it.next()?.parse().ok()?;
        let ret = it.next()?.to_string();
        let conv = (ret, it.next()?.to_string());
        let params = it.next()?.to_string();
        let alt = it.next()?.to_string();
        let len: usize = it.next()?.parse().ok()?;
        let vp = (close + 2, close + 2 + len);
        if !t.get(vp.0..vp.1)?.ends_with("vptr") || !t[vp.1..].starts_with("->") {
            return None;
        }
        let m = vp.1 + 2;
        let n = t[m..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        if n == 0 {
            return None;
        }
        Some(Call {
            key: (class, slot, conv, params, t[m..m + n].to_string(), alt),
            vp,
            end: m + n,
        })
    };
    let mut seen: Vec<Key> = Vec::new();
    for t in texts {
        let mut at = 0;
        while let Some(i) = t[at..].find(VSLOT_MARK) {
            let i = at + i;
            match parse(t, i) {
                Some(c) => {
                    if !seen.contains(&c.key) {
                        seen.push(c.key);
                    }
                    at = c.vp.0;
                }
                None => at = i + VSLOT_MARK.len(),
            }
        }
    }
    let mut structs: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut unions: HashSet<String> = HashSet::default();
    if seen.is_empty() {
        return VtableStructs {
            texts: texts.to_vec(),
            structs,
            unions,
        };
    }
    // (Named by slot, the first a name's, a const method's after the
    // others: the same in every unit.)
    seen.sort_by(|a, b| (&a.0, !a.5.is_empty(), a.1, a).cmp(&(&b.0, !b.5.is_empty(), b.1, b)));
    let mut names: HashMap<Key, String> = HashMap::default();
    let mut classes: BTreeMap<String, BTreeMap<i64, Vec<String>>> = BTreeMap::new();
    let mut used: HashMap<String, HashSet<String>> = HashMap::default();
    let mut by_slot: HashMap<(String, i64), usize> = HashMap::default();
    for k in &seen {
        let (class, slot, (ret, conv), params, method, alt) = k;
        let taken = used.entry(class.clone()).or_default();
        let nth = by_slot.entry((class.clone(), *slot)).or_insert(0);
        *nth += 1;
        let mut n = if *nth > 1 { format!("{method}_{nth}") } else { method.clone() };
        if taken.contains(&n) {
            n = if !alt.is_empty() && !taken.contains(alt) { alt.clone() } else { format!("{method}_{slot}") };
        }
        let mut extra = 2;
        while taken.contains(&n) {
            n = format!("{method}_{slot}_{extra}");
            extra += 1;
        }
        taken.insert(n.clone());
        names.insert(k.clone(), n.clone());
        let decl = if params.is_empty() && conv.is_empty() {
            // (A struct as the types name it.)
            let ret = c_words(&sanitize(ret, odd));
            format!("{} (*{n})()", if ret.is_empty() { "int64_t" } else { &ret })
        } else {
            let conv = if conv.is_empty() { String::new() } else { format!("{conv} ") };
            format!("int64_t ({conv}*{n})({params})")
        };
        classes.entry(class.clone()).or_default().entry(*slot).or_default().push(decl);
    }
    // By class as the calls name it: the struct's name.
    let mut struct_of: HashMap<String, String> = HashMap::default();
    for (class, slots) in &classes {
        // (As `clean_env` names the class.)
        let key = c_words(&sanitize(class, odd));
        let bare = tag_split(&key).map_or(key.as_str(), |(_, rest)| rest);
        let name = format!("{bare}__vtbl");
        let taken = &used[class];
        let last = slots.keys().copied().max().unwrap_or(0);
        let mut s = format!("struct {name} {{\n");
        for slot in 0..=last {
            match slots.get(&slot).map(|v| v.as_slice()) {
                None => {
                    let mut pad = format!("slot_{slot}");
                    while taken.contains(&pad) {
                        pad.push('_');
                    }
                    let _ = writeln!(s, "    void* {pad};");
                }
                Some([d]) => {
                    let _ = writeln!(s, "    {d};");
                }
                Some(more) => {
                    let _ = writeln!(s, "    union {{ {}; }};", more.join("; "));
                }
            }
        }
        s.push_str("};\n");
        // (`vtbl` beside `vptr` where the class's C has that member as
        // `vptr_union` finds it.)
        if let Some(r) = env.records.get(&key)
            && vptr_union(&record_text(&key, r, odd), &name).is_some()
        {
            unions.insert(key.clone());
        }
        struct_of.insert(class.clone(), name.clone());
        structs.insert(key, (name, s));
    }
    // The calls: through `vtbl` (or the pointer cast), the member named.
    let out = texts
        .iter()
        .map(|t| {
            let mut o = String::with_capacity(t.len());
            let mut at = 0;
            while let Some(i) = t[at..].find(VSLOT_MARK) {
                let i = at + i;
                o.push_str(&t[at..i]);
                match parse(t, i) {
                    Some(c) => {
                        let key = c_words(&sanitize(&c.key.0, odd));
                        let member = names.get(&c.key).map_or(c.key.4.as_str(), |n| n.as_str());
                        let vp = &t[c.vp.0..c.vp.1];
                        let st = struct_of.get(&c.key.0).map_or("", |s| s.as_str());
                        if unions.contains(&key) {
                            let _ = write!(o, "{}vtbl->{member}", &vp[..vp.len() - 4]);
                        } else {
                            let _ = write!(o, "((struct {st}*){vp})->{member}");
                        }
                        at = c.end;
                    }
                    None => {
                        o.push_str(VSLOT_MARK);
                        at = i + VSLOT_MARK.len();
                    }
                }
            }
            o.push_str(&t[at..]);
            o
        })
        .collect();
    VtableStructs {
        texts: out,
        structs,
        unions,
    }
}

/// What `vtable_structs` gives.
struct VtableStructs {
    /// The functions' texts, the calls through the structs' members.
    texts: Vec<String>,
    /// By class: the struct's name and its C.
    structs: BTreeMap<String, (String, String)>,
    /// The classes whose `vptr` is also `vtbl`.
    unions: HashSet<String>,
}

/// A class's C with its vtable pointer (`void* vptr;`, its first member)
/// also as `vtbl`, a pointer to its vtable struct `vtbl`: `union { void*
/// vptr; struct X__vtbl* vtbl; };` (change 850). None if it has no such
/// line.
fn vptr_union(text: &str, vtbl: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len() + 64);
    let mut done = false;
    for l in text.split_inclusive('\n') {
        if !done && l.trim() == "void* vptr;" {
            let ind = &l[..l.len() - l.trim_start().len()];
            let _ = writeln!(out, "{ind}union {{ void* vptr; struct {vtbl}* vtbl; }};");
            done = true;
        } else {
            out.push_str(l);
        }
    }
    done.then_some(out)
}

/// Replace names that aren't C identifiers (`f.isra.0`, `ns::f`, `T<int>`)
/// by ones that are, wherever they stand alone.
fn sanitize(text: &str, odd: &Renames) -> String {
    // (The known names first: a function's own, `X<void>::operator()
    // <<lambda_...>,...>`, is one.)
    // (MSVC's tables of a class that no list of the binary's data has:
    // named as `ident` has the whole name, which a template's class, gone
    // from the text by then, ends in one `_` more: `...char___vbtable`. As
    // the run's symbols are. Changes 1087, 1091.)
    const TABLES: [&str; 2] = ["vbtable", "vftable"];
    let mut marked = std::borrow::Cow::Borrowed(text);
    for w in TABLES {
        let (template, mark) = (format!(">::{w}"), format!(">\u{2}{w}"));
        if marked.contains(&template) {
            marked = marked.replace(&template, &mark).into();
        }
    }
    let mut t = declared_names(&lambda_names(&odd.apply(&marked))).into_owned();
    for w in TABLES {
        for (from, to) in [(format!("\u{2}{w}"), format!("___{w}")), (format!("::{w}"), format!("__{w}"))] {
            if t.contains(&from) {
                t = t.replace(&from, &to);
            }
        }
    }
    // (What C has no name for, a pointer's size: `nullptr`'s own type, and
    // the class of a lambda inside a library's function. Last: a template's
    // name may have them. Change 1095, `KIRE_ANON_STRUCT_PARAM_KEPT`.)
    if (t.contains("nullptr") || t.contains("{...}")) && !crate::switches::on("KIRE_ANON_STRUCT_PARAM_KEPT") {
        t = t.replace("std::nullptr_t", "void*").replace("decltype(nullptr)", "void*");
        for k in ["struct", "class", "union"] {
            for p in ["*", "&"] {
                t = t.replace(&format!("{k} {{...}}{p}"), "void*");
            }
        }
    }
    t
}

/// Classes the debug information only declares, which no list of its types
/// has, as C names: `struct YAML::_Indent* indent`, a parameter nothing
/// reads through. Known by the keyword before them. Change 1012,
/// `KIRE_DECLARED_NAMES_KEPT`.
fn declared_names(text: &str) -> std::borrow::Cow<'_, str> {
    // (And what a catch clause names, `catch (std::invalid_argument)`, a
    // library's: it had made `std` a type. Change 1016.)
    const WORDS: [&str; 5] = ["struct ", "class ", "union ", "enum ", "} catch ("];
    if !text.contains("::") || !WORDS.iter().any(|w| text.contains(w)) || crate::switches::on("KIRE_DECLARED_NAMES_KEPT") {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    let mut from = 0;
    while let Some((k, w)) = WORDS
        .iter()
        .filter_map(|w| text[from..].find(w).map(|k| (from + k, w)))
        .min()
    {
        let start = k + w.len();
        from = start;
        if text[..k].ends_with(word_char) {
            continue;
        }
        // The name: words, `::`, and templates' arguments whole.
        let b = text.as_bytes();
        let mut i = start;
        while i < b.len() {
            if word_char(b[i] as char) {
                i += 1;
            } else if text[i..].starts_with("::") {
                i += 2;
            } else if text[i..].starts_with("(anonymous namespace)") {
                i += "(anonymous namespace)".len();
            } else if b[i] == b'<' && i > start {
                let mut deep = 0u32;
                let Some(e) = text[i..].char_indices().find_map(|(j, c)| {
                    match c {
                        '<' => deep += 1,
                        '>' => deep -= 1,
                        '\n' | ';' | '{' => return Some(None),
                        _ => {}
                    }
                    (deep == 0).then_some(Some(i + j + 1))
                }) else {
                    break;
                };
                let Some(e) = e else { break };
                i = e;
            } else {
                break;
            }
        }
        let name = &text[start..i];
        if name.contains("::") && !name.ends_with(':') {
            out.push_str(&text[done..start]);
            out.push_str(&ident(name));
            done = i;
            from = i;
        }
    }
    if done == 0 {
        return std::borrow::Cow::Borrowed(text);
    }
    out.push_str(&text[done..]);
    std::borrow::Cow::Owned(out)
}

/// MSVC's names of a lambda's type in a function, as its PDB writes them
/// (`_fwrite_internal::__l2::<lambda_26974eb5...>`,
/// `f::__l2::<lambda_ab61...>::()::__l4::<lambda_c586...>`), as the unit
/// declares the type: `lambda_26974eb5...` (the last lambda's). The C
/// runtime's guarded calls take them: C2143 at the `::` (since change 922;
/// KIRE_LAMBDA_NAMES_AS_WRITTEN).
fn lambda_names(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("<lambda_") || crate::switches::on("KIRE_LAMBDA_NAMES_AS_WRITTEN") {
        return std::borrow::Cow::Borrowed(text);
    }
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    let mut from = 0;
    while let Some(k) = text[from..].find("<lambda_") {
        let at = from + k;
        let Some(close) = text[at..].find('>').map(|c| at + c) else {
            break;
        };
        let hex = &text[at + 8..close];
        // (MSVC's hashed names only, 32 hex digits: `<lambda_1>` is
        // numbered within its function, and two functions' would be one
        // `lambda_1`; it keeps its scope, as a C identifier. Change 929.)
        if hex.len() < 16 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            from = at + 1;
            continue;
        }
        // The whole name: this lambda, and before it `::` and parts
        // (names, `()`, other lambdas) back to where it starts; and on, a
        // lambda in this one's scope (`::()::__l4::<lambda_...>`).
        let mut end = close + 1;
        loop {
            let rest = &text[end..];
            if !rest.starts_with("::") {
                break;
            }
            // (Scopes, then another lambda: the name goes on.)
            let mut e = end;
            let mut found = None;
            while text[e..].starts_with("::") {
                e += 2;
                if text[e..].starts_with("()") {
                    e += 2;
                } else if text[e..].starts_with("<lambda_") {
                    found = text[e..].find('>').map(|c| e + c + 1);
                    break;
                } else {
                    let w = text[e..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
                    if w == 0 {
                        break;
                    }
                    e += w;
                }
            }
            match found {
                Some(f) => end = f,
                None => break,
            }
        }
        let mut start = at;
        while start >= 2 && &text[start - 2..start] == "::" {
            let mut s0 = start - 2;
            if s0 >= 2 && &text[s0 - 2..s0] == "()" {
                s0 -= 2;
            } else if s0 >= 1 && b[s0 - 1] == b'>' {
                match text[..s0].rfind("<lambda_") {
                    Some(o) => s0 = o,
                    None => break,
                }
            } else {
                let w = text[..s0].bytes().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
                if w == 0 {
                    break;
                }
                s0 -= w;
            }
            start = s0;
        }
        if start < done {
            from = end;
            continue;
        }
        // The last lambda of the name.
        let last = text[..end].rfind("<lambda_").unwrap_or(at);
        let name = &text[last + 1..end - 1];
        out.push_str(&text[done..start]);
        out.push_str(name);
        done = end;
        from = end;
    }
    out.push_str(&text[done..]);
    std::borrow::Cow::Owned(out)
}

/// Names that aren't C identifiers and what they become, found in one pass
/// over a text (a project's Rust and C++ types are tens of thousands of
/// them, many starting alike: `core::option::Option<...>`).
#[derive(Default)]
pub struct Renames {
    /// Sorted by name, so the names that start like a text narrow down a
    /// character at a time (a binary search each).
    names: Vec<(String, String)>,
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

impl Renames {
    pub fn new(names: &[String]) -> Renames {
        let mut names: Vec<(String, String)> = names
            .iter()
            // (A name of signs alone is none: a PDB with `operator*` gave `*`,
            // and every pointer became `_`: `CObjectVector_UString_ s`.
            // Change 1010.)
            .filter(|n| !n.chars().all(word_char) && n.chars().any(word_char))
            .map(|n| (n.clone(), ident(n)))
            .collect();
        names.sort();
        names.dedup_by(|a, b| a.0 == b.0);
        Renames { names }
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The longest name `rest` starts with that ends where a word does.
    fn longest(&self, rest: &str) -> Option<&(String, String)> {
        let b = rest.as_bytes();
        let (mut lo, mut hi) = (0, self.names.len());
        let mut best = None;
        let mut d = 0;
        while lo < hi && d < b.len() {
            let c = b[d];
            // In lo..hi all start with b[..d]: those shorter first, then by
            // the byte at d.
            let range = &self.names[lo..hi];
            let start =
                lo + range.partition_point(|(n, _)| n.as_bytes().get(d).is_none_or(|x| *x < c));
            let end =
                lo + range.partition_point(|(n, _)| n.as_bytes().get(d).is_none_or(|x| *x <= c));
            lo = start;
            hi = end;
            d += 1;
            if lo < hi
                && self.names[lo].0.len() == d
                && !rest[d..].chars().next().is_some_and(word_char)
            {
                best = Some(&self.names[lo]);
            }
        }
        best
    }

    /// `text` with each of the names, where it stands alone, as its
    /// identifier.
    pub fn apply(&self, text: &str) -> String {
        if self.names.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        let mut prev: Option<char> = None;
        while i < text.len() {
            let rest = &text[i..];
            let c = rest.chars().next().unwrap_or(' ');
            // A name starts here only where a word does.
            if !prev.is_some_and(word_char)
                && let Some((from, to)) = self.longest(rest)
            {
                out.push_str(to);
                prev = from.chars().last();
                i += from.len();
                continue;
            }
            out.push(c);
            prev = Some(c);
            i += c.len_utf8();
        }
        out
    }
}

/// A declaration with C++'s references as pointers (`const T& x` is
/// `const T* x`): `&` after a type, before a name, `,` or `)`.
fn no_refs(decl: &str) -> String {
    let b: Vec<char> = decl.chars().collect();
    let mut out = String::with_capacity(decl.len());
    for (i, &c) in b.iter().enumerate() {
        if c == '&' {
            let prev = b[..i].iter().rev().find(|c| !c.is_whitespace());
            let next = b[i + 1..].iter().find(|c| !c.is_whitespace());
            let after_type = prev.is_some_and(|p| {
                p.is_ascii_alphanumeric() || *p == '_' || *p == '*' || *p == '>' || *p == '&'
            });
            let before_name = next.is_none_or(|n| {
                n.is_ascii_alphabetic() || *n == '_' || *n == ',' || *n == ')' || *n == '&'
            });
            if after_type && before_name {
                out.push('*');
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// A function's local references (`PROPVARIANT& prop;`) as pointers, as
/// its code uses them (`prop->vt`): an `&` right after a type and before a
/// space and a name; between two values there is a space before it. Change
/// 1010, `KIRE_LOCAL_REFERENCES_KEPT`.
fn local_refs(body: &str) -> String {
    if !body.contains('&') || crate::switches::on("KIRE_LOCAL_REFERENCES_KEPT") {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len());
    for l in body.split_inclusive('\n') {
        let t = l.trim_start();
        let declares = t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && !t.starts_with("return");
        // (A pointer to a function taking some, `void (*f)(void*, const
        // Slice&);`: LevelDB's `Table::InternalGet`. Change 1042.)
        if declares
            && let Some((d, rest)) = l.split_once(';')
            && d.contains(" (*")
            && d.ends_with(')')
            && d.contains('&')
            && !d.contains(['=', '"'])
        {
            out.push_str(&no_refs(d));
            out.push(';');
            out.push_str(rest);
            continue;
        }
        // (`struct Node* & child`, a reference to a pointer. Change 1016.)
        let l = &*if declares && l.contains("* & ") { std::borrow::Cow::Owned(l.replacen("* & ", "*& ", 1)) } else { std::borrow::Cow::Borrowed(l) };
        match l.find("& ").filter(|&i| {
            declares
                // (`T&& x` too, but not `a && b`.)
                && l[..i].trim_end_matches('&').ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '*' | '>'))
                && l[i + 2..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        }) {
            Some(i) => {
                let head = l[..i].trim_end_matches('&');
                out.push_str(head);
                out.push_str("* ");
                out.push_str(&l[i + 2..]);
            }
            None => out.push_str(l),
        }
    }
    out
}

/// A name that is both an integer (`typedef int32_t REGEX_OP;`) and an
/// enumeration's tag (`enum REGEX_OP op`), as C has them apart and C++
/// doesn't: the integer, its values without a tag. Change 1012,
/// `KIRE_CPP_ENUM_TAGS_KEPT`.
fn cpp_enums(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("\nenum ") || crate::switches::on("KIRE_CPP_ENUM_TAGS_KEPT") {
        return std::borrow::Cow::Borrowed(text);
    }
    let tags: HashSet<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("enum ")?.split_once(" {").map(|x| x.0))
        .collect();
    let both: HashSet<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("typedef ")?.strip_suffix(';')?.rsplit_once(' '))
        .filter(|(t, n)| tags.contains(n) && !t.starts_with("enum "))
        .map(|x| x.1)
        .collect();
    if both.is_empty() {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("enum ") {
        let name = &rest[i + 5..];
        let name = &name[..name.find(|c| !word_char(c)).unwrap_or(name.len())];
        out.push_str(&rest[..i]);
        if rest[..i].ends_with(word_char) || !both.contains(name) {
            out.push_str("enum ");
            rest = &rest[i + 5..];
        } else if rest[i + 5 + name.len()..].starts_with(" {") {
            out.push_str("enum");
            rest = &rest[i + 5 + name.len()..];
        } else {
            rest = &rest[i + 5..];
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// A C++ unit's functions declared, and pointers to functions, with no
/// parameters said: `()` takes any arguments in C and none in C++, so
/// `(...)`. Change 1010, `KIRE_CPP_WORDS_KEPT`.
fn cpp_any_params(text: &str) -> String {
    if crate::switches::on("KIRE_CPP_WORDS_KEPT") {
        return text.to_string();
    }
    // (`int64_t (*slot)()`, `(int64_t (*)())p`, and a function declared,
    // not defined here.)
    let defined: HashSet<&str> = text
        .lines()
        .zip(text.lines().skip(1))
        .filter(|(l, n)| *n == "{" && l.ends_with(')'))
        .filter_map(|(l, _)| l.split('(').next()?.rsplit([' ', '*']).next())
        .collect();
    let mut any = String::with_capacity(text.len() + 64);
    for l in text.split_inclusive('\n') {
        let t = l.trim_end();
        if t.starts_with('#') || !t.contains("()") {
            any.push_str(l);
            continue;
        }
        let bare = t.strip_prefix("__attribute__((noreturn)) ").unwrap_or(t);
        let name = bare.split('(').next().and_then(|h| h.rsplit([' ', '*']).next()).unwrap_or("");
        if t.ends_with("();")
            && !t.starts_with([' ', '/', '}'])
            && bare.matches('(').count() == 1
            && t.trim_start().contains(' ')
            && !defined.contains(name)
        {
            any.push_str(&t[..t.len() - 3]);
            any.push_str("(...);\n");
            continue;
        }
        // (`(*name)()` after a type, `(*)()` in a cast: not a call,
        // `(*p)()` alone.)
        let mut rest = l;
        while let Some(i) = rest.find(")()") {
            let head = &rest[..i];
            let open = head.rfind('(').unwrap_or(0);
            let of_type = head[open..].starts_with("(*")
                && head[open + 1..].trim_start_matches('*').chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && head[..open].trim_end().ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '*'))
                && !head[..open].trim_end().ends_with("return");
            any.push_str(&rest[..i + 1]);
            any.push_str(if of_type { "(...)" } else { "()" });
            rest = &rest[i + 3..];
        }
        any.push_str(rest);
    }
    any
}

/// C's names that are words of C++ (a method's `this`, a variable `new`)
/// in a unit for a C++ compiler: with a `_`. All the text is C, where they
/// are names. Change 1010, `KIRE_CPP_WORDS_KEPT`.
fn cpp_words(text: &str) -> String {
    const WORDS: &[&str] = &[
        "this", "new", "delete", "class", "template", "typename", "operator", "private", "public", "protected", "friend",
        "virtual", "namespace", "using", "export", "explicit", "mutable", "and", "or", "not", "xor", "typeid",
        // (MSVC's C++ has these types before a unit starts ("predefined
        // C++ types (compiler internal)"): a PDB's own were each "type
        // redefinition". Change 1087.)
        "_PMD", "_TypeDescriptor", "_s__RTTIBaseClassDescriptor", "_s__RTTIBaseClassArray",
        "_s__RTTIClassHierarchyDescriptor", "_s__RTTICompleteObjectLocator2", "_s__CatchableType",
        "_s__CatchableTypeArray", "_s__ThrowInfo", "_CatchableType", "_CatchableTypeArray", "_ThrowInfo", "__s_GUID",
    ];
    if crate::switches::on("KIRE_CPP_WORDS_KEPT") {
        return text.to_string();
    }
    let (code, lits) = string_literals_out(text);
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(code.len());
    let mut in_comment = false;
    for l in code.split_inclusive('\n') {
        // (Comments and the preprocessor's lines as they are.)
        let t = l.trim_start();
        if in_comment || t.starts_with("/*") || t.starts_with("//") || t.starts_with('#') {
            in_comment = if in_comment || t.starts_with("/*") { !l.contains("*/") } else { false };
            out.push_str(l);
            continue;
        }
        let mut rest = l;
        while let Some(i) = rest.find(word) {
            let end = rest[i..].find(|c| !word(c)).map_or(rest.len(), |e| i + e);
            out.push_str(&rest[..end]);
            if WORDS.contains(&&rest[i..end]) {
                out.push('_');
            }
            rest = &rest[end..];
        }
        out.push_str(rest);
    }
    string_literals_back(&out, &lits)
}

/// C++ words C doesn't have: `class x` is `struct x`. And a pointer to a
/// function pointer as a type (`void (*)(int)*`) as C writes it
/// (`void (**)(int)`).
/// A function's text with each string literal's contents a mark
/// (`"\u{1}0\u{1}"`), and the contents in order: what rewrites C's words
/// leaves them as they are (`string_literals_back`). Comments and
/// character literals are skipped over as they are. Change 858.
fn string_literals_out(text: &str) -> (String, Vec<String>) {
    let b = text.as_bytes();
    if !text.contains('"') {
        return (text.to_string(), Vec::new());
    }
    let mut out = String::with_capacity(text.len());
    let mut lits = Vec::new();
    let mut i = 0;
    let mut from = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = text[i..].find('\n').map_or(b.len(), |k| i + k);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = text[i + 2..].find("*/").map_or(b.len(), |k| i + 2 + k + 2);
            }
            q @ (b'"' | b'\'') => {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                if j >= b.len() || b[j] != q {
                    // (Not closed on its line: left as it is.)
                    i = j;
                    continue;
                }
                if q == b'"' {
                    out.push_str(&text[from..start]);
                    let _ = write!(out, "\u{1}{}\u{1}", lits.len());
                    lits.push(text[start..j].to_string());
                    from = j;
                }
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    out.push_str(&text[from..]);
    (out, lits)
}

/// `string_literals_out`'s marks given back their contents.
fn string_literals_back(text: &str, lits: &[String]) -> String {
    if lits.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + lits.iter().map(|l| l.len()).sum::<usize>());
    let mut rest = text;
    while let Some(i) = rest.find('\u{1}') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('\u{1}').and_then(|e| Some((e, after[..e].parse::<usize>().ok()?))) {
            Some((e, k)) if k < lits.len() => {
                out.push_str(&lits[k]);
                rest = &after[e + 1..];
            }
            _ => {
                out.push('\u{1}');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn c_only(text: &str) -> String {
    // `f(...)`: C before C23 needs a parameter before `...`; unprototyped
    // takes the same calls.
    // (Not a C++ `catch (...)`, which is no parameter list: change 508;
    // it had become `catch ()`.)
    let t = no_const(&ms_ints(&c_words(&ptr_to_fn_ptr(text))));
    let mut out = String::with_capacity(t.len());
    let mut rest = t.as_str();
    while let Some(i) = rest.find("(...)") {
        out.push_str(&rest[..i]);
        out.push_str(if rest[..i].ends_with("catch ") { "(...)" } else { "()" });
        rest = &rest[i + 5..];
    }
    out.push_str(rest);
    out
}

/// An `__except`'s filter as MSVC's C takes it: the constants as their
/// values (no `<windows.h>` in the unit), a filter in code (`filter
/// 0x409d36`, not decompiled) as `1`, said in a comment: they differ only
/// while an exception is handled (change 467: each of these had been a
/// syntax error, 590 of MSVC's stripped copies' errors).
fn seh_c(text: &str) -> String {
    if !text.contains("__except (") || crate::switches::on("KIRE_SEH_FILTER_AS_WRITTEN") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("__except (") {
        let at = i + "__except (".len();
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // (The filter as `describe` writes it: no parentheses inside.)
        let Some(e) = rest.find(')').filter(|&e| !rest[..e].contains(['(', '\n'])) else {
            continue;
        };
        let f = &rest[..e];
        let v = match f {
            "EXCEPTION_EXECUTE_HANDLER" => Some("1"),
            "EXCEPTION_CONTINUE_SEARCH" => Some("0"),
            "EXCEPTION_CONTINUE_EXECUTION" => Some("-1"),
            _ if f.starts_with("filter ") => Some("1"),
            _ => None,
        };
        match v {
            Some(v) => out.push_str(&format!("{v} /* {} */", f.replace("*/", "* /"))),
            None => out.push_str(f),
        }
        rest = &rest[e..];
    }
    out.push_str(rest);
    out
}

/// Without `const`: the decompiled code writes what the types say it
/// may not (`methods->xWrite = f` through a `const` pointer), and it
/// changes nothing in the machine code.
fn no_const(text: &str) -> String {
    if !text.contains("const") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("const") {
        let before = rest[..i].chars().last();
        let after = rest[i + 5..].chars().next();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        // Not inside a string literal: an odd number of quotes before it
        // on its line.
        let line_start = rest[..i].rfind('\n').map_or(0, |k| k + 1);
        let quotes =
            rest[line_start..i].matches('"').count() - rest[line_start..i].matches("\\\"").count();
        out.push_str(&rest[..i]);
        if word(before) || word(after) || quotes % 2 == 1 {
            out.push_str("const");
        } else if after == Some(' ') {
            rest = &rest[i + 6..];
            continue;
        }
        rest = &rest[i + 5..];
    }
    out.push_str(rest);
    out
}

/// MSVC's integer types (`unsigned __int64`, from a PDB) as `<stdint.h>`'s.
fn ms_ints(text: &str) -> String {
    if !text.contains("__int") {
        return text.to_string();
    }
    let mut out = text.to_string();
    for (from, to) in [
        ("unsigned __int64", "uint64_t"),
        ("unsigned __int32", "uint32_t"),
        ("unsigned __int16", "uint16_t"),
        ("unsigned __int8", "uint8_t"),
        ("__int64", "int64_t"),
        ("__int32", "int32_t"),
        ("__int16", "int16_t"),
        ("__int8", "int8_t"),
    ] {
        let mut res = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(from) {
            let before = rest[..i].chars().last();
            let after = rest[i + from.len()..].chars().next();
            let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            res.push_str(&rest[..i]);
            if word(before) || word(after) {
                res.push_str(from);
            } else {
                res.push_str(to);
            }
            rest = &rest[i + from.len()..];
        }
        res.push_str(rest);
        out = res;
    }
    out
}

/// `class x` as `struct x`.
fn c_words(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("class ") {
        let before = rest[..i].chars().last();
        out.push_str(&rest[..i]);
        // (Nor a member's name: BusyBox's `query->class != 256`. Change
        // 979.)
        // (Nor a variable's: `if (class == 1)`. Change 1006.)
        let named = rest[i + 6..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') || rest[..i].ends_with("->") || !named {
            out.push_str("class ");
        } else {
            out.push_str("struct ");
        }
        rest = &rest[i + 6..];
    }
    out.push_str(rest);
    out
}

fn ptr_to_fn_ptr(text: &str) -> String {
    let mut out = text.to_string();
    // (`bool (*&f)(int)`, a parameter: not `g(*&x)`.)
    for (i, _) in text.match_indices("(*&") {
        let name = text[i + 3..].trim_start_matches(word_char);
        if name.starts_with(")(") && name.len() < text.len() - i - 3 {
            out.replace_range(i..i + 3, "(**");
        }
    }
    let mut from = 0;
    while let Some(k) = out[from..].find("(*)(") {
        let i = from + k;
        // The parameter list's end.
        let mut depth = 0;
        let mut end = None;
        for (j, c) in out[i + 3..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 3 + j);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else { break };
        // (A reference to one is a pointer to it: change 1095.)
        let stars = out[end + 1..].bytes().take_while(|&c| matches!(c, b'*' | b'&')).count();
        if stars > 0 {
            out.replace_range(end + 1..end + 1 + stars, "");
            out.replace_range(i..i + 3, &format!("({}*)", "*".repeat(stars)));
        }
        from = i + 3;
    }
    out
}

/// `struct x` as (`struct`, `x`); none for a name without a tag.
fn tag_split(n: &str) -> Option<(&str, &str)> {
    ["struct ", "union ", "enum ", "class "]
        .iter()
        .find_map(|k| Some((k.trim_end(), n.strip_prefix(k)?)))
}

/// A name without its tag (`struct x` is `x`).
fn bare_name(n: &str) -> &str {
    tag_split(n).map_or(n, |x| x.1)
}

/// A type with the names in it as C identifiers.
fn clean_type(t: &CType, odd: &Renames) -> CType {
    CType {
        text: c_words(&sanitize(&t.text, odd)),
        pointee: t.pointee.as_deref().map(|p| Box::new(clean_type(p, odd))),
        ..t.clone()
    }
}

/// A type's text for the names it needs, its names as C identifiers, as
/// the types the unit declares are keyed (`clean_env`): a global's,
/// prototype's or returned struct's type named from C++
/// (`__crt_state_management::dual_state_global<long>`) read as its
/// pieces (`dual_state_global`, `long`) left the type undeclared (MSVC's C
/// runtime: `__acrt_global_new_mode`). Change 924,
/// `KIRE_DECL_TYPES_AS_WRITTEN`.
fn type_text(t: &CType, odd: &Renames) -> String {
    if crate::switches::on("KIRE_DECL_TYPES_AS_WRITTEN") {
        return t.declare("");
    }
    clean_type(t, odd).declare("")
}

/// The types with their names (and the names in them) as C identifiers
/// (`tinyxml2::XMLNode` is `tinyxml2__XMLNode`).
fn clean_env(env: &TypeEnv, odd: &Renames) -> TypeEnv {
    if odd.is_empty() {
        return env.clone();
    }
    let name = |n: &str| c_words(&sanitize(n, odd));
    let mut out = TypeEnv {
        constants: env.constants.clone(),
        // (Read only for the constants' values, change 539.)
        enumerators: env.enumerators.clone(),
        ..Default::default()
    };
    // (Two names may become one, `&[u8]` and `[u8]`: in order, the first;
    // a struct defined over one only declared.)
    let mut keys: Vec<&String> = env.records.keys().collect();
    keys.sort();
    for k in keys {
        let mut r = env.records[k].clone();
        r.name = name(&r.name);
        for f in &mut r.fields {
            f.ty = clean_type(&f.ty, odd);
        }
        match out.records.entry(name(k)) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(r);
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                if e.get().incomplete && !r.incomplete {
                    e.insert(r);
                }
            }
        }
    }
    let mut keys: Vec<&String> = env.typedefs.keys().collect();
    keys.sort();
    for k in keys {
        out.typedefs
            .entry(name(k))
            .or_insert_with(|| clean_type(&env.typedefs[k], odd));
    }
    for (k, v) in &env.enums {
        out.enums.entry(name(k)).or_insert(*v);
    }
    for (a, (n, t)) in &env.globals {
        out.globals.insert(*a, (name(n), clean_type(t, odd)));
    }
    out
}

/// One decompiled function, in parts.
struct Func {
    name: String,
    signature: String,
    /// The comments before it (where it is, where its prototype came
    /// from).
    head: String,
    text: String,
    /// Its parameters, variables and labels.
    locals: HashSet<String>,
    /// The type names its declarations and casts use.
    types: BTreeSet<String>,
}

fn parse_function(text: &str) -> Option<Func> {
    let lines: Vec<&str> = text.lines().collect();
    let k = lines
        .iter()
        .position(|l| !l.trim().is_empty() && !l.trim_start().starts_with("//"))?;
    let signature = lines[k].trim().to_string();
    let toks = tokens(&signature);
    // The name: the first word followed by `(` (`void (*f(int))()` too).
    // (Not the result type of one returning a function pointer, `T
    // (*f(int))(...)`: `T (*` is no call. Change 636,
    // `KIRE_OPAQUE_TYPE_TAKEN_OFF`.)
    let fptr_ret = !crate::switches::on("KIRE_OPAQUE_TYPE_TAKEN_OFF");
    let at = (0..toks.len().saturating_sub(1)).find(|&i| {
        toks[i].k == K::Ident
            && toks[i + 1].t == "("
            && !keyword(toks[i].t)
            && !(fptr_ret && toks.get(i + 2).is_some_and(|t| t.t == "*"))
    })?;
    let open = at + 1;
    let name = toks[at].t.to_string();
    let mut locals = HashSet::default();
    let mut types = BTreeSet::new();
    // The return type: the words before the name.
    let ret: Vec<&str> = toks[..at].iter().map(|t| t.t).collect();
    type_words(&ret.join(" "), &mut types);
    // Each parameter's type: all but its name.
    {
        let mut depth = 0;
        let mut cur: Vec<&str> = Vec::new();
        let flush = |cur: &mut Vec<&str>, types: &mut BTreeSet<String>| {
            // (A function pointer's name, `bool (*enumerator)(char*,
            // ...)`: not its parameters' last word, which left the name a
            // type word, `typedef struct enumerator enumerator;` hiding the
            // global `enumerator` x64 SDL3's WASAPI code reads. Change 652,
            // `KIRE_FN_PTR_PARAM_NAME_OFF`.)
            if let Some(n) = fn_ptr_name(cur) {
                let mut c = cur.clone();
                c.remove(n);
                type_words(&c.join(" "), types);
                cur.clear();
                return;
            }
            if let Some(last) = cur
                .iter()
                .rposition(|w| w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            {
                let mut c = cur.clone();
                c.remove(last);
                type_words(&c.join(" "), types);
            }
            cur.clear();
        };
        for t in &toks[open..] {
            match t.t {
                "(" => {
                    depth += 1;
                    if depth > 1 {
                        cur.push("(");
                    }
                }
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        flush(&mut cur, &mut types);
                        break;
                    }
                    cur.push(")");
                }
                "," if depth == 1 => flush(&mut cur, &mut types),
                w => cur.push(w),
            }
        }
    }
    // Parameters: the last name before each `,` or `)` (or a function
    // pointer's, `(*f)(...)`: change 652).
    let mut last: Option<&str> = None;
    let mut depth = 0;
    let rest: Vec<&str> = toks[open..].iter().map(|t| t.t).collect();
    for (i, t) in toks[open..].iter().enumerate() {
        if depth == 1
            && t.t == "("
            && let Some(n) = fn_ptr_name(&rest[i..])
            && n == 2
        {
            locals.insert(rest[i + 2].to_string());
        }
        match t.t {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    if let Some(l) = last.take() {
                        locals.insert(l.to_string());
                    }
                    break;
                }
            }
            "," if depth == 1 => {
                if let Some(l) = last.take() {
                    locals.insert(l.to_string());
                }
            }
            _ if t.k == K::Ident && depth == 1 => last = Some(t.t),
            _ => {}
        }
    }
    // Variables: the declarations at the top (`T name;`, `T name[4];`).
    for l in &lines[k + 1..] {
        let l = l.trim();
        if l == "{" || l.starts_with("//") {
            continue;
        }
        if l.is_empty() {
            break;
        }
        let decl = l.split("//").next().unwrap_or("").trim();
        // (`T name = 0;`: a variable read before it is set, zeroed.)
        let zeroed;
        let decl = match decl.strip_suffix(" = 0;") {
            Some(d) => {
                zeroed = format!("{d};");
                zeroed.as_str()
            }
            None => decl,
        };
        // (`std__string* result = &result_value;`, the class a function
        // returns: the variables after it were taken for globals, and one
        // named `remainder` for C's function. Change 1012,
        // `KIRE_RESULT_ENDS_LOCALS`.)
        let set;
        let decl = match decl.split_once(" = &") {
            Some((d, v))
                if v.strip_suffix(';').is_some_and(|v| v.chars().all(word_char))
                    && d.contains(' ')
                    && !crate::switches::on("KIRE_RESULT_ENDS_LOCALS") =>
            {
                set = format!("{d};");
                set.as_str()
            }
            _ => decl,
        };
        let ts = tokens(decl);
        // `T name;`, `T* name[4];`, `int (*f)(int);`: words, `*`, sizes.
        let words = ts.iter().filter(|t| t.k == K::Ident).count();
        // `int (*f)(int);`, not a call (`free(*(int64_t*)p);` in a
        // function without variables).
        let fn_ptr = ts.windows(5).any(|w| {
            w[0].t == "("
                && w[1].t == "*"
                && w[2].k == K::Ident
                && w[3].t == ")"
                && matches!(w[4].t, "(" | "[")
        });
        if !decl.ends_with(';')
            || decl.contains('=')
            || decl.contains('(') && !fn_ptr
            || ts
                .iter()
                .any(|t| matches!(t.t, "." | "->" | "+" | "-" | "&" | "!"))
            || words < 2
            || ts.first().is_none_or(|t| t.k != K::Ident)
            // (`return (*Curl_ccalloc)(1, 88);` in a function without
            // variables: a statement.)
            || ts.first().is_some_and(|t| {
                matches!(t.t, "return" | "goto" | "if" | "while" | "do" | "switch" | "case" | "else" | "for")
            })
        {
            break;
        }
        let end = ts
            .iter()
            .position(|t| t.t == "[" || t.t == ";")
            .unwrap_or(ts.len());
        // (`int (*f)(int);`: `f`, change 652.)
        let words_of: Vec<&str> = ts.iter().map(|t| t.t).collect();
        let named = fn_ptr_name(&words_of).or_else(|| ts[..end].iter().rposition(|t| t.k == K::Ident));
        if let Some(n) = named {
            locals.insert(ts[n].t.to_string());
            // (A function pointer's parameters name types too, `void
            // (*x8)(VkCommandBuffer_T*, VkBuffer_T**)`: a type only they
            // use was declared a variable, SDL3's `VULKAN_...` since 1032.
            // Change 1047.)
            let words: Vec<&str> = if fn_ptr {
                ts.iter().enumerate().filter(|&(i, t)| i != n && t.t != ";").map(|(_, t)| t.t).collect()
            } else {
                ts[..n].iter().map(|t| t.t).collect()
            };
            type_words(&words.join(" "), &mut types);
        }
    }
    // Labels.
    for l in &lines[k..] {
        let t = l.trim();
        if let Some(lbl) = t.strip_suffix(':')
            && lbl.starts_with("L_")
        {
            locals.insert(lbl.to_string());
        }
        // What a C++ catch clause declares (`} catch (eh::Error &e) {`:
        // `e`), and its type's words (change 508).
        if let Some(c) = t.strip_prefix("} catch (").and_then(|c| c.strip_suffix(") {"))
            && c != "..."
        {
            let ts = tokens(c);
            if let Some(n) = ts.iter().rposition(|t| t.k == K::Ident) {
                let ty_end = if ts.iter().take(n).any(|t| t.k == K::Ident || t.t == "&" || t.t == "*") && n > 0 {
                    locals.insert(ts[n].t.to_string());
                    n
                } else {
                    ts.len()
                };
                let words: Vec<&str> = ts[..ty_end].iter().filter(|t| t.t != "&").map(|t| t.t).collect();
                type_words(&words.join(" "), &mut types);
            }
        }
    }
    // Casts: `(T*)`, `(struct x*)`.
    let body = tokens(text);
    for (i, t) in body.iter().enumerate() {
        if t.t != "(" {
            continue;
        }
        let mut j = i + 1;
        let mut words: Vec<&str> = Vec::new();
        while let Some(x) = body.get(j)
            && (x.k == K::Ident || x.t == "*")
        {
            words.push(x.t);
            j += 1;
        }
        if body.get(j).is_some_and(|x| x.t == ")")
            && words.last() == Some(&"*")
            && words.first().is_some_and(|w| *w != "*")
        {
            type_words(&words.join(" "), &mut types);
        }
    }
    Some(Func {
        name,
        signature,
        head: lines[..k]
            .iter()
            .filter(|l| !l.trim().is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join("\n"),
        text: lines[k..].join("\n"),
        locals,
        types,
    })
}

/// The type names a piece of C uses: typedefs and tags (`struct x`).
/// (`locals`: the function's variables and parameters, which may share a
/// name with a type of another program in the project: `int action`.)
fn type_names(text: &str, env: &TypeEnv, locals: &HashSet<String>, out: &mut BTreeSet<String>) {
    let ts = tokens(text);
    for (i, t) in ts.iter().enumerate() {
        if t.k != K::Ident {
            continue;
        }
        if matches!(t.t, "struct" | "union" | "enum")
            && let Some(n) = ts.get(i + 1).filter(|n| n.k == K::Ident)
        {
            out.insert(format!("{} {}", t.t, n.t));
            continue;
        }
        let member = i > 0 && matches!(ts[i - 1].t, "." | "->");
        if !member
            && !locals.contains(t.t)
            && (env.typedefs.contains_key(t.t)
                || env.records.contains_key(t.t)
                || env.enums.contains_key(t.t))
        {
            out.insert(t.t.to_string());
        }
    }
}

/// Where a function pointer's name is among declaration words: `NAME` in
/// `( * NAME ) (` or `[` (the first such). `KIRE_FN_PTR_PARAM_NAME_OFF`
/// turns it off (change 652).
fn fn_ptr_name(w: &[&str]) -> Option<usize> {
    if crate::switches::on("KIRE_FN_PTR_PARAM_NAME_OFF") {
        return None;
    }
    (0..w.len().saturating_sub(4)).find_map(|i| {
        (w[i] == "("
            && w[i + 1] == "*"
            && w[i + 2].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && w[i + 2].chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && w[i + 3] == ")"
            && matches!(w[i + 4], "(" | "["))
        .then_some(i + 2)
    })
}

/// Every type name a type (as `declare("")` writes it) uses, known or not:
/// typedef names, tags (`struct x`).
fn type_words(text: &str, out: &mut BTreeSet<String>) {
    let ts = tokens(text);
    let mut i = 0;
    while i < ts.len() {
        let t = &ts[i];
        if t.k == K::Ident {
            if matches!(t.t, "struct" | "union" | "enum" | "class")
                && let Some(n) = ts.get(i + 1).filter(|n| n.k == K::Ident)
            {
                let kw = if t.t == "class" { "struct" } else { t.t };
                out.insert(format!("{kw} {}", n.t));
                i += 2;
                continue;
            }
            let member = i > 0 && matches!(ts[i - 1].t, "." | "->");
            if !member && !keyword(t.t) && !stdint(t.t) && !QUALIFIERS.contains(&t.t) {
                out.insert(t.t.to_string());
            }
        }
        i += 1;
    }
}

const QUALIFIERS: &[&str] = &[
    "const",
    "volatile",
    "restrict",
    "_Atomic",
    "__restrict",
    "long",
    "short",
    "signed",
    "unsigned",
    "this",
];

/// C declarations of the types `wanted` names, and those they need, in an
/// order C accepts: the structs declared first, then the typedefs, then
/// each struct after those it holds by value.
/// `taken`: names of functions and globals, which a typedef of the same
/// name would hide (`struct stat64` and `stat64()`).
fn types_c(
    env: &TypeEnv,
    wanted: &BTreeSet<String>,
    odd: &Renames,
    taken: &BTreeSet<String>,
    vtbls: &HashMap<String, String>,
    natural: Natural,
) -> String {
    // All the names needed (closing over field and typedef types).
    let mut all: BTreeSet<String> = BTreeSet::new();
    let mut work: Vec<String> = wanted.iter().cloned().collect();
    while let Some(n) = work.pop() {
        if builtin(&n) || !all.insert(n.clone()) {
            continue;
        }
        let mut more = BTreeSet::new();
        if let Some(t) = env.typedefs.get(&n) {
            type_words(&t.declare(""), &mut more);
        }
        // (By its tag too, `struct std__locale` of a typedef, the record under
        // its bare name: a class one build only declares, laid out as
        // another build in the project has it, whose members' types weren't
        // declared: `unknown type name 'std__locale___Impl'`, 135 of the 148
        // functions of clang's Catch2 beside gcc's that didn't compile.
        // Change 1018, `KIRE_TAGGED_MEMBERS_UNDECLARED`.)
        let bare = ["struct ", "union ", "class "]
            .iter()
            .find_map(|k| n.strip_prefix(k))
            .filter(|_| !crate::switches::on("KIRE_TAGGED_MEMBERS_UNDECLARED"));
        if let Some(r) = env.records.get(&n).or_else(|| env.records.get(bare?)) {
            for f in &r.fields {
                type_words(&f.ty.declare(""), &mut more);
            }
        }
        for m in more {
            if !all.contains(&m) {
                work.push(m);
            }
        }
    }
    let mut out = String::new();
    let tag = |n: &str| -> Option<(&'static str, String)> {
        let (kw, rest) = n.split_once(' ')?;
        let kw = match kw {
            "struct" | "class" => "struct",
            "union" => "union",
            "enum" => "enum",
            _ => return None,
        };
        Some((kw, rest.to_string()))
    };
    // A record known by a bare name (debug information's `zoo::Point`):
    // declared as a struct, a typedef gives the name.
    let bare: Vec<&String> = all
        .iter()
        .filter(|n| {
            tag(n).is_none()
                && env.records.contains_key(*n)
                && env.typedefs.get(*n).is_none_or(|t| t.text == **n)
                // (An enum's name too, curl's `h1_tunnel_state` beside its
                // `struct h1_tunnel_state`: bare, the enum. Change 1006.)
                && !(env.enums.contains_key(*n) && all.contains(&format!("struct {n}")))
        })
        .collect();
    // Forward declarations.
    for n in &all {
        if let Some((kw, rest)) = tag(n)
            && kw != "enum"
        {
            let _ = writeln!(out, "{kw} {};", sanitize(&rest, odd));
        }
    }
    // Each name typedef'd once (two programs of a project may give one
    // name to a struct and an enum: SQLite's `Hash`).
    let mut named: HashSet<String> = HashSet::default();
    for n in &bare {
        if taken.contains(*n) || !named.insert(n.to_string()) {
            continue;
        }
        let r = &env.records[*n];
        let kw = if r.union { "union" } else { "struct" };
        let s = sanitize(n, odd);
        // (A name FreeBSD's `<sys/_types.h>`, which `<stdint.h>` brings,
        // gives an unnamed record of its own: its typedef left to the
        // header there, the record kept under its tag. Change 867,
        // `KIRE_HEADER_RECORD_TYPEDEF_OFF`.)
        match header_record_guard(&s) {
            Some(g) if !crate::switches::on("KIRE_HEADER_RECORD_TYPEDEF_OFF") => {
                let _ = writeln!(out, "#ifndef {g}\ntypedef {kw} {s} {s};\n#endif");
            }
            _ => {
                let _ = writeln!(out, "typedef {kw} {s} {s};");
            }
        }
    }
    // Types nothing describes (`typedef void BZFILE`, a struct only
    // declared): opaque.
    for n in &all {
        if tag(n).is_none()
            && !env.records.contains_key(n)
            && !env.typedefs.contains_key(n)
            && !env.enums.contains_key(n)
            && !DEFINED.contains(&n.as_str())
            // (Not a function's or a global's name: a declarator of one
            // returning a function pointer, `SDL_AssertState
            // (*SDL_GetAssertionHandler_REAL(void** userdata))(...)`, had
            // been taken for a type, `typedef struct
            // SDL_GetAssertionHandler_REAL ...;`, which cl refuses with
            // the function. Change 636, `KIRE_OPAQUE_TYPE_TAKEN_OFF`.)
            && (!taken.contains(n) || crate::switches::on("KIRE_OPAQUE_TYPE_TAKEN_OFF"))
            && named.insert(n.clone())
        {
            let s = sanitize(n, odd);
            // One the prototypes' table knows (`mode_t`, `off_t`, `HANDLE`).
            let b = super::proto::base_type(n, 8);
            let known = match b.kind {
                TKind::Int | TKind::Uint if matches!(b.size, 1 | 2 | 4 | 8) => Some(format!(
                    "{}int{}_t",
                    if b.kind == TKind::Uint { "u" } else { "" },
                    b.size * 8
                )),
                TKind::Float if b.size == 4 => Some("float".into()),
                TKind::Float if b.size == 8 => Some("double".into()),
                TKind::Pointer => Some("void*".into()),
                _ => None,
            };
            match known {
                Some(t) => {
                    let _ = writeln!(out, "typedef {t} {s};");
                }
                None => {
                    let _ = writeln!(out, "typedef struct {s} {s};");
                }
            }
        }
    }
    // Enums: an int of their size.
    for n in &all {
        if let Some(("enum", rest)) = tag(n).as_ref().map(|(k, r)| (*k, r.clone())) {
            let _ = writeln!(
                out,
                "enum {} {{ {}_0 }};",
                sanitize(&rest, odd),
                ident(&rest)
            );
        } else if env.enums.contains_key(n)
            && tag(n).is_none()
            && env.typedefs.get(n).is_none_or(|t| t.text == *n)
            && named.insert(n.clone())
        {
            let _ = writeln!(out, "typedef {} {};", enum_int(env, n), sanitize(n, odd));
        }
    }
    // Typedefs and structs, each after what it needs: the typedefs it
    // names, the structs it holds by value.
    let mut e = Emit {
        natural,
        env,
        odd,
        done: HashSet::default(),
        out,
        vtbls,
    };
    for n in &all {
        e.need(n, 0);
    }
    e.out
}

/// The integer an enum is declared as: one of its size (UCRT's `enum
/// class locale_status : unsigned char` is one byte, and as `int32_t` it
/// moved every field after it in `__crt_cached_ptd_host`), unsigned
/// unless an enumerator is negative; four bytes stay `int32_t`
/// (`KIRE_ENUM_SIZE_OFF`: all `int32_t` as before).
fn enum_int(env: &TypeEnv, n: &str) -> &'static str {
    let size = env.enums.get(n).copied().unwrap_or(4);
    if crate::switches::on("KIRE_ENUM_SIZE_OFF") {
        return "int32_t";
    }
    let signed = env
        .enumerators
        .get(n)
        .is_some_and(|m| m.iter().any(|(_, v)| *v < 0));
    match (size, signed) {
        (1, false) => "uint8_t",
        (1, true) => "int8_t",
        (2, false) => "uint16_t",
        (2, true) => "int16_t",
        (8, false) => "uint64_t",
        (8, true) => "int64_t",
        _ => "int32_t",
    }
}

struct Emit<'a> {
    /// 32-bit ARM: how a struct is aligned chooses its registers.
    natural: Natural,
    env: &'a TypeEnv,
    odd: &'a Renames,
    done: HashSet<String>,
    out: String,
    /// Classes whose vtable pointer points at the unit's vtable struct:
    /// the struct's name (change 850).
    vtbls: &'a HashMap<String, String>,
}

impl Emit<'_> {
    /// The struct a type holds by value (through arrays and typedefs).
    fn by_value(&self, t: &CType) -> Option<String> {
        let mut t = t;
        while t.kind == TKind::Aggregate
            && let Some(e) = t.pointee.as_deref()
        {
            t = e;
        }
        if t.kind != TKind::Aggregate {
            return None;
        }
        // (`const ASN1_TEMPLATE tt`, a member of OpenSSL's `ASN1_ADB_TABLE`.
        // Change 1006.)
        let plain = |t: &str| t.split_whitespace().filter(|w| !matches!(*w, "const" | "volatile")).collect::<Vec<_>>().join(" ");
        let mut name = plain(&t.text);
        for _ in 0..8 {
            match self.env.typedefs.get(&name) {
                Some(x) if x.kind == TKind::Aggregate && x.text != name => {
                    let mut y = x;
                    while y.kind == TKind::Aggregate
                        && let Some(e) = y.pointee.as_deref()
                    {
                        y = e;
                    }
                    name = plain(&y.text);
                }
                _ => break,
            }
        }
        if self.env.records.contains_key(&name) {
            return Some(name);
        }
        // `struct x` known as `x` (debug information's names).
        let bare = ["struct ", "union ", "class "]
            .iter()
            .find_map(|p| name.strip_prefix(p))?;
        self.env
            .records
            .contains_key(bare)
            .then(|| bare.to_string())
    }

    /// The typedefs a type names.
    fn typedefs_in(&self, t: &CType, me: &str) -> Vec<String> {
        let mut words = BTreeSet::new();
        type_words(&t.declare(""), &mut words);
        words
            .into_iter()
            .filter(|w| w != me && self.env.typedefs.contains_key(w) && !builtin(w))
            .collect()
    }

    fn need(&mut self, n: &str, depth: u32) {
        self.need_typedef(n, depth);
        self.need_record(n, depth);
        // (A struct named by its tag, `struct _stat64`, that debug
        // information knows by its bare name, which a function of the
        // same name takes: MSVC's C runtime's `_stat64`. Its record, which
        // nothing else declared. Change 924, `KIRE_TAGGED_RECORD_BARE_OFF`.)
        if let Some((kw, bare)) = tag_split(n)
            && matches!(kw, "struct" | "union" | "class")
            && !self.env.records.contains_key(n)
            && self
                .env
                .records
                .get(bare)
                .is_some_and(|r| r.union == (kw == "union"))
            && !crate::switches::on("KIRE_TAGGED_RECORD_BARE_OFF")
        {
            self.need_record(bare, depth);
        }
    }

    /// A typedef, after the typedefs it names (and the struct an array of
    /// them holds).
    fn need_typedef(&mut self, n: &str, depth: u32) {
        if depth > 64 || !self.done.insert(format!("t {n}")) {
            return;
        }
        let Some(t) = self.env.typedefs.get(n) else {
            return;
        };
        for d in self.typedefs_in(t, n) {
            self.need_typedef(&d, depth + 1);
        }
        if t.pointee.is_some()
            && t.kind == TKind::Aggregate
            && let Some(r) = self.by_value(t)
        {
            self.need_record(&r, depth + 1);
        }
        // (A typedef of itself, `typedef struct x x`, is the record's.)
        if t.text != n {
            let mut d = t.declare(n);
            // A function type (what `X*` points at), not a pointer to one.
            if function_type(t) {
                d = d.replacen(&format!("(*{n})"), &format!("({n})"), 1);
            }
            let _ = writeln!(self.out, "typedef {};", sanitize(&d, self.odd));
        }
    }

    /// The alignment C gives the struct with no `packed`, where that puts
    /// each member where it is.
    fn natural_align(&self, r: &Record, depth: u32) -> Option<u32> {
        let mut most = 1;
        for f in &r.fields {
            let mut t = &f.ty;
            while t.kind == TKind::Aggregate
                && let Some(e) = t.pointee.as_deref()
            {
                t = e;
            }
            let align = match self.by_value(&f.ty) {
                Some(v) if depth < 16 => self.natural_align(self.env.records.get(&v)?, depth + 1)?,
                None if t.kind != TKind::Aggregate && matches!(t.size, 1 | 2 | 4 | 8) => t.size,
                _ => return None,
            };
            if f.bits.is_some() || f.offset % align != 0 {
                return None;
            }
            most = most.max(align);
        }
        (!r.union && r.size.is_multiple_of(most)).then_some(most)
    }

    /// A struct, after the typedefs it names and the structs it holds.
    fn need_record(&mut self, n: &str, depth: u32) {
        if depth > 64 || !self.done.insert(format!("r {n}")) {
            return;
        }
        let Some(r) = self.env.records.get(n) else {
            return;
        };
        if r.incomplete {
            return;
        }
        // (`timespec` from debug information and `struct timespec` from the
        // C library's types: one struct.)
        let tag = format!(
            "#{} {}",
            if r.union { "union" } else { "struct" },
            bare_name(n)
        );
        if !self.done.insert(tag) {
            return;
        }
        let mut r = r.clone();
        for f in &r.fields {
            for d in self.typedefs_in(&f.ty, n) {
                self.need_typedef(&d, depth + 1);
            }
            if let Some(v) = self.by_value(&f.ty) {
                self.need_record(&v, depth + 1);
            }
        }
        // A struct held whole at the size C will give it, which may have
        // grown since it was put there (a C++ class's base, which struct
        // recovery gave fields beyond the derived class's own first one):
        // then it overlaps the members after it, and is laid out so.
        for f in &mut r.fields {
            if f.ty.kind == TKind::Aggregate
                && f.ty.pointee.is_none()
                && f.bits.is_none()
                && let Some(v) = self.by_value(&f.ty)
                && let Some(held) = self.env.records.get(&v)
                && held.size > f.ty.size
            {
                f.ty.size = held.size;
            }
        }
        let mut text = record_text(n, &r, self.odd);
        // (`packed` takes a struct's alignment from the registers it is
        // passed in on 32-bit ARM, one with a `double` from an odd one:
        // left out where C lays it out the same without.)
        // (And on 32-bit x86, where a struct whose alignment is asked for
        // is passed by its address by MSVC's rules. Change 1007.)
        if self.natural != Natural::No
            && let Some(align) = self.natural_align(&r, 0)
            // (One ending in an array has no padding after it: not one whose
            // size its members' alignment doesn't make up.)
            && (self.natural == Natural::Aligned
                || r.fields.last().is_some_and(|f| (f.offset + f.ty.size).next_multiple_of(align) == r.size || f.ty.pointee.is_none()))
            && let Some(at) = text.rfind("} __attribute__((packed, aligned(")
        {
            text.truncate(at);
            if self.natural == Natural::Aligned {
                let _ = writeln!(text, "}} __attribute__((aligned({align})));");
            } else {
                // (Its padding too: three bytes of it are an array to clang,
                // and a struct with one of those is returned in memory.)
                if align <= 4 && padded_as_c(&r) {
                    text = text.lines().filter(|l| !l.starts_with("    uint8_t _pad")).fold(String::new(), |t, l| t + l + "\n");
                }
                text.push_str("};\n");
            }
        }
        // (A class whose vtable struct the unit declares: its vtable
        // pointer also as a pointer to one, `vtbl`. Change 850.)
        match self.vtbls.get(n).and_then(|v| vptr_union(&text, v)) {
            Some(t) => self.out.push_str(&t),
            None => self.out.push_str(&text),
        }
    }
}

/// Is each gap between a struct's members (scalars, and arrays of them)
/// the padding C puts there itself?
fn padded_as_c(r: &Record) -> bool {
    let mut at = 0;
    let mut most = 1;
    for f in &r.fields {
        let mut t = &f.ty;
        while t.kind == TKind::Aggregate {
            match t.pointee.as_deref() {
                Some(e) => t = e,
                None => return false,
            }
        }
        let align = t.size.max(1);
        if f.offset != u32::next_multiple_of(at, align) {
            return false;
        }
        most = most.max(align);
        at = f.offset + f.ty.size;
    }
    at.next_multiple_of(most) == r.size
}

/// A struct as C, with its members at their offsets whatever C would do
/// (packed, padded, aligned as the binary's).
fn record_text(n: &str, r: &Record, odd: &Renames) -> String {
    let kw = if r.union { "union" } else { "struct" };
    let name = match tag_split(n) {
        Some((_, rest)) => rest.to_string(),
        None => n.to_string(),
    };
    let mut s = format!("{kw} {} {{\n", sanitize(&name, odd));
    // (A union whose members don't all start at 0, one with an anonymous
    // struct's members flattened into it: one anonymous struct laid out
    // as a struct is, members that share bytes as an anonymous union.)
    let union_laid_out = r.union && r.fields.iter().any(|f| f.offset != 0);
    if r.union && !union_laid_out {
        for f in &r.fields {
            let _ = writeln!(s, "    {};", field_decl(f, odd));
        }
        if r.fields.is_empty() {
            let _ = writeln!(s, "    uint8_t _all[{}];", r.size.max(1));
        }
    } else if union_laid_out {
        let inner = Record {
            union: false,
            ..r.clone()
        };
        let body = struct_body(&inner, odd);
        s.push_str("    struct {\n");
        for l in body.lines() {
            let _ = writeln!(s, "    {l}");
        }
        s.push_str("    } __attribute__((packed));\n");
    } else {
        let mut body = struct_body(r, odd);
        // An array at the end, which may go on past the struct (Lua's
        // `TString`: `char contents[1]`): nothing after it, or C takes an
        // index to stop at its end. The alignment makes up the size. Change
        // 998, `KIRE_LAST_ARRAY_PADDED`.
        let align = r.align.clamp(1, 16).next_power_of_two();
        if let Some(f) = r.fields.last()
            && f.ty.kind == TKind::Aggregate
            && f.ty.pointee.is_some()
            && (f.offset + f.ty.size).next_multiple_of(align) == r.size
            && !crate::switches::on("KIRE_LAST_ARRAY_PADDED")
            && let Some(at) = body.trim_end().rfind('\n')
            && body[at + 1..].starts_with("    uint8_t _pad")
            && body[..at].ends_with("];")
        {
            body.truncate(at + 1);
        }
        s.push_str(&body);
    }
    // (Bit-fields laid out as GCC does on Linux, which the padding above
    // counts on: MinGW's compilers lay them out as MSVC does by default, a
    // whole `unsigned int` for three bits, and SQLite's `sqlite3` came out
    // 8 bytes longer.)
    let bits = !r.union && r.fields.iter().any(|f| f.bits.is_some());
    let _ = writeln!(
        s,
        "}} __attribute__((packed, aligned({}){}));",
        r.align.clamp(1, 16).next_power_of_two(),
        if bits { ", gcc_struct" } else { "" }
    );
    s
}

/// A struct's members as C, each at its offset: padding between them,
/// members that share bytes as an anonymous union (`overlapped_text`).
fn struct_body(r: &Record, odd: &Renames) -> String {
    if let Some(body) = overlapped_text(r, odd) {
        return body;
    }
    let mut fields: Vec<&super::ctypes::Field> = r.fields.iter().collect();
    fields.sort_by_key(|f| (f.offset, f.bits.map_or(0, |b| b.0)));
    let mut pad = 0;
    seq_text(&fields, 0, Some(r.size), "    ", &mut pad, odd)
}

/// Members one after another from byte `from` (to byte `to`, padded), each
/// at its offset: bit fields in the unit at theirs, a member that would
/// overlap the one before left out (`overlapped_text` keeps those).
fn seq_text(
    fields: &[&super::ctypes::Field],
    from: u32,
    to: Option<u32>,
    ind: &str,
    pad: &mut usize,
    odd: &Renames,
) -> String {
    let mut s = String::new();
    let mut at = from;
    let mut bit_at: Option<(u32, u32)> = None; // (unit offset, next bit)
    // (In a packed struct the bits follow each other whatever the type; a
    // field wider than an `int` needs a type that wide, or C refuses it.)
    let bit_type = |n: u32| {
        if n > 32 {
            "unsigned long long"
        } else {
            "unsigned int"
        }
    };
    // (Each unit's bits as one type as wide as they reach: `unsigned
    // char` for a byte's (MSVC gives an `unsigned int` bit field four
    // bytes, packed or not: UCRT's `__crt_lowio_handle_data`, whose
    // `unicode : 1` flags share a byte, was 0x40 bytes, not 0x38, and
    // x86's `__acrt_lowio_destroy_handle_array` stepped through its array
    // by the wrong size). Change 959, `KIRE_BIT_UNIT_TYPE_OFF`.)
    // (A field that starts in a byte the one before it ends in, by that
    // byte in a PDB: counted in the first one's unit. `live : 1` at the
    // last bit after `probe_len : 31`, SDL3's `SDL_HashItem`, was left out.
    // Change 988.)
    let mut own: Vec<super::ctypes::Field> = Vec::with_capacity(fields.len());
    let mut end = (0u32, 0u32); // (the unit, the bytes it reaches to)
    for f in fields {
        let mut f = (*f).clone();
        if let Some((bo, bits)) = f.bits {
            let start = f.offset * 8 + bo;
            if f.offset > end.0 && f.offset < end.1 && start + bits <= end.0 * 8 + 64 {
                f.bits = Some((start - end.0 * 8, bits));
                f.offset = end.0;
            } else if f.offset != end.0 {
                end = (f.offset, f.offset);
            }
            let (bo, bits) = f.bits.unwrap_or_default();
            end.1 = end.1.max(f.offset + (bo + bits).div_ceil(8));
        } else {
            end = (0, 0);
        }
        own.push(f);
    }
    // (A class only declared here, no unit of the program's with all of it,
    // as a member or base: its bytes, up to the next member. C takes no
    // member of a type it doesn't know. Change 1010,
    // `KIRE_DECLARED_MEMBER_KEPT`.)
    if !crate::switches::on("KIRE_DECLARED_MEMBER_KEPT") {
        for k in 0..own.len() {
            let f = &own[k];
            if f.bits.is_none()
                && f.ty.size == 0
                && f.ty.kind == TKind::Aggregate
                && f.ty.pointee.is_none()
                && !f.ty.text.contains(['[', '('])
                && let Some(next) = own[k + 1..].iter().map(|g| g.offset).find(|&o| o > f.offset).or(to)
                && next > f.offset
                && !own[k + 1..].iter().any(|g| g.offset == f.offset)
            {
                let n = next - f.offset;
                let byte = super::proto::base_type("uint8_t", 1);
                own[k].ty = CType {
                    text: format!("uint8_t[{n}]"),
                    size: n,
                    kind: TKind::Aggregate,
                    pointee: Some(Box::new(byte)),
                };
            }
        }
    }
    let fields = &own;
    // (Four bytes after a `float`: as one. As bytes, they put a struct
    // passed by value, `struct { float x; double y; }`, in an integer
    // register on x86-64, where its first eight bytes are floating point
    // and go in xmm0. Change 1003.)
    let padding = |at: u32, n: u32, pad: usize| {
        let after_float = n == 4
            && at % 8 == 4
            && at < 16
            && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF")
            && fields.iter().any(|f| {
                let t = if f.ty.kind == TKind::Aggregate { f.ty.pointee.as_deref().unwrap_or(&f.ty) } else { &f.ty };
                f.offset + f.ty.size == at && t.kind == TKind::Float && t.size == 4
            });
        if after_float { format!("float _pad{pad};") } else { format!("uint8_t _pad{pad}[{n}];") }
    };
    let mut reach: HashMap<u32, u32> = HashMap::default();
    for f in fields {
        if let Some((bo, bits)) = f.bits {
            let e = reach.entry(f.offset).or_insert(0);
            *e = (*e).max(bo + bits);
        }
    }
    let unit_type = |unit: u32, n: u32| -> &'static str {
        if crate::switches::on("KIRE_BIT_UNIT_TYPE_OFF") {
            return bit_type(n);
        }
        match reach.get(&unit).copied().unwrap_or(n) {
            0..=8 => "unsigned char",
            9..=16 => "unsigned short",
            _ => bit_type(n),
        }
    };
    for f in fields {
        if let Some((bo, bits)) = f.bits {
            // A bit field: in the unit at its offset.
            let unit = f.offset;
            let bit_type = |n: u32| unit_type(unit, n);
            match bit_at {
                Some((u, next)) if u == unit && bo >= next => {
                    if bo > next {
                        let _ = writeln!(s, "{ind}{} : {};", bit_type(bo - next), bo - next);
                    }
                }
                _ => {
                    if unit < at {
                        continue;
                    }
                    // (Packed, the next bits would go on in this byte:
                    // `unsigned char a : 5; unsigned char b : 4;`, `b` at
                    // the next one. Change 988.)
                    if let Some((u, next)) = bit_at
                        && !next.is_multiple_of(8)
                    {
                        let rest = next.next_multiple_of(8) - next;
                        let _ = writeln!(s, "{ind}{} : {rest};", unit_type(u, rest));
                    }
                    if unit > at {
                        let _ = writeln!(s, "{ind}uint8_t _pad{pad}[{}];", unit - at);
                        *pad += 1;
                    }
                    if bo > 0 {
                        let _ = writeln!(s, "{ind}{} : {bo};", bit_type(bo));
                    }
                }
            }
            let _ = writeln!(
                s,
                "{ind}{} {} : {bits};",
                bit_type(bits),
                field_name(&f.name)
            );
            bit_at = Some((unit, bo + bits));
            at = unit + (bo + bits).div_ceil(8);
            continue;
        }
        bit_at = None;
        if f.offset < at {
            continue;
        }
        if f.offset > at {
            let _ = writeln!(s, "{ind}{}", padding(at, f.offset - at, *pad));
            *pad += 1;
        }
        let _ = writeln!(s, "{ind}{};", field_decl(f, odd));
        at = f.offset + f.ty.size.max(if f.ty.size == 0 { 0 } else { 1 });
    }
    if let Some(to) = to
        && to > at
    {
        let _ = writeln!(s, "{ind}{}", padding(at, to - at, *pad));
        *pad += 1;
    }
    s
}

/// A struct's members where some share their bytes (a union with no name
/// inside it: `OVERLAPPED`'s `Offset` and `Pointer`, an anonymous union's
/// members flattened into the struct): those as an anonymous union of
/// anonymous structs, each laid out from the union's start. Overlap is
/// counted in bits, so bit fields side by side in one unit don't count.
/// None when none overlap.
fn overlapped_text(r: &Record, odd: &Renames) -> Option<String> {
    let mut fields: Vec<&super::ctypes::Field> = r.fields.iter().collect();
    fields.sort_by_key(|f| (f.offset, f.bits.map_or(0, |b| b.0)));
    let bit_start = |f: &super::ctypes::Field| f.offset * 8 + f.bits.map_or(0, |b| b.0);
    let bit_end = |f: &super::ctypes::Field| match f.bits {
        Some((bo, n)) => f.offset * 8 + bo + n.max(1),
        None => (f.offset + f.ty.size.max(1)) * 8,
    };
    // Runs of members whose bits overlap.
    let mut groups: Vec<Vec<&super::ctypes::Field>> = Vec::new();
    let mut group_end = 0u32;
    for f in fields {
        match groups.last_mut() {
            Some(g) if bit_start(f) < group_end => {
                g.push(f);
                group_end = group_end.max(bit_end(f));
            }
            _ => {
                groups.push(vec![f]);
                group_end = bit_end(f);
            }
        }
    }
    if groups.iter().all(|g| g.len() == 1) {
        return None;
    }
    let mut s = String::new();
    let mut at = 0u32;
    let mut pad = 0;
    let mut run: Vec<&super::ctypes::Field> = Vec::new();
    let flush =
        |run: &mut Vec<&super::ctypes::Field>, at: &mut u32, s: &mut String, pad: &mut usize| {
            if run.is_empty() {
                return;
            }
            s.push_str(&seq_text(run, *at, None, "    ", pad, odd));
            *at = run
                .iter()
                .map(|f| bit_end(f).div_ceil(8))
                .max()
                .unwrap_or(*at)
                .max(*at);
            run.clear();
        };
    for g in groups {
        if g.len() == 1 {
            // (Kept with its neighbours: bit fields in one unit.)
            run.push(g[0]);
            continue;
        }
        flush(&mut run, &mut at, &mut s, &mut pad);
        let start = g[0].offset;
        if start < at {
            // Shares a byte with the bit fields before it: left out of the
            // layout, but named, so nothing is dropped silently.
            let names: Vec<&str> = g.iter().map(|f| f.name.as_str()).collect();
            let _ = writeln!(
                s,
                "    /* at +{start:#x}, overlapping the bit fields before: {} */",
                names.join(", ")
            );
            continue;
        }
        if start > at {
            let _ = writeln!(s, "    uint8_t _pad{pad}[{}];", start - at);
            pad += 1;
        }
        let gend = g
            .iter()
            .map(|f| bit_end(f).div_ceil(8))
            .max()
            .unwrap_or(start);
        // Layers of members that don't overlap each other.
        let mut layers: Vec<Vec<&super::ctypes::Field>> = Vec::new();
        for f in g {
            match layers
                .iter_mut()
                .find(|l| l.last().is_some_and(|x| bit_end(x) <= bit_start(f)))
            {
                Some(l) => l.push(f),
                None => layers.push(vec![f]),
            }
        }
        s.push_str("    union {\n");
        for l in layers {
            let bits = l.iter().any(|f| f.bits.is_some());
            s.push_str("        struct {\n");
            s.push_str(&seq_text(&l, start, None, "            ", &mut pad, odd));
            let _ = writeln!(
                s,
                "        }} __attribute__((packed{}));",
                if bits { ", gcc_struct" } else { "" }
            );
        }
        s.push_str("    } __attribute__((packed));\n");
        at = gend;
    }
    flush(&mut run, &mut at, &mut s, &mut pad);
    if r.size > at {
        let _ = writeln!(s, "    uint8_t _pad{pad}[{}];", r.size - at);
    }
    Some(s)
}

/// A member's declaration. A struct or union with no name whose members
/// aren't known (`union {...}`): an integer of its size, as the decompiled
/// code uses it.
fn field_decl(f: &super::ctypes::Field, odd: &Renames) -> String {
    let name = field_name(&f.name);
    if f.ty.text.contains("{...}") {
        return match f.ty.size {
            1 | 2 | 4 | 8 => format!("uint{}_t {name}", f.ty.size * 8),
            s => format!("uint8_t {name}[{}]", s.max(1)),
        };
    }
    sanitize(&f.ty.declare(&name), odd)
}

fn field_name(n: &str) -> String {
    if n.is_empty() || n.starts_with('<') {
        "_anon".into()
    } else {
        ident(n)
    }
}

/// Helpers the decompiled code uses that C doesn't have (no system
/// header: its declarations would clash with the binary's own).
const HELPERS: &str = "typedef float __m128 __attribute__((vector_size(16), may_alias));\n\
typedef float __m256 __attribute__((vector_size(32), may_alias));\n\
typedef long long __v2di_ __attribute__((vector_size(16)));\n\
typedef int __v4si_ __attribute__((vector_size(16)));\n\
typedef double __v2df_ __attribute__((vector_size(16)));\n\
typedef short __v8hi_ __attribute__((vector_size(16)));\n\
typedef signed char __v16qi_ __attribute__((vector_size(16)));\n\
typedef unsigned long long __v2du_ __attribute__((vector_size(16)));\n\
typedef unsigned int __v4su_ __attribute__((vector_size(16)));\n\
typedef unsigned short __v8hu_ __attribute__((vector_size(16)));\n\
typedef unsigned char __v16qu_ __attribute__((vector_size(16)));\n\
static inline __m128 __vec_i64(int64_t x) { return (__m128)(__v2di_){x, 0}; }\n\
static inline __m128 __vec_i32(int32_t x) { return (__m128)(__v4si_){x, 0, 0, 0}; }\n\
static inline __m128 __vec_f64(double x) { return (__m128)(__v2df_){x, 0}; }\n\
static inline __m128 __vec_f32(float x) { return (__m128){x, 0, 0, 0}; }\n\
static inline __m128 __vec_u64x2(uint64_t lo, uint64_t hi) { return (__m128)(__v2du_){lo, hi}; }\n\
static inline __m128 __vec_ones(void) { return (__m128)(__v2du_){~0ull, ~0ull}; }\n\
static inline __m128 __vec_set_hi64(__m128 v, uint64_t hi) { __v2du_ u = (__v2du_)v; u[1] = hi; return (__m128)u; }\n\
static inline uint64_t __hi_u64(__m128 x) { return ((__v2du_)x)[1]; }\n\
static inline int64_t __lo_i64(__m128 x) { return ((__v2di_)x)[0]; }\n\
static inline int32_t __lo_i32(__m128 x) { return ((__v4si_)x)[0]; }\n\
static inline double __lo_f64(__m128 x) { return ((__v2df_)x)[0]; }\n\
static inline float __lo_f32(__m128 x) { return x[0]; }\n\
static inline uint64_t __f64_bits(double x) { uint64_t u; __builtin_memcpy(&u, &x, 8); return u; }\n\
static inline uint32_t __f32_bits(float x) { uint32_t u; __builtin_memcpy(&u, &x, 4); return u; }\n\
#if defined(__x86_64__) || defined(__i386__)\n\
__attribute__((target(\"sse\"))) static inline uint32_t __getmxcsr(void) { return __builtin_ia32_stmxcsr(); }\n\
__attribute__((target(\"sse\"))) static inline void __setmxcsr(uint32_t v) { __builtin_ia32_ldmxcsr(v); }\n\
static inline uint16_t __x87_getsw(void) { uint16_t v; __asm__ volatile(\"fnstsw %0\" : \"=m\"(v)); return v; }\n\
static inline uint16_t __x87_getcw(void) { uint16_t v; __asm__ volatile(\"fnstcw %0\" : \"=m\"(v)); return v; }\n\
static inline void __x87_setcw(uint16_t v) { __asm__ volatile(\"fldcw %0\" : : \"m\"(v)); }\n\
static inline void __x87_clex(void) { __asm__ volatile(\"fnclex\"); }\n\
static inline uint64_t __cpuid_ab(uint64_t l, uint64_t s) { uint32_t a, b, c, d; __asm__ volatile(\"cpuid\" : \"=a\"(a), \"=b\"(b), \"=c\"(c), \"=d\"(d) : \"a\"((uint32_t)l), \"c\"((uint32_t)s)); return (uint64_t)b << 32 | a; }\n\
static inline uint64_t __cpuid_cd(uint64_t l, uint64_t s) { uint32_t a, b, c, d; __asm__ volatile(\"cpuid\" : \"=a\"(a), \"=b\"(b), \"=c\"(c), \"=d\"(d) : \"a\"((uint32_t)l), \"c\"((uint32_t)s)); return (uint64_t)d << 32 | c; }\n\
static inline uint64_t __xgetbv(uint64_t c) { uint32_t a, d; __asm__ volatile(\"xgetbv\" : \"=a\"(a), \"=d\"(d) : \"c\"((uint32_t)c)); return (uint64_t)d << 32 | a; }\n\
#endif\n\
#if defined(__aarch64__) && __SIZEOF_LONG_DOUBLE__ == 16\n\
static inline int __quad_lt(long double a, long double b) { return a < b ? -1 : a <= b ? 0 : 1; }\n\
static inline int __quad_gt(long double a, long double b) { return a > b ? 1 : a >= b ? 0 : -1; }\n\
static inline long double __lo_ld(__m128 x) { long double v; __builtin_memcpy(&v, &x, 16); return v; }\n\
static inline __m128 __vec_ld(long double x) { __m128 v; __builtin_memcpy(&v, &x, 16); return v; }\n\
#endif\n\
#if defined(__aarch64__)\n\
static inline uint64_t __getfpcr(void) { uint64_t v; __asm__ volatile(\"mrs %0, fpcr\" : \"=r\"(v)); return v; }\n\
static inline uint64_t __getfpsr(void) { uint64_t v; __asm__ volatile(\"mrs %0, fpsr\" : \"=r\"(v)); return v; }\n\
static inline void __setfpcr(uint64_t v) { __asm__ volatile(\"msr fpcr, %0\" : : \"r\"(v)); }\n\
static inline void __setfpsr(uint64_t v) { __asm__ volatile(\"msr fpsr, %0\" : : \"r\"(v)); }\n\
#endif\n\
/* Rounding to a whole number as the processor does (x86's modes: 0 to */\n\
/* nearest even, 1 down, 2 up, 3 toward zero; -0.0, NaNs and big values */\n\
/* kept), in plain C: `frndint`, `roundsd`, AArch64's `frint*`. */\n\
static inline double __rnd_mode(double x, int m) { if (!(x > -4503599627370496.0 && x < 4503599627370496.0)) return x; double t = (double)(int64_t)x, d = x - t; if (m == 1) { if (t > x) t -= 1.0; } else if (m == 2) { if (t < x) t += 1.0; } else if (m == 0) { if (d > 0.5 || (d == 0.5 && ((int64_t)t & 1))) t += 1.0; else if (d < -0.5 || (d == -0.5 && ((int64_t)t & 1))) t -= 1.0; } return t == 0.0 ? x * 0.0 : t; }\n\
static inline double __rnd_away(double x) { if (!(x > -4503599627370496.0 && x < 4503599627370496.0)) return x; double t = (double)(int64_t)x, d = x - t; if (d >= 0.5) t += 1.0; else if (d <= -0.5) t -= 1.0; return t == 0.0 ? x * 0.0 : t; }\n\
static inline float __rnd_modef(float x, int m) { return (float)__rnd_mode(x, m); }\n\
static inline float __rnd_awayf(float x) { return (float)__rnd_away(x); }\n\
/* SSE4.2's `crc32`: CRC-32C (Castagnoli) of n bytes of v, bit by bit */\n\
static inline uint64_t __crc32c(uint64_t c, uint64_t v, int n) { uint32_t r = (uint32_t)c; for (int i = 0; i < 8 * n; i++) { r ^= (uint32_t)(v >> i & 1); r = (r >> 1) ^ (0x82f63b78u & (0u - (r & 1))); } return r; }\n\
/* AArch64's `crc32x` and its like: zlib's CRC-32, the same way */\n\
static inline uint64_t __crc32(uint64_t c, uint64_t v, int n) { uint32_t r = (uint32_t)c; for (int i = 0; i < 8 * n; i++) { r ^= (uint32_t)(v >> i & 1); r = (r >> 1) ^ (0xedb88320u & (0u - (r & 1))); } return r; }\n\
static inline int __fpcr_rmode(uint64_t c) { int r = (int)(c >> 22) & 3; return r == 1 ? 2 : r == 2 ? 1 : r; }\n\
#define __rnd_x87(x) __rnd_mode((x), (__x87_getcw() >> 10) & 3)\n\
#define __rnd_sse(x) __rnd_mode((x), (int)(__getmxcsr() >> 13) & 3)\n\
#define __rnd_ssef(x) __rnd_modef((x), (int)(__getmxcsr() >> 13) & 3)\n\
#define __rnd_fpcr(x) __rnd_mode((x), __fpcr_rmode(__getfpcr()))\n\
#define __rnd_fpcrf(x) __rnd_modef((x), __fpcr_rmode(__getfpcr()))\n\
/* A fused multiply-add as FMA does it (rounded once), in plain C: the */\n\
/* product exact as two doubles (Veltkamp, Dekker), the sum exact, the */\n\
/* last addition rounded to odd (Boldo, Melquiond); a*b+c beyond 1e299 or */\n\
/* with a product below 2^-960. */\n\
static inline double __ro_add(double x, double y) { double s = x + y, bb = s - x, e = (x - (s - bb)) + (y - bb); if (e != 0.0) { union { double d; uint64_t u; } v; v.d = s; if (!(v.u & 1)) { if ((e > 0.0) == (s > 0.0)) v.u++; else v.u--; } s = v.d; } return s; }\n\
static inline double __fused_madd(double a, double b, double c) { double p = a * b; double ap = a < 0 ? -a : a, bp = b < 0 ? -b : b, pp = p < 0 ? -p : p, cp = c < 0 ? -c : c; if (!(ap < 1e299 && bp < 1e299 && pp < 1e306 && cp < 1e306) || pp < 1.0e-289 || ap == 0.0 || bp == 0.0) { if (cp > 1.7976931348623157e308 && ap <= 1.7976931348623157e308 && bp <= 1.7976931348623157e308) return c; return p + c; } double t = 134217729.0 * a, ah = t - (t - a), al = a - ah; t = 134217729.0 * b; double bh = t - (t - b), bl = b - bh; double pl = ((ah * bh - p) + ah * bl + al * bh) + al * bl; double uh = c + p, bb = uh - c, ul = (c - (uh - bb)) + (p - bb); return uh + __ro_add(ul, pl); }\n\
#if defined(__GNUC__) && defined(__SSE__)\n\
typedef float __ss4 __attribute__((vector_size(16)));\n\
static inline float __rsqrtss(float x) { __ss4 v = { x, 0, 0, 0 }; v = __builtin_ia32_rsqrtss(v); return v[0]; }\n\
static inline float __rcpss(float x) { __ss4 v = { x, 0, 0, 0 }; v = __builtin_ia32_rcpss(v); return v[0]; }\n\
#else\n\
static inline float __rsqrtss(float x) { extern double sqrt(double); return (float)(1.0 / sqrt((double)x)); }\n\
static inline float __rcpss(float x) { return 1.0f / x; }\n\
#endif\n\
#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))\n\
#define __fused_madd(a, b, c) __builtin_fma((a), (b), (c))\n\
#define __fused_maddf(a, b, c) __builtin_fmaf((a), (b), (c))\n\
#else\n\
static inline float __fused_maddf(float a, float b, float c) { return (float)__ro_add((double)a * (double)b, (double)c); }\n\
#endif\n\
#if defined(_MSC_VER) && !defined(__clang__)\n\
#include <stdarg.h>\n\
#ifndef __builtin_va_list\n\
typedef va_list __builtin_va_list;\n\
#endif\n\
#else\n\
#define va_start(args, last) __builtin_va_start(*(__builtin_va_list*)&(args), last)\n\
#endif\n\
typedef struct { uint64_t lo, hi; } __pair128;\n\
static inline __pair128 __pair128_make(uint64_t lo, uint64_t hi) { __pair128 p; p.lo = lo; p.hi = hi; return p; }\n\
static inline __pair128 __pair128_id(__pair128 p) { return p; }\n\
static inline __pair128 __pair128_int(uint64_t x) { __pair128 p; p.lo = x; p.hi = 0; return p; }\n\
#define __pair128_of(x) _Generic((x), __pair128: __pair128_id, default: __pair128_int)(x)\n\
/* Flags the decompiler couldn't turn into a comparison: x86's, as bits */\n\
/* (1 CF, 2 ZF, 4 SF, 8 OF, 16 PF), from the operation, its operands or */\n\
/* result, and its width. */\n\
static inline uint32_t __flags(int k, uint64_t a, uint64_t b, int w) {\n\
    uint64_t m = w >= 8 ? ~0ull : (1ull << (8 * w)) - 1, sb = 1ull << (8 * w - 1), r = 0, x;\n\
    uint32_t f = 0;\n\
    a &= m; b &= m;\n\
    switch (k) {\n\
    case 0: r = (a - b) & m; f = (a < b) | (((a ^ b) & (a ^ r) & sb) ? 8 : 0); break;\n\
    case 1: r = a & b; break;\n\
    case 3: x = (a + b) & m; r = a; f = (x < b) | (((x ^ b) & (x ^ r) & sb) ? 8 : 0); break;\n\
    case 4: x = (a - b) & m; r = a; f = (r < b) | ((~(x ^ b) & (x ^ r) & sb) ? 8 : 0); break;\n\
    case 7: return (a >> (b & (8 * w - 1))) & 1;\n\
    case 8: { int64_t p; int64_t sa = w >= 8 ? (int64_t)a : (int64_t)(a << (64 - 8 * w)) >> (64 - 8 * w);\n\
              int64_t sb2 = w >= 8 ? (int64_t)b : (int64_t)(b << (64 - 8 * w)) >> (64 - 8 * w);\n\
              int o = __builtin_mul_overflow(sa, sb2, &p) || (w < 8 && (p < -(int64_t)sb || p >= (int64_t)sb));\n\
              return o ? 9 : 0; }\n\
    case 9: { uint64_t p; int o = __builtin_mul_overflow(a, b, &p) || (w < 8 && p > m); return o ? 9 : 0; }\n\
    case 10: return (uint32_t)a;\n\
    case 11: x = (a - b - 1) & m; r = a; f = (r <= b) | ((~(x ^ b) & (x ^ r) & sb) ? 8 : 0); break;\n\
    case 12: x = (a + b + 1) & m; r = a; f = (x <= b) | (((x ^ b) & (x ^ r) & sb) ? 8 : 0); break;\n\
    case 13: r = a; f = b & 1; break;\n\
    case 2: { double x, y; if (w == 4) { float p, q; uint32_t pa = (uint32_t)a, qb = (uint32_t)b; __builtin_memcpy(&p, &pa, 4); __builtin_memcpy(&q, &qb, 4); x = p; y = q; } else { __builtin_memcpy(&x, &a, 8); __builtin_memcpy(&y, &b, 8); } if (x != x || y != y) return 1 | 2 | 16; return (x < y) | (x == y ? 2 : 0); }\n\
    default: r = a; break;\n\
    }\n\
    if (r == 0) f |= 2;\n\
    if (r & sb) f |= 4;\n\
    x = r & 0xff;\n\
    if (!((0x6996u >> ((x ^ (x >> 4)) & 0xf)) & 1)) f |= 16;\n\
    return f;\n\
}\n\
static inline int __cc_o(uint32_t f) { return (f & 8) != 0; }\n\
static inline int __cc_no(uint32_t f) { return (f & 8) == 0; }\n\
static inline int __cc_b(uint32_t f) { return (f & 1) != 0; }\n\
static inline int __cc_ae(uint32_t f) { return (f & 1) == 0; }\n\
static inline int __cc_e(uint32_t f) { return (f & 2) != 0; }\n\
static inline int __cc_ne(uint32_t f) { return (f & 2) == 0; }\n\
static inline int __cc_be(uint32_t f) { return (f & 3) != 0; }\n\
static inline int __cc_a(uint32_t f) { return (f & 3) == 0; }\n\
static inline int __cc_s(uint32_t f) { return (f & 4) != 0; }\n\
static inline int __cc_ns(uint32_t f) { return (f & 4) == 0; }\n\
static inline int __cc_p(uint32_t f) { return (f & 16) != 0; }\n\
static inline int __cc_np(uint32_t f) { return (f & 16) == 0; }\n\
static inline int __cc_l(uint32_t f) { return !(f & 4) != !(f & 8); }\n\
static inline int __cc_ge(uint32_t f) { return !(f & 4) == !(f & 8); }\n\
static inline int __cc_le(uint32_t f) { return (f & 2) || !(f & 4) != !(f & 8); }\n\
static inline int __cc_g(uint32_t f) { return !(f & 2) && !(f & 4) == !(f & 8); }\n\
/* ARM's and MIPS's bit and byte reversals and counts */\n\
static inline uint32_t __rev16(uint32_t x) { return (x >> 8 & 0x00ff00ffu) | (x & 0x00ff00ffu) << 8; }\n\
static inline uint64_t __rev16_64(uint64_t x) { return (x >> 8 & 0x00ff00ff00ff00ffull) | (x & 0x00ff00ff00ff00ffull) << 8; }\n\
static inline uint64_t __rev32_64(uint64_t x) { return (uint64_t)__builtin_bswap32((uint32_t)(x >> 32)) << 32 | __builtin_bswap32((uint32_t)x); }\n\
static inline int32_t __revsh(uint32_t x) { return (int16_t)((x & 0xff) << 8 | (x >> 8 & 0xff)); }\n\
static inline uint32_t __rbit(uint32_t x) { x = (x >> 1 & 0x55555555u) | (x & 0x55555555u) << 1; x = (x >> 2 & 0x33333333u) | (x & 0x33333333u) << 2; x = (x >> 4 & 0x0f0f0f0fu) | (x & 0x0f0f0f0fu) << 4; return __builtin_bswap32(x); }\n\
static inline uint64_t __rbit64(uint64_t x) { return (uint64_t)__rbit((uint32_t)x) << 32 | __rbit((uint32_t)(x >> 32)); }\n\
static inline uint32_t __clz(uint32_t x) { return x ? __builtin_clz(x) : 32; }\n\
static inline uint64_t __clz64(uint64_t x) { return x ? __builtin_clzll(x) : 64; }\n\
static inline uint32_t __ctz(uint32_t x) { return x ? __builtin_ctz(x) : 32; }\n\
static inline uint64_t __ctz64(uint64_t x) { return x ? __builtin_ctzll(x) : 64; }\n\
static inline uint32_t __clo(uint32_t x) { return __clz(~x); }\n\
static inline uint32_t __wsbh(uint32_t x) { return __rev16(x); }\n\
static inline uint64_t __orc_b(uint64_t x) { uint64_t r = 0; for (int i = 0; i < 64; i += 8) if ((x >> i) & 0xff) r |= 0xffull << i; return r; }\n\
static inline float __fsgnjx_s(float a, float b) { uint32_t ua, ub; __builtin_memcpy(&ua, &a, 4); __builtin_memcpy(&ub, &b, 4); ua ^= ub & 0x80000000u; __builtin_memcpy(&a, &ua, 4); return a; }\n\
static inline double __fsgnjx_d(double a, double b) { uint64_t ua, ub; __builtin_memcpy(&ua, &a, 8); __builtin_memcpy(&ub, &b, 8); ua ^= ub & 0x8000000000000000ull; __builtin_memcpy(&a, &ua, 8); return a; }\n\
static inline uint32_t __fclass_s(float a) { uint32_t u; __builtin_memcpy(&u, &a, 4); uint32_t s = u >> 31, e = (u >> 23) & 0xff, m = u & 0x7fffffu; if (e == 0xff) return m ? ((m & 0x400000u) ? 512u : 256u) : (s ? 1u : 128u); if (e == 0) return m ? (s ? 4u : 32u) : (s ? 8u : 16u); return s ? 2u : 64u; }\n\
static inline uint32_t __fclass_d(double a) { uint64_t u; __builtin_memcpy(&u, &a, 8); uint64_t s = u >> 63, e = (u >> 52) & 0x7ff, m = u & 0xfffffffffffffull; if (e == 0x7ff) return m ? ((m & 0x8000000000000ull) ? 512u : 256u) : (s ? 1u : 128u); if (e == 0) return m ? (s ? 4u : 32u) : (s ? 8u : 16u); return s ? 2u : 64u; }\n\
static inline uint64_t __rol(uint64_t x, int n) { return x << (n & 63) | x >> (-n & 63); }\n\
static inline uint64_t __ror(uint64_t x, int n) { return x >> (n & 63) | x << (-n & 63); }\n\
static inline uint32_t __rol32(uint32_t x, int n) { return x << (n & 31) | x >> (-n & 31); }\n\
static inline uint32_t __ror32(uint32_t x, int n) { return x >> (n & 31) | x << (-n & 31); }\n\
static inline uint16_t __rol16(uint16_t x, int n) { return (uint16_t)(x << (n & 15) | x >> (-n & 15)); }\n\
static inline uint16_t __ror16(uint16_t x, int n) { return (uint16_t)(x >> (n & 15) | x << (-n & 15)); }\n\
static inline uint8_t __rol8(uint8_t x, int n) { return (uint8_t)(x << (n & 7) | x >> (-n & 7)); }\n\
static inline uint8_t __ror8(uint8_t x, int n) { return (uint8_t)(x >> (n & 7) | x << (-n & 7)); }\n\
/* A product without carries (RISC-V's `clmul`), its bits from 0, 63 and 64 up */\n\
static inline uint64_t __clmul(uint64_t a, uint64_t b) { uint64_t r = 0; for (; b; b >>= 1, a <<= 1) if (b & 1) r ^= a; return r; }\n\
static inline uint64_t __clmulr(uint64_t a, uint64_t b) { uint64_t r = 0; for (int i = 0; i < 64; i++) if (b >> i & 1) r ^= a >> (63 - i); return r; }\n\
static inline uint64_t __clmulh(uint64_t a, uint64_t b) { return __clmulr(a, b) >> 1; }\n\
/* 32-bit MSVC's `__ultod3` and `__dtoul3`: unsigned 64-bit <-> double */\n\
static inline double __u64_to_double(uint64_t x) { return (double)x; }\n\
static inline uint64_t __double_to_u64(double x) { return x > -1.0 && x < 18446744073709551616.0 ? (uint64_t)x : ~(uint64_t)0; }\n\
#ifdef __SIZEOF_INT128__\n\
static inline uint64_t __umulh(uint64_t a, uint64_t b) { return (unsigned __int128)a * b >> 64; }\n\
static inline int64_t __mulh(int64_t a, int64_t b) { return (__int128)a * b >> 64; }\n\
static inline int64_t __mulhsu(int64_t a, uint64_t b) { return (int64_t)((unsigned __int128)(__int128)a * (unsigned __int128)b >> 64); }\n\
#elif !(defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64)))\n\
/* without __int128 (32-bit targets): by 32-bit halves (change 683) */\n\
static inline uint64_t __umulh(uint64_t a, uint64_t b) { uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32; uint64_t ll = al * bl, lh = al * bh, hl = ah * bl; uint64_t mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl; return ah * bh + (lh >> 32) + (hl >> 32) + (mid >> 32); }\n\
static inline int64_t __mulh(int64_t a, int64_t b) { uint64_t h = __umulh((uint64_t)a, (uint64_t)b); if (a < 0) h -= (uint64_t)b; if (b < 0) h -= (uint64_t)a; return (int64_t)h; }\n\
static inline int64_t __mulhsu(int64_t a, uint64_t b) { uint64_t h = __umulh((uint64_t)a, b); if (a < 0) h -= b; return (int64_t)h; }\n\
#endif\n\
/* (a negative int is 32 bits here, not 64 with its sign: change 1008) */\n\
#define __bsr(x) ((int64_t)(sizeof(x) <= 4 ? 31 - __builtin_clz((uint32_t)(x)) : 63 - __builtin_clzll((uint64_t)(x))))\n\
static inline void __stos1(void* d, uint8_t v, uint64_t n) { __builtin_memset(d, v, n); }\n\
static inline void __stos2(void* d, uint16_t v, uint64_t n) { uint16_t* p = (uint16_t*)d; while (n--) *p++ = v; }\n\
static inline void __stos4(void* d, uint32_t v, uint64_t n) { uint32_t* p = (uint32_t*)d; while (n--) *p++ = v; }\n\
static inline void __stos8(void* d, uint64_t v, uint64_t n) { uint64_t* p = (uint64_t*)d; while (n--) *p++ = v; }\n\
static inline void __movs1(void* d, void* s, uint64_t n) { __builtin_memcpy(d, s, n); }\n\
/* repne scas / repe scas: how many elements it compared (to the one equal, */\n\
/* or not, to v, or all n). */\n\
static inline uint64_t __repne_scas1(const void* d, uint8_t v, uint64_t n) { const uint8_t* p = (const uint8_t*)d; uint64_t k = 0; while (k < n) { if (p[k++] == v) break; } return k; }\n\
static inline uint64_t __repe_scas1(const void* d, uint8_t v, uint64_t n) { const uint8_t* p = (const uint8_t*)d; uint64_t k = 0; while (k < n) { if (p[k++] != v) break; } return k; }\n\
static inline void __movs2(void* d, void* s, uint64_t n) { __builtin_memcpy(d, s, 2 * n); }\n\
static inline void __movs4(void* d, void* s, uint64_t n) { __builtin_memcpy(d, s, 4 * n); }\n\
static inline void __movs8(void* d, void* s, uint64_t n) { __builtin_memcpy(d, s, 8 * n); }\n\
#if defined(__x86_64__)\n\
static inline uint64_t __readfsqword(uint64_t o) { uint64_t v; __asm__ volatile(\"movq %%fs:(%1), %0\" : \"=r\"(v) : \"r\"(o)); return v; }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline uint32_t __readfsdword(uint64_t o) { uint32_t v; __asm__ volatile(\"movl %%fs:(%1), %0\" : \"=r\"(v) : \"r\"(o)); return v; }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline uint16_t __readfsword(uint64_t o) { uint16_t v; __asm__ volatile(\"movw %%fs:(%1), %0\" : \"=r\"(v) : \"r\"(o)); return v; }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline uint8_t __readfsbyte(uint64_t o) { uint8_t v; __asm__ volatile(\"movb %%fs:(%1), %0\" : \"=q\"(v) : \"r\"(o)); return v; }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline void __writefsqword(uint64_t o, uint64_t v) { __asm__ volatile(\"movq %0, %%fs:(%1)\" : : \"r\"(v), \"r\"(o) : \"memory\"); }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline void __writefsdword(uint64_t o, uint32_t v) { __asm__ volatile(\"movl %0, %%fs:(%1)\" : : \"r\"(v), \"r\"(o) : \"memory\"); }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline void __writefsword(uint64_t o, uint16_t v) { __asm__ volatile(\"movw %0, %%fs:(%1)\" : : \"r\"(v), \"r\"(o) : \"memory\"); }\n\
#endif\n\
#if defined(__x86_64__)\n\
static inline void __writefsbyte(uint64_t o, uint8_t v) { __asm__ volatile(\"movb %0, %%fs:(%1)\" : : \"q\"(v), \"r\"(o) : \"memory\"); }\n\
#endif\n\
#define __isunordered(a, b) __builtin_isunordered(a, b)\n\
#define __halt() __builtin_trap()\n\
#define __bits_(T, x) ({ __auto_type __v = (x); T __r; __builtin_memset(&__r, 0, sizeof __r); __builtin_memcpy(&__r, &__v, sizeof __v < sizeof __r ? sizeof __v : sizeof __r); __r; })\n\
#define __bits_int64_t(x) __bits_(int64_t, x)\n\
#define __bits_int32_t(x) __bits_(int32_t, x)\n\
#define __bits_int16_t(x) __bits_(int16_t, x)\n\
#define __bits_int8_t(x) __bits_(int8_t, x)\n\
#define __bits_double(x) __bits_(double, x)\n\
#define __bits_float(x) __bits_(float, x)\n\
#define __as_vec(x) __bits_(__m128, x)\n";

/// SSE2 intrinsics the decompiled code uses, as GNU C vector operations
/// (no header: `<emmintrin.h>` brings `<stdlib.h>`); each defined only
/// where a unit uses it. Arguments of any type are taken as their bits
/// (`__as_vec`: a pointer or a number in the low lane).
const SSE: &[(&str, &str)] = &[
    (
        "_mm_or_si128",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) | (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_or_ps",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) | (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_or_pd",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) | (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_and_si128",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_and_ps",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_and_pd",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_xor_si128",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) ^ (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_xor_ps",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) ^ (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_xor_pd",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) ^ (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_andnot_si128",
        "(a, b) ((__m128)(~(__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_andnot_ps",
        "(a, b) ((__m128)(~(__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_andnot_pd",
        "(a, b) ((__m128)(~(__v2di_)__as_vec(a) & (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_add_epi64",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) + (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_sub_epi64",
        "(a, b) ((__m128)((__v2di_)__as_vec(a) - (__v2di_)__as_vec(b)))",
    ),
    (
        "_mm_slli_epi64",
        "(a, n) ((__m128)((__v2di_)__as_vec(a) << (n)))",
    ),
    (
        "_mm_srli_epi64",
        "(a, n) ((__m128)((__v2du_)__as_vec(a) >> (n)))",
    ),
    (
        "_mm_unpacklo_epi64",
        "(a, b) ({ __v2di_ __x = (__v2di_)__as_vec(a), __y = (__v2di_)__as_vec(b); (__m128)(__v2di_){__x[0], __y[0]}; })",
    ),
    (
        "_mm_unpackhi_epi64",
        "(a, b) ({ __v2di_ __x = (__v2di_)__as_vec(a), __y = (__v2di_)__as_vec(b); (__m128)(__v2di_){__x[1], __y[1]}; })",
    ),
    (
        "_mm_add_epi32",
        "(a, b) ((__m128)((__v4si_)__as_vec(a) + (__v4si_)__as_vec(b)))",
    ),
    (
        "_mm_sub_epi32",
        "(a, b) ((__m128)((__v4si_)__as_vec(a) - (__v4si_)__as_vec(b)))",
    ),
    (
        "_mm_cmpeq_epi32",
        "(a, b) ((__m128)((__v4si_)__as_vec(a) == (__v4si_)__as_vec(b)))",
    ),
    (
        "_mm_cmpgt_epi32",
        "(a, b) ((__m128)((__v4si_)__as_vec(a) > (__v4si_)__as_vec(b)))",
    ),
    (
        "_mm_cmplt_epi32",
        "(a, b) ((__m128)((__v4si_)__as_vec(a) < (__v4si_)__as_vec(b)))",
    ),
    (
        "_mm_slli_epi32",
        "(a, n) ((__m128)((__v4si_)__as_vec(a) << (n)))",
    ),
    (
        "_mm_srli_epi32",
        "(a, n) ((__m128)((__v4su_)__as_vec(a) >> (n)))",
    ),
    (
        "_mm_srai_epi32",
        "(a, n) ((__m128)((__v4si_)__as_vec(a) >> (n)))",
    ),
    (
        "_mm_unpacklo_epi32",
        "(a, b) ({ __v4si_ __x = (__v4si_)__as_vec(a), __y = (__v4si_)__as_vec(b); (__m128)(__v4si_){__x[0], __y[0], __x[1], __y[1]}; })",
    ),
    (
        "_mm_unpackhi_epi32",
        "(a, b) ({ __v4si_ __x = (__v4si_)__as_vec(a), __y = (__v4si_)__as_vec(b); (__m128)(__v4si_){__x[2], __y[2], __x[3], __y[3]}; })",
    ),
    (
        "_mm_add_epi16",
        "(a, b) ((__m128)((__v8hi_)__as_vec(a) + (__v8hi_)__as_vec(b)))",
    ),
    (
        "_mm_sub_epi16",
        "(a, b) ((__m128)((__v8hi_)__as_vec(a) - (__v8hi_)__as_vec(b)))",
    ),
    (
        "_mm_cmpeq_epi16",
        "(a, b) ((__m128)((__v8hi_)__as_vec(a) == (__v8hi_)__as_vec(b)))",
    ),
    (
        "_mm_cmpgt_epi16",
        "(a, b) ((__m128)((__v8hi_)__as_vec(a) > (__v8hi_)__as_vec(b)))",
    ),
    (
        "_mm_cmplt_epi16",
        "(a, b) ((__m128)((__v8hi_)__as_vec(a) < (__v8hi_)__as_vec(b)))",
    ),
    (
        "_mm_slli_epi16",
        "(a, n) ((__m128)((__v8hi_)__as_vec(a) << (n)))",
    ),
    (
        "_mm_srli_epi16",
        "(a, n) ((__m128)((__v8hu_)__as_vec(a) >> (n)))",
    ),
    (
        "_mm_srai_epi16",
        "(a, n) ((__m128)((__v8hi_)__as_vec(a) >> (n)))",
    ),
    (
        "_mm_unpacklo_epi16",
        "(a, b) ({ __v8hi_ __x = (__v8hi_)__as_vec(a), __y = (__v8hi_)__as_vec(b); (__m128)(__v8hi_){__x[0], __y[0], __x[1], __y[1], __x[2], __y[2], __x[3], __y[3]}; })",
    ),
    (
        "_mm_unpackhi_epi16",
        "(a, b) ({ __v8hi_ __x = (__v8hi_)__as_vec(a), __y = (__v8hi_)__as_vec(b); (__m128)(__v8hi_){__x[4], __y[4], __x[5], __y[5], __x[6], __y[6], __x[7], __y[7]}; })",
    ),
    (
        "_mm_add_epi8",
        "(a, b) ((__m128)((__v16qi_)__as_vec(a) + (__v16qi_)__as_vec(b)))",
    ),
    (
        "_mm_sub_epi8",
        "(a, b) ((__m128)((__v16qi_)__as_vec(a) - (__v16qi_)__as_vec(b)))",
    ),
    (
        "_mm_cmpeq_epi8",
        "(a, b) ((__m128)((__v16qi_)__as_vec(a) == (__v16qi_)__as_vec(b)))",
    ),
    (
        "_mm_cmpgt_epi8",
        "(a, b) ((__m128)((__v16qi_)__as_vec(a) > (__v16qi_)__as_vec(b)))",
    ),
    (
        "_mm_cmplt_epi8",
        "(a, b) ((__m128)((__v16qi_)__as_vec(a) < (__v16qi_)__as_vec(b)))",
    ),
    (
        "_mm_unpacklo_epi8",
        "(a, b) ({ __v16qi_ __x = (__v16qi_)__as_vec(a), __y = (__v16qi_)__as_vec(b); (__m128)(__v16qi_){__x[0], __y[0], __x[1], __y[1], __x[2], __y[2], __x[3], __y[3], __x[4], __y[4], __x[5], __y[5], __x[6], __y[6], __x[7], __y[7]}; })",
    ),
    (
        "_mm_unpackhi_epi8",
        "(a, b) ({ __v16qi_ __x = (__v16qi_)__as_vec(a), __y = (__v16qi_)__as_vec(b); (__m128)(__v16qi_){__x[8], __y[8], __x[9], __y[9], __x[10], __y[10], __x[11], __y[11], __x[12], __y[12], __x[13], __y[13], __x[14], __y[14], __x[15], __y[15]}; })",
    ),
    ("_mm_unpacklo_pd", "(a, b) _mm_unpacklo_epi64(a, b)"),
    ("_mm_unpacklo_ps", "(a, b) _mm_unpacklo_epi32(a, b)"),
    ("_mm_unpackhi_pd", "(a, b) _mm_unpackhi_epi64(a, b)"),
    ("_mm_unpackhi_ps", "(a, b) _mm_unpackhi_epi32(a, b)"),
    (
        "_mm_shuffle_epi32",
        "(a, i) ({ __v4si_ __x = (__v4si_)__as_vec(a); (__m128)(__v4si_){__x[(i) & 3], __x[(i) >> 2 & 3], __x[(i) >> 4 & 3], __x[(i) >> 6 & 3]}; })",
    ),
    (
        "_mm_shufflelo_epi16",
        "(a, i) ({ __v8hi_ __x = (__v8hi_)__as_vec(a); (__m128)(__v8hi_){__x[(i) & 3], __x[(i) >> 2 & 3], __x[(i) >> 4 & 3], __x[(i) >> 6 & 3], __x[4], __x[5], __x[6], __x[7]}; })",
    ),
    (
        "_mm_shufflehi_epi16",
        "(a, i) ({ __v8hi_ __x = (__v8hi_)__as_vec(a); (__m128)(__v8hi_){__x[0], __x[1], __x[2], __x[3], __x[4 + ((i) & 3)], __x[4 + ((i) >> 2 & 3)], __x[4 + ((i) >> 4 & 3)], __x[4 + ((i) >> 6 & 3)]}; })",
    ),
    (
        "_mm_packs_epi32",
        "(a, b) ({ __v4si_ __x = (__v4si_)__as_vec(a), __y = (__v4si_)__as_vec(b); __v8hi_ __r; for (int __i = 0; __i < 4; __i++) { __r[__i] = __x[__i] > 32767 ? 32767 : __x[__i] < -32768 ? -32768 : __x[__i]; __r[__i + 4] = __y[__i] > 32767 ? 32767 : __y[__i] < -32768 ? -32768 : __y[__i]; } (__m128)__r; })",
    ),
    (
        "_mm_packs_epi16",
        "(a, b) ({ __v8hi_ __x = (__v8hi_)__as_vec(a), __y = (__v8hi_)__as_vec(b); __v16qi_ __r; for (int __i = 0; __i < 8; __i++) { __r[__i] = __x[__i] > 127 ? 127 : __x[__i] < -128 ? -128 : __x[__i]; __r[__i + 8] = __y[__i] > 127 ? 127 : __y[__i] < -128 ? -128 : __y[__i]; } (__m128)__r; })",
    ),
    (
        "_mm_packus_epi16",
        "(a, b) ({ __v8hi_ __x = (__v8hi_)__as_vec(a), __y = (__v8hi_)__as_vec(b); __v16qu_ __r; for (int __i = 0; __i < 8; __i++) { __r[__i] = __x[__i] > 255 ? 255 : __x[__i] < 0 ? 0 : __x[__i]; __r[__i + 8] = __y[__i] > 255 ? 255 : __y[__i] < 0 ? 0 : __y[__i]; } (__m128)__r; })",
    ),
    (
        "_mm_packus_epi32",
        "(a, b) ({ __v4si_ __x = (__v4si_)__as_vec(a), __y = (__v4si_)__as_vec(b); __v8hu_ __r; for (int __i = 0; __i < 4; __i++) { __r[__i] = __x[__i] > 65535 ? 65535 : __x[__i] < 0 ? 0 : __x[__i]; __r[__i + 4] = __y[__i] > 65535 ? 65535 : __y[__i] < 0 ? 0 : __y[__i]; } (__m128)__r; })",
    ),
    (
        "_mm_subs_epu8",
        "(a, b) ({ __v16qu_ __x = (__v16qu_)__as_vec(a), __y = (__v16qu_)__as_vec(b); (__m128)((__x - __y) & (__v16qu_)(__x > __y)); })",
    ),
    (
        "_mm_adds_epu8",
        "(a, b) ({ __v16qu_ __x = (__v16qu_)__as_vec(a), __y = (__v16qu_)__as_vec(b), __r = __x + __y; (__m128)(__r | (__v16qu_)(__r < __x)); })",
    ),
    (
        "_mm_subs_epu16",
        "(a, b) ({ __v8hu_ __x = (__v8hu_)__as_vec(a), __y = (__v8hu_)__as_vec(b); (__m128)((__x - __y) & (__v8hu_)(__x > __y)); })",
    ),
    (
        "_mm_adds_epu16",
        "(a, b) ({ __v8hu_ __x = (__v8hu_)__as_vec(a), __y = (__v8hu_)__as_vec(b), __r = __x + __y; (__m128)(__r | (__v8hu_)(__r < __x)); })",
    ),
    (
        "_mm_add_ps",
        "(a, b) ((__m128)((__m128)__as_vec(a) + (__m128)__as_vec(b)))",
    ),
    (
        "_mm_sub_ps",
        "(a, b) ((__m128)((__m128)__as_vec(a) - (__m128)__as_vec(b)))",
    ),
    (
        "_mm_mul_ps",
        "(a, b) ((__m128)((__m128)__as_vec(a) * (__m128)__as_vec(b)))",
    ),
    (
        "_mm_div_ps",
        "(a, b) ((__m128)((__m128)__as_vec(a) / (__m128)__as_vec(b)))",
    ),
    (
        "_mm_add_pd",
        "(a, b) ((__m128)((__v2df_)__as_vec(a) + (__v2df_)__as_vec(b)))",
    ),
    (
        "_mm_sub_pd",
        "(a, b) ((__m128)((__v2df_)__as_vec(a) - (__v2df_)__as_vec(b)))",
    ),
    (
        "_mm_mul_pd",
        "(a, b) ((__m128)((__v2df_)__as_vec(a) * (__v2df_)__as_vec(b)))",
    ),
    (
        "_mm_div_pd",
        "(a, b) ((__m128)((__v2df_)__as_vec(a) / (__v2df_)__as_vec(b)))",
    ),
    (
        "_mm_broadcastb_epi8",
        "(a) ({ signed char _b = ((__v16qi_)__as_vec(a))[0]; (__m128)(__v16qi_){_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b,_b}; })",
    ),
    (
        "_mm_broadcastw_epi16",
        "(a) ({ short _w = ((__v8hi_)__as_vec(a))[0]; (__m128)(__v8hi_){_w,_w,_w,_w,_w,_w,_w,_w}; })",
    ),
    (
        "_mm_broadcastd_epi32",
        "(a) ({ int _d = ((__v4si_)__as_vec(a))[0]; (__m128)(__v4si_){_d,_d,_d,_d}; })",
    ),
    (
        "_mm_broadcastq_epi64",
        "(a) ({ long long _q = ((__v2di_)__as_vec(a))[0]; (__m128)(__v2di_){_q,_q}; })",
    ),
    (
        "_mm_broadcast_ss",
        "(a) ({ float _f = (__as_vec(a))[0]; (__m128){_f,_f,_f,_f}; })",
    ),
    (
        "_mm_broadcast_sd",
        "(a) ({ double _d = ((__v2df_)__as_vec(a))[0]; (__m128)(__v2df_){_d,_d}; })",
    ),
    (
        "_mm_fmadd_ps",
        "(a, b, c) ((__m128)(__as_vec(a) * __as_vec(b) + __as_vec(c)))",
    ),
    (
        "_mm_fmadd_pd",
        "(a, b, c) ((__m128)((__v2df_)__as_vec(a) * (__v2df_)__as_vec(b) + (__v2df_)__as_vec(c)))",
    ),
    (
        "_mm_fmsub_ps",
        "(a, b, c) ((__m128)(__as_vec(a) * __as_vec(b) - __as_vec(c)))",
    ),
    (
        "_mm_fmsub_pd",
        "(a, b, c) ((__m128)((__v2df_)__as_vec(a) * (__v2df_)__as_vec(b) - (__v2df_)__as_vec(c)))",
    ),
    (
        "_mm_testz_si128",
        "(a, b) ({ __v2du_ _t = (__v2du_)__as_vec(a) & (__v2du_)__as_vec(b); (_t[0] | _t[1]) == 0; })",
    ),
    (
        "_mm256_testz_si256",
        "(a, b) ({ __m256 _a = (a), _b = (b); const unsigned long long *_pa = (const unsigned long long*)&_a, *_pb = (const unsigned long long*)&_b; ((_pa[0] & _pb[0]) | (_pa[1] & _pb[1]) | (_pa[2] & _pb[2]) | (_pa[3] & _pb[3])) == 0; })",
    ),
    (
        "_mm256_setzero_si256",
        "() ((__m256){0})",
    ),
    (
        "_mm256_cmpeq_epi8",
        "(a, b) ({ __m256 _a = (a), _b = (b), _r; const signed char *_pa = (const signed char*)&_a, *_pb = (const signed char*)&_b; signed char *_pr = (signed char*)&_r; for (int _i = 0; _i < 32; _i++) _pr[_i] = _pa[_i] == _pb[_i] ? -1 : 0; _r; })",
    ),
    (
        "_mm256_movemask_epi8",
        "(a) ({ __m256 _a = (a); const unsigned char *_p = (const unsigned char*)&_a; unsigned int _m = 0; for (int _i = 0; _i < 32; _i++) _m |= ((unsigned int)(_p[_i] >> 7)) << _i; (int)_m; })",
    ),
    (
        "_mm256_movemask_ps",
        "(a) ({ __m256 _a = (a); const unsigned int *_p = (const unsigned int*)&_a; int _m = 0; for (int _i = 0; _i < 8; _i++) _m |= (int)((_p[_i] >> 31) << _i); _m; })",
    ),
    (
        "_mm256_movemask_pd",
        "(a) ({ __m256 _a = (a); const unsigned long long *_p = (const unsigned long long*)&_a; int _m = 0; for (int _i = 0; _i < 4; _i++) _m |= (int)((_p[_i] >> 63) << _i); _m; })",
    ),
];

/// Overflow of an operation at a width (`jo` after `add`, `imul`), in
/// plain C (MSVC too), each defined only where a unit uses it.
pub(crate) const OVERFLOW: &[(&str, &str)] = &[
    (
        "__ofadd_i8",
        "(int8_t a, int8_t b) { int8_t r = (int8_t)(uint8_t)((uint8_t)a + (uint8_t)b); return ((r ^ a) & (r ^ b)) < 0; }",
    ),
    (
        "__ofsub_i8",
        "(int8_t a, int8_t b) { int8_t r = (int8_t)(uint8_t)((uint8_t)a - (uint8_t)b); return ((a ^ b) & (a ^ r)) < 0; }",
    ),
    (
        "__ofmul_i8",
        "(int8_t a, int8_t b) { int64_t p = (int64_t)a * b; return p != (int8_t)p; }",
    ),
    (
        "__ofmul_u8",
        "(uint8_t a, uint8_t b) { return ((uint64_t)a * b) >> 8 != 0; }",
    ),
    (
        "__ofadd_i16",
        "(int16_t a, int16_t b) { int16_t r = (int16_t)(uint16_t)((uint16_t)a + (uint16_t)b); return ((r ^ a) & (r ^ b)) < 0; }",
    ),
    (
        "__ofsub_i16",
        "(int16_t a, int16_t b) { int16_t r = (int16_t)(uint16_t)((uint16_t)a - (uint16_t)b); return ((a ^ b) & (a ^ r)) < 0; }",
    ),
    (
        "__ofmul_i16",
        "(int16_t a, int16_t b) { int64_t p = (int64_t)a * b; return p != (int16_t)p; }",
    ),
    (
        "__ofmul_u16",
        "(uint16_t a, uint16_t b) { return ((uint64_t)a * b) >> 16 != 0; }",
    ),
    (
        "__ofadd_i32",
        "(int32_t a, int32_t b) { int32_t r = (int32_t)(uint32_t)((uint32_t)a + (uint32_t)b); return ((r ^ a) & (r ^ b)) < 0; }",
    ),
    (
        "__ofsub_i32",
        "(int32_t a, int32_t b) { int32_t r = (int32_t)(uint32_t)((uint32_t)a - (uint32_t)b); return ((a ^ b) & (a ^ r)) < 0; }",
    ),
    (
        "__ofmul_i32",
        "(int32_t a, int32_t b) { int64_t p = (int64_t)a * b; return p != (int32_t)p; }",
    ),
    (
        "__ofmul_u32",
        "(uint32_t a, uint32_t b) { return ((uint64_t)a * b) >> 32 != 0; }",
    ),
    (
        "__ofadd_i64",
        "(int64_t a, int64_t b) { int64_t r = (int64_t)(uint64_t)((uint64_t)a + (uint64_t)b); return ((r ^ a) & (r ^ b)) < 0; }",
    ),
    (
        "__ofsub_i64",
        "(int64_t a, int64_t b) { int64_t r = (int64_t)(uint64_t)((uint64_t)a - (uint64_t)b); return ((a ^ b) & (a ^ r)) < 0; }",
    ),
    (
        "__ofmul_i64",
        "(int64_t a, int64_t b) { if (a == 0 || b == 0) return 0; if (a == -1) return b == (int64_t)((uint64_t)1 << 63); if (b == -1) return a == (int64_t)((uint64_t)1 << 63); return (int64_t)((uint64_t)a * (uint64_t)b) / b != a; }",
    ),
    (
        "__ofmul_u64",
        "(uint64_t a, uint64_t b) { return a != 0 && a * b / a != b; }",
    ),
];

/// The preamble's helpers, for a test of the MSVC translation.
#[cfg(test)]
pub fn helpers_text() -> String {
    HELPERS.to_string()
}

/// Names the preamble defines.
const DEFINED: &[&str] = &[
    "__rol",
    "__ror",
    "__rol32",
    "__ror32",
    "__rol16",
    "__ror16",
    "__rol8",
    "__ror8",
    "__u64_to_double",
    "__double_to_u64",
    "__clmul",
    "__clmulr",
    "__clmulh",
    "__umulh",
    "__mulh",
    "__mulhsu",
    "__as_vec",
    "__bsr",
    "__stos1",
    "__stos2",
    "__stos4",
    "__stos8",
    "__movs1",
    "__movs2",
    "__movs4",
    "__movs8",
    "__repne_scas1",
    "__repe_scas1",
    "__readfsqword",
    "__readfsdword",
    "__readfsword",
    "__readfsbyte",
    "__writefsqword",
    "__writefsdword",
    "__writefsword",
    "__writefsbyte",
    "__isunordered",
    "__halt",
    "__bits_int64_t",
    "__bits_int32_t",
    "__bits_int16_t",
    "__bits_int8_t",
    "__bits_double",
    "__bits_float",
    "__m128",
    // (Since the preamble defines it too: another program's PDB in the
    // project (SDL3's, from `<immintrin.h>`) declaring its own `__m256`
    // had it defined again after the unit's, C2371 in MSVC's C runtime's
    // `memmove` and `strnlen`. Change 928.)
    "__m256",
    "__vec_i64",
    "__vec_i32",
    "__vec_f64",
    "__vec_f32",
    "__vec_u64x2",
    "__vec_ones",
    "__vec_set_hi64",
    "__hi_u64",
    "__flags",
    "__cc_o",
    "__cc_no",
    "__cc_b",
    "__cc_ae",
    "__cc_e",
    "__cc_ne",
    "__cc_be",
    "__cc_a",
    "__cc_s",
    "__cc_ns",
    "__cc_p",
    "__cc_np",
    "__cc_l",
    "__cc_ge",
    "__cc_le",
    "__cc_g",
    "__lo_i64",
    "__lo_i32",
    "__lo_f64",
    "__lo_ld",
    "__quad_lt",
    "__quad_gt",
    "__vec_ld",
    "__lo_f32",
    "__f64_bits",
    "__f32_bits",
    "__getmxcsr",
    "__setmxcsr",
    "__x87_getsw",
    "__cpuid_ab",
    "__cpuid_cd",
    "__xgetbv",
    "__x87_getcw",
    "__x87_setcw",
    "__x87_clex",
    "__getfpcr",
    "__getfpsr",
    "__setfpcr",
    "__setfpsr",
    "__rnd_mode",
    "__rnd_away",
    "__rnd_modef",
    "__rnd_awayf",
    "__crc32c",
    "__crc32",
    "__fpcr_rmode",
    "__rnd_x87",
    "__rnd_sse",
    "__rnd_ssef",
    "__rnd_fpcr",
    "__rnd_fpcrf",
    "__ro_add",
    "__fused_madd",
    "__fused_maddf",
    "__rsqrtss",
    "__rcpss",
    "va_start",
    "__pair128",
    "__pair128_make",
    "__pair128_id",
    "__pair128_int",
    "__pair128_of",
    "__rev16",
    "__rev16_64",
    "__rev32_64",
    "__revsh",
    "__rbit",
    "__rbit64",
    "__clz",
    "__clz64",
    "__ctz",
    "__ctz64",
    "__clo",
    "__wsbh",
    "__orc_b",
    "__fsgnjx_s",
    "__fsgnjx_d",
    "__fclass_s",
    "__fclass_d",
];

/// Types the compiler has (`__builtin_va_list`).
/// The include guard of the system header that typedefs `n` to an
/// unnamed record of its own, where the decompiled C's typedef of it to
/// its debug information's record would clash: FreeBSD's
/// `<sys/_types.h>` (from `<stdint.h>`), `typedef union { ... }
/// __mbstate_t;`, which glibc's `<stdint.h>` doesn't bring.
fn header_record_guard(n: &str) -> Option<&'static str> {
    match n {
        "__mbstate_t" | "__max_align_t" => Some("_SYS__TYPES_H_"),
        // (glibc's `<bits/types.h>`, change 988.)
        "__fsid_t" => Some("_BITS_TYPES_H"),
        _ => None,
    }
}

/// The preamble's access to a thread's own variables (`__readfsbyte(-16)`)
/// but for `__readfsqword`, which it always had: declared where it isn't
/// 64-bit x86's. Change 1104.
fn x86_64_only(n: &str) -> bool {
    n.starts_with("__writefs") || n.starts_with("__readfs") && n != "__readfsqword"
}

fn builtin(n: &str) -> bool {
    let n = n.strip_prefix("struct ").unwrap_or(n);
    n.starts_with("__builtin_")
        || DEFINED.contains(&n)
        || matches!(n, "__int8" | "__int16" | "__int32" | "__int64")
}

/// The functions whose result the code uses somewhere (`x = f(`,
/// `return f(`, an argument), in one pass over all of it.
fn values_used(funcs: &[Func]) -> HashSet<String> {
    let mut out = HashSet::default();
    for f in funcs {
        let ts = tokens(&f.text);
        for w in ts.windows(3) {
            if w[1].k == K::Ident
                && w[2].t == "("
                && matches!(
                    w[0].t,
                    "=" | "return" | "(" | "," | "+" | "-" | "!" | "<" | ">"
                )
            {
                out.insert(w[1].t.to_string());
            }
        }
    }
    out
}

/// `unit_prepared` with the types and names prepared for it alone (the
/// tests'; `decompile::UnitTypes` keeps them for many).
#[cfg(test)]
pub fn unit(texts: &[String], env: &TypeEnv, names: &Names, odd_names: &[String]) -> String {
    unit_prepared(texts, &prepare(env, odd_names), names)
}

/// What a unit of C that compiles (`unit_prepared`) works out from the
/// types and names alone: done once for many units (each function alone).
pub struct Prepared {
    odd: Renames,
    env: TypeEnv,
    /// The types' names as C identifiers.
    env_names: HashMap<String, String>,
}

pub fn prepare(env: &TypeEnv, odd_names: &[String]) -> Prepared {
    let odd = Renames::new(odd_names);
    let env = clean_env(env, &odd);
    let mut env_keys: Vec<&String> = env
        .records
        .keys()
        .chain(env.typedefs.keys())
        .chain(env.enums.keys())
        .collect();
    env_keys.sort();
    env_keys.dedup();
    let env_names: HashMap<String, String> = env_keys
        .into_iter()
        .rev()
        .map(|k| {
            let bare = ["struct ", "union ", "enum "]
                .iter()
                .find_map(|p| k.strip_prefix(p))
                .unwrap_or(k);
            (ident(bare), bare.to_string())
        })
        .collect();
    Prepared {
        odd,
        env,
        env_names,
    }
}

/// The C of decompiled functions (each as `decompile` writes it) that
/// compiles alone: the preamble, then the functions, with what `prepare`
/// worked out (`odd`: names to replace, see `ident`).
pub fn unit_prepared(texts: &[String], p: &Prepared, names: &Names) -> String {
    let timing = crate::switches::on("KIRE_EXPORT_TIME");
    let mut t0 = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            eprintln!("  {what}: {:.2}s", t0.elapsed().as_secs_f64());
            t0 = std::time::Instant::now();
        }
    };
    let odd = &p.odd;
    let env = &p.env;
    // (Classes' vtable structs the calls name: change 850.)
    let VtableStructs {
        texts,
        structs: vtbls,
        unions: vtbl_unions,
    } = vtable_structs(texts, env, odd);
    let texts = &texts[..];
    // (Whether it is C++: a `try` with a `catch`, `is_cpp`.)
    let cpp = !crate::switches::on("KIRE_CPP_UNITS_OFF") && texts.iter().any(|t| is_cpp(t));
    CPP_UNIT.with(|c| c.set(cpp));
    lap("renames, clean env");
    // (`T* const this`: C++'s, and a variable C can't assign.)
    let mut funcs: Vec<Func> = Vec::new();
    // What isn't a function (one that couldn't be decompiled: why).
    let mut others: Vec<String> = Vec::new();
    for t in texts {
        // (The rewriting of C's words left out of string literals: an
        // `assert`'s function, `"const char *f(const char **const)"`, had
        // lost its `const`s, and the call passed another string: xz's
        // `parse_lzma12`, clang's 10 of 13 differing. Change 858.)
        let (code, lits) = string_literals_out(t);
        let code = seh_c(&c_only(&sanitize(&code, odd))).replace("* const ", "* ");
        // (A catch's own function, decompiled alone: C has no `throw;`, and
        // it was a variable of that name, read. Change 1090,
        // `KIRE_RETHROW_IN_C`.)
        let code = if cpp || !code.contains(" throw;\n") || crate::switches::on("KIRE_RETHROW_IN_C") {
            code
        } else {
            let to = match names.platform {
                Some(super::consts::Platform::Windows) => "_CxxThrowException(0, 0);",
                _ => "__cxa_rethrow();",
            };
            // (A statement, not C's variable of the name: `return a * throw;`.)
            let line = |l: &str| if l.trim() == "throw;" { l.replace("throw;", to) } else { l.to_string() };
            code.split_inclusive('\n').map(line).collect()
        };
        // (Before the locals are read: they ended at the first reference,
        // and the rest were `extern`s too.)
        let code = match code.split_once("\n{\n") {
            Some((head, body)) => format!("{head}\n{{\n{}", local_refs(body)),
            None => code,
        };
        let r = parse_function(&string_literals_back(&code, &lits));
        match r {
            Some(f) => funcs.push(f),
            None => others.push(t.trim_end().to_string()),
        }
    }
    lap("parse functions");
    let defined: HashMap<&str, &Func> = funcs.iter().map(|f| (f.name.as_str(), f)).collect();
    let env_names = &p.env_names;
    // Type names any function declares with.
    let all_types: HashSet<String> = funcs.iter().flat_map(|f| f.types.iter().cloned()).collect();
    let mut keywords: HashSet<&str> = KEYWORDS.iter().copied().collect();
    if CPP_UNIT.with(|c| c.get()) {
        keywords.extend(CPP_KEYWORDS.iter().copied());
    }
    // What each function names that it doesn't declare.
    let mut calls: BTreeSet<String> = BTreeSet::new();
    let mut globals: BTreeSet<String> = BTreeSet::new();
    let mut types: BTreeSet<String> = BTreeSet::new();
    for f in &funcs {
        type_names(&f.text, env, &f.locals, &mut types);
        types.extend(f.types.iter().cloned());
        let ts = tokens(&f.text);
        for (i, t) in ts.iter().enumerate() {
            // A function or a global named as a type is (`stat64(path,
            // &st)` with `struct stat64`; `version_info.features`, another
            // program's `struct version_info`): by how it is used.
            if t.k == K::Ident
                && (env.records.contains_key(t.t)
                    || env.typedefs.contains_key(t.t)
                    || env.enums.contains_key(t.t)
                    // (Known by its tag, the C library's `struct timezone`.)
                    || env_names.contains_key(t.t))
                && !f.locals.contains(t.t)
                && !stdint(t.t)
                && !keywords.contains(t.t)
            {
                let at = |k: usize| ts.get(k).map_or("", |n| n.t);
                let prev = if i > 0 { ts[i - 1].t } else { "" };
                let next = at(i + 1);
                // `T (*f)(...)`, `(T (*)())p`, `T (*rows)[256]`: a type.
                // (And `T (*f(int))(...)`, a function returning a pointer
                // to a function: change 636, `KIRE_OPAQUE_TYPE_TAKEN_OFF`.)
                // (`T (**f)(...)`, a pointer to one, ARM64 SDL3's `VkResult
                // (**x24)(...)`: taken for a call of `VkResult`, declared
                // `int64_t VkResult();` beside its typedef. Change 685.)
                let more = if crate::switches::on("KIRE_FN_PTR_STARS_OFF") {
                    0
                } else {
                    (i + 3..).take_while(|&k| at(k) == "*").count()
                };
                let fn_ptr = next == "("
                    && at(i + 2) == "*"
                    && ((at(i + 3 + more) == ")" && matches!(at(i + 4 + more), "(" | "["))
                        || (at(i + 4 + more) == ")" && matches!(at(i + 5 + more), "(" | "["))
                        || (at(i + 4) == "("
                            && ts.get(i + 3).is_some_and(|n| n.k == K::Ident)
                            && !crate::switches::on("KIRE_OPAQUE_TYPE_TAKEN_OFF")));
                if !matches!(prev, "struct" | "union" | "enum" | "." | "->") {
                    if next == "(" && !fn_ptr {
                        calls.insert(t.t.to_string());
                        continue;
                    }
                    // (An operator after it that no type has: BusyBox's
                    // table `control_info + i`, of `struct control_info`s.
                    // Change 1006.)
                    if matches!(next, "." | "->" | "[")
                        || matches!(next, "+" | "-" | "/" | "%" | "=" | "==" | "!=" | "<" | ">" | "<=" | ">=" | "|" | "^" | "<<" | ">>" | "?" | "&&" | "||")
                        // (Or one before it, `t - timezone`, the C library's.)
                        || matches!(prev, "+" | "-" | "/" | "%" | "==" | "!=" | "<=" | ">=" | "<<" | ">>" | "|" | "^" | "&&" | "||" | "?")
                        || (matches!(prev, "&" | "return" | "=") && !matches!(next, "*" | ")"))
                    {
                        globals.insert(t.t.to_string());
                        continue;
                    }
                }
            }
            if t.k != K::Ident
                || keywords.contains(t.t)
                || stdint(t.t)
                || f.locals.contains(t.t)
                || f.types.contains(t.t)
                || all_types.contains(t.t)
                || env_names.contains_key(t.t)
                || QUALIFIERS.contains(&t.t)
            {
                continue;
            }
            let prev = if i > 0 { ts[i - 1].t } else { "" };
            if matches!(prev, "." | "->" | "struct" | "union" | "enum" | "goto") {
                continue;
            }
            // (A member a statement declares, `(union { SDL_GUID s_;
            // uint64_t i_; }){ f() }.i_`, 643's struct result's bits: a
            // name after a type and before `;`, not a global; both had
            // been declared `extern int64_t`. Change 671,
            // `KIRE_UNION_MEMBERS_AS_GLOBALS`.)
            if ts.get(i + 1).is_some_and(|n| n.t == ";")
                && (stdint(prev) || all_types.contains(prev) || env.typedefs.contains_key(prev) || env.records.contains_key(prev))
                && !crate::switches::on("KIRE_UNION_MEMBERS_AS_GLOBALS")
            {
                continue;
            }
            if env.typedefs.contains_key(t.t)
                || env.records.contains_key(t.t)
                || env.enums.contains_key(t.t)
            {
                continue;
            }
            if ts.get(i + 1).is_some_and(|n| n.t == "(") {
                calls.insert(t.t.to_string());
            } else if !crate::switches::on("KIRE_POINTER_TYPE_WORD_OFF")
                && ts.get(i + 1).is_some_and(|n| n.t == "*")
                && ts.get(i + 2).is_some_and(|n| matches!(n.t, ")" | ","))
            {
                // (`_XEvent*)` in a function pointer's parameters: a type
                // nothing describes, which no expression writes so; it had
                // been declared `extern int64_t _XEvent`. Change 636,
                // `KIRE_POINTER_TYPE_WORD_OFF`.)
                types.insert(t.t.to_string());
            } else {
                globals.insert(t.t.to_string());
            }
        }
    }
    // A name called somewhere and also used as a value (`x8 = MulDiv`, an
    // import's address loaded for a call through it): the function, not
    // a global as well, which declared it twice (`extern int64_t MulDiv;`
    // and `int64_t MulDiv();`, cl's C2365 in MSVC ARM64 SDL3's
    // `AddDialogControl`). Change 636, `KIRE_CALLED_NOT_GLOBAL_OFF`.
    // (Not one given a value somewhere, `CM_Register_Notification =
    // GetProcAddress(...)`: a variable holding a function's address.)
    // (Names both called and given a value, of no known type: a variable
    // holding a function's address, declared as a pointer to the function
    // below rather than as both, change 643.)
    let mut fn_vars: HashSet<String> = HashSet::default();
    if !crate::switches::on("KIRE_CALLED_NOT_GLOBAL_OFF") {
        let mut assigned: HashSet<String> = HashSet::default();
        for f in &funcs {
            let ts = tokens(&f.text);
            for (i, t) in ts.iter().enumerate() {
                if t.k == K::Ident
                    && calls.contains(t.t)
                    && ts.get(i + 1).is_some_and(|n| n.t == "=")
                    && (i == 0 || !matches!(ts[i - 1].t, "." | "->"))
                {
                    assigned.insert(t.t.to_string());
                }
            }
        }
        globals.retain(|g| !calls.contains(g) || assigned.contains(g));
        if !crate::switches::on("KIRE_CALLED_VARS_AS_POINTERS_OFF") {
            fn_vars = globals
                .iter()
                .filter(|g| calls.contains(*g) && (names.global_type)(g).is_none())
                .cloned()
                .collect();
        }
    }
    // Names used as functions or globals aren't types here.
    // (A struct of a function's name, `_stat64` and MSVC's C runtime's
    // `_stat64()`: the struct by its tag, as the code names it, `struct
    // _stat64`. Change 924, `KIRE_TAGGED_RECORD_BARE_OFF`.)
    let tagged: Vec<String> = if crate::switches::on("KIRE_TAGGED_RECORD_BARE_OFF") {
        Vec::new()
    } else {
        types
            .iter()
            .filter(|n| calls.contains(*n) || globals.contains(*n))
            .filter_map(|n| {
                let r = env.records.get(n)?;
                Some(format!("{} {n}", if r.union { "union" } else { "struct" }))
            })
            .collect()
    };
    types.retain(|n| !calls.contains(n) && !globals.contains(n));
    types.extend(tagged);
    lap("names used");
    // Functions passed or compared, not called: declared as functions too.
    let known_fn = |n: &str| {
        defined.contains_key(n) || (names.returns)(n).is_some() || (names.proto)(n).is_some()
    };
    let moved: Vec<String> = globals
        .iter()
        .filter(|g| known_fn(g) && (names.global)(g).is_none())
        .cloned()
        .collect();
    for m in moved {
        globals.remove(&m);
        calls.insert(m);
    }
    let used = values_used(&funcs);
    // AArch64's vector intrinsics the code uses, and the SSE ones the
    // table above doesn't have (`_mm_shuffle_pd`): defined lane by lane.
    let neon: BTreeMap<&str, String> = calls
        .iter()
        .filter(|c| !defined.contains_key(c.as_str()) && (names.proto)(c).is_none())
        .filter_map(|c| {
            let d = if c.starts_with('v') {
                super::neon::helper(c)
            } else if c.starts_with("_mm_") && !SSE.iter().any(|(n, _)| n == c) {
                super::neon::sse(c)
            } else {
                None
            };
            d.map(|d| (c.as_str(), d))
        })
        .collect();
    let mut protos: BTreeMap<String, String> = BTreeMap::new();
    let mut ptr_vars: HashSet<String> = HashSet::default();
    for c in &calls {
        // (A global of a function pointer type the debug information
        // gives, called: the variable, not a function of its name too.
        // Change 643, with `KIRE_CALLED_VARS_AS_POINTERS_OFF`.)
        if globals.contains(c)
            && !crate::switches::on("KIRE_CALLED_VARS_AS_POINTERS_OFF")
            && (names.global_type)(c).is_some_and(|t| t.text.contains("(*"))
        {
            continue;
        }
        if defined.contains_key(c.as_str())
            || DEFINED.contains(&c.as_str()) && !x86_64_only(c)
            || SSE.iter().any(|(n, _)| n == c)
            || OVERFLOW.iter().any(|(n, _)| n == c)
            || neon.contains_key(c.as_str())
            || c.starts_with("__builtin_")
            || c.starts_with("__atomic_")
            || c.starts_with("__sync_")
        {
            continue;
        }
        // (A prototype the calls don't fit, as many arguments: none, so
        // the unit compiles; a function of the binary a signature set
        // named, `_clock`, whose analysis has it take one where the C
        // library's `clock` takes none. Change 503,
        // `KIRE_PROTO_FIT_OFF`.)
        let fits = |p: &Proto| {
            p.variadic
                || crate::switches::on("KIRE_PROTO_FIT_OFF")
                || call_arg_counts(&funcs, c).iter().all(|k| *k == p.params.len())
        };
        // (Whatever the analysis made of a library's function that only
        // stops there, stripped: the compiler's own. Change 1087.)
        let known = (names.proto)(c).filter(fits);
        let known = known.filter(|_| c != "__debugbreak" || crate::switches::on("KIRE_DEBUGBREAK_AS_CALL"));
        let decl = match known {
            Some(mut p) => {
                // (A parameter pointing to a struct with no name, `struct
                // {...}*`: a `void*`, as the function's own header has it.
                // Change 734, `KIRE_ANON_STRUCT_PARAM_KEPT`.)
                if !crate::switches::on("KIRE_ANON_STRUCT_PARAM_KEPT") {
                    for q in &mut p.params {
                        if q.ty.kind == TKind::Pointer && q.ty.text.contains("{...}") {
                            q.ty.text = "void*".into();
                        }
                    }
                }
                type_words(&type_text(&p.ret, odd), &mut types);
                for q in &p.params {
                    type_words(&type_text(&q.ty, odd), &mut types);
                }
                format!("{};", no_refs(&c_only(&sanitize(&p.declaration(&format!("{}{c}", conv_attr(&p))), odd))))
            }
            None if let Some(t) = (names.ret_struct)(c) => {
                let d = t.declare("");
                type_words(&type_text(&t, odd), &mut types);
                format!("{} {c}();", d.trim_end())
            }
            None => {
                // (32-bit Windows: its convention. Thiscall and fastcall
                // with their parameters: clang takes neither without; the
                // calls pass as many. Pointers: what they are isn't known,
                // and a pointer to the stack compares by what it is in the
                // side-by-side runs, not where.)
                // (A Windows API function: stdcall where every call passes
                // as many arguments as it takes off; a thunk that jumps on
                // with its caller's, `return FlsGetValue();`, as before.)
                let api = || {
                    let n = (names.api_conv)(c)?;
                    let counts = call_arg_counts(&funcs, c);
                    (!counts.is_empty() && counts.iter().all(|k| *k == n))
                        .then(|| ("__attribute__((stdcall)) ".to_string(), n))
                };
                let from_api = (names.conv)(c).is_none() && api().is_some();
                let (cv, ps) = match (names.conv)(c).or_else(api) {
                    Some((cv, n)) if !cv.contains("stdcall") => {
                        let ps = if n == 0 { "void".to_string() } else { vec!["void*"; n].join(", ") };
                        (cv, ps)
                    }
                    // (C++ takes no empty list for "any", and a stdcall
                    // function can't have `...`: as many as every call
                    // passes, "function does not take 2 arguments". Change
                    // 1089.)
                    Some((cv, n)) if cpp && n > 0 && call_arg_counts(&funcs, c).iter().all(|k| *k == n) => {
                        (cv, vec!["void*"; n].join(", "))
                    }
                    Some((cv, _)) => (cv, String::new()),
                    None => (String::new(), String::new()),
                };
                match (names.returns)(c) {
                    // (MSVC's and clang's built-in breakpoint, as they
                    // declare it: `int64_t __debugbreak();` conflicted with
                    // clang's for Windows targets. Change 680.)
                    _ if c == "__debugbreak" && !crate::switches::on("KIRE_DEBUGBREAK_AS_CALL") => "void __debugbreak(void);".to_string(),
                    _ if cv.is_empty() && let Some((r, p)) = (names.float_sig)(c) => format!("{r} {c}({p});"),
                    // (Unless the code uses what it returns.)
                    Some(false) if !used.contains(c.as_str()) => format!("void {cv}{c}({ps});"),
                    // Intrinsics: a vector.
                    _ if c.starts_with("_mm_") => format!("__m128 {c}();"),
                    _ if c.starts_with("_mm256_") => format!(
                        "{} {c}();",
                        if c.contains("extract") {
                            "__m128"
                        } else {
                            "__m256"
                        }
                    ),
                    // (Two results read: the type they come in. Declared
                    // `int64_t`, the second was the sign of the first.
                    // Change 1021, `KIRE_PAIR_CALLEES_AS_ONE`.)
                    _ if let Some(t) = pair_given(&funcs, c) => format!("{t} {cv}{c}({ps});"),
                    _ if let Some(t) = (names.float_ret)(c) => format!("{t} {cv}{c}({ps});"),
                    _ if let Some(t) = float_given(&funcs, c) => format!("{t} {cv}{c}({ps});"),
                    // (A Windows API function's result is eax: `!= 0` on
                    // an `int64_t` would read edx too, which it leaves as
                    // it likes.)
                    _ if from_api => format!("int32_t {cv}{c}({ps});"),
                    _ => format!("int64_t {cv}{c}({ps});"),
                }
            }
        };
        // (So the compiler, as the binary's, doesn't go on after it.)
        let decl = if (names.noreturn)(c) && !decl.contains("noreturn") && !tail_called(&funcs, c) {
            format!("__attribute__((noreturn)) {decl}")
        } else {
            decl
        };
        // (A variable holding a function's address, called and given a
        // value (`HidD_GetAttributes = GetProcAddress(...)`): a pointer
        // to the function, `extern int64_t (*HidD_GetAttributes)();`, not
        // `extern int64_t HidD_GetAttributes;` and a function of that
        // name too (x64 SDL3's hidapi, "redefinition as a different kind
        // of symbol"). Not with a calling convention (32-bit x86's
        // stdcall APIs): those stay as they were. Change 643,
        // `KIRE_CALLED_VARS_AS_POINTERS_OFF`.)
        let decl = if fn_vars.contains(c)
            && !decl.contains("__attribute__((")
            && decl.contains(&format!(" {c}("))
        {
            ptr_vars.insert(c.clone());
            format!("extern {}", decl.replacen(&format!(" {c}("), &format!(" (*{c})("), 1))
        } else {
            decl
        };
        // (The preamble has them for 64-bit x86. MSVC's has its own.)
        let decl = if x86_64_only(c) && names.platform != Some(super::consts::Platform::Windows) {
            format!("#ifndef __x86_64__\n{decl}\n#endif")
        } else {
            decl
        };
        // (A weak one: null where no library has it, which the code tests
        // before it calls: crtbegin's `call_weak_fn`, `if (__gmon_start__
        // != 0)`, always true of a function that isn't weak. Change 976.)
        let decl = if (names.lib_function)(c) == Some(true)
            && !decl.starts_with("extern ")
            && !crate::switches::on("KIRE_LIB_FUNCTION_AS_NUMBER")
        {
            format!("__attribute__((weak)) {decl}")
        } else {
            decl
        };
        protos.insert(c.clone(), decl);
    }
    lap("prototypes");
    let mut externs: Vec<String> = Vec::new();
    let mut byte_indexed: HashSet<String> = HashSet::default();
    for g in &globals {
        if ptr_vars.contains(g) {
            continue;
        }
        // (A library constant by name, `HEAP_ZERO_MEMORY`, as the readable
        // view writes it: its value. Change 537.)
        // (`errno`, as the readable view writes it: the C library's.)
        if g == "errno" && (names.global_type)(g).is_none() {
            // (The C library's function giving its address, by platform:
            // glibc's `__errno_location`, macOS's `__error`, MSVC's
            // `_errno`. Change 540.)
            let f = match names.platform {
                Some(super::consts::Platform::Windows) => "_errno",
                Some(super::consts::Platform::MacOs) => "__error",
                _ => "__errno_location",
            };
            externs.push(format!("extern int *{f}(void);\n#define errno (*{f}())"));
            continue;
        }
        if (names.global_type)(g).is_none()
            && (names.global)(g).is_none()
            && let Some(v) = match names.platform {
                Some(pf) if !crate::switches::on("KIRE_UNIT_CONSTANTS_ANY_PLATFORM") => {
                    super::consts::value_on(g, pf)
                }
                _ => super::consts::value_of(g),
            }
        {
            externs.push(format!("#define {g} {v}"));
            continue;
        }
        // (An enumeration constant the readable view names, `VJMP` for
        // an `expkind` the unit declares as its integer: its value, not
        // an `extern int64_t` whose address the code would read. Change
        // 539.)
        if (names.global_type)(g).is_none()
            && (names.global)(g).is_none()
            && let Some(v) = env.constants.get(g).copied().or_else(|| {
                env.enumerators
                    .values()
                    .flatten()
                    .find(|(n, _)| n == g)
                    .map(|(_, v)| *v)
            })
            && !crate::switches::on("KIRE_UNIT_ENUM_CONSTANTS_OFF")
        {
            externs.push(format!("enum {{ {g} = {v} }};"));
            continue;
        }
        let decl = match ((names.global_type)(g), (names.global)(g)) {
            // MSVC's /GS cookie: as its compiler declares it.
            _ if g == "__security_cookie" => "uintptr_t __security_cookie".to_string(),
            (Some(t), _) => {
                type_words(&type_text(&t, odd), &mut types);
                sanitize(&t.declare(g), odd)
            }
            // A library's function by its address (`scandir(d, &e, 0,
            // alphasort)`), not called here: a function. As a number, its
            // first bytes were passed (BusyBox's `tree_print`). Change
            // 976, `KIRE_LIB_FUNCTION_AS_NUMBER`.
            (None, None)
                if !crate::switches::on("KIRE_LIB_FUNCTION_AS_NUMBER")
                    && let Some(weak) = (names.lib_function)(g) =>
            {
                format!("int64_t {g}(){}", if weak { " __attribute__((weak))" } else { "" })
            }
            // (A small table of the program's, four bytes known, read a
            // byte at a time: 7-Zip's `kProps[index]`.)
            (None, Some(n @ 1..=8))
                if !crate::switches::on("KIRE_UNKNOWN_GLOBAL_INDEX_OFF")
                    && funcs.iter().any(|f| !f.locals.contains(g) && has_subscript(&f.text, g)) =>
            {
                format!("uint8_t {g}[{n}]")
            }
            (None, Some(1)) => format!("uint8_t {g}"),
            (None, Some(2)) => format!("int16_t {g}"),
            (None, Some(4)) => format!("int32_t {g}"),
            (None, Some(s)) if s > 8 => format!("uint8_t {g}[{s}]"),
            // The C library's streams.
            (None, _) if matches!(g.as_str(), "stdin" | "stdout" | "stderr") => {
                format!("void *{g}")
            }
            (None, _) => {
                // (Indexed as bytes, `_14000bf1c[w + 1]`: an AArch64 jump
                // table read with `ldrsb` that was left in, change 646:
                // through a pointer to bytes, the object declared as a
                // number for its other uses.)
                // (Only a name made of an address, `_14000bf1c`, `g_4028`:
                // a local of the same name, `sDL_FPoint[-1].y`, had been
                // rewritten too.)
                let address_name = g
                    .strip_prefix("g_")
                    .or_else(|| g.strip_prefix('_'))
                    .is_some_and(|h| h.len() >= 4 && h.chars().all(|c| c.is_ascii_hexdigit()));
                if !crate::switches::on("KIRE_UNKNOWN_GLOBAL_INDEX_OFF")
                    && address_name
                    && funcs.iter().any(|f| !f.locals.contains(g) && has_subscript(&f.text, g))
                {
                    byte_indexed.insert(g.clone());
                }
                format!("int64_t {g}")
            }
        };
        externs.push(format!("extern {decl};"));
    }
    let mut out = String::new();
    out.push_str("/* Decompiled by Kire: C that compiles (gcc, clang: -std=gnu17\n   -fno-strict-aliasing -fwrapv: memory is read as other types than\n   declared, and arithmetic wraps, as the machine does it). */\n");
    out.push_str("#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n");
    // `_Atomic` left out: clang's `__atomic_*` builtins take no pointer to
    // an `_Atomic` type (OpenSSL's reference counts, `_Atomic int val`:
    // `__atomic_fetch_add(&r->references.val, ...)` in 72 functions with
    // clang), and a run is one thread. Change 728, `KIRE_ATOMIC_KEPT`.
    if !crate::switches::on("KIRE_ATOMIC_KEPT") {
        out.push_str("#define _Atomic\n");
    }
    // A vector read or written through a pointer needn't be at a multiple
    // of 16 (`movups`, AArch64's `ldr q0`): the type says so.
    if crate::switches::on("KIRE_VECTOR_UNALIGNED_OFF") {
        out.push_str(HELPERS);
    } else {
        out.push_str(&HELPERS.replace("may_alias)", "may_alias, aligned(1))"));
    }
    // The intrinsics used, and those they are made of (macros: in any order).
    let mut sse: BTreeSet<&str> = SSE
        .iter()
        .filter(|(n, _)| calls.contains(*n))
        .map(|(n, _)| *n)
        .collect();
    for n in sse.clone() {
        if n.starts_with("_mm_unpack")
            && let Some(inner) = n
                .strip_suffix("_pd")
                .map(|b| format!("{b}_epi64"))
                .or_else(|| n.strip_suffix("_ps").map(|b| format!("{b}_epi32")))
            && let Some((m, _)) = SSE.iter().find(|(m, _)| *m == inner)
        {
            sse.insert(m);
        }
    }
    for n in sse {
        if let Some((_, d)) = SSE.iter().find(|(m, _)| *m == n) {
            let _ = writeln!(out, "#define {n}{d}");
        }
    }
    for (n, d) in OVERFLOW {
        if calls.contains(*n) {
            let _ = writeln!(out, "static __inline int {n}{d}");
        }
    }
    if !neon.is_empty() {
        out.push_str(super::neon::BASE);
        for d in neon.values() {
            out.push_str(d);
            out.push('\n');
        }
    }
    // What decompiled code does that C frowns on: warnings, not errors.
    out.push_str(
        "#pragma GCC diagnostic ignored \"-Wint-conversion\"\n\
         #pragma GCC diagnostic ignored \"-Wincompatible-pointer-types\"\n\
         #pragma GCC diagnostic ignored \"-Wpointer-to-int-cast\"\n\
         #pragma GCC diagnostic ignored \"-Wint-to-pointer-cast\"\n\
         #pragma GCC diagnostic ignored \"-Wimplicit-function-declaration\"\n\
         #pragma GCC diagnostic ignored \"-Wpointer-arith\"\n",
    );
    // Types as the code spells them (`tinyxml2__XMLNode`): by the names
    // the types have (`tinyxml2::XMLNode`).
    let types: BTreeSet<String> = types
        .into_iter()
        .map(|n| {
            let (kw, bare) = match tag_split(&n) {
                Some((k, b)) => (Some(k), b),
                None => (None, n.as_str()),
            };
            match env_names.get(bare) {
                // An enum the code names by its tag (`enum endian e`, the
                // debug information's `endian`): the tag kept, so that it
                // is declared (since change 412; the bare name was, as a
                // typedef, and `enum endian` was an incomplete type: about
                // 330 functions of the corpus didn't compile; with
                // `KIRE_ENUM_TAG_OFF`, as before).
                Some(key)
                    if kw == Some("enum")
                        && env.enums.contains_key(key)
                        && !crate::switches::on("KIRE_ENUM_TAG_OFF") =>
                {
                    format!("enum {key}")
                }
                // (A struct of an enum's name, by its tag: the bare name is
                // the enum's, curl's `h1_tunnel_state`. Change 1006.)
                Some(key) if kw == Some("struct") && env.enums.contains_key(key) && env.records.contains_key(key) => {
                    format!("struct {key}")
                }
                Some(key) if !env.records.contains_key(&n) && !env.typedefs.contains_key(&n) => {
                    if env.records.contains_key(key)
                        || env.typedefs.contains_key(key)
                        || env.enums.contains_key(key)
                    {
                        key.clone()
                    } else {
                        format!("{} {key}", kw.unwrap_or("struct"))
                    }
                }
                _ => n,
            }
        })
        .collect();
    lap("globals, type names");
    let taken: BTreeSet<String> = calls.iter().chain(globals.iter()).cloned().collect();
    // (The classes whose `vptr` is also `vtbl`: declared, whether or not
    // anything else names them.)
    let vtbl_names: HashMap<String, String> = vtbls
        .iter()
        .filter(|(c, _)| vtbl_unions.contains(*c))
        .map(|(c, (n, _))| (c.clone(), n.clone()))
        .collect();
    let mut types = types;
    types.extend(vtbl_names.keys().cloned());
    let t = types_c(env, &types, odd, &taken, &vtbl_names, names.natural);
    lap("types");
    if !t.is_empty() || !vtbls.is_empty() {
        out.push_str("\n/* Types */\n");
        // (The vtable structs first: their members' types are C's own.)
        for (_, s) in vtbls.values() {
            out.push_str(s);
        }
        out.push_str(&t);
    }
    if !externs.is_empty() {
        out.push_str("\n/* Globals */\n");
        for e in externs {
            out.push_str(&e);
            out.push('\n');
        }
    }
    out.push_str("\n/* Functions */\n");
    for p in protos.values() {
        out.push_str(p);
        out.push('\n');
    }
    let mut said: BTreeSet<&str> = BTreeSet::new();
    for c in calls.iter().chain(funcs.iter().map(|f| &f.name)) {
        if said.insert(c.as_str())
            && let Some(n) = (names.in_memory)(c)
        {
            let _ = writeln!(out, "/* returned in memory: {c} {n} */");
        }
    }
    // (32-bit x86: the convention, before the name, in the declaration
    // and the definition alike: GCC takes one without it for another
    // function.)
    let with_conv = |sig: &str, name: &str| -> String {
        let attr = (names.proto)(name)
            .map(|p| conv_attr(&p))
            .unwrap_or_else(|| (names.conv)(name).map(|c| c.0).unwrap_or_default());
        match sig.find(&format!("{name}(")) {
            Some(i) if !attr.is_empty() => format!("{}{attr}{}", &sig[..i], &sig[i..]),
            _ => sig.to_string(),
        }
    };
    for f in &funcs {
        let _ = writeln!(out, "{};", no_refs(&with_conv(&f.signature, &f.name)));
    }
    let pairs: Vec<&String> = protos.iter().filter(|(c, d)| d.contains(&format!("__pair128 {c}("))).map(|p| p.0).collect();
    for f in &funcs {
        let text = match f.text.split_once('\n') {
            Some((sig, rest)) => format!("{}\n{rest}", no_refs(&with_conv(sig, &f.name))),
            None => f.text.clone(),
        };
        let text = byte_indexed
            .iter()
            .filter(|g| !f.locals.contains(*g))
            .fold(text, |t, g| index_as_bytes(&t, g));
        let text = pairs.iter().fold(text, |t, c| pair_as_given(t, c));
        let head = if f.head.is_empty() {
            String::new()
        } else {
            format!("{}\n", f.head)
        };
        let _ = write!(out, "\n/* kire: {} */\n{head}{text}\n", f.name);
    }
    if !others.is_empty() {
        out.push_str("\n/* Not decompiled */\n");
        for o in others {
            for l in o.lines() {
                let _ = writeln!(
                    out,
                    "{}",
                    if l.starts_with("//") {
                        l.to_string()
                    } else {
                        format!("// {l}")
                    }
                );
            }
        }
    }
    // A type named as a function or global is (`_stat64`): where the code
    // uses it as a type (`_stat64* p`), with its tag.
    for n in &taken {
        let Some(r) = env.records.get(n.as_str()) else {
            continue;
        };
        out = tag_uses(&out, n, if r.union { "union" } else { "struct" });
    }
    // The helpers the unit uses, and those they use: a helper added to
    // the preamble changes only the units that call it, so the compile
    // cache keeps the others (change 496, `KIRE_ALL_HELPERS`: all of them,
    // as before; every preamble change had made every unit new).
    // (The preamble's own text, as written above: both vector types
    // unaligned since your `__m256` of 2026-12-16; found with the first
    // only, the block wasn't, and every unit had all the helpers, MSVC's
    // `__hi_u64` twice, none compiling. Change 882.)
    let helpers = if crate::switches::on("KIRE_VECTOR_UNALIGNED_OFF") {
        HELPERS.to_string()
    } else {
        HELPERS.replace("may_alias)", "may_alias, aligned(1))")
    };
    if !crate::switches::on("KIRE_ALL_HELPERS")
        && let Some(i) = out.find(&helpers)
    {
        let rest = format!("{}{}", &out[..i], &out[i + helpers.len()..]);
        let kept = used_only(&helpers, &rest);
        out.replace_range(i..i + helpers.len(), &kept);
    }
    // A C++ `try`/`catch` (MSVC's FuncInfo, GCC's and Clang's landing
    // pads): the unit is for a C++ compiler (`is_cpp`), its functions and
    // globals still with C's names and linkage (change 508).
    if is_cpp(&out) && !crate::switches::on("KIRE_CPP_UNITS_OFF") {
        out = cpp_catch_namespaces(cpp_words(&out), env);
        let at = out
            .find("\n/* Globals */\n")
            .or_else(|| out.find("\n/* Functions */\n"))
            .unwrap_or(out.len());
        out.insert_str(at, "\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n");
        out.push_str("\n#ifdef __cplusplus\n}\n#endif\n");
        out = out.replacen(
            "/* Decompiled by Kire: C that compiles (gcc, clang: -std=gnu17\n",
            "/* Decompiled by Kire: C that compiles as C++ (a C++ try/catch: g++, clang++: -std=gnu++17;\n   cl: /TP /EHs /EHc-; the functions keep C's names and linkage), and else as C (gcc, clang: -std=gnu17\n",
            1,
        );
    }
    // (Not inside string literals: change 858.)
    let (code, lits) = string_literals_out(&out);
    let text = string_literals_back(&c_only(&code), &lits);
    if is_cpp(&text) && !crate::switches::on("KIRE_CPP_UNITS_OFF") {
        let text = cpp_throw(&text);
        super::cpp_casts::cpp_casts(&cpp_any_params(&cpp_enums(&text.replace("__auto_type ", "auto ").replace("void* __cxa_begin_catch(void* exc);", "void* __cxa_begin_catch(void* exc) throw();"))))
    } else {
        text
    }
}

/// `_CxxThrowException` as MSVC's C++ declares it itself, before a unit
/// starts, with a type of its own: ours is for other compilers, and what
/// it is given is of that type ("you cannot overload a function with
/// 'extern "C"' linkage"). Change 1087, `KIRE_THROW_AS_DECLARED`.
fn cpp_throw(text: &str) -> String {
    const CALL: &str = "_CxxThrowException(";
    if !text.contains(CALL) || crate::switches::on("KIRE_THROW_AS_DECLARED") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 256);
    for l in text.split_inclusive('\n') {
        // (Its declaration: at the line's start, after what it returns.)
        if let Some(i) = l.find(CALL)
            && !l.starts_with([' ', '/'])
            && l.trim_end().ends_with(");")
            && l[..i].trim_end().bytes().all(|c| c.is_ascii_alphanumeric() || b"_ *()".contains(&c))
        {
            out.push_str("#ifndef _MSC_VER\ntypedef struct _ThrowInfo _ThrowInfo;\nvoid _CxxThrowException(void*, _ThrowInfo*);\n#endif\n");
            continue;
        }
        let Some(i) = l.find(CALL).filter(|_| l.starts_with(' ')) else {
            out.push_str(l);
            continue;
        };
        // (Its two arguments, by the comma between them.)
        let at = i + CALL.len();
        let mut depth = 0i32;
        let (mut comma, mut end) = (None, None);
        for (k, c) in l[at..].char_indices() {
            match c {
                '(' | '[' => depth += 1,
                ')' if depth == 0 => {
                    end = Some(at + k);
                    break;
                }
                ')' | ']' => depth -= 1,
                ',' if depth == 0 => comma = Some(at + k),
                _ => {}
            }
        }
        match (comma, end) {
            (Some(c), Some(e)) => {
                out.push_str(&format!("{}(void*)({}), (_ThrowInfo*)({}){}", &l[..at], &l[at..c], l[c + 1..e].trim_start(), &l[e..]));
            }
            _ => out.push_str(l),
        }
    }
    out
}

/// For C++ `try`/`catch` units, declare caught namespaced types (`eh2::Error`)
/// inside their real C++ `namespace` blocks and restore their qualified names
/// in `catch (...)` clauses so the recompiled RTTI matches what the original
/// binary throws (e.g. `.?AUError@eh2@@` instead of `.?AUeh2__Error@@`).
fn cpp_catch_namespaces(mut out: String, env: &TypeEnv) -> String {
    let mut caught_san: BTreeSet<String> = BTreeSet::new();
    for l in out.lines() {
        let t = l.trim();
        if let Some(c) = t.strip_prefix("} catch (").and_then(|c| c.strip_suffix(") {"))
            && c != "..."
            && let Some(first) = c.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').next()
            && first.contains("__")
        {
            caught_san.insert(first.to_string());
        }
    }
    if caught_san.is_empty() {
        return out;
    }
    // Map sanitized name (`eh2__Error`) -> original C++ qualified name (`eh2::Error`).
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for orig in env.records.keys() {
        if !orig.contains("::") {
            continue;
        }
        let valid_parts = orig.split("::").all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !p.as_bytes()[0].is_ascii_digit()
        });
        if !valid_parts {
            continue;
        }
        let san = ident(orig);
        if caught_san.contains(&san) {
            map.insert(san, orig.clone());
        }
    }
    // `env.records` may already hold sanitized names (`eh2__Error`): recover
    // `ns::Name` by splitting on `__` when every segment is a clean identifier.
    for san in &caught_san {
        if map.contains_key(san) {
            continue;
        }
        let parts: Vec<&str> = san.split("__").collect();
        let valid = parts.len() >= 2
            && parts.iter().all(|p| {
                !p.is_empty()
                    && !p.starts_with('_')
                    && !p.ends_with('_')
                    && !p.as_bytes()[0].is_ascii_digit()
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
        if valid {
            map.insert(san.clone(), parts.join("::"));
        }
    }
    if map.is_empty() {
        return out;
    }
    for (san, orig) in &map {
        let parts: Vec<&str> = orig.split("::").collect();
        let (ns_parts, leaf) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
        let ns_open: String = ns_parts.iter().map(|p| format!("namespace {p} {{ ")).collect();
        let ns_close: String = ns_parts.iter().map(|_| "}").collect::<Vec<_>>().join(" ");

        // Replace `typedef struct <san> <san>;\nstruct <san> { ... }...;` with
        // a `#ifdef __cplusplus` namespaced definition + `using <san> = <orig>;`.
        let td = format!("typedef struct {san} {san};\n");
        let struct_head = format!("struct {san} {{");
        if let Some(s_start) = out.find(&struct_head)
            && let Some(brace_end) = out[s_start..].find("\n}")
            && let Some(semi_end) = out[s_start + brace_end..].find(";\n")
        {
            let s_end = s_start + brace_end + semi_end + 2;
            let struct_def = out[s_start..s_end].to_string();
            let leaf_def = struct_def.replacen(&struct_head, &format!("struct {leaf} {{"), 1);
            let replacement = format!(
                "#ifdef __cplusplus\n{ns_open}\n{leaf_def}{ns_close}\nusing {san} = {orig};\n#else\n{struct_def}#endif\n"
            );
            out.replace_range(s_start..s_end, &replacement);
            // Also guard the forward `typedef struct <san> <san>;` under `#ifndef __cplusplus`.
            if let Some(td_pos) = out.find(&td) {
                let guarded_td = format!("#ifndef __cplusplus\n{td}#endif\n");
                out.replace_range(td_pos..td_pos + td.len(), &guarded_td);
            }
        } else if let Some(td_pos) = out.find(&td) {
            let replacement = format!(
                "#ifdef __cplusplus\n{ns_open}struct {leaf} {{}}; {ns_close}\nusing {san} = {orig};\n#else\n{td}#endif\n"
            );
            out.replace_range(td_pos..td_pos + td.len(), &replacement);
        }

        // (Not `struct std__exception` then, a name `using` gives: change
        // 1016.)
        out = out.replace(&format!("\nstruct {san};\n"), "\n");
        out = out.replace(&format!("struct {san}*"), &format!("{san}*"));

        // Restore the real C++ qualified name in `catch (...)` clauses.
        for suffix in [" ", "&", "*", ")"] {
            let from = format!("}} catch ({san}{suffix}");
            let to = format!("}} catch ({orig}{suffix}");
            out = out.replace(&from, &to);
        }
    }
    out
}

/// Whether a unit holds a C++ `try` block with a `catch` clause, which only
/// a C++ compiler takes: compiled as C++ (`db recompile`; `export-c`'s file
/// says so at the top). Change 508, `KIRE_CPP_UNITS_OFF`.
pub fn is_cpp(unit: &str) -> bool {
    let mut tried = false;
    for l in unit.lines() {
        let t = l.trim();
        if t == "try {" {
            tried = true;
        } else if tried && t.starts_with("} catch (") {
            return true;
        }
    }
    false
}

/// A preamble's items (a line, or an `#if` ... `#endif` block, each with
/// the comment before it) that define something `rest` uses, or that the
/// items kept use, and those that define nothing (types, pragmas).
pub(crate) fn used_only(block: &str, rest: &str) -> String {
    fn idents(t: &str, into: &mut std::collections::HashSet<String>) {
        let mut cur = String::new();
        for c in t.chars() {
            if c.is_ascii_alphanumeric() || c == '_' {
                cur.push(c);
            } else if !cur.is_empty() {
                if !cur.as_bytes()[0].is_ascii_digit() {
                    into.insert(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
        }
        if !cur.is_empty() && !cur.as_bytes()[0].is_ascii_digit() {
            into.insert(cur);
        }
    }
    // What a line defines: a function, a macro, a typedef, a variable.
    fn defines(l: &str) -> Option<String> {
        let mut t = l.trim_start();
        // (A definition after an attribute, `__attribute__((target("sse")))
        // static inline uint32_t __getmxcsr(void)`: its name, change 593;
        // it had defined nothing, so a unit calling only `__getmxcsr`
        // went without it.)
        while !crate::switches::on("KIRE_ATTR_HELPERS_DROPPED")
            && let Some(r) = t.strip_prefix("__attribute__")
        {
            let mut depth = 0;
            let mut end = None;
            for (i, c) in r.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i + 1);
                            break;
                        }
                    }
                    _ if depth == 0 && !c.is_whitespace() => break,
                    _ => {}
                }
            }
            let Some(e) = end else { break };
            t = r[e..].trim_start();
        }
        if let Some(r) = t.strip_prefix("#define ") {
            return Some(r.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?.to_string());
        }
        if t.starts_with("typedef ") {
            let head = t.trim_end().trim_end_matches(';');
            let head = head.split(" __attribute__").next().unwrap_or(head);
            return head
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|w| !w.is_empty())
                .map(String::from);
        }
        if t.starts_with("static ") || t.starts_with("extern ") {
            let cut = t.find(['(', '=', '[', ';', '{']).unwrap_or(t.len());
            return t[..cut]
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|w| !w.is_empty())
                .map(String::from);
        }
        None
    }
    // The items.
    let mut items: Vec<(String, Vec<String>)> = Vec::new();
    let mut pending = String::new();
    let mut lines = block.lines().peekable();
    while let Some(l) = lines.next() {
        let t = l.trim_start();
        if t.starts_with("/*") {
            pending.push_str(l);
            pending.push('\n');
            let mut open = !t.contains("*/");
            while open {
                let Some(n) = lines.next() else { break };
                pending.push_str(n);
                pending.push('\n');
                open = !n.contains("*/");
            }
            continue;
        }
        let mut text = std::mem::take(&mut pending);
        text.push_str(l);
        text.push('\n');
        let mut names: Vec<String> = defines(l).into_iter().collect();
        if t.starts_with("#if") {
            let mut depth = 1;
            for n in lines.by_ref() {
                text.push_str(n);
                text.push('\n');
                let u = n.trim_start();
                if u.starts_with("#if") {
                    depth += 1;
                } else if u.starts_with("#endif") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if let Some(d) = defines(n) {
                    names.push(d);
                }
            }
            names.retain(|n| !n.starts_with("__X_"));
        } else {
            // (A definition over several lines: to its braces' end.)
            let depth = |t: &str| t.matches('{').count() as i64 - t.matches('}').count() as i64;
            let mut d = depth(l);
            while d > 0 {
                let Some(n) = lines.next() else { break };
                text.push_str(n);
                text.push('\n');
                d += depth(n);
            }
        }
        items.push((text, names));
    }
    let mut used = std::collections::HashSet::new();
    idents(rest, &mut used);
    let mut keep: Vec<bool> = items.iter().map(|(_, n)| n.is_empty()).collect();
    for (k, (t, _)) in items.iter().enumerate() {
        if keep[k] {
            idents(t, &mut used);
        }
    }
    loop {
        let mut more = false;
        for (k, (t, names)) in items.iter().enumerate() {
            if !keep[k] && names.iter().any(|n| used.contains(n)) {
                keep[k] = true;
                idents(t, &mut used);
                more = true;
            }
        }
        if !more {
            break;
        }
    }
    let mut out = String::new();
    for (k, (t, _)) in items.iter().enumerate() {
        if keep[k] {
            out.push_str(t);
        }
    }
    out.push_str(&pending);
    out
}

/// 32-bit x86: a prototype's calling convention when it isn't cdecl, as
/// GCC spells it, to write before the function's name (`to_msvc` makes
/// Whether `text` subscripts the name `g` (`g[`, not `xg[` or `g_2[`).
fn has_subscript(text: &str, g: &str) -> bool {
    let pat = format!("{g}[");
    text.match_indices(&pat).any(|(i, _)| {
        !text[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.' || c == '>')
    })
}

/// `g[i]` as `((uint8_t*)&g)[i]`, for an object declared as a number.
fn index_as_bytes(text: &str, g: &str) -> String {
    let pat = format!("{g}[");
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (i, _) in text.match_indices(&pat) {
        if text[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.' || c == '>') {
            continue;
        }
        out.push_str(&text[last..i]);
        out.push_str(&format!("((uint8_t*)&{g})["));
        last = i + pat.len();
    }
    out.push_str(&text[last..]);
    out
}

/// fastcall and stdcall MSVC's): regparm (eax, edx, ecx), fastcall (ecx,
/// edx), thiscall (ecx), stdcall.
pub fn conv_attr(p: &Proto) -> String {
    match (p.reg_args, p.regparm) {
        (0, _) if p.stdcall => "__attribute__((stdcall)) ".into(),
        (0, _) => String::new(),
        (n, true) => format!("__attribute__((regparm({n}))) "),
        (1, false) => "__attribute__((thiscall)) ".into(),
        _ => "__attribute__((fastcall)) ".into(),
    }
}

/// A typedef of a function type (`typedef int (handler)(int)`, kept as
/// `int (*)(int)` with size 0): pointers to it are `handler*`.
pub fn function_type(t: &super::proto::CType) -> bool {
    t.kind == TKind::Void && t.size == 0 && t.text.contains("(*)")
}

/// Does the code jump on to `c` (`c(x); return;`)? The binary did, so its
/// source didn't say `c` doesn't return (a compiler calls such functions
/// rather than jumping): no `noreturn` for it.
/// C text with its strings', character constants' and comments' contents
/// as spaces (their quotes kept), so a search finds only code.
fn blank_literals(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut it = t.chars().peekable();
    while let Some(ch) = it.next() {
        match ch {
            '"' | '\'' => {
                out.push(ch);
                while let Some(x) = it.next() {
                    if x == '\\' {
                        it.next();
                        out.push_str("  ");
                    } else if x == ch {
                        out.push(ch);
                        break;
                    } else {
                        out.push(if x == '\n' { '\n' } else { ' ' });
                    }
                }
            }
            '/' if it.peek() == Some(&'/') => {
                out.push(' ');
                for x in it.by_ref() {
                    if x == '\n' {
                        out.push('\n');
                        break;
                    }
                    out.push(' ');
                }
            }
            '/' if it.peek() == Some(&'*') => {
                out.push(' ');
                let mut prev = ' ';
                for x in it.by_ref() {
                    out.push(if x == '\n' { '\n' } else { ' ' });
                    if prev == '*' && x == '/' {
                        break;
                    }
                    prev = x;
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

/// How many arguments each call to `c` in the functions' text passes
/// (`c(a, f(b, c), "x,y")`: 3).
/// The type a call of `c` is taken in where its two results are taken
/// apart (`print::pair_type`): `{ unsigned __int128 pair_ = f(x); ... }`.
fn pair_given(funcs: &[Func], c: &str) -> Option<&'static str> {
    if crate::switches::on("KIRE_PAIR_CALLEES_AS_ONE") {
        return None;
    }
    ["unsigned __int128", "_Complex double"]
        .into_iter()
        .find(|t| funcs.iter().any(|f| f.text.contains(&format!("{{ {t} pair_ = {c}("))))
        // (Windows on ARM64: `print::PAIR_STRUCT`. Change 1023.)
        .or_else(|| funcs.iter().any(|f| f.text.contains(&format!("pair_ = __pair128_of({c}("))).then_some("__pair128"))
}

/// The type of a function nothing says anything of (an import) whose every
/// result goes into a `double` variable, or a `float` one: that, not an
/// `int64_t`, a number from another register converted. Change 1111,
/// `KIRE_FLOAT_RESULTS_AS_NUMBERS`.
fn float_given(funcs: &[Func], c: &str) -> Option<&'static str> {
    if crate::switches::on("KIRE_FLOAT_RESULTS_AS_NUMBERS") {
        return None;
    }
    let call = format!(" = {c}(");
    let mut found = None;
    for f in funcs {
        for l in f.text.lines().filter(|l| l.contains(&call)) {
            let var = l.trim_start().strip_suffix(l.split_once(&call)?.1)?.strip_suffix(&call)?;
            let t = ["double", "float"].into_iter().find(|t| f.text.contains(&format!("\n    {t} {var};\n")) || f.text.contains(&format!("{t} {var},")) || f.text.contains(&format!("{t} {var})")))?;
            if found.is_some_and(|x| x != t) {
                return None;
            }
            found = Some(t);
        }
    }
    found
}

/// `__pair128_of(f(x))` as `f(x)`, for an `f` declared to give the pair:
/// the macro is for a callee that may give a number, and C++, which an
/// older MSVC compiles the unit as, has no `_Generic`. Change 1023.
fn pair_as_given(text: String, c: &str) -> String {
    let what = format!("__pair128_of({c}(");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(i) = rest.find(&what) {
        out.push_str(&rest[..i]);
        let from = &rest[i + "__pair128_of(".len()..];
        let (mut depth, mut quote, mut skip, mut end) = (1, None, false, None);
        for (k, ch) in from.char_indices() {
            match (quote, ch) {
                _ if skip => skip = false,
                (Some(_), '\\') => skip = true,
                (Some(q), _) => {
                    if ch == q {
                        quote = None;
                    }
                }
                (None, '"' | '\'') => quote = Some(ch),
                (None, '(') => depth += 1,
                (None, ')') => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            out.push_str("__pair128_of(");
            rest = from;
            continue;
        };
        out.push_str(&from[..end]);
        rest = &from[end + 1..];
    }
    out + rest
}

fn call_arg_counts(funcs: &[Func], c: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let ident = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    for f in funcs {
        // (Not in a string or a comment: `"DuplicateHandle()"` names it.)
        let t = &blank_literals(&f.text);
        let mut from = 0;
        while let Some(i) = t[from..].find(c) {
            let at = from + i;
            from = at + c.len();
            if t[..at].chars().next_back().is_some_and(ident) || !t[from..].starts_with('(') {
                continue;
            }
            let (mut depth, mut args, mut any, mut quote) = (0i32, 0usize, false, None::<char>);
            let mut prev = ' ';
            for ch in t[from..].chars() {
                if let Some(q) = quote {
                    if ch == q && prev != '\\' {
                        quote = None;
                    }
                    prev = if prev == '\\' && ch == '\\' { ' ' } else { ch };
                    continue;
                }
                prev = ch;
                match ch {
                    '"' | '\'' => {
                        quote = Some(ch);
                        any = true;
                    }
                    '(' | '[' | '{' => {
                        depth += 1;
                        if depth > 1 {
                            any = true;
                        }
                    }
                    ')' | ']' | '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    ',' if depth == 1 => args += 1,
                    ch if !ch.is_whitespace() && depth >= 1 => any = true,
                    _ => {}
                }
            }
            out.push(if any { args + 1 } else { 0 });
        }
    }
    out
}

fn tail_called(funcs: &[Func], c: &str) -> bool {
    let call = format!("{c}(");
    let ret = format!("return {c}(");
    funcs.iter().any(|f| {
        let lines: Vec<&str> = f
            .text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        lines.iter().enumerate().any(|(i, l)| {
            l.starts_with(&ret)
                || (l.starts_with(&call) && lines.get(i + 1).is_some_and(|n| *n == "return;"))
        })
    })
}

/// `name*`, `name *` and `name var` (a type) with the tag, unless tagged
/// already.
fn tag_uses(text: &str, name: &str, tag: &str) -> String {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(name) {
        let before = &rest[..i];
        let after = &rest[i + name.len()..];
        let starts = !before.chars().next_back().is_some_and(ident);
        let ends = !after.chars().next().is_some_and(ident);
        // A type: a pointer to it, or a variable of it (`_stat64 st;`).
        let next = after.trim_start_matches(' ');
        let pointer = next.starts_with('*')
            || (next.len() < after.len()
                && next
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_'));
        let tagged =
            before.ends_with("struct ") || before.ends_with("union ") || before.ends_with("enum ");
        out.push_str(before);
        // (Not in a comment.)
        let line = out.rsplit('\n').next().unwrap_or("").trim_start();
        let comment = line.starts_with("//") || line.starts_with("/*");
        if starts && ends && pointer && !tagged && !comment {
            out.push_str(tag);
            out.push(' ');
        }
        out.push_str(name);
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msvc_lambda_type_names_as_the_unit_declares_them() {
        // The PDB's names of lambdas' types in a function, scopes and all,
        // as the unit declares them (`typedef struct lambda_H lambda_H;`):
        // the last lambda's (change 922).
        let t = "uint64_t f(_fwrite_internal::__l2::<lambda_26974eb5b2a9c8d7e6f50413a2b1c0d9>* this, \
                 common_flush_all::__l2::<lambda_ab61c0ffee0011223344556677889900>::()::__l4::<lambda_c586d1e2f3a4b5c6d7e8f90a1b2c3d4e>* action, \
                 struct <lambda_1f2e3d4c5b6a79881f2e3d4c5b6a7988>* p, int <lambda_x> q, g::__l5::<lambda_1>* r);";
        let got = lambda_names(t);
        assert!(got.contains("(lambda_26974eb5b2a9c8d7e6f50413a2b1c0d9* this,"), "{got}");
        assert!(got.contains(" lambda_c586d1e2f3a4b5c6d7e8f90a1b2c3d4e* action,"), "{got}");
        assert!(got.contains("struct lambda_1f2e3d4c5b6a79881f2e3d4c5b6a7988* p"), "{got}");
        // (Not a lambda's hex name: left.)
        assert!(got.contains("<lambda_x>"), "{got}");
        // (Numbered in its function, `<lambda_1>`: left with its scope,
        // change 929.)
        assert!(got.contains("g::__l5::<lambda_1>* r"), "{got}");
        assert_eq!(lambda_names("no lambdas"), "no lambdas");
    }

    /// An enum declared as an integer of its size: UCRT's one-byte
    /// `locale_status` as `uint8_t`, not `int32_t`, which moved the
    /// fields after it (change 956).
    #[test]
    fn an_enum_declared_by_its_size() {
        let mut env = TypeEnv::default();
        env.enums.insert("__crt_cached_ptd_host__locale_status".into(), 1);
        env.enums.insert("small".into(), 1);
        env.enumerators.insert("small".into(), vec![("NEG".into(), -1), ("POS".into(), 1)]);
        env.enums.insert("wide".into(), 2);
        env.enums.insert("plain".into(), 4);
        env.enums.insert("big".into(), 8);
        assert_eq!(enum_int(&env, "__crt_cached_ptd_host__locale_status"), "uint8_t");
        assert_eq!(enum_int(&env, "small"), "int8_t");
        assert_eq!(enum_int(&env, "wide"), "uint16_t");
        assert_eq!(enum_int(&env, "plain"), "int32_t");
        assert_eq!(enum_int(&env, "big"), "uint64_t");
        assert_eq!(enum_int(&env, "unknown"), "int32_t");
    }

    /// The arguments each call passes, nested calls, strings and all
    /// (change 501).
    #[test]
    fn arguments_counted() {
        let f = Func {
            name: "f".into(),
            signature: String::new(),
            head: String::new(),
            text: "{ x = F(a, g(b, c), \"p,(q\"); y = F(); z = oF(1); e(\"F()\"); /* F() */ return F(k[1, 2]); }".into(),
            locals: HashSet::default(),
            types: BTreeSet::new(),
        };
        assert_eq!(call_arg_counts(&[f], "F"), vec![3, 0, 1]);
    }

    /// Every SSE intrinsic the x86 lifter writes is one C that compiles
    /// defines (the SSE table, or lane by lane): not a call to a function
    /// no one has (`_mm_bsrli_si128` in the hold-out's recompiled code).
    #[test]
    fn x86_intrinsics_are_defined() {
        let src = include_str!("x86.rs");
        let mut missing = Vec::new();
        let mut names: Vec<&str> = src
            .match_indices("\"_mm_")
            .filter_map(|(i, _)| {
                let rest = &src[i + 1..];
                let end = rest.find('"')?;
                Some(&rest[..end])
            })
            .filter(|n| n.len() > 4 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        names.sort();
        names.dedup();
        for n in names {
            if !SSE.iter().any(|(s, _)| *s == n) && super::super::neon::sse(n).is_none() {
                missing.push(n);
            }
        }
        assert!(missing.is_empty(), "not defined: {missing:?}");
    }

    /// Every function the preamble defines is one the unit doesn't
    /// declare again (`int64_t __wsbh();` after its definition: "conflicting
    /// types", a MIPS SQLite function lost).
    #[test]
    fn preamble_functions_are_defined_names() {
        for line in HELPERS.lines() {
            let Some(rest) = line.strip_prefix("static inline ") else {
                continue;
            };
            let Some(open) = rest.find('(') else {
                continue;
            };
            let name = rest[..open].rsplit(' ').next().unwrap();
            assert!(DEFINED.contains(&name), "{name} isn't in DEFINED");
        }
    }

    /// A helper defined after an attribute is kept when used (change 593).
    #[test]
    fn a_parameter_named_class_is_no_type() {
        assert_eq!(c_words("if (class == 1) f(class x)"), "if (class == 1) f(struct x)");
    }

    #[test]
    fn helpers_after_an_attribute_kept() {
        let kept = used_only(HELPERS, "x = __getmxcsr();");
        assert!(kept.contains("__builtin_ia32_stmxcsr"), "{kept}");
        let none = used_only(HELPERS, "x = 1;");
        assert!(!none.contains("__builtin_ia32_stmxcsr"), "{none}");
    }

    #[test]
    fn a_unit() {
        let texts = vec![
            "// f at 0x10\nint32_t f(struct node* a1)\n{\n    int32_t eax_2;\n    int64_t rbx;\n\n    rbx = a1->next;\n    eax_2 = g.isra.0(rbx, counter);\n    if (eax_2 < 0) {\n        goto L_20;\n    }\n    return puts(\"x\");\nL_20:\n    return 0;\n}\n".to_string(),
        ];
        let mut env = TypeEnv::default();
        let (mine, _) = super::super::ctypes::parse_header(
            "struct node { int value; struct node *next; };",
            super::super::ctypes::Abi::new(8, false),
            &TypeEnv::default(),
        );
        env.extend(&mine);
        let names = Names {
            platform: None,
            proto: &|n| {
                (n == "puts")
                    .then(|| super::super::proto::library("puts", 8))
                    .flatten()
            },
            returns: &|n| (n == "g.isra.0" || n == "g_isra_0").then_some(true),
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|n| (n == "counter").then_some(4),
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &env, &names, &["g.isra.0".to_string()]);
        assert!(u.contains("struct node {\n    int value;\n    uint8_t _pad0[4];\n    struct node* next;\n} __attribute__((packed, aligned(8)));"), "{u}");
        assert!(u.contains("extern int32_t counter;"), "{u}");
        assert!(u.contains("int64_t g_isra_0();"), "{u}");
        // (No `const`: the decompiled code may write through what it marks.)
        assert!(u.contains("int puts(char* "), "{u}");
        assert!(u.contains("eax_2 = g_isra_0(rbx, counter);"), "{u}");
        assert!(u.contains("int32_t f(struct node* a1);"), "{u}");
    }

    /// Another program's `__m256` (SDL3's PDB, from `<immintrin.h>`) left
    /// to the preamble's own (change 928).
    #[test]
    fn another_programs_m256_left_to_the_preamble() {
        use super::super::ctypes::{Abi, DebugMember};
        let abi = Abi::new(8, false);
        let texts = vec!["// f at 0x10\nint32_t f(char* p)\n{\n    __m256 y;\n\n    y = *(__m256*)p;\n    return y.i32[0];\n}\n".to_string()];
        let mut env = TypeEnv::default();
        let m: DebugMember = ("field".into(), "m256_f32".into(), "float[8]".into(), Some(0), Some(32), None, None);
        env.add_debug_record("__m256", true, 32, &[m], abi);
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|_| None,
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &env, &names, &[]);
        assert!(!u.contains("m256_f32"), "{u}");
        assert!(!u.contains("typedef union __m256 __m256;"), "{u}");
    }


    /// A struct that a function's name takes (`_stat64` and `_stat64()`),
    /// declared by its tag, and a global's type with a C++ name declared
    /// as the C identifier the declaration names (change 924).
    #[test]
    fn types_of_function_names_and_globals_cpp_types_declared() {
        use super::super::ctypes::{Abi, DebugMember};
        let abi = Abi::new(8, false);
        let texts = vec![
            "// f at 0x10\nint32_t f(struct _stat64* a1)\n{\n    ns_box = 1;\n    return _stat64(0, a1);\n}\n".to_string(),
        ];
        let mut env = TypeEnv::default();
        let int: DebugMember = ("field".into(), "st_size".into(), "long long".into(), Some(0), Some(8), None, None);
        env.add_debug_record("_stat64", false, 8, &[int], abi);
        let val: DebugMember = ("field".into(), "_value".into(), "long".into(), Some(0), Some(4), None, None);
        env.add_debug_record("ns::box<long>", false, 4, &[val], abi);
        let boxed = env.parse_type("ns::box<long>", abi).expect("the record's type");
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|n| (n == "_stat64").then_some(true),
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|n| (n == "ns_box").then_some(4),
            global_type: &|n| (n == "ns_box").then(|| boxed.clone()),
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &env, &names, &["ns::box<long>".to_string()]);
        assert!(u.contains("struct _stat64 {"), "{u}");
        assert!(u.contains("struct ns__box_long {"), "{u}");
        assert!(u.contains("extern ns__box_long ns_box;"), "{u}");
        assert!(!u.contains("typedef struct box box;"), "{u}");
    }

    /// Calls through a class's vtable as calls of its vtable struct's
    /// members: the struct declared from the marks the calls carry, one
    /// name per slot (a const method's `_const`, two member types a
    /// union), the class's `vptr` also `vtbl` (change 850).
    #[test]
    fn vtable_structs_from_the_calls() {
        let m = super::super::print::VSLOT_MARK;
        let texts = vec![format!(
            "// f at 0x10\nint32_t f(struct shape* a1, int32_t a2)\n{{\n    int32_t r;\n\n    r = {m}struct shape|2||__fastcall|void*, int32_t, int32_t||8*/a1->vptr->area(a1, 0, a2);\n    r += {m}struct shape|1|||||8*/a1->vptr->area(a1);\n    r += {m}struct shape|1|||||8*/a1->vptr->area(a1);\n    r += {m}struct shape|4||||area_const|8*/a1->vptr->area(a1);\n    r += {m}struct shape|4||__stdcall|void*||8*/a1->vptr->area(a1);\n    return r;\n}}\n"
        )];
        let mut env = TypeEnv::default();
        let (mine, _) = super::super::ctypes::parse_header(
            "struct shape { void *vptr; int sides; };",
            super::super::ctypes::Abi::new(4, false),
            &TypeEnv::default(),
        );
        env.extend(&mine);
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|_| None,
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &env, &names, &[]);
        assert!(!u.contains("kire-vslot"), "{u}");
        assert!(
            u.contains(
                "struct shape__vtbl {\n    void* slot_0;\n    int64_t (*area)();\n    int64_t (__fastcall *area_2)(void*, int32_t, int32_t);\n    void* slot_3;\n    union { int64_t (__stdcall *area_4)(void*); int64_t (*area_const)(); };\n};"
            ),
            "{u}"
        );
        assert!(u.contains("    union { void* vptr; struct shape__vtbl* vtbl; };\n"), "{u}");
        assert!(u.contains("r = a1->vtbl->area_2(a1, 0, a2);"), "{u}");
        assert!(u.contains("r += a1->vtbl->area(a1);"), "{u}");
        assert!(u.contains("r += a1->vtbl->area_const(a1);"), "{u}");
        assert!(u.contains("r += a1->vtbl->area_4(a1);"), "{u}");
    }

    /// The rewriting of C's words leaves string literals as they are: an
    /// `assert`'s function and a C++ keyword in a message (change 858).
    #[test]
    fn string_literals_left_as_they_are() {
        let t = "void f(const char *s) // it's \"x\"\n{\n    g(\"const char *f(const char **const, ...)\", 'x', \"class != 1\");\n    h(\"a \\\" (...)\");\n}\n";
        let (code, lits) = string_literals_out(t);
        assert_eq!(lits.len(), 3, "{code}");
        let back = string_literals_back(&c_only(&code), &lits);
        assert!(back.contains("\"const char *f(const char **const, ...)\""), "{back}");
        assert!(back.contains("\"class != 1\""), "{back}");
        assert!(back.contains("\"a \\\" (...)\""), "{back}");
        assert!(back.starts_with("void f(char *s)"), "{back}");
    }

    /// MSVC's structured exception handling in the C that is compiled:
    /// `__try` and its kin not declared as globals, an `__except`'s
    /// filter as a value (change 467).
    #[test]
    fn seh_blocks_as_msvc_takes_them() {
        let texts = vec![
            "// f at 0x10\nint32_t f(void)\n{\n    int32_t r = 0;\n\n    __try {\n        __try {\n            r = g();\n        } __except (filter 0x409d36) {\n            r = 2;\n        }\n    } __finally {\n        h();\n    }\n    __try {\n        r = g();\n    } __except (EXCEPTION_EXECUTE_HANDLER) {\n        __leave;\n    }\n    return r;\n}\n".to_string(),
        ];
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|_| None,
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &TypeEnv::default(), &names, &[]);
        for w in ["__try", "__except", "__finally", "__leave", "filter", "EXCEPTION_EXECUTE_HANDLER"] {
            assert!(!u.contains(&format!("extern int64_t {w};")) && !u.contains(&format!("int64_t {w}();")), "{w}: {u}");
        }
        assert!(u.contains("} __except (1 /* filter 0x409d36 */) {"), "{u}");
        assert!(u.contains("} __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {"), "{u}");
        assert!(u.contains("int64_t g();"), "{u}");
    }

    /// A struct held whole whose record grew after it was put there (a
    /// C++ class's base that struct recovery gave more fields): laid out
    /// at the size C gives it, over the members after it, not before them.
    #[test]
    fn a_held_struct_that_grew() {
        let abi = super::super::ctypes::Abi::new(8, false);
        let (mine, _) = super::super::ctypes::parse_header(
            "struct B { void *vptr; long more[4]; };\n\
             struct D { struct B base_B; long own; };",
            abi,
            &TypeEnv::default(),
        );
        let mut env = TypeEnv::default();
        env.extend(&mine);
        // As when `base_B` was put there: B only its vtable pointer.
        let key = env
            .records
            .keys()
            .find(|k| k.ends_with('D'))
            .cloned()
            .expect("D");
        if let Some(d) = env.records.get_mut(&key) {
            d.fields[0].ty.size = 8;
            d.fields[1].offset = 8;
            d.size = 16;
        }
        let texts =
            vec!["// f at 0x10\nint64_t f(struct D* a1)\n{\n    return a1->own;\n}\n".to_string()];
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|_| None,
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &env, &names, &[]);
        let d = &u[u.find("struct D {").expect("declared")..];
        let d = &d[..d.find("aligned(8)));").expect("ends")];
        assert!(d.contains("union {"), "{d}");
        assert!(d.contains("uint8_t _pad0[8];"), "{d}");
        assert!(d.contains("long own;") || d.contains("int64_t own;"), "{d}");
    }

    #[test]
    fn a_return_through_a_pointer_is_no_declaration() {
        // (A function without variables whose first line returns through
        // a function pointer global: curl's `curl_url`.)
        let texts = vec![
            "// f at 0x10
void* f(void)
{
    return (*alloc_hook)(1, 88);
}
"
            .to_string(),
        ];
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|n| (n == "alloc_hook").then_some(8),
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &TypeEnv::default(), &names, &[]);
        assert!(u.contains("extern int64_t alloc_hook;"), "{u}");
    }

    #[test]
    fn a_pair_from_a_callee_declared_with_it() {
        let t = "{ __pair128 pair_ = __pair128_of(f(g(1), \")\")); a = pair_.lo; } __pair128_of(h(2))";
        assert_eq!(
            pair_as_given(t.into(), "f"),
            "{ __pair128 pair_ = f(g(1), \")\"); a = pair_.lo; } __pair128_of(h(2))"
        );
    }

    #[test]
    fn a_function_pointer_parameters_name_is_no_type() {
        // (Change 652: `enumerator` a parameter in one function, a global
        // another reads, not `typedef struct enumerator enumerator;`.)
        let texts = vec![
            "// f at 0x10
int64_t f(char* path, int64_t (*enumerator)(char*, void*), void* userdata)
{
    return enumerator(path, userdata);
}
"
            .to_string(),
            "// g at 0x20
int64_t g(void)
{
    int64_t (*h)(int64_t);

    h = 0;
    return enumerator;
}
"
            .to_string(),
        ];
        let names = Names {
            platform: None,
            proto: &|_| None,
            returns: &|_| None,
            float_ret: &|_| None,
            float_sig: &|_| None,
            ret_struct: &|_| None,
            natural: Natural::No,
            in_memory: &|_| None,
            global: &|n| (n == "enumerator").then_some(8),
            global_type: &|_| None,
            lib_function: &|_| None,
            noreturn: &|_| false,
            conv: &|_| None,
            api_conv: &|_| None,
        };
        let u = unit(&texts, &TypeEnv::default(), &names, &[]);
        assert!(!u.contains("typedef struct enumerator"), "{u}");
        assert!(u.contains("extern int64_t enumerator;"), "{u}");
        assert!(!u.contains("extern int64_t h;") && !u.contains("typedef struct h "), "{u}");
    }

    #[test]
    fn msvcs_throw_as_it_declares_it() {
        let c = cpp_throw("void _CxxThrowException(void* p, _s__ThrowInfo_* q);\nvoid f()\n{\n    _CxxThrowException(&e, g(1, 2));\n}\n");
        assert!(c.contains("#ifndef _MSC_VER\n") && !c.contains("_s__ThrowInfo_"), "{c}");
        assert!(c.contains("    _CxxThrowException((void*)(&e), (_ThrowInfo*)(g(1, 2)));\n"), "{c}");
    }

    #[test]
    fn cpp_references_words_and_operators() {
        assert_eq!(ident("UString::operator+="), "UString__operator_add_assign");
        assert_eq!(ident("operator=="), "operator_eq");
        assert_eq!(ident("std::operator+<char, T>"), "std__operator_add_char_T");
        assert_eq!(ident("std::operator==<char>"), "std__operator_eq_char");
        assert_eq!(ident("YAML::operator<<_add0"), "YAML__operator_shl_add0");
        assert_ne!(ident("AString::operator="), ident("AString::operator=="));
        assert_eq!(ident("my_operator"), "my_operator");
        // (`a && b` isn't one: before 1010 was committed it became `a * b`.)
        let b = "    PROPVARIANT& prop;\n    T&& x;\n    if (*rdx == 34 && rdx[k] == 34) {\n    a = b & c;\n";
        assert_eq!(local_refs(b), "    PROPVARIANT* prop;\n    T* x;\n    if (*rdx == 34 && rdx[k] == 34) {\n    a = b & c;\n");
        assert_eq!(cpp_words("f(this, new);\n"), "f(this_, new_);\n");
        assert_eq!(cpp_words("// this\n#define new 1\ng(\"this\");\n"), "// this\n#define new 1\ng(\"this\");\n");
        let u = "struct v {\n    int64_t (*Release)();\n};\nint64_t h();\nint f()\n{\n    return ((int64_t (*)())p)(1) + h() + (*p)();\n}\n";
        assert_eq!(
            cpp_any_params(u),
            "struct v {\n    int64_t (*Release)(...);\n};\nint64_t h(...);\nint f()\n{\n    return ((int64_t (*)(...))p)(1) + h() + (*p)();\n}\n"
        );
        // A name of signs alone renames nothing.
        assert_eq!(Renames::new(&["*".into(), "a::b".into()]).apply("a::b* p"), "a__b* p");
    }

    #[test]
    fn an_enum_that_is_an_integer_too_is_the_integer_in_cpp() {
        assert_eq!(
            super::cpp_enums("typedef int32_t OP;\nenum OP { OP_0 };\nenum Q { Q_0 };\nvoid f(enum OP op, enum Q q);\n"),
            "typedef int32_t OP;\nenum { OP_0 };\nenum Q { Q_0 };\nvoid f(OP op, enum Q q);\n"
        );
    }

    #[test]
    fn identifiers_of_cpp_names() {
        assert_eq!(ident("zoo::Dog"), "zoo__Dog");
        assert_eq!(ident("vector<Token*>"), "vector_Token_ptr");
        assert_eq!(ident("It<T, T const&, T**>::p"), "It_T_T_const_ref_T_ptr_ptr___p");
        assert_eq!(
            super::declared_names("void f(struct YAML::_Indent* a, struct b* c, class n::T<int, x::y> d);"),
            "void f(struct YAML___Indent* a, struct b* c, class n__T_int_x__y d);"
        );
        assert_eq!(super::declared_names("struct a { A::b c; }"), "struct a { A::b c; }");
        assert_eq!(super::declared_names("} catch (std::out_of_range) {"), "} catch (std__out_of_range) {");
        assert_eq!(ident("X::~X"), "X__dtor_X");
        assert_eq!(ident("f.isra.0"), "f_isra_0");
        // `operator delete[]` and `operator delete` stay two functions.
        assert_eq!(ident("delete[]"), "delete_array");
        assert_eq!(ident("delete"), "delete");
        assert_eq!(ident("f[abi:cxx11]"), "f_abi_cxx11");
    }

    #[test]
    fn bit_fields_laid_out_as_gcc_does() {
        // The padding counts the bytes bit-fields take as GCC does on
        // Linux; MinGW's compilers would give the three bits a whole
        // `unsigned int` (SQLite's `sqlite3InitInfo`): `gcc_struct`.
        let ty = |t: &str, size: u32| super::super::proto::CType {
            text: t.into(),
            size,
            kind: super::super::proto::TKind::Uint,
            pointee: None,
        };
        let f = |name: &str, offset: u32, t, bits| super::super::ctypes::Field {
            name: name.into(),
            offset,
            ty: t,
            bits,
        };
        let r = Record {
            name: "struct info".into(),
            size: 16,
            align: 8,
            union: false,
            fields: vec![
                f("tnum", 0, ty("unsigned int", 4), None),
                f("busy", 4, ty("unsigned char", 1), None),
                f("orphan", 8, ty("unsigned int", 4), Some((0, 1))),
                f("imposter", 8, ty("unsigned int", 4), Some((1, 1))),
            ],
            incomplete: false,
        };
        let t = record_text("struct info", &r, &Renames::default());
        // (A byte's bits as `unsigned char`: MSVC gives `unsigned int`'s
        // four bytes, change 959.)
        assert!(t.contains("unsigned char orphan : 1;"), "{t}");
        assert!(
            t.ends_with("} __attribute__((packed, aligned(8), gcc_struct));\n"),
            "{t}"
        );
        // Side by side in one unit: no anonymous union for them.
        assert!(!t.contains("union {"), "{t}");
        // One in the last bit of the unit, by its own byte as a PDB's are
        // (SDL3's `SDL_HashItem`, change 988).
        let r = Record {
            fields: vec![
                f("hash", 0, ty("unsigned int", 4), None),
                f("probe_len", 4, ty("unsigned int", 4), Some((0, 31))),
                f("live", 7, ty("unsigned int", 4), Some((7, 1))),
                f("next", 8, ty("unsigned int", 4), None),
            ],
            size: 12,
            align: 4,
            ..r
        };
        let hash = record_text("struct SDL_HashItem", &r, &Renames::default());
        // At the next byte, though this one has room.
        let r = Record {
            fields: vec![
                f("a", 0, ty("unsigned char", 1), Some((0, 5))),
                f("b", 1, ty("unsigned char", 1), Some((0, 4))),
            ],
            size: 2,
            align: 1,
            ..r
        };
        let t = record_text("struct two", &r, &Renames::default());
        assert!(t.contains("char a : 5;\n    unsigned char : 3;\n    unsigned char b : 4;"), "{t}");
        let t = hash;
        assert!(t.contains("unsigned int probe_len : 31;\n    unsigned int live : 1;\n    unsigned int next;"), "{t}");
    }

    #[test]
    fn anonymous_members_flattened_lay_out() {
        // C11's anonymous members, flattened into the record by the DWARF
        // reader (`s->x`, `s->z`): members that share bytes, bit fields
        // among them, as an anonymous union of structs; a union with an
        // anonymous struct's members (not all at 0) as one struct inside it.
        let ty = |t: &str, size: u32| super::super::proto::CType {
            text: t.into(),
            size,
            kind: super::super::proto::TKind::Int,
            pointee: None,
        };
        let f = |name: &str, offset: u32, t, bits| super::super::ctypes::Field {
            name: name.into(),
            offset,
            ty: t,
            bits,
        };
        let r = Record {
            name: "struct T".into(),
            size: 16,
            align: 8,
            union: false,
            fields: vec![
                f("n", 0, ty("int", 4), None),
                f("x", 8, ty("int", 4), None),
                f("y", 12, ty("int", 4), None),
                f("a", 8, ty("unsigned int", 4), Some((0, 4))),
                f("b", 8, ty("unsigned int", 4), Some((4, 4))),
                f("z", 8, ty("long", 8), None),
            ],
            incomplete: false,
        };
        let t = record_text("struct T", &r, &Renames::default());
        for m in [
            "int x;",
            "int y;",
            "long z;",
            "unsigned char a : 4;",
            "unsigned char b : 4;",
        ] {
            assert!(t.contains(m), "{m} missing:\n{t}");
        }
        assert_eq!(t.matches("union {").count(), 1, "{t}");
        let u = Record {
            name: "union U".into(),
            size: 8,
            align: 8,
            union: true,
            fields: vec![
                f("lo", 0, ty("unsigned int", 4), None),
                f("hi", 4, ty("unsigned int", 4), None),
                f("all", 0, ty("unsigned long", 8), None),
            ],
            incomplete: false,
        };
        let t = record_text("union U", &u, &Renames::default());
        assert!(t.starts_with("union U {\n    struct {\n"), "{t}");
        for m in ["unsigned int lo;", "unsigned int hi;", "unsigned long all;"] {
            assert!(t.contains(m), "{m} missing:\n{t}");
        }
    }
}
