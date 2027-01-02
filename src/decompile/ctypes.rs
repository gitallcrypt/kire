//! C declarations for the decompiler: structs, unions, enums, typedefs and
//! function prototypes, as people write them (a project's declarations)
//! or as debug information describes them, laid out for the binary's
//! architecture. The decompiler uses them to show `p->next->value` instead
//! of `*(int32_t*)(*(int64_t*)(a1 + 8) + 4)`.

use crate::hmap::{HashMap, HashSet};

use super::proto::{CType, Proto, ProtoParam, TKind, base_type, pointer_to};

/// The data model of a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Abi {
    /// Pointer size.
    pub ptr: u32,
    /// `long`: 4 on Windows and 32-bit targets, 8 on LP64.
    pub long: u32,
    /// Largest alignment of a scalar in a struct (4 for i386 System V,
    /// where `double` and `long long` members are 4-aligned).
    pub max_align: u32,
    /// `wchar_t`: 2 bytes on Windows, 4 elsewhere (change 1010; taken for
    /// 2 before, `KIRE_WCHAR_OF_WINDOWS`).
    pub wchar: u32,
}

impl Abi {
    pub fn new(ptr: u32, windows: bool) -> Abi {
        Abi {
            ptr,
            long: if windows || ptr == 4 { 4 } else { 8 },
            max_align: if ptr == 4 && !windows { 4 } else { 16 },
            wchar: if windows || crate::switches::on("KIRE_WCHAR_OF_WINDOWS") { 2 } else { 4 },
        }
    }
}

/// A member as debug information describes it: (kind, name, type, offset,
/// size, bit offset, bit size).
pub type DebugMember = (
    String,
    String,
    String,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
);

/// A parameter: its name (if any) and type.
type Param = (Option<String>, CType);

/// A member of a struct or union.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: String,
    pub offset: u32,
    pub ty: CType,
    /// Bit fields: (first bit, bits) in the unit at `offset`.
    pub bits: Option<(u32, u32)>,
}

/// A struct or union.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// As C names it: `struct node`, `union value`, or a debug-information
    /// name (`zoo::Point`).
    pub name: String,
    pub size: u32,
    pub align: u32,
    pub union: bool,
    pub fields: Vec<Field>,
    /// Declared but not defined (`struct foo;`).
    pub incomplete: bool,
}

impl Record {
    /// A C++ class as RTTI gives it: its vtable pointers and bases, but
    /// none of its members (nor its size: only what they take).
    pub fn layout_unknown(&self) -> bool {
        !self.fields.is_empty()
            && self.fields.iter().all(|f| {
                f.name == "vptr"
                    || f.name == "vbptr"
                    || f.name.starts_with("base_")
                    || f.name.starts_with("vtordisp_")
            })
    }
}

/// Types and prototypes by name.
#[derive(Clone, Debug, Default)]
pub struct TypeEnv {
    pub records: HashMap<String, Record>,
    pub typedefs: HashMap<String, CType>,
    /// Enumeration constants.
    pub constants: HashMap<String, i64>,
    /// Enum types: name -> size.
    pub enums: HashMap<String, u32>,
    /// Declared enum types' enumerators, in order: by the type's name
    /// (`enum mode`, or the typedef's for `typedef enum {...} mode`), so
    /// a value of that type prints as one (`s->mode = HEAD`).
    pub enumerators: HashMap<String, Vec<(String, i64)>>,
    /// Function prototypes declared by name (for calls to imports).
    pub funcs: HashMap<String, Proto>,
    /// Names in the order they were declared (for listing).
    pub order: Vec<(String, &'static str)>,
    /// C++ classes' virtual methods by vtable slot (the methods a class
    /// introduces; overrides are found in the base): name and signature
    /// (`double () const`).
    pub virtuals: HashMap<String, std::collections::BTreeMap<u32, (String, String)>>,
    /// Vtables (where an object's vptr points): the class, and where in
    /// the object the pointer to it is (0, or a base's in multiple
    /// inheritance).
    pub vtables: HashMap<u64, (String, i64)>,
    /// Global variables (debug information's): by address, name and type.
    pub globals: std::collections::BTreeMap<u64, (String, CType)>,
    /// Types of one name defined differently in two source files (BusyBox:
    /// ash's `struct var` and awk's `var`), by the file defining them: a
    /// function of that file takes its file's (`unit_overlay`). Change
    /// 744, `KIRE_UNIT_TYPES_OFF`.
    pub unit_defs: std::sync::Arc<HashMap<String, Vec<DebugType>>>,
    /// The structs and unions among those: one a function's file doesn't
    /// define is only declared for it. Change 978.
    pub several: std::sync::Arc<HashSet<String>>,
    /// Of `several`, those a struct defined once holds by value, as that
    /// one's file has them (`held_defs`): for a file that has neither.
    pub held: std::sync::Arc<Vec<DebugType>>,
    /// Which structs start with another (`print/derived.rs`).
    pub(crate) extends: super::print::Extends,
}

/// A problem in a declaration: the line (1-based) and what is wrong.
#[derive(Clone, Debug, PartialEq)]
pub struct DeclError {
    pub line: usize,
    pub message: String,
}

pub(crate) fn strip_quals(t: &str) -> &str {
    let mut t = t.trim();
    loop {
        let before = t;
        for q in ["const ", "volatile ", "restrict "] {
            t = t.strip_prefix(q).unwrap_or(t).trim_start();
        }
        t = t.strip_suffix(" const").unwrap_or(t).trim_end();
        if t == before {
            return t;
        }
    }
}

impl TypeEnv {
    /// The base a class starts with, as RTTI or debug information gives it
    /// (a `base_Visitor` member at 0) or struct recovery (`base`).
    pub fn base_at_start(&self, class: &str) -> Option<String> {
        let r = self.records.get(class)?;
        let b = r
            .fields
            .iter()
            .find(|f| f.offset == 0 && (f.name == "base" || f.name.starts_with("base_")))?;
        let t = b.ty.text.trim();
        let t = t
            .strip_prefix("struct ")
            .or_else(|| t.strip_prefix("class "))
            .unwrap_or(t)
            .trim();
        (t != class && !t.ends_with('*')).then(|| t.to_string())
    }

    /// Is `base` a base of `class` (or the class itself)?
    pub fn derives_from(&self, class: &str, base: &str) -> bool {
        let mut cur = class.to_string();
        for _ in 0..16 {
            if cur == base {
                return true;
            }
            match self.base_at_start(&cur) {
                Some(b) => cur = b,
                None => return false,
            }
        }
        false
    }

    /// The struct or union a type is (through typedefs), if it is one.
    pub fn record_of(&self, t: &CType) -> Option<&Record> {
        if t.kind != TKind::Aggregate || t.pointee.is_some() {
            return None;
        }
        self.record_named(&t.text, 0)
    }

    fn record_named(&self, name: &str, depth: u32) -> Option<&Record> {
        let n = strip_quals(name);
        if let Some(r) = self.records.get(n) {
            return Some(r).filter(|r| !r.incomplete || depth > 4);
        }
        for p in ["struct ", "union ", "class "] {
            if let Some(bare) = n.strip_prefix(p)
                && let Some(r) = self.records.get(bare)
            {
                return Some(r);
            }
            if let Some(r) = self.records.get(&format!("{p}{n}")) {
                return Some(r);
            }
        }
        if depth < 8
            && let Some(t) = self.typedefs.get(n)
            && t.text != n
        {
            return self.record_named(&t.text, depth + 1);
        }
        None
    }

    /// The field at `off` bytes into a record that a `w`-byte access
    /// (floating point or not) most likely means: one that starts there with
    /// that size, else the one that contains it.
    pub fn field_at<'r>(&self, r: &'r Record, off: u32, w: u32, fl: bool) -> Option<&'r Field> {
        let contains = |f: &&Field| {
            let size = f.ty.size.max(1);
            off >= f.offset && off < f.offset + size && f.bits.is_none()
        };
        let exact = r.fields.iter().filter(contains).find(|f| {
            f.offset == off
                && f.ty.holds(w)
                && f.ty.is_float() == fl
                && f.ty.kind != TKind::Aggregate
        });
        // (Not an empty base sharing the place of what is wider: `_M_start`
        // of a `std::vector`, `_M_p` of a `std::string`, each behind an
        // allocator of one byte: `*(int64_t*)&this->m_names`. Change 1017,
        // `KIRE_EMPTY_BASES_FIRST`.)
        let holds = |f: &&Field| {
            f.offset + f.ty.size >= off + w || f.ty.size > 1 || !f.name.starts_with("base_")
        };
        let holds = |f: &&Field| contains(f) && (holds(f) || crate::switches::on("KIRE_EMPTY_BASES_FIRST"));
        exact
            .or_else(|| {
                r.fields
                    .iter()
                    .filter(contains)
                    .find(|f| f.offset == off && f.ty.holds(w))
            })
            .or_else(|| r.fields.iter().find(holds))
            .or_else(|| r.fields.iter().find(contains))
    }

    /// Add what another environment declares (later ones win).
    pub fn extend(&mut self, other: &TypeEnv) {
        // (A record the debug information defines, `in6_addr`, hides the
        // built-in C library's of its name, kept as `struct in6_addr`: both
        // had stayed, and the decompiled code named the built-in's members,
        // `sin6_addr.s6_addr[4]` (a glibc macro), where the unit declares
        // the debug information's `__in6_u` (17 of c750's first errors:
        // BusyBox's `INET6_resolve`, curl's `Curl_resolv`). Change 752,
        // `KIRE_LIB_RECORD_SHADOW_OFF`.)
        // (Where the debug information's members are all of types it
        // doesn't describe, `union {...} __in6_u`, and the built-in's
        // record is as big: the built-in's members under the debug
        // information's name, `s6_addr`, as glibc's macro reads.)
        let shadow = !crate::switches::on("KIRE_LIB_RECORD_SHADOW_OFF");
        for (k, v) in &other.records {
            if !v.incomplete || !self.records.contains_key(k) {
                let mut v = v.clone();
                if shadow && !v.incomplete && !k.contains(' ') {
                    let tag = if v.union { "union" } else { "struct" };
                    if let Some(lib) = self.records.remove(&format!("{tag} {k}"))
                        && !lib.incomplete
                        && lib.size == v.size
                        && !lib.fields.is_empty()
                        && !v.fields.is_empty()
                        && v.fields.iter().all(|f| f.ty.text.contains("{...}"))
                    {
                        v.fields = lib.fields;
                    }
                }
                self.records.insert(k.clone(), v);
            }
        }
        self.typedefs.extend(other.typedefs.clone());
        self.constants.extend(other.constants.clone());
        self.enums.extend(other.enums.clone());
        self.enumerators.extend(other.enumerators.clone());
        self.funcs.extend(other.funcs.clone());
        self.order.extend(other.order.iter().cloned());
        for (k, v) in &other.virtuals {
            self.virtuals
                .entry(k.clone())
                .or_default()
                .extend(v.clone());
        }
        self.vtables.extend(other.vtables.clone());
        self.globals.extend(other.globals.clone());
        if !other.unit_defs.is_empty() {
            self.unit_defs = other.unit_defs.clone();
            self.several = other.several.clone();
            self.held = other.held.clone();
        }
    }

    /// Functions (address, source file) and the file whose types each sees
    /// (`unit_defs`' name for it; "": one that defines none).
    pub fn files_of(&self, funcs: impl Iterator<Item = (u64, String)>) -> HashMap<u64, String> {
        // (The same file however each names it: GCC's types under the
        // path it was given, `shell/ash.c`, its functions' under the whole
        // one, `/root/bb/src/shell/ash.c`.)
        let mut known: HashMap<String, Option<String>> = HashMap::default();
        let mut out = HashMap::default();
        for (a, f) in funcs {
            let k = known
                .entry(f)
                .or_insert_with_key(|f| {
                    if self.unit_defs.contains_key(f) {
                        return Some(f.clone());
                    }
                    self.unit_defs.keys().filter(|k| same_file(k, f)).max().cloned()
                })
                .clone();
            match k {
                Some(k) => {
                    out.insert(a, k);
                }
                // (A file that defines none of them: it sees none.)
                None if !self.several.is_empty() => {
                    out.insert(a, String::new());
                }
                None => {}
            }
        }
        out
    }

    /// The types as a function of `file` sees them: where a name is
    /// defined differently in two files (`unit_defs`), that file's
    /// definition; the rest as they are. None: nothing differs for it.
    pub fn unit_overlay(&self, file: &str, abi: Abi) -> Option<TypeEnv> {
        let none = Vec::new();
        let defs = match self.unit_defs.get(file) {
            Some(d) => d,
            None if self.several.is_empty() => return None,
            None => &none,
        };
        let mut env = self.clone();
        // (Another file's struct of the name isn't this one's: BusyBox's
        // `get_cred_or_die`, in `mailutils`, was given `hdparm`'s
        // `globals`.)
        for n in self.several.iter() {
            if let Some(r) = env.records.get_mut(n) {
                (r.size, r.incomplete) = (0, true);
                r.fields.clear();
            }
        }
        // (One another struct holds, `struct ring_buf rbuf;` in OpenSSL's
        // `quic_sstream_st`: that one's.)
        let mut all: Vec<DebugType> = self
            .held
            .iter()
            .filter(|t| !defs.iter().any(|d| d.name == t.name))
            .cloned()
            .collect();
        all.extend(defs.iter().cloned());
        env.define(&all, abi);
        // (The globals of such a type, as big as this file's: `[1].ns[4]`
        // for a field past the other's end.)
        let names: HashSet<&str> = self.several.iter().map(|n| n.as_str()).chain(defs.iter().map(|t| t.name.as_str())).collect();
        let again: Vec<(u64, String)> = env
            .globals
            .iter()
            .filter(|(_, (_, t))| {
                t.text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| names.contains(w))
            })
            .map(|(a, (_, t))| (*a, t.text.clone()))
            .collect();
        for (a, text) in again {
            if let Some(ty) = env.parse_type(&text, abi)
                && let Some(g) = env.globals.get_mut(&a)
                && (ty.size > 0 || ty.kind == TKind::Pointer)
            {
                g.1 = ty;
            }
        }
        Some(env)
    }

    /// These definitions in place of what the types have of their names.
    pub fn define(&mut self, defs: &[DebugType], abi: Abi) {
        for t in defs {
            self.records.remove(&t.name);
            self.typedefs.remove(&t.name);
            self.enums.remove(&t.name);
            self.enumerators.remove(&t.name);
        }
        for t in defs {
            match t.kind.as_str() {
                "class" | "struct" | "union" => self.declare_record(&t.name, t.size, t.kind == "union"),
                "enum" => {
                    self.enums.insert(t.name.clone(), t.size.max(1));
                    if !t.enumerators.is_empty() {
                        self.enumerators.insert(t.name.clone(), t.enumerators.clone());
                    }
                }
                _ => {}
            }
        }
        for _ in 0..2 {
            for t in defs.iter().filter(|t| t.kind == "typedef") {
                if let Some(u) = &t.underlying
                    && let Some(ty) = self.parse_type(u, abi)
                    && (ty.size > 0 || matches!(ty.kind, TKind::Pointer | TKind::Void))
                {
                    self.typedefs.insert(t.name.clone(), ty);
                }
            }
        }
        for t in defs {
            if matches!(t.kind.as_str(), "class" | "struct" | "union") {
                self.records.remove(&t.name);
                self.declare_record(&t.name, t.size, t.kind == "union");
                self.add_debug_record(&t.name, t.kind == "union", t.size, &t.members, abi);
            }
        }
    }

    /// Debug information's global variables: (address, name, type as C++
    /// writes it). Those whose type isn't understood are left out.
    pub fn add_globals(&mut self, globals: &[(u64, String, String)], abi: Abi) {
        for (a, n, t) in globals {
            if let Some(ty) = self.parse_type(t, abi).filter(|t| t.size > 0) {
                self.globals.insert(*a, (n.clone(), ty));
            }
        }
    }

    /// The global variable `a` is in: its address, name and type.
    pub fn global_at(&self, a: u64) -> Option<(u64, &str, &CType)> {
        let (s, (n, t)) = self.globals.range(..=a).next_back()?;
        (a < s + t.size.max(1) as u64).then_some((*s, n.as_str(), t))
    }

    /// Add what `other` declares and this doesn't (a struct only declared
    /// here is filled in from `other`'s complete one). Vtables stay: their
    /// addresses are another binary's.
    pub fn fill_from(&mut self, other: &TypeEnv) {
        // (Not a name this defines as another kind: the corpus's project
        // holds 38 programs, and BusyBox's `struct action` beside OpenSSL's
        // own `enum action` made units that declare both ("'action'
        // defined as wrong kind of tag", 13 OpenSSL first errors). Change
        // 750, `KIRE_OTHER_KINDS_KEPT`.)
        let keep_all = crate::switches::on("KIRE_OTHER_KINDS_KEPT");
        let mine = |k: &String, records: bool, typedefs: bool, enums: bool| {
            !keep_all
                && ((!records && self.records.contains_key(k))
                    || (!typedefs && self.typedefs.contains_key(k))
                    || (!enums && self.enums.contains_key(k)))
        };
        let skip_records: crate::hmap::HashSet<&String> =
            other.records.keys().filter(|k| !self.records.contains_key(*k) && mine(k, true, false, false)).collect();
        let skip_typedefs: crate::hmap::HashSet<&String> =
            other.typedefs.keys().filter(|k| !self.typedefs.contains_key(*k) && mine(k, false, true, false)).collect();
        let skip_enums: crate::hmap::HashSet<&String> =
            other.enums.keys().filter(|k| !self.enums.contains_key(*k) && mine(k, false, false, true)).collect();
        for (k, v) in &other.records {
            if skip_records.contains(k) {
                continue;
            }
            let missing = self
                .records
                .get(k)
                .is_none_or(|r| r.incomplete && !v.incomplete);
            if missing {
                self.records.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in &other.typedefs {
            if skip_typedefs.contains(k) {
                continue;
            }
            self.typedefs.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for (k, v) in &other.constants {
            self.constants.entry(k.clone()).or_insert(*v);
        }
        for (k, v) in &other.enums {
            if skip_enums.contains(k) {
                continue;
            }
            self.enums.entry(k.clone()).or_insert(*v);
        }
        for (k, v) in &other.enumerators {
            if skip_enums.contains(k) {
                continue;
            }
            self.enumerators
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
        for (k, v) in &other.virtuals {
            self.virtuals.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    /// The virtual method in `slot` of class `r`'s vtable: its own, or a
    /// base's at offset 0 (which shares the vtable).
    pub fn virtual_method(&self, r: &Record, slot: u32) -> Option<(String, String)> {
        let mut r = r;
        for _ in 0..8 {
            if let Some(n) = self.virtuals.get(&r.name).and_then(|m| m.get(&slot)) {
                return Some(n.clone());
            }
            let base = r
                .fields
                .iter()
                .find(|f| f.offset == 0 && f.name.starts_with("base_"))?;
            r = self.record_of(&base.ty)?;
        }
        None
    }

    /// A type written as C names it (`const struct node*`, `char[16]`,
    /// `unsigned long`, `zoo::Point`, `int (*)(int)`).
    pub fn parse_type(&self, text: &str, abi: Abi) -> Option<CType> {
        // An array of function pointers as debug information writes it
        // (`int (*)(sqlite3*)[2]`): the element, then the dimensions.
        let t = text.trim();
        if t.ends_with(']') {
            let mut open = t.len();
            while t[..open].ends_with(']')
                && let Some(o) = t[..open].rfind('[')
            {
                open = o;
            }
            let elem = t[..open].trim_end();
            if elem.ends_with(')') && elem.contains("(*)") {
                let mut ty = self.parse_type(elem, abi)?;
                let dims: Vec<u32> = t[open..]
                    .split(']')
                    .filter_map(|d| d.trim_start_matches('[').trim().parse().ok())
                    .collect();
                for n in dims.iter().rev() {
                    ty = CType {
                        text: format!("{}[{n}]", ty.text),
                        size: ty.size * n,
                        kind: TKind::Aggregate,
                        pointee: Some(Box::new(ty)),
                    };
                }
                return Some(ty);
            }
        }
        // (A reference to an array, `int[256]&`, what a lambda captures one
        // by: used as a pointer to its first. Change 1075,
        // `KIRE_ARRAY_REFERENCES_OFF`.)
        if let Some(array) = t.strip_suffix('&').map(|t| t.trim_end_matches('&').trim_end())
            && array.ends_with(']')
            && let Some(open) = array.find('[')
            && let Some(close) = array[open..].find(']')
            && !crate::switches::on("KIRE_ARRAY_REFERENCES_OFF")
        {
            let (elem, rest) = (array[..open].trim_end(), &array[open + close + 1..]);
            let to = if rest.is_empty() { format!("{elem}*") } else { format!("{elem} (*){rest}") };
            return self.parse_type(&to, abi);
        }
        // (A type without a name, a lambda's, `?*` as the DWARF reader
        // writes it: `void*`. Change 1016, `KIRE_MEMBER_POINTERS_KEPT`.)
        let bare = t.strip_prefix("const ").unwrap_or(t);
        if let Some(marks) = bare.strip_prefix('?')
            && marks.starts_with(['*', '&'])
            && marks.bytes().all(|c| b"*& const".contains(&c))
            && !crate::switches::on("KIRE_MEMBER_POINTERS_KEPT")
        {
            return self.parse_type(&format!("void{}", marks.replace("&&", "*").replace('&', "*")), abi);
        }
        // (A pointer to a member, `void (std::_Undefined_class*) ::*` as the
        // DWARF reader writes it, which C has no type for: the Itanium
        // ABI's words, a function's address (or vtable slot) and what is
        // added to `this`; a data member's its offset. Change 1016,
        // `KIRE_MEMBER_POINTERS_KEPT`.)
        if let Some(of) = t.strip_suffix("::*")
            && !crate::switches::on("KIRE_MEMBER_POINTERS_KEPT")
        {
            let word = base_type(&format!("int{}_t", 8 * abi.ptr), abi.ptr);
            return Some(if of.trim_end().ends_with(')') {
                CType {
                    text: format!("{}[2]", word.text),
                    size: 2 * abi.ptr,
                    kind: TKind::Aggregate,
                    pointee: Some(Box::new(word)),
                }
            } else {
                word
            });
        }
        let toks = tokenize(text).ok()?;
        let mut p = Parser::new(toks, abi, self, true);
        let base = p.specifiers().ok()??;
        let d = p.declarator(true).ok()?;
        if p.i < p.toks.len() {
            return None;
        }
        let mut ty = p.build(base, &d).1;
        // (A library class's name for a pointer to what it holds,
        // `std::_Vector_base<X, std::allocator<X> >::pointer`: `X*`. Change
        // 1017, `KIRE_POINTER_TYPEDEFS_KEPT`.)
        if (t.ends_with(">::pointer") || t.ends_with(">::const_pointer"))
            && ty.kind == TKind::Pointer
            && let Some(to) = ty.pointee.as_deref().filter(|p| !p.text.is_empty() && !p.text.contains(['(', '[']))
            && !crate::switches::on("KIRE_POINTER_TYPEDEFS_KEPT")
        {
            let c = if t.starts_with("const ") { " const" } else { "" };
            ty.text = format!("{}*{c}", to.text);
        }
        Some(ty)
    }

    /// Alignment of a type.
    pub fn align_of(&self, t: &CType, abi: Abi) -> u32 {
        let a = match t.kind {
            TKind::Aggregate => match &t.pointee {
                Some(e) => self.align_of(e, abi),
                None => self.record_of(t).map(|r| r.align).unwrap_or(1),
            },
            TKind::Void => 1,
            _ => t.size.clamp(1, 16),
        };
        a.min(abi.max_align).max(1)
    }

    /// A struct described by debug information: its members (kind, name,
    /// type as text, offset, size, bit offset, bit size), as stored in a
    /// project's `type_members` (fields, bases, vtable pointers).
    pub fn add_debug_record(
        &mut self,
        name: &str,
        union: bool,
        size: u32,
        members: &[DebugMember],
        abi: Abi,
    ) {
        let mut fields = Vec::new();
        for (kind, mname, ty, offset, msize, bit_off, bit_size) in members {
            let Some(offset) = *offset else { continue };
            let (fname, t) = match kind.as_str() {
                "field" => {
                    let t = self
                        .parse_type(ty, abi)
                        .unwrap_or_else(|| opaque(ty, msize.unwrap_or(0)));
                    (mname.clone(), t)
                }
                // A base class: a member named after it.
                "base" | "virtual base" => {
                    let t = self
                        .parse_type(mname, abi)
                        .unwrap_or_else(|| opaque(mname, msize.unwrap_or(0)));
                    (base_member_name(mname), t)
                }
                // MSVC's pointer to the virtual-base table is a vptr kind
                // too: `vbptr`.
                "vptr" => (
                    if mname.contains("vbptr") {
                        "vbptr".to_string()
                    } else {
                        "vptr".to_string()
                    },
                    pointer_to(base_type("void", abi.ptr), abi.ptr),
                ),
                _ => continue,
            };
            let mut t = t;
            // (An enum's typedef of a struct's name, `h1_tunnel_state
            // tunnel_state;` in curl's `struct h1_tunnel_state`: C Kire
            // writes has the name for the struct, so a number as wide.
            // Change 979.)
            if t.kind == TKind::Aggregate
                && self.enums.contains_key(ty.trim())
                && let Some(s @ (1 | 2 | 4 | 8)) = msize
                && *s != t.size
            {
                t = base_type(&format!("int{}_t", 8 * s), abi.ptr);
            }
            if t.size == 0
                && let Some(s) = msize
            {
                t.size = *s;
            }
            let bits = match (bit_off, bit_size) {
                (Some(o), Some(b)) => Some((*o, *b)),
                (None, Some(b)) => Some((0, *b)),
                _ => None,
            };
            fields.push(Field {
                name: fname,
                offset,
                ty: t,
                bits,
            });
        }
        // MSVC's vtordisp: 4 bytes just before a virtual base (an
        // adjustment for virtual calls while constructing), in the padding
        // when the class needs one.
        if fields.iter().any(|f| f.name == "vbptr") {
            let vbases: Vec<(u32, String)> = members
                .iter()
                .filter(|m| m.0 == "virtual base")
                .filter_map(|m| {
                    let short = m.1.rsplit("::").next().unwrap_or(&m.1);
                    Some((m.3?, format!("vtordisp_{short}")))
                })
                .collect();
            for (o, n) in vbases {
                if o >= 4
                    && !fields
                        .iter()
                        .any(|f| f.offset < o && f.offset + f.ty.size.max(1) > o - 4)
                {
                    fields.push(Field {
                        name: n,
                        offset: o - 4,
                        ty: base_type("int", 4),
                        bits: None,
                    });
                }
            }
            fields.sort_by_key(|f| f.offset);
        }
        let align = self.fields_align(&fields, size, abi);
        self.records.insert(
            name.to_string(),
            Record {
                name: name.to_string(),
                size,
                align,
                union,
                fields,
                incomplete: false,
            },
        );
    }

    /// The alignment a struct's members give it.
    /// (No more than the members' places and the size allow: a member
    /// at offset 4 isn't 8-aligned, whatever its type says, nor is a
    /// struct of 20 bytes. OpenSSL's `RSA_PSS_PARAMS_30`: an anonymous
    /// 8-byte struct written `uint64_t` at 4 had made it 8-aligned, 24
    /// bytes, and every member of `rsa_st` after it 4 bytes late.)
    fn fields_align(&self, fields: &[Field], size: u32, abi: Abi) -> u32 {
        let fits = |n: u32| {
            if n == 0 {
                u32::MAX
            } else {
                1 << n.trailing_zeros()
            }
        };
        fields
            .iter()
            .map(|f| self.align_of(&f.ty, abi).min(fits(f.offset)))
            .max()
            .unwrap_or(1)
            .min(fits(size))
            .max(1)
    }

    /// Alignments settled of `late`, records with a member whose own type
    /// came after them and had only its size then: 8 for the 16 bytes of
    /// characters and a pointer in 32-bit MSVC's `std::string`, which is
    /// 4-aligned, so that a struct with one at offset 20 had it at 24 in
    /// the C. Change 1090, `KIRE_ALIGN_BY_ORDER`.
    fn settle_aligns(&mut self, late: &[String], abi: Abi) {
        if crate::switches::on("KIRE_ALIGN_BY_ORDER") {
            return;
        }
        for _ in 0..16 {
            let mut changed = false;
            for n in late {
                let Some(r) = self.records.get(n) else { continue };
                let align = self.fields_align(&r.fields, r.size, abi);
                if align != r.align
                    && let Some(r) = self.records.get_mut(n)
                {
                    r.align = align;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// Register a record's name and size before its members are known (so
    /// members can refer to records declared later).
    pub fn declare_record(&mut self, name: &str, size: u32, union: bool) {
        self.records.entry(name.to_string()).or_insert(Record {
            name: name.to_string(),
            size,
            align: size.clamp(1, 8).next_power_of_two().min(8),
            union,
            fields: Vec::new(),
            incomplete: false,
        });
    }

    /// C text of the records, typedefs and prototypes (for showing what was
    /// understood).
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, what) in &self.order {
            match *what {
                "record" => {
                    if let Some(r) = self.records.get(name) {
                        if r.incomplete {
                            out.push(format!("{}; (declared, not defined)", r.name));
                            continue;
                        }
                        let mut s = format!("{} {{ /* {} bytes */\n", r.name, r.size);
                        for f in &r.fields {
                            let bits = f
                                .bits
                                .map(|(o, b)| format!(" : {b} (bit {o})"))
                                .unwrap_or_default();
                            s += &format!(
                                "    /* {:#x} */ {}{bits};\n",
                                f.offset,
                                f.ty.declare(&f.name)
                            );
                        }
                        s += "};";
                        out.push(s);
                    }
                }
                "typedef" => {
                    if let Some(t) = self.typedefs.get(name) {
                        let members = self
                            .enumerators
                            .get(name)
                            .filter(|_| !t.text.starts_with("enum "))
                            .map(|m| {
                                let m: Vec<String> =
                                    m.iter().map(|(n, v)| format!("{n} = {v}")).collect();
                                format!(" /* enum {{ {} }} */", m.join(", "))
                            })
                            .unwrap_or_default();
                        out.push(format!(
                            "typedef {};{members} /* {} bytes */",
                            t.declare(name),
                            t.size
                        ));
                    }
                }
                "enum" => {
                    // (`name` is `enum mode`.)
                    let members = self
                        .enumerators
                        .get(name)
                        .map(|m| {
                            m.iter()
                                .map(|(n, v)| format!("{n} = {v}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .map(|m| format!(" {{ {m} }}"))
                        .unwrap_or_default();
                    out.push(format!(
                        "{name}{members}; /* {} bytes */",
                        self.enums.get(name).unwrap_or(&4)
                    ));
                }
                "function" => {
                    if let Some(p) = self.funcs.get(name) {
                        // (The convention, when not the default: as given.)
                        let conv = match (p.reg_args, p.regparm) {
                            (1, false) => "__thiscall ",
                            (2, false) => "__fastcall ",
                            _ => "",
                        };
                        out.push(format!("{};", p.declaration(&format!("{conv}{name}"))));
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// A type as debug information describes it (one row of a project's
/// `types`, with its `type_members`).
#[derive(Clone, Debug, Default)]
pub struct DebugType {
    /// class, struct, union, enum, typedef
    pub kind: String,
    pub name: String,
    pub size: u32,
    /// Typedefs: the type it names.
    pub underlying: Option<String>,
    pub members: Vec<DebugMember>,
    /// Virtual methods it introduces: (vtable slot, (name, signature)).
    pub virtuals: Vec<(u32, (String, String))>,
    /// Its vtables: (address, where in the object the pointer to it is).
    pub vtables: Vec<(u64, i64)>,
    /// An enum's enumerators: (name, value), in order.
    pub enumerators: Vec<(String, i64)>,
}

/// The types debug information describes, for the decompiler.
/// MSVC's own `__m128` union, which the C Kire writes declares itself
/// (its kin, `__m128i` and the rest, it doesn't: kept as the debug
/// information has them).
fn vector_union(name: &str) -> bool {
    name == "__m128"
}

/// A class's name with its namespace, alone (no pointer, no function): what
/// a typedef of a class only declared names.
fn declared_only(u: &str) -> Option<&str> {
    let n = strip_quals(u);
    let n = ["struct ", "class ", "union "].iter().find_map(|k| n.strip_prefix(k)).unwrap_or(n);
    let head = n.split('<').next().unwrap_or(n);
    (head.contains("::")
        && head.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b':')
        && (n.len() == head.len() || n.ends_with('>')))
    .then_some(n)
}

pub fn debug_env(types: &[DebugType], abi: Abi) -> TypeEnv {
    let mut env = TypeEnv::default();
    for t in types {
        for &(a, o) in &t.vtables {
            env.vtables.insert(a, (t.name.clone(), o));
        }
        // (Not MSVC's own `__m128` union: the C Kire writes declares the
        // type itself, without its members, so `c128.m128_f32
        // [1]` (x64 SDL3's `SDL_FillSurfaceRect4SSE`) wasn't C cl takes:
        // a struct nothing describes is read by offset. Change 637,
        // `KIRE_PDB_VECTOR_UNIONS_KEEP`.)
        if vector_union(&t.name) && !crate::switches::on("KIRE_PDB_VECTOR_UNIONS_KEEP")
        {
            continue;
        }
        match t.kind.as_str() {
            "class" | "struct" | "union" if t.size > 0 => {
                env.declare_record(&t.name, t.size, t.kind == "union")
            }
            "enum" => {
                env.enums.insert(t.name.clone(), t.size.max(1));
                // Its enumerators, for values of its type printed by name
                // (`c == BLUE`), as declared enums' are; under both the
                // bare name and `enum NAME`.
                if !t.enumerators.is_empty() && !crate::switches::on("KIRE_DEBUG_ENUMS_OFF") {
                    env.enumerators
                        .insert(t.name.clone(), t.enumerators.clone());
                    if !t.name.starts_with("enum ") && !t.name.contains("::") {
                        env.enumerators
                            .insert(format!("enum {}", t.name), t.enumerators.clone());
                    }
                }
            }
            _ => {}
        }
    }
    // Typedefs (at least twice, and while there are more: one may name
    // another declared later).
    // (Of a class only declared, `std::ostream`: a name for a struct nothing
    // describes, else members and parameters say `std::ostream*`, which
    // isn't C. Change 1012, `KIRE_TYPEDEF_OF_DECLARED_OFF`.)
    let declared_off = crate::switches::on("KIRE_TYPEDEF_OF_DECLARED_OFF");
    for pass in 0..8 {
        let before = env.typedefs.len();
        for t in types.iter().filter(|t| t.kind == "typedef") {
            if let Some(u) = &t.underlying
                && let Some(ty) = env.parse_type(u, abi)
                && (ty.size > 0 || matches!(ty.kind, TKind::Pointer | TKind::Void))
            {
                env.typedefs.insert(t.name.clone(), ty);
            } else if pass > 0
                && let Some(u) = &t.underlying
                && !declared_off
                && !env.typedefs.contains_key(&t.name)
                && let Some(u) = declared_only(u)
                && env.records.get(u).is_none_or(|r| r.incomplete)
            {
                env.records.entry(u.to_string()).or_insert_with(||
                    Record {
                        name: u.to_string(),
                        size: 0,
                        align: 1,
                        union: false,
                        fields: Vec::new(),
                        incomplete: true,
                    },
                );
                env.typedefs.insert(
                    t.name.clone(),
                    CType { text: format!("struct {u}"), size: 0, kind: TKind::Aggregate, pointee: None },
                );
            }
        }
        if pass >= 1 && env.typedefs.len() == before {
            break;
        }
    }
    let mut settled: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut late: Vec<String> = Vec::new();
    for t in types {
        if matches!(t.kind.as_str(), "class" | "struct" | "union")
            && t.size > 0
            && !(vector_union(&t.name) && !crate::switches::on("KIRE_PDB_VECTOR_UNIONS_KEEP"))
        {
            env.add_debug_record(&t.name, t.kind == "union", t.size, &t.members, abi);
            // (One with a member not known yet, or that has one.)
            let known = |f: &Field| {
                f.ty.kind != TKind::Aggregate
                    || env.record_of(f.ty.pointee.as_deref().unwrap_or(&f.ty)).is_none_or(|r| settled.contains(&r.name))
            };
            if env.records.get(&t.name).is_some_and(|r| r.fields.iter().all(known)) {
                settled.insert(t.name.clone());
            } else {
                late.push(t.name.clone());
            }
            if !t.virtuals.is_empty() {
                let slots = env.virtuals.entry(t.name.clone()).or_default();
                slots.extend(t.virtuals.iter().cloned());
                // (The Itanium C++ ABI's two destructors, `iter->~Iterator()`
                // and the one that frees too, `delete iter;`, in the slot
                // after: only the first in clang's debug information and
                // neither in GCC's, where a class with no base has just two
                // slots without a method. Change 1042,
                // `KIRE_DELETE_SLOT_OFF`.)
                if abi.wchar == 4 && !crate::switches::on("KIRE_DELETE_SLOT_OFF") {
                    let class = t.name.split('<').next().unwrap_or(&t.name);
                    let class = class.rsplit("::").next().unwrap_or(class).to_string();
                    let said = t.virtuals.iter().find(|v| v.1.0.starts_with('~')).map(|v| v.0);
                    let own = env.records.get(&t.name).is_some_and(|r| {
                        r.fields.iter().any(|f| f.offset == 0 && f.name == "vptr") && !r.fields.iter().any(|f| f.name.starts_with("base_"))
                    });
                    let slots = env.virtuals.entry(t.name.clone()).or_default();
                    let last = slots.keys().next_back().copied().unwrap_or(0).min(1024);
                    let free: Vec<u32> = (0..last).filter(|k| !slots.contains_key(k)).collect();
                    let first = said.or(match free[..] {
                        [a, b] if own && b == a + 1 => Some(a),
                        _ => None,
                    });
                    if let Some(k) = first
                        && !slots.contains_key(&(k + 1))
                    {
                        slots.entry(k).or_insert_with(|| (format!("~{class}"), "void ()".into()));
                        slots.insert(k + 1, (format!("delete_{class}"), "void () delete".into()));
                    }
                }
            }
        }
    }
    env.settle_aligns(&late, abi);
    // Classes known only from RTTI (no debug information): their vtable
    // pointers, so an object of the class shows `p->vptr` and its virtual
    // calls resolve.
    let mut rtti_only = Vec::new();
    for t in types {
        if !matches!(t.kind.as_str(), "class" | "struct")
            || t.size > 0
            || t.vtables.is_empty()
            || env.records.contains_key(&t.name)
        {
            continue;
        }
        let mut offs: Vec<i64> = t.vtables.iter().map(|v| v.1).filter(|o| *o >= 0).collect();
        offs.sort_unstable();
        offs.dedup();
        let fields: Vec<Field> = offs
            .iter()
            .map(|&o| Field {
                name: if o == 0 {
                    "vptr".into()
                } else {
                    format!("vptr_{o}")
                },
                offset: o as u32,
                ty: pointer_to(base_type("void", abi.ptr), abi.ptr),
                bits: None,
            })
            .collect();
        let size = offs.last().map_or(0, |o| *o as u32) + abi.ptr;
        env.records.insert(
            t.name.clone(),
            Record {
                name: t.name.clone(),
                size,
                align: abi.ptr,
                union: false,
                fields,
                incomplete: false,
            },
        );
        rtti_only.push(t);
    }
    // Their bases (offsets from RTTI) that are such classes too: the
    // base's record where its vtable pointer is (`p->base_Named.vptr`).
    for t in &rtti_only {
        let Some(rec) = env.records.get(&t.name) else {
            continue;
        };
        let mut fields = rec.fields.clone();
        for (kind, mname, _, offset, ..) in &t.members {
            let (Some(o), "base" | "virtual base") = (*offset, kind.as_str()) else {
                continue;
            };
            if !fields
                .iter()
                .any(|f| f.offset == o && f.name.starts_with("vptr"))
            {
                continue;
            }
            // A base without vtables of its own (never made on its own):
            // where the class has one, so does the base.
            if !env.records.contains_key(mname) && types.iter().any(|b| &b.name == mname) {
                env.records.insert(
                    mname.clone(),
                    Record {
                        name: mname.clone(),
                        size: abi.ptr,
                        align: abi.ptr,
                        union: false,
                        fields: vec![Field {
                            name: "vptr".into(),
                            offset: 0,
                            ty: pointer_to(base_type("void", abi.ptr), abi.ptr),
                            bits: None,
                        }],
                        incomplete: false,
                    },
                );
            }
            if !env.records.get(mname).is_some_and(|b| !b.incomplete) {
                continue;
            }
            let Some(ty) = env.parse_type(mname, abi).filter(|t| t.size > 0) else {
                continue;
            };
            if let Some(f) = fields
                .iter_mut()
                .find(|f| f.offset == o && f.name.starts_with("vptr"))
            {
                f.name = base_member_name(mname);
                f.ty = ty;
            }
        }
        if let Some(rec) = env.records.get_mut(&t.name) {
            rec.size = fields
                .iter()
                .map(|f| f.offset + f.ty.size)
                .max()
                .unwrap_or(rec.size);
            rec.fields = fields;
        }
    }
    // (A base's base's, at an offset: it is the base's own, `p->base_File.
    // base_Writer.vptr`, not `p->vptr_16` beside it.)
    if !crate::switches::on("KIRE_BASES_METHODS_UNNAMED") {
        for t in &rtti_only {
            if let Some(rec) = env.records.get_mut(&t.name) {
                let bases: Vec<(u32, u32)> = rec
                    .fields
                    .iter()
                    .filter(|f| f.name.starts_with("base_"))
                    .map(|f| (f.offset, f.offset + f.ty.size))
                    .collect();
                rec.fields
                    .retain(|f| !f.name.starts_with("vptr_") || !bases.iter().any(|&(a, b)| a < f.offset && f.offset < b));
            }
        }
    }
    super::tree_nodes::into_types(&mut env, abi);
    env
}

/// Types of one name defined differently in two source files, by the file
/// defining each (BusyBox, one program of many: ash's `struct var` and
/// `union node`, awk's `typedef struct var_s var` and `node`): every
/// definition of such a name, under its file, for a function of that file
/// to take its own (`TypeEnv::unit_overlay`); one type table for the whole
/// binary had given ash's functions awk's (`ash_ptr_to_globals_var->
/// varinit[3].var_text` on a `var_s`: clang BusyBox's 45 first errors "no
/// member named"). A name defined once, or the same in each file (a
/// header's), isn't one. Change 744, `KIRE_UNIT_TYPES_OFF`.
///
/// By the units that define it (`units`), where the project has them: many
/// are in headers. And the names of structs and unions so defined. Change
/// 978.
fn unit_defs(
    types: &[DebugType],
    files: &[Option<String>],
    units: &HashMap<usize, Vec<String>>,
) -> (HashMap<String, Vec<DebugType>>, HashSet<String>) {
    let mut out: HashMap<String, Vec<DebugType>> = HashMap::default();
    if crate::switches::on("KIRE_UNIT_TYPES_OFF") {
        return (out, HashSet::default());
    }
    let places = |i: usize| -> Vec<&String> {
        match units.get(&i) {
            Some(u) => u.iter().collect(),
            None => files.get(i).into_iter().flatten().collect(),
        }
    };
    let mut several: HashSet<String> = HashSet::default();
    // (What tells two definitions apart: kind, size, what a typedef names,
    // the members' names and offsets. Declarations alone, size 0 and no
    // members, aren't definitions.)
    let shape = |t: &DebugType| -> String {
        let m: Vec<String> = t.members.iter().map(|m| format!("{}@{:?}", m.1, m.3)).collect();
        format!("{}|{}|{:?}|{}", t.kind, t.size, t.underlying, m.join(","))
    };
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::default();
    for (i, t) in types.iter().enumerate() {
        if t.kind != "typedef" && t.size == 0 && t.members.is_empty() {
            continue;
        }
        by_name.entry(t.name.as_str()).or_default().push(i);
    }
    let mut names: HashSet<String> = HashSet::default();
    let mut taken: HashSet<usize> = HashSet::default();
    for (n, ix) in by_name {
        let shapes: HashSet<String> = ix.iter().map(|&i| shape(&types[i])).collect();
        if shapes.len() < 2 {
            continue;
        }
        names.insert(n.to_string());
        let records: Vec<usize> = ix
            .iter()
            .copied()
            .filter(|&i| matches!(types[i].kind.as_str(), "class" | "struct" | "union"))
            .collect();
        if records.len() > 1 && records.iter().all(|i| units.contains_key(i)) {
            several.insert(n.to_string());
        }
        for &i in &ix {
            for f in places(i) {
                out.entry(f.clone()).or_default().push(types[i].clone());
                taken.insert(i);
            }
        }
    }
    // (And those of such a file that name one of them, laid out with its
    // file's: ash's `struct globals_var` holding `struct var varinit[14]`,
    // whose members are ash's `var`, not awk's.)
    let word = |text: &str| -> bool {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| names.contains(w))
    };
    for (i, t) in types.iter().enumerate() {
        if taken.contains(&i) {
            continue;
        }
        let refers = t.underlying.as_deref().is_some_and(word) || t.members.iter().any(|m| word(&m.2));
        if refers {
            for f in places(i) {
                if let Some(o) = out.get_mut(f) {
                    o.push(t.clone());
                }
            }
        }
    }
    // (A file under both of its names, `editors/ed.c` where its line
    // numbers name it and the whole path as its unit: each has what the
    // other does. Whichever came first had been taken alone: half of
    // BusyBox's files knew no `struct globals`. Change 983.)
    let mut keys: Vec<String> = out.keys().cloned().collect();
    keys.sort();
    let mut by_last: HashMap<&str, Vec<&String>> = HashMap::default();
    for k in &keys {
        by_last.entry(k.rsplit('/').next().unwrap_or(k)).or_default().push(k);
    }
    let mut more: Vec<(String, Vec<DebugType>)> = Vec::new();
    for k in &keys {
        for o in by_last.get(k.rsplit('/').next().unwrap_or(k)).into_iter().flatten() {
            if *o != k && same_file(o, k) {
                let has: HashSet<(&str, &str)> = out[k].iter().map(|t| (t.kind.as_str(), t.name.as_str())).collect();
                let new = out[*o].iter().filter(|t| !has.contains(&(t.kind.as_str(), t.name.as_str()))).cloned().collect();
                more.push((k.clone(), new));
            }
        }
    }
    for (k, new) in more {
        out.entry(k).or_default().extend(new);
    }
    (out, several)
}

/// The definitions of `several`'s names that a struct with one definition
/// holds by value, each from a file that defines the struct too: a file
/// that knows neither may still use the struct, and C needs what it holds
/// (600 of OpenSSL's functions: `field 'rbuf' has incomplete type`).
/// Change 988.
fn held_defs(types: &[DebugType], units: &HashMap<usize, Vec<String>>, several: &HashSet<String>) -> Vec<DebugType> {
    let mut out: Vec<DebugType> = Vec::new();
    if several.is_empty() {
        return out;
    }
    let mut of: HashMap<&str, Vec<usize>> = HashMap::default();
    for (i, t) in types.iter().enumerate() {
        if several.contains(&t.name) && matches!(t.kind.as_str(), "class" | "struct" | "union") {
            of.entry(t.name.as_str()).or_default().push(i);
        }
    }
    // (What a definition taken holds is held in turn.)
    let mut work: Vec<usize> = (0..types.len()).filter(|&i| !several.contains(&types[i].name)).collect();
    while let Some(i) = work.pop() {
        for m in types[i].members.iter().filter(|m| !m.2.contains('*') && !m.2.contains('&')) {
            for w in m.2.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                let Some(defs) = of.get(w) else { continue };
                if out.iter().any(|t| t.name == w) {
                    continue;
                }
                let mine = units.get(&i);
                let shares = |k: usize| mine.zip(units.get(&k)).is_some_and(|(a, b)| a.iter().any(|u| b.contains(u)));
                let Some(k) = defs.iter().copied().find(|&k| shares(k)).or(defs.first().copied()) else { continue };
                out.push(types[k].clone());
                work.push(k);
            }
        }
    }
    out
}

/// One file by a path and by the end of it (`shell/ash.c`,
/// `/root/bb/src/shell/ash.c`).
pub fn same_file(a: &str, b: &str) -> bool {
    // (`/x/build/../src/./lzma/a.c` as `/x/src/lzma/a.c`.)
    fn plain(p: &str) -> std::borrow::Cow<'_, str> {
        if !p.contains("/.") && !p.starts_with('.') {
            return p.into();
        }
        let mut out: Vec<&str> = Vec::new();
        for x in p.split('/') {
            match x {
                "." => {}
                ".." if out.last().is_some_and(|l| !l.is_empty() && *l != "..") => {
                    out.pop();
                }
                x => out.push(x),
            }
        }
        out.join("/").into()
    }
    let (a, b) = (plain(a), plain(b));
    let end = |long: &str, short: &str| long.strip_suffix(short).is_some_and(|r| r.is_empty() || r.ends_with('/'));
    !a.is_empty() && !b.is_empty() && (end(&a, &b) || end(&b, &a))
}

/// `debug_env` of types some files define differently (`unit_defs`): of
/// several definitions of a name the fullest, stored first, for functions
/// of no known file.
pub fn debug_env_by_file(
    types: &[DebugType],
    files: &[Option<String>],
    units: &HashMap<usize, Vec<String>>,
    abi: Abi,
) -> TypeEnv {
    let (defs, several) = unit_defs(types, files, units);
    let mut seen: HashSet<(&str, &str)> = HashSet::default();
    let first: Vec<DebugType> = types
        .iter()
        .filter(|t| seen.insert((if t.kind == "class" { "struct" } else { &t.kind }, &t.name)))
        .cloned()
        .collect();
    let mut env = debug_env(&first, abi);
    env.held = std::sync::Arc::new(held_defs(types, units, &several));
    env.unit_defs = std::sync::Arc::new(defs);
    env.several = std::sync::Arc::new(several);
    env
}

/// A type known only by name and size.
fn opaque(text: &str, size: u32) -> CType {
    let kind = match size {
        1 | 2 | 4 | 8 if !text.contains('[') => TKind::Int,
        _ => TKind::Aggregate,
    };
    CType {
        text: text.to_string(),
        size,
        kind,
        pointee: None,
    }
}

/// Parse C declarations (a header): structs, unions, enums, typedefs and
/// function prototypes. `base`: types declared already (debug information),
/// which these can use. Returns what was declared, and the problems found
/// (declarations with problems are skipped; the rest still count).
pub fn parse_header(text: &str, abi: Abi, base: &TypeEnv) -> (TypeEnv, Vec<DeclError>) {
    let (env, errors, _) = parse_header_with(text, abi, base, false);
    (env, errors)
}

/// What `parse_header_with` declared where: (name, kind, its first and
/// last line).
pub type Spans = Vec<(String, &'static str, usize, usize)>;

/// `parse_header`, and where each declaration is. `lenient`: real headers
/// (function bodies, `extern "C" {`, `_Static_assert` passed over).
pub fn parse_header_with(
    text: &str,
    abi: Abi,
    base: &TypeEnv,
    lenient: bool,
) -> (TypeEnv, Vec<DeclError>, Spans) {
    let toks = match tokenize(text) {
        Ok(t) => t,
        Err(e) => return (TypeEnv::default(), vec![e], Vec::new()),
    };
    // Declarations by hand go back to what was declared before one with a
    // problem, which takes a copy before each: read without the copies
    // first, and again with them only if there was a problem (a header of
    // thousands of structs made from the program, read for each function
    // decompiled, has none).
    if !lenient {
        let first = parse_tokens(toks.clone(), abi, base, false, false);
        if first.1.is_empty() {
            return first;
        }
        // With a problem: read again leaving out the declarations that
        // had one, until no other has (one that only read so because of
        // what a left-out one had half declared), which is what going back
        // after each gives without a copy of everything declared before
        // each declaration (a header of Spotify's libcef.dll's 576,333
        // recovered structs with one problem took hours that way).
        // `KIRE_HEADER_COPIES`: the copies, as before change 456.
        if !crate::switches::on("KIRE_HEADER_COPIES") {
            let mut skip: crate::hmap::HashSet<usize> = Default::default();
            let mut errors: std::collections::BTreeMap<usize, DeclError> = Default::default();
            let mut pass = parse_tokens_skipping(toks.clone(), abi, base, &skip);
            for _ in 0..8 {
                if pass.3.is_empty() {
                    return (pass.0, errors.into_values().collect(), pass.2);
                }
                for (at, e) in pass.3.drain(..).zip(pass.1.drain(..)) {
                    skip.insert(at);
                    errors.entry(at).or_insert(e);
                }
                pass = parse_tokens_skipping(toks.clone(), abi, base, &skip);
            }
        }
    }
    parse_tokens(toks, abi, base, lenient, !lenient)
}

/// `parse_tokens` (not lenient, no copies) leaving out the declarations
/// that start at the tokens in `skip`; with where each one with a problem
/// starts (in the order of the errors).
fn parse_tokens_skipping(
    toks: Vec<Tok>,
    abi: Abi,
    base: &TypeEnv,
    skip: &crate::hmap::HashSet<usize>,
) -> (TypeEnv, Vec<DeclError>, Spans, Vec<usize>) {
    parse_tokens_ext(toks, abi, base, false, false, skip)
}

/// `parse_header_with` on tokens; `keep`: a copy of what was declared
/// before each declaration, gone back to after a problem.
fn parse_tokens(
    toks: Vec<Tok>,
    abi: Abi,
    base: &TypeEnv,
    lenient: bool,
    keep: bool,
) -> (TypeEnv, Vec<DeclError>, Spans) {
    let (env, errors, spans, _) = parse_tokens_ext(toks, abi, base, lenient, keep, &Default::default());
    (env, errors, spans)
}

fn parse_tokens_ext(
    toks: Vec<Tok>,
    abi: Abi,
    base: &TypeEnv,
    lenient: bool,
    keep: bool,
    skip: &crate::hmap::HashSet<usize>,
) -> (TypeEnv, Vec<DeclError>, Spans, Vec<usize>) {
    let mut p = Parser::new(toks, abi, base, false);
    p.lenient = lenient;
    let mut order: Vec<(String, &'static str)> = Vec::new();
    let mut spans: Spans = Vec::new();
    let mut failed: Vec<usize> = Vec::new();
    while p.i < p.toks.len() {
        let start = p.i;
        let before = if keep {
            p.env.clone()
        } else {
            TypeEnv::default()
        };
        let parsed = if skip.contains(&start) {
            None
        } else {
            Some(p.top_level())
        };
        match parsed {
            Some(Ok(decls)) => {
                let first = p.toks[start].line;
                let last = p.toks[p.i.saturating_sub(1).max(start)].line;
                for (n, k) in &decls {
                    spans.push((n.clone(), k, first, last));
                }
                order.extend(decls)
            }
            other => {
                if let Some(Err(e)) = other {
                    p.errors.push(e);
                    failed.push(start);
                }
                if keep {
                    p.env = before;
                }
                // Skip to the end of the declaration.
                p.i = start;
                let mut depth = 0i32;
                while p.i < p.toks.len() {
                    let t = &p.toks[p.i].text;
                    p.i += 1;
                    match t.as_str() {
                        "{" => depth += 1,
                        "}" => depth -= 1,
                        ";" if depth <= 0 => break,
                        _ => {}
                    }
                }
            }
        }
    }
    let mut mine = std::mem::take(&mut p.env);
    // Named records first seen as a typedef's anonymous struct. (Those
    // declared looked up in a set: looked for through the list, a header
    // of all of Spotify's libcef.dll's 576,333 recovered structs took most
    // of an hour; `KIRE_HEADER_ORDER_SCAN`: so, as before change 455.)
    if crate::switches::on("KIRE_HEADER_ORDER_SCAN") {
        for k in mine.records.keys() {
            if !k.contains("<anonymous") && !order.iter().any(|(n, w)| n == k && *w == "record") {
                order.push((k.clone(), "record"));
            }
        }
    } else {
        let declared: crate::hmap::HashSet<&str> = order
            .iter()
            .filter(|(_, w)| *w == "record")
            .map(|(n, _)| n.as_str())
            .collect();
        let more: Vec<(String, &'static str)> = mine
            .records
            .keys()
            .filter(|k| !k.contains("<anonymous") && !declared.contains(k.as_str()))
            .map(|k| (k.clone(), "record"))
            .collect();
        order.extend(more);
    }
    let mut seen = crate::hmap::HashSet::default();
    order.retain(|x| seen.insert(x.clone()));
    mine.order = order;
    fix_sizes(&mut mine, base);
    (mine, p.errors, spans, failed)
}

/// Pointers to records declared before their definition (`struct node*`
/// inside `struct node`) were made when the size wasn't known yet.
fn fix_sizes(env: &mut TypeEnv, base: &TypeEnv) {
    fn fix(t: &mut CType, size_of: &dyn Fn(&str) -> Option<u32>, depth: u32) {
        if depth > 8 {
            return;
        }
        if t.kind == TKind::Aggregate
            && t.pointee.is_none()
            && t.size == 0
            && let Some(s) = size_of(&t.text)
        {
            t.size = s;
        }
        if let Some(p) = t.pointee.as_deref_mut() {
            fix(p, size_of, depth + 1);
        }
    }
    let snapshot = env.clone();
    let lookup = |n: &str| -> Option<u32> {
        let t = CType {
            text: n.to_string(),
            size: 0,
            kind: TKind::Aggregate,
            pointee: None,
        };
        snapshot
            .record_of(&t)
            .or_else(|| base.record_of(&t))
            .map(|r| r.size)
            .filter(|s| *s > 0)
    };
    for r in env.records.values_mut() {
        for f in &mut r.fields {
            fix(&mut f.ty, &lookup, 0);
        }
    }
    for t in env.typedefs.values_mut() {
        fix(t, &lookup, 0);
    }
    for p in env.funcs.values_mut() {
        fix(&mut p.ret, &lookup, 0);
        for a in &mut p.params {
            fix(&mut a.ty, &lookup, 0);
        }
    }
}

/// One prototype: `int parse(const char* s, struct cfg* out)`; its name
/// and the prototype.
pub fn parse_prototype(text: &str, abi: Abi, env: &TypeEnv) -> Result<(String, Proto), DeclError> {
    let toks = tokenize(text)?;
    let mut p = Parser::new(toks, abi, env, true);
    let base = p
        .specifiers()?
        .ok_or_else(|| p.err("a return type, then the name and the parameters"))?;
    let d = p.declarator(false)?;
    if p.peek() == ";" {
        p.i += 1;
    }
    if p.i < p.toks.len() {
        return Err(p.err(&format!("unexpected '{}'", p.toks[p.i].text)));
    }
    let name = d
        .name
        .clone()
        .ok_or_else(|| p.err("the function's name is missing"))?;
    let (_, mut proto) = p
        .function_of(base, &d)
        .ok_or_else(|| p.err("not a function: give the parameters in parentheses"))?;
    proto.source = "user";
    if text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|w| w == "__fastcall")
    {
        proto.reg_args = 2;
    } else if text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|w| w == "__thiscall")
    {
        proto.reg_args = 1;
    }
    Ok((name, proto))
}

#[derive(Clone, Debug)]
struct Tok {
    text: String,
    line: usize,
}

/// Parentheses that are a part of a C++ name: `Catch::(anonymous
/// namespace)::Column`, and a function's own type, `Parser::parse(TokenStream)
/// const::Info` (`before` is the name up to them). How long they are, to the
/// `::` after them. Without them such a name's typedefs weren't known
/// (`vector<Info>::pointer`). Change 1016, `KIRE_LOCAL_TYPE_NAMES_CUT`.
fn within(before: &str, rest: &str) -> Option<usize> {
    if crate::switches::on("KIRE_LOCAL_TYPE_NAMES_CUT") {
        return None;
    }
    let mut depth = 0;
    let end = rest.bytes().position(|c| {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        depth == 0
    })? + 1;
    if before.ends_with("::") && &rest[..end] != "(anonymous namespace)" {
        return None;
    }
    let after = rest[end..].strip_prefix(" const").unwrap_or(&rest[end..]);
    (after.starts_with("::") && !after.starts_with("::*")).then(|| rest.len() - after.len())
}

fn tokenize(text: &str) -> Result<Vec<Tok>, DeclError> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let mut line_start = true;
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            line_start = true;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Preprocessor lines: only #pragma pack matters.
        if c == b'#' && line_start {
            let end = text[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
            let l = text[i + 1..end].trim();
            if let Some(rest) = l.strip_prefix("pragma") {
                let rest = rest.trim();
                if let Some(args) = rest.strip_prefix("pack") {
                    out.push(Tok {
                        text: format!("#pack{}", args.trim().replace(' ', "")),
                        line,
                    });
                }
            }
            i = end;
            continue;
        }
        line_start = false;
        if text[i..].starts_with("//") {
            i = text[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
            continue;
        }
        if text[i..].starts_with("/*") {
            let end = text[i + 2..]
                .find("*/")
                .map(|e| i + 2 + e + 2)
                .ok_or(DeclError {
                    line,
                    message: "a comment that doesn't end (*/ missing)".into(),
                })?;
            line += text[i..end].matches('\n').count();
            i = end;
            continue;
        }
        // (MSVC's name of an anonymous namespace, `?A0xF78A99D4`, as RTTI
        // writes it, a part of a name too: `weight_loader::?A0xF78A99D4::
        // LiteRtWeightLoader`, in Spotify's libcef.dll's recovered structs;
        // since change 466, `KIRE_MSVC_ANON_NAMES_OFF`.)
        let anon = |at: usize| {
            text[at..].starts_with("?A0x")
                && b.get(at + 4).is_some_and(|x| x.is_ascii_hexdigit())
                && !crate::switches::on("KIRE_MSVC_ANON_NAMES_OFF")
        };
        if c.is_ascii_alphabetic() || c == b'_' || (c == b'?' && anon(i)) {
            let s = i;
            while i < b.len() {
                let x = b[i];
                if x.is_ascii_alphanumeric() || x == b'_' {
                    i += 1;
                } else if x == b'?' && anon(i) && (i == s || text[..i].ends_with("::")) {
                    i += 4;
                } else if x == b':' && b.get(i + 1) == Some(&b':') {
                    i += 2;
                } else if x == b'(' && let Some(n) = within(&text[s..i], &text[i..]) {
                    i += n;
                } else if x == b'<' {
                    // Template arguments (debug-information names).
                    let mut depth = 0;
                    while i < b.len() {
                        match b[i] {
                            b'<' => depth += 1,
                            b'>' => {
                                depth -= 1;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                } else {
                    break;
                }
            }
            out.push(Tok {
                text: text[s..i].to_string(),
                line,
            });
            continue;
        }
        // A string or character (`__asm__("name")`, `extern "C"`).
        if c == b'"' || c == b'\'' {
            let s = i;
            i += 1;
            while i < b.len() && b[i] != c && b[i] != b'\n' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(b.len());
            out.push(Tok {
                text: String::from_utf8_lossy(&b[s..i]).into_owned(),
                line,
            });
            continue;
        }
        if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.') {
                i += 1;
            }
            out.push(Tok {
                text: text[s..i].to_string(),
                line,
            });
            continue;
        }
        if text[i..].starts_with("...") {
            out.push(Tok {
                text: "...".into(),
                line,
            });
            i += 3;
            continue;
        }
        if text[i..].starts_with("<<") || text[i..].starts_with(">>") {
            out.push(Tok {
                text: text[i..i + 2].to_string(),
                line,
            });
            i += 2;
            continue;
        }
        if b"*[](){};,:=+-|&~/%<>^!?.#@$".contains(&c) {
            out.push(Tok {
                text: (c as char).to_string(),
                line,
            });
            i += 1;
            continue;
        }
        return Err(DeclError {
            line,
            message: format!(
                "unexpected character '{}'",
                text[i..].chars().next().unwrap_or('?')
            ),
        });
    }
    Ok(out)
}

/// A declarator: pointers, a name (or a nested declarator), and array or
/// function suffixes.
#[derive(Clone, Debug, Default)]
struct Declarator {
    name: Option<String>,
    ptrs: Vec<bool>, // const pointer?
    inner: Option<Box<Declarator>>,
    suffixes: Vec<Suffix>,
}

#[derive(Clone, Debug)]
enum Suffix {
    Array(Option<u32>),
    /// The parameters, `...` after them, and `(void)` written (change
    /// 684: a pointer to a function taking nothing keeps saying so).
    Func(Vec<Param>, bool, bool),
}

struct Parser<'b> {
    toks: Vec<Tok>,
    i: usize,
    abi: Abi,
    /// What was declared before (debug information): looked up, not changed.
    base: &'b TypeEnv,
    /// What these declarations declare.
    env: TypeEnv,
    /// Only reading a type: unknown `struct x` isn't declared.
    readonly: bool,
    /// `#pragma pack` stack.
    pack: Vec<u32>,
    errors: Vec<DeclError>,
    anon: u32,
    /// The enumerators of the last enum without a name (for the typedef
    /// that names it).
    anon_enum: Option<Vec<(String, i64)>>,
    /// Real headers: function bodies (`static inline`), `extern "C" {`,
    /// `_Static_assert` are passed over, not problems.
    lenient: bool,
    /// The records declared or defined, in order (for what each
    /// declaration declares).
    touched: Vec<String>,
}

const IGNORED: &[&str] = &[
    "extern",
    "static",
    "inline",
    "__inline",
    "__inline__",
    "register",
    "auto",
    "WINAPI",
    "APIENTRY",
    "CALLBACK",
    "__stdcall",
    "__cdecl",
    "__fastcall",
    "__thiscall",
    "__vectorcall",
    "_stdcall",
    "_cdecl",
    "NTAPI",
    "WINAPIV",
    "__restrict",
    "restrict",
    "__restrict__",
    "_In_",
    "_Out_",
    "_Inout_",
    "_In_opt_",
    "_Out_opt_",
    "_Inout_opt_",
    "__ptr64",
    "__unaligned",
    "IN",
    "OUT",
    "OPTIONAL",
    "__extension__",
    "typename",
];

impl<'b> Parser<'b> {
    fn new(toks: Vec<Tok>, abi: Abi, base: &'b TypeEnv, readonly: bool) -> Parser<'b> {
        Parser {
            toks,
            i: 0,
            abi,
            base,
            env: TypeEnv::default(),
            readonly,
            pack: Vec::new(),
            errors: Vec::new(),
            anon: 0,
            anon_enum: None,
            lenient: false,
            touched: Vec::new(),
        }
    }

    fn put_record(&mut self, k: String, r: Record) {
        self.touched.push(k.clone());
        self.env.records.insert(k, r);
    }

    fn typedef(&self, n: &str) -> Option<&CType> {
        self.env
            .typedefs
            .get(n)
            .or_else(|| self.base.typedefs.get(n))
    }

    fn enum_size(&self, n: &str) -> Option<u32> {
        self.env
            .enums
            .get(n)
            .or_else(|| self.base.enums.get(n))
            .copied()
    }

    fn constant_named(&self, n: &str) -> Option<i64> {
        self.env
            .constants
            .get(n)
            .or_else(|| self.base.constants.get(n))
            .copied()
    }

    /// A record by name, through typedefs, in what is declared here or
    /// before. `incomplete`: also ones only declared.
    fn find_record(&self, name: &str, incomplete: bool, depth: u32) -> Option<&Record> {
        let n = strip_quals(name);
        let mut keys = vec![n.to_string()];
        for p in ["struct ", "union ", "class "] {
            match n.strip_prefix(p) {
                Some(bare) => keys.push(bare.to_string()),
                None => keys.push(format!("{p}{n}")),
            }
        }
        for k in &keys {
            for e in [&self.env, self.base] {
                if let Some(r) = e.records.get(k)
                    && (incomplete || !r.incomplete)
                {
                    return Some(r);
                }
            }
        }
        if depth < 8
            && let Some(t) = self.typedef(n)
            && t.text != n
            && t.pointee.is_none()
        {
            let text = t.text.clone();
            return self.find_record(&text, incomplete, depth + 1);
        }
        None
    }

    fn align_of(&self, t: &CType) -> u32 {
        let a = match t.kind {
            TKind::Aggregate => match &t.pointee {
                Some(e) => self.align_of(e),
                None => self
                    .find_record(&t.text, false, 0)
                    .map(|r| r.align)
                    .unwrap_or(1),
            },
            TKind::Void => 1,
            _ => t.size.clamp(1, 16),
        };
        a.min(self.abi.max_align).max(1)
    }

    fn peek(&self) -> &str {
        self.toks.get(self.i).map(|t| t.text.as_str()).unwrap_or("")
    }

    fn line(&self) -> usize {
        self.toks
            .get(self.i)
            .or_else(|| self.toks.last())
            .map(|t| t.line)
            .unwrap_or(1)
    }

    fn err(&self, m: &str) -> DeclError {
        DeclError {
            line: self.line(),
            message: m.to_string(),
        }
    }

    fn expect(&mut self, t: &str) -> Result<(), DeclError> {
        if self.peek() == t {
            self.i += 1;
            Ok(())
        } else if self.i >= self.toks.len() {
            Err(self.err(&format!("'{t}' missing at the end")))
        } else {
            Err(self.err(&format!("'{t}' expected, not '{}'", self.peek())))
        }
    }

    fn is_ident(s: &str) -> bool {
        s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            // (`?A0x...::Foo`: MSVC's anonymous namespace, `tokenize`.)
            || (s.starts_with("?A0x") && !crate::switches::on("KIRE_MSVC_ANON_NAMES_OFF"))
    }

    /// `__attribute__((...))`, `__declspec(...)`, `alignas(...)`: skipped;
    /// `packed` noted.
    fn attributes(&mut self) -> Result<bool, DeclError> {
        let mut packed = false;
        while matches!(
            self.peek(),
            "__attribute__"
                | "__attribute"
                | "__declspec"
                | "_Alignas"
                | "alignas"
                | "__align"
                | "__asm__"
                | "__asm"
                | "asm"
        ) {
            // (`__align` is a name too: glibc's `int __align;`.)
            if self.toks.get(self.i + 1).is_none_or(|t| t.text != "(") {
                break;
            }
            self.i += 1;
            self.expect("(")?;
            let mut depth = 1;
            while depth > 0 {
                let t = self.peek().to_string();
                if t.is_empty() {
                    return Err(self.err("')' missing"));
                }
                if t == "packed" || t == "__packed__" {
                    packed = true;
                }
                self.i += 1;
                match t.as_str() {
                    "(" => depth += 1,
                    ")" => depth -= 1,
                    _ => {}
                }
            }
        }
        Ok(packed)
    }

    /// Past `open` ... its `close` (nested), if there.
    fn skip_balanced(&mut self, open: &str, close: &str) {
        if self.peek() != open {
            return;
        }
        let mut depth = 0;
        while self.i < self.toks.len() {
            let t = self.toks[self.i].text.as_str();
            self.i += 1;
            if t == open {
                depth += 1;
            } else if t == close {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
        }
    }

    /// One top-level declaration; what it declared (name, kind).
    fn top_level(&mut self) -> Result<Vec<(String, &'static str)>, DeclError> {
        let mut out = Vec::new();
        // #pragma pack(...)
        if let Some(rest) = self.peek().strip_prefix("#pack") {
            let rest = rest.trim_matches(|c| c == '(' || c == ')').to_string();
            self.i += 1;
            let parts: Vec<&str> = rest.split(',').collect();
            match parts.as_slice() {
                [""] => self.pack.clear(),
                ["pop", ..] => {
                    self.pack.pop();
                }
                ["push", n] => self.pack.push(n.parse().unwrap_or(8)),
                ["push"] => self.pack.push(*self.pack.last().unwrap_or(&16)),
                [n] => {
                    if let Ok(n) = n.parse() {
                        self.pack.push(n);
                    }
                }
                _ => {}
            }
            return Ok(out);
        }
        if self.peek() == ";" {
            self.i += 1;
            return Ok(out);
        }
        if self.lenient {
            // `extern "C" {` ... `}`, `extern "C" int f(void);`.
            if self.peek() == "extern"
                && self
                    .toks
                    .get(self.i + 1)
                    .is_some_and(|t| t.text.starts_with('"'))
            {
                self.i += 2;
                if self.peek() == "{" {
                    self.i += 1;
                }
                return Ok(out);
            }
            if self.peek() == "}" {
                self.i += 1;
                return Ok(out);
            }
            // `_Static_assert(...);`, `__pragma(...)`.
            if matches!(
                self.peek(),
                "_Static_assert" | "static_assert" | "__pragma" | "_Pragma"
            ) {
                self.i += 1;
                self.skip_balanced("(", ")");
                if self.peek() == ";" {
                    self.i += 1;
                }
                return Ok(out);
            }
        }
        let typedef = self.peek() == "typedef";
        if typedef {
            self.i += 1;
        }
        let stmt_start = self.i;
        let mark = self.touched.len();
        self.anon_enum = None;
        let base = self
            .specifiers()?
            .ok_or_else(|| self.err(&format!("a type expected, not '{}'", self.peek())))?;
        // A struct/union/enum defined (or declared) here.
        let mut here: Vec<String> = self.touched[mark..].to_vec();
        here.sort();
        here.dedup();
        for k in here {
            if !k.contains("<anonymous") && self.env.records.contains_key(&k) {
                out.push((k, "record"));
            }
        }
        if base.text.starts_with("enum ") && self.env.enums.contains_key(&base.text) {
            out.push((base.text.clone(), "enum"));
        }
        if self.peek() == ";" {
            self.i += 1;
            return Ok(out);
        }
        let spec_end = self.i;
        loop {
            let d_start = self.i;
            let d = self.declarator(false)?;
            self.attributes()?;
            let (name, t) = self.build(base.clone(), &d);
            let name = name.ok_or_else(|| self.err("a name expected"))?;
            // The calling convention said before the name (in the
            // specifiers, or `int __thiscall f(...)`), not a parameter's.
            let name_at = (d_start..self.i)
                .find(|&k| self.toks[k].text == name)
                .unwrap_or(d_start);
            let said = |w: &str| {
                self.toks[stmt_start..spec_end]
                    .iter()
                    .chain(&self.toks[d_start..name_at])
                    .any(|t| t.text == w)
            };
            let reg_args = if said("__fastcall") {
                2
            } else if said("__thiscall") {
                1
            } else {
                0
            };
            if typedef {
                // `typedef struct {...} name`: the anonymous record takes the name.
                let t = self.name_anonymous(t, &name);
                // An enum's enumerators under the typedef's name too
                // (`typedef enum {...} mode;`, `typedef enum m mode;`).
                if d.ptrs.is_empty() && d.suffixes.is_empty() {
                    let members = match self.anon_enum.clone() {
                        Some(m) if base.text == "int" => Some(m),
                        _ => self
                            .env
                            .enumerators
                            .get(&base.text)
                            .or_else(|| self.base.enumerators.get(&base.text))
                            .cloned(),
                    };
                    if let Some(m) = members {
                        self.env.enumerators.insert(name.clone(), m);
                    }
                }
                self.env.typedefs.insert(name.clone(), t);
                out.push((name, "typedef"));
            } else if let Some((n, mut p)) = self.function_of(base.clone(), &d) {
                if reg_args > 0 {
                    p.reg_args = reg_args;
                }
                self.env.funcs.insert(n.clone(), p);
                out.push((n, "function"));
            } else {
                // A variable: nothing for the decompiler.
            }
            match self.peek() {
                "," => self.i += 1,
                ";" => {
                    self.i += 1;
                    break;
                }
                "{" if self.lenient => {
                    // A function defined here (`static inline`).
                    self.skip_balanced("{", "}");
                    break;
                }
                "{" => {
                    return Err(
                        self.err("function bodies aren't needed: end the prototype with ';'")
                    );
                }
                "" => return Err(self.err("';' missing at the end")),
                t => return Err(self.err(&format!("';' expected, not '{t}'"))),
            }
        }
        Ok(out)
    }

    /// `typedef struct { ... } name;`: call the anonymous record `name`.
    fn name_anonymous(&mut self, t: CType, name: &str) -> CType {
        if t.kind == TKind::Aggregate
            && t.pointee.is_none()
            && t.text.contains("<anonymous")
            && let Some(mut r) = self.env.records.remove(&t.text)
        {
            let kw = if r.union { "union" } else { "struct" };
            let new = format!("{kw} {name}");
            if !self.env.records.contains_key(&new) {
                r.name = new.clone();
                self.put_record(new.clone(), r);
                return CType { text: new, ..t };
            }
            self.put_record(t.text.clone(), r);
        }
        t
    }

    /// Declaration specifiers: the base type (None if there is none).
    fn specifiers(&mut self) -> Result<Option<CType>, DeclError> {
        let mut words: Vec<String> = Vec::new();
        let mut konst = false;
        let mut named: Option<CType> = None;
        loop {
            self.attributes()?;
            let t = self.peek().to_string();
            match t.as_str() {
                "const" => konst = true,
                "volatile" => {}
                w if IGNORED.contains(&w) => {}
                "unsigned" | "signed" | "short" | "long" | "int" | "char" | "float" | "double"
                | "void" | "_Bool" | "bool" | "__int8" | "__int16" | "__int32" | "__int64"
                | "_Complex" | "__complex__" | "__int128" | "_Float128" | "__float128"
                | "_Float64" | "_Float32" | "_Float64x" | "_Float32x" => {
                    if named.is_some() {
                        break;
                    }
                    words.push(t.clone());
                }
                "struct" | "union" | "class" => {
                    if named.is_some() || !words.is_empty() {
                        break;
                    }
                    self.i += 1;
                    named = Some(self.record(t == "union")?);
                    continue;
                }
                "enum" => {
                    if named.is_some() || !words.is_empty() {
                        break;
                    }
                    self.i += 1;
                    named = Some(self.enumeration()?);
                    continue;
                }
                w if Self::is_ident(w) && named.is_none() && words.is_empty() => {
                    // A typedef name, a known base type name, or a debug
                    // information name.
                    if let Some(td) = self.typedef(w) {
                        named = Some(CType {
                            text: w.to_string(),
                            ..td.clone()
                        });
                    } else if let Some(r) = self.find_record(w, false, 0) {
                        named = Some(CType {
                            text: w.to_string(),
                            size: r.size,
                            kind: TKind::Aggregate,
                            pointee: None,
                        });
                    } else if let Some(s) = self.enum_size(w) {
                        named = Some(CType {
                            text: w.to_string(),
                            size: s,
                            kind: TKind::Int,
                            pointee: None,
                        });
                    } else {
                        let mut b = base_type(w, self.abi.ptr);
                        b.wide_chars(self.abi.wchar);
                        if b.kind == TKind::Aggregate && b.size == 0 {
                            // Unknown: if a declarator follows, it is a type
                            // nobody declared.
                            let next = self
                                .toks
                                .get(self.i + 1)
                                .map(|t| t.text.as_str())
                                .unwrap_or("");
                            if Self::is_ident(next)
                                || next == "*"
                                || next == "&"
                                || next.is_empty()
                                || next == ")"
                                || next == ","
                            {
                                named = Some(CType {
                                    text: w.to_string(),
                                    size: 0,
                                    kind: TKind::Aggregate,
                                    pointee: None,
                                });
                            } else {
                                break;
                            }
                        } else {
                            named = Some(b);
                        }
                    }
                }
                _ => break,
            }
            self.i += 1;
        }
        let mut t = match named {
            Some(t) => t,
            None if words.is_empty() => return Ok(None),
            None => self.base_words(&words)?,
        };
        if konst && !t.text.starts_with("const ") {
            t.text = format!("const {}", t.text);
        }
        Ok(Some(t))
    }

    fn base_words(&self, words: &[String]) -> Result<CType, DeclError> {
        let has = |w: &str| words.iter().any(|x| x == w);
        // `double _Complex`: two of them.
        if has("_Complex") || has("__complex__") {
            let rest: Vec<String> = words
                .iter()
                .filter(|w| !matches!(w.as_str(), "_Complex" | "__complex__"))
                .cloned()
                .collect();
            let rest = if rest.is_empty() {
                vec!["double".to_string()]
            } else {
                rest
            };
            let t = self.base_words(&rest)?;
            return Ok(CType {
                text: format!("{} _Complex", t.text),
                size: t.size * 2,
                kind: TKind::Aggregate,
                pointee: None,
            });
        }
        if has("__int128") {
            let u = has("unsigned");
            return Ok(CType {
                text: if u {
                    "unsigned __int128".into()
                } else {
                    "__int128".into()
                },
                size: 16,
                kind: if u { TKind::Uint } else { TKind::Int },
                pointee: None,
            });
        }
        for (w, size) in [
            ("_Float128", 16),
            ("__float128", 16),
            ("_Float64x", 16),
            ("_Float64", 8),
            ("_Float32x", 8),
            ("_Float32", 4),
        ] {
            if has(w) {
                return Ok(CType {
                    text: w.to_string(),
                    size,
                    kind: TKind::Float,
                    pointee: None,
                });
            }
        }
        let longs = words.iter().filter(|w| *w == "long").count();
        let unsigned = has("unsigned");
        let (size, kind, text) = if has("void") {
            (0, TKind::Void, "void".to_string())
        } else if has("float") {
            (4, TKind::Float, "float".into())
        } else if has("double") {
            if longs > 0 {
                (16, TKind::Float, "long double".into())
            } else {
                (8, TKind::Float, "double".into())
            }
        } else if has("_Bool") || has("bool") {
            (1, TKind::Uint, "bool".into())
        } else if has("char") || has("__int8") {
            let t = if unsigned {
                "unsigned char"
            } else if has("signed") {
                "signed char"
            } else {
                "char"
            };
            (
                1,
                if unsigned { TKind::Uint } else { TKind::Int },
                t.to_string(),
            )
        } else if has("short") || has("__int16") {
            (
                2,
                kind_of(unsigned),
                if unsigned { "unsigned short" } else { "short" }.to_string(),
            )
        } else if longs >= 2 || has("__int64") {
            (
                8,
                kind_of(unsigned),
                if unsigned {
                    "unsigned long long"
                } else {
                    "long long"
                }
                .to_string(),
            )
        } else if longs == 1 {
            (
                self.abi.long,
                kind_of(unsigned),
                if unsigned { "unsigned long" } else { "long" }.to_string(),
            )
        } else {
            (
                4,
                kind_of(unsigned),
                if unsigned { "unsigned int" } else { "int" }.to_string(),
            )
        };
        Ok(CType {
            text,
            size,
            kind,
            pointee: None,
        })
    }

    fn pack_limit(&self, packed: bool) -> u32 {
        if packed {
            1
        } else {
            self.pack.last().copied().unwrap_or(u32::MAX)
        }
    }

    /// After `struct`/`union`: a name, a body, or both.
    fn record(&mut self, union: bool) -> Result<CType, DeclError> {
        let kw = if union { "union" } else { "struct" };
        let mut packed = self.attributes()?;
        let name = if Self::is_ident(self.peek()) {
            let n = self.peek().to_string();
            self.i += 1;
            Some(n)
        } else {
            None
        };
        packed |= self.attributes()?;
        if self.peek() != "{" {
            let n = name.ok_or_else(|| self.err("a struct needs a name or a body"))?;
            let full = format!("{kw} {n}");
            let size = match self.find_record(&full, true, 0) {
                Some(r) => r.size,
                None if self.readonly => 0,
                None => {
                    self.put_record(
                        full.clone(),
                        Record {
                            name: full.clone(),
                            size: 0,
                            align: 1,
                            union,
                            fields: Vec::new(),
                            incomplete: true,
                        },
                    );
                    0
                }
            };
            return Ok(CType {
                text: full,
                size,
                kind: TKind::Aggregate,
                pointee: None,
            });
        }
        self.i += 1;
        let full = match &name {
            Some(n) => format!("{kw} {n}"),
            None => {
                self.anon += 1;
                format!("{kw} <anonymous{}>", self.anon)
            }
        };
        // Known while its members are read (`struct node* next`).
        self.put_record(
            full.clone(),
            Record {
                name: full.clone(),
                size: 0,
                align: 1,
                union,
                fields: Vec::new(),
                incomplete: true,
            },
        );
        let limit = self.pack_limit(packed);
        let mut fields: Vec<Field> = Vec::new();
        let mut off: u32 = 0; // bytes (bits in `bit`)
        let mut bit: u32 = 0;
        let mut size: u32 = 0;
        let mut align: u32 = 1;
        while self.peek() != "}" {
            if self.i >= self.toks.len() {
                return Err(self.err("'}' missing"));
            }
            let base = self.specifiers()?.ok_or_else(|| {
                self.err(&format!("a member's type expected, not '{}'", self.peek()))
            })?;
            // An anonymous struct or union member: its fields are ours.
            if self.peek() == ";" {
                self.i += 1;
                if let Some(r) = self.find_record(&base.text, false, 0).cloned()
                    && r.name.contains("<anonymous")
                {
                    let a = r.align.min(limit).max(1);
                    let at = if union {
                        0
                    } else {
                        (off + bit.div_ceil(8)).next_multiple_of(a)
                    };
                    bit = 0;
                    for f in &r.fields {
                        fields.push(Field {
                            offset: at + f.offset,
                            ..f.clone()
                        });
                    }
                    align = align.max(a);
                    if union {
                        size = size.max(r.size);
                    } else {
                        off = at + r.size;
                    }
                }
                continue;
            }
            loop {
                let d = self.declarator(false)?;
                let (name, t) = self.build(base.clone(), &d);
                let name = name.unwrap_or_default();
                if t.kind == TKind::Aggregate
                    && t.size == 0
                    && t.pointee.is_none()
                    && self.find_record(&t.text, false, 0).is_none()
                    && self.peek() != ":"
                {
                    // A flexible array member is fine; an unknown type isn't.
                    let flexible = matches!(d.suffixes.last(), Some(Suffix::Array(None)));
                    if !flexible {
                        return Err(self.err(&format!(
                            "the size of '{}' isn't known: declare it first",
                            t.text
                        )));
                    }
                }
                let a = self.align_of(&t).min(limit).max(1);
                if self.peek() == ":" {
                    // A bit field.
                    self.i += 1;
                    let bits = self.constant()? as u32;
                    let unit = t.size.max(1);
                    let unit_bits = unit * 8;
                    if union {
                        fields.push(Field {
                            name,
                            offset: 0,
                            ty: t,
                            bits: Some((0, bits)),
                        });
                        size = size.max(unit);
                    } else {
                        // Bits used so far, from the start.
                        let mut pos = off * 8 + bit;
                        if bits == 0 {
                            pos = pos.next_multiple_of(unit_bits);
                        } else {
                            // A field doesn't cross a unit of its type.
                            let start = pos / unit_bits * unit_bits;
                            if pos + bits > start + unit_bits {
                                pos = pos.next_multiple_of(unit_bits);
                            }
                            let unit_start = pos / unit_bits * unit_bits;
                            if !name.is_empty() {
                                fields.push(Field {
                                    name,
                                    offset: unit_start / 8,
                                    ty: t,
                                    bits: Some((pos - unit_start, bits)),
                                });
                            }
                            pos += bits;
                        }
                        off = pos / 8;
                        bit = pos % 8;
                    }
                    align = align.max(a);
                } else {
                    let at = if union {
                        0
                    } else {
                        (off + bit.div_ceil(8)).next_multiple_of(a)
                    };
                    bit = 0;
                    if !name.is_empty() {
                        fields.push(Field {
                            name,
                            offset: at,
                            ty: t.clone(),
                            bits: None,
                        });
                    }
                    align = align.max(a);
                    if union {
                        size = size.max(t.size);
                    } else {
                        off = at + t.size;
                    }
                }
                self.attributes()?;
                match self.peek() {
                    "," => self.i += 1,
                    ";" => {
                        self.i += 1;
                        break;
                    }
                    t => return Err(self.err(&format!("';' expected after a member, not '{t}'"))),
                }
            }
        }
        self.i += 1; // }
        packed |= self.attributes()?;
        let align = if packed {
            1
        } else {
            align.min(self.pack_limit(false))
        };
        let end = if union { size } else { off + bit.div_ceil(8) };
        let size = end.next_multiple_of(align.max(1));
        self.put_record(
            full.clone(),
            Record {
                name: full.clone(),
                size,
                align,
                union,
                fields,
                incomplete: false,
            },
        );
        Ok(CType {
            text: full,
            size,
            kind: TKind::Aggregate,
            pointee: None,
        })
    }

    /// After `enum`.
    fn enumeration(&mut self) -> Result<CType, DeclError> {
        let name = if Self::is_ident(self.peek()) {
            let n = self.peek().to_string();
            self.i += 1;
            Some(n)
        } else {
            None
        };
        // `enum E : uint8_t`
        let mut size = 4;
        if self.peek() == ":" {
            self.i += 1;
            let t = self
                .specifiers()?
                .ok_or_else(|| self.err("the enum's type expected"))?;
            size = t.size.max(1);
        }
        let text = match &name {
            Some(n) => format!("enum {n}"),
            None => "int".to_string(),
        };
        if self.peek() == "{" {
            self.i += 1;
            let mut next: i64 = 0;
            let mut members: Vec<(String, i64)> = Vec::new();
            while self.peek() != "}" {
                let c = self.peek().to_string();
                if !Self::is_ident(&c) {
                    return Err(self.err(&format!("an enumerator expected, not '{c}'")));
                }
                self.i += 1;
                if self.peek() == "=" {
                    self.i += 1;
                    next = self.constant()?;
                }
                self.env.constants.insert(c.clone(), next);
                members.push((c, next));
                next += 1;
                match self.peek() {
                    "," => self.i += 1,
                    "}" => {}
                    t => return Err(self.err(&format!("',' or '}}' expected, not '{t}'"))),
                }
            }
            self.i += 1;
            if name.is_some() {
                self.env.enums.insert(text.clone(), size);
                self.env.enumerators.insert(text.clone(), members);
            } else {
                self.anon_enum = Some(members);
            }
        }
        Ok(CType {
            text,
            size,
            kind: TKind::Int,
            pointee: None,
        })
    }

    /// A constant expression: numbers, enumerators, `sizeof(type)`, and
    /// + - * / % << >> | & ^ ~ and parentheses.
    fn constant(&mut self) -> Result<i64, DeclError> {
        let c = self.const_bin(0)?;
        if self.peek() == "?" {
            self.i += 1;
            let a = self.constant()?;
            self.expect(":")?;
            let b = self.constant()?;
            return Ok(if c != 0 { a } else { b });
        }
        Ok(c)
    }

    /// The operator next (`<=` and the like come as two tokens), and how
    /// many tokens it is.
    fn const_op(&self) -> (String, usize) {
        let a = self.peek().to_string();
        let b = self.toks.get(self.i + 1).map_or("", |t| t.text.as_str());
        match (a.as_str(), b) {
            ("<" | ">" | "=" | "!", "=") => (format!("{a}="), 2),
            ("&", "&") => ("&&".into(), 2),
            ("|", "|") => ("||".into(), 2),
            _ => (a, 1),
        }
    }

    fn const_bin(&mut self, min: u8) -> Result<i64, DeclError> {
        let mut l = self.const_unary()?;
        loop {
            let (op, n) = self.const_op();
            let p = match op.as_str() {
                "||" => 1,
                "&&" => 2,
                "|" => 3,
                "^" => 4,
                "&" => 5,
                "==" | "!=" => 6,
                "<" | ">" | "<=" | ">=" => 7,
                "<<" | ">>" => 8,
                "+" | "-" => 9,
                "*" | "/" | "%" => 10,
                _ => return Ok(l),
            };
            if p < min {
                return Ok(l);
            }
            self.i += n;
            let r = self.const_bin(p + 1)?;
            l = match op.as_str() {
                "||" => (l != 0 || r != 0) as i64,
                "&&" => (l != 0 && r != 0) as i64,
                "==" => (l == r) as i64,
                "!=" => (l != r) as i64,
                "<" => (l < r) as i64,
                ">" => (l > r) as i64,
                "<=" => (l <= r) as i64,
                ">=" => (l >= r) as i64,
                "|" => l | r,
                "^" => l ^ r,
                "&" => l & r,
                "<<" => l.wrapping_shl(r as u32),
                ">>" => l.wrapping_shr(r as u32),
                "+" => l.wrapping_add(r),
                "-" => l.wrapping_sub(r),
                "*" => l.wrapping_mul(r),
                "/" if r != 0 => l / r,
                "%" if r != 0 => l % r,
                _ => return Err(self.err("division by zero")),
            };
        }
    }

    fn const_unary(&mut self) -> Result<i64, DeclError> {
        let t = self.peek().to_string();
        self.i += 1;
        match t.as_str() {
            "-" => Ok(self.const_unary()?.wrapping_neg()),
            "+" => self.const_unary(),
            "~" => Ok(!self.const_unary()?),
            "!" => Ok((self.const_unary()? == 0) as i64),
            // A cast: `(int) sizeof (x)`.
            "(" if self.starts_type(self.peek()) || self.typedef(self.peek()).is_some() => {
                let b = self
                    .specifiers()?
                    .ok_or_else(|| self.err("a type expected"))?;
                let d = self.declarator(true)?;
                self.expect(")")?;
                let t = self.build(b, &d).1;
                let v = self.const_unary()?;
                Ok(match (t.size, t.kind) {
                    (1, TKind::Int) => v as i8 as i64,
                    (1, _) => v as u8 as i64,
                    (2, TKind::Int) => v as i16 as i64,
                    (2, _) => v as u16 as i64,
                    (4, TKind::Int) => v as i32 as i64,
                    (4, _) => v as u32 as i64,
                    _ => v,
                })
            }
            "(" => {
                let v = self.constant()?;
                self.expect(")")?;
                Ok(v)
            }
            c if c.starts_with('\'') => {
                let inner = c.trim_matches('\'');
                let mut cs = inner.chars();
                Ok(match cs.next() {
                    Some('\\') => match cs.next() {
                        Some('n') => 10,
                        Some('t') => 9,
                        Some('r') => 13,
                        Some('0') => 0,
                        Some(x) => x as i64,
                        None => 0,
                    },
                    Some(x) => x as i64,
                    None => 0,
                })
            }
            "sizeof" => {
                self.expect("(")?;
                let b = self
                    .specifiers()?
                    .ok_or_else(|| self.err("a type expected"))?;
                let d = self.declarator(true)?;
                self.expect(")")?;
                Ok(self.build(b, &d).1.size as i64)
            }
            n if n.chars().next().is_some_and(|c| c.is_ascii_digit()) => {
                let n = n.trim_end_matches(['u', 'U', 'l', 'L']);
                let v = if let Some(h) = n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                    i64::from_str_radix(h, 16)
                } else if n.len() > 1 && n.starts_with('0') {
                    i64::from_str_radix(&n[1..], 8)
                } else {
                    n.parse()
                };
                v.map_err(|_| self.err(&format!("bad number '{t}'")))
            }
            n if Self::is_ident(n) => self
                .constant_named(n)
                .ok_or_else(|| self.err(&format!("unknown constant '{n}'"))),
            _ => Err(self.err(&format!("a number expected, not '{t}'"))),
        }
    }

    /// A declarator; `abstract`: the name may be left out.
    fn declarator(&mut self, abstract_ok: bool) -> Result<Declarator, DeclError> {
        let mut d = Declarator::default();
        loop {
            self.attributes()?;
            match self.peek() {
                "*" | "&" => {
                    self.i += 1;
                    d.ptrs.push(false);
                }
                "const" => {
                    self.i += 1;
                    if let Some(last) = d.ptrs.last_mut() {
                        *last = true;
                    }
                }
                w if IGNORED.contains(&w) || w == "volatile" => self.i += 1,
                _ => break,
            }
        }
        // ( declarator ) — but not a parameter list.
        if self.peek() == "(" {
            let next = self
                .toks
                .get(self.i + 1)
                .map(|t| t.text.as_str())
                .unwrap_or("");
            let nested = matches!(next, "*" | "&" | "(")
                || IGNORED.contains(&next)
                || (Self::is_ident(next) && !self.starts_type(next) && next != "void");
            if nested {
                self.i += 1;
                d.inner = Some(Box::new(self.declarator(abstract_ok)?));
                self.expect(")")?;
            }
        } else if Self::is_ident(self.peek()) && !self.starts_type(self.peek()) {
            d.name = Some(self.peek().to_string());
            self.i += 1;
        }
        loop {
            self.attributes()?;
            match self.peek() {
                "[" => {
                    self.i += 1;
                    // `[static 4]`, `[__restrict]`: qualifiers.
                    while matches!(
                        self.peek(),
                        "static"
                            | "const"
                            | "volatile"
                            | "restrict"
                            | "__restrict"
                            | "__restrict__"
                    ) {
                        self.i += 1;
                    }
                    if self.peek() == "]" {
                        self.i += 1;
                        d.suffixes.push(Suffix::Array(None));
                    } else {
                        let n = self.constant()?;
                        self.expect("]")?;
                        d.suffixes.push(Suffix::Array(Some(n.max(0) as u32)));
                    }
                }
                "(" => {
                    self.i += 1;
                    let void = self.peek() == "void" && self.toks.get(self.i + 1).is_some_and(|t| t.text == ")");
                    let (params, variadic) = self.params()?;
                    d.suffixes.push(Suffix::Func(params, variadic, void));
                }
                _ => break,
            }
        }
        if d.name.is_none()
            && d.inner.is_none()
            && !abstract_ok
            && d.suffixes.iter().all(|s| matches!(s, Suffix::Array(_)))
            && !d.ptrs.is_empty()
        {
            // `int*` alone in a parameter list is fine; elsewhere a name is
            // wanted, which the caller checks.
        }
        Ok(d)
    }

    fn starts_type(&self, w: &str) -> bool {
        matches!(
            w,
            "const"
                | "volatile"
                | "unsigned"
                | "signed"
                | "short"
                | "long"
                | "int"
                | "char"
                | "float"
                | "double"
                | "void"
                | "struct"
                | "union"
                | "enum"
                | "_Bool"
                | "bool"
        ) || self.typedef(w).is_some()
    }

    /// A parameter list, after `(`.
    fn params(&mut self) -> Result<(Vec<Param>, bool), DeclError> {
        let mut out = Vec::new();
        let mut variadic = false;
        if self.peek() == ")" {
            self.i += 1;
            return Ok((out, false));
        }
        loop {
            if self.peek() == "..." {
                self.i += 1;
                variadic = true;
            } else {
                let base = self.specifiers()?.ok_or_else(|| {
                    self.err(&format!(
                        "a parameter's type expected, not '{}'",
                        self.peek()
                    ))
                })?;
                let d = self.declarator(true)?;
                let (name, mut t) = self.build(base, &d);
                // Arrays and functions as parameters are pointers.
                if t.kind == TKind::Aggregate
                    && let Some(e) = t.pointee.clone()
                {
                    t = pointer_to(*e, self.abi.ptr);
                }
                if !(t.is_void() && name.is_none() && out.is_empty() && self.peek() == ")") {
                    out.push((name, t));
                }
            }
            match self.peek() {
                "," => self.i += 1,
                ")" => {
                    self.i += 1;
                    break;
                }
                t => {
                    return Err(
                        self.err(&format!("',' or ')' expected in the parameters, not '{t}'"))
                    );
                }
            }
        }
        Ok((out, variadic))
    }

    /// The type a declarator gives the base type, and its name.
    fn build(&self, base: CType, d: &Declarator) -> (Option<String>, CType) {
        let ptr = self.abi.ptr;
        let mut t = base;
        for &c in &d.ptrs {
            t = pointer_to(t, ptr);
            if c {
                t.text.push_str(" const");
            }
        }
        // Suffixes apply right to left: `int a[2][3]` is 2 arrays of 3.
        for s in d.suffixes.iter().rev() {
            t = match s {
                Suffix::Array(n) => {
                    let n = n.unwrap_or(0);
                    let size = t.size * n;
                    // `int[3]`; for an array of arrays, the inner dimension
                    // last: `int[2][3]`.
                    let text = match t.text.find('[') {
                        Some(i) if t.kind == TKind::Aggregate && t.pointee.is_some() => {
                            format!("{}[{n}]{}", &t.text[..i], &t.text[i..])
                        }
                        _ => format!("{}[{n}]", t.text),
                    };
                    CType {
                        text,
                        size,
                        kind: TKind::Aggregate,
                        pointee: Some(Box::new(t)),
                    }
                }
                Suffix::Func(params, variadic, void) => {
                    let ps: Vec<String> = params.iter().map(|(_, p)| p.text.clone()).collect();
                    let mut ps = ps.join(", ");
                    if *variadic {
                        ps.push_str(if ps.is_empty() { "..." } else { ", ..." });
                    }
                    if *void && ps.is_empty() && !crate::switches::on("KIRE_DWARF_PROTOTYPED_OFF") {
                        ps.push_str("void");
                    }
                    // A function type: only used through pointers.
                    CType {
                        text: format!("{} (*)({ps})", t.text),
                        size: 0,
                        kind: TKind::Void,
                        pointee: Some(Box::new(t)),
                    }
                }
            };
        }
        match &d.inner {
            Some(inner) => {
                // A pointer to a function: `int (*)(int)`.
                if t.text.contains("(*)") && !inner.ptrs.is_empty() && inner.inner.is_none() {
                    let mut p = CType {
                        text: t.text.clone(),
                        size: ptr,
                        kind: TKind::Pointer,
                        pointee: None,
                    };
                    for _ in 1..inner.ptrs.len() {
                        p = pointer_to(p, ptr);
                    }
                    let mut stripped = (**inner).clone();
                    stripped.ptrs.clear();
                    let (n, t2) = self.build(p, &stripped);
                    return (n.or_else(|| inner.name.clone()), t2);
                }
                self.build(t, inner)
            }
            None => (d.name.clone(), t),
        }
    }

    /// The prototype a function declarator gives (`int f(int a)`), if it is
    /// one.
    fn function_of(&self, base: CType, d: &Declarator) -> Option<(String, Proto)> {
        if d.inner.is_some() {
            return None;
        }
        let Some(Suffix::Func(params, variadic, _)) = d.suffixes.first() else {
            return None;
        };
        let mut ret = base;
        for &c in &d.ptrs {
            ret = pointer_to(ret, self.abi.ptr);
            if c {
                ret.text.push_str(" const");
            }
        }
        if d.suffixes.len() > 1 {
            return None;
        }
        Some((
            d.name.clone()?,
            Proto {
                ret,
                params: params
                    .iter()
                    .map(|(n, t)| ProtoParam {
                        name: n.clone(),
                        ty: t.clone(),
                        ..Default::default()
                    })
                    .collect(),
                variadic: *variadic,
                source: "declared",
                reg_args: 0,
                regparm: false,
                stdcall: false,
                locals: Vec::new(),
            regs: Vec::new(),
            file: None,
                ret_parts: Vec::new(),
                param_parts: Vec::new(),
                ret_struct: false,
                ret_memory: false,
            },
        ))
    }
}

fn kind_of(unsigned: bool) -> TKind {
    if unsigned { TKind::Uint } else { TKind::Int }
}

/// The types of the C library, POSIX and Windows (`libtypes.h`) for a
/// target: `os` is "linux", "freebsd", "macos" or "windows"; `arch` "x86_64",
/// "aarch64" or "x86". Parsed once for each.
pub fn library_types(os: &str, arch: &str, abi: Abi) -> std::sync::Arc<TypeEnv> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Cache = Mutex<HashMap<(String, String, u32), Arc<TypeEnv>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let key = (os.to_string(), arch.to_string(), abi.ptr);
    let cache = CACHE.get_or_init(Default::default);
    if let Some(e) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return e;
    }
    let (mut env, _) = parse_header(&library_text(os, arch, abi.ptr), abi, &TypeEnv::default());
    // Not the project's declarations: not listed with them.
    env.order.clear();
    let env = Arc::new(env);
    if let Ok(mut c) = cache.lock() {
        c.insert(key, env.clone());
    }
    env
}

/// The parts of `libtypes.h` for a target (see `library_types`).
fn library_text(os: &str, arch: &str, ptr: u32) -> String {
    let mut want = vec!["all".to_string()];
    match os {
        "linux" => {
            want.push("unix".into());
            want.push("unix-glibc".into());
            want.push("linux".into());
            want.push(format!("linux-{arch}"));
        }
        "macos" => {
            want.push("unix".into());
            want.push("unix-glibc".into());
        }
        // (FreeBSD's own layouts: `struct stat`, `addrinfo` with
        // `ai_canonname` before `ai_addr`. Change 875.)
        "freebsd" => {
            want.push("unix".into());
            want.push("freebsd".into());
            if ptr == 8 {
                want.push("freebsd-64".into());
            }
        }
        "windows" => {
            want.push("windows".into());
            want.push(format!("windows-{}", ptr * 8));
        }
        _ => {}
    }
    let mut text = String::new();
    if os == "windows" {
        // Pointer-sized integers.
        let (u, s) = if ptr == 8 {
            ("unsigned long long", "long long")
        } else {
            ("unsigned int", "int")
        };
        for (t, n) in [
            (u, "ULONG_PTR"),
            (u, "SIZE_T"),
            (u, "WPARAM"),
            (s, "LPARAM"),
            (s, "LRESULT"),
            (s, "LONG_PTR"),
        ] {
            text.push_str(&format!("typedef {t} {n};\n"));
        }
    }
    let mut on = false;
    for line in include_str!("libtypes.h").lines() {
        if let Some(s) = line.strip_prefix("//@ ") {
            on = want.iter().any(|w| w == s.trim());
            continue;
        }
        if on {
            text.push_str(line);
        }
        text.push('\n');
    }
    text
}

/// The member a base class is in its derived class's struct: `base_` and
/// the class's own name, the last part of its qualified name outside its
/// template arguments, as a C identifier (`__crt_stdio_output::
/// standard_base<char,__crt_stdio_output::stream_output_adapter<char> >`
/// is `base_standard_base_char___crt_stdio_output__stream_output_adapter_char`;
/// cut at the last `::` it was `base_stream_output_adapter<char> >`, which
/// the code used as written and the struct as a C name: C2039 in MSVC's C
/// runtime. Since change 922; KIRE_BASE_NAMES_AS_WRITTEN).
pub fn base_member_name(class: &str) -> String {
    if crate::switches::on("KIRE_BASE_NAMES_AS_WRITTEN") {
        let short = class.rsplit("::").next().unwrap_or(class);
        return format!("base_{short}");
    }
    let b = class.as_bytes();
    let mut depth = 0i32;
    let mut start = 0;
    let mut k = 0;
    while k < b.len() {
        match b[k] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && b.get(k + 1) == Some(&b':') => {
                start = k + 2;
                k += 1;
            }
            _ => {}
        }
        k += 1;
    }
    format!("base_{}", crate::decompile::emit::ident(&class[start..]))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_file_by_two_names_knows_its_types() {
        // BusyBox's `editors/ed.c`: a type of its by the file its lines
        // name, its `globals` by its unit's whole path (change 983).
        let t = |kind: &str, name: &str, size: u32| super::DebugType {
            kind: kind.into(),
            name: name.into(),
            size,
            underlying: (kind == "typedef").then(|| if size == 4 { "int".into() } else { "char".into() }),
            members: vec![("field".into(), format!("m{size}"), "int".into(), Some(0), Some(4), None, None)],
            virtuals: Vec::new(),
            vtables: Vec::new(),
            enumerators: Vec::new(),
        };
        let types = [t("struct", "globals", 8), t("struct", "globals", 4), t("typedef", "len", 4), t("typedef", "len", 1)];
        let files = [None, None, Some("editors/ed.c".to_string()), Some("editors/vi.c".to_string())];
        let mut units: crate::hmap::HashMap<usize, Vec<String>> = Default::default();
        units.insert(0, vec!["/src/editors/vi.c".into()]);
        units.insert(1, vec!["/src/editors/ed.c".into()]);
        let abi = super::Abi { ptr: 8, long: 8, max_align: 8, wchar: 4 };
        let env = super::debug_env_by_file(&types, &files, &units, abi);
        let of = env.files_of([(1, "/src/editors/ed.c".to_string()), (2, "/src/editors/none.c".to_string())].into_iter());
        let mine = env.unit_overlay(&of[&1], abi).unwrap();
        assert_eq!(mine.records["globals"].fields[0].name, "m4");
        assert_eq!(mine.typedefs["len"].size, 4);
        // (A file that defines none sees none.)
        assert!(env.unit_overlay(&of[&2], abi).unwrap().records["globals"].fields.is_empty());
        assert!(!super::same_file("shell/hash.c", "/src/shell/ash.c") && !super::same_file("sed.c", "ed.c"));
    }

    #[test]
    fn base_members_named_outside_template_arguments() {
        assert_eq!(
            super::base_member_name(
                "__crt_stdio_output::standard_base<char,__crt_stdio_output::stream_output_adapter<char> >"
            ),
            "base_standard_base_char___crt_stdio_output__stream_output_adapter_char"
        );
        assert_eq!(super::base_member_name("ns::Shape"), "base_Shape");
        assert_eq!(super::base_member_name("Plain"), "base_Plain");
    }

    #[test]
    fn library_types_lay_out() {
        let size = |env: &TypeEnv, n: &str| {
            let t = env.parse_type(&format!("struct {n}"), Abi::new(8, false))?;
            env.record_of(&t).map(|r| r.size)
        };
        for (os, arch, ptr) in [
            ("linux", "x86_64", 8),
            ("linux", "aarch64", 8),
            ("linux", "x86", 4),
            ("macos", "aarch64", 8),
            ("freebsd", "x86_64", 8),
            ("windows", "x86_64", 8),
            ("windows", "x86", 4),
        ] {
            let abi = Abi::new(ptr, os == "windows");
            let (_, errors) = parse_header(&library_text(os, arch, ptr), abi, &TypeEnv::default());
            assert!(errors.is_empty(), "{os} {arch}: {errors:?}");
        }
        let lx = library_types("linux", "x86_64", Abi::new(8, false));
        assert_eq!(size(&lx, "stat"), Some(144));
        assert_eq!(size(&lx, "sockaddr_in"), Some(16));
        assert_eq!(size(&lx, "addrinfo"), Some(48));
        assert_eq!(size(&lx, "tm"), Some(56));
        assert_eq!(size(&lx, "dirent"), Some(280));
        assert_eq!(size(&lx, "sigaction"), Some(152));
        let la = library_types("linux", "aarch64", Abi::new(8, false));
        assert_eq!(size(&la, "stat"), Some(128));
        // (FreeBSD's, as its headers give them: change 875.)
        let fb = library_types("freebsd", "x86_64", Abi::new(8, false));
        assert_eq!(size(&fb, "stat"), Some(224));
        assert_eq!(size(&fb, "dirent"), Some(280));
        assert_eq!(size(&fb, "addrinfo"), Some(48));
        assert_eq!(size(&fb, "sigaction"), Some(32));
        assert_eq!(size(&fb, "msghdr"), Some(48));
        assert_eq!(size(&fb, "sockaddr_un"), Some(106));
        assert_eq!(size(&fb, "passwd"), Some(80));
        assert_eq!(size(&fb, "utsname"), Some(1280));
        let w64 = library_types("windows", "x86_64", Abi::new(8, true));
        let rec = |env: &TypeEnv, t: &str| {
            env.record_of(&env.parse_type(t, Abi::new(8, true)).unwrap())
                .map(|r| r.size)
        };
        assert_eq!(rec(&w64, "STARTUPINFOA"), Some(104));
        assert_eq!(rec(&w64, "PROCESS_INFORMATION"), Some(24));
        assert_eq!(rec(&w64, "WIN32_FIND_DATAW"), Some(592));
        assert_eq!(rec(&w64, "MSG"), Some(48));
        assert_eq!(rec(&w64, "SYSTEM_INFO"), Some(48));
        assert_eq!(rec(&w64, "MEMORY_BASIC_INFORMATION"), Some(48));
        assert_eq!(rec(&w64, "PROCESSENTRY32"), Some(304));
        assert_eq!(rec(&w64, "WSADATA"), Some(408));
        assert_eq!(rec(&w64, "IMAGE_NT_HEADERS64"), Some(264));
        assert_eq!(rec(&w64, "IMAGE_DOS_HEADER"), Some(64));
        assert_eq!(rec(&w64, "WNDCLASSEXW"), Some(80));
        let w32 = library_types("windows", "x86", Abi::new(4, true));
        let rec32 = |t: &str| {
            w32.record_of(&w32.parse_type(t, Abi::new(4, true)).unwrap())
                .map(|r| r.size)
        };
        assert_eq!(rec32("STARTUPINFOA"), Some(68));
        assert_eq!(rec32("PROCESS_INFORMATION"), Some(16));
        assert_eq!(rec32("MSG"), Some(28));
        assert_eq!(rec32("SYSTEM_INFO"), Some(36));
        assert_eq!(rec32("PROCESSENTRY32"), Some(296));
        assert_eq!(rec32("WSADATA"), Some(400));
        assert_eq!(rec32("IMAGE_NT_HEADERS32"), Some(248));
        assert_eq!(rec32("WNDCLASSEXA"), Some(48));
    }

    use super::*;

    const ABI64: Abi = Abi {
        ptr: 8,
        long: 8,
        max_align: 16,
        wchar: 4,
    };

    #[test]
    fn structs_and_layout() {
        let (env, errs) = parse_header(
            r#"
            // A list.
            struct node { int value; struct node *next; };
            typedef struct { char tag; double w[2]; short s; } item_t;
            union u { int i; float f; char b[3]; };
            enum color { RED, GREEN = 4, BLUE };
            struct flags { unsigned a : 1, b : 3; unsigned c : 30; char d; };
            #pragma pack(push, 1)
            struct packed { char c; int i; };
            #pragma pack(pop)
            int parse(const char *s, struct node **out, ...);
            typedef int (*cmp_fn)(const void*, const void*);
            struct with_cb { cmp_fn cmp; int (*hash)(int); int m[2][3]; };
            "#,
            ABI64,
            &TypeEnv::default(),
        );
        assert_eq!(errs, vec![]);
        let n = &env.records["struct node"];
        assert_eq!((n.size, n.align), (16, 8));
        assert_eq!(n.fields[1].offset, 8);
        assert_eq!(n.fields[1].ty.text, "struct node*");
        let it = &env.records["struct item_t"];
        assert_eq!(it.size, 32);
        assert_eq!(it.fields[1].offset, 8);
        assert_eq!(it.fields[2].offset, 24);
        assert_eq!(env.typedefs["item_t"].text, "struct item_t");
        assert_eq!(env.records["union u"].size, 4);
        assert_eq!(env.constants["BLUE"], 5);
        let f = &env.records["struct flags"];
        assert_eq!(f.fields[1].bits, Some((1, 3)));
        assert_eq!(f.fields[2].offset, 4);
        assert_eq!(f.fields[3].offset, 8);
        assert_eq!(env.records["struct packed"].size, 5);
        let p = &env.funcs["parse"];
        assert!(p.variadic);
        assert_eq!(
            p.declaration("parse"),
            "int parse(const char* s, struct node** out, ...)"
        );
        let cb = &env.records["struct with_cb"];
        assert_eq!(cb.fields[0].ty.kind, TKind::Pointer);
        assert_eq!(cb.fields[1].ty.declare("hash"), "int (*hash)(int)");
        assert_eq!(cb.fields[2].ty.text, "int[2][3]");
        assert_eq!(cb.fields[2].ty.size, 24);
        assert_eq!(cb.size, 40);
    }

    #[test]
    fn conventions_in_declarations() {
        let (env, errs) = parse_header(
            "struct L;\nint __thiscall Loader_Run(struct L *self, int x);\nint __fastcall fast(int a, int b, int c);\n__declspec(dllimport) int __stdcall plain(int (__fastcall *cb)(int), int y);\n",
            Abi::new(4, false),
            &TypeEnv::default(),
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(env.funcs["Loader_Run"].reg_args, 1);
        assert_eq!(env.funcs["fast"].reg_args, 2);
        // (A parameter's convention isn't the function's.)
        assert_eq!(env.funcs["plain"].reg_args, 0);
    }

    #[test]
    fn errors_and_prototypes() {
        let (env, errs) = parse_header(
            "struct a { int x; };\nstruct b { unknown_t y; };\nint ok(void);\nint bad(;",
            ABI64,
            &TypeEnv::default(),
        );
        assert_eq!(errs.len(), 2, "{errs:?}");
        assert_eq!((errs[0].line, errs[1].line), (2, 4));
        assert!(env.records.contains_key("struct a"));
        assert!(!env.records.contains_key("struct b"));
        assert!(env.funcs.contains_key("ok"));
        let (env, errs) = parse_header(
            "struct cfg { int n; char *name; };",
            ABI64,
            &TypeEnv::default(),
        );
        assert!(errs.is_empty());
        let (name, p) =
            parse_prototype("int load(struct cfg *c, unsigned long n)", ABI64, &env).unwrap();
        assert_eq!(name, "load");
        assert_eq!(p.params[0].ty.pointee.as_ref().unwrap().size, 16);
        assert_eq!(p.params[1].ty.size, 8);
        assert!(parse_prototype("int (", ABI64, &env).is_err());
        let t = env.parse_type("const struct cfg*", ABI64).unwrap();
        assert_eq!(t.kind, TKind::Pointer);
        assert!(env.record_of(t.pointee.as_ref().unwrap()).is_some());
    }

    #[test]
    fn debug_records() {
        let mut env = TypeEnv::default();
        env.declare_record("zoo::Point", 8, false);
        let m = |k: &str, n: &str, t: &str, o: u32, s: u32| {
            (
                k.to_string(),
                n.to_string(),
                t.to_string(),
                Some(o),
                Some(s),
                None,
                None,
            )
        };
        env.add_debug_record(
            "zoo::Point",
            false,
            8,
            &[m("field", "x", "int", 0, 4), m("field", "y", "int", 4, 4)],
            ABI64,
        );
        env.add_debug_record(
            "zoo::Box<zoo::Point>",
            false,
            12,
            &[
                m("field", "item", "zoo::Point", 0, 8),
                m("field", "count", "unsigned int", 8, 4),
            ],
            ABI64,
        );
        let b = &env.records["zoo::Box<zoo::Point>"];
        assert!(env.record_of(&b.fields[0].ty).is_some());
        let t = env.parse_type("zoo::Box<zoo::Point>*", ABI64).unwrap();
        assert_eq!(t.pointee.as_ref().unwrap().size, 12);
        // A member written as 8 bytes at offset 4 (OpenSSL's
        // `RSA_PSS_PARAMS_30`: an anonymous struct): the record stays as
        // aligned as its places and size allow, 4, not 8.
        env.add_debug_record(
            "pss",
            false,
            20,
            &[
                m("field", "nid", "int", 0, 4),
                m("field", "mask_gen", "unsigned long", 4, 8),
                m("field", "salt_len", "int", 12, 4),
                m("field", "trailer", "int", 16, 4),
            ],
            ABI64,
        );
        assert_eq!(env.records["pss"].align, 4);
    }

    #[test]
    fn many_records_each_in_the_order_once() {
        // 20,000 structs, each declared before its definition, and some
        // only through a typedef: every record in the order once (change
        // 455 looked them up in a set: a header of 576,333 had taken most
        // of an hour).
        let mut t = String::new();
        for i in 0..20000 {
            t.push_str(&format!("struct s_{i};\n"));
        }
        for i in 0..20000 {
            t.push_str(&format!("struct s_{i} {{ int f_0; struct s_{}* f_8; }};\n", (i + 1) % 20000));
        }
        t.push_str("typedef struct named_t { int x; } named_t;\n");
        let (env, errs) = parse_header(&t, Abi::new(8, true), &TypeEnv::default());
        assert!(errs.is_empty(), "{errs:?}");
        let records: Vec<&String> = env.order.iter().filter(|(_, w)| *w == "record").map(|(n, _)| n).collect();
        assert_eq!(records.len(), env.records.keys().filter(|k| !k.contains("<anonymous")).count());
        let set: std::collections::HashSet<&String> = records.iter().copied().collect();
        assert_eq!(set.len(), records.len());
    }

    #[test]
    fn a_problem_left_out_as_going_back_would() {
        // A header with declarations that have a problem (as Spotify's
        // libcef.dll's recovered structs had: an MSVC name of an anonymous
        // namespace, `?A0x...`, read since change 466): read again leaving
        // those out (change 456) gives what going back after each with a
        // copy gives.
        let mut t = String::new();
        for i in 0..200 {
            t.push_str(&format!("struct s_{i};\n"));
        }
        for i in 0..200 {
            if i % 50 == 7 {
                t.push_str(&format!("struct s_{i} {{ int f_0; int f_4 f_8; }};\n"));
            } else {
                t.push_str(&format!("struct s_{i} {{ int f_0; struct s_{}* f_8; }};\n", (i + 1) % 200));
            }
        }
        t.push_str("typedef struct s_7 seven_t;\nstruct uses { seven_t* p; struct s_8 q; };\n");
        let abi = Abi::new(8, true);
        let base = TypeEnv::default();
        let (a, ea) = parse_header(&t, abi, &base);
        let (b, eb, _) = parse_tokens(tokenize(&t).unwrap(), abi, &base, false, true);
        assert!(!ea.is_empty());
        assert_eq!(ea.iter().map(|e| (e.line, e.message.clone())).collect::<Vec<_>>(),
                   eb.iter().map(|e| (e.line, e.message.clone())).collect::<Vec<_>>());
        let mut ka: Vec<_> = a.records.iter().map(|(k, r)| (k.clone(), r.size, r.fields.len(), r.incomplete)).collect();
        let mut kb: Vec<_> = b.records.iter().map(|(k, r)| (k.clone(), r.size, r.fields.len(), r.incomplete)).collect();
        ka.sort();
        kb.sort();
        assert_eq!(ka, kb);
        assert_eq!(a.order, b.order);
    }

    #[test]
    fn msvc_anonymous_namespace_names_read() {
        // RTTI's name of an anonymous namespace (`?A0xF78A99D4`) in a
        // qualified name: read as part of it (change 466: libcef.dll's
        // recovered structs with them were left out).
        let t = "struct weight_loader::?A0xF78A99D4::LiteRtWeightLoader { int x; };\n\
                 struct holder { weight_loader::?A0xF78A99D4::LiteRtWeightLoader* p; long n; };\n\
                 struct ?A0x12ab::Top { int y; };\n";
        let (env, errs) = parse_header(t, Abi::new(8, true), &TypeEnv::default());
        assert!(errs.is_empty(), "{errs:?}");
        let h = &env.records["struct holder"];
        assert_eq!(h.fields[0].ty.text, "weight_loader::?A0xF78A99D4::LiteRtWeightLoader*");
        assert_eq!(h.size, 16);
        assert!(env.records.contains_key("struct ?A0x12ab::Top"));
        // (A conditional's `?` is no name: `a ? A0x1 : 2` needs `::`
        // before it.)
        let (_, errs) = parse_header("enum e { A0x1 = 1, B = 1 ? A0x1 : 2 };\n", Abi::new(8, true), &TypeEnv::default());
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn alignment_of_a_member_described_later() {
        // (32-bit MSVC's `std::string`: a union of 16 characters and a
        // pointer, after the struct that has it. Change 1090.)
        let of = |name: &str, kind: &str, size: u32, m: &[(&str, &str, u32, u32)]| DebugType {
            name: name.into(),
            kind: kind.into(),
            size,
            members: m
                .iter()
                .map(|(n, t, o, s)| ("field".to_string(), n.to_string(), t.to_string(), Some(*o), Some(*s), None, None))
                .collect(),
            ..Default::default()
        };
        let types = [
            of("Token", "struct", 32, &[("a", "Str", 0, 24), ("b", "int", 24, 4)]),
            of("Str", "struct", 24, &[("u", "Bxty", 0, 16), ("n", "unsigned int", 16, 4), ("cap", "unsigned int", 20, 4)]),
            of("Bxty", "union", 16, &[("buf", "char[16]", 0, 16), ("p", "char*", 0, 4)]),
        ];
        let env = debug_env(&types, super::Abi { ptr: 4, long: 4, max_align: 16, wchar: 2 });
        for n in ["Token", "Str", "Bxty"] {
            assert_eq!(env.records[n].align, 4, "{n}");
        }
    }
}
