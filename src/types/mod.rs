//! Types in a binary: classes, structs, unions, enums and typedefs.
//!
//! They come from:
//!
//! - DWARF debug information (in the binary, or a separate debug file):
//!   full layouts, bases, methods, enumerators, source positions;
//! - PDB type records (`pdb`): the same, for Windows binaries;
//! - C++ run-time type information (`rtti`), which optimised and stripped
//!   C++ binaries keep for every polymorphic class: the class names, their
//!   bases, and their virtual function tables. Both the Microsoft and the
//!   Itanium (GCC, Clang) layouts are read.
//!
//! Types with the same name from several sources are merged: the debug
//! information gives the layout, RTTI adds the vtables.

pub mod cpp;
mod dwarf;
pub(crate) mod pdb;
pub(crate) mod rtti;

use std::collections::HashMap;
use std::fmt::Write as _;

use object::Object;

use crate::model::Obj;

pub const FROM_DWARF: u8 = 1;
pub const FROM_PDB: u8 = 2;
pub const FROM_RTTI: u8 = 4;
pub const FROM_DOTNET: u8 = 8;
pub const FROM_JVM: u8 = 16;
pub const FROM_DEX: u8 = 32;

pub fn source_names(bits: u8) -> String {
    [
        (FROM_DWARF, "dwarf"),
        (FROM_PDB, "pdb"),
        (FROM_RTTI, "rtti"),
        (FROM_DOTNET, "dotnet"),
        (FROM_JVM, "jvm"),
        (FROM_DEX, "dex"),
    ]
    .iter()
    .filter(|(b, _)| bits & b != 0)
    .map(|(_, n)| *n)
    .collect::<Vec<_>>()
    .join(",")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Class,
    Struct,
    Union,
    Enum,
    Typedef,
}

impl Kind {
    pub fn from_name(s: &str) -> Kind {
        match s {
            "class" => Kind::Class,
            "union" => Kind::Union,
            "enum" => Kind::Enum,
            "typedef" => Kind::Typedef,
            _ => Kind::Struct,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Class => "class",
            Kind::Struct => "struct",
            Kind::Union => "union",
            Kind::Enum => "enum",
            Kind::Typedef => "typedef",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    Field,
    Base,
    VirtualBase,
    /// The hidden pointer to the vtable.
    VPtr,
    Method,
    Static,
    Enumerator,
}

impl MemberKind {
    pub fn from_name(s: &str) -> MemberKind {
        match s {
            "base" => MemberKind::Base,
            "virtual base" => MemberKind::VirtualBase,
            "vptr" => MemberKind::VPtr,
            "method" => MemberKind::Method,
            "static" => MemberKind::Static,
            "enumerator" => MemberKind::Enumerator,
            _ => MemberKind::Field,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            MemberKind::Field => "field",
            MemberKind::Base => "base",
            MemberKind::VirtualBase => "virtual base",
            MemberKind::VPtr => "vptr",
            MemberKind::Method => "method",
            MemberKind::Static => "static",
            MemberKind::Enumerator => "enumerator",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Member {
    pub kind: MemberKind,
    pub name: String,
    /// The member's type as C++ source would write it; for methods, the
    /// signature.
    pub type_name: String,
    pub offset: Option<u64>,
    pub size: Option<u64>,
    /// Bit fields: (bit offset within the byte at `offset`, bit count).
    pub bits: Option<(u32, u32)>,
    /// Enumerators.
    pub value: Option<i64>,
    /// virtual, pure, static, private, protected, artificial
    pub flags: Vec<&'static str>,
    /// Virtual methods: the slot in the vtable.
    pub slot: Option<u32>,
}

/// Member flags as stored (`virtual,pure`), back to the known names.
pub fn parse_flags(s: &str) -> Vec<&'static str> {
    const KNOWN: [&str; 6] = [
        "virtual",
        "pure",
        "static",
        "private",
        "protected",
        "artificial",
    ];
    s.split(',')
        .filter_map(|f| KNOWN.iter().find(|k| **k == f).copied())
        .collect()
}

impl Member {
    pub fn new(kind: MemberKind, name: String, type_name: String) -> Member {
        Member {
            kind,
            name,
            type_name,
            offset: None,
            size: None,
            bits: None,
            value: None,
            flags: Vec::new(),
            slot: None,
        }
    }
}

/// A virtual function table of a class.
#[derive(Clone, Debug)]
pub struct VTable {
    pub address: u64,
    /// Where in the object the pointer to this table is (0 for the main
    /// one; other values for the tables of bases in multiple inheritance).
    pub object_offset: i64,
    /// Function addresses, in slot order (0 for an empty slot).
    pub slots: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct TypeDef {
    pub kind: Kind,
    /// Fully qualified name (`zoo::Dog`, `Box<int>`).
    pub name: String,
    pub size: Option<u64>,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// `FROM_*` flags.
    pub sources: u8,
    pub members: Vec<Member>,
    /// Typedefs: the aliased type; enums: the underlying integer type.
    pub underlying: Option<String>,
    pub vtables: Vec<VTable>,
    /// The source files whose units define it so (DWARF; the units' own
    /// files, where a definition in a header has the header's in `file`).
    pub units: Vec<std::sync::Arc<str>>,
}

impl TypeDef {
    pub fn new(kind: Kind, name: String, source: u8) -> TypeDef {
        TypeDef {
            kind,
            name,
            size: None,
            file: None,
            line: None,
            sources: source,
            members: Vec::new(),
            underlying: None,
            vtables: Vec::new(),
            units: Vec::new(),
        }
    }

    pub fn bases(&self) -> impl Iterator<Item = &Member> {
        self.members
            .iter()
            .filter(|m| matches!(m.kind, MemberKind::Base | MemberKind::VirtualBase))
    }
}

#[derive(Default)]
pub struct Types {
    /// Sorted by name.
    pub list: Vec<TypeDef>,
    /// Global variables debug information describes, by address.
    pub globals: Vec<GlobalVar>,
}

/// A global variable from debug information.
#[derive(Clone, Debug, PartialEq)]
pub struct GlobalVar {
    pub address: u64,
    /// Qualified (`ns::counter`).
    pub name: String,
    /// As C++ writes it (as members' types are).
    pub type_name: String,
    pub size: Option<u64>,
}

impl Types {
    /// Addresses of the functions in vtables (for the function finder).
    pub fn vtable_functions(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .list
            .iter()
            .flat_map(|t| t.vtables.iter().flat_map(|vt| vt.slots.iter().copied()))
            .filter(|&a| a != 0)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// Is `name` from a language runtime or standard library (hidden by
/// default in listings)?
pub fn is_system_name(name: &str) -> bool {
    name.starts_with("std::")
        || name.starts_with("__")
        || name.starts_with("_IO_")
        || name.starts_with("_G_")
        || name.starts_with("__gnu_cxx::")
        || name.starts_with("__cxxabiv1::")
        || name.starts_with("_Unwind")
        || name.starts_with("_Float")
        || name.starts_with("<")
}

/// The functions in the RTTI vtables of `obj` (cheap: no debug info read).
pub fn vtable_functions(obj: &Obj) -> Vec<u64> {
    Types {
        list: rtti::types(obj),
        globals: Vec::new(),
    }
    .vtable_functions()
}

/// Find the types of `obj`: from its own DWARF, from its separate debug
/// file (`debug`), and from C++ RTTI.
/// Function prototypes from the DWARF in `file`, by address.
pub fn dwarf_protos(file: &object::File<'_>) -> Vec<(u64, crate::decompile::proto::Proto)> {
    dwarf::protos(file)
}

/// A PE's preferred image base (0 for other formats).
pub(crate) fn image_base(obj: &Obj) -> u64 {
    match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        Some(object::File::Pe64(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        _ => 0,
    }
}

/// A PE's Control Flow Guard pointers from its load configuration:
/// `GuardCFCheckFunctionPointer` and `GuardCFDispatchFunctionPointer`
/// (the cells `call [__guard_check_icall_fptr]` and `call
/// [__guard_dispatch_icall_fptr]` read; 0 where there is none). Named so
/// without a PDB as with one (change 472).
pub(crate) fn guard_pointers(obj: &Obj) -> Option<(u64, u64)> {
    use object::read::pe::ImageOptionalHeader;
    use object::LittleEndian as LE;
    let (base, dirs) = match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => (f.nt_headers().optional_header.image_base(), f.data_directories()),
        Some(object::File::Pe64(f)) => (f.nt_headers().optional_header.image_base(), f.data_directories()),
        _ => return None,
    };
    let d = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)?;
    let rva = d.virtual_address.get(LE);
    if rva == 0 {
        return None;
    }
    let a = base + rva as u64;
    let s = obj.sections.iter().find(|s| s.contents && a >= s.vma && a < s.vma + s.data.len() as u64)?;
    let lc = &s.data[(a - s.vma) as usize..];
    let size = u32::from_le_bytes(lc.get(..4)?.try_into().ok()?) as usize;
    let word = |o: usize, w: usize| -> u64 {
        if o + w > size.min(lc.len()) {
            return 0;
        }
        if w == 8 {
            u64::from_le_bytes(lc[o..o + 8].try_into().unwrap_or_default())
        } else {
            u32::from_le_bytes(lc[o..o + 4].try_into().unwrap_or_default()) as u64
        }
    };
    let (check, dispatch) = if obj.bits64 { (word(0x70, 8), word(0x78, 8)) } else { (word(0x48, 4), word(0x4c, 4)) };
    (check != 0 || dispatch != 0).then_some((check, dispatch))
}

/// Function prototypes from a PDB, by address in `obj`.
pub fn pdb_protos(path: &std::path::Path, obj: &Obj) -> Vec<(u64, crate::decompile::proto::Proto)> {
    let base = match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        Some(object::File::Pe64(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        _ => 0,
    };
    pdb::protos(path, base, if obj.bits64 { 8 } else { 4 })
}

pub fn find(obj: &Obj, debug: Option<&crate::debuginfo::DebugInfo>) -> Types {
    let mut all: Vec<TypeDef> = Vec::new();
    let mut globals: Vec<GlobalVar> = Vec::new();
    let mut have_debug = false;
    if let Some(file) = obj.file.as_ref()
        && obj
            .sections
            .iter()
            .any(|s| s.name == ".debug_info" && !s.data.is_empty())
    {
        let (t, g) = dwarf::types_and_globals(file);
        all.extend(t);
        globals = g;
        have_debug = true;
    }
    if !have_debug && let Some(d) = debug {
        match d.kind {
            crate::debuginfo::Kind::Pdb => {
                all.extend(pdb::types(&d.path));
                globals = pdb::globals(&d.path, image_base(obj), if obj.bits64 { 8 } else { 4 });
            }
            crate::debuginfo::Kind::Dwarf => {
                if let Ok(data) = std::fs::read(&d.path) {
                    let data = match obj.file.as_ref().and_then(|f| f.mach_uuid().ok().flatten()) {
                        Some(uuid) => crate::debuginfo::dsym_slice(&data, &uuid)
                            .map(<[u8]>::to_vec)
                            .unwrap_or_else(|| data.clone()),
                        None => data,
                    };
                    if let Ok(f) = object::File::parse(&*data) {
                        let (t, g) = dwarf::types_and_globals(&f);
                        all.extend(t);
                        globals = g;
                    }
                }
            }
        }
    }
    all.extend(rtti::types(obj));
    if let Some(asm) = obj.dotnet() {
        all.extend(dotnet_types(asm));
    }
    if let Some(cf) = obj.jvm() {
        all.extend(jvm_types(cf));
    }
    if let Some(dex) = obj.dex() {
        all.extend(dex_types(dex));
    }
    let mut list = merge(all);
    typedef_sizes(&mut list);
    vtables_from_symbols(obj, &mut list);
    Types { list, globals }
}

/// Classes the debug information describes without their vtables (a
/// program built without RTTI, where nothing else says where they are):
/// the vtable from the symbol that names it (`_ZTV7Counter`, "vtable for
/// Counter"), its slots after the offset to the top and the type
/// information's pointer, up to the first word that isn't a function's
/// address.
fn vtables_from_symbols(obj: &Obj, list: &mut [TypeDef]) {
    use object::{Object, ObjectSymbol};
    let Some(file) = obj.file.as_ref() else {
        return;
    };
    if obj.relocatable {
        return;
    }
    let ptr = if obj.bits64 { 8u64 } else { 4 };
    let little = file.is_little_endian();
    let word = |a: u64| -> Option<u64> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.contains(a) && s.contains(a + ptr - 1))?;
        let o = (a - s.vma) as usize;
        let b = s.data.get(o..o + ptr as usize)?;
        let mut x = [0u8; 8];
        x[..b.len()].copy_from_slice(b);
        Some(if little {
            u64::from_le_bytes(x)
        } else {
            u64::from_be_bytes(x) >> (64 - 8 * ptr)
        })
    };
    let is_code = |a: u64| obj.sections.iter().any(|s| s.code && s.contains(a));
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (i, t) in list.iter().enumerate() {
        if matches!(t.kind, Kind::Class | Kind::Struct) && t.vtables.is_empty() {
            by_name.insert(t.name.clone(), i);
        }
    }
    if by_name.is_empty() {
        return;
    }
    for sym in file.symbols() {
        let Ok(n) = sym.name() else { continue };
        if !n.starts_with("_ZTV") || sym.size() < 3 * ptr {
            continue;
        }
        let d = crate::symbols::demangle_any(n);
        let Some(class) = d.strip_prefix("vtable for ") else {
            continue;
        };
        let Some(&i) = by_name.get(class) else {
            continue;
        };
        let start = sym.address() + 2 * ptr;
        let end = sym.address() + sym.size();
        let mut slots = Vec::new();
        let mut a = start;
        while a + ptr <= end {
            match word(a) {
                Some(w) if is_code(w) => slots.push(w),
                _ => break,
            }
            a += ptr;
        }
        if !slots.is_empty() {
            list[i].vtables.push(VTable {
                address: start,
                object_offset: 0,
                slots,
            });
            by_name.remove(class);
        }
    }
}

/// A typedef is as big as the type it names, when that type is known.
fn typedef_sizes(list: &mut [TypeDef]) {
    let sizes: HashMap<String, u64> = list
        .iter()
        .filter(|t| t.kind != Kind::Typedef)
        .filter_map(|t| Some((t.name.clone(), t.size?)))
        .collect();
    for t in list.iter_mut() {
        if t.kind == Kind::Typedef
            && t.size.is_none()
            && let Some(&s) = t.underlying.as_ref().and_then(|u| sizes.get(u))
        {
            t.size = Some(s);
        }
    }
}

/// One definition per (kind, name): debug information first, then RTTI
/// adds vtables and fills in what is missing.
///
/// Two that differ, of two source files, stay two: BusyBox's 49 `struct
/// globals`, one of each program in it, were the first one's, and
/// `get_cred_or_die` read `hdparm`'s `piomode` (change 978,
/// `KIRE_ONE_TYPE_PER_NAME`; which a function sees: `TypeEnv::
/// unit_overlay`). The fullest is first.
fn merge(all: Vec<TypeDef>) -> Vec<TypeDef> {
    let one = crate::switches::on("KIRE_ONE_TYPE_PER_NAME");
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    // (A member's name, offset, bits and value.)
    type Shape = (String, Option<u64>, Option<(u32, u32)>, Option<i64>);
    let fields = |t: &TypeDef| -> Vec<Shape> {
        t.members
            .iter()
            .filter(|m| matches!(m.kind, MemberKind::Field | MemberKind::Enumerator))
            .map(|m| (m.name.clone(), m.offset, m.bits, m.value))
            .collect()
    };
    let differ = |a: &TypeDef, b: &TypeDef| -> bool {
        if one || a.units.is_empty() || b.units.is_empty() {
            return false;
        }
        if a.kind == Kind::Typedef {
            return a.underlying.is_some() && b.underlying.is_some() && a.underlying != b.underlying;
        }
        let (x, y) = (fields(a), fields(b));
        !x.is_empty() && !y.is_empty() && (a.size != b.size || x != y)
    };
    let mut out: Vec<TypeDef> = Vec::new();
    // Debug information before RTTI, richer definitions first.
    let mut all = all;
    all.sort_by_key(|t| {
        (
            t.sources & FROM_RTTI != 0,
            std::cmp::Reverse(t.members.len()),
        )
    });
    for t in all {
        // RTTI only knows that a polymorphic type is a class or a struct.
        let key = if matches!(t.kind, Kind::Class | Kind::Struct) {
            format!("C {}", t.name)
        } else {
            format!("{} {}", t.kind.name(), t.name)
        };
        let known = by_name.entry(key).or_default();
        match known.iter().find(|&&i| !differ(&out[i], &t)) {
            None => {
                known.push(out.len());
                out.push(t);
            }
            Some(&i) => {
                let e = &mut out[i];
                e.units.extend(t.units.iter().cloned());
                e.sources |= t.sources;
                // Where a complete object has its virtual bases (RTTI
                // reads it from the vtables; debug information gives a
                // way to find it at run time).
                for m in e.members.iter_mut() {
                    if m.kind == MemberKind::VirtualBase
                        && m.offset.is_none()
                        && let Some(o) = t
                            .members
                            .iter()
                            .find(|r| r.kind == MemberKind::VirtualBase && r.name == m.name)
                            .and_then(|r| r.offset)
                    {
                        m.offset = Some(o);
                    }
                }
                if e.members.is_empty() {
                    e.members = t.members;
                } else if t.sources & FROM_RTTI != 0
                    && !e
                        .members
                        .iter()
                        .any(|m| m.kind == MemberKind::Base || m.kind == MemberKind::VirtualBase)
                {
                    // Bases from RTTI when the debug info had none.
                    let bases: Vec<Member> = t.bases().cloned().collect();
                    e.members.splice(0..0, bases);
                }
                e.vtables.extend(t.vtables);
                e.size = e.size.or(t.size);
                e.file = e.file.take().or(t.file);
                e.line = e.line.or(t.line);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.kind.name().cmp(b.kind.name())));
    out
}

// ---------------------------------------------------------------------------
// --types
// ---------------------------------------------------------------------------

fn matches(name: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if pattern.contains(['*', '?']) {
        glob(pattern.as_bytes(), name.as_bytes())
    } else {
        name.to_lowercase().contains(&pattern.to_lowercase())
    }
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
        (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => glob(&p[1..], &s[1..]),
        _ => false,
    }
}

/// The C++-like declaration line of a type: `class zoo::Dog : public zoo::Animal`.
pub fn header(t: &TypeDef) -> String {
    let mut s = format!("{} {}", t.kind.name(), t.name);
    if let Some(u) = &t.underlying {
        if t.kind == Kind::Typedef {
            return format!("typedef {u} {}", t.name);
        }
        let _ = write!(s, " : {u}");
    }
    let bases: Vec<String> = t
        .bases()
        .map(|b| {
            let mut x = String::new();
            if b.flags.contains(&"private") {
                x.push_str("private ");
            } else if b.flags.contains(&"protected") {
                x.push_str("protected ");
            } else {
                x.push_str("public ");
            }
            if b.kind == MemberKind::VirtualBase {
                x.push_str("virtual ");
            }
            x.push_str(&b.name);
            x
        })
        .collect();
    if !bases.is_empty() {
        let _ = write!(s, " : {}", bases.join(", "));
    }
    s
}

/// A method as C++ declares it: `const char* sound() const`; constructors
/// and destructors without the `void`.
pub fn method_decl(class: &str, m: &Member) -> String {
    let short = class.rsplit("::").next().unwrap_or(class);
    let short = short.rsplit('.').next().unwrap_or(short);
    let short = short.split('<').next().unwrap_or(short);
    if m.name == "<clinit>" {
        return "static {}".into();
    }
    match m.type_name.split_once('(') {
        Some((ret, rest)) => {
            let ret = ret.trim();
            if m.name == "<init>" || m.name == ".ctor" {
                format!("{short}({rest}")
            } else if m.name == short || m.name.starts_with('~') || ret.is_empty() {
                format!("{}({rest}", m.name)
            } else {
                format!("{ret} {}({rest}", m.name)
            }
        }
        None => format!("{}()", m.name),
    }
}

/// Print types like a C++ header with offsets (`kire --types`).
pub fn dump(
    obj: &Obj,
    pattern: &str,
    all: bool,
    cpp: bool,
    debug: Option<&(
        crate::debuginfo::Lookup,
        Option<crate::debuginfo::DebugInfo>,
    )>,
    out: &mut String,
) {
    let types = find(obj, debug.and_then(|d| d.1.as_ref()));
    let shown: Vec<&TypeDef> = types
        .list
        .iter()
        .filter(|t| {
            matches(&t.name, pattern) && (all || !pattern.is_empty() || !is_system_name(&t.name))
        })
        .collect();
    let hidden = types.list.len() - shown.len();
    let _ = write!(out, "Types: {}", shown.len());
    if hidden > 0 && pattern.is_empty() && !all {
        let _ = write!(
            out,
            " ({hidden} from the standard library and runtime not shown; --types-all shows them)"
        );
    }
    out.push('\n');
    let names: std::collections::HashSet<&str> =
        types.list.iter().map(|t| t.name.as_str()).collect();
    for t in shown {
        out.push('\n');
        if cpp {
            cpp::render(t, &|n| names.contains(n), &|_| None, out);
        } else {
            render(t, &|a| obj.fmt_vma(a), &|_| None, out);
        }
    }
}

/// One type, like a C++ declaration with offsets and sizes.
/// `slot_name` names the function in a vtable slot, when known.
pub fn render(
    t: &TypeDef,
    fmt_addr: &dyn Fn(u64) -> String,
    slot_name: &dyn Fn(u64) -> Option<String>,
    out: &mut String,
) {
    let mut note = Vec::new();
    if let Some(s) = t.size {
        note.push(format!("{s} bytes"));
    }
    if let (Some(f), Some(l)) = (&t.file, t.line) {
        note.push(format!("{}:{l}", f.rsplit(['/', '\\']).next().unwrap_or(f)));
    }
    note.push(source_names(t.sources));
    let _ = writeln!(out, "{}  // {}", header(t), note.join(", "));
    // Bases and fields in layout order, then statics, enumerators, methods.
    let rank = |m: &Member| match m.kind {
        MemberKind::Base | MemberKind::VirtualBase | MemberKind::VPtr | MemberKind::Field => 0,
        MemberKind::Static => 1,
        MemberKind::Enumerator => 2,
        MemberKind::Method => 3,
    };
    let mut ordered: Vec<&Member> = t.members.iter().collect();
    ordered.sort_by_key(|m| {
        (
            rank(m),
            if rank(m) == 0 {
                m.offset.unwrap_or(u64::MAX)
            } else {
                0
            },
            m.bits.map(|b| b.0).unwrap_or(0),
        )
    });
    for m in ordered {
        match m.kind {
            MemberKind::Base | MemberKind::VirtualBase => {
                if let Some(o) = m.offset {
                    let _ = writeln!(
                        out,
                        "  {o:>6} {:>5}  {} ({})",
                        m.size.map(|s| s.to_string()).unwrap_or_default(),
                        m.name,
                        m.kind.name()
                    );
                }
            }
            MemberKind::Field | MemberKind::VPtr => {
                let off = match (m.offset, m.bits) {
                    (Some(o), Some((b, _))) => format!("{o}:{b}"),
                    (Some(o), None) => o.to_string(),
                    _ => "?".into(),
                };
                let size = match m.bits {
                    Some((_, n)) => format!("{n}b"),
                    None => m.size.map(|s| s.to_string()).unwrap_or_default(),
                };
                let _ = writeln!(out, "  {off:>6} {size:>5}  {} {}", m.type_name, m.name);
            }
            MemberKind::Enumerator => {
                let _ = writeln!(out, "  {} = {}", m.name, m.value.unwrap_or(0));
            }
            MemberKind::Static => {
                let _ = writeln!(out, "         static  {} {}", m.type_name, m.name);
            }
            MemberKind::Method => {
                let mut line = "         ".to_string();
                if m.flags.contains(&"virtual") {
                    line.push_str("virtual ");
                }
                line.push_str(&method_decl(&t.name, m));
                if m.flags.contains(&"pure") {
                    line.push_str(" = 0");
                }
                if let Some(s) = m.slot {
                    let _ = write!(line, "  [slot {s}]");
                }
                let _ = writeln!(out, "{line}");
            }
        }
    }
    for vt in &t.vtables {
        let _ = writeln!(
            out,
            "  vtable at {} (object offset {}): {} slots",
            fmt_addr(vt.address),
            vt.object_offset,
            vt.slots.len()
        );
        for (i, s) in vt.slots.iter().enumerate() {
            let what = if *s == 0 {
                "-".to_string()
            } else {
                match slot_name(*s) {
                    Some(n) => format!("{s:x} {n}"),
                    None => format!("{s:x}"),
                }
            };
            let _ = writeln!(out, "    [{i}] {what}");
        }
    }
}

/// The types found, in the form the decompiler lays out (see
/// `decompile::ctypes::debug_env`).
pub fn debug_types(types: &Types) -> Vec<crate::decompile::ctypes::DebugType> {
    types
        .list
        .iter()
        .map(|t| crate::decompile::ctypes::DebugType {
            kind: t.kind.name().to_string(),
            name: t.name.clone(),
            size: t.size.unwrap_or(0) as u32,
            underlying: t.underlying.clone(),
            members: t
                .members
                .iter()
                .map(|m| {
                    (
                        m.kind.name().to_string(),
                        m.name.clone(),
                        m.type_name.clone(),
                        m.offset.map(|o| o as u32),
                        m.size.map(|s| s as u32),
                        m.bits.map(|b| b.0),
                        m.bits.map(|b| b.1),
                    )
                })
                .collect(),
            virtuals: t
                .members
                .iter()
                .filter(|m| m.kind == MemberKind::Method)
                .filter_map(|m| Some((m.slot?, (m.name.clone(), m.type_name.clone()))))
                .collect(),
            vtables: t
                .vtables
                .iter()
                .map(|v| (v.address, v.object_offset))
                .collect(),
            enumerators: t
                .members
                .iter()
                .filter(|m| m.kind == MemberKind::Enumerator)
                .filter_map(|m| Some((m.name.clone(), m.value?)))
                .collect(),
        })
        .collect()
}

/// Convert ECMA-335 `.NET` `TypeDef` rows into Kire `TypeDef` records so
/// classes, structs, interfaces, enums, fields, and methods appear in the
/// Types view, API, and MCP.
fn dotnet_types(asm: &crate::dotnet::Assembly) -> Vec<TypeDef> {
    use crate::dotnet::{
        FD_ACCESS_MASK, FD_FAMILY, FD_LITERAL, FD_PRIVATE, FD_STATIC, MD_ABSTRACT, MD_ACCESS_MASK,
        MD_FAMILY, MD_PRIVATE, MD_STATIC, MD_VIRTUAL, TD_INTERFACE,
    };
    let mut out = Vec::new();
    for td in &asm.type_defs {
        if td.name == "<Module>" {
            continue;
        }
        let full = asm.full_type_name(td.token);
        let extends_full = if td.extends.is_null() {
            String::new()
        } else {
            asm.full_type_name(td.extends)
        };
        let is_enum = extends_full == "System.Enum";
        let is_struct = extends_full == "System.ValueType";
        let is_iface = (td.flags & TD_INTERFACE) != 0;
        let kind = if is_enum {
            Kind::Enum
        } else if is_struct {
            Kind::Struct
        } else {
            Kind::Class
        };
        let mut def = TypeDef::new(kind, full, FROM_DOTNET);
        let type_gen = asm.generic_param_names(td.token);

        if !is_enum
            && !is_struct
            && !is_iface
            && !extends_full.is_empty()
            && extends_full != "System.Object"
        {
            def.members.push(Member::new(
                MemberKind::Base,
                asm.short_type_name(td.extends),
                extends_full,
            ));
        }
        for &(cls, iface) in &asm.interfaces {
            if cls == td.token {
                def.members.push(Member::new(
                    MemberKind::Base,
                    asm.short_type_name(iface),
                    asm.full_type_name(iface),
                ));
            }
        }

        let fs = td.field_start.saturating_sub(1) as usize;
        let fe = td.field_end.saturating_sub(1).min(asm.fields.len() as u32) as usize;
        for f in asm.fields.get(fs..fe).into_iter().flatten() {
            let fty = f
                .field_type
                .as_ref()
                .map(|t| t.format_cs(asm, &type_gen, &[]))
                .unwrap_or_else(|| "object".into());
            if is_enum && (f.flags & FD_LITERAL) != 0 {
                let mut m = Member::new(MemberKind::Enumerator, f.name.clone(), fty);
                if let Some(c) = asm.constant_for(f.token) {
                    m.value = match c.elem_type {
                        0x04 => c.value.first().map(|&b| b as i8 as i64),
                        0x05 => c.value.first().map(|&b| b as i64),
                        0x06 => c.value.get(..2).map(|b| i16::from_le_bytes([b[0], b[1]]) as i64),
                        0x07 => c.value.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]) as i64),
                        0x08 => c.value.get(..4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64),
                        0x09 => c.value.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64),
                        0x0A => c.value.get(..8).map(|b| i64::from_le_bytes(b.try_into().unwrap())),
                        _ => None,
                    };
                }
                def.members.push(m);
            } else {
                let mk = if (f.flags & FD_STATIC) != 0 {
                    MemberKind::Static
                } else {
                    MemberKind::Field
                };
                let mut m = Member::new(mk, f.name.clone(), fty);
                if (f.flags & FD_STATIC) != 0 {
                    m.flags.push("static");
                }
                match f.flags & FD_ACCESS_MASK {
                    FD_PRIVATE => m.flags.push("private"),
                    FD_FAMILY => m.flags.push("protected"),
                    _ => {}
                }
                def.members.push(m);
            }
        }

        let ms = td.method_start.saturating_sub(1) as usize;
        let me = td.method_end.saturating_sub(1).min(asm.methods.len() as u32) as usize;
        for mdef in asm.methods.get(ms..me).into_iter().flatten() {
            let mgen = asm.generic_param_names(mdef.token);
            let ret = mdef.signature.ret.format_cs(asm, &type_gen, &mgen);
            let ps: Vec<String> = mdef
                .signature
                .params
                .iter()
                .map(|p| p.format_cs(asm, &type_gen, &mgen))
                .collect();
            let sig_s = format!("{ret}({})", ps.join(", "));
            let mut m = Member::new(MemberKind::Method, mdef.name.clone(), sig_s);
            if (mdef.flags & MD_STATIC) != 0 {
                m.flags.push("static");
            }
            if (mdef.flags & MD_VIRTUAL) != 0 {
                m.flags.push("virtual");
            }
            if (mdef.flags & MD_ABSTRACT) != 0 {
                m.flags.push("pure");
            }
            match mdef.flags & MD_ACCESS_MASK {
                MD_PRIVATE => m.flags.push("private"),
                MD_FAMILY => m.flags.push("protected"),
                _ => {}
            }
            def.members.push(m);
        }

        out.push(def);
    }
    out
}

/// JVM `.class` metadata as `TypeDef` records so classes, interfaces, enums,
/// inheritance, fields, and methods (including `abstract` / `native` methods
/// with no bytecode body) appear in the Types view, API, and MCP.
fn jvm_types(cf: &crate::jvm::ClassFile) -> Vec<TypeDef> {
    use crate::jvm::{
        ACC_ABSTRACT, ACC_ENUM, ACC_FINAL, ACC_INTERFACE, ACC_PRIVATE, ACC_PROTECTED, ACC_STATIC,
        ACC_SYNTHETIC,
    };
    let is_enum = (cf.access_flags & ACC_ENUM) != 0;
    let is_iface = (cf.access_flags & ACC_INTERFACE) != 0;
    let kind = if is_enum { Kind::Enum } else { Kind::Class };
    let full = cf.this_class.replace('/', ".");
    let mut def = TypeDef::new(kind, full, FROM_JVM);
    def.file = cf.source_file.clone();

    if !is_enum
        && !is_iface
        && let Some(sup) = cf.super_class.as_deref()
        && sup != "java/lang/Object"
        && sup != "java/lang/Enum"
    {
        let sup_full = sup.replace('/', ".");
        def.members
            .push(Member::new(MemberKind::Base, sup_full.clone(), sup_full));
    }
    for iface in &cf.interfaces {
        let iface_full = iface.replace('/', ".");
        def.members
            .push(Member::new(MemberKind::Base, iface_full.clone(), iface_full));
    }

    for fld in &cf.fields {
        let (fty, _) = crate::jvm::parse_field_type(&fld.descriptor);
        if is_enum && (fld.access_flags & ACC_ENUM) != 0 {
            def.members
                .push(Member::new(MemberKind::Enumerator, fld.name.clone(), fty));
            continue;
        }
        let mk = if (fld.access_flags & ACC_STATIC) != 0 {
            MemberKind::Static
        } else {
            MemberKind::Field
        };
        let mut m = Member::new(mk, fld.name.clone(), fty);
        if (fld.access_flags & ACC_STATIC) != 0 {
            m.flags.push("static");
        }
        if (fld.access_flags & ACC_PRIVATE) != 0 {
            m.flags.push("private");
        } else if (fld.access_flags & ACC_PROTECTED) != 0 {
            m.flags.push("protected");
        }
        if (fld.access_flags & ACC_SYNTHETIC) != 0 {
            m.flags.push("artificial");
        }
        def.members.push(m);
    }

    for md in &cf.methods {
        let (params, ret) = crate::jvm::parse_method_descriptor(&md.descriptor);
        let sig_s = format!("{ret}({})", params.join(", "));
        let mut m = Member::new(MemberKind::Method, md.name.clone(), sig_s);
        if (md.access_flags & ACC_STATIC) != 0 {
            m.flags.push("static");
        }
        if (md.access_flags & ACC_ABSTRACT) != 0 {
            m.flags.push("virtual");
            m.flags.push("pure");
        } else if (md.access_flags & (ACC_STATIC | ACC_PRIVATE | ACC_FINAL)) == 0
            && md.name != "<init>"
            && md.name != "<clinit>"
        {
            m.flags.push("virtual");
        }
        if (md.access_flags & ACC_PRIVATE) != 0 {
            m.flags.push("private");
        } else if (md.access_flags & ACC_PROTECTED) != 0 {
            m.flags.push("protected");
        }
        if (md.access_flags & ACC_SYNTHETIC) != 0 {
            m.flags.push("artificial");
        }
        def.members.push(m);
    }

    vec![def]
}

/// Android Dalvik `.dex` metadata as `TypeDef` records so every class,
/// interface, enum, field, and method appears in Types view, API, and MCP.
fn dex_types(dex: &crate::dex::DexFile) -> Vec<TypeDef> {
    use crate::dex::{
        ACC_ABSTRACT, ACC_ENUM, ACC_FINAL, ACC_INTERFACE, ACC_PRIVATE, ACC_PROTECTED, ACC_STATIC,
        ACC_SYNTHETIC, format_class_name, format_type_desc,
    };
    let mut out = Vec::with_capacity(dex.classes.len());
    for cls in &dex.classes {
        let is_enum = (cls.access_flags & ACC_ENUM) != 0;
        let is_iface = (cls.access_flags & ACC_INTERFACE) != 0;
        let kind = if is_enum { Kind::Enum } else { Kind::Class };
        let mut def = TypeDef::new(kind, cls.full_java_name(), FROM_DEX);
        def.file = cls.source_file.clone();

        if !is_enum
            && !is_iface
            && let Some(sup) = cls.superclass_desc.as_deref()
            && sup != "Ljava/lang/Object;"
            && sup != "Ljava/lang/Enum;"
        {
            let sup_full = format_class_name(sup);
            def.members
                .push(Member::new(MemberKind::Base, sup_full.clone(), sup_full));
        }
        for iface in &cls.interfaces {
            let iface_full = format_class_name(iface);
            def.members
                .push(Member::new(MemberKind::Base, iface_full.clone(), iface_full));
        }
        for fld in cls.all_fields() {
            let Some(fid) = dex.field_id(fld) else {
                continue;
            };
            let fty = format_type_desc(&fid.type_desc);
            if is_enum && (fld.access_flags & ACC_ENUM) != 0 {
                def.members
                    .push(Member::new(MemberKind::Enumerator, fid.name.clone(), fty));
                continue;
            }
            let mk = if (fld.access_flags & ACC_STATIC) != 0 {
                MemberKind::Static
            } else {
                MemberKind::Field
            };
            let mut m = Member::new(mk, fid.name.clone(), fty);
            if (fld.access_flags & ACC_STATIC) != 0 {
                m.flags.push("static");
            }
            if (fld.access_flags & ACC_PRIVATE) != 0 {
                m.flags.push("private");
            } else if (fld.access_flags & ACC_PROTECTED) != 0 {
                m.flags.push("protected");
            }
            if (fld.access_flags & ACC_SYNTHETIC) != 0 {
                m.flags.push("artificial");
            }
            def.members.push(m);
        }
        for md in cls.all_methods() {
            let Some(mid) = dex.method_id(md) else {
                continue;
            };
            let (params, ret) = dex
                .method_proto(mid)
                .map(|p| {
                    (
                        p.params
                            .iter()
                            .map(|t| format_type_desc(t))
                            .collect::<Vec<_>>(),
                        format_type_desc(&p.return_type),
                    )
                })
                .unwrap_or_else(|| (Vec::new(), "void".to_string()));
            let sig_s = format!("{ret}({})", params.join(", "));
            let mut m = Member::new(MemberKind::Method, mid.name.clone(), sig_s);
            if (md.access_flags & ACC_STATIC) != 0 {
                m.flags.push("static");
            }
            if (md.access_flags & ACC_ABSTRACT) != 0 {
                m.flags.push("virtual");
                m.flags.push("pure");
            } else if (md.access_flags & (ACC_STATIC | ACC_PRIVATE | ACC_FINAL)) == 0
                && mid.name != "<init>"
                && mid.name != "<clinit>"
            {
                m.flags.push("virtual");
            }
            if (md.access_flags & ACC_PRIVATE) != 0 {
                m.flags.push("private");
            } else if (md.access_flags & ACC_PROTECTED) != 0 {
                m.flags.push("protected");
            }
            if (md.access_flags & ACC_SYNTHETIC) != 0 {
                m.flags.push("artificial");
            }
            def.members.push(m);
        }
        out.push(def);
    }
    out
}

/// Render a JVM `TypeDef` as a Java class/enum declaration (for the Types view
/// `"As Java"` summary, instead of C++ syntax).
pub fn render_java(def: &TypeDef, out: &mut String) {
    let (pkg, simple) = match def.name.rsplit_once('.') {
        Some((p, s)) => (Some(p), s),
        None => (None, def.name.as_str()),
    };
    if let Some(p) = pkg {
        let _ = writeln!(out, "package {p};\n");
    }
    let has_pure = def
        .members
        .iter()
        .any(|m| m.kind == MemberKind::Method && m.flags.contains(&"pure"));
    let kw = match def.kind {
        Kind::Enum => "enum",
        _ if has_pure => "abstract class",
        _ => "class",
    };
    let bases: Vec<&str> = def
        .members
        .iter()
        .filter(|m| matches!(m.kind, MemberKind::Base | MemberKind::VirtualBase))
        .map(|m| m.name.as_str())
        .collect();
    let _ = write!(out, "public {kw} {simple}");
    if !bases.is_empty() {
        let _ = write!(out, " extends {}", bases.join(", "));
    }
    out.push_str(" {\n");

    let enums: Vec<&Member> = def
        .members
        .iter()
        .filter(|m| m.kind == MemberKind::Enumerator)
        .collect();
    if !enums.is_empty() {
        for (i, e) in enums.iter().enumerate() {
            let sep = if i + 1 == enums.len() { ";" } else { "," };
            let _ = writeln!(out, "    {}{sep}", e.name);
        }
    }

    for m in &def.members {
        if !matches!(m.kind, MemberKind::Field | MemberKind::Static) {
            continue;
        }
        let vis = if m.flags.contains(&"private") {
            "private "
        } else if m.flags.contains(&"protected") {
            "protected "
        } else {
            "public "
        };
        let stat = if m.kind == MemberKind::Static || m.flags.contains(&"static") {
            "static "
        } else {
            ""
        };
        let synth = if m.flags.contains(&"artificial") {
            " /* synthetic */"
        } else {
            ""
        };
        let _ = writeln!(out, "    {vis}{stat}{} {};{synth}", m.type_name, m.name);
    }

    for m in &def.members {
        if m.kind != MemberKind::Method {
            continue;
        }
        if m.name == "<clinit>" {
            out.push_str("    static { /* class initializer */ }\n");
            continue;
        }
        let vis = if m.flags.contains(&"private") {
            "private "
        } else if m.flags.contains(&"protected") {
            "protected "
        } else {
            "public "
        };
        let stat = if m.flags.contains(&"static") {
            "static "
        } else {
            ""
        };
        let abs = if m.flags.contains(&"pure") {
            "abstract "
        } else {
            ""
        };
        let synth = if m.flags.contains(&"artificial") {
            " /* synthetic */"
        } else {
            ""
        };
        let (ret, params) = match m.type_name.find('(') {
            Some(i) => (m.type_name[..i].trim(), &m.type_name[i..]),
            None => (m.type_name.as_str(), "()"),
        };
        if m.name == "<init>" {
            let _ = writeln!(out, "    {vis}{simple}{params};{synth}");
        } else {
            let _ = writeln!(out, "    {vis}{stat}{abs}{ret} {}{params};{synth}", m.name);
        }
    }

    out.push_str("}\n");
}
