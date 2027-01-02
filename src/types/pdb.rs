//! Types from a PDB's type records (TPI stream): classes, structs, unions
//! and enums, with members, bases, methods and vtable slots.

use std::path::Path;

use pdb2::{FallibleIterator, TypeData, TypeIndex};

use super::{FROM_PDB, Kind, Member, MemberKind, TypeDef};

pub fn types(path: &Path) -> Vec<TypeDef> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(mut pdb) = pdb2::PDB::open(file) else {
        return Vec::new();
    };
    let Ok(info) = pdb.type_information() else {
        return Vec::new();
    };
    let mut finder = info.finder();
    let mut indexes = Vec::new();
    let mut it = info.iter();
    while let Ok(Some(item)) = it.next() {
        finder.update(&it);
        indexes.push(item.index());
    }
    // Source positions of user-defined types (LF_UDT_SRC_LINE, in the IPI
    // stream).
    let mut positions: std::collections::HashMap<TypeIndex, (String, u32)> = Default::default();
    if let (Ok(ids), Ok(strings)) = (pdb.id_information(), pdb.string_table()) {
        let mut it = ids.iter();
        while let Ok(Some(item)) = it.next() {
            if let Ok(pdb2::IdData::UserDefinedTypeSource(src)) = item.parse() {
                let file = match src.source_file {
                    pdb2::UserDefinedTypeSourceFileRef::Local(id) => {
                        let mut f = ids.finder();
                        let mut it2 = ids.iter();
                        while let Ok(Some(_)) = it2.next() {
                            f.update(&it2);
                        }
                        f.find(id)
                            .ok()
                            .and_then(|i| match i.parse() {
                                Ok(pdb2::IdData::String(s)) => {
                                    Some(s.name.to_string().into_owned())
                                }
                                _ => None,
                            })
                            .unwrap_or_default()
                    }
                    pdb2::UserDefinedTypeSourceFileRef::Remote(_, r) => r
                        .to_string_lossy(&strings)
                        .map(|s| s.into_owned())
                        .unwrap_or_default(),
                };
                positions.insert(src.udt, (file, src.line));
            }
        }
    }

    // Sizes of complete types by name: fields refer to forward
    // declarations, whose size is 0 (see `complete_size`).
    let mut sizes: std::collections::HashMap<String, u64> = Default::default();
    for &idx in &indexes {
        if let Ok(item) = finder.find(idx) {
            complete_size(&item, &mut sizes);
        }
    }
    let ptr = match pdb.debug_information().and_then(|d| d.machine_type()) {
        Ok(pdb2::MachineType::X86) => 4,
        _ => 8,
    };
    let cx = Cx {
        finder: &finder,
        sizes: &sizes,
        complete: None,
        arm64: false,
        ptr,
    };
    let mut out = Vec::new();
    for idx in indexes {
        let Ok(item) = finder.find(idx) else { continue };
        let Ok(data) = item.parse() else { continue };
        let (kind, name, size, fields, props, underlying) = match &data {
            TypeData::Class(c) => (
                match c.kind {
                    pdb2::ClassKind::Class => Kind::Class,
                    _ => Kind::Struct,
                },
                c.name.to_string().into_owned(),
                Some(c.size),
                c.fields,
                c.properties,
                None,
            ),
            TypeData::Union(u) => (
                Kind::Union,
                u.name.to_string().into_owned(),
                Some(u.size),
                Some(u.fields),
                u.properties,
                None,
            ),
            TypeData::Enumeration(e) => (
                Kind::Enum,
                e.name.to_string().into_owned(),
                cx.size_of(e.underlying_type, 0),
                Some(e.fields),
                e.properties,
                Some(cx.type_name(e.underlying_type, 0)),
            ),
            _ => continue,
        };
        // (A lambda's closure kept since change 929: a function's local or
        // parameter of it, `lambda_f788... wcs_to_mbs;` in MSVC's C
        // runtime, had no struct to be (C2079, 47 of the 239 library first
        // errors at 927); `KIRE_PDB_LAMBDAS_OFF` leaves them out as before.)
        if props.forward_reference()
            || name.starts_with("<unnamed-")
            || (name.contains("<lambda_") && crate::switches::on("KIRE_PDB_LAMBDAS_OFF"))
        {
            continue;
        }
        let mut t = TypeDef::new(kind, name, FROM_PDB);
        t.size = size;
        t.underlying = underlying;
        if let Some((f, l)) = positions.get(&idx) {
            t.file = Some(f.clone());
            t.line = Some(*l);
        }
        if let Some(f) = fields {
            cx.fields(f, &mut t, 0);
        }
        out.push(t);
    }
    out
}

/// Names each once, in order: a name given again is `name_2`, `name_3`
/// (MSVC's `__formal` for every unnamed parameter; change 927).
fn unique_names(names: Vec<String>) -> Vec<String> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    names
        .into_iter()
        .map(|n| {
            let mut name = n.clone();
            let mut k = 2;
            while !seen.insert(name.clone()) {
                name = format!("{n}_{k}");
                k += 1;
            }
            name
        })
        .collect()
}

struct Cx<'a, 't> {
    finder: &'a pdb2::TypeFinder<'t>,
    sizes: &'a std::collections::HashMap<String, u64>,
    /// Complete structs' and unions' type records, by name (what a
    /// forward declaration stands for; prototypes only).
    complete: Option<&'a std::collections::HashMap<String, TypeIndex>>,
    /// An AArch64 program's (Windows on ARM): small structs by value in
    /// registers, as `Proto::param_parts`, `ret_parts` say.
    arm64: bool,
    /// Pointer size: 4 for 32-bit x86 programs.
    ptr: u32,
}

fn access(a: pdb2::FieldAttributes) -> Option<&'static str> {
    match a.access() {
        1 => Some("private"),
        2 => Some("protected"),
        _ => None,
    }
}

impl Cx<'_, '_> {
    fn parse(&self, idx: TypeIndex) -> Option<TypeData<'_>> {
        self.finder.find(idx).ok()?.parse().ok()
    }

    /// Members of a field list (following continuations).
    fn fields(&self, idx: TypeIndex, t: &mut TypeDef, depth: u32) {
        if depth > 32 {
            return;
        }
        let Some(TypeData::FieldList(list)) = self.parse(idx) else {
            return;
        };
        let ptr = self.ptr;
        for f in &list.fields {
            let m = match f {
                TypeData::Member(m) => {
                    let mut mm = Member::new(
                        MemberKind::Field,
                        m.name.to_string().into_owned(),
                        self.type_name(m.field_type, 0),
                    );
                    mm.offset = Some(m.offset);
                    if let Some(TypeData::Bitfield(b)) = self.parse(m.field_type) {
                        mm.type_name = self.type_name(b.underlying_type, 0);
                        mm.bits = Some((b.position as u32 % 8, b.length as u32));
                        mm.offset = Some(m.offset + b.position as u64 / 8);
                    } else {
                        mm.size = self.size_of(m.field_type, 0);
                    }
                    if let Some(a) = access(m.attributes) {
                        mm.flags.push(a);
                    }
                    mm
                }
                TypeData::StaticMember(s) => {
                    let mut mm = Member::new(
                        MemberKind::Static,
                        s.name.to_string().into_owned(),
                        self.type_name(s.field_type, 0),
                    );
                    if let Some(a) = access(s.attributes) {
                        mm.flags.push(a);
                    }
                    mm
                }
                TypeData::BaseClass(b) => {
                    let name = self.type_name(b.base_class, 0);
                    let mut mm = Member::new(MemberKind::Base, name.clone(), name);
                    mm.offset = Some(b.offset as u64);
                    mm.size = self.size_of(b.base_class, 0);
                    if let Some(a) = access(b.attributes) {
                        mm.flags.push(a);
                    }
                    mm
                }
                TypeData::VirtualBaseClass(b) => {
                    // MSVC finds virtual bases through a pointer to a table
                    // of their offsets, the vbptr.
                    let at = b.base_pointer_offset as u64;
                    if !t.members.iter().any(|m| {
                        m.kind == MemberKind::VPtr && m.offset == Some(at) && m.name == "__vbptr"
                    }) {
                        let mut vb = Member::new(MemberKind::VPtr, "__vbptr".into(), "int*".into());
                        vb.offset = Some(at);
                        vb.size = Some(ptr as u64);
                        t.members.push(vb);
                    }
                    if !b.direct {
                        continue;
                    }
                    let name = self.type_name(b.base_class, 0);
                    let mut mm = Member::new(MemberKind::VirtualBase, name.clone(), name);
                    mm.size = self.size_of(b.base_class, 0);
                    if let Some(a) = access(b.attributes) {
                        mm.flags.push(a);
                    }
                    mm
                }
                TypeData::VirtualFunctionTablePointer(_) => {
                    let mut mm = Member::new(MemberKind::VPtr, "__vfptr".into(), "void**".into());
                    mm.offset = Some(0);
                    mm.size = Some(ptr as u64);
                    mm
                }
                TypeData::Enumerate(e) => {
                    let mut mm = Member::new(
                        MemberKind::Enumerator,
                        e.name.to_string().into_owned(),
                        String::new(),
                    );
                    mm.value = Some(variant(&e.value));
                    mm
                }
                TypeData::Method(m) => {
                    let mut mm = self.method(
                        m.name.to_string().into_owned(),
                        m.attributes,
                        m.method_type,
                        m.vtable_offset,
                        ptr,
                    );
                    if mm.flags.contains(&"artificial") {
                        continue;
                    }
                    mm.flags.retain(|f| *f != "artificial");
                    mm
                }
                TypeData::OverloadedMethod(o) => {
                    if let Some(TypeData::MethodList(list)) = self.parse(o.method_list) {
                        for e in &list.methods {
                            let mm = self.method(
                                o.name.to_string().into_owned(),
                                e.attributes,
                                e.method_type,
                                e.vtable_offset,
                                ptr,
                            );
                            if !mm.flags.contains(&"artificial") {
                                t.members.push(mm);
                            }
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            t.members.push(m);
        }
        if let Some(c) = list.continuation {
            self.fields(c, t, depth + 1);
        }
    }

    fn method(
        &self,
        name: String,
        attrs: pdb2::FieldAttributes,
        ty: TypeIndex,
        vtable_offset: Option<u32>,
        ptr: u32,
    ) -> Member {
        let mut mm = Member::new(MemberKind::Method, name, self.signature(ty));
        if attrs.is_virtual() || attrs.is_intro_virtual() || attrs.is_pure_virtual() {
            mm.flags.push("virtual");
        }
        if attrs.is_pure_virtual() {
            mm.flags.push("pure");
        }
        if attrs.is_static() {
            mm.flags.push("static");
        }
        if attrs.is_compgenx() {
            mm.flags.push("artificial");
        }
        if let Some(a) = access(attrs) {
            mm.flags.push(a);
        }
        mm.slot = vtable_offset.map(|o| o / ptr);
        mm
    }

    fn signature(&self, ty: TypeIndex) -> String {
        match self.parse(ty) {
            Some(TypeData::MemberFunction(f)) => {
                let ret = self.type_name(f.return_type, 0);
                let args = self.args(f.argument_list);
                let is_const = f
                    .this_pointer_type
                    .and_then(|p| self.parse(p))
                    .and_then(|p| match p {
                        TypeData::Pointer(p) => self.parse(p.underlying_type),
                        _ => None,
                    })
                    .is_some_and(|u| matches!(u, TypeData::Modifier(m) if m.constant));
                format!("{ret} ({args}){}", if is_const { " const" } else { "" })
            }
            _ => String::new(),
        }
    }

    fn args(&self, list: TypeIndex) -> String {
        match self.parse(list) {
            // (T_NOTYPE at the end: `...`, not `void`: SDL's dynamic API
            // table read `bool (*)(const char*, void)` for SDL_SetError.)
            Some(TypeData::ArgumentList(a)) => a
                .arguments
                .iter()
                .map(|&t| {
                    if t.0 == 0 && !crate::switches::on("KIRE_PDB_VARARGS_AS_VOID") {
                        "...".to_string()
                    } else {
                        self.type_name(t, 1)
                    }
                })
                .collect::<Vec<_>>()
                .join(", "),
            _ => String::new(),
        }
    }

    fn size_of(&self, ty: TypeIndex, depth: u32) -> Option<u64> {
        if depth > 16 {
            return None;
        }
        match self.parse(ty)? {
            TypeData::Primitive(p) => {
                if p.indirection.is_some() {
                    return Some(8);
                }
                use pdb2::PrimitiveKind as P;
                Some(match p.kind {
                    P::Char | P::UChar | P::RChar | P::I8 | P::U8 | P::Bool8 | P::Char8 => 1,
                    P::Short
                    | P::UShort
                    | P::I16
                    | P::U16
                    | P::WChar
                    | P::RChar16
                    | P::Bool16
                    | P::F16 => 2,
                    P::Long
                    | P::ULong
                    | P::I32
                    | P::U32
                    | P::F32
                    | P::Bool32
                    | P::RChar32
                    | P::HRESULT => 4,
                    P::Quad | P::UQuad | P::I64 | P::U64 | P::F64 | P::Bool64 => 8,
                    P::Octa | P::UOcta | P::I128 | P::U128 | P::F128 => 16,
                    P::F80 => 10,
                    _ => return None,
                })
            }
            TypeData::Class(c) if c.properties.forward_reference() => {
                self.sizes.get(&*c.name.to_string()).copied()
            }
            TypeData::Union(u) if u.properties.forward_reference() => {
                self.sizes.get(&*u.name.to_string()).copied()
            }
            TypeData::Class(c) => Some(c.size),
            TypeData::Union(u) => Some(u.size),
            TypeData::Enumeration(e) => self.size_of(e.underlying_type, depth + 1),
            TypeData::Pointer(p) => Some(p.attributes.size() as u64),
            TypeData::Modifier(m) => self.size_of(m.underlying_type, depth + 1),
            TypeData::Array(a) => a.dimensions.last().map(|&d| d as u64),
            TypeData::Bitfield(b) => self.size_of(b.underlying_type, depth + 1),
            _ => None,
        }
    }

    fn type_name(&self, ty: TypeIndex, depth: u32) -> String {
        if depth > 16 {
            return "...".into();
        }
        let Some(data) = self.parse(ty) else {
            return "?".into();
        };
        match data {
            TypeData::Primitive(p) => {
                use pdb2::PrimitiveKind as P;
                let base = match p.kind {
                    P::NoType | P::Void => "void",
                    P::Char | P::RChar => "char",
                    P::UChar => "unsigned char",
                    P::Char8 => "char8_t",
                    P::WChar => "wchar_t",
                    P::RChar16 => "char16_t",
                    P::RChar32 => "char32_t",
                    P::I8 => "int8_t",
                    P::U8 => "uint8_t",
                    P::Short | P::I16 => "short",
                    P::UShort | P::U16 => "unsigned short",
                    P::Long => "long",
                    P::ULong => "unsigned long",
                    P::I32 => "int",
                    P::U32 => "unsigned int",
                    P::Quad | P::I64 => "__int64",
                    P::UQuad | P::U64 => "unsigned __int64",
                    P::Octa | P::I128 => "__int128",
                    P::UOcta | P::U128 => "unsigned __int128",
                    P::F16 => "half",
                    P::F32 | P::F32PP => "float",
                    P::F64 => "double",
                    P::F80 => "long double",
                    P::F128 => "__float128",
                    P::Bool8 | P::Bool16 | P::Bool32 | P::Bool64 => "bool",
                    P::HRESULT => "HRESULT",
                    _ => "?",
                };
                if p.indirection.is_some() {
                    format!("{base}*")
                } else {
                    base.to_string()
                }
            }
            // An unnamed struct or union (`union { ush freq; ush code; } fc`)
            // has no name to go by: as DWARF's are shown.
            TypeData::Class(c) => {
                let n = c.name.to_string();
                if n.starts_with("<unnamed-") || n.starts_with("<anonymous-") {
                    "struct {...}".into()
                } else {
                    n.into_owned()
                }
            }
            TypeData::Union(u) => {
                let n = u.name.to_string();
                if n.starts_with("<unnamed-") || n.starts_with("<anonymous-") {
                    "union {...}".into()
                } else {
                    n.into_owned()
                }
            }
            TypeData::Enumeration(e) => {
                let n = e.name.to_string();
                if n.starts_with("<unnamed-") {
                    "enum {...}".into()
                } else {
                    n.into_owned()
                }
            }
            TypeData::Pointer(p) => {
                let inner = self.parse(p.underlying_type);
                if let Some(TypeData::Procedure(f)) = inner {
                    let ret = f
                        .return_type
                        .map(|r| self.type_name(r, depth + 1))
                        .unwrap_or_else(|| "void".into());
                    return format!("{ret} (*)({})", self.args(f.argument_list));
                }
                let base = self.type_name(p.underlying_type, depth + 1);
                // (A C++ reference is a pointer in the code, and in the C
                // these names go into: `__crt_cached_ptd_host& ptd;` is C2143.
                // Since change 922; KIRE_PDB_REFERENCES_AS_WRITTEN.)
                if p.attributes.is_reference() && crate::switches::on("KIRE_PDB_REFERENCES_AS_WRITTEN") {
                    format!("{base}&")
                } else {
                    format!("{base}*")
                }
            }
            TypeData::Modifier(m) => {
                let base = self.type_name(m.underlying_type, depth + 1);
                let mut s = String::new();
                if m.constant {
                    s.push_str("const ");
                }
                if m.volatile {
                    s.push_str("volatile ");
                }
                s + &base
            }
            TypeData::Array(a) => {
                let elem = self.type_name(a.element_type, depth + 1);
                let esize = self.size_of(a.element_type, depth + 1).unwrap_or(0);
                let mut s = elem;
                let mut prev = esize;
                for &d in &a.dimensions {
                    let n = (d as u64).checked_div(prev).unwrap_or(0);
                    s.push_str(&format!("[{n}]"));
                    prev = d as u64;
                }
                s
            }
            TypeData::Bitfield(b) => self.type_name(b.underlying_type, depth + 1),
            TypeData::Procedure(f) => {
                let ret = f
                    .return_type
                    .map(|r| self.type_name(r, depth + 1))
                    .unwrap_or_else(|| "void".into());
                format!("{ret} ({})", self.args(f.argument_list))
            }
            TypeData::MemberFunction(_) => self.signature(ty),
            _ => "?".into(),
        }
    }
}

fn variant(v: &pdb2::Variant) -> i64 {
    use pdb2::Variant as V;
    match *v {
        V::U8(x) => x as i64,
        V::U16(x) => x as i64,
        V::U32(x) => x as i64,
        V::U64(x) => x as i64,
        V::I8(x) => x as i64,
        V::I16(x) => x as i64,
        V::I32(x) => x as i64,
        V::I64(x) => x,
    }
}

// ---------------------------------------------------------------------------
// Function prototypes (for the decompiler)
// ---------------------------------------------------------------------------

use crate::decompile::proto::{CType, Proto, ProtoLocal, ProtoParam, TKind};

/// The prototype of every procedure in the PDB, by address (image base +
/// RVA): its type record gives the return type and the parameter types;
/// the parameter symbols in its scope give the names.
pub fn protos(path: &Path, base: u64, ptr: u32) -> Vec<(u64, Proto)> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(mut pdb) = pdb2::PDB::open(file) else {
        return Vec::new();
    };
    let Ok(map) = pdb.address_map() else {
        return Vec::new();
    };
    let Ok(info) = pdb.type_information() else {
        return Vec::new();
    };
    let mut finder = info.finder();
    let mut it = info.iter();
    let mut sizes: std::collections::HashMap<String, u64> = Default::default();
    let mut complete: std::collections::HashMap<String, TypeIndex> = Default::default();
    while let Ok(Some(t)) = it.next() {
        finder.update(&it);
        // (The one whose size `complete_size` keeps.)
        match t.parse() {
            Ok(TypeData::Class(c)) if !c.properties.forward_reference() => {
                let n = c.name.to_string().into_owned();
                if larger(&mut sizes, n.clone(), c.size) {
                    complete.insert(n, t.index());
                }
            }
            Ok(TypeData::Union(u)) if !u.properties.forward_reference() => {
                let n = u.name.to_string().into_owned();
                if larger(&mut sizes, n.clone(), u.size) {
                    complete.insert(n, t.index());
                }
            }
            _ => {}
        }
    }
    let is_arm64 = matches!(
        pdb.debug_information().and_then(|d| d.machine_type()),
        Ok(pdb2::MachineType::Arm64)
    );
    let arm64 = is_arm64 && !crate::switches::on("KIRE_PDB_ARM64_STRUCT_REGS_OFF");
    // (ARM64's locals are `S_LOCAL`s with a range relative to sp or x29,
    // `S_DEFRANGE_REGISTER_REL`, not `S_REGREL32`s as x64's: read too,
    // change 957, `KIRE_PDB_ARM64_LOCALS_OFF`.)
    let arm64_locals = is_arm64 && !crate::switches::on("KIRE_PDB_ARM64_LOCALS_OFF");
    let cx = Cx {
        finder: &finder,
        sizes: &sizes,
        complete: Some(&complete),
        arm64,
        ptr,
    };
    let mut out = Vec::new();
    let Ok(dbi) = pdb.debug_information() else {
        return out;
    };
    let Ok(mut modules) = dbi.modules() else {
        return out;
    };
    while let Ok(Some(module)) = modules.next() {
        let Ok(Some(minfo)) = pdb.module_info(&module) else {
            continue;
        };
        let Ok(mut syms) = minfo.symbols() else {
            continue;
        };
        // The procedure being read, and the names of its parameters.
        let mut cur: Option<(u64, Proto, pdb2::SymbolIndex)> = None;
        let mut local_params: Vec<String> = Vec::new();
        let mut regrel: Vec<String> = Vec::new();
        // Its locals on the stack; those relative to the frame's local
        // base, and what that is (S_FRAMEPROC, which may come after them);
        // the S_LOCAL being read.
        let mut locals: Vec<ProtoLocal> = Vec::new();
        let mut framed: Vec<(i64, String, CType)> = Vec::new();
        let mut a64: Vec<ProtoLocal> = Vec::new();
        let mut frame_base: Option<Base> = None;
        let mut pending: Option<(String, TypeIndex)> = None;
        let finish = |cur: &mut Option<(u64, Proto, pdb2::SymbolIndex)>,
                      local_params: &mut Vec<String>,
                      regrel: &mut Vec<String>,
                      locals: &mut Vec<ProtoLocal>,
                      a64: &mut Vec<ProtoLocal>,
                      framed: &mut Vec<(i64, String, CType)>,
                      frame_base: Option<Base>,
                      out: &mut Vec<(u64, Proto)>| {
            let mut mine = std::mem::take(locals);
            for (o, n, t) in std::mem::take(framed) {
                if let Some(b) = frame_base {
                    mine.push(b.local(o, n, t));
                }
            }
            // (ARM64's locals from sp or x29, read since change 957: not
            // where another local of another type is, one place two
            // variables use in turn (MSVC ARM64 SQLite's `resolveExprStep`:
            // its `FuncDef* pDef` and the `double r` of the inlined
            // `exprProbability`, which the frame's locals gave before):
            // the others kept as they were, and those left to the code.)
            let rel = std::mem::take(a64);
            // (Types that hold the same bits the same way, `lua_Integer
            // n` and `size_t l` in Lua's `luaB_tonumber`, aren't a clash:
            // the first is kept.)
            let alike = |a: &CType, b: &CType| {
                let class = |t: &CType| match t.kind {
                    TKind::Int | TKind::Uint => 0,
                    TKind::Float => 1,
                    TKind::Pointer => 2,
                    _ => 3,
                };
                a.text == b.text || (a.size == b.size && class(a) == class(b) && class(a) < 3)
            };
            let clash = |l: &ProtoLocal, among: &[ProtoLocal]| {
                among.iter().any(|m| {
                    m.offset == l.offset && m.from_fp == l.from_fp && m.after_prologue == l.after_prologue && !alike(&m.ty, &l.ty)
                })
            };
            let kept: Vec<ProtoLocal> = rel
                .iter()
                .filter(|l| !clash(l, &mine) && !clash(l, &rel))
                .cloned()
                .collect();
            mine.extend(kept);
            if let Some((a, mut p, _)) = cur.take() {
                for l in mine {
                    if !p
                        .locals
                        .iter()
                        .any(|x| x.offset == l.offset && x.after_prologue == l.after_prologue)
                    {
                        p.locals.push(l);
                    }
                }
                // S_LOCAL parameters (optimized code); otherwise the first
                // stack variables (unoptimized code lists them first).
                let mut names = if local_params.is_empty() {
                    std::mem::take(regrel)
                } else {
                    std::mem::take(local_params)
                };
                let skip = usize::from(
                    p.params
                        .first()
                        .is_some_and(|x| x.name.as_deref() == Some("this")),
                );
                // `this` may be listed with them.
                // (Twice, in a constructor with virtual bases, 1091.)
                if skip == 1 {
                    names.retain(|n| n != "this");
                }
                if names.len() >= p.params.len() - skip {
                    // (Each once: MSVC names every unnamed parameter
                    // `__formal`, and two of them in one prototype are one
                    // parameter twice in C, C2040 and "redefinition of
                    // parameter" (the C runtime's
                    // `__FrameHandler3::UnwindNestedFrames`): the second
                    // `__formal_2`. Change 927, `KIRE_PDB_PARAM_NAMES_TWICE`.)
                    let names = if crate::switches::on("KIRE_PDB_PARAM_NAMES_TWICE") {
                        names
                    } else {
                        unique_names(names)
                    };
                    for (q, n) in p.params.iter_mut().skip(skip).zip(names) {
                        if q.name.as_deref() != Some("initVBases") {
                            q.name = Some(n);
                        }
                    }
                }
                out.push((a, p));
            }
            local_params.clear();
            regrel.clear();
        };
        while let Ok(Some(sym)) = syms.next() {
            if let Some((_, _, end)) = &cur
                && sym.index() >= *end
            {
                finish(
                    &mut cur,
                    &mut local_params,
                    &mut regrel,
                    &mut locals,
                    &mut a64,
                    &mut framed,
                    frame_base,
                    &mut out,
                );
            }
            match sym.parse() {
                Ok(pdb2::SymbolData::Procedure(proc)) => {
                    finish(
                        &mut cur,
                        &mut local_params,
                        &mut regrel,
                        &mut locals,
                        &mut a64,
                        &mut framed,
                        frame_base,
                        &mut out,
                    );
                    let Some(rva) = proc.offset.to_rva(&map) else {
                        continue;
                    };
                    frame_base = None;
                    pending = None;
                    if let Some(p) = cx.proto(proc.type_index, ptr) {
                        cur = Some((base + rva.0 as u64, p, proc.end));
                    }
                }
                Ok(pdb2::SymbolData::FrameProcedure(fp)) if cur.is_some() => {
                    // The local base pointer: x64 1 = rsp; x86 2 = ebp.
                    frame_base = match (ptr, fp.flags.encoded_local_base_pointer) {
                        (8, 1) => Some(Base::Sp),
                        // (x64's rbp, where the prologue sets it.)
                        (8, 2) => Some(Base::Fp),
                        (4, 2) => Some(Base::Ebp),
                        _ => None,
                    };
                }
                Ok(pdb2::SymbolData::Local(l)) if cur.is_some() && l.flags.isparam => {
                    local_params.push(given_name(&l.name.to_string()));
                    pending = None;
                }
                Ok(pdb2::SymbolData::Local(l)) if cur.is_some() => {
                    pending = Some((given_name(&l.name.to_string()), l.type_index));
                }
                Ok(
                    pdb2::SymbolData::DefRangeFramePointerRelative(
                        pdb2::DefRangeFramePointerRelativeSymbol { offset, .. },
                    )
                    | pdb2::SymbolData::DefRangeFramePointerRelativeFullScope(
                        pdb2::DefRangeFramePointerRelativeFullScopeSymbol { offset },
                    ),
                ) if cur.is_some() => {
                    if let Some((name, ty)) = pending.take() {
                        framed.push((offset as i64, name, cx.ctype(ty, ptr, 0)));
                    }
                }
                Ok(pdb2::SymbolData::DefRangeRegisterRelative(d)) if cur.is_some() && arm64_locals => {
                    // CV_ARM64_SP (81), CV_ARM64_FP (79, x29); the whole
                    // variable (not one member of a struct kept apart).
                    let b = match d.base_register.0 {
                        81 => Some(Base::Sp),
                        79 => Some(Base::Fp),
                        _ => None,
                    };
                    if let Some(b) = b
                        && d.spilled_udt_member == 0
                        && d.offset_parent == 0
                        && let Some((name, ty)) = pending.take()
                    {
                        a64.push(b.local(i64::from(d.offset_base_pointer), name, cx.ctype(ty, ptr, 0)));
                    }
                }
                Ok(pdb2::SymbolData::RegisterRelative(r)) if cur.is_some() => {
                    let name = given_name(&r.name.to_string());
                    // CV_REG_ESP, CV_AMD64_RSP; CV_REG_EBP.
                    let b = match (ptr, r.register.0) {
                        (4, 21) | (8, 335) => Some(Base::Sp),
                        (4, 22) => Some(Base::Ebp),
                        _ => None,
                    };
                    if let Some(b) = b {
                        locals.push(b.local(
                            r.offset as i64,
                            name.clone(),
                            cx.ctype(r.type_index, ptr, 0),
                        ));
                    }
                    regrel.push(name);
                }
                _ => {}
            }
        }
        finish(
            &mut cur,
            &mut local_params,
            &mut regrel,
            &mut locals,
            &mut a64,
            &mut framed,
            frame_base,
            &mut out,
        );
    }
    out.sort_by_key(|p| p.0);
    out.dedup_by_key(|p| p.0);
    if !crate::switches::on("KIRE_FOLDED_LONGER_PROTO") {
        folded(&mut pdb, &map, base, &mut out);
    }
    out
}

/// Two functions the linker made one, `operator delete[](void*)` and the
/// one given the size too, which it doesn't read (`__formal`: not named in
/// the source): the prototype of the one that takes less, which every
/// caller's call is right for. MSVC tinyxml2 on ARM64: `delete_array(p, v)`,
/// the second whatever was in x1. Change 1050, `KIRE_FOLDED_LONGER_PROTO`.
fn folded(pdb: &mut pdb2::PDB<std::fs::File>, map: &pdb2::AddressMap, base: u64, out: &mut [(u64, Proto)]) {
    let more = |p: &Proto| p.params.last().is_some_and(|q| q.name.as_deref() == Some("__formal"));
    if !out.iter().any(|(_, p)| more(p)) {
        return;
    }
    let Ok(globals) = pdb.global_symbols() else { return };
    let mut least: std::collections::HashMap<u64, usize> = Default::default();
    let mut it = globals.iter();
    while let Ok(Some(sym)) = it.next() {
        if let Ok(pdb2::SymbolData::Public(ps)) = sym.parse()
            && (ps.function || ps.code)
            && let Some(rva) = ps.offset.to_rva(map)
        {
            // (A function of no class, `@@YA`: its arguments all it takes.)
            let n = ps.name.to_string();
            if n.contains("@YA")
                && let Some(k) = free_arity(&crate::symbols::demangle_any(&n))
            {
                let e = least.entry(base + u64::from(rva.0)).or_insert(k);
                *e = k.min(*e);
            }
        }
    }
    for (a, p) in out {
        if let Some(&k) = least.get(a)
            && k < p.params.len()
            && p.params[k..].iter().all(|q| q.name.as_deref() == Some("__formal"))
        {
            p.params.truncate(k);
            p.param_parts.truncate(k);
        }
    }
}

/// How many arguments a demangled free function's name says it takes
/// (`void __cdecl operator delete[](void *)`: one).
fn free_arity(d: &str) -> Option<usize> {
    let args = d.strip_suffix(')')?;
    let mut depth = 0i32;
    let mut commas = 0;
    for (i, c) in args.char_indices().rev() {
        match c {
            ')' | '>' | ']' => depth += 1,
            '(' if depth == 0 => {
                let inside = args[i + 1..].trim();
                return Some(if inside.is_empty() || inside == "void" { 0 } else { commas + 1 });
            }
            '(' | '<' | '[' => depth -= 1,
            ',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    None
}

/// What a PDB local's offset is from.
#[derive(Clone, Copy)]
enum Base {
    /// The stack pointer after the prologue.
    Sp,
    /// ebp after `push ebp; mov ebp, esp`.
    Ebp,
    /// x64's frame pointer (rbp), where the prologue sets it (the unwind
    /// codes say).
    Fp,
}

impl Base {
    fn local(self, offset: i64, name: String, ty: CType) -> ProtoLocal {
        match self {
            Base::Sp => ProtoLocal {
                offset,
                name,
                ty,
                after_prologue: true,
                from_fp: false,
            },
            Base::Ebp => ProtoLocal {
                offset: offset - 4,
                name,
                ty,
                after_prologue: false,
                from_fp: false,
            },
            Base::Fp => ProtoLocal {
                offset,
                name,
                ty,
                after_prologue: false,
                from_fp: true,
            },
        }
    }
}

impl Cx<'_, '_> {
    fn proto(&self, ty: TypeIndex, ptr: u32) -> Option<Proto> {
        let (ret, list, this, cc, cxx_result) = match self.parse(ty)? {
            TypeData::Procedure(f) => (
                f.return_type,
                f.argument_list,
                None,
                f.attributes.calling_convention(),
                f.attributes.cxx_return_udt(),
            ),
            TypeData::MemberFunction(f) => (
                Some(f.return_type),
                f.argument_list,
                f.this_pointer_type,
                f.attributes.calling_convention(),
                f.attributes.cxx_return_udt(),
            ),
            _ => return None,
        };
        let mut p = Proto {
            ret: ret
                .map(|r| self.ctype(r, ptr, 0))
                .unwrap_or_else(CType::void),
            params: Vec::new(),
            variadic: false,
            source: "pdb",
            // CV_CALL_NEAR_FAST, CV_CALL_THISCALL (32-bit code only: x64
            // has one convention).
            locals: Vec::new(),
            regs: Vec::new(),
            file: None,
            ret_parts: Vec::new(),
            param_parts: Vec::new(),
            ret_struct: false,
            ret_memory: cxx_result && !crate::switches::on("KIRE_PDB_STRUCT_PARTS_OFF"),
            regparm: false,
            stdcall: false,
            reg_args: match cc {
                0x04 if ptr == 4 => 2,
                0x0b if ptr == 4 && this.is_some() => 1,
                _ => 0,
            },
        };
        if let (Some(t), Some(TypeData::MemberFunction(f))) = (this, self.parse(ty))
            && f.attributes.is_constructor()
            && p.ret.is_void()
            && !crate::switches::on("KIRE_CONSTRUCTORS_VOID")
        {
            p.ret = CType::constructed(self.ctype(t, ptr, 0));
        }
        if let Some(t) = this {
            p.params.push(ProtoParam {
                name: Some("this".into()),
                ty: self.ctype(t, ptr, 0),
                ..Default::default()
            });
        }
        let mut arg_types: Vec<TypeIndex> = Vec::new();
        if let Some(TypeData::ArgumentList(a)) = self.parse(list) {
            for &t in &a.arguments {
                // T_NOTYPE at the end: `...`.
                if t.0 == 0 {
                    p.variadic = true;
                    continue;
                }
                let ty = self.ctype(t, ptr, 0);
                if ty.is_void() && a.arguments.len() == 1 {
                    continue;
                }
                arg_types.push(t);
                // (A class with a destructor, on x64 and ARM64: a pointer
                // to a copy the caller made, whatever its size; ARM64's
                // `strtoull` gave `parse_integer` its 16-byte source in two
                // registers. Change 1010, `KIRE_CXX_CLASSES_BY_VALUE`.)
                let small = if self.arm64 { ty.size <= 16 } else { matches!(ty.size, 1 | 2 | 4 | 8) };
                let ty = if ptr == 8
                    && small
                    && ty.kind == TKind::Aggregate
                    && !crate::switches::on("KIRE_CXX_CLASSES_BY_VALUE")
                    && self.destroyed(t, 0)
                {
                    crate::decompile::proto::pointer_to(ty, ptr)
                } else {
                    ty
                };
                p.params.push(ProtoParam {
                    name: None,
                    ty,
                    ..Default::default()
                });
            }
        }
        // Windows on ARM (AAPCS64): a struct of up to 16 bytes that isn't
        // all floating point comes in one or two integer registers, and
        // is returned in x0 and x1 (over 8 bytes); bigger ones by address
        // (`Proto::by_address`). Before change 633 a PDB's prototypes
        // said nothing of it: SDL's `SDL_GUID` (16 bytes) passed and
        // returned as one `int64_t` (69 of MSVC ARM64's functions that
        // don't compile).
        if self.arm64 {
            // (One to four `float`s or `double`s and nothing else: one in
            // each vector register, as DWARF's. Change 1007,
            // `KIRE_PDB_STRUCT_PARTS_OFF`.)
            let of = |q: &CType, t: TypeIndex| -> Option<Vec<CType>> {
                let new = !crate::switches::on("KIRE_PDB_STRUCT_PARTS_OFF");
                if q.kind != TKind::Aggregate || !(1..=if new { 32 } else { 16 }).contains(&q.size) {
                    return None;
                }
                let mut sc = Vec::new();
                let known = self.scalars(t, 0, 0, &mut sc) && !sc.is_empty();
                if !known || (!new && sc.iter().all(|x| x.1.is_float())) {
                    return None;
                }
                super::dwarf::a64_parts(true, &sc, q.size)
            };
            let own = p.params.len() - arg_types.len();
            let parts: Vec<Vec<CType>> = p
                .params
                .iter()
                .enumerate()
                .map(|(i, q)| i.checked_sub(own).and_then(|i| of(&q.ty, arg_types[i])).unwrap_or_default())
                .collect();
            if parts.iter().any(|v| !v.is_empty()) {
                p.param_parts = parts;
            }
            if let Some(v) = ret.and_then(|r| of(&p.ret, r))
                && (v.len() > 1 || v[0].is_float())
                && !p.ret_memory
            {
                p.ret_parts = v;
                p.ret_struct = true;
            }
        } else if ptr == 8 {
            // Rust on x86-64 Win64 passes and returns 16-byte fat pointers
            // (`&str`, `&[T]`, `&dyn Trait`) as ScalarPairs in two registers,
            // never via Win64 by-address / `sret`.
            let word = crate::decompile::proto::base_type("uint64_t", 8);
            let parts: Vec<Vec<CType>> = p
                .params
                .iter()
                .map(|q| {
                    if Proto::is_rust_fat_ptr(&q.ty) {
                        vec![word.clone(), word.clone()]
                    } else {
                        Vec::new()
                    }
                })
                .collect();
            if parts.iter().any(|v| !v.is_empty()) {
                p.param_parts = parts;
            } else if !crate::switches::on("KIRE_PDB_STRUCT_PARTS_OFF") {
                // (C's of 1, 2, 4 or 8 bytes, as DWARF's: change 1007.)
                super::dwarf::win64_abi(&mut p);
            }
            if Proto::is_rust_fat_ptr(&p.ret) {
                p.ret_parts = vec![word.clone(), word];
                p.ret_struct = true;
            }
        } else if ptr == 4
            && p.ret.kind == TKind::Aggregate
            && !matches!(p.ret.size, 0 | 1 | 2 | 4 | 8)
            && Proto::small_structs32()
        {
            // (Three bytes, or five.)
            p.ret_memory = true;
        } else if ptr == 4 && p.ret.kind == TKind::Aggregate && p.ret.size == 8 && !p.ret_memory && Proto::small_structs32() {
            // (Eight bytes in eax and edx: change 1007.)
            p.ret_parts = vec![crate::decompile::proto::base_type("uint32_t", 4); 2];
            p.ret_struct = true;
        } else if ptr == 4 && p.ret.kind == TKind::Aggregate && p.ret.size == 4 && !p.ret_memory && Proto::small_structs32() {
            // (A `float` in eax: the struct, not a number that is one.)
            let mut sc = Vec::new();
            if ret.is_some_and(|r| self.scalars(r, 0, 0, &mut sc)) && matches!(&sc[..], [(0, t)] if t.is_float()) {
                p.ret_parts = vec![crate::decompile::proto::base_type("uint32_t", 4)];
                p.ret_struct = true;
            }
        }
        // A constructor of a class with virtual bases takes one argument
        // more, which no type says: whether it is to make those too (a
        // whole object's, not a base's). `basic_stringstream(&output, 1)`
        // had been given none, and read what was there. Change 1091,
        // `KIRE_VBASES_FLAG_UNSAID`.
        if let (Some(_), Some(TypeData::MemberFunction(f))) = (this, self.parse(ty))
            && f.attributes.is_constructor_with_virtual_bases()
            && !p.variadic
            && !crate::switches::on("KIRE_VBASES_FLAG_UNSAID")
        {
            p.params.push(ProtoParam {
                name: Some("initVBases".into()),
                ty: crate::decompile::proto::base_type("int", ptr),
                ..Default::default()
            });
            if !p.param_parts.is_empty() {
                p.param_parts.push(Vec::new());
            }
        }
        Some(p)
    }

    /// Whether a class has a destructor of its own.
    fn destroyed(&self, ty: TypeIndex, depth: u32) -> bool {
        let Some(data) = self.parse(ty) else { return false };
        let fields = match data {
            TypeData::Modifier(m) if depth < 4 => return self.destroyed(m.underlying_type, depth + 1),
            TypeData::Class(c) if c.properties.forward_reference() => {
                let full = self.complete.and_then(|m| m.get(&*c.name.to_string()).copied());
                return depth < 4 && full.is_some_and(|f| self.destroyed(f, depth + 1));
            }
            TypeData::Class(c) => c.fields,
            _ => return false,
        };
        let Some(TypeData::FieldList(list)) = fields.and_then(|f| self.parse(f)) else { return false };
        list.fields.iter().any(|f| match f {
            TypeData::Method(m) => m.name.to_string().starts_with('~'),
            TypeData::OverloadedMethod(m) => m.name.to_string().starts_with('~'),
            _ => false,
        })
    }

    /// C's scalars of a type by offset, through structs, unions and
    /// arrays; false where one can't be told (a class with bases, over 64).
    fn scalars(&self, ty: TypeIndex, base: u64, depth: u32, out: &mut Vec<(u64, CType)>) -> bool {
        if depth > 8 || out.len() > 64 {
            return false;
        }
        let Some(data) = self.parse(ty) else {
            return false;
        };
        let fields_of = |name: &str, fields: Option<TypeIndex>, forward: bool| -> Option<TypeIndex> {
            if !forward {
                return fields;
            }
            let full = *self.complete?.get(name)?;
            match self.parse(full)? {
                TypeData::Class(c) => c.fields,
                TypeData::Union(u) => Some(u.fields),
                _ => None,
            }
        };
        let fields = match data {
            TypeData::Primitive(_) | TypeData::Pointer(_) | TypeData::Enumeration(_) | TypeData::Bitfield(_) => {
                out.push((base, self.ctype(ty, self.ptr, 0)));
                return true;
            }
            TypeData::Modifier(m) => return self.scalars(m.underlying_type, base, depth + 1, out),
            TypeData::Array(a) => {
                let one = self.size_of(a.element_type, 0).unwrap_or(0);
                let total = self.size_of(ty, 0).unwrap_or(0);
                return one > 0
                    && total > 0
                    && (0..total / one).all(|k| self.scalars(a.element_type, base + k * one, depth + 1, out));
            }
            TypeData::Class(c) => fields_of(&c.name.to_string(), c.fields, c.properties.forward_reference()),
            TypeData::Union(u) => fields_of(&u.name.to_string(), Some(u.fields), u.properties.forward_reference()),
            _ => return false,
        };
        let Some(TypeData::FieldList(list)) = fields.and_then(|f| self.parse(f)) else {
            return false;
        };
        // (Its members over several records: not all of them are here.)
        list.continuation.is_none()
            && list.fields.iter().all(|f| match f {
                TypeData::Member(m) => self.scalars(m.field_type, base + m.offset, depth + 1, out),
                TypeData::StaticMember(_) | TypeData::Method(_) | TypeData::OverloadedMethod(_) | TypeData::Nested(_) => true,
                _ => false,
            })
    }

    fn ctype(&self, ty: TypeIndex, ptr: u32, depth: u32) -> CType {
        let text = self.type_name(ty, depth);
        let unknown = CType {
            text: text.clone(),
            size: 0,
            kind: TKind::Aggregate,
            pointee: None,
        };
        if depth > 12 {
            return unknown;
        }
        let Some(data) = self.parse(ty) else {
            return unknown;
        };
        match data {
            TypeData::Primitive(p) => {
                use pdb2::PrimitiveKind as P;
                let kind = match p.kind {
                    P::NoType | P::Void => TKind::Void,
                    P::F16 | P::F32 | P::F32PP | P::F64 | P::F80 | P::F128 => TKind::Float,
                    P::UChar
                    | P::U8
                    | P::UShort
                    | P::U16
                    | P::ULong
                    | P::U32
                    | P::UQuad
                    | P::U64
                    | P::UOcta
                    | P::U128
                    | P::WChar
                    | P::RChar16
                    | P::RChar32
                    | P::Char8
                    | P::Bool8
                    | P::Bool16
                    | P::Bool32
                    | P::Bool64 => TKind::Uint,
                    _ => TKind::Int,
                };
                if p.indirection.is_some() {
                    let base = text.trim_end_matches('*').to_string();
                    let pointee = CType {
                        text: base,
                        size: prim_size(p.kind),
                        kind,
                        pointee: None,
                    };
                    return CType {
                        text,
                        size: ptr,
                        kind: TKind::Pointer,
                        pointee: Some(Box::new(pointee)),
                    };
                }
                CType {
                    text,
                    size: if kind == TKind::Void {
                        0
                    } else {
                        self.size_of(ty, 0).unwrap_or(0) as u32
                    },
                    kind,
                    pointee: None,
                }
            }
            TypeData::Pointer(p) => {
                let fptr = matches!(self.parse(p.underlying_type), Some(TypeData::Procedure(_)));
                CType {
                    text,
                    size: ptr,
                    kind: TKind::Pointer,
                    pointee: (!fptr)
                        .then(|| Box::new(self.ctype(p.underlying_type, ptr, depth + 1))),
                }
            }
            TypeData::Modifier(m) => {
                let mut t = self.ctype(m.underlying_type, ptr, depth + 1);
                t.text = text;
                t
            }
            TypeData::Enumeration(e) => CType {
                text,
                size: self.size_of(e.underlying_type, 0).unwrap_or(4) as u32,
                kind: TKind::Uint,
                pointee: None,
            },
            TypeData::Array(a) => CType {
                size: self.size_of(ty, 0).unwrap_or(0) as u32,
                pointee: Some(Box::new(self.ctype(a.element_type, ptr, depth + 1))),
                ..unknown
            },
            TypeData::Class(_) | TypeData::Union(_) => CType {
                size: self.size_of(ty, 0).unwrap_or(0) as u32,
                ..unknown
            },
            _ => unknown,
        }
    }
}

/// The size of a primitive type's value.
fn prim_size(k: pdb2::PrimitiveKind) -> u32 {
    use pdb2::PrimitiveKind as P;
    match k {
        P::Char | P::UChar | P::RChar | P::I8 | P::U8 | P::Bool8 | P::Char8 => 1,
        P::Short | P::UShort | P::I16 | P::U16 | P::WChar | P::RChar16 | P::Bool16 | P::F16 => 2,
        P::Long | P::ULong | P::I32 | P::U32 | P::F32 | P::Bool32 | P::RChar32 | P::HRESULT => 4,
        P::Quad | P::UQuad | P::I64 | P::U64 | P::F64 | P::Bool64 => 8,
        P::Octa | P::UOcta | P::I128 | P::U128 | P::F128 => 16,
        P::F80 => 10,
        _ => 0,
    }
}

/// The data the PDB names: globals and statics (with their sizes), and the
/// linker's data names (vtables, vbtables), as C would write them.
/// (address, size, name).
pub fn data(path: &Path, base: u64, ptr: u32) -> Vec<(u64, u64, String)> {
    data_typed(path, base, ptr)
        .into_iter()
        .map(|(a, s, n, _)| (a, s, n))
        .collect()
}

/// The global variables and statics the PDB describes, with their types
/// as C++ writes them (as DWARF's are), for the decompiler: `double
/// scale` read as a double, not as 8 bytes.
pub fn globals(path: &Path, base: u64, ptr: u32) -> Vec<super::GlobalVar> {
    data_typed(path, base, ptr)
        .into_iter()
        .filter_map(|(a, s, n, t)| {
            Some(super::GlobalVar {
                address: a,
                name: n,
                type_name: t?,
                size: (s > 0).then_some(s),
            })
        })
        .collect()
}

/// `data`, with each variable's type (None for the linker's names).
fn data_typed(path: &Path, base: u64, ptr: u32) -> Vec<(u64, u64, String, Option<String>)> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(mut pdb) = pdb2::PDB::open(file) else {
        return Vec::new();
    };
    let Ok(map) = pdb.address_map() else {
        return Vec::new();
    };
    let Ok(info) = pdb.type_information() else {
        return Vec::new();
    };
    let mut finder = info.finder();
    let mut it = info.iter();
    let mut sizes: std::collections::HashMap<String, u64> = Default::default();
    while let Ok(Some(t)) = it.next() {
        finder.update(&it);
        complete_size(&t, &mut sizes);
    }
    let cx = Cx {
        finder: &finder,
        sizes: &sizes,
        complete: None,
        arm64: false,
        ptr,
    };
    let mut out: std::collections::HashMap<u64, (u64, String, Option<String>)> = Default::default();
    let mut add = |sym: pdb2::SymbolData| match sym {
        pdb2::SymbolData::Data(d) => {
            if let Some(rva) = d.offset.to_rva(&map) {
                let size = cx.size_of(d.type_index, 0).unwrap_or(0);
                let t = cx.type_name(d.type_index, 0);
                let t = (!t.contains('?') && t != "...").then_some(t);
                out.insert(
                    base + rva.0 as u64,
                    (size, d.name.to_string().into_owned(), t),
                );
            }
        }
        pdb2::SymbolData::Public(p) if !p.function && !p.code => {
            if let Some(rva) = p.offset.to_rva(&map)
                && let Some(n) = public_data_name(&p.name.to_string())
            {
                out.entry(base + rva.0 as u64).or_insert((0, n, None));
            }
        }
        _ => {}
    };
    if let Ok(globals) = pdb.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            if let Ok(s) = sym.parse() {
                add(s);
            }
        }
    }
    // File statics: in their module's symbols.
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            let Ok(Some(minfo)) = pdb.module_info(&module) else {
                continue;
            };
            let Ok(mut syms) = minfo.symbols() else {
                continue;
            };
            while let Ok(Some(sym)) = syms.next() {
                if let Ok(s @ pdb2::SymbolData::Data(_)) = sym.parse() {
                    add(s);
                }
            }
        }
    }
    let mut v: Vec<(u64, u64, String, Option<String>)> =
        out.into_iter().map(|(a, (s, n, t))| (a, s, n, t)).collect();
    v.sort();
    v
}

/// A parameter's or local's name as the source has it: MSVC gives an
/// unnamed one of a parameter pack, or of a range `for`'s, signs no C name
/// has, `<_Vals_0>`, `<begin>$L0`. Change 1087, `KIRE_PDB_SIGNS_KEPT`.
fn given_name(n: &str) -> String {
    if !n.starts_with(['<', '$']) || crate::switches::on("KIRE_PDB_SIGNS_KEPT") {
        return n.to_string();
    }
    let x: String = n.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    if x.is_empty() || x.starts_with(|c: char| c.is_ascii_digit()) { n.to_string() } else { x }
}

/// A data public's name as C would write it: `??_8Bird@zoo@@7B@` (const
/// zoo::Bird::`vbtable') is `zoo::Bird::vbtable`; `??_7Dog@zoo@@6BNamed@1@@`
/// is `zoo::Dog::vftable_for_Named`. Strings (`??_C@`), import slots and
/// what has no C name (RTTI descriptors) give None.
pub(crate) fn public_data_name(n: &str) -> Option<String> {
    if n.starts_with("??_C@") || n.starts_with("__imp_") {
        return None;
    }
    let d = crate::symbols::demangle_any(n);
    let d = d.strip_prefix("const ").unwrap_or(&d);
    for what in ["vbtable", "vftable"] {
        let tag = format!("::`{what}'");
        if let Some(i) = d.find(&tag) {
            let class = &d[..i];
            let rest = &d[i + tag.len()..];
            // `{for `zoo::Named'}`; the demangler gives `{for `'}}` for
            // the class's own table.
            let base = rest
                .strip_prefix("{for `")
                .map(|f| f.trim_end_matches('}').trim_end_matches('\''))
                .unwrap_or("");
            // (A template's without its arguments: `basic_istream`, not the
            // `char_traits<char> >` at the end of them, which is no C.
            // Change 1087.)
            let base = base.split('<').next().unwrap_or(base);
            let short = base.rsplit("::").next().unwrap_or(base);
            return Some(
                if short.is_empty() || short.contains(['`', '\'', '{', '}']) {
                    format!("{class}::{what}")
                } else {
                    format!("{class}::{what}_for_{short}")
                },
            );
        }
    }
    // A plain name (`counter`, `ns::table`).
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    };
    if plain(d) {
        return Some(d.to_string());
    }
    // MSVC data names: `int volatile sink` -> `sink`.
    let last = d.rsplit(' ').next().unwrap_or("");
    (plain(last) && !n.starts_with("??_")).then(|| last.to_string())
}

/// A complete struct's or union's size, by its name: what a forward
/// declaration of it (size 0) has (`Expr sCol[2]`, not `Expr sCol[0]`).
fn complete_size(t: &pdb2::Type<'_>, sizes: &mut std::collections::HashMap<String, u64>) {
    match t.parse() {
        Ok(TypeData::Class(c)) if !c.properties.forward_reference() => {
            larger(sizes, c.name.to_string().into_owned(), c.size);
        }
        Ok(TypeData::Union(u)) if !u.properties.forward_reference() => {
            larger(sizes, u.name.to_string().into_owned(), u.size);
        }
        _ => {}
    }
}

/// The size a name's forward declarations have, where two complete types
/// share it: the larger's. (SDL3's `SDL_Surface`, 48 bytes in its public
/// header and 280 in its own: the last was taken, and what is after the
/// 48 was `surface[1].flags`. Change 1047, `KIRE_PDB_LAST_SIZE`.)
fn larger(sizes: &mut std::collections::HashMap<String, u64>, name: String, size: u64) -> bool {
    match sizes.get(&name) {
        Some(&s) if s > size && !crate::switches::on("KIRE_PDB_LAST_SIZE") => false,
        _ => {
            sizes.insert(name, size);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::public_data_name;

    #[test]
    fn names_the_source_does_not_give() {
        // (A parameter pack's and a range `for`'s. Change 1087.)
        let n = super::given_name;
        assert_eq!(n("<_Vals_0>"), "_Vals_0");
        assert_eq!(n("<begin>$L0"), "beginL0");
        assert_eq!(n("$initVBases"), "initVBases");
        assert_eq!(n("count"), "count");
    }

    #[test]
    fn unnamed_parameters_named_once_each() {
        // (MSVC's `__formal` for each unnamed parameter: one parameter
        // twice in C. Change 927.)
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            super::unique_names(n(&["a", "__formal", "__formal", "b", "__formal"])),
            n(&["a", "__formal", "__formal_2", "b", "__formal_3"])
        );
        assert_eq!(super::unique_names(n(&["x", "x_2", "x"])), n(&["x", "x_2", "x_3"]));
    }

    #[test]
    fn data_names() {
        assert_eq!(
            public_data_name("??_8Bird@zoo@@7B@").as_deref(),
            Some("zoo::Bird::vbtable")
        );
        assert_eq!(
            public_data_name("??_7Dog@zoo@@6BNamed@1@@").as_deref(),
            Some("zoo::Dog::vftable_for_Named")
        );
        assert_eq!(
            public_data_name("??_7Dog@zoo@@6B@").as_deref(),
            Some("zoo::Dog::vftable")
        );
        assert_eq!(
            public_data_name("??_8?$basic_iostream@DU?$char_traits@D@std@@@std@@7B?$basic_istream@DU?$char_traits@D@std@@@1@@").as_deref(),
            Some("std::basic_iostream<char, struct std::char_traits<char> >::vbtable_for_basic_istream")
        );
        assert_eq!(public_data_name("?sink@@3HC").as_deref(), Some("sink"));
        assert_eq!(public_data_name("??_C@_03ABC@dog@").as_deref(), None);
        assert_eq!(public_data_name("??_R0?AVDog@zoo@@@8").as_deref(), None);
    }
}
