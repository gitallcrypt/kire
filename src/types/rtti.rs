//! C++ run-time type information: every polymorphic class leaves its name,
//! its bases and its virtual function tables in the binary, even without
//! symbols or debug information.
//!
//! - Microsoft (PE): `TypeDescriptor`s (`.?AVName@ns@@`), Complete Object
//!   Locators (COL) pointing to them and to the class hierarchy, and
//!   vtables, which are preceded by a pointer to their COL.
//! - Itanium (GCC, Clang; ELF): `type_info` objects, recognised by the
//!   vtable of `__cxxabiv1::__class_type_info` (or `__si_` / `__vmi_`)
//!   they point to, with the mangled name and the bases; vtables are
//!   preceded by the offset to the top of the object and a pointer to the
//!   `type_info`.

use std::collections::{HashMap, HashSet};

use object::{Object, ObjectSymbol, RelocationTarget};

use super::{FROM_RTTI, Kind, Member, MemberKind, TypeDef, VTable};
use crate::model::{Obj, Section};

pub fn types(obj: &Obj) -> Vec<TypeDef> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    if obj.relocatable {
        return Vec::new();
    }
    match file.format() {
        object::BinaryFormat::Pe => msvc(obj),
        object::BinaryFormat::Elf => itanium(obj),
        _ => Vec::new(),
    }
}

/// Memory of the binary, by virtual address.
pub struct Mem<'o, 'a> {
    pub(crate) obj: &'o Obj<'a>,
}

impl<'o, 'a> Mem<'o, 'a> {
    pub(crate) fn section(&self, addr: u64) -> Option<&'o Section<'a>> {
        self.obj
            .sections
            .iter()
            .find(|s| s.alloc && s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)
    }
    pub(crate) fn bytes(&self, addr: u64, len: usize) -> Option<&'o [u8]> {
        let s = self.section(addr)?;
        let off = (addr - s.vma) as usize;
        let data: &'o [u8] = &s.data;
        data.get(off..off + len)
    }
    pub(crate) fn u32(&self, addr: u64) -> Option<u32> {
        self.bytes(addr, 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn u64(&self, addr: u64) -> Option<u64> {
        self.bytes(addr, 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn ptr(&self, addr: u64, size: u64) -> Option<u64> {
        if size == 8 {
            self.u64(addr)
        } else {
            self.u32(addr).map(|v| v as u64)
        }
    }
    pub(crate) fn cstr(&self, addr: u64) -> Option<String> {
        let s = self.section(addr)?;
        let off = (addr - s.vma) as usize;
        let rest = &s.data[off..];
        let end = rest.iter().take(4096).position(|&b| b == 0)?;
        std::str::from_utf8(&rest[..end]).ok().map(str::to_string)
    }
    pub(crate) fn is_code(&self, addr: u64) -> bool {
        self.obj
            .sections
            .iter()
            .any(|s| s.code && addr >= s.vma && addr < s.vma + s.data.len() as u64)
    }
    /// Allocated sections that hold data (where RTTI and vtables live).
    fn data_sections(&self) -> impl Iterator<Item = &'o Section<'a>> {
        self.obj
            .sections
            .iter()
            .filter(|s| s.alloc && s.contents && !s.code && !s.data.is_empty())
    }
}

// ---------------------------------------------------------------------------
// Microsoft
// ---------------------------------------------------------------------------

/// `.?AVDog@zoo@@` -> (class, `zoo::Dog`).
pub(crate) fn msvc_name(td: &str) -> Option<(Kind, String)> {
    let kind = if td.starts_with(".?AV") {
        Kind::Class
    } else if td.starts_with(".?AU") {
        Kind::Struct
    } else {
        return None;
    };
    // The RTTI Type Descriptor symbol of that type demangles to the name.
    let sym = format!("??_R0{}@8", &td[1..]);
    if let Ok(d) = msvc_demangler::demangle(&sym, msvc_demangler::DemangleFlags::llvm()) {
        let d = d
            .trim_end_matches("::`RTTI Type Descriptor'")
            .trim_end_matches(" `RTTI Type Descriptor'");
        let d = d
            .strip_prefix("class ")
            .or_else(|| d.strip_prefix("struct "))
            .unwrap_or(d);
        let d = d.replace("`anonymous namespace'", "anonymous_namespace");
        if !d.contains('`') {
            return Some((kind, d));
        }
    }
    // Plain names: Dog@zoo@@ -> zoo::Dog.
    let body = td[4..].strip_suffix("@@")?;
    let mut parts: Vec<&str> = body.split('@').filter(|p| !p.is_empty()).collect();
    parts.reverse();
    let joined = parts
        .into_iter()
        .map(|p| {
            if p.starts_with("?A0x") {
                "anonymous_namespace"
            } else {
                p
            }
        })
        .collect::<Vec<_>>()
        .join("::");
    Some((kind, joined))
}

/// A Complete Object Locator: the class (its type descriptor), where in
/// the object the vtable's pointer is, the class hierarchy descriptor.
struct Col {
    td: u64,
    offset: u32,
    chd: u64,
}

/// MSVC's RTTI found in a binary: type descriptors (address -> class) and
/// complete object locators.
struct MsvcScan {
    tds: HashMap<u64, (Kind, String)>,
    cols: HashMap<u64, Col>,
}

fn msvc_scan(obj: &Obj) -> Option<MsvcScan> {
    let mem = Mem { obj };
    let file = obj.file.as_ref()?;
    let base = file.relative_address_base();
    let x64 = obj.bits64;
    let ptr = if x64 { 8u64 } else { 4 };
    let at = |v: u32| -> u64 { if x64 { base + v as u64 } else { v as u64 } };

    // Type descriptors: a vtable pointer, a spare pointer, the name.
    let mut tds: HashMap<u64, (Kind, String)> = HashMap::new();
    for s in mem.data_sections() {
        let d: &[u8] = &s.data;
        let mut i = 0;
        while let Some(pos) = d[i..].windows(4).position(|w| w == b".?AV" || w == b".?AU") {
            let at_name = i + pos;
            i = at_name + 4;
            let Some(name) = mem.cstr(s.vma + at_name as u64) else {
                continue;
            };
            if let Some(n) = msvc_name(&name)
                && at_name as u64 >= 2 * ptr
            {
                tds.insert(s.vma + at_name as u64 - 2 * ptr, n);
            }
        }
    }
    if tds.is_empty() {
        return None;
    }

    // Complete object locators, pointing to a type descriptor (and, on
    // x64, to themselves).
    let mut cols: HashMap<u64, Col> = HashMap::new();
    for s in mem.data_sections() {
        let mut off = 0usize;
        while off + 24 <= s.data.len() {
            let a = s.vma + off as u64;
            off += 4;
            let w = |k: u64| mem.u32(a + 4 * k).unwrap_or(u32::MAX);
            let sig = w(0);
            if sig != if x64 { 1 } else { 0 } {
                continue;
            }
            let td = at(w(3));
            if !tds.contains_key(&td) {
                continue;
            }
            if x64 && at(w(5)) != a {
                continue;
            }
            cols.insert(
                a,
                Col {
                    td,
                    offset: w(1),
                    chd: at(w(4)),
                },
            );
        }
    }
    Some(MsvcScan { tds, cols })
}

fn msvc(obj: &Obj) -> Vec<TypeDef> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let Some(MsvcScan { tds, cols }) = msvc_scan(obj) else {
        return Vec::new();
    };
    let mem = Mem { obj };
    let base = file.relative_address_base();
    let x64 = obj.bits64;
    let ptr = if x64 { 8u64 } else { 4 };
    let at = |v: u32| -> u64 { if x64 { base + v as u64 } else { v as u64 } };

    // Vtables: right after a pointer to a COL.
    let col_set: HashSet<u64> = cols.keys().copied().collect();
    let mut vtables: HashMap<u64, Vec<VTable>> = HashMap::new();
    for s in mem.data_sections() {
        let mut off = 0u64;
        while off + 2 * ptr <= s.data.len() as u64 {
            let a = s.vma + off;
            off += ptr;
            let Some(v) = mem.ptr(a, ptr) else { continue };
            let Some(col) = cols.get(&v) else { continue };
            let start = a + ptr;
            let mut slots = Vec::new();
            let mut q = start;
            while let Some(f) = mem.ptr(q, ptr) {
                if !mem.is_code(f) || col_set.contains(&f) {
                    break;
                }
                slots.push(f);
                q += ptr;
            }
            if !slots.is_empty() {
                vtables.entry(col.td).or_default().push(VTable {
                    address: start,
                    object_offset: col.offset as i64,
                    slots,
                });
            }
        }
    }

    // Bases, from the class hierarchy descriptor of any COL of the class.
    let mut out = Vec::new();
    let mut chd_of: HashMap<u64, u64> = HashMap::new();
    for c in cols.values() {
        chd_of.entry(c.td).or_insert(c.chd);
    }
    let polymorphic: HashSet<String> = vtables
        .keys()
        .filter_map(|td| tds.get(td).map(|n| n.1.clone()))
        .collect();
    for (td, (kind, name)) in &tds {
        let mut t = TypeDef::new(*kind, name.clone(), FROM_RTTI);
        if let Some(&chd) = chd_of.get(td) {
            let n = mem.u32(chd + 8).unwrap_or(0) as u64;
            let bca = mem.u32(chd + 12).map(at);
            if let Some(bca) = bca
                && n < 256
            {
                let bcd = |i: u64| mem.u32(bca + 4 * i).map(at);
                let mut i = 1;
                while i < n {
                    let Some(d) = bcd(i) else { break };
                    let btd = mem.u32(d).map(at).unwrap_or(0);
                    let contained = mem.u32(d + 4).unwrap_or(0) as u64;
                    let mdisp = mem.u32(d + 8).unwrap_or(0) as i32;
                    let pdisp = mem.u32(d + 12).unwrap_or(0) as i32;
                    if let Some((_, bname)) = tds.get(&btd) {
                        let virt = pdisp != -1;
                        let mut m = Member::new(
                            if virt {
                                MemberKind::VirtualBase
                            } else {
                                MemberKind::Base
                            },
                            bname.clone(),
                            bname.clone(),
                        );
                        if !virt {
                            m.offset = Some(mdisp.max(0) as u64);
                        }
                        t.members.push(m);
                    }
                    i += 1 + contained;
                }
            }
        }
        t.vtables = vtables.remove(td).unwrap_or_default();
        t.vtables.sort_by_key(|v| (v.object_offset, v.address));
        msvc_virtual_bases(&mut t, &polymorphic);
        out.push(t);
    }
    out
}

/// Where a complete object has its virtual bases. MSVC puts them after
/// everything else, each polymorphic one starting with its vtable pointer:
/// the vtables beyond the non-virtual bases' are theirs, in order, when
/// there are as many as there are polymorphic virtual bases.
fn msvc_virtual_bases(t: &mut TypeDef, polymorphic: &HashSet<String>) {
    let last_base = t
        .members
        .iter()
        .filter(|m| m.kind == MemberKind::Base)
        .filter_map(|m| m.offset)
        .max()
        .unwrap_or(0) as i64;
    let mut beyond: Vec<i64> = t
        .vtables
        .iter()
        .map(|v| v.object_offset)
        .filter(|&o| o > last_base)
        .collect();
    beyond.dedup();
    let vbases: Vec<usize> = (0..t.members.len())
        .filter(|&i| {
            let m = &t.members[i];
            m.kind == MemberKind::VirtualBase && polymorphic.contains(&m.name)
        })
        .collect();
    if vbases.is_empty() || vbases.len() != beyond.len() {
        return;
    }
    for (i, o) in vbases.into_iter().zip(beyond) {
        t.members[i].offset = Some(o as u64);
    }
}

// ---------------------------------------------------------------------------
// Itanium (ELF)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ptr {
    Addr(u64),
    Sym(String),
}

const CLASS_TI: &str = "_ZTVN10__cxxabiv117__class_type_infoE";
const SI_TI: &str = "_ZTVN10__cxxabiv120__si_class_type_infoE";
const VMI_TI: &str = "_ZTVN10__cxxabiv121__vmi_class_type_infoE";

#[derive(Clone, Copy, PartialEq, Eq)]
enum TiKind {
    Class,
    Single,
    Multiple,
}

fn ti_kind(name: &str) -> Option<TiKind> {
    match name {
        CLASS_TI => Some(TiKind::Class),
        SI_TI => Some(TiKind::Single),
        VMI_TI => Some(TiKind::Multiple),
        _ => None,
    }
}

/// `N3zoo3DogE` (a type_info name) -> `zoo::Dog`.
pub(crate) fn itanium_type_name(mangled: &str) -> String {
    let sym = format!("_ZTS{mangled}");
    let d = crate::symbols::demangle(&sym);
    d.strip_prefix("typeinfo name for ")
        .map(str::to_string)
        .unwrap_or_else(|| mangled.to_string())
}

/// GCC's and Clang's RTTI found in a binary: the `type_info` objects, and
/// the pointers as the loader sets them.
struct ItaniumScan<'o, 'a> {
    mem: Mem<'o, 'a>,
    relocs: HashMap<u64, Ptr>,
    tis: HashMap<u64, TiKind>,
    /// The pointer size: 8, or 4 (32-bit x86, ARM).
    p: u64,
}

impl<'o, 'a> ItaniumScan<'o, 'a> {
    fn new(obj: &'o Obj<'a>) -> Option<ItaniumScan<'o, 'a>> {
        let p = if obj.bits64 { 8 } else { 4 };
        let file = obj.file.as_ref()?;
        let mut sc = ItaniumScan {
            mem: Mem { obj },
            relocs: HashMap::new(),
            tis: HashMap::new(),
            p,
        };
        // Pointers as the loader will set them: dynamic relocations first.
        if let Some(dr) = file.dynamic_relocations() {
            let dynsyms = file.dynamic_symbol_table();
            for (off, r) in dr {
                // (REL relocations, 32-bit x86's: the addend is what the
                // slot holds.)
                let addend = if r.has_implicit_addend() {
                    sc.mem.ptr(off, p).unwrap_or(0) as i64
                } else {
                    r.addend()
                };
                let p = match r.target() {
                    RelocationTarget::Symbol(i) if i.0 != 0 => {
                        let Some(s) = dynsyms.as_ref().and_then(|t| {
                            use object::ObjectSymbolTable;
                            t.symbol_by_index(i).ok()
                        }) else {
                            continue;
                        };
                        if s.is_undefined() {
                            Ptr::Sym(s.name().unwrap_or("").to_string())
                        } else {
                            Ptr::Addr(s.address().wrapping_add(addend as u64))
                        }
                    }
                    _ => Ptr::Addr(addend as u64),
                };
                sc.relocs.insert(off, p);
            }
        }
        // The cxxabi type_info vtables, when defined in this binary
        // (static links): known by their symbols.
        let mut abi_addr: HashMap<u64, TiKind> = HashMap::new();
        for s in file.symbols().chain(file.dynamic_symbols()) {
            if let (Ok(n), false) = (s.name(), s.is_undefined())
                && let Some(k) = ti_kind(n)
            {
                abi_addr.insert(s.address() + 2 * p, k);
            }
        }
        // type_info objects.
        let mut tis = HashMap::new();
        for s in sc.mem.data_sections() {
            let mut off = 0u64;
            while off + 2 * p <= s.data.len() as u64 {
                let a = s.vma + off;
                off += p;
                let k = match sc.ptr_at(a) {
                    Some(Ptr::Sym(n)) => ti_kind(&n),
                    Some(Ptr::Addr(v)) => abi_addr.get(&v).copied(),
                    None => None,
                };
                if let Some(k) = k {
                    tis.insert(a, k);
                }
            }
        }
        sc.tis = tis;
        (!sc.tis.is_empty()).then_some(sc)
    }

    fn ptr_at(&self, a: u64) -> Option<Ptr> {
        if let Some(p) = self.relocs.get(&a) {
            return Some(p.clone());
        }
        let v = self.mem.ptr(a, self.p)?;
        (v != 0).then_some(Ptr::Addr(v))
    }

    /// A signed word (`long`) of the pointer's size.
    fn long(&self, a: u64) -> Option<i64> {
        if self.p == 8 {
            self.mem.u64(a).map(|v| v as i64)
        } else {
            self.mem.u32(a).map(|v| v as i32 as i64)
        }
    }

    fn name_of(&self, ti: u64) -> Option<String> {
        match self.ptr_at(ti + self.p)? {
            Ptr::Addr(n) => self
                .mem
                .cstr(n)
                .map(|m| itanium_type_name(m.trim_start_matches('*'))),
            Ptr::Sym(_) => None,
        }
    }
}

fn itanium(obj: &Obj) -> Vec<TypeDef> {
    let Some(sc) = ItaniumScan::new(obj) else {
        return Vec::new();
    };
    let mem = Mem { obj };
    let p = sc.p;
    let relocs = sc.relocs.clone();
    let tis = sc.tis.clone();
    let ptr_at = |a: u64| sc.ptr_at(a);
    let name_of = |ti: u64| sc.name_of(ti);
    // A base: a type_info here, or one imported from a library (_ZTI...).
    let base_name = |p: &Ptr| -> Option<String> {
        match p {
            Ptr::Addr(a) if tis.contains_key(a) => name_of(*a),
            Ptr::Sym(s) => {
                let d = crate::symbols::demangle(s);
                Some(d.strip_prefix("typeinfo for ").unwrap_or(&d).to_string())
            }
            _ => None,
        }
    };

    // Addresses inside type_info objects (their base pointers point to
    // other type_infos, which must not be taken for vtables).
    let mut inside: HashSet<u64> = HashSet::new();
    let mut types: HashMap<u64, TypeDef> = HashMap::new();
    let mut vbase_slots: Vec<(u64, usize, i64)> = Vec::new();
    for (&ti, &k) in &tis {
        let Some(name) = name_of(ti) else { continue };
        let mut t = TypeDef::new(Kind::Class, name, FROM_RTTI);
        inside.insert(ti);
        inside.insert(ti + p);
        match k {
            TiKind::Class => {}
            TiKind::Single => {
                inside.insert(ti + 2 * p);
                if let Some(b) = ptr_at(ti + 2 * p).as_ref().and_then(base_name) {
                    let mut m = Member::new(MemberKind::Base, b.clone(), b);
                    m.offset = Some(0);
                    t.members.push(m);
                }
            }
            TiKind::Multiple => {
                // (flags, base count, then each base: its type_info and
                // a `long` of offset and flags.)
                let count = mem.u32(ti + 2 * p + 4).unwrap_or(0) as u64;
                for i in 0..count.min(64) {
                    let e = ti + 2 * p + 8 + 2 * p * i;
                    inside.insert(e);
                    let Some(b) = ptr_at(e).as_ref().and_then(base_name) else {
                        continue;
                    };
                    let flags = sc.long(e + p).unwrap_or(0);
                    let virt = flags & 1 != 0;
                    let mut m = Member::new(
                        if virt {
                            MemberKind::VirtualBase
                        } else {
                            MemberKind::Base
                        },
                        b.clone(),
                        b,
                    );
                    if !virt {
                        m.offset = Some((flags >> 8).max(0) as u64);
                    } else {
                        // Where the class's vtable keeps the base's offset
                        // (read once the vtables are known).
                        vbase_slots.push((ti, t.members.len(), flags >> 8));
                    }
                    if flags & 2 == 0 {
                        m.flags.push("private");
                    }
                    t.members.push(m);
                }
            }
        }
        types.insert(ti, t);
    }

    // Vtables: offset-to-top, a pointer to a type_info, then the functions.
    for s in mem.data_sections() {
        let mut off = p;
        while off + 2 * p <= s.data.len() as u64 {
            let a = s.vma + off;
            off += p;
            if inside.contains(&a) {
                continue;
            }
            let Some(Ptr::Addr(ti)) = ptr_at(a) else {
                continue;
            };
            let Some(t) = types.get_mut(&ti) else {
                continue;
            };
            // Offset to top: 0, or minus the offset of a base subobject.
            if relocs.contains_key(&(a - p)) {
                continue;
            }
            let top = sc.long(a - p).unwrap_or(1);
            if !(-(1 << 20)..=0).contains(&top) || top % p as i64 != 0 {
                continue;
            }
            let mut slots = Vec::new();
            let mut q = a + p;
            loop {
                match ptr_at(q) {
                    Some(Ptr::Addr(f)) if mem.is_code(f) => slots.push(f),
                    Some(Ptr::Sym(n)) if !n.starts_with("_ZTI") && !n.starts_with("_ZTV") => {
                        slots.push(0)
                    }
                    _ => break,
                }
                q += p;
            }
            t.vtables.push(VTable {
                address: a + p,
                object_offset: -top,
                slots,
            });
        }
    }
    // Virtual bases: where a complete object has them, from the offsets
    // its vtable keeps (`slot` bytes from where the vtable pointer points).
    // Construction vtables of the class (inside a derived class's) are
    // tables at offset 0 too: their offsets must agree.
    for (ti, i, slot) in vbase_slots {
        let Some(t) = types.get_mut(&ti) else {
            continue;
        };
        let found: HashSet<Option<i64>> = t
            .vtables
            .iter()
            .filter(|v| v.object_offset == 0)
            .map(|v| {
                let a = v.address.wrapping_add(slot as u64);
                if relocs.contains_key(&a) {
                    return None;
                }
                sc.long(a)
            })
            .collect();
        if found.len() == 1
            && let Some(Some(o)) = found.into_iter().next()
            && (1..1 << 20).contains(&o)
            && let Some(m) = t.members.get_mut(i)
        {
            m.offset = Some(o as u64);
        }
    }
    let mut out: Vec<TypeDef> = types.into_values().collect();
    for t in &mut out {
        t.vtables.sort_by_key(|v| (v.object_offset, v.address));
    }
    out
}

/// An RTTI structure in a binary (for the data view): where, its size,
/// what it is, what it says, and the addresses it points to.
pub struct Structure {
    pub at: u64,
    pub size: u64,
    pub label: String,
    pub text: String,
    pub targets: Vec<u64>,
}

/// The binary's RTTI structures: MSVC's type descriptors, complete object
/// locators, class hierarchy descriptors and base class arrays and
/// descriptors; Itanium's `type_info` objects.
pub fn structures(obj: &Obj) -> Vec<Structure> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    if obj.relocatable {
        return Vec::new();
    }
    let mut out = match file.format() {
        object::BinaryFormat::Pe => msvc_structures(obj),
        object::BinaryFormat::Elf => itanium_structures(obj),
        _ => Vec::new(),
    };
    out.sort_by_key(|s| s.at);
    out.dedup_by_key(|s| s.at);
    out
}

fn msvc_structures(obj: &Obj) -> Vec<Structure> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let Some(MsvcScan { tds, cols }) = msvc_scan(obj) else {
        return Vec::new();
    };
    let mem = Mem { obj };
    let base = file.relative_address_base();
    let x64 = obj.bits64;
    let ptr = if x64 { 8u64 } else { 4 };
    let at = |v: u32| -> u64 { if x64 { base + v as u64 } else { v as u64 } };
    let name = |td: u64| {
        tds.get(&td)
            .map(|t| t.1.clone())
            .unwrap_or_else(|| format!("0x{td:x}"))
    };
    let mut out = Vec::new();
    for (&td, (kind, n)) in &tds {
        let mangled = mem.cstr(td + 2 * ptr).unwrap_or_default();
        out.push(Structure {
            at: td,
            size: 2 * ptr + mangled.len() as u64 + 1,
            label: format!("RTTI Type Descriptor for {n}"),
            text: format!("type descriptor of {} {n} (\"{mangled}\")", kind.name()),
            targets: Vec::new(),
        });
    }
    let mut chds: HashMap<u64, u64> = HashMap::new();
    for (&a, c) in &cols {
        out.push(Structure {
            at: a,
            size: if x64 { 24 } else { 20 },
            label: format!("RTTI Complete Object Locator for {}", name(c.td)),
            text: format!(
                "complete object locator: the vtable's pointer is at offset {} in a {}",
                c.offset,
                name(c.td)
            ),
            targets: vec![c.td, c.chd],
        });
        chds.entry(c.chd).or_insert(c.td);
    }
    let mut bcds: HashMap<u64, ()> = HashMap::new();
    for (&chd, &td) in &chds {
        let (Some(attr), Some(n), Some(bca)) =
            (mem.u32(chd + 4), mem.u32(chd + 8), mem.u32(chd + 12))
        else {
            continue;
        };
        let bca = at(bca);
        let n = n.min(256) as u64;
        let how = match attr & 3 {
            0 => "",
            1 => ", multiple inheritance",
            _ => ", virtual inheritance",
        };
        out.push(Structure {
            at: chd,
            size: 16,
            label: format!("RTTI Class Hierarchy Descriptor for {}", name(td)),
            text: format!(
                "class hierarchy: {n} {} (the class and its bases){how}",
                if n == 1 { "class" } else { "classes" }
            ),
            targets: vec![bca],
        });
        let list: Vec<u64> = (0..n)
            .filter_map(|i| mem.u32(bca + 4 * i).map(at))
            .collect();
        out.push(Structure {
            at: bca,
            size: 4 * n,
            label: format!("RTTI Base Class Array for {}", name(td)),
            text: format!(
                "{n} base class {}",
                if n == 1 { "descriptor" } else { "descriptors" }
            ),
            targets: list.clone(),
        });
        for d in list {
            if bcds.insert(d, ()).is_some() {
                continue;
            }
            let (Some(btd), Some(mdisp), Some(pdisp), Some(vdisp)) =
                (mem.u32(d), mem.u32(d + 8), mem.u32(d + 12), mem.u32(d + 16))
            else {
                continue;
            };
            let btd = at(btd);
            let place = if pdisp as i32 == -1 {
                format!("at offset {}", mdisp as i32)
            } else {
                format!(
                    "a virtual base: the vbptr at offset {}, its offset at entry {} of the vbtable",
                    pdisp as i32,
                    vdisp / 4
                )
            };
            let mut targets = vec![btd];
            if let Some(c) = mem.u32(d + 24) {
                targets.push(at(c));
            }
            out.push(Structure {
                at: d,
                size: 28,
                label: format!("RTTI Base Class Descriptor for {}", name(btd)),
                text: format!("base class descriptor: {} {place}", name(btd)),
                targets,
            });
        }
    }
    out
}

fn itanium_structures(obj: &Obj) -> Vec<Structure> {
    let Some(sc) = ItaniumScan::new(obj) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let addr = |p: Option<Ptr>| match p {
        Some(Ptr::Addr(a)) => Some(a),
        _ => None,
    };
    let name = |p: &Option<Ptr>| -> String {
        match p {
            Some(Ptr::Addr(a)) => sc.name_of(*a).unwrap_or_else(|| format!("0x{a:x}")),
            Some(Ptr::Sym(s)) => {
                let d = crate::symbols::demangle(s);
                d.strip_prefix("typeinfo for ").unwrap_or(&d).to_string()
            }
            None => "?".into(),
        }
    };
    let p = sc.p;
    for (&ti, &k) in &sc.tis {
        let Some(n) = sc.name_of(ti) else { continue };
        let mut targets: Vec<u64> = addr(sc.ptr_at(ti + p)).into_iter().collect();
        let (size, text) = match k {
            TiKind::Class => (2 * p, format!("type_info of {n}, a class without bases")),
            TiKind::Single => {
                let b = sc.ptr_at(ti + 2 * p);
                targets.extend(addr(b.clone()));
                (3 * p, format!("type_info of {n}: one base, {}", name(&b)))
            }
            TiKind::Multiple => {
                let count = sc.mem.u32(ti + 2 * p + 4).unwrap_or(0).min(64) as u64;
                let mut bases = Vec::new();
                for i in 0..count {
                    let e = ti + 2 * p + 8 + 2 * p * i;
                    let b = sc.ptr_at(e);
                    targets.extend(addr(b.clone()));
                    let flags = sc.long(e + p).unwrap_or(0);
                    bases.push(if flags & 1 != 0 {
                        format!("{} (virtual)", name(&b))
                    } else {
                        format!("{} at offset {}", name(&b), flags >> 8)
                    });
                }
                (
                    2 * p + 8 + 2 * p * count,
                    format!("type_info of {n}: bases {}", bases.join(", ")),
                )
            }
        };
        out.push(Structure {
            at: ti,
            size,
            label: format!("typeinfo for {n}"),
            text,
            targets,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            msvc_name(".?AVDog@zoo@@"),
            Some((Kind::Class, "zoo::Dog".to_string()))
        );
        assert_eq!(
            msvc_name(".?AUPoint@@"),
            Some((Kind::Struct, "Point".to_string()))
        );
        assert_eq!(itanium_type_name("N3zoo3DogE"), "zoo::Dog");
        assert_eq!(itanium_type_name("4Base"), "Base");
    }
}
