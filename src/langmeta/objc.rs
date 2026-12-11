//! Objective-C: the runtime finds methods by name, so a Mach-O binary lists
//! its classes (`__objc_classlist`) and categories (`__objc_catlist`), each
//! with its methods: selector, type encoding and the address of the code.
//! That names the code of every method, `-[Dog sound]` and `+[Animal
//! alloc]`, in stripped binaries too. 64-bit only.

use crate::model::Obj;

#[derive(Clone, Debug)]
pub struct Method {
    pub address: u64,
    /// `-[Class selector]`, `+[Class(Category) selector]`.
    pub name: String,
}

struct Mem<'o, 'a> {
    obj: &'o Obj<'a>,
    base: u64,
}

impl Mem<'_, '_> {
    fn bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let s = self
            .obj
            .sections
            .iter()
            .find(|s| s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)?;
        let off = (addr - s.vma) as usize;
        s.data.get(off..off.checked_add(len)?)
    }
    fn u32(&self, addr: u64) -> Option<u32> {
        self.bytes(addr, 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn i32(&self, addr: u64) -> Option<i32> {
        self.u32(addr).map(|v| v as i32)
    }
    /// A pointer: rebased in place, or a chained fixup (the target in the
    /// low bits). Binds (to other images) have no address here.
    fn ptr(&self, addr: u64) -> Option<u64> {
        let raw = u64::from_le_bytes(self.bytes(addr, 8)?.try_into().unwrap());
        if raw == 0 {
            return None;
        }
        let v = if raw >> 63 != 0 {
            if raw >> 62 & 1 != 0 {
                return None; // arm64e bind
            }
            (raw & 0xffff_ffff) + self.base // arm64e authenticated rebase
        } else if raw >> 36 != 0 {
            let t = raw & 0xf_ffff_ffff;
            if t < self.base { t + self.base } else { t }
        } else {
            raw
        };
        Some(v)
    }
    fn cstr(&self, addr: u64) -> Option<String> {
        let s = self
            .obj
            .sections
            .iter()
            .find(|s| s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)?;
        let rest = &s.data[(addr - s.vma) as usize..];
        let end = rest.iter().take(1024).position(|&b| b == 0)?;
        let t = std::str::from_utf8(&rest[..end]).ok()?;
        (!t.is_empty()).then(|| t.to_string())
    }
}

fn section<'o, 'a>(obj: &'o Obj<'a>, name: &str) -> Option<&'o crate::model::Section<'a>> {
    obj.sections.iter().find(|s| {
        s.name.ends_with(name)
            && (s.name.starts_with("__DATA")
                || s.name.starts_with("__DATA_CONST")
                || s.name.starts_with("__AUTH"))
    })
}

fn mem<'o, 'a>(obj: &'o Obj<'a>) -> Option<Mem<'o, 'a>> {
    use object::{Object, ObjectSegment};
    if !obj.format_name.starts_with("mach-o") || !obj.bits64 {
        return None;
    }
    let file = obj.file.as_ref()?;
    let base = file
        .segments()
        .find(|s| s.name().ok().flatten() == Some("__TEXT"))
        .map(|s| s.address())
        .unwrap_or(0);
    Some(Mem { obj, base })
}

/// The pointers listed in a section (`__objc_classlist`, ...).
fn list(m: &Mem, name: &str) -> Vec<u64> {
    let Some(s) = section(m.obj, name) else {
        return Vec::new();
    };
    (0..s.data.len() as u64 / 8)
        .filter_map(|i| m.ptr(s.vma + 8 * i))
        .collect()
}

/// The number of classes the binary defines.
pub fn class_count(obj: &Obj) -> usize {
    mem(obj)
        .map(|m| list(&m, "__objc_classlist").len())
        .unwrap_or(0)
}

/// `class_ro_t` of a class: its name and method list.
fn class_ro(m: &Mem, class: u64) -> Option<(String, Option<u64>)> {
    let data = m.ptr(class + 32)? & !7;
    let name = m.cstr(m.ptr(data + 24)?)?;
    Some((name, m.ptr(data + 32)))
}

/// The methods of a `method_list_t`: (selector, code).
fn methods_of(m: &Mem, list: u64) -> Vec<(String, u64)> {
    let (Some(flags), Some(count)) = (m.u32(list), m.u32(list + 4)) else {
        return Vec::new();
    };
    let relative = flags & 0x8000_0000 != 0;
    let entsize = (flags & 0xfffc) as u64;
    let mut out = Vec::new();
    for i in 0..count.min(100_000) as u64 {
        let e = list + 8 + i * entsize;
        if relative {
            // { name, types, imp } as 32-bit offsets from each field; the
            // name points at a selector reference.
            let (Some(n), Some(imp)) = (m.i32(e), m.i32(e + 8)) else {
                break;
            };
            let at = (e as i64 + n as i64) as u64;
            let sel = m.ptr(at).and_then(|p| m.cstr(p)).or_else(|| m.cstr(at));
            if let Some(sel) = sel {
                out.push((sel, (e as i64 + 8 + imp as i64) as u64));
            }
        } else {
            let (Some(n), Some(imp)) = (m.ptr(e), m.ptr(e + 16)) else {
                continue;
            };
            if let Some(sel) = m.cstr(n) {
                out.push((sel, imp));
            }
        }
    }
    out
}

/// Every method with code in the binary.
pub fn methods(obj: &Obj) -> Vec<Method> {
    let Some(m) = mem(obj) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |kind: char, class: &str, list: Option<u64>| {
        if let Some(l) = list {
            for (sel, imp) in methods_of(&m, l) {
                if obj.sections.iter().any(|s| s.code && s.contains(imp)) {
                    out.push(Method {
                        address: imp,
                        name: format!("{kind}[{class} {sel}]"),
                    });
                }
            }
        }
    };
    for class in list(&m, "__objc_classlist") {
        if let Some((name, methods)) = class_ro(&m, class) {
            add('-', &name, methods);
            // Class methods are on the metaclass (the class's isa).
            if let Some(meta) = m.ptr(class)
                && let Some((_, cm)) = class_ro(&m, meta)
            {
                add('+', &name, cm);
            }
        }
    }
    for cat in list(&m, "__objc_catlist") {
        let Some(cname) = m.ptr(cat).and_then(|p| m.cstr(p)) else {
            continue;
        };
        let class = m
            .ptr(cat + 8)
            .and_then(|c| class_ro(&m, c))
            .map(|c| c.0)
            .unwrap_or_else(|| "?".into());
        let full = format!("{class}({cname})");
        add('-', &full, m.ptr(cat + 16));
        add('+', &full, m.ptr(cat + 24));
    }
    out
}
