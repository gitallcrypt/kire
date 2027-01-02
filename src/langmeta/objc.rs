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
        crate::util::bytes::u32_le(self.bytes(addr, 4)?, 0)
    }
    fn i32(&self, addr: u64) -> Option<i32> {
        self.u32(addr).map(|v| v as i32)
    }
    /// A pointer: rebased in place, or a chained fixup (the target in the
    /// low bits). Binds (to other images) have no address here.
    fn ptr(&self, addr: u64) -> Option<u64> {
        let raw = crate::util::bytes::u64_le(self.bytes(addr, 8)?, 0)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Arch, Obj, Section};
    use std::borrow::Cow;
    use std::sync::{Mutex, OnceLock};

    fn make_section<'a>(name: &str, vma: u64, code: bool, data: Vec<u8>) -> Section<'a> {
        let len = data.len() as u64;
        Section {
            index: None,
            name: name.into(),
            size: len,
            header_size: len,
            vma,
            lma: vma,
            file_off: 0,
            align_pow: 3,
            flags: Vec::new(),
            contents: true,
            alloc: true,
            code,
            data: Cow::Owned(data),
        }
    }

    fn make_obj<'a>(sections: Vec<Section<'a>>) -> Obj<'a> {
        Obj {
            path: "synthetic.macho".into(),
            data: &[],
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections,
            bits64: true,
            disasm_bits64: std::sync::atomic::AtomicBool::new(true),
            pdata: OnceLock::new(),
            dotnet: OnceLock::new(),
            jvm: OnceLock::new(),
            lua: OnceLock::new(),
            wasm: OnceLock::new(),
            pyc: OnceLock::new(),
            dex: OnceLock::new(),
            mips_got_calls: OnceLock::new(),
            arm_code: Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "mach-o-arm64".into(),
            arch_name: "aarch64".into(),
            arch: Arch::Aarch64,
            relocatable: false,
        }
    }

    #[test]
    fn decodes_objc_pointers_class_ro_and_classic_and_relative_method_lists() {
        let base = 0x1_0000_0000u64;
        let data_vma = base + 0x8000;
        let mut buf = vec![0u8; 0x300];
        let write_u64 = |b: &mut [u8], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        let write_u32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_cstr = |b: &mut [u8], off: usize, s: &[u8]| {
            b[off..off + s.len()].copy_from_slice(s);
            b[off + s.len()] = 0;
        };

        // Pointer decoding test slots at +0x00..+0x28
        write_u64(&mut buf, 0x00, 0); // null -> None
        write_u64(&mut buf, 0x08, (1u64 << 63) | (1u64 << 62) | 0x1234); // arm64e bind -> None
        write_u64(&mut buf, 0x10, (1u64 << 63) | 0x4200); // arm64e auth rebase -> base + 0x4200
        write_u64(&mut buf, 0x18, (0x5u64 << 40) | 0x1000); // chained fixup -> base + 0x1000
        write_u64(&mut buf, 0x20, 0x1234_5678); // plain pointer

        // Strings at +0x40..
        write_cstr(&mut buf, 0x40, b"Dog");
        write_cstr(&mut buf, 0x50, b"bark");
        write_cstr(&mut buf, 0x60, b"sit:");

        // Class at +0x80: data pointer at +32 (+0xa0) with low tag bit set -> class_ro at +0x100
        write_u64(&mut buf, 0x80 + 32, (data_vma + 0x100) | 1);
        // class_ro at +0x100: name at +24, baseMethods at +32
        write_u64(&mut buf, 0x100 + 24, data_vma + 0x40);
        write_u64(&mut buf, 0x100 + 32, data_vma + 0x140);

        // Classic method_list_t at +0x140: entsize=24, count=1
        write_u32(&mut buf, 0x140, 24);
        write_u32(&mut buf, 0x144, 1);
        write_u64(&mut buf, 0x148, data_vma + 0x50); // sel "bark"
        write_u64(&mut buf, 0x158, base + 0x4000);   // imp

        // Relative method_list_t at +0x180: flags = 0x8000_0000 | 12, count = 1
        // Entry at +0x188: name_off -> selref at +0x1a0 -> "sit:", imp_off -> +0x200
        write_u32(&mut buf, 0x180, 0x8000_0000 | 12);
        write_u32(&mut buf, 0x184, 1);
        write_u32(&mut buf, 0x188, (0x1a0i32 - 0x188i32) as u32); // name rel to e
        write_u32(&mut buf, 0x190, (0x200i32 - 0x190i32) as u32); // imp rel to e+8
        write_u64(&mut buf, 0x1a0, data_vma + 0x60);              // selref -> "sit:"

        let obj = make_obj(vec![make_section("__DATA.__objc_data", data_vma, false, buf)]);
        let m = Mem { obj: &obj, base };

        assert_eq!(m.ptr(data_vma), None);
        assert_eq!(m.ptr(data_vma + 0x08), None);
        assert_eq!(m.ptr(data_vma + 0x10), Some(base + 0x4200));
        assert_eq!(m.ptr(data_vma + 0x18), Some(base + 0x1000));
        assert_eq!(m.ptr(data_vma + 0x20), Some(0x1234_5678));

        let (cls_name, ml) = class_ro(&m, data_vma + 0x80).expect("class_ro");
        assert_eq!(cls_name, "Dog");
        assert_eq!(ml, Some(data_vma + 0x140));

        let classic = methods_of(&m, data_vma + 0x140);
        assert_eq!(classic, vec![("bark".into(), base + 0x4000)]);

        let rel = methods_of(&m, data_vma + 0x180);
        assert_eq!(rel, vec![("sit:".into(), data_vma + 0x200)]);

        // Out-of-bounds / truncated reads must return empty/None without panicking.
        assert!(methods_of(&m, data_vma + 0x2fc).is_empty());
        assert!(class_ro(&m, data_vma + 0x2f0).is_none());
    }
}
