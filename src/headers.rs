//! `-f` (file header), `-h` (section headers) and `-s` (full contents).

use std::fmt::Write as _;

use object::read::coff::CoffHeader;
use object::read::elf::FileHeader;
use object::{Object, ObjectKind, ObjectSection, pe};

use crate::model::Obj;

const HAS_RELOC: u32 = 0x01;
const EXEC_P: u32 = 0x02;
const HAS_LINENO: u32 = 0x04;
const HAS_DEBUG: u32 = 0x08;
const HAS_SYMS: u32 = 0x10;
const HAS_LOCALS: u32 = 0x20;
const DYNAMIC: u32 = 0x40;
const WP_TEXT: u32 = 0x80;
const D_PAGED: u32 = 0x100;

const FLAG_NAMES: &[(u32, &str)] = &[
    (HAS_RELOC, "HAS_RELOC"),
    (EXEC_P, "EXEC_P"),
    (HAS_LINENO, "HAS_LINENO"),
    (HAS_DEBUG, "HAS_DEBUG"),
    (HAS_SYMS, "HAS_SYMS"),
    (HAS_LOCALS, "HAS_LOCALS"),
    (DYNAMIC, "DYNAMIC"),
    (WP_TEXT, "WP_TEXT"),
    (D_PAGED, "D_PAGED"),
];

fn coff_flags(characteristics: u16, nsyms: u32, image: bool) -> u32 {
    let c = characteristics;
    let mut f = 0;
    if c & pe::IMAGE_FILE_RELOCS_STRIPPED.0 == 0 {
        f |= HAS_RELOC;
    }
    if c & pe::IMAGE_FILE_EXECUTABLE_IMAGE.0 != 0 {
        f |= EXEC_P;
    }
    if c & pe::IMAGE_FILE_LINE_NUMS_STRIPPED.0 == 0 {
        f |= HAS_LINENO;
    }
    if c & pe::IMAGE_FILE_DEBUG_STRIPPED.0 == 0 {
        f |= HAS_DEBUG;
    }
    if nsyms > 0 {
        f |= HAS_SYMS;
    }
    if c & pe::IMAGE_FILE_LOCAL_SYMS_STRIPPED.0 == 0 {
        f |= HAS_LOCALS;
    }
    if image {
        f |= D_PAGED;
    }
    f
}

/// BFD-style file flags.
pub fn bfd_file_flags(obj: &Obj) -> u32 {
    let Some(file) = obj.file.as_ref() else {
        return 0;
    };
    let le = object::LittleEndian;
    match file {
        object::File::Elf32(_) | object::File::Elf64(_) => {
            let mut f = 0;
            let has_static_relocs = obj
                .sections
                .iter()
                .any(|s| s.flags.iter().any(|x| x == "RELOC"));
            if has_static_relocs {
                f |= HAS_RELOC;
            }
            match file.kind() {
                ObjectKind::Executable => f |= EXEC_P,
                ObjectKind::Dynamic => f |= DYNAMIC,
                _ => {}
            }
            if file.symbols().next().is_some() || file.dynamic_symbols().next().is_some() {
                f |= HAS_SYMS;
            }
            let phnum = match file {
                object::File::Elf32(e) => e.elf_header().e_phnum(e.endian()),
                object::File::Elf64(e) => e.elf_header().e_phnum(e.endian()),
                _ => 0,
            };
            if phnum > 0 {
                f |= D_PAGED;
            }
            f
        }
        object::File::Coff(c) => {
            let h = c.coff_header();
            coff_flags(h.characteristics().0, h.number_of_symbols(), false)
        }
        object::File::Pe32(p) => {
            let h = &p.nt_headers().file_header;
            coff_flags(
                h.characteristics.get(le).0,
                h.number_of_symbols.get(le),
                true,
            )
        }
        object::File::Pe64(p) => {
            let h = &p.nt_headers().file_header;
            coff_flags(
                h.characteristics.get(le).0,
                h.number_of_symbols.get(le),
                true,
            )
        }
        _ => {
            let mut f = 0;
            match file.kind() {
                ObjectKind::Relocatable => {
                    if file.sections().any(|s| s.relocations().next().is_some()) {
                        f |= HAS_RELOC;
                    }
                }
                ObjectKind::Executable => f |= EXEC_P | D_PAGED,
                ObjectKind::Dynamic => f |= DYNAMIC | D_PAGED,
                _ => {}
            }
            if file.symbols().next().is_some() {
                f |= HAS_SYMS;
            }
            f
        }
    }
}

/// `-f`
pub fn dump_file_header(obj: &Obj, out: &mut String) {
    let flags = bfd_file_flags(obj);
    let _ = writeln!(
        out,
        "architecture: {}, flags 0x{:08x}:",
        obj.arch_name, flags
    );
    let names: Vec<&str> = FLAG_NAMES
        .iter()
        .filter(|(b, _)| flags & b != 0)
        .map(|(_, n)| *n)
        .collect();
    let _ = writeln!(out, "{}", names.join(", "));
    let entry = if obj.pyc().is_some() {
        crate::pyc::PYC_BASE_VMA
    } else {
        obj.file
            .as_ref()
            .map(|f| {
                let e = f.entry();
                // A PE image without an entry point reports the image base.
                if f.format() == object::BinaryFormat::Pe && e == f.relative_address_base() {
                    0
                } else {
                    e
                }
            })
            .unwrap_or(0)
    };
    let _ = writeln!(out, "start address 0x{}", obj.fmt_vma(entry));
    if let Some(dex) = obj.dex() {
        let _ = writeln!(
            out,
            "Dalvik DEX: v{} ({} classes, {} methods with code, {} strings)",
            dex.version,
            dex.classes.len(),
            dex.total_code_methods(),
            dex.strings.len()
        );
    }
    if let Some(pyc) = obj.pyc() {
        let _ = writeln!(
            out,
            "Python bytecode: CPython {} (magic {} / 0x{:04x})",
            pyc.version, pyc.magic, pyc.magic
        );
        if let Some(h) = pyc.source_hash {
            let _ = writeln!(
                out,
                "PEP 552 header: hash-based (flags 0x{:08x}, check_source={}, hash 0x{:016x})",
                pyc.flags,
                pyc.check_source(),
                h
            );
        } else {
            let ts = if pyc.timestamp != 0 {
                crate::util::ctime_utc(pyc.timestamp as i64)
            } else {
                "0".into()
            };
            let _ = writeln!(
                out,
                "PEP 552 header: timestamp-based (flags 0x{:08x}, mtime {}, source {} bytes)",
                pyc.flags, ts, pyc.source_size
            );
        }
        if !pyc.root.filename.is_empty() {
            let _ = writeln!(out, "source filename: {}", pyc.root.filename);
        }
        let _ = writeln!(out, "code objects: {}", pyc.funcs.len());
    }
}

/// `-h`
pub fn dump_section_headers(obj: &Obj, only: &[String], wide: bool, out: &mut String) {
    let shown: Vec<_> = obj
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| only.is_empty() || only.contains(&s.name))
        .collect();
    let name_w = if wide {
        obj.sections
            .iter()
            .map(|s| s.name.len())
            .max()
            .unwrap_or(0)
            .max(13)
    } else {
        13
    };
    let vw = obj.addr_digits() + 2;
    out.push_str("Sections:\n");
    let _ = write!(
        out,
        "Idx {:<name_w$} Size      {:<vw$}{:<vw$}File off  Algn",
        "Name", "VMA", "LMA"
    );
    if wide {
        out.push_str("  Flags");
    }
    out.push('\n');
    for (idx, s) in shown {
        let _ = write!(
            out,
            "{:3} {:<name_w$} {:08x}  {}  {}  {:08x}  2**{}",
            idx,
            s.name,
            s.header_size,
            obj.fmt_vma(s.vma),
            obj.fmt_vma(s.lma),
            s.file_off,
            s.align_pow
        );
        if wide {
            out.push_str("  ");
        } else {
            out.push_str("\n                  ");
        }
        out.push_str(&s.flags.join(", "));
        out.push('\n');
    }
}

/// `-s`
pub fn dump_contents(
    obj: &Obj,
    only: &[String],
    start: Option<u64>,
    stop: Option<u64>,
    out: &mut String,
) {
    for s in &obj.sections {
        if !only.is_empty() && !only.contains(&s.name) {
            continue;
        }
        if !s.contents || s.size == 0 || s.data.is_empty() {
            continue;
        }
        let data = &s.data[..];
        let mut lo = 0u64;
        let mut hi = data.len() as u64;
        if let Some(a) = start {
            if a >= s.vma + hi {
                continue;
            }
            lo = a.saturating_sub(s.vma);
        }
        if let Some(b) = stop {
            if b <= s.vma {
                continue;
            }
            hi = hi.min(b - s.vma);
        }
        if lo >= hi {
            continue;
        }
        let _ = writeln!(out, "Contents of section {}:", s.name);
        // Address width: significant digits of the end address, minimum 4.
        let end_hex = format!("{:x}", s.vma + hi);
        let width = end_hex.len().max(4);
        let mut off = lo;
        while off < hi {
            let addr = s.vma + off;
            let _ = write!(out, " {:0width$x} ", addr);
            for j in off..off + 16 {
                if j < hi {
                    let _ = write!(out, "{:02x}", data[j as usize]);
                } else {
                    out.push_str("  ");
                }
                if j & 3 == 3 {
                    out.push(' ');
                }
            }
            out.push(' ');
            for j in off..off + 16 {
                if j >= hi {
                    out.push(' ');
                } else {
                    let c = data[j as usize];
                    out.push(if (0x20..0x7f).contains(&c) {
                        c as char
                    } else {
                        '.'
                    });
                }
            }
            out.push('\n');
            off += 16;
        }
    }
}
