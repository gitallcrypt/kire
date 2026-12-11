//! Pointers stored in a binary's data: the addresses of its functions kept
//! in tables (sort orders, dispatch tables, vtables), constructors
//! (`.init_array`), callbacks stored in structs. Functions reached only
//! through such a pointer are never called directly, so the function
//! finder needs them to know these functions exist at all.

use object::read::pe::{ImageNtHeaders, PeFile};
use object::{Object, ObjectSymbol, RelocationFlags, RelocationTarget, elf, pe};

use crate::model::Obj;

/// A pointer stored in the image: where, and what it points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stored {
    pub at: u64,
    pub value: u64,
}

/// How the pointers were found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// From the relocations that put them there (ELF dynamic relocations,
    /// PE base relocations): each one is a pointer for sure.
    Relocations,
    /// No relocations: the aligned words of the data sections whose value
    /// is an address in code (some may be numbers that look like one).
    Scan,
}

/// The pointers stored in `obj`'s sections (all of them: data and code).
pub fn stored(obj: &Obj) -> (Vec<Stored>, Found) {
    let mut out = Vec::new();
    if obj.relocatable {
        return (out, Found::Relocations);
    }
    let Some(file) = obj.file.as_ref() else {
        return (out, Found::Scan);
    };
    match file {
        object::File::Pe32(p) => pe_relocs(obj, p, &mut out),
        object::File::Pe64(p) => pe_relocs(obj, p, &mut out),
        _ if obj.is_elf() => elf_relocs(obj, file, &mut out),
        _ => {}
    }
    if !out.is_empty() {
        out.sort();
        out.dedup();
        return (out, Found::Relocations);
    }
    // No relocations: look at the data.
    let ptr = if obj.bits64 { 8 } else { 4 };
    for sec in &obj.sections {
        if !sec.alloc || !sec.contents || sec.code || is_debug(&sec.name) {
            continue;
        }
        let skip = (ptr - sec.vma % ptr) % ptr;
        let mut off = skip as usize;
        while off + ptr as usize <= sec.data.len() {
            let v = word(&sec.data[off..], ptr, big_endian(obj));
            if is_code(obj, v) {
                out.push(Stored {
                    at: sec.vma + off as u64,
                    value: v,
                });
            }
            off += ptr as usize;
        }
    }
    (out, Found::Scan)
}

fn is_debug(name: &str) -> bool {
    name.starts_with(".debug") || name.starts_with(".zdebug") || name.starts_with("__debug")
}

/// Tables of code addresses in code sections (an initializer list, a
/// jump table the compiler put among the functions; MSACCESS's 69
/// function pointers in `.text`): runs of at least 3 aligned words that
/// are each an address in code. For a binary without relocations, where
/// `stored` only looks at the data.
pub fn code_tables(obj: &Obj) -> Vec<Stored> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_CODE_TABLE_ROWS_OFF") {
        return out;
    }
    let ptr = if obj.bits64 { 8 } else { 4 };
    for sec in &obj.sections {
        if !sec.alloc || !sec.contents || !sec.code {
            continue;
        }
        let skip = ((ptr - sec.vma % ptr) % ptr) as usize;
        let mut run: Vec<Stored> = Vec::new();
        let mut off = skip;
        loop {
            let v = (off + ptr as usize <= sec.data.len())
                .then(|| word(&sec.data[off..], ptr, big_endian(obj)));
            match v {
                Some(v) if is_code(obj, v) => run.push(Stored {
                    at: sec.vma + off as u64,
                    value: v,
                }),
                _ => {
                    if run.len() >= 3 {
                        out.append(&mut run);
                    }
                    run.clear();
                }
            }
            if v.is_none() {
                break;
            }
            off += ptr as usize;
        }
    }
    out
}

/// The file stores numbers most significant byte first (big-endian
/// MIPS).
pub(crate) fn big_endian(obj: &Obj) -> bool {
    obj.file
        .as_ref()
        .is_some_and(|f| !object::Object::is_little_endian(f))
}

fn word(b: &[u8], ptr: u64, big: bool) -> u64 {
    match (ptr, big) {
        (8, false) => u64::from_le_bytes(b[..8].try_into().unwrap()),
        (8, true) => u64::from_be_bytes(b[..8].try_into().unwrap()),
        (_, false) => u32::from_le_bytes(b[..4].try_into().unwrap()) as u64,
        (_, true) => u32::from_be_bytes(b[..4].try_into().unwrap()) as u64,
    }
}

/// Is `a` in a code section of the image?
pub fn is_code(obj: &Obj, a: u64) -> bool {
    obj.sections
        .iter()
        .any(|s| s.code && s.contents && a >= s.vma && a < s.vma + s.data.len() as u64)
}

/// The pointer-sized word at `a` in the image's contents.
pub fn read_word(obj: &Obj, a: u64) -> Option<u64> {
    let ptr = if obj.bits64 { 8 } else { 4 };
    // (Any word may be asked about: one near the top of the address
    // space mustn't wrap round into a section.)
    let end = a.checked_add(ptr)?;
    let s = obj
        .sections
        .iter()
        .find(|s| s.contents && a >= s.vma && end <= s.vma + s.data.len() as u64)?;
    Some(word(&s.data[(a - s.vma) as usize..], ptr, big_endian(obj)))
}

fn elf_relocs(obj: &Obj, file: &object::File, out: &mut Vec<Stored>) {
    let Some(relocs) = file.dynamic_relocations() else {
        return;
    };
    let machine = match file {
        object::File::Elf32(f) => {
            use object::read::elf::FileHeader;
            f.elf_header().e_machine(f.endian())
        }
        object::File::Elf64(f) => {
            use object::read::elf::FileHeader;
            f.elf_header().e_machine(f.endian())
        }
        _ => return,
    };
    // (relative, absolute to a symbol) relocation types.
    let (relative, absolute) = match machine {
        elf::EM_X86_64 => (elf::R_X86_64_RELATIVE, elf::R_X86_64_64),
        elf::EM_386 => (elf::R_386_RELATIVE, elf::R_386_32),
        elf::EM_AARCH64 => (elf::R_AARCH64_RELATIVE, elf::R_AARCH64_ABS64),
        elf::EM_ARM => (elf::R_ARM_RELATIVE, elf::R_ARM_ABS32),
        _ => return,
    };
    for (at, r) in relocs {
        let RelocationFlags::Elf { r_type } = r.flags() else {
            continue;
        };
        let addend = if r.has_implicit_addend() {
            read_word(obj, at).unwrap_or(0) as i64
        } else {
            r.addend()
        };
        let value = if r_type == relative {
            addend as u64
        } else if r_type == absolute {
            let RelocationTarget::Symbol(si) = r.target() else {
                continue;
            };
            match file.symbol_by_index(si) {
                Ok(s) if !s.is_undefined() => s.address().wrapping_add(addend as u64),
                _ => continue,
            }
        } else {
            continue;
        };
        out.push(Stored { at, value });
    }
}

fn pe_relocs<Pe: ImageNtHeaders>(obj: &Obj, p: &PeFile<Pe>, out: &mut Vec<Stored>) {
    let base = p.relative_address_base();
    let Ok(Some(mut blocks)) = p
        .data_directories()
        .relocation_blocks(p.data(), &p.section_table())
    else {
        return;
    };
    while let Ok(Some(block)) = blocks.next() {
        for r in block {
            if r.typ != pe::IMAGE_REL_BASED_DIR64 && r.typ != pe::IMAGE_REL_BASED_HIGHLOW {
                continue;
            }
            let at = base + r.virtual_address as u64;
            if let Some(value) = read_word(obj, at) {
                out.push(Stored { at, value });
            }
        }
    }
}

/// Data kept in a code section (older MSVC and Borland merge `.rdata`
/// into `.text`): the parts of code sections no function covers that the
/// code refers to as data (`mov eax, [ebx + 0x300036f8]`, `push offset
/// table`), as (start, end), sorted. `funcs` are the functions' (start,
/// size), sorted; `targets` the addresses instructions refer to, sorted.
pub fn code_islands(obj: &Obj, funcs: &[(u64, u64)], targets: &[u64]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_CODE_DATA_OFF") {
        return out;
    }
    for sec in obj.sections.iter().filter(|s| s.code && s.contents) {
        let (lo, hi) = (sec.vma, sec.vma + sec.data.len() as u64);
        let i = funcs.partition_point(|f| f.0 + f.1.max(1) <= lo);
        let mut p = lo;
        let mut gaps = Vec::new();
        for f in funcs[i..].iter().take_while(|f| f.0 < hi) {
            if f.0 > p {
                gaps.push((p, f.0));
            }
            p = p.max(f.0 + f.1.max(1));
        }
        if p < hi {
            gaps.push((p, hi));
        }
        for (a, b) in gaps {
            let k = targets.partition_point(|&t| t < a);
            if targets.get(k).is_some_and(|&t| t < b) {
                out.push((a, b));
            }
        }
    }
    out
}

/// The aligned words of `islands` (see `code_islands`) that are an
/// address in the image: the pointers of the tables kept there (a table of
/// records: a name's address, a number, a handler's address).
pub fn island_pointers(obj: &Obj, islands: &[(u64, u64)]) -> Vec<Stored> {
    let ptr = if obj.bits64 { 8 } else { 4 };
    let mut out = Vec::new();
    for &(a, b) in islands {
        let mut p = a.div_ceil(ptr) * ptr;
        while p + ptr <= b {
            if let Some(v) = read_word(obj, p)
                && v >= 0x10000
                && obj
                    .sections
                    .iter()
                    .any(|s| s.alloc && s.size > 0 && v >= s.vma && v < s.vma + s.size)
            {
                out.push(Stored { at: p, value: v });
            }
            p += ptr;
        }
    }
    out
}

/// The text at `a` in an island (see `code_islands`) a pointer there
/// points to: printable ASCII up to a NUL, at least 2 characters, or 1
/// after a NUL (the short names of a table: `X`, `RO`, `CMD`, `USER`).
pub fn island_text(obj: &Obj, islands: &[(u64, u64)], a: u64) -> Option<String> {
    let k = islands.partition_point(|x| x.1 <= a);
    let &(_, end) = islands.get(k).filter(|x| x.0 <= a)?;
    let s = obj
        .sections
        .iter()
        .find(|s| s.code && s.contents && a >= s.vma && a < s.vma + s.data.len() as u64)?;
    let d = &s.data[(a - s.vma) as usize..];
    let n = d.iter().take(256).position(|&c| c == 0)?;
    // (One character where a NUL is before it: a name of its own, `X`.)
    let after_nul = a > s.vma && s.data[(a - s.vma - 1) as usize] == 0;
    (n >= if after_nul { 1 } else { 2 }
        && a + n as u64 <= end
        && d[..n].iter().all(|&c| (0x20..0x7f).contains(&c)))
    .then(|| String::from_utf8_lossy(&d[..n]).into_owned())
}
