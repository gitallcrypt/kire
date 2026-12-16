//! A binary's data, raw and parsed: each section split into rows (a
//! pointer, an import slot, a string, an entry of a table the format
//! defines, raw bytes, a run of zeros), with the names that start there
//! and the code and data that refer to it. Used by the project viewer,
//! its API, MCP and `db PROJECT data`.

use std::collections::{BTreeMap, HashMap};

use object::{Object, ObjectSection};

use crate::model::Obj;

/// What the project (or the binary's own symbols) knows by name.
#[derive(Default)]
pub struct Known {
    /// Named data: (address, size, name), sorted.
    pub data: Vec<(u64, u64, String)>,
    /// Functions: (address, size, name), sorted.
    pub functions: Vec<(u64, u64, String)>,
    /// Strings: (address, bytes, text, encoding).
    pub strings: Vec<(u64, u64, String, String)>,
    /// Vtables: (address the objects point to, class).
    pub vtables: Vec<(u64, String)>,
}

impl Known {
    pub fn sort(&mut self) {
        self.data.sort();
        self.functions.sort();
        self.strings.sort_by_key(|s| s.0);
        self.vtables.sort();
    }

    /// The function an address is in: (start, name).
    pub fn function_at(&self, a: u64) -> Option<(u64, &str)> {
        let i = self.functions.partition_point(|f| f.0 <= a);
        let f = &self.functions[i.checked_sub(1)?];
        (a < f.0 + f.1.max(1)).then_some((f.0, f.2.as_str()))
    }

    /// The named data an address is in: (start, name).
    pub fn data_at(&self, a: u64) -> Option<(u64, &str)> {
        let i = self.data.partition_point(|d| d.0 <= a);
        let d = &self.data[i.checked_sub(1)?];
        (a < d.0 + d.1.max(1)).then_some((d.0, d.2.as_str()))
    }

    fn string_at(&self, a: u64) -> Option<&(u64, u64, String, String)> {
        let i = self.strings.partition_point(|s| s.0 < a);
        self.strings.get(i).filter(|s| s.0 == a)
    }

    /// `name`, `name+0x10`, or None.
    pub fn label(&self, a: u64) -> Option<String> {
        let plus = |start: u64, n: &str| {
            if a == start {
                n.to_string()
            } else {
                format!("{n}+0x{:x}", a - start)
            }
        };
        if let Some((s, n)) = self.function_at(a) {
            return Some(plus(s, n));
        }
        if let Some((s, n)) = self.data_at(a) {
            return Some(plus(s, n));
        }
        self.vtables
            .iter()
            .find(|v| v.0 == a)
            .map(|v| format!("vtable for {}", v.1))
    }
}

/// An entry of a table the format defines (`.pdata`, `.dynamic`): its
/// size and what it says, and the addresses it names.
#[derive(Clone, Debug)]
struct Entry {
    size: u64,
    kind: &'static str,
    text: String,
    targets: Vec<u64>,
}

/// What is worked out from the binary once: its pointers, references,
/// import slots, and the tables the format defines.
pub struct Index {
    ptr: u64,
    pointers: BTreeMap<u64, u64>,
    /// (target, from, kind), sorted by target.
    refs: Vec<(u64, u64, &'static str)>,
    imports: HashMap<u64, String>,
    entries: BTreeMap<u64, Entry>,
    /// Names of areas the format defines (`import directory`), by start.
    areas: BTreeMap<u64, Vec<String>>,
    /// Structures found in the data (RTTI): start -> (size, name).
    named: BTreeMap<u64, (u64, String)>,
}

impl Index {
    pub fn new(obj: &Obj) -> Index {
        let ptr = if obj.bits64 { 8 } else { 4 };
        let (stored, found) = crate::pointers::stored(obj);
        let mut pointers: BTreeMap<u64, u64> =
            stored.into_iter().map(|p| (p.at, p.value)).collect();
        // (Without relocations, tables in code sections too: a hex dump
        // otherwise.)
        if matches!(found, crate::pointers::Found::Scan) {
            for p in crate::pointers::code_tables(obj) {
                pointers.entry(p.at).or_insert(p.value);
            }
        }
        let mut refs: Vec<(u64, u64, &'static str)> = crate::strings::xrefs::collect(obj)
            .into_iter()
            .map(|r| (r.target, r.from, r.kind.name()))
            .collect();
        refs.sort();
        refs.dedup_by_key(|r| (r.0, r.1));
        let mut imports: HashMap<u64, String> = crate::functions::import_slots(obj)
            .into_iter()
            .map(|(a, imp)| {
                let n = match imp.library {
                    Some(l) => format!("{l}!{}", imp.name),
                    None => imp.name,
                };
                (a, n)
            })
            .collect();
        if obj.is_elf() {
            // GOT entries (not every relocation against a symbol: a
            // type_info's pointer to the runtime's class is one too).
            let got = |a: u64| {
                obj.sections
                    .iter()
                    .any(|s| s.name.starts_with(".got") && s.contains(a))
            };
            for (a, n) in crate::symbols::got_info(obj).plt_names {
                if !n.starts_with("*ABS*") && got(a) {
                    imports.entry(a).or_insert(n);
                }
            }
        }
        let mut ix = Index {
            ptr,
            pointers,
            refs,
            imports,
            entries: BTreeMap::new(),
            areas: BTreeMap::new(),
            named: BTreeMap::new(),
        };
        ix.pe_tables(obj);
        ix.elf_dynamic(obj);
        ix.elf_tables(obj);
        ix.pe_imports_exports(obj);
        for st in crate::types::rtti::structures(obj) {
            ix.named.insert(st.at, (st.size, st.label.clone()));
            ix.area(st.at, st.label);
            ix.entries.insert(
                st.at,
                Entry {
                    size: st.size,
                    kind: "RTTI",
                    text: st.text,
                    targets: st.targets,
                },
            );
        }
        ix
    }

    /// The structure an address is in: `name`, `name+0x8`.
    fn named_at(&self, a: u64) -> Option<String> {
        let (&s, (size, n)) = self.named.range(..=a).next_back()?;
        (a < s + size.max(&1)).then(|| {
            if a == s {
                n.clone()
            } else {
                format!("{n}+0x{:x}", a - s)
            }
        })
    }

    /// What to call the place a reference comes from.
    pub fn label(&self, known: &Known, a: u64) -> Option<String> {
        known.label(a).or_else(|| self.named_at(a))
    }

    fn area(&mut self, a: u64, what: String) {
        self.areas.entry(a).or_default().push(what);
    }

    /// PE: the data directories, and the exception directory's entries.
    fn pe_tables(&mut self, obj: &Obj) {
        let Some(file) = obj.file.as_ref() else {
            return;
        };
        let dirs: Vec<(u32, u32)> = match file {
            object::File::Pe32(p) => p
                .data_directories()
                .iter()
                .map(|d| {
                    (
                        d.virtual_address.get(object::LittleEndian),
                        d.size.get(object::LittleEndian),
                    )
                })
                .collect(),
            object::File::Pe64(p) => p
                .data_directories()
                .iter()
                .map(|d| {
                    (
                        d.virtual_address.get(object::LittleEndian),
                        d.size.get(object::LittleEndian),
                    )
                })
                .collect(),
            _ => return,
        };
        const NAMES: [&str; 16] = [
            "export directory",
            "import directory",
            "resource directory",
            "exception directory (function table)",
            "certificate table",
            "base relocation table",
            "debug directory",
            "architecture",
            "global pointer",
            "TLS directory",
            "load configuration",
            "bound import directory",
            "import address table (IAT)",
            "delay import directory",
            "CLR (.NET) header",
            "reserved",
        ];
        let base = file.relative_address_base();
        for (i, &(rva, size)) in dirs.iter().enumerate() {
            if rva == 0 || size == 0 || i == 4 {
                continue;
            }
            let at = base + rva as u64;
            self.area(
                at,
                format!("{} ({size} bytes)", NAMES.get(i).unwrap_or(&"?")),
            );
            // The debug directory: what each entry is (the CodeView one
            // names the PDB).
            if i == 6 {
                for k in 0..(size as u64 / 28).min(64) {
                    let e = at + 28 * k;
                    let Some(b) = read(obj, e, 28) else { break };
                    let w = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64;
                    let (ty, len, addr) = (w(12), w(16), w(20));
                    let what = match ty {
                        1 => "COFF",
                        2 => "CodeView (the PDB)",
                        4 => "FPO",
                        9 => "Borland",
                        12 => "VC feature counts",
                        13 => "POGO (profile-guided optimization)",
                        14 => "ILTCG",
                        16 => "reproducible build (hash)",
                        20 => "extended DLL characteristics",
                        _ => "",
                    };
                    let what = if what.is_empty() {
                        format!("type {ty}")
                    } else {
                        what.to_string()
                    };
                    let target = if addr != 0 { base + addr } else { 0 };
                    self.entry(
                        e,
                        28,
                        "debug directory entry",
                        format!("{what}, {len} bytes"),
                        if target != 0 {
                            vec![target]
                        } else {
                            Vec::new()
                        },
                    );
                    // CodeView: `RSDS`, the GUID, the age, the PDB's path.
                    if ty == 2
                        && target != 0
                        && let Some(cv) = read(obj, target, len as usize)
                        && cv.len() > 24
                        && &cv[..4] == b"RSDS"
                    {
                        let g = &cv[4..20];
                        let guid = format!(
                            "{:08X}-{:04X}-{:04X}-{}-{}",
                            u32::from_le_bytes(g[0..4].try_into().unwrap()),
                            u16::from_le_bytes(g[4..6].try_into().unwrap()),
                            u16::from_le_bytes(g[6..8].try_into().unwrap()),
                            g[8..10]
                                .iter()
                                .map(|x| format!("{x:02X}"))
                                .collect::<String>(),
                            g[10..16]
                                .iter()
                                .map(|x| format!("{x:02X}"))
                                .collect::<String>()
                        );
                        let age = u32::from_le_bytes(cv[20..24].try_into().unwrap());
                        let path = String::from_utf8_lossy(
                            cv[24..].split(|&c| c == 0).next().unwrap_or(&[]),
                        )
                        .into_owned();
                        self.entry(
                            target,
                            len,
                            "CodeView record",
                            format!("PDB \"{path}\", GUID {guid}, age {age}"),
                            Vec::new(),
                        );
                    }
                }
            }
            // The function table: one entry per function.
            if i == 3 {
                let width = match obj.arch {
                    crate::model::Arch::X86_64 => 12,
                    crate::model::Arch::Aarch64 => 8,
                    _ => continue,
                };
                let Some(bytes) = read(obj, at, size as usize) else {
                    continue;
                };
                let w =
                    |b: &[u8], k: usize| u32::from_le_bytes(b[k..k + 4].try_into().unwrap()) as u64;
                let mut unwind_infos: Vec<u64> = Vec::new();
                for (n, e) in bytes.chunks_exact(width).enumerate() {
                    let begin = base + w(e, 0);
                    let (text, targets) = if width == 12 {
                        let (end, unwind) = (base + w(e, 4), w(e, 8));
                        if unwind & 1 == 0 {
                            unwind_infos.push(base + unwind);
                        }
                        let u = if unwind & 1 != 0 {
                            format!("chained to the entry at 0x{:x}", base + (unwind & !1))
                        } else {
                            format!("unwind info at 0x{:x}", base + unwind)
                        };
                        (
                            format!("function 0x{begin:x}..0x{end:x}, {u}"),
                            vec![begin, base + (unwind & !1)],
                        )
                    } else {
                        let x = w(e, 4);
                        // ARM64: packed unwind data (flag bits) or an
                        // address.
                        if x & 3 != 0 {
                            (
                                format!("function 0x{begin:x}, packed unwind data 0x{x:08x}"),
                                vec![begin],
                            )
                        } else {
                            (
                                format!("function 0x{begin:x}, unwind info at 0x{:x}", base + x),
                                vec![begin, base + x],
                            )
                        }
                    };
                    self.entries.insert(
                        at + (n * width) as u64,
                        Entry {
                            size: width as u64,
                            kind: "function table entry",
                            text,
                            targets,
                        },
                    );
                }
                // x64 unwind info: the prolog's size, its unwind codes, the
                // frame register, the handler, or the entry it chains to.
                unwind_infos.sort_unstable();
                unwind_infos.dedup();
                for u in unwind_infos {
                    let Some(h) = read(obj, u, 4) else { continue };
                    let (flags, prolog, count, frame) = (h[0] >> 3, h[1], h[2] as u64, h[3]);
                    let codes = 4 + 2 * ((count + 1) & !1);
                    let mut text = format!(
                        "prolog {prolog} bytes, {count} unwind {}",
                        if count == 1 { "code" } else { "codes" }
                    );
                    if frame & 15 != 0 {
                        const REGS: [&str; 16] = [
                            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9",
                            "r10", "r11", "r12", "r13", "r14", "r15",
                        ];
                        text.push_str(&format!(
                            ", frame register {} (rsp+{})",
                            REGS[(frame & 15) as usize],
                            (frame >> 4) as u32 * 16
                        ));
                    }
                    let mut size = codes;
                    let mut targets = Vec::new();
                    if flags & 4 != 0 {
                        // Chained: the entry it continues.
                        if let Some(c) = read(obj, u + codes, 12) {
                            let f = base + u32::from_le_bytes(c[0..4].try_into().unwrap()) as u64;
                            text.push_str(&format!(", continues the unwind info of 0x{f:x}"));
                            targets.push(f);
                        }
                        size += 12;
                    } else if flags & 3 != 0 {
                        if let Some(c) = read(obj, u + codes, 4) {
                            let f = base + u32::from_le_bytes(c.try_into().unwrap()) as u64;
                            let what = match flags & 3 {
                                1 => "exception handler",
                                2 => "termination handler",
                                _ => "exception and termination handler",
                            };
                            text.push_str(&format!(", {what} 0x{f:x} (its data follows)"));
                            targets.push(f);
                        }
                        size += 4;
                    }
                    self.entries.entry(u).or_insert(Entry {
                        size,
                        kind: "unwind info",
                        text,
                        targets,
                    });
                }
            }
            // Base relocation table: each block header (page RVA + size + entry count).
            if i == 5 {
                let mut off = 0u64;
                let mut blocks = 0usize;
                while off + 8 <= size as u64 && blocks < 512 {
                    let Some(b) = read(obj, at + off, 8) else { break };
                    let page_rva = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
                    let block_sz = u32::from_le_bytes(b[4..8].try_into().unwrap()) as u64;
                    if block_sz < 8 || off + block_sz > size as u64 {
                        break;
                    }
                    let count = (block_sz - 8) / 2;
                    let page_va = base + page_rva;
                    self.entry(
                        at + off,
                        block_sz,
                        "relocation block",
                        format!("page 0x{page_va:x} (RVA 0x{page_rva:x}), {count} entries"),
                        vec![page_va],
                    );
                    off += block_sz;
                    blocks += 1;
                }
            }
            // TLS directory (`IMAGE_TLS_DIRECTORY32` / `64`) and its callback pointers.
            if i == 9 {
                let p = if obj.bits64 { 8usize } else { 4usize };
                let dir_sz = 4 * p + 8;
                if let Some(b) = read(obj, at, dir_sz) {
                    let rd = |o: usize| -> u64 {
                        if p == 8 {
                            u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
                        } else {
                            u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64
                        }
                    };
                    let raw_start = rd(0);
                    let raw_end = rd(p);
                    let idx_va = rd(2 * p);
                    let cbs_va = rd(3 * p);
                    let mut targets = Vec::new();
                    for v in [raw_start, idx_va, cbs_va] {
                        if v != 0 {
                            targets.push(v);
                        }
                    }
                    self.entry(
                        at,
                        dir_sz as u64,
                        "TLS directory",
                        format!(
                            "raw 0x{raw_start:x}..0x{raw_end:x}, index 0x{idx_va:x}, callbacks 0x{cbs_va:x}"
                        ),
                        targets,
                    );
                    if cbs_va != 0 {
                        self.area(cbs_va, "TLS callbacks".into());
                        for k in 0..64u64 {
                            let slot = cbs_va + k * p as u64;
                            let Some(cb_bytes) = read(obj, slot, p) else { break };
                            let cb = if p == 8 {
                                u64::from_le_bytes(cb_bytes[..8].try_into().unwrap())
                            } else {
                                u32::from_le_bytes(cb_bytes[..4].try_into().unwrap()) as u64
                            };
                            if cb == 0 {
                                break;
                            }
                            self.entry(
                                slot,
                                p as u64,
                                "TLS callback",
                                format!("callback[{k}] -> 0x{cb:x}"),
                                vec![cb],
                            );
                        }
                    }
                }
            }
            // Load configuration directory (`IMAGE_LOAD_CONFIG_DIRECTORY32` / `64`, SecurityCookie & CFG).
            if i == 10 {
                let p = if obj.bits64 { 8usize } else { 4usize };
                let read_sz = (size as usize).min(256);
                if read_sz >= 72
                    && let Some(b) = read(obj, at, read_sz)
                {
                    let rd = |o: usize| -> Option<u64> {
                        if o + p > b.len() {
                            return None;
                        }
                        Some(if p == 8 {
                            u64::from_le_bytes(b[o..o + 8].try_into().ok()?)
                        } else {
                            u32::from_le_bytes(b[o..o + 4].try_into().ok()?) as u64
                        })
                    };
                    let struct_sz = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
                    let cookie = rd(if p == 8 { 0x58 } else { 0x3c }).unwrap_or(0);
                    let cfg_check = rd(if p == 8 { 0x70 } else { 0x48 }).unwrap_or(0);
                    let cfg_dispatch = rd(if p == 8 { 0x78 } else { 0x4c }).unwrap_or(0);
                    let cfg_table = rd(if p == 8 { 0x80 } else { 0x50 }).unwrap_or(0);
                    let cfg_count = rd(if p == 8 { 0x88 } else { 0x54 }).unwrap_or(0);
                    let mut parts = vec![format!("size {struct_sz}")];
                    let mut targets = Vec::new();
                    if cookie != 0 {
                        parts.push(format!("cookie 0x{cookie:x}"));
                        targets.push(cookie);
                    }
                    if cfg_check != 0 {
                        parts.push(format!("CFG check 0x{cfg_check:x}"));
                        targets.push(cfg_check);
                    }
                    if cfg_dispatch != 0 {
                        parts.push(format!("CFG dispatch 0x{cfg_dispatch:x}"));
                        targets.push(cfg_dispatch);
                    }
                    if cfg_table != 0 {
                        parts.push(format!("CFG table 0x{cfg_table:x} ({cfg_count} fns)"));
                        targets.push(cfg_table);
                        self.area(cfg_table, format!("CFG function table ({cfg_count} entries)"));
                    }
                    self.entry(
                        at,
                        struct_sz.clamp(72, size as u64),
                        "load config",
                        parts.join(", "),
                        targets,
                    );
                }
            }
            // Delay import directory (`ImgDelayDescr`, 32 bytes each).
            if i == 13 {
                for k in 0..(size as u64 / 32).min(256) {
                    let e = at + 32 * k;
                    let Some(b) = read(obj, e, 32) else { break };
                    let w = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64;
                    let attrs = w(0);
                    let dll_rva = w(4);
                    let iat_rva = w(12);
                    let int_rva = w(16);
                    if dll_rva == 0 && iat_rva == 0 && int_rva == 0 {
                        break;
                    }
                    let is_rva = (attrs & 1) != 0;
                    let to_va = |v: u64| if v == 0 { 0 } else if is_rva { base + v } else { v };
                    let dll_va = to_va(dll_rva);
                    let iat_va = to_va(iat_rva);
                    let int_va = to_va(int_rva);
                    let dll_name = read(obj, dll_va, 128)
                        .and_then(|s| {
                            let end = s.iter().position(|&c| c == 0)?;
                            Some(String::from_utf8_lossy(&s[..end]).into_owned())
                        })
                        .unwrap_or_else(|| format!("0x{dll_va:x}"));
                    let mut targets = Vec::new();
                    for v in [dll_va, iat_va, int_va] {
                        if v != 0 {
                            targets.push(v);
                        }
                    }
                    self.entry(
                        e,
                        32,
                        "delay import",
                        format!("{dll_name}, IAT 0x{iat_va:x}, INT 0x{int_va:x}"),
                        targets,
                    );
                }
            }
        }
    }

    fn entry(&mut self, at: u64, size: u64, kind: &'static str, text: String, targets: Vec<u64>) {
        self.entries.insert(
            at,
            Entry {
                size,
                kind,
                text,
                targets,
            },
        );
    }

    /// ELF: the symbol tables that are loaded (`.dynsym`) and the
    /// relocation tables (`.rela.dyn`, `.rela.plt`, `.rel.*`).
    fn elf_tables(&mut self, obj: &Obj) {
        let Some(file) = obj.file.as_ref() else {
            return;
        };
        if !obj.is_elf() {
            return;
        }
        let b64 = obj.bits64;
        let cstr = |d: &[u8], off: u64| -> String {
            d.get(off as usize..)
                .and_then(|r| r.iter().position(|&c| c == 0).map(|e| &r[..e]))
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        };
        let u = |b: &[u8], k: usize, n: usize| -> u64 {
            let mut x = [0u8; 8];
            x[..n].copy_from_slice(&b[k..k + n]);
            u64::from_le_bytes(x)
        };
        const TYPES: [&str; 7] = [
            "NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE", "COMMON", "TLS",
        ];
        const BINDS: [&str; 3] = ["LOCAL", "GLOBAL", "WEAK"];
        // Symbol names by index (for the relocations).
        let mut dynsym: Vec<String> = Vec::new();
        for (name, strtab) in [(".dynsym", ".dynstr"), (".symtab", ".strtab")] {
            let Some(s) = obj
                .sections
                .iter()
                .find(|s| s.name == name && s.alloc && s.contents)
            else {
                continue;
            };
            let strs = file
                .section_by_name(strtab)
                .and_then(|x| x.data().ok())
                .unwrap_or(&[]);
            let w = if b64 { 24 } else { 16 };
            for (i, e) in s.data.chunks_exact(w).enumerate() {
                let (nm, info, value, size) = if b64 {
                    (u(e, 0, 4), e[4], u(e, 8, 8), u(e, 16, 8))
                } else {
                    (u(e, 0, 4), e[12], u(e, 4, 4), u(e, 8, 4))
                };
                let n = cstr(strs, nm);
                if name == ".dynsym" {
                    dynsym.push(n.clone());
                }
                let what = format!(
                    "{} {} {}, value 0x{value:x}, size {size}",
                    BINDS.get((info >> 4) as usize).unwrap_or(&"?"),
                    TYPES.get((info & 15) as usize).unwrap_or(&"?"),
                    if n.is_empty() {
                        "(no name)".to_string()
                    } else {
                        crate::symbols::demangle(&n)
                    },
                );
                let targets = if value != 0 { vec![value] } else { Vec::new() };
                self.entry(
                    s.vma + (i * w) as u64,
                    w as u64,
                    "symbol entry",
                    what,
                    targets,
                );
            }
        }
        for s in obj.sections.iter().filter(|s| {
            s.alloc && s.contents && (s.name.starts_with(".rela.") || s.name.starts_with(".rel."))
        }) {
            let rela = s.name.starts_with(".rela.");
            let w = match (b64, rela) {
                (true, true) => 24,
                (true, false) => 16,
                (false, true) => 12,
                (false, false) => 8,
            };
            for (i, e) in s.data.chunks_exact(w).enumerate() {
                let (off, info, addend) = if b64 {
                    (
                        u(e, 0, 8),
                        u(e, 8, 8),
                        if rela { u(e, 16, 8) as i64 } else { 0 },
                    )
                } else {
                    (
                        u(e, 0, 4),
                        u(e, 4, 4),
                        if rela {
                            u(e, 8, 4) as u32 as i32 as i64
                        } else {
                            0
                        },
                    )
                };
                let (sym, ty) = if b64 {
                    (info >> 32, info & 0xffff_ffff)
                } else {
                    (info >> 8, info & 0xff)
                };
                let ty = crate::relocs::reloc_type_name(
                    file,
                    object::RelocationFlags::Elf {
                        r_type: object::elf::RelocationType(ty as u32),
                    },
                );
                let sym = if sym == 0 {
                    String::new()
                } else {
                    format!(
                        " {}",
                        dynsym
                            .get(sym as usize)
                            .cloned()
                            .unwrap_or_else(|| format!("symbol {sym}"))
                    )
                };
                let add = if rela && addend != 0 {
                    format!(
                        " {}0x{:x}",
                        if addend < 0 { "-" } else { "+" },
                        addend.unsigned_abs()
                    )
                } else {
                    String::new()
                };
                self.entry(
                    s.vma + (i * w) as u64,
                    w as u64,
                    "relocation",
                    format!("{ty} at 0x{off:x}:{sym}{add}"),
                    vec![off],
                );
            }
        }
    }

    /// PE: the import descriptors, their name tables and hint/name
    /// entries; the export directory and its tables.
    fn pe_imports_exports(&mut self, obj: &Obj) {
        let Some(file) = obj.file.as_ref() else {
            return;
        };
        let (imp, exp) = match file {
            object::File::Pe32(p) => (
                p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT),
                p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXPORT),
            ),
            object::File::Pe64(p) => (
                p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT),
                p.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXPORT),
            ),
            _ => return,
        };
        let le = object::LittleEndian;
        let (imp, exp) = (
            imp.map(|d| (d.virtual_address.get(le), d.size.get(le))),
            exp.map(|d| (d.virtual_address.get(le), d.size.get(le))),
        );
        let base = file.relative_address_base();
        let ptr = self.ptr;
        let u32at =
            |a: u64| read(obj, a, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64);
        let u16at =
            |a: u64| read(obj, a, 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()) as u64);
        let ptrat = |a: u64| {
            read(obj, a, ptr as usize).map(|b| {
                let mut x = [0u8; 8];
                x[..b.len()].copy_from_slice(b);
                u64::from_le_bytes(x)
            })
        };
        let cstr = |a: u64| -> String {
            let s = obj
                .sections
                .iter()
                .find(|s| s.contents && s.alloc && s.contains(a));
            s.and_then(|s| {
                let r = s.data.get((a - s.vma) as usize..)?;
                let e = r.iter().take(512).position(|&c| c == 0)?;
                Some(String::from_utf8_lossy(&r[..e]).into_owned())
            })
            .unwrap_or_default()
        };
        if let Some((rva, _)) = imp.filter(|d| d.0 != 0) {
            let mut d = base + rva as u64;
            for _ in 0..4096 {
                let (Some(int), Some(name), Some(iat)) = (u32at(d), u32at(d + 12), u32at(d + 16))
                else {
                    break;
                };
                if int == 0 && name == 0 && iat == 0 {
                    self.entry(
                        d,
                        20,
                        "import descriptor",
                        "the end of the import descriptors".into(),
                        Vec::new(),
                    );
                    break;
                }
                let dll = cstr(base + name);
                let names = if int != 0 { int } else { iat };
                self.entry(
                    d,
                    20,
                    "import descriptor",
                    format!(
                        "imports from {dll}: names at 0x{:x}, slots (IAT) at 0x{:x}",
                        base + names,
                        base + iat
                    ),
                    vec![base + name, base + names, base + iat],
                );
                // The names (import lookup table): one per slot.
                if int != 0 {
                    let mut e = base + int;
                    for _ in 0..65536 {
                        let Some(v) = ptrat(e) else { break };
                        if v == 0 {
                            self.entry(
                                e,
                                ptr,
                                "import name entry",
                                format!("the end of {dll}'s imports"),
                                Vec::new(),
                            );
                            break;
                        }
                        let by_ordinal = v >> (ptr * 8 - 1) & 1 == 1;
                        if by_ordinal {
                            self.entry(
                                e,
                                ptr,
                                "import name entry",
                                format!("{dll} by ordinal {}", v & 0xffff),
                                Vec::new(),
                            );
                        } else {
                            let hn = base + (v & 0x7fff_ffff);
                            let n = cstr(hn + 2);
                            let hint = u16at(hn).unwrap_or(0);
                            self.entry(e, ptr, "import name entry", format!("{dll}!{n}"), vec![hn]);
                            let len = (2 + n.len() as u64 + 1 + 1) & !1;
                            self.entries.entry(hn).or_insert(Entry {
                                size: len,
                                kind: "hint/name",
                                text: format!("hint {hint}, \"{n}\""),
                                targets: Vec::new(),
                            });
                        }
                        e += ptr;
                    }
                }
                d += 20;
            }
        }
        if let Some((rva, _)) = exp.filter(|d| d.0 != 0) {
            let d = base + rva as u64;
            let (
                Some(name),
                Some(obase),
                Some(nfun),
                Some(nnames),
                Some(eat),
                Some(enpt),
                Some(eot),
            ) = (
                u32at(d + 12),
                u32at(d + 16),
                u32at(d + 20),
                u32at(d + 24),
                u32at(d + 28),
                u32at(d + 32),
                u32at(d + 36),
            )
            else {
                return;
            };
            let dll = cstr(base + name);
            self.entry(
                d,
                40,
                "export directory",
                format!(
                    "exports of {dll}: {nfun} functions, {nnames} names, ordinals from {obase}"
                ),
                vec![base + name, base + eat, base + enpt, base + eot],
            );
            let (nfun, nnames) = (nfun.min(65536), nnames.min(65536));
            // Names, by the function they name.
            let mut name_of: HashMap<u64, String> = HashMap::new();
            for i in 0..nnames {
                let (Some(np), Some(ord)) = (u32at(base + enpt + 4 * i), u16at(base + eot + 2 * i))
                else {
                    break;
                };
                let n = cstr(base + np);
                self.entry(
                    base + enpt + 4 * i,
                    4,
                    "export name",
                    format!("\"{n}\""),
                    vec![base + np],
                );
                self.entry(
                    base + eot + 2 * i,
                    2,
                    "export ordinal",
                    format!("{n}: entry {ord} (ordinal {})", ord + obase),
                    Vec::new(),
                );
                name_of.insert(ord, n);
            }
            for i in 0..nfun {
                let Some(f) = u32at(base + eat + 4 * i) else {
                    break;
                };
                let n = name_of.get(&i).map(|n| format!(" {n}")).unwrap_or_default();
                self.entry(
                    base + eat + 4 * i,
                    4,
                    "export address",
                    format!("ordinal {}{n}", i + obase),
                    if f != 0 { vec![base + f] } else { Vec::new() },
                );
            }
        }
    }

    /// ELF: the entries of `.dynamic`.
    fn elf_dynamic(&mut self, obj: &Obj) {
        let Some(s) = obj
            .sections
            .iter()
            .find(|s| s.name == ".dynamic" && s.contents)
        else {
            return;
        };
        let w = self.ptr as usize;
        let rd = |b: &[u8]| -> u64 {
            if w == 8 {
                u64::from_le_bytes(b[..8].try_into().unwrap())
            } else {
                u32::from_le_bytes(b[..4].try_into().unwrap()) as u64
            }
        };
        let strtab = obj
            .file
            .as_ref()
            .and_then(|f| f.section_by_name(".dynstr"))
            .and_then(|s| s.data().ok());
        let name_at = |off: u64| -> Option<String> {
            let d = strtab?;
            let rest = d.get(off as usize..)?;
            let end = rest.iter().position(|&c| c == 0)?;
            Some(String::from_utf8_lossy(&rest[..end]).into_owned())
        };
        for (n, e) in s.data.chunks_exact(2 * w).enumerate() {
            let (tag, val) = (rd(e), rd(&e[w..]));
            let (name, kind) = dynamic_tag(tag);
            let text = match kind {
                DynVal::Str => match name_at(val) {
                    Some(t) => format!("{name} \"{t}\""),
                    None => format!("{name} 0x{val:x}"),
                },
                DynVal::Addr => format!("{name} 0x{val:x}"),
                DynVal::Num => format!("{name} {val}"),
            };
            let targets = if kind == DynVal::Addr {
                vec![val]
            } else {
                Vec::new()
            };
            self.entries.insert(
                s.vma + (n * 2 * w) as u64,
                Entry {
                    size: 2 * w as u64,
                    kind: "dynamic entry",
                    text,
                    targets,
                },
            );
            if tag == 0 {
                break;
            }
        }
        // `.gnu.hash` header.
        if let Some(gh) = obj
            .sections
            .iter()
            .find(|s| s.name == ".gnu.hash" && s.alloc && s.contents && s.data.len() >= 16)
        {
            let nbuckets = u32::from_le_bytes(gh.data[0..4].try_into().unwrap());
            let symoffset = u32::from_le_bytes(gh.data[4..8].try_into().unwrap());
            let bloom_size = u32::from_le_bytes(gh.data[8..12].try_into().unwrap());
            let bloom_shift = u32::from_le_bytes(gh.data[12..16].try_into().unwrap());
            self.entry(
                gh.vma,
                16,
                "gnu.hash header",
                format!(
                    "{nbuckets} buckets, symoffset {symoffset}, bloom {bloom_size} (shift {bloom_shift})"
                ),
                Vec::new(),
            );
        }
        // `.eh_frame_hdr` header.
        if let Some(eh) = obj
            .sections
            .iter()
            .find(|s| s.name == ".eh_frame_hdr" && s.alloc && s.contents && s.data.len() >= 4)
        {
            self.entry(
                eh.vma,
                4,
                "eh_frame_hdr",
                format!(
                    "version {}, eh_frame_ptr enc 0x{:02x}, fde_count enc 0x{:02x}, table enc 0x{:02x}",
                    eh.data[0], eh.data[1], eh.data[2], eh.data[3]
                ),
                Vec::new(),
            );
        }
        // `.gnu.version_r` (`ElfW(Verneed)` entries).
        if let Some(vr) = obj
            .sections
            .iter()
            .find(|s| s.name == ".gnu.version_r" && s.alloc && s.contents && s.data.len() >= 16)
        {
            let mut off = 0usize;
            for _ in 0..128 {
                if off + 16 > vr.data.len() {
                    break;
                }
                let cnt = u16::from_le_bytes(vr.data[off + 2..off + 4].try_into().unwrap());
                let file_off = u32::from_le_bytes(vr.data[off + 4..off + 8].try_into().unwrap()) as u64;
                let next = u32::from_le_bytes(vr.data[off + 12..off + 16].try_into().unwrap()) as usize;
                let lib = name_at(file_off).unwrap_or_else(|| format!("str+0x{file_off:x}"));
                self.entry(
                    vr.vma + off as u64,
                    16,
                    "version needed",
                    format!("{lib} ({cnt} version(s))"),
                    Vec::new(),
                );
                if next == 0 {
                    break;
                }
                off = off.saturating_add(next);
            }
        }
    }

    /// The references to `[a, a + n)`.
    /// The first address after `a` that something refers to.
    pub fn next_referred(&self, a: u64) -> Option<u64> {
        let i = self.refs.partition_point(|r| r.0 <= a);
        self.refs.get(i).map(|r| r.0)
    }

    pub fn refs_to(&self, a: u64, n: u64) -> Vec<(u64, u64, &'static str)> {
        let i = self.refs.partition_point(|r| r.0 < a);
        self.refs[i..]
            .iter()
            .take_while(|r| r.0 < a + n.max(1))
            .copied()
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum DynVal {
    Str,
    Addr,
    Num,
}

fn dynamic_tag(t: u64) -> (String, DynVal) {
    use DynVal::*;
    let (n, k) = match t {
        0 => ("DT_NULL", Num),
        1 => ("DT_NEEDED", Str),
        2 => ("DT_PLTRELSZ", Num),
        3 => ("DT_PLTGOT", Addr),
        4 => ("DT_HASH", Addr),
        5 => ("DT_STRTAB", Addr),
        6 => ("DT_SYMTAB", Addr),
        7 => ("DT_RELA", Addr),
        8 => ("DT_RELASZ", Num),
        9 => ("DT_RELAENT", Num),
        10 => ("DT_STRSZ", Num),
        11 => ("DT_SYMENT", Num),
        12 => ("DT_INIT", Addr),
        13 => ("DT_FINI", Addr),
        14 => ("DT_SONAME", Str),
        15 => ("DT_RPATH", Str),
        16 => ("DT_SYMBOLIC", Num),
        17 => ("DT_REL", Addr),
        18 => ("DT_RELSZ", Num),
        19 => ("DT_RELENT", Num),
        20 => ("DT_PLTREL", Num),
        21 => ("DT_DEBUG", Num),
        22 => ("DT_TEXTREL", Num),
        23 => ("DT_JMPREL", Addr),
        24 => ("DT_BIND_NOW", Num),
        25 => ("DT_INIT_ARRAY", Addr),
        26 => ("DT_FINI_ARRAY", Addr),
        27 => ("DT_INIT_ARRAYSZ", Num),
        28 => ("DT_FINI_ARRAYSZ", Num),
        29 => ("DT_RUNPATH", Str),
        30 => ("DT_FLAGS", Num),
        32 => ("DT_PREINIT_ARRAY", Addr),
        33 => ("DT_PREINIT_ARRAYSZ", Num),
        35 => ("DT_RELRSZ", Num),
        36 => ("DT_RELR", Addr),
        37 => ("DT_RELRENT", Num),
        0x6ffffef5 => ("DT_GNU_HASH", Addr),
        0x6ffffff0 => ("DT_VERSYM", Addr),
        0x6ffffff9 => ("DT_RELACOUNT", Num),
        0x6ffffffa => ("DT_RELCOUNT", Num),
        0x6ffffffb => ("DT_FLAGS_1", Num),
        0x6ffffffc => ("DT_VERDEF", Addr),
        0x6ffffffd => ("DT_VERDEFNUM", Num),
        0x6ffffffe => ("DT_VERNEED", Addr),
        0x6fffffff => ("DT_VERNEEDNUM", Num),
        _ => return (format!("tag 0x{t:x}"), Num),
    };
    (n.to_string(), k)
}

fn read<'o>(obj: &'o Obj, a: u64, n: usize) -> Option<&'o [u8]> {
    let s = obj.sections.iter().find(|s| {
        s.contents && s.alloc && a >= s.vma && a.checked_add(n as u64).is_some_and(|e| e <= s.vma + s.data.len() as u64)
    })?;
    let off = (a - s.vma) as usize;
    Some(&s.data[off..off + n])
}

/// A section that is loaded into memory.
#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub name: String,
    pub address: u64,
    pub size: u64,
    /// The bytes are in the file (not `.bss`).
    pub contents: bool,
    pub code: bool,
    pub flags: String,
}

/// The binary's sections that are loaded, in address order.
pub fn sections(obj: &Obj) -> Vec<SectionInfo> {
    let mut v: Vec<SectionInfo> = obj
        .sections
        .iter()
        .filter(|s| s.alloc && s.size > 0)
        .map(|s| SectionInfo {
            name: s.name.clone(),
            address: s.vma,
            size: s.size,
            contents: s.contents && !s.data.is_empty(),
            code: s.code,
            flags: s.flags.join(", "),
        })
        .collect();
    v.sort_by_key(|s| s.address);
    v
}

/// Where a pointer (or a table entry) leads.
#[derive(Clone, Debug)]
pub struct Target {
    pub address: u64,
    /// `main`, `table+0x10`, `"text"`, `.rodata+0x40`.
    pub label: String,
    /// function, data, string, vtable, code, section, outside
    pub kind: &'static str,
}

/// One row of a section: what the bytes at `address` are.
#[derive(Clone, Debug)]
pub struct Row {
    pub address: u64,
    pub size: u64,
    /// raw, zeros, pointer, import slot, string, function table entry,
    /// dynamic entry
    pub kind: &'static str,
    /// The bytes (None where the file has none: `.bss`).
    pub bytes: Option<Vec<u8>>,
    /// Names that start here: the data's symbol, `vtable for X`, an area
    /// the format defines.
    pub labels: Vec<String>,
    /// What it holds: a string's text, an entry's meaning, a pointer's
    /// value.
    pub value: Option<String>,
    pub targets: Vec<Target>,
    /// Who refers to it: (from, the function or data that is in, kind).
    pub refs: Vec<(u64, Option<String>, &'static str)>,
    /// References beyond those listed.
    pub more_refs: usize,
}

/// Where an address is.
pub fn target(obj: &Obj, known: &Known, ix: &Index, a: u64) -> Target {
    if let Some(n) = ix.imports.get(&a) {
        return Target {
            address: a,
            label: format!("import slot {n}"),
            kind: "import",
        };
    }
    if let Some((s, n)) = known.function_at(a) {
        return Target {
            address: a,
            label: if s == a {
                n.to_string()
            } else {
                format!("{n}+0x{:x}", a - s)
            },
            kind: "function",
        };
    }
    if let Some(v) = known.vtables.iter().find(|v| v.0 == a) {
        return Target {
            address: a,
            label: format!("vtable for {}", v.1),
            kind: "vtable",
        };
    }
    // A structure's own name first (`typeinfo for X`), then what an entry
    // of a table says.
    if let Some((_, n)) = ix.named.get(&a) {
        return Target {
            address: a,
            label: n.clone(),
            kind: "data",
        };
    }
    if let Some(e) = ix.entries.get(&a) {
        let mut label = format!("{} {}", e.kind, e.text);
        if label.chars().count() > 90 {
            label = label.chars().take(89).collect::<String>() + "…";
        }
        return Target {
            address: a,
            label,
            kind: "data",
        };
    }
    if let Some(s) = known.string_at(a) {
        return Target {
            address: a,
            label: crate::strings::quote(&s.2),
            kind: "string",
        };
    }
    if let Some(n) = ix.named_at(a) {
        return Target {
            address: a,
            label: n,
            kind: "data",
        };
    }
    if let Some((s, n)) = known.data_at(a) {
        return Target {
            address: a,
            label: if s == a {
                n.to_string()
            } else {
                format!("{n}+0x{:x}", a - s)
            },
            kind: "data",
        };
    }
    match obj.sections.iter().find(|s| s.alloc && s.contains(a)) {
        Some(s) => Target {
            address: a,
            label: format!("{}+0x{:x}", s.name, a - s.vma),
            kind: if s.code { "code" } else { "section" },
        },
        None => Target {
            address: a,
            label: format!("0x{a:x}"),
            kind: "outside",
        },
    }
}

/// The rows of the section `a` is in, from the row `a` is in, at most
/// `max` of them; and the address after the last.
pub fn rows(obj: &Obj, known: &Known, ix: &Index, a: u64, max: usize) -> (Vec<Row>, Option<u64>) {
    let Some(sec) = obj
        .sections
        .iter()
        .find(|s| s.alloc && s.size > 0 && s.contains(a))
    else {
        return (Vec::new(), None);
    };
    let end = sec.vma + sec.size;
    let has = sec.contents && !sec.data.is_empty();
    // Things that start somewhere, by address (an empty text: none).
    // Start a little before `a`, so the row `a` is in comes first.
    let from = sec.vma.max(a.saturating_sub(256));
    let thing = |size: u64, kind: &'static str, text: String, targets: Vec<u64>| Entry {
        size,
        kind,
        text,
        targets,
    };
    let mut things: BTreeMap<u64, Entry> = BTreeMap::new();
    let window_end = end.min(a.saturating_add(64 * 1024));
    for (&at, e) in ix.entries.range(from..window_end) {
        things.insert(at, e.clone());
    }
    for (&at, &v) in ix.pointers.range(from..window_end) {
        let kind = if ix.imports.contains_key(&at) {
            "import slot"
        } else {
            "pointer"
        };
        things
            .entry(at)
            .or_insert(thing(ix.ptr, kind, String::new(), vec![v]));
    }
    // Data kept in a code section (older MSVC merges `.rdata` into
    // `.text`): in what no function covers and the code refers to, the
    // words that are addresses are pointers, and the short names they
    // point to strings.
    let mut island_texts: HashMap<u64, String> = HashMap::default();
    if sec.code && has {
        let funcs: Vec<(u64, u64)> = known.functions.iter().map(|f| (f.0, f.1)).collect();
        let lo = ix.refs.partition_point(|r| r.0 < sec.vma);
        let hi = ix.refs.partition_point(|r| r.0 < end);
        let mut targets: Vec<u64> = ix.refs[lo..hi]
            .iter()
            .filter(|r| r.2 == "code")
            .map(|r| r.0)
            .collect();
        targets.dedup();
        let islands: Vec<(u64, u64)> = crate::pointers::code_islands(obj, &funcs, &targets)
            .into_iter()
            .filter(|x| x.1 > from && x.0 < window_end)
            .collect();
        for p in crate::pointers::island_pointers(obj, &islands) {
            if p.at >= from && p.at < window_end {
                things.entry(p.at).or_insert(thing(
                    ix.ptr,
                    "pointer",
                    String::new(),
                    vec![p.value],
                ));
            }
            if known.string_at(p.value).is_none()
                && let Some(t) = crate::pointers::island_text(obj, &islands, p.value)
            {
                if p.value >= from && p.value < window_end {
                    things.entry(p.value).or_insert(thing(
                        t.len() as u64,
                        "string",
                        crate::strings::quote(&t),
                        Vec::new(),
                    ));
                }
                island_texts.insert(p.value, t);
            }
        }
    }
    for (&at, n) in &ix.imports {
        if at >= from && at < window_end {
            things
                .entry(at)
                .and_modify(|t| {
                    t.kind = "import slot";
                    t.text = n.clone();
                })
                .or_insert(thing(ix.ptr, "import slot", n.clone(), Vec::new()));
        }
    }
    let si = known.strings.partition_point(|s| s.0 < from);
    for s in known.strings[si..].iter().take_while(|s| s.0 < window_end) {
        if s.1 > 0 {
            things.entry(s.0).or_insert(thing(
                s.1,
                "string",
                crate::strings::quote(&s.2),
                Vec::new(),
            ));
        }
    }
    // Where names start: rows break there.
    let mut labels: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let di = known.data.partition_point(|d| d.0 < from);
    for d in known.data[di..].iter().take_while(|d| d.0 < window_end) {
        let what = if d.1 > 0 {
            format!("{} ({} bytes)", d.2, d.1)
        } else {
            d.2.clone()
        };
        labels.entry(d.0).or_default().push(what);
    }
    for v in &known.vtables {
        if v.0 >= from && v.0 < window_end {
            let l = labels.entry(v.0).or_default();
            // Unless a name there says it already (`zoo::Dog::vftable`).
            if !l
                .iter()
                .any(|n| n.contains("vtable") || n.contains("vftable"))
            {
                l.push(format!("vtable for {}", v.1));
            }
        }
        // GCC and Clang: the offset from this vtable's pointer to the
        // start of the object, before the type_info pointer.
        if obj.is_elf() && v.0 >= from + 16 && v.0 < window_end + 16 && has {
            let o = (v.0 - 16 - sec.vma) as usize;
            if let Some(b) = sec.data.get(o..o + 8) {
                let top = i64::from_le_bytes(b.try_into().unwrap());
                things.entry(v.0 - 16).or_insert(thing(
                    8,
                    "vtable header",
                    format!("offset to top {top} ({})", v.1),
                    Vec::new(),
                ));
            }
        }
    }
    for (&at, names) in ix.areas.range(from..window_end) {
        labels.entry(at).or_default().extend(names.iter().cloned());
    }
    if from == sec.vma {
        labels
            .entry(sec.vma)
            .or_default()
            .insert(0, format!("section {}", sec.name));
    }

    let bytes_at = |p: u64, n: u64| -> Option<Vec<u8>> {
        has.then(|| {
            let o = (p - sec.vma) as usize;
            sec.data
                .get(o..(o + n as usize).min(sec.data.len()))
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        })
    };
    let mut out: Vec<Row> = Vec::new();
    let mut p = from;
    // (What lies beyond the window isn't looked at: stop there.)
    while p < end && p < window_end && out.len() < max + 64 {
        let next_label = labels.range(p + 1..).next().map(|x| *x.0).unwrap_or(end);
        let next_thing = things.range(p..).next().map(|x| *x.0);
        let mut row = if let Some(Entry {
            size,
            kind,
            text,
            targets,
        }) = things.get(&p).cloned()
        {
            let value = (!text.is_empty()).then_some(text);
            let mut size = size.min(end - p).max(1);
            // A string with its NUL (one character of zeros).
            if kind == "string" && has {
                let unit = known
                    .string_at(p)
                    .map(|s| match s.3.as_str() {
                        "utf-16le" | "utf-16be" => 2,
                        "utf-32le" | "utf-32be" => 4,
                        _ => 1,
                    })
                    .unwrap_or(1);
                let o = (p - sec.vma + size) as usize;
                if p + size + unit <= end
                    && sec
                        .data
                        .get(o..o + unit as usize)
                        .is_some_and(|z| z.iter().all(|&c| c == 0))
                {
                    size += unit;
                }
            }
            Row {
                address: p,
                size,
                kind,
                bytes: bytes_at(p, size),
                labels: Vec::new(),
                value: value.or_else(|| targets.first().map(|t| format!("0x{t:x}"))),
                targets: targets
                    .iter()
                    .map(|&t| match island_texts.get(&t) {
                        // (A name in a code section the project's strings
                        // don't have: added before this was looked for.)
                        Some(text) if known.string_at(t).is_none() => Target {
                            address: t,
                            label: crate::strings::quote(text),
                            kind: "string",
                        },
                        _ => target(obj, known, ix, t),
                    })
                    .collect(),
                refs: Vec::new(),
                more_refs: 0,
            }
        } else {
            // Raw bytes up to the next thing, name or 16-byte line; a run
            // of zeros as one row.
            let stop = next_thing.unwrap_or(end).min(next_label).min(end);
            let line = ((p / 16) + 1) * 16;
            let o = (p - sec.vma) as usize;
            let file_end = sec.data.len();
            // Bytes the section has past the file's (a bigger virtual
            // size) are zeros too.
            let past_file = has && o >= file_end;
            let zeros = if has && !past_file {
                let lim = ((stop - sec.vma) as usize).min(file_end);
                let z = sec.data[o..lim].iter().take_while(|&&c| c == 0).count();
                if o + z == file_end {
                    stop - p
                } else {
                    z as u64
                }
            } else {
                stop - p
            };
            if zeros >= 32 || !has || past_file {
                // (Up to the next address something refers to: each
                // variable of a stripped program's `.bss` its own row,
                // with its own users, not the whole run's.)
                let to = if crate::switches::on("KIRE_ZERO_RUNS_WHOLE") {
                    stop
                } else {
                    ix.next_referred(p).filter(|&r| r < stop).unwrap_or(stop)
                };
                let n = zeros.min(to - p).max(1);
                Row {
                    address: p,
                    size: n,
                    kind: "zeros",
                    bytes: None,
                    labels: Vec::new(),
                    value: Some(if has {
                        format!("{n} bytes of zeros")
                    } else {
                        format!("{n} bytes, zero when loaded (not in the file)")
                    }),
                    targets: Vec::new(),
                    refs: Vec::new(),
                    more_refs: 0,
                }
            } else {
                let n = stop.min(line) - p;
                Row {
                    address: p,
                    size: n,
                    kind: "raw",
                    bytes: bytes_at(p, n),
                    labels: Vec::new(),
                    value: None,
                    targets: Vec::new(),
                    refs: Vec::new(),
                    more_refs: 0,
                }
            }
        };
        // A row doesn't run over a name.
        if row.kind != "raw" && row.kind != "zeros" && p + row.size > next_label && next_label > p {
            // (the thing goes on past it: keep the thing whole)
        } else if row.size > next_label - p {
            row.size = next_label - p;
            if let Some(b) = &mut row.bytes {
                b.truncate(row.size as usize);
            }
        }
        row.labels = labels.get(&p).cloned().unwrap_or_default();
        let refs = ix.refs_to(p, row.size);
        row.more_refs = refs.len().saturating_sub(20);
        row.refs = refs
            .iter()
            .take(20)
            .map(|&(_, f, k)| (f, ix.label(known, f), k))
            .collect();
        p += row.size.max(1);
        out.push(row);
    }
    // From the row `a` is in.
    let first = out
        .iter()
        .position(|r| r.address + r.size > a)
        .unwrap_or(out.len());
    out.drain(..first);
    out.truncate(max);
    let next = out.last().map(|r| r.address + r.size).filter(|&n| n < end);
    (out, next)
}

/// Everything known about one address.
#[derive(Clone, Debug)]
pub struct At {
    pub section: Option<String>,
    pub file_offset: Option<u64>,
    /// The function it is in (code), or the named data.
    pub function: Option<(u64, String)>,
    pub data: Option<(u64, String)>,
    /// The row it is in (data).
    pub row: Option<Row>,
    /// What refers to exactly this address.
    pub refs: Vec<(u64, Option<String>, &'static str)>,
}

pub fn at(obj: &Obj, known: &Known, ix: &Index, a: u64) -> At {
    let sec = obj
        .sections
        .iter()
        .find(|s| s.alloc && s.size > 0 && s.contains(a));
    let file_offset = sec
        .filter(|s| s.contents && a - s.vma < s.data.len() as u64)
        .map(|s| s.file_off + (a - s.vma));
    let row = sec
        .filter(|s| !s.code)
        .and_then(|_| rows(obj, known, ix, a, 1).0.into_iter().next());
    At {
        section: sec.map(|s| s.name.clone()),
        file_offset,
        function: known.function_at(a).map(|(s, n)| (s, n.to_string())),
        data: known.data_at(a).map(|(s, n)| (s, n.to_string())),
        row,
        refs: ix
            .refs_to(a, 1)
            .into_iter()
            .map(|(_, f, k)| (f, ix.label(known, f), k))
            .collect(),
    }
}

/// Bytes as hex, two digits each, separated by spaces.
pub fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Bytes as text, `.` for what doesn't print.
pub fn text(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Typed values
// ---------------------------------------------------------------------------

/// `n` bytes of a binary's memory at `a` (a loaded section with bytes in
/// the file), if it has them all.
pub fn bytes_at<'o>(obj: &'o Obj, a: u64, n: u64) -> Option<&'o [u8]> {
    obj.sections.iter().find_map(|s| {
        if !s.contents || a < s.vma || a.checked_add(n)? > s.vma + s.data.len() as u64 {
            return None;
        }
        let off = (a - s.vma) as usize;
        s.data.get(off..off + n as usize)
    })
}

/// The types `value` reads, with their sizes.
pub const VALUE_TYPES: &[(&str, u64)] = &[
    ("i8", 1),
    ("u8", 1),
    ("i16", 2),
    ("u16", 2),
    ("i32", 4),
    ("u32", 4),
    ("i64", 8),
    ("u64", 8),
    ("f32", 4),
    ("f64", 8),
    ("f80", 10),
    ("ptr", 0),
];

/// The size of a value of type `ty` (`ptr`: the binary's pointer size).
pub fn value_size(obj: &Obj, ty: &str) -> Option<u64> {
    VALUE_TYPES.iter().find(|t| t.0 == ty).map(|t| {
        if t.0 == "ptr" {
            if obj.bits64 { 8 } else { 4 }
        } else {
            t.1
        }
    })
}

/// Bytes read as a value of type `ty` (see `VALUE_TYPES`), as C would
/// write it; floats in their shortest exact form.
pub fn value(obj: &Obj, ty: &str, b: &[u8]) -> Option<String> {
    let le = obj.file.as_ref().is_none_or(|f| f.is_little_endian());
    let uint = |n: usize| -> Option<u64> {
        let b = b.get(..n)?;
        let mut v = 0u64;
        for i in 0..n {
            let byte = if le { b[n - 1 - i] } else { b[i] };
            v = (v << 8) | byte as u64;
        }
        Some(v)
    };
    Some(match ty {
        "i8" => (uint(1)? as u8 as i8).to_string(),
        "u8" => uint(1)?.to_string(),
        "i16" => (uint(2)? as u16 as i16).to_string(),
        "u16" => uint(2)?.to_string(),
        "i32" => (uint(4)? as u32 as i32).to_string(),
        "u32" => uint(4)?.to_string(),
        "i64" => (uint(8)? as i64).to_string(),
        "u64" => uint(8)?.to_string(),
        "f32" => float_text(f32::from_bits(uint(4)? as u32) as f64, true),
        "f64" => float_text(f64::from_bits(uint(8)?), false),
        "f80" => {
            let b: [u8; 10] = b.get(..10)?.try_into().ok()?;
            f80_text(&b)
        }
        "ptr" => format!("{:#x}", uint(if obj.bits64 { 8 } else { 4 })?),
        _ => return None,
    })
}

/// A float as C would write it: the shortest digits that read back the
/// same (as a float when `single`), with an exponent when very large or
/// small.
pub fn float_text(v: f64, single: bool) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }

    if single {
        let f = v as f32;
        let a = f.abs();
        if a != 0.0 && !(1e-4..1e16).contains(&a) {
            format!("{f:e}")
        } else {
            format!("{f}")
        }
    } else {
        let a = v.abs();
        if a != 0.0 && !(1e-4..1e16).contains(&a) {
            format!("{v:e}")
        } else {
            format!("{v}")
        }
    }
}

/// An x87 80-bit extended float (little-endian: the 64-bit significand,
/// with its integer bit, then sign and 15-bit exponent), as `float_text`
/// writes the nearest double; `(not exact)` when the double isn't it.
pub fn f80_text(b: &[u8; 10]) -> String {
    let mant = u64::from_le_bytes(b[..8].try_into().unwrap());
    let se = u16::from_le_bytes([b[8], b[9]]);
    let neg = se & 0x8000 != 0;
    let exp = (se & 0x7fff) as i32;
    let sign = if neg { "-" } else { "" };
    if exp == 0x7fff {
        return if mant << 1 == 0 {
            format!("{sign}inf")
        } else {
            "NaN".into()
        };
    }
    if mant == 0 {
        return format!("{sign}0");
    }
    // value = mant * 2^(exp - 16383 - 63) (denormals: exponent 1).
    let e = if exp == 0 { 1 } else { exp } - 16383 - 63;
    let v = (mant as f64) * 2f64.powi(e);
    // Exact when the significand fits in a double's 53 bits and the
    // power is in range.
    let exact = (mant.trailing_zeros() + 53 >= 64) && v.is_normal();
    let t = float_text(if neg { -v } else { v }, false);
    if exact { t } else { format!("{t} (not exact)") }
}

#[cfg(test)]
mod value_tests {
    use super::*;

    #[test]
    fn floats_written_as_c_does() {
        assert_eq!(float_text(7e-05, false), "7e-5");
        assert_eq!(float_text(0.1, false), "0.1");
        assert_eq!(float_text(10000.0, false), "10000");
        assert_eq!(float_text(0.1f32 as f64, true), "0.1");
        assert_eq!(float_text(1e300, false), "1e300");
        // 1.0 as an 80-bit float: significand 1<<63, exponent 16383.
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
        b[8..].copy_from_slice(&16383u16.to_le_bytes());
        assert_eq!(f80_text(&b), "1");
        // 0.1 as an 80-bit float has more bits than a double.
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&0xcccc_cccc_cccc_cccdu64.to_le_bytes());
        b[8..].copy_from_slice(&(16383u16 - 4).to_le_bytes());
        assert_eq!(f80_text(&b), "0.1 (not exact)");
    }
}
