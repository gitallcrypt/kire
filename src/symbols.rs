//! Symbol tables: `-t`, `-T`, symbol versions, demangling, and the address
//! -> symbol map used by the disassembler.

use std::collections::HashMap;
use std::fmt::Write as _;

use object::read::coff::{CoffFile, CoffHeader, Symbol as _};
use object::read::elf::{ElfFile, FileHeader};
use object::{
    Endianness, Object, ObjectSection, ObjectSymbol, ObjectSymbolTable, SectionIndex, SymbolFlags,
    SymbolIndex, SymbolKind, SymbolScope, SymbolSection, elf, pe,
};

use crate::model::{Obj, Section};

// ---------------------------------------------------------------------------
// Demangling
// ---------------------------------------------------------------------------

/// Demangle a Rust or C++ symbol name. Keeps any `@VERSION` suffix.
pub fn demangle(name: &str) -> String {
    let (base, suffix) = match name.find('@') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    if let Some(d) = demangle_one(base) {
        return format!("{d}{suffix}");
    }
    // Mach-O adds an extra leading underscore.
    if let Some(stripped) = base.strip_prefix('_')
        && (stripped.starts_with("_Z") || stripped.starts_with("_R"))
        && let Some(d) = demangle_one(stripped)
    {
        return format!("{d}{suffix}");
    }
    name.to_string()
}

/// Like `demangle`, and MSVC C++ names (`?name@@...`) too. objdump can't
/// demangle those, so `-C` output keeps them; reports use this.
pub fn demangle_any(name: &str) -> String {
    if name.starts_with('?') {
        if let Ok(d) = msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::llvm()) {
            return d;
        }
        if let Some(d) = demangle_vtordisp(name) {
            return d;
        }
    }
    demangle(name)
}

/// MSVC's vtordisp thunks, `?f@C@@$4PPPPPPPM@A@EBAHXZ`, which adjust `this`
/// for a class with virtual bases and jump to `C::f`. The demangler doesn't
/// know them, so read the adjustment and demangle the function as the
/// public virtual it stands for.
fn demangle_vtordisp(name: &str) -> Option<String> {
    let at = name.find("@@$")?;
    let (head, rest) = name.split_at(at + 2);
    let rest = &rest[1..];
    let (ex, rest) = match rest.strip_prefix('R') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let mut chars = rest.chars();
    let access = match chars.next()? {
        '0' | '1' => 'E',
        '2' | '3' => 'M',
        '4' | '5' => 'U',
        _ => return None,
    };
    let mut rest = chars.as_str();
    let mut nums = Vec::new();
    for _ in 0..if ex { 4 } else { 2 } {
        let (n, r) = msvc_number(rest)?;
        nums.push(n);
        rest = r;
    }
    let plain = format!("{head}{access}{rest}");
    let d = msvc_demangler::demangle(&plain, msvc_demangler::DemangleFlags::llvm()).ok()?;
    let tag = format!(
        "`{}{{{}}}'",
        if ex { "vtordispex" } else { "vtordisp" },
        nums.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    // The adjustment goes after the function's name, as undname puts it.
    let paren = d.rfind('(').unwrap_or(d.len());
    Some(format!("[thunk]:{}{tag}{}", &d[..paren], &d[paren..]))
}

/// A number in an MSVC mangled name: `0`-`9` for 1 to 10, hex digits
/// written `A`-`P` and ended by `@`, and a leading `?` for negative.
fn msvc_number(s: &str) -> Option<(i64, &str)> {
    let (neg, s) = match s.strip_prefix('?') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let first = s.chars().next()?;
    let (v, rest) = if first.is_ascii_digit() {
        (first as i64 - '0' as i64 + 1, &s[1..])
    } else {
        let end = s.find('@')?;
        let mut v: u64 = 0;
        for c in s[..end].chars() {
            if !('A'..='P').contains(&c) {
                return None;
            }
            v = v.checked_mul(16)? + (c as u64 - 'A' as u64);
        }
        (v as u32 as i32 as i64, &s[end + 1..])
    };
    Some((if neg { -v } else { v }, rest))
}

fn demangle_one(name: &str) -> Option<String> {
    if let Ok(d) = rustc_demangle::try_demangle(name) {
        return Some(format!("{d:#}"));
    }
    if (name.starts_with("_Z") || name.starts_with("___Z"))
        && let Ok(sym) = cpp_demangle::Symbol::new(name)
    {
        let opts = cpp_demangle::DemangleOptions::default();
        if let Ok(s) = sym.demangle_with_options(&opts) {
            // cpp_demangle prints an empty template parameter pack as an
            // empty argument (`A<int, >`); c++filt leaves it out.
            let s = if s.contains(", >") {
                s.replace(", >", ">")
            } else {
                s
            };
            return Some(gnu_special_names(name, s));
        }
    }
    None
}

/// Special names as c++filt writes them, where cpp_demangle differs:
/// `{vtable(X)}` is `vtable for X`, `{vtt(X)}` `VTT for X`, the thunks
/// `non-virtual thunk to X`, `virtual thunk to X`, `covariant return thunk
/// to X`, and a construction vtable names the base first (`construction
/// vtable for Base-in-Derived`).
fn gnu_special_names(mangled: &str, s: String) -> String {
    let m = mangled.trim_start_matches('_');
    let m = m.strip_prefix('Z').unwrap_or(m);
    if let Some(inner) = s
        .strip_prefix("{vtable(")
        .and_then(|x| x.strip_suffix(")}"))
    {
        return format!("vtable for {inner}");
    }
    if let Some(inner) = s.strip_prefix("{vtt(").and_then(|x| x.strip_suffix(")}")) {
        return format!("VTT for {inner}");
    }
    if let Some(inner) = s
        .strip_prefix("{virtual override thunk(")
        .and_then(|x| x.strip_suffix(")}"))
    {
        // The offsets (`{offset(-32)}, `), then the function.
        let mut rest = inner;
        while rest.starts_with('{') {
            let mut depth = 0;
            let mut end = None;
            for (i, c) in rest.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(e) = end else { break };
            rest = rest[e + 1..].trim_start_matches(", ");
        }
        let what = if m.starts_with("Th") {
            "non-virtual thunk to"
        } else if m.starts_with("Tv") {
            "virtual thunk to"
        } else {
            "covariant return thunk to"
        };
        return format!("{what} {rest}");
    }
    if m.starts_with("TC")
        && let Some(inner) = s.strip_prefix("construction vtable for ")
        && let Some((derived, base)) = inner.split_once("-in-")
    {
        return format!("construction vtable for {base}-in-{derived}");
    }
    s
}

thread_local! {
    /// Whether the current target prefixes C symbols with '_' (i386 COFF/PE,
    /// Mach-O). BFD strips it before demangling.
    static LEADING_UNDERSCORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn set_leading_underscore(v: bool) {
    LEADING_UNDERSCORE.with(|c| c.set(v));
}

pub fn display_name(name: &str, do_demangle: bool) -> String {
    if !do_demangle {
        return name.to_string();
    }
    if LEADING_UNDERSCORE.with(|c| c.get())
        && let Some(stripped) = name.strip_prefix('_')
    {
        return demangle(stripped);
    }
    demangle(name)
}

// ---------------------------------------------------------------------------
// ELF symbol versions
// ---------------------------------------------------------------------------

/// Version information for one dynamic symbol.
#[derive(Clone, Debug, Default)]
pub struct VerInfo {
    pub name: String,
    /// Hidden version, or a reference to another object's version (verneed):
    /// printed as `(NAME)` in symbol tables and joined with a single `@`.
    pub hidden: bool,
}

/// Returns per-dynamic-symbol version info, or None if the file has no
/// symbol versioning.
pub fn dyn_versions(obj: &Obj) -> Option<Vec<VerInfo>> {
    match obj.file.as_ref()? {
        object::File::Elf32(f) => elf_versions(f),
        object::File::Elf64(f) => elf_versions(f),
        _ => None,
    }
}

fn elf_versions<Elf: FileHeader<Endian = Endianness>>(
    f: &ElfFile<'_, Elf>,
) -> Option<Vec<VerInfo>> {
    let endian = f.endian();
    let vt = f.elf_section_table().versions(endian, f.data()).ok()??;
    let n = f.elf_dynamic_symbol_table().len();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let vi = vt.version_index(endian, SymbolIndex(i));
        let hidden = vi.is_hidden();
        let info = match vi.index().0 {
            0 => VerInfo::default(),
            1 => VerInfo {
                name: "Base".into(),
                hidden,
            },
            _ => match vt.version(vi.index()) {
                Ok(Some(v)) => VerInfo {
                    name: String::from_utf8_lossy(v.name()).into_owned(),
                    hidden: hidden || v.file().is_some(),
                },
                _ => VerInfo::default(),
            },
        };
        out.push(info);
    }
    Some(out)
}

/// `name@VERSION` / `name@@VERSION` as objdump prints it for dynamic symbols.
pub fn versioned_name(name: &str, ver: Option<&VerInfo>, undefined: bool) -> String {
    match ver {
        Some(v) if !v.name.is_empty() => {
            let sep = if v.hidden || undefined { "@" } else { "@@" };
            format!("{name}{sep}{}", v.name)
        }
        _ => name.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Symbol table dumps (-t / -T)
// ---------------------------------------------------------------------------

fn section_column(obj: &Obj, sec: SymbolSection) -> String {
    match sec {
        SymbolSection::Undefined => "*UND*".into(),
        SymbolSection::None => "*ABS*".into(),
        SymbolSection::Absolute => "*ABS*".into(),
        SymbolSection::Common => "*COM*".into(),
        SymbolSection::Section(idx) => obj
            .section_by_index(idx)
            .map(|s| s.name.clone())
            .or_else(|| {
                obj.file
                    .as_ref()
                    .and_then(|f| f.section_by_index(idx).ok())
                    .and_then(|s| s.name().ok().map(|n| n.to_string()))
            })
            .unwrap_or_else(|| "*UND*".into()),
        _ => "*UND*".into(),
    }
}

/// Print the symbol table (`-t`) or dynamic symbol table (`-T`).
pub fn dump_symbols(obj: &Obj, dynamic: bool, demangle: bool, out: &mut String) {
    let Some(file) = obj.file.as_ref() else {
        return;
    };
    if dynamic && file.dynamic_symbol_table().is_none() {
        crate::util::warn(out, &format!("{}: not a dynamic object", obj.path));
    }
    out.push_str(if dynamic {
        "DYNAMIC SYMBOL TABLE:\n"
    } else {
        "SYMBOL TABLE:\n"
    });

    if !dynamic && let object::File::Coff(f) = file {
        dump_coff_symbols(obj, f, demangle, out);
        out.push_str("\n\n");
        return;
    }

    let syms: Vec<_> = if dynamic {
        file.dynamic_symbols().collect()
    } else {
        file.symbols().collect()
    };
    if syms.is_empty() {
        out.push_str("no symbols\n");
    }
    let versions = if obj.is_elf() {
        dyn_versions(obj)
    } else {
        None
    };
    let show_versions = versions.is_some();

    let arm = obj.arch == crate::model::Arch::Arm;
    for sym in &syms {
        let name_raw = sym.name().unwrap_or("");
        // (BFD keeps ARM's mapping symbols out of the table it shows.)
        if arm && !dynamic && crate::disasm::arm32::mapping_kind(name_raw).is_some() {
            continue;
        }
        let mut line = String::new();
        match sym.flags() {
            SymbolFlags::Elf { st_info, st_other } => {
                let bind = st_info.0 >> 4;
                let typ = st_info.0 & 0xf;
                let shndx_undef_or_common = matches!(
                    sym.section(),
                    SymbolSection::Undefined | SymbolSection::Common
                );
                let local = bind == elf::STB_LOCAL.0;
                let global = bind == elf::STB_GLOBAL.0 && !shndx_undef_or_common;
                let weak = bind == elf::STB_WEAK.0;
                let unique = bind == elf::STB_GNU_UNIQUE.0;
                let is_section = typ == elf::STT_SECTION.0;
                let is_file = typ == elf::STT_FILE.0;
                let c1 = if local {
                    'l'
                } else if global {
                    'g'
                } else if unique {
                    'u'
                } else {
                    ' '
                };
                let c2 = if weak { 'w' } else { ' ' };
                let c5 = if typ == elf::STT_GNU_IFUNC.0 {
                    'i'
                } else {
                    ' '
                };
                let c6 = if is_section || is_file {
                    'd'
                } else if dynamic {
                    'D'
                } else {
                    ' '
                };
                let c7 = if typ == elf::STT_FUNC.0 || typ == elf::STT_GNU_IFUNC.0 {
                    'F'
                } else if is_file {
                    'f'
                } else if typ == elf::STT_OBJECT.0 || typ == elf::STT_COMMON.0 {
                    'O'
                } else {
                    ' '
                };
                let secname = section_column(obj, sym.section());
                let name = if is_section && name_raw.is_empty() {
                    secname.clone()
                } else {
                    name_raw.to_string()
                };
                let _ = write!(
                    line,
                    "{} {c1}{c2}  {c5}{c6}{c7} {secname}\t{}",
                    obj.fmt_vma(if arm && typ == elf::STT_FUNC.0 {
                        sym.address() & !1
                    } else {
                        sym.address()
                    }),
                    obj.fmt_vma(sym.size())
                );
                if show_versions {
                    let v = if dynamic {
                        versions
                            .as_ref()
                            .and_then(|v| v.get(sym.index().0))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        VerInfo::default()
                    };
                    if v.hidden {
                        let _ = write!(line, " ({})", v.name);
                        for _ in v.name.len()..10 {
                            line.push(' ');
                        }
                    } else {
                        let _ = write!(line, "  {:<11}", v.name);
                    }
                }
                match st_other.0 & 3 {
                    0 if st_other.0 == 0 => {}
                    1 if st_other.0 == 1 => line.push_str(" .internal"),
                    2 if st_other.0 == 2 => line.push_str(" .hidden"),
                    3 if st_other.0 == 3 => line.push_str(" .protected"),
                    _ => {
                        let _ = write!(line, " 0x{:02x}", st_other.0);
                    }
                }
                let _ = write!(line, " {}", display_name(&name, demangle));
            }
            _ => {
                // Generic BFD-style line for Mach-O and others.
                let global = matches!(sym.scope(), SymbolScope::Dynamic | SymbolScope::Linkage)
                    && sym.is_definition();
                let c1 = if sym.is_local() {
                    'l'
                } else if global {
                    'g'
                } else {
                    ' '
                };
                let c2 = if sym.is_weak() { 'w' } else { ' ' };
                let c6 = match sym.kind() {
                    SymbolKind::Section | SymbolKind::File => 'd',
                    _ if dynamic => 'D',
                    _ => ' ',
                };
                let c7 = match sym.kind() {
                    SymbolKind::Text => 'F',
                    SymbolKind::File => 'f',
                    SymbolKind::Data | SymbolKind::Tls => 'O',
                    _ => ' ',
                };
                let secname = section_column(obj, sym.section());
                let _ = write!(
                    line,
                    "{} {c1}{c2}   {c6}{c7} {secname}\t{} {}",
                    obj.fmt_vma(sym.address()),
                    obj.fmt_vma(sym.size()),
                    display_name(name_raw, demangle)
                );
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("\n\n");
}

/// COFF object symbol table, in BFD's COFF-specific layout.
fn dump_coff_symbols(obj: &Obj, f: &CoffFile<'_>, demangle: bool, out: &mut String) {
    let table = f.coff_symbol_table();
    let strings = table.strings();
    let header = f.coff_header();
    let _ = header.number_of_symbols();
    if table.is_empty() {
        out.push_str("no symbols\n");
        return;
    }
    let mut i = 0usize;
    while i < table.len() {
        let Ok(sym) = table.symbol(SymbolIndex(i)) else {
            break;
        };
        let naux = sym.number_of_aux_symbols() as usize;
        let scl = sym.storage_class();
        let mut name = String::from_utf8_lossy(sym.name(strings).unwrap_or(b"")).into_owned();
        if scl == pe::IMAGE_SYM_CLASS_FILE
            && naux > 0
            && let Ok(n) = table.aux_file_name(SymbolIndex(i), sym.number_of_aux_symbols())
        {
            name = String::from_utf8_lossy(n).into_owned();
        }
        let value = if obj.bits64 {
            format!("0x{:016x}", sym.value())
        } else {
            format!("0x{:08x}", sym.value())
        };
        let _ = writeln!(
            out,
            "[{:3}](sec {:2})(fl 0x00)(ty {:4x})(scl {:3}) (nx {}) {} {}",
            i,
            sym.section_number().0,
            sym.typ().0,
            scl.0,
            naux,
            value,
            display_name(&name, demangle)
        );
        if naux > 0 {
            if scl == pe::IMAGE_SYM_CLASS_FILE {
                out.push_str("File \n");
            } else if scl == pe::IMAGE_SYM_CLASS_STATIC && sym.value() == 0 && sym.typ().0 == 0 {
                if let Ok(aux) = table.aux_section(SymbolIndex(i)) {
                    let le = object::LittleEndian;
                    let _ = writeln!(
                        out,
                        "AUX scnlen 0x{:x} nreloc {} nlnno {} checksum 0x{:x} assoc {} comdat {}",
                        aux.length.get(le),
                        aux.number_of_relocations.get(le),
                        aux.number_of_linenumbers.get(le),
                        aux.check_sum.get(le),
                        aux.number.get(le),
                        aux.selection
                    );
                }
            } else if sym.has_aux_function() {
                if let Ok(aux) = table.aux_function(SymbolIndex(i)) {
                    let le = object::LittleEndian;
                    let _ = writeln!(
                        out,
                        "AUX tagndx {} ttlsiz 0x{:x} lnnos {} next {}",
                        aux.tag_index.get(le),
                        aux.total_size.get(le),
                        aux.pointer_to_linenumber.get(le),
                        aux.pointer_to_next_function.get(le)
                    );
                }
            } else {
                for _ in 0..naux {
                    out.push_str("AUX\n");
                }
            }
        }
        i += 1 + naux;
    }
}

// ---------------------------------------------------------------------------
// Address -> symbol map for the disassembler
// ---------------------------------------------------------------------------

/// A symbol usable for labels and `<sym+off>` annotations.
#[derive(Clone, Debug)]
pub struct DSym {
    pub addr: u64,
    pub name: String,
    /// Name used for ordering (without any `@VERSION`).
    pub key: String,
    /// Original symbol-table index, the final tie-breaker.
    pub index: usize,
    pub section: Option<SectionIndex>,
    pub func: bool,
    pub object: bool,
    pub local: bool,
    pub global: bool,
    /// Synthetic (`@plt`) symbol.
    pub synthetic: bool,
    /// The symbol's address lies inside its section (not at its end).
    pub inside: bool,
    /// ELF's st_size (0 otherwise): BFD puts the larger first.
    pub size: u64,
}

impl DSym {
    /// objdump's `compare_symbols` order for symbols at the same address:
    /// functions, then objects, then globals before locals, then by name;
    /// file-name-like symbols last.
    #[allow(clippy::type_complexity)]
    fn rank(
        &self,
    ) -> (
        bool,
        bool,
        bool,
        bool,
        bool,
        std::cmp::Reverse<u64>,
        bool,
        bool,
        &str,
        usize,
    ) {
        let n = self.key.as_str();
        let file_like = n.len() > 2 && (n.ends_with(".o") || n.ends_with(".a"));
        (
            file_like,
            !self.func,
            !self.object,
            self.local,
            !self.global,
            std::cmp::Reverse(self.size),
            !self.inside,
            n.starts_with('.'),
            n,
            self.index,
        )
    }
}

pub struct SymMap {
    /// Sorted by address, then by objdump's preference.
    syms: Vec<DSym>,
    /// Symbols of dynamic relocations, by relocated address (GOT slots).
    exact: HashMap<u64, GotEntry>,
    demangle: bool,
}

impl SymMap {
    pub fn new(mut syms: Vec<DSym>, exact: HashMap<u64, GotEntry>, demangle: bool) -> SymMap {
        syms.sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.rank().cmp(&b.rank())));
        SymMap {
            syms,
            exact,
            demangle,
        }
    }

    /// Show the symbols at `addr` under another name (names given in a
    /// project).
    pub fn rename(&mut self, addr: u64, name: &str) {
        for s in self.syms.iter_mut().filter(|s| s.addr == addr) {
            s.name = name.to_string();
            s.key = name.to_string();
        }
    }

    /// Collect the symbols objdump would use: the symbol table (or the
    /// dynamic symbol table if there is none), plus synthetic ones.
    pub fn build(
        obj: &Obj,
        extra: Vec<DSym>,
        exact: HashMap<u64, GotEntry>,
        demangle: bool,
    ) -> SymMap {
        let mut syms = Vec::new();
        if let Some(file) = obj.file.as_ref() {
            let mut list: Vec<_> = file.symbols().collect();
            let mut versions = None;
            if list.is_empty() {
                list = file.dynamic_symbols().collect();
                versions = dyn_versions(obj);
            }
            for s in list {
                let section = match s.section() {
                    SymbolSection::Section(idx) => Some(idx),
                    SymbolSection::Absolute => None,
                    _ => continue,
                };
                // COFF keeps a static symbol named after the section for
                // each object's contribution (`.text`, `.rdata`), and BFD
                // uses them as labels; ELF section symbols it doesn't.
                let coff = matches!(
                    file.format(),
                    object::BinaryFormat::Coff | object::BinaryFormat::Pe
                );
                // (BFD keeps the section symbols of `.plt*` and `.got*`
                // for disassembly: ARM's `<.plt+0x10>`. Only for ARM
                // here so far.)
                if s.kind() == SymbolKind::Section
                    && !coff
                    && obj.arch == crate::model::Arch::Arm
                    && let Some(sec) = section.and_then(|i| obj.section_by_index(i))
                    && (sec.name.starts_with(".plt") || sec.name.starts_with(".got"))
                {
                    syms.push(DSym {
                        addr: s.address(),
                        name: sec.name.clone(),
                        key: sec.name.clone(),
                        index: s.index().0,
                        section,
                        func: false,
                        object: false,
                        local: true,
                        global: false,
                        synthetic: false,
                        inside: true,
                        size: 0,
                    });
                    continue;
                }
                if s.kind() == SymbolKind::File || (s.kind() == SymbolKind::Section && !coff) {
                    continue;
                }
                let name = match s.name() {
                    Ok(n) if !n.is_empty() => n,
                    _ => continue,
                };
                // ARM/AArch64 mapping symbols ($x, $d, $a, $t).
                if name.starts_with('$') && obj.arch_name.starts_with("a") {
                    continue;
                }
                // (RISC-V's too, and the local labels its assembler leaves for
                // the linker's relaxation, `.L0 ` in the middle of a
                // function: `-d=SYM` had ended at the first. As BFD, which
                // takes both for special. Change 1110.)
                if matches!(obj.arch, crate::model::Arch::RiscV32 | crate::model::Arch::RiscV64)
                    && (name.starts_with(".L") || name.starts_with("$x") || name.starts_with("$d"))
                    && !crate::switches::on("KIRE_RISCV_LOCAL_LABELS")
                {
                    continue;
                }
                let (func, object, local, global) = match s.flags() {
                    SymbolFlags::Elf { st_info, .. } => {
                        let bind = st_info.0 >> 4;
                        let typ = st_info.0 & 0xf;
                        (
                            // BFD gives IFUNCs BSF_GNU_INDIRECT_FUNCTION, not BSF_FUNCTION.
                            typ == elf::STT_FUNC.0,
                            typ == elf::STT_OBJECT.0 || typ == elf::STT_COMMON.0,
                            bind == elf::STB_LOCAL.0,
                            bind == elf::STB_GLOBAL.0,
                        )
                    }
                    _ => (
                        s.kind() == SymbolKind::Text,
                        s.kind() == SymbolKind::Data,
                        s.is_local(),
                        s.is_global() && !s.is_weak(),
                    ),
                };
                // Dynamic symbols carry their version, as BFD reports them.
                let key = name.to_string();
                let name = match &versions {
                    Some(v) => versioned_name(name, v.get(s.index().0), false),
                    None => name.to_string(),
                };
                // (A Thumb function's address has its low bit set: the
                // instructions start below it.)
                let addr = if func && obj.arch == crate::model::Arch::Arm {
                    s.address() & !1
                } else {
                    s.address()
                };
                syms.push(DSym {
                    addr,
                    name,
                    key,
                    index: s.index().0,
                    section,
                    func,
                    object,
                    local,
                    global,
                    synthetic: false,
                    inside: section
                        .and_then(|i| obj.section_by_index(i))
                        .map(|sec| addr >= sec.vma && addr < sec.end())
                        .unwrap_or(true),
                    size: if obj.is_elf() { s.size() } else { 0 },
                });
            }
        }
        syms.extend(extra);
        SymMap::new(syms, exact, demangle)
    }

    fn name(&self, s: &DSym) -> String {
        display_name(&s.name, self.demangle)
    }

    pub fn is_empty(&self) -> bool {
        self.syms.is_empty()
    }

    /// Symbols that start labelled blocks within `sec` (best one per address).
    /// Returns (address, displayed name, raw name).
    pub fn labels_in(&self, sec: SectionIndex) -> Vec<(u64, String, String)> {
        let mut out: Vec<(u64, String, String)> = Vec::new();
        for s in &self.syms {
            if s.section != Some(sec) {
                continue;
            }
            if out.last().map(|l| l.0) == Some(s.addr) {
                continue; // sorted best-first within an address
            }
            out.push((
                s.addr,
                self.name(s),
                if s.synthetic {
                    String::new()
                } else {
                    s.key.clone()
                },
            ));
        }
        out
    }

    fn fmt(&self, s: &DSym, addr: u64) -> String {
        let name = self.name(s);
        if addr == s.addr {
            format!("<{name}>")
        } else if addr > s.addr {
            format!("<{name}+0x{:x}>", addr - s.addr)
        } else {
            format!("<{name}-0x{:x}>", s.addr - addr)
        }
    }

    fn section_relative(sec: &Section, addr: u64) -> String {
        if addr == sec.vma {
            format!("<{}>", sec.name)
        } else if addr > sec.vma {
            format!("<{}+0x{:x}>", sec.name, addr - sec.vma)
        } else {
            format!("<{}-0x{:x}>", sec.name, sec.vma - addr)
        }
    }

    /// The label for a block starting at `addr` in `sec`: the closest
    /// preceding symbol of that section, or the section name.
    pub fn label_for(&self, addr: u64, sec: &Section) -> String {
        let end = self.syms.partition_point(|s| s.addr <= addr);
        for s in self.syms[..end].iter().rev() {
            if s.section == sec.index {
                // Prefer the best-ranked symbol at that address.
                let first = self.syms.partition_point(|x| x.addr < s.addr);
                let best = self.syms[first..end]
                    .iter()
                    .find(|x| x.section == sec.index && x.addr == s.addr)
                    .unwrap_or(s);
                return self.fmt(best, addr);
            }
        }
        // No symbol of this section before `addr`: objdump uses the next one.
        if let Some(s) = self.syms[end..].iter().find(|s| s.section == sec.index) {
            return self.fmt(s, addr);
        }
        Self::section_relative(sec, addr)
    }

    /// Annotate a target address the way objdump does (`find_symbol_for_address`):
    /// `cur` is the section being disassembled.
    pub fn lookup(&self, obj: &Obj, addr: u64, cur: Option<&Section>) -> Option<String> {
        if self.syms.is_empty() {
            return None;
        }
        let cur_idx = cur.and_then(|c| c.index);
        let found = self.lookup_symbol(obj, addr, cur);
        // Like objdump: when the nearest symbol lies outside the section being
        // disassembled (and isn't synthetic), a dynamic relocation at the
        // address gives a better name.
        let try_reloc = match found {
            Some((s, _)) => !s.synthetic && s.section != cur_idx,
            None => true,
        };
        if try_reloc && let Some(g) = self.exact.get(&addr) {
            let name = display_name(&g.name, self.demangle);
            return Some(if g.undefined || g.value == addr {
                format!("<{name}>")
            } else if addr > g.value {
                format!("<{name}+0x{:x}>", addr - g.value)
            } else {
                format!("<{name}-0x{:x}>", g.value - addr)
            });
        }
        match found {
            Some((s, _)) => Some(self.fmt(s, addr)),
            None => cur.map(|c| Self::section_relative(c, addr)),
        }
    }

    fn lookup_symbol(&self, obj: &Obj, addr: u64, cur: Option<&Section>) -> Option<(&DSym, ())> {
        if self.syms.is_empty() {
            return None;
        }
        let cur_idx = cur.and_then(|c| c.index);
        let end = self.syms.partition_point(|s| s.addr <= addr);
        let want_section = obj.relocatable
            && cur
                .map(|c| addr >= c.vma && addr < c.vma + c.size)
                .unwrap_or(false);
        if end == 0 {
            // Below every symbol: objdump uses the first one (`<sym-0x..>`),
            // or, for relocatable files, the first one in this section.
            let pick = if want_section {
                (0..self.syms.len()).find(|&i| self.syms[i].section == cur_idx)
            } else {
                Some(0)
            };
            return pick.map(|i| (&self.syms[i], ()));
        }
        let v = self.syms[end - 1].addr;
        let first = self.syms.partition_point(|s| s.addr < v);
        let mut pick = first;
        if let Some(i) =
            (first..end).find(|&i| cur_idx.is_some() && self.syms[i].section == cur_idx)
        {
            pick = i;
        }
        if want_section && self.syms[pick].section != cur_idx {
            {
                let i = (0..pick)
                    .rev()
                    .find(|&i| self.syms[i].section == cur_idx)
                    .or_else(|| {
                        (pick + 1..self.syms.len()).find(|&i| self.syms[i].section == cur_idx)
                    })?;
                // Best-ranked symbol at that address.
                let a = self.syms[i].addr;
                let f = self.syms.partition_point(|s| s.addr < a);
                pick = (f..=i)
                    .find(|&j| self.syms[j].section == cur_idx)
                    .unwrap_or(i);
            }
        }
        Some((&self.syms[pick], ()))
    }
}

/// The symbol of a dynamic relocation.
#[derive(Clone, Debug)]
pub struct GotEntry {
    pub name: String,
    pub value: u64,
    pub undefined: bool,
    /// A data object's address (`stdout`), not a function's.
    pub data: bool,
}

/// Dynamic relocations by address: symbols for `<sym>` annotations, and
/// names for synthetic `@plt` symbols (`*ABS*+0x...` for symbol-less ones).
pub struct GotInfo {
    pub slots: HashMap<u64, GotEntry>,
    pub plt_names: HashMap<u64, String>,
}

pub fn got_info(obj: &Obj) -> GotInfo {
    let mut info = GotInfo {
        slots: HashMap::new(),
        plt_names: HashMap::new(),
    };
    let Some(file) = obj.file.as_ref() else {
        return info;
    };
    if !obj.is_elf() || obj.relocatable {
        return info;
    }
    // MIPS: the GOT's global entries, one per dynamic symbol from
    // DT_MIPS_GOTSYM, no relocations for them.
    if obj.arch == crate::model::Arch::Mips {
        for (a, name, data) in crate::decompile::mips::got_globals(obj) {
            info.plt_names.insert(a, name.clone());
            info.slots.insert(
                a,
                GotEntry {
                    name,
                    value: 0,
                    undefined: true,
                    data,
                },
            );
        }
    }
    let Some(relocs) = file.dynamic_relocations() else {
        // Segment-only (`sstrip`) ELF fallback: read dynamic relocations from PT_DYNAMIC.
        if let Some(di) = crate::model::elf_dynamic_info(obj.data) {
            for r in &di.relocs {
                if r.sym_idx != 0
                    && let Some(sym) = di.symbols.get(r.sym_idx)
                    && !sym.name.is_empty()
                {
                    let is_copy = matches!(
                        (obj.arch, r.r_type),
                        (crate::model::Arch::X86_64, 5)
                            | (crate::model::Arch::Aarch64, 1024)
                            | (crate::model::Arch::RiscV64 | crate::model::Arch::RiscV32, 4)
                    );
                    info.plt_names.insert(r.offset, sym.name.clone());
                    info.slots.insert(
                        r.offset,
                        GotEntry {
                            name: sym.name.clone(),
                            value: sym.addr,
                            undefined: sym.shndx == 0,
                            data: (sym.st_info & 0xf) == object::elf::STT_OBJECT.0 && !is_copy,
                        },
                    );
                }
            }
        }
        return info;
    };
    let Some(dynsyms) = file.dynamic_symbol_table() else {
        return info;
    };
    let versions = dyn_versions(obj);
    for (offset, r) in relocs {
        // (A thread-local variable's slot holds its offset from the thread
        // pointer, or its module's number, not its address: read as the
        // slot it is, not as `&_ThreadRuneLocale`; FreeBSD AArch64
        // bzip2's `bzopen_or_bzdopen`, whose inlined `isdigit` reads
        // `*(tpidr_el0 + offset)`. Item 7, `KIRE_TLS_SLOT_NAMED`.)
        if let object::RelocationFlags::Elf { r_type } = r.flags()
            && {
                use object::elf::*;
                matches!(
                    (obj.arch, r_type),
                    (
                        crate::model::Arch::X86_64,
                        R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 | R_X86_64_TLSDESC
                    ) | (
                        crate::model::Arch::Aarch64,
                        R_AARCH64_TLS_DTPMOD | R_AARCH64_TLS_DTPREL | R_AARCH64_TLS_TPREL | R_AARCH64_TLSDESC
                    )
                )
            }
            && !crate::switches::on("KIRE_TLS_SLOT_NAMED")
        {
            continue;
        }
        match r.target() {
            object::RelocationTarget::Symbol(idx) if idx.0 != 0 => {
                if let Ok(sym) = dynsyms.symbol_by_index(idx) {
                    let name = sym.name().unwrap_or("");
                    if name.is_empty() {
                        continue;
                    }
                    let v = versions.as_ref().and_then(|v| v.get(idx.0));
                    let full = versioned_name(name, v, sym.is_undefined());
                    info.plt_names.insert(offset, name.to_string());
                    info.slots.insert(
                        offset,
                        GotEntry {
                            name: full,
                            value: sym.address(),
                            undefined: sym.is_undefined(),
                            // (A copy relocation's place is the object
                            // itself, copied there: not a slot holding its
                            // address.)
                            data: sym.kind() == object::SymbolKind::Data
                                && !matches!(
                                    r.flags(),
                                    object::RelocationFlags::Elf { r_type }
                                        if r_type == object::elf::R_X86_64_COPY
                                            || r_type == object::elf::R_AARCH64_COPY
                                ),
                        },
                    );
                }
            }
            _ => {
                let a = r.addend();
                let name = if a >= 0 {
                    format!("*ABS*+0x{a:x}")
                } else {
                    format!("*ABS*-0x{:x}", a.unsigned_abs())
                };
                info.plt_names.insert(offset, name);
            }
        }
    }
    // Follow 1-instruction `[endbr64/32;] jmp [slot2]` import trampolines
    // (such as VMProtect `.vmp1` trampolines referenced by `*ABS*+0x...`
    // dynamic relocations or unpacked `.got` / `.got.plt` pointer words).
    if matches!(obj.arch, crate::model::Arch::X86 | crate::model::Arch::X86_64)
        && !info.slots.is_empty()
    {
        use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};
        let bitness = if obj.bits64 { 64 } else { 32 };
        let ptr_w = if obj.bits64 { 8usize } else { 4usize };
        let resolve_tramp = |tramp: u64,
                             slots: &HashMap<u64, GotEntry>,
                             plt_names: &HashMap<u64, String>|
         -> Option<(String, GotEntry)> {
            let sec = obj
                .sections
                .iter()
                .find(|s| s.code && tramp >= s.vma && tramp < s.vma + s.data.len() as u64)?;
            let off = (tramp - sec.vma) as usize;
            let slice = &sec.data[off..sec.data.len().min(off + 16)];
            let mut dec = Decoder::with_ip(bitness, slice, tramp, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            if !dec.can_decode() {
                return None;
            }
            dec.decode_out(&mut ins);
            if matches!(ins.code(), Code::Endbr64 | Code::Endbr32) {
                if !dec.can_decode() {
                    return None;
                }
                dec.decode_out(&mut ins);
            }
            if ins.flow_control() == FlowControl::IndirectBranch && ins.op0_kind() == OpKind::Memory
            {
                let slot2 = if ins.is_ip_rel_memory_operand() {
                    Some(ins.ip_rel_memory_address())
                } else if !obj.bits64 && ins.memory_base() == Register::None {
                    Some(ins.memory_displacement64())
                } else {
                    None
                }?;
                let entry = slots.get(&slot2)?.clone();
                let bare = plt_names
                    .get(&slot2)
                    .cloned()
                    .unwrap_or_else(|| entry.name.clone());
                if !bare.starts_with("*ABS*") {
                    return Some((bare, entry));
                }
            }
            None
        };
        let abs_upgrades: Vec<(u64, String, GotEntry)> = info
            .plt_names
            .iter()
            .filter_map(|(&slot, name)| {
                let hex = name.strip_prefix("*ABS*+0x")?;
                let tramp = u64::from_str_radix(hex, 16).ok()?;
                let (bare, entry) = resolve_tramp(tramp, &info.slots, &info.plt_names)?;
                Some((slot, bare, entry))
            })
            .collect();
        for (slot, bare, entry) in abs_upgrades {
            info.plt_names.insert(slot, bare);
            info.slots.entry(slot).or_insert(entry);
        }
        let code_lo = obj
            .sections
            .iter()
            .filter(|s| s.code && !s.data.is_empty())
            .map(|s| s.vma)
            .min()
            .unwrap_or(u64::MAX);
        let code_hi = obj
            .sections
            .iter()
            .filter(|s| s.code && !s.data.is_empty())
            .map(|s| s.vma + s.data.len() as u64)
            .max()
            .unwrap_or(0);
        if code_lo < code_hi {
            let mut extra = Vec::new();
            for sec in &obj.sections {
                if sec.code
                    || !sec.alloc
                    || sec.flags.iter().any(|f| f == "READONLY")
                    || sec.name == ".rsoheap"
                    || sec.data.len() > 0x1_0000
                {
                    continue;
                }
                for (i, chunk) in sec.data.chunks_exact(ptr_w).enumerate() {
                    let slot = sec.vma + (i * ptr_w) as u64;
                    if info.slots.contains_key(&slot) {
                        continue;
                    }
                    let mut buf = [0u8; 8];
                    buf[..ptr_w].copy_from_slice(chunk);
                    let ptr_val = u64::from_le_bytes(buf);
                    if ptr_val >= code_lo
                        && ptr_val < code_hi
                        && let Some((bare, entry)) =
                            resolve_tramp(ptr_val, &info.slots, &info.plt_names)
                    {
                        extra.push((slot, bare, entry));
                    }
                }
            }
            for (slot, bare, entry) in extra {
                info.plt_names.insert(slot, bare);
                info.slots.insert(slot, entry);
            }
        }
    }
    info
}

/// A synthetic `name@plt` symbol.
pub fn plt_sym(addr: u64, name: &str, section: Option<SectionIndex>) -> DSym {
    let name = format!("{name}@plt");
    DSym {
        addr,
        key: name.clone(),
        name,
        index: usize::MAX,
        section,
        func: true,
        object: false,
        local: false,
        global: true,
        synthetic: true,
        inside: true,
        size: 0,
    }
}

#[cfg(test)]
mod vtordisp_tests {
    use super::demangle_any;

    #[test]
    fn empty_parameter_packs() {
        assert_eq!(
            demangle_any("_ZN4llvm15AnalysisManagerINS_8FunctionEJEE5clearEv"),
            "llvm::AnalysisManager<llvm::Function>::clear()"
        );
    }

    #[test]
    fn vtordisp_thunks() {
        assert_eq!(
            demangle_any("?legs@Bird@zoo@@$4PPPPPPPM@A@EBAHXZ"),
            "[thunk]:public: virtual int __cdecl zoo::Bird::legs`vtordisp{-4,0}'(void) const"
        );
        assert!(
            demangle_any("??_EBird@zoo@@$4PPPPPPPM@A@EAAPEAXI@Z")
                .contains("zoo::Bird::`vector deleting destructor'`vtordisp{-4,0}'")
        );
    }
}

#[cfg(test)]
mod special_names {
    #[test]
    fn as_cxxfilt() {
        for (m, d) in [
            ("_ZTVN3zoo4BirdE", "vtable for zoo::Bird"),
            ("_ZTTN3zoo4BirdE", "VTT for zoo::Bird"),
            (
                "_ZTCN3zoo4BirdE0_NS_6AnimalE",
                "construction vtable for zoo::Animal-in-zoo::Bird",
            ),
            (
                "_ZThn32_N3zoo3Dog4nameEv",
                "non-virtual thunk to zoo::Dog::name()",
            ),
            (
                "_ZTv0_n24_N3zoo4Bird5soundEv",
                "virtual thunk to zoo::Bird::sound()",
            ),
            ("_ZTIN3zoo4BirdE", "typeinfo for zoo::Bird"),
        ] {
            assert_eq!(super::demangle(m), d);
        }
    }
}
