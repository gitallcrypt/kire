//! `--strings`: every string in the file with its address, file offset,
//! encoding and origin, plus the code and data locations that refer to it.
//!
//! Strings come from two sources:
//! - a raw scan of all file bytes for ASCII / UTF-8 / UTF-16 / UTF-32 runs,
//!   labelled with the section (or header/overlay area) they are in;
//! - format-aware extraction where the layout is known: PE resources
//!   (string tables, version info, manifests, dialogs, menus, message
//!   tables, resource names), .NET metadata heaps and import/export names.
//!   Strings found this way replace raw-scan hits over the same bytes.

mod pe;
pub mod scan;
pub mod xrefs;

/// Extract `(field_name, value)` pairs from a PE binary's `RT_VERSION`
/// (`VS_VERSIONINFO`) resource, if present.
pub(crate) fn pe_version_info(obj: &Obj) -> Vec<(String, String)> {
    use object::read::pe::ImageNtHeaders;
    fn read<Pe: ImageNtHeaders>(f: &object::read::pe::PeFile<'_, Pe>) -> Vec<(String, String)> {
        let Some(dir) = f.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE) else {
            return Vec::new();
        };
        let (rva, size) = dir.address_range();
        if rva == 0 || size == 0 {
            return Vec::new();
        }
        let img = pe::PeImage::new(f);
        pe::version_fields(&img, rva, size)
    }
    match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => read(f),
        Some(object::File::Pe64(f)) => read(f),
        _ => Vec::new(),
    }
}

use std::fmt::Write as _;

use object::{BinaryFormat, Object, ObjectSection, ObjectSegment, SectionFlags, SectionIndex};

use crate::model::Obj;
use crate::symbols::SymMap;
use scan::Hit;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Enc {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl Enc {
    pub fn name(self) -> &'static str {
        match self {
            Enc::Ascii => "ascii",
            Enc::Utf8 => "utf-8",
            Enc::Utf16Le => "utf-16le",
            Enc::Utf16Be => "utf-16be",
            Enc::Utf32Le => "utf-32le",
            Enc::Utf32Be => "utf-32be",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Csv,
}

/// Which encodings to look for, and the minimum length of raw-scan hits.
#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub min_len: usize,
    pub ascii: bool,
    pub utf8: bool,
    pub utf16le: bool,
    pub utf16be: bool,
    pub utf32le: bool,
    pub utf32be: bool,
    /// Also text hidden by XOR with one byte (`xor`; not in `all`: a
    /// heuristic, for a first look at obfuscated data).
    pub xor: bool,
    /// Also text hidden by a single-byte additive shift (`add`; not in `all`).
    pub add: bool,
}

impl ScanConfig {
    /// Parse `--string-encodings`. "default" picks ASCII, UTF-8 and the
    /// wide encodings matching the file's byte order.
    pub fn parse(list: &str, min_len: usize, big_endian: bool) -> Result<ScanConfig, String> {
        let mut c = ScanConfig {
            min_len: min_len.max(1),
            ascii: false,
            utf8: false,
            utf16le: false,
            utf16be: false,
            utf32le: false,
            utf32be: false,
            xor: false,
            add: false,
        };
        for item in list.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            match item.as_str() {
                "default" => {
                    c.ascii = true;
                    c.utf8 = true;
                    if big_endian {
                        c.utf16be = true;
                        c.utf32be = true;
                    } else {
                        c.utf16le = true;
                        c.utf32le = true;
                    }
                }
                "all" => {
                    c.ascii = true;
                    c.utf8 = true;
                    c.utf16le = true;
                    c.utf16be = true;
                    c.utf32le = true;
                    c.utf32be = true;
                }
                "ascii" => c.ascii = true,
                "utf8" | "utf-8" => c.utf8 = true,
                "utf16" | "utf-16" | "utf16le" | "utf-16le" => c.utf16le = true,
                "utf16be" | "utf-16be" => c.utf16be = true,
                "utf32" | "utf-32" | "utf32le" | "utf-32le" => c.utf32le = true,
                "utf32be" | "utf-32be" => c.utf32be = true,
                "xor" => c.xor = true,
                "add" => c.add = true,
                "obf" => {
                    c.xor = true;
                    c.add = true;
                }
                "" => {}
                other => return Err(format!("unknown string encoding '{other}'")),
            }
        }
        Ok(c)
    }

    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (on, n) in [
            (self.ascii, "ascii"),
            (self.utf8, "utf-8"),
            (self.utf16le, "utf-16le"),
            (self.utf16be, "utf-16be"),
            (self.utf32le, "utf-32le"),
            (self.utf32be, "utf-32be"),
            (self.xor, "xor"),
            (self.add, "add"),
        ] {
            if on {
                v.push(n);
            }
        }
        v
    }

    pub fn scan(&self, data: &[u8], out: &mut Vec<Hit>) {
        if self.ascii || self.utf8 {
            scan::scan_8bit(data, self.min_len, self.ascii, self.utf8, out);
        }
        if self.utf16le {
            scan::scan_wide(data, 2, false, self.min_len, out);
        }
        if self.utf16be {
            scan::scan_wide(data, 2, true, self.min_len, out);
        }
        if self.utf32le {
            scan::scan_wide(data, 4, false, self.min_len, out);
        }
        if self.utf32be {
            scan::scan_wide(data, 4, true, self.min_len, out);
        }
    }
}

pub struct Options {
    pub scan: ScanConfig,
    pub format: Format,
    pub xrefs: bool,
    pub only: Vec<String>,
}

/// One string.
#[derive(Clone, Debug)]
pub struct Found {
    pub file_off: Option<u64>,
    pub vma: Option<u64>,
    /// Section, for relocatable files where addresses are section-relative.
    pub section: Option<SectionIndex>,
    /// The section or file area the bytes are in.
    pub region: String,
    pub byte_len: usize,
    pub enc: Enc,
    /// Where the string comes from: a section name, or a structured
    /// description such as `RT_STRING/101/0409`.
    pub origin: String,
    pub text: String,
    /// References: (from address, `<symbol+off>` label, kind, offset of the
    /// referenced byte within the string).
    pub xrefs: Vec<(u64, String, &'static str, u64)>,
}

/// A contiguous area of the file: a section, or headers/gaps/overlay.
struct Region {
    start: u64,
    end: u64,
    name: String,
    index: Option<SectionIndex>,
    /// Address of `start`, and how many bytes from `start` are mapped.
    vma: Option<u64>,
    mapped_len: u64,
}

fn regions(file: &object::File<'_>, data_len: u64) -> Vec<Region> {
    let image = file.format() == BinaryFormat::Pe;
    let mut out: Vec<Region> = Vec::new();
    for s in file.sections() {
        let Some((start, size)) = s.file_range() else {
            continue;
        };
        if size == 0 || start >= data_len {
            continue;
        }
        let size = size.min(data_len - start);
        let mapped = match s.flags() {
            SectionFlags::Elf { sh_flags, .. } => sh_flags.contains(object::elf::SHF_ALLOC),
            SectionFlags::MachO { .. } => s.segment_name().ok().flatten() != Some("__DWARF"),
            _ => true,
        };
        let mapped_len = if image { size.min(s.size()) } else { size };
        out.push(Region {
            start,
            end: start + size,
            name: s.name().unwrap_or("").to_string(),
            index: Some(s.index()),
            vma: mapped.then(|| s.address()),
            mapped_len,
        });
    }
    out.sort_by_key(|r| r.start);
    // Fill the gaps (file headers, padding, overlay data after the last section).
    let mut gaps = Vec::new();
    let mut pos = 0;
    let last_end = out.iter().map(|r| r.end).max().unwrap_or(0);
    for r in &out {
        if r.start > pos {
            gaps.push((pos, r.start));
        }
        pos = pos.max(r.end);
    }
    if pos < data_len {
        gaps.push((pos, data_len));
    }
    for (start, end) in gaps {
        let name = if start == 0 {
            "(headers)"
        } else if start >= last_end && image {
            "(overlay)"
        } else {
            "(file)"
        };
        out.push(Region {
            start,
            end,
            name: name.into(),
            index: None,
            vma: None,
            mapped_len: 0,
        });
    }
    out.sort_by_key(|r| r.start);
    out
}

/// Address of a file offset outside any section (headers mapped by a
/// segment, or PE headers at the image base).
fn gap_vma(obj: &Obj, pe_headers: Option<(u64, u64)>, off: u64) -> Option<u64> {
    if let Some((base, size)) = pe_headers {
        return (off < size).then_some(base + off);
    }
    let file = obj.file.as_ref()?;
    for seg in file.segments() {
        let (fstart, fsize) = seg.file_range();
        if off >= fstart && off < fstart + fsize {
            return Some(seg.address() + (off - fstart));
        }
    }
    None
}

fn overlaps(covered: &[(u64, u64)], start: u64, end: u64) -> bool {
    let i = covered.partition_point(|c| c.1 <= start);
    covered.get(i).map(|c| c.0 < end).unwrap_or(false)
}

/// Find all strings in an object.
pub fn collect(obj: &Obj, data: &[u8], opts: &Options, syms: &SymMap) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    let mut covered: Vec<(u64, u64)> = Vec::new();
    // Dalvik DEX: extract structured MUTF-8 strings from the DEX string pool,
    // distinguishing bytecode `const-string` literals (`dex-const`) from pool metadata.
    if let Some(dex) = obj.dex() {
        let mut const_refs: std::collections::HashMap<u32, Vec<(u64, String)>> = Default::default();
        for cls in &dex.classes {
            let (_, simple) = cls.package_and_simple_name();
            for m in cls.all_methods() {
                let Some(code) = &m.code else { continue };
                let mname = dex
                    .method_id(m)
                    .map(|mid| mid.name.as_str())
                    .unwrap_or("unknown");
                let label = format!("{simple}.{mname}");
                for ins in crate::dex::bytecode::decode(&code.insns) {
                    if let crate::dex::bytecode::Operand::String(sidx) = ins.operand {
                        let addr = code.code_offset + (ins.pc as u64) * 2;
                        const_refs.entry(sidx).or_default().push((addr, label.clone()));
                    }
                }
            }
        }
        for (idx, text) in dex.strings.iter().enumerate() {
            let idx_u32 = idx as u32;
            let refs = const_refs.get(&idx_u32);
            if refs.is_none() && text.len() < opts.scan.min_len {
                continue;
            }
            let xrefs = if opts.xrefs {
                refs.map(|r| {
                    r.iter()
                        .take(32)
                        .map(|(a, lbl)| (*a, lbl.clone(), "code", 0))
                        .collect()
                })
                .unwrap_or_default()
            } else {
                Vec::new()
            };
            found.push(Found {
                file_off: None,
                vma: Some(idx as u64),
                section: None,
                region: ".dex".into(),
                byte_len: text.len(),
                enc: Enc::Utf8,
                origin: if refs.is_some() { "dex-const" } else { "dex-pool" }.into(),
                text: text.clone(),
                xrefs,
            });
        }
        return found;
    }

    // A DOS program: its parts as themselves, the load module's strings
    // at their offsets in it.
    if obj.format_name == "msdos"
        && let Some((parts, _)) = crate::mz::file_layout(data)
    {
        own_parts(data, &parts, opts, &mut found, true);
        found.sort_by_key(|a| (a.file_off, a.enc));
        if opts.xrefs {
            attach_xrefs(obj, syms, &mut found);
        }
        return found;
    }
    let file = match obj.file.as_ref() {
        Some(f) => f,
        None => {
            // Raw binary input: one region.
            let Some(sec) = obj.sections.first() else {
                return found;
            };
            let mut hits = Vec::new();
            opts.scan.scan(data, &mut hits);
            for h in hits {
                found.push(Found {
                    file_off: Some(h.start as u64),
                    vma: Some(sec.vma + h.start as u64),
                    section: None,
                    region: sec.name.clone(),
                    byte_len: h.end - h.start,
                    enc: h.enc,
                    origin: sec.name.clone(),
                    text: h.text,
                    xrefs: Vec::new(),
                });
            }
            if opts.scan.xor {
                for (h, key) in scan::xored(&sec.data, opts.scan.min_len) {
                    let rel = h.start as u64;
                    found.push(Found {
                        file_off: Some(sec.file_off + rel),
                        vma: Some(sec.vma + rel),
                        section: sec.index,
                        region: sec.name.clone(),
                        byte_len: h.end - h.start,
                        enc: h.enc,
                        origin: format!("{} XOR {key:#04x}", sec.name),
                        text: h.text,
                        xrefs: Vec::new(),
                    });
                }
            }
            if opts.scan.add {
                for (h, key) in scan::added(&sec.data, opts.scan.min_len) {
                    let rel = h.start as u64;
                    found.push(Found {
                        file_off: Some(sec.file_off + rel),
                        vma: Some(sec.vma + rel),
                        section: sec.index,
                        region: sec.name.clone(),
                        byte_len: h.end - h.start,
                        enc: h.enc,
                        origin: format!("{} ADD {key:#04x}", sec.name),
                        text: h.text,
                        xrefs: Vec::new(),
                    });
                }
            }
            return found;
        }
    };

    // Structured strings (PE).
    let mut pe_headers = None;
    match file {
        object::File::Pe32(f) => {
            pe_structured(f, &opts.scan, &mut found, &mut covered, &mut pe_headers)
        }
        object::File::Pe64(f) => {
            pe_structured(f, &opts.scan, &mut found, &mut covered, &mut pe_headers)
        }
        _ => {}
    }
    covered.sort();
    // Merge overlapping covered ranges for the binary search in `overlaps`.
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in covered {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }

    let regs = regions(file, data.len() as u64);
    let region_of = |off: u64| regs.iter().find(|r| off >= r.start && off < r.end);

    // Label structured strings with their region.
    for f in &mut found {
        if let Some(r) = f.file_off.and_then(region_of) {
            f.region = r.name.clone();
            f.section = r.index;
        }
    }

    // Raw scan of every region.
    for r in &regs {
        let bytes = &data[r.start as usize..r.end as usize];
        let mut hits = Vec::new();
        opts.scan.scan(bytes, &mut hits);
        for h in hits {
            let start = r.start + h.start as u64;
            let end = r.start + h.end as u64;
            if overlaps(&merged, start, end) {
                continue;
            }
            let rel = h.start as u64;
            let vma = match r.vma {
                Some(v) if rel < r.mapped_len => Some(v + rel),
                Some(_) => None,
                None => gap_vma(obj, pe_headers, start),
            };
            found.push(Found {
                file_off: Some(start),
                vma,
                section: r.index,
                region: r.name.clone(),
                byte_len: h.end - h.start,
                enc: h.enc,
                origin: r.name.clone(),
                text: h.text,
                xrefs: Vec::new(),
            });
        }
        // Text hidden by XOR with one byte: said so in its origin. In data,
        // resources and what follows the image only (code, and tables
        // such as Go's line table, XORed read as words too often).
        let code_region = obj.sections.iter().any(|s| s.code && s.name == r.name)
            || r.name.contains("pclntab")
            || r.name == "(headers)";
        if opts.scan.xor && !code_region {
            for (h, key) in scan::xored(bytes, opts.scan.min_len) {
                let rel = h.start as u64;
                let start = r.start + rel;
                let vma = match r.vma {
                    Some(v) if rel < r.mapped_len => Some(v + rel),
                    Some(_) => None,
                    None => gap_vma(obj, pe_headers, start),
                };
                found.push(Found {
                    file_off: Some(start),
                    vma,
                    section: r.index,
                    region: r.name.clone(),
                    byte_len: h.end - h.start,
                    enc: h.enc,
                    origin: format!("{} XOR {key:#04x}", r.name),
                    text: h.text,
                    xrefs: Vec::new(),
                });
            }
        }
        if opts.scan.add && !code_region {
            for (h, key) in scan::added(bytes, opts.scan.min_len) {
                let rel = h.start as u64;
                let start = r.start + rel;
                let vma = match r.vma {
                    Some(v) if rel < r.mapped_len => Some(v + rel),
                    Some(_) => None,
                    None => gap_vma(obj, pe_headers, start),
                };
                found.push(Found {
                    file_off: Some(start),
                    vma,
                    section: r.index,
                    region: r.name.clone(),
                    byte_len: h.end - h.start,
                    enc: h.enc,
                    origin: format!("{} ADD {key:#04x}", r.name),
                    text: h.text,
                    xrefs: Vec::new(),
                });
            }
        }
    }

    if let Some(own) = obj.own
        && !crate::switches::on("KIRE_LX_OWN_STRINGS_OFF")
    {
        lx_own(own, opts, &mut found);
    }
    if !opts.only.is_empty() {
        found.retain(|f| opts.only.contains(&f.region));
    }
    // Structured strings are reported whatever their length, but only in the
    // requested encodings.
    let enc_on = |e: Enc| match e {
        Enc::Ascii => opts.scan.ascii || opts.scan.utf8,
        Enc::Utf8 => opts.scan.utf8,
        Enc::Utf16Le => opts.scan.utf16le,
        Enc::Utf16Be => opts.scan.utf16be,
        Enc::Utf32Le => opts.scan.utf32le,
        Enc::Utf32Be => opts.scan.utf32be,
    };
    found.retain(|f| enc_on(f.enc));
    found.sort_by_key(|a| (a.file_off, a.enc));

    if opts.xrefs {
        attach_xrefs(obj, syms, &mut found);
    }
    found
}

/// An OS/2 LX executable's strings by its own file offsets, not the PE
/// image it is read as: those in its objects' pages moved to where the
/// pages are in the file (none from a page the file doesn't hold: a
/// zero-filled one); the rebuilt image's own (its headers' section names,
/// `.idata`'s import names made from ordinals, the `.rsolx` note) left
/// out, as they aren't in the file; and the file's other parts scanned as
/// themselves (its header and loader section with the module's name, the
/// fixup section with the imported modules' names, the non-resident
/// names, the overlay).
fn lx_own(own: &[u8], opts: &Options, found: &mut Vec<Found>) {
    let Some((parts, _)) = crate::lx::file_layout(own) else {
        return;
    };
    let paged: Vec<(u64, u64, u64)> = parts
        .iter()
        .filter_map(|(s, e, _, at)| at.map(|a| (a, e - s, *s)))
        .collect();
    let in_file = |vma: u64| {
        paged
            .iter()
            .find(|(a, n, _)| vma >= *a && vma < a + n)
            .map(|(a, _, s)| s + (vma - a))
    };
    found.retain_mut(|f| {
        if !f.region.starts_with("OBJ") {
            return false;
        }
        match f.vma.and_then(in_file) {
            Some(o) => {
                f.file_off = Some(o);
                true
            }
            None => false,
        }
    });
    own_parts(own, &parts, opts, found, false);
}

/// A file's parts scanned as themselves (and what lies between them):
/// those with an address (`FilePart`'s last) given addresses from it, or
/// left out (`loaded` false: found in the image already).
fn own_parts(
    own: &[u8],
    parts: &[crate::lx::FilePart],
    opts: &Options,
    found: &mut Vec<Found>,
    loaded: bool,
) {
    let mut areas: Vec<(u64, u64, String, Option<u64>)> = Vec::new();
    let mut pos = 0u64;
    let mut sorted: Vec<&crate::lx::FilePart> = parts.iter().collect();
    sorted.sort_by_key(|p| p.0);
    for (s, e, what, at) in sorted {
        if *s > pos {
            areas.push((pos, *s, "(file)".into(), None));
        }
        pos = pos.max(*e);
        if at.is_some() && !loaded {
            continue;
        }
        let name = if what.starts_with("overlay") {
            "(overlay)".to_string()
        } else if what.starts_with("object") || what.starts_with("load module") {
            // (An iterated or compressed page: its bytes as they are.)
            what.split(" (").next().unwrap_or(what).to_string()
        } else {
            format!("({})", what.split(" (").next().unwrap_or(what))
        };
        areas.push((*s, *e, name, *at));
    }
    if pos < own.len() as u64 {
        areas.push((pos, own.len() as u64, "(overlay)".into(), None));
    }
    for (s, e, name, at) in areas {
        let mut hits = Vec::new();
        opts.scan.scan(&own[s as usize..e as usize], &mut hits);
        for h in hits {
            found.push(Found {
                file_off: Some(s + h.start as u64),
                vma: at.map(|a| a + h.start as u64),
                section: None,
                region: name.clone(),
                byte_len: h.end - h.start,
                enc: h.enc,
                origin: name.clone(),
                text: h.text,
                xrefs: Vec::new(),
            });
        }
    }
}

/// Strings the code builds with stores (`mov qword [rdi], 0x6f77206f6c6c6568`
/// and so on; see `decompile::built`), added to `found`: at the first
/// instruction that writes one, in its code section, with the
/// instructions that write it as its references (`store`).
pub fn add_built(
    obj: &Obj,
    opts: &Options,
    syms: &SymMap,
    built: &[crate::decompile::BuiltString],
    found: &mut Vec<Found>,
) {
    for b in built {
        let enc = match b.unit {
            1 if b.text.is_ascii() => Enc::Ascii,
            1 => Enc::Utf8,
            2 => Enc::Utf16Le,
            _ => Enc::Utf32Le,
        };
        let on = match enc {
            Enc::Ascii => opts.scan.ascii || opts.scan.utf8,
            Enc::Utf8 => opts.scan.utf8,
            Enc::Utf16Le => opts.scan.utf16le,
            Enc::Utf32Le => opts.scan.utf32le,
            _ => false,
        };
        let Some(&first) = b.addrs.first() else {
            continue;
        };
        if !on || b.text.chars().count() < opts.scan.min_len {
            continue;
        }
        let sec = obj.sections.iter().find(|s| s.code && s.contains(first));
        let region = sec.map(|s| s.name.clone()).unwrap_or_default();
        if !opts.only.is_empty() && !opts.only.contains(&region) {
            continue;
        }
        let xrefs = b
            .addrs
            .iter()
            .map(|&a| (a, syms.lookup(obj, a, sec).unwrap_or_default(), "store", 0))
            .collect();
        found.push(Found {
            file_off: None,
            vma: Some(first),
            section: sec.and_then(|s| s.index),
            region,
            byte_len: b.bytes,
            enc,
            origin: "built by code".into(),
            text: b.text.clone(),
            xrefs,
        });
    }
}

fn pe_structured<Pe: object::read::pe::ImageNtHeaders>(
    f: &object::read::pe::PeFile<'_, Pe>,
    cfg: &ScanConfig,
    found: &mut Vec<Found>,
    covered: &mut Vec<(u64, u64)>,
    pe_headers: &mut Option<(u64, u64)>,
) {
    let img = pe::PeImage::new(f);
    *pe_headers = Some((img.image_base, img.size_of_headers));
    let mut c = pe::Collector { found, covered };
    let dirs = f.data_directories();
    if let Some(d) = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE) {
        let (rva, size) = (
            d.virtual_address.get(object::LittleEndian),
            d.size.get(object::LittleEndian),
        );
        if rva != 0 && size != 0 {
            pe::resources(&img, rva, size, cfg, &mut c);
        }
    }
    if let Some(d) = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
        let rva = d.virtual_address.get(object::LittleEndian);
        if rva != 0 {
            pe::dotnet(&img, rva, &mut c);
        }
    }
    pe::imports_exports(f, &img, &mut c);
}

fn attach_xrefs(obj: &Obj, syms: &SymMap, found: &mut [Found]) {
    let refs = xrefs::collect(obj);
    if refs.is_empty() {
        return;
    }
    // Strings ordered by (section key, address) for lookup.
    // Section keys as plain numbers (usize::MAX = whole address space).
    let sk = |s: Option<SectionIndex>| s.map(|i| i.0).unwrap_or(usize::MAX);
    let mut index: Vec<(usize, u64, u64, usize)> = found
        .iter()
        .enumerate()
        .filter_map(|(i, f)| {
            let v = f.vma?;
            let key = if obj.relocatable {
                sk(f.section)
            } else {
                usize::MAX
            };
            Some((key, v, v + f.byte_len.max(1) as u64, i))
        })
        .collect();
    index.sort();
    for r in refs {
        let key = if obj.relocatable {
            sk(r.target_section)
        } else {
            usize::MAX
        };
        // Pointer-sized data values only count when they point into a section.
        // Last string starting at or before the target in this key space.
        let pos = index.partition_point(|e| (e.0, e.1) <= (key, r.target));
        let Some(&(k, start, end, i)) = pos.checked_sub(1).and_then(|p| index.get(p)) else {
            continue;
        };
        if k != key || r.target < start || r.target >= end {
            continue;
        }
        if r.kind == xrefs::RefKind::Data && found[i].section.is_none() {
            continue;
        }
        let cur = r.from_section.and_then(|s| obj.section_by_index(s));
        let label = syms.lookup(obj, r.from, cur).unwrap_or_default();
        found[i]
            .xrefs
            .push((r.from, label, r.kind.name(), r.target - start));
    }
    // A scanned run often picks up a stray character before the real string
    // (e.g. the tail of the previous one). If every reference points past the
    // start, the string really begins at the first referenced byte.
    for f in found.iter_mut() {
        let Some(k) = f.xrefs.iter().map(|x| x.3).min() else {
            continue;
        };
        if k == 0 || k as usize >= f.byte_len {
            continue;
        }
        if let Some(chars) = char_index(f.enc, &f.text, k as usize) {
            f.text = f.text.chars().skip(chars).collect();
            f.byte_len -= k as usize;
            f.vma = f.vma.map(|v| v + k);
            f.file_off = f.file_off.map(|o| o + k);
            for x in &mut f.xrefs {
                x.3 -= k;
            }
        }
    }
}

/// Number of characters in the first `bytes` bytes of an encoded string, if
/// that is a character boundary.
fn char_index(enc: Enc, text: &str, bytes: usize) -> Option<usize> {
    let mut pos = 0;
    for (i, c) in text.chars().enumerate() {
        if pos == bytes {
            return Some(i);
        }
        if pos > bytes {
            return None;
        }
        pos += match enc {
            Enc::Ascii | Enc::Utf8 => c.len_utf8(),
            Enc::Utf16Le | Enc::Utf16Be => c.len_utf16() * 2,
            Enc::Utf32Le | Enc::Utf32Be => 4,
        };
    }
    None
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Quote and escape a string for the text listing.
pub(crate) fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn print(obj: &Obj, opts: &Options, found: &[Found], out: &mut String) {
    let w = obj.addr_digits();
    match opts.format {
        Format::Text => {
            let _ = writeln!(
                out,
                "Strings (minimum length {}; encodings: {}):",
                opts.scan.min_len,
                opts.scan.names().join(", ")
            );
            if found.is_empty() {
                out.push_str("no strings\n\n");
                return;
            }
            let ow = found
                .iter()
                .map(|f| f.origin.chars().count())
                .max()
                .unwrap_or(6)
                .clamp(6, 40);
            let _ = writeln!(
                out,
                "{:<w$}  {:<8}  {:<8}  {:<ow$}  String",
                "Address", "File off", "Encoding", "Origin"
            );
            for f in found {
                let addr = match f.vma {
                    Some(v) => format!("{v:0w$x}"),
                    None => format!("{:<w$}", "-"),
                };
                let off = match f.file_off {
                    Some(o) => format!("{o:08x}"),
                    None => format!("{:<8}", "-"),
                };
                let _ = writeln!(
                    out,
                    "{addr}  {off}  {:<8}  {:<ow$}  {}",
                    f.enc.name(),
                    f.origin,
                    quote(&f.text)
                );
                if !f.xrefs.is_empty() {
                    let list: Vec<String> = f
                        .xrefs
                        .iter()
                        .map(|(a, l, k, o)| {
                            let mut s = format!("{a:x}");
                            if !l.is_empty() {
                                s.push(' ');
                                s.push_str(l);
                            }
                            let mut notes = Vec::new();
                            if *k != "code" {
                                notes.push(k.to_string());
                            }
                            if *o != 0 {
                                notes.push(format!("+0x{o:x} into string"));
                            }
                            if !notes.is_empty() {
                                s.push_str(&format!(" ({})", notes.join(", ")));
                            }
                            s
                        })
                        .collect();
                    let _ = writeln!(out, "{:w$}  xrefs: {}", "", list.join(", "));
                }
            }
            out.push('\n');
        }
        Format::Json => {
            let _ = write!(
                out,
                "{{\"file\":{},\"format\":{},\"strings\":[",
                json_str(&obj.path),
                json_str(&obj.format_name)
            );
            for (i, f) in found.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let addr = f
                    .vma
                    .map(|v| format!("\"0x{v:x}\""))
                    .unwrap_or_else(|| "null".into());
                let off = f
                    .file_off
                    .map(|o| o.to_string())
                    .unwrap_or_else(|| "null".into());
                let _ = write!(
                    out,
                    "\n{{\"address\":{addr},\"file_offset\":{off},\"size\":{},\"encoding\":\"{}\",\"section\":{},\"origin\":{},\"string\":{},\"xrefs\":[",
                    f.byte_len,
                    f.enc.name(),
                    json_str(&f.region),
                    json_str(&f.origin),
                    json_str(&f.text)
                );
                for (j, (a, l, k, o)) in f.xrefs.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    let sym = l.trim_start_matches('<').trim_end_matches('>');
                    let _ = write!(
                        out,
                        "{{\"address\":\"0x{a:x}\",\"symbol\":{},\"kind\":\"{k}\",\"offset\":{o}}}",
                        json_str(sym)
                    );
                }
                out.push_str("]}");
            }
            out.push_str("\n]}\n");
        }
        Format::Csv => {
            out.push_str("file,address,file_offset,size,encoding,section,origin,string,xrefs\n");
            for f in found {
                let xr: Vec<String> = f
                    .xrefs
                    .iter()
                    .map(|(a, l, _, _)| {
                        format!(
                            "0x{a:x}{}",
                            if l.is_empty() {
                                String::new()
                            } else {
                                format!(" {l}")
                            }
                        )
                    })
                    .collect();
                let _ = writeln!(
                    out,
                    "{},{},{},{},{},{},{},{},{}",
                    csv_field(&obj.path),
                    f.vma.map(|v| format!("0x{v:x}")).unwrap_or_default(),
                    f.file_off.map(|o| o.to_string()).unwrap_or_default(),
                    f.byte_len,
                    f.enc.name(),
                    csv_field(&f.region),
                    csv_field(&f.origin),
                    csv_field(&f.text),
                    csv_field(&xr.join(" "))
                );
            }
        }
    }
}

/// What a PE's resources say, by kind and id, as a decompiler comment
/// gives it: string `2001` -> `"Open which database?"`, menu item `1003`
/// -> `menu "&Help > &About..."`, dialog `101` -> `dialog "About GUI
/// test"`, a dialog's control -> `control "OK" of dialog 101`. Empty for
/// other formats.
/// A PE's resources: type and name (`#N` for a number), language, and
/// their data's address relative to the image, and size.
pub fn resource_entries(obj: &Obj) -> Vec<(String, String, u16, u32, u32)> {
    let get = |dirs: object::read::pe::DataDirectories, img: pe::PeImage| {
        let Some(d) = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE) else {
            return Vec::new();
        };
        let (rva, size) = (
            d.virtual_address.get(object::LittleEndian),
            d.size.get(object::LittleEndian),
        );
        if rva == 0 || size == 0 {
            return Vec::new();
        }
        pe::leaves(&img, rva, size)
    };
    match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => get(f.data_directories(), pe::PeImage::new(f)),
        Some(object::File::Pe64(f)) => get(f.data_directories(), pe::PeImage::new(f)),
        _ => Vec::new(),
    }
}

pub fn resource_texts(obj: &Obj) -> crate::hmap::HashMap<(ResKind, u64), String> {
    let mut out = crate::hmap::HashMap::default();
    let mut found: Vec<Found> = Vec::new();
    let mut covered = Vec::new();
    let Ok(cfg) = ScanConfig::parse("default", 1, false) else {
        return out;
    };
    let mut scan = |dirs: object::read::pe::DataDirectories, img: pe::PeImage| {
        if let Some(d) = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE) {
            let (rva, size) = (
                d.virtual_address.get(object::LittleEndian),
                d.size.get(object::LittleEndian),
            );
            if rva != 0 && size != 0 {
                let mut c = pe::Collector {
                    found: &mut found,
                    covered: &mut covered,
                };
                pe::resources(&img, rva, size, &cfg, &mut c);
            }
        }
    };
    match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => scan(f.data_directories(), pe::PeImage::new(f)),
        Some(object::File::Pe64(f)) => scan(f.data_directories(), pe::PeImage::new(f)),
        _ => return out,
    }
    // (Menus: the popup an item is under, as the order gives it.)
    let mut popup: Option<String> = None;
    let clean = |t: &str| t.replace('\t', " ").trim().to_string();
    // Dialog controls by id: (text, dialog), each dialog's.
    let mut controls: std::collections::BTreeMap<u64, Vec<(String, u64)>> = Default::default();
    for f in &found {
        let (head, what) = f.origin.split_once(':').unwrap_or((f.origin.as_str(), ""));
        let parts: Vec<&str> = head.split('/').collect();
        if parts.len() < 2 {
            continue;
        }
        let Ok(id) = parts[1].parse::<u64>() else {
            continue;
        };
        match (parts[0], what) {
            ("RT_STRING", _) => {
                out.entry((ResKind::String, id))
                    .or_insert_with(|| quote(&f.text));
            }
            ("RT_MENU", "popup") => popup = Some(clean(&f.text)),
            ("RT_MENU", w) if w.starts_with("item ") => {
                if let Ok(item) = w[5..].parse::<u64>() {
                    let path = match &popup {
                        Some(p) => format!("{p} > {}", clean(&f.text)),
                        None => clean(&f.text),
                    };
                    out.entry((ResKind::Command, item))
                        .or_insert_with(|| format!("menu \"{path}\""));
                }
            }
            ("RT_DIALOG", "caption") => {
                out.entry((ResKind::Dialog, id))
                    .or_insert_with(|| format!("dialog \"{}\"", clean(&f.text)));
            }
            ("RT_DIALOG", w) if w.starts_with("control ") && !w.ends_with(" class") => {
                if let Ok(c) = w[8..].parse::<u64>()
                    && c != 0xffff_ffff
                    && c != 0xffff
                    && !f.text.trim().is_empty()
                {
                    controls.entry(c).or_default().push((clean(&f.text), id));
                    out.entry((ResKind::Control(id), c))
                        .or_insert_with(|| format!("control \"{}\"", clean(&f.text)));
                }
            }
            _ => {}
        }
        if parts[0] != "RT_MENU" {
            popup = None;
        }
    }
    // A control id in one dialog: that control. In several with one text:
    // that text. Else (`1` is every dialog's OK button) the standard id's
    // name, or nothing: which dialog can't be told by the id.
    for (c, mut is) in controls {
        is.dedup();
        let text = if is.len() == 1 {
            Some(format!("control \"{}\" of dialog {}", is[0].0, is[0].1))
        } else if is.iter().all(|x| x.0 == is[0].0) {
            Some(format!("control \"{}\" ({} dialogs)", is[0].0, is.len()))
        } else {
            STANDARD_IDS
                .get((c as usize).wrapping_sub(1))
                .map(|n| n.to_string())
        };
        if let Some(t) = text {
            out.entry((ResKind::Command, c)).or_insert(t);
        }
    }
    out
}

/// The name Windows gives dialog box command id `c` (`IDOK` for 1).
pub fn standard_id(c: u64) -> Option<&'static str> {
    STANDARD_IDS.get((c as usize).wrapping_sub(1)).copied()
}

/// The dialog box command ids Windows defines (`IDOK` is 1).
const STANDARD_IDS: [&str; 7] = [
    "IDOK", "IDCANCEL", "IDABORT", "IDRETRY", "IDIGNORE", "IDYES", "IDNO",
];

/// The kinds of resource ids a decompiler comment names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResKind {
    String,
    Dialog,
    /// A menu item's or a dialog control's id (`WM_COMMAND`'s).
    Command,
    /// A control's id in one dialog (by the dialog's id).
    Control(u64),
}
