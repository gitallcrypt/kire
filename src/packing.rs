//! Whether a binary is packed: its code compressed or encrypted, unpacked
//! by a stub when it runs (UPX, ASPack, MPRESS, Themida, ...), or a
//! self-extractor whose payload rides after the image (NSIS, Inno Setup,
//! a ZIP or 7-Zip archive). A packer named by its marks (section names,
//! `UPX!`) is certain; otherwise the signs of one (code that can't be
//! read: high entropy; a section empty in the file but large in memory;
//! the entry point outside the usual code; a handful of imports, the ones
//! a stub needs) make it probable. Given as facts of how the binary was
//! built (`--build`, `capabilities`).

use object::{Object, ObjectSection};

use crate::build::Fact;
use crate::model::Obj;

/// Section names packers and protectors leave, and who.
const SECTIONS: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    ("UPX2", "UPX"),
    (".UPX0", "UPX"),
    (".UPX1", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    ("ASPack", "ASPack"),
    (".petite", "Petite"),
    ("petite", "Petite"),
    ("MPRESS1", "MPRESS"),
    ("MPRESS2", "MPRESS"),
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".nsp0", "NsPack"),
    (".nsp1", "NsPack"),
    (".nsp2", "NsPack"),
    ("nsp0", "NsPack"),
    ("nsp1", "NsPack"),
    ("PEC2", "PECompact"),
    ("PEC2TO", "PECompact"),
    ("PECompact2", "PECompact"),
    ("pec1", "PECompact"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vlizer", "Code Virtualizer"),
    (".rtcod", "Code Virtualizer"),
    (".rtdat", "Code Virtualizer"),
    (".oreans", "Oreans Protector"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".enigma1", "Enigma Protector"),
    (".enigma2", "Enigma Protector"),
    (".packed", "RLPack"),
    (".RLPack", "RLPack"),
    ("FSG!", "FSG"),
    (".yP", "Y0da Protector"),
    (".y0da", "Y0da Protector"),
    ("kkrunchy", "kkrunchy"),
    (".MaskPE", "MaskPE"),
    (".perplex", "Perplex PE-Protector"),
    ("BitArts", "Crunch"),
    (".boom", "The Boomerang"),
    ("ProCrypt", "ProCrypt"),
    (".spack", "Simple Pack"),
    (".pelock", "PELock"),
    (".ccg", "CCG"),
    (".neolite", "NeoLite"),
    (".neolit", "NeoLite"),
    ("pebundle", "PEBundle"),
    ("PEBundle", "PEBundle"),
    (".WWPACK", "WWPack32"),
    (".mackt", "ImpRec"),
    (".svkp", "SVK Protector"),
    (".ASPack", "ASPack"),
    ("_winzip_", "WinZip self-extractor"),
    (".sforce3", "StarForce"),
    (".dyamarC", "DYAMAR"),
    (".gentee", "Gentee installer"),
];

/// What an overlay (the bytes after the image) starts with, or holds near
/// its start, and what it is.
const OVERLAYS: &[(&[u8], &str)] = &[
    (b"PK\x03\x04", "a ZIP archive"),
    (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive"),
    (b"Rar!\x1a\x07", "a RAR archive"),
    (b"MSCF\0\0\0\0", "a cabinet (MSCF)"),
    (b"NullsoftInst", "an NSIS installer's data"),
    (b"Inno Setup", "an Inno Setup installer's data"),
    (b"zlb\x1a", "an Inno Setup installer's data"),
    (b"\x1f\x8b\x08", "gzip data"),
    (b"BZh", "bzip2 data"),
    (b"\xfd7zXZ\0", "XZ data"),
    (b"\x28\xb5\x2f\xfd", "Zstandard data"),
    (b"ISc(", "an InstallShield cabinet"),
    (b"SZDD", "a compressed file (SZDD)"),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "an OLE compound file (an MSI?)",
    ),
];

/// Shannon entropy in bits a byte (0 to 8).
pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = [0u64; 256];
    for &x in b {
        n[x as usize] += 1;
    }
    let len = b.len() as f64;
    n.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Where the image ends in the file (the end of the last section's raw
/// bytes; the headers' where it has none).
fn image_end(obj: &Obj) -> u64 {
    let Some(file) = obj.file.as_ref() else {
        return obj.data.len() as u64;
    };
    let mut end = 0u64;
    for s in file.sections() {
        if let Some((off, size)) = s.file_range() {
            end = end.max(off.saturating_add(size));
        }
    }
    // (And the segments: an ELF file without section headers, UPX's, is
    // all segments.)
    use object::ObjectSegment;
    for s in file.segments() {
        let (off, size) = s.file_range();
        end = end.max(off.saturating_add(size));
    }
    // (ELF: the section header table, usually last.)
    if obj.is_elf()
        && let Some(e) = elf_section_headers_end(obj.data)
    {
        end = end.max(e);
    }
    // (PE: the certificate table and a COFF symbol table, MinGW's, are
    // after the sections, not an overlay.)
    if let object::File::Pe32(_) | object::File::Pe64(_) = file {
        if let Some((off, size)) = pe_certificates(obj.data)
            && off >= end
        {
            end = end.max(off.saturating_add(size));
        }
        if let Some(e) = coff_symbols_end(obj.data)
            && e <= obj.data.len() as u64
        {
            end = end.max(e);
        }
    }
    end
}

/// An ELF file's loaded segments (little-endian): virtual address, bytes
/// in the file, bytes in memory, flags (1: executable).
fn elf_loads(d: &[u8]) -> Vec<(u64, u64, u64, u32)> {
    let mut out = Vec::new();
    if d.len() < 64 || &d[..4] != b"\x7fELF" || d[5] != 1 {
        return out;
    }
    let u16_at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u64);
    let u32_at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let u64_at = |o: usize| {
        d.get(o..o + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    };
    let wide = d[4] == 2;
    let (Some(phoff), Some(phentsize), Some(phnum)) = (
        if wide { u64_at(32) } else { u32_at(28) },
        u16_at(if wide { 54 } else { 42 }),
        u16_at(if wide { 56 } else { 44 }),
    ) else {
        return out;
    };
    for i in 0..phnum.min(256) {
        let o = (phoff + i * phentsize) as usize;
        if u32_at(o) != Some(1) {
            continue;
        }
        let ph = if wide {
            (u64_at(o + 16), u64_at(o + 32), u64_at(o + 40), u32_at(o + 4))
        } else {
            (u32_at(o + 8), u32_at(o + 16), u32_at(o + 20), u32_at(o + 24))
        };
        if let (Some(v), Some(f), Some(m), Some(fl)) = ph {
            out.push((v, f, m, fl as u32));
        }
    }
    out
}

/// Where an ELF file's section header table ends.
fn elf_section_headers_end(d: &[u8]) -> Option<u64> {
    let b64 = *d.get(4)? == 2;
    let le = *d.get(5)? == 1;
    let rd = |at: usize, n: usize| -> Option<u64> {
        let b = d.get(at..at + n)?;
        let mut v = 0u64;
        for i in 0..n {
            let x = if le { b[n - 1 - i] } else { b[i] };
            v = v << 8 | x as u64;
        }
        Some(v)
    };
    let (off, ent, num) = if b64 {
        (rd(0x28, 8)?, rd(0x3a, 2)?, rd(0x3c, 2)?)
    } else {
        (rd(0x20, 4)?, rd(0x2e, 2)?, rd(0x30, 2)?)
    };
    (off != 0).then(|| off + ent * num)
}

/// Where a PE's COFF symbol table and its string table end.
fn coff_symbols_end(d: &[u8]) -> Option<u64> {
    let e = u32::from_le_bytes(d.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let ptr = u32::from_le_bytes(d.get(e + 12..e + 16)?.try_into().ok()?) as usize;
    let n = u32::from_le_bytes(d.get(e + 16..e + 20)?.try_into().ok()?) as usize;
    if ptr == 0 {
        return None;
    }
    let strings = ptr.checked_add(n.checked_mul(18)?)?;
    let len = u32::from_le_bytes(d.get(strings..strings + 4)?.try_into().ok()?) as usize;
    Some((strings + len.max(4)) as u64)
}

/// A PE's certificate table (file offset, size), from its data directory.
fn pe_certificates(d: &[u8]) -> Option<(u64, u64)> {
    let e = u32::from_le_bytes(d.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let opt = e + 24;
    let magic = u16::from_le_bytes(d.get(opt..opt + 2)?.try_into().ok()?);
    let dirs = opt + if magic == 0x20b { 112 } else { 96 };
    let at = dirs + 4 * 8;
    let off = u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as u64;
    let size = u32::from_le_bytes(d.get(at + 4..at + 8)?.try_into().ok()?) as u64;
    (off != 0 && size != 0).then_some((off, size))
}

/// The facts: who packed it (certain), or that it seems packed and why
/// (probable), and what rides after the image.
pub fn facts(obj: &Obj, out: &mut Vec<Fact>) {
    if crate::switches::on("KIRE_PACKING_OFF") || obj.relocatable {
        return;
    }
    let Some(file) = obj.file.as_ref() else {
        return;
    };
    // (A file unpacked here: what it came from, and no longer packed.)
    if let Some(n) = crate::unpack::note_of(obj) {
        out.push(Fact {
            what: "unpacked",
            value: n,
            certain: true,
            source: ".rsounp section".into(),
        });
        return;
    }
    let fact = |what: &'static str, value: String, certain: bool, source: String| Fact {
        what,
        value,
        certain,
        source,
    };
    // Named by its marks.
    let mut named: Vec<(&str, String)> = Vec::new();
    for s in &obj.sections {
        if let Some((_, who)) = SECTIONS.iter().find(|(n, _)| s.name == *n) {
            match named.iter_mut().find(|(w, _)| w == who) {
                Some((_, ss)) => {
                    ss.push_str(", ");
                    ss.push_str(&s.name);
                }
                None => named.push((who, s.name.clone())),
            }
        }
    }
    // (Microsoft's Warbird: code in writable and executable `PAGEwx1`,
    // `PAGEwx2`... sections, some of them encrypted until run (ClipSp.sys:
    // `PAGEwx3`-`PAGEwx6` at entropy 7.75-7.96). Change 646,
    // `KIRE_WARBIRD_OFF`.)
    if !crate::switches::on("KIRE_WARBIRD_OFF") {
        let wx: Vec<&crate::model::Section<'_>> = obj
            .sections
            .iter()
            .filter(|s| s.name.starts_with("PAGEwx") && s.name[6..].chars().all(|c| c.is_ascii_digit()))
            .collect();
        let encrypted: Vec<&str> = wx
            .iter()
            .filter(|s| s.data.len() >= 512 && entropy(&s.data) > 7.5)
            .map(|s| s.name.as_str())
            .collect();
        if !encrypted.is_empty() {
            named.push((
                "Microsoft Warbird",
                format!(
                    "{} (encrypted: {})",
                    wx.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", "),
                    encrypted.join(", ")
                ),
            ));
        }
    }
    // UPX's mark in the first kilobyte: `UPX!` and its version before it
    // (`3.96\0UPX!`).
    let head = &obj.data[..obj.data.len().min(0x400)];
    let upx_mark = head.windows(4).position(|w| w == b"UPX!");
    if upx_mark.is_some() && !named.iter().any(|(w, _)| *w == "UPX") {
        named.push(("UPX", String::new()));
    }
    // (Or its copyright line, which ELF and Mach-O files keep: `$Id: UPX
    // 4.22 Copyright ...`.)
    let id_version = || {
        let at = obj.data.windows(9).position(|w| w == b"$Id: UPX ")? + 9;
        let v: String = obj.data[at..]
            .iter()
            .take(12)
            .take_while(|c| c.is_ascii_digit() || **c == b'.')
            .map(|&c| c as char)
            .collect();
        (v.len() >= 3).then_some(v)
    };
    let upx_version = upx_mark
        .and_then(|p| {
            let before = &head[p.saturating_sub(5)..p];
            let v: String = before
                .iter()
                .take_while(|c| **c != 0)
                .map(|&c| c as char)
                .collect();
            (v.len() >= 3 && v.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(v)
        })
        .or_else(|| upx_mark.and_then(|_| id_version()));
    for (who, sections) in &named {
        let mut value = who.to_string();
        if *who == "UPX"
            && let Some(v) = &upx_version
        {
            value = format!("UPX {v}");
        }
        let mut source = Vec::new();
        if !sections.is_empty() {
            source.push(format!("sections {sections}"));
        }
        if *who == "UPX" && upx_mark.is_some() {
            source.push("its mark `UPX!` in the headers".to_string());
        }
        out.push(fact("packer", value, true, source.join("; ")));
    }
    // The signs.
    let mut signs: Vec<String> = Vec::new();
    let entry = file.entry();
    let code: Vec<_> = obj.sections.iter().filter(|s| s.code).collect();
    for s in &code {
        let e = entropy(&s.data);
        if s.data.len() >= 4096 && e >= 7.2 {
            signs.push(format!(
                "{} ({} bytes of code) has entropy {e:.2}",
                s.name,
                s.data.len()
            ));
        }
        if s.data.is_empty() && s.size >= 4096 {
            signs.push(format!(
                "{} is empty in the file but {} bytes in memory (filled when it runs)",
                s.name, s.size
            ));
        }
    }
    let writable_code: Vec<&str> = code
        .iter()
        .filter(|s| !s.flags.iter().any(|f| f == "READONLY"))
        .map(|s| s.name.as_str())
        .collect();
    let pe = matches!(file, object::File::Pe32(_) | object::File::Pe64(_));
    if pe && !writable_code.is_empty() {
        signs.push(format!("writable code: {}", writable_code.join(", ")));
    }
    if pe && entry != 0 {
        let at = obj.sections.iter().find(|s| s.contains(entry));
        let first_code = code.first().map(|s| s.name.as_str());
        match at {
            None => signs.push(format!("the entry point {entry:#x} is in no section")),
            Some(s) if !s.code => signs.push(format!(
                "the entry point is in {}, not a code section",
                s.name
            )),
            Some(s)
                if Some(s.name.as_str()) != first_code
                    && obj.sections.last().is_some_and(|l| l.name == s.name) =>
            {
                signs.push(format!(
                    "the entry point is in the last section, {}",
                    s.name
                ))
            }
            _ => {}
        }
    }
    // ELF: code only the segments say where it is (the section headers
    // left without it, as packers and protectors leave them), and code
    // segments empty in the file but large in memory.
    if obj.is_elf() {
        let read: Vec<&str> = obj
            .sections
            .iter()
            .filter(|s| s.index.is_none() && s.name.starts_with("segment") && s.code)
            .map(|s| s.name.as_str())
            .collect();
        if !read.is_empty() {
            signs.push(format!(
                "no section header covers the code (read from the segments: {})",
                read.join(", ")
            ));
        }
        for (vaddr, filesz, memsz, flags) in elf_loads(obj.data) {
            if flags & 1 != 0 && filesz == 0 && memsz >= 4096 {
                signs.push(format!(
                    "a code segment at {vaddr:#x} is empty in the file but {memsz} bytes in memory (filled when it runs)"
                ));
            }
        }
    }
    let imports: Vec<String> = crate::build::imported_names(obj);
    if pe && !imports.is_empty() && imports.len() <= 12 {
        let stub = [
            "LoadLibraryA",
            "LoadLibraryW",
            "GetProcAddress",
            "VirtualAlloc",
            "VirtualProtect",
            "ExitProcess",
        ];
        let n = imports
            .iter()
            .filter(|i| stub.contains(&i.as_str()))
            .count();
        if n >= 2 {
            signs.push(format!(
                "{} imports only, {} of them what an unpacking stub needs ({})",
                imports.len(),
                n,
                imports.join(", ")
            ));
        }
    }
    if named.is_empty() {
        // One sign alone is common enough (a resource-only DLL is high in
        // entropy too); two make it probable.
        if signs.len() >= 2 {
            out.push(fact(
                "packer",
                "packed (by what isn't known)".into(),
                false,
                signs.join("; "),
            ));
        }
    } else if !signs.is_empty() {
        out.push(fact(
            "packing",
            signs.join("; "),
            true,
            "sections, entry point, imports".into(),
        ));
    }
    // After the image (but a packer's own data where one is named: UPX
    // keeps an ELF program's compressed blocks past its segments).
    let end = image_end(obj) as usize;
    if end < obj.data.len() && (named.is_empty() || pe) {
        let rest = &obj.data[end..];
        let share = rest.len() as f64 / obj.data.len() as f64;
        let what = OVERLAYS
            .iter()
            .filter_map(|(m, what)| {
                let p = rest[..rest.len().min(0x10000)]
                    .windows(m.len())
                    .position(|w| w == *m)?;
                Some((p, *what))
            })
            .min_by_key(|(p, _)| *p);
        let value = match what {
            Some((0, w)) => format!(
                "{} bytes after the image ({:.0}% of the file): {w}",
                rest.len(),
                share * 100.0
            ),
            Some((p, w)) => format!(
                "{} bytes after the image ({:.0}% of the file): {w} at {:#x} in it",
                rest.len(),
                share * 100.0,
                p
            ),
            None => format!(
                "{} bytes after the image ({:.0}% of the file), entropy {:.2}",
                rest.len(),
                share * 100.0,
                entropy(&rest[..rest.len().min(1 << 20)])
            ),
        };
        // (Large, or an archive: a self-extractor's or installer's payload.)
        if (share >= 0.25 && rest.len() >= 4096) || what.is_some() {
            out.push(fact(
                "overlay",
                value,
                what.is_some(),
                "the file past its last section".into(),
            ));
        }
    }
}
