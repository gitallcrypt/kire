//! A binary's file as bytes: where its headers, sections, signature and
//! overlay (what is past them: an installer's payload) lie; the bytes at a
//! file offset (the header a self-extractor reads from inside the DOS
//! header); inflated (zlib, gzip, raw deflate) from an offset; what is
//! embedded (executables, archives, compressed streams); and a range,
//! inflated or not, carved out and added to the project as a binary of
//! its own (`db file`, MCP `file_bytes` and `carve`, the API's
//! `binary/ID/file` and `binary/ID/carve`).

use std::io::Read;
use std::path::{Path, PathBuf};

use object::{Object, ObjectSection, ObjectSegment};
use rusqlite::Connection;
use serde_json::{Value, json};

/// A part of the file.
#[derive(Clone, Debug)]
pub(crate) struct Region {
    pub start: u64,
    pub end: u64,
    pub what: String,
}

/// The file's parts in order, and where its overlay starts (the file's
/// size when it has none).
pub(crate) fn layout(obj: &crate::model::Obj) -> (Vec<Region>, u64) {
    let len = obj.data.len() as u64;
    let mut parts: Vec<Region> = Vec::new();
    // (16-bit NE executable/DLL or DOS MZ program: headers, segments/load module, overlay.)
    if obj.format_name == "ne-i8086"
        && let Some((p, past)) = crate::ne::file_layout(obj.data)
    {
        let parts = p
            .into_iter()
            .map(|x| Region {
                start: x.0,
                end: x.1,
                what: x.2,
            })
            .collect();
        return (parts, past);
    }
    if obj.format_name == "msdos"
        && let Some((p, past)) = crate::mz::file_layout(obj.data)
    {
        let parts = p
            .into_iter()
            .map(|x| Region {
                start: x.0,
                end: x.1,
                what: x.2,
            })
            .collect();
        return (parts, past);
    }
    let Some(file) = obj.file.as_ref() else {
        return (parts, len);
    };
    let mut image_end = 0u64;
    let mut first = len;
    for s in file.sections() {
        if let Some((off, size)) = s.file_range()
            && size > 0
        {
            let name = s.name().unwrap_or("?");
            parts.push(Region {
                start: off,
                end: off + size,
                what: format!("section {name} (address {:#x})", s.address()),
            });
            image_end = image_end.max(off + size);
            first = first.min(off);
        }
    }
    for g in file.segments() {
        let (off, size) = g.file_range();
        if size > 0 {
            image_end = image_end.max(off + size);
            first = first.min(off);
        }
    }
    if first > 0 && first <= len {
        parts.push(Region {
            start: 0,
            end: first,
            what: "headers".into(),
        });
    }
    // Tables the format keeps past the sections.
    let mut signature: Option<(u64, u64)> = None;
    match file {
        object::File::Pe32(pe) => {
            signature = pe_security(pe.data_directories());
        }
        object::File::Pe64(pe) => {
            signature = pe_security(pe.data_directories());
        }
        object::File::Elf32(e) => {
            let h = e.elf_header();
            let en = e.endian();
            use object::read::elf::FileHeader;
            let end = h.e_shoff(en) as u64 + h.e_shnum(en) as u64 * h.e_shentsize(en) as u64;
            if h.e_shoff(en) > 0 {
                parts.push(Region {
                    start: h.e_shoff(en) as u64,
                    end,
                    what: "section headers".into(),
                });
                image_end = image_end.max(end);
            }
        }
        object::File::Elf64(e) => {
            let h = e.elf_header();
            let en = e.endian();
            use object::read::elf::FileHeader;
            let end = h.e_shoff(en) + h.e_shnum(en) as u64 * h.e_shentsize(en) as u64;
            if h.e_shoff(en) > 0 {
                parts.push(Region {
                    start: h.e_shoff(en),
                    end,
                    what: "section headers".into(),
                });
                image_end = image_end.max(end);
            }
        }
        _ => {}
    }
    image_end = image_end.max(first.min(len));
    let mut overlay = image_end.min(len);
    if let Some((off, size)) = signature
        && off + size <= len
        && off >= image_end
    {
        parts.push(Region {
            start: off,
            end: off + size,
            what: "signature (Authenticode certificates)".into(),
        });
        // (A signature right after the image: no overlay of its own.)
        if off == image_end && off + size == len {
            overlay = len;
        }
    }
    if overlay < len {
        let end = match signature {
            Some((off, _)) if off > overlay => off,
            _ => len,
        };
        parts.push(Region {
            start: overlay,
            end,
            what: "overlay (past the image: not loaded)".into(),
        });
    }
    parts.sort_by_key(|r| (r.start, r.end));
    (parts, overlay)
}

fn pe_security(dirs: object::read::pe::DataDirectories) -> Option<(u64, u64)> {
    let d = dirs.get(object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY)?;
    let (off, size) = (
        d.virtual_address.get(object::LittleEndian) as u64,
        d.size.get(object::LittleEndian) as u64,
    );
    (off > 0 && size > 0).then_some((off, size))
}

/// What a file offset is in.
fn region_of(parts: &[Region], off: u64) -> Option<&Region> {
    parts
        .iter()
        .rfind(|r| off >= r.start && off < r.end && r.what != "headers")
        .or_else(|| parts.iter().find(|r| off >= r.start && off < r.end))
}

/// The address a file offset is loaded at, if it is in a section.
fn address_of(obj: &crate::model::Obj, off: u64) -> Option<u64> {
    let file = obj.file.as_ref()?;
    file.sections().find_map(|s| {
        let (o, n) = s.file_range()?;
        (off >= o && off < o + n).then(|| s.address() + (off - o))
    })
}

/// How a stream is compressed: `auto` looks at its first bytes.
fn inflate(data: &[u8], how: &str, limit: usize) -> Result<(Vec<u8>, u64, &'static str), String> {
    let how = match how {
        "auto" | "" => {
            if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
                "gzip"
            } else if data.starts_with(b"\xfd7zXZ\x00") {
                "xz"
            } else if data.len() >= 13 && data[0] == 0x5d && data[1] == 0x00 && data[2] == 0x00 {
                "lzma"
            } else if data.len() >= 2
                && data[0] & 0x0f == 8
                && ((data[0] as u16) << 8 | data[1] as u16).is_multiple_of(31)
            {
                "zlib"
            } else {
                "deflate"
            }
        }
        "zlib" => "zlib",
        "gzip" => "gzip",
        "xz" => "xz",
        "lzma" => "lzma",
        "deflate" | "raw" => "deflate",
        o => return Err(format!("{o}: inflate takes auto, zlib, gzip, xz, lzma or deflate")),
    };
    if how == "xz" {
        let out = crate::firmware::lzma::decompress_xz(data, limit)?;
        if out.is_empty() {
            return Err("nothing inflated (xz)".into());
        }
        return Ok((out, 0, "xz"));
    }
    if how == "lzma" {
        let out = crate::firmware::lzma::decompress_lzma_alone(data, limit)?;
        if out.is_empty() {
            return Err("nothing inflated (lzma)".into());
        }
        return Ok((out, 0, "lzma"));
    }
    let mut out = Vec::new();
    let (r, used) = match how {
        "zlib" => {
            let mut d = flate2::read::ZlibDecoder::new(data);
            let r = (&mut d).take(limit as u64).read_to_end(&mut out);
            (r, d.total_in())
        }
        "gzip" => {
            let mut d = flate2::read::GzDecoder::new(data);
            let r = (&mut d).take(limit as u64).read_to_end(&mut out);
            (r, 0)
        }
        _ => {
            let mut d = flate2::read::DeflateDecoder::new(data);
            let r = (&mut d).take(limit as u64).read_to_end(&mut out);
            (r, d.total_in())
        }
    };
    match r {
        Ok(_) if !out.is_empty() => Ok((out, used, how)),
        Ok(_) => Err(format!("nothing inflated ({how})")),
        // (What came out before the stream broke off is kept.)
        Err(_) if out.len() >= 64 => Ok((out, used, how)),
        Err(err) => Err(format!("not a {how} stream here: {err}")),
    }
}

/// What some bytes look like (a binary the tool reads, an archive, text).
fn kind_of(data: &[u8]) -> String {
    if let Ok(o) = crate::model::Obj::parse("carved", data) {
        let k = o
            .file
            .as_ref()
            .map(|f| format!("{:?}", f.kind()).to_lowercase())
            .unwrap_or_default();
        return format!("{} {} ({})", o.format_name, k, o.arch_name);
    }
    let m = |p: &[u8]| data.starts_with(p);
    if m(b"PK\x03\x04") {
        "zip archive".into()
    } else if m(b"MSCF") {
        "cabinet archive".into()
    } else if m(b"7z\xbc\xaf\x27\x1c") {
        "7-zip archive".into()
    } else if m(b"Rar!") {
        "RAR archive".into()
    } else if m(b"\x1f\x8b") {
        "gzip stream".into()
    } else if let Some(uimg) = crate::firmware::UImageHeader::parse(data) {
        uimg.describe()
    } else if let Some(trx) = crate::firmware::TrxHeader::parse(data) {
        trx.describe()
    } else if let Ok(sq) = crate::firmware::squashfs::SquashSuper::parse(data) {
        format!("SquashFS v4 ({}, {} inodes)", sq.compression_name(), sq.inodes)
    } else if let Some(u) = crate::firmware::ubi::inspect(data) {
        format!(
            "UBI image ({} PEBs, PEB={} KiB, volumes: {})",
            u.peb_count,
            u.peb_size / 1024,
            u.volume_names.join(", ")
        )
    } else if let Some(cm) = crate::firmware::detect_cortex_m_vectors(data) {
        format!(
            "ARM Cortex-M firmware (SP={:#x}, Reset={:#x})",
            cm.initial_sp, cm.reset_handler
        )
    } else if m(b"MZ") {
        "DOS/PE header (not read)".into()
    } else if data
        .iter()
        .take(256)
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
    {
        "text".into()
    } else {
        "data".into()
    }
}

/// What is embedded in `data` from `base` on: executables, archives, and
/// compressed streams that inflate (at most `max`).
/// A RAR archive of versions 1.5 to 4 (`Rar!\x1a\x07\x00`), its files
/// listed from their headers (a self-extractor's: RAR 2.50's OS/2 one):
/// `RAR archive: 3 files, 12345 bytes unpacked: README, rar.exe, ...`.
fn rar_list(data: &[u8]) -> String {
    let Ok((list, whole)) = crate::rar::entries(data) else {
        return "RAR archive".into();
    };
    let files: Vec<&crate::rar::Entry> = list.iter().filter(|e| !e.directory).collect();
    if files.is_empty() {
        return "RAR archive".into();
    }
    let unpacked: u64 = files.iter().map(|e| e.unpacked).sum();
    let shown: Vec<&str> = files.iter().take(12).map(|e| e.name.as_str()).collect();
    format!(
        "RAR archive: {} file{}, {unpacked} bytes unpacked{}{}: {}{} (unpack takes them out)",
        files.len(),
        if files.len() == 1 { "" } else { "s" },
        if files.iter().any(|e| e.solid()) {
            ", solid"
        } else {
            ""
        },
        if whole { "" } else { " (as far as read)" },
        shown.join(", "),
        if files.len() > shown.len() {
            ", ..."
        } else {
            ""
        }
    )
}

fn scan(data: &[u8], base: u64, max: usize) -> Vec<Value> {
    let mut hits = Vec::new();
    let mut i = 0usize;
    while i + 4 <= data.len() && hits.len() < max {
        let rest = &data[i..];
        let mut found: Option<(String, usize)> = None;
        if rest.starts_with(b"MZ") && rest.len() >= 0x40 {
            let lfanew =
                u32::from_le_bytes([rest[0x3c], rest[0x3d], rest[0x3e], rest[0x3f]]) as usize;
            if lfanew >= 0x40 && lfanew + 4 <= rest.len() && &rest[lfanew..lfanew + 4] == b"PE\0\0"
            {
                found = Some(("PE executable (MZ/PE headers)".into(), 0x40));
            }
        } else if rest.starts_with(b"\x7fELF") {
            found = Some(("ELF file".into(), 4));
        } else if rest.starts_with(b"PK\x03\x04") {
            found = Some(("zip archive entry".into(), 4));
        } else if rest.starts_with(b"MSCF\0\0\0\0") {
            found = Some((crate::sfx::list_cab(rest), 8));
        } else if rest.starts_with(b"7z\xbc\xaf\x27\x1c") {
            found = Some((crate::sfx::list_7z(rest), 6));
        } else if rest.len() >= 28 && &rest[4..20] == crate::sfx::NSIS_MAGIC {
            found = Some((crate::sfx::list_nsis(rest), 28));
        } else if rest.starts_with(crate::sfx::INNO_MAGIC) {
            found = Some((crate::sfx::list_inno(rest), crate::sfx::INNO_MAGIC.len()));
        } else if rest.starts_with(b"Rar!\x1a\x07\x01\x00") {
            found = Some(("RAR 5 archive".into(), 8));
        } else if rest.starts_with(b"Rar!\x1a\x07\x00") {
            found = Some((rar_list(rest), 7));
        } else if let Some(uimg) = crate::firmware::UImageHeader::parse(rest) {
            found = Some((uimg.describe(), 64));
        } else if let Some(trx) = crate::firmware::TrxHeader::parse(rest) {
            found = Some((trx.describe(), 28));
        } else if let Ok(sq) = crate::firmware::squashfs::SquashSuper::parse(rest) {
            found = Some((
                format!(
                    "SquashFS v4 ({}, {} inodes, {} bytes)",
                    sq.compression_name(),
                    sq.inodes,
                    sq.bytes_used
                ),
                (sq.bytes_used as usize).max(96),
            ));
        } else if let Some(u) = crate::firmware::ubi::inspect(rest) {
            found = Some((
                format!(
                    "UBI image ({} PEBs, PEB={} KiB, volumes: {})",
                    u.peb_count,
                    u.peb_size / 1024,
                    u.volume_names.join(", ")
                ),
                (u.peb_count * u.peb_size).max(64),
            ));
        } else if rest.len() >= 13 && rest[0] == 0x5d && rest[1] == 0x00 && rest[2] == 0x00 {
            if let Ok(out) =
                crate::firmware::lzma::decompress_lzma_alone(&rest[..rest.len().min(1 << 22)], 1 << 20)
                && out.len() >= 64
            {
                let full = if out.len() >= 1 << 20 { "+" } else { "" };
                found = Some((
                    format!("LZMA stream: {}{full} bytes inflated, {}", out.len(), kind_of(&out)),
                    13,
                ));
            }
        } else if rest.starts_with(b"\x1f\x8b\x08")
            || (rest[0] == 0x78 && matches!(rest[1], 0x01 | 0x5e | 0x9c | 0xda))
        {
            let how = if rest[0] == 0x1f { "gzip" } else { "zlib" };
            if let Ok((out, used, _)) = inflate(&rest[..rest.len().min(1 << 22)], how, 1 << 20)
                && out.len() >= 64
            {
                let full = if out.len() >= 1 << 20 { "+" } else { "" };
                found = Some((
                    format!(
                        "{how} stream: {}{full} bytes inflated{}, {}",
                        out.len(),
                        if used > 0 {
                            format!(" from {used}")
                        } else {
                            String::new()
                        },
                        kind_of(&out)
                    ),
                    (used as usize).max(2),
                ));
            }
        }
        match found {
            Some((what, skip)) => {
                hits.push(json!({ "offset": base + i as u64, "what": what }));
                i += skip;
            }
            None => i += 1,
        }
    }
    hits
}

fn hexdump(data: &[u8], base: u64) -> String {
    let mut out = String::new();
    for (k, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!(
            "{:08x}  {:<47}  {text}\n",
            base + 16 * k as u64,
            hex.join(" ")
        ));
    }
    out
}

/// The view: the layout; with `offset`, the bytes there (inflated with
/// `inflate`); with `scan`, what is embedded from there (or in the
/// overlay).
pub(crate) fn view(
    conn: &Connection,
    binary_id: i64,
    offset: Option<u64>,
    length: Option<u64>,
    how: Option<&str>,
    scan_for: bool,
) -> Result<Value, String> {
    let (path, sha, name): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, name FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| format!("no binary {binary_id} in the project"))?;
    // (An OS/2 LX file is read as a PE image rebuilt from it: its own
    // bytes are what file offsets are of, its archive after the module.)
    let own = super::funcs::load_binary(&path, &sha).map(|b| b.data)?;
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let lx = (obj.format_name == "lx-i386")
            .then(|| crate::lx::file_layout(&own))
            .flatten();
        let data: &[u8] = if lx.is_some() { &own } else { obj.data };
        let len = data.len() as u64;
        let (parts, overlay) = match &lx {
            Some((p, o)) => (
                p.iter()
                    .map(|x| Region {
                        start: x.0,
                        end: x.1,
                        what: x.2.clone(),
                    })
                    .collect(),
                *o,
            ),
            None => layout(obj),
        };
        let address_of = |obj: &crate::model::Obj, off: u64| match &lx {
            Some((p, _)) => p
                .iter()
                .find(|x| off >= x.0 && off < x.1)
                .and_then(|x| x.3.map(|a| a + (off - x.0))),
            None => address_of(obj, off),
        };
        let mut v = json!({
            "binary": name, "size": len,
            "parts": parts.iter().map(|r| json!({ "start": r.start, "end": r.end, "what": r.what })).collect::<Vec<_>>(),
            "overlay": if overlay < len { json!({ "offset": overlay, "size": len - overlay }) } else { Value::Null },
        });
        if let Some(off) = offset {
            if off >= len {
                return Err(format!(
                    "{name} is {len:#x} bytes: offset {off:#x} is past its end"
                ));
            }
            let n = length.unwrap_or(256).clamp(1, 1 << 16);
            v["offset"] = json!(off);
            v["in"] = json!(region_of(&parts, off).map(|r| r.what.clone()));
            v["address"] = json!(address_of(obj, off).map(|a| format!("{a:x}")));
            match how {
                Some(h) => {
                    let (out, used, kind) = inflate(&data[off as usize..], h, crate::util::limits::INFLATED.bytes())?;
                    let show = &out[..out.len().min(n as usize)];
                    v["inflated"] = json!({
                        "how": kind, "size": out.len(), "from": used, "looks_like": kind_of(&out),
                        "hex": hexdump(show, 0),
                    });
                }
                None => {
                    let end = (off + n).min(len);
                    v["hex"] = json!(hexdump(&data[off as usize..end as usize], off));
                }
            }
        }
        if scan_for {
            let start = offset.unwrap_or(if overlay < len { overlay } else { 0 });
            let end = match (offset, length) {
                (Some(o), Some(n)) => (o + n).min(len),
                _ => len,
            };
            v["scan"] = json!({ "from": start, "to": end, "found": scan(&data[start as usize..end as usize], start, 64) });
        }
        Ok(v)
    })
}

/// The view as text.
pub(crate) fn view_text(v: &Value) -> String {
    let n = |x: &Value| x.as_u64().unwrap_or(0);
    let mut out = format!(
        "{} ({:#x} bytes):\n",
        v["binary"].as_str().unwrap_or(""),
        n(&v["size"])
    );
    for r in v["parts"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {:#010x}..{:#010x}  {}\n",
            n(&r["start"]),
            n(&r["end"]),
            r["what"].as_str().unwrap_or("")
        ));
    }
    match v["overlay"].as_object() {
        Some(o) => out.push_str(&format!(
            "Overlay: {:#x} bytes at file offset {:#x} (scan: true lists what is in it; carve takes a range out)\n",
            n(&o["size"]),
            n(&o["offset"])
        )),
        None => out.push_str("No overlay: nothing past the image.\n"),
    }
    if let Some(off) = v["offset"].as_u64() {
        out.push_str(&format!(
            "\nAt file offset {off:#x}{}{}:\n",
            v["in"]
                .as_str()
                .map(|w| format!(", in {w}"))
                .unwrap_or_default(),
            v["address"]
                .as_str()
                .map(|a| format!(", loaded at {a}"))
                .unwrap_or_default()
        ));
        if let Some(i) = v["inflated"].as_object() {
            out.push_str(&format!(
                "inflated ({}): {} bytes{}, {}; the first:\n{}",
                i["how"].as_str().unwrap_or(""),
                n(&i["size"]),
                match n(&i["from"]) {
                    0 => String::new(),
                    k => format!(" from {k} bytes"),
                },
                i["looks_like"].as_str().unwrap_or(""),
                i["hex"].as_str().unwrap_or("")
            ));
        } else {
            out.push_str(v["hex"].as_str().unwrap_or(""));
        }
    }
    if let Some(s) = v["scan"].as_object() {
        let found = s["found"].as_array().cloned().unwrap_or_default();
        out.push_str(&format!(
            "\nEmbedded in {:#x}..{:#x}: {}\n",
            n(&s["from"]),
            n(&s["to"]),
            if found.is_empty() {
                "nothing found (executables, archives, zlib/gzip streams)".to_string()
            } else {
                format!("{}", found.len())
            }
        ));
        for f in &found {
            out.push_str(&format!(
                "  {:#010x}  {}\n",
                n(&f["offset"]),
                f["what"].as_str().unwrap_or("")
            ));
        }
    }
    out
}

/// Bytes of a binary's file, from `offset` (`length` of them, or to the
/// end; inflated with `how`), written beside the project (in
/// `PROJECT.carved/`) and added to it. The file written and what adding
/// it said.
pub(crate) fn carve(
    conn: &mut Connection,
    binary_id: i64,
    offset: u64,
    length: Option<u64>,
    how: Option<&str>,
) -> Result<(PathBuf, String), String> {
    let project = conn
        .path()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .ok_or("the project has no file to put carved bytes beside")?;
    let (path, sha, name): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, name FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| format!("no binary {binary_id} in the project"))?;
    let own = super::funcs::load_binary(&path, &sha).map(|b| b.data)?;
    let bytes = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        // (An LX file's own bytes: see `view`.)
        let data: &[u8] = if obj.format_name == "lx-i386" {
            &own
        } else {
            obj.data
        };
        let len = data.len() as u64;
        if offset >= len {
            return Err(format!(
                "{name} is {len:#x} bytes: offset {offset:#x} is past its end"
            ));
        }
        let end = length.map_or(len, |n| (offset + n).min(len));
        let part = &data[offset as usize..end as usize];
        Ok(match how {
            Some(h) => inflate(part, h, crate::util::limits::INFLATED.bytes())?.0,
            None => part.to_vec(),
        })
    })?;
    let dir = carved_dir(&project);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let ext = match crate::model::Obj::parse("carved", &bytes)
        .ok()
        .and_then(|o| o.file.as_ref().map(|f| f.kind()))
    {
        Some(object::ObjectKind::Dynamic) if bytes.starts_with(b"MZ") => "dll",
        Some(object::ObjectKind::Executable) if bytes.starts_with(b"MZ") => "exe",
        _ => "bin",
    };
    let file = dir.join(format!(
        "{}@{offset:x}{}.{ext}",
        name.replace(['/', '\\', ':'], "_"),
        if how.is_some() { ".inflated" } else { "" }
    ));
    std::fs::write(&file, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    let out = super::add_paths(
        conn,
        std::slice::from_ref(&file),
        true,
        false,
        false,
        super::Embed::Added,
        true,
    )?;
    Ok((file, out))
}

/// A packed binary unpacked (`unpack`: its stub run to the code it
/// unpacked), written beside the project in PROJECT.carved/ as
/// `NAME.unpacked.exe` and added as a binary of its own; what the run
/// gave, as text.
pub(crate) fn unpack(
    conn: &mut Connection,
    binary_id: i64,
    max_steps: Option<u64>,
) -> Result<(PathBuf, String), String> {
    let project = conn
        .path()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .ok_or("the project has no file to put the unpacked program beside")?;
    let (path, sha, name): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, name FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| format!("no binary {binary_id} in the project"))?;
    // What running it gave: a program to write as a PE, or files (from
    // running it, or from an archive it carries, read here).
    enum Got {
        Image(Vec<u8>, String),
        Files(crate::unpack::Extracted),
        Archive(Vec<(String, Vec<u8>)>, String),
    }
    let own = super::funcs::load_binary(&path, &sha).map(|b| b.data)?;
    let got = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        // Router firmware containers (U-Boot uImage, Broadcom TRX, SquashFS v4).
        if let Some(res) = crate::firmware::extract_firmware(&own) {
            let fw = res?;
            return Ok(Got::Archive(fw.files, fw.summary));
        }
        // Self-extracting archives (CAB, 7-Zip, NSIS, Inno Setup): extract
        // their files directly without running the stub.
        {
            let past = match (obj.format_name == "lx-i386")
                .then(|| crate::lx::file_layout(&own))
                .flatten()
            {
                Some((_, o)) => o as usize,
                None => layout(obj).1 as usize,
            };
            if let Some(Ok(sfx)) = crate::sfx::extract_sfx(&own, past) {
                return Ok(Got::Archive(sfx.files, sfx.summary));
            }
        }
        // A RAR archive after the program (a self-extractor's): its files
        // unpacked here, each checked by its CRC32, the stub not run.
        if !crate::switches::on("KIRE_RAR_OFF") {
            let past = match (obj.format_name == "lx-i386")
                .then(|| crate::lx::file_layout(&own))
                .flatten()
            {
                Some((_, o)) => o as usize,
                None => layout(obj).1 as usize,
            };
            if let Some(at) = crate::rar::find(&own, past)
                && let Ok(taken) = crate::rar::extract(&own[at..])
                && taken.iter().any(|t| t.data.is_ok())
            {
                let mut said = format!(
                    "a RAR archive at file offset 0x{at:x} (after the program): {} file{}",
                    taken.len(),
                    if taken.len() == 1 { "" } else { "s" }
                );
                let bad: Vec<String> = taken
                    .iter()
                    .filter_map(|t| {
                        t.data
                            .as_ref()
                            .err()
                            .map(|e| format!("{}: {e}", t.entry.name))
                    })
                    .collect();
                if bad.is_empty() {
                    said.push_str(", each with its CRC32 right");
                } else {
                    said.push_str(&format!("; not taken out: {}", bad.join("; ")));
                }
                let files = taken
                    .into_iter()
                    .filter_map(|t| t.data.ok().map(|d| (t.entry.name, d)))
                    .collect();
                return Ok(Got::Archive(files, said));
            }
        }
        match crate::unpack::unpack(obj, max_steps)? {
            crate::unpack::Outcome::Image(u) => {
                let bytes = crate::unpack::rebuild(obj, &u, &name)?;
                let mut said = format!(
                    "the stub at 0x{:x} ran {} instructions to the original entry point 0x{:x}; {} imports rebuilt",
                    u.entry,
                    u.steps,
                    u.original_entry,
                    u.imports.len()
                );
                if !u.unplaced.is_empty() {
                    said.push_str(&format!(
                        "; looked up and not kept in a slot: {}",
                        u.unplaced
                            .iter()
                            .map(|(l, f)| format!("{l}!{f}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                Ok(Got::Image(bytes, said))
            }
            crate::unpack::Outcome::Files(x) => Ok(Got::Files(x)),
            crate::unpack::Outcome::Rebuilt(bytes, said) => Ok(Got::Image(bytes, said)),
        }
    })?;
    let dir = carved_dir(&project);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let stem = name.replace(['/', '\\', ':'], "_");
    match got {
        Got::Image(bytes, said) => {
            let file = match stem.rsplit_once('.') {
                Some((a, b)) => dir.join(format!("{a}.unpacked.{b}")),
                None => dir.join(format!("{stem}.unpacked")),
            };
            std::fs::write(&file, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
            let out = super::add_paths(
                conn,
                std::slice::from_ref(&file),
                true,
                false,
                false,
                super::Embed::Added,
                true,
            )?;
            Ok((file, format!("{said}\n{out}")))
        }
        Got::Files(_) | Got::Archive(..) => {
            let (x, mut said) = match got {
                Got::Files(x) => {
                    let said = format!(
                        "it ran {} instructions from 0x{:x} and wrote {} files ({}):",
                        x.steps,
                        x.entry,
                        x.files.len(),
                        x.ended
                    );
                    (x, said)
                }
                Got::Archive(files, said) => (
                    crate::unpack::Extracted {
                        entry: 0,
                        steps: 0,
                        files,
                        launched: Vec::new(),
                        ended: String::new(),
                    },
                    format!("{said}:"),
                ),
                Got::Image(..) => unreachable!(),
            };
            // (Beside the project, in a folder of their own; those that are
            // programs or libraries added.)
            let folder = dir.join(format!("{stem}.extracted"));
            std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
            let mut programs = Vec::new();
            let mut used: Vec<String> = Vec::new();
            for (n, data) in &x.files {
                let mut base: String = n
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(n)
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || "._-".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if base.is_empty() || base.starts_with('.') {
                    base = format!("file{}{base}", used.len() + 1);
                }
                while used.contains(&base) {
                    base = format!("_{base}");
                }
                used.push(base.clone());
                let f = folder.join(&base);
                std::fs::write(&f, data).map_err(|e| format!("{}: {e}", f.display()))?;
                let kind = match crate::model::Obj::parse(&f.to_string_lossy(), data) {
                    Ok(o) if o.file.is_some() => {
                        programs.push(f.clone());
                        format!("{}, added", o.format_name)
                    }
                    // (A DOS program: as a file without code.)
                    Ok(o) if o.format_name == "msdos" => {
                        programs.push(f.clone());
                        "msdos, added as a file without code".to_string()
                    }
                    _ => "not a program".to_string(),
                };
                said.push_str(&format!(
                    "\n  {n} ({} bytes, {kind}) -> {}",
                    data.len(),
                    f.display()
                ));
            }
            for l in &x.launched {
                said.push_str(&format!("\n  it would start: {l}"));
            }
            let out = if programs.is_empty() {
                String::new()
            } else {
                // Skip eager pre-decompile when unpacking a large firmware rootfs (>10 binaries)
                // so unpack finishes quickly and functions decompile on demand / via decompile_all.
                let skip_code = programs.len() > 10;
                super::add_paths(
                    conn,
                    &programs,
                    true,
                    false,
                    skip_code,
                    super::Embed::Added,
                    true,
                )?
            };
            Ok((folder, format!("{said}\n{out}")))
        }
    }
}

fn carved_dir(project: &Path) -> PathBuf {
    let stem = project
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    project
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("{stem}.carved"))
}
