//! Strings with known structure in PE images: resources (string tables,
//! version info, manifests, dialogs, menus, message tables, resource names),
//! .NET metadata heaps, and import/export names.

use object::LittleEndian as LE;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};

use super::scan::{Hit, utf16le, utf16le_cstr};
use super::{Enc, Found, ScanConfig};

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn align4(x: usize) -> usize {
    (x + 3) & !3
}

/// Section layout of a PE image, for RVA <-> file offset translation.
pub struct PeImage<'d> {
    data: &'d [u8],
    pub image_base: u64,
    pub size_of_headers: u64,
    /// (virtual address, virtual size, raw pointer, raw size)
    sections: Vec<(u32, u32, u32, u32)>,
}

impl<'d> PeImage<'d> {
    pub fn new<Pe: ImageNtHeaders>(f: &PeFile<'d, Pe>) -> PeImage<'d> {
        let oh = f.nt_headers().optional_header();
        let sections = f
            .section_table()
            .iter()
            .map(|s| {
                (
                    s.virtual_address.get(LE),
                    s.virtual_size.get(LE),
                    s.pointer_to_raw_data.get(LE),
                    s.size_of_raw_data.get(LE),
                )
            })
            .collect();
        PeImage {
            data: f.data(),
            image_base: oh.image_base(),
            size_of_headers: oh.size_of_headers() as u64,
            sections,
        }
    }

    pub fn rva_to_off(&self, rva: u32) -> Option<u64> {
        if (rva as u64) < self.size_of_headers {
            return Some(rva as u64);
        }
        for &(va, vsize, ptr, raw) in &self.sections {
            let size = vsize.max(raw);
            if rva >= va && rva < va.wrapping_add(size) {
                let delta = rva - va;
                if delta < raw {
                    return Some(ptr as u64 + delta as u64);
                }
                return None;
            }
        }
        None
    }

    /// File bytes starting at `rva`, at most `len` long.
    pub fn bytes(&self, rva: u32, len: usize) -> Option<&'d [u8]> {
        let off = self.rva_to_off(rva)? as usize;
        // Stay within the containing section's raw data.
        let mut limit = self.data.len();
        for &(va, vsize, ptr, raw) in &self.sections {
            if rva >= va && rva < va.wrapping_add(vsize.max(raw)) {
                limit = limit.min(ptr as usize + raw as usize);
            }
        }
        let end = off.checked_add(len)?.min(limit);
        self.data.get(off..end)
    }

    fn cstr(&self, rva: u32) -> Option<(String, usize)> {
        let b = self.bytes(rva, 4096)?;
        let end = b.iter().position(|&c| c == 0)?;
        Some((String::from_utf8_lossy(&b[..end]).into_owned(), end))
    }
}

/// Collects structured strings, remembering which file ranges they cover so
/// the raw scan doesn't report the same bytes again.
pub struct Collector<'a> {
    pub found: &'a mut Vec<Found>,
    pub covered: &'a mut Vec<(u64, u64)>,
}

impl Collector<'_> {
    fn push(
        &mut self,
        pe: &PeImage,
        rva: u32,
        byte_len: usize,
        enc: Enc,
        origin: String,
        text: String,
    ) {
        let off = pe.rva_to_off(rva);
        if let Some(o) = off {
            self.covered.push((o, o + byte_len as u64));
        }
        self.found.push(Found {
            file_off: off,
            vma: Some(pe.image_base + rva as u64),
            section: None,
            region: String::new(),
            byte_len,
            enc,
            origin,
            text,
            xrefs: Vec::new(),
        });
    }
}

// ---------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------

fn type_name(id: u16) -> String {
    let n = match id {
        1 => "RT_CURSOR",
        2 => "RT_BITMAP",
        3 => "RT_ICON",
        4 => "RT_MENU",
        5 => "RT_DIALOG",
        6 => "RT_STRING",
        7 => "RT_FONTDIR",
        8 => "RT_FONT",
        9 => "RT_ACCELERATOR",
        10 => "RT_RCDATA",
        11 => "RT_MESSAGETABLE",
        12 => "RT_GROUP_CURSOR",
        14 => "RT_GROUP_ICON",
        16 => "RT_VERSION",
        17 => "RT_DLGINCLUDE",
        19 => "RT_PLUGPLAY",
        20 => "RT_VXD",
        21 => "RT_ANICURSOR",
        22 => "RT_ANIICON",
        23 => "RT_HTML",
        24 => "RT_MANIFEST",
        _ => return format!("#{id}"),
    };
    n.to_string()
}

#[derive(Clone)]
enum Key {
    Id(u16),
    Name(String),
}

impl Key {
    fn show(&self) -> String {
        match self {
            Key::Id(i) => i.to_string(),
            Key::Name(n) => n.clone(),
        }
    }
}

/// One resource: type, name, language and where its data lives.
struct Leaf {
    typ: Key,
    name: Key,
    lang: u16,
    rva: u32,
    size: u32,
}

/// Every resource: type and name (`#N` for a number), language, and
/// where its data lives (an address relative to the image).
pub fn leaves(pe: &PeImage, rva: u32, size: u32) -> Vec<(String, String, u16, u32, u32)> {
    let Some(dir) = pe.bytes(rva, size as usize) else {
        return Vec::new();
    };
    let mut leaves = Vec::new();
    let (mut found, mut covered) = (Vec::new(), Vec::new());
    let mut c = Collector {
        found: &mut found,
        covered: &mut covered,
    };
    walk(pe, dir, rva, 0, 0, &mut Vec::new(), &mut leaves, &mut c);
    let key = |k: &Key| match k {
        Key::Id(i) => format!("#{i}"),
        Key::Name(n) => n.clone(),
    };
    leaves
        .iter()
        .map(|l| (key(&l.typ), key(&l.name), l.lang, l.rva, l.size))
        .collect()
}

/// Extract `(field_name, value)` pairs from PE `RT_VERSION` (`VS_VERSIONINFO`)
/// string tables (e.g. `ProductName`, `FileDescription`, `CompanyName`).
pub fn version_fields(pe: &PeImage, rva: u32, size: u32) -> Vec<(String, String)> {
    let Some(dir) = pe.bytes(rva, size as usize) else {
        return Vec::new();
    };
    let mut leaves = Vec::new();
    let (mut found, mut covered) = (Vec::new(), Vec::new());
    let mut c = Collector {
        found: &mut found,
        covered: &mut covered,
    };
    walk(pe, dir, rva, 0, 0, &mut Vec::new(), &mut leaves, &mut c);
    let mut out = Vec::new();
    for leaf in &leaves {
        if !matches!(leaf.typ, Key::Id(16)) {
            continue;
        }
        let Some(data) = pe.bytes(leaf.rva, leaf.size as usize) else {
            continue;
        };
        let mut lf = Vec::new();
        let mut lc = Vec::new();
        let mut col = Collector {
            found: &mut lf,
            covered: &mut lc,
        };
        let mut ctx = Res {
            pe,
            rva: leaf.rva,
            data,
            origin: String::new(),
            c: &mut col,
        };
        ctx.version();
        for f in lf {
            let key = f
                .origin
                .rsplit('/')
                .next()
                .unwrap_or(&f.origin)
                .trim()
                .to_string();
            let val = f.text.trim().to_string();
            if !key.is_empty() && !val.is_empty() && !out.iter().any(|(k, _)| k == &key) {
                out.push((key, val));
            }
        }
    }
    out
}

pub fn resources(pe: &PeImage, rva: u32, size: u32, cfg: &ScanConfig, c: &mut Collector) -> bool {
    let Some(dir) = pe.bytes(rva, size as usize) else {
        return false;
    };
    if let Some(o) = pe.rva_to_off(rva) {
        c.covered.push((o, o + dir.len() as u64));
    }
    let mut leaves = Vec::new();
    walk(pe, dir, rva, 0, 0, &mut Vec::new(), &mut leaves, c);
    for leaf in &leaves {
        let Some(data) = pe.bytes(leaf.rva, leaf.size as usize) else {
            continue;
        };
        let typ = match &leaf.typ {
            Key::Id(i) => type_name(*i),
            Key::Name(n) => n.clone(),
        };
        let origin = format!("{typ}/{}/{:04x}", leaf.name.show(), leaf.lang);
        let mut ctx = Res {
            pe,
            rva: leaf.rva,
            data,
            origin,
            c,
        };
        match leaf.typ {
            Key::Id(6) => ctx.string_table(&leaf.name, leaf.lang),
            Key::Id(16) => ctx.version(),
            Key::Id(24) => ctx.text_lines(),
            Key::Id(5) => {
                ctx.dialog();
            }
            Key::Id(4) => {
                ctx.menu();
            }
            Key::Id(11) => {
                ctx.message_table();
            }
            // Images, fonts and accelerator tables contain no text.
            Key::Id(1 | 2 | 3 | 7 | 8 | 9 | 12 | 14 | 21 | 22) => {}
            // Nor sound, video or pictures kept as data (a `WAVE`
            // resource gave hundreds of garbage strings): by their bytes,
            // left to no other scan either.
            _ if media(data) => {
                if let Some(o) = pe.rva_to_off(leaf.rva) {
                    ctx.c.covered.push((o, o + data.len() as u64));
                }
            }
            _ => ctx.raw(cfg),
        }
    }
    true
}

/// Sound, video or a picture, by its first bytes.
fn media(d: &[u8]) -> bool {
    let m = |p: &[u8]| d.starts_with(p);
    (m(b"RIFF") && d.len() >= 12 && matches!(&d[8..12], b"WAVE" | b"AVI " | b"ACON" | b"RMID"))
        || m(b"\x89PNG\r\n\x1a\n")
        || m(b"GIF87a")
        || m(b"GIF89a")
        || m(b"\xff\xd8\xff")
        || (m(b"BM")
            && d.len() > 14
            && u32::from_le_bytes([d[2], d[3], d[4], d[5]]) as usize <= d.len() + 16)
        || m(b"MThd")
        || m(b"ID3")
        || m(b"OggS")
        || m(b"fLaC")
}

#[allow(clippy::too_many_arguments)]
fn walk(
    pe: &PeImage,
    dir: &[u8],
    rva: u32,
    off: usize,
    level: usize,
    path: &mut Vec<Key>,
    leaves: &mut Vec<Leaf>,
    c: &mut Collector,
) {
    if level > 3 {
        return;
    }
    let (Some(named), Some(ids)) = (u16_at(dir, off + 12), u16_at(dir, off + 14)) else {
        return;
    };
    for i in 0..(named as usize + ids as usize) {
        let e = off + 16 + i * 8;
        let (Some(name), Some(target)) = (u32_at(dir, e), u32_at(dir, e + 4)) else {
            return;
        };
        let key = if name & 0x8000_0000 != 0 {
            let no = (name & 0x7fff_ffff) as usize;
            let len = u16_at(dir, no).unwrap_or(0) as usize;
            let text = dir
                .get(no + 2..no + 2 + len * 2)
                .map(utf16le)
                .unwrap_or_default();
            c.push(
                pe,
                rva + no as u32 + 2,
                len * 2,
                Enc::Utf16Le,
                "resource name".into(),
                text.clone(),
            );
            Key::Name(text)
        } else {
            Key::Id(name as u16)
        };
        path.push(key);
        if target & 0x8000_0000 != 0 {
            walk(
                pe,
                dir,
                rva,
                (target & 0x7fff_ffff) as usize,
                level + 1,
                path,
                leaves,
                c,
            );
        } else if let (Some(drva), Some(size)) = (
            u32_at(dir, target as usize),
            u32_at(dir, target as usize + 4),
        ) {
            let lang = match path.get(2) {
                Some(Key::Id(l)) => *l,
                _ => 0,
            };
            if path.len() >= 2 {
                leaves.push(Leaf {
                    typ: path[0].clone(),
                    name: path[1].clone(),
                    lang,
                    rva: drva,
                    size,
                });
            }
        }
        path.pop();
    }
}

/// `sz_Or_Ord` field in dialog and menu templates.
enum SzOrOrd {
    None,
    Ord,
    Str(String, usize, usize),
}

struct Res<'p, 'd, 'c, 'f> {
    pe: &'p PeImage<'d>,
    rva: u32,
    data: &'d [u8],
    origin: String,
    c: &'c mut Collector<'f>,
}

impl Res<'_, '_, '_, '_> {
    fn emit(&mut self, pos: usize, byte_len: usize, enc: Enc, what: &str, text: String) {
        if text.is_empty() {
            return;
        }
        let origin = if what.is_empty() {
            self.origin.clone()
        } else {
            format!("{}:{what}", self.origin)
        };
        self.c
            .push(self.pe, self.rva + pos as u32, byte_len, enc, origin, text);
    }

    fn sz(&self, pos: usize) -> Option<(SzOrOrd, usize)> {
        match u16_at(self.data, pos)? {
            0 => Some((SzOrOrd::None, pos + 2)),
            0xffff => {
                u16_at(self.data, pos + 2)?;
                Some((SzOrOrd::Ord, pos + 4))
            }
            _ => {
                let (s, len) = utf16le_cstr(self.data, pos)?;
                Some((SzOrOrd::Str(s, pos, len), pos + len + 2))
            }
        }
    }

    fn emit_sz(&mut self, v: SzOrOrd, what: &str) {
        if let SzOrOrd::Str(s, pos, len) = v {
            self.emit(pos, len, Enc::Utf16Le, what, s);
        }
    }

    /// RT_STRING: 16 length-prefixed UTF-16 strings per block.
    fn string_table(&mut self, name: &Key, lang: u16) {
        let block = match name {
            Key::Id(i) => *i as u32,
            Key::Name(_) => return,
        };
        let mut p = 0;
        for i in 0..16u32 {
            let Some(len) = u16_at(self.data, p) else {
                return;
            };
            let len = len as usize * 2;
            p += 2;
            if len > 0 {
                let Some(bytes) = self.data.get(p..p + len) else {
                    return;
                };
                let id = (block.saturating_sub(1)) * 16 + i;
                let origin = format!("RT_STRING/{id}/{lang:04x}");
                let text = utf16le(bytes);
                self.c.push(
                    self.pe,
                    self.rva + p as u32,
                    len,
                    Enc::Utf16Le,
                    origin,
                    text,
                );
            }
            p += len;
        }
    }

    /// RT_VERSION: VS_VERSIONINFO tree; reports the text values.
    fn version(&mut self) {
        let end = self.data.len();
        self.version_node(0, end, String::new(), 0);
    }

    fn version_node(&mut self, p: usize, end: usize, path: String, depth: usize) {
        if depth > 8 {
            return;
        }
        let (Some(wlen), Some(vlen), Some(wtype)) = (
            u16_at(self.data, p),
            u16_at(self.data, p + 2),
            u16_at(self.data, p + 4),
        ) else {
            return;
        };
        if wlen < 6 {
            return;
        }
        let node_end = (p + wlen as usize).min(end);
        let Some((key, klen)) = utf16le_cstr(self.data, p + 6) else {
            return;
        };
        let mut q = align4(p + 6 + klen + 2);
        let here = if depth == 0 || (depth == 1 && key == "StringFileInfo") {
            String::new()
        } else if path.is_empty() {
            key.clone()
        } else {
            format!("{path}/{key}")
        };
        if vlen > 0 {
            if wtype == 1 {
                if let Some((text, tlen)) = utf16le_cstr(self.data, q) {
                    self.emit(q, tlen, Enc::Utf16Le, &here, text);
                }
                q = align4(q + vlen as usize * 2);
            } else {
                q = align4(q + vlen as usize);
            }
        }
        while q + 6 <= node_end {
            let Some(child) = u16_at(self.data, q) else {
                break;
            };
            if child == 0 {
                break;
            }
            self.version_node(q, node_end, here.clone(), depth + 1);
            q = align4(q + child as usize);
        }
    }

    /// RT_MANIFEST and other text resources: one string per non-empty line.
    fn text_lines(&mut self) {
        let mut start = 0;
        if self.data.starts_with(&[0xef, 0xbb, 0xbf]) {
            start = 3;
        }
        let data = self.data;
        let text = String::from_utf8_lossy(&data[start..]).into_owned();
        let mut pos = start;
        for line in text.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let lead = trimmed.len() - trimmed.trim_start().len();
            let body = trimmed.trim();
            if !body.is_empty() {
                let enc = if body.is_ascii() {
                    Enc::Ascii
                } else {
                    Enc::Utf8
                };
                self.emit(pos + lead, body.len(), enc, "", body.to_string());
            }
            pos += line.len();
        }
    }

    /// RT_DIALOG: DLGTEMPLATE or DLGTEMPLATEEX.
    fn dialog(&mut self) -> Option<()> {
        let ex = u16_at(self.data, 0)? == 1 && u16_at(self.data, 2)? == 0xffff;
        let (style, count, mut p) = if ex {
            (u32_at(self.data, 12)?, u16_at(self.data, 16)?, 26)
        } else {
            (u32_at(self.data, 0)?, u16_at(self.data, 8)?, 18)
        };
        let (menu, np) = self.sz(p)?;
        self.emit_sz(menu, "menu");
        let (class, np2) = self.sz(np)?;
        self.emit_sz(class, "class");
        let (title, np3) = self.sz(np2)?;
        self.emit_sz(title, "caption");
        p = np3;
        if style & 0x40 != 0 {
            p += if ex { 6 } else { 2 };
            let (font, np4) = self.sz(p)?;
            self.emit_sz(font, "font");
            p = np4;
        }
        for _ in 0..count {
            p = align4(p);
            let id = if ex {
                u32_at(self.data, p + 20)?
            } else {
                u16_at(self.data, p + 16)? as u32
            };
            p += if ex { 24 } else { 18 };
            let (class, np) = self.sz(p)?;
            self.emit_sz(class, &format!("control {id} class"));
            let (title, np2) = self.sz(np)?;
            self.emit_sz(title, &format!("control {id}"));
            let extra = u16_at(self.data, np2)? as usize;
            p = np2 + 2 + extra;
        }
        Some(())
    }

    /// RT_MENU: MENUITEMTEMPLATE or MENUEX_TEMPLATE_ITEM lists.
    fn menu(&mut self) -> Option<()> {
        let version = u16_at(self.data, 0)?;
        let offset = u16_at(self.data, 2)? as usize;
        if version == 1 {
            self.menuex_items(4 + offset, 0);
        } else {
            self.menu_items(4 + offset, 0);
        }
        Some(())
    }

    fn menu_items(&mut self, mut p: usize, depth: usize) -> Option<usize> {
        if depth > 16 {
            return None;
        }
        loop {
            let flags = u16_at(self.data, p)?;
            p += 2;
            let popup = flags & 0x10 != 0;
            let id = if popup {
                None
            } else {
                let id = u16_at(self.data, p)?;
                p += 2;
                Some(id)
            };
            let (text, len) = utf16le_cstr(self.data, p)?;
            let what = match id {
                Some(id) => format!("item {id}"),
                None => "popup".to_string(),
            };
            self.emit(p, len, Enc::Utf16Le, &what, text);
            p += len + 2;
            if popup {
                p = self.menu_items(p, depth + 1)?;
            }
            if flags & 0x80 != 0 {
                return Some(p);
            }
        }
    }

    fn menuex_items(&mut self, mut p: usize, depth: usize) -> Option<usize> {
        if depth > 16 {
            return None;
        }
        loop {
            p = align4(p);
            let id = u32_at(self.data, p + 8)?;
            let res = u16_at(self.data, p + 12)?;
            p += 14;
            let (text, len) = utf16le_cstr(self.data, p)?;
            self.emit(p, len, Enc::Utf16Le, &format!("item {id}"), text);
            p = align4(p + len + 2);
            if res & 0x01 != 0 {
                p += 4; // dwHelpId
                p = self.menuex_items(p, depth + 1)?;
            }
            if res & 0x80 != 0 {
                return Some(p);
            }
        }
    }

    /// RT_MESSAGETABLE: blocks of ANSI or UTF-16 messages.
    fn message_table(&mut self) -> Option<()> {
        let blocks = u32_at(self.data, 0)? as usize;
        for b in 0..blocks.min(4096) {
            let base = 4 + b * 12;
            let low = u32_at(self.data, base)?;
            let high = u32_at(self.data, base + 4)?;
            let mut p = u32_at(self.data, base + 8)? as usize;
            for id in low..=high.min(low.saturating_add(65535)) {
                let len = u16_at(self.data, p)? as usize;
                let flags = u16_at(self.data, p + 2)?;
                if len < 4 {
                    break;
                }
                let body = self.data.get(p + 4..p + len)?;
                let what = format!("message 0x{id:x}");
                if flags & 1 != 0 {
                    let units = body
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .take_while(|c| **c != [0, 0])
                        .count();
                    let text = utf16le(&body[..units * 2]);
                    self.emit(
                        p + 4,
                        units * 2,
                        Enc::Utf16Le,
                        &what,
                        text.trim_end().to_string(),
                    );
                } else {
                    let n = body.iter().position(|&c| c == 0).unwrap_or(body.len());
                    let text = String::from_utf8_lossy(&body[..n]).into_owned();
                    self.emit(p + 4, n, Enc::Ascii, &what, text.trim_end().to_string());
                }
                p += len;
            }
        }
        Some(())
    }

    /// Resources of unknown layout (RCDATA, HTML, custom types): raw scan.
    fn raw(&mut self, cfg: &ScanConfig) {
        let mut hits: Vec<Hit> = Vec::new();
        cfg.scan(self.data, &mut hits);
        for h in hits {
            self.emit(h.start, h.end - h.start, h.enc, "", h.text);
        }
    }
}

// ---------------------------------------------------------------------------
// .NET metadata
// ---------------------------------------------------------------------------

/// Strings from the CLR metadata: the runtime version, the `#Strings`
/// identifier heap and the `#US` user-string heap (string literals).
pub fn dotnet(pe: &PeImage, clr_rva: u32, c: &mut Collector) -> Option<()> {
    let hdr = pe.bytes(clr_rva, 72)?;
    let md_rva = u32_at(hdr, 8)?;
    let md_size = u32_at(hdr, 12)?;
    let md = pe.bytes(md_rva, md_size as usize)?;
    if u32_at(md, 0)? != 0x424a_5342 {
        return None;
    }
    let ver_len = u32_at(md, 12)? as usize;
    let ver = md.get(16..16 + ver_len)?;
    let n = ver.iter().position(|&b| b == 0).unwrap_or(ver.len());
    c.push(
        pe,
        md_rva + 16,
        n,
        Enc::Ascii,
        ".NET metadata version".into(),
        String::from_utf8_lossy(&ver[..n]).into_owned(),
    );
    let mut p = 16 + ver_len;
    let streams = u16_at(md, p + 2)?;
    p += 4;
    for _ in 0..streams {
        let off = u32_at(md, p)? as usize;
        let size = u32_at(md, p + 4)? as usize;
        let name_bytes = md.get(p + 8..)?;
        let nlen = name_bytes.iter().position(|&b| b == 0)?;
        let name = String::from_utf8_lossy(&name_bytes[..nlen]).into_owned();
        p = align4(p + 8 + nlen + 1);
        let heap = md.get(off..off + size)?;
        let heap_rva = md_rva + off as u32;
        match name.as_str() {
            "#US" => {
                if let Some(o) = pe.rva_to_off(heap_rva) {
                    c.covered.push((o, o + size as u64));
                }
                for (pos, len, text) in us_heap(heap) {
                    c.push(
                        pe,
                        heap_rva + pos as u32,
                        len,
                        Enc::Utf16Le,
                        ".NET #US".into(),
                        text,
                    );
                }
            }
            "#Strings" => {
                if let Some(o) = pe.rva_to_off(heap_rva) {
                    c.covered.push((o, o + size as u64));
                }
                for (pos, len, text) in strings_heap(heap) {
                    let enc = if text.is_ascii() {
                        Enc::Ascii
                    } else {
                        Enc::Utf8
                    };
                    c.push(
                        pe,
                        heap_rva + pos as u32,
                        len,
                        enc,
                        ".NET #Strings".into(),
                        text,
                    );
                }
            }
            _ => {}
        }
    }
    Some(())
}

/// Entries of a `#US` heap: (offset, byte length, text). Each blob is a
/// compressed length, UTF-16LE characters and one trailing flag byte.
pub fn us_heap(heap: &[u8]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < heap.len() {
        let b0 = heap[i];
        let (len, hdr) = if b0 & 0x80 == 0 {
            (b0 as usize, 1)
        } else if b0 & 0xc0 == 0x80 {
            match heap.get(i + 1) {
                Some(&b1) => ((((b0 & 0x3f) as usize) << 8) | b1 as usize, 2),
                None => break,
            }
        } else if b0 & 0xe0 == 0xc0 {
            match heap.get(i + 1..i + 4) {
                Some(b) => (
                    (((b0 & 0x1f) as usize) << 24)
                        | ((b[0] as usize) << 16)
                        | ((b[1] as usize) << 8)
                        | b[2] as usize,
                    4,
                ),
                None => break,
            }
        } else {
            break;
        };
        let start = i + hdr;
        if len > 1 {
            let Some(chars) = heap.get(start..start + ((len - 1) & !1)) else {
                break;
            };
            out.push((start, chars.len(), utf16le(chars)));
        }
        i = start + len;
    }
    out
}

/// Entries of a `#Strings` heap: NUL-terminated UTF-8 identifiers.
pub fn strings_heap(heap: &[u8]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < heap.len() {
        let n = heap[i..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(heap.len() - i);
        if n > 0 {
            out.push((i, n, String::from_utf8_lossy(&heap[i..i + n]).into_owned()));
        }
        i += n + 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Imports and exports
// ---------------------------------------------------------------------------

pub fn imports_exports<Pe: ImageNtHeaders>(f: &PeFile<'_, Pe>, pe: &PeImage, c: &mut Collector) {
    use object::read::pe::ImageThunkData;
    if let Ok(Some(table)) = f.import_table()
        && let Ok(mut descs) = table.descriptors()
    {
        while let Ok(Some(d)) = descs.next() {
            let name_rva = d.name.get(LE);
            let dll = match pe.cstr(name_rva) {
                Some((s, n)) => {
                    c.push(pe, name_rva, n, Enc::Ascii, "import DLL".into(), s.clone());
                    s
                }
                None => continue,
            };
            let oft = d.original_first_thunk.get(LE);
            let list = if oft != 0 { oft } else { d.first_thunk.get(LE) };
            if let Ok(mut thunks) = table.thunks(list) {
                while let Ok(Some(thunk)) = thunks.next::<Pe>() {
                    if thunk.is_ordinal() {
                        continue;
                    }
                    let hn = thunk.address();
                    if let Some((s, n)) = pe.cstr(hn + 2) {
                        c.push(pe, hn + 2, n, Enc::Ascii, format!("import {dll}"), s);
                    }
                }
            }
        }
    }
    if let Ok(Some(table)) = f.delay_load_import_table()
        && let Ok(mut descs) = table.descriptors()
    {
        while let Ok(Some(d)) = descs.next() {
            let name_rva = d.dll_name_rva.get(LE);
            if let Some((s, n)) = pe.cstr(name_rva) {
                c.push(pe, name_rva, n, Enc::Ascii, "delay import DLL".into(), s);
            }
        }
    }
    if let Ok(Some(table)) = f.export_table() {
        let d = table.directory();
        let name_rva = d.name.get(LE);
        if let Some((s, n)) = pe.cstr(name_rva) {
            c.push(pe, name_rva, n, Enc::Ascii, "export DLL name".into(), s);
        }
        for (ptr, _) in table.name_iter() {
            if let Some((s, n)) = pe.cstr(ptr) {
                c.push(pe, ptr, n, Enc::Ascii, "export".into(), s);
            }
        }
        for a in table.addresses() {
            let a = a.get(LE);
            if table.is_forward(a)
                && let Some((s, n)) = pe.cstr(a)
            {
                c.push(pe, a, n, Enc::Ascii, "export forwarder".into(), s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotnet_user_strings() {
        // Heap: empty entry, "Hi!" (len 7 = 6 bytes + flag), then a 130-byte
        // entry using the two-byte length form.
        let mut heap = vec![0u8];
        heap.push(7);
        heap.extend("Hi!".encode_utf16().flat_map(|u| u.to_le_bytes()));
        heap.push(0);
        let long: String = "x".repeat(64);
        heap.extend_from_slice(&[0x80, 129]);
        heap.extend(long.encode_utf16().flat_map(|u| u.to_le_bytes()));
        heap.push(0);
        let got = us_heap(&heap);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (2, 6, "Hi!".to_string()));
        assert_eq!(got[1].2, long);
        assert_eq!(got[1].0, 11);
    }

    #[test]
    fn dotnet_identifier_strings() {
        let got = strings_heap(b"\0<Module>\0Program\0Main\0");
        let names: Vec<&str> = got.iter().map(|g| g.2.as_str()).collect();
        assert_eq!(names, ["<Module>", "Program", "Main"]);
        assert_eq!(got[1].0, 10);
    }
}
