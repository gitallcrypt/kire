//! OS/2 LX executables (32-bit OS/2 2.0 and later), read by rebuilding them
//! as a PE32 image in memory that the rest of Kire reads as any
//! other: each object a section at its address with its pages loaded
//! (iterated EXEPACK pages expanded) and its fixups applied, the imports
//! (by module and ordinal or name) as an import table whose calls go
//! through `jmp [slot]` stubs, the entry table as exports, the internal
//! 32-bit fixups as base relocations. What can't be carried over (16-bit
//! selectors, EXEPACK2-compressed pages) is counted in a note section,
//! `.rsolx`, never dropped silently.

use std::collections::BTreeMap;

/// Where the LX header starts: after a DOS stub (`e_lfanew`), or at 0.
pub fn header_offset(data: &[u8]) -> Option<usize> {
    if data.get(0..2) == Some(b"LX") {
        return Some(0);
    }
    if data.get(0..2) != Some(b"MZ") {
        return None;
    }
    let n = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?) as usize;
    (data.get(n..n + 2) == Some(b"LX")).then_some(n)
}

#[derive(Clone, Debug)]
pub struct Object {
    pub vsize: u32,
    pub base: u32,
    pub flags: u32,
    pub first_page: u32,
    pub npages: u32,
}

impl Object {
    pub fn code(&self) -> bool {
        self.flags & 0x4 != 0
    }
    pub fn writable(&self) -> bool {
        self.flags & 0x2 != 0
    }
    /// 32-bit (the big/default bit); else 16-bit.
    pub fn big(&self) -> bool {
        self.flags & 0x2000 != 0
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    /// An object and an offset in it (16- or 32-bit, or a call gate).
    At {
        object: u32,
        offset: u32,
        exported: bool,
    },
    /// Another module's function, by ordinal or by name.
    Forward { module: String, import: Import },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Import {
    Ordinal(u32),
    Name(String),
}

#[derive(Debug, Default)]
pub struct Lx {
    pub module: String,
    pub flags: u32,
    pub objects: Vec<Object>,
    pub page_size: u32,
    pub eip: Option<(u32, u32)>,
    pub entries: BTreeMap<u32, Entry>,
    /// Names of entries (resident and non-resident tables), by ordinal.
    pub names: BTreeMap<u32, String>,
    /// The non-resident table's first entry: the module's description.
    pub description: Option<String>,
    pub modules: Vec<String>,
    pagetab: usize,
    fixpages: usize,
    fixrecs: usize,
    impproc: usize,
    data_pages: usize,
    shift: u32,
    npages: u32,
}

struct R<'a>(&'a [u8]);
impl R<'_> {
    fn bytes(&self, at: usize, n: usize) -> Result<&[u8], String> {
        self.0
            .get(at..at.checked_add(n).ok_or("bad offset")?)
            .ok_or_else(|| format!("past the end of the file (at {at:#x})"))
    }
    fn u8(&self, at: usize) -> Result<u32, String> {
        Ok(self.bytes(at, 1)?[0] as u32)
    }
    fn u16(&self, at: usize) -> Result<u32, String> {
        let b = self.bytes(at, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]) as u32)
    }
    fn u32(&self, at: usize) -> Result<u32, String> {
        let b = self.bytes(at, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// A length-prefixed string (the high bit of the length aside).
    fn pstr(&self, at: usize) -> Result<(String, usize), String> {
        let n = (self.u8(at)? & 0x7f) as usize;
        let s = String::from_utf8_lossy(self.bytes(at + 1, n)?).into_owned();
        Ok((s, 1 + n))
    }
}

/// Read the module's tables.
pub fn parse(data: &[u8]) -> Result<Lx, String> {
    let h = header_offset(data).ok_or("no LX header")?;
    let r = R(data);
    if r.u8(h + 2)? != 0 || r.u8(h + 3)? != 0 {
        return Err("big-endian LX: not supported".into());
    }
    let mut lx = Lx {
        flags: r.u32(h + 0x10)?,
        npages: r.u32(h + 0x14)?,
        page_size: r.u32(h + 0x28)?,
        shift: r.u32(h + 0x2c)?,
        pagetab: h + r.u32(h + 0x48)? as usize,
        fixpages: h + r.u32(h + 0x68)? as usize,
        fixrecs: h + r.u32(h + 0x6c)? as usize,
        impproc: h + r.u32(h + 0x78)? as usize,
        data_pages: r.u32(h + 0x80)? as usize,
        ..Default::default()
    };
    if lx.page_size == 0 || lx.page_size > 0x10000 || lx.shift > 16 {
        return Err(format!(
            "page size {} (shift {}) not read",
            lx.page_size, lx.shift
        ));
    }
    let eip_obj = r.u32(h + 0x18)?;
    if eip_obj != 0 {
        lx.eip = Some((eip_obj, r.u32(h + 0x1c)?));
    }
    let objtab = h + r.u32(h + 0x40)? as usize;
    let nobj = r.u32(h + 0x44)?;
    if nobj > 4096 {
        return Err(format!("{nobj} objects"));
    }
    for i in 0..nobj as usize {
        let o = objtab + 24 * i;
        lx.objects.push(Object {
            vsize: r.u32(o)?,
            base: r.u32(o + 4)?,
            flags: r.u32(o + 8)?,
            first_page: r.u32(o + 12)?,
            npages: r.u32(o + 16)?,
        });
    }
    // Names: the resident table (its first entry the module's name), the
    // non-resident one (its first the description).
    let mut names = |at: usize, first: &mut Option<String>| -> Result<(), String> {
        let mut at = at;
        let mut i = 0;
        while r.u8(at)? != 0 {
            let (s, n) = r.pstr(at)?;
            let ord = r.u16(at + n)?;
            if i == 0 {
                *first = Some(s);
            } else {
                lx.names.entry(ord).or_insert(s);
            }
            at += n + 2;
            i += 1;
        }
        Ok(())
    };
    let resident = r.u32(h + 0x58)?;
    let mut module = None;
    if resident != 0 {
        names(h + resident as usize, &mut module)?;
    }
    let nonres = r.u32(h + 0x88)?;
    let mut description = None;
    if nonres != 0 && r.u32(h + 0x8c)? != 0 {
        names(nonres as usize, &mut description)?;
    }
    lx.module = module.unwrap_or_default();
    lx.description = description;
    // Import modules.
    let impmod = h + r.u32(h + 0x70)? as usize;
    let mut at = impmod;
    for _ in 0..r.u32(h + 0x74)?.min(1024) {
        let (s, n) = r.pstr(at)?;
        lx.modules.push(s);
        at += n;
    }
    // The entry table: bundles of entries of one kind.
    let entry = r.u32(h + 0x5c)?;
    if entry != 0 {
        let mut at = h + entry as usize;
        let mut ord = 1u32;
        loop {
            let cnt = r.u8(at)?;
            if cnt == 0 {
                break;
            }
            let ty = r.u8(at + 1)? & 0x7f;
            at += 2;
            match ty {
                0 => {
                    ord = ord.checked_add(cnt).ok_or("LX entry ordinal overflow")?;
                }
                1..=3 => {
                    let object = r.u16(at)?;
                    at += 2;
                    for _ in 0..cnt {
                        let fl = r.u8(at)?;
                        let (offset, size) = match ty {
                            1 => (r.u16(at + 1)?, 3),
                            2 => (r.u16(at + 1)?, 5),
                            _ => (r.u32(at + 1)?, 5),
                        };
                        lx.entries.insert(
                            ord,
                            Entry::At {
                                object,
                                offset,
                                exported: fl & 1 != 0,
                            },
                        );
                        at += size;
                        ord += 1;
                    }
                }
                4 => {
                    at += 2;
                    for _ in 0..cnt {
                        let fl = r.u8(at)?;
                        let m = r.u16(at + 1)?;
                        let v = r.u32(at + 3)?;
                        let module = lx
                            .modules
                            .get(m.wrapping_sub(1) as usize)
                            .cloned()
                            .unwrap_or_default();
                        let import = if fl & 1 != 0 {
                            Import::Ordinal(v)
                        } else {
                            Import::Name(r.pstr(lx.impproc + v as usize)?.0)
                        };
                        lx.entries.insert(ord, Entry::Forward { module, import });
                        at += 7;
                        ord += 1;
                    }
                }
                _ => return Err(format!("entry bundle of type {ty}")),
            }
        }
    }
    Ok(lx)
}

/// A part of an LX file: start, end, what it is, the address its first
/// byte is loaded at.
pub type FilePart = (u64, u64, String, Option<u64>);

/// The file's parts by file offset (start, end, what, the address of
/// its first byte when it is loaded), and where the overlay starts (what
/// is past every table and page: a self-extractor's archive), for the
/// file as it is on disk, not the image rebuilt from it.
pub fn file_layout(data: &[u8]) -> Option<(Vec<FilePart>, u64)> {
    let h = header_offset(data)?;
    let lx = parse(data).ok()?;
    let r = R(data);
    let len = data.len() as u64;
    let mut parts: Vec<FilePart> = Vec::new();
    let mut end = 0u64;
    let mut add = |parts: &mut Vec<_>, start: u64, n: u64, what: String, at: Option<u64>| {
        if n > 0 && start < len {
            let e = (start + n).min(len);
            parts.push((start, e, what, at));
            end = end.max(e);
        }
    };
    add(&mut parts, 0, h as u64, "MZ stub".into(), None);
    // The loader section and the fixup section follow the header.
    let loader = r.u32(h + 0x40).ok()? as u64;
    let loader_size = r.u32(h + 0x38).ok()? as u64;
    let fix_size = r.u32(h + 0x30).ok()? as u64;
    add(
        &mut parts,
        h as u64,
        loader.max(0xc4) + loader_size,
        "LX header and loader section".into(),
        None,
    );
    let fix = lx.fixpages as u64;
    add(&mut parts, fix, fix_size, "fixup section".into(), None);
    // Each object's pages with file data.
    for (k, o) in lx.objects.iter().enumerate() {
        for i in 0..o.npages {
            let Some(page) = o.first_page.checked_add(i).and_then(|p| p.checked_sub(1)) else {
                continue;
            };
            let Some(e) = (page as usize)
                .checked_mul(8)
                .and_then(|o| lx.pagetab.checked_add(o))
            else {
                continue;
            };
            let (Ok(off), Ok(size), Ok(flags)) = (r.u32(e), r.u16(e + 4), r.u16(e + 6)) else {
                continue;
            };
            // (Invalid and zero-filled pages have no bytes in the file.)
            if matches!(flags, 2 | 3) || size == 0 {
                continue;
            }
            let start = lx.data_pages as u64 + ((off as u64) << lx.shift);
            let kind = match flags {
                1 => ", iterated",
                5 => ", compressed",
                _ => "",
            };
            let at = o.base as u64 + i as u64 * lx.page_size as u64;
            add(
                &mut parts,
                start,
                size as u64,
                format!("object {} page {}{kind} (address {at:#x})", k + 1, i + 1),
                (flags == 0).then_some(at),
            );
        }
    }
    let nonres = r.u32(h + 0x88).ok()? as u64;
    add(
        &mut parts,
        nonres,
        r.u32(h + 0x8c).ok()? as u64,
        "non-resident name table".into(),
        None,
    );
    let debug = r.u32(h + 0x98).ok()? as u64;
    add(
        &mut parts,
        debug,
        r.u32(h + 0x9c).ok()? as u64,
        "debug information".into(),
        None,
    );
    let overlay = end.min(len);
    if overlay < len {
        parts.push((
            overlay,
            len,
            "overlay (past the module: not loaded)".into(),
            None,
        ));
    }
    parts.sort_by_key(|p| (p.0, p.1));
    Some((parts, overlay))
}

/// Counts of what the image could not carry over.
#[derive(Default, Debug)]
pub struct Left {
    /// 32-bit functions that call a 16-bit function of another module
    /// (`VIOCALLS.VioGetAnsi`) through a 16-bit object (the stack made
    /// 16:16, `jmp far` to a `call far` there, back): each one's address
    /// and the function's name. They are its stand-ins' place in the
    /// emulator, and named after the function (`Vio16GetAnsi`, as OS/2's
    /// 32-bit toolkit names them), with the bytes of arguments it takes
    /// off the stack (the 16-bit function's, which it copies).
    pub thunks16: Vec<(u64, String, u32)>,
    pub selectors: usize,
    pub compressed_pages: usize,
    pub invalid_pages: usize,
    pub unknown_fixups: usize,
    pub applied: usize,
}

/// A fixup's target.
enum Target {
    Addr(u64),
    Import(String, Import),
}

impl Lx {
    /// Object `n`'s bytes as loaded (its pages; iterated ones expanded).
    fn load(&self, data: &[u8], n: usize, left: &mut Left) -> Result<Vec<u8>, String> {
        let r = R(data);
        let o = &self.objects[n];
        let ps = self.page_size as usize;
        let mut out = vec![
            0u8;
            (o.vsize as usize)
                .max(o.npages as usize * ps)
                .min(0x4000_0000)
        ];
        for k in 0..o.npages as usize {
            let page = o.first_page as usize + k;
            if page == 0 || page > self.npages as usize {
                return Err(format!("object {} names page {page}", n + 1));
            }
            let e = self.pagetab + 8 * (page - 1);
            let off = (r.u32(e)? as usize) << self.shift;
            let size = r.u16(e + 4)? as usize;
            let flags = r.u16(e + 6)?;
            let dst = k * ps;
            if dst >= out.len() {
                break;
            }
            let room = (out.len() - dst).min(ps);
            match flags {
                0 => {
                    let src = r.bytes(self.data_pages + off, size.min(room))?;
                    out[dst..dst + src.len()].copy_from_slice(src);
                }
                1 => {
                    // EXEPACK: records of (count, length, pattern).
                    let mut at = self.data_pages + off;
                    let end = at + size;
                    let mut w = dst;
                    while at + 4 <= end && w < dst + room {
                        let count = r.u16(at)? as usize;
                        let len = r.u16(at + 2)? as usize;
                        let pat = r.bytes(at + 4, len)?;
                        for _ in 0..count {
                            let n = len.min(dst + room - w);
                            out[w..w + n].copy_from_slice(&pat[..n]);
                            w += n;
                            if w >= dst + room {
                                break;
                            }
                        }
                        at += 4 + len;
                        if len == 0 {
                            break;
                        }
                    }
                }
                2 => left.invalid_pages += 1,
                3 => {}
                5 => left.compressed_pages += 1,
                f => return Err(format!("page {page}: flags {f}")),
            }
        }
        Ok(out)
    }

    fn target_of(&self, entry: u32) -> Option<Target> {
        match self.entries.get(&entry)? {
            Entry::At { object, offset, .. } => {
                let o = self.objects.get(object.wrapping_sub(1) as usize)?;
                Some(Target::Addr(o.base as u64 + *offset as u64))
            }
            Entry::Forward { module, import } => {
                Some(Target::Import(module.clone(), import.clone()))
            }
        }
    }
}

struct Pe {
    sections: Vec<(String, u32, u32, Vec<u8>, u32)>, // name, va, vsize, bytes, characteristics
}

fn align(v: u32, a: u32) -> u32 {
    v.div_ceil(a) * a
}

/// The module as a PE32 image, and what could not be carried over.
pub fn to_pe(data: &[u8]) -> Result<(Vec<u8>, Lx, Left), String> {
    let lx = parse(data)?;
    let r = R(data);
    let mut left = Left::default();
    let mut images: Vec<Vec<u8>> = Vec::new();
    for n in 0..lx.objects.len() {
        images.push(lx.load(data, n, &mut left)?);
    }
    // Imports, in the order first met; each gets a slot and a stub.
    let mut imports: Vec<(String, Import)> = Vec::new();
    let mut fixups: Vec<(usize, usize, u8, Target)> = Vec::new(); // object, offset, source type, target
    let mut absolute: Vec<u64> = Vec::new();
    let ps = lx.page_size as usize;
    for (n, o) in lx.objects.iter().enumerate() {
        for k in 0..o.npages as usize {
            let page = o.first_page as usize + k;
            let from = lx.fixrecs + r.u32(lx.fixpages + 4 * (page - 1))? as usize;
            let to = lx.fixrecs + r.u32(lx.fixpages + 4 * page)? as usize;
            let mut at = from;
            while at < to {
                let src = r.u8(at)? as u8;
                let fl = r.u8(at + 1)?;
                at += 2;
                let mut offsets: Vec<i32> = Vec::new();
                let list = if src & 0x20 != 0 {
                    let c = r.u8(at)?;
                    at += 1;
                    Some(c)
                } else {
                    offsets.push(r.u16(at)? as u16 as i16 as i32);
                    at += 2;
                    None
                };
                let wide = fl & 0x40 != 0;
                let num = |at: &mut usize, w: bool| -> Result<u32, String> {
                    let v = if w { r.u16(*at)? } else { r.u8(*at)? };
                    *at += if w { 2 } else { 1 };
                    Ok(v)
                };
                let target = match fl & 3 {
                    0 => {
                        let obj = num(&mut at, wide)?;
                        let off = if src & 0xf == 2 {
                            0
                        } else if fl & 0x10 != 0 {
                            let v = r.u32(at)?;
                            at += 4;
                            v
                        } else {
                            let v = r.u16(at)?;
                            at += 2;
                            v
                        };
                        let base = lx
                            .objects
                            .get(obj.wrapping_sub(1) as usize)
                            .map(|o| o.base)
                            .unwrap_or(0);
                        Target::Addr(base as u64 + off as u64)
                    }
                    1 => {
                        let m = num(&mut at, wide)?;
                        let ord = if fl & 0x80 != 0 {
                            let v = r.u8(at)?;
                            at += 1;
                            v
                        } else if fl & 0x10 != 0 {
                            let v = r.u32(at)?;
                            at += 4;
                            v
                        } else {
                            let v = r.u16(at)?;
                            at += 2;
                            v
                        };
                        let module = lx
                            .modules
                            .get(m.wrapping_sub(1) as usize)
                            .cloned()
                            .unwrap_or_default();
                        Target::Import(module, Import::Ordinal(ord))
                    }
                    2 => {
                        let m = num(&mut at, wide)?;
                        let off = if fl & 0x10 != 0 {
                            let v = r.u32(at)?;
                            at += 4;
                            v
                        } else {
                            let v = r.u16(at)?;
                            at += 2;
                            v
                        };
                        let module = lx
                            .modules
                            .get(m.wrapping_sub(1) as usize)
                            .cloned()
                            .unwrap_or_default();
                        Target::Import(module, Import::Name(r.pstr(lx.impproc + off as usize)?.0))
                    }
                    _ => {
                        let e = num(&mut at, wide)?;
                        match lx.target_of(e) {
                            Some(t) => t,
                            None => {
                                left.unknown_fixups += 1;
                                Target::Addr(0)
                            }
                        }
                    }
                };
                let additive = if fl & 4 != 0 {
                    if fl & 0x20 != 0 {
                        let v = r.u32(at)?;
                        at += 4;
                        v as u64
                    } else {
                        let v = r.u16(at)?;
                        at += 2;
                        v as u64
                    }
                } else {
                    0
                };
                if let Some(c) = list {
                    for _ in 0..c {
                        offsets.push(r.u16(at)? as u16 as i16 as i32);
                        at += 2;
                    }
                }
                for so in offsets {
                    let site = k as i64 * ps as i64 + so as i64;
                    if site < 0 {
                        continue;
                    }
                    let t = match &target {
                        Target::Addr(a) => Target::Addr(a.wrapping_add(additive)),
                        Target::Import(m, i) => {
                            if !imports.iter().any(|(m2, i2)| m2 == m && i2 == i) {
                                imports.push((m.clone(), i.clone()));
                            }
                            Target::Import(m.clone(), i.clone())
                        }
                    };
                    fixups.push((n, site as usize, src & 0xf, t));
                }
            }
        }
    }
    // The image's layout: the objects where they ask to be, then the
    // stubs, the import table, the exports, the relocations and the note.
    let mut objs: Vec<usize> = (0..lx.objects.len()).collect();
    objs.sort_by_key(|&n| lx.objects[n].base);
    let lowest = objs.first().map(|&n| lx.objects[n].base).unwrap_or(0x10000);
    let image_base = (lowest.saturating_sub(0x1000)) & !0xfff;
    let mut next = objs
        .iter()
        .map(|&n| lx.objects[n].base + align(lx.objects[n].vsize.max(1), 0x1000))
        .max()
        .unwrap_or(lowest);
    next = align(next, 0x1000);
    let stubs_va = next;
    next = align(stubs_va + 8 * imports.len() as u32 + 1, 0x1000);
    let idata_va = next;
    // Import table: descriptors, then per module its lookup and address
    // tables, then the names.
    let mut mods: Vec<String> = Vec::new();
    for (m, _) in &imports {
        if !mods.contains(m) {
            mods.push(m.clone());
        }
    }
    let mut idata: Vec<u8> = vec![0; 20 * (mods.len() + 1)];
    let mut slot_of: BTreeMap<(String, Import), u32> = BTreeMap::new();
    let mut fixups_names: Vec<(usize, Vec<(String, Import)>)> = Vec::new();
    for m in &mods {
        let list: Vec<(String, Import)> =
            imports.iter().filter(|(m2, _)| m2 == m).cloned().collect();
        fixups_names.push((idata.len(), list.clone()));
        idata.resize(idata.len() + 4 * (list.len() + 1) * 2, 0);
    }
    let mut name_rva: BTreeMap<String, u32> = BTreeMap::new();
    for (i, m) in mods.iter().enumerate() {
        let (tables, list) = &fixups_names[i];
        let ilt = *tables;
        let iat = ilt + 4 * (list.len() + 1);
        for (j, (mm, imp)) in list.iter().enumerate() {
            let named = match imp {
                Import::Name(s) => Some(s.clone()),
                Import::Ordinal(o) => crate::lx_ordinals::name(mm, *o).map(str::to_string),
            };
            let v = match named {
                Some(s) => {
                    if idata.len() % 2 == 1 {
                        idata.push(0);
                    }
                    let at = idata_va - image_base + idata.len() as u32;
                    let hint = match imp {
                        Import::Ordinal(o) => *o as u16,
                        _ => 0,
                    };
                    idata.extend_from_slice(&hint.to_le_bytes());
                    idata.extend_from_slice(s.as_bytes());
                    idata.push(0);
                    at
                }
                None => match imp {
                    Import::Ordinal(o) => 0x8000_0000 | (*o & 0xffff),
                    Import::Name(_) => unreachable!(),
                },
            };
            idata[ilt + 4 * j..ilt + 4 * j + 4].copy_from_slice(&v.to_le_bytes());
            idata[iat + 4 * j..iat + 4 * j + 4].copy_from_slice(&v.to_le_bytes());
            slot_of.insert(
                (mm.clone(), imp.clone()),
                idata_va + iat as u32 + 4 * j as u32,
            );
        }
        let at = idata_va - image_base + idata.len() as u32;
        idata.extend_from_slice(m.as_bytes());
        idata.extend_from_slice(b".DLL\0");
        name_rva.insert(m.clone(), at);
        let d = 20 * i;
        let rva = |off: usize| idata_va - image_base + off as u32;
        idata[d..d + 4].copy_from_slice(&rva(ilt).to_le_bytes());
        idata[d + 12..d + 16].copy_from_slice(&at.to_le_bytes());
        idata[d + 16..d + 20].copy_from_slice(&rva(iat).to_le_bytes());
    }
    // (The address tables lie among the lookup tables: the directory
    // covers them all.)
    let tables = 20 * (mods.len() as u32 + 1);
    let tables_end = fixups_names
        .last()
        .map(|(at, list)| (*at + 8 * (list.len() + 1)) as u32)
        .unwrap_or(tables);
    // The stubs: `jmp [slot]`.
    let mut stubs = Vec::new();
    let mut stub_of: BTreeMap<(String, Import), u32> = BTreeMap::new();
    for (i, key) in imports.iter().enumerate() {
        let slot = slot_of[key];
        stubs.extend_from_slice(&[0xff, 0x25]);
        stubs.extend_from_slice(&slot.to_le_bytes());
        stubs.extend_from_slice(&[0xcc, 0xcc]);
        stub_of.insert(key.clone(), stubs_va + 8 * i as u32);
    }
    // The thunks to 16-bit functions: a `jmp far` (16:16) in 32-bit code
    // to a `call far` in a 16-bit object whose target is an import.
    for (n, site, src, t) in &fixups {
        let (0x03, Target::Addr(a)) = (src, t) else {
            continue;
        };
        if !lx.objects[*n].big() || crate::switches::on("KIRE_LX_THUNKS16_OFF") {
            continue;
        }
        let Some(m) = lx
            .objects
            .iter()
            .position(|o| !o.big() && *a >= o.base as u64 && *a < o.base as u64 + o.vsize as u64)
        else {
            continue;
        };
        let call = (*a - lx.objects[m].base as u64) as usize;
        let img = &images[*n];
        if *site < 2 || img.get(site - 2..*site) != Some(&[0x66, 0xea][..]) {
            continue;
        }
        if images[m].get(call) != Some(&0x9a) {
            continue;
        }
        let Some(name) = fixups
            .iter()
            .find_map(|(k, s2, src2, t2)| match (src2, t2) {
                (0x03, Target::Import(module, imp)) if *k == m && *s2 == call + 1 => {
                    Some(match imp {
                        Import::Name(x) => x.clone(),
                        Import::Ordinal(o) => crate::lx_ordinals::name(module, *o)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("{module}.#{o}")),
                    })
                }
                _ => None,
            })
        else {
            continue;
        };
        // (Its start: the `enter` before, within its prologue's reach.)
        let lo = site.saturating_sub(0x50);
        let Some(start) = (lo..site - 2)
            .rev()
            .find(|&i| img.get(i) == Some(&0xc8) && img.get(i + 3) == Some(&0))
        else {
            continue;
        };
        // (The arguments it copies: `mov ecx, N; ... rep movsb`.)
        let Some(args) = (start..site - 2)
            .find(|&i| img.get(i) == Some(&0xb9))
            .and_then(|i| img.get(i + 1..i + 5))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .filter(|n| *n <= 64)
        else {
            continue;
        };
        // `VioGetAnsi`: `Vio16GetAnsi`.
        let name = match name.get(..3) {
            Some(p) if name.len() > 3 && p.chars().all(|c| c.is_ascii_alphabetic()) => {
                format!("{p}16{}", &name[3..])
            }
            _ => format!("{name}16"),
        };
        let at = lx.objects[*n].base as u64 + start as u64;
        if !left.thunks16.iter().any(|x| x.0 == at) {
            left.thunks16.push((at, name, args));
        }
    }
    // Apply the fixups.
    for (n, site, src, t) in &fixups {
        let value = match t {
            Target::Addr(a) => *a as u32,
            Target::Import(m, i) => stub_of[&(m.clone(), i.clone())],
        };
        let img = &mut images[*n];
        let at = *site;
        let put = |img: &mut Vec<u8>, at: usize, b: &[u8]| {
            for (i, x) in b.iter().enumerate() {
                if let Some(p) = img.get_mut(at + i) {
                    *p = *x;
                }
            }
        };
        let here = lx.objects[*n].base.wrapping_add(at as u32);
        match src {
            0x07 => {
                put(img, at, &value.to_le_bytes());
                if matches!(t, Target::Addr(_)) {
                    absolute.push(here as u64);
                }
                left.applied += 1;
            }
            0x08 => {
                put(
                    img,
                    at,
                    &value.wrapping_sub(here.wrapping_add(4)).to_le_bytes(),
                );
                left.applied += 1;
            }
            0x00 => {
                put(img, at, &[value as u8]);
                left.applied += 1;
            }
            0x05 => {
                put(img, at, &(value as u16).to_le_bytes());
                left.applied += 1;
            }
            0x06 => {
                // 16:32: the flat offset; no selector in a flat image.
                put(img, at, &value.to_le_bytes());
                left.selectors += 1;
            }
            0x02 | 0x03 => left.selectors += 1,
            _ => left.unknown_fixups += 1,
        }
    }
    let mut pe = Pe {
        sections: Vec::new(),
    };
    for &n in &objs {
        let o = &lx.objects[n];
        let mut bytes = std::mem::take(&mut images[n]);
        bytes.truncate(o.vsize as usize);
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        let ch = if o.code() && o.big() {
            0x6000_0020
        } else if o.writable() {
            0xc000_0040
        } else {
            0x4000_0040
        };
        // (A section name has eight bytes: OBJ1, OBJ4_16 for 16-bit code.)
        let name = if o.code() && !o.big() {
            format!("OBJ{}_16", n + 1)
        } else {
            format!("OBJ{}", n + 1)
        };
        pe.sections.push((name, o.base, o.vsize.max(1), bytes, ch));
    }
    if !imports.is_empty() {
        pe.sections.push((
            ".lxstub".into(),
            stubs_va,
            stubs.len() as u32,
            stubs,
            0x6000_0020,
        ));
        pe.sections.push((
            ".idata".into(),
            idata_va,
            idata.len() as u32,
            idata,
            0xc000_0040,
        ));
        next = align(idata_va + pe.sections.last().unwrap().2, 0x1000);
    }
    // Exports: every entry, named where a table names it.
    let mut export_dir = (0u32, 0u32);
    let addressed: Vec<(u32, &Entry)> = lx.entries.iter().map(|(o, e)| (*o, e)).collect();
    if !addressed.is_empty() {
        let va = next;
        let rva0 = va - image_base;
        let first = addressed[0].0;
        let last = addressed.last().unwrap().0;
        let count = last
            .checked_sub(first)
            .and_then(|d| d.checked_add(1))
            .filter(|&c| c <= 1_000_000)
            .ok_or("LX export ordinal range too large")?;
        let named: Vec<(String, u32)> = {
            let mut v: Vec<(String, u32)> = lx
                .names
                .iter()
                .filter(|(o, _)| lx.entries.contains_key(o))
                .map(|(o, s)| (s.clone(), *o))
                .collect();
            v.sort();
            v
        };
        let mut ed = vec![0u8; 40];
        let funcs = ed.len();
        ed.resize(funcs + 4 * count as usize, 0);
        let names_at = ed.len();
        ed.resize(names_at + 4 * named.len(), 0);
        let ords_at = ed.len();
        ed.resize(ords_at + 2 * named.len(), 0);
        let dll = ed.len();
        ed.extend_from_slice(lx.module.as_bytes());
        ed.push(0);
        for (o, e) in &addressed {
            let v = match e {
                Entry::At { object, offset, .. } => lx
                    .objects
                    .get(object.wrapping_sub(1) as usize)
                    .map(|ob| ob.base + offset - image_base)
                    .unwrap_or(0),
                Entry::Forward { module, import } => {
                    let at = rva0 + ed.len() as u32;
                    let s = match import {
                        Import::Ordinal(n) => format!("{module}.#{n}"),
                        Import::Name(s) => format!("{module}.{s}"),
                    };
                    ed.extend_from_slice(s.as_bytes());
                    ed.push(0);
                    at
                }
            };
            let i = funcs + 4 * (o - first) as usize;
            ed[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (j, (s, o)) in named.iter().enumerate() {
            let at = rva0 + ed.len() as u32;
            ed.extend_from_slice(s.as_bytes());
            ed.push(0);
            ed[names_at + 4 * j..names_at + 4 * j + 4].copy_from_slice(&at.to_le_bytes());
            ed[ords_at + 2 * j..ords_at + 2 * j + 2]
                .copy_from_slice(&((o - first) as u16).to_le_bytes());
        }
        let put =
            |ed: &mut Vec<u8>, at: usize, v: u32| ed[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut ed, 12, rva0 + dll as u32);
        put(&mut ed, 16, first);
        put(&mut ed, 20, count);
        put(&mut ed, 24, named.len() as u32);
        put(&mut ed, 28, rva0 + funcs as u32);
        put(&mut ed, 32, rva0 + names_at as u32);
        put(&mut ed, 36, rva0 + ords_at as u32);
        export_dir = (rva0, ed.len() as u32);
        let len = ed.len() as u32;
        pe.sections
            .push((".edata".into(), va, len, ed, 0x4000_0040));
        next = align(va + len, 0x1000);
    }
    // Base relocations for the internal 32-bit fixups.
    let mut reloc_dir = (0u32, 0u32);
    absolute.sort_unstable();
    absolute.dedup();
    if !absolute.is_empty() {
        let mut rel = Vec::new();
        let mut i = 0;
        while i < absolute.len() {
            let page = (absolute[i] as u32 - image_base) & !0xfff;
            let mut entries = Vec::new();
            while i < absolute.len() && (absolute[i] as u32 - image_base) & !0xfff == page {
                entries.push(0x3000u16 | ((absolute[i] as u32 - image_base) & 0xfff) as u16);
                i += 1;
            }
            if entries.len() % 2 == 1 {
                entries.push(0);
            }
            rel.extend_from_slice(&page.to_le_bytes());
            rel.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
            for e in entries {
                rel.extend_from_slice(&e.to_le_bytes());
            }
        }
        reloc_dir = (next - image_base, rel.len() as u32);
        let len = rel.len() as u32;
        pe.sections
            .push((".reloc".into(), next, len, rel, 0x4200_0040));
        next = align(next + len, 0x1000);
    }
    // The note: what it was, and what could not be carried over.
    let mut note = format!(
        "kire LX: module {}{}; {} objects ({}); {} fixups applied",
        if lx.module.is_empty() {
            "?"
        } else {
            &lx.module
        },
        lx.description
            .as_deref()
            .map(|d| format!(" ({d})"))
            .unwrap_or_default(),
        lx.objects.len(),
        lx.objects
            .iter()
            .enumerate()
            .map(|(i, o)| format!(
                "{} {} {}-bit at {:#x}",
                i + 1,
                if o.code() { "code" } else { "data" },
                if o.big() { 32 } else { 16 },
                o.base
            ))
            .collect::<Vec<_>>()
            .join(", "),
        left.applied
    );
    if left.selectors > 0 {
        note += &format!(
            "; {} 16-bit selector fixups not applied (a flat image has no selectors)",
            left.selectors
        );
    }
    if left.compressed_pages > 0 {
        note += &format!(
            "; {} EXEPACK2-compressed pages not unpacked (left as zeros)",
            left.compressed_pages
        );
    }
    if left.invalid_pages > 0 {
        note += &format!("; {} invalid pages", left.invalid_pages);
    }
    if left.unknown_fixups > 0 {
        note += &format!(
            "; {} fixups of unknown kinds or targets not applied",
            left.unknown_fixups
        );
    }
    let note = note.into_bytes();
    let nlen = note.len() as u32;
    pe.sections
        .push((".rsolx".into(), next, nlen, note, 0x4200_0040));
    // Headers.
    let nsec = pe.sections.len();
    let headers = align(0x40 + 4 + 20 + 224 + 40 * nsec as u32, 0x200);
    let mut out = vec![0u8; headers as usize];
    out[0..2].copy_from_slice(b"MZ");
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    let c = 0x44;
    let dll = lx.flags & 0x38000 == 0x8000;
    let put16 =
        |o: &mut Vec<u8>, at: usize, v: u16| o[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |o: &mut Vec<u8>, at: usize, v: u32| o[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut out, c, 0x14c);
    put16(&mut out, c + 2, nsec as u16);
    put16(&mut out, c + 16, 224);
    put16(&mut out, c + 18, 0x0102 | if dll { 0x2000 } else { 0 });
    let opt = c + 20;
    put16(&mut out, opt, 0x10b);
    let entry_rva = lx
        .eip
        .and_then(|(o, off)| {
            lx.objects
                .get(o.wrapping_sub(1) as usize)
                .map(|ob| ob.base + off - image_base)
        })
        .unwrap_or(0);
    put32(&mut out, opt + 16, entry_rva);
    put32(&mut out, opt + 28, image_base);
    put32(&mut out, opt + 32, 0x1000);
    put32(&mut out, opt + 36, 0x200);
    put16(&mut out, opt + 40, 4);
    put16(&mut out, opt + 48, 4);
    let size_of_image = align(next + nlen, 0x1000) - image_base;
    put32(&mut out, opt + 56, size_of_image);
    put32(&mut out, opt + 60, headers);
    put16(&mut out, opt + 68, 3);
    put32(&mut out, opt + 72, 0x100000);
    put32(&mut out, opt + 76, 0x1000);
    put32(&mut out, opt + 80, 0x100000);
    put32(&mut out, opt + 84, 0x1000);
    put32(&mut out, opt + 92, 16);
    let dirs = opt + 96;
    put32(&mut out, dirs, export_dir.0);
    put32(&mut out, dirs + 4, export_dir.1);
    if !imports.is_empty() {
        put32(&mut out, dirs + 8, idata_va - image_base);
        put32(&mut out, dirs + 12, 20 * (mods.len() as u32 + 1));
        put32(&mut out, dirs + 96, idata_va - image_base + tables);
        put32(&mut out, dirs + 100, tables_end - tables);
    }
    put32(&mut out, dirs + 40, reloc_dir.0);
    put32(&mut out, dirs + 44, reloc_dir.1);
    let mut sh = opt + 224;
    let mut raw = headers;
    let mut bodies = Vec::new();
    for (name, va, vsize, bytes, ch) in &pe.sections {
        let mut nm = [0u8; 8];
        for (i, b) in name.bytes().take(8).enumerate() {
            nm[i] = b;
        }
        out[sh..sh + 8].copy_from_slice(&nm);
        put32(&mut out, sh + 8, *vsize);
        put32(&mut out, sh + 12, va - image_base);
        let rs = align(bytes.len() as u32, 0x200);
        put32(&mut out, sh + 16, rs);
        put32(&mut out, sh + 20, if rs > 0 { raw } else { 0 });
        put32(&mut out, sh + 36, *ch);
        let mut b = bytes.clone();
        b.resize(rs as usize, 0);
        bodies.push(b);
        raw += rs;
        sh += 40;
    }
    for b in bodies {
        out.extend_from_slice(&b);
    }
    Ok((out, lx, left))
}
