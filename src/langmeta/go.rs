//! Go: the function table (`pclntab`) and the build information.
//!
//! The Go runtime needs the name, size and source position of every
//! function (for stack traces and the garbage collector), so they are in
//! the binary even when it is stripped: the `pclntab` holds a sorted table
//! of function entries, each with its name and tables mapping code to file
//! and line. `.go.buildinfo` holds the Go version, the main module and the
//! modules it was built with.
//!
//! Formats: Go 1.2–1.15, 1.16–1.17, 1.18–1.19 and 1.20+ (see Go's
//! `debug/gosym`).

use crate::model::Obj;

#[derive(Clone, Debug)]
pub struct GoFunc {
    pub address: u64,
    pub size: u64,
    pub name: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// Bytes of its arguments and results (`_func.args`; none when the
    /// table doesn't know, for some assembly functions).
    pub args: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct BuildInfo {
    /// `go1.22.1`.
    pub version: String,
    /// The main package's path (`github.com/cli/cli/v2/cmd/gh`).
    pub path: Option<String>,
    /// The main module and its version.
    pub module: Option<(String, String)>,
    /// The modules it depends on: (path, version).
    pub deps: Vec<(String, String)>,
    /// Build settings (`-ldflags`, `GOOS`, `vcs.revision`, ...).
    pub settings: Vec<(String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ver {
    V12,
    V116,
    V118,
    V120,
}

/// Memory by virtual address.
fn bytes_at<'a>(obj: &'a Obj, addr: u64, len: usize) -> Option<&'a [u8]> {
    let s = obj
        .sections
        .iter()
        .find(|s| s.alloc && s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)?;
    let off = (addr - s.vma) as usize;
    s.data.get(off..off.checked_add(len)?)
}

/// The `pclntab`: its section, or found by its header in the data.
fn find_pclntab<'a>(obj: &'a Obj) -> Option<(&'a [u8], u64)> {
    for name in [
        ".gopclntab",
        "__TEXT.__gopclntab",
        "__DATA_CONST.__gopclntab",
        ".data.rel.ro.gopclntab",
    ] {
        if let Some(s) = obj
            .sections
            .iter()
            .find(|s| s.name == name && !s.data.is_empty())
        {
            return Some((&s.data, s.vma));
        }
    }
    // PE, and anything else: look for the header (magic, two zero bytes,
    // the instruction size quantum and the pointer size) in read-only data.
    for s in obj
        .sections
        .iter()
        .filter(|s| s.alloc && s.contents && !s.code && s.data.len() > 64)
    {
        let d: &[u8] = &s.data;
        let mut i = 0;
        while i + 16 <= d.len() {
            let m = u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
            if matches!(m, 0xffff_fffb | 0xffff_fffa | 0xffff_fff0 | 0xffff_fff1)
                && d[i + 4] == 0
                && d[i + 5] == 0
                && matches!(d[i + 6], 1 | 2 | 4)
                && matches!(d[i + 7], 4 | 8)
                && parse(obj, &d[i..], s.vma + i as u64).is_some_and(|f| f.len() > 10)
            {
                return Some((&d[i..], s.vma + i as u64));
            }
            i += 4;
        }
    }
    None
}

/// Does the Go binary pass arguments in registers (Go 1.17 and later on
/// amd64, its ABIInternal)? From the build information's version, else
/// from the function table's format (1.16 and 1.17 share one: taken as
/// 1.17).
pub fn register_abi(obj: &Obj) -> bool {
    if let Some(b) = build_info(obj) {
        let v = b.version.trim_start_matches("go");
        let mut it = v.split(|c: char| !c.is_ascii_digit());
        let major: u32 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let minor: u32 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        if major > 0 {
            let min_minor = if obj.arch == crate::model::Arch::Aarch64 { 18 } else { 17 };
            return major > 1 || minor >= min_minor;
        }
    }
    match find_pclntab(obj) {
        Some((d, _)) if d.len() >= 4 => matches!(
            u32::from_le_bytes(d[..4].try_into().unwrap_or_default()),
            0xffff_fffa | 0xffff_fff0 | 0xffff_fff1
        ),
        _ => false,
    }
}

/// The functions of a Go binary (none for other binaries).
pub fn functions(obj: &Obj) -> Vec<GoFunc> {
    let Some((data, at)) = find_pclntab(obj) else {
        return Vec::new();
    };
    parse(obj, data, at).unwrap_or_default()
}

struct Table<'a> {
    d: &'a [u8],
    ptr: usize,
    ver: Ver,
    text: u64,
    funcnames: usize,
    cutab: usize,
    filetab: usize,
    pctab: usize,
    funcdata: usize,
}

impl Table<'_> {
    fn u32(&self, off: usize) -> Option<u32> {
        self.d
            .get(off..off + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn uptr(&self, off: usize) -> Option<u64> {
        if self.ptr == 8 {
            self.d
                .get(off..off + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        } else {
            self.u32(off).map(u64::from)
        }
    }
    fn cstr(&self, off: usize) -> Option<String> {
        let rest = self.d.get(off..)?;
        let end = rest.iter().take(4096).position(|&b| b == 0)?;
        std::str::from_utf8(&rest[..end]).ok().map(str::to_string)
    }
    fn uvarint(&self, p: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = *self.d.get(*p)?;
            *p += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    /// The value a pc-value table gives at the function's entry.
    fn first_value(&self, off: u32) -> Option<i32> {
        if off == 0 {
            return None;
        }
        let mut p = self.pctab + off as usize;
        let uv = self.uvarint(&mut p)?;
        let delta = if uv & 1 != 0 { !(uv >> 1) } else { uv >> 1 } as i32;
        Some((-1i32).wrapping_add(delta))
    }
    /// Field `n` (1-based after the entry) of a `_func`.
    fn field(&self, func: usize, n: usize) -> Option<u32> {
        let first = if matches!(self.ver, Ver::V118 | Ver::V120) {
            4
        } else {
            self.ptr
        };
        self.u32(func + first + (n - 1) * 4)
    }
}

fn parse(obj: &Obj, d: &[u8], _at: u64) -> Option<Vec<GoFunc>> {
    if d.len() < 16 {
        return None;
    }
    let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
    let ver = match magic {
        0xffff_fffb => Ver::V12,
        0xffff_fffa => Ver::V116,
        0xffff_fff0 => Ver::V118,
        0xffff_fff1 => Ver::V120,
        _ => return None,
    };
    let ptr = d[7] as usize;
    let word = |i: usize| -> Option<u64> {
        let off = 8 + i * ptr;
        if ptr == 8 {
            d.get(off..off + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        } else {
            d.get(off..off + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
        }
    };
    let text_section = obj
        .sections
        .iter()
        .find(|s| s.code && (s.name == ".text" || s.name == "__TEXT.__text"))
        .map(|s| s.vma);
    let mut t = Table {
        d,
        ptr,
        ver,
        text: 0,
        funcnames: 0,
        cutab: 0,
        filetab: 0,
        pctab: 0,
        funcdata: 0,
    };
    let (nfunc, functab, field_size) = match ver {
        Ver::V118 | Ver::V120 => {
            let text = word(2)?;
            t.text = if text != 0 { text } else { text_section? };
            t.funcnames = word(3)? as usize;
            t.cutab = word(4)? as usize;
            t.filetab = word(5)? as usize;
            t.pctab = word(6)? as usize;
            t.funcdata = word(7)? as usize;
            (word(0)? as usize, t.funcdata, 4)
        }
        Ver::V116 => {
            t.funcnames = word(2)? as usize;
            t.cutab = word(3)? as usize;
            t.filetab = word(4)? as usize;
            t.pctab = word(5)? as usize;
            t.funcdata = word(6)? as usize;
            (word(0)? as usize, t.funcdata, ptr)
        }
        Ver::V12 => {
            let n = word(0)? as usize;
            let functab = 8 + ptr;
            let fileoff = t.u32(functab + (2 * n + 1) * ptr)? as usize;
            t.filetab = fileoff;
            (n, functab, ptr)
        }
    };
    if nfunc == 0
        || nfunc > 10_000_000
        || functab.checked_add((2 * nfunc + 1) * field_size)? > d.len()
    {
        return None;
    }
    let entry = |i: usize| -> Option<u64> {
        let off = functab + i * 2 * field_size;
        match ver {
            Ver::V118 | Ver::V120 => t.u32(off).map(|v| t.text + v as u64),
            _ => t.uptr(off),
        }
    };
    let funcoff = |i: usize| -> Option<usize> {
        let off = functab + (i * 2 + 1) * field_size;
        let v = if field_size == 4 {
            t.u32(off)? as u64
        } else {
            t.uptr(off)?
        };
        Some(t.funcdata + v as usize)
    };
    let mut out = Vec::with_capacity(nfunc);
    for i in 0..nfunc {
        let (Some(start), Some(end), Some(f)) = (entry(i), entry(i + 1), funcoff(i)) else {
            return None;
        };
        if end < start || end - start > 64 << 20 {
            return None;
        }
        let name_off = t.field(f, 1)? as usize;
        let Some(name) = t.cstr(t.funcnames + name_off) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let pcfile = t.field(f, 5);
        let pcln = t.field(f, 6);
        let line = pcln
            .and_then(|o| t.first_value(o))
            .filter(|&l| l > 0)
            .map(|l| l as u32);
        let file = pcfile.and_then(|o| t.first_value(o)).and_then(|fno| {
            if fno < 0 {
                return None;
            }
            match ver {
                Ver::V12 => {
                    let off = t.u32(t.filetab + 4 * fno as usize)?;
                    t.cstr(off as usize)
                }
                _ => {
                    let cu = t.field(f, 8)? as usize;
                    let off = t.u32(t.cutab + (cu + fno as usize) * 4)?;
                    (off != u32::MAX).then(|| t.cstr(t.filetab + off as usize))?
                }
            }
        });
        let args = t.field(f, 2).filter(|&a| (a as i32) >= 0);
        out.push(GoFunc {
            address: start,
            size: end - start,
            name,
            file,
            line,
            args,
        });
    }
    // The entries must look like code.
    let code = |a: u64| obj.sections.iter().any(|s| s.code && s.contains(a));
    if !out.iter().take(16).all(|f| code(f.address)) {
        return None;
    }
    Some(out)
}

const BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

/// The build information: Go version, main module, dependencies.
pub fn build_info(obj: &Obj) -> Option<BuildInfo> {
    let (d, vma) = obj
        .sections
        .iter()
        .find(|s| s.name == ".go.buildinfo" || s.name == "__DATA.__go_buildinfo")
        .map(|s| (&s.data[..], s.vma))
        .or_else(|| {
            obj.sections
                .iter()
                .filter(|s| s.alloc && s.contents && !s.code)
                .find_map(|s| {
                    let i = s.data.windows(14).position(|w| w == BUILDINFO_MAGIC)?;
                    Some((&s.data[i..], s.vma + i as u64))
                })
        })?;
    let _ = vma;
    if d.len() < 32 || &d[..14] != BUILDINFO_MAGIC {
        return None;
    }
    let ptr = d[14] as usize;
    let flags = d[15];
    let (version, modinfo) = if flags & 2 != 0 {
        // Go 1.18+: two length-prefixed strings after the header.
        let mut p = 32;
        let mut s = || -> Option<String> {
            let mut len = 0usize;
            let mut shift = 0;
            loop {
                let b = *d.get(p)?;
                p += 1;
                len |= ((b & 0x7f) as usize) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
            let v = d.get(p..p + len)?;
            p += len;
            Some(String::from_utf8_lossy(v).into_owned())
        };
        (s()?, s().unwrap_or_default())
    } else {
        // Older: pointers to Go string headers (pointer, length).
        let rd = |b: &[u8]| -> u64 {
            if ptr == 8 {
                u64::from_le_bytes(b[..8].try_into().unwrap())
            } else {
                u32::from_le_bytes(b[..4].try_into().unwrap()) as u64
            }
        };
        let string = |hdr: u64| -> Option<String> {
            let h = bytes_at(obj, hdr, 2 * ptr)?;
            let (p, n) = (rd(h), rd(&h[ptr..]));
            if n > 1 << 20 {
                return None;
            }
            bytes_at(obj, p, n as usize).map(|b| String::from_utf8_lossy(b).into_owned())
        };
        let v = string(rd(&d[16..]))?;
        let m = string(rd(&d[16 + ptr..])).unwrap_or_default();
        (v, m)
    };
    let mut info = BuildInfo {
        version,
        ..Default::default()
    };
    // The module information sits between 16-byte sentinels.
    let body = if modinfo.len() >= 33 {
        modinfo.get(16..modinfo.len() - 16).unwrap_or(&modinfo)
    } else {
        &modinfo
    };
    for line in body.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["path", p, ..] => info.path = Some(p.to_string()),
            ["mod", p, v, ..] => info.module = Some((p.to_string(), v.to_string())),
            ["dep", p, v, ..] => info.deps.push((p.to_string(), v.to_string())),
            ["=>", p, v, ..] => {
                // A replacement of the dependency before it.
                if let Some(last) = info.deps.last_mut() {
                    last.1 = format!("{} => {p} {v}", last.1);
                }
            }
            ["build", kv, ..] => {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                info.settings.push((k.to_string(), v.to_string()));
            }
            _ => {}
        }
    }
    Some(info)
}
