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

use crate::hmap::HashMap;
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
            let Some(m) = crate::util::bytes::u32_le(d, i) else {
                break;
            };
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
        crate::util::bytes::u32_le(self.d, off)
    }
    fn uptr(&self, off: usize) -> Option<u64> {
        crate::util::bytes::ptr_le(self.d, off, self.ptr)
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
    let magic = crate::util::bytes::u32_le(d, 0)?;
    let ver = match magic {
        0xffff_fffb => Ver::V12,
        0xffff_fffa => Ver::V116,
        0xffff_fff0 => Ver::V118,
        0xffff_fff1 => Ver::V120,
        _ => return None,
    };
    let ptr = d[7] as usize;
    let word = |i: usize| -> Option<u64> {
        let off = 8usize.checked_add(i.checked_mul(ptr)?)?;
        crate::util::bytes::ptr_le(d, off, ptr)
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
        let rd = |b: &[u8]| crate::util::bytes::ptr_le(b, 0, ptr).unwrap_or(0);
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

// ---------------------------------------------------------------------------
// Go runtime reflection metadata (`internal/abi.Type`, `StructType`, `itab`)
// ---------------------------------------------------------------------------

/// `internal/abi.Kind` (Go 1.7–1.24+).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GoTypeKind {
    Invalid = 0,
    Bool = 1,
    Int = 2,
    Int8 = 3,
    Int16 = 4,
    Int32 = 5,
    Int64 = 6,
    Uint = 7,
    Uint8 = 8,
    Uint16 = 9,
    Uint32 = 10,
    Uint64 = 11,
    Uintptr = 12,
    Float32 = 13,
    Float64 = 14,
    Complex64 = 15,
    Complex128 = 16,
    Array = 17,
    Chan = 18,
    Func = 19,
    Interface = 20,
    Map = 21,
    Pointer = 22,
    Slice = 23,
    String = 24,
    Struct = 25,
    UnsafePointer = 26,
}

impl GoTypeKind {
    fn from_byte(b: u8) -> Self {
        match b & 0x1f {
            1 => Self::Bool,
            2 => Self::Int,
            3 => Self::Int8,
            4 => Self::Int16,
            5 => Self::Int32,
            6 => Self::Int64,
            7 => Self::Uint,
            8 => Self::Uint8,
            9 => Self::Uint16,
            10 => Self::Uint32,
            11 => Self::Uint64,
            12 => Self::Uintptr,
            13 => Self::Float32,
            14 => Self::Float64,
            15 => Self::Complex64,
            16 => Self::Complex128,
            17 => Self::Array,
            18 => Self::Chan,
            19 => Self::Func,
            20 => Self::Interface,
            21 => Self::Map,
            22 => Self::Pointer,
            23 => Self::Slice,
            24 => Self::String,
            25 => Self::Struct,
            26 => Self::UnsafePointer,
            _ => Self::Invalid,
        }
    }
}

/// One field of a Go `StructType`.
#[derive(Clone, Debug)]
pub struct GoField {
    pub name: String,
    pub ty: String,
    pub offset: u64,
    pub size: u64,
    pub kind: GoTypeKind,
}

/// A decoded Go `runtime._type` / `internal/abi.Type`.
#[derive(Clone, Debug)]
pub struct GoType {
    pub addr: u64,
    pub name: String,
    pub size: u64,
    pub kind: GoTypeKind,
    pub fields: Vec<GoField>,
    pub elem: Option<u64>,
    /// Interface method names (in `itab.fun` order) when `kind == Interface`.
    pub methods: Vec<String>,
}

/// A decoded Go `runtime.itab` (concrete type implementing an interface).
#[derive(Clone, Debug)]
pub struct GoItab {
    pub addr: u64,
    pub inter: String,
    pub typ: String,
    /// `(method_name, concrete_func_va)` in `itab.fun[i]` order.
    pub methods: Vec<(String, u64)>,
}

/// Parsed Go runtime type table and `itab` table (available even in `-s -w`
/// stripped binaries on ELF, PE, and Mach-O).
#[derive(Clone, Debug, Default)]
pub struct GoRuntimeTypes {
    pub types_base: u64,
    pub types_end: u64,
    pub ptr_size: usize,
    pub varint_names: bool,
    pub types: HashMap<u64, GoType>,
    pub itabs: HashMap<u64, GoItab>,
}

impl GoRuntimeTypes {
    /// Return a decoded Go runtime type at `addr`, falling back to on-demand
    /// decoding within `[types_base, types_end)` for unlinked types (such as
    /// compiler-generated closure structs or unexported error types).
    pub fn type_at(&self, obj: &Obj, addr: u64) -> Option<GoType> {
        if let Some(t) = self.types.get(&addr) {
            return Some(t.clone());
        }
        if self.ptr_size == 0 || addr < self.types_base || addr >= self.types_end {
            return None;
        }
        decode_go_type(
            obj,
            self.types_base,
            self.types_end,
            self.ptr_size,
            self.varint_names,
            addr,
            true,
        )
    }

    pub fn type_name_at(&self, obj: &Obj, addr: u64) -> Option<String> {
        if let Some(t) = self.types.get(&addr) {
            return Some(t.name.clone());
        }
        self.type_at(obj, addr).map(|t| t.name)
    }

    pub fn itab_at(&self, addr: u64) -> Option<&GoItab> {
        self.itabs.get(&addr)
    }

    /// Look up a decoded Go runtime type by its qualified name (e.g.
    /// `"main.Person"`), preferring a struct definition when multiple entries
    /// share the name.
    pub fn type_by_name(&self, name: &str) -> Option<&GoType> {
        let mut fallback = None;
        for t in self.types.values() {
            if t.name == name {
                if t.kind == GoTypeKind::Struct {
                    return Some(t);
                }
                fallback.get_or_insert(t);
            }
        }
        fallback
    }

    /// Format a readable Go type/itab annotation for a data address, if it
    /// points to a Go `abi.Type` or `runtime.itab`.
    pub fn symbol_at(&self, obj: &Obj, addr: u64) -> Option<String> {
        if let Some(it) = self.itabs.get(&addr) {
            return Some(format!("itab({},{})", it.typ, it.inter));
        }
        self.type_name_at(obj, addr)
            .map(|n| format!("type:{n}"))
    }
}

fn read_u32_at(obj: &Obj, addr: u64) -> Option<u32> {
    crate::util::bytes::u32_le(bytes_at(obj, addr, 4)?, 0)
}

fn read_i32_at(obj: &Obj, addr: u64) -> Option<i32> {
    read_u32_at(obj, addr).map(|v| v as i32)
}

fn read_ptr_at(obj: &Obj, addr: u64, ptr: usize) -> Option<u64> {
    crate::util::bytes::ptr_le(bytes_at(obj, addr, ptr)?, 0, ptr)
}

fn read_abi_name(obj: &Obj, addr: u64, varint: bool) -> Option<String> {
    let b = bytes_at(obj, addr, 1)?;
    let _flags = b[0];
    let (len, hdr_len) = if varint {
        let mut p = 1usize;
        let mut val = 0usize;
        let mut shift = 0u32;
        loop {
            let byte = bytes_at(obj, addr + p as u64, 1)?[0];
            p += 1;
            val |= ((byte & 0x7f) as usize) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 21 {
                return None;
            }
        }
        (val, p)
    } else {
        let lb = bytes_at(obj, addr + 1, 2)?;
        (u16::from_be_bytes([lb[0], lb[1]]) as usize, 3)
    };
    if len == 0 || len > 512 {
        return None;
    }
    let raw = bytes_at(obj, addr + hdr_len as u64, len)?;
    let s = std::str::from_utf8(raw).ok()?;
    // Sanity check: Go type/field names are printable UTF-8 without control chars.
    if s.bytes().any(|c| c < 0x20 && c != b'\t' && c != b'\n') {
        return None;
    }
    Some(s.to_string())
}

fn decode_go_type(
    obj: &Obj,
    types_base: u64,
    types_end: u64,
    ptr: usize,
    varint: bool,
    addr: u64,
    with_details: bool,
) -> Option<GoType> {
    let hdr_sz = if ptr == 8 { 48u64 } else { 32u64 };
    let hdr = bytes_at(obj, addr, hdr_sz as usize)?;
    let (size, ptrbytes, tflag, align, kind_b, str_off) = if ptr == 8 {
        let size = crate::util::bytes::u64_le(hdr, 0)?;
        let ptrbytes = crate::util::bytes::u64_le(hdr, 8)?;
        let tflag = hdr[20];
        let align = hdr[21];
        let kind_b = hdr[23];
        let str_off = crate::util::bytes::i32_le(hdr, 40)?;
        (size, ptrbytes, tflag, align, kind_b, str_off)
    } else {
        let size = crate::util::bytes::u32_le(hdr, 0)? as u64;
        let ptrbytes = crate::util::bytes::u32_le(hdr, 4)? as u64;
        let tflag = hdr[12];
        let align = hdr[13];
        let kind_b = hdr[15];
        let str_off = crate::util::bytes::i32_le(hdr, 24)?;
        (size, ptrbytes, tflag, align, kind_b, str_off)
    };
    let kind = GoTypeKind::from_byte(kind_b);
    if kind == GoTypeKind::Invalid || ptrbytes > size || (align != 0 && !align.is_power_of_two()) {
        return None;
    }
    if str_off <= 0 {
        return None;
    }
    let name_addr = types_base.checked_add(str_off as u64)?;
    if name_addr >= types_end {
        return None;
    }
    let mut name = read_abi_name(obj, name_addr, varint)?;
    // TFlagExtraStar (bit 1): strip leading `*`.
    if (tflag & 2) != 0
        && let Some(rest) = name.strip_prefix('*')
    {
        name = rest.to_string();
    }
    if name.is_empty() {
        return None;
    }

    let mut fields = Vec::new();
    let mut elem = None;
    let mut methods = Vec::new();
    if with_details {
        match kind {
            GoTypeKind::Pointer | GoTypeKind::Slice | GoTypeKind::Array | GoTypeKind::Chan => {
                if let Some(ep) = read_ptr_at(obj, addr + hdr_sz, ptr)
                    && ep >= types_base
                    && ep < types_end
                {
                    elem = Some(ep);
                }
            }
            GoTypeKind::Struct => {
                // StructType: Type + PkgPath(ptr) + Fields slice(ptr, len, cap)
                let f_ptr = read_ptr_at(obj, addr + hdr_sz + ptr as u64, ptr).unwrap_or(0);
                let f_len = read_ptr_at(obj, addr + hdr_sz + 2 * ptr as u64, ptr).unwrap_or(0);
                if f_ptr != 0 && f_len <= 512 {
                    let stride = 3 * ptr as u64;
                    for k in 0..f_len {
                        let base = f_ptr + k * stride;
                        let Some(fn_ptr) = read_ptr_at(obj, base, ptr) else {
                            break;
                        };
                        let Some(ft_ptr) = read_ptr_at(obj, base + ptr as u64, ptr) else {
                            break;
                        };
                        let Some(foff) = read_ptr_at(obj, base + 2 * ptr as u64, ptr) else {
                            break;
                        };
                        let fname = read_abi_name(obj, fn_ptr, varint)
                            .unwrap_or_else(|| format!("f_{foff:x}"));
                        // Pre-1.19 encoded offset as `(off << 1) | embedded`; Go 1.19+ stores raw byte offset.
                        let offset = if foff > size && (foff >> 1) <= size {
                            foff >> 1
                        } else {
                            foff
                        };
                        let (fty, fsz, fkind) = decode_go_type(
                            obj, types_base, types_end, ptr, varint, ft_ptr, false,
                        )
                        .map(|ft| (ft.name, ft.size, ft.kind))
                        .unwrap_or_else(|| ("uintptr".into(), ptr as u64, GoTypeKind::Uintptr));
                        fields.push(GoField {
                            name: fname,
                            ty: fty,
                            offset,
                            size: fsz,
                            kind: fkind,
                        });
                    }
                }
            }
            GoTypeKind::Interface => {
                // InterfaceType: Type + PkgPath(ptr) + Methods slice(ptr, len, cap)
                // Each Imethod is `(NameOff: i32, TypOff: i32)` = 8 bytes.
                let m_ptr = read_ptr_at(obj, addr + hdr_sz + ptr as u64, ptr).unwrap_or(0);
                let m_len = read_ptr_at(obj, addr + hdr_sz + 2 * ptr as u64, ptr).unwrap_or(0);
                if m_ptr != 0 && m_len <= 256 {
                    for k in 0..m_len {
                        let Some(mno) = read_i32_at(obj, m_ptr + k * 8) else {
                            break;
                        };
                        if mno > 0
                            && let Some(mn) =
                                read_abi_name(obj, types_base + mno as u64, varint)
                        {
                            methods.push(mn);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some(GoType {
        addr,
        name,
        size,
        kind,
        fields,
        elem,
        methods,
    })
}

/// Locate `(types_base, types_end, typelinks_ptr, typelinks_len, itablinks_ptr, itablinks_len)`
/// from ELF/Mach-O sections or from `runtime.firstmoduledata` (PE & fallback).
fn locate_type_tables(
    obj: &Obj,
    pcln_at: u64,
    pcln_data: &[u8],
    ptr: usize,
) -> Option<(u64, u64, u64, usize, u64, usize)> {
    // 1. Direct ELF / Mach-O sections: `.rodata` + `.typelink` (+ optional `.itablink`).
    let rodata = obj.sections.iter().find(|s| {
        !s.data.is_empty()
            && matches!(
                s.name.as_str(),
                ".rodata" | "__TEXT.__rodata" | "__DATA_CONST.__rodata"
            )
    });
    let typelink = obj.sections.iter().find(|s| {
        !s.data.is_empty()
            && matches!(
                s.name.as_str(),
                ".typelink" | "__TEXT.__typelink" | "__DATA_CONST.__typelink"
            )
    });
    if let (Some(ro), Some(tl)) = (rodata, typelink) {
        let itab = obj.sections.iter().find(|s| {
            !s.data.is_empty()
                && matches!(
                    s.name.as_str(),
                    ".itablink" | "__TEXT.__itablink" | "__DATA_CONST.__itablink"
                )
        });
        let (it_ptr, it_len) = itab
            .map(|s| (s.vma, s.data.len() / ptr))
            .unwrap_or((0, 0));
        return Some((
            ro.vma,
            ro.vma + ro.data.len() as u64,
            tl.vma,
            tl.data.len() / 4,
            it_ptr,
            it_len,
        ));
    }

    // 2. PE / merged-rodata fallback: locate `runtime.firstmoduledata` in writable data.
    if pcln_data.len() < 8 + 4 * ptr {
        return None;
    }
    let magic = crate::util::bytes::u32_le(pcln_data, 0)?;
    let funcnames_idx = match magic {
        0xffff_fff0 | 0xffff_fff1 => 3,
        0xffff_fffa => 2,
        _ => return None,
    };
    let funcnames_off = crate::util::bytes::ptr_le(pcln_data, 8 + funcnames_idx * ptr, ptr)?;
    let funcnametab_va = pcln_at.checked_add(funcnames_off)?;

    let ro_contains = |a: u64| {
        obj.sections
            .iter()
            .any(|s| s.alloc && s.contents && !s.code && a >= s.vma && a <= s.vma + s.data.len() as u64)
    };

    for sec in obj
        .sections
        .iter()
        .filter(|s| s.alloc && s.contents && !s.code && s.data.len() >= 60 * ptr)
    {
        let mut off = 0usize;
        while off + 55 * ptr <= sec.data.len() {
            let Some(w0) = crate::util::bytes::ptr_le(&sec.data, off, ptr) else {
                break;
            };
            if w0 == pcln_at {
                let w1 = crate::util::bytes::ptr_le(&sec.data, off + ptr, ptr).unwrap_or(0);
                if w1 == funcnametab_va {
                    // Found `firstmoduledata`! Scan words 24..48 for:
                    //   `types, etypes, rodata (== types), gofunc, textsectmap(ptr,len,cap), typelinks(ptr,len,cap), itablinks(ptr,len,cap)`
                    let word = |k: usize| -> u64 {
                        crate::util::bytes::ptr_le(&sec.data, off + k * ptr, ptr).unwrap_or(0)
                    };
                    for i in 24..44 {
                        let types = word(i);
                        let etypes = word(i + 1);
                        let ro = word(i + 2);
                        let ts_len = word(i + 5);
                        let ts_cap = word(i + 6);
                        let tl_ptr = word(i + 7);
                        let tl_len = word(i + 8);
                        let tl_cap = word(i + 9);
                        let it_ptr = word(i + 10);
                        let it_len = word(i + 11);
                        let it_cap = word(i + 12);
                        if types != 0
                            && types == ro
                            && etypes > types
                            && ro_contains(types)
                            && ro_contains(etypes)
                            && (1..=32).contains(&ts_len)
                            && ts_len == ts_cap
                            && ro_contains(tl_ptr)
                            && tl_len > 0
                            && tl_len < 2_000_000
                            && tl_len == tl_cap
                            && it_len == it_cap
                            && it_len < 2_000_000
                        {
                            return Some((
                                types,
                                etypes,
                                tl_ptr,
                                tl_len as usize,
                                it_ptr,
                                it_len as usize,
                            ));
                        }
                    }
                }
            }
            off += ptr;
        }
    }
    None
}

/// Parse Go runtime reflection types (`typelinks`) and interface tables
/// (`itablinks`) from a Go binary.
pub fn runtime_types(obj: &Obj) -> Option<GoRuntimeTypes> {
    let (pcln_data, pcln_at) = find_pclntab(obj)?;
    if pcln_data.len() < 16 {
        return None;
    }
    let ptr = pcln_data[7] as usize;
    if ptr != 4 && ptr != 8 {
        return None;
    }
    let varint = register_abi(obj)
        || matches!(
            crate::util::bytes::u32_le(pcln_data, 0),
            Some(0xffff_fff0 | 0xffff_fff1)
        );
    let (types_base, types_end, tl_ptr, tl_len, it_ptr, it_len) =
        locate_type_tables(obj, pcln_at, pcln_data, ptr)?;

    let mut out = GoRuntimeTypes {
        types_base,
        types_end,
        ptr_size: ptr,
        varint_names: varint,
        types: HashMap::default(),
        itabs: HashMap::default(),
    };

    // 1. Decode `typelinks` (packed `i32` offsets from `types_base`) and
    //    follow `elem` links (e.g. `*main.Person` -> `main.Person`,
    //    `[]main.Item` -> `main.Item`) so `type_by_name` finds struct
    //    definitions that are only referenced through pointer/slice types.
    let mut work: Vec<u64> = Vec::with_capacity(tl_len.min(200_000));
    for k in 0..tl_len.min(200_000) {
        let Some(off) = read_i32_at(obj, tl_ptr + (k * 4) as u64) else {
            break;
        };
        if off < 0 {
            continue;
        }
        work.push(types_base + off as u64);
    }

    // 2. Decode `itablinks` (`[]*runtime.itab`).
    //    `itab`: `inter *InterfaceType`, `_type *Type`, `hash uint32`, `_ [4]byte`, `fun [N]uintptr`.
    let fun_off = (2 * ptr + 8) as u64;
    for k in 0..it_len.min(100_000) {
        let Some(itab_va) = read_ptr_at(obj, it_ptr + (k * ptr) as u64, ptr) else {
            break;
        };
        if itab_va == 0 {
            continue;
        }
        let Some(inter_va) = read_ptr_at(obj, itab_va, ptr) else {
            continue;
        };
        let Some(typ_va) = read_ptr_at(obj, itab_va + ptr as u64, ptr) else {
            continue;
        };
        work.push(inter_va);
        work.push(typ_va);
        let Some(inter) = out.type_at(obj, inter_va) else {
            continue;
        };
        let Some(typ) = out.type_at(obj, typ_va) else {
            continue;
        };
        let mut methods = Vec::with_capacity(inter.methods.len());
        for (mi, mname) in inter.methods.iter().enumerate() {
            let fva = read_ptr_at(obj, itab_va + fun_off + (mi * ptr) as u64, ptr).unwrap_or(0);
            methods.push((mname.clone(), fva));
        }
        out.itabs.insert(
            itab_va,
            GoItab {
                addr: itab_va,
                inter: inter.name,
                typ: typ.name,
                methods,
            },
        );
    }

    let mut processed = 0usize;
    while let Some(addr) = work.pop() {
        if out.types.contains_key(&addr) || processed >= 300_000 {
            continue;
        }
        processed += 1;
        if let Some(gt) = decode_go_type(obj, types_base, types_end, ptr, varint, addr, true) {
            if let Some(elem) = gt.elem
                && elem >= types_base
                && elem < types_end
                && !out.types.contains_key(&elem)
            {
                work.push(elem);
            }
            out.types.insert(addr, gt);
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Arch, Obj, Section};
    use std::borrow::Cow;
    use std::sync::{Mutex, OnceLock};

    fn make_section<'a>(name: &str, vma: u64, code: bool, data: Vec<u8>) -> Section<'a> {
        let len = data.len() as u64;
        Section {
            index: None,
            name: name.into(),
            size: len,
            header_size: len,
            vma,
            lma: vma,
            file_off: 0,
            align_pow: 4,
            flags: Vec::new(),
            contents: true,
            alloc: true,
            code,
            data: Cow::Owned(data),
        }
    }

    fn make_obj<'a>(arch: Arch, sections: Vec<Section<'a>>) -> Obj<'a> {
        Obj {
            path: "synthetic".into(),
            data: &[],
            own: None,
            thunks16: Vec::new(),
            file: None,
            sections,
            bits64: true,
            disasm_bits64: std::sync::atomic::AtomicBool::new(true),
            pdata: OnceLock::new(),
            dotnet: OnceLock::new(),
            jvm: OnceLock::new(),
            lua: OnceLock::new(),
            wasm: OnceLock::new(),
            pyc: OnceLock::new(),
            dex: OnceLock::new(),
            mips_got_calls: OnceLock::new(),
            arm_code: Mutex::new(None),
            riscv_exts: std::sync::OnceLock::new(),
            machine: None,
            format_name: "elf64-x86-64".into(),
            arch_name: "i386:x86-64".into(),
            arch,
            relocatable: false,
        }
    }

    /// Build a minimal Go 1.20+ (`0xffff_fff1`) `.gopclntab` with two functions.
    fn build_go120_pclntab(text_vma: u64) -> Vec<u8> {
        // Header: 8 bytes + 8 * 8-byte words = 72 bytes.
        let funcnames_off: usize = 72;
        let mut funcnames = Vec::new();
        let name0_off = funcnames.len() as u32;
        funcnames.extend_from_slice(b"main.main\0");
        let name1_off = funcnames.len() as u32;
        funcnames.extend_from_slice(b"main.helper\0");

        let filetab_off = funcnames_off + funcnames.len();
        let filetab = b"main.go\0".to_vec();

        let cutab_off = (filetab_off + filetab.len() + 3) & !3;
        let mut cutab = Vec::new();
        cutab.extend_from_slice(&0u32.to_le_bytes()); // file 0 -> offset 0 in filetab

        let pctab_off = cutab_off + cutab.len();
        // pctab: byte 0 unused;
        // off 1: pcfile delta -> +1 -> value 0 (uvarint zigzag: +1 -> 2)
        // off 2: pcln delta   -> +43 -> value 42 (uvarint zigzag: +43 -> 86)
        let pctab = vec![0u8, 2u8, 86u8];

        let funcdata_off = (pctab_off + pctab.len() + 3) & !3;
        // functab at start of funcdata: (2 * nfunc + 1) * 4 bytes = 5 * 4 = 20 bytes
        let func0_rel = 20u32;
        let func1_rel = func0_rel + 40;
        let mut funcdata = Vec::new();
        // functab entries: (entry_off, func_off)
        funcdata.extend_from_slice(&0u32.to_le_bytes());
        funcdata.extend_from_slice(&func0_rel.to_le_bytes());
        funcdata.extend_from_slice(&0x40u32.to_le_bytes());
        funcdata.extend_from_slice(&func1_rel.to_le_bytes());
        funcdata.extend_from_slice(&0x80u32.to_le_bytes()); // sentinel end

        // _func struct (entryOff + 9 u32 fields = 40 bytes):
        // field 1: nameOff, 2: args, 3: deferreturn, 4: pcsp, 5: pcfile, 6: pcln, 7: npcdata, 8: cuOffset
        let push_func = |buf: &mut Vec<u8>, entry_off: u32, name_off: u32, args: u32| {
            buf.extend_from_slice(&entry_off.to_le_bytes());
            buf.extend_from_slice(&name_off.to_le_bytes()); // field 1
            buf.extend_from_slice(&args.to_le_bytes());     // field 2
            buf.extend_from_slice(&0u32.to_le_bytes());     // field 3
            buf.extend_from_slice(&0u32.to_le_bytes());     // field 4
            buf.extend_from_slice(&1u32.to_le_bytes());     // field 5: pcfile
            buf.extend_from_slice(&2u32.to_le_bytes());     // field 6: pcln
            buf.extend_from_slice(&0u32.to_le_bytes());     // field 7
            buf.extend_from_slice(&0u32.to_le_bytes());     // field 8: cuOffset
            buf.extend_from_slice(&0u32.to_le_bytes());     // pad
        };
        push_func(&mut funcdata, 0, name0_off, 16);
        push_func(&mut funcdata, 0x40, name1_off, 8);

        let mut d = Vec::new();
        d.extend_from_slice(&0xffff_fff1u32.to_le_bytes());
        d.extend_from_slice(&[0, 0, 1, 8]); // pad, pad, minLC=1, ptrSize=8
        for w in [
            2u64,                // nfunc
            1u64,                // nfiles
            text_vma,            // textStart
            funcnames_off as u64,
            cutab_off as u64,
            filetab_off as u64,
            pctab_off as u64,
            funcdata_off as u64,
        ] {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.extend_from_slice(&funcnames);
        d.extend_from_slice(&filetab);
        d.resize(cutab_off, 0);
        d.extend_from_slice(&cutab);
        d.extend_from_slice(&pctab);
        d.resize(funcdata_off, 0);
        d.extend_from_slice(&funcdata);
        d
    }

    #[test]
    fn parses_synthetic_go120_pclntab_and_buildinfo() {
        let text_vma = 0x401000;
        let pclntab = build_go120_pclntab(text_vma);

        // Synthetic Go 1.18+ `.go.buildinfo` with inline version + module info.
        let mut bi = Vec::new();
        bi.extend_from_slice(BUILDINFO_MAGIC);
        bi.push(8); // ptr size
        bi.push(2); // flags: inline strings
        bi.resize(32, 0);
        let ver = b"go1.22.1";
        bi.push(ver.len() as u8);
        bi.extend_from_slice(ver);
        let mod_body = "path\texample.com/app\nmod\texample.com/app\t(devel)\ndep\tgolang.org/x/sys\tv0.18.0\nbuild\tGOOS=linux\n";
        let full_mod = format!("{}{}{}", "0123456789abcdef", mod_body, "fedcba9876543210");
        // encode uvarint length
        let mut rem = full_mod.len();
        loop {
            let mut b = (rem & 0x7f) as u8;
            rem >>= 7;
            if rem != 0 {
                b |= 0x80;
            }
            bi.push(b);
            if rem == 0 {
                break;
            }
        }
        bi.extend_from_slice(full_mod.as_bytes());

        let obj = make_obj(
            Arch::X86_64,
            vec![
                make_section(".text", text_vma, true, vec![0x90; 0x100]),
                make_section(".gopclntab", 0x500000, false, pclntab.clone()),
                make_section(".go.buildinfo", 0x600000, false, bi),
            ],
        );

        let funcs = functions(&obj);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].name, "main.main");
        assert_eq!(funcs[0].address, text_vma);
        assert_eq!(funcs[0].size, 0x40);
        assert_eq!(funcs[0].file.as_deref(), Some("main.go"));
        assert_eq!(funcs[0].line, Some(42));
        assert_eq!(funcs[0].args, Some(16));
        assert_eq!(funcs[1].name, "main.helper");
        assert_eq!(funcs[1].address, text_vma + 0x40);

        let info = build_info(&obj).expect("buildinfo");
        assert_eq!(info.version, "go1.22.1");
        assert_eq!(info.path.as_deref(), Some("example.com/app"));
        assert_eq!(info.deps, vec![("golang.org/x/sys".into(), "v0.18.0".into())]);
        assert!(register_abi(&obj));

        // Truncation sweep over the pclntab must never panic.
        for cut in (0..pclntab.len()).step_by(7) {
            let _ = parse(&obj, &pclntab[..cut], 0x500000);
        }
    }
}
