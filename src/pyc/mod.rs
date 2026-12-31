//! Python `.pyc` (CPython 3.8–3.13) header parser, marshal deserializer,
//! bytecode disassembler, and structured Python decompiler.

pub mod bytecode;
pub mod decompile;

use std::fmt;

/// Synthetic base VMA for `.pyc` code objects (matches Kire's JVM/Lua/WASM convention).
pub const PYC_BASE_VMA: u64 = 0x0001_0000;
pub const PYC_FUNC_STRIDE: u64 = 0x0001_0000;

/// CPython major.minor version inferred from the `.pyc` magic number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PyVersion {
    pub major: u8,
    pub minor: u8,
}

impl fmt::Display for PyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Map a 16-bit CPython `.pyc` magic number to `(major, minor)`.
pub fn magic_to_version(magic: u16) -> Option<PyVersion> {
    let minor = match magic {
        3400..=3413 => 8,
        3420..=3425 => 9,
        3430..=3439 => 10,
        3450..=3495 => 11,
        3500..=3531 => 12,
        3550..=3571 => 13,
        _ => return None,
    };
    Some(PyVersion { major: 3, minor })
}

/// Fast check whether `data` looks like a CPython 3.8–3.13 `.pyc` file.
pub fn is_pyc_file(data: &[u8]) -> bool {
    if data.len() < 18 {
        return false;
    }
    if data[2] != 0x0d || data[3] != 0x0a {
        return false;
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    if magic_to_version(magic).is_none() {
        return false;
    }
    // PEP 552 16-byte header followed by a marshaled code object (`'c'` or `'c' | 0x80`).
    (data[16] & 0x7f) == b'c'
}

/// Decoded entry from CPython 3.11+ `co_exceptiontable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcEntry {
    /// Byte offset (inclusive) of protected bytecode range.
    pub start: usize,
    /// Byte offset (exclusive) of protected bytecode range.
    pub end: usize,
    /// Handler bytecode offset.
    pub target: usize,
    /// Stack depth at handler entry.
    pub depth: u32,
    /// Whether `lasti` is pushed before the exception.
    pub lasti: bool,
}

/// A CPython `code` object.
#[derive(Clone, Debug)]
pub struct PyCode {
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub nlocals: u32,
    pub stacksize: u32,
    pub flags: u32,
    pub code: Vec<u8>,
    pub consts: Vec<PyObj>,
    pub names: Vec<String>,
    pub varnames: Vec<String>,
    pub freevars: Vec<String>,
    pub cellvars: Vec<String>,
    pub localsplusnames: Vec<String>,
    pub filename: String,
    pub name: String,
    pub qualname: String,
    pub firstlineno: u32,
    pub exceptiontable: Vec<ExcEntry>,
}

/// CPython `co_flags` constants.
pub const CO_OPTIMIZED: u32 = 0x0001;
pub const CO_NEWLOCALS: u32 = 0x0002;
pub const CO_VARARGS: u32 = 0x0004;
pub const CO_VARKEYWORDS: u32 = 0x0008;
pub const CO_NESTED: u32 = 0x0010;
pub const CO_GENERATOR: u32 = 0x0020;
pub const CO_COROUTINE: u32 = 0x0080;
pub const CO_ASYNC_GENERATOR: u32 = 0x0200;

/// A deserialized CPython marshal object.
#[derive(Clone, Debug)]
pub enum PyObj {
    Null,
    None,
    Bool(bool),
    Int(i64),
    BigInt(String),
    Float(f64),
    Complex(f64, f64),
    Bytes(Vec<u8>),
    Str(String),
    Tuple(Vec<PyObj>),
    List(Vec<PyObj>),
    Set(Vec<PyObj>),
    FrozenSet(Vec<PyObj>),
    Dict(Vec<(PyObj, PyObj)>),
    Code(Box<PyCode>),
    Ellipsis,
    StopIter,
}

impl PyObj {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyObj::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            PyObj::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_code(&self) -> Option<&PyCode> {
        match self {
            PyObj::Code(c) => Some(c),
            _ => None,
        }
    }

    pub fn as_str_tuple(&self) -> Vec<String> {
        match self {
            PyObj::Tuple(items) | PyObj::List(items) => items
                .iter()
                .map(|o| match o {
                    PyObj::Str(s) => s.clone(),
                    PyObj::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                    _ => String::new(),
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Format a Python literal representation of this constant.
    pub fn repr(&self) -> String {
        match self {
            PyObj::Null => "None".into(),
            PyObj::None => "None".into(),
            PyObj::Bool(true) => "True".into(),
            PyObj::Bool(false) => "False".into(),
            PyObj::Int(n) => n.to_string(),
            PyObj::BigInt(s) => s.clone(),
            PyObj::Float(f) => {
                if f.is_nan() {
                    "float('nan')".into()
                } else if f.is_infinite() {
                    if *f > 0.0 {
                        "float('inf')".into()
                    } else {
                        "float('-inf')".into()
                    }
                } else {
                    let s = format!("{f}");
                    if s.contains('.') || s.contains('e') || s.contains('E') {
                        s
                    } else {
                        format!("{s}.0")
                    }
                }
            }
            PyObj::Complex(r, i) => {
                if *r == 0.0 {
                    format!("{i}j")
                } else {
                    format!("({r}+{i}j)")
                }
            }
            PyObj::Bytes(b) => format_py_bytes(b),
            PyObj::Str(s) => format_py_str(s),
            PyObj::Tuple(items) => {
                if items.is_empty() {
                    "()".into()
                } else if items.len() == 1 {
                    format!("({},)", items[0].repr())
                } else {
                    let inner: Vec<String> = items.iter().map(PyObj::repr).collect();
                    format!("({})", inner.join(", "))
                }
            }
            PyObj::List(items) => {
                let inner: Vec<String> = items.iter().map(PyObj::repr).collect();
                format!("[{}]", inner.join(", "))
            }
            PyObj::Set(items) => {
                if items.is_empty() {
                    "set()".into()
                } else {
                    let inner: Vec<String> = items.iter().map(PyObj::repr).collect();
                    format!("{{{}}}", inner.join(", "))
                }
            }
            PyObj::FrozenSet(items) => {
                let inner: Vec<String> = items.iter().map(PyObj::repr).collect();
                format!("frozenset([{}])", inner.join(", "))
            }
            PyObj::Dict(pairs) => {
                let inner: Vec<String> = pairs
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k.repr(), v.repr()))
                    .collect();
                format!("{{{}}}", inner.join(", "))
            }
            PyObj::Code(c) => format!("<code object {}>", c.name),
            PyObj::Ellipsis => "...".into(),
            PyObj::StopIter => "StopIteration".into(),
        }
    }
}

pub fn format_py_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\x00"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

pub fn format_py_bytes(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() + 3);
    out.push_str("b'");
    for &byte in b {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('\'');
    out
}

/// Flattened entry for every code object in a `.pyc` file.
#[derive(Clone, Debug)]
pub struct PyFuncEntry {
    pub index: usize,
    pub vma: u64,
    pub display_name: String,
    pub code: PyCode,
}

/// A parsed `.pyc` file.
#[derive(Clone, Debug)]
pub struct PycFile {
    pub magic: u16,
    pub version: PyVersion,
    pub flags: u32,
    /// For timestamp-based `.pyc` (`flags & 1 == 0`): POSIX mtime of `.py` source.
    pub timestamp: u32,
    /// For timestamp-based `.pyc` (`flags & 1 == 0`): size of `.py` source in bytes.
    pub source_size: u32,
    /// For PEP 552 hash-based `.pyc` (`flags & 1 != 0`): 64-bit SipHash of source.
    pub source_hash: Option<u64>,
    pub root: PyCode,
    pub funcs: Vec<PyFuncEntry>,
}

impl PycFile {
    pub fn func_by_vma(&self, vma: u64) -> Option<&PyFuncEntry> {
        self.funcs.iter().find(|f| f.vma == vma)
    }

    pub fn format_name(&self) -> String {
        format!("python-{}.{}-pyc", self.version.major, self.version.minor)
    }

    /// True if PEP 552 hash-based invalidation (`bit_field & 1 != 0`).
    pub fn is_hash_based(&self) -> bool {
        (self.flags & 1) != 0
    }

    /// For hash-based `.pyc`, true if Python validates the hash against source (`bit_field & 2 != 0`).
    pub fn check_source(&self) -> bool {
        (self.flags & 2) != 0
    }
}

/// Parse a CPython 3.8–3.13 `.pyc` file from raw bytes.
pub fn parse(data: &[u8]) -> Result<PycFile, String> {
    if !is_pyc_file(data) {
        return Err("not a supported Python 3.8-3.13 .pyc file".into());
    }
    let magic = u16::from_le_bytes([data[0], data[1]]);
    let version = magic_to_version(magic)
        .ok_or_else(|| format!("unsupported Python .pyc magic {magic}"))?;
    let flags = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let (timestamp, source_size, source_hash) = if (flags & 1) != 0 {
        let h = u64::from_le_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        (0, 0, Some(h))
    } else {
        let ts = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let sz = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
        (ts, sz, None)
    };

    let mut reader = MarshalReader {
        data: &data[16..],
        pos: 0,
        version,
        refs: Vec::new(),
        depth: 0,
    };
    let root_obj = reader.read_object()?;
    let root = match root_obj {
        PyObj::Code(c) => *c,
        _ => return Err("pyc top-level marshaled object is not a code object".into()),
    };

    let mut funcs = Vec::new();
    collect_code_objects(&root, &mut funcs);

    Ok(PycFile {
        magic,
        version,
        flags,
        timestamp,
        source_size,
        source_hash,
        root,
        funcs,
    })
}

fn collect_code_objects(code: &PyCode, out: &mut Vec<PyFuncEntry>) {
    let idx = out.len();
    let vma = PYC_BASE_VMA + (idx as u64) * PYC_FUNC_STRIDE;
    let display_name = if !code.qualname.is_empty() {
        code.qualname.clone()
    } else if !code.name.is_empty() {
        code.name.clone()
    } else {
        format!("code_{idx}")
    };
    out.push(PyFuncEntry {
        index: idx,
        vma,
        display_name,
        code: code.clone(),
    });
    for c in &code.consts {
        if let PyObj::Code(child) = c {
            collect_code_objects(child, out);
        }
    }
}

/// Parse CPython 3.11+ `co_exceptiontable` varint stream.
pub fn parse_exception_table(raw: &[u8]) -> Vec<ExcEntry> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let read_varint = |i: &mut usize| -> Option<u32> {
        let mut b = *raw.get(*i)?;
        *i += 1;
        let mut val = (b & 0x3f) as u32;
        while (b & 0x40) != 0 {
            b = *raw.get(*i)?;
            *i += 1;
            val = (val << 6) | (b & 0x3f) as u32;
        }
        Some(val)
    };
    while i < raw.len() {
        // Entry starts with bit 7 set (0x80).
        let Some(start_units) = read_varint(&mut i) else {
            break;
        };
        let Some(len_units) = read_varint(&mut i) else {
            break;
        };
        let Some(target_units) = read_varint(&mut i) else {
            break;
        };
        let Some(dl) = read_varint(&mut i) else {
            break;
        };
        let start = (start_units as usize) * 2;
        let end = start + (len_units as usize) * 2;
        let target = (target_units as usize) * 2;
        out.push(ExcEntry {
            start,
            end,
            target,
            depth: dl >> 1,
            lasti: (dl & 1) != 0,
        });
    }
    out
}

struct MarshalReader<'a> {
    data: &'a [u8],
    pos: usize,
    version: PyVersion,
    refs: Vec<PyObj>,
    depth: usize,
}

impl<'a> MarshalReader<'a> {
    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| format!("unexpected EOF in marshal at offset {}", self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let s = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let s = self.read_bytes(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let s = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let s = self.read_bytes(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64, String> {
        let s = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "marshal length overflow".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "unexpected EOF in marshal: need {len} bytes at {}, have {}",
                self.pos,
                self.data.len()
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_object(&mut self) -> Result<PyObj, String> {
        if self.depth > 128 {
            return Err("marshal recursion depth exceeded".into());
        }
        self.depth += 1;
        let res = self.read_object_inner();
        self.depth -= 1;
        res
    }

    fn read_object_inner(&mut self) -> Result<PyObj, String> {
        let raw_type = self.read_u8()?;
        let flag_ref = (raw_type & 0x80) != 0;
        let ty = raw_type & 0x7f;

        // Types that can reserve a reference slot before reading children:
        let ref_idx = if flag_ref && ty != b'r' {
            let idx = self.refs.len();
            self.refs.push(PyObj::Null);
            Some(idx)
        } else {
            None
        };

        let obj = match ty {
            b'0' => PyObj::Null,
            b'N' => PyObj::None,
            b'F' => PyObj::Bool(false),
            b'T' => PyObj::Bool(true),
            b'S' => PyObj::StopIter,
            b'.' => PyObj::Ellipsis,
            b'i' => PyObj::Int(self.read_i32()? as i64),
            b'I' => PyObj::Int(self.read_i64()?),
            b'f' => {
                let n = self.read_u8()? as usize;
                let s = std::str::from_utf8(self.read_bytes(n)?).unwrap_or("0.0");
                PyObj::Float(s.parse::<f64>().unwrap_or(0.0))
            }
            b'g' => PyObj::Float(self.read_f64()?),
            b'x' => {
                let nr = self.read_u8()? as usize;
                let sr = std::str::from_utf8(self.read_bytes(nr)?).unwrap_or("0.0");
                let ni = self.read_u8()? as usize;
                let si = std::str::from_utf8(self.read_bytes(ni)?).unwrap_or("0.0");
                PyObj::Complex(sr.parse().unwrap_or(0.0), si.parse().unwrap_or(0.0))
            }
            b'y' => PyObj::Complex(self.read_f64()?, self.read_f64()?),
            b'l' => self.read_long()?,
            b's' => {
                let n = self.read_u32()? as usize;
                PyObj::Bytes(self.read_bytes(n)?.to_vec())
            }
            b't' | b'u' | b'a' | b'A' => {
                let n = self.read_u32()? as usize;
                let b = self.read_bytes(n)?;
                PyObj::Str(String::from_utf8_lossy(b).into_owned())
            }
            b'z' | b'Z' => {
                let n = self.read_u8()? as usize;
                let b = self.read_bytes(n)?;
                PyObj::Str(String::from_utf8_lossy(b).into_owned())
            }
            b'r' => {
                let idx = self.read_u32()? as usize;
                self.refs
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| format!("marshal invalid ref index {idx}"))?
            }
            b'(' => {
                let n = self.read_u32()? as usize;
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.read_object()?);
                }
                PyObj::Tuple(v)
            }
            b')' => {
                let n = self.read_u8()? as usize;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(self.read_object()?);
                }
                PyObj::Tuple(v)
            }
            b'[' => {
                let n = self.read_u32()? as usize;
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.read_object()?);
                }
                PyObj::List(v)
            }
            b'<' => {
                let n = self.read_u32()? as usize;
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.read_object()?);
                }
                PyObj::Set(v)
            }
            b'>' => {
                let n = self.read_u32()? as usize;
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.read_object()?);
                }
                PyObj::FrozenSet(v)
            }
            b'{' => {
                let mut pairs = Vec::new();
                loop {
                    let k = self.read_object()?;
                    if matches!(k, PyObj::Null) {
                        break;
                    }
                    let v = self.read_object()?;
                    pairs.push((k, v));
                }
                PyObj::Dict(pairs)
            }
            b'c' => {
                let code = self.read_code()?;
                PyObj::Code(Box::new(code))
            }
            other => {
                return Err(format!(
                    "unsupported marshal type byte {other:#04x} ('{}') at offset {}",
                    other as char,
                    self.pos - 1
                ));
            }
        };

        if let Some(idx) = ref_idx {
            self.refs[idx] = obj.clone();
        }
        Ok(obj)
    }

    fn read_long(&mut self) -> Result<PyObj, String> {
        let n = self.read_i32()?;
        let neg = n < 0;
        let count = n.unsigned_abs() as usize;
        if count == 0 {
            return Ok(PyObj::Int(0));
        }
        let mut digits = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            digits.push(self.read_u16()?);
        }
        // Fit into i64 when possible (each marshal digit is base 2^15).
        if count <= 4 {
            let mut val: i128 = 0;
            for &d in digits.iter().rev() {
                val = (val << 15) | (d as i128);
            }
            if neg {
                val = -val;
            }
            if let Ok(v64) = i64::try_from(val) {
                return Ok(PyObj::Int(v64));
            }
        }
        // Fallback: format large integer in hex (`0x...`).
        let mut bits: Vec<u8> = Vec::new();
        let mut acc: u64 = 0;
        let mut acc_bits: u32 = 0;
        for &d in &digits {
            acc |= (d as u64) << acc_bits;
            acc_bits += 15;
            while acc_bits >= 8 {
                bits.push((acc & 0xff) as u8);
                acc >>= 8;
                acc_bits -= 8;
            }
        }
        if acc != 0 {
            bits.push(acc as u8);
        }
        while bits.last() == Some(&0) && bits.len() > 1 {
            bits.pop();
        }
        let mut hex = String::from(if neg { "-0x" } else { "0x" });
        for (i, &b) in bits.iter().rev().enumerate() {
            if i == 0 {
                hex.push_str(&format!("{b:x}"));
            } else {
                hex.push_str(&format!("{b:02x}"));
            }
        }
        Ok(PyObj::BigInt(hex))
    }

    fn read_code(&mut self) -> Result<PyCode, String> {
        let argcount = self.read_u32()?;
        let posonlyargcount = self.read_u32()?;
        let kwonlyargcount = self.read_u32()?;
        let nlocals = if self.version.minor >= 11 {
            0
        } else {
            self.read_u32()?
        };
        let stacksize = self.read_u32()?;
        let flags = self.read_u32()?;
        let code_obj = self.read_object()?;
        let code = code_obj
            .as_bytes()
            .ok_or_else(|| "co_code is not bytes".to_string())?
            .to_vec();
        let consts = match self.read_object()? {
            PyObj::Tuple(v) | PyObj::List(v) => v,
            _ => Vec::new(),
        };
        let names = self.read_object()?.as_str_tuple();

        let (varnames, freevars, cellvars, localsplusnames, nlocals_final) =
            if self.version.minor >= 11 {
                let lp_names = self.read_object()?.as_str_tuple();
                let lp_kinds = self.read_object()?.as_bytes().unwrap_or(&[]).to_vec();
                let mut vn = Vec::new();
                let mut cv = Vec::new();
                let mut fv = Vec::new();
                for (i, name) in lp_names.iter().enumerate() {
                    let k = lp_kinds.get(i).copied().unwrap_or(0x20);
                    if (k & 0x20) != 0 {
                        vn.push(name.clone());
                    }
                    if (k & 0x40) != 0 {
                        cv.push(name.clone());
                    }
                    if (k & 0x80) != 0 {
                        fv.push(name.clone());
                    }
                }
                let nl = vn.len() as u32;
                (vn, fv, cv, lp_names, nl)
            } else {
                let vn = self.read_object()?.as_str_tuple();
                let fv = self.read_object()?.as_str_tuple();
                let cv = self.read_object()?.as_str_tuple();
                let mut lp = vn.clone();
                lp.extend(cv.iter().cloned());
                lp.extend(fv.iter().cloned());
                (vn, fv, cv, lp, nlocals)
            };

        let filename = self
            .read_object()?
            .as_str()
            .unwrap_or("<unknown>")
            .to_string();
        let name = self
            .read_object()?
            .as_str()
            .unwrap_or("<module>")
            .to_string();
        let qualname = if self.version.minor >= 11 {
            self.read_object()?
                .as_str()
                .unwrap_or(&name)
                .to_string()
        } else {
            name.clone()
        };
        let firstlineno = self.read_u32()?;
        let _linetable = self.read_object()?;
        let exceptiontable = if self.version.minor >= 11 {
            let exc_obj = self.read_object()?;
            parse_exception_table(exc_obj.as_bytes().unwrap_or(&[]))
        } else {
            Vec::new()
        };

        Ok(PyCode {
            argcount,
            posonlyargcount,
            kwonlyargcount,
            nlocals: nlocals_final,
            stacksize,
            flags,
            code,
            consts,
            names,
            varnames,
            freevars,
            cellvars,
            localsplusnames,
            filename,
            name,
            qualname,
            firstlineno,
            exceptiontable,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real CPython 3.12.1 `.pyc` for:
    /// ```python
    /// def add(a, b=1):
    ///     return a + b
    /// x = add(2, 3)
    /// ```
    const SAMPLE_PYC_312: &[u8] = &[
        0xcb, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xe3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3, 0x1e, 0x00, 0x00, 0x00, 0x97, 0x00, 0x64,
        0x05, 0x64, 0x01, 0x84, 0x01, 0x5a, 0x00, 0x02, 0x00, 0x65, 0x00, 0x64, 0x02, 0x64, 0x03,
        0xab, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x01, 0x79, 0x04, 0x29, 0x06, 0xe9,
        0x01, 0x00, 0x00, 0x00, 0x63, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xf3, 0x0c, 0x00, 0x00, 0x00,
        0x97, 0x00, 0x7c, 0x00, 0x7c, 0x01, 0x7a, 0x00, 0x00, 0x00, 0x53, 0x00, 0x29, 0x01, 0x4e,
        0xa9, 0x00, 0x29, 0x02, 0xda, 0x01, 0x61, 0xda, 0x01, 0x62, 0x73, 0x02, 0x00, 0x00, 0x00,
        0x20, 0x20, 0xfa, 0x07, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x70, 0x79, 0xda, 0x03, 0x61, 0x64,
        0x64, 0x72, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x73, 0x0b, 0x00, 0x00, 0x00,
        0x80, 0x00, 0xd8, 0x0b, 0x0c, 0x88, 0x71, 0x89, 0x35, 0x80, 0x4c, 0xf3, 0x00, 0x00, 0x00,
        0x00, 0xe9, 0x02, 0x00, 0x00, 0x00, 0xe9, 0x03, 0x00, 0x00, 0x00, 0x4e, 0x29, 0x01, 0x72,
        0x02, 0x00, 0x00, 0x00, 0x29, 0x02, 0x72, 0x08, 0x00, 0x00, 0x00, 0xda, 0x01, 0x78, 0x72,
        0x04, 0x00, 0x00, 0x00, 0x72, 0x09, 0x00, 0x00, 0x00, 0x72, 0x07, 0x00, 0x00, 0x00, 0xfa,
        0x08, 0x3c, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x3e, 0x72, 0x0d, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x73, 0x15, 0x00, 0x00, 0x00, 0xf0, 0x03, 0x01, 0x01, 0x01, 0xf3, 0x02,
        0x01, 0x01, 0x11, 0xe1, 0x04, 0x07, 0x88, 0x01, 0x88, 0x31, 0x83, 0x49, 0x81, 0x01, 0x72,
        0x09, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn detect_and_parse_pyc_312() {
        assert!(is_pyc_file(SAMPLE_PYC_312));
        assert!(!is_pyc_file(b"not a pyc file at all"));
        assert_eq!(magic_to_version(3531), Some(PyVersion { major: 3, minor: 12 }));
        assert_eq!(magic_to_version(3413), Some(PyVersion { major: 3, minor: 8 }));
        assert_eq!(magic_to_version(9999), None);

        let pyc = parse(SAMPLE_PYC_312).expect("parse sample pyc");
        assert_eq!(pyc.version, PyVersion { major: 3, minor: 12 });
        assert_eq!(pyc.funcs.len(), 2);
        assert_eq!(pyc.funcs[0].display_name, "<module>");
        assert_eq!(pyc.funcs[1].display_name, "add");
        assert_eq!(pyc.funcs[1].code.filename, "test.py");
    }

    #[test]
    fn disassemble_and_decompile_pyc_312() {
        let pyc = parse(SAMPLE_PYC_312).expect("parse sample pyc");

        let dis = bytecode::disassemble_file(&pyc);
        assert!(dis.contains("MAKE_FUNCTION"));
        assert!(dis.contains("BINARY_OP"));
        assert!(dis.contains("RETURN_VALUE"));

        let dec = decompile::decompile_file(&pyc);
        assert!(dec.contains("def add(a, b=1):"), "decompiled:\n{dec}");
        assert!(dec.contains("return a + b"), "decompiled:\n{dec}");
        assert!(dec.contains("x = add(2, 3)"), "decompiled:\n{dec}");

        // Also test via top-level library API (`kire::decompile_bytes`).
        let via_lib = crate::decompile_bytes("test.pyc", SAMPLE_PYC_312).expect("decompile_bytes");
        assert!(via_lib.contains("def add(a, b=1):"));
    }

    #[test]
    fn pep552_header_metadata_and_build_facts() {
        // Timestamp-based header (flags = 0, timestamp = 1_700_000_000, size = 42).
        let mut ts_pyc = SAMPLE_PYC_312.to_vec();
        ts_pyc[4..8].copy_from_slice(&0u32.to_le_bytes());
        ts_pyc[8..12].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        ts_pyc[12..16].copy_from_slice(&42u32.to_le_bytes());
        let obj = crate::open_bytes("ts.pyc", &ts_pyc).expect("open ts.pyc");
        let pyc = obj.pyc().expect("pyc");
        assert!(!pyc.is_hash_based());
        assert_eq!(pyc.timestamp, 1_700_000_000);
        assert_eq!(pyc.source_size, 42);
        let facts = crate::build::detect(&obj, None, &[]);
        assert!(facts.iter().any(|f| f.what == "compiler" && f.value.contains("CPython 3.12")));
        assert!(facts.iter().any(|f| f.what == "build settings" && f.value.contains("42 bytes")));

        // Hash-based header (flags = 3 => hash-based + check_source, hash = 0x1122334455667788).
        let mut h_pyc = SAMPLE_PYC_312.to_vec();
        h_pyc[4..8].copy_from_slice(&3u32.to_le_bytes());
        h_pyc[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let obj_h = crate::open_bytes("hash.pyc", &h_pyc).expect("open hash.pyc");
        let pyc_h = obj_h.pyc().expect("pyc");
        assert!(pyc_h.is_hash_based());
        assert!(pyc_h.check_source());
        assert_eq!(pyc_h.source_hash, Some(0x1122_3344_5566_7788));
        let mut hdr = String::new();
        crate::headers::dump_file_header(&obj_h, &mut hdr);
        assert!(hdr.contains("0x1122334455667788"));
        assert!(hdr.contains("check_source=true"));
    }

    #[test]
    fn malformed_marshal_long_huge_count_returns_err_not_oom() {
        let mut data = Vec::new();
        data.extend_from_slice(&SAMPLE_PYC_312[..16]);
        data.push(b'l'); // TYPE_LONG
        data.extend_from_slice(&i32::MIN.to_le_bytes()); // count = 2^31
        assert!(parse(&data).is_err());
    }
}
