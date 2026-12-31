//! Lua bytecode (`.luac`) parser, disassembler, and decompiler.
//!
//! Supports standard PUC-Rio Lua 5.1 (`0x51`), 5.2 (`0x52`), 5.3 (`0x53`), and
//! 5.4 (`0x54`) binary chunks (little-endian and big-endian, 32-bit and 64-bit,
//! debug and stripped).

pub mod bytecode;
pub mod decompile;
pub mod luajit;

/// Lua binary chunk magic (`\x1bLua`).
pub const LUAC_SIGNATURE: &[u8; 4] = b"\x1bLua";

/// Lua 5.2–5.4 integrity check bytes (`LUAC_DATA`).
const LUAC_DATA: &[u8; 6] = b"\x19\x93\r\n\x1a\n";

/// Lua VM bytecode version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuaVersion {
    V51,
    V52,
    V53,
    V54,
    LJ20,
    LJ21,
}

impl LuaVersion {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x51 => Some(Self::V51),
            0x52 => Some(Self::V52),
            0x53 => Some(Self::V53),
            0x54 => Some(Self::V54),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::V51 => "Lua 5.1",
            Self::V52 => "Lua 5.2",
            Self::V53 => "Lua 5.3",
            Self::V54 => "Lua 5.4",
            Self::LJ20 => "LuaJIT 2.0",
            Self::LJ21 => "LuaJIT 2.1",
        }
    }
}

/// Constant value in a Lua function prototype's constant table.
#[derive(Debug, Clone, PartialEq)]
pub enum LuaConst {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

impl LuaConst {
    /// Format a constant as valid Lua literal syntax.
    pub fn format_lua(&self) -> String {
        match self {
            LuaConst::Nil => "nil".into(),
            LuaConst::Bool(b) => if *b { "true" } else { "false" }.into(),
            LuaConst::Int(i) => i.to_string(),
            LuaConst::Float(f) => {
                if f.is_nan() {
                    "(0/0)".into()
                } else if f.is_infinite() {
                    if *f > 0.0 { "math.huge".into() } else { "-math.huge".into() }
                } else if f.fract() == 0.0 && f.abs() < 1e15 {
                    format!("{}", *f as i64)
                } else {
                    format!("{f}")
                }
            }
            LuaConst::Str(s) => format_lua_string(s),
        }
    }
}

/// Where a byte that isn't UTF-8 goes in a string read from a chunk: one of
/// the 256 private-use characters from here (Lua strings are bytes; Rust's
/// are UTF-8). `format_lua_string` writes them back as `\ddd`.
const RAW_BYTE_BASE: u32 = 0xF700;

/// A Lua string's bytes as a `String`: UTF-8 as it is, other bytes as
/// `RAW_BYTE_BASE + byte`, so none is lost.
pub fn lua_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        out.push_str(chunk.valid());
        for &b in chunk.invalid() {
            out.push(char::from_u32(RAW_BYTE_BASE + u32::from(b)).unwrap_or('\u{FFFD}'));
        }
    }
    out
}

/// Format a Lua string literal with proper escaping.
pub fn format_lua_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // (Three digits: `\1` then `2` would read as `\12`.)
            c if c.is_ascii_control() => out.push_str(&format!("\\{:03}", c as u32)),
            c if (RAW_BYTE_BASE..RAW_BYTE_BASE + 256).contains(&(c as u32)) => {
                out.push_str(&format!("\\{:03}", c as u32 - RAW_BYTE_BASE))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Check if `s` is a valid Lua identifier (not a keyword).
pub fn is_lua_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    !matches!(
        s,
        "and"
            | "break"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "goto"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

/// Upvalue descriptor in a Lua prototype.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct UpvalueDesc {
    pub instack: bool,
    pub idx: u8,
    pub kind: u8,
    pub name: Option<String>,
}

/// Local variable debug entry.
#[derive(Debug, Clone)]
pub struct LocalVar {
    pub name: String,
    pub start_pc: u32,
    pub end_pc: u32,
}

/// A parsed Lua function prototype (main chunk or nested closure).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LuaProto {
    /// Synthetic display name (e.g. `<main>`, recovered function name, or `func_L12`).
    pub name: String,
    /// Source file name (from debug info, if present).
    pub source: String,
    pub line_defined: u32,
    pub last_line_defined: u32,
    pub num_params: u8,
    pub is_vararg: bool,
    /// Lua 5.1 `VARARG_NEEDSARG` (`is_vararg & 4 != 0`): implicit `arg` table at register `num_params`.
    pub needs_arg: bool,
    /// LuaJIT 2.1 `BCDUMP_F_FR2` (`flags & 0x08 != 0`): 2-slot frame link (call args start at `A + 2`).
    pub is_fr2: bool,
    pub max_stack_size: u8,
    /// File offset where `code` words begin in the `.luac` file (used as Kire VA).
    pub code_offset: u64,
    /// Raw 32-bit VM instructions.
    pub code: Vec<u32>,
    pub constants: Vec<LuaConst>,
    /// Numeric constant table for LuaJIT 2.x prototypes (empty for PUC-Rio Lua).
    pub lj_num_consts: Vec<LuaConst>,
    pub upvalues: Vec<UpvalueDesc>,
    pub protos: Vec<LuaProto>,
    pub line_info: Vec<i32>,
    pub local_vars: Vec<LocalVar>,
}

/// Top-level parsed Lua binary chunk.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LuaChunk {
    pub version: LuaVersion,
    pub little_endian: bool,
    pub int_size: u8,
    pub size_t_size: u8,
    pub instr_size: u8,
    pub lua_int_size: u8,
    pub lua_num_size: u8,
    pub main: LuaProto,
}

impl LuaChunk {
    /// Iterate over all prototypes (main chunk + nested closures) in pre-order.
    pub fn all_protos(&self) -> Vec<&LuaProto> {
        let mut out = Vec::new();
        fn walk<'a>(p: &'a LuaProto, out: &mut Vec<&'a LuaProto>) {
            out.push(p);
            for child in &p.protos {
                walk(child, out);
            }
        }
        walk(&self.main, &mut out);
        out
    }

    /// Find a prototype by its `code_offset` VA.
    pub fn proto_by_va(&self, va: u64) -> Option<&LuaProto> {
        self.all_protos().into_iter().find(|p| p.code_offset == va)
    }
}

/// Quick magic check for a PUC-Rio Lua 5.1–5.4 (`\x1bLua`) or LuaJIT 2.x (`\x1bLJ`) binary chunk.
pub fn is_luac_file(data: &[u8]) -> bool {
    luajit::is_luajit_chunk(data)
        || (data.len() >= 12 && &data[0..4] == LUAC_SIGNATURE && LuaVersion::from_byte(data[4]).is_some())
}

/// Parse a PUC-Rio Lua 5.1–5.4 or LuaJIT 2.x binary chunk.
pub fn parse(data: &[u8]) -> Result<LuaChunk, String> {
    if luajit::is_luajit_chunk(data) {
        return luajit::parse(data);
    }
    if !is_luac_file(data) {
        return Err("not a Lua 5.1-5.4 or LuaJIT 2.x binary chunk".into());
    }
    let version = LuaVersion::from_byte(data[4]).ok_or("unsupported Lua version")?;
    let format = data[5];
    if format != 0 {
        return Err(format!("unsupported Lua chunk format {format}"));
    }

    let mut r = Reader {
        data,
        pos: 6,
        le: true,
        int_size: 4,
        size_t_size: 8,
        instr_size: 4,
        lua_int_size: 8,
        lua_num_size: 8,
        integral_num: false,
    };

    match version {
        LuaVersion::V51 => {
            r.le = r.u8()? != 0;
            r.int_size = r.u8()?;
            r.size_t_size = r.u8()?;
            r.instr_size = r.u8()?;
            r.lua_num_size = r.u8()?;
            r.integral_num = r.u8()? != 0;
            r.lua_int_size = r.int_size;
        }
        LuaVersion::V52 => {
            r.le = r.u8()? != 0;
            r.int_size = r.u8()?;
            r.size_t_size = r.u8()?;
            r.instr_size = r.u8()?;
            r.lua_num_size = r.u8()?;
            r.integral_num = r.u8()? != 0;
            r.lua_int_size = r.int_size;
            let tail = r.bytes(6)?;
            if tail != LUAC_DATA {
                return Err("corrupt Lua 5.2 header tail".into());
            }
        }
        LuaVersion::V53 => {
            let tail = r.bytes(6)?;
            if tail != LUAC_DATA {
                return Err("corrupt Lua 5.3 LUAC_DATA".into());
            }
            r.int_size = r.u8()?;
            r.size_t_size = r.u8()?;
            r.instr_size = r.u8()?;
            r.lua_int_size = r.u8()?;
            r.lua_num_size = r.u8()?;
            let int_bytes = r.bytes(r.lua_int_size as usize)?;
            r.le = detect_luac_int_endian(int_bytes)?;
            let _num_bytes = r.bytes(r.lua_num_size as usize)?;
            let _global_upvals = r.u8()?;
        }
        LuaVersion::V54 => {
            let tail = r.bytes(6)?;
            if tail != LUAC_DATA {
                return Err("corrupt Lua 5.4 LUAC_DATA".into());
            }
            r.instr_size = r.u8()?;
            r.lua_int_size = r.u8()?;
            r.lua_num_size = r.u8()?;
            let int_bytes = r.bytes(r.lua_int_size as usize)?;
            r.le = detect_luac_int_endian(int_bytes)?;
            let _num_bytes = r.bytes(r.lua_num_size as usize)?;
            let _global_upvals = r.u8()?;
        }
        LuaVersion::LJ20 | LuaVersion::LJ21 => unreachable!(),
    }

    if r.instr_size != 4 {
        return Err(format!("unsupported Lua instruction size {}", r.instr_size));
    }

    let mut main = parse_proto(&mut r, version, "")?;
    main.name = "<main>".into();
    assign_proto_names(&mut main, version);

    Ok(LuaChunk {
        version,
        little_endian: r.le,
        int_size: r.int_size,
        size_t_size: r.size_t_size,
        instr_size: r.instr_size,
        lua_int_size: r.lua_int_size,
        lua_num_size: r.lua_num_size,
        main,
    })
}

fn detect_luac_int_endian(bytes: &[u8]) -> Result<bool, String> {
    if bytes.len() == 4 {
        let le = crate::util::bytes::i32_le(bytes, 0).ok_or("invalid LUAC_INT")?;
        let be = crate::util::bytes::i32_be(bytes, 0).ok_or("invalid LUAC_INT")?;
        if le == 0x5678 {
            return Ok(true);
        }
        if be == 0x5678 {
            return Ok(false);
        }
    } else if bytes.len() == 8 {
        let le = crate::util::bytes::i64_le(bytes, 0).ok_or("invalid LUAC_INT")?;
        let be = crate::util::bytes::i64_be(bytes, 0).ok_or("invalid LUAC_INT")?;
        if le == 0x5678 {
            return Ok(true);
        }
        if be == 0x5678 {
            return Ok(false);
        }
    }
    Err("invalid LUAC_INT endianness check".into())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    le: bool,
    int_size: u8,
    size_t_size: u8,
    instr_size: u8,
    lua_int_size: u8,
    lua_num_size: u8,
    integral_num: bool,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("unexpected EOF in Lua chunk")?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("offset overflow")?;
        if end > self.data.len() {
            return Err("unexpected EOF in Lua chunk".into());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32_raw(&mut self) -> Result<u32, String> {
        let b = self.bytes(4)?;
        if self.le {
            crate::util::bytes::u32_le(b, 0)
        } else {
            crate::util::bytes::u32_be(b, 0)
        }
        .ok_or_else(|| "unexpected EOF in Lua chunk".into())
    }

    fn read_sized_uint(&mut self, size: u8) -> Result<u64, String> {
        let b = self.bytes(size as usize)?;
        match (size, self.le) {
            (4, true) => crate::util::bytes::u32_le(b, 0).map(u64::from),
            (4, false) => crate::util::bytes::u32_be(b, 0).map(u64::from),
            (8, true) => crate::util::bytes::u64_le(b, 0),
            (8, false) => crate::util::bytes::u64_be(b, 0),
            _ => return Err(format!("unsupported integer width {size}")),
        }
        .ok_or_else(|| "unexpected EOF in Lua chunk".into())
    }

    fn read_sized_int(&mut self, size: u8) -> Result<i64, String> {
        let b = self.bytes(size as usize)?;
        match (size, self.le) {
            (4, true) => crate::util::bytes::i32_le(b, 0).map(i64::from),
            (4, false) => crate::util::bytes::i32_be(b, 0).map(i64::from),
            (8, true) => crate::util::bytes::i64_le(b, 0),
            (8, false) => crate::util::bytes::i64_be(b, 0),
            _ => return Err(format!("unsupported signed integer width {size}")),
        }
        .ok_or_else(|| "unexpected EOF in Lua chunk".into())
    }

    fn read_c_int(&mut self) -> Result<i32, String> {
        Ok(self.read_sized_int(self.int_size)? as i32)
    }

    fn read_size_t(&mut self) -> Result<usize, String> {
        Ok(self.read_sized_uint(self.size_t_size)? as usize)
    }

    fn read_lua_integer(&mut self) -> Result<i64, String> {
        self.read_sized_int(self.lua_int_size)
    }

    fn read_lua_number(&mut self) -> Result<f64, String> {
        if self.integral_num {
            return Ok(self.read_sized_int(self.lua_num_size)? as f64);
        }
        let b = self.bytes(self.lua_num_size as usize)?;
        match (self.lua_num_size, self.le) {
            (4, true) => crate::util::bytes::f32_le(b, 0).map(f64::from),
            (4, false) => crate::util::bytes::f32_be(b, 0).map(f64::from),
            (8, true) => crate::util::bytes::f64_le(b, 0),
            (8, false) => crate::util::bytes::f64_be(b, 0),
            _ => return Err(format!("unsupported lua_Number width {}", self.lua_num_size)),
        }
        .ok_or_else(|| "unexpected EOF in Lua chunk".into())
    }

    /// Lua 5.4 variable-length unsigned integer (`loadUnsigned`).
    fn read_v54_uint(&mut self) -> Result<u64, String> {
        let mut x = 0u64;
        loop {
            let b = self.u8()?;
            x = (x << 7) | (b & 0x7f) as u64;
            if (b & 0x80) != 0 {
                return Ok(x);
            }
        }
    }

    fn read_string(&mut self, version: LuaVersion) -> Result<String, String> {
        match version {
            LuaVersion::V51 | LuaVersion::V52 => {
                let len = self.read_size_t()?;
                if len == 0 {
                    return Ok(String::new());
                }
                let raw = self.bytes(len)?;
                let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                Ok(lua_bytes(trimmed))
            }
            LuaVersion::V53 => {
                let b = self.u8()?;
                let len = if b == 0 {
                    return Ok(String::new());
                } else if b == 0xff {
                    self.read_size_t()?
                } else {
                    b as usize
                };
                if len == 0 {
                    return Ok(String::new());
                }
                let raw = self.bytes(len - 1)?;
                Ok(lua_bytes(raw))
            }
            LuaVersion::V54 => {
                let len = self.read_v54_uint()? as usize;
                if len == 0 {
                    return Ok(String::new());
                }
                let raw = self.bytes(len - 1)?;
                Ok(lua_bytes(raw))
            }
            LuaVersion::LJ20 | LuaVersion::LJ21 => unreachable!(),
        }
    }

    fn read_count(&mut self, version: LuaVersion) -> Result<usize, String> {
        match version {
            LuaVersion::V54 => Ok(self.read_v54_uint()? as usize),
            _ => {
                let n = self.read_c_int()?;
                if n < 0 {
                    return Err(format!("negative count {n} in Lua chunk"));
                }
                Ok(n as usize)
            }
        }
    }
}

fn parse_proto(r: &mut Reader<'_>, version: LuaVersion, parent_src: &str) -> Result<LuaProto, String> {
    let mut source = String::new();
    if matches!(version, LuaVersion::V51 | LuaVersion::V53 | LuaVersion::V54) {
        source = r.read_string(version)?;
    }

    let line_defined = r.read_count(version)? as u32;
    let last_line_defined = r.read_count(version)? as u32;
    let v51_nups = if version == LuaVersion::V51 {
        Some(r.u8()?)
    } else {
        None
    };
    let num_params = r.u8()?;
    let is_vararg_byte = r.u8()?;
    let is_vararg = is_vararg_byte != 0;
    let needs_arg = version == LuaVersion::V51 && (is_vararg_byte & 4) != 0;
    let max_stack_size = r.u8()?;

    // Instructions
    let code_count = r.read_count(version)?;
    let code_offset = r.pos as u64;
    let mut code = Vec::with_capacity(code_count.min(4096));
    for _ in 0..code_count {
        code.push(r.u32_raw()?);
    }

    // Constants
    let const_count = r.read_count(version)?;
    let mut constants = Vec::with_capacity(const_count.min(4096));
    for _ in 0..const_count {
        let tag = r.u8()?;
        let c = match (version, tag) {
            (_, 0x00) => LuaConst::Nil,
            (LuaVersion::V54, 0x01) => LuaConst::Bool(false),
            (LuaVersion::V54, 0x11) => LuaConst::Bool(true),
            (_, 0x01) => LuaConst::Bool(r.u8()? != 0),
            (LuaVersion::V51 | LuaVersion::V52, 0x03) => LuaConst::Float(r.read_lua_number()?),
            (LuaVersion::V53, 0x03) => LuaConst::Float(r.read_lua_number()?),
            (LuaVersion::V53, 0x13) => LuaConst::Int(r.read_lua_integer()?),
            (LuaVersion::V54, 0x03) => LuaConst::Int(r.read_lua_integer()?),
            (LuaVersion::V54, 0x13) => LuaConst::Float(r.read_lua_number()?),
            (_, 0x04 | 0x14) => LuaConst::Str(r.read_string(version)?),
            _ => return Err(format!("unknown Lua constant tag 0x{tag:02x}")),
        };
        constants.push(c);
    }

    // Upvalues & nested prototypes order differs by version
    let mut upvalues = Vec::new();
    let mut protos = Vec::new();

    match version {
        LuaVersion::V51 => {
            let proto_count = r.read_count(version)?;
            for _ in 0..proto_count {
                protos.push(parse_proto(r, version, &source)?);
            }
            for i in 0..v51_nups.unwrap_or(0) {
                upvalues.push(UpvalueDesc {
                    instack: true,
                    idx: i,
                    kind: 0,
                    name: None,
                });
            }
        }
        LuaVersion::V52 => {
            let proto_count = r.read_count(version)?;
            for _ in 0..proto_count {
                protos.push(parse_proto(r, version, &source)?);
            }
            let upval_count = r.read_count(version)?;
            for _ in 0..upval_count {
                let instack = r.u8()? != 0;
                let idx = r.u8()?;
                upvalues.push(UpvalueDesc {
                    instack,
                    idx,
                    kind: 0,
                    name: None,
                });
            }
            source = r.read_string(version)?;
        }
        LuaVersion::V53 => {
            let upval_count = r.read_count(version)?;
            for _ in 0..upval_count {
                let instack = r.u8()? != 0;
                let idx = r.u8()?;
                upvalues.push(UpvalueDesc {
                    instack,
                    idx,
                    kind: 0,
                    name: None,
                });
            }
            let proto_count = r.read_count(version)?;
            for _ in 0..proto_count {
                protos.push(parse_proto(r, version, &source)?);
            }
        }
        LuaVersion::V54 => {
            let upval_count = r.read_count(version)?;
            for _ in 0..upval_count {
                let instack = r.u8()? != 0;
                let idx = r.u8()?;
                let kind = r.u8()?;
                upvalues.push(UpvalueDesc {
                    instack,
                    idx,
                    kind,
                    name: None,
                });
            }
            let proto_count = r.read_count(version)?;
            for _ in 0..proto_count {
                protos.push(parse_proto(r, version, &source)?);
            }
        }
        LuaVersion::LJ20 | LuaVersion::LJ21 => unreachable!(),
    }

    if source.is_empty() && !parent_src.is_empty() {
        source = parent_src.to_string();
    }

    // Debug info: line numbers
    let mut line_info = Vec::new();
    match version {
        LuaVersion::V54 => {
            let n = r.read_count(version)?;
            let deltas = r.bytes(n)?;
            let abs_n = r.read_count(version)?;
            let mut abs_map = std::collections::HashMap::new();
            for _ in 0..abs_n {
                let pc = r.read_count(version)?;
                let line = r.read_count(version)? as i32;
                abs_map.insert(pc, line);
            }
            let mut cur_line = line_defined as i32;
            for (pc, &d) in deltas.iter().enumerate() {
                if let Some(&abs) = abs_map.get(&pc) {
                    cur_line = abs;
                } else {
                    cur_line += (d as i8) as i32;
                }
                line_info.push(cur_line);
            }
        }
        _ => {
            let n = r.read_count(version)?;
            line_info.reserve(n.min(4096));
            for _ in 0..n {
                line_info.push(r.read_c_int()?);
            }
        }
    }

    // Debug info: local variables
    let loc_count = r.read_count(version)?;
    let mut local_vars = Vec::with_capacity(loc_count.min(4096));
    for _ in 0..loc_count {
        let name = r.read_string(version)?;
        let start_pc = r.read_count(version)? as u32;
        let end_pc = r.read_count(version)? as u32;
        local_vars.push(LocalVar {
            name,
            start_pc,
            end_pc,
        });
    }

    // Debug info: upvalue names
    let upname_count = r.read_count(version)?;
    for i in 0..upname_count {
        let name = r.read_string(version)?;
        if let Some(uv) = upvalues.get_mut(i) {
            if !name.is_empty() {
                uv.name = Some(name);
            }
        } else {
            upvalues.push(UpvalueDesc {
                instack: true,
                idx: i as u8,
                kind: 0,
                name: (!name.is_empty()).then_some(name),
            });
        }
    }

    let default_name = if line_defined > 0 {
        format!("func_L{line_defined}")
    } else {
        format!("func_0x{code_offset:x}")
    };

    Ok(LuaProto {
        name: default_name,
        source,
        line_defined,
        last_line_defined,
        num_params,
        is_vararg,
        needs_arg,
        is_fr2: false,
        max_stack_size,
        code_offset,
        code,
        constants,
        lj_num_consts: Vec::new(),
        upvalues,
        protos,
        line_info,
        local_vars,
    })
}

/// Recover human-readable names for nested function prototypes by scanning
/// `CLOSURE R(A) P(Bx)` instructions in the parent followed by `SETGLOBAL` /
/// `SETTABUP` / `SETTABLE` / `SETFIELD` or a local variable definition.
fn assign_proto_names(proto: &mut LuaProto, version: LuaVersion) {
    let insns = bytecode::decode_proto(proto, version);
    for (pc, insn) in insns.iter().enumerate() {
        if insn.op == bytecode::Op::Closure {
            let p_idx = insn.bx as usize;
            let reg = insn.a;
            if p_idx < proto.protos.len() {
                let mut recovered: Option<String> = None;
                // Check next instruction for `SETGLOBAL` / `SETTABUP _ENV, K, reg` / `SETFIELD`
                if let Some(next) = insns.get(pc + 1) {
                    match next.op {
                        bytecode::Op::SetGlobal if next.a == reg => {
                            if let Some(LuaConst::Str(s)) = proto.constants.get(next.bx as usize) {
                                recovered = Some(s.clone());
                            }
                        }
                        bytecode::Op::SetTabUp => {
                            // 5.2/5.3: SETTABUP A B C (UpValue[A][RK(B)] := RK(C))
                            // 5.4:     SETTABUP A B C k (UpValue[A][K[B]] := RK(C))
                            let val_matches = match version {
                                LuaVersion::V54 => !next.k && next.c == reg as u16,
                                _ => next.c == reg as u16,
                            };
                            let key_idx = match version {
                                LuaVersion::V54 => Some(next.b as usize),
                                _ if next.b >= 256 => Some((next.b - 256) as usize),
                                _ => None,
                            };
                            if val_matches
                                && let Some(ki) = key_idx
                                && let Some(LuaConst::Str(s)) = proto.constants.get(ki)
                            {
                                recovered = Some(s.clone());
                            }
                        }
                        bytecode::Op::SetField if !next.k && next.c == reg as u16 => {
                            if let Some(LuaConst::Str(s)) = proto.constants.get(next.b as usize) {
                                recovered = Some(s.clone());
                            }
                        }
                        _ => {}
                    }
                }
                // Fall back to local variable name active right after this PC
                if recovered.is_none() {
                    let target_pc = (pc + 1) as u32;
                    for lv in &proto.local_vars {
                        if lv.start_pc <= target_pc
                            && target_pc <= lv.end_pc
                            && !lv.name.starts_with('(')
                        {
                            // Approximate slot matching: local defined right at closure PC
                            if lv.start_pc == target_pc || lv.start_pc == pc as u32 {
                                recovered = Some(lv.name.clone());
                                break;
                            }
                        }
                    }
                }
                if let Some(name) = recovered {
                    proto.protos[p_idx].name = name;
                }
            }
        }
    }
    for child in &mut proto.protos {
        assign_proto_names(child, version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestProto<'a> = (&'a [u32], &'a [LuaConst], u8, &'a [&'a str]);

    /// Build a minimal valid Lua 5.4 binary chunk in memory for testing.
    fn make_lua54_chunk(
        code: &[u32],
        consts: &[LuaConst],
        protos: &[TestProto<'_>],
        locals: &[(&str, u32, u32)],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(LUAC_SIGNATURE);
        out.push(0x54); // Lua 5.4
        out.push(0x00); // format
        out.extend_from_slice(LUAC_DATA);
        out.push(4); // instr_size
        out.push(8); // lua_int_size
        out.push(8); // lua_num_size
        out.extend_from_slice(&0x5678i64.to_le_bytes());
        out.extend_from_slice(&370.5f64.to_le_bytes());
        out.push(1); // sizeupvalues

        fn push_uint(out: &mut Vec<u8>, mut v: u64) {
            let mut buf = [0u8; 10];
            let mut n = 0;
            loop {
                buf[n] = (v & 0x7f) as u8;
                n += 1;
                v >>= 7;
                if v == 0 {
                    break;
                }
            }
            for i in (0..n).rev() {
                let mut b = buf[i];
                if i == 0 {
                    b |= 0x80;
                }
                out.push(b);
            }
        }
        fn push_str(out: &mut Vec<u8>, s: &str) {
            if s.is_empty() {
                push_uint(out, 0);
            } else {
                push_uint(out, (s.len() + 1) as u64);
                out.extend_from_slice(s.as_bytes());
            }
        }
        #[allow(clippy::too_many_arguments)]
        fn push_proto(
            out: &mut Vec<u8>,
            src: &str,
            code: &[u32],
            consts: &[LuaConst],
            num_params: u8,
            children: &[TestProto<'_>],
            locals: &[(&str, u32, u32)],
            upval_names: &[&str],
        ) {
            push_str(out, src);
            push_uint(out, 1); // linedefined
            push_uint(out, 10); // lastlinedefined
            out.push(num_params);
            out.push(0); // is_vararg
            out.push(8); // maxstacksize
            push_uint(out, code.len() as u64);
            for &w in code {
                out.extend_from_slice(&w.to_le_bytes());
            }
            push_uint(out, consts.len() as u64);
            for c in consts {
                match c {
                    LuaConst::Nil => out.push(0x00),
                    LuaConst::Bool(false) => out.push(0x01),
                    LuaConst::Bool(true) => out.push(0x11),
                    LuaConst::Int(i) => {
                        out.push(0x03);
                        out.extend_from_slice(&i.to_le_bytes());
                    }
                    LuaConst::Float(f) => {
                        out.push(0x13);
                        out.extend_from_slice(&f.to_le_bytes());
                    }
                    LuaConst::Str(s) => {
                        out.push(0x04);
                        push_str(out, s);
                    }
                }
            }
            push_uint(out, upval_names.len() as u64);
            for i in 0..upval_names.len() {
                out.push(1);
                out.push(i as u8);
                out.push(0);
            }
            push_uint(out, children.len() as u64);
            for &(cc, ck, np, clocs) in children {
                let locs: Vec<(&str, u32, u32)> =
                    clocs.iter().map(|&n| (n, 0, cc.len() as u32)).collect();
                push_proto(out, "", cc, ck, np, &[], &locs, &["_ENV"]);
            }
            push_uint(out, 0); // lineinfo
            push_uint(out, 0); // abslineinfo
            push_uint(out, locals.len() as u64);
            for &(name, spc, epc) in locals {
                push_str(out, name);
                push_uint(out, spc as u64);
                push_uint(out, epc as u64);
            }
            push_uint(out, upval_names.len() as u64);
            for &uv in upval_names {
                push_str(out, uv);
            }
        }

        push_proto(&mut out, "@demo.lua", code, consts, 0, protos, locals, &["_ENV"]);
        out
    }

    fn enc54_abc(op: u32, a: u32, b: u32, c: u32, k: bool) -> u32 {
        (op & 0x7f) | ((a & 0xff) << 7) | (u32::from(k) << 15) | ((b & 0xff) << 16) | ((c & 0xff) << 24)
    }

    fn enc54_abx(op: u32, a: u32, bx: u32) -> u32 {
        (op & 0x7f) | ((a & 0xff) << 7) | ((bx & 0x1ffff) << 15)
    }

    #[test]
    fn parse_disasm_and_decompile_lua54() {
        // Child function: `function add(a, b) return a + b end`
        //   0: ADD 2 0 1       (R2 = R0 + R1)
        //   1: RETURN1 2       (return R2)
        let add_code = [
            enc54_abc(34, 2, 0, 1, false), // OP_ADD
            enc54_abc(72, 2, 0, 0, false), // OP_RETURN1
        ];
        // Main chunk:
        //   0: CLOSURE 0 0          (R0 = closure(proto[0]))
        //   1: SETTABUP 0 0 0       (_ENV["add"] = R0)
        //   2: GETTABUP 0 0 1       (R0 = _ENV["print"])
        //   3: GETTABUP 1 0 0       (R1 = _ENV["add"])
        //   4: LOADI 2 10           (R2 = 10)
        //   5: LOADI 3 32           (R3 = 32)
        //   6: CALL 1 3 2           (R1 = R1(R2, R3))
        //   7: CALL 0 2 1           (R0(R1))
        //   8: RETURN0
        let main_code = [
            enc54_abx(79, 0, 0),            // OP_CLOSURE
            enc54_abc(15, 0, 0, 0, false),  // OP_SETTABUP
            enc54_abc(11, 0, 0, 1, false),  // OP_GETTABUP
            enc54_abc(11, 1, 0, 0, false),  // OP_GETTABUP
            enc54_abx(1, 2, 10 + 65535),    // OP_LOADI
            enc54_abx(1, 3, 32 + 65535),    // OP_LOADI
            enc54_abc(68, 1, 3, 2, false),  // OP_CALL
            enc54_abc(68, 0, 2, 1, false),  // OP_CALL
            enc54_abc(71, 0, 0, 0, false),  // OP_RETURN0
        ];
        let consts = [LuaConst::Str("add".into()), LuaConst::Str("print".into())];
        let data = make_lua54_chunk(
            &main_code,
            &consts,
            &[(&add_code, &[], 2, &["a", "b"])],
            &[],
        );
        assert!(is_luac_file(&data));
        let chunk = parse(&data).expect("parse Lua 5.4 chunk");
        assert_eq!(chunk.version, LuaVersion::V54);
        assert_eq!(chunk.main.protos.len(), 1);
        assert_eq!(chunk.main.protos[0].name, "add");

        let dis = bytecode::disassemble_chunk(&chunk);
        assert!(dis.contains("CLOSURE"), "{dis}");
        assert!(dis.contains("SETTABUP"), "{dis}");
        assert!(dis.contains("\"add\""), "{dis}");

        let dec = decompile::decompile_chunk(&chunk);
        assert!(dec.contains("function add(a, b)"), "{dec}");
        assert!(dec.contains("return a + b"), "{dec}");
        assert!(
            dec.contains("print(add(10, 32))")
                || (dec.contains("add(10, 32)") && dec.contains("print(")),
            "{dec}"
        );
    }

    #[test]
    fn parse_and_decompile_lua51_loop_and_if() {
        // Build a Lua 5.1 little-endian 64-bit chunk with a numeric `for` loop and `if`:
        //   0: LOADK 0 0        (R0 = 1)
        //   1: LOADK 1 1        (R1 = 10)
        //   2: LOADK 2 0        (R2 = 1)
        //   3: FORPREP 0 2      (jump to 6)
        //   4: GETGLOBAL 4 2    (R4 = print)
        //   5: CALL 4 2 1       (print(R5) -> wait: pass i in R5 via MOVE? let's MOVE 5 3; CALL 4 2 1)
        fn enc51_abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
            (op & 0x3f) | ((a & 0xff) << 6) | ((c & 0x1ff) << 14) | ((b & 0x1ff) << 23)
        }
        fn enc51_abx(op: u32, a: u32, bx: u32) -> u32 {
            (op & 0x3f) | ((a & 0xff) << 6) | ((bx & 0x3ffff) << 14)
        }
        fn enc51_asbx(op: u32, a: u32, sbx: i32) -> u32 {
            enc51_abx(op, a, (sbx + 131_071) as u32)
        }
        let code = [
            enc51_abx(1, 0, 0),       // 0: LOADK R0, 1.0
            enc51_abx(1, 1, 1),       // 1: LOADK R1, 10.0
            enc51_abx(1, 2, 0),       // 2: LOADK R2, 1.0
            enc51_asbx(32, 0, 3),     // 3: FORPREP R0, to 7
            enc51_abx(5, 4, 2),       // 4: GETGLOBAL R4, "print"
            enc51_abc(0, 5, 3, 0),    // 5: MOVE R5, R3 (loop var i)
            enc51_abc(28, 4, 2, 1),   // 6: CALL R4, 1 arg, 0 ret
            enc51_asbx(31, 0, -4),    // 7: FORLOOP R0, to 4
            enc51_abc(30, 0, 1, 0),   // 8: RETURN 0
        ];
        let mut out = Vec::new();
        out.extend_from_slice(LUAC_SIGNATURE);
        out.push(0x51); // Lua 5.1
        out.push(0x00); // format
        out.push(1);    // LE
        out.push(4);    // int_size
        out.push(8);    // size_t_size
        out.push(4);    // instr_size
        out.push(8);    // lua_Number size
        out.push(0);    // integral flag = float
        // source string ("@loop.lua\0")
        let src = b"@loop.lua\0";
        out.extend_from_slice(&(src.len() as u64).to_le_bytes());
        out.extend_from_slice(src);
        out.extend_from_slice(&0i32.to_le_bytes()); // linedefined
        out.extend_from_slice(&0i32.to_le_bytes()); // lastlinedefined
        out.push(0); // nups
        out.push(0); // numparams
        out.push(2); // is_vararg
        out.push(8); // maxstacksize
        out.extend_from_slice(&(code.len() as i32).to_le_bytes());
        for w in code {
            out.extend_from_slice(&w.to_le_bytes());
        }
        // 3 constants: 1.0, 10.0, "print"
        out.extend_from_slice(&3i32.to_le_bytes());
        out.push(3);
        out.extend_from_slice(&1.0f64.to_le_bytes());
        out.push(3);
        out.extend_from_slice(&10.0f64.to_le_bytes());
        out.push(4);
        let ps = b"print\0";
        out.extend_from_slice(&(ps.len() as u64).to_le_bytes());
        out.extend_from_slice(ps);
        // 0 protos, 0 lineinfo, 0 locvars, 0 upvalues
        for _ in 0..4 {
            out.extend_from_slice(&0i32.to_le_bytes());
        }

        let chunk = parse(&out).expect("parse Lua 5.1 chunk");
        assert_eq!(chunk.version, LuaVersion::V51);
        let dec = decompile::decompile_chunk(&chunk);
        assert!(dec.contains("for i3 = 1, 10 do"), "{dec}");
        assert!(dec.contains("print(i3)"), "{dec}");
    }
}
