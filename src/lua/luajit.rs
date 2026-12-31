//! LuaJIT 2.0 / 2.1 (`\x1bLJ`) binary bytecode parser, disassembler, call
//! extractor, and structured Lua decompiler.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use super::bytecode::LuaCallSite;
use super::{LocalVar, LuaChunk, LuaConst, LuaProto, LuaVersion, UpvalueDesc, is_lua_ident, lua_bytes};

/// LuaJIT 2.x binary chunk magic (`\x1bLJ`).
pub const LUAJIT_MAGIC: &[u8; 3] = b"\x1bLJ";

const BCDUMP_F_BE: u8 = 0x01;
const BCDUMP_F_STRIP: u8 = 0x02;
const BCDUMP_F_FR2: u8 = 0x08;

const PROTO_VARARG: u8 = 0x02;

const KGC_CHILD: u32 = 0;
const KGC_TAB: u32 = 1;
const KGC_I64: u32 = 2;
const KGC_U64: u32 = 3;
const KGC_COMPLEX: u32 = 4;
const KGC_STR: u32 = 5;

const KTAB_NIL: u32 = 0;
const KTAB_FALSE: u32 = 1;
const KTAB_TRUE: u32 = 2;
const KTAB_INT: u32 = 3;
const KTAB_NUM: u32 = 4;
const KTAB_STR: u32 = 5;

const BCBIAS_J: i32 = 0x8000;

/// Quick magic check for a LuaJIT 2.0 / 2.1 binary bytecode dump.
pub fn is_luajit_chunk(data: &[u8]) -> bool {
    data.len() >= 5 && &data[0..3] == LUAJIT_MAGIC && matches!(data[3], 1 | 2)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    be: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, be: false }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("unexpected EOF in LuaJIT chunk")?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("LuaJIT offset overflow")?;
        if end > self.data.len() {
            return Err("unexpected EOF in LuaJIT chunk".into());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.bytes(2)?;
        Ok(if self.be {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        })
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.bytes(4)?;
        Ok(if self.be {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        })
    }

    fn uleb128(&mut self) -> Result<u32, String> {
        let mut v = self.u8()? as u32;
        if v >= 0x80 {
            v &= 0x7f;
            let mut sh = 0u32;
            loop {
                sh += 7;
                if sh >= 35 {
                    return Err("LuaJIT ULEB128 overflow".into());
                }
                let b = self.u8()? as u32;
                v |= (b & 0x7f).wrapping_shl(sh);
                if b < 0x80 {
                    break;
                }
            }
        }
        Ok(v)
    }

    /// LuaJIT's 33-bit ULEB128 used for numeric constants (`is_num` in bit 0).
    fn uleb128_33(&mut self) -> Result<(u32, bool), String> {
        let first = self.u8()?;
        let is_num = (first & 1) != 0;
        let mut v = (first >> 1) as u32;
        if v >= 0x40 {
            v &= 0x3f;
            let mut sh = 6u32;
            loop {
                if sh >= 35 {
                    return Err("LuaJIT ULEB128_33 overflow".into());
                }
                let b = self.u8()? as u32;
                v |= (b & 0x7f).wrapping_shl(sh);
                if b < 0x80 {
                    break;
                }
                sh += 7;
            }
        }
        Ok((v, is_num))
    }

    fn cstr(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos] != 0 {
            self.pos += 1;
        }
        let s = lua_bytes(&self.data[start..self.pos]);
        if self.pos < self.data.len() {
            self.pos += 1;
        }
        Ok(s)
    }
}

fn read_ktab_val(r: &mut Reader<'_>) -> Result<LuaConst, String> {
    let tp = r.uleb128()?;
    match tp {
        KTAB_NIL => Ok(LuaConst::Nil),
        KTAB_FALSE => Ok(LuaConst::Bool(false)),
        KTAB_TRUE => Ok(LuaConst::Bool(true)),
        KTAB_INT => Ok(LuaConst::Int(r.uleb128()? as i32 as i64)),
        KTAB_NUM => {
            let lo = r.uleb128()?;
            let hi = r.uleb128()?;
            let bits = (u64::from(hi) << 32) | u64::from(lo);
            Ok(LuaConst::Float(f64::from_bits(bits)))
        }
        t if t >= KTAB_STR => {
            let len = (t - KTAB_STR) as usize;
            let b = r.bytes(len)?;
            Ok(LuaConst::Str(lua_bytes(b)))
        }
        _ => Ok(LuaConst::Nil),
    }
}

/// Parse a LuaJIT 2.0 / 2.1 binary bytecode dump into Kire's `LuaChunk`.
pub fn parse(data: &[u8]) -> Result<LuaChunk, String> {
    if !is_luajit_chunk(data) {
        return Err("not a LuaJIT 2.x bytecode chunk".into());
    }
    let mut r = Reader::new(data);
    r.pos = 3;
    let ver_byte = r.u8()?;
    let version = match ver_byte {
        1 => LuaVersion::LJ20,
        2 => LuaVersion::LJ21,
        v => return Err(format!("unsupported LuaJIT bytecode version {v}")),
    };
    let flags = r.u8()?;
    r.be = (flags & BCDUMP_F_BE) != 0;
    let stripped = (flags & BCDUMP_F_STRIP) != 0;
    let fr2 = (flags & BCDUMP_F_FR2) != 0;

    let chunk_name = if !stripped {
        let len = r.uleb128()? as usize;
        lua_bytes(r.bytes(len)?)
    } else {
        String::new()
    };

    let mut stack: Vec<LuaProto> = Vec::new();
    let mut proto_counter = 0usize;

    loop {
        let ptlen = r.uleb128()? as usize;
        if ptlen == 0 {
            break;
        }
        let pt_start = r.pos;
        let pt_end = pt_start.checked_add(ptlen).ok_or("LuaJIT prototype length overflow")?;
        if pt_end > data.len() {
            return Err("truncated LuaJIT prototype".into());
        }

        let pflags = r.u8()?;
        let num_params = r.u8()?;
        let framesize = r.u8()?;
        let sizeuv = r.u8()? as usize;
        let sizekgc = r.uleb128()? as usize;
        let sizekn = r.uleb128()? as usize;
        let sizebc = r.uleb128()? as usize;

        let (sizedbg, firstline, numline) = if !stripped {
            let sdbg = r.uleb128()? as usize;
            if sdbg > 0 {
                let fl = r.uleb128()?;
                let nl = r.uleb128()?;
                (sdbg, fl, nl)
            } else {
                (0, 0, 0)
            }
        } else {
            (0, 0, 0)
        };

        let code_offset = r.pos as u64;
        let mut code = Vec::with_capacity(sizebc.min(4096));
        for _ in 0..sizebc {
            code.push(r.u32()?);
        }

        let mut upvalues = Vec::with_capacity(sizeuv);
        for _ in 0..sizeuv {
            let v = r.u16()?;
            let instack = (v & 0x8000) != 0;
            let idx = (v & 0x00ff) as u8;
            upvalues.push(UpvalueDesc {
                instack,
                idx,
                kind: if (v & 0x4000) != 0 { 1 } else { 0 },
                name: None,
            });
        }

        // GC constants are serialized from highest index down to 0, so we reverse
        // them to match LuaJIT's `KGC[d]` indexing (`sizekgc - 1 - d` -> `constants[d]`).
        let mut kgc_rev: Vec<LuaConst> = Vec::with_capacity(sizekgc.min(4096));
        let mut children: Vec<LuaProto> = Vec::new();
        for _ in 0..sizekgc {
            let tp = r.uleb128()?;
            match tp {
                KGC_CHILD => {
                    let child = stack.pop().ok_or("LuaJIT KGC_CHILD stack underflow")?;
                    let cidx = children.len();
                    children.push(child);
                    kgc_rev.push(LuaConst::Int(cidx as i64));
                }
                KGC_TAB => {
                    let narray = r.uleb128()? as usize;
                    let nhash = r.uleb128()? as usize;
                    let mut elems = Vec::new();
                    for ai in 0..narray {
                        let v = read_ktab_val(&mut r)?;
                        if ai > 0 && v != LuaConst::Nil {
                            elems.push(v.format_lua());
                        }
                    }
                    for _ in 0..nhash {
                        let k = read_ktab_val(&mut r)?;
                        let v = read_ktab_val(&mut r)?;
                        if let LuaConst::Str(ref s) = k
                            && is_lua_ident(s)
                        {
                            elems.push(format!("{s} = {}", v.format_lua()));
                        } else {
                            elems.push(format!("[{}] = {}", k.format_lua(), v.format_lua()));
                        }
                    }
                    // Store template table literal text inside `LuaConst::Str` tagged with NUL?
                    // Better: store formatted table directly as `LuaConst::Str`? Wait: `collect_strings`
                    // scans `LuaConst::Str`, so store it in `lj_tables`? Even simpler: keep a clean
                    // `lj_num_consts` + store template table as `LuaConst::Nil` or formatted.
                    // We'll format template tables cleanly via `LuaConst::Str` only if needed, or
                    // keep `lj_tables` on `LuaProto`.
                    let tbl_src = if elems.is_empty() {
                        "{}".to_string()
                    } else {
                        format!("{{ {} }}", elems.join(", "))
                    };
                    kgc_rev.push(LuaConst::Str(format!("\x00TABLE:{tbl_src}")));
                }
                KGC_I64 | KGC_U64 => {
                    let lo = r.uleb128()?;
                    let hi = r.uleb128()?;
                    let v = ((u64::from(hi) << 32) | u64::from(lo)) as i64;
                    kgc_rev.push(LuaConst::Int(v));
                }
                KGC_COMPLEX => {
                    let lo = r.uleb128()?;
                    let hi = r.uleb128()?;
                    let _ilo = r.uleb128()?;
                    let _ihi = r.uleb128()?;
                    let bits = (u64::from(hi) << 32) | u64::from(lo);
                    kgc_rev.push(LuaConst::Float(f64::from_bits(bits)));
                }
                t if t >= KGC_STR => {
                    let len = (t - KGC_STR) as usize;
                    let b = r.bytes(len)?;
                    kgc_rev.push(LuaConst::Str(lua_bytes(b)));
                }
                _ => kgc_rev.push(LuaConst::Nil),
            }
        }
        kgc_rev.reverse();

        let mut lj_num_consts = Vec::with_capacity(sizekn.min(4096));
        for _ in 0..sizekn {
            let (lo, is_num) = r.uleb128_33()?;
            if is_num {
                let hi = r.uleb128()?;
                let bits = (u64::from(hi) << 32) | u64::from(lo);
                lj_num_consts.push(LuaConst::Float(f64::from_bits(bits)));
            } else {
                lj_num_consts.push(LuaConst::Int(lo as i32 as i64));
            }
        }

        // Parse optional debug info (line info, upvalue names, local var names).
        let mut line_info = Vec::new();
        let mut local_vars = Vec::new();
        if sizedbg > 0 && r.pos < pt_end {
            let dbg_end = (r.pos + sizedbg).min(pt_end);
            // Line info: 1, 2, or 4 bytes per instruction depending on `numline`.
            let line_width = if numline < 256 {
                1
            } else if numline < 65536 {
                2
            } else {
                4
            };
            if r.pos + sizebc * line_width <= dbg_end {
                line_info.reserve(sizebc);
                for _ in 0..sizebc {
                    let delta = match line_width {
                        1 => r.u8().unwrap_or(0) as u32,
                        2 => r.u16().unwrap_or(0) as u32,
                        _ => r.u32().unwrap_or(0),
                    };
                    line_info.push((firstline + delta) as i32);
                }
            }
            // Upvalue names (null-terminated strings).
            for uv in &mut upvalues {
                if r.pos >= dbg_end {
                    break;
                }
                if let Ok(n) = r.cstr()
                    && !n.is_empty()
                {
                    uv.name = Some(n);
                }
            }
            // Local variable names (0 = end, 1..=6 = internal var, >=7 = normal cstr).
            let mut last_pc = 0u32;
            while r.pos < dbg_end {
                let b = match r.u8() {
                    Ok(0) | Err(_) => break,
                    Ok(b) => b,
                };
                let name = if b < 7 {
                    format!("(internal_{b})")
                } else {
                    r.pos -= 1;
                    r.cstr().unwrap_or_default()
                };
                let start_delta = r.uleb128().unwrap_or(0);
                let end_delta = r.uleb128().unwrap_or(0);
                let start_pc = last_pc.saturating_add(start_delta);
                let end_pc = start_pc.saturating_add(end_delta);
                last_pc = start_pc;
                local_vars.push(LocalVar {
                    name,
                    start_pc,
                    end_pc,
                });
            }
        }
        r.pos = pt_end;

        proto_counter += 1;
        let name = if firstline > 0 {
            format!("func_L{firstline}")
        } else {
            format!("func_{proto_counter}")
        };
        stack.push(LuaProto {
            name,
            source: chunk_name.clone(),
            line_defined: firstline,
            last_line_defined: firstline + numline,
            num_params,
            is_vararg: (pflags & PROTO_VARARG) != 0,
            needs_arg: false,
            is_fr2: fr2,
            max_stack_size: framesize,
            code_offset,
            code,
            constants: kgc_rev,
            lj_num_consts,
            upvalues,
            protos: children,
            line_info,
            local_vars,
        });
    }

    let mut main = stack.pop().ok_or("empty LuaJIT bytecode chunk")?;
    main.name = "<main>".into();

    Ok(LuaChunk {
        version,
        little_endian: !r.be,
        int_size: 4,
        size_t_size: 8,
        instr_size: 4,
        lua_int_size: 4,
        lua_num_size: 8,
        main,
    })
}

// ---------------------------------------------------------------------------
// LuaJIT 2.0 / 2.1 Instruction Decoder & Disassembler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct LjInsn {
    pc: usize,
    op: u8,
    a: u8,
    b: u8,
    c: u8,
    d: u16,
}

fn decode_lj(pc: usize, raw: u32) -> LjInsn {
    LjInsn {
        pc,
        op: (raw & 0xff) as u8,
        a: ((raw >> 8) & 0xff) as u8,
        c: ((raw >> 16) & 0xff) as u8,
        b: ((raw >> 24) & 0xff) as u8,
        d: ((raw >> 16) & 0xffff) as u16,
    }
}

fn lj_op_name(op: u8, is_21: bool) -> &'static str {
    // LuaJIT 2.0 and 2.1 share 0x00..=0x3f; 2.1 adds ISNEXT (0x44) shifting 0x44+ by 1.
    match op {
        0x00 => "ISLT",
        0x01 => "ISGE",
        0x02 => "ISLE",
        0x03 => "ISGT",
        0x04 => "ISEQV",
        0x05 => "ISNEV",
        0x06 => "ISEQS",
        0x07 => "ISNES",
        0x08 => "ISEQN",
        0x09 => "ISNEN",
        0x0a => "ISEQP",
        0x0b => "ISNEP",
        0x0c => "ISTC",
        0x0d => "ISFC",
        0x0e => "IST",
        0x0f => "ISF",
        0x10 => "ISTYPE",
        0x11 => "ISNUM",
        0x12 => "MOV",
        0x13 => "NOT",
        0x14 => "UNM",
        0x15 => "LEN",
        0x16 => "ADDVN",
        0x17 => "SUBVN",
        0x18 => "MULVN",
        0x19 => "DIVVN",
        0x1a => "MODVN",
        0x1b => "ADDNV",
        0x1c => "SUBNV",
        0x1d => "MULNV",
        0x1e => "DIVNV",
        0x1f => "MODNV",
        0x20 => "ADDVV",
        0x21 => "SUBVV",
        0x22 => "MULVV",
        0x23 => "DIVVV",
        0x24 => "MODVV",
        0x25 => "POW",
        0x26 => "CAT",
        0x27 => "KSTR",
        0x28 => "KCDATA",
        0x29 => "KSHORT",
        0x2a => "KNUM",
        0x2b => "KPRI",
        0x2c => "KNIL",
        0x2d => "UGET",
        0x2e => "USETV",
        0x2f => "USETS",
        0x30 => "USETN",
        0x31 => "USETP",
        0x32 => "UCLO",
        0x33 => "FNEW",
        0x34 => "TNEW",
        0x35 => "TDUP",
        0x36 => "GGET",
        0x37 => "GSET",
        0x38 => "TGETV",
        0x39 => "TGETS",
        0x3a => "TGETB",
        0x3b => "TGETR",
        0x3c => "TSETV",
        0x3d => "TSETS",
        0x3e => "TSETB",
        0x3f => "TSETM",
        0x40 => if is_21 { "TSETR" } else { "CALLM" },
        0x41 => if is_21 { "CALLM" } else { "CALL" },
        0x42 => if is_21 { "CALL" } else { "CALLMT" },
        0x43 => if is_21 { "CALLMT" } else { "CALLT" },
        0x44 => if is_21 { "CALLT" } else { "ITERC" },
        0x45 => if is_21 { "ITERC" } else { "ITERN" },
        0x46 => if is_21 { "ITERN" } else { "VARG" },
        0x47 => if is_21 { "VARG" } else { "ISNEXT" },
        0x48 => if is_21 { "ISNEXT" } else { "RETM" },
        0x49 => if is_21 { "RETM" } else { "RET" },
        0x4a => if is_21 { "RET" } else { "RET0" },
        0x4b => if is_21 { "RET0" } else { "RET1" },
        0x4c => if is_21 { "RET1" } else { "FORI" },
        0x4d => if is_21 { "FORI" } else { "JFORI" },
        0x4e => if is_21 { "JFORI" } else { "FORL" },
        0x4f => if is_21 { "FORL" } else { "IFORL" },
        0x50 => if is_21 { "IFORL" } else { "JFORL" },
        0x51 => if is_21 { "JFORL" } else { "ITERL" },
        0x52 => if is_21 { "ITERL" } else { "IITERL" },
        0x53 => if is_21 { "IITERL" } else { "JITERL" },
        0x54 => if is_21 { "JITERL" } else { "LOOP" },
        0x55 => if is_21 { "LOOP" } else { "ILOOP" },
        0x56 => if is_21 { "ILOOP" } else { "JLOOP" },
        0x57 => if is_21 { "JLOOP" } else { "JMP" },
        0x58 => if is_21 { "JMP" } else { "FUNCF" },
        _ => "OP",
    }
}

fn lj_jump_target(ins: LjInsn) -> usize {
    let delta = ins.d as i32 - BCBIAS_J;
    (ins.pc as i32 + 1 + delta).max(0) as usize
}

fn lj_kgc(proto: &LuaProto, d: u16) -> Option<&LuaConst> {
    proto.constants.get(d as usize)
}

fn lj_knum(proto: &LuaProto, d: u16) -> Option<&LuaConst> {
    proto.lj_num_consts.get(d as usize)
}

fn lj_pri(d: u16) -> &'static str {
    match d {
        0 => "nil",
        1 => "false",
        2 => "true",
        _ => "nil",
    }
}

/// Disassemble a LuaJIT prototype into readable bytecode listing.
pub fn disassemble_proto(proto: &LuaProto, version: LuaVersion) -> String {
    let is_21 = version == LuaVersion::LJ21;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; {} function {} (params={}, slots={}, upvalues={}, insns={})",
        version.label(),
        proto.name,
        proto.num_params,
        proto.max_stack_size,
        proto.upvalues.len(),
        proto.code.len()
    );
    for (pc, &raw) in proto.code.iter().enumerate() {
        let ins = decode_lj(pc, raw);
        let mnem = lj_op_name(ins.op, is_21);
        let va = proto.code_offset + (pc as u64) * 4;
        let line_s = proto
            .line_info
            .get(pc)
            .filter(|&&l| l > 0)
            .map(|l| format!("L{l:<4}"))
            .unwrap_or_else(|| "     ".into());
        let hint = match mnem {
            "KSTR" | "GGET" | "GSET" | "ISEQS" | "ISNES" | "USETS" => lj_kgc(proto, ins.d)
                .map(|c| format!(" ; {}", c.format_lua()))
                .unwrap_or_default(),
            "TGETS" | "TSETS" => lj_kgc(proto, ins.c as u16)
                .map(|c| format!(" ; {}", c.format_lua()))
                .unwrap_or_default(),
            "KNUM" | "ISEQN" | "ISNEN" | "USETN" => lj_knum(proto, ins.d)
                .map(|c| format!(" ; {}", c.format_lua()))
                .unwrap_or_default(),
            "KSHORT" => format!(" ; {}", ins.d as i16),
            "KPRI" | "ISEQP" | "ISNEP" | "USETP" => format!(" ; {}", lj_pri(ins.d)),
            "JMP" | "UCLO" | "FORI" | "JFORI" | "FORL" | "IFORL" | "JFORL" | "ITERL"
            | "IITERL" | "JITERL" | "LOOP" | "ILOOP" | "JLOOP" | "ISNEXT" => {
                format!(" ; -> [{:04}]", lj_jump_target(ins))
            }
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "  {va:08x} [{pc:04}] {line_s} {mnem:<8} {:3} {:3} {:3} (D={}){hint}",
            ins.a, ins.b, ins.c, ins.d
        );
    }
    out
}

/// Extract global call sites from a LuaJIT prototype (for Kire's call graph).
pub fn proto_calls(proto: &LuaProto, version: LuaVersion) -> Vec<LuaCallSite> {
    let is_21 = version == LuaVersion::LJ21;
    let mut out = Vec::new();
    let mut reg_global: HashMap<u8, String> = HashMap::new();
    for (pc, &raw) in proto.code.iter().enumerate() {
        let ins = decode_lj(pc, raw);
        let mnem = lj_op_name(ins.op, is_21);
        match mnem {
            "GGET" => {
                if let Some(LuaConst::Str(s)) = lj_kgc(proto, ins.d) {
                    reg_global.insert(ins.a, s.clone());
                }
            }
            "TGETS" => {
                if let Some(base) = reg_global.get(&ins.b).cloned()
                    && let Some(LuaConst::Str(k)) = lj_kgc(proto, ins.c as u16)
                {
                    reg_global.insert(ins.a, format!("{base}.{k}"));
                }
            }
            "CALL" | "CALLT" | "CALLM" | "CALLMT" => {
                if let Some(name) = reg_global.get(&ins.a) {
                    out.push(LuaCallSite {
                        site: proto.code_offset + (pc as u64) * 4,
                        target: None,
                        import_name: Some(name.clone()),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------
// LuaJIT 2.0 / 2.1 Decompiler
// ---------------------------------------------------------------------------

fn lj_reg_name(proto: &LuaProto, r: u8, parent_uvs: &[String]) -> String {
    let mut base = if (r as usize) < proto.num_params as usize {
        if let Some(lv) = proto.local_vars.get(r as usize)
            && lv.start_pc == 0
            && !lv.name.starts_with('(')
        {
            lv.name.clone()
        } else {
            format!("a{r}")
        }
    } else {
        format!("v{r}")
    };
    if parent_uvs.contains(&base) {
        let mut k = 2u32;
        while parent_uvs.contains(&format!("{base}_{k}")) {
            k += 1;
        }
        base = format!("{base}_{k}");
    }
    base
}

fn lj_format_idx(tbl: &str, key: &LuaConst) -> String {
    if let LuaConst::Str(s) = key
        && is_lua_ident(s)
    {
        return format!("{tbl}.{s}");
    }
    format!("{tbl}[{}]", key.format_lua())
}

/// Decompile a LuaJIT 2.0 / 2.1 prototype into structured Lua lines.
pub fn decompile_proto_lines(proto: &LuaProto, version: LuaVersion, indent: &str) -> Vec<String> {
    decompile_proto_lines_with_uvs(proto, version, indent, &[])
}

fn decompile_proto_lines_with_uvs(
    proto: &LuaProto,
    version: LuaVersion,
    indent: &str,
    parent_uvs: &[String],
) -> Vec<String> {
    let is_21 = version == LuaVersion::LJ21;
    let insns: Vec<LjInsn> = proto
        .code
        .iter()
        .enumerate()
        .map(|(pc, &raw)| decode_lj(pc, raw))
        .collect();
    if insns.is_empty() {
        return Vec::new();
    }

    // Collect jump targets so we know where labels are needed.
    let mut jump_targets: HashSet<usize> = HashSet::new();
    for &ins in &insns {
        let m = lj_op_name(ins.op, is_21);
        if matches!(
            m,
            "JMP" | "UCLO" | "ISNEXT" | "FORI" | "JFORI" | "FORL" | "IFORL" | "JFORL" | "ITERL" | "IITERL" | "JITERL"
        ) {
            jump_targets.insert(lj_jump_target(ins));
        }
    }

    let mut regs: HashMap<u8, String> = HashMap::new();
    let mut declared: HashSet<String> = HashSet::new();
    for p in 0..proto.num_params {
        let name = lj_reg_name(proto, p, parent_uvs);
        declared.insert(name.clone());
        regs.insert(p, name);
    }

    let mut out = Vec::new();
    let mut pc = 0usize;
    let mut emitted_gotos: HashSet<usize> = HashSet::new();
    let mut for_idx_stack: Vec<Option<String>> = Vec::new();
    let mut pending_uclo_ends: Vec<(usize, Vec<u8>, Vec<String>)> = Vec::new();

    // Detect loop-scoped `UCLO` blocks: when a loop body `loop_start..uclo_pc`
    // (closed by a loop-latch `UCLO A` immediately at/before the backward loop
    // jump targeting `loop_start`) creates closures capturing registers `>= A`
    // that are mutated in the loop body, wrap the entire loop body in
    // `do local vR = vR ... end` so every iteration gets its own upvalue cell(s).
    let mut loop_uclo_starts: HashMap<usize, (usize, Vec<u8>)> = HashMap::new();
    for (uclo_pc, uins) in insns.iter().enumerate() {
        if lj_op_name(uins.op, is_21) != "UCLO" {
            continue;
        }
        // Only match a loop-latch `UCLO`: either `uclo_pc` itself jumps back to
        // `loop_start`, or the immediately following loop latch (`uclo_pc + 1`,
        // or `uclo_pc + 2` after `ITERC`/`ITERN`) jumps back to `loop_start`.
        let uclo_tgt = lj_jump_target(*uins);
        let loop_start: Option<usize> = if uclo_tgt < uclo_pc {
            Some(uclo_tgt)
        } else {
            let latch_pc = if uclo_pc + 1 < insns.len()
                && matches!(lj_op_name(insns[uclo_pc + 1].op, is_21), "ITERC" | "ITERN")
            {
                uclo_pc + 2
            } else {
                uclo_pc + 1
            };
            insns.get(latch_pc).and_then(|bi| {
                if matches!(
                    lj_op_name(bi.op, is_21),
                    "JMP" | "UCLO" | "FORL" | "IFORL" | "JFORL" | "ITERL" | "IITERL" | "JITERL" | "LOOP" | "ILOOP" | "JLOOP"
                ) {
                    let tgt = lj_jump_target(*bi);
                    (tgt < uclo_pc).then_some(tgt)
                } else {
                    None
                }
            })
        };
        let Some(ls) = loop_start else {
            continue;
        };
        // Collect registers `>= uins.a` captured by any `FNEW` inside `ls..uclo_pc`.
        let mut cap_regs: Vec<u8> = Vec::new();
        let mut any_mut_in_body = false;
        for (fpc, fi) in insns.iter().enumerate().take(uclo_pc).skip(ls) {
            if lj_op_name(fi.op, is_21) == "FNEW"
                && let Some(LuaConst::Int(cidx)) = lj_kgc(proto, fi.d)
                && let Some(child) = proto.protos.get(*cidx as usize)
            {
                for u in &child.upvalues {
                    if u.instack && u.idx != fi.a && u.idx >= uins.a {
                        if !cap_regs.contains(&u.idx) {
                            cap_regs.push(u.idx);
                        }
                        if insns[fpc + 1..uclo_pc].iter().any(|pi| {
                            let m = lj_op_name(pi.op, is_21);
                            !matches!(
                                m,
                                "JMP" | "UCLO" | "TSETV" | "TSETS" | "TSETB" | "TSETM" | "TSETR" | "GSET"
                                    | "USETV" | "USETS" | "USETN" | "USETP"
                                    | "RET" | "RET0" | "RET1" | "RETM"
                                    | "ISLT" | "ISGE" | "ISLE" | "ISGT" | "ISEQV" | "ISNEV"
                                    | "ISEQS" | "ISNES" | "ISEQN" | "ISNEN" | "ISEQP" | "ISNEP"
                                    | "IST" | "ISF" | "LOOP" | "ILOOP" | "JLOOP"
                            ) && pi.a == u.idx
                        }) {
                            any_mut_in_body = true;
                        }
                    }
                }
            }
        }
        if cap_regs.is_empty() || !any_mut_in_body {
            continue;
        }
        // Check balanced `FORI`/`FORL` and no external jump strictly into `ls+1..uclo_pc`.
        let mut for_depth = 0i32;
        let mut for_ok = true;
        for pi in &insns[ls..uclo_pc] {
            match lj_op_name(pi.op, is_21) {
                "FORI" | "JFORI" => for_depth += 1,
                "FORL" | "IFORL" | "JFORL" => {
                    for_depth -= 1;
                    if for_depth < 0 {
                        for_ok = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        let has_ext = insns.iter().enumerate().any(|(q, qi)| {
            (q < ls || q >= uclo_pc)
                && matches!(
                    lj_op_name(qi.op, is_21),
                    "JMP" | "UCLO" | "ISNEXT" | "FORI" | "JFORI" | "FORL" | "IFORL" | "JFORL" | "ITERL" | "IITERL" | "JITERL"
                )
                && {
                    let t = lj_jump_target(*qi);
                    t > ls && t < uclo_pc
                }
        });
        if for_ok && for_depth == 0 && !has_ext {
            cap_regs.sort_unstable();
            loop_uclo_starts.entry(ls).or_insert((uclo_pc, cap_regs));
        }
    }

    let read_r = |regs: &HashMap<u8, String>, r: u8| -> String {
        regs.get(&r).cloned().unwrap_or_else(|| lj_reg_name(proto, r, parent_uvs))
    };

    let set_r = |regs: &mut HashMap<u8, String>, declared: &mut HashSet<String>, out: &mut Vec<String>, r: u8, expr: String| {
        let name = lj_reg_name(proto, r, parent_uvs);
        let kw = if declared.insert(name.clone()) { "local " } else { "" };
        out.push(format!("{indent}{kw}{name} = {expr}"));
        regs.insert(r, name);
    };

    while pc < insns.len() {
        while pending_uclo_ends.last().is_some_and(|(epc, _, _)| *epc == pc) {
            if let Some((_, _, added_decl)) = pending_uclo_ends.pop() {
                for name in added_decl {
                    declared.remove(&name);
                }
            }
            out.push(format!("{indent}end"));
        }
        if let Some((uclo_pc, cap_regs)) = loop_uclo_starts.get(&pc)
            && pending_uclo_ends.last().is_none_or(|(outer, _, _)| *uclo_pc <= *outer)
        {
            // Pre-declare non-captured registers assigned inside `pc..*uclo_pc` before `::L_{pc}::`.
            let mut skip_for_idx: HashSet<u8> = HashSet::new();
            for pi in &insns[pc..*uclo_pc] {
                let m = lj_op_name(pi.op, is_21);
                if matches!(m, "FORI" | "JFORI") {
                    skip_for_idx.insert(pi.a.saturating_add(3));
                    continue;
                }
                let mut cand_regs: Vec<u8> = Vec::new();
                if matches!(m, "CALL" | "CALLM" | "VARG" | "ITERC" | "ITERN") {
                    let nres = pi.b.saturating_sub(1);
                    for k in 0..nres {
                        cand_regs.push(pi.a.saturating_add(k));
                    }
                } else if !matches!(
                    m,
                    "JMP" | "UCLO" | "ISNEXT" | "TSETV" | "TSETS" | "TSETB" | "TSETM" | "TSETR" | "GSET"
                        | "USETV" | "USETS" | "USETN" | "USETP"
                        | "RET" | "RET0" | "RET1" | "RETM"
                        | "ISLT" | "ISGE" | "ISLE" | "ISGT" | "ISEQV" | "ISNEV"
                        | "ISEQS" | "ISNES" | "ISEQN" | "ISNEN" | "ISEQP" | "ISNEP"
                        | "IST" | "ISF" | "LOOP" | "ILOOP" | "JLOOP" | "FORL" | "IFORL" | "JFORL"
                        | "ITERL" | "IITERL" | "JITERL" | "CALLT" | "CALLMT"
                ) {
                    cand_regs.push(pi.a);
                }
                for cr in cand_regs {
                    if !cap_regs.contains(&cr) && !skip_for_idx.contains(&cr) {
                        let cn = lj_reg_name(proto, cr, parent_uvs);
                        if declared.insert(cn.clone()) {
                            out.push(format!("{indent}local {cn}"));
                        }
                    }
                }
            }
            if jump_targets.contains(&pc) {
                out.push(format!("{indent}::L_{pc}::"));
            }
            out.push(format!("{indent}do"));
            let mut added_decl: Vec<String> = Vec::new();
            for &cr in cap_regs {
                let cn = lj_reg_name(proto, cr, parent_uvs);
                if declared.contains(&cn) {
                    out.push(format!("{indent}    local {cn} = {cn}"));
                } else {
                    declared.insert(cn.clone());
                    added_decl.push(cn.clone());
                    out.push(format!("{indent}    local {cn}"));
                }
            }
            pending_uclo_ends.push((*uclo_pc, cap_regs.clone(), added_decl));
        } else if jump_targets.contains(&pc) {
            out.push(format!("{indent}::L_{pc}::"));
        }
        let ins = insns[pc];
        let mnem = lj_op_name(ins.op, is_21);

        // Comparison ops in LuaJIT are followed by `JMP` taken when the condition is TRUE.
        if matches!(
            mnem,
            "ISLT" | "ISGE" | "ISLE" | "ISGT" | "ISEQV" | "ISNEV" | "ISEQS" | "ISNES"
                | "ISEQN" | "ISNEN" | "ISEQP" | "ISNEP" | "IST" | "ISF" | "ISTC" | "ISFC"
        ) {
            let a = read_r(&regs, ins.a);
            let cond = match mnem {
                "ISLT" => format!("{a} < {}", read_r(&regs, ins.d as u8)),
                "ISGE" => format!("not ({a} < {})", read_r(&regs, ins.d as u8)),
                "ISLE" => format!("{a} <= {}", read_r(&regs, ins.d as u8)),
                "ISGT" => format!("not ({a} <= {})", read_r(&regs, ins.d as u8)),
                "ISEQV" => format!("{a} == {}", read_r(&regs, ins.d as u8)),
                "ISNEV" => format!("{a} ~= {}", read_r(&regs, ins.d as u8)),
                "ISEQS" => format!("{a} == {}", lj_kgc(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "nil".into())),
                "ISNES" => format!("{a} ~= {}", lj_kgc(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "nil".into())),
                "ISEQN" => format!("{a} == {}", lj_knum(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "0".into())),
                "ISNEN" => format!("{a} ~= {}", lj_knum(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "0".into())),
                "ISEQP" => format!("{a} == {}", lj_pri(ins.d)),
                "ISNEP" => format!("{a} ~= {}", lj_pri(ins.d)),
                "IST" | "ISTC" => read_r(&regs, ins.d as u8),
                "ISF" | "ISFC" => format!("not {}", read_r(&regs, ins.d as u8)),
                _ => "true".into(),
            };
            if let Some(&jmp) = insns.get(pc + 1)
                && lj_op_name(jmp.op, is_21) == "JMP"
            {
                let tgt = lj_jump_target(jmp);
                emitted_gotos.insert(tgt);
                if mnem == "ISTC" || mnem == "ISFC" {
                    let dst_name = lj_reg_name(proto, ins.a, parent_uvs);
                    if declared.insert(dst_name.clone()) {
                        out.push(format!("{indent}local {dst_name}"));
                    }
                    regs.insert(ins.a, dst_name.clone());
                    let src_expr = read_r(&regs, ins.d as u8);
                    out.push(format!("{indent}if {cond} then {dst_name} = {src_expr}; goto L_{tgt} end"));
                } else {
                    out.push(format!("{indent}if {cond} then goto L_{tgt} end"));
                }
                pc += 2;
                continue;
            }
            pc += 1;
            continue;
        }

        match mnem {
            "MOV" => {
                let v = read_r(&regs, ins.d as u8);
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "NOT" => {
                let v = format!("not {}", read_r(&regs, ins.d as u8));
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "UNM" => {
                let v = format!("-{}", read_r(&regs, ins.d as u8));
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "LEN" => {
                let v = format!("#{}", read_r(&regs, ins.d as u8));
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "KSTR" => {
                let v = lj_kgc(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "\"\"".into());
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "KSHORT" => {
                set_r(&mut regs, &mut declared, &mut out, ins.a, (ins.d as i16).to_string());
            }
            "KNUM" => {
                let v = lj_knum(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "0".into());
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "KPRI" => {
                set_r(&mut regs, &mut declared, &mut out, ins.a, lj_pri(ins.d).into());
            }
            "KNIL" => {
                for r in ins.a..=(ins.d as u8) {
                    set_r(&mut regs, &mut declared, &mut out, r, "nil".into());
                }
            }
            "ADDVN" | "SUBVN" | "MULVN" | "DIVVN" | "MODVN" => {
                let sym = match mnem {
                    "ADDVN" => "+",
                    "SUBVN" => "-",
                    "MULVN" => "*",
                    "DIVVN" => "/",
                    _ => "%",
                };
                let lhs = read_r(&regs, ins.b);
                let rhs = lj_knum(proto, ins.c as u16).map(LuaConst::format_lua).unwrap_or_else(|| "0".into());
                set_r(&mut regs, &mut declared, &mut out, ins.a, format!("{lhs} {sym} {rhs}"));
            }
            "ADDNV" | "SUBNV" | "MULNV" | "DIVNV" | "MODNV" => {
                let sym = match mnem {
                    "ADDNV" => "+",
                    "SUBNV" => "-",
                    "MULNV" => "*",
                    "DIVNV" => "/",
                    _ => "%",
                };
                let lhs = lj_knum(proto, ins.c as u16).map(LuaConst::format_lua).unwrap_or_else(|| "0".into());
                let rhs = read_r(&regs, ins.b);
                set_r(&mut regs, &mut declared, &mut out, ins.a, format!("{lhs} {sym} {rhs}"));
            }
            "ADDVV" | "SUBVV" | "MULVV" | "DIVVV" | "MODVV" | "POW" => {
                let sym = match mnem {
                    "ADDVV" => "+",
                    "SUBVV" => "-",
                    "MULVV" => "*",
                    "DIVVV" => "/",
                    "MODVV" => "%",
                    _ => "^",
                };
                let lhs = read_r(&regs, ins.b);
                let rhs = read_r(&regs, ins.c);
                set_r(&mut regs, &mut declared, &mut out, ins.a, format!("{lhs} {sym} {rhs}"));
            }
            "CAT" => {
                let parts: Vec<String> = (ins.b..=ins.c).map(|r| read_r(&regs, r)).collect();
                set_r(&mut regs, &mut declared, &mut out, ins.a, parts.join(" .. "));
            }
            "UGET" => {
                let uv = parent_uvs
                    .get(ins.d as usize)
                    .cloned()
                    .or_else(|| proto.upvalues.get(ins.d as usize).and_then(|u| u.name.clone()))
                    .unwrap_or_else(|| format!("upval_{}", ins.d));
                set_r(&mut regs, &mut declared, &mut out, ins.a, uv);
            }
            "USETV" | "USETS" | "USETN" | "USETP" => {
                let uv = parent_uvs
                    .get(ins.a as usize)
                    .cloned()
                    .or_else(|| proto.upvalues.get(ins.a as usize).and_then(|u| u.name.clone()))
                    .unwrap_or_else(|| format!("upval_{}", ins.a));
                let val = match mnem {
                    "USETV" => read_r(&regs, ins.d as u8),
                    "USETS" => lj_kgc(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "\"\"".into()),
                    "USETN" => lj_knum(proto, ins.d).map(LuaConst::format_lua).unwrap_or_else(|| "0".into()),
                    _ => lj_pri(ins.d).into(),
                };
                out.push(format!("{indent}{uv} = {val}"));
            }
            "FNEW" => {
                let mut self_rec = false;
                let mut closed_uvs: Vec<String> = Vec::new();
                let mut closed_uv_regs: Vec<u8> = Vec::new();
                let mut defer_end_pc: Option<usize> = None;
                if let Some(LuaConst::Int(cidx)) = lj_kgc(proto, ins.d)
                    && let Some(child) = proto.protos.get(*cidx as usize)
                {
                    let child_insns: Vec<LjInsn> = child.code.iter().enumerate().map(|(k, &w)| decode_lj(k, w)).collect();
                    let mut deferred_uvs: Vec<(u8, String, usize)> = Vec::new();
                    for (uv_idx, u) in child.upvalues.iter().enumerate() {
                        if !u.instack || u.idx == ins.a {
                            continue;
                        }
                        if pending_uclo_ends.iter().any(|(_, regs, _)| regs.contains(&u.idx)) {
                            continue;
                        }
                        // Capture by value when a loop closes `u.idx` via `UCLO`
                        // after `pc` (before looping back to `<= pc`).
                        let child_mutates = child_insns.iter().any(|ci| {
                            matches!(lj_op_name(ci.op, is_21), "USETV" | "USETS" | "USETN" | "USETP")
                                && ci.a as usize == uv_idx
                        });
                        let loop_uclo = insns.iter().enumerate().skip(pc + 1).find_map(|(up, ci)| {
                            if lj_op_name(ci.op, is_21) == "UCLO" && u.idx >= ci.a {
                                // Confirm there is a backward jump at `>= up` targeting `<= pc`.
                                let in_loop = insns.iter().skip(up).any(|bi| {
                                    matches!(
                                        lj_op_name(bi.op, is_21),
                                        "JMP" | "UCLO" | "FORL" | "IFORL" | "JFORL" | "ITERL" | "IITERL" | "JITERL" | "LOOP" | "ILOOP" | "JLOOP"
                                    ) && lj_jump_target(*bi) <= pc
                                });
                                if in_loop {
                                    return Some(up);
                                }
                            }
                            None
                        });
                        if let Some(uclo_pc) = loop_uclo {
                            let parent_mutates = insns[pc + 1..uclo_pc].iter().any(|pi| {
                                let m = lj_op_name(pi.op, is_21);
                                !matches!(
                                    m,
                                    "JMP" | "UCLO" | "TSETV" | "TSETS" | "TSETB" | "TSETM" | "TSETR" | "GSET"
                                        | "USETV" | "USETS" | "USETN" | "USETP"
                                        | "RET" | "RET0" | "RET1" | "RETM"
                                        | "ISLT" | "ISGE" | "ISLE" | "ISGT" | "ISEQV" | "ISNEV"
                                        | "ISEQS" | "ISNES" | "ISEQN" | "ISNEN" | "ISEQP" | "ISNEP"
                                        | "IST" | "ISF" | "LOOP" | "ILOOP" | "JLOOP"
                                ) && pi.a == u.idx
                            });
                            let parent_reads_after = child_mutates
                                && insns[pc + 1..uclo_pc]
                                    .iter()
                                    .any(|pi| pi.a == u.idx || pi.b == u.idx || pi.c == u.idx || pi.d == u.idx as u16);
                            let n = lj_reg_name(proto, u.idx, parent_uvs);
                            if !parent_mutates && !parent_reads_after {
                                if !closed_uvs.contains(&n) {
                                    closed_uvs.push(n);
                                    closed_uv_regs.push(u.idx);
                                }
                            } else {
                                deferred_uvs.push((u.idx, n, uclo_pc));
                            }
                        }
                    }
                    // If any captured upvalue is mutated/read between `pc` and `UCLO`,
                    // extend the `do ... end` block all the way to `uclo_pc` (when balanced
                    // and free of external jump entries) so the closure and parent share
                    // the exact same per-iteration upvalue cell until `UCLO`.
                    if !deferred_uvs.is_empty()
                        && let Some(&uclo_pc) = deferred_uvs.iter().map(|(_, _, up)| up).min()
                        && pending_uclo_ends.last().is_none_or(|(outer, _, _)| uclo_pc <= *outer)
                    {
                        let mut for_depth = 0i32;
                        let mut for_balanced = true;
                        for pi in &insns[pc + 1..uclo_pc] {
                            match lj_op_name(pi.op, is_21) {
                                "FORI" | "JFORI" => for_depth += 1,
                                "FORL" | "IFORL" | "JFORL" => {
                                    for_depth -= 1;
                                    if for_depth < 0 {
                                        for_balanced = false;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let has_ext_entry = insns.iter().enumerate().any(|(q, qi)| {
                            (q <= pc || q >= uclo_pc)
                                && matches!(
                                    lj_op_name(qi.op, is_21),
                                    "JMP" | "UCLO" | "ISNEXT" | "FORI" | "JFORI" | "FORL" | "IFORL" | "JFORL" | "ITERL" | "IITERL" | "JITERL"
                                )
                                && {
                                    let t = lj_jump_target(*qi);
                                    t > pc && t < uclo_pc
                                }
                        });
                        if for_balanced && for_depth == 0 && !has_ext_entry {
                            for (ur, un, up) in deferred_uvs {
                                if up == uclo_pc && !closed_uvs.contains(&un) {
                                    closed_uvs.push(un);
                                    closed_uv_regs.push(ur);
                                }
                            }
                            defer_end_pc = Some(uclo_pc);
                        }
                    }
                }
                let inner_indent = if closed_uvs.is_empty() {
                    indent.to_string()
                } else {
                    format!("{indent}    ")
                };
                let expr = if let Some(LuaConst::Int(cidx)) = lj_kgc(proto, ins.d)
                    && let Some(child) = proto.protos.get(*cidx as usize)
                {
                    self_rec = child.upvalues.iter().any(|u| u.instack && u.idx == ins.a);
                    let child_uvs: Vec<String> = child
                        .upvalues
                        .iter()
                        .map(|u| {
                            if u.instack {
                                lj_reg_name(proto, u.idx, parent_uvs)
                            } else {
                                parent_uvs
                                    .get(u.idx as usize)
                                    .cloned()
                                    .or_else(|| u.name.clone())
                                    .unwrap_or_else(|| format!("upval_{}", u.idx))
                            }
                        })
                        .collect();
                    let mut params: Vec<String> = (0..child.num_params)
                        .map(|i| lj_reg_name(child, i, &child_uvs))
                        .collect();
                    if child.is_vararg {
                        params.push("...".into());
                    }
                    let body = decompile_proto_lines_with_uvs(child, version, &format!("{inner_indent}    "), &child_uvs);
                    if body.is_empty() {
                        format!("function({}) end", params.join(", "))
                    } else {
                        format!("function({})\n{}\n{inner_indent}end", params.join(", "), body.join("\n"))
                    }
                } else {
                    format!("function() --[[ proto {} ]] end", ins.d)
                };
                if !closed_uvs.is_empty() {
                    let name = lj_reg_name(proto, ins.a, parent_uvs);
                    if declared.insert(name.clone()) {
                        out.push(format!("{indent}local {name}"));
                    }
                    if let Some(uclo_pc) = defer_end_pc {
                        // Pre-declare any non-captured registers assigned inside `pc+1..uclo_pc`
                        // so their declarations don't stay trapped inside `do ... end`.
                        let mut skip_for_idx: HashSet<u8> = HashSet::new();
                        for pi in &insns[pc + 1..uclo_pc] {
                            let m = lj_op_name(pi.op, is_21);
                            if matches!(m, "FORI" | "JFORI") {
                                skip_for_idx.insert(pi.a.saturating_add(3));
                                continue;
                            }
                            let mut cand_regs: Vec<u8> = Vec::new();
                            if matches!(m, "CALL" | "CALLM" | "VARG" | "ITERC" | "ITERN") {
                                let nres = pi.b.saturating_sub(1);
                                for k in 0..nres {
                                    cand_regs.push(pi.a.saturating_add(k));
                                }
                            } else if !matches!(
                                m,
                                "JMP" | "UCLO" | "ISNEXT" | "TSETV" | "TSETS" | "TSETB" | "TSETM" | "TSETR" | "GSET"
                                    | "USETV" | "USETS" | "USETN" | "USETP"
                                    | "RET" | "RET0" | "RET1" | "RETM"
                                    | "ISLT" | "ISGE" | "ISLE" | "ISGT" | "ISEQV" | "ISNEV"
                                    | "ISEQS" | "ISNES" | "ISEQN" | "ISNEN" | "ISEQP" | "ISNEP"
                                    | "IST" | "ISF" | "LOOP" | "ILOOP" | "JLOOP" | "FORL" | "IFORL" | "JFORL"
                                    | "ITERL" | "IITERL" | "JITERL" | "CALLT" | "CALLMT"
                            ) {
                                cand_regs.push(pi.a);
                            }
                            for cr in cand_regs {
                                if !closed_uv_regs.contains(&cr) && !skip_for_idx.contains(&cr) {
                                    let cn = lj_reg_name(proto, cr, parent_uvs);
                                    if declared.insert(cn.clone()) {
                                        out.push(format!("{indent}local {cn}"));
                                    }
                                }
                            }
                        }
                    }
                    out.push(format!("{indent}do"));
                    for uv in &closed_uvs {
                        out.push(format!("{inner_indent}local {uv} = {uv}"));
                    }
                    out.push(format!("{inner_indent}{name} = {expr}"));
                    if let Some(uclo_pc) = defer_end_pc {
                        pending_uclo_ends.push((uclo_pc, closed_uv_regs.clone(), Vec::new()));
                    } else {
                        out.push(format!("{indent}end"));
                    }
                    regs.insert(ins.a, name);
                } else if self_rec {
                    let name = lj_reg_name(proto, ins.a, parent_uvs);
                    if declared.insert(name.clone()) {
                        out.push(format!("{indent}local {name}"));
                    }
                    out.push(format!("{indent}{name} = {expr}"));
                    regs.insert(ins.a, name);
                } else {
                    set_r(&mut regs, &mut declared, &mut out, ins.a, expr);
                }
            }
            "TNEW" => {
                set_r(&mut regs, &mut declared, &mut out, ins.a, "{}".into());
            }
            "TDUP" => {
                let expr = match lj_kgc(proto, ins.d) {
                    Some(LuaConst::Str(s)) if s.starts_with("\x00TABLE:") => s["\x00TABLE:".len()..].to_string(),
                    _ => "{}".into(),
                };
                set_r(&mut regs, &mut declared, &mut out, ins.a, expr);
            }
            "GGET" => {
                let g = match lj_kgc(proto, ins.d) {
                    Some(LuaConst::Str(s)) if is_lua_ident(s) => s.clone(),
                    Some(c) => format!("_G[{}]", c.format_lua()),
                    None => format!("_G[{}]", ins.d),
                };
                set_r(&mut regs, &mut declared, &mut out, ins.a, g);
            }
            "GSET" => {
                let g = match lj_kgc(proto, ins.d) {
                    Some(LuaConst::Str(s)) if is_lua_ident(s) => s.clone(),
                    Some(c) => format!("_G[{}]", c.format_lua()),
                    None => format!("_G[{}]", ins.d),
                };
                out.push(format!("{indent}{g} = {}", read_r(&regs, ins.a)));
            }
            "TGETV" => {
                let v = format!("{}[{}]", read_r(&regs, ins.b), read_r(&regs, ins.c));
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "TGETS" => {
                let tbl = read_r(&regs, ins.b);
                let v = lj_kgc(proto, ins.c as u16)
                    .map(|k| lj_format_idx(&tbl, k))
                    .unwrap_or_else(|| format!("{tbl}[{}]", ins.c));
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "TGETB" => {
                let v = format!("{}[{}]", read_r(&regs, ins.b), ins.c);
                set_r(&mut regs, &mut declared, &mut out, ins.a, v);
            }
            "TSETV" => {
                out.push(format!(
                    "{indent}{}[{}] = {}",
                    read_r(&regs, ins.b),
                    read_r(&regs, ins.c),
                    read_r(&regs, ins.a)
                ));
            }
            "TSETS" => {
                let tbl = read_r(&regs, ins.b);
                let lhs = lj_kgc(proto, ins.c as u16)
                    .map(|k| lj_format_idx(&tbl, k))
                    .unwrap_or_else(|| format!("{tbl}[{}]", ins.c));
                out.push(format!("{indent}{lhs} = {}", read_r(&regs, ins.a)));
            }
            "TSETB" => {
                out.push(format!("{indent}{}[{}] = {}", read_r(&regs, ins.b), ins.c, read_r(&regs, ins.a)));
            }
            "TSETM" => {
                let tbl = read_r(&regs, ins.a.saturating_sub(1));
                let mult = read_r(&regs, ins.a);
                let base = match lj_knum(proto, ins.d) {
                    Some(LuaConst::Float(f)) => f.to_bits() as u32,
                    Some(LuaConst::Int(n)) => *n as u32,
                    _ => 1,
                };
                out.push(format!(
                    "{indent};(function(...) for _i = 1, select(\"#\", ...) do {tbl}[{base} + _i - 1] = select(_i, ...) end end)({mult})"
                ));
            }
            "CALL" | "CALLT" | "CALLM" | "CALLMT" => {
                let arg_base: u8 = if proto.is_fr2 { 2 } else { 1 };
                let callee = read_r(&regs, ins.a);
                let is_mult = mnem == "CALLM" || mnem == "CALLMT";
                let nargs = if is_mult { ins.c } else { ins.c.saturating_sub(1) };
                let mut args: Vec<String> = (0..nargs)
                    .map(|k| read_r(&regs, ins.a.saturating_add(arg_base + k)))
                    .collect();
                if is_mult {
                    args.push(read_r(&regs, ins.a.saturating_add(arg_base + nargs)));
                }
                let call = format!("{callee}({})", args.join(", "));
                if mnem == "CALLT" || mnem == "CALLMT" {
                    out.push(format!("{indent}return {call}"));
                } else if ins.b == 0 {
                    // MULTRES: if `pc + 1` is `JMP`/`UCLO` targeting a `RETM` whose
                    // multiret tail is `ins.a`, emit `return ..., {call}` right here
                    // so the call isn't lost or overwritten across the jump.
                    if let Some(&next) = insns.get(pc + 1)
                        && matches!(lj_op_name(next.op, is_21), "JMP" | "UCLO")
                        && let Some(&ret) = insns.get(lj_jump_target(next))
                        && lj_op_name(ret.op, is_21) == "RETM"
                        && ret.a.saturating_add(ret.d as u8) == ins.a
                    {
                        let mut vals: Vec<String> = (0..ret.d as u8)
                            .map(|k| read_r(&regs, ret.a.saturating_add(k)))
                            .collect();
                        vals.push(call);
                        out.push(format!("{indent}return {}", vals.join(", ")));
                        pc += 2;
                        continue;
                    }
                    // Otherwise leave expression in `ins.a` for immediately following CALLM/TSETM/RETM.
                    regs.insert(ins.a, call);
                } else if ins.b == 1 {
                    out.push(format!("{indent}{call}"));
                } else {
                    let nres = ins.b - 1;
                    if nres == 1 {
                        set_r(&mut regs, &mut declared, &mut out, ins.a, call);
                    } else {
                        let mut names = Vec::new();
                        let mut new_names = Vec::new();
                        for k in 0..nres {
                            let r = ins.a.saturating_add(k);
                            let n = lj_reg_name(proto, r, parent_uvs);
                            if declared.insert(n.clone()) {
                                new_names.push(n.clone());
                            }
                            regs.insert(r, n.clone());
                            names.push(n);
                        }
                        if new_names.len() == names.len() {
                            out.push(format!("{indent}local {} = {call}", names.join(", ")));
                        } else {
                            if !new_names.is_empty() {
                                out.push(format!("{indent}local {}", new_names.join(", ")));
                            }
                            out.push(format!("{indent}{} = {call}", names.join(", ")));
                        }
                    }
                }
            }
            "VARG" => {
                if ins.b == 0 {
                    regs.insert(ins.a, "...".into());
                } else if ins.b == 2 {
                    set_r(&mut regs, &mut declared, &mut out, ins.a, "...".into());
                } else if ins.b > 2 {
                    let nres = ins.b - 1;
                    let mut names = Vec::new();
                    let mut new_names = Vec::new();
                    for k in 0..nres {
                        let r = ins.a.saturating_add(k);
                        let n = lj_reg_name(proto, r, parent_uvs);
                        if declared.insert(n.clone()) {
                            new_names.push(n.clone());
                        }
                        regs.insert(r, n.clone());
                        names.push(n);
                    }
                    if new_names.len() == names.len() {
                        out.push(format!("{indent}local {} = ...", names.join(", ")));
                    } else {
                        if !new_names.is_empty() {
                            out.push(format!("{indent}local {}", new_names.join(", ")));
                        }
                        out.push(format!("{indent}{} = ...", names.join(", ")));
                    }
                }
            }
            "RET0" => {
                if pc + 1 < insns.len() {
                    out.push(format!("{indent}return"));
                }
            }
            "RET1" => {
                out.push(format!("{indent}return {}", read_r(&regs, ins.a)));
            }
            "RET" | "RETM" => {
                let is_mult = mnem == "RETM";
                let nres = if is_mult { ins.d } else { ins.d.saturating_sub(1) };
                let mut vals: Vec<String> = (0..nres as u8)
                    .map(|k| read_r(&regs, ins.a.saturating_add(k)))
                    .collect();
                if is_mult {
                    vals.push(read_r(&regs, ins.a.saturating_add(nres as u8)));
                }
                if vals.is_empty() {
                    if pc + 1 < insns.len() {
                        out.push(format!("{indent}return"));
                    }
                } else {
                    out.push(format!("{indent}return {}", vals.join(", ")));
                }
            }
            "JMP" | "UCLO" | "ISNEXT" => {
                let tgt = lj_jump_target(ins);
                if let Some(&iter_ins) = insns.get(tgt)
                    && matches!(lj_op_name(iter_ins.op, is_21), "ITERC" | "ITERN")
                {
                    // Pre-declare loop variables before jumping to ITERC/ITERN so
                    // they are in scope throughout the loop body.
                    let nvars = iter_ins.b.saturating_sub(1);
                    for k in 0..nvars {
                        let r = iter_ins.a.saturating_add(k);
                        let n = lj_reg_name(proto, r, parent_uvs);
                        if declared.insert(n.clone()) {
                            out.push(format!("{indent}local {n}"));
                        }
                        regs.insert(r, n);
                    }
                }
                if tgt != pc + 1 {
                    emitted_gotos.insert(tgt);
                    out.push(format!("{indent}goto L_{tgt}"));
                }
            }
            "ITERC" | "ITERN" => {
                let func = read_r(&regs, ins.a.saturating_sub(3));
                let state = read_r(&regs, ins.a.saturating_sub(2));
                let ctrl = read_r(&regs, ins.a.saturating_sub(1));
                let nvars = ins.b.saturating_sub(1).max(1);
                let mut names = Vec::new();
                let mut new_names = Vec::new();
                for k in 0..nvars {
                    let r = ins.a.saturating_add(k);
                    let n = lj_reg_name(proto, r, parent_uvs);
                    if declared.insert(n.clone()) {
                        new_names.push(n.clone());
                    }
                    regs.insert(r, n.clone());
                    names.push(n);
                }
                if new_names.len() == names.len() {
                    out.push(format!("{indent}local {} = {func}({state}, {ctrl})", names.join(", ")));
                } else {
                    if !new_names.is_empty() {
                        out.push(format!("{indent}local {}", new_names.join(", ")));
                    }
                    out.push(format!("{indent}{} = {func}({state}, {ctrl})", names.join(", ")));
                }
            }
            "ITERL" | "IITERL" | "JITERL" => {
                let tgt = lj_jump_target(ins);
                let v0 = read_r(&regs, ins.a);
                let ctrl = read_r(&regs, ins.a.saturating_sub(1));
                emitted_gotos.insert(tgt);
                out.push(format!("{indent}if {v0} ~= nil then {ctrl} = {v0}; goto L_{tgt} end"));
            }
            "FORI" | "JFORI" => {
                let idx = lj_reg_name(proto, ins.a.saturating_add(3), parent_uvs);
                let init = read_r(&regs, ins.a);
                let lim = read_r(&regs, ins.a.saturating_add(1));
                let step = read_r(&regs, ins.a.saturating_add(2));
                regs.insert(ins.a.saturating_add(3), idx.clone());
                let added = if declared.insert(idx.clone()) { Some(idx.clone()) } else { None };
                for_idx_stack.push(added);
                out.push(format!("{indent}for {idx} = {init}, {lim}, {step} do"));
            }
            "FORL" | "IFORL" | "JFORL" => {
                if let Some(Some(old)) = for_idx_stack.pop() {
                    declared.remove(&old);
                }
                out.push(format!("{indent}end"));
            }
            _ => {}
        }

        pc += 1;
    }

    // Remove any `::L_N::` labels that no emitted `goto L_N` actually targets.
    out.retain(|line| {
        if let Some(rest) = line.trim().strip_prefix("::L_")
            && let Some(num_s) = rest.strip_suffix("::")
            && let Ok(n) = num_s.parse::<usize>()
        {
            return emitted_gotos.contains(&n);
        }
        true
    });

    super::decompile::polish_luajit_lines(&mut out);

    out
}
