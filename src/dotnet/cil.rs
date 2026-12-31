//! CIL method body parser, instruction decoder, and `ildasm`-style disassembler
//! (ECMA-335 Partition III & II.25.4).

use std::fmt::Write as _;

use crate::model::Obj;

use super::sig::{self, TypeSig};
use super::{Assembly, MethodDef, Token};

/// Exception handling clause kind (ECMA-335 II.25.4.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EhKind {
    Catch,
    Filter,
    Finally,
    Fault,
}

/// One exception handling clause in a CIL method body.
#[derive(Clone, Debug)]
pub struct EhClause {
    pub kind: EhKind,
    pub try_offset: u32,
    pub try_length: u32,
    pub handler_offset: u32,
    pub handler_length: u32,
    /// Metadata token for `Catch`, or filter IL offset for `Filter`.
    pub class_token_or_filter: u32,
}

/// Decoded CIL operand.
#[derive(Clone, Debug)]
pub enum Operand {
    None,
    I8(i8),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Var(u16),
    /// Resolved branch target (IL byte offset within the method body).
    Branch(u32),
    /// Switch table of resolved branch target IL byte offsets.
    Switch(Vec<u32>),
    Token(Token),
}

/// One decoded CIL instruction.
#[derive(Clone, Debug)]
pub struct Instr {
    /// Byte offset from start of CIL code.
    pub offset: u32,
    /// Length in bytes.
    pub size: u32,
    /// Opcode: `0x00..=0xFF` for 1-byte opcodes, `0xFE00..=0xFEFF` for 2-byte `0xFE` opcodes.
    pub opcode: u16,
    pub mnemonic: &'static str,
    pub operand: Operand,
}

/// Parsed CIL method body.
#[derive(Clone, Debug)]
pub struct MethodBody {
    /// VA of the method header (`image_base + rva`).
    pub header_va: u64,
    /// VA of the first CIL instruction byte.
    pub code_va: u64,
    pub max_stack: u16,
    pub code_size: u32,
    pub init_locals: bool,
    pub local_var_sig_tok: Token,
    pub locals: Vec<TypeSig>,
    pub raw_code: Vec<u8>,
    pub instrs: Vec<Instr>,
    pub eh_clauses: Vec<EhClause>,
}

/// Parse the CIL method body for `method` from `obj`.
pub fn parse_method_body(obj: &Obj, asm: &Assembly, method: &MethodDef) -> Option<MethodBody> {
    if method.rva == 0 {
        return None;
    }
    // Check MethodImplAttributes: only IL (CodeTypeMask 0x0003 == 0x0000)
    if (method.impl_flags & 0x0003) != 0 {
        return None;
    }
    let slice = asm.rva_slice(obj, method.rva)?;
    let header_va = asm.image_base + method.rva as u64;
    let mut body = parse_raw_method_body(slice, header_va)?;
    if body.local_var_sig_tok.table() == super::TBL_STAND_ALONE_SIG
        && body.local_var_sig_tok.row() > 0
        && let Some(locals) = asm
            .stand_alone_sigs
            .get((body.local_var_sig_tok.row() - 1) as usize)
            .and_then(|b| sig::parse_local_var_sig(b))
    {
        body.locals = locals;
    }
    Some(body)
}

fn parse_raw_method_body(slice: &[u8], header_va: u64) -> Option<MethodBody> {
    let b0 = *slice.first()?;

    let (hdr_len, max_stack, code_size, init_locals, local_tok, has_more_sects) =
        match b0 & 0x03 {
            // Tiny format (ECMA-335 II.25.4.2)
            0x02 => {
                let code_size = (b0 >> 2) as u32;
                (1usize, 8u16, code_size, false, Token(0), false)
            }
            // Fat format (ECMA-335 II.25.4.3)
            0x03 => {
                if slice.len() < 12 {
                    return None;
                }
                let flags_and_size = u16::from_le_bytes([slice[0], slice[1]]);
                let hdr_dwords = (flags_and_size >> 12) as usize;
                let hdr_len = (hdr_dwords * 4).max(12);
                let init_locals = (flags_and_size & 0x0010) != 0;
                let has_more = (flags_and_size & 0x0008) != 0;
                let max_stack = u16::from_le_bytes([slice[2], slice[3]]);
                let code_size = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
                let local_tok =
                    Token(u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]));
                (hdr_len, max_stack, code_size, init_locals, local_tok, has_more)
            }
            _ => return None,
        };

    let code_end = hdr_len.checked_add(code_size as usize)?;
    let raw_code = slice.get(hdr_len..code_end)?.to_vec();
    let instrs = decode_cil(&raw_code);

    let mut eh_clauses = Vec::new();
    if has_more_sects {
        let mut pos = (code_end + 3) & !3;
        while let Some(&kind_byte) = slice.get(pos) {
            let is_eh = (kind_byte & 0x3F) == 0x01;
            let is_fat = (kind_byte & 0x40) != 0;
            let more = (kind_byte & 0x80) != 0;
            if is_fat {
                if pos + 4 > slice.len() {
                    break;
                }
                let data_size = (slice[pos + 1] as usize)
                    | ((slice[pos + 2] as usize) << 8)
                    | ((slice[pos + 3] as usize) << 16);
                let count = data_size.saturating_sub(4) / 24;
                if is_eh {
                    let mut p = pos + 4;
                    for _ in 0..count {
                        if p + 24 > slice.len() {
                            break;
                        }
                        let flags = crate::util::bytes::u32_le(slice, p).unwrap_or(0);
                        let try_offset = crate::util::bytes::u32_le(slice, p + 4).unwrap_or(0);
                        let try_length = crate::util::bytes::u32_le(slice, p + 8).unwrap_or(0);
                        let handler_offset = crate::util::bytes::u32_le(slice, p + 12).unwrap_or(0);
                        let handler_length = crate::util::bytes::u32_le(slice, p + 16).unwrap_or(0);
                        let tok = crate::util::bytes::u32_le(slice, p + 20).unwrap_or(0);
                        eh_clauses.push(EhClause {
                            kind: eh_kind_from_flags(flags),
                            try_offset,
                            try_length,
                            handler_offset,
                            handler_length,
                            class_token_or_filter: tok,
                        });
                        p += 24;
                    }
                }
                pos = (pos + data_size.max(4) + 3) & !3;
            } else {
                if pos + 4 > slice.len() {
                    break;
                }
                let data_size = slice[pos + 1] as usize;
                let count = data_size.saturating_sub(4) / 12;
                if is_eh {
                    let mut p = pos + 4;
                    for _ in 0..count {
                        if p + 12 > slice.len() {
                            break;
                        }
                        let flags = u16::from_le_bytes([slice[p], slice[p + 1]]) as u32;
                        let try_offset = u16::from_le_bytes([slice[p + 2], slice[p + 3]]) as u32;
                        let try_length = slice[p + 4] as u32;
                        let handler_offset =
                            u16::from_le_bytes([slice[p + 5], slice[p + 6]]) as u32;
                        let handler_length = slice[p + 7] as u32;
                        let tok = crate::util::bytes::u32_le(slice, p + 8).unwrap_or(0);
                        eh_clauses.push(EhClause {
                            kind: eh_kind_from_flags(flags),
                            try_offset,
                            try_length,
                            handler_offset,
                            handler_length,
                            class_token_or_filter: tok,
                        });
                        p += 12;
                    }
                }
                pos = (pos + data_size.max(4) + 3) & !3;
            }
            if !more {
                break;
            }
        }
    }

    Some(MethodBody {
        header_va,
        code_va: header_va + hdr_len as u64,
        max_stack,
        code_size,
        init_locals,
        local_var_sig_tok: local_tok,
        locals: Vec::new(),
        raw_code,
        instrs,
        eh_clauses,
    })
}

fn eh_kind_from_flags(flags: u32) -> EhKind {
    match flags {
        0x0001 => EhKind::Filter,
        0x0002 => EhKind::Finally,
        0x0004 => EhKind::Fault,
        _ => EhKind::Catch,
    }
}

/// Operand encoding kind.
#[derive(Clone, Copy)]
enum OpKind {
    None,
    ShortI,
    I32,
    I64,
    F32,
    F64,
    ShortVar,
    Var,
    ShortBr,
    Br,
    Switch,
    Token,
}

fn single_byte_op(op: u8) -> (&'static str, OpKind) {
    use OpKind::*;
    match op {
        0x00 => ("nop", None),
        0x01 => ("break", None),
        0x02 => ("ldarg.0", None),
        0x03 => ("ldarg.1", None),
        0x04 => ("ldarg.2", None),
        0x05 => ("ldarg.3", None),
        0x06 => ("ldloc.0", None),
        0x07 => ("ldloc.1", None),
        0x08 => ("ldloc.2", None),
        0x09 => ("ldloc.3", None),
        0x0A => ("stloc.0", None),
        0x0B => ("stloc.1", None),
        0x0C => ("stloc.2", None),
        0x0D => ("stloc.3", None),
        0x0E => ("ldarg.s", ShortVar),
        0x0F => ("ldarga.s", ShortVar),
        0x10 => ("starg.s", ShortVar),
        0x11 => ("ldloc.s", ShortVar),
        0x12 => ("ldloca.s", ShortVar),
        0x13 => ("stloc.s", ShortVar),
        0x14 => ("ldnull", None),
        0x15 => ("ldc.i4.m1", None),
        0x16 => ("ldc.i4.0", None),
        0x17 => ("ldc.i4.1", None),
        0x18 => ("ldc.i4.2", None),
        0x19 => ("ldc.i4.3", None),
        0x1A => ("ldc.i4.4", None),
        0x1B => ("ldc.i4.5", None),
        0x1C => ("ldc.i4.6", None),
        0x1D => ("ldc.i4.7", None),
        0x1E => ("ldc.i4.8", None),
        0x1F => ("ldc.i4.s", ShortI),
        0x20 => ("ldc.i4", I32),
        0x21 => ("ldc.i8", I64),
        0x22 => ("ldc.r4", F32),
        0x23 => ("ldc.r8", F64),
        0x25 => ("dup", None),
        0x26 => ("pop", None),
        0x27 => ("jmp", Token),
        0x28 => ("call", Token),
        0x29 => ("calli", Token),
        0x2A => ("ret", None),
        0x2B => ("br.s", ShortBr),
        0x2C => ("brfalse.s", ShortBr),
        0x2D => ("brtrue.s", ShortBr),
        0x2E => ("beq.s", ShortBr),
        0x2F => ("bge.s", ShortBr),
        0x30 => ("bgt.s", ShortBr),
        0x31 => ("ble.s", ShortBr),
        0x32 => ("blt.s", ShortBr),
        0x33 => ("bne.un.s", ShortBr),
        0x34 => ("bge.un.s", ShortBr),
        0x35 => ("bgt.un.s", ShortBr),
        0x36 => ("ble.un.s", ShortBr),
        0x37 => ("blt.un.s", ShortBr),
        0x38 => ("br", Br),
        0x39 => ("brfalse", Br),
        0x3A => ("brtrue", Br),
        0x3B => ("beq", Br),
        0x3C => ("bge", Br),
        0x3D => ("bgt", Br),
        0x3E => ("ble", Br),
        0x3F => ("blt", Br),
        0x40 => ("bne.un", Br),
        0x41 => ("bge.un", Br),
        0x42 => ("bgt.un", Br),
        0x43 => ("ble.un", Br),
        0x44 => ("blt.un", Br),
        0x45 => ("switch", Switch),
        0x46 => ("ldind.i1", None),
        0x47 => ("ldind.u1", None),
        0x48 => ("ldind.i2", None),
        0x49 => ("ldind.u2", None),
        0x4A => ("ldind.i4", None),
        0x4B => ("ldind.u4", None),
        0x4C => ("ldind.i8", None),
        0x4D => ("ldind.i", None),
        0x4E => ("ldind.r4", None),
        0x4F => ("ldind.r8", None),
        0x50 => ("ldind.ref", None),
        0x51 => ("stind.ref", None),
        0x52 => ("stind.i1", None),
        0x53 => ("stind.i2", None),
        0x54 => ("stind.i4", None),
        0x55 => ("stind.i8", None),
        0x56 => ("stind.r4", None),
        0x57 => ("stind.r8", None),
        0x58 => ("add", None),
        0x59 => ("sub", None),
        0x5A => ("mul", None),
        0x5B => ("div", None),
        0x5C => ("div.un", None),
        0x5D => ("rem", None),
        0x5E => ("rem.un", None),
        0x5F => ("and", None),
        0x60 => ("or", None),
        0x61 => ("xor", None),
        0x62 => ("shl", None),
        0x63 => ("shr", None),
        0x64 => ("shr.un", None),
        0x65 => ("neg", None),
        0x66 => ("not", None),
        0x67 => ("conv.i1", None),
        0x68 => ("conv.i2", None),
        0x69 => ("conv.i4", None),
        0x6A => ("conv.i8", None),
        0x6B => ("conv.r4", None),
        0x6C => ("conv.r8", None),
        0x6D => ("conv.u4", None),
        0x6E => ("conv.u8", None),
        0x6F => ("callvirt", Token),
        0x70 => ("cpobj", Token),
        0x71 => ("ldobj", Token),
        0x72 => ("ldstr", Token),
        0x73 => ("newobj", Token),
        0x74 => ("castclass", Token),
        0x75 => ("isinst", Token),
        0x76 => ("conv.r.un", None),
        0x79 => ("unbox", Token),
        0x7A => ("throw", None),
        0x7B => ("ldfld", Token),
        0x7C => ("ldflda", Token),
        0x7D => ("stfld", Token),
        0x7E => ("ldsfld", Token),
        0x7F => ("ldsflda", Token),
        0x80 => ("stsfld", Token),
        0x81 => ("stobj", Token),
        0x82 => ("conv.ovf.i1.un", None),
        0x83 => ("conv.ovf.i2.un", None),
        0x84 => ("conv.ovf.i4.un", None),
        0x85 => ("conv.ovf.i8.un", None),
        0x86 => ("conv.ovf.u1.un", None),
        0x87 => ("conv.ovf.u2.un", None),
        0x88 => ("conv.ovf.u4.un", None),
        0x89 => ("conv.ovf.u8.un", None),
        0x8A => ("conv.ovf.i.un", None),
        0x8B => ("conv.ovf.u.un", None),
        0x8C => ("box", Token),
        0x8D => ("newarr", Token),
        0x8E => ("ldlen", None),
        0x8F => ("ldelema", Token),
        0x90 => ("ldelem.i1", None),
        0x91 => ("ldelem.u1", None),
        0x92 => ("ldelem.i2", None),
        0x93 => ("ldelem.u2", None),
        0x94 => ("ldelem.i4", None),
        0x95 => ("ldelem.u4", None),
        0x96 => ("ldelem.i8", None),
        0x97 => ("ldelem.i", None),
        0x98 => ("ldelem.r4", None),
        0x99 => ("ldelem.r8", None),
        0x9A => ("ldelem.ref", None),
        0x9B => ("stelem.i", None),
        0x9C => ("stelem.i1", None),
        0x9D => ("stelem.i2", None),
        0x9E => ("stelem.i4", None),
        0x9F => ("stelem.i8", None),
        0xA0 => ("stelem.r4", None),
        0xA1 => ("stelem.r8", None),
        0xA2 => ("stelem.ref", None),
        0xA3 => ("ldelem", Token),
        0xA4 => ("stelem", Token),
        0xA5 => ("unbox.any", Token),
        0xB3 => ("conv.ovf.i1", None),
        0xB4 => ("conv.ovf.u1", None),
        0xB5 => ("conv.ovf.i2", None),
        0xB6 => ("conv.ovf.u2", None),
        0xB7 => ("conv.ovf.i4", None),
        0xB8 => ("conv.ovf.u4", None),
        0xB9 => ("conv.ovf.i8", None),
        0xBA => ("conv.ovf.u8", None),
        0xC2 => ("refanyval", Token),
        0xC3 => ("ckfinite", None),
        0xC6 => ("mkrefany", Token),
        0xD0 => ("ldtoken", Token),
        0xD1 => ("conv.u2", None),
        0xD2 => ("conv.u1", None),
        0xD3 => ("conv.i", None),
        0xD4 => ("conv.ovf.i", None),
        0xD5 => ("conv.ovf.u", None),
        0xD6 => ("add.ovf", None),
        0xD7 => ("add.ovf.un", None),
        0xD8 => ("mul.ovf", None),
        0xD9 => ("mul.ovf.un", None),
        0xDA => ("sub.ovf", None),
        0xDB => ("sub.ovf.un", None),
        0xDC => ("endfinally", None),
        0xDD => ("leave", Br),
        0xDE => ("leave.s", ShortBr),
        0xDF => ("stind.i", None),
        0xE0 => ("conv.u", None),
        _ => ("unknown", None),
    }
}

fn fe_prefixed_op(op: u8) -> (&'static str, OpKind) {
    use OpKind::*;
    match op {
        0x00 => ("arglist", None),
        0x01 => ("ceq", None),
        0x02 => ("cgt", None),
        0x03 => ("cgt.un", None),
        0x04 => ("clt", None),
        0x05 => ("clt.un", None),
        0x06 => ("ldftn", Token),
        0x07 => ("ldvirtftn", Token),
        0x09 => ("ldarg", Var),
        0x0A => ("ldarga", Var),
        0x0B => ("starg", Var),
        0x0C => ("ldloc", Var),
        0x0D => ("ldloca", Var),
        0x0E => ("stloc", Var),
        0x0F => ("localloc", None),
        0x11 => ("endfilter", None),
        0x12 => ("unaligned.", ShortI),
        0x13 => ("volatile.", None),
        0x14 => ("tail.", None),
        0x15 => ("initobj", Token),
        0x16 => ("constrained.", Token),
        0x17 => ("cpblk", None),
        0x18 => ("initblk", None),
        0x19 => ("no.", ShortI),
        0x1A => ("rethrow", None),
        0x1C => ("sizeof", Token),
        0x1D => ("refanytype", None),
        0x1E => ("readonly.", None),
        _ => ("unknown.fe", None),
    }
}

/// Decode a CIL byte stream into instructions.
pub fn decode_cil(code: &[u8]) -> Vec<Instr> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < code.len() {
        let start = pos;
        let b0 = code[pos];
        pos += 1;
        let (opcode, mnemonic, kind) = if b0 == 0xFE {
            if pos >= code.len() {
                break;
            }
            let b1 = code[pos];
            pos += 1;
            let (m, k) = fe_prefixed_op(b1);
            (0xFE00 | (b1 as u16), m, k)
        } else {
            let (m, k) = single_byte_op(b0);
            (b0 as u16, m, k)
        };
        let operand = match kind {
            OpKind::None => Operand::None,
            OpKind::ShortI => {
                let v = code.get(pos).copied().unwrap_or(0) as i8;
                pos = (pos + 1).min(code.len());
                Operand::I8(v)
            }
            OpKind::ShortVar => {
                let v = code.get(pos).copied().unwrap_or(0) as u16;
                pos = (pos + 1).min(code.len());
                Operand::Var(v)
            }
            OpKind::Var => {
                let v = code
                    .get(pos..pos + 2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .unwrap_or(0);
                pos = (pos + 2).min(code.len());
                Operand::Var(v)
            }
            OpKind::I32 => {
                let v = code
                    .get(pos..pos + 4)
                    .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                pos = (pos + 4).min(code.len());
                Operand::I32(v)
            }
            OpKind::I64 => {
                let v = crate::util::bytes::i64_le(code, pos).unwrap_or(0);
                pos = (pos + 8).min(code.len());
                Operand::I64(v)
            }
            OpKind::F32 => {
                let v = crate::util::bytes::f32_le(code, pos).unwrap_or(0.0);
                pos = (pos + 4).min(code.len());
                Operand::F32(v)
            }
            OpKind::F64 => {
                let v = crate::util::bytes::f64_le(code, pos).unwrap_or(0.0);
                pos = (pos + 8).min(code.len());
                Operand::F64(v)
            }
            OpKind::ShortBr => {
                let rel = code.get(pos).copied().unwrap_or(0) as i8 as i64;
                pos = (pos + 1).min(code.len());
                let target = (pos as i64 + rel).max(0) as u32;
                Operand::Branch(target)
            }
            OpKind::Br => {
                let rel = code
                    .get(pos..pos + 4)
                    .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0) as i64;
                pos = (pos + 4).min(code.len());
                let target = (pos as i64 + rel).max(0) as u32;
                Operand::Branch(target)
            }
            OpKind::Switch => {
                let count = code
                    .get(pos..pos + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0) as usize;
                pos = (pos + 4).min(code.len());
                let base = pos.saturating_add(count.saturating_mul(4));
                let mut targets = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    let Some(b) = code.get(pos..pos + 4) else {
                        break;
                    };
                    let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
                    pos += 4;
                    targets.push((base as i64 + rel).max(0) as u32);
                }
                Operand::Switch(targets)
            }
            OpKind::Token => {
                let tok = code
                    .get(pos..pos + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                pos = (pos + 4).min(code.len());
                Operand::Token(Token(tok))
            }
        };
        out.push(Instr {
            offset: start as u32,
            size: (pos - start) as u32,
            opcode,
            mnemonic,
            operand,
        });
    }
    out
}

/// Format a decoded CIL method as an `ildasm`-style disassembly listing.
pub fn format_il_listing(obj: &Obj, asm: &Assembly, method: &MethodDef) -> String {
    let mut out = String::new();
    let owner_gen = asm.generic_param_names(method.owner_type);
    let method_gen = asm.generic_param_names(method.token);
    let param_names = asm.method_param_names(method);

    let va_hdr = asm.image_base + method.rva as u64;
    let _ = writeln!(out, "{va_hdr:08x} <{}>:", asm.method_qualified_name(method));
    // Header line: `.method ... <ret> <Owner::Name>(<params>) cil managed`
    let _ = write!(out, "// Token: 0x{:08x}  RVA: 0x{:x}", method.token.0, method.rva);
    if let Some(pi) = asm.pinvoke_for(method.token) {
        let _ = write!(
            out,
            "  [DllImport(\"{}\", EntryPoint = \"{}\")]",
            pi.module_name, pi.import_name
        );
    }
    let _ = writeln!(out);

    let ret_il = method.signature.ret.format_il(asm, &owner_gen, &method_gen);
    let params_il: Vec<String> = method
        .signature
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let t = p.format_il(asm, &owner_gen, &method_gen);
            match param_names.get(&(i as u16 + 1)) {
                Some(n) => format!("{t} {n}"),
                None => format!("{t} A_{}", i + usize::from(method.signature.has_this)),
            }
        })
        .collect();
    let _ = writeln!(
        out,
        ".method {} {}({}) cil managed",
        ret_il,
        asm.method_qualified_name(method),
        params_il.join(", ")
    );

    let Some(body) = parse_method_body(obj, asm, method) else {
        if let Some(pi) = asm.pinvoke_for(method.token) {
            let _ = writeln!(
                out,
                "    // P/Invoke -> {}!{}",
                pi.module_name, pi.import_name
            );
        } else {
            let _ = writeln!(out, "    // (no CIL body: abstract, extern, or runtime-implemented)");
        }
        return out;
    };

    let _ = writeln!(out, "    // Code size {} (0x{:x})", body.code_size, body.code_size);
    let _ = writeln!(out, "    .maxstack {}", body.max_stack);
    if !body.locals.is_empty() {
        let init = if body.init_locals { "init " } else { "" };
        let _ = writeln!(out, "    .locals {init}(");
        for (i, loc) in body.locals.iter().enumerate() {
            let comma = if i + 1 < body.locals.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        [{i}] {} V_{i}{comma}",
                loc.format_il(asm, &owner_gen, &method_gen)
            );
        }
        let _ = writeln!(out, "    )");
    }

    for ins in &body.instrs {
        let va = body.code_va + ins.offset as u64;
        let raw_slice = body
            .raw_code
            .get(ins.offset as usize..(ins.offset + ins.size) as usize)
            .unwrap_or(&[]);
        let hex: String = raw_slice
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let op_str = format_operand(asm, method, ins, &owner_gen, &method_gen);
        if op_str.is_empty() {
            let _ = writeln!(
                out,
                "  {va:8x}:\t{hex:<21}\tIL_{:04x}:  {}",
                ins.offset, ins.mnemonic
            );
        } else {
            let _ = writeln!(
                out,
                "  {va:8x}:\t{hex:<21}\tIL_{:04x}:  {:<12} {op_str}",
                ins.offset, ins.mnemonic
            );
        }
    }

    for eh in &body.eh_clauses {
        let try_end = eh.try_offset + eh.try_length;
        let h_end = eh.handler_offset + eh.handler_length;
        match eh.kind {
            EhKind::Catch => {
                let ty = asm.il_type_name(Token(eh.class_token_or_filter));
                let _ = writeln!(
                    out,
                    "    .try IL_{:04x}..IL_{:04x} catch {ty} handler IL_{:04x}..IL_{:04x}",
                    eh.try_offset, try_end, eh.handler_offset, h_end
                );
            }
            EhKind::Filter => {
                let _ = writeln!(
                    out,
                    "    .try IL_{:04x}..IL_{:04x} filter IL_{:04x} handler IL_{:04x}..IL_{:04x}",
                    eh.try_offset, try_end, eh.class_token_or_filter, eh.handler_offset, h_end
                );
            }
            EhKind::Finally => {
                let _ = writeln!(
                    out,
                    "    .try IL_{:04x}..IL_{:04x} finally handler IL_{:04x}..IL_{:04x}",
                    eh.try_offset, try_end, eh.handler_offset, h_end
                );
            }
            EhKind::Fault => {
                let _ = writeln!(
                    out,
                    "    .try IL_{:04x}..IL_{:04x} fault handler IL_{:04x}..IL_{:04x}",
                    eh.try_offset, try_end, eh.handler_offset, h_end
                );
            }
        }
    }
    out
}

fn format_operand(
    asm: &Assembly,
    method: &MethodDef,
    ins: &Instr,
    owner_gen: &[String],
    method_gen: &[String],
) -> String {
    match &ins.operand {
        Operand::None => String::new(),
        Operand::I8(v) => format!("{v}"),
        Operand::I32(v) => {
            if *v >= 16 || *v <= -16 {
                format!("{v} (0x{:x})", *v as u32)
            } else {
                format!("{v}")
            }
        }
        Operand::I64(v) => format!("{v} (0x{:x})", *v as u64),
        Operand::F32(v) => format!("{v}"),
        Operand::F64(v) => format!("{v}"),
        Operand::Var(idx) => {
            if ins.mnemonic.contains("arg") {
                let names = asm.method_param_names(method);
                let seq = if method.signature.has_this {
                    *idx
                } else {
                    *idx + 1
                };
                if method.signature.has_this && *idx == 0 {
                    "this".into()
                } else if let Some(n) = names.get(&seq) {
                    format!("{idx} ({n})")
                } else {
                    format!("{idx}")
                }
            } else {
                format!("V_{idx}")
            }
        }
        Operand::Branch(target) => format!("IL_{target:04x}"),
        Operand::Switch(targets) => {
            let list: Vec<String> = targets.iter().map(|t| format!("IL_{t:04x}")).collect();
            format!("({})", list.join(", "))
        }
        Operand::Token(tok) => {
            if tok.table() == 0x70 {
                match asm.user_string(tok.0) {
                    Some(s) => format!("{s:?}"),
                    None => format!("0x{:08x}", tok.0),
                }
            } else if matches!(
                ins.opcode,
                0x27 | 0x28 | 0x6F | 0x73 | 0xFE06 | 0xFE07
            ) {
                let (owner, name, msig, gargs) = asm.resolve_method_token(*tok);
                let gstr = if gargs.is_empty() {
                    String::new()
                } else {
                    let parts: Vec<String> = gargs
                        .iter()
                        .map(|g| g.format_il(asm, owner_gen, method_gen))
                        .collect();
                    format!("<{}>", parts.join(", "))
                };
                let (ret, params) = match msig {
                    Some(s) => (
                        s.ret.format_il(asm, owner_gen, method_gen),
                        s.params
                            .iter()
                            .map(|p| p.format_il(asm, owner_gen, method_gen))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                    None => ("?".into(), String::new()),
                };
                if owner.is_empty() {
                    format!("{ret} {name}{gstr}({params})")
                } else {
                    format!("{ret} {owner}::{name}{gstr}({params})")
                }
            } else if matches!(ins.opcode, 0x7B..=0x80) {
                let (owner, name, ft) = asm.resolve_field_token(*tok);
                let ft_s = ft
                    .map(|t| t.format_il(asm, owner_gen, method_gen))
                    .unwrap_or_else(|| "?".into());
                format!("{ft_s} {owner}::{name}")
            } else if matches!(
                tok.table(),
                super::TBL_TYPE_DEF | super::TBL_TYPE_REF | super::TBL_TYPE_SPEC
            ) {
                asm.il_type_name(*tok)
            } else {
                format!("0x{:08x}", tok.0)
            }
        }
    }
}

/// One outgoing call site extracted from a CIL method body.
pub struct CilCall {
    pub site: u64,
    pub target: Option<u64>,
    pub import_lib: Option<String>,
    pub import_name: Option<String>,
}

/// Extract outgoing call targets from a CIL method for Kire's call graph.
pub fn method_calls(obj: &Obj, asm: &Assembly, method: &MethodDef) -> Vec<CilCall> {
    let Some(body) = parse_method_body(obj, asm, method) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ins in &body.instrs {
        if !matches!(ins.opcode, 0x27 | 0x28 | 0x6F | 0x73) {
            continue;
        }
        let Operand::Token(tok) = ins.operand else {
            continue;
        };
        let site = body.code_va + ins.offset as u64;
        let target_tok = if tok.table() == super::TBL_METHOD_SPEC {
            tok.row()
                .checked_sub(1)
                .and_then(|i| asm.method_specs.get(i as usize))
                .map(|ms| ms.method)
                .unwrap_or(tok)
        } else {
            tok
        };
        if target_tok.table() == super::TBL_METHOD_DEF {
            if let Some(pi) = asm.pinvoke_for(target_tok) {
                out.push(CilCall {
                    site,
                    target: None,
                    import_lib: Some(pi.module_name.clone()),
                    import_name: Some(pi.import_name.clone()),
                });
            } else if let Some(callee) = asm.method_by_tok(target_tok)
                && callee.rva != 0
            {
                out.push(CilCall {
                    site,
                    target: Some(asm.image_base + callee.rva as u64),
                    import_lib: None,
                    import_name: None,
                });
            }
        } else if target_tok.table() == super::TBL_MEMBER_REF {
            let (owner, name, _, _) = asm.resolve_method_token(target_tok);
            let full = if owner.is_empty() {
                name
            } else {
                format!("{owner}::{name}")
            };
            out.push(CilCall {
                site,
                target: None,
                import_lib: None,
                import_name: Some(full),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tiny_and_fat_headers_and_cil_instructions() {
        // Tiny method header: (code_size << 2) | 0x2
        // Body: ldarg.0 (0x02), ldarg.1 (0x03), add (0x58), ret (0x2a)
        let tiny = [((4u8) << 2) | 0x02, 0x02, 0x03, 0x58, 0x2a];
        let body = parse_raw_method_body(&tiny, 0x1000).expect("tiny header");
        assert_eq!(body.code_size, 4);
        assert_eq!(body.max_stack, 8);
        assert_eq!(body.code_va, 0x1001);
        assert!(body.eh_clauses.is_empty());
        assert_eq!(body.instrs.len(), 4);
        assert_eq!(body.instrs[0].mnemonic, "ldarg.0");
        assert_eq!(body.instrs[2].mnemonic, "add");
        assert_eq!(body.instrs[3].mnemonic, "ret");

        // Two-byte opcode `ceq` (0xFE 0x01), `ldc.i4` (0x20), `br.s` (0x2b), `switch` (0x45)
        let mut rich: Vec<u8> = vec![
            0x20, 0x78, 0x56, 0x34, 0x12, // 0: ldc.i4 0x12345678
            0xfe, 0x01,                   // 5: ceq
            0x2b, 0x02,                   // 7: br.s +2 -> target 11
            0x00, 0x00,                   // 9: nop, nop
            0x45, 0x02, 0x00, 0x00, 0x00, // 11: switch (2 targets) -> base 24
            0x00, 0x00, 0x00, 0x00,       // target[0] = 24
            0x01, 0x00, 0x00, 0x00,       // target[1] = 25
            0x2a,                         // 24: ret
        ];
        let rich_insns = decode_cil(&rich);
        assert!(rich_insns.iter().any(|i| i.mnemonic == "ldc.i4" && matches!(i.operand, Operand::I32(0x1234_5678))));
        assert!(rich_insns.iter().any(|i| i.mnemonic == "ceq"));
        assert!(rich_insns.iter().any(|i| i.mnemonic == "br.s" && matches!(i.operand, Operand::Branch(11))));
        assert!(rich_insns.iter().any(|i| i.mnemonic == "switch" && matches!(&i.operand, Operand::Switch(t) if t == &[24, 25])));

        // Truncated switch must not panic or OOM
        rich.truncate(16);
        let trunc = decode_cil(&rich);
        assert!(!trunc.is_empty());
        assert!(parse_raw_method_body(&[], 0).is_none());
    }

    #[test]
    fn parses_fat_method_header_with_small_eh_clause() {
        // Fat header (12 bytes): flags=0x300b (Fat=3 | MoreSects=8 | size=3 dwords), max_stack=4, code_size=4, local_sig=0
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x300bu16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x2a]); // 4-byte code (already 4-byte aligned)
        // Small EH section: kind=0x01 (EHTable), data_size=16 (4 + 12), reserved=0
        buf.extend_from_slice(&[0x01, 16, 0, 0]);
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags = Catch
        buf.extend_from_slice(&0u16.to_le_bytes()); // try_offset
        buf.push(2);                                // try_length
        buf.extend_from_slice(&2u16.to_le_bytes()); // handler_offset
        buf.push(2);                                // handler_length
        buf.extend_from_slice(&0x0100_0001u32.to_le_bytes()); // class token

        let body = parse_raw_method_body(&buf, 0x2000).expect("fat header");
        assert_eq!(body.max_stack, 4);
        assert_eq!(body.eh_clauses.len(), 1);
        assert_eq!(body.eh_clauses[0].kind, EhKind::Catch);
        assert_eq!(body.eh_clauses[0].try_offset, 0);
        assert_eq!(body.eh_clauses[0].handler_offset, 2);
        assert_eq!(body.eh_clauses[0].class_token_or_filter, 0x0100_0001);
    }
}
