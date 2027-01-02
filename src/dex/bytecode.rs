//! Dalvik bytecode decoder (~220 opcodes + pseudo-instruction payloads),
//! `dexdump`/`baksmali`-style disassembler, and call-graph extractor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use super::{
    ACC_STATIC, ClassDef, DexFile, EncodedMethod, format_class_modifiers, format_class_name,
    format_field_modifiers, format_java_string, format_method_modifiers, short_class_name,
};

/// Decoded operand of a Dalvik instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    None,
    /// Immediate literal (signed 4/8/16/32/64-bit, or shifted high16).
    Lit(i64),
    /// Branch target in 16-bit code units (relative to method start).
    Branch(u32),
    /// Payload target in 16-bit code units (`packed-switch`, `sparse-switch`, `fill-array-data`).
    Payload(u32),
    /// Index into `DexFile::strings`.
    String(u32),
    /// Index into `DexFile::types`.
    Type(u32),
    /// Index into `DexFile::fields`.
    Field(u32),
    /// Index into `DexFile::methods`.
    Method(u32),
    /// Index into `DexFile::protos` (`const-method-type`) or call-site (`invoke-custom`).
    Proto(u32),
    /// `invoke-polymorphic` / `invoke-polymorphic/range`: `(method_idx, proto_idx)`.
    MethodProto(u32, u32),
    /// Embedded payload pseudo-instruction (`0x0100`, `0x0200`, `0x0300`).
    PseudoPayload(u16),
}

/// One decoded Dalvik instruction.
#[derive(Clone, Debug)]
pub struct Instr {
    /// Offset in 16-bit code units from start of `insns`.
    pub pc: usize,
    /// Instruction length in 16-bit code units.
    pub len: usize,
    pub opcode: u8,
    pub mnemonic: &'static str,
    /// Register operands (for `/range` instructions, expanded to `[first, first+1, ...]`).
    pub regs: Vec<u16>,
    /// True when the instruction uses register range syntax (`{vA .. vN}`).
    pub is_range: bool,
    pub operand: Operand,
}

#[derive(Clone, Copy)]
enum RefKind {
    None,
    String,
    Type,
    Field,
    Method,
    Proto,
}

#[derive(Clone, Copy)]
enum Fmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h32, // const/high16 (<< 16)
    F21h64, // const-wide/high16 (<< 48)
    F21c(RefKind),
    F23x,
    F22b,
    F22t,
    F22s,
    F22c(RefKind),
    F30t,
    F32x,
    F31i,
    F31t,
    F31c(RefKind),
    F35c(RefKind),
    F3rc(RefKind),
    F45cc,
    F4rcc,
    F51l,
}

/// Return `(mnemonic, format)` for a Dalvik opcode byte (`0x00..=0xff`).
fn opcode_info(op: u8) -> (&'static str, Fmt) {
    use Fmt::*;
    use RefKind::*;
    match op {
        0x00 => ("nop", F10x),
        0x01 => ("move", F12x),
        0x02 => ("move/from16", F22x),
        0x03 => ("move/16", F32x),
        0x04 => ("move-wide", F12x),
        0x05 => ("move-wide/from16", F22x),
        0x06 => ("move-wide/16", F32x),
        0x07 => ("move-object", F12x),
        0x08 => ("move-object/from16", F22x),
        0x09 => ("move-object/16", F32x),
        0x0a => ("move-result", F11x),
        0x0b => ("move-result-wide", F11x),
        0x0c => ("move-result-object", F11x),
        0x0d => ("move-exception", F11x),
        0x0e => ("return-void", F10x),
        0x0f => ("return", F11x),
        0x10 => ("return-wide", F11x),
        0x11 => ("return-object", F11x),
        0x12 => ("const/4", F11n),
        0x13 => ("const/16", F21s),
        0x14 => ("const", F31i),
        0x15 => ("const/high16", F21h32),
        0x16 => ("const-wide/16", F21s),
        0x17 => ("const-wide/32", F31i),
        0x18 => ("const-wide", F51l),
        0x19 => ("const-wide/high16", F21h64),
        0x1a => ("const-string", F21c(String)),
        0x1b => ("const-string/jumbo", F31c(String)),
        0x1c => ("const-class", F21c(Type)),
        0x1d => ("monitor-enter", F11x),
        0x1e => ("monitor-exit", F11x),
        0x1f => ("check-cast", F21c(Type)),
        0x20 => ("instance-of", F22c(Type)),
        0x21 => ("array-length", F12x),
        0x22 => ("new-instance", F21c(Type)),
        0x23 => ("new-array", F22c(Type)),
        0x24 => ("filled-new-array", F35c(Type)),
        0x25 => ("filled-new-array/range", F3rc(Type)),
        0x26 => ("fill-array-data", F31t),
        0x27 => ("throw", F11x),
        0x28 => ("goto", F10t),
        0x29 => ("goto/16", F20t),
        0x2a => ("goto/32", F30t),
        0x2b => ("packed-switch", F31t),
        0x2c => ("sparse-switch", F31t),
        0x2d => ("cmpl-float", F23x),
        0x2e => ("cmpg-float", F23x),
        0x2f => ("cmpl-double", F23x),
        0x30 => ("cmpg-double", F23x),
        0x31 => ("cmp-long", F23x),
        0x32 => ("if-eq", F22t),
        0x33 => ("if-ne", F22t),
        0x34 => ("if-lt", F22t),
        0x35 => ("if-ge", F22t),
        0x36 => ("if-gt", F22t),
        0x37 => ("if-le", F22t),
        0x38 => ("if-eqz", F21t),
        0x39 => ("if-nez", F21t),
        0x3a => ("if-ltz", F21t),
        0x3b => ("if-gez", F21t),
        0x3c => ("if-gtz", F21t),
        0x3d => ("if-lez", F21t),
        0x44 => ("aget", F23x),
        0x45 => ("aget-wide", F23x),
        0x46 => ("aget-object", F23x),
        0x47 => ("aget-boolean", F23x),
        0x48 => ("aget-byte", F23x),
        0x49 => ("aget-char", F23x),
        0x4a => ("aget-short", F23x),
        0x4b => ("aput", F23x),
        0x4c => ("aput-wide", F23x),
        0x4d => ("aput-object", F23x),
        0x4e => ("aput-boolean", F23x),
        0x4f => ("aput-byte", F23x),
        0x50 => ("aput-char", F23x),
        0x51 => ("aput-short", F23x),
        0x52 => ("iget", F22c(Field)),
        0x53 => ("iget-wide", F22c(Field)),
        0x54 => ("iget-object", F22c(Field)),
        0x55 => ("iget-boolean", F22c(Field)),
        0x56 => ("iget-byte", F22c(Field)),
        0x57 => ("iget-char", F22c(Field)),
        0x58 => ("iget-short", F22c(Field)),
        0x59 => ("iput", F22c(Field)),
        0x5a => ("iput-wide", F22c(Field)),
        0x5b => ("iput-object", F22c(Field)),
        0x5c => ("iput-boolean", F22c(Field)),
        0x5d => ("iput-byte", F22c(Field)),
        0x5e => ("iput-char", F22c(Field)),
        0x5f => ("iput-short", F22c(Field)),
        0x60 => ("sget", F21c(Field)),
        0x61 => ("sget-wide", F21c(Field)),
        0x62 => ("sget-object", F21c(Field)),
        0x63 => ("sget-boolean", F21c(Field)),
        0x64 => ("sget-byte", F21c(Field)),
        0x65 => ("sget-char", F21c(Field)),
        0x66 => ("sget-short", F21c(Field)),
        0x67 => ("sput", F21c(Field)),
        0x68 => ("sput-wide", F21c(Field)),
        0x69 => ("sput-object", F21c(Field)),
        0x6a => ("sput-boolean", F21c(Field)),
        0x6b => ("sput-byte", F21c(Field)),
        0x6c => ("sput-char", F21c(Field)),
        0x6d => ("sput-short", F21c(Field)),
        0x6e => ("invoke-virtual", F35c(Method)),
        0x6f => ("invoke-super", F35c(Method)),
        0x70 => ("invoke-direct", F35c(Method)),
        0x71 => ("invoke-static", F35c(Method)),
        0x72 => ("invoke-interface", F35c(Method)),
        0x74 => ("invoke-virtual/range", F3rc(Method)),
        0x75 => ("invoke-super/range", F3rc(Method)),
        0x76 => ("invoke-direct/range", F3rc(Method)),
        0x77 => ("invoke-static/range", F3rc(Method)),
        0x78 => ("invoke-interface/range", F3rc(Method)),
        0x7b => ("neg-int", F12x),
        0x7c => ("not-int", F12x),
        0x7d => ("neg-long", F12x),
        0x7e => ("not-long", F12x),
        0x7f => ("neg-float", F12x),
        0x80 => ("neg-double", F12x),
        0x81 => ("int-to-long", F12x),
        0x82 => ("int-to-float", F12x),
        0x83 => ("int-to-double", F12x),
        0x84 => ("long-to-int", F12x),
        0x85 => ("long-to-float", F12x),
        0x86 => ("long-to-double", F12x),
        0x87 => ("float-to-int", F12x),
        0x88 => ("float-to-long", F12x),
        0x89 => ("float-to-double", F12x),
        0x8a => ("double-to-int", F12x),
        0x8b => ("double-to-long", F12x),
        0x8c => ("double-to-float", F12x),
        0x8d => ("int-to-byte", F12x),
        0x8e => ("int-to-char", F12x),
        0x8f => ("int-to-short", F12x),
        0x90 => ("add-int", F23x),
        0x91 => ("sub-int", F23x),
        0x92 => ("mul-int", F23x),
        0x93 => ("div-int", F23x),
        0x94 => ("rem-int", F23x),
        0x95 => ("and-int", F23x),
        0x96 => ("or-int", F23x),
        0x97 => ("xor-int", F23x),
        0x98 => ("shl-int", F23x),
        0x99 => ("shr-int", F23x),
        0x9a => ("ushr-int", F23x),
        0x9b => ("add-long", F23x),
        0x9c => ("sub-long", F23x),
        0x9d => ("mul-long", F23x),
        0x9e => ("div-long", F23x),
        0x9f => ("rem-long", F23x),
        0xa0 => ("and-long", F23x),
        0xa1 => ("or-long", F23x),
        0xa2 => ("xor-long", F23x),
        0xa3 => ("shl-long", F23x),
        0xa4 => ("shr-long", F23x),
        0xa5 => ("ushr-long", F23x),
        0xa6 => ("add-float", F23x),
        0xa7 => ("sub-float", F23x),
        0xa8 => ("mul-float", F23x),
        0xa9 => ("div-float", F23x),
        0xaa => ("rem-float", F23x),
        0xab => ("add-double", F23x),
        0xac => ("sub-double", F23x),
        0xad => ("mul-double", F23x),
        0xae => ("div-double", F23x),
        0xaf => ("rem-double", F23x),
        0xb0 => ("add-int/2addr", F12x),
        0xb1 => ("sub-int/2addr", F12x),
        0xb2 => ("mul-int/2addr", F12x),
        0xb3 => ("div-int/2addr", F12x),
        0xb4 => ("rem-int/2addr", F12x),
        0xb5 => ("and-int/2addr", F12x),
        0xb6 => ("or-int/2addr", F12x),
        0xb7 => ("xor-int/2addr", F12x),
        0xb8 => ("shl-int/2addr", F12x),
        0xb9 => ("shr-int/2addr", F12x),
        0xba => ("ushr-int/2addr", F12x),
        0xbb => ("add-long/2addr", F12x),
        0xbc => ("sub-long/2addr", F12x),
        0xbd => ("mul-long/2addr", F12x),
        0xbe => ("div-long/2addr", F12x),
        0xbf => ("rem-long/2addr", F12x),
        0xc0 => ("and-long/2addr", F12x),
        0xc1 => ("or-long/2addr", F12x),
        0xc2 => ("xor-long/2addr", F12x),
        0xc3 => ("shl-long/2addr", F12x),
        0xc4 => ("shr-long/2addr", F12x),
        0xc5 => ("ushr-long/2addr", F12x),
        0xc6 => ("add-float/2addr", F12x),
        0xc7 => ("sub-float/2addr", F12x),
        0xc8 => ("mul-float/2addr", F12x),
        0xc9 => ("div-float/2addr", F12x),
        0xca => ("rem-float/2addr", F12x),
        0xcb => ("add-double/2addr", F12x),
        0xcc => ("sub-double/2addr", F12x),
        0xcd => ("mul-double/2addr", F12x),
        0xce => ("div-double/2addr", F12x),
        0xcf => ("rem-double/2addr", F12x),
        0xd0 => ("add-int/lit16", F22s),
        0xd1 => ("rsub-int", F22s),
        0xd2 => ("mul-int/lit16", F22s),
        0xd3 => ("div-int/lit16", F22s),
        0xd4 => ("rem-int/lit16", F22s),
        0xd5 => ("and-int/lit16", F22s),
        0xd6 => ("or-int/lit16", F22s),
        0xd7 => ("xor-int/lit16", F22s),
        0xd8 => ("add-int/lit8", F22b),
        0xd9 => ("rsub-int/lit8", F22b),
        0xda => ("mul-int/lit8", F22b),
        0xdb => ("div-int/lit8", F22b),
        0xdc => ("rem-int/lit8", F22b),
        0xdd => ("and-int/lit8", F22b),
        0xde => ("or-int/lit8", F22b),
        0xdf => ("xor-int/lit8", F22b),
        0xe0 => ("shl-int/lit8", F22b),
        0xe1 => ("shr-int/lit8", F22b),
        0xe2 => ("ushr-int/lit8", F22b),
        0xfa => ("invoke-polymorphic", F45cc),
        0xfb => ("invoke-polymorphic/range", F4rcc),
        0xfc => ("invoke-custom", F35c(Proto)),
        0xfd => ("invoke-custom/range", F3rc(Proto)),
        0xfe => ("const-method-handle", F21c(None)),
        0xff => ("const-method-type", F21c(Proto)),
        _ => ("unused", F10x),
    }
}

fn make_ref_operand(kind: RefKind, idx: u32) -> Operand {
    match kind {
        RefKind::None => Operand::Lit(idx as i64),
        RefKind::String => Operand::String(idx),
        RefKind::Type => Operand::Type(idx),
        RefKind::Field => Operand::Field(idx),
        RefKind::Method => Operand::Method(idx),
        RefKind::Proto => Operand::Proto(idx),
    }
}

fn u32_from_units(lo: u16, hi: u16) -> u32 {
    (lo as u32) | ((hi as u32) << 16)
}

fn i32_from_units(lo: u16, hi: u16) -> i32 {
    u32_from_units(lo, hi) as i32
}

/// Decode all instructions in a Dalvik `insns` slice (including skipping embedded payloads).
pub fn decode(insns: &[u16]) -> Vec<Instr> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < insns.len() {
        let w0 = insns[pc];
        // Embedded pseudo-instruction payloads:
        // 0x0100 packed-switch-payload: size*2 + 4 code units
        // 0x0200 sparse-switch-payload: size*4 + 2 code units
        // 0x0300 fill-array-data-payload: (size*width + 1)/2 + 4 code units
        if w0 == 0x0100 || w0 == 0x0200 || w0 == 0x0300 {
            let plen = payload_code_units(insns, pc);
            let mnemonic = match w0 {
                0x0100 => ".packed-switch-payload",
                0x0200 => ".sparse-switch-payload",
                _ => ".array-data-payload",
            };
            out.push(Instr {
                pc,
                len: plen,
                opcode: 0,
                mnemonic,
                regs: Vec::new(),
                is_range: false,
                operand: Operand::PseudoPayload(w0),
            });
            pc = pc.saturating_add(plen.max(1));
            continue;
        }

        let op = (w0 & 0xff) as u8;
        let aa = w0 >> 8;
        let (mnemonic, fmt) = opcode_info(op);

        let mut regs = Vec::new();
        let mut is_range = false;
        let mut operand = Operand::None;
        let len: usize;

        match fmt {
            Fmt::F10x => {
                len = 1;
            }
            Fmt::F12x => {
                len = 1;
                regs.push(aa & 0x0f);
                regs.push((aa >> 4) & 0x0f);
            }
            Fmt::F11n => {
                len = 1;
                regs.push(aa & 0x0f);
                let nib = ((aa >> 4) & 0x0f) as i8;
                let signed = (nib << 4) >> 4;
                operand = Operand::Lit(signed as i64);
            }
            Fmt::F11x => {
                len = 1;
                regs.push(aa);
            }
            Fmt::F10t => {
                len = 1;
                let off = (aa as u8) as i8 as i64;
                operand = Operand::Branch((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F20t => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                let off = (w1 as i16) as i64;
                operand = Operand::Branch((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F22x => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                regs.push(w1);
            }
            Fmt::F21t => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                let off = (w1 as i16) as i64;
                operand = Operand::Branch((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F21s => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                operand = Operand::Lit((w1 as i16) as i64);
            }
            Fmt::F21h32 => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                operand = Operand::Lit(((w1 as i32) << 16) as i64);
            }
            Fmt::F21h64 => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                operand = Operand::Lit((w1 as i64) << 48);
            }
            Fmt::F21c(rk) => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                operand = make_ref_operand(rk, w1 as u32);
            }
            Fmt::F23x => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                regs.push(w1 & 0xff);
                regs.push((w1 >> 8) & 0xff);
            }
            Fmt::F22b => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa);
                regs.push(w1 & 0xff);
                operand = Operand::Lit(((w1 >> 8) as u8 as i8) as i64);
            }
            Fmt::F22t => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa & 0x0f);
                regs.push((aa >> 4) & 0x0f);
                let off = (w1 as i16) as i64;
                operand = Operand::Branch((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F22s => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa & 0x0f);
                regs.push((aa >> 4) & 0x0f);
                operand = Operand::Lit((w1 as i16) as i64);
            }
            Fmt::F22c(rk) => {
                len = 2;
                let Some(&w1) = insns.get(pc + 1) else {
                    break;
                };
                regs.push(aa & 0x0f);
                regs.push((aa >> 4) & 0x0f);
                operand = make_ref_operand(rk, w1 as u32);
            }
            Fmt::F30t => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                let off = i32_from_units(w1, w2) as i64;
                operand = Operand::Branch((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F32x => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                regs.push(w1);
                regs.push(w2);
            }
            Fmt::F31i => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                regs.push(aa);
                operand = Operand::Lit(i32_from_units(w1, w2) as i64);
            }
            Fmt::F31t => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                regs.push(aa);
                let off = i32_from_units(w1, w2) as i64;
                operand = Operand::Payload((pc as i64).wrapping_add(off).max(0) as u32);
            }
            Fmt::F31c(rk) => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                regs.push(aa);
                operand = make_ref_operand(rk, u32_from_units(w1, w2));
            }
            Fmt::F35c(rk) => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                let count = ((aa >> 4) & 0x0f).min(5) as usize;
                let all_regs = [
                    w2 & 0x0f,
                    (w2 >> 4) & 0x0f,
                    (w2 >> 8) & 0x0f,
                    (w2 >> 12) & 0x0f,
                    aa & 0x0f,
                ];
                regs.extend_from_slice(&all_regs[..count]);
                operand = make_ref_operand(rk, w1 as u32);
            }
            Fmt::F3rc(rk) => {
                len = 3;
                let (Some(&w1), Some(&w2)) = (insns.get(pc + 1), insns.get(pc + 2)) else {
                    break;
                };
                is_range = true;
                let count = aa as usize;
                for k in 0..count {
                    regs.push(w2.saturating_add(k as u16));
                }
                operand = make_ref_operand(rk, w1 as u32);
            }
            Fmt::F45cc => {
                len = 4;
                let (Some(&w1), Some(&w2), Some(&w3)) =
                    (insns.get(pc + 1), insns.get(pc + 2), insns.get(pc + 3))
                else {
                    break;
                };
                let count = ((aa >> 4) & 0x0f).min(5) as usize;
                let all_regs = [
                    w2 & 0x0f,
                    (w2 >> 4) & 0x0f,
                    (w2 >> 8) & 0x0f,
                    (w2 >> 12) & 0x0f,
                    aa & 0x0f,
                ];
                regs.extend_from_slice(&all_regs[..count]);
                operand = Operand::MethodProto(w1 as u32, w3 as u32);
            }
            Fmt::F4rcc => {
                len = 4;
                let (Some(&w1), Some(&w2), Some(&w3)) =
                    (insns.get(pc + 1), insns.get(pc + 2), insns.get(pc + 3))
                else {
                    break;
                };
                is_range = true;
                let count = aa as usize;
                for k in 0..count {
                    regs.push(w2.saturating_add(k as u16));
                }
                operand = Operand::MethodProto(w1 as u32, w3 as u32);
            }
            Fmt::F51l => {
                len = 5;
                let (Some(&w1), Some(&w2), Some(&w3), Some(&w4)) = (
                    insns.get(pc + 1),
                    insns.get(pc + 2),
                    insns.get(pc + 3),
                    insns.get(pc + 4),
                ) else {
                    break;
                };
                regs.push(aa);
                let val = (w1 as u64)
                    | ((w2 as u64) << 16)
                    | ((w3 as u64) << 32)
                    | ((w4 as u64) << 48);
                operand = Operand::Lit(val as i64);
            }
        }

        out.push(Instr {
            pc,
            len,
            opcode: op,
            mnemonic,
            regs,
            is_range,
            operand,
        });
        pc = pc.saturating_add(len);
    }
    out
}

fn payload_code_units(insns: &[u16], pc: usize) -> usize {
    let Some(&ident) = insns.get(pc) else {
        return 1;
    };
    let rem = insns.len().saturating_sub(pc);
    let calc = match ident {
        0x0100 => {
            // packed-switch-payload: ident(1), size(1), first_key(2), targets(size*2)
            let size = insns.get(pc + 1).copied().unwrap_or(0) as usize;
            size.saturating_mul(2).saturating_add(4)
        }
        0x0200 => {
            // sparse-switch-payload: ident(1), size(1), keys(size*2), targets(size*2)
            let size = insns.get(pc + 1).copied().unwrap_or(0) as usize;
            size.saturating_mul(4).saturating_add(2)
        }
        0x0300 => {
            // fill-array-data-payload: ident(1), elem_width(1), size(2), data((size*width+1)/2)
            let width = insns.get(pc + 1).copied().unwrap_or(0) as usize;
            let (Some(&lo), Some(&hi)) = (insns.get(pc + 2), insns.get(pc + 3)) else {
                return rem.clamp(1, 4);
            };
            let size = u32_from_units(lo, hi) as usize;
            let bytes = size.saturating_mul(width);
            bytes.div_ceil(2).saturating_add(4)
        }
        _ => 1,
    };
    calc.min(rem).max(1)
}

/// Decode a `packed-switch-payload` at `payload_pc` into `(case_key, target_pc)` pairs.
/// Targets are resolved relative to `switch_pc`.
pub fn decode_packed_switch(
    insns: &[u16],
    switch_pc: usize,
    payload_pc: usize,
) -> Option<Vec<(i32, u32)>> {
    if insns.get(payload_pc).copied() != Some(0x0100) {
        return None;
    }
    let size = *insns.get(payload_pc + 1)? as usize;
    let first_key = i32_from_units(*insns.get(payload_pc + 2)?, *insns.get(payload_pc + 3)?);
    let mut out = Vec::with_capacity(size.min(4096));
    for i in 0..size.min(65_536) {
        let lo = *insns.get(payload_pc + 4 + i * 2)?;
        let hi = *insns.get(payload_pc + 5 + i * 2)?;
        let rel = i32_from_units(lo, hi) as i64;
        let target = (switch_pc as i64).wrapping_add(rel).max(0) as u32;
        out.push((first_key.wrapping_add(i as i32), target));
    }
    Some(out)
}

/// Decode a `sparse-switch-payload` at `payload_pc` into `(case_key, target_pc)` pairs.
pub fn decode_sparse_switch(
    insns: &[u16],
    switch_pc: usize,
    payload_pc: usize,
) -> Option<Vec<(i32, u32)>> {
    if insns.get(payload_pc).copied() != Some(0x0200) {
        return None;
    }
    let size = *insns.get(payload_pc + 1)? as usize;
    let keys_base = payload_pc + 2;
    let targets_base = keys_base.checked_add(size.checked_mul(2)?)?;
    let mut out = Vec::with_capacity(size.min(4096));
    for i in 0..size.min(65_536) {
        let klo = *insns.get(keys_base + i * 2)?;
        let khi = *insns.get(keys_base + i * 2 + 1)?;
        let tlo = *insns.get(targets_base + i * 2)?;
        let thi = *insns.get(targets_base + i * 2 + 1)?;
        let key = i32_from_units(klo, khi);
        let rel = i32_from_units(tlo, thi) as i64;
        let target = (switch_pc as i64).wrapping_add(rel).max(0) as u32;
        out.push((key, target));
    }
    Some(out)
}

/// Decoded `fill-array-data-payload`: `(element_width_bytes, raw_le_bytes)`.
pub fn decode_fill_array_data(insns: &[u16], payload_pc: usize) -> Option<(u16, Vec<u8>)> {
    if insns.get(payload_pc).copied() != Some(0x0300) {
        return None;
    }
    let width = *insns.get(payload_pc + 1)?;
    if !matches!(width, 1 | 2 | 4 | 8) {
        return None;
    }
    let count = u32_from_units(*insns.get(payload_pc + 2)?, *insns.get(payload_pc + 3)?) as usize;
    let total_bytes = count.checked_mul(width as usize)?.min(1 << 20);
    let units = total_bytes.div_ceil(2);
    let slice = insns.get(payload_pc + 4..payload_pc + 4 + units)?;
    let mut raw = Vec::with_capacity(total_bytes);
    for &u in slice {
        let [lo, hi] = u.to_le_bytes();
        if raw.len() < total_bytes {
            raw.push(lo);
        }
        if raw.len() < total_bytes {
            raw.push(hi);
        }
    }
    Some((width, raw))
}

// ---------------------------------------------------------------------------
// Call-graph extraction
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DexCall {
    pub site: u64,
    pub target: Option<u64>,
    pub import_lib: Option<String>,
    pub import_name: Option<String>,
}

/// One polymorphic Dalvik virtual / interface call edge resolved through the DEX class hierarchy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DexVCall {
    pub caller: u64,
    pub site: u64,
    pub callee: u64,
    pub via: String,
}

/// One cross-DEX virtual, interface, or inherited call edge resolved across sibling `.dex` files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossDexVCall {
    pub caller_bin: i64,
    pub caller: u64,
    pub site: u64,
    pub callee_bin: i64,
    pub callee: u64,
    pub via: String,
}

/// Maximum number of concrete overrides recorded per polymorphic virtual/interface call site.
const MAX_DEX_VCALL_TARGETS: usize = 24;

/// Resolve virtual, interface, and inherited call edges that span multiple sibling `.dex`
/// files inside the same APK (e.g. `classes.dex` ↔ `classes2.dex`).
///
/// Only emits edges that single-DEX `DexCallResolver` and exact-class `imports` linking
/// cannot already resolve (cross-DEX polymorphic overrides, cross-DEX inherited methods,
/// and same-DEX overrides whose base class or interface lives in another DEX).
pub fn collect_cross_dex_vcalls(dexes: &[(i64, &DexFile)]) -> Vec<CrossDexVCall> {
    if dexes.len() < 2 {
        return Vec::new();
    }
    let proto_sig = |dex: &DexFile, pidx: usize| -> String {
        dex.protos
            .get(pidx)
            .map(|p| format!("({}){}", p.params.join(""), p.return_type))
            .unwrap_or_default()
    };

    let mut defined_classes: HashSet<&str> = HashSet::new();
    let mut per_dex_classes: HashMap<i64, HashSet<&str>> = HashMap::new();
    let mut super_of: HashMap<&str, &str> = HashMap::new();
    let mut children_of: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut concrete_by_sig: HashMap<(&str, &str, String), (i64, u64)> = HashMap::new();

    for &(bin_id, dex) in dexes {
        let dex_set = per_dex_classes.entry(bin_id).or_default();
        for cls in &dex.classes {
            let desc = cls.class_desc.as_str();
            defined_classes.insert(desc);
            dex_set.insert(desc);
            if let Some(sup) = cls.superclass_desc.as_deref() {
                super_of.insert(desc, sup);
                children_of.entry(sup).or_default().push(desc);
            }
            for iface in &cls.interfaces {
                children_of.entry(iface.as_str()).or_default().push(desc);
            }
            for m in cls.all_methods() {
                let Some(code) = &m.code else { continue };
                let Some(mid) = dex.method_id(m) else {
                    continue;
                };
                let sig = proto_sig(dex, mid.proto_idx);
                concrete_by_sig
                    .entry((desc, mid.name.as_str(), sig))
                    .or_insert((bin_id, code.code_offset));
            }
        }
    }

    let lookup_up = |start: &str, name: &str, sig: &str| -> Option<(bool, i64, u64)> {
        let mut cur = start;
        for _ in 0..32 {
            if let Some(&(b, va)) = concrete_by_sig.get(&(cur, name, sig.to_string())) {
                return Some((cur != start, b, va));
            }
            cur = super_of.get(cur).copied()?;
        }
        None
    };

    let collect_descendants =
        |root: &str, name: &str, sig: &str, exclude: Option<(i64, u64)>| -> Vec<(i64, u64)> {
            let mut out = Vec::new();
            let mut seen_target: HashSet<(i64, u64)> = HashSet::new();
            if let Some(ex) = exclude {
                seen_target.insert(ex);
            }
            let mut visited: HashSet<&str> = HashSet::new();
            let mut queue: VecDeque<&str> = VecDeque::new();
            visited.insert(root);
            if let Some(kids) = children_of.get(root) {
                for &k in kids {
                    if visited.insert(k) {
                        queue.push_back(k);
                    }
                }
            }
            while let Some(c) = queue.pop_front() {
                if let Some(&target) = concrete_by_sig.get(&(c, name, sig.to_string()))
                    && seen_target.insert(target)
                {
                    out.push(target);
                    if out.len() >= MAX_DEX_VCALL_TARGETS {
                        return out;
                    }
                }
                if let Some(kids) = children_of.get(c) {
                    for &k in kids {
                        if visited.insert(k) {
                            queue.push_back(k);
                        }
                    }
                }
            }
            out
        };

    let mut out: Vec<CrossDexVCall> = Vec::new();
    let mut dedup: HashSet<(i64, u64, u64, i64, u64)> = HashSet::new();

    for &(caller_bin, dex) in dexes {
        let local_classes = per_dex_classes.get(&caller_bin);
        for cls in &dex.classes {
            for m in cls.all_methods() {
                let Some(code) = &m.code else { continue };
                let caller_va = code.code_offset;
                for insn in decode(&code.insns) {
                    let is_super = matches!(insn.opcode, 0x6f | 0x75);
                    let is_virtual_or_iface = matches!(insn.opcode, 0x6e | 0x72 | 0x74 | 0x78);
                    if !is_super && !is_virtual_or_iface {
                        continue;
                    }
                    let midx = match insn.operand {
                        Operand::Method(i) | Operand::MethodProto(i, _) => i as usize,
                        _ => continue,
                    };
                    let Some(mid) = dex.methods.get(midx) else {
                        continue;
                    };
                    let tcls = mid.class_desc.as_str();
                    if !defined_classes.contains(tcls) {
                        continue;
                    }
                    let mname = mid.name.as_str();
                    let sig = proto_sig(dex, mid.proto_idx);
                    let site = code.code_offset + (insn.pc as u64) * 2;
                    let local_defines_tcls = local_classes.is_some_and(|s| s.contains(tcls));
                    let via = format!("{}.{mname}", short_class_name(tcls));

                    if is_super {
                        let start = super_of
                            .get(cls.class_desc.as_str())
                            .copied()
                            .unwrap_or(tcls);
                        if let Some((_, tbin, tva)) = lookup_up(start, mname, &sig)
                            && (tbin != caller_bin || !local_defines_tcls)
                            && dedup.insert((caller_bin, caller_va, site, tbin, tva))
                        {
                            out.push(CrossDexVCall {
                                caller_bin,
                                caller: caller_va,
                                site,
                                callee_bin: tbin,
                                callee: tva,
                                via,
                            });
                        }
                        continue;
                    }

                    let base = lookup_up(tcls, mname, &sig);
                    if let Some((inherited, bbin, bva)) = base
                        && inherited
                        && (bbin != caller_bin || !local_defines_tcls)
                        && dedup.insert((caller_bin, caller_va, site, bbin, bva))
                    {
                        out.push(CrossDexVCall {
                            caller_bin,
                            caller: caller_va,
                            site,
                            callee_bin: bbin,
                            callee: bva,
                            via: via.clone(),
                        });
                    }

                    let overrides =
                        collect_descendants(tcls, mname, &sig, base.map(|(_, b, va)| (b, va)));
                    for (dbin, dva) in overrides {
                        if (dbin != caller_bin || !local_defines_tcls)
                            && dedup.insert((caller_bin, caller_va, site, dbin, dva))
                        {
                            out.push(CrossDexVCall {
                                caller_bin,
                                caller: caller_va,
                                site,
                                callee_bin: dbin,
                                callee: dva,
                                via: via.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// Precomputed DEX class-hierarchy call resolver:
/// - resolves `invoke-super` up the superclass chain
/// - resolves inherited methods (`Sub.foo` -> `Super.foo`) directly
/// - resolves single-implementation abstract/interface calls directly
/// - emits polymorphic multi-implementation virtual/interface targets as `DexVCall`s
pub struct DexCallResolver<'a> {
    dex: &'a DexFile,
    va_map: HashMap<usize, u64>,
    native_ids: HashMap<usize, String>,
    defined_classes: HashSet<&'a str>,
    super_of: HashMap<&'a str, &'a str>,
    children_of: HashMap<&'a str, Vec<&'a str>>,
    concrete_by_sig: HashMap<(&'a str, &'a str, usize), u64>,
    native_by_sig: HashMap<(&'a str, &'a str, usize), String>,
}

impl<'a> DexCallResolver<'a> {
    pub fn new(dex: &'a DexFile) -> Self {
        let va_map = dex.method_va_map();
        let mut native_ids: HashMap<usize, String> = HashMap::new();
        let mut defined_classes: HashSet<&'a str> = HashSet::with_capacity(dex.classes.len());
        let mut super_of: HashMap<&'a str, &'a str> = HashMap::with_capacity(dex.classes.len());
        let mut children_of: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
        let mut concrete_by_sig: HashMap<(&'a str, &'a str, usize), u64> = HashMap::new();
        let mut native_by_sig: HashMap<(&'a str, &'a str, usize), String> = HashMap::new();

        for cls in &dex.classes {
            let desc = cls.class_desc.as_str();
            defined_classes.insert(desc);
            if let Some(sup) = cls.superclass_desc.as_deref() {
                super_of.insert(desc, sup);
                children_of.entry(sup).or_default().push(desc);
            }
            for iface in &cls.interfaces {
                children_of.entry(iface.as_str()).or_default().push(desc);
            }
            for m in cls.all_methods() {
                let Some(mid) = dex.method_id(m) else {
                    continue;
                };
                if let Some(code) = &m.code {
                    concrete_by_sig.insert((desc, mid.name.as_str(), mid.proto_idx), code.code_offset);
                } else if (m.access_flags & super::ACC_NATIVE) != 0 {
                    let jni = super::jni_export_name(desc, &mid.name, None);
                    native_ids.insert(m.method_idx, jni.clone());
                    native_by_sig.insert((desc, mid.name.as_str(), mid.proto_idx), jni);
                }
            }
        }

        Self {
            dex,
            va_map,
            native_ids,
            defined_classes,
            super_of,
            children_of,
            concrete_by_sig,
            native_by_sig,
        }
    }

    /// Walk up the superclass chain starting at `start_class` to find the first
    /// concrete implementation of `(name, proto_idx)`.
    fn lookup_up_concrete(
        &self,
        start_class: &'a str,
        name: &'a str,
        proto_idx: usize,
    ) -> Option<u64> {
        let mut cur = start_class;
        for _ in 0..32 {
            if let Some(&va) = self.concrete_by_sig.get(&(cur, name, proto_idx)) {
                return Some(va);
            }
            cur = self.super_of.get(cur).copied()?;
        }
        None
    }

    /// Walk up the superclass chain starting at `start_class` to find an inherited `native` method.
    fn lookup_up_native(
        &self,
        start_class: &'a str,
        name: &'a str,
        proto_idx: usize,
    ) -> Option<&str> {
        let mut cur = start_class;
        for _ in 0..32 {
            if let Some(jni) = self.native_by_sig.get(&(cur, name, proto_idx)) {
                return Some(jni.as_str());
            }
            cur = self.super_of.get(cur).copied()?;
        }
        None
    }

    /// Collect concrete override implementations across subclasses / interface implementors
    /// of `root_class` (excluding `exclude_va` if already counted as the base target).
    fn collect_descendant_impls(
        &self,
        root_class: &'a str,
        name: &'a str,
        proto_idx: usize,
        exclude_va: Option<u64>,
    ) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        let mut seen_va: HashSet<u64> = HashSet::new();
        if let Some(v) = exclude_va {
            seen_va.insert(v);
        }
        let mut visited: HashSet<&str> = HashSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        visited.insert(root_class);
        if let Some(kids) = self.children_of.get(root_class) {
            for &k in kids {
                if visited.insert(k) {
                    queue.push_back(k);
                }
            }
        }
        while let Some(cls) = queue.pop_front() {
            if let Some(&va) = self.concrete_by_sig.get(&(cls, name, proto_idx))
                && seen_va.insert(va)
            {
                out.push(va);
                if out.len() > MAX_DEX_VCALL_TARGETS {
                    return out;
                }
            }
            if let Some(kids) = self.children_of.get(cls) {
                for &k in kids {
                    if visited.insert(k) {
                        queue.push_back(k);
                    }
                }
            }
        }
        out
    }

    /// Extract direct calls and polymorphic virtual/interface calls for one method.
    pub fn resolve_method_calls(
        &self,
        cls: &ClassDef,
        method: &EncodedMethod,
    ) -> (Vec<DexCall>, Vec<DexVCall>) {
        let Some(code) = &method.code else {
            return (Vec::new(), Vec::new());
        };
        let caller_va = code.code_offset;
        let mut calls = Vec::new();
        let mut vcalls = Vec::new();

        for insn in decode(&code.insns) {
            let midx = match insn.operand {
                Operand::Method(i) | Operand::MethodProto(i, _) => i as usize,
                _ => continue,
            };
            let site = code.code_offset + (insn.pc as u64) * 2;
            let Some(mid) = self.dex.methods.get(midx) else {
                continue;
            };
            let tcls = mid.class_desc.as_str();
            let mname = mid.name.as_str();
            let pidx = mid.proto_idx;

            // 1. JNI native method (direct or inherited)
            if let Some(jni) = self
                .native_ids
                .get(&midx)
                .map(String::as_str)
                .or_else(|| self.lookup_up_native(tcls, mname, pidx))
            {
                calls.push(DexCall {
                    site,
                    target: None,
                    import_lib: None,
                    import_name: Some(jni.to_string()),
                });
                continue;
            }

            let is_super = matches!(insn.opcode, 0x6f | 0x75);
            let is_virtual_or_iface = matches!(insn.opcode, 0x6e | 0x72 | 0x74 | 0x78);

            // 2. `invoke-super`: deterministic lookup starting at caller's superclass
            if is_super {
                let start = self
                    .super_of
                    .get(cls.class_desc.as_str())
                    .copied()
                    .unwrap_or(tcls);
                if let Some(va) = self.lookup_up_concrete(start, mname, pidx) {
                    calls.push(DexCall {
                        site,
                        target: Some(va),
                        import_lib: None,
                        import_name: None,
                    });
                    continue;
                }
            }

            // 3. `invoke-direct` / `invoke-static` (or exact non-virtual target)
            if !is_virtual_or_iface {
                if let Some(va) = self
                    .va_map
                    .get(&midx)
                    .copied()
                    .or_else(|| self.lookup_up_concrete(tcls, mname, pidx))
                {
                    calls.push(DexCall {
                        site,
                        target: Some(va),
                        import_lib: None,
                        import_name: None,
                    });
                    continue;
                }
            } else {
                // 4. `invoke-virtual` / `invoke-interface`:
                // Check concrete base/inherited target + subclass/implementor overrides.
                let base_va = self
                    .va_map
                    .get(&midx)
                    .copied()
                    .or_else(|| self.lookup_up_concrete(tcls, mname, pidx));
                let is_internal = self.defined_classes.contains(tcls);
                let overrides = if is_internal {
                    self.collect_descendant_impls(tcls, mname, pidx, base_va)
                } else {
                    Vec::new()
                };

                if let Some(bva) = base_va {
                    calls.push(DexCall {
                        site,
                        target: Some(bva),
                        import_lib: None,
                        import_name: None,
                    });
                    if !overrides.is_empty() {
                        let via = format!("{}.{mname}", short_class_name(tcls));
                        for &ova in overrides.iter().take(MAX_DEX_VCALL_TARGETS) {
                            vcalls.push(DexVCall {
                                caller: caller_va,
                                site,
                                callee: ova,
                                via: via.clone(),
                            });
                        }
                    }
                    continue;
                }

                if is_internal && !overrides.is_empty() {
                    if overrides.len() == 1 {
                        // Single concrete implementation in the DEX: treat as a direct call.
                        calls.push(DexCall {
                            site,
                            target: Some(overrides[0]),
                            import_lib: None,
                            import_name: None,
                        });
                    } else {
                        let via = format!("{}.{mname}", short_class_name(tcls));
                        for &ova in overrides.iter().take(MAX_DEX_VCALL_TARGETS) {
                            vcalls.push(DexVCall {
                                caller: caller_va,
                                site,
                                callee: ova,
                                via: via.clone(),
                            });
                        }
                    }
                    continue;
                }
            }

            // 5. External Android/JDK/library method
            let lib = format_class_name(tcls);
            let simple = short_class_name(tcls);
            calls.push(DexCall {
                site,
                target: None,
                import_lib: Some(lib),
                import_name: Some(format!("{simple}.{mname}")),
            });
        }

        (calls, vcalls)
    }

    /// Collect all polymorphic DEX virtual/interface calls across the entire DEX file.
    pub fn collect_all_vcalls(&self) -> Vec<DexVCall> {
        let mut all = Vec::new();
        for cls in &self.dex.classes {
            for m in cls.all_methods() {
                let (_, mut vc) = self.resolve_method_calls(cls, m);
                all.append(&mut vc);
            }
        }
        all
    }
}

/// Extract all `invoke-*` calls from a Dalvik method for Kire's call graph.
pub fn method_calls(
    dex: &DexFile,
    method: &EncodedMethod,
    va_map: &HashMap<usize, u64>,
) -> Vec<DexCall> {
    let Some(code) = &method.code else {
        return Vec::new();
    };
    let native_ids: HashMap<usize, String> = dex
        .classes
        .iter()
        .flat_map(|c| c.all_methods().map(move |m| (c, m)))
        .filter(|(_, m)| (m.access_flags & super::ACC_NATIVE) != 0)
        .filter_map(|(c, m)| {
            let mid = dex.method_id(m)?;
            Some((m.method_idx, super::jni_export_name(&c.class_desc, &mid.name, None)))
        })
        .collect();

    let mut out = Vec::new();
    for insn in decode(&code.insns) {
        let midx = match insn.operand {
            Operand::Method(i) | Operand::MethodProto(i, _) => i as usize,
            _ => continue,
        };
        let site = code.code_offset + (insn.pc as u64) * 2;
        if let Some(&target) = va_map.get(&midx) {
            out.push(DexCall {
                site,
                target: Some(target),
                import_lib: None,
                import_name: None,
            });
        } else if let Some(jni) = native_ids.get(&midx) {
            out.push(DexCall {
                site,
                target: None,
                import_lib: None,
                import_name: Some(jni.clone()),
            });
        } else if let Some(mid) = dex.methods.get(midx) {
            let lib = format_class_name(&mid.class_desc);
            let simple = short_class_name(&mid.class_desc);
            out.push(DexCall {
                site,
                target: None,
                import_lib: Some(lib),
                import_name: Some(format!("{simple}.{}", mid.name)),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Disassembler formatting (`dexdump` / `baksmali` style)
// ---------------------------------------------------------------------------

fn format_reg(r: u16, first_param: u16) -> String {
    if r >= first_param {
        format!("p{}", r - first_param)
    } else {
        format!("v{r}")
    }
}

fn format_method_ref(dex: &DexFile, idx: usize) -> String {
    let Some(m) = dex.methods.get(idx) else {
        return format!("method@{idx}");
    };
    let sig = dex
        .protos
        .get(m.proto_idx)
        .map(|p| format!("({}){}", p.params.concat(), p.return_type))
        .unwrap_or_else(|| "()V".to_string());
    format!("{}->{}{sig}", m.class_desc, m.name)
}

fn format_field_ref(dex: &DexFile, idx: usize) -> String {
    let Some(f) = dex.fields.get(idx) else {
        return format!("field@{idx}");
    };
    format!("{}->{}:{}", f.class_desc, f.name, f.type_desc)
}

fn smali_method_modifiers(flags: u32, is_iface: bool, mname: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let base = format_method_modifiers(flags, is_iface);
    if !base.is_empty() {
        parts.extend(base.split_whitespace());
    }
    if (flags & super::ACC_CONSTRUCTOR) != 0 || mname == "<init>" || mname == "<clinit>" {
        parts.push("constructor");
    }
    parts.join(" ")
}

fn smali_bytes_hex(insns: &[u16], pc: usize, len: usize) -> String {
    let show = len.min(5);
    let mut out = String::with_capacity(show * 6 + 2);
    for u in insns.get(pc..pc + show).unwrap_or(&[]) {
        let [lo, hi] = u.to_le_bytes();
        let _ = write!(out, "{lo:02x} {hi:02x} ");
    }
    if len > show {
        out.push_str(".. ");
    }
    out
}

/// Format a single Dalvik method's bytecode listing in Smali syntax (for Kire's CLI `-d`
/// and web server disassembly pane, with `addr:\tbytes\tsmali` rows for clickable call xrefs).
pub fn format_method_listing(dex: &DexFile, cls: &ClassDef, method: &EncodedMethod) -> String {
    let mut out = String::new();
    let mid = dex.method_id(method);
    let mname = mid.map(|m| m.name.as_str()).unwrap_or("<unknown>");
    let proto = mid.and_then(|m| dex.method_proto(m));
    let raw_sig = proto
        .map(|p| format!("({}){}", p.params.concat(), p.return_type))
        .unwrap_or_else(|| "()V".to_string());
    let mods = smali_method_modifiers(
        method.access_flags,
        (cls.access_flags & super::ACC_INTERFACE) != 0,
        mname,
    );
    let mod_prefix = if mods.is_empty() {
        String::new()
    } else {
        format!("{mods} ")
    };

    let _ = writeln!(out, ".method {mod_prefix}{mname}{raw_sig}");

    let Some(code) = &method.code else {
        if (method.access_flags & super::ACC_NATIVE) != 0 {
            let jni = super::jni_export_name(&cls.class_desc, mname, None);
            let _ = writeln!(out, "    # native JNI symbol: {jni}");
        }
        let _ = writeln!(out, ".end method");
        return out;
    };

    let first_param = code.registers_size.saturating_sub(code.ins_size);
    let _ = writeln!(out, "    .registers {}", code.registers_size);
    if let Some(dbg) = &code.debug_info {
        let mut pslot = if (method.access_flags & super::ACC_STATIC) != 0 {
            0u16
        } else {
            1u16
        };
        let pdescs: &[String] = proto.map(|p| p.params.as_slice()).unwrap_or(&[]);
        for (i, pname) in dbg.param_names.iter().enumerate() {
            if let Some(name) = pname
                && !name.is_empty()
            {
                let _ = writeln!(out, "    .param p{pslot}, \"{name}\"");
            }
            let w = pdescs.get(i).map(|d| super::type_reg_width(d)).unwrap_or(1);
            pslot = pslot.saturating_add(w);
        }
    }

    let decoded = decode(&code.insns);

    // Pre-collect branch, switch, payload, and try/catch labels so Smali targets match cleanly.
    let mut labels: HashMap<usize, Vec<String>> = HashMap::new();
    let mut payload_switch_pc: HashMap<usize, usize> = HashMap::new();
    let mut add_label = |pc: usize, lbl: String| {
        let entry = labels.entry(pc).or_default();
        if !entry.contains(&lbl) {
            entry.push(lbl);
        }
    };
    for insn in &decoded {
        match insn.operand {
            Operand::Branch(tgt) => {
                let prefix = if matches!(insn.opcode, 0x28..=0x2a) {
                    "goto"
                } else {
                    "cond"
                };
                add_label(tgt as usize, format!(":{prefix}_{tgt:04x}"));
            }
            Operand::Payload(tgt) => {
                let prefix = match insn.opcode {
                    0x2b => "pswitch_data",
                    0x2c => "sswitch_data",
                    0x26 => "array",
                    _ => "payload",
                };
                add_label(tgt as usize, format!(":{prefix}_{tgt:04x}"));
                if matches!(insn.opcode, 0x2b | 0x2c) {
                    payload_switch_pc.entry(tgt as usize).or_insert(insn.pc);
                }
                if insn.opcode == 0x2b
                    && let Some(cases) = decode_packed_switch(&code.insns, insn.pc, tgt as usize)
                {
                    for (_, ct) in cases {
                        add_label(ct as usize, format!(":pswitch_{ct:04x}"));
                    }
                } else if insn.opcode == 0x2c
                    && let Some(cases) = decode_sparse_switch(&code.insns, insn.pc, tgt as usize)
                {
                    for (_, ct) in cases {
                        add_label(ct as usize, format!(":sswitch_{ct:04x}"));
                    }
                }
            }
            _ => {}
        }
    }
    let mut try_ends: HashMap<usize, Vec<(usize, &super::TryItem)>> = HashMap::new();
    for (ti, t) in code.tries.iter().enumerate() {
        add_label(t.start_addr as usize, format!(":try_start_{ti}"));
        let end_pc = (t.start_addr as usize).saturating_add(t.insn_count as usize);
        try_ends.entry(end_pc).or_default().push((ti, t));
        for h in &t.handlers {
            add_label(h.addr as usize, format!(":catch_{:04x}", h.addr));
        }
        if let Some(ca) = t.catch_all_addr {
            add_label(ca as usize, format!(":catchall_{ca:04x}"));
        }
    }

    let lines_by_pc: HashMap<u32, u32> = code
        .debug_info
        .as_ref()
        .map(|d| d.line_numbers.iter().copied().collect())
        .unwrap_or_default();

    let emit_try_end = |out: &mut String, pc: usize| {
        if let Some(ends) = try_ends.get(&pc) {
            for (ti, t) in ends {
                let _ = writeln!(out, "    :try_end_{ti}");
                for h in &t.handlers {
                    let _ = writeln!(
                        out,
                        "    .catch {} {{:try_start_{ti} .. :try_end_{ti}}} :catch_{:04x}",
                        h.type_desc, h.addr
                    );
                }
                if let Some(ca) = t.catch_all_addr {
                    let _ = writeln!(
                        out,
                        "    .catchall {{:try_start_{ti} .. :try_end_{ti}}} :catchall_{ca:04x}"
                    );
                }
            }
        }
    };

    for insn in &decoded {
        emit_try_end(&mut out, insn.pc);
        if let Some(lbls) = labels.get(&insn.pc) {
            for lbl in lbls {
                let _ = writeln!(out, "    {lbl}");
            }
        }
        if let Some(&line) = lines_by_pc.get(&(insn.pc as u32)) {
            let _ = writeln!(out, "    .line {line}");
        }
        let va = code.code_offset + (insn.pc as u64) * 2;
        if let Operand::PseudoPayload(kind) = insn.operand {
            match kind {
                0x0100 => {
                    let sw_pc = payload_switch_pc.get(&insn.pc).copied().unwrap_or(insn.pc);
                    if let Some(cases) = decode_packed_switch(&code.insns, sw_pc, insn.pc) {
                        let first = cases.first().map(|c| c.0).unwrap_or(0);
                        let _ = writeln!(out, "    .packed-switch {first:#x}");
                        for (k, ct) in cases.iter().take(64) {
                            let _ = writeln!(out, "        :pswitch_{ct:04x}  # case {k}");
                        }
                        if cases.len() > 64 {
                            let _ = writeln!(out, "        # ... {} more cases", cases.len() - 64);
                        }
                        let _ = writeln!(out, "    .end packed-switch");
                    } else {
                        let _ = writeln!(out, "    .packed-switch  # {} code units @ {va:#x}", insn.len);
                    }
                }
                0x0200 => {
                    let sw_pc = payload_switch_pc.get(&insn.pc).copied().unwrap_or(insn.pc);
                    if let Some(cases) = decode_sparse_switch(&code.insns, sw_pc, insn.pc) {
                        let _ = writeln!(out, "    .sparse-switch");
                        for (k, ct) in cases.iter().take(64) {
                            let _ = writeln!(out, "        {k:#x} -> :sswitch_{ct:04x}");
                        }
                        if cases.len() > 64 {
                            let _ = writeln!(out, "        # ... {} more cases", cases.len() - 64);
                        }
                        let _ = writeln!(out, "    .end sparse-switch");
                    } else {
                        let _ = writeln!(out, "    .sparse-switch  # {} code units @ {va:#x}", insn.len);
                    }
                }
                0x0300 => {
                    if let Some((width, raw)) = decode_fill_array_data(&code.insns, insn.pc) {
                        let _ = writeln!(out, "    .array-data {width}");
                        let w = width as usize;
                        let count = raw.len() / w.max(1);
                        let shown = count.min(64);
                        for i in 0..shown {
                            let sl = &raw[i * w..(i + 1) * w];
                            let elem = match w {
                                1 => format!("{:#04x}t", sl[0]),
                                2 => {
                                    let v = u16::from_le_bytes([sl[0], sl[1]]);
                                    format!("{v:#06x}s")
                                }
                                4 => {
                                    let v = u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]);
                                    format!("{v:#010x}")
                                }
                                8 => {
                                    let v = u64::from_le_bytes([
                                        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
                                    ]);
                                    format!("{v:#018x}L")
                                }
                                _ => String::new(),
                            };
                            let _ = writeln!(out, "        {elem}");
                        }
                        if count > shown {
                            let _ = writeln!(out, "        # ... {} more elements", count - shown);
                        }
                        let _ = writeln!(out, "    .end array-data");
                    } else {
                        let _ = writeln!(out, "    .array-data     # {} code units @ {va:#x}", insn.len);
                    }
                }
                _ => {
                    let _ = writeln!(
                        out,
                        "    # {} ({} units, kind={kind:#06x}) @ {va:#x}",
                        insn.mnemonic, insn.len
                    );
                }
            }
            continue;
        }
        let regs_part = if insn.is_range {
            if let (Some(&first), Some(&last)) = (insn.regs.first(), insn.regs.last()) {
                format!(
                    "{{{} .. {}}}",
                    format_reg(first, first_param),
                    format_reg(last, first_param)
                )
            } else {
                "{}".to_string()
            }
        } else if matches!(insn.opcode, 0x24 | 0x6e..=0x72 | 0xfa | 0xfc) {
            let rs: Vec<String> = insn.regs.iter().map(|&r| format_reg(r, first_param)).collect();
            format!("{{{}}}", rs.join(", "))
        } else {
            insn.regs
                .iter()
                .map(|&r| format_reg(r, first_param))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let op_part = match insn.operand {
            Operand::None => String::new(),
            Operand::Lit(v) => {
                if v < 0 {
                    format!("-{:#x}", v.unsigned_abs())
                } else {
                    format!("{v:#x}")
                }
            }
            Operand::Branch(tgt) => {
                let prefix = if matches!(insn.opcode, 0x28..=0x2a) {
                    "goto"
                } else {
                    "cond"
                };
                format!(":{prefix}_{tgt:04x}")
            }
            Operand::Payload(tgt) => {
                let prefix = match insn.opcode {
                    0x2b => "pswitch_data",
                    0x2c => "sswitch_data",
                    0x26 => "array",
                    _ => "payload",
                };
                format!(":{prefix}_{tgt:04x}")
            }
            Operand::String(idx) => dex
                .strings
                .get(idx as usize)
                .map(|s| format_java_string(s))
                .unwrap_or_else(|| format!("string@{idx}")),
            Operand::Type(idx) => dex
                .types
                .get(idx as usize)
                .cloned()
                .unwrap_or_else(|| format!("type@{idx}")),
            Operand::Field(idx) => format_field_ref(dex, idx as usize),
            Operand::Method(idx) => format_method_ref(dex, idx as usize),
            Operand::Proto(idx) => format!("proto@{idx}"),
            Operand::MethodProto(midx, pidx) => {
                format!("{}, proto@{pidx}", format_method_ref(dex, midx as usize))
            }
            Operand::PseudoPayload(_) => String::new(),
        };

        let args = match (regs_part.is_empty(), op_part.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!(" {regs_part}"),
            (true, false) => format!(" {op_part}"),
            (false, false) => format!(" {regs_part}, {op_part}"),
        };
        let hex_bytes = smali_bytes_hex(&code.insns, insn.pc, insn.len);
        let _ = writeln!(out, "  {va:x}:\t{hex_bytes:<18}\t{}{args}", insn.mnemonic);
    }

    emit_try_end(&mut out, code.insns.len());
    let _ = writeln!(out, ".end method");
    let _ = ACC_STATIC;
    out
}

/// Disassemble a single class from a DEX file in Smali syntax.
pub fn format_class_disasm(dex: &DexFile, cls: &ClassDef) -> String {
    let mut out = String::new();
    let mods = format_class_modifiers(cls.access_flags);
    let smali_mods: Vec<&str> = mods
        .split_whitespace()
        .filter(|&w| w != "class")
        .collect();
    if smali_mods.is_empty() {
        let _ = writeln!(out, ".class {}", cls.class_desc);
    } else {
        let _ = writeln!(out, ".class {} {}", smali_mods.join(" "), cls.class_desc);
    }
    if let Some(sup) = &cls.superclass_desc {
        let _ = writeln!(out, ".super {sup}");
    }
    if let Some(src) = &cls.source_file {
        let _ = writeln!(out, ".source \"{src}\"");
    }
    for iface in &cls.interfaces {
        let _ = writeln!(out, ".implements {iface}");
    }
    for fld in cls.all_fields() {
        if let Some(fid) = dex.field_id(fld) {
            let fm = format_field_modifiers(fld.access_flags);
            let fp = if fm.is_empty() { String::new() } else { format!("{fm} ") };
            let _ = writeln!(out, ".field {fp}{}:{}", fid.name, fid.type_desc);
        }
    }
    for m in cls.all_methods() {
        out.push('\n');
        out.push_str(&format_method_listing(dex, cls, m));
    }
    out
}

/// Disassemble an entire `.dex` file.
pub fn format_dex_disasm(dex: &DexFile) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; Dalvik DEX v{} ({} classes, {} methods, {} strings)\n",
        dex.version,
        dex.classes.len(),
        dex.total_code_methods(),
        dex.strings.len()
    );
    for (i, cls) in dex.classes.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&format_class_disasm(dex, cls));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_core_dalvik_formats_and_switch_and_array_payloads() {
        // 0: const/4 v0, 5        (0x5012)
        // 1: const/16 v1, 300     (0x0113, 0x012c)
        // 3: add-int v2, v0, v1   (0x0290, 0x0100)
        // 5: packed-switch v2, +4 -> payload at pc 9 (0x022b, 0x0004, 0x0000)
        // 8: return v2            (0x020f)
        // 9: packed-switch-payload: ident=0x0100, size=2, first_key=10, targets=[+3 (pc 8), +3 (pc 8)]
        let insns: Vec<u16> = vec![
            0x5012,
            0x0113, 300,
            0x0290, 0x0100,
            0x022b, 4, 0,
            0x020f,
            0x0100, 2, 10, 0, 3, 0, 3, 0,
        ];
        let decoded = decode(&insns);
        assert_eq!(decoded.len(), 6);
        assert_eq!(decoded[0].mnemonic, "const/4");
        assert_eq!(decoded[0].operand, Operand::Lit(5));
        assert_eq!(decoded[1].mnemonic, "const/16");
        assert_eq!(decoded[1].operand, Operand::Lit(300));
        assert_eq!(decoded[2].mnemonic, "add-int");
        assert_eq!(decoded[2].regs, vec![2, 0, 1]);
        assert_eq!(decoded[3].mnemonic, "packed-switch");
        assert_eq!(decoded[3].operand, Operand::Payload(9));
        assert_eq!(decoded[4].mnemonic, "return");
        assert_eq!(decoded[5].mnemonic, ".packed-switch-payload");

        let cases = decode_packed_switch(&insns, 5, 9).expect("packed switch");
        assert_eq!(cases, vec![(10, 8), (11, 8)]);

        // Array payload: width=4, count=2, values=[1, 2]
        let arr: Vec<u16> = vec![0x0300, 4, 2, 0, 1, 0, 2, 0];
        let (w, raw) = decode_fill_array_data(&arr, 0).expect("array payload");
        assert_eq!(w, 4);
        assert_eq!(raw, vec![1, 0, 0, 0, 2, 0, 0, 0]);
    }

    #[test]
    fn resolves_dex_inheritance_and_polymorphic_vcalls() {
        use super::super::{
            ACC_ABSTRACT, ACC_PUBLIC, ClassDef, CodeItem, DexFile, EncodedMethod, MethodId, ProtoId,
        };

        // Construct a 3-class hierarchy directly:
        //   abstract class Base { void baseOnly() {...}; abstract void poly(); }
        //   class SubA extends Base { void poly() {...}; void caller() { this.baseOnly(); ((Base)this).poly(); } }
        //   class SubB extends Base { void poly() {...}; }
        let mk_code = |off: u64, insns: Vec<u16>| CodeItem {
            registers_size: 1,
            ins_size: 1,
            outs_size: 1,
            code_offset: off,
            insns,
            tries: Vec::new(),
            debug_info: None,
        };
        let methods = vec![
            MethodId { class_desc: "LBase;".into(), proto_idx: 0, name: "baseOnly".into() }, // 0
            MethodId { class_desc: "LBase;".into(), proto_idx: 0, name: "poly".into() },     // 1 (abstract)
            MethodId { class_desc: "LSubA;".into(), proto_idx: 0, name: "baseOnly".into() }, // 2 (inherited ref)
            MethodId { class_desc: "LSubA;".into(), proto_idx: 0, name: "poly".into() },     // 3
            MethodId { class_desc: "LSubA;".into(), proto_idx: 0, name: "caller".into() },   // 4
            MethodId { class_desc: "LSubB;".into(), proto_idx: 0, name: "poly".into() },     // 5
        ];
        // SubA.caller:
        //   pc 0: invoke-virtual {v0}, method@2 (LSubA;->baseOnly) [0x106e, 2, 0x0000]
        //   pc 3: invoke-virtual {v0}, method@1 (LBase;->poly)     [0x106e, 1, 0x0000]
        //   pc 6: return-void                                      [0x000e]
        let dex = DexFile {
            version: "035".into(),
            big_endian: false,
            file_size: 0,
            strings: Vec::new(),
            types: Vec::new(),
            protos: vec![ProtoId { shorty: "V".into(), return_type: "V".into(), params: Vec::new() }],
            fields: Vec::new(),
            methods,
            classes: vec![
                ClassDef {
                    class_idx: 0,
                    class_desc: "LBase;".into(),
                    access_flags: ACC_PUBLIC | ACC_ABSTRACT,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![
                        EncodedMethod {
                            method_idx: 0,
                            access_flags: ACC_PUBLIC,
                            code: Some(mk_code(0x100, vec![0x000e])),
                            annotations: Vec::new(),
                        },
                        EncodedMethod {
                            method_idx: 1,
                            access_flags: ACC_PUBLIC | ACC_ABSTRACT,
                            code: None,
                            annotations: Vec::new(),
                        },
                    ],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 1,
                    class_desc: "LSubA;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("LBase;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![
                        EncodedMethod {
                            method_idx: 3,
                            access_flags: ACC_PUBLIC,
                            code: Some(mk_code(0x200, vec![0x000e])),
                            annotations: Vec::new(),
                        },
                        EncodedMethod {
                            method_idx: 4,
                            access_flags: ACC_PUBLIC,
                            code: Some(mk_code(0x300, vec![0x106e, 2, 0x0000, 0x106e, 1, 0x0000, 0x000e])),
                            annotations: Vec::new(),
                        },
                    ],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 2,
                    class_desc: "LSubB;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("LBase;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 5,
                        access_flags: ACC_PUBLIC,
                        code: Some(mk_code(0x400, vec![0x000e])),
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
            ],
        };

        let resolver = DexCallResolver::new(&dex);
        let (calls, vcalls) = resolver.resolve_method_calls(&dex.classes[1], &dex.classes[1].virtual_methods[1]);
        // `LSubA;->baseOnly()` resolved directly up the superclass chain to `Base.baseOnly` @ 0x100
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target, Some(0x100));
        // `LBase;->poly()` resolved polymorphically to both `SubA.poly` @ 0x200 and `SubB.poly` @ 0x400
        assert_eq!(vcalls.len(), 2);
        let callees: Vec<u64> = vcalls.iter().map(|v| v.callee).collect();
        assert!(callees.contains(&0x200) && callees.contains(&0x400), "{vcalls:?}");
        assert!(vcalls.iter().all(|v| v.via == "Base.poly"));
    }

    #[test]
    fn resolves_cross_dex_vcalls_and_inherited_calls() {
        use super::super::{
            ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC, ClassDef, CodeItem, DexFile, EncodedMethod,
            MethodId, ProtoId,
        };

        let mk_code = |off: u64, insns: Vec<u16>| CodeItem {
            registers_size: 3,
            ins_size: 3,
            outs_size: 1,
            code_offset: off,
            insns,
            tries: Vec::new(),
            debug_info: None,
        };

        // DEX 1 (bin 10): interface Worker { void run(); }, class Base { void baseOnly(); },
        //   class Caller { void go(Worker v1, Sub v2) { v1.run(); v2.baseOnly(); } }
        let dex1 = DexFile {
            version: "035".into(),
            big_endian: false,
            file_size: 0,
            strings: Vec::new(),
            types: Vec::new(),
            protos: vec![ProtoId {
                shorty: "V".into(),
                return_type: "V".into(),
                params: Vec::new(),
            }],
            fields: Vec::new(),
            methods: vec![
                MethodId { class_desc: "LWorker;".into(), proto_idx: 0, name: "run".into() },      // 0
                MethodId { class_desc: "LBase;".into(), proto_idx: 0, name: "baseOnly".into() },   // 1
                MethodId { class_desc: "LSub;".into(), proto_idx: 0, name: "baseOnly".into() },    // 2
                MethodId { class_desc: "LCaller;".into(), proto_idx: 0, name: "go".into() },       // 3
            ],
            classes: vec![
                ClassDef {
                    class_idx: 0,
                    class_desc: "LWorker;".into(),
                    access_flags: ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 0,
                        access_flags: ACC_PUBLIC | ACC_ABSTRACT,
                        code: None,
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 1,
                    class_desc: "LBase;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 1,
                        access_flags: ACC_PUBLIC,
                        code: Some(mk_code(0x100, vec![0x000e])),
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 2,
                    class_desc: "LCaller;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 3,
                        access_flags: ACC_PUBLIC,
                        // 0: invoke-interface {v1}, method@0 (Worker.run)
                        // 3: invoke-virtual {v2}, method@2 (Sub.baseOnly)
                        // 6: return-void
                        code: Some(mk_code(
                            0x200,
                            vec![0x1072, 0, 0x0001, 0x106e, 2, 0x0002, 0x000e],
                        )),
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
            ],
        };

        // DEX 2 (bin 20): ImplA implements Worker, ImplB implements Worker, Sub extends Base
        let dex2 = DexFile {
            version: "035".into(),
            big_endian: false,
            file_size: 0,
            strings: Vec::new(),
            types: Vec::new(),
            protos: vec![ProtoId {
                shorty: "V".into(),
                return_type: "V".into(),
                params: Vec::new(),
            }],
            fields: Vec::new(),
            methods: vec![
                MethodId { class_desc: "LImplA;".into(), proto_idx: 0, name: "run".into() },
                MethodId { class_desc: "LImplB;".into(), proto_idx: 0, name: "run".into() },
            ],
            classes: vec![
                ClassDef {
                    class_idx: 0,
                    class_desc: "LImplA;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: vec!["LWorker;".into()],
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 0,
                        access_flags: ACC_PUBLIC,
                        code: Some(mk_code(0x500, vec![0x000e])),
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 1,
                    class_desc: "LImplB;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("Ljava/lang/Object;".into()),
                    interfaces: vec!["LWorker;".into()],
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: vec![EncodedMethod {
                        method_idx: 1,
                        access_flags: ACC_PUBLIC,
                        code: Some(mk_code(0x600, vec![0x000e])),
                        annotations: Vec::new(),
                    }],
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
                ClassDef {
                    class_idx: 2,
                    class_desc: "LSub;".into(),
                    access_flags: ACC_PUBLIC,
                    superclass_desc: Some("LBase;".into()),
                    interfaces: Vec::new(),
                    source_file: None,
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: Vec::new(),
                    virtual_methods: Vec::new(),
                    static_values: Vec::new(),
                    annotations: Vec::new(),
                },
            ],
        };

        let vcs = collect_cross_dex_vcalls(&[(10, &dex1), (20, &dex2)]);
        assert!(
            vcs.iter().any(|v| v.caller_bin == 10 && v.callee_bin == 20 && v.callee == 0x500 && v.via == "Worker.run"),
            "missing ImplA.run cross-DEX vcall: {vcs:?}"
        );
        assert!(
            vcs.iter().any(|v| v.caller_bin == 10 && v.callee_bin == 20 && v.callee == 0x600 && v.via == "Worker.run"),
            "missing ImplB.run cross-DEX vcall: {vcs:?}"
        );
        assert!(
            vcs.iter().any(|v| v.caller_bin == 10 && v.callee_bin == 10 && v.callee == 0x100 && v.via == "Sub.baseOnly"),
            "missing Sub.baseOnly cross-DEX inherited vcall: {vcs:?}"
        );
    }
}
