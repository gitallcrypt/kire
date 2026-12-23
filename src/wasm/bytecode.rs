//! WebAssembly instruction decoder, WAT disassembler, and call extractor.

use super::{Reader, ValType, WasmFunc, WasmModule};

/// Block result type (`block`, `loop`, `if`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    Empty,
    Val(ValType),
    TypeIdx(u32),
}

/// Memory operand (`align`, `offset`).
#[derive(Debug, Clone, Copy)]
pub struct MemArg {
    pub align: u32,
    pub offset: u32,
}

/// Catch clause in a Wasm 3.0 `try_table` instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchClause {
    Catch(u32, u32),    // (tag_idx, label_depth)
    CatchRef(u32, u32), // (tag_idx, label_depth)
    CatchAll(u32),      // (label_depth)
    CatchAllRef(u32),   // (label_depth)
}

/// Decoded WebAssembly instruction.
#[derive(Debug, Clone)]
pub enum Op {
    Unreachable,
    Nop,
    Block(BlockType),
    Loop(BlockType),
    If(BlockType),
    Else,
    Try(BlockType),
    Catch(u32),
    CatchAll,
    Delegate(u32),
    Throw(u32),
    Rethrow(u32),
    ThrowRef,
    TryTable(BlockType, Vec<CatchClause>),
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect(u32, u32),
    ReturnCall(u32),
    ReturnCallIndirect(u32, u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    // Memory loads/stores
    Load(&'static str, MemArg),
    Store(&'static str, MemArg),
    MemorySize,
    MemoryGrow,
    // Constants
    I32Const(i32),
    I64Const(i64),
    F32Const(f32),
    F64Const(f64),
    // Unary / binary / comparison / conversion by WAT mnemonic
    Unary(&'static str),
    Binary(&'static str),
    // Bulk memory (`0xFC` sub-opcodes)
    MemoryCopy,
    MemoryFill,
    // Fallback for SIMD or future extensions
    Other(String),
}

/// A decoded instruction with its byte offset inside the function body.
#[derive(Debug, Clone)]
pub struct Insn {
    pub offset: usize,
    pub op: Op,
}

fn read_block_type(r: &mut Reader<'_>) -> Result<BlockType, String> {
    let b = r.u8()?;
    if b == 0x40 {
        Ok(BlockType::Empty)
    } else if let Some(vt) = ValType::from_byte(b) {
        Ok(BlockType::Val(vt))
    } else {
        // Signed 33-bit LEB128 type index; rewind 1 byte
        r.pos -= 1;
        let idx = r.i32()?;
        Ok(BlockType::TypeIdx(idx as u32))
    }
}

fn read_memarg(r: &mut Reader<'_>) -> Result<MemArg, String> {
    let align = r.u32()?;
    let offset = r.u32()?;
    Ok(MemArg { align, offset })
}

/// Decode all instructions in a WASM function body.
pub fn decode(body: &[u8]) -> Vec<Insn> {
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    while !r.eof() {
        let offset = r.pos;
        let Ok(b) = r.u8() else { break };
        let op = match decode_one(b, &mut r) {
            Ok(op) => op,
            Err(_) => break,
        };
        out.push(Insn { offset, op });
    }
    out
}

fn decode_one(b: u8, r: &mut Reader<'_>) -> Result<Op, String> {
    Ok(match b {
        0x00 => Op::Unreachable,
        0x01 => Op::Nop,
        0x02 => Op::Block(read_block_type(r)?),
        0x03 => Op::Loop(read_block_type(r)?),
        0x04 => Op::If(read_block_type(r)?),
        0x05 => Op::Else,
        0x06 => Op::Try(read_block_type(r)?),
        0x07 => Op::Catch(r.u32()?),
        0x08 => Op::Throw(r.u32()?),
        0x09 => Op::Rethrow(r.u32()?),
        0x0a => Op::ThrowRef,
        0x0b => Op::End,
        0x0c => Op::Br(r.u32()?),
        0x0d => Op::BrIf(r.u32()?),
        0x0e => {
            let n = r.u32()? as usize;
            let mut targets = Vec::with_capacity(n.min(4096));
            for _ in 0..n {
                targets.push(r.u32()?);
            }
            let def = r.u32()?;
            Op::BrTable(targets, def)
        }
        0x0f => Op::Return,
        0x10 => Op::Call(r.u32()?),
        0x11 => {
            let tidx = r.u32()?;
            let tbl = r.u32()?;
            Op::CallIndirect(tidx, tbl)
        }
        0x12 => Op::ReturnCall(r.u32()?),
        0x13 => {
            let tidx = r.u32()?;
            let tbl = r.u32()?;
            Op::ReturnCallIndirect(tidx, tbl)
        }
        0x18 => Op::Delegate(r.u32()?),
        0x19 => Op::CatchAll,
        0x1a => Op::Drop,
        0x1b => Op::Select,
        0x1c => {
            let n = r.u32()?;
            for _ in 0..n {
                let _ = r.u8()?;
            }
            Op::Select
        }
        0x1f => {
            let bt = read_block_type(r)?;
            let n = r.u32()? as usize;
            let mut clauses = Vec::with_capacity(n.min(256));
            for _ in 0..n {
                let kind = r.u8()?;
                let cl = match kind {
                    0x00 => CatchClause::Catch(r.u32()?, r.u32()?),
                    0x01 => CatchClause::CatchRef(r.u32()?, r.u32()?),
                    0x02 => CatchClause::CatchAll(r.u32()?),
                    0x03 => CatchClause::CatchAllRef(r.u32()?),
                    _ => return Err(format!("unknown try_table catch kind 0x{kind:02x}")),
                };
                clauses.push(cl);
            }
            Op::TryTable(bt, clauses)
        }
        0x20 => Op::LocalGet(r.u32()?),
        0x21 => Op::LocalSet(r.u32()?),
        0x22 => Op::LocalTee(r.u32()?),
        0x23 => Op::GlobalGet(r.u32()?),
        0x24 => Op::GlobalSet(r.u32()?),
        0x25 => Op::Other(format!("table.get {}", r.u32()?)),
        0x26 => Op::Other(format!("table.set {}", r.u32()?)),
        // Memory loads
        0x28 => Op::Load("i32.load", read_memarg(r)?),
        0x29 => Op::Load("i64.load", read_memarg(r)?),
        0x2a => Op::Load("f32.load", read_memarg(r)?),
        0x2b => Op::Load("f64.load", read_memarg(r)?),
        0x2c => Op::Load("i32.load8_s", read_memarg(r)?),
        0x2d => Op::Load("i32.load8_u", read_memarg(r)?),
        0x2e => Op::Load("i32.load16_s", read_memarg(r)?),
        0x2f => Op::Load("i32.load16_u", read_memarg(r)?),
        0x30 => Op::Load("i64.load8_s", read_memarg(r)?),
        0x31 => Op::Load("i64.load8_u", read_memarg(r)?),
        0x32 => Op::Load("i64.load16_s", read_memarg(r)?),
        0x33 => Op::Load("i64.load16_u", read_memarg(r)?),
        0x34 => Op::Load("i64.load32_s", read_memarg(r)?),
        0x35 => Op::Load("i64.load32_u", read_memarg(r)?),
        // Memory stores
        0x36 => Op::Store("i32.store", read_memarg(r)?),
        0x37 => Op::Store("i64.store", read_memarg(r)?),
        0x38 => Op::Store("f32.store", read_memarg(r)?),
        0x39 => Op::Store("f64.store", read_memarg(r)?),
        0x3a => Op::Store("i32.store8", read_memarg(r)?),
        0x3b => Op::Store("i32.store16", read_memarg(r)?),
        0x3c => Op::Store("i64.store8", read_memarg(r)?),
        0x3d => Op::Store("i64.store16", read_memarg(r)?),
        0x3e => Op::Store("i64.store32", read_memarg(r)?),
        0x3f => {
            let _ = r.u8()?;
            Op::MemorySize
        }
        0x40 => {
            let _ = r.u8()?;
            Op::MemoryGrow
        }
        // Constants
        0x41 => Op::I32Const(r.i32()?),
        0x42 => Op::I64Const(r.i64()?),
        0x43 => Op::F32Const(r.f32()?),
        0x44 => Op::F64Const(r.f64()?),
        // i32 comparisons
        0x45 => Op::Unary("i32.eqz"),
        0x46 => Op::Binary("i32.eq"),
        0x47 => Op::Binary("i32.ne"),
        0x48 => Op::Binary("i32.lt_s"),
        0x49 => Op::Binary("i32.lt_u"),
        0x4a => Op::Binary("i32.gt_s"),
        0x4b => Op::Binary("i32.gt_u"),
        0x4c => Op::Binary("i32.le_s"),
        0x4d => Op::Binary("i32.le_u"),
        0x4e => Op::Binary("i32.ge_s"),
        0x4f => Op::Binary("i32.ge_u"),
        // i64 comparisons
        0x50 => Op::Unary("i64.eqz"),
        0x51 => Op::Binary("i64.eq"),
        0x52 => Op::Binary("i64.ne"),
        0x53 => Op::Binary("i64.lt_s"),
        0x54 => Op::Binary("i64.lt_u"),
        0x55 => Op::Binary("i64.gt_s"),
        0x56 => Op::Binary("i64.gt_u"),
        0x57 => Op::Binary("i64.le_s"),
        0x58 => Op::Binary("i64.le_u"),
        0x59 => Op::Binary("i64.ge_s"),
        0x5a => Op::Binary("i64.ge_u"),
        // f32 comparisons
        0x5b => Op::Binary("f32.eq"),
        0x5c => Op::Binary("f32.ne"),
        0x5d => Op::Binary("f32.lt"),
        0x5e => Op::Binary("f32.gt"),
        0x5f => Op::Binary("f32.le"),
        0x60 => Op::Binary("f32.ge"),
        // f64 comparisons
        0x61 => Op::Binary("f64.eq"),
        0x62 => Op::Binary("f64.ne"),
        0x63 => Op::Binary("f64.lt"),
        0x64 => Op::Binary("f64.gt"),
        0x65 => Op::Binary("f64.le"),
        0x66 => Op::Binary("f64.ge"),
        // i32 numeric
        0x67 => Op::Unary("i32.clz"),
        0x68 => Op::Unary("i32.ctz"),
        0x69 => Op::Unary("i32.popcnt"),
        0x6a => Op::Binary("i32.add"),
        0x6b => Op::Binary("i32.sub"),
        0x6c => Op::Binary("i32.mul"),
        0x6d => Op::Binary("i32.div_s"),
        0x6e => Op::Binary("i32.div_u"),
        0x6f => Op::Binary("i32.rem_s"),
        0x70 => Op::Binary("i32.rem_u"),
        0x71 => Op::Binary("i32.and"),
        0x72 => Op::Binary("i32.or"),
        0x73 => Op::Binary("i32.xor"),
        0x74 => Op::Binary("i32.shl"),
        0x75 => Op::Binary("i32.shr_s"),
        0x76 => Op::Binary("i32.shr_u"),
        0x77 => Op::Binary("i32.rotl"),
        0x78 => Op::Binary("i32.rotr"),
        // i64 numeric
        0x79 => Op::Unary("i64.clz"),
        0x7a => Op::Unary("i64.ctz"),
        0x7b => Op::Unary("i64.popcnt"),
        0x7c => Op::Binary("i64.add"),
        0x7d => Op::Binary("i64.sub"),
        0x7e => Op::Binary("i64.mul"),
        0x7f => Op::Binary("i64.div_s"),
        0x80 => Op::Binary("i64.div_u"),
        0x81 => Op::Binary("i64.rem_s"),
        0x82 => Op::Binary("i64.rem_u"),
        0x83 => Op::Binary("i64.and"),
        0x84 => Op::Binary("i64.or"),
        0x85 => Op::Binary("i64.xor"),
        0x86 => Op::Binary("i64.shl"),
        0x87 => Op::Binary("i64.shr_s"),
        0x88 => Op::Binary("i64.shr_u"),
        0x89 => Op::Binary("i64.rotl"),
        0x8a => Op::Binary("i64.rotr"),
        // f32 numeric
        0x8b => Op::Unary("f32.abs"),
        0x8c => Op::Unary("f32.neg"),
        0x8d => Op::Unary("f32.ceil"),
        0x8e => Op::Unary("f32.floor"),
        0x8f => Op::Unary("f32.trunc"),
        0x90 => Op::Unary("f32.nearest"),
        0x91 => Op::Unary("f32.sqrt"),
        0x92 => Op::Binary("f32.add"),
        0x93 => Op::Binary("f32.sub"),
        0x94 => Op::Binary("f32.mul"),
        0x95 => Op::Binary("f32.div"),
        0x96 => Op::Binary("f32.min"),
        0x97 => Op::Binary("f32.max"),
        0x98 => Op::Binary("f32.copysign"),
        // f64 numeric
        0x99 => Op::Unary("f64.abs"),
        0x9a => Op::Unary("f64.neg"),
        0x9b => Op::Unary("f64.ceil"),
        0x9c => Op::Unary("f64.floor"),
        0x9d => Op::Unary("f64.trunc"),
        0x9e => Op::Unary("f64.nearest"),
        0x9f => Op::Unary("f64.sqrt"),
        0xa0 => Op::Binary("f64.add"),
        0xa1 => Op::Binary("f64.sub"),
        0xa2 => Op::Binary("f64.mul"),
        0xa3 => Op::Binary("f64.div"),
        0xa4 => Op::Binary("f64.min"),
        0xa5 => Op::Binary("f64.max"),
        0xa6 => Op::Binary("f64.copysign"),
        // Conversions
        0xa7 => Op::Unary("i32.wrap_i64"),
        0xa8 => Op::Unary("i32.trunc_f32_s"),
        0xa9 => Op::Unary("i32.trunc_f32_u"),
        0xaa => Op::Unary("i32.trunc_f64_s"),
        0xab => Op::Unary("i32.trunc_f64_u"),
        0xac => Op::Unary("i64.extend_i32_s"),
        0xad => Op::Unary("i64.extend_i32_u"),
        0xae => Op::Unary("i64.trunc_f32_s"),
        0xaf => Op::Unary("i64.trunc_f32_u"),
        0xb0 => Op::Unary("i64.trunc_f64_s"),
        0xb1 => Op::Unary("i64.trunc_f64_u"),
        0xb2 => Op::Unary("f32.convert_i32_s"),
        0xb3 => Op::Unary("f32.convert_i32_u"),
        0xb4 => Op::Unary("f32.convert_i64_s"),
        0xb5 => Op::Unary("f32.convert_i64_u"),
        0xb6 => Op::Unary("f32.demote_f64"),
        0xb7 => Op::Unary("f64.convert_i32_s"),
        0xb8 => Op::Unary("f64.convert_i32_u"),
        0xb9 => Op::Unary("f64.convert_i64_s"),
        0xba => Op::Unary("f64.convert_i64_u"),
        0xbb => Op::Unary("f64.promote_f32"),
        0xbc => Op::Unary("i32.reinterpret_f32"),
        0xbd => Op::Unary("i64.reinterpret_f64"),
        0xbe => Op::Unary("f32.reinterpret_i32"),
        0xbf => Op::Unary("f64.reinterpret_i64"),
        // Sign-extension ops
        0xc0 => Op::Unary("i32.extend8_s"),
        0xc1 => Op::Unary("i32.extend16_s"),
        0xc2 => Op::Unary("i64.extend8_s"),
        0xc3 => Op::Unary("i64.extend16_s"),
        0xc4 => Op::Unary("i64.extend32_s"),
        // Reference types
        0xd0 => {
            let ht = r.i32()?;
            Op::Other(format!("ref.null {ht}"))
        }
        0xd1 => Op::Unary("ref.is_null"),
        0xd2 => Op::Other(format!("ref.func {}", r.u32()?)),
        // 0xFC prefix: saturating truncations, bulk memory & table ops
        0xfc => {
            let sub = r.u32()?;
            match sub {
                0 => Op::Unary("i32.trunc_sat_f32_s"),
                1 => Op::Unary("i32.trunc_sat_f32_u"),
                2 => Op::Unary("i32.trunc_sat_f64_s"),
                3 => Op::Unary("i32.trunc_sat_f64_u"),
                4 => Op::Unary("i64.trunc_sat_f32_s"),
                5 => Op::Unary("i64.trunc_sat_f32_u"),
                6 => Op::Unary("i64.trunc_sat_f64_s"),
                7 => Op::Unary("i64.trunc_sat_f64_u"),
                8 => {
                    let _seg = r.u32()?;
                    let _mem = r.u8()?;
                    Op::Other("memory.init".into())
                }
                9 => {
                    let _seg = r.u32()?;
                    Op::Other("data.drop".into())
                }
                10 => {
                    let _dst = r.u8()?;
                    let _src = r.u8()?;
                    Op::MemoryCopy
                }
                11 => {
                    let _mem = r.u8()?;
                    Op::MemoryFill
                }
                12 => {
                    let _elem = r.u32()?;
                    let _tbl = r.u32()?;
                    Op::Other("table.init".into())
                }
                13 => {
                    let _elem = r.u32()?;
                    Op::Other("elem.drop".into())
                }
                14 => {
                    let _dst = r.u32()?;
                    let _src = r.u32()?;
                    Op::Other("table.copy".into())
                }
                15 => {
                    let _tbl = r.u32()?;
                    Op::Other("table.grow".into())
                }
                16 => {
                    let _tbl = r.u32()?;
                    Op::Other("table.size".into())
                }
                17 => {
                    let _tbl = r.u32()?;
                    Op::Other("table.fill".into())
                }
                other => Op::Other(format!("0xfc.{other}")),
            }
        }
        // 0xFD prefix: WebAssembly 128-bit SIMD (consume exact immediates so decoding stays aligned)
        0xfd => {
            let sub = r.u32()?;
            match sub {
                // v128.load* / v128.store (memarg)
                0..=11 | 92 | 93 => {
                    let _ = read_memarg(r)?;
                }
                // v128.load{8,16,32,64}_lane / v128.store{8,16,32,64}_lane (memarg + lane)
                84..=91 => {
                    let _ = read_memarg(r)?;
                    let _ = r.u8()?;
                }
                // v128.const / i8x16.shuffle (16-byte immediate)
                12 | 13 => {
                    for _ in 0..16 {
                        let _ = r.u8()?;
                    }
                }
                // extract_lane / replace_lane (1-byte lane index)
                21..=34 => {
                    let _ = r.u8()?;
                }
                _ => {}
            }
            Op::Other(format!("simd.0x{sub:02x}"))
        }
        other => Op::Other(format!("op_0x{other:02x}")),
    })
}

/// Format a single WASM function in WAT syntax.
pub fn disassemble_func(m: &WasmModule, f: &WasmFunc) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let sig = m.types.get(f.type_idx as usize);
    let _ = write!(out, "(func ${}", f.name);
    if f.exported {
        let _ = write!(out, " (export \"{}\")", f.name);
    }
    if let Some(ft) = sig {
        if !ft.params.is_empty() {
            out.push_str(" (param");
            for p in &ft.params {
                let _ = write!(out, " {}", p.wat_name());
            }
            out.push(')');
        }
        if !ft.results.is_empty() {
            out.push_str(" (result");
            for r in &ft.results {
                let _ = write!(out, " {}", r.wat_name());
            }
            out.push(')');
        }
    }
    out.push('\n');
    if !f.locals.is_empty() {
        out.push_str("  (local");
        for l in &f.locals {
            let _ = write!(out, " {}", l.wat_name());
        }
        out.push_str(")\n");
    }
    let insns = decode(&f.body);
    let mut depth = 1usize;
    for (idx, insn) in insns.iter().enumerate() {
        let is_final_end = idx + 1 == insns.len() && matches!(insn.op, Op::End);
        if is_final_end {
            break;
        }
        if matches!(insn.op, Op::Else | Op::Catch(_) | Op::CatchAll | Op::Delegate(_) | Op::End) {
            depth = depth.saturating_sub(1).max(1);
        }
        let va = f.code_offset + insn.offset as u64;
        let pad = "  ".repeat(depth);
        let text = format_op(m, &insn.op);
        let _ = writeln!(out, "{va:08x}: {pad}{text}");
        if matches!(
            insn.op,
            Op::Block(_) | Op::Loop(_) | Op::If(_) | Op::Else | Op::Try(_) | Op::TryTable(..) | Op::Catch(_) | Op::CatchAll
        ) {
            depth += 1;
        }
    }
    out.push_str(")\n");
    out
}

/// Format an entire WASM module in WAT syntax.
pub fn disassemble_module(m: &WasmModule) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    out.push_str("(module\n");
    for imp in &m.imports {
        let _ = writeln!(out, "  (import \"{}\" \"{}\")", imp.module, imp.name);
    }
    for f in &m.funcs {
        for line in disassemble_func(m, f).lines() {
            let _ = writeln!(out, "  {line}");
        }
    }
    out.push_str(")\n");
    out
}

fn format_block_type(bt: BlockType) -> String {
    match bt {
        BlockType::Empty => String::new(),
        BlockType::Val(vt) => format!(" (result {})", vt.wat_name()),
        BlockType::TypeIdx(t) => format!(" (type {t})"),
    }
}

fn format_memarg(ma: MemArg) -> String {
    let mut s = String::new();
    if ma.offset != 0 {
        s.push_str(&format!(" offset={}", ma.offset));
    }
    if ma.align != 0 {
        s.push_str(&format!(" align={}", 1u64 << ma.align.min(6)));
    }
    s
}

fn format_op(m: &WasmModule, op: &Op) -> String {
    match op {
        Op::Unreachable => "unreachable".into(),
        Op::Nop => "nop".into(),
        Op::Block(bt) => format!("block{}", format_block_type(*bt)),
        Op::Loop(bt) => format!("loop{}", format_block_type(*bt)),
        Op::If(bt) => format!("if{}", format_block_type(*bt)),
        Op::Else => "else".into(),
        Op::Try(bt) => format!("try{}", format_block_type(*bt)),
        Op::Catch(tag) => format!("catch ${}", m.tag_name(*tag)),
        Op::CatchAll => "catch_all".into(),
        Op::Delegate(d) => format!("delegate {d}"),
        Op::Throw(tag) => format!("throw ${}", m.tag_name(*tag)),
        Op::Rethrow(d) => format!("rethrow {d}"),
        Op::ThrowRef => "throw_ref".into(),
        Op::TryTable(bt, clauses) => {
            let mut s = format!("try_table{}", format_block_type(*bt));
            for cl in clauses {
                match cl {
                    CatchClause::Catch(t, l) => s.push_str(&format!(" (catch ${} {l})", m.tag_name(*t))),
                    CatchClause::CatchRef(t, l) => s.push_str(&format!(" (catch_ref ${} {l})", m.tag_name(*t))),
                    CatchClause::CatchAll(l) => s.push_str(&format!(" (catch_all {l})")),
                    CatchClause::CatchAllRef(l) => s.push_str(&format!(" (catch_all_ref {l})")),
                }
            }
            s
        }
        Op::End => "end".into(),
        Op::Br(l) => format!("br {l}"),
        Op::BrIf(l) => format!("br_if {l}"),
        Op::BrTable(ts, d) => {
            let ls: Vec<String> = ts.iter().map(u32::to_string).collect();
            format!("br_table {} {d}", ls.join(" "))
        }
        Op::Return => "return".into(),
        Op::Call(idx) => format!("call ${}", m.func_name(*idx)),
        Op::CallIndirect(t, tbl) => format!("call_indirect (type {t}) (table {tbl})"),
        Op::ReturnCall(idx) => format!("return_call ${}", m.func_name(*idx)),
        Op::ReturnCallIndirect(t, tbl) => format!("return_call_indirect (type {t}) (table {tbl})"),
        Op::Drop => "drop".into(),
        Op::Select => "select".into(),
        Op::LocalGet(i) => format!("local.get {i}"),
        Op::LocalSet(i) => format!("local.set {i}"),
        Op::LocalTee(i) => format!("local.tee {i}"),
        Op::GlobalGet(i) => format!("global.get {i}"),
        Op::GlobalSet(i) => format!("global.set {i}"),
        Op::Load(name, ma) | Op::Store(name, ma) => format!("{name}{}", format_memarg(*ma)),
        Op::MemorySize => "memory.size".into(),
        Op::MemoryGrow => "memory.grow".into(),
        Op::I32Const(v) => format!("i32.const {v}"),
        Op::I64Const(v) => format!("i64.const {v}"),
        Op::F32Const(v) => format!("f32.const {v}"),
        Op::F64Const(v) => format!("f64.const {v}"),
        Op::Unary(name) | Op::Binary(name) => (*name).into(),
        Op::MemoryCopy => "memory.copy".into(),
        Op::MemoryFill => "memory.fill".into(),
        Op::Other(s) => s.clone(),
    }
}

/// Call site extracted from a WASM function (for Kire's call graph).
#[derive(Debug, Clone)]
pub struct WasmCallSite {
    pub site: u64,
    pub target: Option<u64>,
    pub import_lib: Option<String>,
    pub import_name: Option<String>,
}

/// Extract direct `call` targets from a WASM function.
pub fn func_calls(m: &WasmModule, f: &WasmFunc) -> Vec<WasmCallSite> {
    let mut out = Vec::new();
    let ni = m.imported_funcs.len() as u32;
    for insn in decode(&f.body) {
        if let Op::Call(idx) | Op::ReturnCall(idx) = insn.op {
            let site = f.code_offset + insn.offset as u64;
            if idx < ni {
                let (lib, name, _) = &m.imported_funcs[idx as usize];
                out.push(WasmCallSite {
                    site,
                    target: None,
                    import_lib: (!lib.is_empty()).then(|| lib.clone()),
                    import_name: Some(name.clone()),
                });
            } else {
                out.push(WasmCallSite {
                    site,
                    target: m.func_va(idx),
                    import_lib: None,
                    import_name: None,
                });
            }
        }
    }
    out
}
