//! Lua 5.1 / 5.2 / 5.3 / 5.4 bytecode decoder, disassembler, and call extractor.

use super::{LuaChunk, LuaConst, LuaProto, LuaVersion};

/// Normalized Lua VM opcode across Lua 5.1–5.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Move,
    LoadI,
    LoadF,
    LoadK,
    LoadKX,
    LoadFalse,
    LFalseSkip,
    LoadTrue,
    LoadBool,
    LoadNil,
    GetUpval,
    SetUpval,
    GetGlobal,
    SetGlobal,
    GetTabUp,
    GetTable,
    GetI,
    GetField,
    SetTabUp,
    SetTable,
    SetI,
    SetField,
    NewTable,
    Self_,
    // Arithmetic / bitwise (register-register or RK in 5.1-5.3)
    Add,
    Sub,
    Mul,
    Mod,
    Pow,
    Div,
    IDiv,
    BAnd,
    BOr,
    BXor,
    Shl,
    Shr,
    // Lua 5.4 immediate & constant arithmetic
    AddI,
    AddK,
    SubK,
    MulK,
    ModK,
    PowK,
    DivK,
    IDivK,
    BAndK,
    BOrK,
    BXorK,
    ShrI,
    ShlI,
    // Metamethod fallback (5.4)
    MmBin,
    MmBinI,
    MmBinK,
    // Unary
    Unm,
    BNot,
    Not,
    Len,
    Concat,
    // Control flow
    Close,
    Tbc,
    Jmp,
    Eq,
    Lt,
    Le,
    EqK,
    EqI,
    LtI,
    LeI,
    GtI,
    GeI,
    Test,
    TestSet,
    // Calls & returns
    Call,
    TailCall,
    Return,
    Return0,
    Return1,
    // Loops
    ForLoop,
    ForPrep,
    TForPrep,
    TForCall,
    TForLoop,
    // Tables, closures, varargs
    SetList,
    Closure,
    VarArg,
    VarArgPrep,
    ExtraArg,
    Unknown(u8),
}

impl Op {
    pub fn mnemonic(self) -> &'static str {
        match self {
            Op::Move => "MOVE",
            Op::LoadI => "LOADI",
            Op::LoadF => "LOADF",
            Op::LoadK => "LOADK",
            Op::LoadKX => "LOADKX",
            Op::LoadFalse => "LOADFALSE",
            Op::LFalseSkip => "LFALSESKIP",
            Op::LoadTrue => "LOADTRUE",
            Op::LoadBool => "LOADBOOL",
            Op::LoadNil => "LOADNIL",
            Op::GetUpval => "GETUPVAL",
            Op::SetUpval => "SETUPVAL",
            Op::GetGlobal => "GETGLOBAL",
            Op::SetGlobal => "SETGLOBAL",
            Op::GetTabUp => "GETTABUP",
            Op::GetTable => "GETTABLE",
            Op::GetI => "GETI",
            Op::GetField => "GETFIELD",
            Op::SetTabUp => "SETTABUP",
            Op::SetTable => "SETTABLE",
            Op::SetI => "SETI",
            Op::SetField => "SETFIELD",
            Op::NewTable => "NEWTABLE",
            Op::Self_ => "SELF",
            Op::Add => "ADD",
            Op::Sub => "SUB",
            Op::Mul => "MUL",
            Op::Mod => "MOD",
            Op::Pow => "POW",
            Op::Div => "DIV",
            Op::IDiv => "IDIV",
            Op::BAnd => "BAND",
            Op::BOr => "BOR",
            Op::BXor => "BXOR",
            Op::Shl => "SHL",
            Op::Shr => "SHR",
            Op::AddI => "ADDI",
            Op::AddK => "ADDK",
            Op::SubK => "SUBK",
            Op::MulK => "MULK",
            Op::ModK => "MODK",
            Op::PowK => "POWK",
            Op::DivK => "DIVK",
            Op::IDivK => "IDIVK",
            Op::BAndK => "BANDK",
            Op::BOrK => "BORK",
            Op::BXorK => "BXORK",
            Op::ShrI => "SHRI",
            Op::ShlI => "SHLI",
            Op::MmBin => "MMBIN",
            Op::MmBinI => "MMBINI",
            Op::MmBinK => "MMBINK",
            Op::Unm => "UNM",
            Op::BNot => "BNOT",
            Op::Not => "NOT",
            Op::Len => "LEN",
            Op::Concat => "CONCAT",
            Op::Close => "CLOSE",
            Op::Tbc => "TBC",
            Op::Jmp => "JMP",
            Op::Eq => "EQ",
            Op::Lt => "LT",
            Op::Le => "LE",
            Op::EqK => "EQK",
            Op::EqI => "EQI",
            Op::LtI => "LTI",
            Op::LeI => "LEI",
            Op::GtI => "GTI",
            Op::GeI => "GEI",
            Op::Test => "TEST",
            Op::TestSet => "TESTSET",
            Op::Call => "CALL",
            Op::TailCall => "TAILCALL",
            Op::Return => "RETURN",
            Op::Return0 => "RETURN0",
            Op::Return1 => "RETURN1",
            Op::ForLoop => "FORLOOP",
            Op::ForPrep => "FORPREP",
            Op::TForPrep => "TFORPREP",
            Op::TForCall => "TFORCALL",
            Op::TForLoop => "TFORLOOP",
            Op::SetList => "SETLIST",
            Op::Closure => "CLOSURE",
            Op::VarArg => "VARARG",
            Op::VarArgPrep => "VARARGPREP",
            Op::ExtraArg => "EXTRAARG",
            Op::Unknown(_) => "UNKNOWN",
        }
    }
}

/// Decoded Lua VM instruction with all operand fields pre-extracted.
#[derive(Debug, Clone)]
pub struct Insn {
    pub pc: usize,
    pub raw: u32,
    pub op: Op,
    pub a: u8,
    pub b: u16,
    pub c: u16,
    pub k: bool,
    pub bx: u32,
    pub sbx: i32,
    pub ax: u32,
    pub sj: i32,
}

impl Insn {
    /// Signed B/C field in Lua 5.4 (`OFFSET_sC = MAXARG_C >> 1 = 127`).
    pub fn sb(&self) -> i32 {
        self.b as i32 - 127
    }
    pub fn sc(&self) -> i32 {
        self.c as i32 - 127
    }
}

fn map_op_51(o: u8) -> Op {
    match o {
        0 => Op::Move,
        1 => Op::LoadK,
        2 => Op::LoadBool,
        3 => Op::LoadNil,
        4 => Op::GetUpval,
        5 => Op::GetGlobal,
        6 => Op::GetTable,
        7 => Op::SetGlobal,
        8 => Op::SetUpval,
        9 => Op::SetTable,
        10 => Op::NewTable,
        11 => Op::Self_,
        12 => Op::Add,
        13 => Op::Sub,
        14 => Op::Mul,
        15 => Op::Div,
        16 => Op::Mod,
        17 => Op::Pow,
        18 => Op::Unm,
        19 => Op::Not,
        20 => Op::Len,
        21 => Op::Concat,
        22 => Op::Jmp,
        23 => Op::Eq,
        24 => Op::Lt,
        25 => Op::Le,
        26 => Op::Test,
        27 => Op::TestSet,
        28 => Op::Call,
        29 => Op::TailCall,
        30 => Op::Return,
        31 => Op::ForLoop,
        32 => Op::ForPrep,
        33 => Op::TForLoop,
        34 => Op::SetList,
        35 => Op::Close,
        36 => Op::Closure,
        37 => Op::VarArg,
        other => Op::Unknown(other),
    }
}

fn map_op_52(o: u8) -> Op {
    match o {
        0 => Op::Move,
        1 => Op::LoadK,
        2 => Op::LoadKX,
        3 => Op::LoadBool,
        4 => Op::LoadNil,
        5 => Op::GetUpval,
        6 => Op::GetTabUp,
        7 => Op::GetTable,
        8 => Op::SetTabUp,
        9 => Op::SetUpval,
        10 => Op::SetTable,
        11 => Op::NewTable,
        12 => Op::Self_,
        13 => Op::Add,
        14 => Op::Sub,
        15 => Op::Mul,
        16 => Op::Div,
        17 => Op::Mod,
        18 => Op::Pow,
        19 => Op::Unm,
        20 => Op::Not,
        21 => Op::Len,
        22 => Op::Concat,
        23 => Op::Jmp,
        24 => Op::Eq,
        25 => Op::Lt,
        26 => Op::Le,
        27 => Op::Test,
        28 => Op::TestSet,
        29 => Op::Call,
        30 => Op::TailCall,
        31 => Op::Return,
        32 => Op::ForLoop,
        33 => Op::ForPrep,
        34 => Op::TForCall,
        35 => Op::TForLoop,
        36 => Op::SetList,
        37 => Op::Closure,
        38 => Op::VarArg,
        39 => Op::ExtraArg,
        other => Op::Unknown(other),
    }
}

fn map_op_53(o: u8) -> Op {
    match o {
        0 => Op::Move,
        1 => Op::LoadK,
        2 => Op::LoadKX,
        3 => Op::LoadBool,
        4 => Op::LoadNil,
        5 => Op::GetUpval,
        6 => Op::GetTabUp,
        7 => Op::GetTable,
        8 => Op::SetTabUp,
        9 => Op::SetUpval,
        10 => Op::SetTable,
        11 => Op::NewTable,
        12 => Op::Self_,
        13 => Op::Add,
        14 => Op::Sub,
        15 => Op::Mul,
        16 => Op::Mod,
        17 => Op::Pow,
        18 => Op::Div,
        19 => Op::IDiv,
        20 => Op::BAnd,
        21 => Op::BOr,
        22 => Op::BXor,
        23 => Op::Shl,
        24 => Op::Shr,
        25 => Op::Unm,
        26 => Op::BNot,
        27 => Op::Not,
        28 => Op::Len,
        29 => Op::Concat,
        30 => Op::Jmp,
        31 => Op::Eq,
        32 => Op::Lt,
        33 => Op::Le,
        34 => Op::Test,
        35 => Op::TestSet,
        36 => Op::Call,
        37 => Op::TailCall,
        38 => Op::Return,
        39 => Op::ForLoop,
        40 => Op::ForPrep,
        41 => Op::TForCall,
        42 => Op::TForLoop,
        43 => Op::SetList,
        44 => Op::Closure,
        45 => Op::VarArg,
        46 => Op::ExtraArg,
        other => Op::Unknown(other),
    }
}

fn map_op_54(o: u8) -> Op {
    match o {
        0 => Op::Move,
        1 => Op::LoadI,
        2 => Op::LoadF,
        3 => Op::LoadK,
        4 => Op::LoadKX,
        5 => Op::LoadFalse,
        6 => Op::LFalseSkip,
        7 => Op::LoadTrue,
        8 => Op::LoadNil,
        9 => Op::GetUpval,
        10 => Op::SetUpval,
        11 => Op::GetTabUp,
        12 => Op::GetTable,
        13 => Op::GetI,
        14 => Op::GetField,
        15 => Op::SetTabUp,
        16 => Op::SetTable,
        17 => Op::SetI,
        18 => Op::SetField,
        19 => Op::NewTable,
        20 => Op::Self_,
        21 => Op::AddI,
        22 => Op::AddK,
        23 => Op::SubK,
        24 => Op::MulK,
        25 => Op::ModK,
        26 => Op::PowK,
        27 => Op::DivK,
        28 => Op::IDivK,
        29 => Op::BAndK,
        30 => Op::BOrK,
        31 => Op::BXorK,
        32 => Op::ShrI,
        33 => Op::ShlI,
        34 => Op::Add,
        35 => Op::Sub,
        36 => Op::Mul,
        37 => Op::Mod,
        38 => Op::Pow,
        39 => Op::Div,
        40 => Op::IDiv,
        41 => Op::BAnd,
        42 => Op::BOr,
        43 => Op::BXor,
        44 => Op::Shl,
        45 => Op::Shr,
        46 => Op::MmBin,
        47 => Op::MmBinI,
        48 => Op::MmBinK,
        49 => Op::Unm,
        50 => Op::BNot,
        51 => Op::Not,
        52 => Op::Len,
        53 => Op::Concat,
        54 => Op::Close,
        55 => Op::Tbc,
        56 => Op::Jmp,
        57 => Op::Eq,
        58 => Op::Lt,
        59 => Op::Le,
        60 => Op::EqK,
        61 => Op::EqI,
        62 => Op::LtI,
        63 => Op::LeI,
        64 => Op::GtI,
        65 => Op::GeI,
        66 => Op::Test,
        67 => Op::TestSet,
        68 => Op::Call,
        69 => Op::TailCall,
        70 => Op::Return,
        71 => Op::Return0,
        72 => Op::Return1,
        73 => Op::ForLoop,
        74 => Op::ForPrep,
        75 => Op::TForPrep,
        76 => Op::TForCall,
        77 => Op::TForLoop,
        78 => Op::SetList,
        79 => Op::Closure,
        80 => Op::VarArg,
        81 => Op::VarArgPrep,
        82 => Op::ExtraArg,
        other => Op::Unknown(other),
    }
}

/// Decode a single 32-bit Lua instruction word.
pub fn decode_insn(pc: usize, raw: u32, version: LuaVersion) -> Insn {
    match version {
        LuaVersion::V54 => {
            let op_code = (raw & 0x7f) as u8;
            let a = ((raw >> 7) & 0xff) as u8;
            let k = ((raw >> 15) & 1) != 0;
            let b = ((raw >> 16) & 0xff) as u16;
            let c = ((raw >> 24) & 0xff) as u16;
            let bx = (raw >> 15) & 0x1ffff;
            let sbx = bx as i32 - 65535;
            let ax = raw >> 7;
            let sj = ax as i32 - 16_777_215;
            Insn {
                pc,
                raw,
                op: map_op_54(op_code),
                a,
                b,
                c,
                k,
                bx,
                sbx,
                ax,
                sj,
            }
        }
        _ => {
            let op_code = (raw & 0x3f) as u8;
            let a = ((raw >> 6) & 0xff) as u8;
            let c = ((raw >> 14) & 0x1ff) as u16;
            let b = ((raw >> 23) & 0x1ff) as u16;
            let bx = raw >> 14;
            let sbx = bx as i32 - 131_071;
            let ax = raw >> 6;
            let op = match version {
                LuaVersion::V51 => map_op_51(op_code),
                LuaVersion::V52 => map_op_52(op_code),
                LuaVersion::V53 => map_op_53(op_code),
                LuaVersion::V54 | LuaVersion::LJ20 | LuaVersion::LJ21 => unreachable!(),
            };
            Insn {
                pc,
                raw,
                op,
                a,
                b,
                c,
                k: false,
                bx,
                sbx,
                ax,
                sj: sbx,
            }
        }
    }
}

/// Decode all instructions of a Lua prototype.
pub fn decode_proto(proto: &LuaProto, version: LuaVersion) -> Vec<Insn> {
    proto
        .code
        .iter()
        .enumerate()
        .map(|(pc, &raw)| decode_insn(pc, raw, version))
        .collect()
}

/// Compute the target PC of a jump/loop instruction.
pub fn jump_target(insn: &Insn, version: LuaVersion) -> Option<usize> {
    let offset = match (version, insn.op) {
        (LuaVersion::V54, Op::Jmp) => insn.sj,
        (LuaVersion::V54, Op::ForPrep) => insn.bx as i32 + 1,
        (LuaVersion::V54, Op::TForPrep) => insn.bx as i32,
        (LuaVersion::V54, Op::ForLoop | Op::TForLoop) => -(insn.bx as i32),
        (_, Op::Jmp | Op::ForLoop | Op::ForPrep | Op::TForLoop) => insn.sbx,
        _ => return None,
    };
    let next = insn.pc as isize + 1 + offset as isize;
    (next >= 0).then_some(next as usize)
}

/// Disassemble a single Lua prototype in `luac -l`-like format.
pub fn disassemble_proto(proto: &LuaProto, version: LuaVersion) -> String {
    if matches!(version, LuaVersion::LJ20 | LuaVersion::LJ21) {
        return super::luajit::disassemble_proto(proto, version);
    }
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; {} ({}, {} params{}, {} slots, {} upvalues, {} locals, {} constants, {} functions)",
        proto.name,
        version.label(),
        proto.num_params,
        if proto.is_vararg { "+..." } else { "" },
        proto.max_stack_size,
        proto.upvalues.len(),
        proto.local_vars.len(),
        proto.constants.len(),
        proto.protos.len(),
    );
    let insns = decode_proto(proto, version);
    for insn in &insns {
        let va = proto.code_offset + (insn.pc as u64) * 4;
        let line_str = proto
            .line_info
            .get(insn.pc)
            .map(|l| format!("[{l}]"))
            .unwrap_or_default();
        let (ops, comment) = format_operands(proto, insn, version);
        if comment.is_empty() {
            let _ = writeln!(
                out,
                "  {va:08x}: {:08x}  {:4} {:<6} {:<11} {ops}",
                insn.raw,
                insn.pc,
                line_str,
                insn.op.mnemonic()
            );
        } else {
            let _ = writeln!(
                out,
                "  {va:08x}: {:08x}  {:4} {:<6} {:<11} {ops:<14} ; {comment}",
                insn.raw,
                insn.pc,
                line_str,
                insn.op.mnemonic()
            );
        }
    }
    out
}

/// Disassemble an entire Lua chunk (main + all nested prototypes).
pub fn disassemble_chunk(chunk: &LuaChunk) -> String {
    let mut out = String::new();
    for (idx, p) in chunk.all_protos().into_iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&disassemble_proto(p, chunk.version));
    }
    out
}

fn const_hint(proto: &LuaProto, idx: usize) -> String {
    proto
        .constants
        .get(idx)
        .map(LuaConst::format_lua)
        .unwrap_or_else(|| format!("K[{idx}]"))
}

fn upval_hint(proto: &LuaProto, idx: usize) -> String {
    proto
        .upvalues
        .get(idx)
        .and_then(|u| u.name.clone())
        .unwrap_or_else(|| format!("upval_{idx}"))
}

fn format_operands(proto: &LuaProto, insn: &Insn, version: LuaVersion) -> (String, String) {
    match insn.op {
        Op::LoadK | Op::GetGlobal | Op::SetGlobal => (
            format!("{} {}", insn.a, insn.bx),
            const_hint(proto, insn.bx as usize),
        ),
        Op::LoadI | Op::LoadF => (format!("{} {}", insn.a, insn.sbx), String::new()),
        Op::Closure => {
            let name = proto
                .protos
                .get(insn.bx as usize)
                .map(|p| p.name.as_str())
                .unwrap_or("?");
            (format!("{} {}", insn.a, insn.bx), format!("proto {name}"))
        }
        Op::Jmp => {
            let tgt = jump_target(insn, version)
                .map(|t| format!("to {t}"))
                .unwrap_or_default();
            if version == LuaVersion::V54 {
                (format!("{}", insn.sj), tgt)
            } else {
                (format!("{} {}", insn.a, insn.sbx), tgt)
            }
        }
        Op::ForLoop | Op::ForPrep | Op::TForPrep | Op::TForLoop => {
            let tgt = jump_target(insn, version)
                .map(|t| format!("to {t}"))
                .unwrap_or_default();
            if version == LuaVersion::V54 {
                (format!("{} {}", insn.a, insn.bx), tgt)
            } else {
                (format!("{} {}", insn.a, insn.sbx), tgt)
            }
        }
        Op::GetTabUp => {
            let uv = upval_hint(proto, insn.b as usize);
            let key = match version {
                LuaVersion::V54 => const_hint(proto, insn.c as usize),
                _ if insn.c >= 256 => const_hint(proto, (insn.c - 256) as usize),
                _ => format!("R({})", insn.c),
            };
            (
                format!("{} {} {}", insn.a, insn.b, insn.c),
                format!("{uv}[{key}]"),
            )
        }
        Op::SetTabUp => {
            let uv = upval_hint(proto, insn.a as usize);
            let key = match version {
                LuaVersion::V54 => const_hint(proto, insn.b as usize),
                _ if insn.b >= 256 => const_hint(proto, (insn.b - 256) as usize),
                _ => format!("R({})", insn.b),
            };
            (
                format!("{} {} {}", insn.a, insn.b, insn.c),
                format!("{uv}[{key}]"),
            )
        }
        Op::GetField | Op::SetField => {
            let k_idx = if insn.op == Op::GetField {
                insn.c as usize
            } else {
                insn.b as usize
            };
            (
                format!("{} {} {}", insn.a, insn.b, insn.c),
                const_hint(proto, k_idx),
            )
        }
        Op::GetUpval | Op::SetUpval => (
            format!("{} {}", insn.a, insn.b),
            upval_hint(proto, insn.b as usize),
        ),
        Op::Return0 => (String::new(), String::new()),
        Op::Return1 => (format!("{}", insn.a), String::new()),
        _ => (format!("{} {} {}", insn.a, insn.b, insn.c), String::new()),
    }
}

/// A call site extracted from a Lua prototype (for Kire's call graph).
#[derive(Debug, Clone)]
pub struct LuaCallSite {
    pub site: u64,
    pub target: Option<u64>,
    pub import_name: Option<String>,
}

/// Extract call targets (nested closures & global function calls) from a prototype.
pub fn proto_calls(proto: &LuaProto, version: LuaVersion) -> Vec<LuaCallSite> {
    if matches!(version, LuaVersion::LJ20 | LuaVersion::LJ21) {
        return super::luajit::proto_calls(proto, version);
    }
    let insns = decode_proto(proto, version);
    let mut reg_global: std::collections::HashMap<u8, String> = std::collections::HashMap::new();
    let mut reg_proto: std::collections::HashMap<u8, u64> = std::collections::HashMap::new();
    let mut calls = Vec::new();
    for insn in &insns {
        let site = proto.code_offset + (insn.pc as u64) * 4;
        match insn.op {
            Op::GetGlobal => {
                if let Some(LuaConst::Str(s)) = proto.constants.get(insn.bx as usize) {
                    reg_global.insert(insn.a, s.clone());
                    reg_proto.remove(&insn.a);
                }
            }
            Op::GetTabUp => {
                let k_idx = match version {
                    LuaVersion::V54 => Some(insn.c as usize),
                    _ if insn.c >= 256 => Some((insn.c - 256) as usize),
                    _ => None,
                };
                if let Some(ki) = k_idx
                    && let Some(LuaConst::Str(s)) = proto.constants.get(ki)
                {
                    reg_global.insert(insn.a, s.clone());
                    reg_proto.remove(&insn.a);
                }
            }
            Op::Closure => {
                if let Some(child) = proto.protos.get(insn.bx as usize) {
                    reg_proto.insert(insn.a, child.code_offset);
                    reg_global.remove(&insn.a);
                    // Record reference to nested closure so call graph links parent -> child
                    calls.push(LuaCallSite {
                        site,
                        target: Some(child.code_offset),
                        import_name: None,
                    });
                }
            }
            Op::Call | Op::TailCall => {
                if let Some(&t) = reg_proto.get(&insn.a) {
                    calls.push(LuaCallSite {
                        site,
                        target: Some(t),
                        import_name: None,
                    });
                } else if let Some(name) = reg_global.get(&insn.a) {
                    // Check if a nested proto has this exact name
                    let local_target = proto
                        .protos
                        .iter()
                        .find(|p| p.name == *name)
                        .map(|p| p.code_offset);
                    calls.push(LuaCallSite {
                        site,
                        target: local_target,
                        import_name: if local_target.is_none() {
                            Some(name.clone())
                        } else {
                            None
                        },
                    });
                }
            }
            _ => {}
        }
    }
    calls
}
