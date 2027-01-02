//! JVM bytecode decoder, disassembler, and call extractor.

use super::{ClassFile, MethodInfo, cp_member_ref};

/// Decoded JVM bytecode instruction.
#[derive(Clone, Debug)]
pub struct Insn {
    /// Byte offset from the start of the method's `Code` attribute.
    pub pc: u32,
    /// Instruction byte length.
    pub len: u32,
    pub opcode: u8,
    pub mnemonic: &'static str,
    pub operand: Operand,
}

#[derive(Clone, Debug)]
pub enum Operand {
    None,
    /// Signed 8/16-bit immediate (`bipush`, `sipush`).
    Int(i32),
    /// Local variable index (`iload`, `astore`, etc., including `wide`).
    Local(u16),
    /// Local variable increment (`iinc`, including `wide`).
    Iinc(u16, i16),
    /// Constant pool index (`ldc`, `ldc_w`, `ldc2_w`, `getfield`, `invokevirtual`, `new`, ...).
    Cp(u16),
    /// `invokeinterface` (cp index, count).
    InvokeInterface(u16, u8),
    /// `invokedynamic` (cp index).
    InvokeDynamic(u16),
    /// `newarray` primitive element type code.
    NewArray(u8),
    /// `multianewarray` (cp index, dimensions).
    MultiANewArray(u16, u8),
    /// Branch target PC (`ifeq`, `goto`, `goto_w`, `jsr`, ...).
    Branch(u32),
    /// `tableswitch`: (default_pc, low, high, targets).
    TableSwitch {
        default_pc: u32,
        low: i32,
        high: i32,
        targets: Vec<u32>,
    },
    /// `lookupswitch`: (default_pc, `(match_val, target_pc)` pairs).
    LookupSwitch {
        default_pc: u32,
        pairs: Vec<(i32, u32)>,
    },
}

pub fn newarray_type_name(atype: u8) -> &'static str {
    match atype {
        4 => "boolean",
        5 => "char",
        6 => "float",
        7 => "double",
        8 => "byte",
        9 => "short",
        10 => "int",
        11 => "long",
        _ => "unknown",
    }
}

/// Decode all JVM bytecode instructions in `code`.
pub fn decode(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    let n = code.len();
    while pc < n {
        let start = pc;
        let op = code[pc];
        pc += 1;

        let read_u8 = |p: &mut usize| -> u8 {
            let v = code.get(*p).copied().unwrap_or(0);
            *p = (*p + 1).min(n);
            v
        };
        let read_i8 = |p: &mut usize| -> i8 { read_u8(p) as i8 };
        let read_u16 = |p: &mut usize| -> u16 {
            let hi = read_u8(p);
            let lo = read_u8(p);
            u16::from_be_bytes([hi, lo])
        };
        let read_i16 = |p: &mut usize| -> i16 { read_u16(p) as i16 };
        let read_i32 = |p: &mut usize| -> i32 {
            let b0 = read_u8(p);
            let b1 = read_u8(p);
            let b2 = read_u8(p);
            let b3 = read_u8(p);
            i32::from_be_bytes([b0, b1, b2, b3])
        };

        let (mnemonic, operand) = match op {
            0x00 => ("nop", Operand::None),
            0x01 => ("aconst_null", Operand::None),
            0x02 => ("iconst_m1", Operand::None),
            0x03 => ("iconst_0", Operand::None),
            0x04 => ("iconst_1", Operand::None),
            0x05 => ("iconst_2", Operand::None),
            0x06 => ("iconst_3", Operand::None),
            0x07 => ("iconst_4", Operand::None),
            0x08 => ("iconst_5", Operand::None),
            0x09 => ("lconst_0", Operand::None),
            0x0a => ("lconst_1", Operand::None),
            0x0b => ("fconst_0", Operand::None),
            0x0c => ("fconst_1", Operand::None),
            0x0d => ("fconst_2", Operand::None),
            0x0e => ("dconst_0", Operand::None),
            0x0f => ("dconst_1", Operand::None),
            0x10 => ("bipush", Operand::Int(read_i8(&mut pc) as i32)),
            0x11 => ("sipush", Operand::Int(read_i16(&mut pc) as i32)),
            0x12 => ("ldc", Operand::Cp(read_u8(&mut pc) as u16)),
            0x13 => ("ldc_w", Operand::Cp(read_u16(&mut pc))),
            0x14 => ("ldc2_w", Operand::Cp(read_u16(&mut pc))),
            0x15 => ("iload", Operand::Local(read_u8(&mut pc) as u16)),
            0x16 => ("lload", Operand::Local(read_u8(&mut pc) as u16)),
            0x17 => ("fload", Operand::Local(read_u8(&mut pc) as u16)),
            0x18 => ("dload", Operand::Local(read_u8(&mut pc) as u16)),
            0x19 => ("aload", Operand::Local(read_u8(&mut pc) as u16)),
            0x1a => ("iload_0", Operand::None),
            0x1b => ("iload_1", Operand::None),
            0x1c => ("iload_2", Operand::None),
            0x1d => ("iload_3", Operand::None),
            0x1e => ("lload_0", Operand::None),
            0x1f => ("lload_1", Operand::None),
            0x20 => ("lload_2", Operand::None),
            0x21 => ("lload_3", Operand::None),
            0x22 => ("fload_0", Operand::None),
            0x23 => ("fload_1", Operand::None),
            0x24 => ("fload_2", Operand::None),
            0x25 => ("fload_3", Operand::None),
            0x26 => ("dload_0", Operand::None),
            0x27 => ("dload_1", Operand::None),
            0x28 => ("dload_2", Operand::None),
            0x29 => ("dload_3", Operand::None),
            0x2a => ("aload_0", Operand::None),
            0x2b => ("aload_1", Operand::None),
            0x2c => ("aload_2", Operand::None),
            0x2d => ("aload_3", Operand::None),
            0x2e => ("iaload", Operand::None),
            0x2f => ("laload", Operand::None),
            0x30 => ("faload", Operand::None),
            0x31 => ("daload", Operand::None),
            0x32 => ("aaload", Operand::None),
            0x33 => ("baload", Operand::None),
            0x34 => ("caload", Operand::None),
            0x35 => ("saload", Operand::None),
            0x36 => ("istore", Operand::Local(read_u8(&mut pc) as u16)),
            0x37 => ("lstore", Operand::Local(read_u8(&mut pc) as u16)),
            0x38 => ("fstore", Operand::Local(read_u8(&mut pc) as u16)),
            0x39 => ("dstore", Operand::Local(read_u8(&mut pc) as u16)),
            0x3a => ("astore", Operand::Local(read_u8(&mut pc) as u16)),
            0x3b => ("istore_0", Operand::None),
            0x3c => ("istore_1", Operand::None),
            0x3d => ("istore_2", Operand::None),
            0x3e => ("istore_3", Operand::None),
            0x3f => ("lstore_0", Operand::None),
            0x40 => ("lstore_1", Operand::None),
            0x41 => ("lstore_2", Operand::None),
            0x42 => ("lstore_3", Operand::None),
            0x43 => ("fstore_0", Operand::None),
            0x44 => ("fstore_1", Operand::None),
            0x45 => ("fstore_2", Operand::None),
            0x46 => ("fstore_3", Operand::None),
            0x47 => ("dstore_0", Operand::None),
            0x48 => ("dstore_1", Operand::None),
            0x49 => ("dstore_2", Operand::None),
            0x4a => ("dstore_3", Operand::None),
            0x4b => ("astore_0", Operand::None),
            0x4c => ("astore_1", Operand::None),
            0x4d => ("astore_2", Operand::None),
            0x4e => ("astore_3", Operand::None),
            0x4f => ("iastore", Operand::None),
            0x50 => ("lastore", Operand::None),
            0x51 => ("fastore", Operand::None),
            0x52 => ("dastore", Operand::None),
            0x53 => ("aastore", Operand::None),
            0x54 => ("bastore", Operand::None),
            0x55 => ("castore", Operand::None),
            0x56 => ("sastore", Operand::None),
            0x57 => ("pop", Operand::None),
            0x58 => ("pop2", Operand::None),
            0x59 => ("dup", Operand::None),
            0x5a => ("dup_x1", Operand::None),
            0x5b => ("dup_x2", Operand::None),
            0x5c => ("dup2", Operand::None),
            0x5d => ("dup2_x1", Operand::None),
            0x5e => ("dup2_x2", Operand::None),
            0x5f => ("swap", Operand::None),
            0x60 => ("iadd", Operand::None),
            0x61 => ("ladd", Operand::None),
            0x62 => ("fadd", Operand::None),
            0x63 => ("dadd", Operand::None),
            0x64 => ("isub", Operand::None),
            0x65 => ("lsub", Operand::None),
            0x66 => ("fsub", Operand::None),
            0x67 => ("dsub", Operand::None),
            0x68 => ("imul", Operand::None),
            0x69 => ("lmul", Operand::None),
            0x6a => ("fmul", Operand::None),
            0x6b => ("dmul", Operand::None),
            0x6c => ("idiv", Operand::None),
            0x6d => ("ldiv", Operand::None),
            0x6e => ("fdiv", Operand::None),
            0x6f => ("ddiv", Operand::None),
            0x70 => ("irem", Operand::None),
            0x71 => ("lrem", Operand::None),
            0x72 => ("frem", Operand::None),
            0x73 => ("drem", Operand::None),
            0x74 => ("ineg", Operand::None),
            0x75 => ("lneg", Operand::None),
            0x76 => ("fneg", Operand::None),
            0x77 => ("dneg", Operand::None),
            0x78 => ("ishl", Operand::None),
            0x79 => ("lshl", Operand::None),
            0x7a => ("ishr", Operand::None),
            0x7b => ("lshr", Operand::None),
            0x7c => ("iushr", Operand::None),
            0x7d => ("lushr", Operand::None),
            0x7e => ("iand", Operand::None),
            0x7f => ("land", Operand::None),
            0x80 => ("ior", Operand::None),
            0x81 => ("lor", Operand::None),
            0x82 => ("ixor", Operand::None),
            0x83 => ("lxor", Operand::None),
            0x84 => {
                let idx = read_u8(&mut pc) as u16;
                let delta = read_i8(&mut pc) as i16;
                ("iinc", Operand::Iinc(idx, delta))
            }
            0x85 => ("i2l", Operand::None),
            0x86 => ("i2f", Operand::None),
            0x87 => ("i2d", Operand::None),
            0x88 => ("l2i", Operand::None),
            0x89 => ("l2f", Operand::None),
            0x8a => ("l2d", Operand::None),
            0x8b => ("f2i", Operand::None),
            0x8c => ("f2l", Operand::None),
            0x8d => ("f2d", Operand::None),
            0x8e => ("d2i", Operand::None),
            0x8f => ("d2l", Operand::None),
            0x90 => ("d2f", Operand::None),
            0x91 => ("i2b", Operand::None),
            0x92 => ("i2c", Operand::None),
            0x93 => ("i2s", Operand::None),
            0x94 => ("lcmp", Operand::None),
            0x95 => ("fcmpl", Operand::None),
            0x96 => ("fcmpg", Operand::None),
            0x97 => ("dcmpl", Operand::None),
            0x98 => ("dcmpg", Operand::None),
            0x99 => ("ifeq", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9a => ("ifne", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9b => ("iflt", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9c => ("ifge", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9d => ("ifgt", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9e => ("ifle", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0x9f => ("if_icmpeq", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa0 => ("if_icmpne", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa1 => ("if_icmplt", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa2 => ("if_icmpge", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa3 => ("if_icmpgt", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa4 => ("if_icmple", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa5 => ("if_acmpeq", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa6 => ("if_acmpne", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa7 => ("goto", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa8 => ("jsr", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xa9 => ("ret", Operand::Local(read_u8(&mut pc) as u16)),
            0xaa => {
                // tableswitch: 0..3 bytes padding to 4-byte boundary
                let pad = (4 - (pc % 4)) % 4;
                pc = (pc + pad).min(n);
                let def = (start as i64 + read_i32(&mut pc) as i64) as u32;
                let low = read_i32(&mut pc);
                let high = read_i32(&mut pc);
                let count = if high >= low {
                    ((high as i64 - low as i64 + 1) as usize).min(65536)
                } else {
                    0
                };
                let mut targets = Vec::with_capacity(count);
                for _ in 0..count {
                    targets.push((start as i64 + read_i32(&mut pc) as i64) as u32);
                }
                (
                    "tableswitch",
                    Operand::TableSwitch {
                        default_pc: def,
                        low,
                        high,
                        targets,
                    },
                )
            }
            0xab => {
                // lookupswitch
                let pad = (4 - (pc % 4)) % 4;
                pc = (pc + pad).min(n);
                let def = (start as i64 + read_i32(&mut pc) as i64) as u32;
                let npairs = (read_i32(&mut pc).max(0) as usize).min(65536);
                let mut pairs = Vec::with_capacity(npairs);
                for _ in 0..npairs {
                    let val = read_i32(&mut pc);
                    let off = read_i32(&mut pc);
                    pairs.push((val, (start as i64 + off as i64) as u32));
                }
                (
                    "lookupswitch",
                    Operand::LookupSwitch {
                        default_pc: def,
                        pairs,
                    },
                )
            }
            0xac => ("ireturn", Operand::None),
            0xad => ("lreturn", Operand::None),
            0xae => ("freturn", Operand::None),
            0xaf => ("dreturn", Operand::None),
            0xb0 => ("areturn", Operand::None),
            0xb1 => ("return", Operand::None),
            0xb2 => ("getstatic", Operand::Cp(read_u16(&mut pc))),
            0xb3 => ("putstatic", Operand::Cp(read_u16(&mut pc))),
            0xb4 => ("getfield", Operand::Cp(read_u16(&mut pc))),
            0xb5 => ("putfield", Operand::Cp(read_u16(&mut pc))),
            0xb6 => ("invokevirtual", Operand::Cp(read_u16(&mut pc))),
            0xb7 => ("invokespecial", Operand::Cp(read_u16(&mut pc))),
            0xb8 => ("invokestatic", Operand::Cp(read_u16(&mut pc))),
            0xb9 => {
                let idx = read_u16(&mut pc);
                let count = read_u8(&mut pc);
                let _zero = read_u8(&mut pc);
                ("invokeinterface", Operand::InvokeInterface(idx, count))
            }
            0xba => {
                let idx = read_u16(&mut pc);
                let _zero = read_u16(&mut pc);
                ("invokedynamic", Operand::InvokeDynamic(idx))
            }
            0xbb => ("new", Operand::Cp(read_u16(&mut pc))),
            0xbc => ("newarray", Operand::NewArray(read_u8(&mut pc))),
            0xbd => ("anewarray", Operand::Cp(read_u16(&mut pc))),
            0xbe => ("arraylength", Operand::None),
            0xbf => ("athrow", Operand::None),
            0xc0 => ("checkcast", Operand::Cp(read_u16(&mut pc))),
            0xc1 => ("instanceof", Operand::Cp(read_u16(&mut pc))),
            0xc2 => ("monitorenter", Operand::None),
            0xc3 => ("monitorexit", Operand::None),
            0xc4 => {
                // wide prefix
                let sub = read_u8(&mut pc);
                let idx = read_u16(&mut pc);
                match sub {
                    0x15 => ("wide iload", Operand::Local(idx)),
                    0x16 => ("wide lload", Operand::Local(idx)),
                    0x17 => ("wide fload", Operand::Local(idx)),
                    0x18 => ("wide dload", Operand::Local(idx)),
                    0x19 => ("wide aload", Operand::Local(idx)),
                    0x36 => ("wide istore", Operand::Local(idx)),
                    0x37 => ("wide lstore", Operand::Local(idx)),
                    0x38 => ("wide fstore", Operand::Local(idx)),
                    0x39 => ("wide dstore", Operand::Local(idx)),
                    0x3a => ("wide astore", Operand::Local(idx)),
                    0xa9 => ("wide ret", Operand::Local(idx)),
                    0x84 => ("wide iinc", Operand::Iinc(idx, read_i16(&mut pc))),
                    _ => ("wide", Operand::Local(idx)),
                }
            }
            0xc5 => {
                let idx = read_u16(&mut pc);
                let dims = read_u8(&mut pc);
                ("multianewarray", Operand::MultiANewArray(idx, dims))
            }
            0xc6 => ("ifnull", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xc7 => ("ifnonnull", Operand::Branch((start as i64 + read_i16(&mut pc) as i64) as u32)),
            0xc8 => ("goto_w", Operand::Branch((start as i64 + read_i32(&mut pc) as i64) as u32)),
            0xc9 => ("jsr_w", Operand::Branch((start as i64 + read_i32(&mut pc) as i64) as u32)),
            _ => ("unknown", Operand::None),
        };

        out.push(Insn {
            pc: start as u32,
            len: (pc - start) as u32,
            opcode: op,
            mnemonic,
            operand,
        });
    }
    out
}

/// Format a single method's JVM bytecode listing (`javap -c` style with constant pool comments).
pub fn format_method_listing(cf: &ClassFile, m: &MethodInfo) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let Some(code) = &m.code else {
        let _ = writeln!(out, "  // no Code attribute (abstract or native)");
        return out;
    };
    let insns = decode(&code.code);
    for insn in &insns {
        let _ = write!(out, "  {:4}: {:<16}", insn.pc, insn.mnemonic);
        match &insn.operand {
            Operand::None => {}
            Operand::Int(v) => {
                let _ = write!(out, "{v}");
            }
            Operand::Local(idx) => {
                let _ = write!(out, "{idx}");
            }
            Operand::Iinc(idx, delta) => {
                let _ = write!(out, "{idx}, {delta}");
            }
            Operand::Cp(idx) => {
                let _ = write!(out, "#{idx:<12} // {}", cf.format_cp_comment(*idx));
            }
            Operand::InvokeInterface(idx, cnt) => {
                let _ = write!(out, "#{idx}, {cnt:<8} // {}", cf.format_cp_comment(*idx));
            }
            Operand::InvokeDynamic(idx) => {
                let _ = write!(out, "#{idx:<12} // {}", cf.format_cp_comment(*idx));
            }
            Operand::NewArray(atype) => {
                let _ = write!(out, "{}", newarray_type_name(*atype));
            }
            Operand::MultiANewArray(idx, dims) => {
                let _ = write!(out, "#{idx}, {dims:<8} // {}", cf.format_cp_comment(*idx));
            }
            Operand::Branch(target) => {
                let _ = write!(out, "{target}");
            }
            Operand::TableSwitch {
                default_pc,
                low,
                targets,
                ..
            } => {
                let _ = writeln!(out, "{{");
                for (i, &t) in targets.iter().enumerate() {
                    let _ = writeln!(out, "          {}: {t}", low + i as i32);
                }
                let _ = write!(out, "          default: {default_pc}\n        }}");
            }
            Operand::LookupSwitch { default_pc, pairs } => {
                let _ = writeln!(out, "{{");
                for &(val, t) in pairs {
                    let _ = writeln!(out, "          {val}: {t}");
                }
                let _ = write!(out, "          default: {default_pc}\n        }}");
            }
        }
        out.push('\n');
    }
    if !code.exception_table.is_empty() {
        let _ = writeln!(out, "  Exception table:");
        let _ = writeln!(out, "    from    to  target type");
        for ex in &code.exception_table {
            let ty = ex.catch_type.as_deref().unwrap_or("any");
            let _ = writeln!(
                out,
                "    {:4}  {:4}  {:6} {ty}",
                ex.start_pc, ex.end_pc, ex.handler_pc
            );
        }
    }
    out
}

/// Format full class disassembly (`-d`).
pub fn format_class_disasm(cf: &ClassFile) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// {} ({}, major {}){}",
        cf.this_class.replace('/', "."),
        cf.java_version(),
        cf.major_version,
        cf.source_file
            .as_deref()
            .map(|s| format!(", source: {s}"))
            .unwrap_or_default()
    );
    for m in &cf.methods {
        let _ = writeln!(out, "\n{} {}{}:", super::format_member_modifiers(m.access_flags, true), m.name, m.descriptor);
        out.push_str(&format_method_listing(cf, m));
    }
    out
}

/// A call site inside a JVM method (intra-class target or cross-class import).
#[derive(Clone, Debug)]
pub struct JvmCall {
    pub site: u64,
    pub target: Option<u64>,
    pub import_lib: Option<String>,
    pub import_name: Option<String>,
}

/// Extract intra-class and cross-class call targets for Kire's call graph.
pub fn method_calls(cf: &ClassFile, m: &MethodInfo) -> Vec<JvmCall> {
    let Some(code) = &m.code else {
        return Vec::new();
    };
    let mut calls = Vec::new();
    for insn in decode(&code.code) {
        let cp_idx = match insn.operand {
            Operand::Cp(idx) if matches!(insn.opcode, 0xb6..=0xb8) => Some(idx),
            Operand::InvokeInterface(idx, _) => Some(idx),
            _ => None,
        };
        let Some(idx) = cp_idx else { continue };
        let Some((owner, name, desc)) = cp_member_ref(&cf.constant_pool, idx) else {
            continue;
        };
        let site = code.code_offset + insn.pc as u64;
        if owner == cf.this_class {
            let owner_simple = owner.rsplit('/').next().unwrap_or(&owner);
            if let Some(target_m) = cf
                .methods
                .iter()
                .find(|tm| tm.name == name && tm.descriptor == desc)
            {
                if let Some(tc) = &target_m.code {
                    calls.push(JvmCall {
                        site,
                        target: Some(tc.code_offset),
                        import_lib: None,
                        import_name: None,
                    });
                } else {
                    // Abstract or native method declared on this class.
                    calls.push(JvmCall {
                        site,
                        target: None,
                        import_lib: None,
                        import_name: Some(format!("{owner_simple}.{name}")),
                    });
                }
            } else if let Some(sup) = cf.super_class.as_deref()
                && sup != "java/lang/Object"
            {
                // Inherited method invoked via `this` — attribute to superclass so `db link` can resolve it.
                let sup_simple = sup.rsplit('/').next().unwrap_or(sup);
                calls.push(JvmCall {
                    site,
                    target: None,
                    import_lib: Some(format!("{sup_simple}.class")),
                    import_name: Some(format!("{sup_simple}.{name}")),
                });
            } else {
                calls.push(JvmCall {
                    site,
                    target: None,
                    import_lib: None,
                    import_name: Some(format!("{owner_simple}.{name}")),
                });
            }
        } else if owner.starts_with('[') {
            let lib = crate::dex::format_class_name(&owner);
            let simple = crate::dex::short_class_name(&owner);
            calls.push(JvmCall {
                site,
                target: None,
                import_lib: Some(lib),
                import_name: Some(format!("{simple}.{name}")),
            });
        } else if !(owner == "java/lang/Object" && name == "<init>") {
            let owner_simple = owner.rsplit('/').next().unwrap_or(&owner);
            calls.push(JvmCall {
                site,
                target: None,
                import_lib: Some(format!("{owner_simple}.class")),
                import_name: Some(format!("{owner_simple}.{name}")),
            });
        }
    }
    calls
}
