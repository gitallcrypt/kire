//! x86 and x86-64: finding the function's instructions and lifting them
//! to statements.

use crate::hmap::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter,
    Mnemonic, OpKind, Register,
};

use super::ir::*;
use super::{Conv, Ctx};

/// Register numbers: the 16 general registers in encoding order (rax, rcx,
/// rdx, rbx, rsp, rbp, rsi, rdi, r8..r15), then xmm0..xmm15.
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const XMM0: u8 = 16;
/// Segment registers es, cs, ss, ds, fs, gs (after the vector registers).
pub const SEG0: u8 = 64;
/// The x87 registers, by their place from the bottom of the stack (`st0`
/// is the first value pushed): see `simplify::FPU0`.
pub const FPU0: u8 = super::simplify::FPU0;

/// The bytes of an x87 register's value in memory (`fld tbyte`). In 64-bit
/// code the x87 unit is there for `long double` alone, and its values are
/// that; in 32-bit code they are taken for `double`s.
pub const X87_W: u8 = super::simplify::X87_W;
const SEG_NAMES: [&str; 6] = ["es", "cs", "ss", "ds", "fs", "gs"];

const NAMES64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const NAMES32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

/// Whether `name` is a Linux kernel Retbleed / SRSO return thunk (`jmp __x86_return_thunk`).
fn is_return_thunk(name: &str) -> bool {
    let n = name.trim_start_matches('_');
    matches!(
        n,
        "x86_return_thunk" | "x86_return_thunk_r11" | "srso_return_thunk" | "srso_alias_return_thunk"
    )
}

/// If `name` is a Linux kernel retpoline thunk (`__x86_indirect_thunk_rax`, etc.),
/// return the register number it calls/jumps through.
fn retpoline_thunk_reg(name: &str) -> Option<u8> {
    let reg = name.strip_prefix("__x86_indirect_thunk_")?;
    NAMES64
        .iter()
        .position(|&r| r == reg)
        .or_else(|| NAMES32.iter().position(|&r| r == reg))
        .map(|i| i as u8)
}

pub fn reg_name(r: u8, bits: u32, width: u8) -> String {
    if (FPU0..FPU0 + 8).contains(&r) {
        return format!("st{}", r - FPU0);
    }
    if (SEG0..SEG0 + 6).contains(&r) {
        return SEG_NAMES[(r - SEG0) as usize].to_string();
    }
    if r >= XMM0 {
        return format!("{}{}", if width == 32 { "ymm" } else { "xmm" }, r - XMM0);
    }
    let i = r as usize;
    match (bits, width) {
        (64, 8) => NAMES64[i].to_string(),
        (_, 4) if i < 8 => NAMES32[i].to_string(),
        (_, 4) => format!("{}d", NAMES64[i]),
        (_, 2) if i < 8 => NAMES32[i][1..].to_string(),
        (_, 2) => format!("{}w", NAMES64[i]),
        (_, 1) if i < 4 => format!("{}l", &NAMES32[i][1..2]),
        (_, 1) if i < 8 => format!("{}l", &NAMES32[i][1..]),
        (_, 1) => format!("{}b", NAMES64[i]),
        _ if bits == 32 && i < 8 => NAMES32[i].to_string(),
        _ if bits == 16 && i < 8 => NAMES32[i][1..].to_string(),
        _ => NAMES64[i].to_string(),
    }
}

/// Registers a call may change, and the ones arguments are passed in.
pub fn call_regs(conv: Conv) -> (Vec<Loc>, Vec<Loc>) {
    let r = Loc::Reg;
    match conv {
        Conv::SysV => (
            [RAX, RCX, RDX, RSI, RDI, R8, R9, 10, 11]
                .into_iter()
                .map(r)
                .chain((0..16).map(|x| r(XMM0 + x)))
                .collect(),
            [RDI, RSI, RDX, RCX, R8, R9].into_iter().map(r).collect(),
        ),
        Conv::Win64 => (
            [RAX, RCX, RDX, R8, R9, 10, 11]
                .into_iter()
                .map(r)
                .chain((0..6).map(|x| r(XMM0 + x)))
                .collect(),
            [RCX, RDX, R8, R9].into_iter().map(r).collect(),
        ),
        Conv::Cdecl32 => (
            [RAX, RCX, RDX]
                .into_iter()
                .chain(FPU0..FPU0 + 8)
                .map(r)
                .collect(),
            Vec::new(),
        ),
        Conv::Aapcs64 | Conv::GoArm64 | Conv::Aapcs32 | Conv::O32 | Conv::RiscV32 | Conv::RiscV64 => {
            (Vec::new(), Vec::new())
        }
        // Every register but rsp, rbp, r14 (the goroutine) and r15.
        Conv::GoAmd64 => (
            [RAX, RBX, RCX, RDX, RSI, RDI, R8, R9, 10, 11, 12, 13]
                .into_iter()
                .map(r)
                .chain((0..15).map(|x| r(XMM0 + x)))
                .collect(),
            [RAX, RBX, RCX, RDI, RSI, R8, R9, 10, 11]
                .into_iter()
                .map(r)
                .collect(),
        ),
    }
}

/// The function's instructions, by address, and its blocks.
pub struct Decoded {
    pub insns: BTreeMap<u64, Instruction>,
    pub leaders: BTreeSet<u64>,
    /// Jump tables found: the address of the `jmp`, and its targets.
    pub tables: HashMap<u64, Vec<u64>>,
    /// Where those tables are (start, end): data, not code.
    pub data: Vec<(u64, u64)>,
    /// How each table's size was found, and its entries.
    pub sizes: HashMap<u64, (super::TableSize, usize)>,
    /// Where the function starts (its first block, also when a part of it,
    /// GCC's `f.cold`, lies below).
    pub start: u64,
    /// Instructions reached from the entries (not decoded only to fill a
    /// gap nothing reaches), and how many of them are junk
    /// (`junk_instruction`): whether the function is worth decompiling.
    pub reached: usize,
    pub junk: usize,
    /// Of those, how many are zero bytes (`00 00`, `add [rax], al`): a
    /// region of zeros read as code.
    pub zeros: usize,
}

/// Mostly zero bytes (`add [rax], al` after `add [rax], al`): 16 or more,
/// a quarter of what was read.
fn mostly_zeros(zeros: usize, reached: usize) -> bool {
    zeros >= 16 && zeros * 4 >= reached
}

/// Instructions programs don't run in user mode or no compiler writes:
/// input and output, interrupts switched off and on, returns from
/// interrupts, far calls and jumps, the BCD adjustments, `salc`, `arpl`,
/// `bound`, `into`, `lds`/`les`, system registers, and bytes that don't
/// decode at all. Many of them in one place mean the bytes aren't code.
fn junk_instruction(ins: &Instruction) -> bool {
    use Mnemonic as M;
    if ins.code() == iced_x86::Code::INVALID {
        return true;
    }
    if matches!(
        ins.op0_kind(),
        OpKind::FarBranch16 | OpKind::FarBranch32
    ) {
        return true;
    }
    match ins.mnemonic() {
        M::In | M::Out | M::Insb | M::Insw | M::Insd | M::Outsb | M::Outsw | M::Outsd
        | M::Cli | M::Sti | M::Hlt | M::Iret | M::Iretd | M::Iretq | M::Retf
        | M::Daa | M::Das | M::Aaa | M::Aas | M::Aam | M::Aad | M::Salc | M::Arpl
        | M::Bound | M::Into | M::Lds | M::Les | M::Lgdt | M::Lidt | M::Lldt | M::Ltr
        | M::Sgdt | M::Sidt | M::Invd | M::Wbinvd | M::Rdmsr | M::Wrmsr | M::Clts
        | M::Int1 => true,
        // (`int 3`, Linux's `int 0x80`, Windows' `int 0x2e` and `int 0x29`
        // are programs' own.)
        M::Int => !matches!(ins.immediate8(), 3 | 0x80 | 0x2e | 0x29 | 0x2c | 0x2d),
        // (Moves to and from control and debug registers.)
        M::Mov => (0..ins.op_count()).any(|i| {
            ins.op_kind(i) == OpKind::Register && {
                let r = ins.op_register(i);
                r.is_cr() || r.is_dr()
            }
        }),
        _ => false,
    }
}

/// The most instructions one function may have, or None with the check
/// off (`KIRE_JUNK_CHECK_OFF`).
fn max_insns() -> Option<usize> {
    (!crate::switches::on("KIRE_JUNK_CHECK_OFF")).then(|| {
        crate::switches::var("KIRE_DECOMPILE_MAX_INSNS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(60_000)
    })
}

/// Why a function found isn't worth decompiling, if it isn't: its bytes
/// not code (8 or more of the instructions in [`junk_instruction`], at
/// least one in 50: an encrypted or packed region read as code; or mostly zero bytes), or more
/// instructions than the limit (`KIRE_DECOMPILE_MAX_INSNS`, 60,000 by
/// default; the largest functions of the corpus have about a tenth).
/// `KIRE_JUNK_CHECK_OFF` turns them off.
pub fn not_worth_it(d: &Decoded) -> Option<String> {
    let max = max_insns()?;
    let n = d.reached;
    if d.junk >= 8 && d.junk * 50 >= n {
        let junk: Vec<&Instruction> = d.insns.values().filter(|i| junk_instruction(i)).collect();
        let mut kinds: Vec<String> = Vec::new();
        for i in &junk {
            let k = if i.code() == iced_x86::Code::INVALID {
                "bytes that don't decode".to_string()
            } else if matches!(i.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
                "far calls and jumps".to_string()
            } else {
                format!("{:?}", i.mnemonic()).to_lowercase()
            };
            if !kinds.contains(&k) {
                kinds.push(k);
            }
            if kinds.len() == 6 {
                break;
            }
        }
        return Some(format!(
            "not decompiled: {} of the {} instructions read are ones programs don't run or compilers don't write ({}): these bytes look encrypted, like data, or like code made to mislead a disassembler (the disassembly shows them)",
            d.junk,
            n,
            kinds.join(", ")
        ));
    }
    if mostly_zeros(d.zeros, n) {
        return Some(format!(
            "not decompiled: {} of the {} instructions read are zero bytes (`00 00`): a region of zeros, not code (the disassembly shows it)",
            d.zeros, n
        ));
    }
    if d.insns.len() > max {
        return Some(format!(
            "not decompiled: more than the {max} instructions one function may have (KIRE_DECOMPILE_MAX_INSNS; the disassembly shows them)"
        ));
    }
    None
}

/// An x87 instruction?
fn is_x87(ins: &Instruction) -> bool {
    use iced_x86::CpuidFeature as C;
    let st = |r: Register| (Register::ST0 as u32..=Register::ST7 as u32).contains(&(r as u32));
    ins.cpuid_features()
        .iter()
        .any(|f| matches!(f, C::FPU | C::FPU287 | C::FPU387))
        || (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && st(ins.op_register(i)))
}

/// The number of values on the x87 stack before each instruction: 0 on
/// entry, each instruction's pushes and pops, and a call that returns a
/// float (the code after it uses st(0) before pushing) leaves one.
///
/// Whether a call returns a float is a guess (code that saves the result
/// and reloads another value first, `fstp [x]; call sqrt; fld [y]; fxch`,
/// looks like it doesn't), and so is a depth that went below 0 or above 8:
/// what follows one is only taken until code reached without a guess
/// arrives, which then replaces it. Where the two disagree, the difference
/// is what the call's guess got wrong: it is corrected, and the depths
/// found again.
pub fn fpu_depths(d: &Decoded, start: u64, roots: &[u64]) -> HashMap<u64, i32> {
    fpu_depths_with(d, start, roots, &|_| false, &|_| None)
}

/// 32-bit MSVC's math helpers that take their arguments on the x87 stack
/// and leave the result there (`__CIfmod`: `fld m; fld n; call __CIfmod`
/// is `fmod(m, n)`): the C function and how many arguments, by the
/// helper's name (a PDB's), or by its code (without one: `mov edx, T;
/// jmp __cintrindisp2`, where T starts with the function's name, its
/// length first: "\x04fmod"). Since change 433; `KIRE_X87_HELPERS_OFF`.
/// A 64-bit integer from a conversion of 32-bit MSVC's, in edx:eax.
fn dtol_result(n: Expr, out: &mut Vec<StmtKind>) {
    out.push(StmtKind::Assign(Loc::Reg(RAX), Expr::trunc(n.clone(), 4)));
    out.push(StmtKind::Assign(
        Loc::Reg(RDX),
        Expr::trunc(Expr::bin(BinOp::Shr, n, Expr::c(32, 8), 8), 4),
    ));
}

/// 32-bit MSVC's conversion between 64-bit integers and doubles at `t`
/// (`ltod3`, `ultod3`, `dtol3`, `dtoul3`): by its name, or by its code
/// (the same as `functions::name_msvc_helpers`', there for a function, here
/// also for code a jump goes to that no call names: `jmp __dtoul3` after a
/// function's padding). Since change 451; `KIRE_MSVC_CONVERSIONS_OFF`.
pub(crate) fn msvc_conversion(ctx: &Ctx, t: u64) -> Option<&'static str> {
    const ALL: [&str; 4] = ["ltod3", "ultod3", "dtol3", "dtoul3"];
    if !ctx.pe || crate::switches::on("KIRE_MSVC_CONVERSIONS_OFF") {
        return None;
    }
    if let Some(n) = (ctx.name_at)(t) {
        let n = n.trim_start_matches('_');
        if let Some(k) = ALL.iter().find(|k| **k == n) {
            return Some(k);
        }
    }
    const PATS: [(&str, &str); 4] = [
        ("ltod3", "f6 05 ?? ?? ?? ?? 20 75 11 c5 f9 6e c1 c4 e3 79 22 c2 01 62 f1 fe 08 e6 c0 c3"),
        ("ultod3", "f6 05 ?? ?? ?? ?? 20 75 11 c5 f9 6e c1 c4 e3 79 22 c2 01 62 f1 fe 08 7a c0 c3"),
        ("dtol3", "f6 05 ?? ?? ?? ?? 20 75 15 c5 fa 7e c0 62 f1 fd 08 7a c0 c5 f9 7e c0 c4 e3 79 16 c2 01 c3"),
        ("dtoul3", "83 c4 f8 f2 0f 11 04 24 8b 54 24 04 83 c4 08 81 fa 00 00 e0 41 73 07 f2 0f 2c c0 33 d2 c3 81 fa 00 00 f0 43"),
    ];
    let code = (ctx.code_from)(t, 40)?;
    PATS.iter().find_map(|(k, p)| {
        let ok = p.split_whitespace().enumerate().all(|(i, b)| {
            b == "??" || (code.get(i).copied() == u8::from_str_radix(b, 16).ok())
        });
        ok.then_some(*k)
    })
}

/// 32-bit MSVC's SSE2 math function at `t` (`__libm_sse2_sin_precise`:
/// xmm0, and xmm1 for a second argument, in; xmm0 out): the C function and
/// how many arguments, by its name (a PDB's: `__libm_sse2_pow_precise`,
/// `___libm_sse2_sin`), or by its code (`functions::msvc_sse2_math`).
/// Since change 457; `KIRE_SSE2_MATH_OFF`.
pub(crate) fn sse2_math(ctx: &Ctx, t: u64) -> Option<(&'static str, u8)> {
    if !ctx.pe || crate::switches::on("KIRE_SSE2_MATH_OFF") {
        return None;
    }
    if let Some(n) = (ctx.name_at)(t)
        && let Some(f) = n.trim_start_matches('_').strip_prefix("libm_sse2_")
    {
        let f = f.strip_suffix("_precise").unwrap_or(f);
        return crate::functions::SSE2_MATH.iter().find(|m| m.0 == f).copied();
    }
    crate::functions::msvc_sse2_math(&*ctx.read, t)
}

/// The legacy (SSE) encodings by name (`Addsd_xmm_xmmm64`), for
/// `vex_as_legacy`.
fn legacy_codes() -> &'static HashMap<String, Vec<(String, iced_x86::Code)>> {
    static CODES: std::sync::OnceLock<HashMap<String, Vec<(String, iced_x86::Code)>>> = std::sync::OnceLock::new();
    CODES.get_or_init(|| {
        let mut m: HashMap<String, Vec<(String, iced_x86::Code)>> = HashMap::default();
        for c in iced_x86::Code::values() {
            if c.encoding() != iced_x86::EncodingKind::Legacy {
                continue;
            }
            let name = format!("{c:?}");
            if let Some((head, rest)) = name.split_once('_') {
                m.entry(head.to_string()).or_default().push((rest.to_string(), c));
            }
        }
        m
    })
}

/// An instruction's operand as a builder argument.
enum Arg {
    Reg(Register),
    Mem(iced_x86::MemoryOperand),
}

/// The SSE instructions that do what a VEX-encoded one on xmm registers
/// does (`vaddsd xmm1, xmm2, xmm3`: `movapd xmm1, xmm2; addsd xmm1,
/// xmm3`); None for one without an SSE twin (FMA), on ymm registers, or
/// with its result also its second source and an order that matters.
fn vex_as_legacy(ins: &Instruction) -> Option<Vec<Instruction>> {
    use iced_x86::Code;
    let name = format!("{:?}", ins.mnemonic());
    let legacy = name.strip_prefix('V')?;
    let legacy = {
        let mut c = legacy.chars();
        let first = c.next()?.to_ascii_uppercase();
        format!("{first}{}", c.as_str())
    };
    let candidates = legacy_codes().get(&legacy)?;
    let n = ins.op_count();
    if n == 0 || n > 3 {
        return None;
    }
    let arg = |k: u32| -> Option<Arg> {
        match ins.op_kind(k) {
            OpKind::Register => {
                let r = ins.op_register(k);
                (!r.is_ymm() && !r.is_zmm()).then_some(Arg::Reg(r))
            }
            OpKind::Memory => Some(Arg::Mem(iced_x86::MemoryOperand::new(
                ins.memory_base(),
                ins.memory_index(),
                ins.memory_index_scale(),
                ins.memory_displacement64() as i64,
                ins.memory_displ_size(),
                false,
                ins.segment_prefix(),
            ))),
            _ => None,
        }
    };
    // Whether an operand fits a code's operand token (`xmm`, `xmmm64`,
    // `rm32`, `r64`, `m128`).
    let mem_bits = ins.memory_size().size() as u32 * 8;
    let fits = |a: &Arg, tok: &str| -> bool {
        match a {
            Arg::Reg(r) if r.is_xmm() => tok == "xmm" || tok.starts_with("xmmm"),
            Arg::Reg(r) if r.is_gpr32() => tok == "r32" || tok == "rm32",
            Arg::Reg(r) if r.is_gpr64() => tok == "r64" || tok == "rm64",
            Arg::Reg(_) => false,
            Arg::Mem(_) => {
                let bits = tok.trim_start_matches("xmmm").trim_start_matches("rm").trim_start_matches('m');
                (tok.starts_with("xmmm") || tok.starts_with("rm") || tok.starts_with('m'))
                    && bits.parse::<u32>().ok() == Some(mem_bits)
            }
        }
    };
    let find = |a: &Arg, b: &Arg| -> Option<Code> {
        candidates.iter().find_map(|(rest, c)| {
            let toks: Vec<&str> = rest.split('_').collect();
            (toks.len() == 2 && fits(a, toks[0]) && fits(b, toks[1])).then_some(*c)
        })
    };
    let build = |c: Code, a: Arg, b: Arg| -> Option<Instruction> {
        let mut i = match (a, b) {
            (Arg::Reg(x), Arg::Reg(y)) => Instruction::with2(c, x, y).ok()?,
            (Arg::Reg(x), Arg::Mem(m)) => Instruction::with2(c, x, m).ok()?,
            (Arg::Mem(m), Arg::Reg(y)) => Instruction::with2(c, m, y).ok()?,
            _ => return None,
        };
        i.set_ip(ins.ip());
        i.set_len(ins.len());
        i.set_next_ip(ins.next_ip());
        Some(i)
    };
    let reg = |k: u32| (ins.op_kind(k) == OpKind::Register).then(|| ins.op_register(k));
    match n {
        2 => {
            let (a, b) = (arg(0)?, arg(1)?);
            let c = find(&a, &b)?;
            Some(vec![build(c, a, b)?])
        }
        _ => {
            // dst, src1 (a register), src2.
            let (dst, src1) = (reg(0)?, reg(1)?);
            if !dst.is_xmm() || !src1.is_xmm() {
                return None;
            }
            let src2 = arg(2)?;
            let code = find(&Arg::Reg(dst), &src2)?;
            if dst == src1 {
                return Some(vec![build(code, Arg::Reg(dst), src2)?]);
            }
            let same2 = matches!(src2, Arg::Reg(r) if r == dst);
            if same2 {
                // (`vaddsd xmm1, xmm2, xmm1`: the other way round where
                // the order doesn't matter.)
                let commutes = matches!(
                    ins.mnemonic(),
                    Mnemonic::Vaddsd | Mnemonic::Vaddss | Mnemonic::Vmulsd | Mnemonic::Vmulss
                        | Mnemonic::Vandpd | Mnemonic::Vandps | Mnemonic::Vorpd | Mnemonic::Vorps
                        | Mnemonic::Vxorpd | Mnemonic::Vxorps | Mnemonic::Vpxor | Mnemonic::Vpand | Mnemonic::Vpor
                );
                if !commutes {
                    return None;
                }
                let c2 = find(&Arg::Reg(dst), &Arg::Reg(src1))?;
                return Some(vec![build(c2, Arg::Reg(dst), Arg::Reg(src1))?]);
            }
            let copy = build(Code::Movapd_xmm_xmmm128, Arg::Reg(dst), Arg::Reg(src1))?;
            Some(vec![copy, build(code, Arg::Reg(dst), src2)?])
        }
    }
}

pub(crate) fn x87_helper(ctx: &Ctx, t: u64) -> Option<(&'static str, u8)> {
    const HELPERS: &[(&str, u8)] = &[
        ("fmod", 2),
        ("pow", 2),
        ("atan2", 2),
        ("sin", 1),
        ("cos", 1),
        ("tan", 1),
        ("asin", 1),
        ("acos", 1),
        ("atan", 1),
        ("exp", 1),
        ("log", 1),
        ("log10", 1),
        ("sqrt", 1),
        ("sinh", 1),
        ("cosh", 1),
        ("tanh", 1),
    ];
    if crate::switches::on("KIRE_X87_HELPERS_OFF") {
        return None;
    }
    let by = |n: &str| HELPERS.iter().find(|h| h.0 == n).copied();
    if let Some(h) = (ctx.name_at)(t).and_then(|n| n.trim_start_matches('_').strip_prefix("CI").and_then(by)) {
        return Some(h);
    }
    let code = (ctx.code_from)(t, 10)?;
    // (`jmp short` to another's `jmp`: `__CIcosh` and `__CItanh` share
    // `__CIsinh`'s; since change 457, `KIRE_X87_SHORT_JMP_OFF`.)
    let short = code.len() >= 7 && code[5] == 0xeb && !crate::switches::on("KIRE_X87_SHORT_JMP_OFF");
    if code.len() < 7 || code[0] != 0xba || !((code[5] == 0xe9 && code.len() >= 10) || short) {
        return None;
    }
    let table = u32::from_le_bytes([code[1], code[2], code[3], code[4]]) as u64;
    let head = (ctx.read)(table, 9)?;
    let n = *head.first()? as usize;
    let name = std::str::from_utf8(head.get(1..1 + n)?).ok()?;
    by(name)
}

/// 32-bit MSVC's conversion of st(0) to an integer at `t`, which pops it:
/// `__ftol2` and `_ftol` (edx:eax, 64 bits: true) or `__ftoi2` and
/// `__ftol2_sse`, which jumps to it here (eax: false); by name, or by
/// `__ftoi2`'s code (`cmp [sse_level], 2; jl ...; sub esp, 4; fisttp
/// dword [esp]; pop eax; ret`), after a `jmp`. Change 656,
/// `KIRE_X87_FTOL_OFF`.
pub(crate) fn x87_ftol(ctx: &Ctx, t: u64) -> Option<bool> {
    if !ctx.pe || crate::switches::on("KIRE_X87_FTOL_OFF") {
        return None;
    }
    if let Some(n) = (ctx.name_at)(t) {
        match n.trim_start_matches('_') {
            "ftol2" | "ftol" => return Some(true),
            "ftoi2" | "ftol2_sse" => return Some(false),
            _ => {}
        }
    }
    let mut t = t;
    let mut code = (ctx.code_from)(t, 17)?;
    if code.first() == Some(&0xe9) && code.len() >= 5 {
        t = (t + 5).wrapping_add(i32::from_le_bytes([code[1], code[2], code[3], code[4]]) as i64 as u64) & 0xffff_ffff;
        if let Some(n) = (ctx.name_at)(t)
            && n.trim_start_matches('_') == "ftoi2"
        {
            return Some(false);
        }
        code = (ctx.code_from)(t, 17)?;
    }
    const FTOI2: &str = "83 3d ?? ?? ?? ?? 02 7c 08 83 ec 04 db 0c 24 58 c3";
    let ok = code.len() >= 17
        && FTOI2.split_whitespace().enumerate().all(|(i, b)| b == "??" || Some(code[i]) == u8::from_str_radix(b, 16).ok());
    ok.then_some(false)
}

/// With the calls known to return a float (a prototype says so: `atof`):
/// one left on the stack, no guess.
pub fn fpu_depths_with(
    d: &Decoded,
    start: u64,
    roots: &[u64],
    returns_float: &dyn Fn(u64) -> bool,
    // A call of an x87 math helper (`x87_helper`): how many arguments it
    // takes off the stack, and how many results it leaves there (an
    // integer conversion, `x87_ftol`, none).
    helper: &dyn Fn(u64) -> Option<(u8, u8)>,
) -> HashMap<u64, i32> {
    let weak_off = crate::switches::on("KIRE_X87_WEAK_OFF");
    let addrs: Vec<u64> = d.insns.keys().copied().collect();
    let next_of = |a: u64| -> Option<u64> {
        let i = addrs.partition_point(|&x| x <= a);
        addrs.get(i).copied()
    };
    // Does code after a call read st(0) before pushing? (Through a jump:
    // GCC's call of `sqrt` for errno jumps back to where the result is
    // used.)
    // (Or reaches deeper than it has pushed since: `fld [y]; fxch
    // st(1)` after Lua's `luaL_optnumber`, the call's result in st(1);
    // change 488, `KIRE_X87_RESULT_DEPTH_OFF`.)
    let deep = !crate::switches::on("KIRE_X87_RESULT_DEPTH_OFF");
    let float_result = |a: u64| -> bool {
        let mut at = next_of(a);
        let mut pushed = 0i32;
        for _ in 0..12 {
            let Some(x) = at else { return false };
            let Some(ins) = d.insns.get(&x) else {
                return false;
            };
            if is_x87(ins) {
                let inc = ins.fpu_stack_increment_info().increment();
                if pushed == 0 && (inc >= 0 || matches!(ins.mnemonic(), Mnemonic::Fstp | Mnemonic::Fistp)) {
                    return true;
                }
                if !deep {
                    return false;
                }
                // The deepest entry it reads, before its own push.
                let st = (0..ins.op_count())
                    .filter(|&k| ins.op_kind(k) == OpKind::Register)
                    .map(|k| ins.op_register(k) as i32 - Register::ST0 as i32)
                    .filter(|i| (0..8).contains(i))
                    .max();
                let needs = match st {
                    Some(i) if inc < 0 => i, // (`fld st(i)`: st(i) before the push)
                    Some(i) => i + 1,
                    None if inc >= 0 => 1,
                    None => 0,
                };
                if needs > pushed {
                    return true;
                }
                pushed -= inc;
                if pushed < 0 {
                    return false;
                }
                at = next_of(x);
                continue;
            }
            match ins.flow_control() {
                FlowControl::Next => at = next_of(x),
                FlowControl::UnconditionalBranch
                    if !crate::switches::on("KIRE_X87_RESULT_NO_JUMP") =>
                {
                    at = Some(ins.near_branch_target())
                }
                _ => return false,
            }
        }
        false
    };
    // How deep the code after a call reaches into the x87 stack beyond
    // what it pushes itself, along the way it falls through (conditional
    // branches not taken): more than one (a call's result) when the
    // stack was kept across the call, 32-bit MSVC's whole-program
    // optimisation calling a static function it knows leaves the x87
    // stack alone (x86 SDL3's `SDL_SendTouch`: x and y on the stack across
    // `SDL_GetFinger`, then `fxch st(1)`). Change 655,
    // `KIRE_X87_KEPT_ACROSS_CALLS_OFF`.
    let kept_off = crate::switches::on("KIRE_X87_KEPT_ACROSS_CALLS_OFF");
    let reach_after = |a: u64| -> i32 {
        let mut at = next_of(a);
        let mut pushed = 0i32;
        let mut most = 0i32;
        for _ in 0..24 {
            let Some(x) = at else { break };
            let Some(ins) = d.insns.get(&x) else { break };
            if is_x87(ins) {
                let inc = ins.fpu_stack_increment_info().increment();
                let st = (0..ins.op_count())
                    .filter(|&k| ins.op_kind(k) == OpKind::Register)
                    .map(|k| ins.op_register(k) as i32 - Register::ST0 as i32)
                    .filter(|i| (0..8).contains(i))
                    .max();
                let needs = match st {
                    Some(i) if inc < 0 => i,
                    Some(i) => i + 1,
                    None if inc >= 0 => 1,
                    None => 0,
                };
                most = most.max(needs - pushed);
                pushed -= inc;
                at = next_of(x);
                continue;
            }
            match ins.flow_control() {
                FlowControl::Next | FlowControl::ConditionalBranch => at = next_of(x),
                FlowControl::UnconditionalBranch => at = Some(ins.near_branch_target()),
                _ => break,
            }
        }
        most
    };
    // What a guess rests on: the call whose result was guessed, or none
    // to correct (a depth out of range).
    const NO_CALL: u64 = u64::MAX;
    let mut fixed: HashMap<u64, i32> = HashMap::default();
    let mut rounds = 0;
    loop {
        // The depth, and the guess it rests on.
        let mut depth: HashMap<u64, (i32, Option<u64>)> = HashMap::default();
        let mut work: Vec<(u64, i32, Option<u64>)> = std::iter::once(start)
            .chain(roots.iter().copied())
            .map(|a| (a, 0, None))
            .collect();
        // Calls whose guess disagrees with code reached without one.
        let mut wrong: HashMap<u64, i32> = HashMap::default();
        let mut disagree = |guess: Option<u64>, by: i32| {
            if let Some(c) = guess
                && c != NO_CALL
                && by != 0
            {
                wrong.entry(c).or_insert(by);
            }
        };
        while let Some((a, dep, guess)) = work.pop() {
            match depth.get(&a) {
                // A guess gives way to a depth that rests on none.
                Some(&(was, Some(g))) if guess.is_none() && !weak_off => {
                    disagree(Some(g), dep - was)
                }
                Some(&(was, None)) => {
                    disagree(guess, was - dep);
                    continue;
                }
                Some(_) => continue,
                None => {}
            }
            let Some(ins) = d.insns.get(&a) else { continue };
            depth.insert(a, (dep, guess));
            let mut after = dep - ins.fpu_stack_increment_info().increment();
            let mut guess = guess;
            let fc = ins.flow_control();
            if matches!(fc, FlowControl::Call | FlowControl::IndirectCall) {
                if let Some((n, left)) = helper(a) {
                    after = dep - n as i32 + left as i32;
                } else if returns_float(a) {
                    after = 1;
                } else if !kept_off
                    && dep >= 2
                    && !fixed.contains_key(&a)
                    && (2..=dep).contains(&reach_after(a))
                {
                    // (The stack kept across the call: as it was.)
                    after = dep;
                } else {
                    after = fixed
                        .get(&a)
                        .copied()
                        .unwrap_or_else(|| if float_result(a) { 1 } else { 0 });
                    guess = Some(a);
                }
            }
            if !(0..=8).contains(&after) {
                guess = Some(guess.unwrap_or(NO_CALL));
            }
            let after = after.clamp(0, 8);
            if !matches!(
                fc,
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
            ) && let Some(n) = next_of(a)
            {
                work.push((n, after, guess));
            }
            if matches!(
                fc,
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                work.push((ins.near_branch_target(), after, guess));
            }
            for t in d.tables.get(&a).into_iter().flatten() {
                if *t == super::TABLE_HOLE {
                    continue;
                }
                work.push((*t, after, guess));
            }
        }
        // Correct the guesses (a call leaves nothing, or its result), and
        // again while that changes something.
        let mut changed = false;
        for (c, by) in wrong {
            let was = fixed
                .get(&c)
                .copied()
                .unwrap_or_else(|| if float_result(c) { 1 } else { 0 });
            let now = (was + by).clamp(0, 1);
            if now != was && !fixed.contains_key(&c) {
                fixed.insert(c, now);
                changed = true;
            }
        }
        rounds += 1;
        if !changed || weak_off || rounds == 4 {
            return finish(depth);
        }
    }
}

fn finish(depth: HashMap<u64, (i32, Option<u64>)>) -> HashMap<u64, i32> {
    depth.into_iter().map(|(a, (n, _))| (a, n)).collect()
}

/// Follow the code from `start` through every branch inside the function.
///
/// `roots` are more entries (landing pads and handlers reached only when an
/// exception arrives); with `fill`, code in the function's range that
/// nothing reaches is decoded too (padding aside), so nothing is lost.
pub fn discover(
    code: &[u8],
    start: u64,
    bits: u32,
    ctx: &Ctx,
    roots: &[u64],
    fill: bool,
) -> Decoded {
    discover_with(code, start, bits, ctx, roots, fill, &[])
}

/// With more of the function elsewhere (`parts`: GCC's `f.cold`, where
/// the rarely taken paths are moved and jump back from).
pub fn discover_with(
    code: &[u8],
    start: u64,
    bits: u32,
    ctx: &Ctx,
    roots: &[u64],
    fill: bool,
    parts: &[(u64, Vec<u8>)],
) -> Decoded {
    let end = start + code.len() as u64;
    let in_part = |a: u64| {
        parts
            .iter()
            .find(|(s, b)| a >= *s && a < s + b.len() as u64)
            .map(|(s, b)| &b[(a - s) as usize..])
    };
    let inside = |a: u64| (a >= start && a < end) || in_part(a).is_some();
    let mut d = Decoded {
        insns: BTreeMap::new(),
        leaders: BTreeSet::new(),
        tables: HashMap::default(),
        data: Vec::new(),
        sizes: HashMap::default(),
        start,
        reached: 0,
        junk: 0,
        zeros: 0,
    };
    d.leaders.insert(start);
    let mut work = vec![start];
    let mut extra: Vec<u64> = roots.iter().rev().copied().filter(|&r| inside(r)).collect();
    let mut tried: BTreeSet<u64> = BTreeSet::new();
    // (Reading stops once it is clear the function isn't worth it, see
    // `not_worth_it`: an encrypted region read as code goes on for
    // hundreds of kilobytes.)
    let limit = max_insns();
    let mut enough = false;
    // (Code decoded to fill a gap nothing reaches isn't counted: tables
    // and data between functions decode as anything.)
    let mut filling = false;
    let mut uncounted: crate::hmap::HashSet<u64> = Default::default();
    // (Where the search for a gap goes on from: the last root tried, the
    // bytes before it having none; from the start again once code before
    // it is decoded. A protector's code with thousands of gaps, searched
    // from the start for each, took most of a minute.)
    let mut fill_from = start;
    loop {
        while let Some(mut ip) = work.pop() {
            // (Nor code reached through a jump table, or from code that
            // was: a table read wrong leads into data.)
            let counts = !filling && !uncounted.contains(&ip);
            loop {
                if enough || !inside(ip) || d.insns.contains_key(&ip) {
                    break;
                }
                let bytes = if ip >= start && ip < end {
                    &code[(ip - start) as usize..]
                } else {
                    match in_part(ip) {
                        Some(b) => b,
                        None => break,
                    }
                };
                let mut dec = Decoder::with_ip(bits, bytes, ip, DecoderOptions::NONE);
                let ins = dec.decode();
                if ins.is_invalid() {
                    break;
                }
                d.insns.insert(ip, ins);
                if ip < fill_from {
                    fill_from = start;
                }
                if counts {
                    d.reached += 1;
                    d.junk += usize::from(junk_instruction(&ins));
                    d.zeros += usize::from(bytes.iter().take(ins.len()).all(|&b| b == 0));
                }
                if let Some(max) = limit
                    && ((d.junk >= 8 && d.junk * 50 >= d.reached)
                        || mostly_zeros(d.zeros, d.reached)
                        || d.insns.len() > max)
                {
                    enough = true;
                    break;
                }
                let next = ins.next_ip();
                if (ins.flow_control() == FlowControl::Call && call_noreturn(&ins, ctx))
                    || (matches!(
                        ins.flow_control(),
                        FlowControl::Call | FlowControl::IndirectCall
                    ) && ends_own_process(&d.insns, &ins, ctx))
                {
                    break;
                }
                match ins.flow_control() {
                    FlowControl::Return | FlowControl::Exception => break,
                    FlowControl::Interrupt if ins.mnemonic() == Mnemonic::Int3 => break,
                    _ if matches!(ins.mnemonic(), Mnemonic::Hlt | Mnemonic::Ud2) => break,
                    _ if is_fastfail(&ins) => break,
                    FlowControl::UnconditionalBranch => {
                        if is_near(&ins) {
                            let t = ins.near_branch_target();
                            if inside(t) {
                                d.leaders.insert(t);
                                work.push(t);
                                if !counts {
                                    uncounted.insert(t);
                                }
                            }
                        }
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        let t = ins.near_branch_target();
                        if inside(t) {
                            d.leaders.insert(t);
                            work.push(t);
                            if !counts {
                                uncounted.insert(t);
                            }
                        }
                        d.leaders.insert(next);
                    }
                    FlowControl::IndirectBranch => {
                        if let Some((targets, table, how)) =
                            jump_table(&d, ip, bits, ctx, start, end, &inside)
                        {
                            for &t in targets.iter().filter(|t| **t != super::TABLE_HOLE) {
                                d.leaders.insert(t);
                                work.push(t);
                                uncounted.insert(t);
                            }
                            d.sizes.insert(ip, (how, targets.len()));
                            d.tables.insert(ip, targets);
                            if table.1 > table.0 {
                                d.data.push(table);
                            }
                        }
                        break;
                    }
                    _ => {}
                }
                ip = next;
            }
        }
        if enough {
            break;
        }
        if !extra.is_empty() {
            for r in extra.drain(..) {
                if !covered(&d, r) {
                    d.leaders.insert(r);
                    work.push(r);
                }
            }
            continue;
        }
        if fill && let Some(r) = gap_root(&d, code, start, fill_from, bits, &tried) {
            fill_from = r;
            filling = true;
            tried.insert(r);
            d.leaders.insert(r);
            work.push(r);
            continue;
        }
        break;
    }
    d
}

/// Is `a` inside an instruction already decoded?
fn covered(d: &Decoded, a: u64) -> bool {
    d.insns
        .range(..=a)
        .next_back()
        .is_some_and(|(&ip, ins)| a < ip + ins.len() as u64)
}

/// The first instruction in the function's range that nothing reached
/// (padding and jump tables aside), not tried before.
/// Instructions that do nothing, used as padding: `nop`, `int3`, and the
/// long forms compilers use (`lea esi, [esi+0]`, `mov edi, edi`,
/// `xchg ax, ax`), when the register is full width.
pub fn is_filler(ins: &Instruction, bits: u32) -> bool {
    use Mnemonic as M;
    match ins.mnemonic() {
        M::Nop | M::Int3 => true,
        M::Lea => {
            let r = ins.op0_register();
            r.size() * 8 == bits as usize
                && ins.memory_displacement64() == 0
                && ((ins.memory_base() == r && ins.memory_index() == Register::None)
                    || (ins.memory_base() == Register::None
                        && ins.memory_index() == r
                        && ins.memory_index_scale() == 1))
        }
        M::Mov | M::Xchg => {
            ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register()
                && (ins.op0_register().size() * 8 == bits as usize
                    || ins.op0_register() == Register::AX)
        }
        _ => false,
    }
}

/// (`from`: where to look from, a root tried or the start.)
fn gap_root(d: &Decoded, code: &[u8], start: u64, from: u64, bits: u32, tried: &BTreeSet<u64>) -> Option<u64> {
    let end = start + code.len() as u64;
    let mut gaps = Vec::new();
    let mut cur = from;
    // (The function's own bytes: not a part of it elsewhere, `f.cold`.)
    for (&ip, ins) in d.insns.range(from..end) {
        if ip > cur {
            gaps.push((cur, ip));
        }
        cur = cur.max(ip + ins.len() as u64);
    }
    if cur < end {
        gaps.push((cur, end));
    }
    'gaps: for (g0, g1) in gaps {
        let mut p = g0;
        while p < g1 {
            if let Some(&(_, e)) = d.data.iter().find(|r| p >= r.0 && p < r.1) {
                p = e;
                continue;
            }
            let off = (p - start) as usize;
            if matches!(code[off], 0xcc | 0x90 | 0x00) {
                p += 1;
                continue;
            }
            let ins = Decoder::with_ip(
                bits,
                &code[off..(g1 - start) as usize],
                p,
                DecoderOptions::NONE,
            )
            .decode();
            if ins.is_invalid() {
                p += 1;
                continue;
            }
            if is_filler(&ins, bits) {
                p += ins.len() as u64;
                continue;
            }
            if tried.contains(&p) {
                continue 'gaps;
            }
            return Some(p);
        }
    }
    None
}

/// Does the instruction at `a` take a call's arguments off the stack
/// (`add esp, N`, `pop r`, `lea esp, [...]`)?
fn next_pops(d: &Decoded, a: u64) -> bool {
    let pops = |x: &Instruction| match x.mnemonic() {
        Mnemonic::Add | Mnemonic::Sub => {
            x.op0_kind() == OpKind::Register && x.op0_register() == Register::ESP
        }
        Mnemonic::Pop => x.op0_kind() == OpKind::Register && x.op0_register() != Register::ESP,
        Mnemonic::Lea => x.op0_register() == Register::ESP,
        _ => false,
    };
    if d.insns.get(&a).is_some_and(pops) {
        return true;
    }
    if crate::switches::on("KIRE_POPS_AFTER_JUMP_OFF") {
        return false;
    }
    // (Or a little further: through a `jmp` to where the paths join, past
    // registers loaded first: `call f; jmp L` ... `L: mov ecx, [esp+N];
    // add esp, 0xc`, MSVC taking two calls' arguments off at once, Lua's
    // `pushline`.)
    let mut a = a;
    let mut jumped = false;
    for _ in 0..6 {
        let Some(x) = d.insns.get(&a) else {
            return false;
        };
        if pops(x) {
            return true;
        }
        match x.mnemonic() {
            Mnemonic::Jmp if !jumped && x.op0_kind() == OpKind::NearBranch32 => {
                jumped = true;
                a = x.near_branch_target();
            }
            Mnemonic::Mov
                if x.op0_kind() == OpKind::Register
                    && !matches!(x.op0_register(), Register::ESP | Register::EBP) =>
            {
                a = x.next_ip();
            }
            _ => return false,
        }
    }
    false
}

/// The name of the function a call calls (an import's through its slot).
fn call_name(ins: &Instruction, ctx: &Ctx) -> Option<String> {
    match ins.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            (ctx.name_at)(ins.near_branch_target())
        }
        OpKind::Memory if ins.is_ip_rel_memory_operand() => {
            (ctx.slot_name)(ins.ip_rel_memory_address())
        }
        OpKind::Memory
            if ins.memory_base() == Register::None && ins.memory_index() == Register::None =>
        {
            (ctx.slot_name)(ins.memory_displacement64())
        }
        _ => None,
    }
}

/// Does this call end the process: `TerminateProcess(GetCurrentProcess(),
/// code)` (MSVC's `__raise_securityfailure`, which the stack cookie check
/// reaches), the handle the one `GetCurrentProcess` returned just before
/// (`push eax`, `mov rcx, rax`) or the same pseudo-handle, -1, written
/// out? Read back from the call through the instructions before it.
pub(crate) fn ends_own_process(
    insns: &BTreeMap<u64, Instruction>,
    ins: &Instruction,
    ctx: &Ctx,
) -> bool {
    if crate::switches::on("KIRE_TERMINATE_SELF_OFF") {
        return false;
    }
    let is = |x: &Instruction, n: &str| {
        call_name(x, ctx).is_some_and(|m| {
            let m = m.trim_start_matches("__imp_").trim_start_matches('_');
            m.split('@').next() == Some(n)
        })
    };
    if !is(ins, "TerminateProcess") {
        return false;
    }
    let bits64 = ins.code_size() == iced_x86::CodeSize::Code64;
    // The handle: the first argument (the last pushed, or rcx).
    let mut handle_from_eax = false;
    let mut at = ins.ip();
    for _ in 0..6 {
        let Some((_, x)) = insns.range(..at).next_back() else {
            return false;
        };
        if x.next_ip() != at {
            return false;
        }
        at = x.ip();
        if handle_from_eax {
            // Back to the call that set eax/rax, past constants pushed or
            // put in registers that aren't it.
            if x.flow_control() == FlowControl::Call
                || x.flow_control() == FlowControl::IndirectCall
            {
                return is(x, "GetCurrentProcess");
            }
            let writes_ax = x.op_count() > 0
                && x.op0_kind() == OpKind::Register
                && x.op0_register().full_register() == Register::RAX
                && x.mnemonic() != Mnemonic::Push;
            if writes_ax {
                return false;
            }
            continue;
        }
        let first = if bits64 {
            // `mov rcx, rax` / `or rcx, -1` / `mov rcx, -1`.
            x.op_count() == 2
                && x.op0_kind() == OpKind::Register
                && x.op0_register().full_register() == Register::RCX
        } else {
            x.mnemonic() == Mnemonic::Push
        };
        if !first {
            // (x64: the code, in edx, may be put after the handle.)
            if bits64
                && x.op_count() > 0
                && x.op0_kind() == OpKind::Register
                && x.op0_register().full_register() == Register::RDX
            {
                continue;
            }
            return false;
        }
        let op = if bits64 { 1 } else { 0 };
        match x.op_kind(op) {
            OpKind::Register if x.op_register(op).full_register() == Register::RAX => {
                handle_from_eax = true;
            }
            OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8 => {
                let v = x.immediate(op);
                let minus1 = if bits64 {
                    v == u64::MAX
                } else {
                    v as u32 == u32::MAX
                };
                return minus1
                    && (x.mnemonic() == Mnemonic::Or
                        || x.mnemonic() == Mnemonic::Mov
                        || x.mnemonic() == Mnemonic::Push);
            }
            _ => return false,
        }
    }
    false
}

/// Is this a call to a function that doesn't return?
pub(crate) fn call_noreturn(ins: &Instruction, ctx: &Ctx) -> bool {
    let name = match ins.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            // A function of the binary found not to return.
            if ctx.known_noreturn(ins.near_branch_target()) {
                return true;
            }
            (ctx.name_at)(ins.near_branch_target())
        }
        OpKind::Memory if ins.is_ip_rel_memory_operand() => {
            (ctx.slot_name)(ins.ip_rel_memory_address())
        }
        OpKind::Memory
            if ins.memory_base() == Register::None && ins.memory_index() == Register::None =>
        {
            (ctx.slot_name)(ins.memory_displacement64())
        }
        _ => None,
    };
    name.is_some_and(|n| super::is_noreturn(&n))
}

fn is_near(ins: &Instruction) -> bool {
    matches!(
        ins.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
}

/// The targets of `jmp` through a jump table, found by working out the
/// target expression from the instructions before it.
fn jump_table(
    d: &Decoded,
    jmp: u64,
    bits: u32,
    ctx: &Ctx,
    start: u64,
    end: u64,
    // In the function: between start and end, or in a part of it
    // elsewhere (GCC's `f.cold`, where unreachable cases go).
    inside: &dyn Fn(u64) -> bool,
) -> Option<(Vec<u64>, (u64, u64), super::TableSize)> {
    use super::{TableFix, TableSize};
    // What the project says, first: the targets outright.
    let fix = ctx.table_fix(jmp);
    if let Some(TableFix::Targets(ts)) = &fix {
        let ts: Vec<u64> = ts.iter().copied().filter(|&t| inside(t)).collect();
        return (!ts.is_empty()).then_some((ts, (0, 0), TableSize::Given));
    }
    // The instructions leading to the jump, in a straight line (gcc may
    // put the saving of registers between the bound and the jump: `cmp
    // eax, 10; ja L; push r13; lea rdx, [table]; push r12; ...; jmp rax`).
    let mut path: Vec<&Instruction> = Vec::new();
    let mut a = jmp;
    for _ in 0..24 {
        let ins = d.insns.get(&a)?;
        path.push(ins);
        // The previous instruction ends where this one starts, and goes on
        // to it (not a `jmp` elsewhere: other code's).
        match d.insns.range(..a).next_back() {
            Some((&p, pi))
                if pi.next_ip() == a
                    && !matches!(
                        pi.flow_control(),
                        iced_x86::FlowControl::UnconditionalBranch
                            | iced_x86::FlowControl::IndirectBranch
                            | iced_x86::FlowControl::Return
                            | iced_x86::FlowControl::Interrupt
                    ) =>
            {
                a = p
            }
            _ => break,
        }
    }
    path.reverse();
    // The bound: `cmp idx, N` followed by `ja default`. Further back than
    // the twelve instructions before the jump, only on the register the
    // table is then read with, unchanged until then.
    let near = path.len().saturating_sub(12);
    let indexes_with = |i: usize, r: Register| -> bool {
        for ins in &path[i + 2..] {
            if (0..ins.op_count()).any(|k| ins.op_kind(k) == OpKind::Memory)
                && ins.memory_index().full_register() == r
            {
                return true;
            }
            if ins.op_count() > 0
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register().full_register() == r
            {
                return false;
            }
        }
        false
    };
    let mut count: Option<u64> = None;
    for (i, w) in path.windows(2).enumerate() {
        if w[0].mnemonic() == Mnemonic::Cmp
            && matches!(w[1].condition_code(), ConditionCode::a | ConditionCode::ae)
            && w[0].op1_kind() != OpKind::Register
            && w[0].op1_kind() != OpKind::Memory
            && (i >= near
                || (w[0].op0_kind() == OpKind::Register
                    && indexes_with(i, w[0].op0_register().full_register())))
        {
            let n = w[0].immediate(1);
            count = Some(if w[1].condition_code() == ConditionCode::a {
                n + 1
            } else {
                n
            });
        }
    }
    // Or a branch into the table's code when in range, from elsewhere:
    // `cmp r14b, 0x1e; jbe L` with `L: lea rdx, [table]; ...; jmp rax`.
    if count.is_none()
        && let Some(first) = path.first()
    {
        let mut from: Vec<u64> = Vec::new();
        for (&ip, ins) in d.insns.range(start..end) {
            if is_near(ins)
                && ins.near_branch_target() == first.ip()
                && matches!(ins.condition_code(), ConditionCode::be | ConditionCode::b)
                && let Some((_, c)) = d.insns.range(..ip).next_back()
                && c.next_ip() == ip
                && c.mnemonic() == Mnemonic::Cmp
                && c.op0_kind() == OpKind::Register
                && !matches!(c.op1_kind(), OpKind::Register | OpKind::Memory)
            {
                let n = c.immediate(1);
                from.push(if ins.condition_code() == ConditionCode::be {
                    n + 1
                } else {
                    n
                });
            }
        }
        // (Only one way in, or all agreeing.)
        if !from.is_empty() && from.iter().all(|&n| n == from[0]) {
            count = Some(from[0]);
        }
    }
    // ... or as many entries as the project gives.
    let given = match fix {
        Some(TableFix::Count(n)) => {
            count = Some(n);
            true
        }
        _ => false,
    };
    let width = (bits / 8) as u8;
    let read = |a: u64, n: usize| -> Option<u64> {
        let b = (ctx.read)(a, n)?;
        Some(match n {
            1 => *b.first()? as u64,
            4 => u32::from_le_bytes(b.try_into().ok()?) as u64,
            8 => u64::from_le_bytes(b.try_into().ok()?),
            _ => return None,
        })
    };
    // The table's block after a way out, reached by branches only: the
    // registers set before it are the ones before the branch. Change 1040,
    // `KIRE_TABLE_BRANCHED_TO_OFF`.
    let seeds: Option<u64> = path.first().and_then(|f| {
        let falls = d.insns.range(..f.ip()).next_back().is_some_and(|(_, p)| {
            p.next_ip() == f.ip()
                && !matches!(
                    p.flow_control(),
                    FlowControl::UnconditionalBranch
                        | FlowControl::IndirectBranch
                        | FlowControl::Return
                        | FlowControl::Interrupt
                )
        });
        if falls || bits != 64 || crate::switches::on("KIRE_TABLE_BRANCHED_TO_OFF") {
            return None;
        }
        d.insns
            .range(start..end)
            .find(|(_, i)| {
                matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch)
                    && is_near(i)
                    && i.near_branch_target() == f.ip()
            })
            .map(|(a, _)| *a)
    });
    // From the jump back along the path, each start tried in turn: a
    // switch entered with a known value (`mov eax, 0x3f3f; sub eax,
    // 0x3f3f` before the table, zlib's `inflateBack`, other paths jumping
    // in after it) would otherwise index the table with a constant.
    let mut found = None;
    let whole = &path;
    for from in 0..whole.len() {
        let path = &whole[from..];
        // Symbolic values of the registers along the path; a register
        // set to an address before it (MSVC keeps the image base in one
        // across a loop: `lea rdx, [__ImageBase]`).
        let mut lift = Lifter::new(bits, Conv::SysV, ctx);
        let mut env: HashMap<Loc, Expr> = HashMap::default();
        if bits == 64
            && let Some(first) = path.first()
        {
            let mut seen: HashSet<u8> = HashSet::default();
            // (Nor the register a bound is checked on: the index, not an
            // address another path left in it. `lea rdx, [format]; ...;
            // jmp L; cmp edx, 4; ja M; mov edx, edx; ...; jmp rdx` in
            // Redis's `setProtocolError` by clang lost its `switch`.
            // Change 1040, `KIRE_TABLE_INDEX_SEEDED`.)
            if !crate::switches::on("KIRE_TABLE_INDEX_SEEDED") {
                for w in path.windows(2) {
                    if w[0].mnemonic() == Mnemonic::Cmp
                        && w[0].op0_kind() == OpKind::Register
                        && !matches!(w[0].op1_kind(), OpKind::Register | OpKind::Memory)
                        && matches!(w[1].condition_code(), ConditionCode::a | ConditionCode::ae)
                    {
                        seen.insert(reg_no(w[0].op0_register()));
                    }
                }
            }
            // (Not the registers a way out restores, `pop rbp; ret` laid
            // out between: the table's address, kept in rbp across the
            // loop, is still there. gcc BusyBox's `print_ascii` and
            // `option_to_env` lost the whole `switch`. Change 976,
            // `KIRE_TABLE_BASE_POPPED`.)
            let popped = crate::switches::on("KIRE_TABLE_BASE_POPPED");
            let mut way_out = false;
            // (Of a later start the block's own first, `lea rdx,
            // [__ImageBase]` before `cdqe`: skipped with 1040, and Lua's
            // `luaV_equalobj` by MSVC lost its `switch`. Change 1047,
            // `KIRE_TABLE_SEEDS_SKIP_BLOCK`.)
            let own = match seeds {
                Some(_) if !crate::switches::on("KIRE_TABLE_SEEDS_SKIP_BLOCK") => whole.first().map_or(0, |f| f.ip()),
                _ => first.ip(),
            };
            let block = d.insns.range(own..first.ip()).rev();
            for (_, i) in block.chain(d.insns.range(..seeds.unwrap_or(first.ip())).rev()).take(400) {
                match i.flow_control() {
                    iced_x86::FlowControl::Return | iced_x86::FlowControl::UnconditionalBranch => way_out = true,
                    _ if i.mnemonic() == Mnemonic::Pop => {}
                    _ => way_out = false,
                }
                if way_out && !popped {
                    continue;
                }
                if i.op_count() == 0 || i.op0_kind() != OpKind::Register {
                    continue;
                }
                let r = i.op0_register();
                if r.size() != 8 {
                    continue;
                }
                let n = reg_no(r);
                if !seen.insert(n) {
                    continue;
                }
                if i.mnemonic() == Mnemonic::Lea && i.memory_base() == Register::RIP {
                    env.insert(Loc::Reg(n), Expr::Const(i.memory_displacement64(), 8));
                }
            }
        }
        // 32-bit position-independent code: the GOT's address the
        // function's start put in a register (`call __x86.get_pc_thunk.bx;
        // add ebx, n`), kept there (a second switch after the first's).
        if bits == 32
            && let Some(first) = path.first()
        {
            let mut known: HashMap<Register, u64> = HashMap::default();
            let mut popped: Option<u64> = None;
            // (A path that starts in a piece laid out before the function,
            // a BBT chunk, has nothing of it before.)
            // (Code after a `ret` or a jump is come to by a branch: with what
            // was known there, not after a way out laid between, `mov edx,
            // [esp+0x1c]; sub edx, gs:0x14; ...; ret`: Lua's
            // `luaV_equalobj`, whose GOT is in edx. Change 1053,
            // `KIRE_TABLE_AFTER_WAY_OUT_OFF`.)
            let by_branch = !crate::switches::on("KIRE_TABLE_AFTER_WAY_OUT_OFF");
            let mut at_target: HashMap<u64, HashMap<Register, u64>> = HashMap::default();
            let mut ended = false;
            for (&ip, i) in d.insns.range(start..=first.ip().max(start)) {
                if by_branch {
                    if let Some(k) = at_target.get(&ip) {
                        if ended {
                            known = k.clone();
                        } else {
                            known.retain(|r, v| k.get(r) == Some(v));
                        }
                    }
                    ended = matches!(
                        i.flow_control(),
                        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return
                    );
                    if matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) && is_near(i) {
                        at_target
                            .entry(i.near_branch_target())
                            .and_modify(|k| k.retain(|r, v| known.get(r) == Some(v)))
                            .or_insert_with(|| known.clone());
                    }
                }
                if ip >= first.ip() {
                    break;
                }
                if i.flow_control() == iced_x86::FlowControl::Call && is_near(i) {
                    let t = i.near_branch_target();
                    if t == i.next_ip() {
                        popped = Some(t);
                        continue;
                    }
                    if let Some(r) = pc_thunk(ctx, t) {
                        known.insert(r, i.next_ip());
                        continue;
                    }
                }
                if let Some(v) = popped.take()
                    && i.mnemonic() == Mnemonic::Pop
                    && i.op0_kind() == OpKind::Register
                {
                    known.insert(i.op0_register(), v);
                    continue;
                }
                if i.mnemonic() == Mnemonic::Add
                    && i.op0_kind() == OpKind::Register
                    && matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate8to32)
                    && let Some(v) = known.get_mut(&i.op0_register())
                {
                    *v = v.wrapping_add(i.immediate(1)) & 0xffff_ffff;
                    continue;
                }
                // Anything else writing a register: unknown again.
                if i.op_count() > 0
                    && i.op0_kind() == OpKind::Register
                    && !matches!(
                        i.mnemonic(),
                        Mnemonic::Push | Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt
                    )
                {
                    known.remove(&i.op0_register());
                }
            }
            for (r, v) in known {
                env.insert(Loc::Reg(reg_no(r)), Expr::Const(v, 4));
            }
        }
        // The value the bound is checked on (`cmp eax, 0x49`).
        let mut bounded: Option<Expr> = None;
        // 32-bit position-independent code: the address after a call that
        // reads its return address, the base of the table's entries (`call
        // __x86.get_pc_thunk.bx; add ebx, GOT - here`, or clang's `call
        // next; next: pop ebx`).
        let mut popped: Option<u64> = None;
        for ins in path.iter() {
            if bits == 32 && ins.flow_control() == iced_x86::FlowControl::Call && is_near(ins) {
                let t = ins.near_branch_target();
                if t == ins.next_ip() {
                    popped = Some(t);
                    continue;
                }
                if let Some(r) = pc_thunk(ctx, t) {
                    env.insert(Loc::Reg(reg_no(r)), Expr::Const(ins.next_ip(), 4));
                    continue;
                }
            }
            if let Some(v) = popped.take()
                && ins.mnemonic() == Mnemonic::Pop
                && ins.op0_kind() == OpKind::Register
            {
                env.insert(Loc::Reg(reg_no(ins.op0_register())), Expr::Const(v, 4));
                continue;
            }
            if ins.mnemonic() == Mnemonic::Cmp && ins.op0_kind() == OpKind::Register {
                bounded = env.get(&Loc::Reg(reg_no(ins.op0_register()))).cloned();
            }
            let stmts = lift.lift(ins);
            for s in stmts {
                if let StmtKind::Assign(l, e) = s.kind {
                    let e = super::simplify::simplify(subst_env(e, &env));
                    // (On memory: `cmp byte [aiClass + rax], 0x1e`, GCC's
                    // `switch (aiClass[*z])`: the bound is on the class, and
                    // its table was read as one of characters, all but four
                    // of the cases lost. SQLite's `sqlite3GetToken`. Change
                    // 1027, `KIRE_MEMORY_BOUND_OFF`.)
                    if ins.mnemonic() == Mnemonic::Cmp
                        && ins.op0_kind() == OpKind::Memory
                        && l == Loc::Flags
                        && let Expr::Flags(_, a, ..) = &e
                        && !crate::switches::on("KIRE_MEMORY_BOUND_OFF")
                    {
                        bounded = Some((**a).clone());
                    }
                    env.insert(l, e);
                }
            }
        }
        // A byte table read at `x + t` where the bound is on `x + c` (the
        // constants folded together): it starts at `t - c`.
        let unfold = |t2: Option<(u64, Expr)>| -> Option<u64> {
            let (t, x) = t2?;
            // (Bytes at a constant that isn't in the image: a member of a
            // struct, `g->gcstate`, not a table.)
            read(t, 1)?;
            if let Some(Expr::Bin(BinOp::Add, y, c, w)) = &bounded
                && let Expr::Const(c, cw) = **c
                && **y == x
            {
                let c = super::ir::sign_extend(c, cw) as u64;
                let mask = if *w >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (8 * *w as u32)) - 1
                };
                return Some(t.wrapping_sub(c) & mask);
            }
            // The bound is on the index into the bytes, not on the byte read
            // (`switch (aiClass[*z])` checks the class: a lookup, then the
            // table).
            let strip = |e: &Expr| -> Expr {
                match e {
                    Expr::Zext(a, ..) | Expr::Sext(a, ..) => (**a).clone(),
                    e => e.clone(),
                }
            };
            match &bounded {
                Some(b) if strip(b) == strip(&x) || *b == x => Some(t),
                Some(_) => None,
                None => Some(t),
            }
        };
        let Some(jump) = path.last() else { continue };
        let target = match jump.op0_kind() {
            OpKind::Register => {
                match env
                    .get(&Loc::Reg(reg_no(jump.op0_register())))
                    .cloned()
                {
                    Some(e) => e,
                    None => continue,
                }
            }
            OpKind::Memory => {
                let addr = lift.addr(jump);
                super::simplify::simplify(Expr::load(subst_env(addr, &env), (bits / 8) as u8))
            }
            _ => continue,
        };
        // 32-bit position-independent code whose GOT register came from the
        // frame or from where the path doesn't show it. (`.got.plt`, where
        // there is one after `.got`.)
        let target = match ctx.got.iter().max() {
            Some(&g) if bits == 32 && !crate::switches::on("KIRE_TABLE_GOT_UNKNOWN_OFF") => table_from_got(target, g),
            _ => target,
        };
        // (table, entry size, entry -> target); a second table of byte
        // indexes into the first (MSVC: `movzx eax, byte [rdx+rcx+idx]`,
        // `mov ecx, [rdx+rax*4+offs]`, `add rcx, rdx`).
        let decode: Box<dyn Fn(u64) -> Option<u64>>;
        let bytes_table: Option<u64>;
        let table: u64;
        let esize: u64;
        match &target {
            // jmp [table + idx*8]
            Expr::Load(a, w, _) if *w == width => {
                let (t, scale) = match table_index(a) {
                    Some(x) => x,
                    None => continue,
                };
                table = t;
                esize = scale;
                bytes_table = unfold(byte_table(a));
                decode = Box::new(move |e| read(e, esize as usize));
            }
            // base + sext(*(int32_t*)(table + idx*4)): relative entries.
            Expr::Bin(BinOp::Add, x, y, _) => {
                let (base, entry) = match (&**x, &**y) {
                    (Expr::Global(b), e) | (e, Expr::Global(b)) => (*b, e),
                    (Expr::Const(b, 8), e) | (e, Expr::Const(b, 8)) if bits == 64 => (*b, e),
                    // (32-bit position-independent code: entries from the
                    // GOT, `mov edx, [ebx+eax*4-0x1ff4]; add edx, ebx`.)
                    (Expr::Const(b, 4), e) | (e, Expr::Const(b, 4)) if bits == 32 => (*b, e),
                    _ => continue,
                };
                let load: &Expr = match entry {
                    Expr::Sext(l, 4, _) | Expr::Zext(l, 4, _) => l,
                    l @ Expr::Load(..) => l,
                    _ => continue,
                };
                // (Eight-byte entries: gcc's large code model, `lea rax,
                // [table]; add rax, [rax+rdi*8]`.)
                let lw = match load {
                    Expr::Load(_, 8, _) if bits == 64 => 8,
                    _ => 4,
                };
                let Expr::Load(a, w, _) = load else {
                    continue;
                };
                if *w != lw {
                    continue;
                }
                let (t, scale) = match table_index(a) {
                    Some(x) => x,
                    None => continue,
                };
                table = t;
                esize = scale;
                bytes_table = unfold(byte_table(a));
                let signed = matches!(entry, Expr::Sext(..)) || lw == 8;
                let mask = if bits == 32 {
                    u32::MAX as u64
                } else {
                    u64::MAX
                };
                decode = Box::new(move |e| {
                    let v = read(e, lw as usize)?;
                    let off = if lw == 8 {
                        v as i64
                    } else if signed {
                        v as u32 as i32 as i64
                    } else {
                        v as i64
                    };
                    Some(base.wrapping_add(off as u64) & mask)
                });
            }
            _ => continue,
        }
        found = Some((table, esize, decode, bytes_table));
        break;
    }
    let (table, esize, decode, bytes_table) = found?;
    let max = count.unwrap_or(1024).min(1024);
    // (No range check found: the function's code read straight through, for
    // where its instructions start, and for the next table it reads: this
    // one ends there at the latest. Its entries, taken from this table's
    // address, could look like jumps into the function. Change 976,
    // `KIRE_TABLE_LONG_HOLES_OFF`.)
    let (max, starts) = if bits == 64
        && count.is_none()
        && bytes_table.is_none()
        && end > start
        && !crate::switches::on("KIRE_TABLE_LONG_HOLES_OFF")
        && let Some(code) = (ctx.read)(start, (end - start) as usize)
    {
        let mut starts: HashSet<u64> = HashSet::default();
        let mut next = u64::MAX;
        for i in &mut iced_x86::Decoder::with_ip(64, &code, start, iced_x86::DecoderOptions::NONE) {
            starts.insert(i.ip());
            if i.is_ip_rel_memory_operand() && i.ip_rel_memory_address() > table {
                next = next.min(i.ip_rel_memory_address());
            }
        }
        (max.min((next - table) / esize), starts)
    } else {
        (max, HashSet::default())
    };
    let mut out = Vec::new();
    let mut widest = 0;
    for i in 0..max {
        let k = match bytes_table {
            Some(t2) => match read(t2 + i, 1) {
                Some(k) => k,
                None => break,
            },
            None => i,
        };
        widest = widest.max(k + 1);
        let Some(t) = decode(table + k * esize) else {
            break;
        };
        if !inside(t) {
            // (A range check found says how many: an entry outside it is
            // no table. One given is taken as far as it goes.)
            if count.is_some() && !given {
                return None;
            }
            // (No range check: an entry into the padding just after the
            // function, with a case of the function among the next two
            // entries, is a value the code never switches on, clang's
            // `default: __builtin_unreachable()`; read on past it. Lua's
            // `luaC_barrierback_` had lost its `case 10`. Change 867,
            // `KIRE_TABLE_HOLES_OFF`.)
            if count.is_none()
                && !given
                && t >= end
                && t - end < 16
                && !crate::switches::on("KIRE_TABLE_HOLES_OFF")
                && ((1..=2).any(|j| {
                    let k2 = match bytes_table {
                        Some(t2) => read(t2 + i + j, 1),
                        None => Some(i + j),
                    };
                    k2.and_then(|k2| decode(table + k2 * esize))
                        .is_some_and(inside)
                })
                // (Or any number of them, all to the same address, and
                // then a jump to an instruction of the function: Lua's
                // `switch (o->tt)` by clang has 27 between `case 10` and
                // `case 38`, and lost the C closures. Change 976.)
                    || (i + 1..max.min(i + 256))
                        .find_map(|j| decode(table + j * esize).filter(|&x| x != t))
                        .is_some_and(|x| starts.contains(&x)))
            {
                out.push(super::TABLE_HOLE);
                continue;
            }
            break;
        }
        out.push(t);
    }
    let how = if given {
        TableSize::Given
    } else if count.is_some() {
        TableSize::Bound
    } else {
        TableSize::Guessed
    };
    // (The data: the table, and the byte table after it.)
    let (lo, hi) = match bytes_table {
        Some(t2) => (
            table.min(t2),
            (table + widest * esize).max(t2 + out.len() as u64),
        ),
        None => (table, table + out.len() as u64 * esize),
    };
    (!out.is_empty()).then_some((out, (lo, hi), how))
}

/// A function that only puts its return address in a register (`mov
/// ebx, [esp]; ret`, gcc's `__x86.get_pc_thunk.bx`): that register.
fn pc_thunk(ctx: &Ctx, t: u64) -> Option<Register> {
    let b = (ctx.read)(t, 4)?;
    if b[0] == 0x8b && b[1] & 0xc7 == 0x04 && b[2] == 0x24 && b[3] == 0xc3 {
        return Some(
            [
                Register::EAX,
                Register::ECX,
                Register::EDX,
                Register::EBX,
                Register::ESP,
                Register::EBP,
                Register::ESI,
                Register::EDI,
            ][((b[1] >> 3) & 7) as usize],
        );
    }
    None
}

/// A table of byte indexes the jump table's index is read from (MSVC:
/// `movzx eax, byte [eax+bytes]; jmp [eax*4+table]`): where it is.
fn byte_table(a: &Expr) -> Option<(u64, Expr)> {
    let idx = table_idx(a)?;
    let (Expr::Zext(l, 1, _) | Expr::Sext(l, 1, _)) = idx else {
        return None;
    };
    let Expr::Load(a2, 1, _) = &**l else {
        return None;
    };
    let Expr::Bin(BinOp::Add, p, q, _) = &**a2 else {
        return None;
    };
    match (&**p, &**q) {
        (Expr::Const(c, _) | Expr::Global(c), x) | (x, Expr::Const(c, _) | Expr::Global(c)) => {
            Some((*c, x.clone()))
        }
        _ => None,
    }
}

/// The index of `table + idx * scale`.
fn table_idx(a: &Expr) -> Option<&Expr> {
    let Expr::Bin(BinOp::Add, x, y, _) = a else {
        return None;
    };
    let idx = match (&**x, &**y) {
        (Expr::Global(_) | Expr::Const(..), i) | (i, Expr::Global(_) | Expr::Const(..)) => i,
        _ => return None,
    };
    match idx {
        Expr::Bin(BinOp::Mul | BinOp::Shl, i, _, _) => Some(i),
        _ => None,
    }
}

/// `table + idx * scale` -> (table, scale).
fn table_index(a: &Expr) -> Option<(u64, u64)> {
    let Expr::Bin(BinOp::Add, x, y, _) = a else {
        return None;
    };
    let (t, idx) = match (&**x, &**y) {
        (Expr::Global(t), i) | (i, Expr::Global(t)) => (*t, i),
        (Expr::Const(t, _), i) | (i, Expr::Const(t, _)) => (*t, i),
        _ => return None,
    };
    match idx {
        Expr::Bin(BinOp::Mul, _, s, _) | Expr::Bin(BinOp::Shl, _, s, _) => {
            let Expr::Const(s, _) = **s else { return None };
            let scale = if matches!(idx, Expr::Bin(BinOp::Shl, ..)) {
                1u64.checked_shl(s as u32).filter(|_| s < 64)?
            } else {
                s
            };
            matches!(scale, 4 | 8).then_some((t, scale))
        }
        _ => None,
    }
}

/// `base + [base + idx*4 + c]`, `base` a register or a word of the frame
/// with no known value: every table of 32-bit position-independent code
/// is reached from the GOT (`mov ecx, [esp+0x10]; add ecx,
/// [ebx+eax*4-0x17f60]`), so that is where it starts. Change 1053,
/// `KIRE_TABLE_GOT_UNKNOWN_OFF`.
fn table_from_got(target: Expr, got: u64) -> Expr {
    fn terms(e: &Expr, out: &mut Vec<Expr>) {
        match e {
            Expr::Bin(BinOp::Add, a, b, 4) => {
                terms(a, out);
                terms(b, out);
            }
            e => out.push(e.clone()),
        }
    }
    let base = |e: &Expr| matches!(e, Expr::Loc(Loc::Reg(_)) | Expr::Load(_, 4, false));
    // (GCC's labels as values, a table of addresses: `static const void
    // *const disptab[]`, `jmp [ebx+eax*4-532]`.)
    if let Expr::Load(a, 4, false) = &target {
        let mut ts = Vec::new();
        terms(a, &mut ts);
        let at: Vec<usize> = (0..ts.len()).filter(|&i| base(&ts[i])).collect();
        let scaled = ts.iter().any(|t| matches!(t, Expr::Bin(BinOp::Mul | BinOp::Shl, ..)));
        let far = ts.iter().any(|t| matches!(t, Expr::Const(c, _) if *c != 0));
        if let [i] = at[..]
            && scaled
            && far
            && ts.len() == 3
        {
            ts[i] = Expr::Const(got, 4);
            let sum = ts.into_iter().reduce(|a, b| Expr::bin(BinOp::Add, a, b, 4)).unwrap_or(Expr::Const(0, 4));
            return Expr::Load(Box::new(super::simplify::simplify(sum)), 4, false);
        }
        return target;
    }
    let Expr::Bin(BinOp::Add, x, y, 4) = &target else { return target };
    for (x, y) in [(x, y), (y, x)] {
        let Expr::Load(a, 4, false) = &**y else { continue };
        let mut ts = Vec::new();
        terms(a, &mut ts);
        let known = |e: &Expr| matches!(e, Expr::Const(c, _) | Expr::Global(c) if *c == got);
        if !(base(x) || known(x)) {
            continue;
        }
        let at: Vec<usize> = (0..ts.len()).filter(|&i| base(&ts[i])).collect();
        let [i] = at[..] else { continue };
        ts[i] = Expr::Const(got, 4);
        let sum = ts.into_iter().reduce(|a, b| Expr::bin(BinOp::Add, a, b, 4)).unwrap_or(Expr::Const(0, 4));
        let load = Expr::Load(Box::new(super::simplify::simplify(sum)), 4, false);
        return Expr::Bin(BinOp::Add, Box::new(Expr::Const(got, 4)), Box::new(load), 4);
    }
    target
}

fn subst_env(e: Expr, env: &HashMap<Loc, Expr>) -> Expr {
    e.map(&mut |x| match x {
        Expr::Loc(l) => env.get(&l).cloned().unwrap_or(Expr::Loc(l)),
        x => x,
    })
}

pub fn reg_no(r: Register) -> u8 {
    if r.is_segment_register() {
        return SEG0 + r.number() as u8;
    }
    if r.is_xmm() || r.is_ymm() || r.is_zmm() {
        return XMM0 + r.number() as u8 % 16;
    }
    r.full_register().number() as u8
}

/// Lifts instructions one at a time.
pub struct Lifter<'a> {
    bits: u32,
    conv: Conv,
    ctx: &'a Ctx<'a>,
    fmt: IntelFormatter,
    /// The last instruction set rdx to the sign (cdq) or zero (xor) of
    /// rax, so a division of rdx:rax is a plain division.
    pub(crate) rdx_extends: Option<bool>,
    /// Values on the x87 stack before the instruction.
    pub fpu_depth: i32,
    /// They are `long double`s: `lift` says.
    pub long_double: bool,
    /// The last x87 compare's operands (`fucom`, `fcomp`, `ftst`, ...).
    fcmp: Option<(Expr, Expr)>,
    /// An SSE compare's operands and the address right after it (`lahf`
    /// there: `status_word_use`).
    sse_cmp: Option<(Expr, Expr, u64)>,
    /// The x87 status word stored in ax (`fnstsw ax`) after a compare:
    /// its operands, and the mask `and ah, K` kept of it.
    sw: Option<(Expr, Expr, Option<u8>)>,
    /// `fnstcw`/`fldcw` of the rounding switched to truncation around a
    /// `fistp` (a C cast to an integer): nothing of their own to show.
    pub cw_nops: crate::hmap::HashSet<u64>,
    /// `movlpd` loads that keep the register's high half (`merging_low_loads`).
    pub low_merges: crate::hmap::HashSet<u64>,
    /// `movss`/`movsd` between registers that keep the rest of the one
    /// written, which is used (`merging_moves`).
    pub low_moves: crate::hmap::HashSet<u64>,
    /// After `std` (until `cld`): string instructions go backwards, which
    /// the translations below don't, so they stay `__asm`.
    backwards: bool,
    /// The flags of `adc` and `sbb` exactly (the carry in chosen at run
    /// time), for the emulator; the decompiler leaves them unknown, as a
    /// chain of them would grow its expressions twice over with each.
    pub exact_carry: bool,
    /// The `cmp` just before (32-bit code): where it ends, its operands
    /// and width, for a 64-bit compare `cmp lo; sbb hi` (see `Sbb`).
    last_cmp: Option<(u64, Expr, Expr, u8)>,
}

impl<'a> Lifter<'a> {
    pub fn new(bits: u32, conv: Conv, ctx: &'a Ctx<'a>) -> Lifter<'a> {
        let mut fmt = IntelFormatter::new();
        fmt.options_mut().set_space_after_operand_separator(true);
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_uppercase_hex(false);
        fmt.options_mut().set_rip_relative_addresses(true);
        Lifter {
            bits,
            conv,
            ctx,
            fmt,
            rdx_extends: None,
            fpu_depth: 0,
            long_double: false,
            sse_cmp: None,
            fcmp: None,
            sw: None,
            cw_nops: Default::default(),
            low_merges: Default::default(),
            low_moves: Default::default(),
            backwards: false,
            exact_carry: false,
            last_cmp: None,
        }
    }

    /// After `cmp` (32-bit code): the address of an `sbb` reading its
    /// flags within the next three instructions, none between writing the
    /// flags or leaving the straight line (`cmp lo(a), lo(b); mov eax,
    /// hi(a); sbb eax, hi(b)`).
    fn sbb_after(&self, ins: &Instruction) -> Option<u64> {
        let code = (self.ctx.code_from)(ins.next_ip(), 48)?;
        let mut dec = Decoder::with_ip(self.bits, &code, ins.next_ip(), DecoderOptions::NONE);
        for _ in 0..3 {
            if !dec.can_decode() {
                return None;
            }
            let n = dec.decode();
            if n.mnemonic() == Mnemonic::Sbb {
                return (n.op_count() == 2
                    && !(n.op_kind(0) == OpKind::Register
                        && n.op_kind(1) == OpKind::Register
                        && n.op_register(0) == n.op_register(1)))
                .then_some(n.ip());
            }
            if n.rflags_modified() != 0 || n.flow_control() != FlowControl::Next {
                return None;
            }
        }
        None
    }

    /// A condition on an x87 compare of `a` with `b` true for the outcomes
    /// `set` holds (bits: 1 less, 2 equal, 4 greater, 8 unordered), as C
    /// writes it.
    fn fcmp_cond(a: &Expr, b: &Expr, set: u8) -> Expr {
        // (`cmpnless`: two floats, `__lo_f64(xmm1)` of one had been read.
        // Change 1008.)
        let w = if a.width() == 4 && b.width() == 4 { 4 } else { 8 };
        let c = |op: CmpOp, x: &Expr, y: &Expr| Expr::cmp(op, x.clone(), y.clone(), w);
        let unord = || {
            Expr::Call(
                Box::new(Callee::Named("__isunordered".into())),
                vec![a.clone(), b.clone()],
            )
        };
        match set & 15 {
            0 => Expr::c(0, 1),
            1 => c(CmpOp::FLt, a, b),
            2 => c(CmpOp::Eq, a, b),
            3 => c(CmpOp::FLe, a, b),
            4 => c(CmpOp::FGt, a, b),
            5 => Expr::LOr(Box::new(c(CmpOp::FLt, a, b)), Box::new(c(CmpOp::FGt, a, b))),
            6 => c(CmpOp::FGe, a, b),
            7 => Expr::lnot(unord()),
            8 => unord(),
            9 => Expr::lnot(c(CmpOp::FGe, a, b)),
            10 => Expr::LOr(Box::new(c(CmpOp::Eq, a, b)), Box::new(unord())),
            11 => Expr::lnot(c(CmpOp::FGt, a, b)),
            12 => Expr::lnot(c(CmpOp::FLe, a, b)),
            13 => c(CmpOp::Ne, a, b),
            14 => Expr::lnot(c(CmpOp::FLt, a, b)),
            _ => Expr::c(1, 1),
        }
    }

    /// The outcomes of an x87 compare whose status bits (C0 0x01, C2 0x04,
    /// C3 0x40 of ah) masked by `k` satisfy `test`.
    fn sw_outcomes(k: u8, test: impl Fn(u8) -> bool) -> u8 {
        // less: C0; equal: C3; greater: none; unordered: C0, C2, C3.
        [(1u8, 0x01u8), (2, 0x40), (4, 0x00), (8, 0x45)]
            .iter()
            .filter(|(_, bits)| test(bits & k))
            .fold(0, |s, (o, _)| s | o)
    }

    /// The flags an instruction reading the stored x87 status word leaves
    /// (`sahf`, `test ah, K`, `and ah, K`, then `cmp`/`xor ah, V`), as
    /// conditions on the compare; None when it is another.
    fn status_word_use(&mut self, ins: &Instruction) -> Option<Vec<StmtKind>> {
        use Mnemonic as M;
        let (a, b, mask) = self.sw.clone()?;
        let ah_imm = ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register() == Register::AH
            && matches!(ins.op1_kind(), OpKind::Immediate8);
        let imm = if ah_imm { ins.immediate(1) as u8 } else { 0 };
        // (ResultOnly: `je` takes the value being 0.)
        let flags_zero_when = |set: u8| {
            let v = Self::fcmp_cond(&a, &b, !set & 15);
            Self::flags(FlagOp::ResultOnly, v, Expr::c(0, 1), 1)
        };
        // The masked bits' value for `test`/`and ah, K`: 0 where none is
        // set, and with the parity the bits have: 1 where an odd number
        // is set, 3 where an even number (unordered under a mask of two
        // of C0, C2, C3, as `test ah, 0x44`; a 0-or-1 value had taken
        // `jnp` for unordered as for equal). Change 473,
        // `KIRE_STATUS_PARITY_AS_ZERO`.
        let masked = |k: u8| -> StmtKind {
            let even = Self::sw_outcomes(k, |x| x != 0 && x.count_ones() % 2 == 0);
            if even == 0 || crate::switches::on("KIRE_STATUS_PARITY_AS_ZERO") {
                return flags_zero_when(Self::sw_outcomes(k, |x| x == 0));
            }
            let odd = Self::sw_outcomes(k, |x| x.count_ones() % 2 == 1);
            let v = Expr::bin(
                BinOp::Or,
                Self::fcmp_cond(&a, &b, odd),
                Expr::bin(BinOp::Mul, Self::fcmp_cond(&a, &b, even), Expr::c(3, 1), 1),
                1,
            );
            Self::flags(FlagOp::ResultOnly, v, Expr::c(0, 1), 1)
        };
        match ins.mnemonic() {
            M::Sahf => Some(vec![Self::flags(FlagOp::FCmp, a, b, 8)]),
            M::Test if ah_imm => Some(vec![masked(imm)]),
            M::And if ah_imm => {
                self.sw = Some((a.clone(), b.clone(), Some(imm)));
                Some(vec![masked(imm)])
            }
            M::Cmp | M::Xor if ah_imm && mask.is_some() => {
                let k = mask.unwrap_or(0xff);
                Some(vec![flags_zero_when(Self::sw_outcomes(k, |x| x == imm))])
            }
            _ => None,
        }
    }

    /// An x87 instruction between a compare and the test of its status
    /// word that writes a register the compare read (`fucom st(1);
    /// fnstsw ax; fstp st(1); test ah, ..`): the value compared kept
    /// first, for the test to read, in a register above the stack's top
    /// (a variable as any other, declared and typed).
    fn keep_compare(&mut self, out: &mut Vec<StmtKind>) {
        let Some((a, b)) = self.fcmp.clone() else {
            return;
        };
        // (Above whatever this instruction and the next few push.)
        if self.fpu_depth > 4 {
            return;
        }
        let written: Vec<Loc> = out
            .iter()
            .filter_map(|k| match k {
                StmtKind::Assign(l, _) => Some(*l),
                _ => None,
            })
            .collect();
        let hit = |e: &Expr| {
            let mut read = Vec::new();
            e.reads(&mut read);
            read.iter().any(|l| written.contains(l))
        };
        let keep = |e: Expr, slot: u8, out: &mut Vec<StmtKind>| -> Expr {
            if !hit(&e) {
                return e;
            }
            let l = Loc::Reg(FPU0 + slot);
            out.insert(0, StmtKind::Assign(l, e));
            Expr::Loc(l)
        };
        let nb = keep(b, 6, out);
        let na = keep(a, 7, out);
        self.fcmp = Some((na.clone(), nb.clone()));
        if let Some((_, _, mask)) = self.sw.take() {
            self.sw = Some((na, nb, mask));
        }
    }

    /// The register of x87 stack entry `st(i)`.
    fn st(&self, i: i32) -> Option<Loc> {
        let slot = self.fpu_depth - 1 - i;
        (0..8).contains(&slot).then(|| Loc::Reg(FPU0 + slot as u8))
    }

    /// The x87 unit's values are `long double`s.
    fn long_double(&self) -> bool {
        self.long_double && !self.exact_carry
    }

    /// The register a push puts its value in.
    fn st_push(&self) -> Option<Loc> {
        (0..8)
            .contains(&self.fpu_depth)
            .then(|| Loc::Reg(FPU0 + self.fpu_depth as u8))
    }

    /// x87 instructions: the stack as registers (`st0` the bottom), values
    /// as doubles. None: left as `__asm`.
    fn x87(&mut self, ins: &Instruction) -> Option<Vec<StmtKind>> {
        use Mnemonic as M;
        let mut out = Vec::new();
        let mw = || ins.memory_size().size() as u8;
        let mem = ins.op_count() > 0 && ins.op0_kind() == OpKind::Memory;
        let st_i = |k: u32| -> Option<i32> {
            let r = ins.op_register(k);
            (Register::ST0 as u32..=Register::ST7 as u32)
                .contains(&(r as u32))
                .then(|| (r as u32 - Register::ST0 as u32) as i32)
        };
        let fl = |l: Loc| Expr::Loc(l);
        // (`long double`s: change 1045. Not for the emulator, whose
        // registers hold `double`s.)
        let long = self.long_double();
        let fw: u8 = if long { X87_W } else { 8 };
        // A float in memory, as the unit has it.
        let load_f = |this: &Self, w: u8| -> Option<Expr> {
            let e = Expr::Load(Box::new(this.addr(ins)), w, true);
            match w {
                4 => Some(Expr::FloatToFloat(Box::new(e), 4, fw)),
                8 if long => Some(Expr::FloatToFloat(Box::new(e), 8, fw)),
                8 => Some(e),
                X87_W if long => Some(e),
                _ => None,
            }
        };
        match ins.mnemonic() {
            M::Fld => {
                let to = self.st_push()?;
                let v = if mem {
                    load_f(self, mw())?
                } else {
                    fl(self.st(st_i(0)?)?)
                };
                out.push(StmtKind::Assign(to, v));
            }
            M::Fild => {
                let to = self.st_push()?;
                let w = mw();
                let v = Expr::IntToFloat(Box::new(Expr::load(self.addr(ins), w)), w, fw);
                out.push(StmtKind::Assign(to, v));
            }
            M::Fldz | M::Fld1 => {
                let to = self.st_push()?;
                let v = if ins.mnemonic() == M::Fldz { 0.0 } else { 1.0 };
                out.push(StmtKind::Assign(to, Expr::FConst(v, fw)));
            }
            // (A value taken off that wasn't seen put there, before a call
            // that never returns, clang's `fstp st(1); fstp st(0); call
            // luaG_forerror`: nothing in C, and no assembler takes it as
            // written out.)
            M::Fstp if !mem && (self.st(0).is_none() || self.st(st_i(0)?).is_none()) => {}
            M::Fst | M::Fstp => {
                let top = fl(self.st(0)?);
                if mem {
                    let w = mw();
                    let v = match w {
                        4 => Expr::FloatToFloat(Box::new(top), fw, 4),
                        8 if long => Expr::FloatToFloat(Box::new(top), fw, 8),
                        8 => top,
                        X87_W if long => top,
                        _ => return None,
                    };
                    out.push(StmtKind::Store(self.addr(ins), v, w));
                } else {
                    out.push(StmtKind::Assign(self.st(st_i(0)?)?, top));
                }
            }
            M::Fist | M::Fistp | M::Fisttp if mem => {
                let w = mw();
                let v = Expr::FloatToInt(Box::new(fl(self.st(0)?)), fw, w);
                out.push(StmtKind::Store(self.addr(ins), v, w));
            }
            M::Fadd
            | M::Faddp
            | M::Fsub
            | M::Fsubp
            | M::Fsubr
            | M::Fsubrp
            | M::Fmul
            | M::Fmulp
            | M::Fdiv
            | M::Fdivp
            | M::Fdivr
            | M::Fdivrp
            | M::Fiadd
            | M::Fisub
            | M::Fisubr
            | M::Fimul
            | M::Fidiv
            | M::Fidivr => {
                let m = ins.mnemonic();
                let (op, rev) = match m {
                    M::Fadd | M::Faddp | M::Fiadd => (BinOp::FAdd, false),
                    M::Fsub | M::Fsubp | M::Fisub => (BinOp::FSub, false),
                    M::Fsubr | M::Fsubrp | M::Fisubr => (BinOp::FSub, true),
                    M::Fmul | M::Fmulp | M::Fimul => (BinOp::FMul, false),
                    M::Fdiv | M::Fdivp | M::Fidiv => (BinOp::FDiv, false),
                    _ => (BinOp::FDiv, true),
                };
                // Where the result goes, and the other operand.
                let (dst, other) = if mem {
                    let w = mw();
                    let v = if matches!(
                        m,
                        M::Fiadd | M::Fisub | M::Fisubr | M::Fimul | M::Fidiv | M::Fidivr
                    ) {
                        Expr::IntToFloat(Box::new(Expr::load(self.addr(ins), w)), w, fw)
                    } else {
                        load_f(self, w)?
                    };
                    (self.st(0)?, v)
                } else if ins.op_count() == 2 {
                    (self.st(st_i(0)?)?, fl(self.st(st_i(1)?)?))
                } else {
                    // `faddp`: st(1) = st(1) + st(0).
                    (self.st(1)?, fl(self.st(0)?))
                };
                let a = fl(dst);
                let v = if rev {
                    Expr::bin(op, other, a, fw)
                } else {
                    Expr::bin(op, a, other, fw)
                };
                out.push(StmtKind::Assign(dst, v));
            }
            M::Fchs => {
                let t = self.st(0)?;
                out.push(StmtKind::Assign(t, Expr::Neg(Box::new(fl(t)), fw)));
            }
            M::Fabs | M::Fsqrt | M::Frndint
                if ins.mnemonic() != M::Frndint || !crate::switches::on("KIRE_ROUNDING_AS_ASM") =>
            {
                // (`frndint`: to a whole number in the x87 unit's mode;
                // change 489.)
                let t = self.st(0)?;
                let f = match ins.mnemonic() {
                    M::Fabs if long => "fabsl",
                    M::Fsqrt if long => "sqrtl",
                    M::Fabs => "fabs",
                    // (By the x87 control word's mode, as `frndint`: the C
                    // library sets it around one.)
                    M::Frndint => "__rnd_x87",
                    _ => "sqrt",
                };
                out.push(StmtKind::Assign(
                    t,
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![fl(t)]),
                ));
            }
            // (`fcmove st, st(1)`: another register's value where the flags
            // say; the larger of two, `if (v[i] > most) most = v[i];`. A
            // `double` one too: only `long double`'s was, until change 1053.)
            M::Fcmovb | M::Fcmovbe | M::Fcmove | M::Fcmovne | M::Fcmovnb | M::Fcmovnbe | M::Fcmovu | M::Fcmovnu => {
                let (a, b) = (self.st(0)?, self.st(st_i(1)?)?);
                let c = match ins.mnemonic() {
                    M::Fcmovb => Cc::B,
                    M::Fcmovbe => Cc::Be,
                    M::Fcmove => Cc::E,
                    M::Fcmovne => Cc::Ne,
                    M::Fcmovnb => Cc::Ae,
                    M::Fcmovnbe => Cc::A,
                    M::Fcmovu => Cc::P,
                    _ => Cc::Np,
                };
                out.push(StmtKind::Assign(a, Expr::Select(Box::new(Expr::Cond(c, Box::new(Expr::Loc(Loc::Flags)))), Box::new(fl(b)), Box::new(fl(a)))));
            }
            M::Fxch => {
                // (Decoded as `fxch st(0), st(i)`: the second; with one
                // operand, it; with none, st(1). The first was taken,
                // st(0) swapped with itself: the values compared after
                // were the wrong way round.)
                let i = match ins.op_count() {
                    0 => 1,
                    1 => st_i(0)?,
                    _ => st_i(1)?,
                };
                let (a, b) = (self.st(0)?, self.st(i)?);
                out.push(StmtKind::Assign(Loc::Temp(0), fl(a)));
                out.push(StmtKind::Assign(a, fl(b)));
                out.push(StmtKind::Assign(b, Expr::Loc(Loc::Temp(0))));
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let a = fl(self.st(st_i(0)?)?);
                let b = fl(self.st(st_i(1)?)?);
                // (Kept for a `lahf` after it, as an SSE compare is: MSVC's
                // `fucomip; lahf; test ah, 0x44; jnp`, which had stayed
                // `__asm("lahf")`, x86 SDL3's
                // `RAWINPUT_WindowsGamingInputSlotMatches`. Change 657,
                // `KIRE_X87_LAHF_OFF`.)
                if !crate::switches::on("KIRE_X87_LAHF_OFF") {
                    self.sse_cmp = Some((a.clone(), b.clone(), ins.next_ip()));
                }
                out.push(Self::flags(FlagOp::FCmp, a, b, fw));
            }
            // Compares that set the status word (read through `fnstsw ax`):
            // st(0) with st(i), st(1), memory, an integer, or 0.
            M::Fcom
            | M::Fcomp
            | M::Fcompp
            | M::Fucom
            | M::Fucomp
            | M::Fucompp
            | M::Ficom
            | M::Ficomp
            | M::Ftst => {
                let a = fl(self.st(0)?);
                let b = match ins.mnemonic() {
                    M::Ftst => Expr::FConst(0.0, fw),
                    M::Ficom | M::Ficomp => {
                        let w = mw();
                        Expr::IntToFloat(Box::new(Expr::load(self.addr(ins), w)), w, fw)
                    }
                    _ if mem => load_f(self, mw())?,
                    _ => {
                        // `fucom st(i)`, or with none st(1); written with
                        // two operands, the second.
                        let i = match ins.op_count() {
                            0 => 1,
                            1 => st_i(0)?,
                            _ => st_i(1)?,
                        };
                        fl(self.st(i)?)
                    }
                };
                self.fcmp = Some((a.clone(), b.clone()));
                out.push(Self::flags(FlagOp::FCmp, a, b, fw));
            }
            // (The status word into ax with no compare before it, `fprem;
            // fnstsw ax; sahf; jp again`: the word itself; change 489,
            // `KIRE_X87_CONTROL_AS_ASM`.)
            M::Fnstsw | M::Fstsw
                if ins.op_count() == 1
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register() == Register::AX
                    && self.fcmp.is_none()
                    && !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") =>
            {
                let v = Expr::Call(Box::new(Callee::Named("__x87_getsw".into())), Vec::new());
                self.write(ins, 0, v, &mut out);
            }
            M::Fnstsw | M::Fstsw
                if ins.op_count() == 1
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register() == Register::AX =>
            {
                let (a, b) = self.fcmp.clone()?;
                self.sw = Some((a, b, None));
                // (ax then holds the status word, read only through the
                // tests above off the saved compare: nothing to assign,
                // and eax left alone so it isn't taken for a result.)
                out.push(StmtKind::Nop);
            }
            M::Fnstcw | M::Fstcw | M::Fldcw if self.cw_nops.contains(&ins.ip()) => {
                out.push(StmtKind::Nop);
            }
            // The x87 unit's status and control words outside a compare
            // (the C library's floating-point environment: `_clrfp`,
            // `_statfp`, `_ctrlfp`): as helpers both compilers can build
            // (they had been asm, which MSVC's C writes as
            // `__debugbreak()`). Change 478, `KIRE_X87_CONTROL_AS_ASM`.
            M::Fnstsw | M::Fstsw | M::Fnstcw | M::Fstcw
                if ins.op_count() == 1
                    && ins.op0_kind() == OpKind::Memory
                    && !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") =>
            {
                let f = if matches!(ins.mnemonic(), M::Fnstsw | M::Fstsw) { "__x87_getsw" } else { "__x87_getcw" };
                out.push(StmtKind::Store(
                    self.addr(ins),
                    Expr::Call(Box::new(Callee::Named(f.into())), Vec::new()),
                    2,
                ));
            }
            M::Fldcw
                if ins.op_count() == 1
                    && ins.op0_kind() == OpKind::Memory
                    && !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") =>
            {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__x87_setcw".into()),
                    args: vec![Expr::load(self.addr(ins), 2)],
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
            }
            M::Fnclex | M::Fclex if !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") => {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__x87_clex".into()),
                    args: Vec::new(),
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
            }
            M::Ffree | M::Ffreep => out.push(StmtKind::Nop),
            _ => return None,
        }
        Some(out)
    }

    fn full(&self) -> u8 {
        (self.bits / 8) as u8
    }

    pub fn text(&mut self, ins: &Instruction) -> String {
        let mut s = String::new();
        self.fmt.format(ins, &mut s);
        s
    }

    fn read_reg(&self, r: Register) -> Expr {
        if r.is_xmm() || r.is_ymm() {
            return Expr::reg(reg_no(r));
        }
        if r.is_segment_register() {
            // A 16-bit selector, kept as its own variable.
            return Expr::trunc(Expr::reg(reg_no(r)), 2);
        }
        let n = reg_no(r);
        let w = r.size() as u8;
        if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) {
            return Expr::trunc(
                Expr::bin(BinOp::Shr, Expr::reg(n), Expr::c(8, 1), self.full()),
                1,
            );
        }
        if w >= self.full() {
            Expr::reg(n)
        } else {
            Expr::trunc(Expr::reg(n), w)
        }
    }

    fn write_reg(&self, r: Register, v: Expr, out: &mut Vec<StmtKind>) {
        let n = reg_no(r);
        if r.is_xmm() || r.is_ymm() || r.is_segment_register() {
            out.push(StmtKind::Assign(Loc::Reg(n), v));
            return;
        }
        let w = r.size() as u8;
        let full = self.full();
        let value = if w >= full {
            v
        } else if w == 4 {
            // Writing a 32-bit register clears the upper half.
            Expr::zext(v, 4, 8)
        } else if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) {
            Expr::bin(
                BinOp::Or,
                Expr::bin(BinOp::And, Expr::reg(n), Expr::c(!0xff00, full), full),
                Expr::bin(BinOp::Shl, Expr::zext(v, 1, full), Expr::c(8, 1), full),
                full,
            )
        } else {
            // 8- and 16-bit writes keep the rest of the register.
            let m = (1u64 << (w as u32 * 8)) - 1;
            Expr::bin(
                BinOp::Or,
                Expr::bin(BinOp::And, Expr::reg(n), Expr::c(!m, full), full),
                Expr::zext(v, w, full),
                full,
            )
        };
        out.push(StmtKind::Assign(Loc::Reg(n), value));
    }

    /// The address of the instruction's memory operand.
    pub fn addr(&self, ins: &Instruction) -> Expr {
        if ins.is_ip_rel_memory_operand() {
            return Expr::Global(ins.ip_rel_memory_address());
        }
        let aw = self.full();
        let mut e: Option<Expr> = None;
        let base = ins.memory_base();
        if base != Register::None {
            e = Some(Expr::reg(reg_no(base)));
        }
        let index = ins.memory_index();
        if index != Register::None {
            let mut i = self.read_reg(index);
            if index.size() < aw as usize {
                i = Expr::zext(i, index.size() as u8, aw);
            }
            let scale = ins.memory_index_scale() as u64;
            if scale != 1 {
                i = Expr::bin(BinOp::Mul, i, Expr::c(scale, aw), aw);
            }
            e = Some(match e {
                Some(b) => Expr::bin(BinOp::Add, b, i, aw),
                None => i,
            });
        }
        let disp = ins.memory_displacement64();
        let disp = if aw == 4 { disp as u32 as u64 } else { disp };
        match e {
            None => Expr::Global(disp),
            Some(b) if disp == 0 => b,
            // (A table of the program's read by its address, `[eax*4 +
            // table]`: `table[a1 & 3]`, as 64-bit code's `lea` and index
            // are. Only a named variable's own start, so that no offset or
            // constant is taken for one. Change 1100,
            // `KIRE_X86_TABLES_BY_ADDRESS`.)
            Some(b)
                if aw == 4
                    && index != Register::None
                    && disp >= 0x1_0000
                    && !self.ctx.pic
                    && !(self.ctx.is_code)(disp)
                    // (GCC's `CSWTCH.1` isn't made a name of C's in a PE.)
                    && (self.ctx.name_at)(disp).is_some_and(|n| !n.contains('.'))
                    && (self.ctx.string_at)(disp).is_none()
                    && !crate::switches::on("KIRE_X86_TABLES_BY_ADDRESS") =>
            {
                Expr::bin(BinOp::Add, Expr::Global(disp), b, aw)
            }
            Some(b) => Expr::bin(BinOp::Add, b, Expr::c(disp, aw), aw),
        }
    }

    fn mem_width(&self, ins: &Instruction) -> u8 {
        ins.memory_size().size() as u8
    }

    /// Read operand `i` with width `w` (for immediates).
    fn read(&self, ins: &Instruction, i: u32, w: u8) -> Expr {
        match ins.op_kind(i) {
            OpKind::Register => self.read_reg(ins.op_register(i)),
            OpKind::Memory => {
                let mw = self.mem_width(ins);
                let seg = ins.memory_segment();
                if matches!(seg, Register::FS | Register::GS) {
                    let size = match mw {
                        1 => "byte",
                        2 => "word",
                        4 => "dword",
                        _ => "qword",
                    };
                    let name = format!(
                        "__read{}{size}",
                        if seg == Register::FS { "fs" } else { "gs" }
                    );
                    return Expr::Call(Box::new(Callee::Named(name)), vec![self.addr_no_seg(ins)]);
                }
                Expr::load(self.addr(ins), mw)
            }
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
            | OpKind::Immediate8_2nd => {
                let v = ins.immediate(i);
                // An address in the image (`push offset string`, `mov edi,
                // offset table` in code that isn't position-independent).
                let wide = matches!(
                    ins.op_kind(i),
                    OpKind::Immediate32 | OpKind::Immediate32to64
                );
                // (A 32-bit operand in 64-bit code is an address only when
                // moved into a register, `mov edi, offset table`: compared
                // or added to, it is a number that happens to be one,
                // `nCcalls < 0x10000`.)
                let moved = matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Push);
                // (`movabs r8, 0x208440`, an address in a 64-bit immediate
                // with a relocation of its own: FreeBSD's `_start` passing
                // `main` to `__libc_start1`. Change 867,
                // `KIRE_IMM64_ADDR_OFF`.)
                // (Only one with a name, a function's or a variable's: a
                // VM's entry inside its code, `movabs rax, 0x402035`, is
                // left a number for the devirtualizer.)
                let wide = wide
                    || (ins.op_kind(i) == OpKind::Immediate64
                        && moved
                        && (self.ctx.name_at)(v).is_some()
                        && !crate::switches::on("KIRE_IMM64_ADDR_OFF"));
                if wide
                    && !self.ctx.pic
                    && (w == self.full() || (w == 4 && (self.full() == 4 || moved)))
                    && v >= 0x10000
                    && v <= u32::MAX as u64
                    && ((self.ctx.read)(v, 1).is_some() || (self.ctx.is_code)(v))
                {
                    return Expr::Global(v);
                }
                Expr::c(v, w)
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Expr::Global(ins.near_branch_target())
            }
            _ => Expr::Unknown(format!("op{i}")),
        }
    }

    fn addr_no_seg(&self, ins: &Instruction) -> Expr {
        let a = self.addr(ins);
        match a {
            Expr::Global(v) => Expr::c(v, self.full()),
            a => a,
        }
    }

    fn op_width(&self, ins: &Instruction, i: u32) -> u8 {
        match ins.op_kind(i) {
            OpKind::Register => ins.op_register(i).size() as u8,
            OpKind::Memory => self.mem_width(ins),
            _ => self.full(),
        }
    }

    fn write(&self, ins: &Instruction, i: u32, v: Expr, out: &mut Vec<StmtKind>) -> bool {
        match ins.op_kind(i) {
            OpKind::Register => {
                self.write_reg(ins.op_register(i), v, out);
                true
            }
            OpKind::Memory => {
                let seg = ins.memory_segment();
                if matches!(seg, Register::FS | Register::GS) {
                    // `mov fs:[0], ecx` (32-bit SEH frames): MSVC's
                    // `__writefsdword(0, ecx)`.
                    let size = match self.mem_width(ins) {
                        1 => "byte",
                        2 => "word",
                        4 => "dword",
                        _ => "qword",
                    };
                    let name = format!(
                        "__write{}{size}",
                        if seg == Register::FS { "fs" } else { "gs" }
                    );
                    out.push(StmtKind::Call {
                        ret: None,
                        ret2: None,
                        callee: Callee::Named(name),
                        args: vec![self.addr_no_seg(ins), v],
                        clobbers: Vec::new(),
                        arg_regs: Vec::new(),
                        tail: false,
                        hints: Default::default(),
                    });
                    return true;
                }
                out.push(StmtKind::Store(self.addr(ins), v, self.mem_width(ins)));
                true
            }
            _ => false,
        }
    }

    /// The value written to operand `i`, read back at its width (for the
    /// flags of a result).
    fn reread(&self, ins: &Instruction, i: u32) -> Expr {
        self.read(ins, i, self.op_width(ins, i))
    }

    /// Whether the two operands are the same register (`sbb eax, eax`).
    fn same_operand(ins: &Instruction) -> bool {
        ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Register
            && ins.op_register(0) == ins.op_register(1)
    }

    /// Whether writing the first operand changes what the second reads
    /// (`add ebx, ebx`, `add r11, [rdi + r11*8]`).
    fn op1_reads_op0(ins: &Instruction) -> bool {
        if ins.op_kind(0) != OpKind::Register {
            return false;
        }
        let r0 = ins.op_register(0).full_register();
        match ins.op_kind(1) {
            OpKind::Register => ins.op_register(1).full_register() == r0,
            OpKind::Memory => {
                ins.memory_base().full_register() == r0
                    || ins.memory_index().full_register() == r0
            }
            _ => false,
        }
    }

    fn cc(c: ConditionCode) -> Option<Cc> {
        Some(match c {
            ConditionCode::o => Cc::O,
            ConditionCode::no => Cc::No,
            ConditionCode::b => Cc::B,
            ConditionCode::ae => Cc::Ae,
            ConditionCode::e => Cc::E,
            ConditionCode::ne => Cc::Ne,
            ConditionCode::be => Cc::Be,
            ConditionCode::a => Cc::A,
            ConditionCode::s => Cc::S,
            ConditionCode::ns => Cc::Ns,
            ConditionCode::p => Cc::P,
            ConditionCode::np => Cc::Np,
            ConditionCode::l => Cc::L,
            ConditionCode::ge => Cc::Ge,
            ConditionCode::le => Cc::Le,
            ConditionCode::g => Cc::G,
            ConditionCode::None => return None,
        })
    }

    fn cond(ins: &Instruction) -> Expr {
        match Self::cc(ins.condition_code()) {
            Some(c) => Expr::Cond(c, Box::new(Expr::Loc(Loc::Flags))),
            None => Expr::Unknown("cond".into()),
        }
    }

    fn flags(op: FlagOp, a: Expr, b: Expr, w: u8) -> StmtKind {
        StmtKind::Assign(Loc::Flags, Expr::Flags(op, Box::new(a), Box::new(b), w))
    }

    /// The flags with the carry set to `cf` (0 or 1, a byte) and zero,
    /// sign and overflow as they were (`stc`, `cmc`, `rcl`).
    /// (`exact`: the emulator's lifting, with parity and the adjust flag
    /// too; a decompile leaves them out, `__flag_af()` being a call that
    /// would keep the statement.)
    fn flags_with_carry(cf: Expr, exact: bool) -> StmtKind {
        let bit = |cc: Cc, k: u64| {
            let b = Expr::zext(Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags))), 1, 8);
            if k == 0 { b } else { Expr::bin(BinOp::Shl, b, Expr::c(k, 1), 8) }
        };
        let af = Expr::bin(
            BinOp::Shl,
            Expr::Call(Box::new(Callee::Named("__flag_af".into())), Vec::new()),
            Expr::c(5, 1),
            8,
        );
        let low = Expr::bin(
            BinOp::Or,
            Expr::bin(BinOp::Or, cf, bit(Cc::E, 1), 8),
            Expr::bin(BinOp::Or, bit(Cc::S, 2), bit(Cc::O, 3), 8),
            8,
        );
        let v = if exact { Expr::bin(BinOp::Or, low, Expr::bin(BinOp::Or, bit(Cc::P, 4), af, 8), 8) } else { low };
        Self::flags(FlagOp::Fixed, v, Expr::c(0, 8), 8)
    }

    /// Statements for one instruction. Anything not handled becomes an
    /// `Asm` statement, so nothing is lost.
    pub fn lift(&mut self, ins: &Instruction) -> Vec<Stmt> {
        let addr = ins.ip();
        let kinds = self.lift_kinds(ins).unwrap_or_else(|| {
            let mut v = vec![self.asm(ins)];
            // pushad, popad, enter, ...: what they do to the stack pointer
            // is known, so the stack stays in step.
            let inc = ins.stack_pointer_increment();
            if inc != 0 {
                let full = self.full();
                v.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(
                        BinOp::Add,
                        Expr::reg(RSP),
                        Expr::c(inc as i64 as u64, full),
                        full,
                    ),
                ));
            }
            v
        });
        // An SSE compare kept for a `lahf` past moves and pops that don't
        // change the flags (MSVC: `ucomisd xmm0, [m]; movsd xmm0,
        // [esp+14h]; lahf`; `ucomisd xmm0, [esi]; pop edi; pop esi; lahf`):
        // what was compared kept in temporaries (t9, t10) first when the
        // instruction changes it. `KIRE_LAHF_NEXT_ONLY`.
        let mut kinds = kinds;
        if let Some((a, b, at)) = &self.sse_cmp
            && *at == addr
            && ins.mnemonic() != Mnemonic::Lahf
            && !crate::switches::on("KIRE_LAHF_NEXT_ONLY")
        {
            let (a, b) = (a.clone(), b.clone());
            let mut read = Vec::new();
            a.reads(&mut read);
            b.reads(&mut read);
            let kept = |l: &Loc| matches!(l, Loc::Temp(9) | Loc::Temp(10));
            let mut changes = false;
            // (The x87 condition bits aren't the flags `lahf` reads:
            // `fucomip; fstp st(1); lahf`, change 657.)
            let x87_bits = if crate::switches::on("KIRE_X87_LAHF_OFF") {
                0
            } else {
                iced_x86::RflagsBits::C0 | iced_x86::RflagsBits::C1 | iced_x86::RflagsBits::C2 | iced_x86::RflagsBits::C3
            };
            let safe = ins.flow_control() == FlowControl::Next
                && ins.rflags_modified() & !x87_bits == 0
                && ins.rflags_undefined() & !x87_bits == 0
                && !kinds.is_empty()
                && kinds.iter().all(|k| match k {
                    StmtKind::Assign(l @ (Loc::Reg(_) | Loc::Temp(_)), _) => {
                        changes |= read.contains(l);
                        !kept(l)
                    }
                    // (A store may change what a load compared.)
                    StmtKind::Store(..) => {
                        changes = true;
                        true
                    }
                    StmtKind::Nop => true,
                    _ => false,
                });
            if safe {
                if changes {
                    let mut pre = Vec::new();
                    let mut keep = |e: Expr, t: u32| match e {
                        Expr::Const(..) => e,
                        e if matches!(e, Expr::Loc(Loc::Temp(9 | 10))) => e,
                        e => {
                            pre.push(StmtKind::Assign(Loc::Temp(t), e));
                            Expr::Loc(Loc::Temp(t))
                        }
                    };
                    let a = keep(a, 9);
                    let b = keep(b, 10);
                    pre.append(&mut kinds);
                    kinds = pre;
                    self.sse_cmp = Some((a, b, ins.next_ip()));
                } else if let Some(c) = self.sse_cmp.as_mut() {
                    c.2 = ins.next_ip();
                }
            } else {
                self.sse_cmp = None;
            }
        }
        // (Kept to the `sbb` it was found for.)
        if self.last_cmp.as_ref().is_some_and(|c| c.0 <= addr) && ins.mnemonic() != Mnemonic::Cmp {
            self.last_cmp = None;
        }
        kinds.into_iter().map(|k| Stmt::new(k, addr)).collect()
    }

    fn asm(&mut self, ins: &Instruction) -> StmtKind {
        // What the instruction reads and writes, so the passes keep the
        // values it needs and don't trust values it changes.
        let mut info = iced_x86::InstructionInfoFactory::new();
        let info = info.info(ins);
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        if ins.rflags_modified() != 0 {
            writes.push(Loc::Flags);
        }
        let moves_sp = ins.stack_pointer_increment() != 0;
        for u in info.used_registers() {
            let r = u.register();
            if !(r.is_gpr() || r.is_xmm() || r.is_segment_register()) {
                continue;
            }
            if moves_sp && reg_no(r) == RSP {
                // The adjustment follows as a statement of its own.
                continue;
            }
            let l = Loc::Reg(reg_no(r));
            use iced_x86::OpAccess::*;
            match u.access() {
                Read | CondRead => reads.push(l),
                Write | CondWrite => writes.push(l),
                ReadWrite | ReadCondWrite => {
                    reads.push(l);
                    writes.push(l);
                }
                _ => {}
            }
        }
        for u in info.used_memory() {
            let b = u.base();
            if b.is_gpr() {
                reads.push(Loc::Reg(reg_no(b)));
            }
            let i = u.index();
            if i.is_gpr() {
                reads.push(Loc::Reg(reg_no(i)));
            }
        }
        // (Not the x87 condition bits C0-C3, which iced counts among the
        // flags: `fldenv` doesn't read `eflags`.)
        let cpu = iced_x86::RflagsBits::OF
            | iced_x86::RflagsBits::SF
            | iced_x86::RflagsBits::ZF
            | iced_x86::RflagsBits::AF
            | iced_x86::RflagsBits::CF
            | iced_x86::RflagsBits::PF
            | iced_x86::RflagsBits::DF;
        if ins.rflags_read() & cpu != 0
            || crate::switches::on("KIRE_STRING_FLAGS_OFF") && ins.rflags_read() != 0
        {
            reads.push(Loc::Flags);
        }
        // An x87 instruction not translated: what it may change on the
        // stack isn't known any more.
        if is_x87(ins) {
            let after = self.fpu_depth - ins.fpu_stack_increment_info().increment();
            for slot in 0..self.fpu_depth.max(after).clamp(0, 8) {
                writes.push(Loc::Reg(FPU0 + slot as u8));
                reads.push(Loc::Reg(FPU0 + slot as u8));
            }
        }
        reads.sort();
        reads.dedup();
        writes.sort();
        writes.dedup();
        StmtKind::Asm {
            text: self.text(ins),
            reads,
            writes,
        }
    }

    fn lift_kinds(&mut self, ins: &Instruction) -> Option<Vec<StmtKind>> {
        use Mnemonic as M;
        // An AVX (VEX) form of an SSE instruction on xmm registers: as the
        // SSE form, after copying the first source where the result goes
        // (`vaddsd xmm1, xmm2, xmm3`: `movapd xmm1, xmm2; addsd xmm1,
        // xmm3`). Change 490, `KIRE_VEX_AS_ASM`.
        if ins.encoding() == iced_x86::EncodingKind::VEX
            && !crate::switches::on("KIRE_VEX_AS_ASM")
            && let Some(seq) = vex_as_legacy(ins)
        {
            let mut out = Vec::new();
            for i in &seq {
                out.extend(self.lift_kinds(i)?);
            }
            return Some(out);
        }
        if is_x87(ins) {
            let mut out = self.x87(ins)?;
            if !crate::switches::on("KIRE_X87_KEEP_COMPARE_OFF") {
                self.keep_compare(&mut out);
            }
            return Some(out);
        }
        // The x87 status word in ax read: conditions on the compare. Kept
        // across the jumps that read the flags; anything else ends it.
        if self.sw.is_some() {
            if let Some(v) = self.status_word_use(ins) {
                return Some(v);
            }
            if !matches!(ins.flow_control(), FlowControl::ConditionalBranch)
                && !format!("{:?}", ins.mnemonic()).starts_with("Set")
            {
                self.sw = None;
            }
        }
        let full = self.full();
        let sp = Expr::reg(RSP);
        let mut out = Vec::new();
        let m = ins.mnemonic();
        match m {
            M::Std => self.backwards = true,
            M::Cld => self.backwards = false,
            _ => {}
        }
        let string_op = matches!(
            ins.op0_kind(),
            OpKind::MemoryESEDI | OpKind::MemoryESRDI | OpKind::MemorySegESI | OpKind::MemorySegRSI
        ) || (ins.op_count() > 1
            && matches!(
                ins.op1_kind(),
                OpKind::MemorySegESI
                    | OpKind::MemorySegRSI
                    | OpKind::MemoryESEDI
                    | OpKind::MemoryESRDI
            ));
        if self.backwards && string_op && !crate::switches::on("KIRE_STD_ASM_OFF") {
            // (The emulator runs a backwards `movs` or `stos` itself,
            // registers and all: a packer's stub's `memmove`.)
            let size = match m {
                M::Movsb | M::Stosb => 1,
                M::Movsw | M::Stosw => 2,
                M::Movsd | M::Stosd => 4,
                M::Movsq | M::Stosq => 8,
                _ => 0,
            };
            if self.exact_carry && size > 0 {
                let what = if matches!(m, M::Movsb | M::Movsw | M::Movsd | M::Movsq) {
                    "movs"
                } else {
                    "stos"
                };
                let rep = if ins.has_rep_prefix() { "rep" } else { "one" };
                return Some(vec![StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named(format!("__back_{rep}_{what}{size}")),
                    args: Vec::new(),
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                }]);
            }
            return None;
        }
        let rdx_extends = self.rdx_extends.take();
        // (Kept across a move or `lea` writing neither rax nor rdx: MSVC's
        // `cqo; mov rcx, rbx; idiv rdi` had been inline asm, the recompiled
        // code stopping at `__debugbreak()`. Change 473,
        // `KIRE_RDX_EXTENSION_ONE_STEP`.)
        if rdx_extends.is_some()
            && matches!(ins.mnemonic(), M::Mov | M::Lea | M::Movzx | M::Movsx | M::Movsxd | M::Nop)
            && (ins.op_count() == 0
                || ins.op_kind(0) == OpKind::Memory
                || ins.op_kind(0) == OpKind::Register
                    && !matches!(ins.op0_register().full_register(), Register::RAX | Register::RDX))
            && !crate::switches::on("KIRE_RDX_EXTENSION_ONE_STEP")
        {
            self.rdx_extends = rdx_extends;
        }
        let w0 = if ins.op_count() > 0 {
            self.op_width(ins, 0)
        } else {
            full
        };
        // Registers other than the general, vector and segment registers
        // (control, debug, x87, MMX, mask registers): as `__asm`. Segment
        // registers only move.
        for i in 0..ins.op_count() {
            if ins.op_kind(i) != OpKind::Register {
                continue;
            }
            let r = ins.op_register(i);
            let ok = r.is_gpr()
                || r.is_xmm()
                || r.is_ymm()
                || r.is_zmm()
                || (r.is_segment_register() && matches!(m, M::Mov | M::Push | M::Pop));
            if !ok {
                return None;
            }
        }
        if is_filler(ins, self.bits) && m != M::Int3 {
            return Some(vec![StmtKind::Nop]);
        }
        match m {
            M::Nop
            | M::Reservednop
            | M::Endbr64
            | M::Endbr32
            | M::Pause
            | M::Prefetchnta
            | M::Prefetchw
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2 => {
                out.push(StmtKind::Nop);
            }
            M::Mov => {
                let v = self.read(ins, 1, w0);
                if !self.write(ins, 0, v, &mut out) {
                    return None;
                }
            }
            M::Movzx => {
                let w1 = self.op_width(ins, 1);
                let v = Expr::zext(self.read(ins, 1, w1), w1, w0);
                self.write(ins, 0, v, &mut out);
            }
            M::Movsx | M::Movsxd => {
                let w1 = self.op_width(ins, 1);
                let v = self.read(ins, 1, w1);
                let v = if w1 == w0 { v } else { Expr::sext(v, w1, w0) };
                self.write(ins, 0, v, &mut out);
            }
            M::Lea => {
                let mut a = self.addr(ins);
                if (w0) < full {
                    a = Expr::trunc(a, w0);
                }
                self.write(ins, 0, a, &mut out);
            }
            // (`xchg r, r`: nothing, but a 32-bit register's upper half
            // cleared on x86-64, as any write of it does.)
            M::Xchg
                if ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1) =>
            {
                if self.bits == 64 && w0 == 4 {
                    let a = self.read(ins, 0, 4);
                    self.write(ins, 0, a, &mut out);
                } else {
                    out.push(StmtKind::Nop);
                }
            }
            // `xadd r1, r2`: r2 = r1, r1 = r1 + r2 (the sum where they are
            // one register).
            M::Xadd
                if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register =>
            {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                out.push(StmtKind::Assign(Loc::Temp(0), a));
                out.push(StmtKind::Assign(Loc::Temp(1), b));
                let t = |k: u32| Expr::Loc(Loc::Temp(k));
                let sum = Expr::bin(BinOp::Add, t(0), t(1), w0);
                self.write(ins, 1, t(0), &mut out);
                self.write(ins, 0, sum, &mut out);
                out.push(Self::flags(FlagOp::AddR, self.reread(ins, 0), t(1), w0));
            }
            M::Add | M::Sub | M::And | M::Or | M::Xor | M::Adc | M::Sbb => {
                // xor r, r and sub r, r: zero.
                if matches!(m, M::Xor | M::Sub)
                    && ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1)
                {
                    if ins.op_register(0) == Register::EDX || ins.op_register(0) == Register::RDX {
                        self.rdx_extends = Some(false);
                    }
                    self.write(ins, 0, Expr::c(0, w0), &mut out);
                    out.push(Self::flags(
                        FlagOp::Logic,
                        Expr::c(0, w0),
                        Expr::c(0, w0),
                        w0,
                    ));
                    return Some(out);
                }
                if matches!(m, M::Adc | M::Sbb) {
                    // a + b + carry, a - b - carry; sbb r, r is -carry.
                    let carry =
                        || Expr::zext(Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))), 1, w0);
                    let same = Self::same_operand(ins);
                    let exact = self.exact_carry && !crate::switches::on("KIRE_ADC_FLAGS_OFF");
                    let a = self.read(ins, 0, w0);
                    let b = self.read(ins, 1, w0);
                    let sbb_self = m == M::Sbb && same;
                    // 32-bit code's 64-bit compare, `cmp lo(a), lo(b); sbb
                    // hi(a), hi(b)` (its result unused, the flags read:
                    // `jl`, `setb`): the flags of a 64-bit subtraction, for
                    // the signed and unsigned orders. (Not its zero flag,
                    // the high halves' alone, which compilers don't read
                    // after it.)
                    let wide = match &self.last_cmp {
                        Some((end, la, lb, 4))
                            if m == M::Sbb
                                && !same
                                && !exact
                                && w0 == 4
                                && *end == ins.ip()
                                && super::passes::pairs32(self.conv)
                                && !crate::switches::on("KIRE_X86_SBB_COMPARE_OFF") =>
                        {
                            Some((la.clone(), lb.clone()))
                        }
                        _ => None,
                    };
                    // (The high half as it was, for the flags after the write.)
                    let a = if wide.is_some() {
                        out.push(StmtKind::Assign(Loc::Temp(6), a));
                        Expr::Loc(Loc::Temp(6))
                    } else {
                        a
                    };
                    // (Decompiling too: the carry out of an `adc` or `sbb`, as
                    // the emulator has it, for a chain of them (`add; adc;
                    // adc; sbb rax, rax`, BusyBox's `sp_256_add_8`: its
                    // carries had been unknown, the sum wrong from the
                    // third word). Each carry holds the one before once, so
                    // a chain grows by a level, not twice over. Change 722,
                    // `KIRE_ADC_FLAGS_UNKNOWN`.)
                    let exact = exact
                        || (wide.is_none()
                            && !crate::switches::on("KIRE_ADC_FLAGS_UNKNOWN")
                            && !crate::switches::on("KIRE_ADC_FLAGS_OFF"));
                    // (The operand as it was, for the flags: `adc ebx, ebx`
                    // or `adc r11, [rdi + r11*8]` changes it.)
                    let b = if Self::op1_reads_op0(ins) && (exact || wide.is_some()) && !sbb_self {
                        out.push(StmtKind::Assign(Loc::Temp(2), b));
                        Expr::Loc(Loc::Temp(2))
                    } else {
                        b
                    };
                    let v = if sbb_self {
                        Expr::Neg(Box::new(carry()), w0)
                    } else if m == M::Adc {
                        Expr::bin(
                            BinOp::Add,
                            Expr::bin(BinOp::Add, a.clone(), b.clone(), w0),
                            carry(),
                            w0,
                        )
                    } else {
                        Expr::bin(
                            BinOp::Sub,
                            Expr::bin(BinOp::Sub, a.clone(), b.clone(), w0),
                            carry(),
                            w0,
                        )
                    };
                    // (The carry in, kept: the flags below need it after
                    // the write, `sbb r, r` included: its borrow out is the
                    // borrow in.)
                    let cin = if exact {
                        out.push(StmtKind::Assign(
                            Loc::Temp(3),
                            Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))),
                        ));
                        Some(Expr::Loc(Loc::Temp(3)))
                    } else {
                        None
                    };
                    if !self.write(ins, 0, v, &mut out) {
                        return None;
                    }
                    let flags = match (cin, wide) {
                        (_, Some((la, lb))) => Expr::Flags(
                            FlagOp::Sub,
                            Box::new(Expr::pair(la, a)),
                            Box::new(Expr::pair(lb, b)),
                            8,
                        ),
                        (Some(cin), None) if sbb_self => Expr::Flags(
                            FlagOp::Sub,
                            Box::new(Expr::c(0, w0)),
                            Box::new(Expr::zext(cin, 1, w0)),
                            w0,
                        ),
                        // With the carry in, the carry out is r <= b (a <= b
                        // for sbb), else as for add and sub.
                        (Some(cin), None) => {
                            let r = self.reread(ins, 0);
                            let (with, without) = if m == M::Adc {
                                (FlagOp::AddCR, FlagOp::AddR)
                            } else {
                                (FlagOp::SubCR, FlagOp::SubR)
                            };
                            Expr::Select(
                                Box::new(cin),
                                Box::new(Expr::Flags(
                                    with,
                                    Box::new(r.clone()),
                                    Box::new(b.clone()),
                                    w0,
                                )),
                                Box::new(Expr::Flags(without, Box::new(r), Box::new(b), w0)),
                            )
                        }
                        (None, None) => Expr::Unknown(format!("flags of {}", self.text(ins))),
                    };
                    out.push(StmtKind::Assign(Loc::Flags, flags));
                    return Some(out);
                }
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                // (`add ebx, ebx`, `add r11, [rdi + r11*8]`: the flags need
                // the operand as it was.)
                let aliases = Self::op1_reads_op0(ins);
                let b = if matches!(m, M::Add | M::Sub)
                    && aliases
                    && !crate::switches::on("KIRE_ADC_FLAGS_OFF")
                {
                    out.push(StmtKind::Assign(Loc::Temp(2), b));
                    Expr::Loc(Loc::Temp(2))
                } else {
                    b
                };
                let op = match m {
                    M::Add => BinOp::Add,
                    M::Sub => BinOp::Sub,
                    M::And => BinOp::And,
                    M::Or => BinOp::Or,
                    _ => BinOp::Xor,
                };
                // A stack pointer adjustment has no interesting flags.
                if !self.write(ins, 0, Expr::bin(op, a, b.clone(), w0), &mut out) {
                    return None;
                }
                let fop = match m {
                    M::Add => FlagOp::AddR,
                    M::Sub => FlagOp::SubR,
                    _ => FlagOp::LogicR,
                };
                // Nothing a compiler writes tests the flags of a stack
                // pointer adjustment; a protector's code does (ASProtect's:
                // `and esp, -4; pushf`): set in the emulator's lifting.
                let sp = ins.op_kind(0) == OpKind::Register && reg_no(ins.op_register(0)) == RSP;
                if !sp || self.exact_carry {
                    // (Narrowed, change 754: only where the operand read
                    // again after the write would be another, a memory
                    // operand through the register written (`and r11,
                    // [rdi + r11*8]`) or the register itself; `or al, ah`
                    // keeps `ah`, as before the merge of 739-743, where its
                    // 0 had shown 753's bug. `KIRE_LOGIC_FLAGS_ALIAS_WIDE`:
                    // as the merge had it.)
                    let rereads = Self::same_operand(ins)
                        || (ins.op_kind(1) == OpKind::Memory && aliases)
                        || crate::switches::on("KIRE_LOGIC_FLAGS_ALIAS_WIDE");
                    let fb = if fop == FlagOp::LogicR && aliases && rereads {
                        Expr::c(0, w0)
                    } else {
                        b
                    };
                    out.push(Self::flags(fop, self.reread(ins, 0), fb, w0));
                }
            }
            M::Cmp => {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                // (32-bit code: an `sbb` a few instructions on reading these
                // flags, `cmp lo(a), lo(b); mov eax, hi(a); sbb eax,
                // hi(b)`, a 64-bit compare: the operands kept as they are
                // here, the registers they read may change before it.)
                self.last_cmp = None;
                if w0 == 4
                    && super::passes::pairs32(self.conv)
                    && !crate::switches::on("KIRE_X86_SBB_COMPARE_OFF")
                    && let Some(at) = self.sbb_after(ins)
                {
                    out.push(StmtKind::Assign(Loc::Temp(7), a.clone()));
                    out.push(StmtKind::Assign(Loc::Temp(8), b.clone()));
                    self.last_cmp = Some((at, Expr::Loc(Loc::Temp(7)), Expr::Loc(Loc::Temp(8)), w0));
                }
                out.push(Self::flags(FlagOp::Sub, a, b, w0));
            }
            M::Bt => {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                out.push(Self::flags(FlagOp::Bit, a, b, w0));
            }
            // `bts`/`btr`/`btc`: the bit's old value to the carry, then set,
            // cleared or flipped. In memory with the bit's number in a
            // register, the bit string goes on past the operand (`bts
            // [rcx], eax`: the dword at rcx + 4 * (eax >> 5), bit eax &
            // 31). Change 491, `KIRE_BTS_AS_ASM`.
            M::Bts | M::Btr | M::Btc
                if ins.op_count() == 2
                    && matches!(w0, 2 | 4 | 8)
                    && !(ins.has_lock_prefix() || ins.has_xacquire_prefix() || ins.has_xrelease_prefix())
                    && !crate::switches::on("KIRE_BTS_AS_ASM") =>
            {
                let bits = w0 as u64 * 8;
                let full = self.full();
                let (mem, bit) = match (ins.op_kind(0), ins.op_kind(1)) {
                    (OpKind::Register, _) => (None, Expr::bin(BinOp::And, self.read(ins, 1, w0), Expr::c(bits - 1, w0), w0)),
                    (OpKind::Memory, OpKind::Register) => {
                        let i = self.read(ins, 1, w0);
                        let wide = if w0 < full { Expr::sext(i.clone(), w0, full) } else { i.clone() };
                        let step = Expr::bin(
                            BinOp::Mul,
                            Expr::bin(BinOp::Sar, wide, Expr::c(bits.trailing_zeros() as u64, 1), full),
                            Expr::c(w0 as u64, full),
                            full,
                        );
                        let at = Expr::bin(BinOp::Add, self.addr(ins), step, full);
                        (Some(at), Expr::bin(BinOp::And, i, Expr::c(bits - 1, w0), w0))
                    }
                    (OpKind::Memory, _) => (Some(self.addr(ins)), Expr::c(ins.immediate(1) & (bits - 1), w0)),
                    _ => return None,
                };
                let a = match &mem {
                    Some(at) => Expr::load(at.clone(), w0),
                    None => self.read(ins, 0, w0),
                };
                out.push(Self::flags(FlagOp::Bit, a.clone(), bit.clone(), w0));
                let one = Expr::bin(BinOp::Shl, Expr::c(1, w0), bit, w0);
                let v = match m {
                    M::Bts => Expr::bin(BinOp::Or, a, one, w0),
                    M::Btr => Expr::bin(BinOp::And, a, Expr::Not(Box::new(one), w0), w0),
                    _ => Expr::bin(BinOp::Xor, a, one, w0),
                };
                match mem {
                    Some(at) => out.push(StmtKind::Store(at, v, w0)),
                    None => {
                        self.write(ins, 0, v, &mut out);
                    }
                }
            }
            // SSE4.2's `crc32 r, r/m`: the preamble's `__crc32c` (CRC-32C,
            // bit by bit; change 494, `KIRE_BTS_AS_ASM` too).
            M::Crc32 if ins.op_count() == 2 && !crate::switches::on("KIRE_BTS_AS_ASM") => {
                let n = match ins.code() {
                    iced_x86::Code::Crc32_r32_rm8 | iced_x86::Code::Crc32_r64_rm8 => 1u64,
                    iced_x86::Code::Crc32_r32_rm16 => 2,
                    iced_x86::Code::Crc32_r32_rm32 => 4,
                    iced_x86::Code::Crc32_r64_rm64 => 8,
                    _ => return None,
                };
                let c = self.read(ins, 0, 4);
                let v = self.read(ins, 1, n as u8);
                let full = if w0 == 8 { 8 } else { 4 };
                let e = Expr::Call(
                    Box::new(Callee::Named("__crc32c".into())),
                    vec![Expr::zext(c, 4, 8), Expr::zext(v, n as u8, 8), Expr::c(n, 4)],
                );
                let r = Expr::Trunc(Box::new(e), 4);
                self.write(ins, 0, if full == 8 { Expr::zext(r, 4, 8) } else { r }, &mut out);
            }
            // BMI2's shifts without flags (`shlx r8, rbx, rax`): the count
            // masked to the operand's bits. Change 491, `KIRE_BTS_AS_ASM`.
            M::Shlx | M::Shrx | M::Sarx
                if ins.op_count() == 3 && matches!(w0, 4 | 8) && !crate::switches::on("KIRE_BTS_AS_ASM") =>
            {
                let a = self.read(ins, 1, w0);
                let c = Expr::bin(BinOp::And, self.read(ins, 2, w0), Expr::c(w0 as u64 * 8 - 1, w0), w0);
                let op = match m {
                    M::Shlx => BinOp::Shl,
                    M::Shrx => BinOp::Shr,
                    _ => BinOp::Sar,
                };
                self.write(ins, 0, Expr::bin(op, a, c, w0), &mut out);
            }
            M::Test => {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                out.push(Self::flags(FlagOp::Logic, a, b, w0));
            }
            M::Inc | M::Dec => {
                // (The emulator's lifting: the carry kept, as the processor
                // does: aPLib's bit reader, `add dl, dl` ... `inc esi` ...
                // `adc dl, dl`, needs it. A decompile leaves it out.)
                if self.exact_carry {
                    out.push(StmtKind::Assign(
                        Loc::Temp(5),
                        Expr::Call(Box::new(Callee::Named("__cf".into())), Vec::new()),
                    ));
                }
                let a = self.read(ins, 0, w0);
                let op = if m == M::Inc { BinOp::Add } else { BinOp::Sub };
                self.write(ins, 0, Expr::bin(op, a, Expr::c(1, w0), w0), &mut out);
                let fop = if m == M::Inc {
                    FlagOp::AddR
                } else {
                    FlagOp::SubR
                };
                out.push(Self::flags(fop, self.reread(ins, 0), Expr::c(1, w0), w0));
                if self.exact_carry {
                    out.push(Self::flags_with_carry(Expr::Loc(Loc::Temp(5)), true));
                }
            }
            M::Neg => {
                // The flags of 0 - a (the carry: a != 0, `neg; sbb` is
                // -(a != 0)), from a before it changes.
                let a = self.read(ins, 0, w0);
                out.push(Self::flags(FlagOp::Sub, Expr::c(0, w0), a.clone(), w0));
                self.write(ins, 0, Expr::Neg(Box::new(a), w0), &mut out);
            }
            M::Not => {
                let a = self.read(ins, 0, w0);
                self.write(ins, 0, Expr::Not(Box::new(a), w0), &mut out);
            }
            // For the emulator: shifts and rotations as the processor does
            // them (the count masked to 5 or 6 bits, the carry and the
            // other flags set, none changed by a count of 0), by a builtin
            // the emulator runs (`__x86_shift`: op, value, count, width).
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror if self.exact_carry => {
                let a = self.read(ins, 0, w0);
                let b = if ins.op_count() > 1 {
                    Expr::zext(self.read(ins, 1, 1), 1, 8)
                } else {
                    Expr::c(1, 8)
                };
                let op = match m {
                    M::Shl | M::Sal => 0,
                    M::Shr => 1,
                    M::Sar => 2,
                    M::Rol => 3,
                    _ => 4,
                };
                let v = Expr::Call(
                    Box::new(Callee::Named("__x86_shift".into())),
                    vec![Expr::c(op, 1), Expr::zext(a, w0, 8), b, Expr::c(w0 as u64, 1)],
                );
                self.write(ins, 0, Expr::trunc(v, w0), &mut out);
            }
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => {
                let a = self.read(ins, 0, w0);
                let b = if ins.op_count() > 1 {
                    self.read(ins, 1, 1)
                } else {
                    Expr::c(1, 1)
                };
                let op = match m {
                    M::Shl | M::Sal => BinOp::Shl,
                    M::Shr => BinOp::Shr,
                    M::Sar => BinOp::Sar,
                    M::Rol => BinOp::Rol,
                    _ => BinOp::Ror,
                };
                self.write(ins, 0, Expr::bin(op, a, b, w0), &mut out);
                out.push(Self::flags(
                    FlagOp::ResultOnly,
                    self.reread(ins, 0),
                    Expr::c(0, w0),
                    w0,
                ));
            }
            // Rotations through the carry (`rcl dx, 0xaa`, `rcl dh, cl`, in
            // protectors' code), up to 32 bits wide: the value and the
            // carry as one number of bits+1, rotated within it; the carry
            // left is its top bit.
            M::Rcl | M::Rcr if w0 <= 4 => {
                let bits = 8 * w0 as u64;
                let count = if ins.op_count() > 1 {
                    Expr::zext(self.read(ins, 1, 1), 1, 8)
                } else {
                    Expr::c(1, 8)
                };
                // n = (count & 31) % (bits + 1); to the right: bits + 1 - n.
                let n = Expr::bin(
                    BinOp::URem,
                    Expr::bin(BinOp::And, count, Expr::c(31, 8), 8),
                    Expr::c(bits + 1, 8),
                    8,
                );
                let n = if m == M::Rcr {
                    Expr::bin(
                        BinOp::URem,
                        Expr::bin(BinOp::Sub, Expr::c(bits + 1, 8), n, 8),
                        Expr::c(bits + 1, 8),
                        8,
                    )
                } else {
                    n
                };
                let a = self.read(ins, 0, w0);
                let cf = Expr::zext(Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))), 1, 8);
                let wide = Expr::bin(
                    BinOp::Or,
                    Expr::zext(a, w0, 8),
                    Expr::bin(BinOp::Shl, cf, Expr::c(bits, 1), 8),
                    8,
                );
                out.push(StmtKind::Assign(Loc::Temp(0), wide));
                out.push(StmtKind::Assign(Loc::Temp(1), n));
                let t0 = || Expr::Loc(Loc::Temp(0));
                let t1 = || Expr::Loc(Loc::Temp(1));
                let rotated = Expr::bin(
                    BinOp::And,
                    Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::Shl, t0(), t1(), 8),
                        Expr::bin(
                            BinOp::Shr,
                            t0(),
                            Expr::bin(BinOp::Sub, Expr::c(bits + 1, 8), t1(), 8),
                            8,
                        ),
                        8,
                    ),
                    Expr::c((1u64 << (bits + 1)) - 1, 8),
                    8,
                );
                out.push(StmtKind::Assign(Loc::Temp(0), rotated));
                self.write(ins, 0, Expr::trunc(t0(), w0), &mut out);
                let carry = Expr::trunc(
                    Expr::bin(BinOp::Shr, t0(), Expr::c(bits, 1), 8),
                    1,
                );
                out.push(Self::flags_with_carry(Expr::zext(carry, 1, 8), self.exact_carry));
            }
            // 64 bits through the carry: n = count & 63 (never past 64),
            // rcl: (a << n) | (cf << (n - 1)) | (a >> (65 - n)), the carry
            // bit 64 - n of a; rcr: (a >> n) | (cf << (64 - n)) | (a << (65
            // - n)), the carry bit n - 1. Shifts by 64 or more give 0.
            M::Rcl | M::Rcr => {
                let count = if ins.op_count() > 1 {
                    Expr::zext(self.read(ins, 1, 1), 1, 8)
                } else {
                    Expr::c(1, 8)
                };
                let a = self.read(ins, 0, 8);
                out.push(StmtKind::Assign(Loc::Temp(0), a));
                out.push(StmtKind::Assign(
                    Loc::Temp(1),
                    Expr::bin(BinOp::And, count, Expr::c(63, 8), 8),
                ));
                let t0 = || Expr::Loc(Loc::Temp(0));
                let n = || Expr::Loc(Loc::Temp(1));
                let cf = Expr::zext(Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))), 1, 8);
                let minus = |k: u64| Expr::bin(BinOp::Sub, Expr::c(k, 8), n(), 8);
                let n_1 = Expr::bin(BinOp::Sub, n(), Expr::c(1, 8), 8);
                let (v, out_at) = if m == M::Rcl {
                    (
                        Expr::bin(
                            BinOp::Or,
                            Expr::bin(
                                BinOp::Or,
                                Expr::bin(BinOp::Shl, t0(), n(), 8),
                                Expr::bin(BinOp::Shl, cf.clone(), n_1.clone(), 8),
                                8,
                            ),
                            Expr::bin(BinOp::Shr, t0(), minus(65), 8),
                            8,
                        ),
                        minus(64),
                    )
                } else {
                    (
                        Expr::bin(
                            BinOp::Or,
                            Expr::bin(
                                BinOp::Or,
                                Expr::bin(BinOp::Shr, t0(), n(), 8),
                                Expr::bin(BinOp::Shl, cf.clone(), minus(64), 8),
                                8,
                            ),
                            Expr::bin(BinOp::Shl, t0(), minus(65), 8),
                            8,
                        ),
                        n_1,
                    )
                };
                let zero = || Expr::Cmp(CmpOp::Eq, Box::new(n()), Box::new(Expr::c(0, 8)), 8);
                let carry = Expr::trunc(
                    Expr::bin(BinOp::And, Expr::bin(BinOp::Shr, t0(), out_at, 8), Expr::c(1, 8), 8),
                    1,
                );
                out.push(StmtKind::Assign(
                    Loc::Temp(2),
                    Expr::Select(Box::new(zero()), Box::new(cf), Box::new(Expr::zext(carry, 1, 8))),
                ));
                self.write(
                    ins,
                    0,
                    Expr::Select(Box::new(zero()), Box::new(t0()), Box::new(v)),
                    &mut out,
                );
                out.push(Self::flags_with_carry(Expr::Loc(Loc::Temp(2)), self.exact_carry));
            }
            // `lahf` right after an SSE compare (MSVC's `ucomisd; lahf; test
            // ah, 0x44; jnp`, equal and not unordered): ZF, PF and CF land
            // where x87's C3, C2 and C0 do, for each outcome, so read on as
            // the status word is (it had been inline asm, the recompiled
            // code stopping at `__debugbreak()`). Change 473,
            // `KIRE_LAHF_AS_ASM`.
            M::Lahf
                if !self.exact_carry
                    && self.sse_cmp.as_ref().is_some_and(|c| c.2 == ins.ip())
                    && !crate::switches::on("KIRE_LAHF_AS_ASM") =>
            {
                let (a, b, _) = self.sse_cmp.take()?;
                self.sw = Some((a, b, None));
                out.push(StmtKind::Nop);
            }
            // The flags to and from ah (`lahf`, `sahf`): SF ZF 0 AF 0 PF 1 CF.
            // (For the emulator: the decompiler leaves them `__asm`, its
            // flags spelled out bit by bit say less.)
            M::Lahf if self.exact_carry => {
                let v = Expr::trunc(
                    Expr::Call(Box::new(Callee::Named("__lahf".into())), Vec::new()),
                    1,
                );
                self.write_reg(Register::AH, v, &mut out);
            }
            M::Sahf if self.exact_carry => {
                let ah = self.read_reg(Register::AH);
                let of = Expr::bin(
                    BinOp::Shl,
                    Expr::zext(Expr::Cond(Cc::O, Box::new(Expr::Loc(Loc::Flags))), 1, 8),
                    Expr::c(3, 1),
                    8,
                );
                let ah8 = Expr::zext(ah, 1, 8);
                let pick = |from: u64, to: u64| {
                    let b = Expr::bin(
                        BinOp::And,
                        Expr::bin(BinOp::Shr, ah8.clone(), Expr::c(from, 1), 8),
                        Expr::c(1, 8),
                        8,
                    );
                    if to == 0 { b } else { Expr::bin(BinOp::Shl, b, Expr::c(to, 1), 8) }
                };
                // (Fixed flags: 1 CF, 2 ZF, 4 SF, 8 OF, 16 PF, 32 AF.)
                let v = Expr::bin(
                    BinOp::Or,
                    Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::Or, pick(0, 0), pick(6, 1), 8),
                        Expr::bin(BinOp::Or, pick(7, 2), of, 8),
                        8,
                    ),
                    Expr::bin(BinOp::Or, pick(2, 4), pick(4, 5), 8),
                    8,
                );
                out.push(Self::flags(FlagOp::Fixed, v, Expr::c(0, 8), 8));
            }
            M::Stc | M::Clc if self.exact_carry => {
                out.push(Self::flags_with_carry(Expr::c(u64::from(m == M::Stc), 8), true));
            }
            M::Cmc if self.exact_carry => {
                let cf = Expr::zext(Expr::Cond(Cc::Ae, Box::new(Expr::Loc(Loc::Flags))), 1, 8);
                out.push(Self::flags_with_carry(cf, true));
            }
            M::Imul if ins.op_count() >= 2 => {
                let (a, b) = if ins.op_count() == 3 {
                    (self.read(ins, 1, w0), self.read(ins, 2, w0))
                } else {
                    (self.read(ins, 0, w0), self.read(ins, 1, w0))
                };
                // (The flags from the operands, before they change.)
                out.push(Self::flags(FlagOp::Mul, a.clone(), b.clone(), w0));
                self.write(ins, 0, Expr::bin(BinOp::Mul, a, b, w0), &mut out);
            }
            M::Mul | M::Imul => {
                // rdx:rax = rax * x
                let w = w0;
                let x = self.read(ins, 0, w);
                // (`mul edx`, `imul dword [edx+ecx*4+0x20]`: the operand
                // taken before edx gets the high half.)
                let x = if reads_rdx(ins) {
                    out.push(StmtKind::Assign(Loc::Temp(0), x));
                    Expr::Loc(Loc::Temp(0))
                } else {
                    x
                };
                let ax = self.read_reg(acc(w, 0));
                let name = if m == M::Mul { "__umulh" } else { "__mulh" };
                let fop = if m == M::Mul {
                    FlagOp::UMul
                } else {
                    FlagOp::Mul
                };
                out.push(Self::flags(fop, ax.clone(), x.clone(), w));
                // (`mul sil`: ax = al * sil, the product's 16 bits, not al
                // the low byte: gcc divides a byte by a constant so,
                // `(x * 109) >> 8`, xz's `lzma_lzma_lclppb_decode`. Change
                // 860, `KIRE_MUL8_AX_OFF`.)
                if w == 1 && ins.op_count() == 1 && !crate::switches::on("KIRE_MUL8_AX_OFF") {
                    let ext = |e: Expr| if m == M::Mul { Expr::zext(e, 1, 2) } else { Expr::sext(e, 1, 2) };
                    self.write_reg(Register::AX, Expr::bin(BinOp::Mul, ext(ax), ext(x), 2), &mut out);
                    return Some(out);
                }
                let mut tmp = Vec::new();
                if w > 1 {
                    tmp.push((
                        acc(w, 2),
                        Expr::Call(
                            Box::new(Callee::Named(name.into())),
                            vec![ax.clone(), x.clone()],
                        ),
                    ));
                }
                tmp.push((acc(w, 0), Expr::bin(BinOp::Mul, ax, x, w)));
                for (r, v) in tmp {
                    self.write_reg(r, v, &mut out);
                }
            }
            M::Div | M::Idiv => {
                let w = w0;
                let signed = m == M::Idiv;
                if w == 1 {
                    // (`div bl`: ax by it, the quotient in al, the remainder
                    // in ah; clang's `12 / arc_step` of numbers it knows to be
                    // small. Before change 1050 only the emulator's,
                    // `KIRE_DIV8_ASM`.)
                    if !self.exact_carry && crate::switches::on("KIRE_DIV8_ASM") {
                        return None;
                    }
                    let x = self.read(ins, 0, 1);
                    let ax = self.read_reg(Register::AX);
                    let n = if signed {
                        Expr::sext(ax, 2, 4)
                    } else {
                        Expr::zext(ax, 2, 4)
                    };
                    let d = if signed {
                        Expr::sext(x, 1, 4)
                    } else {
                        Expr::zext(x, 1, 4)
                    };
                    let (dop, rop) = if signed {
                        (BinOp::SDiv, BinOp::SRem)
                    } else {
                        (BinOp::UDiv, BinOp::URem)
                    };
                    out.push(StmtKind::Assign(Loc::Temp(0), n));
                    out.push(StmtKind::Assign(Loc::Temp(1), d));
                    let q = Expr::zext(
                        Expr::trunc(
                            Expr::bin(dop, Expr::Loc(Loc::Temp(0)), Expr::Loc(Loc::Temp(1)), 4),
                            1,
                        ),
                        1,
                        2,
                    );
                    let r = Expr::bin(
                        BinOp::Shl,
                        Expr::zext(
                            Expr::trunc(
                                Expr::bin(rop, Expr::Loc(Loc::Temp(0)), Expr::Loc(Loc::Temp(1)), 4),
                                1,
                            ),
                            1,
                            2,
                        ),
                        Expr::c(8, 1),
                        2,
                    );
                    self.write_reg(Register::AX, Expr::bin(BinOp::Or, r, q, 2), &mut out);
                    out.push(StmtKind::Assign(
                        Loc::Flags,
                        Expr::Unknown("flags of div".into()),
                    ));
                    return Some(out);
                }
                // Only when rdx is the extension of rax, or for a 32-bit
                // division of edx:eax (as a 64-bit value) — plus 16-bit and
                // 64-bit divisions in the emulator (`exact_carry`).
                // (`xor edx, edx; idiv r15`: Clang, having found the dividend
                // is no negative number: a signed division like any other,
                // which had been inline asm where 64 bits wide. FreeType's
                // `af_latin_hints_link_segments`, curl, SQLite. Change 1027,
                // `KIRE_IDIV_ZERO_ASM`.)
                let positive = signed
                    && rdx_extends == Some(false)
                    && !self.exact_carry
                    && !crate::switches::on("KIRE_IDIV_ZERO_ASM");
                if rdx_extends != Some(signed) && !positive {
                    if self.exact_carry && w == 2 {
                        let x = self.read(ins, 0, 2);
                        let lo = Expr::zext(self.read_reg(Register::AX), 2, 4);
                        let hi = Expr::bin(
                            BinOp::Shl,
                            Expr::zext(self.read_reg(Register::DX), 2, 4),
                            Expr::c(16, 1),
                            4,
                        );
                        let n = Expr::bin(BinOp::Or, hi, lo, 4);
                        let d = if signed {
                            Expr::sext(x, 2, 4)
                        } else {
                            Expr::zext(x, 2, 4)
                        };
                        let (dop, rop) = if signed {
                            (BinOp::SDiv, BinOp::SRem)
                        } else {
                            (BinOp::UDiv, BinOp::URem)
                        };
                        out.push(StmtKind::Assign(Loc::Temp(0), n));
                        out.push(StmtKind::Assign(Loc::Temp(1), d));
                        self.write_reg(
                            Register::DX,
                            Expr::trunc(
                                Expr::bin(rop, Expr::Loc(Loc::Temp(0)), Expr::Loc(Loc::Temp(1)), 4),
                                2,
                            ),
                            &mut out,
                        );
                        self.write_reg(
                            Register::AX,
                            Expr::trunc(
                                Expr::bin(dop, Expr::Loc(Loc::Temp(0)), Expr::Loc(Loc::Temp(1)), 4),
                                2,
                            ),
                            &mut out,
                        );
                        out.push(StmtKind::Assign(
                            Loc::Flags,
                            Expr::Unknown("flags of div".into()),
                        ));
                        return Some(out);
                    }
                    if self.exact_carry && w == 8 {
                        let x = self.read(ins, 0, 8);
                        out.push(StmtKind::Assign(Loc::Temp(0), x));
                        out.push(StmtKind::Assign(Loc::Temp(1), Expr::reg(RDX)));
                        out.push(StmtKind::Assign(Loc::Temp(2), Expr::reg(RAX)));
                        let (qn, rn) = if signed {
                            ("__idiv128_q", "__idiv128_r")
                        } else {
                            ("__udiv128_q", "__udiv128_r")
                        };
                        let args = || {
                            vec![
                                Expr::Loc(Loc::Temp(1)),
                                Expr::Loc(Loc::Temp(2)),
                                Expr::Loc(Loc::Temp(0)),
                            ]
                        };
                        out.push(StmtKind::Assign(
                            Loc::Reg(RAX),
                            Expr::Call(Box::new(Callee::Named(qn.into())), args()),
                        ));
                        out.push(StmtKind::Assign(
                            Loc::Reg(RDX),
                            Expr::Call(Box::new(Callee::Named(rn.into())), args()),
                        ));
                        out.push(StmtKind::Assign(
                            Loc::Flags,
                            Expr::Unknown("flags of div".into()),
                        ));
                        return Some(out);
                    }
                    if w != 4 || ins.op_kind(0) == OpKind::Memory && self.mem_width(ins) != 4 {
                        return None;
                    }
                    let x = self.read(ins, 0, 4);
                    out.push(StmtKind::Assign(Loc::Temp(0), Expr::reg(RAX)));
                    let lo = Expr::zext(Expr::trunc(Expr::Loc(Loc::Temp(0)), 4), 4, 8);
                    let hi = Expr::bin(
                        BinOp::Shl,
                        Expr::zext(self.read_reg(Register::EDX), 4, 8),
                        Expr::c(32, 1),
                        8,
                    );
                    let n = Expr::bin(BinOp::Or, hi, lo, 8);
                    let d = if signed {
                        Expr::sext(x, 4, 8)
                    } else {
                        Expr::zext(x, 4, 8)
                    };
                    let (dop, rop) = if signed {
                        (BinOp::SDiv, BinOp::SRem)
                    } else {
                        (BinOp::UDiv, BinOp::URem)
                    };
                    // The quotient first (it reads edx), then the
                    // remainder (from the old eax kept aside).
                    let q = Expr::trunc(Expr::bin(dop, n.clone(), d.clone(), 8), 4);
                    out.push(StmtKind::Assign(Loc::Temp(1), Expr::zext(q, 4, 8)));
                    let r = Expr::trunc(Expr::bin(rop, n, d, 8), 4);
                    self.write_reg(Register::EDX, r, &mut out);
                    out.push(StmtKind::Assign(Loc::Reg(RAX), Expr::Loc(Loc::Temp(1))));
                    out.push(StmtKind::Assign(
                        Loc::Flags,
                        Expr::Unknown("flags of div".into()),
                    ));
                    return Some(out);
                }
                let x = self.read(ins, 0, w);
                // (Taken before rdx gets the remainder, as for `mul`.)
                let x = if reads_rdx(ins) {
                    out.push(StmtKind::Assign(Loc::Temp(0), x));
                    Expr::Loc(Loc::Temp(0))
                } else {
                    x
                };
                let ax = self.read_reg(acc(w, 0));
                let (dop, rop) = if signed {
                    (BinOp::SDiv, BinOp::SRem)
                } else {
                    (BinOp::UDiv, BinOp::URem)
                };
                // The remainder first: it reads the old rax.
                self.write_reg(
                    acc(w, 2),
                    Expr::bin(rop, ax.clone(), x.clone(), w),
                    &mut out,
                );
                self.write_reg(acc(w, 0), Expr::bin(dop, ax, x, w), &mut out);
                out.push(StmtKind::Assign(
                    Loc::Flags,
                    Expr::Unknown("flags of div".into()),
                ));
            }
            M::Cdq | M::Cqo | M::Cwd => {
                let w = match m {
                    M::Cwd => 2,
                    M::Cdq => 4,
                    _ => 8,
                };
                let ax = self.read_reg(acc(w, 0));
                let sign = Expr::bin(BinOp::Sar, ax, Expr::c(w as u64 * 8 - 1, 1), w);
                self.write_reg(acc(w, 2), sign, &mut out);
                self.rdx_extends = Some(true);
            }
            M::Cbw | M::Cwde | M::Cdqe => {
                let (from, to) = match m {
                    M::Cbw => (1, 2),
                    M::Cwde => (2, 4),
                    _ => (4, 8),
                };
                let v = Expr::sext(self.read_reg(acc(from, 0)), from, to);
                self.write_reg(acc(to, 0), v, &mut out);
            }
            M::Push => {
                // The size pushed: a segment register takes a whole slot.
                let w = (-ins.stack_pointer_increment()) as u8;
                if w == 0 {
                    return None;
                }
                let v = if ins.op_kind(0) == OpKind::Register
                    && ins.op_register(0).is_segment_register()
                {
                    Expr::zext(self.read(ins, 0, 2), 2, w)
                } else {
                    self.read(ins, 0, w)
                };
                // What is pushed is read before the stack pointer moves
                // (`push [esp+0x1c]`, `push esp`), and stored after.
                let v = v.subst(
                    Loc::Reg(RSP),
                    &Expr::bin(BinOp::Add, sp.clone(), Expr::c(w as u64, full), full),
                );
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Sub, sp.clone(), Expr::c(w as u64, full), full),
                ));
                out.push(StmtKind::Store(sp, v, w));
            }
            M::Pop => {
                let w = ins.stack_pointer_increment() as u8;
                if w == 0 {
                    return None;
                }
                let seg =
                    ins.op_kind(0) == OpKind::Register && ins.op_register(0).is_segment_register();
                let v = Expr::load(sp.clone(), w);
                let v = if seg { Expr::trunc(v, 2) } else { v };
                // Into memory addressed by the stack pointer (`pop [esp+8]`):
                // the address is the one after the pop.
                if ins.op_kind(0) == OpKind::Memory
                    && ins.memory_base().full_register() == Register::RSP
                {
                    out.push(StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(BinOp::Add, sp.clone(), Expr::c(w as u64, full), full),
                    ));
                    let v = Expr::load(Expr::bin(BinOp::Sub, sp, Expr::c(w as u64, full), full), w);
                    if !self.write(ins, 0, v, &mut out) {
                        return None;
                    }
                    return Some(out);
                }
                // `pop esp` (ASProtect's): the stack pointer the value
                // popped, not moved on after.
                if ins.op_kind(0) == OpKind::Register && ins.op_register(0).full_register() == Register::RSP {
                    if !self.write(ins, 0, v, &mut out) {
                        return None;
                    }
                    return Some(out);
                }
                let mut tmp = Vec::new();
                if !self.write(ins, 0, v, &mut tmp) {
                    return None;
                }
                out.extend(tmp);
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Add, sp, Expr::c(w as u64, full), full),
                ));
            }
            M::Pushad | M::Popad if self.bits == 32 && !crate::switches::on("KIRE_PUSHAD_ASM") => {
                // All eight registers (the stack pointer as it was before),
                // eax highest; popad skips the stack pointer's slot.
                let order = [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI];
                let at = |k: i64| Expr::bin(BinOp::Add, sp.clone(), Expr::c(k as u64, 4), 4);
                if m == M::Pushad {
                    for (i, r) in order.iter().enumerate() {
                        out.push(StmtKind::Store(at(-4 * (i as i64 + 1)), Expr::reg(*r), 4));
                    }
                    out.push(StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(BinOp::Sub, sp.clone(), Expr::c(32, 4), 4),
                    ));
                } else {
                    for (i, r) in order.iter().rev().enumerate() {
                        if *r != RSP {
                            out.push(StmtKind::Assign(
                                Loc::Reg(*r),
                                Expr::load(at(4 * i as i64), 4),
                            ));
                        }
                    }
                    out.push(StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(BinOp::Add, sp.clone(), Expr::c(32, 4), 4),
                    ));
                }
            }
            M::Pushf | M::Pushfd | M::Pushfq => {
                // The flags, as MSVC's intrinsic reads them.
                let w = (-ins.stack_pointer_increment()) as u8;
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Sub, sp.clone(), Expr::c(w as u64, full), full),
                ));
                out.push(StmtKind::Store(
                    sp,
                    Expr::Call(Box::new(Callee::Named("__readeflags".into())), Vec::new()),
                    w,
                ));
            }
            // `cpuid`: the preamble's `__cpuid_ab`/`__cpuid_cd` (eax and
            // ebx, ecx and edx, as one number each): the processor's own
            // in C that compiles, the emulator's (`emulate::cpuid`) when
            // it runs the lifted code. Change 499 (before: the emulator's
            // lifting only), `KIRE_CPUID_AS_ASM`.
            M::Cpuid if self.exact_carry || !crate::switches::on("KIRE_CPUID_AS_ASM") => {
                let call = |n: &str| {
                    Expr::Call(
                        Box::new(Callee::Named(n.into())),
                        vec![Expr::Loc(Loc::Temp(0)), Expr::Loc(Loc::Temp(1))],
                    )
                };
                out.push(StmtKind::Assign(Loc::Temp(0), Expr::zext(self.read_reg(Register::EAX), 4, 8)));
                out.push(StmtKind::Assign(Loc::Temp(1), Expr::zext(self.read_reg(Register::ECX), 4, 8)));
                out.push(StmtKind::Assign(Loc::Temp(2), call("__cpuid_ab")));
                out.push(StmtKind::Assign(Loc::Temp(3), call("__cpuid_cd")));
                let t = |k| Expr::Loc(Loc::Temp(k));
                let hi = |k| Expr::trunc(Expr::bin(BinOp::Shr, t(k), Expr::c(32, 1), 8), 4);
                self.write_reg(Register::EAX, Expr::trunc(t(2), 4), &mut out);
                self.write_reg(Register::EBX, hi(2), &mut out);
                self.write_reg(Register::ECX, Expr::trunc(t(3), 4), &mut out);
                self.write_reg(Register::EDX, hi(3), &mut out);
            }
            // `xgetbv`: the extended control register ecx names, in edx:eax
            // (the preamble's `__xgetbv`). Change 499, `KIRE_CPUID_AS_ASM`.
            M::Xgetbv if !crate::switches::on("KIRE_CPUID_AS_ASM") => {
                out.push(StmtKind::Assign(
                    Loc::Temp(0),
                    Expr::Call(
                        Box::new(Callee::Named("__xgetbv".into())),
                        vec![Expr::zext(self.read_reg(Register::ECX), 4, 8)],
                    ),
                ));
                let t = || Expr::Loc(Loc::Temp(0));
                self.write_reg(Register::EAX, Expr::trunc(t(), 4), &mut out);
                self.write_reg(
                    Register::EDX,
                    Expr::trunc(Expr::bin(BinOp::Shr, t(), Expr::c(32, 1), 8), 4),
                    &mut out,
                );
            }
            M::Rdtsc => {
                out.push(StmtKind::Assign(
                    Loc::Temp(0),
                    Expr::Call(Box::new(Callee::Named("__rdtsc".into())), Vec::new()),
                ));
                let t = || Expr::Loc(Loc::Temp(0));
                self.write_reg(Register::EAX, Expr::trunc(t(), 4), &mut out);
                self.write_reg(
                    Register::EDX,
                    Expr::trunc(Expr::bin(BinOp::Shr, t(), Expr::c(32, 1), 8), 4),
                    &mut out,
                );
            }
            // The SSE control and status register (the C library's
            // floating-point environment: `_controlfp`, `fegetround`):
            // `_mm_getcsr()` / `_mm_setcsr(v)`, which both compilers have,
            // as `__getmxcsr()` / `__setmxcsr(v)` (they had been inline
            // asm, which MSVC's C writes as `__debugbreak()`). Change 470,
            // `KIRE_MXCSR_AS_ASM`.
            M::Stmxcsr | M::Vstmxcsr if !crate::switches::on("KIRE_MXCSR_AS_ASM") => {
                out.push(StmtKind::Store(
                    self.addr(ins),
                    Expr::Call(Box::new(Callee::Named("__getmxcsr".into())), Vec::new()),
                    4,
                ));
            }
            M::Ldmxcsr | M::Vldmxcsr if !crate::switches::on("KIRE_MXCSR_AS_ASM") => {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__setmxcsr".into()),
                    args: vec![Expr::load(self.addr(ins), 4)],
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
            }
            M::Popf | M::Popfd | M::Popfq => {
                let w = ins.stack_pointer_increment() as u8;
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__writeeflags".into()),
                    args: vec![Expr::load(sp.clone(), w)],
                    clobbers: vec![Loc::Flags],
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Add, sp, Expr::c(w as u64, full), full),
                ));
            }
            // `enter N, 0` (Borland's, and others'): `push ebp; mov ebp,
            // esp; sub esp, N`. (A nesting level above 0 copies frame
            // pointers: left as it was.)
            M::Enter
                if ins.op_count() == 2
                    && ins.immediate(1) == 0
                    && !crate::switches::on("KIRE_ENTER_ASM") =>
            {
                let n = ins.immediate(0);
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Sub, sp.clone(), Expr::c(full as u64, full), full),
                ));
                out.push(StmtKind::Store(sp.clone(), Expr::reg(RBP), full));
                out.push(StmtKind::Assign(Loc::Reg(RBP), sp.clone()));
                if n > 0 {
                    out.push(StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(BinOp::Sub, sp, Expr::c(n, full), full),
                    ));
                }
            }
            M::Leave => {
                out.push(StmtKind::Assign(Loc::Reg(RSP), Expr::reg(RBP)));
                out.push(StmtKind::Assign(
                    Loc::Reg(RBP),
                    Expr::load(sp.clone(), full),
                ));
                out.push(StmtKind::Assign(
                    Loc::Reg(RSP),
                    Expr::bin(BinOp::Add, sp, Expr::c(full as u64, full), full),
                ));
            }
            // Position-independent code's own address in a register: gcc's
            // `call __x86.get_pc_thunk.bx`, the address after the call, from
            // which everything else is counted; and clang's `call next;
            // next: pop ebx`. (As calls, every global was `*(int32_t*)(ebx +
            // 0x2fca)`, and the thunk a function that takes and returns what
            // it may.) Change 1053, `KIRE_PC_THUNK_CALLED`.
            M::Call
                if self.bits == 32
                    && ins.op0_kind() == OpKind::NearBranch32
                    && let Some(r) = pc_thunk(self.ctx, ins.near_branch_target())
                    && !crate::switches::on("KIRE_PC_THUNK_CALLED") =>
            {
                out.push(StmtKind::Assign(Loc::Reg(reg_no(r)), Expr::Global(ins.next_ip())));
            }
            M::Call
                if self.bits == 32
                    && ins.op0_kind() == OpKind::NearBranch32
                    && ins.near_branch_target() == ins.next_ip()
                    && !crate::switches::on("KIRE_PC_THUNK_CALLED") =>
            {
                let sp = Expr::reg(RSP);
                out.push(StmtKind::Assign(Loc::Reg(RSP), Expr::bin(BinOp::Sub, sp.clone(), Expr::c(4, 4), 4)));
                out.push(StmtKind::Store(sp, Expr::Global(ins.next_ip()), 4));
            }
            // An x87 math helper: the function of what it takes off the
            // stack, left where its result goes (`x87_helper`).
            M::Call
                if self.bits == 32
                    && ins.op0_kind() == OpKind::NearBranch32
                    && let Some((f, n)) = x87_helper(self.ctx, ins.near_branch_target())
                    // (Its arguments on the stack as followed: else a call as
                    // any other.)
                    && self.fpu_depth >= n as i32 =>
            {
                let args: Vec<Expr> = (0..n as i32)
                    .rev()
                    // (As floating point whatever they become: a parameter
                    // the code loads with `fld` is read as a double.)
                    .map(|i| self.st(i).map(|l| Expr::Bits(Box::new(Expr::Loc(l)), 8, true)))
                    .collect::<Option<Vec<_>>>()?;
                let to = self.st(n as i32 - 1)?;
                out.push(StmtKind::Assign(to, Expr::Call(Box::new(Callee::Named(f.into())), args)));
                return Some(out);
            }
            // 32-bit MSVC's conversion of st(0) to an integer (`x87_ftol`):
            // the conversion, truncating, st(0) popped; edx:eax for the
            // 64-bit ones, eax for `__ftoi2`.
            // (And a jump to one ending the function, `jmp __ftoi2`: the
            // conversion returned. Change 658, `KIRE_X87_FTOL_OFF` too.)
            M::Call | M::Jmp
                if self.bits == 32
                    && matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch16)
                    && self.fpu_depth >= 1
                    && let Some(wide) = x87_ftol(self.ctx, ins.near_branch_target()) =>
            {
                let top = Expr::Loc(self.st(0)?);
                if wide {
                    dtol_result(Expr::FloatToInt(Box::new(top), 8, 8), &mut out);
                } else {
                    out.push(StmtKind::Assign(Loc::Reg(RAX), Expr::FloatToInt(Box::new(top), 8, 4)));
                }
                if m == M::Jmp {
                    out.push(StmtKind::Return(None));
                }
                return Some(out);
            }
            // 32-bit MSVC's SSE2 math functions (`__libm_sse2_sin_precise`:
            // xmm0, and xmm1 for a second, in; xmm0 out): the C function
            // (`sse2_math`).
            M::Call
                if self.bits == 32
                    && ins.op0_kind() == OpKind::NearBranch32
                    && let Some((f, n)) = sse2_math(self.ctx, ins.near_branch_target()) =>
            {
                let args = [XMM0, XMM0 + 1][..n as usize]
                    .iter()
                    .map(|&r| Expr::Bits(Box::new(Expr::reg(r)), 8, true))
                    .collect();
                out.push(StmtKind::Assign(
                    Loc::Reg(XMM0),
                    Expr::Call(Box::new(Callee::Named(f.into())), args),
                ));
                return Some(out);
            }
            // 32-bit MSVC's conversions between 64-bit integers and
            // doubles (`__ltod3`: edx:ecx in, xmm0 out; `__dtol3`: xmm0
            // in, edx:eax out): the conversions, not calls (their own
            // convention; `KIRE_MSVC_CONVERSIONS_OFF`: calls, as before
            // change 451).
            M::Call
                if self.bits == 32
                    && ins.op0_kind() == OpKind::NearBranch32
                    && let Some(k) = msvc_conversion(self.ctx, ins.near_branch_target()) =>
            {
                let xmm0 = Expr::reg(XMM0);
                match k {
                    "ltod3" | "ultod3" => {
                        let v = Expr::pair(Expr::reg(RCX), Expr::reg(RDX));
                        let d = if k == "ltod3" {
                            Expr::IntToFloat(Box::new(v), 8, 8)
                        } else {
                            // (Its bits: the halves may come from a slot the
                            // C declares a double.)
                            Expr::Call(
                                Box::new(Callee::Named("__u64_to_double".into())),
                                vec![Expr::Bits(Box::new(v), 8, false)],
                            )
                        };
                        out.push(StmtKind::Assign(Loc::Reg(XMM0), d));
                    }
                    _ => {
                        let x = Expr::Bits(Box::new(xmm0), 8, true);
                        let n = if k == "dtol3" {
                            Expr::FloatToInt(Box::new(x), 8, 8)
                        } else {
                            Expr::Call(Box::new(Callee::Named("__double_to_u64".into())), vec![x])
                        };
                        dtol_result(n, &mut out);
                    }
                }
                return Some(out);
            }
            // (A jump to one ending a function: `jmp __dtol3`, what it
            // returns the function's.)
            M::Jmp
                if self.bits == 32
                    && is_near(ins)
                    && let Some(k) = msvc_conversion(self.ctx, ins.near_branch_target())
                    && matches!(k, "dtol3" | "dtoul3") =>
            {
                let x = Expr::Bits(Box::new(Expr::reg(XMM0)), 8, true);
                let n = if k == "dtol3" {
                    Expr::FloatToInt(Box::new(x), 8, 8)
                } else {
                    Expr::Call(Box::new(Callee::Named("__double_to_u64".into())), vec![x])
                };
                dtol_result(n, &mut out);
                out.push(StmtKind::Return(None));
                return Some(out);
            }
            M::Call => {
                let callee = self.callee(ins);
                // The stack probe before a big frame (`mov eax, N; call
                // __chkstk; sub rsp, rax`): it changes nothing the code
                // sees on x64 (MinGW's ___chkstk_ms too); on 32-bit x86 it
                // moves esp down by eax itself.
                let name = match &callee {
                    Callee::Addr(a) => (self.ctx.name_at)(*a),
                    Callee::Named(n) => Some(n.clone()),
                    _ => None,
                };
                if let Some(n) = name.as_deref()
                    && matches!(
                        n.trim_start_matches('_'),
                        "chkstk" | "chkstk_ms" | "alloca_probe"
                    )
                {
                    if self.bits == 32 && !n.ends_with("_ms") {
                        out.push(StmtKind::Assign(
                            Loc::Reg(RSP),
                            Expr::bin(BinOp::Sub, Expr::reg(RSP), Expr::reg(RAX), 4),
                        ));
                    }
                    return Some(out);
                }
                // Linux kernel ftrace prologue hook (`call __fentry__` / `mcount`):
                // patched to a 5-byte NOP at load time and preserves all registers.
                if let Some(n) = name.as_deref()
                    && matches!(n, "__fentry__" | "mcount" | "_mcount")
                {
                    return Some(out);
                }
                // Linux kernel retpoline indirect call (`call __x86_indirect_thunk_<reg>`).
                let callee = if let Some(n) = name.as_deref()
                    && let Some(reg) = retpoline_thunk_reg(n)
                {
                    Callee::Ptr(Expr::reg(reg))
                } else {
                    callee
                };
                let (clobbers, arg_regs) = call_regs(self.conv);
                out.push(StmtKind::Call {
                    ret: Some(Loc::Reg(RAX)),
                    ret2: None,
                    callee,
                    args: Vec::new(),
                    clobbers,
                    arg_regs,
                    tail: false,
                    hints: Default::default(),
                });
            }
            M::Jmp => {
                if is_near(ins) {
                    let tgt = ins.near_branch_target();
                    let tname = (self.ctx.name_at)(tgt);
                    if tname.as_deref().is_some_and(is_return_thunk) {
                        // Linux kernel Retbleed return thunk (`jmp __x86_return_thunk`).
                        out.push(StmtKind::Return(None));
                    } else if let Some(reg) = tname.as_deref().and_then(retpoline_thunk_reg) {
                        // Linux kernel retpoline tail call (`jmp __x86_indirect_thunk_<reg>`).
                        let (clobbers, arg_regs) = call_regs(self.conv);
                        out.push(StmtKind::Call {
                            ret: Some(Loc::Reg(RAX)),
                            ret2: None,
                            callee: Callee::Ptr(Expr::reg(reg)),
                            args: Vec::new(),
                            clobbers,
                            arg_regs,
                            tail: true,
                            hints: Default::default(),
                        });
                    } else if self.bits == 64
                        && let Callee::Ptr(Expr::Loc(Loc::Reg(RAX))) = follow_thunks(self.ctx, tgt, self.bits)
                    {
                        // A jump to Control Flow Guard's dispatch: the tail
                        // call through rax (change 958).
                        let (clobbers, arg_regs) = call_regs(self.conv);
                        out.push(StmtKind::Call {
                            ret: Some(Loc::Reg(RAX)),
                            ret2: None,
                            callee: Callee::Ptr(Expr::reg(RAX)),
                            args: Vec::new(),
                            clobbers,
                            arg_regs,
                            tail: true,
                            hints: Default::default(),
                        });
                    } else {
                        out.push(StmtKind::Jump(tgt));
                    }
                } else if let Some(t) = self.ctx_table(ins) {
                    let target = self.jump_target(ins);
                    out.push(StmtKind::IndirectJump(target, t));
                } else {
                    // A jump through a pointer: a tail call.
                    let callee = self.callee(ins);
                    let (clobbers, arg_regs) = call_regs(self.conv);
                    out.push(StmtKind::Call {
                        ret: Some(Loc::Reg(RAX)),
                        ret2: None,
                        callee,
                        args: Vec::new(),
                        clobbers,
                        arg_regs,
                        tail: true,
                        hints: Default::default(),
                    });
                }
            }
            M::Ret => {
                // The value returned is decided later.
                out.push(StmtKind::Return(None));
            }
            M::Retf if self.bits == 16 => {
                out.push(StmtKind::Return(None));
            }
            M::Int if self.bits == 16 => {
                let vec = ins.immediate8();
                out.push(StmtKind::Call {
                    ret: Some(Loc::Reg(RAX)),
                    ret2: None,
                    callee: Callee::Named(format!("int_{vec:02x}h")),
                    args: vec![Expr::Loc(Loc::Reg(RAX)), Expr::Loc(Loc::Reg(RDX))],
                    clobbers: vec![Loc::Reg(RAX)],
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: CallHints::default(),
                });
            }
            // ecx (rcx) counted down, or tested: `loop`, `loope`, `loopne`,
            // `jecxz`.
            M::Loop | M::Loope | M::Loopne | M::Jecxz | M::Jrcxz
                if !crate::switches::on("KIRE_LOOP_ASM") =>
            {
                let w = if m == M::Jrcxz || (self.bits == 64 && m != M::Jecxz) {
                    8
                } else {
                    4
                };
                let c = Expr::reg(RCX);
                let c = if w == 8 || self.bits == 32 {
                    c
                } else {
                    Expr::trunc(c, 4)
                };
                let cond = if m == M::Jecxz || m == M::Jrcxz {
                    Expr::cmp(CmpOp::Eq, c, Expr::c(0, w), w)
                } else {
                    let dec = Expr::bin(BinOp::Sub, c, Expr::c(1, w), w);
                    // (In 64-bit code with a 32-bit count the upper half is
                    // cleared, as for any write of ecx.)
                    let dec = if w == 4 && self.bits == 64 {
                        Expr::zext(dec, 4, 8)
                    } else {
                        dec
                    };
                    out.push(StmtKind::Assign(Loc::Reg(RCX), dec));
                    let c = Expr::reg(RCX);
                    let c = if w == 8 || self.bits == 32 {
                        c
                    } else {
                        Expr::trunc(c, 4)
                    };
                    let nz = Expr::cmp(CmpOp::Ne, c, Expr::c(0, w), w);
                    match m {
                        M::Loope => Expr::LAnd(Box::new(nz), Box::new(Self::cond(ins))),
                        M::Loopne => Expr::LAnd(Box::new(nz), Box::new(Self::cond(ins))),
                        _ => nz,
                    }
                };
                out.push(StmtKind::Branch(
                    cond,
                    ins.near_branch_target(),
                    ins.next_ip(),
                ));
            }
            _ if ins.flow_control() == FlowControl::ConditionalBranch
                && m != M::Jrcxz
                && m != M::Jecxz
                && m != M::Jcxz
                && m != M::Loop
                && m != M::Loope
                && m != M::Loopne =>
            {
                out.push(StmtKind::Branch(
                    Self::cond(ins),
                    ins.near_branch_target(),
                    ins.next_ip(),
                ));
            }
            M::Cmovo
            | M::Cmovno
            | M::Cmovb
            | M::Cmovae
            | M::Cmove
            | M::Cmovne
            | M::Cmovbe
            | M::Cmova
            | M::Cmovs
            | M::Cmovns
            | M::Cmovp
            | M::Cmovnp
            | M::Cmovl
            | M::Cmovge
            | M::Cmovle
            | M::Cmovg => {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                let v = Expr::Select(Box::new(Self::cond(ins)), Box::new(b), Box::new(a));
                self.write(ins, 0, v, &mut out);
            }
            M::Seto
            | M::Setno
            | M::Setb
            | M::Setae
            | M::Sete
            | M::Setne
            | M::Setbe
            | M::Seta
            | M::Sets
            | M::Setns
            | M::Setp
            | M::Setnp
            | M::Setl
            | M::Setge
            | M::Setle
            | M::Setg => {
                let v = Expr::zext(Self::cond(ins), 1, 1);
                self.write(ins, 0, v, &mut out);
            }
            M::Bswap => {
                let a = self.read(ins, 0, w0);
                let f = if w0 == 8 {
                    "__builtin_bswap64"
                } else {
                    "__builtin_bswap32"
                };
                self.write(
                    ins,
                    0,
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![a]),
                    &mut out,
                );
            }
            M::Popcnt | M::Lzcnt | M::Tzcnt | M::Bsf | M::Bsr => {
                let w1 = self.op_width(ins, 1);
                let a = self.read(ins, 1, w1);
                let f = match (m, w1) {
                    (M::Popcnt, 8) => "__builtin_popcountll",
                    (M::Popcnt, _) => "__builtin_popcount",
                    (M::Lzcnt | M::Bsr, 8) => "__builtin_clzll",
                    (M::Lzcnt, _) => "__builtin_clz",
                    (M::Bsr, _) => "__bsr",
                    (_, 8) => "__builtin_ctzll",
                    _ => "__builtin_ctz",
                };
                let f = if m == M::Bsr { "__bsr" } else { f };
                let call = Expr::Call(Box::new(Callee::Named(f.into())), vec![a.clone()]);
                if matches!(m, M::Bsf | M::Bsr) {
                    // (The zero flag: whether the source is 0. Then the
                    // destination is left as it was: for the emulator; the
                    // decompiled code says the call, compilers test the
                    // source first.)
                    out.push(Self::flags(FlagOp::Logic, a.clone(), a.clone(), w1));
                    let v = if self.exact_carry {
                        let w0 = self.op_width(ins, 0);
                        let old = self.read(ins, 0, w0);
                        Expr::Select(
                            Box::new(Expr::Cmp(CmpOp::Eq, Box::new(a), Box::new(Expr::c(0, w1)), w1)),
                            Box::new(old),
                            Box::new(Expr::trunc(call, w0)),
                        )
                    } else {
                        call
                    };
                    self.write(ins, 0, v, &mut out);
                } else {
                    self.write(ins, 0, call, &mut out);
                    out.push(StmtKind::Assign(
                        Loc::Flags,
                        Expr::Unknown(format!("flags of {}", self.text(ins))),
                    ));
                }
            }
            // Scalar floating point.
            // movlpd/movlps: the low 8 bytes, to or from memory.
            // movlpd/movlps to a register: its high 8 bytes kept, the low
            // ones loaded (not a `double` alone, whose high half reads as
            // zero once it is spilled as 16 bytes: gcc SQLite's
            // `pagerOpenWal`, `movdqu xmm0, [rbx+0x40]; movlpd xmm0, [rbx];
            // movaps [rsp], xmm0`), where the code put that half there a
            // few instructions before (`merging_low_loads`). Change 728,
            // `KIRE_VECTOR_ARG_HALVES_OFF`.
            M::Movlpd | M::Movlps if self.low_merges.contains(&ins.ip()) =>
            {
                let lo = Expr::Call(
                    Box::new(Callee::Named("__vec_i64".into())),
                    vec![Expr::Load(Box::new(self.addr(ins)), 8, false)],
                );
                let v = Expr::Call(
                    Box::new(Callee::Named("_mm_shuffle_ps".into())),
                    vec![lo, self.read(ins, 0, 16), Expr::Const(0xe4, 4)],
                );
                self.write(ins, 0, v, &mut out).then_some(())?;
            }
            // AVX's, of two registers: the low part of the second, the rest
            // of the first (`vmovss xmm1, xmm0, xmm1`, Microsoft's `expf`).
            // Change 1060, `KIRE_AVX_LOW_AS_ASM`.
            M::Vmovss | M::Vmovsd
                if ins.op_count() == 3
                    && (0..3).all(|k| ins.op_kind(k) == OpKind::Register && ins.op_register(k).is_xmm())
                    && !crate::switches::on("KIRE_AVX_LOW_AS_ASM") =>
            {
                let f = if m == M::Vmovss { "_mm_move_ss" } else { "_mm_move_sd" };
                let v = Expr::Call(
                    Box::new(Callee::Named(f.into())),
                    vec![self.read(ins, 1, 16), self.read(ins, 2, 16)],
                );
                self.write(ins, 0, v, &mut out).then_some(())?;
            }
            // (The low part of a register put into another whose rest the
            // code goes on to use: `merging_moves`.)
            M::Movss | M::Movsd if self.low_moves.contains(&ins.ip()) => {
                let f = if m == M::Movss { "_mm_move_ss" } else { "_mm_move_sd" };
                let v = Expr::Call(
                    Box::new(Callee::Named(f.into())),
                    vec![self.read(ins, 0, 16), self.read(ins, 1, 16)],
                );
                self.write(ins, 0, v, &mut out).then_some(())?;
            }
            M::Movss | M::Movsd | M::Movlpd | M::Movlps
                if matches!(ins.op_kind(0), OpKind::Register | OpKind::Memory)
                    && matches!(ins.op_kind(1), OpKind::Register | OpKind::Memory) =>
            {
                let w = if m == M::Movss { 4 } else { 8 };
                let v = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                match ins.op_kind(0) {
                    OpKind::Memory => out.push(StmtKind::Store(self.addr(ins), v, w)),
                    _ => self.write(ins, 0, v, &mut out).then_some(())?,
                }
            }
            // movhps/movhpd: the high 8 bytes, to or from memory (inline
            // assembly before, whose operands didn't assemble: "operand
            // size mismatch for `movhps'", gcc SQLite's
            // `wherePathSolver`). Change 625, `KIRE_MOVHPS_AS_ASM`.
            M::Movhps | M::Movhpd
                if !crate::switches::on("KIRE_MOVHPS_AS_ASM")
                    && ((ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Memory)
                        || (ins.op_kind(0) == OpKind::Memory && ins.op_kind(1) == OpKind::Register)) =>
            {
                if ins.op_kind(0) == OpKind::Register {
                    // (As `movlhps` of the 8 bytes in a vector's low half:
                    // the intrinsic the variables are typed by.)
                    let lo = Expr::Call(
                        Box::new(Callee::Named("__vec_i64".into())),
                        vec![Expr::Load(Box::new(self.addr(ins)), 8, false)],
                    );
                    let v = Expr::Call(Box::new(Callee::Named("_mm_movelh_ps".into())), vec![self.read(ins, 0, 16), lo]);
                    self.write(ins, 0, v, &mut out).then_some(())?;
                } else {
                    let v = Expr::Call(Box::new(Callee::Named("__hi_u64".into())), vec![self.read(ins, 1, 16)]);
                    out.push(StmtKind::Store(self.addr(ins), v, 8));
                }
            }
            M::Movaps
            | M::Movapd
            | M::Movups
            | M::Movupd
            | M::Movdqa
            | M::Movdqu
            | M::Movntdq
            | M::Movntps
            | M::Movntpd
            | M::Movntdqa
            | M::Vmovaps
            | M::Vmovapd
            | M::Vmovups
            | M::Vmovupd
            | M::Vmovdqa
            | M::Vmovdqu
            | M::Vmovntdq
            | M::Vmovntps
            | M::Vmovntpd
            | M::Vmovntdqa
                if matches!(self.op_width(ins, 0).max(self.op_width(ins, 1)), 16 | 32) =>
            {
                // 16 or 32 bytes at a time: copying or clearing memory (`xmm` / `ymm`).
                let w = self.op_width(ins, 0).max(self.op_width(ins, 1));
                let v = match ins.op_kind(1) {
                    OpKind::Memory => Expr::load(self.addr(ins), w),
                    _ => self.read(ins, 1, w),
                };
                match ins.op_kind(0) {
                    OpKind::Memory => out.push(StmtKind::Store(self.addr(ins), v, w)),
                    _ => {
                        self.write(ins, 0, v, &mut out);
                    }
                }
            }
            M::Vpxor | M::Vxorps | M::Vxorpd
                if ins.op_count() == 3
                    && ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_kind(2) == OpKind::Register
                    && ins.op_register(1) == ins.op_register(2)
                    && ins.op_register(0).is_ymm() =>
            {
                let v = Expr::Call(Box::new(Callee::Named("_mm256_setzero_si256".into())), vec![]);
                self.write(ins, 0, v, &mut out);
            }
            M::Pxor | M::Xorps | M::Xorpd
                if ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1) =>
            {
                self.write(ins, 0, Expr::FConst(0.0, 8), &mut out);
            }
            // A register compared equal with itself: all ones (`pcmpeqd
            // xmm0, xmm0`, how compilers make -1 in every lane), whatever
            // it held.
            M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd | M::Pcmpeqq
                if ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1) =>
            {
                let ones = Expr::Call(Box::new(Callee::Named("__vec_ones".into())), Vec::new());
                self.write(ins, 0, ones, &mut out);
            }
            // (AVX's three-operand form whose result is its second source,
            // `vsubsd xmm0, xmm1, xmm0`, which `vex_as_legacy` can't put in
            // SSE's order: the low lane straight from both sources.
            // Change 490, `KIRE_VEX_AS_ASM`.)
            M::Vaddss | M::Vaddsd | M::Vsubss | M::Vsubsd | M::Vmulss | M::Vmulsd | M::Vdivss | M::Vdivsd
                if ins.op_count() == 3
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register().is_xmm()
                    && !crate::switches::on("KIRE_VEX_AS_ASM") =>
            {
                let w = if matches!(m, M::Vaddss | M::Vsubss | M::Vmulss | M::Vdivss) { 4 } else { 8 };
                let a = Expr::Bits(Box::new(self.read(ins, 1, w)), w, true);
                let b = match ins.op_kind(2) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 2, w)), w, true),
                };
                let op = match m {
                    M::Vaddss | M::Vaddsd => BinOp::FAdd,
                    M::Vsubss | M::Vsubsd => BinOp::FSub,
                    M::Vmulss | M::Vmulsd => BinOp::FMul,
                    _ => BinOp::FDiv,
                };
                self.write(ins, 0, Expr::bin(op, a, b, w), &mut out);
            }
            M::Addss
            | M::Addsd
            | M::Subss
            | M::Subsd
            | M::Mulss
            | M::Mulsd
            | M::Divss
            | M::Divsd => {
                let w = if matches!(m, M::Addss | M::Subss | M::Mulss | M::Divss) {
                    4
                } else {
                    8
                };
                let a = Expr::Bits(Box::new(self.read(ins, 0, w)), w, true);
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                let op = match m {
                    M::Addss | M::Addsd => BinOp::FAdd,
                    M::Subss | M::Subsd => BinOp::FSub,
                    M::Mulss | M::Mulsd => BinOp::FMul,
                    _ => BinOp::FDiv,
                };
                self.write(ins, 0, Expr::bin(op, a, b, w), &mut out);
            }
            // `maxsd a, b`: a > b ? a : b (b when either is a NaN), and min.
            // A scalar float compare by predicate (`cmpltsd xmm1, xmm0`,
            // and `vcmpltsd` as it): all ones in the low lane where true,
            // zeros where not (MSVC's branchless choices). Change 491,
            // `KIRE_CMPSD_AS_ASM`.
            M::Cmpsd | M::Cmpss | M::Vcmpsd | M::Vcmpss
                if (ins.op_count() == 3 && matches!(m, M::Cmpsd | M::Cmpss)
                    || ins.op_count() == 4
                        && matches!(m, M::Vcmpsd | M::Vcmpss)
                        && !crate::switches::on("KIRE_AVX_LOW_AS_ASM"))
                    && ins.op_kind(0) == OpKind::Register
                    && ins.op_register(0).is_xmm()
                    && ins.immediate(ins.op_count() - 1) < 32
                    && !crate::switches::on("KIRE_CMPSD_AS_ASM") =>
            {
                let w = if matches!(m, M::Cmpss | M::Vcmpss) { 4 } else { 8 };
                // (AVX's two operands come after the result.)
                let k = ins.op_count() - 3;
                let a = Expr::Bits(Box::new(self.read(ins, k, w)), w, true);
                let b = match ins.op_kind(k + 1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, k + 1, w)), w, true),
                };
                // (The outcomes each predicate holds: 1 less, 2 equal, 4
                // greater, 8 unordered; 16-31 as 0-15.)
                const SETS: [u8; 16] = [2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15];
                let c = Self::fcmp_cond(&a, &b, SETS[(ins.immediate(k + 2) & 15) as usize]);
                let ones = if w == 4 { 0xffff_ffff } else { u64::MAX };
                let v = Expr::Select(Box::new(c), Box::new(Expr::c(ones, w)), Box::new(Expr::c(0, w)));
                self.write(ins, 0, v, &mut out);
            }
            M::Maxss | M::Maxsd | M::Minss | M::Minsd => {
                let w = if matches!(m, M::Maxss | M::Minss) {
                    4
                } else {
                    8
                };
                let a = Expr::Bits(Box::new(self.read(ins, 0, w)), w, true);
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                let op = if matches!(m, M::Maxss | M::Maxsd) {
                    CmpOp::FGt
                } else {
                    CmpOp::FLt
                };
                let c = Expr::Cmp(op, Box::new(a.clone()), Box::new(b.clone()), w);
                self.write(
                    ins,
                    0,
                    Expr::Select(Box::new(c), Box::new(a), Box::new(b)),
                    &mut out,
                );
            }
            // SSE4.1's rounding of the low lane (`roundsd xmm0, xmm1, 9`):
            // by the mode it names (0 to nearest even, 1 down, 2 up, 3
            // toward zero; 4 set: MXCSR's), the preamble's plain C
            // `__rnd_mode`/`__rnd_sse`. Change 489, `KIRE_ROUNDING_AS_ASM`.
            M::Roundsd | M::Roundss | M::Vroundsd | M::Vroundss
                if !crate::switches::on("KIRE_ROUNDING_AS_ASM")
                    && (ins.op_count() == 3 || ins.op_count() == 4) =>
            {
                let w = if matches!(m, M::Roundss | M::Vroundss) { 4 } else { 8 };
                let n = ins.op_count();
                let imm = ins.immediate(n - 1) as u8;
                let src = n - 2;
                let b = match ins.op_kind(src) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, src, w)), w, true),
                };
                let f = if w == 4 { "f" } else { "" };
                let v = if imm & 4 != 0 {
                    Expr::Call(Box::new(Callee::Named(format!("__rnd_sse{f}"))), vec![b])
                } else {
                    Expr::Call(
                        Box::new(Callee::Named(format!("__rnd_mode{f}"))),
                        vec![b, Expr::c((imm & 3) as u64, 4)],
                    )
                };
                self.write(ins, 0, v, &mut out);
            }
            // FMA, scalar (`vfmadd231sd xmm0, xmm1, xmm2`: xmm0 = xmm1 *
            // xmm2 + xmm0, rounded once): the preamble's plain C
            // `__fused_madd` (`__fused_maddf`), exact as the instruction.
            // 132: dst * src3 + src2; 213: src2 * dst + src3; 231: src2 *
            // src3 + dst; msub: - c; nmadd: -(a * b) + c; nmsub: -(a * b)
            // - c. Change 490, `KIRE_VEX_AS_ASM`.
            M::Vfmadd132sd | M::Vfmadd213sd | M::Vfmadd231sd | M::Vfmsub132sd | M::Vfmsub213sd | M::Vfmsub231sd
            | M::Vfnmadd132sd | M::Vfnmadd213sd | M::Vfnmadd231sd | M::Vfnmsub132sd | M::Vfnmsub213sd
            | M::Vfnmsub231sd | M::Vfmadd132ss | M::Vfmadd213ss | M::Vfmadd231ss | M::Vfmsub132ss
            | M::Vfmsub213ss | M::Vfmsub231ss | M::Vfnmadd132ss | M::Vfnmadd213ss | M::Vfnmadd231ss
            | M::Vfnmsub132ss | M::Vfnmsub213ss | M::Vfnmsub231ss
                if ins.op_count() == 3
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register().is_xmm()
                    && !crate::switches::on("KIRE_VEX_AS_ASM") =>
            {
                let name = format!("{m:?}");
                let w = if name.ends_with("ss") { 4 } else { 8 };
                let op = |k: u32| -> Expr {
                    match ins.op_kind(k) {
                        OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                        _ => Expr::Bits(Box::new(self.read(ins, k, w)), w, true),
                    }
                };
                let (d, s2, s3) = (op(0), op(1), op(2));
                let (a, b, c) = if name.contains("132") {
                    (d, s3, s2)
                } else if name.contains("213") {
                    (s2, d, s3)
                } else {
                    (s2, s3, d)
                };
                let neg = |x: Expr| Expr::Neg(Box::new(x), w);
                let (a, c) = match (name.starts_with("Vfn"), name.contains("sub")) {
                    (false, false) => (a, c),
                    (false, true) => (a, neg(c)),
                    (true, false) => (neg(a), c),
                    (true, true) => (neg(a), neg(c)),
                };
                let f = if w == 4 { "__fused_maddf" } else { "__fused_madd" };
                self.write(ins, 0, Expr::Call(Box::new(Callee::Named(f.into())), vec![a, b, c]), &mut out);
            }
            // The quick estimates, by helpers that give the instruction's own
            // numbers (Dear ImGui's `ImRsqrt`). Change 1050, `KIRE_RSQRTSS_ASM`.
            M::Rsqrtss | M::Rcpss if !crate::switches::on("KIRE_RSQRTSS_ASM") => {
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), 4, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, 4)), 4, true),
                };
                let f = if m == M::Rsqrtss { "__rsqrtss" } else { "__rcpss" };
                self.write(ins, 0, Expr::Call(Box::new(Callee::Named(f.into())), vec![b]), &mut out);
            }
            M::Sqrtss | M::Sqrtsd => {
                let w = if m == M::Sqrtss { 4 } else { 8 };
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                let f = if w == 4 { "sqrtf" } else { "sqrt" };
                self.write(
                    ins,
                    0,
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![b]),
                    &mut out,
                );
            }
            M::Cvtsi2sd | M::Cvtsi2ss => {
                let to = if m == M::Cvtsi2sd { 8 } else { 4 };
                let w1 = self.op_width(ins, 1);
                let v = Expr::IntToFloat(Box::new(self.read(ins, 1, w1)), w1, to);
                self.write(ins, 0, v, &mut out);
            }
            M::Cvttsd2si | M::Cvttss2si | M::Cvtsd2si | M::Cvtss2si => {
                let from = if matches!(m, M::Cvttsd2si | M::Cvtsd2si) {
                    8
                } else {
                    4
                };
                let a = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), from, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, from)), from, true),
                };
                self.write(ins, 0, Expr::FloatToInt(Box::new(a), from, w0), &mut out);
            }
            M::Cvtss2sd | M::Cvtsd2ss => {
                let (from, to) = if m == M::Cvtss2sd { (4, 8) } else { (8, 4) };
                let a = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), from, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, from)), from, true),
                };
                self.write(ins, 0, Expr::FloatToFloat(Box::new(a), from, to), &mut out);
            }
            M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd => {
                let w = if matches!(m, M::Ucomiss | M::Comiss) {
                    4
                } else {
                    8
                };
                let a = Expr::Bits(Box::new(self.read(ins, 0, w)), w, true);
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::Load(Box::new(self.addr(ins)), w, true),
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                self.sse_cmp = Some((a.clone(), b.clone(), ins.next_ip()));
                out.push(Self::flags(FlagOp::FCmp, a, b, w));
            }
            M::Movd | M::Movq if ins.op_count() == 2 => {
                let w = if m == M::Movd { 4 } else { 8 };
                let v = match ins.op_kind(1) {
                    OpKind::Memory => Expr::load(self.addr(ins), w),
                    OpKind::Register if ins.op_register(1).is_xmm() => {
                        Expr::Bits(Box::new(self.read(ins, 1, w)), w, false)
                    }
                    _ => Expr::Bits(Box::new(self.read(ins, 1, w)), w, true),
                };
                match ins.op_kind(0) {
                    OpKind::Memory => out.push(StmtKind::Store(self.addr(ins), v, w)),
                    _ => {
                        self.write(ins, 0, v, &mut out);
                    }
                }
            }
            // A packed float compare (`cmpltps xmm0, xmm1`, cmpps with
            // predicate 1): `_mm_cmplt_ps(xmm0, xmm1)`, all ones where true.
            M::Cmpps | M::Cmppd | M::Vcmpps | M::Vcmppd
                if ins.op_register(0).is_xmm()
                    && ins.immediate(ins.op_count() - 1) < 8
                    && !crate::switches::on("KIRE_X86_VEC_GPR_OFF") =>
            {
                let pred = ["eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"][ins.immediate(ins.op_count() - 1) as usize];
                let ty = if matches!(m, M::Cmpps | M::Vcmpps) { "ps" } else { "pd" };
                let n = ins.op_count();
                let (first, second) = if n == 4 { (1, 2) } else { (0, 1) };
                let a = self.read(ins, first, 16);
                let b = match ins.op_kind(second) {
                    OpKind::Memory => Expr::load(self.addr(ins), 16),
                    _ => self.read(ins, second, 16),
                };
                let v = Expr::Call(Box::new(Callee::Named(format!("_mm_cmp{pred}_{ty}"))), vec![a, b]);
                self.write(ins, 0, v, &mut out);
            }
            // `ptest a, b`: the zero flag whether `a & b` is all zeros, the
            // carry whether `~a & b` is (`_mm_testz_si128`, `_mm_testc_si128`).
            M::Ptest | M::Vptest
                if ins.op_count() == 2
                    && ins.op_register(0).is_xmm()
                    && !crate::switches::on("KIRE_X86_VEC_GPR_OFF") =>
            {
                let a = self.read(ins, 0, 16);
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::load(self.addr(ins), 16),
                    _ => self.read(ins, 1, 16),
                };
                let call = |n: &str| Expr::Call(Box::new(Callee::Named(n.into())), vec![a.clone(), b.clone()]);
                let v = Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::Shl, call("_mm_testz_si128"), Expr::c(1, 8), 8),
                    call("_mm_testc_si128"),
                    8,
                );
                out.push(Self::flags(FlagOp::Fixed, v, Expr::c(0, 8), 8));
            }
            // `ptest a, b` / `vptest a, b`: ZF = ((a & b) == 0).
            M::Ptest | M::Vptest
                if ins.op_count() == 2
                    && ins.op_kind(0) == OpKind::Register
                    && (ins.op_register(0).is_xmm() || ins.op_register(0).is_ymm()) =>
            {
                let ymm = ins.op_register(0).is_ymm();
                let w = if ymm { 32 } else { 16 };
                let a = self.read(ins, 0, w);
                let b = match ins.op_kind(1) {
                    OpKind::Memory => Expr::load(self.addr(ins), w),
                    _ => self.read(ins, 1, w),
                };
                let name = if ymm {
                    "_mm256_testz_si256"
                } else {
                    "_mm_testz_si128"
                };
                let v = Expr::Call(Box::new(Callee::Named(name.into())), vec![a, b]);
                // ZF is 1 iff testz == 1, so `je` tests `testz == 1` and `jne` tests `testz != 1`.
                out.push(Self::flags(FlagOp::Sub, v, Expr::c(1, 4), 4));
            }
            // A mask of a vector's lanes' top bits in a general register:
            // `pmovmskb eax, xmm0` as `_mm_movemask_epi8(xmm0)` (or `_mm256_*` for `ymm`).
            M::Pmovmskb | M::Vpmovmskb | M::Movmskps | M::Vmovmskps | M::Movmskpd | M::Vmovmskpd
                if ins.op_count() == 2
                    && ins.op_kind(1) == OpKind::Register
                    && (ins.op_register(1).is_xmm() || ins.op_register(1).is_ymm())
                    && !crate::switches::on("KIRE_X86_VEC_GPR_OFF") =>
            {
                let ymm = ins.op_register(1).is_ymm();
                let name = match (m, ymm) {
                    (M::Pmovmskb | M::Vpmovmskb, false) => "_mm_movemask_epi8",
                    (M::Pmovmskb | M::Vpmovmskb, true) => "_mm256_movemask_epi8",
                    (M::Movmskps | M::Vmovmskps, false) => "_mm_movemask_ps",
                    (M::Movmskps | M::Vmovmskps, true) => "_mm256_movemask_ps",
                    (_, false) => "_mm_movemask_pd",
                    (_, true) => "_mm256_movemask_pd",
                };
                let x = self.read(ins, 1, if ymm { 32 } else { 16 });
                let v = Expr::Call(Box::new(Callee::Named(name.into())), vec![x]);
                self.write(ins, 0, v, &mut out);
            }
            // A lane to a general register or memory (`pextrw eax, xmm0,
            // 3`: `_mm_extract_epi16(xmm0, 3)`, zero-extended).
            // (`extractps eax, xmm0, 3`: the float's bits, as `pextrd`'s;
            // change 500.)
            M::Pextrb
            | M::Pextrw
            | M::Pextrd
            | M::Pextrq
            | M::Vpextrb
            | M::Vpextrw
            | M::Vpextrd
            | M::Vpextrq
            | M::Extractps
            | M::Vextractps
                if ins.op_count() == 3
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(1).is_xmm()
                    && !crate::switches::on("KIRE_X86_VEC_GPR_OFF") =>
            {
                let bits = match m {
                    M::Pextrb | M::Vpextrb => 8,
                    M::Pextrw | M::Vpextrw => 16,
                    M::Pextrd | M::Vpextrd | M::Extractps | M::Vextractps => 32,
                    _ => 64,
                };
                let x = self.read(ins, 1, 16);
                let v = Expr::Call(
                    Box::new(Callee::Named(format!("_mm_extract_epi{bits}"))),
                    vec![x, Expr::Const(ins.immediate(2), 4)],
                );
                match ins.op_kind(0) {
                    OpKind::Memory => {
                        let w = (bits / 8) as u8;
                        out.push(StmtKind::Store(self.addr(ins), Expr::Trunc(Box::new(v), w), w))
                    }
                    _ => {
                        self.write(ins, 0, v, &mut out);
                    }
                }
            }
            // A number into a lane (`pinsrd xmm0, eax, 3`, AVX's `vpinsrd
            // xmm0, xmm1, eax, 3`: `_mm_insert_epi32(x, eax, 3)`).
            M::Pinsrb | M::Pinsrw | M::Pinsrd | M::Pinsrq | M::Vpinsrb | M::Vpinsrw | M::Vpinsrd | M::Vpinsrq
                if matches!(ins.op_count(), 3 | 4)
                    && ins.op_register(0).is_xmm()
                    && !crate::switches::on("KIRE_X86_VEC_GPR_OFF") =>
            {
                let bits = match m {
                    M::Pinsrb | M::Vpinsrb => 8,
                    M::Pinsrw | M::Vpinsrw => 16,
                    M::Pinsrd | M::Vpinsrd => 32,
                    _ => 64,
                };
                let n = ins.op_count();
                let (base, src) = if n == 4 { (1, 2) } else { (0, 1) };
                let x = self.read(ins, base, 16);
                let val = match ins.op_kind(src) {
                    OpKind::Memory => Expr::load(self.addr(ins), (bits / 8) as u8),
                    _ => self.read(ins, src, self.op_width(ins, src)),
                };
                let v = Expr::Call(
                    Box::new(Callee::Named(format!("_mm_insert_epi{bits}"))),
                    vec![x, val, Expr::Const(ins.immediate(n - 1), 4)],
                );
                self.write(ins, 0, v, &mut out);
            }
            // String instructions with rep: memset / memcpy style.
            M::Stosb
            | M::Stosw
            | M::Stosd
            | M::Stosq
            | M::Movsb
            | M::Movsw
            | M::Movsd
            | M::Movsq
                if ins.has_rep_prefix() =>
            {
                let size = match m {
                    M::Stosb | M::Movsb => 1,
                    M::Stosw | M::Movsw => 2,
                    M::Stosd | M::Movsd => 4,
                    _ => 8,
                };
                let count = Expr::reg(RCX);
                let stos = matches!(m, M::Stosb | M::Stosw | M::Stosd | M::Stosq);
                let (name, args) = if stos {
                    (
                        format!("__stos{size}"),
                        vec![Expr::reg(RDI), self.read_reg(acc(size, 0)), count],
                    )
                } else {
                    (
                        format!("__movs{size}"),
                        vec![Expr::reg(RDI), Expr::reg(RSI), count],
                    )
                };
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named(name),
                    args,
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
                // What it leaves (the direction flag clear): rdi (and rsi
                // for a copy) past what it did, rcx 0; rsi untouched by a
                // fill (code after it may still read it).
                let w = self.full();
                let past = |r: u8| {
                    Expr::bin(
                        BinOp::Add,
                        Expr::reg(r),
                        Expr::bin(BinOp::Mul, Expr::reg(RCX), Expr::c(size as u64, w), w),
                        w,
                    )
                };
                out.push(StmtKind::Assign(Loc::Reg(RDI), past(RDI)));
                if !stos {
                    out.push(StmtKind::Assign(Loc::Reg(RSI), past(RSI)));
                }
                out.push(StmtKind::Assign(Loc::Reg(RCX), Expr::c(0, w)));
            }
            // `repne scasb` (a byte looked for: `xor al, al; repne scasb`,
            // strlen's old idiom) and `repe scasb`: how many bytes it
            // compared, rdi and rcx moved on that far, the flags of the
            // last comparison.
            M::Scasb | M::Scasw | M::Scasd | M::Scasq
                if (ins.has_repne_prefix() || ins.has_repe_prefix())
                    && (m == M::Scasb || self.exact_carry)
                    && !crate::switches::on("KIRE_SCAS_ASM") =>
            {
                let size: u64 = match m {
                    M::Scasb => 1,
                    M::Scasw => 2,
                    M::Scasd => 4,
                    _ => 8,
                };
                let w = self.full();
                let name = if ins.has_repne_prefix() {
                    format!("__repne_scas{size}")
                } else {
                    format!("__repe_scas{size}")
                };
                let ax = self.read_reg(acc(size as u8, 0));
                out.push(StmtKind::Assign(
                    Loc::Temp(0),
                    Expr::Call(
                        Box::new(Callee::Named(name)),
                        vec![Expr::reg(RDI), ax.clone(), Expr::reg(RCX)],
                    ),
                ));
                let n = Expr::Loc(Loc::Temp(0));
                let bytes = Expr::bin(BinOp::Mul, n.clone(), Expr::c(size, w), w);
                let last = Expr::load(
                    Expr::bin(
                        BinOp::Sub,
                        Expr::bin(BinOp::Add, Expr::reg(RDI), bytes.clone(), w),
                        Expr::c(size, w),
                        w,
                    ),
                    size as u8,
                );
                out.push(Self::flags(FlagOp::Sub, ax, last, size as u8));
                out.push(StmtKind::Assign(
                    Loc::Reg(RDI),
                    Expr::bin(BinOp::Add, Expr::reg(RDI), bytes, w),
                ));
                out.push(StmtKind::Assign(
                    Loc::Reg(RCX),
                    Expr::bin(BinOp::Sub, Expr::reg(RCX), n, w),
                ));
            }
            M::Scasb | M::Scasw | M::Scasd | M::Scasq
                if !ins.has_repne_prefix() && !ins.has_repe_prefix() && self.exact_carry =>
            {
                let size: u64 = match m {
                    M::Scasb => 1,
                    M::Scasw => 2,
                    M::Scasd => 4,
                    _ => 8,
                };
                let w = self.full();
                let ax = self.read_reg(acc(size as u8, 0));
                let mem = Expr::load(Expr::reg(RDI), size as u8);
                out.push(Self::flags(FlagOp::Sub, ax, mem, size as u8));
                out.push(StmtKind::Assign(
                    Loc::Reg(RDI),
                    Expr::bin(BinOp::Add, Expr::reg(RDI), Expr::c(size, w), w),
                ));
            }
            // `repe cmps` for the emulator: as the processor does it, how
            // many it compared (the first that differ the last), rsi, rdi
            // and rcx moved on that far, the flags of that comparison.
            M::Cmpsb | M::Cmpsw | M::Cmpsd | M::Cmpsq if ins.has_repe_prefix() && self.exact_carry => {
                let size: u64 = match m {
                    M::Cmpsb => 1,
                    M::Cmpsw => 2,
                    M::Cmpsd => 4,
                    _ => 8,
                };
                let w = self.full();
                out.push(StmtKind::Assign(
                    Loc::Temp(0),
                    Expr::Call(
                        Box::new(Callee::Named(format!("__repe_cmps{size}"))),
                        vec![Expr::reg(RSI), Expr::reg(RDI), Expr::reg(RCX)],
                    ),
                ));
                let n = Expr::Loc(Loc::Temp(0));
                let bytes = Expr::bin(BinOp::Mul, n.clone(), Expr::c(size, w), w);
                let last = |r: u8| {
                    Expr::load(
                        Expr::bin(
                            BinOp::Sub,
                            Expr::bin(BinOp::Add, Expr::reg(r), bytes.clone(), w),
                            Expr::c(size, w),
                            w,
                        ),
                        size as u8,
                    )
                };
                out.push(Self::flags(FlagOp::Sub, last(RSI), last(RDI), size as u8));
                for r in [RSI, RDI] {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::bin(BinOp::Add, Expr::reg(r), bytes.clone(), w),
                    ));
                }
                out.push(StmtKind::Assign(Loc::Reg(RCX), Expr::bin(BinOp::Sub, Expr::reg(RCX), n, w)));
            }
            // `repe cmpsb`: memcmp, what MSVC inlines for a comparison of
            // a known length (`mov ecx, 16; repe cmpsb; jne`). The flags
            // say how the first bytes that differ compare, as the sign of
            // memcmp's result: compared as numbers (FCmp's conditions:
            // below is less than).
            M::Cmpsb | M::Cmpsw | M::Cmpsd
                if ins.has_repe_prefix() && !crate::switches::on("KIRE_REPE_CMPS_ASM") =>
            {
                let size = match m {
                    M::Cmpsb => 1,
                    M::Cmpsw => 2,
                    _ => 4,
                };
                let w = self.full();
                let n = if size == 1 {
                    Expr::reg(RCX)
                } else {
                    Expr::bin(BinOp::Mul, Expr::reg(RCX), Expr::c(size, w), w)
                };
                // (The call in the flags themselves: nothing else holds
                // its result.)
                let call = Expr::Call(
                    Box::new(Callee::Named("memcmp".into())),
                    vec![Expr::reg(RSI), Expr::reg(RDI), n],
                );
                out.push(Self::flags(FlagOp::FCmp, call, Expr::c(0, 4), 4));
                // (Where it stopped isn't known: rcx, rsi, rdi.)
                for r in [RCX, RSI, RDI] {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::Unknown("after repe cmps".into()),
                    ));
                }
            }
            // Windows' `__fastfail(code)`: ends the process (the code in
            // ecx).
            _ if is_fastfail(ins) => {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__fastfail".into()),
                    args: vec![self.read_reg(Register::ECX)],
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
                out.push(StmtKind::NoReturn);
            }
            M::Int3 | M::Ud2 | M::Hlt => {
                let f = match m {
                    M::Int3 => "__debugbreak",
                    M::Ud2 => "__builtin_trap",
                    _ => "__halt",
                };
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named(f.into()),
                    args: Vec::new(),
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
                if m != M::Int3 {
                    out.push(StmtKind::NoReturn);
                }
            }
            // Exchanges and atomic updates of memory, as the compilers'
            // builtins: `eax = __atomic_exchange_n(p, eax)`.
            M::Xchg | M::Xadd | M::Cmpxchg
                if ins.op_kind(0) == OpKind::Memory
                    && ins.op_kind(1) == OpKind::Register
                    && !matches!(ins.memory_segment(), Register::FS | Register::GS) =>
            {
                let r = ins.op_register(1);
                let v = self.read_reg(r);
                let a = self.addr(ins);
                let emit_call = |s: &Self, name: &str, args: Vec<Expr>, ret: Register, out: &mut Vec<StmtKind>| {
                    let high = matches!(
                        ret,
                        Register::AH | Register::BH | Register::CH | Register::DH
                    );
                    let dst = if high {
                        Loc::Temp(4)
                    } else {
                        Loc::Reg(reg_no(ret))
                    };
                    out.push(StmtKind::Call {
                        ret: Some(dst),
                        ret2: None,
                        callee: Callee::Named(name.into()),
                        args,
                        clobbers: Vec::new(),
                        arg_regs: Vec::new(),
                        tail: false,
                        hints: Default::default(),
                    });
                    if high {
                        s.write_reg(ret, Expr::trunc(Expr::Loc(Loc::Temp(4)), 1), out);
                    }
                };
                match m {
                    M::Xchg => emit_call(self, "__atomic_exchange_n", vec![a, v, Expr::c(5, 4)], r, &mut out),
                    M::Xadd if !crate::switches::on("KIRE_XADD_FLAGS_OFF") => {
                        // (The flags of the sum: what it held plus what was
                        // added, `lock xadd [p], ecx; jne` with ecx -1 a
                        // reference count's last release.)
                        let w = r.size() as u8;
                        out.push(StmtKind::Assign(Loc::Temp(1), v.clone()));
                        emit_call(self, "__atomic_fetch_add", vec![a, v, Expr::c(5, 4)], r, &mut out);
                        let sum = Expr::bin(BinOp::Add, self.read_reg(r), Expr::Loc(Loc::Temp(1)), w);
                        out.push(Self::flags(FlagOp::AddR, sum, Expr::Loc(Loc::Temp(1)), w));
                    }
                    M::Xadd => {
                        emit_call(self, "__atomic_fetch_add", vec![a, v, Expr::c(5, 4)], r, &mut out);
                        out.push(StmtKind::Assign(
                            Loc::Flags,
                            Expr::Unknown("flags of xadd".into()),
                        ));
                    }
                    _ => {
                        // The old value to rax; equal to what rax held
                        // (ZF) when it was replaced.
                        let ax = acc(w0, 0);
                        out.push(StmtKind::Assign(Loc::Temp(0), self.read_reg(ax)));
                        let old = Expr::trunc(Expr::Loc(Loc::Temp(0)), w0);
                        let old = if w0 >= self.full() {
                            Expr::Loc(Loc::Temp(0))
                        } else {
                            old
                        };
                        emit_call(
                            self,
                            "__sync_val_compare_and_swap",
                            vec![a, old.clone(), v],
                            ax,
                            &mut out,
                        );
                        out.push(Self::flags(FlagOp::Sub, self.read_reg(ax), old, w0));
                    }
                }
            }
            // A swap of two registers.
            M::Xchg if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register => {
                let (r0, r1) = (ins.op_register(0), ins.op_register(1));
                // (The first as it was, read at its width: `xchg ah, al`
                // keeps ah, not the register's low byte.)
                let high = matches!(
                    r0,
                    Register::AH | Register::BH | Register::CH | Register::DH
                );
                let first = if high && !crate::switches::on("KIRE_XCHG_HIGH_OFF") {
                    self.read_reg(r0)
                } else {
                    Expr::reg(reg_no(r0))
                };
                out.push(StmtKind::Assign(Loc::Temp(0), first));
                let a = self.read_reg(r1);
                self.write_reg(r0, a, &mut out);
                let t = if w0 >= self.full() || (high && !crate::switches::on("KIRE_XCHG_HIGH_OFF"))
                {
                    Expr::Loc(Loc::Temp(0))
                } else {
                    Expr::trunc(Expr::Loc(Loc::Temp(0)), w0)
                };
                self.write_reg(r1, t, &mut out);
            }
            // Set, clear or flip a bit (the old one to CF).
            M::Bts | M::Btr | M::Btc
                if ins.op_kind(1) != OpKind::Register || ins.op_kind(0) == OpKind::Register =>
            {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                let b = match b {
                    Expr::Const(k, _) => Expr::c(k % (w0 as u64 * 8), w0),
                    b => Expr::bin(BinOp::And, b, Expr::c(w0 as u64 * 8 - 1, w0), w0),
                };
                out.push(Self::flags(FlagOp::Bit, a.clone(), b.clone(), w0));
                let bit = Expr::bin(BinOp::Shl, Expr::c(1, w0), b, w0);
                let v = match m {
                    M::Bts => Expr::bin(BinOp::Or, a, bit, w0),
                    M::Btr => Expr::bin(BinOp::And, a, Expr::Not(Box::new(bit), w0), w0),
                    _ => Expr::bin(BinOp::Xor, a, bit, w0),
                };
                if !self.write(ins, 0, v, &mut out) {
                    return None;
                }
            }
            // For the emulator: double shifts as the processor does them
            // (`__x86_dshift`: op, value, the other, count, width).
            M::Shrd | M::Shld if self.exact_carry && ins.op_count() == 3 => {
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                let c = Expr::zext(self.read(ins, 2, 1), 1, 8);
                let v = Expr::Call(
                    Box::new(Callee::Named("__x86_dshift".into())),
                    vec![
                        Expr::c(u64::from(m == M::Shrd), 1),
                        Expr::zext(a, w0, 8),
                        Expr::zext(b, w0, 8),
                        c,
                        Expr::c(w0 as u64, 1),
                    ],
                );
                self.write(ins, 0, Expr::trunc(v, w0), &mut out);
            }
            // Double shifts by a constant.
            M::Shrd | M::Shld if ins.op_count() == 3 && ins.op_kind(2) == OpKind::Immediate8 => {
                let bits = w0 as u64 * 8;
                let c = ins.immediate(2) % bits;
                if c == 0 {
                    out.push(StmtKind::Nop);
                } else {
                    let a = self.read(ins, 0, w0);
                    let b = self.read(ins, 1, w0);
                    let (x, y) = if m == M::Shrd {
                        (BinOp::Shr, BinOp::Shl)
                    } else {
                        (BinOp::Shl, BinOp::Shr)
                    };
                    let v = Expr::bin(
                        BinOp::Or,
                        Expr::bin(x, a, Expr::c(c, 1), w0),
                        Expr::bin(y, b, Expr::c(bits - c, 1), w0),
                        w0,
                    );
                    if !self.write(ins, 0, v, &mut out) {
                        return None;
                    }
                    // (Zero and sign of the result, as for a shift; the
                    // carry out isn't kept.)
                    out.push(Self::flags(
                        FlagOp::ResultOnly,
                        self.reread(ins, 0),
                        Expr::c(0, w0),
                        w0,
                    ));
                }
            }
            // Double shifts by `cl` (128-bit shifts: OpenSSL's
            // `bn_div_words` by clang): `c ? a >> c | b << (bits - c) : a`
            // with the count masked as the processor does; they were the
            // assembly, which clang takes for AT&T's and refuses ("unknown
            // use of instruction mnemonic without a size suffix", 5 of
            // c746's first errors). Zero and sign as for a shift (a count
            // of 0 leaves the flags; a test of `cl` follows it in the code
            // compilers make). Change 751, `KIRE_DSHIFT_CL_OFF`.
            M::Shrd | M::Shld
                if ins.op_count() == 3
                    && ins.op_kind(2) == OpKind::Register
                    && ins.op2_register() == Register::CL
                    && matches!(w0, 4 | 8)
                    && !crate::switches::on("KIRE_DSHIFT_CL_OFF") =>
            {
                let bits = w0 as u64 * 8;
                let a = self.read(ins, 0, w0);
                let b = self.read(ins, 1, w0);
                let c = Expr::bin(BinOp::And, Expr::zext(self.read(ins, 2, 1), 1, w0), Expr::c(bits - 1, w0), w0);
                let (x, y) = if m == M::Shrd {
                    (BinOp::Shr, BinOp::Shl)
                } else {
                    (BinOp::Shl, BinOp::Shr)
                };
                let shifted = Expr::bin(
                    BinOp::Or,
                    Expr::bin(x, a.clone(), c.clone(), w0),
                    Expr::bin(y, b, Expr::bin(BinOp::Sub, Expr::c(bits, w0), c.clone(), w0), w0),
                    w0,
                );
                let v = Expr::Select(Box::new(Expr::cmp(CmpOp::Ne, c, Expr::c(0, w0), w0)), Box::new(shifted), Box::new(a));
                if !self.write(ins, 0, v, &mut out) {
                    return None;
                }
                out.push(Self::flags(FlagOp::ResultOnly, self.reread(ins, 0), Expr::c(0, w0), w0));
            }
            // Single string operations (no rep), forward.
            M::Stosb
            | M::Stosw
            | M::Stosd
            | M::Stosq
            | M::Lodsb
            | M::Lodsw
            | M::Lodsd
            | M::Lodsq
            | M::Movsb
            | M::Movsw
            | M::Movsq
                if !ins.has_rep_prefix() && !ins.has_repne_prefix() =>
            {
                let size: u8 = match m {
                    M::Stosb | M::Lodsb | M::Movsb => 1,
                    M::Stosw | M::Lodsw | M::Movsw => 2,
                    M::Stosd | M::Lodsd => 4,
                    _ => 8,
                };
                let full = self.full();
                let step = |r: u8, out: &mut Vec<StmtKind>| {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::bin(BinOp::Add, Expr::reg(r), Expr::c(size as u64, full), full),
                    ));
                };
                match m {
                    M::Stosb | M::Stosw | M::Stosd | M::Stosq => {
                        out.push(StmtKind::Store(
                            Expr::reg(RDI),
                            self.read_reg(acc(size, 0)),
                            size,
                        ));
                        step(RDI, &mut out);
                    }
                    M::Lodsb | M::Lodsw | M::Lodsd | M::Lodsq => {
                        self.write_reg(acc(size, 0), Expr::load(Expr::reg(RSI), size), &mut out);
                        step(RSI, &mut out);
                    }
                    _ => {
                        out.push(StmtKind::Store(
                            Expr::reg(RDI),
                            Expr::load(Expr::reg(RSI), size),
                            size,
                        ));
                        step(RDI, &mut out);
                        step(RSI, &mut out);
                    }
                }
            }
            // The string movsd (not SSE's) without rep.
            M::Movsd
                if !ins.has_rep_prefix()
                    && matches!(ins.op0_kind(), OpKind::MemoryESEDI | OpKind::MemoryESRDI) =>
            {
                let full = self.full();
                out.push(StmtKind::Store(
                    Expr::reg(RDI),
                    Expr::load(Expr::reg(RSI), 4),
                    4,
                ));
                for r in [RDI, RSI] {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::bin(BinOp::Add, Expr::reg(r), Expr::c(4, full), full),
                    ));
                }
            }
            // (`cld`: the direction string instructions are taken to go.)
            M::Wait | M::Vzeroupper | M::Vzeroall | M::Cld => out.push(StmtKind::Nop),
            // (`std` in the emulator: the string instructions after it go
            // backwards, run as such.)
            M::Std if self.exact_carry => out.push(StmtKind::Nop),
            _ => {
                // Vector operations as their intrinsics:
                // `xmm0 = _mm_add_epi32(xmm0, xmm2)`.
                let (name, form) = sse_intrinsic(m)?;
                if SSE41_LATE.iter().any(|n| name[4..].starts_with(n)) && crate::switches::on("KIRE_SSE41_AS_ASM") {
                    return None;
                }
                let w = self.op_width(ins, 0);
                if !matches!(w, 16 | 32) || ins.op_kind(0) != OpKind::Register {
                    return None;
                }
                let name = if w == 32 {
                    name.replacen("_mm_", "_mm256_", 1)
                } else {
                    name.to_string()
                };
                let n = ins.op_count();
                let operand = |i: u32| -> Expr {
                    match ins.op_kind(i) {
                        OpKind::Register => self.read(ins, i, self.op_width(ins, i)),
                        OpKind::Memory => Expr::load(self.addr(ins), self.op_width(ins, i)),
                        _ => Expr::Const(ins.immediate(i), 4),
                    }
                };
                let has_imm = n > 0
                    && ins.op_kind(n - 1) != OpKind::Register
                    && ins.op_kind(n - 1) != OpKind::Memory;
                // Sources: AVX forms name them after the destination; SSE
                // forms read the destination too, except unary ones.
                let srcs: Vec<u32> = (1..n).collect();
                let mut args: Vec<Expr> = Vec::new();
                let vex = matches!(
                    ins.code().op_code().encoding(),
                    iced_x86::EncodingKind::VEX | iced_x86::EncodingKind::EVEX
                );
                if !vex && matches!(form, VecForm::Bin) {
                    args.push(operand(0));
                }
                for i in srcs {
                    args.push(operand(i));
                }
                // (`sha256rnds2`'s round keys: xmm0, which the decoder
                // doesn't count as an operand.)
                if matches!(m, M::Sha256rnds2 | M::Blendvps | M::Blendvpd | M::Pblendvb) && args.len() == 2 {
                    args.push(self.read_reg(Register::XMM0));
                }
                // (The fused ones read the destination: `vfmadd231pd d, a,
                // b` is `a * b + d`, 213 `a * d + b`, 132 `d * b + a`. The
                // intrinsic had two arguments. Change 1008.)
                if name.contains("_fm") || name.contains("_fnm") {
                    let d = operand(0);
                    let [a, b] = &args[..] else { return None };
                    let order = format!("{m:?}");
                    args = if order.contains("231") {
                        vec![a.clone(), b.clone(), d]
                    } else if order.contains("213") {
                        vec![a.clone(), d, b.clone()]
                    } else {
                        vec![d, b.clone(), a.clone()]
                    };
                }
                let name = match form {
                    // A shift by a register count: _mm_sll_epi32.
                    VecForm::Shift if !has_imm => name.replacen("i_", "_", 1),
                    _ => name,
                };
                if matches!(form, VecForm::Shift) && !vex && n == 2 {
                    args.insert(0, operand(0));
                }
                let v = Expr::Call(Box::new(Callee::Named(name)), args);
                self.write(ins, 0, v, &mut out);
            }
        }
        Some(out)
    }

    fn ctx_table(&self, _ins: &Instruction) -> Option<Vec<u64>> {
        None
    }

    fn jump_target(&self, ins: &Instruction) -> Expr {
        let w = self.full();
        self.read(ins, 0, w)
    }

    fn callee(&self, ins: &Instruction) -> Callee {
        match ins.op0_kind() {
            OpKind::NearBranch16 => {
                let target = (ins.ip() & !0xffff) | ins.near_branch16() as u64;
                follow_thunks(self.ctx, target, self.bits)
            }
            OpKind::FarBranch16 => {
                let target =
                    ((ins.far_branch_selector() as u64) << 16) | ins.far_branch16() as u64;
                follow_thunks(self.ctx, target, self.bits)
            }
            OpKind::NearBranch32 | OpKind::NearBranch64 => {
                follow_thunks(self.ctx, ins.near_branch_target(), self.bits)
            }
            OpKind::Memory => {
                let a = self.addr(ins);
                if let Expr::Global(slot) = a {
                    // (x64: `call [__guard_dispatch_icall_fptr]`, the call
                    // through rax, change 958.)
                    if self.bits == 64 && guard_dispatch_slot(self.ctx, slot) {
                        return Callee::Ptr(Expr::reg(RAX));
                    }
                    // One of the binary's functions, through its GOT slot.
                    if let Some(t) = super::code_in_slot(self.ctx, slot) {
                        return follow_thunks(self.ctx, t, self.bits);
                    }
                    if let Some(n) = (self.ctx.slot_name)(slot) {
                        return Callee::Named(n);
                    }
                }
                Callee::Ptr(Expr::load(a, self.full()))
            }
            _ => Callee::Ptr(self.read(ins, 0, self.full())),
        }
    }
}

/// rax/eax/ax/al (`which` 0) and rdx/edx/dx (`which` 2) of a width.
fn acc(w: u8, which: u8) -> Register {
    match (w, which) {
        (1, 0) => Register::AL,
        (2, 0) => Register::AX,
        (4, 0) => Register::EAX,
        (8, 0) => Register::RAX,
        (1, _) => Register::AH,
        (2, _) => Register::DX,
        (4, _) => Register::EDX,
        _ => Register::RDX,
    }
}

/// How a vector instruction's operands become an intrinsic's arguments.
#[derive(Clone, Copy)]
enum VecForm {
    /// `d = f(d, s)` (AVX: `d = f(a, b)`); with an immediate, it comes last.
    Bin,
    /// `d = f(s)`; with an immediate, `d = f(s, imm)`.
    Un,
    /// A shift: `d = f(d, imm)`, or by a register count (`_mm_sll_*`).
    Shift,
}

/// Those the translation has had only since change 1008
/// (`KIRE_SSE41_AS_ASM`).
const SSE41_LATE: [&str; 18] = [
    "blend_ps", "blend_pd", "blend_epi32", "blendv_", "insert_ps", "hadd_", "addsub_", "sign_epi", "mulhrs_", "maddubs_",
    "rcp_ps", "rsqrt_ps", "cvtepi8_epi64", "cvtepi16_epi64", "cvtepu8_epi64", "cvtepu16_epi64", "fnmadd_", "fnmsub_",
];

/// The intrinsic for a vector instruction (SSE/AVX names; `_mm256_` for
/// ymm registers).
fn sse_intrinsic(m: Mnemonic) -> Option<(&'static str, VecForm)> {
    use Mnemonic as M;
    use VecForm::*;
    Some(match m {
        M::Paddb | M::Vpaddb => ("_mm_add_epi8", Bin),
        M::Paddw | M::Vpaddw => ("_mm_add_epi16", Bin),
        M::Paddd | M::Vpaddd => ("_mm_add_epi32", Bin),
        M::Paddq | M::Vpaddq => ("_mm_add_epi64", Bin),
        M::Psubb | M::Vpsubb => ("_mm_sub_epi8", Bin),
        M::Psubw | M::Vpsubw => ("_mm_sub_epi16", Bin),
        M::Psubd | M::Vpsubd => ("_mm_sub_epi32", Bin),
        M::Psubq | M::Vpsubq => ("_mm_sub_epi64", Bin),
        M::Paddsb | M::Vpaddsb => ("_mm_adds_epi8", Bin),
        M::Paddsw | M::Vpaddsw => ("_mm_adds_epi16", Bin),
        M::Paddusb | M::Vpaddusb => ("_mm_adds_epu8", Bin),
        M::Paddusw | M::Vpaddusw => ("_mm_adds_epu16", Bin),
        M::Psubsb | M::Vpsubsb => ("_mm_subs_epi8", Bin),
        M::Psubsw | M::Vpsubsw => ("_mm_subs_epi16", Bin),
        M::Psubusb | M::Vpsubusb => ("_mm_subs_epu8", Bin),
        M::Psubusw | M::Vpsubusw => ("_mm_subs_epu16", Bin),
        M::Pmulld | M::Vpmulld => ("_mm_mullo_epi32", Bin),
        M::Pmullw | M::Vpmullw => ("_mm_mullo_epi16", Bin),
        M::Pmulhw | M::Vpmulhw => ("_mm_mulhi_epi16", Bin),
        M::Pmulhuw | M::Vpmulhuw => ("_mm_mulhi_epu16", Bin),
        M::Pmuludq | M::Vpmuludq => ("_mm_mul_epu32", Bin),
        M::Pmuldq | M::Vpmuldq => ("_mm_mul_epi32", Bin),
        M::Pmaddwd | M::Vpmaddwd => ("_mm_madd_epi16", Bin),
        M::Psadbw | M::Vpsadbw => ("_mm_sad_epu8", Bin),
        M::Pavgb | M::Vpavgb => ("_mm_avg_epu8", Bin),
        M::Pavgw | M::Vpavgw => ("_mm_avg_epu16", Bin),
        M::Pand | M::Vpand => ("_mm_and_si128", Bin),
        M::Pandn | M::Vpandn => ("_mm_andnot_si128", Bin),
        M::Por | M::Vpor => ("_mm_or_si128", Bin),
        M::Pxor | M::Vpxor => ("_mm_xor_si128", Bin),
        M::Pcmpeqb | M::Vpcmpeqb => ("_mm_cmpeq_epi8", Bin),
        M::Pcmpeqw | M::Vpcmpeqw => ("_mm_cmpeq_epi16", Bin),
        M::Pcmpeqd | M::Vpcmpeqd => ("_mm_cmpeq_epi32", Bin),
        M::Pcmpeqq | M::Vpcmpeqq => ("_mm_cmpeq_epi64", Bin),
        M::Pcmpgtb | M::Vpcmpgtb => ("_mm_cmpgt_epi8", Bin),
        M::Pcmpgtw | M::Vpcmpgtw => ("_mm_cmpgt_epi16", Bin),
        M::Pcmpgtd | M::Vpcmpgtd => ("_mm_cmpgt_epi32", Bin),
        M::Pcmpgtq | M::Vpcmpgtq => ("_mm_cmpgt_epi64", Bin),
        M::Pmaxsb | M::Vpmaxsb => ("_mm_max_epi8", Bin),
        M::Pmaxsw | M::Vpmaxsw => ("_mm_max_epi16", Bin),
        M::Pmaxsd | M::Vpmaxsd => ("_mm_max_epi32", Bin),
        M::Pmaxub | M::Vpmaxub => ("_mm_max_epu8", Bin),
        M::Pmaxuw | M::Vpmaxuw => ("_mm_max_epu16", Bin),
        M::Pmaxud | M::Vpmaxud => ("_mm_max_epu32", Bin),
        M::Pminsb | M::Vpminsb => ("_mm_min_epi8", Bin),
        M::Pminsw | M::Vpminsw => ("_mm_min_epi16", Bin),
        M::Pminsd | M::Vpminsd => ("_mm_min_epi32", Bin),
        M::Pminub | M::Vpminub => ("_mm_min_epu8", Bin),
        M::Pminuw | M::Vpminuw => ("_mm_min_epu16", Bin),
        M::Pminud | M::Vpminud => ("_mm_min_epu32", Bin),
        M::Punpcklbw | M::Vpunpcklbw => ("_mm_unpacklo_epi8", Bin),
        M::Punpcklwd | M::Vpunpcklwd => ("_mm_unpacklo_epi16", Bin),
        M::Punpckldq | M::Vpunpckldq => ("_mm_unpacklo_epi32", Bin),
        M::Punpcklqdq | M::Vpunpcklqdq => ("_mm_unpacklo_epi64", Bin),
        M::Punpckhbw | M::Vpunpckhbw => ("_mm_unpackhi_epi8", Bin),
        M::Punpckhwd | M::Vpunpckhwd => ("_mm_unpackhi_epi16", Bin),
        M::Punpckhdq | M::Vpunpckhdq => ("_mm_unpackhi_epi32", Bin),
        M::Punpckhqdq | M::Vpunpckhqdq => ("_mm_unpackhi_epi64", Bin),
        M::Packsswb | M::Vpacksswb => ("_mm_packs_epi16", Bin),
        M::Packssdw | M::Vpackssdw => ("_mm_packs_epi32", Bin),
        M::Packuswb | M::Vpackuswb => ("_mm_packus_epi16", Bin),
        M::Packusdw | M::Vpackusdw => ("_mm_packus_epi32", Bin),
        M::Pshufb | M::Vpshufb => ("_mm_shuffle_epi8", Bin),
        M::Palignr | M::Vpalignr => ("_mm_alignr_epi8", Bin),
        M::Pblendw | M::Vpblendw => ("_mm_blend_epi16", Bin),
        // Change 1008 (`KIRE_SSE41_AS_ASM`): these had been inline
        // assembly, whose operands C doesn't see.
        M::Blendps | M::Vblendps => ("_mm_blend_ps", Bin),
        M::Blendpd | M::Vblendpd => ("_mm_blend_pd", Bin),
        M::Vpblendd => ("_mm_blend_epi32", Bin),
        M::Blendvps | M::Vblendvps => ("_mm_blendv_ps", Bin),
        M::Blendvpd | M::Vblendvpd => ("_mm_blendv_pd", Bin),
        M::Pblendvb | M::Vpblendvb => ("_mm_blendv_epi8", Bin),
        M::Insertps | M::Vinsertps => ("_mm_insert_ps", Bin),
        M::Haddps | M::Vhaddps => ("_mm_hadd_ps", Bin),
        M::Haddpd | M::Vhaddpd => ("_mm_hadd_pd", Bin),
        M::Phaddw | M::Vphaddw => ("_mm_hadd_epi16", Bin),
        M::Phaddd | M::Vphaddd => ("_mm_hadd_epi32", Bin),
        M::Addsubps | M::Vaddsubps => ("_mm_addsub_ps", Bin),
        M::Addsubpd | M::Vaddsubpd => ("_mm_addsub_pd", Bin),
        M::Psignb | M::Vpsignb => ("_mm_sign_epi8", Bin),
        M::Psignw | M::Vpsignw => ("_mm_sign_epi16", Bin),
        M::Psignd | M::Vpsignd => ("_mm_sign_epi32", Bin),
        M::Pmulhrsw | M::Vpmulhrsw => ("_mm_mulhrs_epi16", Bin),
        M::Pmaddubsw | M::Vpmaddubsw => ("_mm_maddubs_epi16", Bin),
        M::Rcpps | M::Vrcpps => ("_mm_rcp_ps", Un),
        M::Rsqrtps | M::Vrsqrtps => ("_mm_rsqrt_ps", Un),
        M::Pmovsxbq | M::Vpmovsxbq => ("_mm_cvtepi8_epi64", Un),
        M::Pmovsxwq | M::Vpmovsxwq => ("_mm_cvtepi16_epi64", Un),
        M::Pmovzxbq | M::Vpmovzxbq => ("_mm_cvtepu8_epi64", Un),
        M::Pmovzxwq | M::Vpmovzxwq => ("_mm_cvtepu16_epi64", Un),
        M::Pshufd | M::Vpshufd => ("_mm_shuffle_epi32", Un),
        M::Pshuflw | M::Vpshuflw => ("_mm_shufflelo_epi16", Un),
        M::Pshufhw | M::Vpshufhw => ("_mm_shufflehi_epi16", Un),
        M::Pabsb | M::Vpabsb => ("_mm_abs_epi8", Un),
        M::Pabsw | M::Vpabsw => ("_mm_abs_epi16", Un),
        M::Pabsd | M::Vpabsd => ("_mm_abs_epi32", Un),
        M::Pmovsxbw | M::Vpmovsxbw => ("_mm_cvtepi8_epi16", Un),
        M::Pmovsxbd | M::Vpmovsxbd => ("_mm_cvtepi8_epi32", Un),
        M::Pmovsxwd | M::Vpmovsxwd => ("_mm_cvtepi16_epi32", Un),
        M::Pmovsxdq | M::Vpmovsxdq => ("_mm_cvtepi32_epi64", Un),
        M::Pmovzxbw | M::Vpmovzxbw => ("_mm_cvtepu8_epi16", Un),
        M::Pmovzxbd | M::Vpmovzxbd => ("_mm_cvtepu8_epi32", Un),
        M::Pmovzxwd | M::Vpmovzxwd => ("_mm_cvtepu16_epi32", Un),
        M::Pmovzxdq | M::Vpmovzxdq => ("_mm_cvtepu32_epi64", Un),
        M::Pslldq | M::Vpslldq => ("_mm_bslli_si128", Shift),
        M::Psrldq | M::Vpsrldq => ("_mm_bsrli_si128", Shift),
        M::Psllw | M::Vpsllw => ("_mm_slli_epi16", Shift),
        M::Pslld | M::Vpslld => ("_mm_slli_epi32", Shift),
        M::Psllq | M::Vpsllq => ("_mm_slli_epi64", Shift),
        M::Psrlw | M::Vpsrlw => ("_mm_srli_epi16", Shift),
        M::Psrld | M::Vpsrld => ("_mm_srli_epi32", Shift),
        M::Psrlq | M::Vpsrlq => ("_mm_srli_epi64", Shift),
        M::Psraw | M::Vpsraw => ("_mm_srai_epi16", Shift),
        M::Psrad | M::Vpsrad => ("_mm_srai_epi32", Shift),
        M::Addps | M::Vaddps => ("_mm_add_ps", Bin),
        M::Addpd | M::Vaddpd => ("_mm_add_pd", Bin),
        M::Subps | M::Vsubps => ("_mm_sub_ps", Bin),
        M::Subpd | M::Vsubpd => ("_mm_sub_pd", Bin),
        M::Mulps | M::Vmulps => ("_mm_mul_ps", Bin),
        M::Mulpd | M::Vmulpd => ("_mm_mul_pd", Bin),
        M::Divps | M::Vdivps => ("_mm_div_ps", Bin),
        M::Divpd | M::Vdivpd => ("_mm_div_pd", Bin),
        M::Minps | M::Vminps => ("_mm_min_ps", Bin),
        M::Minpd | M::Vminpd => ("_mm_min_pd", Bin),
        M::Maxps | M::Vmaxps => ("_mm_max_ps", Bin),
        M::Maxpd | M::Vmaxpd => ("_mm_max_pd", Bin),
        M::Andps | M::Vandps => ("_mm_and_ps", Bin),
        M::Andpd | M::Vandpd => ("_mm_and_pd", Bin),
        M::Andnps | M::Vandnps => ("_mm_andnot_ps", Bin),
        M::Andnpd | M::Vandnpd => ("_mm_andnot_pd", Bin),
        M::Orps | M::Vorps => ("_mm_or_ps", Bin),
        M::Orpd | M::Vorpd => ("_mm_or_pd", Bin),
        M::Xorps | M::Vxorps => ("_mm_xor_ps", Bin),
        M::Xorpd | M::Vxorpd => ("_mm_xor_pd", Bin),
        M::Unpcklps | M::Vunpcklps => ("_mm_unpacklo_ps", Bin),
        M::Unpckhps | M::Vunpckhps => ("_mm_unpackhi_ps", Bin),
        M::Unpcklpd | M::Vunpcklpd => ("_mm_unpacklo_pd", Bin),
        M::Unpckhpd | M::Vunpckhpd => ("_mm_unpackhi_pd", Bin),
        M::Shufps | M::Vshufps => ("_mm_shuffle_ps", Bin),
        M::Shufpd | M::Vshufpd => ("_mm_shuffle_pd", Bin),
        M::Movhlps | M::Vmovhlps => ("_mm_movehl_ps", Bin),
        M::Movlhps | M::Vmovlhps => ("_mm_movelh_ps", Bin),
        M::Sqrtps | M::Vsqrtps => ("_mm_sqrt_ps", Un),
        M::Sqrtpd | M::Vsqrtpd => ("_mm_sqrt_pd", Un),
        M::Cvtdq2ps | M::Vcvtdq2ps => ("_mm_cvtepi32_ps", Un),
        M::Cvtdq2pd | M::Vcvtdq2pd => ("_mm_cvtepi32_pd", Un),
        M::Cvttps2dq | M::Vcvttps2dq => ("_mm_cvttps_epi32", Un),
        M::Cvttpd2dq | M::Vcvttpd2dq => ("_mm_cvttpd_epi32", Un),
        // (Change 1060.)
        M::Cvtpd2dq | M::Vcvtpd2dq if !crate::switches::on("KIRE_AVX_LOW_AS_ASM") => ("_mm_cvtpd_epi32", Un),
        // AES-NI and the carry-less multiply (change 494).
        M::Aesenc | M::Vaesenc => ("_mm_aesenc_si128", Bin),
        M::Aesenclast | M::Vaesenclast => ("_mm_aesenclast_si128", Bin),
        M::Aesdec | M::Vaesdec => ("_mm_aesdec_si128", Bin),
        M::Aesdeclast | M::Vaesdeclast => ("_mm_aesdeclast_si128", Bin),
        M::Aesimc | M::Vaesimc => ("_mm_aesimc_si128", Un),
        // AVX / AVX2 broadcasts, lane permutes, and FMA.
        M::Vpbroadcastb => ("_mm_broadcastb_epi8", Un),
        M::Vpbroadcastw => ("_mm_broadcastw_epi16", Un),
        M::Vpbroadcastd => ("_mm_broadcastd_epi32", Un),
        M::Vpbroadcastq => ("_mm_broadcastq_epi64", Un),
        M::Vbroadcastss => ("_mm_broadcast_ss", Un),
        M::Vbroadcastsd => ("_mm_broadcast_sd", Un),
        M::Vbroadcasti128 => ("_mm256_broadcastsi128_si256", Un),
        M::Vbroadcastf128 => ("_mm256_broadcast_f128", Un),
        M::Vperm2i128 => ("_mm256_permute2x128_si256", Bin),
        M::Vperm2f128 => ("_mm256_permute2f128_ps", Bin),
        M::Vpermq => ("_mm256_permute4x64_epi64", Un),
        M::Vpermd => ("_mm256_permutevar8x32_epi32", Bin),
        M::Vpermps => ("_mm256_permutevar8x32_ps", Bin),
        M::Vpermpd => ("_mm256_permute4x64_pd", Un),
        M::Vinserti128 => ("_mm256_inserti128_si256", Bin),
        M::Vinsertf128 => ("_mm256_insertf128_ps", Bin),
        M::Vextracti128 => ("_mm256_extracti128_si256", Un),
        M::Vextractf128 => ("_mm256_extractf128_ps", Un),
        M::Vfmadd132ps | M::Vfmadd213ps | M::Vfmadd231ps => ("_mm_fmadd_ps", Bin),
        M::Vfmadd132pd | M::Vfmadd213pd | M::Vfmadd231pd => ("_mm_fmadd_pd", Bin),
        M::Vfmsub132ps | M::Vfmsub213ps | M::Vfmsub231ps => ("_mm_fmsub_ps", Bin),
        M::Vfmsub132pd | M::Vfmsub213pd | M::Vfmsub231pd => ("_mm_fmsub_pd", Bin),
        M::Vfnmadd132ps | M::Vfnmadd213ps | M::Vfnmadd231ps => ("_mm_fnmadd_ps", Bin),
        M::Vfnmadd132pd | M::Vfnmadd213pd | M::Vfnmadd231pd => ("_mm_fnmadd_pd", Bin),
        M::Vfnmsub132ps | M::Vfnmsub213ps | M::Vfnmsub231ps => ("_mm_fnmsub_ps", Bin),
        M::Vfnmsub132pd | M::Vfnmsub213pd | M::Vfnmsub231pd => ("_mm_fnmsub_pd", Bin),
        M::Aeskeygenassist | M::Vaeskeygenassist => ("_mm_aeskeygenassist_si128", Un),
        M::Pclmulqdq | M::Vpclmulqdq => ("_mm_clmulepi64_si128", Bin),
        // SHA (change 500; `sha256rnds2`'s xmm0 its third argument).
        M::Sha1rnds4 => ("_mm_sha1rnds4_epu32", Bin),
        M::Sha1nexte => ("_mm_sha1nexte_epu32", Bin),
        M::Sha1msg1 => ("_mm_sha1msg1_epu32", Bin),
        M::Sha1msg2 => ("_mm_sha1msg2_epu32", Bin),
        M::Sha256rnds2 => ("_mm_sha256rnds2_epu32", Bin),
        M::Sha256msg1 => ("_mm_sha256msg1_epu32", Bin),
        M::Sha256msg2 => ("_mm_sha256msg2_epu32", Bin),
        M::Cvtps2dq | M::Vcvtps2dq => ("_mm_cvtps_epi32", Un),
        M::Cvtps2pd | M::Vcvtps2pd => ("_mm_cvtps_pd", Un),
        M::Cvtpd2ps | M::Vcvtpd2ps => ("_mm_cvtpd_ps", Un),
        _ => return None,
    })
}

/// A call to a thunk that only jumps on (MSVC's incremental linking
/// table, `jmp [__imp_X]` stubs): a call to where it jumps.
/// Control Flow Guard's dispatch pointer, `__guard_dispatch_icall_fptr`
/// (the load configuration's).
fn guard_dispatch_slot(ctx: &Ctx, slot: u64) -> bool {
    ctx.guard_ptrs.is_some_and(|(_, d)| d != 0 && d == slot) && !crate::switches::on("KIRE_GUARD_THUNK_OFF")
}

pub(crate) fn follow_thunks(ctx: &Ctx, mut t: u64, bits: u32) -> Callee {
    for _ in 0..4 {
        // (A shared library's own function through its import table.)
        if let Some(to) = ctx.own_stubs.get(&t) {
            t = *to;
            break;
        }
        let Some(code) = (ctx.code_from)(t, 6) else {
            break;
        };
        // A table of jumps (or a jump followed by padding), not a function
        // that starts with a jump into its own body.
        let in_table = || {
            code.get(5).is_some_and(|b| matches!(b, 0xe9 | 0xcc))
                || (ctx.code_from)(t.wrapping_sub(5), 1).is_some_and(|b| b.first() == Some(&0xe9))
        };
        match code.as_slice() {
            [0xe9, a, b, c, d, ..] if in_table() => {
                let rel = i32::from_le_bytes([*a, *b, *c, *d]) as i64;
                t = (t as i64 + 5 + rel) as u64;
            }
            [0xff, 0x25, a, b, c, d] => {
                let v = u32::from_le_bytes([*a, *b, *c, *d]);
                // x86-64: RIP-relative; x86: an absolute address.
                let slot = if bits == 64 {
                    (t as i64 + 6 + v as i32 as i64) as u64
                } else {
                    v as u64
                };
                // (x64: Control Flow Guard's dispatch, `jmp
                // [__guard_dispatch_icall_fptr]`, `_guard_dispatch_icall`,
                // which the C runtime calls and jumps to directly (its
                // `__acrt_AreFileApisANSI`): the call through rax it stands
                // for, not one to `_guard_dispatch_icall_nop` whose target
                // and result were lost. Change 958, `KIRE_GUARD_THUNK_OFF`.)
                if bits == 64 && guard_dispatch_slot(ctx, slot) {
                    return Callee::Ptr(Expr::reg(RAX));
                }
                // A stub to one of the binary's functions: that function.
                if let Some(target) = super::code_in_slot(ctx, slot) {
                    t = target;
                    continue;
                }
                // A named stub keeps its name when the slot has none.
                if let Some(n) = (ctx.slot_name)(slot) {
                    return Callee::Named(n);
                }
                break;
            }
            _ => break,
        }
    }
    Callee::Addr(t)
}

/// The bytes a function at `t` pops when it returns (`ret N`), from its
/// code: the most any of its `ret`s pops. None when it has no `ret`.
pub fn ret_pops(ctx: &Ctx, t: u64) -> Option<u32> {
    if let Some(v) = ctx.pops.borrow().get(&t) {
        return *v;
    }
    ctx.pops.borrow_mut().insert(t, None);
    let r = (|| {
        let code = (ctx.code_from)(t, 0x10000)?;
        // A stub `jmp [slot]` to an import: what the import pops, when
        // the Windows API's table says (`CoTaskMemFree` is stdcall: 4).
        // (Also after the hot-patchable frame that does nothing, `mov
        // edi, edi; push ebp; mov ebp, esp; pop ebp`: MSVC's CRT
        // `__acrt_FlsSetValue`, which jumps on to `FlsSetValue`, 8. Before
        // change 839 none, so its callers seemed to leave 8 bytes more on
        // the stack. `KIRE_HOTPATCH_STUB_POPS_OFF`.)
        let skip = hotpatch_frame_len(&code);
        let code = &code[skip..];
        if !crate::switches::on("KIRE_STUB_POPS_OFF")
            && code.len() >= 6
            && code[0] == 0xff
            && code[1] == 0x25
        {
            let slot = u32::from_le_bytes([code[2], code[3], code[4], code[5]]) as u64;
            if let Some(n) = (ctx.slot_name)(slot)
                && let Some(b) = super::api_arg_bytes(&n)
            {
                return Some(b);
            }
        }
        let d = discover(code, t, 32, ctx, &[], false);
        let mut pops: Option<u32> = None;
        for ins in d.insns.values() {
            if ins.mnemonic() == Mnemonic::Ret {
                let n = if ins.op_count() > 0 {
                    ins.immediate16() as u32
                } else {
                    0
                };
                pops = Some(pops.map_or(n, |p| p.max(n)));
            }
        }
        // No `ret`: a function that jumps on to others with the stack as
        // it came takes off what they take off (`add ecx, 4; jmp
        // GetStr`, MSVC tinyxml2's `XMLAttribute::Name()`: thiscall like
        // the function it jumps to). Change 819, `KIRE_X86_TAIL_POPS_OFF`.
        if pops.is_none()
            && !crate::switches::on("KIRE_X86_TAIL_POPS_OFF")
            && let Some(exits) = tail_exits(&d)
            && !exits.is_empty()
        {
            let mut all: Option<u32> = None;
            for e in exits {
                let n = ret_pops(ctx, e?)?;
                if all.is_some_and(|a| a != n) {
                    return None;
                }
                all = Some(n);
            }
            pops = all;
        }
        pops
    })();
    ctx.pops.borrow_mut().insert(t, r);
    r
}

/// The bytes of a frame that does nothing at a function's start, before
/// a `jmp [slot]` (32-bit x86): `mov edi, edi` (the hot-patch point)
/// and `push ebp; mov ebp, esp; pop ebp` (MSVC's CRT wrappers of a
/// Windows API function, `__acrt_FlsSetValue`). 0 if there is none, or
/// no such jump after it. `KIRE_HOTPATCH_STUB_POPS_OFF`: 0.
pub fn hotpatch_frame_len(code: &[u8]) -> usize {
    if crate::switches::on("KIRE_HOTPATCH_STUB_POPS_OFF") {
        return 0;
    }
    let mut k = 0;
    if code.starts_with(&[0x8b, 0xff]) {
        k = 2;
    }
    if code[k..].starts_with(&[0x55, 0x8b, 0xec, 0x5d]) {
        k += 4;
    }
    if k > 0 && code[k..].starts_with(&[0xff, 0x25]) { k } else { 0 }
}

/// A function without `ret` that only jumps on, with the stack as it
/// came (nothing pushed, popped, called or put in esp): where it jumps
/// out of its code to, None for a jump through a register or memory.
/// None when it does anything else to the stack.
pub fn tail_exits(d: &Decoded) -> Option<Vec<Option<u64>>> {
    let mut info = iced_x86::InstructionInfoFactory::new();
    let mut exits = Vec::new();
    for ins in d.insns.values() {
        if ins.stack_pointer_increment() != 0
            || matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return)
            || info.info(ins).used_registers().iter().any(|u| {
                u.register().full_register() == Register::RSP
                    && matches!(u.access(), iced_x86::OpAccess::Write | iced_x86::OpAccess::CondWrite
                        | iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::ReadCondWrite)
            })
        {
            return None;
        }
        match ins.flow_control() {
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch if is_near(ins) => {
                let to = ins.near_branch_target();
                if !d.insns.contains_key(&to) {
                    exits.push(Some(to));
                }
            }
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => return None,
            FlowControl::IndirectBranch => {
                // (A jump table's targets are its own code.)
                if d.tables.contains_key(&ins.ip()) {
                    return None;
                }
                exits.push(None);
            }
            FlowControl::Interrupt | FlowControl::Exception => return None,
            _ => {}
        }
    }
    Some(exits)
}

/// A function without `ret` that only jumps on (`tail_exits`), one of
/// its jumps through a register or memory: what it takes off isn't in
/// its code.
pub fn jumps_on_through_pointer(ctx: &Ctx, t: u64) -> bool {
    let Some(code) = (ctx.code_from)(t, 0x10000) else {
        return false;
    };
    let d = discover(&code, t, 32, ctx, &[], false);
    !d.insns.values().any(|i| i.mnemonic() == Mnemonic::Ret)
        && tail_exits(&d).is_some_and(|e| e.contains(&None))
}

/// The import slot a call goes through: `call [slot]`, or a call to a
/// thunk that is `jmp [slot]`.
fn import_slot(ins: &Instruction, ctx: &Ctx) -> Option<u64> {
    let slot = |i: &Instruction| -> Option<u64> {
        if i.op0_kind() != OpKind::Memory {
            return None;
        }
        if i.is_ip_rel_memory_operand() {
            return Some(i.ip_rel_memory_address());
        }
        (i.memory_base() == Register::None && i.memory_index() == Register::None)
            .then(|| i.memory_displacement64())
    };
    match ins.op0_kind() {
        OpKind::Memory => slot(ins),
        OpKind::NearBranch32 | OpKind::NearBranch64 => {
            let t = ins.near_branch_target();
            let code = (ctx.code_from)(t, 16)?;
            let bits = if ins.op0_kind() == OpKind::NearBranch64 {
                64
            } else {
                32
            };
            let mut dec = Decoder::with_ip(bits, &code, t, DecoderOptions::NONE);
            let mut j = dec.decode();
            // (Past a hot-patch prologue that undoes itself, `mov edi, edi;
            // push ebp; mov ebp, esp; pop ebp`: the C library's wrappers of
            // Windows functions.)
            let reg_reg = |i: &Instruction, a: Register, b: Register| {
                i.mnemonic() == Mnemonic::Mov
                    && i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == a
                    && i.op1_register() == b
            };
            if bits == 32 && !crate::switches::on("KIRE_HOTPATCH_THUNKS_OFF") && reg_reg(&j, Register::EDI, Register::EDI) {
                let p: Vec<Instruction> = (0..3).map(|_| dec.decode()).collect();
                if p[0].mnemonic() == Mnemonic::Push
                    && p[0].op0_kind() == OpKind::Register
                    && p[0].op0_register() == Register::EBP
                    && reg_reg(&p[1], Register::EBP, Register::ESP)
                    && p[2].mnemonic() == Mnemonic::Pop
                    && p[2].op0_kind() == OpKind::Register
                    && p[2].op0_register() == Register::EBP
                {
                    j = dec.decode();
                }
            }
            if j.mnemonic() == Mnemonic::Jmp {
                slot(&j)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// What a 32-bit call does to the stack: the bytes the callee pops when it
/// returns (stdcall and thiscall functions pop their arguments), and the
/// number of arguments when that is known. `pushed`: bytes pushed since the
/// previous call; `next`: the instruction after the call; `ahead`: those
/// on to the end of its block.
#[allow(clippy::too_many_arguments)]
fn call_cleanup(
    ins: &Instruction,
    next: Option<&Instruction>,
    after: &[&Instruction],
    ahead: &[&Instruction],
    pushed: u32,
    since_call: u32,
    reg_slot: Option<u64>,
    ctx: &Ctx,
) -> (u32, Option<u32>) {
    // (`add esp, N` a few instructions on, past ones that leave the stack
    // alone: MSVC's `call eax; mov edi, [edi+0x10]; add esp, 8`.)
    let later_add = if crate::switches::on("KIRE_LATER_ADD_ESP_OFF") {
        None
    } else {
        next.into_iter()
            .chain(after.iter().copied())
            .take_while(|n| {
                !matches!(
                    n.flow_control(),
                    FlowControl::Call
                        | FlowControl::IndirectCall
                        | FlowControl::Return
                        | FlowControl::UnconditionalBranch
                        | FlowControl::IndirectBranch
                        | FlowControl::ConditionalBranch
                        | FlowControl::Interrupt
                        | FlowControl::Exception
                )
            })
            .find(|n| {
                n.mnemonic() == Mnemonic::Add
                    && n.op0_kind() == OpKind::Register
                    && n.op0_register() == Register::ESP
                    || stack_touched(n)
            })
            .filter(|n| {
                n.mnemonic() == Mnemonic::Add
                    && n.op0_kind() == OpKind::Register
                    && n.op0_register() == Register::ESP
                    && matches!(n.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
            })
    };
    let next = match (next, later_add) {
        (Some(n), Some(l)) if !is_caller_pop(n) => Some(l),
        _ => next,
    };
    // `add esp, N` or `pop ecx` after the call: the caller cleans up.
    let caller_pops = next.is_some_and(|n| {
        (n.mnemonic() == Mnemonic::Add
            && n.op0_kind() == OpKind::Register
            && n.op0_register() == Register::ESP
            && matches!(n.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32))
            || (n.mnemonic() == Mnemonic::Pop
                && n.op0_kind() == OpKind::Register
                && n.op0_register() == Register::ECX)
    });
    // How much the caller pops right after: what this call took, when
    // that was pushed since the call before (cleanup of several calls at
    // once pops more). GCC pops two or more into registers it doesn't
    // need (`pop ecx; pop ebx`): as many as were pushed since.
    let pop_reg = |n: &Instruction| {
        n.mnemonic() == Mnemonic::Pop
            && n.op0_kind() == OpKind::Register
            && matches!(
                n.op0_register(),
                Register::EAX
                    | Register::ECX
                    | Register::EDX
                    | Register::EBX
                    | Register::ESI
                    | Register::EDI
            )
    };
    let popped = next.and_then(|n| {
        if n.mnemonic() == Mnemonic::Pop
            && n.op0_kind() == OpKind::Register
            && n.op0_register() == Register::ECX
        {
            let run = if crate::switches::on("KIRE_POP_RUN_OFF") {
                1
            } else {
                1 + after.iter().take_while(|n| pop_reg(n)).count() as u32
            };
            Some((4 * run).min(since_call.max(4)))
        } else if caller_pops {
            Some(n.immediate32())
        } else {
            None
        }
    });
    let took = popped
        .filter(|&p| p > 0 && p % 4 == 0 && p <= since_call)
        .map(|p| p / 4);
    let slot = import_slot(ins, ctx).or(reg_slot);
    if let Some(slot) = slot.filter(|&s| (ctx.slot_name)(s).is_some()) {
        let name = (ctx.slot_name)(slot).unwrap_or_default();
        if ctx.pe {
            if let Some(b) = super::api_arg_bytes(&name) {
                return (b, Some(b / 4));
            }
            if (ctx.slot_lib)(slot).is_some_and(|l| super::is_crt_library(&l)) || caller_pops {
                return (0, took);
            }
            // Another Windows DLL: WINAPI functions pop what was pushed.
            return (pushed, None);
        }
        return (0, None);
    }
    if ins.op0_kind() == OpKind::NearBranch32 {
        // A function in the binary: what its `ret` pops.
        let t = ins.near_branch_target();
        return match ret_pops(ctx, t) {
            Some(n) if n > 0 => (n, Some(n / 4)),
            _ => (0, took),
        };
    }
    // Through a pointer (a virtual function, a callback): on Windows,
    // stdcall or thiscall, unless the caller cleans up. Not what calls
    // before it left, with nothing pushed since: theirs, for the caller to
    // pop later (MSVC's cleanup of several calls at once: SDL's
    // `push ebx; call _SDL_DestroyHashTable; call [Deinitialize]; ...;
    // add esp, 0x14`).
    if ctx.pe && !caller_pops {
        if since_call == 0 && !crate::switches::on("KIRE_PTR_CALL_LEFT_OFF") {
            return (0, None);
        }
        // (Its arguments popped by the caller later, with those of the
        // calls after it: an `add esp, N` further on that takes all that
        // is then on the stack, this call's too. SDL's `push esi; call
        // [real_free]; push ...; call ...; ... add esp, 0x10`.)
        // (Or all but this call's own: those of the calls before, so it
        // popped its own, what was pushed since the call before.)
        if !crate::switches::on("KIRE_DEFERRED_CLEANUP_OFF")
            && let Some((n, out)) = cleaned_later(pushed, ahead, ctx)
        {
            if n == out {
                return (0, None);
            }
            if since_call > 0 && since_call < pushed && n == out - since_call as i64 {
                return (since_call, Some(since_call / 4));
            }
        }
        return (pushed, None);
    }
    (0, None)
}

/// A later `add esp, N` in the block, before anything whose effect on the
/// stack isn't known: N, and what is on the stack then of the `pushed`
/// bytes outstanding at a call (its arguments, and what calls before left)
/// and those pushed since, less what the calls between pop.
fn cleaned_later(pushed: u32, ahead: &[&Instruction], ctx: &Ctx) -> Option<(i64, i64)> {
    let mut out = pushed as i64;
    // (Another call through a pointer on the way: taken to pop nothing, and
    // then only "all of it" is an answer: one `add esp` for both, SDL's
    // `call [p1]; push edi; push esi; push esi; call [p2]; add esp, 0x18`.)
    let mut assumed = false;
    for n in ahead {
        match n.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let pops = match import_slot(n, ctx).and_then(|s| (ctx.slot_name)(s)) {
                    Some(name) => super::api_arg_bytes(&name)?,
                    None if n.op0_kind() == OpKind::NearBranch32 => ret_pops(ctx, n.near_branch_target())?,
                    None if !crate::switches::on("KIRE_DEFERRED_CLEANUP_PTRS_OFF") => {
                        assumed = true;
                        0
                    }
                    None => return None,
                };
                out -= pops as i64;
                continue;
            }
            FlowControl::Next => {}
            _ => return None,
        }
        let esp_op0 = n.op_count() > 0 && n.op0_kind() == OpKind::Register && n.op0_register() == Register::ESP;
        let imm = matches!(n.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32);
        match n.mnemonic() {
            Mnemonic::Push => out += 4,
            Mnemonic::Pop => out -= 4,
            Mnemonic::Add if esp_op0 && imm => {
                let n = n.immediate32() as i64;
                return (!assumed || n == out).then_some((n, out));
            }
            Mnemonic::Sub if esp_op0 && imm => out += n.immediate32() as i64,
            _ if esp_op0 => return None,
            Mnemonic::Pushad | Mnemonic::Popad | Mnemonic::Pushfd | Mnemonic::Popfd | Mnemonic::Enter | Mnemonic::Leave => {
                return None;
            }
            _ => {}
        }
    }
    None
}

/// `add esp, N` or `pop ecx`: a caller popping a call's arguments.
fn is_caller_pop(n: &Instruction) -> bool {
    (n.mnemonic() == Mnemonic::Add
        && n.op0_kind() == OpKind::Register
        && n.op0_register() == Register::ESP
        && matches!(n.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32))
        || (n.mnemonic() == Mnemonic::Pop && n.op0_kind() == OpKind::Register && n.op0_register() == Register::ECX)
}

/// Whether an instruction reads or moves the stack pointer, or goes
/// through it (`push`, `pop`, `mov eax, [esp+4]`, `lea esp, ...`).
fn stack_touched(n: &Instruction) -> bool {
    matches!(
        n.mnemonic(),
        Mnemonic::Push | Mnemonic::Pop | Mnemonic::Pushad | Mnemonic::Popad | Mnemonic::Pushfd | Mnemonic::Popfd
            | Mnemonic::Enter | Mnemonic::Leave
    ) || (0..n.op_count()).any(|i| match n.op_kind(i) {
        OpKind::Register => n.op_register(i).full_register() == Register::RSP,
        OpKind::Memory => {
            n.memory_base().full_register() == Register::RSP
                || n.memory_index().full_register() == Register::RSP
                || n.memory_base().full_register() == Register::RBP
        }
        _ => false,
    })
}

/// A value in `frame_helper`'s simulation: relative to the helper's
/// stack pointer on entry, or the caller's frame pointer; a constant; a
/// value loaded from the caller's frame; or not known.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Hv {
    Sp(i64),
    Bp(i64),
    C(u64),
    MemBp(i64),
    Unk,
}

/// What a 32-bit helper that sets up or tears down its caller's frame
/// does (MSVC's `__SEH_prolog4`, `__SEH_epilog4`, `__EH_prolog3`, ...):
/// the stack pointer and frame pointer after it returns, and what it
/// stores in its caller's stack (the caller's ebp), relative to the
/// helper's stack pointer on entry.
#[derive(Debug, PartialEq)]
struct FrameEffect {
    sp: Hv,
    bp: Hv,
    stores: Vec<(i64, Hv)>,
}

/// Run the straight-line code of the function at `t` with the values the
/// caller pushed (`pushes`, last pushed last). Some only for helpers that
/// change ebp or leave esp somewhere other than above their arguments;
/// None for ordinary functions, and for anything with branches or calls.
fn frame_helper(ctx: &Ctx, t: u64, pushes: &[Option<u64>]) -> Option<FrameEffect> {
    use Mnemonic as M;
    let code = (ctx.code_from)(t, 256)?;
    let mut dec = Decoder::with_ip(32, &code, t, DecoderOptions::NONE);
    let mut regs: HashMap<Register, Hv> = HashMap::default();
    regs.insert(Register::ESP, Hv::Sp(0));
    regs.insert(Register::EBP, Hv::Bp(0));
    let mut mem: HashMap<i64, Hv> = HashMap::default();
    for (i, v) in pushes.iter().rev().enumerate() {
        mem.insert(4 * (i as i64 + 1), v.map_or(Hv::Unk, Hv::C));
    }
    let mut stores: Vec<(i64, Hv)> = Vec::new();
    let reg = |regs: &HashMap<Register, Hv>, r: Register| -> Hv {
        regs.get(&r.full_register32()).copied().unwrap_or(Hv::Unk)
    };
    let add = |v: Hv, d: i64| -> Hv {
        match v {
            Hv::Sp(k) => Hv::Sp(k + d),
            Hv::Bp(k) => Hv::Bp(k + d),
            Hv::C(c) => Hv::C(c.wrapping_add(d as u64)),
            _ => Hv::Unk,
        }
    };
    // The address of a memory operand: None for fs:/gs: and indexed ones.
    let addr = |regs: &HashMap<Register, Hv>, i: &Instruction| -> Option<Hv> {
        if matches!(i.memory_segment(), Register::FS | Register::GS)
            || i.memory_index() != Register::None
        {
            return None;
        }
        let disp = i.memory_displacement64() as u32 as i32 as i64;
        Some(if i.memory_base() == Register::None {
            Hv::C(i.memory_displacement64())
        } else {
            add(reg(regs, i.memory_base()), disp)
        })
    };
    for _ in 0..64 {
        let i = dec.decode();
        if i.is_invalid() {
            return None;
        }
        let m = i.mnemonic();
        if is_filler(&i, 32) {
            continue;
        }
        // An operand's value.
        let val = |regs: &HashMap<Register, Hv>, mem: &HashMap<i64, Hv>, n: u32| -> Hv {
            match i.op_kind(n) {
                OpKind::Register if i.op_register(n).size() == 4 => reg(regs, i.op_register(n)),
                OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8 => {
                    Hv::C(i.immediate(n) as u32 as u64)
                }
                OpKind::Memory if i.memory_size().size() == 4 => match addr(regs, &i) {
                    Some(Hv::Sp(k)) => mem.get(&k).copied().unwrap_or(Hv::Unk),
                    Some(Hv::Bp(k)) => Hv::MemBp(k),
                    _ => Hv::Unk,
                },
                _ => Hv::Unk,
            }
        };
        let sp = reg(&regs, Register::ESP);
        match m {
            M::Push => {
                let v = val(&regs, &mem, 0);
                let nsp = add(sp, -4);
                let Hv::Sp(k) = nsp else { return None };
                mem.insert(k, v);
                regs.insert(Register::ESP, nsp);
            }
            M::Pop => {
                let Hv::Sp(k) = sp else { return None };
                if i.op0_kind() != OpKind::Register {
                    return None;
                }
                let v = mem.get(&k).copied().unwrap_or(Hv::Unk);
                regs.insert(Register::ESP, Hv::Sp(k + 4));
                // pop ebp after mov esp, ebp: the caller's saved ebp.
                regs.insert(i.op0_register().full_register32(), v);
            }
            M::Ret => {
                let n = if i.op_count() > 0 {
                    i.immediate16() as i64
                } else {
                    0
                };
                let sp = add(sp, 4 + n);
                let bp = reg(&regs, Register::EBP);
                if bp == Hv::Bp(0) && matches!(sp, Hv::Sp(_)) {
                    return None; // an ordinary function
                }
                if !matches!(sp, Hv::Sp(_) | Hv::Bp(_))
                    || !matches!(bp, Hv::Sp(_) | Hv::Bp(_) | Hv::MemBp(_))
                {
                    return None;
                }
                return Some(FrameEffect { sp, bp, stores });
            }
            M::Mov | M::Lea => {
                let v = if m == M::Lea {
                    addr(&regs, &i).unwrap_or(Hv::Unk)
                } else {
                    val(&regs, &mem, 1)
                };
                match i.op0_kind() {
                    OpKind::Register => {
                        let r = i.op0_register();
                        if r.size() != 4 {
                            return None;
                        }
                        if matches!(r, Register::ESP | Register::EBP) && v == Hv::Unk {
                            return None;
                        }
                        regs.insert(r, v);
                    }
                    OpKind::Memory => match addr(&regs, &i) {
                        Some(Hv::Sp(k)) => {
                            mem.insert(k, v);
                            if k > 0 {
                                stores.push((k, v));
                            }
                        }
                        Some(_) => {}
                        None if matches!(i.memory_segment(), Register::FS | Register::GS) => {}
                        None => return None,
                    },
                    _ => return None,
                }
            }
            M::Add | M::Sub if i.op0_kind() == OpKind::Register => {
                let r = i.op0_register();
                let Hv::C(c) = val(&regs, &mem, 1) else {
                    if matches!(r, Register::ESP | Register::EBP) {
                        return None;
                    }
                    regs.insert(r.full_register32(), Hv::Unk);
                    continue;
                };
                let d = if m == M::Add {
                    c as u32 as i32 as i64
                } else {
                    -(c as u32 as i32 as i64)
                };
                let v = add(reg(&regs, r), d);
                if matches!(r, Register::ESP | Register::EBP) && v == Hv::Unk {
                    return None;
                }
                regs.insert(r.full_register32(), v);
            }
            M::Xor | M::And | M::Or | M::Add | M::Sub | M::Not | M::Neg => match i.op0_kind() {
                OpKind::Register => {
                    let r = i.op0_register().full_register32();
                    if matches!(r, Register::ESP | Register::EBP) {
                        return None;
                    }
                    regs.insert(r, Hv::Unk);
                }
                OpKind::Memory => {
                    if let Some(Hv::Sp(k)) = addr(&regs, &i) {
                        mem.insert(k, Hv::Unk);
                    }
                }
                _ => return None,
            },
            _ => return None,
        }
    }
    None
}

/// MSVC's shared epilogues, which take down their caller's frame and
/// return past it (`__EH_epilog3`, `__SEH_epilog4`: `mov ecx, [ebp-0xc]`
/// (or `-0x10`); `mov fs:[0], ecx`; `pop ecx`; ...; `mov esp, ebp`; `pop
/// ebp`; `push ecx`; `ret`), and their `_GS` forms (the cookie checked,
/// then a jump to one): recognised by their code.
/// A 32-bit Windows helper that sets up or tears down its caller's frame
/// (`frame_helper`, `frame_epilogue_helper`): C can't say what it does,
/// so `export-c --asm` keeps it as assembly (change 495).
pub(crate) fn is_frame_helper(ctx: &Ctx, t: u64) -> bool {
    ctx.pe
        && ctx.ptr == 4
        && (frame_helper(ctx, t, &[Some(0x40_1000), Some(0x10)]).is_some() || frame_epilogue_helper(ctx, t))
}

fn frame_epilogue_helper(ctx: &Ctx, t: u64) -> bool {
    let Some(c) = (ctx.code_from)(t, 20) else { return false };
    if c.len() < 20 {
        return false;
    }
    let plain = |c: &[u8]| {
        c[0..2] == [0x8b, 0x4d]
            && matches!(c[2], 0xf4 | 0xf0)
            && c[3..10] == [0x64, 0x89, 0x0d, 0, 0, 0, 0]
            && c[10] == 0x59
            && c[14..20] == [0x5b, 0x8b, 0xe5, 0x5d, 0x51, 0xc3]
    };
    if plain(&c) {
        return true;
    }
    // `mov ecx, [ebp-0x10]; xor ecx, ebp; call check_cookie; jmp epilogue`.
    if c[0..5] == [0x8b, 0x4d, 0xf0, 0x33, 0xcd] && c[5] == 0xe8 && c[10] == 0xe9 {
        let to = (t + 15).wrapping_add(i32::from_le_bytes([c[11], c[12], c[13], c[14]]) as i64 as u64) & 0xffff_ffff;
        return (ctx.code_from)(to, 20).is_some_and(|d| d.len() >= 20 && plain(&d));
    }
    false
}

/// Statements for a frame helper's effect, in the caller: stores into its
/// stack, then ebp and esp. Offsets in `e` are relative to the helper's
/// stack pointer on entry, which is the caller's minus 4.
fn frame_effect_stmts(e: &FrameEffect) -> Vec<StmtKind> {
    let sp = || Expr::reg(RSP);
    let bp = || Expr::reg(RBP);
    let at = |base: Expr, k: i64| -> Expr {
        if k == 0 {
            base
        } else {
            Expr::bin(BinOp::Add, base, Expr::c(k as u64, 4), 4)
        }
    };
    let value = |v: Hv| -> Option<Expr> {
        match v {
            Hv::Sp(j) => Some(at(sp(), j - 4)),
            Hv::Bp(j) => Some(at(bp(), j)),
            Hv::C(c) => Some(Expr::c(c, 4)),
            Hv::MemBp(j) => Some(Expr::load(at(bp(), j), 4)),
            Hv::Unk => None,
        }
    };
    let mut out = Vec::new();
    for &(k, v) in &e.stores {
        if let Some(x) = value(v) {
            out.push(StmtKind::Store(at(sp(), k - 4), x, 4));
        }
    }
    match e.sp {
        // The new esp depends on the old ebp: set it first, then ebp
        // from it.
        Hv::Bp(k) => {
            out.push(StmtKind::Assign(Loc::Reg(RSP), at(bp(), k)));
            let nbp = match e.bp {
                Hv::MemBp(j) => Expr::load(at(sp(), j - k), 4),
                Hv::Bp(j) => at(sp(), j - k),
                Hv::Sp(_) | Hv::C(_) | Hv::Unk => return out,
            };
            out.push(StmtKind::Assign(Loc::Reg(RBP), nbp));
        }
        Hv::Sp(k) => {
            if let Some(nbp) = value(e.bp) {
                out.push(StmtKind::Assign(Loc::Reg(RBP), nbp));
            }
            out.push(StmtKind::Assign(Loc::Reg(RSP), at(sp(), k - 4)));
        }
        _ => {}
    }
    out
}

/// Lift the whole function to blocks.
/// Stack clash protection (`-fstack-clash-protection`, on by default in
/// several distributions' GCC) grows a large frame a page at a time,
/// touching each page:
///
/// ```text
/// lea r11, [rsp-0x4000]
/// L: sub rsp, 0x1000
///    or qword [rsp], 0
///    cmp rsp, r11
///    jne L
/// ```
///
/// and a lone `or qword [rsp+d], 0` touches the last. None of it is the
/// source's: the loop is the stack grown by 0x4000 at once (`Some(n)` at
/// its `sub`), the rest nothing (`None`).
fn stack_probes(d: &Decoded, addrs: &[u64]) -> HashMap<u64, Option<u64>> {
    let mut out = HashMap::default();
    let sp = |r: Register| matches!(r, Register::RSP | Register::ESP);
    let imm = |i: &Instruction| {
        matches!(
            i.op1_kind(),
            OpKind::Immediate8to32
                | OpKind::Immediate32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
                | OpKind::Immediate8
        )
        .then(|| i.immediate(1))
    };
    // `or [rsp+d], 0`: a touch.
    let touch = |i: &Instruction| {
        i.mnemonic() == Mnemonic::Or
            && i.op0_kind() == OpKind::Memory
            && sp(i.memory_base())
            && i.memory_index() == Register::None
            && imm(i) == Some(0)
    };
    for (k, &a) in addrs.iter().enumerate() {
        let i = &d.insns[&a];
        let next = |n: usize| addrs.get(k + n).map(|x| (*x, &d.insns[x]));
        if i.mnemonic() == Mnemonic::Lea
            && i.op0_kind() == OpKind::Register
            && sp(i.memory_base())
            && i.memory_index() == Register::None
            && let Some((l, sub)) = next(1)
            && let Some((o, or)) = next(2)
            && let Some((c, cmp)) = next(3)
            && let Some((j, jne)) = next(4)
        {
            let r = i.op0_register();
            let size = (i.memory_displacement64() as i64).wrapping_neg();
            let grows = sub.mnemonic() == Mnemonic::Sub
                && sub.op0_kind() == OpKind::Register
                && sp(sub.op0_register())
                && imm(sub).is_some_and(|p| p > 0);
            let compares = cmp.mnemonic() == Mnemonic::Cmp
                && cmp.op0_kind() == OpKind::Register
                && cmp.op1_kind() == OpKind::Register
                && ((sp(cmp.op0_register()) && cmp.op1_register() == r)
                    || (cmp.op0_register() == r && sp(cmp.op1_register())));
            let loops = jne.mnemonic() == Mnemonic::Jne && jne.near_branch_target() == l;
            if size > 0 && grows && touch(or) && compares && loops {
                out.insert(l, Some(size as u64));
                out.insert(o, None);
                out.insert(c, None);
                out.insert(j, None);
            }
            continue;
        }
        // A lone touch, its flags unread (the next instruction sets them
        // again or doesn't look).
        if touch(i) && !out.contains_key(&a) {
            let reads = next(1).is_some_and(|(_, n)| {
                n.flow_control() == FlowControl::ConditionalBranch
                    || matches!(
                        n.mnemonic(),
                        Mnemonic::Adc
                            | Mnemonic::Sbb
                            | Mnemonic::Pushf
                            | Mnemonic::Pushfq
                            | Mnemonic::Lahf
                    )
                    || format!("{:?}", n.mnemonic()).starts_with("Set")
                    || format!("{:?}", n.mnemonic()).starts_with("Cmov")
            });
            if !reads {
                out.insert(a, None);
            }
        }
    }
    out
}

/// Whether `dynamic_probes` finds any (for the function's notes).
pub fn has_dynamic_probes(d: &Decoded) -> bool {
    let addrs: Vec<u64> = d.insns.keys().copied().collect();
    !dynamic_probes(d, &addrs).0.is_empty()
}

type DynProbes = (HashMap<u64, Option<(Register, bool)>>, HashMap<u64, u64>);

/// Stack clash protection for memory taken at run time (`alloca`, a
/// variable-length array): the stack pointer moved down a page at a time
/// to a target worked out before, each page touched, then the rest:
///
/// ```text
///    mov rsi, rsp; sub rsi, rdx      (rdx: the size's whole pages)
///    cmp rsp, rsi
///    jne L                           (or `je back`, the loop next)
///    ...
/// L: sub rsp, 0x1000
///    or qword [rsp+0xff8], 0
///    cmp rsp, rsi
///    je back / jne L
/// back:
///    and eax, 0xfff; sub rsp, rax    (the rest, under a page)
///    test rax, rax; jne P            (P: or qword [rsp+rax-8], 0)
/// ```
///
/// None of it is the source's: the stack pointer is the target at once.
/// The first `cmp` becomes `rsp -= rax` (`true`: the whole size, which the
/// register still holds there), with the rest's `sub` and its page touched
/// nothing, or `rsp = rsi` (`false`) where the rest isn't taken that way.
/// The branches to the loop and to P jump past them; the loop's own
/// instructions are nothing but a jump back to its start, so nothing
/// reaches it. The second map: those branches and where they go.
fn dynamic_probes(d: &Decoded, addrs: &[u64]) -> DynProbes {
    let mut out = HashMap::default();
    let mut heads = HashMap::default();
    let sp = |r: Register| matches!(r, Register::RSP | Register::ESP);
    let other = |i: &Instruction| -> Option<Register> {
        if i.mnemonic() != Mnemonic::Cmp
            || i.op0_kind() != OpKind::Register
            || i.op1_kind() != OpKind::Register
        {
            return None;
        }
        match (sp(i.op0_register()), sp(i.op1_register())) {
            (true, false) => Some(i.op1_register()),
            (false, true) => Some(i.op0_register()),
            _ => None,
        }
    };
    for (k, &a) in addrs.iter().enumerate() {
        let i = &d.insns[&a];
        // (The loop's own `cmp` is one too.)
        if out.contains_key(&a) {
            continue;
        }
        let Some(r) = other(i) else { continue };
        let Some(&j) = addrs.get(k + 1) else { continue };
        let jne = &d.insns[&j];
        // The loop elsewhere (`jne L`), or next (`je back`).
        let (l, back) = match jne.mnemonic() {
            Mnemonic::Jne => (jne.near_branch_target(), jne.next_ip()),
            Mnemonic::Je => (jne.next_ip(), jne.near_branch_target()),
            _ => continue,
        };
        let mut at = d.insns.range(l..).map(|(x, ins)| (*x, ins));
        let (Some((ls, sub)), Some((lo, or)), Some((lc, cmp)), Some((lj, br))) =
            (at.next(), at.next(), at.next(), at.next())
        else {
            continue;
        };
        let grows = sub.mnemonic() == Mnemonic::Sub
            && sub.op0_kind() == OpKind::Register
            && sp(sub.op0_register())
            && sub.op1_kind() != OpKind::Register;
        let touches = or.mnemonic() == Mnemonic::Or
            && or.op0_kind() == OpKind::Memory
            && sp(or.memory_base());
        let again = other(cmp) == Some(r);
        let ends = matches!(br.mnemonic(), Mnemonic::Je | Mnemonic::Jne);
        // (Not the loop's own `cmp` and branch: a frame's probes, `L: sub
        // rsp, 0x1000; or [rsp], 0; cmp rsp, r11; jne L`, `stack_probes`'.)
        if !(grows && touches && again && ends) || lc == a {
            continue;
        }
        out.insert(a, Some((r, false)));
        out.insert(j, None);
        heads.insert(j, back);
        // The rest, under a page, after the loop (`and eax, 0xfff; sub rsp,
        // rax`, then that last page touched if there is a rest): the
        // stack pointer down by the whole size at once, which the register
        // still holds at the `cmp`.
        let mut after = d.insns.range(back..).map(|(x, ins)| (*x, ins)).peekable();
        // (`mov rax, rdx` first: the size in rdx.)
        let mut held = None;
        if let Some((_, m)) = after.peek()
            && m.mnemonic() == Mnemonic::Mov
            && m.op0_kind() == OpKind::Register
            && m.op1_kind() == OpKind::Register
            && m.op0_register().size() == 8
            && m.op1_register().size() == 8
            && !sp(m.op1_register())
        {
            held = Some((m.op0_register(), m.op1_register()));
            after.next();
        }
        if let (Some((_, and)), Some((xs, rest))) = (after.next(), after.next())
            && and.mnemonic() == Mnemonic::And
            && and.op0_kind() == OpKind::Register
            && matches!(
                and.op1_kind(),
                OpKind::Immediate32
                    | OpKind::Immediate8to32
                    | OpKind::Immediate32to64
                    | OpKind::Immediate8to64
            )
            && and.immediate(1) == 0xfff
            && rest.mnemonic() == Mnemonic::Sub
            && rest.op0_kind() == OpKind::Register
            && sp(rest.op0_register())
            && rest.op1_kind() == OpKind::Register
            && rest.op1_register().full_register() == and.op0_register().full_register()
        {
            let size = rest.op1_register().full_register();
            let at_cmp = match held {
                Some((to, from)) if to == size => from,
                Some(_) => Register::None,
                None => size,
            };
            if at_cmp != Register::None {
                out.insert(a, Some((at_cmp, true)));
                out.insert(xs, None);
            }
            // (`test rax, rax; jne P` ... `P: or qword [rsp+rax-8], 0`.)
            if let (Some((ta, t)), Some((ja, jt))) = (after.next(), after.next())
                && t.mnemonic() == Mnemonic::Test
                && jt.mnemonic() == Mnemonic::Jne
                && let Some(o) = d.insns.get(&jt.near_branch_target())
                && o.mnemonic() == Mnemonic::Or
                && o.op0_kind() == OpKind::Memory
                && sp(o.memory_base())
                && o.memory_index().full_register() == size
            {
                out.insert(jt.near_branch_target(), None);
                out.insert(ta, None);
                out.insert(ja, None);
                heads.insert(ja, jt.next_ip());
            }
        }
        for x in [ls, lo, lc, lj] {
            out.insert(x, None);
        }
        heads.insert(lj, l);
        // (`je back; jmp L`: the jump back too.)
        if br.mnemonic() == Mnemonic::Je
            && let Some((lb, b)) = at.next()
            && b.mnemonic() == Mnemonic::Jmp
            && b.near_branch_target() == l
        {
            out.insert(lb, None);
            heads.insert(lb, l);
        }
    }
    (out, heads)
}

/// The x87 rounding switched to truncation around a conversion to an
/// integer, as compilers do for a C cast (`fnstcw [a]; ...; fldcw [b];
/// fistp [c]; fldcw [a]`): those `fnstcw` and `fldcw`, whose conversion
/// a C cast already says (switch `KIRE_X87_CW_KEEP`).
/// `movlpd`/`movlps` loads to a register whose 16 bytes were written a
/// few instructions before, in a straight run no jump comes into (gcc's
/// `movdqu xmm0, [rbx+0x40]; ... movlpd xmm0, [rbx]` before a 16-byte
/// store): the high half kept is one the code put there. Elsewhere
/// (MSVC's math routines' `movlpd xmm7, [c]`) it is whatever the register
/// held, which in C is a variable never set: the load alone, as before.
/// Change 728.
fn merging_low_loads(d: &Decoded, addrs: &[u64]) -> crate::hmap::HashSet<u64> {
    use Mnemonic as M;
    let mut out = crate::hmap::HashSet::default();
    if crate::switches::on("KIRE_VECTOR_ARG_HALVES_OFF") {
        return out;
    }
    let targets: crate::hmap::HashSet<u64> = d
        .insns
        .values()
        .filter(|i| {
            matches!(i.flow_control(), FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch)
                && is_near(i)
        })
        .map(|i| i.near_branch_target())
        .collect();
    for k in 0..addrs.len() {
        let ins = &d.insns[&addrs[k]];
        if !matches!(ins.mnemonic(), M::Movlpd | M::Movlps)
            || ins.op_kind(0) != OpKind::Register
            || ins.op_kind(1) != OpKind::Memory
        {
            continue;
        }
        let r = ins.op_register(0);
        for j in (k.saturating_sub(12)..k).rev() {
            if targets.contains(&addrs[j + 1]) {
                break;
            }
            let p = &d.insns[&addrs[j]];
            if p.next_ip() != addrs[j + 1] || p.flow_control() != FlowControl::Next {
                break;
            }
            if p.op_count() >= 1 && p.op_kind(0) == OpKind::Register && p.op_register(0) == r {
                let whole = match p.mnemonic() {
                    M::Movaps | M::Movapd | M::Movups | M::Movupd | M::Movdqa | M::Movdqu => true,
                    M::Pxor | M::Xorps | M::Xorpd => p.op_kind(1) == OpKind::Register && p.op_register(1) == r,
                    _ => false,
                };
                if whole {
                    out.insert(addrs[k]);
                }
                break;
            }
        }
    }
    out
}

/// `movss xmm0, xmm1` (or `movsd`) after which more than the part moved is
/// read of xmm0, in the same straight run, xmm0 written whole before it
/// there: the two halves of a pair each worked out apart. MinGW zlib's
/// `flush_pending`, `avail_out -= len; total_out += len;` at once: `paddd
/// xmm0, xmm6; psubd xmm1, xmm6; movss xmm0, xmm1; movq [rbx+0x18], xmm0`
/// had taken `len` off both. Change 976, `KIRE_MERGING_MOVES_OFF`.
fn merging_moves(d: &Decoded, addrs: &[u64]) -> crate::hmap::HashSet<u64> {
    use Mnemonic as M;
    let mut out = crate::hmap::HashSet::default();
    if crate::switches::on("KIRE_MERGING_MOVES_OFF") {
        return out;
    }
    let targets: crate::hmap::HashSet<u64> =
        d.insns.values().filter(|i| i.is_jcc_short_or_near() || is_near(i)).map(|i| i.near_branch_target()).collect();
    let next = |j: usize| -> Option<&Instruction> {
        let a = addrs.get(j + 1)?;
        let p = &d.insns[&addrs[j]];
        (p.next_ip() == *a && p.flow_control() == FlowControl::Next && !targets.contains(a)).then(|| &d.insns[a])
    };
    // An instruction on all of an xmm register, or on more than its lowest
    // number: `paddd`, `movdqa`, `addps`.
    let packed = |i: &Instruction| {
        !matches!(i.mnemonic(), M::Pxor | M::Movd)
            && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && i.op_register(k).is_xmm())
            && {
                let n = format!("{:?}", i.mnemonic());
                n.starts_with('P')
                    || n.ends_with("ps")
                    || n.ends_with("pd")
                    || matches!(i.mnemonic(), M::Movdqa | M::Movdqu)
            }
    };
    let writes = |i: &Instruction, r: Register| {
        i.op_count() >= 1
            && i.op_kind(0) == OpKind::Register
            && i.op_register(0) == r
            && !matches!(i.mnemonic(), M::Ucomiss | M::Comiss | M::Ucomisd | M::Comisd | M::Ptest)
    };
    for k in 0..addrs.len() {
        let ins = &d.insns[&addrs[k]];
        if !matches!(ins.mnemonic(), M::Movss | M::Movsd)
            || ins.op_count() != 2
            || ins.op_kind(0) != OpKind::Register
            || ins.op_kind(1) != OpKind::Register
        {
            continue;
        }
        let r = ins.op_register(0);
        let mut before = false;
        for j in (k.saturating_sub(24)..k).rev() {
            if next(j).is_none() {
                break;
            }
            let p = &d.insns[&addrs[j]];
            if writes(p, r) {
                before = packed(p);
                break;
            }
        }
        // (The last write before it by address, over the jumps between: two
        // floats loaded, `movsd xmm0, [rsi]; je ...; movss xmm0, xmm1`,
        // too. Change 1050, `KIRE_MERGE_IN_BLOCK`.)
        let far = !before
            && ins.mnemonic() == M::Movss
            && !crate::switches::on("KIRE_MERGE_IN_BLOCK")
            && (k.saturating_sub(24)..k)
                .rev()
                .map(|j| &d.insns[&addrs[j]])
                .take_while(|p| matches!(p.flow_control(), FlowControl::Next | FlowControl::ConditionalBranch))
                .find(|p| writes(p, r))
                .is_some_and(|p| packed(p) || matches!(p.mnemonic(), M::Movsd | M::Movq) && p.op_kind(1) == OpKind::Memory);
        if !before && !far {
            continue;
        }
        for j in (k..k + 12).take_while(|_| before) {
            let Some(p) = next(j) else { break };
            let reads = (0..p.op_count()).any(|o| p.op_kind(o) == OpKind::Register && p.op_register(o) == r && (o > 0 || p.op_count() > 1));
            if reads {
                if packed(p) || p.mnemonic() == M::Movq && ins.mnemonic() == M::Movss {
                    out.insert(addrs[k]);
                }
                break;
            }
        }
        // (Or read past a jump: on some path from here, the first that
        // reads it. `ImVec2(x + 2 * t, y - 2 * t)` put into a vector there
        // may be no room in, Dear ImGui's `RenderCheckMark`, whose `y` was
        // whatever came with `x`. Change 1050, `KIRE_MERGE_IN_BLOCK`.)
        if !out.contains(&addrs[k]) && !crate::switches::on("KIRE_MERGE_IN_BLOCK") {
            let mut work = vec![ins.next_ip()];
            let mut seen = crate::hmap::HashSet::default();
            while let Some(a) = work.pop() {
                if seen.len() >= 48 || !seen.insert(a) {
                    continue;
                }
                let Some(p) = d.insns.get(&a) else { continue };
                let src = (1..p.op_count()).any(|o| p.op_kind(o) == OpKind::Register && p.op_register(o) == r);
                let dst = p.op_count() > 1 && p.op_kind(0) == OpKind::Register && p.op_register(0) == r;
                if src || dst {
                    // (`xorps xmm0, xmm0`, `movaps xmm0, ...`: written, not
                    // read.)
                    let whole = match p.mnemonic() {
                        M::Pxor | M::Xorps | M::Xorpd => dst && src,
                        M::Movaps | M::Movapd | M::Movups | M::Movupd | M::Movdqa | M::Movdqu | M::Movq | M::Movd => !src,
                        _ => false,
                    };
                    // (`unpcklps` puts together the first of each.)
                    let first = p.mnemonic() == M::Unpcklps;
                    if !whole && !first && (packed(p) || src && p.mnemonic() == M::Movq && ins.mnemonic() == M::Movss) {
                        out.insert(addrs[k]);
                        break;
                    }
                    continue;
                }
                match p.flow_control() {
                    FlowControl::Next => work.push(p.next_ip()),
                    FlowControl::ConditionalBranch => work.extend([p.next_ip(), p.near_branch_target()]),
                    FlowControl::UnconditionalBranch => work.push(p.near_branch_target()),
                    _ => {}
                }
            }
        }
    }
    out
}

fn truncating_cw(d: &Decoded, addrs: &[u64]) -> crate::hmap::HashSet<u64> {
    use Mnemonic as M;
    let mut out = crate::hmap::HashSet::default();
    if crate::switches::on("KIRE_X87_CW_KEEP") {
        return out;
    }
    let m = |i: usize| {
        addrs
            .get(i)
            .and_then(|a| d.insns.get(a))
            .map(|x| x.mnemonic())
    };
    for k in 0..addrs.len() {
        if m(k) != Some(M::Fldcw) {
            continue;
        }
        // The conversion right after, then the rounding set back.
        let Some(f) = (k + 1..k + 4).find(|&j| matches!(m(j), Some(M::Fist | M::Fistp))) else {
            continue;
        };
        let Some(back) = (f + 1..f + 4).find(|&j| m(j) == Some(M::Fldcw)) else {
            continue;
        };
        out.insert(addrs[k]);
        out.insert(addrs[back]);
        // The control word stored before (where the old one is kept).
        if let Some(st) = (k.saturating_sub(16)..k)
            .rev()
            .find(|&j| matches!(m(j), Some(M::Fnstcw | M::Fstcw)))
        {
            out.insert(addrs[st]);
        }
    }
    // Other stores of the control word (on a path that jumps to the
    // conversion) to where only those loads read it back.
    let key = |i: &Instruction| (i.memory_base(), i.memory_index(), i.memory_displacement64());
    let insn = |a: &u64| d.insns.get(a);
    let mut kept = crate::hmap::HashSet::default();
    let mut gone = crate::hmap::HashSet::default();
    for a in addrs {
        if let Some(i) = insn(a)
            && i.mnemonic() == M::Fldcw
        {
            if out.contains(a) {
                gone.insert(key(i));
            } else {
                kept.insert(key(i));
            }
        }
    }
    for a in addrs {
        if let Some(i) = insn(a)
            && matches!(i.mnemonic(), M::Fnstcw | M::Fstcw)
            && gone.contains(&key(i))
            && !kept.contains(&key(i))
        {
            out.insert(*a);
        }
    }
    out
}

/// The x87 loop working out a remainder, `L: fprem; fnstsw ax; test ah, 4;
/// jne L` (or `sahf; jp L`), which gcc writes for `fmod`: `fprem` takes at
/// most 63 bits of the quotient off at a time, and says in the status word
/// whether there is more. The loop's address for its `fprem`, whose
/// statement is then the whole remainder; `None` for the rest of it, and
/// for its branch the address after. It had been `__asm("fprem")`, the
/// values it reads and writes lost (Lua's `luaV_modf`). Change 976,
/// `KIRE_FPREM_AS_ASM`.
fn remainder_loops(d: &Decoded, addrs: &[u64]) -> HashMap<u64, FpRem> {
    use Mnemonic as M;
    let mut out = HashMap::default();
    if crate::switches::on("KIRE_FPREM_AS_ASM") {
        return out;
    }
    for (k, &a) in addrs.iter().enumerate() {
        if d.insns[&a].mnemonic() != M::Fprem {
            continue;
        }
        // What follows it, up to the branch back.
        let rest: Vec<&Instruction> = addrs[k + 1..]
            .iter()
            .take(5)
            .map(|x| &d.insns[x])
            .filter(|i| i.mnemonic() != M::Wait)
            .collect();
        let [sw, test, back, ..] = rest[..] else {
            continue;
        };
        let to_ax = matches!(sw.mnemonic(), M::Fnstsw | M::Fstsw)
            && sw.op0_kind() == OpKind::Register
            && sw.op0_register() == Register::AX;
        let bit = match test.mnemonic() {
            M::Test => {
                test.op0_kind() == OpKind::Register
                    && test.op1_kind() == OpKind::Immediate8
                    && test.op0_register() == Register::AH
                    && test.immediate8() == 4
                    && back.condition_code() == ConditionCode::ne
            }
            M::Sahf => back.condition_code() == ConditionCode::p,
            _ => false,
        };
        if !to_ax || !bit || !is_near(back) || back.near_branch_target() != a {
            continue;
        }
        out.insert(a, FpRem::Whole);
        for x in addrs[k + 1..].iter().take_while(|&&x| x < back.ip()) {
            out.insert(*x, FpRem::Rest);
        }
        out.insert(back.ip(), FpRem::Back(back.next_ip()));
    }
    out
}

/// A part of a remainder's loop (`remainder_loops`).
#[derive(Clone, Copy)]
enum FpRem {
    Whole,
    Rest,
    Back(u64),
}

pub fn lift(d: &Decoded, bits: u32, conv: Conv, ctx: &Ctx) -> (Vec<Block>, Vec<(u64, String)>) {
    let mut lifter = Lifter::new(bits, conv, ctx);
    // `long double`s, where one is read or written, or a callee gives one.
    // (Else `double`s: `fprem` for `fmod(m, n)`, GCC's way in 64-bit code
    // too.) Change 1045.
    lifter.long_double = conv == Conv::SysV
        && bits == 64
        && !crate::switches::on("KIRE_LONG_DOUBLE_OFF")
        && d.insns.values().any(is_x87)
        && d.insns.values().any(|ins| {
            is_x87(ins) && ins.memory_size() == iced_x86::MemorySize::Float80
                || ins.flow_control() == FlowControl::Call
                    && ctx.callee_proto(&lifter.callee(ins)).is_some_and(|p| p.ret.is_x87(conv))
        });
    // (A prototype saying the call returns a float; one saying it
    // doesn't may be a guess of the analysis, and is left to the code.)
    let fpu = if bits == 32 && !crate::switches::on("KIRE_X87_PROTO_RESULT_OFF") {
        let returns_float = |a: u64| {
            d.insns.get(&a).is_some_and(|ins| {
                let c = lifter.callee(ins);
                ctx.callee_proto(&c)
                    .is_some_and(|p| !p.ret.is_void() && p.ret.is_float())
            })
        };
        let helper = |a: u64| {
            d.insns
                .get(&a)
                .filter(|ins| ins.op0_kind() == OpKind::NearBranch32)
                .and_then(|ins| {
                    x87_helper(ctx, ins.near_branch_target())
                        .map(|h| (h.1, 1))
                        .or_else(|| x87_ftol(ctx, ins.near_branch_target()).map(|_| (1, 0)))
                })
        };
        fpu_depths_with(d, d.start, &[], &returns_float, &helper)
    } else if lifter.long_double() {
        let returns_long = |a: u64| {
            d.insns.get(&a).is_some_and(|ins| {
                let c = lifter.callee(ins);
                ctx.callee_proto(&c).is_some_and(|p| p.ret.is_x87(conv))
            })
        };
        fpu_depths_with(d, d.start, &[], &returns_long, &|_| None)
    } else {
        fpu_depths(d, d.start, &[])
    };
    let mut blocks = super::lift::Blocks::default();
    let mut texts = Vec::new();
    // The entry block first: parts below the start (a `.cold` part) go
    // after the rest.
    let mut addrs: Vec<u64> = d.insns.range(d.start..).map(|(a, _)| *a).collect();
    addrs.extend(d.insns.range(..d.start).map(|(a, _)| *a));
    let probes = stack_probes(d, &addrs);
    let (dyn_probes, dyn_heads) = dynamic_probes(d, &addrs);
    let remainders = remainder_loops(d, &addrs);
    lifter.cw_nops = truncating_cw(d, &addrs);
    lifter.low_merges = merging_low_loads(d, &addrs);
    lifter.low_moves = merging_moves(d, &addrs);
    // Bytes pushed since the last call (32-bit), for calls to functions
    // that pop their arguments.
    let mut pushed: u32 = 0;
    // Bytes pushed since the last call, whatever it took.
    let mut since_call: u32 = 0;
    // Registers loaded from an import slot (`mov esi, [__imp_X]` ...
    // `call esi`).
    let mut reg_slots: HashMap<Register, u64> = HashMap::default();
    // The values pushed since the last call (constants), for frame helpers.
    let mut push_vals: Vec<Option<u64>> = Vec::new();
    // Callee-saved registers written so far (in address order): a push of
    // one not yet written saves the caller's value, and is no argument
    // (MSVC's `push ebx; push esi; push edi` before it pushes a call's
    // arguments: a callee that pops what was pushed pops those not).
    // (Only before the first call: a push of one around a call later is
    // as likely kept for after it, `push esi; push edi; call eax; pop edi;
    // pop esi`, as the C library's catch helpers do.)
    let mut saved_written: crate::hmap::HashSet<Register> = Default::default();
    let mut call_seen = false;
    let mut in_prologue = true;
    let saves_off = crate::switches::on("KIRE_PUSH_SAVES_OFF");
    // (`xor edx, edx` kept in mind past instructions that leave edx alone,
    // to the `div` it was for: `xor edx, edx; mov esi, ebx; div esi`.)
    let mut info = iced_x86::InstructionInfoFactory::new();
    let carry_zero = !crate::switches::on("KIRE_DIV_ZERO_CARRY_OFF");
    // (32-bit: the bytes pushed and not yet taken where a jump or a fall
    // goes into a block, for each block: kept into it when every way in
    // seen so far agrees. MSVC's paths that push `this` each, then meet at
    // one `call eax`, a COM `Release`.)
    let carry = bits == 32 && !crate::switches::on("KIRE_CARRIED_PUSHES_OFF");
    let mut carried: HashMap<u64, Option<(u32, u32, u32)>> = HashMap::default();
    for (k, &a) in addrs.iter().enumerate() {
        let ins = &d.insns[&a];
        if carry && k > 0 {
            let p = &d.insns[&addrs[k - 1]];
            // (Only what was pushed since the last call: arguments under
            // way. What calls left is the caller's to pop later.)
            // (Two ways in at least: a loop's head, its way back not seen
            // yet, gets nothing, where saves the code can't tell from
            // arguments may be outstanding.)
            let into = |t: u64, carried: &mut HashMap<u64, Option<(u32, u32, u32)>>| {
                let (p, s) = (since_call.min(pushed), since_call);
                carried
                    .entry(t)
                    .and_modify(|e| match e {
                        Some((ep, es, n)) if (*ep, *es) == (p, s) => *n += 1,
                        _ => *e = None,
                    })
                    .or_insert(Some((p, s, 1)));
            };
            match p.flow_control() {
                FlowControl::UnconditionalBranch if is_near(p) => into(p.near_branch_target(), &mut carried),
                FlowControl::ConditionalBranch if is_near(p) => {
                    into(p.near_branch_target(), &mut carried);
                    if a == p.next_ip() {
                        into(a, &mut carried);
                    }
                }
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall if a == p.next_ip() => {
                    into(a, &mut carried)
                }
                _ => {}
            }
        }
        if blocks.starts_at(a, &d.leaders) {
            pushed = 0;
            since_call = 0;
            if carry && let Some(Some((p, s, n))) = carried.get(&a)
                && *n >= 2
            {
                pushed = *p;
                since_call = *s;
            }
            push_vals.clear();
            blocks.start(a, k == 0 || addrs[k - 1] < a);
            lifter.rdx_extends = None;
        }
        texts.push((a, lifter.text(ins)));
        lifter.fpu_depth = fpu.get(&a).copied().unwrap_or(0);
        let zero_before = lifter.rdx_extends;
        let mut stmts = lifter.lift(ins);
        // (A call after which the x87 stack is one deeper: its result is
        // the new top, whatever a summary says, which can't see results
        // there; Lua's `luaL_optnumber`. Change 488,
        // `KIRE_X87_RESULT_DEPTH_OFF`.)
        if (bits == 32 || lifter.long_double())
            && ins.flow_control() == FlowControl::Call
            && !crate::switches::on("KIRE_X87_RESULT_DEPTH_OFF")
            && let Some(next) = addrs.get(k + 1)
            && fpu.get(next).copied() == Some(lifter.fpu_depth + 1)
            && (0..8).contains(&lifter.fpu_depth)
        {
            for s in &mut stmts {
                if let StmtKind::Call { ret, .. } = &mut s.kind
                    && *ret == Some(Loc::Reg(RAX))
                {
                    *ret = Some(Loc::Reg(FPU0 + lifter.fpu_depth as u8));
                }
            }
        }
        if carry_zero
            && zero_before == Some(false)
            && lifter.rdx_extends.is_none()
            && ins.flow_control() == iced_x86::FlowControl::Next
            && !matches!(ins.mnemonic(), Mnemonic::Div | Mnemonic::Idiv)
            && !info.info(ins).used_registers().iter().any(|u| {
                u.register().full_register32() == Register::EDX
                    && !matches!(
                        u.access(),
                        iced_x86::OpAccess::Read
                            | iced_x86::OpAccess::CondRead
                            | iced_x86::OpAccess::NoMemAccess
                    )
            })
        {
            lifter.rdx_extends = zero_before;
        }
        // Stack clash protection's probes: the stack grown at once.
        match probes.get(&a) {
            Some(Some(n)) => {
                stmts = vec![Stmt::new(
                    StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(
                            BinOp::Sub,
                            Expr::reg(RSP),
                            Expr::c(*n, lifter.full()),
                            lifter.full(),
                        ),
                    ),
                    a,
                )];
            }
            Some(None) => stmts.clear(),
            None => {}
        }
        match dyn_probes.get(&a) {
            // The stack pointer at the target at once.
            Some(Some((r, by))) => {
                let v = if *by {
                    Expr::bin(BinOp::Sub, Expr::reg(RSP), Expr::reg(reg_no(*r)), 8)
                } else {
                    Expr::reg(reg_no(*r))
                };
                stmts = vec![Stmt::new(StmtKind::Assign(Loc::Reg(RSP), v), a)];
            }
            // The branches to the loop (and to the rest's page touched)
            // past it, the loop's own back to its start: nothing reaches
            // the loop, and what follows has the one way in (the stack
            // pointer worked out in one go reaches it).
            Some(None)
                if matches!(ins.mnemonic(), Mnemonic::Je | Mnemonic::Jne | Mnemonic::Jmp) =>
            {
                let to = dyn_heads.get(&a).copied().unwrap_or(a);
                stmts = vec![Stmt::new(StmtKind::Jump(to), a)];
            }
            Some(None) => stmts.clear(),
            None => {}
        }
        if let Some(part) = remainders.get(&a)
            && let (Some(x), Some(y)) = (lifter.st(0), lifter.st(1))
        {
            stmts = match part {
                FpRem::Whole => {
                    let v = Expr::Call(Box::new(Callee::Named("fmod".into())), vec![Expr::Loc(x), Expr::Loc(y)]);
                    vec![Stmt::new(StmtKind::Assign(x, v), a)]
                }
                FpRem::Rest => Vec::new(),
                FpRem::Back(next) => vec![Stmt::new(StmtKind::Jump(*next), a)],
            };
        }
        // Jump tables found while discovering.
        if let Some(targets) = d.tables.get(&a) {
            let target = lifter.jump_target(ins);
            stmts = vec![Stmt::new(
                StmtKind::IndirectJump(target, targets.clone()),
                a,
            )];
        } else if ins.flow_control() == FlowControl::IndirectBranch
            && !matches!(
                stmts.last().map(|s| &s.kind),
                Some(StmtKind::Call { tail: true, .. })
            )
        {
            let target = lifter.jump_target(ins);
            stmts = vec![Stmt::new(StmtKind::IndirectJump(target, Vec::new()), a)];
        }
        let is_call = matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        );
        let pushed_before_call = pushed;
        if is_call {
            call_seen = true;
            in_prologue = false;
        }
        // Control Flow Guard check (`call DWORD PTR [___guard_check_icall_fptr]`):
        // passes the target in ecx and neither consumes nor cleans up the stack
        // arguments already pushed for the indirect call that follows it.
        let is_cfg_check = bits == 32
            && is_call
            && !crate::switches::on("KIRE_GUARD_CALLS_KEPT")
            && ins.op0_kind() == OpKind::Memory
            && ins.memory_base() == Register::None
            && ins.memory_index() == Register::None
            && ctx
                .guard_ptrs
                .is_some_and(|(check, _)| check != 0 && ins.memory_displacement64() == check);
        if bits == 32 && is_call && !is_cfg_check {
            let next = addrs.get(k + 1).and_then(|n| d.insns.get(n));
            // (The instructions after that, for a run of pops.)
            let after: Vec<&Instruction> = (k + 2..k + 6)
                .map_while(|j| addrs.get(j).and_then(|n| d.insns.get(n)))
                .collect();
            // (And on to the end of the block, for a cleanup of several
            // calls at once.)
            let ahead: Vec<&Instruction> = (k + 1..k + 40)
                .map_while(|j| addrs.get(j).filter(|a| !d.leaders.contains(a)).and_then(|n| d.insns.get(n)))
                .collect();
            let reg_slot = (ins.op0_kind() == OpKind::Register)
                .then(|| reg_slots.get(&ins.op0_register()).copied())
                .flatten();
            let helper = (ins.op0_kind() == OpKind::NearBranch32)
                .then(|| frame_helper(ctx, ins.near_branch_target(), &push_vals))
                .flatten();
            // Registers pushed right before the call and popped right
            // after it, in reverse (`push esi; push edi; call eax; pop edi;
            // pop esi`): kept across it, not its arguments.
            let kept = if crate::switches::on("KIRE_PUSH_SAVES_OFF") {
                0
            } else {
                let pops_after: Vec<Register> = next
                    .into_iter()
                    .chain(after.iter().copied())
                    .map_while(|n| {
                        (n.mnemonic() == Mnemonic::Pop && n.op0_kind() == OpKind::Register)
                            .then(|| n.op0_register())
                    })
                    .collect();
                let mut n = 0u32;
                for (j, r) in pops_after.iter().enumerate() {
                    let Some(p) = k
                        .checked_sub(j + 1)
                        .and_then(|i| addrs.get(i))
                        .and_then(|a| d.insns.get(a))
                    else {
                        break;
                    };
                    if p.mnemonic() == Mnemonic::Push
                        && p.op0_kind() == OpKind::Register
                        && p.op0_register() == *r
                    {
                        n += 4;
                    } else {
                        break;
                    }
                }
                n
            };
            let (pops, nargs) = match &helper {
                Some(_) => (0, Some(push_vals.len() as u32)),
                // (All pushed since the call before kept: the callee is
                // given nothing on the stack, and takes nothing off it.)
                None => call_cleanup(
                    ins,
                    next,
                    &after,
                    &ahead,
                    if kept > 0 && kept >= since_call {
                        0
                    } else {
                        pushed.saturating_sub(kept)
                    },
                    since_call,
                    reg_slot,
                    ctx,
                ),
            };
            // (The helper's call itself not kept: what it does to the
            // frame is followed; C that calls it, MSVC's `__EH_prolog3`
            // without its PDB and with it, had it rewrite the recompiled
            // function's frame, and its shared epilogue return past it.
            // Change 479, `KIRE_FRAME_HELPER_CALLS_KEPT`.)
            let drop_call = !crate::switches::on("KIRE_FRAME_HELPER_CALLS_KEPT")
                && (helper.is_some()
                    || (ins.op0_kind() == OpKind::NearBranch32
                        && frame_epilogue_helper(ctx, ins.near_branch_target())));
            if drop_call {
                for s in &mut stmts {
                    if matches!(s.kind, StmtKind::Call { tail: false, .. }) {
                        s.kind = StmtKind::Nop;
                    }
                }
            }
            if let Some(e) = &helper {
                for k in frame_effect_stmts(e) {
                    stmts.push(Stmt::new(k, a));
                }
            }
            for s in &mut stmts {
                if let StmtKind::Call { hints, .. } = &mut s.kind
                    && let Some(n) = nargs
                {
                    hints.nargs.get_or_insert(n as usize);
                }
            }
            // (Through a pointer, taking its arguments off: said, for the
            // C's cast, change 846.)
            if pops > 0 && ctx.pe && helper.is_none() && !crate::switches::on("KIRE_PTR_CALL_CONV_OFF") {
                for s in &mut stmts {
                    if let StmtKind::Call {
                        hints,
                        callee: Callee::Ptr(_),
                        tail: false,
                        ..
                    } = &mut s.kind
                    {
                        hints.callee_pops = Some(pops);
                        hints.pops_at = Some(a);
                    }
                }
            }
            if pops > 0 {
                stmts.push(Stmt::new(
                    StmtKind::Assign(
                        Loc::Reg(RSP),
                        Expr::bin(BinOp::Add, Expr::reg(RSP), Expr::c(pops as u64, 4), 4),
                    ),
                    a,
                ));
            }
            since_call = 0;
            // What the callee didn't take may be the next call's.
            pushed = if helper.is_some() {
                0
            } else {
                pushed.saturating_sub(pops)
            };
            for _ in 0..(pops / 4) {
                push_vals.pop();
            }
            if helper.is_some() {
                push_vals.clear();
            }
        } else if bits == 64 && is_call && ctx.pe {
            // Windows APIs: no more arguments than they take.
            if let Some(slot) = import_slot(ins, ctx)
                && let Some(name) = (ctx.slot_name)(slot)
                && let Some(b) = super::api_arg_bytes(&name)
            {
                for s in &mut stmts {
                    if let StmtKind::Call { hints, .. } = &mut s.kind {
                        hints.maxargs.get_or_insert(b as usize / 4);
                    }
                }
            }
        } else {
            let callee_saved = |r: Register| {
                matches!(r.full_register32(), Register::EBX | Register::ESI | Register::EDI | Register::EBP)
            };
            let push_reg = (ins.mnemonic() == Mnemonic::Push && ins.op0_kind() == OpKind::Register)
                .then(|| ins.op0_register().full_register32());
            // (And MSVC's `push ecx` among the prologue's pushes: room for
            // a variable, as `sub esp, 4` makes.)
            let room = in_prologue && push_reg == Some(Register::ECX);
            // (After a call too, where nothing pushed is outstanding: a
            // save past an early return, MSVC's `push edi` before the rest
            // of SDL's `VULKAN_CreateComputePipeline`; not one popped right
            // after the next call, kept around it.)
            let popped_after_next_call = |r: Register| {
                let Some(c) = (k + 1..addrs.len().min(k + 40)).find(|&j| {
                    d.insns.get(&addrs[j]).is_some_and(|i| {
                        matches!(i.flow_control(), FlowControl::Call | FlowControl::IndirectCall)
                    })
                }) else {
                    return false;
                };
                (c + 1..addrs.len().min(c + 6))
                    .map_while(|j| d.insns.get(&addrs[j]))
                    .take_while(|i| i.mnemonic() == Mnemonic::Pop)
                    .any(|i| i.op0_kind() == OpKind::Register && i.op0_register().full_register32() == r)
            };
            // (And written over next, before it is read: what a save is
            // for. Office 97's code in pieces sets esi in another, then
            // `push esi; call [eax+4]`, an argument, and reads it on.)
            let written_next = |r: Register| {
                let mut f = iced_x86::InstructionInfoFactory::new();
                for a in addrs.iter().take(k + 30).skip(k + 1) {
                    if d.leaders.contains(a) {
                        return false;
                    }
                    let Some(i) = d.insns.get(a) else {
                        return false;
                    };
                    let info = f.info(i);
                    let mut read = false;
                    let mut written = false;
                    for u in info.used_registers() {
                        if u.register().full_register32() != r {
                            continue;
                        }
                        match u.access() {
                            iced_x86::OpAccess::Write => written = true,
                            iced_x86::OpAccess::None => {}
                            _ => read = true,
                        }
                    }
                    for m in info.used_memory() {
                        if m.base().full_register32() == r || m.index().full_register32() == r {
                            read = true;
                        }
                    }
                    if read {
                        return false;
                    }
                    if written {
                        return true;
                    }
                }
                false
            };
            let late_save = call_seen
                && pushed == 0
                && !crate::switches::on("KIRE_LATE_SAVES_OFF")
                && push_reg.is_some_and(|r| {
                    callee_saved(r)
                        && r != Register::EBP
                        && !saved_written.contains(&r)
                        && !popped_after_next_call(r)
                        && written_next(r)
                });
            let save = bits == 32
                && !saves_off
                && (!call_seen || late_save)
                && push_reg.is_some_and(|r| (callee_saved(r) && !saved_written.contains(&r)) || room);
            // (The prologue: the function's first pushes of registers and
            // its frame set up, nothing else in between.)
            let frame_setup = (ins.mnemonic() == Mnemonic::Mov
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == Register::EBP
                && ins.op1_kind() == OpKind::Register
                && ins.op1_register() == Register::ESP)
                || (matches!(ins.mnemonic(), Mnemonic::Sub | Mnemonic::And)
                    && ins.op0_kind() == OpKind::Register
                    && ins.op0_register() == Register::ESP);
            if push_reg.is_none() && !frame_setup {
                in_prologue = false;
            }
            if bits == 32
                && ins.op_count() > 0
                && ins.op0_kind() == OpKind::Register
                && callee_saved(ins.op0_register())
                && !matches!(ins.mnemonic(), Mnemonic::Push | Mnemonic::Cmp | Mnemonic::Test)
            {
                saved_written.insert(ins.op0_register().full_register32());
            }
            if bits == 32
                && ins.mnemonic() == Mnemonic::Xchg
                && ins.op_count() == 2
                && ins.op1_kind() == OpKind::Register
            {
                saved_written.insert(ins.op1_register().full_register32());
            }
            if !save {
                pushed = (pushed as i64 - ins.stack_pointer_increment() as i64).max(0) as u32;
                since_call =
                    (since_call as i64 - ins.stack_pointer_increment() as i64).max(0) as u32;
            }
            // (`sub esp, 16` past the prologue: room for an argument passed
            // by value, as pushes make. A COM call's `push 3; sub esp,
            // 0x10; mov ecx, esp; push esi; ...; call eax` in SDL.)
            // (After a call: before one, it may be the frame's own, past a
            // `mov` the prologue was taken to end at.)
            if bits == 32
                && !in_prologue
                && call_seen
                && !crate::switches::on("KIRE_SUB_ESP_ARGS_OFF")
                && ins.mnemonic() == Mnemonic::Sub
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == Register::ESP
                && matches!(ins.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
                && (4..=0x100).contains(&ins.immediate32())
                && ins.immediate32().is_multiple_of(4)
            {
                pushed += ins.immediate32();
                since_call += ins.immediate32();
                for _ in 0..ins.immediate32() / 4 {
                    push_vals.push(None);
                }
            }
            match ins.mnemonic() {
                Mnemonic::Push => push_vals.push(
                    matches!(ins.op0_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
                        .then(|| ins.immediate(0) as u32 as u64),
                ),
                Mnemonic::Pop => {
                    push_vals.pop();
                }
                // The caller cleaning up after a cdecl call.
                Mnemonic::Add
                    if ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == Register::ESP
                        && matches!(
                            ins.op1_kind(),
                            OpKind::Immediate8to32 | OpKind::Immediate32
                        ) =>
                {
                    let n = ins.immediate(1) as u32;
                    pushed = pushed.saturating_sub(n);
                    for _ in 0..n / 4 {
                        push_vals.pop();
                    }
                    // Right after the call: all it was given is gone (what
                    // is left is the frame's own, `sub esp, 8` for locals).
                    if k > 0
                        && d.insns.get(&addrs[k - 1]).is_some_and(|p| {
                            matches!(
                                p.flow_control(),
                                FlowControl::Call | FlowControl::IndirectCall
                            )
                        })
                    {
                        pushed = 0;
                        push_vals.clear();
                    }
                }
                _ => {}
            }
        }
        if is_call {
            for r in [
                Register::EAX,
                Register::ECX,
                Register::EDX,
                Register::RAX,
                Register::RCX,
                Register::RDX,
            ] {
                reg_slots.remove(&r);
            }
        } else if ins.op_count() > 0 && ins.op0_kind() == OpKind::Register {
            let r = ins.op0_register().full_register32();
            let r = if bits == 64 {
                ins.op0_register().full_register()
            } else {
                r
            };
            reg_slots.remove(&r);
            if ins.mnemonic() == Mnemonic::Mov
                && ins.op1_kind() == OpKind::Memory
                && let Some(slot) = if ins.is_ip_rel_memory_operand() {
                    Some(ins.ip_rel_memory_address())
                } else if ins.memory_base() == Register::None
                    && ins.memory_index() == Register::None
                {
                    Some(ins.memory_displacement64())
                } else {
                    None
                }
                && (ctx.slot_name)(slot).is_some()
            {
                reg_slots.insert(r, slot);
            }
        }
        // A cdecl call whose arguments are never popped, before code that
        // other paths reach too: the compiler knew it doesn't return
        // (`exit`, `_invoke_watson` without a name to tell).
        let left_on_stack = bits == 32
            && ins.flow_control() == FlowControl::Call
            && ins.op0_kind() == OpKind::NearBranch32
            && pushed_before_call > 0
            && !matches!(ret_pops(ctx, ins.near_branch_target()), Some(n) if n > 0)
            && addrs.get(k + 1).is_some_and(|n| {
                d.leaders.contains(n)
                    || d.insns
                        .get(n)
                        .is_some_and(|x| x.mnemonic() == Mnemonic::Jmp)
            })
            // (Unless what follows pops them: `call clear; add esp, 0x10`
            // where another path joins, GCC 4's way, in a try range whose
            // end starts a block; every such call ended its function in an
            // AROS program's C++.)
            && !(next_pops(d, ins.next_ip()) && !crate::switches::on("KIRE_POPS_AFTER_CALL_OFF"));
        let noreturn = (ins.flow_control() == FlowControl::Call
            && (left_on_stack || call_noreturn(ins, ctx)))
            || (matches!(
                ins.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) && ends_own_process(&d.insns, ins, ctx));
        let next = ins.next_ip();
        blocks.add(a, stmts, noreturn, next, addrs.get(k + 1) == Some(&next));
    }
    (blocks.finish(), texts)
}

/// `int 0x29`: Windows' `__fastfail`, which doesn't return.
fn is_fastfail(ins: &Instruction) -> bool {
    ins.mnemonic() == Mnemonic::Int && ins.op_count() == 1 && ins.immediate8() == 0x29
}

/// Whether an instruction's first operand reads rdx: the register, or
/// memory addressed through it (`mul`, `div`: their operand taken before
/// rdx gets the result).
fn reads_rdx(ins: &Instruction) -> bool {
    match ins.op0_kind() {
        OpKind::Register => ins.op0_register().full_register() == Register::RDX,
        OpKind::Memory => [ins.memory_base(), ins.memory_index()]
            .iter()
            .any(|r| *r != Register::None && r.full_register() == Register::RDX),
        _ => false,
    }
}

#[cfg(test)]
mod tail_tests {
    use super::*;

    fn decoded(hex: &str, at: u64) -> Decoded {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut dec = Decoder::with_ip(32, &code, at, DecoderOptions::NONE);
        let mut insns = BTreeMap::new();
        while dec.can_decode() {
            let i = dec.decode();
            insns.insert(i.ip(), i);
        }
        Decoded {
            insns,
            leaders: BTreeSet::new(),
            tables: HashMap::default(),
            data: Vec::new(),
            sizes: HashMap::default(),
            start: at,
            reached: 0,
            junk: 0,
            zeros: 0,
        }
    }

    /// `add ecx, 4; jmp f` jumps on to f with the stack as it came; `mov
    /// edx, ecx; ...; jmp eax` through a register; a push before the jump
    /// changes the stack (change 819).
    #[test]
    fn jumps_on_with_the_stack_as_it_came() {
        let d = decoded("83c104e968f6ffff", 0x40dec0);
        assert_eq!(tail_exits(&d), Some(vec![Some(0x40d530)]));
        let d = decoded("8bd18b4c24048b01895424048b4018ffe0", 0x40c190);
        assert_eq!(tail_exits(&d), Some(vec![None]));
        let d = decoded("51e968f6ffff", 0x40dec0);
        assert_eq!(tail_exits(&d), None);
    }

    #[test]
    fn kernel_thunk_helpers() {
        assert!(is_return_thunk("__x86_return_thunk"));
        assert!(is_return_thunk("__srso_return_thunk"));
        assert!(!is_return_thunk("normal_func"));
        assert_eq!(retpoline_thunk_reg("__x86_indirect_thunk_rax"), Some(0));
        assert_eq!(retpoline_thunk_reg("__x86_indirect_thunk_r12"), Some(12));
        assert_eq!(retpoline_thunk_reg("__x86_indirect_thunk_eax"), Some(0));
        assert_eq!(retpoline_thunk_reg("__x86_return_thunk"), None);
    }
}
