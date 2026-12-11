//! MIPS: what the ELF header's flags and `.MIPS.abiflags` say, as GNU
//! objdump 2.42 prints them (bfd's `elfxx-mips.c`).

use std::fmt::Write as _;

/// The architecture GNU names from the header's flags (bfd's
/// `_bfd_elf_mips_mach`): `mips:isa32r2`, `mips:3000` for MIPS I.
pub fn arch_name(flags: u32) -> &'static str {
    match flags & 0x00ff_0000 {
        0x0081_0000 => "mips:3900",
        0x0082_0000 => "mips:4010",
        0x0083_0000 => "mips:4100",
        0x0084_0000 => "mips:allegrex",
        0x0085_0000 => "mips:4650",
        0x0087_0000 => "mips:4120",
        0x0088_0000 => "mips:4111",
        0x008a_0000 => "mips:sb1",
        0x008b_0000 => "mips:octeon",
        0x008c_0000 => "mips:xlr",
        0x008d_0000 => "mips:octeon2",
        0x008e_0000 => "mips:octeon3",
        0x0091_0000 => "mips:5400",
        0x0092_0000 => "mips:5900",
        0x0093_0000 => "mips:interaptiv-mr2",
        0x0098_0000 => "mips:5500",
        0x0099_0000 => "mips:9000",
        0x00a0_0000 => "mips:loongson_2e",
        0x00a1_0000 => "mips:loongson_2f",
        0x00a2_0000 => "mips:gs464",
        0x00a3_0000 => "mips:gs464e",
        0x00a4_0000 => "mips:gs264e",
        _ => match flags >> 28 {
            1 => "mips:6000",
            2 => "mips:4000",
            3 => "mips:8000",
            4 => "mips:mips5",
            5 => "mips:isa32",
            6 => "mips:isa64",
            7 => "mips:isa32r2",
            8 => "mips:isa64r2",
            9 => "mips:isa32r6",
            10 => "mips:isa64r6",
            _ => "mips:3000",
        },
    }
}

/// `private flags = 70001007: [abi=O32] [mips32r2] ...` (no `0x`, as GNU
/// prints it for MIPS). `elf64`: an ELF64 file (the 64 ABI).
pub fn private_flags(flags: u32, elf64: bool) -> String {
    let mut out = format!("private flags = {flags:x}:");
    out.push_str(match flags & 0xf000 {
        0x1000 => " [abi=O32]",
        0x2000 => " [abi=O64]",
        0x3000 => " [abi=EABI32]",
        0x4000 => " [abi=EABI64]",
        0 if flags & 0x20 != 0 && !elf64 => " [abi=N32]",
        0 if elf64 => " [abi=64]",
        0 => " [no abi set]",
        _ => " [abi unknown]",
    });
    out.push_str(match flags >> 28 {
        0 => " [mips1]",
        1 => " [mips2]",
        2 => " [mips3]",
        3 => " [mips4]",
        4 => " [mips5]",
        5 => " [mips32]",
        6 => " [mips64]",
        7 => " [mips32r2]",
        8 => " [mips64r2]",
        9 => " [mips32r6]",
        10 => " [mips64r6]",
        _ => " [unknown ISA]",
    });
    for (bit, text) in [
        (0x0800_0000, " [mdmx]"),
        (0x0400_0000, " [mips16]"),
        (0x0200_0000, " [micromips]"),
        (0x400, " [nan2008]"),
        (0x200, " [old fp64]"),
    ] {
        if flags & bit != 0 {
            out.push_str(text);
        }
    }
    out.push_str(if flags & 0x100 != 0 {
        " [32bitmode]"
    } else {
        " [not 32bitmode]"
    });
    for (bit, text) in [
        (1, " [noreorder]"),
        (2, " [PIC]"),
        (4, " [CPIC]"),
        (8, " [XGOT]"),
        (0x10, " [UCODE]"),
    ] {
        if flags & bit != 0 {
            out.push_str(text);
        }
    }
    out
}

/// What `.MIPS.abiflags` (version 0) says, after the private flags line:
/// `\nMIPS ABI Flags Version: 0\n\nISA: MIPS32r2\n...FLAGS 2: 00000000\n`.
pub fn abiflags(d: &[u8], little: bool) -> Option<String> {
    let u16_at = |o: usize| -> Option<u32> {
        let b: [u8; 2] = d.get(o..o + 2)?.try_into().ok()?;
        Some(if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        } as u32)
    };
    let u32_at = |o: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(o..o + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let version = u16_at(0)?;
    if version != 0 {
        return None;
    }
    let (level, rev) = (*d.get(2)?, *d.get(3)?);
    let size = |s: u8| -> i32 {
        match s {
            0 => 0,
            1 => 32,
            2 => 64,
            3 => 128,
            _ => -1,
        }
    };
    let (gpr, cpr1, cpr2, fp_abi) = (*d.get(4)?, *d.get(5)?, *d.get(6)?, *d.get(7)?);
    let (ext, ases, flags1, flags2) = (u32_at(8)?, u32_at(12)?, u32_at(16)?, u32_at(20)?);
    let mut out = format!("\nMIPS ABI Flags Version: {version}\n\nISA: MIPS{level}");
    if rev > 1 {
        let _ = write!(out, "r{rev}");
    }
    let _ = write!(
        out,
        "\nGPR size: {}\nCPR1 size: {}\nCPR2 size: {}\nFP ABI: ",
        size(gpr),
        size(cpr1),
        size(cpr2)
    );
    match fp_abi {
        0 => out.push_str("Hard or soft float\n"),
        1 => out.push_str("Hard float (double precision)\n"),
        2 => out.push_str("Hard float (single precision)\n"),
        3 => out.push_str("Soft float\n"),
        4 => out.push_str("Hard float (MIPS32r2 64-bit FPU 12 callee-saved)\n"),
        5 => out.push_str("Hard float (32-bit CPU, Any FPU)\n"),
        6 => out.push_str("Hard float (32-bit CPU, 64-bit FPU)\n"),
        7 => out.push_str("Hard float compat (32-bit CPU, 64-bit FPU)\n"),
        v => {
            let _ = writeln!(out, "??? ({v})");
        }
    }
    out.push_str("ISA Extension: ");
    let exts = [
        "None",
        "RMI XLR",
        "Cavium Networks Octeon2",
        "Cavium Networks OcteonP",
        "",
        "Cavium Networks Octeon",
        "Toshiba R5900",
        "MIPS R4650",
        "LSI R4010",
        "NEC VR4100",
        "Toshiba R3900",
        "MIPS R10000",
        "Broadcom SB-1",
        "NEC VR4111/VR4181",
        "NEC VR4120",
        "NEC VR5400",
        "NEC VR5500",
        "ST Microelectronics Loongson 2E",
        "ST Microelectronics Loongson 2F",
        "Cavium Networks Octeon3",
        "Imagination interAptiv MR2",
    ];
    match exts.get(ext as usize).filter(|e| !e.is_empty()) {
        Some(e) => out.push_str(e),
        None => {
            let _ = write!(out, "Unknown ({ext})");
        }
    }
    out.push_str("\nASEs:");
    for (bit, text) in [
        (0x1, "DSP ASE"),
        (0x2, "DSP R2 ASE"),
        (0x2000, "DSP R3 ASE"),
        (0x4, "Enhanced VA Scheme"),
        (0x8, "MCU (MicroController) ASE"),
        (0x10, "MDMX ASE"),
        (0x20, "MIPS-3D ASE"),
        (0x40, "MT ASE"),
        (0x80, "SmartMIPS ASE"),
        (0x100, "VZ ASE"),
        (0x200, "MSA ASE"),
        (0x400, "MIPS16 ASE"),
        (0x800, "MICROMIPS ASE"),
        (0x1000, "XPA ASE"),
        (0x4000, "MIPS16e2 ASE"),
        (0x8000, "CRC ASE"),
        (0x2_0000, "GINV ASE"),
        (0x4_0000, "Loongson MMI ASE"),
        (0x8_0000, "Loongson CAM ASE"),
        (0x10_0000, "Loongson EXT ASE"),
        (0x20_0000, "Loongson EXT2 ASE"),
    ] {
        if ases & bit != 0 {
            let _ = write!(out, "\n\t{text}");
        }
    }
    if ases == 0 {
        out.push_str("\n\tNone");
    } else if ases & !0x003e_ffff != 0 {
        let _ = write!(out, "\n\tUnknown ({:x})", ases & !0x003e_ffff);
    }
    let _ = writeln!(out, "\nFLAGS 1: {flags1:08x}\nFLAGS 2: {flags2:08x}");
    Some(out)
}

// ---------------------------------------------------------------------------
// Disassembly, from `isa/mips.isa` (decoder and printer written by
// build.rs).

use super::{Insn, InsnDecoder, Resolver};
use crate::model::{Obj, Section};

include!(concat!(env!("OUT_DIR"), "/mips_isa.rs"));

/// The text of an instruction as it is written, and what resolves its
/// target addresses to `<sym+off>`.
pub struct Out<'r> {
    pub s: String,
    no_syms: bool,
    resolve: &'r Resolver<'r>,
}

impl Out<'_> {
    pub fn push_str(&mut self, t: &str) {
        self.s.push_str(t);
    }
    pub fn push(&mut self, c: char) {
        self.s.push(c);
    }
}

impl std::fmt::Write for Out<'_> {
    fn write_str(&mut self, t: &str) -> std::fmt::Result {
        self.s.push_str(t);
        Ok(())
    }
}

/// A branch's or jump's target as GNU prints it: `4025d0 <_init+0x30>`.
fn target(out: &mut Out, t: u64) {
    let t = t & 0xffff_ffff;
    match (out.resolve)(t) {
        Some(s) if !out.no_syms => {
            let _ = write!(out.s, "{t:x} {s}");
        }
        _ => {
            let _ = write!(out.s, "0x{t:x}");
        }
    }
}

/// What the description leaves to code: coprocessor registers' names,
/// which differ by ISA level (GNU's tables for the R3000, MIPS32 and
/// MIPS32r2).
mod helpers {
    use super::Out;
    use std::fmt::Write as _;

    const CP0_R3000: [&str; 32] = [
        "c0_index",
        "c0_random",
        "c0_entrylo",
        "$3",
        "c0_context",
        "$5",
        "$6",
        "$7",
        "c0_badvaddr",
        "$9",
        "c0_entryhi",
        "$11",
        "c0_sr",
        "c0_cause",
        "c0_epc",
        "c0_prid",
        "$16",
        "$17",
        "$18",
        "$19",
        "$20",
        "$21",
        "$22",
        "$23",
        "$24",
        "$25",
        "$26",
        "$27",
        "$28",
        "$29",
        "$30",
        "$31",
    ];
    const CP0_MIPS32: [&str; 32] = [
        "c0_index",
        "c0_random",
        "c0_entrylo0",
        "c0_entrylo1",
        "c0_context",
        "c0_pagemask",
        "c0_wired",
        "$7",
        "c0_badvaddr",
        "c0_count",
        "c0_entryhi",
        "c0_compare",
        "c0_status",
        "c0_cause",
        "c0_epc",
        "c0_prid",
        "c0_config",
        "c0_lladdr",
        "c0_watchlo",
        "c0_watchhi",
        "c0_xcontext",
        "$21",
        "$22",
        "c0_debug",
        "c0_depc",
        "c0_perfcnt",
        "c0_errctl",
        "c0_cacheerr",
        "c0_taglo",
        "c0_taghi",
        "c0_errorepc",
        "c0_desave",
    ];
    /// MIPS32's names, register 7 named in Release 2.
    fn cp0_name(level: usize, r: u32) -> String {
        match level {
            0 => CP0_R3000[r as usize & 31].to_string(),
            1 => format!("${r}"),
            3 if r == 7 => "c0_hwrena".to_string(),
            _ => CP0_MIPS32[r as usize & 31].to_string(),
        }
    }
    pub fn cp0(out: &mut Out, level: usize, a: &[u32]) {
        out.push_str(&cp0_name(level, a[0]));
    }
    /// A register and its select: a name where GNU has one, else
    /// `$12,1`.
    pub fn cp0sel(out: &mut Out, level: usize, a: &[u32]) {
        let (r, sel) = (a[0], a[1]);
        const COMMON: &[(u32, u32, &str)] = &[
            (16, 1, "c0_config1"),
            (16, 2, "c0_config2"),
            (16, 3, "c0_config3"),
            (28, 1, "c0_datalo"),
            (29, 1, "c0_datahi"),
        ];
        const R2: &[(u32, u32, &str)] = &[
            (4, 1, "c0_contextconfig"),
            (0, 1, "c0_mvpcontrol"),
            (0, 2, "c0_mvpconf0"),
            (0, 3, "c0_mvpconf1"),
            (1, 1, "c0_vpecontrol"),
            (1, 2, "c0_vpeconf0"),
            (1, 3, "c0_vpeconf1"),
            (1, 4, "c0_yqmask"),
            (1, 5, "c0_vpeschedule"),
            (1, 6, "c0_vpeschefback"),
            (2, 1, "c0_tcstatus"),
            (2, 2, "c0_tcbind"),
            (2, 3, "c0_tcrestart"),
            (2, 4, "c0_tchalt"),
            (2, 5, "c0_tccontext"),
            (2, 6, "c0_tcschedule"),
            (2, 7, "c0_tcschefback"),
            (5, 1, "c0_pagegrain"),
            (6, 1, "c0_srsconf0"),
            (6, 2, "c0_srsconf1"),
            (6, 3, "c0_srsconf2"),
            (6, 4, "c0_srsconf3"),
            (6, 5, "c0_srsconf4"),
            (12, 1, "c0_intctl"),
            (12, 2, "c0_srsctl"),
            (12, 3, "c0_srsmap"),
            (15, 1, "c0_ebase"),
            (23, 1, "c0_tracecontrol"),
            (23, 2, "c0_tracecontrol2"),
            (23, 3, "c0_usertracedata"),
            (23, 4, "c0_tracebpc"),
            (28, 2, "c0_taglo1"),
            (28, 3, "c0_datalo1"),
            (28, 4, "c0_taglo2"),
            (28, 5, "c0_datalo2"),
            (28, 6, "c0_taglo3"),
            (28, 7, "c0_datalo3"),
            (29, 2, "c0_taghi1"),
            (29, 3, "c0_datahi1"),
            (29, 4, "c0_taghi2"),
            (29, 5, "c0_datahi2"),
            (29, 6, "c0_taghi3"),
            (29, 7, "c0_datahi3"),
        ];
        let named = if level >= 3 { R2 } else { &[] };
        if let Some((_, _, n)) = named
            .iter()
            .chain(COMMON)
            .find(|(a, b, _)| *a == r && *b == sel)
        {
            out.push_str(n);
        } else if matches!(r, 18 | 19 | 25 | 27) && (1..=7).contains(&sel) && (r != 27 || sel <= 3)
        {
            // (watchlo, watchhi, perfcnt, cacheerr with their select.)
            let _ = write!(out, "{},{sel}", cp0_name(3, r));
        } else {
            let _ = write!(out, "${r},{sel}");
        }
    }
    pub fn cp1(out: &mut Out, level: usize, a: &[u32]) {
        let r = a[0];
        let name = match (r, level >= 2) {
            (0, _) => "c1_fir",
            (31, _) => "c1_fcsr",
            (1, true) => "c1_ufr",
            (4, true) => "c1_unfr",
            (25, true) => "c1_fccr",
            (26, true) => "c1_fexr",
            (28, true) => "c1_fenr",
            _ => "",
        };
        if name.is_empty() {
            let _ = write!(out, "${r}");
        } else {
            out.push_str(name);
        }
    }
    pub fn hwr(out: &mut Out, level: usize, a: &[u32]) {
        let names = ["hwr_cpunum", "hwr_synci_step", "hwr_cc", "hwr_ccres"];
        match names.get(a[0] as usize).filter(|_| level >= 3) {
            Some(n) => out.push_str(n),
            None => {
                let _ = write!(out, "${}", a[0]);
            }
        }
    }
}

/// The ISA level the header's flags name (the description's `levels`):
/// MIPS I, II, MIPS32, MIPS32r2; None for what isn't decoded (MIPS III
/// and later 64-bit ISAs, Release 6).
pub fn level(flags: u32) -> Option<usize> {
    match flags >> 28 {
        0 => Some(0),
        1 => Some(1),
        5 => Some(2),
        7 => Some(3),
        _ => None,
    }
}

pub struct MipsDecoder {
    big: bool,
    level: usize,
    /// The instruction last decoded has a delay slot.
    delay: bool,
}

impl MipsDecoder {
    pub fn new(big: bool, level: usize) -> MipsDecoder {
        MipsDecoder {
            big,
            level,
            delay: false,
        }
    }

    /// One instruction word as GNU prints it at `pc`.
    pub fn text(&mut self, w: u32, pc: u64, no_syms: bool, resolve: &Resolver) -> String {
        let mut out = Out {
            s: String::new(),
            no_syms,
            resolve,
        };
        let id = generated::find(w, self.level);
        self.delay = id.is_some_and(generated::delay);
        match id {
            Some(id) => generated::text(id, w, pc, self.level, &mut out),
            None => {
                let _ = write!(out.s, ".word\t0x{w:x}");
            }
        }
        out.s
    }
}

impl InsnDecoder for MipsDecoder {
    fn decode(&mut self, bytes: &[u8], addr: u64, no_syms: bool, resolve: &Resolver) -> Insn {
        if bytes.len() < 4 {
            // (GNU: the bytes left, as a number.)
            self.delay = false;
            return Insn {
                len: bytes.len(),
                text: String::new(),
            };
        }
        let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let w = if self.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        };
        Insn {
            len: 4,
            text: self.text(w, addr, no_syms, resolve),
        }
    }
    fn bytes_per_line(&self) -> usize {
        4
    }
    fn bytes_per_chunk(&self) -> usize {
        4
    }
    fn section(&mut self, _obj: &Obj, _sec: &Section) {
        self.delay = false;
    }
    fn big_endian(&self) -> bool {
        self.big
    }
    fn delay_slot(&self) -> bool {
        self.delay
    }
}

/// The words the description's semantics are written in (`=> ...` in
/// `isa/mips.isa`): what the decompiler's lifter makes of each. Register
/// numbers and numbers from the instruction come as `imm` values.
#[allow(clippy::too_many_arguments)]
pub trait Sem {
    type E: Clone;
    fn imm(&mut self, v: i64) -> Self::E;
    fn gpr(&mut self, n: u32) -> Self::E;
    fn set_gpr(&mut self, n: u32, e: Self::E);
    /// An FPU register's 32 bits (`mfc1`, `mtc1`).
    fn fpr(&mut self, n: u32) -> Self::E;
    fn set_fpr(&mut self, n: u32, e: Self::E);
    fn get_hi(&mut self) -> Self::E;
    fn set_hi(&mut self, e: Self::E);
    fn get_lo(&mut self) -> Self::E;
    fn set_lo(&mut self, e: Self::E);
    fn nop(&mut self);
    /// `lui`'s value: the number shifted up 16 bits (an address, where
    /// it is one in the program).
    fn upper(&mut self, v: Self::E) -> Self::E;
    fn add(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn sub(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn mul(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn and(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn or(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn xor(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn shl(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn shr(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn sar(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn rotr(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn neg(&mut self, a: Self::E) -> Self::E;
    fn not(&mut self, a: Self::E) -> Self::E;
    fn mulhs(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn mulhu(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn sdiv(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn srem(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn udiv(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn urem(&mut self, a: Self::E, b: Self::E) -> Self::E;
    /// `madd`/`msub`: hi:lo plus or minus the 64-bit product (`signed` 1 or 0).
    fn madd(&mut self, a: Self::E, b: Self::E, signed: Self::E);
    fn msub(&mut self, a: Self::E, b: Self::E, signed: Self::E);
    fn eq(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn ne(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn lt(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn ltu(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn le(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn gt(&mut self, a: Self::E, b: Self::E) -> Self::E;
    fn ge(&mut self, a: Self::E, b: Self::E) -> Self::E;
    /// A condition as 1 or 0 (`slt`).
    fn flag(&mut self, c: Self::E) -> Self::E;
    fn select(&mut self, c: Self::E, a: Self::E, b: Self::E) -> Self::E;
    /// Bits `pos` to `pos + size - 1` (`ext`), and `x` put there in `d` (`ins`).
    fn bits(&mut self, x: Self::E, pos: Self::E, size: Self::E) -> Self::E;
    fn insert(&mut self, d: Self::E, x: Self::E, pos: Self::E, size: Self::E) -> Self::E;
    fn sext(&mut self, x: Self::E, bytes: Self::E) -> Self::E;
    fn wsbh(&mut self, x: Self::E) -> Self::E;
    /// Leading zero (`clz`) and one (`clo`) bits.
    fn clz(&mut self, x: Self::E) -> Self::E;
    fn clo(&mut self, x: Self::E) -> Self::E;
    fn hwr(&mut self, n: Self::E) -> Self::E;
    fn load(&mut self, addr: Self::E, size: Self::E, signed: Self::E) -> Self::E;
    fn store(&mut self, addr: Self::E, size: Self::E, v: Self::E);
    fn lwl(&mut self, old: Self::E, addr: Self::E) -> Self::E;
    fn lwr(&mut self, old: Self::E, addr: Self::E) -> Self::E;
    fn swl(&mut self, addr: Self::E, v: Self::E);
    fn swr(&mut self, addr: Self::E, v: Self::E);
    /// Control: a jump, a call, a branch (its delay slot run either way),
    /// a branch-likely (its delay slot run only if taken), a call taken
    /// on a condition, through a register (by number).
    fn jump(&mut self, t: Self::E);
    fn call(&mut self, t: Self::E);
    fn branch(&mut self, c: Self::E, t: Self::E);
    fn likely(&mut self, c: Self::E, t: Self::E);
    fn callif(&mut self, c: Self::E, t: Self::E);
    fn jumpreg(&mut self, r: Self::E);
    fn callreg(&mut self, r: Self::E);
    fn trap(&mut self, c: Self::E);
    fn stop(&mut self);
    fn syscall(&mut self);
    // The FPU: formats by their fmt field (16 single, 17 double, 20 word,
    // 21 long), registers by number.
    fn fcc(&mut self, n: Self::E) -> Self::E;
    fn set_fcc(&mut self, n: Self::E, c: Self::E);
    fn fbits(&mut self, x: Self::E) -> Self::E;
    fn fromint(&mut self, x: Self::E) -> Self::E;
    fn fhigh(&mut self, r: Self::E) -> Self::E;
    fn sethigh(&mut self, r: Self::E, x: Self::E);
    fn getf(&mut self, fmt: Self::E, r: Self::E) -> Self::E;
    fn setf(&mut self, fmt: Self::E, r: Self::E, x: Self::E);
    fn fadd(&mut self, fmt: Self::E, a: Self::E, b: Self::E) -> Self::E;
    fn fsub(&mut self, fmt: Self::E, a: Self::E, b: Self::E) -> Self::E;
    fn fmul(&mut self, fmt: Self::E, a: Self::E, b: Self::E) -> Self::E;
    fn fdiv(&mut self, fmt: Self::E, a: Self::E, b: Self::E) -> Self::E;
    fn fsqrt(&mut self, fmt: Self::E, a: Self::E) -> Self::E;
    fn fabs(&mut self, fmt: Self::E, a: Self::E) -> Self::E;
    fn fneg(&mut self, fmt: Self::E, a: Self::E) -> Self::E;
    fn ftoi(&mut self, from: Self::E, to: Self::E, r: Self::E) -> Self::E;
    fn fconv(&mut self, from: Self::E, to: Self::E, r: Self::E) -> Self::E;
    fn fcmp(&mut self, cond: Self::E, fmt: Self::E, a: Self::E, b: Self::E) -> Self::E;
    fn loadf(&mut self, addr: Self::E, size: Self::E) -> Self::E;
    /// To an integer rounded (0), up (1) or down (2).
    fn fround(&mut self, how: Self::E, from: Self::E, to: Self::E, r: Self::E) -> Self::E;
    fn frecip(&mut self, fmt: Self::E, r: Self::E) -> Self::E;
    fn frsqrt(&mut self, fmt: Self::E, r: Self::E) -> Self::E;
    /// `madd.fmt` and the like (`op`: 0 madd, 1 msub, 2 nmadd, 3 nmsub;
    /// `fmt3` as COP1X numbers it: 0 single, 1 double).
    fn fmadd(&mut self, fmt3: Self::E, d: Self::E, r: Self::E, s: Self::E, t: Self::E, op: Self::E);
    /// The FPU's control registers (the rounding mode, its flags).
    fn cfc1(&mut self, n: Self::E) -> Self::E;
    fn ctc1(&mut self, n: Self::E, x: Self::E);
    fn storef(&mut self, addr: Self::E, size: Self::E, v: Self::E);
}

/// What instruction word `w` at `pc` does, said to `l` (false: it has no
/// semantics in the description, or isn't one).
pub fn lift_word<L: Sem>(w: u32, pc: u64, level: usize, l: &mut L) -> bool {
    match generated::find(w, level) {
        Some(id) => generated::lift(id, w, pc, l),
        None => false,
    }
}

/// Instruction word `w` is one the description decodes.
pub fn decodes(w: u32, level: usize) -> bool {
    generated::find(w, level).is_some()
}

/// Instruction word `w` has a delay slot.
pub fn has_delay(w: u32, level: usize) -> bool {
    generated::find(w, level).is_some_and(generated::delay)
}
