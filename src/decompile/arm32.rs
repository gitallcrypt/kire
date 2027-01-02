//! 32-bit ARM (A32 and T32) for the decompiler: decoding a function's
//! instructions (ARM or Thumb state, `it` blocks, conditional
//! instructions) and lifting them to the IR. Registers: r0-r15 are 0-15,
//! d0-d31 are `D0`.., s0-s31 are `S0`.. (kept apart from the doubles they
//! overlay: compilers rarely read one through the other).

use crate::hmap::HashMap;
use std::collections::{BTreeMap, BTreeSet};

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode, InstDecoder, Instruction, Opcode as O, Operand, RegShift, RegShiftStyle,
    ShiftStyle,
};

use super::Ctx;
use super::ir::{BinOp, Block, Callee, Cc, CmpOp, Expr, FlagOp, Loc, Stmt, StmtKind};

pub const SP: u8 = 13;
pub const LR: u8 = 14;
pub const PC: u8 = 15;
/// d0: the doubles are D0..D0+31.
pub const D0: u8 = 32;
/// s0: the singles are S0..S0+31.
pub const S0: u8 = 64;

pub fn reg_name(r: u8, _w: u8) -> String {
    match r {
        SP => "sp".into(),
        LR => "lr".into(),
        PC => "pc".into(),
        r if r >= S0 => format!("s{}", r - S0),
        r if r >= D0 => format!("d{}", r - D0),
        r => format!("r{r}"),
    }
}

/// Registers a call may change (AAPCS: r0-r3, r12, lr, d0-d7, d16-d31
/// and the singles in d0-d7), and the ones arguments are passed in.
pub fn call_regs() -> (Vec<Loc>, Vec<Loc>) {
    let clobbers = (0..=3u8)
        .chain([12, LR])
        .chain((0..8).map(|d| D0 + d))
        .chain((16..32).map(|d| D0 + d))
        .chain((0..16).map(|s| S0 + s))
        .map(Loc::Reg)
        .collect();
    let args = (0..4u8).map(Loc::Reg).collect();
    (clobbers, args)
}

/// One decoded instruction.
#[derive(Clone, Debug)]
pub struct Insn {
    pub len: u8,
    /// The instruction's bits (Thumb: the first halfword in the top 16
    /// for a 32-bit one).
    pub word: u32,
    pub thumb: bool,
    /// Its condition: its own, or the `it` block's.
    pub cond: ConditionCode,
    /// yaxpeax's decoding (None: one decoded here from `word`).
    pub ins: Option<Instruction>,
    /// The `it` instruction itself (no code of its own).
    pub it: bool,
}

pub struct Decoded {
    pub insns: BTreeMap<u64, Insn>,
    pub leaders: BTreeSet<u64>,
    /// Where control comes from elsewhere (a jump's target, a table's): a
    /// leader not only because the instruction before is conditional.
    pub targets: BTreeSet<u64>,
    pub tables: HashMap<u64, Vec<u64>>,
    /// Each table's jump target as an expression of its index register
    /// (the switch's value is found in it).
    pub index: HashMap<u64, Expr>,
    /// Instructions before which a register is kept in `TABLE_INDEX`: a
    /// jump table's index, overwritten on the way to the jump (`ldr.w ip,
    /// [r3, ip, lsl #2]`).
    pub saves: HashMap<u64, u8>,
    pub sizes: HashMap<u64, (super::TableSize, usize)>,
}

fn cond_of(n: u32) -> ConditionCode {
    match n & 15 {
        0 => ConditionCode::EQ,
        1 => ConditionCode::NE,
        2 => ConditionCode::HS,
        3 => ConditionCode::LO,
        4 => ConditionCode::MI,
        5 => ConditionCode::PL,
        6 => ConditionCode::VS,
        7 => ConditionCode::VC,
        8 => ConditionCode::HI,
        9 => ConditionCode::LS,
        10 => ConditionCode::GE,
        11 => ConditionCode::LT,
        12 => ConditionCode::GT,
        13 => ConditionCode::LE,
        _ => ConditionCode::AL,
    }
}

fn cond_num(c: ConditionCode) -> u8 {
    match c {
        ConditionCode::EQ => 0,
        ConditionCode::NE => 1,
        ConditionCode::HS => 2,
        ConditionCode::LO => 3,
        ConditionCode::MI => 4,
        ConditionCode::PL => 5,
        ConditionCode::VS => 6,
        ConditionCode::VC => 7,
        ConditionCode::HI => 8,
        ConditionCode::LS => 9,
        ConditionCode::GE => 10,
        ConditionCode::LT => 11,
        ConditionCode::GT => 12,
        ConditionCode::LE => 13,
        ConditionCode::AL => 14,
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    ((v as i64) << (64 - bits)) >> (64 - bits)
}

/// Decode the instruction at `a` (`start` is where `code` begins).
pub fn decode(code: &[u8], start: u64, a: u64, thumb: bool) -> Option<Insn> {
    let off = (a - start) as usize;
    if thumb {
        let b = code.get(off..off + 2)?;
        let h1 = u16::from_le_bytes([b[0], b[1]]) as u32;
        let wide = matches!(h1 >> 11, 0b11101..=0b11111);
        let len = if wide { 4 } else { 2 };
        let bytes = code.get(off..off + len)?;
        let word = if wide {
            h1 << 16 | u16::from_le_bytes([bytes[2], bytes[3]]) as u32
        } else {
            h1
        };
        let it = !wide && h1 & 0xff00 == 0xbf00 && h1 & 15 != 0;
        let ins = InstDecoder::armv7_thumb()
            .decode(&mut U8Reader::new(bytes))
            .ok();
        // (VFP, which yaxpeax doesn't know, is lifted from the word.)
        if ins.is_none() && !(wide && (is_vfp(word, true) || crate::disasm::arm32::neon(word, true).is_some())) {
            return None;
        }
        let cond = ins
            .as_ref()
            .map(|i| i.condition)
            .unwrap_or(ConditionCode::AL);
        Some(Insn {
            len: len as u8,
            word,
            thumb,
            cond,
            ins,
            it,
        })
    } else {
        let b = code.get(off..off + 4)?;
        let word = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let cond = cond_of(word >> 28);
        let ins = if is_vfp(word, false) || is_media(word) || crate::disasm::arm32::neon(word, false).is_some() {
            None
        } else {
            match InstDecoder::armv7().decode(&mut U8Reader::new(b)) {
                Ok(i) => Some(i),
                Err(_) if crate::disasm::arm32::half_multiply(word).is_some() => None,
                Err(_) => return None,
            }
        };
        Some(Insn {
            len: 4,
            word,
            thumb,
            cond,
            ins,
            it: false,
        })
    }
}

/// A VFP instruction (coprocessors 10 and 11).
fn is_vfp(word: u32, thumb: bool) -> bool {
    let top = word >> 24 & 15;
    (thumb && word >> 28 == 0xe || !thumb && word >> 28 != 15)
        && matches!(top, 0xc..=0xe)
        && matches!(word >> 8 & 15, 10 | 11)
}

/// `smmul`, `smmla` and `smmls`: the high half of a signed product, added
/// to or taken from a register, rounded with an `r` at the end (a division
/// by a constant: `x / 7`). Change 1004.
fn high_product(w: u32, thumb: bool) -> Option<StmtKind> {
    let r = |lo: u32| (w >> lo & 15) as u8;
    let (d, a, n, m, minus, round) = if thumb {
        match (w >> 20, w >> 5 & 7) {
            (0xfb5, 0) => (r(8), r(12), r(16), r(0), false, w >> 4 & 1 == 1),
            (0xfb6, 0) => (r(8), r(12), r(16), r(0), true, w >> 4 & 1 == 1),
            _ => return None,
        }
    } else {
        if w >> 28 == 15 || w >> 20 & 0xff != 0x75 || w >> 4 & 1 == 0 {
            return None;
        }
        let minus = match w >> 6 & 3 {
            0 => false,
            3 => true,
            _ => return None,
        };
        (r(16), r(12), r(0), r(8), minus, w >> 5 & 1 == 1)
    };
    let wide = |x: u8| Expr::sext(Expr::reg(x), 4, 8);
    let mut p = Expr::bin(BinOp::Mul, wide(n), wide(m), 8);
    let high = |p: Expr| Expr::trunc(Expr::bin(BinOp::Shr, p, Expr::c(32, 8), 8), 4);
    let v = if !minus && !round {
        // (No carry from the low half.)
        if a == 15 { high(p) } else { Expr::bin(BinOp::Add, Expr::reg(a), high(p), 4) }
    } else {
        if a != 15 {
            let first = Expr::bin(BinOp::Shl, wide(a), Expr::c(32, 8), 8);
            p = Expr::bin(if minus { BinOp::Sub } else { BinOp::Add }, first, p, 8);
        }
        if round {
            p = Expr::bin(BinOp::Add, p, Expr::c(0x8000_0000, 8), 8);
        }
        high(p)
    };
    Some(StmtKind::Assign(Loc::Reg(d), v))
}

/// ARM state's media instructions yaxpeax doesn't decode (ubfx, uxtb,
/// rev, sdiv, ...).
fn is_media(word: u32) -> bool {
    word >> 28 != 15 && word >> 25 & 7 == 0b011 && word >> 4 & 1 == 1
}

/// Where a direct branch or call goes (with the state it goes to: a
/// Thumb target has its low bit set).
pub fn branch_target(i: &Insn, pc: u64) -> Option<u64> {
    let w = i.word;
    if !i.thumb {
        let t = (pc as i64 + 8 + sext(w & 0x00ff_ffff, 24) * 4) as u64 & 0xffff_ffff;
        if w >> 28 == 15 && w >> 25 & 7 == 0b101 {
            return Some((t + ((w >> 24 & 1) * 2) as u64) | 1);
        }
        return matches!(w >> 24 & 15, 0b1010 | 0b1011).then_some(t);
    }
    if i.len == 2 {
        let t = match w >> 11 {
            0b11100 => pc as i64 + 4 + sext(w & 0x7ff, 11) * 2,
            0b11010 | 0b11011 if (w >> 8 & 15) < 14 => pc as i64 + 4 + sext(w & 0xff, 8) * 2,
            0b10110 | 0b10111 if w & 0xf500 == 0xb100 => {
                pc as i64 + 4 + (((w >> 9 & 1) << 6 | (w >> 3 & 31) << 1) as i64)
            }
            _ => return None,
        };
        return Some((t as u64 & 0xffff_ffff) | 1);
    }
    let (h1, h2) = (w >> 16, w & 0xffff);
    if h1 >> 11 != 0b11110 || h2 & 0x8000 == 0 {
        return None;
    }
    let sb = h1 >> 10 & 1;
    let j1 = h2 >> 13 & 1;
    let j2 = h2 >> 11 & 1;
    match h2 >> 12 & 5 {
        0b000 => {
            let off = sb << 20 | j2 << 19 | j1 << 18 | (h1 & 0x3f) << 12 | (h2 & 0x7ff) << 1;
            Some(((pc as i64 + 4 + sext(off, 21)) as u64 & 0xffff_ffff) | 1)
        }
        k => {
            let i1 = !(j1 ^ sb) & 1;
            let i2 = !(j2 ^ sb) & 1;
            let off = sb << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1;
            let t = (pc as i64 + 4 + sext(off, 25)) as u64 & 0xffff_ffff;
            Some(if k == 0b100 { t & !3 } else { t | 1 })
        }
    }
}

/// What an instruction does to the flow of the code.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Flow {
    Next,
    /// `b`, `b<cond>`, `cbz` (the condition decides whether it falls
    /// through).
    Jump(u64),
    Call(u64),
    /// Returns (`bx lr`, `pop {.., pc}`, `ldr pc, [sp], #4`, `mov pc, lr`).
    Return,
    /// Jumps somewhere it doesn't say (`bx r3`, `ldr pc, [...]`).
    Indirect,
    CallIndirect,
    /// `udf`, `bkpt`, nothing to run.
    Stop,
}

fn writes_pc(i: &Instruction) -> bool {
    match i.opcode {
        O::LDM(..) | O::POP => i
            .operands
            .iter()
            .any(|o| matches!(o, Operand::RegList(l) if l & 0x8000 != 0)),
        O::B | O::BL | O::BLX | O::BX | O::CBZ | O::CBNZ | O::CMP | O::CMN | O::TST | O::TEQ => {
            false
        }
        _ => matches!(i.operands[0], Operand::Reg(r) if r.number() == 15),
    }
}

fn flow(i: &Insn, pc: u64) -> Flow {
    let w = i.word;
    if let Some(t) = branch_target(i, pc) {
        let call = if i.thumb {
            i.len == 4 && w & 0x4000 != 0 && w >> 27 == 0b11110
        } else {
            w >> 24 & 15 == 0b1011 || w >> 28 == 15
        };
        return if call { Flow::Call(t) } else { Flow::Jump(t) };
    }
    let Some(ins) = &i.ins else {
        // (VFP and media instructions don't branch; `udf` stops.)
        if !i.thumb && w & 0x0ff0_00f0 == 0x07f0_00f0 {
            return Flow::Stop;
        }
        return Flow::Next;
    };
    match ins.opcode {
        O::UDF | O::BKPT => Flow::Stop,
        O::TBB | O::TBH => Flow::Indirect,
        O::BX => match ins.operands[0] {
            Operand::Reg(r) if r.number() == LR => Flow::Return,
            _ => Flow::Indirect,
        },
        O::BLX => Flow::CallIndirect,
        _ if writes_pc(ins) => {
            let from_sp = match (ins.opcode, &ins.operands) {
                (O::LDM(..), [Operand::RegWBack(r, _), ..]) => r.number() == SP,
                (O::POP, _) => true,
                (O::LDR, [_, Operand::RegDerefPostindexOffset(r, _, _, _), ..]) => r.number() == SP,
                (O::MOV, [_, Operand::Reg(r), ..]) => r.number() == LR,
                _ => false,
            };
            if from_sp {
                Flow::Return
            } else {
                Flow::Indirect
            }
        }
        _ => Flow::Next,
    }
}

fn noreturn_call(t: u64, ctx: &Ctx) -> bool {
    let t = t & !1;
    ctx.known_noreturn(t) || (ctx.name_at)(t).is_some_and(|n| super::is_noreturn(&n))
}

/// The conditions an `it` gives the instructions after it.
pub fn it_conditions(h: u32) -> Vec<ConditionCode> {
    let first = h >> 4 & 15;
    let mask = h & 15;
    let n = 4 - mask.trailing_zeros();
    let base = cond_of(first);
    let mut out = vec![base];
    for k in 1..n {
        let bit = mask >> (4 - k) & 1;
        out.push(if bit == first & 1 {
            base
        } else {
            cond_of(first ^ 1)
        });
    }
    out
}

/// The function's instructions from `start`, following its branches;
/// `roots` are more entries; with `fill`, code in its range nothing
/// reaches is decoded too. `thumb`: the state it starts in.
pub fn discover(
    code: &[u8],
    start: u64,
    thumb: bool,
    ctx: &Ctx,
    roots: &[u64],
    fill: bool,
) -> Decoded {
    let end = start + code.len() as u64;
    let inside = |a: u64| a >= start && a < end;
    let mut d = Decoded {
        insns: BTreeMap::new(),
        leaders: BTreeSet::from([start]),
        targets: BTreeSet::from([start]),
        tables: HashMap::default(),
        index: HashMap::default(),
        saves: HashMap::default(),
        sizes: HashMap::default(),
    };
    let mut work = vec![start];
    let mut extra: Vec<u64> = roots.iter().rev().copied().filter(|&r| inside(r)).collect();
    let mut tried: BTreeSet<u64> = BTreeSet::new();
    // Conditions an `it` gave, by the address of the instruction.
    let mut it_cond: HashMap<u64, ConditionCode> = HashMap::default();
    loop {
        while let Some(mut pc) = work.pop() {
            loop {
                if !inside(pc) || d.insns.contains_key(&pc) {
                    break;
                }
                let Some(mut i) = decode(code, start, pc, thumb) else {
                    break;
                };
                if let Some(c) = it_cond.get(&pc) {
                    i.cond = *c;
                }
                let next = pc + i.len as u64;
                if i.it {
                    // The instructions it covers each get their condition.
                    let mut a = next;
                    for c in it_conditions(i.word) {
                        it_cond.insert(a, c);
                        let Some(n) = decode(code, start, a, thumb) else {
                            break;
                        };
                        a += n.len as u64;
                    }
                }
                let conditional = i.cond != ConditionCode::AL && !i.it;
                // (cbz/cbnz: a test of their own; they go on too.)
                let cbz = i.thumb && i.len == 2 && i.word & 0xf500 == 0xb100;
                let f = flow(&i, pc);
                d.insns.insert(pc, i);
                // A conditional instruction is a block of its own (its
                // body a branch skips), and the one after it starts one.
                if conditional {
                    d.leaders.insert(pc);
                    d.leaders.insert(next);
                }
                match f {
                    Flow::Next => {}
                    Flow::Jump(t) => {
                        let t = t & !1;
                        if inside(t) {
                            d.leaders.insert(t);
                            d.targets.insert(t);
                            work.push(t);
                        }
                        if cbz {
                            d.leaders.insert(next);
                            d.targets.insert(next);
                        } else if !conditional {
                            break;
                        }
                    }
                    Flow::Call(t) => {
                        if !conditional && noreturn_call(t, ctx) {
                            break;
                        }
                    }
                    Flow::CallIndirect => {}
                    Flow::Indirect => {
                        if let Some((ts, how, index)) = jump_table(&d, code, start, pc, ctx) {
                            for &t in &ts {
                                if inside(t) {
                                    d.leaders.insert(t);
                                    d.targets.insert(t);
                                    work.push(t);
                                }
                            }
                            d.sizes.insert(pc, (how, ts.len()));
                            d.tables.insert(pc, ts);
                            d.index.insert(pc, index);
                            if let Some((at, r)) = offset_table_load(&d, pc) {
                                d.saves.insert(at, r);
                            }
                        }
                        if !conditional {
                            break;
                        }
                    }
                    Flow::Return | Flow::Stop if !conditional => break,
                    Flow::Return | Flow::Stop => {}
                }
                pc = next;
            }
        }
        if !extra.is_empty() {
            for r in extra.drain(..) {
                d.leaders.insert(r);
                d.targets.insert(r);
                work.push(r);
            }
            continue;
        }
        if fill && let Some(r) = gap_root(&d, code, start, thumb, &tried) {
            tried.insert(r);
            d.leaders.insert(r);
            d.targets.insert(r);
            work.push(r);
            continue;
        }
        break;
    }
    d
}

/// The first instruction in the function's range nothing reached, not
/// tried before (literal pools are skipped: words a load reads).
fn gap_root(
    d: &Decoded,
    code: &[u8],
    start: u64,
    thumb: bool,
    tried: &BTreeSet<u64>,
) -> Option<u64> {
    let step = if thumb { 2 } else { 4 };
    let end = start + (code.len() as u64 & !(step - 1));
    let literals: BTreeSet<u64> = d
        .insns
        .iter()
        .filter_map(|(a, i)| literal_address(i, *a))
        .flat_map(|a| [a, a + 4])
        .collect();
    let mut p = start;
    while p < end {
        if let Some(i) = d.insns.get(&p) {
            p += i.len as u64;
            continue;
        }
        if literals.contains(&p) || literals.contains(&(p & !3)) {
            p += step;
            continue;
        }
        let off = (p - start) as usize;
        let zero = code[off..(off + step as usize).min(code.len())]
            .iter()
            .all(|&b| b == 0);
        if zero || tried.contains(&p) {
            p += step;
            continue;
        }
        return Some(p);
    }
    None
}

/// The address a pc-relative load reads (`ldr r3, [pc, #56]`, `vldr`).
pub fn literal_address(i: &Insn, pc: u64) -> Option<u64> {
    let base = if i.thumb { (pc + 4) & !3 } else { pc + 8 };
    if let Some(ins) = &i.ins {
        if !matches!(
            ins.opcode,
            O::LDR | O::LDRD | O::LDRB | O::LDRH | O::LDRSH | O::LDRSB
        ) {
            return None;
        }
        return ins.operands.iter().find_map(|o| match o {
            Operand::RegDerefPreindexOffset(r, off, add, false) if r.number() == PC => {
                let off = *off as u64;
                Some(if *add { base + off } else { base - off })
            }
            _ => None,
        });
    }
    // vldr dN/sN, [pc, #imm]
    let w = i.word;
    if is_vfp(w, i.thumb) && w >> 24 & 15 == 0xd && w >> 20 & 0x3 == 1 && w >> 16 & 15 == 15 {
        let off = ((w & 0xff) * 4) as u64;
        return Some(if w >> 23 & 1 == 1 {
            base + off
        } else {
            base - off
        });
    }
    None
}

/// What set the flags last, for the meaning of the carry.
#[derive(Clone, Copy, PartialEq)]
enum FlagsBy {
    Sub,
    Other,
    FCmp,
}

pub struct Lifter<'a> {
    ctx: &'a Ctx<'a>,
    flags_by: FlagsBy,
    /// What the last compare of floating-point numbers compared, while both
    /// hold it.
    compared: Option<(Expr, Expr)>,
    /// The flags were last set by a 32-bit add or subtract whose operands
    /// are kept in `LOW_A` and `LOW_B` (and which): a carry read next is
    /// the low half's of a 64-bit add or subtract (`subs r0, r0, r2; sbc
    /// r1, r1, r3`).
    low: Option<BinOp>,
    /// For d0-d15, in this block: written last as the double (1) or as one
    /// of its two singles (2), or not known (0). s(2n) and s(2n+1) are
    /// d(n)'s halves: `vldr d8, [r0]; vmov r2, s17` reads d8's high word.
    vfp_last: [u8; 16],
    /// d0-d15 whose singles some instruction of the function writes (bit
    /// n: s2n or s2n+1). One never written so is only ever a double: its
    /// singles read are its halves, in any block.
    singles_written: u16,
    /// The same, as found while lifting (for `singles_written`).
    written_now: u16,
}

/// Where the operands of the last flag-setting add or subtract are kept.
const LOW_A: Loc = Loc::Temp(0xa320);
const LOW_B: Loc = Loc::Temp(0xa321);
/// A jump table's index kept before the load that overwrites it.
const TABLE_INDEX: Loc = Loc::Temp(0xa322);

/// Two registers' values as one 64-bit value (hi:lo).
fn pair(hi: Expr, lo: Expr) -> Expr {
    Expr::bin(
        BinOp::Or,
        Expr::bin(BinOp::Shl, Expr::zext(hi, 4, 8), Expr::c(32, 8), 8),
        Expr::zext(lo, 4, 8),
        8,
    )
}

fn shift_op(s: ShiftStyle) -> BinOp {
    match s {
        ShiftStyle::LSL => BinOp::Shl,
        ShiftStyle::LSR => BinOp::Shr,
        ShiftStyle::ASR => BinOp::Sar,
        _ => BinOp::Ror,
    }
}

impl<'a> Lifter<'a> {
    pub fn new(ctx: &'a Ctx<'a>) -> Lifter<'a> {
        Lifter {
            ctx,
            flags_by: FlagsBy::Other,
            compared: None,
            low: None,
            vfp_last: [0; 16],
            singles_written: u16::MAX,
            written_now: 0,
        }
    }

    /// Reset tracked flag-producer state (e.g. after `svc` updates `CPSR.C`
    /// directly via BSD's carry-flag error convention).
    pub fn reset_flags_by(&mut self) {
        self.flags_by = FlagsBy::Other;
        self.low = None;
    }

    /// Keep a flag-setting add's or subtract's operands for a carry read
    /// later (or forget them: anything else set the flags).
    fn keep_low(&mut self, op: Option<BinOp>, a: &Expr, b: &Expr, out: &mut Vec<StmtKind>) {
        self.low = op;
        if op.is_some() {
            out.push(StmtKind::Assign(LOW_A, a.clone()));
            out.push(StmtKind::Assign(LOW_B, b.clone()));
        }
    }

    /// ARM's carry flag (0 or 1, 32 bits) as what set it says: the low
    /// half's carry out of its add, or "no borrow" out of its subtract.
    fn arm_carry(&self) -> Expr {
        let (la, lb) = (Expr::Loc(LOW_A), Expr::Loc(LOW_B));
        match self.low {
            Some(BinOp::Sub) => Expr::zext(Expr::cmp(CmpOp::Uge, la, lb, 4), 1, 4),
            Some(_) => {
                let sum = Expr::bin(BinOp::Add, la, lb.clone(), 4);
                Expr::zext(Expr::cmp(CmpOp::Ult, sum, lb, 4), 1, 4)
            }
            None => {
                let c = Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags)));
                // (After a subtraction x86's carry is the borrow: ARM's
                // the opposite.)
                let c = if self.flags_by == FlagsBy::Sub {
                    Expr::lnot(c)
                } else {
                    c
                };
                Expr::zext(c, 1, 4)
            }
        }
    }

    /// A register's value; the pc reads as the address of the
    /// instruction plus 8 (ARM) or 4 (Thumb).
    fn reg(&self, r: u8, pc: u64, thumb: bool) -> Expr {
        if r == PC {
            return Expr::Global(pc + if thumb { 4 } else { 8 });
        }
        Expr::reg(r)
    }

    fn shifted(&self, s: RegShift, pc: u64, thumb: bool) -> Expr {
        match s.into_shift() {
            RegShiftStyle::RegImm(i) => {
                let r = self.reg(i.shiftee().number(), pc, thumb);
                match i.stype() {
                    ShiftStyle::LSL if i.imm() == 0 => r,
                    ShiftStyle::RRX => {
                        // (c << 31) | (r >> 1)
                        let carry =
                            Expr::zext(Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))), 1, 4);
                        Expr::bin(
                            BinOp::Or,
                            Expr::bin(BinOp::Shl, carry, Expr::c(31, 4), 4),
                            Expr::bin(BinOp::Shr, r, Expr::c(1, 4), 4),
                            4,
                        )
                    }
                    // (`asr #32` fills with the sign, `lsr #32` leaves
                    // nothing: as `>> 31` and 0, a shift as wide as the
                    // value being none in C. Change 620.)
                    ShiftStyle::ASR if i.imm() >= 32 && !crate::switches::on("KIRE_ARM32_SHIFTER_CARRY_OFF") => {
                        Expr::bin(BinOp::Sar, r, Expr::c(31, 4), 4)
                    }
                    ShiftStyle::LSR if i.imm() >= 32 && !crate::switches::on("KIRE_ARM32_SHIFTER_CARRY_OFF") => {
                        Expr::c(0, 4)
                    }
                    st => Expr::bin(shift_op(st), r, Expr::c(i.imm() as u64, 4), 4),
                }
            }
            RegShiftStyle::RegReg(rr) => Expr::bin(
                shift_op(rr.stype()),
                self.reg(rr.shiftee().number(), pc, thumb),
                Expr::bin(
                    BinOp::And,
                    self.reg(rr.shifter().number(), pc, thumb),
                    Expr::c(0xff, 4),
                    4,
                ),
                4,
            ),
        }
    }

    /// A register shifted by a constant: the shifter's carry out (the
    /// last bit shifted out), 0 or 1; None for no shift (the carry kept)
    /// or anything else.
    fn shifter_carry(&self, o: &Operand, pc: u64, thumb: bool) -> Option<Expr> {
        let Operand::RegShift(s) = o else {
            return None;
        };
        let RegShiftStyle::RegImm(i) = s.into_shift() else {
            return None;
        };
        let r = self.reg(i.shiftee().number(), pc, thumb);
        let n = i.imm() as u64;
        let bit = match i.stype() {
            ShiftStyle::LSL if n == 0 => return None,
            ShiftStyle::LSL if n <= 32 => 32 - n,
            ShiftStyle::LSR | ShiftStyle::ASR | ShiftStyle::ROR if (1..=32).contains(&n) => n - 1,
            ShiftStyle::RRX => 0,
            _ => return None,
        };
        Some(Expr::bin(
            BinOp::And,
            Expr::bin(BinOp::Shr, r, Expr::c(bit, 4), 4),
            Expr::c(1, 4),
            4,
        ))
    }

    /// A logical operation's carry out (`ands`, `movs`, `tst`...): the
    /// shifter's for a register shifted by a constant; for an immediate
    /// made by a rotation, its top bit; for a plain register or an
    /// immediate not rotated, the carry as it was (ARM keeps it). None
    /// for a register shifted by a register. Change 626,
    /// `KIRE_ARM32_LOGIC_CARRY_KEEP_OFF` (the carry 0, as before).
    fn logic_carry(&self, o: &Operand, pc: u64, thumb: bool) -> Option<Expr> {
        if crate::switches::on("KIRE_ARM32_LOGIC_CARRY_KEEP_OFF") {
            return None;
        }
        match o {
            Operand::RegShift(s) => match s.into_shift() {
                RegShiftStyle::RegImm(_) => self.shifter_carry(o, pc, thumb).or_else(|| Some(self.arm_carry())),
                _ => None,
            },
            Operand::Reg(_) => Some(self.arm_carry()),
            Operand::Imm12(_) | Operand::Imm32(_) => {
                let v = match o {
                    Operand::Imm12(v) => *v as u32,
                    Operand::Imm32(v) => *v,
                    _ => 0,
                };
                let (lo, b) = (v & 0xff, v >> 8 & 0xff);
                let plain = v <= 0xff
                    || (thumb && (v == lo | lo << 16 || v == (b << 8) | (b << 24) || v == lo * 0x0101_0101));
                Some(if plain { self.arm_carry() } else { Expr::c((v >> 31) as u64, 4) })
            }
            _ => None,
        }
    }

    fn read(&self, o: &Operand, pc: u64, thumb: bool) -> Option<Expr> {
        Some(match o {
            Operand::Reg(r) | Operand::RegWBack(r, _) => self.reg(r.number(), pc, thumb),
            Operand::Imm12(v) => Expr::c(*v as u64, 4),
            Operand::Imm32(v) => Expr::c(*v as u64, 4),
            Operand::RegShift(s) => self.shifted(*s, pc, thumb),
            _ => return None,
        })
    }

    /// A memory operand: its address, and the base register's update
    /// before (pre-index with writeback) or after (post-index).
    fn mem(
        &self,
        o: &Operand,
        pc: u64,
        thumb: bool,
    ) -> Option<(Expr, Option<StmtKind>, Option<StmtKind>)> {
        let lit = |a: u64| Expr::Global(a & 0xffff_ffff);
        let addsub = |base: Expr, off: Expr, add: bool| {
            Expr::bin(if add { BinOp::Add } else { BinOp::Sub }, base, off, 4)
        };
        Some(match o {
            Operand::RegDeref(r) => (self.reg(r.number(), pc, thumb), None, None),
            Operand::RegDerefPreindexOffset(r, off, add, wb) => {
                if r.number() == PC && !*wb {
                    let base = if thumb { (pc + 4) & !3 } else { pc + 8 };
                    let o = *off as u64;
                    return Some((lit(if *add { base + o } else { base - o }), None, None));
                }
                let a = addsub(Expr::reg(r.number()), Expr::c(*off as u64, 4), *add);
                if *wb {
                    (
                        Expr::reg(r.number()),
                        Some(StmtKind::Assign(Loc::Reg(r.number()), a)),
                        None,
                    )
                } else {
                    (a, None, None)
                }
            }
            Operand::RegDerefPostindexOffset(r, off, add, _) => {
                let base = Expr::reg(r.number());
                let n = addsub(base.clone(), Expr::c(*off as u64, 4), *add);
                (base, None, Some(StmtKind::Assign(Loc::Reg(r.number()), n)))
            }
            Operand::RegDerefPreindexReg(r, m, add, wb) => {
                let a = addsub(self.reg(r.number(), pc, thumb), Expr::reg(m.number()), *add);
                if *wb {
                    (
                        Expr::reg(r.number()),
                        Some(StmtKind::Assign(Loc::Reg(r.number()), a)),
                        None,
                    )
                } else {
                    (a, None, None)
                }
            }
            Operand::RegDerefPostindexReg(r, m, add, _) => {
                let base = Expr::reg(r.number());
                let n = addsub(base.clone(), Expr::reg(m.number()), *add);
                (base, None, Some(StmtKind::Assign(Loc::Reg(r.number()), n)))
            }
            Operand::RegDerefPreindexRegShift(r, s, add, wb) => {
                let a = addsub(
                    self.reg(r.number(), pc, thumb),
                    self.shifted(*s, pc, thumb),
                    *add,
                );
                if *wb {
                    (
                        Expr::reg(r.number()),
                        Some(StmtKind::Assign(Loc::Reg(r.number()), a)),
                        None,
                    )
                } else {
                    (a, None, None)
                }
            }
            Operand::RegDerefPostindexRegShift(r, s, add, _) => {
                let base = Expr::reg(r.number());
                let n = addsub(base.clone(), self.shifted(*s, pc, thumb), *add);
                (base, None, Some(StmtKind::Assign(Loc::Reg(r.number()), n)))
            }
            _ => return None,
        })
    }

    /// An ARM condition as the flags' condition with the same meaning
    /// for what set them (after a subtraction the carry is "no borrow").
    pub fn cond(&self, c: ConditionCode) -> Expr {
        let c = cond_num(c);
        let sub = self.flags_by == FlagsBy::Sub;
        let fcmp = self.flags_by == FlagsBy::FCmp;
        // (A float compare's flags after `vmrs`: N less, Z equal, C greater,
        // equal or unordered, V unordered; each condition with its meaning
        // for NaN: `mi` is an ordered less, `!(d7 >= x)` had been true for a
        // NaN, `hi` greater or unordered. FCmp's L, Le: ordered `<`, `<=`;
        // Ge, G their negations. SQLite's `sqlite3VdbeMemIntegerify` on
        // 32-bit ARM. Change 611, `KIRE_A32_FCMP_NAN_OFF`.)
        if fcmp && !crate::switches::on("KIRE_A32_FCMP_NAN_OFF") {
            let cc = match c {
                0 => Cc::E,
                1 => Cc::Ne,
                2 | 5 => Cc::Ge,
                3 | 4 => Cc::L,
                6 => Cc::P,
                7 => Cc::Np,
                8 => Cc::G,
                9 => Cc::Le,
                10 => Cc::Ae,
                11 => Cc::B,
                12 => Cc::A,
                13 => Cc::Be,
                _ => return Expr::Const(1, 1),
            };
            return Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags)));
        }
        let cc = match c & 0xe {
            0 => Cc::E,
            2 => {
                if sub || fcmp {
                    Cc::Ae
                } else {
                    Cc::B
                }
            }
            4 => {
                if fcmp {
                    Cc::B
                } else {
                    Cc::S
                }
            }
            6 => Cc::O,
            8 => {
                if sub || fcmp {
                    Cc::A
                } else if !crate::switches::on("KIRE_ARM32_ADD_HI_OFF") {
                    // (After an add (or a logical operation): ARM's carry is
                    // the carry out, x86's too, so `hi` is carry and not
                    // zero, `ls` no carry or zero: `subs r3, r5, #1; adds
                    // r3, #3; bls` (SQLite's `xDel` not 0 nor -1 in
                    // `sqlite3_result_blob64`), `__unknown("hi")` before.
                    // Change 625, `KIRE_ARM32_ADD_HI_OFF`.)
                    let f = || Box::new(Expr::Loc(Loc::Flags));
                    return if c & 1 == 0 {
                        Expr::LAnd(Box::new(Expr::Cond(Cc::B, f())), Box::new(Expr::Cond(Cc::Ne, f())))
                    } else {
                        Expr::LOr(Box::new(Expr::Cond(Cc::Ae, f())), Box::new(Expr::Cond(Cc::E, f())))
                    };
                } else {
                    return Expr::Unknown("hi".into());
                }
            }
            10 => {
                if fcmp {
                    Cc::Ae
                } else {
                    Cc::Ge
                }
            }
            12 => {
                if fcmp {
                    Cc::A
                } else {
                    Cc::G
                }
            }
            _ => return Expr::Const(1, 1),
        };
        let cc = if c & 1 == 1 { cc.negate() } else { cc };
        let cc = match (self.flags_by, c) {
            (FlagsBy::FCmp, 11) => Cc::B,
            (FlagsBy::FCmp, 13) => Cc::Be,
            _ => cc,
        };
        Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags)))
    }


    /// A PLT entry's ARM code reached from Thumb (`blx fflush@plt+4`,
    /// past the Thumb caller's `bx pc` stub the entry starts with): the
    /// entry, the import.
    fn plt_entry(&self, tgt: u64) -> u64 {
        let stub = tgt >= 4
            && !crate::switches::on("KIRE_ARM32_PLT_THUMB_OFF")
            && (self.ctx.read)(tgt - 4, 4).is_some_and(|b| {
                matches!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), 0xe7fd_4778 | 0x46c0_4778)
            });
        if stub { tgt - 4 } else { tgt }
    }
    fn call(&self, callee: Callee, tail: bool) -> StmtKind {
        let (clobbers, arg_regs) = call_regs();
        StmtKind::Call {
            ret: Some(Loc::Reg(0)),
            ret2: None,
            callee,
            args: Vec::new(),
            clobbers,
            arg_regs,
            tail,
            hints: Default::default(),
        }
    }

    fn asm(&self, i: &Insn) -> StmtKind {
        StmtKind::Asm {
            text: format!("/* {:0w$x} */", i.word, w = if i.len == 2 { 4 } else { 8 }),
            reads: Vec::new(),
            writes: Vec::new(),
        }
    }

    /// The statements of one instruction (unconditional: the caller puts
    /// a conditional one's under its branch).
    pub fn lift(&mut self, i: &Insn, pc: u64) -> Vec<StmtKind> {
        if i.it {
            return vec![StmtKind::Nop];
        }
        let out = match &i.ins {
            Some(ins) => self.lift_ins(i, ins, pc),
            None => self.lift_word(i, pc),
        };
        let out = out.unwrap_or_else(|| vec![self.asm(i)]);
        for k in &out {
            if let StmtKind::Assign(Loc::Reg(r), _) = k {
                // (`s14` is half of `d7`, too.)
                let d = if (S0..S0 + 32).contains(r) { D0 + (r - S0) / 2 } else { *r };
                let holds = |e: &Expr| {
                    !e.walk_any(&Expr::reg(*r))
                        && !e.walk_any(&Expr::reg(d))
                        && (!(D0..D0 + 16).contains(r) || (0..2).all(|k| !e.walk_any(&Expr::reg(S0 + 2 * (r - D0) + k))))
                };
                if self.compared.as_ref().is_some_and(|(a, b)| !holds(a) || !holds(b)) {
                    self.compared = None;
                }
                if (D0..D0 + 16).contains(r) {
                    self.vfp_last[(r - D0) as usize] = 1;
                } else if (S0..S0 + 32).contains(r) {
                    self.vfp_last[((r - S0) / 2) as usize] = 2;
                    self.written_now |= 1 << ((r - S0) / 2);
                }
            }
        }
        out
    }

    /// A new block: what was written last isn't known.
    pub fn block_start(&mut self) {
        self.vfp_last = [0; 16];
        self.compared = None;
    }

    fn set_flags(&mut self, op: FlagOp, a: Expr, b: Expr, by: FlagsBy, out: &mut Vec<StmtKind>) {
        self.flags_by = by;
        self.low = None;
        // (A compare of doubles is 8 bytes wide: `vcmp.f64 d0, #0.0` read
        // as one of floats had d0 typed a vector, `__lo_f32(d0) >= 0.0`.)
        let w = match (&op, &a) {
            (FlagOp::FCmp, Expr::Bits(_, 8, _)) if !crate::switches::on("KIRE_FLOAT_REGS32_OFF") => 8,
            _ => 4,
        };
        out.push(StmtKind::Assign(
            Loc::Flags,
            Expr::Flags(op, Box::new(a), Box::new(b), w),
        ));
    }

    /// The flags of a 64-bit compare (`subs`/`cmp` then `sbcs`).
    fn set_flags64(&mut self, a: Expr, b: Expr, out: &mut Vec<StmtKind>) {
        self.flags_by = FlagsBy::Sub;
        self.low = None;
        out.push(StmtKind::Assign(
            Loc::Flags,
            Expr::Flags(FlagOp::Sub, Box::new(a), Box::new(b), 8),
        ));
    }

    fn lift_ins(&mut self, i: &Insn, ins: &Instruction, pc: u64) -> Option<Vec<StmtKind>> {
        let t = i.thumb;
        let ops = &ins.operands;
        let mut out = Vec::new();
        // (In an `it` block a 16-bit instruction doesn't set the flags.)
        let s = ins.s && !(t && !ins.wide && i.cond != ins.condition);
        let rd = |o: &Operand| match o {
            Operand::Reg(r) | Operand::RegWBack(r, _) => Some(r.number()),
            _ => None,
        };
        // The operands of a data-processing instruction: (rd, a, b) with
        // two-operand forms (`adds r0, #3`, Thumb's `add r2, pc`) as rd op b.
        let three = |me: &Self| -> Option<(u8, Expr, Expr)> {
            let d = rd(&ops[0])?;
            match (&ops[1], &ops[2]) {
                (x, Operand::Nothing) => Some((d, Expr::reg(d), me.read(x, pc, t)?)),
                (a, b) => Some((d, me.read(a, pc, t)?, me.read(b, pc, t)?)),
            }
        };
        match ins.opcode {
            O::NOP
            | O::HINT
            | O::YIELD
            | O::WFE
            | O::WFI
            | O::SEV
            | O::DMB
            | O::DSB
            | O::ISB
            | O::PLD
            | O::PLI
            | O::CLREX
            | O::CSDB => out.push(StmtKind::Nop),
            // (ARM state's hints, `nop {0}`: yaxpeax doesn't name them.)
            O::Invalid if !t && i.word & 0x0fff_ff00 == 0x0320_f000 => out.push(StmtKind::Nop),
            O::ADR => {
                let d = rd(&ops[0])?;
                // (ARM state: `add r3, pc, #868`, yaxpeax's operands rd,
                // pc, the immediate; it had been left an unknown
                // instruction, and a 64-bit constant `ldrd` read through it
                // lost: SQLite's `strftime` dividing by 86400000. Change
                // 712, `KIRE_ARM_ADR_PC_OFF`.)
                let imm = match ops[1] {
                    Operand::Reg(r) if r.number() == PC && !crate::switches::on("KIRE_ARM_ADR_PC_OFF") => ops[2],
                    o => o,
                };
                let off = match imm {
                    Operand::Imm32(v) => v as i32 as i64,
                    Operand::Imm12(v) => v as i64,
                    _ => return None,
                };
                let base = if t { (pc + 4) & !3 } else { pc + 8 };
                // (ARM's `sub rd, pc, #imm` form: yaxpeax gives the
                // offset as it adds it.)
                let neg = !t && i.word >> 21 & 15 == 2;
                let a = if neg {
                    base as i64 - off
                } else {
                    base as i64 + off
                };
                out.push(StmtKind::Assign(
                    Loc::Reg(d),
                    Expr::Global(a as u64 & 0xffff_ffff),
                ));
            }
            O::AND
            | O::EOR
            | O::SUB
            | O::RSB
            | O::ADD
            | O::ADC
            | O::SBC
            | O::RSC
            | O::ORR
            | O::BIC
            | O::ORN => {
                let (d, a, b) = three(self)?;
                let last_op = ops.iter().rev().find(|o| !matches!(o, Operand::Nothing));
                let shifter_c = last_op.and_then(|o| self.shifter_carry(o, pc, t));
                let logic_c = last_op.and_then(|o| self.logic_carry(o, pc, t));
                let carry = || self.arm_carry();
                // (A 64-bit subtract's high half, compared: the two pairs'
                // values.)
                let low = self.low;
                let v = match ins.opcode {
                    O::AND => Expr::bin(BinOp::And, a.clone(), b.clone(), 4),
                    O::EOR => Expr::bin(BinOp::Xor, a.clone(), b.clone(), 4),
                    O::SUB => Expr::bin(BinOp::Sub, a.clone(), b.clone(), 4),
                    O::RSB => Expr::bin(BinOp::Sub, b.clone(), a.clone(), 4),
                    O::ADD => Expr::bin(BinOp::Add, a.clone(), b.clone(), 4),
                    O::ORR => Expr::bin(BinOp::Or, a.clone(), b.clone(), 4),
                    O::BIC => {
                        Expr::bin(BinOp::And, a.clone(), Expr::Not(Box::new(b.clone()), 4), 4)
                    }
                    O::ORN => Expr::bin(BinOp::Or, a.clone(), Expr::Not(Box::new(b.clone()), 4), 4),
                    // (The carry: in the ARM sense, set for "no borrow"
                    // after a subtraction; read as the flags' own.)
                    O::ADC => Expr::bin(
                        BinOp::Add,
                        Expr::bin(BinOp::Add, a.clone(), b.clone(), 4),
                        carry(),
                        4,
                    ),
                    O::SBC => Expr::bin(
                        BinOp::Sub,
                        Expr::bin(BinOp::Sub, a.clone(), b.clone(), 4),
                        Expr::bin(BinOp::Xor, carry(), Expr::c(1, 4), 4),
                        4,
                    ),
                    _ => Expr::bin(
                        BinOp::Sub,
                        Expr::bin(BinOp::Sub, b.clone(), a.clone(), 4),
                        Expr::bin(BinOp::Xor, carry(), Expr::c(1, 4), 4),
                        4,
                    ),
                };
                if d == PC {
                    // `add pc, pc, r3, lsl #2` and the like: a computed jump.
                    out.push(StmtKind::IndirectJump(v, Vec::new()));
                    return Some(out);
                }
                // (A flag-setting add or subtract keeps its operands for a
                // carry read next, before rd changes them.)
                let keeps = s && matches!(ins.opcode, O::ADD | O::SUB | O::RSB);
                let (ka, kb) = if ins.opcode == O::RSB {
                    (&b, &a)
                } else {
                    (&a, &b)
                };
                if keeps {
                    out.push(StmtKind::Assign(LOW_A, ka.clone()));
                    out.push(StmtKind::Assign(LOW_B, kb.clone()));
                }
                // `subs`/`cmp` then `sbcs`: a 64-bit compare, of the
                // operands before rd changes them.
                let wide = s && ins.opcode == O::SBC && low == Some(BinOp::Sub);
                if wide {
                    self.set_flags64(
                        pair(a.clone(), Expr::Loc(LOW_A)),
                        pair(b.clone(), Expr::Loc(LOW_B)),
                        &mut out,
                    );
                }
                out.push(StmtKind::Assign(Loc::Reg(d), v));
                if s && !wide {
                    let r = Expr::reg(d);
                    match ins.opcode {
                        O::SUB => self.set_flags(FlagOp::SubR, r, b, FlagsBy::Sub, &mut out),
                        O::RSB => self.set_flags(FlagOp::SubR, r, a, FlagsBy::Sub, &mut out),
                        O::ADD => self.set_flags(FlagOp::AddR, r, b, FlagsBy::Other, &mut out),
                        O::ADC => self.set_flags(FlagOp::AddCR, r, b, FlagsBy::Other, &mut out),
                        O::SBC | O::RSC => {
                            self.set_flags(FlagOp::SubCR, r, b, FlagsBy::Sub, &mut out)
                        }
                        // (A register shifted by a constant: the carry is
                        // the shifter's, `ands r3, r3, r2, asr #32; it cc`
                        // (gcc's rounding of a signed division by 256,
                        // `luaK_settablesize`). Change 620,
                        // `KIRE_ARM32_SHIFTER_CARRY_OFF`.)
                        O::AND | O::EOR | O::ORR | O::BIC | O::ORN
                            if !crate::switches::on("KIRE_ARM32_SHIFTER_CARRY_OFF")
                                && let Some(c) = shifter_c.clone() =>
                        {
                            self.set_flags(FlagOp::LogicC, r, c, FlagsBy::Other, &mut out)
                        }
                        O::AND | O::EOR | O::ORR | O::BIC | O::ORN if let Some(c) = logic_c.clone() => {
                            self.set_flags(FlagOp::LogicC, r, c, FlagsBy::Other, &mut out)
                        }
                        _ => self.set_flags(
                            FlagOp::LogicR,
                            r,
                            Expr::c(0, 4),
                            FlagsBy::Other,
                            &mut out,
                        ),
                    }
                    if keeps {
                        self.low = Some(if ins.opcode == O::ADD {
                            BinOp::Add
                        } else {
                            BinOp::Sub
                        });
                    }
                }
            }
            O::CMP | O::CMN | O::TST | O::TEQ => {
                let a = self.read(&ops[0], pc, t)?;
                let b = self.read(&ops[1], pc, t)?;
                match ins.opcode {
                    O::CMP => {
                        self.set_flags(FlagOp::Sub, a.clone(), b.clone(), FlagsBy::Sub, &mut out);
                        self.keep_low(Some(BinOp::Sub), &a, &b, &mut out);
                    }
                    // `cmn r3, #3` sets the flags `cmp r3, #-3` would (the
                    // carry too: r3 + 3 carries when r3 >= -3), so the
                    // unsigned conditions after it (`bls`, `bhi`) have
                    // their meaning (SQLite's `unixMapfile`, `__unknown("hi")`
                    // before). Not for 0 nor 0x80000000, whose negation
                    // changes the carry or the overflow.
                    O::CMN
                        if matches!(b, Expr::Const(k, _) if k as u32 != 0 && k as u32 != 0x8000_0000)
                            && !crate::switches::on("KIRE_ARM32_CMN_IMM_OFF") =>
                    {
                        let Expr::Const(k, _) = b else { unreachable!() };
                        let b = Expr::c((k as u32).wrapping_neg() as u64, 4);
                        self.set_flags(FlagOp::Sub, a.clone(), b.clone(), FlagsBy::Sub, &mut out);
                        self.keep_low(Some(BinOp::Sub), &a, &b, &mut out);
                    }
                    O::CMN => {
                        let sum = Expr::bin(BinOp::Add, a.clone(), b.clone(), 4);
                        self.set_flags(FlagOp::AddR, sum, b.clone(), FlagsBy::Other, &mut out);
                        self.keep_low(Some(BinOp::Add), &a, &b, &mut out);
                    }
                    O::TST | O::TEQ if let Some(c) = self.logic_carry(&ops[1], pc, t) => {
                        let op = if ins.opcode == O::TST { BinOp::And } else { BinOp::Xor };
                        let x = Expr::bin(op, a, b, 4);
                        self.set_flags(FlagOp::LogicC, x, c, FlagsBy::Other, &mut out)
                    }
                    O::TST => self.set_flags(FlagOp::Logic, a, b, FlagsBy::Other, &mut out),
                    _ => {
                        let x = Expr::bin(BinOp::Xor, a, b, 4);
                        self.set_flags(FlagOp::LogicR, x, Expr::c(0, 4), FlagsBy::Other, &mut out)
                    }
                }
            }
            O::MOV | O::MVN => {
                let d = rd(&ops[0])?;
                // (ARM's `mvn rd, rn?, op2`: the value is the last operand.)
                let src = ops[1..]
                    .iter()
                    .rev()
                    .find(|o| !matches!(o, Operand::Nothing))?;
                let mut v = self.read(src, pc, t)?;
                if ins.opcode == O::MOV && i.word >> 20 & 0xfb == 0x30 && !t {
                    // movw
                    v = Expr::c(
                        match src {
                            Operand::Imm32(x) => *x as u64,
                            Operand::Imm12(x) => *x as u64,
                            _ => return None,
                        },
                        4,
                    );
                }
                if ins.opcode == O::MVN {
                    v = Expr::Not(Box::new(v), 4);
                }
                if d == PC {
                    if matches!(src, Operand::Reg(r) if r.number() == LR) {
                        out.push(StmtKind::Return(None));
                    } else {
                        out.push(self.call(Callee::Ptr(v), true));
                    }
                    return Some(out);
                }
                // (The carry before the move: read before rd changes.)
                let c = if s { self.logic_carry(src, pc, t) } else { None };
                out.push(StmtKind::Assign(Loc::Reg(d), v));
                if s {
                    match c {
                        Some(c) => self.set_flags(FlagOp::LogicC, Expr::reg(d), c, FlagsBy::Other, &mut out),
                        None => self.set_flags(
                            FlagOp::LogicR,
                            Expr::reg(d),
                            Expr::c(0, 4),
                            FlagsBy::Other,
                            &mut out,
                        ),
                    }
                }
            }
            O::MOVT => {
                let d = rd(&ops[0])?;
                let v = match ops[1] {
                    Operand::Imm32(x) => x as u64,
                    Operand::Imm12(x) => x as u64,
                    _ => return None,
                };
                let low = Expr::bin(BinOp::And, Expr::reg(d), Expr::c(0xffff, 4), 4);
                out.push(StmtKind::Assign(
                    Loc::Reg(d),
                    Expr::bin(BinOp::Or, low, Expr::c(v << 16, 4), 4),
                ));
            }
            O::LSL | O::LSR | O::ASR | O::ROR => {
                let (d, a, b) = three(self)?;
                let op = match ins.opcode {
                    O::LSL => BinOp::Shl,
                    O::LSR => BinOp::Shr,
                    O::ASR => BinOp::Sar,
                    _ => BinOp::Ror,
                };
                let b = match b {
                    Expr::Const(..) => b,
                    b => Expr::bin(BinOp::And, b, Expr::c(0xff, 4), 4),
                };
                out.push(StmtKind::Assign(Loc::Reg(d), Expr::bin(op, a, b, 4)));
                if s {
                    self.set_flags(
                        FlagOp::ResultOnly,
                        Expr::reg(d),
                        Expr::c(0, 4),
                        FlagsBy::Other,
                        &mut out,
                    );
                }
            }
            O::RRX => {
                let d = rd(&ops[0])?;
                let a = self.read(&ops[1], pc, t)?;
                let carry = Expr::zext(Expr::Cond(Cc::B, Box::new(Expr::Loc(Loc::Flags))), 1, 4);
                let v = Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::Shl, carry, Expr::c(31, 4), 4),
                    Expr::bin(BinOp::Shr, a, Expr::c(1, 4), 4),
                    4,
                );
                out.push(StmtKind::Assign(Loc::Reg(d), v));
            }
            O::MUL | O::MLA | O::MLS => {
                let d = rd(&ops[0])?;
                let (n, m) = match (&ops[1], &ops[2]) {
                    (x, Operand::Nothing) => (Expr::reg(d), self.read(x, pc, t)?),
                    (a, b) => (self.read(a, pc, t)?, self.read(b, pc, t)?),
                };
                let p = Expr::bin(BinOp::Mul, n, m, 4);
                let v = match ins.opcode {
                    O::MUL => p,
                    O::MLA => Expr::bin(BinOp::Add, self.read(&ops[3], pc, t)?, p, 4),
                    _ => Expr::bin(BinOp::Sub, self.read(&ops[3], pc, t)?, p, 4),
                };
                out.push(StmtKind::Assign(Loc::Reg(d), v));
                if s {
                    self.set_flags(
                        FlagOp::ResultOnly,
                        Expr::reg(d),
                        Expr::c(0, 4),
                        FlagsBy::Other,
                        &mut out,
                    );
                }
            }
            // Halfwords multiplied (`smlabb r5, r1, r5, r3`: SQLite's
            // `sqlite3AllocateIndexObject` sizing `5 * nCol + 9`), signed,
            // the bottom or top half of each; SMLA adds the fourth
            // register. Change 712 (was an unknown instruction).
            O::SMUL(nt, mt) | O::SMLA(nt, mt) if !crate::switches::on("KIRE_ARM_HALF_MUL_OFF") => {
                let d = rd(&ops[0])?;
                let half = |x: Expr, top: bool| {
                    if top {
                        Expr::bin(BinOp::Sar, x, Expr::c(16, 4), 4)
                    } else {
                        Expr::sext(Expr::trunc(x, 2), 2, 4)
                    }
                };
                let n = half(self.read(&ops[1], pc, t)?, nt);
                let m = half(self.read(&ops[2], pc, t)?, mt);
                let p = Expr::bin(BinOp::Mul, n, m, 4);
                let v = if matches!(ins.opcode, O::SMLA(..)) {
                    Expr::bin(BinOp::Add, self.read(&ops[3], pc, t)?, p, 4)
                } else {
                    p
                };
                out.push(StmtKind::Assign(Loc::Reg(d), v));
            }
            O::UMULL | O::SMULL | O::UMLAL | O::SMLAL => {
                let lo = rd(&ops[0])?;
                let hi = rd(&ops[1])?;
                let n = self.read(&ops[2], pc, t)?;
                let m = self.read(&ops[3], pc, t)?;
                let signed = matches!(ins.opcode, O::SMULL | O::SMLAL);
                let wide = |x: Expr| {
                    if signed {
                        Expr::sext(x, 4, 8)
                    } else {
                        Expr::zext(x, 4, 8)
                    }
                };
                let mut p = Expr::bin(BinOp::Mul, wide(n), wide(m), 8);
                if matches!(ins.opcode, O::UMLAL | O::SMLAL) {
                    let acc = Expr::bin(
                        BinOp::Or,
                        Expr::zext(Expr::reg(lo), 4, 8),
                        Expr::bin(
                            BinOp::Shl,
                            Expr::zext(Expr::reg(hi), 4, 8),
                            Expr::c(32, 8),
                            8,
                        ),
                        8,
                    );
                    p = Expr::bin(BinOp::Add, acc, p, 8);
                }
                // (The product in a temporary location: the stack slot
                // the decompiler keeps for pairs.)
                let tmp = Loc::Stack(super::passes::STRUCT_LOCALS + 0x100, 8);
                out.push(StmtKind::Assign(tmp, p));
                out.push(StmtKind::Assign(
                    Loc::Reg(lo),
                    Expr::trunc(Expr::Loc(tmp), 4),
                ));
                out.push(StmtKind::Assign(
                    Loc::Reg(hi),
                    Expr::trunc(Expr::bin(BinOp::Shr, Expr::Loc(tmp), Expr::c(32, 8), 8), 4),
                ));
            }
            O::SDIV | O::UDIV => {
                let (d, a, b) = three(self)?;
                let op = if ins.opcode == O::SDIV {
                    BinOp::SDiv
                } else {
                    BinOp::UDiv
                };
                out.push(StmtKind::Assign(Loc::Reg(d), Expr::bin(op, a, b, 4)));
            }
            O::CLZ | O::REV | O::REV16 | O::REVSH | O::RBIT => {
                let d = rd(&ops[0])?;
                let a = self.read(&ops[1], pc, t)?;
                let f = match ins.opcode {
                    O::CLZ => "__builtin_clz",
                    O::REV => "__builtin_bswap32",
                    O::REV16 => "__rev16",
                    O::REVSH => "__revsh",
                    _ => "__rbit",
                };
                let mut v = Expr::Call(Box::new(Callee::Named(f.into())), vec![a.clone()]);
                // (`clz` of 0 is 32, which `__builtin_clz` leaves undefined:
                // GCC's `x == y` as `clz(x - y) >> 5`.)
                if ins.opcode == O::CLZ && !crate::switches::on("KIRE_CLZ_ZERO_OFF") {
                    v = Expr::Select(
                        Box::new(Expr::cmp(CmpOp::Ne, a, Expr::c(0, 4), 4)),
                        Box::new(v),
                        Box::new(Expr::c(32, 4)),
                    );
                }
                out.push(StmtKind::Assign(Loc::Reg(d), v));
            }
            O::UXTB | O::UXTH | O::SXTB | O::SXTH | O::UXTAB | O::UXTAH | O::SXTAB | O::SXTAH => {
                let d = rd(&ops[0])?;
                let (acc, src, rot) = match ins.opcode {
                    O::UXTB | O::UXTH | O::SXTB | O::SXTH => (None, &ops[1], &ops[2]),
                    _ => (Some(self.read(&ops[1], pc, t)?), &ops[2], &ops[3]),
                };
                let mut x = self.read(src, pc, t)?;
                if let Operand::Ror(n) = rot
                    && *n != 0
                {
                    x = Expr::bin(BinOp::Ror, x, Expr::c(*n as u64, 4), 4);
                }
                let (w, signed) = match ins.opcode {
                    O::UXTB | O::UXTAB => (1, false),
                    O::UXTH | O::UXTAH => (2, false),
                    O::SXTB | O::SXTAB => (1, true),
                    _ => (2, true),
                };
                let x = Expr::trunc(x, w);
                let mut v = if signed {
                    Expr::sext(x, w, 4)
                } else {
                    Expr::zext(x, w, 4)
                };
                if let Some(a) = acc {
                    v = Expr::bin(BinOp::Add, a, v, 4);
                }
                out.push(StmtKind::Assign(Loc::Reg(d), v));
            }
            // (Bit fields from the word: yaxpeax's `bfi` gives the field's
            // last bit as its width.)
            O::UBFX | O::SBFX | O::BFI | O::BFC if t => {
                let (h1, h2) = (i.word >> 16, i.word & 0xffff);
                let rd = (h2 >> 8 & 15) as u8;
                let rn = (h1 & 15) as u8;
                let lsb = (h2 >> 12 & 7) << 2 | (h2 >> 6 & 3);
                let hi = h2 & 31;
                let v = match ins.opcode {
                    O::UBFX => bitfield(Expr::reg(rn), lsb, hi + 1, false),
                    O::SBFX => bitfield(Expr::reg(rn), lsb, hi + 1, true),
                    _ => {
                        let width = (hi + 1).checked_sub(lsb)?;
                        let src = if rn == 15 {
                            Expr::c(0, 4)
                        } else {
                            Expr::reg(rn)
                        };
                        insert(Expr::reg(rd), src, lsb, width)
                    }
                };
                out.push(StmtKind::Assign(Loc::Reg(rd), v));
            }
            O::LDR
            | O::LDRB
            | O::LDRH
            | O::LDRSB
            | O::LDRSH
            | O::LDRT
            | O::LDRBT
            | O::LDRHT
            | O::LDRSBT
            | O::LDRSHT
            | O::LDREX
            | O::LDREXB
            | O::LDREXH
            | O::LDA
            | O::LDAB
            | O::LDAH
            | O::LDAEX => {
                let d = rd(&ops[0])?;
                let (a, pre, post) = self.mem(&ops[1], pc, t)?;
                let (w, signed) = match ins.opcode {
                    O::LDRB | O::LDRBT | O::LDREXB | O::LDAB => (1, false),
                    O::LDRH | O::LDRHT | O::LDREXH | O::LDAH => (2, false),
                    O::LDRSB | O::LDRSBT => (1, true),
                    O::LDRSH | O::LDRSHT => (2, true),
                    _ => (4, false),
                };
                let mut v = Expr::Load(Box::new(a.clone()), w, false);
                // A literal pool's word (code is read-only): its value.
                if let (Expr::Global(at), 4) = (&a, w)
                    && (self.ctx.is_code)(*at)
                    && let Some(b) = (self.ctx.read)(*at, 4)
                {
                    v = Expr::c(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64, 4);
                }
                if w < 4 {
                    v = if signed {
                        Expr::sext(v, w, 4)
                    } else {
                        Expr::zext(v, w, 4)
                    };
                }
                out.extend(pre);
                if d == PC {
                    // `ldr pc, [sp], #4`: a return; else a jump through
                    // what it loads.
                    let from_sp = matches!(ops[1], Operand::RegDerefPostindexOffset(r, 4, true, _) if r.number() == SP);
                    out.extend(post);
                    out.push(if from_sp {
                        StmtKind::Return(None)
                    } else {
                        self.call(Callee::Ptr(v), true)
                    });
                    return Some(out);
                }
                out.push(StmtKind::Assign(Loc::Reg(d), v));
                out.extend(post);
            }
            O::STR
            | O::STRB
            | O::STRH
            | O::STRT
            | O::STRBT
            | O::STRHT
            | O::STL
            | O::STLB
            | O::STLH => {
                let (a, pre, post) = self.mem(&ops[1], pc, t)?;
                let w = match ins.opcode {
                    O::STRB | O::STRBT | O::STLB => 1,
                    O::STRH | O::STRHT | O::STLH => 2,
                    _ => 4,
                };
                let mut v = self.read(&ops[0], pc, t)?;
                if w < 4 {
                    v = Expr::trunc(v, w);
                }
                out.extend(pre);
                out.push(StmtKind::Store(a, v, w));
                out.extend(post);
            }
            O::STREX | O::STREXB | O::STREXH | O::STLEX => {
                // strex rd, rt, [rn]: stored; rd = 0 (success).
                let d = rd(&ops[0])?;
                let v = self.read(&ops[1], pc, t)?;
                let (a, _, _) = self.mem(&ops[2], pc, t)?;
                let w = match ins.opcode {
                    O::STREXB => 1,
                    O::STREXH => 2,
                    _ => 4,
                };
                out.push(StmtKind::Store(a, Expr::trunc(v, w), w));
                out.push(StmtKind::Assign(Loc::Reg(d), Expr::c(0, 4)));
            }
            O::LDRD | O::STRD => {
                // ARM: rt, rt+1 (yaxpeax gives both); Thumb: two registers.
                let r1 = rd(&ops[0])?;
                let r2 = rd(&ops[1])?;
                let (a, pre, post) = self.mem(&ops[2], pc, t)?;
                out.extend(pre);
                // (`ldrd r1, r2, [r1]`: the second word at the address as it
                // was, not after r1's load.)
                let a = if ins.opcode == O::LDRD
                    && !crate::switches::on("KIRE_ARM32_LDM_BASE_OFF")
                    && {
                        let mut v = Vec::new();
                        a.reads(&mut v);
                        v.contains(&Loc::Reg(r1))
                    } {
                    out.push(StmtKind::Assign(Loc::Temp(2), a));
                    Expr::Loc(Loc::Temp(2))
                } else {
                    a
                };
                for (k, r) in [r1, r2].into_iter().enumerate() {
                    let addr = Expr::bin(BinOp::Add, a.clone(), Expr::c(4 * k as u64, 4), 4);
                    if ins.opcode == O::LDRD {
                        out.push(StmtKind::Assign(
                            Loc::Reg(r),
                            Expr::Load(Box::new(addr), 4, false),
                        ));
                    } else {
                        out.push(StmtKind::Store(addr, Expr::reg(r), 4));
                    }
                }
                out.extend(post);
            }
            O::LDM(..) | O::STM(..) | O::PUSH | O::POP => {
                let (base, wback, list, add, pre) = match (ins.opcode, ops) {
                    (O::PUSH, [Operand::RegList(l), ..]) => (SP, true, *l, false, true),
                    (O::POP, [Operand::RegList(l), ..]) => (SP, true, *l, true, false),
                    (
                        O::LDM(add, pre, _, _) | O::STM(add, pre, _, _),
                        [Operand::RegWBack(r, wb), Operand::RegList(l), ..],
                    ) => (r.number(), *wb, *l, add, pre),
                    _ => return None,
                };
                let load = matches!(ins.opcode, O::LDM(..) | O::POP);
                // (Thumb's 16-bit `ldmia`/`stmia` count up from the base
                // itself, and write it back, `ldmia` unless it loads the
                // base: yaxpeax gives its `stmia` as counting from base+4.)
                let thumb16 =
                    i.thumb && i.len == 2 && matches!(ins.opcode, O::LDM(..) | O::STM(..));
                let (wback, add, pre) = if thumb16 {
                    (!load || list >> base & 1 == 0, true, false)
                } else {
                    (wback, add, pre)
                };
                let n = list.count_ones() as u64;
                // The lowest address the registers go to, from the base.
                let first = match (add, pre) {
                    (true, false) => 0i64,
                    (true, true) => 4,
                    (false, false) => -4 * n as i64 + 4,
                    (false, true) => -4 * n as i64,
                };
                // (`ldm r1, {r1, r2}`: r2 from the address as it was, not
                // after r1's load.)
                let base_e = if load
                    && list >> base & 1 == 1
                    && list >> (base + 1) != 0
                    && !crate::switches::on("KIRE_ARM32_LDM_BASE_OFF")
                {
                    out.push(StmtKind::Assign(Loc::Temp(2), Expr::reg(base)));
                    Expr::Loc(Loc::Temp(2))
                } else {
                    Expr::reg(base)
                };
                let mut k = 0i64;
                let mut ret = false;
                for r in 0..16u8 {
                    if list >> r & 1 == 0 {
                        continue;
                    }
                    let addr = Expr::bin(
                        BinOp::Add,
                        base_e.clone(),
                        Expr::c((first + 4 * k) as u64, 4),
                        4,
                    );
                    k += 1;
                    if load {
                        if r == PC {
                            ret = true;
                            continue;
                        }
                        out.push(StmtKind::Assign(
                            Loc::Reg(r),
                            Expr::Load(Box::new(addr), 4, false),
                        ));
                    } else {
                        out.push(StmtKind::Store(addr, self.reg(r, pc, t), 4));
                    }
                }
                if wback && !(load && list >> base & 1 == 1) {
                    let delta = if add { 4 * n } else { (4 * n).wrapping_neg() };
                    out.push(StmtKind::Assign(
                        Loc::Reg(base),
                        Expr::bin(
                            BinOp::Add,
                            Expr::reg(base),
                            Expr::c(delta & 0xffff_ffff, 4),
                            4,
                        ),
                    ));
                }
                if ret {
                    out.push(if base == SP {
                        StmtKind::Return(None)
                    } else {
                        StmtKind::IndirectJump(Expr::Unknown("pc".into()), Vec::new())
                    });
                }
            }
            O::B => {
                let tgt = branch_target(i, pc)? & !1;
                out.push(StmtKind::Jump(tgt));
            }
            O::CBZ | O::CBNZ => {
                let r = self.read(&ops[0], pc, t)?;
                let tgt = branch_target(i, pc)? & !1;
                let op = if ins.opcode == O::CBZ {
                    CmpOp::Eq
                } else {
                    CmpOp::Ne
                };
                out.push(StmtKind::Branch(
                    Expr::cmp(op, r, Expr::c(0, 4), 4),
                    tgt,
                    pc + i.len as u64,
                ));
            }
            O::BL => out.push(self.call(Callee::Addr(self.plt_entry(branch_target(i, pc)? & !1)), false)),
            O::BLX => {
                let callee = match branch_target(i, pc) {
                    Some(tgt) => Callee::Addr(self.plt_entry(tgt & !1)),
                    None => Callee::Ptr(self.read(&ops[0], pc, t)?),
                };
                out.push(self.call(callee, false));
            }
            O::BX => match ops[0] {
                Operand::Reg(r) if r.number() == LR => out.push(StmtKind::Return(None)),
                _ => {
                    let v = self.read(&ops[0], pc, t)?;
                    out.push(self.call(Callee::Ptr(v), true));
                }
            },
            O::TBB | O::TBH => {
                // A table of offsets after it: found by `discover` later.
                out.push(StmtKind::IndirectJump(
                    Expr::Unknown("tbb".into()),
                    Vec::new(),
                ));
            }
            O::SVC => out.push(StmtKind::Asm {
                // (With its number, which the assembler needs: `svc`
                // alone is "missing expression", change 597.)
                text: if crate::switches::on("KIRE_SVC_BARE") {
                    "svc".into()
                } else if i.thumb {
                    format!("svc #{}", (i.word >> 16) & 0xff)
                } else {
                    format!("svc #{}", i.word & 0xff_ffff)
                },
                reads: (0..8u8).map(Loc::Reg).collect(),
                writes: vec![Loc::Reg(0)],
            }),
            O::UDF | O::BKPT => out.push(StmtKind::NoReturn),
            _ => return self.lift_word(i, pc),
        }
        Some(out)
    }

    /// The instructions decoded here from their bits: VFP, ARM state's
    /// media instructions.
    fn lift_word(&mut self, i: &Insn, pc: u64) -> Option<Vec<StmtKind>> {
        let w = i.word;
        let mut out = Vec::new();
        // pkhbt, pkhtb: one register's half beside another's. (Change 1004.)
        if let Some((d, n, m, imm, tb)) = match i.thumb {
            false if w >> 28 != 15 && w & 0x0ff0_0030 == 0x0680_0010 => {
                Some((w >> 12 & 15, w >> 16 & 15, w & 15, w >> 7 & 31, w >> 6 & 1 == 1))
            }
            true if w & 0xfff0_8010 == 0xeac0_0000 => Some((
                w >> 8 & 15,
                w >> 16 & 15,
                w & 15,
                (w >> 12 & 7) << 2 | w >> 6 & 3,
                w >> 5 & 1 == 1,
            )),
            _ => None,
        } {
            let (n, m) = (Expr::reg(n as u8), Expr::reg(m as u8));
            let (n_bits, m_bits) = if tb { (0xffff_0000, 0xffff) } else { (0xffff, 0xffff_0000) };
            let m = match (tb, imm) {
                (true, 0) => Expr::bin(BinOp::Sar, m, Expr::c(31, 4), 4),
                (_, 0) => m,
                (true, k) => Expr::bin(BinOp::Sar, m, Expr::c(k as u64, 4), 4),
                (false, k) => Expr::bin(BinOp::Shl, m, Expr::c(k as u64, 4), 4),
            };
            let v = Expr::bin(
                BinOp::Or,
                Expr::bin(BinOp::And, n, Expr::c(n_bits, 4), 4),
                Expr::bin(BinOp::And, m, Expr::c(m_bits, 4), 4),
                4,
            );
            return Some(vec![StmtKind::Assign(Loc::Reg(d as u8), v)]);
        }
        if let Some(s) = high_product(w, i.thumb) {
            return Some(vec![s]);
        }
        if !i.thumb
            && let Some(h) = crate::disasm::arm32::half_multiply(w)
        {
            let half = |r: u8, top: bool| {
                if top {
                    Expr::bin(BinOp::Sar, Expr::reg(r), Expr::c(16, 4), 4)
                } else {
                    Expr::sext(Expr::trunc(Expr::reg(r), 2), 2, 4)
                }
            };
            let m = half(h.m, h.m_top);
            let p = match h.n_top {
                Some(t) => Expr::bin(BinOp::Mul, half(h.n, t), m, 4),
                // (The product's upper 32 of 48 bits.)
                None => {
                    let p = Expr::bin(BinOp::Mul, Expr::sext(Expr::reg(h.n), 4, 8), Expr::sext(m, 4, 8), 8);
                    Expr::trunc(Expr::bin(BinOp::Shr, p, Expr::c(16, 8), 8), 4)
                }
            };
            let v = match h.a {
                Some(a) => Expr::bin(BinOp::Add, Expr::reg(a), p, 4),
                None => p,
            };
            return Some(vec![StmtKind::Assign(Loc::Reg(h.d), v)]);
        }
        if !i.thumb && is_media(w) {
            let r = |lo: u32| (w >> lo & 15) as u8;
            let (rd, rn, rm) = (r(12), r(16), r(0));
            let op1 = w >> 20 & 0x1f;
            let op2 = w >> 5 & 7;
            let rot = (w >> 10 & 3) * 8;
            let src = || {
                let m = Expr::reg(rm);
                if rot == 0 {
                    m
                } else {
                    Expr::bin(BinOp::Ror, m, Expr::c(rot as u64, 4), 4)
                }
            };
            let ext = |wid: u8, signed: bool| {
                let x = Expr::trunc(src(), wid);
                let v = if signed {
                    Expr::sext(x, wid, 4)
                } else {
                    Expr::zext(x, wid, 4)
                };
                if rn == 15 {
                    v
                } else {
                    Expr::bin(BinOp::Add, Expr::reg(rn), v, 4)
                }
            };
            let lsb = w >> 7 & 31;
            let hi = w >> 16 & 31;
            let v = match (op1, op2) {
                (0b01010, 0b011) => ext(1, true),
                (0b01011, 0b011) => ext(2, true),
                (0b01110, 0b011) => ext(1, false),
                (0b01111, 0b011) => ext(2, false),
                (0b01011, 0b001) => Expr::Call(
                    Box::new(Callee::Named("__builtin_bswap32".into())),
                    vec![Expr::reg(rm)],
                ),
                (0b01011, 0b101) => Expr::Call(
                    Box::new(Callee::Named("__rev16".into())),
                    vec![Expr::reg(rm)],
                ),
                (0b01111, 0b001) => Expr::Call(
                    Box::new(Callee::Named("__rbit".into())),
                    vec![Expr::reg(rm)],
                ),
                (0b10001, 0b000) => {
                    out.push(StmtKind::Assign(
                        Loc::Reg(rn),
                        Expr::bin(BinOp::SDiv, Expr::reg(rm), Expr::reg(r(8)), 4),
                    ));
                    return Some(out);
                }
                (0b10011, 0b000) => {
                    out.push(StmtKind::Assign(
                        Loc::Reg(rn),
                        Expr::bin(BinOp::UDiv, Expr::reg(rm), Expr::reg(r(8)), 4),
                    ));
                    return Some(out);
                }
                (0b11010 | 0b11011, x) if x & 3 == 2 => bitfield(Expr::reg(rm), lsb, hi + 1, true),
                (0b11110 | 0b11111, x) if x & 3 == 2 => bitfield(Expr::reg(rm), lsb, hi + 1, false),
                (0b11100 | 0b11101, x) if x & 3 == 0 => {
                    let width = (hi + 1).checked_sub(lsb)?;
                    let src = if rm == 15 {
                        Expr::c(0, 4)
                    } else {
                        Expr::reg(rm)
                    };
                    insert(Expr::reg(rd), src, lsb, width)
                }
                (0b11111, 0b111) => {
                    out.push(StmtKind::NoReturn);
                    return Some(out);
                }
                _ => return None,
            };
            out.push(StmtKind::Assign(Loc::Reg(rd), v));
            return Some(out);
        }
        if is_vfp(w, i.thumb) {
            return self.vfp(i, pc);
        }
        // (A constant or a whole register put in NEON's d and q registers:
        // clang clears a `double` with `vmov.i32 d0, #0`. Change 1004.)
        match crate::disasm::arm32::neon(w, i.thumb)? {
            crate::disasm::arm32::Neon::Const { d, n, value, .. } => {
                let v = f64::from_bits(value);
                for k in 0..n {
                    let e = if v.is_nan() {
                        Expr::Bits(Box::new(Expr::Const(value, 8)), 8, true)
                    } else {
                        Expr::FConst(v, 8)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(D0 + d + k), e));
                }
            }
            crate::disasm::arm32::Neon::Or { d, a, b, n } => {
                let whole = |r: u8| Expr::Bits(Box::new(Expr::reg(D0 + r)), 8, true);
                let bits = |r: u8| Expr::Bits(Box::new(Expr::reg(D0 + r)), 8, false);
                for k in 0..n {
                    let e = if a == b {
                        whole(a + k)
                    } else {
                        let or = Expr::bin(BinOp::Or, bits(a + k), bits(b + k), 8);
                        Expr::Bits(Box::new(or), 8, true)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(D0 + d + k), e));
                }
            }
        }
        Some(out)
    }

    fn vfp(&mut self, i: &Insn, pc: u64) -> Option<Vec<StmtKind>> {
        let w = i.word;
        let mut out = Vec::new();
        let bit = |n: u32| w >> n & 1;
        let field = |lo: u32, n: u32| w >> lo & ((1 << n) - 1);
        let dbl = field(8, 4) == 11;
        let fw: u8 = if dbl { 8 } else { 4 };
        let vreg = |hi4: u32, lo1: u32, d: bool| -> u8 {
            if d {
                D0 + (lo1 << 4 | hi4) as u8
            } else {
                S0 + (hi4 << 1 | lo1) as u8
            }
        };
        let vd = |d: bool| vreg(field(12, 4), bit(22), d);
        let vn = |d: bool| vreg(field(16, 4), bit(7), d);
        let vm = |d: bool| vreg(field(0, 4), bit(5), d);
        let fl = |r: u8| Expr::Bits(Box::new(Expr::reg(r)), if r >= S0 { 4 } else { 8 }, true);
        let top = field(24, 4);
        let rn = field(16, 4) as u8;
        if top == 0xd || (top == 0xc && (bit(21) == 1 || bit(23) == 1)) {
            let (p, u, wb, l) = (bit(24), bit(23), bit(21), bit(20));
            if p == 1 && wb == 0 {
                // vldr / vstr
                let off = (field(0, 8) * 4) as u64;
                let a = if rn == PC {
                    let base = if i.thumb { (pc + 4) & !3 } else { pc + 8 };
                    Expr::Global(if u == 1 { base + off } else { base - off })
                } else {
                    Expr::bin(
                        if u == 1 { BinOp::Add } else { BinOp::Sub },
                        Expr::reg(rn),
                        Expr::c(off, 4),
                        4,
                    )
                };
                let r = vd(dbl);
                if l == 1 {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::Load(Box::new(a), fw, true),
                    ));
                } else {
                    out.push(StmtKind::Store(a, fl(r), fw));
                }
                return Some(out);
            }
            // vldm / vstm / vpush / vpop
            let n = field(0, 8);
            let first = if dbl {
                bit(22) << 4 | field(12, 4)
            } else {
                field(12, 4) << 1 | bit(22)
            };
            let count = if dbl { n / 2 } else { n };
            let total = (count * fw as u32) as u64;
            let base = Expr::reg(rn);
            let start = if u == 1 {
                base.clone()
            } else {
                Expr::bin(BinOp::Sub, base.clone(), Expr::c(total, 4), 4)
            };
            for k in 0..count {
                let r = if dbl {
                    D0 + (first + k) as u8
                } else {
                    S0 + (first + k) as u8
                };
                let a = Expr::bin(
                    BinOp::Add,
                    start.clone(),
                    Expr::c(k as u64 * fw as u64, 4),
                    4,
                );
                if l == 1 {
                    out.push(StmtKind::Assign(
                        Loc::Reg(r),
                        Expr::Load(Box::new(a), fw, true),
                    ));
                } else {
                    out.push(StmtKind::Store(a, fl(r), fw));
                }
            }
            if wb == 1 {
                let delta = if u == 1 {
                    total
                } else {
                    total.wrapping_neg() & 0xffff_ffff
                };
                out.push(StmtKind::Assign(
                    Loc::Reg(rn),
                    Expr::bin(BinOp::Add, base, Expr::c(delta, 4), 4),
                ));
            }
            return Some(out);
        }
        if top == 0xc {
            // vmov between two core registers and a double (or two singles).
            if field(21, 3) == 0b010 && bit(4) == 1 {
                let rt = field(12, 4) as u8;
                let rt2 = field(16, 4) as u8;
                if dbl {
                    let d = D0 + (bit(5) << 4 | field(0, 4)) as u8;
                    if bit(20) == 1 {
                        out.push(StmtKind::Assign(Loc::Reg(rt), Expr::trunc(Expr::reg(d), 4)));
                        out.push(StmtKind::Assign(
                            Loc::Reg(rt2),
                            Expr::trunc(Expr::bin(BinOp::Shr, Expr::reg(d), Expr::c(32, 8), 8), 4),
                        ));
                    } else {
                        let v = Expr::bin(
                            BinOp::Or,
                            Expr::zext(Expr::reg(rt), 4, 8),
                            Expr::bin(
                                BinOp::Shl,
                                Expr::zext(Expr::reg(rt2), 4, 8),
                                Expr::c(32, 8),
                                8,
                            ),
                            8,
                        );
                        out.push(StmtKind::Assign(Loc::Reg(d), v));
                    }
                    return Some(out);
                }
            }
            return None;
        }
        if bit(4) == 1 {
            let rt = field(12, 4) as u8;
            let l = bit(20);
            let opc = field(21, 3);
            if !dbl && opc == 0 {
                let s = vn(false);
                let k = (s - S0) as usize;
                let last = self.vfp_last[k / 2];
                if l == 1
                    && (last == 1 || (last == 0 && self.singles_written >> (k / 2) & 1 == 0))
                    && !crate::switches::on("KIRE_ARM_SINGLE_HALVES_OFF")
                {
                    // Half of a double written last as one (its bits).
                    let d = Expr::Bits(Box::new(Expr::reg(D0 + (k / 2) as u8)), 8, false);
                    let v = if k % 2 == 1 {
                        Expr::trunc(Expr::bin(BinOp::Shr, d, Expr::c(32, 8), 8), 4)
                    } else {
                        Expr::trunc(d, 4)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(rt), v));
                } else if l == 1 {
                    // (Its bits: change 625, `KIRE_ARM_SINGLE_FLOATS_OFF`.)
                    let v = if crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") {
                        Expr::reg(s)
                    } else {
                        Expr::Bits(Box::new(Expr::reg(s)), 4, false)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(rt), v));
                } else {
                    let v = if crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") {
                        Expr::reg(rt)
                    } else {
                        Expr::Bits(Box::new(Expr::reg(rt)), 4, true)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(s), v));
                }
                return Some(out);
            }
            if !dbl && opc == 7 {
                // vmrs APSR_nzcv, fpscr: the flags of the last compare.
                if l == 1 && rt == 15 {
                    // (Its flags, where an instruction since the compare set
                    // others, `vcmpe.f64 d7, #0; movs r5, #0; vmrs`: the sign
                    // of SQLite's `absFunc` was lost. Change 1046,
                    // `KIRE_A32_FLAGS_AT_VCMP`.)
                    if self.flags_by != FlagsBy::FCmp
                        && let Some((a, b)) = self.compared.clone()
                        && !crate::switches::on("KIRE_A32_FLAGS_AT_VCMP")
                    {
                        self.set_flags(FlagOp::FCmp, a, b, FlagsBy::FCmp, &mut out);
                        return Some(out);
                    }
                    out.push(StmtKind::Nop);
                    return Some(out);
                }
                return None;
            }
            if dbl && field(22, 2) == 0 && field(5, 2) == 0 {
                let d = D0 + (bit(7) << 4 | field(16, 4)) as u8;
                let half = bit(21);
                if l == 1 {
                    let v = if half == 1 {
                        Expr::trunc(Expr::bin(BinOp::Shr, Expr::reg(d), Expr::c(32, 8), 8), 4)
                    } else {
                        Expr::trunc(Expr::reg(d), 4)
                    };
                    out.push(StmtKind::Assign(Loc::Reg(rt), v));
                } else {
                    let keep = if half == 1 {
                        0xffff_ffffu64
                    } else {
                        0xffff_ffff_0000_0000
                    };
                    let x = Expr::zext(Expr::reg(rt), 4, 8);
                    let x = if half == 1 {
                        Expr::bin(BinOp::Shl, x, Expr::c(32, 8), 8)
                    } else {
                        x
                    };
                    out.push(StmtKind::Assign(
                        Loc::Reg(d),
                        Expr::bin(
                            BinOp::Or,
                            Expr::bin(BinOp::And, Expr::reg(d), Expr::c(keep, 8), 8),
                            x,
                            8,
                        ),
                    ));
                }
                return Some(out);
            }
            return None;
        }
        let opc1 = field(20, 4) & 0b1011;
        let op = bit(6);
        let arith = |bop: BinOp| Expr::bin(bop, fl(vn(dbl)), fl(vm(dbl)), fw);
        // (A single holds a float, as d0 a double: an integer given one,
        // or taken from one, by its bits. Change 625,
        // `KIRE_ARM_SINGLE_FLOATS_OFF`: a single's variable had been given
        // floats and integers both, ARM glibc's `copysignf`, `s0 =
        // fabsf(a1)` into an `int64_t`.)
        let singles_float = !crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF");
        let set =
            |out: &mut Vec<StmtKind>, v: Expr| out.push(StmtKind::Assign(Loc::Reg(vd(dbl)), v));
        match opc1 {
            0b0000 | 0b0001 => {
                // vmla, vmls, vnmls, vnmla
                let p = arith(BinOp::FMul);
                let acc = fl(vd(dbl));
                let v = match (opc1, op) {
                    (0, 0) => Expr::bin(BinOp::FAdd, acc, p, fw),
                    (0, _) => Expr::bin(BinOp::FSub, acc, p, fw),
                    (_, 0) => Expr::bin(BinOp::FSub, p, acc, fw),
                    _ => Expr::Neg(Box::new(Expr::bin(BinOp::FAdd, acc, p, fw)), fw),
                };
                set(&mut out, v);
            }
            0b0010 => {
                let p = arith(BinOp::FMul);
                set(
                    &mut out,
                    if op == 0 {
                        p
                    } else {
                        Expr::Neg(Box::new(p), fw)
                    },
                );
            }
            0b0011 => set(
                &mut out,
                arith(if op == 0 { BinOp::FAdd } else { BinOp::FSub }),
            ),
            0b1000 if op == 0 => set(&mut out, arith(BinOp::FDiv)),
            0b1010 => {
                let p = arith(BinOp::FMul);
                let acc = fl(vd(dbl));
                let v = if op == 0 {
                    Expr::bin(BinOp::FAdd, acc, p, fw)
                } else {
                    Expr::bin(BinOp::FSub, acc, p, fw)
                };
                set(&mut out, v);
            }
            0b1011 => {
                let opc2 = field(16, 4);
                let opc3 = field(6, 2);
                if opc3 & 1 == 0 {
                    let imm8 = field(16, 4) << 4 | field(0, 4);
                    let v = vfp_imm(imm8);
                    set(&mut out, Expr::FConst(v, fw));
                    return Some(out);
                }
                match (opc2, opc3) {
                    (0, 1) => set(&mut out, fl(vm(dbl))),
                    (0, 3) => set(
                        &mut out,
                        Expr::Call(
                            Box::new(Callee::Named(if dbl { "fabs" } else { "fabsf" }.into())),
                            vec![fl(vm(dbl))],
                        ),
                    ),
                    (1, 1) => set(&mut out, Expr::Neg(Box::new(fl(vm(dbl))), fw)),
                    (1, 3) => set(
                        &mut out,
                        Expr::Call(
                            Box::new(Callee::Named(if dbl { "sqrt" } else { "sqrtf" }.into())),
                            vec![fl(vm(dbl))],
                        ),
                    ),
                    (4, _) | (5, _) => {
                        let b = if opc2 == 5 {
                            Expr::FConst(0.0, fw)
                        } else {
                            fl(vm(dbl))
                        };
                        self.compared = Some((fl(vd(dbl)), b.clone()));
                        self.set_flags(FlagOp::FCmp, fl(vd(dbl)), b, FlagsBy::FCmp, &mut out);
                        // (FCmp's flags: the integer flags after `vmrs`.)
                        self.flags_by = FlagsBy::FCmp;
                    }
                    (7, 3) => {
                        if dbl {
                            out.push(StmtKind::Assign(
                                Loc::Reg(vd(false)),
                                Expr::FloatToFloat(Box::new(fl(vm(true))), 8, 4),
                            ));
                        } else {
                            out.push(StmtKind::Assign(
                                Loc::Reg(vd(true)),
                                Expr::FloatToFloat(Box::new(fl(vm(false))), 4, 8),
                            ));
                        }
                    }
                    (10 | 11 | 14 | 15, _) => {
                        // Fixed point <-> floating point, in place: the
                        // integer in the register's low 32 bits (or 16).
                        let size = if bit(7) == 1 { 32 } else { 16 };
                        let fbits = size - (field(0, 4) << 1 | bit(5)) as i32;
                        let scale = 2f64.powi(fbits);
                        let r = vd(dbl);
                        let unsigned = opc2 & 1 == 1;
                        if opc2 < 14 {
                            let x = Expr::trunc(Expr::reg(r), (size / 8) as u8);
                            let (x, from) = if unsigned {
                                (Expr::zext(x, (size / 8) as u8, 8), 8)
                            } else {
                                (Expr::sext(x, (size / 8) as u8, 4), 4)
                            };
                            let f = Expr::IntToFloat(Box::new(x), from, fw);
                            set(
                                &mut out,
                                Expr::bin(BinOp::FDiv, f, Expr::FConst(scale, fw), fw),
                            );
                        } else {
                            let f = Expr::bin(BinOp::FMul, fl(r), Expr::FConst(scale, fw), fw);
                            let v = Expr::FloatToInt(Box::new(f), fw, 4);
                            let v = if dbl { Expr::zext(v, 4, 8) } else { v };
                            out.push(StmtKind::Assign(Loc::Reg(r), v));
                        }
                    }
                    (8, _) => {
                        // To floating point from an integer in a single.
                        let x = Expr::reg(vm(false));
                        let x = if singles_float { Expr::Bits(Box::new(x), 4, false) } else { x };
                        let x = if opc3 & 2 != 0 {
                            x
                        } else {
                            Expr::zext(x, 4, 8)
                        };
                        let from = if opc3 & 2 != 0 { 4 } else { 8 };
                        set(&mut out, Expr::IntToFloat(Box::new(x), from, fw));
                    }
                    (12 | 13, _) => {
                        let v = Expr::FloatToInt(Box::new(fl(vm(dbl))), fw, 4);
                        let v = if singles_float { Expr::Bits(Box::new(v), 4, true) } else { v };
                        out.push(StmtKind::Assign(Loc::Reg(vd(false)), v));
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
        Some(out)
    }
}

/// `ubfx`/`sbfx`: `width` bits of `n` from `lsb`.
fn bitfield(n: Expr, lsb: u32, width: u32, signed: bool) -> Expr {
    if width == 0 || lsb + width > 32 {
        return Expr::Unknown("bitfield".into());
    }
    if signed {
        let up = 32 - lsb - width;
        let x = if up > 0 {
            Expr::bin(BinOp::Shl, n, Expr::c(up as u64, 4), 4)
        } else {
            n
        };
        Expr::bin(BinOp::Sar, x, Expr::c((32 - width) as u64, 4), 4)
    } else {
        let x = if lsb > 0 {
            Expr::bin(BinOp::Shr, n, Expr::c(lsb as u64, 4), 4)
        } else {
            n
        };
        if lsb + width == 32 {
            x
        } else {
            Expr::bin(BinOp::And, x, Expr::c((1u64 << width) - 1, 4), 4)
        }
    }
}

/// `bfi`/`bfc`: `width` bits of `src` into `d` at `lsb`.
fn insert(d: Expr, src: Expr, lsb: u32, width: u32) -> Expr {
    if width == 0 || lsb + width > 32 {
        return Expr::Unknown("bitfield".into());
    }
    let m = ((1u64 << width) - 1) << lsb;
    let kept = Expr::bin(BinOp::And, d, Expr::c(!m & 0xffff_ffff, 4), 4);
    let put = Expr::bin(
        BinOp::And,
        Expr::bin(BinOp::Shl, src, Expr::c(lsb as u64, 4), 4),
        Expr::c(m, 4),
        4,
    );
    Expr::bin(BinOp::Or, kept, put, 4)
}

/// VFPExpandImm as a value.
fn vfp_imm(imm8: u32) -> f64 {
    let sign = if imm8 & 0x80 != 0 { -1.0 } else { 1.0 };
    let exp = ((imm8 >> 4 & 7) as i32 ^ 4) - 3;
    let frac = 1.0 + (imm8 & 15) as f64 / 16.0;
    sign * frac * 2f64.powi(exp)
}

/// The function's blocks. A conditional instruction is a block of its own
/// that branches over its body (kept at the instruction's address plus
/// one, which no instruction has); a data-processing one writing a
/// register is a choice instead (`r0 = cond ? 1 : r0`).
pub fn lift(d: &Decoded, ctx: &Ctx) -> Vec<Block> {
    // (First which doubles' singles the function writes.)
    let mut scan = Lifter::new(ctx);
    // (And what set the flags as each branch leaves, for the code only a
    // branch leads to: as AArch64's, change 1037.)
    let mut branches: HashMap<u64, FlagsBy> = HashMap::default();
    let from_branch = !crate::switches::on("KIRE_FLAGS_BY_THE_CODE_BEFORE");
    for (&a, i) in &d.insns {
        let _ = scan.lift(i, a);
        if from_branch && let Flow::Jump(t) = flow(i, a) {
            branches.entry(t).or_insert(scan.flags_by);
        }
    }
    let mut lifter = Lifter::new(ctx);
    lifter.singles_written = scan.written_now;
    let mut blocks = super::lift::Blocks::default();
    let addrs: Vec<u64> = d.insns.keys().copied().collect();
    // (Instructions taken into a conditional block with the one before.)
    let mut taken_to = 0u64;
    // Constants registers were given under a condition whose flags are
    // still those: what the next instruction under the same one reads
    // (`ldrgt r3, [pc, #16]; addgt r3, pc, r3`, a function's address:
    // SQLite's `sqlite3_wal_autocheckpoint`; each a choice of its own, the
    // address had been put together by the code, `(char*)&f + 24 + r3`).
    // Change 976, `KIRE_SELECT_SAME_KEEP`.
    let mut chosen: Vec<(ConditionCode, Loc, Expr)> = Vec::new();
    let targets: crate::hmap::HashSet<u64> = d
        .insns
        .iter()
        .filter_map(|(&a, i)| match flow(i, a) {
            Flow::Jump(t) | Flow::Call(t) => Some(t),
            _ => None,
        })
        .chain(d.tables.values().flatten().copied())
        .collect();
    for (k, &a) in addrs.iter().enumerate() {
        if a < taken_to {
            continue;
        }
        let i = &d.insns[&a];
        let next = a + i.len as u64;
        let next_known = addrs.get(k + 1) == Some(&next);
        if blocks.starts_at(a, &d.leaders) {
            blocks.start(a, true);
            lifter.block_start();
            let follows = k > 0 && {
                let (p, j) = (addrs[k - 1], &d.insns[&addrs[k - 1]]);
                p + j.len as u64 == a
                    && (j.cond != ConditionCode::AL || matches!(flow(j, p), Flow::Next | Flow::Call(_) | Flow::CallIndirect))
            };
            if !follows && let Some(&by) = branches.get(&a) {
                lifter.flags_by = by;
            }
        }
        // (A block of its own starts at each such instruction; only where
        // something else leads is what was chosen before not known.)
        if targets.contains(&a) || k == 0 || !matches!(flow(&d.insns[&addrs[k - 1]], addrs[k - 1]), Flow::Next) {
            chosen.clear();
        }
        let saved = d.saves.get(&a).map(|r| StmtKind::Assign(TABLE_INDEX, Expr::reg(*r)));
        let mut kinds = if let Some(targets) = d.tables.get(&a) {
            let e = d
                .index
                .get(&a)
                .cloned()
                .unwrap_or(Expr::Unknown("table".into()));
            vec![StmtKind::IndirectJump(e, targets.clone())]
        } else {
            lifter.lift(i, a)
        };
        if let Some(s) = saved {
            kinds.insert(0, s);
        }
        let noreturn = matches!(flow(i, a), Flow::Call(t) if noreturn_call(t, ctx));
        if i.cond != ConditionCode::AL && !i.it && !crate::switches::on("KIRE_SELECT_SAME_KEEP") {
            for s in &mut kinds {
                if let StmtKind::Assign(_, e) = s
                    && chosen.iter().any(|(c, l, _)| *c == i.cond && e.count_loc(*l) > 0)
                {
                    for (_, l, v) in chosen.iter().filter(|(c, ..)| *c == i.cond) {
                        *e = std::mem::replace(e, Expr::Const(0, 4)).subst(*l, v);
                    }
                    *e = super::simplify::simplify(std::mem::replace(e, Expr::Const(0, 4)));
                }
            }
        }
        // (What it writes isn't what it was; new flags, and none is.)
        for s in &kinds {
            match s {
                StmtKind::Assign(Loc::Flags | LOW_A | LOW_B, _) => chosen.clear(),
                StmtKind::Assign(l, _) => chosen.retain(|(_, x, _)| x != l),
                StmtKind::Store(..) | StmtKind::Nop => {}
                _ => chosen.clear(),
            }
        }
        if i.cond != ConditionCode::AL && !i.it {
            for s in &kinds {
                if let StmtKind::Assign(l, e @ (Expr::Const(..) | Expr::Global(_))) = s {
                    chosen.push((i.cond, *l, e.clone()));
                }
            }
        }
        if i.cond != ConditionCode::AL && !i.it {
            let cond = lifter.cond(i.cond);
            // Writes registers only: a choice for each. (The flags too: a
            // conditional compare, `cmp r4, #44; cmpls r0, #0; beq`, the
            // flags one compare's or the other's, as AArch64's `ccmp`.)
            let flags_ok = !crate::switches::on("KIRE_ARM32_COND_FLAGS_OFF");
            let simple = kinds.iter().all(|s| match s {
                StmtKind::Assign(Loc::Reg(r), e) => *r != PC && !e.has_call() && !e.reads_memory(),
                StmtKind::Assign(Loc::Flags | LOW_A | LOW_B, e) => flags_ok && !e.has_call() && !e.reads_memory(),
                _ => false,
            });
            if simple && !kinds.is_empty() {
                kinds = kinds
                    .into_iter()
                    .map(|s| match s {
                        StmtKind::Assign(l, e) => {
                            // (A single given a float, `vnegmi.f32 s0, s0`:
                            // what it keeps otherwise read as the float too,
                            // one type for the choice. Change 625,
                            // `KIRE_ARM_SINGLE_FLOATS_OFF`.)
                            let keep = match l {
                                Loc::Reg(r)
                                    if (S0..S0 + 32).contains(&r)
                                        && e.is_float()
                                        && !crate::switches::on("KIRE_ARM_SINGLE_FLOATS_OFF") =>
                                {
                                    Expr::Bits(Box::new(Expr::Loc(l)), 4, true)
                                }
                                _ => Expr::Loc(l),
                            };
                            StmtKind::Assign(l, Expr::Select(Box::new(cond.clone()), Box::new(e), Box::new(keep)))
                        }
                        s => s,
                    })
                    .collect();
            } else {
                // A conditional branch is the branch.
                if let [StmtKind::Jump(t)] = kinds.as_slice() {
                    blocks.add(
                        a,
                        vec![Stmt::new(StmtKind::Branch(cond, *t, next), a)],
                        false,
                        next,
                        next_known,
                    );
                    continue;
                }
                let body = a | 1;
                let ends = kinds.iter().any(|k| {
                    matches!(
                        k,
                        StmtKind::Jump(_)
                            | StmtKind::Branch(..)
                            | StmtKind::IndirectJump(..)
                            | StmtKind::Return(_)
                            | StmtKind::NoReturn
                            | StmtKind::Call { tail: true, .. }
                    )
                });
                let writes_flags = |ks: &[StmtKind]| ks.iter().any(|s| matches!(s, StmtKind::Assign(Loc::Flags | LOW_A | LOW_B, _)));
                let mut stmts: Vec<Stmt> = kinds.iter().cloned().map(|s| Stmt::new(s, a)).collect();
                // The instructions after it on the same condition, in the
                // same block: `itt gt; ldmgt r3, {r0-r3}; stmgt ip, {r0-r3}`
                // one choice, not two (on the way that loads nothing and
                // stores, r0-r3 came in: parameters).
                let mut end = next;
                let mut last_flags = writes_flags(&kinds);
                let mut ends = ends;
                if !ends && !noreturn && !crate::switches::on("KIRE_ARM32_COND_RUNS_OFF") {
                    let mut j = k + 1;
                    while let Some(&a2) = addrs.get(j) {
                        let i2 = &d.insns[&a2];
                        // (A branch on the same condition ends the run, in
                        // it: `vldrne d0, [r0]; bne 1ec84` loads d0 on the
                        // way it jumps, always.)
                        let branch = matches!(flow(i2, a2), Flow::Jump(_))
                            && !(i2.thumb && i2.len == 2 && i2.word & 0xf500 == 0xb100)
                            && !crate::switches::on("KIRE_ARM32_COND_RUN_BRANCH_OFF");
                        if a2 != end
                            || last_flags
                            || i2.cond != i.cond
                            || i2.it != i.it
                            || d.targets.contains(&a2)
                            || d.tables.contains_key(&a2)
                            || !(matches!(flow(i2, a2), Flow::Next) || branch)
                        {
                            break;
                        }
                        let k2 = lifter.lift(i2, a2);
                        if branch && !matches!(k2.as_slice(), [StmtKind::Jump(_)]) {
                            break;
                        }
                        last_flags = writes_flags(&k2);
                        stmts.extend(k2.into_iter().map(|s| Stmt::new(s, a2)));
                        end = a2 + i2.len as u64;
                        j += 1;
                        if branch {
                            ends = true;
                            break;
                        }
                    }
                }
                taken_to = end;
                let end_known = end == next && next_known || end != next && addrs.contains(&end);
                blocks.add(
                    a,
                    vec![Stmt::new(StmtKind::Branch(cond, body, end), a)],
                    false,
                    end,
                    end_known,
                );
                blocks.start(body, false);
                if !ends && !noreturn {
                    stmts.push(Stmt::new(StmtKind::Jump(end), a));
                }
                blocks.add(a, stmts, noreturn, end, true);
                continue;
            }
        }
        let stmts = kinds.into_iter().map(|s| Stmt::new(s, a)).collect();
        blocks.add(a, stmts, noreturn, next, next_known);
    }
    blocks.finish()
}

/// Without mapping symbols or function symbols (a stripped program):
/// whether the code at `start` reads better as Thumb than as ARM. Each
/// state is decoded straight on for up to 64 instructions; the one that
/// meets a return or an unconditional branch first without undefined
/// instructions wins, else the one with fewer undefined ones; ties: ARM
/// unless the address isn't a multiple of 4.
pub fn guess_thumb(code: &[u8], start: u64) -> bool {
    let score = |thumb: bool| -> (bool, usize) {
        let mut a = start;
        let mut bad = 0;
        for _ in 0..64 {
            let Some(i) = decode(code, start, a, thumb) else {
                bad += 1;
                a += if thumb { 2 } else { 4 };
                if (a - start) as usize >= code.len() {
                    break;
                }
                continue;
            };
            match flow(&i, a) {
                Flow::Return | Flow::Indirect if i.cond == ConditionCode::AL => {
                    return (bad == 0, bad);
                }
                Flow::Jump(_)
                    if i.cond == ConditionCode::AL && !i.thumb
                        || i.thumb
                            && i.cond == ConditionCode::AL
                            && i.len == 2
                            && i.word >> 11 == 0b11100 =>
                {
                    return (bad == 0, bad);
                }
                Flow::Stop => bad += 1,
                // (A conditional `svc` in ARM state: Thumb code read as
                // ARM (`mrc p15, ...; bx lr; nop`, ARM glibc's thread
                // pointer read at 0x1f740, `bf004770` an `svclt`); both
                // states had ended well, ARM chosen, its `svc #18288`
                // then not assembling. Change 625,
                // `KIRE_GUESS_THUMB_SVC_OFF`.)
                _ if !thumb
                    && i.ins.as_ref().is_some_and(|x| x.opcode == yaxpeax_arm::armv7::Opcode::SVC)
                    && i.cond != ConditionCode::AL
                    && !crate::switches::on("KIRE_GUESS_THUMB_SVC_OFF") =>
                {
                    bad += 1;
                }
                _ => {}
            }
            a += i.len as u64;
            if (a - start) as usize >= code.len() {
                break;
            }
        }
        (false, bad)
    };
    if !start.is_multiple_of(4) {
        return true;
    }
    let (arm_ok, arm_bad) = score(false);
    let (thumb_ok, thumb_bad) = score(true);
    // (An ARM `push {..., lr}` or `bx lr` in the first four words, and
    // the ARM reading without a word it can't take: ARM, though its 64
    // instructions reach no return and the Thumb reading of them comes to
    // a `b` (ARM's `mov r0, r0` is `movs r0, r0; b`): stripped ARM-mode
    // SQLite's `ptrmapPut` and 100 more had been read as Thumb, `lr()`
    // called. Change 883, `KIRE_GUESS_ARM_PUSH_OFF`.)
    let push_lr = code.as_chunks::<4>().0.iter().take(4).any(|b| {
        let w = u32::from_le_bytes(*b);
        w & 0xffff_4000 == 0xe92d_4000 || w == 0xe52d_e004 || w & 0x0fff_ffff == 0x012f_ff1e && w >> 28 != 0xf
    });
    if push_lr && arm_bad == 0 && !crate::switches::on("KIRE_GUESS_ARM_PUSH_OFF") {
        return false;
    }
    match (arm_ok, thumb_ok) {
        (true, false) => false,
        (false, true) => true,
        _ => thumb_bad < arm_bad,
    }
}

/// The `ldr.w rT, [rB, rI, lsl #2]` of a Thumb table of offsets whose
/// `bx` is at `pc`: its address and rI (kept before it, as rT may be rI).
fn offset_table_load(d: &Decoded, pc: u64) -> Option<(u64, u8)> {
    let i = d.insns.get(&pc)?;
    if !(i.thumb && i.len == 2 && i.word & 0xff87 == 0x4700) {
        return None;
    }
    let mut prev = d.insns.range(..pc).rev();
    prev.next()?;
    let (&at, ldr) = prev.next()?;
    (ldr.thumb && ldr.len == 4 && ldr.word >> 16 & 0xfff0 == 0xf850).then_some((at, (ldr.word & 15) as u8))
}

/// A jump table (gcc's): Thumb's `tbb [pc, rN]`/`tbh [pc, rN, lsl #1]`
/// with the table after it, ARM's `addls pc, pc, rN, lsl #2` (a table of
/// branches after it) and `ldrls pc, [pc, rN, lsl #2]` (of addresses).
/// The size from the `cmp rN, #max` before it. Its targets, how its size
/// was found, and the jump target as an expression of rN.
fn jump_table(
    d: &Decoded,
    code: &[u8],
    start: u64,
    pc: u64,
    ctx: &Ctx,
) -> Option<(Vec<u64>, super::TableSize, Expr)> {
    let i = d.insns.get(&pc)?;
    let w = i.word;
    // The bound: `cmp rN, #max` among the few instructions before.
    let bound = |rm: u32| -> Option<u64> {
        for (_, p) in d.insns.range(..pc).rev().take(4) {
            let pw = p.word;
            let max = if p.thumb && p.len == 2 && pw >> 11 == 0b00101 && pw >> 8 & 7 == rm {
                Some(pw & 0xff)
            } else if p.thumb
                && p.len == 4
                && pw >> 16 & 0xfbf0 == 0xf1b0
                && pw >> 16 & 15 == rm
                && pw >> 8 & 15 == 15
            {
                // cmp.w rN, #imm (a small one).
                let imm12 = (pw >> 26 & 1) << 11 | (pw >> 12 & 7) << 8 | (pw & 0xff);
                (imm12 < 256).then_some(imm12)
            } else if !p.thumb && pw & 0x0ff0_f000 == 0x0350_0000 && pw >> 16 & 15 == rm {
                let rot = (pw >> 7) & 0x1e;
                Some((pw & 0xff).rotate_right(rot))
            } else {
                None
            };
            if let Some(m) = max {
                return Some(m as u64);
            }
        }
        None
    };
    let byte = |a: u64| -> Option<u64> {
        let off = a.checked_sub(start)? as usize;
        code.get(off).map(|b| *b as u64)
    };
    let half = |a: u64| -> Option<u64> {
        let off = a.checked_sub(start)? as usize;
        let b = code.get(off..off + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as u64)
    };
    if i.thumb && i.len == 4 && w >> 16 == 0xe8df && w & 0xffe0 == 0xf000 {
        let rm = w & 15;
        let tbh = w >> 4 & 1 == 1;
        let n = bound(rm)? + 1;
        if n > 1024 {
            return None;
        }
        let base = pc + 4;
        let mut ts = Vec::new();
        for k in 0..n {
            let e = if tbh {
                half(base + 2 * k)?
            } else {
                byte(base + k)?
            };
            ts.push(base + 2 * e);
        }
        let idx = Expr::reg(rm as u8);
        let entry = if tbh {
            let a = Expr::bin(
                BinOp::Add,
                Expr::Global(base),
                Expr::bin(BinOp::Shl, idx, Expr::c(1, 4), 4),
                4,
            );
            Expr::zext(Expr::Load(Box::new(a), 2, false), 2, 4)
        } else {
            let a = Expr::bin(BinOp::Add, Expr::Global(base), idx, 4);
            Expr::zext(Expr::Load(Box::new(a), 1, false), 1, 4)
        };
        let target = Expr::bin(
            BinOp::Add,
            Expr::Global(base),
            Expr::bin(BinOp::Shl, entry, Expr::c(1, 4), 4),
            4,
        );
        return Some((ts, super::TableSize::Bound, target));
    }
    // Thumb's table of offsets from its own start (gcc's PIC form):
    // `adr rB, table; ldr.w rT, [rB, rI, lsl #2]; add rB, rT; bx rB`
    // (SQLite's `exprImpliesNotNull`, whose second `switch` had been a
    // call through the table). Change 712, `KIRE_THUMB_OFFSET_TABLES_OFF`.
    if i.thumb
        && i.len == 2
        && w & 0xff87 == 0x4700
        && !crate::switches::on("KIRE_THUMB_OFFSET_TABLES_OFF")
    {
        let rb = w >> 3 & 15;
        let mut prev = d.insns.range(..pc).rev();
        let (_, add) = prev.next()?;
        let (_, ldr) = prev.next()?;
        let (&adr_at, adr) = prev.next()?;
        let aw = add.word;
        let lw = ldr.word;
        let dw = adr.word;
        let rt = aw >> 3 & 15;
        let ok = add.thumb
            && add.len == 2
            && aw & 0xff00 == 0x4400
            && ((aw & 7) | (aw >> 4 & 8)) == rb
            && ldr.thumb
            && ldr.len == 4
            && lw >> 16 & 0xfff0 == 0xf850
            && lw >> 16 & 15 == rb
            && lw >> 12 & 15 == rt
            && lw >> 4 & 0xff == 0x02
            && adr.thumb
            && adr.len == 2
            && dw >> 11 == 0b10100
            && dw >> 8 & 7 == rb;
        if !ok {
            return None;
        }
        let ri = lw & 15;
        // The bound: `cmp rI, #max` a few instructions before the `adr`.
        let mut n = None;
        for (_, p) in d.insns.range(..adr_at).rev().take(4) {
            let pw = p.word;
            if p.thumb && p.len == 2 && pw >> 11 == 0b00101 && pw >> 8 & 7 == ri {
                n = Some((pw & 0xff) as u64 + 1);
                break;
            }
            if p.thumb && p.len == 4 && pw >> 16 & 0xfbf0 == 0xf1b0 && pw >> 16 & 15 == ri && pw >> 8 & 15 == 15 {
                let imm12 = (pw >> 26 & 1) << 11 | (pw >> 12 & 7) << 8 | (pw & 0xff);
                if imm12 < 256 {
                    n = Some(imm12 as u64 + 1);
                    break;
                }
            }
        }
        let n = n?;
        if n > 1024 {
            return None;
        }
        let base = ((adr_at + 4) & !3) + 4 * (dw & 0xff) as u64;
        let mut ts = Vec::new();
        for k in 0..n {
            let b = (ctx.read)(base + 4 * k, 4)?;
            let e = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
            ts.push((base as i64 + e) as u64 & !1);
        }
        let at = Expr::bin(
            BinOp::Add,
            Expr::Global(base),
            Expr::bin(BinOp::Shl, Expr::Loc(TABLE_INDEX), Expr::c(2, 4), 4),
            4,
        );
        let target = Expr::bin(BinOp::Add, Expr::Global(base), Expr::Load(Box::new(at), 4, false), 4);
        return Some((ts, super::TableSize::Bound, target));
    }
    if !i.thumb && (w & 0x0fff_fff0 == 0x008f_f100 || w & 0x0fff_fff0 == 0x079f_f100) {
        let rm = w & 15;
        let n = bound(rm)? + 1;
        if n > 1024 {
            return None;
        }
        let base = pc + 8;
        let scaled = Expr::bin(BinOp::Shl, Expr::reg(rm as u8), Expr::c(2, 4), 4);
        let at = Expr::bin(BinOp::Add, Expr::Global(base), scaled, 4);
        if w & 0x0fff_fff0 == 0x008f_f100 {
            // A table of branches: each entry is the code it goes to.
            let ts = (0..n).map(|k| base + 4 * k).collect();
            return Some((ts, super::TableSize::Bound, at));
        }
        let mut ts = Vec::new();
        for k in 0..n {
            let b = (ctx.read)(base + 4 * k, 4)?;
            ts.push(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64 & !1);
        }
        return Some((
            ts,
            super::TableSize::Bound,
            Expr::Load(Box::new(at), 4, false),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_arm_push_of_lr_first_is_arm_code() {
        // `push {r4-r8, lr}` and 70 `mov r0, r0`: no return in the first
        // 64 ARM instructions, while the Thumb reading of `mov r0, r0`
        // (`movs r0, r0; b ...`) ends at once. ARM (change 883); and with
        // a `ldr r3, [r0, #8]` before the `push`.
        let mut code = 0xe92d_41f0u32.to_le_bytes().to_vec();
        for _ in 0..70 {
            code.extend_from_slice(&0xe1a0_0000u32.to_le_bytes());
        }
        assert!(!super::guess_thumb(&code, 0x7d08));
        let mut later = 0xe590_3008u32.to_le_bytes().to_vec();
        later.extend_from_slice(&code);
        assert!(!super::guess_thumb(&later, 0x28bec));
        // (A Thumb `push {r4, lr}` stays Thumb.)
        let mut t = vec![0x10, 0xb5];
        for _ in 0..8 {
            t.extend_from_slice(&[0x00, 0xbf]);
        }
        t.extend_from_slice(&[0x10, 0xbd]);
        t.extend_from_slice(&[0x00, 0xbf]);
        assert!(super::guess_thumb(&t, 0x7d08));
    }
}
