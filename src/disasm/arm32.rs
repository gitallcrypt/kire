//! ARM (A32) and Thumb (T32) disassembly, as GNU objdump prints it
//! (binutils 2.42's arm-dis.c): yaxpeax-arm decodes the integer
//! instructions; the floating-point ones (VFP, coprocessors 10 and 11),
//! which it doesn't know, are decoded here. Which bytes are ARM code,
//! Thumb code or data the mapping symbols say (`$a`, `$t`, `$d`), as
//! for GNU.

use std::fmt::Write as _;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode, InstDecoder, Instruction, Opcode, Operand, RegShift, RegShiftStyle, ShiftStyle,
};

use std::collections::HashMap;

use super::{Insn, InsnDecoder, Resolver};
use crate::model::{Obj, Section};
use crate::symbols::{DSym, plt_sym};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Arm,
    Thumb,
    Data,
}

pub struct Arm32Decoder {
    arm: InstDecoder,
    thumb: InstDecoder,
    /// The section's mapping symbols: where each kind of bytes starts.
    map: Vec<(u64, Mode)>,
    /// Before the first mapping symbol, or in a file without them.
    default: Mode,
    /// The address being decoded (the driver's, before a relocation
    /// makes it decode from 0).
    at: u64,
    /// Bytes per displayed chunk for the last instruction: Thumb shows
    /// halfwords.
    chunk: usize,
    /// A Thumb `it` block: the conditions of the instructions after it,
    /// from the address of the next one.
    it: Vec<ConditionCode>,
    it_next: u64,
}

const REGS: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "sl", "fp", "ip", "sp", "lr", "pc",
];

fn reg(n: u8) -> &'static str {
    REGS[(n & 15) as usize]
}

fn cond_name(c: ConditionCode) -> &'static str {
    match c {
        ConditionCode::EQ => "eq",
        ConditionCode::NE => "ne",
        ConditionCode::HS => "cs",
        ConditionCode::LO => "cc",
        ConditionCode::MI => "mi",
        ConditionCode::PL => "pl",
        ConditionCode::VS => "vs",
        ConditionCode::VC => "vc",
        ConditionCode::HI => "hi",
        ConditionCode::LS => "ls",
        ConditionCode::GE => "ge",
        ConditionCode::LT => "lt",
        ConditionCode::GT => "gt",
        ConditionCode::LE => "le",
        ConditionCode::AL => "",
    }
}

fn cond_from(n: u32) -> ConditionCode {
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

fn invert(c: ConditionCode) -> ConditionCode {
    match c {
        ConditionCode::EQ => ConditionCode::NE,
        ConditionCode::NE => ConditionCode::EQ,
        ConditionCode::HS => ConditionCode::LO,
        ConditionCode::LO => ConditionCode::HS,
        ConditionCode::MI => ConditionCode::PL,
        ConditionCode::PL => ConditionCode::MI,
        ConditionCode::VS => ConditionCode::VC,
        ConditionCode::VC => ConditionCode::VS,
        ConditionCode::HI => ConditionCode::LS,
        ConditionCode::LS => ConditionCode::HI,
        ConditionCode::GE => ConditionCode::LT,
        ConditionCode::LT => ConditionCode::GE,
        ConditionCode::GT => ConditionCode::LE,
        ConditionCode::LE => ConditionCode::GT,
        ConditionCode::AL => ConditionCode::AL,
    }
}

/// The mapping symbol's kind (`$a`, `$t`, `$d`, also with a `.suffix`).
pub fn mapping_kind(name: &str) -> Option<Mode> {
    let mut c = name.chars();
    if c.next() != Some('$') {
        return None;
    }
    let k = c.next()?;
    match c.next() {
        None | Some('.') => {}
        _ => return None,
    }
    match k {
        'a' => Some(Mode::Arm),
        't' => Some(Mode::Thumb),
        'd' => Some(Mode::Data),
        _ => None,
    }
}

impl Default for Arm32Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Arm32Decoder {
    pub fn new() -> Arm32Decoder {
        Arm32Decoder {
            arm: InstDecoder::armv7(),
            thumb: InstDecoder::armv7_thumb(),
            map: Vec::new(),
            default: Mode::Arm,
            at: 0,
            chunk: 4,
            it: Vec::new(),
            it_next: 0,
        }
    }

    /// For code given by itself (no section, no mapping symbols): Thumb
    /// or ARM throughout.
    pub fn with_state(thumb: bool) -> Arm32Decoder {
        let mut d = Arm32Decoder::new();
        if thumb {
            d.default = Mode::Thumb;
        }
        d
    }

    fn mode_at(&self, addr: u64) -> Mode {
        let i = self.map.partition_point(|m| m.0 <= addr);
        if i == 0 {
            self.default
        } else {
            self.map[i - 1].1
        }
    }

    /// Where the bytes of this kind end (the next mapping symbol).
    fn mode_end(&self, addr: u64) -> Option<u64> {
        let i = self.map.partition_point(|m| m.0 <= addr);
        self.map.get(i).map(|m| m.0)
    }

    fn data(&mut self, bytes: &[u8]) -> Insn {
        let avail = match self.mode_end(self.at) {
            Some(e) => ((e - self.at) as usize).min(bytes.len()),
            None => bytes.len(),
        };
        self.chunk = 4;
        if avail >= 4 && self.at.is_multiple_of(4) {
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            Insn {
                len: 4,
                text: format!(".word\t0x{w:08x}"),
            }
        } else if avail >= 2 && self.at.is_multiple_of(2) {
            self.chunk = 2;
            let w = u16::from_le_bytes([bytes[0], bytes[1]]);
            Insn {
                len: 2,
                text: format!(".short\t0x{w:04x}"),
            }
        } else {
            self.chunk = 1;
            Insn {
                len: 1,
                text: format!(".byte\t0x{:02x}", bytes.first().copied().unwrap_or(0)),
            }
        }
    }
}

impl InsnDecoder for Arm32Decoder {
    fn section(&mut self, obj: &Obj, sec: &Section) {
        use object::{Object, ObjectSymbol, SymbolSection};
        self.map.clear();
        self.it.clear();
        self.default = Mode::Arm;
        let (Some(file), Some(idx)) = (obj.file.as_ref(), sec.index) else {
            return;
        };
        let mut thumb_funcs = 0usize;
        let mut arm_funcs = 0usize;
        for s in file.symbols() {
            if s.section() != SymbolSection::Section(idx) {
                continue;
            }
            if let Some(k) = s.name().ok().and_then(mapping_kind) {
                self.map.push((s.address(), k));
            } else if s.kind() == object::SymbolKind::Text {
                if s.address() & 1 == 1 {
                    thumb_funcs += 1;
                } else {
                    arm_funcs += 1;
                }
            }
        }
        self.map.sort_by_key(|m| m.0);
        self.map.dedup_by_key(|m| m.0);
        // (Without mapping symbols: as its functions are, by the low bit
        // of their addresses.)
        if self.map.is_empty() && thumb_funcs > arm_funcs {
            self.default = Mode::Thumb;
        }
    }

    fn at(&mut self, addr: u64) {
        self.at = addr;
    }

    fn decode(&mut self, bytes: &[u8], addr: u64, no_syms: bool, resolve: &Resolver) -> Insn {
        let mode = self.mode_at(self.at);
        if mode == Mode::Data {
            self.it.clear();
            return self.data(bytes);
        }
        if mode == Mode::Arm {
            self.it.clear();
            self.chunk = 4;
            if bytes.len() < 4 {
                return self.data(bytes);
            }
            let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let text = if let Some(t) = vfp(word, word >> 28, false, addr, no_syms, resolve) {
                t
            } else if let Some(t) = neon(word, false) {
                neon_text(&t)
            } else if let Some(t) = arm_media(word) {
                t
            } else {
                let mut r = U8Reader::new(&bytes[..4]);
                match self.arm.decode(&mut r) {
                    Ok(i) => format_insn(&i, word, addr, false, None, no_syms, resolve),
                    Err(_) => half_multiply(word)
                        .map(|h| h.text(word >> 28))
                        .unwrap_or_else(|| undefined_arm(word)),
                }
            };
            return Insn { len: 4, text };
        }
        // Thumb.
        self.chunk = 2;
        if bytes.len() < 2 {
            return self.data(bytes);
        }
        let h1 = u16::from_le_bytes([bytes[0], bytes[1]]) as u32;
        let wide = matches!(h1 >> 11, 0b11101..=0b11111);
        if self.it_next != self.at {
            self.it.clear();
        }
        let in_it = if self.it.is_empty() {
            None
        } else {
            Some(self.it.remove(0))
        };
        let len = if wide && bytes.len() >= 4 { 4 } else { 2 };
        self.it_next = self.at + len as u64;
        if wide && bytes.len() < 4 {
            return self.data(bytes);
        }
        let word = if len == 4 {
            h1 << 16 | u16::from_le_bytes([bytes[2], bytes[3]]) as u32
        } else {
            h1
        };
        if len == 4 {
            let cond = in_it.map(cond_num).unwrap_or(14);
            if let Some(t) = neon(word, true) {
                return Insn { len, text: neon_text(&t) };
            }
            if let Some(t) = vfp(word, cond, true, addr, no_syms, resolve) {
                return Insn { len, text: t };
            }
            if let Some(t) = thumb32(word, addr, in_it, no_syms, resolve) {
                return Insn { len, text: t };
            }
        } else {
            if word & 0xff00 == 0xbf00 && word & 0x000f != 0 {
                let firstcond = word >> 4 & 15;
                self.it = it_conditions(firstcond, word & 15);
            }
            if let Some(t) = thumb16(word, addr, in_it, no_syms, resolve) {
                return Insn { len, text: t };
            }
        }
        let mut r = U8Reader::new(&bytes[..len]);
        let text = match self.thumb.decode(&mut r) {
            Ok(i) => {
                if i.opcode == Opcode::IT
                    && let (Operand::Imm32(c), Operand::Imm32(mask)) =
                        (&i.operands[0], &i.operands[1])
                {
                    self.it = it_conditions(*c, *mask);
                }
                format_insn(&i, word, addr, true, in_it, no_syms, resolve)
            }
            Err(_) => {
                if len == 4 {
                    format!("\t@ <UNDEFINED> instruction: 0x{word:08x}")
                } else {
                    format!("\t@ <UNDEFINED> instruction: 0x{word:04x}")
                }
            }
        };
        Insn { len, text }
    }

    fn bytes_per_line(&self) -> usize {
        4
    }

    fn bytes_per_chunk(&self) -> usize {
        self.chunk
    }
}

fn cond_num(c: ConditionCode) -> u32 {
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

/// The conditions of the instructions an `it` covers.
fn it_conditions(firstcond: u32, mask: u32) -> Vec<ConditionCode> {
    let base = cond_from(firstcond);
    let n = if mask & 1 != 0 {
        4
    } else if mask & 2 != 0 {
        3
    } else if mask & 4 != 0 {
        2
    } else if mask & 8 != 0 {
        1
    } else {
        return Vec::new();
    };
    let mut out = vec![base];
    for k in 1..n {
        // Bit 4-k of the mask, against the condition's low bit: then
        // (the same) or else.
        let bit = (mask >> (4 - k)) & 1;
        out.push(if bit == firstcond & 1 {
            base
        } else {
            invert(base)
        });
    }
    out
}

fn undefined_arm(word: u32) -> String {
    format!("\t@ <UNDEFINED> instruction: 0x{word:08x}")
}

/// A target address as GNU prints it: `24 <f+0x24>`.
fn target(t: u64, no_syms: bool, resolve: &Resolver) -> String {
    let t = t & 0xffff_ffff;
    match resolve(t) {
        Some(s) if !no_syms => format!("{t:x} {s}"),
        _ => format!("0x{t:x}"),
    }
}

/// A shifted register operand: `r4, lsl #3`.
fn shifted(s: RegShift) -> String {
    match s.into_shift() {
        RegShiftStyle::RegImm(i) => {
            let r = reg(i.shiftee().number());
            match i.stype() {
                ShiftStyle::RRX => format!("{r}, rrx"),
                ShiftStyle::LSL if i.imm() == 0 => r.to_string(),
                st => format!("{r}, {} #{}", shift_name(st), i.imm()),
            }
        }
        RegShiftStyle::RegReg(rr) => format!(
            "{}, {} {}",
            reg(rr.shiftee().number()),
            shift_name(rr.stype()),
            reg(rr.shifter().number())
        ),
    }
}

fn shift_is_none(s: RegShift) -> bool {
    matches!(s.into_shift(), RegShiftStyle::RegImm(i) if i.stype() == ShiftStyle::LSL && i.imm() == 0)
}

/// `mov rd, rm, <shift>` as the shift's own instruction: its name and
/// the operands after rd.
fn shift_alias(s: RegShift) -> (&'static str, Vec<String>) {
    match s.into_shift() {
        RegShiftStyle::RegImm(i) => {
            let r = reg(i.shiftee().number()).to_string();
            match i.stype() {
                ShiftStyle::RRX => ("rrx", vec![r]),
                st => (shift_name(st), vec![r, format!("#{}", i.imm())]),
            }
        }
        RegShiftStyle::RegReg(rr) => (
            shift_name(rr.stype()),
            vec![
                reg(rr.shiftee().number()).to_string(),
                reg(rr.shifter().number()).to_string(),
            ],
        ),
    }
}

fn shift_name(s: ShiftStyle) -> &'static str {
    match s {
        ShiftStyle::LSL => "lsl",
        ShiftStyle::LSR => "lsr",
        ShiftStyle::ASR => "asr",
        ShiftStyle::ROR => "ror",
        ShiftStyle::RRX => "rrx",
    }
}

fn reglist(mut list: u16) -> String {
    let mut out = String::from("{");
    let mut first = true;
    for i in 0..16u8 {
        if list & 1 == 1 {
            if !first {
                out.push_str(", ");
            }
            first = false;
            out.push_str(reg(i));
        }
        list >>= 1;
    }
    out.push('}');
    out
}

fn base_name(i: &Instruction, word: u32, thumb: bool) -> String {
    match i.opcode {
        // (yaxpeax names `movw` `mov`.)
        Opcode::MOV if !thumb && word >> 20 & 0xff == 0x30 => "movw".to_string(),
        Opcode::MOV if thumb && word >> 16 & 0xfbf0 == 0xf240 => "movw".to_string(),
        Opcode::LDM(add, pre, _, _) => match (add, pre) {
            (true, false) if thumb && i.wide => "ldmia",
            (true, false) => "ldm",
            (true, true) => "ldmib",
            (false, false) => "ldmda",
            (false, true) => "ldmdb",
        }
        .to_string(),
        Opcode::STM(add, pre, _, _) => match (add, pre) {
            // (GNU's: `stmia r6!, {...}` but `stm r6, {...}`, `ldm r5!`;
            // 32-bit Thumb `stmia.w`.)
            (true, false) if thumb || matches!(i.operands[0], Operand::RegWBack(_, true)) => {
                "stmia"
            }
            (true, false) => "stm",
            (true, true) => "stmib",
            (false, false) => "stmda",
            (false, true) => "stmdb",
        }
        .to_string(),
        o => format!("{o}"),
    }
}

/// What GNU prints after the operands: a comment.
struct Out {
    ops: Vec<String>,
    /// `@ 40 <f+0x40>`: a pc-relative address.
    addr_comment: Option<u64>,
    /// `@ 0x24`: an immediate or offset > 32 or < -16.
    value_comment: Option<i64>,
    /// Said otherwise: `push {lr}\t\t@ (str lr, [sp, #-4]!)`.
    alias_of: Option<String>,
    /// An ARM data-processing instruction's rotated immediate (its word).
    dp_imm: Option<u32>,
}

impl Out {
    fn value(&mut self, v: i64) {
        if self.value_comment.is_none() {
            self.value_comment = Some(v);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_insn(
    i: &Instruction,
    word: u32,
    addr: u64,
    thumb: bool,
    it_cond: Option<ConditionCode>,
    no_syms: bool,
    resolve: &Resolver,
) -> String {
    let narrow = thumb && !i.wide;
    let pc = if thumb {
        addr.wrapping_add(4)
    } else {
        addr.wrapping_add(8)
    };
    let cond = it_cond.unwrap_or(i.condition);
    let mut name = base_name(i, word, thumb);
    let mut s = i.s;
    if matches!(
        i.opcode,
        Opcode::CMP | Opcode::CMN | Opcode::TST | Opcode::TEQ
    ) {
        s = false;
    }
    // (In an `it` block a 16-bit instruction doesn't set the flags: GNU
    // leaves the `s` out.)
    if narrow && it_cond.is_some() {
        s = false;
    }
    let mut o = Out {
        ops: Vec::new(),
        addr_comment: None,
        value_comment: None,
        alias_of: None,
        // (Not movw/movt/msr, which share the space.)
        dp_imm: (!thumb && word & 0x0e00_0000 == 0x0200_0000 && word >> 20 & 0x19 != 0x10)
            .then_some(word),
    };
    // push/pop.
    match (i.opcode, &i.operands) {
        // (32-bit Thumb: GNU says `stmdb sp!, {...}`, `ldmia.w sp!`.)
        (Opcode::PUSH, [Operand::RegList(l), ..]) if thumb && i.wide => {
            name = "stmdb".into();
            o.ops.push("sp!".into());
            o.ops.push(reglist(*l));
        }
        (Opcode::POP, [Operand::RegList(l), ..]) if thumb && i.wide => {
            name = "ldmia".into();
            o.ops.push("sp!".into());
            o.ops.push(reglist(*l));
        }
        (Opcode::STM(false, true, _, _), [Operand::RegWBack(r, true), Operand::RegList(l), ..])
            if r.number() == 13 && (!thumb || !i.wide) && (thumb || l.count_ones() > 1) =>
        {
            name = "push".into();
            o.ops.push(reglist(*l));
        }
        (Opcode::LDM(true, false, _, _), [Operand::RegWBack(r, true), Operand::RegList(l), ..])
            if r.number() == 13 && (!thumb || !i.wide) && (thumb || l.count_ones() > 1) =>
        {
            name = "pop".into();
            o.ops.push(reglist(*l));
        }
        (Opcode::PUSH | Opcode::POP, [Operand::RegList(l), ..]) => {
            o.ops.push(reglist(*l));
        }
        (
            Opcode::STR,
            [
                Operand::Reg(rt),
                Operand::RegDerefPreindexOffset(b, 4, false, true),
                ..,
            ],
        ) if b.number() == 13 && !thumb => {
            name = "push".into();
            o.ops.push(format!("{{{}}}", reg(rt.number())));
            if !thumb {
                o.alias_of = Some(format!(
                    "str{} {}, [sp, #-4]!",
                    cond_name(cond),
                    reg(rt.number())
                ));
            }
        }
        (
            Opcode::LDR,
            [
                Operand::Reg(rt),
                Operand::RegDerefPostindexOffset(b, 4, true, false),
                ..,
            ],
        ) if b.number() == 13 && !thumb => {
            name = "pop".into();
            o.ops.push(format!("{{{}}}", reg(rt.number())));
            if !thumb {
                o.alias_of = Some(format!(
                    "ldr{} {}, [sp], #4",
                    cond_name(cond),
                    reg(rt.number())
                ));
            }
        }
        (Opcode::IT, _) => {
            if let (Operand::Imm32(c), Operand::Imm32(mask)) = (&i.operands[0], &i.operands[1]) {
                let conds = it_conditions(*c, *mask);
                let base = conds.first().copied().unwrap_or(ConditionCode::AL);
                let mut n = String::from("it");
                for c in conds.iter().skip(1) {
                    n.push(if *c == base { 't' } else { 'e' });
                }
                return format!("{n}\t{}", cond_name(base));
            }
        }
        // Shifts as UAL writes them: `mov r0, r0, lsr #5` is `lsr r0,
        // r0, #5`.
        (Opcode::MOV, [Operand::Reg(rd), Operand::RegShift(sh), Operand::Nothing, _])
            if !thumb && !shift_is_none(*sh) =>
        {
            let (nm, ops) = shift_alias(*sh);
            name = nm.into();
            o.ops.push(reg(rd.number()).to_string());
            o.ops.extend(ops);
        }
        // `add ip, pc, #0, 12`: GNU doesn't say `adr`.
        (Opcode::ADR, [Operand::Reg(rd), ..]) if !thumb => {
            name = if word >> 21 & 15 == 2 { "sub" } else { "add" }.into();
            let (t, v) = arm_dp_imm(word);
            o.ops.push(reg(rd.number()).to_string());
            o.ops.push("pc".into());
            o.ops.push(t);
            o.value(v);
        }
        // `ldrd r4, [ip]`: the second register implied (ARM state).
        (Opcode::LDRD | Opcode::STRD, [Operand::Reg(_), Operand::Reg(_), m, _]) if !thumb => {
            if let Some(t) = operand(
                &i.operands[0],
                i,
                pc,
                thumb,
                narrow,
                &mut o,
                no_syms,
                resolve,
            ) {
                o.ops.push(t);
            }
            let m = *m;
            if let Some(t) = operand(&m, i, pc, thumb, narrow, &mut o, no_syms, resolve) {
                o.ops.push(t);
            }
        }
        // `mvn r2, #0` (yaxpeax gives the unused rn).
        (Opcode::MVN | Opcode::MOV, [Operand::Reg(rd), Operand::Reg(_), x, Operand::Nothing])
            if !thumb && !matches!(x, Operand::Nothing) =>
        {
            o.ops.push(reg(rd.number()).to_string());
            let x = *x;
            if let Some(t) = operand(&x, i, pc, thumb, narrow, &mut o, no_syms, resolve) {
                o.ops.push(t);
            }
        }
        _ => {
            for op in i.operands.iter() {
                if let Some(t) = operand(op, i, pc, thumb, narrow, &mut o, no_syms, resolve) {
                    o.ops.push(t);
                }
            }
        }
    }
    let _ = word;
    let mut mn = name;
    if s {
        mn.push('s');
    }
    mn.push_str(cond_name(cond));
    if thumb {
        if i.wide && t32_wide_suffix(i) {
            mn.push_str(".w");
        } else if narrow && matches!(i.opcode, Opcode::B) {
            mn.push_str(".n");
        }
    }
    let mut text = if o.ops.is_empty() {
        mn
    } else {
        format!("{mn}\t{}", o.ops.join(", "))
    };
    if let Some(a) = o.addr_comment {
        if narrow {
            let _ = write!(text, "\t@ ({})", target(a, no_syms, resolve));
        } else {
            let _ = write!(text, "\t@ {}", target(a, no_syms, resolve));
        }
    } else if let Some(v) = o.value_comment
        && !(-16..=32).contains(&v)
    {
        let _ = write!(text, "\t@ 0x{:x}", v as u64 & 0xffff_ffff);
    } else if let Some(a) = &o.alias_of {
        let _ = write!(text, "\t\t@ ({a})");
    }
    text
}

#[allow(clippy::too_many_arguments)]
fn operand(
    op: &Operand,
    i: &Instruction,
    pc: u64,
    thumb: bool,
    narrow: bool,
    o: &mut Out,
    no_syms: bool,
    resolve: &Resolver,
) -> Option<String> {
    let signed = |v: u16, add: bool| -> i64 { if add { v as i64 } else { -(v as i64) } };
    Some(match op {
        Operand::Nothing => return None,
        Operand::Reg(r) => reg(r.number()).to_string(),
        Operand::RegWBack(r, w) => format!("{}{}", reg(r.number()), if *w { "!" } else { "" }),
        Operand::RegList(l) => reglist(*l),
        Operand::RegDeref(r) => format!("[{}]", reg(r.number())),
        Operand::RegShift(s) => shifted(*s),
        Operand::RegDerefPreindexOffset(b, off, add, wback) => {
            let v = signed(*off, *add);
            if b.number() == 15 && !*wback {
                let base = pc & !3;
                o.addr_comment = Some(base.wrapping_add(v as u64));
            } else if thumb && !narrow && matches!(i.opcode, Opcode::LDRD | Opcode::STRD) {
                // (32-bit Thumb's ldrd/strd: the offset's size.)
                o.value(*off as i64);
            } else if !(thumb && !narrow) || (*add && !*wback) {
                // (32-bit Thumb: only a positive 12-bit offset.)
                o.value(v);
            }
            if *off == 0 && *add && !(narrow) && !*wback {
                format!("[{}]", reg(b.number()))
            } else if *off == 0 && !*add {
                format!(
                    "[{}, #-0]{}",
                    reg(b.number()),
                    if *wback { "!" } else { "" }
                )
            } else {
                format!(
                    "[{}, #{}]{}",
                    reg(b.number()),
                    v,
                    if *wback { "!" } else { "" }
                )
            }
        }
        Operand::RegDerefPostindexOffset(b, off, add, _) => {
            let v = signed(*off, *add);
            if !thumb {
                o.value(v);
            }
            if !*add && *off == 0 {
                format!("[{}], #-0", reg(b.number()))
            } else {
                format!("[{}], #{}", reg(b.number()), v)
            }
        }
        Operand::RegDerefPreindexReg(b, r, add, wback) => format!(
            "[{}, {}{}]{}",
            reg(b.number()),
            if *add { "" } else { "-" },
            reg(r.number()),
            if *wback { "!" } else { "" }
        ),
        Operand::RegDerefPostindexReg(b, r, add, _) => format!(
            "[{}], {}{}",
            reg(b.number()),
            if *add { "" } else { "-" },
            reg(r.number())
        ),
        Operand::RegDerefPreindexRegShift(b, s, add, wback) => format!(
            "[{}, {}{}]{}",
            reg(b.number()),
            if *add { "" } else { "-" },
            shifted(*s),
            if *wback { "!" } else { "" }
        ),
        Operand::RegDerefPostindexRegShift(b, s, add, _) => format!(
            "[{}], {}{}",
            reg(b.number()),
            if *add { "" } else { "-" },
            shifted(*s)
        ),
        Operand::Imm12(v) => {
            o.value(*v as i64);
            format!("#{v}")
        }
        Operand::Imm32(_) if o.dp_imm.is_some() => {
            let (t, v) = arm_dp_imm(o.dp_imm.unwrap_or(0));
            o.value(v);
            t
        }
        Operand::Imm32(v) => {
            o.value(*v as i32 as i64);
            match i.opcode {
                Opcode::BKPT => format!("0x{v:04x}"),
                Opcode::SVC | Opcode::UDF | Opcode::HINT => format!("0x{v:08x}"),
                _ => format!("#{}", *v as i32),
            }
        }
        // (yaxpeax's offsets count from the instruction itself in ARM
        // state and a 16-bit Thumb branch, from the pc in a 32-bit one.)
        Operand::BranchOffset(off) => {
            let base = if thumb { pc } else { pc.wrapping_sub(8) };
            target(
                base.wrapping_add(((*off as i64) << 2) as u64),
                no_syms,
                resolve,
            )
        }
        Operand::BranchThumbOffset(off) => {
            let base = if narrow { pc.wrapping_sub(2) } else { pc };
            let mut t = base.wrapping_add(((*off as i64) << 1) as u64);
            if i.opcode == Opcode::BLX {
                t &= !3;
            }
            target(t, no_syms, resolve)
        }
        Operand::CoprocOption(n) => format!("{{{n}}}"),
        Operand::CReg(c) => format!("{c}"),
        Operand::APSR => "APSR".to_string(),
        Operand::SPSR => "SPSR".to_string(),
        Operand::CPSR => "CPSR".to_string(),
        Operand::Ror(n) => format!("ror #{n}"),
        other => format!("{other:?}").to_lowercase(),
    })
}

/// A VFP instruction (coprocessor 10 or 11; `word` the 32 bits with the
/// condition in its top four in ARM state, Thumb's first halfword in its
/// top 16), with `cond` its condition (14: always).
fn vfp(
    word: u32,
    cond: u32,
    thumb: bool,
    addr: u64,
    no_syms: bool,
    resolve: &Resolver,
) -> Option<String> {
    let top = word >> 24 & 0xf;
    if !matches!(top, 0xc..=0xe) {
        return None;
    }
    if thumb && word >> 28 != 0xe {
        return None;
    }
    if !thumb && cond == 15 {
        return None;
    }
    let cp = word >> 8 & 0xf;
    if cp != 10 && cp != 11 {
        return None;
    }
    let c = cond_name(cond_from(cond));
    let dbl = cp == 11;
    let bit = |n: u32| word >> n & 1;
    let field = |lo: u32, n: u32| word >> lo & ((1 << n) - 1);
    // Register numbers: Vd, Vn, Vm with their extra bits.
    let sreg = |hi4: u32, lo1: u32| format!("s{}", hi4 << 1 | lo1);
    let dreg = |hi1: u32, lo4: u32| format!("d{}", hi1 << 4 | lo4);
    let vd = |dbl: bool| {
        if dbl {
            dreg(bit(22), field(12, 4))
        } else {
            sreg(field(12, 4), bit(22))
        }
    };
    let vn = |dbl: bool| {
        if dbl {
            dreg(bit(7), field(16, 4))
        } else {
            sreg(field(16, 4), bit(7))
        }
    };
    let vm = |dbl: bool| {
        if dbl {
            dreg(bit(5), field(0, 4))
        } else {
            sreg(field(0, 4), bit(5))
        }
    };
    let rt = reg(field(12, 4) as u8);
    let rn_num = field(16, 4);
    let rn = reg(rn_num as u8);
    let sz = if dbl { "f64" } else { "f32" };
    let pc = if thumb {
        addr.wrapping_add(4)
    } else {
        addr.wrapping_add(8)
    };

    if top == 0xd || (top == 0xc && bit(21) == 1) || (top == 0xc && bit(23) == 1) {
        // Loads and stores: vldr/vstr, vldm/vstm, vpush/vpop.
        let p = bit(24);
        let u = bit(23);
        let w = bit(21);
        let l = bit(20);
        if p == 1 && w == 0 {
            let imm = (field(0, 8) * 4) as i64;
            let v = if u == 1 { imm } else { -imm };
            let mn = if l == 1 { "vldr" } else { "vstr" };
            let mut t = if v == 0 && u == 1 {
                format!("{mn}{c}\t{}, [{rn}]", vd(dbl))
            } else {
                format!("{mn}{c}\t{}, [{rn}, #{v}]", vd(dbl))
            };
            if rn_num == 15 {
                let a = (pc & !3).wrapping_add(v as u64);
                let _ = write!(t, "\t@ {}", target(a, no_syms, resolve));
            } else if !(-16..=32).contains(&v) {
                let _ = write!(t, "\t@ 0x{:x}", v as u64 & 0xffff_ffff);
            }
            return Some(t);
        }
        // Multiple registers.
        let n = field(0, 8);
        let first = if dbl {
            bit(22) << 4 | field(12, 4)
        } else {
            field(12, 4) << 1 | bit(22)
        };
        let count = if dbl { n / 2 } else { n };
        if count == 0 {
            return None;
        }
        // (FLDMX/FSTMX: an odd count of doubles.)
        let list: Vec<String> = (0..count)
            .map(|k| {
                if dbl {
                    format!("d{}", first + k)
                } else {
                    format!("s{}", first + k)
                }
            })
            .collect();
        // (A range: `{d8-d9}`.)
        let regs = if list.len() > 1 {
            format!("{{{}-{}}}", list[0], list[list.len() - 1])
        } else {
            format!("{{{}}}", list.join(", "))
        };
        if rn_num == 13 && w == 1 && p == 1 && u == 0 && l == 0 {
            return Some(format!("vpush{c}\t{regs}"));
        }
        if rn_num == 13 && w == 1 && p == 0 && u == 1 && l == 1 {
            return Some(format!("vpop{c}\t{regs}"));
        }
        let mode = match (p, u) {
            (0, 1) => "ia",
            (1, 0) => "db",
            _ => return None,
        };
        let mn = if l == 1 { "vldm" } else { "vstm" };
        return Some(format!(
            "{mn}{mode}{c}\t{rn}{}, {regs}",
            if w == 1 { "!" } else { "" }
        ));
    }
    if top == 0xc {
        // vmov between two core registers and a double or two singles.
        if field(21, 3) == 0b010 && field(4, 1) == 1 && field(6, 2) == 0 {
            let rt2 = reg(field(16, 4) as u8);
            let to_core = bit(20) == 1;
            if dbl {
                let d = dreg(bit(5), field(0, 4));
                return Some(if to_core {
                    format!("vmov{c}\t{rt}, {rt2}, {d}")
                } else {
                    format!("vmov{c}\t{d}, {rt}, {rt2}")
                });
            }
            let m = field(0, 4) << 1 | bit(5);
            let (s1, s2) = (format!("s{m}"), format!("s{}", m + 1));
            return Some(if to_core {
                format!("vmov{c}\t{rt}, {rt2}, {s1}, {s2}")
            } else {
                format!("vmov{c}\t{s1}, {s2}, {rt}, {rt2}")
            });
        }
        return None;
    }
    // top == 0xe: data processing (bit 4 == 0) or register transfers.
    if bit(4) == 1 {
        let l = bit(20);
        let opc = field(21, 3);
        if !dbl && opc == 0 && field(5, 2) == 0 {
            // vmov between a core register and a single.
            let sn = sreg(field(16, 4), bit(7));
            return Some(if l == 1 {
                format!("vmov{c}\t{rt}, {sn}")
            } else {
                format!("vmov{c}\t{sn}, {rt}")
            });
        }
        if !dbl && opc == 7 {
            // vmrs / vmsr.
            let sysreg = match field(16, 4) {
                0 => "fpsid",
                1 => "fpscr",
                5 => "mvfr2",
                6 => "mvfr1",
                7 => "mvfr0",
                8 => "fpexc",
                9 => "fpinst",
                10 => "fpinst2",
                _ => return None,
            };
            if l == 1 {
                let r = if field(12, 4) == 15 { "APSR_nzcv" } else { rt };
                return Some(format!("vmrs{c}\t{r}, {sysreg}"));
            }
            return Some(format!("vmsr{c}\t{sysreg}, {rt}"));
        }
        if dbl && field(22, 2) == 0 && field(5, 2) == 0 && field(6, 1) == 0 {
            // vmov.32 between a core register and half a double.
            let h = bit(21);
            let d = dreg(bit(7), field(16, 4));
            return Some(if l == 1 {
                format!("vmov{c}.32\t{rt}, {d}[{h}]")
            } else {
                format!("vmov{c}.32\t{d}[{h}], {rt}")
            });
        }
        return None;
    }
    let opc1 = field(20, 4) & 0b1011; // bits 23, 21, 20
    let opc3 = field(6, 2);
    let op = bit(6);
    let three = |mn: &str| {
        Some(format!(
            "{mn}{c}.{sz}\t{}, {}, {}",
            vd(dbl),
            vn(dbl),
            vm(dbl)
        ))
    };
    match opc1 {
        0b0000 => return three(if op == 0 { "vmla" } else { "vmls" }),
        0b0001 => return three(if op == 0 { "vnmls" } else { "vnmla" }),
        0b0010 => return three(if op == 0 { "vmul" } else { "vnmul" }),
        0b0011 => return three(if op == 0 { "vadd" } else { "vsub" }),
        0b1000 if op == 0 => return three("vdiv"),
        0b1001 => return three(if op == 0 { "vfnms" } else { "vfnma" }),
        0b1010 => return three(if op == 0 { "vfma" } else { "vfms" }),
        0b1011 => {}
        _ => return None,
    }
    if opc3 & 1 == 0 {
        // vmov immediate.
        let imm8 = field(16, 4) << 4 | field(0, 4);
        let bits32 = vfp_expand_imm32(imm8);
        return Some(format!(
            "vmov{c}.{sz}\t{}, #{imm8}\t@ 0x{bits32:08x} {}",
            vd(dbl),
            quarter_float_text(imm8, bits32),
        ));
    }
    let opc2 = field(16, 4);
    let t = match (opc2, opc3) {
        (0, 1) => format!("vmov{c}.{sz}\t{}, {}", vd(dbl), vm(dbl)),
        (0, 3) => format!("vabs{c}.{sz}\t{}, {}", vd(dbl), vm(dbl)),
        (1, 1) => format!("vneg{c}.{sz}\t{}, {}", vd(dbl), vm(dbl)),
        (1, 3) => format!("vsqrt{c}.{sz}\t{}, {}", vd(dbl), vm(dbl)),
        (4, _) => format!(
            "vcmp{}{c}.{sz}\t{}, {}",
            if opc3 == 3 { "e" } else { "" },
            vd(dbl),
            vm(dbl)
        ),
        (5, _) => format!(
            "vcmp{}{c}.{sz}\t{}, #0.0",
            if opc3 == 3 { "e" } else { "" },
            vd(dbl)
        ),
        (7, 3) => {
            // vcvt between double and single.
            if dbl {
                format!("vcvt{c}.f32.f64\t{}, {}", vd(false), vm(true))
            } else {
                format!("vcvt{c}.f64.f32\t{}, {}", vd(true), vm(false))
            }
        }
        (10 | 11 | 14 | 15, _) => {
            // vcvt between floating point and fixed point (in place).
            let size = if bit(7) == 1 { 32 } else { 16 };
            let ty = format!("{}{size}", if opc2 & 1 == 1 { "u" } else { "s" });
            let imm = field(0, 4) << 1 | bit(5);
            let fbits = size - imm as i64;
            if opc2 >= 14 {
                format!("vcvt{c}.{ty}.{sz}\t{}, {}, #{fbits}", vd(dbl), vd(dbl))
            } else {
                format!("vcvt{c}.{sz}.{ty}\t{}, {}, #{fbits}", vd(dbl), vd(dbl))
            }
        }
        (8, _) => {
            // vcvt to floating point from an integer.
            let ty = if opc3 & 2 != 0 { "s32" } else { "u32" };
            format!("vcvt{c}.{sz}.{ty}\t{}, {}", vd(dbl), vm(false))
        }
        (12 | 13, _) => {
            // vcvt to an integer (vcvtr: rounding as the FPSCR says).
            let ty = if opc2 == 13 { "s32" } else { "u32" };
            let r = if opc3 & 2 == 0 { "r" } else { "" };
            format!("vcvt{r}{c}.{ty}.{sz}\t{}, {}", vd(false), vm(dbl))
        }
        _ => return None,
    };
    Some(t)
}

/// ARM state's products of halves (`smulbb`, `smlabt`, `smulwb`), which
/// yaxpeax gives up on where the result goes where a factor was: `smulbb
/// r2, r2, r3`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HalfMultiply {
    pub d: u8,
    pub n: u8,
    pub m: u8,
    /// Added (`smla..`).
    pub a: Option<u8>,
    /// The top half of `n` (None: all 32 bits, `smulw.`), and of `m`.
    pub n_top: Option<bool>,
    pub m_top: bool,
}

pub fn half_multiply(w: u32) -> Option<HalfMultiply> {
    if w >> 28 == 15 || w & 0x0f90_0090 != 0x0100_0080 {
        return None;
    }
    let r = |lo: u32| (w >> lo & 15) as u8;
    let (x, y) = (w >> 5 & 1 == 1, w >> 6 & 1 == 1);
    let (a, n_top) = match w >> 21 & 3 {
        0 => (Some(r(12)), Some(x)),
        1 => ((!x).then(|| r(12)), None),
        3 => (None, Some(x)),
        _ => return None,
    };
    Some(HalfMultiply { d: r(16), n: r(0), m: r(8), a, n_top, m_top: y })
}

impl HalfMultiply {
    fn text(&self, cond: u32) -> String {
        let half = |t: bool| if t { "t" } else { "b" };
        let name = if self.a.is_some() { "smla" } else { "smul" };
        let kind = format!("{}{}", self.n_top.map_or("w", half), half(self.m_top));
        
        let mut t = format!("{name}{kind}{}\t{}, {}, {}", cond_name(cond_from(cond)), reg(self.d), reg(self.n), reg(self.m));
        if let Some(a) = self.a {
            t.push_str(&format!(", {}", reg(a)));
        }
        t
    }
}

/// The NEON instructions read here: a constant put in a vector register,
/// and one register or two together (`vorr`, a move where both are the
/// same).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Neon {
    /// Doubles from `d`, `n` of them, each `value`; as GNU writes it.
    Const { d: u8, n: u8, value: u64, kind: NeonConst },
    /// `d = a | b`, `n` doubles each.
    Or { d: u8, a: u8, b: u8, n: u8 },
}

/// How a constant is written: the element's bits, whether `vmvn` (the
/// value then the complement of the instruction's) or a float.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NeonConst {
    pub bits: u8,
    pub not: bool,
    pub float: bool,
    pub imm8: u8,
}

/// `word` as one of them (Thumb's encoding is ARM's but for its top byte).
pub fn neon(word: u32, thumb: bool) -> Option<Neon> {
    let w = match (thumb, word >> 24) {
        (false, 0xf2 | 0xf3) => word,
        (true, 0xef) => word & 0xff_ffff | 0xf200_0000,
        (true, 0xff) => word & 0xff_ffff | 0xf300_0000,
        _ => return None,
    };
    let bit = |n: u32| w >> n & 1;
    let reg = |hi: u32, lo: u32| (hi << 4 | w >> lo & 15) as u8;
    let n = 1 + bit(6) as u8;
    // (Q registers have even numbers.)
    let even = |r: u8| n == 1 || r.is_multiple_of(2);
    let d = reg(bit(22), 12);
    if w & 0xffb0_0f10 == 0xf220_0110 {
        let (a, b) = (reg(bit(7), 16), reg(bit(5), 0));
        return (even(d) && even(a) && even(b)).then_some(Neon::Or { d, a, b, n });
    }
    if w & 0xfeb8_0090 != 0xf280_0010 || !even(d) {
        return None;
    }
    let imm8 = bit(24) << 7 | (w >> 16 & 7) << 4 | w & 15;
    let (cmode, op) = (w >> 8 & 15, bit(5));
    let of32 = |v: u32| u64::from(v) << 32 | u64::from(v);
    let of16 = |v: u32| of32(v << 16 | v);
    let (bits, value) = match cmode {
        0 | 2 | 4 | 6 => (32, of32(imm8 << (8 * (cmode >> 1)))),
        8 | 10 => (16, of16(imm8 << (8 * (cmode >> 1 & 1)))),
        12 => (32, of32(imm8 << 8 | 0xff)),
        13 => (32, of32(imm8 << 16 | 0xffff)),
        14 if op == 0 => (8, of16(imm8 << 8 | imm8)),
        14 => (64, (0..8).filter(|k| imm8 >> k & 1 == 1).map(|k| 0xffu64 << (8 * k)).sum()),
        15 if op == 0 => (32, of32(vfp_expand_imm32(imm8))),
        _ => return None,
    };
    let not = op == 1 && cmode < 14;
    let kind = NeonConst { bits, not, float: cmode == 15, imm8: imm8 as u8 };
    Some(Neon::Const { d, n, value: if not { !value } else { value }, kind })
}

/// As GNU objdump writes it.
fn neon_text(i: &Neon) -> String {
    let v = |r: u8, n: u8| if n == 2 { format!("q{}", r / 2) } else { format!("d{r}") };
    match *i {
        Neon::Or { d, a, b, n } => format!("vorr\t{}, {}, {}", v(d, n), v(a, n), v(b, n)),
        Neon::Const { d, n, value, kind } => {
            let shown = if kind.not { !value } else { value };
            let low = shown as u32;
            let d = v(d, n);
            let name = if kind.not { "vmvn" } else { "vmov" };
            match kind.bits {
                _ if kind.float => {
                    format!("vmov.f32\t{d}, #{}\t@ 0x{low:08x} {}", kind.imm8, quarter_float_text(kind.imm8.into(), low))
                }
                64 => format!("vmov.i64\t{d}, #0x{shown:016x}"),
                32 => format!("{name}.i32\t{d}, #{low}\t@ 0x{low:08x}"),
                16 => format!("{name}.i16\t{d}, #{}\t@ 0x{0:04x}", low & 0xffff),
                _ => format!("vmov.i8\t{d}, #{}\t@ 0x{0:02x}", low & 0xff),
            }
        }
    }
}

/// VFPExpandImm for 32 bits.
fn vfp_expand_imm32(imm8: u32) -> u32 {
    let a = imm8 >> 7 & 1;
    let b = imm8 >> 6 & 1;
    let cdefgh = imm8 & 0x3f;
    let exp = ((b ^ 1) << 7) | (if b == 1 { 0b11111 } else { 0 } << 2) | (cdefgh >> 4);
    (a << 31) | (exp << 23) | ((cdefgh & 0xf) << 19)
}

/// A `vmov` immediate's value as GNU writes it after its bits: a sign
/// (or a space), then one, three or seven decimals, as few as show it
/// exactly (` 1.0`, `-0.125`, ` 0.0390625`).
fn quarter_float_text(imm8: u32, bits32: u32) -> String {
    let exp = bits32 >> 23 & 0xff;
    // (Ten million times the value, at most 31.0: within 32 bits.)
    let dec = (78125u64 << (exp as i64 - 124).clamp(0, 40)) * (16 + (imm8 & 15)) as u64;
    let sign = if imm8 & 0x80 != 0 { '-' } else { ' ' };
    let int = dec / 10_000_000;
    let frac = dec % 10_000_000;
    if dec.is_multiple_of(1_000_000) {
        format!("{sign}{int}.{}", frac / 1_000_000)
    } else if dec.is_multiple_of(10_000) {
        format!("{sign}{int}.{:03}", frac / 10_000)
    } else {
        format!("{sign}{int}.{frac:07}")
    }
}

/// ARM state's media instructions yaxpeax doesn't decode (bit-field
/// extracts and inserts, extends, reversals, divides, `udf`), and the
/// hint `nop {0}`.
fn arm_media(word: u32) -> Option<String> {
    let cond = word >> 28;
    if cond == 15 {
        return None;
    }
    let c = cond_name(cond_from(cond));
    if word & 0x0fff_ff00 == 0x0320_f000 {
        return Some(match word & 0xff {
            0 => format!("nop{c}\t{{0}}"),
            1 => format!("yield{c}"),
            2 => format!("wfe{c}"),
            3 => format!("wfi{c}"),
            4 => format!("sev{c}"),
            n => format!("nop{c}\t{{{n}}}"),
        });
    }
    if word >> 25 & 7 != 0b011 || word >> 4 & 1 != 1 {
        return None;
    }
    let op1 = word >> 20 & 0x1f;
    let op2 = word >> 5 & 7;
    let r = |lo: u32| reg((word >> lo & 15) as u8);
    let rd = r(12);
    let rn_num = word >> 16 & 15;
    let rm = r(0);
    let rot = match word >> 10 & 3 {
        0 => String::new(),
        k => format!(", ror #{}", k * 8),
    };
    let ext = |name: &str, acc: &str| {
        if rn_num == 15 {
            Some(format!("{name}{c}\t{rd}, {rm}{rot}"))
        } else {
            Some(format!("{acc}{c}\t{rd}, {}, {rm}{rot}", r(16)))
        }
    };
    if op1 == 0b01000 && op2 & 1 == 0 {
        let (tb, k) = (word >> 6 & 1 == 1, word >> 7 & 31);
        let shift = match (tb, k) {
            (false, 0) => String::new(),
            (false, k) => format!(", lsl #{k}"),
            (true, k) => format!(", asr #{}", if k == 0 { 32 } else { k }),
        };
        return Some(format!("pkh{}{c}\t{rd}, {}, {rm}{shift}", if tb { "tb" } else { "bt" }, r(16)));
    }
    match (op1, op2) {
        (0b01000, 0b011) => return ext("sxtb16", "sxtab16"),
        (0b01010, 0b011) => return ext("sxtb", "sxtab"),
        (0b01011, 0b011) => return ext("sxth", "sxtah"),
        (0b01100, 0b011) => return ext("uxtb16", "uxtab16"),
        (0b01110, 0b011) => return ext("uxtb", "uxtab"),
        (0b01111, 0b011) => return ext("uxth", "uxtah"),
        (0b01011, 0b001) => return Some(format!("rev{c}\t{rd}, {rm}")),
        (0b01011, 0b101) => return Some(format!("rev16{c}\t{rd}, {rm}")),
        (0b01111, 0b001) => return Some(format!("rbit{c}\t{rd}, {rm}")),
        (0b01111, 0b101) => return Some(format!("revsh{c}\t{rd}, {rm}")),
        (0b10001, 0b000) if word >> 12 & 15 == 15 => {
            return Some(format!("sdiv{c}\t{}, {}, {}", r(16), r(0), r(8)));
        }
        (0b10011, 0b000) if word >> 12 & 15 == 15 => {
            return Some(format!("udiv{c}\t{}, {}, {}", r(16), r(0), r(8)));
        }
        _ => {}
    }
    let lsb = word >> 7 & 31;
    let hi = word >> 16 & 31;
    match op1 {
        0b11010 | 0b11011 if op2 & 3 == 0b10 => {
            Some(format!("sbfx{c}\t{rd}, {rm}, #{lsb}, #{}", hi + 1))
        }
        0b11110 | 0b11111 if op2 & 3 == 0b10 => {
            Some(format!("ubfx{c}\t{rd}, {rm}, #{lsb}, #{}", hi + 1))
        }
        0b11100 | 0b11101 if op2 & 3 == 0b00 => {
            let width = (hi + 1).checked_sub(lsb)?;
            if word & 15 == 15 {
                Some(format!("bfc{c}\t{rd}, #{lsb}, #{width}"))
            } else {
                Some(format!("bfi{c}\t{rd}, {rm}, #{lsb}, #{width}"))
            }
        }
        0b11111 if op2 == 0b111 => {
            Some(format!("udf\t#{}", (word >> 8 & 0xfff) << 4 | (word & 15)))
        }
        _ => None,
    }
}

/// GNU's `@ 0x24` after an immediate: above 32 or below -16.
fn value_comment(v: i64) -> String {
    if !(-16..=32).contains(&v) {
        format!("\t@ 0x{:x}", v as u64 & 0xffff_ffff)
    } else {
        String::new()
    }
}

fn sign_extend(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v as i64) << shift) >> shift
}

/// A 16-bit Thumb instruction, as GNU prints it (`in_it`: the condition
/// an `it` block gives it).
fn thumb16(
    h: u32,
    addr: u64,
    in_it: Option<ConditionCode>,
    no_syms: bool,
    resolve: &Resolver,
) -> Option<String> {
    let c = in_it.map(cond_name).unwrap_or("");
    // `s` outside an `it` block, the condition inside it.
    let cs = if in_it.is_some() {
        c.to_string()
    } else {
        "s".to_string()
    };
    let r = |lo: u32| reg((h >> lo & 7) as u8);
    let (r0, r3, r6, r8) = (r(0), r(3), r(6), r(8));
    let imm5 = h >> 6 & 31;
    let imm8 = h & 0xff;
    let pc = addr.wrapping_add(4);
    let t = match h >> 11 {
        0b00000 if imm5 == 0 => format!("mov{cs}\t{r0}, {r3}"),
        0b00000 => format!("lsl{cs}\t{r0}, {r3}, #{imm5}"),
        0b00001 => format!(
            "lsr{cs}\t{r0}, {r3}, #{}",
            if imm5 == 0 { 32 } else { imm5 }
        ),
        0b00010 => format!(
            "asr{cs}\t{r0}, {r3}, #{}",
            if imm5 == 0 { 32 } else { imm5 }
        ),
        0b00011 => {
            let op = if h >> 9 & 1 == 1 { "sub" } else { "add" };
            if h >> 10 & 1 == 1 {
                format!("{op}{cs}\t{r0}, {r3}, #{}", h >> 6 & 7)
            } else {
                format!("{op}{cs}\t{r0}, {r3}, {r6}")
            }
        }
        0b00100 => format!("mov{cs}\t{r8}, #{imm8}{}", value_comment(imm8 as i64)),
        0b00101 => format!("cmp{c}\t{r8}, #{imm8}{}", value_comment(imm8 as i64)),
        0b00110 => format!("add{cs}\t{r8}, #{imm8}{}", value_comment(imm8 as i64)),
        0b00111 => format!("sub{cs}\t{r8}, #{imm8}{}", value_comment(imm8 as i64)),
        0b01000 if h >> 10 & 1 == 0 => {
            let names = [
                "and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror", "tst", "neg", "cmp", "cmn",
                "orr", "mul", "bic", "mvn",
            ];
            let op = (h >> 6 & 15) as usize;
            let flags_only = matches!(op, 8 | 10 | 11);
            format!(
                "{}{}\t{r0}, {r3}",
                names[op],
                if flags_only { c } else { &cs }
            )
        }
        0b01000 => {
            // Special data processing, bx/blx.
            let rd = reg(((h >> 7 & 1) << 3 | (h & 7)) as u8);
            let rm = reg((h >> 3 & 15) as u8);
            match h >> 8 & 3 {
                0 => format!("add{c}\t{rd}, {rm}"),
                1 => format!("cmp{c}\t{rd}, {rm}"),
                2 if h == 0x46c0 => format!("nop{c}\t\t\t@ (mov r8, r8)"),
                2 => format!("mov{c}\t{rd}, {rm}"),
                _ if h >> 7 & 1 == 1 => format!("blx{c}\t{rm}"),
                _ => format!("bx{c}\t{rm}"),
            }
        }
        0b01001 => {
            let v = (imm8 * 4) as u64;
            format!(
                "ldr{c}\t{r8}, [pc, #{v}]\t@ ({})",
                target((pc & !3).wrapping_add(v), no_syms, resolve)
            )
        }
        0b01010 | 0b01011 => {
            let names = [
                "str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh",
            ];
            format!("{}{c}\t{r0}, [{r3}, {r6}]", names[(h >> 9 & 7) as usize])
        }
        0b01100 => format!(
            "str{c}\t{r0}, [{r3}, #{}]{}",
            imm5 * 4,
            value_comment((imm5 * 4) as i64)
        ),
        0b01101 => format!(
            "ldr{c}\t{r0}, [{r3}, #{}]{}",
            imm5 * 4,
            value_comment((imm5 * 4) as i64)
        ),
        0b01110 => format!(
            "strb{c}\t{r0}, [{r3}, #{imm5}]{}",
            value_comment(imm5 as i64)
        ),
        0b01111 => format!(
            "ldrb{c}\t{r0}, [{r3}, #{imm5}]{}",
            value_comment(imm5 as i64)
        ),
        0b10000 => format!(
            "strh{c}\t{r0}, [{r3}, #{}]{}",
            imm5 * 2,
            value_comment((imm5 * 2) as i64)
        ),
        0b10001 => format!(
            "ldrh{c}\t{r0}, [{r3}, #{}]{}",
            imm5 * 2,
            value_comment((imm5 * 2) as i64)
        ),
        0b10010 => format!(
            "str{c}\t{r8}, [sp, #{}]{}",
            imm8 * 4,
            value_comment((imm8 * 4) as i64)
        ),
        0b10011 => format!(
            "ldr{c}\t{r8}, [sp, #{}]{}",
            imm8 * 4,
            value_comment((imm8 * 4) as i64)
        ),
        0b10100 => {
            let v = (imm8 * 4) as u64;
            format!(
                "add{c}\t{r8}, pc, #{v}\t@ (adr {r8}, {})",
                target((pc & !3).wrapping_add(v), no_syms, resolve)
            )
        }
        0b10101 => format!(
            "add{c}\t{r8}, sp, #{}{}",
            imm8 * 4,
            value_comment((imm8 * 4) as i64)
        ),
        0b10110 | 0b10111 => return misc16(h, addr, c, no_syms, resolve),
        0b11000 => format!("stmia{c}\t{r8}!, {}", reglist(imm8 as u16)),
        0b11001 => {
            let wb = if imm8 >> (h >> 8 & 7) & 1 == 1 {
                ""
            } else {
                "!"
            };
            format!("ldmia{c}\t{r8}{wb}, {}", reglist(imm8 as u16))
        }
        0b11010 | 0b11011 => {
            let cond = h >> 8 & 15;
            match cond {
                15 => format!("svc{c}\t{imm8}"),
                14 => format!("udf{c}\t#{imm8}{}", value_comment(imm8 as i64)),
                _ => {
                    let t = pc.wrapping_add((sign_extend(imm8, 8) * 2) as u64);
                    format!(
                        "b{}.n\t{}",
                        cond_name(cond_from(cond)),
                        target(t, no_syms, resolve)
                    )
                }
            }
        }
        0b11100 => {
            let t = pc.wrapping_add((sign_extend(h & 0x7ff, 11) * 2) as u64);
            format!("b{c}.n\t{}", target(t, no_syms, resolve))
        }
        _ => return None,
    };
    Some(t)
}

/// 16-bit Thumb's miscellaneous instructions (1011 xxxx xxxx xxxx).
fn misc16(h: u32, addr: u64, c: &str, no_syms: bool, resolve: &Resolver) -> Option<String> {
    let r = |lo: u32| reg((h >> lo & 7) as u8);
    let (r0, r3) = (r(0), r(3));
    Some(match h >> 8 & 15 {
        0b0000 => {
            let v = (h & 0x7f) * 4;
            let op = if h >> 7 & 1 == 1 { "sub" } else { "add" };
            format!("{op}{c}\tsp, #{v}{}", value_comment(v as i64))
        }
        0b0001 | 0b0011 | 0b1001 | 0b1011 => {
            let op = if h >> 11 & 1 == 1 { "cbnz" } else { "cbz" };
            let off = (h >> 9 & 1) << 6 | (h >> 3 & 31) << 1;
            let t = addr.wrapping_add(4).wrapping_add(off as u64);
            format!("{op}\t{r0}, {}", target(t, no_syms, resolve))
        }
        0b0010 => {
            let names = ["sxth", "sxtb", "uxth", "uxtb"];
            format!("{}{c}\t{r0}, {r3}", names[(h >> 6 & 3) as usize])
        }
        0b0100 | 0b0101 => {
            let mut l = h & 0xff;
            if h >> 8 & 1 == 1 {
                l |= 1 << 14;
            }
            format!("push{c}\t{}", reglist(l as u16))
        }
        0b1100 | 0b1101 => {
            let mut l = h & 0xff;
            if h >> 8 & 1 == 1 {
                l |= 1 << 15;
            }
            format!("pop{c}\t{}", reglist(l as u16))
        }
        0b0110 if h & 0xffe8 == 0xb660 => {
            let f = format!(
                "{}{}{}",
                if h & 4 != 0 { "a" } else { "" },
                if h & 2 != 0 { "i" } else { "" },
                if h & 1 != 0 { "f" } else { "" }
            );
            format!("cps{}\t{f}", if h & 0x10 != 0 { "id" } else { "ie" })
        }
        0b0110 if h & 0xfff7 == 0xb650 => {
            format!("setend\t{}", if h & 8 != 0 { "be" } else { "le" })
        }
        0b1010 => match h >> 6 & 3 {
            0 => format!("rev{c}\t{r0}, {r3}"),
            1 => format!("rev16{c}\t{r0}, {r3}"),
            2 => format!("hlt\t0x{:04x}", h & 0x3f),
            _ => format!("revsh{c}\t{r0}, {r3}"),
        },
        0b1110 => format!("bkpt\t0x{:04x}", h & 0xff),
        0b1111 => {
            if h & 15 != 0 {
                // `it`: its own text from the mask.
                let firstcond = h >> 4 & 15;
                let conds = it_conditions(firstcond, h & 15);
                let base = conds.first().copied().unwrap_or(ConditionCode::AL);
                let mut n = String::from("it");
                for k in conds.iter().skip(1) {
                    n.push(if *k == base { 't' } else { 'e' });
                }
                format!("{n}\t{}", cond_name(base))
            } else {
                match h >> 4 & 15 {
                    0 => format!("nop{c}"),
                    1 => format!("yield{c}"),
                    2 => format!("wfe{c}"),
                    3 => format!("wfi{c}"),
                    4 => format!("sev{c}"),
                    5 => format!("sevl{c}"),
                    n => format!("nop{c}\t{{{n}}}"),
                }
            }
        }
        _ => return None,
    })
}

/// ThumbExpandImm.
fn thumb_expand_imm(imm12: u32) -> u32 {
    if imm12 >> 10 == 0 {
        let b = imm12 & 0xff;
        match imm12 >> 8 & 3 {
            0 => b,
            1 => b << 16 | b,
            2 => b << 24 | b << 8,
            _ => b << 24 | b << 16 | b << 8 | b,
        }
    } else {
        let unrot = 0x80 | (imm12 & 0x7f);
        unrot.rotate_right(imm12 >> 7)
    }
}

/// A 32-bit Thumb instruction GNU prints differently from yaxpeax:
/// data processing (modified immediate, shifted register, plain
/// immediates), register shifts, branches.
fn thumb32(
    w: u32,
    addr: u64,
    in_it: Option<ConditionCode>,
    no_syms: bool,
    resolve: &Resolver,
) -> Option<String> {
    let c = in_it.map(cond_name).unwrap_or("");
    let h1 = w >> 16;
    let h2 = w & 0xffff;
    let rd_n = h2 >> 8 & 15;
    let rn_n = h1 & 15;
    let rd = reg(rd_n as u8);
    let rn = reg(rn_n as u8);
    let sflag = h1 >> 4 & 1 == 1;
    let s = if sflag { "s" } else { "" };
    let dp = |op: u32, op2: String, value: Option<u32>| -> Option<String> {
        let com = match value {
            Some(v) if v > 32 => format!("\t@ 0x{v:x}"),
            _ => String::new(),
        };
        let (name, w_suffix) = match op {
            0 => ("and", true),
            1 => ("bic", true),
            2 => ("orr", true),
            3 => ("orn", false),
            4 => ("eor", true),
            8 => ("add", true),
            10 => ("adc", true),
            11 => ("sbc", true),
            13 => ("sub", true),
            14 => ("rsb", false),
            _ => return None,
        };
        let ws = if w_suffix { ".w" } else { "" };
        // Compares (rd pc, flags set), moves (rn pc).
        if rd_n == 15 && sflag {
            let cmp = match op {
                0 => Some(("tst", ".w")),
                4 => Some(("teq", "")),
                8 => Some(("cmn", ".w")),
                13 => Some(("cmp", ".w")),
                _ => None,
            };
            if let Some((n, ws)) = cmp {
                return Some(format!("{n}{c}{ws}\t{rn}, {op2}{com}"));
            }
        }
        if rn_n == 15 && matches!(op, 2 | 3) {
            let n = if op == 2 { "mov" } else { "mvn" };
            return Some(format!("{n}{s}{c}.w\t{rd}, {op2}{com}"));
        }
        Some(format!("{name}{s}{c}{ws}\t{rd}, {rn}, {op2}{com}"))
    };
    // Data processing, modified immediate.
    if h1 & 0xfa00 == 0xf000 && h2 & 0x8000 == 0 {
        let imm12 = (h1 >> 10 & 1) << 11 | (h2 >> 12 & 7) << 8 | (h2 & 0xff);
        let v = thumb_expand_imm(imm12);
        return dp(h1 >> 5 & 15, format!("#{v}"), Some(v));
    }
    // Data processing, shifted register.
    if h1 & 0xfe00 == 0xea00 {
        let rm = reg((h2 & 15) as u8);
        let imm = (h2 >> 12 & 7) << 2 | (h2 >> 6 & 3);
        let op2 = match h2 >> 4 & 3 {
            0 if imm == 0 => rm.to_string(),
            0 => format!("{rm}, lsl #{imm}"),
            1 => format!("{rm}, lsr #{}", if imm == 0 { 32 } else { imm }),
            2 => format!("{rm}, asr #{}", if imm == 0 { 32 } else { imm }),
            _ if imm == 0 => format!("{rm}, rrx"),
            _ => format!("{rm}, ror #{imm}"),
        };
        let op = h1 >> 5 & 15;
        if op == 6 {
            return None; // pkhbt/pkhtb
        }
        return dp(op, op2, None);
    }
    // Bit fields.
    if h1 & 0xfb10 == 0xf300 && h2 & 0x8020 == 0 {
        let lsb = (h2 >> 12 & 7) << 2 | (h2 >> 6 & 3);
        let hi = h2 & 31;
        match h1 >> 5 & 7 {
            0b010 => return Some(format!("sbfx{c}\t{rd}, {rn}, #{lsb}, #{}", hi + 1)),
            0b110 => return Some(format!("ubfx{c}\t{rd}, {rn}, #{lsb}, #{}", hi + 1)),
            0b011 => {
                let width = (hi + 1).checked_sub(lsb)?;
                return Some(if rn_n == 15 {
                    format!("bfc{c}\t{rd}, #{lsb}, #{width}")
                } else {
                    format!("bfi{c}\t{rd}, {rn}, #{lsb}, #{width}")
                });
            }
            _ => {}
        }
    }
    // Plain binary immediates.
    if h1 & 0xfa00 == 0xf200 && h2 & 0x8000 == 0 {
        let imm12 = (h1 >> 10 & 1) << 11 | (h2 >> 12 & 7) << 8 | (h2 & 0xff);
        match h1 >> 4 & 0x1f {
            0b00000 => {
                return Some(format!(
                    "addw{c}\t{rd}, {rn}, #{imm12}{}",
                    value_comment(imm12 as i64)
                ));
            }
            0b01010 => {
                return Some(format!(
                    "subw{c}\t{rd}, {rn}, #{imm12}{}",
                    value_comment(imm12 as i64)
                ));
            }
            0b00100 | 0b01100 => {
                let imm16 = (h1 & 15) << 12 | imm12;
                let n = if h1 >> 4 & 0x1f == 0b00100 {
                    "movw"
                } else {
                    "movt"
                };
                return Some(format!(
                    "{n}{c}\t{rd}, #{imm16}{}",
                    value_comment(imm16 as i64)
                ));
            }
            _ => return None,
        }
    }
    // Shifts by a register.
    if h1 & 0xff80 == 0xfa00 && h2 & 0xf0f0 == 0xf000 {
        let n = ["lsl", "lsr", "asr", "ror"][(h1 >> 5 & 3) as usize];
        let rm = reg((h2 & 15) as u8);
        return Some(format!("{n}{s}{c}.w\t{rd}, {rn}, {rm}"));
    }
    // Branches.
    if h1 >> 11 == 0b11110 && h2 & 0x8000 != 0 {
        let sb = h1 >> 10 & 1;
        let j1 = h2 >> 13 & 1;
        let j2 = h2 >> 11 & 1;
        let pc = addr.wrapping_add(4);
        match h2 >> 12 & 5 {
            0b000 => {
                // b<cond>.w (T3).
                let cond = h1 >> 6 & 15;
                if cond >= 14 {
                    return None;
                }
                let off = sb << 20 | j2 << 19 | j1 << 18 | (h1 & 0x3f) << 12 | (h2 & 0x7ff) << 1;
                let t = pc.wrapping_add(sign_extend(off, 21) as u64);
                return Some(format!(
                    "b{}.w\t{}",
                    cond_name(cond_from(cond)),
                    target(t, no_syms, resolve)
                ));
            }
            k => {
                let i1 = !(j1 ^ sb) & 1;
                let i2 = !(j2 ^ sb) & 1;
                let off = sb << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1;
                let t = pc.wrapping_add(sign_extend(off, 25) as u64);
                return Some(match k {
                    0b001 => format!("b{c}.w\t{}", target(t, no_syms, resolve)),
                    0b101 => format!("bl{c}\t{}", target(t, no_syms, resolve)),
                    _ => format!("blx{c}\t{}", target(t & !3, no_syms, resolve)),
                });
            }
        }
    }
    None
}

/// Whether GNU writes `.w` after a 32-bit Thumb instruction yaxpeax
/// decoded: those a 16-bit encoding has a form of.
fn t32_wide_suffix(i: &Instruction) -> bool {
    matches!(
        i.opcode,
        Opcode::LDR
            | Opcode::STR
            | Opcode::LDRB
            | Opcode::STRB
            | Opcode::LDRH
            | Opcode::STRH
            | Opcode::LDRSB
            | Opcode::LDRSH
            | Opcode::B
            | Opcode::MUL
            | Opcode::SXTH
            | Opcode::UXTH
            | Opcode::SXTB
            | Opcode::UXTB
            | Opcode::REV
            | Opcode::REV16
            | Opcode::REVSH
            | Opcode::LSL
            | Opcode::LSR
            | Opcode::ASR
            | Opcode::ROR
            | Opcode::NOP
            | Opcode::YIELD
            | Opcode::WFE
            | Opcode::WFI
            | Opcode::SEV
            | Opcode::UDF
            | Opcode::POP
            | Opcode::LDM(true, false, _, _)
            | Opcode::STM(true, false, _, _)
            | Opcode::MOV
            | Opcode::MVN
            | Opcode::ADD
            | Opcode::SUB
            | Opcode::AND
            | Opcode::ORR
            | Opcode::EOR
            | Opcode::BIC
            | Opcode::ADC
            | Opcode::SBC
            | Opcode::CMP
            | Opcode::CMN
            | Opcode::TST
    )
}

/// The ARM rotated immediate of a data-processing instruction (bit 25
/// set) as GNU prints it: its value, or `#imm8, rotation` when a smaller
/// rotation would encode the same value (`add ip, pc, #0, 12`).
fn arm_dp_imm(word: u32) -> (String, i64) {
    let rotate = (word >> 7) & 0x1e;
    let imm8 = word & 0xff;
    let a = imm8.rotate_right(rotate);
    let canonical = (0..32)
        .step_by(2)
        .find(|&i| a.rotate_left(i) <= 0xff)
        .unwrap_or(0);
    if canonical != rotate {
        (format!("#{imm8}, {rotate}"), a as i64)
    } else {
        (format!("#{}", a as i32), a as i32 as i64)
    }
}

/// `<name@plt>` for each entry of an ARM `.plt`: `add ip, pc, #...; add
/// ip, ip, #...; ldr pc, [ip, #...]!`, the GOT slot it jumps through
/// named by the dynamic relocations (a Thumb caller's `bx pc; b.n`
/// before an entry belongs to it).
pub fn plt_symbols(obj: &Obj, got: &HashMap<u64, String>) -> Vec<DSym> {
    let mut out = Vec::new();
    let Some(sec) = obj.sections.iter().find(|s| s.name == ".plt") else {
        return out;
    };
    let data = &sec.data[..];
    let word = |o: usize| -> Option<u32> {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut off = 20usize;
    while off + 12 <= data.len() {
        let (Some(w0), Some(w1), Some(w2)) = (word(off), word(off + 4), word(off + 8)) else {
            break;
        };
        let pc = sec.vma + off as u64;
        if w0 & 0xffff_f000 == 0xe28f_c000
            && w1 & 0xffff_f000 == 0xe28c_c000
            && w2 & 0xffff_f000 == 0xe5bc_f000
        {
            let ip = (pc + 8)
                .wrapping_add((w0 & 0xff).rotate_right((w0 >> 7) & 0x1e) as u64)
                .wrapping_add((w1 & 0xff).rotate_right((w1 >> 7) & 0x1e) as u64);
            let slot = ip.wrapping_add((w2 & 0xfff) as u64) & 0xffff_ffff;
            // (A Thumb caller's stub just before, `bx pc; b.n` back to
            // it (or `nop`): the entry starts there.)
            let stub = off >= 4 && matches!(word(off - 4), Some(0xe7fd_4778 | 0x46c0_4778));
            let start = if stub { pc - 4 } else { pc };
            if let Some(name) = got.get(&slot) {
                out.push(plt_sym(start, name, sec.index));
            }
            off += 12;
        } else {
            off += 4;
        }
    }
    out
}

/// The architecture an ARM file's build attributes (`.ARM.attributes`,
/// Tag_CPU_arch) name, as BFD prints it (`armv7`).
pub fn attributes_arch(d: &[u8], le: bool) -> Option<&'static str> {
    fn uleb(d: &[u8], p: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = *d.get(*p)?;
            *p += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    fn ntbs<'a>(d: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
        let n = d.get(*p..)?.iter().position(|&b| b == 0)?;
        let s = &d[*p..*p + n];
        *p += n + 1;
        Some(s)
    }
    let u32_at = |p: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(p..p + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    if d.first() != Some(&b'A') {
        return None;
    }
    let mut p = 1;
    let mut arch = None;
    let mut cpu_name: Option<&[u8]> = None;
    while p + 4 <= d.len() {
        let len = u32_at(p)? as usize;
        let end = p.checked_add(len)?.min(d.len());
        let mut q = p + 4;
        let vendor = ntbs(d, &mut q)?;
        if vendor == b"aeabi" {
            while q < end {
                let tag = uleb(d, &mut q)?;
                let size = u32_at(q)? as usize;
                let sub_end = q.checked_add(size)?.saturating_sub(1).min(end);
                let start = q - 1;
                q += 4;
                if tag != 1 {
                    // (Attributes of sections or symbols: past them.)
                    q = start + size;
                    continue;
                }
                let _ = sub_end;
                while q < start + size {
                    let t = uleb(d, &mut q)?;
                    match t {
                        4 | 5 | 67 => {
                            let s = ntbs(d, &mut q)?;
                            if t == 5 {
                                cpu_name = Some(s);
                            }
                        }
                        32 => {
                            uleb(d, &mut q)?;
                            ntbs(d, &mut q)?;
                        }
                        t if t >= 32 && t % 2 == 1 => {
                            ntbs(d, &mut q)?;
                        }
                        6 => arch = Some(uleb(d, &mut q)?),
                        _ => {
                            uleb(d, &mut q)?;
                        }
                    }
                }
            }
        }
        if len == 0 {
            break;
        }
        p += len;
    }
    Some(match arch? {
        0 => "armv3m",
        1 => "armv4",
        2 => "armv4t",
        3 => "armv5t",
        4 => match cpu_name {
            Some(b"IWMMXT2") => "iwmmxt2",
            Some(b"IWMMXT") => "iwmmxt",
            Some(b"XSCALE") => "xscale",
            _ => "armv5te",
        },
        5 => "armv5tej",
        6 => "armv6",
        7 => "armv6kz",
        8 => "armv6t2",
        9 => "armv6k",
        10 => "armv7",
        11 => "armv6-m",
        12 => "armv6s-m",
        13 => "armv7e-m",
        14 => "armv8-a",
        15 => "armv8-r",
        16 => "armv8-m.base",
        17 => "armv8-m.main",
        21 => "armv8.1-m.main",
        22 => "armv9-a",
        _ => return None,
    })
}

/// `-p`'s last line for ARM: the ELF header's flags as BFD reads them.
pub fn private_flags(flags: u32) -> String {
    let mut out = format!("private flags = 0x{flags:x}:");
    let version = flags >> 24;
    let mut rest = flags & 0x00ff_ffff;
    match version {
        4 | 5 => {
            let _ = write!(out, " [Version{version} EABI]");
            let known: &[(u32, &str)] = if version == 5 {
                &[
                    (0x400, " [hard-float ABI]"),
                    (0x200, " [soft-float ABI]"),
                    (0x80_0000, " [BE8]"),
                    (0x40_0000, " [LE8]"),
                ]
            } else {
                &[(0x80_0000, " [BE8]"), (0x40_0000, " [LE8]")]
            };
            for (bit, text) in known {
                if rest & bit != 0 {
                    out.push_str(text);
                    rest &= !bit;
                }
            }
        }
        _ => {
            out.push_str(" <EABI version unrecognised>");
            rest = 0;
        }
    }
    if rest != 0 {
        out.push_str(" <Unrecognised flag bits set>");
    }
    out
}
