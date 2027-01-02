//! References to strings: instructions that compute a string's address,
//! pointers to it in data sections, and relocations (object files).

use object::{
    Architecture, Endianness, Object, ObjectSection, ObjectSymbol, ObjectSymbolTable,
    RelocationKind, RelocationTarget, SectionIndex,
};

use crate::model::{Arch, Obj};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefKind {
    Code,
    Data,
    Reloc,
}

impl RefKind {
    pub fn name(self) -> &'static str {
        match self {
            RefKind::Code => "code",
            RefKind::Data => "data",
            RefKind::Reloc => "reloc",
        }
    }
}

/// A place that refers to `target`. For relocatable files, addresses are
/// section-relative, so the target's section is part of the key.
#[derive(Clone, Debug)]
pub struct Ref {
    pub target_section: Option<SectionIndex>,
    pub target: u64,
    pub from: u64,
    pub from_section: Option<SectionIndex>,
    pub kind: RefKind,
}

pub fn collect(obj: &Obj) -> Vec<Ref> {
    let mut refs = Vec::new();
    let Some(file) = obj.file.as_ref() else {
        return refs;
    };
    if obj.relocatable {
        relocation_refs(obj, file, &mut refs);
    } else {
        code_refs(obj, &mut refs);
        data_refs(obj, file, &mut refs);
        dynamic_reloc_refs(obj, file, &mut refs);
    }
    refs.sort_by_key(|a| (a.target, a.from, a.kind));
    refs.dedup_by(|a, b| a.target == b.target && a.from == b.from);
    refs
}

fn code_refs(obj: &Obj, refs: &mut Vec<Ref>) {
    // Loaded memory: an indexed operand's displacement (`table[i]`,
    // `[rdx*4 + 0x202650]`) inside it is the table's address, not a field
    // offset.
    let loaded: Vec<(u64, u64)> = obj
        .sections
        .iter()
        .filter(|s| s.alloc && s.size > 0)
        .map(|s| (s.vma, s.vma.saturating_add(s.size)))
        .collect();
    let indexed = !crate::switches::on("KIRE_INDEXED_REFS_OFF");
    let in_memory = |a: u64| a >= 0x1000 && loaded.iter().any(|&(s, e)| a >= s && a < e);
    for sec in obj
        .sections
        .iter()
        .filter(|s| s.code && s.contents && !s.data.is_empty())
    {
        let mut push = |from: u64, target: u64| {
            if target != 0 {
                refs.push(Ref {
                    target_section: None,
                    target,
                    from,
                    from_section: sec.index,
                    kind: RefKind::Code,
                });
            }
        };
        match obj.arch {
            Arch::X86 | Arch::X86_64 => {
                use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};
                let bitness = if obj.arch == Arch::X86_64 { 64 } else { 32 };
                let mut dec = Decoder::with_ip(bitness, &sec.data, sec.vma, DecoderOptions::NONE);
                let mut ins = Instruction::default();
                while dec.can_decode() {
                    dec.decode_out(&mut ins);
                    if ins.is_invalid() {
                        continue;
                    }
                    if ins.is_ip_rel_memory_operand() {
                        push(ins.ip(), ins.ip_rel_memory_address());
                    }
                    for i in 0..ins.op_count() {
                        match ins.op_kind(i) {
                            OpKind::Immediate32to64 => push(ins.ip(), ins.immediate32to64() as u64),
                            OpKind::Immediate64 => push(ins.ip(), ins.immediate64()),
                            OpKind::Immediate32 => push(ins.ip(), ins.immediate32() as u64),
                            OpKind::Memory
                                if ins.memory_base() == Register::None
                                    && ins.memory_index() == Register::None
                                    && !ins.is_ip_rel_memory_operand() =>
                            {
                                push(ins.ip(), ins.memory_displacement64())
                            }
                            OpKind::Memory
                                if indexed
                                    && !ins.is_ip_rel_memory_operand()
                                    && in_memory(ins.memory_displacement64()) =>
                            {
                                push(ins.ip(), ins.memory_displacement64())
                            }
                            _ => {}
                        }
                    }
                }
            }
            Arch::Aarch64 => {
                // Track ADRP page addresses per register and resolve the
                // ADD that completes them; ADR gives the address directly.
                let mut page: [Option<u64>; 32] = [None; 32];
                for (i, w) in sec.data.as_chunks::<4>().0.iter().enumerate() {
                    let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    let pc = sec.vma + 4 * i as u64;
                    let rd = (w & 0x1f) as usize;
                    let rn = ((w >> 5) & 0x1f) as usize;
                    if w & 0x1f00_0000 == 0x1000_0000 {
                        let immlo = ((w >> 29) & 3) as i64;
                        let immhi = ((w >> 5) & 0x7ffff) as i64;
                        let mut imm = (immhi << 2) | immlo;
                        if imm & (1 << 20) != 0 {
                            imm -= 1 << 21;
                        }
                        if w & 0x8000_0000 != 0 {
                            page[rd] = Some(((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64);
                        } else {
                            let t = (pc as i64).wrapping_add(imm) as u64;
                            push(pc, t);
                            page[rd] = None;
                        }
                    } else if w & 0xff80_0000 == 0x9100_0000 {
                        // ADD Xd, Xn, #imm{, lsl #12}
                        let imm = ((w >> 10) & 0xfff) as u64;
                        let imm = if w & (1 << 22) != 0 { imm << 12 } else { imm };
                        if let Some(p) = page[rn] {
                            push(pc, p + imm);
                        }
                        page[rd] = None;
                    } else if w & 0xffc0_0000 == 0xf940_0000 {
                        // LDR Xt, [Xn, #imm]: a pointer loaded from the page.
                        if let Some(p) = page[rn] {
                            push(pc, p + ((w >> 10) & 0xfff) as u64 * 8);
                        }
                        page[rd] = None;
                    }
                }
            }
            Arch::Mips if !crate::switches::on("KIRE_MIPS_CODE_REFS_OFF") => {
                mips_code_refs(obj, &sec.data, sec.vma, &in_memory, &mut push);
            }
            Arch::Arm if !crate::switches::on("KIRE_ARM_CODE_REFS_OFF") => {
                arm_code_refs(obj, sec, &in_memory, &mut push);
            }
            Arch::RiscV32 | Arch::RiscV64 => {
                // RISC-V PC-relative pairs: `auipc rd, hi` + `addi`/`load`/`store`
                let bits64 = obj.arch == Arch::RiscV64;
                let mut hi_reg: [Option<u64>; 32] = [None; 32];
                let data = &sec.data[..];
                let mut off = 0usize;
                while off + 2 <= data.len() {
                    let pc = sec.vma + off as u64;
                    let lo16 = u16::from_le_bytes([data[off], data[off + 1]]);
                    if lo16 & 3 != 3 {
                        // 16-bit compressed: invalidate destination register if written
                        off += 2;
                        continue;
                    }
                    if off + 4 > data.len() {
                        break;
                    }
                    let w = u32::from_le_bytes([
                        data[off],
                        data[off + 1],
                        data[off + 2],
                        data[off + 3],
                    ]);
                    let op = w & 0x7f;
                    let rd = ((w >> 7) & 0x1f) as usize;
                    let rs1 = ((w >> 15) & 0x1f) as usize;
                    let funct3 = (w >> 12) & 7;
                    if op == 0x17 && rd != 0 {
                        // auipc rd, hi20
                        let hi = ((w & 0xffff_f000) as i32) as i64;
                        let base = pc.wrapping_add(hi as u64);
                        hi_reg[rd] = Some(if bits64 { base } else { base & 0xffff_ffff });
                    } else if (op == 0x13 && funct3 == 0) || op == 0x03 {
                        // addi / load rd, simm(rs1)
                        if let Some(base) = hi_reg[rs1] {
                            let lo = ((w as i32) >> 20) as i64;
                            let target = base.wrapping_add(lo as u64);
                            push(pc, if bits64 { target } else { target & 0xffff_ffff });
                        }
                        if rd != 0 {
                            hi_reg[rd] = None;
                        }
                    } else if op == 0x23 {
                        // store rs2, simm(rs1)
                        if let Some(base) = hi_reg[rs1] {
                            let imm = (((w >> 25) << 5) | ((w >> 7) & 0x1f)) as i32;
                            let lo = ((imm << 20) >> 20) as i64;
                            let target = base.wrapping_add(lo as u64);
                            push(pc, if bits64 { target } else { target & 0xffff_ffff });
                        }
                    } else if op == 0x63 || op == 0x6f || op == 0x67 {
                        hi_reg = [None; 32];
                    } else if rd != 0 {
                        hi_reg[rd] = None;
                    }
                    off += 4;
                }
            }
            Arch::Arm | Arch::Mips | Arch::Other => {}
        }
    }
}

/// An address a 32-bit ARM function made (from the pc, a literal pool or
/// `movw`/`movt`) and what it used it for: gcc's section anchors give one
/// address for all of an object's tables (`.LANCHOR0`), each reached at an
/// offset from it (`ldrb r3, [r8, #1024]`: the base64 alphabet after the
/// CRC table).
struct ArmBase {
    from: u64,
    at: u64,
    /// Used as it is (or with an index alone): the address itself.
    plain: bool,
    /// The offsets it was read or written at (a later object's anchor:
    /// below it).
    offsets: Vec<i64>,
}

/// The registers holding an address made (its base, the offset known,
/// whether an index was added), and the bases.
struct ArmTrack {
    bases: Vec<ArmBase>,
    regs: [Option<(usize, i64, bool)>; 16],
}

impl ArmTrack {
    fn new() -> ArmTrack {
        ArmTrack { bases: Vec::new(), regs: [None; 16] }
    }
    fn made(&mut self, r: usize, from: u64, at: u64) {
        self.bases.push(ArmBase { from, at, plain: false, offsets: Vec::new() });
        self.regs[r] = Some((self.bases.len() - 1, 0, false));
    }
    /// `rd = rn + imm` (`Some`), or `rd = rn + index` (`None`).
    fn derive(&mut self, rd: usize, rn: usize, imm: Option<i64>) {
        self.regs[rd] = self.regs[rn].map(|(b, k, ix)| match imm {
            Some(i) => (b, k.wrapping_add(i), ix),
            None => (b, k, true),
        });
    }
    /// A load or store at `rn + off` (`None`: plus a register).
    fn access(&mut self, rn: usize, off: Option<i64>) {
        if let Some((b, k, _)) = self.regs[rn] {
            let base = &mut self.bases[b];
            match off {
                Some(o) => {
                    let total = k.wrapping_add(o);
                    if total == 0 {
                        base.plain = true;
                    } else if !base.offsets.contains(&total) {
                        base.offsets.push(total);
                    }
                }
                None if k == 0 => base.plain = true,
                None => {
                    if !base.offsets.contains(&k) {
                        base.offsets.push(k);
                    }
                }
            }
        }
    }
    fn clear(&mut self, r: usize) {
        self.regs[r] = None;
    }
    /// What the function refers to: each address, and where it read past
    /// it; the address alone where nothing was seen read through it (passed
    /// on, kept), or read at it.
    fn emit(&mut self, ok: &dyn Fn(u64) -> bool, push: &mut dyn FnMut(u64, u64)) {
        for b in self.bases.drain(..) {
            if (b.plain || b.offsets.is_empty()) && ok(b.at) {
                push(b.from, b.at);
            }
            for o in b.offsets {
                let t = (b.at as i64).wrapping_add(o) as u64 & 0xffff_ffff;
                if ok(t) {
                    push(b.from, t);
                }
            }
        }
        self.regs = [None; 16];
    }
}

/// A 32-bit Thumb modified immediate (`ThumbExpandImm`: i:imm3:imm8).
fn thumb_expand(h1: u32, h2: u32) -> u64 {
    let imm12 = ((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff);
    let b = imm12 & 0xff;
    let v = if imm12 >> 10 == 0 {
        match imm12 >> 8 & 3 {
            0 => b,
            1 => b << 16 | b,
            2 => b << 24 | b << 8,
            _ => b << 24 | b << 16 | b << 8 | b,
        }
    } else {
        (0x80 | (imm12 & 0x7f)).rotate_right(imm12 >> 7)
    };
    v as u64
}

/// An ARM data-processing instruction's immediate (8 bits rotated).
fn arm_rotated(w: u32) -> u64 {
    (w & 0xff).rotate_right((w >> 8 & 15) * 2) as u64
}

/// 32-bit ARM, once the functions are found (`Obj::arm_code`: which code
/// is Thumb): the addresses a function makes. A literal pool's word loaded
/// (`ldr rN, [pc, #k]`) and added to the pc (`add rN, pc`: position-
/// independent code), or taken as it is where it is an address (a program
/// not position-independent, or the word relocated by the loader); `adr`;
/// `movw` and `movt` (not position-independent: there they are numbers,
/// SQLite's line numbers); a GOT entry read at an offset from a pool
/// (`-fPIC`). Each followed through the registers it is copied and added
/// to, to the offsets it is read at (`ArmBase`). Pool words are not read
/// as instructions.
fn arm_code_refs(
    obj: &Obj,
    sec: &crate::model::Section,
    in_memory: &dyn Fn(u64) -> bool,
    push: &mut dyn FnMut(u64, u64),
) {
    let Some(file) = obj.file.as_ref() else { return };
    if file.endianness() == Endianness::Big {
        return;
    }
    let funcs: Vec<(u64, u64, bool)> = match obj.arm_code.lock() {
        Ok(c) => c
            .as_ref()
            .map(|v| v.iter().copied().filter(|f| f.0 >= sec.vma && f.1 <= sec.end()).collect())
            .unwrap_or_default(),
        Err(_) => return,
    };
    if funcs.is_empty() {
        return;
    }
    let exec = file.kind() == object::ObjectKind::Executable;
    // (An address made from the pc is one, however low: a small program
    // laid out from 0.)
    let loaded_secs: Vec<(u64, u64)> = obj
        .sections
        .iter()
        .filter(|s| s.alloc && s.size > 0)
        .map(|s| (s.vma, s.vma + s.size))
        .collect();
    let from_pc = |a: u64| loaded_secs.iter().any(|&(s, e)| a >= s && a < e);
    // (The words the loader relocates: addresses in a position-independent
    // program too.)
    let relocated: std::collections::HashSet<u64> = file
        .dynamic_relocations()
        .map(|r| r.map(|(a, _)| a).collect())
        .unwrap_or_default();
    // A GOT entry's word (what the loader puts there: the address, for a
    // symbol the program defines): `ldr rT, [rGOT, rOFF]`, the GOT's
    // address made from the pc and the offset loaded from a pool
    // (position-independent code's way to data, `-fPIC`).
    let got_word = |a: u64| -> Option<u64> {
        let s = obj.sections.iter().find(|s| s.name == ".got" && s.contains(a))?;
        let o = (a - s.vma) as usize;
        let b = s.data.get(o..o + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64).filter(|&v| v != 0)
    };
    let via_got = |tr: &mut ArmTrack,
                   before: &[Option<(usize, i64, bool)>; 16],
                   loaded: &[Option<(u64, u64)>; 16],
                   pc: u64,
                   rt: usize,
                   rn: usize,
                   rm: usize| {
        let Some((b, k, false)) = before[rn] else { return };
        let Some((_, off)) = loaded[rm] else { return };
        let a = (tr.bases[b].at as i64).wrapping_add(k).wrapping_add(off as i64) as u64 & 0xffff_ffff;
        if let Some(v) = got_word(a).filter(|&v| from_pc(v & !1)) {
            tr.made(rt, pc, v & !1);
        }
    };
    let data_ranges = crate::functions::arm_data_ranges(obj);
    let in_data = |a: u64| {
        let i = data_ranges.partition_point(|d| d.1 <= a);
        data_ranges.get(i).is_some_and(|d| d.0 <= a)
    };
    let word_at = |a: u64| -> Option<u64> {
        let o = a.checked_sub(sec.vma)? as usize;
        let b = sec.data.get(o..o + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
    };
    let half_at = |a: u64| -> Option<u32> {
        let o = a.checked_sub(sec.vma)? as usize;
        let b = sec.data.get(o..o + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as u32)
    };
    for (start, end, thumb) in funcs {
        let mut literals: std::collections::HashSet<u64> = Default::default();
        // What each register was loaded with from a pool (where, the word).
        let mut loaded: [Option<(u64, u64)>; 16] = [None; 16];
        let mut movw: [Option<u64>; 16] = [None; 16];
        let mut tr = ArmTrack::new();
        // A pool word loaded into rT: an address as it is, or later added
        // to the pc.
        let literal = |pc: u64,
                       a: u64,
                       rt: usize,
                       literals: &mut std::collections::HashSet<u64>,
                       loaded: &mut [Option<(u64, u64)>; 16],
                       tr: &mut ArmTrack| {
            literals.insert(a);
            let v = word_at(a);
            loaded[rt] = v.map(|v| (pc, v));
            tr.clear(rt);
            if let Some(v) = v
                && (exec || relocated.contains(&a))
                && in_memory(v & !1)
            {
                tr.made(rt, pc, v & !1);
            }
        };
        let mut pc = start;
        while pc < end {
            if in_data(pc) {
                pc += if thumb { 2 } else { 4 };
                continue;
            }
            if !thumb {
                if literals.contains(&pc) {
                    pc += 4;
                    continue;
                }
                let Some(w) = word_at(pc) else { break };
                let w = w as u32;
                let regs_before = tr.regs;
                let cond = w >> 28;
                let rd = (w >> 12 & 15) as usize;
                let rn = (w >> 16 & 15) as usize;
                let rm = (w & 15) as usize;
                pc += 4;
                if cond == 15 {
                    continue;
                }
                if w & 0x0f7f_0000 == 0x051f_0000 {
                    // ldr rT, [pc, #+-imm12]
                    let k = (w & 0xfff) as i64;
                    let a = (pc - 4) as i64 + 8 + if w >> 23 & 1 == 1 { k } else { -k };
                    literal(pc - 4, a as u64, rd, &mut literals, &mut loaded, &mut tr);
                    movw[rd] = None;
                    continue;
                }
                if w & 0x0fe0_0010 == 0x0080_0000 && (rn == 15 || rm == 15) && w & 0x0000_0ff0 == 0 {
                    // add rD, pc, rM / add rD, rM, pc
                    let other = if rn == 15 { rm } else { rn };
                    let made = loaded[other].filter(|(at, _)| pc - 4 - at <= 32).map(|(_, v)| (v + pc + 4) & 0xffff_ffff);
                    loaded[rd] = None;
                    movw[rd] = None;
                    tr.clear(rd);
                    if let Some(t) = made.filter(|&t| from_pc(t & !1)) {
                        tr.made(rd, pc - 4, t & !1);
                    }
                    continue;
                }
                if (w & 0x0fef_0000 == 0x028f_0000 || w & 0x0fef_0000 == 0x024f_0000) && rd != 15 {
                    // adr: add/sub rD, pc, #imm
                    let imm = arm_rotated(w);
                    let base = pc + 4;
                    let t = if w & 0x0040_0000 != 0 { base.wrapping_sub(imm) } else { base + imm } & 0xffff_ffff;
                    loaded[rd] = None;
                    movw[rd] = None;
                    tr.clear(rd);
                    if from_pc(t & !1) {
                        tr.made(rd, pc - 4, t & !1);
                    }
                    continue;
                }
                if w & 0x0ff0_0000 == 0x0300_0000 {
                    // movw
                    movw[rd] = Some(((w >> 4 & 0xf000) | (w & 0xfff)) as u64);
                    loaded[rd] = None;
                    tr.clear(rd);
                    continue;
                }
                if w & 0x0ff0_0000 == 0x0340_0000 {
                    // movt
                    let lo = movw[rd].take();
                    loaded[rd] = None;
                    tr.clear(rd);
                    if let Some(lo) = lo {
                        let t = ((((w >> 4 & 0xf000) | (w & 0xfff)) as u64) << 16) | lo;
                        if exec && in_memory(t & !1) {
                            tr.made(rd, pc - 4, t & !1);
                        }
                    }
                    continue;
                }
                // Through the registers: add and sub of an immediate, add
                // of a register, mov.
                if w & 0x0fe0_0000 == 0x0280_0000 || w & 0x0fe0_0000 == 0x0240_0000 {
                    let imm = arm_rotated(w) as i64;
                    let imm = if w & 0x0fe0_0000 == 0x0240_0000 { -imm } else { imm };
                    tr.derive(rd, rn, Some(imm));
                } else if w & 0x0fe0_0000 == 0x0080_0000 {
                    let from = if tr.regs[rn].is_some() { rn } else { rm };
                    tr.derive(rd, from, None);
                } else if w & 0x0fef_0ff0 == 0x01a0_0000 {
                    tr.derive(rd, rm, Some(0));
                } else if w & 0x0e00_0000 == 0x0400_0000 {
                    // ldr/str (byte) rT, [rN, #+-imm12]
                    if w >> 24 & 1 == 1 {
                        let k = (w & 0xfff) as i64;
                        tr.access(rn, Some(if w >> 23 & 1 == 1 { k } else { -k }));
                    }
                    if w >> 20 & 1 == 1 {
                        tr.clear(rd);
                    }
                } else if w & 0x0e00_0010 == 0x0600_0000 {
                    // ... [rN, rM]
                    tr.access(rn, None);
                    if w >> 20 & 1 == 1 {
                        tr.clear(rd);
                    }
                    // ldr rT, [rN, rM]: a GOT entry.
                    if w & 0x0f70_0ff0 == 0x0710_0000 && w >> 23 & 1 == 1 {
                        via_got(&mut tr, &regs_before, &loaded, pc - 4, rd, rn, rm);
                    }
                } else if w & 0x0e40_0090 == 0x0040_0090 {
                    // ldrh/strh/ldrd ... [rN, #+-imm8]
                    if w >> 24 & 1 == 1 {
                        let k = ((w >> 4 & 0xf0) | (w & 0xf)) as i64;
                        tr.access(rn, Some(if w >> 23 & 1 == 1 { k } else { -k }));
                    }
                    if w >> 20 & 1 == 1 {
                        tr.clear(rd);
                    }
                } else if w & 0x0f30_0e00 == 0x0d10_0a00 {
                    // vldr [rN, #+-imm8*4]
                    let k = ((w & 0xff) * 4) as i64;
                    tr.access(rn, Some(if w >> 23 & 1 == 1 { k } else { -k }));
                    continue;
                } else if w & 0x0e10_0000 == 0x0810_0000 {
                    // ldm: read at rN (increment after), its list written
                    if w & 0x0180_0000 == 0x0080_0000 {
                        tr.access(rn, Some(0));
                    }
                    for r in 0..16 {
                        if w >> r & 1 == 1 {
                            loaded[r] = None;
                            movw[r] = None;
                            tr.clear(r);
                        }
                    }
                    continue;
                } else if w & 0x0e00_0000 == 0x0800_0000 || w & 0x0f00_0000 == 0x0e00_0000 && w & 0x0010_0010 != 0x0010_0010 {
                    // stm; coprocessor work writing no core register
                    continue;
                } else {
                    tr.clear(rd);
                }
                loaded[rd] = None;
                movw[rd] = None;
                continue;
            }
            // Thumb.
            if literals.contains(&pc) {
                pc += 4;
                continue;
            }
            let Some(h1) = half_at(pc) else { break };
            let regs_before = tr.regs;
            let wide = matches!(h1 >> 11, 0b11101..=0b11111);
            let lit_base = (pc + 4) & !3;
            if !wide {
                let (r0, r3) = ((h1 & 7) as usize, (h1 >> 3 & 7) as usize);
                if h1 >> 11 == 0b01001 {
                    // ldr rT, [pc, #imm8*4]
                    let rt = (h1 >> 8 & 7) as usize;
                    literal(pc, lit_base + (h1 & 0xff) as u64 * 4, rt, &mut literals, &mut loaded, &mut tr);
                    movw[rt] = None;
                } else if h1 & 0xff78 == 0x4478 {
                    // add rDN, pc
                    let rd = ((h1 & 7) | (h1 >> 4 & 8)) as usize;
                    let made = loaded[rd].filter(|(at, _)| pc - at <= 16).map(|(_, v)| (v + pc + 4) & 0xffff_ffff);
                    loaded[rd] = None;
                    tr.clear(rd);
                    if let Some(t) = made.filter(|&t| from_pc(t & !1)) {
                        tr.made(rd, pc, t & !1);
                    }
                } else if h1 >> 11 == 0b10100 {
                    // adr rD, #imm8*4
                    let rd = (h1 >> 8 & 7) as usize;
                    let t = lit_base + (h1 & 0xff) as u64 * 4;
                    loaded[rd] = None;
                    tr.clear(rd);
                    if from_pc(t) {
                        tr.made(rd, pc, t);
                    }
                } else {
                    // Through the registers, and loads and stores.
                    match h1 >> 9 {
                        // adds rD, rN, rM
                        0b0001100 => {
                            let rm = (h1 >> 6 & 7) as usize;
                            let from = if tr.regs[r3].is_some() { r3 } else { rm };
                            tr.derive(r0, from, None);
                        }
                        // adds rD, rN, #imm3
                        0b0001110 => tr.derive(r0, r3, Some((h1 >> 6 & 7) as i64)),
                        _ => match h1 >> 11 {
                            // ldmia rN!, {...}: read at rN
                            0b11001 => {
                                let r = (h1 >> 8 & 7) as usize;
                                tr.access(r, Some(0));
                                for k in 0..8 {
                                    if h1 >> k & 1 == 1 {
                                        tr.clear(k);
                                    }
                                }
                            }
                            // adds rDN, #imm8
                            0b00110 => {
                                let r = (h1 >> 8 & 7) as usize;
                                tr.derive(r, r, Some((h1 & 0xff) as i64));
                            }
                            // str/ldr, strb/ldrb, strh/ldrh rT, [rN, #imm5]
                            0b01100 | 0b01101 => {
                                tr.access(r3, Some(((h1 >> 6 & 31) * 4) as i64));
                                if h1 >> 11 == 0b01101 {
                                    tr.clear(r0);
                                }
                            }
                            0b01110 | 0b01111 => {
                                tr.access(r3, Some((h1 >> 6 & 31) as i64));
                                if h1 >> 11 == 0b01111 {
                                    tr.clear(r0);
                                }
                            }
                            0b10000 | 0b10001 => {
                                tr.access(r3, Some(((h1 >> 6 & 31) * 2) as i64));
                                if h1 >> 11 == 0b10001 {
                                    tr.clear(r0);
                                }
                            }
                            // ... [rN, rM]
                            0b01010 | 0b01011 => {
                                let rm = (h1 >> 6 & 7) as usize;
                                tr.access(r3, None);
                                tr.access(rm, None);
                                if h1 >> 9 & 7 >= 3 {
                                    tr.clear(r0);
                                }
                                // ldr rT, [rN, rM]: a GOT entry (rT made
                                // after rN and rM are read).
                                if h1 >> 9 & 7 == 4 {
                                    via_got(&mut tr, &regs_before, &loaded, pc, r0, r3, rm);
                                }
                            }
                            _ => {
                                if h1 & 0xff00 == 0x4400 {
                                    // add rDN, rM
                                    let (rd, rm) = (((h1 & 7) | (h1 >> 4 & 8)) as usize, (h1 >> 3 & 15) as usize);
                                    if tr.regs[rd].is_some() {
                                        tr.derive(rd, rd, None);
                                    } else {
                                        tr.derive(rd, rm, None);
                                    }
                                } else if h1 & 0xff00 == 0x4600 {
                                    // mov rD, rM
                                    let (rd, rm) = (((h1 & 7) | (h1 >> 4 & 8)) as usize, (h1 >> 3 & 15) as usize);
                                    tr.derive(rd, rm, Some(0));
                                } else {
                                    let m = crate::functions::thumb16_writes(h1);
                                    for r in 0..16 {
                                        if m >> r & 1 == 1 {
                                            tr.clear(r);
                                        }
                                    }
                                }
                            }
                        },
                    }
                    let m = crate::functions::thumb16_writes(h1);
                    for r in 0..16 {
                        if m >> r & 1 == 1 {
                            loaded[r] = None;
                            movw[r] = None;
                        }
                    }
                }
                pc += 2;
                continue;
            }
            let Some(h2) = half_at(pc + 2) else { break };
            let (rt, rd, rn) = ((h2 >> 12 & 15) as usize, (h2 >> 8 & 15) as usize, (h1 & 15) as usize);
            if h1 & 0xff7f == 0xf85f {
                // ldr.w rT, [pc, #+-imm12]
                let k = (h2 & 0xfff) as u64;
                let a = if h1 >> 7 & 1 == 1 { lit_base + k } else { lit_base.wrapping_sub(k) };
                literal(pc, a, rt, &mut literals, &mut loaded, &mut tr);
                movw[rt] = None;
            } else if (h1 & 0xfbff == 0xf20f || h1 & 0xfbff == 0xf2af) && h2 & 0x8000 == 0 {
                // adr.w (addw/subw rD, pc, #imm12)
                let imm = (((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff)) as u64;
                let t = if h1 & 0x00a0 != 0 { lit_base.wrapping_sub(imm) } else { lit_base + imm } & 0xffff_ffff;
                loaded[rd] = None;
                movw[rd] = None;
                tr.clear(rd);
                if from_pc(t) {
                    tr.made(rd, pc, t);
                }
            } else if h1 & 0xfbf0 == 0xf240 && h2 & 0x8000 == 0 {
                // movw
                let imm = ((h1 & 0xf) << 12) | ((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff);
                movw[rd] = Some(imm as u64);
                loaded[rd] = None;
                tr.clear(rd);
            } else if h1 & 0xfbf0 == 0xf2c0 && h2 & 0x8000 == 0 {
                // movt
                let imm = ((h1 & 0xf) << 12) | ((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff);
                let lo = movw[rd].take();
                loaded[rd] = None;
                tr.clear(rd);
                if let Some(lo) = lo {
                    let t = ((imm as u64) << 16) | lo;
                    if exec && in_memory(t & !1) {
                        tr.made(rd, pc, t & !1);
                    }
                }
            } else if h1 & 0xfe00 == 0xf800 && rn != 15 && (h1 & 0x0080 != 0 || h2 & 0x0800 != 0 || h2 & 0x0fc0 == 0) {
                // ldr*.w/str*.w rT, [rN, #imm12], [rN, #+-imm8], [rN, rM]
                if h1 & 0x0080 != 0 {
                    tr.access(rn, Some((h2 & 0xfff) as i64));
                } else if h2 & 0x0800 != 0 {
                    if h2 & 0x0400 != 0 {
                        let k = (h2 & 0xff) as i64;
                        tr.access(rn, Some(if h2 & 0x0200 != 0 { k } else { -k }));
                    }
                } else {
                    tr.access(rn, None);
                    tr.access((h2 & 15) as usize, None);
                }
                if h1 & 0x0010 != 0 {
                    tr.clear(rt);
                }
                // ldr.w rT, [rN, rM]: a GOT entry.
                if h1 & 0xfff0 == 0xf850 && h2 & 0x0ff0 == 0 {
                    via_got(&mut tr, &regs_before, &loaded, pc, rt, rn, (h2 & 15) as usize);
                }
                loaded[rt] = None;
                movw[rt] = None;
            } else if h1 & 0xffe0 == 0xeb00 {
                // add.w rD, rN, rM{, shift}
                let rm = (h2 & 15) as usize;
                let from = if tr.regs[rn].is_some() { rn } else { rm };
                tr.derive(rd, from, None);
                loaded[rd] = None;
                movw[rd] = None;
            } else if h1 & 0xfbf0 == 0xf200 && h2 & 0x8000 == 0 {
                // addw rD, rN, #imm12
                let imm = ((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff);
                tr.derive(rd, rn, Some(imm as i64));
                loaded[rd] = None;
                movw[rd] = None;
            } else if (h1 & 0xfbe0 == 0xf100 || h1 & 0xfbe0 == 0xf1a0) && h2 & 0x8000 == 0 && rn != 15 {
                // add.w/sub.w rD, rN, #modified immediate
                let imm = thumb_expand(h1, h2) as i64;
                tr.derive(rd, rn, Some(if h1 & 0xfbe0 == 0xf1a0 { -imm } else { imm }));
                loaded[rd] = None;
                movw[rd] = None;
            } else if h1 & 0xffd0 == 0xe890 {
                // ldmia.w rN{!}, {...}: read at rN
                tr.access(rn, Some(0));
                for r in 0..16 {
                    if h2 >> r & 1 == 1 {
                        loaded[r] = None;
                        movw[r] = None;
                        tr.clear(r);
                    }
                }
            } else if h1 & 0xff30 == 0xed10 && h2 & 0x0e00 == 0x0a00 {
                // vldr [rN, #+-imm8*4]
                let k = ((h2 & 0xff) * 4) as i64;
                tr.access(rn, Some(if h1 & 0x0080 != 0 { k } else { -k }));
            } else {
                // What it writes: a data-processing instruction rD; a load
                // rT (and a pair's second, rD); a load of several, its list;
                // a move from a coprocessor rT.
                let mut w: u32 = 0;
                if h1 & 0xfe00 == 0xe800 {
                    if h1 & 0x0010 != 0 {
                        w = (1 << rt) | (1 << rd);
                        if h1 & 0x0040 == 0 {
                            w |= h2 & 0xffff;
                        }
                    }
                } else if h1 & 0xfe00 == 0xf800 || h1 & 0xec00 == 0xec00 {
                    if h1 & 0x0010 != 0 {
                        w = 1 << rt;
                    }
                } else {
                    w = 1 << rd;
                }
                for r in 0..16 {
                    if w >> r & 1 == 1 {
                        loaded[r] = None;
                        movw[r] = None;
                        tr.clear(r);
                    }
                }
            }
            pc += 4;
        }
        tr.emit(&|a| from_pc(a), push);
    }
}

/// 32-bit MIPS: addresses made by `lui` and `addiu` (or a load or store
/// at an offset from the `lui`), by a local GOT entry plus `%lo`, read
/// from a global GOT entry of a symbol the program defines, or `$gp`
/// plus an offset (small data), in the order of the code.
fn mips_code_refs(
    obj: &Obj,
    data: &[u8],
    vma: u64,
    in_memory: &dyn Fn(u64) -> bool,
    push: &mut dyn FnMut(u64, u64),
) {
    let Some(info) = crate::decompile::mips::info(obj) else {
        return;
    };
    let word = |b: &[u8]| -> u32 {
        let b: [u8; 4] = b.try_into().unwrap_or_default();
        if info.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let got_word = |a: u64| -> Option<u64> {
        let s = obj.sections.iter().find(|s| {
            s.contents && a >= s.vma && a.checked_add(4).is_some_and(|e| e <= s.vma + s.data.len() as u64)
        })?;
        let o = (a - s.vma) as usize;
        Some(word(&s.data[o..o + 4]) as u64)
    };
    let mut held: [Option<u64>; 32] = [None; 32];
    // After the next instruction (a delay slot): forget everything (a jump
    // or return), or what a call clobbers. (A conditional branch's
    // fall-through keeps what is known, as do branch targets: a `lui`
    // before a loop serves its body.)
    let mut after_slot: Option<bool> = None;
    for (i, w) in data.as_chunks::<4>().0.iter().enumerate() {
        let pending = after_slot.take();
        let pc = vma + 4 * i as u64;
        let w = word(w);
        let op = w >> 26;
        let (rs, rt, rd) = ((w >> 21 & 31) as usize, (w >> 16 & 31) as usize, (w >> 11 & 31) as usize);
        let simm = (w & 0xffff) as i16 as i64;
        let add = |v: u64| (v as i64 + simm) as u64 & 0xffff_ffff;
        // The register written, and what it holds after.
        let mut write: Option<(usize, Option<u64>)> = None;
        match op {
            // lui
            15 => write = Some((rt, Some(((w & 0xffff) as u64) << 16))),
            // addiu
            9 => {
                let v = if rs == 28 {
                    info.gp.map(add).filter(|&a| !(info.local_got.0..info.global_got.1).contains(&a))
                } else {
                    held[rs].map(add)
                };
                // (Not the stack pointer, not `$gp` being set up.)
                if let Some(v) = v
                    && rt != 29
                    && rt != 28
                    && in_memory(v)
                {
                    push(pc, v);
                }
                write = Some((rt, v));
            }
            // Loads and stores (integer and floating point).
            32..=46 | 49 | 53 | 57 | 61 => {
                let load = matches!(op, 32..=38 | 49 | 53);
                let mut loaded = None;
                if rs == 28 {
                    if let Some(a) = info.gp.map(add) {
                        if (info.local_got.0..info.local_got.1).contains(&a) {
                            // A page's address; `%lo` follows.
                            loaded = got_word(a).filter(|_| op == 35);
                        } else if (info.global_got.0..info.global_got.1).contains(&a) {
                            if let Some(&v) = info.got_defined.get(&a) {
                                if in_memory(v) {
                                    push(pc, v);
                                }
                                loaded = (op == 35).then_some(v);
                            }
                        } else if in_memory(a) {
                            push(pc, a);
                        }
                    }
                } else if let Some(v) = held[rs].map(add)
                    && in_memory(v)
                {
                    push(pc, v);
                }
                if load && op != 49 && op != 53 {
                    write = Some((rt, loaded));
                }
            }
            // Coprocessor moves to a register (`mfc1`, `cfc1`, `mfhc1`).
            16..=19 if matches!(rs, 0 | 2 | 3) => write = Some((rt, None)),
            _ => {
                if matches!(op, 8 | 10..=14 | 24..=27 | 48 | 56) {
                    write = Some((rt, None));
                } else if op == 0 || op == 28 || op == 31 {
                    // (mult and div write hi and lo, rd 0.)
                    write = Some((rd, None));
                    if op == 31 {
                        held[rt] = None;
                    }
                }
            }
        }
        if let Some((r, v)) = write
            && r != 0
        {
            held[r] = if r == 28 { None } else { v };
        }
        match pending {
            Some(true) => held = [None; 32],
            Some(false) => {
                // A call keeps s0-s7, s8, sp (and gp is never held).
                for (r, h) in held.iter_mut().enumerate() {
                    if !matches!(r, 16..=23 | 29 | 30) {
                        *h = None;
                    }
                }
            }
            None => {}
        }
        // `j`, `jr` (not a call), `b` (`beq zero, zero`): everything
        // forgotten after the slot; `jal`, `jalr`, `bal`: what calls clobber.
        let call = op == 3 || (op == 0 && w & 0x3f == 9) || w & 0xffff_0000 == 0x0411_0000;
        let jump = op == 2 || (op == 0 && w & 0x3f == 8) || w & 0xffff_0000 == 0x1000_0000;
        if jump {
            after_slot = Some(true);
        } else if call {
            after_slot = Some(false);
        }
    }
}

/// Pointer-sized values in allocated data sections.
fn data_refs(obj: &Obj, file: &object::File<'_>, refs: &mut Vec<Ref>) {
    let size = if obj.bits64 { 8 } else { 4 };
    let big = file.endianness() == Endianness::Big;
    for sec in obj
        .sections
        .iter()
        .filter(|s| s.alloc && !s.code && s.contents && !s.data.is_empty())
    {
        // Only sections holding program data; not relocation tables, symbol
        // tables, hash tables or notes.
        if let Some(idx) = sec.index
            && let Ok(osec) = file.section_by_index(idx)
            && let object::SectionFlags::Elf { sh_type, .. } = osec.flags()
        {
            use object::elf;
            if !matches!(
                sh_type,
                elf::SHT_PROGBITS
                    | elf::SHT_INIT_ARRAY
                    | elf::SHT_FINI_ARRAY
                    | elf::SHT_PREINIT_ARRAY
            ) {
                continue;
            }
        }
        if sec.name == ".eh_frame"
            || sec.name == ".eh_frame_hdr"
            || sec.name == ".pdata"
            || sec.name == ".xdata"
        {
            continue;
        }
        let skip = (sec.vma.wrapping_neg() % size as u64) as usize;
        let data = &sec.data[skip.min(sec.data.len())..];
        for (i, c) in data.chunks_exact(size).enumerate() {
            let v = match (size, big) {
                (8, false) => u64::from_le_bytes(c.try_into().unwrap()),
                (8, true) => u64::from_be_bytes(c.try_into().unwrap()),
                (_, false) => u32::from_le_bytes(c.try_into().unwrap()) as u64,
                (_, true) => u32::from_be_bytes(c.try_into().unwrap()) as u64,
            };
            if v != 0 {
                refs.push(Ref {
                    target_section: None,
                    target: v,
                    from: sec.vma + (skip + i * size) as u64,
                    from_section: sec.index,
                    kind: RefKind::Data,
                });
            }
        }
    }
}

/// Dynamic relocations: RELATIVE addends and symbol values are pointers.
fn dynamic_reloc_refs(obj: &Obj, file: &object::File<'_>, refs: &mut Vec<Ref>) {
    let Some(relocs) = file.dynamic_relocations() else {
        return;
    };
    let dynsyms = file.dynamic_symbol_table();
    for (offset, r) in relocs {
        let target = match r.target() {
            RelocationTarget::Symbol(idx) if idx.0 != 0 => {
                match dynsyms.as_ref().and_then(|t| t.symbol_by_index(idx).ok()) {
                    Some(s) if !s.is_undefined() => s.address().wrapping_add(r.addend() as u64),
                    _ => continue,
                }
            }
            _ => r.addend() as u64,
        };
        let from_section = obj
            .sections
            .iter()
            .find(|s| s.alloc && s.contains(offset))
            .and_then(|s| s.index);
        refs.push(Ref {
            target_section: None,
            target,
            from: offset,
            from_section,
            kind: RefKind::Data,
        });
    }
}

/// Relocatable objects: relocations name the referenced section and offset.
fn relocation_refs(obj: &Obj, file: &object::File<'_>, refs: &mut Vec<Ref>) {
    let x86 = matches!(
        file.architecture(),
        Architecture::X86_64 | Architecture::I386 | Architecture::X86_64_X32
    );
    for sec in &obj.sections {
        let Some(idx) = sec.index else { continue };
        let Ok(osec) = file.section_by_index(idx) else {
            continue;
        };
        for (offset, r) in osec.relocations() {
            let (tsec, base) = match r.target() {
                RelocationTarget::Symbol(si) => match file.symbol_by_index(si) {
                    Ok(s) => match s.section_index() {
                        Some(ts) => (ts, s.address()),
                        None => continue,
                    },
                    Err(_) => continue,
                },
                RelocationTarget::Section(ts) => (ts, 0),
                _ => continue,
            };
            let mut addend = r.addend();
            if r.has_implicit_addend() {
                let bytes = (r.size() / 8) as usize;
                let o = offset as usize;
                addend = match (bytes, sec.data.get(o..o + bytes)) {
                    (4, Some(b)) => i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64,
                    (8, Some(b)) => i64::from_le_bytes(b.try_into().unwrap()),
                    _ => 0,
                };
            }
            // PC-relative x86 relocations are biased by the field size.
            if x86 && r.kind() == RelocationKind::Relative && !r.has_implicit_addend() {
                addend += (r.size() / 8) as i64;
            }
            let target = (base as i64).wrapping_add(addend) as u64;
            refs.push(Ref {
                target_section: Some(tsec),
                target,
                from: sec.vma + offset,
                from_section: Some(idx),
                kind: if sec.code {
                    RefKind::Code
                } else {
                    RefKind::Reloc
                },
            });
        }
    }
}
