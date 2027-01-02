//! RISC-V (RV32 / RV64 IMAFDC + Zicsr + Zba + Zbb): function discovery,
//! jump-table recovery, and IR lifting driven directly by `isa/riscv.isa`
//! and `isa/riscv_c.isa` (`crate::disasm::riscv::Sem`).

use std::collections::{BTreeMap, BTreeSet};

use crate::hmap::HashMap;

use super::Ctx;
use super::ir::{BinOp, Block, Callee, CmpOp, Expr, Loc, Stmt, StmtKind};
use crate::disasm::riscv::{
    RiscvExts, Sem, custom_opcode_slot, decodes_with, is_custom_opcode, lift_insn_with,
};
use crate::model::Obj;

pub const RA: u8 = 1;
pub const SP: u8 = 2;
pub const GP: u8 = 3;
pub const TP: u8 = 4;
pub const FP: u8 = 8;
pub const A0: u8 = 10;
pub const A1: u8 = 11;
/// Floating-point registers `f0`..`f31` mapped at `simplify::VEC_BASE` (112),
/// matching AArch64's `V0` and MIPS's `D0`.
pub const F0: u8 = 112;
pub const FA0: u8 = F0 + 10;
pub const FA1: u8 = F0 + 11;

const GPR_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

const FPR_NAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

pub fn reg_name(r: u8, _w: u8) -> String {
    match r {
        0..=31 => GPR_NAMES[r as usize].to_string(),
        r if (F0..F0 + 32).contains(&r) => FPR_NAMES[(r - F0) as usize].to_string(),
        r => format!("r{r}"),
    }
}

/// Caller-saved (clobbered) registers and integer argument registers (`a0`..`a7`)
/// for the standard RISC-V psABI (LP64D / ILP32D).
pub fn call_regs() -> (Vec<Loc>, Vec<Loc>) {
    let clobbers = [RA, 5, 6, 7]
        .into_iter()
        .chain(10..=17u8)
        .chain(28..=31u8)
        .chain((0..8).map(|f| F0 + f))
        .chain((10..18).map(|f| F0 + f))
        .chain((28..32).map(|f| F0 + f))
        .map(Loc::Reg)
        .collect();
    let args = (A0..A0 + 8).map(Loc::Reg).collect();
    (clobbers, args)
}

/// Shared per-binary RISC-V metadata (`bits64`, `pie`, enabled `exts`, and
/// optional `__global_pointer$`).
#[derive(Clone, Debug)]
pub struct Info {
    pub bits64: bool,
    /// Shared library or PIE executable: addresses come from `auipc`, while
    /// `lui` builds integer constants (like `65521` in zlib's `adler32`).
    pub pie: bool,
    /// Optional and vendor-specific extensions (`Zcmp`, `Xh3bextm`, `XThead*`).
    pub exts: RiscvExts,
    pub gp: Option<u64>,
}

pub fn info(obj: &Obj) -> Info {
    let pie = obj
        .file
        .as_ref()
        .is_some_and(|f| object::Object::kind(f) == object::ObjectKind::Dynamic);
    let exts = obj.riscv_exts();
    let gp = obj.file.as_ref().and_then(|f| {
        use object::{Object, ObjectSymbol};
        f.symbols()
            .find(|s| s.name().ok() == Some("__global_pointer$") && s.address() != 0)
            .map(|s| s.address())
    });
    Info {
        bits64: obj.bits64,
        pie,
        exts,
        gp,
    }
}

/// Control-flow transfer produced by one RISC-V instruction.
#[derive(Clone, Debug)]
pub enum Ctl {
    Jump(u64),
    /// Direct call `(target, link_reg)` (`ra = 1` for normal calls, `t0 = 5`
    /// for `-msave-restore` millicode `__riscv_save_N`).
    Call(u64, u8),
    Branch(Expr, u64),
    Ret,
    JumpReg(u8, i64),
    /// Indirect call `(rs1, offset, link_reg)`.
    CallReg(u8, i64, u8),
    Stop,
}

pub struct Lifter<'a> {
    ctx: &'a Ctx<'a>,
    info: &'a Info,
    /// Full integer register width in bytes (`4` for RV32, `8` for RV64).
    w: u8,
    /// Address of the instruction currently being lifted (needed by `auipc`).
    pc: u64,
    out: Vec<StmtKind>,
    pub ctl: Option<Ctl>,
    /// GOT slot address a register was loaded from (for indirect calls).
    slot_of: [Option<u64>; 32],
    /// Constant/address known to be held by a register in the current block
    /// (`auipc`/`lui` followed by `addi`/`load`/`store`/`jalr`).
    known: [Option<Expr>; 32],
    /// A register holding another shifted to the top, `slli a3, a5, 32`,
    /// the first half of widening it: (the other, by how much).
    raised: [Option<(u8, u64)>; 32],
    /// Where the floating-point flags are put back as they were
    /// (`quiet_compare`).
    flags_back: Option<u64>,
    /// The floating-point registers written so far (a bit each).
    floats_written: u32,
}

/// `frflags a5; flt.d a4, fa0, fa1; fsflags a5`: C's `isless` and `sqrt`'s
/// own test, a comparison that leaves the flags for a NaN alone, which
/// RISC-V has no instruction for. Where the flags are put back, if the first
/// of them is at `pc` and only the comparison and what it compares stand
/// between.
fn quiet_compare(ctx: &Ctx, pc: u64) -> Option<u64> {
    let word = |at: u64| Some(u32::from_le_bytes((ctx.read)(pc + at, 4)?.get(..4)?.try_into().ok()?));
    // `csrrs rd, fflags, x0`.
    let first = word(0)?;
    let rd = (first >> 7) & 31;
    if rd == 0 || first & !(31 << 7) != 0x0010_2073 {
        return None;
    }
    let mut compared = false;
    let mut at = 4;
    for _ in 0..8 {
        // `csrrw x0, fflags, rd`.
        let w = word(at)?;
        if w == 0x0010_1073 | rd << 15 {
            return compared.then_some(pc + at);
        }
        at += 4;
        match (w & 0x7f, w >> 27) {
            // `flt`, `fle`.
            (0x53, 0b10100) if (w >> 12) & 7 < 2 && (w >> 7) & 31 != rd => compared = true,
            // `fmv.d.x`, `fsgnj`, a load: no flags of their own.
            (0x53, 0b11110 | 0b00100) | (0x07, _) => {}
            // `auipc`, `lui`, `addi`: a number's address.
            (0x17 | 0x37, _) if (w >> 7) & 31 != rd => {}
            (0x13, _) if (w >> 12) & 7 == 0 && (w >> 7) & 31 != rd => {}
            // `c.fld`, `c.fldsp`.
            _ if w & 3 != 3 && matches!((w & 3, (w >> 13) & 7), (0 | 2, 1)) => at -= 2,
            _ => return None,
        }
    }
    None
}

/// An instruction of an extension not read here (vectors, cryptography),
/// by its bits: the code goes on after it, where it used to end without a
/// word. What it reads and writes is known for the formats that say so.
/// Change 1112, `KIRE_RISCV_UNKNOWN_ENDS`.
fn unknown_insn(bytes: &[u8]) -> Option<StmtKind> {
    let w = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    if w & 3 != 3 || crate::switches::on("KIRE_RISCV_UNKNOWN_ENDS") {
        return None;
    }
    let reg = |at: u32| match (w >> at) & 31 {
        0 => None,
        r => Some(Loc::Reg(r as u8)),
    };
    let (rd, rs1, rs2) = (reg(7), reg(15), reg(20));
    let (reads, writes) = match w & 0x7f {
        // OP-IMM, OP-IMM-32, SYSTEM; OP, OP-32, AMO.
        0x13 | 0x1b | 0x73 => (vec![rs1], rd),
        0x33 | 0x3b | 0x2f => (vec![rs1, rs2], rd),
        // OP-V: `vsetvl` and its kind write a register of ours.
        0x57 if (w >> 12) & 7 == 7 => (vec![rs1], rd),
        0x57 => (vec![rs1], None),
        // Vector and floating-point loads and stores, other arithmetic.
        0x07 | 0x27 => (vec![rs1], None),
        0x43 | 0x47 | 0x4b | 0x4f | 0x53 | 0x77 => (Vec::new(), None),
        _ => return None,
    };
    let reads: Vec<Loc> = reads.into_iter().flatten().collect();
    // What it gives from what it takes: a function of them, `a0 =
    // __insn_32b50533(a0, a1);`.
    if let Some(rd) = writes {
        let args = reads.into_iter().map(Expr::Loc).collect();
        let call = Expr::Call(Box::new(Callee::Named(format!("__insn_{w:08x}"))), args);
        return Some(StmtKind::Assign(rd, call));
    }
    Some(StmtKind::Asm { text: format!(".4byte 0x{w:08x}"), reads, writes: Vec::new() })
}

fn num(e: &Expr) -> i64 {
    match e {
        Expr::Const(v, _) => *v as i64,
        _ => 0,
    }
}

impl<'a> Lifter<'a> {
    pub fn new(ctx: &'a Ctx<'a>, info: &'a Info) -> Lifter<'a> {
        Lifter {
            ctx,
            info,
            w: if info.bits64 { 8 } else { 4 },
            pc: 0,
            out: Vec::new(),
            ctl: None,
            slot_of: [None; 32],
            known: std::array::from_fn(|_| None),
            raised: [None; 32],
            flags_back: None,
            floats_written: 0,
        }
    }

    pub fn forget(&mut self) {
        self.raised = [None; 32];
        self.known = std::array::from_fn(|_| None);
        self.slot_of = [None; 32];
    }

    fn mask_addr(&self, a: u64) -> u64 {
        if self.info.bits64 {
            a
        } else {
            a & 0xffff_ffff
        }
    }

    fn c(&self, v: i64) -> Expr {
        Expr::c(v as u64, self.w)
    }

    /// The second half, `srli a5, a3, 30`: from the register itself, as
    /// the first can have another use (`switch`'s index widened, the
    /// shifted one then taken for an argument of a call that says not how
    /// many it has). Change 1111.
    fn unraised(&self, a: Expr) -> Expr {
        if let Expr::Loc(Loc::Reg(r)) = a
            && let Some((from, by)) = self.raised.get(r as usize).copied().flatten()
            && !crate::switches::on("KIRE_WIDENED_BY_SHIFTS")
        {
            return Expr::bin(BinOp::Shl, Expr::reg(from), Expr::c(by, 8), 8);
        }
        a
    }

    /// The high bits of a carry-less product: a helper for 64 bits,
    /// a part of the whole product for 32.
    fn carryless(&self, helper: &str, a: Expr, b: Expr) -> Expr {
        if self.w == 8 {
            return Self::named(helper, vec![a, b]);
        }
        let whole = Self::named("__clmul", vec![Expr::zext(a, 4, 8), Expr::zext(b, 4, 8)]);
        let by = if helper == "__clmulr" { 31 } else { 32 };
        Expr::trunc(Expr::bin(BinOp::Shr, whole, Expr::c(by, 8), 8), 4)
    }

    fn bin(&self, op: BinOp, a: Expr, b: Expr) -> Expr {
        if let (Expr::Const(x, _), Expr::Const(y, _)) = (&a, &b) {
            let v = if self.w == 4 {
                let (x, y) = (*x as u32, *y as u32);
                match op {
                    BinOp::Add => Some(x.wrapping_add(y) as u64),
                    BinOp::Sub => Some(x.wrapping_sub(y) as u64),
                    BinOp::And => Some((x & y) as u64),
                    BinOp::Or => Some((x | y) as u64),
                    BinOp::Xor => Some((x ^ y) as u64),
                    BinOp::Shl if y < 32 => Some((x << y) as u64),
                    BinOp::Shr if y < 32 => Some((x >> y) as u64),
                    _ => None,
                }
            } else {
                let (x, y) = (*x, *y);
                match op {
                    BinOp::Add => Some(x.wrapping_add(y)),
                    BinOp::Sub => Some(x.wrapping_sub(y)),
                    BinOp::And => Some(x & y),
                    BinOp::Or => Some(x | y),
                    BinOp::Xor => Some(x ^ y),
                    BinOp::Shl if y < 64 => Some(x << y),
                    BinOp::Shr if y < 64 => Some(x >> y),
                    _ => None,
                }
            };
            if let Some(v) = v {
                return Expr::c(v, self.w);
            }
        }
        Expr::bin(op, a, b, self.w)
    }

    fn bin32(&self, op: BinOp, a: Expr, b: Expr) -> Expr {
        let a32 = Expr::trunc(a, 4);
        let b32 = Expr::trunc(b, 4);
        let r32 = Expr::bin(op, a32, b32, 4);
        if self.w == 8 {
            Expr::sext(r32, 4, 8)
        } else {
            r32
        }
    }

    fn address(&self, a: u64) -> Expr {
        let a = self.mask_addr(a);
        if a != 0 && (self.ctx.in_image)(a) {
            Expr::Global(a)
        } else {
            Expr::c(a, self.w)
        }
    }

    fn maybe_address(&self, e: Expr) -> Expr {
        if self.info.pie {
            return e;
        }
        match e {
            Expr::Const(a, _) => self.address(a),
            e => e,
        }
    }

    fn named(name: &str, args: Vec<Expr>) -> Expr {
        Expr::Call(Box::new(Callee::Named(name.into())), args)
    }

    fn assign(&mut self, l: Loc, e: Expr) {
        self.out.push(StmtKind::Assign(l, e));
    }

    fn read_ptr(&self, a: u64) -> Option<u64> {
        let b = (self.ctx.read)(a, self.w as usize)?;
        if self.w == 8 {
            Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
        } else {
            Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as u64)
        }
    }

    fn read_i32(&self, a: u64) -> Option<i32> {
        let b = (self.ctx.read)(a, 4)?;
        Some(i32::from_le_bytes(b.get(..4)?.try_into().ok()?))
    }

    /// Lift one instruction from `bytes` at `pc`. Returns `(len, stmts, ctl)` if
    /// decoded with semantics (or as an opaque `StmtKind::Asm` for an unknown
    /// 32-bit `custom-0..3` vendor instruction).
    pub fn lift(&mut self, bytes: &[u8], pc: u64) -> Option<(usize, Vec<StmtKind>, Option<Ctl>)> {
        self.out.clear();
        self.ctl = None;
        self.pc = pc;
        // (Neither half of it is in the source: `t = __csrw_0x1(__csrr_0x1())`
        // before `if (x < 0.0)`. Change 1111.)
        if self.flags_back == Some(pc) {
            self.flags_back = None;
            return Some((4, Vec::new(), None));
        }
        if bytes.len() >= 4
            && bytes[0] & 0x7f == 0x73
            && let Some(at) = quiet_compare(self.ctx, pc)
            && !crate::switches::on("KIRE_RISCV_FLAGS_SHOWN")
        {
            self.flags_back = Some(at);
            return Some((4, Vec::new(), None));
        }
        if self.info.exts.zcmp
            && bytes.len() >= 2
            && let lo16 = u16::from_le_bytes([bytes[0], bytes[1]])
            && lo16 & 3 != 3
            && let Some(z) = crate::disasm::riscv::decode_zcmp(lo16, self.info.bits64)
        {
            use crate::disasm::riscv::{Zcmp, zcmp_regs};
            let w = self.w;
            match z {
                Zcmp::Push(rlist, adj) => {
                    let regs = zcmp_regs(rlist);
                    for (i, &r) in regs.iter().enumerate() {
                        let off = ((i as u64 + 1) * w as u64).wrapping_neg();
                        let addr = Expr::bin(BinOp::Add, Expr::reg(SP), Expr::c(off, w), w);
                        self.out.push(StmtKind::Store(addr, Expr::reg(r), w));
                    }
                    let new_sp = Expr::bin(BinOp::Sub, Expr::reg(SP), Expr::c(adj, w), w);
                    self.assign(Loc::Reg(SP), new_sp);
                    self.known[SP as usize] = None;
                }
                Zcmp::Pop(rlist, adj) | Zcmp::PopRet(rlist, adj) | Zcmp::PopRetZ(rlist, adj) => {
                    let regs = zcmp_regs(rlist);
                    for (i, &r) in regs.iter().enumerate() {
                        let off = adj.wrapping_sub((i as u64 + 1) * w as u64);
                        let addr = Expr::bin(BinOp::Add, Expr::reg(SP), Expr::c(off, w), w);
                        self.assign(Loc::Reg(r), Expr::load(addr, w));
                        self.known[r as usize] = None;
                    }
                    let new_sp = Expr::bin(BinOp::Add, Expr::reg(SP), Expr::c(adj, w), w);
                    self.assign(Loc::Reg(SP), new_sp);
                    self.known[SP as usize] = None;
                    if matches!(z, Zcmp::PopRetZ(..)) {
                        self.set_gpr(A0 as u32, Expr::c(0, w));
                    }
                    if matches!(z, Zcmp::PopRet(..) | Zcmp::PopRetZ(..)) {
                        self.ctl = Some(Ctl::Ret);
                    }
                }
                Zcmp::Mvsa01(r1, r2) => {
                    let v0 = self.gpr(A0 as u32);
                    let v1 = self.gpr(A1 as u32);
                    self.set_gpr(r1 as u32, v0);
                    self.set_gpr(r2 as u32, v1);
                }
                Zcmp::Mva01s(r1, r2) => {
                    let v0 = self.gpr(r1 as u32);
                    let v1 = self.gpr(r2 as u32);
                    self.set_gpr(A0 as u32, v0);
                    self.set_gpr(A1 as u32, v1);
                }
            }
            return Some((2, std::mem::take(&mut self.out), self.ctl.take()));
        }
        if let Some(len) = lift_insn_with(bytes, pc, self.info.bits64, self.info.exts, self) {
            return Some((len, std::mem::take(&mut self.out), self.ctl.take()));
        }
        // Graceful fallback for unknown vendor instructions in `custom-0..3`
        // (`0x0b`, `0x2b`, `0x5b`, `0x7b`): emit an opaque `Asm` statement
        // that conservatively tracks `rs1` (read) and `rd` (written) so
        // control-flow discovery and surrounding decompilation stay intact.
        if bytes.len() >= 4 {
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if let Some(slot) = custom_opcode_slot(w) {
                let rd = ((w >> 7) & 31) as u8;
                let rs1 = ((w >> 15) & 31) as u8;
                let reads = if rs1 != 0 { vec![Loc::Reg(rs1)] } else { Vec::new() };
                let writes = if rd != 0 {
                    self.known[rd as usize] = None;
                    self.slot_of[rd as usize] = None;
                    vec![Loc::Reg(rd)]
                } else {
                    Vec::new()
                };
                self.out.push(StmtKind::Asm {
                    text: format!("custom{slot} 0x{w:08x}"),
                    reads,
                    writes,
                });
                return Some((4, std::mem::take(&mut self.out), None));
            }
        }
        if let Some(asm) = unknown_insn(bytes) {
            if let StmtKind::Assign(Loc::Reg(r @ 0..32), _) = asm {
                self.known[r as usize] = None;
                self.slot_of[r as usize] = None;
                self.raised = [None; 32];
            }
            self.out.push(asm);
            return Some((4, std::mem::take(&mut self.out), None));
        }
        None
    }

    pub fn slot(&self, r: u8) -> Option<u64> {
        self.slot_of[r as usize & 31]
    }
}

impl Sem for Lifter<'_> {
    type E = Expr;

    fn imm(&mut self, v: i64) -> Expr {
        self.c(v)
    }
    fn gpr(&mut self, n: u32) -> Expr {
        match (n, self.info.gp) {
            (0, _) => self.c(0),
            (3, Some(gp)) => Expr::c(gp, self.w),
            _ => match &self.known[n as usize & 31] {
                Some(e) => e.clone(),
                None => Expr::reg(n as u8),
            },
        }
    }
    fn set_gpr(&mut self, n: u32, e: Expr) {
        if n == 0 {
            return;
        }
        self.slot_of[n as usize & 31] = None;
        for r in &mut self.raised {
            r.take_if(|(from, _)| u32::from(*from) == n & 31);
        }
        self.raised[n as usize & 31] = match &e {
            Expr::Bin(BinOp::Shl, x, by, 8) => match (&**x, &**by) {
                (Expr::Loc(Loc::Reg(r)), Expr::Const(by @ (32 | 48 | 56), _)) if u32::from(*r) != n => {
                    Some((*r, *by))
                }
                _ => None,
            },
            _ => None,
        };
        self.known[n as usize & 31] = match &e {
            Expr::Const(..) | Expr::Global(_) => Some(e.clone()),
            _ => None,
        };
        if let Expr::Load(a, sz, _) = &e
            && *sz == self.w
            && let Expr::Const(s, _) | Expr::Global(s) = **a
            && (self.ctx.slot_name)(s).is_some()
        {
            self.slot_of[n as usize & 31] = Some(s);
        }
        self.assign(Loc::Reg(n as u8), e);
    }
    fn nop(&mut self) {}
    fn upper(&mut self, v: Expr) -> Expr {
        let hi = (((num(&v) as u32) << 12) as i32) as i64;
        if self.info.pie {
            Expr::c(hi as u64, self.w)
        } else {
            self.address(hi as u64)
        }
    }
    fn upper_c(&mut self, v: Expr) -> Expr {
        let raw = num(&v) as u32;
        let s = (((raw << 26) as i32) >> 26) as i64;
        if self.info.pie {
            Expr::c((s << 12) as u64, self.w)
        } else {
            self.address((s << 12) as u64)
        }
    }
    fn auipc(&mut self, v: Expr) -> Expr {
        let hi = (((num(&v) as u32) << 12) as i32) as i64;
        let a = self.pc.wrapping_add(hi as u64);
        // Half of an address, and rounded: between two segments, or past
        // the image's end, where the whole one (`addi`, `ld` next) is in
        // it. (`luaL_setfuncs(L, 0x36978, 0)` for `base_funcs`. Change 1111.)
        if crate::switches::on("KIRE_RISCV_AUIPC_IN_IMAGE") {
            return self.address(a);
        }
        Expr::Global(self.mask_addr(a))
    }
    fn add(&mut self, a: Expr, b: Expr) -> Expr {
        if let (Expr::Global(g), Expr::Const(c, _)) = (&a, &b) {
            return self.address(g.wrapping_add(*c));
        }
        if let (Expr::Const(c, _), Expr::Global(g)) = (&a, &b) {
            return self.address(g.wrapping_add(*c));
        }
        self.maybe_address(self.bin(BinOp::Add, a, b))
    }
    fn sub(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Sub, a, b)
    }
    fn mul(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Mul, a, b)
    }
    fn and(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::And, a, b)
    }
    fn or(&mut self, a: Expr, b: Expr) -> Expr {
        self.maybe_address(self.bin(BinOp::Or, a, b))
    }
    fn xor(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Xor, a, b)
    }
    fn shl(&mut self, a: Expr, b: Expr) -> Expr {
        // (An address shifted is none: `lui a0, 0x1009; slli a0, a0, 38`
        // is the bits of 10.0, not a string's at 0x1009000. Change 1110.)
        let a = match a {
            Expr::Global(g) => Expr::Const(g, self.w),
            a => a,
        };
        self.bin(BinOp::Shl, a, b)
    }
    fn shr(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Shr, self.unraised(a), b)
    }
    fn sar(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Sar, self.unraised(a), b)
    }
    fn neg(&mut self, a: Expr) -> Expr {
        Expr::Neg(Box::new(a), self.w)
    }
    fn not(&mut self, a: Expr) -> Expr {
        Expr::Not(Box::new(a), self.w)
    }
    fn mulhs(&mut self, a: Expr, b: Expr) -> Expr {
        if self.w == 4 {
            let p = Expr::bin(BinOp::Mul, Expr::sext(a, 4, 8), Expr::sext(b, 4, 8), 8);
            Expr::trunc(Expr::bin(BinOp::Sar, p, Expr::c(32, 8), 8), 4)
        } else {
            Self::named("__mulh", vec![a, b])
        }
    }
    fn mulhsu(&mut self, a: Expr, b: Expr) -> Expr {
        if self.w == 4 {
            let p = Expr::bin(BinOp::Mul, Expr::sext(a, 4, 8), Expr::zext(b, 4, 8), 8);
            Expr::trunc(Expr::bin(BinOp::Sar, p, Expr::c(32, 8), 8), 4)
        } else {
            Self::named("__mulhsu", vec![a, b])
        }
    }
    fn mulhu(&mut self, a: Expr, b: Expr) -> Expr {
        if self.w == 4 {
            let p = Expr::bin(BinOp::Mul, Expr::zext(a, 4, 8), Expr::zext(b, 4, 8), 8);
            Expr::trunc(Expr::bin(BinOp::Shr, p, Expr::c(32, 8), 8), 4)
        } else {
            Self::named("__umulh", vec![a, b])
        }
    }
    fn sdiv(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::SDiv, a, b)
    }
    fn srem(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::SRem, a, b)
    }
    fn udiv(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::UDiv, a, b)
    }
    fn urem(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::URem, a, b)
    }
    fn addw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Add, a, b)
    }
    fn subw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Sub, a, b)
    }
    fn mulw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Mul, a, b)
    }
    fn sdivw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::SDiv, a, b)
    }
    fn udivw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::UDiv, a, b)
    }
    fn sremw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::SRem, a, b)
    }
    fn uremw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::URem, a, b)
    }
    fn sllw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Shl, a, b)
    }
    fn srlw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Shr, a, b)
    }
    fn sraw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Sar, a, b)
    }
    fn eq(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Eq, a, b, self.w)
    }
    fn ne(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ne, a, b, self.w)
    }
    fn lt(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Lt, a, b, self.w)
    }
    fn ltu(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ult, a, b, self.w)
    }
    fn le(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Le, a, b, self.w)
    }
    fn gt(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Gt, a, b, self.w)
    }
    fn ge(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ge, a, b, self.w)
    }
    fn geu(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Uge, a, b, self.w)
    }
    fn flag(&mut self, c: Expr) -> Expr {
        Expr::zext(c, 1, self.w)
    }
    fn sext(&mut self, x: Expr, bytes: Expr) -> Expr {
        let n = num(&bytes) as u8;
        if n >= self.w {
            x
        } else {
            Expr::sext(Expr::trunc(x, n), n, self.w)
        }
    }
    fn zext32(&mut self, x: Expr) -> Expr {
        if self.w == 8 {
            Expr::zext(Expr::trunc(x, 4), 4, 8)
        } else {
            x
        }
    }
    fn clz(&mut self, x: Expr) -> Expr {
        Self::named(if self.w == 8 { "__clz64" } else { "__clz" }, vec![x])
    }
    fn ctz(&mut self, x: Expr) -> Expr {
        Self::named(if self.w == 8 { "__ctz64" } else { "__ctz" }, vec![x])
    }
    fn cpop(&mut self, x: Expr) -> Expr {
        Self::named("__builtin_popcountll", vec![x])
    }
    fn clzw(&mut self, x: Expr) -> Expr {
        Self::named("__clz", vec![Expr::trunc(x, 4)])
    }
    fn ctzw(&mut self, x: Expr) -> Expr {
        Self::named("__ctz", vec![Expr::trunc(x, 4)])
    }
    fn cpopw(&mut self, x: Expr) -> Expr {
        Self::named("__builtin_popcount", vec![Expr::trunc(x, 4)])
    }
    fn clmul(&mut self, a: Expr, b: Expr) -> Expr {
        Self::named("__clmul", vec![a, b])
    }
    fn clmulr(&mut self, a: Expr, b: Expr) -> Expr {
        self.carryless("__clmulr", a, b)
    }
    fn clmulh(&mut self, a: Expr, b: Expr) -> Expr {
        self.carryless("__clmulh", a, b)
    }
    fn rol(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Rol, a, b)
    }
    fn ror(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin(BinOp::Ror, a, b)
    }
    fn rolw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Rol, a, b)
    }
    fn rorw(&mut self, a: Expr, b: Expr) -> Expr {
        self.bin32(BinOp::Ror, a, b)
    }
    fn smin(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::Select(
            Box::new(Expr::cmp(CmpOp::Lt, a.clone(), b.clone(), self.w)),
            Box::new(a),
            Box::new(b),
        )
    }
    fn smax(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::Select(
            Box::new(Expr::cmp(CmpOp::Gt, a.clone(), b.clone(), self.w)),
            Box::new(a),
            Box::new(b),
        )
    }
    fn umin(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::Select(
            Box::new(Expr::cmp(CmpOp::Ult, a.clone(), b.clone(), self.w)),
            Box::new(a),
            Box::new(b),
        )
    }
    fn umax(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::Select(
            Box::new(Expr::cmp(CmpOp::Ugt, a.clone(), b.clone(), self.w)),
            Box::new(a),
            Box::new(b),
        )
    }
    fn bswap(&mut self, x: Expr) -> Expr {
        Self::named(
            if self.w == 8 {
                "__builtin_bswap64"
            } else {
                "__builtin_bswap32"
            },
            vec![x],
        )
    }
    fn bswapw(&mut self, x: Expr) -> Expr {
        let sw = Self::named("__builtin_bswap32", vec![Expr::trunc(x, 4)]);
        if self.w == 8 {
            Expr::sext(sw, 4, 8)
        } else {
            sw
        }
    }
    fn orc_b(&mut self, x: Expr) -> Expr {
        Self::named("__orc_b", vec![x])
    }
    fn bextm(&mut self, src: Expr, shamt: Expr, nbits_m1: Expr) -> Expr {
        let nbits = (num(&nbits_m1) & 7) + 1;
        let mask = (1u64 << nbits) - 1;
        let shifted = if matches!(shamt, Expr::Const(0, _)) {
            src
        } else {
            self.shr(src, shamt)
        };
        self.and(shifted, Expr::c(mask, self.w))
    }
    fn bfx(&mut self, src: Expr, msb: Expr, lsb: Expr, signed: Expr) -> Expr {
        let bits = (self.w as u64) * 8;
        let m = (num(&msb) as u64) % bits;
        let l = (num(&lsb) as u64) % bits;
        if num(&signed) == 0 {
            let shifted = if l == 0 {
                src
            } else {
                self.shr(src, Expr::c(l, self.w))
            };
            let len = m.saturating_sub(l) + 1;
            if len >= bits {
                shifted
            } else {
                self.and(shifted, Expr::c((1u64 << len) - 1, self.w))
            }
        } else {
            let shl = bits - 1 - m;
            let sar = shl + l;
            let hi = if shl == 0 {
                src
            } else {
                self.shl(src, Expr::c(shl, self.w))
            };
            if sar == 0 {
                hi
            } else {
                self.sar(hi, Expr::c(sar, self.w))
            }
        }
    }
    fn select(&mut self, cond: Expr, a: Expr, b: Expr) -> Expr {
        Expr::Select(Box::new(cond), Box::new(a), Box::new(b))
    }
    fn load(&mut self, addr: Expr, size: Expr, signed: Expr) -> Expr {
        let n = num(&size) as u8;
        let addr = super::simplify::simplify(addr);
        let l = Expr::load(addr, n);
        if n == self.w {
            l
        } else if num(&signed) == 0 {
            Expr::zext(l, n, self.w)
        } else {
            Expr::sext(l, n, self.w)
        }
    }
    fn store(&mut self, addr: Expr, size: Expr, v: Expr) {
        let n = num(&size) as u8;
        let addr = super::simplify::simplify(addr);
        let v = if n < self.w { Expr::trunc(v, n) } else { v };
        self.out.push(StmtKind::Store(addr, v, n));
    }
    fn jump(&mut self, t: Expr) {
        self.ctl = Some(Ctl::Jump(self.mask_addr(num(&t) as u64)));
    }
    fn call(&mut self, t: Expr) {
        self.ctl = Some(Ctl::Call(self.mask_addr(num(&t) as u64), RA));
    }
    fn call_link(&mut self, rd: Expr, t: Expr) {
        let dst = self.mask_addr(num(&t) as u64);
        let d = (num(&rd) as u8) & 31;
        if d == 0 {
            self.ctl = Some(Ctl::Jump(dst));
        } else {
            self.ctl = Some(Ctl::Call(dst, d));
        }
    }
    fn ret(&mut self) {
        self.ctl = Some(Ctl::Ret);
    }
    fn jumpreg(&mut self, rs1: Expr, off: Expr) {
        let r = (num(&rs1) as u8) & 31;
        let o = num(&off);
        if r == RA && o == 0 {
            self.ctl = Some(Ctl::Ret);
        } else {
            self.ctl = Some(Ctl::JumpReg(r, o));
        }
    }
    fn callreg(&mut self, rs1: Expr, off: Expr) {
        let r = (num(&rs1) as u8) & 31;
        self.ctl = Some(Ctl::CallReg(r, num(&off), RA));
    }
    fn callreg_link(&mut self, rd: Expr, rs1: Expr, off: Expr) {
        let d = (num(&rd) as u8) & 31;
        let r = (num(&rs1) as u8) & 31;
        let o = num(&off);
        // (Another register than ra and t0 is no return address: a PLT
        // stub's `jalr t1, t3`, a jump, whose import's result and arguments
        // were lost with what follows it. Change 1110.)
        if d == 0 || !matches!(d, RA | 5) && !crate::switches::on("KIRE_RISCV_PLT_AS_CALL") {
            if r == RA && o == 0 {
                self.ctl = Some(Ctl::Ret);
            } else {
                self.ctl = Some(Ctl::JumpReg(r, o));
            }
        } else {
            self.ctl = Some(Ctl::CallReg(r, o, d));
        }
    }
    fn branch(&mut self, c: Expr, t: Expr) {
        self.ctl = Some(Ctl::Branch(c, self.mask_addr(num(&t) as u64)));
    }
    fn syscall(&mut self) {
        // RISC-V Linux syscall ABI: number in a7 (17), args in a0..a5 (10..16),
        // result in a0 (10).
        self.out.push(StmtKind::Asm {
            text: "ecall".into(),
            reads: (10..16).chain([17]).map(Loc::Reg).collect(),
            writes: vec![Loc::Reg(A0)],
        });
    }
    fn stop(&mut self) {
        self.ctl = Some(Ctl::Stop);
    }
    fn csrr(&mut self, csr: Expr) -> Expr {
        Self::named(&format!("__csrr_{:#x}", num(&csr)), Vec::new())
    }
    fn csrw(&mut self, csr: Expr, v: Expr) {
        self.out.push(StmtKind::Assign(
            Loc::Temp(0x5200),
            Self::named(&format!("__csrw_{:#x}", num(&csr)), vec![v]),
        ));
    }
    // Floating point (F / D)
    fn getf(&mut self, bytes: Expr, r: Expr) -> Expr {
        let l = Expr::Loc(Loc::Reg(F0 + ((num(&r) as u8) & 31)));
        if crate::switches::on("KIRE_RISCV_FLOATS_BARE") {
            return l;
        }
        // (A `float` or a `double`, as AArch64's: `o->value_.n = x`, the
        // member of a union it is, not the first of eight bytes. Change
        // 1110.)
        Expr::Bits(Box::new(l), num(&bytes) as u8, true)
    }
    fn setf(&mut self, _bytes: Expr, r: Expr, x: Expr) {
        self.floats_written |= 1 << (num(&r) as u32 & 31);
        self.assign(Loc::Reg(F0 + ((num(&r) as u8) & 31)), x);
    }
    fn getfc(&mut self, bytes: Expr, r: Expr) -> Expr {
        let l = Expr::Loc(Loc::Reg(F0 + 8 + ((num(&r) as u8) & 7)));
        if crate::switches::on("KIRE_RISCV_FLOATS_BARE") {
            return l;
        }
        Expr::Bits(Box::new(l), num(&bytes) as u8, true)
    }
    fn setfc(&mut self, _bytes: Expr, r: Expr, x: Expr) {
        self.floats_written |= 1 << (8 + (num(&r) as u32 & 7));
        self.assign(Loc::Reg(F0 + 8 + ((num(&r) as u8) & 7)), x);
    }
    fn loadf(&mut self, addr: Expr, size: Expr) -> Expr {
        let addr = super::simplify::simplify(addr);
        Expr::Load(Box::new(addr), num(&size) as u8, true)
    }
    fn storef(&mut self, addr: Expr, size: Expr, v: Expr) {
        let addr = super::simplify::simplify(addr);
        // (fs0 to fs11 kept in the frame: the register itself, as
        // `saved_registers` looks for. Once it has been written it is a
        // number of this function's: `kv.value_.n = fs0`. Change 1111.)
        let held = |r: u8| {
            let n = r.wrapping_sub(F0);
            matches!(n, 8 | 9 | 18..=27) && self.floats_written >> n & 1 == 0
        };
        let v = match v {
            Expr::Bits(x, 8, true)
                if stack_slot(&addr) && matches!(*x, Expr::Loc(Loc::Reg(r)) if held(r)) =>
            {
                *x
            }
            v => v,
        };
        self.out.push(StmtKind::Store(addr, v, num(&size) as u8));
    }
    fn fadd(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Expr::bin(BinOp::FAdd, a, b, num(&bytes) as u8)
    }
    fn fsub(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Expr::bin(BinOp::FSub, a, b, num(&bytes) as u8)
    }
    fn fmul(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Expr::bin(BinOp::FMul, a, b, num(&bytes) as u8)
    }
    fn fdiv(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Expr::bin(BinOp::FDiv, a, b, num(&bytes) as u8)
    }
    fn fsqrt(&mut self, bytes: Expr, a: Expr) -> Expr {
        Self::named(if num(&bytes) == 8 { "sqrt" } else { "sqrtf" }, vec![a])
    }
    fn fabs(&mut self, bytes: Expr, a: Expr) -> Expr {
        Self::named(if num(&bytes) == 8 { "fabs" } else { "fabsf" }, vec![a])
    }
    fn fneg(&mut self, bytes: Expr, a: Expr) -> Expr {
        Expr::Neg(Box::new(a), num(&bytes) as u8)
    }
    fn fmin(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Self::named(if num(&bytes) == 8 { "fmin" } else { "fminf" }, vec![a, b])
    }
    fn fmax(&mut self, bytes: Expr, a: Expr, b: Expr) -> Expr {
        Self::named(if num(&bytes) == 8 { "fmax" } else { "fmaxf" }, vec![a, b])
    }
    fn fsgnj(&mut self, bytes: Expr, a: Expr, b: Expr, mode: Expr) -> Expr {
        let w = num(&bytes) as u8;
        match num(&mode) {
            0 => Self::named(
                if w == 8 { "copysign" } else { "copysignf" },
                vec![a, b],
            ),
            1 => Self::named(
                if w == 8 { "copysign" } else { "copysignf" },
                vec![a, Expr::Neg(Box::new(b), w)],
            ),
            _ => Self::named(
                if w == 8 { "__fsgnjx_d" } else { "__fsgnjx_s" },
                vec![a, b],
            ),
        }
    }
    fn fcmp(&mut self, cond: Expr, bytes: Expr, a: Expr, b: Expr) -> Expr {
        let w = num(&bytes) as u8;
        let op = match num(&cond) {
            0 => CmpOp::Eq,
            1 => CmpOp::FLt,
            _ => CmpOp::FLe,
        };
        Expr::zext(Expr::cmp(op, a, b, w), 1, self.w)
    }
    fn fconv(&mut self, from: Expr, to: Expr, x: Expr) -> Expr {
        Expr::FloatToFloat(Box::new(x), num(&from) as u8, num(&to) as u8)
    }
    fn ftoi(&mut self, from: Expr, to: Expr, signed: Expr, rm: Expr, x: Expr) -> Expr {
        let fw = num(&from) as u8;
        let tw = num(&to) as u8;
        let plain = crate::switches::on("KIRE_RISCV_FCVT_PLAIN");
        // (Rounded as it says, then cut: `floor(x)` is `fcvt.l.d a0, fa0,
        // rdn`, which was `(int64_t)x`. As the unit is set: as C cuts.
        // Change 1109.)
        let f = if fw == 4 { "f" } else { "" };
        let mode = |m: u64, x| Self::named(&format!("__rnd_mode{f}"), vec![x, Expr::c(m, 4)]);
        let x = match num(&rm) {
            _ if plain => x,
            0 => mode(0, x),
            2 => mode(1, x),
            3 => mode(2, x),
            4 => Self::named(&format!("__rnd_away{f}"), vec![x]),
            _ => x,
        };
        // (Into an unsigned number, `(uint64_t)x`.)
        let res = if num(&signed) == 0 && !plain {
            Self::named(if tw == 8 { "__f2u64" } else { "__f2u32" }, vec![x])
        } else {
            Expr::FloatToInt(Box::new(x), fw, tw)
        };
        if tw < self.w {
            Expr::sext(res, tw, self.w)
        } else {
            res
        }
    }
    fn itof(&mut self, from: Expr, to: Expr, signed: Expr, x: Expr) -> Expr {
        let fw = num(&from) as u8;
        let tw = num(&to) as u8;
        if num(&signed) == 0 && fw == 4 && self.w == 8 {
            let z = Expr::zext(Expr::trunc(x, 4), 4, 8);
            Expr::IntToFloat(Box::new(z), 8, tw)
        } else if num(&signed) == 0 && fw == 8 && !crate::switches::on("KIRE_RISCV_FCVT_PLAIN") {
            Expr::IntToFloat(Box::new(super::arm64::unsigned64(x)), 8, tw)
        } else {
            let src = if fw < self.w { Expr::trunc(x, fw) } else { x };
            Expr::IntToFloat(Box::new(src), fw, tw)
        }
    }
    fn fbits(&mut self, bytes: Expr, r: Expr) -> Expr {
        let n = num(&bytes) as u8;
        let f = Expr::Loc(Loc::Reg(F0 + ((num(&r) as u8) & 31)));
        let bits = Expr::Bits(Box::new(f), n, false);
        if n < self.w {
            Expr::sext(bits, n, self.w)
        } else {
            bits
        }
    }
    fn fromint(&mut self, bytes: Expr, x: Expr) -> Expr {
        let n = num(&bytes) as u8;
        let src = if n < self.w { Expr::trunc(x, n) } else { x };
        Expr::Bits(Box::new(src), n, true)
    }
    fn fclass(&mut self, bytes: Expr, x: Expr) -> Expr {
        Self::named(
            if num(&bytes) == 8 {
                "__fclass_d"
            } else {
                "__fclass_s"
            },
            vec![x],
        )
    }
}

/// Decoded RISC-V function instructions, block leaders, and jump tables.
pub struct Decoded {
    /// Each instruction's raw bytes (`len` = 2 or 4 in `insn.1`, word in `insn.0`).
    pub insns: BTreeMap<u64, (u32, u8)>,
    pub leaders: BTreeSet<u64>,
    pub tables: HashMap<u64, Vec<u64>>,
    pub targets: BTreeSet<u64>,
    pub sizes: HashMap<u64, (super::TableSize, usize)>,
}

fn insn_at(code: &[u8], start: u64, a: u64) -> Option<&[u8]> {
    let off = a.checked_sub(start)? as usize;
    let rem = code.get(off..)?;
    if rem.len() < 2 {
        return None;
    }
    let lo16 = u16::from_le_bytes([rem[0], rem[1]]);
    if lo16 & 3 != 3 {
        Some(&rem[..2])
    } else {
        rem.get(..4)
    }
}

fn noreturn(ctx: &Ctx, t: u64) -> bool {
    ctx.known_noreturn(t) || (ctx.name_at)(t).is_some_and(|n| super::is_noreturn(&n))
}

fn noreturn_slot(ctx: &Ctx, s: Option<u64>) -> bool {
    s.and_then(|s| (ctx.slot_name)(s)).is_some_and(|n| {
        let n = n.split('@').next().unwrap_or(&n).to_string();
        super::is_noreturn(&n)
    })
}

/// Stack frame size (bytes) allocated/freed by GCC `-msave-restore` millicode
/// (`__riscv_save_0..12` / `__riscv_restore_0..12`).
fn millicode_frame_from_name(name: &str, bits64: bool) -> Option<(bool, u64)> {
    let bare = name.split('@').next().unwrap_or(name);
    let (is_save, suffix) = if let Some(s) = bare.strip_prefix("__riscv_save_") {
        (true, s)
    } else {
        let s = bare.strip_prefix("__riscv_restore_")?;
        (false, s)
    };
    let n: u64 = suffix.parse().ok()?;
    if n > 12 {
        return None;
    }
    let frame = if bits64 {
        ((n / 2) + 1) * 16
    } else {
        ((n / 4) + 1) * 16
    };
    Some((is_save, frame))
}

/// Read one RISC-V instruction (2 or 4 bytes) at `addr` without requiring
/// extra trailing bytes past the end of `.text`.
fn read_insn_bytes(ctx: &Ctx, addr: u64) -> Option<([u8; 4], usize)> {
    let head = (ctx.read)(addr, 2)?;
    let lo16 = u16::from_le_bytes([head[0], head[1]]);
    if lo16 & 3 != 3 {
        Some(([head[0], head[1], 0, 0], 2))
    } else {
        let full = (ctx.read)(addr, 4)?;
        Some(([full[0], full[1], full[2], full[3]], 4))
    }
}

/// If `target` is a `-msave-restore` prologue millicode stub (`__riscv_save_N`,
/// called via `jal t0, ...`), return the number of stack bytes it allocates.
fn millicode_save_frame(ctx: &Ctx, info: &Info, target: u64, link_reg: u8) -> Option<u64> {
    if let Some(n) = (ctx.name_at)(target)
        && let Some((true, frame)) = millicode_frame_from_name(&n, info.bits64)
    {
        return Some(frame);
    }
    // Stripped binary fallback: `-msave-restore` always links into `t0` (`x5`).
    if link_reg != 5 {
        return None;
    }
    let (b0, n0) = read_insn_bytes(ctx, target)?;
    let mut l = Lifter::new(ctx, info);
    let (len0, stmts0, _) = l.lift(&b0[..n0], target)?;
    // First instruction: `addi sp, sp, -F` (F in 16..=112, multiple of 16).
    let neg_f = match stmts0.as_slice() {
        [StmtKind::Assign(Loc::Reg(SP), Expr::Bin(BinOp::Add, lhs, rhs, _))]
            if matches!(**lhs, Expr::Loc(Loc::Reg(SP))) =>
        {
            match **rhs {
                Expr::Const(v, _) => -(v as i64),
                _ => return None,
            }
        }
        _ => return None,
    };
    if !(16..=112).contains(&neg_f) || neg_f % 16 != 0 {
        return None;
    }
    let (b1, n1) = read_insn_bytes(ctx, target + len0 as u64)?;
    let (len1, stmts1, _) = l.lift(&b1[..n1], target + len0 as u64)?;
    // `__riscv_save_0..1`: `addi sp, sp, -16; sd/sw s0, ...; sd/sw ra, ...; jr t0`.
    if neg_f == 16 && matches!(stmts1.as_slice(), [StmtKind::Store(..)]) {
        // Verify a nearby `jr t0` (x5).
        let mut off = len0 + len1;
        for _ in 0..4 {
            let Some((bi, ni)) = read_insn_bytes(ctx, target + off as u64) else {
                break;
            };
            let Some((ln, _, ctl)) = l.lift(&bi[..ni], target + off as u64) else {
                break;
            };
            if matches!(ctl, Some(Ctl::JumpReg(5, 0))) {
                return Some(16);
            }
            off += ln;
        }
        return None;
    }
    // `__riscv_save_2..12`: `addi sp, sp, -112 (or -64); li t1, k` -> frame = F - 16*k.
    if let [StmtKind::Assign(Loc::Reg(6), Expr::Const(k, _))] = stmts1.as_slice()
        && *k <= 6
    {
        let frame = neg_f - (*k as i64) * 16;
        if frame >= 16 {
            return Some(frame as u64);
        }
    }
    None
}

/// If `target` is a `-msave-restore` epilogue millicode stub (`__riscv_restore_N`),
/// return the number of stack bytes it deallocates before returning.
fn millicode_restore_frame(ctx: &Ctx, info: &Info, target: u64) -> Option<u64> {
    if let Some(n) = (ctx.name_at)(target)
        && let Some((false, frame)) = millicode_frame_from_name(&n, info.bits64)
    {
        return Some(frame);
    }
    // Stripped binary fallback: walk a straight-line chain of callee-saved
    // loads from `sp` and `addi sp, sp, +d` ending in `ret`.
    let mut l = Lifter::new(ctx, info);
    let mut off = 0u64;
    let mut frame = 0i64;
    let mut restored_ra = false;
    for _ in 0..32 {
        let (bi, ni) = read_insn_bytes(ctx, target + off)?;
        l.forget();
        let (ln, stmts, ctl) = l.lift(&bi[..ni], target + off)?;
        if matches!(ctl, Some(Ctl::Ret)) {
            return (frame > 0 && frame % 16 == 0 && restored_ra).then_some(frame as u64);
        }
        if ctl.is_some() {
            return None;
        }
        match stmts.as_slice() {
            [StmtKind::Assign(Loc::Reg(SP), Expr::Bin(BinOp::Add, lhs, rhs, _))]
                if matches!(**lhs, Expr::Loc(Loc::Reg(SP))) =>
            {
                let Expr::Const(d, _) = **rhs else {
                    return None;
                };
                let d = d as i64;
                if d <= 0 || d > 112 || d % 16 != 0 {
                    return None;
                }
                frame += d;
            }
            [StmtKind::Assign(Loc::Reg(r), Expr::Load(..))]
                if *r == RA || matches!(*r, 8 | 9 | 18..=27) =>
            {
                if *r == RA {
                    restored_ra = true;
                }
            }
            _ => return None,
        }
        off += ln as u64;
    }
    None
}

/// What the callee-saved registers (s0, s1, s2-s11) are given, in the
/// order of the code: (address, register, the constant or nothing known).
/// A jump table's address and a range check's bound are kept in them round
/// a loop, as Lua's `luaV_execute` keeps its dispatch table's
/// (`mips::fixed_regs`). Change 1109.
type Given = Vec<(u64, u8, Option<u64>)>;

fn given_regs(code: &[u8], start: u64, ctx: &Ctx, info: &Info) -> Given {
    let saved = |r: u8| matches!(r, 8 | 9 | 18..=27);
    let word = if info.bits64 { 8 } else { 4 };
    let mut l = Lifter::new(ctx, info);
    // What each register was last given, by address: an `addi` completes
    // the `lui` or `auipc` just before it.
    let mut last: HashMap<u8, Expr> = HashMap::default();
    let mut given: Given = Vec::new();
    let mut a = start;
    while let Some(b) = insn_at(code, start, a) {
        l.forget();
        let (len, kinds, _) = l.lift(b, a).unwrap_or((b.len(), Vec::new(), None));
        for k in kinds {
            let StmtKind::Assign(Loc::Reg(r), e) = k else { continue };
            let of_itself = e.count_loc(Loc::Reg(r)) > 0;
            let v = super::simplify::simplify(e.map(&mut |x| match x {
                Expr::Loc(Loc::Reg(q)) if last.contains_key(&q) => last[&q].clone(),
                x => x,
            }));
            let at = match &v {
                Expr::Global(g) | Expr::Const(g, _) => Some(*g),
                _ => None,
            };
            if saved(r) && !matches!(&v, Expr::Load(p, w, _) if *w == word && stack_slot(p)) {
                if of_itself
                    && at.is_some()
                    && let Some(i) = given.iter().rposition(|x| x.1 == r)
                {
                    given.remove(i);
                }
                given.push((a, r, at));
            }
            match at {
                Some(_) => last.insert(r, v),
                None => last.remove(&r),
            };
        }
        a += len.max(2) as u64;
    }
    given
}

/// Those registers' constants where the code before a jump at `pc` starts:
/// the last given before it, or the one address a register is ever given
/// (between two jumps it may hold something else for a while).
fn held_at(given: &Given, pc: u64) -> HashMap<u8, Expr> {
    let mut out = HashMap::default();
    for r in [8, 9].into_iter().chain(18..=27u8) {
        let mut set = given.iter().filter(|x| x.1 == r).filter_map(|x| x.2).filter(|a| *a >= 0x1000);
        let only = set.next().filter(|first| set.all(|x| x == *first));
        let last = given.iter().rfind(|x| x.1 == r && x.0 < pc).and_then(|x| x.2);
        if let Some(v) = last.or(only) {
            out.insert(r, if v < 0x1000 { Expr::Const(v, 8) } else { Expr::Global(v) });
        }
    }
    out
}

/// A place in the frame, by the stack or frame pointer.
fn stack_slot(p: &Expr) -> bool {
    *p == Expr::reg(SP) || matches!(p, Expr::Bin(BinOp::Add, b, o, _)
        if (**b == Expr::reg(SP) || **b == Expr::reg(FP)) && matches!(**o, Expr::Const(..)))
}

/// The targets of a table nothing checks the index of: clang's `switch`
/// with `default: __builtin_unreachable()`. `base` is where the table
/// starts, which its entries count from too, `first` where an index of 0
/// would have it (`lw a3, -20(a3)`: the cases start at 5). Entries are read
/// until one leads outside the function; one just past its end, or several
/// the same with an instruction of the function's after them, is a value
/// the code never switches on. (`x86.rs` reads its tables so too, change
/// 867.) Change 1111.
fn unchecked_table(
    code: &[u8],
    start: u64,
    first: u64,
    base: u64,
    l: &Lifter,
) -> Option<Vec<u64>> {
    let lead = base.checked_sub(first)?;
    if lead > 4 * 256 || !lead.is_multiple_of(4) || crate::switches::on("KIRE_RISCV_TABLES_CHECKED_ONLY") {
        return None;
    }
    let end = start + code.len() as u64;
    let inside = |t: u64| t >= start && t < end && t.is_multiple_of(2);
    let entry = |k: u64| {
        let off = l.read_i32(base + 4 * k)? as i64;
        Some(l.mask_addr(base.wrapping_add(off as u64)))
    };
    let mut starts = crate::hmap::HashSet::default();
    let mut a = start;
    while let Some(b) = insn_at(code, start, a) {
        starts.insert(a);
        a += b.len() as u64;
    }
    let case = |k: u64| entry(k).is_some_and(|t| starts.contains(&t));
    let mut ts = vec![super::TABLE_HOLE; lead as usize / 4];
    let holes = ts.len();
    for k in 0..1024 {
        let Some(t) = entry(k) else { break };
        if inside(t) {
            if !starts.contains(&t) {
                break;
            }
            ts.push(t);
            continue;
        }
        let padding = t >= end && t - end < 16;
        let same = (k + 1..k + 256).find(|&j| entry(j) != Some(t));
        if padding && ((1..=2).any(|j| case(k + j)) || same.is_some_and(case)) {
            ts.push(super::TABLE_HOLE);
            continue;
        }
        break;
    }
    // (One case is no switch.)
    let cases = ts[holes..].iter().filter(|t| **t != super::TABLE_HOLE).count();
    (cases > 1).then_some(ts)
}

/// Recover a RISC-V `jr reg` jump table by symbolically tracking up to 24
/// instructions before `pc` (handles both PIC 32-bit table-relative offsets
/// `base + *(int32_t*)(base + idx * 4)` and absolute pointer tables
/// `*(ptr*)(base + idx * ptr_size)`).
///
/// Its instructions are read from some way back, as if nothing jumped in
/// between: where something does (zlib's `inflateBack`, a loop around its
/// `switch`, entered with `mode` set to a number), the index is that
/// number, and no table. Then from nearer. Change 1112,
/// `KIRE_RISCV_TABLES_FROM_FAR`.
fn jump_table(
    code: &[u8],
    start: u64,
    pc: u64,
    reg: u8,
    ctx: &Ctx,
    info: &Info,
    given: &mut Option<Given>,
) -> Option<(Vec<u64>, super::TableSize)> {
    let near: &[u64] = if crate::switches::on("KIRE_RISCV_TABLES_FROM_FAR") { &[24] } else { &[24, 16, 12, 10, 8, 7, 6] };
    near.iter().find_map(|&back| jump_table_back(code, start, pc, reg, ctx, info, given, back))
}

#[allow(clippy::too_many_arguments)]
fn jump_table_back(
    code: &[u8],
    start: u64,
    pc: u64,
    reg: u8,
    ctx: &Ctx,
    info: &Info,
    given: &mut Option<Given>,
    back: u64,
) -> Option<(Vec<u64>, super::TableSize)> {
    let fixed = if crate::switches::on("KIRE_RISCV_FIXED_BASE_OFF") {
        HashMap::default()
    } else {
        held_at(given.get_or_insert_with(|| given_regs(code, start, ctx, info)), pc)
    };
    let from = pc.saturating_sub(back * 4).max(start);
    // Align `from` to a valid instruction boundary inside `code`.
    let mut scan = start;
    let mut addrs = Vec::new();
    while scan < pc {
        let Some(b) = insn_at(code, start, scan) else {
            break;
        };
        if scan >= from {
            addrs.push(scan);
        }
        scan += b.len() as u64;
    }
    let mut l = Lifter::new(ctx, info);
    let mut regs: HashMap<u8, Expr> = fixed.clone();
    let mut bound: Option<(Expr, u64)> = None;
    let subst = |e: &Expr, regs: &HashMap<u8, Expr>| -> Expr {
        super::simplify::simplify(e.clone().map(&mut |x| match x {
            Expr::Loc(Loc::Reg(r)) if regs.contains_key(&r) => regs[&r].clone(),
            x => x,
        }))
    };
    for a in addrs {
        let Some(b) = insn_at(code, start, a) else {
            break;
        };
        l.forget();
        let (_, kinds, ctl) = l.lift(b, a).unwrap_or((b.len(), Vec::new(), None));
        for k in kinds {
            if let StmtKind::Assign(Loc::Reg(r), e) = k
                && !fixed.contains_key(&r)
            {
                let v = subst(&e, &regs);
                regs.insert(r, v);
            }
        }
        if let Some(Ctl::Branch(c, _)) = ctl {
            let c = subst(&c, &regs);
            let check = match &c {
                Expr::Cmp(CmpOp::Ugt, i, n, _) => match **n {
                    Expr::Const(v, _) => Some(((**i).clone(), v.saturating_add(1))),
                    _ => None,
                },
                Expr::Cmp(CmpOp::Uge, i, n, _) => match **n {
                    Expr::Const(v, _) => Some(((**i).clone(), v)),
                    _ => None,
                },
                Expr::Cmp(CmpOp::Ult, n, i, _) => match **n {
                    Expr::Const(v, _) => Some(((**i).clone(), v.saturating_add(1))),
                    _ => None,
                },
                Expr::Cmp(CmpOp::Ule, n, i, _) => match **n {
                    Expr::Const(v, _) => Some(((**i).clone(), v)),
                    _ => None,
                },
                _ => None,
            };
            if let Some((i, n)) = check {
                bound = Some((i, n));
            }
        }
    }
    let target = subst(&Expr::reg(reg), &regs);
    let ptr_w = if info.bits64 { 8u8 } else { 4u8 };
    // Pattern 1 (PIC): `base_add + sext(load(table + idx * 4, 4))` or `base_add + load(...)`
    // Pattern 2 (abs): `load(table + idx * ptr_w, ptr_w)`
    fn unwrap_sext(e: &Expr) -> &Expr {
        match e {
            Expr::Sext(inner, 4, 8) => inner,
            _ => e,
        }
    }
    let (load, rel_base) = match &target {
        Expr::Bin(BinOp::Add, x, y, _) => match (unwrap_sext(x), unwrap_sext(y)) {
            (Expr::Global(b) | Expr::Const(b, _), ld @ Expr::Load(_, 4, _))
            | (ld @ Expr::Load(_, 4, _), Expr::Global(b) | Expr::Const(b, _)) => (ld, Some(*b)),
            _ => return None,
        },
        ld @ Expr::Load(_, sz, _) if *sz == ptr_w => (ld, None),
        _ => return None,
    };
    let Expr::Load(addr, elem_sz, _) = load else {
        return None;
    };
    let Expr::Bin(BinOp::Add, p, q, _) = &**addr else {
        return None;
    };
    // (`lw a3, -20(a3)`, the cases from 5 on: `(table + i * 4) - 20`.)
    let (table_base, scaled) = match (&**p, &**q) {
        (Expr::Bin(BinOp::Add, x, y, _), Expr::Const(c, _))
            if let (Expr::Global(b), i) | (i, Expr::Global(b)) = (&**x, &**y) =>
        {
            (b.wrapping_add(*c), i)
        }
        (Expr::Global(b) | Expr::Const(b, _), s) | (s, Expr::Global(b) | Expr::Const(b, _)) => {
            (*b, s)
        }
        _ => return None,
    };
    let shift_want = if *elem_sz == 8 { 3u64 } else { 2u64 };
    let mul_want = *elem_sz as u64;
    let index = match scaled {
        Expr::Bin(BinOp::Shl, i, k, _) if matches!(**k, Expr::Const(s, _) if s == shift_want) => {
            (**i).clone()
        }
        Expr::Bin(BinOp::Mul, i, k, _) if matches!(**k, Expr::Const(m, _) if m == mul_want) => {
            (**i).clone()
        }
        // (`(x & 127) << 3` made `(x << 3) & 1016`.)
        Expr::Bin(BinOp::And, ..) => scaled.clone(),
        _ => return None,
    };
    // No range check: as many as the index's mask has (`goto
    // *disptab[op & 127]`), to the first that leads outside the function.
    let mut narrow = &index;
    while let Expr::Zext(x, ..) | Expr::Sext(x, ..) = narrow {
        narrow = x;
    }
    let masked = match narrow {
        Expr::Bin(BinOp::And, _, m, _) => match **m {
            Expr::Const(m, _) if index == *scaled => Some((m >> shift_want) + 1),
            Expr::Const(m, _) => Some(m + 1),
            _ => None,
        },
        _ => None,
    }
    .filter(|n| n.is_power_of_two() && !crate::switches::on("KIRE_RISCV_FIXED_BASE_OFF"));
    let (n, guessed) = match (&bound, masked) {
        (_, Some(n)) => (n, true),
        (Some((_, n)), None) => (*n, false),
        // (Each entry from the table's own start, which says where it is.)
        (None, None) if let Some(base) = rel_base => {
            let ts = unchecked_table(code, start, table_base, base, &l)?;
            return Some((ts, super::TableSize::Guessed));
        }
        _ => return None,
    };
    if n == 0 || n > 4096 {
        return None;
    }
    let end = start + code.len() as u64;
    let mut ts = Vec::with_capacity(n as usize);
    for k in 0..n {
        let entry_addr = table_base + (*elem_sz as u64) * k;
        let t = match rel_base {
            Some(base) => {
                let off = l.read_i32(entry_addr)? as i64;
                l.mask_addr(base.wrapping_add(off as u64))
            }
            None => l.read_ptr(entry_addr)?,
        };
        if !(t >= start && t < end && t.is_multiple_of(2)) {
            if guessed && ts.len() > 1 {
                return Some((ts, super::TableSize::Guessed));
            }
            return None;
        }
        ts.push(t);
    }
    Some((ts, super::TableSize::Bound))
}

/// Discover reachable RISC-V instructions from `start` and `roots`.
pub fn discover(code: &[u8], start: u64, ctx: &Ctx, info: &Info, roots: &[u64]) -> Decoded {
    let end = start + code.len() as u64;
    let inside = |a: u64| a >= start && a < end;
    let mut d = Decoded {
        insns: BTreeMap::new(),
        leaders: BTreeSet::from([start]),
        tables: HashMap::default(),
        targets: BTreeSet::new(),
        sizes: HashMap::default(),
    };
    let mut lifter = Lifter::new(ctx, info);
    let mut given: Option<Given> = None;
    let mut work: Vec<u64> = roots.iter().rev().copied().filter(|&r| inside(r)).collect();
    for &r in &work {
        d.leaders.insert(r);
        d.targets.insert(r);
    }
    work.push(start);
    while let Some(mut pc) = work.pop() {
        lifter.forget();
        loop {
            if !inside(pc) || d.insns.contains_key(&pc) {
                break;
            }
            let Some(b) = insn_at(code, start, pc) else {
                break;
            };
            let len = b.len();
            if d.leaders.contains(&pc) {
                lifter.forget();
            }
            let raw = if len == 2 {
                u16::from_le_bytes([b[0], b[1]]) as u32
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            };
            if decodes_with(b, info.bits64, info.exts).is_none()
                && !(len == 4 && is_custom_opcode(raw))
                && unknown_insn(b).is_none()
            {
                break;
            }
            d.insns.insert(pc, (raw, len as u8));
            let ctl = lifter.lift(b, pc).and_then(|(_, _, c)| c);
            let next = pc + len as u64;
            match ctl {
                None => {}
                Some(Ctl::Jump(t)) => {
                    if inside(t) {
                        d.leaders.insert(t);
                        d.targets.insert(t);
                        work.push(t);
                    }
                    break;
                }
                Some(Ctl::Branch(_, t)) => {
                    if inside(t) {
                        d.leaders.insert(t);
                        d.targets.insert(t);
                        work.push(t);
                    }
                    d.leaders.insert(next);
                }
                Some(Ctl::Call(t, rd)) => {
                    if millicode_save_frame(ctx, info, t, rd).is_none() && noreturn(ctx, t) {
                        break;
                    }
                }
                Some(Ctl::CallReg(r, off, rd)) => {
                    let known_target = match lifter.gpr(r as u32) {
                        Expr::Global(g) | Expr::Const(g, _) => {
                            let t = lifter.mask_addr(g.wrapping_add(off as u64));
                            (ctx.is_code)(t).then_some(t)
                        }
                        _ => None,
                    };
                    if known_target.is_some_and(|t| {
                        millicode_save_frame(ctx, info, t, rd).is_none() && noreturn(ctx, t)
                    }) || noreturn_slot(ctx, lifter.slot(r))
                    {
                        break;
                    }
                }
                Some(Ctl::JumpReg(r, off)) => {
                    if off == 0
                        && let Some((ts, size)) = jump_table(code, start, pc, r, ctx, info, &mut given)
                    {
                        for &t in &ts {
                            if inside(t) {
                                d.leaders.insert(t);
                                d.targets.insert(t);
                                work.push(t);
                            }
                        }
                        d.sizes.insert(pc, (size, ts.len()));
                        d.tables.insert(pc, ts);
                    } else if let Expr::Global(g) | Expr::Const(g, _) = lifter.gpr(r as u32) {
                        let t = lifter.mask_addr(g.wrapping_add(off as u64));
                        if inside(t) {
                            d.leaders.insert(t);
                            d.targets.insert(t);
                            work.push(t);
                        }
                    }
                    break;
                }
                Some(Ctl::Ret) | Some(Ctl::Stop) => break,
            }
            pc = next;
        }
    }
    d
}

/// Lift discovered RISC-V instructions into IR basic blocks.
pub fn lift(d: &Decoded, ctx: &Ctx, info: &Info, start: u64) -> Vec<Block> {
    let mut lifter = Lifter::new(ctx, info);
    let mut blocks = super::lift::Blocks::default();
    let (clobbers, arg_regs) = call_regs();
    let make_call = |callee: Callee, tail: bool| StmtKind::Call {
        ret: Some(Loc::Reg(A0)),
        ret2: Some(Loc::Reg(A1)),
        callee,
        args: Vec::new(),
        clobbers: clobbers.clone(),
        arg_regs: arg_regs.clone(),
        tail,
        hints: Default::default(),
    };
    let mut runs_on = false;
    for (&a, &(raw, len)) in &d.insns {
        if blocks.starts_at(a, &d.leaders) {
            blocks.start(a, true);
            if !runs_on || d.targets.contains(&a) || a == start {
                lifter.forget();
            }
        }
        runs_on = true;
        let bytes_buf = raw.to_le_bytes();
        let bytes = &bytes_buf[..len as usize];
        let asm = || StmtKind::Asm {
            text: if len == 2 {
                format!("/* {raw:04x} */")
            } else {
                format!("/* {raw:08x} */")
            },
            reads: Vec::new(),
            writes: Vec::new(),
        };
        let (kinds, ctl) = match lifter.lift(bytes, a) {
            Some((_, k, c)) => (k, c),
            None => (vec![asm()], None),
        };
        let next = a + len as u64;
        let next_known = d.insns.contains_key(&next);
        let mut v: Vec<Stmt> = kinds.into_iter().map(|k| Stmt::new(k, a)).collect();
        let Some(ctl) = ctl else {
            blocks.add(a, v, false, next, next_known);
            continue;
        };
        let resolve_reg = |lifter: &mut Lifter, r: u8, off: i64| -> Option<u64> {
            match lifter.gpr(r as u32) {
                Expr::Global(g) | Expr::Const(g, _) => {
                    let t = lifter.mask_addr(g.wrapping_add(off as u64));
                    (t != 0 && (ctx.is_code)(t)).then_some(t)
                }
                _ => None,
            }
        };
        runs_on = matches!(ctl, Ctl::Branch(..));
        match ctl {
            Ctl::Branch(c, t) => {
                v.push(Stmt::new(StmtKind::Branch(c, t, next), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::Jump(t) => {
                if d.insns.contains_key(&t) {
                    v.push(Stmt::new(StmtKind::Jump(t), a));
                    blocks.add(a, v, false, next, next_known);
                } else if let Some(frame) = millicode_restore_frame(ctx, info, t) {
                    v.push(Stmt::new(
                        StmtKind::Assign(
                            Loc::Reg(SP),
                            Expr::bin(BinOp::Add, Expr::reg(SP), Expr::c(frame, lifter.w), lifter.w),
                        ),
                        a,
                    ));
                    v.push(Stmt::new(StmtKind::Return(None), a));
                    blocks.add(a, v, false, next, next_known);
                } else {
                    // Jump outside this function's body -> tail call.
                    v.push(Stmt::new(make_call(Callee::Addr(t), true), a));
                    blocks.add(a, v, false, next, next_known);
                }
            }
            Ctl::Call(t, rd) => {
                if let Some(frame) = millicode_save_frame(ctx, info, t, rd) {
                    v.push(Stmt::new(
                        StmtKind::Assign(
                            Loc::Reg(SP),
                            Expr::bin(BinOp::Sub, Expr::reg(SP), Expr::c(frame, lifter.w), lifter.w),
                        ),
                        a,
                    ));
                    runs_on = true;
                    blocks.add(a, v, false, next, next_known);
                } else {
                    v.push(Stmt::new(make_call(Callee::Addr(t), false), a));
                    blocks.add(a, v, noreturn(ctx, t), next, next_known);
                }
            }
            Ctl::CallReg(r, off, rd) => {
                let slot = lifter.slot(r);
                if let Some(t) = resolve_reg(&mut lifter, r, off)
                    && let Some(frame) = millicode_save_frame(ctx, info, t, rd)
                {
                    v.push(Stmt::new(
                        StmtKind::Assign(
                            Loc::Reg(SP),
                            Expr::bin(BinOp::Sub, Expr::reg(SP), Expr::c(frame, lifter.w), lifter.w),
                        ),
                        a,
                    ));
                    runs_on = true;
                    blocks.add(a, v, false, next, next_known);
                } else {
                    let (callee, nr) = if let Some(t) = resolve_reg(&mut lifter, r, off) {
                        (Callee::Addr(t), noreturn(ctx, t))
                    } else if off == 0
                        && let Some(n) = slot.and_then(|s| (ctx.slot_name)(s))
                    {
                        (Callee::Named(n), noreturn_slot(ctx, slot))
                    } else {
                        let target = if off == 0 {
                            Expr::reg(r)
                        } else {
                            Expr::bin(BinOp::Add, Expr::reg(r), Expr::c(off as u64, lifter.w), lifter.w)
                        };
                        (Callee::Ptr(target), noreturn_slot(ctx, slot))
                    };
                    v.push(Stmt::new(make_call(callee, false), a));
                    blocks.add(a, v, nr, next, next_known);
                }
            }
            Ctl::Ret => {
                v.push(Stmt::new(StmtKind::Return(None), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r, off) if off == 0 && d.tables.contains_key(&a) => {
                v.push(Stmt::new(
                    StmtKind::IndirectJump(Expr::reg(r), d.tables[&a].clone()),
                    a,
                ));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r, off) => {
                let slot = lifter.slot(r);
                if let Some(t) = resolve_reg(&mut lifter, r, off) {
                    if d.insns.contains_key(&t) {
                        v.push(Stmt::new(StmtKind::Jump(t), a));
                    } else if let Some(frame) = millicode_restore_frame(ctx, info, t) {
                        v.push(Stmt::new(
                            StmtKind::Assign(
                                Loc::Reg(SP),
                                Expr::bin(BinOp::Add, Expr::reg(SP), Expr::c(frame, lifter.w), lifter.w),
                            ),
                            a,
                        ));
                        v.push(Stmt::new(StmtKind::Return(None), a));
                    } else {
                        v.push(Stmt::new(make_call(Callee::Addr(t), true), a));
                    }
                } else if off == 0
                    && let Some(n) = slot.and_then(|s| (ctx.slot_name)(s))
                {
                    v.push(Stmt::new(make_call(Callee::Named(n), true), a));
                } else {
                    let target = if off == 0 {
                        Expr::reg(r)
                    } else {
                        Expr::bin(BinOp::Add, Expr::reg(r), Expr::c(off as u64, lifter.w), lifter.w)
                    };
                    v.push(Stmt::new(make_call(Callee::Ptr(target), true), a));
                }
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::Stop => {
                v.push(Stmt::new(StmtKind::NoReturn, a));
                blocks.add(a, v, false, next, next_known);
            }
        }
        if !runs_on {
            lifter.forget();
        }
    }
    blocks.finish()
}

#[cfg(test)]
mod tests {
    use crate::model::Obj;

    fn build_rv64_elf(text: &[u8], text_vma: u64, rodata: &[u8], rodata_vma: u64) -> Vec<u8> {
        let shstrtab: &[u8] = b"\0.text\0.rodata\0.shstrtab\0";
        let text_off = 64u64;
        let ro_off = (text_off + text.len() as u64 + 7) & !7;
        let shstr_off = ro_off + rodata.len() as u64;
        let shdr_off = (shstr_off + shstrtab.len() as u64 + 7) & !7;
        let mut elf = vec![0u8; shdr_off as usize + 4 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&text_vma.to_le_bytes());
        elf[40..48].copy_from_slice(&shdr_off.to_le_bytes());
        elf[48..52].copy_from_slice(&0x5u32.to_le_bytes()); // RVC | double-float ABI
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&4u16.to_le_bytes());
        elf[62..64].copy_from_slice(&3u16.to_le_bytes());
        elf[text_off as usize..text_off as usize + text.len()].copy_from_slice(text);
        elf[ro_off as usize..ro_off as usize + rodata.len()].copy_from_slice(rodata);
        elf[shstr_off as usize..shstr_off as usize + shstrtab.len()].copy_from_slice(shstrtab);
        // .text
        let s1 = shdr_off as usize + 64;
        elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes());
        elf[s1 + 16..s1 + 24].copy_from_slice(&text_vma.to_le_bytes());
        elf[s1 + 24..s1 + 32].copy_from_slice(&text_off.to_le_bytes());
        elf[s1 + 32..s1 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        elf[s1 + 48..s1 + 56].copy_from_slice(&2u64.to_le_bytes());
        // .rodata (SHF_ALLOC=2)
        let s2 = shdr_off as usize + 128;
        elf[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
        elf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf[s2 + 8..s2 + 16].copy_from_slice(&2u64.to_le_bytes());
        elf[s2 + 16..s2 + 24].copy_from_slice(&rodata_vma.to_le_bytes());
        elf[s2 + 24..s2 + 32].copy_from_slice(&ro_off.to_le_bytes());
        elf[s2 + 32..s2 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        elf[s2 + 48..s2 + 56].copy_from_slice(&4u64.to_le_bytes());
        // .shstrtab
        let s3 = shdr_off as usize + 192;
        elf[s3..s3 + 4].copy_from_slice(&15u32.to_le_bytes());
        elf[s3 + 4..s3 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[s3 + 24..s3 + 32].copy_from_slice(&shstr_off.to_le_bytes());
        elf[s3 + 32..s3 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        elf[s3 + 48..s3 + 56].copy_from_slice(&1u64.to_le_bytes());
        elf
    }

    #[test]
    fn decompiles_rv64gc_loop_and_pic_switch() {
        // Function 1 at 0x1000: sum_array(const int *a0, int a1)
        //   blez a1, +0x1a (0x101a)
        //   c.slli a1, 2
        //   c.mv a5, a0
        //   add a3, a0, a1
        //   c.li a0, 0
        // loop (0x100e):
        //   c.lw a4, 0(a5)
        //   c.addi a5, 4
        //   c.addw a0, a4
        //   bne a5, a3, -6 (0x100e)
        //   c.ret
        // zero (0x101a):
        //   c.li a0, 0
        //   c.ret
        let mut text = Vec::new();
        text.extend_from_slice(&0x00b0_5d63u32.to_le_bytes()); // blez a1, +0x1a
        text.extend_from_slice(&0x058au16.to_le_bytes()); // slli a1, a1, 2
        text.extend_from_slice(&0x87aau16.to_le_bytes()); // mv a5, a0
        text.extend_from_slice(&0x00b5_06b3u32.to_le_bytes()); // add a3, a0, a1
        text.extend_from_slice(&0x4501u16.to_le_bytes()); // li a0, 0
        text.extend_from_slice(&0x4398u16.to_le_bytes()); // lw a4, 0(a5)
        text.extend_from_slice(&0x0791u16.to_le_bytes()); // addi a5, a5, 4
        text.extend_from_slice(&0x9d39u16.to_le_bytes()); // addw a0, a0, a4
        text.extend_from_slice(&0xfed7_9de3u32.to_le_bytes()); // bne a5, a3, -6
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret
        text.extend_from_slice(&0x4501u16.to_le_bytes()); // li a0, 0
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret

        // Function 2 at 0x1020: 4-case PIC jump-table switch
        while text.len() < 0x20 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }
        let sw_start = 0x1020u64;
        // 0x1020: li a5, 3              (0x478d)
        // 0x1022: bltu a5, a0, +0x24    (-> 0x1046 default)
        // 0x1026: auipc a4, 0           (a4 = 0x1026)
        // 0x102a: addi a4, a4, 0x1da    (a4 = 0x1200 rodata table)
        // 0x102e: slli a0, a0, 2        (0x050a)
        // 0x1030: add a0, a0, a4        (0x953a)
        // 0x1032: lw a5, 0(a0)          (0x411c)
        // 0x1034: add a5, a5, a4        (0x97ba)
        // 0x1036: jr a5                 (0x8782)
        // 0x1038: li a0, 10; ret        (case 0)
        // 0x103c: li a0, 20; ret        (case 1)
        // 0x1040: li a0, 30; ret        (case 2)
        // 0x1044: li a0, 31; ret        (case 3) -> wait, 2 bytes each: 0x1038, 0x103c, 0x1040, 0x1044, default 0x1048!
        let bltu = {
            // bltu a5(15), a0(10), +0x26 (0x1022 + 0x26 = 0x1048)
            let off: u32 = 0x26;
            (((off >> 12) & 1) << 31)
                | (((off >> 5) & 0x3f) << 25)
                | (10 << 20)
                | (15 << 15)
                | (6 << 12)
                | (((off >> 1) & 0xf) << 8)
                | (((off >> 11) & 1) << 7)
                | 0x63
        };
        text.extend_from_slice(&0x478du16.to_le_bytes()); // li a5, 3
        text.extend_from_slice(&bltu.to_le_bytes()); // bltu a5, a0, 0x1048
        text.extend_from_slice(&0x0000_0717u32.to_le_bytes()); // auipc a4, 0 (0x1026)
        text.extend_from_slice(&0x1da7_0713u32.to_le_bytes()); // addi a4, a4, 0x1da (-> 0x1200)
        text.extend_from_slice(&0x050au16.to_le_bytes()); // slli a0, a0, 2
        text.extend_from_slice(&0x953au16.to_le_bytes()); // add a0, a0, a4
        text.extend_from_slice(&0x411cu16.to_le_bytes()); // lw a5, 0(a0)
        text.extend_from_slice(&0x97bau16.to_le_bytes()); // add a5, a5, a4
        text.extend_from_slice(&0x8782u16.to_le_bytes()); // jr a5
        // Cases at 0x1038, 0x103c, 0x1040, 0x1044; default at 0x1048:
        text.extend_from_slice(&0x4529u16.to_le_bytes()); // li a0, 10
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret
        text.extend_from_slice(&0x4551u16.to_le_bytes()); // li a0, 20
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret
        text.extend_from_slice(&0x4579u16.to_le_bytes()); // li a0, 30
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret
        text.extend_from_slice(&0x457du16.to_le_bytes()); // li a0, 31
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret
        text.extend_from_slice(&0x557du16.to_le_bytes()); // li a0, -1
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret

        let table_base = 0x1200i64;
        let mut rodata = Vec::new();
        for target in [0x1038i64, 0x103c, 0x1040, 0x1044] {
            rodata.extend_from_slice(&((target - table_base) as i32).to_le_bytes());
        }

        let elf = build_rv64_elf(&text, 0x1000, &rodata, table_base as u64);
        let obj = Obj::parse("rv64_test.elf", &elf).expect("parse rv64");
        let ctx = crate::decompile::context_with(&obj, Box::new(|_| None), Vec::new());

        let sum_c = crate::decompile::decompile(&obj, &ctx, 0x1000, 0x1e, "sum_array")
            .expect("decompile sum")
            .text;
        assert!(sum_c.contains("do {"), "{sum_c}");
        assert!(sum_c.contains("return"), "{sum_c}");

        let sw_c = crate::decompile::decompile(&obj, &ctx, sw_start, 0x2c, "dispatch")
            .expect("decompile switch")
            .text;
        assert!(sw_c.contains("switch ("), "{sw_c}");
        assert!(sw_c.contains("case 0:"), "{sw_c}");
        assert!(sw_c.contains("case 3:"), "{sw_c}");
        assert!(sw_c.contains("return 31;"), "{sw_c}");
        assert!(sw_c.contains("return -1;"), "{sw_c}");
    }

    #[test]
    fn handles_stripped_save_restore_millicode() {
        // Function at 0x1000:
        //   jal t0, +0x10 (0x1010 = __riscv_save_0, stripped)
        //   c.mv s0, a0       (0x842a)
        //   c.addw s0, a1     (0x9c2d)
        //   c.mv a0, s0       (0x8522)
        //   c.j +0x12 (0x1018 = __riscv_restore_0, stripped)
        // Stub __riscv_save_0 at 0x1010 (8 bytes):
        //   addi sp, sp, -16  (0x1141)
        //   sd s0, 0(sp)      (0xe022)
        //   sd ra, 8(sp)      (0xe406)
        //   jr t0             (0x8282)
        // Stub __riscv_restore_0 at 0x1018 (8 bytes, right at end of .text):
        //   ld s0, 0(sp)      (0x6402)
        //   ld ra, 8(sp)      (0x60a2)
        //   addi sp, sp, 16   (0x0141)
        //   ret               (0x8082)
        let mut text = Vec::new();
        // jal x5 (t0), +0x10: imm=0x10 -> bit[4]=1 -> imm[10:1]=0x008 -> <<21 = 0x01000000 | (5<<7) | 0x6f
        let jal_t0_10: u32 = (0x8 << 21) | (5 << 7) | 0x6f;
        text.extend_from_slice(&jal_t0_10.to_le_bytes()); // 0x1000..0x1004
        text.extend_from_slice(&0x842au16.to_le_bytes()); // 0x1004: mv s0, a0
        text.extend_from_slice(&0x9c2du16.to_le_bytes()); // 0x1006: addw s0, a1
        text.extend_from_slice(&0x8522u16.to_le_bytes()); // 0x1008: mv a0, s0
        // jal x0, +0xe (0x100a + 0xe = 0x1018): imm[10:1]=7 -> <<21 | 0x6f
        let j_1018: u32 = (7 << 21) | 0x6f;
        text.extend_from_slice(&j_1018.to_le_bytes()); // 0x100a..0x100e
        text.extend_from_slice(&0x0001u16.to_le_bytes()); // 0x100e: nop pad
        // 0x1010: __riscv_save_0
        text.extend_from_slice(&0x1141u16.to_le_bytes());
        text.extend_from_slice(&0xe022u16.to_le_bytes());
        text.extend_from_slice(&0xe406u16.to_le_bytes());
        text.extend_from_slice(&0x8282u16.to_le_bytes());
        // 0x1018: __riscv_restore_0
        text.extend_from_slice(&0x6402u16.to_le_bytes());
        text.extend_from_slice(&0x60a2u16.to_le_bytes());
        text.extend_from_slice(&0x0141u16.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes());

        let elf = build_rv64_elf(&text, 0x1000, &[], 0x2000);
        let obj = Obj::parse("rv64_sr.elf", &elf).expect("parse");
        let ctx = crate::decompile::context_with(&obj, Box::new(|_| None), Vec::new());
        let c = crate::decompile::decompile(&obj, &ctx, 0x1000, 0x0e, "add_sr")
            .expect("decompile")
            .text;
        assert!(!c.contains("sub_1010"), "save stub leaked as call:\n{c}");
        assert!(!c.contains("sub_1018"), "restore stub leaked as tail call:\n{c}");
        assert!(c.contains("return"), "{c}");
        assert!(c.contains('+'), "{c}");
    }

    #[test]
    fn vendor_instructions_and_unknown_custom_fallback() {
        // Function 1 at 0x1000: unknown custom-1 (0x2b) in the middle, followed
        // by `addi a0, a0, 7; ret`. Discovery must NOT truncate at custom-1.
        let mut text = Vec::new();
        // custom-1 opcode 0x2b, rd=a0(10), rs1=a0(10), funct3=0, funct7=0x15
        let unknown_custom1: u32 = (0x15 << 25) | (10 << 15) | (10 << 7) | 0x2b;
        let addi_7: u32 = (7 << 20) | (10 << 15) | (10 << 7) | 0x13;
        text.extend_from_slice(&unknown_custom1.to_le_bytes());
        text.extend_from_slice(&addi_7.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret

        // Function 2 at 0x1010: T-Head `th.addsl a0, a0, a1, 2; ret`
        while text.len() < 0x10 {
            text.extend_from_slice(&0x0001u16.to_le_bytes());
        }
        // th.addsl a0(10), a0(10), a1(11), 2 -> (2<<25) | (11<<20) | (10<<15) | (1<<12) | (10<<7) | 0x0b
        let th_addsl: u32 = (2 << 25) | (11 << 20) | (10 << 15) | (1 << 12) | (10 << 7) | 0x0b;
        text.extend_from_slice(&th_addsl.to_le_bytes());
        text.extend_from_slice(&0x8082u16.to_le_bytes()); // ret

        let elf = build_rv64_elf(&text, 0x1000, &[], 0x2000);
        let obj = Obj::parse("rv64_vendor.elf", &elf).expect("parse");
        obj.apply_riscv_ext_options(&["xthead".into()]);
        let ctx = crate::decompile::context_with(&obj, Box::new(|_| None), Vec::new());

        let c1 = crate::decompile::decompile(&obj, &ctx, 0x1000, 0x0a, "with_custom")
            .expect("decompile custom fallback")
            .text;
        assert!(c1.contains("custom1"), "expected custom1 asm:\n{c1}");
        assert!(c1.contains("+ 7"), "code after custom1 was truncated:\n{c1}");
        assert!(c1.contains("return"), "ret after custom1 was truncated:\n{c1}");

        let c2 = crate::decompile::decompile(&obj, &ctx, 0x1010, 0x06, "th_indexed")
            .expect("decompile xthead")
            .text;
        assert!(c2.contains("return"), "{c2}");
        assert!(c2.contains("<< 2") || c2.contains("* 4"), "{c2}");
    }
}
