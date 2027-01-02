//! 32-bit MIPS (o32): a function's code found from its entry, and lifted
//! from what `isa/mips.isa` says each instruction does (`=> ...`, through
//! `crate::disasm::mips::Sem`). What the description can't say is here:
//! delay slots (the instruction after a branch runs before it lands),
//! `$gp` (the GOT's middle, the same in every function: a constant), the
//! GOT's local entries (addresses: read), the o32 convention.

use std::collections::{BTreeMap, BTreeSet};

use crate::hmap::HashMap;

use super::Ctx;
use super::ir::{BinOp, Block, Callee, CmpOp, Expr, Loc, Stmt, StmtKind};
use crate::disasm::mips::{Sem, has_delay, lift_word};
use crate::model::Obj;

pub const GP: u8 = 28;
pub const SP: u8 = 29;
pub const FP: u8 = 30;
pub const RA: u8 = 31;
pub const T9: u8 = 25;
pub const HI: u8 = 32;
pub const LO: u8 = 33;
/// The FPU's condition codes $fcc0..7.
pub const FCC0: u8 = 34;
/// Doubles: $f0/$f1 is D0, $f2/$f3 is D0 + 1, ... (o32's 32-bit FPU):
/// the vector registers (`simplify::VEC_BASE`), as ARM's d0-d31 are
/// (numbered clear of the x87 registers' 72..79).
pub const D0: u8 = 112;
/// $f0..$f31 as singles (32 bits each): above the vector registers, as
/// ARM's s0-s31 are.
pub const F0: u8 = D0 + 32;

const NAMES: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

pub fn reg_name(r: u8, _w: u8) -> String {
    match r {
        0..=31 => NAMES[r as usize].to_string(),
        HI => "hi".into(),
        LO => "lo".into(),
        r if (FCC0..FCC0 + 8).contains(&r) => format!("fcc{}", r - FCC0),
        r if (F0..F0 + 32).contains(&r) => format!("f{}", r - F0),
        r if (D0..D0 + 16).contains(&r) => format!("d{}", 2 * (r - D0)),
        r => format!("r{r}"),
    }
}

/// Registers a call may change (o32: at, v0-v1, a0-a3, t0-t9, ra, hi, lo,
/// the condition codes, $f0-$f19), and the ones arguments are passed in
/// (a0-a3; $f12 and $f14 for floating point).
pub fn call_regs() -> (Vec<Loc>, Vec<Loc>) {
    let clobbers = (1..=15u8)
        .chain([24, 25, RA, HI, LO])
        .chain(FCC0..FCC0 + 8)
        .chain((0..20).map(|f| F0 + f))
        .chain((0..10).map(|d| D0 + d))
        .map(Loc::Reg)
        .collect();
    let args = (4..8u8).map(Loc::Reg).collect();
    (clobbers, args)
}

/// What a MIPS program's functions share: its ISA level and byte order,
/// `$gp` (the GOT's address + 0x7ff0), and its GOT's local entries
/// (addresses the loader adjusts: read from the file).
#[derive(Clone, Debug)]
pub struct Info {
    pub level: usize,
    pub big: bool,
    pub gp: Option<u64>,
    /// The GOT's local entries: from, to.
    pub local_got: (u64, u64),
    /// Its global entries: from, to (each names a dynamic symbol).
    pub global_got: (u64, u64),
    /// Global entries for symbols the program defines: their addresses
    /// (what the loader puts there).
    pub got_defined: HashMap<u64, u64>,
}

/// The dynamic section's values by tag (MIPS: the GOT's layout).
/// Falls back to `PT_DYNAMIC` program headers when section headers are stripped
/// (e.g. `sstrip`ped OpenWrt router firmware).
fn dynamic_tags(obj: &Obj) -> Vec<(u32, u32)> {
    let Some(object::File::Elf32(f)) = &obj.file else {
        return Vec::new();
    };
    let e = f.endian();
    let mut out = Vec::new();
    use object::read::elf::{Dyn, ProgramHeader, SectionHeader};
    for s in f.elf_section_table().iter() {
        if s.sh_type(e) != object::elf::SHT_DYNAMIC {
            continue;
        }
        if let Ok(Some((dyns, _))) = s.dynamic(e, f.data()) {
            for d in dyns {
                out.push((d.d_tag(e).0 as u32, d.d_val(e)));
            }
        }
    }
    if out.is_empty() {
        for ph in f.elf_program_headers() {
            if ph.p_type(e) != object::elf::PT_DYNAMIC {
                continue;
            }
            if let Ok(Some(dyns)) = ph.dynamic(e, f.data()) {
                for d in dyns {
                    let tag = d.d_tag(e).0 as u32;
                    if tag == 0 {
                        break;
                    }
                    out.push((tag, d.d_val(e)));
                }
            }
        }
    }
    out
}

pub fn info(obj: &Obj) -> Option<Info> {
    if obj.arch == crate::model::Arch::Mips && obj.file.is_none() {
        return Some(Info {
            level: 3, // MIPS32r2
            big: obj.format_name.contains("big"),
            gp: None,
            local_got: (0, 0),
            global_got: (0, 0),
            got_defined: HashMap::default(),
        });
    }
    let Some(object::File::Elf32(f)) = &obj.file else {
        return None;
    };
    use object::read::elf::FileHeader;
    let level = crate::disasm::mips::level(f.elf_header().e_flags(f.endian()).0)?;
    let big = !object::Object::is_little_endian(f);
    let tags = dynamic_tags(obj);
    let tag = |t: u32| tags.iter().find(|(k, _)| *k == t).map(|(_, v)| *v as u64);
    // (DT_PLTGOT is the GOT's start; without it, the `.got` section's.)
    let got = tag(object::elf::DT_PLTGOT.0 as u32).or_else(|| {
        obj.sections
            .iter()
            .find(|s| s.name == ".got")
            .map(|s| s.vma)
    });
    let local = tag(0x7000_000a).unwrap_or(0); // DT_MIPS_LOCAL_GOTNO
    let gotsym = tag(0x7000_0013); // DT_MIPS_GOTSYM
    let symtabno = tag(0x7000_0011); // DT_MIPS_SYMTABNO
    let (local_got, global_got) = match got {
        Some(g) => {
            let le = g + 4 * local;
            let globals = match (gotsym, symtabno) {
                (Some(a), Some(b)) if b >= a => b - a,
                _ => 0,
            };
            ((g, le), (le, le + 4 * globals))
        }
        None => ((0, 0), (0, 0)),
    };
    let mut i = Info {
        level,
        big,
        gp: got.map(|g| g + 0x7ff0),
        local_got,
        global_got,
        got_defined: HashMap::default(),
    };
    i.got_defined = got_entries(obj, &i)
        .into_iter()
        .filter_map(|(slot, _, _, value)| value.map(|v| (slot, v)))
        .collect();
    Some(i)
}

/// The GOT's global entries: slot, symbol, whether it is data, and its
/// address where the program defines it.
fn got_entries(obj: &Obj, i: &Info) -> Vec<(u64, String, bool, Option<u64>)> {
    use object::{Object, ObjectSymbol, ObjectSymbolTable};
    let tags = dynamic_tags(obj);
    let Some(gotsym) = tags
        .iter()
        .find(|(k, _)| *k == 0x7000_0013)
        .map(|(_, v)| *v as usize)
    else {
        return Vec::new();
    };
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(dynsyms) = file.dynamic_symbol_table() {
        let mut a = i.global_got.0;
        let mut k = gotsym;
        while a < i.global_got.1 {
            if let Ok(s) = dynsyms.symbol_by_index(object::SymbolIndex(k))
                && let Ok(n) = s.name()
                && !n.is_empty()
            {
                let defined = !s.is_undefined() && s.address() != 0;
                out.push((
                    a,
                    n.to_string(),
                    s.kind() == object::SymbolKind::Data,
                    defined.then_some(s.address()),
                ));
            }
            a += 4;
            k += 1;
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Fallback for section-header-stripped ELFs (`sstrip`, common on OpenWrt):
    // read Elf32_Sym entries directly from PT_DYNAMIC's DT_SYMTAB + DT_STRTAB.
    let tag = |t: u32| tags.iter().find(|(k, _)| *k == t).map(|(_, v)| *v as u64);
    let (Some(symtab), Some(strtab)) = (tag(6), tag(5)) else {
        return out;
    };
    let syment = tag(11).unwrap_or(16).max(16);
    let read_vma = |vma: u64, len: usize| -> Option<&[u8]> {
        let sec = obj
            .sections
            .iter()
            .find(|s| s.alloc && vma >= s.vma && vma + len as u64 <= s.vma + s.data.len() as u64)?;
        let off = (vma - sec.vma) as usize;
        Some(&sec.data[off..off + len])
    };
    let read_cstr = |vma: u64| -> Option<String> {
        let sec = obj
            .sections
            .iter()
            .find(|s| s.alloc && vma >= s.vma && vma < s.vma + s.data.len() as u64)?;
        let off = (vma - sec.vma) as usize;
        let rest = &sec.data[off..];
        let end = rest.iter().take(512).position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    let u32_at = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b[..4].try_into().unwrap_or_default();
        if i.big { u32::from_be_bytes(arr) } else { u32::from_le_bytes(arr) }
    };
    let u16_at = |b: &[u8]| -> u16 {
        let arr: [u8; 2] = b[..2].try_into().unwrap_or_default();
        if i.big { u16::from_be_bytes(arr) } else { u16::from_le_bytes(arr) }
    };

    let mut a = i.global_got.0;
    let mut k = gotsym as u64;
    while a < i.global_got.1 {
        if let Some(sym) = read_vma(symtab + k * syment, 16) {
            let st_name = u32_at(&sym[0..4]) as u64;
            let st_value = u32_at(&sym[4..8]) as u64;
            let st_info = sym[12];
            let st_shndx = u16_at(&sym[14..16]);
            if st_name != 0
                && let Some(n) = read_cstr(strtab + st_name)
                && !n.is_empty()
            {
                let defined = st_shndx != 0 && st_value != 0;
                let is_data = (st_info & 0x0f) == 1; // STT_OBJECT
                out.push((a, n, is_data, defined.then_some(st_value)));
            }
        }
        a += 4;
        k += 1;
    }
    out
}

/// The GOT's global entries: slot address and the dynamic symbol it is
/// for (o32: in the order of the dynamic symbols from DT_MIPS_GOTSYM).
pub fn got_globals(obj: &Obj) -> Vec<(u64, String, bool)> {
    let Some(i) = info(obj) else {
        return Vec::new();
    };
    got_entries(obj, &i)
        .into_iter()
        .map(|(a, n, data, _)| (a, n, data))
        .collect()
}

/// Defined dynamic symbols from `PT_DYNAMIC` (`DT_SYMTAB` + `DT_STRTAB` +
/// `DT_MIPS_SYMTABNO`), used as a fallback for section-header-stripped
/// (`sstrip`) MIPS shared libraries when `file.exports()` is empty.
pub fn defined_exports(obj: &Obj) -> Vec<(String, u64)> {
    let Some(i) = info(obj) else {
        return Vec::new();
    };
    let tags = dynamic_tags(obj);
    let tag = |t: u32| tags.iter().find(|(k, _)| *k == t).map(|(_, v)| *v as u64);
    let (Some(symtab), Some(strtab), Some(symtabno)) = (tag(6), tag(5), tag(0x7000_0011)) else {
        return Vec::new();
    };
    let syment = tag(11).unwrap_or(16).max(16);
    let read_vma = |vma: u64, len: usize| -> Option<&[u8]> {
        let sec = obj
            .sections
            .iter()
            .find(|s| s.alloc && vma >= s.vma && vma + len as u64 <= s.vma + s.data.len() as u64)?;
        let off = (vma - sec.vma) as usize;
        Some(&sec.data[off..off + len])
    };
    let read_cstr = |vma: u64| -> Option<String> {
        let sec = obj
            .sections
            .iter()
            .find(|s| s.alloc && vma >= s.vma && vma < s.vma + s.data.len() as u64)?;
        let off = (vma - sec.vma) as usize;
        let rest = &sec.data[off..];
        let end = rest.iter().take(512).position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    let u32_at = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b[..4].try_into().unwrap_or_default();
        if i.big { u32::from_be_bytes(arr) } else { u32::from_le_bytes(arr) }
    };
    let u16_at = |b: &[u8]| -> u16 {
        let arr: [u8; 2] = b[..2].try_into().unwrap_or_default();
        if i.big { u16::from_be_bytes(arr) } else { u16::from_le_bytes(arr) }
    };
    let mut out = Vec::new();
    for k in 1..symtabno.min(65536) {
        let Some(sym) = read_vma(symtab + k * syment, 16) else {
            break;
        };
        let st_name = u32_at(&sym[0..4]) as u64;
        let st_value = u32_at(&sym[4..8]) as u64;
        let st_shndx = u16_at(&sym[14..16]);
        if st_name != 0
            && st_shndx != 0
            && st_value != 0
            && let Some(n) = read_cstr(strtab + st_name)
            && !n.is_empty()
        {
            out.push((n, st_value));
        }
    }
    out
}

/// Where control goes after an instruction (besides on to the next).
#[derive(Clone, Debug)]
pub enum Ctl {
    Jump(u64),
    Call(u64),
    /// A branch: its delay slot runs either way.
    Branch(Expr, u64),
    /// A branch-likely: its delay slot runs only if taken.
    Likely(Expr, u64),
    CallIf(Expr, u64),
    JumpReg(u8),
    CallReg(u8),
    Stop,
}

pub struct Lifter<'a> {
    ctx: &'a Ctx<'a>,
    info: &'a Info,
    out: Vec<StmtKind>,
    pub ctl: Option<Ctl>,
    /// A register just loaded from a GOT slot (t9 before `jalr t9`).
    slot_of: [Option<u64>; 32],
    /// Registers holding a constant set in this block (`lui` and the
    /// `addiu` after it: an address, made one).
    known: [Option<Expr>; 32],
    /// The singles $f0..$f31 whose double ($f0/$f1 as d0, ...) was set
    /// after them in this block: read as its low or high word (`div.d
    /// $f0, ...; mfc1 a3, $f0`; see `fbits`).
    stale: u32,
}

fn num(e: &Expr) -> i64 {
    match e {
        Expr::Const(v, _) => *v as u32 as i32 as i64,
        _ => 0,
    }
}

impl<'a> Lifter<'a> {
    pub fn new(ctx: &'a Ctx<'a>, info: &'a Info) -> Lifter<'a> {
        Lifter {
            ctx,
            info,
            out: Vec::new(),
            ctl: None,
            slot_of: [None; 32],
            known: std::array::from_fn(|_| None),
            stale: 0,
        }
    }

    /// A block starts, or control went elsewhere and came back: what
    /// registers held is no longer known.
    pub fn forget(&mut self) {
        self.known = std::array::from_fn(|_| None);
        self.slot_of = [None; 32];
        self.stale = 0;
    }

    /// A single read where its double was set after it in this block:
    /// the double's low word (the even register) or high word (the odd
    /// one), its bits. Lua's MIPS `os_clock` passes `clock() / 1e6` as
    /// `div.d $f0, $f0, $f2; mfc1 a3, $f0; mfhc1 a2, $f0`: the low word
    /// was the single $f0, still holding `clock()`'s result moved in
    /// before `cvt.d.w`. Change 775, `KIRE_MIPS_DOUBLE_HALVES_OFF`.
    fn single_of(&self, x: Expr) -> Expr {
        let Expr::Loc(Loc::Reg(r)) = x else { return x };
        if !(F0..F0 + 32).contains(&r)
            || self.stale & (1 << (r - F0)) == 0
            || crate::switches::on("KIRE_MIPS_DOUBLE_HALVES_OFF")
        {
            return x;
        }
        let n = r - F0;
        let d = Expr::Loc(Loc::Reg(D0 + n / 2));
        if n.is_multiple_of(2) {
            Expr::trunc(d, 4)
        } else {
            Expr::trunc(Expr::bin(BinOp::Shr, d, Expr::c(32, 8), 8), 4)
        }
    }

    /// The statements of the instruction at `pc` and where it goes (None:
    /// not one the description says what it does).
    pub fn lift(&mut self, w: u32, pc: u64) -> Option<(Vec<StmtKind>, Option<Ctl>)> {
        self.out.clear();
        self.ctl = None;
        if !lift_word(w, pc, self.info.level, self) {
            return None;
        }
        Some((std::mem::take(&mut self.out), self.ctl.take()))
    }

    fn c(v: i64) -> Expr {
        Expr::c(v as u64, 4)
    }

    fn bin(op: BinOp, a: Expr, b: Expr) -> Expr {
        if let (Expr::Const(x, _), Expr::Const(y, _)) = (&a, &b) {
            let (x, y) = (*x as u32, *y as u32);
            let v = match op {
                BinOp::Add => Some(x.wrapping_add(y)),
                BinOp::Sub => Some(x.wrapping_sub(y)),
                BinOp::And => Some(x & y),
                BinOp::Or => Some(x | y),
                BinOp::Xor => Some(x ^ y),
                BinOp::Shl if y < 32 => Some(x << y),
                BinOp::Shr if y < 32 => Some(x >> y),
                _ => None,
            };
            if let Some(v) = v {
                return Expr::c(v as u64, 4);
            }
        }
        Expr::bin(op, a, b, 4)
    }

    /// The word at `a` (in the file's byte order).
    fn word(&self, a: u64) -> Option<u32> {
        let b = (self.ctx.read)(a, 4)?;
        let b: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(if self.info.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    fn fw(fmt: i64) -> u8 {
        if matches!(fmt, 17 | 21) { 8 } else { 4 }
    }

    fn freg(fmt: i64, r: i64) -> Loc {
        if matches!(fmt, 17 | 21) {
            Loc::Reg(D0 + (r as u8 & 31) / 2)
        } else {
            Loc::Reg(F0 + (r as u8 & 31))
        }
    }

    fn named(name: &str, args: Vec<Expr>) -> Expr {
        Expr::Call(Box::new(Callee::Named(name.into())), args)
    }

    fn assign(&mut self, l: Loc, e: Expr) {
        self.out.push(StmtKind::Assign(l, e));
    }
}

impl Sem for Lifter<'_> {
    type E = Expr;

    fn imm(&mut self, v: i64) -> Expr {
        Self::c(v)
    }
    fn gpr(&mut self, n: u32) -> Expr {
        match (n, self.info.gp) {
            (0, _) => Self::c(0),
            (28, Some(gp)) => Expr::c(gp, 4),
            _ => match &self.known[n as usize & 31] {
                Some(e) => e.clone(),
                None => Expr::reg(n as u8),
            },
        }
    }
    fn set_gpr(&mut self, n: u32, e: Expr) {
        // (`$zero` stays zero; `$gp` is the same everywhere.)
        if n == 0 || (n == 28 && self.info.gp.is_some()) {
            return;
        }
        self.slot_of[n as usize & 31] = None;
        self.known[n as usize & 31] = match &e {
            Expr::Const(..) | Expr::Global(_) => Some(e.clone()),
            _ => None,
        };
        // A GOT slot's address loaded: remembered (a call through it).
        if let Expr::Load(a, 4, _) = &e
            && let Expr::Const(s, _) | Expr::Global(s) = **a
            && (self.info.global_got.0..self.info.global_got.1).contains(&s)
        {
            self.slot_of[n as usize & 31] = Some(s);
        }
        self.assign(Loc::Reg(n as u8), e);
    }
    fn fpr(&mut self, n: u32) -> Expr {
        Expr::Loc(Loc::Reg(F0 + (n as u8 & 31)))
    }
    fn set_fpr(&mut self, n: u32, e: Expr) {
        self.stale &= !(1 << (n & 31));
        self.assign(Loc::Reg(F0 + (n as u8 & 31)), e);
    }
    fn get_hi(&mut self) -> Expr {
        Expr::reg(HI)
    }
    fn set_hi(&mut self, e: Expr) {
        self.assign(Loc::Reg(HI), e);
    }
    fn get_lo(&mut self) -> Expr {
        Expr::reg(LO)
    }
    fn set_lo(&mut self, e: Expr) {
        self.assign(Loc::Reg(LO), e);
    }
    fn nop(&mut self) {}
    fn upper(&mut self, v: Expr) -> Expr {
        let a = (num(&v) as u64 & 0xffff) << 16;
        self.address(a)
    }
    fn add(&mut self, a: Expr, b: Expr) -> Expr {
        if let (Expr::Global(g), Expr::Const(c, _)) = (&a, &b) {
            return self.address(g.wrapping_add(*c as u32 as i32 as i64 as u64) & 0xffff_ffff);
        }
        self.maybe_address(Self::bin(BinOp::Add, a, b))
    }
    fn sub(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Sub, a, b)
    }
    fn mul(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Mul, a, b)
    }
    fn and(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::And, a, b)
    }
    fn or(&mut self, a: Expr, b: Expr) -> Expr {
        self.maybe_address(Self::bin(BinOp::Or, a, b))
    }
    fn xor(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Xor, a, b)
    }
    fn shl(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Shl, a, b)
    }
    fn shr(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Shr, a, b)
    }
    fn sar(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Sar, a, b)
    }
    fn rotr(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::Ror, a, b)
    }
    fn neg(&mut self, a: Expr) -> Expr {
        Expr::Neg(Box::new(a), 4)
    }
    fn not(&mut self, a: Expr) -> Expr {
        Expr::Not(Box::new(a), 4)
    }
    fn mulhs(&mut self, a: Expr, b: Expr) -> Expr {
        let p = Expr::bin(BinOp::Mul, Expr::sext(a, 4, 8), Expr::sext(b, 4, 8), 8);
        Expr::trunc(Expr::bin(BinOp::Sar, p, Expr::c(32, 8), 8), 4)
    }
    fn mulhu(&mut self, a: Expr, b: Expr) -> Expr {
        let p = Expr::bin(BinOp::Mul, Expr::zext(a, 4, 8), Expr::zext(b, 4, 8), 8);
        Expr::trunc(Expr::bin(BinOp::Shr, p, Expr::c(32, 8), 8), 4)
    }
    fn sdiv(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::SDiv, a, b)
    }
    fn srem(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::SRem, a, b)
    }
    fn udiv(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::UDiv, a, b)
    }
    fn urem(&mut self, a: Expr, b: Expr) -> Expr {
        Self::bin(BinOp::URem, a, b)
    }
    fn madd(&mut self, a: Expr, b: Expr, signed: Expr) {
        self.hilo_acc(a, b, signed, BinOp::Add);
    }
    fn msub(&mut self, a: Expr, b: Expr, signed: Expr) {
        self.hilo_acc(a, b, signed, BinOp::Sub);
    }
    fn eq(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Eq, a, b, 4)
    }
    fn ne(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ne, a, b, 4)
    }
    fn lt(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Lt, a, b, 4)
    }
    fn ltu(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ult, a, b, 4)
    }
    fn le(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Le, a, b, 4)
    }
    fn gt(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Gt, a, b, 4)
    }
    fn ge(&mut self, a: Expr, b: Expr) -> Expr {
        Expr::cmp(CmpOp::Ge, a, b, 4)
    }
    fn flag(&mut self, c: Expr) -> Expr {
        Expr::zext(c, 1, 4)
    }
    fn select(&mut self, c: Expr, a: Expr, b: Expr) -> Expr {
        Expr::Select(Box::new(c), Box::new(a), Box::new(b))
    }
    fn bits(&mut self, x: Expr, pos: Expr, size: Expr) -> Expr {
        let (p, s) = (num(&pos) as u32 & 31, num(&size) as u32);
        let mask = if s >= 32 { u32::MAX } else { (1u32 << s) - 1 };
        let shifted = if p == 0 {
            x
        } else {
            Self::bin(BinOp::Shr, x, Self::c(p as i64))
        };
        Self::bin(BinOp::And, shifted, Self::c(mask as i64))
    }
    fn insert(&mut self, d: Expr, x: Expr, pos: Expr, size: Expr) -> Expr {
        let (p, s) = (num(&pos) as u32 & 31, num(&size) as u32);
        let mask = if s >= 32 { u32::MAX } else { (1u32 << s) - 1 };
        let keep = Self::bin(BinOp::And, d, Self::c(!(mask << p) as i64));
        let put = Self::bin(BinOp::And, x, Self::c(mask as i64));
        let put = if p == 0 {
            put
        } else {
            Self::bin(BinOp::Shl, put, Self::c(p as i64))
        };
        Self::bin(BinOp::Or, keep, put)
    }
    fn sext(&mut self, x: Expr, bytes: Expr) -> Expr {
        let n = num(&bytes) as u8;
        Expr::sext(Expr::trunc(x, n), n, 4)
    }
    fn wsbh(&mut self, x: Expr) -> Expr {
        Self::named("__wsbh", vec![x])
    }
    fn clz(&mut self, x: Expr) -> Expr {
        // (MIPS's gives 32 for 0, which `__builtin_clz` leaves undefined.)
        Self::named("__clz", vec![x])
    }
    fn clo(&mut self, x: Expr) -> Expr {
        Self::named("__clo", vec![x])
    }
    fn hwr(&mut self, n: Expr) -> Expr {
        match num(&n) {
            // (UserLocal: the thread pointer, glibc's TLS.)
            29 => Self::named("__builtin_thread_pointer", Vec::new()),
            k => Self::named(&format!("__rdhwr{k}"), Vec::new()),
        }
    }
    fn load(&mut self, addr: Expr, size: Expr, signed: Expr) -> Expr {
        let n = num(&size) as u8;
        let addr = super::simplify::simplify(addr);
        // A local GOT entry: the address it holds.
        if n == 4
            && let Expr::Const(a, _) | Expr::Global(a) = addr
            && (self.info.local_got.0..self.info.local_got.1).contains(&a)
            && let Some(v) = self.word(a)
        {
            return self.address(v as u64);
        }
        // A global entry for a function or variable of the program's own:
        // its address.
        if n == 4
            && let Expr::Const(a, _) | Expr::Global(a) = addr
            && let Some(&v) = self.info.got_defined.get(&a)
            && (self.ctx.is_code)(v)
        {
            return self.address(v);
        }
        let l = Expr::load(addr, n);
        match (n, num(&signed)) {
            (4, _) => l,
            (_, 0) => Expr::zext(l, n, 4),
            _ => Expr::sext(l, n, 4),
        }
    }
    fn store(&mut self, addr: Expr, size: Expr, v: Expr) {
        let n = num(&size) as u8;
        let v = if n < 4 { Expr::trunc(v, n) } else { v };
        self.out.push(StmtKind::Store(addr, v, n));
    }
    fn lwl(&mut self, old: Expr, addr: Expr) -> Expr {
        Self::named("__lwl", vec![old, addr])
    }
    fn lwr(&mut self, old: Expr, addr: Expr) -> Expr {
        Self::named("__lwr", vec![old, addr])
    }
    fn swl(&mut self, addr: Expr, v: Expr) {
        self.out.push(StmtKind::Assign(
            Loc::Temp(0x4d00),
            Self::named("__swl", vec![addr, v]),
        ));
    }
    fn swr(&mut self, addr: Expr, v: Expr) {
        self.out.push(StmtKind::Assign(
            Loc::Temp(0x4d01),
            Self::named("__swr", vec![addr, v]),
        ));
    }
    fn jump(&mut self, t: Expr) {
        self.ctl = Some(Ctl::Jump(num(&t) as u64 & 0xffff_ffff));
    }
    fn call(&mut self, t: Expr) {
        self.ctl = Some(Ctl::Call(num(&t) as u64 & 0xffff_ffff));
    }
    fn branch(&mut self, c: Expr, t: Expr) {
        self.ctl = Some(Ctl::Branch(c, num(&t) as u64 & 0xffff_ffff));
    }
    fn likely(&mut self, c: Expr, t: Expr) {
        self.ctl = Some(Ctl::Likely(c, num(&t) as u64 & 0xffff_ffff));
    }
    fn callif(&mut self, c: Expr, t: Expr) {
        self.ctl = Some(Ctl::CallIf(c, num(&t) as u64 & 0xffff_ffff));
    }
    fn jumpreg(&mut self, r: Expr) {
        self.ctl = Some(Ctl::JumpReg(num(&r) as u8 & 31));
    }
    fn callreg(&mut self, r: Expr) {
        self.ctl = Some(Ctl::CallReg(num(&r) as u8 & 31));
    }
    fn trap(&mut self, _c: Expr) {
        // (gcc's check for division by zero, `teq rt, zero, 7`: left out.)
    }
    fn stop(&mut self) {
        self.ctl = Some(Ctl::Stop);
    }
    fn syscall(&mut self) {
        self.out.push(StmtKind::Asm {
            text: "syscall".into(),
            reads: (2..8).map(Loc::Reg).collect(),
            writes: vec![Loc::Reg(2), Loc::Reg(3), Loc::Reg(7)],
        });
    }
    fn fcc(&mut self, n: Expr) -> Expr {
        Expr::reg(FCC0 + (num(&n) as u8 & 7))
    }
    fn set_fcc(&mut self, n: Expr, c: Expr) {
        self.assign(Loc::Reg(FCC0 + (num(&n) as u8 & 7)), Expr::zext(c, 1, 4));
    }
    fn fbits(&mut self, x: Expr) -> Expr {
        self.single_of(x)
    }
    fn fromint(&mut self, x: Expr) -> Expr {
        x
    }
    fn fhigh(&mut self, r: Expr) -> Expr {
        let d = Expr::Loc(Self::freg(17, num(&r)));
        Expr::trunc(Expr::bin(BinOp::Shr, d, Expr::c(32, 8), 8), 4)
    }
    fn sethigh(&mut self, r: Expr, x: Expr) {
        let r = num(&r);
        let lo = Expr::zext(Expr::Loc(Self::freg(16, r)), 4, 8);
        let hi = Expr::bin(BinOp::Shl, Expr::zext(x, 4, 8), Expr::c(32, 8), 8);
        self.assign(Self::freg(17, r), Expr::bin(BinOp::Or, hi, lo, 8));
        self.stale |= 1 << ((r as u32 & 30) + 1);
    }
    fn getf(&mut self, fmt: Expr, r: Expr) -> Expr {
        let f = num(&fmt);
        let x = Expr::Loc(Self::freg(f, num(&r)));
        if matches!(f, 16 | 20) { self.single_of(x) } else { x }
    }
    fn setf(&mut self, fmt: Expr, r: Expr, x: Expr) {
        let (f, r) = (num(&fmt), num(&r));
        let l = Self::freg(f, r);
        if matches!(f, 17 | 21) {
            self.stale |= 3 << (r as u32 & 30);
        } else {
            self.stale &= !(1 << (r as u32 & 31));
        }
        self.assign(l, x);
    }
    fn fadd(&mut self, fmt: Expr, a: Expr, b: Expr) -> Expr {
        self.fop(BinOp::FAdd, fmt, a, b)
    }
    fn fsub(&mut self, fmt: Expr, a: Expr, b: Expr) -> Expr {
        self.fop(BinOp::FSub, fmt, a, b)
    }
    fn fmul(&mut self, fmt: Expr, a: Expr, b: Expr) -> Expr {
        self.fop(BinOp::FMul, fmt, a, b)
    }
    fn fdiv(&mut self, fmt: Expr, a: Expr, b: Expr) -> Expr {
        self.fop(BinOp::FDiv, fmt, a, b)
    }
    fn fsqrt(&mut self, fmt: Expr, a: Expr) -> Expr {
        let f = num(&fmt);
        let x = Expr::Loc(Self::freg(f, num(&a)));
        Self::named(if f == 17 { "sqrt" } else { "sqrtf" }, vec![x])
    }
    fn fabs(&mut self, fmt: Expr, a: Expr) -> Expr {
        let f = num(&fmt);
        let x = Expr::Loc(Self::freg(f, num(&a)));
        Self::named(if f == 17 { "fabs" } else { "fabsf" }, vec![x])
    }
    fn fneg(&mut self, fmt: Expr, a: Expr) -> Expr {
        let f = num(&fmt);
        Expr::Neg(Box::new(Expr::Loc(Self::freg(f, num(&a)))), Self::fw(f))
    }
    fn ftoi(&mut self, from: Expr, to: Expr, r: Expr) -> Expr {
        let (f, t) = (num(&from), num(&to));
        Expr::FloatToInt(
            Box::new(Expr::Loc(Self::freg(f, num(&r)))),
            Self::fw(f),
            Self::fw(t),
        )
    }
    fn fconv(&mut self, from: Expr, to: Expr, r: Expr) -> Expr {
        let (f, t) = (num(&from), num(&to));
        let x = Box::new(Expr::Loc(Self::freg(f, num(&r))));
        let (fi, ti) = (matches!(f, 20 | 21), matches!(t, 20 | 21));
        match (fi, ti) {
            (true, false) => Expr::IntToFloat(x, Self::fw(f), Self::fw(t)),
            (false, true) => Expr::FloatToInt(x, Self::fw(f), Self::fw(t)),
            _ => Expr::FloatToFloat(x, Self::fw(f), Self::fw(t)),
        }
    }
    fn fcmp(&mut self, cond: Expr, fmt: Expr, a: Expr, b: Expr) -> Expr {
        let f = num(&fmt);
        let (x, y) = (
            Expr::Loc(Self::freg(f, num(&a))),
            Expr::Loc(Self::freg(f, num(&b))),
        );
        let w = Self::fw(f);
        match num(&cond) & 15 {
            2 | 3 | 10 | 11 => Expr::cmp(CmpOp::Eq, x, y, w),
            4 | 5 | 12 | 13 => Expr::cmp(CmpOp::FLt, x, y, w),
            6 | 7 | 14 | 15 => Expr::cmp(CmpOp::FLe, x, y, w),
            1 | 9 => Self::named("__builtin_isunordered", vec![x, y]),
            _ => Expr::c(0, 1),
        }
    }
    fn fround(&mut self, how: Expr, from: Expr, to: Expr, r: Expr) -> Expr {
        let (f, t) = (num(&from), num(&to));
        let x = Expr::Loc(Self::freg(f, num(&r)));
        let name = match (num(&how), f == 17) {
            (0, true) => "round",
            (0, false) => "roundf",
            (1, true) => "ceil",
            (1, false) => "ceilf",
            (_, true) => "floor",
            (_, false) => "floorf",
        };
        Expr::FloatToInt(
            Box::new(Self::named(name, vec![x])),
            Self::fw(f),
            Self::fw(t),
        )
    }
    fn frecip(&mut self, fmt: Expr, r: Expr) -> Expr {
        let f = num(&fmt);
        let one = Expr::FConst(1.0, Self::fw(f));
        Expr::bin(
            BinOp::FDiv,
            one,
            Expr::Loc(Self::freg(f, num(&r))),
            Self::fw(f),
        )
    }
    fn frsqrt(&mut self, fmt: Expr, r: Expr) -> Expr {
        let f = num(&fmt);
        let one = Expr::FConst(1.0, Self::fw(f));
        let x = Expr::Loc(Self::freg(f, num(&r)));
        let root = Self::named(if f == 17 { "sqrt" } else { "sqrtf" }, vec![x]);
        Expr::bin(BinOp::FDiv, one, root, Self::fw(f))
    }
    fn fmadd(&mut self, fmt3: Expr, d: Expr, r: Expr, s: Expr, t: Expr, op: Expr) {
        let f = if num(&fmt3) == 1 { 17 } else { 16 };
        let w = Self::fw(f);
        let reg = |n: &Expr| Expr::Loc(Self::freg(f, num(n)));
        let p = Expr::bin(BinOp::FMul, reg(&s), reg(&t), w);
        let o = num(&op);
        let v = if o & 1 == 0 {
            Expr::bin(BinOp::FAdd, p, reg(&r), w)
        } else {
            Expr::bin(BinOp::FSub, p, reg(&r), w)
        };
        let v = if o >= 2 { Expr::Neg(Box::new(v), w) } else { v };
        self.assign(Self::freg(f, num(&d)), v);
    }
    fn cfc1(&mut self, n: Expr) -> Expr {
        Self::named(&format!("__cfc1_{}", num(&n)), Vec::new())
    }
    fn ctc1(&mut self, n: Expr, x: Expr) {
        self.out.push(StmtKind::Assign(
            Loc::Temp(0x4d02),
            Self::named(&format!("__ctc1_{}", num(&n)), vec![x]),
        ));
    }
    fn loadf(&mut self, addr: Expr, size: Expr) -> Expr {
        Expr::Load(Box::new(addr), num(&size) as u8, true)
    }
    fn storef(&mut self, addr: Expr, size: Expr, v: Expr) {
        self.out.push(StmtKind::Store(addr, v, num(&size) as u8));
    }
}

impl Lifter<'_> {
    fn hilo_acc(&mut self, a: Expr, b: Expr, signed: Expr, op: BinOp) {
        let ext = |e: Expr| {
            if num(&signed) != 0 {
                Expr::sext(e, 4, 8)
            } else {
                Expr::zext(e, 4, 8)
            }
        };
        let acc = Expr::bin(
            BinOp::Or,
            Expr::bin(
                BinOp::Shl,
                Expr::zext(Expr::reg(HI), 4, 8),
                Expr::c(32, 8),
                8,
            ),
            Expr::zext(Expr::reg(LO), 4, 8),
            8,
        );
        let p = Expr::bin(BinOp::Mul, ext(a), ext(b), 8);
        let t = Loc::Temp(0x4d10);
        self.assign(t, Expr::bin(op, acc, p, 8));
        self.assign(Loc::Reg(LO), Expr::trunc(Expr::Loc(t), 4));
        self.assign(
            Loc::Reg(HI),
            Expr::trunc(Expr::bin(BinOp::Shr, Expr::Loc(t), Expr::c(32, 8), 8), 4),
        );
    }

    fn fop(&mut self, op: BinOp, fmt: Expr, a: Expr, b: Expr) -> Expr {
        let f = num(&fmt);
        Expr::bin(
            op,
            Expr::Loc(Self::freg(f, num(&a))),
            Expr::Loc(Self::freg(f, num(&b))),
            Self::fw(f),
        )
    }

    /// A constant made by `lui` and `addiu`/`ori` that is an address in
    /// the program: the address.
    fn maybe_address(&self, e: Expr) -> Expr {
        match e {
            Expr::Const(a, _) => self.address(a),
            e => e,
        }
    }

    /// A number that is an address in the program as one (named, and
    /// read as a string or a global where it points at one).
    fn address(&self, a: u64) -> Expr {
        if a != 0 && (self.ctx.in_image)(a) {
            Expr::Global(a)
        } else {
            Expr::c(a, 4)
        }
    }

    /// The GOT slot register `r` was loaded from, if just loaded.
    pub fn slot(&self, r: u8) -> Option<u64> {
        self.slot_of[r as usize & 31]
    }
}

/// The function's instructions, from its entry.
pub struct Decoded {
    /// Each instruction's word; a delay slot's too (marked).
    pub insns: BTreeMap<u64, u32>,
    pub delay_slots: BTreeSet<u64>,
    pub leaders: BTreeSet<u64>,
    /// Jump tables, by the `jr` that goes through them: their targets.
    pub tables: HashMap<u64, Vec<u64>>,
    /// Where branches, jumps and tables go (and the extra entries): the
    /// blocks reached other than by running on from the one before.
    pub targets: BTreeSet<u64>,
    pub sizes: HashMap<u64, (super::TableSize, usize)>,
}

/// A `jr` through a jump table: the code before it, from up to 24
/// instructions back, run on expressions of what registers held there
/// (`lw v0, 0(v0)` after `addu v0, base, (i << 2)`), and the range check
/// among it (`sltiu at, i, n; beqz at, default`). The table's targets:
/// its words (gp-relative ones in position-independent code, `addu v0,
/// v0, gp` after the load).
/// The callee-saved registers (s0-s7, s8) that hold one constant
/// wherever the function reads them: set once (an address by `lui` and
/// `addiu`), changed nowhere else but by the epilogue's restore. Lua's
/// `luaV_execute` keeps its dispatch table's address in one.
fn fixed_regs(code: &[u8], start: u64, ctx: &Ctx, info: &Info) -> HashMap<u8, Expr> {
    let mut l = Lifter::new(ctx, info);
    let saved = |r: u8| (16..=23).contains(&r) || r == 30;
    let end = start + code.len() as u64;
    let sp_slot = |e: &Expr| match e {
        Expr::Bin(BinOp::Add, b, o, _) if **b == Expr::reg(SP) => match **o {
            Expr::Const(c, _) => Some(c),
            _ => None,
        },
        _ => None,
    };
    let mut kinds_at: Vec<StmtKind> = Vec::new();
    let mut a = start;
    while a < end {
        if let Some(w) = word_at(code, start, a, info.big)
            && let Some((kinds, _)) = l.lift(w, a)
        {
            kinds_at.extend(kinds);
        }
        a += 4;
    }
    // Where the prologue saves each register (sp + offset): loading it
    // back from there is the restore, no change.
    let mut saved_at: HashMap<u8, u64> = HashMap::default();
    for k in &kinds_at {
        if let StmtKind::Store(addr, Expr::Loc(Loc::Reg(r)), 4) = k
            && let Some(c) = sp_slot(addr)
        {
            saved_at.entry(*r).or_insert(c);
        }
    }
    let mut defs: HashMap<u8, Vec<Expr>> = HashMap::default();
    for k in kinds_at {
        if let StmtKind::Assign(Loc::Reg(r), e) = k
            && saved(r)
        {
            let restore =
                matches!(&e, Expr::Load(x, 4, _) if sp_slot(x).is_some() && sp_slot(x) == saved_at.get(&r).copied());
            if !restore {
                defs.entry(r).or_default().push(e);
            }
        }
    }
    let mut out = HashMap::default();
    'regs: for (r, ds) in defs {
        // (Constants, or `lui` then `addiu` of the same register, as often
        // as the compiler repeats them on different paths: each the same
        // value.)
        let mut finals: Vec<Expr> = Vec::new();
        let mut cur: Option<Expr> = None;
        for d in ds {
            match d {
                c @ (Expr::Const(..) | Expr::Global(_)) => {
                    // (A `lui`'s value the next def completes, which the
                    // lifter may already have folded in: not a value of
                    // its own.)
                    if let Some(p) = cur.replace(c)
                        && !matches!(p, Expr::Const(v, _) | Expr::Global(v) if v & 0xffff == 0)
                    {
                        finals.push(p);
                    }
                }
                add if add.count_loc(Loc::Reg(r)) == 1
                    && let Some(c) = &cur =>
                {
                    let v = super::simplify::simplify(add.subst(Loc::Reg(r), c));
                    // (`lui`'s high half an address's: the sum one too.)
                    let v = match &v {
                        Expr::Bin(BinOp::Add, g, c, _) => match (&**g, &**c) {
                            (Expr::Global(g) | Expr::Const(g, _), Expr::Const(c, _)) => {
                                Expr::Global(g.wrapping_add(*c) & 0xffff_ffff)
                            }
                            _ => v,
                        },
                        _ => v,
                    };
                    if !matches!(v, Expr::Const(..) | Expr::Global(_)) {
                        continue 'regs;
                    }
                    finals.push(v);
                    cur = None;
                }
                _ => continue 'regs,
            }
        }
        finals.extend(cur);
        if let Some(v) = finals.first()
            && finals.iter().all(|x| x == v)
        {
            out.insert(r, v.clone());
        }
    }
    out
}

fn jump_table(
    code: &[u8],
    start: u64,
    pc: u64,
    reg: u8,
    ctx: &Ctx,
    info: &Info,
    fixed: &mut Option<HashMap<u8, Expr>>,
) -> Option<Vec<u64>> {
    if crate::switches::on("KIRE_MIPS_TABLES_OFF") {
        return None;
    }
    let from = pc.saturating_sub(24 * 4).max(start);
    let mut l = Lifter::new(ctx, info);
    // (The registers that hold one constant throughout: that, whatever the
    // instructions before the jump, which may be another path's, say.
    // Looked for once per function.)
    let fixed: &HashMap<u8, Expr> = if crate::switches::on("KIRE_MIPS_FIXED_BASE_OFF") {
        &*fixed.get_or_insert_with(HashMap::default)
    } else {
        &*fixed.get_or_insert_with(|| fixed_regs(code, start, ctx, info))
    };
    let mut regs: HashMap<u8, Expr> = fixed.clone();
    let mut bound: Option<(Expr, u64)> = None;
    let subst = |e: &Expr, regs: &HashMap<u8, Expr>| -> Expr {
        super::simplify::simplify(e.clone().map(&mut |x| match x {
            Expr::Loc(Loc::Reg(r)) if regs.contains_key(&r) => regs[&r].clone(),
            x => x,
        }))
    };
    let mut a = from;
    while a < pc {
        let w = word_at(code, start, a, info.big)?;
        l.forget();
        let (kinds, ctl) = l.lift(w, a).unwrap_or_default();
        for k in kinds {
            if let StmtKind::Assign(Loc::Reg(r), e) = k
                && !fixed.contains_key(&r)
            {
                let v = subst(&e, &regs);
                regs.insert(r, v);
            }
        }
        // A range check: `beqz t, default` with t = (i < n); or `bnez`
        // with t = (i >= n) the other way round.
        if let Some(Ctl::Branch(c, _)) = ctl {
            // (Simplified: `(i < n) == 0` is `i >= n`.)
            let c = subst(&c, &regs);
            let taken_if_above = match &c {
                Expr::Cmp(CmpOp::Uge, i, n, _) => Some((i, n)),
                Expr::LNot(x) => match &**x {
                    Expr::Cmp(CmpOp::Ult, i, n, _) => Some((i, n)),
                    _ => None,
                },
                Expr::Cmp(CmpOp::Eq, x, z, _) if matches!(**z, Expr::Const(0, _)) => match &**x {
                    Expr::Zext(inner, 1, _) => match &**inner {
                        Expr::Cmp(CmpOp::Ult, i, n, _) => Some((i, n)),
                        _ => None,
                    },
                    _ => None,
                },
                _ => None,
            };
            if let Some((i, n)) = taken_if_above
                && let Expr::Const(n, _) = **n
            {
                bound = Some(((**i).clone(), n));
            }
        }
        a += 4;
    }
    let target = subst(&Expr::reg(reg), &regs);
    // `*(base + i * 4)`, plus `$gp` in position-independent code.
    let (load, gp_rel) = match &target {
        Expr::Bin(BinOp::Add, x, y, _)
            if matches!(**y, Expr::Const(..)) && matches!(**x, Expr::Load(..)) =>
        {
            (
                &**x,
                Some(super::ir::mask(
                    match **y {
                        Expr::Const(v, _) => v,
                        _ => 0,
                    },
                    4,
                )),
            )
        }
        e @ Expr::Load(..) => (e, None),
        _ => return None,
    };
    let Expr::Load(addr, 4, _) = load else {
        return None;
    };
    let Expr::Bin(BinOp::Add, p, q, _) = &**addr else {
        return None;
    };
    let (base, scaled) = match (&**p, &**q) {
        (Expr::Global(b) | Expr::Const(b, _), s) | (s, Expr::Global(b) | Expr::Const(b, _)) => {
            (*b, s)
        }
        _ => return None,
    };
    let index = match scaled {
        Expr::Bin(BinOp::Shl, i, k, _) if matches!(**k, Expr::Const(2, _)) => (**i).clone(),
        Expr::Bin(BinOp::Mul, i, k, _) if matches!(**k, Expr::Const(4, _)) => (**i).clone(),
        _ => return None,
    };
    // The bound: a range check before, or a mask (`i & 0x7f`: the
    // table's entries then those that point into the function, read until
    // one doesn't).
    let (n, masked) = match bound {
        Some((bi, n)) if bi == index => (n, false),
        _ => match &index {
            Expr::Bin(BinOp::And, _, m, _)
                if let Expr::Const(m, _) = **m
                    && (m + 1).is_power_of_two()
                    && m < 4096
                    && !crate::switches::on("KIRE_MIPS_FIXED_BASE_OFF") =>
            {
                (m + 1, true)
            }
            _ => return None,
        },
    };
    if n == 0 || n > 4096 {
        return None;
    }
    let end = start + code.len() as u64;
    let mut ts = Vec::new();
    for k in 0..n {
        let Some(v) = l.word(base + 4 * k) else {
            if masked {
                break;
            }
            return None;
        };
        let t = match gp_rel {
            Some(g) => (v as u64 + g) & 0xffff_ffff,
            None => v as u64,
        };
        if masked && !(t >= start && t < end && t % 4 == 0) {
            break;
        }
        ts.push(t);
    }
    if masked && ts.len() < 2 {
        return None;
    }
    Some(ts)
}

fn word_at(code: &[u8], start: u64, a: u64, big: bool) -> Option<u32> {
    let off = a.checked_sub(start)? as usize;
    let b: [u8; 4] = code.get(off..off + 4)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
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

/// The instructions reached from `start` (and `roots`), with their delay
/// slots.
pub fn discover(code: &[u8], start: u64, ctx: &Ctx, info: &Info, roots: &[u64]) -> Decoded {
    let end = start + code.len() as u64;
    let inside = |a: u64| a >= start && a < end;
    let mut d = Decoded {
        insns: BTreeMap::new(),
        delay_slots: BTreeSet::new(),
        leaders: BTreeSet::from([start]),
        tables: HashMap::default(),
        sizes: HashMap::default(),
        targets: BTreeSet::new(),
    };
    let mut lifter = Lifter::new(ctx, info);
    let mut fixed: Option<HashMap<u8, Expr>> = None;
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
            let Some(w) = word_at(code, start, pc, info.big) else {
                break;
            };
            if d.leaders.contains(&pc) {
                lifter.forget();
            }
            d.insns.insert(pc, w);
            let ctl = lifter.lift(w, pc).and_then(|(_, c)| c);
            let delay = has_delay(w, info.level);
            let next = pc + if delay { 8 } else { 4 };
            if delay && let Some(dw) = word_at(code, start, pc + 4, info.big) {
                d.insns.insert(pc + 4, dw);
                d.delay_slots.insert(pc + 4);
            }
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
                Some(Ctl::Branch(_, t)) | Some(Ctl::Likely(_, t)) => {
                    if inside(t) {
                        d.leaders.insert(t);
                        d.targets.insert(t);
                        work.push(t);
                    }
                    d.leaders.insert(next);
                }
                Some(Ctl::Call(t)) => {
                    if noreturn(ctx, t) {
                        break;
                    }
                }
                Some(Ctl::CallReg(r)) => {
                    if noreturn_slot(ctx, lifter.slot(r)) {
                        break;
                    }
                }
                Some(Ctl::CallIf(..)) => {
                    d.leaders.insert(next);
                }
                Some(Ctl::JumpReg(r)) if r != RA => {
                    if let Some(ts) = jump_table(code, start, pc, r, ctx, info, &mut fixed) {
                        for &t in &ts {
                            if inside(t) {
                                d.leaders.insert(t);
                                d.targets.insert(t);
                                work.push(t);
                            }
                        }
                        d.sizes.insert(pc, (super::TableSize::Bound, ts.len()));
                        d.tables.insert(pc, ts);
                    }
                    break;
                }
                Some(Ctl::JumpReg(_)) | Some(Ctl::Stop) => break,
            }
            pc = next;
        }
    }
    d
}

/// The blocks of statements of the decoded function.
pub fn lift(d: &Decoded, ctx: &Ctx, info: &Info, start: u64) -> Vec<Block> {
    let mut lifter = Lifter::new(ctx, info);
    let mut blocks = super::lift::Blocks::default();
    let asm = |w: u32| StmtKind::Asm {
        text: format!("/* {w:08x} */"),
        reads: Vec::new(),
        writes: Vec::new(),
    };
    // (What registers held carries on into a block only reached by
    // running on from the one before: a conditional branch's fall-through
    // after its delay slot, `lui t9` there and `addiu t9` after.)
    let mut runs_on = false;
    for (&a, &w) in &d.insns {
        if d.delay_slots.contains(&a) && !d.leaders.contains(&a) {
            continue;
        }
        if blocks.starts_at(a, &d.leaders) {
            blocks.start(a, true);
            if !runs_on || d.targets.contains(&a) || a == start {
                lifter.forget();
            }
        }
        runs_on = true;
        let (mut kinds, ctl) = lifter.lift(w, a).unwrap_or_else(|| (vec![asm(w)], None));
        // (o32: a function is entered with its own address in t9, which
        // position-independent code makes `$gp` from.)
        if a == start {
            kinds.insert(0, StmtKind::Assign(Loc::Reg(T9), Expr::c(start, 4)));
        }
        let slot = |r: u8| lifter.slot(r);
        let callreg_slot = match &ctl {
            Some(Ctl::CallReg(r)) | Some(Ctl::JumpReg(r)) => slot(*r),
            _ => None,
        };
        // A register holding a function's address set just before (`lw
        // t9, %got(f)(gp); addiu t9, t9, %lo(f); jalr t9`): a call of it.
        let reg_target = match &ctl {
            Some(Ctl::CallReg(r)) | Some(Ctl::JumpReg(r)) => match lifter.gpr(*r as u32) {
                Expr::Global(t) if (ctx.is_code)(t) => Some(t),
                _ => None,
            },
            _ => None,
        };
        let delayed = has_delay(w, info.level);
        let next = a + if delayed { 8 } else { 4 };
        let next_known = d.insns.contains_key(&next);
        let stmts = |v: Vec<StmtKind>, at: u64| -> Vec<Stmt> {
            v.into_iter().map(|k| Stmt::new(k, at)).collect()
        };
        let Some(ctl) = ctl else {
            blocks.add(a, stmts(kinds, a), false, next, next_known);
            continue;
        };
        runs_on = matches!(ctl, Ctl::Branch(..));
        // (After a branch or a call, nothing known goes on: the delay
        // slot is lifted with what came before, then forgotten.)
        // The delay slot's statements (its own branch, if any, ignored).
        let slot_kinds = if delayed {
            d.insns
                .get(&(a + 4))
                .map(|&dw| {
                    lifter
                        .lift(dw, a + 4)
                        .map(|(k, _)| k)
                        .unwrap_or_else(|| vec![asm(dw)])
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let writes = |r: u8| {
            slot_kinds
                .iter()
                .any(|k| matches!(k, StmtKind::Assign(Loc::Reg(x), _) if *x == r))
        };
        let (clobbers, arg_regs) = call_regs();
        let call = |callee: Callee, tail: bool| StmtKind::Call {
            ret: Some(Loc::Reg(2)),
            ret2: None,
            callee,
            args: Vec::new(),
            clobbers: clobbers.clone(),
            arg_regs: arg_regs.clone(),
            tail,
            hints: Default::default(),
        };
        if !runs_on {
            lifter.forget();
        }
        let mut v = stmts(kinds, a);
        let ds = a + 4;
        match ctl {
            Ctl::Branch(c, t) => {
                let tmp = Loc::Temp(0x4d20);
                v.push(Stmt::new(StmtKind::Assign(tmp, c), a));
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(StmtKind::Branch(Expr::Loc(tmp), t, next), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::Likely(c, t) => {
                v.push(Stmt::new(StmtKind::Branch(c, ds, next), a));
                blocks.add(a, v, false, next, next_known);
                blocks.start(ds, false);
                let mut b = stmts(slot_kinds, ds);
                b.push(Stmt::new(StmtKind::Jump(t), ds));
                blocks.add(ds, b, false, next, true);
            }
            Ctl::Jump(t) => {
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(StmtKind::Jump(t), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::Call(t) => {
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Addr(t), false), a));
                blocks.add(a, v, noreturn(ctx, t), next, next_known);
            }
            Ctl::CallIf(c, t) => {
                // (`bltzal`/`bgezal` on a register: rare; the call under
                // its condition.)
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(StmtKind::Branch(c, a | 2, next), a));
                blocks.add(a, v, false, next, next_known);
                blocks.start(a | 2, false);
                let b = vec![
                    Stmt::new(call(Callee::Addr(t), false), a),
                    Stmt::new(StmtKind::Jump(next), a),
                ];
                blocks.add(a, b, false, next, true);
            }
            Ctl::CallReg(r) if reg_target.is_some() && !writes(r) => {
                let t = reg_target.unwrap_or_default();
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Addr(t), false), a));
                blocks.add(a, v, noreturn(ctx, t), next, next_known);
            }
            // Through t9 just loaded from an import's GOT entry: the
            // import, by name (`__stack_chk_fail` known for what it is
            // from the start).
            Ctl::CallReg(r)
                if !writes(r)
                    && let Some(n) = callreg_slot.and_then(|s| (ctx.slot_name)(s))
                    && !crate::switches::on("KIRE_MIPS_SLOT_CALLS_OFF") =>
            {
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Named(n), false), a));
                blocks.add(a, v, noreturn_slot(ctx, callreg_slot), next, next_known);
            }
            Ctl::CallReg(r) => {
                let target = if writes(r) {
                    let tmp = Loc::Temp(0x4d21);
                    v.push(Stmt::new(StmtKind::Assign(tmp, Expr::reg(r)), a));
                    Expr::Loc(tmp)
                } else {
                    Expr::reg(r)
                };
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Ptr(target), false), a));
                blocks.add(a, v, noreturn_slot(ctx, callreg_slot), next, next_known);
            }
            Ctl::JumpReg(RA) => {
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(StmtKind::Return(None), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r) if d.tables.contains_key(&a) => {
                // Through a jump table: a switch.
                let target = if writes(r) {
                    let tmp = Loc::Temp(0x4d21);
                    v.push(Stmt::new(StmtKind::Assign(tmp, Expr::reg(r)), a));
                    Expr::Loc(tmp)
                } else {
                    Expr::reg(r)
                };
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(
                    StmtKind::IndirectJump(target, d.tables[&a].clone()),
                    a,
                ));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r) if reg_target.is_some() && !writes(r) => {
                let t = reg_target.unwrap_or_default();
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Addr(t), true), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r)
                if !writes(r)
                    && let Some(n) = callreg_slot.and_then(|s| (ctx.slot_name)(s))
                    && !crate::switches::on("KIRE_MIPS_SLOT_CALLS_OFF") =>
            {
                // A tail call of an import (`lw t9, ...(gp); jr t9`).
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Named(n), true), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::JumpReg(r) => {
                // A jump through a register: a tail call (`jr t9`).
                let target = if writes(r) {
                    let tmp = Loc::Temp(0x4d21);
                    v.push(Stmt::new(StmtKind::Assign(tmp, Expr::reg(r)), a));
                    Expr::Loc(tmp)
                } else {
                    Expr::reg(r)
                };
                v.extend(stmts(slot_kinds, ds));
                v.push(Stmt::new(call(Callee::Ptr(target), true), a));
                blocks.add(a, v, false, next, next_known);
            }
            Ctl::Stop => {
                v.push(Stmt::new(StmtKind::NoReturn, a));
                blocks.add(a, v, false, next, next_known);
            }
        }
    }
    blocks.finish()
}
