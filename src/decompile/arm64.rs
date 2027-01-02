//! AArch64: finding the function's instructions and lifting them to
//! statements.
//!
//! Registers are numbered x0..x30 (0..30), sp (31) and v0..v31 (32..63);
//! the zero register reads as 0.

use crate::hmap::HashMap;
use std::collections::{BTreeMap, BTreeSet};

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{
    InstDecoder, Instruction, Opcode, Operand, SIMDSizeCode, ShiftStyle, SizeCode,
};

use super::Ctx;
use super::ir::*;

pub const SP: u8 = 31;
pub const FP: u8 = 29;
pub const LR: u8 = 30;
pub const V0: u8 = 32;

/// A 64-bit number to be converted as an unsigned one.
pub(super) fn unsigned64(x: Expr) -> Expr {
    Expr::Call(Box::new(Callee::Named("__u64".into())), vec![x])
}

pub fn reg_name(r: u8, w: u8) -> String {
    match r {
        SP => "sp".into(),
        r if r >= V0 => match w {
            4 => format!("s{}", r - V0),
            8 => format!("d{}", r - V0),
            _ => format!("v{}", r - V0),
        },
        r if w <= 4 => format!("w{r}"),
        r => format!("x{r}"),
    }
}

/// Registers a call may change, and the ones arguments are passed in.
pub fn call_regs() -> (Vec<Loc>, Vec<Loc>) {
    let clobbers = (0..=18u8)
        .chain([LR])
        .chain((0..8).map(|v| V0 + v))
        .chain((16..32).map(|v| V0 + v))
        .map(Loc::Reg)
        .collect();
    let args = (0..8u8).map(Loc::Reg).collect();
    (clobbers, args)
}

/// Go 1.18+ ARM64 register ABI (`ABIInternal`): 16 integer argument registers
/// (`x0`–`x15`), 16 floating-point argument registers (`v0`–`v15`), `x28` is
/// the goroutine pointer `g`, and all other non-reserved registers are
/// caller-saved.
pub fn go_call_regs() -> (Vec<Loc>, Vec<Loc>) {
    let clobbers = (0..=27u8)
        .chain([LR])
        .chain((0..32).map(|v| V0 + v))
        .map(Loc::Reg)
        .collect();
    let args = (0..16u8).map(Loc::Reg).collect();
    (clobbers, args)
}

pub struct Decoded {
    pub insns: BTreeMap<u64, Instruction>,
    pub leaders: BTreeSet<u64>,
    pub tables: HashMap<u64, Vec<u64>>,
    /// Where the jump tables are (start, end).
    pub data: Vec<(u64, u64)>,
    /// How each table's size was found, and its entries.
    pub sizes: HashMap<u64, (super::TableSize, usize)>,
}

fn decode(code: &[u8], start: u64, a: u64) -> Option<Instruction> {
    let off = (a - start) as usize;
    let bytes = code.get(off..off + 4)?;
    let mut reader = U8Reader::new(bytes);
    InstDecoder::default().decode(&mut reader).ok()
}

/// A branch's target, if it has one.
fn target(ins: &Instruction, pc: u64) -> Option<u64> {
    ins.operands.iter().find_map(|o| match o {
        Operand::PCOffset(off) => Some(pc.wrapping_add(*off as u64)),
        _ => None,
    })
}

fn is_branch_with_fallthrough(op: Opcode) -> bool {
    matches!(
        op,
        Opcode::Bcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ
    )
}

fn noreturn_call(ins: &Instruction, pc: u64, ctx: &Ctx) -> bool {
    ins.opcode == Opcode::BL
        && target(ins, pc).is_some_and(|t| {
            ctx.known_noreturn(t) || (ctx.name_at)(t).is_some_and(|n| super::is_noreturn(&n))
        })
}

///
/// `roots` are more entries (landing pads); with `fill`, code in the
/// function's range that nothing reaches is decoded too.
pub fn discover(code: &[u8], start: u64, ctx: &Ctx, roots: &[u64], fill: bool) -> Decoded {
    let end = start + code.len() as u64;
    let inside = |a: u64| a >= start && a < end;
    let mut d = Decoded {
        insns: BTreeMap::new(),
        leaders: BTreeSet::from([start]),
        tables: HashMap::default(),
        data: Vec::new(),
        sizes: HashMap::default(),
    };
    let mut work = vec![start];
    let mut extra: Vec<u64> = roots
        .iter()
        .rev()
        .copied()
        .filter(|&r| inside(r) && r % 4 == 0)
        .collect();
    let mut tried: BTreeSet<u64> = BTreeSet::new();
    // (The words of literal pools the code reads: data, however they
    // decode. Microsoft's compiler keeps pi after the function,
    // `44 2d 18 54` its low word: `bc.hi`. Change 1058.)
    let pools = !crate::switches::on("KIRE_ARM64_POOLS_AS_CODE");
    let mut pool: BTreeSet<u64> = BTreeSet::new();
    loop {
        while let Some(mut pc) = work.pop() {
            loop {
                if !inside(pc) || d.insns.contains_key(&pc) {
                    break;
                }
                let Some(ins) = decode(code, start, pc) else {
                    break;
                };
                if ins.opcode == Opcode::Invalid || ins.opcode == Opcode::UDF {
                    break;
                }
                d.insns.insert(pc, ins);
                if pools && let Some((t, n)) = pool_read(&ins, pc) {
                    pool.extend((0..n).step_by(4).map(|k| t.wrapping_add(k)));
                }
                if noreturn_call(&ins, pc, ctx) {
                    break;
                }
                match ins.opcode {
                    Opcode::RET | Opcode::RETAA | Opcode::RETAB | Opcode::ERET => break,
                    Opcode::B => {
                        if let Some(t) = target(&ins, pc).filter(|t| inside(*t)) {
                            d.leaders.insert(t);
                            work.push(t);
                        }
                        break;
                    }
                    Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => {
                        if let Some((ts, table, how)) = jump_table(&d, pc, ctx, start, end) {
                            for &t in &ts {
                                d.leaders.insert(t);
                                work.push(t);
                            }
                            d.sizes.insert(pc, (how, ts.len()));
                            d.tables.insert(pc, ts);
                            if table.1 > table.0 {
                                d.data.push(table);
                            }
                        }
                        break;
                    }
                    op if is_branch_with_fallthrough(op) => {
                        if let Some(t) = target(&ins, pc).filter(|t| inside(*t)) {
                            d.leaders.insert(t);
                            work.push(t);
                        }
                        d.leaders.insert(pc + 4);
                    }
                    _ => {}
                }
                pc += 4;
            }
        }
        if !extra.is_empty() {
            for r in extra.drain(..) {
                d.leaders.insert(r);
                work.push(r);
            }
            continue;
        }
        if fill && let Some(r) = gap_root(&d, code, start, &tried, &pool) {
            tried.insert(r);
            d.leaders.insert(r);
            work.push(r);
            continue;
        }
        break;
    }
    d
}

/// Where a load from a literal pool (`ldr d0, 0x18006f958`) reads, and how
/// many bytes.
fn pool_read(ins: &Instruction, pc: u64) -> Option<(u64, u64)> {
    if !matches!(ins.opcode, Opcode::LDR | Opcode::LDRSW) {
        return None;
    }
    let Operand::PCOffset(off) = ins.operands[1] else {
        return None;
    };
    let n = match ins.operands[0] {
        Operand::Register(SizeCode::X, _) if ins.opcode == Opcode::LDR => 8,
        Operand::SIMDRegister(SIMDSizeCode::D, _) => 8,
        Operand::SIMDRegister(SIMDSizeCode::Q, _) => 16,
        _ => 4,
    };
    Some((pc.wrapping_add(off as u64), n))
}

/// The first instruction in the function's range that nothing reached
/// (padding and jump tables aside), not tried before.
fn gap_root(
    d: &Decoded,
    code: &[u8],
    start: u64,
    tried: &BTreeSet<u64>,
    pool: &BTreeSet<u64>,
) -> Option<u64> {
    let end = start + (code.len() as u64 & !3);
    let mut p = start;
    while p < end {
        if d.insns.contains_key(&p) {
            p += 4;
            continue;
        }
        if let Some(&(_, e)) = d.data.iter().find(|r| p >= r.0 && p < r.1) {
            p = (e + 3) & !3;
            continue;
        }
        let off = (p - start) as usize;
        let Some(w) = crate::util::bytes::u32_le(code, off) else { break };
        if w == 0 || w == 0xd503_201f || tried.contains(&p) || pool.contains(&p) {
            p += 4;
            continue;
        }
        return Some(p);
    }
    None
}

/// `br` through a table of byte or halfword offsets (what gcc and clang
/// emit for switch statements): `ldrb w1, [table, w0, uxtw]; adr x2, base;
/// add x1, x2, w1, sxtb #2; br x1`.
fn jump_table(
    d: &Decoded,
    br: u64,
    ctx: &Ctx,
    start: u64,
    end: u64,
) -> Option<(Vec<u64>, (u64, u64), super::TableSize)> {
    use super::{TableFix, TableSize};
    let fix = ctx.table_fix(br);
    if let Some(TableFix::Targets(ts)) = &fix {
        let ts: Vec<u64> = ts
            .iter()
            .copied()
            .filter(|t| (start..end).contains(t))
            .collect();
        return (!ts.is_empty()).then_some((ts, (0, 0), TableSize::Given));
    }
    let mut path = Vec::new();
    let mut a = br;
    for _ in 0..12 {
        let ins = d.insns.get(&a)?;
        path.push((a, *ins));
        if a < 4 || !d.insns.contains_key(&(a - 4)) || d.leaders.contains(&a) {
            break;
        }
        a -= 4;
    }
    path.reverse();
    // The bound: cmp wN, #n; b.hi default (in the block before, when the
    // table's block starts after the `b.hi`).
    let mut bound = path.clone();
    let mut b = path.first().map_or(br, |(a, _)| *a);
    for _ in 0..8 {
        let Some(ins) = b.checked_sub(4).and_then(|p| d.insns.get(&p)) else {
            break;
        };
        if matches!(ins.opcode, Opcode::B | Opcode::BR | Opcode::RET) {
            break;
        }
        b -= 4;
        bound.insert(0, (b, *ins));
    }
    // The compares and the conditional branch that tests each: the next
    // branch, other instructions between that leave the flags alone (MSVC:
    // `cmp w19, #5; mov w20, w1; b.hi`).
    let sets_flags = |o: Opcode| {
        matches!(
            o,
            Opcode::SUBS
                | Opcode::ADDS
                | Opcode::ANDS
                | Opcode::BICS
                | Opcode::ADCS
                | Opcode::SBCS
                | Opcode::CCMP
                | Opcode::CCMN
        )
    };
    let compares: Vec<(u64, u8)> = (0..bound.len())
        .filter_map(|i| {
            let ins = &bound[i].1;
            if ins.opcode != Opcode::SUBS || !matches!(ins.operands[0], Operand::Register(_, 31)) {
                return None;
            }
            let n = imm(&ins.operands[2])?;
            for (_, nx) in &bound[i + 1..] {
                if let Opcode::Bcc(c) = nx.opcode {
                    return Some((n, c));
                }
                if sets_flags(nx.opcode)
                    || matches!(nx.opcode, Opcode::B | Opcode::BR | Opcode::RET)
                {
                    return None;
                }
            }
            None
        })
        .collect();
    let mut count = None;
    for &(n, c) in &compares {
        count = match c {
            8 => Some(n + 1), // hi
            2 => Some(n),     // hs
            _ => count,
        };
    }
    // The table's block after a way out, reached by branches only (`cmp w4,
    // #0x55; b.ls L; ...; ret; L: ldrh w4, [x22, w4, uxtw #1]; ...; br
    // x4`, GCC's `moduleCreateArgvFromUserFormat` in Redis): the bound is
    // before the branch, and so are the registers set before the table.
    // Change 1040, `KIRE_TABLE_BRANCHED_TO_OFF`.
    let mut from = path.first().map_or(br, |(a, _)| *a);
    if !crate::switches::on("KIRE_TABLE_BRANCHED_TO_OFF")
        && d.insns
            .get(&from.wrapping_sub(4))
            // (Or after a call that doesn't come back, `__assert_fail`: Dear
            // ImGui's `GetTableRect`, whose switch was then on the byte
            // read from the table. Change 1050,
            // `KIRE_TABLE_AFTER_CALL_OFF`.)
            .is_none_or(|i| {
                matches!(i.opcode, Opcode::B | Opcode::BR | Opcode::RET)
                    || i.opcode == Opcode::BL && count.is_none() && !crate::switches::on("KIRE_TABLE_AFTER_CALL_OFF")
            })
    {
        let into: Vec<(u64, Instruction)> = d
            .insns
            .range(start..end)
            .filter(|(a, i)| {
                !matches!(i.opcode, Opcode::BL) && target(i, **a) == Some(from)
            })
            .map(|(a, i)| (*a, *i))
            .collect();
        // (In range on every way in, and by the same bound.)
        let bounds: Vec<Option<u64>> = into
            .iter()
            .map(|(a, i)| {
                let more = match i.opcode {
                    Opcode::Bcc(9) => 1, // ls
                    Opcode::Bcc(3) => 0, // lo
                    _ => return None,
                };
                for k in 1..=4 {
                    let c = d.insns.get(&a.checked_sub(4 * k)?)?;
                    if sets_flags(c.opcode) {
                        return (c.opcode == Opcode::SUBS && matches!(c.operands[0], Operand::Register(_, 31)))
                            .then(|| imm(&c.operands[2]))
                            .flatten()
                            .map(|n| n + more);
                    }
                }
                None
            })
            .collect();
        if count.is_none()
            && let Some(&Some(n)) = bounds.first()
            && bounds.iter().all(|b| *b == Some(n))
        {
            count = Some(n);
        }
        if let Some((a, _)) = into.first() {
            from = *a;
        }
    }
    // An unsigned lower bound too, the index less it (MSVC: `cmp w8, #10;
    // b.hi; cmp w8, #5; b.lo; sub w10, w8, #5`; ARM64 Lua's `getgclist`,
    // whose table of 6 had been read as 11 and given up, a computed jump
    // into its own code): as many as lie between. Change 636,
    // `KIRE_ARM64_TABLE_LOW_OFF`.
    if let Some(c) = count
        && !crate::switches::on("KIRE_ARM64_TABLE_LOW_OFF")
    {
        let low = compares.iter().find_map(|&(n, k)| match k {
            3 => Some(n),     // lo
            9 => Some(n + 1), // ls
            _ => None,
        });
        if let Some(l) = low
            && l > 0
            && l < c
            && path.iter().any(|(_, i)| i.opcode == Opcode::SUB && imm(&i.operands[2]) == Some(l))
        {
            count = Some(c - l);
        }
    }
    // A signed range (MSVC: `cmp w8, #0x39; b.gt; cmp w8, #0x31; b.lt;
    // sub w10, w8, #0x31`): as many as it holds.
    if count.is_none() {
        let (mut hi, mut lo) = (None, None);
        for &(n, c) in &compares {
            match c {
                12 => hi = Some(n + 1), // gt
                10 => hi = Some(n),     // ge
                11 => lo = Some(n),     // lt
                13 => lo = Some(n + 1), // le
                _ => {}
            }
        }
        if let (Some(h), Some(l)) = (hi, lo)
            && h > l
        {
            count = Some(h - l);
        }
    }
    let mut lift = Lifter::new(ctx);
    let mut env: HashMap<Loc, Expr> = HashMap::default();
    // Registers set to an address before the path (MSVC sets the table's
    // address once, before the loop around the switch: `adr x9, table`).
    {
        let mut seen: crate::hmap::HashSet<u16> = crate::hmap::HashSet::default();
        let before: Vec<(u64, Instruction)> = d
            .insns
            .range(..from)
            .rev()
            .take(400)
            .map(|(a, i)| (*a, *i))
            .collect();
        // (An `add`'s destination is `RegisterOrSP`, which had been
        // passed over: clang's `adrp x24, table; add x24, x24, :lo12:`
        // before the loop around FreeBSD AArch64 SQLite's
        // `exprImpliesNotNull` left its table unread. Item 7,
        // `KIRE_ARM64_TABLE_ADD_SP_OFF`.)
        let add_sp = !crate::switches::on("KIRE_ARM64_TABLE_ADD_SP_OFF");
        // (Not what a way out laid out between restores, `ldp x19, x20,
        // [sp, 16]; ldp x29, x30, [sp], 48; ret`: as on x86-64. Change
        // 976, `KIRE_TABLE_BASE_POPPED`.)
        let popped = crate::switches::on("KIRE_TABLE_BASE_POPPED");
        let mut way_out = false;
        for (k, (pc, ins)) in before.iter().enumerate() {
            match ins.opcode {
                Opcode::RET | Opcode::B => way_out = true,
                Opcode::LDP | Opcode::LDR
                    if matches!(
                        ins.operands.get(if ins.opcode == Opcode::LDP { 2 } else { 1 }),
                        Some(Operand::RegPreIndex(31, ..) | Operand::RegPostIndex(31, ..))
                    ) => {}
                _ => way_out = false,
            }
            if way_out && !popped {
                continue;
            }
            let r = match ins.operands.first() {
                Some(Operand::Register(_, r)) => r,
                Some(Operand::RegisterOrSP(_, r)) if add_sp && *r != 31 => r,
                _ => continue,
            };
            if !seen.insert(*r) {
                continue;
            }
            // adr; or adrp then add. (Other instructions scheduled between
            // the two, a store of the register's no write: `adrp x22,
            // table; ...; stp x19, x20, [sp, #64]; add x22, x22, #0xbf8`,
            // Lua's `luaV_execute` in Redis by GCC, whose whole `switch`
            // was missing. Change 1040, `KIRE_TABLE_ADRP_APART_OFF`.)
            let far = if crate::switches::on("KIRE_TABLE_ADRP_APART_OFF") { 1 } else { 24 };
            let page = (k + 1..before.len().min(k + 1 + far)).find(|&j| {
                let i = &before[j].1;
                far == 1
                    || (!matches!(i.opcode, Opcode::STR | Opcode::STP | Opcode::STRB | Opcode::STRH)
                        && matches!(i.operands.first(),
                            Some(Operand::Register(_, x) | Operand::RegisterOrSP(_, x)) if x == r))
                    || matches!(i.opcode, Opcode::B | Opcode::BR | Opcode::RET)
                    || (i.opcode == Opcode::LDP && matches!(i.operands.get(1), Some(Operand::Register(_, x)) if x == r))
            });
            let seq: Vec<&(u64, Instruction)> = match ins.opcode {
                Opcode::ADR => vec![&before[k]],
                Opcode::ADD
                    if matches!(ins.operands[1], Operand::RegisterOrSP(_, x) | Operand::Register(_, x) if x == *r)
                        && page.is_some_and(|j| {
                            let p = &before[j].1;
                            p.opcode == Opcode::ADRP
                                && matches!(p.operands[0], Operand::Register(_, x) if x == *r)
                        }) =>
                {
                    vec![&before[page.unwrap_or(k + 1)], &before[k]]
                }
                _ => continue,
            };
            let _ = pc;
            let mut l = Lifter::new(ctx);
            let mut local: HashMap<Loc, Expr> = HashMap::default();
            for (a, i) in seq {
                for st in l.lift(i, *a) {
                    if let StmtKind::Assign(loc, e) = st.kind {
                        let e = super::simplify::simplify(e.map(&mut |x| match x {
                            Expr::Loc(l) => local.get(&l).cloned().unwrap_or(Expr::Loc(l)),
                            x => x,
                        }));
                        local.insert(loc, e);
                    }
                }
            }
            if let Some(v) = local.get(&Loc::Reg(*r as u8))
                && matches!(v, Expr::Global(_) | Expr::Const(..))
            {
                env.insert(Loc::Reg(*r as u8), v.clone());
            }
        }
    }
    for (pc, ins) in &path {
        for s in lift.lift(ins, *pc) {
            if let StmtKind::Assign(l, e) = s.kind {
                let e = super::simplify::simplify(e.map(&mut |x| match x {
                    Expr::Loc(l) => env.get(&l).cloned().unwrap_or(Expr::Loc(l)),
                    x => x,
                }));
                env.insert(l, e);
            }
        }
    }
    let (_, last) = path.last()?;
    let Operand::Register(_, r) = last.operands[0] else {
        return None;
    };
    let t = env.get(&Loc::Reg(r as u8))?.clone();
    // base + (ext(load(table + idx * size)) << 2)
    let Expr::Bin(BinOp::Add, x, y, _) = &t else {
        return None;
    };
    let (base, off) = match (&**x, &**y) {
        (Expr::Global(b), o) | (o, Expr::Global(b)) => (*b, o),
        _ => return None,
    };
    let (inner, shift) = match off {
        Expr::Bin(BinOp::Shl, i, s, _) => match **s {
            Expr::Const(s, _) => (&**i, s),
            _ => return None,
        },
        Expr::Bin(BinOp::Mul, i, s, _) => match **s {
            Expr::Const(4, _) => (&**i, 2),
            _ => return None,
        },
        i => (i, 0),
    };
    let (load, signed) = match inner {
        Expr::Sext(l, ..) => (&**l, true),
        Expr::Zext(l, ..) => (&**l, false),
        l => (l, false),
    };
    let Expr::Load(addr, w, _) = load else {
        return None;
    };
    let w = *w as u64;
    let table = match &**addr {
        Expr::Bin(BinOp::Add, a, _, _) => match **a {
            Expr::Global(t) => t,
            _ => return None,
        },
        _ => return None,
    };
    let given = match fix {
        Some(TableFix::Count(n)) => {
            count = Some(n);
            true
        }
        _ => false,
    };
    let n = count.unwrap_or(256).min(1024);
    let mut out = Vec::new();
    for i in 0..n {
        let Some(bytes) = (ctx.read)(table + i * w, w as usize) else {
            break;
        };
        let mut v = 0u64;
        for (k, b) in bytes.iter().enumerate() {
            v |= (*b as u64) << (8 * k);
        }
        let v = if signed {
            sign_extend(v, w as u8)
        } else {
            v as i64
        };
        let t = (base as i64).wrapping_add(v << shift) as u64;
        if t < start || t >= end {
            if count.is_some() && !given {
                return None;
            }
            break;
        }
        // (No range check found: not an entry leading into the table read
        // so far, the padding after it (an offset of 0 from the table).
        // MSVC ARM64 Lua's `markmt`: its table of 8
        // read as 13, the four zeros after it taken for jumps on to
        // `markmt+0x14c`, with every argument register, and so seven
        // parameters for it and all that call it. Change 806,
        // `KIRE_ARM64_TABLE_INTO_ITSELF_OFF`.)
        if count.is_none()
            && t >= table
            && t < table + (i + 1) * w
            && !crate::switches::on("KIRE_ARM64_TABLE_INTO_ITSELF_OFF")
        {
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
    let len = out.len() as u64 * w;
    (!out.is_empty()).then_some((out, (table, table + len), how))
}

fn imm(o: &Operand) -> Option<u64> {
    match o {
        Operand::Immediate(v) => Some(*v as u64),
        Operand::Imm64(v) => Some(*v),
        Operand::Imm16(v) => Some(*v as u64),
        Operand::ImmShift(v, s) => Some((*v as u64) << s),
        _ => None,
    }
}

/// What set the flags last (for the meaning of the carry flag).
#[derive(Clone, Copy, PartialEq)]
enum FlagsBy {
    Sub,
    Other,
    FCmp,
}

pub struct Lifter {
    flags_by: FlagsBy,
    /// Whether the next `fccmp` may be lifted: none of the conditions that
    /// read its flags would read its fixed NZCV wrongly (see `fccmp_safe`).
    pub fccmp_ok: bool,
    /// What the conditions `lo` and `mi` after it are to read where it
    /// didn't compare (`fccmp_reads`).
    pub fccmp_less: Option<bool>,
    /// Multiply-adds as the one instruction they are, rounded once
    /// (`__fused_madd`): in C that compiles and where code is run. The
    /// readable view has `a * b + c`.
    pub fused: bool,
}

fn width(s: SizeCode) -> u8 {
    match s {
        SizeCode::X => 8,
        SizeCode::W => 4,
    }
}

/// The place in the thread's block (x18, Windows) an address is.
pub(super) fn teb_offset(a: &Expr) -> Option<u64> {
    let x18 = |e: &Expr| matches!(e, Expr::Loc(Loc::Reg(18)));
    match a {
        a if x18(a) => Some(0),
        Expr::Bin(BinOp::Add, b, c, _) if x18(b) => match **c {
            Expr::Const(c, _) => Some(c),
            _ => None,
        },
        _ => None,
    }
}

impl Lifter {
    pub fn new(ctx: &Ctx) -> Lifter {
        Lifter {
            flags_by: FlagsBy::Other,
            fccmp_ok: false,
            fccmp_less: None,
            fused: ctx.compilable.get() && !crate::switches::on("KIRE_ARM64_FMA_IN_TWO"),
        }
    }

    /// Reset tracked flag-producer state (e.g. after `svc` updates `PSTATE.C`
    /// directly via BSD's carry-flag error convention).
    pub fn reset_flags_by(&mut self) {
        self.flags_by = FlagsBy::Other;
    }

    /// A general register read at a width (register 31 is zero).
    fn reg(&self, r: u16, w: u8, sp: bool) -> Expr {
        if r == 31 && !sp {
            return Expr::c(0, w);
        }
        let e = Expr::reg(r as u8);
        if w < 8 { Expr::trunc(e, w) } else { e }
    }

    fn read(&self, o: &Operand, w: u8) -> Option<Expr> {
        Some(match o {
            Operand::Register(s, r) => self.reg(*r, width(*s), false),
            Operand::RegisterOrSP(s, r) => self.reg(*r, width(*s), true),
            Operand::Immediate(v) => Expr::c(*v as u64, w),
            Operand::Imm64(v) => Expr::c(*v, w),
            Operand::Imm16(v) => Expr::c(*v as u64, w),
            Operand::ImmShift(v, s) => Expr::c((*v as u64) << s, w),
            Operand::RegShift(style, amt, s, r) => {
                let x = self.reg(*r, width(*s), false);
                shifted(x, *style, *amt, width(*s), w)?
            }
            // (A byte or 16 bits of a vector register, `str b16, [x8,
            // #0x100]` ending MSVC ARM64's zeroing of 257 bytes in
            // `_setmbcp_nolock`: those bits, as a number, not a float of
            // that width, which C has none of (printed `*(double*)`, eight
            // bytes stored). Change 841, `KIRE_ARM64_NARROW_SIMD_FLOAT`.)
            Operand::SIMDRegister(sz, r) => {
                let _ = sz;
                Expr::Bits(Box::new(Expr::reg(V0 + *r as u8)), w, w >= 4 || narrow_simd_off())
            }
            _ => return None,
        })
    }

    /// Write a general register: 32-bit writes clear the upper half.
    fn write(&self, o: &Operand, v: Expr, out: &mut Vec<StmtKind>) -> Option<()> {
        match o {
            Operand::Register(_, 31) => {}
            Operand::Register(s, r) | Operand::RegisterOrSP(s, r) => {
                let v = if width(*s) == 4 {
                    Expr::zext(v, 4, 8)
                } else {
                    v
                };
                out.push(StmtKind::Assign(Loc::Reg(*r as u8), v));
            }
            Operand::SIMDRegister(_, r) => out.push(StmtKind::Assign(Loc::Reg(V0 + *r as u8), v)),
            _ => return None,
        }
        Some(())
    }

    fn op_width(o: &Operand) -> u8 {
        match o {
            Operand::Register(s, _) | Operand::RegisterOrSP(s, _) => width(*s),
            Operand::SIMDRegister(sz, _) => match format!("{sz:?}").as_str() {
                "S" => 4,
                "H" => 2,
                "B" => 1,
                "Q" => 16,
                _ => 8,
            },
            _ => 8,
        }
    }

    /// The address of a memory operand, and the base register update
    /// (pre- or post-index writeback) to do before and after.
    fn mem(&self, o: &Operand, pc: u64) -> Option<(Expr, Option<StmtKind>, Option<StmtKind>)> {
        Some(match o {
            Operand::RegPreIndex(r, off, wb) => {
                let base = self.reg(*r, 8, true);
                let a = Expr::bin(BinOp::Add, base, Expr::c(*off as i64 as u64, 8), 8);
                if *wb {
                    (
                        Expr::reg(*r as u8),
                        Some(StmtKind::Assign(Loc::Reg(*r as u8), a)),
                        None,
                    )
                } else {
                    (a, None, None)
                }
            }
            Operand::RegPostIndex(r, off) => {
                let base = self.reg(*r, 8, true);
                let next = Expr::bin(BinOp::Add, base.clone(), Expr::c(*off as i64 as u64, 8), 8);
                (base, None, Some(StmtKind::Assign(Loc::Reg(*r as u8), next)))
            }
            Operand::RegRegOffset(n, m, s, style, amt) => {
                let base = self.reg(*n, 8, true);
                let idx = shifted(self.reg(*m, width(*s), false), *style, *amt, width(*s), 8)?;
                (Expr::bin(BinOp::Add, base, idx, 8), None, None)
            }
            Operand::PCOffset(off) => (Expr::Global(pc.wrapping_add(*off as u64)), None, None),
            _ => return None,
        })
    }

    pub fn text(ins: &Instruction) -> String {
        ins.to_string()
    }

    pub fn lift(&mut self, ins: &Instruction, pc: u64) -> Vec<Stmt> {
        let kinds = self
            .lift_kinds(ins, pc)
            .or_else(|| self.neon(ins, pc))
            .unwrap_or_else(|| vec![asm(ins)]);
        kinds.into_iter().map(|k| Stmt::new(k, pc)).collect()
    }

    /// Before an `fccmp` is lifted: `next` the instructions after it.
    pub fn look_after_fccmp(&mut self, ins: &Instruction, next: &[Instruction]) {
        if crate::switches::on("KIRE_FCCMP_MIXED_AS_ASM") || crate::switches::on("KIRE_A64_FCMP_NAN_OFF") {
            self.fccmp_ok = fccmp_safe(ins, next);
            self.fccmp_less = None;
        } else {
            self.fccmp_less = fccmp_reads(ins, next);
            self.fccmp_ok = self.fccmp_less.is_some();
        }
    }

    fn cond(&self, c: u8) -> Expr {
        // AArch64 condition -> x86 condition with the same meaning for
        // the operation that set the flags (after a subtraction the carry
        // means "no borrow").
        let sub = self.flags_by == FlagsBy::Sub;
        // (A float compare's: V is unordered, `mi` and `ls` an ordered less,
        // `hi` and `hs` greater or unordered, as 32-bit ARM's since change
        // 611: `isnan(x)`, `fcmp d0, d0; b.vs`, was never true (MSVC's
        // `__math_invalid`), and `a < b` was `!(a >= b)`, true for a NaN.
        // Change 1047, `KIRE_A64_FCMP_NAN_OFF`.)
        if self.flags_by == FlagsBy::FCmp && !crate::switches::on("KIRE_A64_FCMP_NAN_OFF") {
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
                if sub || self.flags_by == FlagsBy::FCmp {
                    Cc::Ae
                } else {
                    Cc::B
                }
            }
            4 => {
                if self.flags_by == FlagsBy::FCmp {
                    Cc::B
                } else {
                    Cc::S
                }
            }
            6 => Cc::O,
            8 => {
                if sub || self.flags_by == FlagsBy::FCmp {
                    Cc::A
                } else {
                    return Expr::Unknown("hi".into());
                }
            }
            10 => {
                if self.flags_by == FlagsBy::FCmp {
                    Cc::Ae
                } else {
                    Cc::Ge
                }
            }
            12 => {
                if self.flags_by == FlagsBy::FCmp {
                    Cc::A
                } else {
                    Cc::G
                }
            }
            _ => return Expr::Const(1, 1),
        };
        let cc = if c & 1 == 1 && c != 15 {
            cc.negate()
        } else {
            cc
        };
        // FCmp: LT is "less or unordered", LE the same with equal.
        let cc = match (self.flags_by, c) {
            (FlagsBy::FCmp, 11) => Cc::B,
            (FlagsBy::FCmp, 13) => Cc::Be,
            _ => cc,
        };
        Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags)))
    }

    fn lift_kinds(&mut self, ins: &Instruction, pc: u64) -> Option<Vec<StmtKind>> {
        use Opcode as O;
        let ops = &ins.operands;
        let mut out = Vec::new();
        let w0 = Self::op_width(&ops[0]);
        match ins.opcode {
            O::HINT
            | O::PACIASP
            | O::PACIBSP
            | O::AUTIASP
            | O::AUTIBSP
            | O::PACIAZ
            | O::PACIBZ
            | O::AUTIAZ
            | O::AUTIBZ
            | O::XPACLRI
            | O::ISB
            | O::DSB(_)
            | O::DMB(_)
            | O::PRFM
            | O::PRFUM
            | O::CLREX => {
                out.push(StmtKind::Nop);
            }
            // Cache maintenance by address (`dc cvau`, `dc civac`, `ic
            // ivau`: what a stub does after writing code) changes nothing
            // a program sees. (Not `dc zva`, which zeroes.)
            O::SYS(sys)
                if sys.op1() == 3
                    && matches!(ops[1], Operand::ControlReg(7))
                    && matches!(ops[2], Operand::ControlReg(5 | 10 | 11 | 14))
                    && !crate::switches::on("KIRE_ARM64_SYSREGS_OFF") =>
            {
                out.push(StmtKind::Nop);
            }
            // The registers a program at EL0 reads to size those loops:
            // CTR_EL0 (lines of 64 bytes, as a Cortex-A53's), DCZID_EL0.
            O::MRS
                if matches!(ops[1], Operand::SystemReg(0x5801 | 0x5807))
                    && !crate::switches::on("KIRE_ARM64_SYSREGS_OFF") =>
            {
                let v = if matches!(ops[1], Operand::SystemReg(0x5801)) { 0x8444_c004 } else { 4 };
                self.write(&ops[0], Expr::c(v, 8), &mut out)?;
            }
            // The thread pointer, TPIDR_EL0 (s3_3_c13_c0_2; TPIDRRO_EL0 the
            // same, read-only): `__builtin_thread_pointer()`, which both
            // compilers build to the same `mrs`, its result the variable's.
            // As `__asm` the C wrote the register behind the compiler's
            // back, the variable left 0 and whatever the compiler kept in
            // that register lost: FreeBSD AArch64 bzip2's
            // `bzopen_or_bzdopen` (its inlined `isdigit`, thread-local
            // `_ThreadRuneLocale`). Item 7, `KIRE_ARM64_SYSREGS_OFF`.
            O::MRS
                if matches!(ops[1], Operand::SystemReg(0x5e82 | 0x5e83))
                    && matches!(ops[0], Operand::Register(..))
                    && !crate::switches::on("KIRE_ARM64_SYSREGS_OFF") =>
            {
                let v = Expr::Call(Box::new(Callee::Named("__builtin_thread_pointer".into())), Vec::new());
                self.write(&ops[0], v, &mut out)?;
            }
            // The floating-point control and status registers (the C
            // library's floating-point environment: `_ctrlfp`, `_statfp`):
            // as helpers both compilers can build (they had been asm,
            // which MSVC's C writes as `__debugbreak()`). FPCR is
            // s3_3_c4_c4_0, FPSR s3_3_c4_c4_1 (MSVC's `ARM64_SYSREG`
            // numbers). Change 478, `KIRE_X87_CONTROL_AS_ASM`.
            O::MRS
                if matches!(ops[1], Operand::SystemReg(0x5a20 | 0x5a21))
                    && !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") =>
            {
                let f = if matches!(ops[1], Operand::SystemReg(0x5a20)) { "__getfpcr" } else { "__getfpsr" };
                self.write(&ops[0], Expr::Call(Box::new(Callee::Named(f.into())), Vec::new()), &mut out)?;
            }
            O::MSR
                if matches!(ops[0], Operand::SystemReg(0x5a20 | 0x5a21))
                    && matches!(ops[1], Operand::Register(..))
                    && !crate::switches::on("KIRE_X87_CONTROL_AS_ASM") =>
            {
                let f = if matches!(ops[0], Operand::SystemReg(0x5a20)) { "__setfpcr" } else { "__setfpsr" };
                let v = self.read(&ops[1], 8)?;
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named(f.into()),
                    args: vec![v],
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
            }
            O::MOVZ => {
                let v = self.read(&ops[1], w0)?;
                self.write(&ops[0], v, &mut out)?;
            }
            O::MOVN => {
                let v = self.read(&ops[1], w0)?;
                self.write(&ops[0], Expr::Not(Box::new(v), w0), &mut out)?;
            }
            O::MOVK => {
                let Operand::ImmShift(v, s) = ops[1] else {
                    return None;
                };
                let Operand::Register(sz, r) = ops[0] else {
                    return None;
                };
                let cur = self.reg(r, width(sz), false);
                let m = !(0xffffu64 << s);
                let v = Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::And, cur, Expr::c(m, w0), w0),
                    Expr::c((v as u64) << s, w0),
                    w0,
                );
                self.write(&ops[0], v, &mut out)?;
            }
            O::ADD
            | O::SUB
            | O::AND
            | O::ORR
            | O::EOR
            | O::ORN
            | O::BIC
            | O::EON
            | O::ADDS
            | O::SUBS
            | O::ANDS
            | O::BICS
                // (`add d1, d3, d4`, a D register's 64 bits as a number:
                // `vadd_s64(v3, v4)`, not a sum of whole vectors.)
                if !(matches!(ops[0], Operand::SIMDRegister(..))
                    && matches!(ins.opcode, O::ADD | O::SUB)
                    && !crate::switches::on("KIRE_ARM64_FLOAT_LANES_AS_ASM")) =>
            {
                let a = self.read(&ops[1], w0)?;
                let mut b = self.read(&ops[2], w0)?;
                if matches!(ins.opcode, O::ORN | O::BIC | O::EON | O::BICS) {
                    b = Expr::Not(Box::new(b), w0);
                }
                let mut op = match ins.opcode {
                    O::ADD | O::ADDS => BinOp::Add,
                    O::SUB | O::SUBS => BinOp::Sub,
                    O::AND | O::ANDS | O::BIC | O::BICS => BinOp::And,
                    O::ORR | O::ORN => BinOp::Or,
                    _ => BinOp::Xor,
                };
                let sets = matches!(ins.opcode, O::ADDS | O::SUBS | O::ANDS | O::BICS);
                let to_zero = matches!(ops[0], Operand::Register(_, 31));
                // (`cmn x0, #n` sets every flag as `cmp x0, #-n` does, n
                // neither 0 nor the sign bit alone: as that, so `b.hi`
                // after it reads too (MSVC ARM64's `_malloc_base`, `cmn
                // x0, #0x20; b.hi` for `size > _HEAP_MAXREQ`, had been
                // `__unknown("hi")`, its call never made). Change 842,
                // `KIRE_ARM64_CMN_AS_CMP_OFF`.)
                if sets
                    && to_zero
                    && op == BinOp::Add
                    && !crate::switches::on("KIRE_ARM64_CMN_AS_CMP_OFF")
                    && let Expr::Const(n, cw) = b.clone()
                {
                    let m = if w0 >= 8 { u64::MAX } else { (1u64 << (8 * w0 as u32)) - 1 };
                    let n = n & m;
                    if n != 0 && n != (m >> 1) + 1 {
                        op = BinOp::Sub;
                        b = Expr::Const(n.wrapping_neg() & m, cw);
                    }
                }
                if sets && to_zero {
                    // cmp, cmn, tst
                    let (fop, a2, b2) = match op {
                        BinOp::Sub => (FlagOp::Sub, a, b),
                        BinOp::Add => (FlagOp::AddR, Expr::bin(BinOp::Add, a, b.clone(), w0), b),
                        _ => (FlagOp::Logic, a, b),
                    };
                    self.flags_by = if op == BinOp::Sub {
                        FlagsBy::Sub
                    } else {
                        FlagsBy::Other
                    };
                    out.push(StmtKind::Assign(
                        Loc::Flags,
                        Expr::Flags(fop, Box::new(a2), Box::new(b2), w0),
                    ));
                    return Some(out);
                }
                // (`adds w4, w4, w4`: the flags need the operand as it
                // was, not as the write leaves it.)
                let b = if sets && !crate::switches::on("KIRE_ARM64_ADDS_OPERAND_OFF") {
                    out.push(StmtKind::Assign(Loc::Temp(2), b));
                    Expr::Loc(Loc::Temp(2))
                } else {
                    b
                };
                // mov x0, x1 is orr x0, xzr, x1
                self.write(&ops[0], Expr::bin(op, a, b.clone(), w0), &mut out)?;
                if sets {
                    let r = self.read(&ops[0], w0)?;
                    let fop = match op {
                        BinOp::Sub => FlagOp::SubR,
                        BinOp::Add => FlagOp::AddR,
                        _ => FlagOp::LogicR,
                    };
                    self.flags_by = if op == BinOp::Sub {
                        FlagsBy::Sub
                    } else {
                        FlagsBy::Other
                    };
                    out.push(StmtKind::Assign(
                        Loc::Flags,
                        Expr::Flags(fop, Box::new(r), Box::new(b), w0),
                    ));
                }
            }
            // a + b + C, a - b - !C (the carry: what the flags say, as
            // `cs` reads it; UPX's decompressors, 64-bit sums).
            O::ADC | O::ADCS | O::SBC | O::SBCS if !crate::switches::on("KIRE_ARM64_ADC_OFF") => {
                let a = self.read(&ops[1], w0)?;
                let b = self.read(&ops[2], w0)?;
                let carry_in = self.cond(2);
                if matches!(carry_in, Expr::Unknown(_)) {
                    return None;
                }
                // (Kept: the flags below need it after the write.)
                out.push(StmtKind::Assign(Loc::Temp(3), carry_in));
                let cin = Expr::Loc(Loc::Temp(3));
                let add = matches!(ins.opcode, O::ADC | O::ADCS);
                // (The operand as it was: `adcs w4, w4, w4` changes it.)
                out.push(StmtKind::Assign(Loc::Temp(2), b));
                let b = Expr::Loc(Loc::Temp(2));
                let c = Expr::zext(cin.clone(), 1, w0);
                let v = if add {
                    Expr::bin(BinOp::Add, Expr::bin(BinOp::Add, a, b.clone(), w0), c, w0)
                } else {
                    // a - b - (1 - C)
                    let borrow = Expr::bin(BinOp::Xor, c, Expr::c(1, w0), w0);
                    Expr::bin(BinOp::Sub, Expr::bin(BinOp::Sub, a, b.clone(), w0), borrow, w0)
                };
                self.write(&ops[0], v, &mut out)?;
                if matches!(ins.opcode, O::ADCS | O::SBCS) {
                    let r = self.read(&ops[0], w0)?;
                    // With the carry in (add) or no borrow in (sub), the
                    // carry out is r <= b; else as for add and sub.
                    let (with, without, take_with) = if add {
                        (FlagOp::AddCR, FlagOp::AddR, cin)
                    } else {
                        (FlagOp::SubCR, FlagOp::SubR, Expr::Not(Box::new(cin), 1))
                    };
                    let flags = Expr::Select(
                        Box::new(take_with),
                        Box::new(Expr::Flags(with, Box::new(r.clone()), Box::new(b.clone()), w0)),
                        Box::new(Expr::Flags(without, Box::new(r), Box::new(b), w0)),
                    );
                    self.flags_by = if add { FlagsBy::Other } else { FlagsBy::Sub };
                    out.push(StmtKind::Assign(Loc::Flags, flags));
                }
            }
            O::CCMP | O::CCMN => {
                // flags = cond ? cmp(a, b) : nzcv
                let Operand::ConditionCode(c) = ops[3] else {
                    return None;
                };
                let a = self.read(&ops[0], w0)?;
                let b = self.read(&ops[1], w0)?;
                let nzcv = imm(&ops[2])?;
                let cond = self.cond(c);
                // NZCV -> x86 flags (after a compare the carry is inverted).
                let (n, z, cy, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
                let fixed =
                    (!cy as u64) | ((z as u64) << 1) | ((n as u64) << 2) | ((v as u64) << 3);
                let cmp = if ins.opcode == O::CCMP {
                    Expr::Flags(FlagOp::Sub, Box::new(a), Box::new(b), w0)
                } else {
                    Expr::Flags(
                        FlagOp::AddR,
                        Box::new(Expr::bin(BinOp::Add, a, b.clone(), w0)),
                        Box::new(b),
                        w0,
                    )
                };
                let fixed = Expr::Flags(
                    FlagOp::Fixed,
                    Box::new(Expr::c(fixed, 1)),
                    Box::new(Expr::c(0, 1)),
                    w0,
                );
                self.flags_by = FlagsBy::Sub;
                out.push(StmtKind::Assign(
                    Loc::Flags,
                    Expr::Select(Box::new(cond), Box::new(cmp), Box::new(fixed)),
                ));
            }
            // The checksum instructions, `crc32x w0, w0, x4` and `crc32cb`:
            // bit by bit, as x86's `crc32` (change 1010,
            // `KIRE_ARM64_CRC_AS_ASM`).
            O::CRC32B | O::CRC32H | O::CRC32W | O::CRC32X | O::CRC32CB | O::CRC32CH | O::CRC32CW | O::CRC32CX
                if !crate::switches::on("KIRE_ARM64_CRC_AS_ASM") =>
            {
                let n = match ins.opcode {
                    O::CRC32B | O::CRC32CB => 1u8,
                    O::CRC32H | O::CRC32CH => 2,
                    O::CRC32W | O::CRC32CW => 4,
                    _ => 8,
                };
                let f = if matches!(ins.opcode, O::CRC32CB | O::CRC32CH | O::CRC32CW | O::CRC32CX) { "__crc32c" } else { "__crc32" };
                let c = self.read(&ops[1], 4)?;
                let v = self.read(&ops[2], n.max(4))?;
                let v = if n < 4 { Expr::trunc(v, n) } else { v };
                let e = Expr::Call(
                    Box::new(Callee::Named(f.into())),
                    vec![Expr::zext(c, 4, 8), Expr::zext(v, n, 8), Expr::c(n as u64, 4)],
                );
                self.write(&ops[0], Expr::Trunc(Box::new(e), 4), &mut out)?;
            }
            O::CLZ | O::RBIT | O::REV | O::REV16 | O::REV32 => {
                let a = self.read(&ops[1], w0)?;
                let f = match (ins.opcode, w0) {
                    (O::CLZ, 8) => "__builtin_clzll",
                    (O::CLZ, _) => "__builtin_clz",
                    (O::RBIT, 8) if !crate::switches::on("KIRE_BIT_HELPERS_OFF") => "__rbit64",
                    (O::RBIT, _) => "__rbit",
                    (O::REV, 8) => "__builtin_bswap64",
                    (O::REV, _) => "__builtin_bswap32",
                    // (Of each halfword, each word of a 64-bit register.)
                    (O::REV16, 8) if !crate::switches::on("KIRE_BIT_HELPERS_OFF") => "__rev16_64",
                    (O::REV32, _) if !crate::switches::on("KIRE_BIT_HELPERS_OFF") => "__rev32_64",
                    _ => "__rev16",
                };
                let mut v = Expr::Call(Box::new(Callee::Named(f.into())), vec![a.clone()]);
                // (`clz` of 0 is the width, which `__builtin_clz` leaves
                // undefined.)
                if ins.opcode == O::CLZ && !crate::switches::on("KIRE_CLZ_ZERO_OFF") {
                    v = Expr::Select(
                        Box::new(Expr::cmp(CmpOp::Ne, a, Expr::c(0, w0), w0)),
                        Box::new(v),
                        Box::new(Expr::c(8 * w0 as u64, w0)),
                    );
                }
                self.write(&ops[0], v, &mut out)?;
            }
            O::MADD | O::MSUB => {
                let n = self.read(&ops[1], w0)?;
                let m = self.read(&ops[2], w0)?;
                let a = self.read(&ops[3], w0)?;
                let p = Expr::bin(BinOp::Mul, n, m, w0);
                let v = if ins.opcode == O::MADD {
                    Expr::bin(BinOp::Add, a, p, w0)
                } else {
                    Expr::bin(BinOp::Sub, a, p, w0)
                };
                self.write(&ops[0], v, &mut out)?;
            }
            // The high 64 bits of a 128-bit product (a division by a
            // constant, `umulh x10, x9, x10`), as for x86's `mul`.
            O::UMULH | O::SMULH => {
                let n = self.read(&ops[1], 8)?;
                let m = self.read(&ops[2], 8)?;
                let f = if ins.opcode == O::UMULH { "__umulh" } else { "__mulh" };
                self.write(
                    &ops[0],
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![n, m]),
                    &mut out,
                )?;
            }
            O::SDIV | O::UDIV | O::LSLV | O::LSRV | O::ASRV | O::RORV => {
                let a = self.read(&ops[1], w0)?;
                let b = self.read(&ops[2], w0)?;
                let op = match ins.opcode {
                    O::SDIV => BinOp::SDiv,
                    O::UDIV => BinOp::UDiv,
                    O::LSLV => BinOp::Shl,
                    O::LSRV => BinOp::Shr,
                    O::ASRV => BinOp::Sar,
                    _ => BinOp::Ror,
                };
                self.write(&ops[0], Expr::bin(op, a, b, w0), &mut out)?;
            }
            O::UBFM | O::SBFM => {
                let n = self.read(&ops[1], w0)?;
                let (immr, imms) = (imm(&ops[2])?, imm(&ops[3])?);
                let bits = w0 as u64 * 8;
                let v = if ins.opcode == O::UBFM {
                    if imms + 1 == immr {
                        // lsl
                        Expr::bin(BinOp::Shl, n, Expr::c(bits - immr, 1), w0)
                    } else if imms == bits - 1 {
                        Expr::bin(BinOp::Shr, n, Expr::c(immr, 1), w0)
                    } else if immr == 0 {
                        // uxtb, uxth, ubfx #0
                        Expr::bin(BinOp::And, n, Expr::c((1u64 << (imms + 1)) - 1, w0), w0)
                    } else if imms >= immr {
                        let m = (1u64 << (imms - immr + 1)) - 1;
                        Expr::bin(
                            BinOp::And,
                            Expr::bin(BinOp::Shr, n, Expr::c(immr, 1), w0),
                            Expr::c(m, w0),
                            w0,
                        )
                    } else {
                        // ubfiz
                        let m = (1u64 << (imms + 1)) - 1;
                        Expr::bin(
                            BinOp::Shl,
                            Expr::bin(BinOp::And, n, Expr::c(m, w0), w0),
                            Expr::c(bits - immr, 1),
                            w0,
                        )
                    }
                } else if immr == 0 && matches!(imms, 7 | 15 | 31) {
                    // sxtb, sxth, sxtw
                    let from = ((imms + 1) / 8) as u8;
                    let src = match &ops[1] {
                        Operand::Register(_, r) => self.reg(*r, from, false),
                        _ => return None,
                    };
                    Expr::sext(src, from, w0)
                } else if imms == bits - 1 {
                    Expr::bin(BinOp::Sar, n, Expr::c(immr, 1), w0)
                } else if imms >= immr {
                    // sbfx: bits immr..=imms, sign-extended.
                    let width = imms - immr + 1;
                    Expr::bin(
                        BinOp::Sar,
                        Expr::bin(BinOp::Shl, n, Expr::c(bits - (immr + width), 1), w0),
                        Expr::c(bits - width, 1),
                        w0,
                    )
                } else {
                    // sbfiz: the low imms+1 bits, sign-extended, shifted up.
                    let width = imms + 1;
                    let lsb = bits - immr;
                    let low = if matches!(width, 8 | 16 | 32) {
                        let from = (width / 8) as u8;
                        let src = match &ops[1] {
                            Operand::Register(_, r) => self.reg(*r, from, false),
                            _ => return None,
                        };
                        Expr::sext(src, from, w0)
                    } else {
                        Expr::bin(
                            BinOp::Sar,
                            Expr::bin(BinOp::Shl, n, Expr::c(bits - width, 1), w0),
                            Expr::c(bits - width, 1),
                            w0,
                        )
                    };
                    Expr::bin(BinOp::Shl, low, Expr::c(lsb, 1), w0)
                };
                self.write(&ops[0], v, &mut out)?;
            }
            O::ADR | O::ADRP => {
                let Operand::PCOffset(off) = ops[1] else {
                    return None;
                };
                let base = if ins.opcode == O::ADRP {
                    pc & !0xfff
                } else {
                    pc
                };
                self.write(
                    &ops[0],
                    Expr::Global(base.wrapping_add(off as u64)),
                    &mut out,
                )?;
            }
            O::LDR
            | O::LDRB
            | O::LDRH
            | O::LDRSB
            | O::LDRSH
            | O::LDRSW
            | O::LDUR
            | O::LDURB
            | O::LDURH
            | O::LDURSB
            | O::LDURSH
            | O::LDURSW
            | O::LDAR
            | O::LDARB
            | O::LDARH
            | O::LDAPR => {
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                let (mw, signed) = match ins.opcode {
                    O::LDRB | O::LDURB | O::LDARB => (1, false),
                    O::LDRH | O::LDURH | O::LDARH => (2, false),
                    O::LDRSB | O::LDURSB => (1, true),
                    O::LDRSH | O::LDURSH => (2, true),
                    O::LDRSW | O::LDURSW => (4, true),
                    _ => (w0, false),
                };
                // (A byte or 16 bits into a vector register, `ldr b0`/`ldr
                // h0`: bits, as no C float is that wide; change 841.)
                let fl = matches!(ops[0], Operand::SIMDRegister(..)) && (mw >= 4 || narrow_simd_off());
                let mut v = Expr::Load(Box::new(a), mw, fl);
                if mw < w0 && !fl {
                    v = if signed {
                        Expr::sext(v, mw, w0)
                    } else {
                        Expr::zext(v, mw, w0)
                    };
                }
                out.extend(pre);
                self.write(&ops[0], v, &mut out)?;
                out.extend(post);
            }
            O::STR
            | O::STRB
            | O::STRH
            | O::STUR
            | O::STURB
            | O::STURH
            | O::STLR
            | O::STLRB
            | O::STLRH => {
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                let mw = match ins.opcode {
                    O::STRB | O::STURB | O::STLRB => 1,
                    O::STRH | O::STURH | O::STLRH => 2,
                    _ => w0,
                };
                let v = match &ops[0] {
                    Operand::Register(_, r) => self.reg(*r, mw, false),
                    o => self.read(o, mw)?,
                };
                out.extend(pre);
                out.push(StmtKind::Store(a, v, mw));
                out.extend(post);
            }
            O::LDP | O::STP | O::LDPSW => {
                let (a, pre, post) = self.mem(&ops[2], pc)?;
                let w = if ins.opcode == O::LDPSW { 4 } else { w0 };
                out.extend(pre);
                // (`ldp w0, w2, [x0]`: the second word is at the address
                // as it was, not after the first load's write.)
                let a = match &ops[0] {
                    Operand::Register(_, r)
                        if ins.opcode != O::STP
                            && !crate::switches::on("KIRE_ARM64_LDP_BASE_OFF")
                            && {
                                let mut v = Vec::new();
                                a.reads(&mut v);
                                v.contains(&Loc::Reg(*r as u8))
                            } =>
                    {
                        out.push(StmtKind::Assign(Loc::Temp(2), a));
                        Expr::Loc(Loc::Temp(2))
                    }
                    _ => a,
                };
                for (k, o) in [&ops[0], &ops[1]].into_iter().enumerate() {
                    let addr = Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * w as u64, 8), 8);
                    if ins.opcode == O::STP {
                        let v = match o {
                            Operand::Register(_, r) => self.reg(*r, w, false),
                            o => self.read(o, w)?,
                        };
                        out.push(StmtKind::Store(addr, v, w));
                    } else {
                        let fl = matches!(o, Operand::SIMDRegister(..));
                        let mut v = Expr::Load(Box::new(addr), w, fl);
                        if ins.opcode == O::LDPSW {
                            v = Expr::sext(v, 4, 8);
                        }
                        self.write(o, v, &mut out)?;
                    }
                }
                out.extend(post);
            }
            O::CSEL | O::CSINC | O::CSINV | O::CSNEG => {
                let Operand::ConditionCode(c) = ops[3] else {
                    return None;
                };
                let n = self.read(&ops[1], w0)?;
                let m = self.read(&ops[2], w0)?;
                let other = match ins.opcode {
                    O::CSEL => m,
                    O::CSINC => Expr::bin(BinOp::Add, m, Expr::c(1, w0), w0),
                    O::CSINV => Expr::Not(Box::new(m), w0),
                    _ => Expr::Neg(Box::new(m), w0),
                };
                let v = Expr::Select(Box::new(self.cond(c)), Box::new(n), Box::new(other));
                self.write(&ops[0], v, &mut out)?;
            }
            O::B => {
                out.push(StmtKind::Jump(target(ins, pc)?));
            }
            O::Bcc(c) => {
                let t = target(ins, pc)?;
                out.push(StmtKind::Branch(self.cond(c), t, pc + 4));
            }
            O::CBZ | O::CBNZ => {
                let Operand::Register(s, r) = ops[0] else {
                    return None;
                };
                let v = self.reg(r, width(s), false);
                let op = if ins.opcode == O::CBZ {
                    CmpOp::Eq
                } else {
                    CmpOp::Ne
                };
                let c = Expr::cmp(op, v, Expr::c(0, width(s)), width(s));
                out.push(StmtKind::Branch(c, target(ins, pc)?, pc + 4));
            }
            O::TBZ | O::TBNZ => {
                let Operand::Register(s, r) = ops[0] else {
                    return None;
                };
                let bit = imm(&ops[1])?;
                let w = width(s);
                let v = Expr::bin(
                    BinOp::And,
                    self.reg(r, w, false),
                    Expr::c(1u64 << bit, w),
                    w,
                );
                let op = if ins.opcode == O::TBZ {
                    CmpOp::Eq
                } else {
                    CmpOp::Ne
                };
                out.push(StmtKind::Branch(
                    Expr::cmp(op, v, Expr::c(0, w), w),
                    target(ins, pc)?,
                    pc + 4,
                ));
            }
            O::BL | O::BLR | O::BLRAA | O::BLRAAZ | O::BLRAB | O::BLRABZ => {
                let callee = match ins.opcode {
                    O::BL => Callee::Addr(target(ins, pc)?),
                    _ => match ops[0] {
                        Operand::Register(_, r) => Callee::Ptr(Expr::reg(r as u8)),
                        _ => return None,
                    },
                };
                let (clobbers, arg_regs) = call_regs();
                out.push(StmtKind::Call {
                    ret: Some(Loc::Reg(0)),
                    ret2: None,
                    callee,
                    args: Vec::new(),
                    clobbers,
                    arg_regs,
                    tail: false,
                    hints: Default::default(),
                });
            }
            O::BR | O::BRAA | O::BRAAZ | O::BRAB | O::BRABZ => {
                let Operand::Register(_, r) = ops[0] else {
                    return None;
                };
                // A tail call through a pointer; jump tables are found by
                // `discover` and replaced.
                let (clobbers, arg_regs) = call_regs();
                out.push(StmtKind::Call {
                    ret: Some(Loc::Reg(0)),
                    ret2: None,
                    callee: Callee::Ptr(Expr::reg(r as u8)),
                    args: Vec::new(),
                    clobbers,
                    arg_regs,
                    tail: true,
                    hints: Default::default(),
                });
            }
            O::RET | O::RETAA | O::RETAB => out.push(StmtKind::Return(None)),
            // The compilers' trap, `__builtin_trap()`: clang's `brk #1`, gcc's
            // `brk #0x3e8`, which doesn't come back (a pure virtual
            // destructor's, FreeBSD AArch64 tinyxml2's `XMLNode::~XMLNode`:
            // as `__breakpoint(1)` the C, its stand-in, returned). Other
            // numbers (Windows' `__debugbreak`, `brk #0xf000`) as before.
            // Item 7, `KIRE_ARM64_BRK_TRAP_OFF`.
            O::BRK
                if matches!(imm(&ops[0]), Some(1 | 0x3e8))
                    && !crate::switches::on("KIRE_ARM64_BRK_TRAP_OFF") =>
            {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__builtin_trap".into()),
                    args: Vec::new(),
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
                out.push(StmtKind::NoReturn);
            }
            O::BRK => {
                out.push(StmtKind::Call {
                    ret: None,
                    ret2: None,
                    callee: Callee::Named("__breakpoint".into()),
                    args: vec![Expr::c(imm(&ops[0]).unwrap_or(0), 4)],
                    clobbers: Vec::new(),
                    arg_regs: Vec::new(),
                    tail: false,
                    hints: Default::default(),
                });
            }
            O::MOVI
                if matches!(
                    ops[1],
                    Operand::Imm64(0) | Operand::Immediate(0) | Operand::ImmShift(0, _)
                ) =>
            {
                let (Operand::SIMDRegister(_, r) | Operand::SIMDRegisterElements(_, r, _)) = ops[0]
                else {
                    return None;
                };
                out.push(StmtKind::Assign(
                    Loc::Reg(V0 + r as u8),
                    Expr::FConst(0.0, 8),
                ));
            }
            // Floating point, scalar.
            // (A float given to every lane: `fmov v3.4s, #0.5`.)
            O::FMOV
                if matches!(
                    (&ops[0], &ops[1]),
                    (Operand::SIMDRegisterElements(..), Operand::ImmediateDouble(_))
                ) =>
            {
                let (Operand::SIMDRegisterElements(v, r, e), Operand::ImmediateDouble(d)) = (&ops[0], &ops[1])
                else {
                    return None;
                };
                let bits = elem_bits(*e);
                let q = if *v == SIMDSizeCode::Q { "q" } else { "" };
                out.push(StmtKind::Assign(
                    Loc::Reg(V0 + *r as u8),
                    Expr::Call(
                        Box::new(Callee::Named(format!("vmov{q}_n_f{bits}"))),
                        vec![Expr::FConst(*d, (bits / 8) as u8)],
                    ),
                ));
            }
            // The upper half of a vector register to or from a general
            // one (`fmov x3, v0.d[1]`: a 128-bit `long double`'s high
            // bits, AArch64 glibc's soft-float `__lttf2`): its lane, as
            // `umov`/`ins` (inline assembly before change 625, the half
            // never read: 47 of AArch64 libm's functions).
            // `KIRE_FMOV_LANE_AS_ASM`.
            O::FMOV
                if matches!(
                    (&ops[0], &ops[1]),
                    (Operand::Register(..), Operand::SIMDRegisterElementsLane(..))
                        | (Operand::SIMDRegisterElementsLane(..), Operand::Register(..))
                ) && !crate::switches::on("KIRE_FMOV_LANE_AS_ASM") =>
            {
                let named = |n: &str, a: Vec<Expr>| Expr::Call(Box::new(Callee::Named(n.to_string())), a);
                match (&ops[0], &ops[1]) {
                    (Operand::Register(..), Operand::SIMDRegisterElementsLane(_, r, _, lane)) => {
                        let v = named(
                            "vgetq_lane_u64",
                            vec![Expr::reg(V0 + *r as u8), Expr::c(*lane as u64, 4)],
                        );
                        self.write(&ops[0], v, &mut out)?;
                    }
                    (Operand::SIMDRegisterElementsLane(_, d, _, lane), Operand::Register(s, r)) => {
                        let x = self.reg(*r, width(*s), false);
                        out.push(StmtKind::Assign(
                            Loc::Reg(V0 + *d as u8),
                            named(
                                "vsetq_lane_u64",
                                vec![x, Expr::reg(V0 + *d as u8), Expr::c(*lane as u64, 4)],
                            ),
                        ));
                    }
                    _ => return None,
                }
            }
            O::FMOV => {
                let v = match (&ops[0], &ops[1]) {
                    (Operand::SIMDRegister(..), Operand::Register(s, r)) => {
                        Expr::Bits(Box::new(self.reg(*r, width(*s), false)), width(*s), true)
                    }
                    (Operand::Register(s, _), Operand::SIMDRegister(_, r)) => {
                        Expr::Bits(Box::new(Expr::reg(V0 + *r as u8)), width(*s), false)
                    }
                    (_, Operand::ImmediateDouble(d)) => Expr::FConst(*d, w0),
                    (_, o) => self.read(o, w0)?,
                };
                self.write(&ops[0], v, &mut out)?;
            }
            // Widening multiply-add: umull, smull, umaddl, smsubl, ...
            O::UMADDL | O::SMADDL | O::UMSUBL | O::SMSUBL => {
                let signed = matches!(ins.opcode, O::SMADDL | O::SMSUBL);
                let ext = |e: Expr| {
                    if signed {
                        Expr::sext(e, 4, 8)
                    } else {
                        Expr::zext(e, 4, 8)
                    }
                };
                let n = ext(self.read(&ops[1], 4)?);
                let m = ext(self.read(&ops[2], 4)?);
                let p = Expr::bin(BinOp::Mul, n, m, 8);
                let v = match (&ops[3], ins.opcode) {
                    (Operand::Register(_, 31), O::UMADDL | O::SMADDL) => p,
                    (Operand::Register(_, 31), _) => Expr::Neg(Box::new(p), 8),
                    (a, O::UMADDL | O::SMADDL) => Expr::bin(BinOp::Add, self.read(a, 8)?, p, 8),
                    (a, _) => Expr::bin(BinOp::Sub, self.read(a, 8)?, p, 8),
                };
                self.write(&ops[0], v, &mut out)?;
            }
            // Bit field insert: bfi, bfxil.
            O::BFM => {
                let d = self.read(&ops[0], w0)?;
                let n = self.read(&ops[1], w0)?;
                let (immr, imms) = (imm(&ops[2])?, imm(&ops[3])?);
                let bits = w0 as u64 * 8;
                let all = if bits == 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                let (lsb, width, src_shift_right) = if imms >= immr {
                    // bfxil: bits immr..=imms of n to the bottom of d.
                    (0, imms - immr + 1, immr)
                } else {
                    // bfi: the low imms+1 bits of n to bit bits-immr of d.
                    (bits - immr, imms + 1, 0)
                };
                if width >= 64 {
                    return None;
                }
                let field = (1u64 << width) - 1;
                let mut src = n;
                if src_shift_right > 0 {
                    src = Expr::bin(BinOp::Shr, src, Expr::c(src_shift_right, 1), w0);
                }
                src = Expr::bin(BinOp::And, src, Expr::c(field, w0), w0);
                if lsb > 0 {
                    src = Expr::bin(BinOp::Shl, src, Expr::c(lsb, 1), w0);
                }
                let keep = all & !(field << lsb);
                let v = Expr::bin(
                    BinOp::Or,
                    Expr::bin(BinOp::And, d, Expr::c(keep, w0), w0),
                    src,
                    w0,
                );
                self.write(&ops[0], v, &mut out)?;
            }
            O::EXTR => {
                let n = self.read(&ops[1], w0)?;
                let m = self.read(&ops[2], w0)?;
                let lsb = imm(&ops[3])?;
                let bits = w0 as u64 * 8;
                let v = if n == m {
                    Expr::bin(BinOp::Ror, n, Expr::c(lsb, 1), w0)
                } else if lsb == 0 {
                    m
                } else {
                    Expr::bin(
                        BinOp::Or,
                        Expr::bin(BinOp::Shr, m, Expr::c(lsb, 1), w0),
                        Expr::bin(BinOp::Shl, n, Expr::c(bits - lsb, 1), w0),
                        w0,
                    )
                };
                self.write(&ops[0], v, &mut out)?;
            }
            // Exclusive loads and stores (the loops of atomic operations):
            // as plain ones, the store always succeeding.
            O::LDXR | O::LDAXR | O::LDXRB | O::LDAXRB | O::LDXRH | O::LDAXRH => {
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                let mw = match ins.opcode {
                    O::LDXRB | O::LDAXRB => 1,
                    O::LDXRH | O::LDAXRH => 2,
                    _ => w0,
                };
                let mut v = Expr::Load(Box::new(a), mw, false);
                if mw < w0 {
                    v = Expr::zext(v, mw, w0);
                }
                out.extend(pre);
                self.write(&ops[0], v, &mut out)?;
                out.extend(post);
            }
            O::LDXP | O::LDAXP => {
                let (a, pre, post) = self.mem(&ops[2], pc)?;
                out.extend(pre);
                for (k, o) in [&ops[0], &ops[1]].into_iter().enumerate() {
                    let addr =
                        Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * w0 as u64, 8), 8);
                    self.write(o, Expr::Load(Box::new(addr), w0, false), &mut out)?;
                }
                out.extend(post);
            }
            O::STXR | O::STLXR | O::STXRB | O::STLXRB | O::STXRH | O::STLXRH => {
                let (a, pre, post) = self.mem(&ops[2], pc)?;
                let vw = Self::op_width(&ops[1]);
                let mw = match ins.opcode {
                    O::STXRB | O::STLXRB => 1,
                    O::STXRH | O::STLXRH => 2,
                    _ => vw,
                };
                let v = match &ops[1] {
                    Operand::Register(_, r) => self.reg(*r, mw, false),
                    _ => return None,
                };
                out.extend(pre);
                out.push(StmtKind::Store(a, v, mw));
                out.extend(post);
                self.write(&ops[0], Expr::c(0, 4), &mut out)?;
            }
            O::STXP | O::STLXP => {
                let (a, pre, post) = self.mem(&ops[3], pc)?;
                let vw = Self::op_width(&ops[1]);
                out.extend(pre);
                for (k, o) in [&ops[1], &ops[2]].into_iter().enumerate() {
                    let Operand::Register(_, r) = o else {
                        return None;
                    };
                    let addr =
                        Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * vw as u64, 8), 8);
                    out.push(StmtKind::Store(addr, self.reg(*r, vw, false), vw));
                }
                out.extend(post);
                self.write(&ops[0], Expr::c(0, 4), &mut out)?;
            }
            // Atomic read-modify-write (ARMv8.1): the builtins.
            O::SWP(_) | O::SWPB(_) | O::SWPH(_) | O::LDADD(_) | O::LDADDB(_) | O::LDADDH(_) => {
                let (a, pre, post) = self.mem(&ops[2], pc)?;
                let mw = match ins.opcode {
                    O::SWPB(_) | O::LDADDB(_) => 1,
                    O::SWPH(_) | O::LDADDH(_) => 2,
                    _ => w0,
                };
                let f = if matches!(ins.opcode, O::SWP(_) | O::SWPB(_) | O::SWPH(_)) {
                    "__atomic_exchange_n"
                } else {
                    "__atomic_fetch_add"
                };
                let v = match &ops[0] {
                    Operand::Register(_, r) => self.reg(*r, mw, false),
                    _ => return None,
                };
                // (Sequentially consistent: __ATOMIC_SEQ_CST.)
                let call = Expr::Call(Box::new(Callee::Named(f.into())), vec![a, v, Expr::c(5, 4)]);
                out.extend(pre);
                let w1 = Self::op_width(&ops[1]);
                let call = if mw < w1 {
                    Expr::zext(call, mw, w1)
                } else {
                    call
                };
                self.write(&ops[1], call, &mut out)?;
                out.extend(post);
            }
            O::CAS(_) | O::CASB(_) | O::CASH(_) => {
                let (a, pre, post) = self.mem(&ops[2], pc)?;
                let mw = match ins.opcode {
                    O::CASB(_) => 1,
                    O::CASH(_) => 2,
                    _ => w0,
                };
                let (Operand::Register(_, s), Operand::Register(_, t)) = (&ops[0], &ops[1]) else {
                    return None;
                };
                let call = Expr::Call(
                    Box::new(Callee::Named("__sync_val_compare_and_swap".into())),
                    vec![a, self.reg(*s, mw, false), self.reg(*t, mw, false)],
                );
                out.extend(pre);
                let call = if mw < w0 {
                    Expr::zext(call, mw, w0)
                } else {
                    call
                };
                self.write(&ops[0], call, &mut out)?;
                out.extend(post);
            }
            // Floating point: fused multiply-add (as a multiply and an add).
            O::FMADD | O::FMSUB | O::FNMADD | O::FNMSUB => {
                let n = self.read(&ops[1], w0)?;
                let m = self.read(&ops[2], w0)?;
                let a = self.read(&ops[3], w0)?;
                if self.fused {
                    let neg = |x: Expr| Expr::Neg(Box::new(x), w0);
                    let (n, a) = match ins.opcode {
                        O::FMADD => (n, a),
                        O::FMSUB => (neg(n), a),
                        O::FNMADD => (neg(n), neg(a)),
                        _ => (n, neg(a)),
                    };
                    self.write(&ops[0], fused(n, m, a, w0), &mut out)?;
                    return Some(out);
                }
                let p = Expr::bin(BinOp::FMul, n, m, w0);
                let v = match ins.opcode {
                    O::FMADD => Expr::bin(BinOp::FAdd, a, p, w0),
                    O::FMSUB => Expr::bin(BinOp::FSub, a, p, w0),
                    // -(a + n*m), n*m - a
                    O::FNMADD => Expr::Neg(Box::new(Expr::bin(BinOp::FAdd, a, p, w0)), w0),
                    _ => Expr::bin(BinOp::FSub, p, a, w0),
                };
                self.write(&ops[0], v, &mut out)?;
            }
            O::FNEG => {
                let a = self.read(&ops[1], w0)?;
                self.write(&ops[0], Expr::Neg(Box::new(a), w0), &mut out)?;
            }
            O::FABS | O::FSQRT => {
                let a = self.read(&ops[1], w0)?;
                let f = match (ins.opcode, w0) {
                    (O::FABS, 4) => "fabsf",
                    (O::FABS, _) => "fabs",
                    (_, 4) => "sqrtf",
                    _ => "sqrt",
                };
                self.write(
                    &ops[0],
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![a]),
                    &mut out,
                )?;
            }
            // The roundings to a whole number, scalar: the preamble's
            // `__rnd_mode(x, m)` (m as x86 numbers them: 0 to nearest even,
            // 1 down, 2 up, 3 toward zero), `__rnd_away` (FRINTA, half
            // away from zero), `__rnd_fpcr` (FRINTX, FRINTI: by FPCR's
            // mode). Plain C, so no call the recompiled code would make.
            // Change 489, `KIRE_ROUNDING_AS_ASM`.
            O::FRINTM | O::FRINTP | O::FRINTZ | O::FRINTA | O::FRINTN | O::FRINTX | O::FRINTI
                if matches!(w0, 4 | 8)
                    && matches!(ops[0], Operand::SIMDRegister(..))
                    && !crate::switches::on("KIRE_ROUNDING_AS_ASM") =>
            {
                let a = self.read(&ops[1], w0)?;
                let f = if w0 == 4 { "f" } else { "" };
                let call = |n: &str, args: Vec<Expr>| Expr::Call(Box::new(Callee::Named(format!("{n}{f}"))), args);
                let mode = |m: u64| Expr::c(m, 4);
                let v = match ins.opcode {
                    O::FRINTN => call("__rnd_mode", vec![a, mode(0)]),
                    O::FRINTM => call("__rnd_mode", vec![a, mode(1)]),
                    O::FRINTP => call("__rnd_mode", vec![a, mode(2)]),
                    O::FRINTZ => call("__rnd_mode", vec![a, mode(3)]),
                    O::FRINTA => call("__rnd_away", vec![a]),
                    _ => call("__rnd_fpcr", vec![a]),
                };
                self.write(&ops[0], v, &mut out)?;
            }
            O::FCVT => {
                let from = Self::op_width(&ops[1]);
                if !matches!(from, 4 | 8) || !matches!(w0, 4 | 8) {
                    return None;
                }
                let a = self.read(&ops[1], from)?;
                self.write(&ops[0], Expr::FloatToFloat(Box::new(a), from, w0), &mut out)?;
            }
            O::FCSEL => {
                let Operand::ConditionCode(c) = ops[3] else {
                    return None;
                };
                let n = self.read(&ops[1], w0)?;
                let m = self.read(&ops[2], w0)?;
                let v = Expr::Select(Box::new(self.cond(c)), Box::new(n), Box::new(m));
                self.write(&ops[0], v, &mut out)?;
            }
            // (`-(a * b)`, `fabsf(a - b)`, `__builtin_fmaxf(a, b)`: change 1009.)
            O::FNMUL | O::FABD | O::FMAXNM | O::FMINNM
                if matches!(w0, 4 | 8)
                    && matches!(ops[0], Operand::SIMDRegister(..))
                    && !matches!(ops[2], Operand::SIMDRegisterElementsLane(..))
                    && !crate::switches::on("KIRE_ARM64_FLOAT_LANES_AS_ASM") =>
            {
                let a = self.read(&ops[1], w0)?;
                let b = self.read(&ops[2], w0)?;
                let f = if w0 == 4 { "f" } else { "" };
                let call = |n: &str, args: Vec<Expr>| Expr::Call(Box::new(Callee::Named(format!("{n}{f}"))), args);
                let v = match ins.opcode {
                    O::FNMUL => Expr::Neg(Box::new(Expr::bin(BinOp::FMul, a, b, w0)), w0),
                    O::FABD => call("fabs", vec![Expr::bin(BinOp::FSub, a, b, w0)]),
                    O::FMAXNM => call("__builtin_fmax", vec![a, b]),
                    _ => call("__builtin_fmin", vec![a, b]),
                };
                self.write(&ops[0], v, &mut out)?;
            }
            O::FADD | O::FSUB | O::FMUL | O::FDIV => {
                let a = self.read(&ops[1], w0)?;
                let b = self.read(&ops[2], w0)?;
                let op = match ins.opcode {
                    O::FADD => BinOp::FAdd,
                    O::FSUB => BinOp::FSub,
                    O::FMUL => BinOp::FMul,
                    _ => BinOp::FDiv,
                };
                self.write(&ops[0], Expr::bin(op, a, b, w0), &mut out)?;
            }
            O::SCVTF | O::UCVTF => {
                let from = Self::op_width(&ops[1]);
                let src = match &ops[1] {
                    Operand::Register(s, r) => self.reg(*r, width(*s), false),
                    // (The integer in a floating-point register, scalar:
                    // `scvtf d0, d0`, clang's for an integer loaded into
                    // it; FreeBSD AArch64 SQLite's `absFunc`. Item 7.)
                    // Its bits as an integer, as `fmov x0, d0` reads them,
                    // not as the float the register mostly holds (else
                    // `(double)*(double*)pMem`).
                    Operand::SIMDRegister(_, r)
                        if matches!(ops[0], Operand::SIMDRegister(..))
                            && matches!(from, 4 | 8)
                            && !crate::switches::on("KIRE_SCVTF_FP_OFF") =>
                    {
                        Expr::Bits(Box::new(Expr::reg(V0 + *r as u8)), from, false)
                    }
                    _ => return None,
                };
                // (An unsigned number of 64 bits is said to be one, `(double)
                // (uint64_t)x`: it was converted as a signed one, and what is
                // past 2^63 came out negative. Change 1108,
                // `KIRE_UCVTF_SIGNED`.)
                let (src, from) = if ins.opcode != O::UCVTF {
                    (src, from)
                } else if crate::switches::on("KIRE_UCVTF_SIGNED") {
                    (Expr::zext(src, from, 8), from)
                } else if from == 8 {
                    (unsigned64(src), 8)
                } else {
                    (Expr::zext(src, from, 8), 8)
                };
                let mut v = Expr::IntToFloat(Box::new(src), from, w0);
                // (Fixed point: `scvtf s0, w1, #4` is w1 / 16.)
                if let Some(Operand::Immediate(fb)) = ops.get(2)
                    && *fb > 0
                {
                    v = Expr::bin(BinOp::FDiv, v, Expr::FConst((1u64 << fb) as f64, w0), w0);
                }
                self.write(&ops[0], v, &mut out)?;
            }
            // To an integer by a rounding of their own: rounded as `frint*`
            // rounds (`__rnd_mode`, `__rnd_away`), then cut (`fcvtms x0,
            // d0` is `(int64_t)floor(d0)`; FreeBSD AArch64 Lua's
            // `math_floor`). Item 7.
            O::FCVTMS | O::FCVTMU | O::FCVTPS | O::FCVTPU | O::FCVTNS | O::FCVTNU | O::FCVTAS | O::FCVTAU
                if matches!(ops[0], Operand::Register(..))
                    && matches!(Self::op_width(&ops[1]), 4 | 8)
                    && !crate::switches::on("KIRE_ROUNDING_AS_ASM") =>
            {
                let from = Self::op_width(&ops[1]);
                let a = self.read(&ops[1], from)?;
                let f = if from == 4 { "f" } else { "" };
                let call = |n: &str, args: Vec<Expr>| Expr::Call(Box::new(Callee::Named(format!("{n}{f}"))), args);
                let mode = |m: u64| Expr::c(m, 4);
                let r = match ins.opcode {
                    O::FCVTNS | O::FCVTNU => call("__rnd_mode", vec![a, mode(0)]),
                    O::FCVTMS | O::FCVTMU => call("__rnd_mode", vec![a, mode(1)]),
                    O::FCVTPS | O::FCVTPU => call("__rnd_mode", vec![a, mode(2)]),
                    _ => call("__rnd_away", vec![a]),
                };
                self.write(&ops[0], Expr::FloatToInt(Box::new(r), from, w0), &mut out)?;
            }
            O::FCVTZS | O::FCVTZU => {
                let from = Self::op_width(&ops[1]);
                let mut a = self.read(&ops[1], from)?;
                // (Fixed point: `fcvtzs x0, s0, #4` is (int)(s0 * 16).)
                if let Some(Operand::Immediate(fb)) = ops.get(2)
                    && *fb > 0
                {
                    a = Expr::bin(BinOp::FMul, a, Expr::FConst((1u64 << fb) as f64, from), from);
                }
                // (Into an unsigned number, `(uint32_t)x`: as a signed one,
                // what is past 2^31 came out as that. Change 1050,
                // `KIRE_FCVTZU_SIGNED`.)
                let e = if ins.opcode == O::FCVTZU && !crate::switches::on("KIRE_FCVTZU_SIGNED") {
                    let f = if w0 == 8 { "__f2u64" } else { "__f2u32" };
                    Expr::Call(Box::new(Callee::Named(f.into())), vec![a])
                } else {
                    Expr::FloatToInt(Box::new(a), from, w0)
                };
                self.write(&ops[0], e, &mut out)?;
            }
            // flags = cond ? fcmp(a, b) : nzcv, as `ccmp`'s (clang 21:
            // `fcmp d0, d1; fccmp d0, d2, #0, ge; b.mi` for `f >= LLONG_MIN
            // && f < -LLONG_MIN`, FreeBSD AArch64 Lua's `math_ceil`). After
            // a float compare a condition reads the carry as N != V (`mi`,
            // `lt`, `ge`), Z and V as themselves; `hs`, `lo`, `hi` and `ls`
            // read it as not C: where those follow and the NZCV given
            // disagrees, it stays as it was (`fccmp_safe`). Item 7.
            O::FCCMP | O::FCCMPE if self.fccmp_ok && !crate::switches::on("KIRE_FCCMP_OFF") => {
                let Operand::ConditionCode(c) = ops[3] else {
                    return None;
                };
                let a = self.read(&ops[0], w0)?;
                let b = self.read(&ops[1], w0)?;
                let nzcv = imm(&ops[2])?;
                let cond = self.cond(c);
                let (n, z, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 1 != 0);
                // (`lt` and `gt` read the carry, `lo` and `hi` the sign,
                // `vs` the parity: `cond`.)
                let fixed = match self.fccmp_less {
                    Some(less) => {
                        ((n != v) as u64) | ((z as u64) << 1) | ((less as u64) << 2) | ((v as u64) << 4)
                    }
                    None => ((n != v) as u64) | ((z as u64) << 1) | ((n as u64) << 2) | ((v as u64) << 3),
                };
                let fixed = Expr::Flags(
                    FlagOp::Fixed,
                    Box::new(Expr::c(fixed, 1)),
                    Box::new(Expr::c(0, 1)),
                    w0,
                );
                self.flags_by = FlagsBy::FCmp;
                out.push(StmtKind::Assign(
                    Loc::Flags,
                    Expr::Select(
                        Box::new(cond),
                        Box::new(Expr::Flags(FlagOp::FCmp, Box::new(a), Box::new(b), w0)),
                        Box::new(fixed),
                    ),
                ));
            }
            O::FCMP | O::FCMPE => {
                let a = self.read(&ops[0], w0)?;
                let b = match &ops[1] {
                    Operand::ImmediateDouble(d) => Expr::FConst(*d, w0),
                    o => self.read(o, w0)?,
                };
                self.flags_by = FlagsBy::FCmp;
                out.push(StmtKind::Assign(
                    Loc::Flags,
                    Expr::Flags(FlagOp::FCmp, Box::new(a), Box::new(b), w0),
                ));
            }
            _ => return None,
        }
        Some(out)
    }
}

/// `a * b + c`, rounded once. Change 1064.
fn fused(a: Expr, b: Expr, c: Expr, w: u8) -> Expr {
    let f = if w == 4 { "__fused_maddf" } else { "__fused_madd" };
    Expr::Call(Box::new(Callee::Named(f.into())), vec![a, b, c])
}

/// Bits of a vector element.
fn elem_bits(e: SIMDSizeCode) -> u32 {
    match e {
        SIMDSizeCode::B => 8,
        SIMDSizeCode::H => 16,
        SIMDSizeCode::S => 32,
        SIMDSizeCode::D => 64,
        SIMDSizeCode::Q => 128,
    }
}

/// How a NEON instruction's operands become its intrinsic's arguments.
#[derive(Clone, Copy, PartialEq)]
enum Neon {
    /// `d = f(n, m, ...)`.
    Plain,
    /// `d = f(d, n, m)`: it accumulates into the destination.
    Acc,
    /// Its element type is that of the (wider or narrower) source.
    BySource,
    /// Both: accumulates, typed by the source (`vmlal_s16`).
    AccBySource,
}

impl Lifter {
    /// A vector (NEON) instruction as its intrinsic, as for SSE on x86:
    /// `v16 = vaddq_s32(v16, v17)`.
    fn neon(&self, ins: &Instruction, pc: u64) -> Option<Vec<StmtKind>> {
        use Opcode as O;
        let ops = &ins.operands;
        let vreg = |r: u16| Expr::reg(V0 + r as u8);
        // Change 1009.
        let lanes_too = !crate::switches::on("KIRE_ARM64_FLOAT_LANES_AS_ASM");
        // The vector shape of an operand: (128 bits, element bits).
        let shape = |o: &Operand| -> Option<(bool, u32)> {
            match o {
                Operand::SIMDRegisterElements(v, _, e)
                | Operand::SIMDRegisterElementsLane(v, _, e, _)
                | Operand::SIMDRegisterGroup(v, _, e, _) => {
                    Some((*v == SIMDSizeCode::Q, elem_bits(*e)))
                }
                // (`ld1 {v0.s}[1], [x1]`: a lane of 128 bits.)
                Operand::SIMDRegisterGroupLane(_, e, 1, _) if lanes_too => Some((true, elem_bits(*e))),
                _ => None,
            }
        };
        // (A D register's 64 bits as a vector of one lane: `srshr d1, d1,
        // #15` is `vrshr_n_s64(v1, 15)`.)
        let scalar = lanes_too
            && matches!(ops[0], Operand::SIMDRegister(SIMDSizeCode::D, _))
            && matches!(
                ins.opcode,
                O::ADD | O::SUB | O::SHL | O::SSHR | O::USHR | O::SRSHR | O::URSHR | O::SSRA | O::USRA
                    | O::SSHL | O::USHL | O::SRSHL | O::URSHL
            );
        let name = |base: &str, q: bool, cls: char, bits: u32| -> String {
            format!("{base}{}_{cls}{bits}", if q { "q" } else { "" })
        };
        let assign = |o: &Operand, v: Expr, out: &mut Vec<StmtKind>| -> Option<()> {
            match o {
                Operand::SIMDRegisterElements(_, r, _)
                | Operand::SIMDRegister(_, r)
                | Operand::SIMDRegisterGroup(_, r, _, 1) => {
                    out.push(StmtKind::Assign(Loc::Reg(V0 + *r as u8), v));
                    Some(())
                }
                o @ Operand::Register(..) => self.write(o, v, out),
                _ => None,
            }
        };
        let call = |n: String, args: Vec<Expr>| Expr::Call(Box::new(Callee::Named(n)), args);
        let arg = |o: &Operand| -> Option<Expr> {
            match o {
                Operand::SIMDRegisterElements(_, r, _) | Operand::SIMDRegister(_, r) => {
                    Some(vreg(*r))
                }
                Operand::Immediate(v) => Some(Expr::c(*v as u64, 4)),
                Operand::Imm16(v) => Some(Expr::c(*v as u64, 4)),
                Operand::Imm64(v) => Some(Expr::c(*v, 8)),
                Operand::ImmShift(v, sh) => Some(Expr::c((*v as u64) << sh, 8)),
                Operand::Register(sz, r) => Some(self.reg(*r, width(*sz), false)),
                // (One lane against every one of the other's: `fmul v0.4s,
                // v1.4s, v2.s[1]`.)
                Operand::SIMDRegisterElementsLane(_, r, e, lane) if lanes_too => Some(call(
                    format!("vdupq_laneq_u{}", elem_bits(*e)),
                    vec![vreg(*r), Expr::c(*lane as u64, 4)],
                )),
                _ => None,
            }
        };
        let mut out = Vec::new();
        // The two lanes of a vector added into a scalar (`addp d1, v1.2d`:
        // vpaddd_u64; `faddp s0, v0.2s`: vpadds_f32).
        if matches!(ins.opcode, O::ADDP | O::FADDP)
            && let (Operand::SIMDRegister(_, d), Some((_, bits))) = (&ops[0], shape(&ops[1]))
        {
            let (cls, sz) = match (ins.opcode, bits) {
                (O::FADDP, 32) => ('f', 's'),
                (O::FADDP, _) => ('f', 'd'),
                (_, _) => ('u', 'd'),
            };
            out.push(StmtKind::Assign(
                Loc::Reg(V0 + *d as u8),
                call(format!("vpadd{sz}_{cls}{bits}"), vec![arg(&ops[1]).or_else(|| match ops[1] {
                    Operand::SIMDRegisterElements(_, r, _) => Some(vreg(r)),
                    _ => None,
                })?]),
            ));
            return Some(out);
        }
        // A table lookup: `tbl v0.16b, {v1.16b, v2.16b}, v3.16b` as
        // vqtbl2q_u8(v1, v2, v3) (a byte past the table 0; `tbx` keeps
        // the destination's: vqtbx2q_u8(v0, v1, v2, v3)).
        if matches!(ins.opcode, O::TBL | O::TBX)
            && let (Operand::SIMDRegisterElements(v, d, _), Operand::SIMDRegisterGroup(_, t, _, n), Operand::SIMDRegisterElements(_, i, _)) =
                (&ops[0], &ops[1], &ops[2])
        {
            let q = if *v == SIMDSizeCode::Q { "q" } else { "" };
            let tbx = ins.opcode == O::TBX;
            let mut args = Vec::new();
            if tbx {
                args.push(vreg(*d));
            }
            for k in 0..*n as u16 {
                args.push(vreg((*t + k) % 32));
            }
            args.push(vreg(*i));
            let f = format!("vq{}{n}{q}_u8", if tbx { "tbx" } else { "tbl" });
            out.push(StmtKind::Assign(Loc::Reg(V0 + *d as u8), call(f, args)));
            return Some(out);
        }
        // Widening adds and subtractions (`uaddw v1.4s, v1.4s, v2.4h`:
        // vaddw_u16; `saddl2`: vaddl_high_s16), typed by the narrow side.
        {
            let oname = format!("{:?}", ins.opcode);
            let b = oname.as_bytes();
            if b.len() >= 5
                && matches!(b[0], b'U' | b'S')
                && matches!(&oname[1..4], "ADD" | "SUB")
                && matches!(b[4], b'W' | b'L')
                && (b.len() == 5 || (b.len() == 6 && b[5] == b'2'))
            {
                let narrow = if b[4] == b'W' { &ops[2] } else { &ops[1] };
                let (_, bits) = shape(narrow)?;
                let f = format!(
                    "v{}{}{}_{}{bits}",
                    oname[1..4].to_ascii_lowercase(),
                    (b[4] as char).to_ascii_lowercase(),
                    if b.len() == 6 { "_high" } else { "" },
                    (b[0] as char).to_ascii_lowercase()
                );
                assign(&ops[0], call(f, vec![arg(&ops[1])?, arg(&ops[2])?]), &mut out)?;
                return Some(out);
            }
        }
        // The crypto instructions (ACLE's names): AES rounds on bytes,
        // SHA-1 and SHA-256 steps on 32-bit lanes (the scalar ones in an
        // S register), and the 64-bit polynomial multiply.
        if !crate::switches::on("KIRE_ARM64_CRYPTO_OFF") {
            let sreg = |o: &Operand| -> Option<Expr> {
                match o {
                    Operand::SIMDRegister(SIMDSizeCode::S, r) => Some(Expr::trunc(vreg(*r), 4)),
                    Operand::SIMDRegister(_, r) | Operand::SIMDRegisterElements(_, r, _) => Some(vreg(*r)),
                    _ => None,
                }
            };
            let crypto: Option<(&str, Vec<Expr>)> = match ins.opcode {
                O::AESE => Some(("vaeseq_u8", vec![sreg(&ops[0])?, sreg(&ops[1])?])),
                O::AESD => Some(("vaesdq_u8", vec![sreg(&ops[0])?, sreg(&ops[1])?])),
                O::AESMC => Some(("vaesmcq_u8", vec![sreg(&ops[1])?])),
                O::AESIMC => Some(("vaesimcq_u8", vec![sreg(&ops[1])?])),
                O::SHA256H => Some(("vsha256hq_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA256H2 => Some(("vsha256h2q_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA256SU0 => Some(("vsha256su0q_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?])),
                O::SHA256SU1 => Some(("vsha256su1q_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA1C => Some(("vsha1cq_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA1P => Some(("vsha1pq_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA1M => Some(("vsha1mq_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA1H => Some(("vsha1h_u32", vec![sreg(&ops[1])?])),
                O::SHA1SU0 => Some(("vsha1su0q_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?, sreg(&ops[2])?])),
                O::SHA1SU1 => Some(("vsha1su1q_u32", vec![sreg(&ops[0])?, sreg(&ops[1])?])),
                // (`pmull v0.1q, v1.1d, v2.1d`; the `8h, 8b` form too.)
                O::PMULL | O::PMULL2 => {
                    let (_, bits) = shape(&ops[1])?;
                    let high = ins.opcode == O::PMULL2;
                    let n = match (bits, high) {
                        (64, false) => "vmull_p64",
                        (64, true) => "vmull_high_p64",
                        (8, false) => "vmull_p8",
                        (8, true) => "vmull_high_p8",
                        _ => return None,
                    };
                    Some((n, vec![sreg(&ops[1])?, sreg(&ops[2])?]))
                }
                _ => None,
            };
            if let Some((n, args)) = crypto {
                let v = call(n.to_string(), args);
                match &ops[0] {
                    Operand::SIMDRegister(_, r) | Operand::SIMDRegisterElements(_, r, _) => {
                        out.push(StmtKind::Assign(Loc::Reg(V0 + *r as u8), v));
                    }
                    _ => return None,
                }
                return Some(out);
            }
        }
        if lanes_too {
            // A number and one lane: `fmul s6, s0, v3.s[1]`, `fmla s19,
            // s20, v7.s[2]` (s19 + s20 * lane).
            if let (
                O::FMUL | O::FMLA | O::FMLS,
                Operand::SIMDRegister(sz @ (SIMDSizeCode::S | SIMDSizeCode::D), d),
                Operand::SIMDRegister(_, n),
                Operand::SIMDRegisterElementsLane(_, m, _, lane),
            ) = (ins.opcode, &ops[0], &ops[1], &ops[2])
            {
                let w = if *sz == SIMDSizeCode::S { 4 } else { 8 };
                let low = |r: u16| Expr::Bits(Box::new(vreg(r)), w, true);
                let lane = call(format!("vgetq_lane_u{}", w as u32 * 8), vec![vreg(*m), Expr::c(*lane as u64, 4)]);
                let lane = Expr::Bits(Box::new(lane), w, true);
                if self.fused && ins.opcode != O::FMUL {
                    let n = if ins.opcode == O::FMLS { Expr::Neg(Box::new(low(*n)), w) } else { low(*n) };
                    self.write(&ops[0], fused(n, lane, low(*d), w), &mut out)?;
                    return Some(out);
                }
                let product = Expr::bin(BinOp::FMul, low(*n), lane, w);
                let v = match ins.opcode {
                    O::FMUL => product,
                    O::FMLA => Expr::bin(BinOp::FAdd, low(*d), product, w),
                    _ => Expr::bin(BinOp::FSub, low(*d), product, w),
                };
                self.write(&ops[0], v, &mut out)?;
                return Some(out);
            }
            // `bic v0.4s, #3, lsl #16`: the register's own bits less those
            // (it had been the constant's less the register's next operand).
            if matches!(ins.opcode, O::BIC | O::ORR)
                && let Operand::Immediate(_) | Operand::Imm16(_) | Operand::Imm64(_) | Operand::ImmShift(..) = ops[1]
                && let Operand::SIMDRegisterElements(_, d, _) = ops[0]
            {
                let (q, bits) = shape(&ops[0])?;
                let suffix = if q { "q" } else { "" };
                let k = call(format!("vmov{suffix}_n_u{bits}"), vec![arg(&ops[1])?]);
                let f = name(if ins.opcode == O::BIC { "vbic" } else { "vorr" }, q, 'u', bits);
                assign(&ops[0], call(f, vec![vreg(d), k]), &mut out)?;
                return Some(out);
            }
            // `float`s to `double`s and back.
            let widths = match ins.opcode {
                O::FCVTL => Some(("vcvt_f64_f32", 32, 1)),
                O::FCVTL2 => Some(("vcvt_high_f64_f32", 32, 1)),
                O::FCVTN => Some(("vcvt_f32_f64", 64, 1)),
                O::FCVTN2 => Some(("vcvt_high_f32_f64", 64, 0)),
                _ => None,
            };
            if let Some((f, from, first)) = widths {
                if shape(&ops[1])?.1 != from {
                    return None;
                }
                let args = ops[first..2].iter().map(&arg).collect::<Option<Vec<_>>>()?;
                assign(&ops[0], call(f.into(), args), &mut out)?;
                return Some(out);
            }
        }
        // Saturating shifts by an immediate are `_n` (`vqshlq_n_s16`), by
        // registers not (`vqshlq_s16`).
        let by_imm = ops[2..].iter().any(|o| matches!(o, Operand::Immediate(_) | Operand::Imm16(_)));
        let sat = !crate::switches::on("KIRE_ARM64_SATURATING_OFF");
        let (base, cls, form): (&str, char, Neon) = match ins.opcode {
            O::SQSHL if sat && by_imm => ("vqshl_n", 's', Neon::Plain),
            O::UQSHL if sat && by_imm => ("vqshl_n", 'u', Neon::Plain),
            O::SQSHL if sat => ("vqshl", 's', Neon::Plain),
            O::UQSHL if sat => ("vqshl", 'u', Neon::Plain),
            O::SQSHLU if sat => ("vqshlu_n", 's', Neon::Plain),
            O::SQSHRN if sat => ("vqshrn_n", 's', Neon::BySource),
            O::UQSHRN if sat => ("vqshrn_n", 'u', Neon::BySource),
            O::SQRSHRN if sat => ("vqrshrn_n", 's', Neon::BySource),
            O::UQRSHRN if sat => ("vqrshrn_n", 'u', Neon::BySource),
            O::SQSHRUN if sat => ("vqshrun_n", 's', Neon::BySource),
            O::SQRSHRUN if sat => ("vqrshrun_n", 's', Neon::BySource),
            O::SQSHRN2 if sat => ("vqshrn_high_n", 's', Neon::AccBySource),
            O::UQSHRN2 if sat => ("vqshrn_high_n", 'u', Neon::AccBySource),
            O::SQRSHRN2 if sat => ("vqrshrn_high_n", 's', Neon::AccBySource),
            O::UQRSHRN2 if sat => ("vqrshrn_high_n", 'u', Neon::AccBySource),
            O::SQSHRUN2 if sat => ("vqshrun_high_n", 's', Neon::AccBySource),
            O::SQRSHRUN2 if sat => ("vqrshrun_high_n", 's', Neon::AccBySource),
            O::SQDMULH if sat && (lanes_too || !matches!(ops[2], Operand::SIMDRegisterElementsLane(..))) => {
                ("vqdmulh", 's', Neon::Plain)
            }
            O::SQRDMULH if sat && (lanes_too || !matches!(ops[2], Operand::SIMDRegisterElementsLane(..))) => {
                ("vqrdmulh", 's', Neon::Plain)
            }
            O::ADD => ("vadd", 's', Neon::Plain),
            O::SUB => ("vsub", 's', Neon::Plain),
            O::MUL => ("vmul", 's', Neon::Plain),
            O::AND => ("vand", 'u', Neon::Plain),
            O::EOR => ("veor", 'u', Neon::Plain),
            O::BIC => ("vbic", 'u', Neon::Plain),
            O::ORN => ("vorn", 'u', Neon::Plain),
            O::NOT => ("vmvn", 'u', Neon::Plain),
            O::NEG => ("vneg", 's', Neon::Plain),
            O::ABS => ("vabs", 's', Neon::Plain),
            O::CNT => ("vcnt", 'u', Neon::Plain),
            O::SMAX => ("vmax", 's', Neon::Plain),
            O::SMIN => ("vmin", 's', Neon::Plain),
            O::UMAX => ("vmax", 'u', Neon::Plain),
            O::UMIN => ("vmin", 'u', Neon::Plain),
            O::MLA => ("vmla", 'u', Neon::Acc),
            O::MLS => ("vmls", 'u', Neon::Acc),
            O::UQADD => ("vqadd", 'u', Neon::Plain),
            O::SQADD => ("vqadd", 's', Neon::Plain),
            O::UQSUB => ("vqsub", 'u', Neon::Plain),
            O::SQSUB => ("vqsub", 's', Neon::Plain),
            O::ADDP => ("vpadd", 's', Neon::Plain),
            O::CMEQ => ("vceq", 'u', Neon::Plain),
            O::CMGT => ("vcgt", 's', Neon::Plain),
            O::CMGE => ("vcge", 's', Neon::Plain),
            O::CMHI => ("vcgt", 'u', Neon::Plain),
            O::CMHS => ("vcge", 'u', Neon::Plain),
            O::CMLT => ("vclt", 's', Neon::Plain),
            O::CMLE => ("vcle", 's', Neon::Plain),
            O::USHR => ("vshr_n", 'u', Neon::Plain),
            O::SSHR => ("vshr_n", 's', Neon::Plain),
            O::SHL => ("vshl_n", 's', Neon::Plain),
            O::USRA => ("vsra_n", 'u', Neon::Acc),
            O::SSRA => ("vsra_n", 's', Neon::Acc),
            O::SHRN => ("vshrn_n", 'u', Neon::BySource),
            O::RSHRN => ("vrshrn_n", 'u', Neon::BySource),
            O::XTN => ("vmovn", 'u', Neon::BySource),
            O::SQXTN => ("vqmovn", 's', Neon::BySource),
            O::UQXTN => ("vqmovn", 'u', Neon::BySource),
            O::SQXTUN => ("vqmovun", 's', Neon::BySource),
            O::USHLL | O::SHLL => ("vshll_n", 'u', Neon::BySource),
            O::SSHLL => ("vshll_n", 's', Neon::BySource),
            O::UMULL => ("vmull", 'u', Neon::BySource),
            O::SMULL => ("vmull", 's', Neon::BySource),
            O::UMLAL => ("vmlal", 'u', Neon::AccBySource),
            O::SMLAL => ("vmlal", 's', Neon::AccBySource),
            O::UMLSL => ("vmlsl", 'u', Neon::AccBySource),
            O::SMLSL => ("vmlsl", 's', Neon::AccBySource),
            // The `2` forms: on the high half of the narrow side
            // (`vmlal_high_u8`); narrowing ones keep the destination's low
            // half (`vmovn_high_u16(low, a)`).
            O::UMULL2 => ("vmull_high", 'u', Neon::BySource),
            O::SMULL2 => ("vmull_high", 's', Neon::BySource),
            O::UMLAL2 => ("vmlal_high", 'u', Neon::AccBySource),
            O::SMLAL2 => ("vmlal_high", 's', Neon::AccBySource),
            O::UMLSL2 => ("vmlsl_high", 'u', Neon::AccBySource),
            O::SMLSL2 => ("vmlsl_high", 's', Neon::AccBySource),
            O::USHLL2 => ("vshll_high_n", 'u', Neon::BySource),
            O::SSHLL2 => ("vshll_high_n", 's', Neon::BySource),
            O::XTN2 => ("vmovn_high", 'u', Neon::AccBySource),
            O::SHRN2 => ("vshrn_high_n", 'u', Neon::AccBySource),
            O::RSHRN2 => ("vrshrn_high_n", 'u', Neon::AccBySource),
            O::SQXTN2 => ("vqmovn_high", 's', Neon::AccBySource),
            O::UQXTN2 => ("vqmovn_high", 'u', Neon::AccBySource),
            O::SQXTUN2 => ("vqmovun_high", 's', Neon::AccBySource),
            O::FADD => ("vadd", 'f', Neon::Plain),
            O::FSUB => ("vsub", 'f', Neon::Plain),
            O::FMUL => ("vmul", 'f', Neon::Plain),
            O::FDIV => ("vdiv", 'f', Neon::Plain),
            O::FMAX => ("vmax", 'f', Neon::Plain),
            O::FMIN => ("vmin", 'f', Neon::Plain),
            O::FMLA => ("vfma", 'f', Neon::Acc),
            O::FMLS if lanes_too => ("vfms", 'f', Neon::Acc),
            O::FNEG if lanes_too => ("vneg", 'f', Neon::Plain),
            O::FABS if lanes_too => ("vabs", 'f', Neon::Plain),
            O::FSQRT if lanes_too => ("vsqrt", 'f', Neon::Plain),
            O::FABD if lanes_too => ("vabd", 'f', Neon::Plain),
            O::FMAXNM if lanes_too => ("vmaxnm", 'f', Neon::Plain),
            O::FMINNM if lanes_too => ("vminnm", 'f', Neon::Plain),
            O::FMAXNMP if lanes_too => ("vpmaxnm", 'f', Neon::Plain),
            O::FMINNMP if lanes_too => ("vpminnm", 'f', Neon::Plain),
            O::FADDP if lanes_too => ("vpadd", 'f', Neon::Plain),
            O::FRINTM if lanes_too => ("vrndm", 'f', Neon::Plain),
            O::FRINTP if lanes_too => ("vrndp", 'f', Neon::Plain),
            O::FRINTZ if lanes_too => ("vrnd", 'f', Neon::Plain),
            O::FRINTN if lanes_too => ("vrndn", 'f', Neon::Plain),
            O::FRINTX if lanes_too => ("vrndx", 'f', Neon::Plain),
            O::FRINTI if lanes_too => ("vrndi", 'f', Neon::Plain),
            O::FCMEQ if lanes_too => ("vceq", 'f', Neon::Plain),
            O::FCMGT if lanes_too => ("vcgt", 'f', Neon::Plain),
            O::FCMGE if lanes_too => ("vcge", 'f', Neon::Plain),
            O::FCMLT if lanes_too => ("vclt", 'f', Neon::Plain),
            O::FCMLE if lanes_too => ("vcle", 'f', Neon::Plain),
            O::FACGT if lanes_too => ("vcagt", 'f', Neon::Plain),
            O::FACGE if lanes_too => ("vcage", 'f', Neon::Plain),
            O::SABD if lanes_too => ("vabd", 's', Neon::Plain),
            O::UABD if lanes_too => ("vabd", 'u', Neon::Plain),
            O::SABA if lanes_too => ("vaba", 's', Neon::Acc),
            O::UABA if lanes_too => ("vaba", 'u', Neon::Acc),
            O::SABDL if lanes_too => ("vabdl", 's', Neon::BySource),
            O::UABDL if lanes_too => ("vabdl", 'u', Neon::BySource),
            O::SABDL2 if lanes_too => ("vabdl_high", 's', Neon::BySource),
            O::UABDL2 if lanes_too => ("vabdl_high", 'u', Neon::BySource),
            O::SABAL if lanes_too => ("vabal", 's', Neon::AccBySource),
            O::UABAL if lanes_too => ("vabal", 'u', Neon::AccBySource),
            O::SABAL2 if lanes_too => ("vabal_high", 's', Neon::AccBySource),
            O::UABAL2 if lanes_too => ("vabal_high", 'u', Neon::AccBySource),
            O::CLZ if lanes_too => ("vclz", 'u', Neon::Plain),
            O::SHLL2 if lanes_too => ("vshll_high_n", 'u', Neon::BySource),
            O::ADDHN if lanes_too => ("vaddhn", 'u', Neon::BySource),
            O::SUBHN if lanes_too => ("vsubhn", 'u', Neon::BySource),
            O::RADDHN if lanes_too => ("vraddhn", 'u', Neon::BySource),
            O::RSUBHN if lanes_too => ("vrsubhn", 'u', Neon::BySource),
            O::ADDHN2 if lanes_too => ("vaddhn_high", 'u', Neon::AccBySource),
            O::SUBHN2 if lanes_too => ("vsubhn_high", 'u', Neon::AccBySource),
            O::RADDHN2 if lanes_too => ("vraddhn_high", 'u', Neon::AccBySource),
            O::RSUBHN2 if lanes_too => ("vrsubhn_high", 'u', Neon::AccBySource),
            O::SRSHR if lanes_too => ("vrshr_n", 's', Neon::Plain),
            O::URSHR if lanes_too => ("vrshr_n", 'u', Neon::Plain),
            O::SRSRA if lanes_too => ("vrsra_n", 's', Neon::Acc),
            O::URSRA if lanes_too => ("vrsra_n", 'u', Neon::Acc),
            O::SHADD if lanes_too => ("vhadd", 's', Neon::Plain),
            O::UHADD if lanes_too => ("vhadd", 'u', Neon::Plain),
            O::SRHADD if lanes_too => ("vrhadd", 's', Neon::Plain),
            O::URHADD if lanes_too => ("vrhadd", 'u', Neon::Plain),
            O::SHSUB if lanes_too => ("vhsub", 's', Neon::Plain),
            O::UHSUB if lanes_too => ("vhsub", 'u', Neon::Plain),
            O::SSHL if lanes_too => ("vshl", 's', Neon::Plain),
            O::USHL if lanes_too => ("vshl", 'u', Neon::Plain),
            O::SRSHL if lanes_too => ("vrshl", 's', Neon::Plain),
            O::URSHL if lanes_too => ("vrshl", 'u', Neon::Plain),
            O::SMAXP if lanes_too => ("vpmax", 's', Neon::Plain),
            O::UMAXP if lanes_too => ("vpmax", 'u', Neon::Plain),
            O::SMINP if lanes_too => ("vpmin", 's', Neon::Plain),
            O::UMINP if lanes_too => ("vpmin", 'u', Neon::Plain),
            O::SADDLP if lanes_too => ("vpaddl", 's', Neon::BySource),
            O::UADDLP if lanes_too => ("vpaddl", 'u', Neon::BySource),
            O::SADALP if lanes_too => ("vpadal", 's', Neon::AccBySource),
            O::UADALP if lanes_too => ("vpadal", 'u', Neon::AccBySource),
            O::TRN1 => ("vtrn1", 'u', Neon::Plain),
            O::TRN2 => ("vtrn2", 'u', Neon::Plain),
            O::ZIP1 => ("vzip1", 'u', Neon::Plain),
            O::ZIP2 => ("vzip2", 'u', Neon::Plain),
            O::UZP1 => ("vuzp1", 'u', Neon::Plain),
            O::UZP2 => ("vuzp2", 'u', Neon::Plain),
            O::EXT => ("vext", 'u', Neon::Plain),
            O::REV16 => ("vrev16", 'u', Neon::Plain),
            O::REV32 => ("vrev32", 'u', Neon::Plain),
            O::REV64 => ("vrev64", 'u', Neon::Plain),
            O::ORR => {
                // mov v0.16b, v1.16b
                if let (
                    Operand::SIMDRegisterElements(_, d, _),
                    Operand::SIMDRegisterElements(_, n, _),
                    Operand::SIMDRegisterElements(_, m, _),
                ) = (&ops[0], &ops[1], &ops[2])
                    && n == m
                {
                    let _ = d;
                    assign(&ops[0], vreg(*n), &mut out)?;
                    return Some(out);
                }
                ("vorr", 'u', Neon::Plain)
            }
            O::BSL | O::BIT | O::BIF => {
                let (
                    Operand::SIMDRegisterElements(v, d, _),
                    Operand::SIMDRegisterElements(_, n, _),
                    Operand::SIMDRegisterElements(_, m, _),
                ) = (&ops[0], &ops[1], &ops[2])
                else {
                    return None;
                };
                let (sel, a, b) = match ins.opcode {
                    O::BSL => (*d, *n, *m),
                    O::BIT => (*m, *n, *d),
                    _ => (*m, *d, *n),
                };
                let f = name("vbsl", *v == SIMDSizeCode::Q, 'u', 8);
                assign(
                    &ops[0],
                    call(f, vec![vreg(sel), vreg(a), vreg(b)]),
                    &mut out,
                )?;
                return Some(out);
            }
            O::SCVTF | O::UCVTF | O::FCVTZS | O::FCVTZU => {
                let (q, bits) = shape(&ops[0])?;
                let (to, from) = match ins.opcode {
                    O::SCVTF => ('f', 's'),
                    O::UCVTF => ('f', 'u'),
                    O::FCVTZS => ('s', 'f'),
                    _ => ('u', 'f'),
                };
                // (Fixed point, `scvtf v16.4s, v16.4s, #31`, which divides by
                // 2^31: SDL3's conversions of sound samples were 2^31 times
                // as loud. Change 1047, `KIRE_VECTOR_FIXED_POINT_OFF`.)
                if let Some(o) = ops.get(2)
                    && !crate::switches::on("KIRE_VECTOR_FIXED_POINT_OFF")
                    && let Some(Expr::Const(k, _)) = self.read(o, 4)
                    && k != 0
                {
                    let f = format!("vcvt{}_n_{to}{bits}_{from}{bits}", if q { "q" } else { "" });
                    assign(&ops[0], call(f, vec![arg(&ops[1])?, Expr::c(k, 4)]), &mut out)?;
                    return Some(out);
                }
                let f = format!("vcvt{}_{to}{bits}_{from}{bits}", if q { "q" } else { "" });
                assign(&ops[0], call(f, vec![arg(&ops[1])?]), &mut out)?;
                return Some(out);
            }
            // mov d16, v17.d[1]
            O::DUP if matches!(ops[0], Operand::SIMDRegister(..)) => {
                let Operand::SIMDRegisterElementsLane(v, r, e, lane) = ops[1] else {
                    return None;
                };
                let f = format!(
                    "vget{}_lane_u{}",
                    if v == SIMDSizeCode::Q { "q" } else { "" },
                    elem_bits(e)
                );
                assign(
                    &ops[0],
                    call(f, vec![vreg(r), Expr::c(lane as u64, 4)]),
                    &mut out,
                )?;
                return Some(out);
            }
            O::DUP => {
                let (q, bits) = shape(&ops[0])?;
                let v = match &ops[1] {
                    Operand::Register(..) => call(
                        name("vdup_n", q, 'u', bits).replacen("vdup_nq", "vdupq_n", 1),
                        vec![arg(&ops[1])?],
                    ),
                    Operand::SIMDRegisterElementsLane(_, r, _, lane) => call(
                        name("vdup_laneq", q, 'u', bits).replacen("vdup_laneqq", "vdupq_laneq", 1),
                        vec![vreg(*r), Expr::c(*lane as u64, 4)],
                    ),
                    _ => return None,
                };
                assign(&ops[0], v, &mut out)?;
                return Some(out);
            }
            O::MOVI | O::MVNI => {
                let (q, bits) = shape(&ops[0]).or(match ops[0] {
                    Operand::SIMDRegister(..) => Some((false, 64)),
                    _ => None,
                })?;
                // (`#0xff, msl #8`: shifted in with ones, 0xffff.)
                let mut v = match ops[1] {
                    Operand::ImmShiftMSL(i, sh) => {
                        Expr::c(((i as u64) << sh) | ((1u64 << sh) - 1), (bits / 8).max(1) as u8)
                    }
                    ref o => arg(o)?,
                };
                if ins.opcode == O::MVNI {
                    v = Expr::Not(Box::new(v), 8);
                }
                let f = format!("vmov{}_n_u{bits}", if q { "q" } else { "" });
                assign(&ops[0], call(f, vec![v]), &mut out)?;
                return Some(out);
            }
            O::UMOV | O::SMOV => {
                let Operand::SIMDRegisterElementsLane(v, r, e, lane) = ops[1] else {
                    return None;
                };
                let cls = if ins.opcode == O::UMOV { 'u' } else { 's' };
                let f = format!(
                    "vget{}_lane_{cls}{}",
                    if v == SIMDSizeCode::Q { "q" } else { "" },
                    elem_bits(e)
                );
                self.write(
                    &ops[0],
                    call(f, vec![vreg(r), Expr::c(lane as u64, 4)]),
                    &mut out,
                )?;
                return Some(out);
            }
            O::INS => {
                let Operand::SIMDRegisterElementsLane(v, d, e, lane) = ops[0] else {
                    return None;
                };
                let q = if v == SIMDSizeCode::Q { "q" } else { "" };
                let bits = elem_bits(e);
                let value = match ops[1] {
                    Operand::SIMDRegisterElementsLane(_, r, _, l) => call(
                        format!("vget{q}_lane_u{bits}"),
                        vec![vreg(r), Expr::c(l as u64, 4)],
                    ),
                    ref o => arg(o)?,
                };
                let f = format!("vset{q}_lane_u{bits}");
                out.push(StmtKind::Assign(
                    Loc::Reg(V0 + d as u8),
                    call(f, vec![value, vreg(d), Expr::c(lane as u64, 4)]),
                ));
                return Some(out);
            }
            O::ADDV | O::UADDLV | O::UMAXV | O::UMINV | O::SADDLV | O::SMAXV | O::SMINV => {
                let (q, bits) = shape(&ops[1])?;
                let base = match ins.opcode {
                    O::ADDV => "vaddv",
                    O::UADDLV | O::SADDLV => "vaddlv",
                    O::UMAXV | O::SMAXV => "vmaxv",
                    _ => "vminv",
                };
                let cls = if matches!(ins.opcode, O::SADDLV | O::SMAXV | O::SMINV) { 's' } else { 'u' };
                assign(
                    &ops[0],
                    call(name(base, q, cls, bits), vec![arg(&ops[1])?]),
                    &mut out,
                )?;
                return Some(out);
            }
            // Interleaved: `ld3 {v1.16b-v3.16b}, [x1]` loads every third
            // element into each (vld3q_u8(p, 0), (p, 1), (p, 2): the
            // three parts of ACLE's vld3q_u8(p)); `st3` stores them so.
            O::LD2 | O::LD3 | O::LD4 | O::ST2 | O::ST3 | O::ST4
                if matches!(ops[0], Operand::SIMDRegisterGroup(..)) =>
            {
                let (q, bits) = shape(&ops[0])?;
                let Operand::SIMDRegisterGroup(_, r, _, n) = ops[0] else {
                    return None;
                };
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                out.extend(pre);
                let load = matches!(ins.opcode, O::LD2 | O::LD3 | O::LD4);
                let f = name(&format!("v{}{n}", if load { "ld" } else { "st" }), q, 'u', bits);
                if load {
                    for k in 0..n as u16 {
                        out.push(StmtKind::Assign(
                            Loc::Reg(V0 + ((r + k) % 32) as u8),
                            call(f.clone(), vec![a.clone(), Expr::c(k as u64, 4)]),
                        ));
                    }
                } else {
                    let mut args = vec![a];
                    for k in 0..n as u16 {
                        args.push(vreg((r + k) % 32));
                    }
                    out.push(StmtKind::Call {
                        ret: None,
                        ret2: None,
                        callee: Callee::Named(f),
                        args,
                        clobbers: Vec::new(),
                        arg_regs: Vec::new(),
                        tail: false,
                        hints: Default::default(),
                    });
                }
                out.extend(post);
                return Some(out);
            }
            // One lane of several registers, one after another in memory:
            // `ld2 {v0.b, v1.b}[0], [x1], #2` (Microsoft's `memcpy`), as
            // `ld1`'s of one. Change 1059, `KIRE_ARM64_LANES_AS_ASM`.
            O::LD2 | O::LD3 | O::LD4 | O::ST2 | O::ST3 | O::ST4
                if matches!(ops[0], Operand::SIMDRegisterGroupLane(..))
                    && !crate::switches::on("KIRE_ARM64_LANES_AS_ASM") =>
            {
                let Operand::SIMDRegisterGroupLane(r, e, n, lane) = ops[0] else {
                    return None;
                };
                let bits = elem_bits(e);
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                out.extend(pre);
                for k in 0..n as u16 {
                    let v = (r + k) % 32;
                    let at = Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * bits as u64 / 8, 8), 8);
                    let args = vec![at, vreg(v), Expr::c(lane as u64, 4)];
                    if matches!(ins.opcode, O::LD2 | O::LD3 | O::LD4) {
                        out.push(StmtKind::Assign(
                            Loc::Reg(V0 + v as u8),
                            call(format!("vld1q_lane_u{bits}"), args),
                        ));
                    } else {
                        out.push(StmtKind::Call {
                            ret: None,
                            ret2: None,
                            callee: Callee::Named(format!("vst1q_lane_u{bits}")),
                            args,
                            clobbers: Vec::new(),
                            arg_regs: Vec::new(),
                            tail: false,
                            hints: Default::default(),
                        });
                    }
                }
                out.extend(post);
                return Some(out);
            }
            O::LD1 | O::LD1R | O::ST1 => {
                let (q, bits) = shape(&ops[0])?;
                let (a, pre, post) = self.mem(&ops[1], pc)?;
                out.extend(pre);
                match (ins.opcode, &ops[0]) {
                    (O::LD1, Operand::SIMDRegisterGroup(_, _, _, 1)) => {
                        assign(&ops[0], call(name("vld1", q, 'u', bits), vec![a]), &mut out)?;
                    }
                    // (Two to four registers in a row, one after another
                    // in memory: `ld1 {v0.16b, v1.16b}, [x1]`, a local
                    // array's start value copied.)
                    (O::LD1, Operand::SIMDRegisterGroup(_, r, _, n)) if (2..=4).contains(n) => {
                        let size = if q { 16 } else { 8 };
                        for k in 0..*n as u16 {
                            let at = Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * size, 8), 8);
                            out.push(StmtKind::Assign(
                                Loc::Reg(V0 + ((*r + k) % 32) as u8),
                                call(name("vld1", q, 'u', bits), vec![at]),
                            ));
                        }
                    }
                    (O::ST1, Operand::SIMDRegisterGroup(_, r, _, n)) if (2..=4).contains(n) => {
                        let size = if q { 16 } else { 8 };
                        for k in 0..*n as u16 {
                            let at = Expr::bin(BinOp::Add, a.clone(), Expr::c(k as u64 * size, 8), 8);
                            out.push(StmtKind::Call {
                                ret: None,
                                ret2: None,
                                callee: Callee::Named(name("vst1", q, 'u', bits)),
                                args: vec![at, vreg((*r + k) % 32)],
                                clobbers: Vec::new(),
                                arg_regs: Vec::new(),
                                tail: false,
                                hints: Default::default(),
                            });
                        }
                    }
                    (O::LD1R, Operand::SIMDRegisterGroup(_, _, _, 1)) => {
                        let f = name("vld1", q, 'u', bits).replacen("vld1", "vld1_dup", 1);
                        let f = f.replacen("vld1_dupq", "vld1q_dup", 1);
                        assign(&ops[0], call(f, vec![a]), &mut out)?;
                    }
                    (O::LD1, Operand::SIMDRegisterElementsLane(_, r, _, lane) | Operand::SIMDRegisterGroupLane(r, _, _, lane)) => {
                        let f = format!("vld1{}_lane_u{bits}", if q { "q" } else { "" });
                        out.push(StmtKind::Assign(
                            Loc::Reg(V0 + *r as u8),
                            call(f, vec![a, vreg(*r), Expr::c(*lane as u64, 4)]),
                        ));
                    }
                    (O::ST1, Operand::SIMDRegisterElementsLane(_, r, _, lane) | Operand::SIMDRegisterGroupLane(r, _, _, lane)) => {
                        out.push(StmtKind::Call {
                            ret: None,
                            ret2: None,
                            callee: Callee::Named(format!(
                                "vst1{}_lane_u{bits}",
                                if q { "q" } else { "" }
                            )),
                            args: vec![a, vreg(*r), Expr::c(*lane as u64, 4)],
                            clobbers: Vec::new(),
                            arg_regs: Vec::new(),
                            tail: false,
                            hints: Default::default(),
                        });
                    }
                    (O::ST1, Operand::SIMDRegisterGroup(_, r, _, 1)) => {
                        out.push(StmtKind::Call {
                            ret: None,
                            ret2: None,
                            callee: Callee::Named(name("vst1", q, 'u', bits)),
                            args: vec![a, vreg(*r)],
                            clobbers: Vec::new(),
                            arg_regs: Vec::new(),
                            tail: false,
                            hints: Default::default(),
                        });
                    }
                    _ => return None,
                }
                out.extend(post);
                return Some(out);
            }
            _ => return None,
        };
        let (q, bits) = if scalar { (false, 64) } else { shape(&ops[0])? };
        let by_source = matches!(form, Neon::BySource | Neon::AccBySource);
        // Widening and narrowing: the narrow side is 64 bits (the `2`
        // forms, on the high half, are other instructions).
        let (q, bits) = if by_source {
            // (Pairs widened keep the register's size: `vpaddlq_s16`.)
            let pairs = base.starts_with("vpa");
            (pairs && shape(&ops[1])?.0, shape(&ops[1])?.1)
        } else {
            (q, bits)
        };
        let mut f = name(base, q, cls, bits);
        // vshr_nq_u32 -> vshrq_n_u32
        if let Some(i) = f.find("_nq_") {
            f.replace_range(i..i + 4, "q_n_");
        }
        // Compares with zero: vceqzq_s32.
        let zero = ops[2..]
            .iter()
            .any(|o| {
                matches!(o, Operand::Immediate(0) | Operand::ImmShift(0, _))
                    || matches!(o, Operand::ImmediateDouble(z) if *z == 0.0)
            })
            && matches!(
                ins.opcode,
                O::CMEQ | O::CMGT | O::CMGE | O::CMLT | O::CMLE | O::FCMEQ | O::FCMGT | O::FCMGE | O::FCMLT | O::FCMLE
            );
        let mut args: Vec<Expr> = Vec::new();
        if matches!(form, Neon::Acc | Neon::AccBySource) {
            args.push(arg(&ops[0])?);
        }
        for o in &ops[1..] {
            if matches!(o, Operand::Nothing) {
                break;
            }
            if zero && matches!(o, Operand::Immediate(_) | Operand::ImmShift(..) | Operand::ImmediateDouble(_)) {
                continue;
            }
            args.push(arg(o)?);
        }
        if zero {
            f = f.replacen(base, &format!("{base}z"), 1);
        }
        // vshll_n_u16 by 0 is vmovl_u16.
        if matches!(ins.opcode, O::USHLL | O::SSHLL | O::USHLL2 | O::SSHLL2)
            && args.last() == Some(&Expr::c(0, 4))
        {
            args.pop();
            f = f.replacen("vshll_high_n", "vmovl_high", 1).replacen("vshll_n", "vmovl", 1);
        }
        assign(&ops[0], call(f, args), &mut out)?;
        Some(out)
    }
}

fn shifted(x: Expr, style: ShiftStyle, amt: u8, from: u8, w: u8) -> Option<Expr> {
    let ext = |x: Expr, f: u8, signed: bool| {
        let t = Expr::trunc(x, f);
        if signed {
            Expr::sext(t, f, w)
        } else {
            Expr::zext(t, f, w)
        }
    };
    let v = match style {
        ShiftStyle::LSL => {
            let x = if from < w { Expr::zext(x, from, w) } else { x };
            if amt == 0 {
                return Some(x);
            }
            Expr::bin(BinOp::Shl, x, Expr::c(amt as u64, 1), w)
        }
        ShiftStyle::LSR => Expr::bin(BinOp::Shr, x, Expr::c(amt as u64, 1), w),
        ShiftStyle::ASR => Expr::bin(BinOp::Sar, x, Expr::c(amt as u64, 1), w),
        ShiftStyle::ROR => Expr::bin(BinOp::Ror, x, Expr::c(amt as u64, 1), w),
        ShiftStyle::UXTB => ext(x, 1, false),
        ShiftStyle::UXTH => ext(x, 2, false),
        ShiftStyle::UXTW => ext(x, 4, false),
        ShiftStyle::UXTX => x,
        ShiftStyle::SXTB => ext(x, 1, true),
        ShiftStyle::SXTH => ext(x, 2, true),
        ShiftStyle::SXTW => ext(x, 4, true),
        ShiftStyle::SXTX => x,
    };
    if amt != 0
        && !matches!(
            style,
            ShiftStyle::LSL | ShiftStyle::LSR | ShiftStyle::ASR | ShiftStyle::ROR
        )
    {
        return Some(Expr::bin(BinOp::Shl, v, Expr::c(amt as u64, 1), w));
    }
    Some(v)
}

/// An instruction that isn't translated, with the registers it reads and
/// writes (the first register operand written, the others read).
fn asm(ins: &Instruction) -> StmtKind {
    // Only some instructions read or set the flags.
    let name = format!("{:?}", ins.opcode);
    let reads_flags = matches!(
        ins.opcode,
        Opcode::CCMP
            | Opcode::CCMN
            | Opcode::FCCMP
            | Opcode::FCCMPE
            | Opcode::FCSEL
            | Opcode::ADC
            | Opcode::ADCS
            | Opcode::SBC
            | Opcode::SBCS
    ) || name.starts_with("BCcc");
    let sets_flags = matches!(
        ins.opcode,
        Opcode::CCMP
            | Opcode::CCMN
            | Opcode::FCCMP
            | Opcode::FCCMPE
            | Opcode::ADCS
            | Opcode::SBCS
            | Opcode::SETF8
            | Opcode::SETF16
            | Opcode::RMIF
    );
    let mut reads = if reads_flags {
        vec![Loc::Flags]
    } else {
        Vec::new()
    };
    let mut writes = if sets_flags {
        vec![Loc::Flags]
    } else {
        Vec::new()
    };
    let stores = matches!(
        ins.opcode,
        Opcode::STR | Opcode::STP | Opcode::STXR | Opcode::STLXR | Opcode::ST1 | Opcode::STNP
    );
    for (k, o) in ins.operands.iter().enumerate() {
        let l = match o {
            Operand::Register(_, r) | Operand::RegisterOrSP(_, r)
                if *r != 31 || matches!(o, Operand::RegisterOrSP(..)) =>
            {
                Some(Loc::Reg(*r as u8))
            }
            Operand::SIMDRegister(_, r) | Operand::SIMDRegisterElements(_, r, _) => {
                Some(Loc::Reg(V0 + *r as u8))
            }
            Operand::RegPreIndex(r, ..) | Operand::RegPostIndex(r, _) => Some(Loc::Reg(*r as u8)),
            Operand::RegRegOffset(n, m, ..) => {
                reads.push(Loc::Reg(*m as u8));
                Some(Loc::Reg(*n as u8))
            }
            _ => None,
        };
        if let Some(l) = l {
            if k == 0 && !stores {
                writes.push(l);
                // A whole vector register written (not one lane, not an
                // accumulation): its old value isn't read.
                let simd_dest = matches!(
                    o,
                    Operand::SIMDRegister(..) | Operand::SIMDRegisterElements(..)
                );
                let n = format!("{:?}", ins.opcode);
                let accumulates = n.starts_with("MLA")
                    || n.starts_with("MLS")
                    || n.starts_with("FML")
                    || n.contains("MLAL")
                    || n.contains("MLSL")
                    || n.ends_with('2')
                    || matches!(
                        n.as_str(),
                        "BSL"
                            | "BIT"
                            | "BIF"
                            | "INS"
                            | "SRA"
                            | "USRA"
                            | "SSRA"
                            | "SLI"
                            | "SRI"
                            | "TBX"
                            | "UADALP"
                            | "SADALP"
                            | "UABA"
                            | "SABA"
                            | "SDOT"
                            | "UDOT"
                    )
                    || n.starts_with("LD");
                if simd_dest && !accumulates {
                    continue;
                }
            }
            reads.push(l);
        }
    }
    reads.sort();
    reads.dedup();
    StmtKind::Asm {
        text: Lifter::text(ins),
        reads,
        writes,
    }
}

/// What `lo` and `mi` read after the `fccmp` `ins` where it didn't compare,
/// `next` the instructions after it in a straight line; none if it can't be
/// lifted. After a compare `mi` (N) and `lo` (not C) are the same thing,
/// and one bit; the NZCV given can set them apart (`fccmpe s20, s18, #0xa,
/// ls`: N and C both), and then the conditions up to the next instruction
/// that sets the flags must all be of one kind. Change 1058.
pub fn fccmp_reads(ins: &Instruction, next: &[Instruction]) -> Option<bool> {
    let nzcv = ins.operands.get(2).and_then(imm)?;
    let (n, c) = (nzcv & 8 != 0, nzcv & 2 != 0);
    if n != c {
        return Some(n);
    }
    let mut said = None;
    for nx in next.iter().take(48) {
        let cond = match nx.opcode {
            Opcode::Bcc(cc) => Some(cc),
            _ => nx.operands.iter().find_map(|o| match o {
                Operand::ConditionCode(cc) => Some(*cc),
                _ => None,
            }),
        };
        let less = match cond {
            Some(2 | 3 | 8 | 9) => Some(!c),
            Some(4 | 5) => Some(n),
            _ => None,
        };
        if less.is_some() {
            if said.is_some_and(|s| Some(s) != less) {
                return None;
            }
            said = less;
        }
        if sets_flags(nx).is_some()
            || matches!(nx.opcode, Opcode::B | Opcode::BR | Opcode::RET | Opcode::BL | Opcode::BLR)
        {
            return Some(said.unwrap_or(n));
        }
    }
    None
}

/// Whether the `fccmp` `ins` can be lifted, `next` the instructions after
/// it in a straight line: the conditions that read its flags, up to the
/// next instruction that sets them or leaves the straight line, are none
/// of `hs`, `lo`, `hi`, `ls` (which, after a float compare, read the
/// carry as not C), or its NZCV gives them the same answer (N != V is not
/// C). Item 7; before change 1058, `KIRE_FCCMP_MIXED_AS_ASM`.
pub fn fccmp_safe(ins: &Instruction, next: &[Instruction]) -> bool {
    let Some(nzcv) = ins.operands.get(2).and_then(imm) else {
        return false;
    };
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    if (n != v) == !c {
        return true;
    }
    // (With Z, `hi` never holds and `ls` always does, whatever the carry.)
    let carry_reader = |cc: u8| cc & 0xe == 2 || (cc & 0xe == 8 && !z);
    for nx in next.iter().take(48) {
        let cond = match nx.opcode {
            Opcode::Bcc(cc) => Some(cc),
            _ => nx.operands.iter().find_map(|o| match o {
                Operand::ConditionCode(cc) => Some(*cc),
                _ => None,
            }),
        };
        if cond.is_some_and(carry_reader) {
            return false;
        }
        let sets = matches!(
            nx.opcode,
            Opcode::SUBS
                | Opcode::ADDS
                | Opcode::ANDS
                | Opcode::BICS
                | Opcode::ADCS
                | Opcode::SBCS
                | Opcode::FCMP
                | Opcode::FCMPE
        );
        // (A call leaves the flags undefined; past a conditional branch
        // the straight line goes on, the taken way isn't followed.)
        if sets || matches!(nx.opcode, Opcode::B | Opcode::BR | Opcode::RET | Opcode::BL | Opcode::BLR) {
            return true;
        }
    }
    false
}

/// What an instruction sets the flags by, if it sets them.
fn sets_flags(ins: &Instruction) -> Option<FlagsBy> {
    Some(match ins.opcode {
        Opcode::SUBS | Opcode::SBCS | Opcode::CCMP | Opcode::CCMN => FlagsBy::Sub,
        // (`cmn x0, #n`, lifted as `cmp x0, #-n`.)
        Opcode::ADDS
            if matches!(ins.operands[0], Operand::Register(_, 31))
                && ins.operands.get(2).and_then(imm).is_some_and(|n| n != 0)
                && !crate::switches::on("KIRE_ARM64_CMN_AS_CMP_OFF") =>
        {
            FlagsBy::Sub
        }
        Opcode::ADDS | Opcode::ANDS | Opcode::BICS | Opcode::ADCS => FlagsBy::Other,
        Opcode::FCMP | Opcode::FCMPE | Opcode::FCCMP | Opcode::FCCMPE => FlagsBy::FCmp,
        _ => return None,
    })
}

/// Does the instruction after this one not follow it?
fn goes_away(ins: &Instruction) -> bool {
    matches!(ins.opcode, Opcode::B | Opcode::BR | Opcode::RET)
}

/// What set the flags as the branch at `br` leaves, `from` the branches to
/// each address: the last instruction before it that sets them, on the way
/// the code runs.
fn flags_leaving(d: &Decoded, from: &HashMap<u64, u64>, br: u64) -> Option<FlagsBy> {
    let mut at = br;
    for _ in 0..256 {
        let ins = d.insns.get(&at)?;
        if let Some(by) = sets_flags(ins) {
            return Some(by);
        }
        // (A call leaves them undefined.)
        if matches!(ins.opcode, Opcode::BL | Opcode::BLR) {
            return None;
        }
        at = match d.insns.get(&at.wrapping_sub(4)) {
            Some(p) if !goes_away(p) => at - 4,
            _ => *from.get(&at)?,
        };
    }
    None
}

/// Lift the whole function to blocks.
pub fn lift(d: &Decoded, ctx: &Ctx) -> Vec<Block> {
    let mut lifter = Lifter::new(ctx);
    let mut blocks = super::lift::Blocks::default();
    let addrs: Vec<u64> = d.insns.keys().copied().collect();
    // (The first branch to each address.)
    let mut from: HashMap<u64, u64> = HashMap::default();
    for (&a, ins) in &d.insns {
        if (ins.opcode == Opcode::B || is_branch_with_fallthrough(ins.opcode))
            && let Some(t) = target(ins, a)
        {
            from.entry(t).or_insert(a);
        }
    }
    let from_branch = !crate::switches::on("KIRE_FLAGS_BY_THE_CODE_BEFORE");
    for (k, &a) in addrs.iter().enumerate() {
        let ins = &d.insns[&a];
        if matches!(ins.opcode, Opcode::FCCMP | Opcode::FCCMPE) {
            let next: Vec<Instruction> = addrs
                .iter()
                .skip(k + 1)
                .take(48)
                .enumerate()
                .take_while(|&(i, &x)| x == a + 4 * (i as u64 + 1))
                .map(|(_, x)| d.insns[x])
                .collect();
            lifter.look_after_fccmp(ins, &next);
        }
        if blocks.starts_at(a, &d.leaders) {
            blocks.start(a, true);
            // (Code only a branch leads to: its flags are the branch's, not
            // those of the code that happens to be before it. `cmp w4, w7;
            // b.ne L; ...; b M; L: b.ls` had been `__unknown("hi")`, and a
            // `b.lo` there read the carry the wrong way round after an
            // `adds`: FreeType's `ps_unicodes_char_next`. Change 1037.)
            if from_branch
                && !d.insns.get(&a.wrapping_sub(4)).is_some_and(|p| !goes_away(p))
                && let Some(by) = from.get(&a).and_then(|&br| flags_leaving(d, &from, br))
            {
                lifter.flags_by = by;
            }
        }
        let stmts = if let Some(targets) = d.tables.get(&a) {
            let Operand::Register(_, r) = ins.operands[0] else {
                unreachable!()
            };
            vec![Stmt::new(
                StmtKind::IndirectJump(Expr::reg(r as u8), targets.clone()),
                a,
            )]
        } else {
            lifter.lift(ins, a)
        };
        let noreturn = noreturn_call(ins, a, ctx);
        blocks.add(
            a,
            stmts,
            noreturn,
            a + 4,
            addrs.get(k + 1) == Some(&(a + 4)),
        );
    }
    blocks.finish()
}

/// `KIRE_ARM64_NARROW_SIMD_FLOAT`: a byte or 16 bits of a vector register
/// read or loaded as a float, as before change 841.
fn narrow_simd_off() -> bool {
    crate::switches::on("KIRE_ARM64_NARROW_SIMD_FLOAT")
}
