//! Functions kept as assembly: a function whose C would still hold an
//! instruction Kire doesn't translate (hand-written code: the C library's
//! x87 routines, `memcpy`'s 32-byte moves, `cpuid`) written instead as
//! assembly that assembles again (GNU as and clang, `.S`), with the
//! program's names for the functions it calls and branches to and the
//! C's own way to reach data (`__ImageBase + rva` in a 64-bit PE,
//! `__image + address` otherwise). The C declares it `extern`.
//!
//! x86 and x86-64 as AT&T text (iced's GAS formatter); AArch64 as the
//! instruction words (`.inst`, each with its text as a comment) but for
//! the instructions that reach something by the PC (branches, `adr`,
//! `adrp` and the `add`/`ldr`/`str` taking its low 12 bits, literal
//! loads), written with labels and names. Anything it can't write so
//! (a branch into the middle of another function, data inside the
//! function, an instruction that doesn't decode) leaves the function in
//! C, and says why.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::rc::Rc;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, GasFormatter, Instruction, OpKind, Register,
    SymbolResolver, SymbolResult,
};

use crate::model::{Arch, Obj};

/// How the C names a binary's addresses that nothing names: the symbol
/// and the address it stands for.
#[derive(Clone)]
pub struct Image {
    pub symbol: String,
    pub base: u64,
}

impl Image {
    /// As C that compiles does (`print::exprs::image_address`).
    pub fn of(obj: &Obj) -> Image {
        let pe = obj.format_name.starts_with("pe");
        if pe && obj.bits64 {
            let b = crate::types::image_base(obj);
            if b > 0 {
                return Image {
                    symbol: "__ImageBase".into(),
                    base: b,
                };
            }
        }
        Image {
            symbol: "__image".into(),
            base: 0,
        }
    }
}

/// The function `name` at `start`, `size` bytes, as assembly. `func`
/// names the functions it may call or jump to (their symbols, decorated
/// as the C compiler would); `image` reaches the rest of the binary.
pub fn function(
    obj: &Obj,
    start: u64,
    size: u64,
    symbol: &str,
    func: &dyn Fn(u64) -> Option<String>,
    image: &Image,
) -> Result<String, String> {
    let sec = obj
        .sections
        .iter()
        .find(|s| s.code && s.contains(start) && s.contains(start + size.max(1) - 1))
        .ok_or("not inside one code section")?;
    let off = (start - sec.vma) as usize;
    let bytes = sec
        .data
        .get(off..off + size as usize)
        .ok_or("its bytes aren't in the file")?;
    let mut out = String::new();
    let elf = obj.format_name.starts_with("elf");
    let symbol = &quoted(symbol);
    let func = &|a: u64| func(a).map(|n| quoted(&n));
    let _ = writeln!(out, "\t.text\n\t.globl\t{symbol}");
    if elf {
        let _ = writeln!(out, "\t.type\t{symbol}, @function");
    }
    let _ = writeln!(out, "{symbol}:");
    match obj.arch {
        Arch::X86 | Arch::X86_64 => x86(&mut out, obj.arch == Arch::X86_64, bytes, start, func, image)?,
        Arch::Aarch64 => arm64(&mut out, bytes, start, func, image)?,
        _ => return Err("not for this processor yet".into()),
    }
    if elf {
        let _ = writeln!(out, "\t.size\t{symbol}, .-{symbol}");
    }
    Ok(out)
}

/// A symbol as GNU as takes it: quoted where it holds what the
/// assembler reads otherwise (stdcall's `_f@8`: `@` begins a relocation
/// variant).
fn quoted(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')) {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

/// A local label for an address in a function.
fn label(a: u64) -> String {
    format!(".Lk_{a:x}")
}

/// What an address is to a function at `start..end`: a label in it, a
/// function's name, the image symbol and offset; or why not.
fn place(
    a: u64,
    start: u64,
    end: u64,
    labels: &BTreeSet<u64>,
    func: &dyn Fn(u64) -> Option<String>,
) -> Result<Option<String>, String> {
    if a >= start && a < end {
        return if labels.contains(&a) {
            Ok(Some(label(a)))
        } else {
            Err(format!("reaches {a:#x} inside itself, not at an instruction it branches to"))
        };
    }
    Ok(func(a))
}

struct Resolver {
    start: u64,
    end: u64,
    labels: BTreeSet<u64>,
    names: HashMap<u64, String>,
    image: Image,
    /// Addresses inside the binary's image (its sections), for memory
    /// operands: written from the image symbol.
    ranges: Vec<(u64, u64)>,
    problem: Rc<RefCell<Option<String>>>,
}

impl SymbolResolver for Resolver {
    fn symbol(
        &mut self,
        ins: &Instruction,
        operand: u32,
        instruction_operand: Option<u32>,
        address: u64,
        _address_size: u32,
    ) -> Option<SymbolResult<'_>> {
        let k = instruction_operand.map(|i| ins.op_kind(i))?;
        let _ = operand;
        match k {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                if address >= self.start && address < self.end {
                    if self.labels.contains(&address) {
                        return Some(SymbolResult::with_string(address, label(address)));
                    }
                } else if let Some(n) = self.names.get(&address) {
                    return Some(SymbolResult::with_string(address, n.clone()));
                }
                self.problem
                    .borrow_mut()
                    .get_or_insert_with(|| format!("branches to {address:#x}, which nothing names"));
                None
            }
            OpKind::Memory => {
                // (Only an address: a displacement alone or from rip, not a
                // small offset from a register.)
                let rip = ins.is_ip_rel_memory_operand();
                let alone = ins.memory_base() == Register::None;
                if !(rip || alone) {
                    return None;
                }
                if address >= self.start && address < self.end {
                    self.problem
                        .borrow_mut()
                        .get_or_insert_with(|| format!("reads or writes {address:#x}, inside itself"));
                    return None;
                }
                if let Some(n) = self.names.get(&address) {
                    return Some(SymbolResult::with_string(address, n.clone()));
                }
                if self.ranges.iter().any(|&(s, e)| address >= s && address < e) || rip {
                    return Some(SymbolResult::with_string(self.image.base, self.image.symbol.clone()));
                }
                None
            }
            _ => None,
        }
    }
}

fn x86(
    out: &mut String,
    bits64: bool,
    bytes: &[u8],
    start: u64,
    func: &dyn Fn(u64) -> Option<String>,
    image: &Image,
) -> Result<(), String> {
    let end = start + bytes.len() as u64;
    let mut dec = Decoder::with_ip(if bits64 { 64 } else { 32 }, bytes, start, DecoderOptions::NONE);
    let mut list = Vec::new();
    let mut labels = BTreeSet::new();
    let mut names = HashMap::new();
    while dec.can_decode() {
        let ins = dec.decode();
        if ins.is_invalid() {
            return Err(format!("no instruction at {:#x}", ins.ip()));
        }
        if matches!(
            ins.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) || (ins.op_count() > 1
            && matches!(ins.op1_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64))
        {
            let t = ins.near_branch_target();
            if t >= start && t < end {
                labels.insert(t);
            } else if let Some(n) = func(t) {
                names.insert(t, n);
            } else {
                return Err(format!("branches at {:#x} to {t:#x}, which nothing names", ins.ip()));
            }
        }
        if ins.is_ip_rel_memory_operand() {
            let t = ins.ip_rel_memory_address();
            if let Some(n) = func(t) {
                names.insert(t, n);
            }
        } else if ins.op_kinds().any(|k| k == OpKind::Memory) && ins.memory_base() == Register::None {
            let t = ins.memory_displacement64();
            if let Some(n) = func(t) {
                names.insert(t, n);
            }
        }
        if ins.flow_control() == FlowControl::Exception && ins.mnemonic() == iced_x86::Mnemonic::Int3 {
            // (Padding between functions is fine; it assembles as itself.)
        }
        list.push(ins);
    }
    if list.iter().map(|i| i.len()).sum::<usize>() != bytes.len() {
        return Err("its last instruction runs past its end".into());
    }
    // Every target at an instruction's start.
    let starts: BTreeSet<u64> = list.iter().map(|i| i.ip()).collect();
    if let Some(t) = labels.iter().find(|t| !starts.contains(t)) {
        return Err(format!("branches into the middle of an instruction at {t:#x}"));
    }
    let problem = Rc::new(RefCell::new(None));
    let r = Resolver {
        start,
        end,
        labels: labels.clone(),
        names,
        image: image.clone(),
        ranges: Vec::new(),
        problem: problem.clone(),
    };
    let mut fmt = GasFormatter::with_options(Some(Box::new(r)), None);
    fmt.options_mut().set_uppercase_hex(false);
    fmt.options_mut().set_hex_prefix("0x");
    fmt.options_mut().set_hex_suffix("");
    fmt.options_mut().set_branch_leading_zeros(false);
    fmt.options_mut().set_leading_zeros(false);
    // (`sym(%rip)`: from where the code is, as the binary reaches it.)
    fmt.options_mut().set_rip_relative_addresses(true);
    let mut text = String::new();
    for ins in &list {
        if labels.contains(&ins.ip()) {
            let _ = writeln!(out, "{}:", label(ins.ip()));
        }
        // An instruction an assembler would write shorter (the padding's
        // `66 66 ... nop`, MSVC's long forms) and that reaches nothing by
        // address: its bytes, so the code stays laid out as it was.
        let symbolic = ins.is_ip_rel_memory_operand()
            || (0..ins.op_count()).any(|k| {
                matches!(ins.op_kind(k), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
            })
            || (ins.op_kinds().any(|k| k == OpKind::Memory) && ins.memory_base() == Register::None);
        let o = (ins.ip() - start) as usize;
        let raw = &bytes[o..o + ins.len()];
        // (Forms an assembler picks otherwise: padding `nop`s, a zero
        // displacement written out, a three-byte VEX prefix where two do.)
        let risky = ins.mnemonic() == iced_x86::Mnemonic::Nop
            || (ins.op_kinds().any(|k| k == OpKind::Memory) && ins.memory_displacement64() == 0 && ins.memory_displ_size() > 0)
            || raw.iter().position(|b| *b == 0xc4).is_some_and(|p| ins.encoding() == iced_x86::EncodingKind::VEX && raw[..p].iter().all(|b| matches!(b, 0x66 | 0xf2 | 0xf3 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x67)));
        if !symbolic {
            let mut enc = iced_x86::Encoder::new(if bits64 { 64 } else { 32 });
            if risky || enc.encode(ins, ins.ip()).ok() != Some(ins.len()) {
                let hex: Vec<String> = raw.iter().map(|b| format!("0x{b:02x}")).collect();
                text.clear();
                fmt.format(ins, &mut text);
                let _ = writeln!(out, "\t.byte\t{}\t/* {text} */", hex.join(","));
                continue;
            }
        }
        text.clear();
        fmt.format(ins, &mut text);
        // A branch as long as the binary's (`{disp32}`): the code laid out
        // as it was, each instruction where it was.
        let near = matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
            && ins.len() >= 5
            && ins.flow_control() != FlowControl::Call;
        if near {
            let _ = writeln!(out, "\t{{disp32}} {text}");
        } else {
            let _ = writeln!(out, "\t{text}");
        }
        if let Some(p) = problem.borrow().as_ref() {
            return Err(format!("at {:#x}: {p}", ins.ip()));
        }
    }
    Ok(())
}

fn arm64(
    out: &mut String,
    bytes: &[u8],
    start: u64,
    func: &dyn Fn(u64) -> Option<String>,
    image: &Image,
) -> Result<(), String> {
    use yaxpeax_arch::{Decoder as _, U8Reader};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};
    if !bytes.len().is_multiple_of(4) {
        return Err("not a whole number of instructions".into());
    }
    let end = start + bytes.len() as u64;
    let dec = InstDecoder::default();
    let words: Vec<u32> = bytes
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let mut insts = Vec::new();
    for (i, c) in bytes.chunks(4).enumerate() {
        let mut r = U8Reader::new(c);
        insts.push(dec.decode(&mut r).ok().map(|x| (x, start + 4 * i as u64)));
    }
    // The targets of branches, to label.
    let mut labels = BTreeSet::new();
    for x in insts.iter().flatten() {
        let (inst, a) = x;
        if inst.opcode == Opcode::ADRP {
            continue;
        }
        if let Some(off) = inst.operands.iter().find_map(|o| match o {
            Operand::PCOffset(o) => Some(*o),
            _ => None,
        }) {
            let t = a.wrapping_add(off as u64);
            if t >= start && t < end {
                labels.insert(t);
            }
        }
    }
    let sym = |t: u64| -> Result<String, String> {
        if let Some(n) = place(t, start, end, &labels, func)? {
            return Ok(n);
        }
        Ok(format!("{}+{:#x}", image.symbol, t.wrapping_sub(image.base)))
    };
    let rd = |w: u32| (w & 31) as u16;
    let rn = |w: u32| ((w >> 5) & 31) as u16;
    // An `adrp` partner's low 12 bits: `add xd, xn, #lo12` (64-bit, no
    // shift) or a load or store from `[xn, #lo12]` (unsigned offset).
    let low = |w: u32| -> Option<(bool, u64)> {
        if (w & 0xffc0_0000) == 0x9100_0000 {
            return Some((true, ((w >> 10) & 0xfff) as u64));
        }
        if (w & 0x3b00_0000) == 0x3900_0000 {
            let size = w >> 30;
            let v = (w >> 26) & 1;
            let opc = (w >> 22) & 3;
            let scale = if v == 1 && size == 0 && opc & 2 != 0 { 4 } else { size };
            return Some((false, (((w >> 10) & 0xfff) as u64) << scale));
        }
        None
    };
    // First: each `adrp`'s partners, along the straight code after it,
    // while its register holds the page.
    let mut partner: HashMap<usize, u64> = HashMap::new();
    let mut adrp_sym: HashMap<usize, String> = HashMap::new();
    for (i, x) in insts.iter().enumerate() {
        let Some((inst, a)) = x else { continue };
        if inst.opcode != Opcode::ADRP {
            continue;
        }
        let off = inst
            .operands
            .iter()
            .find_map(|o| match o {
                Operand::PCOffset(o) => Some(*o),
                _ => None,
            })
            .unwrap_or(0);
        let p = (a & !0xfff).wrapping_add(off as u64);
        let r = rd(words[i]);
        for j in i + 1..words.len() {
            let aj = start + 4 * j as u64;
            if labels.contains(&aj) {
                break;
            }
            let w = words[j];
            let Some((ij, _)) = &insts[j] else { break };
            let pcrel = ij.operands.iter().any(|o| matches!(o, Operand::PCOffset(_)));
            if !pcrel && rn(w) == r && let Some((is_add, lo)) = low(w) {
                partner.insert(j, p.wrapping_add(lo));
                adrp_sym.entry(i).or_insert(sym(p.wrapping_add(lo))?);
                if is_add && rd(w) == r {
                    break;
                }
                // (A load into the register itself ends it too.)
                if !is_add && rd(w) == r && (w >> 22) & 1 == 1 && (w >> 26) & 1 == 0 {
                    break;
                }
                continue;
            }
            // Anything else writing it, or the code going elsewhere.
            if pcrel || rd(w) == r || ij.opcode == Opcode::RET || ij.opcode == Opcode::BR || ij.opcode == Opcode::BLR {
                break;
            }
        }
        if !adrp_sym.contains_key(&i) {
            return Err(format!("the adrp at {a:#x} without the instruction giving its low bits"));
        }
    }
    let reg = |r: u16| if r == 31 { "sp".to_string() } else { format!("x{r}") };
    for (i, x) in insts.iter().enumerate() {
        let w = words[i];
        let a = start + 4 * i as u64;
        if labels.contains(&a) {
            let _ = writeln!(out, "{}:", label(a));
        }
        let Some((inst, _)) = x else {
            let _ = writeln!(out, "\t.inst\t0x{w:08x}\t// undefined");
            continue;
        };
        let text = inst.to_string();
        if let Some(s) = adrp_sym.get(&i) {
            let _ = writeln!(out, "\tadrp\tx{}, {s}", rd(w));
            continue;
        }
        if let Some(&t) = partner.get(&i) {
            let s = sym(t)?;
            let (is_add, _) = low(w).unwrap_or((false, 0));
            if is_add {
                let _ = writeln!(out, "\tadd\t{}, {}, :lo12:{s}", reg(rd(w)), reg(rn(w)));
            } else {
                let Some(h) = text.rfind('#') else {
                    return Err(format!("can't write {text} at {a:#x}"));
                };
                let close = text[h..].find(']').map(|e| h + e).unwrap_or(text.len());
                let mut t2 = text.clone();
                t2.replace_range(h..close, &format!(":lo12:{s}"));
                let _ = writeln!(out, "\t{t2}");
            }
            continue;
        }
        let pc = inst.operands.iter().find_map(|o| match o {
            Operand::PCOffset(o) => Some(*o),
            _ => None,
        });
        let Some(off) = pc else {
            let _ = writeln!(out, "\t.inst\t0x{w:08x}\t// {text}");
            continue;
        };
        let t = a.wrapping_add(off as u64);
        match inst.opcode {
            Opcode::ADR => {
                let _ = writeln!(out, "\tadr\tx{}, {}", rd(w), sym(t)?);
            }
            Opcode::B | Opcode::BL => {
                let n = place(t, start, end, &labels, func)?
                    .ok_or_else(|| format!("branches at {a:#x} to {t:#x}, which nothing names"))?;
                let m = if inst.opcode == Opcode::BL { "bl" } else { "b" };
                let _ = writeln!(out, "\t{m}\t{n}");
            }
            _ => {
                // b.cond, cbz/cbnz, tbz/tbnz, literal loads: the text with
                // its `$+off` replaced.
                let n = match place(t, start, end, &labels, func)? {
                    Some(n) => n,
                    None if matches!(inst.opcode, Opcode::LDR | Opcode::LDRSW | Opcode::PRFM) => sym(t)?,
                    None => return Err(format!("branches at {a:#x} to {t:#x}, which nothing names")),
                };
                let Some(p) = text.find("$+").or_else(|| text.find("$-")) else {
                    return Err(format!("can't write {text} at {a:#x}"));
                };
                let e = text[p..].find(',').map(|e| p + e).unwrap_or(text.len());
                let mut t2 = text.clone();
                t2.replace_range(p..e, &n);
                let _ = writeln!(out, "\t{t2}");
            }
        }
    }
    Ok(())
}

/// The file's start: which syntax, for the processor.
pub fn header(obj: &Obj) -> String {
    let mut s = String::from(
        "/* Functions kept as assembly by Kire (GNU as, clang: `.S`), with the\n   program's names; the C file declares them. */\n",
    );
    if obj.arch == Arch::X86 || obj.arch == Arch::X86_64 {
        s.push_str("\t.att_syntax\n");
    }
    s
}

/// A function's symbol as the C compiler gives it: in a 32-bit PE an
/// underscore first, and `@` and the bytes of its arguments after for
/// stdcall (`_f@8`), `@f@8` for fastcall; Mach-O an underscore.
pub fn decorated(obj: &Obj, ctx: &crate::decompile::Ctx, a: u64, name: &str) -> String {
    let pe32 = obj.format_name.starts_with("pe") && !obj.bits64 && obj.arch == Arch::X86;
    if obj.format_name.starts_with("mach") {
        return format!("_{name}");
    }
    if !pe32 {
        return name.to_string();
    }
    if let Some(p) = ctx.declared_proto(a) {
        if p.stdcall {
            let n: u32 = p.params.iter().map(|t| t.ty.size.div_ceil(4) * 4).sum();
            return format!("_{name}@{n}");
        }
        return format!("_{name}");
    }
    match ctx.guessed_conv(a) {
        Some((c, n)) if c.contains("stdcall") => format!("_{name}@{}", 4 * n),
        Some((c, n)) if c.contains("fastcall") => format!("@{name}@{}", 4 * n),
        _ => format!("_{name}"),
    }
}
