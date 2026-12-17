//! AArch64 disassembly using yaxpeax-arm, with GNU-style branch targets.

use std::collections::HashMap;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};

use super::{Insn, InsnDecoder, Resolver};
use crate::model::Obj;
use crate::symbols::{DSym, plt_sym};

pub struct Arm64Decoder {
    dec: InstDecoder,
}

impl Default for Arm64Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Arm64Decoder {
    pub fn new() -> Arm64Decoder {
        Arm64Decoder {
            dec: InstDecoder::default(),
        }
    }
}

impl InsnDecoder for Arm64Decoder {
    fn decode(&mut self, bytes: &[u8], addr: u64, no_syms: bool, resolve: &Resolver) -> Insn {
        if bytes.len() < 4 {
            return Insn {
                len: bytes.len(),
                text: "(bad)".into(),
            };
        }
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut reader = U8Reader::new(&bytes[..4]);
        let text = match self.dec.decode(&mut reader) {
            Ok(inst) => {
                let mut text = inst.to_string();
                // Rewrite a PC-relative operand ("$+0x10") as "addr <sym>".
                let pcrel = inst.operands.iter().find_map(|o| match o {
                    Operand::PCOffset(off) => Some(*off),
                    _ => None,
                });
                if let Some(off) = pcrel {
                    let target = if inst.opcode == Opcode::ADRP {
                        (addr & !0xfff).wrapping_add(off as u64)
                    } else {
                        addr.wrapping_add(off as u64)
                    };
                    if let Some(pos) = text.find("$+").or_else(|| text.find("$-")) {
                        let end = text[pos..].find(',').map(|e| pos + e).unwrap_or(text.len());
                        let repl = match resolve(target) {
                            Some(s) => format!("{target:x} {s}"),
                            None if no_syms => format!("0x{target:x}"),
                            None => format!("{target:x}"),
                        };
                        text.replace_range(pos..end, &repl);
                    }
                }
                gnu_style(&text, word)
            }
            Err(_) => format!(".inst\t0x{word:08x} ; undefined"),
        };
        Insn { len: 4, text }
    }

    fn bytes_per_line(&self) -> usize {
        4
    }

    fn bytes_per_chunk(&self) -> usize {
        4
    }
}

/// Condition names as GNU lists them: the canonical name, then aliases.
fn cond_names(c: &str) -> Option<&'static [&'static str]> {
    const CONDS: [&[&str]; 16] = [
        &["eq", "none"],
        &["ne", "any"],
        &["cs", "hs", "nlast"],
        &["cc", "lo", "ul", "last"],
        &["mi", "first"],
        &["pl", "nfrst"],
        &["vs"],
        &["vc"],
        &["hi", "pmore"],
        &["ls", "plast"],
        &["ge", "tcont"],
        &["lt", "tstop"],
        &["gt"],
        &["le"],
        &["al"],
        &["nv"],
    ];
    CONDS.into_iter().find(|n| n.contains(&c))
}

/// GNU names for the HINT space (`bti c`, `paciasp`, ...).
fn hint_name(n: u64) -> Option<&'static str> {
    Some(match n {
        0 => "nop",
        1 => "yield",
        2 => "wfe",
        3 => "wfi",
        4 => "sev",
        5 => "sevl",
        6 => "dgh",
        7 => "xpaclri",
        8 => "pacia1716",
        10 => "pacib1716",
        12 => "autia1716",
        14 => "autib1716",
        16 => "esb",
        17 => "psb\tcsync",
        18 => "tsb\tcsync",
        20 => "csdb",
        22 => "clrbhb",
        24 => "paciaz",
        25 => "paciasp",
        26 => "pacibz",
        27 => "pacibsp",
        28 => "autiaz",
        29 => "autiasp",
        30 => "autibz",
        31 => "autibsp",
        32 => "bti",
        34 => "bti\tc",
        36 => "bti\tj",
        38 => "bti\tjc",
        _ => return None,
    })
}

/// `sys` instructions GNU shows as `dc` / `ic` / `at` / `tlbi` operations.
fn sys_alias(mn: &str, ops: &[String]) -> Option<String> {
    if mn != "sys" || ops.len() != 5 {
        return None;
    }
    let op1 = parse_imm(&ops[0])?;
    let op2 = parse_imm(&ops[3])?;
    let (crn, crm) = (ops[1].as_str(), ops[2].as_str());
    let name = match (op1, crn, crm, op2) {
        (3, "c7", "c4", 1) => "dc\tzva",
        (3, "c7", "c4", 3) => "dc\tgva",
        (3, "c7", "c4", 4) => "dc\tgzva",
        (0, "c7", "c6", 1) => "dc\tivac",
        (3, "c7", "c10", 1) => "dc\tcvac",
        (3, "c7", "c11", 1) => "dc\tcvau",
        (3, "c7", "c12", 1) => "dc\tcvap",
        (3, "c7", "c13", 1) => "dc\tcvadp",
        (3, "c7", "c14", 1) => "dc\tcivac",
        (3, "c7", "c5", 1) => "ic\tivau",
        _ => return None,
    };
    Some(format!("{name}, {}", ops[4]))
}

/// GNU names for the system registers user code reads.
fn sysreg_name(o: &str) -> Option<&'static str> {
    Some(match o {
        "s3_3_c4_c4_0" => "fpcr",
        "s3_3_c4_c4_1" => "fpsr",
        "s3_3_c4_c2_0" => "nzcv",
        "s3_3_c4_c2_1" => "daif",
        "s3_3_c0_c0_1" => "ctr_el0",
        "s3_3_c0_c0_7" => "dczid_el0",
        "s3_3_c13_c0_2" => "tpidr_el0",
        "s3_3_c13_c0_3" => "tpidrro_el0",
        "s3_3_c13_c0_5" => "tpidr2_el0",
        "s3_3_c14_c0_0" => "cntfrq_el0",
        "s3_3_c14_c0_1" => "cntpct_el0",
        "s3_3_c14_c0_2" => "cntvct_el0",
        "s3_0_c0_c0_0" => "midr_el1",
        "s3_0_c0_c0_5" => "mpidr_el1",
        "s3_3_c4_c2_5" => "dit",
        "s3_3_c4_c2_6" => "ssbs",
        "s3_3_c4_c2_7" => "tco",
        "s3_3_c2_c4_0" => "rndr",
        "s3_3_c2_c4_1" => "rndrrs",
        _ => return None,
    })
}

/// `{v1.16b, v2.16b, v3.16b}` as GNU's `{v1.16b-v3.16b}` when the
/// registers are consecutive.
fn register_range(o: &str) -> String {
    let Some(inner) = o.strip_prefix('{').and_then(|r| r.split_once('}')) else {
        return o.to_string();
    };
    let (list, tail) = inner;
    let regs: Vec<&str> = list.split(", ").collect();
    if regs.len() < 2 {
        return o.to_string();
    }
    let parse = |r: &str| -> Option<(u32, String)> {
        let r = r.strip_prefix('v')?;
        let (n, arr) = r.split_once('.')?;
        Some((n.parse().ok()?, arr.to_string()))
    };
    let parsed: Option<Vec<_>> = regs.iter().map(|r| parse(r)).collect();
    let Some(parsed) = parsed else {
        return o.to_string();
    };
    let consecutive = parsed
        .windows(2)
        .all(|w| w[1].0 == w[0].0 + 1 && w[1].1 == w[0].1);
    if !consecutive {
        return o.to_string();
    }
    format!("{{{}-{}}}{tail}", regs[0], regs[regs.len() - 1])
}

/// Parse `#0x1f`, `#-0x10` or `#12` into a number.
fn parse_imm(s: &str) -> Option<i64> {
    let s = s.strip_prefix('#')?;
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok()? as i64,
        None => s.parse::<i64>().ok()?,
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

/// Rewrite every `#imm` in `s` as a decimal `#imm`.
fn decimal_imms(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('#') {
        out.push_str(&rest[..p]);
        let tail = &rest[p..];
        let end = tail[1..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .map(|e| e + 1)
            .unwrap_or(tail.len());
        match parse_imm(&tail[..end]) {
            Some(v) => out.push_str(&format!("#{v}")),
            None => out.push_str(&tail[..end]),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `printf("%.18e", v)`: Rust writes the exponent as `e0`, C as `e+00`.
fn c_exp(v: f64) -> String {
    let s = format!("{v:.18e}");
    match s.split_once('e') {
        Some((m, e)) => {
            let (sign, digits) = match e.strip_prefix('-') {
                Some(d) => ('-', d),
                None => ('+', e),
            };
            format!("{m}e{sign}{digits:0>2}")
        }
        None => s,
    }
}

/// Split operands at top-level commas (not inside `[...]` or `{...}`).
fn split_operands(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Turn yaxpeax's rendering ("mnemonic op, op") into GNU objdump's:
/// decimal offsets and shift amounts, `mov` immediates with their decimal
/// value as a comment, condition aliases as comments, hint aliases.
fn gnu_style(text: &str, word: u32) -> String {
    let (mn, ops) = match text.split_once(' ') {
        Some((m, o)) => (m, o),
        None => (text, ""),
    };
    if mn == "hint"
        && let Some(name) = parse_imm(ops.trim()).and_then(|n| hint_name(n as u64))
    {
        return name.to_string();
    }
    let mut mn = mn.to_string();
    let mut ops = split_operands(ops);
    if let Some(alias) = sys_alias(&mn, &ops) {
        return alias;
    }
    for o in ops.iter_mut() {
        if let Some(name) = sysreg_name(o) {
            *o = name.to_string();
        }
        if o.starts_with('{') {
            *o = register_range(o);
        }
    }
    // MRS/MSR (register): yaxpeax drops Rt's top bit; take it from the word.
    if word & 0xffd0_0000 == 0xd510_0000 && ops.len() == 2 {
        let i = if word >> 21 & 1 == 1 { 0 } else { 1 };
        ops[i] = match word & 31 {
            31 => "xzr".into(),
            n => format!("x{n}"),
        };
    }
    // add/sub (extended register): GNU's extend, from the encoding.
    if word & 0x1fe0_0000 == 0x0b20_0000 && ops.len() >= 2 {
        let sf = word >> 31 == 1;
        let setflags = word >> 29 & 1 == 1;
        let option = (word >> 13 & 7) as usize;
        let amount = word >> 10 & 7;
        let rd = word & 31;
        let rn = word >> 5 & 31;
        let uxt = if sf { 3 } else { 2 };
        let sp = (rd == 31 && !setflags) || rn == 31;
        let ext = if sp && option == uxt {
            (amount != 0).then(|| format!("lsl #{amount}"))
        } else {
            const EXT: [&str; 8] = [
                "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
            ];
            Some(if amount != 0 {
                format!("{} #{amount}", EXT[option])
            } else {
                EXT[option].to_string()
            })
        };
        // The Rm operand is the last register; drop yaxpeax's shift.
        let gpr = |o: &str| {
            o == "wzr" || o == "xzr" || o == "sp" || o == "wsp" || {
                let mut c = o.chars();
                matches!(c.next(), Some('w' | 'x')) && c.all(|c| c.is_ascii_digit()) && o.len() > 1
            }
        };
        if let Some(rm) = ops.iter().rposition(|o| gpr(o)) {
            ops.truncate(rm + 1);
            ops.extend(ext);
        }
    }
    // Load/store (register offset) with an extend and S=0: no amount.
    if word & 0x3b20_0c00 == 0x3820_0800
        && word >> 12 & 1 == 0
        && let Some(o) = ops.last_mut()
    {
        for e in ["xtw #0]", "xtx #0]"] {
            if o.ends_with(e) {
                let n = o.len();
                o.replace_range(n - 4..n - 1, "");
            }
        }
    }
    // Vector DUP (element) is "dup", not "mov"; [su]shll #0 is [su]xtl.
    if mn == "mov"
        && ops.len() == 2
        && !ops[0].contains('[')
        && ops[0].contains('.')
        && ops[1].contains('[')
    {
        mn = "dup".into();
    }
    if matches!(mn.as_str(), "sshll" | "sshll2" | "ushll" | "ushll2")
        && ops.len() == 3
        && parse_imm(&ops[2]) == Some(0)
    {
        mn = mn.replacen("shll", "xtl", 1);
        ops.pop();
    }
    // GNU uses the first name of each condition ("cs", not "hs").
    if let Some(c) = mn.strip_prefix("b.")
        && let Some(names) = cond_names(c)
    {
        mn = format!("b.{}", names[0]);
    }
    let mn = mn.as_str();
    if let Some(last) = ops.last_mut()
        && let Some(names) = cond_names(last)
    {
        *last = names[0].to_string();
    }
    let mut comment = String::new();
    // Decimal: memory operands, shift amounts, bit numbers and widths.
    let vector = ops.iter().any(|o| o.starts_with('v') && o.contains('.'));
    let decimal_imm = matches!(
        mn,
        "lsl"
            | "lsr"
            | "asr"
            | "ror"
            | "sbfiz"
            | "ubfiz"
            | "sbfx"
            | "ubfx"
            | "bfi"
            | "bfxil"
            | "bfc"
            | "sbfm"
            | "ubfm"
            | "bfm"
            | "extr"
            | "tbz"
            | "tbnz"
            | "scvtf"
            | "ucvtf"
            | "fcvtzs"
            | "fcvtzu"
            | "udf"
            | "ushr"
            | "sshr"
            | "shl"
            | "sri"
            | "sli"
            | "ssra"
            | "usra"
            | "srshr"
            | "urshr"
            | "srsra"
            | "ursra"
            | "sqshl"
            | "uqshl"
            | "sqshlu"
    ) || (vector && !matches!(mn, "movi" | "mvni" | "orr" | "bic" | "fmov"));
    for o in ops.iter_mut() {
        let shifted = o
            .split_once(" #")
            .is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase()));
        let float = o.starts_with('#') && o.contains('.');
        if float && mn == "fmov" {
            // GNU prints FP immediates with printf("%.18e").
            if let Ok(v) = o[1..].parse::<f64>() {
                *o = format!("#{}", c_exp(v));
            }
            continue;
        }
        if o.starts_with('[') || shifted || (decimal_imm && o.starts_with('#') && !float) {
            *o = decimal_imms(o);
        }
    }
    let nops = ops.len();
    // Post-index writeback "[xn], #imm".
    if nops >= 2 && ops[nops - 2].ends_with(']') && ops[nops - 1].starts_with('#') {
        ops[nops - 1] = decimal_imms(&ops[nops - 1]);
    }
    // mov Rd, #imm: GNU pads the hex value and shows it in decimal.
    if mn == "mov"
        && nops == 2
        && let Some(v) = parse_imm(&ops[1])
    {
        let w = ops[0].starts_with('w');
        ops[1] = format!("#0x{:<20x}", if w { v as u32 as u64 } else { v as u64 });
        comment = if w {
            format!("#{}", v as u32 as i32)
        } else {
            format!("#{v}")
        };
    }
    // Conditions as the last operand: "// ne = any".
    if let Some(last) = ops.last()
        && let Some(names) = cond_names(last).filter(|n| n.len() > 1)
    {
        let is_cond_op = matches!(
            mn,
            "csel"
                | "csinc"
                | "csinv"
                | "csneg"
                | "cset"
                | "csetm"
                | "cinc"
                | "cinv"
                | "cneg"
                | "ccmp"
                | "ccmn"
                | "fcsel"
                | "fccmp"
                | "fccmpe"
        );
        if is_cond_op {
            comment = format!("{} = {}", names[0], names[1..].join(", "));
        }
    }
    let mut s = mn.to_string();
    if !ops.is_empty() {
        s.push('\t');
        s.push_str(&ops.join(", "));
    }
    if let Some(c) = mn.strip_prefix("b.") {
        if let Some(names) = cond_names(c).filter(|n| n.len() > 1) {
            s.push_str("  // ");
            s.push_str(
                &names[1..]
                    .iter()
                    .map(|n| format!("b.{n}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
    } else if !comment.is_empty() {
        s.push_str("\t// ");
        s.push_str(&comment);
    }
    s
}

/// `name@plt` symbols for AArch64 PLTs: each 16-byte entry after the
/// 32-byte PLT0 starts with `adrp x16, page; ldr x17, [x16, #off]`.
pub fn plt_symbols(obj: &Obj, got: &HashMap<u64, String>) -> Vec<DSym> {
    let mut out = Vec::new();
    let Some(sec) = obj.sections.iter().find(|s| s.name == ".plt") else {
        return plt_symbols_by_pattern(obj, got);
    };
    let data = &sec.data[..];
    let mut off = 32usize;
    while off + 8 <= data.len() {
        let w0 = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let w1 = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
        let pc = sec.vma + off as u64;
        // ADRP: 1 immlo(2) 10000 immhi(19) Rd(5)
        if w0 & 0x9f00_0000 == 0x9000_0000 {
            let immlo = ((w0 >> 29) & 3) as i64;
            let immhi = ((w0 >> 5) & 0x7ffff) as i64;
            let mut imm = (immhi << 2) | immlo;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21;
            }
            let page = ((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64;
            // LDR Xt, [Xn, #imm12*8]
            if w1 & 0xffc0_0000 == 0xf940_0000 {
                let imm12 = ((w1 >> 10) & 0xfff) as u64;
                let slot = page + imm12 * 8;
                if let Some(name) = got.get(&slot) {
                    out.push(plt_sym(pc, name, sec.index));
                }
            }
        }
        off += 16;
    }
    out
}

/// The PLT's entries where no section says where the PLT is (a program a
/// stub unpacked, its section headers made up): `adrp x16, page; ldr x17,
/// [x16, #off]; add x16, x16, #off; br x17` anywhere in the code, the slot
/// one the dynamic relocations name.
fn plt_symbols_by_pattern(obj: &Obj, got: &HashMap<u64, String>) -> Vec<DSym> {
    let mut out = Vec::new();
    if got.is_empty() || crate::switches::on("KIRE_PLT_PATTERN_OFF") {
        return out;
    }
    for sec in obj.sections.iter().filter(|s| s.code && s.contents) {
        let data = &sec.data[..];
        let word = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let (w0, w1, w3) = (word(off), word(off + 4), word(off + 12));
            if w0 & 0x9f00_001f == 0x9000_0010 && w1 & 0xffc0_03ff == 0xf940_0211 && w3 == 0xd61f_0220 {
                let pc = sec.vma + off as u64;
                let immlo = ((w0 >> 29) & 3) as i64;
                let immhi = ((w0 >> 5) & 0x7ffff) as i64;
                let mut imm = (immhi << 2) | immlo;
                if imm & (1 << 20) != 0 {
                    imm -= 1 << 21;
                }
                let page = ((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64;
                let slot = page + ((w1 >> 10) & 0xfff) as u64 * 8;
                if let Some(name) = got.get(&slot) {
                    out.push(plt_sym(pc, name, sec.index));
                    off += 16;
                    continue;
                }
            }
            off += 4;
        }
    }
    out
}
