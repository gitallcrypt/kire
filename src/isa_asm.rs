//! Generic assembler driven directly by Kire's declarative `isa/*.isa`
//! descriptions (the same files `isa/gen.rs` compiles into disassemblers and
//! lifters).
//!
//! Adding assembler support for a new 32-bit ISA (MIPS, AArch64, RISC-V,
//! PowerPC, etc.) only requires an `isa/<arch>.isa` file and calling
//! `IsaAssembler::parse(include_str!(...))`.

use std::collections::HashMap;

use crate::asm::{is_ignored_directive, parse_int, split_statements, try_assemble_directive};

#[derive(Debug, Clone)]
enum FieldFmt {
    Names(String),
    Dec,
    Sdec,
    Hex,
    Pre(String),
    Branch,
    BranchByte,
    BranchPage,
    Jump,
    SdecScale(i64),
    UdecScale(u64),
    LogImm32,
    LogImm64,
    InvCond(String),
    Lsl16,
    Lsl12,
    SysReg,
}

#[derive(Debug, Clone)]
struct IsaFieldPiece {
    name: String,
    /// Bit offset in the 32-bit instruction word (LSB of this slice).
    word_lo: u32,
    /// Bit offset in the logical field value (LSB of this slice).
    val_lo: u32,
    /// Width of this slice in bits.
    width: u32,
}

#[derive(Debug, Clone)]
enum IsaSeg {
    Lit(String),
    Field(String),
    /// Reversible expression like `{sz+1:x}`, `{sz+1-pos:x}`, or `{64-immr}`:
    /// printed value is `sign * field + add_const - sub_field`.
    Expr {
        field: String,
        sign: i64,
        add_const: i64,
        sub_field: Option<String>,
    },
    /// Helper call like `{cp0(cpr)}` or `{hwr(cpr)}`.
    Call {
        first_field: String,
    },
}

#[derive(Debug, Clone)]
struct IsaInsn {
    mnem: Vec<IsaSeg>,
    ops: Vec<IsaSeg>,
    base_word: u32,
    pieces: Vec<IsaFieldPiece>,
    /// Total logical bit width of each field name (sum / max hi+1 of its pieces).
    field_widths: HashMap<String, u32>,
}

/// A compiled table built from a `.isa` description that can assemble text
/// into 32-bit instruction words (little-endian or big-endian).
pub struct IsaAssembler {
    /// Byte offset added to `ip` when computing PC-relative branch targets.
    /// Defaults to `4` (MIPS); AArch64 sets `pc_bias 0`.
    pc_bias: i64,
    /// If true, `#` is used for immediate prefixes (ARM/AArch64), not comments.
    hash_is_comment: bool,
    names: HashMap<String, HashMap<String, u32>>,
    formats: HashMap<String, FieldFmt>,
    insns: Vec<IsaInsn>,
}

impl IsaAssembler {
    /// Parse a `.isa` description file (in the format documented in `isa/gen.rs`,
    /// plus optional `pc_bias`, `hash_imm`, bitfield slices `f[hi:lo]`, and
    /// A64/RISC-V field formats).
    pub fn parse(src: &str) -> Result<Self, String> {
        let mut pc_bias = 4i64;
        let mut hash_is_comment = true;
        let mut names: HashMap<String, HashMap<String, u32>> = HashMap::new();
        let mut formats: HashMap<String, FieldFmt> = HashMap::new();
        let mut insns: Vec<IsaInsn> = Vec::new();

        for (idx, raw) in src.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_isa_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("levels ") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("pc_bias ") {
                pc_bias = rest
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| format!("isa line {line_no}: bad pc_bias"))?;
                continue;
            }
            if line == "hash_imm" {
                hash_is_comment = false;
                continue;
            }
            if let Some(rest) = line.strip_prefix("names ") {
                let mut parts = rest.split_whitespace();
                let table_name = parts
                    .next()
                    .ok_or_else(|| format!("isa line {line_no}: missing table name"))?
                    .to_string();
                let mut map = HashMap::new();
                let mut num = 0u32;
                for word in parts {
                    for expanded in expand_braces(word, line_no)? {
                        if expanded != "-" {
                            let lower = expanded.to_ascii_lowercase();
                            // Allow `name=alias1=alias2` for multiple aliases at one encoding
                            for alias in lower.split('/') {
                                if alias.is_empty() || alias == "-" {
                                    continue;
                                }
                                map.insert(alias.to_string(), num);
                                if let Some(stripped) = alias.strip_prefix('$') {
                                    map.insert(stripped.to_string(), num);
                                } else if table_name == "gpr" {
                                    map.insert(format!("${alias}"), num);
                                }
                                if table_name == "gpr" && alias == "s8" {
                                    map.entry("fp".into()).or_insert(num);
                                    map.entry("$fp".into()).or_insert(num);
                                }
                            }
                            if table_name == "gpr" {
                                map.entry(format!("${num}")).or_insert(num);
                            }
                        }
                        num += 1;
                    }
                }
                names.insert(table_name, map);
                continue;
            }
            if let Some(rest) = line.strip_prefix("field ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() != 2 {
                    return Err(format!("isa line {line_no}: expected `field NAME FORMAT`"));
                }
                let fmt = if let Some(tbl) = parts[1].strip_prefix("names:") {
                    FieldFmt::Names(tbl.to_string())
                } else if let Some(pre) = parts[1].strip_prefix("pre:") {
                    FieldFmt::Pre(pre.to_string())
                } else if let Some(k) = parts[1].strip_prefix("sdec_scale:") {
                    FieldFmt::SdecScale(
                        k.parse()
                            .map_err(|_| format!("isa line {line_no}: bad scale `{k}`"))?,
                    )
                } else if let Some(k) = parts[1].strip_prefix("udec_scale:") {
                    FieldFmt::UdecScale(
                        k.parse()
                            .map_err(|_| format!("isa line {line_no}: bad scale `{k}`"))?,
                    )
                } else if let Some(tbl) = parts[1].strip_prefix("inv_cond:") {
                    FieldFmt::InvCond(tbl.to_string())
                } else {
                    match parts[1] {
                        "dec" => FieldFmt::Dec,
                        "sdec" => FieldFmt::Sdec,
                        "hex" => FieldFmt::Hex,
                        "branch" => FieldFmt::Branch,
                        "branch_byte" => FieldFmt::BranchByte,
                        "branch_page" => FieldFmt::BranchPage,
                        "jump" => FieldFmt::Jump,
                        "logimm32" => FieldFmt::LogImm32,
                        "logimm64" => FieldFmt::LogImm64,
                        "lsl16" => FieldFmt::Lsl16,
                        "lsl12" => FieldFmt::Lsl12,
                        "sysreg" => FieldFmt::SysReg,
                        other => {
                            return Err(format!("isa line {line_no}: unknown field format `{other}`"));
                        }
                    }
                };
                formats.insert(parts[0].to_string(), fmt);
                continue;
            }
            if let Some((lhs, rhs)) = line.split_once('|') {
                let insn = parse_insn_line(lhs.trim(), rhs.trim(), line_no)?;
                insns.push(insn);
            }
        }

        Ok(Self {
            pc_bias,
            hash_is_comment,
            names,
            formats,
            insns,
        })
    }

    /// Assemble `code` at `base_address` using this ISA description.
    pub fn assemble(&self, code: &str, base_address: u64, little_endian: bool) -> Result<Vec<u8>, String> {
        let stmts = split_statements(code, self.hash_is_comment);
        let mut labels: HashMap<String, u64> = HashMap::new();
        let mut final_bytes = Vec::new();

        for pass in 0..3 {
            let mut out = Vec::new();
            let mut new_labels = HashMap::new();
            for st in &stmts {
                if let Some(lbl) = st.text.strip_suffix(':') {
                    new_labels.insert(lbl.to_string(), base_address + out.len() as u64);
                    continue;
                }
                if is_ignored_directive(&st.text) {
                    continue;
                }
                if let Some(dir_bytes) = try_assemble_directive(&st.text, out.len())
                    .map_err(|e| format!("line {}: {e}", st.line))?
                {
                    out.extend_from_slice(&dir_bytes);
                    continue;
                }
                let ip = base_address + out.len() as u64;
                let word = self
                    .encode_stmt(&st.text, ip, &labels, pass == 0)
                    .map_err(|e| format!("line {} (`{}`): {e}", st.line, st.text))?;
                if little_endian {
                    out.extend_from_slice(&word.to_le_bytes());
                } else {
                    out.extend_from_slice(&word.to_be_bytes());
                }
            }
            let converged = pass > 0 && new_labels == labels;
            labels = new_labels;
            final_bytes = out;
            if converged {
                break;
            }
        }
        Ok(final_bytes)
    }

    fn encode_stmt(
        &self,
        stmt: &str,
        ip: u64,
        labels: &HashMap<String, u64>,
        first_pass: bool,
    ) -> Result<u32, String> {
        let (mnem, ops_str) = match stmt.split_once(|c: char| c.is_ascii_whitespace()) {
            Some((m, r)) => (m.trim(), r.trim()),
            None => (stmt.trim(), ""),
        };

        let mut matched_mnem = false;
        for insn in &self.insns {
            let mut bound: HashMap<String, u32> = HashMap::new();
            if !self.match_segs(&insn.mnem, mnem, insn, ip, labels, first_pass, &mut bound, false) {
                continue;
            }
            matched_mnem = true;
            if !self.match_segs(&insn.ops, ops_str, insn, ip, labels, first_pass, &mut bound, true) {
                continue;
            }
            let mut word = insn.base_word;
            for p in &insn.pieces {
                let val = bound.get(&p.name).copied().unwrap_or(0);
                let mask = if p.width == 32 {
                    u32::MAX
                } else {
                    (1u32 << p.width) - 1
                };
                let slice = (val >> p.val_lo) & mask;
                word |= slice << p.word_lo;
            }
            return Ok(word);
        }

        if matched_mnem {
            Err(format!("invalid operands for `{mnem}`: `{ops_str}`"))
        } else {
            Err(format!("unknown instruction `{mnem}`"))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_segs(
        &self,
        segs: &[IsaSeg],
        input: &str,
        insn: &IsaInsn,
        ip: u64,
        labels: &HashMap<String, u64>,
        first_pass: bool,
        bound: &mut HashMap<String, u32>,
        allow_ws: bool,
    ) -> bool {
        let mut pos = input.trim();
        if segs.is_empty() {
            return pos.is_empty();
        }
        for (i, seg) in segs.iter().enumerate() {
            if allow_ws && !matches!(seg, IsaSeg::Lit(l) if l == " ") {
                pos = pos.trim_start();
            }
            match seg {
                IsaSeg::Lit(lit) => {
                    if let Some(rest) = strip_lit_ci(pos, lit, allow_ws) {
                        pos = rest;
                    } else {
                        return false;
                    }
                }
                IsaSeg::Field(name) => {
                    let next_lit = segs.get(i + 1).and_then(|s| match s {
                        IsaSeg::Lit(l) => Some(l.as_str()),
                        _ => None,
                    });
                    let (tok, rest) = split_until_next_lit(pos, next_lit, allow_ws);
                    let Some(&width) = insn.field_widths.get(name) else {
                        return false;
                    };
                    // Allow omitted `0` offset in `imm(base)` -> `(base)` (MIPS)
                    let tok_to_parse = if tok.is_empty() && next_lit == Some("(") {
                        "0"
                    } else {
                        tok
                    };
                    let Some(val) = self.parse_field_value(
                        name,
                        width,
                        tok_to_parse,
                        ip,
                        labels,
                        first_pass,
                    ) else {
                        return false;
                    };
                    if let Some(&prev) = bound.get(name)
                        && prev != val
                    {
                        return false;
                    }
                    bound.insert(name.clone(), val);
                    pos = rest;
                }
                IsaSeg::Expr {
                    field,
                    sign,
                    add_const,
                    sub_field,
                } => {
                    let next_lit = segs.get(i + 1).and_then(|s| match s {
                        IsaSeg::Lit(l) => Some(l.as_str()),
                        _ => None,
                    });
                    let (tok, rest) = split_until_next_lit(pos, next_lit, allow_ws);
                    let clean = tok.trim().trim_start_matches('#');
                    let Ok(parsed) = parse_int(clean) else {
                        return false;
                    };
                    let Some(&width) = insn.field_widths.get(field) else {
                        return false;
                    };
                    let sub_val = match sub_field {
                        Some(sf) => match bound.get(sf) {
                            Some(&v) => v as i64,
                            None => return false,
                        },
                        None => 0,
                    };
                    let raw_val = if *sign >= 0 {
                        (parsed as i64) - *add_const + sub_val
                    } else {
                        *add_const - sub_val - (parsed as i64)
                    };
                    let max = (1i64 << width) - 1;
                    if raw_val < 0 || raw_val > max {
                        return false;
                    }
                    bound.insert(field.clone(), raw_val as u32);
                    pos = rest;
                }
                IsaSeg::Call { first_field } => {
                    let next_lit = segs.get(i + 1).and_then(|s| match s {
                        IsaSeg::Lit(l) => Some(l.as_str()),
                        _ => None,
                    });
                    let (tok, rest) = split_until_next_lit(pos, next_lit, allow_ws);
                    let Some(&width) = insn.field_widths.get(first_field) else {
                        return false;
                    };
                    let clean = tok.trim().trim_start_matches('$').trim_start_matches('#');
                    let Ok(v) = parse_int(clean) else {
                        return false;
                    };
                    let max = (1i128 << width) - 1;
                    if v < 0 || v > max {
                        return false;
                    }
                    bound.insert(first_field.clone(), v as u32);
                    pos = rest;
                }
            }
        }
        pos.trim().is_empty()
    }

    fn parse_field_value(
        &self,
        name: &str,
        width: u32,
        tok: &str,
        ip: u64,
        labels: &HashMap<String, u64>,
        first_pass: bool,
    ) -> Option<u32> {
        let fmt = self.formats.get(name)?;
        let tok = tok.trim();
        if tok.is_empty() {
            return None;
        }
        fn strip_hash(s: &str) -> &str {
            let t = s.trim();
            t.strip_prefix('#').unwrap_or(t)
        }
        match fmt {
            FieldFmt::Names(tbl) => {
                let map = self.names.get(tbl)?;
                map.get(&tok.to_ascii_lowercase()).copied()
            }
            FieldFmt::InvCond(tbl) => {
                let map = self.names.get(tbl)?;
                let c = map.get(&tok.to_ascii_lowercase()).copied()?;
                // AArch64 `al`/`nv` (14/15) cannot be inverted for cset/cinc
                if c >= 14 {
                    return None;
                }
                Some(c ^ 1)
            }
            FieldFmt::Dec | FieldFmt::Hex => {
                let v = parse_int(strip_hash(tok)).ok()?;
                let max = (1i128 << width) - 1;
                if v < 0 || v > max {
                    return None;
                }
                Some(v as u32)
            }
            FieldFmt::Sdec => {
                let v = parse_int(strip_hash(tok)).ok()?;
                let min = -(1i128 << (width - 1));
                let max = (1i128 << (width - 1)) - 1;
                if v < min || v > max {
                    return None;
                }
                Some((v as u32) & ((1u32 << width) - 1))
            }
            FieldFmt::SdecScale(scale) => {
                let v = parse_int(strip_hash(tok)).ok()? as i64;
                if *scale == 0 || v % *scale != 0 {
                    return None;
                }
                let q = v / *scale;
                let min = -(1i64 << (width - 1));
                let max = (1i64 << (width - 1)) - 1;
                if q < min || q > max {
                    return None;
                }
                Some((q as u32) & ((1u32 << width) - 1))
            }
            FieldFmt::UdecScale(scale) => {
                let v = parse_int(strip_hash(tok)).ok()?;
                if v < 0 || *scale == 0 || !(v as u64).is_multiple_of(*scale) {
                    return None;
                }
                let q = (v as u64) / *scale;
                let max = (1u64 << width) - 1;
                if q > max {
                    return None;
                }
                Some(q as u32)
            }
            FieldFmt::LogImm32 => {
                let v = parse_int(strip_hash(tok)).ok()?;
                encode_a64_bitmask(v as u32 as u64, 32)
            }
            FieldFmt::LogImm64 => {
                let v = parse_int(strip_hash(tok)).ok()?;
                encode_a64_bitmask(v as u64, 64)
            }
            FieldFmt::Lsl16 => {
                let lower = tok.to_ascii_lowercase();
                let rest = lower.strip_prefix("lsl")?.trim();
                let v = parse_int(strip_hash(rest)).ok()?;
                match v {
                    0 => Some(0),
                    16 => Some(1),
                    32 => Some(2),
                    48 => Some(3),
                    _ => None,
                }
            }
            FieldFmt::Lsl12 => {
                let lower = tok.to_ascii_lowercase();
                let rest = lower.strip_prefix("lsl")?.trim();
                let v = parse_int(strip_hash(rest)).ok()?;
                match v {
                    0 => Some(0),
                    12 => Some(1),
                    _ => None,
                }
            }
            FieldFmt::SysReg => parse_a64_sysreg(tok),
            FieldFmt::Pre(pre) => {
                let lower = tok.to_ascii_lowercase();
                let pre_l = pre.to_ascii_lowercase();
                let rest = lower
                    .strip_prefix(&pre_l)
                    .or_else(|| if pre_l == "$" { Some(lower.as_str()) } else { None })?;
                let v = parse_int(rest).ok()?;
                let max = (1i128 << width) - 1;
                if v < 0 || v > max {
                    return None;
                }
                Some(v as u32)
            }
            FieldFmt::Branch => {
                let target = if let Some(&addr) = labels.get(tok) {
                    addr
                } else if first_pass && is_label_like(tok) {
                    ip.wrapping_add(self.pc_bias as u64)
                } else if let Ok(v) = parse_int(strip_hash(tok)) {
                    v as u64
                } else {
                    return None;
                };
                let delta = (target as i64) - (ip as i64 + self.pc_bias);
                if delta & 3 != 0 {
                    return None;
                }
                let off = delta >> 2;
                let min = -(1i64 << (width - 1));
                let max = (1i64 << (width - 1)) - 1;
                if off < min || off > max {
                    return None;
                }
                Some((off as u32) & ((1u32 << width) - 1))
            }
            FieldFmt::BranchByte => {
                let target = if let Some(&addr) = labels.get(tok) {
                    addr
                } else if first_pass && is_label_like(tok) {
                    ip
                } else if let Ok(v) = parse_int(strip_hash(tok)) {
                    v as u64
                } else {
                    return None;
                };
                let delta = (target as i64) - (ip as i64);
                let min = -(1i64 << (width - 1));
                let max = (1i64 << (width - 1)) - 1;
                if delta < min || delta > max {
                    return None;
                }
                Some((delta as u32) & ((1u32 << width) - 1))
            }
            FieldFmt::BranchPage => {
                let target = if let Some(&addr) = labels.get(tok) {
                    addr
                } else if first_pass && is_label_like(tok) {
                    ip
                } else if let Ok(v) = parse_int(strip_hash(tok)) {
                    v as u64
                } else {
                    return None;
                };
                let delta = ((target & !0xfff) as i64) - ((ip & !0xfff) as i64);
                let pages = delta >> 12;
                let min = -(1i64 << (width - 1));
                let max = (1i64 << (width - 1)) - 1;
                if pages < min || pages > max {
                    return None;
                }
                Some((pages as u32) & ((1u32 << width) - 1))
            }
            FieldFmt::Jump => {
                let target = if let Some(&addr) = labels.get(tok) {
                    addr
                } else if first_pass && is_label_like(tok) {
                    ip
                } else if let Ok(v) = parse_int(strip_hash(tok)) {
                    v as u64
                } else {
                    return None;
                };
                Some(((target >> 2) as u32) & ((1u32 << width) - 1))
            }
        }
    }
}

/// Encode a 32-bit or 64-bit AArch64 logical bitmask immediate into the 13-bit
/// `(N:1 << 12) | (immr:6 << 6) | imms:6` representation.
fn encode_a64_bitmask(val: u64, reg_size: u32) -> Option<u32> {
    let mask_all = if reg_size == 64 { u64::MAX } else { u32::MAX as u64 };
    let v = val & mask_all;
    if v == 0 || v == mask_all {
        return None;
    }
    // Find smallest repeating element size `size` in {2, 4, 8, 16, 32, 64}
    let mut size = reg_size;
    while size > 2 {
        let half = size / 2;
        let half_mask = (1u64 << half) - 1;
        if (v & half_mask) == ((v >> half) & half_mask) {
            size = half;
        } else {
            break;
        }
    }
    let elem_mask = if size == 64 { u64::MAX } else { (1u64 << size) - 1 };
    let elem = v & elem_mask;
    // Rotate `elem` until bit 0 is 1 and MSB is 0 (contiguous run of 1s at LSB)
    let mut r = 0u32;
    let mut rot = elem;
    while r < size {
        let ones = rot.count_ones();
        if ones > 0 && ones < size && rot == ((1u64 << ones) - 1) {
            let n = if size == 64 { 1u32 } else { 0u32 };
            let immr = (size - r) % size;
            let imms = (!(size * 2 - 1) & 0x3f) | (ones - 1);
            return Some((n << 12) | ((immr & 0x3f) << 6) | (imms & 0x3f));
        }
        // Rotate right by 1 within `size` bits
        rot = ((rot >> 1) | ((rot & 1) << (size - 1))) & elem_mask;
        r += 1;
    }
    None
}

/// Parse common AArch64 system register names (or generic `s<op0>_<op1>_c<crn>_c<crm>_<op2>`)
/// into the 15-bit `(op0-2:1? no, raw op0:2 op1:3 CRn:4 CRm:4 op2:3)` 16-bit encoding
/// used by `mrs`/`msr` (bits `[19:5]`, where bit 19 is `op0[0]` since `op0` is 2 or 3).
fn parse_a64_sysreg(tok: &str) -> Option<u32> {
    let pack = |op0: u32, op1: u32, crn: u32, crm: u32, op2: u32| -> u32 {
        (((op0 - 2) & 1) << 14) | ((op1 & 7) << 11) | ((crn & 15) << 7) | ((crm & 15) << 3) | (op2 & 7)
    };
    match tok.trim().to_ascii_lowercase().as_str() {
        "nzcv" => Some(pack(3, 3, 4, 2, 0)),
        "daif" => Some(pack(3, 3, 4, 2, 1)),
        "fpcr" => Some(pack(3, 3, 4, 4, 0)),
        "fpsr" => Some(pack(3, 3, 4, 4, 1)),
        "tpidr_el0" => Some(pack(3, 3, 13, 0, 2)),
        "tpidrro_el0" => Some(pack(3, 3, 13, 0, 3)),
        "cntfrq_el0" => Some(pack(3, 3, 14, 0, 0)),
        "cntpct_el0" => Some(pack(3, 3, 14, 0, 1)),
        "cntvct_el0" => Some(pack(3, 3, 14, 0, 2)),
        "currentel" => Some(pack(3, 0, 4, 2, 2)),
        "sp_el0" => Some(pack(3, 0, 4, 1, 0)),
        "elr_el1" => Some(pack(3, 0, 4, 0, 1)),
        "spsr_el1" => Some(pack(3, 0, 4, 0, 0)),
        "sctlr_el1" => Some(pack(3, 0, 1, 0, 0)),
        "ttbr0_el1" => Some(pack(3, 0, 2, 0, 0)),
        "ttbr1_el1" => Some(pack(3, 0, 2, 0, 1)),
        "vbar_el1" => Some(pack(3, 0, 12, 0, 0)),
        "esr_el1" => Some(pack(3, 0, 5, 2, 0)),
        "far_el1" => Some(pack(3, 0, 6, 0, 0)),
        "tpidr_el1" => Some(pack(3, 0, 13, 0, 4)),
        other => {
            // Generic `s<op0>_<op1>_c<crn>_c<crm>_<op2>`
            let parts: Vec<&str> = other.split('_').collect();
            if parts.len() == 5
                && let Some(op0_s) = parts[0].strip_prefix('s')
                && let Some(crn_s) = parts[2].strip_prefix('c')
                && let Some(crm_s) = parts[3].strip_prefix('c')
            {
                let op0: u32 = op0_s.parse().ok()?;
                let op1: u32 = parts[1].parse().ok()?;
                let crn: u32 = crn_s.parse().ok()?;
                let crm: u32 = crm_s.parse().ok()?;
                let op2: u32 = parts[4].parse().ok()?;
                if matches!(op0, 2 | 3) && op1 < 8 && crn < 16 && crm < 16 && op2 < 8 {
                    return Some(pack(op0, op1, crn, crm, op2));
                }
            }
            None
        }
    }
}

fn strip_isa_comment(raw: &str) -> &str {
    // Strip `#` comments outside double quotes (so `"#"` literals stay intact)
    let mut in_quote = false;
    for (i, c) in raw.char_indices() {
        if c == '"' {
            in_quote = !in_quote;
        } else if !in_quote && c == '#' {
            return &raw[..i];
        }
    }
    raw
}

fn is_label_like(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '.')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}

fn strip_lit_ci<'a>(input: &'a str, lit: &str, allow_ws: bool) -> Option<&'a str> {
    if lit == " " {
        let rest = input.trim_start();
        return if rest.len() < input.len() {
            Some(rest)
        } else {
            None
        };
    }
    let s = if allow_ws { input.trim_start() } else { input };
    if s.len() >= lit.len() && s[..lit.len()].eq_ignore_ascii_case(lit) {
        return Some(&s[lit.len()..]);
    }
    // When allow_ws is true, allow optional spaces between punctuation characters
    // in multi-char literals like `,[` (matching `, [`) or `],` (matching `], `).
    if allow_ws && lit.len() > 1 {
        let mut cur = s;
        let mut matched = true;
        for lc in lit.chars() {
            cur = cur.trim_start();
            let Some(ic) = cur.chars().next() else {
                matched = false;
                break;
            };
            if !ic.eq_ignore_ascii_case(&lc) {
                matched = false;
                break;
            }
            cur = &cur[ic.len_utf8()..];
        }
        if matched {
            return Some(cur);
        }
    }
    // Special case for `"zero,"` in MIPS `div "zero,"rs,rt` so `$zero,` also works
    if allow_ws && lit.eq_ignore_ascii_case("zero,") {
        let s2 = s.strip_prefix('$').unwrap_or(s);
        if let Some(after_z) = s2.strip_prefix("zero").or_else(|| s2.strip_prefix("ZERO")) {
            let after_z = after_z.trim_start();
            if let Some(after_c) = after_z.strip_prefix(',') {
                return Some(after_c);
            }
        }
    }
    None
}

fn split_until_next_lit<'a>(input: &'a str, next_lit: Option<&str>, allow_ws: bool) -> (&'a str, &'a str) {
    let s = if allow_ws { input.trim_start() } else { input };
    let Some(lit) = next_lit else {
        return (s.trim(), "");
    };
    if let Some(first_ch) = lit.chars().next()
        && let Some(idx) = s.find(first_ch)
    {
        return (s[..idx].trim(), &s[idx..]);
    }
    (s.trim(), "")
}

fn expand_braces(word: &str, line: usize) -> Result<Vec<String>, String> {
    let (Some(a), Some(b)) = (word.find('{'), word.find('}')) else {
        return Ok(vec![word.to_string()]);
    };
    let inner = &word[a + 1..b];
    let (lo, hi) = inner
        .split_once("..")
        .ok_or_else(|| format!("isa line {line}: invalid range `{word}`"))?;
    let lo: u32 = lo
        .parse()
        .map_err(|_| format!("isa line {line}: invalid range `{word}`"))?;
    let hi: u32 = hi
        .parse()
        .map_err(|_| format!("isa line {line}: invalid range `{word}`"))?;
    Ok((lo..=hi)
        .map(|n| format!("{}{n}{}", &word[..a], &word[b + 1..]))
        .collect())
}

fn parse_insn_line(lhs: &str, rhs: &str, line: usize) -> Result<IsaInsn, String> {
    // Strip `=> semantics` and `? condition`
    let rhs = rhs.split("=>").next().unwrap_or(rhs).trim();
    let rhs = rhs.split('?').next().unwrap_or(rhs).trim();

    let mut base_word = 0u32;
    let mut bit_pos = 32i32;
    let mut pieces = Vec::new();
    let mut field_widths: HashMap<String, u32> = HashMap::new();

    for tok in rhs.split_whitespace() {
        if tok.starts_with('@') {
            continue;
        }
        if let Some(brack) = tok.find('[')
            && tok.ends_with(']')
        {
            // Bitfield slice syntax: `name[hi:lo]` or `name[bit]`
            let fname = &tok[..brack];
            let range = &tok[brack + 1..tok.len() - 1];
            let (hi, lo): (u32, u32) = if let Some((h, l)) = range.split_once(':') {
                (
                    h.parse().map_err(|_| format!("isa line {line}: bad slice `{tok}`"))?,
                    l.parse().map_err(|_| format!("isa line {line}: bad slice `{tok}`"))?,
                )
            } else {
                let b = range
                    .parse()
                    .map_err(|_| format!("isa line {line}: bad slice `{tok}`"))?;
                (b, b)
            };
            if hi < lo {
                return Err(format!("isa line {line}: inverted slice `{tok}`"));
            }
            let width = hi - lo + 1;
            bit_pos -= width as i32;
            if bit_pos < 0 {
                return Err(format!("isa line {line}: pattern exceeds 32 bits"));
            }
            let entry = field_widths.entry(fname.to_string()).or_insert(0);
            *entry = (*entry).max(hi + 1);
            pieces.push(IsaFieldPiece {
                name: fname.to_string(),
                word_lo: bit_pos as u32,
                val_lo: lo,
                width,
            });
        } else if let Some((fname, w_str)) = tok.split_once(':') {
            let width: u32 = w_str
                .parse()
                .map_err(|_| format!("isa line {line}: bad field width `{tok}`"))?;
            bit_pos -= width as i32;
            if bit_pos < 0 {
                return Err(format!("isa line {line}: pattern exceeds 32 bits"));
            }
            let entry = field_widths.entry(fname.to_string()).or_insert(0);
            *entry = (*entry).max(width);
            pieces.push(IsaFieldPiece {
                name: fname.to_string(),
                word_lo: bit_pos as u32,
                val_lo: 0,
                width,
            });
        } else {
            for ch in tok.chars() {
                bit_pos -= 1;
                if bit_pos < 0 {
                    return Err(format!("isa line {line}: pattern exceeds 32 bits"));
                }
                match ch {
                    '0' | 'x' => {}
                    '1' => base_word |= 1u32 << (bit_pos as u32),
                    _ => return Err(format!("isa line {line}: bad bit `{ch}` in `{tok}`")),
                }
            }
        }
    }
    if bit_pos != 0 {
        return Err(format!("isa line {line}: pattern has {} bits, expected 32", 32 - bit_pos));
    }

    let (mnem_str, ops_str) = split_lhs_mnem_ops(lhs);
    let mnem = parse_template(mnem_str, &field_widths, true);
    let ops = parse_template(ops_str, &field_widths, false);

    Ok(IsaInsn {
        mnem,
        ops,
        base_word,
        pieces,
        field_widths,
    })
}

fn split_lhs_mnem_ops(lhs: &str) -> (&str, &str) {
    let mut in_quote = false;
    for (i, c) in lhs.char_indices() {
        if c == '"' {
            in_quote = !in_quote;
        } else if !in_quote && c.is_ascii_whitespace() {
            return (&lhs[..i], lhs[i..].trim());
        }
    }
    (lhs, "")
}

fn parse_template(src: &str, field_widths: &HashMap<String, u32>, is_mnem: bool) -> Vec<IsaSeg> {
    let mut segs = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut lit = String::new();
    let flush = |lit: &mut String, segs: &mut Vec<IsaSeg>| {
        if !lit.is_empty() {
            segs.push(IsaSeg::Lit(std::mem::take(lit)));
        }
    };

    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '"' {
            if let Some(end) = src[i + 1..].find('"') {
                lit.push_str(&src[i + 1..i + 1 + end]);
                i += end + 2;
                continue;
            }
        } else if c == '{' {
            if let Some(end) = src[i..].find('}') {
                let inner = &src[i + 1..i + end];
                i += end + 1;
                flush(&mut lit, &mut segs);
                if field_widths.contains_key(inner) {
                    segs.push(IsaSeg::Field(inner.to_string()));
                } else if let Some(lp) = inner.find('(')
                    && inner.ends_with(')')
                {
                    let args_s = &inner[lp + 1..inner.len() - 1];
                    let first_field = args_s.split(',').next().unwrap_or("").trim().to_string();
                    segs.push(IsaSeg::Call { first_field });
                } else {
                    let expr_s = inner.strip_suffix(":x").unwrap_or(inner).trim();
                    if let Some(seg) = parse_reversible_expr(expr_s, field_widths) {
                        segs.push(seg);
                    }
                }
                continue;
            }
        } else if !is_mnem && (c.is_ascii_alphabetic() || c == '_') {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            if field_widths.contains_key(word) {
                flush(&mut lit, &mut segs);
                segs.push(IsaSeg::Field(word.to_string()));
            } else {
                lit.push_str(word);
            }
            continue;
        }
        lit.push(c);
        i += 1;
    }
    flush(&mut lit, &mut segs);
    segs
}

/// Parse simple expressions like `sz+1`, `sz+1-pos`, or `64-immr` into a reversible `IsaSeg::Expr`.
fn parse_reversible_expr(expr: &str, field_widths: &HashMap<String, u32>) -> Option<IsaSeg> {
    let mut main_field: Option<(i64, String)> = None;
    let mut sub_field: Option<String> = None;
    let mut add_const: i64 = 0;

    let mut cur = String::new();
    let mut sign: i64 = 1;
    let mut terms = Vec::new();
    for c in expr.chars() {
        if c == '+' || c == '-' {
            if !cur.trim().is_empty() {
                terms.push((sign, std::mem::take(&mut cur)));
            }
            sign = if c == '-' { -1 } else { 1 };
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        terms.push((sign, cur));
    }

    for (s, t) in terms {
        let t = t.trim();
        if field_widths.contains_key(t) {
            if main_field.is_none() {
                main_field = Some((s, t.to_string()));
            } else if s < 0 && sub_field.is_none() {
                sub_field = Some(t.to_string());
            } else {
                return None;
            }
        } else if let Ok(v) = parse_int(t) {
            add_const += s * (v as i64);
        } else {
            return None;
        }
    }

    let (field_sign, field) = main_field?;
    Some(IsaSeg::Expr {
        field,
        sign: field_sign,
        add_const,
        sub_field,
    })
}
