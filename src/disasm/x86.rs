//! x86 / x86-64 disassembly using iced-x86, formatted to look like GNU objdump
//! (AT&T syntax by default, `-M intel` for Intel syntax).

use std::collections::HashMap;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, FormatterOutput, FormatterTextKind,
    GasFormatter, Instruction, IntelFormatter, MemorySizeOptions, OpKind, Register,
};

use super::{Insn, InsnDecoder, Resolver};
use crate::model::Obj;
use crate::symbols::{DSym, plt_sym};

pub struct X86Decoder {
    bitness: u32,
    gas: GasFormatter,
    intel: IntelFormatter,
    use_intel: bool,
    /// Decoding the instruction after an FWAIT that objdump merges with it.
    after_wait: bool,
    /// LOCK prefixes iced rejected, to print before the instruction.
    locks: usize,
}

impl X86Decoder {
    pub fn new(bitness: u32, use_intel: bool) -> X86Decoder {
        let mut gas = GasFormatter::new();
        {
            let o = gas.options_mut();
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_uppercase_hex(false);
            o.set_small_hex_numbers_in_decimal(false);
            o.set_leading_zeros(false);
            o.set_branch_leading_zeros(false);
            o.set_show_branch_size(false);
            o.set_rip_relative_addresses(true);
            o.set_space_after_operand_separator(false);
            o.set_signed_memory_displacements(true);
            o.set_signed_immediate_operands(false);
            o.set_gas_show_mnemonic_size_suffix(false);
            o.set_show_useless_prefixes(true);
            o.set_always_show_scale(true);
            o.set_show_zero_displacements(true);
        }
        let mut intel = IntelFormatter::new();
        {
            let o = intel.options_mut();
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_uppercase_hex(false);
            o.set_small_hex_numbers_in_decimal(false);
            o.set_leading_zeros(false);
            o.set_branch_leading_zeros(false);
            o.set_show_branch_size(false);
            o.set_rip_relative_addresses(true);
            o.set_space_after_operand_separator(false);
            o.set_signed_memory_displacements(true);
            o.set_signed_immediate_operands(false);
            o.set_uppercase_keywords(true);
            o.set_memory_size_options(MemorySizeOptions::Always);
            o.set_show_useless_prefixes(true);
            o.set_always_show_scale(true);
            o.set_show_zero_displacements(true);
        }
        X86Decoder {
            bitness,
            gas,
            intel,
            use_intel,
            after_wait: false,
            locks: 0,
        }
    }
}

/// Collects formatter output and rewrites branch targets as `addr <sym>`.
struct Out<'r, 'a> {
    buf: String,
    no_syms: bool,
    resolve: &'r Resolver<'a>,
}

impl FormatterOutput for Out<'_, '_> {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        match kind {
            FormatterTextKind::LabelAddress | FormatterTextKind::FunctionAddress => {
                let hex = text.trim_start_matches("0x");
                match u64::from_str_radix(hex, 16) {
                    Ok(v) => self
                        .buf
                        .push_str(&format_target(v, self.no_syms, self.resolve)),
                    Err(_) => self.buf.push_str(text),
                }
            }
            _ => self.buf.push_str(text),
        }
    }
}

/// `1016 <_init+0x16>`, or `0x1016` when the file has no symbols.
fn format_target(v: u64, no_syms: bool, resolve: &Resolver) -> String {
    match resolve(v) {
        Some(s) => format!("{v:x} {s}"),
        None if no_syms => format!("0x{v:x}"),
        None => format!("{v:x}"),
    }
}

impl X86Decoder {
    fn formatter(&mut self) -> &mut dyn Formatter {
        if self.use_intel {
            &mut self.intel
        } else {
            &mut self.gas
        }
    }
}

impl InsnDecoder for X86Decoder {
    fn decode(&mut self, bytes: &[u8], addr: u64, no_syms: bool, resolve: &Resolver) -> Insn {
        let b64 = self.bitness == 64;
        // A REX prefix that isn't directly before the opcode is ignored by
        // the CPU; objdump prints it as a one-byte "instruction".
        if b64
            && bytes.len() > 1
            && is_rex(bytes[0])
            && (is_rex(bytes[1]) || is_legacy_prefix(bytes[1]))
        {
            return Insn {
                len: 1,
                text: rex_name(bytes[0]),
            };
        }
        // FWAIT before an x87 instruction is part of it for objdump:
        // 9b df e0 is `fstsw %ax` (not `fwait` + `fnstsw %ax`), 9b d9 c0 `fld`.
        let waits = bytes.iter().take_while(|&&b| b == 0x9b).count();
        if waits > 0 && bytes.len() > waits && !self.after_wait {
            let rest = &bytes[waits..];
            let at = addr + waits as u64;
            let next = Decoder::with_ip(self.bitness, rest, at, DecoderOptions::NONE).decode();
            let opcode = rest
                .iter()
                .find(|&&b| !is_legacy_prefix(b) && !(b64 && is_rex(b)));
            if !next.is_invalid() && opcode.is_some_and(|b| (0xd8..=0xdf).contains(b)) {
                self.after_wait = true;
                let mut insn = self.decode(rest, at, no_syms, resolve);
                self.after_wait = false;
                insn.len += waits;
                return insn;
            }
        }
        let mut d = Decoder::with_ip(self.bitness, bytes, addr, DecoderOptions::NONE);
        let instr = d.decode();
        if instr.is_invalid() {
            // LOCK on an instruction that can't be locked: iced rejects it,
            // objdump prints it ("lock inc %eax").
            let locks = bytes.iter().take_while(|&&b| b == 0xf0).count();
            if locks > 0 && bytes.len() > locks {
                let rest = &bytes[locks..];
                let at = addr + locks as u64;
                if !Decoder::with_ip(self.bitness, rest, at, DecoderOptions::NONE)
                    .decode()
                    .is_invalid()
                {
                    self.locks = locks;
                    let mut insn = self.decode(rest, at, no_syms, resolve);
                    self.locks = 0;
                    insn.len += locks;
                    return insn;
                }
            }
            if d.last_error() == iced_x86::DecoderError::NoMoreBytes {
                let text = prefix_name(bytes[0], self.bitness)
                    .unwrap_or_else(|| format!(".byte 0x{:x}", bytes[0]));
                return Insn { len: 1, text };
            }
            // objdump consumes the prefixes and the bad opcode byte only.
            let names: Vec<String> = bytes
                .iter()
                .map_while(|b| prefix_name(*b, self.bitness))
                .collect();
            let len = (names.len() + 1).min(bytes.len());
            let mut text = names.join(" ");
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str("(bad)");
            return Insn { len, text };
        }
        let intel = self.use_intel;
        let bitness = self.bitness;

        let mut mnem = String::new();
        self.formatter().format_mnemonic(&instr, &mut mnem);
        if intel
            && let Some(m) = mnem.strip_suffix(" far")
            && instr.op0_kind() == OpKind::Memory
        {
            mnem = m.to_string();
        }
        // Intel syntax as objdump spells it: "retf", "pusha", "popa".
        if intel {
            if mnem.ends_with("ret far") {
                mnem = mnem.replace("ret far", "retf");
            }
            if bitness == 32 && (mnem == "pushad" || mnem == "popad") {
                mnem.pop();
            }
        }
        let far_direct = matches!(instr.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32);
        if intel && far_direct {
            mnem = mnem.replace(" far", "");
        }
        // 64-bit "lret" without REX.W: no suffix.
        if !intel && bitness == 64 && mnem == "lretl" {
            mnem = "lret".into();
        }
        let mut ops = Out {
            buf: String::new(),
            no_syms,
            resolve,
        };
        self.formatter().format_all_operands(&instr, &mut ops);
        let mut ops = ops.buf;
        if intel && far_direct {
            // objdump: selector:offset.
            ops = match instr.op0_kind() {
                OpKind::FarBranch16 => format!(
                    "0x{:x}:0x{:x}",
                    instr.far_branch_selector(),
                    instr.far_branch16()
                ),
                _ => format!(
                    "0x{:x}:0x{:x}",
                    instr.far_branch_selector(),
                    instr.far_branch32()
                ),
            };
        }

        // objdump drops the operand-size suffix of stack/branch instructions.
        let suffix = if bitness == 64 { 'q' } else { 'l' };
        let (prefix, base) = match mnem.rfind(' ') {
            Some(p) => (mnem[..=p].to_string(), mnem[p + 1..].to_string()),
            None => (String::new(), mnem.clone()),
        };
        let mut base = base;
        if !intel && bitness != 16 {
            if let Some(stem) = base.strip_suffix(suffix)
                && matches!(stem, "jmp" | "call" | "push" | "pop" | "ret")
            {
                base = stem.to_string();
            }
            if let Some(stem) = base.strip_suffix('l').or_else(|| base.strip_suffix('q'))
                && matches!(stem, "ljmp" | "lcall")
                && instr.op0_kind() == OpKind::Memory
            {
                base = stem.to_string();
            }
            if base == "iretl" {
                base = "iret".into();
            }
        }
        let mut prefix = prefix;
        // Legacy prefixes the instruction doesn't use are printed by name, in
        // byte order (objdump style): redundant 0x66 as "data16", and segment
        // overrides that have no effect (CS/DS/ES/SS in 64-bit mode, or any
        // segment on an instruction without a memory operand).
        {
            let plen = instr.len().saturating_sub(1).min(bytes.len());
            let legacy: Vec<(usize, u8)> = bytes[..plen]
                .iter()
                .copied()
                .enumerate()
                .take_while(|(_, b)| is_legacy_prefix(*b))
                .collect();
            let n66 = legacy.iter().filter(|(_, b)| *b == 0x66).count();
            let op = instr.code().op_code();
            // A segment register stored to memory is 16 bits whatever the
            // operand size: 66 is unused there.
            let sreg_store =
                instr.code() == Code::Mov_rm16_Sreg && instr.op0_kind() == OpKind::Memory;
            let used66 = usize::from(
                (op.operand_size() == 16 && !sreg_store)
                    || op.mandatory_prefix() == iced_x86::MandatoryPrefix::P66,
            );
            let has_mem = (0..instr.op_count()).any(|k| {
                matches!(
                    instr.op_kind(k),
                    OpKind::Memory
                        | OpKind::MemorySegSI
                        | OpKind::MemorySegESI
                        | OpKind::MemorySegRSI
                        | OpKind::MemorySegDI
                        | OpKind::MemorySegEDI
                        | OpKind::MemorySegRDI
                )
            });
            let notrack = prefix.contains("notrack");
            let last_seg = legacy
                .iter()
                .rev()
                .find(|(_, b)| is_segment_prefix(*b))
                .map(|(k, _)| *k);
            let mut names: Vec<String> = Vec::new();
            let mut seen66 = 0;
            for (k, b) in &legacy {
                match *b {
                    0x66 => {
                        seen66 += 1;
                        if seen66 <= n66.saturating_sub(used66) {
                            names.push("data16".into());
                        }
                    }
                    0x3e if notrack => {}
                    b if is_segment_prefix(b) => {
                        let name = prefix_name(b, bitness).unwrap_or_default();
                        let effective = has_mem && (bitness != 64 || b == 0x64 || b == 0x65);
                        if Some(*k) == last_seg && effective {
                            continue;
                        }
                        // Not effective: remove it from the operand if iced showed it there.
                        if Some(*k) == last_seg {
                            let pat = if intel {
                                format!("{name}:")
                            } else {
                                format!("%{name}:")
                            };
                            ops = ops.replacen(&pat, "", 1);
                        }
                        names.push(name);
                    }
                    _ => {}
                }
            }
            // iced lists some useless segment prefixes itself; keep our own list.
            let iced_words: Vec<&str> = prefix
                .split_whitespace()
                .filter(|w| !matches!(*w, "cs" | "ds" | "es" | "ss" | "fs" | "gs" | "data16"))
                .collect();
            // A REX prefix with bits the instruction doesn't use ("rex.W", "rex.WRX").
            if bitness == 64
                && let Some(name) = unused_rex_name(&instr, bytes)
            {
                names.push(name);
            }
            // An address-size prefix on an instruction without a memory
            // operand: "addr16" / "addr32".
            let uses_addr = has_mem
                || matches!(
                    instr.code().mnemonic(),
                    iced_x86::Mnemonic::Jcxz
                        | iced_x86::Mnemonic::Jecxz
                        | iced_x86::Mnemonic::Jrcxz
                        | iced_x86::Mnemonic::Loop
                        | iced_x86::Mnemonic::Loope
                        | iced_x86::Mnemonic::Loopne
                        | iced_x86::Mnemonic::Xlatb
                )
                || (0..instr.op_count()).any(|k| {
                    matches!(
                        instr.op_kind(k),
                        OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI
                    )
                });
            if legacy.iter().any(|(_, b)| *b == 0x67) && !uses_addr {
                names.push(if bitness == 32 { "addr16" } else { "addr32" }.into());
            }
            // Repeated LOCK prefixes: objdump names each one.
            let locks = legacy.iter().filter(|(_, b)| *b == 0xf0).count();
            names.extend((1..locks).map(|_| "lock".to_string()));
            names.extend(iced_words.iter().map(|w| w.to_string()));
            prefix = names.iter().map(|n| format!("{n} ")).collect();
        }
        // Shift/rotate by one: objdump prints the implicit count as `1`.
        if format!("{:?}", instr.code()).ends_with("_1") {
            if intel {
                if let Some(stripped) = ops.strip_suffix(",0x1") {
                    ops = format!("{stripped},1");
                }
            } else if let Some(rest) = ops.strip_prefix("$0x1,") {
                ops = format!("$1,{rest}");
            }
        }
        if !intel && ops.contains(",)") {
            ops = ops.replace(",)", ")");
        }
        // A SIB byte without an index register: objdump shows %eiz/%riz.
        if let Some((scale, riz)) = sib_without_index(&instr, bytes, bitness) {
            let mul = 1u32 << scale;
            if intel {
                if let Some(open) = ops.find('[')
                    && let Some(close) = ops[open..].find(']').map(|c| c + open)
                {
                    let inner = &ops[open + 1..close];
                    let (base_reg, rest) = match inner.find(['+', '-']) {
                        Some(p) => (&inner[..p], &inner[p..]),
                        None => (inner, ""),
                    };
                    let new_inner = if base_reg.starts_with("0x") || base_reg.is_empty() {
                        format!("{riz}*{mul}+{inner}")
                    } else {
                        format!("{base_reg}+{riz}*{mul}{rest}")
                    };
                    ops.replace_range(open + 1..close, &new_inner);
                }
            } else if let Some(open) = ops.find("(%") {
                if let Some(close) = ops[open..].find(')').map(|c| c + open)
                    && !ops[open..close].contains(',')
                {
                    ops.insert_str(close, &format!(",%{riz},{mul}"));
                }
            } else {
                // No base register: "0x0" -> "0x0(,%eiz,1)".
                let parts: Vec<String> = ops
                    .split(',')
                    .map(|p| {
                        let q = p.trim_start_matches('*');
                        if q.starts_with("0x")
                            || q.starts_with('-')
                            || q.starts_with(|c: char| c.is_ascii_digit())
                        {
                            format!("{p}(,%{riz},{mul})")
                        } else {
                            p.to_string()
                        }
                    })
                    .collect();
                ops = parts.join(",");
            }
        }
        let code_name = format!("{:?}", instr.code());
        // String instructions: objdump always shows the implied segments.
        let is_string = (0..instr.op_count()).any(|i| {
            matches!(
                instr.op_kind(i),
                OpKind::MemorySegSI
                    | OpKind::MemorySegESI
                    | OpKind::MemorySegRSI
                    | OpKind::MemorySegDI
                    | OpKind::MemorySegEDI
                    | OpKind::MemorySegRDI
                    | OpKind::MemoryESDI
                    | OpKind::MemoryESEDI
                    | OpKind::MemoryESRDI
            )
        });
        if is_string {
            if intel {
                for (reg, seg) in [
                    ("[rdi]", "es:"),
                    ("[edi]", "es:"),
                    ("[di]", "es:"),
                    ("[rsi]", "ds:"),
                    ("[esi]", "ds:"),
                    ("[si]", "ds:"),
                ] {
                    if ops.contains(reg) && !ops.contains(&format!(":{reg}")) {
                        ops = ops.replacen(reg, &format!("{seg}{reg}"), 1);
                    }
                }
            } else {
                for (reg, seg) in [
                    ("(%rdi)", "%es:"),
                    ("(%edi)", "%es:"),
                    ("(%di)", "%es:"),
                    ("(%rsi)", "%ds:"),
                    ("(%esi)", "%ds:"),
                    ("(%si)", "%ds:"),
                ] {
                    if ops.contains(reg) && !ops.contains(&format!(":{reg}")) {
                        ops = ops.replacen(reg, &format!("{seg}{reg}"), 1);
                    }
                }
                if code_name.starts_with("Ins") || code_name.starts_with("Outs") {
                    ops = ops.replace("%dx", "(%dx)");
                }
            }
            prefix = prefix.replace("repe ", "repz ").replace("repne ", "repnz ");
        }
        if !is_string && prefix.contains("rep ") {
            prefix = prefix.replace("rep ", "repz ");
        }
        if !is_string && prefix.contains("repne ") {
            prefix = prefix.replace("repne ", "repnz ");
        }
        // x87 register-pair forms that iced abbreviates ("fmulp" for
        // "fmulp %st,%st(1)", "fxch" for "fxch %st(1)").
        if ops.is_empty() && instr.op_count() > 0 && code_name.starts_with('F') {
            let st = |r: Register| r as u32 - Register::ST0 as u32;
            let reg_name = |r: Register| {
                let i = st(r);
                if intel {
                    if i == 0 {
                        "st".to_string()
                    } else {
                        format!("st({i})")
                    }
                } else if i == 0 {
                    "%st".to_string()
                } else {
                    format!("%st({i})")
                }
            };
            let regs: Vec<Register> = (0..instr.op_count())
                .filter(|&i| instr.op_kind(i) == OpKind::Register)
                .map(|i| instr.op_register(i))
                .filter(|r| r.is_st())
                .collect();
            if regs.len() == 2 {
                if code_name.starts_with("Fxch") {
                    ops = reg_name(regs[1]);
                } else if intel {
                    ops = format!("{},{}", reg_name(regs[0]), reg_name(regs[1]));
                } else {
                    ops = format!("{},{}", reg_name(regs[1]), reg_name(regs[0]));
                }
            }
        }
        if intel {
            intel_fixups(&instr, &code_name, bitness, is_string, &mut base, &mut ops);
            if code_name.starts_with("Retfq") {
                prefix.clear();
                base = "retfq".into();
            }
        } else {
            att_fixups(&code_name, &mut ops);
        }
        if !intel && (code_name.starts_with("In_") || code_name.starts_with("Out_")) {
            ops = ops.replace("%dx", "(%dx)");
        }
        // Three-operand imul with identical registers: objdump keeps all three.
        if code_name.starts_with("Imul_r")
            && code_name.contains("_imm")
            && instr.op_count() == 3
            && let (OpKind::Register, OpKind::Register) = (instr.op0_kind(), instr.op1_kind())
            && instr.op0_register() == instr.op1_register()
            && ops.matches(',').count() == 1
        {
            if intel {
                if let Some((r, imm)) = ops.split_once(',') {
                    ops = format!("{r},{r},{imm}");
                }
            } else if let Some((imm, r)) = ops.rsplit_once(',') {
                ops = format!("{imm},{r},{r}");
            }
        }
        if self.after_wait
            && let Some(rest) = base.strip_prefix("fn")
        {
            base = format!("f{rest}");
        }
        // objdump names arpl's registers by the mode's width.
        if matches!(instr.code(), Code::Arpl_rm16_r16 | Code::Arpl_r32m16_r32) && bitness == 32 {
            for r in ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"] {
                if intel {
                    ops = ops.replace(&format!(",{r}"), &format!(",e{r}"));
                    if ops.starts_with(r) {
                        ops = format!("e{ops}");
                    }
                } else {
                    ops = ops.replace(&format!("%{r}"), &format!("%e{r}"));
                }
            }
        }
        let mnem = format!("{}{prefix}{base}", "lock ".repeat(self.locks));
        let mut text = if ops.is_empty() {
            mnem
        } else {
            format!("{mnem:<6} {ops}")
        };

        if instr.is_ip_rel_memory_operand() {
            let target = instr.ip_rel_memory_address();
            match resolve(target) {
                Some(s) => text.push_str(&format!("        # {target:x} {s}")),
                None if no_syms => text.push_str(&format!("        # 0x{target:x}")),
                None => text.push_str(&format!("        # {target:x}")),
            }
        }
        Insn {
            len: instr.len(),
            text,
        }
    }

    fn bytes_per_line(&self) -> usize {
        7
    }

    fn bytes_per_chunk(&self) -> usize {
        1
    }
}

/// AT&T-syntax differences between iced and objdump.
fn att_fixups(code_name: &str, ops: &mut String) {
    // Single-register x87 compares: objdump omits the implied %st.
    if matches!(
        code_name,
        "Fcom_st0_sti" | "Fcomp_st0_sti" | "Fucom_st0_sti" | "Fucomp_st0_sti"
    ) && let Some(r) = ops.strip_suffix(",%st")
    {
        *ops = r.to_string();
    }
    if code_name == "Xlat_m8" && !ops.contains(':') {
        *ops = format!("%ds:{ops}");
    }
}

/// Intel-syntax differences between iced and objdump.
fn intel_fixups(
    instr: &Instruction,
    code_name: &str,
    bitness: u32,
    is_string: bool,
    base: &mut String,
    ops: &mut String,
) {
    // String instructions: no size suffix, explicit accumulator operand.
    if is_string && let Some(last) = base.chars().last() {
        let stem = &base[..base.len() - 1];
        if matches!(
            stem,
            "stos" | "lods" | "scas" | "movs" | "cmps" | "ins" | "outs"
        ) && "bwdq".contains(last)
        {
            let acc = match last {
                'b' => "al",
                'w' => "ax",
                'd' => "eax",
                _ => "rax",
            };
            match stem {
                "stos" if !ops.contains(',') => *ops = format!("{ops},{acc}"),
                "lods" | "scas" if !ops.contains(',') => *ops = format!("{acc},{ops}"),
                _ => {}
            }
            *base = stem.to_string();
        }
    }
    if code_name == "Xlat_m8" {
        for r in ["[rbx]", "[ebx]", "[bx]"] {
            if ops.contains(r) && !ops.contains(":[") {
                *ops = ops.replacen(r, &format!("ds:{r}"), 1);
            }
        }
    }
    // Absolute addresses: "ds:0x1234" / "fs:0x28" rather than "[0x1234]".
    let moffs = code_name.contains("moffs");
    let has_mem = (0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory);
    if (has_mem && instr.memory_base() == Register::None && instr.memory_index() == Register::None)
        || moffs
    {
        if let Some(open) = ops.find("[0x")
            && let Some(close_rel) = ops[open..].find(']')
        {
            let close = open + close_rel;
            let addr = ops[open + 1..close].to_string();
            let seg_start = open.saturating_sub(3);
            let has_seg = open >= 3 && ops[seg_start..open].ends_with(':');
            let replacement = if has_seg {
                addr.clone()
            } else {
                format!("ds:{addr}")
            };
            ops.replace_range(open..=close, &replacement);
        }
        if moffs {
            for sz in ["QWORD PTR ", "DWORD PTR ", "WORD PTR ", "BYTE PTR "] {
                *ops = ops.replacen(sz, "", 1);
            }
        }
    }
    if bitness == 64 && (moffs || code_name == "Mov_r64_imm64") && base == "mov" {
        *base = "movabs".into();
    }
    // RIP-relative displacements are printed unsigned.
    if let Some(p) = ops.find("[rip-0x")
        && let Some(e) = ops[p..].find(']')
    {
        let hex = &ops[p + 7..p + e];
        if let Ok(v) = u64::from_str_radix(hex, 16) {
            let repl = format!("[rip+0x{:x}]", v.wrapping_neg());
            ops.replace_range(p..p + e + 1, &repl);
        }
    }
    // x87: drop the implied st(0) operand where objdump does.
    if code_name.starts_with('F') {
        // "[ebx]", or an absolute "DWORD PTR ds:0x40a4a0".
        let mem = ops.contains('[') || ops.contains(" PTR ");
        if let Some(rest) = ops.strip_prefix("st,")
            && (mem
                || matches!(
                    code_name,
                    "Fld_sti"
                        | "Fxch_st0_sti"
                        | "Fcom_st0_sti"
                        | "Fcomp_st0_sti"
                        | "Fucom_st0_sti"
                        | "Fucomp_st0_sti"
                ))
        {
            *ops = rest.to_string();
        }
        if let Some(rest) = ops.strip_suffix(",st")
            && (mem
                || matches!(
                    code_name,
                    "Fst_sti"
                        | "Fstp_sti"
                        | "Fstp1_sti"
                        | "Fstpnce_sti"
                        | "Fstp8_sti"
                        | "Fstp9_sti"
                ))
        {
            *ops = rest.to_string();
        }
    }
    if ["Lgdt", "Lidt", "Sgdt", "Sidt"]
        .iter()
        .any(|p| code_name.starts_with(p))
    {
        *ops = ops
            .replacen("FWORD PTR ", "", 1)
            .replacen("TBYTE PTR ", "", 1);
    }
    match code_name {
        "Iretd" => *base = "iret".into(),
        "Pushfq" | "Pushfd" => *base = "pushf".into(),
        "Popfq" | "Popfd" => *base = "popf".into(),
        _ => {}
    }
    // mov to/from a segment register with a GPR: objdump shows the 32-bit name.
    if matches!(
        code_name,
        "Mov_Sreg_r32m16" | "Mov_r32m16_Sreg" | "Mov_Sreg_rm16"
    ) {
        for i in 0..instr.op_count() {
            if instr.op_kind(i) == OpKind::Register {
                let r = instr.op_register(i);
                if r.is_gpr32() {
                    let full = format!("{r:?}").to_lowercase();
                    let small = match full.strip_prefix('e') {
                        Some(x) => x.to_string(),
                        None => full.replace('d', "w"),
                    };
                    let parts: Vec<String> = ops
                        .split(',')
                        .map(|p| {
                            if p == small {
                                full.clone()
                            } else {
                                p.to_string()
                            }
                        })
                        .collect();
                    *ops = parts.join(",");
                }
            }
        }
    }
}

/// If the instruction's ModRM uses a SIB byte whose index field is "none"
/// in a way objdump spells out (`(%eax,%eiz,1)`), return (scale, "eiz"/"riz").
fn sib_without_index(
    instr: &Instruction,
    bytes: &[u8],
    bitness: u32,
) -> Option<(u8, &'static str)> {
    use iced_x86::EncodingKind;
    if instr.memory_index() != Register::None || instr.is_ip_rel_memory_operand() {
        return None;
    }
    // moffs forms (A0-A3) have no ModRM byte.
    if format!("{:?}", instr.code()).contains("moffs") {
        return None;
    }
    if !(0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory) {
        return None;
    }
    let addr32 =
        instr.memory_base().is_gpr32() || (instr.memory_base() == Register::None && bitness == 32);
    let addr64 =
        instr.memory_base().is_gpr64() || (instr.memory_base() == Register::None && bitness == 64);
    if !(addr32 || addr64) {
        return None;
    }
    let len = instr.len().min(bytes.len());
    let mut pos = 0;
    let mut rex_x = false;
    while pos < len && (is_legacy_prefix(bytes[pos]) || (bitness == 64 && is_rex(bytes[pos]))) {
        if is_rex(bytes[pos]) {
            rex_x = bytes[pos] & 2 != 0;
        }
        pos += 1;
    }
    let modrm_pos = match instr.encoding() {
        EncodingKind::Legacy => {
            if bytes.get(pos) == Some(&0x0f) {
                match bytes.get(pos + 1) {
                    Some(0x38) | Some(0x3a) => pos + 3,
                    _ => pos + 2,
                }
            } else {
                pos + 1
            }
        }
        EncodingKind::VEX | EncodingKind::XOP => {
            if bytes.get(pos) == Some(&0xc5) {
                pos + 3
            } else {
                pos + 4
            }
        }
        EncodingKind::EVEX => pos + 5,
        EncodingKind::D3NOW => pos + 2,
        _ => return None,
    };
    let modrm = *bytes.get(modrm_pos)?;
    let sib = *bytes.get(modrm_pos + 1)?;
    if modrm >> 6 == 3 || modrm & 7 != 4 {
        return None;
    }
    let index = (sib >> 3) & 7;
    let base = sib & 7;
    let scale = sib >> 6;
    if index != 4 || rex_x {
        return None;
    }
    let no_base = modrm >> 6 == 0 && base == 5;
    // "(%esp)" / "(%r12)" need the SIB byte anyway and are shown plainly.
    if !no_base && base == 4 && scale == 0 {
        return None;
    }
    if no_base && bitness == 64 && scale == 0 {
        return None;
    }
    Some((scale, if addr64 { "riz" } else { "eiz" }))
}

fn is_rex(b: u8) -> bool {
    (0x40..=0x4f).contains(&b)
}

fn is_segment_prefix(b: u8) -> bool {
    matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65)
}

fn is_legacy_prefix(b: u8) -> bool {
    matches!(
        b,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
    )
}

/// objdump's name for a prefix byte printed on its own.
fn prefix_name(b: u8, bitness: u32) -> Option<String> {
    let n = match b {
        0x26 => "es",
        0x2e => "cs",
        0x36 => "ss",
        0x3e => "ds",
        0x64 => "fs",
        0x65 => "gs",
        0x66 => "data16",
        0x67 => {
            if bitness == 64 {
                "addr32"
            } else {
                "addr16"
            }
        }
        0xf0 => "lock",
        0xf2 => "repnz",
        0xf3 => "repz",
        0x40..=0x4f if bitness == 64 => return Some(rex_name(b)),
        _ => return None,
    };
    Some(n.to_string())
}

fn rex_name(rex: u8) -> String {
    let mut s = String::from("rex");
    if rex & 0xf != 0 {
        s.push('.');
        for (bit, c) in [(8, 'W'), (4, 'R'), (2, 'X'), (1, 'B')] {
            if rex & bit != 0 {
                s.push(c);
            }
        }
    }
    s
}

/// The REX prefix (immediately before the opcode) of a 64-bit instruction.
fn find_rex(bytes: &[u8]) -> Option<(usize, u8)> {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => i += 1,
            b @ 0x40..=0x4f => {
                // Only the last REX directly before the opcode counts.
                if i + 1 < bytes.len() && (0x40..=0x4f).contains(&bytes[i + 1]) {
                    i += 1;
                    continue;
                }
                return Some((i, b));
            }
            _ => return None,
        }
    }
    None
}

fn unused_rex_name(instr: &Instruction, bytes: &[u8]) -> Option<String> {
    let len = instr.len().min(bytes.len());
    let (_, rex) = find_rex(&bytes[..len])?;
    let mut enc = iced_x86::Encoder::new(64);
    let needed = match enc.encode(instr, instr.ip()) {
        Ok(_) => {
            let buf = enc.take_buffer();
            find_rex(&buf).map(|(_, r)| r).unwrap_or(0)
        }
        Err(_) => return None,
    };
    let needed_bits = needed & 0xf;
    let any_needed = needed != 0;
    if (rex & 0xf) == needed_bits && (any_needed || rex & 0xf != 0) {
        return None;
    }
    if rex & 0xf == needed_bits && any_needed {
        return None;
    }
    Some(rex_name(rex))
}

/// The PLT's header, which the linker puts first in `.plt` (`push
/// [GOT+8]; jmp [GOT+16]`: on to the dynamic linker's resolver), and the
/// lazy-binding entries right after it when the calls go through
/// `.plt.sec` (IBT: each `endbr64; push N; jmp .plt`): their address and
/// size, when `addr` is the header. Code the linker made, with no source.
pub fn plt_header(obj: &Obj, addr: u64) -> Option<(u64, u64)> {
    let sec = obj
        .sections
        .iter()
        .find(|s| s.name == ".plt" && s.vma == addr && !s.data.is_empty())?;
    let d: &[u8] = &sec.data;
    let header = match d {
        // x86-64, and i386 without PIC: push [x]; jmp [y].
        [0xff, 0x35, _, _, _, _, 0xff, 0x25, ..] => true,
        // i386 with PIC: push [ebx+4]; jmp [ebx+8].
        [0xff, 0xb3, 4, 0, 0, 0, 0xff, 0xa3, 8, 0, 0, 0, ..] => true,
        // With BND prefixes (MPX): push [x]; bnd jmp [y].
        [0xff, 0x35, _, _, _, _, 0xf2, 0xff, 0x25, ..] => true,
        _ => false,
    };
    if !header {
        return None;
    }
    // Lazy entries after it: [endbr] push imm32; [bnd] jmp rel32 to the
    // header (and no jump through the GOT of their own: those are
    // `name@plt`, found by `plt_symbols`).
    let lazy = |e: &[u8], at: u64| -> bool {
        let e = e
            .strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa][..])
            .or_else(|| e.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfb][..]))
            .unwrap_or(e);
        let off = 16 - e.len() as u64;
        let [0x68, _, _, _, _, rest @ ..] = e else {
            return false;
        };
        let (j, rel) = match rest {
            [0xf2, 0xe9, a, b, c, d, ..] => (6, i32::from_le_bytes([*a, *b, *c, *d])),
            [0xe9, a, b, c, d, ..] => (5, i32::from_le_bytes([*a, *b, *c, *d])),
            _ => return false,
        };
        let next = at + off + 5 + j;
        next.wrapping_add(rel as i64 as u64) == addr
    };
    let mut size = 16u64;
    while size + 16 <= d.len() as u64 && lazy(&d[size as usize..size as usize + 16], addr + size) {
        size += 16;
    }
    Some((addr, size))
}

/// Synthesize `name@plt` symbols by decoding PLT stubs and matching their
/// indirect jumps against GOT slots named by dynamic relocations.
pub fn plt_symbols(obj: &Obj, got: &HashMap<u64, String>) -> Vec<DSym> {
    let mut out = Vec::new();
    if got.is_empty() {
        return out;
    }
    let bitness = if obj.bits64 { 64 } else { 32 };
    let gotplt = obj
        .sections
        .iter()
        .find(|s| s.name == ".got.plt")
        .or_else(|| obj.sections.iter().find(|s| s.name == ".got"))
        .map(|s| s.vma);
    for sec in &obj.sections {
        if !matches!(
            sec.name.as_str(),
            ".plt" | ".plt.sec" | ".plt.got" | ".plt.bnd"
        ) || sec.data.is_empty()
        {
            continue;
        }
        let mut dec = Decoder::with_ip(bitness, &sec.data, sec.vma, DecoderOptions::NONE);
        let mut prev: Option<Instruction> = None;
        let mut instr = Instruction::default();
        while dec.can_decode() {
            dec.decode_out(&mut instr);
            let is_indirect_jmp = instr.flow_control() == FlowControl::IndirectBranch
                && instr.op0_kind() == OpKind::Memory;
            if is_indirect_jmp {
                let slot = if instr.is_ip_rel_memory_operand() {
                    Some(instr.ip_rel_memory_address())
                } else if instr.memory_base() == Register::None {
                    Some(instr.memory_displacement64())
                } else if instr.memory_base() == Register::EBX {
                    gotplt
                        .map(|g| g.wrapping_add(instr.memory_displacement32() as i32 as i64 as u64))
                } else {
                    None
                };
                if let Some(name) = slot.and_then(|s| got.get(&s)) {
                    let mut start = instr.ip();
                    if let Some(p) = prev
                        && matches!(p.code(), Code::Endbr64 | Code::Endbr32)
                        && p.next_ip() == instr.ip()
                    {
                        start = p.ip();
                    }
                    out.push(plt_sym(start, name, sec.index));
                }
            }
            prev = Some(instr);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dis(bytes: &[u8], intel: bool) -> String {
        let mut d = X86Decoder::new(64, intel);
        let r = |_: u64| -> Option<String> { None };
        d.decode(bytes, 0, false, &r).text
    }

    /// The PLT's header and the lazy-binding entries after it (IBT:
    /// `endbr64; push N; jmp .plt`); with `name@plt` entries after it
    /// instead (no IBT), the header alone.
    #[test]
    fn plt_header_and_lazy_entries() {
        fn header(data: &[u8], at: u64) -> Option<(u64, u64)> {
            let mut o = Obj::raw_binary(
                "plt",
                data,
                crate::model::Arch::X86_64,
                "i386:x86-64",
                0x4020,
            );
            o.sections[0].name = ".plt".into();
            plt_header(&o, at)
        }
        let mut d = vec![
            0xff, 0x35, 0x1a, 0xec, 1, 0, 0xff, 0x25, 0x1c, 0xec, 1, 0, 0x0f, 0x1f, 0x40, 0,
        ];
        for n in 0..3u8 {
            // endbr64; push n; jmp 0x4020; xchg ax, ax
            let at = 0x4030 + 16 * n as u64;
            let rel = (0x4020i64 - (at as i64 + 14)) as i32;
            d.extend([0xf3, 0x0f, 0x1e, 0xfa, 0x68, n, 0, 0, 0, 0xe9]);
            d.extend(rel.to_le_bytes());
            d.extend([0x66, 0x90]);
        }
        assert_eq!(header(&d, 0x4020), Some((0x4020, 64)));
        assert_eq!(header(&d, 0x4030), None);
        // `jmp [rip+x]; push 0; jmp .plt`: a named entry, not a lazy one.
        let mut e = d[..16].to_vec();
        e.extend([0xff, 0x25, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0]);
        assert_eq!(header(&e, 0x4020), Some((0x4020, 16)));
    }

    #[test]
    fn objdump_style() {
        assert_eq!(dis(&[0x48, 0x83, 0xec, 0x08], false), "sub    $0x8,%rsp");
        assert_eq!(dis(&[0x48, 0x83, 0xec, 0x08], true), "sub    rsp,0x8");
        assert_eq!(dis(&[0xc3], false), "ret");
        assert_eq!(dis(&[0xf3, 0x48, 0xab], false), "rep stos %rax,%es:(%rdi)");
        assert_eq!(
            dis(&[0xf3, 0x48, 0xab], true),
            "rep stos QWORD PTR es:[rdi],rax"
        );
        assert_eq!(
            dis(&[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00], false),
            "nopw   0x0(%rax,%rax,1)"
        );
        assert_eq!(dis(&[0x48, 0xd1, 0xfe], false), "sar    $1,%rsi");
        assert_eq!(
            dis(&[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0], true),
            "mov    rax,QWORD PTR fs:0x28"
        );
        assert_eq!(dis(&[0xde, 0xc9], false), "fmulp  %st,%st(1)");
        assert_eq!(dis(&[0x8e, 0xd8], true), "mov    ds,eax");
    }

    #[test]
    fn x87_and_prefixes() {
        let dis32 = |bytes: &[u8], intel: bool| {
            let mut d = X86Decoder::new(32, intel);
            let r = |_: u64| -> Option<String> { None };
            let i = d.decode(bytes, 0, false, &r);
            (i.len, i.text)
        };
        // FWAIT is part of the x87 instruction after it.
        assert_eq!(dis32(&[0x9b, 0xdf, 0xe0], false), (3, "fstsw  %ax".into()));
        assert_eq!(
            dis32(&[0x9b, 0xd9, 0x7d, 0xfc], true),
            (4, "fstcw  WORD PTR [ebp-0x4]".into())
        );
        assert_eq!(
            dis32(&[0x9b, 0xd9, 0xc0], false),
            (3, "fld    %st(0)".into())
        );
        assert_eq!(dis32(&[0x9b, 0x90], false), (1, "fwait".into()));
        assert_eq!(
            dis32(&[0x9b, 0x9b, 0xdf, 0xe0], false),
            (4, "fstsw  %ax".into())
        );
        // Prefixes objdump prints where iced rejects or drops them.
        assert_eq!(dis32(&[0xf0, 0x40], false), (2, "lock inc %eax".into()));
        assert_eq!(dis32(&[0xf2, 0x40], true), (2, "repnz inc eax".into()));
        assert_eq!(
            dis32(&[0x66, 0x8c, 0x95, 0xf8, 0xfd, 0xff, 0xff], false),
            (7, "data16 mov %ss,-0x208(%ebp)".into())
        );
        assert_eq!(dis32(&[0x63, 0xc8], false), (2, "arpl   %ecx,%eax".into()));
        // Absolute memory operand: no implied st.
        assert_eq!(
            dis32(&[0xdc, 0x0d, 0xa8, 0xa4, 0x40, 0x00], true),
            (6, "fmul   QWORD PTR ds:0x40a4a8".into())
        );
        assert_eq!(
            dis(&[0xf0, 0xf0, 0x01, 0x40, 0x01], false),
            "lock lock add %eax,0x1(%rax)"
        );
    }
}
