//! Built-in multi-architecture assembler for Kire's arbitrary-assembly
//! emulator and defuse.ca-style assembly view.
//!
//! - **x86 / x86-64** (Intel and AT&T syntax): uses `iced_x86`'s `OpCodeInfo`
//!   and `Encoder` to assemble the full x86/x86-64 instruction set with
//!   multi-pass label/branch resolution and data directives, with zero
//!   external tools.
//! - **AArch64, ARM32, MIPS**: pure-Rust encoders for common instructions,
//!   branches, loads/stores, and data directives.

use std::collections::HashMap;
use std::sync::OnceLock;

use iced_x86::{
    Code, Encoder, EncodingKind, Instruction, MemoryOperand, OpCodeOperandKind, Register,
};

use crate::model::Arch;

/// Assemble `code` for `arch` (using `syntax` = `"intel"` or `"att"` on
/// x86/x86-64) placed at `base_address`.
pub fn assemble(arch: Arch, syntax: &str, code: &str, base_address: u64) -> Result<Vec<u8>, String> {
    match arch {
        Arch::X86_64 => assemble_x86(64, syntax == "att", code, base_address),
        Arch::X86 => assemble_x86(32, syntax == "att", code, base_address),
        Arch::Aarch64 => assemble_aarch64(code, base_address),
        Arch::Arm => assemble_arm32(code, base_address),
        Arch::Mips => assemble_mips(code, base_address),
        _ => Err(format!("built-in assembler does not support architecture {arch:?}")),
    }
}

// ---------------------------------------------------------------------------
// Shared line/statement splitting and data directives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct Stmt {
    pub(crate) line: usize,
    pub(crate) text: String,
}

pub(crate) fn split_statements(code: &str, hash_is_comment: bool) -> Vec<Stmt> {
    let mut out = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw_line) in code.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_comments(raw_line, hash_is_comment, &mut in_block_comment);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Split on `;` outside quotes. If a trailing `; ...` looks like a
        // comment (doesn't start with an identifier/label/directive, or fails
        // to look like an instruction when Intel syntax is used), we handle
        // that by checking each piece.
        let parts = split_outside_quotes(trimmed, ';');
        for (pi, part) in parts.iter().enumerate() {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            // In Intel/ARM/MIPS snippets people often write `mov rax, rdi ; comment`.
            // If this is not the first piece on the line and it does not start
            // with a label, directive, or known instruction mnemonic, treat it
            // (and the rest of the line) as a comment.
            if pi > 0 && looks_like_semicolon_comment(p, hash_is_comment) {
                break;
            }
            // Pull leading labels (`foo: mov eax, 1`) into separate label stmts.
            let mut rest = p;
            loop {
                if let Some((lbl, after)) = split_leading_label(rest) {
                    out.push(Stmt {
                        line: line_no,
                        text: format!("{lbl}:"),
                    });
                    rest = after.trim();
                    if rest.is_empty() {
                        break;
                    }
                } else {
                    out.push(Stmt {
                        line: line_no,
                        text: rest.to_string(),
                    });
                    break;
                }
            }
        }
    }
    out
}

fn strip_comments(line: &str, hash_is_comment: bool, in_block: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if *in_block {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            *in_block = true;
            i += 2;
            continue;
        }
        if hash_is_comment && b == b'#' {
            break;
        }
        if !hash_is_comment && b == b'@' {
            // ARM/AArch64 GAS comment
            break;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn looks_like_semicolon_comment(s: &str, check_x86_mnem: bool) -> bool {
    let first = s.split_whitespace().next().unwrap_or("");
    if first.is_empty() {
        return true;
    }
    if first.starts_with(';') || first.starts_with('#') || first.starts_with('-') {
        return true;
    }
    // Labels or directives are valid statements
    if first.ends_with(':') || first.starts_with('.') {
        return false;
    }
    // Check if the first token is a valid identifier/mnemonic
    let valid_mnem = first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    if !valid_mnem {
        return true;
    }
    let lower = first.to_ascii_lowercase();
    let is_prefix_or_dir = matches!(
        lower.as_str(),
        "lock" | "rep" | "repe" | "repz" | "repne" | "repnz" | "db" | "dw" | "dd" | "dq"
    );
    if is_prefix_or_dir {
        return false;
    }
    if check_x86_mnem {
        let idx = mnemonic_index();
        let canon = canonical_x86_mnemonic(&lower);
        let stripped = lower
            .len()
            .checked_sub(1)
            .filter(|_| matches!(lower.as_bytes().last(), Some(b'b' | b'w' | b'l' | b'q')))
            .map(|n| canonical_x86_mnemonic(&lower[..n]));
        if !idx.contains_key(canon) && !stripped.is_some_and(|st| idx.contains_key(st)) {
            return true;
        }
    }
    // Heuristic for non-x86: 3+ space-separated words with no punctuation is prose.
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() >= 3 && !s.contains(',') && !s.contains('[') && !s.contains('(') && !s.contains('%') {
        return true;
    }
    false
}

fn split_leading_label(s: &str) -> Option<(&str, &str)> {
    let mut in_quote: Option<u8> = None;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == b'\\' {
                continue;
            }
            if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            continue;
        }
        if b == b':' {
            let candidate = &s[..i];
            // Must not be a segment override like `fs:[0x28]` (followed by `[` or whitespace?
            // Actually `fs:[...]` has no whitespace before `fs`, and `fs` is a segment register).
            let after = &s[i + 1..];
            if after.starts_with('[') || after.starts_with('(') {
                return None;
            }
            if !candidate.is_empty()
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
            {
                return Some((candidate, after));
            }
            return None;
        }
        if b.is_ascii_whitespace() {
            return None;
        }
    }
    None
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut depth_paren = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            cur.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            cur.push(c);
            continue;
        }
        match c {
            '(' => depth_paren += 1,
            ')' => depth_paren -= 1,
            '[' => depth_brack += 1,
            ']' => depth_brack -= 1,
            '{' => depth_brace += 1,
            '}' => depth_brace -= 1,
            _ => {}
        }
        if c == sep && depth_paren == 0 && depth_brack == 0 && depth_brace == 0 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

pub(crate) fn is_ignored_directive(stmt: &str) -> bool {
    let lower = stmt.to_ascii_lowercase();
    let first = lower.split_whitespace().next().unwrap_or("");
    matches!(
        first,
        ".text"
            | ".data"
            | ".rodata"
            | ".section"
            | "section"
            | ".intel_syntax"
            | ".att_syntax"
            | ".globl"
            | ".global"
            | "global"
            | ".type"
            | ".size"
            | ".code32"
            | ".code64"
            | ".arm"
            | ".syntax"
            | "bits"
            | "use32"
            | "use64"
            | "default"
    )
}

pub(crate) fn try_assemble_directive(stmt: &str, cur_offset: usize) -> Result<Option<Vec<u8>>, String> {
    let (head, rest) = match stmt.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((h, r)) => (h.to_ascii_lowercase(), r.trim()),
        None => (stmt.to_ascii_lowercase(), ""),
    };
    match head.as_str() {
        ".align" | ".balign" | "align" => {
            let n = parse_int(rest)? as usize;
            if n == 0 || !n.is_power_of_two() {
                return Err(format!("invalid alignment: {rest}"));
            }
            let pad = (n - (cur_offset % n)) % n;
            Ok(Some(vec![0x90; pad]))
        }
        ".p2align" => {
            let p = parse_int(rest)? as u32;
            let n = 1usize.checked_shl(p).ok_or("alignment too large")?;
            let pad = (n - (cur_offset % n)) % n;
            Ok(Some(vec![0x90; pad]))
        }
        "db" | ".byte" => {
            let mut bytes = Vec::new();
            for item in split_outside_quotes(rest, ',') {
                let t = item.trim();
                if t.is_empty() {
                    continue;
                }
                if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
                    bytes.extend_from_slice(&unescape_str(&t[1..t.len() - 1]));
                } else {
                    let v = parse_int(t)?;
                    bytes.push((v & 0xff) as u8);
                }
            }
            Ok(Some(bytes))
        }
        "dw" | ".word" | ".short" | ".hword" | ".2byte" => {
            let mut bytes = Vec::new();
            for item in split_outside_quotes(rest, ',') {
                let t = item.trim();
                if !t.is_empty() {
                    let v = parse_int(t)? as u16;
                    bytes.extend_from_slice(&v.to_le_bytes());
                }
            }
            Ok(Some(bytes))
        }
        "dd" | ".long" | ".int" | ".4byte" => {
            let mut bytes = Vec::new();
            for item in split_outside_quotes(rest, ',') {
                let t = item.trim();
                if !t.is_empty() {
                    let v = parse_int(t)? as u32;
                    bytes.extend_from_slice(&v.to_le_bytes());
                }
            }
            Ok(Some(bytes))
        }
        "dq" | ".quad" | ".8byte" => {
            let mut bytes = Vec::new();
            for item in split_outside_quotes(rest, ',') {
                let t = item.trim();
                if !t.is_empty() {
                    let v = parse_int(t)? as u64;
                    bytes.extend_from_slice(&v.to_le_bytes());
                }
            }
            Ok(Some(bytes))
        }
        ".ascii" | ".asciz" | ".string" => {
            let t = rest.trim();
            if !(t.starts_with('"') && t.ends_with('"') && t.len() >= 2) {
                return Err(format!("expected quoted string after {head}"));
            }
            let mut bytes = unescape_str(&t[1..t.len() - 1]);
            if head != ".ascii" {
                bytes.push(0);
            }
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

fn unescape_str(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push(b'\n'),
                Some('r') => out.push(b'\r'),
                Some('t') => out.push(b'\t'),
                Some('0') => out.push(0),
                Some('\\') => out.push(b'\\'),
                Some('"') => out.push(b'"'),
                Some('\'') => out.push(b'\''),
                Some('x') => {
                    let h1 = chars.next().unwrap_or('0');
                    let h2 = chars.next().unwrap_or('0');
                    let hex = format!("{h1}{h2}");
                    if let Ok(b) = u8::from_str_radix(&hex, 16) {
                        out.push(b);
                    }
                }
                Some(other) => out.push(other as u8),
                None => break,
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

pub(crate) fn parse_int(s: &str) -> Result<i128, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty integer".into());
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 3 {
        let b = unescape_str(&s[1..s.len() - 1]);
        if b.len() == 1 {
            return Ok(b[0] as i128);
        }
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r.trim())
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r.trim())
    } else {
        (false, s)
    };
    let clean = rest.replace('_', "");
    let val: u128 = if let Some(h) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u128::from_str_radix(h, 16).map_err(|_| format!("invalid hex integer: {s}"))?
    } else if let Some(b) = clean.strip_prefix("0b").or_else(|| clean.strip_prefix("0B")) {
        u128::from_str_radix(b, 2).map_err(|_| format!("invalid binary integer: {s}"))?
    } else if let Some(h) = clean.strip_suffix('h').or_else(|| clean.strip_suffix('H')) {
        u128::from_str_radix(h, 16).map_err(|_| format!("invalid hex integer: {s}"))?
    } else {
        clean
            .parse::<u128>()
            .map_err(|_| format!("invalid integer: {s}"))?
    };
    if neg {
        Ok(-(val as i128))
    } else {
        Ok(val as i128)
    }
}

// ---------------------------------------------------------------------------
// x86 / x86-64 Built-in Assembler via iced_x86
// ---------------------------------------------------------------------------

static MNEMONIC_INDEX: OnceLock<HashMap<String, Vec<Code>>> = OnceLock::new();

fn mnemonic_index() -> &'static HashMap<String, Vec<Code>> {
    MNEMONIC_INDEX.get_or_init(|| {
        let mut map: HashMap<String, Vec<Code>> = HashMap::new();
        for code in Code::values() {
            let op = code.op_code();
            if !op.is_instruction() {
                continue;
            }
            let name = format!("{:?}", op.mnemonic()).to_ascii_lowercase();
            map.entry(name).or_default().push(code);
        }
        map
    })
}

fn canonical_x86_mnemonic(name: &str) -> &str {
    match name {
        "jz" => "je",
        "jnz" => "jne",
        "jc" | "jnae" => "jb",
        "jnc" | "jnb" => "jae",
        "jna" => "jbe",
        "jnbe" => "ja",
        "jnge" => "jl",
        "jnl" => "jge",
        "jng" => "jle",
        "jnle" => "jg",
        "jpe" => "jp",
        "jpo" => "jnp",
        "setz" => "sete",
        "setnz" => "setne",
        "setc" | "setnae" => "setb",
        "setnc" | "setnb" => "setae",
        "setna" => "setbe",
        "setnbe" => "seta",
        "setnge" => "setl",
        "setnl" => "setge",
        "setng" => "setle",
        "setnle" => "setg",
        "setpe" => "setp",
        "setpo" => "setnp",
        "cmovz" => "cmove",
        "cmovnz" => "cmovne",
        "cmovc" | "cmovnae" => "cmovb",
        "cmovnc" | "cmovnb" => "cmovae",
        "cmovna" => "cmovbe",
        "cmovnbe" => "cmova",
        "cmovnge" => "cmovl",
        "cmovnl" => "cmovge",
        "cmovng" => "cmovle",
        "cmovnle" => "cmovg",
        "cmovpe" => "cmovp",
        "cmovpo" => "cmovnp",
        "sal" => "shl",
        "movabs" => "mov",
        "retn" => "ret",
        "cltq" => "cdqe",
        "cqto" => "cqo",
        "cltd" => "cdq",
        "cwtl" => "cwde",
        "cbtw" => "cbw",
        "cwtd" => "cwd",
        _ => name,
    }
}

#[derive(Debug, Clone)]
enum X86Op {
    Reg(Register),
    Imm(i128),
    Label(String),
    Mem {
        size_bytes: Option<u32>,
        segment: Register,
        base: Register,
        index: Register,
        scale: u32,
        disp: i64,
        label: Option<String>,
    },
}

fn assemble_x86(bitness: u32, att: bool, code: &str, base_address: u64) -> Result<Vec<u8>, String> {
    let stmts = split_statements(code, true);
    let mut labels: HashMap<String, u64> = HashMap::new();
    let mut final_bytes = Vec::new();

    for pass in 0..6 {
        let mut out = Vec::new();
        let mut new_labels: HashMap<String, u64> = HashMap::new();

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
            let encoded = encode_x86_stmt(
                bitness,
                att,
                &st.text,
                ip,
                &labels,
                pass == 0,
            )
            .map_err(|e| format!("line {} (`{}`): {e}", st.line, st.text))?;
            out.extend_from_slice(&encoded);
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

fn encode_x86_stmt(
    bitness: u32,
    att: bool,
    stmt: &str,
    ip: u64,
    labels: &HashMap<String, u64>,
    first_pass: bool,
) -> Result<Vec<u8>, String> {
    // Extract optional prefixes (`lock`, `rep`, `repe`/`repz`, `repne`/`repnz`).
    let mut rest = stmt.trim();
    let mut has_lock = false;
    let mut has_rep = false;
    let mut has_repne = false;
    loop {
        let first = rest.split_whitespace().next().unwrap_or("");
        match first.to_ascii_lowercase().as_str() {
            "lock" => {
                has_lock = true;
                rest = rest[first.len()..].trim();
            }
            "rep" | "repe" | "repz" => {
                has_rep = true;
                rest = rest[first.len()..].trim();
            }
            "repne" | "repnz" => {
                has_repne = true;
                rest = rest[first.len()..].trim();
            }
            _ => break,
        }
    }

    let (raw_mnem, ops_str) = match rest.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((m, r)) => (m.to_ascii_lowercase(), r.trim()),
        None => (rest.to_ascii_lowercase(), ""),
    };

    // Parse operands
    let mut ops = Vec::new();
    if !ops_str.is_empty() {
        for part in split_outside_quotes(ops_str, ',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            ops.push(parse_x86_operand(p, att)?);
        }
    }

    // Handle AT&T syntax suffix and reversed operand order.
    // In AT&T syntax, mnemonics like `movq` can refer to either the SSE/MMX
    // `movq` instruction OR `mov` with a 64-bit size suffix, so we collect
    // candidate `(mnemonic, size_hint)` pairs and try both.
    let mut mnem_attempts: Vec<(String, Option<u32>)> = Vec::new();
    if att {
        if ops.len() >= 2 {
            ops.reverse();
        }
        match raw_mnem.as_str() {
            "movsbw" | "movsbl" | "movsbq" => mnem_attempts.push(("movsx".into(), Some(1))),
            "movswl" | "movswq" => mnem_attempts.push(("movsx".into(), Some(2))),
            "movslq" => mnem_attempts.push(("movsxd".into(), Some(4))),
            "movzbw" | "movzbl" | "movzbq" => mnem_attempts.push(("movzx".into(), Some(1))),
            "movzwl" | "movzwq" => mnem_attempts.push(("movzx".into(), Some(2))),
            "retq" | "retl" => mnem_attempts.push(("ret".into(), None)),
            "callq" | "calll" => mnem_attempts.push(("call".into(), None)),
            "jmpq" | "jmpl" => mnem_attempts.push(("jmp".into(), None)),
            "pushq" | "pushl" => mnem_attempts.push((
                "push".into(),
                Some(if raw_mnem.ends_with('q') { 8 } else { 4 }),
            )),
            "popq" | "popl" => mnem_attempts.push((
                "pop".into(),
                Some(if raw_mnem.ends_with('q') { 8 } else { 4 }),
            )),
            _ => {
                let idx = mnemonic_index();
                let canon = canonical_x86_mnemonic(&raw_mnem);
                if idx.contains_key(canon) {
                    mnem_attempts.push((canon.into(), None));
                }
                if raw_mnem.len() > 2 {
                    let (stem, suf) = raw_mnem.split_at(raw_mnem.len() - 1);
                    let stem_c = canonical_x86_mnemonic(stem);
                    if idx.contains_key(stem_c) && matches!(suf, "b" | "w" | "l" | "q") {
                        let sz = match suf {
                            "b" => 1,
                            "w" => 2,
                            "l" => 4,
                            _ => 8,
                        };
                        mnem_attempts.push((stem_c.into(), Some(sz)));
                    }
                }
                if mnem_attempts.is_empty() {
                    mnem_attempts.push((canon.into(), None));
                }
            }
        }
    } else {
        mnem_attempts.push((canonical_x86_mnemonic(&raw_mnem).into(), None));
    }

    // Special case: `int 3` -> `int3` (0xCC)
    if mnem_attempts.iter().any(|(m, _)| m == "int")
        && ops.len() == 1
        && matches!(ops[0], X86Op::Imm(3))
    {
        return Ok(vec![0xCC]);
    }

    let idx = mnemonic_index();
    let mut found_any_mnemonic = false;
    let mut best: Option<(i32, Vec<u8>)> = None;

    for (mnem_owned, att_size_hint) in &mnem_attempts {
        let Some(candidates) = idx.get(mnem_owned) else {
            continue;
        };
        found_any_mnemonic = true;
        let mut try_ops = ops.clone();
        if let Some(sz) = att_size_hint {
            for op in &mut try_ops {
                if let X86Op::Mem { size_bytes, .. } = op
                    && size_bytes.is_none()
                {
                    *size_bytes = Some(*sz);
                }
            }
        }
        for &code in candidates {
            let info = code.op_code();
            if (bitness == 64 && !info.mode64()) || (bitness == 32 && !info.mode32()) {
                continue;
            }
            if info.op_count() as usize != try_ops.len() {
                continue;
            }
            let Some((instr, score)) = build_x86_instruction(
                code,
                bitness,
                &try_ops,
                ip,
                labels,
                first_pass,
                has_lock,
                has_rep,
                has_repne,
            ) else {
                continue;
            };
            let mut enc = Encoder::new(bitness);
            if enc.encode(&instr, ip).is_ok() {
                let bytes = enc.take_buffer();
                let total_score = score + (bytes.len() as i32) * 10;
                if best.as_ref().is_none_or(|(s, _)| total_score < *s) {
                    best = Some((total_score, bytes));
                }
            }
        }
    }

    if !found_any_mnemonic {
        return Err(format!("unknown x86 mnemonic `{raw_mnem}`"));
    }

    best.map(|(_, b)| b)
        .ok_or_else(|| format!("no matching x86-{bitness} encoding for `{stmt}`"))
}

#[allow(clippy::too_many_arguments)]
fn build_x86_instruction(
    code: Code,
    bitness: u32,
    ops: &[X86Op],
    ip: u64,
    labels: &HashMap<String, u64>,
    first_pass: bool,
    has_lock: bool,
    has_rep: bool,
    has_repne: bool,
) -> Option<(Instruction, i32)> {
    let info = code.op_code();
    let mut score: i32 = match info.encoding() {
        EncodingKind::Legacy => 0,
        EncodingKind::VEX => 5,
        EncodingKind::EVEX => 10,
        _ => 15,
    };

    // Match each operand and collect arguments for Instruction construction.
    let mut instr = Instruction::default();
    instr.set_code(code);
    if has_lock {
        instr.set_has_lock_prefix(true);
    }
    if has_rep {
        instr.set_has_rep_prefix(true);
    }
    if has_repne {
        instr.set_has_repne_prefix(true);
    }

    for (i, op) in ops.iter().enumerate() {
        let kind = info.op_kind(i as u32);
        match op {
            X86Op::Reg(r) => {
                if !reg_matches_kind(*r, kind) {
                    return None;
                }
                instr.set_op_kind(i as u32, iced_x86::OpKind::Register);
                instr.set_op_register(i as u32, *r);
            }
            X86Op::Mem {
                size_bytes,
                segment,
                base,
                index,
                scale,
                disp,
                label,
            } => {
                if !mem_matches_kind(*size_bytes, kind) {
                    return None;
                }
                let mut final_disp = *disp;
                let mut final_base = *base;
                if let Some(lbl) = label {
                    let target = if let Some(&addr) = labels.get(lbl) {
                        addr
                    } else if first_pass {
                        ip.wrapping_add(0x1000)
                    } else {
                        return None;
                    };
                    if *base == Register::RIP || *base == Register::EIP {
                        final_disp = target.wrapping_add(*disp as u64) as i64;
                    } else if *base == Register::None && *index == Register::None {
                        if bitness == 64 {
                            final_base = Register::RIP;
                            final_disp = target.wrapping_add(*disp as u64) as i64;
                        } else {
                            final_disp = target.wrapping_add(*disp as u64) as i64;
                        }
                    } else {
                        final_disp = target.wrapping_add(*disp as u64) as i64;
                    }
                }
                let mem = if final_base == Register::RIP || final_base == Register::EIP {
                    MemoryOperand::with_base_displ(final_base, final_disp)
                } else {
                    let displ_size = if final_disp == 0
                        && (final_base != Register::None || *index != Register::None)
                    {
                        0
                    } else {
                        1
                    };
                    MemoryOperand::new(final_base, *index, *scale, final_disp, displ_size, false, *segment)
                };
                if !apply_mem_to_instr(&mut instr, i as u32, mem, bitness) {
                    return None;
                }
            }
            X86Op::Imm(v) => {
                if !apply_imm_to_instr(&mut instr, i as u32, *v, kind, ip, &mut score) {
                    return None;
                }
            }
            X86Op::Label(lbl) => {
                let target = if let Some(&addr) = labels.get(lbl) {
                    addr
                } else if first_pass {
                    ip.wrapping_add(0x1000)
                } else {
                    return None;
                };
                if !apply_branch_or_imm(&mut instr, i as u32, target, kind, ip, first_pass, &mut score) {
                    return None;
                }
            }
        }
    }

    Some((instr, score))
}

fn apply_mem_to_instr(instr: &mut Instruction, op_idx: u32, mem: MemoryOperand, bitness: u32) -> bool {
    instr.set_op_kind(op_idx, iced_x86::OpKind::Memory);
    instr.set_memory_base(mem.base);
    instr.set_memory_index(mem.index);
    if mem.scale != 0 {
        instr.set_memory_index_scale(mem.scale);
    }
    instr.set_memory_displacement64(mem.displacement as u64);
    let displ_size = if mem.base == Register::RIP || mem.base == Register::EIP {
        if bitness == 64 { 8 } else { 4 }
    } else if mem.base == Register::None && mem.index == Register::None {
        4
    } else if mem.displacement == 0 {
        0
    } else if i8::try_from(mem.displacement).is_ok() {
        1
    } else {
        4
    };
    instr.set_memory_displ_size(displ_size);
    if mem.segment_prefix != Register::None {
        instr.set_segment_prefix(mem.segment_prefix);
    }
    true
}

fn apply_imm_to_instr(
    instr: &mut Instruction,
    op_idx: u32,
    v: i128,
    kind: OpCodeOperandKind,
    ip: u64,
    score: &mut i32,
) -> bool {
    use iced_x86::OpKind;
    match kind {
        OpCodeOperandKind::imm8_const_1 => {
            if v != 1 {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate8);
            instr.set_immediate8(1);
            *score -= 5;
            true
        }
        OpCodeOperandKind::imm8 => {
            if !(-128..=255).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate8);
            instr.set_immediate8(v as u8);
            true
        }
        OpCodeOperandKind::imm8sex16 => {
            if !(-128..=127).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate8to16);
            instr.set_immediate8to16(v as i16);
            *score -= 2;
            true
        }
        OpCodeOperandKind::imm8sex32 => {
            if !(-128..=127).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate8to32);
            instr.set_immediate8to32(v as i32);
            *score -= 2;
            true
        }
        OpCodeOperandKind::imm8sex64 => {
            if !(-128..=127).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate8to64);
            instr.set_immediate8to64(v as i64);
            *score -= 2;
            true
        }
        OpCodeOperandKind::imm16 => {
            if !(-32768..=65535).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate16);
            instr.set_immediate16(v as u16);
            true
        }
        OpCodeOperandKind::imm32 => {
            if !(i32::MIN as i128..=u32::MAX as i128).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate32);
            instr.set_immediate32(v as u32);
            true
        }
        OpCodeOperandKind::imm32sex64 => {
            if !(i32::MIN as i128..=i32::MAX as i128).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate32to64);
            instr.set_immediate32to64(v as i64);
            *score -= 1;
            true
        }
        OpCodeOperandKind::imm64 => {
            if !(i64::MIN as i128..=u64::MAX as i128).contains(&v) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::Immediate64);
            instr.set_immediate64(v as u64);
            *score += 2;
            true
        }
        OpCodeOperandKind::br32_1 | OpCodeOperandKind::br64_1 | OpCodeOperandKind::br32_4 | OpCodeOperandKind::br64_4 => {
            apply_branch_or_imm(instr, op_idx, v as u64, kind, ip, false, score)
        }
        _ => false,
    }
}

fn apply_branch_or_imm(
    instr: &mut Instruction,
    op_idx: u32,
    target: u64,
    kind: OpCodeOperandKind,
    ip: u64,
    first_pass: bool,
    score: &mut i32,
) -> bool {
    use iced_x86::OpKind;
    match kind {
        OpCodeOperandKind::br32_1 => {
            if first_pass {
                return false;
            }
            let diff = target.wrapping_sub(ip.wrapping_add(2)) as i64;
            if !(-128..=127).contains(&diff) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::NearBranch32);
            instr.set_near_branch32(target as u32);
            *score -= 3;
            true
        }
        OpCodeOperandKind::br64_1 => {
            if first_pass {
                return false;
            }
            let diff = target.wrapping_sub(ip.wrapping_add(2)) as i64;
            if !(-128..=127).contains(&diff) {
                return false;
            }
            instr.set_op_kind(op_idx, OpKind::NearBranch64);
            instr.set_near_branch64(target);
            *score -= 3;
            true
        }
        OpCodeOperandKind::br32_4 => {
            instr.set_op_kind(op_idx, OpKind::NearBranch32);
            instr.set_near_branch32(target as u32);
            true
        }
        OpCodeOperandKind::br64_4 => {
            instr.set_op_kind(op_idx, OpKind::NearBranch64);
            instr.set_near_branch64(target);
            true
        }
        // Allow loading a label's address as an immediate (e.g. `mov rax, label`)
        OpCodeOperandKind::imm32 | OpCodeOperandKind::imm32sex64 | OpCodeOperandKind::imm64 => {
            apply_imm_to_instr(instr, op_idx, target as i128, kind, ip, score)
        }
        _ => false,
    }
}

fn reg_matches_kind(r: Register, kind: OpCodeOperandKind) -> bool {
    use OpCodeOperandKind as K;
    match kind {
        K::r8_reg | K::r8_opcode | K::r8_or_mem => r.is_gpr8(),
        K::r16_reg | K::r16_opcode | K::r16_or_mem | K::r16_rm | K::r16_reg_mem => r.is_gpr16(),
        K::r32_reg | K::r32_opcode | K::r32_or_mem | K::r32_rm | K::r32_reg_mem | K::r32_vvvv => {
            r.is_gpr32()
        }
        K::r64_reg | K::r64_opcode | K::r64_or_mem | K::r64_rm | K::r64_reg_mem | K::r64_vvvv => {
            r.is_gpr64()
        }
        K::al => r == Register::AL,
        K::cl => r == Register::CL,
        K::ax => r == Register::AX,
        K::dx => r == Register::DX,
        K::eax => r == Register::EAX,
        K::rax => r == Register::RAX,
        K::es => r == Register::ES,
        K::cs => r == Register::CS,
        K::ss => r == Register::SS,
        K::ds => r == Register::DS,
        K::fs => r == Register::FS,
        K::gs => r == Register::GS,
        K::seg_reg => r.is_segment_register(),
        K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 | K::xmm_or_mem => {
            r.is_xmm()
        }
        K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 | K::ymm_or_mem => {
            r.is_ymm()
        }
        K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmm_or_mem => r.is_zmm(),
        K::mm_reg | K::mm_rm | K::mm_or_mem => r.is_mm(),
        K::st0 => r == Register::ST0,
        K::sti_opcode => r.is_st(),
        _ => false,
    }
}

fn mem_matches_kind(size_hint: Option<u32>, kind: OpCodeOperandKind) -> bool {
    use OpCodeOperandKind as K;
    let expected: Option<u32> = match kind {
        K::r8_or_mem => Some(1),
        K::r16_or_mem => Some(2),
        K::r32_or_mem => Some(4),
        K::r64_or_mem => Some(8),
        K::xmm_or_mem => Some(16),
        K::ymm_or_mem => Some(32),
        K::zmm_or_mem => Some(64),
        K::mm_or_mem => Some(8),
        K::mem | K::mem_offs => None,
        _ => return false,
    };
    match (size_hint, expected) {
        (Some(h), Some(e)) => h == e,
        _ => true,
    }
}

fn parse_x86_operand(raw: &str, att: bool) -> Result<X86Op, String> {
    let s = raw.trim();
    if att {
        // AT&T immediate: `$123` or `$label`
        if let Some(imm) = s.strip_prefix('$') {
            return match parse_int(imm) {
                Ok(v) => Ok(X86Op::Imm(v)),
                Err(_) => Ok(X86Op::Label(imm.trim().to_string())),
            };
        }
        // AT&T indirect branch `*...`
        let s = s.strip_prefix('*').unwrap_or(s).trim();
        // AT&T register `%rax`
        if let Some(reg_name) = s.strip_prefix('%')
            && !reg_name.contains(':')
            && let Some(r) = parse_x86_reg(reg_name)
        {
            return Ok(X86Op::Reg(r));
        }
        // AT&T memory: `[%seg:]disp(base,index,scale)`
        if s.contains('(') && s.ends_with(')') {
            return parse_att_mem(s);
        }
    }

    // Intel register
    if !att && let Some(r) = parse_x86_reg(s) {
        return Ok(X86Op::Reg(r));
    }

    // Intel memory operand: `[size_ptr] [seg:][expr]`
    if s.contains('[') && s.ends_with(']') {
        return parse_intel_mem(s);
    }

    // Integer literal
    if let Ok(v) = parse_int(s) {
        return Ok(X86Op::Imm(v));
    }

    // Label
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
    {
        return Ok(X86Op::Label(s.to_string()));
    }

    Err(format!("cannot parse x86 operand `{raw}`"))
}

fn parse_intel_mem(raw: &str) -> Result<X86Op, String> {
    let open = raw.find('[').ok_or("missing `[`")?;
    let prefix = raw[..open].trim();
    let inner = raw[open + 1..raw.len() - 1].trim();

    let mut size_bytes = None;
    let mut segment = Register::None;

    for tok in prefix.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        let lower = lower.as_str();
        if let Some(seg) = lower.strip_suffix(':') {
            segment = parse_x86_reg(seg).ok_or_else(|| format!("unknown segment `{seg}`"))?;
            continue;
        }
        match lower {
            "byte" => size_bytes = Some(1),
            "word" => size_bytes = Some(2),
            "dword" => size_bytes = Some(4),
            "qword" => size_bytes = Some(8),
            "tbyte" | "tword" => size_bytes = Some(10),
            "oword" | "xmmword" => size_bytes = Some(16),
            "ymmword" => size_bytes = Some(32),
            "zmmword" => size_bytes = Some(64),
            "ptr" => {}
            _ => return Err(format!("unknown memory prefix `{tok}`")),
        }
    }

    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1u32;
    let mut disp = 0i64;
    let mut label = None;

    // Split `inner` into signed terms by `+` and `-`
    for (sign, term) in split_signed_terms(inner) {
        let t = term.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = t.split_once('*') {
            let (reg_s, sc_s) = if parse_x86_reg(lhs.trim()).is_some() {
                (lhs.trim(), rhs.trim())
            } else {
                (rhs.trim(), lhs.trim())
            };
            let r = parse_x86_reg(reg_s)
                .ok_or_else(|| format!("invalid scaled index register `{reg_s}`"))?;
            let sc = parse_int(sc_s)? as u32;
            if !matches!(sc, 1 | 2 | 4 | 8) {
                return Err(format!("invalid scale `{sc}` (must be 1, 2, 4, or 8)"));
            }
            index = r;
            scale = sc;
        } else if let Some(r) = parse_x86_reg(t) {
            if sign < 0 {
                return Err("cannot subtract register in memory operand".into());
            }
            if base == Register::None {
                base = r;
            } else if index == Register::None {
                index = r;
                scale = 1;
            } else {
                return Err("too many registers in memory operand".into());
            }
        } else if let Ok(v) = parse_int(t) {
            disp = disp.wrapping_add((sign as i64).wrapping_mul(v as i64));
        } else {
            label = Some(t.to_string());
        }
    }

    Ok(X86Op::Mem {
        size_bytes,
        segment,
        base,
        index,
        scale,
        disp,
        label,
    })
}

fn parse_att_mem(raw: &str) -> Result<X86Op, String> {
    let mut s = raw.trim();
    let mut segment = Register::None;
    if let Some((seg_part, rest)) = s.split_once(':') {
        let seg_name = seg_part.trim().trim_start_matches('%');
        segment = parse_x86_reg(seg_name).ok_or_else(|| format!("unknown segment `{seg_part}`"))?;
        s = rest.trim();
    }
    let open = s.find('(').ok_or("missing `(`")?;
    let disp_str = s[..open].trim();
    let inside = &s[open + 1..s.len() - 1];

    let mut disp = 0i64;
    let mut label = None;
    if !disp_str.is_empty() {
        if let Ok(v) = parse_int(disp_str) {
            disp = v as i64;
        } else {
            label = Some(disp_str.to_string());
        }
    }

    let parts: Vec<&str> = inside.split(',').map(|p| p.trim()).collect();
    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1u32;

    if let Some(b) = parts.first()
        && !b.is_empty()
    {
        let name = b.trim_start_matches('%');
        base = parse_x86_reg(name).ok_or_else(|| format!("unknown base register `{b}`"))?;
    }
    if let Some(ix) = parts.get(1)
        && !ix.is_empty()
    {
        let name = ix.trim_start_matches('%');
        index = parse_x86_reg(name).ok_or_else(|| format!("unknown index register `{ix}`"))?;
    }
    if let Some(sc) = parts.get(2)
        && !sc.is_empty()
    {
        scale = parse_int(sc)? as u32;
    }

    Ok(X86Op::Mem {
        size_bytes: None,
        segment,
        base,
        index,
        scale,
        disp,
        label,
    })
}

fn split_signed_terms(s: &str) -> Vec<(i32, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut sign = 1i32;
    for c in s.chars() {
        if c == '+' || c == '-' {
            if !cur.trim().is_empty() {
                out.push((sign, std::mem::take(&mut cur)));
            }
            sign = if c == '-' { -1 } else { 1 };
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push((sign, cur));
    }
    out
}

fn parse_x86_reg(name: &str) -> Option<Register> {
    let lower = name.trim().to_ascii_lowercase();
    let r = match lower.as_str() {
        // 64-bit
        "rax" => Register::RAX,
        "rcx" => Register::RCX,
        "rdx" => Register::RDX,
        "rbx" => Register::RBX,
        "rsp" => Register::RSP,
        "rbp" => Register::RBP,
        "rsi" => Register::RSI,
        "rdi" => Register::RDI,
        "r8" => Register::R8,
        "r9" => Register::R9,
        "r10" => Register::R10,
        "r11" => Register::R11,
        "r12" => Register::R12,
        "r13" => Register::R13,
        "r14" => Register::R14,
        "r15" => Register::R15,
        // 32-bit
        "eax" => Register::EAX,
        "ecx" => Register::ECX,
        "edx" => Register::EDX,
        "ebx" => Register::EBX,
        "esp" => Register::ESP,
        "ebp" => Register::EBP,
        "esi" => Register::ESI,
        "edi" => Register::EDI,
        "r8d" => Register::R8D,
        "r9d" => Register::R9D,
        "r10d" => Register::R10D,
        "r11d" => Register::R11D,
        "r12d" => Register::R12D,
        "r13d" => Register::R13D,
        "r14d" => Register::R14D,
        "r15d" => Register::R15D,
        // 16-bit
        "ax" => Register::AX,
        "cx" => Register::CX,
        "dx" => Register::DX,
        "bx" => Register::BX,
        "sp" => Register::SP,
        "bp" => Register::BP,
        "si" => Register::SI,
        "di" => Register::DI,
        "r8w" => Register::R8W,
        "r9w" => Register::R9W,
        "r10w" => Register::R10W,
        "r11w" => Register::R11W,
        "r12w" => Register::R12W,
        "r13w" => Register::R13W,
        "r14w" => Register::R14W,
        "r15w" => Register::R15W,
        // 8-bit
        "al" => Register::AL,
        "cl" => Register::CL,
        "dl" => Register::DL,
        "bl" => Register::BL,
        "ah" => Register::AH,
        "ch" => Register::CH,
        "dh" => Register::DH,
        "bh" => Register::BH,
        "spl" => Register::SPL,
        "bpl" => Register::BPL,
        "sil" => Register::SIL,
        "dil" => Register::DIL,
        "r8b" => Register::R8L,
        "r9b" => Register::R9L,
        "r10b" => Register::R10L,
        "r11b" => Register::R11L,
        "r12b" => Register::R12L,
        "r13b" => Register::R13L,
        "r14b" => Register::R14L,
        "r15b" => Register::R15L,
        // Special / segment
        "rip" => Register::RIP,
        "eip" => Register::EIP,
        "es" => Register::ES,
        "cs" => Register::CS,
        "ss" => Register::SS,
        "ds" => Register::DS,
        "fs" => Register::FS,
        "gs" => Register::GS,
        // x87
        "st" | "st0" | "st(0)" => Register::ST0,
        "st1" | "st(1)" => Register::ST1,
        "st2" | "st(2)" => Register::ST2,
        "st3" | "st(3)" => Register::ST3,
        "st4" | "st(4)" => Register::ST4,
        "st5" | "st(5)" => Register::ST5,
        "st6" | "st(6)" => Register::ST6,
        "st7" | "st(7)" => Register::ST7,
        // XMM
        "xmm0" => Register::XMM0,
        "xmm1" => Register::XMM1,
        "xmm2" => Register::XMM2,
        "xmm3" => Register::XMM3,
        "xmm4" => Register::XMM4,
        "xmm5" => Register::XMM5,
        "xmm6" => Register::XMM6,
        "xmm7" => Register::XMM7,
        "xmm8" => Register::XMM8,
        "xmm9" => Register::XMM9,
        "xmm10" => Register::XMM10,
        "xmm11" => Register::XMM11,
        "xmm12" => Register::XMM12,
        "xmm13" => Register::XMM13,
        "xmm14" => Register::XMM14,
        "xmm15" => Register::XMM15,
        // YMM
        "ymm0" => Register::YMM0,
        "ymm1" => Register::YMM1,
        "ymm2" => Register::YMM2,
        "ymm3" => Register::YMM3,
        "ymm4" => Register::YMM4,
        "ymm5" => Register::YMM5,
        "ymm6" => Register::YMM6,
        "ymm7" => Register::YMM7,
        "ymm8" => Register::YMM8,
        "ymm9" => Register::YMM9,
        "ymm10" => Register::YMM10,
        "ymm11" => Register::YMM11,
        "ymm12" => Register::YMM12,
        "ymm13" => Register::YMM13,
        "ymm14" => Register::YMM14,
        "ymm15" => Register::YMM15,
        // MMX
        "mm0" => Register::MM0,
        "mm1" => Register::MM1,
        "mm2" => Register::MM2,
        "mm3" => Register::MM3,
        "mm4" => Register::MM4,
        "mm5" => Register::MM5,
        "mm6" => Register::MM6,
        "mm7" => Register::MM7,
        _ => return None,
    };
    Some(r)
}

// ---------------------------------------------------------------------------
// AArch64 Built-in Assembler (driven directly by isa/arm64.isa)
// ---------------------------------------------------------------------------

static ARM64_ISA: OnceLock<crate::isa_asm::IsaAssembler> = OnceLock::new();

fn arm64_isa() -> &'static crate::isa_asm::IsaAssembler {
    ARM64_ISA.get_or_init(|| {
        crate::isa_asm::IsaAssembler::parse(include_str!("../isa/arm64.isa"))
            .expect("valid isa/arm64.isa")
    })
}

fn assemble_aarch64(code: &str, base_address: u64) -> Result<Vec<u8>, String> {
    arm64_isa().assemble(code, base_address, true)
}

// ---------------------------------------------------------------------------
// ARM32 Built-in Assembler (common instructions)
// ---------------------------------------------------------------------------

fn assemble_arm32(code: &str, base_address: u64) -> Result<Vec<u8>, String> {
    let stmts = split_statements(code, false);
    let mut labels = HashMap::new();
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
            let word = encode_arm32_stmt(&st.text, ip, &labels, pass == 0)
                .map_err(|e| format!("line {} (`{}`): {e}", st.line, st.text))?;
            out.extend_from_slice(&word.to_le_bytes());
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

fn parse_imm_hash(s: &str) -> Result<i128, String> {
    parse_int(s.trim().trim_start_matches('#'))
}

fn parse_arm_reg(s: &str) -> Option<u32> {
    match s.trim().to_ascii_lowercase().as_str() {
        "r0" => Some(0), "r1" => Some(1), "r2" => Some(2), "r3" => Some(3),
        "r4" => Some(4), "r5" => Some(5), "r6" => Some(6), "r7" => Some(7),
        "r8" => Some(8), "r9" => Some(9), "r10" => Some(10), "r11" | "fp" => Some(11),
        "r12" | "ip" => Some(12), "r13" | "sp" => Some(13), "r14" | "lr" => Some(14),
        "r15" | "pc" => Some(15),
        _ => None,
    }
}

fn encode_arm_imm12(v: u32) -> Option<u32> {
    for rot in 0..16u32 {
        let rotated = v.rotate_left(rot * 2);
        if rotated <= 0xff {
            return Some((rot << 8) | rotated);
        }
    }
    None
}

fn encode_arm32_stmt(
    stmt: &str,
    ip: u64,
    labels: &HashMap<String, u64>,
    first_pass: bool,
) -> Result<u32, String> {
    let (mnem, rest) = match stmt.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((m, r)) => (m.to_ascii_lowercase(), r.trim()),
        None => (stmt.to_ascii_lowercase(), ""),
    };
    let ops: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        split_outside_quotes(rest, ',')
            .into_iter()
            .map(|s| s.trim().to_string())
            .collect()
    };
    let cond = 0xeu32 << 28; // AL
    match mnem.as_str() {
        "nop" => Ok(0xe1a0_0000),
        "bx" => {
            let rm = parse_arm_reg(ops.first().ok_or("missing register")?).ok_or("expected reg")?;
            Ok(cond | 0x012f_ff10 | rm)
        }
        "b" | "bl" => {
            let lbl = ops.first().ok_or("missing target")?;
            let off = if let Some(&addr) = labels.get(lbl) {
                (addr as i64) - (ip as i64 + 8)
            } else if first_pass {
                0
            } else {
                return Err(format!("unknown label `{lbl}`"));
            };
            let imm24 = ((off >> 2) as u32) & 0x00ff_ffff;
            let l = if mnem == "bl" { 1u32 << 24 } else { 0 };
            Ok(cond | 0x0a00_0000 | l | imm24)
        }
        "mov" | "mvn" => {
            if ops.len() != 2 {
                return Err("expected 2 operands".into());
            }
            let rd = parse_arm_reg(&ops[0]).ok_or("expected rd")?;
            let opcode = if mnem == "mov" { 13u32 << 21 } else { 15u32 << 21 };
            if let Some(rm) = parse_arm_reg(&ops[1]) {
                Ok(cond | opcode | (rd << 12) | rm)
            } else {
                let imm = parse_imm_hash(&ops[1])? as u32;
                let enc = encode_arm_imm12(imm).ok_or("ARM immediate cannot be encoded")?;
                Ok(cond | (1 << 25) | opcode | (rd << 12) | enc)
            }
        }
        "add" | "sub" | "and" | "orr" | "eor" => {
            if ops.len() != 3 {
                return Err("expected 3 operands".into());
            }
            let rd = parse_arm_reg(&ops[0]).ok_or("expected rd")?;
            let rn = parse_arm_reg(&ops[1]).ok_or("expected rn")?;
            let opcode = match mnem.as_str() {
                "and" => 0u32 << 21,
                "eor" => 1u32 << 21,
                "sub" => 2u32 << 21,
                "add" => 4u32 << 21,
                _ => 12u32 << 21,
            };
            if let Some(rm) = parse_arm_reg(&ops[2]) {
                Ok(cond | opcode | (rn << 16) | (rd << 12) | rm)
            } else {
                let imm = parse_imm_hash(&ops[2])? as u32;
                let enc = encode_arm_imm12(imm).ok_or("ARM immediate cannot be encoded")?;
                Ok(cond | (1 << 25) | opcode | (rn << 16) | (rd << 12) | enc)
            }
        }
        "mul" => {
            if ops.len() != 3 {
                return Err("expected 3 operands".into());
            }
            let rd = parse_arm_reg(&ops[0]).ok_or("expected rd")?;
            let rm = parse_arm_reg(&ops[1]).ok_or("expected rm")?;
            let rs = parse_arm_reg(&ops[2]).ok_or("expected rs")?;
            Ok(cond | (rd << 16) | (rs << 8) | 0x90 | rm)
        }
        "cmp" => {
            if ops.len() != 2 {
                return Err("expected 2 operands".into());
            }
            let rn = parse_arm_reg(&ops[0]).ok_or("expected rn")?;
            if let Some(rm) = parse_arm_reg(&ops[1]) {
                Ok(cond | (10 << 21) | (1 << 20) | (rn << 16) | rm)
            } else {
                let imm = parse_imm_hash(&ops[1])? as u32;
                let enc = encode_arm_imm12(imm).ok_or("ARM immediate cannot be encoded")?;
                Ok(cond | (1 << 25) | (10 << 21) | (1 << 20) | (rn << 16) | enc)
            }
        }
        _ => Err(format!("unsupported ARM32 instruction `{mnem}`")),
    }
}

// ---------------------------------------------------------------------------
// MIPS32 Built-in Assembler (driven directly by isa/mips.isa)
// ---------------------------------------------------------------------------

static MIPS_ISA: OnceLock<crate::isa_asm::IsaAssembler> = OnceLock::new();

fn mips_isa() -> &'static crate::isa_asm::IsaAssembler {
    MIPS_ISA.get_or_init(|| {
        crate::isa_asm::IsaAssembler::parse(include_str!("../isa/mips.isa"))
            .expect("valid isa/mips.isa")
    })
}

fn assemble_mips(code: &str, base_address: u64) -> Result<Vec<u8>, String> {
    mips_isa().assemble(code, base_address, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_64_intel_and_att_assemble() {
        let intel = assemble(
            Arch::X86_64,
            "intel",
            "mov rax, rdi\nimul rax, rax\nadd rax, rsi\nret",
            0x401000,
        )
        .unwrap();
        assert_eq!(intel, vec![0x48, 0x89, 0xf8, 0x48, 0x0f, 0xaf, 0xc0, 0x48, 0x01, 0xf0, 0xc3]);

        let att = assemble(
            Arch::X86_64,
            "att",
            "movq %rdi, %rax\nimulq %rax, %rax\naddq %rsi, %rax\nretq",
            0x401000,
        )
        .unwrap();
        assert_eq!(att, intel);
    }

    #[test]
    fn x86_64_labels_branches_and_memory() {
        let code = "
            xor eax, eax
            mov ecx, 5
        loop:
            add eax, ecx
            dec ecx
            jnz loop
            ret
        ";
        let bytes = assemble(Arch::X86_64, "intel", code, 0x401000).unwrap();
        assert!(!bytes.is_empty());
        assert_eq!(*bytes.last().unwrap(), 0xc3);

        // Memory operand + semicolon comments
        let mem = assemble(
            Arch::X86_64,
            "intel",
            "mov qword ptr [rsp - 8], rdi ; save arg\nmov rax, [rsp - 8]\nret",
            0x401000,
        )
        .unwrap();
        assert!(!mem.is_empty());
        assert_eq!(*mem.last().unwrap(), 0xc3);
    }

    #[test]
    fn x86_32_and_other_arches_assemble() {
        let x86 = assemble(Arch::X86, "intel", "mov eax, [esp + 4]\nadd eax, 1\nret", 0x401000).unwrap();
        assert!(!x86.is_empty());

        let a64 = assemble(
            Arch::Aarch64,
            "intel",
            "mul x0, x0, x0\nadd x0, x0, x1\nret",
            0x401000,
        )
        .unwrap();
        assert_eq!(a64.len(), 12);

        let arm = assemble(Arch::Arm, "intel", "add r0, r0, r1\nbx lr", 0x401000).unwrap();
        assert_eq!(arm.len(), 8);

        let mips = assemble(Arch::Mips, "intel", "addu $v0, $a0, $a1\njr $ra\nnop", 0x401000).unwrap();
        assert_eq!(mips.len(), 12);
    }

    #[test]
    fn mips_isa_driven_assembler_covers_full_isa() {
        let code = "
            li $t0, 42
            move $v0, $t0
            lw $t1, 8($sp)
            lw $t2, ($sp)
            add.d $f0, $f2, $f4
            c.eq.s $f0, $f2
            madd.s $f0, $f2, $f4, $f6
            ext $t0, $t1, 4, 8
            ins $t0, $t1, 4, 8
            clz $t0, $t1
            wsbh $t0, $t1
        loop:
            addiu $t0, $t0, -1
            bnez $t0, loop
            nop
            jr $ra
            nop
        ";
        let bytes = assemble(Arch::Mips, "intel", code, 0x401000).unwrap();
        assert_eq!(bytes.len(), 16 * 4);

        // Verify round-trip: assemble + disassemble through Kire's full MIPS pipeline.
        let r = crate::db::run::assemble_asm(&serde_json::json!({
            "arch": "mips",
            "mode": "asm",
            "code": code
        }))
        .unwrap();
        let dis = r["disasm"].as_array().unwrap();
        assert_eq!(dis.len(), 16);
        assert!(dis[0]["text"].as_str().unwrap().contains("li") && dis[0]["text"].as_str().unwrap().contains("t0,42"));
        assert!(dis[4]["text"].as_str().unwrap().contains("add.d") && dis[4]["text"].as_str().unwrap().contains("$f0,$f2,$f4"));
        assert!(dis[5]["text"].as_str().unwrap().contains("c.eq.s") && dis[5]["text"].as_str().unwrap().contains("$f0,$f2"));
        assert!(dis[7]["text"].as_str().unwrap().contains("ext") && dis[7]["text"].as_str().unwrap().contains("t0,t1,0x4,0x8"));
    }

    #[test]
    fn arm64_isa_driven_assembler_round_trip() {
        let code = "
            stp x29, x30, [sp, #-16]!
            mov x29, sp
            add x0, x0, #16
            add x1, x0, x1, lsl #3
            and x2, x1, #0xff
            ldr x3, [sp, #8]
            ldr w4, [sp], #16
            adr x5, done
            csel x0, x1, x2, eq
            cset w6, ne
            fadd d0, d1, d2
            mrs x7, tpidr_el0
            dmb ish
            cbz x0, done
            b.ne done
        done:
            ldp x29, x30, [sp], #16
            ret
        ";
        let r = crate::db::run::assemble_asm(&serde_json::json!({
            "arch": "aarch64",
            "mode": "asm",
            "code": code
        }))
        .unwrap();
        let dis = r["disasm"].as_array().unwrap();
        assert_eq!(dis.len(), 17);
        assert!(dis[0]["text"].as_str().unwrap().contains("stp"), "got: {:?}", dis[0]);
        assert!(dis[4]["text"].as_str().unwrap().contains("and"), "got: {:?}", dis[4]);
        assert!(dis[7]["text"].as_str().unwrap().contains("adr"), "got: {:?}", dis[7]);
        assert!(dis[8]["text"].as_str().unwrap().contains("csel"), "got: {:?}", dis[8]);
        assert!(dis[10]["text"].as_str().unwrap().contains("fadd"), "got: {:?}", dis[10]);
        assert!(dis[11]["text"].as_str().unwrap().contains("mrs"), "got: {:?}", dis[11]);
        assert!(dis[16]["text"].as_str().unwrap().contains("ret"), "got: {:?}", dis[16]);
    }
}
