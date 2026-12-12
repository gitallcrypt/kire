//! YARA rule generator from any function's machine code (`db yara FUNCTION`,
//! HTTP `GET /api/function/{id}/yara`, MCP `yara_rule`).
//!
//! Decodes instructions and masks relocatable addresses, RIP-relative
//! displacements, branch targets, and pointer-sized immediates with `??`
//! wildcards so the rule matches across rebases and minor rebuilds without
//! false-matching unrelated binaries.

use std::fmt::Write as _;

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::model::{Arch, Obj};

use super::e;

/// Generate a YARA rule for function `func_id`, using up to `max_bytes` bytes.
pub fn generate_for_function(
    conn: &Connection,
    func_id: i64,
    max_bytes: usize,
) -> Result<Value, String> {
    let label_sql = super::funcs::label("f");
    let sql = format!(
        "SELECT b.name, b.path, b.sha256, f.address, f.size, {label_sql}
         FROM functions f JOIN binaries b ON b.id = f.binary_id
         WHERE f.id = ?1"
    );
    let (bin_name, path, sha, addr, size, func_name): (String, String, String, u64, u64, String) =
        conn.query_row(&sql, [func_id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)? as u64,
                r.get::<_, i64>(4)? as u64,
                r.get(5)?,
            ))
        })
        .map_err(e)?;

    let cap = max_bytes.clamp(16, 1024);
    let (pattern, total_bytes, masked_bytes) =
        super::funcs::with_binary(&path, &sha, |obj, _, _| {
            let take = (size as usize).clamp(1, cap);
            let bytes = read_code_bytes(obj, addr, take)
                .ok_or_else(|| format!("could not read code bytes at 0x{addr:x}"))?;
            Ok(mask_bytes(obj, addr, &bytes))
        })?;

    let rule_name = sanitize_yara_ident(&format!("kire_{func_name}_{addr:x}"));
    let mut rule = String::new();
    let _ = writeln!(rule, "rule {rule_name} {{");
    let _ = writeln!(rule, "    meta:");
    let _ = writeln!(rule, "        binary = {:?}", bin_name);
    let _ = writeln!(rule, "        sha256 = {:?}", sha);
    let _ = writeln!(rule, "        function = {:?}", func_name);
    let _ = writeln!(rule, "        address = \"0x{addr:x}\"");
    let _ = writeln!(rule, "        bytes = {total_bytes}");
    let _ = writeln!(rule, "        masked = {masked_bytes}");
    let _ = writeln!(rule, "    strings:");
    let _ = writeln!(rule, "        $code = {{ {pattern} }}");
    let _ = writeln!(rule, "    condition:");
    let _ = writeln!(rule, "        $code");
    let _ = writeln!(rule, "}}");

    Ok(json!({
        "rule_name": rule_name,
        "rule": rule,
        "bytes": total_bytes,
        "masked": masked_bytes,
        "address": format!("0x{addr:x}"),
        "function": func_name,
    }))
}

fn read_code_bytes(obj: &Obj, addr: u64, len: usize) -> Option<Vec<u8>> {
    for s in &obj.sections {
        if s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64 {
            let off = (addr - s.vma) as usize;
            let avail = (s.data.len() - off).min(len);
            return Some(s.data[off..off + avail].to_vec());
        }
    }
    None
}

/// Mask relocatable fields (branch targets, RIP-relative displacements, large
/// address immediates) with `??` and return `(hex_pattern, total_bytes, masked_bytes)`.
pub fn mask_bytes(obj: &Obj, start_va: u64, bytes: &[u8]) -> (String, usize, usize) {
    let mut mask = vec![false; bytes.len()];

    if matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        let bitness = if obj.arch == Arch::X86_64 { 64 } else { 32 };
        let mut decoder = iced_x86::Decoder::with_ip(
            bitness,
            bytes,
            start_va,
            iced_x86::DecoderOptions::NONE,
        );
        while decoder.can_decode() {
            let pos = decoder.position();
            let ins = decoder.decode();
            let len = ins.len();
            if pos + len > bytes.len() || ins.is_invalid() {
                break;
            }
            let offsets = decoder.get_constant_offsets(&ins);
            if offsets.has_displacement() {
                let d_off = offsets.displacement_offset();
                let d_sz = offsets.displacement_size();
                // Mask 4-byte/8-byte displacements (RIP-relative, absolute globals, jump tables).
                if d_sz >= 4 || ins.is_ip_rel_memory_operand() {
                    for b in mask
                        .iter_mut()
                        .skip(pos + d_off)
                        .take(d_sz)
                    {
                        *b = true;
                    }
                }
            }
            if offsets.has_immediate() {
                let i_off = offsets.immediate_offset();
                let i_sz = offsets.immediate_size();
                // Mask branch/call targets and 32/64-bit address-like immediates.
                let is_branch = matches!(
                    ins.flow_control(),
                    iced_x86::FlowControl::Call
                        | iced_x86::FlowControl::UnconditionalBranch
                        | iced_x86::FlowControl::ConditionalBranch
                );
                if is_branch || i_sz >= 4 {
                    for b in mask.iter_mut().skip(pos + i_off).take(i_sz) {
                        *b = true;
                    }
                }
            }
        }
    } else if matches!(obj.arch, Arch::Aarch64) {
        // AArch64: mask 26-bit B/BL branch immediates and ADRP/LDR-literal PC-relative immediates.
        for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(*chunk);
            let off = idx * 4;
            let is_bl = (w & 0x7C00_0000) == 0x1400_0000;
            let is_adrp = (w & 0x9F00_0000) == 0x9000_0000;
            if is_bl || is_adrp {
                mask[off] = true;
                mask[off + 1] = true;
                mask[off + 2] = true;
            }
        }
    }

    let mut parts = Vec::with_capacity(bytes.len());
    let mut masked = 0usize;
    for (&b, &m) in bytes.iter().zip(mask.iter()) {
        if m {
            parts.push("??".to_string());
            masked += 1;
        } else {
            parts.push(format!("{b:02X}"));
        }
    }
    (parts.join(" "), bytes.len(), masked)
}

fn sanitize_yara_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out.truncate(120);
    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_yara_ident;

    #[test]
    fn yara_identifiers_are_valid() {
        assert_eq!(sanitize_yara_ident("kire_Foo::Bar_1000"), "kire_Foo__Bar_1000");
        assert_eq!(sanitize_yara_ident("123abc"), "_123abc");
    }

    #[test]
    fn x86_64_call_and_rip_rel_displacements_are_masked() {
        // sub rsp, 0x28; call +0x12345678; mov rax, [rip+0x11223344]; ret
        let code: &[u8] = &[
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0xE8, 0x78, 0x56, 0x34, 0x12, // call rel32
            0x48, 0x8B, 0x05, 0x44, 0x33, 0x22, 0x11, // mov rax, [rip+disp32]
            0xC3, // ret
        ];
        let obj = crate::model::Obj::raw_binary("<test>", code, crate::model::Arch::X86_64, "x86-64", 0x140001000);
        let (pat, total, masked) = super::mask_bytes(&obj, 0x140001000, code);
        assert_eq!(total, code.len());
        assert_eq!(masked, 8);
        assert_eq!(pat, "48 83 EC 28 E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? C3");
    }
}
