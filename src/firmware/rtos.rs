//! RTOS & bootloader symbol recovery for stripped embedded firmware blobs:
//! - VxWorks `symTbl` (`SYMBOL` table, 16-byte VxWorks 5.x and 20-byte VxWorks 6.x)
//! - U-Boot command tables (`cmd_tbl_s` / `_u_boot_list_2_cmd_*`)

fn read_u32(data: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

fn read_cstr_at_vma(data: &[u8], base: u64, vma: u64, max_len: usize) -> Option<&str> {
    if vma < base {
        return None;
    }
    let off = (vma - base) as usize;
    if off >= data.len() {
        return None;
    }
    let rest = &data[off..];
    let end = rest.iter().take(max_len).position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&rest[..end]).ok()
}

fn is_c_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes.len() > 96 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn is_uboot_cmd_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 24 {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'?' | b'.'))
        && bytes.iter().any(|b| b.is_ascii_alphabetic() || *b == b'?')
}

fn is_printable_ascii(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
}

/// Scan a raw 32-bit firmware blob for a VxWorks `symTbl` (`SYMBOL` array).
///
/// Supports both:
/// - **16-byte layout** (`[name_ptr, value_ptr, type_pad, group_pad]` or
///   `[hash_next, name_ptr, value_ptr, flags]`), and
/// - **20-byte VxWorks 6.x layout** (`[hash_next, name_ptr, value_ptr, sym_ref, group_type]`).
///
/// Requires a contiguous run of at least 8 valid entries to avoid false positives.
pub fn scan_vxworks_symtab(data: &[u8], base: u64, big_endian: bool) -> Vec<(String, u64)> {
    let end_vma = base.saturating_add(data.len() as u64);
    let mut best: Vec<(String, u64)> = Vec::new();

    // Try candidate layouts: (stride, name_off, value_off, type_off)
    let layouts: [(usize, usize, usize, usize); 3] = [
        (16, 4, 8, 12),  // VxWorks 5.x: [SL_NODE next, char* name, void* value, u8 type/pad]
        (16, 0, 4, 8),   // Compact 16-byte: [char* name, void* value, u32 type, u32 group]
        (20, 4, 8, 16),  // VxWorks 6.x: [SL_NODE next, char* name, void* value, SYM_REF, type/group]
    ];

    for (stride, name_off, val_off, type_off) in layouts {
        let mut off = 0usize;
        while off + stride * 8 <= data.len() {
            let mut run: Vec<(String, u64)> = Vec::new();
            let mut cur = off;
            while cur + stride <= data.len() {
                let Some(name_ptr) = read_u32(data, cur + name_off, big_endian).map(u64::from) else {
                    break;
                };
                let Some(val_ptr) = read_u32(data, cur + val_off, big_endian).map(u64::from) else {
                    break;
                };
                let Some(ty_word) = read_u32(data, cur + type_off, big_endian) else {
                    break;
                };
                let ty_byte = if big_endian {
                    (ty_word >> 24) as u8
                } else {
                    (ty_word & 0xff) as u8
                };
                // VxWorks SYM_TYPE flags: 0x01..=0x3f (SYM_UNDF/LOCAL/GLOBAL/TEXT/DATA/BSS/COMM)
                let ty_ok = (ty_byte & 0xc0) == 0 && ty_byte != 0;
                if !ty_ok || val_ptr < base || val_ptr >= end_vma || (val_ptr & 1) != 0 {
                    break;
                }
                let Some(name) = read_cstr_at_vma(data, base, name_ptr, 96) else {
                    break;
                };
                if !is_c_ident(name) {
                    break;
                }
                run.push((name.to_string(), val_ptr));
                cur += stride;
            }
            if run.len() >= 8 {
                if run.len() > best.len() {
                    best = run;
                }
                off = cur;
            } else {
                off += 4;
            }
        }
    }

    best
}

/// Scan a raw 32-bit firmware blob for U-Boot `cmd_tbl_s` command tables
/// (`_u_boot_list_2_cmd_*`).
///
/// Layout (24- or 28-byte stride):
/// `[char* name, int maxargs, int repeatable, int (*cmd)(...), char* usage, char* help (, complete)]`
///
/// Requires a contiguous run of at least 4 valid command entries and returns
/// `(format!("do_{name}"), cmd_fn_ptr)` pairs.
pub fn scan_uboot_cmd_table(data: &[u8], base: u64, big_endian: bool) -> Vec<(String, u64)> {
    let end_vma = base.saturating_add(data.len() as u64);
    let mut best: Vec<(String, u64)> = Vec::new();

    for stride in [24usize, 28usize] {
        let mut off = 0usize;
        while off + stride * 4 <= data.len() {
            let mut run: Vec<(String, u64)> = Vec::new();
            let mut cur = off;
            while cur + stride <= data.len() {
                let Some(name_ptr) = read_u32(data, cur, big_endian).map(u64::from) else {
                    break;
                };
                let Some(maxargs) = read_u32(data, cur + 4, big_endian) else {
                    break;
                };
                let Some(repeatable) = read_u32(data, cur + 8, big_endian) else {
                    break;
                };
                let Some(cmd_fn) = read_u32(data, cur + 12, big_endian).map(u64::from) else {
                    break;
                };
                let Some(usage_ptr) = read_u32(data, cur + 16, big_endian).map(u64::from) else {
                    break;
                };
                if !(1..=64).contains(&maxargs) || repeatable > 1 {
                    break;
                }
                if cmd_fn < base || cmd_fn >= end_vma {
                    break;
                }
                let Some(name) = read_cstr_at_vma(data, base, name_ptr, 32) else {
                    break;
                };
                if !is_uboot_cmd_name(name) {
                    break;
                }
                if usage_ptr != 0 {
                    let Some(usage) = read_cstr_at_vma(data, base, usage_ptr, 160) else {
                        break;
                    };
                    if !is_printable_ascii(usage) {
                        break;
                    }
                }
                let safe: String = name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                    .collect();
                run.push((format!("do_{safe}"), cmd_fn));
                cur += stride;
            }
            if run.len() >= 4 {
                if run.len() > best.len() {
                    best = run;
                }
                off = cur;
            } else {
                off += 4;
            }
        }
    }

    best
}
