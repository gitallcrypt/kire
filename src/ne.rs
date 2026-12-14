//! 16-bit New Executable (`NE`, Windows 3.x and OS/2 1.x) container parser:
//! segments (mapped at `seg_index * 0x10000` so 16-bit segment:offset pairs
//! stay readable), entry point (`CS:IP`), resident & non-resident export name
//! tables, entry table ordinals, and imported module reference table.

use std::collections::HashMap;

use crate::lx::FilePart;

#[derive(Debug, Clone)]
pub struct NeSegment {
    /// 1-based segment index (`1..=seg_count`).
    pub index: u16,
    /// Flat virtual address (`(index as u64) << 16`).
    pub vma: u64,
    pub file_off: u64,
    pub file_len: usize,
    pub mem_size: u64,
    pub is_code: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct NeExport {
    pub ordinal: u16,
    pub name: String,
    pub seg: u16,
    pub offset: u16,
    pub vma: u64,
}

#[derive(Debug, Clone)]
pub struct Ne {
    pub ne_offset: usize,
    pub is_dll: bool,
    pub target_os: u8,
    pub module_name: String,
    pub entry_cs: u16,
    pub entry_ip: u16,
    pub entry_vma: Option<u64>,
    pub segments: Vec<NeSegment>,
    pub exports: Vec<NeExport>,
    pub imported_modules: Vec<String>,
    pub load_end: u64,
}

impl Ne {
    pub fn os_name(&self) -> &'static str {
        match self.target_os {
            1 => "OS/2 1.x",
            2 => "Windows 3.x",
            3 => "European MS-DOS 4.x",
            4 => "Windows 386",
            5 => "BOSS",
            _ => "16-bit NE",
        }
    }
}

fn u16_le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}

fn u32_le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

/// Return the file offset of the `NE` header if `data` is a 16-bit NE image.
pub fn header_offset(data: &[u8]) -> Option<usize> {
    if data.len() < 0x40 || (data.get(0..2) != Some(b"MZ") && data.get(0..2) != Some(b"ZM")) {
        return None;
    }
    let off = u32_le(data, 0x3c)? as usize;
    if off >= 0x40 && off + 64 <= data.len() && data.get(off..off + 2) == Some(b"NE") {
        Some(off)
    } else {
        None
    }
}

fn read_name_table(data: &[u8], start: usize, limit: usize) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let mut pos = start;
    let end = limit.min(data.len());
    while pos < end {
        let len = data[pos] as usize;
        pos += 1;
        if len == 0 || pos + len + 2 > end {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos..pos + len]).into_owned();
        let ord = u16::from_le_bytes([data[pos + len], data[pos + len + 1]]);
        out.push((name, ord));
        pos += len + 2;
    }
    out
}

/// Parse a 16-bit NE executable or DLL.
pub fn parse(data: &[u8]) -> Option<Ne> {
    let ne = header_offset(data)?;
    let entry_table_off = ne + u16_le(data, ne + 0x04)? as usize;
    let entry_table_len = u16_le(data, ne + 0x06)? as usize;
    let flags = u16_le(data, ne + 0x0c)?;
    let is_dll = (flags & 0x8000) != 0;
    let entry_ip = u16_le(data, ne + 0x14)?;
    let entry_cs = u16_le(data, ne + 0x16)?;
    let seg_count = u16_le(data, ne + 0x1c)? as usize;
    let mod_ref_count = u16_le(data, ne + 0x1e)? as usize;
    let nonres_len = u16_le(data, ne + 0x20)? as usize;
    let seg_table_off = ne + u16_le(data, ne + 0x22)? as usize;
    let res_name_off = ne + u16_le(data, ne + 0x26)? as usize;
    let mod_ref_off = ne + u16_le(data, ne + 0x28)? as usize;
    let imp_name_off = ne + u16_le(data, ne + 0x2a)? as usize;
    let nonres_off = u32_le(data, ne + 0x2c)? as usize;
    let align_shift = u16_le(data, ne + 0x32)?.min(16);
    let align_shift = if align_shift == 0 { 9 } else { align_shift };
    let target_os = *data.get(ne + 0x36)?;

    let mut segments = Vec::with_capacity(seg_count);
    let mut load_end = (ne + 64) as u64;
    for i in 0..seg_count {
        let so = seg_table_off + i * 8;
        if so + 8 > data.len() {
            break;
        }
        let sector = u16_le(data, so)? as u64;
        let raw_len = u16_le(data, so + 2)? as usize;
        let sflags = u16_le(data, so + 4)?;
        let raw_alloc = u16_le(data, so + 6)? as u64;

        let file_off = sector << align_shift;
        let file_len = if sector == 0 {
            0
        } else if raw_len == 0 {
            0x10000
        } else {
            raw_len
        };
        let mem_size = if raw_alloc == 0 {
            if file_len == 0 { 0x10000 } else { file_len as u64 }
        } else {
            raw_alloc.max(file_len as u64)
        };
        let seg_bytes = if file_off > 0 && (file_off as usize) < data.len() {
            let end = (file_off as usize).saturating_add(file_len).min(data.len());
            load_end = load_end.max(end as u64);
            data[file_off as usize..end].to_vec()
        } else {
            Vec::new()
        };
        let index = (i + 1) as u16;
        segments.push(NeSegment {
            index,
            vma: (index as u64) << 16,
            file_off,
            file_len: seg_bytes.len(),
            mem_size,
            is_code: (sflags & 1) == 0,
            data: seg_bytes,
        });
    }

    // Parse Entry Table: ordinal -> (seg_idx, offset)
    let mut ord_targets: HashMap<u16, (u16, u16)> = HashMap::new();
    let mut ord = 1u16;
    let mut pos = entry_table_off;
    let et_end = (entry_table_off + entry_table_len).min(data.len());
    while pos + 2 <= et_end {
        let count = data[pos];
        let kind = data[pos + 1];
        pos += 2;
        if count == 0 {
            break;
        }
        if kind == 0 {
            // Unused ordinals
            ord = ord.saturating_add(count as u16);
        } else if kind == 0xff {
            // Movable segment entries: 6 bytes each [flags(1), int3f(2), seg(1), off(2)]
            for _ in 0..count {
                if pos + 6 > et_end {
                    break;
                }
                let seg = data[pos + 3] as u16;
                let off = u16::from_le_bytes([data[pos + 4], data[pos + 5]]);
                if seg > 0 {
                    ord_targets.insert(ord, (seg, off));
                }
                ord = ord.saturating_add(1);
                pos += 6;
            }
        } else {
            // Fixed segment entries (`kind` is 1-based segment index): 3 bytes each [flags(1), off(2)]
            let seg = kind as u16;
            for _ in 0..count {
                if pos + 3 > et_end {
                    break;
                }
                let off = u16::from_le_bytes([data[pos + 1], data[pos + 2]]);
                ord_targets.insert(ord, (seg, off));
                ord = ord.saturating_add(1);
                pos += 3;
            }
        }
    }

    // Resident & Non-Resident Name Tables
    let res_names = read_name_table(data, res_name_off, mod_ref_off.max(res_name_off + 4096));
    let nonres_names = if nonres_off > 0 && nonres_len > 0 && nonres_off < data.len() {
        load_end = load_end.max((nonres_off + nonres_len).min(data.len()) as u64);
        read_name_table(data, nonres_off, nonres_off + nonres_len)
    } else {
        Vec::new()
    };

    let module_name = res_names
        .iter()
        .find(|(_, o)| *o == 0)
        .map(|(n, _)| n.clone())
        .unwrap_or_default();

    let mut exports = Vec::new();
    let mut seen_ords = std::collections::HashSet::new();
    for (name, o) in res_names.into_iter().chain(nonres_names) {
        if o == 0 || !seen_ords.insert(o) {
            continue;
        }
        if let Some(&(seg, offset)) = ord_targets.get(&o) {
            let vma = ((seg as u64) << 16) | (offset as u64);
            exports.push(NeExport {
                ordinal: o,
                name,
                seg,
                offset,
                vma,
            });
        }
    }
    // Also include unnamed ordinal-only exports
    for (&o, &(seg, offset)) in &ord_targets {
        if seen_ords.insert(o) {
            let vma = ((seg as u64) << 16) | (offset as u64);
            exports.push(NeExport {
                ordinal: o,
                name: format!("#{o}"),
                seg,
                offset,
                vma,
            });
        }
    }
    exports.sort_by_key(|e| e.ordinal);

    // Imported Modules (Module Reference Table -> Imported Names Table)
    let mut imported_modules = Vec::new();
    for i in 0..mod_ref_count {
        let Some(name_rel) = u16_le(data, mod_ref_off + i * 2) else {
            break;
        };
        let npos = imp_name_off + name_rel as usize;
        if npos < data.len() {
            let nlen = data[npos] as usize;
            if nlen > 0 && npos + 1 + nlen <= data.len() {
                imported_modules.push(
                    String::from_utf8_lossy(&data[npos + 1..npos + 1 + nlen]).into_owned(),
                );
            }
        }
    }

    let entry_vma = if entry_cs > 0 {
        Some(((entry_cs as u64) << 16) | (entry_ip as u64))
    } else {
        None
    };

    Some(Ne {
        ne_offset: ne,
        is_dll,
        target_os,
        module_name,
        entry_cs,
        entry_ip,
        entry_vma,
        segments,
        exports,
        imported_modules,
        load_end,
    })
}

/// File layout parts for `kire db file` / `file_bytes`.
pub fn file_layout(data: &[u8]) -> Option<(Vec<FilePart>, u64)> {
    let n = parse(data)?;
    let mut parts = vec![
        (0, n.ne_offset as u64, "MZ DOS stub".to_string(), None),
        (
            n.ne_offset as u64,
            (n.ne_offset + 64) as u64,
            format!(
                "NE header ({}, {}, {} segment(s), entry {:04x}:{:04x})",
                n.os_name(),
                if n.is_dll { "DLL" } else { "EXE" },
                n.segments.len(),
                n.entry_cs,
                n.entry_ip
            ),
            None,
        ),
    ];
    for s in &n.segments {
        if s.file_off > 0 && s.file_len > 0 {
            parts.push((
                s.file_off,
                s.file_off + s.file_len as u64,
                format!(
                    "segment {} ({}, vma {:#x}, {} bytes)",
                    s.index,
                    if s.is_code { "CODE" } else { "DATA" },
                    s.vma,
                    s.file_len
                ),
                Some(s.vma),
            ));
        }
    }
    if n.load_end < data.len() as u64 {
        parts.push((
            n.load_end,
            data.len() as u64,
            "overlay (past the NE segments)".to_string(),
            None,
        ));
    }
    Some((parts, n.load_end))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid 16-bit NE executable with 1 CODE segment (entry +
    /// exported helper called via 16-bit `call rel16`) and 1 DATA segment.
    pub(crate) fn make_demo_ne() -> Vec<u8> {
        let mut d = vec![0u8; 0x300];
        // MZ stub header pointing e_lfanew to 0x40
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());

        let ne = 0x40usize;
        d[ne..ne + 2].copy_from_slice(b"NE");
        d[ne + 0x0c..ne + 0x0e].copy_from_slice(&0x0002u16.to_le_bytes()); // EXE, multi-data
        d[ne + 0x14..ne + 0x16].copy_from_slice(&0x0000u16.to_le_bytes()); // entry IP = 0
        d[ne + 0x16..ne + 0x18].copy_from_slice(&0x0001u16.to_le_bytes()); // entry CS = seg 1
        d[ne + 0x1c..ne + 0x1e].copy_from_slice(&2u16.to_le_bytes()); // 2 segments
        d[ne + 0x1e..ne + 0x20].copy_from_slice(&1u16.to_le_bytes()); // 1 imported module
        d[ne + 0x32..ne + 0x34].copy_from_slice(&4u16.to_le_bytes()); // align_shift = 4 (16-byte sectors)
        d[ne + 0x36] = 2; // target_os = Windows 3.x

        // Segment table at ne + 0x40 (offset 0x80): 2 entries * 8 bytes = 16 bytes
        let seg_off = 0x40u16;
        d[ne + 0x22..ne + 0x24].copy_from_slice(&seg_off.to_le_bytes());
        // Seg 1 (CODE) at file offset 0x100 (sector 0x10), len 0x20
        let s1 = ne + seg_off as usize;
        d[s1..s1 + 2].copy_from_slice(&0x10u16.to_le_bytes());
        d[s1 + 2..s1 + 4].copy_from_slice(&0x20u16.to_le_bytes());
        d[s1 + 4..s1 + 6].copy_from_slice(&0x0000u16.to_le_bytes()); // CODE
        d[s1 + 6..s1 + 8].copy_from_slice(&0x20u16.to_le_bytes());
        // Seg 2 (DATA) at file offset 0x120 (sector 0x12), len 0x20
        let s2 = s1 + 8;
        d[s2..s2 + 2].copy_from_slice(&0x12u16.to_le_bytes());
        d[s2 + 2..s2 + 4].copy_from_slice(&0x20u16.to_le_bytes());
        d[s2 + 4..s2 + 6].copy_from_slice(&0x0001u16.to_le_bytes()); // DATA
        d[s2 + 6..s2 + 8].copy_from_slice(&0x20u16.to_le_bytes());

        // Resident Name Table at ne + 0x50 (0x90): module "DEMO16" (ord 0), export "ADD_VAL" (ord 1)
        let rnt_off = 0x50u16;
        d[ne + 0x26..ne + 0x28].copy_from_slice(&rnt_off.to_le_bytes());
        let mut p = ne + rnt_off as usize;
        for (name, ord) in [("DEMO16", 0u16), ("ADD_VAL", 1u16)] {
            d[p] = name.len() as u8;
            p += 1;
            d[p..p + name.len()].copy_from_slice(name.as_bytes());
            p += name.len();
            d[p..p + 2].copy_from_slice(&ord.to_le_bytes());
            p += 2;
        }
        d[p] = 0;

        // Module Reference Table at ne + 0x70 (0xb0): 1 entry pointing to offset 1 in ImpNameTable
        let mrt_off = 0x70u16;
        let imp_off = 0x74u16;
        d[ne + 0x28..ne + 0x2a].copy_from_slice(&mrt_off.to_le_bytes());
        d[ne + 0x2a..ne + 0x2c].copy_from_slice(&imp_off.to_le_bytes());
        d[ne + mrt_off as usize..ne + mrt_off as usize + 2].copy_from_slice(&1u16.to_le_bytes());
        let ip = ne + imp_off as usize;
        d[ip] = 0;
        d[ip + 1] = 6;
        d[ip + 2..ip + 8].copy_from_slice(b"KERNEL");

        // Entry Table at ne + 0x80 (0xc0): 1 fixed entry in seg 1 at offset 0x0010 (ord 1 = ADD_VAL)
        let et_off = 0x80u16;
        d[ne + 0x04..ne + 0x06].copy_from_slice(&et_off.to_le_bytes());
        d[ne + 0x06..ne + 0x08].copy_from_slice(&6u16.to_le_bytes());
        let ep = ne + et_off as usize;
        d[ep] = 1; // count = 1
        d[ep + 1] = 1; // fixed seg 1
        d[ep + 2] = 0x03; // exported + shared data
        d[ep + 3..ep + 5].copy_from_slice(&0x0010u16.to_le_bytes()); // offset 0x10
        d[ep + 5] = 0;

        // CODE segment 1 at 0x100 (VMA 0x10000):
        //   0x10000 (entry):
        //     b8 05 00     mov ax, 5
        //     e8 0a 00     call 0x10010 (ADD_VAL)
        //     cb           retf
        //   0x10010 (ADD_VAL):
        //     05 07 00     add ax, 7
        //     c3           ret
        d[0x100..0x107].copy_from_slice(&[0xb8, 0x05, 0x00, 0xe8, 0x0a, 0x00, 0xcb]);
        d[0x110..0x114].copy_from_slice(&[0x05, 0x07, 0x00, 0xc3]);

        // DATA segment 2 at 0x120 (VMA 0x20000): greeting string
        let msg = b"Hello from 16-bit NE!\0";
        d[0x120..0x120 + msg.len()].copy_from_slice(msg);
        d
    }

    #[test]
    fn ne_16bit_parse_disasm_and_functions() {
        let data = make_demo_ne();
        let ne = parse(&data).expect("valid NE");
        assert_eq!(ne.module_name, "DEMO16");
        assert_eq!(ne.os_name(), "Windows 3.x");
        assert_eq!(ne.entry_vma, Some(0x10000));
        assert_eq!(ne.imported_modules, vec!["KERNEL"]);
        assert_eq!(ne.exports.len(), 1);
        assert_eq!(ne.exports[0].name, "ADD_VAL");
        assert_eq!(ne.exports[0].vma, 0x10010);

        let obj = crate::model::Obj::parse("demo16.exe", &data).unwrap();
        assert_eq!(obj.format_name, "ne-i8086");
        assert!(obj.is_16bit());
        let funcs = crate::functions::find(&obj, true, None);
        assert_eq!(funcs.list.len(), 2);
        assert!(funcs.list.iter().any(|f| f.address == 0x10000 && f.label() == "entry"));
        assert!(funcs.list.iter().any(|f| f.address == 0x10010 && f.label() == "ADD_VAL"));
        assert_eq!(funcs.calls.len(), 1);
        assert_eq!(funcs.calls[0].target, Some(0x10010));
    }
}
