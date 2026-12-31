//! Minimal ECMA-335 Portable PDB reader: extracts local variable names per
//! `MethodDef` row from companion `.pdb` files (BSJB header, `#~` tables
//! `0x32` `LocalScope` and `0x33` `LocalVariable`, and `#Strings` heap).

use std::collections::HashMap;
use std::path::Path;

use super::{TBL_METHOD_DEF, sig};

/// Map from 1-based `MethodDef` row -> `(local_slot_index -> local_name)`.
pub type LocalNamesByMethod = HashMap<u32, HashMap<u16, String>>;

/// Try to load local variable names from a companion Portable PDB next to `pe_path`.
pub fn load_companion_local_names(pe_path: &str) -> LocalNamesByMethod {
    let p = Path::new(pe_path).with_extension("pdb");
    let Ok(data) = std::fs::read(&p) else {
        return HashMap::new();
    };
    parse_portable_pdb(&data).unwrap_or_default()
}

/// Parse a Portable PDB byte slice (`BSJB` metadata root) and return
/// `MethodDef row -> (local_index -> name)`.
pub fn parse_portable_pdb(meta: &[u8]) -> Option<LocalNamesByMethod> {
    if meta.len() < 16 || &meta[0..4] != b"BSJB" {
        return None;
    }
    let ver_len = u32::from_le_bytes(meta[12..16].try_into().ok()?) as usize;
    let ver_end = 16usize.checked_add(ver_len)?;
    if ver_end + 4 > meta.len() {
        return None;
    }
    let mut pos = ver_end + 2; // skip Flags
    let stream_count = u16::from_le_bytes(meta[pos..pos + 2].try_into().ok()?) as usize;
    pos += 2;

    let mut pdb_stream: Option<&[u8]> = None;
    let mut tables_stream: Option<&[u8]> = None;
    let mut strings_heap: &[u8] = &[];

    for _ in 0..stream_count {
        if pos + 8 > meta.len() {
            break;
        }
        let s_off = u32::from_le_bytes(meta[pos..pos + 4].try_into().ok()?) as usize;
        let s_size = u32::from_le_bytes(meta[pos + 4..pos + 8].try_into().ok()?) as usize;
        pos += 8;
        let name_start = pos;
        while pos < meta.len() && meta[pos] != 0 {
            pos += 1;
        }
        let s_name = std::str::from_utf8(&meta[name_start..pos]).unwrap_or("");
        pos += 1;
        pos = (pos + 3) & !3;
        let Some(slice) = meta.get(s_off..s_off.saturating_add(s_size).min(meta.len())) else {
            continue;
        };
        match s_name {
            "#Pdb" => pdb_stream = Some(slice),
            "#~" | "#-" => tables_stream = Some(slice),
            "#Strings" => strings_heap = slice,
            _ => {}
        }
    }

    // `#Pdb` stream header: 20-byte PDB ID, 4-byte EntryPoint, 8-byte ReferencedTypeSystemTables bitmask,
    // followed by u32 row counts for each referenced type-system table (including MethodDef 0x06!).
    let mut ref_counts = [0u32; 64];
    if let Some(pdb) = pdb_stream
        && pdb.len() >= 32
    {
        let ref_mask = u64::from_le_bytes(pdb[24..32].try_into().ok()?);
        let mut p = 32usize;
        for (i, rc) in ref_counts.iter_mut().enumerate() {
            if (ref_mask & (1u64 << i)) != 0 {
                if p + 4 > pdb.len() {
                    break;
                }
                *rc = u32::from_le_bytes(pdb[p..p + 4].try_into().ok()?);
                p += 4;
            }
        }
    }

    let ts = tables_stream?;
    if ts.len() < 24 {
        return None;
    }
    let heap_sizes = ts[6];
    let str_w = (heap_sizes & 0x01) != 0;
    let guid_w = (heap_sizes & 0x02) != 0;
    let blob_w = (heap_sizes & 0x04) != 0;
    let valid = u64::from_le_bytes(ts[8..16].try_into().ok()?);

    let mut cur = 24usize;
    let mut counts = [0u32; 64];
    for (i, c) in counts.iter_mut().enumerate() {
        if (valid & (1u64 << i)) != 0 {
            if cur + 4 > ts.len() {
                return None;
            }
            *c = u32::from_le_bytes(ts[cur..cur + 4].try_into().ok()?);
            cur += 4;
        }
    }

    let sz_str = if str_w { 4 } else { 2 };
    let sz_guid = if guid_w { 4 } else { 2 };
    let sz_blob = if blob_w { 4 } else { 2 };
    let eff_count = |t: u8| counts[t as usize].max(ref_counts[t as usize]);
    let sz_tbl = |t: u8| if eff_count(t) >= 0x1_0000 { 4usize } else { 2 };

    let read_u16 = |p: &mut usize| -> u16 {
        let v = ts
            .get(*p..*p + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(0);
        *p += 2;
        v
    };
    let read_u32 = |p: &mut usize| -> u32 {
        let v = ts
            .get(*p..*p + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        *p += 4;
        v
    };
    let read_idx = |p: &mut usize, wide: bool| -> u32 {
        if wide { read_u32(p) } else { read_u16(p) as u32 }
    };

    const TBL_DOCUMENT: u8 = 0x30;
    const TBL_METHOD_DEBUG_INFO: u8 = 0x31;
    const TBL_LOCAL_SCOPE: u8 = 0x32;
    const TBL_LOCAL_VAR: u8 = 0x33;
    const TBL_LOCAL_CONST: u8 = 0x34;
    const TBL_IMPORT_SCOPE: u8 = 0x35;

    // LocalScope rows: (method_row, var_start)
    let mut scopes: Vec<(u32, u32)> = Vec::new();
    // LocalVariable rows: (index, name)
    let mut vars: Vec<(u16, String)> = Vec::new();

    for t in 0u8..64 {
        let n = counts[t as usize];
        if n == 0 {
            continue;
        }
        match t {
            TBL_DOCUMENT => {
                // Name(blob) + HashAlgorithm(guid) + Hash(blob) + Language(guid)
                cur = cur.saturating_add(n as usize * (sz_blob * 2 + sz_guid * 2));
            }
            TBL_METHOD_DEBUG_INFO => {
                // Document(tbl) + SequencePoints(blob)
                cur = cur.saturating_add(n as usize * (sz_tbl(TBL_DOCUMENT) + sz_blob));
            }
            TBL_LOCAL_SCOPE => {
                let m_w = eff_count(TBL_METHOD_DEF) >= 0x1_0000;
                let imp_w = eff_count(TBL_IMPORT_SCOPE) >= 0x1_0000;
                let var_w = eff_count(TBL_LOCAL_VAR) >= 0x1_0000;
                let const_w = eff_count(TBL_LOCAL_CONST) >= 0x1_0000;
                for _ in 0..n {
                    if cur >= ts.len() {
                        break;
                    }
                    let method_row = read_idx(&mut cur, m_w);
                    let _import_scope = read_idx(&mut cur, imp_w);
                    let var_start = read_idx(&mut cur, var_w);
                    let _const_start = read_idx(&mut cur, const_w);
                    let _start_off = read_u32(&mut cur);
                    let _len = read_u32(&mut cur);
                    scopes.push((method_row, var_start));
                }
            }
            TBL_LOCAL_VAR => {
                for _ in 0..n {
                    if cur >= ts.len() {
                        break;
                    }
                    let _attrs = read_u16(&mut cur);
                    let index = read_u16(&mut cur);
                    let name_idx = read_idx(&mut cur, str_w) as usize;
                    let name = if name_idx < strings_heap.len() {
                        let end = strings_heap[name_idx..]
                            .iter()
                            .position(|&b| b == 0)
                            .map(|e| name_idx + e)
                            .unwrap_or(strings_heap.len());
                        String::from_utf8_lossy(&strings_heap[name_idx..end]).into_owned()
                    } else {
                        String::new()
                    };
                    vars.push((index, name));
                }
            }
            _ => {
                // Ignore remaining tables after LocalVariable.
                let _ = sz_str;
                let _ = sig::strip_generic_arity;
                break;
            }
        }
    }

    let mut out: LocalNamesByMethod = HashMap::new();
    for i in 0..scopes.len() {
        let (method_row, start) = scopes[i];
        let end = scopes
            .get(i + 1)
            .map(|s| s.1)
            .unwrap_or(vars.len() as u32 + 1);
        let s = start.saturating_sub(1) as usize;
        let e = end.saturating_sub(1).min(vars.len() as u32) as usize;
        if let Some(slice) = vars.get(s..e) {
            let entry = out.entry(method_row).or_default();
            for (idx, name) in slice {
                if !name.is_empty() && !name.starts_with("CS$") {
                    entry.entry(*idx).or_insert_with(|| name.clone());
                }
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_bsjb(streams: &[(&str, &[u8])]) -> Vec<u8> {
        let ver = b"PDB v1.0\0\0\0\0"; // 12 bytes (4-byte aligned)
        let mut header = Vec::new();
        header.extend_from_slice(b"BSJB");
        header.extend_from_slice(&1u16.to_le_bytes()); // major
        header.extend_from_slice(&1u16.to_le_bytes()); // minor
        header.extend_from_slice(&0u32.to_le_bytes()); // reserved
        header.extend_from_slice(&(ver.len() as u32).to_le_bytes());
        header.extend_from_slice(ver);
        header.extend_from_slice(&0u16.to_le_bytes()); // flags
        header.extend_from_slice(&(streams.len() as u16).to_le_bytes());

        // Compute stream directory size
        let mut dir_len = 0usize;
        for (name, _) in streams {
            dir_len += 8 + ((name.len() + 1 + 3) & !3);
        }
        let mut data_off = header.len() + dir_len;
        let mut body = Vec::new();
        for (name, data) in streams {
            header.extend_from_slice(&(data_off as u32).to_le_bytes());
            header.extend_from_slice(&(data.len() as u32).to_le_bytes());
            header.extend_from_slice(name.as_bytes());
            header.push(0);
            while header.len() % 4 != 0 {
                header.push(0);
            }
            body.extend_from_slice(data);
            data_off += data.len();
        }
        header.extend_from_slice(&body);
        header
    }

    #[test]
    fn parses_synthetic_portable_pdb_local_variable_names() {
        // `#Strings`: "\0total\0CS$<>8__locals\0item\0"
        let strings = b"\0total\0CS$<>8__locals\0item\0";
        let off_total = 1u16;
        let off_cs = 7u16;
        let off_item = 22u16;

        // `#Pdb` stream: 20B id + 4B entrypoint + 8B ref_mask (MethodDef 0x06) + u32 count (5)
        let mut pdb = vec![0u8; 24];
        pdb.extend_from_slice(&(1u64 << TBL_METHOD_DEF).to_le_bytes());
        pdb.extend_from_slice(&5u32.to_le_bytes());

        // `#~` stream: LocalScope (0x32, 1 row) + LocalVariable (0x33, 3 rows)
        let mut ts = vec![0u8; 24];
        let valid = (1u64 << 0x32) | (1u64 << 0x33);
        ts[8..16].copy_from_slice(&valid.to_le_bytes());
        ts.extend_from_slice(&1u32.to_le_bytes()); // 1 LocalScope row
        ts.extend_from_slice(&3u32.to_le_bytes()); // 3 LocalVariable rows
        // LocalScope row: method=3, import_scope=0, var_start=1, const_start=1, start_off=0, len=16
        ts.extend_from_slice(&3u16.to_le_bytes());
        ts.extend_from_slice(&0u16.to_le_bytes());
        ts.extend_from_slice(&1u16.to_le_bytes());
        ts.extend_from_slice(&1u16.to_le_bytes());
        ts.extend_from_slice(&0u32.to_le_bytes());
        ts.extend_from_slice(&16u32.to_le_bytes());
        // LocalVariable rows: (attrs, index, name_idx)
        for (idx, name_off) in [(0u16, off_total), (1, off_cs), (2, off_item)] {
            ts.extend_from_slice(&0u16.to_le_bytes());
            ts.extend_from_slice(&idx.to_le_bytes());
            ts.extend_from_slice(&name_off.to_le_bytes());
        }

        let blob = build_bsjb(&[("#Pdb", &pdb), ("#~", &ts), ("#Strings", strings)]);
        let map = parse_portable_pdb(&blob).expect("portable pdb");
        let m3 = map.get(&3).expect("method 3 locals");
        assert_eq!(m3.get(&0).map(String::as_str), Some("total"));
        assert!(!m3.contains_key(&1), "compiler-generated CS$ local must be skipped");
        assert_eq!(m3.get(&2).map(String::as_str), Some("item"));
    }

    #[test]
    fn rejects_malformed_pdb_with_huge_row_count_without_oom() {
        let mut ts = vec![0u8; 24];
        ts[8..16].copy_from_slice(&(1u64 << 0x33).to_le_bytes());
        ts.extend_from_slice(&0x7fff_ffffu32.to_le_bytes()); // absurd LocalVariable row count
        let blob = build_bsjb(&[("#~", &ts)]);
        let map = parse_portable_pdb(&blob).expect("returns empty map cleanly");
        assert!(map.is_empty());
        assert!(parse_portable_pdb(b"not-a-pdb").is_none());
    }
}
