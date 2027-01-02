//! Android `resources.arsc` (`ResTable`) binary resource table parser.
//!
//! Resolves `0x7fXXYYYY` resource IDs to `(type_name, entry_name, optional value)`
//! (e.g. `0x7f0e0001` -> `R.string.app_name` = `"MyApp"`) for use in decoded
//! `AndroidManifest.xml` attributes and Dalvik-to-Java decompilation.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use crate::util::bytes;

use super::apk::parse_string_pool;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const FLAG_COMPLEX: u16 = 0x0001;
const NO_ENTRY: u32 = 0xffff_ffff;

/// One resolved resource entry from `resources.arsc`.
#[derive(Clone, Debug)]
pub struct ResourceEntry {
    pub type_name: String,
    pub name: String,
    pub value: Option<String>,
    /// True if this entry came from the default (unqualified) configuration.
    pub is_default: bool,
}

/// Parsed Android resource table (`resources.arsc`).
#[derive(Clone, Debug, Default)]
pub struct ResourceTable {
    pub packages: Vec<(u8, String)>,
    pub entries: HashMap<u32, ResourceEntry>,
}

impl ResourceTable {
    /// Look up a resource ID (`0x7fXXYYYY`).
    pub fn get(&self, id: u32) -> Option<&ResourceEntry> {
        self.entries.get(&id)
    }

    /// Format a resource ID for Java decompiler comments (`R.string.app_name = "MyApp"`).
    pub fn format_java_comment(&self, id: u32) -> Option<String> {
        let e = self.entries.get(&id)?;
        let rname = format!("R.{}.{}", e.type_name, e.name);
        match &e.value {
            Some(v) if !v.is_empty() && v.len() <= 64 => Some(format!("{rname} = {v}")),
            _ => Some(rname),
        }
    }

    /// Format a resource ID for XML attributes (`@string/app_name` or `@string/app_name ("MyApp")`).
    pub fn format_xml_ref(&self, id: u32) -> Option<String> {
        let e = self.entries.get(&id)?;
        match &e.value {
            Some(v) if e.type_name == "string" && !v.is_empty() && v.len() <= 64 => {
                Some(format!("@{}/{} ({v})", e.type_name, e.name))
            }
            _ => Some(format!("@{}/{}", e.type_name, e.name)),
        }
    }

    /// Render a readable text dump of all resolved resources (sorted by resource ID).
    pub fn to_summary_text(&self) -> String {
        let mut out = String::new();
        for (pid, pname) in &self.packages {
            let _ = writeln!(out, "# package {pname} (0x{pid:02x})");
        }
        let mut ids: Vec<u32> = self.entries.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if let Some(e) = self.entries.get(&id) {
                match &e.value {
                    Some(v) => {
                        let _ = writeln!(out, "0x{id:08x}  R.{}.{} = {v}", e.type_name, e.name);
                    }
                    None => {
                        let _ = writeln!(out, "0x{id:08x}  R.{}.{}", e.type_name, e.name);
                    }
                }
            }
        }
        out
    }

    /// Look up the `R.<type>.<name>` label whose string value matches an APK path
    /// (e.g. `"res/3O.xml"` -> `Some("R.layout.generate_password")`).
    pub fn resource_name_for_path(&self, zip_path: &str) -> Option<String> {
        let quoted = format!("\"{zip_path}\"");
        self.entries.values().find_map(|e| {
            let v = e.value.as_deref()?;
            if v == quoted || v == zip_path {
                Some(format!("R.{}.{}", e.type_name, e.name))
            } else {
                None
            }
        })
    }

    /// Try to load a sibling `resources.arsc` next to a carved `.dex` file on disk.
    pub fn load_sibling_for_dex(dex_path: &str) -> Option<ResourceTable> {
        let p = Path::new(dex_path);
        let dir = p.parent()?;
        let arsc_path = dir.join("resources.arsc");
        let data = std::fs::read(arsc_path).ok()?;
        parse_arsc(&data)
    }
}

/// Parse an Android `resources.arsc` byte buffer into a `ResourceTable`.
pub fn parse_arsc(data: &[u8]) -> Option<ResourceTable> {
    if data.len() < 12 {
        return None;
    }
    let root_type = bytes::u16_le(data, 0)?;
    if root_type != RES_TABLE_TYPE {
        return None;
    }
    let root_hdr_size = bytes::u16_le(data, 2)? as usize;
    let root_size = (bytes::u32_le(data, 4)? as usize).min(data.len());
    if root_hdr_size < 12 || root_hdr_size > root_size {
        return None;
    }

    let mut global_strings: Vec<String> = Vec::new();
    let mut table = ResourceTable::default();
    let mut pos = root_hdr_size;

    while pos + 8 <= root_size {
        let ctype = bytes::u16_le(data, pos)?;
        let chdr_size = bytes::u16_le(data, pos + 2)? as usize;
        let csize = bytes::u32_le(data, pos + 4)? as usize;
        if csize < 8 || pos.checked_add(csize)? > root_size {
            break;
        }
        let chunk = &data[pos..pos + csize];
        match ctype {
            RES_STRING_POOL_TYPE => {
                global_strings = parse_string_pool(chunk);
            }
            RES_TABLE_PACKAGE_TYPE => {
                parse_package_chunk(chunk, chdr_size, &global_strings, &mut table);
            }
            _ => {}
        }
        pos += csize;
    }

    Some(table)
}

fn parse_package_chunk(
    chunk: &[u8],
    hdr_size: usize,
    global_strings: &[String],
    table: &mut ResourceTable,
) {
    // ResTable_package header is at least 284 bytes:
    // +8: id (u32), +12..268: name (128 UTF-16LE chars), +268: typeStrings (u32),
    // +272: lastPublicType (u32), +276: keyStrings (u32), +280: lastPublicKey (u32)
    if chunk.len() < 284 || hdr_size < 284 || hdr_size > chunk.len() {
        return;
    }
    let pkg_id = (bytes::u32_le(chunk, 8).unwrap_or(0) & 0xff) as u8;
    let mut name_units = Vec::with_capacity(64);
    for i in 0..128 {
        let u = bytes::u16_le(chunk, 12 + i * 2).unwrap_or(0);
        if u == 0 {
            break;
        }
        name_units.push(u);
    }
    let pkg_name = String::from_utf16_lossy(&name_units);
    table.packages.push((pkg_id, pkg_name));

    let type_strings_off = bytes::u32_le(chunk, 268).unwrap_or(0) as usize;
    let key_strings_off = bytes::u32_le(chunk, 276).unwrap_or(0) as usize;

    let type_strings = if type_strings_off > 0 && type_strings_off + 8 <= chunk.len() {
        let sz = bytes::u32_le(chunk, type_strings_off + 4).unwrap_or(0) as usize;
        let end = type_strings_off.saturating_add(sz).min(chunk.len());
        parse_string_pool(&chunk[type_strings_off..end])
    } else {
        Vec::new()
    };
    let key_strings = if key_strings_off > 0 && key_strings_off + 8 <= chunk.len() {
        let sz = bytes::u32_le(chunk, key_strings_off + 4).unwrap_or(0) as usize;
        let end = key_strings_off.saturating_add(sz).min(chunk.len());
        parse_string_pool(&chunk[key_strings_off..end])
    } else {
        Vec::new()
    };

    let mut pos = hdr_size;
    while pos + 8 <= chunk.len() {
        let ctype = bytes::u16_le(chunk, pos).unwrap_or(0);
        let chdr = bytes::u16_le(chunk, pos + 2).unwrap_or(0) as usize;
        let csize = bytes::u32_le(chunk, pos + 4).unwrap_or(0) as usize;
        if csize < 8 || pos.saturating_add(csize) > chunk.len() {
            break;
        }
        if ctype == RES_TABLE_TYPE_TYPE {
            parse_type_chunk(
                &chunk[pos..pos + csize],
                chdr,
                pkg_id,
                &type_strings,
                &key_strings,
                global_strings,
                table,
            );
        }
        pos += csize;
    }
}

fn parse_type_chunk(
    chunk: &[u8],
    hdr_size: usize,
    pkg_id: u8,
    type_strings: &[String],
    key_strings: &[String],
    global_strings: &[String],
    table: &mut ResourceTable,
) {
    // ResTable_type header:
    // +8: id (u8), +9: flags (u8), +10: reserved (u16), +12: entryCount (u32),
    // +16: entriesStart (u32), +20: ResTable_config (first u32 = config size)
    if chunk.len() < 24 || hdr_size < 20 || hdr_size > chunk.len() {
        return;
    }
    let type_id = chunk[8];
    if type_id == 0 {
        return;
    }
    let flags = chunk[9];
    // Sparse / offset16 flags (Android 9+/12+): handle standard 32-bit offsets cleanly
    let is_sparse = (flags & 0x01) != 0;
    let is_offset16 = (flags & 0x02) != 0;
    let entry_count = (bytes::u32_le(chunk, 12).unwrap_or(0) as usize).min(65_536);
    let entries_start = bytes::u32_le(chunk, 16).unwrap_or(0) as usize;
    if entries_start > chunk.len() {
        return;
    }

    // Check if config has no locale/density qualifiers (default config preferred over localized)
    let is_default = if hdr_size >= 36 {
        // bytes 28..32 = language/country (0 = default), bytes 36..38 = density (0 = default)
        let locale = bytes::u32_le(chunk, 28).unwrap_or(1);
        let density = bytes::u16_le(chunk, 36).unwrap_or(0);
        locale == 0 && density == 0
    } else {
        true
    };

    let type_name = type_strings
        .get((type_id - 1) as usize)
        .cloned()
        .unwrap_or_else(|| format!("type_{type_id:02x}"));

    for i in 0..entry_count {
        let (entry_idx, rel_off) = if is_sparse {
            let Some(slot) = hdr_size.checked_add(i * 4) else {
                break;
            };
            let (Some(idx), Some(off16)) = (bytes::u16_le(chunk, slot), bytes::u16_le(chunk, slot + 2)) else {
                break;
            };
            if off16 == 0xffff {
                continue;
            }
            (idx as usize, (off16 as usize) * 4)
        } else if is_offset16 {
            let Some(slot) = hdr_size.checked_add(i * 2) else {
                break;
            };
            let Some(off16) = bytes::u16_le(chunk, slot) else {
                break;
            };
            if off16 == 0xffff {
                continue;
            }
            (i, (off16 as usize) * 4)
        } else {
            let Some(slot) = hdr_size.checked_add(i * 4) else {
                break;
            };
            let Some(off) = bytes::u32_le(chunk, slot) else {
                break;
            };
            if off == NO_ENTRY {
                continue;
            }
            (i, off as usize)
        };

        let Some(eoff) = entries_start.checked_add(rel_off) else {
            continue;
        };
        if eoff + 8 > chunk.len() {
            continue;
        }
        let esize = bytes::u16_le(chunk, eoff).unwrap_or(0) as usize;
        let eflags = bytes::u16_le(chunk, eoff + 2).unwrap_or(0);
        let key_idx = bytes::u32_le(chunk, eoff + 4).unwrap_or(u32::MAX) as usize;
        let Some(entry_name) = key_strings.get(key_idx) else {
            continue;
        };

        let res_id = ((pkg_id as u32) << 24) | ((type_id as u32) << 16) | ((entry_idx as u32) & 0xffff);
        let value = if type_name != "id" && (eflags & FLAG_COMPLEX) == 0 && esize >= 8 {
            let voff = eoff.saturating_add(esize);
            if voff + 8 <= chunk.len() {
                let vtype = chunk[voff + 3];
                let vdata = bytes::u32_le(chunk, voff + 4).unwrap_or(0);
                format_res_value(vtype, vdata, global_strings)
            } else {
                None
            }
        } else {
            None
        };

        let should_insert = match table.entries.get(&res_id) {
            None => true,
            Some(old) => (!old.is_default && is_default) || (old.value.is_none() && value.is_some()),
        };
        if should_insert {
            table.entries.insert(
                res_id,
                ResourceEntry {
                    type_name: type_name.clone(),
                    name: entry_name.clone(),
                    value,
                    is_default,
                },
            );
        }
    }
}

fn format_res_value(vtype: u8, vdata: u32, global_strings: &[String]) -> Option<String> {
    match vtype {
        0x03 => global_strings
            .get(vdata as usize)
            .map(|s| super::format_java_string(s)),
        0x10 => Some(format!("{}", vdata as i32)),
        0x11 => Some(format!("0x{vdata:x}")),
        0x12 => Some(if vdata != 0 { "true" } else { "false" }.to_string()),
        0x1c..=0x1f => Some(format!("#{vdata:08x}")),
        0x01 if vdata != 0 => Some(format!("@0x{vdata:08x}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_utf8_pool(strs: &[&str]) -> Vec<u8> {
        let mut sdata = Vec::new();
        let mut offsets = Vec::new();
        for s in strs {
            offsets.push(sdata.len() as u32);
            sdata.push(s.len() as u8);
            sdata.push(s.len() as u8);
            sdata.extend_from_slice(s.as_bytes());
            sdata.push(0);
        }
        while !sdata.len().is_multiple_of(4) {
            sdata.push(0);
        }
        let strings_start = 28 + strs.len() * 4;
        let pool_size = strings_start + sdata.len();
        let mut pool = Vec::new();
        pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        pool.extend_from_slice(&28u16.to_le_bytes());
        pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
        pool.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
        pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for o in offsets {
            pool.extend_from_slice(&o.to_le_bytes());
        }
        pool.extend_from_slice(&sdata);
        pool
    }

    #[test]
    fn parses_synthetic_resources_arsc_and_resolves_ids() {
        let global_pool = make_utf8_pool(&["My Demo App"]);
        let type_pool = make_utf8_pool(&["string", "id"]);
        let key_pool = make_utf8_pool(&["app_name", "btn_ok"]);

        // Type chunk 1 (`string`, 1 entry: 0x7f010000 -> app_name = "My Demo App")
        let mut t1 = Vec::new();
        let t1_hdr = 40u16; // 20 + 20-byte ResTable_config (all zeros = default)
        let t1_entries_start = t1_hdr as u32 + 4; // 1 u32 offset
        let mut t1_body = Vec::new();
        t1_body.extend_from_slice(&0u32.to_le_bytes()); // offset 0
        // ResTable_entry: size=8, flags=0, key=0 ("app_name")
        t1_body.extend_from_slice(&8u16.to_le_bytes());
        t1_body.extend_from_slice(&0u16.to_le_bytes());
        t1_body.extend_from_slice(&0u32.to_le_bytes());
        // Res_value: size=8, res0=0, type=0x03 (STRING), data=0 ("My Demo App")
        t1_body.extend_from_slice(&8u16.to_le_bytes());
        t1_body.push(0);
        t1_body.push(0x03);
        t1_body.extend_from_slice(&0u32.to_le_bytes());
        let t1_size = t1_hdr as u32 + t1_body.len() as u32;
        t1.extend_from_slice(&RES_TABLE_TYPE_TYPE.to_le_bytes());
        t1.extend_from_slice(&t1_hdr.to_le_bytes());
        t1.extend_from_slice(&t1_size.to_le_bytes());
        t1.push(1); // type_id = 1 -> "string"
        t1.push(0);
        t1.extend_from_slice(&0u16.to_le_bytes());
        t1.extend_from_slice(&1u32.to_le_bytes()); // entryCount
        t1.extend_from_slice(&t1_entries_start.to_le_bytes());
        t1.resize(t1_hdr as usize, 0);
        t1.extend_from_slice(&t1_body);

        // Package chunk (pkg_id = 0x7f, name = "com.example.demo")
        let pkg_hdr = 288u16;
        let type_off = pkg_hdr as u32;
        let key_off = type_off + type_pool.len() as u32;
        let pkg_size = key_off + key_pool.len() as u32 + t1.len() as u32;
        let mut pkg = vec![0u8; pkg_hdr as usize];
        pkg[0..2].copy_from_slice(&RES_TABLE_PACKAGE_TYPE.to_le_bytes());
        pkg[2..4].copy_from_slice(&pkg_hdr.to_le_bytes());
        pkg[4..8].copy_from_slice(&pkg_size.to_le_bytes());
        pkg[8..12].copy_from_slice(&0x7fu32.to_le_bytes());
        for (i, u) in "com.example.demo".encode_utf16().enumerate() {
            pkg[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        pkg[268..272].copy_from_slice(&type_off.to_le_bytes());
        pkg[276..280].copy_from_slice(&key_off.to_le_bytes());
        pkg.extend_from_slice(&type_pool);
        pkg.extend_from_slice(&key_pool);
        pkg.extend_from_slice(&t1);

        // Root ResTable chunk
        let root_size = 12 + global_pool.len() + pkg.len();
        let mut arsc = Vec::new();
        arsc.extend_from_slice(&RES_TABLE_TYPE.to_le_bytes());
        arsc.extend_from_slice(&12u16.to_le_bytes());
        arsc.extend_from_slice(&(root_size as u32).to_le_bytes());
        arsc.extend_from_slice(&1u32.to_le_bytes()); // packageCount
        arsc.extend_from_slice(&global_pool);
        arsc.extend_from_slice(&pkg);

        let rt = parse_arsc(&arsc).expect("parse arsc");
        assert_eq!(
            rt.format_java_comment(0x7f01_0000).as_deref(),
            Some("R.string.app_name = \"My Demo App\"")
        );
        assert_eq!(
            rt.format_xml_ref(0x7f01_0000).as_deref(),
            Some("@string/app_name (\"My Demo App\")")
        );
        assert!(parse_arsc(b"not arsc").is_none());
    }
}
