//! `.NET` Single-File apphost bundle parser & extractor
//! (`Microsoft.NET.HostModel.Bundle`, .NET 5/6/7/8+).
//!
//! Layout:
//! - The 32-byte bundle signature (`SIG`) is embedded in the native apphost.
//! - The 8 bytes immediately *before* `SIG` are a little-endian `i64` offset
//!   pointing to the Bundle Header (when non-zero; 0 in an unbundled apphost).
//! - Bundle Header: `major_version: u32`, `minor_version: u32`, `file_count: i32`,
//!   `bundle_id: length-prefixed UTF-8 string`, optional v2+ fields (`deps_off/sz`,
//!   `runtimeconfig_off/sz`, `flags`), followed by `file_count` `FileEntry` records:
//!   `offset: i64`, `size: i64`, [`compressed_size: i64` if major >= 6], `type: u8`,
//!   `relative_path: length-prefixed UTF-8 string`.

use std::io::Read;

const BUNDLE_SIG: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// One file entry inside a `.NET` Single-File bundle.
#[derive(Clone, Debug)]
pub struct BundleEntry {
    pub relative_path: String,
    pub offset: u64,
    pub size: u64,
    pub compressed_size: u64,
    pub file_type: u8,
}

/// Parsed `.NET` Single-File bundle manifest.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub major_version: u32,
    pub minor_version: u32,
    pub bundle_id: String,
    pub entries: Vec<BundleEntry>,
}

/// Parse a `.NET` Single-File bundle header from a native apphost executable's bytes.
pub fn parse_bundle(data: &[u8]) -> Option<Bundle> {
    if data.len() < 64 {
        return None;
    }
    let sig_pos = data.windows(BUNDLE_SIG.len()).position(|w| w == BUNDLE_SIG)?;
    if sig_pos < 8 {
        return None;
    }
    let hdr_off = i64::from_le_bytes(data[sig_pos - 8..sig_pos].try_into().ok()?);
    let hdr_off = usize::try_from(hdr_off).ok()?;
    if hdr_off == 0 || hdr_off.checked_add(12).is_none_or(|e| e > data.len()) {
        return None;
    }
    let mut pos = hdr_off;
    let major = u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?);
    let minor = u32::from_le_bytes(data.get(pos + 4..pos + 8)?.try_into().ok()?);
    let file_count = i32::from_le_bytes(data.get(pos + 8..pos + 12)?.try_into().ok()?);
    pos += 12;
    if !(0..=100_000).contains(&file_count) || major == 0 || major > 10 {
        return None;
    }
    let bundle_id = read_7bit_string(data, &mut pos)?;
    // Version 2+ includes deps.json offset/size, runtimeconfig.json offset/size, and flags (5 * 8 = 40 bytes).
    if major >= 2 {
        pos = pos.checked_add(40)?;
        if pos > data.len() {
            return None;
        }
    }

    let mut entries = Vec::with_capacity((file_count as usize).min(1024));
    for _ in 0..file_count {
        let raw_off = i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?);
        let raw_size = i64::from_le_bytes(data.get(pos + 8..pos + 16)?.try_into().ok()?);
        pos += 16;
        let raw_comp = if major >= 6 {
            let cs = i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?);
            pos += 8;
            cs
        } else {
            0
        };
        if raw_off < 0 || raw_size < 0 || raw_comp < 0 {
            return None;
        }
        let offset = raw_off as u64;
        let size = raw_size as u64;
        let compressed_size = raw_comp as u64;
        let file_type = *data.get(pos)?;
        pos += 1;
        let relative_path = read_7bit_string(data, &mut pos)?;
        entries.push(BundleEntry {
            relative_path,
            offset,
            size,
            compressed_size,
            file_type,
        });
    }

    Some(Bundle {
        major_version: major,
        minor_version: minor,
        bundle_id,
        entries,
    })
}

/// Extract the raw (decompressed if needed) bytes of a `BundleEntry` from `data`.
pub fn extract_entry(data: &[u8], entry: &BundleEntry) -> Option<Vec<u8>> {
    let most = crate::util::limits::BUNDLE_ENTRY.bytes();
    let start = usize::try_from(entry.offset).ok()?;
    if entry.compressed_size > 0 {
        let comp_len = usize::try_from(entry.compressed_size).ok()?;
        let end = start.checked_add(comp_len)?;
        let raw = data.get(start..end)?;
        let dec = flate2::read::ZlibDecoder::new(raw);
        let cap = usize::try_from(entry.size).unwrap_or(0).min(1 << 20);
        let mut out = Vec::with_capacity(cap);
        dec.take(most as u64 + 1).read_to_end(&mut out).ok()?;
        if out.len() > most {
            crate::util::left_out::note(&entry.relative_path, &crate::util::limits::BUNDLE_ENTRY.over());
            return None;
        }
        Some(out)
    } else {
        let size = usize::try_from(entry.size).ok()?;
        let end = start.checked_add(size)?;
        Some(data.get(start..end)?.to_vec())
    }
}

fn read_7bit_string(data: &[u8], pos: &mut usize) -> Option<String> {
    let mut len = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        len |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    let end = pos.checked_add(len)?;
    let s = std::str::from_utf8(data.get(*pos..end)?).ok()?.to_string();
    *pos = end;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overflowing_header_offset() {
        let mut data = vec![0u8; 80];
        // Place i64::MAX right before BUNDLE_SIG
        data[8..16].copy_from_slice(&i64::MAX.to_le_bytes());
        data[16..48].copy_from_slice(&BUNDLE_SIG);
        assert!(parse_bundle(&data).is_none());
    }
}
