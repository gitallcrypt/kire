//! Pure-Rust U-Boot FIT (Flattened Image Tree / Flattened Device Tree, `0xD00DFEED`)
//! parser and image extractor.
//!
//! Supports both standard inline `data` properties and modern external-data FIT
//! images (`data-offset` / `data-position` + `data-size`), with automatic
//! `gzip`, `lzma`, and `xz` decompression.

use std::io::Read;

/// Flattened Device Tree magic (`0xD00DFEED`, big-endian).
pub const FDT_MAGIC: [u8; 4] = [0xd0, 0x0d, 0xfe, 0xed];

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FitImage {
    pub name: String,
    pub description: String,
    pub kind: String,
    pub arch: String,
    pub compression: String,
    pub load_addr: Option<u64>,
    pub entry_addr: Option<u64>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FitArchive {
    pub description: String,
    pub total_size: usize,
    pub images: Vec<FitImage>,
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    let arr: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn cstr_from(b: &[u8], off: usize) -> Option<&str> {
    let rest = b.get(off..)?;
    let end = rest.iter().position(|&c| c == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}

fn prop_str(val: &[u8]) -> String {
    let end = val.iter().position(|&c| c == 0).unwrap_or(val.len());
    String::from_utf8_lossy(&val[..end]).into_owned()
}

fn prop_u64(val: &[u8]) -> Option<u64> {
    match val.len() {
        4 => be32(val, 0).map(u64::from),
        8 => be64(val, 0),
        _ => None,
    }
}

/// Quick check whether `data` starts with a valid FDT header that contains a
/// FIT `/images` node.
pub fn parse_fit(data: &[u8]) -> Option<FitArchive> {
    if data.len() < 40 || data[0..4] != FDT_MAGIC {
        return None;
    }
    let totalsize = be32(data, 4)? as usize;
    let off_struct = be32(data, 8)? as usize;
    let off_strings = be32(data, 12)? as usize;
    let size_strings = be32(data, 32)? as usize;
    let size_struct = be32(data, 36)? as usize;

    if totalsize < 40 || totalsize > data.len() {
        return None;
    }
    if off_struct + size_struct > totalsize || off_strings + size_strings > totalsize {
        return None;
    }

    let struct_blk = &data[off_struct..off_struct + size_struct];
    let strings_blk = &data[off_strings..off_strings + size_strings];
    let ext_base = align4(totalsize);

    let mut pos = 0usize;
    let mut path: Vec<String> = Vec::new();
    let mut root_desc = String::new();
    let mut images: Vec<FitImage> = Vec::new();

    #[derive(Default)]
    struct PendingImage {
        name: String,
        description: String,
        kind: String,
        arch: String,
        compression: String,
        load_addr: Option<u64>,
        entry_addr: Option<u64>,
        inline_data: Option<Vec<u8>>,
        data_offset: Option<usize>,
        data_position: Option<usize>,
        data_size: Option<usize>,
    }

    let mut cur: Option<PendingImage> = None;

    while pos + 4 <= struct_blk.len() {
        let tok = be32(struct_blk, pos)?;
        pos += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let name = cstr_from(struct_blk, pos)?.to_string();
                pos = align4(pos + name.len() + 1);
                if path.len() == 2 && path[1] == "images" && !name.is_empty() {
                    cur = Some(PendingImage {
                        name: name.clone(),
                        ..Default::default()
                    });
                }
                path.push(name);
            }
            FDT_END_NODE => {
                if path.len() == 3
                    && path[1] == "images"
                    && let Some(p) = cur.take()
                {
                    let raw = if let Some(d) = p.inline_data {
                        Some(d)
                    } else if let Some(sz) = p.data_size {
                        let start = if let Some(abs_pos) = p.data_position {
                            Some(abs_pos)
                        } else {
                            p.data_offset.map(|rel| ext_base + rel)
                        };
                        start.and_then(|s| data.get(s..s.saturating_add(sz)).map(|sl| sl.to_vec()))
                    } else {
                        None
                    };
                    if let Some(raw_bytes) = raw {
                        let decompressed = decompress_fit_payload(&raw_bytes, &p.compression);
                        images.push(FitImage {
                            name: p.name,
                            description: p.description,
                            kind: p.kind,
                            arch: p.arch,
                            compression: p.compression,
                            load_addr: p.load_addr,
                            entry_addr: p.entry_addr,
                            data: decompressed,
                        });
                    }
                }
                path.pop();
            }
            FDT_PROP => {
                let len = be32(struct_blk, pos)? as usize;
                let nameoff = be32(struct_blk, pos + 4)? as usize;
                pos += 8;
                let val = struct_blk.get(pos..pos + len)?;
                pos = align4(pos + len);
                let prop_name = cstr_from(strings_blk, nameoff).unwrap_or("");

                if path.len() == 1 && prop_name == "description" {
                    root_desc = prop_str(val);
                } else if path.len() == 3
                    && path[1] == "images"
                    && let Some(p) = cur.as_mut()
                {
                    match prop_name {
                        "description" => p.description = prop_str(val),
                        "type" => p.kind = prop_str(val),
                        "arch" => p.arch = prop_str(val),
                        "compression" => p.compression = prop_str(val),
                        "load" => p.load_addr = prop_u64(val),
                        "entry" => p.entry_addr = prop_u64(val),
                        "data" => p.inline_data = Some(val.to_vec()),
                        "data-offset" => p.data_offset = prop_u64(val).map(|v| v as usize),
                        "data-position" => p.data_position = prop_u64(val).map(|v| v as usize),
                        "data-size" => p.data_size = prop_u64(val).map(|v| v as usize),
                        _ => {}
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return None,
        }
    }

    if images.is_empty() {
        return None;
    }

    Some(FitArchive {
        description: root_desc,
        total_size: totalsize,
        images,
    })
}

fn decompress_fit_payload(raw: &[u8], compression: &str) -> Vec<u8> {
    match compression {
        "gzip" => {
            let mut dec = flate2::read::GzDecoder::new(raw);
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                return out;
            }
        }
        "lzma" => {
            if let Ok(out) = super::lzma::decompress_lzma_alone(raw, 128 * 1024 * 1024) {
                return out;
            }
        }
        "xz" => {
            if let Ok(out) = super::lzma::decompress_xz(raw, 128 * 1024 * 1024) {
                return out;
            }
        }
        _ => {}
    }
    raw.to_vec()
}
