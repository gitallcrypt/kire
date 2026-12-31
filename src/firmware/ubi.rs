//! Pure-Rust UBI (`UBI#`) NAND image parser and logical volume reassembler.
//!
//! Scans physical eraseblocks (PEBs), reads EC (`UBI#`) and VID (`UBI!`)
//! headers, extracts volume names from the internal layout volume
//! (`0x7fff_efff`), and reassembles each data volume in logical eraseblock
//! (LEB) order. If a reassembled volume contains SquashFS v4 (`hsqs`), callers
//! can unpack it directly.

use crate::util::left_out;
use crate::util::limits::UBI_VOLUME;
use std::collections::{BTreeMap, HashMap};

pub const UBI_EC_MAGIC: [u8; 4] = *b"UBI#";
const UBI_VID_MAGIC: [u8; 4] = *b"UBI!";
const UBI_LAYOUT_VOL_ID: u32 = 0x7fff_efff;

#[derive(Debug, Clone)]
pub struct UbiVolume {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UbiInfo {
    pub peb_size: usize,
    pub peb_count: usize,
    pub volume_names: Vec<String>,
}

/// Inspect a UBI image starting at `data[0..]` without copying all volume data.
pub fn inspect(data: &[u8]) -> Option<UbiInfo> {
    let (peb_size, vid_off, data_off) = detect_geometry(data)?;
    let _leb_size = peb_size.checked_sub(data_off)?;
    let mut peb_count = 0usize;
    let mut vol_names: HashMap<u32, String> = HashMap::new();
    let mut vol_ids = std::collections::BTreeSet::new();

    let mut pos = 0usize;
    while pos + peb_size <= data.len() && data[pos..pos + 4] == UBI_EC_MAGIC {
        peb_count += 1;
        let vid = &data[pos + vid_off..pos + vid_off + 64];
        if vid[..4] == UBI_VID_MAGIC {
            let vol_id = u32::from_be_bytes(vid[8..12].try_into().ok()?);
            let lnum = u32::from_be_bytes(vid[12..16].try_into().ok()?);
            if vol_id == UBI_LAYOUT_VOL_ID && lnum == 0 && vol_names.is_empty() {
                parse_layout_table(&data[pos + data_off..pos + peb_size], &mut vol_names);
            } else if vol_id < UBI_LAYOUT_VOL_ID {
                vol_ids.insert(vol_id);
            }
        }
        pos += peb_size;
    }
    if peb_count == 0 {
        return None;
    }
    let volume_names = vol_ids
        .into_iter()
        .map(|id| vol_names.remove(&id).unwrap_or_else(|| format!("vol_{id}")))
        .collect();
    Some(UbiInfo {
        peb_size,
        peb_count,
        volume_names,
    })
}

/// Reassemble all non-internal volumes from a UBI image starting at `data[0..]`.
pub fn extract_volumes(data: &[u8]) -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    let (peb_size, vid_off, data_off) =
        detect_geometry(data).ok_or("not a valid UBI image (could not determine PEB geometry)")?;
    let leb_size = peb_size
        .checked_sub(data_off)
        .ok_or("invalid UBI data_offset")?;

    let mut peb_count = 0usize;
    let mut vol_names: HashMap<u32, String> = HashMap::new();
    let mut vol_lebs: BTreeMap<u32, BTreeMap<u32, usize>> = BTreeMap::new();

    let mut pos = 0usize;
    while pos + peb_size <= data.len() && data[pos..pos + 4] == UBI_EC_MAGIC {
        peb_count += 1;
        let vid = &data[pos + vid_off..pos + vid_off + 64];
        if vid[..4] == UBI_VID_MAGIC {
            let vol_id = u32::from_be_bytes([vid[8], vid[9], vid[10], vid[11]]);
            let lnum = u32::from_be_bytes([vid[12], vid[13], vid[14], vid[15]]);
            if vol_id == UBI_LAYOUT_VOL_ID {
                if lnum == 0 && vol_names.is_empty() {
                    parse_layout_table(&data[pos + data_off..pos + peb_size], &mut vol_names);
                }
            } else if vol_id < UBI_LAYOUT_VOL_ID {
                vol_lebs.entry(vol_id).or_default().insert(lnum, pos + data_off);
            }
        }
        pos += peb_size;
    }

    let mut volumes = Vec::new();
    let mut names_out = Vec::new();
    for (id, lebs) in vol_lebs {
        let name = vol_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("vol_{id}"));
        names_out.push(name.clone());
        let max_lnum = lebs.keys().next_back().copied().unwrap_or(0) as usize;
        let total = (max_lnum + 1).saturating_mul(leb_size);
        if total > UBI_VOLUME.bytes() {
            left_out::note(&name, &UBI_VOLUME.over());
            continue;
        }
        let mut buf = vec![0xffu8; total];
        for (lnum, off) in lebs {
            let dst = (lnum as usize) * leb_size;
            buf[dst..dst + leb_size].copy_from_slice(&data[off..off + leb_size]);
        }
        volumes.push(UbiVolume { name, data: buf });
    }

    let info = UbiInfo {
        peb_size,
        peb_count,
        volume_names: names_out,
    };
    Ok((info, volumes))
}

fn detect_geometry(data: &[u8]) -> Option<(usize, usize, usize)> {
    if data.len() < 64 || data[..4] != UBI_EC_MAGIC || data[4] != 1 {
        return None;
    }
    let vid_off = u32::from_be_bytes(data[16..20].try_into().ok()?) as usize;
    let data_off = u32::from_be_bytes(data[20..24].try_into().ok()?) as usize;
    if vid_off < 64 || vid_off.checked_add(64).is_none_or(|e| e > data_off) || data_off > 65536 {
        return None;
    }
    // Find second `UBI#` header at a power-of-two PEB stride (16 KiB .. 1 MiB)
    for shift in 14..=20 {
        let peb = 1usize << shift;
        if data_off < peb && peb + 64 <= data.len() && data[peb..peb + 4] == UBI_EC_MAGIC {
            return Some((peb, vid_off, data_off));
        }
    }
    None
}

/// Parse UBI volume table records (172 bytes each: `reserved_pebs(4)`, `alignment(4)`,
/// `data_pad(4)`, `vol_type(1)`, `upd_marker(1)`, `name_len(2)`, `name(128)`, ...).
fn parse_layout_table(leb0: &[u8], out: &mut HashMap<u32, String>) {
    const REC_SIZE: usize = 172;
    for (id, rec) in leb0.as_chunks::<REC_SIZE>().0.iter().take(128).enumerate() {
        let reserved_pebs = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
        let name_len = u16::from_be_bytes([rec[14], rec[15]]) as usize;
        if reserved_pebs > 0 && name_len > 0 && name_len <= 127 {
            let name = String::from_utf8_lossy(&rec[16..16 + name_len])
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                out.insert(id as u32, name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_vid_header_extending_past_data_off_or_peb() {
        let peb = 16384usize;
        let mut data = vec![0u8; peb * 2];
        for off in [0, peb] {
            data[off..off + 4].copy_from_slice(&UBI_EC_MAGIC);
            data[off + 4] = 1;
            // vid_off = 16380, data_off = 16384: vid header (64 bytes) would run past peb!
            data[off + 16..off + 20].copy_from_slice(&16380u32.to_be_bytes());
            data[off + 20..off + 24].copy_from_slice(&(peb as u32).to_be_bytes());
        }
        assert!(inspect(&data).is_none());
        assert!(extract_volumes(&data).is_err());
    }
}
