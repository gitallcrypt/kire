//! Pure-Rust embedded filesystem extractors:
//! - **CPIO `newc`** (`070701` / `070702`, Linux initramfs)
//! - **JFFS2** (`0x1985` LE / `0x8519` BE, supporting `NONE`, `ZERO`, `ZLIB`, and `RTIME`)

use crate::util::left_out;
use crate::util::limits::JFFS2_FILE;
use std::collections::HashMap;
use std::io::Read;

/// CPIO SVR4 portable (`newc`) magic without/with CRC.
pub const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
pub const CPIO_CRC_MAGIC: &[u8; 6] = b"070702";

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn parse_hex8(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(b).ok()?;
    u32::from_str_radix(s, 16).ok()
}

/// Extract regular files from a CPIO `newc` / `crc` archive (Linux initramfs).
pub fn extract_cpio_newc(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if data.len() < 110 || (&data[0..6] != CPIO_NEWC_MAGIC && &data[0..6] != CPIO_CRC_MAGIC) {
        return Err("not a CPIO newc archive".into());
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 110 <= data.len() {
        let magic = &data[pos..pos + 6];
        if magic != CPIO_NEWC_MAGIC && magic != CPIO_CRC_MAGIC {
            break;
        }
        let mode = parse_hex8(&data[pos + 14..pos + 22]).ok_or("bad CPIO mode")?;
        let filesize = parse_hex8(&data[pos + 54..pos + 62]).ok_or("bad CPIO filesize")? as usize;
        let namesize = parse_hex8(&data[pos + 94..pos + 102]).ok_or("bad CPIO namesize")? as usize;
        let Some(name_end) = pos.checked_add(110).and_then(|p| p.checked_add(namesize)) else {
            break;
        };
        if namesize == 0 || name_end > data.len() {
            break;
        }
        let name_bytes = &data[pos + 110..name_end];
        let name = String::from_utf8_lossy(
            name_bytes.strip_suffix(&[0]).unwrap_or(name_bytes),
        )
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
        let data_start = align4(name_end);
        if name == "TRAILER!!!" {
            break;
        }
        let data_end = data_start.saturating_add(filesize);
        if data_end > data.len() {
            break;
        }
        // S_IFREG == 0o100000
        if (mode & 0o170000) == 0o100000 && !name.is_empty() {
            out.push((name, data[data_start..data_end].to_vec()));
        }
        pos = align4(data_end);
    }
    if out.is_empty() {
        return Err("CPIO archive contained no regular files".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// JFFS2 (little-endian 0x1985 and big-endian 0x8519)
// ---------------------------------------------------------------------------

const JFFS2_MAGIC: u16 = 0x1985;
const JFFS2_NODETYPE_DIRENT: u16 = 0xe001;
const JFFS2_NODETYPE_INODE: u16 = 0xe002;
const JFFS2_COMPR_NONE: u8 = 0x00;
const JFFS2_COMPR_ZERO: u8 = 0x01;
const JFFS2_COMPR_RTIME: u8 = 0x02;
const JFFS2_COMPR_ZLIB: u8 = 0x06;

fn r16(b: &[u8], off: usize, be: bool) -> Option<u16> {
    let arr: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(if be { u16::from_be_bytes(arr) } else { u16::from_le_bytes(arr) })
}

fn r32(b: &[u8], off: usize, be: bool) -> Option<u32> {
    let arr: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if be { u32::from_be_bytes(arr) } else { u32::from_le_bytes(arr) })
}

/// Detect whether `data` starts with a JFFS2 filesystem and return `Some(big_endian)`.
pub fn detect_jffs2(data: &[u8]) -> Option<bool> {
    if data.len() < 12 {
        return None;
    }
    let magic_le = u16::from_le_bytes([data[0], data[1]]);
    let magic_be = u16::from_be_bytes([data[0], data[1]]);
    let be = if magic_le == JFFS2_MAGIC {
        false
    } else if magic_be == JFFS2_MAGIC {
        true
    } else {
        return None;
    };
    let nodetype = r16(data, 2, be)?;
    let totlen = r32(data, 4, be)? as usize;
    let valid_type = matches!(nodetype, JFFS2_NODETYPE_DIRENT | JFFS2_NODETYPE_INODE | 0x2003 | 0x2004);
    if valid_type && totlen >= 12 && totlen <= data.len() {
        Some(be)
    } else {
        None
    }
}

/// Pure-Rust JFFS2 RTIME decompressor (used for small blocks in JFFS2 inodes).
fn decompress_jffs2_rtime(src: &[u8], dst_len: usize) -> Vec<u8> {
    let mut dst = Vec::with_capacity(dst_len);
    let mut positions = [0usize; 256];
    let mut pos = 0usize;
    while dst.len() < dst_len && pos + 2 <= src.len() {
        let val = src[pos];
        let repeat = src[pos + 1] as usize;
        pos += 2;
        dst.push(val);
        let backoffs = positions[val as usize];
        positions[val as usize] = dst.len();
        if repeat > 0 {
            for copy_from in (backoffs..).take(repeat) {
                if dst.len() >= dst_len || copy_from >= dst.len() {
                    break;
                }
                let b = dst[copy_from];
                dst.push(b);
            }
        }
    }
    dst.resize(dst_len, 0);
    dst
}

type Jffs2Files = Vec<(String, Vec<u8>)>;
type Jffs2Chunk = (u32, usize, usize, Vec<u8>);


/// Extract regular files from a JFFS2 filesystem image (little- or big-endian).
pub fn extract_jffs2(data: &[u8]) -> Result<(bool, Jffs2Files), String> {
    let be = detect_jffs2(data).ok_or("not a JFFS2 filesystem")?;

    // (pino, name) -> (version, ino, dtype)
    let mut dirents: HashMap<(u32, String), (u32, u32, u8)> = HashMap::new();
    // ino -> Vec<(version, offset, dsize, payload)>
    let mut inodes: HashMap<u32, Vec<Jffs2Chunk>> = HashMap::new();
    let most = JFFS2_FILE.bytes();
    // Files a part of which is larger than any file may be.
    let mut too_large = std::collections::HashSet::new();

    let mut pos = 0usize;
    while pos + 12 <= data.len() {
        let Some(magic) = r16(data, pos, be) else {
            break;
        };
        if magic != JFFS2_MAGIC {
            pos = align4(pos + 4);
            continue;
        }
        let nodetype = r16(data, pos + 2, be).unwrap_or(0);
        let totlen = r32(data, pos + 4, be).unwrap_or(0) as usize;
        if totlen < 12 || pos.checked_add(totlen).is_none_or(|e| e > data.len()) {
            pos = align4(pos + 4);
            continue;
        }
        match nodetype {
            JFFS2_NODETYPE_DIRENT if totlen >= 40 => {
                let pino = r32(data, pos + 12, be).unwrap_or(0);
                let version = r32(data, pos + 16, be).unwrap_or(0);
                let ino = r32(data, pos + 20, be).unwrap_or(0);
                let nsize = data[pos + 28] as usize;
                let dtype = data[pos + 29];
                if 40 + nsize <= totlen {
                    let name = String::from_utf8_lossy(&data[pos + 40..pos + 40 + nsize]).into_owned();
                    let key = (pino, name);
                    let replace = dirents.get(&key).is_none_or(|(v, _, _)| version >= *v);
                    if replace {
                        dirents.insert(key, (version, ino, dtype));
                    }
                }
            }
            JFFS2_NODETYPE_INODE if totlen >= 68 => {
                let ino = r32(data, pos + 12, be).unwrap_or(0);
                let version = r32(data, pos + 16, be).unwrap_or(0);
                let offset = r32(data, pos + 44, be).unwrap_or(0) as usize;
                let csize = r32(data, pos + 48, be).unwrap_or(0) as usize;
                let dsize = r32(data, pos + 52, be).unwrap_or(0) as usize;
                let compr = data[pos + 56];
                let whole = 68usize.checked_add(csize).is_some_and(|e| e <= totlen);
                if whole && dsize > most {
                    too_large.insert(ino);
                } else if whole {
                    let raw = &data[pos + 68..pos + 68 + csize];
                    let decoded = match compr {
                        JFFS2_COMPR_NONE => Some(raw.to_vec()),
                        JFFS2_COMPR_ZERO => Some(vec![0u8; dsize]),
                        JFFS2_COMPR_RTIME => Some(decompress_jffs2_rtime(raw, dsize)),
                        JFFS2_COMPR_ZLIB => {
                            let max_dec = dsize.max(64 * 1024);
                            let dec = flate2::read::ZlibDecoder::new(raw);
                            let mut buf = Vec::with_capacity(dsize.min(65536));
                            dec.take(max_dec as u64 + 1)
                                .read_to_end(&mut buf)
                                .ok()
                                .filter(|_| buf.len() <= max_dec)
                                .map(|_| buf)
                        }
                        _ => None,
                    };
                    if let Some(payload) = decoded {
                        inodes.entry(ino).or_default().push((version, offset, dsize, payload));
                    }
                }
            }
            _ => {}
        }
        pos = align4(pos + totlen);
    }

    // Reconstruct directory paths from root inode 1
    let mut children: HashMap<u32, Vec<(String, u32, u8)>> = HashMap::new();
    for ((pino, name), (_, ino, dtype)) in dirents {
        if ino != 0 {
            children.entry(pino).or_default().push((name, ino, dtype));
        }
    }

    let mut out = Vec::new();
    let mut stack: Vec<(u32, String)> = vec![(1, String::new())];
    let mut visited = std::collections::HashSet::new();
    while let Some((dir_ino, prefix)) = stack.pop() {
        if !visited.insert(dir_ino) {
            continue;
        }
        let Some(entries) = children.get(&dir_ino) else {
            continue;
        };
        for (name, ino, dtype) in entries {
            let full = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            // DT_DIR == 4, DT_REG == 8 (or fallback when dtype == 0 and inode has data)
            if *dtype == 4 {
                stack.push((*ino, full));
            } else if (*dtype == 8 || *dtype == 0) && too_large.contains(ino) {
                left_out::note(&full, &JFFS2_FILE.over());
            } else if (*dtype == 8 || *dtype == 0)
                && let Some(chunks) = inodes.get_mut(ino)
            {
                chunks.sort_by_key(|(v, _, _, _)| *v);
                let max_end = chunks
                    .iter()
                    .map(|(_, off, dsz, p)| off.saturating_add((*dsz).max(p.len())))
                    .max()
                    .unwrap_or(0);
                if max_end > most {
                    left_out::note(&full, &JFFS2_FILE.over());
                    continue;
                }
                let mut file_buf = vec![0u8; max_end];
                for (_, off, _, payload) in chunks.iter() {
                    let end = off.saturating_add(payload.len()).min(file_buf.len());
                    if end > *off {
                        file_buf[*off..end].copy_from_slice(&payload[..end - *off]);
                    }
                }
                out.push((full, file_buf));
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0));
    if out.is_empty() {
        return Err("JFFS2 image contained no extractable regular files".into());
    }
    Ok((be, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jffs2_rejects_huge_chunk_offset_without_oom() {
        let mut jffs2 = Vec::new();
        let dname = b"big.bin";
        let dtot = (40 + dname.len()) as u32;
        jffs2.extend_from_slice(&0x1985u16.to_le_bytes());
        jffs2.extend_from_slice(&0xe001u16.to_le_bytes());
        jffs2.extend_from_slice(&dtot.to_le_bytes());
        jffs2.extend_from_slice(&0u32.to_le_bytes());
        jffs2.extend_from_slice(&1u32.to_le_bytes());
        jffs2.extend_from_slice(&1u32.to_le_bytes());
        jffs2.extend_from_slice(&2u32.to_le_bytes());
        jffs2.extend_from_slice(&0u32.to_le_bytes());
        jffs2.push(dname.len() as u8);
        jffs2.push(8);
        jffs2.extend_from_slice(&0u16.to_le_bytes());
        jffs2.extend_from_slice(&0u32.to_le_bytes());
        jffs2.extend_from_slice(&0u32.to_le_bytes());
        jffs2.extend_from_slice(dname);
        while !jffs2.len().is_multiple_of(4) {
            jffs2.push(0xff);
        }
        // Inode chunk claiming offset 0xffff_ff00 (4 GiB)
        let start = jffs2.len();
        jffs2.resize(start + 72, 0);
        jffs2[start..start + 2].copy_from_slice(&0x1985u16.to_le_bytes());
        jffs2[start + 2..start + 4].copy_from_slice(&0xe002u16.to_le_bytes());
        jffs2[start + 4..start + 8].copy_from_slice(&72u32.to_le_bytes());
        jffs2[start + 12..start + 16].copy_from_slice(&2u32.to_le_bytes());
        jffs2[start + 16..start + 20].copy_from_slice(&1u32.to_le_bytes());
        jffs2[start + 44..start + 48].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
        jffs2[start + 48..start + 52].copy_from_slice(&4u32.to_le_bytes());
        jffs2[start + 52..start + 56].copy_from_slice(&4u32.to_le_bytes());
        jffs2[start + 56] = JFFS2_COMPR_NONE;
        assert!(extract_jffs2(&jffs2).is_err());
        // Said, not only missing.
        let e = crate::firmware::extract_firmware(&jffs2).and_then(|r| r.err()).unwrap_or_default();
        assert!(e.ends_with("; left out: big.bin (over 64 MB; KIRE_MAX_JFFS2_FILE)"), "{e}");
    }
}
