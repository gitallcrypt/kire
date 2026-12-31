//! Pure-Rust SquashFS v4 (`hsqs`, little-endian) reader and extractor.
//!
//! Supports uncompressed, gzip/zlib (`compression_id == 1`), and LZMA
//! (`compression_id == 2`) router rootfs images with zero external tools.

use crate::util::left_out;
use crate::util::limits::SQUASHFS;
use std::collections::HashMap;
use std::io::Read;

const SQUASHFS_MAGIC: &[u8; 4] = b"hsqs";
const METADATA_BLOCK_SIZE: usize = 8192;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct SquashSuper {
    pub inodes: u32,
    pub block_size: u32,
    pub fragments: u32,
    pub compression_id: u16,
    pub root_inode_ref: u64,
    pub bytes_used: u64,
    pub inode_table_start: u64,
    pub directory_table_start: u64,
    pub fragment_table_start: u64,
}

impl SquashSuper {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 96 || &data[..4] != SQUASHFS_MAGIC {
            return Err("not a SquashFS v4 (hsqs) image".into());
        }
        let major = u16::from_le_bytes([data[28], data[29]]);
        let minor = u16::from_le_bytes([data[30], data[31]]);
        if major != 4 {
            return Err(format!("unsupported SquashFS version {major}.{minor} (only v4 supported)"));
        }
        let inodes = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let block_size = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
        let fragments = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
        let compression_id = u16::from_le_bytes([data[20], data[21]]);
        let root_inode_ref = crate::util::bytes::u64_le(data, 32).ok_or("truncated SquashFS header")?;
        let bytes_used = crate::util::bytes::u64_le(data, 40).ok_or("truncated SquashFS header")?;
        let inode_table_start = crate::util::bytes::u64_le(data, 64).ok_or("truncated SquashFS header")?;
        let directory_table_start = crate::util::bytes::u64_le(data, 72).ok_or("truncated SquashFS header")?;
        let fragment_table_start = crate::util::bytes::u64_le(data, 80).ok_or("truncated SquashFS header")?;

        if block_size == 0 || !block_size.is_power_of_two() || block_size > 1024 * 1024 {
            return Err(format!("invalid SquashFS block_size {block_size}"));
        }
        Ok(Self {
            inodes,
            block_size,
            fragments,
            compression_id,
            root_inode_ref,
            bytes_used,
            inode_table_start,
            directory_table_start,
            fragment_table_start,
        })
    }

    pub fn compression_name(&self) -> &'static str {
        match self.compression_id {
            1 => "gzip",
            2 => "lzma",
            3 => "lzo",
            4 => "xz",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SquashFile {
    pub path: String,
    pub data: Vec<u8>,
}

struct FragmentEntry {
    start: u64,
    size: u32,
}

struct Reader<'a> {
    data: &'a [u8],
    super_: SquashSuper,
    meta_cache: HashMap<u64, (Vec<u8>, u64)>,
    frag_entries: Vec<FragmentEntry>,
    frag_cache: HashMap<u32, Vec<u8>>,
    total_extracted: usize,
}

/// Extract all regular files from a SquashFS v4 image.
pub fn extract_all(data: &[u8]) -> Result<(SquashSuper, Vec<SquashFile>), String> {
    let super_ = SquashSuper::parse(data)?;
    let mut r = Reader {
        data,
        super_: super_.clone(),
        meta_cache: HashMap::new(),
        frag_entries: Vec::new(),
        frag_cache: HashMap::new(),
        total_extracted: 0,
    };
    r.load_fragment_table()?;
    let mut files = Vec::new();
    r.walk_inode(super_.root_inode_ref, "", 0, &mut files)?;
    Ok((super_, files))
}

impl<'a> Reader<'a> {
    fn decompress_block(&self, raw: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
        match self.super_.compression_id {
            1 => {
                let dec = flate2::read::ZlibDecoder::new(raw);
                let mut out = Vec::new();
                dec.take(max_out as u64 + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("SquashFS zlib error: {e}"))?;
                if out.len() > max_out {
                    return Err("SquashFS zlib block exceeded max size".into());
                }
                Ok(out)
            }
            2 => super::lzma::decompress_lzma_alone(raw, max_out),
            4 => super::lzma::decompress_xz(raw, max_out),
            other => Err(format!(
                "unsupported SquashFS compression id {other} ({})",
                self.super_.compression_name()
            )),
        }
    }

    fn read_meta_block(&mut self, disk_off: u64) -> Result<(Vec<u8>, u64), String> {
        if let Some(cached) = self.meta_cache.get(&disk_off) {
            return Ok(cached.clone());
        }
        let off = usize::try_from(disk_off)
            .map_err(|_| format!("SquashFS metadata offset {disk_off:#x} out of bounds"))?;
        let hdr_end = off
            .checked_add(2)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| format!("SquashFS metadata offset {disk_off:#x} out of bounds"))?;
        let hdr = u16::from_le_bytes([self.data[off], self.data[off + 1]]);
        let uncompressed = (hdr & 0x8000) != 0;
        let len = (hdr & 0x7fff) as usize;
        let blk_end = hdr_end
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| format!("SquashFS metadata block at {disk_off:#x} truncated"))?;
        let raw = &self.data[hdr_end..blk_end];
        let bytes = if uncompressed {
            raw.to_vec()
        } else {
            self.decompress_block(raw, METADATA_BLOCK_SIZE)?
        };
        let next_off = disk_off
            .checked_add(2 + len as u64)
            .ok_or_else(|| format!("SquashFS metadata offset overflow at {disk_off:#x}"))?;
        self.meta_cache.insert(disk_off, (bytes.clone(), next_off));
        Ok((bytes, next_off))
    }

    fn read_meta_bytes(
        &mut self,
        table_base: u64,
        block_rel: u64,
        inner_off: usize,
        len: usize,
    ) -> Result<(Vec<u8>, u64, usize), String> {
        let mut out = Vec::with_capacity(len.min(65536));
        let mut cur_disk = table_base
            .checked_add(block_rel)
            .ok_or("SquashFS metadata offset overflow")?;
        let mut cur_off = inner_off;

        while out.len() < len {
            let (blk, next_disk) = self.read_meta_block(cur_disk)?;
            if cur_off >= blk.len() {
                return Err("SquashFS metadata inner offset past block end".into());
            }
            let take = (len - out.len()).min(blk.len() - cur_off);
            out.extend_from_slice(&blk[cur_off..cur_off + take]);
            cur_off += take;
            if cur_off == blk.len() {
                cur_disk = next_disk;
                cur_off = 0;
            }
        }
        let rel = cur_disk
            .checked_sub(table_base)
            .ok_or("SquashFS metadata relative offset underflow")?;
        Ok((out, rel, cur_off))
    }

    fn load_fragment_table(&mut self) -> Result<(), String> {
        let count = self.super_.fragments as usize;
        if count == 0 || self.super_.fragment_table_start == u64::MAX {
            return Ok(());
        }
        let entries_per_block = METADATA_BLOCK_SIZE / 16;
        let num_meta_blocks = count.div_ceil(entries_per_block);
        let tbl_off = usize::try_from(self.super_.fragment_table_start)
            .map_err(|_| "SquashFS fragment lookup table out of bounds".to_string())?;
        let tbl_bytes = num_meta_blocks
            .checked_mul(8)
            .and_then(|n| tbl_off.checked_add(n))
            .ok_or("SquashFS fragment lookup table out of bounds")?;
        if tbl_bytes > self.data.len() {
            return Err("SquashFS fragment lookup table out of bounds".into());
        }
        let mut entries = Vec::with_capacity(count.min(4096));
        for i in 0..num_meta_blocks {
            let p_off = tbl_off + i * 8;
            let meta_disk = crate::util::bytes::u64_le(self.data, p_off)
                .ok_or("SquashFS fragment lookup table out of bounds")?;
            let (blk, _) = self.read_meta_block(meta_disk)?;
            for chunk in blk.as_chunks::<16>().0 {
                if entries.len() >= count {
                    break;
                }
                let start = crate::util::bytes::u64_le(chunk, 0).unwrap_or(0);
                let size = crate::util::bytes::u32_le(chunk, 8).unwrap_or(0);
                entries.push(FragmentEntry { start, size });
            }
        }
        self.frag_entries = entries;
        Ok(())
    }

    fn read_data_block(&self, disk_off: u64, raw_size_field: u32, max_out: usize) -> Result<Vec<u8>, String> {
        let uncompressed = (raw_size_field & (1 << 24)) != 0;
        let len = (raw_size_field & 0x00ff_ffff) as usize;
        if len == 0 {
            return Ok(vec![0u8; max_out]);
        }
        let off = usize::try_from(disk_off)
            .map_err(|_| format!("SquashFS data block at {disk_off:#x} out of bounds"))?;
        let end = off
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| format!("SquashFS data block at {disk_off:#x} out of bounds"))?;
        let raw = &self.data[off..end];
        if uncompressed {
            Ok(raw.to_vec())
        } else {
            self.decompress_block(raw, max_out)
        }
    }

    fn read_fragment(&mut self, idx: u32) -> Result<Vec<u8>, String> {
        if let Some(cached) = self.frag_cache.get(&idx) {
            return Ok(cached.clone());
        }
        let entry = self
            .frag_entries
            .get(idx as usize)
            .ok_or_else(|| format!("SquashFS fragment index {idx} out of bounds"))?;
        let data = self.read_data_block(entry.start, entry.size, self.super_.block_size as usize)?;
        self.frag_cache.insert(idx, data.clone());
        Ok(data)
    }

    fn walk_inode(
        &mut self,
        inode_ref: u64,
        path: &str,
        depth: usize,
        out: &mut Vec<SquashFile>,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let blk_rel = inode_ref >> 16;
        let inner_off = (inode_ref & 0xffff) as usize;
        let itbl = self.super_.inode_table_start;

        // Common 16-byte inode header
        let (hdr, next_blk, next_off) = self.read_meta_bytes(itbl, blk_rel, inner_off, 16)?;
        let inode_type = u16::from_le_bytes([hdr[0], hdr[1]]);

        match inode_type {
            1 | 8 => {
                // Basic (1) or Extended (8) Directory
                let (dir_blk, dir_size, dir_off) = if inode_type == 1 {
                    let (b, _, _) = self.read_meta_bytes(itbl, next_blk, next_off, 16)?;
                    (
                        crate::util::bytes::u32_le(&b, 0).unwrap_or(0) as u64,
                        crate::util::bytes::u16_le(&b, 8).unwrap_or(0) as usize,
                        crate::util::bytes::u16_le(&b, 10).unwrap_or(0) as usize,
                    )
                } else {
                    let (b, _, _) = self.read_meta_bytes(itbl, next_blk, next_off, 24)?;
                    (
                        crate::util::bytes::u32_le(&b, 8).unwrap_or(0) as u64,
                        crate::util::bytes::u32_le(&b, 4).unwrap_or(0) as usize,
                        crate::util::bytes::u16_le(&b, 14).unwrap_or(0) as usize,
                    )
                };
                // Directory size includes 3 bytes for `.` / `..` virtual entries
                let payload_len = dir_size.saturating_sub(3);
                if payload_len == 0 {
                    return Ok(());
                }
                let dtbl = self.super_.directory_table_start;
                let (dir_bytes, _, _) = self.read_meta_bytes(dtbl, dir_blk, dir_off, payload_len)?;
                let mut cur = 0usize;
                while cur + 12 <= dir_bytes.len() {
                    let count = crate::util::bytes::u32_le(&dir_bytes, cur).unwrap_or(0) as usize + 1;
                    let start_blk = crate::util::bytes::u32_le(&dir_bytes, cur + 4).unwrap_or(0) as u64;
                    cur += 12;
                    for _ in 0..count {
                        if cur + 8 > dir_bytes.len() {
                            break;
                        }
                        let ent_off = crate::util::bytes::u16_le(&dir_bytes, cur).unwrap_or(0) as u64;
                        let name_len = crate::util::bytes::u16_le(&dir_bytes, cur + 6).unwrap_or(0) as usize + 1;
                        cur += 8;
                        if cur + name_len > dir_bytes.len() {
                            break;
                        }
                        let name = String::from_utf8_lossy(&dir_bytes[cur..cur + name_len]).to_string();
                        cur += name_len;
                        if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
                            continue;
                        }
                        let child_path = if path.is_empty() {
                            name
                        } else {
                            format!("{path}/{name}")
                        };
                        let child_ref = (start_blk << 16) | ent_off;
                        // (A folder's own are said by themselves.)
                        if let Err(e) = self.walk_inode(child_ref, &child_path, depth + 1, out) {
                            left_out::note(&child_path, &e);
                        }
                    }
                }
            }
            2 | 9 => {
                // Basic (2) or Extended (9) Regular File
                let (blocks_start, file_size, frag_idx, frag_off, after_blk, after_off) = if inode_type == 2 {
                    let (b, nb, no) = self.read_meta_bytes(itbl, next_blk, next_off, 16)?;
                    (
                        crate::util::bytes::u32_le(&b, 0).unwrap_or(0) as u64,
                        crate::util::bytes::u32_le(&b, 12).unwrap_or(0) as usize,
                        crate::util::bytes::u32_le(&b, 4).unwrap_or(0),
                        crate::util::bytes::u32_le(&b, 8).unwrap_or(0) as usize,
                        nb,
                        no,
                    )
                } else {
                    let (b, nb, no) = self.read_meta_bytes(itbl, next_blk, next_off, 40)?;
                    (
                        crate::util::bytes::u64_le(&b, 0).unwrap_or(0),
                        crate::util::bytes::u64_le(&b, 8).unwrap_or(0) as usize,
                        crate::util::bytes::u32_le(&b, 28).unwrap_or(0),
                        crate::util::bytes::u32_le(&b, 32).unwrap_or(0) as usize,
                        nb,
                        no,
                    )
                };
                if self.total_extracted.saturating_add(file_size) > SQUASHFS.bytes() {
                    left_out::note(path, &format!("all together {}", SQUASHFS.over()));
                    return Ok(());
                }
                let bs = self.super_.block_size as usize;
                let has_frag = frag_idx != u32::MAX;
                let num_blocks = if has_frag {
                    file_size / bs
                } else {
                    file_size.div_ceil(bs)
                };
                let sizes_len = num_blocks
                    .checked_mul(4)
                    .ok_or("SquashFS file block list overflow")?;
                let (sizes_raw, _, _) =
                    self.read_meta_bytes(itbl, after_blk, after_off, sizes_len)?;
                let mut file_bytes = Vec::with_capacity(file_size.min(1 << 20));
                let mut cur_disk = blocks_start;
                for i in 0..num_blocks {
                    let sz_field = crate::util::bytes::u32_le(&sizes_raw, i * 4).unwrap_or(0);
                    let disk_len = (sz_field & 0x00ff_ffff) as u64;
                    let remain = (file_size - file_bytes.len()).min(bs);
                    let blk = self.read_data_block(cur_disk, sz_field, remain)?;
                    let take = blk.len().min(remain);
                    file_bytes.extend_from_slice(&blk[..take]);
                    cur_disk = cur_disk
                        .checked_add(disk_len)
                        .ok_or("SquashFS data block offset overflow")?;
                }
                if has_frag {
                    let tail = file_size - file_bytes.len();
                    if tail > 0 {
                        let frag = self.read_fragment(frag_idx)?;
                        if let Some(end) = frag_off.checked_add(tail)
                            && end <= frag.len()
                        {
                            file_bytes.extend_from_slice(&frag[frag_off..end]);
                        }
                    }
                }
                self.total_extracted = self.total_extracted.saturating_add(file_bytes.len());
                out.push(SquashFile {
                    path: path.to_string(),
                    data: file_bytes,
                });
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_superblock_offsets_return_err_not_panic() {
        let mut img = vec![0u8; 128];
        img[0..4].copy_from_slice(SQUASHFS_MAGIC);
        img[12..16].copy_from_slice(&4096u32.to_le_bytes()); // block_size
        img[16..20].copy_from_slice(&100u32.to_le_bytes()); // fragments
        img[20..22].copy_from_slice(&1u16.to_le_bytes()); // gzip
        img[28..30].copy_from_slice(&4u16.to_le_bytes()); // major v4
        // Near-u64::MAX fragment_table_start (not u64::MAX sentinel): previously overflowed usize
        img[80..88].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        assert!(extract_all(&img).is_err());

        // Valid fragment_table_start sentinel, huge inode_table_start
        img[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
        img[64..72].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        assert!(extract_all(&img).is_err());
    }
}
