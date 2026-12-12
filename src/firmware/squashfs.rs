//! Pure-Rust SquashFS v4 (`hsqs`, little-endian) reader and extractor.
//!
//! Supports uncompressed, gzip/zlib (`compression_id == 1`), and LZMA
//! (`compression_id == 2`) router rootfs images with zero external tools.

use std::collections::HashMap;
use std::io::Read;

const SQUASHFS_MAGIC: &[u8; 4] = b"hsqs";
const METADATA_BLOCK_SIZE: usize = 8192;
const MAX_EXTRACTED_TOTAL: usize = 256 * 1024 * 1024;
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
        let root_inode_ref = u64::from_le_bytes(data[32..40].try_into().unwrap());
        let bytes_used = u64::from_le_bytes(data[40..48].try_into().unwrap());
        let inode_table_start = u64::from_le_bytes(data[64..72].try_into().unwrap());
        let directory_table_start = u64::from_le_bytes(data[72..80].try_into().unwrap());
        let fragment_table_start = u64::from_le_bytes(data[80..88].try_into().unwrap());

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
        let off = disk_off as usize;
        if off + 2 > self.data.len() {
            return Err(format!("SquashFS metadata offset {disk_off:#x} out of bounds"));
        }
        let hdr = u16::from_le_bytes([self.data[off], self.data[off + 1]]);
        let uncompressed = (hdr & 0x8000) != 0;
        let len = (hdr & 0x7fff) as usize;
        if off + 2 + len > self.data.len() {
            return Err(format!("SquashFS metadata block at {disk_off:#x} truncated"));
        }
        let raw = &self.data[off + 2..off + 2 + len];
        let bytes = if uncompressed {
            raw.to_vec()
        } else {
            self.decompress_block(raw, METADATA_BLOCK_SIZE)?
        };
        let next_off = disk_off + 2 + len as u64;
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
        let mut out = Vec::with_capacity(len);
        let mut cur_disk = table_base + block_rel;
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
        Ok((out, cur_disk - table_base, cur_off))
    }

    fn load_fragment_table(&mut self) -> Result<(), String> {
        let count = self.super_.fragments as usize;
        if count == 0 || self.super_.fragment_table_start == u64::MAX {
            return Ok(());
        }
        let entries_per_block = METADATA_BLOCK_SIZE / 16;
        let num_meta_blocks = count.div_ceil(entries_per_block);
        let tbl_off = self.super_.fragment_table_start as usize;
        if tbl_off + num_meta_blocks * 8 > self.data.len() {
            return Err("SquashFS fragment lookup table out of bounds".into());
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..num_meta_blocks {
            let p_off = tbl_off + i * 8;
            let meta_disk = u64::from_le_bytes(self.data[p_off..p_off + 8].try_into().unwrap());
            let (blk, _) = self.read_meta_block(meta_disk)?;
            for chunk in blk.as_chunks::<16>().0 {
                if entries.len() >= count {
                    break;
                }
                let start = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                let size = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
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
        let off = disk_off as usize;
        if off + len > self.data.len() {
            return Err(format!("SquashFS data block at {disk_off:#x} out of bounds"));
        }
        let raw = &self.data[off..off + len];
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
                        u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64,
                        u16::from_le_bytes(b[8..10].try_into().unwrap()) as usize,
                        u16::from_le_bytes(b[10..12].try_into().unwrap()) as usize,
                    )
                } else {
                    let (b, _, _) = self.read_meta_bytes(itbl, next_blk, next_off, 24)?;
                    (
                        u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64,
                        u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize,
                        u16::from_le_bytes(b[14..16].try_into().unwrap()) as usize,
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
                    let count = u32::from_le_bytes(dir_bytes[cur..cur + 4].try_into().unwrap()) as usize + 1;
                    let start_blk = u32::from_le_bytes(dir_bytes[cur + 4..cur + 8].try_into().unwrap()) as u64;
                    cur += 12;
                    for _ in 0..count {
                        if cur + 8 > dir_bytes.len() {
                            break;
                        }
                        let ent_off = u16::from_le_bytes(dir_bytes[cur..cur + 2].try_into().unwrap()) as u64;
                        let name_len = u16::from_le_bytes(dir_bytes[cur + 6..cur + 8].try_into().unwrap()) as usize + 1;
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
                        let _ = self.walk_inode(child_ref, &child_path, depth + 1, out);
                    }
                }
            }
            2 | 9 => {
                // Basic (2) or Extended (9) Regular File
                let (blocks_start, file_size, frag_idx, frag_off, after_blk, after_off) = if inode_type == 2 {
                    let (b, nb, no) = self.read_meta_bytes(itbl, next_blk, next_off, 16)?;
                    (
                        u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64,
                        u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize,
                        u32::from_le_bytes(b[4..8].try_into().unwrap()),
                        u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize,
                        nb,
                        no,
                    )
                } else {
                    let (b, nb, no) = self.read_meta_bytes(itbl, next_blk, next_off, 40)?;
                    (
                        u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize,
                        u32::from_le_bytes(b[28..32].try_into().unwrap()),
                        u32::from_le_bytes(b[32..36].try_into().unwrap()) as usize,
                        nb,
                        no,
                    )
                };
                if self.total_extracted + file_size > MAX_EXTRACTED_TOTAL {
                    return Ok(());
                }
                let bs = self.super_.block_size as usize;
                let has_frag = frag_idx != u32::MAX;
                let num_blocks = if has_frag {
                    file_size / bs
                } else {
                    file_size.div_ceil(bs)
                };
                let (sizes_raw, _, _) =
                    self.read_meta_bytes(itbl, after_blk, after_off, num_blocks * 4)?;
                let mut file_bytes = Vec::with_capacity(file_size);
                let mut cur_disk = blocks_start;
                for i in 0..num_blocks {
                    let sz_field = u32::from_le_bytes(sizes_raw[i * 4..i * 4 + 4].try_into().unwrap());
                    let disk_len = (sz_field & 0x00ff_ffff) as u64;
                    let remain = (file_size - file_bytes.len()).min(bs);
                    let blk = self.read_data_block(cur_disk, sz_field, remain)?;
                    let take = blk.len().min(remain);
                    file_bytes.extend_from_slice(&blk[..take]);
                    cur_disk += disk_len;
                }
                if has_frag {
                    let tail = file_size - file_bytes.len();
                    if tail > 0 {
                        let frag = self.read_fragment(frag_idx)?;
                        if frag_off + tail <= frag.len() {
                            file_bytes.extend_from_slice(&frag[frag_off..frag_off + tail]);
                        }
                    }
                }
                self.total_extracted += file_bytes.len();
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
