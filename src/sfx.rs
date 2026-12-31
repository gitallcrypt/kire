//! Self-extracting archive (SFX) payload inspection and extraction without
//! running the stub:
//! - **Microsoft CAB** (`MSCF\0\0\0\0`, including IExpress / `.rsrc` CABs)
//! - **7-Zip** (`7z\xbc\xaf\x27\x1c`, `Copy` / `Deflate` / `LZMA` / `LZMA2` / `BCJ`,
//!   supporting both plain `kHeader` and compressed `kEncodedHeader`)
//! - **NSIS** (`\xef\xbe\xad\xdeNullsoftInst`, non-solid and solid zlib/LZMA)
//! - **Inno Setup** (`Inno Setup Setup Data (...)` + `zlb\x1a` streams)

use crate::util::left_out;
use crate::util::limits::{INNO_STREAM, NSIS_ITEM, SEVENZ_FOLDER};
use std::io::{Cursor, Read};

pub const CAB_MAGIC: &[u8; 8] = b"MSCF\0\0\0\0";
pub const SEVENZ_MAGIC: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
pub const NSIS_MAGIC: &[u8; 16] = b"\xef\xbe\xad\xdeNullsoftInst";
pub const INNO_MAGIC: &[u8; 21] = b"Inno Setup Setup Data";

/// Result of extracting an embedded SFX archive payload.
pub struct SfxExtracted {
    pub summary: String,
    pub files: Vec<(String, Vec<u8>)>,
}

// ===========================================================================
// 1. Microsoft CAB (`cab` crate)
// ===========================================================================

/// Locate a valid CAB archive inside `data` starting at or after `from`.
pub fn find_cab(data: &[u8], from: usize) -> Option<usize> {
    let start = from.min(data.len());
    let mut pos = start;
    while pos + 36 <= data.len() {
        let rel = data[pos..].windows(8).position(|w| w == CAB_MAGIC)?;
        let at = pos + rel;
        if cab::Cabinet::new(Cursor::new(&data[at..])).is_ok() {
            return Some(at);
        }
        pos = at + 8;
    }
    None
}

/// Format a one-line summary of a CAB archive's files for `file --scan`.
pub fn list_cab(data: &[u8]) -> String {
    let Ok(cabinet) = cab::Cabinet::new(Cursor::new(data)) else {
        return "cabinet archive".into();
    };
    let mut names: Vec<String> = Vec::new();
    let mut total: u64 = 0;
    for folder in cabinet.folder_entries() {
        for f in folder.file_entries() {
            total += f.uncompressed_size() as u64;
            names.push(f.name().to_string());
        }
    }
    if names.is_empty() {
        return "cabinet archive".into();
    }
    let shown: Vec<&str> = names.iter().take(12).map(|s| s.as_str()).collect();
    format!(
        "cabinet archive: {} file{}, {total} bytes unpacked: {}{} (unpack takes them out)",
        names.len(),
        if names.len() == 1 { "" } else { "s" },
        shown.join(", "),
        if names.len() > shown.len() { ", ..." } else { "" }
    )
}

/// Extract all files from a CAB archive without running any stub.
pub fn extract_cab(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut cabinet = cab::Cabinet::new(Cursor::new(data))
        .map_err(|e| format!("failed to parse CAB archive: {e}"))?;
    let mut names: Vec<String> = Vec::new();
    for folder in cabinet.folder_entries() {
        for f in folder.file_entries() {
            names.push(f.name().to_string());
        }
    }
    let mut out = Vec::new();
    for name in names {
        let mut reader = cabinet
            .read_file(&name)
            .map_err(|e| format!("failed to read CAB entry `{name}`: {e}"))?;
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to decompress CAB entry `{name}`: {e}"))?;
        let clean = name.replace('\\', "/").trim_start_matches('/').to_string();
        out.push((clean, buf));
    }
    if out.is_empty() {
        return Err("CAB archive contained no files".into());
    }
    Ok(out)
}

// ===========================================================================
// 2. 7-Zip (`7z\xbc\xaf\x27\x1c`) â€” pure-Rust parser & extractor
// ===========================================================================

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0a;
const K_FOLDER: u8 = 0x0b;
const K_CODERS_UNPACK_SIZE: u8 = 0x0c;
const K_NUM_UNPACK_STREAM: u8 = 0x0d;
const K_EMPTY_STREAM: u8 = 0x0e;
const K_EMPTY_FILE: u8 = 0x0f;
const K_NAME: u8 = 0x11;
const K_ENCODED_HEADER: u8 = 0x17;

struct SzReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SzReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("7z header truncated")?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("7z length overflow")?;
        let sl = self.data.get(self.pos..end).ok_or("7z header truncated")?;
        self.pos = end;
        Ok(sl)
    }

    /// 7z variable-length uint64 encoding.
    fn num(&mut self) -> Result<u64, String> {
        let first = self.u8()?;
        let mut mask = 0x80u8;
        let mut val = 0u64;
        for i in 0..8 {
            if (first & mask) == 0 {
                let high = (first & (mask - 1)) as u64;
                return Ok(val | (high << (8 * i)));
            }
            let b = self.u8()? as u64;
            val |= b << (8 * i);
            mask >>= 1;
        }
        Ok(val)
    }

    fn skip_digests(&mut self, count: usize) -> Result<(), String> {
        let all_def = self.u8()?;
        let n = if all_def != 0 {
            count
        } else {
            let bits = self.bytes(count.div_ceil(8))?;
            (0..count)
                .filter(|&i| (bits[i / 8] & (0x80 >> (i % 8))) != 0)
                .count()
        };
        self.bytes(n * 4)?;
        Ok(())
    }
}

#[derive(Clone)]
struct SzCoder {
    method: Vec<u8>,
    props: Vec<u8>,
}

#[derive(Clone)]
struct SzFolder {
    coders: Vec<SzCoder>,
    unpack_sizes: Vec<u64>,
}

#[derive(Default)]
struct SzStreamsInfo {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<SzFolder>,
    /// Number of sub-streams per folder (defaults to 1 per folder).
    num_substreams: Vec<usize>,
    /// Unpack sizes of each sub-stream across all folders.
    substream_sizes: Vec<u64>,
}

fn parse_sz_streams_info(r: &mut SzReader<'_>) -> Result<SzStreamsInfo, String> {
    let mut info = SzStreamsInfo::default();
    loop {
        match r.u8()? {
            K_END => break,
            K_PACK_INFO => {
                info.pack_pos = r.num()?;
                let num_pack = usize::try_from(r.num()?)
                    .ok()
                    .filter(|&n| n <= 65_536)
                    .ok_or("7z too many pack streams")?;
                loop {
                    match r.u8()? {
                        K_END => break,
                        K_SIZE => {
                            for _ in 0..num_pack {
                                info.pack_sizes.push(r.num()?);
                            }
                        }
                        K_CRC => r.skip_digests(num_pack)?,
                        other => return Err(format!("unsupported 7z PackInfo id {other:#x}")),
                    }
                }
            }
            K_UNPACK_INFO => loop {
                match r.u8()? {
                    K_END => break,
                    K_FOLDER => {
                        let num_folders = usize::try_from(r.num()?)
                            .ok()
                            .filter(|&n| n <= 65_536)
                            .ok_or("7z too many folders")?;
                        let external = r.u8()?;
                        if external != 0 {
                            return Err("7z external folder data not supported".into());
                        }
                        for _ in 0..num_folders {
                            let num_coders = usize::try_from(r.num()?)
                                .ok()
                                .filter(|&n| n <= 64)
                                .ok_or("7z too many coders")?;
                            let mut coders = Vec::with_capacity(num_coders);
                            let mut total_in = 0usize;
                            let mut total_out = 0usize;
                            for _ in 0..num_coders {
                                let flags = r.u8()?;
                                let id_size = (flags & 0x0f) as usize;
                                let is_complex = (flags & 0x10) != 0;
                                let has_attrs = (flags & 0x20) != 0;
                                let method = r.bytes(id_size)?.to_vec();
                                let (in_s, out_s) = if is_complex {
                                    (
                                        usize::try_from(r.num()?).map_err(|_| "7z stream count overflow")?,
                                        usize::try_from(r.num()?).map_err(|_| "7z stream count overflow")?,
                                    )
                                } else {
                                    (1, 1)
                                };
                                total_in = total_in
                                    .checked_add(in_s)
                                    .ok_or("7z coder stream count overflow")?;
                                total_out = total_out
                                    .checked_add(out_s)
                                    .ok_or("7z coder stream count overflow")?;
                                let props = if has_attrs {
                                    let psz = usize::try_from(r.num()?)
                                        .map_err(|_| "7z coder props size overflow")?;
                                    r.bytes(psz)?.to_vec()
                                } else {
                                    Vec::new()
                                };
                                coders.push(SzCoder { method, props });
                            }
                            let bind_pairs = total_out.saturating_sub(1);
                            for _ in 0..bind_pairs {
                                let _in_idx = r.num()?;
                                let _out_idx = r.num()?;
                            }
                            let packed_streams = total_in.saturating_sub(bind_pairs);
                            if packed_streams > 1 {
                                for _ in 0..packed_streams {
                                    let _idx = r.num()?;
                                }
                            }
                            info.folders.push(SzFolder {
                                coders,
                                unpack_sizes: Vec::new(),
                            });
                        }
                    }
                    K_CODERS_UNPACK_SIZE => {
                        for f in &mut info.folders {
                            let n = f.coders.len();
                            for _ in 0..n {
                                f.unpack_sizes.push(r.num()?);
                            }
                        }
                    }
                    K_CRC => r.skip_digests(info.folders.len())?,
                    other => return Err(format!("unsupported 7z UnpackInfo id {other:#x}")),
                }
            },
            K_SUB_STREAMS_INFO => {
                info.num_substreams = vec![1; info.folders.len()];
                loop {
                    match r.u8()? {
                        K_END => break,
                        K_NUM_UNPACK_STREAM => {
                            info.num_substreams.clear();
                            for _ in 0..info.folders.len() {
                                info.num_substreams.push(r.num()? as usize);
                            }
                        }
                        K_SIZE => {
                            info.substream_sizes.clear();
                            for (fi, &cnt) in info.num_substreams.iter().enumerate() {
                                let folder_sz = info.folders[fi]
                                    .unpack_sizes
                                    .last()
                                    .copied()
                                    .unwrap_or(0);
                                let mut sum = 0u64;
                                for _ in 0..cnt.saturating_sub(1) {
                                    let sz = r.num()?;
                                    sum = sum.saturating_add(sz);
                                    info.substream_sizes.push(sz);
                                }
                                if cnt > 0 {
                                    info.substream_sizes.push(folder_sz.saturating_sub(sum));
                                }
                            }
                        }
                        K_CRC => {
                            let total: usize = info.num_substreams.iter().sum();
                            r.skip_digests(total)?;
                        }
                        other => return Err(format!("unsupported 7z SubStreamsInfo id {other:#x}")),
                    }
                }
            }
            other => return Err(format!("unsupported 7z StreamsInfo id {other:#x}")),
        }
    }
    if info.num_substreams.is_empty() {
        info.num_substreams = vec![1; info.folders.len()];
    }
    if info.substream_sizes.is_empty() {
        for f in &info.folders {
            info.substream_sizes
                .push(f.unpack_sizes.last().copied().unwrap_or(0));
        }
    }
    Ok(info)
}

fn decode_sz_folder(packed: &[u8], folder: &SzFolder) -> Result<Vec<u8>, String> {
    let most = SEVENZ_FOLDER.bytes();
    let mut buf = packed.to_vec();
    // Apply coders in reverse order if chained (e.g. [BCJ, LZMA2] -> decode LZMA2, then BCJ),
    // or forward for single coder.
    let mut order: Vec<usize> = (0..folder.coders.len()).collect();
    if folder.coders.len() > 1 && folder.coders[0].method.as_slice() == [0x03, 0x03, 0x01, 0x03] {
        order.reverse();
    }
    for idx in order {
        let coder = &folder.coders[idx];
        let unpack_sz = folder.unpack_sizes.get(idx).copied();
        match coder.method.as_slice() {
            [0x00] => {} // Copy
            [0x03, 0x01, 0x01] => {
                // LZMA1
                let props: [u8; 5] = coder
                    .props
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid 7z LZMA1 props length".to_string())?;
                buf = crate::firmware::lzma::decompress_lzma_props(&props, &buf, unpack_sz, most)?;
            }
            [0x21] => {
                // LZMA2
                let prop = *coder.props.first().ok_or("missing 7z LZMA2 dict prop")?;
                buf = crate::firmware::lzma::decompress_lzma2_raw(&buf, prop, most)?;
            }
            [0x04, 0x01, 0x08] => {
                // Deflate
                let dec = flate2::read::DeflateDecoder::new(&buf[..]);
                let mut out = Vec::new();
                dec.take(most as u64 + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("7z deflate failed: {e}"))?;
                if out.len() > most {
                    return Err(format!("7z deflate output exceeded cap of {most} bytes"));
                }
                buf = out;
            }
            [0x03, 0x03, 0x01, 0x03] => {
                // x86 BCJ filter (E8/E9 relative-to-absolute undo)
                bcj_x86_decode(&mut buf);
            }
            other => {
                return Err(format!("unsupported 7z coder method {:02x?}", other));
            }
        }
    }
    Ok(buf)
}

fn bcj_x86_decode(buf: &mut [u8]) {
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        if buf[i] == 0xe8 || buf[i] == 0xe9 {
            let v = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let rel = v.wrapping_sub((i + 5) as u32);
            buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

struct SzParsed {
    streams: SzStreamsInfo,
    names: Vec<String>,
    empty_streams: Vec<bool>,
    empty_files: Vec<bool>,
}

fn parse_7z_header(data: &[u8]) -> Result<SzParsed, String> {
    if data.len() < 32 || &data[0..6] != SEVENZ_MAGIC {
        return Err("not a 7-zip archive".into());
    }
    let next_off = crate::util::bytes::u64_le(data, 12).ok_or("not a 7-zip archive")? as usize;
    let next_size = crate::util::bytes::u64_le(data, 20).ok_or("not a 7-zip archive")? as usize;
    let hdr_start = 32usize.checked_add(next_off).ok_or("7z header offset overflow")?;
    let hdr_end = hdr_start.checked_add(next_size).ok_or("7z header size overflow")?;
    let mut hdr_bytes = data
        .get(hdr_start..hdr_end)
        .ok_or("7z next header out of bounds")?
        .to_vec();

    // Decode kEncodedHeader if needed
    if hdr_bytes.first() == Some(&K_ENCODED_HEADER) {
        let mut r = SzReader::new(&hdr_bytes[1..]);
        let enc = parse_sz_streams_info(&mut r)?;
        if enc.folders.is_empty() || enc.pack_sizes.is_empty() {
            return Err("7z encoded header has no folder".into());
        }
        let pstart = usize::try_from(enc.pack_pos)
            .ok()
            .and_then(|p| 32usize.checked_add(p))
            .ok_or("7z encoded header offset overflow")?;
        let plen = usize::try_from(enc.pack_sizes[0])
            .map_err(|_| "7z encoded header size overflow")?;
        let pend = pstart
            .checked_add(plen)
            .ok_or("7z encoded header size overflow")?;
        let packed = data.get(pstart..pend).ok_or("7z encoded header payload out of bounds")?;
        hdr_bytes = decode_sz_folder(packed, &enc.folders[0])?;
    }

    let mut r = SzReader::new(&hdr_bytes);
    if r.u8()? != K_HEADER {
        return Err("7z header missing kHeader marker".into());
    }

    let mut streams = SzStreamsInfo::default();
    let mut names: Vec<String> = Vec::new();
    let mut empty_streams: Vec<bool> = Vec::new();
    let mut empty_files: Vec<bool> = Vec::new();

    loop {
        match r.u8()? {
            K_END => break,
            K_MAIN_STREAMS_INFO => {
                streams = parse_sz_streams_info(&mut r)?;
            }
            K_FILES_INFO => {
                let num_files = usize::try_from(r.num()?)
                    .ok()
                    .filter(|&n| n <= 1_000_000)
                    .ok_or("7z too many files")?;
                empty_streams = vec![false; num_files];
                loop {
                    let prop = r.u8()?;
                    if prop == K_END {
                        break;
                    }
                    let sz = r.num()? as usize;
                    let body = r.bytes(sz)?;
                    match prop {
                        K_NAME => {
                            if body.first() == Some(&0) {
                                let u16s: Vec<u16> = body[1..]
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|c| u16::from_le_bytes(*c))
                                    .collect();
                                for slice in u16s.split(|&c| c == 0) {
                                    if !slice.is_empty() {
                                        names.push(String::from_utf16_lossy(slice));
                                    }
                                }
                            }
                        }
                        K_EMPTY_STREAM => {
                            for (i, slot) in empty_streams.iter_mut().enumerate() {
                                if let Some(&b) = body.get(i / 8) {
                                    *slot = (b & (0x80 >> (i % 8))) != 0;
                                }
                            }
                        }
                        K_EMPTY_FILE => {
                            let n_empty = empty_streams.iter().filter(|&&b| b).count();
                            empty_files = (0..n_empty)
                                .map(|i| body.get(i / 8).is_some_and(|&b| (b & (0x80 >> (i % 8))) != 0))
                                .collect();
                        }
                        _ => {}
                    }
                }
            }
            other => {
                // Skip unknown top-level property if possible
                let _ = other;
                break;
            }
        }
    }

    Ok(SzParsed {
        streams,
        names,
        empty_streams,
        empty_files,
    })
}

/// Locate a valid 7-Zip archive inside `data` starting at or after `from`.
pub fn find_7z(data: &[u8], from: usize) -> Option<usize> {
    let start = from.min(data.len());
    let mut pos = start;
    while pos + 32 <= data.len() {
        let rel = data[pos..].windows(6).position(|w| w == SEVENZ_MAGIC)?;
        let at = pos + rel;
        if parse_7z_header(&data[at..]).is_ok() {
            return Some(at);
        }
        pos = at + 6;
    }
    None
}

/// Format a one-line summary of a 7-Zip archive's files for `file --scan`.
pub fn list_7z(data: &[u8]) -> String {
    let Ok(parsed) = parse_7z_header(data) else {
        return "7-zip archive".into();
    };
    if parsed.names.is_empty() {
        return "7-zip archive".into();
    }
    let total: u64 = parsed.streams.substream_sizes.iter().sum();
    let shown: Vec<&str> = parsed.names.iter().take(12).map(|s| s.as_str()).collect();
    format!(
        "7-zip archive: {} file{}, {total} bytes unpacked: {}{} (unpack takes them out)",
        parsed.names.len(),
        if parsed.names.len() == 1 { "" } else { "s" },
        shown.join(", "),
        if parsed.names.len() > shown.len() { ", ..." } else { "" }
    )
}

/// Extract all regular files from a 7-Zip archive without running any stub.
pub fn extract_7z(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let parsed = parse_7z_header(data)?;
    // Decompress each folder and slice into substreams
    let mut substreams: Vec<Option<Vec<u8>>> = Vec::new();
    let mut pack_off = usize::try_from(parsed.streams.pack_pos)
        .ok()
        .and_then(|p| 32usize.checked_add(p))
        .ok_or("7z pack offset overflow")?;
    let mut sub_idx = 0usize;

    for (fi, folder) in parsed.streams.folders.iter().enumerate() {
        let psize = usize::try_from(*parsed.streams.pack_sizes.get(fi).ok_or("7z missing pack size")?)
            .map_err(|_| "7z pack size overflow")?;
        let pack_end = pack_off.checked_add(psize).ok_or("7z pack offset overflow")?;
        let packed = data
            .get(pack_off..pack_end)
            .ok_or("7z folder data truncated")?;
        pack_off = pack_end;
        let cnt = *parsed.streams.num_substreams.get(fi).unwrap_or(&1);
        // (Too large: its files left out, said below by their names.)
        let decoded = match decode_sz_folder(packed, folder) {
            Err(e) if e.contains(" cap ") => {
                substreams.extend((0..cnt).map(|_| None));
                sub_idx += cnt;
                continue;
            }
            d => d?,
        };
        let mut cursor = 0usize;
        for _ in 0..cnt {
            let sz = *parsed.streams.substream_sizes.get(sub_idx).unwrap_or(&(decoded.len() as u64)) as usize;
            sub_idx += 1;
            let end = cursor.saturating_add(sz).min(decoded.len());
            substreams.push(Some(decoded[cursor..end].to_vec()));
            cursor = end;
        }
    }

    let mut out = Vec::new();
    let mut stream_i = 0usize;
    let mut empty_i = 0usize;
    for (i, name) in parsed.names.iter().enumerate() {
        let clean = name.replace('\\', "/").trim_start_matches('/').to_string();
        if *parsed.empty_streams.get(i).unwrap_or(&false) {
            let is_empty_file = *parsed.empty_files.get(empty_i).unwrap_or(&false);
            empty_i += 1;
            if is_empty_file {
                out.push((clean, Vec::new()));
            }
            continue;
        }
        match substreams.get(stream_i) {
            Some(Some(bytes)) => out.push((clean, bytes.clone())),
            Some(None) => left_out::note(&clean, &SEVENZ_FOLDER.over()),
            None => {}
        }
        stream_i += 1;
    }

    if out.is_empty() {
        return Err("7-zip archive contained no extractable files".into());
    }
    Ok(out)
}

// ===========================================================================
// 3. NSIS (`\xef\xbe\xad\xdeNullsoftInst`)
// ===========================================================================

/// Locate an NSIS `firstheader` (`flags`, `\xef\xbe\xad\xdeNullsoftInst`,
/// `header_size`, `archive_size`) inside `data`.
pub fn find_nsis(data: &[u8]) -> Option<usize> {
    let sig_pos = data.windows(16).position(|w| w == NSIS_MAGIC)?;
    if sig_pos < 4 || sig_pos + 24 > data.len() {
        return None;
    }
    Some(sig_pos - 4)
}

/// Format a one-line summary of an NSIS installer overlay for `file --scan`.
pub fn list_nsis(data: &[u8]) -> String {
    if data.len() < 28 || &data[4..20] != NSIS_MAGIC {
        return "NSIS installer".into();
    }
    let header_size = crate::util::bytes::u32_le(data, 20).unwrap_or(0);
    let archive_size = crate::util::bytes::u32_le(data, 24).unwrap_or(0);
    format!(
        "NSIS installer payload (header={header_size} bytes, archive={archive_size} bytes; unpack extracts script/files)"
    )
}

/// Extract the decompressed NSIS header/script and embedded datablock entries
/// (supports non-solid zlib/LZMA and solid zlib/LZMA streams).
pub fn extract_nsis(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if data.len() < 28 || &data[4..20] != NSIS_MAGIC {
        return Err("not an NSIS payload".into());
    }
    let body = &data[28..];
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();

    // Try non-solid entry chain: each entry is [u32 size_with_flag, bytes...]
    // where bit 31 = compressed (raw deflate or LZMA).
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos + 4 <= body.len() && idx < 256 {
        let Some(raw_len) = crate::util::bytes::u32_le(body, pos) else {
            break;
        };
        let compressed = (raw_len & 0x8000_0000) != 0;
        let len = (raw_len & 0x7fff_ffff) as usize;
        if len == 0 || pos + 4 + len > body.len() {
            break;
        }
        let slice = &body[pos + 4..pos + 4 + len];
        let payload = if compressed {
            decompress_nsis_chunk(slice)
        } else {
            Unpacked::Bytes(slice.to_vec())
        };
        match payload {
            Unpacked::Bytes(bytes) => {
                let name = if idx == 0 {
                    "nsis_header.bin".to_string()
                } else {
                    let ext = if bytes.starts_with(b"MZ") { "exe" } else { "bin" };
                    format!("nsis_file_{idx}.{ext}")
                };
                out.push((name, bytes));
            }
            Unpacked::TooLarge => left_out::note(&format!("nsis_file_{idx}"), &NSIS_ITEM.over()),
            Unpacked::No => break,
        }
        pos += 4 + len;
        idx += 1;
    }

    // Fallback: solid NSIS stream starting right at `body` (LZMA or raw deflate)
    let solid = if out.is_empty() { decompress_nsis_chunk(body) } else { Unpacked::No };
    if let Unpacked::TooLarge = solid {
        left_out::note("the solid payload", &NSIS_ITEM.over());
    }
    if let Unpacked::Bytes(solid) = solid {
        // Solid stream starts with [u32 header_len, header_bytes, (u32 file_len, file_bytes)*]
        let mut cur = 0usize;
        let mut fi = 0usize;
        while cur + 4 <= solid.len() && fi < 256 {
            let Some(flen) = crate::util::bytes::u32_le(&solid, cur).map(|v| v as usize) else {
                break;
            };
            if flen == 0 || cur + 4 + flen > solid.len() {
                break;
            }
            let bytes = solid[cur + 4..cur + 4 + flen].to_vec();
            let name = if fi == 0 {
                "nsis_header.bin".to_string()
            } else {
                let ext = if bytes.starts_with(b"MZ") { "exe" } else { "bin" };
                format!("nsis_file_{fi}.{ext}")
            };
            out.push((name, bytes));
            cur += 4 + flen;
            fi += 1;
        }
        if out.is_empty() {
            out.push(("nsis_solid.bin".to_string(), solid));
        }
    }

    if out.is_empty() {
        return Err("could not decompress NSIS payload (unsupported compression)".into());
    }
    Ok(out)
}

enum Unpacked {
    Bytes(Vec<u8>),
    TooLarge,
    /// Not compressed in a way known here.
    No,
}

fn decompress_nsis_chunk(slice: &[u8]) -> Unpacked {
    let most = NSIS_ITEM.bytes();
    // Try raw deflate first (NSIS default zlib mode)
    let dec = flate2::read::DeflateDecoder::new(slice);
    let mut buf = Vec::new();
    if dec.take(most as u64 + 1).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
        return if buf.len() <= most { Unpacked::Bytes(buf) } else { Unpacked::TooLarge };
    }
    // Try NSIS LZMA (5-byte props + raw LZMA1 stream)
    if slice.len() >= 10
        && slice[0] < 225
        && let Ok(props) = <[u8; 5]>::try_from(&slice[..5])
    {
        return match crate::firmware::lzma::decompress_lzma_props(&props, &slice[5..], None, most) {
            Ok(out) if !out.is_empty() => Unpacked::Bytes(out),
            Err(e) if e.contains(" cap ") => Unpacked::TooLarge,
            _ => Unpacked::No,
        };
    }
    Unpacked::No
}

// ===========================================================================
// 4. Inno Setup (`Inno Setup Setup Data (...)` + `zlb\x1a` streams)
// ===========================================================================

/// Locate an Inno Setup `Inno Setup Setup Data (...)` header inside `data`.
pub fn find_inno(data: &[u8]) -> Option<usize> {
    data.windows(INNO_MAGIC.len()).position(|w| w == INNO_MAGIC)
}

/// Format a one-line summary of an Inno Setup installer for `file --scan`.
pub fn list_inno(data: &[u8]) -> String {
    let end = data.iter().take(64).position(|&b| b == 0).unwrap_or(data.len().min(64));
    let ver = String::from_utf8_lossy(&data[..end]);
    format!("{ver} (unpack extracts compressed header/payload streams)")
}

/// Extract compressed Inno Setup `zlb\x1a` header/payload blocks following the
/// `Inno Setup Setup Data (...)` version marker.
pub fn extract_inno(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let at = find_inno(data).ok_or("not an Inno Setup installer")?;
    let mut out = Vec::new();
    let rest = &data[at..];
    // Scan for `zlb\x1a` chunks (each followed by zlib stream or 4-byte chunked blocks)
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos + 8 <= rest.len() && idx < 64 {
        let Some(rel) = rest[pos..].windows(4).position(|w| w == b"zlb\x1a") else {
            break;
        };
        let zpos = pos + rel + 4;
        // Try direct zlib stream at zpos (or after 4-byte CRC/length prefix)
        let mut found = None;
        for skip in [0usize, 4, 8] {
            if zpos + skip + 2 <= rest.len()
                && rest[zpos + skip] == 0x78
                && matches!(rest[zpos + skip + 1], 0x01 | 0x5e | 0x9c | 0xda)
            {
                let most = INNO_STREAM.bytes();
                let dec = flate2::read::ZlibDecoder::new(&rest[zpos + skip..]);
                let mut buf = Vec::new();
                if dec.take(most as u64 + 1).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                    if buf.len() <= most {
                        found = Some(buf);
                    } else {
                        left_out::note(&format!("the stream at 0x{:x}", zpos + skip), &INNO_STREAM.over());
                    }
                    break;
                }
            }
        }
        if let Some(buf) = found {
            let name = if idx == 0 {
                "inno_header.bin".to_string()
            } else {
                format!("inno_stream_{idx}.bin")
            };
            out.push((name, buf));
            idx += 1;
        }
        pos = zpos;
    }
    if out.is_empty() {
        return Err("Inno Setup header found, but no readable zlb streams could be extracted".into());
    }
    Ok(out)
}

// ===========================================================================
// Unified entry point for `db unpack`
// ===========================================================================

/// Attempt to extract an embedded CAB, 7z, NSIS, or Inno Setup payload from
/// `data` without running the executable stub. What is left out is said in
/// the summary, or in the error.
pub fn extract_sfx(data: &[u8], overlay_from: usize) -> Option<Result<SfxExtracted, String>> {
    let (r, left) = crate::util::left_out::during(|| extract_payload(data, overlay_from));
    let Some(left) = left else { return r };
    Some(match r? {
        Ok(mut x) => {
            x.summary.push_str(&format!("; {left}"));
            Ok(x)
        }
        Err(e) => Err(format!("{e}; {left}")),
    })
}

fn extract_payload(data: &[u8], overlay_from: usize) -> Option<Result<SfxExtracted, String>> {
    // 1. 7-Zip SFX (overlay or standalone)
    if let Some(at) = find_7z(data, overlay_from).or_else(|| find_7z(data, 0)) {
        return Some(extract_7z(&data[at..]).map(|files| SfxExtracted {
            summary: format!(
                "a 7-zip archive at file offset 0x{at:x}: {} file{}",
                files.len(),
                if files.len() == 1 { "" } else { "s" }
            ),
            files,
        }));
    }
    // 2. Microsoft CAB SFX (IExpress in .rsrc or overlay)
    if let Some(at) = find_cab(data, overlay_from).or_else(|| find_cab(data, 0)) {
        return Some(extract_cab(&data[at..]).map(|files| SfxExtracted {
            summary: format!(
                "a cabinet (CAB) archive at file offset 0x{at:x}: {} file{}",
                files.len(),
                if files.len() == 1 { "" } else { "s" }
            ),
            files,
        }));
    }
    // 3. NSIS installer overlay
    if let Some(at) = find_nsis(data) {
        return Some(extract_nsis(&data[at..]).map(|files| SfxExtracted {
            summary: format!(
                "an NSIS installer payload at file offset 0x{at:x}: {} item{}",
                files.len(),
                if files.len() == 1 { "" } else { "s" }
            ),
            files,
        }));
    }
    // 4. Inno Setup installer
    if let Some(at) = find_inno(data) {
        return Some(extract_inno(data).map(|files| SfxExtracted {
            summary: format!(
                "an Inno Setup payload at file offset 0x{at:x}: {} stream{}",
                files.len(),
                if files.len() == 1 { "" } else { "s" }
            ),
            files,
        }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sfx_cab_7z_nsis_and_inno_extraction() {
        // 1. CAB embedded after a dummy PE stub
        let mut cab_builder = cab::CabinetBuilder::new();
        {
            let folder = cab_builder.add_folder(cab::CompressionType::MsZip);
            folder.add_file("app/hello.txt");
            folder.add_file("app/config.ini");
        }
        let mut cab_bytes = Vec::new();
        {
            let mut writer = cab_builder.build(Cursor::new(&mut cab_bytes)).unwrap();
            let mut f1 = writer.next_file().unwrap().unwrap();
            f1.write_all(b"hello from CAB SFX!\n").unwrap();
            let mut f2 = writer.next_file().unwrap().unwrap();
            f2.write_all(b"[main]\nok=1\n").unwrap();
            writer.finish().unwrap();
        }
        let mut cab_sfx = vec![0x90u8; 64];
        cab_sfx.extend_from_slice(&cab_bytes);
        assert!(list_cab(&cab_bytes).contains("app/hello.txt"));
        let res = extract_sfx(&cab_sfx, 64).unwrap().unwrap();
        assert!(res.summary.contains("cabinet (CAB)"));
        assert_eq!(res.files.len(), 2);
        assert_eq!(res.files[0], ("app/hello.txt".to_string(), b"hello from CAB SFX!\n".to_vec()));
        assert_eq!(res.files[1], ("app/config.ini".to_string(), b"[main]\nok=1\n".to_vec()));

        // 2. 7-Zip archive (Copy coder, 2 files in 1 folder) embedded after a stub
        let f1_data = b"7z_first_file";
        let f2_data = b"7z_second_payload!";
        let mut packed = Vec::new();
        packed.extend_from_slice(f1_data);
        packed.extend_from_slice(f2_data);
        let folder_len = packed.len() as u8;

        // Build kHeader
        let mut hdr = vec![
            K_HEADER,
            K_MAIN_STREAMS_INFO,
            K_PACK_INFO,
            0, // pack_pos = 0
            1, // num_pack = 1
            K_SIZE,
            folder_len,
            K_END,
            K_UNPACK_INFO,
            K_FOLDER,
            1, // num_folders = 1
            0, // external = 0
            1, // num_coders = 1
            1, // id_size = 1 (Copy = 0x00)
            0x00,
            K_CODERS_UNPACK_SIZE,
            folder_len,
            K_END,
            K_SUB_STREAMS_INFO,
            K_NUM_UNPACK_STREAM,
            2, // 2 substreams in folder 0
            K_SIZE,
            f1_data.len() as u8,
            K_END,
            K_END, // end MainStreamsInfo
            // kFilesInfo
            K_FILES_INFO,
            2, // num_files = 2
        ];
        let mut names_blob = vec![0u8]; // external = 0
        for name in ["a.txt", "sub/b.bin"] {
            for u in name.encode_utf16() {
                names_blob.extend_from_slice(&u.to_le_bytes());
            }
            names_blob.extend_from_slice(&0u16.to_le_bytes());
        }
        hdr.push(K_NAME);
        hdr.push(names_blob.len() as u8);
        hdr.extend_from_slice(&names_blob);
        hdr.push(K_END); // end FilesInfo
        hdr.push(K_END); // end Header

        let mut sz_archive = Vec::new();
        sz_archive.extend_from_slice(SEVENZ_MAGIC);
        sz_archive.extend_from_slice(&[0x00, 0x04]); // version 0.4
        sz_archive.extend_from_slice(&0u32.to_le_bytes()); // start header CRC (unchecked)
        sz_archive.extend_from_slice(&(packed.len() as u64).to_le_bytes()); // next_header_offset
        sz_archive.extend_from_slice(&(hdr.len() as u64).to_le_bytes()); // next_header_size
        sz_archive.extend_from_slice(&0u32.to_le_bytes()); // next_header_crc
        sz_archive.extend_from_slice(&packed);
        sz_archive.extend_from_slice(&hdr);

        assert!(list_7z(&sz_archive).contains("sub/b.bin"));
        let res7 = extract_sfx(&sz_archive, 0).unwrap().unwrap();
        assert!(res7.summary.contains("7-zip archive"));
        assert_eq!(res7.files.len(), 2);
        assert_eq!(res7.files[0], ("a.txt".to_string(), f1_data.to_vec()));
        assert_eq!(res7.files[1], ("sub/b.bin".to_string(), f2_data.to_vec()));

        // 3. NSIS non-solid raw-deflate payload
        let mut def = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        def.write_all(b"NSIS_SCRIPT_HEADER_DATA").unwrap();
        let comp_hdr = def.finish().unwrap();
        let mut nsis = vec![0u8; 16];
        nsis.extend_from_slice(&0u32.to_le_bytes()); // flags
        nsis.extend_from_slice(NSIS_MAGIC);
        nsis.extend_from_slice(&(comp_hdr.len() as u32).to_le_bytes());
        nsis.extend_from_slice(&(comp_hdr.len() as u32 + 32).to_le_bytes());
        nsis.extend_from_slice(&((comp_hdr.len() as u32) | 0x8000_0000).to_le_bytes());
        nsis.extend_from_slice(&comp_hdr);
        let res_n = extract_sfx(&nsis, 0).unwrap().unwrap();
        assert!(res_n.summary.contains("NSIS installer"));
        assert_eq!(res_n.files[0].1, b"NSIS_SCRIPT_HEADER_DATA");

        // 4. Inno Setup header + zlb\x1a stream
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"InnoAppName=DemoInstaller\0").unwrap();
        let zbytes = z.finish().unwrap();
        let mut inno = Vec::new();
        inno.extend_from_slice(b"Inno Setup Setup Data (6.2.0)\0\0\0");
        inno.extend_from_slice(b"zlb\x1a");
        inno.extend_from_slice(&zbytes);
        let res_i = extract_sfx(&inno, 0).unwrap().unwrap();
        assert!(res_i.summary.contains("Inno Setup"));
        assert_eq!(res_i.files[0].1, b"InnoAppName=DemoInstaller\0");
    }

    #[test]
    fn malformed_7z_huge_counts_return_err_not_oom() {
        // Header claiming K_FILES_INFO with 0xffff_ffff files (8-byte VLQ)
        let hdr = [
            K_HEADER,
            K_FILES_INFO,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            K_END,
        ];
        let mut sz = Vec::new();
        sz.extend_from_slice(SEVENZ_MAGIC);
        sz.extend_from_slice(&[0x00, 0x04]);
        sz.extend_from_slice(&0u32.to_le_bytes());
        sz.extend_from_slice(&0u64.to_le_bytes());
        sz.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
        sz.extend_from_slice(&0u32.to_le_bytes());
        sz.extend_from_slice(&hdr);
        assert!(extract_7z(&sz).is_err());
    }
}
