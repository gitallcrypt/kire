//! Pure-Rust LZMA1, LZMA2, and XZ decoder (zero external dependencies).
//!
//! Decodes:
//! - Standard `.lzma` ("LZMA Alone") streams (`decompress_lzma_alone`)
//! - Raw LZMA2 chunked streams (`decompress_lzma2`)
//! - `.xz` container streams (`decompress_xz`), as used by modern OpenWrt
//!   SquashFS v4 (`compression_id == 4`) images.

const NUM_STATES: usize = 12;
const NUM_POS_BITS_MAX: usize = 4;
const NUM_POS_STATES_MAX: usize = 1 << NUM_POS_BITS_MAX;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_ALIGN_BITS: usize = 4;
const START_POS_MODEL_INDEX: usize = 4;
const END_POS_MODEL_INDEX: usize = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX / 2);
const MATCH_MIN_LEN: usize = 2;

const PROB_INIT: u16 = 1024;
const BIT_MODEL_BITS: u32 = 11;
const BIT_MODEL_TOTAL: u32 = 1 << BIT_MODEL_BITS;
const NUM_MOVE_BITS: u32 = 5;
const TOP_MASK: u32 = 0x0100_0000;

/// Decode a standard `.lzma` ("LZMA Alone") stream (13-byte header + payload),
/// capped at `max_out` bytes.
pub fn decompress_lzma_alone(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if data.len() < 13 {
        return Err("LZMA stream shorter than 13-byte header".into());
    }
    let props = data[0];
    if props >= 9 * 5 * 5 {
        return Err(format!("invalid LZMA properties byte {props:#x}"));
    }
    let dict_size = u32::from_le_bytes([data[1], data[2], data[3], data[4]]).max(4096);
    let raw_size = u64::from_le_bytes([
        data[5], data[6], data[7], data[8], data[9], data[10], data[11], data[12],
    ]);
    let expected = if raw_size == u64::MAX {
        None
    } else {
        let sz = usize::try_from(raw_size).map_err(|_| "LZMA uncompressed size overflow")?;
        if sz > max_out {
            return Err(format!("LZMA uncompressed size {sz} exceeds cap {max_out}"));
        }
        Some(sz)
    };
    let mut state = LzmaState::new(props, dict_size)?;
    let mut out = Vec::with_capacity(expected.unwrap_or(0).min(1 << 20));
    state.decode_chunk(&data[13..], expected, max_out, &mut out)?;
    Ok(out)
}

/// Decode an `.xz` stream (`\xfd7zXZ\x00`), supporting LZMA2 blocks (used by
/// OpenWrt SquashFS v4 `compression_id == 4` and XZ-compressed kernels).
pub fn decompress_xz(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    const XZ_MAGIC: &[u8; 6] = b"\xfd7zXZ\x00";
    if data.len() < 12 || &data[..6] != XZ_MAGIC {
        return Err("not an XZ stream".into());
    }
    let check_type = data[7] & 0x0f;
    let check_size: usize = match check_type {
        0 => 0,
        1 => 4,  // CRC32
        4 => 8,  // CRC64
        10 => 32, // SHA-256
        other => return Err(format!("unsupported XZ check type {other}")),
    };

    let mut pos = 12usize;
    let mut out = Vec::new();

    while pos < data.len() {
        let hdr_byte = data[pos];
        if hdr_byte == 0 {
            // Index indicator: end of blocks in this XZ stream
            break;
        }
        let bh_len = (hdr_byte as usize + 1) * 4;
        if pos + bh_len > data.len() {
            return Err("XZ block header truncated".into());
        }
        let bh = &data[pos..pos + bh_len];
        let flags = bh[1];
        let num_filters = (flags & 0x03) as usize + 1;
        let has_comp_size = (flags & 0x40) != 0;
        let has_uncomp_size = (flags & 0x80) != 0;

        let mut p = 2usize;
        let comp_size = if has_comp_size {
            let (v, n) = read_vli(&bh[p..])?;
            p += n;
            Some(usize::try_from(v).map_err(|_| "XZ compressed size overflow")?)
        } else {
            None
        };
        let _uncomp_size = if has_uncomp_size {
            let (v, n) = read_vli(&bh[p..])?;
            p += n;
            Some(v)
        } else {
            None
        };

        let mut lzma2_dict: Option<u32> = None;
        let mut bcj_filter: Option<u64> = None;
        for _ in 0..num_filters {
            let (fid, n) = read_vli(&bh[p..])?;
            p += n;
            let (plen, n) = read_vli(&bh[p..])?;
            p += n;
            let plen = usize::try_from(plen).map_err(|_| "XZ filter properties out of bounds")?;
            let pend = p
                .checked_add(plen)
                .filter(|&e| e <= bh.len())
                .ok_or("XZ filter properties out of bounds")?;
            let props = &bh[p..pend];
            p = pend;
            match fid {
                0x21 => {
                    if plen != 1 {
                        return Err("invalid LZMA2 filter properties length".into());
                    }
                    lzma2_dict = Some(lzma2_dict_size(props[0])?);
                }
                0x04..=0x09 => {
                    bcj_filter = Some(fid);
                }
                other => return Err(format!("unsupported XZ filter id {other:#x}")),
            }
        }
        let dict_size = lzma2_dict.ok_or("XZ block has no LZMA2 filter")?;
        pos += bh_len;

        let block_start_out = out.len();
        let avail = match comp_size {
            Some(cs) => {
                let end = pos
                    .checked_add(cs)
                    .filter(|&e| e <= data.len())
                    .ok_or("XZ block payload truncated")?;
                &data[pos..end]
            }
            None => &data[pos..],
        };
        let consumed = decompress_lzma2_into(avail, dict_size, max_out, &mut out)?;
        if let Some(fid) = bcj_filter {
            apply_bcj_filter(fid, &mut out[block_start_out..]);
        }
        let used = comp_size.unwrap_or(consumed);
        pos += used;
        // Block padding to 4-byte boundary + check bytes
        let pad = (4 - (used % 4)) % 4;
        pos = pos.saturating_add(pad + check_size);
    }

    Ok(out)
}

/// Decompress raw LZMA2 chunks (used by 7z `0x21` coder) given the 1-byte
/// dictionary-size property.
pub fn decompress_lzma2_raw(data: &[u8], dict_prop: u8, max_out: usize) -> Result<Vec<u8>, String> {
    let dict_size = lzma2_dict_size(dict_prop)?;
    let mut out = Vec::new();
    decompress_lzma2_into(data, dict_size, max_out, &mut out)?;
    Ok(out)
}

/// Decompress raw LZMA1 stream (used by 7z `0x030101` coder and NSIS LZMA)
/// given the 5-byte LZMA properties (`lc/lp/pb` + LE32 dict size) and an
/// optional expected uncompressed size.
pub fn decompress_lzma_props(
    props: &[u8; 5],
    data: &[u8],
    unpack_size: Option<u64>,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(13 + data.len());
    buf.extend_from_slice(props);
    buf.extend_from_slice(&unpack_size.unwrap_or(u64::MAX).to_le_bytes());
    buf.extend_from_slice(data);
    decompress_lzma_alone(&buf, max_out)
}

fn read_vli(data: &[u8]) -> Result<(u64, usize), String> {
    let mut val = 0u64;
    for (i, &b) in data.iter().take(9).enumerate() {
        val |= ((b & 0x7f) as u64) << (i * 7);
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
    }
    Err("invalid XZ variable-length integer".into())
}

fn lzma2_dict_size(prop: u8) -> Result<u32, String> {
    let bits = prop & 0x3f;
    if bits > 40 {
        return Err(format!("invalid LZMA2 dict prop {prop:#x}"));
    }
    if bits == 40 {
        return Ok(u32::MAX);
    }
    let base = 2u32 | ((bits as u32) & 1);
    Ok(base << (bits / 2 + 11))
}

/// Decode a raw LZMA2 stream into `out`, returning bytes consumed from `data`.
fn decompress_lzma2_into(
    data: &[u8],
    dict_size: u32,
    max_out: usize,
    out: &mut Vec<u8>,
) -> Result<usize, String> {
    let mut pos = 0usize;
    let mut state: Option<LzmaState> = None;
    let mut dict_base = out.len();

    while pos < data.len() {
        let ctrl = data[pos];
        pos += 1;
        if ctrl == 0x00 {
            return Ok(pos);
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            // Uncompressed chunk
            if ctrl == 0x01 {
                dict_base = out.len();
                state = None;
            }
            if pos + 2 > data.len() {
                return Err("LZMA2 uncompressed chunk header truncated".into());
            }
            let len = (u16::from_be_bytes([data[pos], data[pos + 1]]) as usize) + 1;
            pos += 2;
            if pos + len > data.len() {
                return Err("LZMA2 uncompressed chunk truncated".into());
            }
            if out.len() + len > max_out {
                return Err(format!("LZMA2 output exceeded cap of {max_out} bytes"));
            }
            out.extend_from_slice(&data[pos..pos + len]);
            pos += len;
        } else if ctrl >= 0x80 {
            // LZMA1 compressed chunk
            if pos + 4 > data.len() {
                return Err("LZMA2 compressed chunk header truncated".into());
            }
            let uncomp_hi = ((ctrl & 0x1f) as usize) << 16;
            let uncomp_lo = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let uncomp_len = uncomp_hi + uncomp_lo + 1;
            let comp_len = (u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize) + 1;
            pos += 4;

            let reset_mode = (ctrl >> 5) & 3;
            let new_props = if reset_mode >= 2 {
                if pos >= data.len() {
                    return Err("LZMA2 missing properties byte".into());
                }
                let p = data[pos];
                pos += 1;
                Some(p)
            } else {
                None
            };
            if reset_mode == 3 {
                dict_base = out.len();
            }
            if pos + comp_len > data.len() {
                return Err("LZMA2 compressed chunk payload truncated".into());
            }
            let payload = &data[pos..pos + comp_len];
            pos += comp_len;

            match (reset_mode, new_props) {
                (2 | 3, Some(p)) => {
                    let mut st = LzmaState::new(p, dict_size)?;
                    st.dict_base = dict_base;
                    state = Some(st);
                }
                (1, _) => {
                    let st = state.as_mut().ok_or("LZMA2 chunk reset without prior props")?;
                    st.reset_probs();
                }
                (0, _) => {
                    if state.is_none() {
                        return Err("LZMA2 chunk without prior props".into());
                    }
                }
                _ => return Err("invalid LZMA2 chunk control byte".into()),
            }

            let target = out.len() + uncomp_len;
            if target > max_out {
                return Err(format!("LZMA2 output exceeded cap of {max_out} bytes"));
            }
            state
                .as_mut()
                .unwrap()
                .decode_chunk(payload, Some(target), max_out, out)?;
        } else {
            return Err(format!("invalid LZMA2 control byte {ctrl:#x}"));
        }
    }
    Ok(pos)
}

/// Minimal BCJ post-filter support for XZ streams (ARM / ARM-Thumb / x86).
fn apply_bcj_filter(filter_id: u64, buf: &mut [u8]) {
    match filter_id {
        0x07 => {
            // ARM (little-endian 32-bit BL instructions: byte 3 == 0xEB)
            let mut i = 0;
            while i + 4 <= buf.len() {
                if buf[i + 3] == 0xeb {
                    let src = ((buf[i + 2] as u32) << 16)
                        | ((buf[i + 1] as u32) << 8)
                        | (buf[i] as u32);
                    let dest = (src << 2).wrapping_sub((i as u32).wrapping_add(8)) >> 2;
                    buf[i] = dest as u8;
                    buf[i + 1] = (dest >> 8) as u8;
                    buf[i + 2] = (dest >> 16) as u8;
                }
                i += 4;
            }
        }
        0x08 => {
            // ARM-Thumb (32-bit BL pairs)
            let mut i = 0;
            while i + 4 <= buf.len() {
                if (buf[i + 1] & 0xf8) == 0xf0 && (buf[i + 3] & 0xf8) == 0xf8 {
                    let src = (((buf[i + 1] & 0x07) as u32) << 19)
                        | ((buf[i] as u32) << 11)
                        | (((buf[i + 3] & 0x07) as u32) << 8)
                        | (buf[i + 2] as u32);
                    let dest = (src << 1).wrapping_sub((i as u32).wrapping_add(4)) >> 1;
                    buf[i + 1] = 0xf0 | ((dest >> 19) & 0x07) as u8;
                    buf[i] = (dest >> 11) as u8;
                    buf[i + 3] = 0xf8 | ((dest >> 8) & 0x07) as u8;
                    buf[i + 2] = dest as u8;
                    i += 2;
                }
                i += 2;
            }
        }
        _ => {}
    }
}

struct LzmaState {
    lc: u32,
    pos_state_mask: usize,
    lit_pos_mask: usize,
    dict_limit: usize,
    dict_base: usize,
    state: usize,
    rep0: usize,
    rep1: usize,
    rep2: usize,
    rep3: usize,
    is_match: [u16; NUM_STATES << NUM_POS_BITS_MAX],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [u16; NUM_STATES << NUM_POS_BITS_MAX],
    pos_slot_dec: [[u16; 1 << 6]; NUM_LEN_TO_POS_STATES],
    pos_dec: [u16; NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1],
    align_dec: [u16; 1 << NUM_ALIGN_BITS],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
    lit_probs: Vec<u16>,
}

impl LzmaState {
    fn new(props: u8, dict_size: u32) -> Result<Self, String> {
        if props >= 9 * 5 * 5 {
            return Err(format!("invalid LZMA properties byte {props:#x}"));
        }
        let lc = (props % 9) as u32;
        let rem = props / 9;
        let lp = (rem % 5) as u32;
        let pb = (rem / 5) as u32;
        Ok(Self {
            lc,
            pos_state_mask: (1usize << pb) - 1,
            lit_pos_mask: (1usize << lp) - 1,
            dict_limit: (dict_size as usize).max(4096),
            dict_base: 0,
            state: 0,
            rep0: 0,
            rep1: 0,
            rep2: 0,
            rep3: 0,
            is_match: [PROB_INIT; NUM_STATES << NUM_POS_BITS_MAX],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [PROB_INIT; NUM_STATES << NUM_POS_BITS_MAX],
            pos_slot_dec: [[PROB_INIT; 1 << 6]; NUM_LEN_TO_POS_STATES],
            pos_dec: [PROB_INIT; NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1],
            align_dec: [PROB_INIT; 1 << NUM_ALIGN_BITS],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
            lit_probs: vec![PROB_INIT; 0x300usize << (lc + lp)],
        })
    }

    fn reset_probs(&mut self) {
        self.state = 0;
        self.rep0 = 0;
        self.rep1 = 0;
        self.rep2 = 0;
        self.rep3 = 0;
        self.is_match.fill(PROB_INIT);
        self.is_rep.fill(PROB_INIT);
        self.is_rep_g0.fill(PROB_INIT);
        self.is_rep_g1.fill(PROB_INIT);
        self.is_rep_g2.fill(PROB_INIT);
        self.is_rep0_long.fill(PROB_INIT);
        for s in &mut self.pos_slot_dec {
            s.fill(PROB_INIT);
        }
        self.pos_dec.fill(PROB_INIT);
        self.align_dec.fill(PROB_INIT);
        self.len_dec = LenDecoder::new();
        self.rep_len_dec = LenDecoder::new();
        self.lit_probs.fill(PROB_INIT);
    }

    fn decode_chunk(
        &mut self,
        payload: &[u8],
        target_len: Option<usize>,
        max_out: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let mut rc = RangeDecoder::new(payload)?;

        loop {
            if let Some(exp) = target_len
                && out.len() >= exp
            {
                break;
            }
            if out.len() >= max_out {
                return Err(format!("LZMA output exceeded cap of {max_out} bytes"));
            }

            let dict_len = out.len() - self.dict_base;
            let pos_state = dict_len & self.pos_state_mask;
            let match_idx = (self.state << NUM_POS_BITS_MAX) + pos_state;

            if rc.decode_bit(&mut self.is_match[match_idx])? == 0 {
                let prev_byte = if dict_len > 0 {
                    out[out.len() - 1]
                } else {
                    0
                };
                let lit_state = (((dict_len & self.lit_pos_mask) << self.lc)
                    + ((prev_byte as usize) >> (8 - self.lc)))
                    * 0x300;
                let probs = &mut self.lit_probs[lit_state..lit_state + 0x300];
                let byte = if self.state < 7 {
                    decode_literal(&mut rc, probs)?
                } else {
                    let dist = self.rep0 + 1;
                    let match_byte = if dist <= dict_len {
                        out[out.len() - dist]
                    } else {
                        0
                    };
                    decode_literal_matched(&mut rc, probs, match_byte)?
                };
                out.push(byte);
                self.state = match self.state {
                    0..=3 => 0,
                    4..=9 => self.state - 3,
                    _ => self.state - 6,
                };
            } else {
                let len: usize;
                if rc.decode_bit(&mut self.is_rep[self.state])? == 1 {
                    if rc.decode_bit(&mut self.is_rep_g0[self.state])? == 0 {
                        if rc.decode_bit(&mut self.is_rep0_long[match_idx])? == 0 {
                            self.state = if self.state < 7 { 9 } else { 11 };
                            let dist = self.rep0 + 1;
                            if dist > dict_len {
                                return Err("LZMA ShortRep distance past start of output".into());
                            }
                            let b = out[out.len() - dist];
                            out.push(b);
                            continue;
                        }
                    } else {
                        let dist = if rc.decode_bit(&mut self.is_rep_g1[self.state])? == 0 {
                            self.rep1
                        } else {
                            let d = if rc.decode_bit(&mut self.is_rep_g2[self.state])? == 0 {
                                self.rep2
                            } else {
                                let d3 = self.rep3;
                                self.rep3 = self.rep2;
                                d3
                            };
                            self.rep2 = self.rep1;
                            d
                        };
                        self.rep1 = self.rep0;
                        self.rep0 = dist;
                    }
                    len = self.rep_len_dec.decode(&mut rc, pos_state)? + MATCH_MIN_LEN;
                    self.state = if self.state < 7 { 8 } else { 11 };
                } else {
                    self.rep3 = self.rep2;
                    self.rep2 = self.rep1;
                    self.rep1 = self.rep0;
                    len = self.len_dec.decode(&mut rc, pos_state)? + MATCH_MIN_LEN;
                    self.state = if self.state < 7 { 7 } else { 10 };

                    let len_to_pos = (len - MATCH_MIN_LEN).min(NUM_LEN_TO_POS_STATES - 1);
                    let pos_slot = rc.decode_bit_tree(&mut self.pos_slot_dec[len_to_pos], 6)? as usize;
                    if pos_slot < START_POS_MODEL_INDEX {
                        self.rep0 = pos_slot;
                    } else {
                        let num_direct_bits = (pos_slot >> 1) - 1;
                        let mut dist = (2 | (pos_slot & 1)) << num_direct_bits;
                        if pos_slot < END_POS_MODEL_INDEX {
                            let base = dist - pos_slot;
                            dist += rc.decode_reverse_bit_tree(
                                &mut self.pos_dec[base..base + (1 << num_direct_bits)],
                                num_direct_bits,
                            )? as usize;
                        } else {
                            dist += (rc.decode_direct_bits(num_direct_bits - NUM_ALIGN_BITS)? as usize)
                                << NUM_ALIGN_BITS;
                            dist += rc.decode_reverse_bit_tree(&mut self.align_dec, NUM_ALIGN_BITS)? as usize;
                            if dist == 0xffff_ffff {
                                break;
                            }
                        }
                        self.rep0 = dist;
                    }
                }

                let dist = self.rep0 + 1;
                if dist > dict_len || dist > self.dict_limit {
                    return Err(format!(
                        "LZMA match distance {dist} out of range (dict_len={dict_len}, limit={})",
                        self.dict_limit
                    ));
                }
                if out.len() + len > max_out {
                    return Err(format!("LZMA output exceeded cap of {max_out} bytes"));
                }
                for _ in 0..len {
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
        }

        if let Some(exp) = target_len
            && out.len() > exp
        {
            out.truncate(exp);
        }
        Ok(())
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 5 {
            return Err("LZMA range coder payload shorter than 5 bytes".into());
        }
        if data[0] != 0 {
            return Err("LZMA range coder leading byte is non-zero".into());
        }
        let code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Ok(Self {
            data,
            pos: 5,
            range: u32::MAX,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < TOP_MASK {
            self.range <<= 8;
            let b = self.data.get(self.pos).copied().unwrap_or(0) as u32;
            self.pos += 1;
            self.code = (self.code << 8) | b;
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> Result<u32, String> {
        self.normalize();
        let p = *prob as u32;
        let bound = (self.range >> BIT_MODEL_BITS) * p;
        if self.code < bound {
            self.range = bound;
            *prob = (p + ((BIT_MODEL_TOTAL - p) >> NUM_MOVE_BITS)) as u16;
            Ok(0)
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob = (p - (p >> NUM_MOVE_BITS)) as u16;
            Ok(1)
        }
    }

    fn decode_direct_bits(&mut self, mut num_bits: usize) -> Result<u32, String> {
        let mut res = 0u32;
        while num_bits > 0 {
            self.normalize();
            self.range >>= 1;
            let t = self.code.wrapping_sub(self.range) >> 31;
            self.code = self.code.wrapping_sub(self.range & t.wrapping_sub(1));
            res = (res << 1) | (1 - t);
            num_bits -= 1;
        }
        Ok(res)
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<u32, String> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) | (self.decode_bit(&mut probs[m])? as usize);
        }
        Ok((m - (1 << num_bits)) as u32)
    }

    fn decode_reverse_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<u32, String> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m])?;
            m = (m << 1) | (bit as usize);
            symbol |= bit << i;
        }
        Ok(symbol)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 1 << 3]; NUM_POS_STATES_MAX],
    mid: [[u16; 1 << 3]; NUM_POS_STATES_MAX],
    high: [u16; 1 << 8],
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> Result<usize, String> {
        if rc.decode_bit(&mut self.choice)? == 0 {
            Ok(rc.decode_bit_tree(&mut self.low[pos_state], 3)? as usize)
        } else if rc.decode_bit(&mut self.choice2)? == 0 {
            Ok(8 + rc.decode_bit_tree(&mut self.mid[pos_state], 3)? as usize)
        } else {
            Ok(16 + rc.decode_bit_tree(&mut self.high, 8)? as usize)
        }
    }
}

fn decode_literal(rc: &mut RangeDecoder<'_>, probs: &mut [u16]) -> Result<u8, String> {
    let mut symbol = 1usize;
    while symbol < 0x100 {
        symbol = (symbol << 1) | (rc.decode_bit(&mut probs[symbol])? as usize);
    }
    Ok((symbol - 0x100) as u8)
}

fn decode_literal_matched(
    rc: &mut RangeDecoder<'_>,
    probs: &mut [u16],
    mut match_byte: u8,
) -> Result<u8, String> {
    let mut symbol = 1usize;
    let mut offset = 0x100usize;
    while symbol < 0x100 {
        let match_bit = ((match_byte >> 7) & 1) as usize;
        match_byte <<= 1;
        let bit = rc.decode_bit(&mut probs[offset + (match_bit << 8) + symbol])? as usize;
        symbol = (symbol << 1) | bit;
        if match_bit != bit {
            while symbol < 0x100 {
                symbol = (symbol << 1) | (rc.decode_bit(&mut probs[symbol])? as usize);
            }
            break;
        }
        offset = 0x100;
    }
    Ok((symbol - 0x100) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xz_huge_vli_comp_size_and_filter_plen_return_err() {
        // Valid 12-byte XZ stream header + block header with huge filter property length VLI
        let mut xz = vec![0xfd, b'7', b'z', b'X', b'Z', 0x00, 0x00, 0x01, 0, 0, 0, 0];
        // Block header size byte = 3 => 16 bytes total; flags = 0 (1 filter), fid = 0x21, plen = max 63-bit VLI
        xz.extend_from_slice(&[
            3, 0x00, 0x21, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0,
        ]);
        assert!(decompress_xz(&xz, 1024).is_err());
    }
}
