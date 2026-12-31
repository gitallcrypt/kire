//! RAR archives of versions 1.5 to 4 (`Rar!\x1a\x07\x00`): their files
//! listed from the headers, and those packed by RAR 2.0 (unpack version
//! 20: LZ77 with Huffman tables, and its audio mode) or stored taken out,
//! solid archives included, each checked by its CRC32. A self-extractor's
//! archive (RAR 2.50's OS/2 and DOS ones) is unpacked this way without
//! running its stub. Written from the format's description; RAR's licence
//! allows decompression (not a compressor).
//!
//! Not read: RAR 1.5's own method (unpack version 15), RAR 2.9-4's
//! (version 29: PPMd and the filter VM), RAR 5 (another format),
//! encrypted files, files split across volumes.

/// A file in the archive.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub packed: u64,
    pub unpacked: u64,
    /// The CRC32 of the unpacked bytes, as the header says.
    pub crc: u32,
    /// The RAR version needed to unpack it (20 for 2.0).
    pub version: u8,
    /// 0x30 stored, 0x31-0x35 fastest to best.
    pub method: u8,
    pub flags: u16,
    /// Where its packed bytes start, in the archive.
    pub data_at: usize,
    pub directory: bool,
}

impl Entry {
    pub fn solid(&self) -> bool {
        self.flags & 0x10 != 0
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 0x04 != 0
    }
    pub fn split(&self) -> bool {
        self.flags & 0x03 != 0
    }
}

/// The archive's files, from the marker at the start of `data`.
pub fn entries(data: &[u8]) -> Result<(Vec<Entry>, bool), String> {
    if !data.starts_with(b"Rar!\x1a\x07\x00") {
        return Err("not a RAR archive of versions 1.5-4".into());
    }
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut out = Vec::new();
    let mut at = 7usize;
    let mut whole = false;
    for _ in 0..1_000_000 {
        let (Some(&ty), Some(flags), Some(size)) =
            (data.get(at + 2), u16_at(at + 3), u16_at(at + 5))
        else {
            break;
        };
        let size = size as usize;
        if size < 7 {
            break;
        }
        let mut next = at as u64 + size as u64;
        if ty == 0x74 {
            let (Some(packed), Some(unp), Some(crc), Some(n)) = (
                u32_at(at + 7),
                u32_at(at + 11),
                u32_at(at + 16),
                u16_at(at + 26),
            ) else {
                break;
            };
            let (Some(&version), Some(&method), Some(attr)) =
                (data.get(at + 24), data.get(at + 25), u32_at(at + 28))
            else {
                break;
            };
            let mut packed = packed as u64;
            let mut unp = unp as u64;
            let mut name_at = at + 32;
            if flags & 0x100 != 0 {
                packed |= (u32_at(at + 32).unwrap_or(0) as u64) << 32;
                unp |= (u32_at(at + 36).unwrap_or(0) as u64) << 32;
                name_at += 8;
            }
            let raw = data.get(name_at..name_at + n as usize).unwrap_or(&[]);
            // (A Unicode name after a NUL: the plain one kept.)
            let raw = raw.split(|&c| c == 0).next().unwrap_or(raw);
            out.push(Entry {
                name: String::from_utf8_lossy(raw).into_owned(),
                packed,
                unpacked: unp,
                crc,
                version,
                method,
                flags,
                data_at: at + size,
                directory: flags & 0xe0 == 0xe0 || attr & 0x10 != 0 && unp == 0,
            });
            next += packed;
        } else if flags & 0x8000 != 0 {
            next += u32_at(at + 7).unwrap_or(0) as u64;
        }
        if ty == 0x7b || next as usize == data.len() {
            whole = true;
            break;
        }
        if next as usize <= at || next as usize > data.len() {
            break;
        }
        at = next as usize;
    }
    Ok((out, whole))
}

/// Where a RAR archive (versions 1.5-4) starts in `data`, from `from`.
pub fn find(data: &[u8], from: usize) -> Option<usize> {
    let marker = b"Rar!\x1a\x07\x00";
    data.get(from..)?
        .windows(marker.len())
        .position(|w| w == marker)
        .map(|p| p + from)
}

/// A file taken out: its bytes, or why it couldn't be.
pub struct Taken {
    pub entry: Entry,
    pub data: Result<Vec<u8>, String>,
}

/// Every file of the archive at the start of `data`, unpacked where its
/// method is one read here.
pub fn extract(data: &[u8]) -> Result<Vec<Taken>, String> {
    let (list, _) = entries(data)?;
    let mut out = Vec::new();
    let mut state: Option<Unpack20> = None;
    // (A solid archive's file can't be unpacked once one before it failed.)
    let mut broken = false;
    for e in list {
        if e.directory {
            continue;
        }
        let packed = data
            .get(e.data_at..e.data_at.saturating_add(e.packed as usize))
            .unwrap_or(&[]);
        let result = if e.encrypted() {
            Err("encrypted".to_string())
        } else if e.split() {
            Err("split across volumes".to_string())
        } else if e.unpacked > crate::util::limits::RAR_FILE.bytes() as u64 {
            Err(format!("{} bytes unpacked, {}", e.unpacked, crate::util::limits::RAR_FILE.over()))
        } else if e.method == 0x30 {
            Ok(packed.to_vec())
        } else if e.version != 20 && e.version != 26 {
            Err(format!(
                "RAR {}.{}'s method, not read here",
                e.version / 10,
                e.version % 10
            ))
        } else if e.solid() && (broken || state.is_none()) {
            Err("solid, after a file not unpacked".to_string())
        } else {
            let st = if e.solid() {
                state.as_mut().unwrap()
            } else {
                state.insert(Unpack20::new())
            };
            st.file(packed, e.unpacked as usize)
        };
        let result = result.and_then(|d| {
            let c = crc32(&d);
            if c == e.crc {
                Ok(d)
            } else {
                Err(format!("CRC32 {c:08x}, the header says {:08x}", e.crc))
            }
        });
        broken = result.is_err() && e.method != 0x30;
        out.push(Taken {
            entry: e,
            data: result,
        });
    }
    Ok(out)
}

/// The CRC32 RAR checks files by (zlib's).
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = !0u32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

// ---------------------------------------------------------------------------
// Unpack version 20
// ---------------------------------------------------------------------------

const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const BC20: usize = 19;
const MC20: usize = 257;

const LDECODE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LBITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const DDECODE: [u32; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS: [u32; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
const SDDECODE: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SDBITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// Bits read most significant first, zeros past the end.
struct Bits<'a> {
    data: &'a [u8],
    addr: usize,
    bit: u32,
}

impl Bits<'_> {
    /// The next 16 bits.
    fn get(&self) -> u32 {
        let b = |i: usize| self.data.get(self.addr + i).copied().unwrap_or(0) as u32;
        (((b(0) << 16) | (b(1) << 8) | b(2)) >> (8 - self.bit)) & 0xffff
    }
    fn add(&mut self, n: u32) {
        let n = n + self.bit;
        self.addr += (n >> 3) as usize;
        self.bit = n & 7;
    }
    /// `n` bits (at most 16) as a number.
    fn take(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.get() >> (16 - n);
        self.add(n);
        v
    }
    fn past_end(&self, slack: usize) -> bool {
        self.addr > self.data.len() + slack
    }
}

/// A canonical Huffman table, decoded as RAR does.
#[derive(Clone, Default)]
struct Table {
    len: [u32; 16],
    pos: [u32; 16],
    num: Vec<u16>,
}

impl Table {
    fn new(lengths: &[u8]) -> Table {
        let mut count = [0u32; 16];
        for &l in lengths {
            count[(l & 0xf) as usize] += 1;
        }
        count[0] = 0;
        let mut t = Table {
            num: vec![0; lengths.len()],
            ..Default::default()
        };
        let mut upper = 0u32;
        for i in 1..16 {
            upper += count[i];
            t.len[i] = upper << (16 - i);
            upper *= 2;
            t.pos[i] = t.pos[i - 1] + count[i - 1];
        }
        let mut next = t.pos;
        for (i, &l) in lengths.iter().enumerate() {
            let l = (l & 0xf) as usize;
            if l != 0 {
                if let Some(slot) = t.num.get_mut(next[l] as usize) {
                    *slot = i as u16;
                }
                next[l] += 1;
            }
        }
        t
    }

    fn decode(&self, inp: &mut Bits) -> usize {
        let field = inp.get() & 0xfffe;
        let mut bits = 15usize;
        for i in 1..15 {
            if field < self.len[i] {
                bits = i;
                break;
            }
        }
        inp.add(bits as u32);
        let dist = (field.wrapping_sub(self.len[bits - 1])) >> (16 - bits);
        let pos = self.pos[bits].wrapping_add(dist) as usize;
        // (Past the table: its first symbol, as RAR does.)
        let pos = if pos < self.num.len() { pos } else { 0 };
        self.num.get(pos).copied().unwrap_or(0) as usize
    }
}

/// One channel's predictor in the audio mode.
#[derive(Clone, Default)]
struct Audio {
    k: [i32; 5],
    d: [i32; 4],
    last_delta: i32,
    dif: [u32; 11],
    byte_count: u32,
    last_char: i32,
}

/// The state that runs on from one file of a solid archive to the next.
pub struct Unpack20 {
    out: Vec<u8>,
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    ld: Table,
    dd: Table,
    rd: Table,
    md: [Table; 4],
    old_table: Vec<u8>,
    tables_read: bool,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i32,
    audio: [Audio; 4],
}

impl Default for Unpack20 {
    fn default() -> Self {
        Self::new()
    }
}

impl Unpack20 {
    pub fn new() -> Unpack20 {
        Unpack20 {
            out: Vec::new(),
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            ld: Table::default(),
            dd: Table::default(),
            rd: Table::default(),
            md: Default::default(),
            old_table: vec![0; MC20 * 4],
            tables_read: false,
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            audio: Default::default(),
        }
    }

    /// The next file: `size` bytes from `packed` (the window and tables of
    /// the files before it kept, for a solid archive).
    pub fn file(&mut self, packed: &[u8], size: usize) -> Result<Vec<u8>, String> {
        let start = self.out.len();
        let end = start + size;
        let mut inp = Bits {
            data: packed,
            addr: 0,
            bit: 0,
        };
        if !self.tables_read {
            self.read_tables(&mut inp)?;
        }
        while self.out.len() < end {
            if inp.past_end(4) {
                return Err(format!(
                    "the packed data ended after {} of {size} bytes",
                    self.out.len() - start
                ));
            }
            if self.audio_block {
                let n = self.md[self.cur_channel].decode(&mut inp);
                if n == 256 {
                    self.read_tables(&mut inp)?;
                    continue;
                }
                let b = self.decode_audio(n as i32);
                self.out.push(b);
                self.cur_channel += 1;
                if self.cur_channel == self.channels {
                    self.cur_channel = 0;
                }
                continue;
            }
            let n = self.ld.decode(&mut inp);
            if n < 256 {
                self.out.push(n as u8);
            } else if n > 269 {
                let k = n - 270;
                let mut length = LDECODE[k] + 3 + inp.take(LBITS[k]);
                let dn = self.dd.decode(&mut inp).min(DC20 - 1);
                let distance = DDECODE[dn] + 1 + inp.take(DBITS[dn]);
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }
                self.copy(length, distance);
            } else if n == 269 {
                self.read_tables(&mut inp)?;
            } else if n == 256 {
                self.copy(self.last_length, self.last_dist);
            } else if n < 261 {
                let distance = self.old_dist[(self.old_dist_ptr.wrapping_sub(n - 256)) & 3];
                let ln = self.rd.decode(&mut inp).min(RC20 - 1);
                let mut length = LDECODE[ln] + 2 + inp.take(LBITS[ln]);
                if distance >= 0x101 {
                    length += 1;
                    if distance >= 0x2000 {
                        length += 1;
                        if distance >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                self.copy(length, distance);
            } else {
                let k = n - 261;
                let distance = SDDECODE[k] + 1 + inp.take(SDBITS[k]);
                self.copy(2, distance);
            }
        }
        // (A copy can run past the file's end: the rest is the next file's,
        // in a solid archive.)
        let bytes = self.out[start..end].to_vec();
        // A new table may follow the file's last code (read now, for the
        // next file of a solid archive).
        if inp.addr + 5 <= packed.len() {
            let mut peek = Bits {
                data: packed,
                addr: inp.addr,
                bit: inp.bit,
            };
            let n = if self.audio_block {
                self.md[self.cur_channel].decode(&mut peek)
            } else {
                self.ld.decode(&mut peek)
            };
            if (self.audio_block && n == 256) || (!self.audio_block && n == 269) {
                self.read_tables(&mut peek)?;
            }
        }
        Ok(bytes)
    }

    fn copy(&mut self, length: u32, distance: u32) {
        self.old_dist[self.old_dist_ptr & 3] = distance;
        self.old_dist_ptr = self.old_dist_ptr.wrapping_add(1);
        self.last_dist = distance;
        self.last_length = length;
        for _ in 0..length {
            let b = self
                .out
                .len()
                .checked_sub(distance as usize)
                .map_or(0, |i| self.out[i]);
            self.out.push(b);
        }
    }

    fn read_tables(&mut self, inp: &mut Bits) -> Result<(), String> {
        let field = inp.get();
        self.audio_block = field & 0x8000 != 0;
        if field & 0x4000 == 0 {
            self.old_table.iter_mut().for_each(|x| *x = 0);
        }
        inp.add(2);
        let size = if self.audio_block {
            self.channels = ((field >> 12) & 3) as usize + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            inp.add(2);
            MC20 * self.channels
        } else {
            NC20 + DC20 + RC20
        };
        let mut bl = [0u8; BC20];
        for b in bl.iter_mut() {
            *b = inp.take(4) as u8;
        }
        let bd = Table::new(&bl);
        let mut table = vec![0u8; size];
        let mut i = 0;
        while i < size {
            if inp.past_end(4) {
                return Err("a table past the packed data's end".into());
            }
            let n = bd.decode(inp);
            if n < 16 {
                table[i] = ((n as u8).wrapping_add(self.old_table[i])) & 0xf;
                i += 1;
            } else if n == 16 {
                let k = inp.take(2) + 3;
                if i == 0 {
                    return Err("a table repeating before its first length".into());
                }
                for _ in 0..k {
                    if i >= size {
                        break;
                    }
                    table[i] = table[i - 1];
                    i += 1;
                }
            } else {
                let k = if n == 17 {
                    inp.take(3) + 3
                } else {
                    inp.take(7) + 11
                };
                for _ in 0..k {
                    if i >= size {
                        break;
                    }
                    table[i] = 0;
                    i += 1;
                }
            }
        }
        self.tables_read = true;
        if self.audio_block {
            for c in 0..self.channels {
                self.md[c] = Table::new(&table[c * MC20..(c + 1) * MC20]);
            }
        } else {
            self.ld = Table::new(&table[..NC20]);
            self.dd = Table::new(&table[NC20..NC20 + DC20]);
            self.rd = Table::new(&table[NC20 + DC20..]);
        }
        self.old_table[..size].copy_from_slice(&table);
        Ok(())
    }

    fn decode_audio(&mut self, delta: i32) -> u8 {
        let cd = self.channel_delta;
        let v = &mut self.audio[self.cur_channel];
        v.byte_count = v.byte_count.wrapping_add(1);
        v.d[3] = v.d[2];
        v.d[2] = v.d[1];
        v.d[1] = v.last_delta - v.d[0];
        v.d[0] = v.last_delta;
        let pch = 8 * v.last_char
            + v.k[0] * v.d[0]
            + v.k[1] * v.d[1]
            + v.k[2] * v.d[2]
            + v.k[3] * v.d[3]
            + v.k[4] * cd;
        let pch = (pch >> 3) & 0xff;
        let ch = (pch - delta) as u32;
        let d = ((delta as u8 as i8) as i32) << 3;
        let difs = [
            d,
            d - v.d[0],
            d + v.d[0],
            d - v.d[1],
            d + v.d[1],
            d - v.d[2],
            d + v.d[2],
            d - v.d[3],
            d + v.d[3],
            d - cd,
            d + cd,
        ];
        for (x, y) in v.dif.iter_mut().zip(difs) {
            *x = x.wrapping_add(y.unsigned_abs());
        }
        let new_delta = ((ch as i32 - v.last_char) as u8 as i8) as i32;
        v.last_delta = new_delta;
        self.channel_delta = new_delta;
        v.last_char = (ch & 0xff) as i32;
        if v.byte_count & 0x1f == 0 {
            let mut min = v.dif[0];
            let mut which = 0;
            v.dif[0] = 0;
            for i in 1..11 {
                if v.dif[i] < min {
                    min = v.dif[i];
                    which = i;
                }
                v.dif[i] = 0;
            }
            if which > 0 {
                let k = (which - 1) / 2;
                if which % 2 == 1 {
                    if v.k[k] >= -16 {
                        v.k[k] -= 1;
                    }
                } else if v.k[k] < 16 {
                    v.k[k] += 1;
                }
            }
        }
        ch as u8
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc32_of_known_text() {
        assert_eq!(super::crc32(b"123456789"), 0xcbf4_3926);
    }

    /// RAR 2.50's OS/2 self-extractor, when it is at hand (not a fixture:
    /// RARLAB's file): every file out, its CRC32 right.
    #[test]
    fn rar250_archive_when_at_hand() {
        let Ok(path) = crate::switches::var("KIRE_RAR250P") else {
            return;
        };
        let data = std::fs::read(path).unwrap();
        let at = super::find(&data, 0).unwrap();
        let taken = super::extract(&data[at..]).unwrap();
        let mut bad = Vec::new();
        for t in &taken {
            match &t.data {
                Ok(d) => eprintln!("{} {} ok", t.entry.name, d.len()),
                Err(e) => bad.push(format!("{}: {e}", t.entry.name)),
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
        assert!(!taken.is_empty());
    }

    /// Bits written most significant first, as RAR reads them.
    struct Writer {
        bytes: Vec<u8>,
        bits: u32,
    }

    impl Writer {
        fn put(&mut self, value: u32, n: u32) {
            for i in (0..n).rev() {
                if self.bits.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                if value >> i & 1 != 0 {
                    *self.bytes.last_mut().unwrap() |= 0x80 >> (self.bits % 8);
                }
                self.bits += 1;
            }
        }
    }

    /// A RAR 2.0 stream made by hand: tables where every symbol of a table
    /// has one length (so a symbol's code is its number), then literals, a
    /// match, a repeat of it, an old distance, a short distance; and a
    /// second, solid file that copies from the first.
    #[test]
    fn unpack20_by_hand() {
        let mut w = Writer {
            bytes: Vec::new(),
            bits: 0,
        };
        // Tables: not audio, old table not kept; the 19 bit-length codes
        // all 5 bits long; then each length by its code.
        w.put(0, 2);
        for _ in 0..super::BC20 {
            w.put(5, 4);
        }
        for (n, len) in [(super::NC20, 9), (super::DC20, 6), (super::RC20, 5)] {
            for _ in 0..n {
                w.put(len, 5);
            }
        }
        let lit = |w: &mut Writer, b: u8| w.put(b as u32, 9);
        for &b in b"abc" {
            lit(&mut w, b);
        }
        // A match of 9 at distance 3 (length code 276: 6 + 3; distance
        // code 2: 2 + 1).
        w.put(276, 9);
        w.put(2, 6);
        // The last match again.
        w.put(256, 9);
        lit(&mut w, b'X');
        // The last distance (3), length code 1: 1 + 2 = 3.
        w.put(257, 9);
        w.put(1, 5);
        // A short distance: code 261 (0 + 1) and its 2 bits (3: distance
        // 4), length 2.
        w.put(261, 9);
        w.put(3, 2);
        let first = w.bytes.clone();
        let want1 = b"abcabcabcabcabcabcabcXbcXXb".to_vec();
        // The second file: the solid archive's window and tables run on.
        let mut w = Writer {
            bytes: Vec::new(),
            bits: 0,
        };
        lit(&mut w, b'!');
        // 9 bytes from 28 back: into the first file (code 276; distance
        // code 9: 24 + 1 + its 3 bits, 3).
        w.put(276, 9);
        w.put(9, 6);
        w.put(3, 3);
        let second = w.bytes.clone();
        let want2 = b"!abcabcabc".to_vec();

        let mut archive = b"Rar!\x1a\x07\x00".to_vec();
        archive.extend_from_slice(&[0, 0, 0x73, 0x08, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
        for (name, packed, want, flags) in [
            (&b"one.txt"[..], &first, &want1, 0x8000u16),
            (&b"two.txt"[..], &second, &want2, 0x8010u16),
        ] {
            let mut h = vec![0u8, 0, 0x74];
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&((32 + name.len()) as u16).to_le_bytes());
            h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            h.extend_from_slice(&(want.len() as u32).to_le_bytes());
            h.push(2);
            h.extend_from_slice(&super::crc32(want).to_le_bytes());
            h.extend_from_slice(&[0, 0, 0, 0, 20, 0x33]);
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&[0x20, 0, 0, 0]);
            h.extend_from_slice(name);
            archive.extend_from_slice(&h);
            archive.extend_from_slice(packed);
        }
        let (list, whole) = super::entries(&archive).unwrap();
        assert!(whole);
        assert_eq!(list.len(), 2);
        assert!(list[1].solid());
        let taken = super::extract(&archive).unwrap();
        assert_eq!(taken[0].data.as_ref().unwrap(), &want1);
        assert_eq!(taken[1].data.as_ref().unwrap(), &want2);
        assert_eq!(
            super::find(&[b"MZ junk".as_slice(), &archive].concat(), 0),
            Some(7)
        );
    }
}
