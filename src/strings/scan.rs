//! Raw string scanning: runs of printable characters in 8-bit (ASCII /
//! UTF-8), UTF-16 and UTF-32 encodings.

use super::Enc;

/// A string found in a byte buffer: `[start, end)` byte range and its text.
#[derive(Debug, Clone)]
pub struct Hit {
    pub start: usize,
    pub end: usize,
    pub enc: Enc,
    pub text: String,
}

/// Characters accepted inside a raw string run.
fn printable(c: char) -> bool {
    match c {
        '\t' | '\n' | '\r' => true,
        _ if c.is_control() => false,
        // Byte-order marks, private use and specials are almost always noise.
        '\u{FEFF}' | '\u{FFFE}' | '\u{FFFF}' | '\u{FFFD}' => false,
        '\u{E000}'..='\u{F8FF}' => false,
        _ => true,
    }
}

/// Whether a candidate run is a plausible string.
fn accept(text: &str, chars: usize, min: usize, require_mostly_ascii: bool) -> bool {
    if chars < min {
        return false;
    }
    let graphic = text.chars().filter(|c| !c.is_whitespace()).count();
    if graphic * 2 < min.max(2) {
        return false;
    }
    if require_mostly_ascii {
        // At least three quarters ASCII: wide-character garbage in code and
        // tables is mostly CJK and other non-ASCII code points.
        let ascii = text.chars().filter(|c| c.is_ascii()).count();
        if ascii * 4 < chars * 3 {
            return false;
        }
    }
    true
}

/// ASCII and (optionally) UTF-8 runs.
pub fn scan_8bit(data: &[u8], min: usize, ascii: bool, utf8: bool, out: &mut Vec<Hit>) {
    let mut i = 0;
    while i < data.len() {
        let start = i;
        let mut text = String::new();
        let mut chars = 0;
        let mut non_ascii = false;
        while i < data.len() {
            let b = data[i];
            if b < 0x80 {
                let c = b as char;
                if !printable(c) {
                    break;
                }
                text.push(c);
                chars += 1;
                i += 1;
                continue;
            }
            if !utf8 {
                break;
            }
            let len = match b {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => break,
            };
            let Some(seq) = data.get(i..i + len) else {
                break;
            };
            let Ok(s) = std::str::from_utf8(seq) else {
                break;
            };
            let c = s.chars().next().unwrap();
            if !printable(c) {
                break;
            }
            text.push(c);
            chars += 1;
            non_ascii = true;
            i += len;
        }
        let enc = if non_ascii { Enc::Utf8 } else { Enc::Ascii };
        let wanted = if non_ascii { utf8 } else { ascii || utf8 };
        if wanted && accept(&text, chars, min, false) {
            out.push(Hit {
                start,
                end: i,
                enc,
                text,
            });
        }
        if i == start {
            i += 1;
        }
    }
}

/// UTF-16 (unit = 2) or UTF-32 (unit = 4) runs, at every alignment.
pub fn scan_wide(data: &[u8], unit: usize, big_endian: bool, min: usize, out: &mut Vec<Hit>) {
    let enc = match (unit, big_endian) {
        (2, false) => Enc::Utf16Le,
        (2, true) => Enc::Utf16Be,
        (_, false) => Enc::Utf32Le,
        (_, true) => Enc::Utf32Be,
    };
    let read = |pos: usize| -> Option<u32> {
        let b = data.get(pos..pos + unit)?;
        Some(match (unit, big_endian) {
            (2, false) => u16::from_le_bytes([b[0], b[1]]) as u32,
            (2, true) => u16::from_be_bytes([b[0], b[1]]) as u32,
            (_, false) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            (_, true) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        })
    };
    let mut found: Vec<Hit> = Vec::new();
    // (char, byte position, suspicious) of each character in the run;
    // reused across runs.
    let mut run: Vec<(char, usize, bool)> = Vec::new();
    for parity in 0..unit {
        let mut pos = parity;
        while pos + unit <= data.len() {
            let start = pos;
            run.clear();
            while let Some(u) = read(pos) {
                let (c, used) = if unit == 2 && (0xd800..0xdc00).contains(&u) {
                    match read(pos + 2) {
                        Some(lo) if (0xdc00..0xe000).contains(&lo) => {
                            let v = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                            (char::from_u32(v), 4)
                        }
                        _ => (None, 2),
                    }
                } else {
                    (char::from_u32(u), unit)
                };
                match c {
                    Some(c) if printable(c) => {
                        // A non-ASCII unit made of two printable ASCII bytes is
                        // usually 8-bit text read at the wrong width.
                        let b0 = u & 0xff;
                        let b1 = (u >> 8) & 0xff;
                        let suspicious = unit == 2
                            && u >= 0x80
                            && (0x20..0x7f).contains(&b0)
                            && (0x20..0x7f).contains(&b1);
                        run.push((c, pos, suspicious));
                        pos += used;
                    }
                    _ => break,
                }
            }
            let mut try_piece = |piece: &[(char, usize, bool)], end: usize| {
                // Wide runs need more evidence than 8-bit ones: `min` visible
                // characters, mostly ASCII. Check on counts first: in code
                // and tables most units are printable non-ASCII characters,
                // and building text for every such run is expensive.
                let chars = piece.len();
                if chars < min {
                    return false;
                }
                let ascii = piece.iter().filter(|p| p.0.is_ascii()).count();
                if ascii * 4 < chars * 3 {
                    return false;
                }
                let graphic = piece.iter().filter(|p| !p.0.is_whitespace()).count();
                if graphic < min {
                    return false;
                }
                let text: String = piece.iter().map(|p| p.0).collect();
                if accept(&text, chars, min, true) {
                    found.push(Hit {
                        start: piece[0].1,
                        end,
                        enc,
                        text,
                    });
                    true
                } else {
                    false
                }
            };
            if !run.is_empty() && !try_piece(&run, pos) {
                // Retry the parts between suspicious characters.
                let mut i = 0;
                while i < run.len() {
                    if run[i].2 {
                        i += 1;
                        continue;
                    }
                    let j = run[i..]
                        .iter()
                        .position(|r| r.2)
                        .map(|k| i + k)
                        .unwrap_or(run.len());
                    let end = run.get(j).map(|r| r.1).unwrap_or(pos);
                    if j - i >= min {
                        try_piece(&run[i..j], end);
                    }
                    i = j;
                }
            }
            if pos == start {
                pos += unit;
            }
        }
    }
    // Runs found at different alignments can overlap; keep the longer one.
    found.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut last_end = 0;
    for h in found {
        if h.start >= last_end {
            last_end = h.end;
            out.push(h);
        }
    }
}

/// Decode a UTF-16LE slice (no terminator handling).
pub fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Read a NUL-terminated UTF-16LE string at `pos`; returns (text, byte length
/// without the terminator).
pub fn utf16le_cstr(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut end = pos;
    loop {
        let u = data.get(end..end + 2)?;
        if u == [0, 0] {
            break;
        }
        end += 2;
    }
    Some((utf16le(&data[pos..end]), end - pos))
}

/// Whether decoded bytes read as words: nearly all letters, spaces,
/// digits and punctuation (markup too: Access's credits are
/// `#@24#*9#Microsoft Access '97#...`); words of three letters or more, each with a vowel
/// and cased as words are (`word`, `Word`, `WORD`), making most of the
/// letters; at least two of them.
fn wordy(dec: &[u8]) -> bool {
    let plain = dec
        .iter()
        .filter(|c| {
            c.is_ascii_alphabetic()
                || b" ,.'-:;!?()&/#@*%=+_\"\n\r\t".contains(c)
                || c.is_ascii_digit()
        })
        .count();
    if plain * 10 < dec.len() * 9 {
        return false;
    }
    let letters = dec.iter().filter(|c| c.is_ascii_alphabetic()).count();
    let spaces = dec.iter().filter(|c| **c == b' ').count();
    let mut distinct = [false; 26];
    for c in dec.iter().filter(|c| c.is_ascii_alphabetic()) {
        distinct[(c.to_ascii_lowercase() - b'a') as usize] = true;
    }
    // (Padding and tables XORed: the same byte over and over.)
    let repeats = dec
        .windows(4)
        .filter(|w| w.iter().all(|c| *c == w[0]))
        .count()
        * 10
        > dec.len();
    if letters * 10 < dec.len() * 6
        || spaces == 0
        || spaces * 3 > dec.len()
        || distinct.iter().filter(|x| **x).count() < 6
        || repeats
    {
        return false;
    }
    let mut good = 0usize;
    let mut words = 0usize;
    // English-like: four in five letter pairs inside words common ones
    // (Access's credits, names mostly: 92%; noise XORed: about half).
    let (mut pairs, mut common) = (0usize, 0usize);
    for w in dec.split(|c| !c.is_ascii_alphabetic()) {
        for p in w.windows(2) {
            pairs += 1;
            let (a, b) = (p[0].to_ascii_lowercase(), p[1].to_ascii_lowercase());
            if COMMON_PAIRS.chunks(2).any(|c| c[0] == a && c[1] == b) {
                common += 1;
            }
        }
        if w.len() < 3 {
            continue;
        }
        let vowel = w.iter().any(|c| b"aeiouyAEIOUY".contains(c));
        let rest_lower = w[1..].iter().all(|c| c.is_ascii_lowercase());
        let all_upper = w.iter().all(|c| c.is_ascii_uppercase());
        if vowel && (rest_lower || all_upper) {
            good += w.len();
            words += 1;
        }
    }
    // (No letter much more common than English's `e`: a table of small
    // numbers XORed is mostly the key's letter.)
    let mut count = [0usize; 26];
    for c in dec.iter().filter(|c| c.is_ascii_alphabetic()) {
        count[(c.to_ascii_lowercase() - b'a') as usize] += 1;
    }
    let top = count.iter().copied().max().unwrap_or(0);
    words >= 3 && good * 10 >= letters * 7 && common * 10 >= pairs * 8 && top * 5 <= letters
}

/// The letter pairs most common in English words (and names).
const COMMON_PAIRS: &[u8] = b"thheineranreonatenndtiesorteofedisitalarsttontngseha\
asouiolevecomedehiriroicneearacelichllbemasiomurcael\
talansdifohopeecprnoctusacotiltrlyncetutsssorsunlowa\
geiewheewiemadolrtpowenaulnitsmoowpaimmiaishirsuidos\
iviaamficivipligtuevldrympfeblabghtyopwosaayexkefroo\
avagifapgrodbosprddoucbueiovbyrmepttocfaefcurnscgida\
yocrcldugaquueffbaeylsvaumppuauplugohtruugdsltpircrr\
egauckewmubrbiptakpuuirgibtlnykirkysobmmfuphogmsyeud\
mbipuboirlgudrhrcctwftwnnuafhunneovorvnfgnsmflizoknl\
myglawjuoaeqsyslpsjolfnvjenkkngsdyhyzeksbsikddcyrpsk\
oeoywslvdlrfeudgwr";

/// Text hidden by XOR with one byte (`b ^ key`, MSACCESS's credits with
/// 0x45): runs that read as text, in words, once decoded, where the bytes
/// themselves aren't text. The key with each.
pub fn xored(data: &[u8], min: usize) -> Vec<(Hit, u8)> {
    let min = min.max(16);
    let mut out = Vec::new();
    if crate::switches::on("KIRE_XOR_STRINGS_OFF") || data.len() < min {
        return out;
    }
    let text = |c: u8| matches!(c, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
    for key in 1..=255u8 {
        // (Not 0x20: it only changes letters' case, so text stays text,
        // and the check that the bytes aren't text leaves it out anyway.)
        if key == 0x20 {
            continue;
        }
        let mut i = 0;
        while i < data.len() {
            if !text(data[i] ^ key) || data[i] == key {
                i += 1;
                continue;
            }
            let start = i;
            while i < data.len() && data[i] != key && text(data[i] ^ key) {
                i += 1;
            }
            let run = &data[start..i];
            if run.len() < min {
                continue;
            }
            let dec: Vec<u8> = run.iter().map(|b| b ^ key).collect();
            // (Words once decoded, not before: letters XOR a key below 0x80
            // are often printable themselves, `a` ^ 0x45 is `$`.)
            if !wordy(&dec) || wordy(run) {
                continue;
            }
            out.push((
                Hit {
                    start,
                    end: i,
                    enc: Enc::Ascii,
                    text: String::from_utf8_lossy(&dec).into_owned(),
                },
                key,
            ));
        }
    }
    out.sort_by_key(|(h, _)| h.start);
    out
}

/// Text hidden by a single-byte additive shift (`b.wrapping_add(key)`): runs
/// that read as English-like text once decoded, where the raw bytes themselves
/// aren't text. Returns `(Hit, add_key)` where `decoded = raw.wrapping_add(key)`.
pub fn added(data: &[u8], min: usize) -> Vec<(Hit, u8)> {
    let min = min.max(16);
    let mut out = Vec::new();
    if crate::switches::on("KIRE_XOR_STRINGS_OFF") || data.len() < min {
        return out;
    }
    let text = |c: u8| matches!(c, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
    for key in 1..=255u8 {
        // Skip ±0x20 (pure case shift on ASCII letters).
        if key == 0x20 || key == 0xe0 {
            continue;
        }
        let nul_enc = 0u8.wrapping_sub(key);
        let mut i = 0;
        while i < data.len() {
            if data[i] == nul_enc || !text(data[i].wrapping_add(key)) {
                i += 1;
                continue;
            }
            let start = i;
            while i < data.len() && data[i] != nul_enc && text(data[i].wrapping_add(key)) {
                i += 1;
            }
            let run = &data[start..i];
            if run.len() < min {
                continue;
            }
            let dec: Vec<u8> = run.iter().map(|b| b.wrapping_add(key)).collect();
            if !wordy(&dec) || wordy(run) {
                continue;
            }
            out.push((
                Hit {
                    start,
                    end: i,
                    enc: Enc::Ascii,
                    text: String::from_utf8_lossy(&dec).into_owned(),
                },
                key,
            ));
        }
    }
    out.sort_by_key(|(h, _)| h.start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_runs() {
        let mut out = Vec::new();
        scan_8bit(
            b"\x01\x02hello world\x00ab\x00four\x00",
            4,
            true,
            true,
            &mut out,
        );
        let texts: Vec<&str> = out.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(texts, ["hello world", "four"]);
        assert_eq!(out[0].start, 2);
    }

    #[test]
    fn xor_and_add_encoded_runs() {
        let plain = b"Connection established to remote server";
        let xored_bytes: Vec<u8> = plain.iter().map(|b| b ^ 0x45).collect();
        let xhits = xored(&xored_bytes, 16);
        assert!(
            xhits.iter().any(|(h, k)| *k == 0x45 && h.text.contains("Connection established")),
            "expected XOR 0x45 hit, got: {xhits:?}"
        );

        let shift: u8 = 0x17;
        let enc_add: Vec<u8> = plain.iter().map(|b| b.wrapping_sub(shift)).collect();
        let ahits = added(&enc_add, 16);
        assert!(
            ahits.iter().any(|(h, k)| *k == shift && h.text.contains("Connection established")),
            "expected ADD {shift:#x} hit, got: {ahits:?}"
        );
    }

    #[test]
    fn utf8_runs() {
        let mut out = Vec::new();
        scan_8bit(
            "\0caf\u{e9} cr\u{e8}me\0".as_bytes(),
            4,
            true,
            true,
            &mut out,
        );
        assert_eq!(out[0].text, "caf\u{e9} cr\u{e8}me");
        assert_eq!(out[0].enc, Enc::Utf8);
    }

    #[test]
    fn utf16_runs() {
        let mut data = vec![0x11u8];
        for u in "Wide text".encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
        let mut out = Vec::new();
        scan_wide(&data, 2, false, 4, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, "Wide text");
        assert_eq!(out[0].start, 1);
    }

    #[test]
    fn utf32_runs() {
        let mut data = Vec::new();
        for c in "utf-32 text".chars() {
            data.extend_from_slice(&(c as u32).to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0, 0]);
        let mut out = Vec::new();
        scan_wide(&data, 4, false, 4, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, "utf-32 text");
    }
}
