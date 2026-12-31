//! Just enough ASN.1 to read signatures: DER, and BER's indefinite
//! lengths (Apple's CMS uses them).

/// One element: its tag byte, its contents, and all of its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const OCTET_STRING: u8 = 0x04;

const MAX_DEPTH: usize = 64;

/// The element at the start of `d`, and what follows it.
pub fn read(d: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    read_depth(d, 0)
}

fn read_depth(d: &[u8], depth: usize) -> Option<(Tlv<'_>, &[u8])> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let tag = *d.first()?;
    // (High tag numbers don't occur in what is read here.)
    if tag & 0x1f == 0x1f {
        return None;
    }
    let l0 = *d.get(1)? as usize;
    if l0 == 0x80 {
        // Indefinite: the elements up to an end-of-contents (00 00).
        if tag & 0x20 == 0 {
            return None;
        }
        let mut rest = &d[2..];
        loop {
            if rest.len() >= 2 && rest[0] == 0 && rest[1] == 0 {
                let used = d.len() - rest.len();
                return Some((
                    Tlv {
                        tag,
                        value: &d[2..used],
                        raw: &d[..used + 2],
                    },
                    &rest[2..],
                ));
            }
            let (_, r) = read_depth(rest, depth + 1)?;
            rest = r;
        }
    }
    let (len, hl) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | *d.get(2 + i)? as usize;
        }
        (v, 2 + n)
    };
    let end = hl.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            value: &d[hl..end],
            raw: &d[..end],
        },
        &d[end..],
    ))
}

/// The elements inside a constructed element, in order.
pub fn children<'a>(t: &Tlv<'a>) -> Vec<Tlv<'a>> {
    let mut out = Vec::new();
    let mut rest = t.value;
    while !rest.is_empty() {
        // (An end-of-contents left inside: done.)
        if rest.len() >= 2 && rest[0] == 0 && rest[1] == 0 {
            break;
        }
        match read(rest) {
            Some((c, r)) => {
                out.push(c);
                rest = r;
            }
            None => break,
        }
    }
    out
}

/// An OBJECT IDENTIFIER's contents, dotted (`1.2.840.113549.1.7.2`).
pub fn oid(v: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut acc = 0u64;
    for &b in v {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (acc / 40).min(2);
                parts.push(first);
                parts.push(acc - first * 40);
            } else {
                parts.push(acc);
            }
            acc = 0;
        }
    }
    parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// A string type's text (UTF8String, PrintableString, IA5String,
/// T61String, BMPString).
pub fn text(t: &Tlv) -> String {
    match t.tag {
        0x1e => {
            let u: Vec<u16> = t
                .value
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            String::from_utf16_lossy(&u)
        }
        _ => String::from_utf8_lossy(t.value).into_owned(),
    }
}

/// UTCTime or GeneralizedTime as `2026-11-01 12:34:56 UTC`.
pub fn time(t: &Tlv) -> String {
    let s = String::from_utf8_lossy(t.value).into_owned();
    let s = s.trim_end_matches('Z');
    if !s.is_ascii() {
        return s.to_string();
    }
    let (year, rest) = match t.tag {
        0x17 if s.len() >= 10 => {
            let y: u32 = s[..2].parse().unwrap_or(0);
            (if y >= 50 { 1900 + y } else { 2000 + y }, &s[2..])
        }
        0x18 if s.len() >= 12 => (s[..4].parse().unwrap_or(0), &s[4..]),
        _ => return s.to_string(),
    };
    let f = |i: usize| rest.get(i..i + 2).unwrap_or("00");
    format!("{year:04}-{}-{} {}:{}:{} UTC", f(0), f(2), f(4), f(6), f(8))
}

/// An INTEGER's contents as hexadecimal (a serial number), without
/// leading zero bytes.
pub fn hex_integer(v: &[u8]) -> String {
    let v = match v.iter().position(|&b| b != 0) {
        Some(i) => &v[i..],
        None => &v[v.len().saturating_sub(1)..],
    };
    v.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_short_long_and_indefinite_lengths() {
        // Short-form SEQUENCE containing two INTEGERs
        let data = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09, 0xff];
        let (tlv, rest) = read(&data).unwrap();
        assert_eq!(tlv.tag, SEQUENCE);
        assert_eq!(rest, &[0xff]);
        let kids = children(&tlv);
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[0].value, &[0x05]);
        assert_eq!(kids[1].value, &[0x09]);

        // Long-form length (0x81 0x03)
        let long = [OCTET_STRING, 0x81, 0x03, b'a', b'b', b'c'];
        let (tlv, rest) = read(&long).unwrap();
        assert_eq!(tlv.value, b"abc");
        assert!(rest.is_empty());

        // Indefinite-length constructed SEQUENCE terminated by 00 00
        let indef = [SEQUENCE, 0x80, OCTET_STRING, 0x02, b'h', b'i', 0x00, 0x00];
        let (tlv, rest) = read(&indef).unwrap();
        assert!(rest.is_empty());
        assert_eq!(children(&tlv).len(), 1);
        assert_eq!(children(&tlv)[0].value, b"hi");
    }

    #[test]
    fn der_rejects_malformed_truncated_and_deep_nesting() {
        assert!(read(&[]).is_none());
        assert!(read(&[0x30]).is_none());
        assert!(read(&[0x1f, 0x01, 0x00]).is_none()); // high tag number
        assert!(read(&[OCTET_STRING, 0x80, 0x00, 0x00]).is_none()); // primitive indefinite
        assert!(read(&[OCTET_STRING, 0x85, 0, 0, 0, 0, 1]).is_none()); // >4 length bytes
        assert!(read(&[OCTET_STRING, 0x05, 1, 2]).is_none()); // truncated body
        // Deeply nested indefinite-length SEQUENCE must return None, not stack-overflow
        let mut deep = Vec::new();
        for _ in 0..100 {
            deep.extend_from_slice(&[SEQUENCE, 0x80]);
        }
        for _ in 0..100 {
            deep.extend_from_slice(&[0x00, 0x00]);
        }
        assert!(read(&deep).is_none());
    }

    #[test]
    fn der_oid_text_time_and_hex_integer() {
        // 1.2.840.113549.1.7.2 (PKCS#7 SignedData)
        let sd_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
        assert_eq!(oid(&sd_oid), "1.2.840.113549.1.7.2");

        // BMPString (UTF-16BE) "AB"
        let bmp = Tlv {
            tag: 0x1e,
            value: &[0x00, b'A', 0x00, b'B'],
            raw: &[],
        };
        assert_eq!(text(&bmp), "AB");

        // UTCTime & GeneralizedTime + non-ASCII safety (must not panic)
        let utc = Tlv { tag: 0x17, value: b"261231050000Z", raw: &[] };
        assert_eq!(time(&utc), "2026-12-31 05:00:00 UTC");
        let utc_old = Tlv { tag: 0x17, value: b"990102030405Z", raw: &[] };
        assert_eq!(time(&utc_old), "1999-01-02 03:04:05 UTC");
        let gen_t = Tlv { tag: 0x18, value: b"20300615123456Z", raw: &[] };
        assert_eq!(time(&gen_t), "2030-06-15 12:34:56 UTC");
        let bad_utf8 = Tlv { tag: 0x17, value: &[0xe2, 0x82, 0xac, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8'], raw: &[] };
        assert!(!time(&bad_utf8).is_empty());

        // hex_integer strips leading zeros, preserves single zero
        assert_eq!(hex_integer(&[0x00, 0x00, 0xab, 0x01]), "ab01");
        assert_eq!(hex_integer(&[0x00, 0x00]), "00");
        assert_eq!(hex_integer(&[]), "");
    }
}
