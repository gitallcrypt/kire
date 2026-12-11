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

/// The element at the start of `d`, and what follows it.
pub fn read(d: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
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
            let (_, r) = read(rest)?;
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
