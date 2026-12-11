//! Digests and RSA signature checking, as signatures need them: SHA-1
//! here (old Authenticode and Apple code directories still use it), the
//! SHA-2 family from `sha2`, and RSA PKCS #1 v1.5 with a small
//! Montgomery multiplication.

use sha2::Digest as _;

/// A digest algorithm by its OID or Apple's hash type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Alg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Alg {
    pub fn from_oid(o: &str) -> Option<Alg> {
        Some(match o {
            "1.3.14.3.2.26" | "1.2.840.113549.1.1.5" => Alg::Sha1,
            "2.16.840.1.101.3.4.2.1" | "1.2.840.113549.1.1.11" => Alg::Sha256,
            "2.16.840.1.101.3.4.2.2" | "1.2.840.113549.1.1.12" => Alg::Sha384,
            "2.16.840.1.101.3.4.2.3" | "1.2.840.113549.1.1.13" => Alg::Sha512,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Alg::Sha1 => "SHA-1",
            Alg::Sha256 => "SHA-256",
            Alg::Sha384 => "SHA-384",
            Alg::Sha512 => "SHA-512",
        }
    }

    /// The digest of the parts, one after another.
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Alg::Sha1 => {
                let mut h = Sha1::new();
                for p in parts {
                    h.update(p);
                }
                h.finish().to_vec()
            }
            Alg::Sha256 => {
                let mut h = sha2::Sha256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            Alg::Sha384 => {
                let mut h = sha2::Sha384::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            Alg::Sha512 => {
                let mut h = sha2::Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
        }
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-1 (FIPS 180-4).
pub struct Sha1 {
    h: [u32; 5],
    buf: Vec<u8>,
    len: u64,
}

impl Sha1 {
    pub fn new() -> Sha1 {
        Sha1 {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: Vec::with_capacity(64),
            len: 0,
        }
    }

    pub fn update(&mut self, mut d: &[u8]) {
        self.len += d.len() as u64;
        if !self.buf.is_empty() {
            let take = (64 - self.buf.len()).min(d.len());
            self.buf.extend_from_slice(&d[..take]);
            d = &d[take..];
            if self.buf.len() == 64 {
                let b: [u8; 64] = self.buf[..].try_into().unwrap();
                self.block(&b);
                self.buf.clear();
            }
        }
        while d.len() >= 64 {
            let b: [u8; 64] = d[..64].try_into().unwrap();
            self.block(&b);
            d = &d[64..];
        }
        self.buf.extend_from_slice(d);
    }

    fn block(&mut self, b: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut bb, mut c, mut d, mut e] = self.h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((bb & c) | (!bb & d), 0x5A827999),
                20..=39 => (bb ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((bb & c) | (bb & d) | (c & d), 0x8F1BBCDC),
                _ => (bb ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = bb.rotate_left(30);
            bb = a;
            a = t;
        }
        for (h, v) in self.h.iter_mut().zip([a, bb, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }

    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = vec![0x80u8];
        while (self.buf.len() + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bits.to_be_bytes());
        let len = self.len;
        self.update(&pad);
        self.len = len;
        let mut out = [0u8; 20];
        for (i, h) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&h.to_be_bytes());
        }
        out
    }
}

/// Unsigned numbers as little-endian 32-bit limbs.
type Big = Vec<u32>;

fn from_be(b: &[u8]) -> Big {
    let b = match b.iter().position(|&x| x != 0) {
        Some(i) => &b[i..],
        None => &[][..],
    };
    let mut out = vec![0u32; b.len().div_ceil(4).max(1)];
    for (i, &byte) in b.iter().rev().enumerate() {
        out[i / 4] |= (byte as u32) << (8 * (i % 4));
    }
    out
}

fn to_be(a: &Big, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for i in 0..len {
        let limb = a.get(i / 4).copied().unwrap_or(0);
        out[len - 1 - i] = (limb >> (8 * (i % 4))) as u8;
    }
    out
}

fn geq(a: &[u32], b: &[u32]) -> bool {
    for i in (0..a.len().max(b.len())).rev() {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    true
}

fn sub_in(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0i64;
    for (i, x) in a.iter_mut().enumerate() {
        let v = *x as i64 - b.get(i).copied().unwrap_or(0) as i64 - borrow;
        if v < 0 {
            *x = (v + (1i64 << 32)) as u32;
            borrow = 1;
        } else {
            *x = v as u32;
            borrow = 0;
        }
    }
}

/// a * b * R^-1 mod n (R = 2^(32k)), with ninv = -n^-1 mod 2^32.
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], ninv: u32) -> Big {
    let k = n.len();
    let mut t = vec![0u32; 2 * k + 2];
    for i in 0..k {
        let mut carry = 0u64;
        for j in 0..k {
            let v = t[i + j] as u64 + a[i] as u64 * b[j] as u64 + carry;
            t[i + j] = v as u32;
            carry = v >> 32;
        }
        let mut idx = i + k;
        while carry != 0 {
            let v = t[idx] as u64 + carry;
            t[idx] = v as u32;
            carry = v >> 32;
            idx += 1;
        }
        let m = t[i].wrapping_mul(ninv);
        let mut carry = 0u64;
        for j in 0..k {
            let v = t[i + j] as u64 + m as u64 * n[j] as u64 + carry;
            t[i + j] = v as u32;
            carry = v >> 32;
        }
        let mut idx = i + k;
        while carry != 0 {
            let v = t[idx] as u64 + carry;
            t[idx] = v as u32;
            carry = v >> 32;
            idx += 1;
        }
    }
    let mut r: Big = t[k..2 * k + 1].to_vec();
    if geq(&r, n) {
        sub_in(&mut r, n);
    }
    r.truncate(k);
    r
}

/// base^e mod n for an odd n.
fn mod_pow(base: &Big, e: &Big, n: &Big) -> Option<Big> {
    let k = n.len();
    if n[0] & 1 == 0 {
        return None;
    }
    // -n^-1 mod 2^32 by Newton's iteration.
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n[0].wrapping_mul(inv)));
    }
    let ninv = inv.wrapping_neg();
    // R^2 mod n by doubling 1, 2 * 32k times.
    let mut r2: Big = vec![0; k + 1];
    r2[0] = 1;
    for _ in 0..(64 * k) {
        let mut carry = 0u32;
        for limb in r2.iter_mut() {
            let v = (*limb as u64) << 1 | carry as u64;
            *limb = v as u32;
            carry = (v >> 32) as u32;
        }
        if geq(&r2, n) {
            sub_in(&mut r2, n);
        }
    }
    r2.truncate(k);
    let mut b = base.clone();
    b.resize(k, 0);
    if geq(&b, n) {
        return None;
    }
    let bm = mont_mul(&b, &r2, n, ninv);
    let mut one = vec![0u32; k];
    one[0] = 1;
    let mut acc = mont_mul(&one, &r2, n, ninv);
    for i in (0..e.len() * 32).rev() {
        acc = mont_mul(&acc, &acc, n, ninv);
        if e[i / 32] >> (i % 32) & 1 == 1 {
            acc = mont_mul(&acc, &bm, n, ninv);
        }
    }
    Some(mont_mul(&acc, &one, n, ninv))
}

/// Check an RSA PKCS #1 v1.5 signature: the DigestInfo inside it, given
/// the modulus and exponent; Some(true) when it holds `digest`.
pub fn rsa_verify(n: &[u8], e: &[u8], sig: &[u8], digest: &[u8]) -> Option<bool> {
    let nb = from_be(n);
    let len = n.iter().position(|&x| x != 0).map(|i| n.len() - i)?;
    let m = mod_pow(&from_be(sig), &from_be(e), &nb)?;
    let em = to_be(&m, len);
    // 00 01 FF..FF 00 DigestInfo
    if em.len() < 11 || em[0] != 0 || em[1] != 1 {
        return Some(false);
    }
    let mut i = 2;
    while i < em.len() && em[i] == 0xff {
        i += 1;
    }
    if i < 10 || em.get(i) != Some(&0) {
        return Some(false);
    }
    let info = &em[i + 1..];
    // DigestInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING digest }
    let (seq, _) = super::der::read(info)?;
    let parts = super::der::children(&seq);
    let d = parts.get(1)?;
    Some(d.tag == super::der::OCTET_STRING && d.value == digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_answers() {
        assert_eq!(
            hex(&Alg::Sha1.digest(&[b"abc"])),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&Alg::Sha1.digest(&[b""])),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        let a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&Alg::Sha1.digest(&[&a[..300], &a[300..]])),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn modular_power() {
        // 4^13 mod 497 = 445.
        let r = mod_pow(&vec![4], &vec![13], &vec![497]).unwrap();
        assert_eq!(r[0], 445);
        // Two limbs: 0x1234567 ^ 65537 mod (2^61 - 1).
        let n = from_be(&0x1fff_ffff_ffff_ffffu64.to_be_bytes());
        let r = mod_pow(&from_be(&[0x01, 0x23, 0x45, 0x67]), &vec![65537], &n).unwrap();
        let mut x: u128 = 1;
        let (b, m) = (0x1234567u128, 0x1fff_ffff_ffff_ffffu128);
        for _ in 0..65537 {
            x = x * b % m;
        }
        assert_eq!(to_be(&r, 8), (x as u64).to_be_bytes().to_vec());
    }
}
