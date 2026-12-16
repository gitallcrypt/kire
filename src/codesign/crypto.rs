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
            "1.3.14.3.2.26" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => Alg::Sha1,
            "2.16.840.1.101.3.4.2.1" | "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => Alg::Sha256,
            "2.16.840.1.101.3.4.2.2" | "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Alg::Sha384,
            "2.16.840.1.101.3.4.2.3" | "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Alg::Sha512,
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

/// Supported NIST prime curves for ECDSA signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

fn from_hex(s: &str) -> Big {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    from_be(&bytes)
}

fn is_zero(a: &[u32]) -> bool {
    a.iter().all(|&x| x == 0)
}

fn eq_big(a: &[u32], b: &[u32]) -> bool {
    let n = a.len().max(b.len());
    (0..n).all(|i| a.get(i).copied().unwrap_or(0) == b.get(i).copied().unwrap_or(0))
}

fn norm(mut a: Big, k: usize) -> Big {
    a.resize(k, 0);
    a
}

fn mod_reduce(mut a: Big, m: &[u32]) -> Big {
    let k = m.len();
    a.resize(k + 1, 0);
    while geq(&a, m) {
        sub_in(&mut a, m);
    }
    a.truncate(k);
    a
}

fn mod_add(a: &[u32], b: &[u32], m: &[u32]) -> Big {
    let k = m.len();
    let mut r = vec![0u32; k + 1];
    let mut carry = 0u64;
    for (i, ri) in r.iter_mut().enumerate().take(k) {
        let v = a.get(i).copied().unwrap_or(0) as u64
            + b.get(i).copied().unwrap_or(0) as u64
            + carry;
        *ri = v as u32;
        carry = v >> 32;
    }
    r[k] = carry as u32;
    if geq(&r, m) {
        sub_in(&mut r, m);
    }
    r.truncate(k);
    r
}

fn mod_sub(a: &[u32], b: &[u32], m: &[u32]) -> Big {
    let k = m.len();
    if geq(a, b) {
        let mut r = norm(a.to_vec(), k);
        sub_in(&mut r, b);
        r
    } else {
        let mut r = vec![0u32; k + 1];
        let mut carry = 0u64;
        for i in 0..k {
            let v = a.get(i).copied().unwrap_or(0) as u64 + m[i] as u64 + carry;
            r[i] = v as u32;
            carry = v >> 32;
        }
        r[k] = carry as u32;
        sub_in(&mut r, b);
        r.truncate(k);
        r
    }
}

/// Montgomery-backed modular multiplication `a * b mod m` for odd `m`.
fn mod_mul(a: &[u32], b: &[u32], m: &[u32]) -> Big {
    let k = m.len();
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(m[0].wrapping_mul(inv)));
    }
    let ninv = inv.wrapping_neg();
    let mut r2 = vec![0u32; k + 1];
    r2[0] = 1;
    for _ in 0..(64 * k) {
        let mut c = 0u64;
        for x in &mut r2 {
            let v = (*x as u64) * 2 + c;
            *x = v as u32;
            c = v >> 32;
        }
        if geq(&r2, m) {
            sub_in(&mut r2, m);
        }
    }
    r2.truncate(k);
    let a_red = mod_reduce(a.to_vec(), m);
    let b_red = mod_reduce(b.to_vec(), m);
    let am = mont_mul(&a_red, &r2, m, ninv);
    let bm = mont_mul(&b_red, &r2, m, ninv);
    let prod = mont_mul(&am, &bm, m, ninv);
    let mut one = vec![0u32; k];
    one[0] = 1;
    mont_mul(&prod, &one, m, ninv)
}

/// Modular inverse `a^-1 mod m` via Fermat's little theorem (`m` prime).
fn mod_inv(a: &[u32], m: &[u32]) -> Option<Big> {
    if is_zero(a) {
        return None;
    }
    let mut exp = m.to_vec();
    let two = vec![2u32];
    sub_in(&mut exp, &two);
    mod_pow(&a.to_vec(), &exp, &m.to_vec())
}

#[derive(Clone)]
struct EcPoint {
    x: Big,
    y: Big,
    inf: bool,
}

fn ec_add(p1: &EcPoint, p2: &EcPoint, a_coef: &[u32], p: &[u32]) -> EcPoint {
    if p1.inf {
        return p2.clone();
    }
    if p2.inf {
        return p1.clone();
    }
    let k = p.len();
    if eq_big(&p1.x, &p2.x) {
        let y_sum = mod_add(&p1.y, &p2.y, p);
        if is_zero(&y_sum) {
            return EcPoint { x: vec![0; k], y: vec![0; k], inf: true };
        }
        // Point doubling: lambda = (3*x1^2 + a) / (2*y1)
        let x2 = mod_mul(&p1.x, &p1.x, p);
        let x2_2 = mod_add(&x2, &x2, p);
        let x2_3 = mod_add(&x2_2, &x2, p);
        let num = mod_add(&x2_3, a_coef, p);
        let den = mod_add(&p1.y, &p1.y, p);
        let Some(den_inv) = mod_inv(&den, p) else {
            return EcPoint { x: vec![0; k], y: vec![0; k], inf: true };
        };
        let lam = mod_mul(&num, &den_inv, p);
        let lam2 = mod_mul(&lam, &lam, p);
        let x3 = mod_sub(&mod_sub(&lam2, &p1.x, p), &p1.x, p);
        let y3 = mod_sub(&mod_mul(&lam, &mod_sub(&p1.x, &x3, p), p), &p1.y, p);
        EcPoint { x: x3, y: y3, inf: false }
    } else {
        // Point addition: lambda = (y2 - y1) / (x2 - x1)
        let num = mod_sub(&p2.y, &p1.y, p);
        let den = mod_sub(&p2.x, &p1.x, p);
        let Some(den_inv) = mod_inv(&den, p) else {
            return EcPoint { x: vec![0; k], y: vec![0; k], inf: true };
        };
        let lam = mod_mul(&num, &den_inv, p);
        let lam2 = mod_mul(&lam, &lam, p);
        let x3 = mod_sub(&mod_sub(&lam2, &p1.x, p), &p2.x, p);
        let y3 = mod_sub(&mod_mul(&lam, &mod_sub(&p1.x, &x3, p), p), &p1.y, p);
        EcPoint { x: x3, y: y3, inf: false }
    }
}

fn ec_mul(scalar: &[u32], base: &EcPoint, a_coef: &[u32], p: &[u32]) -> EcPoint {
    let k = p.len();
    let mut acc = EcPoint { x: vec![0; k], y: vec![0; k], inf: true };
    let mut cur = base.clone();
    for &word in scalar {
        for bit in 0..32 {
            if (word >> bit) & 1 != 0 {
                acc = ec_add(&acc, &cur, a_coef, p);
            }
            cur = ec_add(&cur, &cur, a_coef, p);
        }
    }
    acc
}

/// Verify a DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// against an uncompressed SEC1 public key (`0x04 || X || Y`) and message digest
/// on NIST P-256 or P-384.
pub fn ecdsa_verify(
    curve: EcCurve,
    pubkey: &[u8],
    der_sig: &[u8],
    digest: &[u8],
) -> Option<bool> {
    let (coord_len, p_hex, n_hex, gx_hex, gy_hex) = match curve {
        EcCurve::P256 => (
            32usize,
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ),
        EcCurve::P384 => (
            48usize,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        ),
    };
    if pubkey.len() != 1 + 2 * coord_len || pubkey[0] != 0x04 {
        return None;
    }
    let (seq, _) = super::der::read(der_sig)?;
    let parts = super::der::children(&seq);
    let r_tlv = parts.first()?;
    let s_tlv = parts.get(1)?;
    if r_tlv.tag != 0x02 || s_tlv.tag != 0x02 {
        return Some(false);
    }
    let p = from_hex(p_hex);
    let n = from_hex(n_hex);
    let k = p.len();
    let mut a_coef = p.clone();
    sub_in(&mut a_coef, &[3u32]); // a = p - 3 for both P-256 and P-384

    let r = norm(from_be(r_tlv.value), k);
    let s = norm(from_be(s_tlv.value), k);
    if is_zero(&r) || geq(&r, &n) || is_zero(&s) || geq(&s, &n) {
        return Some(false);
    }
    let z_bytes = if digest.len() > coord_len {
        &digest[..coord_len]
    } else {
        digest
    };
    let z = mod_reduce(from_be(z_bytes), &n);
    let w = mod_inv(&s, &n)?;
    let u1 = mod_mul(&z, &w, &n);
    let u2 = mod_mul(&r, &w, &n);

    let g = EcPoint {
        x: norm(from_hex(gx_hex), k),
        y: norm(from_hex(gy_hex), k),
        inf: false,
    };
    let q = EcPoint {
        x: norm(from_be(&pubkey[1..1 + coord_len]), k),
        y: norm(from_be(&pubkey[1 + coord_len..]), k),
        inf: false,
    };
    let p1 = ec_mul(&u1, &g, &a_coef, &p);
    let p2 = ec_mul(&u2, &q, &a_coef, &p);
    let pt = ec_add(&p1, &p2, &a_coef, &p);
    if pt.inf {
        return Some(false);
    }
    let x_mod_n = mod_reduce(pt.x, &n);
    Some(eq_big(&x_mod_n, &r))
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

    #[test]
    fn ecdsa_p256_known_vector() {
        // RFC 6979 A.2.5 (ECDSA P-256 + SHA-256, message = "sample").
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let pubkey = unhex(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        );
        // DER SEQUENCE { INTEGER r, INTEGER s } for RFC 6979 A.2.5 "sample"
        let der_sig = unhex(
            "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
             022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        );
        let digest = Alg::Sha256.digest(&[b"sample"]);
        assert_eq!(ecdsa_verify(EcCurve::P256, &pubkey, &der_sig, &digest), Some(true));
        let bad = Alg::Sha256.digest(&[b"tampered"]);
        assert_eq!(ecdsa_verify(EcCurve::P256, &pubkey, &der_sig, &bad), Some(false));
    }
}
