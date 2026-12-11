//! AArch64's crypto instructions for the emulator, as the architecture
//! defines them: AES rounds (`aese`, `aesd`, `aesmc`, `aesimc`), SHA-1 and
//! SHA-256 steps, and the carry-less multiply (`pmull`). A vector is its
//! 128 bits, byte 0 lowest; 32-bit lanes from the low end.

pub(crate) const SBOX: [u8; 256] = {
    // The AES S-box, from the field inverse and the affine map.
    let mut s = [0u8; 256];
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        // p * 3
        p = p ^ (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        // q / 3
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        s[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    s
};

pub(crate) const INV_SBOX: [u8; 256] = {
    let mut s = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        s[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    s
};

fn bytes(x: u128) -> [u8; 16] {
    x.to_le_bytes()
}

fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

/// `aese`: AddRoundKey, SubBytes, ShiftRows (the state column by column:
/// byte r + 4c is row r of column c).
pub fn aese(state: u128, key: u128) -> u128 {
    let s = bytes(state ^ key);
    let mut o = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            o[r + 4 * c] = SBOX[s[r + 4 * ((c + r) % 4)] as usize];
        }
    }
    u128::from_le_bytes(o)
}

/// `aesd`: AddRoundKey, InvShiftRows, InvSubBytes.
pub fn aesd(state: u128, key: u128) -> u128 {
    let s = bytes(state ^ key);
    let mut o = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            o[r + 4 * ((c + r) % 4)] = INV_SBOX[s[r + 4 * c] as usize];
        }
    }
    u128::from_le_bytes(o)
}

fn mix(state: u128, m: [u8; 4]) -> u128 {
    let s = bytes(state);
    let mut o = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            let mut v = 0;
            for k in 0..4 {
                v ^= gmul(m[(4 + k - r) % 4], s[k + 4 * c]);
            }
            o[r + 4 * c] = v;
        }
    }
    u128::from_le_bytes(o)
}

/// `aesmc`: MixColumns.
pub fn aesmc(state: u128) -> u128 {
    mix(state, [2, 3, 1, 1])
}

/// `aesimc`: InvMixColumns.
pub fn aesimc(state: u128) -> u128 {
    mix(state, [14, 11, 13, 9])
}

fn lane(x: u128, e: usize) -> u32 {
    (x >> (32 * e)) as u32
}

fn set(x: &mut u128, e: usize, v: u32) {
    *x = (*x & !(0xffff_ffffu128 << (32 * e))) | ((v as u128) << (32 * e));
}

fn choose(x: u32, y: u32, z: u32) -> u32 {
    ((y ^ z) & x) ^ z
}

fn majority(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | ((x | y) & z)
}

fn parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

/// SHA256hash(X, Y, W, part1): four rounds.
fn sha256_hash(mut x: u128, mut y: u128, w: u128, part1: bool) -> u128 {
    for e in 0..4 {
        let chs = choose(lane(y, 0), lane(y, 1), lane(y, 2));
        let maj = majority(lane(x, 0), lane(x, 1), lane(x, 2));
        let y0 = lane(y, 0);
        let s1 = y0.rotate_right(6) ^ y0.rotate_right(11) ^ y0.rotate_right(25);
        let t1 = lane(y, 3).wrapping_add(s1).wrapping_add(chs).wrapping_add(lane(w, e));
        let v = t1.wrapping_add(lane(x, 3));
        set(&mut x, 3, v);
        let x0 = lane(x, 0);
        let s0 = x0.rotate_right(2) ^ x0.rotate_right(13) ^ x0.rotate_right(22);
        set(&mut y, 3, t1.wrapping_add(s0).wrapping_add(maj));
        // <Y, X> = ROL(Y : X, 32)
        let (xt, yt) = (lane(x, 3), lane(y, 3));
        x = (x << 32) | yt as u128;
        y = (y << 32) | xt as u128;
    }
    if part1 { x } else { y }
}

/// `sha256h qd, qn, vm`.
pub fn sha256h(d: u128, n: u128, m: u128) -> u128 {
    sha256_hash(d, n, m, true)
}

/// `sha256h2 qd, qn, vm`.
pub fn sha256h2(d: u128, n: u128, m: u128) -> u128 {
    sha256_hash(n, d, m, false)
}

/// `sha256su0 vd, vn`.
pub fn sha256su0(d: u128, n: u128) -> u128 {
    let t = ((n as u32 as u128) << 96) | (d >> 32);
    let mut r = 0u128;
    for e in 0..4 {
        let x = lane(t, e);
        let v = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        set(&mut r, e, v.wrapping_add(lane(d, e)));
    }
    r
}

/// `sha256su1 vd, vn, vm`.
pub fn sha256su1(d: u128, n: u128, m: u128) -> u128 {
    let t0 = ((m as u32 as u128) << 96) | (n >> 32);
    let sig = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let mut r = 0u128;
    let t1 = m >> 64;
    for e in 0..2 {
        let v = sig(lane(t1, e)).wrapping_add(lane(d, e)).wrapping_add(lane(t0, e));
        set(&mut r, e, v);
    }
    let t1 = r;
    for e in 2..4 {
        let v = sig(lane(t1, e - 2)).wrapping_add(lane(d, e)).wrapping_add(lane(t0, e));
        set(&mut r, e, v);
    }
    r
}

/// `sha1c`, `sha1p`, `sha1m qd, sn, vm`: four rounds with the function
/// `f` (choose, parity, majority).
pub fn sha1(kind: char, d: u128, n: u32, m: u128) -> u128 {
    let f = match kind {
        'c' => choose,
        'p' => parity,
        _ => majority,
    };
    let (mut x, mut y) = (d, n);
    for e in 0..4 {
        let t = f(lane(x, 1), lane(x, 2), lane(x, 3));
        y = y.wrapping_add(lane(x, 0).rotate_left(5)).wrapping_add(t).wrapping_add(lane(m, e));
        let v = lane(x, 1).rotate_left(30);
        set(&mut x, 1, v);
        // <Y, X> = ROL(Y : X, 32)
        let top = lane(x, 3);
        x = (x << 32) | y as u128;
        y = top;
    }
    x
}

/// `sha1h sd, sn`.
pub fn sha1h(n: u32) -> u32 {
    n.rotate_left(30)
}

/// `sha1su0 vd, vn, vm`.
pub fn sha1su0(d: u128, n: u128, m: u128) -> u128 {
    let r = ((n as u64 as u128) << 64) | (d >> 64);
    r ^ d ^ m
}

/// `sha1su1 vd, vn`.
pub fn sha1su1(d: u128, n: u128) -> u128 {
    let t = d ^ (n >> 32);
    let mut r = 0u128;
    for e in 0..4 {
        set(&mut r, e, lane(t, e).rotate_left(1));
    }
    let v = lane(r, 3) ^ lane(t, 0).rotate_left(2);
    set(&mut r, 3, v);
    r
}

/// A carry-less multiply of two `bits`-bit numbers.
pub fn clmul(a: u64, b: u64, bits: u32) -> u128 {
    let mut r = 0u128;
    for i in 0..bits {
        if b >> i & 1 != 0 {
            r ^= (a as u128) << i;
        }
    }
    r
}

/// x86's SHA extensions (change 500), as Intel defines them: lanes 3..0
/// of a register hold words from the high end.
pub fn x86_sha(op: &str, a: u128, b: u128, c: u128, imm: u64) -> Option<u128> {
    let w = |x: u128, e: usize| lane(x, e);
    let mut r = 0u128;
    match op {
        "sha1rnds4" => {
            let (k, f): (u32, fn(u32, u32, u32) -> u32) = match imm & 3 {
                0 => (0x5a82_7999, choose),
                1 => (0x6ed9_eba1, parity),
                2 => (0x8f1b_bcdc, majority),
                _ => (0xca62_c1d6, parity),
            };
            let (mut x, mut y, mut z, mut v, mut e) = (w(a, 3), w(a, 2), w(a, 1), w(a, 0), 0u32);
            for i in 0..4 {
                let t = f(y, z, v)
                    .wrapping_add(x.rotate_left(5))
                    .wrapping_add(w(b, 3 - i))
                    .wrapping_add(e)
                    .wrapping_add(k);
                (e, v, z, y, x) = (v, z, y.rotate_left(30), x, t);
            }
            for (i, q) in [v, z, y, x].into_iter().enumerate() {
                set(&mut r, i, q);
            }
        }
        "sha1nexte" => {
            r = b;
            set(&mut r, 3, w(b, 3).wrapping_add(w(a, 3).rotate_left(30)));
        }
        "sha1msg1" => {
            set(&mut r, 3, w(a, 1) ^ w(a, 3));
            set(&mut r, 2, w(a, 0) ^ w(a, 2));
            set(&mut r, 1, w(b, 3) ^ w(a, 1));
            set(&mut r, 0, w(b, 2) ^ w(a, 0));
        }
        "sha1msg2" => {
            let w16 = (w(a, 3) ^ w(b, 2)).rotate_left(1);
            let w17 = (w(a, 2) ^ w(b, 1)).rotate_left(1);
            let w18 = (w(a, 1) ^ w(b, 0)).rotate_left(1);
            let w19 = (w(a, 0) ^ w16).rotate_left(1);
            for (i, q) in [w19, w18, w17, w16].into_iter().enumerate() {
                set(&mut r, i, q);
            }
        }
        "sha256rnds2" => {
            let (mut x0, mut x1, mut x2, mut x3) = (w(b, 3), w(b, 2), w(a, 3), w(a, 2));
            let (mut e0, mut e1, mut e2, mut e3) = (w(b, 1), w(b, 0), w(a, 1), w(a, 0));
            for i in 0..2 {
                let t = choose(e0, e1, e2)
                    .wrapping_add(e0.rotate_right(6) ^ e0.rotate_right(11) ^ e0.rotate_right(25))
                    .wrapping_add(w(c, i))
                    .wrapping_add(e3);
                let na = t
                    .wrapping_add(majority(x0, x1, x2))
                    .wrapping_add(x0.rotate_right(2) ^ x0.rotate_right(13) ^ x0.rotate_right(22));
                let ne = t.wrapping_add(x3);
                (x3, x2, x1, x0) = (x2, x1, x0, na);
                (e3, e2, e1, e0) = (e2, e1, e0, ne);
            }
            for (i, q) in [e1, e0, x1, x0].into_iter().enumerate() {
                set(&mut r, i, q);
            }
        }
        "sha256msg1" => {
            let s0 = |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let v = [w(a, 0), w(a, 1), w(a, 2), w(a, 3), w(b, 0)];
            for i in 0..4 {
                set(&mut r, i, v[i].wrapping_add(s0(v[i + 1])));
            }
        }
        "sha256msg2" => {
            let s1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
            let w16 = w(a, 0).wrapping_add(s1(w(b, 2)));
            let w17 = w(a, 1).wrapping_add(s1(w(b, 3)));
            let w18 = w(a, 2).wrapping_add(s1(w16));
            let w19 = w(a, 3).wrapping_add(s1(w17));
            for (i, q) in [w16, w17, w18, w19].into_iter().enumerate() {
                set(&mut r, i, q);
            }
        }
        _ => return None,
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_and_rounds() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(INV_SBOX[0xed], 0x53);
        // MixColumns of a column from FIPS-197's example: db 13 53 45 ->
        // 8e 4d a1 bc.
        let col = u128::from_le_bytes([0xdb, 0x13, 0x53, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes(aesmc(col))[..4], [0x8e, 0x4d, 0xa1, 0xbc]);
        assert_eq!(aesimc(aesmc(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)), 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
        let k = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
        let s = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
        assert_eq!(aesd(aese(s, k), 0), s ^ k);
        assert_eq!(clmul(3, 3, 64), 5);
    }
}
