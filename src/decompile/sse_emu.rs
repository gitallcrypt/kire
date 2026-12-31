//! x86's SSE instructions as the lifter writes them (their intrinsics,
//! `_mm_add_epi8(a, b)`), run on 128-bit values: for the emulator, which
//! runs the lifted code (`run`, `--against`). The meaning is Intel's, lane
//! by lane; AVX's 256-bit forms (`_mm256_`) aren't run.

/// What an intrinsic gives: a vector, or a number in a general register
/// (`_mm_movemask_epi8`, `_mm_extract_epi16`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Out {
    X(u128),
    I(u64),
}

fn lane(x: u128, bits: u32, i: u32) -> u64 {
    let m: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    ((x >> (i * bits)) & m) as u64
}

fn signed(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        ((v << (64 - bits)) as i64) >> (64 - bits)
    }
}

fn put(r: &mut u128, bits: u32, i: u32, v: u64) {
    let m: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    *r = (*r & !(m << (i * bits))) | (((v as u128) & m) << (i * bits));
}

/// Every lane of `bits` from `f(a's, b's)`.
fn map2(a: u128, b: u128, bits: u32, f: impl Fn(u64, u64) -> u64) -> u128 {
    let mut r = 0;
    for i in 0..128 / bits {
        put(&mut r, bits, i, f(lane(a, bits, i), lane(b, bits, i)));
    }
    r
}

fn map1(a: u128, bits: u32, f: impl Fn(u64) -> u64) -> u128 {
    map2(a, 0, bits, |x, _| f(x))
}

/// A value clamped to what `bits` signed (or unsigned) holds.
fn sat(v: i64, bits: u32, unsigned: bool) -> u64 {
    let (lo, hi) = if unsigned {
        (0i64, (1i64 << bits) - 1)
    } else {
        (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
    };
    v.clamp(lo, hi) as u64
}

/// The lane width a suffix names (`epi8`: 8, `epu16`: 16, `epi64`: 64).
fn width(t: &str) -> Option<(u32, bool)> {
    let (u, n) = if let Some(n) = t.strip_prefix("epi") {
        (false, n)
    } else {
        (true, t.strip_prefix("epu")?)
    };
    let bits: u32 = n.parse().ok()?;
    matches!(bits, 8 | 16 | 32 | 64).then_some((bits, u))
}

fn f32s(x: u128, i: u32) -> f32 {
    f32::from_bits(lane(x, 32, i) as u32)
}

fn f64s(x: u128, i: u32) -> f64 {
    f64::from_bits(lane(x, 64, i))
}

/// Float lanes from `f`: `ps` 4 of 32 bits, `pd` 2 of 64.
fn fmap(a: u128, b: u128, t: &str, f: impl Fn(f64, f64) -> f64) -> Option<u128> {
    let mut r = 0;
    match t {
        "ps" => {
            for i in 0..4 {
                put(&mut r, 32, i, (f(f32s(a, i) as f64, f32s(b, i) as f64) as f32).to_bits() as u64);
            }
        }
        "pd" => {
            for i in 0..2 {
                put(&mut r, 64, i, f(f64s(a, i), f64s(b, i)).to_bits());
            }
        }
        _ => return None,
    }
    Some(r)
}

/// Runs `name` on its arguments: vectors (`v`, as 128-bit numbers: a
/// number given for one is its low lane) and the same as numbers (`n`,
/// for immediates and general registers). None: not one of these (or a
/// 256-bit one, which isn't run).
pub fn eval(name: &str, v: &[u128], n: &[u64]) -> Option<Result<Out, String>> {
    let s = name.strip_prefix("_mm_")?;
    let a = v.first().copied().unwrap_or(0);
    let b = v.get(1).copied().unwrap_or(0);
    let num = |k: usize| n.get(k).copied().unwrap_or(0);
    let (op, ty) = s.rsplit_once('_')?;
    let x = |r: u128| Some(Ok(Out::X(r)));
    // The whole register.
    match s {
        // AES-NI (Intel's order: ShiftRows, SubBytes, MixColumns, the key;
        // the AArch64 steps they are made of) and the carry-less multiply.
        "aesenc_si128" => return x(super::neon_crypto::aesmc(super::neon_crypto::aese(a, 0)) ^ b),
        "aesenclast_si128" => return x(super::neon_crypto::aese(a, 0) ^ b),
        "aesdec_si128" => return x(super::neon_crypto::aesimc(super::neon_crypto::aesd(a, 0)) ^ b),
        "aesdeclast_si128" => return x(super::neon_crypto::aesd(a, 0) ^ b),
        "aesimc_si128" => return x(super::neon_crypto::aesimc(a)),
        "aeskeygenassist_si128" => {
            let sb = |w: u32| -> u32 {
                let s = &super::neon_crypto::SBOX;
                (s[(w & 255) as usize] as u32)
                    | (s[(w >> 8 & 255) as usize] as u32) << 8
                    | (s[(w >> 16 & 255) as usize] as u32) << 16
                    | (s[(w >> 24) as usize] as u32) << 24
            };
            let k = (num(1) & 255) as u32;
            let x1 = sb(lane(a, 32, 1) as u32);
            let x3 = sb(lane(a, 32, 3) as u32);
            let mut r = 0u128;
            put(&mut r, 32, 0, x1 as u64);
            put(&mut r, 32, 1, (x1.rotate_right(8) ^ k) as u64);
            put(&mut r, 32, 2, x3 as u64);
            put(&mut r, 32, 3, (x3.rotate_right(8) ^ k) as u64);
            return x(r);
        }
        // SHA (change 500): `_mm_sha256rnds2_epu32`'s third vector is xmm0.
        "sha1rnds4_epu32" | "sha1nexte_epu32" | "sha1msg1_epu32" | "sha1msg2_epu32"
        | "sha256rnds2_epu32" | "sha256msg1_epu32" | "sha256msg2_epu32" => {
            let c = v.get(2).copied().unwrap_or(0);
            return super::neon_crypto::x86_sha(op, a, b, c, num(2)).map(|r| Ok(Out::X(r)));
        }
        "clmulepi64_si128" => {
            let k = num(2);
            return x(super::neon_crypto::clmul(lane(a, 64, (k & 1) as u32), lane(b, 64, ((k >> 4) & 1) as u32), 64));
        }
        "and_si128" | "and_ps" | "and_pd" => return x(a & b),
        "or_si128" | "or_ps" | "or_pd" => return x(a | b),
        "xor_si128" | "xor_ps" | "xor_pd" => return x(a ^ b),
        "andnot_si128" | "andnot_ps" | "andnot_pd" => return x(!a & b),
        "bslli_si128" | "slli_si128" => {
            let k = num(1).min(16) as u32;
            return x(if k >= 16 { 0 } else { a << (8 * k) });
        }
        "bsrli_si128" | "srli_si128" => {
            let k = num(1).min(16) as u32;
            return x(if k >= 16 { 0 } else { a >> (8 * k) });
        }
        // (a's bytes above b's, shifted right by the immediate.)
        "alignr_epi8" => {
            let k = num(2) as u32;
            let r = if k >= 32 {
                0
            } else if k >= 16 {
                a >> (8 * (k - 16))
            } else if k == 0 {
                b
            } else {
                (b >> (8 * k)) | (a << (8 * (16 - k)))
            };
            return x(r);
        }
        "shuffle_epi8" => {
            let mut r = 0;
            for i in 0..16 {
                let c = lane(b, 8, i);
                put(&mut r, 8, i, if c & 0x80 != 0 { 0 } else { lane(a, 8, (c & 15) as u32) });
            }
            return x(r);
        }
        "shuffle_epi32" | "shuffle_ps" => {
            let k = num(if s == "shuffle_ps" { 2 } else { 1 });
            let hi = if s == "shuffle_ps" { b } else { a };
            let mut r = 0;
            for i in 0..4u32 {
                let src = if i < 2 { a } else { hi };
                put(&mut r, 32, i, lane(src, 32, ((k >> (2 * i)) & 3) as u32));
            }
            return x(r);
        }
        "shuffle_pd" => {
            let k = num(2);
            let mut r = 0;
            put(&mut r, 64, 0, lane(a, 64, (k & 1) as u32));
            put(&mut r, 64, 1, lane(b, 64, ((k >> 1) & 1) as u32));
            return x(r);
        }
        "shufflelo_epi16" | "shufflehi_epi16" => {
            let k = num(1);
            let base = if s == "shufflelo_epi16" { 0 } else { 4 };
            let mut r = a;
            for i in 0..4u32 {
                put(&mut r, 16, base + i, lane(a, 16, base + ((k >> (2 * i)) & 3) as u32));
            }
            return x(r);
        }
        "blend_epi16" => {
            let k = num(2);
            let mut r = 0;
            for i in 0..8 {
                put(&mut r, 16, i, lane(if k >> i & 1 != 0 { b } else { a }, 16, i));
            }
            return x(r);
        }
        "move_ss" => return x((a >> 32 << 32) | (b & u32::MAX as u128)),
        "move_sd" => return x((a >> 64 << 64) | (b & u64::MAX as u128)),
        "movehl_ps" => return x((b >> 64) | (a >> 64 << 64)),
        "movelh_ps" => return x((a & u64::MAX as u128) | (b << 64)),
        "unpacklo_ps" => return x(unpack(a, b, 32, false)),
        "unpackhi_ps" => return x(unpack(a, b, 32, true)),
        "unpacklo_pd" => return x(unpack(a, b, 64, false)),
        "unpackhi_pd" => return x(unpack(a, b, 64, true)),
        "movemask_epi8" => {
            let mut m = 0u64;
            for i in 0..16 {
                m |= (lane(a, 8, i) >> 7) << i;
            }
            return Some(Ok(Out::I(m)));
        }
        "testz_si128" => return Some(Ok(Out::I(u64::from(a & b == 0)))),
        "testc_si128" => return Some(Ok(Out::I(u64::from(!a & b == 0)))),
        "movemask_ps" => return Some(Ok(Out::I((0..4).map(|i| (lane(a, 32, i) >> 31) << i).sum()))),
        "movemask_pd" => return Some(Ok(Out::I((0..2).map(|i| (lane(a, 64, i) >> 63) << i).sum()))),
        "madd_epi16" => {
            let mut r = 0;
            for i in 0..4 {
                let p = |k: u32| signed(lane(a, 16, k), 16) * signed(lane(b, 16, k), 16);
                put(&mut r, 32, i, (p(2 * i) + p(2 * i + 1)) as u64);
            }
            return x(r);
        }
        "sad_epu8" => {
            let mut r = 0;
            for h in 0..2u32 {
                let d: u64 = (0..8).map(|i| lane(a, 8, 8 * h + i).abs_diff(lane(b, 8, 8 * h + i))).sum();
                put(&mut r, 64, h, d);
            }
            return x(r);
        }
        "mul_epu32" | "mul_epi32" => {
            let mut r = 0;
            for h in 0..2u32 {
                let (p, q) = (lane(a, 32, 2 * h), lane(b, 32, 2 * h));
                let v = if s == "mul_epu32" {
                    p * q
                } else {
                    (signed(p, 32) * signed(q, 32)) as u64
                };
                put(&mut r, 64, h, v);
            }
            return x(r);
        }
        "sqrt_ps" => return x(fmap(a, 0, "ps", |p, _| p.sqrt())?),
        "sqrt_pd" => return x(fmap(a, 0, "pd", |p, _| p.sqrt())?),
        "cvtepi32_ps" => return x(cvt(a, 4, |i| (signed(lane(a, 32, i), 32) as f32).to_bits() as u64, 32)),
        "cvtepi32_pd" => return x(cvt(a, 2, |i| (signed(lane(a, 32, i), 32) as f64).to_bits(), 64)),
        "cvtps_pd" => return x(cvt(a, 2, |i| (f32s(a, i) as f64).to_bits(), 64)),
        "cvtpd_ps" => return x(cvt(a, 2, |i| (f64s(a, i) as f32).to_bits() as u64, 32)),
        "cvttps_epi32" => return x(cvt(a, 4, |i| to_i32(f32s(a, i) as f64, true), 32)),
        "cvtps_epi32" => return x(cvt(a, 4, |i| to_i32(f32s(a, i) as f64, false), 32)),
        "cvttpd_epi32" => return x(cvt(a, 2, |i| to_i32(f64s(a, i), true), 32)),
        "cvtpd_epi32" => return x(cvt(a, 2, |i| to_i32(f64s(a, i), false), 32)),
        _ => {}
    }
    // Extract and insert: a lane to a general register, a number into one.
    if (op == "extract" || op == "insert")
        && let Some((bits, _)) = width(ty)
    {
        let lanes = 128 / bits;
        if op == "extract" {
            return Some(Ok(Out::I(lane(a, bits, (num(1) as u32) % lanes))));
        }
        let mut r = a;
        put(&mut r, bits, (num(2) as u32) % lanes, num(1));
        return x(r);
    }
    // Widening: `cvtepu8_epi16`, the low lanes zero- or sign-extended.
    if let Some(from) = op.strip_prefix("cvt")
        && let (Some((fb, fu)), Some((tb, _))) = (width(from), width(ty))
        && tb > fb
    {
        let mut r = 0;
        for i in 0..128 / tb {
            let v = lane(a, fb, i);
            put(&mut r, tb, i, if fu { v } else { signed(v, fb) as u64 });
        }
        return x(r);
    }
    if (ty == "ps" || ty == "pd")
        && let Some(pred) = op.strip_prefix("cmp")
    {
        let f = |p: f64, q: f64| -> Option<bool> {
            Some(match pred {
                "eq" => p == q,
                "lt" => p < q,
                "le" => p <= q,
                "unord" => p.is_nan() || q.is_nan(),
                "neq" => p != q,
                // (Not less: a NaN on either side is true too.)
                "nlt" => p.partial_cmp(&q) != Some(std::cmp::Ordering::Less),
                "nle" => !matches!(p.partial_cmp(&q), Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)),
                "ord" => !p.is_nan() && !q.is_nan(),
                _ => return None,
            })
        };
        f(0.0, 0.0)?;
        // (All ones where true: built from lane masks, not through a float.)
        let mut r = 0u128;
        let (bits, n) = if ty == "ps" { (32, 4) } else { (64, 2) };
        for i in 0..n {
            let (p, q) = if ty == "ps" { (f32s(a, i) as f64, f32s(b, i) as f64) } else { (f64s(a, i), f64s(b, i)) };
            if f(p, q) == Some(true) {
                put(&mut r, bits, i, u64::MAX);
            }
        }
        return x(r);
    }
    if ty == "ps" || ty == "pd" {
        let r = match op {
            "add" => fmap(a, b, ty, |p, q| p + q),
            "sub" => fmap(a, b, ty, |p, q| p - q),
            "mul" => fmap(a, b, ty, |p, q| p * q),
            "div" => fmap(a, b, ty, |p, q| p / q),
            // (minps/maxps: the second operand unless the first is the
            // smaller (larger): a NaN or two zeros give the second.)
            "min" => fmap(a, b, ty, |p, q| if p < q { p } else { q }),
            "max" => fmap(a, b, ty, |p, q| if p > q { p } else { q }),
            _ => return None,
        };
        return r.map(|r| Ok(Out::X(r)));
    }
    let (bits, u) = width(ty)?;
    let sh = |k: u64, arith: bool, left: bool| -> u128 {
        map1(a, bits, |v| {
            if k >= bits as u64 {
                if arith && !left { (signed(v, bits) >> (bits - 1)) as u64 } else { 0 }
            } else if left {
                v << k
            } else if arith {
                (signed(v, bits) >> k) as u64
            } else {
                v >> k
            }
        })
    };
    let r = match op {
        "add" => map2(a, b, bits, |p, q| p.wrapping_add(q)),
        "sub" => map2(a, b, bits, |p, q| p.wrapping_sub(q)),
        "adds" | "subs" => map2(a, b, bits, |p, q| {
            let (p, q) = if u { (p as i64, q as i64) } else { (signed(p, bits), signed(q, bits)) };
            sat(if op == "adds" { p + q } else { p - q }, bits, u)
        }),
        "mullo" => map2(a, b, bits, |p, q| p.wrapping_mul(q)),
        "mulhi" => map2(a, b, bits, |p, q| {
            if u { (p * q) >> bits } else { ((signed(p, bits) * signed(q, bits)) >> bits) as u64 }
        }),
        "avg" => map2(a, b, bits, |p, q| (p + q + 1) >> 1),
        "cmpeq" => map2(a, b, bits, |p, q| if p == q { u64::MAX } else { 0 }),
        "cmpgt" => map2(a, b, bits, |p, q| if signed(p, bits) > signed(q, bits) { u64::MAX } else { 0 }),
        "cmplt" => map2(a, b, bits, |p, q| if signed(p, bits) < signed(q, bits) { u64::MAX } else { 0 }),
        "max" | "min" => map2(a, b, bits, |p, q| {
            let gt = if u { p > q } else { signed(p, bits) > signed(q, bits) };
            if gt == (op == "max") { p } else { q }
        }),
        "abs" => map1(a, bits, |p| signed(p, bits).unsigned_abs()),
        "unpacklo" => unpack(a, b, bits, false),
        "unpackhi" => unpack(a, b, bits, true),
        // (a's lanes narrowed, then b's.)
        "packs" | "packus" => {
            let half = bits / 2;
            let mut r = 0;
            for (k, src) in [a, b].into_iter().enumerate() {
                for i in 0..128 / bits {
                    put(&mut r, half, k as u32 * (128 / bits) + i, sat(signed(lane(src, bits, i), bits), half, op == "packus"));
                }
            }
            r
        }
        "slli" => sh(num(1), false, true),
        "srli" => sh(num(1), false, false),
        "srai" => sh(num(1), true, false),
        // (By a count: the low 64 bits of the second vector.)
        "sll" => sh(b as u64, false, true),
        "srl" => sh(b as u64, false, false),
        "sra" => sh(b as u64, true, false),
        _ => return None,
    };
    x(r)
}

fn unpack(a: u128, b: u128, bits: u32, high: bool) -> u128 {
    let half = 64 / bits;
    let base = if high { half } else { 0 };
    let mut r = 0;
    for i in 0..half {
        put(&mut r, bits, 2 * i, lane(a, bits, base + i));
        put(&mut r, bits, 2 * i + 1, lane(b, bits, base + i));
    }
    r
}

/// `n` lanes of `bits` from `f(i)`, the rest zero.
fn cvt(_a: u128, n: u32, f: impl Fn(u32) -> u64, bits: u32) -> u128 {
    let mut r = 0;
    for i in 0..n {
        put(&mut r, bits, i, f(i));
    }
    r
}

/// cvt(t)ps2dq: truncated or rounded to even; out of range or NaN gives
/// 0x80000000.
fn to_i32(v: f64, truncate: bool) -> u64 {
    let r = if truncate { v.trunc() } else { v.round_ties_even() };
    if r.is_nan() || r < i32::MIN as f64 || r > i32::MAX as f64 {
        0x8000_0000
    } else {
        r as i32 as u32 as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(b: &[u8]) -> u128 {
        let mut a = [0u8; 16];
        a[..b.len()].copy_from_slice(b);
        u128::from_le_bytes(a)
    }

    fn run(name: &str, v: &[u128], n: &[u64]) -> Out {
        eval(name, v, n).unwrap().unwrap()
    }

    #[test]
    fn lanes() {
        let a = bytes(&[250, 1, 0x80, 0x7f]);
        let b = bytes(&[10, 2, 0x80, 1]);
        assert_eq!(run("_mm_add_epi8", &[a, b], &[]), Out::X(bytes(&[4, 3, 0, 0x80])));
        assert_eq!(run("_mm_adds_epu8", &[a, b], &[]), Out::X(bytes(&[255, 3, 255, 0x80])));
        assert_eq!(run("_mm_adds_epi8", &[a, b], &[]), Out::X(bytes(&[4, 3, 0x80, 0x7f])));
        assert_eq!(run("_mm_subs_epu8", &[b, a], &[]), Out::X(bytes(&[0, 1, 0, 0])));
        assert_eq!(run("_mm_cmpgt_epi8", &[a, b], &[]).clone(), Out::X(bytes(&[0, 0, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert_eq!(run("_mm_max_epu8", &[a, b], &[]), Out::X(bytes(&[250, 2, 0x80, 0x7f])));
        assert_eq!(run("_mm_min_epi8", &[a, b], &[]), Out::X(bytes(&[250, 1, 0x80, 1])));
        assert_eq!(run("_mm_movemask_epi8", &[a], &[]), Out::I(0b101));
        assert_eq!(run("_mm_avg_epu8", &[a, b], &[]), Out::X(bytes(&[130, 2, 0x80, 0x40])));
    }

    #[test]
    fn shapes() {
        let a = (0u8..16).collect::<Vec<_>>();
        let a = bytes(&a);
        let b = bytes(&[15, 0x80, 0, 1]);
        assert_eq!(run("_mm_shuffle_epi8", &[a, b], &[]), Out::X(bytes(&[15, 0, 0, 1])));
        assert_eq!(run("_mm_bsrli_si128", &[a], &[0, 15]), Out::X(bytes(&[15])));
        assert_eq!(run("_mm_shuffle_epi32", &[a], &[0, 0x1b]), Out::X(bytes(&[12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3])));
        assert_eq!(run("_mm_unpacklo_epi8", &[a, 0], &[]), Out::X(bytes(&[0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0])));
        // (palignr: the destination's bytes above the source's.)
        let hi = bytes(&(16u8..32).collect::<Vec<_>>());
        assert_eq!(run("_mm_alignr_epi8", &[hi, a], &[0, 0, 1]), Out::X(bytes(&(1u8..17).collect::<Vec<_>>())));
        assert_eq!(run("_mm_extract_epi16", &[a], &[0, 1]), Out::I(0x0302));
        assert_eq!(run("_mm_insert_epi16", &[0], &[0, 0xbeef, 7]), Out::X(0xbeef << 112));
        assert_eq!(run("_mm_cvtepu8_epi16", &[a], &[]), Out::X(bytes(&[0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0])));
        assert_eq!(run("_mm_cvtepi8_epi32", &[bytes(&[0xff])], &[]), Out::X(u32::MAX as u128));
        let w = |v: &[i16]| -> u128 { v.iter().enumerate().map(|(i, x)| (*x as u16 as u128) << (16 * i)).sum() };
        assert_eq!(run("_mm_packus_epi16", &[w(&[-5, 300, 7]), 0], &[]), Out::X(bytes(&[0, 255, 7])));
        assert_eq!(run("_mm_madd_epi16", &[w(&[2, 3]), w(&[-4, 5])], &[]), Out::X(7));
        assert_eq!(run("_mm_srai_epi16", &[w(&[-8])], &[0, 2]), Out::X(w(&[-2])));
        assert_eq!(run("_mm_srli_epi16", &[w(&[-8])], &[0, 16]), Out::X(0));
        assert_eq!(run("_mm_sad_epu8", &[bytes(&[1, 9]), bytes(&[4, 2])], &[]), Out::X(10));
        assert_eq!(run("_mm_mul_epu32", &[u32::MAX as u128, 2], &[]), Out::X(0x1_ffff_fffe));
    }
}
