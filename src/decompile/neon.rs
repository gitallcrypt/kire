//! AArch64 vector (NEON) intrinsics in C that compiles: the decompiled code
//! calls them by their ACLE names (`vaddq_s64`), as `<arm_neon.h>` has
//! them, but on `__m128`, the one vector type the code declares. Each one
//! the code uses is defined here, lane by lane, in C that GCC, Clang and
//! MSVC all take (no header, no vector extensions); a vector argument of
//! another type (a number, a pointer) is taken as its bits.

/// A lane of a fused multiply-add, `a * b + c` rounded once, by the
/// preamble's helper (change 1064; before, by the compiler's own fusing).
fn fused(bits: u32, a: &str, b: &str, c: &str) -> String {
    if crate::switches::on("KIRE_ARM64_FMA_IN_TWO") {
        return format!("r[i] = {c} + {a} * {b};");
    }
    format!("r[i] = __fused_madd{}({a}, {b}, {c});", if bits == 32 { "f" } else { "" })
}

/// The C element type of a NEON type suffix (`s32`, `u8`, `f64`): (C
/// type, bits).
fn elem(t: &str) -> Option<(String, u32)> {
    let (cls, bits) = t.split_at(1);
    let bits: u32 = bits.parse().ok()?;
    if !matches!(bits, 8 | 16 | 32 | 64) {
        return None;
    }
    let ty = match cls {
        "s" => format!("int{bits}_t"),
        "u" | "p" => format!("uint{bits}_t"),
        "f" if bits == 32 => "float".into(),
        "f" if bits == 64 => "double".into(),
        _ => return None,
    };
    Some((ty, bits))
}

/// The element type `bits` wide, of the same kind (`int16_t` for `s8`
/// doubled).
fn resized(t: &str, bits: u32) -> Option<(String, u32)> {
    elem(&format!("{}{bits}", &t[..1]))
}

/// What the C needs before the intrinsics: copying bits in and out of a
/// vector, and taking an argument of any type as one.
pub const BASE: &str = "\
static __inline void __vcp(void *d, const void *s, int n) { unsigned char *p = (unsigned char *)d; const unsigned char *q = (const unsigned char *)s; while (n-- > 0) *p++ = *q++; }\n\
static __inline __m128 __vmk(const void *s, int n) { __m128 o; unsigned char z[16] = {0}; __vcp(z, s, n); __vcp(&o, z, 16); return o; }\n\
static __inline __m128 __nv_id(__m128 x) { return x; }\n\
static __inline __m128 __nv_v256(__m256 x) { return __vmk(&x, 16); }\n\
static __inline __m128 __nv_i(int64_t x) { return __vmk(&x, 8); }\n\
static __inline __m128 __nv_d(double x) { return __vmk(&x, 8); }\n\
static __inline __m128 __nv_f(float x) { return __vmk(&x, 4); }\n\
#define __nv(x) _Generic((x), __m128: __nv_id, __m256: __nv_v256, double: __nv_d, float: __nv_f, default: __nv_i)(x)\n\
static __inline __m256 __vmk256(const void *s, int n) { __m256 o; unsigned char z[32] = {0}; __vcp(z, s, n); __vcp(&o, z, 32); return o; }\n\
static __inline __m256 __nv256_id(__m256 x) { return x; }\n\
static __inline __m256 __nv256_v128(__m128 x) { return __vmk256(&x, 16); }\n\
static __inline __m256 __nv256_i(int64_t x) { return __vmk256(&x, 8); }\n\
static __inline __m256 __nv256_d(double x) { return __vmk256(&x, 8); }\n\
static __inline __m256 __nv256_f(float x) { return __vmk256(&x, 4); }\n\
#define __nv256(x) _Generic((x), __m256: __nv256_id, __m128: __nv256_v128, double: __nv256_d, float: __nv256_f, default: __nv256_i)(x)\n";

/// An SSE/AVX intrinsic that gives a number, not a vector (`pmovmskb`'s
/// `_mm_movemask_epi8`, `pextrw`'s `_mm_extract_epi16`, `ptest`'s
/// `_mm_testz_si128`, `vptest`'s `_mm256_testz_si256`): its result isn't
/// a vector's low lane.
pub fn sse_scalar(name: &str) -> bool {
    name.strip_prefix("_mm_")
        .or_else(|| name.strip_prefix("_mm256_"))
        .is_some_and(|s| {
            s.starts_with("movemask_") || s.starts_with("extract_") || s.starts_with("test")
        })
}

/// The operations, longest first where one is the start of another.
const OPS: &[&str] = &[
    "qmovun", "rshrn", "qmovn", "addlv", "addw", "subw", "addl", "subl", "rev16", "rev32", "rev64", "addv", "maxv", "minv", "ceqz",
    "cgtz", "cgez", "cltz", "clez", "shrn", "movn", "movl", "shll", "mull", "mlal", "mlsl", "padd",
    "trn1", "trn2", "zip1", "zip2", "uzp1", "uzp2", "ld1", "st1", "ld2", "ld3", "ld4", "st2", "st3", "st4", "get", "set", "dup", "mov",
    "cvt", "bsl", "ceq", "cgt", "cge", "clt", "cle", "add", "sub", "mul", "div", "and", "eor",
    "orr", "bic", "orn", "mvn", "neg", "abs", "cnt", "max", "min", "fma", "shr", "shl", "sra",
    "ext",
];

/// The definition of intrinsic `name`, if it is one: a function
/// (`__n_vaddq_s64`) and the macro by the intrinsic's name that calls it
/// with the vector arguments taken as vectors.
/// Whether the C's definition of an AArch64 intrinsic gives a number, not a
/// vector (`vgetq_lane_u32`, `vaddvq_u32`).
pub fn returns_scalar(name: &str) -> bool {
    helper(name).is_some_and(|h| {
        let head = h.split('(').next().unwrap_or("");
        head.starts_with("static __inline ") && !head.contains("__m128")
    })
}

/// Those the translation has had since change 1009
/// (`KIRE_ARM64_FLOAT_LANES_AS_ASM`): on `float`s and `double`s (compares,
/// absolute differences, roundings, conversions of width), shifts by a
/// register, halving adds, pairs, and the `_high` narrowing ones.
fn floats(name: &str) -> Option<String> {
    let (head, t) = name.strip_prefix('v')?.rsplit_once('_')?;
    let (ty, bits) = elem(t)?;
    let float = t.starts_with('f');
    let f = format!("__n_{name}");
    // `ins`: each argument (a vector `X` read as lanes `x` of a type).
    let make = |ins: &[(&str, &str)], k: bool, out: &str, n: u32, body: &str, bytes: u32| -> String {
        let mut params: Vec<String> = ins.iter().map(|(v, _)| format!("__m128 {}", v.to_uppercase())).collect();
        let mut names: Vec<String> = ins.iter().map(|(v, _)| v.to_string()).collect();
        let mut args: Vec<String> = names.iter().map(|v| format!("__nv({v})")).collect();
        if k {
            params.push("int64_t k".into());
            names.push("k".into());
            args.push("k".into());
        }
        let mut c = format!("static __inline __m128 {f}({}) {{ ", params.join(", "));
        for (v, ty) in ins {
            c.push_str(&format!("{ty} {v}[16 / sizeof({ty})]; __vcp({v}, &{}, 16); ", v.to_uppercase()));
        }
        c.push_str(&format!(
            "{out} r[16 / sizeof({out})] = {{0}}; for (int i = 0; i < {n}; i++) {{ {body} }} return __vmk(r, {bytes}); }}\n#define {name}({}) {f}({})",
            names.join(", "),
            args.join(", ")
        ));
        c
    };
    // The conversions of width (`fcvtl`, `fcvtn`).
    let (fl, db) = ("float", "double");
    match head {
        "cvt_f64" if t == "f32" => return Some(make(&[("a", fl)], false, db, 2, "r[i] = a[i];", 16)),
        "cvt_high_f64" if t == "f32" => return Some(make(&[("a", fl)], false, db, 2, "r[i] = a[i + 2];", 16)),
        "cvt_f32" if t == "f64" => return Some(make(&[("a", db)], false, fl, 2, "r[i] = (float)a[i];", 8)),
        "cvt_high_f32" if t == "f64" => {
            return Some(make(&[("a", fl), ("b", db)], false, fl, 4, "r[i] = i < 2 ? a[i] : (float)b[i - 2];", 16));
        }
        _ => {}
    }
    // Narrowing into the high half, the low half kept (`shrn2`).
    if let Some(op) = head.strip_suffix("_high_n").or_else(|| head.strip_suffix("_high"))
        && matches!(op, "shrn" | "rshrn" | "movn" | "qmovn" | "qmovun")
        && !float
        && bits > 8
    {
        let narrow = if op == "qmovun" { format!("uint{}_t", bits / 2) } else { resized(t, bits / 2)?.0 };
        let m = 128 / bits;
        let v = match op {
            "shrn" => format!("b[i - {m}] >> k"),
            "rshrn" => format!("(b[i - {m}] + (({ty})1 << (k - 1))) >> k"),
            "movn" => format!("b[i - {m}]"),
            _ => {
                let (lo, hi) = limits(&narrow);
                format!("b[i - {m}] < {lo} ? {lo} : b[i - {m}] > {hi} ? {hi} : b[i - {m}]")
            }
        };
        return Some(make(
            &[("a", &narrow), ("b", &ty)],
            op.ends_with("shrn"),
            &narrow,
            2 * m,
            &format!("r[i] = i < {m} ? a[i] : ({narrow})({v});"),
            16,
        ));
    }
    // The high half of each sum or difference (`addhn v0.4h, v1.4s,
    // v2.4s`), rounded with `r`; `_high`: after the low half kept.
    if let Some((op, high)) = head.strip_suffix("_high").map_or(Some((head, false)), |h| Some((h, true)))
        && matches!(op, "addhn" | "subhn" | "raddhn" | "rsubhn")
        && !float
        && bits > 8
    {
        let narrow = resized(t, bits / 2)?.0;
        let m = 128 / bits;
        let o = if op.contains("add") { "+" } else { "-" };
        let up = if op.starts_with('r') { format!(" + (1ull << {})", bits / 2 - 1) } else { String::new() };
        let v = |i: &str| format!("({narrow})(((uint64_t)a[{i}] {o} (uint64_t)b[{i}]{up}) >> {})", bits / 2);
        return Some(if high {
            make(&[("d", &narrow), ("a", &ty), ("b", &ty)], false, &narrow, 2 * m,
                &format!("r[i] = i < {m} ? d[i] : {};", v(&format!("i - {m}"))), 16)
        } else {
            make(&[("a", &ty), ("b", &ty)], false, &narrow, m, &format!("r[i] = {};", v("i")), 8)
        });
    }
    // (`vrshrq_n_s32`, `vrsraq_n_u64`: right by a constant, rounded: the
    // last bit shifted out added.)
    if let Some((op, q)) = head
        .strip_suffix("_n")
        .map(|h| h.strip_suffix('q').map_or((h, false), |h| (h, true)))
        && matches!(op, "rshr" | "rsra")
        && !float
    {
        let v = |x: &str| {
            format!("({ty})((k >= {bits} ? ({x} < 0 ? -1 : 0) : {x} >> k) + ({x} >> (k - 1) & 1))")
        };
        let size = if q { 128 } else { 64 };
        return Some(if op == "rshr" {
            make(&[("a", &ty)], true, &ty, size / bits, &format!("r[i] = {};", v("a[i]")), size / 8)
        } else {
            make(&[("a", &ty), ("b", &ty)], true, &ty, size / bits, &format!("r[i] = a[i] + {};", v("b[i]")), size / 8)
        });
    }
    // (`vceq_f32` is a 64-bit compare, `vceqq_f32` its 128-bit one.)
    let (base, q) = match head.strip_suffix('q') {
        Some(b) if b != "ce" => (b, true),
        _ => (head, false),
    };
    let full = if q { 128 } else { 64 };
    let n = full / bits;
    let (ux, sx) = (format!("uint{bits}_t"), format!("int{bits}_t"));
    let one = |body: &str| make(&[("a", &ty)], false, &ty, n, body, full / 8);
    let two = |body: &str| make(&[("a", &ty), ("b", &ty)], false, &ty, n, body, full / 8);
    // (The larger or smaller, a number before a NaN.)
    let num = |o: &str, x: &str, y: &str| format!("{x} != {x} ? {y} : {y} != {y} ? {x} : {x} {o} {y} ? {x} : {y}");
    let pairs = |o: &str| {
        two(&format!(
            "{ty} x = i < {h} ? a[2 * i] : b[2 * (i - {h})], y = i < {h} ? a[2 * i + 1] : b[2 * (i - {h}) + 1]; r[i] = {};",
            if o.len() > 1 { num(&o[1..], "x", "y") } else { format!("x {o} y ? x : y") },
            h = n / 2
        ))
    };
    // A compare's mask; `float`s' magnitudes by their bits less the sign.
    let masks = |o: &str| make(&[("a", &ty), ("b", &ty)], false, &ux, n, &format!("r[i] = a[i] {o} b[i] ? ({ux})-1 : 0;"), full / 8);
    let zero = |o: &str| make(&[("a", &ty)], false, &ux, n, &format!("r[i] = a[i] {o} 0 ? ({ux})-1 : 0;"), full / 8);
    let sizes = |o: &str| {
        make(&[("a", &ty), ("b", &ty)], false, &ux, n,
            &format!("r[i] = (a[i] < 0 ? -a[i] : a[i]) {o} (b[i] < 0 ? -b[i] : b[i]) ? ({ux})-1 : 0;"), full / 8)
    };
    let wide = || resized(t, bits * 2).map(|w| w.0);
    // A sum halved without losing its carry.
    let half = |o: &str, up: &str| {
        let w = if t.starts_with('s') { "int64_t" } else { "uint64_t" };
        two(&format!("r[i] = ({ty})((({w})a[i] {o} ({w})b[i]{up}) >> 1);"))
    };
    let k = bits / 8;
    Some(match base {
        "abs" if float => {
            let top = if bits == 32 { "0x7fffffffu" } else { "0x7fffffffffffffffull" };
            make(&[("a", &ux)], false, &ux, n, &format!("r[i] = a[i] & {top};"), full / 8)
        }
        "abd" if float => {
            // (Not `0 - x` at 0: 0.0, not -0.0.)
            two("r[i] = a[i] - b[i]; if (r[i] < 0) r[i] = -r[i];")
        }
        "abd" => two(&format!("r[i] = ({ty})(a[i] > b[i] ? ({ux})a[i] - ({ux})b[i] : ({ux})b[i] - ({ux})a[i]);")),
        "aba" if !float => make(&[("a", &ty), ("b", &ty), ("c", &ty)], false, &ty, n,
            &format!("r[i] = ({ty})(({ux})a[i] + (b[i] > c[i] ? ({ux})b[i] - ({ux})c[i] : ({ux})c[i] - ({ux})b[i]));"), full / 8),
        "abdl" | "abdl_high" | "abal" | "abal_high" if !float && bits < 64 && !q => {
            let (w, m) = (wide()?, 64 / bits);
            let at = if base.ends_with("high") { format!("[i + {m}]") } else { "[i]".into() };
            let d = format!("(b{at} > c{at} ? ({w})b{at} - c{at} : ({w})c{at} - b{at})");
            if base.starts_with("abal") {
                make(&[("a", &w), ("b", &ty), ("c", &ty)], false, &w, m, &format!("r[i] = a[i] + {d};"), 16)
            } else {
                make(&[("b", &ty), ("c", &ty)], false, &w, m, &format!("r[i] = {d};"), 16)
            }
        }
        "paddl" if !float && bits < 64 => {
            let w = wide()?;
            make(&[("a", &ty)], false, &w, n / 2, &format!("r[i] = ({w})a[2 * i] + a[2 * i + 1];"), full / 8)
        }
        "padal" if !float && bits < 64 => {
            let w = wide()?;
            make(&[("a", &w), ("b", &ty)], false, &w, n / 2, &format!("r[i] = a[i] + ({w})b[2 * i] + b[2 * i + 1];"), full / 8)
        }
        "clz" if !float => one(&format!("int c = 0; while (c < {bits} && !(a[i] >> ({bits} - 1 - c) & 1)) c++; r[i] = c;")),
        "mla" | "mls" if !float => {
            let o = if base == "mla" { "+" } else { "-" };
            make(&[("a", &ty), ("b", &ty), ("c", &ty)], false, &ty, n,
                &format!("r[i] = ({ty})(a[i] {o} (uint64_t)b[i] * (uint64_t)c[i]);"), full / 8)
        }
        "fms" if float => make(&[("a", &ty), ("b", &ty), ("c", &ty)], false, &ty, n, &fused(bits, "-b[i]", "c[i]", "a[i]"), full / 8),
        "maxnm" if float => two(&format!("r[i] = {};", num(">", "a[i]", "b[i]"))),
        "minnm" if float => two(&format!("r[i] = {};", num("<", "a[i]", "b[i]"))),
        "pmaxnm" if float => pairs("n>"),
        "pminnm" if float => pairs("n<"),
        "pmax" => pairs(">"),
        "pmin" => pairs("<"),
        "sqrt" if float => one(if bits == 32 { "r[i] = __builtin_sqrtf(a[i]);" } else { "r[i] = __builtin_sqrt(a[i]);" }),
        "rndm" | "rndp" | "rnd" | "rndn" | "rndx" | "rndi" if float => {
            let m = match base {
                "rndm" => 1,
                "rndp" => 2,
                "rnd" => 3,
                _ => 0,
            };
            one(&format!("r[i] = ({ty})__rnd_mode(a[i], {m});"))
        }
        "ceq" if float => masks("=="),
        "cgt" if float => masks(">"),
        "cge" if float => masks(">="),
        "clt" if float => masks("<"),
        "cle" if float => masks("<="),
        "ceqz" if float => zero("=="),
        "cgtz" if float => zero(">"),
        "cgez" if float => zero(">="),
        "cltz" if float => zero("<"),
        "clez" if float => zero("<="),
        "cagt" if float => sizes(">"),
        "cage" if float => sizes(">="),
        "hadd" if !float && k < 8 => half("+", ""),
        "rhadd" if !float && k < 8 => half("+", " + 1"),
        "hsub" if !float && k < 8 => half("-", ""),
        // The same, what doesn't fit the limit.
        "qshl" if !float => {
            let (lo, hi) = if t.starts_with('s') {
                (format!("INT{bits}_MIN"), format!("INT{bits}_MAX"))
            } else {
                ("0".into(), format!("UINT{bits}_MAX"))
            };
            let gone = if t.starts_with('s') { "a[i] < 0 ? -1 : 0" } else { "0" };
            make(&[("a", &ty), ("b", &sx)], false, &ty, n,
                &format!("int s = (int8_t)b[i]; r[i] = a[i] == 0 ? 0 : s < 0 ? (-s >= {bits} ? ({gone}) : a[i] >> -s) : s >= {bits} ? (a[i] > 0 ? {hi} : {lo}) : a[i] > ({hi} >> s) ? {hi} : a[i] < ({lo} >> s) ? {lo} : ({ty})(({ux})a[i] << s);"),
                full / 8)
        }
        // Shifts by each lane's own signed number of bits (its low byte):
        // left, or right when it is negative.
        "shl" | "rshl" if !float => {
            let up = if base == "rshl" { format!(" + (s <= {bits} && s > 0 ? ({ty})(a[i] >> (s - 1) & 1) : 0)") } else { String::new() };
            let gone = if t.starts_with('s') { "a[i] < 0 ? -1 : 0" } else { "0" };
            make(&[("a", &ty), ("b", &sx)], false, &ty, n,
                &format!("int s = -(int)(int8_t)b[i]; r[i] = s <= 0 ? (-s >= {bits} ? 0 : ({ty})(({ux})a[i] << -s)) : ({ty})((s >= {bits} ? ({gone}) : a[i] >> s){up});"),
                full / 8)
        }
        _ => return None,
    })
}

pub fn helper(name: &str) -> Option<String> {
    if let Some(c) = floats(name) {
        return Some(c);
    }
    if let Some(c) = crypto(name).or_else(|| saturating(name)).or_else(|| table(name)) {
        return Some(c);
    }
    // (A vector's two lanes added: a number, `addp d0, v0.2d`. Change
    // 1031: only declared before, `int64_t vpaddd_u64();`, an intrinsic
    // that C with `<arm_neon.h>` left out doesn't have.)
    if let Some((ret, t)) = match name {
        "vpaddd_u64" | "vpaddd_s64" => Some(("uint64_t", "uint64_t")),
        "vpaddd_f64" => Some(("double", "double")),
        "vpadds_f32" => Some(("float", "float")),
        _ => None,
    } {
        return Some(format!(
            "static __inline {ret} __n_{name}(__m128 X) {{ {t} x[16 / sizeof({t})]; __vcp(x, &X, 16); return x[0] + x[1]; }}\n#define {name}(v) __n_{name}(__nv(v))"
        ));
    }
    let s = name.strip_prefix('v')?;
    let op = OPS.iter().find(|o| s.starts_with(*o))?;
    let rest = &s[op.len()..];
    let q = rest.starts_with('q');
    let rest = rest.strip_prefix('q').unwrap_or(rest).strip_prefix('_')?;
    let toks: Vec<&str> = rest.split('_').collect();
    let t = *toks.last()?;
    let mid = &toks[..toks.len() - 1];
    let (ty, bits) = elem(t)?;
    let full = if q { 128 } else { 64 };
    let n = full / bits;
    let f = format!("__n_{name}");
    // Unsigned of the same width: compares' masks.
    let mask = format!("uint{bits}_t");
    // Lane by lane: `x`, `y`, `z` the arguments' lanes, into `r`.
    let lanes = |params: &str, args: &str, ins: &[&str], body: &str| -> String {
        let mut c = format!("static __inline __m128 {f}({params}) {{ ");
        for v in ins {
            let _ = std::fmt::Write::write_fmt(
                &mut c,
                format_args!(
                    "{ty} {v}[16 / sizeof({ty})]; __vcp({v}, &{}, 16); ",
                    v.to_uppercase()
                ),
            );
        }
        c.push_str(&format!(
            "{ty} r[16 / sizeof({ty})] = {{0}}; for (int i = 0; i < {n}; i++) {{ {body} }} return __vmk(r, {}); }}\n#define {name}({args}) {f}({})",
            full / 8,
            args.split(", ")
                .map(|a| if a.len() == 1 && a.chars().all(|c| c.is_ascii_uppercase()) {
                    format!("__nv({a})")
                } else {
                    a.to_string()
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
        c
    };
    let cmp = |o: &str| format!("r[i] = (x[i] {o} y[i]) ? ({ty})({mask})-1 : 0;");
    let cmpz = |o: &str| format!("r[i] = (x[i] {o} 0) ? ({ty})({mask})-1 : 0;");
    let two = |body: &str| lanes("__m128 X, __m128 Y", "X, Y", &["x", "y"], body);
    let one = |body: &str| lanes("__m128 X", "X", &["x"], body);
    let float = t.starts_with('f');
    Some(match *op {
        "add" => two("r[i] = x[i] + y[i];"),
        "sub" => two("r[i] = x[i] - y[i];"),
        "mul" => two("r[i] = x[i] * y[i];"),
        "div" => two("r[i] = x[i] / y[i];"),
        "and" if !float => two("r[i] = x[i] & y[i];"),
        "eor" if !float => two("r[i] = x[i] ^ y[i];"),
        "orr" if !float => two("r[i] = x[i] | y[i];"),
        "bic" if !float => two("r[i] = x[i] & ~y[i];"),
        "orn" if !float => two("r[i] = x[i] | ~y[i];"),
        "max" => two("r[i] = x[i] > y[i] ? x[i] : y[i];"),
        "min" => two("r[i] = x[i] < y[i] ? x[i] : y[i];"),
        "ceq" if !float => two(&cmp("==")),
        "cgt" if !float => two(&cmp(">")),
        "cge" if !float => two(&cmp(">=")),
        "clt" if !float => two(&cmp("<")),
        "cle" if !float => two(&cmp("<=")),
        "ceqz" if !float => one(&cmpz("==")),
        "cgtz" if !float => one(&cmpz(">")),
        "cgez" if !float => one(&cmpz(">=")),
        "cltz" if !float => one(&cmpz("<")),
        "clez" if !float => one(&cmpz("<=")),
        "mvn" if !float => one("r[i] = ~x[i];"),
        "neg" => one("r[i] = -x[i];"),
        "abs" => one("r[i] = x[i] < 0 ? -x[i] : x[i];"),
        "cnt" if bits == 8 => {
            one("int c = 0; for (int b = 0; b < 8; b++) c += (x[i] >> b) & 1; r[i] = c;")
        }
        "padd" => two(&format!(
            "r[i] = i < {h} ? x[2 * i] + x[2 * i + 1] : y[2 * (i - {h})] + y[2 * (i - {h}) + 1];",
            h = n / 2
        )),
        "trn1" => two("r[i] = i % 2 ? y[i - 1] : x[i];"),
        "trn2" => two("r[i] = i % 2 ? y[i] : x[i + 1];"),
        "zip1" => two("r[i] = i % 2 ? y[i / 2] : x[i / 2];"),
        "zip2" => two(&format!(
            "r[i] = i % 2 ? y[{h} + i / 2] : x[{h} + i / 2];",
            h = n / 2
        )),
        "uzp1" => two(&format!(
            "r[i] = i < {h} ? x[2 * i] : y[2 * (i - {h})];",
            h = n / 2
        )),
        "uzp2" => two(&format!(
            "r[i] = i < {h} ? x[2 * i + 1] : y[2 * (i - {h}) + 1];",
            h = n / 2
        )),
        "rev16" | "rev32" | "rev64" if !float => {
            let g: u32 = op[3..].parse().ok()?;
            if g <= bits {
                return None;
            }
            one(&format!(
                "int g = {}; r[i] = x[i - i % g + (g - 1 - i % g)];",
                g / bits
            ))
        }
        "ext" if !mid.contains(&"n") => lanes(
            "__m128 X, __m128 Y, int64_t k",
            "X, Y, k",
            &["x", "y"],
            &format!("r[i] = i + k < {n} ? x[i + k] : y[i + k - {n}];"),
        ),
        "shl" if mid == ["n"] && !float => {
            lanes("__m128 X, int64_t k", "X, k", &["x"], "r[i] = x[i] << k;")
        }
        "shr" if mid == ["n"] && !float => lanes(
            "__m128 X, int64_t k",
            "X, k",
            &["x"],
            "r[i] = k >= sizeof x[0] * 8 ? (x[i] < 0 ? -1 : 0) : x[i] >> k;",
        ),
        "sra" if mid == ["n"] && !float => lanes(
            "__m128 X, __m128 Y, int64_t k",
            "X, Y, k",
            &["x", "y"],
            "r[i] = x[i] + (k >= sizeof y[0] * 8 ? (y[i] < 0 ? -1 : 0) : y[i] >> k);",
        ),
        "fma" => lanes(
            "__m128 X, __m128 Y, __m128 Z",
            "X, Y, Z",
            &["x", "y", "z"],
            &fused(bits, "y[i]", "z[i]", "x[i]"),
        ),
        "bsl" if !float => lanes(
            "__m128 X, __m128 Y, __m128 Z",
            "X, Y, Z",
            &["x", "y", "z"],
            "r[i] = (x[i] & y[i]) | (~x[i] & z[i]);",
        ),
        "dup" | "mov" if mid == ["n"] => format!(
            // (A `float` as itself: `vmov_n_f32(0.5f)` had set zeros. Change
            // 1050.)
            "static __inline __m128 {f}({} v) {{ {ty} r[16 / sizeof({ty})] = {{0}}; for (int i = 0; i < {n}; i++) r[i] = ({ty})v; return __vmk(r, {}); }}\n#define {name}(v) {f}(v)",
            if float { ty.as_str() } else { "int64_t" },
            full / 8
        ),
        "dup" if mid == ["laneq"] || mid == ["lane"] => {
            lanes("__m128 X, int64_t l", "X, l", &["x"], "r[i] = x[l];")
        }
        "get" if mid == ["lane"] => {
            let ret = if t.starts_with('s') {
                "int64_t"
            } else if float {
                &ty
            } else {
                "uint64_t"
            };
            format!(
                "static __inline {ret} {f}(__m128 X, int64_t l) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); return x[l]; }}\n#define {name}(v, l) {f}(__nv(v), l)"
            )
        }
        "set" if mid == ["lane"] => format!(
            "static __inline __m128 {f}(int64_t v, __m128 X, int64_t l) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); x[l] = ({ty})v; return __vmk(x, {}); }}\n#define {name}(v, x, l) {f}(v, __nv(x), l)",
            full / 8
        ),
        "addv" | "maxv" | "minv" => {
            let ret = if t.starts_with('s') {
                "int64_t"
            } else if float {
                &ty
            } else {
                "uint64_t"
            };
            let step = match *op {
                "addv" => "a += x[i];",
                "maxv" => "if (x[i] > a) a = x[i];",
                _ => "if (x[i] < a) a = x[i];",
            };
            format!(
                "static __inline {ret} {f}(__m128 X) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); {ty} a = x[0]; for (int i = 1; i < {n}; i++) {{ {step} }} return a; }}\n#define {name}(v) {f}(__nv(v))"
            )
        }
        "addlv" if !float => {
            let (wide, _) = resized(t, bits * 2)?;
            format!(
                "static __inline uint64_t {f}(__m128 X) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); {wide} a = 0; for (int i = 0; i < {n}; i++) a += x[i]; return a; }}\n#define {name}(v) {f}(__nv(v))"
            )
        }
        // (`vcvtq_n_f32_s32(v, 31)`: fixed point, 31 bits after the point.
        // Change 1047.)
        "cvt" if mid.first() == Some(&"n") => {
            let (to, _) = elem(mid.get(1)?)?;
            let to_float = mid.get(1)?.starts_with('f');
            let scale = if to_float { "/" } else { "*" };
            format!(
                "static __inline __m128 {f}(__m128 X, int k) {{ {ty} x[16 / sizeof({ty})]; {to} r[16 / sizeof({to})] = {{0}}; double d = 1; __vcp(x, &X, 16); while (k-- > 0) d *= 2; for (int i = 0; i < {n}; i++) r[i] = ({to})(({float_to})x[i] {scale} d); return __vmk(r, {}); }}\n#define {name}(v, k) {f}(__nv(v), k)",
                full / 8,
                float_to = if to_float { to.as_str() } else { "double" },
            )
        }
        "cvt" => {
            // vcvtq_f32_s32: to the first type, from the last.
            let (to, _) = elem(mid.first()?)?;
            format!(
                "static __inline __m128 {f}(__m128 X) {{ {ty} x[16 / sizeof({ty})]; {to} r[16 / sizeof({to})] = {{0}}; __vcp(x, &X, 16); for (int i = 0; i < {n}; i++) r[i] = ({to})x[i]; return __vmk(r, {}); }}\n#define {name}(v) {f}(__nv(v))",
                full / 8
            )
        }
        "ld1" => match mid {
            [] => format!(
                "static __inline __m128 {f}(const void *p) {{ return __vmk(p, {}); }}\n#define {name}(p) {f}((const void *)(p))",
                full / 8
            ),
            ["dup"] => format!(
                "static __inline __m128 {f}(const void *p) {{ {ty} v, r[16 / sizeof({ty})] = {{0}}; __vcp(&v, p, sizeof v); for (int i = 0; i < {n}; i++) r[i] = v; return __vmk(r, {}); }}\n#define {name}(p) {f}((const void *)(p))",
                full / 8
            ),
            ["lane"] => format!(
                "static __inline __m128 {f}(const void *p, __m128 X, int64_t l) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); __vcp(&x[l], p, sizeof x[0]); return __vmk(x, 16); }}\n#define {name}(p, v, l) {f}((const void *)(p), __nv(v), l)"
            ),
            _ => return None,
        },
        // Interleaved (`ld4 {v16.4s-v19.4s}, [x13]`, which clang's
        // vectorized loops use: FreeBSD AArch64 SQLite's
        // `sqlite3FkOldmask`): `vld4q_u32(p, k)` the k-th of the four,
        // every fourth element from the k-th; `vst4q_u32(p, a, b, c, d)`
        // stores them so. They had no definition: declared `int64_t`, the
        // C didn't compile ("assigning to '__m128' from 'int64_t'"). Item
        // 7, `KIRE_NEON_INTERLEAVED_OFF`.
        "ld2" | "ld3" | "ld4" if mid.is_empty() && !crate::switches::on("KIRE_NEON_INTERLEAVED_OFF") => {
            let k: usize = op[2..].parse().ok()?;
            format!(
                "static __inline __m128 {f}(const void *p, int64_t k) {{ {ty} r[16 / sizeof({ty})] = {{0}}; for (int i = 0; i < {n}; i++) __vcp(&r[i], (const char *)p + (i * {k} + k) * sizeof({ty}), sizeof({ty})); return __vmk(r, {}); }}\n#define {name}(p, k) {f}((const void *)(p), k)",
                full / 8
            )
        }
        "st2" | "st3" | "st4" if mid.is_empty() && !crate::switches::on("KIRE_NEON_INTERLEAVED_OFF") => {
            let k: usize = op[2..].parse().ok()?;
            let names = ["A", "B", "C", "D"];
            let params: Vec<String> = names[..k].iter().map(|v| format!("__m128 {v}")).collect();
            let args: Vec<String> = names[..k].iter().map(|v| format!("__nv({})", v.to_lowercase())).collect();
            let mut body = String::new();
            for (j, v) in names[..k].iter().enumerate() {
                let l = v.to_lowercase();
                body.push_str(&format!(
                    "{{ {ty} {l}[16 / sizeof({ty})]; __vcp({l}, &{v}, 16); for (int i = 0; i < {n}; i++) __vcp((char *)p + (i * {k} + {j}) * sizeof({ty}), &{l}[i], sizeof({ty})); }} "
                ));
            }
            format!(
                "static __inline void {f}(void *p, {}) {{ {body}}}\n#define {name}(p, {}) {f}((void *)(p), {})",
                params.join(", "),
                names[..k].iter().map(|v| v.to_lowercase()).collect::<Vec<_>>().join(", "),
                args.join(", ")
            )
        }
        "st1" => match mid {
            [] => format!(
                "static __inline void {f}(void *p, __m128 X) {{ __vcp(p, &X, {}); }}\n#define {name}(p, v) {f}((void *)(p), __nv(v))",
                full / 8
            ),
            ["lane"] => format!(
                "static __inline void {f}(void *p, __m128 X, int64_t l) {{ {ty} x[16 / sizeof({ty})]; __vcp(x, &X, 16); __vcp(p, &x[l], sizeof x[0]); }}\n#define {name}(p, v, l) {f}((void *)(p), __nv(v), l)"
            ),
            _ => return None,
        },
        // Narrowing: from 128 bits of `ty` to 64 of half as wide.
        "movn" | "qmovn" | "qmovun" | "shrn" | "rshrn" if !float && bits > 8 => {
            let (narrow, _) = if *op == "qmovun" {
                elem(&format!("u{}", bits / 2))?
            } else {
                resized(t, bits / 2)?
            };
            let m = 128 / bits;
            let (params, args, v) = match *op {
                "shrn" => ("__m128 X, int64_t k", "v, k", "x[i] >> k"),
                "rshrn" => ("__m128 X, int64_t k", "v, k", ""),
                _ => ("__m128 X", "v", "x[i]"),
            };
            let v = if *op == "rshrn" {
                format!("(x[i] + (({ty})1 << (k - 1))) >> k")
            } else {
                v.to_string()
            };
            let v = match *op {
                "qmovn" | "qmovun" => {
                    let (lo, hi) = limits(&narrow);
                    format!("({v}) < {lo} ? {lo} : ({v}) > {hi} ? {hi} : ({v})")
                }
                _ => v,
            };
            let call_args = args.replacen('v', "__nv(v)", 1);
            format!(
                "static __inline __m128 {f}({params}) {{ {ty} x[16 / sizeof({ty})]; {narrow} r[16 / sizeof({narrow})] = {{0}}; __vcp(x, &X, 16); for (int i = 0; i < {m}; i++) r[i] = ({narrow})({v}); return __vmk(r, 8); }}\n#define {name}({args}) {f}({call_args})"
            )
        }
        // Widening: from 64 bits of `ty` to 128 of twice as wide.
        // (`_high`: from the upper 64 bits. `addw`/`subw`, change 640: a
        // wide vector and a narrow one, `vaddw_s16` in MSVC ARM64 Lua's
        // `changedline`, which had been an undeclared function.)
        "movl" | "shll" | "mull" | "mlal" | "mlsl" | "addl" | "subl" | "addw" | "subw"
            if !float
                && bits < 64
                && !t.starts_with('p')
                && (matches!(*op, "movl" | "shll" | "mull" | "mlal" | "mlsl")
                    || !crate::switches::on("KIRE_NEON_WIDE_ADDS_OFF"))
                && (mid.is_empty()
                    || mid == ["high"]
                    || mid == ["n"]
                    || mid == ["high", "n"]) =>
        {
            let (wide, _) = resized(t, bits * 2)?;
            let m = 64 / bits;
            let hi = mid.first() == Some(&"high");
            // (Before change 640 `_high` read the lower half.)
            let x = if hi && !crate::switches::on("KIRE_NEON_HIGH_LOW_HALF") {
                format!("x[i + {m}]")
            } else {
                "x[i]".to_string()
            };
            let y = x.replacen('x', "y", 1);
            let (params, args, ins, v): (&str, &str, &[&str], String) = match *op {
                "movl" => ("__m128 X", "a", &["x"], format!("w = {x};")),
                "shll" => (
                    "__m128 X, int64_t k",
                    "a, k",
                    &["x"],
                    format!("w = ({wide}){x} << k;"),
                ),
                "mull" => (
                    "__m128 X, __m128 Y",
                    "a, b",
                    &["x", "y"],
                    format!("w = ({wide}){x} * {y};"),
                ),
                "mlal" => (
                    "__m128 A, __m128 X, __m128 Y",
                    "c, a, b",
                    &["x", "y"],
                    format!("w = acc[i] + ({wide}){x} * {y};"),
                ),
                "addl" => (
                    "__m128 X, __m128 Y",
                    "a, b",
                    &["x", "y"],
                    format!("w = ({wide}){x} + {y};"),
                ),
                "subl" => (
                    "__m128 X, __m128 Y",
                    "a, b",
                    &["x", "y"],
                    format!("w = ({wide}){x} - {y};"),
                ),
                "addw" => (
                    "__m128 A, __m128 X",
                    "a, b",
                    &["x"],
                    format!("w = acc[i] + {x};"),
                ),
                "subw" => (
                    "__m128 A, __m128 X",
                    "a, b",
                    &["x"],
                    format!("w = acc[i] - {x};"),
                ),
                _ => (
                    "__m128 A, __m128 X, __m128 Y",
                    "c, a, b",
                    &["x", "y"],
                    format!("w = acc[i] - ({wide}){x} * {y};"),
                ),
            };
            let mut c = format!("static __inline __m128 {f}({params}) {{ ");
            for v in ins {
                c.push_str(&format!(
                    "{ty} {v}[16 / sizeof({ty})]; __vcp({v}, &{}, 16); ",
                    v.to_uppercase()
                ));
            }
            if params.starts_with("__m128 A") {
                c.push_str(&format!(
                    "{wide} acc[16 / sizeof({wide})]; __vcp(acc, &A, 16); "
                ));
            }
            let call_args = args
                .split(", ")
                .map(|a| {
                    if a == "k" {
                        a.to_string()
                    } else {
                        format!("__nv({a})")
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            c.push_str(&format!(
                "{wide} r[16 / sizeof({wide})] = {{0}}; for (int i = 0; i < {m}; i++) {{ {wide} w; {v} r[i] = w; }} return __vmk(r, 16); }}\n#define {name}({args}) {f}({call_args})"
            ));
            c
        }
        _ => return None,
    })
}

/// A rotation of a 32-bit value, for the SHA steps (the same text each
/// time, so defining it again is allowed).
const ROR: &str = "#define __n_ror(x, n) ((uint32_t)(((uint32_t)(x) >> (n)) | ((uint32_t)(x) << (32 - (n)))))\n";

/// The crypto intrinsics (AES rounds, SHA-1 and SHA-256 steps, the
/// polynomial multiply), as the architecture defines them: bytes from
/// the low end, 32-bit lanes from the low end.
fn crypto(name: &str) -> Option<String> {
    let f = format!("__n_{name}");
    // The arguments' bits, `n` of them, into arrays `a`, `b`, `c`.
    let open = |ty: &str, n: usize| -> (String, String, String) {
        let names = ["A", "B", "C"];
        let params = names[..n].iter().map(|v| format!("__m128 {v}")).collect::<Vec<_>>().join(", ");
        let mut body = String::new();
        for v in &names[..n] {
            let l = v.to_lowercase();
            body.push_str(&format!("{ty} {l}[16 / sizeof({ty})]; __vcp({l}, &{v}, 16); "));
        }
        let args = ["a", "b", "c"][..n].join(", ");
        (params, body, args)
    };
    let def = |params: &str, body: &str, args: &str| -> String {
        let call = args.split(", ").map(|a| format!("__nv({a})")).collect::<Vec<_>>().join(", ");
        format!("static __inline __m128 {f}({params}) {{ {body} }}\n#define {name}({args}) {f}({call})")
    };
    let table = |t: &[u8; 256]| t.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",");
    Some(match name {
        "vaeseq_u8" | "vaesdq_u8" => {
            let (params, mut body, args) = open("uint8_t", 2);
            let (tab, sbox, o, i) = if name == "vaeseq_u8" {
                ("__n_aes_sbox", &super::neon_crypto::SBOX, "r + 4 * c", "r + 4 * ((c + r) % 4)")
            } else {
                ("__n_aes_isbox", &super::neon_crypto::INV_SBOX, "r + 4 * ((c + r) % 4)", "r + 4 * c")
            };
            body.push_str(&format!(
                "uint8_t o[16]; for (int i = 0; i < 16; i++) a[i] ^= b[i]; for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) o[{o}] = {tab}[a[{i}]]; return __vmk(o, 16);"
            ));
            format!("static const uint8_t {tab}[256] = {{{}}};\n{}", table(sbox), def(&params, &body, &args))
        }
        "vaesmcq_u8" | "vaesimcq_u8" => {
            let (params, mut body, args) = open("uint8_t", 1);
            let m = if name == "vaesmcq_u8" { "2, 3, 1, 1" } else { "14, 11, 13, 9" };
            body.push_str(&format!(
                "static const uint8_t m[4] = {{{m}}}; uint8_t o[16]; for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) {{ uint8_t v = 0; for (int k = 0; k < 4; k++) {{ uint8_t x = a[k + 4 * c], y = m[(4 + k - r) % 4], p = 0; while (y) {{ if (y & 1) p ^= x; x = (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); y >>= 1; }} v ^= p; }} o[r + 4 * c] = v; }} return __vmk(o, 16);"
            ));
            def(&params, &body, &args)
        }
        "vsha256hq_u32" | "vsha256h2q_u32" => {
            let (params, mut body, args) = open("uint32_t", 3);
            // SHA256hash(X, Y, W): hq takes (X, Y) = (a, b) and gives X;
            // h2q takes (X, Y) = (b, a) and gives Y.
            let (x, y, out) = if name == "vsha256hq_u32" { ("a", "b", "x") } else { ("b", "a", "y") };
            body.push_str(&format!(
                "uint32_t *x = {x}, *y = {y}; for (int e = 0; e < 4; e++) {{ uint32_t chs = ((y[1] ^ y[2]) & y[0]) ^ y[2], maj = (x[0] & x[1]) | ((x[0] | x[1]) & x[2]); uint32_t t1 = y[3] + (__n_ror(y[0], 6) ^ __n_ror(y[0], 11) ^ __n_ror(y[0], 25)) + chs + c[e]; x[3] = t1 + x[3]; y[3] = t1 + (__n_ror(x[0], 2) ^ __n_ror(x[0], 13) ^ __n_ror(x[0], 22)) + maj; uint32_t xt = x[3], yt = y[3]; x[3] = x[2]; x[2] = x[1]; x[1] = x[0]; x[0] = yt; y[3] = y[2]; y[2] = y[1]; y[1] = y[0]; y[0] = xt; }} return __vmk({out}, 16);"
            ));
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vsha256su0q_u32" => {
            let (params, mut body, args) = open("uint32_t", 2);
            body.push_str("uint32_t t[4] = {a[1], a[2], a[3], b[0]}, r[4]; for (int e = 0; e < 4; e++) r[e] = (__n_ror(t[e], 7) ^ __n_ror(t[e], 18) ^ (t[e] >> 3)) + a[e]; return __vmk(r, 16);");
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vsha256su1q_u32" => {
            let (params, mut body, args) = open("uint32_t", 3);
            body.push_str("uint32_t t[4] = {b[1], b[2], b[3], c[0]}, r[4]; for (int e = 0; e < 4; e++) { uint32_t s = e < 2 ? c[e + 2] : r[e - 2]; r[e] = (__n_ror(s, 17) ^ __n_ror(s, 19) ^ (s >> 10)) + a[e] + t[e]; } return __vmk(r, 16);");
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vsha1cq_u32" | "vsha1pq_u32" | "vsha1mq_u32" => {
            let (params, mut body, args) = open("uint32_t", 3);
            let fx = match name {
                "vsha1cq_u32" => "((x[2] ^ x[3]) & x[1]) ^ x[3]",
                "vsha1pq_u32" => "x[1] ^ x[2] ^ x[3]",
                _ => "(x[1] & x[2]) | ((x[1] | x[2]) & x[3])",
            };
            // The second argument a number: its low 32 bits.
            body.push_str(&format!(
                "uint32_t *x = a, y = b[0]; for (int e = 0; e < 4; e++) {{ uint32_t t = {fx}; y = y + __n_ror(x[0], 27) + t + c[e]; x[1] = __n_ror(x[1], 2); uint32_t top = x[3]; x[3] = x[2]; x[2] = x[1]; x[1] = x[0]; x[0] = y; y = top; }} return __vmk(x, 16);"
            ));
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vsha1h_u32" => {
            let (params, mut body, args) = open("uint32_t", 1);
            body.push_str("uint32_t r = __n_ror(a[0], 2); return __vmk(&r, 4);");
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vsha1su0q_u32" => {
            let (params, mut body, args) = open("uint32_t", 3);
            body.push_str("uint32_t r[4] = {a[2], a[3], b[0], b[1]}; for (int e = 0; e < 4; e++) r[e] ^= a[e] ^ c[e]; return __vmk(r, 16);");
            def(&params, &body, &args)
        }
        "vsha1su1q_u32" => {
            let (params, mut body, args) = open("uint32_t", 2);
            body.push_str("uint32_t t[4] = {a[0] ^ b[1], a[1] ^ b[2], a[2] ^ b[3], a[3]}, r[4]; for (int e = 0; e < 4; e++) r[e] = __n_ror(t[e], 31); r[3] ^= __n_ror(t[0], 30); return __vmk(r, 16);");
            format!("{ROR}{}", def(&params, &body, &args))
        }
        "vmull_p64" | "vmull_high_p64" => {
            let (params, mut body, args) = open("uint64_t", 2);
            let h = usize::from(name == "vmull_high_p64");
            body.push_str(&format!(
                "uint64_t x = a[{h}], y = b[{h}], r[2] = {{0, 0}}; for (int i = 0; i < 64; i++) if (y >> i & 1) {{ r[0] ^= x << i; if (i) r[1] ^= x >> (64 - i); }} return __vmk(r, 16);"
            ));
            def(&params, &body, &args)
        }
        "vmull_p8" | "vmull_high_p8" => {
            let (params, mut body, args) = open("uint8_t", 2);
            let h = if name == "vmull_high_p8" { 8 } else { 0 };
            body.push_str(&format!(
                "uint16_t r[8]; for (int l = 0; l < 8; l++) {{ uint16_t p = 0; for (int i = 0; i < 8; i++) if (b[{h} + l] >> i & 1) p ^= (uint16_t)(a[{h} + l] << i); r[l] = p; }} return __vmk(r, 16);"
            ));
            def(&params, &body, &args)
        }
        _ => return None,
    })
}

/// x86's AES-NI and carry-less multiply as plain C (change 494, you
/// 2026-11-26: as for SSE and NEON): the state's bytes from the low end,
/// column by column, as Intel defines them; `__x_aes_*` tables of their
/// own.
fn x86_crypto(name: &str, f: &str) -> Option<String> {
    let table = |t: &[u8; 256]| t.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",");
    // (Each helper its own tables, inside it: a unit may hold several,
    // and MSVC's dialect keeps one of each global line.)
    let sbox = format!("static const uint8_t S[256] = {{{}}};", table(&super::neon_crypto::SBOX));
    let isbox = format!("static const uint8_t S[256] = {{{}}};", table(&super::neon_crypto::INV_SBOX));
    // MixColumns by the matrix's first row (2 3 1 1, or 14 11 13 9 inverse).
    let mix = |m: &str| {
        format!(
            "{{ static const uint8_t m[4] = {{{m}}}; uint8_t t[16]; for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) {{ uint8_t v = 0; for (int k = 0; k < 4; k++) {{ uint8_t x = o[k + 4 * c], y = m[(4 + k - r) % 4], p = 0; while (y) {{ if (y & 1) p ^= x; x = (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); y >>= 1; }} v ^= p; }} t[r + 4 * c] = v; }} for (int i = 0; i < 16; i++) o[i] = t[i]; }}"
        )
    };
    let open2 = "uint8_t a[16], b[16], o[16]; __vcp(a, &A, 16); __vcp(b, &B, 16);";
    let def2 = |body: String| {
        format!("static __inline __m128 {f}(__m128 A, __m128 B) {{ {open2} {body} for (int i = 0; i < 16; i++) o[i] ^= b[i]; return __vmk(o, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))")
    };
    // ShiftRows then SubBytes; the inverse ones.
    let enc = format!("{sbox} for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) o[r + 4 * c] = S[a[r + 4 * ((c + r) % 4)]];");
    let dec = format!("{isbox} for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) o[r + 4 * ((c + r) % 4)] = S[a[r + 4 * c]];");
    Some(match name {
        "_mm_aesenc_si128" => def2(format!("{enc} {}", mix("2, 3, 1, 1"))),
        "_mm_aesenclast_si128" => def2(enc),
        "_mm_aesdec_si128" => def2(format!("{dec} {}", mix("14, 11, 13, 9"))),
        "_mm_aesdeclast_si128" => def2(dec),
        "_mm_aesimc_si128" => format!(
            "static __inline __m128 {f}(__m128 A) {{ uint8_t o[16]; __vcp(o, &A, 16); {} return __vmk(o, 16); }}\n#define {name}(a) {f}(__nv(a))",
            mix("14, 11, 13, 9")
        ),
        // SubWord of lanes 1 and 3, and RotWord of it xor the round
        // constant.
        "_mm_aeskeygenassist_si128" => format!(
            "static __inline __m128 {f}(__m128 A, int k) {{ {sbox} uint32_t a[4], r[4], x[2]; __vcp(a, &A, 16); for (int j = 0; j < 2; j++) {{ uint32_t w = a[2 * j + 1]; x[j] = (uint32_t)S[w & 255] | (uint32_t)S[w >> 8 & 255] << 8 | (uint32_t)S[w >> 16 & 255] << 16 | (uint32_t)S[w >> 24] << 24; r[2 * j] = x[j]; r[2 * j + 1] = ((x[j] >> 8) | (x[j] << 24)) ^ (uint32_t)(k & 255); }} return __vmk(r, 16); }}\n#define {name}(a, k) {f}(__nv(a), k)"
        ),
        "_mm_clmulepi64_si128" => format!(
            "static __inline __m128 {f}(__m128 A, __m128 B, int k) {{ uint64_t a[2], b[2], r[2] = {{0, 0}}; __vcp(a, &A, 16); __vcp(b, &B, 16); uint64_t x = a[k & 1], y = b[(k >> 4) & 1]; for (int i = 0; i < 64; i++) if (y >> i & 1) {{ r[0] ^= x << i; if (i) r[1] ^= x >> (64 - i); }} return __vmk(r, 16); }}\n#define {name}(a, b, k) {f}(__nv(a), __nv(b), k)"
        ),
        // SHA (change 500), as Intel defines it: `a[3]` the high word.
        "_mm_sha1rnds4_epu32"
        | "_mm_sha1nexte_epu32"
        | "_mm_sha1msg1_epu32"
        | "_mm_sha1msg2_epu32"
        | "_mm_sha256rnds2_epu32"
        | "_mm_sha256msg1_epu32"
        | "_mm_sha256msg2_epu32" => {
            // (A rotate of each helper's own: a unit may hold several.)
            let rol = format!("static __inline uint32_t {f}_rol(uint32_t x, int k) {{ return x << k | x >> (32 - k); }}\n");
            let (extra, body) = match name {
                "_mm_sha1rnds4_epu32" => (", int k", "static const uint32_t K[4] = {0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xca62c1d6u}; uint32_t x = a[3], y = a[2], z = a[1], v = a[0], e = 0; for (int i = 0; i < 4; i++) { uint32_t f = (k & 3) == 0 ? (y & z) ^ (~y & v) : (k & 3) == 2 ? (y & z) ^ (y & v) ^ (z & v) : y ^ z ^ v; uint32_t t = f + __x_rol(x, 5) + b[3 - i] + e + K[k & 3]; e = v; v = z; z = __x_rol(y, 30); y = x; x = t; } r[0] = v; r[1] = z; r[2] = y; r[3] = x;"),
                "_mm_sha1nexte_epu32" => ("", "r[0] = b[0]; r[1] = b[1]; r[2] = b[2]; r[3] = b[3] + __x_rol(a[3], 30);"),
                "_mm_sha1msg1_epu32" => ("", "r[3] = a[1] ^ a[3]; r[2] = a[0] ^ a[2]; r[1] = b[3] ^ a[1]; r[0] = b[2] ^ a[0];"),
                "_mm_sha1msg2_epu32" => ("", "r[3] = __x_rol(a[3] ^ b[2], 1); r[2] = __x_rol(a[2] ^ b[1], 1); r[1] = __x_rol(a[1] ^ b[0], 1); r[0] = __x_rol(a[0] ^ r[3], 1);"),
                "_mm_sha256rnds2_epu32" => (", __m128 C", "uint32_t c[4]; __vcp(c, &C, 16); uint32_t x0 = b[3], x1 = b[2], x2 = a[3], x3 = a[2], e0 = b[1], e1 = b[0], e2 = a[1], e3 = a[0]; for (int i = 0; i < 2; i++) { uint32_t t = ((e0 & e1) ^ (~e0 & e2)) + (__x_rol(e0, 26) ^ __x_rol(e0, 21) ^ __x_rol(e0, 7)) + c[i] + e3; uint32_t na = t + ((x0 & x1) ^ (x0 & x2) ^ (x1 & x2)) + (__x_rol(x0, 30) ^ __x_rol(x0, 19) ^ __x_rol(x0, 10)); uint32_t ne = t + x3; x3 = x2; x2 = x1; x1 = x0; x0 = na; e3 = e2; e2 = e1; e1 = e0; e0 = ne; } r[0] = e1; r[1] = e0; r[2] = x1; r[3] = x0;"),
                "_mm_sha256msg1_epu32" => ("", "uint32_t v[5] = {a[0], a[1], a[2], a[3], b[0]}; for (int i = 0; i < 4; i++) { uint32_t x = v[i + 1]; r[i] = v[i] + (__x_rol(x, 25) ^ __x_rol(x, 14) ^ (x >> 3)); }"),
                _ => ("", "for (int i = 0; i < 4; i++) { uint32_t x = i < 2 ? b[2 + i] : r[i - 2]; r[i] = a[i] + (__x_rol(x, 15) ^ __x_rol(x, 13) ^ (x >> 10)); }"),
            };
            let args = match extra {
                ", int k" => "(a, b, k) ",
                ", __m128 C" => "(a, b, c) ",
                _ => "(a, b) ",
            };
            let call = match extra {
                ", int k" => format!("{f}(__nv(a), __nv(b), k)"),
                ", __m128 C" => format!("{f}(__nv(a), __nv(b), __nv(c))"),
                _ => format!("{f}(__nv(a), __nv(b))"),
            };
            format!(
                "{rol}static __inline __m128 {f}(__m128 A, __m128 B{extra}) {{ uint32_t a[4], b[4], r[4]; __vcp(a, &A, 16); __vcp(b, &B, 16); {} return __vmk(r, 16); }}\n#define {name}{}{call}",
                body.replace("__x_rol", &format!("{f}_rol")),
                args.trim_end()
            )
        }
        _ => return None,
    })
}

/// The saturating intrinsics: adds and subtracts, shifts left by a
/// constant, narrowing shifts right (rounding or not), and the doubling
/// multiplies that keep the high half.
fn saturating(name: &str) -> Option<String> {
    let s = name.strip_prefix("vq")?;
    let ops = [
        "qrshrun", "qshrun", "qrshrn", "qshrn", "qrdmulh", "qdmulh", "qshlu", "qshl", "qadd", "qsub",
    ];
    let op = *ops.iter().find(|o| s.starts_with(&o[1..]))?;
    let rest = &s[op.len() - 1..];
    let (high, rest) = match rest.strip_prefix("_high") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let q = rest.starts_with('q');
    let rest = rest.strip_prefix('q').unwrap_or(rest).strip_prefix('_')?;
    let toks: Vec<&str> = rest.split('_').collect();
    let t = *toks.last()?;
    let mid = &toks[..toks.len() - 1];
    if t.starts_with('f') || t.starts_with('p') {
        return None;
    }
    let (ty, bits) = elem(t)?;
    let signed = t.starts_with('s');
    let lim = |bits: u32, signed: bool| -> (String, String) {
        if signed {
            (format!("INT{bits}_MIN"), format!("INT{bits}_MAX"))
        } else {
            ("0".into(), format!("UINT{bits}_MAX"))
        }
    };
    let f = format!("__n_{name}");
    let full = if q { 128 } else { 64 };
    let n = full / bits;
    let (lo, hi) = lim(bits, signed);
    let lanes = |params: &str, args: &str, ins: &[&str], out: &str, body: &str, bytes: u32| -> String {
        let mut c = format!("static __inline __m128 {f}({params}) {{ ");
        for v in ins {
            c.push_str(&format!("{ty} {v}[16 / sizeof({ty})]; __vcp({v}, &{}, 16); ", v.to_uppercase()));
        }
        c.push_str(&format!(
            "{out} r[16 / sizeof({out})] = {{0}}; {body} return __vmk(r, {bytes}); }}\n#define {name}({args}) {f}({})",
            args.split(", ")
                .map(|a| if a == "k" { a.to_string() } else { format!("__nv({a})") })
                .collect::<Vec<_>>()
                .join(", ")
        ));
        c
    };
    Some(match op {
        "qadd" | "qsub" if mid.is_empty() && !high => {
            let o = if op == "qadd" { '+' } else { '-' };
            let v = if bits < 64 {
                format!("int64_t w = (int64_t)x[i] {o} (int64_t)y[i]; r[i] = ({ty})(w < {lo} ? {lo} : w > {hi} ? {hi} : w);")
            } else if signed {
                format!("int64_t w = (int64_t)((uint64_t)x[i] {o} (uint64_t)y[i]); if ({}) w = x[i] < 0 ? INT64_MIN : INT64_MAX; r[i] = w;",
                    if o == '+' { "((x[i] ^ w) & (y[i] ^ w)) < 0" } else { "((x[i] ^ y[i]) & (x[i] ^ w)) < 0" })
            } else if o == '+' {
                "uint64_t w = x[i] + y[i]; r[i] = w < x[i] ? UINT64_MAX : w;".into()
            } else {
                "r[i] = x[i] > y[i] ? x[i] - y[i] : 0;".into()
            };
            lanes("__m128 X, __m128 Y", "x, y", &["x", "y"], &ty, &format!("for (int i = 0; i < {n}; i++) {{ {v} }}"), full / 8)
        }
        // By a constant: what doesn't fit is the limit.
        "qshl" if mid == ["n"] && !high => lanes(
            "__m128 X, int64_t k",
            "x, k",
            &["x"],
            &ty,
            &format!("for (int i = 0; i < {n}; i++) r[i] = x[i] > ({hi} >> k) ? {hi} : x[i] < ({lo} >> k) ? {lo} : ({ty})(x[i] * (({ty})1 << k));"),
            full / 8,
        ),
        // Signed in, unsigned out.
        "qshlu" if mid == ["n"] && signed && !high => {
            let out = format!("uint{bits}_t");
            lanes(
                "__m128 X, int64_t k",
                "x, k",
                &["x"],
                &out,
                &format!("for (int i = 0; i < {n}; i++) r[i] = x[i] < 0 ? 0 : ({out})x[i] > (UINT{bits}_MAX >> k) ? UINT{bits}_MAX : ({out})(({out})x[i] << k);"),
                full / 8,
            )
        }
        // Narrowing: 128 bits of `ty` to 64 of half as wide (with `_high`,
        // into the top half, the bottom half the first argument).
        "qshrn" | "qrshrn" | "qshrun" | "qrshrun" if mid == ["n"] && bits > 8 && !q => {
            let to_unsigned = op.ends_with("un");
            if to_unsigned && !signed {
                return None;
            }
            let half = bits / 2;
            let out = if to_unsigned || !signed { format!("uint{half}_t") } else { format!("int{half}_t") };
            let (nlo, nhi) = lim(half, signed && !to_unsigned);
            let wide = if signed { "int64_t" } else { "uint64_t" };
            let round = if op.starts_with("qr") { format!(" + (({wide})1 << (k - 1))") } else { String::new() };
            let m = 128 / bits;
            let (params, args, at) = if high {
                ("__m128 L, __m128 X, int64_t k", "l, x, k", m)
            } else {
                ("__m128 X, int64_t k", "x, k", 0)
            };
            let keep = if high { "__vcp(r, &L, 8); ".to_string() } else { String::new() };
            lanes(
                params,
                args,
                &["x"],
                &out,
                &format!("{keep}for (int i = 0; i < {m}; i++) {{ {wide} w = (({wide})x[i]{round}) >> k; r[{at} + i] = ({out})(w < {nlo} ? {nlo} : w > {nhi} ? {nhi} : w); }}"),
                if high { 16 } else { 8 },
            )
        }
        // The high half of twice the product (rounded for `qrdmulh`).
        "qdmulh" | "qrdmulh" if mid.is_empty() && signed && (bits == 16 || bits == 32) && !high => {
            let round = if op == "qrdmulh" { format!(" + ((int64_t)1 << {})", bits - 2) } else { String::new() };
            lanes(
                "__m128 X, __m128 Y",
                "x, y",
                &["x", "y"],
                &ty,
                &format!("for (int i = 0; i < {n}; i++) {{ int64_t w = ((int64_t)x[i] * y[i]{round}) >> {}; r[i] = ({ty})(w > {hi} ? {hi} : w); }}", bits - 1),
                full / 8,
            )
        }
        _ => return None,
    })
}

/// The range of an integer type, as C constants.
fn limits(ty: &str) -> (String, String) {
    let bits: u32 = ty
        .trim_start_matches("uint")
        .trim_start_matches("int")
        .trim_end_matches("_t")
        .parse()
        .unwrap_or(32);
    if ty.starts_with('u') {
        ("0".into(), format!("{}", (1u128 << bits) - 1))
    } else {
        (
            format!("({})", -(1i128 << (bits - 1))),
            format!("{}", (1i128 << (bits - 1)) - 1),
        )
    }
}

/// x86's SSE intrinsics, the same way (for MSVC, whose own take its
/// `__m128i` and `__m128d`, not the code's `__m128`): `_mm_add_epi32`
/// as `__s_mm_add_epi32`, lane by lane.
pub fn sse(name: &str) -> Option<String> {
    let f = format!("__s{name}");
    if let Some(s) = name.strip_prefix("_mm256_") {
        return match s {
            "setzero_si256" => Some(format!(
                "static __inline __m256 {f}(void) {{ unsigned char z[32] = {{0}}; return __vmk256(z, 32); }}\n#define {name}() {f}()"
            )),
            "testz_si256" => Some(format!(
                "static __inline int {f}(__m256 X, __m256 Y) {{ uint64_t x[4], y[4]; __vcp(x, &X, 32); __vcp(y, &Y, 32); for (int i = 0; i < 4; i++) if (x[i] & y[i]) return 0; return 1; }}\n#define {name}(a, b) {f}(__nv256(a), __nv256(b))"
            )),
            "cmpeq_epi8" => Some(format!(
                "static __inline __m256 {f}(__m256 X, __m256 Y) {{ int8_t x[32], y[32], r[32]; __vcp(x, &X, 32); __vcp(y, &Y, 32); for (int i = 0; i < 32; i++) r[i] = x[i] == y[i] ? -1 : 0; return __vmk256(r, 32); }}\n#define {name}(a, b) {f}(__nv256(a), __nv256(b))"
            )),
            "movemask_epi8" => Some(format!(
                "static __inline int {f}(__m256 X) {{ uint8_t x[32]; uint32_t m = 0; __vcp(x, &X, 32); for (int i = 0; i < 32; i++) m |= ((uint32_t)(x[i] >> 7)) << i; return (int)m; }}\n#define {name}(a) {f}(__nv256(a))"
            )),
            "movemask_ps" => Some(format!(
                "static __inline int {f}(__m256 X) {{ uint32_t x[8]; int m = 0; __vcp(x, &X, 32); for (int i = 0; i < 8; i++) m |= (int)(x[i] >> 31) << i; return m; }}\n#define {name}(a) {f}(__nv256(a))"
            )),
            "movemask_pd" => Some(format!(
                "static __inline int {f}(__m256 X) {{ uint64_t x[4]; int m = 0; __vcp(x, &X, 32); for (int i = 0; i < 4; i++) m |= (int)(x[i] >> 63) << i; return m; }}\n#define {name}(a) {f}(__nv256(a))"
            )),
            _ => None,
        };
    }
    let s = name.strip_prefix("_mm_")?;
    if let Some(c) = x86_crypto(name, &f) {
        return Some(c);
    }
    // Conversions: (from, lanes, to, rounding).
    let cvt = match s {
        "cvtepi32_ps" => Some(("int32_t", 4, "float", "")),
        "cvtepi32_pd" => Some(("int32_t", 2, "double", "")),
        "cvtps_pd" => Some(("float", 2, "double", "")),
        "cvtpd_ps" => Some(("double", 2, "float", "")),
        "cvttps_epi32" => Some(("float", 4, "int32_t", "")),
        "cvttpd_epi32" => Some(("double", 2, "int32_t", "")),
        "cvtps_epi32" => Some(("float", 4, "int32_t", "0.5")),
        "cvtpd_epi32" => Some(("double", 2, "int32_t", "0.5")),
        _ => None,
    };
    if let Some((from, n, to, round)) = cvt {
        // To int32: as the processor does, rounding to nearest even (by
        // MXCSR's default mode), and 0x80000000 where the value is out of
        // range or NaN (change 491, `KIRE_SSE_CVT_LOOSE`: C's conversion
        // there, half away from zero for the rounding ones).
        let exact = to == "int32_t" && !crate::switches::on("KIRE_SSE_CVT_LOOSE");
        let v = if exact {
            if round.is_empty() {
                "(x[i] > -2147483649.0 && x[i] < 2147483648.0 ? (int32_t)x[i] : (int32_t)0x80000000)".to_string()
            } else {
                "(__rnd_mode(x[i], 0) >= -2147483648.0 && __rnd_mode(x[i], 0) < 2147483648.0 ? (int32_t)__rnd_mode(x[i], 0) : (int32_t)0x80000000)".to_string()
            }
        } else if round.is_empty() {
            "x[i]".to_string()
        } else {
            format!("(x[i] < 0 ? x[i] - {round} : x[i] + {round})")
        };
        return Some(format!(
            "static __inline __m128 {f}(__m128 X) {{ {from} x[16 / sizeof({from})]; {to} r[16 / sizeof({to})] = {{0}}; __vcp(x, &X, 16); for (int i = 0; i < {n}; i++) r[i] = ({to}){v}; return __vmk(r, 16); }}\n#define {name}(a) {f}(__nv(a))"
        ));
    }
    // Whole-register shapes, by name.
    let bytes = |params: &str, args: &str, body: &str, ty: &str| -> String {
        let call = args
            .split(", ")
            .map(|a| {
                if a == "k" {
                    a.to_string()
                } else {
                    format!("__nv({a})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let ins: Vec<&str> = params
            .split(", ")
            .filter_map(|p| p.strip_prefix("__m128 "))
            .collect();
        let mut c = format!("static __inline __m128 {f}({params}) {{ ");
        for v in &ins {
            c.push_str(&format!(
                "{ty} {}[16 / sizeof({ty})]; __vcp({}, &{v}, 16); ",
                v.to_lowercase(),
                v.to_lowercase()
            ));
        }
        c.push_str(&format!(
            "{ty} r[16 / sizeof({ty})] = {{0}}; for (int i = 0; i < (int)(16 / sizeof({ty})); i++) {{ {body} }} return __vmk(r, 16); }}\n#define {name}({args}) {f}({call})"
        ));
        c
    };
    let whole = match s {
        "bslli_si128" => Some(bytes(
            "__m128 X, int64_t k",
            "a, k",
            "r[i] = i - k >= 0 && k < 16 ? x[i - k] : 0;",
            "uint8_t",
        )),
        "bsrli_si128" => Some(bytes(
            "__m128 X, int64_t k",
            "a, k",
            "r[i] = i + k < 16 ? x[i + k] : 0;",
            "uint8_t",
        )),
        "shuffle_epi8" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = y[i] & 0x80 ? 0 : x[y[i] & 15];",
            "uint8_t",
        )),
        "alignr_epi8" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = i + k < 16 ? y[i + k] : i + k < 32 ? x[i + k - 16] : 0;",
            "uint8_t",
        )),
        "blend_epi16" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = (k >> i) & 1 ? y[i] : x[i];",
            "uint16_t",
        )),
        // (The immediate's low four bits: the lanes made zero; from a number
        // in memory, `k`'s top two are 0. Change 1008.)
        "insert_ps" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = (k >> i) & 1 ? 0 : i == ((k >> 4) & 3) ? y[(k >> 6) & 3] : x[i];",
            "uint32_t",
        )),
        "blend_ps" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = (k >> i) & 1 ? y[i] : x[i];",
            "uint32_t",
        )),
        "blend_epi32" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = (k >> i) & 1 ? y[i] : x[i];",
            "uint32_t",
        )),
        "blend_pd" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = (k >> i) & 1 ? y[i] : x[i];",
            "uint64_t",
        )),
        "blendv_ps" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = z[i] < 0 ? y[i] : x[i];",
            "int32_t",
        )),
        "blendv_pd" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = z[i] < 0 ? y[i] : x[i];",
            "int64_t",
        )),
        "blendv_epi8" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = z[i] < 0 ? y[i] : x[i];",
            "int8_t",
        )),
        "hadd_ps" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "int h = (int)(8 / sizeof(float)); r[i] = i < h ? x[2 * i] + x[2 * i + 1] : y[2 * (i - h)] + y[2 * (i - h) + 1];",
            "float",
        )),
        "hadd_pd" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "int h = (int)(8 / sizeof(double)); r[i] = i < h ? x[2 * i] + x[2 * i + 1] : y[2 * (i - h)] + y[2 * (i - h) + 1];",
            "double",
        )),
        "hadd_epi16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "int h = (int)(8 / sizeof(int16_t)); r[i] = i < h ? x[2 * i] + x[2 * i + 1] : y[2 * (i - h)] + y[2 * (i - h) + 1];",
            "int16_t",
        )),
        "hadd_epi32" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "int h = (int)(8 / sizeof(int32_t)); r[i] = (int32_t)(i < h ? (uint32_t)x[2 * i] + (uint32_t)x[2 * i + 1] : (uint32_t)y[2 * (i - h)] + (uint32_t)y[2 * (i - h) + 1]);",
            "int32_t",
        )),
        "addsub_ps" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = i % 2 ? x[i] + y[i] : x[i] - y[i];",
            "float",
        )),
        "addsub_pd" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = i % 2 ? x[i] + y[i] : x[i] - y[i];",
            "double",
        )),
        "sign_epi8" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = y[i] < 0 ? (int8_t)(0 - (uint8_t)x[i]) : y[i] == 0 ? 0 : x[i];",
            "int8_t",
        )),
        "sign_epi16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = y[i] < 0 ? (int16_t)(0 - (uint16_t)x[i]) : y[i] == 0 ? 0 : x[i];",
            "int16_t",
        )),
        "sign_epi32" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = y[i] < 0 ? (int32_t)(0 - (uint32_t)x[i]) : y[i] == 0 ? 0 : x[i];",
            "int32_t",
        )),
        "mulhrs_epi16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (int16_t)((((int32_t)x[i] * y[i] >> 14) + 1) >> 1);",
            "int16_t",
        )),
        "fnmadd_ps" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = -(x[i] * y[i]) + z[i];",
            "float",
        )),
        "fnmadd_pd" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = -(x[i] * y[i]) + z[i];",
            "double",
        )),
        "fnmsub_ps" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = -(x[i] * y[i]) - z[i];",
            "float",
        )),
        "fnmsub_pd" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = -(x[i] * y[i]) - z[i];",
            "double",
        )),
        "shuffle_ps" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = i < 2 ? x[(k >> (2 * i)) & 3] : y[(k >> (2 * i)) & 3];",
            "float",
        )),
        "shuffle_pd" => Some(bytes(
            "__m128 X, __m128 Y, int64_t k",
            "a, b, k",
            "r[i] = i < 1 ? x[k & 1] : y[(k >> 1) & 1];",
            "double",
        )),
        "move_ss" => Some(bytes("__m128 X, __m128 Y", "a, b", "r[i] = i < 1 ? y[i] : x[i];", "float")),
        "move_sd" => Some(bytes("__m128 X, __m128 Y", "a, b", "r[i] = i < 1 ? y[i] : x[i];", "double")),
        "movehl_ps" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = i < 2 ? y[i + 2] : x[i];",
            "float",
        )),
        "movelh_ps" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = i < 2 ? x[i] : y[i - 2];",
            "float",
        )),
        "mullo_epi16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (int16_t)(x[i] * y[i]);",
            "int16_t",
        )),
        "mullo_epi32" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (int32_t)((int64_t)x[i] * y[i]);",
            "int32_t",
        )),
        "mulhi_epi16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (int16_t)(((int32_t)x[i] * y[i]) >> 16);",
            "int16_t",
        )),
        "mulhi_epu16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (uint16_t)(((uint32_t)x[i] * y[i]) >> 16);",
            "uint16_t",
        )),
        "avg_epu8" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (uint8_t)((x[i] + y[i] + 1) >> 1);",
            "uint8_t",
        )),
        "avg_epu16" => Some(bytes(
            "__m128 X, __m128 Y",
            "a, b",
            "r[i] = (uint16_t)((x[i] + y[i] + 1) >> 1);",
            "uint16_t",
        )),
        "broadcastb_epi8" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "int8_t")),
        "broadcastw_epi16" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "int16_t")),
        "broadcastd_epi32" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "int32_t")),
        "broadcastq_epi64" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "int64_t")),
        "broadcast_ss" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "float")),
        "broadcast_sd" => Some(bytes("__m128 X", "a", "r[i] = x[0];", "double")),
        "fmadd_ps" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = x[i] * y[i] + z[i];",
            "float",
        )),
        "fmadd_pd" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = x[i] * y[i] + z[i];",
            "double",
        )),
        "fmsub_ps" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = x[i] * y[i] - z[i];",
            "float",
        )),
        "fmsub_pd" => Some(bytes(
            "__m128 X, __m128 Y, __m128 Z",
            "a, b, c",
            "r[i] = x[i] * y[i] - z[i];",
            "double",
        )),
        _ => None,
    };
    if whole.is_some() {
        return whole;
    }
    // Two lanes of 32 bits (0 and 2) multiplied into 64.
    if let Some(sign) = match s {
        "mul_epu32" => Some("uint"),
        "mul_epi32" => Some("int"),
        _ => None,
    } {
        return Some(format!(
            "static __inline __m128 {f}(__m128 X, __m128 Y) {{ {sign}32_t x[4], y[4]; {sign}64_t r[2]; __vcp(x, &X, 16); __vcp(y, &Y, 16); r[0] = ({sign}64_t)x[0] * y[0]; r[1] = ({sign}64_t)x[2] * y[2]; return __vmk(r, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
        ));
    }
    // A mask of the lanes' top bits in a general register (`pmovmskb`,
    // `movmskps`).
    if let Some((ty, n, top)) = match s {
        "movemask_epi8" => Some(("uint8_t", 16, 7)),
        "movemask_ps" => Some(("uint32_t", 4, 31)),
        "movemask_pd" => Some(("uint64_t", 2, 63)),
        _ => None,
    } {
        return Some(format!(
            "static __inline int {f}(__m128 X) {{ {ty} x[{n}]; int m = 0; __vcp(x, &X, 16); for (int i = 0; i < {n}; i++) m |= (int)(x[i] >> {top}) << i; return m; }}\n#define {name}(a) {f}(__nv(a))"
        ));
    }
    // Square roots: the instruction's own where the compiler has it, so no
    // `sqrt` is called for a negative lane to set `errno` (the binary's
    // `sqrtps` calls nothing).
    if let Some((ty, n, b, vt)) = match s {
        "sqrt_ps" => Some(("float", 4, "__builtin_ia32_sqrtps", "__sq4f")),
        "sqrt_pd" => Some(("double", 2, "__builtin_ia32_sqrtpd", "__sq2d")),
        // (Approximate: only the instruction gives its own numbers.)
        "rcp_ps" => Some(("float", 4, "__builtin_ia32_rcpps", "__rc4f")),
        "rsqrt_ps" => Some(("float", 4, "__builtin_ia32_rsqrtps", "__rs4f")),
        _ => None,
    } {
        let lane = match s {
            "rcp_ps" => "1.0f / x[i]",
            "rsqrt_ps" => "1.0f / __builtin_sqrtf(x[i])",
            _ => "__builtin_sqrt(x[i])",
        };
        return Some(format!(
            "#if defined(__GNUC__) && defined(__SSE2__)\ntypedef {ty} {vt} __attribute__((vector_size(16)));\nstatic __inline __m128 {f}(__m128 X) {{ {vt} x; __vcp(&x, &X, 16); x = {b}(x); return __vmk(&x, 16); }}\n#else\nstatic __inline __m128 {f}(__m128 X) {{ {ty} x[{n}]; __vcp(x, &X, 16); for (int i = 0; i < {n}; i++) x[i] = ({ty})({lane}); return __vmk(x, 16); }}\n#endif\n#define {name}(a) {f}(__nv(a))"
        ));
    }
    // `ptest`'s two answers: `a & b` all zeros, `~a & b` all zeros.
    if let Some(e) = match s {
        "testz_si128" => Some("x[i] & y[i]"),
        "testc_si128" => Some("~x[i] & y[i]"),
        _ => None,
    } {
        return Some(format!(
            "static __inline int {f}(__m128 X, __m128 Y) {{ uint64_t x[2], y[2]; __vcp(x, &X, 16); __vcp(y, &Y, 16); for (int i = 0; i < 2; i++) if ({e}) return 0; return 1; }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
        ));
    }
    // A lane to a general register (`pextrb` and `pextrw` zero-extend),
    // a number into one (`pinsrd`).
    if let Some((op, t)) = s.split_once('_')
        && (op == "extract" || op == "insert")
        && let Some(bits) = t.strip_prefix("epi").and_then(|b| b.parse::<u32>().ok())
        && matches!(bits, 8 | 16 | 32 | 64)
    {
        let n = 128 / bits;
        let (ret, ty) = if bits == 64 { ("int64_t", "uint64_t") } else { ("int", &*format!("uint{bits}_t")) };
        let ty = ty.to_string();
        return Some(if op == "extract" {
            format!(
                "static __inline {ret} {f}(__m128 X, int64_t k) {{ {ty} x[{n}]; __vcp(x, &X, 16); return ({ret})x[k & {}]; }}\n#define {name}(a, k) {f}(__nv(a), k)",
                n - 1
            )
        } else {
            format!(
                "static __inline __m128 {f}(__m128 X, int64_t v, int64_t k) {{ {ty} x[{n}]; __vcp(x, &X, 16); x[k & {}] = ({ty})v; return __vmk(x, 16); }}\n#define {name}(a, v, k) {f}(__nv(a), (int64_t)(v), k)",
                n - 1
            )
        });
    }
    if s == "madd_epi16" {
        return Some(format!(
            "static __inline __m128 {f}(__m128 X, __m128 Y) {{ int16_t x[8], y[8]; int32_t r[4]; __vcp(x, &X, 16); __vcp(y, &Y, 16); for (int i = 0; i < 4; i++) r[i] = (int32_t)x[2 * i] * y[2 * i] + (int32_t)x[2 * i + 1] * y[2 * i + 1]; return __vmk(r, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
        ));
    }
    if s == "maddubs_epi16" {
        return Some(format!(
            "static __inline __m128 {f}(__m128 X, __m128 Y) {{ uint8_t x[16]; int8_t y[16]; int16_t r[8]; __vcp(x, &X, 16); __vcp(y, &Y, 16); for (int i = 0; i < 8; i++) {{ int32_t v = (int32_t)x[2 * i] * y[2 * i] + (int32_t)x[2 * i + 1] * y[2 * i + 1]; r[i] = (int16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v); }} return __vmk(r, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
        ));
    }
    if s == "sad_epu8" {
        return Some(format!(
            "static __inline __m128 {f}(__m128 X, __m128 Y) {{ uint8_t x[16], y[16]; uint64_t r[2] = {{0}}; __vcp(x, &X, 16); __vcp(y, &Y, 16); for (int i = 0; i < 16; i++) r[i / 8] += x[i] > y[i] ? x[i] - y[i] : y[i] - x[i]; return __vmk(r, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
        ));
    }
    // Widening: `_mm_cvtepi8_epi16`, the low lanes sign- or zero-extended.
    if let Some(rest) = s.strip_prefix("cvtep")
        && let Some((from, to)) = rest.split_once("_ep")
    {
        let ty = |t: &str| -> Option<String> {
            let (cls, bits) = t.split_at(1);
            let bits: u32 = bits.parse().ok()?;
            Some(format!(
                "{}{bits}_t",
                if cls == "u" { "uint" } else { "int" }
            ))
        };
        let (a, b) = (ty(from)?, ty(to)?);
        let n: u32 = 128 / to[1..].parse::<u32>().ok()?;
        return Some(format!(
            "static __inline __m128 {f}(__m128 X) {{ {a} x[16 / sizeof({a})]; {b} r[16 / sizeof({b})]; __vcp(x, &X, 16); for (int i = 0; i < {n}; i++) r[i] = ({b})x[i]; return __vmk(r, 16); }}\n#define {name}(a) {f}(__nv(a))"
        ));
    }
    let (op, t) = s.rsplit_once('_')?;
    // The lanes' type.
    let (ty, bits): (&str, u32) = match t {
        "epi8" => ("int8_t", 8),
        "epi16" => ("int16_t", 16),
        "epi32" => ("int32_t", 32),
        "epi64" => ("int64_t", 64),
        "epu8" => ("uint8_t", 8),
        "epu16" => ("uint16_t", 16),
        "epu32" => ("uint32_t", 32),
        "si128" => ("uint64_t", 64),
        "ps" => ("float", 32),
        "pd" => ("double", 64),
        _ => return None,
    };
    let n = 128 / bits;
    let float = matches!(t, "ps" | "pd");
    let logic = matches!(op, "or" | "and" | "xor" | "andnot");
    // Logic on floats: on their bits.
    let (ty, n) = if logic { ("uint64_t", 2) } else { (ty, n) };
    let def = |params: &str, args: &str, ins: &[&str], out: &str, m: u32, body: &str| -> String {
        let mut c = format!("static __inline __m128 {f}({params}) {{ ");
        for v in ins {
            c.push_str(&format!(
                "{ty} {v}[16 / sizeof({ty})]; __vcp({v}, &{}, 16); ",
                v.to_uppercase()
            ));
        }
        let call = args
            .split(", ")
            .map(|a| {
                if a == "k" {
                    a.to_string()
                } else {
                    format!("__nv({a})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        c.push_str(&format!(
            "{out} r[16 / sizeof({out})] = {{0}}; for (int i = 0; i < {m}; i++) {{ {body} }} return __vmk(r, 16); }}\n#define {name}({args}) {f}({call})"
        ));
        c
    };
    let two = |body: &str| def("__m128 X, __m128 Y", "a, b", &["x", "y"], ty, n, body);
    let shift = |body: &str| def("__m128 X, int64_t k", "a, k", &["x"], ty, n, body);
    let mask = format!("({ty})(uint{bits}_t)-1");
    let h = n / 2;
    Some(match op {
        "or" => two("r[i] = x[i] | y[i];"),
        "and" => two("r[i] = x[i] & y[i];"),
        "xor" => two("r[i] = x[i] ^ y[i];"),
        "andnot" => two("r[i] = ~x[i] & y[i];"),
        "add" => two("r[i] = x[i] + y[i];"),
        "sub" => two("r[i] = x[i] - y[i];"),
        "mul" if float => two("r[i] = x[i] * y[i];"),
        "div" if float => two("r[i] = x[i] / y[i];"),
        "cmpeq" if !float => two(&format!("r[i] = x[i] == y[i] ? {mask} : 0;")),
        "cmpgt" if !float => two(&format!("r[i] = x[i] > y[i] ? {mask} : 0;")),
        "cmplt" if !float => two(&format!("r[i] = x[i] < y[i] ? {mask} : 0;")),
        "slli" if !float => shift(&format!(
            "r[i] = k >= {bits} ? 0 : (uint{bits}_t)x[i] << k;"
        )),
        "srli" if !float => shift(&format!(
            "r[i] = k >= {bits} ? 0 : (uint{bits}_t)x[i] >> k;"
        )),
        "srai" if !float => shift(&format!("r[i] = x[i] >> (k >= {bits} ? {} : k);", bits - 1)),
        "unpacklo" => two("r[i] = i % 2 ? y[i / 2] : x[i / 2];"),
        "unpackhi" => two(&format!("r[i] = i % 2 ? y[{h} + i / 2] : x[{h} + i / 2];")),
        "shuffle" if t == "epi32" => shift("r[i] = x[(k >> (2 * i)) & 3];"),
        "shufflelo" if t == "epi16" => shift("r[i] = i < 4 ? x[(k >> (2 * i)) & 3] : x[i];"),
        "shufflehi" if t == "epi16" => {
            shift("r[i] = i < 4 ? x[i] : x[4 + ((k >> (2 * (i - 4))) & 3)];")
        }
        // Float compares: all ones where true (`cmpltps`).
        "cmpeq" | "cmplt" | "cmple" | "cmpunord" | "cmpneq" | "cmpnlt" | "cmpnle" | "cmpord" if float => {
            let c = match op {
                "cmpeq" => "x[i] == y[i]",
                "cmplt" => "x[i] < y[i]",
                "cmple" => "x[i] <= y[i]",
                "cmpunord" => "x[i] != x[i] || y[i] != y[i]",
                "cmpneq" => "!(x[i] == y[i])",
                "cmpnlt" => "!(x[i] < y[i])",
                "cmpnle" => "!(x[i] <= y[i])",
                _ => "x[i] == x[i] && y[i] == y[i]",
            };
            let it = if bits == 32 { "uint32_t" } else { "uint64_t" };
            format!(
                "static __inline __m128 {f}(__m128 X, __m128 Y) {{ {ty} x[{n}], y[{n}]; {it} r[{n}]; __vcp(x, &X, 16); __vcp(y, &Y, 16); for (int i = 0; i < {n}; i++) r[i] = ({c}) ? ({it})-1 : 0; return __vmk(r, 16); }}\n#define {name}(a, b) {f}(__nv(a), __nv(b))"
            )
        }
        // By a count, the low 64 bits of a vector (`psrld xmm0, xmm1`).
        "sll" | "srl" | "sra" if !float => {
            let body = match op {
                "sll" => format!("r[i] = c >= {bits} ? 0 : (uint{bits}_t)x[i] << c;"),
                "srl" => format!("r[i] = c >= {bits} ? 0 : (uint{bits}_t)x[i] >> c;"),
                _ => format!("r[i] = x[i] >> (c >= {bits} ? {} : c);", bits - 1),
            };
            def(
                "__m128 X, __m128 C",
                "a, b",
                &["x"],
                ty,
                n,
                &format!("uint64_t c; __vcp(&c, &C, 8); {body}"),
            )
        }
        "max" => two("r[i] = x[i] > y[i] ? x[i] : y[i];"),
        "min" => two("r[i] = x[i] < y[i] ? x[i] : y[i];"),
        "abs" if !float => def(
            "__m128 X",
            "a",
            &["x"],
            ty,
            n,
            "r[i] = x[i] < 0 ? -x[i] : x[i];",
        ),
        "adds" | "subs" if t.starts_with("epi") => {
            let o = if op == "adds" { '+' } else { '-' };
            let (lo, hi) = limits(ty);
            two(&format!(
                "int64_t v = (int64_t)x[i] {o} (int64_t)y[i]; r[i] = ({ty})(v < {lo} ? {lo} : v > {hi} ? {hi} : v);"
            ))
        }
        "adds" | "subs" if t.starts_with("epu") => {
            let o = if op == "adds" { '+' } else { '-' };
            two(&format!(
                "int64_t v = (int64_t)x[i] {o} (int64_t)y[i]; r[i] = v < 0 ? 0 : v > (uint{bits}_t)-1 ? (uint{bits}_t)-1 : ({ty})v;"
            ))
        }
        // Narrowing, saturated: `a`'s lanes, then `b`'s.
        "packs" | "packus" if !float && bits > 8 => {
            let out = match (op, bits) {
                ("packs", 16) => "int8_t",
                ("packs", _) => "int16_t",
                ("packus", 16) => "uint8_t",
                _ => "uint16_t",
            };
            let (lo, hi) = limits(out);
            def(
                "__m128 X, __m128 Y",
                "a, b",
                &["x", "y"],
                out,
                2 * n,
                &format!(
                    "int64_t v = i < {n} ? x[i] : y[i - {n}]; r[i] = ({out})(v < {lo} ? {lo} : v > {hi} ? {hi} : v);"
                ),
            )
        }
        _ => return None,
    })
}

/// The table lookups (`tbl`/`tbx`, as the lifter names them:
/// `vqtbl2q_u8(t0, t1, idx)`, `vqtbx1_u8(d, t0, idx)`), byte by byte: an
/// index past the table gives 0 (`tbl`) or keeps the destination's byte
/// (`tbx`). They had no definition, so C that compiles declared them
/// `int64_t` (ARM64 SDL3's blitters, "assigning to '__m128' from
/// 'int64_t'"). Change 667, `KIRE_NEON_TABLES_OFF`.
fn table(name: &str) -> Option<String> {
    if crate::switches::on("KIRE_NEON_TABLES_OFF") {
        return None;
    }
    let rest = name.strip_prefix("vq")?;
    let (tbx, rest) = match (rest.strip_prefix("tbl"), rest.strip_prefix("tbx")) {
        (Some(r), _) => (false, r),
        (_, Some(r)) => (true, r),
        _ => return None,
    };
    let n: usize = rest.chars().next()?.to_digit(10)? as usize;
    if !(1..=4).contains(&n) {
        return None;
    }
    let rest = &rest[1..];
    let (q, rest) = match rest.strip_prefix('q') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    if rest != "_u8" && rest != "_s8" {
        return None;
    }
    let bytes = if q { 16 } else { 8 };
    let f = format!("__n_{name}");
    let mut params: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    if tbx {
        params.push("__m128 D".into());
        args.push("__nv(D)".into());
    }
    let mut body = format!("unsigned char t[{}]; ", 16 * n);
    for k in 0..n {
        params.push(format!("__m128 T{k}"));
        args.push(format!("__nv(T{k})"));
        body.push_str(&format!("__vcp(t + {}, &T{k}, 16); ", 16 * k));
    }
    params.push("__m128 I".into());
    args.push("__nv(I)".into());
    body.push_str("unsigned char i[16]; __vcp(i, &I, 16); unsigned char r[16] = {0}; ");
    if tbx {
        body.push_str("__vcp(r, &D, 16); ");
    }
    let miss = if tbx { "r[k]" } else { "0" };
    body.push_str(&format!(
        "for (int k = 0; k < {bytes}; k++) r[k] = i[k] < {} ? t[i[k]] : {miss}; return __vmk(r, {bytes});",
        16 * n
    ));
    let names: Vec<String> = args.iter().map(|a| a.trim_start_matches("__nv(").trim_end_matches(')').to_string()).collect();
    Some(format!(
        "static __inline __m128 {f}({}) {{ {body} }}\n#define {name}({}) {f}({})",
        params.join(", "),
        names.join(", "),
        args.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_crypto_as_the_instructions() {
        // The plain-C AES-NI and carry-less multiply against the
        // processor's own (where gcc and an x86-64 machine are at hand),
        // on bytes made up.
        if !cfg!(target_arch = "x86_64") || !cfg!(target_os = "linux") {
            return;
        }
        let mut c = String::from(
            "#include <stdint.h>\n#include <stdio.h>\n#include <wmmintrin.h>\ntypedef union { float f32[4]; double f64[2]; int64_t i64[2]; int32_t i32[4]; } __m128x;\n#define __m128 __m128x\ntypedef union { float f32[8]; double f64[4]; int64_t i64[4]; int32_t i32[8]; } __m256x;\n#define __m256 __m256x\n",
        );
        c.push_str(BASE);
        for n in [
            "_mm_aesenc_si128",
            "_mm_aesenclast_si128",
            "_mm_aesdec_si128",
            "_mm_aesdeclast_si128",
            "_mm_aesimc_si128",
            "_mm_aeskeygenassist_si128",
            "_mm_clmulepi64_si128",
        ] {
            let h = sse(n).unwrap();
            // (Named apart from the real ones.)
            c.push_str(&h.replace(&format!("#define {n}("), &format!("#define k{n}(")));
            c.push('\n');
        }
        c.push_str(r#"
static uint64_t s = 88172645463325252ull;
static uint64_t rnd(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
static int same(__m128i r, __m128x k) { return __builtin_memcmp(&r, &k, 16) == 0; }
int main(void) {
    int bad = 0;
    for (int t = 0; t < 2000; t++) {
        __m128i a = _mm_set_epi64x(rnd(), rnd()), b = _mm_set_epi64x(rnd(), rnd());
        __m128x x, y; __builtin_memcpy(&x, &a, 16); __builtin_memcpy(&y, &b, 16);
        bad += !same(_mm_aesenc_si128(a, b), k_mm_aesenc_si128(x, y));
        bad += !same(_mm_aesenclast_si128(a, b), k_mm_aesenclast_si128(x, y));
        bad += !same(_mm_aesdec_si128(a, b), k_mm_aesdec_si128(x, y));
        bad += !same(_mm_aesdeclast_si128(a, b), k_mm_aesdeclast_si128(x, y));
        bad += !same(_mm_aesimc_si128(a), k_mm_aesimc_si128(x));
        bad += !same(_mm_aeskeygenassist_si128(a, 0x1b), k_mm_aeskeygenassist_si128(x, 0x1b));
        bad += !same(_mm_clmulepi64_si128(a, b, 0x00), k_mm_clmulepi64_si128(x, y, 0x00));
        bad += !same(_mm_clmulepi64_si128(a, b, 0x11), k_mm_clmulepi64_si128(x, y, 0x11));
        bad += !same(_mm_clmulepi64_si128(a, b, 0x10), k_mm_clmulepi64_si128(x, y, 0x10));
    }
    printf("%d\n", bad);
    for (int t = 0; t < 50; t++) {
        __m128i a = _mm_set_epi64x(rnd(), rnd()), b = _mm_set_epi64x(rnd(), rnd());
        __m128i r[9] = {a, b, _mm_aesenc_si128(a, b), _mm_aesenclast_si128(a, b), _mm_aesdec_si128(a, b), _mm_aesdeclast_si128(a, b), _mm_aesimc_si128(a), _mm_aeskeygenassist_si128(a, 0x1b), _mm_clmulepi64_si128(a, b, 0x10)};
        for (int k = 0; k < 9; k++) { uint64_t q[2]; __builtin_memcpy(q, &r[k], 16); printf("%016llx%016llx ", (unsigned long long)q[1], (unsigned long long)q[0]); }
        printf("\n");
    }
    return 0;
}
"#);
        let dir = std::env::temp_dir().join(format!("rso-x86crypto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("c.c");
        std::fs::write(&src, &c).unwrap();
        let exe = dir.join("c");
        let Ok(o) = std::process::Command::new("gcc")
            .args(["-O1", "-maes", "-mpclmul", "-msse4.1", src.to_str().unwrap(), "-o", exe.to_str().unwrap()])
            .output()
        else {
            return;
        };
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        // (A machine without AES-NI can't run it: nothing to compare.)
        let Ok(r) = std::process::Command::new(&exe).output() else { return };
        if r.status.success() {
            let out = String::from_utf8_lossy(&r.stdout).to_string();
            let mut lines = out.lines();
            assert_eq!(lines.next().map(str::trim), Some("0"));
            // The emulator's (`sse_emu`) the same as the processor's: the
            // program printed a, b and each result for some inputs.
            for l in lines {
                let v: Vec<u128> = l.split_whitespace().map(|h| u128::from_str_radix(h, 16).unwrap()).collect();
                let (a, b) = (v[0], v[1]);
                let ev = |n: &str, vs: &[u128], ns: &[u64]| match super::super::sse_emu::eval(n, vs, ns) {
                    Some(Ok(super::super::sse_emu::Out::X(x))) => x,
                    o => panic!("{n}: {o:?}"),
                };
                assert_eq!(ev("_mm_aesenc_si128", &[a, b], &[0, 0]), v[2], "aesenc");
                assert_eq!(ev("_mm_aesenclast_si128", &[a, b], &[0, 0]), v[3], "aesenclast");
                assert_eq!(ev("_mm_aesdec_si128", &[a, b], &[0, 0]), v[4], "aesdec");
                assert_eq!(ev("_mm_aesdeclast_si128", &[a, b], &[0, 0]), v[5], "aesdeclast");
                assert_eq!(ev("_mm_aesimc_si128", &[a], &[0]), v[6], "aesimc");
                assert_eq!(ev("_mm_aeskeygenassist_si128", &[a], &[0, 0x1b]), v[7], "keygen");
                assert_eq!(ev("_mm_clmulepi64_si128", &[a, b], &[0, 0, 0x10]), v[8], "clmul");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn x86_sha_as_the_instructions() {
        // The plain-C SHA extensions and the emulator's against the
        // processor's own (where gcc and an x86-64 machine with them are
        // at hand), on bytes made up (change 500).
        if !cfg!(target_arch = "x86_64") || !cfg!(target_os = "linux") {
            return;
        }
        let names = [
            "_mm_sha1rnds4_epu32",
            "_mm_sha1nexte_epu32",
            "_mm_sha1msg1_epu32",
            "_mm_sha1msg2_epu32",
            "_mm_sha256rnds2_epu32",
            "_mm_sha256msg1_epu32",
            "_mm_sha256msg2_epu32",
        ];
        let mut c = String::from(
            "#include <stdint.h>\n#include <stdio.h>\n#include <immintrin.h>\ntypedef union { float f32[4]; double f64[2]; int64_t i64[2]; int32_t i32[4]; } __m128x;\n#define __m128 __m128x\n",
        );
        c.push_str(BASE);
        for n in names {
            let h = sse(n).unwrap();
            c.push_str(&h.replace(&format!("#define {n}("), &format!("#define k{n}(")));
            c.push('\n');
        }
        c.push_str(r#"
static uint64_t s = 88172645463325252ull;
static uint64_t rnd(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
static void out(__m128i r) { uint64_t q[2]; __builtin_memcpy(q, &r, 16); printf("%016llx%016llx ", (unsigned long long)q[1], (unsigned long long)q[0]); }
static void outx(__m128x r) { uint64_t q[2]; __builtin_memcpy(q, &r, 16); printf("%016llx%016llx ", (unsigned long long)q[1], (unsigned long long)q[0]); }
#define BOTH(e, k) do { out(e); outx(k); } while (0)
int main(void) {
    for (int t = 0; t < 300; t++) {
        __m128i a = _mm_set_epi64x(rnd(), rnd()), b = _mm_set_epi64x(rnd(), rnd()), c = _mm_set_epi64x(rnd(), rnd());
        __m128x x, y, z; __builtin_memcpy(&x, &a, 16); __builtin_memcpy(&y, &b, 16); __builtin_memcpy(&z, &c, 16);
        out(a); out(b); out(c);
        BOTH(_mm_sha1rnds4_epu32(a, b, 0), k_mm_sha1rnds4_epu32(x, y, 0));
        BOTH(_mm_sha1rnds4_epu32(a, b, 1), k_mm_sha1rnds4_epu32(x, y, 1));
        BOTH(_mm_sha1rnds4_epu32(a, b, 2), k_mm_sha1rnds4_epu32(x, y, 2));
        BOTH(_mm_sha1rnds4_epu32(a, b, 3), k_mm_sha1rnds4_epu32(x, y, 3));
        BOTH(_mm_sha1nexte_epu32(a, b), k_mm_sha1nexte_epu32(x, y));
        BOTH(_mm_sha1msg1_epu32(a, b), k_mm_sha1msg1_epu32(x, y));
        BOTH(_mm_sha1msg2_epu32(a, b), k_mm_sha1msg2_epu32(x, y));
        BOTH(_mm_sha256rnds2_epu32(a, b, c), k_mm_sha256rnds2_epu32(x, y, z));
        BOTH(_mm_sha256msg1_epu32(a, b), k_mm_sha256msg1_epu32(x, y));
        BOTH(_mm_sha256msg2_epu32(a, b), k_mm_sha256msg2_epu32(x, y));
        printf("\n");
    }
    return 0;
}
"#);
        let dir = std::env::temp_dir().join(format!("rso-x86sha-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("c.c");
        std::fs::write(&src, &c).unwrap();
        let exe = dir.join("c");
        let Ok(o) = std::process::Command::new("gcc")
            .args(["-O1", "-msha", "-msse4.1", src.to_str().unwrap(), "-o", exe.to_str().unwrap()])
            .output()
        else {
            return;
        };
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        // (A machine without the SHA extensions can't run it.)
        let Ok(r) = std::process::Command::new(&exe).output() else { return };
        if r.status.success() {
            let text = String::from_utf8_lossy(&r.stdout).to_string();
            let ops: [(&str, u64); 10] = [
                ("sha1rnds4", 0),
                ("sha1rnds4", 1),
                ("sha1rnds4", 2),
                ("sha1rnds4", 3),
                ("sha1nexte", 0),
                ("sha1msg1", 0),
                ("sha1msg2", 0),
                ("sha256rnds2", 0),
                ("sha256msg1", 0),
                ("sha256msg2", 0),
            ];
            for l in text.lines() {
                let v: Vec<u128> = l.split_whitespace().map(|h| u128::from_str_radix(h, 16).unwrap()).collect();
                let (a, b, cc) = (v[0], v[1], v[2]);
                for (k, (op, imm)) in ops.iter().enumerate() {
                    let (cpu, plain) = (v[3 + 2 * k], v[4 + 2 * k]);
                    assert_eq!(plain, cpu, "C {op} {imm}");
                    let name = format!("_mm_{op}_epu32");
                    let got = match super::super::sse_emu::eval(&name, &[a, b, cc], &[0, 0, *imm]) {
                        Some(Ok(super::super::sse_emu::Out::X(x))) => x,
                        o => panic!("{name}: {o:?}"),
                    };
                    assert_eq!(got, cpu, "emulator {op} {imm}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every helper, as C: GCC takes it (when there is a GCC), with the
    /// vector type as MSVC's units declare it.
    /// Every intrinsic the lifting of AArch64 names (its table's `("vmla",
    /// 'u', Neon::Acc)`) has a definition here: one with none was declared
    /// `int64_t vmlaq_u32()`, and the C didn't compile.
    #[test]
    fn all_lifted_are_defined() {
        let src = include_str!("arm64.rs");
        let (mut n, mut missing) = (0, Vec::new());
        for l in src.lines().filter(|l| l.contains(", Neon::")) {
            let Some(at) = l.find("(\"v") else { continue };
            let p: Vec<&str> = l[at + 2..].splitn(4, ['"', '\'']).collect();
            let (base, cls) = (p[0], p[2]);
            // (The width each is made at; of a narrowing or widening one
            // the source's, with no `q`.)
            let by_source = l.contains("BySource");
            let narrows = by_source && (base.contains("shr") || base.contains("mov") || base.contains("hn"));
            let bits = match cls {
                "f" => 32,
                _ if base == "vcnt" || base.starts_with("vrev") => 8,
                _ if narrows => 32,
                _ => 16,
            };
            let mut names = vec![format!("{base}_{cls}{bits}")];
            if !by_source {
                names.push(format!("{base}q_{cls}{bits}"));
            }
            for name in names {
                let name = name.replace("_nq_", "q_n_");
                if helper(&name).is_none() {
                    missing.push(name);
                }
                n += 1;
            }
        }
        assert!(n > 100 && missing.is_empty(), "{n} {missing:?}");
    }

    #[test]
    fn helpers_compile() {
        let mut c = String::from(
            "#include <stdint.h>\ntypedef union { float f32[4]; double f64[2]; int64_t i64[2]; int32_t i32[4]; } __m128;\n\
             typedef union { float f32[8]; double f64[4]; int64_t i64[4]; int32_t i32[8]; } __m256;\n",
        );
        // (The preamble's, which the rounding conversions use.)
        c.push_str("double __rnd_mode(double x, int m);\n");
        c.push_str(BASE);
        let mut n = 0;
        for name in [
            "_mm_or_si128",
            "_mm_andnot_pd",
            "_mm_add_epi64",
            "_mm_sub_epi8",
            "_mm_cmpgt_epi16",
            "_mm_slli_epi32",
            "_mm_srai_epi16",
            "_mm_srli_epi64",
            "_mm_unpacklo_epi8",
            "_mm_unpackhi_pd",
            "_mm_shuffle_epi32",
            "_mm_shufflelo_epi16",
            "_mm_shufflehi_epi16",
            "_mm_packs_epi32",
            "_mm_packus_epi16",
            "_mm_adds_epu8",
            "_mm_subs_epi16",
            "_mm_mul_ps",
            "_mm_div_pd",
            "_mm_max_epu8",
            "_mm_min_ps",
            "_mm_abs_epi32",
            "_mm_cvtepi32_ps",
            "_mm_cvtps_pd",
            "_mm_cvtps_epi32",
            "_mm_cvtpd_epi32",
            "_mm_cvtepu8_epi32",
            "_mm_bslli_si128",
            "_mm_bsrli_si128",
            "_mm_shuffle_epi8",
            "_mm_alignr_epi8",
            "_mm_blend_epi16",
            "_mm_blend_ps",
            "_mm_blend_pd",
            "_mm_blend_epi32",
            "_mm_blendv_ps",
            "_mm_blendv_pd",
            "_mm_blendv_epi8",
            "_mm_insert_ps",
            "_mm_hadd_ps",
            "_mm_hadd_pd",
            "_mm_hadd_epi16",
            "_mm_hadd_epi32",
            "_mm_addsub_ps",
            "_mm_addsub_pd",
            "_mm_sign_epi8",
            "_mm_sign_epi32",
            "_mm_mulhrs_epi16",
            "_mm_maddubs_epi16",
            "_mm_rcp_ps",
            "_mm_rsqrt_ps",
            "_mm_cvtepi16_epi64",
            "_mm_cvtepu8_epi64",
            "_mm_fmadd_pd",
            "_mm_fnmadd_ps",
            "_mm_fnmsub_pd",
            "_mm_shuffle_ps",
            "_mm_shuffle_pd",
            "_mm_movehl_ps",
            "_mm_move_ss",
            "_mm_move_sd",
            "_mm_mullo_epi32",
            "_mm_mulhi_epu16",
            "_mm_avg_epu8",
            "_mm_mul_epu32",
            "_mm_madd_epi16",
            "_mm_sad_epu8",
            "_mm_movemask_epi8",
            "_mm_movemask_ps",
            "_mm_movemask_pd",
            "_mm_extract_epi8",
            "_mm_extract_epi16",
            "_mm_extract_epi64",
            "_mm_insert_epi32",
            "_mm_insert_epi8",
            "_mm_sqrt_ps",
            "_mm_sqrt_pd",
            "_mm_sll_epi32",
            "_mm_srl_epi16",
            "_mm_sra_epi32",
            "_mm_testz_si128",
            "_mm_testc_si128",
            "_mm_cmplt_ps",
            "_mm_cmpunord_pd",
        ] {
            c.push_str(&sse(name).unwrap_or_else(|| panic!("{name}")));
            c.push('\n');
            n += 1;
        }
        for name in [
            "vceqq_f32",
            "vceq_f64",
            "vqshlq_s32",
            "vqshl_u8",
            "vcgtq_f32",
            "vcge_f32",
            "vcltzq_f32",
            "vcgtzq_f64",
            "vcagtq_f32",
            "vabsq_f32",
            "vabs_f64",
            "vabdq_f32",
            "vabdq_s16",
            "vabaq_s32",
            "vabal_s16",
            "vabal_high_u8",
            "vabdl_u8",
            "vpaddlq_s32",
            "vpadalq_u8",
            "vpaddl_u16",
            "vfmsq_f32",
            "vmaxnmq_f32",
            "vminnm_f32",
            "vpmaxnmq_f64",
            "vpmaxq_s16",
            "vsqrtq_f64",
            "vrndmq_f32",
            "vrnd_f32",
            "vcvt_f64_f32",
            "vcvt_high_f64_f32",
            "vcvt_f32_f64",
            "vcvt_high_f32_f64",
            "vhaddq_s16",
            "vrhaddq_u8",
            "vhsub_s32",
            "vshlq_u32",
            "vclzq_u32",
            "vaddhn_u32",
            "vrsubhn_high_u16",
            "vmlaq_u32",
            "vmls_u16",
            "vrshr_n_s64",
            "vrsraq_n_u16",
            "vshlq_s64",
            "vrshlq_s32",
            "vrshl_u16",
            "vshrn_high_n_u32",
            "vrshrn_high_n_u16",
            "vmovn_high_u64",
            "vqmovn_high_s32",
            "vqmovun_high_s16",
            "vaddq_s64",
            "vsubq_u8",
            "vmulq_f32",
            "vandq_u8",
            "vbicq_u32",
            "vmaxq_u16",
            "vceqq_u8",
            "vcgtzq_s32",
            "vmvnq_u8",
            "vnegq_s32",
            "vabsq_s16",
            "vcntq_u8",
            "vpaddq_u32",
            "vzip1q_u8",
            "vuzp2q_u16",
            "vtrn1q_u32",
            "vrev64q_u8",
            "vextq_u8",
            "vshlq_n_u32",
            "vshrq_n_s16",
            "vsraq_n_u64",
            "vfmaq_f64",
            "vbslq_u8",
            "vdupq_n_u64",
            "vmovq_n_u8",
            "vdupq_laneq_u32",
            "vgetq_lane_u32",
            "vsetq_lane_u16",
            "vaddvq_u32",
            "vminvq_u8",
            "vaddlvq_u8",
            "vcvtq_f32_s32",
            "vcvtq_n_f32_s32",
            "vcvt_n_s32_f32",
            "vld1q_u8",
            "vld2q_u8",
            "vld3q_u16",
            "vld4q_u32",
            "vld2_u8",
            "vst2q_u8",
            "vst3q_u8",
            "vst4q_u32",
            "vld1q_dup_u32",
            "vld1q_lane_u16",
            "vst1q_u8",
            "vst1q_lane_u32",
            "vmovn_u16",
            "vqmovn_s32",
            "vqmovun_s16",
            "vshrn_n_u32",
            "vrshrn_n_u16",
            "vmovl_u8",
            "vshll_n_s16",
            "vmull_u8",
            "vmlal_s16",
            "vmlsl_u32",
            "vaddw_s16",
            "vsubw_high_u8",
            "vaddl_u16",
            "vsubl_high_s32",
            "vmovl_high_u8",
            "vaeseq_u8",
            "vaesdq_u8",
            "vaesmcq_u8",
            "vaesimcq_u8",
            "vsha256hq_u32",
            "vsha256h2q_u32",
            "vsha256su0q_u32",
            "vsha256su1q_u32",
            "vsha1cq_u32",
            "vsha1pq_u32",
            "vsha1mq_u32",
            "vsha1h_u32",
            "vsha1su0q_u32",
            "vsha1su1q_u32",
            "vmull_p64",
            "vmull_high_p64",
            "vmull_p8",
            "vmull_high_p8",
            "vqaddq_s16",
            "vqsubq_u64",
            "vqaddq_s64",
            "vqshlq_n_s16",
            "vqshluq_n_s32",
            "vqshrn_n_s32",
            "vqrshrn_n_u16",
            "vqshrun_n_s32",
            "vqrshrun_high_n_s64",
            "vqshrn_high_n_s16",
            "vqdmulhq_s16",
            "vqrdmulhq_s32",
        ] {
            c.push_str(&helper(name).unwrap_or_else(|| panic!("{name}")));
            c.push('\n');
            n += 1;
        }
        assert!(n > 80);
        // (The fused multiply-add the unit has beside them.)
        let c = format!(
            "double __fused_madd(double a, double b, double c);\nfloat __fused_maddf(float a, float b, float c);\n{c}"
        );
        let dir = std::env::temp_dir().join(format!("rso-neon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("h.c");
        std::fs::write(&src, &c).unwrap();
        let Ok(out) = std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-fsyntax-only",
                "-Werror=implicit-function-declaration",
            ])
            .arg(&src)
            .output()
        else {
            return;
        };
        assert!(
            out.status.success(),
            "{}\n{c}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
