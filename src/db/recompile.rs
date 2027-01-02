//! Recompile and compare: a function's decompiled code, as C that
//! compiles, compiled with the compiler and options the binary was built
//! with (as its build facts record them), and the machine code that makes
//! compared with the binary's, instruction by instruction.
//!
//! - **The compiler:** gcc or clang on this machine (cross compiling with
//!   `-m32` or clang's `--target` for other architectures), or a compile
//!   server (`tools/compile-mcp`): MSVC needs one. The options are the
//!   code generating ones the binary records (DWARF's producer, MSVC's
//!   command line in the PDB): `-O2 -fstack-protector-strong
//!   -fcf-protection`, `/O2 /Ob1 /GS-`.
//! - **The C:** for MSVC, the GNU C the decompiler writes made MSVC's:
//!   packed structs with `#pragma pack`, `__m128` a union, the GCC
//!   builtins as MSVC's intrinsics.
//! - **The whole binary** compiles as one file; functions the compiler
//!   rejects are taken out (by the lines of its errors) and it is compiled
//!   again, and they are counted as not compiling.
//! - **The score:** how alike the two instruction sequences are, by their
//!   mnemonics (1 - edit distance / the longer's length), and `exact` the
//!   same with the operands too (registers kept, numbers masked). The two
//!   listings are aligned for showing side by side.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::model::{Arch, Obj};

/// How to compile like the binary was.
#[derive(Clone, Debug)]
pub struct Recipe {
    /// gcc, clang or msvc.
    pub family: String,
    pub version: Option<String>,
    /// x64, x86, arm64, arm (32-bit), mips or mipsel.
    pub arch: &'static str,
    /// The `-O` level: 0, 1, 2, 3, s, z.
    pub optimization: String,
    /// More options (code generation only).
    pub flags: Vec<String>,
    /// A Windows binary (gcc and clang then target MinGW).
    pub pe: bool,
    /// A FreeBSD binary (its build facts' target): recompiled with clang
    /// for FreeBSD against its headers (`KIRE_FREEBSD_SYSROOT`), not
    /// Linux's, whose types differ (`blksize_t` an `int`, not a `long`).
    /// Change 866.
    pub freebsd: bool,
}

impl Recipe {
    fn to_json(&self) -> Value {
        json!({
            "family": self.family,
            "version": self.version,
            "arch": self.arch,
            "optimization": self.optimization,
            "flags": self.flags,
        })
    }

    /// As a command line says it (`gcc -O2 -fstack-protector-strong`).
    pub fn describe(&self) -> String {
        let (cc, o) = match self.family.as_str() {
            "msvc" => ("cl", format!("/O{}", self.optimization)),
            f => (f, format!("-O{}", self.optimization)),
        };
        let mut s = format!("{cc} {o}");
        for f in &self.flags {
            s.push(' ');
            s.push_str(f);
        }
        if let Some(v) = &self.version {
            s.push_str(&format!(" (the binary's: {v})"));
        }
        s
    }
}

fn arch_name(a: Arch) -> &'static str {
    match a {
        Arch::X86 => "x86",
        Arch::Aarch64 => "arm64",
        Arch::Arm => "arm",
        Arch::Mips => "mips",
        Arch::RiscV32 => "riscv32",
        Arch::RiscV64 => "riscv64",
        _ => "x64",
    }
}

/// The recipe a binary's build facts give.
pub fn recipe(conn: &Connection, binary_id: i64, arch: Arch, pe: bool) -> Recipe {
    let facts: Vec<(String, String)> = conn
        .prepare(
            "SELECT what, value FROM build_facts WHERE binary_id = ?1 ORDER BY certain DESC, idx",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    let mut family = None;
    let mut version = None;
    for (what, v) in &facts {
        if what != "compiler" {
            continue;
        }
        let low = v.to_ascii_lowercase();
        let ver = v
            .split_whitespace()
            .nth(1)
            .filter(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .map(str::to_string);
        if low.starts_with("msvc") && low.contains("optimizing compiler") {
            family = Some("msvc");
        } else if low.starts_with("gcc") {
            family = Some("gcc");
        } else if low.starts_with("clang") || low.contains("clang version") {
            family = Some("clang");
        } else {
            continue;
        }
        version = ver;
        break;
    }
    let family = family
        .unwrap_or(if pe { "msvc" } else { "gcc" })
        .to_string();
    let freebsd = !pe
        && facts
            .iter()
            .any(|(what, v)| what == "target" && v.starts_with("FreeBSD"));
    let mut optimization = None;
    let mut flags: Vec<String> = Vec::new();
    for (what, v) in &facts {
        if what != "options" && what != "optimization" {
            continue;
        }
        let mut line_opt: Option<String> = None;
        for t in v.split_whitespace() {
            let t = t.trim_matches('"');
            let bare = t.trim_start_matches(['-', '/']);
            if t.len() < 2 || !(t.starts_with('-') || t.starts_with('/')) {
                continue;
            }
            // The level: -O2, /O2, -Os.
            if bare.len() == 2
                && bare.starts_with('O')
                && matches!(&bare[1..], "0" | "1" | "2" | "3" | "s" | "z" | "d" | "x")
            {
                // (The last on a command line wins: BusyBox's `-Oz -O2`.)
                line_opt = Some(match &bare[1..] {
                    "d" => "0".to_string(),
                    "x" => "2".to_string(),
                    l => l.to_string(),
                });
                continue;
            }
            if what != "options" {
                continue;
            }
            let keep = if family == "msvc" {
                let ok = bare.starts_with("Ob")
                    || matches!(
                        bare,
                        "Oi" | "Oi-"
                            | "Oy"
                            | "Oy-"
                            | "Os"
                            | "Ot"
                            | "GS"
                            | "GS-"
                            | "Gy"
                            | "Gy-"
                            | "Gd"
                            | "Gr"
                            | "Gz"
                            | "Gv"
                            | "Gw"
                            | "Gw-"
                            | "guard:cf"
                            | "Qspectre"
                    )
                    || bare.starts_with("fp:")
                    || bare.starts_with("arch:");
                // (Not the convention of functions that name none (7-Zip's
                // `/Gr`, fastcall): the unit's say theirs, and one that
                // says none is cdecl, as the C runtime's are, whose
                // arguments went into registers. Change 1010,
                // `KIRE_MSVC_CONVENTION_FLAGS`.)
                let ok = ok
                    && (!matches!(bare, "Gd" | "Gr" | "Gz" | "Gv")
                        || crate::switches::on("KIRE_MSVC_CONVENTION_FLAGS"));
                ok.then(|| format!("/{bare}"))
            } else {
                let ok = (bare.starts_with('m') || bare.starts_with('f'))
                    && !bare.starts_with("fdebug-prefix-map")
                    && !bare.starts_with("ffile-prefix-map")
                    && !bare.starts_with("fmacro-prefix-map")
                    && !bare.starts_with("frecord")
                    && !bare.starts_with("fdiagnostics");
                ok.then(|| t.to_string())
            };
            if let Some(k) = keep
                && !flags.contains(&k)
            {
                flags.push(k);
            }
        }
        if optimization.is_none() {
            optimization = line_opt;
        }
        // One command line is enough (most object files share it).
        if what == "options" && !flags.is_empty() {
            break;
        }
    }
    Recipe {
        pe,
        freebsd,
        family,
        version,
        arch: arch_name(arch),
        optimization: optimization.unwrap_or_else(|| "2".into()),
        flags,
    }
}

// ---------------------------------------------------------------------------
// MSVC's C
// ---------------------------------------------------------------------------

const MSVC_HELPERS: &str = r#"#ifdef __cplusplus
template<class T> struct __plain { typedef T t; };
template<class T> struct __plain<T&> { typedef T t; };
#define __typeof__(x) __plain<decltype((x))>::t
#endif
typedef union __declspec(align(16)) { float f32[4]; double f64[2]; int64_t i64[2]; int32_t i32[4]; } __m128;
typedef union __declspec(align(32)) { float f32[8]; double f64[4]; int64_t i64[4]; int32_t i32[8]; __m128 v128[2]; } __m256;
static __inline __m128 __vec_i64_(int64_t x) { __m128 v = {0}; v.i64[0] = x; return v; }
static __inline __m128 __vec_i32_(int32_t x) { __m128 v = {0}; v.i32[0] = x; return v; }
static __inline __m128 __vec_f64_(double x) { __m128 v = {0}; v.f64[0] = x; return v; }
static __inline __m128 __vec_f32_(float x) { __m128 v = {0}; v.f32[0] = x; return v; }
static __inline __m128 __vec_v(__m128 x) { return x; }
static __inline __m128 __vec_v256(__m256 x) { return x.v128[0]; }
#define __vec_i64(x) _Generic((x), __m128: __vec_v, __m256: __vec_v256, default: __vec_i64_)(x)
#define __vec_i32(x) _Generic((x), __m128: __vec_v, __m256: __vec_v256, default: __vec_i32_)(x)
#define __vec_f64(x) _Generic((x), __m128: __vec_v, __m256: __vec_v256, default: __vec_f64_)(x)
#define __vec_f32(x) _Generic((x), __m128: __vec_v, __m256: __vec_v256, default: __vec_f32_)(x)
static __inline int64_t __lo_i64_(__m128 x) { return x.i64[0]; }
static __inline int32_t __lo_i32_(__m128 x) { return x.i32[0]; }
static __inline double __lo_f64_(__m128 x) { return x.f64[0]; }
static __inline float __lo_f32_(__m128 x) { return x.f32[0]; }
static __inline int64_t __lo_i64_256(__m256 x) { return x.i64[0]; }
static __inline int32_t __lo_i32_256(__m256 x) { return x.i32[0]; }
static __inline double __lo_f64_256(__m256 x) { return x.f64[0]; }
static __inline float __lo_f32_256(__m256 x) { return x.f32[0]; }
#define __lo_i64(x) _Generic((x), __m128: __lo_i64_, __m256: __lo_i64_256, default: __b64_i)(x)
#define __lo_i32(x) _Generic((x), __m128: __lo_i32_, __m256: __lo_i32_256, default: __b32_i)(x)
#define __lo_f64(x) _Generic((x), __m128: __lo_f64_, __m256: __lo_f64_256, default: __bd_d)(x)
#define __lo_f32(x) _Generic((x), __m128: __lo_f32_, __m256: __lo_f32_256, default: __bf_f)(x)
static __inline uint64_t __rol(uint64_t x, int n) { return x << (n & 63) | x >> (-n & 63); }
static __inline uint64_t __ror(uint64_t x, int n) { return x >> (n & 63) | x << (-n & 63); }
static __inline uint32_t __rol32(uint32_t x, int n) { return x << (n & 31) | x >> (-n & 31); }
static __inline uint32_t __ror32(uint32_t x, int n) { return x >> (n & 31) | x << (-n & 31); }
static __inline uint16_t __rol16(uint16_t x, int n) { return (uint16_t)(x << (n & 15) | x >> (-n & 15)); }
static __inline uint16_t __ror16(uint16_t x, int n) { return (uint16_t)(x >> (n & 15) | x << (-n & 15)); }
static __inline uint8_t __rol8(uint8_t x, int n) { return (uint8_t)(x << (n & 7) | x >> (-n & 7)); }
static __inline uint8_t __ror8(uint8_t x, int n) { return (uint8_t)(x >> (n & 7) | x << (-n & 7)); }
static __inline int64_t __b64_d(double x) { union { double d; int64_t i; } u; u.d = x; return u.i; }
static __inline int64_t __b64_v(__m128 x) { return x.i64[0]; }
static __inline int64_t __b64_v256(__m256 x) { return x.i64[0]; }
static __inline int64_t __b64_i(int64_t x) { return x; }
#define __bits_int64_t(x) _Generic((x), __m128: __b64_v, __m256: __b64_v256, double: __b64_d, float: __b64_d, default: __b64_i)(x)
static __inline int32_t __b32_f(float x) { union { float f; int32_t i; } u; u.f = x; return u.i; }
static __inline int32_t __b32_v(__m128 x) { return x.i32[0]; }
static __inline int32_t __b32_v256(__m256 x) { return x.i32[0]; }
static __inline int32_t __b32_i(int64_t x) { return (int32_t)x; }
#define __bits_int32_t(x) _Generic((x), __m128: __b32_v, __m256: __b32_v256, float: __b32_f, double: __b32_f, default: __b32_i)(x)
static __inline int16_t __b16_v(__m128 x) { return (int16_t)x.i32[0]; }
static __inline int16_t __b16_v256(__m256 x) { return (int16_t)x.i32[0]; }
static __inline int16_t __b16_i(int64_t x) { return (int16_t)x; }
#define __bits_int16_t(x) _Generic((x), __m128: __b16_v, __m256: __b16_v256, default: __b16_i)(x)
static __inline int8_t __b8_v(__m128 x) { return (int8_t)x.i32[0]; }
static __inline int8_t __b8_v256(__m256 x) { return (int8_t)x.i32[0]; }
static __inline int8_t __b8_i(int64_t x) { return (int8_t)x; }
#define __bits_int8_t(x) _Generic((x), __m128: __b8_v, __m256: __b8_v256, default: __b8_i)(x)
static __inline double __bd_i(int64_t x) { union { int64_t i; double d; } u; u.i = x; return u.d; }
static __inline double __bd_v(__m128 x) { return x.f64[0]; }
static __inline double __bd_v256(__m256 x) { return x.f64[0]; }
static __inline double __bd_d(double x) { return x; }
#define __bits_double(x) _Generic((x), __m128: __bd_v, __m256: __bd_v256, double: __bd_d, float: __bd_d, default: __bd_i)(x)
static __inline float __bf_i(int32_t x) { union { int32_t i; float f; } u; u.i = x; return u.f; }
static __inline float __bf_v(__m128 x) { return x.f32[0]; }
static __inline float __bf_v256(__m256 x) { return x.f32[0]; }
static __inline float __bf_f(float x) { return x; }
#define __bits_float(x) _Generic((x), __m128: __bf_v, __m256: __bf_v256, float: __bf_f, double: __bf_f, default: __bf_i)(x)
void __debugbreak(void);
unsigned short _byteswap_ushort(unsigned short);
unsigned long _byteswap_ulong(unsigned long);
unsigned __int64 _byteswap_uint64(unsigned __int64);
void* _alloca(size_t);
#pragma intrinsic(_byteswap_ushort, _byteswap_ulong, _byteswap_uint64, _alloca)
#define __builtin_alloca(n) _alloca(n)
long long _InterlockedExchange64(volatile long long *, long long);
long long _InterlockedExchangeAdd64(volatile long long *, long long);
long long _InterlockedCompareExchange64(volatile long long *, long long, long long);
#define __builtin_trap() __debugbreak()
unsigned __int64 __umulh(unsigned __int64, unsigned __int64);
__int64 __mulh(__int64, __int64);
static __inline int64_t __mulhsu(int64_t a, uint64_t b) { uint64_t h = __umulh((uint64_t)a, b); if (a < 0) h -= b; return (int64_t)h; }
static __inline __int64 __bsr_(unsigned __int64 x) { int n = 63; while (n > 0 && !(x >> n)) n--; return n; }
#define __bsr(x) __bsr_(sizeof(x) <= 4 ? (unsigned)(x) : (unsigned __int64)(x))
#define __isunordered(a, b) ((a) != (a) || (b) != (b))
#define __halt() __debugbreak()
#define __stos1(d, v, n) __stosb((unsigned char*)(d), (unsigned char)(v), (size_t)(n))
#define __stos2(d, v, n) __stosw((unsigned short*)(d), (unsigned short)(v), (size_t)(n))
#define __stos4(d, v, n) __stosd((unsigned long*)(d), (unsigned long)(v), (size_t)(n))
#define __stos8(d, v, n) __stosq((unsigned __int64*)(d), (unsigned __int64)(v), (size_t)(n))
#define __movs1(d, s, n) __movsb((unsigned char*)(d), (unsigned char*)(s), (size_t)(n))
#define __movs2(d, s, n) __movsw((unsigned short*)(d), (unsigned short*)(s), (size_t)(n))
#define __movs4(d, s, n) __movsd((unsigned long*)(d), (unsigned long*)(s), (size_t)(n))
#define __movs8(d, s, n) __movsq((unsigned __int64*)(d), (unsigned __int64*)(s), (size_t)(n))
void __stosb(unsigned char*, unsigned char, size_t);
void __stosw(unsigned short*, unsigned short, size_t);
void __stosd(unsigned long*, unsigned long, size_t);
void __stosq(unsigned __int64*, unsigned __int64, size_t);
void __movsb(unsigned char*, unsigned char const*, size_t);
void __movsw(unsigned short*, unsigned short const*, size_t);
void __movsd(unsigned long*, unsigned long const*, size_t);
void __movsq(unsigned __int64*, unsigned __int64 const*, size_t);
unsigned __int64 __readfsqword(unsigned long);
#define __breakpoint(n) __debugbreak()
#define __builtin_unreachable() __assume(0)
#define __builtin_va_list char *
#define __builtin_inf() (1e300 * 1e300)
#define __builtin_nan(s) (__builtin_inf() * 0.0)
#define __builtin_fabs(x) ((x) < 0 ? -(x) : (x))
#define __builtin_fabsf(x) ((x) < 0 ? -(x) : (x))
double sqrt(double);
#define __builtin_sqrt(x) sqrt(x)
double floor(double);
double ceil(double);
#define __builtin_floor(x) floor(x)
#define __builtin_ceil(x) ceil(x)
#define __builtin_sqrtf(x) ((float)sqrt((double)(x)))
#define __builtin_floorf(x) ((float)floor((double)(x)))
#define __builtin_ceilf(x) ((float)ceil((double)(x)))
#define __builtin_trunc(x) ((x) < 0 ? ceil(x) : floor(x))
#define __builtin_truncf(x) ((float)((x) < 0 ? ceil((double)(x)) : floor((double)(x))))
#define __builtin_fmax(x, y) ((x) != (x) ? (y) : (y) != (y) ? (x) : (x) > (y) ? (x) : (y))
#define __builtin_fmin(x, y) ((x) != (x) ? (y) : (y) != (y) ? (x) : (x) < (y) ? (x) : (y))
#define __builtin_fmaxf(x, y) ((float)__builtin_fmax(x, y))
#define __builtin_fminf(x, y) ((float)__builtin_fmin(x, y))
#define __builtin_bswap16(x) _byteswap_ushort(x)
#define __builtin_bswap32(x) _byteswap_ulong(x)
#define __builtin_bswap64(x) _byteswap_uint64(x)
long _InterlockedExchange(long volatile *, long);
short _InterlockedExchange16(short volatile *, short);
char _InterlockedExchange8(char volatile *, char);
long _InterlockedExchangeAdd(long volatile *, long);
short _InterlockedExchangeAdd16(short volatile *, short);
char _InterlockedExchangeAdd8(char volatile *, char);
long _InterlockedCompareExchange(long volatile *, long, long);
short _InterlockedCompareExchange16(short volatile *, short, short);
char _InterlockedCompareExchange8(char volatile *, char, char);
static __inline long long __xchg64_(volatile long long *p, long long v) { long long o; do { o = *p; } while (_InterlockedCompareExchange64(p, v, o) != o); return o; }
static __inline long long __xadd64_(volatile long long *p, long long v) { long long o; do { o = *p; } while (_InterlockedCompareExchange64(p, o + v, o) != o); return o; }
#define __atomic_exchange_n(p, v, ...) (sizeof(*(p)) == 1 ? (long long)_InterlockedExchange8((volatile char *)(p), (char)(v)) : sizeof(*(p)) == 2 ? (long long)_InterlockedExchange16((volatile short *)(p), (short)(v)) : sizeof(*(p)) == 4 ? (long long)_InterlockedExchange((volatile long *)(p), (long)(v)) : __xchg64_((volatile long long *)(p), (long long)(v)))
#define __atomic_fetch_add(p, v, ...) (sizeof(*(p)) == 1 ? (long long)_InterlockedExchangeAdd8((volatile char *)(p), (char)(v)) : sizeof(*(p)) == 2 ? (long long)_InterlockedExchangeAdd16((volatile short *)(p), (short)(v)) : sizeof(*(p)) == 4 ? (long long)_InterlockedExchangeAdd((volatile long *)(p), (long)(v)) : __xadd64_((volatile long long *)(p), (long long)(v)))
#define __sync_val_compare_and_swap(p, o, n) (sizeof(*(p)) == 1 ? (long long)_InterlockedCompareExchange8((volatile char *)(p), (char)(n), (char)(o)) : sizeof(*(p)) == 2 ? (long long)_InterlockedCompareExchange16((volatile short *)(p), (short)(n), (short)(o)) : sizeof(*(p)) == 4 ? (long long)_InterlockedCompareExchange((volatile long *)(p), (long)(n), (long)(o)) : _InterlockedCompareExchange64((volatile long long *)(p), (long long)(n), (long long)(o)))
static __inline int __builtin_popcountll(unsigned long long x) { int n = 0; while (x) { x &= x - 1; n++; } return n; }
static __inline int __builtin_popcount(unsigned int x) { return __builtin_popcountll(x); }
static __inline int __builtin_clzll(unsigned long long x) { int n = 0; while (!(x >> 63)) { x <<= 1; n++; } return n; }
static __inline int __builtin_clz(unsigned int x) { return __builtin_clzll((unsigned long long)x << 32); }
static __inline int __builtin_ctzll(unsigned long long x) { int n = 0; while (!(x & 1)) { x >>= 1; n++; } return n; }
static __inline int __builtin_ctz(unsigned int x) { return __builtin_ctzll(x); }
static __inline int __builtin_parity(unsigned int x) { x ^= x >> 16; x ^= x >> 8; x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }
static __inline int __mulo_s(int64_t a, int64_t b, int64_t *p) { *p = (int64_t)((uint64_t)a * (uint64_t)b); return __mulh(a, b) != (*p >> 63); }
static __inline int __mulo_u(uint64_t a, uint64_t b, uint64_t *p) { *p = a * b; return __umulh(a, b) != 0; }
#define __builtin_mul_overflow(a, b, p) _Generic((p), int64_t *: __mulo_s, default: __mulo_u)(a, b, p)
static __inline __m128 __vec_u64x2(uint64_t lo, uint64_t hi) { __m128 v; v.i64[0] = (int64_t)lo; v.i64[1] = (int64_t)hi; return v; }
static __inline __m128 __vec_ones(void) { __m128 v; v.i64[0] = -1; v.i64[1] = -1; return v; }
static __inline __m128 __vec_set_hi64(__m128 v, uint64_t hi) { v.i64[1] = (int64_t)hi; return v; }
static __inline uint64_t __hi_u64(__m128 x) { return (uint64_t)x.i64[1]; }
/* The SSE control register (`stmxcsr`, `ldmxcsr`). */
unsigned int _mm_getcsr(void);
void _mm_setcsr(unsigned int);
#define __getmxcsr() _mm_getcsr()
#define __setmxcsr(v) _mm_setcsr(v)
/* The x87 unit's status and control words (`fnstsw`, `fnstcw`, `fldcw`, */
/* `fnclex`), AArch64's FPCR and FPSR: 32-bit MSVC's inline asm, ARM64 */
/* MSVC's `_ReadStatusReg`; x64 MSVC has no inline asm. */
#if defined(__clang__) && (defined(__i386__) || defined(__x86_64__))
static __inline unsigned short __x87_getsw(void) { unsigned short v; __asm__ volatile("fnstsw %0" : "=m"(v)); return v; }
static __inline unsigned short __x87_getcw(void) { unsigned short v; __asm__ volatile("fnstcw %0" : "=m"(v)); return v; }
static __inline void __x87_setcw(unsigned short v) { __asm__ volatile("fldcw %0" : : "m"(v)); }
static __inline void __x87_clex(void) { __asm__ volatile("fnclex"); }
#elif defined(_M_IX86)
static __inline unsigned short __x87_getsw(void) { unsigned short v; __asm { fnstsw v } return v; }
static __inline unsigned short __x87_getcw(void) { unsigned short v; __asm { fnstcw v } return v; }
static __inline void __x87_setcw(unsigned short v) { __asm { fldcw v } }
static __inline void __x87_clex(void) { __asm { fnclex } }
#elif defined(_M_X64)
#define __x87_getsw() (__debugbreak(), (unsigned short)0)
#define __x87_getcw() (__debugbreak(), (unsigned short)0)
#define __x87_setcw(v) (__debugbreak(), (void)(v))
#define __x87_clex() __debugbreak()
#endif
/* `cpuid` and `xgetbv`: GNU inline asm for clang, MSVC's intrinsics. */
#if defined(__clang__) && (defined(__i386__) || defined(__x86_64__))
static __inline uint64_t __cpuid_ab(uint64_t l, uint64_t s) { uint32_t a, b, c, d; __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"((uint32_t)l), "c"((uint32_t)s)); return (uint64_t)b << 32 | a; }
static __inline uint64_t __cpuid_cd(uint64_t l, uint64_t s) { uint32_t a, b, c, d; __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"((uint32_t)l), "c"((uint32_t)s)); return (uint64_t)d << 32 | c; }
static __inline uint64_t __xgetbv(uint64_t c) { uint32_t a, d; __asm__ volatile("xgetbv" : "=a"(a), "=d"(d) : "c"((uint32_t)c)); return (uint64_t)d << 32 | a; }
#elif defined(_M_IX86) || defined(_M_X64)
void __cpuidex(int[4], int, int);
unsigned __int64 _xgetbv(unsigned int);
static __inline uint64_t __cpuid_ab(uint64_t l, uint64_t s) { int r[4]; __cpuidex(r, (int)l, (int)s); return (uint64_t)(uint32_t)r[1] << 32 | (uint32_t)r[0]; }
static __inline uint64_t __cpuid_cd(uint64_t l, uint64_t s) { int r[4]; __cpuidex(r, (int)l, (int)s); return (uint64_t)(uint32_t)r[3] << 32 | (uint32_t)r[2]; }
#define __xgetbv(c) ((uint64_t)_xgetbv((unsigned int)(c)))
#endif
#if defined(__clang__) && defined(__aarch64__)
static __inline uint64_t __getfpcr(void) { uint64_t v; __asm__ volatile("mrs %0, fpcr" : "=r"(v)); return v; }
static __inline uint64_t __getfpsr(void) { uint64_t v; __asm__ volatile("mrs %0, fpsr" : "=r"(v)); return v; }
static __inline void __setfpcr(uint64_t v) { __asm__ volatile("msr fpcr, %0" : : "r"(v)); }
static __inline void __setfpsr(uint64_t v) { __asm__ volatile("msr fpsr, %0" : : "r"(v)); }
#elif defined(_M_ARM64)
__int64 _ReadStatusReg(int);
void _WriteStatusReg(int, __int64);
#define __getfpcr() ((uint64_t)_ReadStatusReg(0x5A20))
#define __getfpsr() ((uint64_t)_ReadStatusReg(0x5A21))
#define __setfpcr(v) _WriteStatusReg(0x5A20, (__int64)(v))
#define __setfpsr(v) _WriteStatusReg(0x5A21, (__int64)(v))
#endif
"#;

/// The C the decompiler writes (GNU C) as MSVC takes it.
/// The name a helper's line defines: `static __inline int f(` or
/// `#define f(` (`f`).
fn helper_name(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let head = if let Some(r) = t.strip_prefix("#define ") {
        r
    } else if t.starts_with("static __inline ") || t.starts_with("static inline ") {
        let (h, _) = t.split_once('(')?;
        h.rsplit([' ', '*']).next()?
    } else {
        return None;
    };
    let n = head.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
    (!n.is_empty()).then_some(n)
}

/// An MSVC intrinsic's own prototype, for the ones the decompiled code
/// calls (`__readfsdword(0)`, `__writefsdword(0, p)`, `__readgsqword(48)`).
fn msvc_intrinsic(name: &str) -> Option<&'static str> {
    Some(match name {
        "__readfsbyte" => "unsigned char __readfsbyte(unsigned long);",
        "__readfsword" => "unsigned short __readfsword(unsigned long);",
        "__readfsdword" => "unsigned long __readfsdword(unsigned long);",
        "__readfsqword" => "unsigned __int64 __readfsqword(unsigned long);",
        "__writefsbyte" => "void __writefsbyte(unsigned long, unsigned char);",
        "__writefsword" => "void __writefsword(unsigned long, unsigned short);",
        "__writefsdword" => "void __writefsdword(unsigned long, unsigned long);",
        "__writefsqword" => "void __writefsqword(unsigned long, unsigned __int64);",
        "__readgsbyte" => "unsigned char __readgsbyte(unsigned long);",
        "__readgsword" => "unsigned short __readgsword(unsigned long);",
        "__readgsdword" => "unsigned long __readgsdword(unsigned long);",
        "__readgsqword" => "unsigned __int64 __readgsqword(unsigned long);",
        "__writegsbyte" => "void __writegsbyte(unsigned long, unsigned char);",
        "__writegsword" => "void __writegsword(unsigned long, unsigned short);",
        "__writegsdword" => "void __writegsdword(unsigned long, unsigned long);",
        "__writegsqword" => "void __writegsqword(unsigned long, unsigned __int64);",
        "__readx18byte" => "unsigned char __readx18byte(unsigned long);",
        "__readx18word" => "unsigned short __readx18word(unsigned long);",
        "__readx18dword" => "unsigned long __readx18dword(unsigned long);",
        "__readx18qword" => "unsigned __int64 __readx18qword(unsigned long);",
        "__debugbreak" => "void __debugbreak(void);",
        "__fastfail" => "__declspec(noreturn) void __fastfail(unsigned int);",
        "__rdtsc" => "unsigned __int64 __rdtsc(void);",
        "__halt" => "void __halt(void);",
        "__nop" => "void __nop(void);",
        "__int2c" => "void __int2c(void);",
        "_ReturnAddress" => "void* _ReturnAddress(void);",
        "_AddressOfReturnAddress" => "void* _AddressOfReturnAddress(void);",
        "__getcallerseflags" => "unsigned int __getcallerseflags(void);",
        "_mm_pause" => "void _mm_pause(void);",
        _ => return None,
    })
}

/// GCC's thiscall (`this` in ecx, the rest on the stack, taken off by the
/// callee) as MSVC's C can write it: MSVC takes `__thiscall` only on C++
/// members, so fastcall (ecx, edx, the rest on the stack, taken off by the
/// callee) with an unused second argument for edx: in each declaration and
/// definition with a parameter list a parameter after the first, in each
/// call a 0 after the first argument (`f(p, 1)` is `f(p, 0, 1)`).
fn thiscall_as_fastcall(unit: &str) -> String {
    const ATTR: &str = "__attribute__((thiscall)) ";
    if !unit.contains(ATTR) || crate::switches::on("KIRE_MSVC_THISCALL_OFF") {
        return unit.to_string();
    }
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    // The functions declared so: the name after the attribute.
    let mut names: Vec<String> = Vec::new();
    let mut at = 0;
    while let Some(i) = unit[at..].find(ATTR) {
        let start = at + i + ATTR.len();
        let n: String = unit[start..].bytes().take_while(|&c| ident(c)).map(char::from).collect();
        if !n.is_empty() && !names.contains(&n) {
            names.push(n);
        }
        at = start;
    }
    let text = unit.replace(ATTR, "__fastcall ");
    let b = text.as_bytes();
    let mut inserts: Vec<(usize, &str)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        // (Comments and strings as they are.)
        if text[i..].starts_with("//") {
            i = text[i..].find('\n').map_or(b.len(), |e| i + e);
            continue;
        }
        if text[i..].starts_with("/*") {
            i = text[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2);
            continue;
        }
        if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if !ident(c) || (i > 0 && ident(b[i - 1])) {
            i += 1;
            continue;
        }
        let e = i + b[i..].iter().take_while(|&&c| ident(c)).count();
        let word = &text[i..e];
        // (Not a member of that name, a vtable struct's method called
        // through it: `p->vptr->Value(p)`, change 850.)
        let member = text[..i].ends_with("->") || text[..i].ends_with('.');
        if !names.iter().any(|n| n == word) || b.get(e) != Some(&b'(') || member {
            i = e;
            continue;
        }
        // The arguments (or parameters): the first's end at depth 1, the
        // closing parenthesis.
        let mut depth = 0;
        let mut first_end: Option<usize> = None;
        let mut close = None;
        let mut k = e;
        while k < b.len() {
            match b[k] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                b',' if depth == 1 && first_end.is_none() => first_end = Some(k),
                b'"' | b'\'' => {
                    let q = b[k];
                    k += 1;
                    while k < b.len() && b[k] != q {
                        if b[k] == b'\\' {
                            k += 1;
                        }
                        k += 1;
                    }
                }
                _ => {}
            }
            k += 1;
        }
        let Some(close) = close else {
            i = e;
            continue;
        };
        let inner = text[e + 1..close].trim();
        // A declaration's or definition's parameters: a type before the
        // name (`int32_t __fastcall f(`) rather than an expression's
        // operator.
        let decl = text[..i].trim_end().ends_with("__fastcall");
        if decl {
            if !(inner.is_empty() || inner == "void") {
                inserts.push((first_end.unwrap_or(close), ", int __edx_"));
            }
        } else if inner.is_empty() {
            inserts.push((e + 1, "0, 0"));
        } else {
            inserts.push((first_end.unwrap_or(close), ", 0"));
        }
        // (On into the arguments: calls in them too.)
        i = e + 1;
    }
    // (In order of place: a call in another's first argument comes before
    // the 0 that one gets, `f(g(x), y)`.)
    inserts.sort_by_key(|x| x.0);
    let mut out = String::with_capacity(text.len() + 8 * inserts.len());
    let mut last = 0;
    for (at, ins) in inserts {
        out.push_str(&text[last..at]);
        out.push_str(ins);
        last = at;
    }
    out.push_str(&text[last..]);
    out
}

/// Structs MSVC's own headers (`corecrt.h`, through `<stddef.h>`) define,
/// which a PDB's types of the run-time's functions bring too: their
/// bodies left out (`typedef struct X X;` again is allowed), the headers'
/// the same layout (change 467: "'__crt_locale_data_public': 'struct'
/// type redefinition" in each of the run-time's functions using them).
const CRT_HEADER_STRUCTS: &[&str] = &["__crt_locale_data_public", "__crt_locale_pointers", "_Mbstatet"];

fn without_crt_structs(unit: &str) -> String {
    if crate::switches::on("KIRE_MSVC_CRT_STRUCTS_KEPT")
        || !CRT_HEADER_STRUCTS.iter().any(|n| unit.contains(&format!("struct {n} {{")))
    {
        return unit.to_string();
    }
    let mut out = String::with_capacity(unit.len());
    let mut depth: Option<i32> = None;
    for line in unit.split_inclusive('\n') {
        if let Some(d) = depth.as_mut() {
            *d += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            if *d <= 0 {
                depth = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("struct ")
            && let Some(name) = rest.strip_suffix(" {\n").or_else(|| rest.strip_suffix(" {"))
            && CRT_HEADER_STRUCTS.contains(&name)
        {
            depth = Some(1);
            continue;
        }
        out.push_str(line);
    }
    out
}

pub fn to_msvc(unit: &str) -> String {
    let unit = &without_crt_structs(unit);
    let unit = &thiscall_as_fastcall(unit);
    let mut out: Vec<String> = Vec::new();
    let mut helpers_done = false;
    // GNU C's 128-bit helpers (`#ifdef __SIZEOF_INT128__` ... `#endif`).
    let mut in_int128 = false;
    // The lane helpers (`__vcp`, `__nv`) out.
    let mut lanes_done = false;
    // The lane helpers' lines already written: the unit's own copy (GCC's
    // units carry them for the intrinsics only they define, `movemask`)
    // and a definition written again from its `#define` are left out
    // (`__s_mm_movemask_epi8` twice, the lane helpers after their first
    // use: no x64 CRT `strchr` compiled, 389).
    let mut lane_lines: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut in_header = false;
    // Bit-fields as GCC lays them out in a packed struct (the bytes their
    // bits take) and MSVC (a whole `unsigned int` for each run, even
    // packed): the padding after a run less what MSVC adds. SQLite's
    // `sqlite3InitInfo`, three bits and three bytes of padding: 4 bytes too
    // many, every member of `sqlite3` after it 4 bytes off (`nStatement`
    // at 512, the PDB's 508). Change 544, `KIRE_MSVC_BITFIELD_PAD_OFF`.
    let mut bit_run: Option<(u32, u32)> = None; // (bits, unit bytes)
    let bit_pads = !crate::switches::on("KIRE_MSVC_BITFIELD_PAD_OFF");
    let mut lines_in = unit.lines().map(|l| l.to_string()).collect::<Vec<String>>();
    if bit_pads {
        for i in 0..lines_in.len() {
            let t = lines_in[i].trim();
            let bf = t
                .strip_suffix(';')
                .and_then(|d| d.rsplit_once(':'))
                .and_then(|(ty, n)| {
                    let n: u32 = n.trim().parse().ok()?;
                    let unit = if ty.trim_start().starts_with("unsigned long long") {
                        8
                    } else if ty.trim_start().starts_with("unsigned int") {
                        4
                    } else {
                        return None;
                    };
                    Some((n, unit))
                });
            match (bf, bit_run) {
                (Some((n, u)), Some((b, ru))) if ru == u => bit_run = Some((b + n, u)),
                (Some((n, u)), _) => bit_run = Some((n, u)),
                (None, Some((b, u))) => {
                    bit_run = None;
                    let gcc = b.div_ceil(8);
                    let msvc = u * b.div_ceil(u * 8);
                    let extra = msvc.saturating_sub(gcc);
                    if extra > 0
                        && let Some(rest) = t.strip_prefix("uint8_t _pad")
                        && let Some((name, k)) = rest.split_once('[')
                        && let Some(k) = k.strip_suffix("];").and_then(|k| k.parse::<u32>().ok())
                        && k >= extra
                    {
                        let ind = &lines_in[i][..lines_in[i].len() - lines_in[i].trim_start().len()];
                        lines_in[i] = if k == extra {
                            String::new()
                        } else {
                            format!("{ind}uint8_t _pad{name}[{}];", k - extra)
                        };
                    }
                }
                (None, None) => {}
            }
        }
    }
    for line in lines_in.iter().map(|l| l.as_str()) {
        let t = line.trim_start();
        let base = crate::decompile::neon::BASE.trim_end();
        let lane = helper_name(t);
        let lane_helper = lane.is_some_and(|n| {
            n.starts_with("__s_mm_")
                || n.starts_with("__s_mm256_")
                || base.lines().any(|l| helper_name(l) == Some(n))
        });
        if let Some(n) = lane.filter(|_| lane_helper) {
            if !lanes_done {
                lane_lines.extend(base.lines().filter_map(helper_name).map(String::from));
                out.push(base.to_string());
                lanes_done = true;
            }
            if lane_lines.insert(n.to_string()) {
                out.push(line.to_string());
            }
            continue;
        }
        if t.starts_with("#ifdef __SIZEOF_INT128__")
            || t.starts_with("#if defined(__x86_64__)")
            || t.starts_with("#if defined(__aarch64__)")
        {
            in_int128 = true;
            continue;
        }
        if in_int128 {
            in_int128 = t != "#endif";
            continue;
        }
        // GCC's vector types and the helpers on them, its pragmas (and the
        // includes before them: MSVC's helpers first, before any of the
        // preamble's own, which a unit may hold only some of; change 496).
        if t == "#include <stdbool.h>"
            || (t.starts_with("typedef") && t.contains("vector_size"))
            || t.starts_with("#define __bits_")
            || t.starts_with("#define __as_vec")
            || t.starts_with("#define __isunordered")
            || t.starts_with("#define __halt")
            || (t.starts_with("static inline")
                && (t.contains("__vec_")
                    || t.contains("__lo_")
                    || t.contains("__hi_u64")
                    || t.contains("__umulh")
                    || t.contains("__stos")
                    || t.contains("__movs")
                    || t.contains("__readfs")
                    || t.contains("__writefs")
                    || t.contains("__mulh")
                    || t.contains("__bsr")
                    || t.contains("__rol")
                    || t.contains("__ror")
                    || t.contains("__bits_")))
            || t.starts_with("#pragma GCC")
        {
            if !helpers_done {
                // (Their types first: another decompiler's preamble, with a
                // `#pragma GCC` of its own, can come before the includes.)
                out.push(
                    "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>".to_string(),
                );
                out.push(MSVC_HELPERS.trim_end().to_string());
                helpers_done = true;
            }
            continue;
        }
        // MSVC's intrinsics declared as functions not otherwise declared
        // (`int64_t __writefsdword();`): cl stops with an internal compiler
        // error on a call to one so declared (32-bit x86's SEH frames,
        // `__writefsdword(0, var_14)`: 94 functions of the MSVC corpus, 412);
        // their own prototypes instead (`KIRE_MSVC_INTRINSIC_PROTOS_OFF`:
        // as before).
        if let Some(name) = t.strip_prefix("int64_t ").and_then(|r| r.strip_suffix("();"))
            && let Some(proto) = msvc_intrinsic(name)
            && !crate::switches::on("KIRE_MSVC_INTRINSIC_PROTOS_OFF")
        {
            out.push(proto.to_string());
            continue;
        }
        // (One the preamble has as a macro, `#define __breakpoint(n)
        // __debugbreak()`: its declaration had become another of
        // `__debugbreak`, which C++ refuses. Change 1089.)
        if let Some(name) = t.strip_prefix("int64_t ").and_then(|r| r.strip_suffix("();").or_else(|| r.strip_suffix("(...);")))
            && MSVC_HELPERS.contains(&format!("#define {name}("))
        {
            continue;
        }
        // ARM's `rbit` is an intrinsic of MSVC for ARM64, which can't be
        // defined again ("intrinsic function, cannot be defined": every
        // unit lost, 381): its own there, the prelude's elsewhere.
        if t.starts_with("static inline uint32_t __rbit(") {
            out.push(format!(
                "#if defined(_M_ARM64)\nunsigned int __rbit(unsigned int);\n#else\n{line}\n#endif"
            ));
            continue;
        }
        // Inline assembly: MSVC has none for x64 or ARM64, and its x86
        // syntax isn't GCC's: what can't be said in C stops there.
        if let Some(rest) = t.strip_prefix("__asm(\"")
            && let Some(text) = rest.strip_suffix("\");")
        {
            let indent = &line[..line.len() - t.len()];
            out.push(format!(
                "{indent}__debugbreak(); /* asm: {} */",
                text.replace("*/", "* /")
            ));
            continue;
        }
        // GNU C's SSE/AVX intrinsics: MSVC's own take its `__m128i`/`__m256i`,
        // not the code's `__m128`/`__m256`; lane by lane instead.
        if let Some((prefix, rest)) = t
            .strip_prefix("#define _mm_")
            .or_else(|| t.strip_prefix("__m128 _mm_").filter(|r| r.ends_with("();")))
            .map(|r| ("_mm_", r))
            .or_else(|| {
                t.strip_prefix("#define _mm256_")
                    .or_else(|| t.strip_prefix("__m256 _mm256_").filter(|r| r.ends_with("();")))
                    .map(|r| ("_mm256_", r))
            })
            && let Some((name, _)) = rest.split_once('(')
        {
            let full = format!("{prefix}{name}");
            match crate::decompile::neon::sse(&full) {
                Some(d) => {
                    if !lanes_done {
                        lane_lines.extend(base.lines().filter_map(helper_name).map(String::from));
                        out.push(base.to_string());
                    }
                    lanes_done = true;
                    let fresh: Vec<&str> = d
                        .lines()
                        .filter(|l| helper_name(l).is_none_or(|n| lane_lines.insert(n.to_string())))
                        .collect();
                    if !fresh.is_empty() {
                        out.push(fresh.join("\n"));
                    }
                }
                None => {
                    let ret = if crate::decompile::neon::sse_scalar(&full) {
                        "int"
                    } else if prefix == "_mm256_" {
                        "__m256"
                    } else {
                        "__m128"
                    };
                    out.push(format!("{ret} {full}();"));
                }
            }
            continue;
        }
        // (The header's comment, over several lines: all of it.)
        if in_header {
            in_header = !line.contains("*/");
            continue;
        }
        if line.starts_with("/* Decompiled by Kire") {
            out.push(if crate::decompile::emit::is_cpp(unit) {
                "/* Decompiled by Kire: C that compiles as C++ (MSVC: cl /TP /EHs /EHc-: a C++ try/catch; the functions keep C's names and linkage). */"
            } else {
                "/* Decompiled by Kire: C that compiles (MSVC: cl /std:c11). */"
            }
            .into());
            in_header = !line.contains("*/");
            continue;
        }
        // `} __attribute__((packed, aligned(8)));` closes a struct laid
        // out by hand: #pragma pack around it, the alignment declared.
        // (`gcc_struct`, bit-fields as GCC lays them out, has no MSVC
        // spelling: left out, as before it.)
        let line_owned = line.replace("), gcc_struct));", ")));");
        let line = line_owned.as_str();
        if let Some(rest) = line.strip_prefix("} __attribute__((packed, aligned(")
            && let Some(n) = rest.strip_suffix(")));")
        {
            if let Some(open) = out.iter().rposition(|l| {
                (l.starts_with("struct ") || l.starts_with("union ")) && l.ends_with('{')
            }) {
                let head = out[open].clone();
                let (kw, name) = head.split_once(' ').unwrap_or(("struct", &head));
                out[open] = format!("#pragma pack(push, 1)\n{kw} __declspec(align({n})) {name}");
            }
            out.push("};\n#pragma pack(pop)".into());
            continue;
        }
        // A function that doesn't return: MSVC's spelling (the compiler
        // then knows, and so does difftest, which reads it from here).
        // Anything else GCC's: dropped.
        let mut l = line
            .replace("__attribute__((noreturn))", "__declspec(noreturn)")
            .replace("__attribute__((fastcall)) ", "__fastcall ")
            .replace("__attribute__((stdcall)) ", "__stdcall ");
        while let Some(i) = l.find("__attribute__((") {
            let mut depth = 0;
            let mut end = l.len();
            for (k, c) in l[i..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i + k + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            l.replace_range(i..end, "");
        }
        // A member of no size (`uint8_t data[0]`): MSVC has none; the
        // layout is the same without it.
        // (A declaration: a type and a name, `uint8_t data[0];`, not a
        // statement such as `return names[0];`.)
        let decl0 = l.trim().strip_suffix("[0];").is_some_and(|d| {
            let w: Vec<&str> = d.split_whitespace().collect();
            w.len() >= 2
                && w[0] != "return"
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*' || c == ' ')
        });
        if decl0 && l.starts_with("    ") {
            continue;
        }
        // A label right before a `}`: C (and MSVC) wants a statement after
        // it.
        if l.trim() == "}"
            && let Some(prev) = out.last_mut()
            && prev.trim_end().ends_with(':')
            && (prev.trim_start().starts_with("L_") || prev.trim() == "default:")
        {
            prev.push(';');
        }
        out.push(l);
    }
    let mut s = out.join("\n");
    s.push('\n');
    // MSVC's own helpers: those the unit uses (change 496,
    // `KIRE_ALL_HELPERS`), as the GNU preamble's.
    let h = MSVC_HELPERS.trim_end();
    if !crate::switches::on("KIRE_ALL_HELPERS")
        && s.contains("\n/* Functions */")
        && let Some(i) = s.find(h)
    {
        let rest = format!("{}{}", &s[..i], &s[i + h.len()..]);
        let kept = crate::decompile::emit::used_only(h, &rest);
        s.replace_range(i..i + h.len(), kept.trim_end());
    }
    if !crate::switches::on("KIRE_MSVC_PRAGMA_FUNCTION_OFF") {
        s = intrinsics_defined(&s);
    }
    let cpp = crate::decompile::emit::is_cpp(unit);
    s = compound_literals(&s, cpp);
    if cpp { overloads(&s) } else { s }
}

/// `(T){...}` as MSVC takes it: in C one of nothing has a 0 in it, `(T){0}`
/// ("syntax error: '}'"), and in C++ it is `T{...}` ("a parenthesized type
/// followed by an initializer list is a non-standard explicit type
/// conversion"). Change 1089, `KIRE_COMPOUND_LITERALS_AS_GNU`.
fn compound_literals(s: &str, cpp: bool) -> String {
    if !s.contains("){") || crate::switches::on("KIRE_COMPOUND_LITERALS_AS_GNU") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut from = 0;
    for (i, _) in s.match_indices("){") {
        let Some(open) = s[from..i].rfind('(').map(|k| from + k) else { continue };
        let name = &s[open + 1..i];
        let bare = name.strip_prefix("struct ").unwrap_or(name);
        if bare.is_empty() || !bare.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            continue;
        }
        if cpp {
            out.push_str(&s[from..open]);
            out.push_str(bare);
            out.push('{');
        } else {
            out.push_str(&s[from..i + 2]);
            if s[i + 2..].starts_with('}') {
                out.push('0');
            }
        }
        from = i + 2;
    }
    out.push_str(&s[from..]);
    out
}

/// The preamble's helpers chosen by type, `_Generic((x), __m128: f,
/// default: g)(x)`, as functions of one name: C++ has no `_Generic`.
/// Change 1089.
fn overloads(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for l in s.split_inclusive('\n') {
        let parts = l.strip_prefix("#define ").and_then(|r| {
            let (name, r) = r.split_once("(x) _Generic((x), ")?;
            Some((name, r.trim_end().strip_suffix(")(x)")?))
        });
        let Some((name, ways)) = parts else {
            out.push_str(l);
            continue;
        };
        for way in ways.split(", ") {
            let Some((ty, f)) = way.split_once(": ") else { continue };
            // (Any other, a pointer too, as the whole number it is.)
            let whole = f.ends_with("_i") || f.contains("_i64") || f.contains("_i32");
            out.push_str(&match ty {
                "default" if whole => format!("template <class T> static inline auto {name}(T x) {{ return {f}((int64_t)x); }}\n"),
                "default" => format!("template <class T> static inline auto {name}(T x) {{ return {f}(x); }}\n"),
                ty => format!("static inline auto {name}({ty} x) {{ return {f}(x); }}\n"),
            });
        }
    }
    out
}

/// The C library's functions cl makes intrinsics of (with /O2, and on
/// ARM64 more of them): a unit defining one, the C runtime's own `strlen`
/// or `log10`, stopped at C2169 "intrinsic function, cannot be defined"
/// (219 of the 642 library first errors in the MSVC run at 924).
/// `#pragma function(name)` before the definition has cl call it instead,
/// as the C runtime's sources do. (Not the compiler's own, `__copysign`
/// and `_InterlockedAdd`, which are only intrinsics.)
const CL_INTRINSIC_FUNCTIONS: &[&str] = &[
    "abs", "labs", "llabs", "_abs64", "fabs", "fabsf", "acos", "acosf", "asin", "asinf", "atan", "atanf",
    "atan2", "atan2f", "ceil", "ceilf", "cos", "cosf", "cosh", "coshf", "exp", "expf", "floor", "floorf",
    "fmod", "fmodf", "log", "logf", "log10", "log10f", "pow", "powf", "sin", "sinf", "sinh", "sinhf",
    "sqrt", "sqrtf", "tan", "tanf", "tanh", "tanhf", "_dclass", "_fdclass", "_dsign", "_fdsign", "memchr",
    "memcmp", "memcpy", "memmove", "memset", "strcat", "strchr", "strcmp", "strcpy", "strlen", "strncat",
    "strncmp", "strncpy", "_strset", "wcscat", "wcschr", "wcscmp", "wcscpy", "wcslen", "wcsncat",
    "wcsncmp", "wcsncpy", "_wcsset", "_rotl", "_rotr", "_lrotl", "_lrotr", "_rotl64", "_rotr64",
];

/// `#pragma function(name)` before each definition of a function cl
/// would take as an intrinsic (`CL_INTRINSIC_FUNCTIONS`). Change 926,
/// `KIRE_MSVC_PRAGMA_FUNCTION_OFF`.
fn intrinsics_defined(unit: &str) -> String {
    let lines: Vec<&str> = unit.lines().collect();
    let mut out = String::with_capacity(unit.len() + 64);
    for (i, l) in lines.iter().enumerate() {
        let defined = lines.get(i + 1).is_some_and(|n| n.trim_end() == "{")
            && !l.starts_with(|c: char| c.is_whitespace() || c == '#' || c == '/')
            && l.trim_end().ends_with(')');
        if defined
            && let Some(head) = l.split('(').next()
            && let Some(name) = head.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).rfind(|w| !w.is_empty())
            && CL_INTRINSIC_FUNCTIONS.contains(&name)
        {
            out.push_str(&format!("#pragma function({name})\n"));
        }
        out.push_str(l);
        out.push('\n');
    }
    if !unit.ends_with('\n') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Compiling
// ---------------------------------------------------------------------------

/// Where to compile: on this machine, or on a compile server.
pub enum Via {
    Local,
    Server(super::compile::CompileServer),
}

/// What a compilation made: the object file, or the compiler's messages.
type Made = Result<Vec<u8>, String>;

/// Functions taken out of a unit: (name, the compiler's errors in it).
type Dropped = Vec<(String, String)>;

/// A function an object file defines: its address in its section, its
/// code, and what its relocations name (address, symbol).
#[derive(Clone, Debug)]
pub struct ObjFunction {
    pub addr: u64,
    pub code: Vec<u8>,
    pub relocs: Vec<(u64, String)>,
    /// MIPS: big-endian; 32-bit ARM: Thumb code.
    pub big: bool,
    pub thumb: bool,
}

/// The functions an object file defines, by name.
pub type ObjFunctions = HashMap<String, ObjFunction>;

/// An alignment: pairs of indexes, one side missing where the other has
/// an instruction more.
type Rows = Vec<(Option<usize>, Option<usize>)>;

/// One function compiled: the object file and the C compiled, or why not.
type Compiled = Result<(Vec<u8>, String), String>;

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// A C compiler on this machine for the recipe: (program, its options).
fn local_compiler(r: &Recipe) -> Result<(String, Vec<String>), String> {
    let have = |p: &str| {
        std::process::Command::new(p)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let host = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    match r.family.as_str() {
        // (clang for the MSVC ABI instead, where asked: tools/compare scores
        // every tool's C for an MSVC binary with one compiler, as
        // DecompileBench does, where no MSVC is at hand.)
        "msvc" if crate::switches::on("KIRE_MSVC_AS_CLANG") => {
            let triple = match r.arch {
                "x86" => "i686-pc-windows-msvc",
                "arm64" => "aarch64-pc-windows-msvc",
                _ => "x86_64-pc-windows-msvc",
            };
            if !have("clang") {
                return Err("no clang on this machine (KIRE_MSVC_AS_CLANG)".into());
            }
            // (32-bit: SSE2, as MSVC's default `/arch:SSE2`; its intrinsics,
            // `_mm_getcsr`, need it in clang. Change 470.)
            let sse: &[&str] = if r.arch == "x86" { &["-msse2"] } else { &[] };
            Ok((
                "clang".into(),
                [
                    vec![format!("--target={triple}")],
                    sse.iter().map(|s| s.to_string()).collect(),
                ]
                .concat()
                .into_iter()
                .chain([
                    "-fms-extensions".to_string(),
                    "-fms-compatibility".into(),
                    // (Warnings to MSVC, errors to clang: the C written
                    // for MSVC counts on them being warnings.)
                    "-Wno-error=int-conversion".into(),
                    "-Wno-error=incompatible-pointer-types".into(),
                    "-Wno-error=incompatible-function-pointer-types".into(),
                    "-Wno-error=implicit-function-declaration".into(),
                ])
                .collect(),
            ))
        }
        "msvc" => Err("MSVC: this needs a compile server with MSVC (--server)".into()),
        fam => {
            let mut opts = Vec::new();
            // A Windows program built with gcc or clang: MinGW-w64's.
            if r.pe {
                let triple = match r.arch {
                    "x86" => "i686-w64-mingw32",
                    "arm64" => "aarch64-w64-mingw32",
                    _ => "x86_64-w64-mingw32",
                };
                let cross = format!("{triple}-gcc");
                let cc = if fam == "gcc" && have(&cross) {
                    cross
                } else {
                    opts.push(format!("--target={triple}"));
                    "clang".into()
                };
                if !have(&cc) {
                    return Err(format!(
                        "no {cc} on this machine (or give a compile server)"
                    ));
                }
                return Ok((cc, opts));
            }
            // A FreeBSD program: clang for FreeBSD 14 against FreeBSD's
            // headers, where they are at hand (else Linux's, as before
            // change 866: what differs between them doesn't compile).
            // (AArch64's own sysroot, `KIRE_FREEBSD_SYSROOT_ARM64`: its
            // headers differ in the machine's types. Item 7.)
            let sysroot = if r.arch == "arm64" {
                "KIRE_FREEBSD_SYSROOT_ARM64"
            } else {
                "KIRE_FREEBSD_SYSROOT"
            };
            if r.freebsd
                && !crate::switches::on("KIRE_FREEBSD_TARGET_OFF")
                && let Some(root) = crate::switches::var_os(sysroot)
                    .filter(|p| std::path::Path::new(p).join("usr/include").is_dir())
            {
                let triple = match r.arch {
                    "arm64" => "aarch64-unknown-freebsd14",
                    "x86" => "i386-unknown-freebsd14",
                    "arm" => "armv7-unknown-freebsd14-gnueabihf",
                    _ => "x86_64-unknown-freebsd14",
                };
                if !have("clang") {
                    return Err("no clang on this machine (for a FreeBSD program)".into());
                }
                return Ok((
                    "clang".into(),
                    vec![
                        format!("--target={triple}"),
                        format!("--sysroot={}", root.to_string_lossy()),
                    ],
                ));
            }
            let cc = if r.arch == host {
                fam.to_string()
            } else if fam == "gcc" && r.arch == "x86" && host == "x64" {
                opts.push("-m32".into());
                "gcc".into()
            } else {
                let triple = match r.arch {
                    "arm64" => "aarch64-linux-gnu",
                    "x86" => "i686-linux-gnu",
                    "arm" => "arm-linux-gnueabihf",
                    "mips" => "mips-linux-gnu",
                    "mipsel" => "mipsel-linux-gnu",
                    "riscv64" => "riscv64-linux-gnu",
                    "riscv32" => "riscv32-linux-gnu",
                    _ => "x86_64-linux-gnu",
                };
                let cross = format!("{triple}-gcc");
                if fam == "gcc" && have(&cross) {
                    cross
                } else {
                    opts.push(format!("--target={triple}"));
                    // (No C library for it here: clang's own <stdint.h>,
                    // which is all a unit includes, not the host's.)
                    if !std::path::Path::new("/usr").join(triple).join("include").is_dir() {
                        opts.push("-nostdlibinc".into());
                    }
                    "clang".into()
                }
            };
            if !have(&cc) {
                return Err(format!(
                    "no {cc} on this machine (or give a compile server)"
                ));
            }
            Ok((cc, opts))
        }
    }
}

/// What says which compiler compiles, for the compile cache: the recipe,
/// and the local compiler's `--version` (or the compile server's name).
fn compiler_identity(r: &Recipe, via: Option<&str>) -> String {
    // (With the options every compile adds: a change to them is a new
    // compiler.)
    let mut id = format!(
        "{}\n{}\n-w -fno-strict-aliasing -fwrapv\n",
        r.describe(),
        r.flags.join(" ")
    );
    match via {
        // A compile server: the toolchain it compiles with (its id and
        // version as the server lists it), not where the server is (the
        // corpus starts one on a new port each run: every run's key had
        // been new, no MSVC compile ever taken from the cache; change 496).
        Some(s) => match server_toolchain(s, r) {
            Some(t) => id.push_str(&t),
            None => id.push_str(s),
        },
        None => {
            if let Ok((cc, opts)) = local_compiler(r) {
                let v = std::process::Command::new(&cc)
                    .arg("--version")
                    .output()
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string()
                    })
                    .unwrap_or_default();
                id.push_str(&format!("{cc} {} {v}", opts.join(" ")));
            }
        }
    }
    id
}

/// Is it the code the compiler complains of? Not a compiler that failed
/// itself, with no message or `fatal error C1121: call to CryptoAPI failed`:
/// 32 of ARM64 SQLite's functions, in every run after the one time.
fn of_the_code(errors: &str) -> bool {
    errors.contains(": error")
}

/// A unit's compile result from the cache in `dir`, or made by `make` and
/// kept there. (Files named by the SHA-256 of the compiler and the unit;
/// `O` then the source's length, the source and the object, or `E` then
/// the errors.)
fn cached(
    dir: &std::path::Path,
    ident: &str,
    unit: &str,
    make: impl FnOnce() -> Result<(Vec<u8>, String), String>,
) -> Result<(Vec<u8>, String), String> {
    use sha2::{Digest, Sha256};
    const VERSION: &str = "rsobjdump compile cache 1";
    let mut h = Sha256::new();
    h.update(VERSION.as_bytes());
    h.update([0]);
    h.update(ident.as_bytes());
    h.update([0]);
    h.update(unit.as_bytes());
    let key: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let file = dir.join(&key[..2]).join(&key);
    if let Ok(data) = std::fs::read(&file) {
        // (Used now: the corpus's pruning keeps it. Change 496.)
        if let Ok(f) = std::fs::File::options().write(true).open(&file) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
        match data.first() {
            Some(b'O') if data.len() >= 5 => {
                let n = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize;
                if let (Some(src), Some(obj)) = (data.get(5..5 + n), data.get(5 + n..)) {
                    return Ok((obj.to_vec(), String::from_utf8_lossy(src).into_owned()));
                }
            }
            Some(b'E') => {
                let e = String::from_utf8_lossy(&data[1..]);
                if of_the_code(&e) {
                    return Err(e.into_owned());
                }
            }
            _ => {}
        }
    }
    let res = make();
    let mut data = Vec::new();
    match &res {
        Ok((obj, src)) => {
            data.push(b'O');
            data.extend((src.len() as u32).to_le_bytes());
            data.extend(src.as_bytes());
            data.extend(obj);
        }
        // (Not one that may pass another time: a compiler not there.)
        Err(e) if e.starts_with("no ") || e.contains("compile server") || !of_the_code(e) => return res,
        Err(e) => {
            data.push(b'E');
            data.extend(e.as_bytes());
        }
    }
    if let Some(parent) = file.parent()
        && std::fs::create_dir_all(parent).is_ok()
    {
        // (Written whole, then renamed: another thread or run reads all or
        // nothing.)
        let tmp = file.with_extension(format!("tmp{}", std::process::id()));
        if std::fs::write(&tmp, &data).is_ok() {
            let _ = std::fs::rename(&tmp, &file);
        }
    }
    res
}

/// ARM64: the C says which multiplies and adds the binary does as one
/// (`__fused_madd`); the compiler's own choice of others rounds what the
/// binary rounds twice once (Opus' `haar1`). Change 1064.
fn no_fusing(r: &Recipe) -> Option<&'static str> {
    (r.arch == "arm64" && !crate::switches::on("KIRE_ARM64_FMA_IN_TWO")).then_some("-ffp-contract=off")
}

fn compile_local(r: &Recipe, src: &str) -> Result<Made, String> {
    let (cc, mut opts) = local_compiler(r)?;
    let dir = std::env::temp_dir().join(format!(
        "kire-recompile-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // (A C++ `try`/`catch` in it: compiled as C++, change 508.)
    let cpp = crate::decompile::emit::is_cpp(src) && !crate::switches::on("KIRE_CPP_UNITS_OFF");
    let unit_name = if cpp { "unit.cpp" } else { "unit.c" };
    let c = dir.join(unit_name);
    let o = dir.join("unit.o");
    // (clang for MSVC knows MSVC's intrinsics, `__debugbreak`: a callee's
    // declaration `int64_t __debugbreak();` clashes with it, which cl
    // takes.)
    const INTRINSICS: &[&str] = &[
        "__debugbreak",
        "__fastfail",
        "__readgsqword",
        "__readgsdword",
        "__readgsword",
        "__readgsbyte",
        "__readfsqword",
        "__readfsdword",
        "__readfsword",
        "__readfsbyte",
        "__readx18qword",
        "__readx18dword",
        "__readx18word",
        "__readx18byte",
        "__rdtsc",
        "__cpuid",
        "__cpuidex",
        "__halt",
        "__nop",
        "__int2c",
        "_ReturnAddress",
        "_AddressOfReturnAddress",
        "__getcallerseflags",
        "_mm_pause",
    ];
    let src = if r.family == "msvc" {
        src.lines()
            .filter(|l| {
                !INTRINSICS.iter().any(|n| {
                    (l.starts_with("int64_t ") && l[8..].strip_prefix(n) == Some("();"))
                        || msvc_intrinsic(n) == Some(l.trim())
                })
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        src.to_string()
    };
    std::fs::write(&c, &src).map_err(|e| format!("{}: {e}", c.display()))?;
    opts.extend(
        [
            "-c",
            if cpp { "-std=gnu++17" } else { "-std=gnu17" },
            "-w",
            // (Memory read and written as other types than declared,
            // `*(int64_t*)&p->n`, and arithmetic that wraps: as the
            // machine does them.)
            "-fno-strict-aliasing",
            "-fwrapv",
            "-fno-asynchronous-unwind-tables",
            &format!("-O{}", r.optimization),
        ]
        .map(str::to_string),
    );
    // (MSVC's own options aside, for clang standing in for it.)
    if r.family != "msvc" {
        opts.extend(r.flags.iter().cloned());
    }
    opts.extend(no_fusing(r).map(str::to_string));
    if cc.contains("clang") {
        // All the errors at once (the functions with them are taken out).
        opts.push("-ferror-limit=0".into());
    }
    if cpp {
        opts.push("-fexceptions".into());
        if cc.contains("clang") {
            opts.push("-fcxx-exceptions".into());
        } else {
            // (What C takes that C++ doesn't, `int* p = malloc(4)`:
            // warnings for g++.)
            opts.push("-fpermissive".into());
        }
    }
    let res = std::process::Command::new(&cc)
        .current_dir(&dir)
        .args(&opts)
        .args(["-o", "unit.o", unit_name])
        .output()
        .map_err(|e| format!("{cc}: {e}"));
    let made: Result<Made, String> = match res {
        Ok(out) if out.status.success() => std::fs::read(&o)
            .map(Ok)
            .map_err(|e| format!("{}: {e}", o.display())),
        Ok(out) => Ok(Err(String::from_utf8_lossy(&out.stderr).into_owned())),
        Err(e) => Err(e),
    };
    let _ = std::fs::remove_dir_all(&dir);
    made
}

/// The server's toolchain for the recipe: its family and architecture,
/// the version closest to the binary's.
/// The toolchain a compile server would compile `r` with, as it lists it
/// (for the compile cache's key).
fn server_toolchain(s: &str, r: &Recipe) -> Option<String> {
    let spec = super::compile::server_spec(s).ok()?;
    let mut c = super::compile::Client::connect(&spec).ok()?;
    let id = pick_toolchain(&mut c, r).ok()?;
    let (d, _, err) = c.tool("list_toolchains", json!({})).ok()?;
    if err {
        return None;
    }
    let t = d["toolchains"].as_array()?.iter().find(|t| t["id"].as_str() == Some(id.as_str()))?.clone();
    Some(format!("server toolchain {t}"))
}

fn pick_toolchain(c: &mut super::compile::Client, r: &Recipe) -> Result<String, String> {
    let (d, text, err) = c.tool("list_toolchains", json!({}))?;
    if err {
        return Err(text);
    }
    let num = |v: &str| -> Option<f64> {
        let t = v
            .split(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
            .find(|t| t.contains('.'))?;
        let mut parts = t.split('.');
        let a: f64 = parts.next()?.parse().ok()?;
        let b: f64 = parts.next().unwrap_or("0").parse().ok()?;
        Some(a * 1000.0 + b)
    };
    let want = r.version.as_deref().and_then(num);
    let mut best: Option<(f64, String)> = None;
    for t in d["toolchains"].as_array().into_iter().flatten() {
        if t["family"].as_str() != Some(r.family.as_str()) {
            continue;
        }
        let arches: Vec<&str> = t["arches"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !arches.is_empty() && !arches.contains(&r.arch) {
            continue;
        }
        let id = t["id"].as_str().unwrap_or("").to_string();
        // MSVC's version says "Version 19.50.35724".
        let have = t["version"]
            .as_str()
            .and_then(|v| v.split("Version ").nth(1).or(Some(v)))
            .and_then(num);
        let dist = match (want, have) {
            // Newer first when as far.
            (Some(w), Some(h)) => (w - h).abs() - h / 1e9,
            _ => 1e9,
        };
        if best.as_ref().is_none_or(|b| dist < b.0) {
            best = Some((dist, id));
        }
    }
    best.map(|b| b.1).ok_or_else(|| {
        format!(
            "the compile server has no {} toolchain for {}",
            r.family, r.arch
        )
    })
}

fn compile_server(
    c: &mut super::compile::Client,
    toolchain: &str,
    r: &Recipe,
    src: &str,
) -> Result<Made, String> {
    // (A C++ `try`/`catch` in it: compiled as C++, change 508.)
    let cpp = crate::decompile::emit::is_cpp(src) && !crate::switches::on("KIRE_CPP_UNITS_OFF");
    let mut args = json!({
        "sources": [{ "name": if cpp { "unit.cpp" } else { "unit.c" }, "content": src }],
        "language": if cpp { "c++" } else { "c" },
        "output": "object",
        "debug": false,
        "optimization": r.optimization,
        "arch": r.arch,
        "toolchain": toolchain,
        "std": match (r.family == "msvc", cpp) {
            (true, false) => "c11",
            (true, true) => "c++17",
            (false, false) => "gnu17",
            (false, true) => "gnu++17",
        },
        "name": "unit",
    });
    let mut flags = r.flags.clone();
    if r.family == "msvc" {
        flags.push("/w".into());
        if cpp {
            // (C++ exceptions, which functions with C's linkage may throw
            // too: the unit's are all `extern "C"`. The server's own
            // `/EHsc` says they don't, and cl then leaves the catch
            // clauses out.)
            flags.push("/EHs".into());
            flags.push("/EHc-".into());
        }
    } else {
        flags.push("-w".into());
        flags.push("-fno-strict-aliasing".into());
        flags.push("-fwrapv".into());
        flags.extend(no_fusing(r).map(str::to_string));
        if cpp {
            flags.push("-fexceptions".into());
            flags.push(if toolchain.contains("clang") { "-fcxx-exceptions" } else { "-fpermissive" }.into());
        }
    }
    args["flags"] = json!(flags);
    let (d, text, _) = c.tool("compile", args)?;
    if d.is_null() {
        return Err(text);
    }
    let messages: String = d["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["output"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if d["ok"].as_bool() != Some(true) {
        return Ok(Err(if messages.is_empty() { text } else { messages }));
    }
    let build = d["build_id"].as_str().unwrap_or("");
    let file = d["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|o| matches!(o["kind"].as_str(), Some("COFF" | "ELF" | "Mach-O")))
        .and_then(|o| o["name"].as_str())
        .ok_or("the compiler made no object file")?
        .to_string();
    c.file(build, &file).map(Ok)
}

/// A unit's function without `endbr64` (`nocf_check`), as the binary's:
/// a static function, which only direct calls reach.
fn make_static(unit: &str) -> String {
    let lines: Vec<&str> = unit.lines().collect();
    let Some(m) = lines.iter().position(|l| l.starts_with("/* kire: ")) else {
        return unit.to_string();
    };
    let Some(d) = (m + 1..lines.len()).find(|&i| !lines[i].starts_with("//")) else {
        return unit.to_string();
    };
    let def = lines[d].trim_end();
    if def.starts_with("static ") || def.starts_with("__attribute__") || !def.contains('(') {
        return unit.to_string();
    }
    let decl = format!("{def};");
    let mut out = String::with_capacity(unit.len() + 64);
    for (i, l) in lines.iter().enumerate() {
        if i == d || (i < m && l.trim_end() == decl) {
            out.push_str("__attribute__((nocf_check)) ");
        }
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// The lines of the source the compiler's errors are on.
fn error_lines(msgs: &str) -> HashSet<usize> {
    let mut out = HashSet::new();
    for l in msgs.lines() {
        let low = l.to_ascii_lowercase();
        if !low.contains("error") {
            continue;
        }
        // gcc: unit.c:12:5: error; MSVC: unit.c(12): error C2065
        let Some(i) = l.find("unit.c") else { continue };
        let rest = &l[i + 6..];
        let rest = rest
            .strip_prefix(':')
            .or_else(|| rest.strip_prefix('('))
            .unwrap_or("");
        let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = n.parse() {
            out.insert(n);
        }
    }
    out
}

/// The functions of a unit: (first line, last line, C name, address), lines
/// counted from 1.
pub(crate) fn function_spans(src: &str) -> Vec<(usize, usize, String, Option<u64>)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out: Vec<(usize, usize, String, Option<u64>)> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let end_of_last = |out: &mut Vec<(usize, usize, String, Option<u64>)>| {
            if let Some(last) = out.last_mut()
                && last.1 == 0
            {
                last.1 = i;
            }
        };
        if let Some(name) = l
            .strip_prefix("/* kire: ")
            .and_then(|r| r.strip_suffix(" */"))
        {
            end_of_last(&mut out);
            let addr = lines[i + 1..]
                .iter()
                .take(6)
                .take_while(|x| x.starts_with("//"))
                .find_map(|x| {
                    let a = x.split(" at 0x").nth(1)?;
                    let hex: String = a.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    u64::from_str_radix(&hex, 16).ok()
                });
            out.push((i + 1, 0, name.to_string(), addr));
        } else if l.starts_with("/* Not decompiled */") {
            end_of_last(&mut out);
        }
    }
    if let Some(last) = out.last_mut()
        && last.1 == 0
    {
        last.1 = lines.len();
    }
    out
}

/// Compile a unit; functions the compiler rejects are taken out and it is
/// compiled again. The object file, the source compiled, and the names
/// taken out.
pub fn compile_unit(
    r: &Recipe,
    unit: &str,
    via: &Via,
) -> Result<(Vec<u8>, String, Dropped), String> {
    let mut src = if r.family == "msvc" {
        to_msvc(unit)
    } else {
        unit.to_string()
    };
    if r.family == "msvc" && crate::switches::on("KIRE_MSVC_AS_CLANG") {
        // (An intrinsic of MSVC's that clang has in a header only.)
        src = src.replace(
            "__movsd((unsigned long*)(d), (unsigned long*)(s), (size_t)(n))",
            "__builtin_memcpy((d), (s), 4 * (n))",
        );
    }
    let mut server = match via {
        Via::Server(s) => {
            let mut c = super::compile::Client::connect(s)?;
            let t = pick_toolchain(&mut c, r)?;
            Some((c, t))
        }
        Via::Local => None,
    };
    // Taken out: (name, the compiler's errors in it).
    let mut dropped: Vec<(String, String)> = Vec::new();
    for _ in 0..12 {
        let made = match &mut server {
            Some((c, t)) => compile_server(c, t, r, &src)?,
            None => compile_local(r, &src)?,
        };
        let msgs = match made {
            Ok(obj) => return Ok((obj, src, dropped)),
            Err(m) => m,
        };
        let bad_lines = error_lines(&msgs);
        let spans = function_spans(&src);
        let bad: Vec<&(usize, usize, String, Option<u64>)> = spans
            .iter()
            .filter(|(a, b, _, _)| bad_lines.iter().any(|l| (*a..=*b).contains(l)))
            .collect();
        if bad.is_empty() {
            let first: String = msgs.lines().take(12).collect::<Vec<_>>().join("\n");
            return Err(format!("it doesn't compile:\n{first}"));
        }
        let lines: Vec<&str> = src.lines().collect();
        let mut keep = vec![true; lines.len() + 1];
        for (a, b, name, _) in &bad {
            for k in *a..=*b {
                if k >= 1 && k <= lines.len() {
                    keep[k - 1] = false;
                }
            }
            let errs: Vec<&str> = msgs
                .lines()
                .filter(|l| error_lines(l).iter().any(|n| (*a..=*b).contains(n)))
                .take(5)
                .collect();
            dropped.push((name.clone(), errs.join("\n")));
        }
        let mut next = String::new();
        for (k, l) in lines.iter().enumerate() {
            if keep[k] {
                next.push_str(l);
                next.push('\n');
            }
        }
        src = next;
    }
    Err("it doesn't compile (too many functions with errors)".into())
}

// ---------------------------------------------------------------------------
// The machine code
// ---------------------------------------------------------------------------

/// The functions an object file defines: name -> (address, code).
pub fn object_functions(data: &[u8]) -> Result<(Arch, ObjFunctions), String> {
    use object::{
        Architecture, Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind, SymbolSection,
    };
    let f = object::File::parse(data).map_err(|e| format!("the object file: {e}"))?;
    let arch = match f.architecture() {
        Architecture::X86_64 => Arch::X86_64,
        Architecture::I386 => Arch::X86,
        Architecture::Aarch64 => Arch::Aarch64,
        Architecture::Arm => Arch::Arm,
        Architecture::Mips => Arch::Mips,
        Architecture::Riscv32 => Arch::RiscV32,
        Architecture::Riscv64 => Arch::RiscV64,
        _ => Arch::Other,
    };
    let big = !f.is_little_endian();
    let thumb_at = crate::decompile::arm32_thumb_at(&f);
    let mut by_section: BTreeMap<usize, Vec<(u64, u64, String)>> = BTreeMap::new();
    for s in f.symbols() {
        if !s.is_definition() || !matches!(s.kind(), SymbolKind::Text) {
            continue;
        }
        let SymbolSection::Section(idx) = s.section() else {
            continue;
        };
        let Ok(name) = s.name() else { continue };
        if name.is_empty() || name.starts_with('.') || name.starts_with('$') {
            continue;
        }
        // (A Thumb function's symbol has the low bit set.)
        let a = if arch == Arch::Arm { s.address() & !1 } else { s.address() };
        by_section
            .entry(idx.0)
            .or_default()
            .push((a, s.size(), name.to_string()));
    }
    let mut out = HashMap::new();
    for (idx, mut syms) in by_section {
        let Ok(sec) = f.section_by_index(object::SectionIndex(idx)) else {
            continue;
        };
        if sec.kind() != SectionKind::Text {
            continue;
        }
        let Ok(bytes) = sec.data() else { continue };
        // What the relocations name: functions called, data used.
        let mut relocs: Vec<(u64, String)> = sec
            .relocations()
            .filter_map(|(off, r)| {
                let object::RelocationTarget::Symbol(i) = r.target() else {
                    return None;
                };
                let sym = f.symbol_by_index(i).ok()?;
                let mut n = sym.name().ok()?.to_string();
                if n.is_empty() || n.starts_with('$') {
                    // A section's symbol (string literals): no name.
                    return None;
                }
                if let Some(x) = n.strip_prefix("__imp_") {
                    n = x.to_string();
                }
                Some((sec.address() + off, n))
            })
            .collect();
        relocs.sort();
        syms.sort();
        let base = sec.address();
        for (k, (a, size, name)) in syms.iter().enumerate() {
            let start = (a - base) as usize;
            let end = if *size > 0 {
                start + *size as usize
            } else {
                syms.get(k + 1)
                    .map_or(bytes.len(), |n| (n.0 - base) as usize)
            }
            .min(bytes.len());
            if start >= end {
                continue;
            }
            // 32-bit Windows decorates C names: _f, _f@8, @f@8.
            let mut n = name.as_str();
            if arch == Arch::X86 && f.format() == object::BinaryFormat::Coff {
                n = n.strip_prefix(['_', '@']).unwrap_or(n);
                if let Some((b, d)) = n.rsplit_once('@')
                    && d.bytes().all(|c| c.is_ascii_digit())
                {
                    n = b;
                }
            }
            let lo = base + start as u64;
            let hi = base + end as u64;
            let thumb = arch == Arch::Arm && thumb_at(*a, &bytes[start..end]);
            out.insert(
                n.to_string(),
                ObjFunction {
                    addr: *a,
                    big,
                    thumb,
                    code: bytes[start..end].to_vec(),
                    relocs: relocs
                        .iter()
                        .filter(|(x, _)| *x >= lo && *x < hi)
                        .cloned()
                        .collect(),
                },
            );
        }
    }
    Ok((arch, out))
}

/// Bytes of the binary at an address.
fn bytes_at(obj: &Obj, a: u64, n: u64) -> Option<Vec<u8>> {
    let s = obj
        .sections
        .iter()
        .find(|s| s.contents && s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
    let off = (a - s.vma) as usize;
    let end = (off + n as usize).min(s.data.len());
    Some(s.data[off..end].to_vec())
}

/// Instructions: (address, text), padding at the end left out; addresses
/// named by `name` (`call 1040 <foo>`), and what `relocs` name in an
/// object file shown after the instruction they are in.
pub fn instructions(
    arch: Arch,
    code: &[u8],
    addr: u64,
    name: &dyn Fn(u64) -> Option<String>,
    relocs: &[(u64, String)],
    big: bool,
    thumb: bool,
) -> Vec<(u64, String)> {
    let Some(mut d) = crate::disasm::code_decoder(arch, big, thumb) else {
        return Vec::new();
    };
    let resolve = |a: u64| name(a).map(|n| format!("<{n}>"));
    let mut out = Vec::new();
    let mut off = 0;
    while off < code.len() && out.len() < 200_000 {
        let at = addr + off as u64;
        let i = d.decode(&code[off..], at, relocs.is_empty(), &resolve);
        let len = i.len.max(1) as u64;
        let mut text = i.text;
        if let Some((_, n)) = relocs.iter().find(|(x, _)| *x >= at && *x < at + len) {
            // (Not what the operand shows: the relocation isn't applied.)
            if let Some(k) = text.find("        #") {
                text.truncate(k);
            }
            text.push_str(&format!(" <{n}>"));
        }
        out.push((at, text));
        off += len as usize;
    }
    while out
        .last()
        .is_some_and(|(_, t)| matches!(mnemonic(t).as_str(), "int3" | "nop" | "udf" | "(bad)" | ".word" | "xchg" if t.contains("ax,ax") || !t.starts_with("xchg")))
    {
        out.pop();
    }
    out
}

const PREFIXES: &[&str] = &[
    "rep", "repz", "repnz", "repe", "repne", "lock", "bnd", "notrack", "data16", "addr32", "cs",
    "ds", "es", "fs", "gs", "ss",
];

/// An instruction's mnemonic (with its prefixes: `rep stos`).
pub fn mnemonic(text: &str) -> String {
    let mut out = String::new();
    for t in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(t);
        if !PREFIXES.contains(&t) {
            break;
        }
    }
    out
}

/// An instruction with its numbers masked and comments left out
/// (`mov eax, DWORD PTR [rip+N]`).
pub fn masked(text: &str) -> String {
    let mut t = text;
    for c in ["  #", "\t#", " //", " <"] {
        if let Some(i) = t.find(c) {
            t = &t[..i];
        }
    }
    let mut out = String::new();
    let chars: Vec<char> = t.chars().collect();
    let mut i = 0;
    let mut prev_space = false;
    while i < chars.len() {
        let c = chars[i];
        let starts_number = c.is_ascii_digit()
            && (i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_'));
        if starts_number {
            let mut j = i;
            if c == '0' && chars.get(i + 1) == Some(&'x') {
                j += 2;
            }
            // (Addresses are hexadecimal without `0x`: `call 1040`.)
            while j < chars.len() && chars[j].is_ascii_hexdigit() {
                j += 1;
            }
            out.push('N');
            i = j;
            prev_space = false;
            continue;
        }
        if c.is_whitespace() {
            if !prev_space {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
        i += 1;
    }
    out.trim().to_string()
}

/// The edit distance of two sequences, and (when small enough) the
/// alignment: pairs of indexes, one side missing where the other has an
/// instruction more.
fn align<T: PartialEq>(a: &[T], b: &[T], want_rows: bool) -> (usize, Option<Rows>) {
    let (n, m) = (a.len(), b.len());
    if n == 0 || m == 0 {
        let rows = (0..n)
            .map(|i| (Some(i), None))
            .chain((0..m).map(|j| (None, Some(j))))
            .collect();
        return (n.max(m), Some(rows));
    }
    if want_rows && n * m <= 16_000_000 {
        let w = m + 1;
        let mut d = vec![0u32; (n + 1) * w];
        for (j, x) in d.iter_mut().take(m + 1).enumerate() {
            *x = j as u32;
        }
        for i in 1..=n {
            d[i * w] = i as u32;
            for j in 1..=m {
                let sub = d[(i - 1) * w + j - 1] + u32::from(a[i - 1] != b[j - 1]);
                let del = d[(i - 1) * w + j] + 1;
                let ins = d[i * w + j - 1] + 1;
                d[i * w + j] = sub.min(del).min(ins);
            }
        }
        let mut rows = Vec::new();
        let (mut i, mut j) = (n, m);
        while i > 0 || j > 0 {
            let here = d[i * w + j];
            if i > 0 && j > 0 && here == d[(i - 1) * w + j - 1] + u32::from(a[i - 1] != b[j - 1]) {
                rows.push((Some(i - 1), Some(j - 1)));
                i -= 1;
                j -= 1;
            } else if i > 0 && here == d[(i - 1) * w + j] + 1 {
                rows.push((Some(i - 1), None));
                i -= 1;
            } else {
                rows.push((None, Some(j - 1)));
                j -= 1;
            }
        }
        rows.reverse();
        return (d[n * w + m] as usize, Some(rows));
    }
    if n * m <= 400_000_000 {
        let mut prev: Vec<u32> = (0..=m as u32).collect();
        let mut cur = vec![0u32; m + 1];
        for i in 1..=n {
            cur[0] = i as u32;
            for j in 1..=m {
                cur[j] = (prev[j - 1] + u32::from(a[i - 1] != b[j - 1]))
                    .min(prev[j] + 1)
                    .min(cur[j - 1] + 1);
            }
            std::mem::swap(&mut prev, &mut cur);
        }
        return (prev[m] as usize, None);
    }
    // Too big: how far apart the counts of each are.
    (n.abs_diff(m).max(n.max(m) / 2), None)
}

/// How alike two listings are.
pub struct Comparison {
    /// By mnemonics: 1 - distance / the longer's length.
    pub score: f64,
    /// The same with the operands (numbers masked).
    pub exact: f64,
    /// The mnemonics in any order (blocks laid out differently): what the
    /// two have in common, of the longer's length.
    pub unordered: f64,
    pub rows: Option<Vec<(Option<usize>, Option<usize>)>>,
}

pub fn compare(a: &[(u64, String)], b: &[(u64, String)], rows: bool) -> Comparison {
    let ma: Vec<String> = a.iter().map(|x| mnemonic(&x.1)).collect();
    let mb: Vec<String> = b.iter().map(|x| mnemonic(&x.1)).collect();
    let longest = a.len().max(b.len()).max(1) as f64;
    let (d, r) = align(&ma, &mb, rows);
    let xa: Vec<String> = a.iter().map(|x| masked(&x.1)).collect();
    let xb: Vec<String> = b.iter().map(|x| masked(&x.1)).collect();
    let (dx, _) = align(&xa, &xb, false);
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for m in &ma {
        counts.entry(m).or_default().0 += 1;
    }
    for m in &mb {
        counts.entry(m).or_default().1 += 1;
    }
    let common: usize = counts.values().map(|(x, y)| (*x).min(*y)).sum();
    Comparison {
        score: 1.0 - d as f64 / longest,
        exact: 1.0 - dx as f64 / longest,
        unordered: common as f64 / longest,
        rows: r,
    }
}

// ---------------------------------------------------------------------------
// Of a project
// ---------------------------------------------------------------------------

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// One function compared: its JSON (with the listings and the alignment
/// when `full`), and the scores.
struct CompareTarget<'a> {
    a: u64,
    name: &'a str,
    orig: &'a [(u64, String)],
    arch: Arch,
    code: &'a ObjFunction,
    cold: Option<&'a ObjFunction>,
    full: bool,
}

fn compared(
    target: &CompareTarget,
    diffs: &mut HashMap<(String, String), usize>,
) -> (Value, f64, f64, f64) {
    let CompareTarget {
        a,
        name,
        orig,
        arch,
        code,
        cold,
        full,
    } = *target;
    let mut new = instructions(arch, &code.code, code.addr, &|_| None, &code.relocs, code.big, code.thumb);
    if let Some(c) = cold {
        new.extend(instructions(arch, &c.code, c.addr, &|_| None, &c.relocs, c.big, c.thumb));
    }
    let c = compare(orig, &new, true);
    // What differs: (the binary's mnemonic, the recompiled one), "" where
    // one side has nothing.
    for x in orig {
        diffs.entry(("#".into(), mnemonic(&x.1))).or_default();
        *diffs.get_mut(&("#".to_string(), mnemonic(&x.1))).unwrap() += 1;
    }
    for x in &new {
        *diffs.entry(("##".into(), mnemonic(&x.1))).or_default() += 1;
    }
    for (i, j) in c.rows.iter().flatten() {
        let a = i.map(|i| mnemonic(&orig[i].1)).unwrap_or_default();
        let b = j.map(|j| mnemonic(&new[j].1)).unwrap_or_default();
        if a != b {
            *diffs.entry((a, b)).or_default() += 1;
        }
    }
    let mut v = json!({
        "address": format!("{a:x}"),
        "name": name,
        "compiled": true,
        "score": round3(c.score),
        "exact": round3(c.exact),
        "unordered": round3(c.unordered),
        "instructions": [orig.len(), new.len()],
    });
    if full {
        v["original"] = orig
            .iter()
            .map(|(x, t)| json!([format!("{x:x}"), t]))
            .collect();
        v["recompiled"] = new
            .iter()
            .map(|(x, t)| json!([format!("{x:x}"), t]))
            .collect();
        if let Some(rows) = &c.rows {
            v["rows"] = rows.iter().map(|(i, j)| json!([i, j])).collect();
        }
    }
    (v, c.score, c.exact, c.unordered)
}

/// The function a unit defines, from its object file.
fn find_in<'m>(compiled: &'m ObjFunctions, cname: &str) -> Option<&'m ObjFunction> {
    compiled.get(cname).or_else(|| {
        // gcc's clones of it (`f.part.0`) are other functions: only the
        // name itself, or one decorated (`_f`).
        compiled.get(&format!("_{cname}"))
    })
}

/// x86 functions the analysis found to be a piece of another (`piece_of`)
/// that branch back into it: cold parts (change 600,
/// `KIRE_COMPILE_COLD_PIECES` keeps them as functions).
pub(crate) fn cold_pieces(conn: &rusqlite::Connection, binary_id: i64, path: &str) -> std::collections::HashSet<u64> {
    let mut out = std::collections::HashSet::new();
    if crate::switches::on("KIRE_COMPILE_COLD_PIECES") {
        return out;
    }
    let rows: Vec<(u64, u64, u64, u64)> = conn
        .prepare(
            "SELECT f.address, f.size, w.address, w.size FROM functions f JOIN functions w ON w.id = f.piece_of
             WHERE f.binary_id = ?1",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64))
            })?
            .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        return out;
    }
    let Ok(data) = std::fs::read(path) else { return out };
    let Ok(obj) = crate::model::Obj::parse(path, &data) else { return out };
    let x64 = obj.arch == Arch::X86_64;
    if !x64 && obj.arch != Arch::X86 {
        return out;
    }
    for (a, size, w, wsize) in rows {
        let Some(sec) = obj.sections.iter().find(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64) else { continue };
        let off = (a - sec.vma) as usize;
        let b = &sec.data[off..sec.data.len().min(off + size.max(1) as usize)];
        if crate::decompile::comes_back(b, a, x64, w, wsize) {
            out.insert(a);
        }
    }
    out
}

/// The calls C that compiles casts as ones whose callee takes its
/// arguments off, as its note names them (`print::POPS_NOTE`): (the call's
/// address, the bytes). Change 848.
fn cast_pops_note(src: &str) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    for l in src.lines() {
        let Some(list) = l.trim_start().strip_prefix(crate::decompile::print::POPS_NOTE) else { continue };
        for item in list.split(", ") {
            if let Some((a, n)) = item.split_once(" (")
                && let Some(a) = a.strip_prefix("0x").and_then(|a| u64::from_str_radix(a, 16).ok())
                && let Some(Ok(n)) = n.strip_suffix(" bytes)").map(str::parse::<u32>)
            {
                out.push((a, n));
            }
        }
    }
    out
}

/// The identifiers C that compiles names a symbol by: its own, and for a
/// C++ global's mangled name its demangled name's too
/// (`tinyxml2__XMLDocument___errorNames` for
/// `_ZN8tinyxml211XMLDocument11_errorNamesE`), which its object's undefined
/// symbol is; that had been left to no address (FreeBSD AArch64
/// tinyxml2's `ErrorIDToName` read the table from 0). Not a function's,
/// whose C name comes with the functions. Item 7,
/// `KIRE_MANIFEST_DEMANGLED_OFF`.
fn c_names(n: &str) -> Vec<String> {
    let mut v = vec![crate::decompile::emit::ident(n)];
    if n.starts_with("_Z") && !crate::switches::on("KIRE_MANIFEST_DEMANGLED_OFF") {
        let d = crate::symbols::demangle(n);
        if d != n && !d.contains('(') {
            let c = crate::decompile::emit::ident(&d);
            if !v.contains(&c) {
                v.push(c);
            }
        }
    }
    v
}

/// `--objects DIR`: each function's object file and the C it was compiled
/// from (`DIR/<address>.o`, `.c`), and `manifest.json`: the binary, each
/// function (address, size, name, the C name its object defines) and the
/// binary's names as C identifiers (what the objects' undefined symbols
/// are), for running the two side by side (`tools/difftest`).
struct KeepObjectsCtx<'a> {
    path: &'a str,
    arch: Arch,
    kind: &'a str,
    funcs: &'a HashMap<u64, (u64, String)>,
    names: &'a [(u64, String)],
    done: &'a [(u64, String, Compiled)],
    thumbs: &'a [u64],
    pops: &'a [(u64, u64)],
    import_pops: &'a [(String, u32)],
    cold: &'a std::collections::HashSet<u64>,
}

fn keep_objects(dir: &std::path::Path, ctx: &KeepObjectsCtx) -> Result<(), String> {
    let KeepObjectsCtx {
        path,
        arch,
        kind,
        funcs,
        names,
        done,
        thumbs,
        pops,
        import_pops,
        cold,
    } = *ctx;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let ext = if kind.starts_with("pe") { "obj" } else { "o" };
    let mut list = Vec::new();
    // Functions whose C holds an instruction left as asm and that `export-c
    // --asm` keeps as assembly: said so (`"asm": true`), for difftest to
    // count apart (change 492, `KIRE_ASM_KEPT_OFF`).
    let data = if crate::switches::on("KIRE_ASM_KEPT_OFF") { None } else { std::fs::read(path).ok() };
    let parsed = data.as_deref().and_then(|d| crate::model::Obj::parse(path, d).ok());
    let kept = |a: u64, src: &str| -> bool {
        let Some(obj) = parsed.as_ref() else { return false };
        if !crate::decompile::kept_as_asm_note(src)
            && !src.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("__asm(\"") || t.starts_with("__debugbreak(); /* asm: ")
            })
        {
            return false;
        }
        let size = funcs.get(&a).map(|f| f.0).unwrap_or(0);
        let named = |t: u64| funcs.get(&t).map(|f| f.1.clone());
        super::asmfile::function(obj, a, size, "f", &named, &super::asmfile::Image::of(obj)).is_ok()
    };
    for (a, cname, res) in done {
        let Ok((o, src)) = res else { continue };
        let stem = format!("{a:x}");
        let w = |name: String, data: &[u8]| {
            std::fs::write(dir.join(&name), data).map_err(|e| format!("{name}: {e}"))
        };
        w(format!("{stem}.{ext}"), o)?;
        w(format!("{stem}.c"), src.as_bytes())?;
        let (size, name) = funcs.get(a).cloned().unwrap_or_default();
        let mut entry = json!({
            "address": a, "size": size, "name": name, "cname": cname,
            "object": format!("{stem}.{ext}"), "source": format!("{stem}.c"),
        });
        if kept(*a, src) {
            entry["asm"] = json!(true);
        }
        list.push(entry);
    }
    let mut symbols: BTreeMap<String, u64> = BTreeMap::new();
    let by_addr: HashMap<u64, &String> = names.iter().map(|(a, n)| (*a, n)).collect();
    // (A function's own name first, before the import entry (PLT) a shared
    // library has for it too: change 1042.)
    for (a, n) in names
        .iter()
        .filter(|(a, _)| funcs.contains_key(a))
        .chain(names.iter())
        .map(|(a, n)| (a, n))
        .chain(funcs.iter().map(|(a, (_, n))| (a, n)))
    {
        // (32-bit ARM: a Thumb function's own symbol, the low bit set,
        // named as the function: the function's address, the even one.)
        if arch == Arch::Arm && a & 1 == 1 && (by_addr.get(&(a - 1)) == Some(&n) || funcs.get(&(a - 1)).is_some_and(|f| &f.1 == n)) {
            continue;
        }
        // (Not section names; GCC's `.refptr.x` pointers, which C that
        // compiles names, yes.)
        if !n.is_empty() && (!n.starts_with('.') || n.starts_with(".refptr.")) {
            for c in c_names(n) {
                symbols.entry(c).or_insert(*a);
            }
        }
    }
    // (What C that compiles names an address nothing else names from:
    // the image's start, address 0.)
    symbols.entry("__image".to_string()).or_insert(0);
    // (Not a cold part of another function, which runs in that function's
    // frame: the binary runs on through it, not into a stand-in. Change
    // 600.)
    let mut starts: Vec<u64> = funcs.keys().copied().filter(|a| !cold.contains(a)).collect();
    starts.sort_unstable();
    let mut thumb: Vec<u64> = thumbs.to_vec();
    thumb.sort_unstable();
    let mut m = json!({
        "binary": path,
        "arch": format!("{arch:?}").to_lowercase(),
        "format": kind,
        "functions": list,
        "symbols": symbols,
        // Every function's start (the callees to stand in for).
        "starts": starts,
    });
    // 32-bit ARM: the functions that are Thumb code (called, and pointed
    // to, with the low bit set).
    if arch == Arch::Arm {
        m["thumb"] = json!(thumb);
    }
    // 32-bit x86: the functions that take their arguments off the stack
    // as they return (`ret N`): address (decimal, as a string) -> N.
    if !pops.is_empty() {
        let p: serde_json::Map<String, Value> = pops.iter().map(|(a, n)| (a.to_string(), json!(n))).collect();
        m["pops"] = Value::Object(p);
    }
    // ... and the Windows API functions it imports that do (stdcall:
    // `FlushFileBuffers` 4), by name, which C that compiles declares so
    // (change 501): difftest's stand-in takes as many off on both sides.
    if !import_pops.is_empty() {
        let p: serde_json::Map<String, Value> = import_pops.iter().map(|(n, k)| (n.clone(), json!(k))).collect();
        m["import_pops"] = Value::Object(p);
    }
    // ... and 32-bit x86 on Windows: the calls through pointers whose
    // callee takes its arguments off, by return address, in the functions
    // run (change 847, `KIRE_CALL_POPS_OFF`): difftest's stand-in for code
    // that isn't there (a garbage vtable's method) takes as many off.
    // (Only the calls the C casts so, as its note names them: a call the C
    // makes as cdecl leaves nothing for the stand-in to take off, and it
    // had taken off as much as the binary's callee, the recompiled code's
    // stack then not its own: SDL3's `GetDefaultStride`. Change 848.)
    if arch == Arch::X86
        && kind.starts_with("pe")
        && !crate::switches::on("KIRE_CALL_POPS_OFF")
        && let Ok(data) = std::fs::read(path)
        && let Ok(obj) = crate::model::Obj::parse(path, &data)
        && !obj.bits64
    {
        let by_addr: HashMap<u64, String> = names.iter().map(|(a, n)| (*a, n.clone())).collect();
        let sized: Vec<(u64, u64, String)> = funcs.iter().map(|(a, (s, n))| (*a, *s, n.clone())).collect();
        let ctx = crate::decompile::context_with(&obj, Box::new(move |a| by_addr.get(&a).cloned()), sized);
        let mut p = serde_json::Map::new();
        for (_, _, res) in done {
            let Ok((_, src)) = res else { continue };
            for (at, n) in cast_pops_note(src) {
                if let Some(r) = crate::decompile::indirect_call_return(&ctx, at) {
                    p.insert(r.to_string(), json!(n));
                }
            }
        }
        if !p.is_empty() {
            m["call_pops"] = Value::Object(p);
        }
    }
    // ... and AArch64: the calls through pointers whose callee puts a small
    // class where x8 says, which C has in registers: by return address, its
    // size (change 1043).
    if arch == Arch::Aarch64 {
        let mut p = serde_json::Map::new();
        for (_, _, res) in done {
            let Ok((_, src)) = res else { continue };
            for s in src.split(crate::decompile::print::X8_NOTE).skip(1) {
                let mut w = s.split_whitespace();
                if let (Some(a), Some(n)) = (w.next(), w.next())
                    && let Some(Ok(a)) = a.strip_prefix("0x").map(|a| u64::from_str_radix(a, 16))
                    && let Ok(n) = n.parse::<u32>()
                {
                    p.insert((a + 4).to_string(), json!(n));
                }
            }
        }
        if !p.is_empty() {
            m["x8_calls"] = Value::Object(p);
        }
    }
    // ... and ARM64 Windows: the registers a funclet finds its function's
    // variables through, each from its second argument, which the C reads
    // them from (change 1063).
    if arch == Arch::Aarch64
        && kind.starts_with("pe")
        && let Ok(data) = std::fs::read(path)
        && let Ok(obj) = crate::model::Obj::parse(path, &data)
    {
        let by_addr: HashMap<u64, String> = names.iter().map(|(a, n)| (*a, n.clone())).collect();
        let sized: Vec<(u64, u64, String)> = funcs.iter().map(|(a, (s, n))| (*a, *s, n.clone())).collect();
        let ctx = crate::decompile::context_with(&obj, Box::new(move |a| by_addr.get(&a).cloned()), sized);
        for f in m["functions"].as_array_mut().into_iter().flatten() {
            let regs = f["address"].as_u64().map(|a| crate::decompile::funclet_registers(&obj, &ctx, a));
            if let Some(r) = regs.filter(|r| !r.is_empty()) {
                f["frame"] = json!(r);
            }
        }
    }
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&m).unwrap_or_default(),
    )
    .map_err(|e| format!("manifest.json: {e}"))
}

/// Recompile one function (`only`: its address) or all of a binary's
/// (each alone, as `Copy as C` gives it), and compare. `object`: an
/// object file compiled elsewhere from what `--source` wrote (the whole
/// binary as one file, or the one function), instead of compiling.
pub struct RecompileOpts<'a> {
    pub only: Option<u64>,
    pub via: Option<&'a str>,
    pub object: Option<Vec<u8>>,
    pub want_source: bool,
    pub keep: Option<&'a std::path::Path>,
    pub external: Option<&'a super::external::External>,
}

pub fn recompile(
    conn: &Connection,
    binary_id: i64,
    opts: &RecompileOpts,
) -> Result<Value, (u16, String)> {
    let RecompileOpts {
        only,
        via,
        ref object,
        want_source,
        keep,
        external,
    } = *opts;
    let (path, sha, kind): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, format FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| (404, format!("binary {binary_id}: {e}")))?;
    // The functions: address -> (size, name); not the import stubs, nor
    // the PLT's header (`.plt`: code the linker made, nothing to compile).
    let funcs: HashMap<u64, (u64, String)> = {
        let mut st = conn
            .prepare("SELECT address, size, COALESCE(name, '') FROM functions WHERE binary_id = ?1 AND import_name IS NULL AND COALESCE(name, '') <> '.plt'")
            .map_err(|e| (500, e.to_string()))?;
        st.query_map([binary_id], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                (r.get::<_, i64>(1)? as u64, r.get::<_, String>(2)?),
            ))
        })
        .map_err(|e| (500, e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| (500, e.to_string()))?
    };
    if let Some(a) = only
        && !funcs.contains_key(&a)
    {
        return Err((404, format!("no function at {a:#x}")));
    }
    // The binary's names, for its listing.
    let (names, _) = super::serve::binary_names(conn, binary_id)?;
    // (As C that compiles names them: change 504.)
    let names = super::serve::compilable_names(conn, binary_id, &names);
    let (arch, big, originals, thumbs, pops, import_pops) = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        // GCC's `f.cold` parts: with their function (as the decompiled code
        // has them), not compared alone.
        let is_cold = |n: &str| n.ends_with(".cold") || n.contains(".cold.");
        let mut colds: HashMap<String, Vec<u64>> = HashMap::new();
        for (a, (_, n)) in &funcs {
            if is_cold(n)
                && let Some(i) = n.find(".cold")
            {
                colds.entry(n[..i].to_string()).or_default().push(*a);
            }
        }
        let pick: Vec<u64> = match only {
            Some(a) => vec![a],
            None => funcs
                .keys()
                .copied()
                .filter(|a| funcs[a].0 > 0 && !is_cold(&funcs[a].1))
                .collect(),
        };
        let mut m = HashMap::new();
        let big = obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f));
        let thumb_at = obj.file.as_ref().map(crate::decompile::arm32_thumb_at);
        let thumb = |a: u64, b: &[u8]| obj.arch == Arch::Arm && thumb_at.as_ref().is_some_and(|t| t(a, b));
        for a in pick {
            if let Some(b) = bytes_at(obj, a, funcs[&a].0) {
                let mut listing =
                    instructions(obj.arch, &b, a, &|x| names.get(&x).cloned(), &[], big, thumb(a, &b));
                for c in colds.get(&funcs[&a].1).into_iter().flatten() {
                    if let Some(cb) = bytes_at(obj, *c, funcs[c].0) {
                        listing.extend(instructions(
                            obj.arch,
                            &cb,
                            *c,
                            &|x| names.get(&x).cloned(),
                            &[],
                            big,
                            thumb(*c, &cb),
                        ));
                    }
                }
                m.insert(a, listing);
            }
        }
        // 32-bit ARM: which functions are Thumb code (for the manifest:
        // a pointer to one has the low bit set).
        let thumbs: Vec<u64> = funcs
            .iter()
            .filter(|(a, (n, _))| bytes_at(obj, **a, (*n).max(16)).is_some_and(|b| thumb(**a, &b)))
            .map(|(a, _)| *a)
            .collect();
        // 32-bit x86: what each function's `ret N` takes off the stack
        // (stdcall, fastcall, thiscall: the callee's), for the manifest.
        let mut pops: Vec<(u64, u64)> = Vec::new();
        if obj.arch == Arch::X86 && !obj.bits64 {
            for (a, (n, _)) in &funcs {
                let Some(b) = bytes_at(obj, *a, *n) else { continue };
                let k = instructions(obj.arch, &b, *a, &|_| None, &[], false, false)
                    .iter()
                    .filter_map(|(_, t)| {
                        let t = t.trim_start();
                        let rest = t.strip_prefix("ret")?.trim_start();
                        let rest = rest.strip_prefix('$').unwrap_or(rest).strip_prefix("0x")?;
                        u64::from_str_radix(rest.split_whitespace().next()?, 16).ok()
                    })
                    .max();
                // (No `ret`: a stub that jumps on to a stdcall import,
                // past a frame that does nothing, takes off what the
                // import does (`__acrt_FlsSetValue`'s `jmp [FlsSetValue]`:
                // 8), as the decompiler has it (`x86::ret_pops`). Change
                // 839, `KIRE_HOTPATCH_STUB_POPS_OFF`.) Not a bare `jmp
                // [slot]`: C calls such a stub through pointers it declares
                // cdecl (SQLite's `aSyscall[]` holds them), so its stand-in
                // taking the bytes off left the recompiled code's stack off
                // (change 843).
                let k = k.or_else(|| {
                    let skip = crate::decompile::hotpatch_frame_len(&b);
                    let c = &b[skip..];
                    if skip == 0 || c.len() < 6 || c[0] != 0xff || c[1] != 0x25 {
                        return None;
                    }
                    let slot = u32::from_le_bytes([c[2], c[3], c[4], c[5]]) as u64;
                    let i = crate::functions::import_slots(obj).into_iter().find(|(s, _)| *s == slot)?.1;
                    if i.library.as_deref().is_some_and(crate::decompile::is_crt_library) {
                        return None;
                    }
                    crate::decompile::api_arg_bytes(&i.name).map(u64::from)
                });
                if let Some(k) = k.filter(|k| *k > 0) {
                    pops.push((*a, k));
                }
            }
        }
        let mut import_pops: Vec<(String, u32)> = Vec::new();
        if obj.arch == Arch::X86 && !obj.bits64 && matches!(obj.file, Some(object::File::Pe32(_))) {
            for (_, i) in crate::functions::import_slots(obj) {
                if i.library.as_deref().is_some_and(crate::decompile::is_crt_library) {
                    continue;
                }
                if let Some(k) = crate::decompile::api_arg_bytes(&i.name).filter(|k| *k > 0) {
                    import_pops.push((i.name.clone(), k));
                }
            }
            import_pops.sort();
            import_pops.dedup();
        }
        Ok((obj.arch, big, m, thumbs, pops, import_pops))
    })
    .map_err(|m| (409, m))?;
    let mut r = recipe(conn, binary_id, arch, kind.starts_with("pe"));
    if r.arch == "mips" && !big {
        r.arch = "mipsel";
    }
    let full = only.is_some();
    let started = std::time::Instant::now();
    let mut results: Vec<Value> = Vec::new();
    // What differs most, over all the functions.
    let mut diffs: HashMap<(String, String), usize> = HashMap::new();
    // score, exact, compared, unordered
    let mut sums = (0.0, 0.0, 0usize, 0.0);
    let mut counts = (0usize, 0usize, 0usize); // not compiling, not found, not decompiled
    let mut source = String::new();
    let mut via_name = "given".to_string();
    // What was compiled, by address: the object file, or why not.
    let mut done: Vec<(u64, String, Compiled)> = Vec::new();
    match (&object, only) {
        // Compiled elsewhere: the unit `--source` wrote.
        (Some(o), _) => {
            let size = only.map(|a| (a, funcs[&a].0));
            let (unit, _) = super::serve::compilable_unit(conn, binary_id, size)?;
            source = unit.clone();
            for (_, _, cname, a) in function_spans(&unit) {
                if let Some(a) = a {
                    done.push((a, cname, Ok((o.clone(), String::new()))));
                }
            }
        }
        (None, _) => {
            let units: Vec<super::serve::Unit> = match (external, only) {
                // Another decompiler's C (`--external`), for the functions
                // it has at the binary's.
                (Some(x), _) => {
                    let mut v: Vec<super::serve::Unit> = Vec::new();
                    for (&a, (_, n)) in &funcs {
                        if only.is_some_and(|o| o != a) {
                            continue;
                        }
                        let Some(f) = x.functions.get(&a) else {
                            continue;
                        };
                        v.push(match super::external::unit(x, a) {
                            Some(u) => (a, n.clone(), Ok(u)),
                            None => (
                                a,
                                n.clone(),
                                Err(f.error.clone().unwrap_or_else(|| "no C".into())),
                            ),
                        });
                    }
                    v.sort_by_key(|u| u.0);
                    v
                }
                (None, Some(a)) => {
                    let (unit, names) =
                        super::serve::compilable_unit(conn, binary_id, Some((a, funcs[&a].0)))?;
                    vec![(a, names.first().cloned().unwrap_or_default(), Ok(unit))]
                }
                (None, None) => {
                    let units = super::serve::compilable_each(conn, binary_id)?;
                    // (The dump `export-dump` writes, from these same units:
                    // the corpus scores names and types with it. Change 561,
                    // `KIRE_RECOMPILE_DUMP=FILE`.)
                    if let Ok(file) = crate::switches::var("KIRE_RECOMPILE_DUMP")
                        && !file.is_empty()
                    {
                        let mut out = String::new();
                        match super::external::export_units(conn, binary_id, &units, &mut out) {
                            Ok(()) => {
                                if let Err(e) = std::fs::write(&file, out) {
                                    eprintln!("kire: {file}: {e}");
                                }
                            }
                            Err(e) => eprintln!("kire: the dump: {e}"),
                        }
                    }
                    units
                }
            };
            // Under -fcf-protection a function that isn't static starts
            // with endbr64: one in the binary without it was static (and
            // is compiled without it).
            let cet = r
                .flags
                .iter()
                .any(|f| f.starts_with("-fcf-protection") && f != "-fcf-protection=none");
            let units: Vec<super::serve::Unit> = units
                .into_iter()
                .map(|(a, n, u)| {
                    let local = cet
                        && originals.get(&a).is_some_and(|o| {
                            o.first()
                                .is_some_and(|(_, t)| !mnemonic(t).starts_with("endbr"))
                        });
                    (a, n, u.map(|u| if local { make_static(&u) } else { u }))
                })
                .collect();
            let server = match via {
                Some(s) => Some(super::compile::server_spec(s).map_err(|m| (400, m))?),
                None => None,
            };
            via_name = server
                .as_ref()
                .map_or("this machine".to_string(), |s| s.name.clone());
            // The C name each unit defines.
            // (Another decompiler's C has no Kire markers: the
            // function it defines last.)
            let cname = |unit: &str| -> Option<String> {
                function_spans(unit)
                    .into_iter()
                    .next()
                    .map(|x| x.2)
                    .or_else(|| super::external::c_function_name(unit))
            };
            let one_now = |unit: &str, via: &Via| -> Result<(Vec<u8>, String), String> {
                let (o, src, dropped) = compile_unit(&r, unit, via)?;
                match dropped.into_iter().next() {
                    Some((_, errs)) => Err(errs),
                    None => Ok((o, src)),
                }
            };
            // (`KIRE_COMPILE_CACHE=DIR`: what a unit compiled to, kept by
            // the unit's text and the compiler; a unit compiled before is
            // taken from there. The corpus, measuring again after a change
            // most units don't see, compiles only those that do.)
            let cache = crate::switches::var_os("KIRE_COMPILE_CACHE").map(std::path::PathBuf::from);
            let ident = cache
                .as_ref()
                .map(|_| compiler_identity(&r, via))
                .unwrap_or_default();
            let one = |unit: &str, via: &Via| -> Result<(Vec<u8>, String), String> {
                match &cache {
                    // (Kept by the text the compiler gets: for MSVC its
                    // dialect, so a change to that conversion compiles
                    // again; change 496.)
                    Some(dir) if r.family == "msvc" => {
                        cached(dir, &ident, &format!("msvc\0{}", to_msvc(unit)), || one_now(unit, via))
                    }
                    Some(dir) => cached(dir, &ident, unit, || one_now(unit, via)),
                    None => one_now(unit, via),
                }
            };
            // On all cores here (`KIRE_THREADS`); on a compile server, several at a time
            // (`KIRE_SERVER_JOBS`, default 4: the server's own `--jobs`
            // limits it too).
            let threads = match &server {
                Some(_) => crate::switches::var("KIRE_SERVER_JOBS")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(4)
                    .clamp(1, 64),
                None => crate::decompile::analysis::cores().min(16),
            };
            let via = match server {
                Some(srv) => Via::Server(srv),
                None => Via::Local,
            };
            let next = AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<(String, Compiled)>>> =
                units.iter().map(|_| std::sync::Mutex::new(None)).collect();
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    crate::util::spawn_scoped(sc, || {
                        loop {
                            let k = next.fetch_add(1, Ordering::Relaxed);
                            if k >= units.len() {
                                break;
                            }
                            let res = match &units[k].2 {
                                Ok(u) => (cname(u).unwrap_or_default(), one(u, &via)),
                                Err(e) => (String::new(), Err(format!("not decompiled: {e}"))),
                            };
                            *slots[k].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                        }
                    });
                }
            });
            for ((a, _, _), slot) in units.iter().zip(slots) {
                if let Some((n, res)) = slot.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    done.push((*a, n, res));
                }
            }
        }
    }
    let compile_seconds = started.elapsed().as_secs_f64();
    if let Some(dir) = keep {
        // Every symbol, not one name per address (a PE's symbol table
        // names `luaT_typenames_` where a section symbol is too).
        let mut all: Vec<(u64, String)> = names.iter().map(|(a, n)| (*a, n.clone())).collect();
        {
            let mut st = conn
                .prepare_cached(
                    "SELECT address, name FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL",
                )
                .map_err(|e| (500, e.to_string()))?;
            let rows = st
                .query_map([binary_id], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| (500, e.to_string()))?;
            all.extend(rows.flatten().map(|(a, n)| (a as u64, n)));
        }
        // (The debug information's names for global variables where no
        // symbol has them, as C that compiles names them: MinGW's static
        // locals. Change 963, `KIRE_DWARF_LOCAL_STATICS_OFF`.)
        if !crate::switches::on("KIRE_DWARF_LOCAL_STATICS_OFF") {
            let have: std::collections::HashSet<(u64, String)> = all.iter().cloned().collect();
            for (a, n, _) in super::decls::debug_global_names(conn, binary_id).map_err(|m| (500, m))? {
                if !have.contains(&(a, n.clone())) {
                    all.push((a, n));
                }
            }
        }
        // The other decompiler's names for addresses (`dword_4040`,
        // `DAT_00104040`, its functions'), which its C refers to.
        if let Some(x) = external {
            all.extend(x.names.iter().cloned());
            all.extend(x.functions.iter().map(|(a, f)| (*a, f.name.clone())));
        }
        let cold = cold_pieces(conn, binary_id, &path);
        keep_objects(
            dir,
            &KeepObjectsCtx {
                path: &path,
                arch,
                kind: &kind,
                funcs: &funcs,
                names: &all,
                done: &done,
                thumbs: &thumbs,
                pops: &pops,
                import_pops: &import_pops,
                cold: &cold,
            },
        )
        .map_err(|m| (500, m))?;
    }
    let mut addrs: Vec<u64> = originals.keys().copied().collect();
    addrs.sort_unstable();
    let by_addr: HashMap<u64, usize> = done.iter().enumerate().map(|(i, d)| (d.0, i)).collect();
    // Object files parsed once (the same one for all, when given).
    let mut parsed: HashMap<usize, (Arch, ObjFunctions)> = HashMap::new();
    for a in &addrs {
        let orig = &originals[a];
        let name = funcs[a].1.clone();
        let Some(&k) = by_addr.get(a) else {
            counts.2 += 1;
            continue;
        };
        let (_, cname, res) = &done[k];
        match res {
            Err(e) if e.starts_with("not decompiled") => {
                counts.2 += 1;
                results.push(json!({ "address": format!("{a:x}"), "name": name, "compiled": false, "decompiled": false, "errors": e }));
            }
            Err(e) => {
                counts.0 += 1;
                results.push(json!({ "address": format!("{a:x}"), "name": name, "compiled": false, "errors": e }));
            }
            Ok((o, src)) => {
                if full {
                    source = src.clone();
                }
                let key = if object.is_some() { 0 } else { k };
                if let std::collections::hash_map::Entry::Vacant(e) = parsed.entry(key) {
                    e.insert(object_functions(o).map_err(|m| (422, m))?);
                }
                let (oarch, compiled) = &parsed[&key];
                match find_in(compiled, cname) {
                    Some(code) => {
                        // (Its own `.cold` part, as the binary's.)
                        let cold = compiled.get(&format!("{cname}.cold"));
                        let (v, sc, ex, un) = compared(
                            &CompareTarget {
                                a: *a,
                                name: &name,
                                orig,
                                arch: *oarch,
                                code,
                                cold,
                                full,
                            },
                            &mut diffs,
                        );
                        sums.0 += sc;
                        sums.1 += ex;
                        sums.2 += 1;
                        sums.3 += un;
                        results.push(v);
                    }
                    None => {
                        counts.1 += 1;
                        results.push(json!({ "address": format!("{a:x}"), "name": name, "compiled": true, "found": false }));
                    }
                }
                if object.is_none() {
                    parsed.remove(&key);
                }
            }
        }
    }
    let mut out = json!({
        "compiler": r.to_json(),
        "command": if r.family == "msvc" && crate::switches::on("KIRE_MSVC_AS_CLANG") {
            format!("clang for the MSVC ABI -O{} (standing in for {})", r.optimization, r.describe())
        } else {
            r.describe()
        },
        "via": via_name,
        "compile_seconds": round3(compile_seconds),
        "functions": results.len(),
        "compared": sums.2,
        "not_compiling": counts.0,
        "not_found": counts.1,
        "not_decompiled": counts.2,
        "score": if sums.2 > 0 { Some(round3(sums.0 / sums.2 as f64)) } else { None },
        "exact": if sums.2 > 0 { Some(round3(sums.1 / sums.2 as f64)) } else { None },
        "unordered": if sums.2 > 0 { Some(round3(sums.3 / sums.2 as f64)) } else { None },
    });
    // Each mnemonic's count on both sides: what one side has more of.
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    diffs.retain(|(a, b), n| match a.as_str() {
        "#" => {
            counts.entry(b.clone()).or_default().0 += *n;
            false
        }
        "##" => {
            counts.entry(b.clone()).or_default().1 += *n;
            false
        }
        _ => true,
    });
    let mut skew: Vec<(&String, &(usize, usize))> = counts.iter().collect();
    skew.sort_by_key(|(m, (a, b))| (std::cmp::Reverse(a.abs_diff(*b)), (*m).clone()));
    out["mnemonics"] = skew
        .iter()
        .take(60)
        .map(|(m, (a, b))| json!({ "mnemonic": m, "binary": a, "recompiled": b }))
        .collect();
    let mut top: Vec<((String, String), usize)> = diffs.into_iter().collect();
    top.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    out["differences"] = top
        .iter()
        .take(40)
        .map(|((a, b), n)| json!({ "binary": a, "recompiled": b, "count": n }))
        .collect();
    if full {
        match results.into_iter().next() {
            Some(f) => {
                for (k, v) in f.as_object().into_iter().flatten() {
                    out[k] = v.clone();
                }
            }
            None => return Err((422, "the function wasn't decompiled".into())),
        }
    } else {
        out["results"] = Value::Array(results);
    }
    if want_source {
        out["source"] = json!(source);
    }
    Ok(out)
}

pub struct CliOpts<'a> {
    pub function: Option<&'a str>,
    pub server: Option<&'a str>,
    pub object: Option<&'a std::path::Path>,
    pub source_out: Option<&'a std::path::Path>,
    pub keep: Option<&'a std::path::Path>,
    pub external: Option<(&'a std::path::Path, Option<&'a std::path::Path>)>,
    pub as_json: bool,
}

/// `db recompile`: the text.
pub fn cli(
    conn: &Connection,
    binary: &str,
    opts: &CliOpts,
    out: &mut String,
) -> Result<(), String> {
    let CliOpts {
        function,
        server,
        object,
        source_out,
        keep,
        external,
        as_json,
    } = *opts;
    let b = super::query::one(conn, binary)?;
    let x = match external {
        Some((d, p)) => Some(super::external::load_for(conn, b.id, d, p)?),
        None => None,
    };
    let only = match function {
        Some(f) => {
            let found = super::funcs::find(conn, b.id, f).map_err(|e| e.to_string())?;
            match found.as_slice() {
                [x] => Some(x.address as u64),
                [] => return Err(format!("no function '{f}' in {}", b.name)),
                _ => return Err(format!("'{f}' matches several functions; use the address")),
            }
        }
        None => None,
    };
    let obj = match object {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    // Only the C: to compile elsewhere.
    if let Some(p) = source_out
        && obj.is_none()
        && server.is_none()
    {
        let size = match only {
            Some(a) => Some((a, function_size(conn, b.id, a)?)),
            None => None,
        };
        let (unit, done) = super::serve::compilable_unit(conn, b.id, size).map_err(|(_, m)| m)?;
        let arch = binary_arch(conn, b.id);
        let r = recipe(
            conn,
            b.id,
            arch,
            binary_format(conn, b.id).starts_with("pe"),
        );
        let text = if r.family == "msvc" {
            to_msvc(&unit)
        } else {
            unit
        };
        std::fs::write(p, &text).map_err(|e| format!("{}: {e}", p.display()))?;
        out.push_str(&format!(
            "{} functions written to {}; compile it with: {}\n",
            done.len(),
            p.display(),
            r.describe()
        ));
        return Ok(());
    }
    let v = recompile(
        conn,
        b.id,
        &RecompileOpts {
            only,
            via: server,
            object: obj,
            want_source: source_out.is_some(),
            keep,
            external: x.as_ref(),
        },
    )
    .map_err(|(_, m)| m)?;
    if let Some(p) = source_out {
        std::fs::write(p, v["source"].as_str().unwrap_or(""))
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if as_json {
        let mut v = v;
        if let Some(m) = v.as_object_mut() {
            m.remove("source");
        }
        out.push_str(&serde_json::to_string_pretty(&v).unwrap_or_default());
        out.push('\n');
        return Ok(());
    }
    out.push_str(&format!(
        "compiled with {} on {} in {:.1}s\n",
        v["command"].as_str().unwrap_or(""),
        v["via"].as_str().unwrap_or(""),
        v["compile_seconds"].as_f64().unwrap_or(0.0)
    ));
    let pct = |x: &Value| {
        x.as_f64()
            .map_or("-".to_string(), |x| format!("{:.1}%", x * 100.0))
    };
    if only.is_some() && v["compiled"].as_bool() == Some(false) {
        out.push_str(&format!(
            "{}: the decompiled code doesn't compile:\n{}\n",
            v["name"].as_str().unwrap_or(""),
            v["errors"].as_str().unwrap_or("")
        ));
        return Ok(());
    }
    if only.is_some() {
        out.push_str(&format!(
            "{}: score {} (exact {}, in any order {}), {} instructions in the binary, {} recompiled\n\n",
            v["name"].as_str().unwrap_or(""),
            pct(&v["score"]),
            pct(&v["exact"]),
            pct(&v["unordered"]),
            v["instructions"][0],
            v["instructions"][1]
        ));
        let o = v["original"].as_array().cloned().unwrap_or_default();
        let n = v["recompiled"].as_array().cloned().unwrap_or_default();
        let cell = |x: Option<&Value>| -> String {
            x.map(|x| {
                format!(
                    "{:>8} {}",
                    x[0].as_str().unwrap_or(""),
                    x[1].as_str().unwrap_or("")
                )
            })
            .unwrap_or_default()
        };
        let rows: Vec<(Option<usize>, Option<usize>)> = match v["rows"].as_array() {
            Some(r) => r
                .iter()
                .map(|x| {
                    (
                        x[0].as_u64().map(|i| i as usize),
                        x[1].as_u64().map(|i| i as usize),
                    )
                })
                .collect(),
            None => (0..o.len().max(n.len()))
                .map(|i| ((i < o.len()).then_some(i), (i < n.len()).then_some(i)))
                .collect(),
        };
        for (i, j) in rows {
            let a = cell(i.and_then(|i| o.get(i)));
            let b = cell(j.and_then(|j| n.get(j)));
            let same = match (i.and_then(|i| o.get(i)), j.and_then(|j| n.get(j))) {
                (Some(x), Some(y)) => {
                    if mnemonic(x[1].as_str().unwrap_or(""))
                        == mnemonic(y[1].as_str().unwrap_or(""))
                    {
                        ' '
                    } else {
                        '|'
                    }
                }
                (Some(_), None) => '<',
                _ => '>',
            };
            let a: String = a.chars().take(56).collect();
            out.push_str(&format!("{a:<56} {same} {b}\n"));
        }
        return Ok(());
    }
    out.push_str(&format!(
        "{} functions: {} compared, score {} (exact {}, in any order {}); {} don't compile, {} not in the object file, {} not decompiled\n",
        v["functions"],
        v["compared"],
        pct(&v["score"]),
        pct(&v["exact"]),
        pct(&v["unordered"]),
        v["not_compiling"],
        v["not_found"],
        v["not_decompiled"]
    ));
    let diffs: Vec<&Value> = v["differences"].as_array().into_iter().flatten().collect();
    if !diffs.is_empty() {
        out.push_str("what differs most (the binary's instruction -> the recompiled one):\n");
        for d in diffs.iter().take(15) {
            let side = |k: &str| match d[k].as_str().unwrap_or("") {
                "" => "(none)".to_string(),
                m => m.to_string(),
            };
            out.push_str(&format!(
                "  {:>6}  {} -> {}\n",
                d["count"],
                side("binary"),
                side("recompiled")
            ));
        }
    }
    let mut rows: Vec<&Value> = v["results"].as_array().into_iter().flatten().collect();
    rows.sort_by(|a, b| {
        a["score"]
            .as_f64()
            .unwrap_or(-1.0)
            .total_cmp(&b["score"].as_f64().unwrap_or(-1.0))
    });
    for r in rows {
        let state = if r["compiled"].as_bool() == Some(false) {
            "doesn't compile".to_string()
        } else if r["found"].as_bool() == Some(false) {
            "not in the object file".to_string()
        } else {
            format!(
                "{:>6} {:>6}  {:>5} {:>5}",
                pct(&r["score"]),
                pct(&r["exact"]),
                r["instructions"][0],
                r["instructions"][1]
            )
        };
        out.push_str(&format!(
            "{:>10}  {:<40} {state}\n",
            r["address"].as_str().unwrap_or(""),
            r["name"].as_str().unwrap_or("")
        ));
    }
    Ok(())
}

fn function_size(conn: &Connection, binary_id: i64, a: u64) -> Result<u64, String> {
    conn.query_row(
        "SELECT size FROM functions WHERE binary_id = ?1 AND address = ?2",
        rusqlite::params![binary_id, a as i64],
        |r| r.get::<_, i64>(0),
    )
    .map(|s| s as u64)
    .map_err(|e| e.to_string())
}

fn binary_format(conn: &Connection, binary_id: i64) -> String {
    conn.query_row(
        "SELECT format FROM binaries WHERE id = ?1",
        [binary_id],
        |r| r.get(0),
    )
    .unwrap_or_default()
}

fn binary_arch(conn: &Connection, binary_id: i64) -> Arch {
    let a: String = conn
        .query_row(
            "SELECT arch FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .unwrap_or_default();
    if a.contains("aarch64") {
        Arch::Aarch64
    } else if a == "arm" || a.starts_with("arm") || a.starts_with("thumb") {
        Arch::Arm
    } else if a.starts_with("mips") {
        Arch::Mips
    } else if a.contains("rv32") || a == "riscv32" {
        Arch::RiscV32
    } else if a.contains("riscv") || a.contains("rv64") {
        Arch::RiscV64
    } else if a.contains("x86-64") {
        Arch::X86_64
    } else if a.contains("i386") {
        Arch::X86
    } else {
        Arch::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpp_globals_demangled_name_is_a_c_name() {
        assert_eq!(
            c_names("_ZN8tinyxml211XMLDocument11_errorNamesE"),
            vec!["_ZN8tinyxml211XMLDocument11_errorNamesE", "tinyxml2__XMLDocument___errorNames"]
        );
        // (A function's, with its parameters, not: the functions name it.)
        assert_eq!(c_names("_ZN1n4nameEi"), vec!["_ZN1n4nameEi"]);
        assert_eq!(c_names("gPass"), vec!["gPass"]);
    }

    #[test]
    fn thiscall_members_left_as_they_are() {
        let u = "int __attribute__((thiscall)) Value(void* this, int a);\nint f(struct s* p) { return Value(p, 1) + p->vtbl->Value(p, 1); }\n";
        let t = thiscall_as_fastcall(u);
        assert!(t.contains("Value(p, 0, 1) + p->vtbl->Value(p, 1)"), "{t}");
    }

    #[test]
    fn cast_pops_note_reads_the_calls() {
        let src = "// f at 0x40c1d0: saves esi\n// note: calls whose callee takes its arguments off: 0x40c1dc (8 bytes), 0x40c20a (12 bytes)\nint f(void) {}\n";
        assert_eq!(cast_pops_note(src), vec![(0x40c1dc, 8), (0x40c20a, 12)]);
        assert!(cast_pops_note("// note: parameter types inferred\n").is_empty());
    }

    #[test]
    fn masks_and_mnemonics() {
        assert_eq!(mnemonic("rep stos QWORD PTR es:[rdi],rax"), "rep stos");
        assert_eq!(mnemonic("ldr x8, [x8, #9496]"), "ldr");
        assert_eq!(
            masked("mov    eax,DWORD PTR [rip+0x2d8f]        # 0x4010"),
            "mov eax,DWORD PTR [rip+N]"
        );
        assert_eq!(masked("ldr x8, [x8, #9496]"), "ldr x8, [x8, #N]");
        assert_eq!(masked("call   1040 <foo>"), "call N");
    }

    #[test]
    fn alignment() {
        let a = ["push", "mov", "add", "ret"];
        let b = ["push", "mov", "sub", "add", "ret"];
        let (d, rows) = align(&a, &b, true);
        assert_eq!(d, 1);
        let rows = rows.unwrap();
        assert_eq!(rows.len(), 5);
        assert!(rows.contains(&(None, Some(2))));
    }

    #[test]
    fn msvc_crt_header_structs_left_out() {
        // (A PDB's run-time types: corecrt.h has these; change 467.)
        let u = "#include <stdint.h>\ntypedef struct __crt_locale_pointers __crt_locale_pointers;\nstruct __crt_locale_pointers {\n    struct __crt_locale_data* locinfo;\n    union {\n        int a;\n    } u;\n} __attribute__((packed, aligned(8)));\nstruct mine {\n    __crt_locale_pointers p;\n} __attribute__((packed, aligned(8)));\nint f(__crt_locale_pointers* p);\n";
        let m = to_msvc(u);
        assert!(!m.contains("struct __declspec(align(8)) __crt_locale_pointers"), "{m}");
        assert!(!m.contains("locinfo"), "{m}");
        assert!(m.contains("typedef struct __crt_locale_pointers __crt_locale_pointers;"), "{m}");
        assert!(m.contains("struct __declspec(align(8)) mine {"), "{m}");
        assert!(m.contains("int f(__crt_locale_pointers* p);"), "{m}");
    }

    #[test]
    fn msvc_inline_asm_braced() {
        // (32-bit MSVC's `__asm fnstsw v; return v; }`: everything after the
        // `;` an asm comment, the rest of the function gone; every x86 unit
        // failed to compile, change 480. Braced, the `;` after it is C's.)
        for line in MSVC_HELPERS.lines() {
            for part in line.split("__asm").skip(1) {
                if part.starts_with("__") || part.starts_with('(') {
                    continue; // `__asm__` (GNU C)
                }
                assert!(part.trim_start().starts_with('{'), "{line}");
            }
        }
    }

    #[test]
    fn msvc_literals_and_types_chosen() {
        assert_eq!(compound_literals("f((tag){}, (v){0}); if (x) {", false), "f((tag){0}, (v){0}); if (x) {");
        assert_eq!(compound_literals("f((struct tag){}, (v){0, 1});", true), "f(tag{}, v{0, 1});");
        let o = overloads("#define __lo(x) _Generic((x), __m128: __lo_v, default: __b64_i)(x)\nint a;\n");
        assert!(o.contains("static inline auto __lo(__m128 x) { return __lo_v(x); }\n"), "{o}");
        assert!(o.contains("template <class T> static inline auto __lo(T x) { return __b64_i((int64_t)x); }\n"), "{o}");
        assert!(o.ends_with("int a;\n") && !o.contains("_Generic"), "{o}");
    }

    #[test]
    fn msvc_intrinsic_functions_defined() {
        // (Change 926: the C runtime's `strlen` defined, cl's C2169.)
        let m = to_msvc("size_t strlen(char* s)\n{\n    return 0;\n}\nint frob(int x)\n{\n    return strlen(0);\n}\n");
        assert!(m.contains("#pragma function(strlen)\nsize_t strlen(char* s)\n{"), "{m}");
        assert!(!m.contains("#pragma function(frob)"), "{m}");
    }

    #[test]
    fn msvc_dialect() {
        // (The header's comment over three lines, as `emit::unit` writes
        // it: all of it replaced, none of it left outside a comment.)
        let u = "/* Decompiled by Kire: C that compiles (gcc, clang: -std=gnu17\n   -fno-strict-aliasing -fwrapv: memory is read as other types than\n   declared, and arithmetic wraps, as the machine does it). */\n#include <stdint.h>\ntypedef float __m128 __attribute__((vector_size(16), may_alias));\n#pragma GCC diagnostic ignored \"-Wint-conversion\"\nstruct node {\n    int value;\n    uint8_t _pad0[4];\n    struct node* next;\n} __attribute__((packed, aligned(8)));\n";
        let m = to_msvc(u);
        assert!(
            m.contains("#pragma pack(push, 1)\nstruct __declspec(align(8)) node {"),
            "{m}"
        );
        assert!(m.contains("};\n#pragma pack(pop)"), "{m}");
        assert!(!m.contains("__attribute__"), "{m}");
        assert!(m.contains("typedef union __declspec(align(16))"), "{m}");
        assert!(!m.contains("-fwrapv"), "{m}");
        // MSVC for ARM64 has `__rbit` of its own (382's MSVC run: every
        // ARM64 unit lost to "intrinsic function, cannot be defined").
        let m = to_msvc(&crate::decompile::emit::helpers_text());
        // (`__hi_u64` once, MSVC's: the GNU one, on a vector type MSVC
        // hasn't, left out; change 882.)
        assert_eq!(m.matches(" __hi_u64(__m128 x)").count(), 1, "{m}");
        assert!(
            m.contains("#if defined(_M_ARM64)\nunsigned int __rbit(unsigned int);\n#else\nstatic inline uint32_t __rbit("),
            "{m}"
        );
        // Every rotation the preamble has (439's x86 Lua: `__ror32` taken
        // out with GCC's helpers, a call of an undeclared function).
        for n in ["__rol", "__ror", "__rol32", "__ror32", "__rol16", "__ror16", "__rol8", "__ror8"] {
            assert!(m.contains(&format!(" {n}(uint")), "{n}: {m}");
        }
        // MSVC's intrinsics by their own prototypes: declared as functions
        // not otherwise declared, cl stopped with an internal compiler
        // error (412).
        let m = to_msvc("int64_t __writefsdword();\nint64_t __readfsdword();\nint64_t frob();\n");
        assert!(
            m.contains("void __writefsdword(unsigned long, unsigned long);")
                && m.contains("unsigned long __readfsdword(unsigned long);")
                && m.contains("int64_t frob();"),
            "{m}"
        );
        // thiscall as fastcall with an unused second argument (MSVC's C
        // has no thiscall): declarations, the definition, calls (428).
        let m = to_msvc(
            "int32_t __attribute__((thiscall)) m(void* a1, int32_t a2);\nint64_t __attribute__((thiscall)) n();\nint32_t __attribute__((thiscall)) m(void* a1, int32_t a2)\n{\n    return n(a1, f(a2, 1)) + n(a1) + m(a1, \"x,y\"[0]) + n();\n}\n",
        );
        assert!(m.contains("int32_t __fastcall m(void* a1, int __edx_, int32_t a2);"), "{m}");
        assert!(m.contains("int64_t __fastcall n();"), "{m}");
        assert!(m.contains("int32_t __fastcall m(void* a1, int __edx_, int32_t a2)\n{"), "{m}");
        assert!(
            m.contains("return n(a1, 0, f(a2, 1)) + n(a1, 0) + m(a1, 0, \"x,y\"[0]) + n(0, 0);"),
            "{m}"
        );
        // A call in another's first argument (429's MSVC run: a panic,
        // tinyxml2's x86 build lost).
        let m = to_msvc("int64_t __attribute__((thiscall)) n();\nint f(void)\n{\n    return n(n(n(1), 2), 3);\n}\n");
        assert!(m.contains("return n(n(n(1, 0), 0, 2), 0, 3);"), "{m}");
        let m = to_msvc("__attribute__((noreturn)) void luaD_throw(lua_State* L, int errcode);\n");
        assert!(m.contains("__declspec(noreturn) void luaD_throw("), "{m}");
        // A statement ending in `[0];` stays (only a member of no size goes).
        let m = to_msvc(
            "int f(void)\n{\n    return names[0];\n}\nstruct s {\n    int n;\n    uint8_t data[0];\n};\n",
        );
        assert!(
            m.contains("return names[0];") && !m.contains("data[0]"),
            "{m}"
        );
        // GCC's unit defines `_mm_cmpeq_epi8` with vector extensions, then
        // the lane helpers and `movemask` lane by lane: the lane helpers
        // before their first use, each definition once (389: the x64 CRT's
        // `strchr` didn't compile).
        let mut u = String::from("#define _mm_cmpeq_epi8(a, b) ((__m128)((__v16qi_)__as_vec(a) == (__v16qi_)__as_vec(b)))\n");
        u.push_str(&crate::decompile::neon::BASE.replace("const void *s", "void *s"));
        u.push_str(&crate::decompile::neon::sse("_mm_movemask_epi8").unwrap());
        u.push_str("\nint f(__m128 v) { return _mm_movemask_epi8(_mm_cmpeq_epi8(v, 0.0)); }\n");
        let m = to_msvc(&u);
        let first_use = m.find("__vcp(x").unwrap();
        assert!(m.find("void __vcp(").unwrap() < first_use, "{m}");
        let mut names = std::collections::HashSet::new();
        for n in m.lines().filter_map(helper_name) {
            assert!(names.insert(n), "{n} twice\n{m}");
        }
        assert!(m.contains("__s_mm_cmpeq_epi8(__m128 X"), "{m}");

        // AVX 256-bit vectors and `_mm256_*` intrinsics: `__m256` is defined
        // alongside `__m128`, and GNU statement-expression macros are lowered
        // to MSVC-safe lane helpers.
        let avx_u = "#include <stdint.h>\n#include <stdbool.h>\n\
typedef float __m128 __attribute__((vector_size(16), may_alias));\n\
typedef float __m256 __attribute__((vector_size(32), may_alias));\n\
#define _mm256_setzero_si256() ((__m256){0})\n\
#define _mm256_cmpeq_epi8(a, b) ({ __m256 _a = (a), _b = (b), _r; _r; })\n\
#define _mm256_movemask_epi8(a) ({ __m256 _a = (a); 0; })\n\
#define _mm256_testz_si256(a, b) ({ __m256 _a = (a), _b = (b); 1; })\n\
#define _mm_broadcastb_epi8(a) ({ signed char _b = 0; (__m128){0}; })\n\
/* Functions */\n\
int f(__m256 a, __m256 b)\n{\n\
    __m256 z = _mm256_setzero_si256();\n\
    __m256 c = _mm256_cmpeq_epi8(a, z);\n\
    __m128 k = _mm_broadcastb_epi8(b);\n\
    return _mm256_movemask_epi8(c) + _mm256_testz_si256(a, b) + (int)__lo_i64(a) + (int)__lo_i64(k);\n\
}\n";
        let m = to_msvc(avx_u);
        assert!(m.contains("typedef union __declspec(align(32))"), "{m}");
        assert!(m.contains("} __m256;"), "{m}");
        assert!(m.contains("__s_mm256_setzero_si256"), "{m}");
        assert!(m.contains("__s_mm256_cmpeq_epi8"), "{m}");
        assert!(m.contains("__s_mm256_movemask_epi8"), "{m}");
        assert!(m.contains("__s_mm256_testz_si256"), "{m}");
        assert!(m.contains("__s_mm_broadcastb_epi8"), "{m}");
        assert!(!m.contains("({"), "GNU statement expression leaked:\n{m}");
    }

    #[test]
    fn a_compiler_that_failed_itself_is_asked_again() {
        let dir = std::env::temp_dir().join(format!("kire-compile-cache-{}", std::process::id()));
        let ask = |e: &str| super::cached(&dir, "cl", "int f;", || Err(e.to_string())).unwrap_err();
        assert_eq!(ask(""), "");
        assert_eq!(ask("c1: fatal error C1121: call to CryptoAPI failed"), "c1: fatal error C1121: call to CryptoAPI failed");
        assert_eq!(ask("unit.c(3): error C2065: 'x'"), "unit.c(3): error C2065: 'x'");
        assert_eq!(ask("another"), "unit.c(3): error C2065: 'x'");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spans_and_errors() {
        let u = "x\n/* kire: f */\n// f at 0x1040\nint f() {\n}\n/* kire: g */\n// g at 0x1050: saves rbx\nint g() {\n}\n";
        let s = function_spans(u);
        assert_eq!(s[0], (2, 5, "f".to_string(), Some(0x1040)));
        assert_eq!(s[1], (6, 9, "g".to_string(), Some(0x1050)));
        let e =
            error_lines("unit.c:8:3: error: oops\nunit.c(4): error C2065: x\nunit.c:2: warning: w");
        assert!(e.contains(&8) && e.contains(&4) && !e.contains(&2));
    }
}
