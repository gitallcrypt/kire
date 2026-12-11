/* sseints: x86's packed integer instructions through their intrinsics
   (SSE2 to SSE4.1: pcmpeqb and pmovmskb, psadbw, pmaddwd, packuswb,
   pshufb, pmulld, pminud, pblendw, pinsrd/pextrb, palignr, pextrw,
   movmskps, sqrtps), each beside the same computed one element at a time:
   main prints the scalar results' sum and how many vector ones differ.
   For the emulator (change 389): `run sseints main` prints what the
   AArch64 build (-DPLAIN_ONLY: the scalar code alone) prints, and 0
   differences. Built, never run natively. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#ifdef PLAIN_ONLY
#define len_sse len_plain
#define sum_sse sum_plain
#define dot_sse dot_plain
#define upper_sse upper_plain
#define narrow_sse narrow_plain
#define reverse_sse reverse_plain
#define mix_sse mix_plain
#define floats_sse floats_plain
#else
#include <smmintrin.h>
#endif

#ifndef PLAIN_ONLY
__attribute__((noinline)) int len_sse(const char *s)
{
    /* (16-byte aligned blocks: the caller's buffers are.) */
    const __m128i zero = _mm_setzero_si128();
    for (int i = 0;; i += 16) {
        __m128i v = _mm_load_si128((const __m128i *)(s + i));
        int m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero));
        if (m)
            return i + __builtin_ctz(m);
    }
}
#endif

__attribute__((noinline)) int len_plain(const char *s)
{
    int n = 0;
    while (s[n])
        n++;
    return n;
}

#ifndef PLAIN_ONLY
__attribute__((noinline)) unsigned sum_sse(const uint8_t *a)
{
    __m128i s = _mm_setzero_si128();
    for (int i = 0; i < 64; i += 16)
        s = _mm_add_epi64(s, _mm_sad_epu8(_mm_loadu_si128((const __m128i *)(a + i)), _mm_setzero_si128()));
    return (unsigned)_mm_extract_epi16(s, 0) + (unsigned)_mm_extract_epi16(s, 4);
}
#endif

__attribute__((noinline)) unsigned sum_plain(const uint8_t *a)
{
    unsigned s = 0;
    for (int i = 0; i < 64; i++)
        s += a[i];
    return s;
}

#ifndef PLAIN_ONLY
__attribute__((noinline)) int dot_sse(const int16_t *a, const int16_t *b)
{
    __m128i s = _mm_setzero_si128();
    for (int i = 0; i < 32; i += 8)
        s = _mm_add_epi32(s, _mm_madd_epi16(_mm_loadu_si128((const __m128i *)(a + i)),
                                            _mm_loadu_si128((const __m128i *)(b + i))));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0x4e));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 0xb1));
    return _mm_cvtsi128_si32(s);
}
#endif

__attribute__((noinline)) int dot_plain(const int16_t *a, const int16_t *b)
{
    int s = 0;
    for (int i = 0; i < 32; i++)
        s += a[i] * b[i];
    return s;
}

#ifndef PLAIN_ONLY
__attribute__((noinline)) void upper_sse(uint8_t *s)
{
    const __m128i a1 = _mm_set1_epi8('a' - 1), z1 = _mm_set1_epi8('z' + 1), d = _mm_set1_epi8(32);
    for (int i = 0; i < 32; i += 16) {
        __m128i v = _mm_loadu_si128((__m128i *)(s + i));
        __m128i in = _mm_and_si128(_mm_cmpgt_epi8(v, a1), _mm_cmplt_epi8(v, z1));
        _mm_storeu_si128((__m128i *)(s + i), _mm_sub_epi8(v, _mm_and_si128(in, d)));
    }
}
#endif

__attribute__((noinline)) void upper_plain(uint8_t *s)
{
    for (int i = 0; i < 32; i++)
        if (s[i] >= 'a' && s[i] <= 'z')
            s[i] -= 32;
}

#ifndef PLAIN_ONLY
__attribute__((noinline)) void narrow_sse(const int16_t *a, uint8_t *out)
{
    __m128i lo = _mm_srai_epi16(_mm_loadu_si128((const __m128i *)a), 2);
    __m128i hi = _mm_srai_epi16(_mm_loadu_si128((const __m128i *)(a + 8)), 2);
    _mm_storeu_si128((__m128i *)out, _mm_packus_epi16(lo, hi));
}
#endif

__attribute__((noinline)) void narrow_plain(const int16_t *a, uint8_t *out)
{
    for (int i = 0; i < 16; i++) {
        int v = a[i] >> 2;
        out[i] = v < 0 ? 0 : v > 255 ? 255 : (uint8_t)v;
    }
}

#ifndef PLAIN_ONLY
__attribute__((noinline)) void reverse_sse(uint8_t *a)
{
    const __m128i r = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    _mm_storeu_si128((__m128i *)a, _mm_shuffle_epi8(_mm_loadu_si128((__m128i *)a), r));
}
#endif

__attribute__((noinline)) void reverse_plain(uint8_t *a)
{
    for (int i = 0; i < 8; i++) {
        uint8_t t = a[i];
        a[i] = a[15 - i];
        a[15 - i] = t;
    }
}

/* pmovzxbd, pmulld, pminud, pmaxsd, pblendw, pinsrd, pextrb, palignr. */
#ifndef PLAIN_ONLY
__attribute__((noinline)) unsigned mix_sse(const uint8_t *a, const uint32_t *b, uint32_t k)
{
    __m128i w = _mm_cvtepu8_epi32(_mm_cvtsi32_si128(*(const int *)a));
    __m128i v = _mm_loadu_si128((const __m128i *)b);
    __m128i p = _mm_mullo_epi32(w, v);
    __m128i m = _mm_min_epu32(p, _mm_set1_epi32(100000));
    __m128i x = _mm_max_epi32(m, _mm_set1_epi32((int)k));
    __m128i y = _mm_blend_epi16(x, v, 0x0c);
    y = _mm_insert_epi32(y, (int)k * 3, 3);
    __m128i z = _mm_alignr_epi8(y, x, 6);
    return (unsigned)_mm_extract_epi8(z, 1) + (unsigned)_mm_extract_epi8(z, 9) * 256
         + (unsigned)_mm_extract_epi16(y, 7) * 65536u;
}
#endif

__attribute__((noinline)) unsigned mix_plain(const uint8_t *a, const uint32_t *b, uint32_t k)
{
    uint32_t x[4], y[4];
    for (int i = 0; i < 4; i++) {
        uint32_t p = a[i] * b[i];
        uint32_t m = p < 100000 ? p : 100000;
        x[i] = (int32_t)m > (int32_t)k ? m : k;
        y[i] = (i == 1) ? b[i] : x[i];
    }
    y[3] = k * 3;
    uint8_t xb[16], yb[16], z[16];
    memcpy(xb, x, 16);
    memcpy(yb, y, 16);
    for (int i = 0; i < 16; i++)
        z[i] = i + 6 < 16 ? xb[i + 6] : yb[i + 6 - 16];
    return z[1] + z[9] * 256u + (uint32_t)(yb[14] | yb[15] << 8) * 65536u;
}

/* movmskps of a compare, sqrtps. */
#ifndef PLAIN_ONLY
__attribute__((noinline)) int floats_sse(const float *f, float *out)
{
    __m128 v = _mm_loadu_ps(f);
    _mm_storeu_ps(out, _mm_sqrt_ps(v));
    return _mm_movemask_ps(_mm_cmplt_ps(v, _mm_set1_ps(4.0f)));
}
#endif

__attribute__((noinline)) int floats_plain(const float *f, float *out)
{
    int m = 0;
    for (int i = 0; i < 4; i++) {
        out[i] = __builtin_sqrtf(f[i]);
        m |= (f[i] < 4.0f) << i;
    }
    return m;
}

static char text[64] __attribute__((aligned(16))) = "Packed integers, run lane by lane.";
static uint8_t bytes[64];
static int16_t h1[32], h2[32];
static uint8_t s1[32], s2[32], n1[16], n2[16], r1[16], r2[16];
static uint32_t words[4] = { 7, 90000, 3, 40000 };
static float fl[4] = { 1.0f, 9.0f, 2.25f, 16.0f }, o1[4], o2[4];

int main(void)
{
    for (int i = 0; i < 64; i++)
        bytes[i] = (uint8_t)(i * 37 + 11);
    for (int i = 0; i < 32; i++) {
        h1[i] = (int16_t)(i * 1103 - 17000);
        h2[i] = (int16_t)(500 - i * 61);
        s1[i] = s2[i] = (uint8_t)"Mixed Case text, 32 bytes long!"[i];
    }
    for (int i = 0; i < 16; i++)
        r1[i] = r2[i] = (uint8_t)(i * 3);
    long sum = 0;
    int bad = 0;
    int a = len_plain(text), b = len_sse(text);
    sum += a, bad += a != b;
    unsigned u = sum_plain(bytes), v = sum_sse(bytes);
    sum += u, bad += u != v;
    a = dot_plain(h1, h2), b = dot_sse(h1, h2);
    sum += a, bad += a != b;
    upper_plain(s1), upper_sse(s2);
    bad += memcmp(s1, s2, 32) != 0;
    narrow_plain(h1, n1), narrow_sse(h1, n2);
    bad += memcmp(n1, n2, 16) != 0;
    reverse_plain(r1), reverse_sse(r2);
    bad += memcmp(r1, r2, 16) != 0;
    u = mix_plain(bytes, words, 12345), v = mix_sse(bytes, words, 12345);
    sum += u, bad += u != v;
    a = floats_plain(fl, o1), b = floats_sse(fl, o2);
    sum += a, bad += a != b || memcmp(o1, o2, 16) != 0;
    for (int i = 0; i < 32; i++)
        sum += s1[i] * (i + 1);
    for (int i = 0; i < 16; i++)
        sum += n1[i] * (i + 3) + r1[i] * (i + 5);
    printf("%ld %d\n", sum, bad);
    return bad;
}
