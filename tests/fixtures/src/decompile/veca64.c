/* veca64.c (change 364): the AArch64 crypto instructions (AES, SHA-1,
   SHA-256, the 64-bit polynomial multiply) and saturating shifts and
   multiplies, run in the emulator. Results checked against Unicorn. */
#include <arm_neon.h>
#include <stdint.h>
__attribute__((noinline)) void aes(uint8_t *s, const uint8_t *k) {
    uint8x16_t x = vld1q_u8(s), y = vld1q_u8(k);
    x = vaesmcq_u8(vaeseq_u8(x, y));
    x = vaesimcq_u8(vaesdq_u8(x, y));
    vst1q_u8(s, x);
}
__attribute__((noinline)) void sha(uint32_t *s, const uint32_t *w) {
    uint32x4_t a = vld1q_u32(s), b = vld1q_u32(s + 4), m = vld1q_u32(w);
    uint32x4_t t = vsha256hq_u32(a, b, m);
    b = vsha256h2q_u32(b, a, m);
    m = vsha256su0q_u32(m, b);
    m = vsha256su1q_u32(m, a, b);
    a = vsha1cq_u32(t, vgetq_lane_u32(m, 0), b);
    a = vsha1pq_u32(a, 5, m); a = vsha1mq_u32(a, 7, m);
    m = vsha1su0q_u32(m, a, b); m = vsha1su1q_u32(m, a);
    vst1q_u32(s, a); vst1q_u32(s + 4, b); vst1q_u32(s + 8, m);
    s[12] = vsha1h_u32(s[0]);
}
__attribute__((noinline)) void sat(int16_t *o, const int32_t *i, const int16_t *h) {
    int32x4_t a = vld1q_s32(i);
    int16x4_t n = vqshrn_n_s32(a, 3);
    int16x4_t r = vqrshrn_n_s32(a, 5);
    uint16x4_t u = vqshrun_n_s32(a, 2);
    int16x8_t x = vld1q_s16(h);
    int16x8_t q = vqshlq_n_s16(x, 4);
    int16x8_t d = vqdmulhq_s16(x, q);
    int16x8_t rd = vqrdmulhq_s16(x, q);
    int16x8_t ad = vqaddq_s16(x, d), sb = vqsubq_s16(x, rd);
    vst1_s16(o, n); vst1_s16(o + 4, r); vst1_u16((uint16_t *)o + 8, u);
    vst1q_s16(o + 12, q); vst1q_s16(o + 20, ad); vst1q_s16(o + 28, sb);
}
__attribute__((noinline)) void pm(uint64_t *o, uint64_t a, uint64_t b) {
    poly128_t p = vmull_p64(a, b); __builtin_memcpy(o, &p, 16);
}
int main(void) { return 0; }
