/* neonf.c (change 1009): AArch64's vector instructions on `float`s, the
   ones against one lane, a lane loaded or stored, shifts by a register,
   halving sums, differences and pairs, `bic` and `orr` with a constant.
   clang --target=aarch64-linux-gnu -O2 -nostdlib -static -fno-stack-protector
   -Wl,-e,all */
#include <arm_neon.h>
#include <stdint.h>
#define N __attribute__((noinline, used))
N void by_lane(float *o, const float *a, const float *k) {
    float32x4_t v = vld1q_f32(a), m = vld1q_f32(k), r = vmulq_laneq_f32(v, m, 1);
    r = vfmaq_laneq_f32(r, v, m, 2);
    r = vfmsq_laneq_f32(r, vld1q_f32(a + 4), m, 3);
    vst1q_f32(o, r);
}
N void by_lane2(double *o, const double *a, const double *k) {
    vst1q_f64(o, vfmaq_laneq_f64(vld1q_f64(o), vld1q_f64(a), vld1q_f64(k), 1));
}
N void by_lane_int(int32_t *o, const int32_t *a, const int32_t *k) {
    int32x4_t v = vld1q_s32(a), m = vld1q_s32(k);
    vst1q_s32(o, vmlaq_laneq_s32(vmulq_laneq_s32(v, m, 3), v, m, 1));
    vst1q_s32(o + 4, vqdmulhq_laneq_s32(v, m, 2));
}
N void lanes(float *o, const float *a, int i) {
    float32x4_t v = vld1q_dup_f32(a);
    v = vld1q_lane_f32(a + 3, v, 1);
    v = vld1q_lane_f32(a + i, v, 3);
    vst1q_f32(o, v);
    vst1q_lane_f32(o + 4 + i, v, 3);
}
N void compares(uint32_t *o, const float *a, const float *b) {
    float32x4_t x = vld1q_f32(a), y = vld1q_f32(b);
    vst1q_u32(o, vcgtq_f32(x, y));
    vst1q_u32(o + 4, vcgeq_f32(x, y));
    vst1q_u32(o + 8, vceqq_f32(x, y));
    vst1q_u32(o + 12, vcltzq_f32(x));
    vst1q_u32(o + 16, vcgtzq_f32(y));
    vst1q_u32(o + 20, vcagtq_f32(x, y));
}
N void signs(float *o, const float *a, const float *b) {
    float32x4_t x = vld1q_f32(a), y = vld1q_f32(b);
    vst1q_f32(o, vnegq_f32(x));
    vst1q_f32(o + 4, vabsq_f32(x));
    vst1q_f32(o + 8, vabdq_f32(x, y));
    vst1q_f32(o + 12, vmaxnmq_f32(x, y));
    vst1q_f32(o + 16, vminnmq_f32(x, y));
    vst1q_f32(o + 20, vrndmq_f32(x));
    vst1q_f32(o + 24, vpaddq_f32(x, y));
    vst1q_f32(o + 28, vsqrtq_f32(vabsq_f32(y)));
}
N void widths(double *o, float *f, const float *a) {
    float32x4_t v = vld1q_f32(a);
    float64x2_t l = vcvt_f64_f32(vget_low_f32(v)), h = vcvt_high_f64_f32(v);
    vst1q_f64(o, l);
    vst1q_f64(o + 2, h);
    vst1q_f32(f, vcvt_high_f32_f64(vcvt_f32_f64(vmulq_f64(l, h)), vaddq_f64(l, h)));
}
N void shifts(int32_t *o, const int32_t *a, const int32_t *by) {
    int32x4_t v = vld1q_s32(a), k = vld1q_s32(by);
    vst1q_s32(o, vshlq_s32(v, k));
    vst1q_s32(o + 4, vrshlq_s32(v, k));
    vst1q_u32((uint32_t *)o + 8, vshlq_u32(vreinterpretq_u32_s32(v), k));
}
N void halves(int16_t *o, const int16_t *a, const int16_t *b) {
    int16x8_t x = vld1q_s16(a), y = vld1q_s16(b);
    vst1q_s16(o, vhaddq_s16(x, y));
    vst1q_s16(o + 8, vrhaddq_s16(x, y));
    vst1q_s16(o + 16, vabdq_s16(x, y));
    vst1q_s16(o + 24, vabaq_s16(x, y, vextq_s16(x, y, 3)));
    vst1q_s32((int32_t *)o + 16, vpaddlq_s16(x));
    vst1q_s32((int32_t *)o + 20, vabal_s16(vabdl_s16(vget_low_s16(x), vget_low_s16(y)), vget_high_s16(x), vget_high_s16(y)));
}
N void constants(uint32_t *o, const uint32_t *a) {
    uint32x4_t v = vld1q_u32(a);
    vst1q_u32(o, vbicq_u32(v, vdupq_n_u32(0x30000)));
    vst1q_u32(o + 4, vorrq_u32(v, vdupq_n_u32(0x500)));
}
N void narrow(uint16_t *o, const uint32_t *a, const uint32_t *b) {
    vst1q_u16(o, vshrn_high_n_u32(vshrn_n_u32(vld1q_u32(a), 7), vld1q_u32(b), 5));
    vst1q_u16(o + 8, vmovn_high_u32(vmovn_u32(vld1q_u32(b)), vld1q_u32(a)));
}
N float scalars(float a, float b, float c) {
    float m = __builtin_fmaxf(a, b), n = __builtin_fminf(b, c);
    return __builtin_fabsf(m - n) * -(a * c);
}
N double pair(const double *p) {
    float64x2_t v = vld1q_f64(p);
    return vpaddd_f64(vmulq_f64(v, v));
}
N void swap2(uint32_t *o, const uint32_t *a) {
    uint32x4x2_t v = vld2q_u32(a);
    uint32x4_t t = v.val[0];
    v.val[0] = vaddq_u32(v.val[1], t);
    v.val[1] = t;
    vst2q_u32(o, v);
}
N void mul_add(int32_t *o, const int32_t *a, const int32_t *b) {
    int32x4_t x = vld1q_s32(a), y = vld1q_s32(b);
    vst1q_s32(o, vmlaq_s32(vld1q_s32(o), x, y));
    vst1q_s32(o + 4, vmlsq_s32(vld1q_s32(o + 4), x, y));
    vst1q_s32(o + 8, vqshlq_s32(x, y));
    vst1q_s32(o + 12, vrshrq_n_s32(x, 5));
}
N int32_t sum(const int32_t *a, const int32_t *b) {
    int64x2_t p = vmull_s32(vld1_s32(a), vld1_s32(b));
    int64x1_t s = vadd_s64(vget_low_s64(p), vget_high_s64(p));
    return (int32_t)vget_lane_s64(vrshr_n_s64(s, 15), 0);
}
N void high_halves(uint16_t *o, const uint32_t *a, const uint32_t *b) {
    uint32x4_t x = vld1q_u32(a), y = vld1q_u32(b);
    vst1q_u16(o, vsubhn_high_u32(vaddhn_u32(x, y), y, x));
    vst1q_u16(o + 8, vrsubhn_high_u32(vraddhn_u32(x, y), y, x));
    vst1q_u32((uint32_t *)o + 8, vclzq_u32(x));
    vst1q_u16(o + 24, vreinterpretq_u16_u32(vshll_high_n_u16(vreinterpretq_u16_u32(x), 16)));
}
N float one_lane(const float *a, float x) {
    float32x4_t v = vld1q_f32(a);
    float r;
    __asm__("fmul %s0, %s1, %2.s[1]\n fmla %s0, %s1, %2.s[2]" : "=&w"(r) : "w"(x), "w"(v));
    return r;
}
N float pick(int n, float x) {
    return (n > 1 ? 1.0f / 65536 : 1.0f / 32768) * x;
}
void all(void) { for (;;) ; }
