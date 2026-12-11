/* vecops: loops gcc -O3 makes AArch64 vector code of: interleaved loads
   and stores (ld2/ld3/st2/st3), table lookups (tbl), saturating adds,
   multiply-accumulate, absolute differences, popcounts, clamps, shifts, a
   fixed-point conversion. For the emulator: the AArch64 build prints what
   the x86-64 one does. Built, never run natively. */
#include <stdio.h>
#include <stdint.h>

struct rgb { uint8_t r, g, b; };

__attribute__((noinline)) void gray(const struct rgb *p, uint8_t *out, int n)
{
    for (int i = 0; i < n; i++)
        out[i] = (uint8_t)((p[i].r * 77 + p[i].g * 150 + p[i].b * 29) >> 8);
}

__attribute__((noinline)) void swap_pairs(uint16_t *a, int n)
{
    for (int i = 0; i < n; i += 2) {
        uint16_t t = a[i];
        a[i] = a[i + 1];
        a[i + 1] = t;
    }
}

__attribute__((noinline)) void add_sat(uint8_t *a, const uint8_t *b, int n)
{
    for (int i = 0; i < n; i++) {
        int s = a[i] + b[i];
        a[i] = s > 255 ? 255 : (uint8_t)s;
    }
}

__attribute__((noinline)) void reverse(uint8_t *a, int n)
{
    for (int i = 0; i < n / 2; i++) {
        uint8_t t = a[i];
        a[i] = a[n - 1 - i];
        a[n - 1 - i] = t;
    }
}

__attribute__((noinline)) int sad(const uint8_t *a, const uint8_t *b, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i] > b[i] ? a[i] - b[i] : b[i] - a[i];
    return s;
}

__attribute__((noinline)) float dot(const float *a, const float *b, int n)
{
    float s = 0;
    for (int i = 0; i < n; i++)
        s += a[i] * b[i];
    return s;
}

__attribute__((noinline)) int popcount_all(const uint8_t *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += __builtin_popcount(a[i]);
    return s;
}

__attribute__((noinline)) void clamp16(int16_t *a, int n, int16_t lo, int16_t hi)
{
    for (int i = 0; i < n; i++)
        a[i] = a[i] < lo ? lo : a[i] > hi ? hi : a[i];
}

__attribute__((noinline)) void shifts(uint32_t *a, int32_t *b, int n)
{
    for (int i = 0; i < n; i++) {
        a[i] = (a[i] >> 3) ^ (a[i] << 5);
        b[i] = b[i] >> 2;
    }
}

__attribute__((noinline)) int find_byte(const uint8_t *a, int n, uint8_t c)
{
    for (int i = 0; i < n; i++)
        if (a[i] == c)
            return i;
    return -1;
}

static float fa[33], fb[33];
static int16_t h[40];
static uint32_t ua[24];
static int32_t sb[24];
static struct rgb px[50];
static uint8_t g[50], x[64], y[64];
static uint16_t w[64];

int main(void)
{
    for (int i = 0; i < 50; i++) {
        px[i].r = (uint8_t)(i * 5);
        px[i].g = (uint8_t)(i * 11 + 3);
        px[i].b = (uint8_t)(i * 17 + 7);
    }
    for (int i = 0; i < 64; i++) {
        x[i] = (uint8_t)(i * 9);
        y[i] = (uint8_t)(i * 13 + 100);
        w[i] = (uint16_t)(i * 1000 + 7);
    }
    gray(px, g, 50);
    swap_pairs(w, 64);
    add_sat(x, y, 64);
    reverse(y, 64);
    for (int i = 0; i < 33; i++) { fa[i] = i * 0.25f; fb[i] = 3.0f - i * 0.125f; }
    for (int i = 0; i < 40; i++) h[i] = (int16_t)(i * 997 - 20000);
    for (int i = 0; i < 24; i++) { ua[i] = 0x12345u * (i + 1); sb[i] = -1000 * i + 7; }
    clamp16(h, 40, -5000, 9000);
    shifts(ua, sb, 24);
    long s = sad(x, y, 64) + popcount_all(y, 64) + find_byte(x, 64, x[37]) * 1000 + (long)(dot(fa, fb, 33) * 16);
    for (int i = 0; i < 40; i++) s += h[i] * (i + 1);
    for (int i = 0; i < 24; i++) s += (ua[i] & 0xffff) + sb[i];
    for (int i = 0; i < 50; i++) s += g[i] * (i + 1);
    for (int i = 0; i < 64; i++) s += w[i] * (i % 7) + x[i] * 3 + y[i] * (i + 2);
    printf("%ld\n", s);
    return 0;
}
