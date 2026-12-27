/* Floats as gcc and clang -O2 write them for SSE2 (change 1008): gcc -O2 -g
   -fstack-protector-strong -o floatops floatops.c -lm, clang -O2 -g -msse2
   -o floatops-clang floatops.c -lm; floatops-s, floatops-clang-s: stripped. */
#include <math.h>
#include <stdint.h>
#include <string.h>
#define N __attribute__((noinline))

N float down(float x) { return floorf(x); }
N int nearest(float x, float g) { return (int)floorf(x * g + 0.5f); }
N double cut(double x) { return trunc(x); }

/* A sum of floats, begun at 0; a constant that doesn't look like one. */
N float sum(const float *a, const float *b, int n) {
    float s = 0;
    for (int i = 0; i < n; i++) s += a[i] * b[n - 1 - i];
    return s;
}
N int loud(const float *a) { return a[0] > 1e-10f ? 5 : a[1] < 2.5f; }

/* The highest bit of a number that may be negative. */
N int log2i(int x) { return 31 - __builtin_clz(x); }

/* An unsigned number's bits, converted signed. */
N float square(uint32_t i, uint32_t n) {
    uint32_t k = (i + 1) >> 1;
    if (k) i -= 2 * k - 1;
    int v = (int16_t)((k - i) ^ -i);
    return (float)v * (float)v + (float)n;
}

/* Through a pointer to a function giving a double. */
N double dot(const float *a, const float *b, int n) { double s = 0; for (int i = 0; i < n; i++) s += a[i] * (double)b[i]; return s; }
N double dot2(const float *a, const float *b, int n) { return dot(b, a, n) * 2; }
double (*const DOT[2])(const float *, const float *, int) = {dot, dot2};
N void rows(const float *x, const float *t, int n, int m, float *out, int arch) {
    const float *p = x + m;
    for (int i = 0; i < m; i++) out[i] = (float)DOT[arch & 1](p--, t, n);
}

/* A float result set before the stack protector's check. */
void fill(float *, int);
N float worst(int n) {
    float buf[8];
    fill(buf, n);
    float m = 0;
    for (int i = 0; i < 8; i++) if (buf[i] > m) m = buf[i];
    return sqrtf(m) * 0.43157974f;
}
N void fill(float *p, int n) { for (int i = 0; i < 8; i++) p[i] = (float)(i * n); }

/* A float parameter copied whole. */
N void widen(float *a, int n, float c) {
    float k = c;
    for (int i = 0; i < n - 1; i++) { a[i] *= k; k *= c; }
    a[n - 1] *= k;
}

/* A row of a table, by a byte. */
const unsigned char gain[3][8] = {{1, 2, 3, 4, 5, 6, 7, 8}, {11, 12, 13, 14, 15, 16, 17, 18}, {21, 22, 23, 24, 25, 26, 27, 28}};
N int use(const unsigned char *p, int n) { return p[0] + n; }
N int row(signed char *t, int x) { t[0] = x >> 1; t[1] = x & 1; return use(gain[t[0]], 8) + x; }

/* Sign extended by halves (clang leaves the other half unset). */
N void blend(int16_t *d, const int16_t *a, const int16_t *b, int f, int n) {
    for (int i = 0; i < n; i++) d[i] = a[i] + (int16_t)(((b[i] - a[i]) * f) >> 2);
}

/* From the last element back: the address starts one before the array. */
N int back(const int16_t *a, int n) {
    int t[24], s = 0;
    for (int i = 0; i < n; i++) { t[i] = a[i] << 12; s += a[i]; }
    if (s > 4095) return 0;
    for (int i = n - 1; i > 0; i--) { if (t[i] > 1000000 || t[i] < -1000000) return i; t[i - 1] += t[i] >> 3; }
    return t[0];
}

int main(int c, char **v) {
    float a[16], b[16], o[4];
    int16_t p[32], q[32], r[32];
    signed char t[2];
    for (int i = 0; i < 16; i++) { a[i] = i * 0.37f - c; b[i] = c - i * 0.21f; }
    for (int i = 0; i < 32; i++) { p[i] = i * c; q[i] = 90 - i; }
    rows(a, b, 8, 4, o, c);
    widen(a, 8, 0.9f);
    blend(r, p, q, c, 32);
    double x = down(a[3]) + nearest(a[1], 3.0f) + cut(b[2]) + sum(a, b, 12) + loud(a) + log2i(-c) + square(c, 3)
             + o[1] + worst(c) + row(t, c) + r[7] + back(p, 20);
    return (int)x;
}
