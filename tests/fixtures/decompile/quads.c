// `long double` on AArch64 (change 1108): aarch64-linux-gnu-gcc -O2 -fPIC -shared -nostdlib -o quads.so quads.c
#include <math.h>
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
long double add3(long double a, long double b, double c) { return a * b + c; }
double down(long double x) { return (double)(x / 3.0L); }
float downf(long double x) { return (float)(x - 0.1L); }
int cmp(long double a, long double b) { return a < b ? -1 : a > b; }
int ge(long double a, long double b) { if (a >= b) return 7; return a == b ? 3 : 4; }
int ne(long double a, long double b) { return a != b; }
int le(long double a, double b) { return a <= b ? 10 : 20; }
int nan_(long double a) { return a != a; }
int unord(long double a, long double b) { return isunordered(a, b); }
long double sum(const long double *v, int n) { long double s = 0; for (int i = 0; i < n; i++) s += v[i]; return s; }
void put(long double *p, int i) { *p = i; }
void putu(long double *p, unsigned i, unsigned long long j) { p[0] = i; p[1] = j; }
long long toll(long double x) { return (long long)x; }
unsigned tou(long double x) { return (unsigned)x; }
unsigned long long toull(long double x) { return (unsigned long long)x; }
struct total { long double total, min, max; long count; char *name; };
void total_add(struct total *t, long double v) {
    t->total += v; if (v < t->min) t->min = v; if (v > t->max) t->max = v; t->count++; }
long double total_mean(struct total *t) { return t->count ? t->total / t->count : 0; }
long double scale(long double x) { if (isinf(x)) return LDBL_MAX; return x * 1e10L; }
long double neg(long double x) { return -x; }
long double absl(long double x) { return fabsl(x); }
int show(char *buf, size_t n, long double v) { return snprintf(buf, n, "%.17Lg", v); }
int parse(const char *s, long double *out) { char *e; long double v = strtold(s, &e); if (*e) return 0; *out = v; return 1; }
long double pick(int i, long double a, long double b) { return i ? a : b; }
long double swap(long double *a, long double *b) { long double t = *a; *a = *b; *b = t; return *a - *b; }
long double many(long double a, int k, long double b, double c, long double d) { return a + sum(&b, 1) * k - c * d; }
double from_unsigned(unsigned long x) { return x; }
int showd(char *buf, size_t n, double v) { return snprintf(buf, n, "%g", v); }
