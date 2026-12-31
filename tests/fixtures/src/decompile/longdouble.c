// `long double`: x87's 80-bit values on x86-64 (in memory, on the stack of
// a call, returned in st(0)), the C library's 16-byte ones on AArch64.
// Change 1045.
//
//   gcc -O2 -g -gdwarf-5 -fPIC -shared longdouble.c -o longdouble.so
//   clang (the same) -o longdouble-clang.so
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

struct total {
    long double sum;
    int count;
};

__attribute__((noinline)) void put(struct total *t, long double v) {
    t->sum += v;
    t->count++;
}

__attribute__((noinline)) long double mean(const struct total *t) {
    if (t->count == 0) return 0;
    return t->sum / t->count;
}

__attribute__((noinline)) int parse(const char *s, long double *out) {
    char *end;
    errno = 0;
    long double v = strtold(s, &end);
    if (*end || isnan(v) || errno == ERANGE && (v == HUGE_VALL || v == -HUGE_VALL)) return 0;
    if (out) *out = v;
    return 1;
}

__attribute__((noinline)) int text(char *buf, size_t n, long double v, int human) {
    if (isinf(v)) return snprintf(buf, n, v > 0 ? "inf" : "-inf");
    return snprintf(buf, n, human ? "%.17Lf" : "%.17Lg", v);
}

__attribute__((noinline)) int64_t rounded(double x) { return llroundl(x); }

__attribute__((noinline)) double narrow(const long double *v, int n) {
    long double most = v[0];
    for (int i = 1; i < n; i++)
        if (v[i] > most) most = v[i];
    return most;
}

// Integers, `double`s and `long double`s in a format, in its order; the
// parameters passed on in eight-byte halves (GCC).
int mixed(char *buf, long double v, double w, long double x) {
    return snprintf(buf, 64, "%Lf %d %f %Lf", x, 5, w, v) + 1;
}

// One of two formats, the argument set on the way (Redis's `ld2string`).
int either(char *buf, size_t n, long double v, int mode) {
    const char *fmt = "%Lf";
    if (mode == 2) {
        buf[0] = '0';
        fmt = "%La";
    }
    int l = snprintf(buf, n, fmt, v);
    if (l > 5) buf[5] = 0;
    return l;
}

// clang's `mov al, 1` beside a call's result.
__attribute__((noinline)) double sum(const double *p, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) s += p[i];
    return s;
}
void show(const double *p, int n) { printf("%g of %d\n", sum(p, n), n); }
