/* runa64: an AArch64 program for the emulator: the C library's functions
   through the PLT (strlen, malloc, memcpy, printf with a double), doubles
   in and out (v0), and loops gcc -O3 makes vector code of (sums, compares,
   widening, floats). Built for AArch64 and x86-64, never run natively:
   the two emulated runs print the same. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) double mean(const double *v, int n)
{
    double s = 0;
    for (int i = 0; i < n; i++)
        s += v[i];
    return n ? s / n : 0;
}

__attribute__((noinline)) char *shout(const char *s)
{
    size_t n = strlen(s);
    char *r = malloc(n + 2);
    memcpy(r, s, n);
    for (size_t i = 0; i < n; i++)
        if (r[i] >= 'a' && r[i] <= 'z')
            r[i] -= 32;
    r[n] = '!';
    r[n + 1] = 0;
    return r;
}

__attribute__((noinline)) long fib(int n)
{
    long a = 0, b = 1;
    while (n-- > 0) {
        long t = a + b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline)) int sum_array(const int *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return s;
}

__attribute__((noinline)) int count_eq(const unsigned char *s, int n, unsigned char c)
{
    int k = 0;
    for (int i = 0; i < n; i++)
        k += s[i] == c;
    return k;
}

__attribute__((noinline)) void widen(const unsigned char *s, unsigned short *d, int n)
{
    for (int i = 0; i < n; i++)
        d[i] = (unsigned short)(s[i] * 3 + 1);
}

__attribute__((noinline)) void scale(float *a, int n, float k)
{
    for (int i = 0; i < n; i++)
        a[i] = a[i] * k + 0.5f;
}

__attribute__((noinline)) int max_of(const int *a, int n)
{
    int m = a[0];
    for (int i = 1; i < n; i++)
        if (a[i] > m)
            m = a[i];
    return m;
}

static int ints[37];
static unsigned char bytes[45];
static unsigned short shorts[45];
static float floats[19];

int main(void)
{
    for (int i = 0; i < 37; i++)
        ints[i] = (i * 7919) % 1000 - 300;
    for (int i = 0; i < 45; i++)
        bytes[i] = (unsigned char)(i * 37 + 11);
    for (int i = 0; i < 19; i++)
        floats[i] = (float)i / 4;
    widen(bytes, shorts, 45);
    scale(floats, 19, 1.5f);
    long wsum = 0;
    for (int i = 0; i < 45; i++)
        wsum += shorts[i] * (i + 1);
    double fsum = 0;
    for (int i = 0; i < 19; i++)
        fsum += floats[i];
    printf("%d %d %d %ld %.4f\n", sum_array(ints, 37), count_eq(bytes, 45, bytes[5]),
           max_of(ints, 37), wsum, fsum);
    double v[4] = { 1.5, 2.5, 4.0, 8.0 };
    char *s = shout("hello arm");
    printf("%s %.3f %ld\n", s, mean(v, 4), fib(50));
    free(s);
    return (int)strlen(s ? "ok" : "");
}
