/* runmips: MIPS programs on the emulator (change 395): main prints what
   its functions compute (a packed struct's unaligned words, float and
   double arithmetic, 64-bit numbers through libgcc, a switch's jump
   table, recursion, calls through pointers, the C library's string and
   memory functions, printf's %lld and %f), which the AArch64 build of
   the same source, run the same way, prints too. Built, never run
   natively. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct __attribute__((packed)) rec { char tag; int value; short n; unsigned int key; };

__attribute__((noinline)) int get(const struct rec *r) { return r->value + (int)r->key + r->n; }
__attribute__((noinline)) void put(struct rec *r, int v) { r->value = v; r->key = (unsigned)v * 3u; r->n = (short)(v - 1); }

__attribute__((noinline)) float mean(const float *f, int n)
{
    float s = 0;
    for (int i = 0; i < n; i++)
        s += f[i];
    return s / (float)n;
}

__attribute__((noinline)) double poly(double x) { return ((2.5 * x - 1.25) * x + 0.125) * x - 3.0; }

__attribute__((noinline)) long long mix64(long long a, long long b) { return a / 7 + (b % 1000003) * a - (a >> 5); }

__attribute__((noinline)) unsigned long long umix(unsigned long long a, unsigned b) { return a / b + a % (b + 1); }

__attribute__((noinline)) int pick(int k)
{
    switch (k) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 67;
    case 6: return 71;
    default: return -1;
    }
}

__attribute__((noinline)) int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static int twice(int x) { return 2 * x; }
static int square(int x) { return x * x; }
static int negate(int x) { return -x; }
static int (*const ops[])(int) = { twice, square, negate };

__attribute__((noinline)) int apply(int k, int x) { return ops[k % 3](x); }

__attribute__((noinline)) int toint(double d, float f) { return (int)d * 1000 + (int)(f * 10.0f); }

static const float fs[5] = { 1.5f, 2.25f, -0.75f, 8.0f, 3.0f };

int main(void)
{
    struct rec r = { 1, 0, 2, 3 };
    put(&r, 12345);
    int g = get(&r);
    char *buf = malloc(64);
    strcpy(buf, "packed and unaligned");
    size_t n = strlen(buf);
    int c = memcmp(buf, "packed", 6) == 0;
    long long m = mix64(123456789012LL, 987654321LL);
    unsigned long long u = umix(0xfedcba9876543210ULL, 1000);
    int p = 0;
    for (int k = -1; k < 9; k++)
        p = p * 3 + pick(k);
    int a = 0;
    for (int k = 0; k < 6; k++)
        a += apply(k, k + 4);
    printf("%d %u %d %lld %llu\n", g, (unsigned)n, c, m, u);
    printf("%d %d %d %d\n", p, fib(15), a, toint(-7.75, 2.5f));
    printf("%.3f %f %s\n", mean(fs, 5), poly(1.75), buf + 7);
    free(buf);
    return g & 0x7f;
}
