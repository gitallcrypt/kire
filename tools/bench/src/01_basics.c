// 01: arithmetic and simple conditions.
#include <stdio.h>
#include "bench.h"

NOINLINE int add3(int a, int b, int c) { return a + b + c; }
NOINLINE int muladd(int a, int b, int c) { return a * b + c; }
NOINLINE int divmod(int a, int b) { return a / b + a % b; }
NOINLINE unsigned udiv(unsigned a, unsigned b) { return a / b; }
NOINLINE int iabs(int x) { return x < 0 ? -x : x; }
NOINLINE int imax(int a, int b) { return a > b ? a : b; }
NOINLINE int clamp(int x, int lo, int hi)
{
    if (x < lo)
        return lo;
    if (x > hi)
        return hi;
    return x;
}
NOINLINE int sign(int x)
{
    if (x > 0)
        return 1;
    else if (x < 0)
        return -1;
    return 0;
}
NOINLINE int is_even(int x) { return (x & 1) == 0; }
NOINLINE long long wide(long long a, int b) { return a * b - (a >> 3); }

int main(int argc, char **argv)
{
    (void)argv;
    int x = argc * 7 - 20;
    printf("%d %d %d %u\n", add3(x, 2, 3), muladd(x, 3, 4), divmod(x + 100, argc + 2), udiv(100u, (unsigned)argc));
    printf("%d %d %d %d %d %lld\n", iabs(x), imax(x, 3), clamp(x, -5, 5), sign(x), is_even(x), wide(x, 5));
    return 0;
}
