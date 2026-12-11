/* same: functions to show alike, or not, with a solver (change 396):
   built at -O0 and -O2, each function against itself in the other build
   (the same, proven), and against a variant that differs for some input
   (a constant off by one, signed against unsigned, a bound reversed).
   Built, never run. */
#include <stdint.h>

__attribute__((noinline)) int div100(int x) { return x / 100; }
__attribute__((noinline)) int div101(int x) { return x / 101; }
__attribute__((noinline)) int udiv100(int x) { return (int)((unsigned)x / 100u); }

__attribute__((noinline)) int clamp(int x, int lo, int hi) { return x < lo ? lo : x > hi ? hi : x; }
__attribute__((noinline)) int clamp_swapped(int x, int lo, int hi) { return x > hi ? hi : x < lo ? lo : x; }

__attribute__((noinline)) unsigned bits8(unsigned x)
{
    unsigned n = 0;
    for (int i = 0; i < 8; i++)
        n += (x >> i) & 1;
    return n;
}

__attribute__((noinline)) unsigned bits8_table(unsigned x)
{
    static const unsigned char nib[16] = { 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4 };
    return nib[x & 15] + nib[(x >> 4) & 15];
}

__attribute__((noinline)) void put2(int *p, int v)
{
    p[0] = v;
    p[1] = v + 1;
}

__attribute__((noinline)) void put2_late(int *p, int v)
{
    p[1] = v + 1;
    p[0] = v;
}

__attribute__((noinline)) int64_t mulsub(int64_t a, int64_t b) { return a * 7 - (b << 3) + (b >> 1); }

int main(int argc, char **argv)
{
    int v[2];
    put2(v, argc);
    put2_late(v, argc);
    return div100(argc) + div101(argc) + udiv100(argc) + clamp(argc, 1, 3) + clamp_swapped(argc, 1, 3)
         + (int)bits8((unsigned)argc) + (int)bits8_table((unsigned)argc) + v[1] + (int)mulsub(argc, argc);
}
