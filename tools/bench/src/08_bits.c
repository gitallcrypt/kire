// 08: bit manipulation, tables, 64-bit and floating point arithmetic.
#include <stdint.h>
#include <stdio.h>
#include "bench.h"

static uint32_t crc_table[256];

NOINLINE void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        crc_table[i] = c;
    }
}

NOINLINE uint32_t crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--)
        c = crc_table[(c ^ *p++) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

NOINLINE int popcount(uint32_t x)
{
    int n = 0;
    while (x) {
        x &= x - 1;
        n++;
    }
    return n;
}

NOINLINE uint32_t rotl(uint32_t x, int r) { return (x << (r & 31)) | (x >> (-r & 31)); }

NOINLINE uint32_t swap32(uint32_t x)
{
    return (x >> 24) | ((x >> 8) & 0xFF00) | ((x << 8) & 0xFF0000) | (x << 24);
}

NOINLINE uint64_t mul64(uint64_t a, uint64_t b, uint64_t m) { return (a * b) % m; }

NOINLINE int64_t div64(int64_t a, int64_t b) { return b ? a / b : 0; }

NOINLINE double newton_sqrt(double x)
{
    if (x <= 0)
        return 0;
    double g = x / 2;
    for (int i = 0; i < 20; i++)
        g = (g + x / g) / 2;
    return g;
}

NOINLINE float lerp(float a, float b, float t) { return a + (b - a) * t; }

NOINLINE int fixed_mul(int a, int b) { return (int)(((int64_t)a * b) >> 16); }

int main(int argc, char **argv)
{
    (void)argv;
    const uint8_t data[] = "The quick brown fox";
    crc_init();
    printf("%08x %d %08x %08x %llu %lld %.4f %.2f %d\n", crc32(data, sizeof data - 1), popcount(0xF0F0u * argc),
           rotl(0x12345678u, argc), swap32(0x11223344u + argc), (unsigned long long)mul64(1ull << 40, 12345 + argc, 1000003),
           (long long)div64(-1234567890123LL, argc + 6), newton_sqrt(2.0 * argc), lerp(1.0f, 3.0f, 0.25f * argc),
           fixed_mul(3 << 16, (argc << 15)));
    return 0;
}
