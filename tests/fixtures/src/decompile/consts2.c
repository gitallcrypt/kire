/* Known constants added in change 701: MurmurHash3's numbers, Keccak's
   round constants (a table), SM3's initial values. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t rotl32(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }

__attribute__((noinline)) uint32_t murmur3_32(const uint8_t *p, size_t n, uint32_t h)
{
    const uint32_t c1 = 0xcc9e2d51, c2 = 0x1b873593;
    size_t i;
    for (i = 0; i + 4 <= n; i += 4) {
        uint32_t k;
        memcpy(&k, p + i, 4);
        k *= c1;
        k = rotl32(k, 15);
        k *= c2;
        h ^= k;
        h = rotl32(h, 13);
        h = h * 5 + 0xe6546b64;
    }
    h ^= (uint32_t)n;
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    h ^= h >> 16;
    return h;
}

static const uint64_t round_constants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* Only the iota step of each round: enough to read the table. */
__attribute__((noinline)) void iotas(uint64_t *lane, int rounds)
{
    for (int i = 0; i < rounds; i++)
        *lane ^= round_constants[i];
}

__attribute__((noinline)) void sm3_start(volatile uint32_t *h)
{
    h[0] = 0x7380166f;
    h[1] = 0x4914b2b9;
    h[2] = 0x172442d7;
    h[3] = 0xda8a0600;
    h[4] = 0xa96f30bc;
    h[5] = 0x163138aa;
    h[6] = 0xe38dee4d;
    h[7] = 0xb0fb0e4e;
}

int main(int argc, char **argv)
{
    const char *s = argc > 1 ? argv[1] : "hello";
    uint64_t lane = strlen(s);
    uint32_t h[8];
    iotas(&lane, 24);
    sm3_start(h);
    printf("%08x %016llx %08x\n", murmur3_32((const uint8_t *)s, strlen(s), 1), (unsigned long long)lane, h[3]);
    return 0;
}
