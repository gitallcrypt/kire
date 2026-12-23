/* Change 972: an index that is arithmetic on a byte, a value read several
   times by the next block's statement, an array of arrays on the stack, the
   address of an element through a pointer to an array, a parameter clang
   left out of a static function, an array whose place is in a list, and
   32-bit arithmetic widened to 64 bits. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

uint32_t table[256];
typedef unsigned char block[8];

uint32_t steps(uint32_t crc, const unsigned char *p, size_t n)
{
    if (n > 0) {
        crc = (crc >> 8) ^ table[(crc ^ p[0]) & 0xff];
        if (n > 1) {
            crc = (crc >> 8) ^ table[(crc ^ p[1]) & 0xff];
            if (n > 2) {
                crc = (crc >> 8) ^ table[(crc ^ p[2]) & 0xff];
                if (n > 3)
                    crc = (crc >> 8) ^ table[(crc ^ p[3]) & 0xff];
            }
        }
    }
    return crc;
}

uint64_t tail(uint64_t crc, const signed char *p, const signed char *end)
{
    while (p != end)
        crc = table[(uint8_t)(crc ^ *p++)] ^ (crc >> 8);
    return crc;
}

int rows(const char *name)
{
    char buf[5][256];
    snprintf(buf[4], sizeof buf[4], "%s.a", name);
    snprintf(buf[1], sizeof buf[1], "%s.b", name);
    snprintf(buf[0], sizeof buf[0], "%s.c", name);
    return rename(buf[1], buf[4]) + rename(buf[4], buf[0]);
}

uint32_t second(block *iv)
{
    uint32_t v;
    memcpy(&v, &(*iv)[4], 4);
    return v;
}

__attribute__((noinline)) static int kept(const char *unused, const char *name, int n)
{
    (void)unused;
    return printf("%s %d\n", name, n);
}

int calls(const char *a, int n) { return kept(a, "x", n) + kept("u", a, n + 1); }

__attribute__((noinline)) void fill(uint32_t *v, int n) { v[0] += n; v[1] ^= n; }

uint32_t pair(const uint32_t *in, int n)
{
    uint32_t t[2];
    t[0] = in[0];
    t[1] = in[1];
    for (int i = 0; i < n; i++) {
        t[0] ^= in[i];
        fill(t, i);
    }
    return t[0] + t[1];
}

uint64_t wide(const uint32_t *a, uint32_t b)
{
    uint32_t c = a[0] + b;
    uint32_t d = a[1] ^ b;
    return ((uint64_t)c * d >> 32) + ((uint64_t)(c < b) << 32) + ((uint64_t)a[2] + a[3]);
}

int main(int argc, char **argv)
{
    block b = {1, 2, 3, 4, 5, 6, 7, 8};
    uint32_t in[4] = {1, 2, 3, (uint32_t)argc};
    return (int)(steps(1, b, 4) + tail(3, (signed char *)b, (signed char *)b + 8) + rows(argv[0])
                 + second(&b) + calls(argv[0], argc) + pair(in, argc) + wide(in, 7));
}
