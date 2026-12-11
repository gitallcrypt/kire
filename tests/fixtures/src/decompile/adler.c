/* Adler-32 inside a function whose registers also hold pointers: the
   remainders by 65521 are multiplications by a reciprocal of a sum read
   as 64 bits (`add eax, ecx; imul rax, r8`), the upper half zero only
   where the 32-bit add left it. rsobjdump's
   tests/fixtures/decompile/adler (gcc -O2). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

uint8_t *load(const char *path, size_t *n);

int checked(const char *path)
{
    size_t n;
    uint8_t *p = load(path, &n);
    if (!p || n < 4)
        return -1;
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n - 4; i++) {
        a = (a + p[i]) % 65521;
        b = (b + a) % 65521;
    }
    uint32_t want = (uint32_t)p[n - 4] | (uint32_t)p[n - 3] << 8 | (uint32_t)p[n - 2] << 16 | (uint32_t)p[n - 1] << 24;
    free(p);
    if (want != (b << 16 | a)) {
        fprintf(stderr, "%s: bad checksum\n", path);
        return 1;
    }
    return 0;
}

/* Fletcher-16 over a page whose first four bytes (where the sum is kept)
   count as zero: gcc keeps the sum in a copy (`mov rsi, rdx`) while the
   register gets the quotient, and the last remainder is read after the
   loop. */
int page_ok(const uint8_t *p, int n)
{
    uint32_t a = 0, b = 0;
    for (int i = 0; i < n; i++) {
        a = (a + (i < 4 ? 0 : p[i])) % 255;
        b = (b + a) % 255;
    }
    return ((uint32_t)p[0] | (uint32_t)p[1] << 8) == (b << 8 | a);
}
