/* Strings kept encoded, decoded with arguments the caller works out:
   - a table of (bytes, length), writable so the compiler keeps the loop,
     walked until its end, each entry decoded
     by `unscramble` (a rolling key) into a buffer on the stack: the
     data and the length are loads from the table, in a loop;
   - `unxor` given a key and the key's length, counted by a call.
   The encoded bytes are made by gen.py (printed into enc.h).
   (decoders2.c on AArch64 Linux, gcc -O2: built, never run natively.) */
#include <stdint.h>
#include "enc.h"

#include <stdio.h>
static void show(const char *a, const char *b) { printf("%s: %s\n", b, a); }

struct item {
    const uint8_t *p;
    int n;
};
struct item items[] = {
    {enc_a, sizeof enc_a}, {enc_b, sizeof enc_b}, {enc_c, sizeof enc_c}, {0, 0}};

__attribute__((noinline)) void unscramble(char *dst, const uint8_t *src, int n)
{
    uint8_t k = 0x3d;
    for (int i = 0; i < n; i++) {
        dst[i] = (char)(src[i] ^ k);
        k = (uint8_t)(k * 7 + 3);
    }
    dst[n] = 0;
}

__attribute__((noinline)) int count(const char *s)
{
    int n = 0;
    while (s[n])
        n++;
    return n;
}

__attribute__((noinline)) void unxor(char *dst, const uint8_t *src, int n, const char *key, int klen)
{
    for (int i = 0; i < n; i++)
        dst[i] = (char)(src[i] ^ key[i % klen]);
    dst[n] = 0;
}

int main(void)
{
    char buf[64];
    for (const struct item *it = items; it->p; it++) {
        unscramble(buf, it->p, it->n);
        show(buf, "Licence");
    }
    const char *key = "K3y!";
    unxor(buf, enc_d, sizeof enc_d, key, count(key));
    show(buf, "Update");
    return 0;
}
