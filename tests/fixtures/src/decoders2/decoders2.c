/* Strings kept encoded, decoded with arguments the caller works out:
   - a table of (bytes, length), writable so the compiler keeps the loop,
     walked until its end, each entry decoded
     by `unscramble` (a rolling key) into a buffer on the stack: the
     data and the length are loads from the table, in a loop;
   - `unxor` given a key and the key's length, counted by a call.
   The encoded bytes are made by gen.py (printed into enc.h). */
#include <stdint.h>
#include "enc.h"

__declspec(dllimport) int __stdcall MessageBoxA(void *, const char *, const char *, unsigned);

struct item {
    const uint8_t *p;
    int n;
};
struct item items[] = {
    {enc_a, sizeof enc_a}, {enc_b, sizeof enc_b}, {enc_c, sizeof enc_c}, {0, 0}};

__declspec(noinline) void unscramble(char *dst, const uint8_t *src, int n)
{
    uint8_t k = 0x3d;
    for (int i = 0; i < n; i++) {
        dst[i] = (char)(src[i] ^ k);
        k = (uint8_t)(k * 7 + 3);
    }
    dst[n] = 0;
}

__declspec(noinline) int count(const char *s)
{
    int n = 0;
    while (s[n])
        n++;
    return n;
}

__declspec(noinline) void unxor(char *dst, const uint8_t *src, int n, const char *key, int klen)
{
    for (int i = 0; i < n; i++)
        dst[i] = (char)(src[i] ^ key[i % klen]);
    dst[n] = 0;
}

void __stdcall entry(void)
{
    char buf[64];
    for (const struct item *it = items; it->p; it++) {
        unscramble(buf, it->p, it->n);
        MessageBoxA(0, buf, "Licence", 0);
    }
    const char *key = "K3y!";
    unxor(buf, enc_d, sizeof enc_d, key, count(key));
    MessageBoxA(0, buf, "Update", 0);
}
