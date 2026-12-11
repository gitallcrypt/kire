/* Strings kept encoded and decoded when used, two ways:
   - `unscramble(dst, src, n)`: a rolling key (k = k * 7 + 3), into a
     buffer on the caller's stack;
   - `unhide(s)`: in place, each byte XOR its index plus 0x5a, until a
     byte decodes to 0.
   The encoded bytes are made by gen.py (printed into enc.h). */
#include <stdint.h>
#include "enc.h"

__declspec(dllimport) int __stdcall MessageBoxA(void *, const char *, const char *, unsigned);

__declspec(noinline) void unscramble(char *dst, const uint8_t *src, int n)
{
    uint8_t k = 0x3d;
    for (int i = 0; i < n; i++) {
        dst[i] = (char)(src[i] ^ k);
        k = (uint8_t)(k * 7 + 3);
    }
    dst[n] = 0;
}

__declspec(noinline) char *unhide(char *s)
{
    for (int i = 0;; i++) {
        s[i] ^= (char)(i + 0x5a);
        if (s[i] == 0)
            break;
    }
    return s;
}

void __stdcall entry(void)
{
    char title[32], text[64];
    unscramble(title, enc_title, sizeof enc_title);
    unscramble(text, enc_text, sizeof enc_text);
    MessageBoxA(0, text, title, 0);
    MessageBoxA(0, unhide(hidden_url), title, 0);
}
