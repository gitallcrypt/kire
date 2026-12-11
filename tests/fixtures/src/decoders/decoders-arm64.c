/* decoders.c's two decoders on AArch64 Linux (gcc -O2): strings kept
   encoded (enc.h from gen.py) and decoded when used, by a rolling key
   into a buffer on the caller's stack and by XOR with the index in place.
   Built, never run natively. */
#include <stdint.h>
#include <stdio.h>
#include "enc.h"

__attribute__((noinline)) void unscramble(char *dst, const uint8_t *src, int n)
{
    uint8_t k = 0x3d;
    for (int i = 0; i < n; i++) {
        dst[i] = (char)(src[i] ^ k);
        k = (uint8_t)(k * 7 + 3);
    }
    dst[n] = 0;
}

__attribute__((noinline)) char *unhide(char *s)
{
    for (int i = 0;; i++) {
        s[i] ^= (char)(i + 0x5a);
        if (s[i] == 0)
            break;
    }
    return s;
}

int main(void)
{
    char title[32], text[64];
    unscramble(title, enc_title, sizeof enc_title);
    unscramble(text, enc_text, sizeof enc_text);
    printf("%s: %s\n", title, text);
    puts(unhide(hidden_url));
    return 0;
}
