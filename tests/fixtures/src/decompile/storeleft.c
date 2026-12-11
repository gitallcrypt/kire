/* A function that computes a word and stores it last (OpenSSL's
 * `AES_encrypt` writing its block), the value left in eax at the return,
 * called only through a pointer: void (change 708). `mark_label` copies
 * one field of a struct to another and returns it (Lua's
 * `luaK_getlabel`): an int, as before (gcc -O2, stripped). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct fs { int pad[8]; int pc; int lasttarget; };

NI void mix(unsigned *out, const unsigned *in, unsigned k)
{
    unsigned a = in[0] ^ k, b = in[1] * k;
    out[0] = b + 1;
    out[1] = ((a << 7) | (a >> 25)) * 0x9e3779b1u;
}

NI int mark_label(struct fs *f)
{
    f->lasttarget = f->pc;
    return f->pc;
}

void (*volatile cipher)(unsigned *, const unsigned *, unsigned) = mix;

int main(int argc, char **argv)
{
    unsigned in[2] = { (unsigned)argc, 7 }, out[2];
    struct fs f = { { 0 }, argc, 0 };
    cipher(out, in, 3);
    printf("%u %u %d\n", out[0], out[1], mark_label(&f));
    return 0;
}
