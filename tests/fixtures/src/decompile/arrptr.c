/* A function pointer type taking a pointer to an array (`const unsigned
 * char L_[][16]`, OpenSSL's `ocb128_f`), a member of a struct: kept as
 * the typedef, its parameter a `void*`, not an opaque struct C can't put
 * in another (change 730) (gcc -O2 -g -fno-stack-protector
 * -fcf-protection=none). */
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))

typedef void (*stream_f)(const unsigned char *in, size_t blocks,
                         const unsigned char L_[][16], unsigned char sum[16]);

struct ctx {
    stream_f stream;
    unsigned char l[4][16];
    unsigned char sum[16];
    size_t done;
};

NI void xor_blocks(const unsigned char *in, size_t blocks,
                   const unsigned char L_[][16], unsigned char sum[16])
{
    for (size_t b = 0; b < blocks; b++)
        for (int i = 0; i < 16; i++)
            sum[i] ^= in[b * 16 + i] ^ L_[b & 3][i];
}

NI int run(struct ctx *c, const unsigned char *in, size_t len)
{
    if (c->stream == 0 || len < 16)
        return 0;
    c->stream(in, len / 16, (const unsigned char (*)[16])c->l, c->sum);
    c->done += len / 16;
    return 1;
}

int main(int argc, char **argv)
{
    struct ctx c;
    unsigned char buf[64];
    memset(&c, argc, sizeof c);
    memset(buf, 7, sizeof buf);
    c.stream = xor_blocks;
    printf("%d %d\n", run(&c, buf, sizeof buf), c.sum[0]);
    return 0;
}
