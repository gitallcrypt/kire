/* A pointer one byte below a stack buffer, stepped before each store
 * (gcc's `strb r4, [lr, #1]!` with `lr = sp - 1`: 32-bit ARM SQLite's
 * putVarint64): the buffer's address less one, `buf - 1`, not a variable
 * of its own, whose stores would miss the buffer; and a size from
 * halfwords multiplied (`smlabb`, SQLite's sqlite3AllocateIndexObject)
 * (change 712; arm-linux-gnueabihf-gcc -O2 -g -fno-stack-protector). */
#include <stdio.h>
#define NI __attribute__((noinline))

NI int put_varint(unsigned char *p, unsigned long long v)
{
    int i, j, n;
    unsigned char buf[10];
    if (v & (0xffULL << 56)) {
        p[8] = (unsigned char)v;
        v >>= 8;
        for (i = 7; i >= 0; i--) {
            p[i] = (unsigned char)((v & 0x7f) | 0x80);
            v >>= 7;
        }
        return 9;
    }
    n = 0;
    do {
        buf[n++] = (unsigned char)((v & 0x7f) | 0x80);
        v >>= 7;
    } while (v != 0);
    buf[0] &= 0x7f;
    for (i = 0, j = n - 1; j >= 0; j--, i++)
        p[i] = buf[j];
    return n;
}

NI int index_size(short nCol, int nExtra)
{
    return ((5 * nCol + 9) & ~7) + ((4 * nCol + 7) & ~7) + 72 + nExtra;
}

int main(int argc, char **argv)
{
    unsigned char out[10] = { 0 };
    int n = put_varint(out, 300ULL * (unsigned)argc);
    printf("%d %02x %02x %d\n", n, out[0], out[1], index_size((short)argc, 2));
    return 0;
}
