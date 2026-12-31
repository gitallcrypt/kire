// The rounds of a hash in one block, under a stack protector: each value
// made of those before (change 1038).
#include <string.h>
typedef unsigned int u32;
#define ROL(x, n) ((x) << (n) | (x) >> (32 - (n)))
#define W(i) (w[(i) & 15] = ROL(w[((i) + 13) & 15] ^ w[((i) + 8) & 15] ^ w[((i) + 2) & 15] ^ w[(i) & 15], 1))
#define R(a, b, c, d, e, i) e += ((b & (c ^ d)) ^ d) + W(i) + 0x5a827999u + ROL(a, 5); b = ROL(b, 30);
#define R5(i) R(a, b, c, d, e, i) R(e, a, b, c, d, i + 1) R(d, e, a, b, c, i + 2) R(c, d, e, a, b, i + 3) R(b, c, d, e, a, i + 4)
__attribute__((noinline)) void rounds(u32 s[5], const unsigned char *in) {
    u32 w[16], a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
    memcpy(w, in, 64);
    R5(0) R5(5) R5(10) R5(15) R5(20) R5(25) R5(30) R5(35) R5(40) R5(45) R5(50) R5(55)
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
    memset(w, 0, sizeof w);
    __asm__ volatile("" : : "r"(w) : "memory");
}
int main(int argc, char **argv) { u32 s[5] = {argc}; rounds(s, (unsigned char *)argv[0]); return s[0]; }
