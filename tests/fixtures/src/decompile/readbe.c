// A big-endian number read a byte at a time: clang shifts the bytes of the
// low half in 32 bits, `(uint8_t)p[4] << 24`, an `int` in C, whose sign must
// not reach the high half (OpenSSL's `ossl_quic_vlint_decode_unchecked`).
// Change 1046.
//
//   clang -O2 -c readbe.c -o readbe.o
#include <stdint.h>

uint64_t decode(const unsigned char *p) {
    uint8_t first = p[0];
    if (!(first & 0x80)) return ((uint64_t)first << 24) | ((uint64_t)p[1] << 16) | ((uint64_t)p[2] << 8) | p[3];
    return ((uint64_t)(first & 0x3F) << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
        | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8) | p[7];
}

// A shift by `32 - r`, which clang computes as `-(r + 32)`: C says nothing
// of a shift by less than nothing, and recompiled the hash was 0 (OpenSSL's
// `OPENSSL_LH_strhash`).
uint64_t strhash(const char *c) {
    uint64_t ret = 0, n = 0x100;
    for (; *c; c++, n += 0x100) {
        uint64_t v = n | (uint64_t)*c;
        int r = (int)((v >> 2) ^ v) & 0x0f;
        ret = (ret << r) | (ret >> (32 - r));
        ret &= 0xFFFFFFFF;
        ret ^= v * v;
    }
    return (ret >> 16) ^ ret;
}
uint32_t rest(uint32_t x, int n) { return x >> (-n & 31); }
