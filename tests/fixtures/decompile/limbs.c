/* What Mbed TLS's code showed (tests/db.rs, change 1082), in C of its own.
     gcc   -O2 -fPIC -shared -g -gz -ffile-prefix-map=$PWD=. -Wl,--build-id=none -o limbs limbs.c
     clang -O2 -fPIC -shared -g -gz -fdebug-compilation-dir=. -Wl,--build-id=none -o limbs-clang limbs.c
     strip -o limbs-stripped limbs */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A byte shifted in 64 bits by a variable number. */
int limbs_read(uint64_t *X, size_t n, const unsigned char *in, size_t len) {
    if (n < len / 8 + (len % 8 != 0)) return -8;
    memset(X, 0, n * 8);
    for (size_t i = 0; i < len; i++) X[i / 8] |= ((uint64_t) in[i]) << ((i % 8) << 3);
    return 0;
}

/* Two numbers, 42 and 42, one after the other: no text. */
int random_bytes(unsigned char *out, int len) {
    static uint32_t x = 42;
    for (; len > 0; len -= 4, out += 4) {
        int use = len > 4 ? 4 : len;
        x = 1664525 * x + 1013904223;
        for (int i = 0; i < use; i++) out[i] = ((unsigned char *) &x)[i];
    }
    return 0;
}
int random_words(unsigned char *out, int len) {
    static uint32_t x = 42;
    for (; len > 0; len -= 4, out += 4) {
        x = 1664525 * x + 1013904223;
        memcpy(out, &x, 4);
    }
    return 0;
}

/* The end of a buffer less a length: no alloca. */
int write_number(unsigned char **p, unsigned char *start, int n) {
    if (*p - start < 2) return -1;
    *--*p = (unsigned char) n;
    *--*p = 2;
    return 2;
}
__attribute__((noinline)) int checksum(const unsigned char *v, size_t n) {
    int s = 0;
    while (n--) s = s * 31 + *v++;
    return s;
}
int constraints(int max) {
    unsigned char buf[9], *c = buf + sizeof(buf);
    size_t len = 0;
    memset(buf, 0, sizeof(buf));
    int r = write_number(&c, buf, max);
    if (r < 0) return r;
    len += r;
    return checksum(buf + sizeof(buf) - len, len);
}

/* An array inside a struct, read from before the struct. */
uint64_t schedule(const uint64_t *data) {
    struct { uint64_t t1, t2, W[40], A[4]; } local;
    local.A[0] = data[0];
    for (int i = 0; i < 16; i++) local.W[i] = data[i] * 3;
    for (int i = 16; i < 40; i++) local.W[i] = local.W[i - 2] * 5 + (local.W[i - 15] ^ local.W[i - 16]);
    for (int i = 0; i < 40; i++) local.A[0] = local.A[0] * 7 + local.W[i];
    return local.A[0];
}

/* A table by its address in the table of addresses. */
struct base { int cipher; int (*size)(void); };
static int one(void) { return 1; }
static int two(void) { return 2; }
static const struct base bases[] = { { 3, one }, { 5, two } };
const struct base *const base_table[] = { &bases[0], &bases[1] };
struct info { const char *name; unsigned mode : 4, type : 8, key : 15, base : 5; };
int size_of(const struct info *i) { return base_table[i->base]->size(); }

/* The result before what is stored last through a vector register. */
struct when { int year, mon, day, hour, min, sec; };
int split(long t, struct when *w) {
    int f[6];
    if (t < 0) return -1;
    for (int i = 0; i < 6; i++) { f[i] = t % 60; t /= 60; }
    w->year = f[5] + 1900;
    w->mon = f[4] + 1;
    w->day = f[3];
    w->hour = f[2];
    w->min = f[1];
    w->sec = f[0];
    return 0;
}
