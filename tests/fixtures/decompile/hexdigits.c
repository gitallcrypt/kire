// A buffer filled at once, then written backwards from inside it (change
// 1107): clang -O2 -fno-stack-protector -shared -fPIC -o hexdigits.so hexdigits.c; strip
#include <string.h>
struct out { char *at; unsigned long size; };
void put2(struct out *o, unsigned v) {
    char buf[2];
    memset(buf, '0', 2);
    char *p = buf + 2;
    do { *--p = "0123456789abcdef"[v & 15]; } while ((v >>= 4) != 0);
    memcpy(o->at + o->size, buf, 2);
    o->size += 2;
}
int refs_drop(long *both) { return __atomic_fetch_add((int *)both, -1, 5); }
