/* What the printer must parenthesise or index right (change 359): a
   pointer read through a pointer, then a member (`(*argv)->flags`); a
   pointer to a row of a two-dimensional array (`v[0][1]`); on 32-bit ARM
   a `va_list` made of the saved registers, and `sqrt` of a double. */
#include <math.h>
#include <stdarg.h>
#include <stdio.h>

struct S { int a, b, c, d; unsigned short flags; };
struct T { int count; struct S *cache[8][2]; struct S *last; };

__attribute__((noinline)) int first_flags(int n, struct S **argv) {
    return n ? argv[0]->flags & 63 : 0;
}

__attribute__((noinline)) void clear(struct T *t, struct S *z) {
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 2; j++)
            if (t->cache[i][j]->flags & 24)
                t->cache[i][j] = z;
}

__attribute__((noinline)) int format(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsprintf(buf, fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((noinline)) double root(double x) { return sqrt(x); }

int main(int argc, char **argv) {
    struct S s = {0}, z = {0};
    struct S *p = &s;
    struct T t;
    for (int i = 0; i < 8; i++)
        t.cache[i][0] = t.cache[i][1] = &s;
    s.flags = 24;
    clear(&t, &z);
    char buf[64];
    format(buf, "%d %f", first_flags(argc, &p), root(argc));
    puts(buf);
    return t.cache[3][1] == &z ? 0 : 1;
}
