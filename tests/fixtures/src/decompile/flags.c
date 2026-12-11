/* Flags read away from the compare that sets them: rsobjdump's
   tests/fixtures/decompile/flags (gcc -O2). */
#include <stdio.h>
#include <stdlib.h>

/* One compare read by two conditional moves with opposite conditions
   (bzip2's BZ2_indexIntoF). */
__attribute__((noinline)) int index_into(int key, const int *tab) {
    int lo = 0, hi = 256;
    do {
        int mid = (lo + hi) >> 1;
        if (key >= tab[mid]) lo = mid; else hi = mid;
    } while (hi - lo != 1);
    return lo;
}

/* The same compare on every path back to a switch's tests (Lua's
   read_long_string: the character is read again on each path). */
struct lex { int current; int line; FILE *f; char *buf; int n; };
__attribute__((noinline)) static void next(struct lex *ls) { ls->current = getc(ls->f); }
__attribute__((noinline)) static void save(struct lex *ls, int c) { ls->buf[ls->n++] = (char)c; }
__attribute__((noinline)) static void newline(struct lex *ls) { ls->line++; next(ls); }
__attribute__((noinline)) static int sep(struct lex *ls) { next(ls); return ls->current == ']'; }
__attribute__((noinline)) int long_string(struct lex *ls, int keep) {
    for (;;) {
        switch (ls->current) {
        case EOF:
            return -1;
        case ']':
            if (sep(ls)) return ls->n;
            break;
        case '\n': case '\r':
            save(ls, '\n');
            newline(ls);
            if (!keep) ls->n = 0;
            break;
        default:
            if (keep) save(ls, ls->current);
            next(ls);
        }
    }
}

/* Overflow checks. */
__attribute__((noinline)) long add_checked(long a, long b) {
    long r;
    if (__builtin_add_overflow(a, b, &r)) abort();
    return r;
}
__attribute__((noinline)) int sub_checked(int a, int b, int *out) {
    return __builtin_sub_overflow(a, b, out);
}
__attribute__((noinline)) long mul_checked(long a, long b) {
    long r;
    if (__builtin_mul_overflow(a, b, &r)) return -1;
    return r;
}
__attribute__((noinline)) unsigned long umul_checked(unsigned long a, unsigned long b) {
    unsigned long r;
    if (__builtin_mul_overflow(a, b, &r)) return 0;
    return r;
}

/* A compare read in a call's arguments. */
struct stat2 { long a, b; char which; };
__attribute__((noinline)) void show(const struct stat2 *s) {
    printf("%ld\n", s->which ? s->a : s->b);
}

int main(int argc, char **argv) {
    static int tab[257];
    char buf[256];
    struct lex l = {0, 0, stdin, buf, 0};
    for (int i = 0; i < 257; i++) tab[i] = i * 3;
    int o;
    struct stat2 s = {argc, 2, (char)argc};
    show(&s);
    return index_into(argc, tab) + long_string(&l, argc > 1) + (int)add_checked(argc, 1)
        + sub_checked(argc, 2, &o) + (int)mul_checked(argc, 3) + (int)umul_checked(argc, 5);
}
