/* Functions in one field of a table of records in the data, all `void`:
 * the table passed with its length to `insert_defs` (change 688), read in
 * the file's byte order (big-endian MIPS, change 887), and called through
 * what a lookup returns. `f_count`, `f_len` and `f_neg` leave the result
 * register unset on one path; `f_log`, `f_xor` and `f_sum` end in a call
 * that returns an `int` (gcc -O2, stripped). */
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))

struct ctx {
    int total;
    const char *text;
};

struct def {
    const char *name;
    int nargs;
    void (*fn)(struct ctx *, int);
    struct def *chain;
};

static struct def *hash[16];
static long logged;

NI int log_value(long v) { logged += v; return (int)(logged & 0xff); }

NI static void f_count(struct ctx *c, int n) { if (n < 0) return; c->total += n; }
NI static void f_log(struct ctx *c, int n) { c->total ^= n; log_value(c->total); }
NI static void f_len(struct ctx *c, int n) { if (n > 100) return; c->total += n; log_value((long)strlen(c->text)); }
NI static void f_neg(struct ctx *c, int n) { if (n == 7) return; c->total = -c->total - n; }
NI static void f_xor(struct ctx *c, int n) { c->total ^= n * 3; log_value(c->total + 1); }
NI static void f_sum(struct ctx *c, int n) { c->total += n * n; log_value(c->total - 2); }

static struct def defs[] = {
    {"count", 1, f_count, 0},
    {"log", 1, f_log, 0},
    {"len", 1, f_len, 0},
    {"neg", 1, f_neg, 0},
    {"xor", 1, f_xor, 0},
    {"sum", 1, f_sum, 0},
};

NI static unsigned hash_of(const char *z) { unsigned h = 0; while (*z) h = h * 31 + (unsigned char)*z++; return h & 15; }

NI struct def *find_def(const char *z)
{
    for (struct def *p = hash[hash_of(z)]; p; p = p->chain)
        if (strcmp(p->name, z) == 0)
            return p;
    return 0;
}

NI void run(struct ctx *c, const char *z, int n)
{
    struct def *d = find_def(z);
    if (d)
        d->fn(c, n);
}

NI void insert_defs(struct def *d, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        unsigned h = hash_of(d[i].name);
        d[i].chain = hash[h];
        hash[h] = &d[i];
    }
}

int main(int argc, char **argv)
{
    struct ctx c = {0, argv[0]};
    insert_defs(defs, sizeof defs / sizeof defs[0]);
    for (int i = 1; i < argc; i++)
        run(&c, argv[i], i);
    printf("%d %ld\n", c.total, logged);
    return 0;
}
