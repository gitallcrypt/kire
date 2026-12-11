/* What C needs said that the machine code doesn't show (tests/db.rs): a
   narrow sum shifted with its sign, an array on the stack indexed, all
   ones made in a vector register, stack memory taken at run time, a
   32-bit count widened before it is scaled, a parameter clang dropped,
   one of two pointers stepped by bytes. Built
   with clang -O2 -g. */
#include <stdlib.h>
#include <string.h>

typedef unsigned char u8;

static u8 hexval(u8 h)
{
    h += 9 * (1 & (h >> 6));
    return (u8)(h & 0xf);
}

__attribute__((noinline)) unsigned hex4(const char *z)
{
    return (unsigned)hexval(z[0]) << 12 | (unsigned)hexval(z[1]) << 8 | hexval(z[2]) << 4 | hexval(z[3]);
}

struct item { struct item *next; int key; };

static struct item *merge(struct item *a, struct item *b)
{
    struct item head, *p = &head;
    while (a && b) {
        if (a->key < b->key) { p->next = a; a = a->next; }
        else { p->next = b; b = b->next; }
        p = p->next;
    }
    p->next = a ? a : b;
    return head.next;
}

__attribute__((noinline)) struct item *sort_items(struct item *in)
{
    struct item *a[32], *p;
    int i;
    memset(a, 0, sizeof(a));
    while (in) {
        p = in;
        in = p->next;
        p->next = 0;
        for (i = 0; i < 31; i++) {
            if (a[i] == 0) { a[i] = p; break; }
            p = merge(a[i], p);
            a[i] = 0;
        }
        if (i == 31) a[i] = merge(a[i], p);
    }
    p = a[0];
    for (i = 1; i < 32; i++) p = p ? (a[i] ? merge(p, a[i]) : p) : a[i];
    return p;
}

struct four { int a, b, c, d; long n; };

__attribute__((noinline)) void reset_four(struct four *f)
{
    f->a = f->b = f->c = f->d = -1;
    f->n = 0;
}

__attribute__((noinline)) int vla_sum(const char *z, unsigned n)
{
    char buf[n + 1];
    memcpy(buf, z, n);
    buf[n] = 0;
    int s = 0;
    for (unsigned i = 0; i < n; i++)
        s += buf[i];
    return s;
}

__attribute__((noinline)) void *grow(void **p, unsigned *n, unsigned more)
{
    *n = *n * 2 + more;
    return realloc(*p, sizeof(void *) * *n);
}

/* A parameter nothing reads, dropped by clang: called with the rest
   moved up (DW_CC_nocall). */
static __attribute__((noinline)) int pick(int a, int unused, int b)
{
    return a * 3 + b;
}

__attribute__((noinline)) int use_pick(int x)
{
    return pick(x, 5, x * 2) + 1;
}

struct big { char pad[33]; char flag; };

__attribute__((noinline)) void mark(struct big *a, struct big *b)
{
    (b ? b : a)->flag = 1;
}

int main(int argc, char **argv)
{
    struct item it[3] = {{&it[1], 3}, {&it[2], 1}, {0, 2}};
    void *g = 0;
    unsigned gn = 1;
    free(grow(&g, &gn, (unsigned)argc));
    struct big bb[2];
    mark(&bb[0], argc > 3 ? &bb[1] : 0);
    struct four f;
    reset_four(&f);
    return (int)hex4("1aF0") + sort_items(it)->key + f.a + vla_sum(argv[0], 3) + use_pick(argc) + bb[0].flag;
}
