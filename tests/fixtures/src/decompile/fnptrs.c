#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Calls through a function pointer parameter (its DWARF type gives its
   parameters), variables initialized to addresses in .data, the end of
   an array on the stack, a call made before a test the compiler moved
   first, and a struct on the stack whose address a callee gets. */

typedef void *(*alloc_fn)(size_t);
alloc_fn my_alloc = malloc;

static const char *none_left = NULL;
const char *const *names_list = &none_left;

__attribute__((noinline)) int digest(unsigned char *out, const char *s,
                                     int (*hash)(unsigned char *, const unsigned char *, size_t))
{
    char *t = malloc(strlen(s) + 2);
    if (!t)
        return -1;
    strcpy(t, s);
    strcat(t, ":");
    int r = hash(out, (const unsigned char *)t, strlen(t));
    free(t);
    return r;
}

__attribute__((noinline)) const char *first_name(void)
{
    return names_list[0];
}

__attribute__((noinline)) void *grab(size_t n)
{
    void *p = my_alloc(n);
    if (p)
        memset(p, 0, n);
    return p;
}

struct ball { int done; int result; };

__attribute__((noinline)) int run_both(struct ball *a, struct ball *b, int (*step)(struct ball *))
{
    struct ball *both[6];
    both[0] = a;
    both[1] = b;
    both[2] = a + 1;
    both[3] = b + 1;
    both[4] = a + 2;
    both[5] = b + 2;
    int left = 0;
    for (struct ball **p = both; p != both + 6; p++)
        if (!(*p)->done)
            left += step(*p);
    return left;
}

static int sum(unsigned char *out, const unsigned char *s, size_t n)
{
    int k = 0;
    for (size_t i = 0; i < n; i++)
        k += s[i];
    out[0] = (unsigned char)k;
    return k;
}

static int one(struct ball *b) { b->done = 1; return b->result; }

__attribute__((noinline)) int checked(int level, FILE *f)
{
    if (getc(f) == 4 && level > 0)
        return puts("four");
    return puts("other");
}

struct span { const char *s; size_t n; };

__attribute__((noipa)) int take(void *data) { return ((struct span *)data)->n > 3; }

__attribute__((noipa)) int spanned(const char *s)
{
    struct span sp;
    sp.s = s;
    sp.n = strlen(s);
    return take(&sp);
}

int main(int argc, char **argv)
{
    unsigned char out[4];
    struct ball x[3] = { { 0, 2 } }, y[3] = { { argc > 1, 3 } };
    printf("%d %s %p %d\n", digest(out, argv[0], sum), first_name() ? "y" : "n",
           grab(16), run_both(x, y, one));
    return checked(argc, stdin) + spanned(argv[0]);
}
