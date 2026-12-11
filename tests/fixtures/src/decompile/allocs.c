/* The program's own allocators, found by what they do (gcc -O2, symbols
 * but no debug information): `get_mem` returns what `malloc` gave for its
 * size and gives up when that fails, `get_zeroed` what `get_mem` gave,
 * cleared (`memset` returns its first argument); a struct made by
 * `get_zeroed(sizeof (struct conn))` is that size. And two callbacks
 * stored in a struct on the stack with one 16-byte store (gcc puts the
 * two addresses together in a vector register): the functions take what
 * the struct's address is passed as. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct conn {
    int fd;
    int state;
    char *host;
    long sent;
    long received;
    struct conn *next;
    char pad[24];
};

__attribute__((noinline)) void *get_mem(size_t n)
{
    void *p = malloc(n);
    if (p == NULL) {
        fputs("out of memory\n", stderr);
        exit(1);
    }
    return p;
}

__attribute__((noinline)) void *get_zeroed(size_t n)
{
    return memset(get_mem(n), 0, n);
}

__attribute__((noinline)) struct conn *conn_new(int fd, char *host)
{
    struct conn *c = get_zeroed(sizeof *c);
    c->fd = fd;
    c->host = host;
    return c;
}

__attribute__((noinline)) long conn_total(struct conn *c)
{
    long t = 0;
    for (; c; c = c->next)
        t += c->sent + c->received + c->state;
    return t;
}

struct walker {
    int (*on_a)(struct walker *, int);
    int (*on_b)(struct walker *, int);
    int depth;
    long seen;
};

__attribute__((noinline)) int count_a(struct walker *w, int x)
{
    w->seen += x;
    return w->depth;
}

__attribute__((noinline)) int count_b(struct walker *w, int x)
{
    w->seen -= x;
    return 0;
}

__attribute__((noinline)) int walk(struct walker *w, int n)
{
    int r = 0;
    for (int i = 0; i < n; i++) {
        r += w->on_a(w, i);
        r += w->on_b(w, i);
    }
    return r;
}

__attribute__((noinline)) int run(int n)
{
    struct walker w;
    w.on_a = count_a;
    w.on_b = count_b;
    w.depth = 3;
    w.seen = 0;
    return walk(&w, n);
}

int main(int argc, char **argv)
{
    struct conn *c = conn_new(argc, argv[0]);
    c->next = conn_new(argc + 1, argv[0]);
    printf("%ld %d\n", conn_total(c), run(argc));
    return 0;
}
