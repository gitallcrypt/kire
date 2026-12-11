/* passon2: a function jumping on through a pointer with what came in
   (`return c->m->update(c->data, d, n);`), called with three arguments
   set, and from a wrapper jumping on to it with rsi and rdx as they came:
   the wrapper's call no vote for fewer than three (change 410). Built,
   never run. */
#include <stddef.h>
struct meth { int (*update)(void*, const void*, size_t); };
struct ctx { const struct meth* m; void* data; };
struct wrap { struct ctx* c; int n; };
__attribute__((noinline)) int ctx_update(struct ctx* c, const void* d, size_t n)
{
    return c->m->update(c->data, d, n);
}
__attribute__((noinline)) int wrap_update(struct wrap* w, const void* d, size_t n)
{
    if (w->c == NULL)
        return 0;
    return ctx_update(w->c, d, n);
}
static unsigned char buf[64];
__attribute__((noinline)) int use_a(struct ctx* c) { return ctx_update(c, buf, 16) + 1; }
__attribute__((noinline)) int use_b(struct ctx* c, int k) { return ctx_update(c, buf + k, 32) * 2; }
__attribute__((noinline)) int use_c(struct ctx* c, const char* s) { return ctx_update(c, s, 4) - 3; }
static int up(void* p, const void* d, size_t n) { (void)p; return (int)n + ((const unsigned char*)d)[0]; }
static const struct meth M = { up };
int main(int argc, char** argv)
{
    struct ctx c = { &M, argv };
    struct wrap w = { &c, argc };
    return use_a(&c) + use_b(&c, argc) + use_c(&c, argv[0]) + wrap_update(&w, buf, 8);
}
