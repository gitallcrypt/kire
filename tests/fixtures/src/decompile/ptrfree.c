/* ptrfree: a function calling through a pointer, not last, setting only
   the first argument register (`c->m->freectx(c->data); free(c);`): it
   takes one, as its callers pass, not the three its code reads (change
   409). Built, never run. */
#include <stdlib.h>
struct meth { const char* name; void* (*newctx)(void*); void (*freectx)(void*); };
struct ctx { const struct meth* m; void* data; int refs; };
__attribute__((noinline)) void ctx_free(struct ctx* c)
{
    if (c == NULL)
        return;
    c->m->freectx(c->data);
    c->data = NULL;
    free(c);
}
__attribute__((noinline)) struct ctx* ctx_new(const struct meth* m, void* prov)
{
    struct ctx* c = calloc(1, sizeof(*c));
    if (c == NULL)
        return NULL;
    c->m = m;
    c->data = m->newctx(prov);
    if (c->data == NULL) {
        ctx_free(c);
        return NULL;
    }
    return c;
}
__attribute__((noinline)) int use_a(const struct meth* m, void* p)
{
    struct ctx* c = ctx_new(m, p);
    int r = c != NULL && c->refs == 0;
    ctx_free(c);
    return r;
}
__attribute__((noinline)) int use_b(const struct meth* m, void* p, int n)
{
    int k = 0;
    for (int i = 0; i < n; i++) {
        struct ctx* c = ctx_new(m, p);
        k += c != NULL;
        ctx_free(c);
    }
    return k;
}
__attribute__((noinline)) void use_c(struct ctx** cs, int n)
{
    for (int i = 0; i < n; i++)
        ctx_free(cs[i]);
}
static void* mk(void* p) { return p; }
static void fr(void* p) { (void)p; }
static const struct meth M = { "m", mk, fr };
int main(int argc, char** argv)
{
    use_c(NULL, 0);
    return use_a(&M, argv) + use_b(&M, argv, argc);
}
