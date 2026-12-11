/* OpenSSL's evp_pkey_ctx_free_old_ops in small: which kind of operation
   is tested as bits of a set (`rax = 1 << (op - 2); test rax, mask`),
   then a function through a pointer is called with one argument. The
   operation's register, read to make a bit that is only tested, isn't a
   second argument (change 362). Built, never run. */
#include <stdlib.h>

struct meth { void *pad[10]; void (*freectx)(void *); void *pad2[9]; void (*freectx2)(void *); };
struct ctx { int op; int pad; void *pad2[4]; struct meth *m; void *algctx; };

#define IS_SIG(o) ((o) == 8 || (o) == 16 || (o) == 32 || (o) == 64 || (o) == 4096 * 2)
#define IS_DERIVE(o) ((o) == 2048)
#define IS_GEN(o) ((o) == 2 || (o) == 4)

__attribute__((noinline)) void meth_free(struct meth *m) { free(m); }

__attribute__((noinline)) void free_ops(struct ctx *c)
{
    if (IS_SIG(c->op)) {
        if (c->algctx != NULL && c->m != NULL)
            c->m->freectx2(c->algctx);
        meth_free(c->m);
        c->algctx = NULL;
        c->m = NULL;
    } else if (IS_DERIVE(c->op)) {
        if (c->algctx != NULL && c->m != NULL)
            c->m->freectx(c->algctx);
        meth_free(c->m);
        c->algctx = NULL;
        c->m = NULL;
    } else if (IS_GEN(c->op)) {
        if (c->algctx != NULL)
            free(c->algctx);
    }
}

int main(int argc, char **argv)
{
    struct ctx *c = calloc(1, sizeof *c);
    c->op = argc;
    free_ops(c);
    return 0;
}
