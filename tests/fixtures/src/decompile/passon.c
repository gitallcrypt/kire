/* passon: a function that jumps on through a pointer with what came in
   (OpenSSL's EVP_PKEY_verify: `return ctx->op->verify(ctx->key, sig,
   siglen, tbs, tbslen)`): how many arguments it takes isn't in its own
   code, its callers say (all set five). Built, never run. */
#include <stdio.h>

struct ops { int (*verify)(void *, const unsigned char *, unsigned long, const unsigned char *, unsigned long); };
struct ctx { struct ops *op; void *key; };

__attribute__((noinline)) int ctx_verify(struct ctx *c, const unsigned char *sig, unsigned long siglen,
                                         const unsigned char *tbs, unsigned long tbslen)
{
    if (!c->op->verify)
        return -2;
    return c->op->verify(c->key, sig, siglen, tbs, tbslen);
}

static int check(void *key, const unsigned char *sig, unsigned long siglen, const unsigned char *tbs,
                 unsigned long tbslen)
{
    return key && sig[0] == tbs[0] && siglen == tbslen;
}

static struct ops the_ops = { check };
static unsigned char a[4] = "abc", b[4] = "abd";

__attribute__((noinline)) int one(struct ctx *c) { return ctx_verify(c, a, 3, b, 3) > 0; }
__attribute__((noinline)) int two(struct ctx *c) { return ctx_verify(c, b, 2, a, 2) == 1; }
__attribute__((noinline)) int three(struct ctx *c, unsigned long n) { return ctx_verify(c, a, n, a, n); }

int main(int argc, char **argv)
{
    struct ctx c = { &the_ops, argv };
    printf("%d %d %d\n", one(&c), two(&c), three(&c, (unsigned long)argc));
    return 0;
}
