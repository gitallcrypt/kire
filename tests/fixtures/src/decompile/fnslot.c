/* fnslot: a variable first given a function's address, which the program
   can change (OpenSSL's `free_impl = CRYPTO_free`, set by
   CRYPTO_set_mem_functions): the test of it and the call through it kept,
   not read as the function it starts out as. And a register loaded only
   to be tested before a call through a pointer (OpenSSL's BIO_puts: `mov
   r9d, [rbx+0x28]; test r9d, r9d`): no argument of the call. */
#include <stdlib.h>
#include <stdio.h>

void my_free(void *p, const char *file, int line);
static void (*free_impl)(void *, const char *, int) = my_free;

__attribute__((noinline)) void my_free(void *p, const char *file, int line)
{
    if (free_impl != my_free) {
        free_impl(p, file, line);
        return;
    }
    free(p);
}

__attribute__((noinline)) int set_free(void (*f)(void *, const char *, int))
{
    free_impl = f;
    return 1;
}

static void quiet_free(void *p, const char *file, int line)
{
    (void)file; (void)line;
    free(p);
}

struct meth { int type; const char *name; int (*bwrite)(void *, const char *, int); int (*bputs)(void *, const char *); };
struct bio { void *ctx; struct meth *method; long (*callback)(void); long (*callback_ex)(void); char *cb_arg; int init; int shutdown; long num_write; };
__attribute__((noinline)) long bio_call_callback(struct bio *b, int oper, const char *argp, long len,
                                                 int argi, long argl, long inret, long *processed)
{
    printf("%p %d %s %ld %d %ld %ld %p\n", (void *)b, oper, argp, len, argi, argl, inret, (void *)processed);
    return inret;
}

__attribute__((noinline)) void err_raise(int lib, int reason, const char *file, int line)
{
    fprintf(stderr, "%d %d %s %d\n", lib, reason, file, line);
}
__attribute__((noinline)) int my_puts(struct bio *b, const char *buf)
{
    int ret;
    long written = 0;
    if (b == 0) { err_raise(32, 1, "x.c", 1); return -1; }
    if (b->method == 0 || b->method->bputs == 0) { err_raise(32, 2, "x.c", 2); return -2; }
    if (b->callback != 0 || b->callback_ex != 0) {
        ret = (int)bio_call_callback(b, 4, buf, 0, 0, 0L, 1L, 0);
        if (ret <= 0)
            return ret;
    }
    if (!b->init) { err_raise(32, 3, "x.c", 3); return -1; }
    ret = b->method->bputs(b, buf);
    if (ret > 0) { b->num_write += ret; written = ret; ret = 1; }
    if (b->callback != 0 || b->callback_ex != 0)
        ret = (int)bio_call_callback(b, 4 | 0x80, buf, 0, 0, 0L, ret, &written);
    if (ret > 0) {
        if (written > 0x7fffffff) { err_raise(32, 4, "x.c", 4); ret = -1; }
        else ret = (int)written;
    }
    return ret;
}

static int out_puts(void *b, const char *s)
{
    (void)b;
    return fputs(s, stdout) >= 0;
}

static struct meth out_meth = { 1, "out", 0, out_puts };

int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 2)
        set_free(quiet_free);
    my_free(malloc(16), "fnslot.c", __LINE__);
    struct bio b = { 0, &out_meth, 0, 0, 0, argc, 0, 0 };
    my_puts(&b, "hi\n");
    return 0;
}
