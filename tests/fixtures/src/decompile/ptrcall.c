/* ptrcall: calls through a pointer without debug information (change 401):
   OpenSSL's OPENSSL_sk_pop_free keeps its func in a saved register for
   `call *r14` while rsi still holds it and rcx holds the array (clang);
   SQLite's destructor calls set rcx only to read through it. One argument
   each. Built, never run. */
#include <stdlib.h>

struct stack { int num; void **data; };

__attribute__((noinline)) void sk_pop_free(struct stack *st, void (*func)(void *))
{
    if (st == NULL)
        return;
    for (int i = 0; i < st->num; i++)
        if (st->data[i] != NULL)
            func(st->data[i]);
    free(st->data);
    free(st);
}

struct key { int refs; struct stack *attrs; void *lock; };

__attribute__((noinline)) void attr_free(void *a) { free(a); }

__attribute__((noinline)) void key_free(struct key *k)
{
    if (k == NULL || --k->refs > 0)
        return;
    sk_pop_free(k->attrs, attr_free);
    free(k);
}

int main(int argc, char **argv)
{
    struct key *k = calloc(1, sizeof *k);
    k->refs = argc;
    key_free(k);
    return 0;
}
