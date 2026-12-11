/* retmem: structs returned through memory the caller gives (a hidden
   pointer: larger than 16 bytes on x86-64), as OpenSSL's
   OSSL_PARAM_construct_* (change 403). Built, never run. */
#include <stddef.h>

struct param { const char *key; unsigned type; void *data; size_t size; size_t ret; };

__attribute__((noinline)) struct param make_int(const char *key, int *v)
{
    struct param p;
    p.key = key;
    p.type = 1;
    p.data = v;
    p.size = sizeof(int);
    p.ret = (size_t)-1;
    return p;
}

__attribute__((noinline)) struct param make_end(void)
{
    struct param p = { 0 };
    return p;
}

__attribute__((noinline)) int count(const struct param *p)
{
    int n = 0;
    while (p[n].key != NULL)
        n++;
    return n;
}

int main(int argc, char **argv)
{
    struct param ps[3];
    int a = argc, b = argc * 2;
    ps[0] = make_int("a", &a);
    ps[1] = make_int("b", &b);
    ps[2] = make_end();
    (void)argv;
    return count(ps);
}
