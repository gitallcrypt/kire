/* retmem2: a struct returned through memory the caller gives, the caller
   giving it a pointer into a bigger struct of its own (as OpenSSL's
   `do_keyop` gives its params): the returned struct its own,
   not joined with that (change 407). Built, never run. */
#include <stddef.h>

struct param { const char *key; unsigned type; void *data; size_t size; size_t ret; };
struct wide { struct param p; long extra; long more; };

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

__attribute__((noinline)) long fill(struct wide *w, int *v)
{
    w->p = make_int("a", v);
    return w->extra + w->more + (long)w->p.size;
}

int main(int argc, char **argv)
{
    struct wide w;
    int a = argc;
    w.extra = argc;
    w.more = (long)argv;
    return (int)fill(&w, &a);
}
