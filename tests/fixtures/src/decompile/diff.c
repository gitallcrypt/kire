/* Two versions of one program, for `db diff` (v2: one function changed,
   one gone, one new). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct item { const char *name; int count; struct item *next; };

__attribute__((noinline)) struct item *add(struct item *list, const char *name)
{
    struct item *i = calloc(1, sizeof *i);
    if (!i) { perror("calloc"); exit(1); }
    i->name = strdup(name);
    i->next = list;
    return i;
}

__attribute__((noinline)) int total(const struct item *l)
{
    int n = 0;
    for (; l; l = l->next)
        n += l->count;
    return n;
}

__attribute__((noinline)) void show(const struct item *l)
{
    for (; l; l = l->next)
        printf("%s: %d\n", l->name, l->count);
}

#ifdef V2
__attribute__((noinline)) void bump(struct item *l, int by)
{
    for (; l; l = l->next)
        l->count += by * 2;
}

__attribute__((noinline)) int longest(const struct item *l)
{
    int n = 0;
    for (; l; l = l->next)
        if ((int)strlen(l->name) > n)
            n = (int)strlen(l->name);
    return n;
}
#else
__attribute__((noinline)) void bump(struct item *l, int by)
{
    for (; l; l = l->next)
        l->count += by;
}

__attribute__((noinline)) void clear(struct item *l)
{
    for (; l; l = l->next)
        l->count = 0;
}
#endif

int main(int argc, char **argv)
{
    struct item *l = NULL;
    for (int i = 1; i < argc; i++)
        l = add(l, argv[i]);
    bump(l, argc);
#ifdef V2
    printf("longest %d\n", longest(l));
#else
    clear(l);
#endif
    show(l);
    return total(l) > 100;
}
