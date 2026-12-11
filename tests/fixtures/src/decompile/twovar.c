/* One program of two source files, each with its own `struct var`
 * (BusyBox: ash's `struct var` and awk's `typedef struct var_s var`): a
 * function takes its own file's, not the other's (change 744)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none twovar.c
 * twovar2.c). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct var {
    struct var *next;
    int flags;
    const char *var_text;
};

NI int count_set(struct var *v)
{
    int n = 0;
    for (; v; v = v->next)
        if (v->flags & 1)
            n += v->var_text[0] != 0;
    return n;
}

double awk_total(int n);

int main(int argc, char **argv)
{
    struct var b = { 0, 1, "b" }, a = { &b, argc, argv[0] };
    printf("%d %g\n", count_set(&a), awk_total(argc));
    return 0;
}
