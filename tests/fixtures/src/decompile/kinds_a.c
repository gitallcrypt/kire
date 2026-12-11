/* A program with its own `enum action`, added to a project beside another
 * program whose `struct action` is of the same name (the corpus: OpenSSL's
 * and BusyBox's): its functions take its own, and their units don't
 * declare the other's (change 750)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#define NI __attribute__((noinline))

enum action { NONE = 0, GET = 1, SET = 2 };

struct ctx {
    enum action action_type;
    int value;
};

NI int apply(struct ctx *c, int v)
{
    if (c->action_type == SET)
        c->value = v;
    else if (c->action_type == NONE)
        c->action_type = GET;
    return c->value;
}

int main(int argc, char **argv)
{
    struct ctx c = { (enum action)(argc & 3), 1 };
    printf("%d\n", apply(&c, argc));
    (void)argv;
    return 0;
}
