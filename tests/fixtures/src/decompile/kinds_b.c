/* The other program: a `struct action` (BusyBox's find; change 750)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct action action;
struct action {
    int (*f)(const char *name, action *ap);
    int count;
};

static int show(const char *name, action *ap)
{
    ap->count++;
    return puts(name);
}

NI int run(action *ap, const char *name)
{
    return ap->f(name, ap);
}

int main(int argc, char **argv)
{
    action a = { show, 0 };
    run(&a, argv[0]);
    return a.count + argc;
}
