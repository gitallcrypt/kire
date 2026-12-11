/* A parameter declared as an array of one struct with no name
 * (curve448's `niels_t`, `typedef struct { gf a, b, c; } niels_s,
 * niels_t[1];`): a pointer to that struct, `struct {...}*`, which C can't
 * name: a `void*` in C that compiles (change 734)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct { long a, b, c; } trio_s, trio_t[1];

NI long sum3(const trio_t t, long k)
{
    return t->a * k + t->b - t->c;
}

int main(int argc, char **argv)
{
    trio_t t = { { argc, 2, 3 } };
    printf("%ld\n", sum3(t, argc + 1));
    return 0;
}
