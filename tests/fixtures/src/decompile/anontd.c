/* An array of one struct with no name, `typedef struct { ... } trio_s,
 * trio_t[1];` with both names used (curve448's `niels_s`, `niels_t`):
 * the array written by the struct's typedef, `trio_s[1]`, not `struct
 * {...}[1]`, which C that compiles had made an opaque struct (change 735)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct { long a, b, c; } trio_s, trio_t[1];

NI long sum3(const trio_t t, long k)
{
    return t->a * k + t->b - t->c;
}

NI long twice(const trio_s *s)
{
    trio_t t;
    t[0] = *s;
    t->a += s->b;
    return sum3(t, 2);
}

int main(int argc, char **argv)
{
    trio_s s = { argc, 2, 3 };
    printf("%ld\n", twice(&s));
    return 0;
}
