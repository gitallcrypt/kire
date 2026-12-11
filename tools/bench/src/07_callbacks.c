// 07: function pointers, qsort with a comparator, a dispatch table, varargs.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "bench.h"

typedef int (*unary)(int);

NOINLINE int twice(int x) { return 2 * x; }
NOINLINE int square(int x) { return x * x; }
NOINLINE int negate(int x) { return -x; }

NOINLINE int apply_all(const unary *fs, int n, int x)
{
    for (int i = 0; i < n; i++)
        x = fs[i](x);
    return x;
}

NOINLINE int compare_desc(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x < y) - (x > y);
}

static const unary table[] = { twice, square, negate };

NOINLINE int dispatch(unsigned op, int x)
{
    if (op >= sizeof table / sizeof table[0])
        return 0;
    return table[op](x);
}

NOINLINE int sum_ints(int count, ...)
{
    va_list ap;
    int s = 0;
    va_start(ap, count);
    for (int i = 0; i < count; i++)
        s += va_arg(ap, int);
    va_end(ap);
    return s;
}

NOINLINE void report(const char *what, int value)
{
    printf("%s: %d\n", what, value);
}

int main(int argc, char **argv)
{
    (void)argv;
    int v[6] = { 5, 1, argc, 9, 3, 7 };
    unary fs[3] = { twice, square, negate };
    qsort(v, 6, sizeof v[0], compare_desc);
    report("apply", apply_all(fs, 3, argc + 1));
    report("dispatch", dispatch((unsigned)argc, 6));
    report("sum", sum_ints(4, v[0], v[1], v[2], argc));
    return 0;
}
