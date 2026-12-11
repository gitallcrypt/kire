/* tool: a stripped Linux program; its symbols and lines are in a separate
   debug file found by build ID or .gnu_debuglink. Built by build.sh. */
#include <stdio.h>

static int __attribute__((noinline)) square(int x) {
    return x * x;
}

int __attribute__((noinline)) sum_squares(int n) {
    int s = 0;
    for (int i = 1; i <= n; i++)
        s += square(i);
    return s;
}

int main(int argc, char **argv) {
    printf("%d\n", sum_squares(argc + 2));
    return 0;
}
