/* Calls between Thumb and ARM functions, for finding functions in a
   stripped 32-bit ARM program: bl within one state, blx between them, a
   tail call, and functions only reached through a table of pointers. */
#include <stdio.h>
#include <stdlib.h>

#define NOINLINE __attribute__((noinline))
#define ARM __attribute__((noinline, target("arm")))

NOINLINE int square(int x) { return x * x; }
ARM int arm_add(int a, int b) { return a + b + square(b); }
NOINLINE int thumb_mix(int a) { return arm_add(a, 3) * 2; }
ARM int arm_twice(int a) { return arm_add(a, a); }
NOINLINE int tail(int a) { return square(a + 1); }
NOINLINE int by_ptr1(int a) { return a - 7; }
ARM int by_ptr2(int a) { return a ^ 0x55; }

int (*const table[])(int) = { by_ptr1, by_ptr2 };

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 5;
    int r = thumb_mix(n) + arm_twice(n) + tail(n);
    for (int i = 0; i < 2; i++)
        r += table[i](n);
    printf("%d\n", r);
    return 0;
}
