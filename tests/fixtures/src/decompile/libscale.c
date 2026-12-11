/* libscale: a shared library of the program withlib's (its own code, a
   table of pointers it relocates, data the program reads through a copy
   relocation, and the C library it calls in turn). */
#include <string.h>
int scale_factor = 3;
static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }
static int (*const ops[2])(int) = {twice, thrice};
__attribute__((noinline)) int scale(int x, int k) { return ops[k & 1](x) * scale_factor; }
__attribute__((noinline)) int weigh(const char *s) { return (int)strlen(s) * scale_factor; }
