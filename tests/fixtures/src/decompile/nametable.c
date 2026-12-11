/* A table of names and functions, as Lua's luaL_Reg (change 520): the
   stripped program's functions named from it, "alpha" for the first.
   rsobjdump's tests/fixtures/decompile/nametable (gcc -O2, stripped; a
   position-independent executable, the table's pointers relocated). */
#include <stdio.h>
#include <string.h>
typedef struct { const char *name; int (*fn)(int); } reg;
__attribute__((noinline)) static int alpha(int x) { return x * 3 + 1; }
__attribute__((noinline)) static int beta(int x) { return x ^ 0x55; }
__attribute__((noinline)) static int gamma_(int x) { return x - 7; }
__attribute__((noinline)) static int delta(int x) { return x << 2; }
static const reg table[] = {
    {"alpha", alpha}, {"beta", beta}, {"gamma", gamma_}, {"delta", delta}, {NULL, NULL}};
int main(int argc, char **argv) {
    for (const reg *r = table; r->name; r++)
        if (argc > 1 && strcmp(argv[1], r->name) == 0)
            return r->fn(argc);
    return 0;
}
