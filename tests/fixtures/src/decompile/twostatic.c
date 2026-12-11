/* Two files each with a `static` array named `table` of different types
 * (OpenSSL's `curve_list` in ec_curve.c and ec_support.c): a function
 * declares its own, the first by the name, the other `table_<address>`
 * (change 749) (gcc -O2 -g -fno-stack-protector -fcf-protection=none
 * twostatic.c twostatic2.c). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct { int nid; const char *comment; } entry;

static const entry table[3] = { { 1, "one" }, { 2, "two" }, { 3, "three" } };

NI const char *comment_of(int i)
{
    return table[i % 3].comment;
}

int name_nid(int i);

int main(int argc, char **argv)
{
    printf("%s %d\n", comment_of(argc), name_nid(argc));
    (void)argv;
    return 0;
}
