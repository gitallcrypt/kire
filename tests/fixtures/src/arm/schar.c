/* A pointer the code also hands to strlen, so `char*`, its bytes read
 * with their sign (`ldrsb`): `(int8_t)*p`, as plain `char` is unsigned on
 * 32-bit ARM (stripped Thumb SQLite's sqlite3VdbeSerialGet; change 715;
 * arm-linux-gnueabihf-gcc -O2 -mthumb -s). */
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))

NI int widen(const signed char *p, int *out)
{
    out[0] = p[0];
    out[1] = p[1] * 3;
    return (int)strlen((const char *)p);
}

int main(int argc, char **argv)
{
    int w[2];
    int n = widen((const signed char *)argv[0], w);
    printf("%d %d %d\n", n, w[0], w[1]);
    return 0;
}
