/* cfgglobal: globals whose debug information gives them a struct type, for
   the types view (change 394): `cfg` laid over its bytes field by field
   (an int, a short, a char array, a string's pointer, a double, a bit
   field), `spare` in .bss (its bytes aren't in the file), and a typedef'd
   one (`limits_t`). Built, never run. */
#include <stdio.h>

struct cfg {
    int version;
    short port;
    char name[6];
    const char *greeting;
    double scale;
    unsigned flags : 3;
};

typedef struct {
    long lo, hi;
} limits_t;

struct cfg cfg = { 3, 8080, "kire", "hello", 1.5, 5 };
struct cfg spare;
limits_t limits = { -2, 1000000 };

int main(void)
{
    printf("%s %d %d %s %g %u %ld %ld %d\n", cfg.name, cfg.version, cfg.port, cfg.greeting,
           cfg.scale, cfg.flags, limits.lo, limits.hi, spare.version);
    return 0;
}
