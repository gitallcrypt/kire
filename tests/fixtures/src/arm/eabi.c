/* GCC's EABI helpers linked into a stripped Thumb program, named by the
 * shipped signature set (`__aeabi_ldivmod`, `__floatdidf`): with their
 * prototypes, the double `__floatdidf` gives in r0:r1 whole (change 716;
 * arm-linux-gnueabihf-gcc -O2 -mthumb -s). */
#include <stdio.h>
#define NI __attribute__((noinline))

NI long long per_day(long long ms, long long day)
{
    return ms / day;
}

NI double as_double(long long v)
{
    return (double)v;
}

int main(int argc, char **argv)
{
    long long ms = argc * 1000000000LL;
    printf("%lld %g\n", per_day(ms, 86400000LL + argc), as_double(ms));
    return 0;
}
