/* 32-bit MSVC's math helpers that take their arguments on the x87
 * stack (`__CIfmod`, `__CIatan2`): decompiled as the C functions (change
 * 433). decompile/x87helpers.exe: MSVC 19.50 (the EWDK's), `cl /O2
 * /arch:IA32 /Brepro` for x86, no PDB. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

__declspec(noinline) double modf2(double m, double n)
{
    double r = fmod(m, n);
    if (r != 0.0 && (r > 0.0) != (n > 0.0))
        r += n;
    return r;
}

__declspec(noinline) double angle(double y, double x)
{
    return atan2(y, x) * 2.0;
}

int main(int argc, char **argv)
{
    double a = argc > 1 ? atof(argv[1]) : 7.5;
    double b = argc > 2 ? atof(argv[2]) : -2.0;
    printf("%g %g\n", modf2(a, b), angle(a, b));
    return 0;
}
