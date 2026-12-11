/* 32-bit MSVC's SSE2 math functions (`__libm_sse2_sin_precise`, ...: the
 * argument in xmm0, xmm1 for a second, the result in xmm0), and its x87
 * ones (`__CIfmod`, `__CIsinh`, ...), called without a PDB to name them:
 * decompiled as the C functions (change 457). decompile/math32.exe: MSVC
 * 19.50 (the EWDK's), `cl /O2 /Brepro` for x86, no PDB. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

__declspec(noinline) double power(double x, double y) { return pow(x, y) + 1.0; }
__declspec(noinline) double wave(double x) { return 2.0 * sin(x) + cos(x); }
__declspec(noinline) double grow(double x) { return exp(x) - log(x + 3.0); }
__declspec(noinline) double turn(double y, double x) { return atan2(y, x) + tan(y); }
__declspec(noinline) double rem(double x, double y) { return log10(fabs(x)) + fmod(x, y); }
__declspec(noinline) float powf2(float x, float y) { return powf(x, y) * 0.5f; }
__declspec(noinline) double arcs(double x) { return asin(x) + acos(x) + atan(x); }
__declspec(noinline) double hyper(double x) { return sinh(x) + cosh(x) + tanh(x); }
__declspec(noinline) double roots(double x) { return sqrt(x) + log2(x) + exp2(x); }

int main(int argc, char **argv) {
    double x = argc > 1 ? atof(argv[1]) : 1.75;
    double y = argc > 2 ? atof(argv[2]) : 0.5;
    printf("%g %g %g %g %g %g\n", power(x, y), wave(x), grow(x), turn(x, y),
           rem(x, y), (double)powf2((float)x, (float)y));
    printf("%g %g %g\n", arcs(y), hyper(y), roots(x));
    return 0;
}
