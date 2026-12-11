/* 32-bit MSVC's helpers converting 64-bit integers and doubles
 * (`__ltod3`, `__ultod3`, `__dtol3`, `__dtoul3`: SSE2, their own
 * convention, edx:ecx and xmm0): decompiled as the conversions (change
 * 451). decompile/conv64.exe: MSVC 19.50 (the EWDK's), `cl /O2 /Brepro`
 * for x86, no PDB. */
#include <stdio.h>
#include <stdlib.h>

__declspec(noinline) double from_signed(long long x) { return (double)x * 0.5; }
__declspec(noinline) double from_unsigned(unsigned long long x) { return (double)x + 1.0; }
__declspec(noinline) long long to_signed(double d) { return (long long)(d * 3.0); }
__declspec(noinline) unsigned long long to_unsigned(double d) { return (unsigned long long)(d + 2.0); }

int main(int argc, char **argv)
{
    long long v = argc > 1 ? _atoi64(argv[1]) : -12345678901LL;
    double d = argc > 2 ? atof(argv[2]) : 1234567.75;
    printf("%g %g %lld %llu\n", from_signed(v), from_unsigned((unsigned long long)v), to_signed(d), to_unsigned(d));
    return 0;
}
