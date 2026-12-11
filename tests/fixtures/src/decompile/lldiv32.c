/* 32-bit MSVC's 64-bit arithmetic helpers without a PDB (`__alldiv`,
 * `__allrem`, `__allmul`, `__allshl`, `__aullshr`, ...): named from their
 * code and their calls decompiled as the operators, the signed ones on
 * signed operands (change 439). decompile/lldiv32.exe: MSVC 19.50 (the
 * EWDK's), `cl /O2 /Brepro` for x86, no PDB. */
#include <stdio.h>
#include <stdlib.h>

__declspec(noinline) long long floor_div(long long m, long long n)
{
    long long q = m / n;
    if ((m ^ n) < 0 && m % n != 0)
        q -= 1;
    return q;
}

__declspec(noinline) long long floor_mod(long long m, long long n)
{
    long long r = m % n;
    if (r != 0 && (r ^ n) < 0)
        r += n;
    return r;
}

__declspec(noinline) unsigned long long mix(unsigned long long a, unsigned long long b, int s)
{
    return (a * b) >> (s & 63) ^ (a / (b | 1)) ^ (a % (b | 3)) << (s & 31);
}

int main(int argc, char **argv)
{
    long long m = argc > 1 ? _atoi64(argv[1]) : -7;
    long long n = argc > 2 ? _atoi64(argv[2]) : 2;
    printf("%lld %lld %llu\n", floor_div(m, n), floor_mod(m, n),
           mix((unsigned long long)m * 3, (unsigned long long)n, argc));
    return 0;
}
