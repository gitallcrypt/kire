/* 32-bit ARM, hard-float (change 360): a 64-bit integer converted to a
   double by the EABI's helper (its result in r0:r1, as bits); a double's
   words read through its singles (`vmov r2, s1` after `vldr d0`). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) double ratio(long long a, long long b) {
    return (double)a / (double)b;
}

__attribute__((noinline)) int is_nan_bits(const double *p) {
    double x = *p;
    unsigned int w[2];
    memcpy(w, &x, 8);
    return (w[1] & 0x7ff00000) == 0x7ff00000 && ((w[1] & 0xfffff) | w[0]) != 0;
}

int main(int argc, char **argv) {
    long long n = argc > 1 ? atoll(argv[1]) : 7;
    double r = ratio(n, 3);
    printf("%f %d\n", r, is_nan_bits(&r));
    return 0;
}
