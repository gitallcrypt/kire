/* 32-bit ARM without a divide instruction (ARMv7-A): divisions by the
   EABI's helpers; a 64-bit result in r0:r1 without debug information; an
   unsigned shift of a parameter. */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) unsigned rem_u(unsigned a, unsigned b) { return a % b; }
__attribute__((noinline)) int div_s(int a, int b) { return a / b + 1; }
__attribute__((noinline)) long long widen(int a, int b) { return (long long)a * b + ((long long)b << 33); }
__attribute__((noinline)) unsigned half(unsigned a) { return a >> 3; }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 77;
    long long w = widen(n, n + 2);
    printf("%u %d %lld %u\n", rem_u(n, 7), div_s(n, 3), w, half(n));
    return 0;
}
