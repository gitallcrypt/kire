/* A small MIPS program (o32): calls through the GOT, a loop, a switch,
   doubles, 64-bit numbers. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *msg = "hello";
int count;

__attribute__((noinline)) long long wide(long long a, long long b) { return a * b + (a >> 3); }

__attribute__((noinline)) double scale(double x, int n) { return x * n + 0.5; }

__attribute__((noinline)) int pick(int k) {
    switch (k) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 67;
    default: return -1;
    }
}

int main(int argc, char **argv) {
    int sum = 0;
    for (int i = 0; i < argc; i++)
        sum += (int)strlen(argv[i]);
    count = sum;
    printf("%s %d %d %f %lld\n", msg, sum, pick(argc), scale(1.5, argc), wide(argc, sum));
    return sum > 100 ? EXIT_FAILURE : 0;
}
