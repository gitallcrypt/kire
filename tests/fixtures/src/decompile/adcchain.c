/* A chain of `adc`s ending in `sbb rax, rax` (BusyBox's sp_256_add_8,
 * change 722): each carry out kept, the carry of the whole sum returned
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#include <stdint.h>
#define NI __attribute__((noinline))

NI int add3(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t reg;
    __asm__ volatile(
        "movq (%0), %3\n\t"
        "addq (%1), %3\n\t"
        "movq %3, (%2)\n\t"
        "movq 8(%0), %3\n\t"
        "adcq 8(%1), %3\n\t"
        "movq %3, 8(%2)\n\t"
        "movq 16(%0), %3\n\t"
        "adcq 16(%1), %3\n\t"
        "movq %3, 16(%2)\n\t"
        "sbbq %3, %3\n\t"
        : "=r"(a), "=r"(b), "=r"(r), "=r"(reg)
        : "0"(a), "1"(b), "2"(r)
        : "memory", "cc");
    return reg;
}

int main(int argc, char **argv)
{
    uint64_t a[3] = { ~0ull, ~0ull, ~0ull }, b[3] = { (uint64_t)argc, 0, 0 }, r[3];
    int c = add3(r, a, b);
    printf("%d %llx\n", c, (unsigned long long)r[2]);
    return 0;
}
