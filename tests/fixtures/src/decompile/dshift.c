/* Shifts of 128 bits by a count in a register: `shrd`/`shld` by `cl`
 * (OpenSSL's `bn_div_words` by clang): C, not assembly (change 751)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#include <stdint.h>
#define NI __attribute__((noinline))

NI uint64_t low_after_right(uint64_t lo, uint64_t hi, unsigned n)
{
    unsigned __int128 x = ((unsigned __int128)hi << 64) | lo;
    return (uint64_t)(x >> (n & 127));
}

NI uint64_t high_after_left(uint64_t lo, uint64_t hi, unsigned n)
{
    unsigned __int128 x = ((unsigned __int128)hi << 64) | lo;
    return (uint64_t)((x << (n & 127)) >> 64);
}

int main(int argc, char **argv)
{
    (void)argv;
    printf("%llx %llx\n", (unsigned long long)low_after_right(0x1234, 0xabcd, argc * 4),
           (unsigned long long)high_after_left(0x1234, 0xabcd, argc * 4));
    return 0;
}
