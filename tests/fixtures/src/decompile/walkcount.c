/* Change 973: an array on the stack walked by a pointer in a loop counted by
   another (SQLite's sqlite3_randomness), and a global's start next to its
   end. */
#include <stdint.h>
#include <stdio.h>

static struct { uint32_t s[16]; uint32_t out[16]; } state;

__attribute__((noinline)) void block(uint32_t n)
{
    uint32_t x[16];
    for (int i = 0; i < 16; i++)
        x[i] = state.s[i];
    for (uint32_t i = 0; i < n; i++) {
        x[0] = (x[0] + x[4]) * 3 ^ x[15];
        x[5] += x[0] ^ x[9];
        x[10] = (x[10] << 7 | x[10] >> 25) + x[5];
        x[15] ^= x[10] + i;
    }
    for (int i = 0; i < 16; i++)
        state.out[i] = x[i] + state.s[i];
}

int main(int argc, char **argv)
{
    (void)argv;
    for (int i = 0; i < 16; i++)
        state.s[i] = (uint32_t)(argc + i);
    block((uint32_t)argc);
    printf("%u %u\n", state.out[0], state.out[15]);
    return 0;
}
