/* Jump tables: MIPS's table of addresses (`lw v0, 0(v0); jr v0`),
   gp-relative in position-independent code (`addu v0, v0, gp`). */
#include <stdio.h>

#define NOINLINE __attribute__((noinline))

NOINLINE int small(int c) {
    switch (c) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 37;
    case 3: return puts("three");
    case 5: return 55;
    case 6: return 66;
    default: return -1;
    }
}

NOINLINE int far(int c, int x) {
    switch (c) {
    case 0: x += 3; break;
    case 1: x *= 5; break;
    case 2: x -= 7; break;
    case 3: x ^= 0x55; break;
    case 4: x = puts("four") + x; break;
    case 5: x <<= 2; break;
    case 6: x = printf("%d\n", x); break;
    default: x = 0;
    }
    /* (Enough code after the cases for halfword offsets.) */
    for (int i = 0; i < x % 13; i++)
        x += printf("%d %d %d %d\n", i, x, i * x, i + x);
    return x;
}


int main(int argc, char **argv) {
    (void)argv;
    return small(argc) + far(argc, argc * 3);
}
