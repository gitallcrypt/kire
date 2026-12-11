/* ARM state's `add r3, pc, #imm` before an `ldrd` of a 64-bit constant
 * from the literal pool (32-bit ARM SQLite's strftime dividing by
 * 86400000): the constant's address, not an unknown instruction
 * (change 712; arm-linux-gnueabihf-gcc -O2 -marm -g). */
#include <stdio.h>
#define NI __attribute__((noinline))

NI long long days(long long ms)
{
    return (ms + 43200000) / 86400000LL;
}

int main(int argc, char **argv)
{
    printf("%lld\n", days(argc * 1000000000LL));
    return 0;
}
