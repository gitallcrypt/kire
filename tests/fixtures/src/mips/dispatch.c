/* An interpreter loop as Lua 5.4's luaV_execute is built: computed gotos
 * through a table of label addresses, indexed by the opcode masked
 * (`& 7`), the table's address set once at the start and kept in a
 * register. */
#include <stdio.h>

__attribute__((noinline)) int run(const unsigned *code, int *regs, int (*trace)(int))
{
    static const void *const disp[] = {&&op_load, &&op_add, &&op_sub, &&op_mul, &&op_jnz, &&op_print, &&op_halt};
    unsigned i;
    int pc = 0;
#define NEXT() do { i = code[pc++]; if (trace) trace(pc); goto *disp[i & 7]; } while (0)
    NEXT();
op_load:
    regs[(i >> 3) & 7] = (int)(i >> 6);
    NEXT();
op_add:
    regs[(i >> 3) & 7] += regs[(i >> 6) & 7];
    NEXT();
op_sub:
    regs[(i >> 3) & 7] -= regs[(i >> 6) & 7];
    NEXT();
op_mul:
    regs[(i >> 3) & 7] *= regs[(i >> 6) & 7];
    NEXT();
op_jnz:
    if (regs[(i >> 3) & 7])
        pc = (int)(i >> 6);
    NEXT();
op_print:
    printf("%d\n", regs[(i >> 3) & 7]);
    NEXT();
op_halt:
    return regs[0];
}

int main(int argc, char **argv)
{
    (void)argv;
    unsigned prog[] = {0 | (0 << 3) | (1u << 6), 0 | (1 << 3) | (5u << 6), 0 | (2 << 3) | (1u << 6),
                       3 | (0 << 3) | (1u << 6), 2 | (1 << 3) | (2u << 6), 4 | (1 << 3) | (3u << 6),
                       5 | (0 << 3), 6};
    int regs[8] = {0};
    return run(prog, regs, argc > 5 ? (int (*)(int))puts : 0);
}
