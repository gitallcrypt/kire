/* A volatile double copied through two core registers (SQLite's
 * kahanBabuskaNeumaierStep on 32-bit ARM): its high word is written as a
 * part of the variable debug information types `double`, not as a
 * variable of its own; and a double's bits masked in core registers and
 * moved back (`vmov d, r, r`: SQLite's dekkerMul2) as bits, not converted
 * as a number (change 710); a double parameter's low word as its bits
 * (`words`, SQLite's sqlite3_result_double; change 711); a double
 * variable's words moved to core registers and stored (`vmov r4, r5, d7`,
 * `setd`: SQLite's avgFinalize through sqlite3VdbeMemSetDouble) as its
 * bits, not converted (change 717)
 * (arm-linux-gnueabihf-gcc -O2 -g -fno-stack-protector). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct { double rSum, rErr; } SumCtx;

NI void step(volatile SumCtx *pSum, volatile double r)
{
    volatile double s = pSum->rSum;
    volatile double t = s + r;
    if (s > r) pSum->rErr += (s - t) + r;
    else pSum->rErr += (r - t) + s;
    pSum->rSum = t;
}

NI double split(double x)
{
    union { double d; unsigned long long u; } v;
    v.d = x;
    v.u &= 0xfffffffffc000000ull;
    return (x - v.d) * v.d;
}

NI void words(unsigned *out, double v)
{
    union { double d; unsigned w[2]; } u;
    u.d = v;
    if ((u.w[1] & 0x7ff00000) != 0x7ff00000) {
        out[0] = u.w[0];
        out[1] = u.w[1];
    }
}

typedef struct { union { double r; long long i; } u; unsigned short flags; } Mem;

NI void clear(Mem *p) { p->flags = 1; p->u.i = 0; }

NI void setd(Mem *m, double a, double b)
{
    double d = a / b;
    unsigned long long y;
    __builtin_memcpy(&y, &d, 8);
    if (m->flags & 0x9000) clear(m);
    else m->flags = 1;
    if ((y & 0x7ff0000000000000ull) != 0x7ff0000000000000ull || (y & 0xfffffffffffffull) == 0) {
        m->u.r = d;
        m->flags = 8;
    }
}

int main(int argc, char **argv)
{
    Mem m = { { 0 }, 0 };
    setd(&m, argc, 3.0);
    SumCtx c = { 1.5, 0 };
    unsigned w[2] = { 0, 0 };
    words(w, argc + 0.5);
    step(&c, argc * 0.25);
    printf("%g %g %g %u %g\n", c.rSum, c.rErr, split(argc / 3.0), w[0], m.u.r);
    return 0;
}
