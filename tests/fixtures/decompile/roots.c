/* Square roots with math that sets errno (the default): the instruction,
 * and for a negative number the library's function. And, for RISC-V, a
 * switch whose index nothing checks.
 * gcc -O2 -shared -fPIC -o roots.so roots.c -lm
 * riscv64-linux-gnu-gcc -O2 -shared -fPIC -o roots-rv64.so roots.c -lm
 * (both stripped with strip --strip-debug) */
#include <math.h>

double root(double x) { return sqrt(x); }

double solve(double a, double b, double c) {
    return (sqrt(b * b - 4 * a * c) - b) / (2 * a);
}

double sum(const double *p, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) s += sqrt(p[i]);
    return s;
}

/* A test of the source's own stays. */
void tested(double *o, double a) {
    if (a < 0) o[0] = -1; else o[0] = sqrt(a) + 1;
}

long f5(long), f6(long), f7(long), f8(long), f9(long);

long picked(unsigned char k, long v) {
    switch (k) {
    case 5: return f5(v) + 1;
    case 6: return f6(v) + 2;
    case 7: return f7(v) + 3;
    case 8: return f8(v) * 3;
    case 9: return f9(v) - 1;
    default: __builtin_unreachable();
    }
}

const char *const names[] = {"_G", ">"};
const char *name(void) { return "_G"; }
