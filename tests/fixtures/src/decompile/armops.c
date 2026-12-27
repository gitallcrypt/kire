/* 32-bit ARM's instructions the disassembler's crate leaves out (change
   1004): the high half of a product (smmul, smmla), halves multiplied into
   their own register (smulbb r2, r2, r3), one register's half beside
   another's (pkhbt), and NEON's constants (vmov.i32 d0, #0). And a
   `short` its caller widens, used as all of the register. */
#include <stdarg.h>
#define NI __attribute__((noinline))
NI int seventh(int x) { return x / 7; }
NI int tenth(unsigned short a) { return a / 10 + (a * 40 > 9000); }
NI unsigned product(unsigned char b) { return (b % 9 - 1) * (b % 9 - 2) / 2; }
NI int grown(unsigned short a, int n) { int x = a; for (int i = 0; i < n; i++) x += x * i * 200; return x; }
typedef struct { short a, b; } pair;
NI pair other(pair p, int n) { if (n & 2) p.a = n * 2; return p; }
NI double none(int n) { return n > 3 ? n : 0.0; }
/* A `va_list`, on 32-bit ARM a struct of one pointer (1006). */
NI int added(int n, va_list ap) { int s = 0; while (n-- > 0) s += __builtin_va_arg(ap, int); return s; }
NI int total(int n, ...) { va_list ap; __builtin_va_start(ap, n); int s = added(n, ap); __builtin_va_end(ap); return s; }
double sink;
int main(int argc, char **argv)
{
    pair p = other((pair){ argc, 2 }, argc);
    sink = none(argc);
    return total(2, argc, 3) + seventh(argc) + tenth(argc) + product(argc) + grown(argc, 3) + p.a + p.b;
}
