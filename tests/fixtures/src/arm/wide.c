/* 64-bit arithmetic in pairs of registers: adds/adc, subs/sbc, and a
   compare by subs/sbcs (or cmp/sbcs). */
#define NOINLINE __attribute__((noinline))

NOINLINE long long add64(long long a, long long b) { return a + b; }
NOINLINE long long sub64(long long a, long long b) { return a - b; }
NOINLINE int less64(long long a, long long b) { return a < b; }
NOINLINE int below64(unsigned long long a, unsigned long long b) { return a < b ? 7 : 9; }

int main(int argc, char **argv) {
    (void)argv;
    long long x = argc;
    return (int)add64(x, 5) + (int)sub64(x, 3) + less64(x, 9) + below64(x, 2);
}
