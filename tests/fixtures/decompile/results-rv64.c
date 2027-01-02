/* RISC-V holds 32-bit numbers widened by their sign: an int's result, an
 * unsigned parameter (change 1112). And `clmul`, and an instruction Kire
 * doesn't know (`aes64es`).
 * riscv64-linux-gnu-gcc -O2 -g -shared -fPIC -march=rv64gc_zbc_zknd_zkne -fno-tree-vectorize
 *   -ffile-prefix-map=$PWD=. -o results-rv64.so results-rv64.c */
__attribute__((noinline)) int saved(void *p, int n) { return p ? ((int *)p)[n] : n; }

long kept(char *p, int n) {
    int k = saved(p, n);
    return k < 0 ? -1 : (long)p + k;
}

long scaled(char *p, int n) { return ((long)saved(p, n) << 15) + 169; }

int full(unsigned len, const unsigned *have) {
    unsigned n = *have;
    while (n < len) n += (unsigned)saved(0, (int)n);
    return n > 0x40000000u;
}

unsigned long carryless(unsigned long a, unsigned long b) {
    unsigned long lo, hi;
    __asm__("clmul %0, %1, %2" : "=r"(lo) : "r"(a), "r"(b));
    __asm__("clmulh %0, %1, %2" : "=r"(hi) : "r"(a), "r"(b));
    return lo ^ hi;
}

long after(long a, long b) {
    long r;
    __asm__("aes64es %0, %1, %2" : "=r"(r) : "r"(a), "r"(b));
    return r + 7;
}
