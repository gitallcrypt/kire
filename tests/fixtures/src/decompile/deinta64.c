/* Interleaved loads and stores, as clang vectorizes loops over pairs and
   quads (`ld2`, `ld4`, `st2`; item 7, change 950). Run in the emulator,
   never natively. */
__attribute__((noinline)) void pairsum(unsigned *out, const unsigned *in, int n) {
    for (int i = 0; i < n; i++)
        out[i] = in[2 * i] + in[2 * i + 1];
}
__attribute__((noinline)) unsigned quadmix(const unsigned *in, int n) {
    unsigned r = 0;
    for (int i = 0; i < n; i++)
        r |= in[4 * i] ^ in[4 * i + 3];
    return r;
}
__attribute__((noinline)) void swap2(unsigned *p, int n) {
    for (int i = 0; i < n; i++) {
        unsigned a = p[2 * i], b = p[2 * i + 1];
        p[2 * i] = b + 1;
        p[2 * i + 1] = a;
    }
}
int main(int argc, char **argv) { (void)argv; return argc; }
