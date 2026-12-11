/* Written as void (as MSVC's asm CRT functions are described in its PDB),
   but it leaves a result in eax that callers read: rsobjdump's
   tests/fixtures/decompile/voidret. */
__attribute__((noinline)) void lookup(const char *s) {
    int n = 0;
    while (s[n]) n++;
    __asm__ volatile("" : : "a"(n * 2 + 1));
}
__attribute__((noinline)) void lookup2(int k) {
    __asm__ volatile("" : : "a"(k > 3 ? 7 : 9));
}
