/* maca64: a macOS program on AArch64 for the emulator (clang for
   arm64-apple-macos11, ld64.lld against maca64-libSystem.tbd, no SDK):
   printf's variable arguments all on the stack (Apple's convention), a
   va_list passed on (a pointer there), a division by a constant (umulh).
   Built, never run natively. */
int printf(const char *, ...);
int vprintf(const char *, __builtin_va_list);
unsigned long strlen(const char *);

__attribute__((noinline)) long sumsq(int n)
{
    long s = 0;
    for (int i = 1; i <= n; i++)
        s += (long)i * i;
    return s;
}

__attribute__((noinline)) unsigned long tenth(unsigned long x) { return x / 10; }

__attribute__((noinline)) int say(const char *fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    __builtin_va_end(ap);
    return n;
}

int main(void)
{
    printf("%ld %lu %.2f %lu\n", sumsq(10), strlen("hello"), 1.5 * 3, tenth(12345678901UL));
    return say("%d %s %.3f %ld %.1f %d %d %d %d %d %d\n", 7, "seven", 0.125, 1L << 40, -2.5, 1, 2, 3, 4, 5, 6);
}
