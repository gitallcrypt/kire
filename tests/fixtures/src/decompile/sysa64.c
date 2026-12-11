/* sysa64: AArch64 code calling Linux directly (no C library): write and
   exit_group through `svc #0`. Built, never run natively. */
static long sys3(long n, long a, long b, long c)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

__attribute__((noinline)) long say(const char *s)
{
    long n = 0;
    while (s[n])
        n++;
    return sys3(64, 1, (long)s, n);
}

void _start(void)
{
    long w = say("hello from svc\n");
    sys3(94, (int)w, 0, 0);
    for (;;)
        ;
}
