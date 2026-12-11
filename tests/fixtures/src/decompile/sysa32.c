/* sysa32: 32-bit ARM code calling Linux directly (no C library): write and
   exit_group through `svc #0` with the number in r7 (change 391); and a
   64-bit result in r0:r1. Built as ARM and as Thumb code, never run
   natively. */
static long sys3(long n, long a, long b, long c)
{
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
    return r0;
}

__attribute__((noinline)) long say(const char *s)
{
    long n = 0;
    while (s[n])
        n++;
    return sys3(4, 1, (long)s, n);
}

__attribute__((noinline)) long long scale(int a, int b)
{
    return (long long)a * b * 1000003;
}

void _start(void)
{
    long w = say("hello from svc\n");
    sys3(248, (int)w + (int)(scale(w, 3) >> 40), 0, 0);
    for (;;)
        ;
}
