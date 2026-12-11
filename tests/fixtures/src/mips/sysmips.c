/* sysmips: MIPS code calling Linux directly (no C library): write and
   exit_group through `syscall`, the number in v0 (o32's, 4000 + n), the
   error flag in a3; a 64-bit result in v0:v1. Built big- and
   little-endian, never run natively (change 395). */
static long sys3(long n, long a, long b, long c)
{
    register long v0 __asm__("$2") = n;
    register long a0 __asm__("$4") = a;
    register long a1 __asm__("$5") = b;
    register long a2 __asm__("$6") = c;
    register long a3 __asm__("$7");
    __asm__ volatile("syscall"
                     : "+r"(v0), "=r"(a3)
                     : "r"(a0), "r"(a1), "r"(a2)
                     : "memory", "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "hi", "lo");
    return a3 ? -v0 : v0;
}

__attribute__((noinline)) long say(const char *s)
{
    long n = 0;
    while (s[n])
        n++;
    return sys3(4004, 1, (long)s, n);
}

__attribute__((noinline)) long long scale(int a, int b)
{
    return (long long)a * b * 1000003;
}

/* A bad file descriptor: -EBADF (9) through a3. */
__attribute__((noinline)) long bad(void)
{
    return sys3(4004, 99, (long)"x", 1);
}

void __start(void)
{
    long w = say("hello from syscall\n");
    sys3(4246, (int)w + (int)(scale(w, 3) >> 40) + (int)bad(), 0, 0);
    for (;;)
        ;
}
