/* vaprobe: a variadic function whose entry starts `push rax; pop rax`
   (GCC's stack probe under -fstack-clash-protection, BusyBox's
   ash_msg_and_raise_error), and functions that call it with `xor eax,
   eax`: no vector registers used, so no `double` parameters for it or
   for its callers. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline, noreturn)) void fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    exit(2);
}

__attribute__((noinline)) void *grab(unsigned long n)
{
    void *p = malloc(n);
    if (!p)
        fail("out of memory");
    return p;
}

int main(int argc, char **argv)
{
    char *p = grab(argc * 16);
    p[0] = argv[0][0];
    return p[0];
}
