/* A static variadic function called with the same file name from every
 * site: GCC's `.constprop` clone lists `file` again after the `...`, with
 * its value; its prototype names it once (change 729) (gcc -O2 -g
 * -fno-stack-protector -fcf-protection=none). */
#include <stdarg.h>
#include <stdio.h>
#define NI __attribute__((noinline))

static NI int raise_error(void *ctx, const char *file, int line, const char *func,
                          int reason, const char *fmt, ...)
{
    va_list args;
    char buf[64];
    va_start(args, fmt);
    vsnprintf(buf, sizeof buf, fmt, args);
    va_end(args);
    printf("%s:%d %s %d %s %p\n", file, line, func, reason, buf, ctx);
    return 0;
}

NI int first(void *s, int x)
{
    if (x < 0)
        return raise_error(s, "ssl/quic/impl.c", 210, "first", 0x102, "bad %d", x);
    return x;
}

NI int second(void *s, int x)
{
    if (x > 100)
        return raise_error(s, "ssl/quic/impl.c", 230, "second", 0x103, 0);
    return x + 1;
}

int main(int argc, char **argv)
{
    return first(argv, argc - 5) + second(argv, argc * 200);
}
