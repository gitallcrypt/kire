/* vaa64: a variadic function of the program's own passing its va_list on
   (vprintf), on AArch64 Linux: the va_list structure's register save
   areas and the stack. Built, never run natively. */
#include <stdio.h>
#include <stdarg.h>

__attribute__((noinline)) int say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

int main(void)
{
    return say("%d %s %.3f %ld %.1f %d %d %d %d %d %d\n", 7, "seven", 0.125, 1L << 40, -2.5, 1, 2, 3, 4, 5, 6);
}
