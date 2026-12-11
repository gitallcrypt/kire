/* vafmt: a call to a variadic function given a printf format: as many
   arguments as the format's conversions take, not the registers left as
   they came in (report's third parameter, which warn_msg never gets). */
#include <stdarg.h>
#include <stdio.h>

__attribute__((noinline)) void warn_msg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

__attribute__((noinline)) void report(int code, const char *name, long extra)
{
    if (code)
        warn_msg("bad name '%s'\n", name);
}

int main(int argc, char **argv)
{
    report(argc, argv[0], 7);
    return 0;
}
