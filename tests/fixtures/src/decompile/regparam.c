/* A variadic function with a parameter named `al`: its prologue tests the
 * register al (how many vector registers hold arguments), which must not
 * be declared a second `al` (OpenSSL's `ossl_rlayer_fatal`; change 747)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdarg.h>
#include <stdio.h>
#define NI __attribute__((noinline))

int alert;

NI void set_fatal(int al, int reason, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    alert = al + reason;
}

int main(int argc, char **argv)
{
    set_fatal(argc, 2, "%s %g\n", argv[0], 1.5);
    return alert;
}
