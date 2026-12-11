/* vararg32: a variadic function on 32-bit ARM and MIPS without debug
   information (change 762): its entry saves the registers after its
   named parameters in 4-byte slots right below the stack arguments (`push
   {r1, r2, r3}`; o32's `sw a1, 4(sp)` into the home slots) and takes the
   address of the first not named, so it is `fail(L, fmt, ...)`, not four
   parameters; and toobig, calling it with r2 and r3 as they came, takes
   one (Lua's luaM_toobig and luaG_runerror), so pushstr, calling toobig,
   takes three. Built, never run. */
#include <stdarg.h>
#include <stdio.h>
#define NI __attribute__((noinline))

char buf[64];

NI int fail(void *L, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return n + (L != 0);
}

NI int toobig(void *L)
{
    return fail(L, "block too big") + 1;
}

NI int pushstr(void *L, const char *s, int len)
{
    if (len > 40)
        return toobig(L);
    return len + s[0];
}

int main(int argc, char **argv)
{
    return pushstr(argv, argv[0], argc) + fail(argv, "%d %s", argc, argv[0]);
}
