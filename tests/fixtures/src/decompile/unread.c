/* unread: an argument no callee reads left unset by clang (its dead
   argument elimination keeps the position of a variadic function's): the caller passing its own
   rsi on as it came, which made it a parameter (change 409). Built,
   never run. */
#include <stdarg.h>
#include <stddef.h>
struct obj { int kind; int x; struct obj* inner; };
static int errs[8];
static __attribute__((noinline)) int raise_err(struct obj* o, const char* file, int line,
                                               const char* func, int reason, const char* fmt, ...)
{
    va_list ap;
    (void)file;
    if (o != NULL)
        o->kind = -1;
    va_start(ap, fmt);
    errs[reason & 7] = line + (func[0] == 'g') + (fmt != NULL ? va_arg(ap, int) : 0);
    va_end(ap);
    return 0;
}
__attribute__((noinline)) int get_x(struct obj* o)
{
    if (o == NULL)
        return raise_err(NULL, __FILE__, 210, "get_x", 5, NULL);
    if (o->kind == 2)
        o = o->inner;
    else if (o->kind != 1)
        return raise_err(o, __FILE__, 230, "get_x", 6, NULL);
    return o->x;
}
__attribute__((noinline)) int sum2(struct obj* a, struct obj* b)
{
    return get_x(a) + get_x(b);
}
__attribute__((noinline)) int twice(struct obj* a)
{
    return get_x(a) * 2;
}
int main(int argc, char** argv)
{
    struct obj o = { 1, argc, NULL };
    (void)argv;
    return sum2(&o, &o) + twice(&o) + errs[5];
}
