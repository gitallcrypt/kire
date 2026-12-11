/* A function whose result ten direct calls drop, passed on only by a
 * function stored in a table of pointers (OpenSSL's `ERR_new` and the
 * provider's `core_new_error`, the table handed out, its calls not seen):
 * `err_new` jumps on to `log_int`, which
 * returns an int. Void (change 707); `count_up`, read by its callers,
 * keeps its result (gcc -O2, stripped). */
#include <stdio.h>
#define NI __attribute__((noinline))

int counter, last;

NI int log_int(int x)
{
    last = x;
    return printf("log %d\n", x);
}

NI void err_new(int x)
{
    counter++;
    log_int(x);
}

NI int count_up(int x)
{
    counter += x;
    return counter;
}

NI void core_new_error(int x)
{
    err_new(x);
}

struct dispatch { int id; void (*fn)(int); };
const struct dispatch table[] = { { 1, core_new_error }, { 0, 0 } };

#define F(n) NI int f##n(int a) { if (a > n) { err_new(n); return 0; } return count_up(a) + n; }
F(1) F(2) F(3) F(4) F(5) F(6) F(7) F(8) F(9) F(10) F(11)

int main(int argc, char **argv)
{
    int s = f1(argc) + f2(argc) + f3(argc) + f4(argc) + f5(argc) + f6(argc)
          + f7(argc) + f8(argc) + f9(argc) + f10(argc) + f11(argc);
    printf("%p %d\n", (void *)table, s);
    return counter;
}
