/* Two variables pointing to a struct only declared, written by its own
 * name (`typedef struct stack_st_void stack_st_void;`, OpenSSL's): not
 * named after it, which hid the type from the declarations after the
 * first (`stack_st_void* stack_st_void_2;`, change 733)
 * (clang -O2 -g -fno-stack-protector -fcf-protection=none -c opaquevar.c;
 * opaquevar2.c without -g, so the struct is only declared; linked). */
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct stack_st_void stack_st_void;
struct exdata { stack_st_void *sk; int n; };
struct ssl { struct exdata ex[2]; int state; };
int sk_num(stack_st_void *s);
void sk_hook(stack_st_void *s, int x);

NI int both(struct ssl *s, int x)
{
    stack_st_void *a = s->ex[0].sk;
    if (a != 0)
        sk_hook(a, x);
    stack_st_void *b = s->ex[1].sk;
    if (b != 0)
        sk_hook(b, x + 1);
    return sk_num(a) + sk_num(b);
}

int main(int argc, char **argv)
{
    struct ssl s = { { { 0, 1 }, { 0, 2 } }, argc };
    printf("%d\n", both(&s, argc));
    return 0;
}
