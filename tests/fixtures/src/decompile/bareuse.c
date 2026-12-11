/* Two variables typed from their callees' prototypes, one returning
 * `struct sk_c*` (bareuse_a.c), the other `sk_c*`, its typedef
 * (bareuse_b.c), a struct the debug information only declares (OpenSSL's
 * `struct stack_st_SSL_CIPHER*` beside `stack_st_SSL_CIPHER*`): the first
 * isn't named `sk_c`, which hid the type from the second's declaration
 * (change 737). Built without -g; bareuse_a.c and bareuse_b.c with -g,
 * bareuse_c.c without (clang -O2 -fno-stack-protector
 * -fcf-protection=none). */
#include <stdio.h>
#define NI __attribute__((noinline))
struct sk_c;
struct sk_c *get_a(int n);
struct sk_c *get_b(int n);
void sk_use(struct sk_c *a, struct sk_c *b);
NI int setup(int n)
{
    struct sk_c *a = get_a(n);
    struct sk_c *b = get_b(n);
    sk_use(a, b);
    sk_use(b, a);
    return n;
}
int main(int argc, char **argv) { printf("%d\n", setup(argc)); return 0; }
