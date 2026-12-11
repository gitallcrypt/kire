/* Two 8-byte stack arguments stored at once from a vector register
 * (`movups xmm0, [rdi]; movups [rsp+8], xmm0`), each its half, not the
 * 16 bytes for the first and a stack slot for the second (change 728,
 * OpenSSL's `PEM_ASN1_write` calls); a reference count declared
 * `_Atomic int` updated with `atomic_fetch_sub_explicit`, written
 * `__atomic_fetch_sub`, which clang takes on no `_Atomic` type (change 728)
 * (clang -O2 -g -fno-stack-protector -fcf-protection=none). nulls: two
 * null pointers stored at once (`xorps xmm0, xmm0; movups [rsp], xmm0`) to
 * take8 (optnone: not specialized for them). Both calls without the debug
 * information too (vecargs-nodebug), as take8's and take9's code say they
 * read both slots (change 758). pass8: a jump on to take8 with its own two
 * stack arguments where they came (`inc rdi; jmp take8`, change 759).
 * relay8: its own two stack arguments copied on at once (`movups xmm0,
 * [rsp+0x10]; movups [rsp], xmm0`): two parameters, two arguments (change
 * 761). */
#include <stdio.h>
#include <stdatomic.h>
#define NI __attribute__((noinline))

struct pair { void *a, *b; };
struct obj { _Atomic int refs; int id; };

NI int take9(int a, int b, int c, int d, int e, int f, void *g, void *h, void *i)
{
    return a + b + c + d + e + f + (g != 0) + (h != 0) * 2 + (i != 0) * 4;
}

NI int copied(struct pair *p, int x)
{
    return take9(x, 2, 3, 4, 5, 6, 0, p->a, p->b);
}

__attribute__((noinline, optnone)) long take8(long a, long b, long c, long d, long e, long f, void *g, void *h)
{
    return a + b + c + d + e + f + (g != 0) + (h != 0) * 2;
}

NI long pass8(long a, long b, long c, long d, long e, long f, void *g, void *h)
{
    return take8(a + 1, b, c, d, e, f, g, h);
}

NI long relay8(long a, long b, long c, long d, long e, long f, void *g, void *h)
{
    return take8(a, b, c, d, e, f, g, h) + 1;
}

NI long nulls(long x)
{
    return take8(x, 2, 3, 4, 5, 6, 0, 0);
}

NI int release(struct obj *o)
{
    return atomic_fetch_sub_explicit(&o->refs, 1, memory_order_acq_rel) - 1;
}

int main(int argc, char **argv)
{
    struct pair p = { argv, argv[0] };
    struct obj o = { 2, argc };
    printf("%d %ld %ld %d\n", copied(&p, argc), nulls(argc), pass8(argc, 1, 2, 3, 4, 5, argv, argv[0]) + relay8(argc, 1, 2, 3, 4, 5, argv, argv[0]), release(&o));
    return 0;
}
