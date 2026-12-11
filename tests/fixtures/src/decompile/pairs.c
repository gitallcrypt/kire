/* 64-bit numbers on 32-bit targets: in register pairs. */
#include <stdio.h>
typedef long long i64;
typedef unsigned long long u64;
struct val { i64 n; int tt; };

__attribute__((noinline)) void push_int(struct val *top, int pad, i64 n)
{
    top->n = n;
    top->tt = 3;
}

__attribute__((noinline)) i64 add64(i64 a, i64 b) { return a + b; }
__attribute__((noinline)) i64 sub64(i64 a, i64 b) { return a - b; }
__attribute__((noinline)) i64 mul64(i64 a, i64 b) { return a * b; }
__attribute__((noinline)) i64 div64(i64 a, i64 b) { return a / b; }
__attribute__((noinline)) u64 udiv64(u64 a, u64 b) { return a % b; }
__attribute__((noinline)) int lt64(i64 a, i64 b) { return a < b; }
__attribute__((noinline)) int eq64(i64 a, i64 b) { return a == b; }
__attribute__((noinline)) i64 shl64(i64 a, int s) { return a << s; }
__attribute__((noinline)) i64 neg64(i64 a) { return -a; }
__attribute__((noinline)) i64 widen(int x) { return x; }
__attribute__((noinline)) i64 load64(const struct val *v) { return v->n + 1; }

__attribute__((noinline)) i64 idiv(i64 m, i64 n)
{
    if ((u64)n + 1u <= 1u) {
        if (n == 0)
            return 0;
        return -m;
    }
    i64 q = m / n;
    if ((m ^ n) < 0 && m % n != 0)
        q -= 1;
    return q;
}

int main(int argc, char **argv)
{
    struct val v;
    push_int(&v, 0, argc * 1000000007LL);
    printf("%lld %lld %lld %lld %llu %d %d %lld %lld %lld %lld %lld\n",
           add64(v.n, 5), sub64(v.n, 7), mul64(v.n, v.n), div64(v.n, 3),
           udiv64(v.n, 10), lt64(v.n, 4), eq64(v.n, 2), shl64(v.n, 3),
           neg64(v.n), widen(argc), load64(&v), idiv(-7, 2));
    return 0;
}
