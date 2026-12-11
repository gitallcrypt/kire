/* A struct of 8 bytes returned in a register (OpenSSL's `OSSL_TIME`)
 * through a function pointer, its member stored: the struct's bits
 * through a union, as a variable gets them (change 732)
 * (clang -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#include <stdint.h>
#define NI __attribute__((noinline))
typedef struct { uint64_t t; } TIME;
struct ackm { TIME (*now)(void *); void *arg; TIME last; uint64_t n; };
NI TIME now_fn(void *a) { TIME t = { (uint64_t)a * 3 }; return t; }
NI uint64_t tick(struct ackm *k)
{
    TIME t = k->now(k->arg);
    if (t.t > k->last.t + 10)
        k->n++;
    k->last = t;
    return t.t - k->n;
}
NI void store(struct ackm *k) { k->last.t = k->now(k->arg).t; }
int main(int c, char **v) { struct ackm k = { now_fn, v, {0}, 0 }; store(&k); printf("%lu\n", (unsigned long)tick(&k)); return 0; }
