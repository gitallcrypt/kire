/* A struct of 8 bytes (OpenSSL's `OSSL_TIME`) given in a register and
 * used as a number: a call's result divided, a parameter compared, one
 * added to a variable (change 746)
 * (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdint.h>
#include <stdio.h>
#define NI __attribute__((noinline))

typedef struct { uint64_t t; } TIME;

struct clock {
    TIME (*now)(void *);
    void *arg;
};

NI long seconds_now(struct clock *c)
{
    return (long)(c->now(c->arg).t / 1000000000);
}

NI long wait_until(long *out, TIME deadline)
{
    if (deadline.t == UINT64_MAX)
        return -1;
    out[0] = deadline.t / 1000000000;
    out[1] = deadline.t % 1000000000;
    return 0;
}

static TIME fixed(void *arg) { return (TIME){ (uint64_t)(uintptr_t)arg * 3000000000u }; }

int main(int argc, char **argv)
{
    struct clock c = { fixed, (void *)(uintptr_t)argc };
    long o[2];
    TIME d = { (uint64_t)argc * 2500000000u };
    long r = wait_until(o, d);
    printf("%ld %ld %ld %ld\n", seconds_now(&c), r, o[0], o[1]);
    (void)argv;
    return 0;
}
