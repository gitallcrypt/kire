/* A function giving a struct of 8 bytes in a register (OpenSSL's
 * `OSSL_TIME`) that jumps on through a function pointer, `jmp rax`
 * (`get_time_cb`): the call through a pointer to a function giving the
 * struct, not a number C doesn't return as one (change 736)
 * (clang -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <stdio.h>
#include <stdint.h>
#define NI __attribute__((noinline))

typedef struct { uint64_t t; } TIME;
struct clock { TIME (*now)(void *); void *arg; };

NI TIME zero_time(void) { TIME t = { 0 }; return t; }
NI TIME three(void *a) { TIME t = { (uint64_t)a * 3 }; return t; }

NI TIME get_time(struct clock *c)
{
    if (c->now == 0)
        return zero_time();
    return c->now(c->arg);
}

int main(int argc, char **argv)
{
    struct clock c = { argc > 1 ? three : 0, argv };
    printf("%lu\n", (unsigned long)get_time(&c).t);
    return 0;
}
