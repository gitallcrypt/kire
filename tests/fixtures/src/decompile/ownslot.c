/* A pointer compared with the address of a struct the program defines in
 * another file: clang reads the address from its GOT slot, `cmp rax,
 * [rip+meth_b@GOTPCREL]`, which the linker can't make an immediate in a
 * position-independent executable: `p->meth != &meth_b`, not `!=
 * meth_b`, a struct (change 731; OpenSSL's `dh_cmp_parameters`)
 * (clang -O2 -g -fPIE -pie -fno-stack-protector -fcf-protection=none
 * ownslot.c ownslot2.c). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct meth { int id; const char *name; int (*f)(int); };
extern const struct meth meth_a, meth_b;
struct key { int bits; const struct meth *meth; };

NI int is_b(const struct key *k)
{
    return k->meth != &meth_b;
}

int main(int argc, char **argv)
{
    struct key k = { argc, argc > 1 ? &meth_b : &meth_a };
    printf("%d %s\n", is_b(&k), k.meth->name);
    return 0;
}
