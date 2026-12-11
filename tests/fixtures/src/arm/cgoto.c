/* A computed goto's labels kept in a table in data (GCC's `goto
 * *table[op]`, as Lua's interpreter loop does), the calls in their code
 * the only ones of some functions, and a pointer made from the pc whose
 * register is pushed and set between the load and the add (`push`,
 * `movs r1, #0`): the stripped program's functions found, the labels not
 * taken for functions (change 432). */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int op_add(int a, int b) { return a + b + (a > 3); }
__attribute__((noinline)) int op_sub(int a, int b) { return a - b - (b > 7); }
__attribute__((noinline)) int op_mul(int a, int b) { return a * b + 1; }
__attribute__((noinline)) int op_div(int a, int b) { return b ? a / b : -1; }
__attribute__((noinline)) int op_neg(int a) { return -a ^ 5; }
__attribute__((noinline)) int op_not(int a) { return ~a + 3; }
__attribute__((noinline)) int op_shl(int a, int b) { return a << (b & 7); }
__attribute__((noinline)) int op_shr(int a, int b) { return a >> (b & 7); }
__attribute__((noinline)) int op_and(int a, int b) { return (a & b) | 1; }

int run(const unsigned char *code, int n, int x)
{
    static void *const table[] = {
        &&L_ADD, &&L_SUB, &&L_MUL, &&L_DIV, &&L_NEG, &&L_NOT, &&L_SHL, &&L_SHR, &&L_AND, &&L_END,
    };
    int pc = 0, acc = x;
#define NEXT() do { if (pc >= n) return acc; goto *table[code[pc++] % 10]; } while (0)
    NEXT();
L_ADD: acc = op_add(acc, code[pc - 1]); NEXT();
L_SUB: acc = op_sub(acc, x); NEXT();
L_MUL: acc = op_mul(acc, x); NEXT();
L_DIV: acc = op_div(acc, x + 1); NEXT();
L_NEG: acc = op_neg(acc); NEXT();
L_NOT: acc = op_not(acc); NEXT();
L_SHL: acc = op_shl(acc, x); NEXT();
L_SHR: acc = op_shr(acc, x); NEXT();
L_AND: acc = op_and(acc, x); NEXT();
L_END: return acc;
}

__attribute__((noinline)) static void *my_alloc(void *ud, void *p, size_t o, size_t n)
{
    (void)ud; (void)o;
    if (n == 0) { free(p); return NULL; }
    return realloc(p, n);
}

typedef void *(*alloc_fn)(void *, void *, size_t, size_t);
__attribute__((noinline)) void *newstate(alloc_fn f, void *ud) { return f(ud, NULL, 0, 16); }

__attribute__((noinline)) void *make(void) { return newstate(my_alloc, 0); }

int main(int argc, char **argv)
{
    unsigned char code[64];
    int n = argc > 1 ? (int)atoi(argv[1]) % 64 : 8;
    for (int i = 0; i < n; i++) code[i] = (unsigned char)(i * 7 + argc);
    void *p = make();
    printf("%d %p\n", run(code, n, argc), p);
    return 0;
}
