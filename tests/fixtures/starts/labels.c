/* A computed goto's labels and a table of functions, in a stripped program
   without unwind data (change 1054): the first are one function, the second
   five.
     gcc -O2 -fno-asynchronous-unwind-tables -fcf-protection=full -nostdlib -s -Wl,--build-id=none -o labels labels.c
     aarch64-linux-gnu-gcc -O2 -fno-asynchronous-unwind-tables -fno-unwind-tables -nostdlib -s -Wl,--build-id=none -o labels_a64 labels.c */
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
static int and(int a, int b) { return a & b; }
static int or(int a, int b) { return a | b; }
static int xor(int a, int b) { return a ^ b; }
static int left(int a, int b) { return a << b; }
static int right(int a, int b) { return a >> b; }
int (*const ops[])(int, int) = {add, sub, mul, and, or, xor, left, right};

__attribute__((noinline)) long run(const unsigned char *pc, long *r) {
    static const void *const table[] = {&&l0, &&l1, &&l2, &&l3, &&l4, &&l5, &&l6, &&l7, &&l8, &&l9};
#define NEXT goto *table[*pc++]
    long a = 0;
    NEXT;
l0: a += r[*pc++]; NEXT;
l1: a -= r[*pc++]; NEXT;
l2: a *= r[*pc++]; NEXT;
l3: r[*pc++] = a; NEXT;
l4: a = *pc++; NEXT;
l5: a <<= 1; NEXT;
l6: a ^= r[0]; NEXT;
l7: if (a) pc += *pc; else pc++; NEXT;
l8: a = ops[*pc++](a, r[1]); NEXT;
l9: return a;
}
long regs[8];
void _start(void) { regs[7] = run((const unsigned char *)"\4\1\11", regs); for (;;) ; }
