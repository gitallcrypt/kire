/* Values kept on the stack over calls (change 1000): found by running small
   random functions beside their decompiled C (randprog.py, `spills`). */
#include <stdarg.h>
#include <stddef.h>
#define NI __attribute__((noinline))
NI long mix(long a, long b) { return (a ^ (b >> 3)) * 31 + b; }
static const char text[64] = "the quick brown fox jumps over the lazy dog, twice a day";

/* `mix((uint32_t)edi_2, x)`: a later value in the first parameter's
   register, 32 bits widened with zeros. */
NI int widened(unsigned a, int b)
{
    long x = a;
    long v1 = mix(a, 1);
    unsigned v2 = mix(v1, 70000);
    unsigned v3 = mix(v2, a);
    unsigned char v4 = mix(v3, x);
    unsigned v5 = mix(v1, b);
    signed char v6 = mix(v5, x);
    int v8 = mix(v4, v3);
    for (int i = 0; i < (b & 3); i++) x = mix(x, v4);
    if (v3 > v8) x = mix(x, (signed char)mix(mix(3, v6), a));
    return (int)(mix(mix(x, v2), v5) >> 7);
}

/* A counter, a pointer's worth and a byte in one slot, one after another. */
NI int in_turn(int a, unsigned char b)
{
  long x = a;
    int v38 = mix(a, 70000);
    long v39 = mix(v38, v38);
    unsigned char v40 = mix(v38, v39);
    long v41 = mix(v38, v40);
    long v42 = mix(v41, x);
    for (int i = 0; i < (v41 & 3); i++) {
      long v47 = mix(v40, v38);
      int v49 = mix(v47, b);
      int v51 = mix(x, a);
      v40 += mix(v39, x);
      if (x > v51) {
        x = mix(x, v39);
        x = mix(x, v38);
        x = mix(x, v40);
      }
      x = mix(x, v49);
    }
    for (int i = 0; i < (v40 & 3); i++) {
      const char * v60 = text + (mix(v41, v40) & 31);
      long v61 = mix(v38, x);
      long v63 = mix(a, v41);
      int v64 = mix(v63, v39);
      x += mix(*v60, v64);
      for (int i = 0; i < (x & 3); i++) {
        v38 += mix(v38, x);
        x = mix(x, v42);
      }
        x = mix(x, v61);
    }
  return (int)(x ^ x >> 32);
}

/* clang writes a va_list's first two members (4 bytes each) at once and reads
   one: a struct debug information describes, not two values of a slot. */
NI void take(long *ctx, const char *text, unsigned len)
{
    while (len--) *ctx = mix(*ctx, *text++);
}
NI long joined(char *to, ...)
{
    va_list va;
    long ctx[2] = { 1, 2 };
    const char *in = to;
    unsigned len = 8;
    va_start(va, to);
    long *at = &ctx[1];
    for (;;) {
        take(at, in, len);
        at = &ctx[0];
        in = va_arg(va, const char *);
        if (!in) break;
        len = va_arg(va, unsigned);
    }
    va_end(va);
    return ctx[0] ^ ctx[1];
}

NI int spread(const char *from, const char *how, ...)
{
    va_list va;
    int n = 0;
    va_start(va, how);
    do {
        int v = 0;
        for (int k = how[0] - '0'; k > 0; k--) v = v * 10 + *from++ - '0';
        if (v > how[1]) break;
        *va_arg(va, int *) = v;
        n++;
        how += 2;
    } while (*how);
    va_end(va);
    return n;
}

int main(void)
{
    /* (Through pointers: clang makes other code of a function whose calls it
       sees.) */
    int (*volatile w)(unsigned, int) = widened;
    int (*volatile n)(int, unsigned char) = in_turn;
    unsigned t = 0;
    for (int i = -20; i < 20; i++) t = t * 31 + w(i * 7919, i) + n(i * 104729, i);
    char to[8] = "seven..";
    t += joined(to, "a", 1, "bc", 2, "def", 3, (char *)0);
    int x[3] = { 0 };
    t += spread("1234567", "2z3~2z", &x[0], &x[1], &x[2]) + x[0] * x[1] + x[2];
    return t != 0xf4e26992;
}
