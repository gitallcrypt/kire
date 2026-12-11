/* doubles without a prototype (built stripped): a function's double
   parameter passed by its callers, a double left in xmm0 before the stack
   protector's check returned. */
#include <math.h>
struct state { double *top; };
__attribute__((noipa)) void push_number(struct state *L, double n) { *L->top++ = n; }
__attribute__((noipa)) double check_number(struct state *L, int arg) {
    volatile char buf[32];
    buf[arg & 31] = 1;
    return L->top[-arg] + buf[0];
}
__attribute__((noipa)) int math_sin(struct state *L) { push_number(L, sin(check_number(L, 1))); return 1; }
int main(void) { double d[4] = {1, 2, 3, 4}; struct state s = {d + 2}; return math_sin(&s); }
