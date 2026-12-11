#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) int64_t run(const uint8_t *pc, int64_t *st) {
    static void *tab[] = { &&op_push, &&op_add, &&op_sub, &&op_mul, &&op_dup, &&op_swap, &&op_neg, &&op_jz, &&op_jmp, &&op_dec, &&op_halt };
    int64_t *sp = st; int64_t t;
#define NEXT goto *tab[*pc++]
    NEXT;
op_push: *++sp = (int8_t)*pc++; NEXT;
op_add: t = *sp--; *sp += t; NEXT;
op_sub: t = *sp--; *sp -= t; NEXT;
op_mul: t = *sp--; *sp *= t; NEXT;
op_dup: sp[1] = sp[0]; sp++; NEXT;
op_swap: t = sp[0]; sp[0] = sp[-1]; sp[-1] = t; NEXT;
op_neg: *sp = -*sp; NEXT;
op_jz: t = (int8_t)*pc++; if (*sp-- == 0) pc += t; NEXT;
op_jmp: t = (int8_t)*pc++; pc += t; NEXT;
op_dec: (*sp)--; NEXT;
op_halt: return *sp;
}
int main(void) { uint8_t p[] = {0,3, 0,4, 1, 4, 3, 0,2, 2, 6, 8,2, 0,99, 0,7, 1, 5, 9, 10}; int64_t st[64] = {0}; printf("%ld\n", (long)run(p, st)); return 0; }
