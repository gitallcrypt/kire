/* A loop over a table of labels, its address kept in a register, and the
   index only masked (change 1109): riscv64 clang -O2 */
double floor(double);
long run(const unsigned *pc, long *r) {
  static const void *const tab[] = {&&add, &&sub, &&mul, &&mov, &&neg, &&stop};
  unsigned i;
#define NEXT i = *pc++; goto *tab[i & 7]
  NEXT;
add: r[i >> 24] = r[i >> 16 & 255] + r[i >> 8 & 255]; NEXT;
sub: r[i >> 24] = r[i >> 16 & 255] - r[i >> 8 & 255]; NEXT;
mul: r[i >> 24] = r[i >> 16 & 255] * r[i >> 8 & 255]; NEXT;
mov: r[i >> 24] = (long)(i >> 8 & 0xffff); NEXT;
neg: r[i >> 24] = -r[i >> 16 & 255]; NEXT;
stop: return r[i >> 24];
}
long down(double x) { return (long)floor(x); }
unsigned long whole(double x) { return (unsigned long)x; }
double from(unsigned long x) { return x; }
union value { void *p; long i; double n; };
struct tagged { union value u; signed char tt; };
double other(double);
void setn(struct tagged *o, double x) { o->u.n = x; o->tt = 19; }
int nan_(double x) { double y = other(x); return y == x && x == x ? 1 : x != x ? 2 : 3; }
double grow(double x, int n) { while (n--) { x *= 10.0; x += other(x); } return x; }
