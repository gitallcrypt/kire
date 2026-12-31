// Flags in one byte of a wider member, a `bool` GCC keeps in a register's
// low byte across blocks, and floats compared equal (change 1041).
typedef struct C { long id; unsigned long flags; int fd; unsigned kind; } C;
__attribute__((noinline)) int next(C *c) { __asm__ volatile("" : : "r"(c) : "memory"); return c->fd-- > 0; }
__attribute__((noinline)) void put(C *c, long n) { __asm__ volatile("" : : "r"(c), "r"(n) : "memory"); }
__attribute__((noinline)) int walk(C *c, const char *p, int n) {
  int all = p[0]=='*' && n==1, k = 0;
  while (next(c)) {
    if (all || c->id > 5) { put(c, c->id); k++; }
    if (c->flags & (1<<10)) break;
    c->flags &= ~(1ul<<46);
    if (c->kind & 0x10000) c->kind |= 0x2000000;
  }
  return k;
}
__attribute__((noinline)) int cmp3(const double *a, const double *b) { if (*a > *b) return 1; else if (*a == *b) return 0; else return -1; }
__attribute__((noinline)) void mark(C *c) { if (!(c->flags & (1 << 10))) put(c, 1); c->flags |= 1ul << 41; }
__attribute__((noinline)) void shut(C *c) { if (c->flags & (1 << 10)) put(c, 2); }
__attribute__((noinline)) void clear(C *c) { c->flags &= ~(1ul << 46); c->kind |= 0x100; }
int main(int argc, char **argv) {
  C c = {argc, 0, argc, 0};
  double d[2] = {argc, 1};
  mark(&c); shut(&c); clear(&c);
  return walk(&c, argv[0], argc) + cmp3(d, d + 1);
}
