/* 32-bit x86 functions that take arguments in registers: GCC's regparm
   (eax, edx, ecx; GCC also picks it itself for `scale`, a static function
   only this file calls), fastcall (ecx, edx) and thiscall (ecx). */
struct S { int a; int b; char name[16]; };
volatile int sink;
__attribute__((noinline)) int printf(const char *f, ...) { sink = f[0]; return 0; }
static __attribute__((noinline)) int scale(int x, int y, int z) { return x * y - z; }
__attribute__((regparm(3), noinline)) int rp3(int x, int y, int z) { return (x ^ y) + z * 3; }
__attribute__((fastcall, noinline)) int fc(int x, int y, int z) { return x - y * z; }
__attribute__((thiscall, noinline)) int tc(struct S *s, int y) { return s->b - y; }
volatile int g1, g2, g3;
struct S gs;
int main(int argc, char **argv) {
  int a = g1, b = g2, c = g3;
  int r = scale(a, b, c) + scale(b, c, a);
  r += rp3(a, b, c);
  r += fc(c, a, b);
  r += tc(&gs, a);
  printf("%d\n", r);
  sink = r;
  return 0;
}
void _start(void) { main(1, 0); for (;;); }
