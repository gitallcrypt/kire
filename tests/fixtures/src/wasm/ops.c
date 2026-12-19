// Instructions C has no operator for, unsigned division, a counter in
// memory, a call through a pointer, a variable at a fixed address,
// infinities and the smallest 64-bit integer, a value kept on the stack past
// the next one changes (`adl`), loops, a switch (clang, wasm32, no C library).
typedef unsigned int u32;
typedef long long i64;
static int counter;
int (*hook)(int);
__attribute__((export_name("rot"))) u32 rot(u32 x, u32 n) { return (x << n) | (x >> (32 - n)); }
__attribute__((export_name("lz"))) int lz(u32 x) { return __builtin_clz(x | 1); }
__attribute__((export_name("udiv"))) u32 udiv(u32 a, u32 b) { return a / b + a % b; }
__attribute__((export_name("bump"))) int bump(int *p) { ++*p; return ++counter; }
__attribute__((export_name("call"))) int call(int x) { return hook(x) + 1; }
__attribute__((export_name("big"))) double big(double x) { return x < __builtin_inf() ? x : -1.0; }
__attribute__((export_name("least"))) i64 least(i64 x) { return x == (-9223372036854775807LL - 1) ? 0 : x; }
__attribute__((export_name("prec"))) int prec(int a, int b, int c) { return (a + b) * c; }
__attribute__((export_name("swap"))) int swap(int *p, int v) { int old = *p; *p = v; return old + 1; }
__attribute__((export_name("sums"))) int sums(const unsigned char *s, int n) { int a = 1, b = 0; for (int i = 0; i < n; i++) { a += s[i]; b += a; } return a + (b << 16); }
__attribute__((export_name("adl"))) u32 adl(const unsigned char *buf, u32 a, u32 b) {
  a += buf[0]; b += a; a += buf[1]; b += a; a += buf[2]; b += a; a += buf[3]; b += a;
  return a | (b << 16);
}
__attribute__((export_name("sw"))) int sw(int k, int a) {
  switch (k) { case 0: a += 1; break; case 1: a *= 3; break; case 2: a -= 7; break; case 3: a ^= 5; break; default: a = 0; }
  return a;
}
// A 32-bit value widened and shifted as 64 bits (musl's strtod):
// `(uint64_t)x[0] << sh`, not a 32-bit shift.
__attribute__((export_name("wide"))) i64 wide(const u32 *x, int sh) { return ((unsigned long long)x[0] << sh) + x[1]; }
