/* A double kept in d8 across a call to a function that uses d8 itself,
 * saving and restoring it (AArch64, gcc -O2 -fno-ipa-ra, no C library):
 * d8-d15 are the callee's to save, so it is still there after the call. */
__attribute__((noinline)) double h(double x) { return x * 3.0; }
__attribute__((noinline)) double g(double x) { double b = h(x); return h(b) + b; }
double keep(double x) { double a = h(x); return g(x) + a; }
