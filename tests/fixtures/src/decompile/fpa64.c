/* AArch64's floating-point conditional compare, its integer-in-a-float-
   register conversion and its rounding conversions to an integer (fccmp,
   scvtf d, d; fcvtms, fcvtps, fcvtns, fcvtas), which clang 21 emits for
   FreeBSD (item 7). Run in the emulator, never natively. */
__attribute__((noinline)) int between(double a, double lo, double hi) {
    int r;
    __asm__("fcmp %d1, %d2\n\tfccmp %d1, %d3, #0, ge\n\tcset %w0, mi" : "=r"(r) : "w"(a), "w"(lo), "w"(hi) : "cc");
    return r;
}
__attribute__((noinline)) int above(double a, double lo, double hi) {
    int r;
    __asm__("fcmp %d1, %d2\n\tfccmp %d1, %d3, #8, ge\n\tcset %w0, pl" : "=r"(r) : "w"(a), "w"(lo), "w"(hi) : "cc");
    return r;
}
__attribute__((noinline)) double tofloat(long x) {
    double r;
    __asm__("fmov d0, %1\n\tscvtf %d0, d0" : "=w"(r) : "r"(x) : "d0");
    return r;
}
__attribute__((noinline)) long down(double d) { long r; __asm__("fcvtms %0, %d1" : "=r"(r) : "w"(d)); return r; }
__attribute__((noinline)) long up(double d) { long r; __asm__("fcvtps %0, %d1" : "=r"(r) : "w"(d)); return r; }
__attribute__((noinline)) long even(double d) { long r; __asm__("fcvtns %0, %d1" : "=r"(r) : "w"(d)); return r; }
__attribute__((noinline)) long away(double d) { long r; __asm__("fcvtas %0, %d1" : "=r"(r) : "w"(d)); return r; }
int main(int n, char **v) {
    double d = n;
    return between(d, 0, 9) + above(d, 0, 9) + (int)tofloat(n) + (int)(down(d) + up(d) + even(d) + away(d));
}
