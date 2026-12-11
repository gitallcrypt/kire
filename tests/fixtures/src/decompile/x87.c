/* x87: 32-bit floating point through the x87 stack (gcc -m32 -mfpmath=387,
   no SSE): compares that set the status word read with fnstsw ax, and a
   cast to int that switches the rounding to truncation and back. */
double threshold = 0.1;
int greater(double s) { return s > threshold ? 1 : 2; }
int less_eq(double s) { return s <= threshold ? 1 : 2; }
int equal(double a, double b) { return a == b ? 10 : 20; }
int to_int(double a) { return (int)a; }
double accumulate(double *p, double k) {
    double s = k + *p;
    *p = s;
    if (s > threshold) *p = 1.0 + *p;
    return s;
}
