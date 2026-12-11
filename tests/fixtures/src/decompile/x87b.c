/* x87b: what the x87 stack holds across calls and joins (gcc -m32
   -mfpmath=387): sqrt checked for errno (the library called on the rare
   path, which stores what the stack holds around it), a compare whose
   operands are popped before the status word is tested, float constants
   widened. */
double sqrt(double);
struct rnd { int top; int seed; double drift; };
double spread(struct rnd *r) {
    double d;
    int s;
    do {
        s = (int)sqrt((double)r->seed);
        d = sqrt((double)r->seed) - sqrt((double)(s * s));
        r->seed *= 7;
    } while (d == 0.0);
    r->drift += 0.00007;
    return d * 100.0f;
}
