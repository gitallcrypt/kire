/* Values across the paths of a function: rsobjdump's
   tests/fixtures/decompile/ssa-O0 (gcc -O0: every variable in memory). */
extern int printf(const char *, ...);

/* The same constant on both paths: the return reads it. */
__attribute__((noinline)) int same_on_both(int c) {
    int r;
    if (c > 3) {
        printf("big\n");
        r = 7;
    } else {
        printf("small\n");
        r = 7;
    }
    return r * 2;
}

/* An accumulator nothing reads (`k`): it only feeds itself round the
   loop. */
__attribute__((noinline)) int sum(const int *p, int n) {
    int s = 0, k = 0;
    for (int i = 0; i < n; i++) {
        s += p[i];
        k += 3;
    }
    return s;
}

int main(void) {
    int a[3] = {1, 2, 3};
    return same_on_both(a[0]) + sum(a, 3);
}
