/* Calls functions whose own definition says void (voidret.c), each from
   two functions that read the result: rsobjdump's
   tests/fixtures/decompile/voidret. */
int lookup(const char *s);
int lookup2(int k);
__attribute__((noinline)) int twice(const char *a, const char *b) { return lookup(a) * lookup(b); }
__attribute__((noinline)) int pick(int k) { return lookup2(k) - 1; }
int main(int argc, char **argv) { return lookup(argv[0]) + lookup2(argc) + twice(argv[0], "x") + pick(argc + 1); }
