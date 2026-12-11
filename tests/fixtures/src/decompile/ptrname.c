/* A struct whose first member points at its name, at an address whose
 * bytes read as text (`45 20 00 ...`, "E ") (gcc -O2, stripped): the
 * struct's address stored, not a string. */
struct kind { const char *name; int (*run)(int); };
static int twice(int x) { return 2 * x; }
__attribute__((noinline)) const char *banner(void) { return "a banner long enough to move the name past the control bytes"; }
static const struct kind plain = { "plain", twice };
struct obj { const struct kind *k; int n; };
__attribute__((noinline)) void make(struct obj *o, int n) { o->k = &plain; o->n = n; }
int main(int c, char **v) { struct obj o; make(&o, c); (void)v; return o.k->run(o.n) + banner()[c]; }
