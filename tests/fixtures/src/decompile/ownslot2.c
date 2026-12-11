/* The structs ownslot.c compares with (change 731). */
struct meth { int id; const char *name; int (*f)(int); };
static int twice(int x) { return 2 * x; }
const struct meth meth_a = { 1, "a", twice };
const struct meth meth_b = { 2, "b", twice };
