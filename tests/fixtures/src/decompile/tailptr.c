/* An exported function that only jumps on through a pointer (gcc -O2,
 * shared, stripped): nothing in the library calls it, nothing it writes
 * says it returns a value; it stays void. */
struct ops { void (*close)(void *); int (*count)(void *); };
void close_it(struct ops *o, void *h) { o->close(h); }
