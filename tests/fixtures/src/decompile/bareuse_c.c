/* change 737: the struct, without -g. */
#include <stdlib.h>
struct sk_c { int num; };
struct sk_c *sk_new(int n) { struct sk_c *s = malloc(sizeof *s); if (s) s->num = n; return s; }
void sk_use(struct sk_c *a, struct sk_c *b) { if (a && b) a->num += b->num; }
