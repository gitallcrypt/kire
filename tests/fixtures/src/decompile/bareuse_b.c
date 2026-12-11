/* change 737: returns `sk_c*`, the typedef (with -g). */
typedef struct sk_c sk_c;
struct sk_c *sk_new(int n);
void sk_use(sk_c *a, sk_c *b);
sk_c *get_b(int n) { return sk_new(n + 1); }
