/* change 737: returns `struct sk_c*` (with -g). */
struct sk_c;
struct sk_c *sk_new(int n);
struct sk_c *get_a(int n) { return sk_new(n); }
