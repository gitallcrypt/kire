struct __attribute__((packed)) rec { char tag; int value; short n; unsigned int key; };
__attribute__((noinline)) int get(const struct rec *r) { return r->value + r->key; }
__attribute__((noinline)) void put(struct rec *r, int v) { r->value = v; r->key = v * 3; }
__attribute__((noinline)) unsigned int rd(const unsigned char *p) { unsigned int x; __builtin_memcpy(&x, p + 1, 4); return x; }
int main(int argc, char **argv) { struct rec r = {1, argc, 2, 3}; put(&r, argc); return get(&r) + rd((const unsigned char *)argv[0]); }
