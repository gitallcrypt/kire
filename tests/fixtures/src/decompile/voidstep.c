/* A pointer into an array of structs, at a member that is a union with no
   name, stepped item by item (item 7, change 951): the C declares it
   `void*`, so its steps are bytes. Run in the emulator, never natively. */
struct item {
    void *p;
    char *name;
    union { int a; void *b; } u;
};
struct list {
    int n;
    struct item a[1];
};
__attribute__((noinline)) long sumu(struct list *l) {
    long s = 0;
    for (int i = 0; i < l->n; i++)
        s += l->a[i].u.a;
    return s;
}
int main(void) { return 0; }
