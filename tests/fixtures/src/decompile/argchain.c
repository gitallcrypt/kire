/* argchain: an argument passed down through three functions' parameters
   to the call it ends in, read from a field of a variable set from it. */
struct pair { int a; int b; };
__attribute__((noinline)) int sink(int v) { return v * 3 + 1; }
__attribute__((noinline)) int level1(struct pair *p, int n) {
    int t = 0;
    for (int i = 0; i < n; i++)
        t += p[i].b;
    return sink(t);
}
__attribute__((noinline)) int level2(struct pair *q, int n) { return level1(q, n) + 1; }
__attribute__((noinline)) int level3(struct pair *r, int n) { return level2(r, n + 1) * 2; }
int main(int argc, char **argv) {
    struct pair a[4] = {{argc, 1}, {2, 3}, {4, 5}, {6, (int)argv[0][0]}};
    return level3(a, argc);
}
