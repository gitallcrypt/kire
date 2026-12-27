// Change 976: types declared inside functions. `struct Sublist` is one
// thing in the program (SQLite's `walMergesort`); `struct Pair` is two.
__attribute__((noipa)) void use(void *p) { __asm__ volatile("" : : "r"(p) : "memory"); }

__attribute__((noinline)) int merge(int *list, int n) {
    struct Sublist {
        int nList;
        int *aList;
    };
    struct Sublist aSub[13];
    int i, sum = 0;
    use(aSub);
    for (i = 0; i < n; i++) {
        aSub[i].nList = i * 2;
        aSub[i].aList = &list[i];
    }
    use(aSub);
    for (i = 0; i < n; i++) sum += aSub[i].nList + *aSub[i].aList;
    return sum;
}

__attribute__((noinline)) int first(int n) {
    struct Pair { int a, b; } p[4];
    use(p);
    p[n].a = 5;
    use(p);
    return p[n].b;
}

__attribute__((noinline)) double second(int n) {
    struct Pair { double x; } p[4];
    use(p);
    p[n].x = 2.5;
    use(p);
    return p[n].x;
}

// (BusyBox's `diffreg`: an array of a struct without a name.)
__attribute__((noinline)) int third(int n) {
    typedef struct { int a, b; } vec_t[2];
    vec_t v;
    use(v);
    v[1].a = n;
    v[0].b = n + 1;
    use(v);
    return v[1].b - v[0].a;
}

int main(int argc, char **argv) {
    int v[13] = {1, 2, 3};
    use(argv);
    return merge(v, argc) + first(argc) + (int)second(argc) + third(argc);
}
