// Change 977: what the batch at 976 found.
typedef unsigned short u16;
typedef struct { int a, b, c, d; } addr;
void *memset(void *, int, __SIZE_TYPE__);
__attribute__((noinline)) void use(void *p, int n) { __asm__ volatile("" : : "r"(p), "r"(n) : "memory"); }

// SQLite's `freeSpace`: a `u16` parameter that gets other values, a size.
__attribute__((noinline)) int freed(unsigned char *p, u16 size, int more) {
    if (more) {
        use(p, 1);
        size = *(u16 *)(p + 2);
    }
    memset(p + 8, 0, size);
    return p[0];
}

// BusyBox's `do_iproute`: two scopes' `addr`, a type's name too.
__attribute__((noinline)) int scopes(int n) {
    addr addr;
    int r;
    use(&addr, n);
    {
        struct { int a, b, c, d; } addr;
        use(&addr, n);
        r = addr.b;
    }
    use(&addr, r);
    return r + addr.c;
}

// BusyBox's `evalvar`: an array whose length, a constant where it is
// inlined, the debug information doesn't give.
static inline __attribute__((always_inline)) int sized(int n, int m) {
    char buf[n];
    use(buf, m);
    return buf[1] + buf[m];
}

__attribute__((noinline)) int sizes(int m) {
    int r = sized(24, m);
    return r * 2 + 1;
}

int main(int argc, char **argv) {
    static unsigned char b[70000];
    use(b, argc);
    return freed(b, 40000, argc - 1) + scopes(argc) + sizes(argc);
}
