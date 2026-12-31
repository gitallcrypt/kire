/* 32-bit position-independent code (change 1053), as every i386 Linux
   program and library is built. gcc 13 and clang 18:
     gcc -m32 -O2 -g -shared -nostdlib -fPIC -ffile-prefix-map=$PWD=. -o pic_gcc.so pic.c
     clang -m32 -O2 -g -shared -nostdlib -fPIC -ffile-prefix-map=$PWD=. -o pic_clang.so pic.c */
int put(int a, const char *b);
extern int shared;
int level;
static int calls;
static const char *const names[] = {"none", "one", "two", "three"};
static int twice(int x) { return x * 2; }

int say(const char *f) { return put(level, f) + 1; }
int named(unsigned k) {
    calls++;
    return k < 4 ? put(shared, names[k]) : put(0, "many");
}
int (*pick(int k))(int) { return k ? twice : 0; }
int kind(int c) {
    switch (c) {
    case 0: return put(1, "a");
    case 1: return put(2, "b") * 3;
    case 2: return calls;
    case 3: return put(4, "dd");
    case 4: return put(9, "eee") - level;
    case 5: return shared;
    default: return -1;
    }
}
/* clang passes a function of the file's own its first two arguments in ecx
   and edx, and leaves some of a call's arguments pushed for the next's. */
const char *text(void *l, const char *format, ...);
void stop(void *l, int code) __attribute__((noreturn));
static __attribute__((noinline)) long long total(const int *v, int n, long long start, int step) {
    for (int i = 0; i < n; i += step) {
        start += v[i];
        put(v[i], "one");
    }
    return start;
}
long long both(const int *v, int n) { return total(v, n, 1LL << 33, 1) - total(v + n, n, level, 2); }
void fail(void *l, int line, const char *what) {
    text(l, "%s (line %d): %s", what ? "error" : "stop", line, what);
    stop(l, 3);
}
