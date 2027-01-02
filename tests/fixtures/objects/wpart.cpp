// A Windows object file (change 1099): clang --target=x86_64-pc-windows-msvc
// (i686, aarch64) -O1 -fexceptions -fcxx-exceptions -c. Functions and
// variables of its own, of another file's and of a DLL's; strings, a table of
// them, a switch, a class with a vtable, an exception caught, a thread's
// variable. (ltm_cl64.obj and ltm_cla64.obj: Lua 5.4's ltm.c by cl, whose
// calls of functions that don't return are followed by `int3` or a table.)
extern "C" int printf(const char *, ...);
extern "C" __declspec(dllimport) void __stdcall Sleep(unsigned long);
extern "C" int other(int);
extern "C" int verbose;

struct Shape {
    int id;
    virtual ~Shape() {}
    virtual int area() const = 0;
};
struct Box : Shape {
    int w, h;
    Box(int a, int b);
    int area() const override { return w * h; }
};
struct Bad { int n; };

int total;
static int count;
int table[4] = {3, 5, 7, 9};
const char *kinds[] = {"none", "box", "ball"};
thread_local int depth = 4;

int ask(const Shape &s);

Box::Box(int a, int b) : w(a), h(b) { id = ++total; }

extern "C" int tally(int x) { count += x; return count; }

extern "C" void show(int k) {
    if (verbose) printf("a %s of %d\n", kinds[k], table[k & 3]);
    other(table[1]);
}

extern "C" int picked(int k) {
    switch (k) {
    case 0: return other(3);
    case 1: return tally(7);
    case 2: return total;
    case 3: Sleep(11); return 1;
    case 4: return table[2];
    case 5: return depth;
    }
    return -1;
}

extern "C" int guarded(int k) {
    Box b(k, 2);
    try {
        if (k > 9) throw Bad{k};
        return ask(b);
    } catch (const Bad &e) {
        Sleep(e.n);
        return -1;
    }
}

extern "C" double half(double x) { return x * 0.5 + total; }
