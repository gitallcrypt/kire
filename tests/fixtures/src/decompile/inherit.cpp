// C++ classes without RTTI (stripped): a base class whose constructor is
// out of line (the derived constructors call it on their object, then
// store their own vtable), two derived classes made with operator new,
// and a function that takes either through a pointer to the base.
#include <cstdio>
#include <cstring>
struct Visitor {
    __attribute__((noinline)) Visitor() {}
    virtual ~Visitor() {}
    virtual bool enter(int depth) { return depth < 8; }
    virtual bool leave(int depth) { (void)depth; return true; }
    virtual void text(const char *s) { (void)s; }
    int visits = 0;
};
struct Printer : Visitor {
    __attribute__((noinline)) Printer(FILE *f, bool compact) : fp(f), compact(compact) {}
    bool enter(int depth) override { depth_ = depth; visits++; return true; }
    void text(const char *s) override { if (fp) fputs(s, fp); len += strlen(s); }
    virtual void flush() { if (fp) fflush(fp); }
    FILE *fp;
    bool compact;
    int depth_ = 0;
    long len = 0;
};
struct Counter : Visitor {
    bool leave(int depth) override { total += depth; return Visitor::leave(depth); }
    long total = 0;
};
__attribute__((noinline)) void walk(Visitor *v, const char **ts, int n) {
    for (int i = 0; i < n; i++) {
        if (!v->enter(i)) break;
        v->text(ts[i]);
        v->leave(i);
    }
}
int main(int argc, char **argv) {
    Visitor *a = new Printer(stdout, argc > 2);
    Visitor *b = new Counter();
    walk(a, (const char **)argv, argc);
    walk(b, (const char **)argv, argc);
    long r = static_cast<Counter *>(b)->total + a->visits;
    static_cast<Printer *>(a)->flush();
    delete a;
    delete b;
    return (int)r;
}
