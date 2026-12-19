// A local named as its type, as C++ allows (change 925): in C that
// compiles, `Frame_2`.
struct Frame { long a; long b; };
__attribute__((noinline)) Frame *make(Frame *f, long v) { f->a = v; f->b = v * 2; return f; }
__attribute__((noinline)) long use(long v)
{
    Frame Frame;
    ::Frame *p = make(&Frame, v);
    return p->a + p->b;
}
int main(int argc, char **) { return (int)use(argc); }
