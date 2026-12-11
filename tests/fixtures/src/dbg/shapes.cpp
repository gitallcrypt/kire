// shapes.exe: a stripped C++ program whose names, sizes and lines are only
// in shapes.pdb. Built by build.sh.
// No C++ runtime: the virtual destructors need an operator delete.
void operator delete(void *, unsigned long long) noexcept {}
void operator delete(void *) noexcept {}

namespace geo {
struct Shape {
    virtual int area() const = 0;
    virtual ~Shape() {}
};
struct Rect : Shape {
    int w, h;
    Rect(int w, int h) : w(w), h(h) {}
    int area() const override { return w * h; }
};
struct Square : Rect {
    explicit Square(int s) : Rect(s, s) {}
};
}  // namespace geo

static int __declspec(noinline) helper(int x) {
#ifdef OTHER
    return x * 5;  // a different build, for the mismatch test
#else
    return x * 3 + 1;
#endif
}

int __declspec(noinline) total(const geo::Shape &a, const geo::Shape &b) {
    return a.area() + b.area() + helper(a.area());
}

extern "C" int mainCRTStartup() {
    geo::Rect r(2, 3);
    geo::Square s(4);
    return total(r, s);
}
