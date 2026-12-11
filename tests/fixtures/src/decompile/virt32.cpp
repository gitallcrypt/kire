// C++ classes on 32-bit Windows (MSVC ABI), without RTTI: methods take
// `this` in ecx (thiscall), virtual calls go through the vtable with the
// object in ecx and pop their own arguments. operator new and delete come
// from msvcrt.dll (an import library made from virt32.def).
struct Shape {
    virtual ~Shape() {}
    virtual int area() const = 0;
    virtual int scaled(int k) const { return area() * k; }
    int id;
};
struct Rect : Shape {
    int w, h;
    Rect(int a, int b) : w(a), h(b) { id = 1; }
    int area() const override { return w * h; }
    void grow(int d) { w += d; h += d; }
};
struct Square : Rect {
    Square(int s) : Rect(s, s) { id = 2; }
    int scaled(int k) const override { return w * k * k; }
};
__declspec(noinline) int total(Shape **v, int n, int k) {
    int s = 0;
    for (int i = 0; i < n; i++)
        s += v[i]->scaled(k) + v[i]->id;
    return s;
}
extern "C" int entry(int a) {
    Rect *r = new Rect(a, 3);
    r->grow(a);
    Shape *v[2] = {r, new Square(a)};
    int t = total(v, 2, a);
    delete v[0];
    delete v[1];
    return t;
}
