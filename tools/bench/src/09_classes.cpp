// 09: C++: classes, virtual functions, templates, exceptions.
#include <cstdio>
#include <stdexcept>
#include "bench.h"

namespace shapes {

class Shape {
public:
    explicit Shape(int id) : id_(id) {}
    virtual ~Shape() {}
    virtual double area() const = 0;
    virtual const char *name() const { return "shape"; }
    int id() const { return id_; }

private:
    int id_;
};

class Rect : public Shape {
public:
    Rect(int id, double w, double h) : Shape(id), w_(w), h_(h) {}
    double area() const override { return w_ * h_; }
    const char *name() const override { return "rect"; }

private:
    double w_, h_;
};

class Circle : public Shape {
public:
    Circle(int id, double r) : Shape(id), r_(r) {}
    double area() const override { return 3.14159 * r_ * r_; }
    const char *name() const override { return "circle"; }

private:
    double r_;
};

NOINLINE double total_area(Shape *const *s, int n)
{
    double t = 0;
    for (int i = 0; i < n; i++)
        t += s[i]->area();
    return t;
}

}  // namespace shapes

template <typename T> NOINLINE T biggest(const T *a, int n)
{
    T m = a[0];
    for (int i = 1; i < n; i++)
        if (a[i] > m)
            m = a[i];
    return m;
}

NOINLINE int checked_div(int a, int b)
{
    if (b == 0)
        throw std::invalid_argument("division by zero");
    return a / b;
}

NOINLINE int safe_div(int a, int b)
{
    try {
        return checked_div(a, b);
    } catch (const std::invalid_argument &) {
        return 0;
    }
}

int main(int argc, char **)
{
    shapes::Rect r(1, 2.0, 3.0 * argc);
    shapes::Circle c(2, 1.0 + argc);
    shapes::Shape *all[2] = { &r, &c };
    int xs[4] = { 3, 9 * argc, 4, 1 };
    double ds[3] = { 1.5, 0.5 * argc, 2.5 };
    std::printf("%.2f %s %d %d %.1f %d %d\n", shapes::total_area(all, 2), all[argc % 2]->name(), all[1]->id(),
                biggest(xs, 4), biggest(ds, 3), safe_div(10, argc - 1), safe_div(10, argc + 1));
    return 0;
}
