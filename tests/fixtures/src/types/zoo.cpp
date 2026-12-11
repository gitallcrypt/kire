// zoo: C++ types for the type tests (built by build.sh): a class hierarchy
// with virtual functions, multiple and virtual inheritance, an enum class,
// a union, bitfields, a template, a nested type and a typedef.
#ifdef _MSC_VER
// No C++ runtime: the destructors need operator delete, and RTTI needs
// type_info's vtable (aliased to a dummy by the linker).
void operator delete(void *, unsigned long long) noexcept {}
void operator delete(void *) noexcept {}
extern "C" void *rtti_dummy_vftable[2] = {nullptr, nullptr};
extern "C" int _fltused = 0;
extern "C" int __cdecl _purecall() { return 0; }
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=rtti_dummy_vftable")
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

namespace zoo {

enum class Color : unsigned char { Red = 1, Green = 2, Blue = 4 };

struct Point {
    int x;
    int y;
};

struct Flags {
    unsigned visible : 1;
    unsigned layer : 4;
    unsigned weight : 11;
    short tag;
};

union Value {
    int i;
    float f;
    char bytes[4];
};

template <typename T> struct Box {
    T item;
    unsigned count;
};

typedef Box<Point> PointBox;

class Named {
public:
    virtual const char *name() const { return "?"; }
    virtual ~Named() {}
};

class Animal {
public:
    struct Stats {
        short speed;
        short strength;
    };
    explicit Animal(int legs) : legs_(legs), color_(Color::Red) {}
    virtual ~Animal() {}
    virtual int legs() const { return legs_; }
    virtual const char *sound() const = 0;
    Stats stats;

protected:
    int legs_;
    Color color_;
    Point home;
};

class Dog : public Animal, public Named {
public:
    Dog() : Animal(4), tricks(0) {}
    const char *sound() const override { return "woof"; }
    const char *name() const override { return "dog"; }
    int tricks;
};

class Bird : public virtual Animal {
public:
    Bird() : Animal(2), wingspan(30) {}
    const char *sound() const override { return "tweet"; }
    int legs() const override { return 2; }
    double wingspan;
};

NOINLINE int describe(const Animal &a) { return a.legs() + (a.sound()[0] == 'w'); }

}  // namespace zoo

volatile int sink;

#ifdef _MSC_VER
extern "C" int mainCRTStartup() {
#else
int main() {
#endif
    zoo::Dog d;
    zoo::Bird b;
    zoo::PointBox box = {{1, 2}, 3};
    zoo::Flags f = {1, 3, 100, 7};
    zoo::Value v;
    v.i = box.item.x + f.layer;
    sink = v.i + zoo::describe(d) + zoo::describe(b) + (d.name()[0] == 'd');
    return 0;
}
