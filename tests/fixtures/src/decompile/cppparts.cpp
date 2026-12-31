#include <stdexcept>
#include <string>
#include <vector>
#define NI __attribute__((noinline))

namespace app {

struct Text {
    const char* at;
    unsigned long size;
};

struct Out {
    int width;
    NI Out& write(Text name, Text value);
};

// A pointer to a member function: `op` in the class below.
struct Shape {
    int kind;
    int (Shape::*op)(int);
    int Shape::*field;
    int twice(int k) { return k * 2 + kind; }
};

struct Config {
    int seed;
    static Config* current;
};
Config* Config::current;

NI int seed() { return Config::current->seed; }

Out& Out::write(Text name, Text value) {
    width += name.size + value.size;
    return *this;
}

NI void header(Out* o, const char* s, unsigned long n) { o->write({"name", 4}, {s, n}); }

NI int use(Shape* s) { return (s->*(s->op))(1) + s->*(s->field); }

// In two parts: the throws in the other.
NI int code(const std::string& s, int most) {
    if (s.empty()) throw std::invalid_argument("empty");
    int n = 0;
    for (char c : s) {
        if (c < '0' || c > '9') throw std::runtime_error("no digit");
        n = n * 10 + (c - '0');
        if (n > most) throw std::out_of_range("too big");
    }
    return n;
}

namespace {
struct Column {
    std::string title;
    int width;
};
}  // namespace

NI static int widest(const std::vector<Column>& v) {
    int n = 0;
    for (const Column& c : v)
        if (c.width > n) n = c.width;
    return n;
}

NI int table(int a, int b) {
    std::vector<Column> v;
    v.push_back({"first", a});
    v.push_back({"second", b});
    return widest(v);
}

}  // namespace app

int main(int n, char** v) {
    app::Config c{n};
    app::Config::current = &c;
    app::Out o{0};
    app::header(&o, v[0], n);
    app::Shape s{n, &app::Shape::twice, &app::Shape::kind};
    return app::seed() + app::use(&s) + app::code(v[0], 99) + app::table(n, o.width);
}
