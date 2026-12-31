// What a virtual call takes and gives (change 1017): structs of two
// registers, classes through memory, a `double`, a `bool`; an interface
// behind an empty base, one nothing implements; and how the library's
// classes read. Compiled, not run.
#include <iostream>
#include <string>
#include <vector>
#define NI __attribute__((noinline))

namespace app {

struct Text {
    const char* at;
    unsigned long size;
};

struct Fixed {  // empty: at the place of the vtable pointer
    Fixed() = default;
    Fixed(Fixed const&) = delete;
};

struct Settings : Fixed {
    virtual ~Settings();
    virtual Text name() const = 0;
    virtual std::string about() const = 0;
    virtual double least() const = 0;
    virtual bool quiet() const = 0;
    virtual void failed(Text why, int code) = 0;
};
Settings::~Settings() = default;

struct Kept final : Settings {
    Text called;
    double low;
    int count;
    Text name() const override;
    std::string about() const override;
    double least() const override;
    bool quiet() const override;
    void failed(Text why, int code) override;
};
Text Kept::name() const { return called; }
std::string Kept::about() const { return std::string(called.at, called.size); }
double Kept::least() const { return low; }
bool Kept::quiet() const { return count > 3; }
void Kept::failed(Text why, int code) { count += code + why.size; }

// Implemented elsewhere: known by what it declares.
struct Factory {
    virtual Text title() const = 0;
    virtual std::string text() const = 0;
};

struct Report : Fixed {
    int lines;
    std::vector<Settings*> all;
    NI void add(Text t);
};
void Report::add(Text t) { lines += t.size; }

NI void fail(Settings* s, Text why) { s->failed(why, 7); }
NI void header(Report& r, Settings const* s) { r.add(s->name()); }
NI unsigned long length(Settings const& s) { return s.about().size(); }
NI bool shown(Settings const& s, double took) { return !s.quiet() && took >= s.least(); }
NI void titled(Report& r, Factory const* f) { r.add(f->title()); }
NI unsigned long texted(Factory const* f) { return f->text().size(); }
NI unsigned long total(Report const& r) {
    unsigned long n = r.lines;
    for (Settings* s : r.all) n += s->quiet();
    return n;
}
NI Text shorter(Text t) { return t.size > 1 ? Text{t.at + 1, t.size - 1} : Text{"", 0}; }
NI void ended(std::ostream& o, char c) { o.put(c); o.flush(); }

}  // namespace app

int main(int argc, char** argv) {
    app::Kept k;
    k.called = {argv[0], 3};
    k.low = argc;
    k.count = argc;
    app::Report r;
    r.lines = 0;
    r.all.push_back(&k);
    app::fail(&k, {argv[0], 1});
    app::header(r, &k);
    app::titled(r, reinterpret_cast<app::Factory*>(argv[1]));
    app::ended(std::cout, argc);
    std::string s = std::string(argc > 4 ? "option" : "");
    return app::length(k) + app::shown(k, argc) + app::total(r) + app::shorter({argv[0], 2}).size
        + app::texted(reinterpret_cast<app::Factory*>(argv[1])) + s.size();
}
