// The standard library's code that the compiler puts inline (changes 1019, 1020):
// strings made, copied and freed, a stream written to. Compiled, not run.
#include <iomanip>
#include <iostream>
#include <new>
#include <string>
#define NI __attribute__((noinline))

namespace app {

struct Log {
    std::string head;
    std::string body;
    int lines;
    Log();
};

NI void take(std::string& s) { s += '.'; }

NI void named(std::ostream& o) {
    std::string s = "the name of a thing that is long";
    take(s);
    o << s;
}
NI void brief(std::ostream& o) {
    std::string s = "option";
    take(s);
    o << s << '\n';
}
NI void reset(Log& l) {
    l.head.clear();
    l.body.clear();
    l.lines = 0;
}
NI void table(std::ostream& o, int n) {
    o << std::left << std::setw(16) << "count: " << n << '\n';
    o << std::hex << n;
}
NI void copied(Log& l, const std::string& from) {
    std::string s = from;
    take(s);
    l.lines += s.size();
}

NI std::string escaped(const std::string& s) { return s + "|"; }
NI void report(std::ostream& o, const std::string& name) {
    o << "[started name='" << escaped(name) << "']\n" << std::flush;
}

NI Log::Log() : lines(0) {}
NI Log* fresh(void* l) { return new (l) Log; }
std::string about() { return "a longer text than fits in the string itself"; }

}  // namespace app

int main(int argc, char** argv) {
    alignas(app::Log) char at[sizeof(app::Log)];
    app::Log& l = *app::fresh(at);
    app::named(std::cout);
    app::brief(std::cout);
    app::table(std::cout, argc);
    app::copied(l, argv[0]);
    app::report(std::cout, argv[0]);
    app::reset(l);
    l.body = app::about();
    return l.lines;
}
