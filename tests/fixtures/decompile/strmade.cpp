// Exceptions thrown, and strings made from text for a parameter, as the
// source has them (changes 1093, 1096): g++ -O2 -g -fno-inline-small-functions
// -shared -fPIC.
#include <string>
struct Mark { int line, column; };
struct Fault {
    Fault(const Mark &m, const std::string &why);
    Fault(const Fault &o);
    ~Fault();
    std::string why;
    Mark at;
};
void told(const std::string &s);
bool open_at(const Mark &m);
__attribute__((noinline)) void checked(const Mark &m) {
    if (!open_at(m)) throw Fault(m, "nothing open here");
    told("open");
    told("still open, and well");
}
__attribute__((noinline)) void closed(const Mark &m) {
    if (open_at(m)) throw Fault(m, "not closed");
    told("closed");
}
