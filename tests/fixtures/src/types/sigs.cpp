// sigs: functions known only by their mangled names (symbols, no debug
// information): their parameters typed as the names declare them (a
// reference, a double, a const char*, a std::string passed by invisible
// reference), and a function returning a std::string through a hidden
// first parameter, whose places the name doesn't give.
#include <string>
struct Counter {
    int n = 0;
    int step = 1;
    void add(int k);
};
__attribute__((noinline)) void Counter::add(int k) { n += k * step; }
__attribute__((noinline)) int length_of(std::string s) { return (int)s.size(); }
__attribute__((noinline)) void bump(Counter &c, double by, const char *why) {
    c.n += (int)by + (why ? why[0] : 0);
}
__attribute__((noinline)) std::string make(int n) { return std::string(n, 'x'); }
int main(int argc, char **argv) {
    Counter c;
    c.add(argc);
    bump(c, 2.5, argv[0]);
    std::string s = make(argc);
    return length_of(s) + c.n;
}
