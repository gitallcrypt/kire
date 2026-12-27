#include <deque>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>
#define NI __attribute__((noinline))
namespace app {
struct Later;                       // only declared
enum class Kind { none, one, many };
struct Token { int line; Kind kind; std::string text; };
class Printer {
  public:
    explicit Printer(std::ostream& o) : out_(o) {}
    NI Printer& line(const Token& t);
    int count_ = 0;
  private:
    std::ostream& out_;
};
Printer& Printer::line(const Token& t) { out_.write(t.text.data(), t.text.size()); count_ += t.line; return *this; }
NI const Token* last(const std::vector<Token>& v) { return v.empty() ? nullptr : &v.back(); }
NI const Token* last(const std::vector<Token*>& v) { return v.empty() ? nullptr : v.back(); }
struct Stack {
    std::deque<Kind> kinds;
    std::unique_ptr<Token> top;
    NI void push(Kind k) { kinds.push_back(k); }
    NI Kind pop() { Kind k = kinds.back(); kinds.pop_back(); return k; }
};
NI std::string number(long n) { std::stringstream s; s << n; return s.str(); }
NI int later(Later* l, int n) { return l ? n : -n; }
struct Range { int lo, hi; NI Range(int a, int b) : lo(a), hi(b) {} ~Range(); };
NI Range::~Range() { lo = hi; }
NI Range operator|(const Range& a, const Range& b) { return Range(a.lo < b.lo ? a.lo : b.lo, a.hi > b.hi ? a.hi : b.hi); }
NI const Range& digits() { static const Range r = Range('0', '9') | Range('a', 'f'); return r; }
template <class... A> NI int sum(A&&... a) { return (0 + ... + static_cast<int>(a)); }
}
int main(int argc, char** argv) {
    app::Printer p(std::cout);
    app::Token t{argc, app::Kind::one, argv[0]};
    std::vector<app::Token> v{t, t};
    std::vector<app::Token*> w{&t};
    app::Stack s; s.push(app::Kind::many); s.push(app::Kind::one);
    p.line(*app::last(v)).line(*app::last(w));
    long x = argc; short y = 3;
    return (int)app::number(argc).size() + (int)s.pop() + app::later(nullptr, 3) + app::digits().hi + app::sum(argc, x, y);
}
