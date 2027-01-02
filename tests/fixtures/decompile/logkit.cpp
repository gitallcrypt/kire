// What spdlog and {fmt} showed (change 1104): g++ -O2 -g -std=c++17 -shared
// -fPIC -o logkit.so logkit.cpp
#include <chrono>
#include <exception>
#include <memory>
#include <string>
#include <system_error>
#include <vector>
#include <cerrno>
namespace kit {
struct Sink { virtual ~Sink() {} virtual void log(int) = 0; virtual void flush() = 0; };
struct Logger { std::vector<std::shared_ptr<Sink>> sinks; void err(const std::string &s); void flush_all(); };
// A loop around a try block with two clauses, one not ending the function.
void Logger::flush_all() {
    for (auto &s : sinks) {
        try { s->flush(); } catch (const std::exception &e) { err(e.what()); } catch (...) { err("unknown"); throw; }
    }
}
// A constant whose template has casts in its name as the linker has it.
template <typename C, C... cs> struct text { static constexpr C value[sizeof...(cs)] = {cs...}; };
template <typename C, C... cs> constexpr C text<C, cs...>::value[sizeof...(cs)];
struct View { const char *data; unsigned long size; };
void separator(View *v) { v->data = text<char, ',', ' '>::value; v->size = 2; }
// A 16-byte number moved through a vector register.
struct Arg { union { int i; double d; __int128 wide; }; int type; };
Arg kept;
void keep(const Arg *a, int k) { kept.wide = a[k].wide; kept.type = a[k].type; }
// A class of the library's that no unit describes, returned whole.
__attribute__((noinline)) std::system_error failed(int code, const char *what) { return std::system_error(code, std::generic_category(), what); }
void must(int ok) { if (!ok) throw failed(errno, "cannot write"); }
// A name of a template's function in its lambda.
struct Out { char *p; };
template <typename O, typename F> __attribute__((noinline)) O padded(O it, int n, const F &f) { while (n-- > 0) *it.p++ = ' '; return f(it); }
template <typename O> __attribute__((noinline)) O number(O out, unsigned v, int n, const char *tail) {
    using iterator = O;
    return padded(out, n, [=](iterator it) __attribute__((noinline)) { *it.p++ = char('0' + v % 10); *it.p++ = char(n); *it.p++ = *tail; return it; });
}
char *put(char *p, unsigned v, int n) { return number(Out{p}, v, n, "!").p; }
std::chrono::system_clock::time_point now() { return std::chrono::system_clock::now(); }
long fetch();
long ident() { static thread_local const long id = fetch(); return id; }
}
