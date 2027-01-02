// C++ at -O0 (change 1095): what `operator new` gives, passed on by
// functions of a library that call one another through its PLT; what a
// landing pad reads in a register.
// g++ -O0 -shared -fPIC, stripped.
#include <cstddef>
#include <new>
extern "C" {
struct Part { int kind; Part *next; explicit Part(const Part &o); };
void dropped(Part *p);

void *taken(long n) { return ::operator new(n * 8); }
void *node(long *t) { return taken(*t); }
void filled(long *t, void **a, void **b) {
    for (; a < b; a++) *a = node(t);
}
void made(Part *to, const Part *from) {
    try {
        ::new ((void *)&to[1]) Part(*from);
    } catch (...) {
        dropped(to);
        throw;
    }
}
}
