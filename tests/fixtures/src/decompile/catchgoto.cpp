// clang's (change 1022): a search the compiler unrolls, whose ways out are
// blocks only a `goto` reaches, in a function with a `catch`: they are laid
// out after the catch's code. Compiled, not run.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#define NI __attribute__((noinline))

NI void keep(const char* p, long n) {
    if (n < 0)
        throw 1;
    std::printf("%.*s\n", (int)n, p);
}
NI void last_part(const char* p, long n, long* out) {
    try {
        std::reverse_iterator<const char*> b(p + n), e(p);
        auto it = std::find(b, e, ':');
        auto second = std::find(it + 1, e, ':');
        keep(it.base(), p + n - it.base());
        keep(second.base(), it - second);
        *out = second - b;
    } catch (...) {
        std::puts("no");
        *out = -1;
        keep(p, n);
    }
}

int main(int argc, char** argv) {
    long k = 0;
    last_part(argv[0], argc, &k);
    return (int)k;
}
