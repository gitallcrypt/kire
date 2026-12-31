// AArch64 (change 1031): a 16-byte class with a destructor, returned
// through x8; an empty class passed by value, in a register nothing sets;
// a vector's two lanes added. And a parameter pack (change 1035).
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct Tag {};
struct Str {
    char *p;
    unsigned len, limit;
    Str(const char *s);
    Str(const Str &);
    ~Str();
    void fill(const char *from, const char *to, Tag);
};
struct Counts { unsigned long passed, failed, skipped, broken; unsigned long total() const; };

__attribute__((noinline)) void Str::fill(const char *from, const char *to, Tag) {
    len = limit = to - from;
    p = (char *)malloc(len + 1);
    memcpy(p, from, len);
    p[len] = 0;
}
__attribute__((noinline)) Str::Str(const char *s) { fill(s, s + strlen(s), Tag()); }
__attribute__((noinline)) Str::Str(const Str &o) { fill(o.p, o.p + o.len, Tag()); }
Str::~Str() { free(p); }

__attribute__((noinline)) unsigned long Counts::total() const { return passed + failed + skipped + broken; }

__attribute__((noinline)) int put(const char *s, unsigned n) { return (int)write(1, s, n); }

__attribute__((noinline)) Str join(const Str &a, const char *b) {
    Str r(a);
    r.p = (char *)realloc(r.p, r.len + strlen(b) + 1);
    strcpy(r.p + r.len, b);
    r.len += strlen(b);
    return r;
}

__attribute__((noinline)) int show(const Str &a, const char *b) { return put(join(a, b).p, 3); }

template <typename... A>
__attribute__((noipa)) unsigned long lengths(const Str &first, A &&...rest) {
    return (first.len + ... + rest.len);
}

int main(int, char **v) {
    Str s(v[0]);
    Counts c = {1, 2, 3, 4};
    Str t("t");
    return show(s, "x") + (int)c.total() + (int)lengths(s, t, s);
}
