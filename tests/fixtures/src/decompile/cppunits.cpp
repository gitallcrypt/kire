/* cppunits.cpp (change 1010): what C++ programs' debug information says
   that C has no words for: references, `this` in a function with a
   `catch`, `noexcept`, thunks to virtual functions, a struct compared byte
   by byte, classes returned in memory.
   clang++ -O2 -g -std=c++17 -fno-rtti -o cppunits cppunits.cpp, g++ the
   same: cppunits-gcc; and stripped: -s. */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#define N __attribute__((noinline))
struct Id { unsigned a; unsigned short b, c; unsigned char d[8]; };
extern const Id IdStream = {0x23170F69, 0x40C1, 0x278A, {0, 0, 0, 3, 0, 1, 0, 0}};
extern const Id IdNamed = {0x23170F69, 0x40C1, 0x278A, {0, 0, 0, 3, 0, 2, 0x81, 0}};
N bool same(const Id &x, const Id &y) {
    for (unsigned i = 0; i < 16; i++)
        if (((const unsigned char *)&x)[i] != ((const unsigned char *)&y)[i]) return false;
    return true;
}
struct Text {
    char *p; unsigned len, limit;
    Text() : p((char *)malloc(4)), len(0), limit(3) { p[0] = 0; }
    Text(const Text &o);
    ~Text() { free(p); }
    void add(const char *s);
};
N Text::Text(const Text &o) : p((char *)malloc(o.len + 1)), len(o.len), limit(o.len) { memcpy(p, o.p, o.len + 1); }
N void Text::add(const char *s) {
    unsigned n = (unsigned)strlen(s);
    if (len + n > limit) {
        char *q = (char *)malloc((len + n) * 2 + 1);
        memcpy(q, p, len);
        free(p); p = q; limit = (len + n) * 2;
    }
    memcpy(p + len, s, n + 1);
    len += n;
}
struct Named { virtual int find(const Id &id, void **out) = 0; virtual int size(unsigned k) = 0; };
struct Stream { virtual int read(char *to, unsigned n, unsigned *got) = 0; };
struct Item { int kind; unsigned long long size; Text name; };
struct Box : Named, Stream {
    Item *items; unsigned count, refs;
    int find(const Id &id, void **out) override;
    int size(unsigned k) override;
    int read(char *to, unsigned n, unsigned *got) override;
    unsigned long long total(unsigned from) const;
    int guarded(int k);
    ~Box() noexcept;
};
N int Box::find(const Id &id, void **out) {
    *out = 0;
    if (memcmp(&id, &IdStream, 16) == 0) *out = (Stream *)this;
    else if (memcmp(&id, &IdNamed, 16) == 0) *out = (Named *)this;
    else return -1;
    refs++;
    return 0;
}
N int Box::size(unsigned k) { return k < count ? (int)items[k].size : -1; }
N int Box::read(char *to, unsigned n, unsigned *got) {
    unsigned k = 0;
    for (; k < n && k < count; k++) to[k] = (char)items[k].kind;
    if (got) *got = k;
    return k == n ? 0 : 1;
}
N unsigned long long Box::total(unsigned from) const {
    unsigned long long t = 0;
    for (unsigned i = from; i < count; i++) {
        const Item &item = items[i];
        if (item.kind == 7) continue;
        t += item.size * (item.kind + 1) + item.name.len;
    }
    return t;
}
N int may_throw(int k) { if (k > 100) throw k; return k * 3; }
N int Box::guarded(int k) {
    int r;
    try { r = may_throw(k) + (int)count; }
    catch (...) { refs = 0; r = -1; }
    return r;
}
N void drop(Item *items, unsigned count) { for (unsigned i = 0; i < count; i++) if (items[i].kind > 100) throw 1; free(items); }
Box::~Box() noexcept { drop(items, count); }
N void close_all(Box *b) noexcept { may_throw((int)b->count); b->count = 0; }
N Text joined(const Text &a, const Text &b) { Text r(a); r.add(", "); r.add(b.p); return r; }
int main(int argc, char **argv) {
    Item *it = new Item[3];
    Box b; b.items = it; b.count = 3; b.refs = 1;
    for (int i = 0; i < 3; i++) { it[i].kind = i; it[i].size = i * argc; it[i].name.add(argv[0]); }
    void *p; int r = b.find(argc > 1 ? IdStream : IdNamed, &p);
    Text t = joined(it[0].name, it[1].name);
    char buf[8]; unsigned got;
    Stream *s = &b; Named *n = &b;
    printf("%d %s %d %d %llu %d %d\n", r, t.p, s->read(buf, 2, &got), n->size(1), b.total(0), b.guarded(argc), same(IdStream, IdNamed));
    close_all(&b);
    b.items = 0;
    return 0;
}

// `wchar_t` is 4 bytes on Linux: one set to 0, one stepped over.
struct Wide { wchar_t *chars; int len; };
__attribute__((noinline)) void cleared(Wide *w) { w->chars[0] = 0; w->len = 0; }
__attribute__((noinline)) const wchar_t *after(const Wide *w, int n) { return w->chars[1] ? w->chars + n + 2 : w->chars; }
