// Methods and functions returning a class, for the MSVC ABI: the hidden
// pointer comes after `this`, in ecx for `__fastcall`, in x0 on ARM64. And
// a constructor's result, the object, used.
#ifdef _M_IX86
#define FAST __fastcall
#else
#define FAST
#endif
struct Text {
    char* chars;
    int len;
    int limit;
    Text(const char* s);
    Text(const Text& t);
    ~Text();
};
extern "C" void* allocate(int n);
extern "C" void release(void* p);
#define KEEP __declspec(noinline)

KEEP Text::Text(const char* s) : len(0), limit(0) {
    while (s[len]) len++;
    chars = (char*)allocate(len + 1);
    for (int i = 0; i <= len; i++) chars[i] = s[i];
}
KEEP Text::Text(const Text& t) : len(t.len), limit(t.limit) {
    chars = (char*)allocate(len + 1);
    for (int i = 0; i <= len; i++) chars[i] = t.chars[i];
}
KEEP Text::~Text() { release(chars); }

struct Link {
    int tag;
    Text name;
    Text path;
    Text shown(int cut) const;
};

KEEP Text Link::shown(int cut) const {
    Text t(name);
    if (tag == cut) t.chars[0] = '#';
    t.limit = cut;
    return t;
}
KEEP Text FAST tail(const Text& t, int from, int extra) {
    Text r(t.chars + from);
    r.limit = extra;
    return r;
}
KEEP Text FAST named(const char* s, int extra) { return tail(Text(s), 1, extra); }
// (Passed by value: a pointer to the caller's copy, its destructor here.)
KEEP int weight(Text t, int n) { return t.len * n + t.limit; }

static char heap[256];
static int used;
extern "C" KEEP void* allocate(int n) { void* p = heap + used; used += n; return p; }
extern "C" KEEP void release(void* p) { if (p == heap) used = 0; }

extern "C" int entry() {
    Link l = {3, Text("abc"), Text("de")};
    Text a = l.shown(3), b = named("xyz", 7);
    return a.len + b.limit;
}
