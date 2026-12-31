/* Dear ImGui's visit (change 1050): pairs of floats in one register.
   x86-64, gcc 13 and clang 18:
     g++ -O2 -g -shared -fPIC -fno-exceptions -ffile-prefix-map=$PWD=. -o vec2.so vec2.cpp
     clang++ -O2 -g -shared -fPIC -fno-exceptions -ffile-prefix-map=$PWD=. -o vec2_clang.so vec2.cpp */
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>

struct Vec2 {
    float x, y;
    Vec2() : x(0), y(0) {}
    Vec2(float a, float b) : x(a), y(b) {}
};
static inline Vec2 operator+(Vec2 a, Vec2 b) { return Vec2(a.x + b.x, a.y + b.y); }
static inline Vec2 operator*(Vec2 a, Vec2 b) { return Vec2(a.x * b.x, a.y * b.y); }

struct Window {
    char name[24];
    float min_w, min_h, max_w, max_h;
    int flags;
};
struct Config {
    char name[40];
    void *data;
    int size, flags;
    float pixels, density;
    uint16_t *ranges;
    char rest[32];
};
struct List {
    int size, cap;
    Vec2 *data;
};
extern "C" void *grow(List *l, int n);
extern "C" void use(const void *p);
extern "C" int check(const char *name, bool *v);

/* 8 bits divided by 8. */
extern "C" uint8_t shade(uint8_t a, uint8_t b) { return a / b; }

/* An approximate 1/sqrt. */
extern "C" float inverse(float d2) { return _mm_cvtss_f32(_mm_rsqrt_ss(_mm_set_ss(d2))); }

/* A pointer parameter gcc passes as the two floats it points to. */
__attribute__((noinline)) static Vec2 constrain(Window *w, const Vec2 &want) {
    Vec2 v = want;
    if (w->flags & 16) {
        if (v.x < w->min_w) v.x = w->min_w;
        if (v.y < w->min_h) v.y = w->min_h;
        if (v.x > w->max_w) v.x = w->max_w;
        use(w);
    }
    return v;
}
__attribute__((noinline)) static Vec2 wanted(Window *w) {
    use(w);
    return Vec2(w->max_w * 0.5f, w->max_h);
}
Vec2 fit(Window *w) { return constrain(w, wanted(w)); }
Vec2 fit_twice(Window *w, float a) { return constrain(w, Vec2(a, a + 1)); }

/* A pair whose halves are worked out apart, then put where there may be
   no room. */
void mark(List *l, Vec2 p, float t) {
    Vec2 a = p + Vec2(t, t);
    Vec2 b = Vec2(a.x + t * 2, a.y - t * 2);
    if (l->size == l->cap) grow(l, l->size + 1);
    l->data[l->size++] = b;
}

/* One half moved, both scaled. */
void corners(const Vec2 *at, Vec2 scale, Vec2 *out) {
    Vec2 p = *at + scale;
    out[0] = p * scale;
    p.x += 123.0f;
    out[1] = p * scale;
}

/* A float, then zeros. */
struct Style {
    int a;
    float main_scale, tolerance;
};
void style(Style *s, int a) {
    s->a = a;
    s->main_scale = 1.0f;
    s->tolerance = 0.0f;
}

/* A table of floats that starts with zeros. */
float saw(void *, int i) { return (i & 1) ? 0.0f : 1.0f; }

/* A struct copied whole, one member of it read and set. */
int add(const Config *given) {
    Config c;
    memcpy(&c, given, sizeof c);
    if (c.pixels <= 0) {
        c.pixels = 13.0f;
        c.flags |= 16;
    }
    use(&c);
    return c.flags;
}

/* Ranges unpacked into the array the function keeps. */
const uint16_t *ranges() {
    static const uint16_t base[] = {0x20, 0xff, 0x3000, 0x30ff, 0x31f0, 0x31ff, 0xff00, 0xffef};
    static const short steps[] = {0, 1, 2, 4, 1, 1, 1, 1, 2, 1, 3, 2, 1, 2, 2, 1, 1, 1, 1, 1, 5, 2, 1, 2, 3, 3, 3, 2, 2, 4, 1, 1};
    static uint16_t full[8 + 32 * 2 + 1] = {0};
    if (full[0] == 0) {
        memcpy(full, base, sizeof base);
        uint16_t *out = full + 8;
        int at = 0x4e00;
        for (int n = 0; n < 32; n++, out += 2) out[0] = out[1] = (uint16_t)(at += steps[n]);
        out[0] = 0;
    }
    return full;
}

/* What a function keeps, passed to another under the same name. */
struct Data {
    bool open, locked;
    int count;
};
__attribute__((noinline)) static void widgets(Data *demo_data) {
    check("Open", &demo_data->open);
    if (demo_data->open) check("Locked", &demo_data->locked);
    demo_data->count++;
}
void show() {
    static Data demo_data;
    widgets(&demo_data);
}

/* Both of a call's results through pointers. */
Vec2 turn(float a, float r) { return Vec2(cosf(a) * r, sinf(a) * r); }
