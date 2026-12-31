/* Dear ImGui's visit (change 1051): each float of a pair on its own.
   x86-64 (clang 18) and AArch64 (gcc 13):
     clang++ -O2 -g -shared -fPIC -fno-exceptions -ffile-prefix-map=$PWD=. -o lanes.so lanes.cpp
     aarch64-linux-gnu-g++ -O2 -g -shared -fPIC -fno-exceptions -ffile-prefix-map=$PWD=. -o lanes_a64.so lanes.cpp */
struct Vec2 {
    float x, y;
};
struct Vec4 {
    float x, y, z, w;
};
struct Rect {
    Vec2 min, max;
};
struct Style {
    float alpha, rounding;
    Vec2 padding;
    float border;
    int side;
    Vec2 spacing, inner;
    Rect area;
};
extern "C" void use(const void *p);
extern "C" int ask(const char *label, const char *shown, int flags);

/* Constants for several members at once. */
void style(Style *s) {
    s->alpha = 1.0f;
    s->rounding = 0.0f;
    s->padding = Vec2{8, 6};
    s->border = 1.0f;
    s->side = 2;
    s->spacing = Vec2{8, 4};
    s->inner = Vec2{4, 4};
}

/* Two that may be one: read before the first is written. */
void swap(Vec2 *out, const Vec2 *at) {
    Vec2 a = *at;
    *out = Vec2{a.y, a.x};
}

/* The smaller and the larger of each. */
Rect both(const Rect *a, const Rect *b) {
    Rect r;
    r.min.x = a->min.x < b->min.x ? a->min.x : b->min.x;
    r.min.y = a->min.y < b->min.y ? a->min.y : b->min.y;
    r.max.x = a->max.x > b->max.x ? a->max.x : b->max.x;
    r.max.y = a->max.y > b->max.y ? a->max.y : b->max.y;
    return r;
}

/* Members passed by value. */
__attribute__((noinline)) static void put(Style *s, Vec2 at, Vec2 to) {
    use(s);
    s->area.min.x = at.x + to.x;
    s->area.max.y = at.y * to.y;
}
void frame(Style *s) {
    put(s, s->area.min, s->area.max);
    use(s);
}

/* A number returned in the register the pointer came in. */
__attribute__((noinline)) static bool begin(const char *label, const char *shown, int flags) {
    use(label);
    return ask(label, shown, flags) > 2;
}
int choose(const char *label, const char *shown) {
    bool open = begin(label, shown, 0);
    if (open) use(nullptr);
    return open;
}

/* A float made a number and put beside another. */
unsigned shade(unsigned col, float alpha) {
    return (col & 0xffffff) | (unsigned)(alpha * 255.0f) << 24;
}
Vec4 color(unsigned c) {
    float s = 1.0f / 255.0f;
    return Vec4{(c & 255) * s, (c >> 8 & 255) * s, (c >> 16 & 255) * s, (c >> 24) * s};
}
