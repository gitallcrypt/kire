// What Redis's sources do (changes 1039 and 1040): names that are types,
// numbers given a `double`'s bits, structs by value through pointers,
// loops that count down, and jump tables laid out apart from their bounds.
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct dict { long used; struct dict *next; int kind; } dict;
typedef struct rax { long numele; struct rax *head; } rax;
typedef struct Event { uint64_t id; uint64_t dataver; } Event;
typedef void (*EventCallback)(void *ctx, Event e, void *data);
typedef struct Listener { EventCallback callback; struct Listener *next; } Listener;
typedef struct Ctx { unsigned char data[64]; unsigned long long bitlen; uint32_t state[4]; } Ctx;

extern void release(void *p);
extern void note(const char *text, long n);
extern rax *rax_new(void);
double pos_inf, neg_inf, not_a_number;

__attribute__((noinline)) void release(void *p) { __asm__ volatile("" : : "r"(p) : "memory"); }
__attribute__((noinline)) void note(const char *text, long n) { __asm__ volatile("" : : "r"(text), "r"(n) : "memory"); }
__attribute__((noinline)) rax *rax_new(void) { static rax r; __asm__ volatile("" : : : "memory"); return &r; }

// A parameter named as its type, cast to it after.
__attribute__((noinline)) long dict_used(dict *dict, int how) {
    struct dict *d = dict;
    long n = 0;
    while (d) { n += d->used; if (d->kind == how) release(d); d = d->next; }
    return n + (long)dict->kind;
}

// A variable in rax where `rax` is a type.
__attribute__((noinline)) long rax_make(Ctx *c) {
    rax *r = rax_new();
    r->numele += c->bitlen;
    if (r->head) { r = r->head; note("head", r->numele); }
    return r->numele;
}

// A `double` parameter in its own register.
__attribute__((noinline)) double tau(double x) {
    if (x == 0. || x == 1.) return 0.;
    double z_prime, y = 1.0, z = 1 - x;
    do { x = sqrt(x); z_prime = z; y *= 0.5; z -= pow(1 - x, 2) * y; } while (z_prime != z);
    return z / 3;
}

// A `va_list` passed on.
__attribute__((noinline)) int log_text(char *msg, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, 1024, fmt, ap);
    va_end(ap);
    return n;
}

// Bits that no `double` constant is written for.
__attribute__((noinline)) void set_limits(void) {
    pos_inf = 1.0 / 0.0;
    neg_inf = -1.0 / 0.0;
    not_a_number = __builtin_nan("");
}

// A length stored the other way round.
__attribute__((noinline)) void finish(Ctx *c, unsigned n) {
    unsigned long long bits = c->bitlen + n * 8ull;
    c->bitlen = bits;
    for (int i = 0; i < 8; i++) c->data[63 - i] = bits >> (8 * i);
    note("done", c->state[0]);
}

// A struct by value through a member.
__attribute__((noinline)) void fire(Listener *l, Event e, void *data) {
    for (; l; l = l->next) if (l->callback) l->callback(&e, e, data);
}

// Counting down.
__attribute__((noinline)) void free_all(char **tokens, int count) {
    if (!tokens) return;
    while (count--) if (tokens[count]) release(tokens[count] - (tokens[count][-1] & 7));
    release(tokens);
}

// A table set with vectors and indexed from its second element.
__attribute__((noinline)) void months(struct tm *t, long days, int year) {
    int mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    mdays[1] += year % 4 == 0;
    t->tm_mon = 0;
    while (days >= mdays[t->tm_mon]) { days -= mdays[t->tm_mon]; t->tm_mon++; }
    t->tm_mday = days + 1;
}

static inline size_t text_len(const char *s) {
    unsigned char flags = s[-1];
    switch (flags & 7) {
    case 0: return flags >> 3;
    case 1: return ((const unsigned char *)s)[-3];
    case 2: return *(const unsigned short *)(s - 5);
    case 3: return *(const unsigned *)(s - 9);
    case 4: return *(const unsigned long *)(s - 17);
    }
    return 0;
}

// Two `switch`es, the second after a way that leaves an address in its
// index's register.
__attribute__((noinline)) void show(const char *s, size_t from) {
    char buf[256];
    if (text_len(s) - from < 128) snprintf(buf, sizeof buf, "Query buffer: '%s'", s + from);
    else snprintf(buf, sizeof buf, "Query buffer: '%.*s' (... %zu more ...) '%.*s'", 64, s + from, text_len(s) - from - 128, 64, s + text_len(s) - 64);
    note(buf, 0);
}

// An interpreter's loop: an operation outside the table goes round again.
__attribute__((noinline)) long execute(dict *d, const unsigned *pc, long *reg) {
    for (;;) {
        unsigned i = *pc++;
        long *a = reg + (i >> 6 & 0xff);
        if (d->kind & 12) { d->used = pc - (unsigned *)0; note("hook", d->used); reg = (long *)d->next; }
        switch (i & 0x3f) {
        case 0: *a = reg[i >> 14 & 0x1ff]; continue;
        case 1: *a = i >> 14; continue;
        case 2: *a += reg[i >> 23]; continue;
        case 3: *a -= reg[i >> 23]; continue;
        case 4: *a *= reg[i >> 23]; continue;
        case 5: if (*a) pc += i >> 14; continue;
        case 6: note("print", *a); continue;
        case 7: release((void *)*a); d->kind = 0; continue;
        case 8: return *a;
        case 9: *a = ~*a; continue;
        case 10: *a <<= i >> 14 & 63; continue;
        }
    }
}

int main(int argc, char **argv) {
    char msg[1024];
    Ctx c = {{0}, 0, {1, 2, 3, 4}};
    dict d = {argc, 0, 1};
    struct tm t;
    log_text(msg, "%d %s", argc, argv[0]);
    set_limits();
    finish(&c, argc);
    fire(0, (Event){1, 2}, 0);
    free_all(argv, 0);
    months(&t, argc, 1970);
    show(argv[0], 0);
    unsigned code[] = {1 | 5 << 14, 8};
    long reg[256] = {0};
    note("ran", execute(&d, code, reg));
    return (int)(dict_used(&d, 0) + rax_make(&c) + tau(argc / 100.0));
}
