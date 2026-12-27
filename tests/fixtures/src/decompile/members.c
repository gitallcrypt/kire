/* Change 982: sixteen bytes stored over several members. */
#define NI __attribute__((noinline))
struct when { long sec; long usec; };
struct state { char *ptr; long offset; int one, two, three, four; };
struct part { struct when created, keepalive; struct state state; double lat, lon; char *name; int last; };

NI int say(const char *s) { __asm__ volatile("" : : "r"(s) : "memory"); return s[0]; }
NI void clear(struct part *p) { p->state.ptr = 0; p->state.offset = 0; say("a"); p->state.one = p->state.two = p->state.three = p->state.four = 0; say("b"); p->lat = p->lon = 0; }
NI void keep(struct part *p) { p->keepalive = p->created; say("c"); }
NI void take(struct part *to, struct part *from) { say("d"); to->state.ptr = from->state.ptr; to->state.offset = from->state.offset; }
NI void padded(struct part *p) { p->name = 0; p->last = 0; say("e"); }
NI void two(struct part *p) { p->state.one = 5; p->state.two = 7; say("f"); }

/* Moved up by one, eight and sixteen bytes at a time: each element from
   the one before, not from the one just written. */
struct reps { unsigned rep[3]; long hist[4]; };
NI void shift(struct reps *r, unsigned v) { unsigned long two; __builtin_memcpy(&two, r->rep, 8); say("g"); __builtin_memcpy(&two, r->rep, 8); __builtin_memcpy(&r->rep[1], &two, 8); r->rep[0] = v; }
NI void moved(struct reps *r) { __builtin_memmove(&r->hist[1], &r->hist[0], 16); }

/* The bytes between two pointers, as an `int`. */
NI struct part *nth(int n) { static struct part all[4]; __asm__ volatile("" : : : "memory"); return all + n; }
NI int between(int n) { struct part *p = nth(n), *q = nth(1); say("h"); return (int)((char *)p - (char *)q); }

struct pair { unsigned at, len; };
NI void along(struct pair *to, struct pair *from) { struct { struct pair p[2]; } two; __builtin_memcpy(&two, from, 16); __builtin_memcpy(to, &two, 16); }

/* Two addresses added, on the way to two differences of them. */
NI unsigned long dist(unsigned long *a, unsigned long *b, unsigned *c) { unsigned long *p = a; unsigned long n = 0; while (p < b) { n += *p ^ c[(p - a) & 3]; p += 1 + (n & 1); } return n + (p - a) * 8 + ((char *)p - (char *)c); }

int main(int argc, char **argv)
{
    static struct part a, b;
    a.created.sec = argc; b.state.ptr = argv[0];
    clear(&a); keep(&a); take(&a, &b); padded(&a); two(&a);
    static struct reps r = { { 1, 2, 3 }, { 4, 5, 6, 7 } };
    shift(&r, 9); moved(&r);
    if (r.rep[2] != 2 || r.hist[2] != 5) return 2;
    if (between(3) != 2 * sizeof(struct part)) return 3;
    static struct pair ps[3] = { { 1, 2 }, { 3, 4 }, { 5, 6 } };
    along(ps + 1, ps);
    if (ps[2].at != 3) return 4;
    static struct { unsigned long at[4]; unsigned c[4]; } d = { { 2, 4, 6, 8 }, { 0, 0, 0, 0 } };
    if (dist(d.at, d.at + 4, d.c) != 20 + 32) return 5;
    return a.state.ptr == argv[0] && a.keepalive.sec == argc && a.state.two == 7 ? 0 : 1;
}
