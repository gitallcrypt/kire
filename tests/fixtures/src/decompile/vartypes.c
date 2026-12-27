/* Variables whose types come from what they are given (changes 989 to 994). */
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))
struct value { double r; int n, flags; struct value *next; char *z; };
typedef struct value value_t;
typedef struct value Mem;
struct head { struct head *next, *prev; };
struct node { struct head link; int key, count; char name[16]; };
struct state { int step, left; const char *host; int port; char buf[32]; };
struct filter { int kind; struct state *ctx; struct node *nodes[4]; };

struct stmt; typedef struct stmt stmt_t;
struct file { int kind; void *vfs; };
struct op { unsigned char code, p4; short p5; int p1, p2, p3; void *arg; };
struct prog { void *db; struct prog *prev, *next; int pc, rc; struct op *ops; int nops; long start; };
struct osfile { struct file base; int fd, last; const char *path; };

__attribute__((noinline, const)) struct state *ctx_of(struct filter *f) { __asm__ volatile("" : : "r"(f)); return f->ctx; }
__attribute__((noinline, const)) struct node *node_of(struct filter *f, int i) { __asm__ volatile("" : : "r"(f)); return f->nodes[i]; }
__attribute__((noinline, const)) value_t *value_of(value_t **v, int i) { __asm__ volatile("" : : "r"(v)); return v[i]; }
NI int number(Mem *m) { __asm__ volatile("" : : "r"(m) : "memory"); return m->n; }
NI void unlink_head(struct head *h) { h->next->prev = h->prev; h->prev->next = h->next; }
NI int say(const char *f, int a) { __asm__ volatile("" : : "r"(f) : "memory"); return a + 1; }

/* One struct by two names. */
NI int two_names(value_t **argv, int argc)
{
    if ((value_of(argv, argc - 1)->flags & 63) == 5) return 0;
    int n = number(value_of(argv, argc - 1));
    return n + value_of(argv, argc - 1)->flags;
}

/* Passed as its first member's type. */
NI int taken_as_its_head(struct filter *f, int i)
{
    if (node_of(f, i)->count > 1) { node_of(f, i)->count--; return node_of(f, i)->key; }
    unlink_head(&node_of(f, i)->link);
    node_of(f, i)->count = 0;
    return node_of(f, i)->key + node_of(f, i)->name[0];
}

/* Kept on the stack over calls, more values than registers. */
NI int kept_on_the_stack(struct filter *f, int a, int b, int c, int d, int e)
{
    int g = say("g", a), h = say("h", b), i = say("i", c), j = say("j", d), k = say("k", e), l = say("l", a ^ b);
    for (;;) {
        g += say(ctx_of(f)->host, h); h ^= say("a", i); i += say("b", j); j -= say("c", k); k += say("d", l); l ^= say("e", g);
        switch (ctx_of(f)->step) {
        case 0: ctx_of(f)->left = ctx_of(f)->port + g; ctx_of(f)->step = 1; break;
        case 1: ctx_of(f)->buf[0] = (char)h; ctx_of(f)->buf[1] = (char)i; ctx_of(f)->step = 2; break;
        case 2: ctx_of(f)->left -= j; ctx_of(f)->step = ctx_of(f)->left > 0 ? 1 : 3; break;
        default: return ctx_of(f)->left + k + l + g + h + i + j;
        }
    }
}

/* A struct only its own file knows, and one that starts with another
   (change 992). */
NI int step_it(stmt_t *stmt) { struct prog *p = (struct prog *)stmt; if (p->pc < 0) { p->pc = 0; p->rc = say("start", p->nops); } p->start += p->rc; return p->rc; }
NI int size_of(struct file *id, long *n) { struct osfile *f = (struct osfile *)id; *n = say(f->path, f->fd); if (*n < 0) { f->last = 7; return 1; } return f->last; }
/* Walked by a pointer into an array of structs. */
NI int run_ops(struct prog *p, int *mem)
{
    struct op *ops = p->ops, *o;
    int n = 0;
    for (o = ops + p->pc;; o++) {
        n += say("op", o->code);
        switch (o->code & 7) {
        case 0: mem[o->p2 & 3] = o->p1; break;
        case 1: o = &ops[o->p2 - 1]; break;
        case 2: if (mem[o->p1 & 3]) { o = &ops[o->p2 - 1]; } break;
        case 3: ops = p->ops; mem[o->p3 & 3] += o->p5; break;
        case 4: p->pc = (int)(o - ops); return n + o->p1;
        default: mem[o->p1 & 3]--; break;
        }
    }
}

/* A signed comparison of arithmetic with an unsigned operand widened
   (change 994). */
NI int mixed(unsigned short a, int b) { long x = a; return (((a >> 1) * 5) ^ ((x + b) * 5)) < (unsigned)(b + b); }
/* `c ? a : b` with one arm unsigned in C, widened signed (change 997). */
NI int arms(size_t a, int b) { int c = 2; if (b >= c) c = (c - a) * 15; else c += a + b; return a - b <= (size_t)c; }

int main(int argc, char **argv)
{
    value_t a = { 1.5, 3, 4, 0, 0 }, b = { 2.5, 5, 6, &a, 0 }, *v[2] = { &a, &b };
    if (two_names(v, 1) != 7 || two_names(v, 2) != 11) return 1;
    struct head list = { &list, &list };
    struct node n = { { &list, &list }, 7, 2, "x" };
    list.next = list.prev = &n.link;
    struct state s = { 0, 0, argv[0], argc, "" };
    struct filter f = { 1, &s, { &n } };
    if (taken_as_its_head(&f, 0) != 7 || taken_as_its_head(&f, 0) != 7 + 'x' || list.next != &list) return 2;
    kept_on_the_stack(&f, 1, 2, 3, 4, 5);
    struct op ops[4] = { { 0, 0, 0, 5, 1, 0, 0 }, { 3, 0, 2, 0, 0, 1, 0 }, { 1, 0, 0, 0, 3, 0, 0 }, { 4, 0, 0, 9, 0, 0, 0 } };
    struct prog p = { 0, 0, 0, 0, 0, ops, 4, 0 };
    struct osfile o = { { 1, 0 }, 3, 4, argv[0] };
    int mem[4] = { 0, 0, 0, 0 };
    long at;
    if (run_ops(&p, mem) != 21) return 6;
    if (p.pc != 3 || mem[1] != 7) return 4;
    p.pc = -1;
    if (step_it((stmt_t *)&p) != 5 || size_of(&o.base, &at) != 4 || at != 4) return 5;
    if (mixed(6, (int)0x8b21c279) != 1) return 7;
    if (arms(0x11e, 0x5890) != 1) return 8;
    return s.step == 3 ? 0 : 3;
}
