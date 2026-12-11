#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stripped: what the decompiler works out alone. A struct on the stack a
   callee fills in, read after; a struct zeroed 16 bytes at a time before
   a pointer to it is returned; a count of elements from a sum shifted
   arithmetically; a stack pointer stepped by bytes; a struct on the stack
   written through a pointer to it kept in a register, read as itself. */

struct info { int kind; const char *name; const char *what; };

__attribute__((noipa)) int fill(void *p, int k)
{
    struct info *i = p;
    i->name = k > 1 ? "n" : 0;
    i->what = k > 2 ? "method" : "field";
    return k;
}

__attribute__((noipa)) int named(int k)
{
    struct info ar;
    if (!fill(&ar, k))
        return -1;
    if (strcmp(ar.what, "method") == 0)
        return 1;
    return ar.name != 0;
}

struct tab { long a; short b; int c; long d; const char *e; long f[2]; };

__attribute__((noipa)) struct tab *make(void *(*get)(size_t))
{
    struct tab *t = get(sizeof *t);
    t->b = 63;
    t->d = 0;
    t->c = 0;
    t->e = "x";
    t->f[0] = 0;
    t->f[1] = 0;
    return t;
}

struct value { long v; char tag; };
struct state { long pad[2]; struct value *top; struct value **base; };

__attribute__((noipa)) long room(struct state *s, unsigned n)
{
    return ((long)n * 16 + ((char *)*s->base - (char *)s->top) + 16) >> 4;
}

struct node { long v; struct node *next; };

__attribute__((noipa)) struct node *merge(struct node *a, struct node *b)
{
    struct node head;
    struct node *t = &head;
    while (a && b) {
        if (a->v < b->v) {
            t->next = a;
            t = a;
            a = a->next;
        } else {
            t->next = b;
            t = b;
            b = b->next;
        }
    }
    t->next = a ? a : b;
    return head.next;
}

int main(int argc, char **argv)
{
    struct value stack[8];
    struct value *b = stack;
    struct state s = { { 0, 0 }, stack + 2, &b };
    struct tab *t = make(malloc);
    struct node n[2] = {{1, 0}, {2, 0}};
    printf("%d %ld %d %ld\n", named(argc), room(&s, (unsigned)argc), t->b, merge(&n[0], &n[1])->v);
    return 0;
}
