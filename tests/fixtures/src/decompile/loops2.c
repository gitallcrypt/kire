#include <stdlib.h>
/* Loops that go round from more than one place (`continue`): the step
   (`i++`, `p = p->next`) is where a `continue` goes. */
struct node { struct node *next; int v; int w; };
__attribute__((noinline)) int count_pos(const int *a, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) {
        if (a[i] < 0)
            continue;
        if (a[i] > 1000)
            continue;
        c += a[i] * 3;
    }
    return c;
}
__attribute__((noinline)) int sum_list(struct node *p, int lim) {
    int s = 0;
    for (; p; p = p->next) {
        if (p->v < 0)
            continue;
        if (p->w > lim)
            continue;
        s += p->v + p->w;
    }
    return s;
}
__attribute__((noinline)) int skip_spaces(const char *s, int n) {
    int k = 0;
    const char *e = s + n;
    while (s != e) {
        char c = *s++;
        if (c == ' ')
            continue;
        if (c == '\t')
            continue;
        k += c;
    }
    return k;
}
/* Paths that each end in the loop's test (`db->list != 0`), which the
   compiler copies to the end of each: tested once. */
struct sp { struct sp *next; int kind; };
struct pool { struct sp *list; char *lo, *mid, *hi; void *small, *big; int n; };
__attribute__((noipa)) void note_size(struct pool *db, struct sp *p) { db->n += p->kind; }
__attribute__((noinline)) void close_all(struct pool *db) {
    while (db->list) {
        struct sp *p = db->list;
        db->list = p->next;
        if ((char *)p < db->hi) {
            if ((char *)p >= db->mid) {
                *(void **)p = db->small;
                db->small = p;
                continue;
            }
            if ((char *)p >= db->lo) {
                *(void **)p = db->big;
                db->big = p;
                continue;
            }
        }
        if (db->n)
            note_size(db, p);
        else
            free(p);
    }
    db->n = 0;
}
int main(int argc, char **argv) {
    struct node b = {0, argc, 2}, a = {&b, 3, argc};
    int xs[4] = {argc, -1, 2000, 5};
    return count_pos(xs, 4) + sum_list(&a, 10) + skip_spaces(argv[0], argc) +
           (close_all(&(struct pool){0}), 0);
}
/* A search whose ways out meet again after a few statements each (an
   inlined function's two returns): the loop leaves for where they meet. */
struct var { int kind; int idx; };
struct fstate { struct var *v; int first; };
static inline int reglevel(struct fstate *f, int n) {
    while (n-- > 0) {
        struct var *vd = &f->v[f->first + n];
        if (vd->kind != 3)
            return vd->idx + 1;
    }
    return 0;
}
__attribute__((noinline)) int levels(struct fstate *f, int n, int m) {
    int a = reglevel(f, n);
    return a * 7 + m;
}
/* A search of each entry's name: a mismatch goes on to the next entry
   (the outer loop's next round, from inside the inner loop). */
struct ent { const char *name; };
__attribute__((noinline)) int find_name(struct ent *a, int n, const char *z) {
    for (int i = 0; i < n; i++) {
        const char *s = a[i].name;
        for (int k = 0;; k++) {
            if (s[k] != z[k])
                break;
            if (s[k] == 0)
                return i;
        }
    }
    return -1;
}
/* Two skip loops one after the other, the second entered at its test from
   the first. */
struct ex { struct ex *left; int flags; };
__attribute__((noinline)) int skip_both(struct ex *a, struct ex *b) {
    while (b && (b->flags & 32))
        b = b->left;
    while (a && (a->flags & 32))
        a = a->left;
    if (!a || !b)
        return a != b;
    return a->flags - b->flags;
}
