// 05: structures, a linked list on the heap, sorting records.
#include <stdio.h>
#include <stdlib.h>
#include "bench.h"

struct point { int x, y; };
struct rect { struct point lo, hi; };
struct node { int value; struct node *next; };
struct person { char name[16]; int age; double score; };

NOINLINE int area(const struct rect *r) { return (r->hi.x - r->lo.x) * (r->hi.y - r->lo.y); }

NOINLINE struct point midpoint(struct point a, struct point b)
{
    struct point m = { (a.x + b.x) / 2, (a.y + b.y) / 2 };
    return m;
}

NOINLINE int contains(const struct rect *r, struct point p)
{
    return p.x >= r->lo.x && p.x < r->hi.x && p.y >= r->lo.y && p.y < r->hi.y;
}

NOINLINE struct node *push(struct node *head, int v)
{
    struct node *n = malloc(sizeof *n);
    if (!n)
        return head;
    n->value = v;
    n->next = head;
    return n;
}

NOINLINE int list_length(const struct node *n)
{
    int len = 0;
    for (; n; n = n->next)
        len++;
    return len;
}

NOINLINE struct node *list_reverse(struct node *n)
{
    struct node *prev = 0;
    while (n) {
        struct node *next = n->next;
        n->next = prev;
        prev = n;
        n = next;
    }
    return prev;
}

NOINLINE void list_free(struct node *n)
{
    while (n) {
        struct node *next = n->next;
        free(n);
        n = next;
    }
}

NOINLINE void sort_by_age(struct person *p, int n)
{
    for (int i = 1; i < n; i++) {
        struct person key = p[i];
        int j = i - 1;
        while (j >= 0 && p[j].age > key.age) {
            p[j + 1] = p[j];
            j--;
        }
        p[j + 1] = key;
    }
}

NOINLINE double average_score(const struct person *p, int n)
{
    double s = 0;
    for (int i = 0; i < n; i++)
        s += p[i].score;
    return n ? s / n : 0;
}

int main(int argc, char **argv)
{
    (void)argv;
    struct rect r = { { 0, 0 }, { 10, 5 * argc } };
    struct point m = midpoint(r.lo, r.hi);
    struct node *list = 0;
    for (int i = 0; i < 5 + argc; i++)
        list = push(list, i * i);
    list = list_reverse(list);
    struct person ps[3] = { { "ann", 40, 1.5 }, { "bob", 20 + argc, 2.5 }, { "cy", 30, 3.0 } };
    sort_by_age(ps, 3);
    printf("%d %d %d %d %d %s %.2f\n", area(&r), m.x, contains(&r, m), list_length(list), list->value, ps[0].name,
           average_score(ps, 3));
    list_free(list);
    return 0;
}
