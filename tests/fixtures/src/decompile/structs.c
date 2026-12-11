/* Structs through pointers and on the stack, for declarations, prototypes
   and variable types given to the decompiler (tests/db.rs). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct point { int x, y; };
struct node { int value; struct point pos; struct node *next; char name[16]; };
struct list { struct node *head; long count; double weights[4]; };

__attribute__((noinline)) int sum_list(struct list *l)
{
    int s = 0;
    for (struct node *n = l->head; n; n = n->next)
        s += n->value + n->pos.y;
    return s;
}

__attribute__((noinline)) int count_pos(struct node *n)
{
    int c = 0;
    for (; n; n = n->next)
        c += n->pos.x > 0;
    return c;
}

__attribute__((noinline)) struct node *push(struct list *l, int v, const char *name)
{
    struct node *n = malloc(sizeof *n);
    n->value = v;
    n->pos.x = v * 2;
    n->pos.y = v * 3;
    strncpy(n->name, name, sizeof n->name - 1);
    n->next = l->head;
    l->head = n;
    l->count++;
    l->weights[v & 3] += 1.5;
    return n;
}

__attribute__((noinline)) int report(struct list *l)
{
    printf("%d %d\n", sum_list(l), count_pos(l->head));
    return (int)l->count;
}

int main(int argc, char **argv)
{
    struct list l = {0};
    push(&l, 3, "a");
    push(&l, argc, argv[0]);
    return report(&l);
}
