/* clang's, stripped (change 1021): a loop that starts with the function's
   first instruction, and a call whose two results are both read. Compiled,
   not run. */
#include <stdio.h>
#include <stdlib.h>
#define NI __attribute__((noinline))

struct node { long key; struct node* up; int state; };
struct place { struct node* at; struct node* under; };

NI void open_all(struct node* n) {
    do {
        if (n->state == 2)
            return;
        n->state = 2;
        n = n->up;
    } while (n);
}
NI struct place find(struct node* n, long key) {
    struct place p = {0, 0};
    while (n) {
        p.under = n;
        if (n->key == key) {
            p.at = n;
            break;
        }
        n = n->up;
    }
    return p;
}
NI long put(struct node* n, long key) {
    struct place p = find(n, key);
    if (p.at)
        return p.at->key;
    puts("not there");
    return p.under ? p.under->state : -1;
}

int main(int argc, char** argv) {
    struct node a = {argc, 0, 0}, b = {strtol(argv[0], 0, 10), &a, 1};
    open_all(&b);
    return (int)put(&b, argc) + a.state;
}
