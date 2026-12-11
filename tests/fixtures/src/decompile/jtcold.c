/* A switch whose impossible cases GCC sends to the function's cold part
   (`classify.cold`), and a recursive function that leaves rdi alone: the
   caller keeps its rdi across the calls (-fipa-ra). */
#include <stdlib.h>
struct node { int kind; struct node *left, *right; int mark; };
extern void seen(struct node *, int);

__attribute__((noinline)) int classify(struct node *n, int k) {
    switch (n->kind) {
    case 0: seen(n, 10); return 1;
    case 1: seen(n, 11); return 2;
    case 2: seen(n, 12); return 3;
    case 4: seen(n, 14); return 5;
    case 5: seen(n, 15); return 6;
    case 6: seen(n, 16); return 7;
    case 7: seen(n, k); return 8;
    default: abort();
    }
}

static __attribute__((noinline)) void mark(struct node *n) {
    while (n) {
        if (n->mark) return;
        n->mark = 1;
        mark(n->left);
        n = n->right;
    }
}

__attribute__((noinline)) void both(struct node *a, struct node *b) {
    mark(a);
    mark(b);
    classify(a, 3);
}
