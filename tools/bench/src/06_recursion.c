// 06: recursion: numbers, sorting, searching, a binary tree.
#include <stdio.h>
#include <stdlib.h>
#include "bench.h"

NOINLINE int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

NOINLINE int power(int b, unsigned e)
{
    if (e == 0)
        return 1;
    int h = power(b, e / 2);
    return e % 2 ? h * h * b : h * h;
}

NOINLINE void quicksort(int *a, int lo, int hi)
{
    if (lo >= hi)
        return;
    int p = a[(lo + hi) / 2], i = lo, j = hi;
    while (i <= j) {
        while (a[i] < p)
            i++;
        while (a[j] > p)
            j--;
        if (i <= j) {
            int t = a[i];
            a[i++] = a[j];
            a[j--] = t;
        }
    }
    quicksort(a, lo, j);
    quicksort(a, i, hi);
}

NOINLINE int bsearch_rec(const int *a, int lo, int hi, int key)
{
    if (lo > hi)
        return -1;
    int mid = lo + (hi - lo) / 2;
    if (a[mid] == key)
        return mid;
    if (a[mid] < key)
        return bsearch_rec(a, mid + 1, hi, key);
    return bsearch_rec(a, lo, mid - 1, key);
}

struct tree { int key; struct tree *left, *right; };

NOINLINE struct tree *insert(struct tree *t, int key)
{
    if (!t) {
        t = calloc(1, sizeof *t);
        if (t)
            t->key = key;
        return t;
    }
    if (key < t->key)
        t->left = insert(t->left, key);
    else
        t->right = insert(t->right, key);
    return t;
}

NOINLINE int height(const struct tree *t)
{
    if (!t)
        return 0;
    int l = height(t->left), r = height(t->right);
    return 1 + (l > r ? l : r);
}

NOINLINE void tree_free(struct tree *t)
{
    if (!t)
        return;
    tree_free(t->left);
    tree_free(t->right);
    free(t);
}

int main(int argc, char **argv)
{
    (void)argv;
    int a[10] = { 9, 3, 7, argc, 5, 8, 2, 6, 4, 0 };
    quicksort(a, 0, 9);
    struct tree *t = 0;
    for (int i = 0; i < 10; i++)
        t = insert(t, a[(i * 7) % 10]);
    printf("%d %d %d %d\n", fib(20 + argc), power(3, 5 + argc), bsearch_rec(a, 0, 9, 7), height(t));
    tree_free(t);
    return 0;
}
