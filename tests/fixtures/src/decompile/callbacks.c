#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>

struct item { int key; const char *name; };

static int by_key(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    return (x->key > y->key) - (x->key < y->key);
}

static int by_name(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    return strcmp(x->name, y->name);
}

static void *worker(void *arg) {
    int *n = arg;
    for (int i = 0; i < 10; i++) *n += i;
    return n;
}

static void on_signal(int sig) { fprintf(stderr, "signal %d\n", sig); }
static void bye(void) { puts("bye"); }

typedef int (*cmp_fn)(const void *, const void *);
static cmp_fn orders[] = { by_key, by_name };

int main(int argc, char **argv) {
    struct item items[3] = { { 3, "c" }, { 1, "a" }, { 2, "b" } };
    atexit(bye);
    signal(SIGINT, on_signal);
    qsort(items, 3, sizeof items[0], orders[argc & 1]);
    qsort(items, 3, sizeof items[0], by_key);
    pthread_t t; int n = argc;
    pthread_create(&t, NULL, worker, &n);
    pthread_join(t, NULL);
    printf("%s %d\n", items[0].name, n);
    return 0;
}
