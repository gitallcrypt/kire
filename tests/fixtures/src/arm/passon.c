/* passon: a function that jumps on through a pointer with what came in
   (`my_free`, SQLite's sqlite3_free), its other path writing r1 and r2
   for counters before calling the same pointer: one argument, as its
   callers pass (change 397). Built, never run. */
#include <stddef.h>

struct mem {
    void (*xFree)(void *);
    int (*xSize)(void *);
    int stats;
    int used;
    int frees;
} config;

__attribute__((noinline)) void my_free(void *p)
{
    if (!p)
        return;
    if (config.stats) {
        int n = config.xSize(p);
        config.used -= n;
        config.frees--;
        config.xFree(p);
    } else {
        config.xFree(p);
    }
}

struct node { struct node *next; char *name; void *data; };

__attribute__((noinline)) void free_node(struct node *n) { my_free(n->name); my_free(n->data); my_free(n); }
__attribute__((noinline)) void free_list(struct node *n) { while (n) { struct node *x = n->next; free_node(n); n = x; } }
__attribute__((noinline)) void free_two(void *a, void *b) { my_free(a); my_free(b); }
__attribute__((noinline)) int drop(char **s) { my_free(*s); *s = 0; return 1; }

int main(int argc, char **argv)
{
    struct node n = { 0, argv[0], argv[1] };
    free_list(&n);
    free_two(argv[0], argv[1]);
    return drop(argv) + argc;
}
