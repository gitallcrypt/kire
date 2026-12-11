/* Pointers on the stack walked by a pointer to the end of the list
 * (gcc -O2, stripped): one array, and its end from it (C may lay the
 * slots out apart). */
struct ent { int flags; int rc; };
__attribute__((noinline)) int poke(struct ent *e, int *done) { *done = e->flags & 1; return e->flags >> 1; }
__attribute__((noinline)) int walk(struct ent *a, struct ent *b, struct ent *c)
{
    struct ent *list[3] = { a, b, c };
    int done, total = 0;
    for (struct ent **p = list; p != list + 3; p++) {
        if ((*p)->rc == 0) {
            (*p)->rc = poke(*p, &done);
            total += done;
        }
    }
    return total;
}
int main(int c, char **v) { struct ent x = { c, 0 }; (void)v; return walk(&x, &x, &x); }
