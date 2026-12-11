/* Win64 (MinGW gcc -O2): a fifth argument set to 0 in the caller's own
   stack argument slot before a jump to the callee; a pointer to a local
   that later points into the list (rbp, not a frame pointer). */
struct rec { int n; struct rec *next; };
struct task { void *a; int (*cmp)(struct task *, int *, void *, int, void *, int); };
int add5(void *v, int op, int a, int b, int c);

int code_col(void *v, int cur, int col, int out)
{
    if (col < 0)
        return add5(v, 135, cur, out, 0);
    return add5(v, 94, cur, col, out);
}

int code_col5(void *v, int unused, int cur, int col, int out)
{
    if (col < 0)
        return add5(v, 135, cur, out, 0);
    return add5(v, 94, cur, col, out + unused);
}

struct rec *merge(struct task *ctx, struct rec *p1, struct rec *p2)
{
    struct rec *first = 0;
    struct rec **pp = &first;
    int cached = 0;
    for (;;) {
        if (ctx->cmp(ctx, &cached, p1 + 1, p1->n, p2 + 1, p2->n) <= 0) {
            *pp = p1; pp = &p1->next; p1 = p1->next;
            if (!p1) { *pp = p2; break; }
        } else {
            *pp = p2; pp = &p2->next; p2 = p2->next; cached = 0;
            if (!p2) { *pp = p1; break; }
        }
    }
    return first;
}
