/* rbp as a register like any other holding a stack address, which the
   stack pass took for a frame pointer (BusyBox: 27 functions said "the
   stack pointer differs between paths"). Nothing in it is anyone's:
   written here.
   - copy_list (built -Os): a list copied through a pointer to a pointer,
     as BusyBox's copynodelist: `lpp = &start` (`mov rbp, rsp`), then
     `lpp = &(*lpp)->next` (`mov rbp, [rbp]`).
   - pick (built -O2): a pointer to one of two buffers on the stack, set
     on two paths that meet (`mov rbp, rsp` / `lea rbp, [rsp+0x28]`). */
struct node {
    struct node *next;
    long n;
};

static struct node pool[64];
static struct node *top = pool;

__attribute__((noipa)) long work(long n)
{
    return n * 3 + 1;
}

__attribute__((noipa)) struct node *copy_list(struct node *lp)
{
    struct node *start;
    struct node **lpp = &start;
    while (lp) {
        *lpp = top;
        top = top + 1;
        (*lpp)->n = work(lp->n);
        lp = lp->next;
        lpp = &(*lpp)->next;
    }
    *lpp = 0;
    return start;
}

__attribute__((noipa)) void fill(char *p, int n)
{
    for (int i = 0; i < n; i++)
        p[i] = (char)i;
}

__attribute__((noipa)) long use(const char *p)
{
    return p[3] + p[5];
}

__attribute__((noipa)) long pick(int c)
{
    char a[32], b[48];
    char *p;
    if (c > 2) {
        fill(a, 32);
        p = a;
    } else {
        fill(b, 48);
        p = b + 8;
    }
    long s = use(p);
    s += use(p + 1);
    s += use(p + 2);
    return s;
}

int main(int argc, char **argv)
{
    return copy_list(0) != 0 || pick(argc) == 7;
}
