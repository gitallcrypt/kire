/* passcall: a function passing its last parameter on, as it came, to a
   call through a struct's function pointer (SQLite's btreeGetPage(pBt,
   pgno, ppPage, flags) calling pPager->xGet(pPager, pgno, &pDbPage,
   flags)), its code never reading it; its callers all set it, so it
   takes four (change 767). Built without debug information, never run. */
#define NI __attribute__((noinline))

struct pager { int (*xGet)(struct pager *, int, void **, int); int pages; };

NI int get_normal(struct pager *p, int pgno, void **out, int flags)
{
    *out = (char *)p + pgno * 16 + (flags & 3);
    return pgno > p->pages;
}

NI int getpage(struct pager *p, int pgno, void **out, int flags)
{
    void *pg;
    int rc = p->xGet(p, pgno, &pg, flags);
    if (rc == 0)
        *out = pg;
    return rc;
}

int main(int argc, char **argv)
{
    struct pager p = { get_normal, argc + 4 };
    void *a, *b, *c;
    int r = getpage(&p, 1, &a, 0);
    r += getpage(&p, 2, &b, 1);
    r += getpage(&p, argc, &c, 2);
    return r + (a != b) + (c != 0) + (argv != 0);
}
