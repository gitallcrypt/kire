/* A function whose code after its first return starts with a call
 * through the GOT, `feof`, that comes back: gp loaded back from the stack
 * after it (change 893). Big-endian MIPS, gcc -O2, not PIE, stripped. */
#include <stdio.h>

struct lf {
    int n;
    FILE *f;
    char buff[64];
};

__attribute__((noinline)) const char *getF(struct lf *lf, size_t *size)
{
    if (lf->n > 0) {
        *size = lf->n;
        lf->n = 0;
        return lf->buff;
    }
    if (feof(lf->f))
        return NULL;
    *size = fread(lf->buff, 1, sizeof lf->buff, lf->f);
    return lf->buff;
}

int main(void)
{
    struct lf l = {0, stdin, {0}};
    size_t n;
    while (getF(&l, &n))
        fwrite(l.buff, 1, n, stdout);
    return 0;
}
