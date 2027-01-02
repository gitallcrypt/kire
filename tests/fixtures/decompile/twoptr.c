/* Two pointers stored at once through a vector register, which is left
   holding them: no result (tests/db.rs, change 1080).
     gcc -O2 -fPIC -shared -s -Wl,--build-id=none -o twoptr twoptr.c */
struct iter { char *at, *first, *last, **node; };
struct deque { struct iter start, finish; };
void next(struct deque *d, char **node) {
    char *p = node[1];
    d->finish.at = p;
    d->finish.first = p;
}
void ends(struct deque *d, char **node) {
    char *p = node[1];
    d->finish.last = p + 512;
    d->finish.node = node + 1;
}
double gives(double *d) { return d[0] * d[1]; }
