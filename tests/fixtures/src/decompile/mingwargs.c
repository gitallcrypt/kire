/* MinGW (change 970): `__main`, which gcc calls first in `main`; a struct
   whose first bytes read as the text "5"; and a stack argument of a call
   that is a jump, a pointer where an enum came. x86_64-w64-mingw32-gcc
   -O2 -g -fno-inline -nostdlib -e main (so with a `__main` of its own) */
typedef struct { int nbits, emin, emax, r, s; } fpi;
typedef enum { EA, EB, EC } ev;
typedef struct { long long v; unsigned char t; } tv;
int g;
void __main(void) { g++; }
int use(const char *s, char **e, fpi *f, int *x) { g++; *x = f->emin; return s[0] + f->emax; }
int text(const char *s, char **e) { static fpi f = {53, -1074, 971, 1, 0}; int x; int k = use(s, e, &f, &x); if (k & 1) f.r = 2; return k + x; }
void res(tv *l, tv *t, tv *a, tv *b, tv *r) { g += l->t; r->v = a->v + b->v + t->v; }
tv *method(tv *l, tv *a, ev e) { g++; return a + e; }
void bad(tv *l, ev e) { g += e * 2 + l->t; }
void tryboth(tv *l, tv *a, tv *b, tv *r, ev e) { tv *t = method(l, a, e); if (!(t->t & 15)) { t = method(l, b, e); if (!(t->t & 15)) { bad(l, e); return; } } res(l, t, a, b, r); }
int main(int c, char **v) { tv t[9] = {{c, 3}, {4, 5}}; char *e; tryboth(t, t + 1, t + 2, t + 3, c); return text(v[0], &e) + (int)t[3].v + g; }
