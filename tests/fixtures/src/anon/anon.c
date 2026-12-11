#include <stdint.h>
struct S { int kind; union { int i; float f; }; int mid; union { long l; double d; }; struct { short a, b; }; };
__attribute__((noinline)) long get(struct S *s) { return s->i + s->l + s->b + s->mid; }
__attribute__((noinline)) void set(struct S *s, double d) { s->d = d; s->f = 1.5f; }
int main(int argc, char **argv) { struct S s = {0}; set(&s, argc); return (int)get(&s); }
union U { struct { uint32_t lo, hi; }; uint64_t all; };
struct T { int n; union { struct { int x, y; }; struct { unsigned a:4, b:4; }; long z; }; };
__attribute__((noinline)) uint64_t f(union U *u) { return u->hi + u->lo; }
__attribute__((noinline)) long g(struct T *t) { return t->x + t->y + t->z; }
long use_all(void) { union U u = {0}; struct T t = {0}; return f(&u) + g(&t); }
