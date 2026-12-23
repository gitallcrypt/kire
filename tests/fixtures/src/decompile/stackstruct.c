/* Structs of over 16 bytes passed by value on x86-64 System V: copied to
   the stack (change 968); one of 16 too, when the
   registers left don't hold it (change 969: `h1`'s last, and `h2`'s, where
   its own came, passed on by a jump). One contains the other, so gcc copies them with
   overlapping 16-byte moves. And one of 16 returned in two registers of
   which one is read. gcc -O2 -g -fno-inline */
#include <stddef.h>
typedef struct { unsigned w, c, h, s, m, t, st; } inner;
typedef struct { inner c; struct { int x, y, z; } f; } outer;
typedef struct { unsigned char kind, flags; unsigned short off; int size; size_t n; } val;
typedef struct { unsigned a, b; } two;
int calls;
inner adjust(inner c, size_t src, size_t dict) { calls++; if (src < 512) c.w = 9; if (dict > c.w) c.h = c.w + 1; if (c.c > c.w) c.c = c.w; return c; }
size_t check(inner c) { calls++; if (c.w < 10 || c.w > 31) return -42; if (c.h > 30) return -42; return 0; }
size_t run(outer *out, outer in, size_t n) { size_t e = check(in.c); if (e) return e; in.c = adjust(in.c, n, 100); *out = in; return in.f.x + in.c.w; }
val mk(int k) { val v = {k, 0, 0, k, 0}; calls++; return v; }
val add(val a, val b) { val r = mk(3); r.n = a.n + b.n; r.size = a.size + b.size; return r; }
two mk2(unsigned a, unsigned b) { two t = {a * 3, b + 1}; calls++; return t; }
unsigned use2(two t, unsigned k) { calls++; return t.a * k + t.b; }
unsigned chain2(unsigned a, unsigned b) { two t = mk2(a, b); if (t.a > t.b) t = mk2(t.b, t.a); return use2(t, 5); }
val copy(val v) { calls++; return v; }
val get(val a, val b) { calls++; return a.size > b.size ? a : b; }
int kindof(val v) { calls++; return v.kind & 15; }
void drop(val v) { calls += v.size; }
val h1(void *st, val in, val a, val b) { drop(in); if (kindof(a) != 3) { drop(b); return copy(a); } val r = mk(kindof(b)); drop(a); drop(b); return r; }
val h2(void *st, val v, val p, val q) { if (kindof(q) == 0) { drop(p); return v; } drop(q); return h1(st, copy(v), get(v, p), mk(7)); }
int main(int argc, char **argv) { outer o = {{argc, 2, 3, 4, 5, 6, 7}, {1, 2, 3}}, p; val v = mk(argc); return run(&p, o, argc) + add(v, h2(argv, v, v, v)).size + chain2(argc, 2); }
