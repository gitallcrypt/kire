/* A struct on the stack zeroed 16 bytes at a time, a member inside the
 * first 16 written, then the whole copied out (gcc -O2, stripped): the
 * member's write is to the bytes the copy reads. */
struct mem { long a; short flags; short pad; int n; long b; long c; long d; long e; };
__attribute__((noinline)) void fill(struct mem *m, long v) { m->n += (int)v; }
__attribute__((noinline)) void fin(struct mem *out, long v)
{
    struct mem m = { 0 };
    m.flags = 1;
    m.b = v;
    fill(&m, v);
    *out = m;
}
int main(int c, char **v) { struct mem o; (void)v; fin(&o, c); return o.flags + o.n; }
