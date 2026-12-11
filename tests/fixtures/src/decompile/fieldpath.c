/* fieldpath: a struct reached only through a field of another (an
   outer's pointer to an inner one): read and written there. */
struct inner { int a; int b; };
struct outer { long x; struct inner *in; };
__attribute__((noinline)) int get_b(struct outer *o) { return o->in->b + (int)o->x; }
__attribute__((noinline)) void set_a(struct outer *o, int v) { o->in->a = v; o->x++; }
int main(int argc, char **argv) {
    struct inner i = {argc, 2};
    struct outer o = {argc, &i};
    set_a(&o, argc);
    return get_b(&o) + (argv[0][0] == 0);
}
