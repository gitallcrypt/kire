// clang's code for a program at a fixed address, position-independent
// objects: its own functions and data through the GOT, whose entries have
// no relocation left (change 1036).
typedef void *(*alloc_fn)(void *, long);
struct stream { alloc_fn zalloc; void *opaque; int *count; };
int calls;
__attribute__((noinline)) void *z_alloc(void *m, long n) { calls++; return n > 8 ? m : 0; }
__attribute__((noinline)) int run(struct stream *s) { return s->zalloc(s->opaque, 9) != 0; }
__attribute__((noinline)) int unpack(void *memory) {
    struct stream s;
    s.zalloc = z_alloc;
    s.opaque = memory;
    s.count = &calls;
    return run(&s);
}
void _start(void) { unpack(&calls); for (;;) ; }
