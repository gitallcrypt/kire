/* pair64: 64-bit parameters in pairs of registers without debug
   information (32-bit ARM's r2:r3, MIPS's a2:a3 with a1 left as padding;
   SQLite's sqlite3DbMallocZero(db, u64 n), Lua's lua_pushinteger): one
   parameter each, and one argument in each call (change 399). push64:
   the pair after a register the code never reads, stored as one 8-byte
   number (Lua's lua_pushinteger, `L->top->value = n`; change 757).
   set_op: a register never read and two numbers stored next to each other
   that are two parameters. readat: a 64-bit parameter after three, on the
   stack with the fourth register left (SQLite's `xRead(file, buf, amt,
   iOfst)`): all four registers parameters, so that its C reads it where
   the code does (change 763). Built, never run. */
typedef unsigned long long u64;

struct pool { char *base; unsigned used; unsigned limit; int fails; };
struct pool heap;

__attribute__((noinline)) void *grab(u64 n)
{
    if (n - 1 >= 0x7ffffeffULL)
        return 0;
    if (heap.used + (unsigned)n > heap.limit) {
        heap.fails++;
        return 0;
    }
    heap.used += (unsigned)n;
    return heap.base + heap.used - (unsigned)n;
}

__attribute__((noinline)) void *pool_grab(struct pool *p, u64 n)
{
    if (p == 0)
        return grab(n);
    if (n > p->limit - p->used) {
        p->fails++;
        return 0;
    }
    p->used += (unsigned)n;
    return p->base + p->used - (unsigned)n;
}

__attribute__((noinline)) void *pool_zero(struct pool *p, u64 n)
{
    char *r = pool_grab(p, n);
    if (r)
        __builtin_memset(r, 0, (unsigned)n);
    return r;
}

struct cell { u64 v; int tag; int pad; };
struct stack { struct cell *top; };

__attribute__((noinline)) void push64(struct stack *s, u64 n)
{
    struct cell *c = s->top;
    c->v = n;
    c->tag = 3;
    s->top = c + 1;
}

struct op { int code; int p1; int p2; };

__attribute__((noinline)) void set_op(struct op *o, int code, int p1, int p2)
{
    (void)code;
    o->p1 = p1;
    o->p2 = p2;
}

__attribute__((noinline)) int readat(struct pool *p, char *buf, int amt, u64 off)
{
    if (off + (unsigned)amt > p->limit)
        return 1;
    __builtin_memcpy(buf, p->base + (unsigned)off, amt);
    return 0;
}

int main(int argc, char **argv)
{
    struct cell cells[2];
    struct stack st = { cells };
    struct op o;
    push64(&st, (u64)argc);
    set_op(&o, 0, argc, argc + 5);
    struct pool p = { argv[0], 0, 64, 0 };
    char *a = pool_zero(&p, 16);
    char *b = pool_zero(0, (u64)argc * 8);
    return (a != 0) + (b != 0) + o.p2 + (int)cells[0].v + readat(&p, argv[1], argc, (u64)argc << 33);
}
