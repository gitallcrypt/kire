/* A method called with this in ecx (__thiscall, as MSVC's member
   functions) working on a state whose field is an enum: what the
   declarations given by hand say of them (`__thiscall` in a prototype,
   the enum's enumerators) is to be used. Built without the
   declarations' names in the binary (no debug information). */
enum mode { HEAD = 0, FLAGS = 1, TIME = 2, DONE = 13 };

struct state {
    int total;
    enum mode mode;
    int count;
};

struct loader {
    int pad;
    struct state *st;
};

__declspec(noinline) int __thiscall loader_step(struct loader *self, int n) {
    struct state *s = self->st;
    switch (s->mode) {
    case HEAD:
        s->mode = FLAGS;
        s->count = n;
        break;
    case FLAGS:
        s->total += n;
        s->mode = TIME;
        break;
    case TIME:
        if (s->total > 100)
            s->mode = DONE;
        break;
    default:
        return -1;
    }
    return s->mode == DONE;
}

static struct state g_state;
static struct loader g_loader = { 7, &g_state };

int entry(void) {
    int r = 0;
    for (int i = 0; i < 10 && !r; i++)
        r = loader_step(&g_loader, i * 30);
    return r;
}
