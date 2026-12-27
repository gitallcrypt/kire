/* Change 980: bit fields of a known struct. */
#define NI __attribute__((noinline))
struct set { char name[8]; unsigned verbose : 1; unsigned quiet : 1; unsigned level : 3; unsigned : 2; unsigned reuse : 1;
             unsigned wide : 11; unsigned last : 1; int port; };
struct easy { long id; struct set set; struct set *defaults; };
struct easy all[4];

NI int say(const char *s) { __asm__ volatile("" : : "r"(s) : "memory"); return s[0]; }
NI int tested(struct easy *data)
{
    int n = 0;
    if (data->set.verbose)
        n = say("verbose");
    if (!data->set.reuse)
        n += say("fresh");
    if (data->defaults->last)
        n += say("last");
    if (data->set.level)
        n += say("level");
    return n;
}
NI unsigned read(struct easy *data) { return data->set.level * 100 + data->defaults->wide; }
NI int flag(struct easy *data) { return data->set.quiet; }
NI void change(struct easy *data) { data->set.verbose = 1; data->set.port = 80; say("x"); data->set.reuse = 0; say("y"); data->defaults->level = 0; }
NI void copied(struct easy *data, int on) { data->set.quiet = on; say("z"); data->set.level = on; }
NI int global(int i) { if (all[i].set.verbose) return say("g"); all[2].set.reuse = 1; return 0; }

/* A field is an `int` in C, whatever register it was in. */
struct wide { unsigned long low : 40; unsigned long up : 3; unsigned long rest : 21; int port; };
/* Bits that start at the next byte, with room left in this one. */
struct bytes { unsigned char a : 5; unsigned char b : 4; unsigned char c : 3; unsigned d : 1; unsigned : 0; unsigned e : 2; };
NI void apart(struct bytes *s) { s->b = 0; s->e = 3; say("apart"); s->c = 7; s->d = 1; }
NI unsigned long high(struct easy *data, struct wide *w) { return ((unsigned long)data->set.level << 41) + ((unsigned long)w->up << 33); }
NI int below(struct easy *data, int n) { return (unsigned)data->set.level < (unsigned)n ? 1 : 2; }

int main(int argc, char **argv)
{
    struct easy *e = &all[1];
    e->defaults = &all[3].set;
    e->defaults->last = argc;
    change(e);
    copied(e, argc);
    static struct wide w = { 1, 5, 2, 3 };
    static struct bytes s;
    apart(&s);
    if (((unsigned char *)&s)[1] != 0xf0 || high(e, &w) != ((unsigned long)e->set.level << 41) + (5ul << 33) || below(e, -1) != 1)
        return 77;
    return tested(e) + read(e) + flag(e) + global(argc);
}
