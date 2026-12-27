/* Changes 984 to 987: several bit fields at once, a callback's `void *`,
   flags read once and tested several times, structs zeroed and copied. */
#define NI __attribute__((noinline))
struct auth { long want; char pad[4]; unsigned done : 1; unsigned multipass : 1; unsigned iestyle : 1; unsigned level : 3; };
struct transfer { long id; int count; char *name; struct auth host; };

NI int say(const char *s) { __asm__ volatile("" : : "r"(s) : "memory"); return s[0]; }
NI int either(struct auth *a) { if (a->done || a->iestyle) return say("either"); return 0; }
NI int both(struct auth *a) { if (a->done && !a->multipass) return say("both"); return 1; }
NI void reset(struct auth *a) { a->done = 0; a->iestyle = 0; say("reset"); }
NI int several(struct auth *a, int n)
{
    if (a->done)
        n += 3;
    if (a->multipass)
        n *= n;
    if (a->iestyle)
        n -= 7;
    return n;
}
NI unsigned level(struct auth *a) { return a->level; }
NI long write_cb(char *buffer, long n, void *userdata)
{
    struct transfer *per = userdata;
    if (!per->name)
        return 0;
    per->count += n;
    say(buffer);
    per->host.want = per->id;
    return per->count;
}

struct term { int flags[4]; char chars[32]; int speed, last; };
struct screen { long id; struct term now, saved; char line[64]; };
NI void save(struct screen *s) { s->saved = s->now; say("saved"); }
NI void clear(struct screen *s) { __builtin_memset(s->line, 0, sizeof s->line); s->id = 0; say("clear"); }
NI int local(struct screen *s) { struct term t = s->now; t.flags[1] = 3; say(t.chars); say((char *)&t); return t.flags[0] + t.last; }

int main(int argc, char **argv)
{
    static struct transfer t;
    t.name = argv[0]; t.host.done = argc; t.host.level = argc;
    int n = either(&t.host) + both(&t.host) + several(&t.host, argc) + level(&t.host);
    static struct screen s;
    reset(&t.host);
    save(&s); clear(&s); n += local(&s);
    return n + (int)write_cb("x", 3, &t);
}
