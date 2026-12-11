/* 32-bit ARM, Thumb (change 376): what running the functions side by
   side found the decompiled code doing wrong. */
#include <stdio.h>
#include <signal.h>

typedef void (*hook_fn)(int);
extern void set_hook(hook_fn f, int mask);

static void on_signal(int i)
{
    signal(i, SIG_DFL);
    puts("interrupted");
}

/* A pointer to a Thumb function (its address with the low bit set). */
void install(int mask)
{
    set_hook(on_signal, mask);
}

/* A call to an import from Thumb code (`blx fflush@plt+4`). */
void message(const char *name, const char *msg)
{
    if (name) {
        fprintf(stderr, "%s: ", name);
        fflush(stderr);
    }
    fprintf(stderr, "%s\n", msg);
    fflush(stderr);
}

/* `x == y` as `clz(x - y) >> 5`. */
int same(int *a, int *b)
{
    return a == b;
}

struct call { int *func; int n; };
extern void run(int *f, int n);

/* `ldrd r1, r2, [r1]`: the base among the registers loaded. */
void call_it(void *ud)
{
    struct call *c = ud;
    run(c->func, c->n);
}

static const char *const words[] = { "and", "break", "do", "else", "end", "false", "for", "function" };
extern char *intern(const char *s);

/* A table of pointers walked from just before it (`luaX_init`). */
int intern_all(void)
{
    for (int i = 0; i < 8; i++) {
        char *s = intern(words[i]);
        s[6] = (char)(i + 1);
    }
    return 0;
}


int main(int argc, char **argv)
{
    install(argc);
    message(argv[0], "hello");
    struct call c = { &argc, argc };
    call_it(&c);
    return same(&argc, (int *)argv) + intern_all();
}
