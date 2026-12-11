/* Functions looked up by name with dlsym and kept in globals (ELF): the
   decompiler names each global after the function and calls through it
   with that function's prototype. `p_puts` is also set to a function of
   the program's own, so it stays a variable. `load_fn` wraps dlsym (as
   SDL_LoadFunction does): calls of it are lookups too. Built, never run. */
#include <dlfcn.h>
#include <stdio.h>

static double (*p_cos)(double);
static double (*p_sin)(double);
int (*p_puts)(const char *);

static int no_puts(const char *s) { return s != 0; }

__attribute__((noinline)) void *load_fn(void *handle, const char *name)
{
    void *p = dlsym(handle, name);
    if (!p)
        fprintf(stderr, "can't load %s\n", name);
    return p;
}

__attribute__((noinline)) int resolve(void)
{
    void *m = dlopen("libm.so.6", RTLD_NOW);
    p_cos = (double (*)(double))dlsym(m, "cos");
    p_sin = (double (*)(double))load_fn(m, "sin");
    p_puts = (int (*)(const char *))dlsym(RTLD_DEFAULT, "puts");
    if (!p_puts)
        p_puts = no_puts;
    return p_cos != 0;
}

__attribute__((noinline)) double wave(double x)
{
    return p_cos(x) * 2.0;
}

__attribute__((noinline)) double wave2(double x)
{
    return p_sin(x) * 3.0;
}

__attribute__((noinline)) int say(const char *s)
{
    return p_puts(s);
}

__attribute__((noinline)) void unresolve(void) { p_cos = 0; }

int main(int argc, char **argv)
{
    if (!resolve())
        return 1;
    say(argv[0]);
    unresolve();
    return (int)(wave(argc) + wave2(argc));
}
