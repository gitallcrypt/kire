/* Functions with calls (ones a compiler leaves as they are: putchar
   becomes putc at -O2), to show alike or not with a solver (change 591:
   calls compared in lockstep). */
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline)) int show(int x)
{
    close(3 + (x & 7));
    return dup(10) + x;
}

/* The same calls, the other way round: differs. */
__attribute__((noinline)) int show_swapped(int x)
{
    int r = dup(10);
    close(3 + (x & 7));
    return r + x;
}

/* Another argument: differs. */
__attribute__((noinline)) int show_other(int x)
{
    close(3 + (x & 3));
    return dup(10) + x;
}

/* A call on one path only. */
__attribute__((noinline)) int maybe(int x)
{
    if (x > 10)
        return puts("big");
    return x;
}

int main(int argc, char **argv)
{
    (void)argv;
    return show(argc) + show_swapped(argc) + show_other(argc) + maybe(argc);
}
