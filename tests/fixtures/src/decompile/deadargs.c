/* A call to a function clang dropped a parameter from (dead-argument
   elimination: the debug information still lists it, with no location),
   made after another call: nothing is passed for it. */
#include <stdio.h>
#include <termios.h>
#include <unistd.h>

static struct termios saved;

static void __attribute__((noinline)) restore(const struct termios *p)
{
    tcsetattr(0, TCSANOW, &saved);
}

void gotsig(int sig)
{
    putchar('\n');
    restore(&saved);
    _exit(1);
}

int main(void)
{
    gotsig(0);
}
