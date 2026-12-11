/* Variable-length arrays under stack clash protection (gcc
   -fstack-clash-protection): the stack taken a page at a time, each page
   touched, then the rest. */
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int fill(unsigned n, int c)
{
    char buf[n];
    memset(buf, c, n);
    return (int)write(1, buf, n);
}

__attribute__((noinline)) long two(unsigned n)
{
    long a[n];
    char b[n + 1];
    for (unsigned i = 0; i < n; i++)
        a[i] = i * 3;
    memset(b, 0, n + 1);
    b[0] = 1;
    long s = 0;
    for (unsigned i = 0; i < n; i++)
        s += a[i] + b[i];
    return s;
}

int main(int argc, char **argv)
{
    (void)argv;
    return fill((unsigned)argc, 'x') + (int)two((unsigned)argc);
}
