/* A table of 3-byte strings indexed (`"* " + i * 3`) (gcc -O2, stripped):
 * in C that compiles, the binary's bytes, which go on past the first
 * string's end. */
#include <stdio.h>
static const char marks[][3] = { "* ", "< ", "> " };
__attribute__((noinline)) void mark(int i)
{
    if ((unsigned)i <= 2)
        fwrite(marks[i], 2, 1, stdout);
}
int main(int c, char **v)
{
    (void)v;
    mark(c);
    return 0;
}
