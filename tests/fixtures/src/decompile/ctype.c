/* ctype.c: glibc's <ctype.h> macros, which read tables through
   __ctype_b_loc() and __ctype_tolower_loc(); and a pointer returned
   through a choice of two (`f ? f + 1 : s`). */
#include <ctype.h>
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) int letters(const char *s)
{
    int n = 0;
    for (; *s; s++)
        if (isalpha((unsigned char)*s))
            n++;
    return n;
}

__attribute__((noinline)) int lower_first(const char *s) { return tolower((unsigned char)s[0]); }

int main(int argc, char **argv) { return letters(argv[0]) + lower_first(argv[0]) + argc; }

__attribute__((noinline)) char *base_name(char *s)
{
    char *f = strrchr(s, '/');
    return f ? f + 1 : s;
}
