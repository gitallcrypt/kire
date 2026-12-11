// 03: strings: walking pointers, comparing, converting.
#include <stdio.h>
#include "bench.h"

NOINLINE unsigned my_strlen(const char *s)
{
    const char *p = s;
    while (*p)
        p++;
    return (unsigned)(p - s);
}

NOINLINE int my_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

NOINLINE const char *my_strchr(const char *s, int c)
{
    for (; *s; s++)
        if (*s == c)
            return s;
    return 0;
}

NOINLINE void to_upper(char *s)
{
    for (; *s; s++)
        if (*s >= 'a' && *s <= 'z')
            *s -= 32;
}

NOINLINE int count_words(const char *s)
{
    int n = 0, in = 0;
    for (; *s; s++) {
        if (*s == ' ' || *s == '\t' || *s == '\n')
            in = 0;
        else if (!in) {
            in = 1;
            n++;
        }
    }
    return n;
}

NOINLINE int my_atoi(const char *s)
{
    int sign = 1, v = 0;
    while (*s == ' ')
        s++;
    if (*s == '-') {
        sign = -1;
        s++;
    }
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (*s++ - '0');
    return sign * v;
}

NOINLINE void reverse_str(char *s)
{
    char *e = s + my_strlen(s);
    while (s < --e) {
        char t = *s;
        *s++ = *e;
        *e = t;
    }
}

int main(int argc, char **argv)
{
    char buf[64] = "hello world from the benchmark";
    const char *arg = argc > 1 ? argv[1] : " -1234";
    to_upper(buf);
    reverse_str(buf);
    const char *w = my_strchr(buf, 'W');
    printf("%s %u %d %d %d %ld\n", buf, my_strlen(buf), my_strcmp(buf, arg), count_words("a bb  ccc\tdd"), my_atoi(arg),
           w ? (long)(w - buf) : -1L);
    return 0;
}
