/* difftest on MSVC's code (x64, /O2, the static CRT): the stack
 * protector (/GS), __chkstk for a big frame, a jump table, doubles from
 * memory constants, the C library, globals. Built by the compile server:
 * cl /O2 /Zi /MT msvcdt.c */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int counter;
static const char *names[] = {"zero", "one", "two", "three", "four", "five", "six"};
double scale = 1.5;

__declspec(noinline) int guarded(const char *s, int n)
{
    char buf[64];
    int k = (int)strlen(s);
    if (k > 60)
        k = 60;
    memcpy(buf, s, k);
    buf[k] = 0;
    for (int i = 0; i < k; i++)
        buf[i] = (char)(buf[i] ^ n);
    counter += buf[0];
    return buf[k / 2] + k;
}

__declspec(noinline) int big_frame(int n)
{
    int a[3000];
    for (int i = 0; i < 3000; i++)
        a[i] = i * n;
    return a[n & 2047] + a[2999];
}

__declspec(noinline) const char *pick(int i)
{
    switch (i) {
    case 0: return names[0];
    case 1: counter++; return names[1];
    case 2: return names[2];
    case 3: counter += 3; return names[3];
    case 4: return names[4];
    case 5: counter -= 5; return names[5];
    case 6: return names[6];
    default: return "many";
    }
}

__declspec(noinline) double mix(double x, int k)
{
    double r = x * scale + 0.25;
    if (k > 3)
        r = r / 3.0 - 7.125;
    return r * (double)k;
}

__declspec(noinline) int sum_list(const int *p, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += p[i] > 100 ? 100 : p[i];
    return s;
}

int main(int argc, char **argv)
{
    int v[4] = {1, 200, 3, argc};
    printf("%d %d %s %f %d\n", guarded(argc > 1 ? argv[1] : "hello", 3), big_frame(argc),
           pick(argc), mix(2.0, argc), sum_list(v, 4));
    return 0;
}
