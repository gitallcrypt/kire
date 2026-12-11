// loops: small functions for the decompiler tests (built by build.sh):
// loops, a switch with a jump table, conditions, floating point, calls.
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
int _fltused;
#else
#define NOINLINE __attribute__((noinline))
#endif

int counter;

struct point {
    int x, y;
};

NOINLINE int sum(const int *a, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return s;
}

NOINLINE int classify(int v)
{
    switch (v) {
    case 0: counter += 3; break;
    case 1: counter ^= 7; break;
    case 2: counter -= 11; break;
    case 3: counter *= 5; break;
    case 4: counter = 0; break;
    case 5: counter |= 64; break;
    case 6: counter <<= 2; break;
    default: return -1;
    }
    return counter;
}

NOINLINE int dist(const struct point *p)
{
    if (p->x > p->y)
        return p->x - p->y;
    return p->y - p->x;
}

NOINLINE unsigned hash(const char *s)
{
    unsigned h = 5381;
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h;
}

NOINLINE double avg(const double *v, int n)
{
    double t = 0;
    for (int i = 0; i < n; i++)
        t += v[i];
    return n ? t / n : 0;
}

NOINLINE int both(int a, int b)
{
    if (a > 0 && b > 0)
        return a + b;
    if (a < 0 || b < 0)
        return -1;
    return 0;
}

#ifdef _MSC_VER
int entry(void)
#else
int main(void)
#endif
{
    int a[4] = {1, 2, 3, 4};
    struct point p = {3, 9};
    double d[2] = {1.5, 2.5};
    counter += sum(a, 4) + classify(counter) + dist(&p) + (int)hash("abc") + (int)avg(d, 2) + both(1, 2);
    return counter;
}
