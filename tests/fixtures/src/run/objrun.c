/* objrun.c: functions run from an object file (`--run`, change 370),
   without a project: arrays, a static table and a global, a struct
   through pointers, library calls (strlen, malloc: the emulator's
   stand-ins), doubles. No headers, so every compiler here builds it. */
typedef __SIZE_TYPE__ size_t;
size_t strlen(const char *);
void *malloc(size_t);
struct pt { int x, y; };
static int table[4] = {10, 20, 30, 40};
int counter;
int sum(int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
int lookup(int i) { counter++; return table[i & 3]; }
long dist2(struct pt *p, struct pt *q) { long dx = p->x - q->x, dy = p->y - q->y; return dx * dx + dy * dy; }
char *dup_upper(const char *s)
{
    size_t n = strlen(s);
    char *r = malloc(n + 1);
    for (size_t i = 0; i <= n; i++)
        r[i] = (s[i] >= 'a' && s[i] <= 'z') ? s[i] - 32 : s[i];
    return r;
}
double avg(double *v, int n) { double t = 0; for (int i = 0; i < n; i++) t += v[i]; return t / n; }
