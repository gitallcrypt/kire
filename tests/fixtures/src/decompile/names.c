/* names: parameters and variables named without debug information
   (changes 932-934). By what the callers pass: `remember`'s first
   parameter, the FILE* both callers have from fopen. By use: `grid`'s
   loop counters and the bounds they are compared with, `apply`'s
   function called through. By type: a string, a double. */
#include <stdio.h>
#include <stddef.h>

void *g_last;

__attribute__((noinline)) static int remember(void *h, int k) {
    g_last = h;
    return k + 1;
}

__attribute__((noinline)) int open_one(const char *path) {
    FILE *fp = fopen(path, "r");
    int r = remember(fp, 1);
    if (fp)
        fclose(fp);
    return r;
}

__attribute__((noinline)) int open_two(const char *path) {
    FILE *fp = fopen(path, "rb");
    int r = remember(fp, 2);
    if (fp)
        fclose(fp);
    return r;
}

__attribute__((noinline)) int grid(int *g, int w, int h) {
    int t = 0;
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
            t += g[y * w + x] * x;
    return t;
}

__attribute__((noinline)) int apply(int (*cb)(int), int v) { return cb(v) + 1; }

__attribute__((noinline)) size_t count_char(const char *str, int c) {
    size_t k = 0;
    for (; *str; str++)
        k += *str == c;
    return k;
}

__attribute__((noinline)) double half(double v) { return v * 0.5 + 1.0; }

static int twice(int v) { return v * 2; }

int main(int argc, char **argv) {
    int a[4] = {1, 2, 3, 4};
    int r = open_one(argv[0]) + open_two(argv[0]);
    r += grid(a, 2, argc);
    r += apply(twice, argc);
    r += (int)count_char(argv[0], 'a');
    r += (int)half((double)argc);
    return r;
}
