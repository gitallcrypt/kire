/* Stack arguments stored away from the call: 32-bit ARM's conditional
   instructions splitting the block between the store and the call
   (change 783), and clang x86-64's `push rax` slot taking the seventh
   argument (change 784). */
__attribute__((noinline)) int take5(int a, int b, int c, int d, int e)
{
    return a + b * 2 + c * 3 + d * 4 + e * 5;
}

__attribute__((noinline)) int take7(void *a, int b, const char *c, int d, int e, void *f, int g)
{
    return (a != 0) + b + (c != 0) + d + e + (f != 0) + g * 7;
}

int loop5(int n, int base, int x, int y, int v)
{
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (i < n - 1) {
            s += take5(v, 53, base + i, x, base * 2 + i);
        } else {
            s += take5(v, 54, base + i, y, base * 2 + i);
        }
    }
    return s;
}

int call7(void **ctx, void *seed, int len)
{
    return take7(ctx, ctx[6] == 0, "seed", 2048, 0x1002, seed, len);
}

int main(int argc, char **argv)
{
    return loop5(argc, 3, 4, 5, argc * 3) + call7((void **)argv, argv, argc);
}
