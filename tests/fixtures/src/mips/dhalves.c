/* A double computed in the FPU and passed in a2:a3, moved out with
   mfc1 (low word) and mfhc1 (high word): both words are the double's
   (change 775), not the single $f0 holding the integer moved in before
   the conversion, as Lua's os_clock passes clock() / 1e6. */
struct box { double v; };

__attribute__((noinline)) void put(struct box *b, double d)
{
    b->v = d;
}

void scale(struct box *b, int x)
{
    put(b, x / 1000000.0);
}

int main(int argc, char **argv)
{
    struct box b;
    (void)argv;
    scale(&b, argc);
    return (int)b.v;
}
