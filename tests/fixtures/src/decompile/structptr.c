/* A struct of one pointer passed by value and used as the pointer (C++'s
 * wrapper classes: MSVC's `__crt_stdio_stream`, iterators), and a number
 * passed as a struct of 8 bytes (change 925). */
struct handle { char *p; };
typedef struct box { long v; } box;

__attribute__((noinline)) int peek(char *q) { return q[1]; }

__attribute__((noinline)) int first(struct handle h)
{
    h.p[0] = 7;
    return peek(h.p) + h.p[2];
}

__attribute__((noinline)) long unbox(box b) { return b.v * 3; }

__attribute__((noinline)) long twice(long x)
{
    box b = { x + 1 };
    return unbox(b);
}

int main(int argc, char **argv)
{
    char buf[8] = "abcdefg";
    struct handle h = { buf };
    (void)argv;
    return first(h) + (int)twice(argc);
}
