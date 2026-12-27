/* The struct only declared. */
struct globals;
struct globals *ptr_to_globals;

__attribute__((noinline)) void *other(void)
{
    __asm__ volatile("");
    return *(void **)((char *)ptr_to_globals + 8);
}

typedef struct globals2 {
    int cur;
    struct { int a, b; } at;
} globals2;
static globals2 text;

__attribute__((noinline)) int lines(int n)
{
    text.cur += n;
    text.at.b = n;
    return text.cur;
}
