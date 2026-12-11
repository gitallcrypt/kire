/* 32-bit ARM (change 381): a conditional compare (`cmp; cmpls; beq`), a
   table of the C library's functions in writable data that the program
   can change (SQLite's `aSyscall`), a 64-bit parameter on the stack;
   `cmn` with a constant (384). */
#include <string.h>
#include <stdio.h>
#include <unistd.h>
struct syscall { const char *name; void *current; void *standard; };
static struct syscall table[] = {
    { "write", (void *)write, 0 },
    { "close", (void *)close, 0 },
};
__attribute__((noinline)) int set_call(int i, void *f) { table[i].current = f; return 0; }
__attribute__((noinline)) int call_close(int fd)
{
    return ((int (*)(int))table[1].current)(fd);
}
__attribute__((noinline)) void chunk(char *out, const char *source, size_t srclen)
{
    const char *nl = strchr(source, '\n');
    memcpy(out, "[string \"", 9);
    out += 9;
    if (srclen <= 44 && nl == NULL) {
        memcpy(out, source, srclen);
        out += srclen;
    } else {
        size_t n = nl ? (size_t)(nl - source) : srclen;
        if (n > 45) n = 45;
        memcpy(out, source, n);
        out += n;
        memcpy(out, "...", 3);
        out += 3;
    }
    memcpy(out, "\"]", 3);
}
/* `sub r0, r0, #1; cmn r0, #3; movhi; movls` (change 384): an unsigned
   compare against a number near the top, `cmn` with a constant. */
__attribute__((noinline)) int mapped(void *p)
{
    return (unsigned long)p - 1 < (unsigned long)-2 ? 1 : 7;
}
/* (`n` after r0-r3: on the stack.) */
__attribute__((noinline)) long long mod3(int a, long long m, long long n)
{
    if (n == 0)
        return a;
    return m % n + a;
}
int main(int argc, char **argv)
{
    char buf[80];
    chunk(buf, argv[0], strlen(argv[0]));
    puts(buf);
    set_call(0, (void *)write);
    return mapped(argv[1]) + call_close(argc + 100) + (int)mod3(argc, argc * 7LL, argc + 2LL);
}
