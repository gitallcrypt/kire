/* A function that ends in a jump to `free` on one path and a jump through
 * a hook on the other (OpenSSL's `CRYPTO_free`), and a caller that reads
 * a result it doesn't give (through a cast, as another unit might
 * declare it): void, as the jump to `free` says (change 705; gcc -O2,
 * stripped). */
#include <stdio.h>
#include <stdlib.h>
#define NI __attribute__((noinline))

typedef void (*free_fn)(void *, const char *, int);
NI void my_free(void *p, const char *file, int line);
free_fn hook = my_free;
volatile free_fn release = my_free;

NI void my_free(void *p, const char *file, int line)
{
    if (hook != my_free) {
        hook(p, file, line);
        return;
    }
    free(p);
}

NI int wrongly(void *p)
{
    return ((int (*)(void *, const char *, int))my_free)(p, "tailvoid.c", 2) + 1;
}

int main(int argc, char **argv)
{
    void *p = malloc(argc + 8);
    release(p, "tailvoid.c", 1);
    printf("%d %d\n", argc, wrongly(malloc(4)));
    return 0;
}
