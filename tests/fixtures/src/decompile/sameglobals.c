/* One program of several, as BusyBox is: each source file's `struct
 * globals` is its own, read through one `ptr_to_globals` (change 978). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct globals;
extern struct globals *ptr_to_globals;
struct globals {
    int piomode;
    int readahead;
    char *device;
};
static char room[400];

NI int disk(int n)
{
    ptr_to_globals->piomode = n;
    ptr_to_globals->device = room + n;
    return ptr_to_globals->readahead;
}

int mail(char *user);
int lines(int n);
void *other(void);

int main(int argc, char **argv)
{
    ptr_to_globals = (void *)(room + 32);
    printf("%d %d %d %d\n", disk(argc), mail(argv[0]), lines(argc), other() != 0);
    return 0;
}
