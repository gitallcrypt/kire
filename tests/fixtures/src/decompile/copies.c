/* copies.c: a copy of a named variable kept in another register across a
   call, text whose fields are separated by control characters, a
   parameter passed on to a function that passes it to the C library, and
   a struct's fields passed to the C library. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

__attribute__((noinline)) int tell(int x, int y) { return printf("%d %d\n", x, y); }

__attribute__((noinline)) int keep(FILE *f, int m)
{
    int fd = fileno(f);
    if (fd < 0 || fchmod(fd, m) != 0)
        return -1;
    return tell(fd, m) + tell(m, fd);
}

__attribute__((noinline)) char *bearer(const char *user, const char *host, long port, const char *token)
{
    char *s = malloc(512);
    snprintf(s, 512, "n,a=%s,\001host=%s\001port=%ld\001auth=Bearer %s\001\001", user, host, port, token);
    return s;
}

__attribute__((noinline)) int opener(const char *p) { return open(p, O_RDONLY) + 1; }

__attribute__((noinline)) int twice(const char *q) { return opener(q) * opener(q + 1); }

int main(int argc, char **argv)
{
    puts(bearer(argv[0], "h", argc, "t"));
    return keep(stdout, argc) + twice(argv[1]);
}

/* A struct's fields passed to the C library: named after its parameters. */
struct conn { int pad; int fd; long len; char *data; };
__attribute__((noinline)) long flush_conn(struct conn *c)
{
    long n = write(c->fd, c->data, c->len);
    close(c->fd);
    return n + c->pad;
}
