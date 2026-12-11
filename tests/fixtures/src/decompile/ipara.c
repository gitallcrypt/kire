/* GCC's -fipa-ra: values kept in r9-r11 across a call to a local function
   that doesn't change them, its copy done with rep movsq. */
#include <string.h>
struct addr { int family; unsigned len; char buf[128]; };
struct info { int family; unsigned len; const char *data; };
static void __attribute__((noinline)) assign(struct addr *a, const struct info *ai, int transport)
{
    a->family = ai->family + transport;
    a->len = ai->len > sizeof a->buf ? sizeof a->buf : ai->len;
    memcpy(a->buf, ai->data, a->len);
}
static int __attribute__((noinline)) sopen(void *data, struct addr *a, int *fd)
{
    *fd = a->family + a->len;
    return data != 0;
}
int socket_open2(void *data, const struct info *ai, struct addr *addr, int transport, int *fd)
{
    struct addr dummy;
    if (!addr)
        addr = &dummy;
    assign(addr, ai, transport);
    return sopen(data, addr, fd);
}
int main(void) { int fd; struct info i = {1, 2, "ab"}; return socket_open2(&fd, &i, 0, 3, &fd); }
