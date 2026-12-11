/* errno and library results compared with constants: shown by name
   (`errno == EINTR`, `case ENOENT:`, `errno = 0`). */
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) long read_all(int fd, char *buf, long n) {
    long got = 0;
    while (got < n) {
        long r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            break;
        got += r;
    }
    return got;
}
__attribute__((noinline)) const char *why(void) {
    switch (errno) {
    case ENOENT: return "missing";
    case EACCES: return "denied";
    case EAGAIN: return "again";
    case EEXIST: return "exists";
    default: return "other";
    }
}
__attribute__((noinline)) long parse(const char *s) {
    errno = 0;
    long v = strtol(s, 0, 10);
    if (errno == ERANGE)
        return -1;
    return v;
}
int main(int argc, char **argv) {
    char b[16];
    return (int)read_all(0, b, 16) + why()[0] + (int)parse(argv[argc - 1]);
}
