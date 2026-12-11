/* An `int` on the stack in the upper half of the slot `push rax` makes to
 * keep the stack aligned (clang -O2, stripped), its address passed: the
 * `int` is a variable of its own, not bytes of the pushed slot. */
#include <sys/socket.h>
__attribute__((noinline)) int set_one(int fd, int level, int opt)
{
    int one = 1;
    return setsockopt(fd, level, opt, &one, sizeof(one));
}
int main(int c, char **v) { (void)v; return set_one(c, 1, 2); }
