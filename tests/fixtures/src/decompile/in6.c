/* glibc's `struct in6_addr` from the debug information (its member a
 * union, `__in6_u`; `s6_addr` a macro): the decompiled code names the
 * debug information's members, not the built-in C library's `s6_addr`
 * (change 752) (gcc -O2 -g -fno-stack-protector -fcf-protection=none). */
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#define NI __attribute__((noinline))

NI int mapped_v4(const struct sockaddr_in6 *sin6)
{
    return sin6->sin6_addr.s6_addr[10] == 0xff && sin6->sin6_addr.s6_addr[11] == 0xff;
}

int main(int argc, char **argv)
{
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_addr.s6_addr[10] = 0xff;
    a.sin6_addr.s6_addr[11] = (unsigned char)(argc * 0xff);
    (void)argv;
    printf("%d\n", mapped_v4(&a));
    return 0;
}
