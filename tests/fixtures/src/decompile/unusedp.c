/* unusedp: a function whose last parameter its code never reads
   (`open_sock(domain, type, proto, options)`, options unread), called
   from three places setting all four (weak, so the compiler keeps them):
   it takes four (change 415). Built,
   never run. */
struct sock { int fd, domain, type, proto; };
static struct sock socks[8];
__attribute__((noinline, weak)) int open_sock(int domain, int type, int proto, int options)
{
    struct sock* s = &socks[(domain + type) & 7];
    s->domain = domain;
    s->type = type;
    s->proto = proto;
    return s->fd;
}
__attribute__((noinline)) int use_a(int k) { return open_sock(2, 1, k, 0) + 1; }
__attribute__((noinline)) int use_b(int k) { return open_sock(10, 2, 17, k) * 2; }
__attribute__((noinline)) int use_c(int k) { return open_sock(k, 1, 6, 4) - 3; }
int main(int argc, char** argv)
{
    (void)argv;
    return use_a(argc) + use_b(argc) + use_c(argc);
}
