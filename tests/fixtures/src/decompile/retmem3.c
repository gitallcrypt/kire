/* retmem3: structs returned through memory the caller gives, each passing
   its hidden pointer on to the next (`return getp_internal(...)`), the
   last storing them: the ones that only pass it on are of the struct the
   next returns (change 408). Built, never run. */
#include <stddef.h>
typedef struct { unsigned w, c, h, s, m, t; int strat; } P;
static const P table[4][4] = {
  {{19,12,13,1,6,1,1},{19,13,14,1,7,0,1},{20,15,16,1,6,0,1},{21,16,17,1,5,0,2}},
  {{18,12,13,1,5,1,1},{18,13,14,1,6,0,1},{18,14,14,1,5,0,2},{18,16,16,1,4,0,2}},
  {{17,12,12,1,5,1,1},{17,12,13,1,6,0,1},{17,13,15,1,5,0,1},{17,15,16,2,5,0,2}},
  {{14,12,13,1,5,1,1},{14,14,15,1,5,0,1},{14,14,15,1,4,0,1},{14,14,15,2,4,0,2}},
};
__attribute__((noinline)) P adjust(P cp, unsigned long long size, size_t dict, int mode)
{
    if (size < (1ULL << cp.w) && size > 0) {
        unsigned need = 6;
        while ((1ULL << need) < size + dict) need++;
        if (cp.w > need) cp.w = need;
    }
    if (mode == 1 && cp.h > cp.w + 1) cp.h = cp.w + 1;
    if (cp.c > cp.w) cp.c = cp.w;
    return cp;
}
__attribute__((noinline)) P getp_internal(int level, unsigned long long size, size_t dict, int mode)
{
    unsigned t = size <= 16384 ? 3 : size <= 131072 ? 2 : size <= 262144 ? 1 : 0;
    int row = level <= 0 ? 0 : level > 3 ? 3 : level;
    P cp = table[t][row];
    if (level < 0) cp.t = (unsigned)-level;
    return adjust(cp, size, dict, mode);
}
__attribute__((noinline)) P getp(int level, unsigned long long size, size_t dict)
{
    return getp_internal(level, size, dict, 0);
}
__attribute__((noinline)) P getp_params(const int* pr, unsigned long long size, size_t dict)
{
    P cp = getp_internal(pr[0], size, dict, pr[1]);
    if (pr[2]) cp.w = (unsigned)pr[2];
    if (pr[3]) cp.strat = pr[3];
    return cp;
}
__attribute__((noinline)) void consume(unsigned a, unsigned b, int c) { __asm__ volatile("" :: "r"(a), "r"(b), "r"(c)); }
__attribute__((noinline)) void consume_p(const P* p) { __asm__ volatile("" :: "r"(p) : "memory"); }
void use1(int level, unsigned long long n)
{
    P p = getp(level, n, 0);
    consume(p.w, p.c, p.strat);
}
void use2(const int* pr, unsigned long long n)
{
    P p = getp_params(pr, n, 0);
    consume_p(&p);
}
unsigned use3(int level)
{
    return getp(level, 0, 0).w + getp_internal(level, 100, 10, 1).h;
}
int main(int argc, char** argv)
{
    (void)argv;
    use1(argc, 100);
    return (int)use3(argc);
}
