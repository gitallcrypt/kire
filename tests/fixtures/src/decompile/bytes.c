/* A function returning a bool made of bytes, the rest of its register left
 * as it was (clang: `sete al; and al, cl; ... ret`), and one ending in a tail
 * call to another returning a byte (clang -O2, stripped): its result is a
 * byte. Also a 32-bit member widened to 64 bits without its sign (`mov
 * eax, [rdi+8]; mov [rsi], rax`): the member's type unknown, signed by
 * default, so C needs its unsigned 32 bits first. */
#include <stdbool.h>
struct s { int flags; long b; };
__attribute__((noinline)) bool ready(struct s *p) { return p->b > 10; }
__attribute__((noinline)) bool tail_ready(struct s *p);
__attribute__((noinline)) bool blocked(struct s *p)
{
    bool r = !(p->flags & 1);
    if (p->flags & 2) {
        bool ok = ready(p);
        r &= ok;
        if (!(p->flags & 1) || !ok)
            return r;
    } else if (!(p->flags & 1)) {
        return false;
    }
    return tail_ready(p);
}
__attribute__((noinline)) bool tail_ready(struct s *p) { return p->b < 3 || p->flags > 7; }
struct row { long a; unsigned id; };
__attribute__((noinline)) int rowid(struct row *p, long long *out) { *out = p->id; return 0; }
int main(int c, char **v)
{
    struct s x = { c, (long)v };
    struct row r = { 0, (unsigned)c };
    long long id;
    rowid(&r, &id);
    return blocked(&x) + (int)id;
}
