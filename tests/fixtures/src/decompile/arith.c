/* Constants and arithmetic C reads differently from the machine code:
   a double passed as its bits, negative numbers in signed comparisons,
   a number plus a typed pointer or an array's address, a zero-extended
   value negated in 64 bits, an unsigned shift of a signed variable, a
   16-bit value compared signed, a function that never returns, a struct
   table that starts like text, a table indexed with a char, a member of
   an element, a clone of GCC's without its pointer parameter, a signed
   parameter shifted logically, two pointers subtracted at 32 bits,
   rotates at 16 and 32 bits, a 32-bit member widened, a quotient of an
   unsigned-only constant compared signed. */
struct tv { long v; int tt; };
struct ci { struct tv *func; struct tv *top; };
__attribute__((noipa)) void push_number(double d) { (void)d; }
__attribute__((noinline)) void push_pi(void) { push_number(3.141592653589793); }
__attribute__((noinline)) struct tv *slot_at(struct ci *c, int idx) {
    struct tv *o = c->func + idx;
    return o < c->top ? o : 0;
}
__attribute__((noinline)) int where(int idx) {
    if (idx > -1001000)
        return 1;
    if (idx == -1001000)
        return 2;
    return 3;
}
static const unsigned char log2tab[256] = {0, 1, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5};
__attribute__((noinline)) int ceil_log2(unsigned int x) {
    int l = 0;
    x--;
    while (x >= 256) {
        l += 8;
        x >>= 8;
    }
    return l + log2tab[x];
}
__attribute__((noinline)) int in_array(unsigned long key, unsigned int limit) {
    return ((key - 1) & ~((unsigned long)limit - 1)) < limit;
}
__attribute__((noinline)) int yieldable(const unsigned int *n) { return *n < 0x10000; }
int main(void) { return 0; }
/* A 16-bit value compared signed. */
struct callinfo { long pad[7]; short nresults; };
__attribute__((noipa)) void note(void *p) { (void)p; }
__attribute__((noinline)) void mark(struct callinfo *ci, void *x) {
    short n = ci->nresults;
    note(x);
    if (!(n < -1))
        ci->nresults = -3 - n;
}
/* A function that ends calling itself, which the compiler knows doesn't
   come back (nothing after the call), and its caller. */
#include <stdlib.h>
__attribute__((noipa)) void throw_up(int *jmp, int code) {
    if (code > 3)
        abort();
    *jmp = code;
    throw_up(jmp, code + 1);
    __builtin_unreachable();
}
__attribute__((noinline)) int check(int *jmp, int v) {
    if (v < 0)
        throw_up(jmp, v);
    return v * 2;
}
/* A table of structs whose first bytes read as text ("d"): its address,
   not a string; a char-indexed table read with the unsigned char. */
struct errdata { unsigned long error; const char *string; };
static const struct errdata reasons[] = {{0x64, "bad"}, {0x65, "worse"}, {0, 0}};
__attribute__((noipa)) void load_strings(const struct errdata *d) { (void)d; }
__attribute__((noinline)) void load_reasons(void) { load_strings(reasons); }
static const unsigned char lowermap[256] = {['A'] = 'a', ['B'] = 'b', ['Z'] = 'z'};
__attribute__((noinline)) char lower(char c) { return (char)lowermap[(unsigned char)c]; }
/* An index masked, then one added: (i & 15) + 1, not i & 15 + 1. */
static const char *const tnames[17] = {"no value", "nil", "boolean", "userdata", "number"};
__attribute__((noinline)) const char *tname(unsigned t) { return tnames[(t & 15) + 1]; }
/* A one-character string ("\n", maybe the end of another), and a stream
   (stdout: a copy relocation in a gcc PIE). */
#include <stdio.h>
__attribute__((noinline)) void newline(void) { fwrite("\n", 1, 1, stdout); fflush(stdout); }
__attribute__((noinline)) void tell(void) { fputs("done\n", stderr); }
/* 16 bytes from a constant in memory (movdqa xmm0, [rip+...]). */
struct sizes { unsigned long size, n; };
__attribute__((noinline)) void sizes_init(struct sizes *s) { s->size = 1024; s->n = 0; }
/* A sum that wraps, compared signed (WIFSIGNALED as clang computes it). */
__attribute__((noinline)) const char *how(int stat) {
    return ((signed char)((stat & 0x7f) + 1) >> 1) > 0 ? "signal" : "exit";
}
/* 8-bit arithmetic widened with its sign (movsx after an xor). */
__attribute__((noinline)) int mix(const unsigned char *a, const unsigned char *b) {
    return (signed char)(a[0] ^ b[0]);
}
/* A member of an element, the index scaled before the pointer is added
   (GCC's shl; add): the element's member, not bytes C would scale. */
struct col { const char *name; short pad; unsigned char flags; unsigned char aff; };
struct tab { struct col *cols; short ncol; };
__attribute__((noinline)) int col_flagged(const struct tab *t, short i) {
    return (t->cols[i].flags & 0x60) != 0;
}
/* A clone of GCC's without its pointer parameter (memreal.isra.0: the
   members it reads are passed instead): not the source's prototype. */
struct mem { const char *z; int n; unsigned char enc; };
__attribute__((noipa)) void to_real(const char *z, double *out, int n, int enc) {
    *out = (double)(n + enc + *z);
}
static __attribute__((noinline)) double memreal(const struct mem *p) {
    double v = 0;
    to_real(p->z, &v, p->n, p->enc);
    return v;
}
__attribute__((noinline)) double mem_sum(const struct mem *a, const struct mem *b) {
    return memreal(a) + memreal(b);
}
/* A signed parameter shifted logically (`(n >> 31) + n`: its sign bit,
   GCC's n / 2), and the low halves of two pointers subtracted. */
__attribute__((noinline)) long halves(int n) { return n / 2 + 1; }
__attribute__((noinline)) long span_len(const char *s, const char *e) {
    while (*s == ' ')
        s++;
    return (int)(e - s);
}
/* Rotates at 16 and 32 bits (a 64-bit rotate of the narrower value
   brings its upper bits in). */
__attribute__((noinline)) unsigned short get2(const unsigned char *p) {
    unsigned short v;
    __builtin_memcpy(&v, p, 2);
    return (unsigned short)(v << 8 | v >> 8);
}
__attribute__((noinline)) unsigned rot5(unsigned x) { return x << 5 | x >> 27; }
/* A 32-bit member widened before 64-bit arithmetic, a signed comparison
   with an unsigned-only constant's quotient. */
struct page { unsigned pgno, size; };
__attribute__((noinline)) unsigned long page_offset(const struct page *p) {
    return ((unsigned long)p->pgno - 1) * p->size;
}
__attribute__((noinline)) int fits(long a, long b) {
    return a >= -(long)(0x8000000000000000UL / (unsigned long)b);
}
