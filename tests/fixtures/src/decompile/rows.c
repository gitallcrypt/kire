/* Tables of structs walked and indexed (change 995): found by running
   small random functions beside their decompiled C. */
#include <stddef.h>
#include <string.h>
#define NI __attribute__((noinline))
struct Row { long key; const char *name; };
struct Row row[9] = { { 5, "a" }, { 7, "b" }, { 1, "c" }, { 9, "d" }, { 2, "e" }, { 8, "f" }, { 3, "g" }, { 6, "h" }, { 4, "i" } };
struct Cell { short id, flags; int v; };
static const struct Cell cell[9][3] = { { { 1, 0, 2 }, { 3, 0, 4 }, { 5, 0, 6 } }, { { 7, 1, 8 }, { 9, 1, 1 }, { 2, 1, 3 } }, { { 4, 2, 5 }, { 6, 2, 7 }, { 8, 2, 9 } } };
struct Wide { int v; char text[28]; };
struct Wide wide[6][2] = { { { 3, "x" }, { 4, "y" } }, { { 5, "z" }, { 6, "u" } }, { { 7, "v" }, { 8, "w" } } };

/* A variable of the type `Row*` isn't called `row`. */
NI int walk(int a, int b) { int s = 0; for (int i = 0; i < 7; i++) if (row[i + 1].key > b) s += row[i + 1].key; else if (i == a) break; return s; }
/* `p[(int64_t)(b % 3) - 2]`: the index is unsigned. */
NI int back(int a, int b) { int s = 0; for (int i = 0; i < 8; i++) if (cell[i][2].id > b) s += cell[i][(unsigned)b % 3].v; else if (i == a) break; return s; }
/* Rows of 64 bytes, by a shift. */
NI int shifted(size_t a, int b) { if (a < 1 || a >= 6) return -1; const struct Wide *p = &wide[a - 1][(unsigned)b % 2]; return p->v * 3 < b + p->v; }

/* A table of the function's own: `own.0` to the linker. */
NI int inside(unsigned i, int v) { static const struct Row own[8] = { { 1, "a" }, { 4, "b" }, { 7, "c" } }; static const struct Cell own2[8][2] = { { { 1, 2, 3 }, { 4, 5, 6 } }, { { 7, 8, 9 }, { 2, 3, 4 } } }; return own[i & 7].key <= v && v < own[i & 7].key + own2[i & 3][1].v + own2[i & 3][0].v; }

/* What the batch at 996 found (change 998). An array at a struct's end that
   goes on past it; elements taken off a pointer; a signed byte as an index;
   the array after the one an index seems to start in. */
struct Str { struct Str *next; int len; char text[1]; };
NI unsigned hash(const struct Str *s) { unsigned h = 7; for (size_t n = s->len; n > 0; ) { n--; h ^= (h << 5) + (h >> 2) + (unsigned char)s->text[n]; if (h == 1) break; } return h; }
NI int letter(const struct Str *s, long i) { return s->text[i] == 'c'; }
struct Stack { struct Row *top; long depth; };
NI int called(struct Row *f, long depth) { return f->name[0] + (int)depth; }
NI int popped(struct Stack *s, int n, long d) { struct Row *f = s->top - (n + 1); s->depth = d; return called(f, d) + (int)((char *)f - (char *)row); }
static const unsigned char sizes[9] = { 3, 1, 4, 1, 5, 9, 2, 6, 5 };
struct Node { signed char kind; struct Node *next; };
NI int weigh(const struct Node *n) { int w = 0; for (; n; n = n->next) { signed char k = n->kind; w += sizes[k]; switch (k) { case 0: w += 9; break; case 2: w *= 3; break; case 5: w -= 1; break; case 7: return w; } } return w; }
NI void sum32(unsigned char *out, const unsigned char *x, const unsigned char *y)
{
    unsigned char b[32], a[32];
    unsigned c = 0;
    int i;
    for (i = 0; i < 32; i++) { c = x[i] + y[i] + (c >> 8); a[i] = c; }
    c = 218;
    for (i = 0; i < 31; i++) { c = x[i] + 0xff00 + c - y[i]; b[i] = c; c >>= 8; }
    b[31] = c;
    c = (c >> 7) * 19;
    for (i = 0; i < 32; i++) { c += b[i]; b[i] = c; c >>= 8; }
    for (i = 0; i < 32; i++) out[i] = a[i] ^ b[31 - i];
}

int main(void)
{
    if (walk(9, 1) != 35 || walk(2, 8) != 9) return 1;
    if (back(9, 2) != 15 || back(9, 4) != 11) return 2;
    if (shifted(1, 9) != 1 || shifted(2, 3) != 0 || shifted(0, 0) != -1) return 3;
    if (inside(1, 4) != 1 || inside(0, 10) != 0) return 4;
    struct { struct Str s; char more[8]; } str = { { 0, 6, "a" }, "" };
    memcpy((char *)&str + offsetof(struct Str, text), "abcdef", 6);
    if (hash(&str.s) != 0xa03d4078 || !letter(&str.s, 2)) return 5;
    struct Stack st = { &row[7], 0 };
    if (popped(&st, 2, 5) != 'e' + 5 + 4 * (int)sizeof *row || st.depth != 5) return 6;
    struct Node m = { 5, 0 }, n = { 2, &m };
    if (weigh(&n) != 20) return 7;
    unsigned char x[32], y[32], o[32];
    unsigned t = 0;
    for (int i = 0; i < 32; i++) { x[i] = i * 37 + 1; y[i] = i * 91 + 5; }
    sum32(o, x, y);
    for (int i = 0; i < 32; i++) t = t * 31 + o[i];
    if (t != 0x5f02107f) return 8;
    return 0;
}
