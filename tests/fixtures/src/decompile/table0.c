/* A table of bytes that starts with 0 (then 1, 2, ...) right after text
 * with no NUL (gcc -O2, stripped): the table indexed, not an empty string
 * ("" + i, which C reads as a one-byte array). And a function that
 * returns what a call through a pointer returns, or a call's result after
 * computing a double: it returns the integer. And a table of 16-bit
 * numbers starting with 0 after text: no empty string either. */
static const short steps[8] = { 0, 2, 3, 5, 6, 7, 8, 9 };
static const char name2[16] = "ABCDEFGHIJKLMNOP";
static const unsigned char fold[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
static const char name[16] = "0123456789abcdef";
__attribute__((noinline)) int folded(const unsigned char *a, const unsigned char *b)
{
    return fold[*a % 14] - fold[*b % 14];
}
__attribute__((noinline)) const char *fname(void) { return name; }
__attribute__((noinline)) int hexval(int i) { return name[i & 15]; }
struct clock { int version; int (*now)(struct clock *, double *); int (*now_ms)(struct clock *, long *); };
__attribute__((noinline)) int now_ms(struct clock *k, long *out)
{
    if (k->version > 1 && k->now_ms)
        return k->now_ms(k, out);
    double day;
    int rc = k->now(k, &day);
    *out = (long)(day * 86400000.0);
    return rc;
}
__attribute__((noinline)) int stepped(unsigned x) { return name2[x & 15] + steps[x & 7]; }
static int now(struct clock *k, double *d) { (void)k; *d = 1.5; return 3; }
int main(int c, char **v) { return folded((const unsigned char *)v[0], (const unsigned char *)"zq") + fname()[c] + hexval(c) + stepped((unsigned)c) + now_ms(&(struct clock){ c, now, 0 }, &(long){ 0 }); }
