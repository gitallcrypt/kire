/* What had come to run differently between changes 1044 and 1067, found by
   the corpus run at 1067: tests/db.rs, change 1068.
   clang -O2 -g -fdebug-compilation-dir=. -funsigned-char -fPIC -shared \
     -nostdlib -Wl,--build-id=none worse.c -o worse.so */
#include <stdint.h>

/* Plain char, unsigned (-funsigned-char, as BusyBox is built): the length
   before a DHCP option's text. */
int before(const char *text)
{
    return text[-1];
}

/* Two eight-byte numbers put over a struct with a gap (curl's
   Curl_init_userdefined). */
struct state { int at; void *ptr; };
void begin(struct state *s)
{
    typedef uint64_t two __attribute__((vector_size(16), aligned(8)));
    *(two *)s = (two){1, 1};
}

/* A double in memory made negative: clang's xorps (SQLite's codeReal). */
void number(const char *z, double *r);
double *room(void);
void real(const char *z, int negate)
{
    double r;
    number(z, &r);
    if (negate)
        r = -r;
    double *p = room();
    if (p)
        *p = r;
}
