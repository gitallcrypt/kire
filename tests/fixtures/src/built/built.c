// built: strings the code builds with stores rather than keeping them in
// data (inlined strcpy and memcpy of literals, initialized local arrays),
// and stores whose bytes are other things (a struct, numbers).
#include <stdio.h>
#include <string.h>
#include <wchar.h>

char gbuf[32];
struct rec {
    char name[8];
    int a, b;
};

__attribute__((noinline)) void fill(char *p) { strcpy(p, "hello world, this is"); }
__attribute__((noinline)) void small(char *p) { memcpy(p, "Ab@", 4); }
__attribute__((noinline)) void padded(char *out) {
    char s[16] = "short";
    memcpy(out, s, 16);
}
__attribute__((noinline)) void global(void) { strcpy(gbuf, "into the global buffer"); }
__attribute__((noinline)) void mixed(struct rec *r) {
    struct rec x = {"name", 1, 2};
    *r = x;
}
__attribute__((noinline)) int local(void) {
    char s[24];
    strcpy(s, "a longer local string!");
    puts(s);
    char t[9] = "12345678";
    puts(t);
    return 0;
}
__attribute__((noinline)) void wide(wchar_t *p) { wcscpy(p, L"wide text here"); }

int main(void) {
    char b[64];
    wchar_t w[32];
    struct rec r;
    fill(b);
    puts(b);
    small(b);
    puts(b);
    padded(b);
    global();
    mixed(&r);
    wide(w);
    printf("%s %s %s %ls\n", b, gbuf, r.name, w);
    return local();
}
