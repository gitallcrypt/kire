#include <stdio.h>
#include <wchar.h>
#include <uchar.h>
const wchar_t *w32 = L"utf-32 wide literal";
const char16_t *w16 = u"utf-16 literal here";
const char *u8s = "caf\u00e9 cr\u00e8me br\u00fbl\u00e9e";
static const char *table[] = { "first entry", "second entry", "third entry" };
int main(int c, char **v) { printf("%s %ls\n", table[c % 3], w32); puts(u8s); return (int)w16[0]; }
