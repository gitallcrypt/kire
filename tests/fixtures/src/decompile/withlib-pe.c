/* withlib.exe: withlib.c for Windows, calling scale.dll (its data
   imported). */
#include <stdio.h>
__declspec(dllimport) extern int scale_factor;
int scale(int x, int k);
int weigh(const char *s);
__attribute__((noinline)) int use_lib(int x) { return scale(x, 1) + weigh("abcd") + scale_factor; }
int main(int argc, char **argv) {
    printf("%d\n", use_lib(argc));
    return 0;
}
