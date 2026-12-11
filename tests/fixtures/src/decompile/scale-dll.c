/* scale.dll: libscale.c as a Windows DLL (its exports marked), for
   withlib.exe. */
#include <string.h>
__declspec(dllexport) int scale_factor = 3;
static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }
static int (*const ops[2])(int) = {twice, thrice};
__declspec(dllexport) __attribute__((noinline)) int scale(int x, int k) { return ops[k & 1](x) * scale_factor; }
__declspec(dllexport) __attribute__((noinline)) int weigh(const char *s) { return (int)strlen(s) * scale_factor; }
