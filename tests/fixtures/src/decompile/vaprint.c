#include <stdio.h>
#include <stdarg.h>
int say(const char *f, ...){ va_list a; va_start(a,f); int n=vprintf(f,a); va_end(a); return n; }
int main(){ return say("%s=%d %.2f\n", "x", 42, 2.5); }
