/* gcc's `floor` and `ceil` written out for SSE2, and a logical shift of
   memory in place through a cast (change 970). gcc -O2 -g -fno-inline */
#include <math.h>
double down(double x) { return floor(x); }
double up(double x) { return ceil(x); }
double part(double x) { double f = floor(x); return f == x ? 0 : x - f; }
void shifts(char *p, long i, int n) { *(unsigned *)(p + i * 4 + 3) >>= n; *(unsigned short *)(p + i) >>= 3; *(int *)(p + 40) >>= n; }
int main(int c, char **v) { char s[99] = {0}; (void)v; shifts(s, c, c); return down(c * .3) + up(c * .7) + part(c * .9); }
