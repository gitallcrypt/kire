extern int ext(int); extern int g2;
int g = 5;
int f(int x) { if (x > 3) return ext(x) + g; return g2 * x; }
long big(long a, long b) { return a / b + (a << 3); }
