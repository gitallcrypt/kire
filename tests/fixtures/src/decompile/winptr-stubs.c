struct rec { int n; struct rec *next; };
int add5(void *v, int op, int a, int b, int c) { return op + a + b + c + (v != 0); }
int main(void) { return 0; }
