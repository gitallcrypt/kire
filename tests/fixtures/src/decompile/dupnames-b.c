__attribute__((noipa)) static int helper(int x) { return x * 5 - 2; }
__attribute__((noipa)) int second(int x) { return helper(x); }
int first(int x);
int main(int argc, char **argv) { (void)argv; return first(argc) + second(argc); }
