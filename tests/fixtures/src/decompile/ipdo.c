/* ipdo: BusyBox's ip_do, which passes on through a pointer with argv moved
   to the first register, called by mains that pass their argv on as it
   came: two arguments (change 398). Built, never run. */
typedef int (*ip_func_t)(char **);
__attribute__((noinline)) int ip_do(ip_func_t f, char **argv) { argv++; return f(argv); }
__attribute__((noinline)) int do_a(char **v) { return v[0][0]; }
__attribute__((noinline)) int do_b(char **v) { return v[1][0]; }
__attribute__((noinline)) int a_main(int argc, char **argv) { return ip_do(do_a, argv); }
__attribute__((noinline)) int b_main(int argc, char **argv) { return ip_do(do_b, argv); }
__attribute__((noinline)) int c_main(int argc, char **argv) { return ip_do(do_a, argv); }
__attribute__((noinline)) int d_main(int argc, char **argv) { return ip_do(do_b, argv); }
__attribute__((noinline)) int e_main(int argc, char **argv) { return ip_do(do_a, argv); }
int main(int argc, char **argv) { return a_main(argc, argv) + b_main(argc, argv) + c_main(argc, argv) + d_main(argc, argv) + e_main(argc, argv); }
