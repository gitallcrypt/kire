/* 32-bit x86: arguments of one call pushed while another call's are
   worked out (MSVC evaluates an argument that is itself a call after
   pushing the ones to its right). Built with MSVC 19.31 for x86 (cl /O2
   /GS-, not by build.sh: through tools/compile-mcp). */
#include <stdio.h>
__declspec(noinline) int twice(int x) { return x * 2 + (x >> 3); }
__declspec(noinline) int sum4(int a, int b, int c, int d) { return a * 1000 + b * 100 + c * 10 + d; }
__declspec(noinline) int __stdcall pick(int a, int b) { return a > b ? a - b : b - a; }
__declspec(noinline) int nested(int a, int b) {
    return sum4(a + 1, twice(b), a * 3, pick(a, b));
}
__declspec(noinline) void report(const char *name, int a, int b) {
    printf("%s: %d %d %d\n", name, a, twice(a + b), b);
}
int main(int argc, char **argv) {
    report(argv[0], argc, nested(argc, argc + 5));
    return nested(argc + 1, argc);
}
