/* mtool: a Mach-O program without local symbols; mtool.dSYM has its
   functions and lines. Built by build.sh. */
static int __attribute__((noinline)) twice(int x) {
    return x * 2;
}

int __attribute__((noinline)) work(int n) {
    return twice(n) + 1;
}

int main(void) {
    return work(20);
}
