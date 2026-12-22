/* The compilers' trap on AArch64 (item 7, change 949): clang's `brk #1`,
   gcc's `brk #0x3e8`, which don't come back. Run in the emulator, never
   natively. */
__attribute__((noinline)) int checked(int x) {
    if (x < 0)
        __builtin_trap();
    return x * 2;
}
int main(int argc, char **argv) { (void)argv; return checked(argc); }
