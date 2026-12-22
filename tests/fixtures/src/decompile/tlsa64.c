/* The thread pointer (item 7, change 947): a thread-local of a library
   read through its GOT slot (R_AARCH64_TLS_TPREL64), the program's own
   (local-exec), and a 32-bit variable widened by `ubfiz`. Run in the
   emulator, never natively. */
extern __thread long tv_count;
__thread long own_count = 7;
long bump(long by) { long o = tv_count; tv_count = o + by; return o; }
long own(long by) { long o = own_count; own_count = o + by; return o * 2; }
unsigned long scaled(unsigned char k, unsigned *p) { unsigned s = 1u << k; *p = s; return (unsigned long)s * 16; }
int main(void) { return (int)bump(1); }
