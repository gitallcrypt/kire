/* 128-bit sums, differences and compares on AArch64: adc, sbc and the
   flags they read (change 363). Run in the emulator, never natively. */
typedef unsigned __int128 u128;
__attribute__((noinline)) unsigned long addhi(unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    u128 x = ((u128)a << 64) | b, y = ((u128)c << 64) | d; return (unsigned long)((x + y) >> 64);
}
__attribute__((noinline)) unsigned long subhi(unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    u128 x = ((u128)a << 64) | b, y = ((u128)c << 64) | d; return (unsigned long)((x - y) >> 64);
}
__attribute__((noinline)) int lt(unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    u128 x = ((u128)a << 64) | b, y = ((u128)c << 64) | d; return x < y;
}
int main(int n, char **v) { return (int)(addhi(n,n,n,n) + subhi(n,n,n,n) + lt(n,n,n,n)); }
