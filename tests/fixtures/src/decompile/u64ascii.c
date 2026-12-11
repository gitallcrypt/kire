/* u64ascii: bzip2's 64-bit number as eight bytes printed in decimal
   (uInt64_toAscii and its helpers, from bzip2.c): clang -O2 divides all
   eight bytes by ten at once, `movzwl` of an `or` with a shift in it, and
   packs the digits' reversal with SSE2 (change 390). Built, never run
   natively. */
typedef unsigned char UChar; typedef int Int32; typedef unsigned int UInt32; typedef unsigned char Bool;
typedef struct { UChar b[8]; } UInt64;
static Bool uInt64_isZero ( UInt64* n ) { Int32 i; for (i = 0; i < 8; i++) if (n->b[i] != 0) return 0; return 1; }
static Int32 uInt64_qrm10 ( UInt64* n ) { UInt32 rem, tmp; Int32 i; rem = 0; for (i = 7; i >= 0; i--) { tmp = rem * 256 + n->b[i]; n->b[i] = tmp / 10; rem = tmp % 10; } return rem; }
__attribute__((noinline)) void uInt64_toAscii ( char* outbuf, UInt64* n ) {
   Int32 i, q; UChar buf[32]; Int32 nBuf = 0; UInt64 n_copy = *n;
   do { q = uInt64_qrm10 ( &n_copy ); buf[nBuf] = q + '0'; nBuf++; } while (!uInt64_isZero(&n_copy));
   outbuf[nBuf] = 0;
   for (i = 0; i < nBuf; i++) outbuf[i] = buf[nBuf-i-1];
}
int main(void) { return 0; }
