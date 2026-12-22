/* Stack arrays read and written with an index (item 7, change 952): a
   running sum over a table from its second element, which clang reads
   through an address a few elements below it (`ftab[i - 3]`), and a sort
   keeping its own stack of ranges in two arrays, inlined (bzip2's
   `fallbackSort` and `fallbackQSort3`). Run in the emulator, never
   natively. */
static void qsort3(int *v, int lo, int hi) {
    int stackLo[32], stackHi[32], sp = 0;
    stackLo[sp] = lo; stackHi[sp] = hi; sp++;
    while (sp > 0) {
        if (sp >= 31) return;
        sp--; lo = stackLo[sp]; hi = stackHi[sp];
        if (hi - lo < 1) continue;
        int p = v[(lo + hi) / 2], i = lo, j = hi;
        while (i <= j) {
            while (v[i] < p) i++;
            while (v[j] > p) j--;
            if (i <= j) { int t = v[i]; v[i] = v[j]; v[j] = t; i++; j--; }
        }
        stackLo[sp] = lo; stackHi[sp] = j; sp++;
        stackLo[sp] = i; stackHi[sp] = hi; sp++;
    }
}
__attribute__((noinline)) int sortsum(const unsigned char *s, int n, int *v, int m) {
    int ftab[257];
    for (int i = 0; i < 257; i++) ftab[i] = 0;
    for (int i = 0; i < n; i++) ftab[s[i]]++;
    for (int i = 1; i < 257; i++) ftab[i] += ftab[i - 1];
    qsort3(v, 0, m - 1);
    return ftab[255] * 1000 + ftab['a'];
}
int main(void) { return 0; }
