/* Two static functions of one name, in two files (as BusyBox's two
   reset_term): the decompiled code says which each call reaches. */
__attribute__((noipa)) static int helper(int x) { return x * 3 + 1; }
__attribute__((noipa)) int first(int x) { return helper(x); }
