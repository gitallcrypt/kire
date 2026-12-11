#ifdef _MSC_VER
#define __builtin_unreachable() __assume(0)
#endif
/* Switches compilers turn into jump tables, one shape each. The cases
   call functions (so they can't become a table of values). */
extern void a0(int), a1(int), a2(int), a3(int), a4(int), a5(int), a6(int), a7(int), a8(int), a9(int);

/* Dense, from 0: a bound check, then the table. */
void dense(int x) {
    switch (x) {
    case 0: a0(x); break;
    case 1: a1(x); break;
    case 2: a2(x); break;
    case 3: a3(x); break;
    case 4: a4(x); break;
    case 5: a5(x); break;
    case 6: a6(x); break;
    case 7: a7(x); break;
    case 8: a8(x); break;
    }
}

/* Dense, from 100: the base subtracted first. */
void offset(int x) {
    switch (x) {
    case 100: a0(x); break;
    case 101: a1(x); break;
    case 102: a2(x); break;
    case 103: a3(x); break;
    case 104: a4(x); break;
    case 105: a5(x); break;
    case 106: a6(x); break;
    case 107: a7(x); break;
    }
}

/* With holes: the holes go to the default. */
void holes(unsigned x) {
    switch (x) {
    case 1: a1(x); break;
    case 3: a3(x); break;
    case 4: a4(x); break;
    case 7: a7(x); break;
    case 9: a9(x); break;
    case 12: a2(x); break;
    case 15: a5(x); break;
    default: a0(x);
    }
}

/* No default and the value known in range (the caller's promise): no
   bound check at all. */
void unchecked(int x) {
    if (x < 0 || x > 7)
        __builtin_unreachable();
    switch (x) {
    case 0: a0(x); break;
    case 1: a1(x); break;
    case 2: a2(x); break;
    case 3: a3(x); break;
    case 4: a4(x); break;
    case 5: a5(x); break;
    case 6: a6(x); break;
    case 7: a7(x); break;
    }
}

/* A char's many values, few targets (several cases each): a byte table
   of indexes, then the jump table (or a bit test). */
void classify(unsigned char c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': a1(c); break;
    case 'b': case 'c': case 'd': case 'f': case 'g': a2(c); break;
    case 'h': case 'j': case 'k': case 'l': case 'm': a3(c); break;
    case 'n': case 'p': case 'q': case 'r': case 's': a4(c); break;
    case 't': case 'v': case 'w': case 'x': case 'y': a5(c); break;
    case '0': case '1': case '2': a6(c); break;
    default: a0(c);
    }
}

/* A few sparse values with the same target: a bit test. */
void bits(int x) {
    switch (x) {
    case 1: case 3: case 5: case 8: case 13: case 21: case 34: a1(x); break;
    case 2: case 4: case 6: case 9: case 14: case 22: case 35: a2(x); break;
    default: a0(x);
    }
}

/* Signed range around zero. */
void around(int x) {
    switch (x) {
    case -4: a0(x); break;
    case -3: a1(x); break;
    case -2: a2(x); break;
    case -1: a3(x); break;
    case 0: a4(x); break;
    case 1: a5(x); break;
    case 2: a6(x); break;
    case 3: a7(x); break;
    }
}

/* Two switches on the same value in one function. */
void twice(int x, int y) {
    switch (x) {
    case 0: a0(y); break;
    case 1: a1(y); break;
    case 2: a2(y); break;
    case 3: a3(y); break;
    case 4: a4(y); break;
    case 5: a5(y); break;
    }
    switch (y) {
    case 0: a5(x); break;
    case 1: a4(x); break;
    case 2: a3(x); break;
    case 3: a2(x); break;
    case 4: a1(x); break;
    case 5: a0(x); break;
    }
}

/* The entry: every switch called, so each function is found. */
void all(int x, int y) {
    dense(x); offset(x); holes((unsigned)x); unchecked(x & 7);
    classify((unsigned char)x); bits(x); around(x); twice(x, y);
}
