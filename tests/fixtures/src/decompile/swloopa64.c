/* A switch inside a loop, its jump table's address set once before the
   loop (clang: `adrp x, table; add x, x, :lo12:table` hoisted, as in
   FreeBSD AArch64 SQLite's exprImpliesNotNull; item 7). Run in the
   emulator, never natively. */
struct node { unsigned char op; struct node *left; };
__attribute__((noinline)) int walk(struct node *p, int seen) {
    while (p) {
        switch (p->op) {
        case 20: case 30: seen = 1; break;
        case 21: if (seen) return 0; seen += 2; break;
        case 22: return seen + 1;
        case 23: seen += 7; break;
        case 24: case 26: seen *= 3; break;
        case 25: seen -= 4; break;
        case 27: seen -= 1; break;
        case 28: return 9;
        case 29: seen ^= 5; break;
        case 31: seen <<= 1; break;
        case 32: seen |= 64; break;
        case 33: seen &= 3; break;
        case 34: return seen * 10;
        case 35: seen += 100; break;
        default: return -1;
        }
        p = p->left;
    }
    return seen;
}
int main(void) { return walk(0, 0); }
