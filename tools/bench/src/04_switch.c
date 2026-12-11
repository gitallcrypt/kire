// 04: switch statements (jump tables and compare chains) and a state machine.
#include <stdio.h>
#include "bench.h"

NOINLINE const char *day_name(int d)
{
    switch (d) {
    case 0: return "Monday";
    case 1: return "Tuesday";
    case 2: return "Wednesday";
    case 3: return "Thursday";
    case 4: return "Friday";
    case 5: return "Saturday";
    case 6: return "Sunday";
    default: return "?";
    }
}

NOINLINE int dense(int op, int a, int b)
{
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : 0;
    case 4: return a & b;
    case 5: return a | b;
    case 6: return a ^ b;
    case 7: return a << (b & 31);
    default: return -1;
    }
}

NOINLINE int sparse(int code)
{
    switch (code) {
    case 1: return 10;
    case 10: return 20;
    case 100: return 30;
    case 1000: return 40;
    case 10000: return 50;
    default: return 0;
    }
}

NOINLINE int fallthrough(int n)
{
    int r = 0;
    switch (n) {
    case 3: r += 100; /* fall through */
    case 2: r += 10; /* fall through */
    case 1: r += 1; break;
    default: r = -1;
    }
    return r;
}

enum state { START, NUMBER, IDENT, SPACE };

/* Counts numbers and identifiers in a string. */
NOINLINE int tokens(const char *s, int *numbers)
{
    enum state st = START;
    int idents = 0;
    *numbers = 0;
    for (;; s++) {
        char c = *s;
        int digit = c >= '0' && c <= '9';
        int alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        switch (st) {
        case START:
        case SPACE:
            if (digit) { st = NUMBER; (*numbers)++; }
            else if (alpha) { st = IDENT; idents++; }
            else st = SPACE;
            break;
        case NUMBER:
            if (!digit) st = alpha ? IDENT : SPACE;
            if (st == IDENT) idents++;
            break;
        case IDENT:
            if (!digit && !alpha) st = SPACE;
            break;
        }
        if (!c)
            break;
    }
    return idents;
}

int main(int argc, char **argv)
{
    (void)argv;
    int nums;
    int ids = tokens("x = 42 + y_1 * 7", &nums);
    printf("%s %d %d %d %d %d\n", day_name(argc + 2), dense(argc + 1, 12, 5), sparse(argc == 1 ? 100 : 7),
           fallthrough(argc + 2), ids, nums);
    return 0;
}
