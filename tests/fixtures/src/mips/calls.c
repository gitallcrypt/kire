/* Functions a stripped program's code finds: called (`jal`, `bal`, `jalr
   t9` after `lui`/`addiu` or a GOT entry plus `%lo`), in a table of
   pointers, a tail call, and one nothing calls (between the others).
   And `named`: an array on the stack, so the stack protector's canary. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

NOINLINE int square(int x) { return x * x; }
NOINLINE int twice(int x) { return x + x; }
NOINLINE int by_ptr1(int x) { return x - 7; }
NOINLINE int by_ptr2(int x) { return x ^ 0x55; }
NOINLINE int unused(int x) { return x * 3 + 1; }
NOINLINE int tail(int x) { return square(x + 1); }

int (*const table[])(int) = { by_ptr1, by_ptr2 };

NOINLINE int named(const char *s) {
    char buf[32];
    strncpy(buf, s, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    return puts(buf);
}

int main(int argc, char **argv) {
    int v = atoi(argc > 1 ? argv[1] : "3");
    v = twice(square(v)) + tail(v);
    for (int i = 0; i < 2; i++)
        v += table[i](v);
    printf("%d\n", v);
    named(argv[0]);
    return 0;
}
