/* A part of a program, as the compiler leaves it (gcc -c), decompiled as it
   is (change 1055): what it calls and uses elsewhere is named by the
   relocations.
     gcc -O2 -c -o part.o part.c
     clang -O2 -fPIC -c -o part_pic.o part.c
     gcc -m32 -O2 -fPIC -c -o part_32.o part.c
     aarch64-linux-gnu-gcc -O2 -c -o part_a64.o part.c
     gcc -O2 -g -gz=none -fdebug-prefix-map=$PWD=. -c -o part_g.o part.c (change 1101) */
#include <stdio.h>
#include <string.h>
struct item { const char *name; int size; };
extern int other(int);
extern struct item *items;
extern int verbose;
int count;
static int seen[4];
static const char *const kinds[] = {"file", "link", "folder"};

int size_of(const char *name) {
    for (struct item *p = items; p->name; p++)
        if (!strcmp(p->name, name)) {
            seen[p->size & 3]++;
            return p->size;
        }
    return -1;
}
void show(int k) {
    if (verbose)
        printf("a %s of %d\n", kinds[k], other(k));
    count++;
}
void h(void) { other(3); }
int kind(int c) {
    switch (c) {
    case 0: return other(1);
    case 1: return other(4) + 2;
    case 2: return count;
    case 3: return size_of("root");
    case 4: puts("four"); return 9;
    case 5: return seen[1];
    default: return -1;
    }
}
