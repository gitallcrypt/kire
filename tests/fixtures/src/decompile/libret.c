/* What a library function returned, returned after a check (built
   stripped): BusyBox's xopendir. */
#include <stdio.h>
#include <stdlib.h>
__attribute__((noipa)) FILE *xopen(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f)
        abort();
    return f;
}
int main(int argc, char **argv) { (void)argc; return fgetc(xopen(argv[1])); }
