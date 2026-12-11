/* Structs of 16 bytes passed and returned by value: in two registers each. */
#include <stdlib.h>
#include <string.h>
typedef struct { unsigned char kind; unsigned char pad; unsigned short off; int size; void *ptr; } val;
__attribute__((noinline)) val val_num(int n) { val v = { 4, 0, 0, n, 0 }; return v; }
__attribute__((noinline)) val val_str(const char *s) { val v = { 5, 0, 0, (int)strlen(s), strdup(s) }; return v; }
__attribute__((noinline)) int val_kind(val v) { return v.kind; }
__attribute__((noinline)) val val_pair(val a, val b) { val r = a; r.size += b.size; r.ptr = b.ptr; return r; }
__attribute__((noinline)) int val_free(val v) { if (v.kind == 5) { free(v.ptr); return 1; } return 0; }
int main(int c, char **v) {
    val a = val_num(c), b = val_str(v[0]);
    val p = val_pair(a, b);
    return val_kind(p) + val_free(b);
}
