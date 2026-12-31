// Change 1016: the stack protector's check leaves its own value in the
// result register of a function that returns nothing, and takes another
// register in one that returns something.
extern int puts(const char*);
extern int sprintf(char*, const char*, ...);
__attribute__((noinline)) void said(int n) {
    char b[32];
    sprintf(b, "%d", n);
    puts(b);
}
__attribute__((noinline)) int length(int n) {
    char b[32];
    int k = sprintf(b, "%d", n);
    puts(b);
    return k * 2;
}
// (Called through a pointer: no caller says what it does with a result.)
void (*volatile hook)(int) = said;
int main(int n, char** v) {
    (void)v;
    hook(n);
    return length(n);
}
