/* Globals named as C++'s keywords, in C: `catch`, `throw` (BusyBox's
   nc_main has a `catch`). In a unit that isn't C++ they are names, declared
   and used as such (change 513). rsobjdump's tests/fixtures/decompile/cwords
   (gcc -O2 -fno-stack-protector -fcf-protection=none). */
int catch;
int throw = 3;
__attribute__((noinline)) int f(int x) { catch += x; return catch * throw; }
int main(int argc, char **argv) { (void)argv; return f(argc); }
