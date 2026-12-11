/* objmain.c: a main for objrun.c (change 370's `db run --against`): the
   program the object files are run beside. */
int sum(int *, int);
int lookup(int);
int main(int argc, char **argv) { int a[2] = {argc, 2}; (void)argv; return sum(a, 2) + lookup(argc); }
