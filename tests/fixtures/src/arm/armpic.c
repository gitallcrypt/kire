/* armpic: functions reached only through a pointer that position-
   independent code makes from a literal and the pc (`ldr r3, [pc, #N];
   add r3, pc`), never called directly or kept in a table (change 424).
   Built twice, Thumb and ARM, PIE, stripped. Built, never run. */
struct handler { int (*cell)(int); int (*size)(int); };
__attribute__((noinline)) static int cell_small(int x) { return x * 3 + 1; }
__attribute__((noinline)) static int cell_large(int x) { return x * 7 - 2; }
__attribute__((noinline)) static int size_any(int x) { return x << 2; }
__attribute__((noinline)) void pick(struct handler* h, int big)
{
    h->cell = big ? cell_large : cell_small;
    h->size = size_any;
}
int main(int argc, char** argv)
{
    struct handler h;
    (void)argv;
    pick(&h, argc > 1);
    return h.cell(argc) + h.size(argc);
}
