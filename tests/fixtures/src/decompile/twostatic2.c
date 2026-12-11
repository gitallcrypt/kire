/* The other file's `table` (change 749). */
#define NI __attribute__((noinline))

typedef struct { const char *name; int nid; } name2nid;

static const name2nid table[2] = { { "a", 10 }, { "b", 20 } };

NI int name_nid(int i)
{
    return table[i & 1].nid;
}
