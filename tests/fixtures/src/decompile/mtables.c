/* Functions only stored in method tables and called through them (change
 * 687-688): a table in writable data registered by passing its address,
 * kept in a global list and called through what the list holds; and an
 * array of structs passed with its length to a function that steps
 * through it, whose elements' functions are called through a field. Each
 * function reads only its first parameter: what the calls pass says the
 * rest (gcc -O2, stripped). */
#include <stdio.h>
#define NI __attribute__((noinline))

struct vfs {
    int version;
    int size;
    struct vfs *next;
    const char *name;
    int (*open)(struct vfs *, const char *, int);
    int (*sleep)(struct vfs *, int);
};

static struct vfs *list;

NI int reg(struct vfs *p) { p->next = list; list = p; return 0; }
NI static int m_open(struct vfs *p, const char *z, int f) { return p->size; }
NI static int m_sleep(struct vfs *p, int n) { return p->version; }
static struct vfs mem_vfs = {1, 0, 0, "mem", m_open, m_sleep};

NI int vfs_sleep(int ms) { struct vfs *p = list; return p ? p->sleep(p, ms * 1000) + 1 : 0; }
NI int vfs_open(const char *z) { struct vfs *p = list; return p->open(p, z, 1) * 3; }

struct func {
    int nargs;
    const char *name;
    void (*step)(void *ctx, int n, void **args);
    struct func *next;
};

static int seen;
NI static void f_one(void *ctx, int n, void **args) { seen += *(int *)ctx; }
NI static void f_two(void *ctx, int n, void **args) { seen -= *(int *)ctx; }
NI static void f_three(void *ctx, int n, void **args) { seen ^= *(int *)ctx; }
static struct func funcs[] = {{1, "one", f_one, 0}, {2, "two", f_two, 0}, {3, "three", f_three, 0}};
static struct func *head;

NI void insert_funcs(struct func *a, int n)
{
    for (int i = 0; i < n; i++, a++)
        if (a->name[0] != 'x') {
            a->next = head;
            head = a;
        }
}

NI void call_all(void *ctx, int n, void **args)
{
    for (struct func *p = head; p; p = p->next)
        p->step(ctx, n, args);
}

int main(int argc, char **argv)
{
    mem_vfs.size = argc;
    reg(&mem_vfs);
    insert_funcs(funcs, 3);
    call_all(&argc, argc, (void **)argv);
    printf("%d %d %d\n", vfs_sleep(argc), vfs_open(argv[0]), seen);
    return 0;
}
