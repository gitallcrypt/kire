// Two structs of one name in a PDB, the smaller last (SDL3's
// `SDL_Surface`, its public header's and its own); a struct given back
// through a typed function pointer (SDL3's `jump_table`); a type only a
// function pointer's parameters name (`VkBuffer_T`); a double's bits kept in
// an integer (`__real_ninf` in MSVC's `log`). Change 1047.
//
//   T="clang --target=x86_64-pc-windows-msvc -O2 -g -gcodeview -ffile-prefix-map=$PWD=. -c"
//   $T twosizes.c -o a.obj; $T -DPUBLIC twosizes.c -o b.obj
//   lld-link a.obj b.obj /entry:lock /subsystem:console /nodefaultlib /debug /pdbaltpath:twosizes.pdb /out:twosizes.exe /export:shown /export:guid /export:bind /export:lowest
#ifdef PUBLIC
struct Surface { int flags, w; };
int shown(struct Surface *s) { return s->w * 2 + s->flags; }
#else
struct Surface { int flags, w; long long own[4]; int internal_flags; };
void lock(struct Surface *s) {
    if (s->internal_flags & 4) s->flags |= 2;
    else s->flags &= ~2;
}

typedef struct { unsigned char data[16]; } Guid;
struct table { int n; Guid (*of)(void *joystick); };
extern struct table *table_of(void);
struct table g_table;
void start(void);
Guid guid(void *joystick) {
    if (!g_table.n) g_table.n = 1;
    return g_table.of(joystick);
}

typedef struct Buffer_T Buffer_T;
struct render { int n; void (*bind)(int first, Buffer_T **buffers, long long *offsets); };
void bind(struct render *r, void *buffers, long long *offsets) {
    void (*f)(int, Buffer_T **, long long *) = r->bind;
    f(0, buffers, offsets);
    f(1, buffers, offsets);
}

int _fltused;
unsigned long long real_ninf = 0xfff0000000000000;
double lowest(void) { return *(double *)&real_ninf; }
#endif
