// A struct used as the larger one it starts, functions called through a
// struct's members, and members' names (changes 1028 to 1034): what
// FreeType's sources do.
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct Memory_ *Memory;
typedef struct Module_ *Module;
typedef struct Face_ *Face;
typedef void *(*Requester)(Module m, const char *name);
struct Memory_ { void *user; void *(*alloc)(Memory, long); void (*free)(Memory, void *); };
typedef struct Class_ { long flags; const char *name; Requester get_interface; } Class;
struct Module_ { const Class *clazz; Memory memory; };
struct Face_ { long num_faces, face_flags; char *family_name; Module driver; Memory memory; void **charmaps; int num_charmaps; };
typedef struct BigFace_ { struct Face_ root; char *encoding; char *registry; void *font; } BigFaceRec, *BigFace;
typedef struct Service_ { int (*get_info)(Face face, int *out); } ServiceRec;
typedef const ServiceRec *Service;
typedef struct Stream_ { void *next_in; void *next_out; void *(*zalloc)(Memory, long); void (*zfree)(Memory, void *); void *opaque; } Stream;

extern void mem_free(Memory m, void *p);
extern int run(Stream *s, int how);
extern void font_free(void *font);

__attribute__((noinline)) void mem_free(Memory m, void *p) { if (p) m->free(m, p); }
__attribute__((noinline)) void font_free(void *font) { __asm__ volatile("" : : "r"(font)); }
__attribute__((noinline)) int run(Stream *s, int how) { __asm__ volatile("" : : "r"(s), "r"(how) : "memory"); return how; }
__attribute__((noinline)) void *z_alloc(Memory m, long n) { return m->alloc(m, n); }
__attribute__((noinline)) void z_free(Memory m, void *p) { m->free(m, p); }

// The larger struct as a variable of its own; its register is used again.
__attribute__((noinline)) void face_done(Face face) {
    BigFace big = (BigFace)face;
    Memory memory;
    if (!face) return;
    memory = face->memory;
    if (big->font) font_free(big->font);
    mem_free(memory, big->encoding);
    big->encoding = 0;
    mem_free(memory, big->registry);
    big->registry = 0;
    mem_free(memory, face->family_name);
    face->family_name = 0;
}

// ... and only cast where it is one.
__attribute__((noinline)) char *face_encoding(Face face, int which) {
    if (which == 0) return face->family_name;
    return which == 1 ? ((BigFace)face)->encoding : ((BigFace)face)->registry;
}

// Functions called through members, tested first.
__attribute__((noinline)) int face_info(Face face, int *out) {
    Service service = 0;
    Module module;
    void *tmp = 0;
    if (!face) return 35;
    module = face->driver;
    if (module->clazz->get_interface) tmp = module->clazz->get_interface(module, "info");
    service = (Service)tmp;
    if (service && service->get_info) return service->get_info(face, out);
    return 6;
}

// Two pointers of one type compared.
__attribute__((noinline)) int face_has(Face face, void *map) {
    void **cur = face->charmaps, **limit;
    if (!cur) return 38;
    limit = cur + face->num_charmaps;
    for (; cur < limit; cur++)
        if (*cur == map) return 0;
    return 6;
}

// Two members set at once, from a vector.
__attribute__((noinline)) int unpack(Memory memory, void *in, void *out) {
    Stream s;
    s.next_in = in;
    s.next_out = out;
    s.zalloc = z_alloc;
    s.zfree = z_free;
    s.opaque = memory;
    return run(&s, 47);
}

int main(int argc, char **argv) {
    struct Memory_ m = {0};
    BigFaceRec b;
    int n = 0;
    memset(&b, 0, sizeof b);
    b.root.memory = &m;
    face_done(&b.root);
    n += face_info(argc > 1 ? &b.root : 0, &n) + face_has(&b.root, argv) + unpack(&m, argv, &n);
    return n + (face_encoding(&b.root, argc) != 0);
}
