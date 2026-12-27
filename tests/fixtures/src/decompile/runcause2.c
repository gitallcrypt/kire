/* Change 976: functions that ran differently from the binary, by cause
   (clang -O2 -g). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct obj { struct obj *next; unsigned char tt; unsigned char marked; struct obj *a, *b, *c, *d; };

/* `default: __builtin_unreachable()` over far-apart values: a jump table
   without a range check, most of its entries past the function's end. */
__attribute__((noinline)) struct obj **list_of(struct obj *o)
{
	switch (o->tt) {
	case 5: return &o->a;
	case 6: return &o->b;
	case 7: return &o->c;
	case 8: puts("eight"); return &o->next;
	case 10: puts("ten"); return &o->d;
	case 38: puts("closure"); return &o->a->b;
	default: __builtin_unreachable();
	}
}

/* An array read from 15 elements below. */
__attribute__((noinline)) void expand(const uint32_t *in, uint32_t *out)
{
	uint32_t W[64];
	for (int i = 0; i < 16; i++)
		W[i] = __builtin_bswap32(in[i]);
#pragma clang loop vectorize(disable) unroll(disable)
	for (int i = 16; i < 64; i++)
		W[i] = (W[i - 15] >> 3 ^ W[i - 15] << 7) + W[i - 16] + W[i - 7] + (W[i - 2] >> 10);
	memcpy(out, W + 32, 128);
}

/* A call whose arguments are pushed: the frame base is the CFA less a
   constant. */
struct info { int perm[12]; long atime; long dtime; int pid; int lpid; };
__attribute__((noinline)) int stat_of(int id, struct info *i) { i->perm[0] = id; i->atime = id; return id; }
__attribute__((noinline)) void show(int id)
{
	struct info ds;
	if (stat_of(id, &ds) == -1)
		return;
	printf("%d %d %d %d %d %d %d %ld %d\n", id, ds.perm[1], ds.perm[2], ds.perm[3], ds.perm[4], ds.perm[5],
	       ds.perm[6], ds.dtime, ds.pid);
	if (ds.atime)
		printf("%ld\n", ds.atime);
}

/* A struct of an inlined function, and a library's function by its
   address. */
struct header { char name[100]; char mode[8]; char uid[8]; char size[12]; char rest[384]; };
__attribute__((noinline)) void send(const void *p) { fwrite(p, 512, 1, stdout); }
static inline void write_header(const char *name, int mode)
{
	struct header h;
	memset(&h, 0, sizeof h);
	strcpy(h.name, name);
	sprintf(h.mode, "%o", mode);
	sprintf(h.size, "%o", mode + 1);
	send(&h);
}
__attribute__((noinline)) void archive(const char *name, int mode, char **v, int n)
{
	if (mode)
		write_header(name, mode);
	qsort(v, n, sizeof *v, (int (*)(const void *, const void *))strcmp);
}

int main(int argc, char **argv)
{
	struct obj o = { 0, 8 };
	uint32_t in[16] = { 1 }, out[32];
	expand(in, out);
	show(argc);
	archive(argv[0], argc, argv, argc);
	return list_of(&o) == 0 && out[0];
}
