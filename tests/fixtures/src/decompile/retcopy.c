// A switch whose cases return their own values (the compiler joins them at
// one return), and one whose unnamed values return what its end does.
#define NOINLINE __attribute__((noinline))

int sizes[4];

NOINLINE int limit(const char **s, int dflt)
{
    return **s ? *(*s)++ - '0' : dflt;
}

struct hdr { int align; int little; int calls; };

NOINLINE int kind(struct hdr *h, const char **s, int *size)
{
    int c = *(*s)++;
    *size = 0;
    switch (c) {
    case ' ': return 10;
    case '!': h->align = limit(s, 8); h->calls++; return 10;
    case '<': case '=': h->little = 1; return 10;
    case '>': h->little = 0; return 10;
    case 'b': *size = 1; return 0;
    case 'h': *size = 2; return 0;
    case 'i': *size = limit(s, 4); h->calls++; return 0;
    case 'l': *size = 8; return 0;
    case 'f': *size = 4; return 2;
    case 'd': *size = 8; return 4;
    case 's': *size = limit(s, 8); h->calls++; return 6;
    case 'x': *size = 1; return 8;
    case 'z': return 7;
    default: h->calls = limit(s, 0); return -1;
    }
}

struct obj { unsigned char tag; unsigned long len; unsigned long *n; };

NOINLINE unsigned long length(struct obj *o)
{
    switch (o->tag & 63) {
    case 4: return o->len & 0xff;
    case 5: return *o->n;
    case 7: return o->len;
    case 20: return o->len >> 1;
    default: return 0;
    }
}

int main(int argc, char **argv)
{
    struct obj o = { (unsigned char)argc, 3, 0 };
    int n;
    const char *p = argv[0];
    struct hdr h = { 0, 0, 0 };
    return kind(&h, &p, &n) + h.calls + n + (int)length(&o);
}
