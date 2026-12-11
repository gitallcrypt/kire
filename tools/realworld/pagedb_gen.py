#!/usr/bin/env python3
"""Real-world task 1 (NEXT 4): a small paged database like Jet, made from a
seed that picks its format: the page size, byte order, magic and header
layout, a page checksum (its kind and where it sits), the catalogue, rows
of variable length (a null bitmap before or after the values, text
lengths as one byte, two bytes or a variable-length integer, long text in
chains of overflow pages), deleted rows marked in the slot table, a
B-tree index on each table's first column (the only way to the rows: data
pages are not chained), and pages encrypted with a key from a password
kept masked in the header. The analysis sees only the program (stripped)
and the databases it made; the spec, the inputs and the rows are sealed.

    pagedb_gen.py SEED [OUTDIR]   (default tools/realworld/out/pagedb-SEED)

OUTDIR/prog            the program (x86-64 Linux, gcc -O2, stripped):
                       prog c DB INPUT | prog d DB
OUTDIR/samples/*.bin   databases it made
OUTDIR/sealed/         spec.json, inputs, expected/*.json, the source

A parser prints {"tables": [{"name", "columns": [[name, type]...],
"rows": [[value...]...]}]} with the rows in the index's order, text as
strings, NULL as null; score.py scores it.
"""
import hashlib, json, os, random, shutil, subprocess, sys

seed = int(sys.argv[1])
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "out", f"pagedb-{seed}")
rng = random.Random(seed)

def word(n=4):
    return "".join(rng.choice("ABCDEFGHIJKLMNOPRSTUVWXYZ") for _ in range(n))

spec = {
    "magic": word(6),
    "page_size": rng.choice([512, 1024, 2048, 4096]),
    "endian": rng.choice(["little", "big"]),
    "header_order": rng.sample(["version", "page_size", "page_count", "catalog", "pwlen"], 5),
    "version": rng.randint(1, 30),
    "checksum": rng.choice(["sum32", "crc32", "xor32", "fletcher16"]),
    "check_at": rng.choice(["start", "end"]),
    "page_types": rng.sample(range(1, 250), 5),   # catalog, data, leaf, node, overflow
    "bitmap": rng.choice(["before", "after"]),
    "bitmap_msb": rng.choice([True, False]),
    "textlen": rng.choice(["u8", "u16", "varint"]),
    "overflow_at": rng.randint(40, 160),
    "deleted": rng.choice(["ffff", "high_bit"]),
    "password": rng.choice(["", "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(rng.randint(4, 12)))]),
    "mask": [rng.randint(0, 255) for _ in range(16)],
    "lcg": rng.choice([(1103515245, 12345), (214013, 2531011), (1664525, 1013904223), (22695477, 1)]),
}
# (A bitmap after the values is found from the row's end, the start of
# the row before it in the slot table: deleted rows keep their offsets.)
if spec["bitmap"] == "after":
    spec["deleted"] = "high_bit"
# (A row of six long texts kept in the row must fit in a page.)
spec["overflow_at"] = min(spec["overflow_at"], (spec["page_size"] - 64) // 8)
be = spec["endian"] == "big"
PS = spec["page_size"]
T_CAT, T_DATA, T_LEAF, T_NODE, T_OVF = spec["page_types"]

def put(w):
    sh = [8 * (w - 1 - i) for i in range(w)] if be else [8 * i for i in range(w)]
    return "".join(f"    p[{i}] = (uint8_t)(v >> {s});\n" for i, s in enumerate(sh))

def get(w):
    sh = [8 * (w - 1 - i) for i in range(w)] if be else [8 * i for i in range(w)]
    return " | ".join(f"(uint32_t)p[{i}] << {s}" for i, s in enumerate(sh))

src = []
S = src.append
S(f"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PS {PS}
#define T_CAT {T_CAT}
#define T_DATA {T_DATA}
#define T_LEAF {T_LEAF}
#define T_NODE {T_NODE}
#define T_OVF {T_OVF}
#define OVERFLOW_AT {spec['overflow_at']}
#define MAXCOL 12
#define MAXTAB 8

static const char MAGIC[6] = {{{', '.join(repr(c) for c in spec['magic'])}}};
static const uint8_t MASK[16] = {{{', '.join(str(b) for b in spec['mask'])}}};

static void put16(uint8_t *p, uint32_t v)
{{
{put(2)}}}
static void put32(uint8_t *p, uint32_t v)
{{
{put(4)}}}
static uint32_t get16(const uint8_t *p)
{{
    return {get(2)};
}}
static uint32_t get32(const uint8_t *p)
{{
    return {get(4)};
}}
""")
# Page checksum over the page with its own field taken as zero.
cs = spec["checksum"]
CK = 0 if spec["check_at"] == "start" else PS - 4
body = {
    "sum32": "    uint32_t s = 0;\n    for (int i = 0; i < PS; i++)\n        s += (i >= CK && i < CK + 4) ? 0 : p[i];\n    return s;\n",
    "xor32": "    uint32_t s = 0x5a5a5a5a;\n    for (int i = 0; i < PS; i += 4) {\n        uint32_t w = i == CK ? 0 : (uint32_t)p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16 | (uint32_t)p[i + 3] << 24;\n        s = (s << 5 | s >> 27) ^ w;\n    }\n    return s;\n",
    "fletcher16": "    uint32_t a = 0, b = 0;\n    for (int i = 0; i < PS; i++) {\n        a = (a + ((i >= CK && i < CK + 4) ? 0 : p[i])) % 255;\n        b = (b + a) % 255;\n    }\n    return b << 8 | a;\n",
    "crc32": "    uint32_t c = 0xffffffffu;\n    for (int i = 0; i < PS; i++) {\n        c ^= (i >= CK && i < CK + 4) ? 0 : p[i];\n        for (int k = 0; k < 8; k++)\n            c = c & 1 ? (c >> 1) ^ 0xedb88320u : c >> 1;\n    }\n    return ~c;\n",
}[cs]
# A page's layout: the checksum at CK; the type byte and the rest after
# (or before) it.
H = 4 if spec["check_at"] == "start" else 0   # where the page header starts
S(f"""
#define CK {CK}
#define H {H}
static uint32_t page_check(const uint8_t *p)
{{
{body}}}

/* The keystream that hides a page (not the header page). */
static void crypt_page(uint8_t *p, uint32_t key, uint32_t page)
{{
    if (!key)
        return;
    uint32_t x = key ^ (page * 0x9e3779b9u);
    for (int i = 0; i < PS; i++) {{
        x = x * {spec['lcg'][0]}u + {spec['lcg'][1]}u;
        p[i] ^= (uint8_t)(x >> 16);
    }}
}}

static uint32_t key_of(const char *pw, size_t n)
{{
    uint32_t h = 0;
    for (size_t i = 0; i < n; i++)
        h = h * 31 + (uint8_t)pw[i];
    return n ? h | 1 : 0;
}}
""")
# Text lengths.
if spec["textlen"] == "u8":
    S("static size_t put_len(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; return 1; }\n"
      "static size_t get_len(const uint8_t *p, uint32_t *v) { *v = p[0]; return 1; }\n")
elif spec["textlen"] == "u16":
    S("static size_t put_len(uint8_t *p, uint32_t v) { put16(p, v); return 2; }\n"
      "static size_t get_len(const uint8_t *p, uint32_t *v) { *v = get16(p); return 2; }\n")
else:
    S("""static size_t put_len(uint8_t *p, uint32_t v)
{
    size_t k = 0;
    while (v >= 0x80) {
        p[k++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    p[k++] = (uint8_t)v;
    return k;
}
static size_t get_len(const uint8_t *p, uint32_t *v)
{
    size_t k = 0;
    int s = 0;
    *v = 0;
    while (p[k] & 0x80) {
        *v |= (uint32_t)(p[k++] & 0x7f) << s;
        s += 7;
    }
    *v |= (uint32_t)p[k++] << s;
    return k;
}
""")
msb = spec["bitmap_msb"]
bit_set = "bm[c >> 3] |= (uint8_t)(0x80 >> (c & 7));" if msb else "bm[c >> 3] |= (uint8_t)(1 << (c & 7));"
bit_get = "(bm[c >> 3] >> (7 - (c & 7)) & 1)" if msb else "(bm[c >> 3] >> (c & 7) & 1)"
DEL = "0xffff" if spec["deleted"] == "ffff" else "0x8000"
is_del = "(off == 0xffff)" if spec["deleted"] == "ffff" else "(off & 0x8000)"
del_mark = "0xffff" if spec["deleted"] == "ffff" else "(get16(p + H + 6 + 2 * s) | 0x8000)"

# The program: a schema and rows from a text file in, the database out;
# and the database read back through each table's index.
S(r"""
enum { INT = 1, TEXT = 2, REAL = 3 };

struct col {
    char name[32];
    int type;
};
struct value {
    int null;
    int32_t i;
    double r;
    char *t;
};
struct row {
    struct value v[MAXCOL];
    int deleted;
    uint32_t page, slot;
};
struct table {
    char name[32];
    int ncols;
    struct col cols[MAXCOL];
    struct row *rows;
    int nrows, cap;
    uint32_t root;
};

static uint8_t *db;
static uint32_t npages, cap_pages;

static uint8_t *new_page(int type)
{
    if (npages == cap_pages) {
        cap_pages = cap_pages ? 2 * cap_pages : 16;
        db = realloc(db, (size_t)cap_pages * PS);
    }
    uint8_t *p = db + (size_t)npages * PS;
    memset(p, 0, PS);
    p[H] = (uint8_t)type;
    npages++;
    return p;
}
#define PAGE(n) (db + (size_t)(n) * PS)

/* Long text: a chain of overflow pages (type, next, used, bytes). */
static uint32_t put_overflow(const char *t, uint32_t n)
{
    uint32_t first = 0, prev = 0;
    while (n) {
        uint32_t here = npages;
        uint8_t *p = new_page(T_OVF);
        uint32_t room = PS - 4 - 8, k = n < room ? n : room;
        put16(p + H + 2, k);
        memcpy(p + H + 8, t, k);
        if (prev)
            put32(PAGE(prev) + H + 4, here);
        else
            first = here;
        prev = here;
        t += k;
        n -= k;
    }
    return first;
}

static size_t encode_row(struct table *tb, struct row *r, uint8_t *o)
{
    size_t k = 0, nb = (tb->ncols + 7) / 8;
    uint8_t bm[2] = {0, 0};
    for (int c = 0; c < tb->ncols; c++)
        if (r->v[c].null)
            """ + bit_set + r"""
""" + ("""    memcpy(o, bm, nb);
    k = nb;
""" if spec["bitmap"] == "before" else "") + r"""    for (int c = 0; c < tb->ncols; c++) {
        struct value *v = &r->v[c];
        if (v->null)
            continue;
        if (tb->cols[c].type == INT) {
            put32(o + k, (uint32_t)v->i);
            k += 4;
        } else if (tb->cols[c].type == REAL) {
            memcpy(o + k, &v->r, 8);
            k += 8;
        } else {
            uint32_t n = (uint32_t)strlen(v->t);
            if (n > OVERFLOW_AT) {
                o[k++] = 1;
                put32(o + k, n);
                put32(o + k + 4, put_overflow(v->t, n));
                k += 8;
            } else {
                o[k++] = 0;
                k += put_len(o + k, n);
                memcpy(o + k, v->t, n);
                k += n;
            }
        }
    }
""" + ("""    memcpy(o + k, bm, nb);
    k += nb;
""" if spec["bitmap"] == "after" else "") + r"""    return k;
}

/* Data pages: type, slot count, the top of the free space, then the slot
   table (row offsets); rows from the end of the page down. */
static void write_rows(struct table *tb)
{
    uint8_t buf[PS];
    uint8_t *p = NULL;
    uint32_t here = 0;
    for (int i = 0; i < tb->nrows; i++) {
        struct row *r = &tb->rows[i];
        size_t n = encode_row(tb, r, buf);
        /* (Overflow pages may have been added: the pages may have moved.) */
        if (p)
            p = PAGE(here);
        if (!p || (size_t)get16(p + H + 4) < H + 6 + 2 * (get16(p + H + 2) + 1) + n + 8) {
            here = npages;
            p = new_page(T_DATA);
            put16(p + H + 4, PS - 4 - H);
        }
        uint32_t s = get16(p + H + 2), top = get16(p + H + 4) - (uint32_t)n;
        memcpy(p + top, buf, n);
        put16(p + H + 6 + 2 * s, top);
        put16(p + H + 2, s + 1);
        put16(p + H + 4, top);
        r->page = here;
        r->slot = s;
        if (r->deleted)
            put16(p + H + 6 + 2 * s, """ + del_mark + r""");
    }
}

static int by_key(const void *a, const void *b)
{
    const struct row *x = a, *y = b;
    return (x->v[0].i > y->v[0].i) - (x->v[0].i < y->v[0].i);
}

/* The index on the first column: leaves (type, count, next leaf, then key,
   page, slot), nodes (type, count, first child, then key, child) above. */
static uint32_t write_index(struct table *tb)
{
    struct row *live = malloc(sizeof *live * (tb->nrows + 1));
    int n = 0;
    for (int i = 0; i < tb->nrows; i++)
        if (!tb->rows[i].deleted)
            live[n++] = tb->rows[i];
    qsort(live, n, sizeof *live, by_key);
    int per_leaf = (PS - 4 - H - 8) / 10 * 3 / 4;
    uint32_t *level = malloc(sizeof *level * (n / per_leaf + 2));
    int32_t *lowest = malloc(sizeof *lowest * (n / per_leaf + 2));
    int nl = 0;
    uint32_t prev = 0;
    for (int i = 0; i == 0 || i < n; i += per_leaf) {
        uint32_t here = npages;
        uint8_t *p = new_page(T_LEAF);
        int k = n - i < per_leaf ? n - i : per_leaf;
        put16(p + H + 2, k);
        for (int j = 0; j < k; j++) {
            uint8_t *e = p + H + 8 + 10 * j;
            put32(e, (uint32_t)live[i + j].v[0].i);
            put32(e + 4, live[i + j].page);
            put16(e + 8, live[i + j].slot);
        }
        if (prev)
            put32(PAGE(prev) + H + 4, here);
        prev = here;
        lowest[nl] = k ? live[i].v[0].i : 0;
        level[nl++] = here;
        if (n == 0)
            break;
    }
    int per_node = (PS - 4 - H - 8) / 8 * 3 / 4;
    while (nl > 1) {
        int m = 0;
        for (int i = 0; i < nl; i += per_node + 1) {
            uint32_t here = npages;
            uint8_t *p = new_page(T_NODE);
            int k = nl - i - 1 < per_node ? nl - i - 1 : per_node;
            put16(p + H + 2, k);
            put32(p + H + 4, level[i]);
            for (int j = 0; j < k; j++) {
                put32(p + H + 8 + 8 * j, (uint32_t)lowest[i + 1 + j]);
                put32(p + H + 8 + 8 * j + 4, level[i + 1 + j]);
            }
            lowest[m] = lowest[i];
            level[m++] = here;
        }
        nl = m;
    }
    uint32_t root = level[0];
    free(level);
    free(lowest);
    free(live);
    return root;
}

static char *dup(const char *s)
{
    size_t n = strlen(s);
    char *t = malloc(n + 1);
    memcpy(t, s, n + 1);
    return t;
}

static int create(const char *path, const char *input)
{
    FILE *f = fopen(input, "r");
    if (!f) {
        fprintf(stderr, "cannot read %s\n", input);
        return 1;
    }
    static struct table tabs[MAXTAB];
    static char line[1 << 16];
    char pw[64] = "";
    int nt = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        struct table *tb = nt ? &tabs[nt - 1] : NULL;
        if (!strncmp(line, "password ", 9)) {
            snprintf(pw, sizeof pw, "%s", line + 9);
        } else if (!strncmp(line, "table ", 6) && nt < MAXTAB) {
            tb = &tabs[nt++];
            snprintf(tb->name, sizeof tb->name, "%s", line + 6);
        } else if (!strncmp(line, "col ", 4) && tb && tb->ncols < MAXCOL) {
            struct col *c = &tb->cols[tb->ncols++];
            char *sp = strchr(line + 4, ' ');
            *sp = 0;
            snprintf(c->name, sizeof c->name, "%s", line + 4);
            c->type = !strcmp(sp + 1, "int") ? INT : !strcmp(sp + 1, "real") ? REAL : TEXT;
        } else if (!strncmp(line, "row ", 4) && tb) {
            if (tb->nrows == tb->cap) {
                tb->cap = tb->cap ? 2 * tb->cap : 16;
                tb->rows = realloc(tb->rows, sizeof *tb->rows * tb->cap);
            }
            struct row *r = &tb->rows[tb->nrows++];
            memset(r, 0, sizeof *r);
            char *s = line + 4;
            for (int c = 0; c < tb->ncols; c++) {
                char *e = strchr(s, '|');
                if (e)
                    *e = 0;
                struct value *v = &r->v[c];
                if (!strcmp(s, "\\N"))
                    v->null = 1;
                else if (tb->cols[c].type == INT)
                    v->i = (int32_t)strtol(s, NULL, 10);
                else if (tb->cols[c].type == REAL)
                    v->r = strtod(s, NULL);
                else
                    v->t = dup(s);
                s = e ? e + 1 : s + strlen(s);
            }
        } else if (!strncmp(line, "del ", 4) && tb) {
            int32_t key = (int32_t)strtol(line + 4, NULL, 10);
            for (int i = 0; i < tb->nrows; i++)
                if (tb->rows[i].v[0].i == key)
                    tb->rows[i].deleted = 1;
        }
    }
    fclose(f);
    new_page(0);   /* the header */
    uint32_t cat = npages;
    new_page(T_CAT);
    for (int t = 0; t < nt; t++) {
        write_rows(&tabs[t]);
        tabs[t].root = write_index(&tabs[t]);
    }
    /* The catalogue: per table its name, columns (type, name), index root. */
    uint8_t *p = PAGE(cat);
    size_t k = H + 4;
    p[H + 1] = (uint8_t)nt;
    for (int t = 0; t < nt; t++) {
        struct table *tb = &tabs[t];
        size_t nl = strlen(tb->name);
        p[k++] = (uint8_t)nl;
        memcpy(p + k, tb->name, nl);
        k += nl;
        put32(p + k, tb->root);
        k += 4;
        p[k++] = (uint8_t)tb->ncols;
        for (int c = 0; c < tb->ncols; c++) {
            p[k++] = (uint8_t)tb->cols[c].type;
            size_t cl = strlen(tb->cols[c].name);
            p[k++] = (uint8_t)cl;
            memcpy(p + k, tb->cols[c].name, cl);
            k += cl;
        }
    }
    /* The header page. */
    size_t pwlen = strlen(pw);
    uint32_t key = key_of(pw, pwlen);
    uint8_t *h = PAGE(0) + H;
    memcpy(h, MAGIC, 6);
    k = 6;
""")
hput = {
    "version": f"    put16(h + k, {spec['version']});\n    k += 2;\n",
    "page_size": "    put16(h + k, PS);\n    k += 2;\n",
    "page_count": "    put32(h + k, npages);\n    k += 4;\n",
    "catalog": "    put32(h + k, cat);\n    k += 4;\n",
    "pwlen": "    h[k++] = (uint8_t)pwlen;\n",
}
S("".join(hput[f] for f in spec["header_order"]))
S(r"""    for (int i = 0; i < 16; i++)
        h[k + i] = (uint8_t)((i < (int)pwlen ? pw[i] : 0) ^ MASK[i]);
    for (uint32_t n = 0; n < npages; n++) {
        uint8_t *q = PAGE(n);
        put32(q + CK, page_check(q));
        if (n)
            crypt_page(q, key, n);
    }
    FILE *o = fopen(path, "wb");
    if (!o)
        return 1;
    fwrite(db, PS, npages, o);
    fclose(o);
    return 0;
}

/* Reading back. */
static uint8_t *rdb;
static uint32_t rpages, rkey;
static uint8_t page_buf[PS];

static const uint8_t *page(uint32_t n)
{
    if (n >= rpages) {
        fprintf(stderr, "page %u out of range\n", n);
        exit(1);
    }
    memcpy(page_buf, rdb + (size_t)n * PS, PS);
    if (n)
        crypt_page(page_buf, rkey, n);
    if (get32(page_buf + CK) != page_check(page_buf)) {
        fprintf(stderr, "page %u: bad checksum\n", n);
        exit(1);
    }
    return page_buf;
}

static void print_text(const uint8_t *s, uint32_t n)
{
    putchar('"');
    for (uint32_t i = 0; i < n; i++)
        putchar(s[i]);
    putchar('"');
}

static void print_row(const struct table *tb, const uint8_t *d, uint32_t s)
{
    size_t nb = (tb->ncols + 7) / 8, k = 0;
    uint8_t bm[2] = {0, 0};
    const uint8_t *r = d + (get16(d + H + 6 + 2 * s) & 0x7fff);
""")
if spec["bitmap"] == "before":
    S("    memcpy(bm, r, nb);\n    k = nb;\n")
else:
    # The bitmap after the values: its place found by walking them first.
    S(r"""    {
        /* The row ends where the one before it in the slot table starts
           (rows go down from the top of the page). */
        uint32_t end = s ? (get16(d + H + 6 + 2 * (s - 1)) & 0x7fff) : PS - 4 - H;
        memcpy(bm, d + end - nb, nb);
    }
""")
S(r"""    for (int c = 0; c < tb->ncols; c++) {
        if (c)
            putchar('|');
        if (""" + bit_get + r""") {
            printf("\\N");
            continue;
        }
        if (tb->cols[c].type == INT) {
            printf("%d", (int32_t)get32(r + k));
            k += 4;
        } else if (tb->cols[c].type == REAL) {
            double d;
            memcpy(&d, r + k, 8);
            printf("%.17g", d);
            k += 8;
        } else if (r[k++]) {
            uint32_t n = get32(r + k), next = get32(r + k + 4);
            k += 8;
            char *t = malloc(n + 1), *w = t;
            uint8_t keep[PS];
            memcpy(keep, page_buf, PS);
            while (next && w < t + n) {
                const uint8_t *q = page(next);
                uint32_t used = get16(q + H + 2);
                memcpy(w, q + H + 8, used);
                w += used;
                next = get32(q + H + 4);
            }
            memcpy(page_buf, keep, PS);
            print_text((uint8_t *)t, n);
            free(t);
        } else {
            uint32_t n;
            k += get_len(r + k, &n);
            print_text(r + k, n);
            k += n;
        }
    }
    putchar('\n');
}

static int dump(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 1;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    rdb = malloc(len);
    if (fread(rdb, 1, len, f) != (size_t)len || len < PS || memcmp(rdb + H, MAGIC, 6)) {
        fprintf(stderr, "not a database\n");
        return 1;
    }
    fclose(f);
    rpages = (uint32_t)(len / PS);
    const uint8_t *h = rdb + H;
    size_t k = 6;
    uint32_t version = 0, ps = 0, count = 0, cat = 0, pwlen = 0;
""")
hget = {
    "version": "    version = get16(h + k);\n    k += 2;\n",
    "page_size": "    ps = get16(h + k);\n    k += 2;\n",
    "page_count": "    count = get32(h + k);\n    k += 4;\n",
    "catalog": "    cat = get32(h + k);\n    k += 4;\n",
    "pwlen": "    pwlen = h[k++];\n",
}
S("".join(hget[f] for f in spec["header_order"]))
S(r"""    if (ps != PS || count != rpages || page_check(rdb) != get32(rdb + CK)) {
        fprintf(stderr, "not a database\n");
        return 1;
    }
    char pw[17];
    for (uint32_t i = 0; i < 16; i++)
        pw[i] = (char)(h[k + i] ^ MASK[i]);
    pw[pwlen < 16 ? pwlen : 16] = 0;
    rkey = key_of(pw, pwlen);
    printf("version %u, %u pages\n", version, count);
    static struct table tabs[MAXTAB];
    const uint8_t *p = page(cat);
    uint8_t catp[PS];
    memcpy(catp, p, PS);
    int nt = catp[H + 1];
    k = H + 4;
    for (int t = 0; t < nt && t < MAXTAB; t++) {
        struct table *tb = &tabs[t];
        size_t nl = catp[k++];
        memcpy(tb->name, catp + k, nl);
        tb->name[nl] = 0;
        k += nl;
        tb->root = get32(catp + k);
        k += 4;
        tb->ncols = catp[k++];
        for (int c = 0; c < tb->ncols; c++) {
            tb->cols[c].type = catp[k++];
            size_t cl = catp[k++];
            memcpy(tb->cols[c].name, catp + k, cl);
            tb->cols[c].name[cl] = 0;
            k += cl;
        }
    }
    for (int t = 0; t < nt; t++) {
        struct table *tb = &tabs[t];
        printf("table %s\n", tb->name);
        /* Down the index to its first leaf, then along the leaves. */
        uint32_t n = tb->root;
        for (;;) {
            p = page(n);
            if (p[H] == T_LEAF)
                break;
            if (p[H] != T_NODE) {
                fprintf(stderr, "page %u: not an index page\n", n);
                return 1;
            }
            n = get32(p + H + 4);
        }
        while (n) {
            uint8_t leaf[PS];
            memcpy(leaf, page(n), PS);
            int cnt = get16(leaf + H + 2);
            for (int j = 0; j < cnt; j++) {
                const uint8_t *e = leaf + H + 8 + 10 * j;
                uint32_t dp = get32(e + 4), s = get16(e + 8);
                const uint8_t *d = page(dp);
                uint32_t off = get16(d + H + 6 + 2 * s);
                if (d[H] != T_DATA || """ + is_del + r""")
                    continue;
                print_row(tb, d, s);
            }
            n = get32(leaf + H + 4);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "c") == 0)
        return create(argv[2], argv[3]);
    if (argc == 3 && strcmp(argv[1], "d") == 0)
        return dump(argv[2]);
    fprintf(stderr, "usage: %s c DB INPUT | d DB\n", argv[0]);
    return 2;
}
""")

if os.path.exists(out):
    shutil.rmtree(out)
os.makedirs(os.path.join(out, "sealed", "expected"))
os.makedirs(os.path.join(out, "sealed", "inputs"))
os.makedirs(os.path.join(out, "samples"))
c = os.path.join(out, "sealed", "prog.c")
open(c, "w").write("".join(src))
prog = os.path.join(out, "prog")
subprocess.run(["gcc", "-O2", "-s", "-Wno-format-truncation", "-o", prog, c], check=True)
json.dump(spec, open(os.path.join(out, "sealed", "spec.json"), "w"), indent=1)

words = ["alpha", "beta", "gamma", "delta", "north", "south", "invoice", "order", "paid", "open",
         "Oslo", "Bergen", "widget", "gadget", "blue", "green", "notes", "item"]
def text(long=False):
    n = rng.randint(60, 700) if long else rng.randint(0, 6)
    return " ".join(rng.choice(words) for _ in range(n))[: (2000 if long else 60)]
def pyval(t, s):
    if s == "\\N":
        return None
    return int(s) if t == "int" else float(s) if t == "real" else s

for smp in range(4):
    lines = []
    if spec["password"]:
        lines.append(f"password {spec['password']}")
    tables = []
    for _ in range(rng.randint(1, 3)):
        name = rng.choice(["Customers", "Orders", "Items", "Staff", "Notes", "Places"]) + str(rng.randint(1, 9))
        if any(t["name"] == name for t in tables):
            continue
        cols = [("id", "int")] + [(f"{rng.choice(['name', 'qty', 'price', 'memo', 'city', 'code'])}{i}",
                                    rng.choice(["int", "text", "real", "text"])) for i in range(rng.randint(1, 6))]
        nrows = rng.choice([0, 3, rng.randint(5, 60), rng.randint(100, 400)])
        keys = rng.sample(range(-5000, 100000), nrows)
        rows = []
        for k in keys:
            r = [str(k)]
            for _, t in cols[1:]:
                if rng.random() < 0.15:
                    r.append("\\N")
                elif t == "int":
                    r.append(str(rng.randint(-2**31, 2**31 - 1)))
                elif t == "real":
                    r.append(repr(round(rng.uniform(-1e6, 1e6), rng.randint(0, 4))))
                else:
                    r.append(text(long=rng.random() < 0.08))
            rows.append(r)
        deleted = set(rng.sample(keys, len(keys) // 6)) if keys else set()
        lines.append(f"table {name}")
        lines += [f"col {n} {t}" for n, t in cols]
        lines += ["row " + "|".join(r) for r in rows]
        lines += [f"del {k}" for k in sorted(deleted)]
        live = sorted((r for r in rows if int(r[0]) not in deleted), key=lambda r: int(r[0]))
        tables.append({"name": name, "columns": [[n, t] for n, t in cols],
                       "rows": [[pyval(t, v) for (_, t), v in zip(cols, r)] for r in live]})
    inp = os.path.join(out, "sealed", "inputs", f"sample{smp}.txt")
    open(inp, "w").write("\n".join(lines) + "\n")
    sample = os.path.join(out, "samples", f"sample{smp}.bin")
    subprocess.run([prog, "c", sample, inp], check=True)
    # The program reads it back as written (a generator check).
    dumped = subprocess.run([prog, "d", sample], check=True, capture_output=True, text=True).stdout.splitlines()
    want = []
    for t in tables:
        want.append(f"table {t['name']}")
        for r in t["rows"]:
            cells = []
            for (_, ty), v in zip(t["columns"], r):
                if v is None:
                    cells.append("\\N")
                elif ty == "text":
                    cells.append(f'"{v}"')
                elif ty == "real":
                    cells.append(repr(v))
                else:
                    cells.append(str(v))
            want.append("|".join(cells))
    got = [l for l in dumped[1:]]
    def norm(l):
        # %.17g against repr: compare reals by value.
        return l
    assert len(got) == len(want), f"{sample}: {len(got)} lines, want {len(want)}"
    for g, w in zip(got, want):
        if g != w:
            gc, wc = g.split("|"), w.split("|")
            assert len(gc) == len(wc) and all(a == b or (a[:1] != '"' and float(a) == float(b)) for a, b in zip(gc, wc)), f"{sample}:\n{g}\n{w}"
    json.dump({"tables": tables}, open(os.path.join(out, "sealed", "expected", f"sample{smp}.json"), "w"), indent=1)
print(f"{out}: prog and {len(os.listdir(os.path.join(out, 'samples')))} databases (sealed: spec, source, inputs, expected)")
