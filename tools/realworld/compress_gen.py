#!/usr/bin/env python3
"""Real-world task 5 (NEXT 4): a program that compresses a file with a
scheme of its own, made from a seed that picks it: LZSS with a flag byte
per eight tokens and 16-bit match tokens, LZ77 written bit by bit, or
LZ77 with canonical Huffman codes for the literals and lengths (the code
lengths stored, four bits each); the window and length sizes (kept in the
header's flags byte, which the decoder reads), the smallest match, how a
distance is stored, the bit order, the byte order, the header's layout
and a checksum of the original. The analysis sees only the program
(stripped) and the files it made; the spec and the originals are sealed.

    compress_gen.py SEED [OUTDIR]   (default tools/realworld/out/compress-SEED)

OUTDIR/prog            the program (x86-64 Linux, gcc -O2, stripped):
                       prog c OUT FILE | prog t IN | prog x IN DIR
OUTDIR/samples/*.bin   files it made, one original each
OUTDIR/sealed/         spec.json, expected/*.json, the program's source and
                       the originals: not to be read by the analysis

score.py scores a parser for these as for the containers: it prints
{"version", "flags", "entries": [{"name", "size", "sha256"}]}, one entry.
"""
import hashlib, json, os, random, shutil, subprocess, sys

seed = int(sys.argv[1])
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "out", f"compress-{seed}")
rng = random.Random(seed)

def word():
    return "".join(rng.choice("ABCDEFGHIJKLMNOPRSTUVWXYZ") for _ in range(4))

spec = {
    "magic": word(),
    "method": rng.choice(["lzss", "bits", "huff"]),
    "wbits": rng.randint(10, 13),
    "min_match": rng.randint(2, 4),
    "dist": rng.choice(["minus1", "plain"]),
    "msb_first": rng.choice([True, False]),
    "endian": rng.choice(["little", "big"]),
    "header_order": rng.sample(["version", "flags", "size", "name"], 4),
    "version": rng.randint(1, 9),
    "check": rng.choice(["adler32", "fnv1a", "crc32", "none"]),
    "match_bit": rng.randint(0, 1),
}
# Length bits: what is left of a 16-bit token for LZSS; 3 to 5 otherwise.
spec["lbits"] = 16 - spec["wbits"] if spec["method"] == "lzss" else rng.randint(3, 5)
spec["flags"] = (spec["wbits"] - 8) | (spec["min_match"] - 2) << 4 | rng.randint(0, 3) << 6
be = spec["endian"] == "big"
M = {"lzss": 0, "bits": 1, "huff": 2}[spec["method"]]

def put32():
    sh = [24, 16, 8, 0] if be else [0, 8, 16, 24]
    return "".join(f"    b[{i}] = (uint8_t)(v >> {s});\n" for i, s in enumerate(sh))

def get32():
    sh = [24, 16, 8, 0] if be else [0, 8, 16, 24]
    return " | ".join(f"(uint32_t)p[{i}] << {s}" for i, s in enumerate(sh))

src = []
S = src.append
S(f"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[4] = {{'{spec['magic'][0]}', '{spec['magic'][1]}', '{spec['magic'][2]}', '{spec['magic'][3]}'}};

static uint8_t *slurp(const char *path, size_t *n)
{{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(len ? len : 1);
    *n = fread(b, 1, len, f);
    fclose(f);
    return b;
}}

static void put32(uint8_t *b, uint32_t v)
{{
{put32()}}}

static uint32_t get32(const uint8_t *p)
{{
    return {get32()};
}}
""")
# The checksum of the original.
if spec["check"] == "adler32":
    S("""
static uint32_t check(const uint8_t *p, size_t n)
{
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n; i++) {
        a = (a + p[i]) % 65521;
        b = (b + a) % 65521;
    }
    return b << 16 | a;
}
""")
elif spec["check"] == "fnv1a":
    S("""
static uint32_t check(const uint8_t *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}
""")
elif spec["check"] == "crc32":
    S("""
static uint32_t check(const uint8_t *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = c & 1 ? (c >> 1) ^ 0xedb88320u : c >> 1;
    }
    return ~c;
}
""")
# Bits, one at a time, in the order the seed picked.
msb = spec["msb_first"]
S(f"""
static uint8_t *bw;
static size_t bwn;
static unsigned bacc, bcnt;

static void put_bit(unsigned b)
{{
    {"bacc = bacc << 1 | b;" if msb else "bacc |= b << bcnt;"}
    if (++bcnt == 8) {{
        bw[bwn++] = (uint8_t)bacc;
        bacc = 0;
        bcnt = 0;
    }}
}}

static void put_bits(unsigned v, int n)
{{
    while (n--)
        put_bit(v >> n & 1);
}}

static void flush_bits(void)
{{
    if (bcnt) {{
        bw[bwn++] = (uint8_t)({"bacc << (8 - bcnt)" if msb else "bacc"});
        bacc = 0;
        bcnt = 0;
    }}
}}

static const uint8_t *br, *brend;
static unsigned racc, rcnt;

static unsigned get_bit(void)
{{
    if (!rcnt) {{
        racc = br < brend ? *br++ : 0;
        rcnt = 8;
    }}
    rcnt--;
    return {"racc >> rcnt & 1" if msb else "racc >> (7 - rcnt) & 1"};
}}

static unsigned get_bits(int n)
{{
    unsigned v = 0;
    while (n--)
        v = v << 1 | get_bit();
    return v;
}}
""")
# The longest match before i, within the window.
dist_store = "d - 1" if spec["dist"] == "minus1" else "d"
dist_load = "+ 1" if spec["dist"] == "minus1" else ""
maxd = "(1u << wbits)" if spec["dist"] == "minus1" else "((1u << wbits) - 1)"
S(f"""
static size_t longest(const uint8_t *in, size_t i, size_t n, unsigned wbits, unsigned minm, unsigned lbits, unsigned *dist)
{{
    size_t best = 0, maxl = minm + (1u << lbits) - 1;
    size_t lo = i > {maxd} ? i - {maxd} : 0;
    for (size_t j = lo; j < i; j++) {{
        size_t l = 0;
        while (l < maxl && i + l < n && in[j + l] == in[i + l])
            l++;
        if (l > best) {{
            best = l;
            *dist = (unsigned)(i - j);
        }}
    }}
    return best >= minm ? best : 0;
}}
""")
mb = spec["match_bit"]
if spec["method"] == "lzss":
    tok_put = ("    out[o++] = (uint8_t)(t >> 8);\n    out[o++] = (uint8_t)t;\n" if be else
               "    out[o++] = (uint8_t)t;\n    out[o++] = (uint8_t)(t >> 8);\n")
    tok_get = "(unsigned)in[i] << 8 | in[i + 1]" if be else "(unsigned)in[i] | (unsigned)in[i + 1] << 8"
    S(f"""
static size_t pack(const uint8_t *in, size_t n, uint8_t *out, unsigned wbits, unsigned minm)
{{
    unsigned lbits = 16 - wbits;
    size_t o = 0, flagat = 0;
    int nt = 8;
    for (size_t i = 0; i < n;) {{
        if (nt == 8) {{
            flagat = o++;
            out[flagat] = 0;
            nt = 0;
        }}
        unsigned d = 0;
        size_t l = longest(in, i, n, wbits, minm, lbits, &d);
        if (l) {{
            unsigned t = ({dist_store}) << lbits | (unsigned)(l - minm);
            {"out[flagat] |= 1 << nt;" if mb else ""}
{tok_put}            i += l;
        }} else {{
            {"" if mb else "out[flagat] |= 1 << nt;"}
            out[o++] = in[i++];
        }}
        nt++;
    }}
    return o;
}}

static size_t unpack(const uint8_t *in, size_t n, uint8_t *out, size_t size, unsigned wbits, unsigned minm)
{{
    unsigned lbits = 16 - wbits;
    size_t o = 0, i = 0;
    while (o < size && i < n) {{
        unsigned fl = in[i++];
        for (int k = 0; k < 8 && o < size && i < n; k++) {{
            if ({"" if mb else "!"}(fl >> k & 1)) {{
                unsigned t = {tok_get};
                i += 2;
                size_t d = (t >> lbits) {dist_load}, l = (t & ((1u << lbits) - 1)) + minm;
                while (l-- && o < size) {{
                    out[o] = out[o - d];
                    o++;
                }}
            }} else {{
                out[o++] = in[i++];
            }}
        }}
    }}
    return o;
}}
""")
elif spec["method"] == "bits":
    lb = spec["lbits"]
    S(f"""
static size_t pack(const uint8_t *in, size_t n, uint8_t *out, unsigned wbits, unsigned minm)
{{
    bw = out;
    bwn = 0;
    for (size_t i = 0; i < n;) {{
        unsigned d = 0;
        size_t l = longest(in, i, n, wbits, minm, {lb}, &d);
        if (l) {{
            put_bit({mb});
            put_bits({dist_store}, wbits);
            put_bits((unsigned)(l - minm), {lb});
            i += l;
        }} else {{
            put_bit({1 - mb});
            put_bits(in[i++], 8);
        }}
    }}
    flush_bits();
    return bwn;
}}

static size_t unpack(const uint8_t *in, size_t n, uint8_t *out, size_t size, unsigned wbits, unsigned minm)
{{
    br = in;
    brend = in + n;
    rcnt = 0;
    size_t o = 0;
    while (o < size) {{
        if (get_bit() == {mb}) {{
            size_t d = get_bits(wbits) {dist_load};
            size_t l = get_bits({lb}) + minm;
            while (l-- && o < size) {{
                out[o] = out[o - d];
                o++;
            }}
        }} else {{
            out[o++] = (uint8_t)get_bits(8);
        }}
    }}
    return o;
}}
""")
else:
    lb = spec["lbits"]
    S(f"""
#define NSYM (257 + (1 << {lb}))

/* Code lengths from the symbols' counts (at most 15 bits: the counts are
   halved until they fit). */
static void lengths(const unsigned *freq, uint8_t *len)
{{
    unsigned f[NSYM], w[2 * NSYM];
    int parent[2 * NSYM], alive[2 * NSYM];
    memcpy(f, freq, sizeof f);
    for (;;) {{
        int m = 0;
        for (int s = 0; s < NSYM; s++) {{
            w[s] = f[s];
            alive[s] = f[s] != 0;
            parent[s] = -1;
            m += alive[s];
        }}
        int nn = NSYM;
        memset(len, 0, NSYM);
        if (m == 1) {{
            for (int s = 0; s < NSYM; s++)
                if (f[s])
                    len[s] = 1;
            return;
        }}
        while (m > 1) {{
            int a = -1, b = -1;
            for (int s = 0; s < nn; s++) {{
                if (!alive[s])
                    continue;
                if (a < 0 || w[s] < w[a]) {{
                    b = a;
                    a = s;
                }} else if (b < 0 || w[s] < w[b])
                    b = s;
            }}
            alive[a] = alive[b] = 0;
            w[nn] = w[a] + w[b];
            alive[nn] = 1;
            parent[nn] = -1;
            parent[a] = parent[b] = nn;
            nn++;
            m--;
        }}
        int ok = 1;
        for (int s = 0; s < NSYM; s++) {{
            if (!f[s])
                continue;
            int d = 0;
            for (int x = s; parent[x] >= 0; x = parent[x])
                d++;
            len[s] = (uint8_t)d;
            if (d > 15)
                ok = 0;
        }}
        if (ok)
            return;
        for (int s = 0; s < NSYM; s++)
            if (f[s])
                f[s] = f[s] / 2 + 1;
    }}
}}

/* Canonical codes, as deflate gives them. */
static void codes(const uint8_t *len, unsigned *code)
{{
    unsigned count[16] = {{0}}, next[16];
    for (int s = 0; s < NSYM; s++)
        count[len[s]]++;
    count[0] = 0;
    unsigned c = 0;
    for (int b = 1; b < 16; b++) {{
        c = (c + count[b - 1]) << 1;
        next[b] = c;
    }}
    for (int s = 0; s < NSYM; s++)
        if (len[s])
            code[s] = next[len[s]]++;
}}

static size_t pack(const uint8_t *in, size_t n, uint8_t *out, unsigned wbits, unsigned minm)
{{
    unsigned freq[NSYM] = {{0}}, code[NSYM];
    uint8_t len[NSYM];
    unsigned *toks = malloc((n + 1) * 2 * sizeof *toks);
    size_t nt = 0;
    for (size_t i = 0; i < n;) {{
        unsigned d = 0;
        size_t l = longest(in, i, n, wbits, minm, {lb}, &d);
        if (l) {{
            toks[nt++] = 257 + (unsigned)(l - minm);
            toks[nt++] = {dist_store};
            freq[257 + l - minm]++;
            i += l;
        }} else {{
            toks[nt++] = in[i];
            freq[in[i++]]++;
        }}
    }}
    freq[256]++;
    lengths(freq, len);
    codes(len, code);
    size_t o = 0;
    for (int s = 0; s < NSYM; s += 2)
        out[o++] = (uint8_t)(len[s] << 4 | (s + 1 < NSYM ? len[s + 1] : 0));
    bw = out + o;
    bwn = 0;
    for (size_t t = 0; t < nt; t++) {{
        unsigned s = toks[t];
        put_bits(code[s], len[s]);
        if (s > 256)
            put_bits(toks[++t], wbits);
    }}
    put_bits(code[256], len[256]);
    flush_bits();
    free(toks);
    return o + bwn;
}}

/* One symbol: the code read a bit at a time against the counts of each
   length (as zlib's puff does). */
static int decode(const unsigned *count, const unsigned *sym)
{{
    int code = 0, first = 0, index = 0;
    for (int l = 1; l < 16; l++) {{
        code |= get_bit();
        int c = count[l];
        if (code - c < first)
            return sym[index + (code - first)];
        index += c;
        first += c;
        first <<= 1;
        code <<= 1;
    }}
    return -1;
}}

static size_t unpack(const uint8_t *in, size_t n, uint8_t *out, size_t size, unsigned wbits, unsigned minm)
{{
    uint8_t len[NSYM];
    unsigned count[16] = {{0}}, offs[16], sym[NSYM];
    size_t i = 0;
    for (int s = 0; s < NSYM; s += 2) {{
        len[s] = in[i] >> 4;
        if (s + 1 < NSYM)
            len[s + 1] = in[i] & 15;
        i++;
    }}
    for (int s = 0; s < NSYM; s++)
        count[len[s]]++;
    count[0] = 0;
    offs[1] = 0;
    for (int b = 1; b < 15; b++)
        offs[b + 1] = offs[b] + count[b];
    for (int s = 0; s < NSYM; s++)
        if (len[s])
            sym[offs[len[s]]++] = (unsigned)s;
    br = in + i;
    brend = in + n;
    rcnt = 0;
    size_t o = 0;
    for (;;) {{
        int s = decode(count, sym);
        if (s < 0 || s == 256)
            break;
        if (s < 256) {{
            if (o < size)
                out[o++] = (uint8_t)s;
            continue;
        }}
        size_t l = (size_t)(s - 257) + minm;
        size_t d = get_bits(wbits) {dist_load};
        while (l-- && o < size) {{
            out[o] = out[o - d];
            o++;
        }}
    }}
    return o;
}}
""")
# The file: header fields in the seed's order, the packed data, the check.
put_h = {
    "version": "    hdr[k++] = VERSION;\n",
    "flags": "    hdr[k++] = FLAGS;\n",
    "size": "    put32(hdr + k, (uint32_t)n);\n    k += 4;\n",
    "name": "    hdr[k++] = (uint8_t)nl;\n    memcpy(hdr + k, name, nl);\n    k += nl;\n",
}
get_h = {
    "version": "    unsigned version = p[k++];\n",
    "flags": "    unsigned flags = p[k++];\n",
    "size": "    size_t size = get32(p + k);\n    k += 4;\n",
    "name": "    size_t nl = p[k++];\n    if (k + nl > n)\n        return bad();\n    memcpy(name, p + k, nl);\n    name[nl] = 0;\n    k += nl;\n",
}
check_put = "    put32(buf + k, check(data, n));\n    k += 4;\n" if spec["check"] != "none" else ""
check_len = 4 if spec["check"] != "none" else 0
check_get = ("""    if (get32(p + n - 4) != check(outb, got)) {
        fprintf(stderr, "checksum does not match\\n");
        return 1;
    }
""" if spec["check"] != "none" else "")
S(f"""
#define VERSION {spec['version']}
#define FLAGS 0x{spec['flags']:02x}

static int bad(void)
{{
    fprintf(stderr, "not a packed file\\n");
    return 1;
}}

static int create(const char *outp, const char *file)
{{
    size_t n;
    uint8_t *data = slurp(file, &n);
    if (!data) {{
        fprintf(stderr, "cannot read %s\\n", file);
        return 1;
    }}
    const char *name = strrchr(file, '/');
    name = name ? name + 1 : file;
    size_t nl = strlen(name);
    if (nl > 255)
        nl = 255;
    uint8_t *buf = malloc(2 * n + 1024), hdr[300];
    size_t k = 0;
    memcpy(hdr, MAGIC, 4);
    k = 4;
""" + "".join(put_h[f] for f in spec["header_order"]) + f"""    memcpy(buf, hdr, k);
    k += pack(data, n, buf + k, (FLAGS & 15) + 8, (FLAGS >> 4 & 3) + 2);
{check_put}    FILE *o = fopen(outp, "wb");
    if (!o)
        return 1;
    fwrite(buf, 1, k, o);
    fclose(o);
    return 0;
}}

static int extract(const char *path, const char *dir)
{{
    size_t n;
    uint8_t *p = slurp(path, &n);
    char name[300];
    if (!p || n < 8 || memcmp(p, MAGIC, 4) != 0)
        return bad();
    size_t k = 4;
""" + "".join(get_h[f] for f in spec["header_order"]) + f"""    if (version != VERSION)
        return bad();
    uint8_t *outb = malloc(size + 1);
    size_t got = unpack(p + k, n - k - {check_len}, outb, size, (flags & 15) + 8, (flags >> 4 & 3) + 2);
{check_get}    printf("version %u, flags 0x%02x\\n%8zu  %s\\n", version, flags, got, name);
    if (dir) {{
        char outp[700];
        snprintf(outp, sizeof outp, "%s/%s", dir, name);
        FILE *o = fopen(outp, "wb");
        if (!o)
            return 1;
        fwrite(outb, 1, got, o);
        fclose(o);
    }}
    return 0;
}}

int main(int argc, char **argv)
{{
    if (argc == 4 && strcmp(argv[1], "c") == 0)
        return create(argv[2], argv[3]);
    if (argc == 3 && strcmp(argv[1], "t") == 0)
        return extract(argv[2], NULL);
    if (argc == 4 && strcmp(argv[1], "x") == 0)
        return extract(argv[2], argv[3]);
    fprintf(stderr, "usage: %s c OUT FILE | t IN | x IN DIR\\n", argv[0]);
    return 2;
}}
""")

if os.path.exists(out):
    shutil.rmtree(out)
os.makedirs(os.path.join(out, "sealed", "expected"))
os.makedirs(os.path.join(out, "samples"))
c = os.path.join(out, "sealed", "prog.c")
open(c, "w").write("".join(src))
prog = os.path.join(out, "prog")
subprocess.run(["gcc", "-O2", "-s", "-o", prog, c], check=True)
json.dump(spec, open(os.path.join(out, "sealed", "spec.json"), "w"), indent=1)
work = os.path.join(out, "sealed", "inputs")
words = ["alpha", "beta", "gamma", "delta", "report", "budget", "notes", "photo", "log", "data"]
for s, kind in enumerate(["text", "runs", "mixed", "random", "text"]):
    name = f"{rng.choice(words)}{rng.randint(1, 99)}.{ {'text': 'txt', 'runs': 'img', 'mixed': 'dat', 'random': 'bin'}[kind] }"
    if kind == "text":
        data = (" ".join(rng.choice(words) for _ in range(rng.randint(50, 900))) + "\n").encode()
    elif kind == "runs":
        data = b"".join(bytes([rng.randint(0, 255)]) * rng.randint(1, 60) for _ in range(rng.randint(20, 150)))
    elif kind == "mixed":
        parts = []
        for _ in range(rng.randint(10, 40)):
            parts.append(rng.choice([
                bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 30))),
                rng.choice(words).encode() * rng.randint(1, 8),
                bytes([0]) * rng.randint(1, 50),
            ]))
        data = b"".join(parts)
    else:
        data = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 2000)))
    path = os.path.join(work, f"s{s}", name)
    os.makedirs(os.path.dirname(path))
    open(path, "wb").write(data)
    sample = os.path.join(out, "samples", f"sample{s}.bin")
    subprocess.run([prog, "c", sample, path], check=True)
    # The program reads it back right (a generator check, not the test).
    chk = os.path.join(out, "sealed", "check", f"s{s}")
    os.makedirs(chk)
    subprocess.run([prog, "x", sample, chk], check=True, capture_output=True)
    assert open(os.path.join(chk, name), "rb").read() == data, f"{sample} does not unpack"
    expected = {
        "version": spec["version"],
        "flags": spec["flags"],
        "entries": [{"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}],
    }
    json.dump(expected, open(os.path.join(out, "sealed", "expected", f"sample{s}.json"), "w"), indent=1)
print(f"{out}: prog and {len(os.listdir(os.path.join(out, 'samples')))} samples (sealed: spec, source, originals, expected)")
