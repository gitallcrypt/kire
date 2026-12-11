#!/usr/bin/env python3
"""Real-world task 4 (NEXT 4): a program that packs files into a chunked
container of its own (RIFF/PNG-like), made from a seed that picks the
details: magic, byte order, the header's fields and their order, how a
chunk's length is written (32 bits or a variable-length integer), where a
chunk's CRC-32 goes (or none), its flag bits, a run-length compression and
an XOR key. The analysis sees only the program (stripped) and the sample
files it made; the spec and what each sample holds are sealed.

    container_gen.py SEED [OUTDIR]   (default tools/realworld/out/container-SEED)

OUTDIR/prog            the program (x86-64 Linux, gcc -O2, stripped)
OUTDIR/samples/*.bin   containers it made
OUTDIR/sealed/         spec.json, expected/*.json, the program's source:
                       not to be read by the analysis
"""
import hashlib, json, os, random, shutil, subprocess, sys

seed = int(sys.argv[1])
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "out", f"container-{seed}")
rng = random.Random(seed)

def word():
    return "".join(rng.choice("ABCDEFGHIJKLMNOPRSTUVWXYZ") for _ in range(4))

spec = {
    "magic": word(),
    "endian": rng.choice(["little", "big"]),
    "header_order": rng.sample(["version", "flags", "count"], 3),
    "version": rng.randint(1, 9),
    "length": rng.choice(["u32", "varint"]),
    "chunk_order": rng.choice(["len_flags", "flags_len"]),
    "crc": rng.choice(["none", "after", "before"]),
    "rle_bit": rng.randint(0, 7),
    "xor": rng.choice([True, False]),
    "file_tag": word(),
    "end_tag": word(),
    "name_len": rng.choice(["u8", "u16"]),
}
spec["flags"] = rng.randint(1, 0xff) | (0x100 if spec["xor"] else 0)
be = spec["endian"] == "big"

def put(n, w):
    if be:
        return "".join(f"    buf[k++] = (uint8_t)(v >> {8 * (w - 1 - i)});\n" for i in range(w)).replace("v", n)
    return "".join(f"    buf[k++] = (uint8_t)(v >> {8 * i});\n" for i in range(w)).replace("v", n)

def get(w):
    if be:
        parts = [f"((uint32_t)p[{i}] << {8 * (w - 1 - i)})" for i in range(w)]
    else:
        parts = [f"((uint32_t)p[{i}] << {8 * i})" for i in range(w)]
    return " | ".join(parts)

fields = {"version": 2, "flags": 2, "count": 4}
src = []
S = src.append
S("""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static uint32_t crc_table[256];

static void crc_init(void)
{
    for (uint32_t n = 0; n < 256; n++) {
        uint32_t c = n;
        for (int k = 0; k < 8; k++)
            c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
        crc_table[n] = c;
    }
}

static uint32_t crc32(uint32_t c, const uint8_t *p, size_t n)
{
    c = ~c;
    while (n--)
        c = crc_table[(c ^ *p++) & 0xff] ^ (c >> 8);
    return ~c;
}

static uint8_t *slurp(const char *path, size_t *n)
{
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
}
""")
# Run-length: [count][byte] pairs where count = 1..255.
S("""
static size_t rle(const uint8_t *in, size_t n, uint8_t *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        size_t r = 1;
        while (i + r < n && in[i + r] == in[i] && r < 255)
            r++;
        out[o++] = (uint8_t)r;
        out[o++] = in[i];
        i += r;
    }
    return o;
}

static size_t unrle(const uint8_t *in, size_t n, uint8_t *out)
{
    size_t o = 0;
    for (size_t i = 0; i + 1 < n; i += 2)
        for (int r = 0; r < in[i]; r++)
            out[o++] = in[i + 1];
    return o;
}
""")
# Writing a length.
if spec["length"] == "u32":
    S("static size_t put_len(uint8_t *buf, uint32_t v)\n{\n    size_t k = 0;\n" + put("v", 4) + "    return k;\n}\n")
    S("static size_t get_len(const uint8_t *p, uint32_t *v)\n{\n    *v = " + get(4) + ";\n    return 4;\n}\n")
else:
    S("""static size_t put_len(uint8_t *buf, uint32_t v)
{
    size_t k = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        buf[k++] = b | (v ? 0x80 : 0);
    } while (v);
    return k;
}
static size_t get_len(const uint8_t *p, uint32_t *v)
{
    size_t k = 0;
    int s = 0;
    *v = 0;
    do {
        *v |= (uint32_t)(p[k] & 0x7f) << s;
        s += 7;
    } while (p[k++] & 0x80);
    return k;
}
""")
S("static size_t put32(uint8_t *buf, uint32_t v)\n{\n    size_t k = 0;\n" + put("v", 4) + "    return k;\n}\n")
S("static uint32_t get32(const uint8_t *p)\n{\n    return " + get(4) + ";\n}\n")
S("static size_t put16(uint8_t *buf, uint32_t v)\n{\n    size_t k = 0;\n" + put("v", 2) + "    return k;\n}\n")
S("static uint32_t get16(const uint8_t *p)\n{\n    return " + get(2) + ";\n}\n")

key_expr = "(uint8_t)(0x5a ^ (i * 7) ^ key)" if spec["xor"] else None
# One chunk written.
chunk = ["static size_t put_chunk(uint8_t *buf, const char *tag, const uint8_t *data, uint32_t n, uint8_t flags)\n{\n    size_t k = 0;\n"]
crc_line = "    uint32_t c = crc32(crc32(0, (const uint8_t *)tag, 4), data, n);\n"
chunk.append("    memcpy(buf, tag, 4);\n    k = 4;\n")
if spec["crc"] == "before":
    chunk.append(crc_line + "    k += put32(buf + k, c);\n")
if spec["chunk_order"] == "len_flags":
    chunk.append("    k += put_len(buf + k, n);\n    buf[k++] = flags;\n")
else:
    chunk.append("    buf[k++] = flags;\n    k += put_len(buf + k, n);\n")
chunk.append("    memcpy(buf + k, data, n);\n    k += n;\n")
if spec["crc"] == "after":
    chunk.append(crc_line + "    k += put32(buf + k, c);\n")
chunk.append("    return k;\n}\n")
S("".join(chunk))

S(f"""
static const char MAGIC[4] = {{'{spec['magic'][0]}', '{spec['magic'][1]}', '{spec['magic'][2]}', '{spec['magic'][3]}'}};
static const char FILE_TAG[4] = {{'{spec['file_tag'][0]}', '{spec['file_tag'][1]}', '{spec['file_tag'][2]}', '{spec['file_tag'][3]}'}};
static const char END_TAG[4] = {{'{spec['end_tag'][0]}', '{spec['end_tag'][1]}', '{spec['end_tag'][2]}', '{spec['end_tag'][3]}'}};
""")
# Create.
hdr = []
for f in spec["header_order"]:
    w = fields[f]
    val = {"version": str(spec["version"]), "flags": f"0x{spec['flags']:x}", "count": "(uint32_t)nfiles"}[f]
    hdr.append(f"    k += put{8 * w}(buf + k, {val});\n")
S("""
static int create(const char *out, char **files, int nfiles)
{
    size_t cap = 1 << 16;
    for (int i = 0; i < nfiles; i++) {
        struct stat st;
        if (stat(files[i], &st) == 0)
            cap += 3 * (size_t)st.st_size + 600;
    }
    uint8_t *buf = malloc(cap), *tmp = malloc(cap), *body = malloc(cap);
    size_t k = 0;
    memcpy(buf, MAGIC, 4);
    k = 4;
""" + "".join(hdr) + ("""    uint8_t key = (uint8_t)(nfiles * 13 + 0x21);
    buf[k++] = key;
""" if spec["xor"] else "") + """    for (int f = 0; f < nfiles; f++) {
        size_t n;
        uint8_t *data = slurp(files[f], &n);
        if (!data) {
            fprintf(stderr, "cannot read %s\\n", files[f]);
            return 1;
        }
        const char *name = strrchr(files[f], '/');
        name = name ? name + 1 : files[f];
        size_t nl = strlen(name), b = 0;
""" + ("        b += put16(body, (uint32_t)nl);\n" if spec["name_len"] == "u16" else "        body[b++] = (uint8_t)nl;\n") + """        memcpy(body + b, name, nl);
        b += nl;
        uint8_t flags = 0;
        size_t r = rle(data, n, tmp);
        if (r < n) {
            memcpy(body + b, tmp, r);
            b += r;
            flags |= """ + f"0x{1 << spec['rle_bit']:02x}" + """;
        } else {
            memcpy(body + b, data, n);
            b += n;
        }
""" + ("""        for (size_t i = 0; i < b; i++)
            body[i] ^= """ + key_expr + """;
""" if spec["xor"] else "") + """        k += put_chunk(buf + k, FILE_TAG, body, (uint32_t)b, flags);
        free(data);
    }
    k += put_chunk(buf + k, END_TAG, (const uint8_t *)"", 0, 0);
    FILE *o = fopen(out, "wb");
    if (!o)
        return 1;
    fwrite(buf, 1, k, o);
    fclose(o);
    return 0;
}
""")
# Read back (list / extract).
rd = []
off = 4
for f in spec["header_order"]:
    w = fields[f]
    rd.append(f"    uint32_t {f} = get{8 * w}(p + {off});\n")
    off += w
S("""
static int walk(const char *path, const char *dir)
{
    size_t n;
    uint8_t *p = slurp(path, &n);
    if (!p || n < 4 || memcmp(p, MAGIC, 4) != 0) {
        fprintf(stderr, "not an archive\\n");
        return 1;
    }
""" + "".join(rd) + (f"""    uint8_t key = p[{off}];
""" if spec["xor"] else "") + f"""    size_t at = {off + (1 if spec['xor'] else 0)};
    printf("version %u, flags %u, %u files\\n", version, flags, count);
    uint8_t *tmp = malloc(n * 255 + 1);
    while (at + 4 <= n) {{
        const uint8_t *tag = p + at;
        at += 4;
        uint32_t len;
        uint8_t fl;
""" + ("        uint32_t c = get32(p + at);\n        at += 4;\n" if spec["crc"] == "before" else "") + (
"        at += get_len(p + at, &len);\n        fl = p[at++];\n" if spec["chunk_order"] == "len_flags" else
"        fl = p[at++];\n        at += get_len(p + at, &len);\n") + """        uint8_t *data = p + at;
        at += len;
""" + ("        uint32_t c = get32(p + at);\n        at += 4;\n" if spec["crc"] == "after" else "") + ("""        if (c != crc32(crc32(0, tag, 4), data, len)) {
            fprintf(stderr, "bad chunk\\n");
            return 1;
        }
""" if spec["crc"] != "none" else "") + """        if (memcmp(tag, END_TAG, 4) == 0)
            break;
        if (memcmp(tag, FILE_TAG, 4) != 0)
            continue;
""" + ("""        for (size_t i = 0; i < len; i++)
            data[i] ^= """ + key_expr + """;
""" if spec["xor"] else "") + ("        size_t b = 2;\n        size_t nl = get16(data);\n" if spec["name_len"] == "u16" else "        size_t b = 1;\n        size_t nl = data[0];\n") + """        char name[300];
        memcpy(name, data + b, nl);
        name[nl] = 0;
        b += nl;
        const uint8_t *content = data + b;
        size_t cn = len - b;
        if (fl & """ + f"0x{1 << spec['rle_bit']:02x}" + """) {
            cn = unrle(content, cn, tmp);
            content = tmp;
        }
        printf("%8zu  %s\\n", cn, name);
        if (dir) {
            char outp[700];
            snprintf(outp, sizeof outp, "%s/%s", dir, name);
            FILE *o = fopen(outp, "wb");
            if (o) {
                fwrite(content, 1, cn, o);
                fclose(o);
            }
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    crc_init();
    if (argc >= 4 && strcmp(argv[1], "c") == 0)
        return create(argv[2], argv + 3, argc - 3);
    if (argc == 3 && strcmp(argv[1], "t") == 0)
        return walk(argv[2], NULL);
    if (argc == 4 && strcmp(argv[1], "x") == 0)
        return walk(argv[2], argv[3]);
    fprintf(stderr, "usage: %s c ARCHIVE FILE... | t ARCHIVE | x ARCHIVE DIR\\n", argv[0]);
    return 2;
}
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
# Samples: a few sets of files (text, repetitive, random), each packed.
work = os.path.join(out, "sealed", "inputs")
os.makedirs(work)
words = ["alpha", "beta", "gamma", "delta", "report", "budget", "notes", "photo", "log", "data"]
for s in range(4):
    files = []
    for i in range(rng.randint(1, 4)):
        kind = rng.choice(["text", "runs", "random"])
        name = f"{rng.choice(words)}{rng.randint(1, 99)}.{ {'text': 'txt', 'runs': 'img', 'random': 'bin'}[kind] }"
        if kind == "text":
            data = (" ".join(rng.choice(words) for _ in range(rng.randint(5, 300))) + "\n").encode()
        elif kind == "runs":
            data = b"".join(bytes([rng.randint(0, 255)]) * rng.randint(1, 40) for _ in range(rng.randint(5, 200)))
        else:
            data = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 3000)))
        path = os.path.join(work, f"s{s}", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            continue
        open(path, "wb").write(data)
        files.append((name, data, path))
    sample = os.path.join(out, "samples", f"sample{s}.bin")
    subprocess.run([prog, "c", sample] + [f[2] for f in files], check=True)
    expected = {
        "version": spec["version"],
        "flags": spec["flags"],
        "entries": [{"name": n, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()} for n, d, _ in files],
    }
    json.dump(expected, open(os.path.join(out, "sealed", "expected", f"sample{s}.json"), "w"), indent=1)
print(f"{out}: prog and {len(os.listdir(os.path.join(out, 'samples')))} samples (sealed: spec, source, expected)")
