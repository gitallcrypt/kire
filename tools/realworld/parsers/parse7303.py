# Parser for prog7303's databases, from its decompiled code alone.
import json, struct, sys

PS = 512
MASK = bytes.fromhex("da1deccEb711102d2bb40628027d9f7f")
d = open(sys.argv[1], "rb").read()
assert d[4:10] == b"JNGKBH"
u16 = lambda b, o: struct.unpack_from("<H", b, o)[0]
u32 = lambda b, o: struct.unpack_from("<I", b, o)[0]

def fletcher(p):
    a = b = 0
    for i, c in enumerate(p):
        a = (a + (0 if i < 4 else c)) % 255
        b = (b + a) % 255
    return b << 8 | a

assert u16(d, 15) == PS
pwlen, cat, version, count = d[10], u32(d, 11), u16(d, 17), u32(d, 19)
assert fletcher(d[:PS]) == u32(d, 0)
pw = bytes(d[23 + i] ^ MASK[i] for i in range(16))[:pwlen]
key = 0
for c in pw:
    key = (key * 31 + c) & 0xffffffff
key = key | 1 if pwlen else 0

def page(n):
    p = bytearray(d[n * PS:(n + 1) * PS])
    if n and key:
        x = (key ^ (n * 0x9e3779b9)) & 0xffffffff
        for i in range(PS):
            x = (x * 0x343fd + 0x269ec3) & 0xffffffff
            p[i] ^= x >> 16 & 0xff
    assert fletcher(p) == u32(p, 0), f"page {n}"
    return p

c = page(cat)
tables, k = [], 8
for _ in range(c[5]):
    nl = c[k]; name = c[k + 1:k + 1 + nl].decode(); k += 1 + nl
    root = u32(c, k); k += 4
    cols = []
    ncols = c[k]; k += 1
    for _ in range(ncols):
        ty = c[k]; cl = c[k + 1]
        cols.append([c[k + 2:k + 2 + cl].decode(), {1: "int", 2: "text", 3: "real"}[ty]])
        k += 2 + cl
    tables.append({"name": name, "root": root, "columns": cols})

def overflow(n, length):
    out = b""
    while n and len(out) < length:
        p = page(n)
        out += bytes(p[12:12 + u16(p, 6)])
        n = u32(p, 8)
    return out[:length]

def row(t, p, off):
    cols = t["columns"]
    nb = (len(cols) + 7) // 8
    bm, k, vals = p[off:off + nb], off + nb, []
    for i, (_, ty) in enumerate(cols):
        if bm[i >> 3] >> (i & 7) & 1:
            vals.append(None)
        elif ty == "int":
            vals.append(struct.unpack_from("<i", p, k)[0]); k += 4
        elif ty == "real":
            vals.append(struct.unpack_from("<d", p, k)[0]); k += 8
        elif p[k] == 0:
            n = p[k + 1]
            vals.append(bytes(p[k + 2:k + 2 + n]).decode()); k += 2 + n
        else:
            n, first = u32(p, k + 1), u32(p, k + 5)
            vals.append(overflow(first, n).decode()); k += 9
    return vals

result = []
for t in tables:
    n = t["root"]
    while True:
        p = page(n)
        if p[4] == 0xed:
            break
        assert p[4] == 0x47, "not an index page"
        n = u32(p, 8)
    rows = []
    while n:
        leaf = page(n)
        for j in range(u16(leaf, 6)):
            e = 12 + 10 * j
            dp, s = u32(leaf, e + 4), u16(leaf, e + 8)
            p = page(dp)
            off = u16(p, 10 + 2 * s)
            if p[4] != 19 or off & 0x8000:
                continue
            rows.append(row(t, p, off & 0x7fff))
        n = u32(leaf, 8)
    result.append({"name": t["name"], "columns": t["columns"], "rows": rows})
print(json.dumps({"version": version, "tables": result}))
