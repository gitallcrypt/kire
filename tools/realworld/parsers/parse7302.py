# Parser for prog7302's databases, from its decompiled code alone.
import json, struct, sys, zlib

PS = 1024
MASK = bytes.fromhex("28b5e98ac9eeab8872138ace7fb3d936")
d = open(sys.argv[1], "rb").read()
assert d[0:6] == b"YVBBSM"
u16 = lambda b, o: struct.unpack_from(">H", b, o)[0]
u32 = lambda b, o: struct.unpack_from(">I", b, o)[0]

def check(p):
    # CRC-32 of the page with its last four bytes (the checksum) as zero.
    return zlib.crc32(bytes(p[:PS - 4]) + b"\0\0\0\0")

assert u16(d, 6) == PS
pwlen, count, version, cat = d[8], u32(d, 9), u16(d, 13), u32(d, 15)
assert check(d[:PS]) == u32(d, PS - 4)
pw = bytes(d[19 + i] ^ MASK[i] for i in range(16))[:pwlen]
key = 0
for c in pw:
    key = (key * 31 + c) & 0xffffffff
key = key | 1 if pwlen else 0

def page(n):
    p = bytearray(d[n * PS:(n + 1) * PS])
    if n and key:
        x = (key ^ (n * 0x9e3779b9)) & 0xffffffff
        for i in range(PS):
            x = (x * 0x41c64e6d + 0x3039) & 0xffffffff
            p[i] ^= x >> 16 & 0xff
    assert check(p) == u32(p, PS - 4), f"page {n}"
    return p

c = page(cat)
tables, k = [], 4
for _ in range(c[1]):
    nl = c[k]; name = c[k + 1:k + 1 + nl].decode(); k += 1 + nl
    root = u32(c, k); k += 4
    ncols = c[k]; k += 1
    cols = []
    for _ in range(ncols):
        ty, cl = c[k], c[k + 1]
        cols.append([c[k + 2:k + 2 + cl].decode(), {1: "int", 2: "text", 3: "real"}[ty]])
        k += 2 + cl
    tables.append({"name": name, "root": root, "columns": cols})

def overflow(n, length):
    out = b""
    while n and len(out) < length:
        p = page(n)
        out += bytes(p[8:8 + u16(p, 2)])
        n = u32(p, 4)
    return out[:length]

def row(t, p, s):
    cols = t["columns"]
    nb = (len(cols) + 7) // 8
    off = u16(p, 6 + 2 * s) & 0x7fff
    end = u16(p, 6 + 2 * (s - 1)) & 0x7fff if s else PS - 4
    bm, k, vals = p[end - nb:end], off, []
    for i, (_, ty) in enumerate(cols):
        if bm[i >> 3] >> (7 - (i & 7)) & 1:
            vals.append(None)
        elif ty == "int":
            vals.append(struct.unpack_from(">i", p, k)[0]); k += 4
        elif ty == "real":
            vals.append(struct.unpack_from("<d", p, k)[0]); k += 8
        elif p[k] == 0:
            n = u16(p, k + 1)
            vals.append(bytes(p[k + 3:k + 3 + n]).decode()); k += 3 + n
        else:
            n, first = u32(p, k + 1), u32(p, k + 5)
            vals.append(overflow(first, n).decode()); k += 9
    return vals

result = []
for t in tables:
    n = t["root"]
    while True:
        p = page(n)
        if p[0] == 0xc0:
            break
        assert p[0] == 0x63, "not an index page"
        n = u32(p, 4)
    rows = []
    while n:
        leaf = page(n)
        for j in range(u16(leaf, 2)):
            e = 8 + 10 * j
            dp, s = u32(leaf, e + 4), u16(leaf, e + 8)
            p = page(dp)
            if p[0] != 0x46 or u16(p, 6 + 2 * s) & 0x8000:
                continue
            rows.append(row(t, p, s))
        n = u32(leaf, 4)
    result.append({"name": t["name"], "columns": t["columns"], "rows": rows})
print(json.dumps({"version": version, "tables": result}))
