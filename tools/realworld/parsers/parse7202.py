# Parser for prog7202's packed files, from its decompiled code alone.
import hashlib, json, struct, sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"GBFN"
size, = struct.unpack(">I", d[4:8])
version = d[8]
nl = d[9]
name = d[10:10 + nl].decode()
flags = d[10 + nl]
at = 11 + nl
NSYM = 273
lens = []
for b in d[at:at + 137]:
    lens += [b >> 4, b & 15]
lens = lens[:NSYM]
stream = d[at + 137:]
# Canonical codes: by length, then by symbol.
count = [0] * 16
for l in lens:
    count[l] += 1
count[0] = 0
syms = [s for l in range(1, 16) for s in range(NSYM) if lens[s] == l]
pos = 0
def bit():
    global pos
    i, k = divmod(pos, 8)
    pos += 1
    return stream[i] >> (7 - k) & 1 if i < len(stream) else 0
def bits(n):
    v = 0
    for _ in range(n):
        v = v << 1 | bit()
    return v
def decode():
    code = first = index = 0
    for l in range(1, 16):
        code |= bit()
        c = count[l]
        if code - c < first:
            return syms[index + code - first]
        index += c
        first = (first + c) << 1
        code <<= 1
    return -1
wbits, minm = (flags & 15) + 8, (flags >> 4 & 3) + 2
out = bytearray()
while True:
    s = decode()
    if s < 0 or s == 256:
        break
    if s < 256:
        if len(out) < size:
            out.append(s)
        continue
    n = s - 257 + minm
    dist = bits(wbits)
    for _ in range(n):
        if len(out) >= size:
            break
        out.append(out[-dist])
print(json.dumps({"version": version, "flags": flags, "count": 1,
                  "entries": [{"name": name, "size": len(out), "sha256": hashlib.sha256(out).hexdigest()}]}))
