# Parser for prog7201's packed files, from its decompiled code alone.
import hashlib, json, struct, sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"VATJ"
flags = d[4]
size, = struct.unpack("<I", d[5:9])
version = d[9]
nl = d[10]
name = d[11:11 + nl].decode()
stream, check = d[11 + nl:-4], struct.unpack("<I", d[-4:])[0]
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
wbits, minm = (flags & 15) + 8, (flags >> 4 & 3) + 2
out = bytearray()
while len(out) < size:
    if bit():
        dist = bits(wbits) + 1
        n = bits(4) + minm
        for _ in range(n):
            if len(out) >= size:
                break
            out.append(out[-dist])
    else:
        out.append(bits(8))
h = 0x811c9dc5
for c in out:
    h = (h ^ c) * 0x1000193 & 0xffffffff
assert h == check, "checksum"
print(json.dumps({"version": version, "flags": flags, "count": 1,
                  "entries": [{"name": name, "size": len(out), "sha256": hashlib.sha256(out).hexdigest()}]}))
