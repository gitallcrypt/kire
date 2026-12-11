# Parser for prog7204's packed files, from its decompiled code alone.
import hashlib, json, struct, sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"RCRK"
flags = d[4]
nl = d[5]
name = d[6:6 + nl].decode()
version = d[6 + nl]
size, = struct.unpack("<I", d[7 + nl:11 + nl])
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
    if not bit():
        dist = bits(wbits) + 1
        n = bits(3) + minm
        for _ in range(n):
            if len(out) >= size:
                break
            out.append(out[-dist])
    else:
        out.append(bits(8))
a, b = 1, 0
for c in out:
    a = (a + c) % 65521
    b = (b + a) % 65521
assert (b << 16 | a) == check, "checksum"
print(json.dumps({"version": version, "flags": flags, "count": 1,
                  "entries": [{"name": name, "size": len(out), "sha256": hashlib.sha256(out).hexdigest()}]}))
