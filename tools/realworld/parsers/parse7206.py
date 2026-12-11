# Parser for prog7206's packed files, from its decompiled code alone.
import hashlib, json, struct, sys

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"DFZL"
flags = d[4]
version = d[5]
size, = struct.unpack(">I", d[6:10])
nl = d[10]
name = d[11:11 + nl].decode()
data, check = d[11 + nl:-4], struct.unpack(">I", d[-4:])[0]
lbits = 8 - (flags & 15)
minm = (flags >> 4 & 3) + 2
out = bytearray()
i = 0
while len(out) < size and i < len(data):
    fl = data[i]; i += 1
    for k in range(8):
        if len(out) >= size or i >= len(data):
            break
        if fl >> k & 1:
            out.append(data[i]); i += 1
        else:
            t = data[i] << 8 | data[i + 1]; i += 2
            dist, n = t >> lbits, (t & ((1 << lbits) - 1)) + minm
            for _ in range(n):
                if len(out) >= size:
                    break
                out.append(out[-dist])
h = 0x811c9dc5
for c in out:
    h = (h ^ c) * 0x1000193 & 0xffffffff
assert h == check, "checksum"
print(json.dumps({"version": version, "flags": flags, "count": 1,
                  "entries": [{"name": name, "size": len(out), "sha256": hashlib.sha256(out).hexdigest()}]}))
