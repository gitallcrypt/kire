# Parser for prog7101's containers, from its decompiled code alone.
import hashlib, json, struct, sys, zlib

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"JATP"
count, = struct.unpack(">I", d[4:8])
version, flags = struct.unpack(">HH", d[8:12])
at, entries = 12, []
while at + 4 <= len(d):
    tag = d[at:at + 4]
    crc, = struct.unpack(">I", d[at + 4:at + 8])
    fl = d[at + 8]
    at += 9
    n = shift = 0
    while True:
        b = d[at]
        at += 1
        n |= (b & 0x7f) << shift
        shift += 7
        if not b & 0x80:
            break
    data = d[at:at + n]
    at += n
    assert zlib.crc32(tag + data) == crc
    if tag == b"GXAV":
        break
    if tag != b"FBOA":
        continue
    nl = data[0]
    name = data[1:1 + nl].decode()
    content = data[1 + nl:]
    if fl & 0x20:
        content = b"".join(bytes([content[i + 1]]) * content[i] for i in range(0, len(content) - 1, 2))
    entries.append({"name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()})
print(json.dumps({"version": version, "flags": flags, "count": count, "entries": entries}))
