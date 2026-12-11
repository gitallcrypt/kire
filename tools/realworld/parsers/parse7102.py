# Parser for prog7102's containers, from its decompiled code alone.
import hashlib, json, struct, sys, zlib

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"GPKE"
version, = struct.unpack(">H", d[4:6])
count, = struct.unpack(">I", d[6:10])
flags, = struct.unpack(">H", d[10:12])
at, entries = 12, []
while at + 4 <= len(d):
    tag = d[at:at + 4]
    crc, n = struct.unpack(">II", d[at + 4:at + 12])
    fl = d[at + 12]
    data = d[at + 13:at + 13 + n]
    at += 13 + n
    assert zlib.crc32(tag + data) == crc
    if tag == b"BDVP":
        break
    if tag != b"YTHJ":
        continue
    nl = data[0]
    name = data[1:1 + nl].decode()
    content = data[1 + nl:]
    if fl & 1:
        content = b"".join(bytes([content[i + 1]]) * content[i] for i in range(0, len(content) - 1, 2))
    entries.append({"name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()})
print(json.dumps({"version": version, "flags": flags, "count": count, "entries": entries}))
