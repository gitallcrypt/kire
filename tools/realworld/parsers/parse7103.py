# Parser for prog7103's containers, from its decompiled code alone.
import hashlib, json, struct, sys, zlib

d = open(sys.argv[1], "rb").read()
assert d[:4] == b"ZJTL"
flags, = struct.unpack(">H", d[4:6])
count, = struct.unpack(">I", d[6:10])
version, = struct.unpack(">H", d[10:12])
key = d[12]
at, entries = 13, []
while at + 4 <= len(d):
    tag = d[at:at + 4]
    fl = d[at + 4]
    n = shift = 0
    p = at + 5
    while True:
        b = d[p]; p += 1
        n |= (b & 127) << shift; shift += 7
        if b < 128:
            break
    data = d[p:p + n]
    crc, = struct.unpack(">I", d[p + n:p + n + 4])
    at = p + n + 4
    assert zlib.crc32(tag + data) == crc
    if tag == b"REVO":
        break
    if tag != b"XOXS":
        continue
    data = bytes(c ^ key ^ ((7 * i) & 255) ^ 0x5a for i, c in enumerate(data))
    nl = data[0]
    name = data[1:1 + nl].decode()
    content = data[1 + nl:]
    if fl & 0x80:
        content = b"".join(bytes([content[i + 1]]) * content[i] for i in range(0, len(content) - 1, 2))
    entries.append({"name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()})
print(json.dumps({"version": version, "flags": flags, "count": count, "entries": entries}))
