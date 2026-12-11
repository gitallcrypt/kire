# Appends the archive sfx.c reads to a copy of the stub: python3 pack.py
# STUB OUT FILE... (each FILE as NAME=PATH).
import struct, sys

def lz77(data):
    out, i, n = bytearray(), 0, len(data)
    while i < n:
        flags, chunk = 0, bytearray()
        for b in range(8):
            if i >= n:
                break
            best_len, best_back = 0, 0
            for back in range(1, min(i, 4095) + 1):
                l = 0
                while l < 18 and i + l < n and data[i + l - back] == data[i + l]:
                    l += 1
                if l > best_len:
                    best_len, best_back = l, back
                    if l == 18:
                        break
            if best_len >= 3:
                flags |= 1 << b
                chunk += bytes([best_back & 0xff, ((best_back >> 8) & 0x0f) | ((best_len - 3) << 4)])
                i += best_len
            else:
                chunk.append(data[i])
                i += 1
        out.append(flags)
        out += chunk
    return bytes(out)

stub, out, files = sys.argv[1], sys.argv[2], sys.argv[3:]
blob = bytearray(open(stub, "rb").read())
entries = []
for f in files:
    name, path = f.split("=", 1)
    data = open(path, "rb").read()
    packed = lz77(data)
    entries.append(struct.pack("<24sIII", name.encode(), len(blob), len(data), len(packed)))
    blob += packed
for e in entries:
    blob += e
blob += struct.pack("<I4s", len(entries), b"RSFX")
open(out, "wb").write(blob)
