# Writes build/payload.bin, the resource sfxres.c reads: { uint32_t size;
# the bytes LZ77-packed as ../sfx/pack.py packs them }.
import struct, sys
ns = {}
exec(open("../sfx/pack.py").read().split("stub, out, files")[0], ns)
data = open(sys.argv[1], "rb").read()
open("build/payload.bin", "wb").write(struct.pack("<I", len(data)) + ns["lz77"](data))
