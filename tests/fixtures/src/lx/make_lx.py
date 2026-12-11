#!/usr/bin/env python3
"""Write tests/fixtures/lx/hello.exe, an OS/2 LX executable, from hello.c:
compiled with gcc -m32 and linked with ld at the objects' addresses
(hello.ld, relocations kept), then laid out as LX here (there is no OS/2
linker to hand). The places a fixup fills are zero in the file, as a
loader would find them.

Objects: 1 code (0x10000), 2 data and the stack (0x20000), 3 a 4 KB table
kept as an iterated page (EXEPACK), 4 a little 16-bit code. Imports:
DOSCALLS by ordinal (DosWrite 282, DosOpen 273, DosClose 257, DosExit
234), HELPERS.HELPER by name. Exports: scale (1, resident name),
checksum (2, non-resident name). Fixups: internal 32-bit offsets (one
record with a source list), self-relative calls to imports by ordinal
and by name, a pointer through the entry table.

    make_lx.py OUT   (run by build.sh)
"""
import os, struct, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "..", "lx", "hello.exe")
tmp = tempfile.mkdtemp()
obj, elf = os.path.join(tmp, "hello.o"), os.path.join(tmp, "hello.elf")
subprocess.run(["gcc", "-m32", "-O2", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fcf-protection=none",
                "-fno-stack-protector", "-ffreestanding", "-c", os.path.join(here, "hello.c"), "-o", obj], check=True)
subprocess.run(["ld", "-m", "elf_i386", "-T", os.path.join(here, "hello.ld"), "--emit-relocs",
                "--unresolved-symbols=ignore-all", "-o", elf, obj], check=True)
e = open(elf, "rb").read()

# The ELF's sections, symbols and the code's relocations.
shoff, = struct.unpack_from("<I", e, 0x20)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", e, 0x2e)
secs = []
for i in range(shnum):
    secs.append(struct.unpack_from("<IIIIIIIIII", e, shoff + i * shentsize))
def sname(s):
    o = secs[shstrndx][4] + s[0]
    return e[o:e.index(b"\0", o)].decode()
by = {sname(s): s for s in secs}
def body(n):
    s = by[n]
    return bytearray(e[s[4]:s[4] + s[5]]) if s[1] != 8 else bytearray(s[5])
symtab, strtab = by[".symtab"], by[".strtab"]
syms = []
for i in range(symtab[5] // 16):
    nm, val, size, info, other, shndx = struct.unpack_from("<IIIBBH", e, symtab[4] + 16 * i)
    o = strtab[4] + nm
    syms.append((e[o:e.index(b"\0", o)].decode(), val, shndx))
def rels_of(name):
    out = []
    if name not in by:
        return out
    rt = by[name]
    for i in range(rt[5] // 8):
        off, info = struct.unpack_from("<II", e, rt[4] + 8 * i)
        out.append((off, info & 0xff, syms[info >> 8]))
    return out
symval = {n: v for n, v, sh in syms if n}

text, data = body(".text"), body(".data")
BASE = {1: 0x10000, 2: 0x20000, 3: 0x30000, 4: 0x40000}
table = bytearray(b"OS/2 LX " * 512)
code16 = bytearray(b"\x55\x8b\xec\xb8\x2a\x00\x5d\xcb")   # push bp; mov bp,sp; mov ax,42; pop bp; retf
STACK = 0x2000
DOSCALLS = {"DosWrite": 282, "DosOpen": 273, "DosClose": 257, "DosExit": 234}

# Fixups, by object (each fits one page): (offset, kind, target).
fixes = {1: [], 2: []}
for n, sec, buf in ((1, ".rel.text", text), (2, ".rel.data", data)):
    fix = fixes[n]
    for off, ty, (sym, val, shndx) in rels_of(sec):
        o = off - BASE[n]
        if ty == 2 and shndx == 0:            # R_386_PC32 to an import
            fix.append((o, "ordinal" if sym in DOSCALLS else "name", sym))
            buf[o:o + 4] = b"\0\0\0\0"
        elif ty == 1:                          # R_386_32: an address
            v, = struct.unpack_from("<I", buf, o)
            if sym == "table":
                target = (3, v)
            else:
                target = next((k, v - b) for k, b in sorted(BASE.items(), reverse=True) if v >= b)
            fix.append((o, "internal", target))
            buf[o:o + 4] = b"\0\0\0\0"
# The second entry of `pick` (both are scale): through the entry table.
picks = [f for f in fixes[2] if f[1] == "internal" and f[2] == (1, symval["scale"] - BASE[1])]
assert len(picks) == 2, picks
fixes[2][fixes[2].index(picks[1])] = (picks[1][0], "entry", 1)
fix = fixes[1] + fixes[2]

MODS = ["DOSCALLS", "HELPERS"]
procs = b"\0" + bytes([6]) + b"HELPER"
def record(group):
    kind, target = group[0][1], group[0][2]
    src = 0x08 if kind in ("ordinal", "name") else 0x07
    if kind == "internal":
        tdata = struct.pack("<BI", target[0], target[1]); flags = 0x10
    elif kind == "ordinal":
        tdata = struct.pack("<BH", 1, DOSCALLS[target]); flags = 0x01
    elif kind == "name":
        tdata = struct.pack("<BH", 2, 1); flags = 0x02
    else:
        tdata = struct.pack("<B", target); flags = 0x03
    if len(group) == 1:
        return struct.pack("<BBH", src, flags, group[0][0]) + tdata
    return (struct.pack("<BBB", src | 0x20, flags, len(group)) + tdata
            + b"".join(struct.pack("<H", f[0]) for f in group))
recs = {}
lists = 0
for n in (1, 2):
    groups = {}
    for f in fixes[n]:
        groups.setdefault((f[1], f[2]), []).append(f)
    recs[n] = b"".join(record(g) for g in groups.values())
    lists += sum(len(g) > 1 for g in groups.values())
assert lists, "no source list"
records = recs[1] + recs[2]

# Layout: MZ stub, LX header, loader section, fixup section, pages.
PAGE, SHIFT = 4096, 9
objects = [  # (virtual size, flags, pages: (kind, bytes))
    (len(text), 0x2005 | 0x40, [("legal", bytes(text))]),
    (len(data) + STACK, 0x2003, [("legal", bytes(data))]),
    (len(table), 0x2001, [("iter", table)]),
    (len(code16), 0x0005, [("legal", bytes(code16))]),
]
H = 0x80
hdr_size = 0xc4
objtab = b""
pagemap = []
idx = 1
for i, (vs, fl, pages) in enumerate(objects):
    objtab += struct.pack("<IIIIII", vs, BASE[i + 1], fl, idx, len(pages), 0)
    idx += len(pages)
resident = bytes([5]) + b"HELLO" + struct.pack("<H", 0) + bytes([5]) + b"scale" + struct.pack("<H", 1) + b"\0"
entry = struct.pack("<BBH", 2, 3, 1) + struct.pack("<BI", 1, symval["scale"] - BASE[1]) + \
    struct.pack("<BI", 1, symval["checksum"] - BASE[1]) + b"\0"
npages = idx - 1
objtab_off = hdr_size
pagetab_off = objtab_off + len(objtab)
resident_off = pagetab_off + 8 * npages
entry_off = resident_off + len(resident)
loader_end = entry_off + len(entry)
fixpage_off = loader_end
fixrec_off = fixpage_off + 4 * (npages + 1)
# (Page 1 is object 1's, page 2 object 2's; the others have none.)
ends = [0, len(recs[1]), len(records)] + [len(records)] * (npages - 2)
fixpages = b"".join(struct.pack("<I", v) for v in ends)
impmod = b"".join(bytes([len(m)]) + m.encode() for m in MODS)
impmod_off = fixrec_off + len(records)
impproc_off = impmod_off + len(impmod)
fix_end = impproc_off + len(procs)
data_off = (H + fix_end + 511) // 512 * 512
# Pages, each starting on a 512-byte boundary.
blob = bytearray()
for vs, fl, pages in objects:
    for kind, b in pages:
        off = len(blob)
        if kind == "iter":
            pat = b[:8]
            assert pat * (len(b) // 8) == bytes(b)
            enc = struct.pack("<HH", len(b) // 8, 8) + pat
            pagemap.append(struct.pack("<IHH", off >> SHIFT, len(enc), 1))
            blob += enc
        else:
            pagemap.append(struct.pack("<IHH", off >> SHIFT, len(b), 0))
            blob += b
        blob += b"\0" * (-len(blob) % 512)
nonres_off = data_off + len(blob)
nonres = bytes([16]) + b"hello: LX sample" + struct.pack("<H", 0) + bytes([8]) + b"checksum" + struct.pack("<H", 2) + b"\0"
lx = bytearray(hdr_size)
lx[0:2] = b"LX"
struct.pack_into("<BBIHHII", lx, 2, 0, 0, 0, 2, 1, 0x00010000, 0x00000200)
struct.pack_into("<IIIIIIIIIIIII", lx, 0x14, npages, 1, symval["start"] - BASE[1], 2, len(data) + STACK, PAGE, SHIFT,
                 fix_end - fixpage_off, 0, loader_end - objtab_off, 0, objtab_off, len(objects))
struct.pack_into("<IIIIIIIIIIIIIIIIII", lx, 0x48, pagetab_off, 0, 0, 0, resident_off, entry_off, 0, 0,
                 fixpage_off, fixrec_off, impmod_off, len(MODS), impproc_off, 0, data_off, npages,
                 nonres_off, len(nonres))
mz = bytearray(H)
mz[0:2] = b"MZ"
struct.pack_into("<HHHHHHHHHHHHH", mz, 2, 0x80, 1, 0, 4, 0, 0xffff, 0, 0xb8, 0, 0, 0, 0x40, 0)
struct.pack_into("<I", mz, 0x3c, H)
f = mz + lx + objtab + b"".join(pagemap) + resident + entry + fixpages + records + impmod + procs
f += b"\0" * (data_off - len(f))
f += blob + nonres
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
open(out, "wb").write(f)
print(f"{out}: {len(f)} bytes, {len(fix)} fixups")
