# Writes ../../protector/ownsection.exe: a 32-bit Windows program whose
# loader writes the program over its own first stage, in the section of
# its entry point, and goes there from another section, as ASProtect's
# does (tests/db.rs: unpacked_in_own_section). Nothing in it is anyone's:
# written here, assembled with GNU as.
#
# The entry (.text) writes `mov eax, 42; ret` at 0x401100 and a lone `ret`
# at 0x401200, then jumps to .tramp. There the `ret` is called (a loader's
# test that its writes reach the code: not the program) and the program
# jumped to: its entry point, 0x401100.
import os
import struct
import subprocess
import tempfile

BASE = 0x400000
TEXT, TRAMP = 0x401000, 0x402000

ENTRY = """
    mov edi, 0x401100
    mov dword ptr [edi], 0x00002ab8
    mov word ptr [edi+4], 0xc300
    mov byte ptr [0x401200], 0xc3
    mov ecx, 0x%x
    jmp ecx
""" % TRAMP

JUMP = """
    mov eax, 0x401200
    call eax
    mov ecx, 0x401100
    jmp ecx
"""


def assemble(src):
    with tempfile.TemporaryDirectory() as d:
        s, o, b = (os.path.join(d, n) for n in ("x.s", "x.o", "x.bin"))
        open(s, "w").write(".intel_syntax noprefix\n.code32\n.text\n" + src)
        subprocess.run(["as", "--32", "-o", o, s], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
        return open(b, "rb").read()


e, j = assemble(ENTRY), assemble(JUMP)
FA = 0x200
raw = [e.ljust(FA, b"\0"), j.ljust(FA, b"\0")]
sections = [
    (b".text", TEXT, 0x1000, 0x400, FA),
    (b".tramp", TRAMP, len(j), 0x600, FA),
]
pe = 0x40
hdr = bytearray(0x400)
hdr[0:2] = b"MZ"
struct.pack_into("<I", hdr, 0x3C, pe)
hdr[pe:pe + 4] = b"PE\0\0"
struct.pack_into("<HHIIIHH", hdr, pe + 4, 0x14C, len(sections), 0, 0, 0, 0xE0, 0x0103)
opt = pe + 24
struct.pack_into("<HBBIIIIII", hdr, opt, 0x10B, 1, 0, 0, 0, 0, TEXT - BASE, TEXT - BASE, 0)
struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", hdr, opt + 28, BASE, 0x1000, FA, 4, 0, 0, 0, 4, 0, 0,
                 TRAMP + 0x1000 - BASE, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
sec = opt + 0xE0
for i, (name, va, vsize, off, size) in enumerate(sections):
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40 * i, name, vsize, va - BASE, size, off, 0, 0, 0, 0,
                     0xE0000020)
out = bytes(hdr) + b"".join(raw)
dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../protector/ownsection.exe")
open(dst, "wb").write(out)
