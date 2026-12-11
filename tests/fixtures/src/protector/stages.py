# Writes ../../protector/stages.exe: a 32-bit Windows program unpacked in
# stages, as ASProtect's loader does (tests/db.rs: unpacked_in_stages).
# Nothing in it is anyone's: written here, assembled with GNU as.
#
# Stage 1 (.text, the entry) finds kernel32 by itself: from the address
# its entry returns to, 64 KB at a time down to an `MZ`, then kernel32's
# export table read for `GetTickCount`, its code checked for a hook as
# ASProtect checks ntdll's (the `jmp [slot]` it ends in followed, and what
# that leads to mustn't start with two zero bytes: memory with no code),
# called; its result gives the key
# (0x1000 * 0x100000 by a 32-bit `mul`: the high half, 1, plus 15).
# Stage 2 (.stage, as in the file) undoes the xor over stage 3, in its own
# section, and goes on there. Stage 3 builds the program in .prog: one
# `nop` repeated by an overlapping `rep movsb` (an LZ match), then
# `mov eax, 42; ret`; and jumps to it, the program's entry point.
import os
import struct
import subprocess
import tempfile

BASE = 0x400000
TEXT, STAGE, PROG = 0x401000, 0x402000, 0x403000
STAGE3 = STAGE + 0x100

STAGE1 = """
start:
    mov eax, [esp]
    and eax, 0xffff0000
find:
    cmp word ptr [eax], 0x5a4d
    je found
    sub eax, 0x10000
    jmp find
found:
    mov ebx, eax
    mov edx, [ebx+0x3c]
    mov edx, [ebx+edx+0x78]
    add edx, ebx
    mov ecx, [edx+0x18]
    mov esi, [edx+0x20]
    add esi, ebx
    xor ebp, ebp
next:
    mov edi, [esi+ebp*4]
    add edi, ebx
    cmp dword ptr [edi], 0x54746547
    jne skip
    cmp dword ptr [edi+4], 0x436b6369
    jne skip
    cmp dword ptr [edi+8], 0x746e756f
    jne skip
    cmp byte ptr [edi+12], 0
    je got
skip:
    inc ebp
    dec ecx
    jnz next
    int3
got:
    mov esi, [edx+0x24]
    add esi, ebx
    movzx ebp, word ptr [esi+ebp*2]
    mov esi, [edx+0x1c]
    add esi, ebx
    mov eax, [esi+ebp*4]
    add eax, ebx
    cmp word ptr [eax+6], 0x25ff
    jne bad
    mov esi, [eax+8]
    mov esi, [esi]
    cmp word ptr [esi], 0
    je bad
    call eax
    mov edx, 0x100000
    mul edx
    lea eax, [edx+0xf]
    mov ecx, 0x%x
    jmp ecx
bad:
    int3
""" % STAGE

STAGE2 = """
    mov esi, 0x%x
    mov ecx, LEN3
dec:
    xor byte ptr [esi], al
    inc esi
    dec ecx
    jnz dec
    mov ecx, 0x%x
    jmp ecx
""" % (STAGE3, STAGE3)

STAGE3_SRC = """
    mov edi, 0x%x
    mov byte ptr [edi], 0x90
    mov esi, edi
    inc edi
    mov ecx, 7
    rep movsb
    mov dword ptr [edi], 0x00002ab8
    mov word ptr [edi+4], 0xc300
    mov ecx, 0x%x
    jmp ecx
""" % (PROG, PROG)


def assemble(src):
    with tempfile.TemporaryDirectory() as d:
        s, o, b = (os.path.join(d, n) for n in ("x.s", "x.o", "x.bin"))
        open(s, "w").write(".intel_syntax noprefix\n.code32\n.text\n" + src)
        subprocess.run(["as", "--32", "-o", o, s], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
        return open(b, "rb").read()


s1 = assemble(STAGE1)
s3 = assemble(STAGE3_SRC)
s2 = assemble(STAGE2.replace("LEN3", str(len(s3))))
key = (0x1000 * 0x100000 >> 32) + 0xF  # the emulator's GetTickCount, 0x1000
stage = s2.ljust(STAGE3 - STAGE, b"\x90") + bytes(b ^ key for b in s3)

FA = 0x200
raw = [s1.ljust(FA, b"\0"), stage.ljust(FA, b"\0")]
sections = [
    (b".text", TEXT, len(s1), 0x400, FA),
    (b".stage", STAGE, len(stage), 0x600, FA),
    (b".prog", PROG, 0x1000, 0, 0),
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
                 PROG + 0x1000 - BASE, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
sec = opt + 0xE0
for i, (name, va, vsize, off, size) in enumerate(sections):
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40 * i, name, vsize, va - BASE, size, off, 0, 0, 0, 0,
                     0xE0000020)
out = bytes(hdr) + b"".join(raw)
dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../protector/stages.exe")
open(dst, "wb").write(out)
