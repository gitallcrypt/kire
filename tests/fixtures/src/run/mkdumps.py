#!/usr/bin/env python3
"""Makes the memory dumps of tests/fixtures/run/ (change 375) for
objrun-x64, without running anything: written field by field.

- objrun-pts.bin: two `struct pt` ({1, 2} and {4, 6}), raw, for
  0x5000000000.
- objrun-x64.core: an ELF core file: one segment at 0x5000000000 (the
  points, then a stack whose top holds the return address
  0x5000002000), and NT_PRSTATUS with rip at dist2, rdi and rsi the
  points, rsp the stack.
- objrun-x64.dmp: the same as a Windows minidump (Memory64ListStream, a
  ThreadListStream with an AMD64 CONTEXT).
"""
import struct, subprocess, sys, os

here = os.path.dirname(os.path.abspath(__file__))
out = os.path.join(here, "..", "..", "run")
binary = os.path.join(out, "objrun-x64")
syms = subprocess.run(["nm", binary], capture_output=True, text=True).stdout
dist2 = next(int(l.split()[0], 16) for l in syms.splitlines() if l.endswith(" dist2"))

BASE = 0x5000000000
pts = struct.pack("<4i", 1, 2, 4, 6)
open(os.path.join(out, "objrun-pts.bin"), "wb").write(pts)
seg = bytearray(0x3000)
seg[0:16] = pts
rsp = BASE + 0x1000
struct.pack_into("<Q", seg, 0x1000, BASE + 0x2000)
regs = {"rdi": BASE, "rsi": BASE + 8, "rsp": rsp, "rip": dist2, "eflags": 0x202}

# The core file.
order = ["r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx",
         "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs"]
prstatus = bytearray(112) + b"".join(struct.pack("<Q", regs.get(n, 0)) for n in order) + bytearray(8)
name = b"CORE\0"
note = struct.pack("<III", len(name), len(prstatus), 1) + name + b"\0" * ((-len(name)) % 4) + bytes(prstatus)
ehsize, phsize = 64, 56
note_off = ehsize + 2 * phsize
seg_off = (note_off + len(note) + 0xfff) & ~0xfff
eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
eh += struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, ehsize, 0, 0, ehsize, phsize, 2, 0, 0, 0)
ph_note = struct.pack("<IIQQQQQQ", 4, 0, note_off, 0, 0, len(note), 0, 4)
ph_load = struct.pack("<IIQQQQQQ", 1, 6, seg_off, BASE, 0, len(seg), len(seg), 0x1000)
core = bytearray(eh + ph_note + ph_load + note)
core += bytes(seg_off - len(core)) + seg
open(os.path.join(out, "objrun-x64.core"), "wb").write(core)

# The minidump.
ctx = bytearray(0x4d0)
struct.pack_into("<I", ctx, 0x30, 0x10000b)  # CONTEXT_AMD64 | CONTROL | INTEGER
struct.pack_into("<I", ctx, 0x44, regs["eflags"])
for k, n in enumerate(["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]):
    struct.pack_into("<Q", ctx, 0x78 + 8 * k, regs.get(n, 0))
struct.pack_into("<Q", ctx, 0xf8, regs["rip"])
hdr_size, dir_size = 32, 2 * 12
threads_off = hdr_size + dir_size
threads = struct.pack("<I", 1)
ctx_off = threads_off + 4 + 48
threads += struct.pack("<IIIIQQIIII", 1, 0, 0, 0, 0, rsp, 16, 0, len(ctx), ctx_off)
mem_off = ctx_off + len(ctx)
data_off = mem_off + 16 + 16
mem = struct.pack("<QQ", 1, data_off) + struct.pack("<QQ", BASE, len(seg))
hdr = b"MDMP" + struct.pack("<IIIIIQ", 0xa793, 2, hdr_size, 0, 0, 0)
dirs = struct.pack("<III", 3, len(threads), threads_off) + struct.pack("<III", 9, len(mem), mem_off)
dmp = hdr + dirs + threads + bytes(ctx) + mem + bytes(seg)
assert len(hdr + dirs + threads) == ctx_off and len(hdr + dirs + threads + ctx) == mem_off
open(os.path.join(out, "objrun-x64.dmp"), "wb").write(dmp)
print("dist2 at", hex(dist2))
