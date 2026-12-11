"""Check kire's emulator on AArch64 code against Unicorn, instruction
by instruction (as emucheck.py does for x86).

kire's emulator writes its state at an address (registers, memory)
and then each instruction's registers (x0-x30, sp); this runs the same
code from that state in Unicorn and says where the two first differ: the
instruction, and the registers that differ after it. Nothing is run
natively.

    KIRE_EMU_SNAPSHOT=DIR KIRE_EMU_SNAPSHOT_AT=ADDR kire db P run BIN FUNCTION ...
    python3 tools/emucheck/emucheck_arm64.py DIR

A call into one of the emulator's stand-ins (a library function, through
a PLT entry or run at the call) is passed over: Unicorn goes on from the
emulator's state after it. The flags and the vector registers aren't
compared unless the emulator wrote them (KIRE_EMU_SNAPSHOT_VECTORS=1 with
the snapshot): v0-v31, a float the emulator keeps as a float matching the
low 32 or 64 bits.
"""

import glob
import os
import sys

from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL
from unicorn import arm64_const as A

NAMES = ["x%d" % i for i in range(31)] + ["sp"]


def reg_id(n):
    return A.UC_ARM64_REG_SP if n == "sp" else getattr(A, "UC_ARM64_REG_X%d" % int(n[1:]))


def parse_line(line):
    # (pc, x0-x30 and sp, with KIRE_EMU_SNAPSHOT_VECTORS v0-v31 (`vHEX`,
    # `fFLOAT` or `-`), the flags.)
    w = line.split()
    ints = [int(x, 16) for x in w[1:33]]
    return int(w[0], 16), ints, w[-1], w[33:-1]


def vector_differs(ours, theirs):
    """Ours (`vHEX`, `fFLOAT`, `-`) against Unicorn's 16 bytes."""
    if ours == "-":
        return False
    if ours.startswith("v"):
        x = int(ours[1:], 16)
        mask = (1 << 128) - 1 if x >> 64 else (1 << 64) - 1
        return (theirs & mask) != x
    import struct
    f = float(ours[1:])
    lo64 = struct.unpack("<d", (theirs & ((1 << 64) - 1)).to_bytes(8, "little"))[0]
    lo32 = struct.unpack("<f", (theirs & 0xFFFFFFFF).to_bytes(4, "little"))[0]
    return not (f == lo64 or f == lo32 or (f != f and (lo64 != lo64 or lo32 != lo32)))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    state = {}
    for line in open(os.path.join(d, "state.txt")):
        k, _, v = line.strip().partition(" ")
        state[k] = v
    if state.get("arch") != "aarch64":
        sys.exit("not an AArch64 snapshot (tools/emucheck/emucheck.py is x86's)")
    pc0, regs0, _, _ = parse_line(state["regs"])
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    thunks = (0xffffff0000000000, 1 << 64)
    for path in sorted(glob.glob(os.path.join(d, "mem-*.bin"))):
        _, lo, hi, kind = os.path.basename(path)[:-4].split("-", 3)
        lo, hi = int(lo, 16), int(hi, 16)
        uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        uc.mem_write(lo, open(path, "rb").read())
        if kind == "thunks":
            thunks = (lo, hi)

    def standin(a):
        return thunks[0] <= a < thunks[1]

    def set_regs(regs):
        for n, v in zip(NAMES, regs):
            uc.reg_write(reg_id(n), v)

    set_regs(regs0)
    # (Floating-point and SIMD on, as for a program.)
    uc.reg_write(A.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    ours = open(os.path.join(d, "ours.txt"))
    result = {"n": 0, "diff": None}

    def hook(uc, address, size, _):
        if result.pop("skip_first", False):
            return
        # (What a stand-in of the emulator's wrote, `w ADDRESS BYTES`: into
        # Unicorn's memory too.)
        line = ours.readline()
        while line.startswith("w "):
            _, a, h = line.split()
            a, data = int(a, 16), bytes.fromhex(h)
            for p in range(a & ~0xFFF, a + len(data), 0x1000):
                try:
                    uc.mem_map(p, 0x1000, UC_PROT_ALL)
                except UcError:
                    pass
            uc.mem_write(a, data)
            line = ours.readline()
        if not line:
            result["diff"] = ("ours ends", address, [])
            uc.emu_stop()
            return
        pc, regs, _, vecs = parse_line(line)
        # (Or a call the emulator ran as a stand-in at once, without going
        # through the PLT entry Unicorn is at: ours is back at x30.)
        if pc != address and (standin(address) or pc == uc.reg_read(A.UC_ARM64_REG_X30)):
            result["resume"] = (pc, regs, vecs)
            result["standins"] = result.get("standins", 0) + 1
            uc.emu_stop()
            return
        theirs = [uc.reg_read(reg_id(n)) for n in NAMES]
        diffs = []
        if pc != address:
            diffs.append(("pc", pc, address))
        for n, a, b in zip(NAMES, regs, theirs):
            if a != b:
                diffs.append((n, a, b))
        for i, v in enumerate(vecs):
            t = uc.reg_read(getattr(A, "UC_ARM64_REG_Q%d" % i))
            if vector_differs(v, t):
                diffs.append(("v%d" % i, v, t))
        if diffs:
            result["diff"] = ("differs", address, diffs)
            uc.emu_stop()
            return
        result["n"] += 1
        result["prev"] = address

    def unmapped(uc, access, address, size, value, _):
        if standin(address):
            return False
        uc.mem_map(address & ~0xfff, 0x1000, UC_PROT_ALL)
        return True

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)
    start = pc0
    while True:
        try:
            uc.emu_start(start, (1 << 64) - 1)
        except UcError as e:
            result["diff"] = ("unicorn stops: %s" % e, uc.reg_read(A.UC_ARM64_REG_PC), [])
        resume = result.pop("resume", None)
        if resume is None or result["diff"]:
            break
        start, regs, vecs = resume
        set_regs(regs)
        # (A stand-in's float result, v0, and the rest as the emulator has
        # them.)
        import struct
        for i, v in enumerate(vecs):
            if v.startswith("v"):
                uc.reg_write(getattr(A, "UC_ARM64_REG_Q%d" % i), int(v[1:], 16))
            elif v.startswith("f"):
                uc.reg_write(getattr(A, "UC_ARM64_REG_Q%d" % i), int.from_bytes(struct.pack("<d", float(v[1:])), "little"))
        result["n"] += 1
        result["prev"] = start
        result["skip_first"] = True
    print("%d instructions the same" % result["n"]
          + (" (%d calls of the emulator's stand-ins passed over)" % result["standins"] if result.get("standins") else ""))
    if result["diff"]:
        what, at, diffs = result["diff"]
        print("%s at %#x (the instruction before: %#x)" % (what, at, result.get("prev", 0)))
        for n, a, b in diffs:
            print("  %-4s ours %s, Unicorn's %s" % (n, a if isinstance(a, str) else hex(a), hex(b)))


if __name__ == "__main__":
    main()
