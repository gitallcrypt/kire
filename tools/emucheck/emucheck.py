"""Check kire's emulator against Unicorn, instruction by instruction.

kire's emulator writes its state at an address (registers, memory)
and then each instruction's registers; this runs the same code from that
state in Unicorn and says where the two first differ: the instruction,
and the registers that differ after it. Nothing is run natively.

    KIRE_EMU_SNAPSHOT=DIR KIRE_EMU_SNAPSHOT_AT=ADDR kire db P unpack BIN
    python3 tools/emucheck/emucheck.py DIR

(Or `db P run ...`: any run of the emulator that reaches ADDR.)
Unicorn: `pip install unicorn`. A call into one of the emulator's
stand-ins (a library function) is passed over: Unicorn goes on from the
emulator's state after it. So are rdtsc and cpuid (their values taken
from the emulator).
"""

import glob
import os
import sys

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import x86_const as X

REGS64 = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
          "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"]
REGS32 = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]


def parse_line(line):
    w = line.split()
    return int(w[0], 16), [int(x, 16) for x in w[1:-1]], w[-1]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    state = {}
    for line in open(os.path.join(d, "state.txt")):
        k, _, v = line.strip().partition(" ")
        state[k] = v
    bits = int(state["bits"])
    names = REGS64 if bits == 64 else REGS32
    pc0, regs0, flags0 = parse_line(state["regs"])
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if bits == 64 else UC_MODE_32)
    # (Each file a run of pages no other file has; the large regions'
    # pages not written are zeros, mapped as the code touches them.)
    regions = []
    # (Where the emulator's stand-ins are: its thunks, a region of their
    # own; 64-bit at 0xffffff0000000000 when the snapshot has none.)
    thunks = (0xffffff0000000000, 1 << 64)
    # (And the emulator's own libraries' images, such as its kernel32: a
    # call there runs a stand-in.)
    libraries = []
    for path in sorted(glob.glob(os.path.join(d, "mem-*.bin"))):
        _, lo, hi, kind = os.path.basename(path)[:-4].split("-", 3)
        lo, hi = int(lo, 16), int(hi, 16)
        uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        uc.mem_write(lo, open(path, "rb").read())
        regions.append((lo, hi))
        if kind == "thunks":
            thunks = (lo, hi)
        if kind == "library":
            libraries.append((lo, hi))

    def standin(a):
        return thunks[0] <= a < thunks[1] or any(lo <= a < hi for lo, hi in libraries)

    # A string instruction repeated (`rep movs`): the emulator runs it as
    # one step, Unicorn once per repetition.
    def repeated(uc, a):
        b = bytes(uc.mem_read(a, 4))
        for c in b:
            if c in (0xF2, 0xF3):
                return True
            if c not in (0x66, 0x67, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0xF0):
                return False
        return False
    for n, v in zip(names, regs0):
        uc.reg_write(getattr(X, "UC_X86_REG_" + n), v)
    seg32 = False
    if bits == 32:
        # (32-bit: fs and gs through descriptors of their own, their bases
        # the emulator's thread blocks; the others flat, all in a GDT where
        # nothing else is. Loading one segment register alone leaves the
        # others' reads failing.)
        def entry(base, limit, access, flags):
            return (limit & 0xFFFF | (base & 0xFFFFFF) << 16 | access << 40
                    | (limit >> 16 & 0xF) << 48 | flags << 52 | (base >> 24 & 0xFF) << 56)

        gdt = 0xE0000000
        descriptors = [(0, 0x9A), (0, 0x92), (int(state["fs_base"], 16), 0x92), (int(state["gs_base"], 16), 0x92)]
        try:
            uc.mem_map(gdt, 0x1000, UC_PROT_ALL)
            for i, (base, access) in enumerate(descriptors, 1):
                uc.mem_write(gdt + 8 * i, entry(base, 0xFFFFF, access, 0xC).to_bytes(8, "little"))
            uc.reg_write(X.UC_X86_REG_GDTR, (0, gdt, 8 * (len(descriptors) + 1) - 1, 0))
            for r, sel in (("SS", 0x10), ("DS", 0x10), ("ES", 0x10), ("FS", 0x18), ("GS", 0x20)):
                uc.reg_write(getattr(X, "UC_X86_REG_" + r), sel)
            seg32 = True
        except UcError:
            pass
    if bits == 64:
        uc.reg_write(X.UC_X86_REG_FS_BASE, int(state["fs_base"], 16))
        uc.reg_write(X.UC_X86_REG_GS_BASE, int(state["gs_base"], 16))
    # (Interrupts on, as for a program; the flags the emulator had.)
    eflags = 0x202
    if flags0 != "????":
        cf, zf, sf, of = (int(c) for c in flags0)
        eflags |= cf | zf << 6 | sf << 7 | of << 11
    uc.reg_write(X.UC_X86_REG_EFLAGS, eflags)
    ours_file = open(os.path.join(d, "ours.txt"))

    class Lines:
        """The emulator's lines; what a stand-in of its wrote (`w ADDRESS
        BYTES`) put in Unicorn's memory as it is read."""

        def readline(self):
            while True:
                line = ours_file.readline()
                if not line.startswith("w "):
                    return line
                _, a, h = line.split()
                a, data = int(a, 16), bytes.fromhex(h)
                for p in range(a & ~0xFFF, a + len(data), 0x1000):
                    try:
                        uc.mem_map(p, 0x1000, UC_PROT_ALL)
                    except UcError:
                        pass
                uc.mem_write(a, data)

    ours = Lines()
    result = {"n": 0, "diff": None}

    def flags_of(e):
        return "%d%d%d%d" % (e & 1, e >> 6 & 1, e >> 7 & 1, e >> 11 & 1)

    def hook(uc, address, size, _):
        if result.pop("skip_first", False):
            return
        # (Unicorn's next repetition of the same instruction: compared
        # once it has done them all, at the next one.)
        if address == result.get("prev") and repeated(uc, address):
            return
        line = ours.readline()
        if not line:
            result["diff"] = ("ours ends", address, [])
            uc.emu_stop()
            return
        pc, regs, flags = parse_line(line)
        # (A call the emulator ran as a stand-in without going there, as
        # it does a call of one of its kernel32's functions by name: this
        # line is its state after it; on from there.)
        # (Or reached through a `jmp [slot]` holding one, an import's
        # thunk, which the emulator also runs at once.)
        def thunk_jump(a):
            b = bytes(uc.mem_read(a, 6))
            if b[:2] != b"\xff\x25":
                return False
            d = int.from_bytes(b[2:6], "little")
            slot = d if bits == 32 else (a + 6 + (d - (1 << 32) if d >> 31 else d)) & ((1 << 64) - 1)
            try:
                t = int.from_bytes(bytes(uc.mem_read(slot, bits // 8)), "little")
            except UcError:
                return False
            return standin(t)

        if pc != address and (standin(address) or thunk_jump(address)):
            result["resume"] = (pc, regs, flags)
            result["standins"] = result.get("standins", 0) + 1
            result["resume_counted"] = True
            uc.emu_stop()
            return
        theirs = [uc.reg_read(getattr(X, "UC_X86_REG_" + n)) for n in names]
        diffs = []
        if pc != address:
            diffs.append(("pc", pc, address))
        for n, a, b in zip(names, regs, theirs):
            if a != b:
                diffs.append((n.lower(), a, b))
        e = uc.reg_read(X.UC_X86_REG_EFLAGS)
        # (Flags: noted, not a stop: the emulator keeps only what the code
        # can read of some (a shift's zero and sign), `?` none. The last
        # difference before registers differ is said with them.)
        if flags != "????" and not diffs:
            t = flags_of(e)
            fd = [(name, a, b) for name, a, b in zip(["cf", "zf", "sf", "of"], flags, t) if a != b]
            # (Where they began to differ, and have since: the instruction
            # that set them differently.)
            if fd and "flags" not in result:
                result["flags"] = (result.get("prev", 0), fd)
            elif not fd:
                result.pop("flags", None)
        # (After `rdtsc` and `cpuid` the machines may differ, as two
        # processors do: the emulator's values taken, and on.)
        prev = result.get("prev")

        # (32-bit, if Unicorn's fs and gs couldn't be set up: what an access
        # through them read taken from the emulator.)
        def segment(a):
            for c in bytes(uc.mem_read(a, 4)):
                if c in (0x64, 0x65):
                    return bits == 32 and not seg32
                if c not in (0x66, 0x67, 0x2E, 0x3E, 0x26, 0x36, 0xF0, 0xF2, 0xF3):
                    return False
            return False

        if diffs and prev is not None and (
            bytes(uc.mem_read(prev, 2)) in (b"\x0f\x31", b"\x0f\xa2") or segment(prev)
        ):
            for n, a in zip(names, regs):
                uc.reg_write(getattr(X, "UC_X86_REG_" + n), a)
            result["synced"] = result.get("synced", 0) + 1
            diffs = []
        if diffs and os.environ.get("EMUCHECK_DEBUG"):
            sp = uc.reg_read(X.UC_X86_REG_ESP)
            print("debug esp %x: %s" % (sp, bytes(uc.mem_read(sp - 8, 16)).hex()))
        if diffs:
            result["diff"] = ("differs", address, diffs)
            uc.emu_stop()
            return
        result["n"] += 1
        result["prev"] = address
        # (A stand-in of the emulator's, a library function: Unicorn hasn't
        # it. Its state when it returns taken from the emulator's next
        # line, and on from there; what it wrote in memory isn't.)
        if standin(address):
            nxt = ours.readline()
            if not nxt:
                result["diff"] = ("ours ends", address, [])
                uc.emu_stop()
                return
            result["resume"] = parse_line(nxt)
            result["standins"] = result.get("standins", 0) + 1
            uc.emu_stop()

    def unmapped(uc, access, address, size, value, _):
        # (A page of a large region the emulator hadn't used yet: zeros.
        # Not the emulator's stand-ins: their calls end the comparison.)
        if standin(address):
            return False
        uc.mem_map(address & ~0xfff, 0x1000, UC_PROT_ALL)
        return True

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)
    watch = os.environ.get("EMUCHECK_WATCH")
    if watch:
        # (EMUCHECK_WATCH=START-END: Unicorn's writes there, and where from.)
        lo, hi = (int(x, 16) for x in watch.split("-"))

        def watched(uc, access, addr, size, value, _):
            if addr < hi and addr + size > lo:
                print("write %x size %d value %x at %x" % (addr, size, value & (1 << 8 * size) - 1,
                                                          uc.reg_read(X.UC_X86_REG_RIP if bits == 64 else X.UC_X86_REG_EIP)))

        uc.hook_add(UC_HOOK_MEM_WRITE, watched)
    start = pc0
    while True:
        try:
            uc.emu_start(start, -1 & ((1 << bits) - 1))
        except UcError as e:
            result["diff"] = ("unicorn stops: %s" % e, uc.reg_read(X.UC_X86_REG_RIP if bits == 64 else X.UC_X86_REG_EIP), [])
        resume = result.pop("resume", None)
        if resume is None or result["diff"]:
            break
        start, regs, _ = resume
        for n, v in zip(names, regs):
            uc.reg_write(getattr(X, "UC_X86_REG_" + n), v)
        # (The line just read is the one at `start`: counted there.)
        result["n"] += 1
        result["prev"] = start
        result["skip_first"] = True
        result.pop("resume_counted", None)
    print("%d instructions the same" % result["n"]
          + (" (the emulator's values taken after rdtsc or cpuid %d times)" % result["synced"] if result.get("synced") else "")
          + (" (%d calls of the emulator's stand-ins passed over)" % result["standins"] if result.get("standins") else ""))
    if result["diff"]:
        what, at, diffs = result["diff"]
        print("%s at %#x (the instruction before: %#x)" % (what, at, result.get("prev", 0)))
        for n, a, b in diffs:
            print("  %-4s ours %s, Unicorn's %s" % (n, a if isinstance(a, str) else hex(a), b if isinstance(b, str) else hex(b)))
    if result.get("flags"):
        at, fd = result["flags"]
        print("flags differ since %#x: %s" % (at, ", ".join("%s ours %s, Unicorn's %s" % x for x in fd)))


if __name__ == "__main__":
    main()
