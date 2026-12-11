# Builds ../../protector/warbird_drv.sys from kernel_drv.c and ntoskrnl.def
# using MSVC (cl.exe + lib.exe + link.exe), then encrypts its PAGEwx1 and
# PAGEwx2 sections in-place with the driver's own stream cipher (`wb_keystream`)
# and fills their RVAs and sizes into `g_wb_desc1` / `g_wb_desc2`.

import math
import os
import struct
import subprocess
import tempfile
from collections import Counter


def wb_keystream(s: int) -> int:
    s &= 0xFFFFFFFF
    s ^= (s << 13) & 0xFFFFFFFF
    s ^= (s >> 17) & 0xFFFFFFFF
    s ^= (s << 5) & 0xFFFFFFFF
    return s & 0xFFFFFFFF


def encrypt_block(buf: bytearray, seed: int) -> None:
    s = seed & 0xFFFFFFFF
    for i in range(len(buf)):
        s = wb_keystream((s + i) & 0xFFFFFFFF)
        buf[i] ^= s & 0xFF


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    c_src = os.path.join(here, "kernel_drv.c")
    def_src = os.path.join(here, "ntoskrnl.def")
    out_sys = os.path.normpath(os.path.join(here, "..", "..", "protector", "warbird_drv.sys"))

    with tempfile.TemporaryDirectory() as tmp:
        imp_lib = os.path.join(tmp, "ntoskrnl.lib")
        raw_sys = os.path.join(tmp, "raw.sys")
        subprocess.run(
            ["lib.exe", "/NOLOGO", f"/DEF:{def_src}", "/MACHINE:X64", f"/OUT:{imp_lib}"],
            cwd=tmp,
            check=True,
        )
        subprocess.run(
            [
                "cl.exe",
                "/nologo",
                "/O2",
                "/GS-",
                "/Zl",
                "/c",
                c_src,
                f"/Fo{os.path.join(tmp, 'kernel_drv.obj')}",
            ],
            cwd=tmp,
            check=True,
        )
        subprocess.run(
            [
                "link.exe",
                "/NOLOGO",
                "/NODEFAULTLIB",
                "/SUBSYSTEM:NATIVE",
                "/DRIVER",
                "/ENTRY:DriverEntry",
                "/MERGE:.edata=.rdata",
                f"/OUT:{raw_sys}",
                os.path.join(tmp, "kernel_drv.obj"),
                imp_lib,
            ],
            cwd=tmp,
            check=True,
        )
        data = bytearray(open(raw_sys, "rb").read())

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsize = struct.unpack_from("<H", data, pe + 20)[0]
    sec_tab = pe + 24 + optsize

    secs = {}
    for i in range(nsec):
        off = sec_tab + 40 * i
        name = data[off : off + 8].rstrip(b"\0").decode("ascii")
        vsize, rva, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        secs[name] = (vsize, rva, raw_sz, raw_ptr)

    for sname, marker, seed in [
        ("PAGEwx1", 0x11111101, 0x9E3779B9),
        ("PAGEwx2", 0x22222201, 0x85EBCA6B),
    ]:
        vsize, rva, raw_sz, raw_ptr = secs[sname]
        # Pad the section's virtual size to at least 640 bytes so Warbird entropy
        # detection (>= 512 bytes, entropy > 7.5) triggers reliably.
        enc_len = max(vsize, min(raw_sz, 768))
        for i in range(nsec):
            off = sec_tab + 40 * i
            if data[off : off + 8].rstrip(b"\0").decode("ascii") == sname:
                if vsize < enc_len:
                    struct.pack_into("<I", data, off + 8, enc_len)
                break

        marker_bytes = struct.pack("<IIII", marker, 0, 0, seed)
        pos = data.find(marker_bytes)
        if pos < 0:
            raise RuntimeError(f"descriptor marker {marker:#x} not found")
        struct.pack_into("<IIII", data, pos, marker, rva, enc_len, seed)

        block = bytearray(data[raw_ptr : raw_ptr + enc_len])
        encrypt_block(block, seed)
        ent = shannon_entropy(bytes(block))
        if ent <= 7.5:
            raise RuntimeError(f"{sname} encrypted entropy too low: {ent:.2f}")
        data[raw_ptr : raw_ptr + enc_len] = block
        print(f"{sname}: rva={rva:#x} len={enc_len} encrypted_entropy={ent:.2f}")

    # Clear optional header checksum.
    struct.pack_into("<I", data, pe + 24 + 64, 0)
    open(out_sys, "wb").write(data)
    print(f"wrote {out_sys} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
