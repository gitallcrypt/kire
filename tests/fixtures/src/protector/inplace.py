# Writes ../../protector/inplace: an x86-64 Linux program whose code is
# decrypted in place, as VMProtect's stub does (tests/db.rs:
# unpacked_in_place): two loadable segments, the stub's (the entry) and
# the program's, its bytes xor 0x5a in the file. The stub undoes the xor
# and jumps there; the program writes "in place\n" and exits with 42.
# The stub first reads the flags it was started with (`setno al`, as
# VMProtect's junk code does): whatever they are, it goes on.
# Nothing else: no C library, no section headers.
import struct, os

STUB, PROG = 0x401000, 0x600000

def prog():
    msg = b"in place\n"
    code = bytearray()
    code += b"\xb8\x01\x00\x00\x00"                  # mov eax, 1 (write)
    code += b"\xbf\x01\x00\x00\x00"                  # mov edi, 1
    code += b"\x48\x8d\x35" + struct.pack("<i", 0)   # lea rsi, [rip+msg]
    fix = len(code) - 4
    code += b"\xba" + struct.pack("<I", len(msg))   # mov edx, len
    code += b"\x0f\x05"                              # syscall
    code += b"\xb8\x3c\x00\x00\x00"                  # mov eax, 60 (exit)
    code += b"\xbf\x2a\x00\x00\x00"                  # mov edi, 42
    code += b"\x0f\x05"                              # syscall
    code[fix:fix + 4] = struct.pack("<i", len(code) - (fix + 4))
    return bytes(code + msg)

p = prog()
n = len(p)
stub = bytearray()
stub += b"\x0f\x91\xc0"                              # setno al
stub += b"\x48\x8d\x35" + struct.pack("<i", 0)       # lea rsi, [rip+PROG]
fix = len(stub) - 4
stub += b"\xb9" + struct.pack("<I", n)              # mov ecx, n
loop = len(stub)
stub += b"\x80\x36\x5a"                              # xor byte [rsi], 0x5a
stub += b"\x48\xff\xc6"                              # inc rsi
stub += b"\xff\xc9"                                  # dec ecx
stub += b"\x75" + bytes([(loop - (len(stub) + 2)) & 0xff])  # jnz loop
stub += b"\xe9" + struct.pack("<i", 0)              # jmp PROG
jfix = len(stub) - 4
stub[fix:fix + 4] = struct.pack("<i", PROG - (STUB + fix + 4))
stub[jfix:jfix + 4] = struct.pack("<i", PROG - (STUB + jfix + 4))

ehsize, phsize = 64, 56
stub_off, prog_off = 0x1000, 0x2000
eh = struct.pack("<4sBBBBB7xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0,
                 2, 62, 1, STUB, ehsize, 0, 0, ehsize, phsize, 2, 0, 0, 0)
ph1 = struct.pack("<IIQQQQQQ", 1, 5, stub_off, STUB, STUB, len(stub), len(stub), 0x1000)
ph2 = struct.pack("<IIQQQQQQ", 1, 7, prog_off, PROG, PROG, n, n, 0x1000)
out = bytearray(eh + ph1 + ph2)
out += bytes(stub_off - len(out)) + stub
out += bytes(prog_off - len(out)) + bytes(b ^ 0x5a for b in p)
dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../protector/inplace")
open(dst, "wb").write(out)
os.chmod(dst, 0o755)
