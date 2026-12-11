# Writes junk.s: a function `ok` of real code, and `scrambled`: what an
# encrypted region a packer leaves reads as (tests/db.rs:
# junk_not_decompiled): instructions no compiler writes running on
# (in, the BCD adjustments, salc, cli), then 4 KB of bytes from a hash
# chain; and `zeros`: a region of zero bytes read as code (`add [eax],
# al` after `add [eax], al`).
import hashlib
out = []
h = b"rsobjdump"
data = b""
while len(data) < 4096:
    h = hashlib.sha256(h).digest()
    data += h
lines = [".text", ".globl ok", ".type ok,@function", "ok:", "    mov 4(%esp), %eax", "    imul %eax, %eax", "    ret",
         ".size ok, .-ok", ".globl scrambled", ".type scrambled,@function", "scrambled:"]
run = bytes([0xec, 0x40, 0x27, 0x41, 0x2f, 0x42, 0xd6, 0x43, 0x37, 0x44, 0x3f, 0x45, 0xfa, 0x46]) * 4
lines.append("    .byte " + ", ".join(str(b) for b in run))
for i in range(0, 4096, 16):
    lines.append("    .byte " + ", ".join(str(b) for b in data[i:i + 16]))
lines += [".size scrambled, .-scrambled", ".globl zeros", ".type zeros,@function", "zeros:", "    .zero 4096", ".size zeros, .-zeros",
          ".globl _start", "_start:", "    call scrambled", "    call zeros", "    push $3", "    call ok", "    hlt", ""]
open("junk.s", "w").write("\n".join(lines))
