# Build a minimal PE32 image with a CLR header and metadata (#Strings, #US)
import struct
def align(x,a): return (x+a-1)//a*a
strings = b"\0<Module>\0Program\0Main\0System.Console\0WriteLine\0"
def us(s):
    b = s.encode('utf-16le') + b"\x00"
    n = len(b); assert n < 128
    return bytes([n]) + b
ush = b"\0" + us("Hello from .NET!") + us("Grüß Gott")
ush += b"\0"*(align(len(ush),4)-len(ush))
strings += b"\0"*(align(len(strings),4)-len(strings))
ver = b"v4.0.30319\0\0"
streams = [(b"#Strings\0\0\0\0", strings), (b"#US\0", ush)]
hdr_len = 16 + len(ver) + 4 + sum(8+len(n) for n,_ in streams)
md = b"BSJB" + struct.pack('<HHII',1,1,0,len(ver)) + ver + struct.pack('<HH',0,len(streams))
off = hdr_len; body=b""
for name,data in streams:
    md += struct.pack('<II', off, len(data)) + name
    off += len(data); body += data
md += body
sect_rva = 0x1000; file_align=0x200
clr = struct.pack('<IHHII', 72, 2, 5, sect_rva+72, len(md)) + b"\0"*(72-16)
text = clr + md
text += b"\0"*(align(len(text),file_align)-len(text))
dos = b"MZ" + b"\0"*58 + struct.pack('<I',0x80); dos += b"\0"*(0x80-len(dos))
coff = struct.pack('<HHIIIHH', 0x14c, 1, 0, 0, 0, 224, 0x0102)
dirs = [(0,0)]*16; dirs[14] = (sect_rva, 72)
opt = struct.pack('<HBBIIIIII', 0x10b, 8, 0, len(text), 0, 0, 0, sect_rva, sect_rva)
opt += struct.pack('<IIIHHHHHHIIIIHHIIIIII', 0x400000, 0x1000, file_align, 4,0,0,0,4,0,0, 0x2000, 0x200, 0, 3, 0x8540, 0x100000,0x1000,0x100000,0x1000, 0, 16)
opt += b"".join(struct.pack('<II',a,b) for a,b in dirs)
sec = struct.pack('<8sIIIIIIHHI', b".text", len(text), sect_rva, len(text), 0x200, 0,0,0,0, 0x60000020)
head = dos + b"PE\0\0" + coff + opt + sec
head += b"\0"*(0x200-len(head))
open('net.exe', 'wb').write(head + text)
