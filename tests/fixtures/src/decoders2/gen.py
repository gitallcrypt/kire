# Writes enc.h: the encoded strings decoders2.c decodes.
def scramble(t):
    k, out = 0x3d, []
    for c in t.encode():
        out.append(c ^ k)
        k = (k * 7 + 3) & 0xff
    return out
def keyed(t, key):
    return [c ^ key[i % len(key)] for i, c in enumerate(t.encode())]
def arr(name, b):
    return "static const unsigned char " + name + "[] = {" + ", ".join(str(x) for x in b) + "};\n"
with open("enc.h", "w") as f:
    f.write(arr("enc_a", scramble("Registration key accepted")))
    f.write(arr("enc_b", scramble("Registration key rejected")))
    f.write(arr("enc_c", scramble("Contact support@example.net")))
    f.write(arr("enc_d", keyed("Server: update.example.org", b"K3y!")))
