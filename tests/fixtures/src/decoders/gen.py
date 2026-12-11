# Writes enc.h: the encoded strings decoders.c decodes.
def scramble(t):
    k, out = 0x3d, []
    for c in t.encode():
        out.append(c ^ k)
        k = (k * 7 + 3) & 0xff
    return out
def hide(t):
    b = t.encode() + b"\0"
    return [c ^ ((i + 0x5a) & 0xff) for i, c in enumerate(b)]
def arr(name, b, const=True):
    return ("static const unsigned char " if const else "static char ") + name + "[] = {" + ", ".join(str(x) for x in b) + "};\n"
with open("enc.h", "w") as f:
    f.write(arr("enc_title", scramble("Licence check")))
    f.write(arr("enc_text", scramble("Your trial period has ended, please register")))
    f.write(arr("hidden_url", hide("https://example.com/activate?key="), const=False))
