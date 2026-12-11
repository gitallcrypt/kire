#!/bin/sh
# Code-signed fixtures for --code-signature, made with a test key made
# here (not kept: the signatures carry the certificate):
#   loops-signed.exe    loops.exe signed with Authenticode (osslsigncode,
#                       SHA-256), timestamped by a local test TSA
#                       (-TSA-certs/-TSA-key, time 1790000000)
#   loops-dual.exe      SHA-1 signature with a nested SHA-256 one (-nest)
#   loops-modified.exe  loops-signed.exe with one byte of code changed
#   zoo-signed          objc/zoo (arm64 Mach-O) signed with a CMS signature
#                       and the hardened runtime (rcodesign, no timestamp)
#   zoo-modified        zoo-signed with one byte of page 4 changed
#   module-signed.ko    decompile/structval with a Linux module signature
#                       appended as the kernel's sign-file makes it
#                       (openssl cms -noattr), certificate embedded
#   module-modified.ko  the same with one byte of the module changed
#   module-nocert.ko    signed with -nocerts, as sign-file does: the
#                       signer named by issuer and serial only
set -e
cd "$(dirname "$0")"
out=../../codesign
f=..
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 3650 -nodes \
  -subj "/CN=rsobjdump test signer/O=rsobjdump tests/C=SE"
openssl req -x509 -newkey rsa:2048 -keyout "$tmp/tsakey.pem" -out "$tmp/tsa.pem" -days 3650 -nodes \
  -subj "/CN=rsobjdump test TSA" -addext "extendedKeyUsage=critical,timeStamping"
osslsigncode sign -certs "$tmp/cert.pem" -key "$tmp/key.pem" -h sha256 -TSA-certs "$tmp/tsa.pem" \
  -TSA-key "$tmp/tsakey.pem" -TSA-time 1790000000 -in "$f/../decompile/loops.exe" -out "$out/loops-signed.exe"
osslsigncode sign -certs "$tmp/cert.pem" -key "$tmp/key.pem" -h sha1 -in "$f/../decompile/loops.exe" -out "$tmp/s1.exe"
osslsigncode sign -nest -certs "$tmp/cert.pem" -key "$tmp/key.pem" -h sha256 -in "$tmp/s1.exe" -out "$out/loops-dual.exe"
cp "$out/loops-signed.exe" "$out/loops-modified.exe"
printf '\220' | dd of="$out/loops-modified.exe" bs=1 seek=1100 conv=notrunc
openssl pkcs8 -topk8 -nocrypt -in "$tmp/key.pem" -out "$tmp/key8.pem"
rcodesign sign --pem-file "$tmp/cert.pem" --pem-file "$tmp/key8.pem" --timestamp-url none \
  --code-signature-flags runtime "$f/../objc/zoo" "$out/zoo-signed"
python3 - "$out" "$tmp" "$f/../decompile/structval" <<'PY'
import struct, subprocess, sys
out, tmp, mod = sys.argv[1:]
z = bytearray(open(f"{out}/zoo-signed", "rb").read()); z[0x4100] ^= 1
open(f"{out}/zoo-modified", "wb").write(z)
d = open(mod, "rb").read()
open(f"{tmp}/mod", "wb").write(d)
def sig(extra):
    subprocess.run(["openssl", "cms", "-sign", "-in", f"{tmp}/mod", "-signer", f"{tmp}/cert.pem",
                    "-inkey", f"{tmp}/key.pem", "-binary", "-outform", "DER", "-noattr", "-md", "sha256",
                    "-out", f"{tmp}/sig"] + extra, check=True)
    s = open(f"{tmp}/sig", "rb").read()
    return s + struct.pack(">BBBBB3xI", 0, 0, 2, 0, 0, len(s)) + b"~Module signature appended~\n"
s = sig([])
open(f"{out}/module-signed.ko", "wb").write(d + s)
b = bytearray(d); b[100] ^= 1
open(f"{out}/module-modified.ko", "wb").write(bytes(b) + s)
open(f"{out}/module-nocert.ko", "wb").write(d + sig(["-nocerts"]))
PY
chmod -x "$out"/*
rm -rf "$tmp"
