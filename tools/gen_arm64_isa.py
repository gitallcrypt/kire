#!/usr/bin/env python3
"""Generate isa/arm64.isa from ARM's official ISA_A64_xml tarball.

Usage:
    python tools/gen_arm64_isa.py target/ISA_A64_xml_A_profile-2026-09.tar.gz isa/arm64.isa

Reads base A64 integer, general aliases, scalar FP, FP/SIMD load-store, and
system instructions from ARM's XML specification and emits a declarative
isa/arm64.isa table consumed by Kire's generic IsaAssembler (src/isa_asm.rs).
"""

import re
import sys
import tarfile
import xml.etree.ElementTree as ET


HEADER = """\
# AArch64 (A64) instruction encodings for Kire's built-in IsaAssembler.
# Generated from ARM's official ISA_A64_xml specification by tools/gen_arm64_isa.py.
# Base integer, general aliases, scalar FP, FP/SIMD load-store, and core system
# instructions (SVE/SME excluded).

pc_bias 0
hash_imm

names xreg x{0..28} fp/x29 lr/x30 xzr
names xsp  x{0..28} fp/x29 lr/x30 sp
names wreg w{0..30} wzr
names wsp  w{0..30} wsp
names breg b{0..31}
names hreg h{0..31}
names sreg s{0..31}
names dreg d{0..31}
names qreg q{0..31}
names cond eq ne cs/hs cc/lo mi pl vs vc hi ls ge lt gt le al nv
names shift lsl lsr asr ror
names shift3 lsl lsr asr -
names extend uxtb uxth uxtw uxtx sxtb sxth sxtw sxtx
names barrier - oshld oshst osh - nshld nshst nsh - ishld ishst ish - ld st sy

# Registers
field xd   names:xreg
field xn   names:xreg
field xm   names:xreg
field xa   names:xreg
field xt   names:xreg
field xt2  names:xreg
field xdsp names:xsp
field xnsp names:xsp
field wd   names:wreg
field wn   names:wreg
field wm   names:wreg
field wa   names:wreg
field wt   names:wreg
field wt2  names:wreg
field wdsp names:wsp
field wnsp names:wsp
field bd   names:breg
field bn   names:breg
field bt   names:breg
field hd   names:hreg
field hn   names:hreg
field hm   names:hreg
field ha   names:hreg
field ht   names:hreg
field sd   names:sreg
field sn   names:sreg
field sm   names:sreg
field sa   names:sreg
field st   names:sreg
field st2  names:sreg
field dd   names:dreg
field dn   names:dreg
field dm   names:dreg
field da   names:dreg
field dt   names:dreg
field dt2  names:dreg
field qt   names:qreg
field qt2  names:qreg

# Conditions, shifts, extends, barriers, sysregs
field cond  names:cond
field icond inv_cond:cond
field sh2   names:shift
field sh3   names:shift3
field ext3  names:extend
field barr  names:barrier
field sreg  sysreg

# Immediates & branches
field uimm    dec
field simm    sdec
field imm4    dec
field imm5    dec
field imm6    dec
field imm7    sdec
field imm9    sdec
field imm12   dec
field imm16   dec
field immr    dec
field imms    dec
field pimm1   udec_scale:1
field pimm2   udec_scale:2
field pimm4   udec_scale:4
field pimm8   udec_scale:8
field pimm16  udec_scale:16
field simm4   sdec_scale:4
field simm8   sdec_scale:8
field simm16  sdec_scale:16
field off14   branch
field off19   branch
field off26   branch
field adr21   branch_byte
field adrp21  branch_page
field log32   logimm32
field log64   logimm64
field lsl16   lsl16
field lsl12   lsl12
field nzcv    dec
field bbit    dec

# ---- Hand-curated priority aliases (checked first for clean encoding) ----
mov   xdsp,xnsp      | 1 0 0 100010 0 000000000000 xnsp:5 xdsp:5
mov   wdsp,wnsp      | 0 0 0 100010 0 000000000000 wnsp:5 wdsp:5
mov   xd,xm          | 1 01 01010 00 0 xm:5 000000 11111 xd:5
mov   wd,wm          | 0 01 01010 00 0 wm:5 000000 11111 wd:5
mov   xd,imm16       | 1 10 100101 00 imm16:16 xd:5
mov   wd,imm16       | 0 10 100101 00 imm16:16 wd:5
mov   xd,log64       | 1 01 100100 log64:13 11111 xd:5
mov   wd,log32       | 0 01 100100 0 log32[11:0] 11111 wd:5
ret                  | 1101011 0010 11111 000000 11110 00000
ret   xn             | 1101011 0010 11111 000000 xn:5 00000
nop                  | 11010101000000110010000000011111
yield                | 11010101000000110010000000111111
wfe                  | 11010101000000110010000001011111
wfi                  | 11010101000000110010000001111111
sev                  | 11010101000000110010000010011111
sevl                 | 11010101000000110010000010111111
isb                  | 11010101000000110011111111011111
dmb   barr           | 11010101000000110011 barr:4 10111111
dsb   barr           | 11010101000000110011 barr:4 10011111
mrs   xt,sreg        | 1101010100 1 1 sreg:15 xt:5
msr   sreg,xt        | 1101010100 0 1 sreg:15 xt:5
adr   xd,adr21       | 0 adr21[1:0] 10000 adr21[20:2] xd:5
adrp  xd,adrp21      | 1 adrp21[1:0] 10000 adrp21[20:2] xd:5
cbz   xt,off19       | 1 011010 0 off19:19 xt:5
cbz   wt,off19       | 0 011010 0 off19:19 wt:5
cbnz  xt,off19       | 1 011010 1 off19:19 xt:5
cbnz  wt,off19       | 0 011010 1 off19:19 wt:5
tbz   xt,bbit,off14  | bbit[5] 011011 0 bbit[4:0] off14:14 xt:5
tbz   wt,bbit,off14  | 0 011011 0 bbit[4:0] off14:14 wt:5
tbnz  xt,bbit,off14  | bbit[5] 011011 1 bbit[4:0] off14:14 xt:5
tbnz  wt,bbit,off14  | 0 011011 1 bbit[4:0] off14:14 wt:5
cset  xd,icond       | 1 0 0 11010100 11111 icond:4 0 1 11111 xd:5
cset  wd,icond       | 0 0 0 11010100 11111 icond:4 0 1 11111 wd:5
csetm xd,icond       | 1 1 0 11010100 11111 icond:4 0 0 11111 xd:5
csetm wd,icond       | 0 1 0 11010100 11111 icond:4 0 0 11111 wd:5
lsr   xd,xn,immr     | 1 10 100110 1 immr:6 111111 xn:5 xd:5
lsr   wd,wn,immr     | 0 10 100110 0 immr:6 011111 wn:5 wd:5
asr   xd,xn,immr     | 1 00 100110 1 immr:6 111111 xn:5 xd:5
asr   wd,wn,immr     | 0 00 100110 0 immr:6 011111 wn:5 wd:5
ror   xd,xn,imms     | 1 00 100111 1 0 xn:5 imms:6 xn:5 xd:5
ror   wd,wn,imms     | 0 00 100111 0 0 wn:5 imms:6 wn:5 wd:5
sxtb  xd,wn          | 1 00 100110 1 000000 000111 wn:5 xd:5
sxtb  wd,wn          | 0 00 100110 0 000000 000111 wn:5 wd:5
sxth  xd,wn          | 1 00 100110 1 000000 001111 wn:5 xd:5
sxth  wd,wn          | 0 00 100110 0 000000 001111 wn:5 wd:5
sxtw  xd,wn          | 1 00 100110 1 000000 011111 wn:5 xd:5
uxtb  wd,wn          | 0 10 100110 0 000000 000111 wn:5 wd:5
uxth  wd,wn          | 0 10 100110 0 000000 001111 wn:5 wd:5

# ---- Generated from ARM ISA_A64_xml ----
"""

REG_SYM_MAP = {
    "<Xd>": "xd", "<Xn>": "xn", "<Xm>": "xm", "<Xa>": "xa", "<Xt>": "xt", "<Xt1>": "xt", "<Xt2>": "xt2", "<Xs>": "xm",
    "<Xd|SP>": "xdsp", "<Xn|SP>": "xnsp",
    "<Wd>": "wd", "<Wn>": "wn", "<Wm>": "wm", "<Wa>": "wa", "<Wt>": "wt", "<Wt1>": "wt", "<Wt2>": "wt2", "<Ws>": "wm",
    "<Wd|WSP>": "wdsp", "<Wn|WSP>": "wnsp",
    "<Bd>": "bd", "<Bn>": "bn", "<Bt>": "bt",
    "<Hd>": "hd", "<Hn>": "hn", "<Hm>": "hm", "<Ha>": "ha", "<Ht>": "ht",
    "<Sd>": "sd", "<Sn>": "sn", "<Sm>": "sm", "<Sa>": "sa", "<St>": "st", "<St1>": "st", "<St2>": "st2",
    "<Dd>": "dd", "<Dn>": "dn", "<Dm>": "dm", "<Da>": "da", "<Dt>": "dt", "<Dt1>": "dt", "<Dt2>": "dt2",
    "<Qt>": "qt", "<Qt1>": "qt", "<Qt2>": "qt2",
    "<cond>": "cond",
}


def merge_boxes(diag_boxes, enc_boxes):
    """Build a 32-element list of bit specs from iclass regdiagram + encoding overrides."""
    enc_map = {}
    for b in enc_boxes:
        name = b.attrib.get("name", "")
        bits = "".join((c.text or "").strip() for c in b.findall("c"))
        if name and bits:
            enc_map[name] = bits

    fields = []  # list of (hibit, width, name, bits_str)
    for b in diag_boxes:
        hibit = int(b.attrib["hibit"])
        width = int(b.attrib.get("width", "1"))
        name = b.attrib.get("name", "")
        bits = "".join((c.text or "").strip() for c in b.findall("c"))
        if name in enc_map:
            eb = enc_map[name]
            if len(eb) == width:
                bits = eb
            elif len(bits) == width and "x" in bits:
                # Substitute x positions with encoding bits
                it = iter(eb)
                bits = "".join(next(it, ch) if ch == "x" else ch for ch in bits)
            elif len(eb) == 1 and width > 1 and bits and len(bits) == width:
                # Sometimes XML gives only the variable bit
                it = iter(eb)
                bits = "".join(next(it, ch) if ch == "x" else ch for ch in bits)
        # Skip constrained-not-equal `!=` patterns
        if "!" in bits or "(" in bits:
            return None
        fields.append((hibit, width, name, bits))

    # Sort MSB to LSB and verify 32 bits
    fields.sort(key=lambda x: -x[0])
    total = sum(w for _, w, _, _ in fields)
    if total != 32:
        return None
    return fields


def expand_optionals(asm_str):
    """Expand `{...}` optional sections into concrete variants (without optional, with optional)."""
    # Find outermost `{...}`
    m = re.search(r"\{([^{}]+)\}", asm_str)
    if not m:
        return [asm_str]
    without = asm_str[:m.start()] + asm_str[m.end():]
    with_opt = asm_str[:m.start()] + m.group(1) + asm_str[m.end():]
    # Put the more-specific (with optional) or simpler form in clean order:
    # Actually both have distinct token counts so order doesn't conflict!
    return expand_optionals(without) + expand_optionals(with_opt)


def parse_explanations(root, enc_name):
    """Map `<sym>` -> (xml_field_name, description_text) for `enc_name`."""
    out = {}
    for exp in root.findall(".//explanations/explanation"):
        enclist = [e.strip() for e in exp.attrib.get("enclist", "").split(",") if e.strip()]
        if enclist and enc_name not in enclist:
            continue
        sym_el = exp.find("symbol")
        if sym_el is None or not sym_el.text:
            continue
        sym = sym_el.text.strip()
        acct = exp.find("account")
        defi = exp.find("definition")
        node = acct if acct is not None else defi
        txt = " ".join("".join(node.itertext()).split()) if node is not None else ""
        fname = acct.attrib.get("encodedin", "") if acct is not None else ""
        if not fname:
            m = re.search(r'encoded in the "([^"]+)" field', txt)
            if m:
                fname = m.group(1)
        out[sym] = (fname, txt)
    return out


def convert_encoding(enc_name, asm_template, fields, expl):
    """Convert one ARM XML encoding into 0..N `.isa` lines."""
    asm_clean = " ".join(asm_template.split())
    if not asm_clean:
        return []
    parts = asm_clean.split(" ", 1)
    raw_mnem = parts[0].lower()
    raw_ops = parts[1].strip() if len(parts) > 1 else ""

    # Skip unsupported exotic syntax (vector lane lists, predicates, etc.)
    if any(ch in asm_clean for ch in ("<V", "<Z", "<P", "<T>", "<Ts>", "B[", "H[", "S[", "D[", "<R>", "<fbits>", "<fimm>")):
        return []

    # Map field positions in `fields`: name -> (hibit, width, bits)
    field_by_name = {}
    for hibit, width, name, bits in fields:
        if name:
            field_by_name[name] = (hibit, width, bits)

    # Mnemonic template
    if "<cond>" in raw_mnem:
        if "cond" not in field_by_name:
            return []
        isa_mnem = raw_mnem.replace("<cond>", "{cond}")
        used_xml_fields = {"cond": "cond"}
    elif "<" in raw_mnem:
        return []
    else:
        isa_mnem = raw_mnem
        used_xml_fields = {}

    variants = expand_optionals(raw_ops) if raw_ops else [""]
    lines = []

    for var in variants:
        xml_to_isa = dict(used_xml_fields)
        ok = True

        # Replace `<sym>` tokens in `var`
        tokens = re.findall(r"<[^>]+>|[^<]+", var)
        isa_ops_parts = []
        fixed_overrides = {}  # xml_field -> bitstring

        for tok in tokens:
            if not tok.startswith("<"):
                # Keep a quoted space separator `" "` when a space separates a shift/extend
                # keyword from its amount (e.g. `lsl #3`), otherwise strip spaces and `#`.
                cleaned = tok.replace("#", "")
                if cleaned.strip() == "":
                    if " " in cleaned and isa_ops_parts and not isa_ops_parts[-1].endswith((",", "[", "]", "\" \"")):
                        isa_ops_parts.append('" "')
                else:
                    # Keep trailing space if `LSL #imm`
                    has_trail = cleaned.endswith(" ")
                    core = cleaned.strip().replace(" ", "")
                    if core:
                        isa_ops_parts.append(core)
                    if has_trail and core and core[-1].isalnum():
                        isa_ops_parts.append('" "')
                continue

            # Register or condition symbol
            if tok in REG_SYM_MAP:
                isa_f = REG_SYM_MAP[tok]
                xml_f, desc = expl.get(tok, ("", ""))
                if not xml_f:
                    # Infer common XML field name
                    guess = tok.strip("<>").split("|")[0]
                    if guess == "cond":
                        xml_f = "cond"
                    elif guess.endswith("1"):
                        xml_f = "Rt"
                    elif guess.endswith("2"):
                        xml_f = "Rt2"
                    elif len(guess) >= 2:
                        xml_f = "R" + guess[-1]
                if xml_f not in field_by_name:
                    ok = False
                    break
                # Handle inverted condition for cset/cinc/cinv/cneg
                if tok == "<cond>" and "invert" in desc.lower():
                    isa_f = "icond"
                xml_to_isa[xml_f] = isa_f
                isa_ops_parts.append(isa_f)
                continue

            # Immediates, shifts, labels
            xml_f, desc = expl.get(tok, ("", ""))
            dlow = desc.lower()

            if tok == "<label>":
                if "imm26" in field_by_name:
                    xml_to_isa["imm26"] = "off26"
                    isa_ops_parts.append("off26")
                elif "imm19" in field_by_name:
                    xml_to_isa["imm19"] = "off19"
                    isa_ops_parts.append("off19")
                elif "imm14" in field_by_name:
                    xml_to_isa["imm14"] = "off14"
                    isa_ops_parts.append("off14")
                else:
                    ok = False
                    break
            elif tok == "<shift>":
                if "sh" in field_by_name and field_by_name["sh"][1] == 1:
                    xml_to_isa["sh"] = "lsl12"
                    isa_ops_parts.append("lsl12")
                elif "hw" in field_by_name and field_by_name["hw"][1] == 2:
                    xml_to_isa["hw"] = "lsl16"
                    isa_ops_parts.append("lsl16")
                elif "shift" in field_by_name and field_by_name["shift"][1] == 2:
                    if "ror" in dlow:
                        xml_to_isa["shift"] = "sh2"
                        isa_ops_parts.append("sh2")
                    else:
                        xml_to_isa["shift"] = "sh3"
                        isa_ops_parts.append("sh3")
                else:
                    ok = False
                    break
            elif tok == "<extend>":
                if "option" in field_by_name and field_by_name["option"][1] == 3:
                    xml_to_isa["option"] = "ext3"
                    isa_ops_parts.append("ext3")
                else:
                    ok = False
                    break
            elif tok in ("<amount>",):
                if "imm6" in field_by_name:
                    xml_to_isa["imm6"] = "imm6"
                    isa_ops_parts.append("imm6")
                elif "imm3" in field_by_name:
                    xml_to_isa["imm3"] = "imm4"
                    isa_ops_parts.append("imm4")
                else:
                    ok = False
                    break
            elif tok == "<nzcv>":
                if "nzcv" in field_by_name:
                    xml_to_isa["nzcv"] = "nzcv"
                    isa_ops_parts.append("nzcv")
                else:
                    ok = False
                    break
            elif tok in ("<pimm>", "<simm>", "<imm>", "<immr>", "<imms>", "<lsb>", "<width>"):
                if "bitmask immediate" in dlow:
                    if "N" in field_by_name and "immr" in field_by_name and "imms" in field_by_name:
                        # Combine N:1, immr:6, imms:6 into log64 / log32
                        is_64 = any(n == "sf" and b == "1" for _, _, n, b in fields)
                        lf = "log64" if is_64 else "log32"
                        xml_to_isa["N"] = f"{lf}[12]"
                        xml_to_isa["immr"] = f"{lf}[11:6]"
                        xml_to_isa["imms"] = f"{lf}[5:0]"
                        isa_ops_parts.append(lf)
                    else:
                        ok = False
                        break
                elif "imm12" in field_by_name and tok == "<pimm>":
                    scale = 1
                    m_sc = re.search(r"multiple of (\d+)", dlow)
                    if m_sc:
                        scale = int(m_sc.group(1))
                    pf = {1: "pimm1", 2: "pimm2", 4: "pimm4", 8: "pimm8", 16: "pimm16"}.get(scale)
                    if not pf:
                        ok = False
                        break
                    xml_to_isa["imm12"] = pf
                    isa_ops_parts.append(pf)
                elif "imm7" in field_by_name:
                    scale = 1
                    m_sc = re.search(r"multiple of (\d+)", dlow)
                    if m_sc:
                        scale = int(m_sc.group(1))
                    sf_name = {4: "simm4", 8: "simm8", 16: "simm16"}.get(scale)
                    if not sf_name:
                        ok = False
                        break
                    xml_to_isa["imm7"] = sf_name
                    isa_ops_parts.append(sf_name)
                elif "imm9" in field_by_name:
                    xml_to_isa["imm9"] = "imm9"
                    isa_ops_parts.append("imm9")
                elif "imm12" in field_by_name:
                    xml_to_isa["imm12"] = "imm12"
                    isa_ops_parts.append("imm12")
                elif "imm16" in field_by_name:
                    xml_to_isa["imm16"] = "imm16"
                    isa_ops_parts.append("imm16")
                elif "imm5" in field_by_name:
                    xml_to_isa["imm5"] = "imm5"
                    isa_ops_parts.append("imm5")
                elif "imm6" in field_by_name:
                    xml_to_isa["imm6"] = "imm6"
                    isa_ops_parts.append("imm6")
                elif tok == "<immr>" and "immr" in field_by_name:
                    xml_to_isa["immr"] = "immr"
                    isa_ops_parts.append("immr")
                elif tok == "<imms>" and "imms" in field_by_name:
                    xml_to_isa["imms"] = "imms"
                    isa_ops_parts.append("imms")
                else:
                    ok = False
                    break
            else:
                ok = False
                break

        if not ok:
            continue

        # Build the 32-bit pattern string
        pat_parts = []
        pattern_ok = True
        for hibit, width, name, bits in fields:
            if name and name in xml_to_isa:
                mapped = xml_to_isa[name]
                if "[" in mapped:
                    pat_parts.append(mapped)
                else:
                    pat_parts.append(f"{mapped}:{width}")
            elif bits and all(c in "01" for c in bits) and len(bits) == width:
                pat_parts.append(bits)
            elif name in ("sh", "hw", "shift", "imm6", "imm12", "imm7", "imm3", "option", "S"):
                # Unmentioned optional field defaults to 0
                pat_parts.append("0" * width)
            elif bits and all(c in "01x" for c in bits) and len(bits) == width:
                pat_parts.append(bits.replace("x", "0"))
            else:
                pattern_ok = False
                break

        if not pattern_ok:
            continue

        isa_ops = "".join(isa_ops_parts)
        if "|" in isa_ops:
            continue
        lhs = f"{isa_mnem} {isa_ops}".strip()
        rhs = " ".join(pat_parts)
        lines.append((lhs, rhs))

    return lines


def main():
    if len(sys.argv) != 3:
        print("Usage: gen_arm64_isa.py <ISA_A64_xml.tar.gz> <out/arm64.isa>", file=sys.stderr)
        sys.exit(1)

    tar_path, out_path = sys.argv[1], sys.argv[2]
    allowed_classes = {
        ("instruction", "general"),
        ("alias", "general"),
        ("instruction", "float"),
        ("instruction", "fpsimd"),
        ("instruction", "system"),
    }

    seen_files = set()
    seen_lhs = set()
    # Reserve hand-curated LHS keys so generated lines don't shadow them
    for hline in HEADER.splitlines():
        if "|" in hline and not hline.strip().startswith("#"):
            seen_lhs.add(hline.split("|")[0].strip())

    generated = []
    with tarfile.open(tar_path) as tf:
        # Sort *_shift before *_ext so plain `add xd, xn, xm` uses shifted-reg (not extended-reg)
        members = sorted(
            tf.getmembers(),
            key=lambda m: (1 if "_ext" in m.name else 0, m.name),
        )
        for m in members:
            if not m.name.endswith(".xml") or "xhtml" in m.name or "/" not in m.name:
                continue
            fn = m.name.split("/")[-1]
            if fn in seen_files or fn.startswith(("encodingindex", "index", "notice", "shared_", "constraint", "onebigfile")):
                continue
            seen_files.add(fn)
            try:
                root = ET.fromstring(tf.extractfile(m).read())
            except Exception:
                continue
            if root.tag != "instructionsection":
                continue
            dvs = {d.attrib.get("key"): d.attrib.get("value") for d in root.findall(".//docvars/docvar")}
            key = (root.attrib.get("type", ""), dvs.get("instr-class", ""))
            if key not in allowed_classes:
                continue

            for ic in root.findall(".//iclass"):
                diag = ic.find("regdiagram")
                if diag is None or diag.attrib.get("form") != "32":
                    continue
                diag_boxes = diag.findall("box")
                for enc in ic.findall("encoding"):
                    enc_name = enc.attrib.get("name", "")
                    asm_el = enc.find("asmtemplate")
                    if asm_el is None:
                        continue
                    asm_str = "".join(asm_el.itertext()).strip()
                    merged = merge_boxes(diag_boxes, enc.findall("box"))
                    if merged is None:
                        continue
                    expl = parse_explanations(root, enc_name)
                    for lhs, rhs in convert_encoding(enc_name, asm_str, merged, expl):
                        if lhs in seen_lhs:
                            continue
                        seen_lhs.add(lhs)
                        generated.append(f"{lhs:28s} | {rhs}")

    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(HEADER)
        for line in generated:
            f.write(line + "\n")

    print(f"Wrote {len(generated)} generated AArch64 encodings (+ hand-curated aliases) to {out_path}")


if __name__ == "__main__":
    main()
